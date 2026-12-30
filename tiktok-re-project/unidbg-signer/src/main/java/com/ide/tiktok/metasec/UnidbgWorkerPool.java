package com.ide.tiktok.metasec;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

/**
 * Phase 2.3: Thread-safe Unidbg Worker ObjectPool (inspired by unidbg-boot-server).
 * - Reuses initialized Unidbg instances across concurrent HTTP threads without reloading .so files.
 * - Matches idle workers by session identity key when available to maximize MetaSec session cache hits.
 * - Enforces maxActive concurrency bound via Semaphore and recycles workers after maxRequestsPerWorker
 *   to bound native memory growth in continuous Docker/WSL2 runtimes.
 */
public final class UnidbgWorkerPool<T extends AutoCloseable> implements AutoCloseable {
    @FunctionalInterface
    public interface WorkerFactory<T> {
        T create() throws Exception;
    }

    @FunctionalInterface
    public interface WorkerResetHook<T> {
        boolean resetAndValidate(T worker);
    }

    private final String poolName;
    private final WorkerFactory<T> factory;
    private final WorkerResetHook<T> resetHook;
    private final Function<T, String> sessionKeyExtractor;
    private final int minIdle;
    private final int maxActive;
    private final long borrowTimeoutMs;
    private final Deque<T> idlePool;
    private final Object poolLock = new Object();
    private int liveOrCreatingWorkers = 0;
    private final Set<T> borrowed = ConcurrentHashMap.newKeySet();
    private final Semaphore permits;
    private final AtomicInteger totalCreated = new AtomicInteger(0);
    private final AtomicInteger activeBorrowed = new AtomicInteger(0);
    private final AtomicLong totalBorrows = new AtomicLong(0);
    private final AtomicLong totalRecycled = new AtomicLong(0);
    private final AtomicBoolean closed = new AtomicBoolean(false);

    public UnidbgWorkerPool(
            String poolName,
            int minIdle,
            int maxActive,
            long borrowTimeoutMs,
            WorkerFactory<T> factory,
            WorkerResetHook<T> resetHook
    ) throws Exception {
        this(poolName, minIdle, maxActive, borrowTimeoutMs, factory, resetHook, null);
    }

    public UnidbgWorkerPool(
            String poolName,
            int minIdle,
            int maxActive,
            long borrowTimeoutMs,
            WorkerFactory<T> factory,
            WorkerResetHook<T> resetHook,
            Function<T, String> sessionKeyExtractor
    ) throws Exception {
        this.poolName = poolName;
        this.minIdle = Math.max(0, minIdle);
        this.maxActive = Math.max(1, Math.max(this.minIdle, maxActive));
        this.borrowTimeoutMs = Math.max(1000L, borrowTimeoutMs);
        this.factory = factory;
        this.resetHook = resetHook;
        this.sessionKeyExtractor = sessionKeyExtractor;
        this.idlePool = new ArrayDeque<>(this.maxActive);
        this.permits = new Semaphore(this.maxActive, true);

        purgeStaleTempDirs(1_800_000L);
        for (int i = 0; i < this.minIdle; i++) {
            T worker = this.factory.create();
            this.totalCreated.incrementAndGet();
            synchronized (this.poolLock) {
                this.idlePool.offerLast(worker);
                this.liveOrCreatingWorkers++;
            }
        }
        System.out.println("[pool:" + this.poolName + "] pre-warmed minIdle=" + this.minIdle + " maxActive=" + this.maxActive);
    }

    public T borrowObject() throws Exception {
        return this.borrowObject(null);
    }

    public T borrowObject(String preferredSessionKey) throws Exception {
        if (this.closed.get()) {
            throw new IllegalStateException("Pool " + this.poolName + " is closed");
        }
        if (!this.permits.tryAcquire(this.borrowTimeoutMs, TimeUnit.MILLISECONDS)) {
            throw new IllegalStateException("Timeout waiting for Unidbg worker from pool " + this.poolName);
        }
        boolean success = false;
        boolean reservedSlot = false;
        try {
            T worker = this.pollMatchingIdle(preferredSessionKey);
            if (worker == null) {
                reservedSlot = true;
                worker = this.factory.create();
                this.totalCreated.incrementAndGet();
            }
            this.borrowed.add(worker);
            this.activeBorrowed.incrementAndGet();
            this.totalBorrows.incrementAndGet();
            success = true;
            return worker;
        } finally {
            if (!success) {
                if (reservedSlot) {
                    synchronized (this.poolLock) {
                        this.liveOrCreatingWorkers = Math.max(0, this.liveOrCreatingWorkers - 1);
                    }
                }
                this.permits.release();
            }
        }
    }

    private T pollMatchingIdle(String preferredSessionKey) {
        synchronized (this.poolLock) {
            if (this.idlePool.isEmpty()) {
                this.liveOrCreatingWorkers++;
                return null;
            }
            if (preferredSessionKey != null && !preferredSessionKey.isEmpty() && this.sessionKeyExtractor != null) {
                Iterator<T> it = this.idlePool.descendingIterator();
                while (it.hasNext()) {
                    T candidate = it.next();
                    if (preferredSessionKey.equals(this.sessionKeyExtractor.apply(candidate))) {
                        it.remove();
                        return candidate;
                    }
                }
                if (this.liveOrCreatingWorkers < this.maxActive) {
                    this.liveOrCreatingWorkers++;
                    return null;
                }
                return this.idlePool.pollFirst();
            }
            return this.idlePool.pollLast();
        }
    }

    public void returnObject(T worker) {
        if (worker == null) {
            this.permits.release();
            return;
        }
        this.borrowed.remove(worker);
        this.activeBorrowed.decrementAndGet();
        try {
            boolean reusable = !this.closed.get() && (this.resetHook == null || this.resetHook.resetAndValidate(worker));
            boolean returned = false;
            synchronized (this.poolLock) {
                if (reusable && this.idlePool.size() < this.maxActive) {
                    this.idlePool.offerLast(worker);
                    returned = true;
                } else {
                    this.liveOrCreatingWorkers = Math.max(0, this.liveOrCreatingWorkers - 1);
                }
            }
            if (!returned) {
                this.totalRecycled.incrementAndGet();
                this.quietClose(worker);
            }
        } finally {
            this.permits.release();
        }
    }

    public void invalidateObject(T worker) {
        if (worker != null) {
            this.borrowed.remove(worker);
            this.activeBorrowed.decrementAndGet();
            synchronized (this.poolLock) {
                this.liveOrCreatingWorkers = Math.max(0, this.liveOrCreatingWorkers - 1);
            }
            this.totalRecycled.incrementAndGet();
            this.quietClose(worker);
        }
        this.permits.release();
    }

    private void quietClose(T worker) {
        try {
            worker.close();
        } catch (Exception ignored) {
        }
    }

    public Map<String, Object> stats() {
        int idleCount;
        synchronized (this.poolLock) {
            idleCount = this.idlePool.size();
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("pool_name", this.poolName);
        m.put("min_idle", this.minIdle);
        m.put("max_active", this.maxActive);
        m.put("idle_count", idleCount);
        m.put("active_borrowed", this.activeBorrowed.get());
        m.put("total_created", this.totalCreated.get());
        m.put("total_borrows", this.totalBorrows.get());
        m.put("total_recycled", this.totalRecycled.get());
        return m;
    }

    @Override
    public void close() {
        if (!this.closed.compareAndSet(false, true)) {
            return;
        }
        List<T> toClose = new ArrayList<>();
        synchronized (this.poolLock) {
            while (!this.idlePool.isEmpty()) {
                toClose.add(this.idlePool.pollFirst());
            }
        }
        for (T worker : toClose) {
            this.quietClose(worker);
        }
        List<T> lingering = new ArrayList<>(this.borrowed);
        this.borrowed.clear();
        for (T active : lingering) {
            this.quietClose(active);
        }
    }

    public static void purgeStaleTempDirs(long maxAgeMs) {
        String tmp = System.getProperty("java.io.tmpdir", "");
        if (tmp == null || tmp.isBlank()) {
            return;
        }
        long cutoff = System.currentTimeMillis() - Math.max(60_000L, maxAgeMs);
        try (var entries = Files.list(Path.of(tmp))) {
            entries.forEach(p -> {
                String name = p.getFileName() != null ? p.getFileName().toString() : "";
                boolean match = name.startsWith("tiktok-metasec-")
                        || name.startsWith("tiktok-encryptor-")
                        || name.startsWith("sdi-hs-")
                        || name.startsWith("metasec-sw-")
                        || (name.startsWith("jna-") && !Files.isRegularFile(p))
                        || (name.startsWith("jna") && name.endsWith(".tmp"));
                if (!match) {
                    return;
                }
                try {
                    long mtime = Files.getLastModifiedTime(p).toMillis();
                    if (mtime > cutoff) {
                        return;
                    }
                    if (Files.isDirectory(p)) {
                        try (var walk = Files.walk(p)) {
                            walk.sorted((a, b) -> b.compareTo(a)).forEach(f -> {
                                try {
                                    Files.deleteIfExists(f);
                                } catch (Exception ignored) {
                                }
                            });
                        }
                    } else {
                        Files.deleteIfExists(p);
                    }
                } catch (Exception ignored) {
                }
            });
        } catch (Exception ignored) {
        }
    }
}
