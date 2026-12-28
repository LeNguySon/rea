package com.ide.tiktok.metasec.jni;

import com.github.unidbg.linux.android.dvm.DvmObject;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import java.nio.file.Path;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

public final class JniMockContext {
    private static final long PROCESS_START_WALL_MS = Long.getLong("metasec.processStartWallMs", System.currentTimeMillis());
    private static final long PROCESS_START_NANO = System.nanoTime();

    public record HttpRelayResponse(int statusCode, byte[] body) {}

    @FunctionalInterface
    public interface HttpRelayCallback {
        HttpRelayResponse post(String url, byte[] body, String requestTag);
    }

    private final Supplier<DeviceProfileConfig> profileSupplier;
    private final Path workDir;
    private final Supplier<DvmObject<?>> appContextSupplier;
    private final Map<String, String> prefStore;
    private final AtomicLong sessionHandle;
    private final AtomicLong threadTimeCalls = new AtomicLong(0L);
    private final AtomicLong threadNameSeq = new AtomicLong(0L);
    private final AtomicLong threadStackSeq = new AtomicLong(0L);
    private final AtomicLong maxBootMs = new AtomicLong(0L);
    private final AtomicLong minElapsedNanos = new AtomicLong(0L);
    private final Map<Object, Long> artMethodPtrs = Collections.synchronizedMap(new IdentityHashMap<>());
    private final HttpRelayCallback httpRelayCallback;

    public JniMockContext(
            Supplier<DeviceProfileConfig> profileSupplier,
            Path workDir,
            Supplier<DvmObject<?>> appContextSupplier,
            Map<String, String> prefStore,
            AtomicLong sessionHandle
    ) {
        this(profileSupplier, workDir, appContextSupplier, prefStore, sessionHandle, null);
    }

    public JniMockContext(
            Supplier<DeviceProfileConfig> profileSupplier,
            Path workDir,
            Supplier<DvmObject<?>> appContextSupplier,
            Map<String, String> prefStore,
            AtomicLong sessionHandle,
            HttpRelayCallback httpRelayCallback
    ) {
        this.profileSupplier = profileSupplier;
        this.workDir = workDir;
        this.appContextSupplier = appContextSupplier;
        this.prefStore = prefStore;
        this.sessionHandle = sessionHandle;
        this.httpRelayCallback = httpRelayCallback;
    }

    public DeviceProfileConfig profile() {
        return this.profileSupplier.get();
    }

    public Path workDir() {
        return this.workDir;
    }

    public DvmObject<?> appContext() {
        return this.appContextSupplier != null ? this.appContextSupplier.get() : null;
    }

    public Map<String, String> prefStore() {
        return this.prefStore;
    }

    public AtomicLong sessionHandle() {
        return this.sessionHandle;
    }

    public static long processStartWallMs() {
        return PROCESS_START_WALL_MS;
    }

    public HttpRelayCallback httpRelayCallback() {
        return this.httpRelayCallback;
    }

    public void recordArtMethodPtr(Object dvmMethod, long artPtr) {
        if (dvmMethod != null && artPtr != 0L) {
            this.artMethodPtrs.put(dvmMethod, artPtr);
        }
    }

    public long lookupArtMethodPtr(Object dvmMethod) {
        if (dvmMethod == null) {
            return 0L;
        }
        Long ptr = this.artMethodPtrs.get(dvmMethod);
        return ptr != null ? ptr : 0L;
    }

    public static long rawMonotonicElapsedNanos(DeviceProfileConfig p) {
        long bootMs = p != null ? p.effectiveBootUptimeMs() : 1_845_200L;
        long deltaNs = Math.max(0L, System.nanoTime() - PROCESS_START_NANO);
        return (bootMs * 1_000_000L) + deltaNs;
    }

    public long currentTimeMillis() {
        DeviceProfileConfig p = this.profile();
        if (p != null && p.requestTimestampMs > 0L) {
            return p.requestTimestampMs < 10_000_000_000L
                    ? p.requestTimestampMs * 1000L
                    : p.requestTimestampMs;
        }
        return System.currentTimeMillis();
    }

    public long currentThreadTimeMillis() {
        long calls = this.threadTimeCalls.incrementAndGet();
        DeviceProfileConfig p = this.profile();
        long base = p != null ? p.effectiveThreadTimeBaseMs() : 18L;
        return base + calls * 2L;
    }

    public long nextThreadNameSeq() {
        return this.threadNameSeq.incrementAndGet();
    }

    public long nextThreadStackSeq() {
        return this.threadStackSeq.incrementAndGet();
    }

    public long elapsedRealtimeMillis() {
        return elapsedRealtimeNanos() / 1_000_000L;
    }

    public long elapsedRealtimeNanos() {
        DeviceProfileConfig p = this.profile();
        long profBootMs = p != null ? p.effectiveBootUptimeMs() : 1_845_200L;
        long bootMs = this.maxBootMs.accumulateAndGet(profBootMs, Math::max);
        long deltaNs = Math.max(0L, System.nanoTime() - PROCESS_START_NANO);
        long raw = (bootMs * 1_000_000L) + deltaNs;
        return this.minElapsedNanos.accumulateAndGet(raw, (prev, next) -> Math.max(prev + 1L, next));
    }

    public long processStartElapsedRealtimeMillis() {
        DeviceProfileConfig p = this.profile();
        long procMs = p != null ? p.effectiveProcessStartMs() : 12_450L;
        return Math.min(procMs, this.elapsedRealtimeMillis() - 500L);
    }
}
