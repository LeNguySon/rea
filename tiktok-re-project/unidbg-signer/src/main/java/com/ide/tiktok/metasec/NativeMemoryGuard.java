package com.ide.tiktok.metasec;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryBlock;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import unicorn.UnicornConst;

/**
 * Phase 2.2 & Phase 4.1: Native Memory Lifecycle Manager & SIGSEGV Unmapped Memory Trap Handler.
 * 1. Tracks native MemoryBlock allocations per invocation and guarantees free() on scope exit.
 * 2. Purges Dalvik VM local object references (BaseVM.deleteLocalRefs / localObjectMap) after
 *    every request to eliminate memory leaks in continuous Docker/WSL2 runtimes.
 * 3. Installs an EventMemHook for UC_HOOK_MEM_UNMAPPED (READ / WRITE / FETCH) to map a zeroed
 *    4KB recovery page if native obfuscated code probes unmapped memory, preventing JVM crashes.
 */
public final class NativeMemoryGuard implements AutoCloseable {
    private static final long PAGE_SIZE = 0x1000L;
    private static final int MAX_GUARD_PAGES_PER_WORKER = 64;
    private static Method DELETE_LOCAL_REFS_METHOD;
    private static Field LOCAL_OBJECT_MAP_FIELD;
    private static Field GLOBAL_OBJECT_MAP_FIELD;

    static {
        try {
            DELETE_LOCAL_REFS_METHOD = BaseVM.class.getDeclaredMethod("deleteLocalRefs");
            DELETE_LOCAL_REFS_METHOD.setAccessible(true);
        } catch (Throwable ignored) {
        }
        try {
            LOCAL_OBJECT_MAP_FIELD = BaseVM.class.getDeclaredField("localObjectMap");
            LOCAL_OBJECT_MAP_FIELD.setAccessible(true);
        } catch (Throwable ignored) {
        }
        try {
            GLOBAL_OBJECT_MAP_FIELD = BaseVM.class.getDeclaredField("globalObjectMap");
            GLOBAL_OBJECT_MAP_FIELD.setAccessible(true);
        } catch (Throwable ignored) {
        }
    }

    private final AndroidEmulator emulator;
    private final VM vm;
    private final List<MemoryBlock> scopedBlocks = new ArrayList<>();
    private final List<Long> mappedGuardPages = new CopyOnWriteArrayList<>();
    private final AtomicLong sigsegvRecoveryCount = new AtomicLong(0);
    private final AtomicLong memProtRecoveryCount = new AtomicLong(0);
    private final AtomicLong freedBlockCount = new AtomicLong(0);
    private final AtomicLong localRefPurgeCount = new AtomicLong(0);
    private final AtomicLong contextSnapshotSaveCount = new AtomicLong(0);
    private final AtomicLong contextSnapshotRestoreCount = new AtomicLong(0);
    private final AtomicLong memorySnapshotSaveCount = new AtomicLong(0);
    private final AtomicLong memorySnapshotRestoreCount = new AtomicLong(0);
    private long savedCpuContextHandle = 0L;
    private long goldenSegmentAddr = 0L;
    private byte[] goldenSegmentBytes = null;
    private final List<RegionSnapshot> preBootstrapSnapshots = new ArrayList<>();
    private volatile boolean probingSnapshot = false;

    private static final class RegionSnapshot {
        final long addr;
        final byte[] bytes;

        RegionSnapshot(long addr, byte[] bytes) {
            this.addr = addr;
            this.bytes = bytes;
        }
    }

    public NativeMemoryGuard(AndroidEmulator emulator, VM vm) {
        this.emulator = emulator;
        this.vm = vm;
        this.installSigsegvTrapHook();
    }

    /** Capture a Copy-on-Write (CoW) snapshot of the writable ELF64 PT_LOAD[1] (.data/.got/.bss) segment. */
    public synchronized boolean captureGoldenMemorySnapshot(long segmentAddr, int segmentSize) {
        if (segmentAddr <= 0L || segmentSize <= 0) {
            return false;
        }
        try {
            byte[] snap = this.emulator.getBackend().mem_read(segmentAddr, segmentSize);
            if (snap != null && snap.length == segmentSize) {
                this.goldenSegmentAddr = segmentAddr;
                this.goldenSegmentBytes = snap;
                this.memorySnapshotSaveCount.incrementAndGet();
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    public synchronized int capturePreBootstrapArena(List<long[]> candidateRanges) {
        this.preBootstrapSnapshots.clear();
        if (candidateRanges == null || candidateRanges.isEmpty()) {
            return 0;
        }
        Backend backend = this.emulator.getBackend();
        int totalBytes = 0;
        this.probingSnapshot = true;
        try {
            for (long[] range : candidateRanges) {
                if (range == null || range.length < 2 || range[0] <= 0L || range[1] <= 0L) {
                    continue;
                }
                long base = range[0];
                int len = (int) range[1];
                try {
                    byte[] full = backend.mem_read(base, len);
                    if (full != null && full.length == len) {
                        this.preBootstrapSnapshots.add(new RegionSnapshot(base, full));
                        totalBytes += len;
                        continue;
                    }
                } catch (Throwable ignored) {
                }
                for (long page = base; page + PAGE_SIZE <= base + len; page += PAGE_SIZE) {
                    try {
                        byte[] pBytes = backend.mem_read(page, (int) PAGE_SIZE);
                        if (pBytes != null && pBytes.length == (int) PAGE_SIZE) {
                            this.preBootstrapSnapshots.add(new RegionSnapshot(page, pBytes));
                            totalBytes += (int) PAGE_SIZE;
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
            if (totalBytes > 0) {
                this.memorySnapshotSaveCount.incrementAndGet();
            }
            return totalBytes;
        } finally {
            this.probingSnapshot = false;
        }
    }

    public synchronized long restorePreBootstrapArenaMicros() {
        if (this.preBootstrapSnapshots.isEmpty()) {
            return this.restoreGoldenMemorySnapshotMicros();
        }
        long t0 = System.nanoTime();
        Backend backend = this.emulator.getBackend();
        try {
            for (RegionSnapshot snap : this.preBootstrapSnapshots) {
                backend.mem_write(snap.addr, snap.bytes);
            }
            this.memorySnapshotRestoreCount.incrementAndGet();
            return Math.max(1L, (System.nanoTime() - t0) / 1000L);
        } catch (Throwable ignored) {
            return -1L;
        }
    }

    public boolean hasPreBootstrapArena() {
        return !this.preBootstrapSnapshots.isEmpty();
    }

    /** Fast-restore the writable ELF64 PT_LOAD[1] (.data/.got/.bss) segment in sub-millisecond time (<200us). */
    public synchronized long restoreGoldenMemorySnapshotMicros() {
        if (this.goldenSegmentAddr == 0L || this.goldenSegmentBytes == null) {
            return -1L;
        }
        long t0 = System.nanoTime();
        try {
            this.emulator.getBackend().mem_write(this.goldenSegmentAddr, this.goldenSegmentBytes);
            this.memorySnapshotRestoreCount.incrementAndGet();
            return Math.max(1L, (System.nanoTime() - t0) / 1000L);
        } catch (Throwable ignored) {
            return -1L;
        }
    }

    public boolean hasGoldenMemorySnapshot() {
        return this.goldenSegmentBytes != null && this.goldenSegmentBytes.length > 0;
    }

    public int getGoldenMemorySnapshotSize() {
        return this.goldenSegmentBytes != null ? this.goldenSegmentBytes.length : 0;
    }

    public long getMemorySnapshotSaveCount() {
        return this.memorySnapshotSaveCount.get();
    }

    public long getMemorySnapshotRestoreCount() {
        return this.memorySnapshotRestoreCount.get();
    }

    /** Capture a golden CPU register context snapshot via Backend.context_alloc() + context_save(). */
    public synchronized boolean captureGoldenCpuSnapshot() {
        try {
            Backend backend = this.emulator.getBackend();
            if (this.savedCpuContextHandle == 0L) {
                this.savedCpuContextHandle = backend.context_alloc();
            }
            if (this.savedCpuContextHandle != 0L) {
                backend.context_save(this.savedCpuContextHandle);
                this.contextSnapshotSaveCount.incrementAndGet();
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    /** Restore CPU register context from the golden snapshot via Backend.context_restore(). */
    public synchronized boolean restoreGoldenCpuSnapshot() {
        if (this.savedCpuContextHandle == 0L) {
            return false;
        }
        try {
            this.emulator.getBackend().context_restore(this.savedCpuContextHandle);
            this.contextSnapshotRestoreCount.incrementAndGet();
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public boolean hasGoldenCpuSnapshot() {
        return this.savedCpuContextHandle != 0L;
    }

    public long getContextSnapshotSaveCount() {
        return this.contextSnapshotSaveCount.get();
    }

    public long getContextSnapshotRestoreCount() {
        return this.contextSnapshotRestoreCount.get();
    }

    public long getBackendMemAllocatedBytes() {
        try {
            return this.emulator.getBackend().getMemAllocatedSize();
        } catch (Throwable ignored) {
            return -1L;
        }
    }

    public long getBackendMemResidentBytes() {
        try {
            return this.emulator.getBackend().getMemResidentSize();
        } catch (Throwable ignored) {
            return -1L;
        }
    }

    private void installSigsegvTrapHook() {
        try {
            Backend backend = this.emulator.getBackend();
            int mask = UnicornConst.UC_HOOK_MEM_READ_UNMAPPED
                    | UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED
                    | UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED
                    | UnicornConst.UC_HOOK_MEM_READ_PROT
                    | UnicornConst.UC_HOOK_MEM_WRITE_PROT
                    | UnicornConst.UC_HOOK_MEM_FETCH_PROT;
            backend.hook_add_new(new EventMemHook() {
                @Override
                public boolean hook(Backend be, long address, int size, long value, Object user, UnmappedType unmappedType) {
                    if (probingSnapshot || address < 0x10000L || address >= 0x0001_0000_0000_0000L) {
                        return false;
                    }
                    long pageAligned = address & ~(PAGE_SIZE - 1L);
                    synchronized (mappedGuardPages) {
                        if (mappedGuardPages.contains(pageAligned)) {
                            try {
                                be.mem_protect(pageAligned, PAGE_SIZE, UnicornConst.UC_PROT_ALL);
                                memProtRecoveryCount.incrementAndGet();
                                return true;
                            } catch (Throwable protErr) {
                                return false;
                            }
                        }
                        if (mappedGuardPages.size() >= MAX_GUARD_PAGES_PER_WORKER) {
                            return false;
                        }
                        try {
                            be.mem_map(pageAligned, PAGE_SIZE, UnicornConst.UC_PROT_ALL);
                            mappedGuardPages.add(pageAligned);
                            sigsegvRecoveryCount.incrementAndGet();
                            return true;
                        } catch (Throwable mapErr) {
                            try {
                                be.mem_protect(pageAligned, PAGE_SIZE, UnicornConst.UC_PROT_ALL);
                                memProtRecoveryCount.incrementAndGet();
                                return true;
                            } catch (Throwable protErr) {
                                return false;
                            }
                        }
                    }
                }

                @Override
                public void onAttach(UnHook unHook) {
                }

                @Override
                public void detach() {
                }
            }, mask, null);
        } catch (Throwable ignored) {
        }
    }

    /** Allocate a tracked native memory block that will be freed automatically at end of request scope. */
    public synchronized MemoryBlock allocateScoped(int length) {
        Memory memory = this.emulator.getMemory();
        MemoryBlock block = memory.malloc(Math.max(16, length), true);
        this.scopedBlocks.add(block);
        return block;
    }

    /** Free all request-scoped native allocations and clear JNI local object references. */
    public synchronized void cleanupAfterRequest() {
        for (int i = this.scopedBlocks.size() - 1; i >= 0; i--) {
            MemoryBlock block = this.scopedBlocks.get(i);
            try {
                block.free();
                this.freedBlockCount.incrementAndGet();
            } catch (Throwable ignored) {
            }
        }
        this.scopedBlocks.clear();
        this.purgeJniLocalRefs();
    }

    public void purgeJniLocalRefs() {
        if (this.vm == null) {
            return;
        }
        try {
            if (DELETE_LOCAL_REFS_METHOD != null && this.vm instanceof BaseVM) {
                DELETE_LOCAL_REFS_METHOD.invoke(this.vm);
                this.localRefPurgeCount.incrementAndGet();
                return;
            }
            if (LOCAL_OBJECT_MAP_FIELD != null && this.vm instanceof BaseVM) {
                Object mapObj = LOCAL_OBJECT_MAP_FIELD.get(this.vm);
                if (mapObj instanceof Map<?, ?> m) {
                    m.clear();
                    this.localRefPurgeCount.incrementAndGet();
                }
            }
        } catch (Throwable ignored) {
        }
    }

    public void removeGlobalObject(DvmObject<?> obj) {
        if (obj == null || !(this.vm instanceof BaseVM) || GLOBAL_OBJECT_MAP_FIELD == null) {
            return;
        }
        try {
            Object mapObj = GLOBAL_OBJECT_MAP_FIELD.get(this.vm);
            if (mapObj instanceof Map<?, ?> m) {
                m.remove(Integer.valueOf(obj.hashCode()));
            }
        } catch (Throwable ignored) {
        }
    }

    public int getGlobalObjectCount() {
        if (!(this.vm instanceof BaseVM) || GLOBAL_OBJECT_MAP_FIELD == null) {
            return -1;
        }
        try {
            Object mapObj = GLOBAL_OBJECT_MAP_FIELD.get(this.vm);
            if (mapObj instanceof Map<?, ?> m) {
                return m.size();
            }
        } catch (Throwable ignored) {
        }
        return -1;
    }

    public long getSigsegvRecoveryCount() {
        return this.sigsegvRecoveryCount.get();
    }

    public long getMemProtRecoveryCount() {
        return this.memProtRecoveryCount.get();
    }

    public long getFreedBlockCount() {
        return this.freedBlockCount.get();
    }

    public long getLocalRefPurgeCount() {
        return this.localRefPurgeCount.get();
    }

    @Override
    public synchronized void close() {
        this.cleanupAfterRequest();
        Backend backend = this.emulator.getBackend();
        if (this.savedCpuContextHandle != 0L) {
            try {
                backend.context_free(this.savedCpuContextHandle);
            } catch (Throwable ignored) {
            }
            this.savedCpuContextHandle = 0L;
        }
        for (Long pageAddr : this.mappedGuardPages) {
            try {
                backend.mem_unmap(pageAddr, PAGE_SIZE);
            } catch (Throwable ignored) {
            }
        }
        this.mappedGuardPages.clear();
    }
}
