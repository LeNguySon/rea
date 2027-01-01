package com.ide.tiktok.metasec;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.AndroidElfLoader;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixSyscallHandler;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicLong;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

/**
 * High-48-bit per-boot ASLR ELF loader + SDK-aligned Bionic LibraryResolver for Surface 1 (S1).
 */
public final class AslrRuntimeSupport {
    private static final SecureRandom RNG = new SecureRandom();
    private static final AtomicLong LAST_MMAP_BASE = new AtomicLong(0L);
    private static final AtomicLong LAST_STACK_BASE = new AtomicLong(0L);

    private static final long MMAP_ASLR_FLOOR = 0x70_0000_0000L;
    private static final long STACK_ASLR_FLOOR = 0x78_0000_0000L;
    private static final long ASLR_SLOT_MASK = 0x0FFFL; // 4096 x 1 MiB slots = 4 GiB per region

    private AslrRuntimeSupport() {}

    public static final class AslrAndroidElfLoader extends AndroidElfLoader {
        private long stackRelocDelta;
        private UnidbgPointer customEnvironPtr;

        public AslrAndroidElfLoader(
                Emulator<AndroidFileIO> emulator,
                UnixSyscallHandler<AndroidFileIO> syscallHandler) {
            this(emulator, syscallHandler, null);
        }

        public AslrAndroidElfLoader(
                Emulator<AndroidFileIO> emulator,
                UnixSyscallHandler<AndroidFileIO> syscallHandler,
                String[] processEnvs) {
            super(emulator, syscallHandler);
            long highMmap = pickUniqueAlignedBase(MMAP_ASLR_FLOOR, LAST_MMAP_BASE);
            this.setMMapBaseAddress(highMmap);
            long highStackTop = pickUniqueAlignedBase(STACK_ASLR_FLOOR, LAST_STACK_BASE);
            relocateInitialStackToHighVa(emulator, highStackTop);
            if (processEnvs != null && processEnvs.length > 0) {
                installProcessEnviron(emulator, processEnvs);
            }
        }

        private void installProcessEnviron(Emulator<AndroidFileIO> emu, String[] processEnvs) {
            java.util.List<byte[]> entries = new java.util.ArrayList<>(processEnvs.length);
            int strBytes = 0;
            for (String raw : processEnvs) {
                if (raw == null || raw.isEmpty() || raw.indexOf('=') <= 0) {
                    continue;
                }
                byte[] utf8 = raw.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                entries.add(utf8);
                strBytes += utf8.length + 1;
            }
            if (entries.isEmpty()) {
                return;
            }
            int ptrTableBytes = (entries.size() + 1) * 8;
            int total = Math.max(0x1000, ((ptrTableBytes + strBytes + 0xFFF) & ~0xFFF));
            UnidbgPointer envRegion = this.mmap(total, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            if (envRegion == null) {
                return;
            }
            long strCursor = envRegion.peer + ptrTableBytes;
            int off = 0;
            for (int i = 0; i < entries.size(); i++) {
                byte[] b = entries.get(i);
                long slotAddr = strCursor + off;
                envRegion.setLong((long) i * 8L, slotAddr);
                envRegion.write(ptrTableBytes + off, b, 0, b.length);
                envRegion.setByte(ptrTableBytes + off + b.length, (byte) 0);
                off += b.length + 1;
            }
            envRegion.setLong((long) entries.size() * 8L, 0L);
            this.customEnvironPtr = UnidbgPointer.pointer(emu, envRegion.peer);
            try {
                Field envField = AndroidElfLoader.class.getDeclaredField("environ");
                envField.setAccessible(true);
                envField.set(this, this.customEnvironPtr);
            } catch (Throwable err) {
                System.err.println("[metasec-aslr] warn: failed setting AndroidElfLoader.environ: "
                        + err.getClass().getSimpleName() + ": " + err.getMessage());
            }
            // Update KernelArgumentBlock->envp pointed to by TPIDR_EL0[3] (offset +24 on ARM64)
            // so Bionic libc DT_INIT_ARRAY picks up our dynamic process environ automatically.
            // (DynarmicBackend does not expose UC_ARM64_REG_TPIDR_EL0 via reg_read.)
            Backend bk = this.backend;
            if (bk != null && !bk.getClass().getSimpleName().contains("Dynarmic")) {
                try {
                    long tls = bk.reg_read(Arm64Const.UC_ARM64_REG_TPIDR_EL0).longValue();
                    if (tls != 0L) {
                        long kArgs = ByteBuffer.wrap(bk.mem_read(tls + 24L, 8))
                                .order(ByteOrder.LITTLE_ENDIAN).getLong(0);
                        if (kArgs != 0L) {
                            byte[] envpAddr = ByteBuffer.allocate(8)
                                    .order(ByteOrder.LITTLE_ENDIAN).putLong(envRegion.peer).array();
                            bk.mem_write(kArgs + 16L, envpAddr);
                        }
                    }
                } catch (Throwable err) {
                    System.err.println("[metasec-aslr] warn: failed updating KernelArgumentBlock->envp: "
                            + err.getClass().getSimpleName() + ": " + err.getMessage());
                }
            }
        }

        @Override
        public com.github.unidbg.Symbol dlsym(long handle, String symbol) {
            if ("environ".equals(symbol) && this.customEnvironPtr != null) {
                return new com.github.unidbg.virtualmodule.VirtualSymbol(
                        "environ", null, this.customEnvironPtr.peer);
            }
            return super.dlsym(handle, symbol);
        }

        private void relocateInitialStackToHighVa(Emulator<AndroidFileIO> emu, long highStackTop) {
            long lowTop = Memory.STACK_BASE;
            long lowSp = this.getStackPoint();
            int size = this.getStackSize();
            if (lowSp <= 0L || lowSp >= lowTop || size <= 0) {
                return;
            }
            int used = (int) (lowTop - lowSp);
            if (used <= 0 || used > size) {
                return;
            }
            long lowBase = lowTop - size;
            long highBase = highStackTop - size;
            long delta = highStackTop - lowTop;

            Backend bk = this.backend;
            bk.mem_map(highBase, size, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            byte[] frame = bk.mem_read(lowSp, used);
            // Adjust in-stack pointer references created during initializeTLS().
            if (frame.length >= 8) {
                ByteBuffer bb = ByteBuffer.wrap(frame).order(ByteOrder.LITTLE_ENDIAN);
                for (int off = 0; off + 8 <= frame.length; off += 8) {
                    long val = bb.getLong(off);
                    if (val >= lowBase && val <= lowTop) {
                        bb.putLong(off, val + delta);
                    }
                }
            }
            bk.mem_write(highStackTop - used, frame);
            relocateTlsAndEnviron(emu, bk, lowBase, lowTop, delta);

            // Reset protected sp == 0 so setStackPoint(highStackTop) updates private AbstractLoader.stackBase.
            this.sp = 0L;
            this.setStackPoint(highStackTop);
            this.setStackPoint(highStackTop - used);
            this.stackRelocDelta = delta;

            try {
                bk.mem_unmap(lowBase, size);
            } catch (Throwable ignored) {
            }
        }

        @Override
        public UnidbgPointer allocateThreadStack(int index) {
            UnidbgPointer low = super.allocateThreadStack(index);
            if (low == null || this.stackRelocDelta == 0L) {
                return low;
            }
            return UnidbgPointer.pointer(this.emulator, low.peer + this.stackRelocDelta);
        }

        private void relocateTlsAndEnviron(
                Emulator<AndroidFileIO> emu,
                Backend bk,
                long lowBase,
                long lowTop,
                long delta) {
            try {
                Field errnoField = AndroidElfLoader.class.getDeclaredField("errno");
                errnoField.setAccessible(true);
                Object errnoObj = errnoField.get(this);
                if (errnoObj instanceof UnidbgPointer errnoPtr
                        && errnoPtr.peer >= lowBase
                        && errnoPtr.peer <= lowTop) {
                    long newErrno = errnoPtr.peer + delta;
                    long newTls = newErrno - 16L;
                    errnoField.set(this, UnidbgPointer.pointer(emu, newErrno));
                    bk.reg_write(Arm64Const.UC_ARM64_REG_TPIDR_EL0, newTls);
                }
            } catch (Throwable ignored) {
            }
            try {
                Field envField = AndroidElfLoader.class.getDeclaredField("environ");
                envField.setAccessible(true);
                Object envObj = envField.get(this);
                if (envObj instanceof UnidbgPointer envPtr
                        && envPtr.peer >= lowBase
                        && envPtr.peer <= lowTop) {
                    envField.set(this, UnidbgPointer.pointer(emu, envPtr.peer + delta));
                }
            } catch (Throwable ignored) {
            }
        }
    }

    public static final class SdkAlignedAndroidResolver extends AndroidResolver {
        private final int reportedSdk;

        public SdkAlignedAndroidResolver(int reportedSdk, String... needed) {
            super(23, needed);
            this.reportedSdk = reportedSdk;
        }

        @Override
        public int getSdk() {
            return this.reportedSdk;
        }
    }

    private static long pickUniqueAlignedBase(long floor, AtomicLong lastSlot) {
        for (int attempt = 0; attempt < 8; attempt++) {
            long slot = (RNG.nextLong() & ASLR_SLOT_MASK) + 1L;
            long candidate = floor + (slot << 20);
            long prev = lastSlot.get();
            if (candidate != prev && lastSlot.compareAndSet(prev, candidate)) {
                return candidate;
            }
        }
        long fallback = floor + ((((lastSlot.get() - floor) >> 20) + 1L) & ASLR_SLOT_MASK) + (1L << 20);
        lastSlot.set(fallback);
        return fallback;
    }
}
