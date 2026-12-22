package com.ide.tiktok.metasec;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.linux.ARM64SyscallHandler;
import com.github.unidbg.linux.file.NetLinkSocket;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.struct.TimeSpec;
import com.sun.jna.Pointer;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;
import unicorn.Arm64Const;

/**
 * Phase 4.2: Anti-Debugging & Anti-Unidbg Syscall Handler for ARM64
 * (Hardened against Dr-TSNG/NativeDetector, ezsecurity-official/Android-Emulator-Hunter, and Kanxue Anti-Unidbg):
 * 1. Overrides uname() (NR_uname = 160) to eliminate Unidbg's default "1.0.0-unidbg" release
 *    and 32-bit "armv8l" machine strings, writing authentic 64-bit "aarch64" and Android 14 GKI kernel release.
 * 2. Traps ptrace (NR_ptrace = 117 on ARM64) and always returns 0 (clean).
 * 3. Neutralizes fatal self-kill / tgkill probes so signal checks cannot crash the JVM.
 */
public final class ResilientARM64SyscallHandler extends ARM64SyscallHandler {
    private static final int UTSNAME_FIELD_LEN = 65;
    private static final int NR_READ = 63;
    private static final int NR_CLOCK_GETTIME = 113;
    private static final int NR_PRCTL = 167;
    private static final int NR_GETTIMEOFDAY = 169;
    private static final int NR_RECVFROM = 207;
    private static final short NLMSG_DONE = 3;
    private static final short NLM_F_MULTI = 2;
    private static final int PR_SET_NAME = 15;
    private static final int PR_GET_NAME = 16;
    private static final int PR_SET_NO_NEW_PRIVS = 38;
    private static final int PR_SET_THP_DISABLE = 41;
    private static final int PR_SET_VMA = 0x53564d41;
    private static final int PR_SET_PTRACER = 0x59616d61;
    private final AtomicLong ptraceInterceptCount = new AtomicLong(0);
    private final AtomicLong signalTrapCount = new AtomicLong(0);
    private final AtomicLong unameInterceptCount = new AtomicLong(0);
    private volatile DeviceProfileConfig profile;

    public ResilientARM64SyscallHandler(SvcMemory svcMemory, DeviceProfileConfig initialProfile) {
        super(svcMemory);
        this.profile = initialProfile != null ? initialProfile : DeviceProfileConfig.loadDefault();
    }

    public ResilientARM64SyscallHandler(SvcMemory svcMemory) {
        this(svcMemory, DeviceProfileConfig.loadDefault());
    }

    public void setProfile(DeviceProfileConfig updated) {
        if (updated != null) {
            this.profile = updated;
        }
    }

    @Override
    public void hook(Backend backend, int intno, int swi, Object user) {
        if (intno == 2 && swi == 0 && user instanceof Emulator<?> emulator) {
            int nr = backend.reg_read(Arm64Const.UC_ARM64_REG_X8).intValue();
            if (nr == NR_PRCTL && handleCustomPrctl(backend, emulator)) {
                return;
            }
            if ((nr == NR_READ || nr == NR_RECVFROM) && handleNetlinkRead(backend, emulator, nr)) {
                return;
            }
            if ((nr == NR_CLOCK_GETTIME || nr == NR_GETTIMEOFDAY) && handleRequestedWallClock(backend, emulator, nr)) {
                return;
            }
        }
        super.hook(backend, intno, swi, user);
    }

    private boolean handleRequestedWallClock(Backend backend, Emulator<?> emulator, int nr) {
        DeviceProfileConfig p = this.profile;
        if (p == null || p.requestTimestampMs <= 0L) {
            return false;
        }
        long ms = p.requestTimestampMs < 10_000_000_000L
                ? p.requestTimestampMs * 1000L
                : p.requestTimestampMs;
        long sec = ms / 1000L;
        long remMs = Math.max(0L, ms % 1000L);
        RegisterContext ctx = emulator.getContext();
        if (nr == NR_CLOCK_GETTIME) {
            int clkId = ctx.getIntArg(0);
            if (clkId != 0 && clkId != 5) {
                return false;
            }
            UnidbgPointer tp = ctx.getPointerArg(1);
            if (tp == null) {
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, -14);
                return true;
            }
            ByteBuffer bb = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
            bb.putLong(sec).putLong(remMs * 1_000_000L);
            tp.write(0, bb.array(), 0, 16);
            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
            return true;
        }
        if (nr == NR_GETTIMEOFDAY) {
            UnidbgPointer tv = ctx.getPointerArg(0);
            if (tv != null) {
                ByteBuffer bb = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
                bb.putLong(sec).putLong(remMs * 1_000L);
                tv.write(0, bb.array(), 0, 16);
            }
            UnidbgPointer tz = ctx.getPointerArg(1);
            if (tz != null) {
                tz.write(0, new byte[8], 0, 8);
            }
            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
            return true;
        }
        return false;
    }

    private boolean handleNetlinkRead(Backend backend, Emulator<?> emulator, int nr) {
        RegisterContext ctx = emulator.getContext();
        int fd = ctx.getIntArg(0);
        NewFileIO file = this.fdMap.get(fd);
        if (!(file instanceof NetLinkSocket nls)) {
            return false;
        }
        UnidbgPointer buf = ctx.getPointerArg(1);
        int count = ctx.getIntArg(2);
        try {
            int ret = nr == NR_RECVFROM
                    ? nls.recvfrom(backend, buf, count, ctx.getIntArg(3), ctx.getPointerArg(4), ctx.getPointerArg(5))
                    : nls.read(backend, buf, count);
            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, ret);
            return true;
        } catch (UnsupportedOperationException uoe) {
            int ret = 0;
            if (buf != null && count >= 16) {
                int pid = this.profile != null ? this.profile.effectivePid() : 14820;
                ByteBuffer bb = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
                bb.putInt(16);
                bb.putShort(NLMSG_DONE);
                bb.putShort(NLM_F_MULTI);
                bb.putInt(0);
                bb.putInt(pid);
                buf.write(0, bb.array(), 0, 16);
                ret = 16;
            }
            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, ret);
            return true;
        }
    }

    private boolean handleCustomPrctl(Backend backend, Emulator<?> emulator) {
        int option = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).intValue();
        if (option == PR_SET_NAME
                || option == PR_SET_NO_NEW_PRIVS
                || option == PR_SET_THP_DISABLE
                || option == PR_SET_VMA
                || option == PR_SET_PTRACER) {
            return false;
        }
        if (option == PR_GET_NAME) {
            UnidbgPointer namePtr = emulator.getContext().getPointerArg(1);
            if (namePtr != null) {
                byte[] nameBuf = new byte[16];
                String raw = this.profile != null && this.profile.packageName != null && !this.profile.packageName.isEmpty()
                        ? this.profile.packageName
                        : "main";
                byte[] utf8 = raw.getBytes(StandardCharsets.UTF_8);
                int len = Math.min(utf8.length, 15);
                System.arraycopy(utf8, 0, nameBuf, 0, len);
                namePtr.write(0, nameBuf, 0, nameBuf.length);
            }
        }
        backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
        return true;
    }

    @Override
    protected int uname(Emulator<?> emulator) {
        RegisterContext ctx = emulator.getContext();
        UnidbgPointer buf = ctx.getPointerArg(0);
        if (buf == null) {
            return -1;
        }
        DeviceProfileConfig p = this.profile != null ? this.profile : DeviceProfileConfig.loadDefault();
        writeUtsField(buf, 0, "Linux");
        writeUtsField(buf, 1, "localhost");
        writeUtsField(buf, 2, p.kernelVersion != null && !p.kernelVersion.isEmpty()
                ? p.kernelVersion
                : "6.1.57-android14-11-g8d713f9e-ab11428910");
        writeUtsField(buf, 3, "#1 SMP PREEMPT " + p.securityPatch + " UTC 2024");
        writeUtsField(buf, 4, p.cpuArch != null && !p.cpuArch.isEmpty() ? p.cpuArch : "aarch64");
        writeUtsField(buf, 5, "localdomain");
        this.unameInterceptCount.incrementAndGet();
        return 0;
    }

    private static void writeUtsField(Pointer base, int fieldIndex, String value) {
        byte[] raw = new byte[UTSNAME_FIELD_LEN];
        Arrays.fill(raw, (byte) 0);
        byte[] strBytes = (value == null ? "" : value).getBytes(StandardCharsets.UTF_8);
        System.arraycopy(strBytes, 0, raw, 0, Math.min(strBytes.length, UTSNAME_FIELD_LEN - 1));
        base.write((long) fieldIndex * UTSNAME_FIELD_LEN, raw, 0, UTSNAME_FIELD_LEN);
    }

    @Override
    protected long ptrace(Emulator<?> emulator) {
        this.ptraceInterceptCount.incrementAndGet();
        return 0L;
    }

    @Override
    protected int tgkill(Emulator<?> emulator) {
        this.signalTrapCount.incrementAndGet();
        return 0;
    }

    @Override
    protected int kill(Emulator<?> emulator) {
        this.signalTrapCount.incrementAndGet();
        return 0;
    }

    @Override
    protected int nanosleep(Emulator<?> emulator) {
        UnidbgPointer req = emulator.getContext().getPointerArg(0);
        if (req == null) {
            return -1;
        }
        TimeSpec ts = TimeSpec.createTimeSpec(emulator, req);
        if (ts.toMillis() <= 0L) {
            return 0;
        }
        return super.nanosleep(emulator);
    }

    @Override
    protected int futex(Emulator<?> emulator) {
        RegisterContext ctx = emulator.getContext();
        UnidbgPointer uaddr = ctx.getPointerArg(0);
        int op = ctx.getIntArg(1);
        int val = ctx.getIntArg(2);
        int cmd = op & 0x7f;
        if (cmd == 0 && uaddr != null && uaddr.getInt(0) == val) {
            UnidbgPointer timeoutPtr = ctx.getPointerArg(3);
            if (timeoutPtr != null) {
                TimeSpec ts = TimeSpec.createTimeSpec(emulator, timeoutPtr);
                if (ts.toMillis() <= 0L) {
                    return -110;
                }
            }
        }
        return super.futex(emulator);
    }

    public long getPtraceInterceptCount() {
        return this.ptraceInterceptCount.get();
    }

    public long getSignalTrapCount() {
        return this.signalTrapCount.get();
    }

    public long getUnameInterceptCount() {
        return this.unameInterceptCount.get();
    }
}
