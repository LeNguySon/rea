package com.ide.tiktok.metasec;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.ARM64SyscallHandler;
import com.github.unidbg.linux.file.NetLinkSocket;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.struct.TimeSpec;
import com.ide.tiktok.metasec.jni.JniMockContext;
import com.sun.jna.Pointer;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import unicorn.Arm64Const;

public final class ResilientARM64SyscallHandler extends ARM64SyscallHandler {
    private static final Pattern PROC_FD_PATTERN = Pattern.compile("^/proc/(?:self|\\d+)/fd/(\\d+)$");
    private static final int UTSNAME_FIELD_LEN = 65;
    private static final int NR_IOCTL = 29;
    private static final int NR_STATFS = 43;
    private static final int EBADF = 9;
    private static final int ENOTTY = 25;
    private static final int ENOSYS = 38;
    private static final long IOCTL_TCGETS = 0x5401L;
    private static final long IOCTL_TIOCGWINSZ = 0x5413L;
    private static final long IOCTL_FIONREAD = 0x541BL;
    private static final long IOCTL_FIONBIO = 0x5421L;
    private static final int NR_FSTATFS = 44;
    private static final int NR_READ = 63;
    private static final int NR_READLINKAT = 78;
    private static final int NR_CLOCK_GETTIME = 113;
    private static final int NR_PRCTL = 167;
    private static final int NR_GETTIMEOFDAY = 169;
    private static final int NR_GETPID = 172;
    private static final int NR_GETPPID = 173;
    private static final int NR_GETUID = 174;
    private static final int NR_GETEUID = 175;
    private static final int NR_GETGID = 176;
    private static final int NR_GETEGID = 177;
    private static final int NR_GETTID = 178;
    private static final int NR_SYSINFO = 179;
    private static final int NR_RECVFROM = 207;
    private static final int NR_PROCESS_VM_READV = 270;
    private static final int NR_GETRANDOM = 278;

    private static final short NLMSG_DONE = 3;
    private static final short NLM_F_MULTI = 2;
    private static final int PR_GET_DUMPABLE = 3;
    private static final int PR_SET_NAME = 15;
    private static final int PR_GET_NAME = 16;
    private static final int PR_GET_SECCOMP = 21;
    private static final int PR_SET_NO_NEW_PRIVS = 38;
    private static final int PR_GET_NO_NEW_PRIVS = 39;
    private static final int PR_SET_THP_DISABLE = 41;
    private static final int PR_SET_VMA = 0x53564d41;
    private static final int PR_SET_PTRACER = 0x59616d61;
    private static final DateTimeFormatter KERNEL_DATE_FMT =
            DateTimeFormatter.ofPattern("EEE MMM dd HH:mm:ss 'UTC' yyyy", Locale.US).withZone(ZoneOffset.UTC);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final AtomicLong ptraceInterceptCount = new AtomicLong(0);
    private final AtomicLong signalTrapCount = new AtomicLong(0);
    private final AtomicLong unameInterceptCount = new AtomicLong(0);
    private final Map<Integer, AtomicLong> unhandledSyscallCounts = new ConcurrentHashMap<>();
    private final ThreadLocal<Integer> lastUnknownSyscallNr = new ThreadLocal<>();
    private final AtomicLong minMonotonicNs = new AtomicLong(0L);
    private final AtomicLong wallClockSeq = new AtomicLong(0L);
    private final AtomicLong cputimeSeqNs = new AtomicLong(0L);
    private final AtomicBoolean tracemeCalled = new AtomicBoolean(false);
    private final Map<Integer, String> threadNames = new ConcurrentHashMap<>();
    private volatile long requestJitterUs = 0L;
    private volatile DeviceProfileConfig profile;
    private volatile UnidbgAuditTraceLogger auditLogger;

    public ResilientARM64SyscallHandler(SvcMemory svcMemory, DeviceProfileConfig initialProfile) {
        super(svcMemory);
        this.profile = initialProfile != null ? initialProfile : DeviceProfileConfig.loadDefault();
        this.randomizeRequestEntropy();
    }

    public ResilientARM64SyscallHandler(SvcMemory svcMemory) {
        this(svcMemory, DeviceProfileConfig.loadDefault());
    }

    public void setAuditLogger(UnidbgAuditTraceLogger logger) {
        this.auditLogger = logger;
    }

    public void setProfile(DeviceProfileConfig updated) {
        if (updated != null) {
            this.profile = updated;
        }
    }

    public void randomizeRequestEntropy() {
        this.requestJitterUs = Math.floorMod(SECURE_RANDOM.nextInt(), 500_000);
    }

    public void resetSessionState() {
        this.tracemeCalled.set(false);
        this.threadNames.clear();
        this.cputimeSeqNs.set(0L);
        this.wallClockSeq.set(0L);
        this.minMonotonicNs.set(0L);
        this.randomizeRequestEntropy();
    }

    public long currentMonotonicNanos() {
        long raw = JniMockContext.rawMonotonicElapsedNanos(this.profile);
        return this.minMonotonicNs.accumulateAndGet(raw, Math::max);
    }

    @Override
    public void hook(Backend backend, int intno, int swi, Object user) {
        if (intno == 2 && swi == 0 && user instanceof Emulator<?> emulator) {
            int nr = backend.reg_read(Arm64Const.UC_ARM64_REG_X8).intValue();
            if (handleDirectSyscall(backend, emulator, nr)) {
                return;
            }
            this.lastUnknownSyscallNr.remove();
            try {
                super.hook(backend, intno, swi, user);
                Integer already = this.lastUnknownSyscallNr.get();
                long ret = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                if (ret == -ENOSYS && !Integer.valueOf(nr).equals(already)) {
                    recordUnhandledSyscall(nr, "ENOSYS");
                }
            } catch (UnsupportedOperationException uoe) {
                recordUnhandledSyscall(nr, uoe.getMessage());
                emulator.getMemory().setErrno(ENOSYS);
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, -ENOSYS);
            } finally {
                this.lastUnknownSyscallNr.remove();
            }
            return;
        }
        super.hook(backend, intno, swi, user);
    }

    @Override
    protected boolean handleUnknownSyscall(Emulator<?> emulator, int nr) {
        this.lastUnknownSyscallNr.set(nr);
        recordUnhandledSyscall(nr, "ENOSYS");
        emulator.getMemory().setErrno(ENOSYS);
        emulator.getBackend().reg_write(Arm64Const.UC_ARM64_REG_X0, -ENOSYS);
        return true;
    }

    private void recordUnhandledSyscall(int nr, String detail) {
        this.unhandledSyscallCounts.computeIfAbsent(nr, k -> new AtomicLong(0)).incrementAndGet();
        UnidbgAuditTraceLogger log = this.auditLogger;
        if (log != null) {
            Map<String, Object> fields = new java.util.LinkedHashMap<>();
            fields.put("nr", nr);
            fields.put("ret", -ENOSYS);
            fields.put("errno", "ENOSYS");
            if (detail != null && !detail.isEmpty()) {
                fields.put("detail", detail);
            }
            log.emitSyscall("unhandled_syscall", fields);
        }
    }

    public Map<Integer, Long> getUnhandledSyscallCounts() {
        Map<Integer, Long> out = new java.util.LinkedHashMap<>();
        for (Map.Entry<Integer, AtomicLong> e : this.unhandledSyscallCounts.entrySet()) {
            out.put(e.getKey(), e.getValue().get());
        }
        return out;
    }

    private boolean handleDirectSyscall(Backend backend, Emulator<?> emulator, int nr) {
        return switch (nr) {
            case NR_IOCTL -> handleIoctl(backend, emulator);
            case NR_STATFS, NR_FSTATFS -> handleStatFsSyscall(backend, emulator, nr);
            case NR_PRCTL -> handleCustomPrctl(backend, emulator);
            case NR_READ, NR_RECVFROM -> handleNetlinkRead(backend, emulator, nr);
            case NR_CLOCK_GETTIME, NR_GETTIMEOFDAY -> handleClockSyscall(backend, emulator, nr);
            case NR_READLINKAT -> handleReadlinkAt(backend, emulator);
            case NR_SYSINFO -> handleSysinfo(backend, emulator);
            case NR_PROCESS_VM_READV -> handleProcessVmReadv(backend, emulator);
            case NR_GETRANDOM -> handleGetRandom(backend, emulator);
            case NR_GETPID, NR_GETTID -> writeIntRet(backend, currentProfile().effectivePid());
            case NR_GETPPID -> writeIntRet(backend, currentProfile().effectiveZygotePpid());
            case NR_GETUID, NR_GETEUID, NR_GETGID, NR_GETEGID -> writeIntRet(backend, currentProfile().effectiveUid());
            default -> false;
        };
    }

    private static boolean writeIntRet(Backend backend, int val) {
        backend.reg_write(Arm64Const.UC_ARM64_REG_X0, val);
        return true;
    }

    private boolean handleIoctl(Backend backend, Emulator<?> emulator) {
        RegisterContext ctx = emulator.getContext();
        int fd = ctx.getIntArg(0);
        long req = ctx.getLongArg(1) & 0xFFFFFFFFL;
        NewFileIO file = this.fdMap.get(fd);
        if (file == null) {
            emulator.getMemory().setErrno(EBADF);
            return writeIntRet(backend, -EBADF);
        }
        if (req == IOCTL_FIONBIO) {
            return writeIntRet(backend, 0);
        }
        if (req == IOCTL_TCGETS || req == IOCTL_TIOCGWINSZ) {
            emulator.getMemory().setErrno(ENOTTY);
            return writeIntRet(backend, -ENOTTY);
        }
        try {
            int ret = file.ioctl(emulator, req, ctx.getLongArg(2));
            if (ret == -1) {
                emulator.getMemory().setErrno(ENOTTY);
                return writeIntRet(backend, -ENOTTY);
            }
            return writeIntRet(backend, ret);
        } catch (UnsupportedOperationException uoe) {
            emulator.getMemory().setErrno(ENOTTY);
            if (req != IOCTL_FIONREAD) {
                UnidbgAuditTraceLogger log = this.auditLogger;
                if (log != null) {
                    log.emitSyscall("ioctl", Map.of("fd", fd, "req", "0x" + Long.toHexString(req), "ret", -ENOTTY));
                }
            }
            return writeIntRet(backend, -ENOTTY);
        }
    }

    private DeviceProfileConfig currentProfile() {
        DeviceProfileConfig p = this.profile;
        return p != null ? p : DeviceProfileConfig.loadDefault();
    }

    private boolean handleClockSyscall(Backend backend, Emulator<?> emulator, int nr) {
        DeviceProfileConfig p = currentProfile();
        RegisterContext ctx = emulator.getContext();
        if (nr == NR_CLOCK_GETTIME) {
            int clkId = ctx.getIntArg(0);
            UnidbgPointer tp = ctx.getPointerArg(1);
            if (tp == null) {
                return writeIntRet(backend, -14);
            }
            if (clkId == 1 || clkId == 4 || clkId == 6 || clkId == 7) {
                long monoNs = currentMonotonicNanos();
                return writeTimeSpecNs(backend, tp, monoNs / 1_000_000_000L, monoNs % 1_000_000_000L);
            }
            if (clkId == 2 || clkId == 3) {
                long jitterNs = 80_000L + SECURE_RANDOM.nextInt(90_000);
                long cpuNs = p.effectiveThreadTimeBaseMs() * 1_000_000L
                        + cputimeSeqNs.addAndGet(jitterNs);
                return writeTimeSpecNs(backend, tp, cpuNs / 1_000_000_000L, cpuNs % 1_000_000_000L);
            }
            if (clkId == 0 || clkId == 5) {
                long[] secUs = resolveWallSecAndMicros(p);
                UnidbgAuditTraceLogger log = this.auditLogger;
                if (log != null) {
                    log.emitSyscall("clock_gettime", Map.of("clk_id", clkId, "emu_epoch_sec", secUs[0]));
                }
                return writeTimeSpecNs(backend, tp, secUs[0], secUs[1] * 1_000L);
            }
            return false;
        }
        if (nr == NR_GETTIMEOFDAY) {
            UnidbgPointer tv = ctx.getPointerArg(0);
            if (tv != null) {
                long[] secUs = resolveWallSecAndMicros(p);
                UnidbgAuditTraceLogger log = this.auditLogger;
                if (log != null) {
                    log.emitSyscall("gettimeofday", Map.of("emu_epoch_sec", secUs[0]));
                }
                ByteBuffer bb = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
                bb.putLong(secUs[0]).putLong(secUs[1]);
                tv.write(0, bb.array(), 0, 16);
            }
            UnidbgPointer tz = ctx.getPointerArg(1);
            if (tz != null) {
                tz.write(0, new byte[8], 0, 8);
            }
            return writeIntRet(backend, 0);
        }
        return false;
    }

    private long[] resolveWallSecAndMicros(DeviceProfileConfig p) {
        long ms = p.requestTimestampMs > 0L
                ? (p.requestTimestampMs < 10_000_000_000L ? p.requestTimestampMs * 1000L : p.requestTimestampMs)
                : System.currentTimeMillis();
        long baseUs = (ms * 1_000L) + this.requestJitterUs;
        long deltaUs = 11L + SECURE_RANDOM.nextInt(29);
        long totalUs = baseUs + wallClockSeq.addAndGet(deltaUs);
        long sec = totalUs / 1_000_000L;
        long remUs = totalUs % 1_000_000L;
        return new long[] { sec, remUs };
    }

    private static boolean writeTimeSpecNs(Backend backend, UnidbgPointer tp, long sec, long nsec) {
        ByteBuffer bb = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        bb.putLong(sec).putLong(nsec);
        tp.write(0, bb.array(), 0, 16);
        return writeIntRet(backend, 0);
    }

    private boolean handleReadlinkAt(Backend backend, Emulator<?> emulator) {
        RegisterContext ctx = emulator.getContext();
        UnidbgPointer pathPtr = ctx.getPointerArg(1);
        UnidbgPointer buf = ctx.getPointerArg(2);
        int bufSiz = ctx.getIntArg(3);
        if (pathPtr == null || buf == null || bufSiz <= 0) {
            return false;
        }
        String path = pathPtr.getString(0);
        if (path == null) {
            return false;
        }
        String target = null;
        if (path.matches("^/proc/(?:self|\\d+)/exe$")) {
            target = "/system/bin/app_process64";
        } else {
            Matcher fdMatch = PROC_FD_PATTERN.matcher(path);
            if (fdMatch.matches()) {
                try {
                    int fd = Integer.parseInt(fdMatch.group(1));
                    target = resolveProcFdReadlinkTarget(fd);
                } catch (NumberFormatException ignored) {
                    target = null;
                }
            }
        }
        if (target == null) {
            return false;
        }
        byte[] bytes = target.getBytes(StandardCharsets.UTF_8);
        int n = Math.min(bytes.length, bufSiz);
        buf.write(0, Arrays.copyOf(bytes, n), 0, n);
        return writeIntRet(backend, n);
    }

    private String resolveProcFdReadlinkTarget(int fd) {
        AndroidFileIO io = this.fdMap.get(fd);
        if (io == null) {
            return (fd >= 0 && fd <= 2) ? "/dev/null" : null;
        }
        String rawPath;
        try {
            rawPath = io.getPath();
        } catch (AbstractMethodError | UnsupportedOperationException ignored) {
            rawPath = io.toString();
        }
        if (rawPath == null || rawPath.isBlank()) {
            return (fd >= 0 && fd <= 2) ? "/dev/null" : null;
        }
        String norm = rawPath.replace('\\', '/');
        DeviceProfileConfig p = currentProfile();
        if (norm.endsWith("/libmetasec_ov.so")) {
            return p.androidApkDir() + "/lib/arm64/libmetasec_ov.so";
        }
        if (norm.endsWith("/libc++_shared.so")) {
            return p.androidApkDir() + "/lib/arm64/libc++_shared.so";
        }
        if (norm.endsWith("/base.apk")) {
            return p.androidBaseApkPath();
        }
        if (norm.startsWith("/")) {
            return norm;
        }
        return (fd >= 0 && fd <= 2) ? "/dev/null" : null;
    }

    private boolean handleStatFsSyscall(Backend backend, Emulator<?> emulator, int nr) {
        RegisterContext ctx = emulator.getContext();
        UnidbgPointer buf = ctx.getPointerArg(1);
        if (buf == null) {
            return writeIntRet(backend, -14);
        }
        String path = "";
        if (nr == NR_STATFS) {
            UnidbgPointer pathPtr = ctx.getPointerArg(0);
            path = pathPtr != null ? pathPtr.getString(0) : "";
        }
        boolean roPart = path != null && (path.startsWith("/system") || path.startsWith("/vendor") || path.startsWith("/product"));
        DeviceProfileConfig p = currentProfile();
        long bSize = 4096L;
        long totalBytes = roPart ? 6_442_450_944L : p.effectiveStorageTotalBytes();
        long blocks = totalBytes / bSize;
        long availBlocks = roPart ? 0L : (p.effectiveStorageAvailBytes() / bSize);
        ByteBuffer bb = ByteBuffer.allocate(120).order(ByteOrder.LITTLE_ENDIAN);
        bb.putLong(0, roPart ? 0xE0F5E1E2L : 0xF2F52010L);
        bb.putLong(8, bSize);
        bb.putLong(16, blocks);
        bb.putLong(24, availBlocks);
        bb.putLong(32, availBlocks);
        bb.putLong(40, Math.max(65_536L, blocks / 4L));
        bb.putLong(48, Math.max(32_768L, availBlocks / 4L));
        bb.putLong(64, 255L);
        bb.putLong(72, bSize);
        buf.write(0, bb.array(), 0, 120);
        return writeIntRet(backend, 0);
    }

    private boolean handleSysinfo(Backend backend, Emulator<?> emulator) {
        UnidbgPointer infoPtr = emulator.getContext().getPointerArg(0);
        if (infoPtr == null) {
            return writeIntRet(backend, -14);
        }
        DeviceProfileConfig p = currentProfile();
        long totalKb = p.effectiveRamTotalKb();
        long freeKb = Math.max(512_000L, totalKb / 6L);
        long buffersKb = Math.max(32_000L, totalKb / 80L);
        long uptimeSec = Math.max(1L, currentMonotonicNanos() / 1_000_000_000L);
        int pid = p.effectivePid();
        ByteBuffer bb = ByteBuffer.allocate(112).order(ByteOrder.LITTLE_ENDIAN);
        bb.putLong(0, uptimeSec);
        bb.putLong(8, 22_000L + (pid % 9_000L));
        bb.putLong(16, 19_000L + (pid % 7_000L));
        bb.putLong(24, 16_000L + (pid % 5_000L));
        bb.putLong(32, totalKb);
        bb.putLong(40, freeKb);
        bb.putLong(48, Math.max(16_384L, totalKb / 128L));
        bb.putLong(56, buffersKb);
        bb.putShort(80, (short) (220 + (pid % 90)));
        bb.putInt(104, 1024);
        infoPtr.write(0, bb.array(), 0, 112);
        return writeIntRet(backend, 0);
    }

    private boolean handleProcessVmReadv(Backend backend, Emulator<?> emulator) {
        RegisterContext ctx = emulator.getContext();
        int pid = ctx.getIntArg(0);
        UnidbgPointer localIov = ctx.getPointerArg(1);
        int liovcnt = ctx.getIntArg(2);
        UnidbgPointer remoteIov = ctx.getPointerArg(3);
        int riovcnt = ctx.getIntArg(4);
        if (pid != 0 && pid != currentProfile().effectivePid() && pid != emulator.getPid()) {
            return writeIntRet(backend, -1);
        }
        if (localIov == null || remoteIov == null || liovcnt <= 0 || riovcnt <= 0 || liovcnt > 128 || riovcnt > 128) {
            return writeIntRet(backend, -22);
        }
        int totalCopied = 0;
        int lIdx = 0;
        int lOff = 0;
        for (int rIdx = 0; rIdx < riovcnt && lIdx < liovcnt; rIdx++) {
            long rBase = remoteIov.getLong((long) rIdx * 16L);
            long rLen = remoteIov.getLong((long) rIdx * 16L + 8L);
            if (rLen <= 0L) {
                continue;
            }
            if (rLen > 16L * 1024L * 1024L) {
                return writeIntRet(backend, -22);
            }
            byte[] src;
            try {
                src = backend.mem_read(rBase, rLen);
            } catch (Throwable unmapped) {
                return writeIntRet(backend, totalCopied > 0 ? totalCopied : -14);
            }
            int sOff = 0;
            while (sOff < src.length && lIdx < liovcnt) {
                long lBase = localIov.getLong((long) lIdx * 16L);
                long lLen = localIov.getLong((long) lIdx * 16L + 8L);
                int avail = (int) Math.max(0L, lLen - lOff);
                if (avail <= 0) {
                    lIdx++;
                    lOff = 0;
                    continue;
                }
                int chunk = Math.min(avail, src.length - sOff);
                try {
                    backend.mem_write(lBase + lOff, Arrays.copyOfRange(src, sOff, sOff + chunk));
                } catch (Throwable writeErr) {
                    return writeIntRet(backend, totalCopied > 0 ? totalCopied : -14);
                }
                totalCopied += chunk;
                sOff += chunk;
                lOff += chunk;
                if (lOff >= lLen) {
                    lIdx++;
                    lOff = 0;
                }
            }
        }
        return writeIntRet(backend, totalCopied);
    }

    private boolean handleGetRandom(Backend backend, Emulator<?> emulator) {
        RegisterContext ctx = emulator.getContext();
        UnidbgPointer buf = ctx.getPointerArg(0);
        int len = ctx.getIntArg(1);
        if (buf == null) {
            return writeIntRet(backend, -14);
        }
        if (len <= 0) {
            return writeIntRet(backend, 0);
        }
        int bounded = Math.min(len, 4096);
        byte[] rnd = new byte[bounded];
        SECURE_RANDOM.nextBytes(rnd);
        buf.write(0, rnd, 0, bounded);
        return writeIntRet(backend, bounded);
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
            return writeIntRet(backend, ret);
        } catch (UnsupportedOperationException uoe) {
            int ret = 0;
            if (buf != null && count >= 16) {
                int pid = currentProfile().effectivePid();
                ByteBuffer bb = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
                bb.putInt(16);
                bb.putShort(NLMSG_DONE);
                bb.putShort(NLM_F_MULTI);
                bb.putInt(0);
                bb.putInt(pid);
                buf.write(0, bb.array(), 0, 16);
                ret = 16;
            }
            return writeIntRet(backend, ret);
        }
    }

    private boolean handleCustomPrctl(Backend backend, Emulator<?> emulator) {
        int option = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).intValue();
        int tid = currentProfile().effectivePid();
        if (option == PR_SET_NO_NEW_PRIVS || option == PR_SET_THP_DISABLE || option == PR_SET_VMA || option == PR_SET_PTRACER) {
            return writeIntRet(backend, 0);
        }
        if (option == PR_GET_SECCOMP) {
            return writeIntRet(backend, 2);
        }
        if (option == PR_GET_DUMPABLE) {
            return writeIntRet(backend, 0);
        }
        if (option == PR_GET_NO_NEW_PRIVS) {
            return writeIntRet(backend, 1);
        }
        if (option == PR_SET_NAME) {
            UnidbgPointer namePtr = emulator.getContext().getPointerArg(1);
            if (namePtr != null) {
                String nm = namePtr.getString(0);
                if (nm != null && !nm.isEmpty()) {
                    threadNames.put(tid, nm.length() > 15 ? nm.substring(0, 15) : nm);
                }
            }
            return writeIntRet(backend, 0);
        }
        if (option == PR_GET_NAME) {
            UnidbgPointer namePtr = emulator.getContext().getPointerArg(1);
            if (namePtr != null) {
                byte[] nameBuf = new byte[16];
                String raw = threadNames.getOrDefault(tid, currentProfile().packageName);
                byte[] utf8 = raw.getBytes(StandardCharsets.UTF_8);
                System.arraycopy(utf8, 0, nameBuf, 0, Math.min(utf8.length, 15));
                namePtr.write(0, nameBuf, 0, nameBuf.length);
            }
            return writeIntRet(backend, 0);
        }
        return false;
    }

    @Override
    protected int uname(Emulator<?> emulator) {
        RegisterContext ctx = emulator.getContext();
        UnidbgPointer buf = ctx.getPointerArg(0);
        if (buf == null) {
            return -1;
        }
        DeviceProfileConfig p = currentProfile();
        String kernelRelease = p.kernelVersion != null && !p.kernelVersion.isEmpty()
                ? p.kernelVersion
                : "6.1.57-android14-11-g8d713f9e-ab11428910";
        writeUtsField(buf, 0, "Linux");
        writeUtsField(buf, 1, "localhost");
        writeUtsField(buf, 2, kernelRelease);
        writeUtsField(buf, 3, formatKernelVersionHeader(p));
        writeUtsField(buf, 4, p.cpuArch != null && !p.cpuArch.isEmpty() ? p.cpuArch : "aarch64");
        writeUtsField(buf, 5, "localdomain");
        this.unameInterceptCount.incrementAndGet();
        UnidbgAuditTraceLogger log = this.auditLogger;
        if (log != null) {
            log.emitSyscall("uname", Map.of("release", kernelRelease));
        }
        return 0;
    }

    public static String formatKernelVersionHeader(DeviceProfileConfig p) {
        long epochSec = 1_719_532_800L;
        try {
            epochSec = Long.parseLong(p.effectiveBuildDateUtc());
        } catch (NumberFormatException ignored) {
        }
        return "#1 SMP PREEMPT " + KERNEL_DATE_FMT.format(Instant.ofEpochSecond(epochSec));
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
        int request = emulator.getContext().getIntArg(0);
        long ret = (request == 0) ? (tracemeCalled.compareAndSet(false, true) ? 0L : -1L) : -1L;
        UnidbgAuditTraceLogger log = this.auditLogger;
        if (log != null) {
            log.emitSyscall("ptrace", Map.of("request", request, "handled", true, "ret", ret));
        }
        return ret;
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
