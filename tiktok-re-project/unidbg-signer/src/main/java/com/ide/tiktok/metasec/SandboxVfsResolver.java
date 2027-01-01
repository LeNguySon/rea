package com.ide.tiktok.metasec;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.SystemPropertyHook;
import com.github.unidbg.linux.android.SystemPropertyProvider;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.file.SimpleFileIO;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import unicorn.UnicornConst;

public final class SandboxVfsResolver implements IOResolver<AndroidFileIO>, SystemPropertyProvider {
    private static final Pattern PROC_PID_ALIAS = Pattern.compile("^/proc/\\d+/(?:task/\\d+/)?(maps|status|cmdline|wchan|auxv|stat|mountinfo)$");
    private static final Pattern PROC_SELF_TASK_ALIAS = Pattern.compile("^/proc/self/task/\\d+/(maps|status|stat|wchan)$");
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int PROP_SLOT_BYTES = 256;

    private volatile DeviceProfileConfig profile;
    private volatile long loadedModuleBase = 0x122c0000L;
    private volatile long loadedModuleSize = 0x204000L;
    private volatile Emulator<?> boundEmulator;
    private volatile NpthDlVirtualModule npthDlModule;
    private volatile UnidbgAuditTraceLogger auditLogger;
    private final AtomicLong interceptedReadCount = new AtomicLong(0);
    private final Map<String, Long> pathHitCounts = new ConcurrentHashMap<>();
    private final Map<String, MemoryBlock> propSlots = new ConcurrentHashMap<>();

    public SandboxVfsResolver(DeviceProfileConfig initialProfile) {
        this.profile = initialProfile != null ? initialProfile : DeviceProfileConfig.loadDefault();
    }

    public void setLoadedModuleRange(long base, long size) {
        if (base > 0L) {
            this.loadedModuleBase = base;
        }
        if (size > 0L) {
            this.loadedModuleSize = size;
        }
    }

    public void setNpthDlModule(NpthDlVirtualModule npth) {
        this.npthDlModule = npth;
    }

    public void setAuditLogger(UnidbgAuditTraceLogger logger) {
        this.auditLogger = logger;
    }

    public long getLoadedModuleBase() {
        return this.loadedModuleBase;
    }

    public static String normalizeProcPath(String pathname) {
        if (pathname == null) {
            return null;
        }
        String norm = pathname.trim();
        Matcher m1 = PROC_PID_ALIAS.matcher(norm);
        if (m1.matches()) {
            return "/proc/self/" + m1.group(1);
        }
        Matcher m2 = PROC_SELF_TASK_ALIAS.matcher(norm);
        if (m2.matches()) {
            return "/proc/self/" + m2.group(1);
        }
        return norm;
    }

    public void setProfile(DeviceProfileConfig updated) {
        if (updated == null) {
            return;
        }
        this.profile = updated;
        for (Map.Entry<String, MemoryBlock> e : this.propSlots.entrySet()) {
            String v = getProperty(e.getKey());
            writePropSlot(e.getValue().getPointer(), e.getKey(), v != null ? v : "");
        }
    }

    public DeviceProfileConfig getProfile() {
        return this.profile;
    }

    public long getInterceptedReadCount() {
        return this.interceptedReadCount.get();
    }

    public Map<String, Long> getPathHitCounts() {
        return this.pathHitCounts;
    }

    public SystemPropertyHook installSystemPropertyHook(Emulator<?> emulator) {
        this.boundEmulator = emulator;
        SystemPropertyHook propHook = new SystemPropertyHook(emulator);
        propHook.setPropertyProvider(this);
        emulator.getMemory().addHookListener(propHook);
        return propHook;
    }

    @Override
    public Pointer __system_property_find(String name) {
        if (name == null) {
            return null;
        }
        String val = getProperty(name);
        if (val == null) {
            return null;
        }
        Emulator<?> emu = this.boundEmulator;
        MemoryBlock block = this.propSlots.computeIfAbsent(name, key -> {
            if (emu != null) {
                return emu.getMemory().malloc(PROP_SLOT_BYTES, true);
            }
            return null;
        });
        if (block != null) {
            writePropSlot(block.getPointer(), name, val);
            return block.getPointer();
        }
        return new com.sun.jna.Memory(PROP_SLOT_BYTES) {
            {
                byte[] valB = AndroidSystemPropertyResolver.clampPropValue(val).getBytes(StandardCharsets.UTF_8);
                byte[] keyB = name.getBytes(StandardCharsets.UTF_8);
                this.clear();
                this.setInt(0L, (valB.length << 24) | 1);
                this.write(4L, valB, 0, valB.length);
                this.write(96L, keyB, 0, Math.min(keyB.length, 127));
            }
        };
    }

    private static void writePropSlot(UnidbgPointer ptr, String key, String value) {
        if (ptr == null) {
            return;
        }
        byte[] zeros = new byte[PROP_SLOT_BYTES];
        ptr.write(0, zeros, 0, PROP_SLOT_BYTES);
        byte[] valBytes = AndroidSystemPropertyResolver.clampPropValue(value).getBytes(StandardCharsets.UTF_8);
        int serial = (valBytes.length << 24) | 1;
        ptr.setInt(0, serial);
        if (valBytes.length > 0) {
            ptr.write(4, valBytes, 0, valBytes.length);
        }
        byte[] keyBytes = key.getBytes(StandardCharsets.UTF_8);
        int kLen = Math.min(keyBytes.length, 127);
        if (kLen > 0) {
            ptr.write(96, keyBytes, 0, kLen);
        }
    }

    @Override
    public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> emulator, String pathname, int oflags) {
        if (pathname == null) {
            return null;
        }
        String cleanProc = canonicalizePosixPath(pathname);
        int blockedErrno = classifyBlockedPathErrno(cleanProc);
        if (blockedErrno != 0) {
            UnidbgAuditTraceLogger log = this.auditLogger;
            if (log != null) {
                log.emitIo(cleanProc, oflags, false, blockedErrno, null);
            }
            return FileResult.failed(blockedErrno);
        }
        FileResult<AndroidFileIO> dirHit = resolveVirtualDirectory(cleanProc, oflags);
        if (dirHit != null) {
            this.interceptedReadCount.incrementAndGet();
            this.pathHitCounts.merge(cleanProc, 1L, Long::sum);
            return dirHit;
        }
        if ("/dev/urandom".equals(cleanProc) || "/dev/random".equals(cleanProc)) {
            this.interceptedReadCount.incrementAndGet();
            this.pathHitCounts.merge(cleanProc, 1L, Long::sum);
            return FileResult.success((AndroidFileIO) new LiveRandomFileIO(oflags, cleanProc));
        }
        if (cleanProc.matches("^/proc/(?:self|\\d+)/fd/[0-2]$")) {
            this.interceptedReadCount.incrementAndGet();
            this.pathHitCounts.merge("/proc/self/fd/std", 1L, Long::sum);
            return FileResult.success((AndroidFileIO) new ByteArrayFileIO(oflags, cleanProc, new byte[0]));
        }
        if (cleanProc.equals(this.profile.androidBaseApkPath())) {
            this.interceptedReadCount.incrementAndGet();
            this.pathHitCounts.merge("base.apk", 1L, Long::sum);
            return FileResult.success((AndroidFileIO) new ByteArrayFileIO(oflags, cleanProc, AndroidApkStubBuilder.buildMinimalApk(this.profile)));
        }
        if ("/system/bin/linker64".equals(cleanProc) && this.npthDlModule != null && this.npthDlModule.getLinkerElfImage().length > 0) {
            this.interceptedReadCount.incrementAndGet();
            this.pathHitCounts.merge(cleanProc, 1L, Long::sum);
            return FileResult.success((AndroidFileIO) new ByteArrayFileIO(oflags, cleanProc, this.npthDlModule.getLinkerElfImage()));
        }

        String norm = normalizeProcPath(pathname);
        if (norm.matches("^/sys/devices/system/cpu/cpu\\d+/cpufreq/cpuinfo_max_freq$")) {
            byte[] freqBytes = resolveMaxCpuFreqKhz(this.profile).getBytes(StandardCharsets.UTF_8);
            this.interceptedReadCount.incrementAndGet();
            this.pathHitCounts.merge("/sys/devices/system/cpu/cpufreq/cpuinfo_max_freq", 1L, Long::sum);
            return FileResult.success(new ByteArrayFileIO(oflags, norm, freqBytes));
        }
        byte[] telemetryContent = resolveTelemetrySysfs(norm, this.profile);
        if (telemetryContent != null) {
            this.interceptedReadCount.incrementAndGet();
            this.pathHitCounts.merge(norm, 1L, Long::sum);
            return FileResult.success(new ByteArrayFileIO(oflags, norm, telemetryContent));
        }
        byte[] content = switch (norm) {
            case "/proc/cpuinfo" -> buildProcCpuInfo(this.profile);
            case "/proc/self/maps", "/proc/self/task/maps" ->
                    buildProcSelfMaps(emulator, this.profile, this.loadedModuleBase, this.loadedModuleSize, this.npthDlModule);
            case "/system/build.prop", "/vendor/build.prop" -> buildSystemBuildProp(this.profile);
            case "/proc/self/status" -> buildProcSelfStatus(this.profile);
            case "/proc/self/cgroup" -> ("0::/uid_" + this.profile.effectiveUid() + "/pid_" + this.profile.effectivePid() + "\n").getBytes(StandardCharsets.UTF_8);
            case "/proc/self/cmdline" -> (this.profile.packageName + "\0").getBytes(StandardCharsets.UTF_8);
            case "/proc/cmdline" -> buildProcCmdline(this.profile);
            case "/proc/self/wchan" -> "0\n".getBytes(StandardCharsets.UTF_8);
            case "/proc/version" -> buildProcVersion(this.profile);
            case "/proc/meminfo" -> buildProcMeminfo(this.profile);
            case "/proc/self/auxv" -> buildProcSelfAuxv(this.npthDlModule != null ? this.npthDlModule.getLinkerBase() : 0L);
            case "/proc/self/stat" -> buildProcStatForProfile(this.profile);
            case "/proc/self/mountinfo" -> buildProcSelfMountInfo();
            case "/proc/mounts" -> buildProcMounts();
            case "/proc/net/unix" -> buildProcNetUnix(this.profile);
            case "/proc/net/tcp", "/proc/net/tcp6" -> buildProcNetTcp();
            case "/proc/net/route" -> buildProcNetRoute();
            case "/proc/net/dev" -> buildProcNetDev();
            case "/proc/uptime" -> String.format(Locale.ROOT, "%.2f %.2f\n",
                    this.profile.effectiveBootUptimeMs() / 1000.0,
                    (this.profile.effectiveBootUptimeMs() / 1000.0) * 2.1).getBytes(StandardCharsets.UTF_8);
            case "/proc/bus/input/devices" -> buildProcInputDevices(this.profile);
            case "/sys/devices/system/cpu/possible", "/sys/devices/system/cpu/online" -> buildCpuRange(this.profile);
            case "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq" ->
                    resolveMaxCpuFreqKhz(this.profile).getBytes(StandardCharsets.UTF_8);
            case "/sys/devices/soc0/soc_id" -> resolveSocId(this.profile).getBytes(StandardCharsets.UTF_8);
            case "/sys/devices/soc0/family" -> resolveSocFamily(this.profile).getBytes(StandardCharsets.UTF_8);
            case "/sys/devices/soc0/machine" -> ((this.profile.board == null ? "QCOM" : this.profile.board.toUpperCase(Locale.ROOT)) + "\n").getBytes(StandardCharsets.UTF_8);
            case "/sys/devices/soc0/serial_number" -> String.format(Locale.ROOT, "%010d\n", this.profile.effectiveInode("soc0", 1_000_000_000L)).getBytes(StandardCharsets.UTF_8);
            case "/proc/stat" -> buildProcStat(this.profile);
            case "/sys/class/thermal/thermal_zone0/temp" -> (this.profile.effectiveThermalMilliC() + "\n").getBytes(StandardCharsets.UTF_8);
            case "/sys/fs/selinux/enforce" -> ("permissive".equalsIgnoreCase(this.profile.selinuxMode) ? "0\n" : "1\n").getBytes(StandardCharsets.UTF_8);
            case "/proc/sys/kernel/random/boot_id" ->
                    (UUID.nameUUIDFromBytes(("boot:" + this.profile.androidId + ":" + this.profile.board).getBytes(StandardCharsets.UTF_8)) + "\n")
                            .getBytes(StandardCharsets.UTF_8);
            default -> null;
        };
        if (content != null) {
            this.interceptedReadCount.incrementAndGet();
            this.pathHitCounts.merge(norm, 1L, Long::sum);
            UnidbgAuditTraceLogger log = this.auditLogger;
            if (log != null) {
                String preview = shouldPreviewAuditPath(norm)
                        ? new String(content, StandardCharsets.UTF_8) : null;
                log.emitIo(norm, oflags, true, 0, preview);
            }
            return FileResult.success(new ByteArrayFileIO(oflags, norm, content));
        }
        return null;
    }

    private static boolean shouldPreviewAuditPath(String norm) {
        return "/proc/self/maps".equals(norm)
                || "/proc/self/task/maps".equals(norm)
                || "/proc/self/status".equals(norm)
                || "/proc/self/mountinfo".equals(norm)
                || "/proc/mounts".equals(norm)
                || "/proc/net/route".equals(norm)
                || "/proc/net/dev".equals(norm)
                || "/sys/fs/selinux/enforce".equals(norm);
    }

    private FileResult<AndroidFileIO> resolveVirtualDirectory(String cleanProc, int oflags) {
        if ("/proc".equals(cleanProc) || "/proc/self".equals(cleanProc)) {
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags, cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, "self"),
                    new DirectoryFileIO.DirectoryEntry(false, String.valueOf(this.profile.effectivePid()))));
        }
        if (cleanProc.matches("^/proc/(?:self|\\d+)/fd$")) {
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags, cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, "0"),
                    new DirectoryFileIO.DirectoryEntry(false, "1"),
                    new DirectoryFileIO.DirectoryEntry(false, "2")));
        }
        if (cleanProc.matches("^/proc/(?:self|\\d+)/task$")) {
            int pid = this.profile.effectivePid();
            int threads = Math.max(1, this.profile.effectiveThreadCount());
            DirectoryFileIO.DirectoryEntry[] taskDirs = new DirectoryFileIO.DirectoryEntry[threads];
            for (int i = 0; i < threads; i++) {
                taskDirs[i] = new DirectoryFileIO.DirectoryEntry(false, String.valueOf(pid + i));
            }
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(oflags, cleanProc, taskDirs));
        }
        if ("/".equals(cleanProc)) {
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags, cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, "data"),
                    new DirectoryFileIO.DirectoryEntry(false, "system"),
                    new DirectoryFileIO.DirectoryEntry(false, "proc"),
                    new DirectoryFileIO.DirectoryEntry(false, "sdcard")));
        }
        if ("/data".equals(cleanProc)) {
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags, cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, "user"),
                    new DirectoryFileIO.DirectoryEntry(false, "data"),
                    new DirectoryFileIO.DirectoryEntry(false, "app")));
        }
        if ("/data/user".equals(cleanProc)) {
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags, cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, "0")));
        }
        if ("/data/user/0".equals(cleanProc) || "/data/data".equals(cleanProc)) {
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags, cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, this.profile.packageName)));
        }
        if ("/storage".equals(cleanProc) || "/sdcard".equals(cleanProc)) {
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags, cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, "Android")));
        }
        if ("/sys/class/power_supply".equals(cleanProc)) {
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags, cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, "battery"),
                    new DirectoryFileIO.DirectoryEntry(false, "usb"),
                    new DirectoryFileIO.DirectoryEntry(false, "ac")));
        }
        if ("/sys/class/thermal".equals(cleanProc)) {
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags, cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, "thermal_zone0")));
        }
        if ("/sys/devices/system/cpu/cpufreq".equals(cleanProc)) {
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags, cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, "policy0"),
                    new DirectoryFileIO.DirectoryEntry(false, "policy4")));
        }
        return null;
    }

    public static String canonicalizePosixPath(String pathname) {
        if (pathname == null) {
            return "";
        }
        String raw = pathname.trim();
        if (raw.isEmpty()) {
            return "";
        }
        boolean absolute = raw.startsWith("/");
        java.util.Deque<String> stack = new java.util.ArrayDeque<>();
        for (String seg : raw.split("/")) {
            if (seg.isEmpty() || ".".equals(seg)) {
                continue;
            }
            if ("..".equals(seg)) {
                if (!stack.isEmpty()) {
                    stack.removeLast();
                }
                continue;
            }
            stack.addLast(seg);
        }
        if (stack.isEmpty()) {
            return absolute ? "/" : "";
        }
        return (absolute ? "/" : "") + String.join("/", stack);
    }

    public static int classifyBlockedPathErrno(String path) {
        String canon = canonicalizePosixPath(path);
        if (canon.isEmpty()) {
            return 0;
        }
        String low = canon.toLowerCase(Locale.ROOT);
        // SELinux/DAC denies directory traversal before file existence on unrooted Android.
        if (low.equals("/data/adb") || low.startsWith("/data/adb/")
                || low.equals("/root") || low.startsWith("/root/")
                || low.equals("/data/local/tmp") || low.startsWith("/data/local/tmp/")
                || low.equals("/cache") || low.startsWith("/cache/")
                || low.equals("/data/misc/user/0/cacerts-added")
                || low.startsWith("/data/misc/user/0/cacerts-added/")) {
            return 13; // EACCES
        }
        if (low.startsWith("/sbin/")
                || low.equals("/sbin")
                || low.startsWith("/su/")
                || low.equals("/su")
                || low.endsWith("/su")
                || low.endsWith("/daemonsu")
                || low.endsWith("/busybox")
                || low.contains("magisk")
                || low.contains("kernelsu")
                || low.contains("/dev/ksu")
                || low.contains("apatch")
                || low.contains("kpatch")
                || low.contains("susfs")
                || low.contains("shamiko")
                || low.contains("zygisk")
                || low.contains("xposed")
                || low.contains("lsposed")
                || low.contains("riru")
                || low.contains("dobby")
                || low.contains("substrate")
                || low.contains("frida")
                || low.contains("rootcloak")
                || low.contains("tricky_store")
                || low.contains("trickystore")
                || low.contains("keybox.xml")
                || low.contains("va.exposed")
                || low.contains("virtualapp")
                || low.contains("com.lbe.parallel")
                || low.contains("autojs")
                || low.startsWith("/sys/class/net/tun0")) {
            return 2; // ENOENT
        }
        return 0;
    }

    private static byte[] buildProcNetTcp() {
        return "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                .getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] buildProcNetRoute() {
        return ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                + "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
                + "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n")
                .getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] buildProcNetDev() {
        return ("Inter-|   Receive                                                |  Transmit\n"
                + " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
                + "    lo:  102400     512    0    0    0     0          0         0   102400     512    0    0    0     0       0          0\n"
                + " wlan0: 9841200    8420    0    0    0     0          0        12  2418900    4110    0    0    0     0       0          0\n")
                .getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcVersion(DeviceProfileConfig p) {
        String kVer = (p.kernelVersion == null || p.kernelVersion.isEmpty())
                ? "6.1.57-android14-11-g8d713f9e-ab11428910"
                : p.kernelVersion;
        String host = (p.buildHost == null || p.buildHost.isEmpty()) ? "build-host" : p.buildHost;
        String user = (p.buildUser == null || p.buildUser.isEmpty()) ? "android-build" : p.buildUser;
        String hdr = ResilientARM64SyscallHandler.formatKernelVersionHeader(p);
        String ver = "Linux version " + kVer + " (" + user + "@" + host + ") " + hdr + "\n";
        return ver.getBytes(StandardCharsets.UTF_8);
    }

    private static String resolveSocId(DeviceProfileConfig p) {
        return SocHardwareSpec.resolve(p).socId() + "\n";
    }

    private static String resolveSocFamily(DeviceProfileConfig p) {
        return SocHardwareSpec.resolve(p).family() + "\n";
    }

    private static String resolveMaxCpuFreqKhz(DeviceProfileConfig p) {
        return SocHardwareSpec.resolve(p).maxFreqKhz() + "\n";
    }

    @Override
    public String getProperty(String key) {
        String val = AndroidSystemPropertyResolver.resolve(this.profile, key, "");
        UnidbgAuditTraceLogger log = this.auditLogger;
        if (log != null) {
            log.emitProperty(key, val);
        }
        return val;
    }

    public static byte[] buildProcMeminfo(DeviceProfileConfig p) {
        long totalKb = p.effectiveRamTotalKb();
        long freeKb = Math.max(512_000L, totalKb / 6L);
        long availKb = Math.max(freeKb, (totalKb * 54L) / 100L);
        long buffersKb = Math.max(32_000L, totalKb / 80L);
        long cachedKb = Math.max(512_000L, totalKb / 3L);
        String mem = String.format(
                "MemTotal:       %8d kB\n"
                        + "MemFree:        %8d kB\n"
                        + "MemAvailable:   %8d kB\n"
                        + "Buffers:        %8d kB\n"
                        + "Cached:         %8d kB\n",
                totalKb, freeKb, availKb, buffersKb, cachedKb);
        return mem.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcStatForProfile(DeviceProfileConfig p) {
        int pid = p.effectivePid();
        int ppid = p.effectiveZygotePpid();
        int threads = p.effectiveThreadCount();
        long startTicks = 9_000L + (pid % 8_000);
        long utime = 640L + (pid % 1_900);
        long stime = 180L + (ppid % 520);
        long vSize = p.effectiveRamTotalKb() * 1400L;
        String line = pid + " (" + p.packageName + ") S " + ppid + " " + ppid
                + " 0 0 -1 1077936448 48210 0 120 0 " + utime + " " + stime + " 0 0 20 0 "
                + threads + " 0 " + startTicks + " " + vSize
                + " 54120 18446744073709551615 1 1 0 0 0 0 4612 0 1073775864 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
        return line.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcCpuInfo(DeviceProfileConfig p) {
        SocHardwareSpec.Spec soc = SocHardwareSpec.resolve(p);
        StringBuilder sb = new StringBuilder();
        sb.append("Processor\t: AArch64 Processor rev 1 (").append(p.cpuArch).append(")\n");
        int cores = soc.cpuCores();
        for (int i = 0; i < cores; i++) {
            SocHardwareSpec.CoreCluster c = SocHardwareSpec.clusterForCore(soc, i);
            sb.append("processor\t: ").append(i).append("\n");
            sb.append("BogoMIPS\t: ").append(soc.bogomips()).append("\n");
            sb.append("Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n");
            sb.append("CPU implementer\t: ").append(c.implementer()).append("\n");
            sb.append("CPU architecture: 8\n");
            sb.append("CPU variant\t: 0x2\n");
            sb.append("CPU part\t: ").append(c.part()).append("\n");
            sb.append("CPU revision\t: 1\n\n");
        }
        sb.append("Hardware\t: ").append(p.cpuHardware).append("\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcSelfMaps(DeviceProfileConfig p) {
        return buildProcSelfMaps(null, p, 0x122c0000L, 0x204000L, null);
    }

    public static byte[] buildProcSelfMaps(DeviceProfileConfig p, long moduleBase, long moduleSize) {
        return buildProcSelfMaps(null, p, moduleBase, moduleSize, null);
    }

    public static byte[] buildProcSelfMaps(
            Emulator<?> emulator,
            DeviceProfileConfig p,
            long moduleBase,
            long moduleSize,
            NpthDlVirtualModule npth
    ) {
        String apkDir = p.androidApkDir();
        long inoMs = p.effectiveInode("libmetasec_ov.so", 310_000L);
        long inoCxx = p.effectiveInode("libc++_shared.so", 310_000L);
        if (emulator != null && emulator.getMemory() != null) {
            Memory mem = emulator.getMemory();
            StringBuilder sb = new StringBuilder();
            long stackTop = mem.getStackBase();
            long stackBottom = Math.max(0L, stackTop - mem.getStackSize());
            long linkerBase = npth != null ? npth.getLinkerBase() : 0L;
            long linkerEnd = linkerBase > 0L ? linkerBase + npth.getLinkerSize() : 0L;
            for (MemoryMap mm : mem.getMemoryMap()) {
                long s = mm.base;
                long e = mm.base + mm.size;
                if (linkerBase > 0L
                        && s == linkerBase
                        && e == linkerEnd
                        && linkerEnd - linkerBase > NpthDlVirtualModule.ELF_RX_SIZE) {
                    long mid = linkerBase + NpthDlVirtualModule.ELF_RX_SIZE;
                    sb.append(String.format(
                            Locale.ROOT,
                            "%x-%x r-xp 00000000 07:38 %d                             /system/bin/linker64\n",
                            s,
                            mid,
                            p.effectiveInode("linker64", 110L)));
                    sb.append(String.format(
                            Locale.ROOT,
                            "%x-%x rw-p 00000000 00:00 0                                  [anon:.bss]\n",
                            mid,
                            e));
                    continue;
                }
                String perms = protString(mm.prot);
                String label = resolveRegionLabel(mem, p, apkDir, inoMs, inoCxx, linkerBase, linkerEnd, stackBottom, stackTop, s, e);
                sb.append(String.format(Locale.ROOT, "%x-%x %s\n", s, e, label.isEmpty() ? (perms + " 00000000 00:00 0") : (perms + " " + label)));
            }
            if (stackBottom > 0L && stackTop > stackBottom) {
                boolean stackIncluded = false;
                for (MemoryMap mm : mem.getMemoryMap()) {
                    if (mm.base <= stackBottom && (mm.base + mm.size) >= stackTop) {
                        stackIncluded = true;
                        break;
                    }
                }
                if (!stackIncluded) {
                    sb.append(String.format(Locale.ROOT, "%x-%x rw-p 00000000 00:00 0                              [stack]\n", stackBottom, stackTop));
                }
            }
            return sb.toString().getBytes(StandardCharsets.UTF_8);
        }
        long base = moduleBase > 0L ? moduleBase : 0x122c0000L;
        long size = moduleSize > 0x1dc000L ? moduleSize : 0x204000L;
        long rxEnd = base + 0x1d8000L;
        long rwStart = base + 0x1dc000L;
        long rwEnd = (base + size + 0xfffL) & ~0xfffL;
        String maps = String.format(Locale.ROOT, "%x-%x r-xp 00000000 fe:22 %d                             %s/lib/arm64/libmetasec_ov.so\n", base, rxEnd, inoMs, apkDir)
                + String.format(Locale.ROOT, "%x-%x rw-p 001d8000 fe:22 %d                             %s/lib/arm64/libmetasec_ov.so\n", rwStart, rwEnd, inoMs, apkDir)
                + "e4b00000-e5000000 rw-p 00000000 00:00 0                                  [stack]\n";
        return maps.getBytes(StandardCharsets.UTF_8);
    }

    private static String protString(int prot) {
        char r = (prot & UnicornConst.UC_PROT_READ) != 0 ? 'r' : '-';
        char w = (prot & UnicornConst.UC_PROT_WRITE) != 0 ? 'w' : '-';
        char x = (prot & UnicornConst.UC_PROT_EXEC) != 0 ? 'x' : '-';
        return "" + r + w + x + "p";
    }

    private static String resolveRegionLabel(
            Memory mem,
            DeviceProfileConfig p,
            String apkDir,
            long inoMs,
            long inoCxx,
            long linkerBase,
            long linkerEnd,
            long stackBottom,
            long stackTop,
            long segStart,
            long segEnd
    ) {
        if (linkerBase > 0L && segStart >= linkerBase && segEnd <= linkerEnd) {
            long off = segStart - linkerBase;
            if (off >= NpthDlVirtualModule.ELF_RX_SIZE) {
                return "00000000 00:00 0                                  [anon:.bss]";
            }
            return String.format(Locale.ROOT, "%08x 07:38 %d                             /system/bin/linker64", off, p.effectiveInode("linker64", 110L));
        }
        if (stackBottom > 0L && segStart >= stackBottom && segEnd <= stackTop) {
            return "00000000 00:00 0                                  [stack]";
        }
        for (Module m : mem.getLoadedModules()) {
            long mEnd = m.base + m.size;
            if (segStart >= m.base && segEnd <= mEnd) {
                long off = segStart - m.base;
                String name = m.name == null ? "" : m.name;
                if (name.contains("libmetasec_ov")) {
                    return String.format(Locale.ROOT, "%08x fe:22 %d                             %s/lib/arm64/libmetasec_ov.so", off, inoMs, apkDir);
                }
                if (name.contains("libc++_shared")) {
                    return String.format(Locale.ROOT, "%08x fe:22 %d                             %s/lib/arm64/libc++_shared.so", off, inoCxx, apkDir);
                }
                if (name.contains("libEncryptor")) {
                    return String.format(Locale.ROOT, "%08x fe:22 %d                             %s/lib/arm64/libEncryptor.so", off, p.effectiveInode("libEncryptor.so", 310_000L), apkDir);
                }
                return String.format(Locale.ROOT, "%08x 07:38 %d                             /apex/com.android.runtime/lib64/bionic/%s", off, p.effectiveInode(name, 80L), name);
            }
        }
        return "";
    }

    public static byte[] buildProcSelfAuxv() {
        return buildProcSelfAuxv(0L);
    }

    public static byte[] buildProcSelfAuxv(long linkerBase) {
        long atBase = linkerBase > 0L ? linkerBase : 0x0000_0075_4000_0000L;
        ByteBuffer buf = ByteBuffer.allocate(13 * 16).order(ByteOrder.LITTLE_ENDIAN);
        buf.putLong(3L).putLong(0x0000_0055_0000_0040L); // AT_PHDR
        buf.putLong(6L).putLong(4096L); // AT_PAGESZ
        buf.putLong(7L).putLong(atBase); // AT_BASE
        buf.putLong(9L).putLong(0x0000_0055_0001_0000L); // AT_ENTRY
        buf.putLong(15L).putLong(0x0000_007f_e4b0_0100L); // AT_PLATFORM
        buf.putLong(16L).putLong(0x119fffL); // AT_HWCAP
        buf.putLong(26L).putLong(0x18fL); // AT_HWCAP2
        buf.putLong(17L).putLong(100L); // AT_CLKTCK
        buf.putLong(23L).putLong(0L); // AT_SECURE
        buf.putLong(25L).putLong(0x0000_007f_e4b0_0200L); // AT_RANDOM
        buf.putLong(31L).putLong(0x0000_007f_e4b0_0300L); // AT_EXECFN
        buf.putLong(33L).putLong(0x0000_007f_9800_0000L); // AT_SYSINFO_EHDR (vDSO)
        buf.putLong(0L).putLong(0L);
        return buf.array();
    }

    public static byte[] buildProcSelfMountInfo() {
        String mounts = "24 1 253:0 / / ro,relatime shared:1 - erofs /dev/block/dm-0 ro,seclabel\n"
                + "25 24 253:1 / /system_ext ro,relatime shared:2 - erofs /dev/block/dm-1 ro,seclabel\n"
                + "26 24 253:2 / /product ro,relatime shared:3 - erofs /dev/block/dm-2 ro,seclabel\n"
                + "27 24 253:3 / /vendor ro,relatime shared:4 - erofs /dev/block/dm-3 ro,seclabel\n"
                + "58 24 259:32 / /data rw,nosuid,nodev,noatime shared:28 - f2fs /dev/block/by-name/userdata rw,seclabel,background_gc=on\n";
        return mounts.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcMounts() {
        String mounts = "/dev/block/dm-0 / erofs ro,seclabel,relatime 0 0\n"
                + "/dev/block/dm-1 /system_ext erofs ro,seclabel,relatime 0 0\n"
                + "/dev/block/dm-2 /product erofs ro,seclabel,relatime 0 0\n"
                + "/dev/block/dm-3 /vendor erofs ro,seclabel,relatime 0 0\n"
                + "/dev/block/by-name/userdata /data f2fs rw,seclabel,nosuid,nodev,noatime 0 0\n";
        return mounts.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcNetUnix(DeviceProfileConfig p) {
        long ino1 = p.effectiveInode("logdw", 12_000L);
        long ino2 = p.effectiveInode("zygote", 12_000L);
        String netUnix = "Num       RefCount Protocol Flags    Type St Inode Path\n"
                + "0000000000000000: 00000002 00000000 00010000 0001 01 " + ino1 + " /dev/socket/logdw\n"
                + "0000000000000000: 00000002 00000000 00010000 0001 01 " + ino2 + " /dev/socket/zygote\n";
        return netUnix.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildCpuRange(DeviceProfileConfig p) {
        int cores = SocHardwareSpec.resolve(p).cpuCores();
        return ("0-" + (cores - 1) + "\n").getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcStat(DeviceProfileConfig p) {
        int cores = SocHardwareSpec.resolve(p).cpuCores();
        long wallMs = p.requestTimestampMs > 0L
                ? (p.requestTimestampMs < 10_000_000_000L ? p.requestTimestampMs * 1000L : p.requestTimestampMs)
                : System.currentTimeMillis();
        long uptimeSec = Math.max(1L, p.effectiveBootUptimeMs() / 1000L);
        long btime = Math.max(1_700_000_000L, (wallMs / 1000L) - uptimeSec);
        int pid = p.effectivePid();
        StringBuilder sb = new StringBuilder();
        sb.append("cpu  ").append(120_000 + (pid % 40_000)).append(" 18420 92410 1842910 3120 0 4210 0 0 0\n");
        for (int i = 0; i < cores; i++) {
            sb.append("cpu").append(i).append(' ').append(16_000 + (pid % 5_000) + i * 137).append(" 2310 11420 230410 390 0 520 0 0 0\n");
        }
        sb.append("intr 8421024 0 0 0\n");
        sb.append("ctxt ").append(18_482_104 + (pid * 31)).append("\n");
        sb.append("btime ").append(btime).append("\n");
        sb.append("processes ").append(20_810 + (pid % 7_000)).append("\n");
        sb.append("procs_running 2\n");
        sb.append("procs_blocked 0\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildSystemBuildProp(DeviceProfileConfig p) {
        String sb = "# begin build properties\n"
                + "ro.build.id=" + p.buildId + "\n"
                + "ro.build.display.id=" + p.display + "\n"
                + "ro.build.date.utc=" + p.effectiveBuildDateUtc() + "\n"
                + "ro.build.version.incremental=" + p.effectiveIncremental() + "\n"
                + "ro.build.version.sdk=" + p.sdkInt + "\n"
                + "ro.build.version.codename=REL\n"
                + "ro.build.version.release=" + p.osRelease + "\n"
                + "ro.build.version.security_patch=" + p.securityPatch + "\n"
                + "ro.build.type=" + p.buildType + "\n"
                + "ro.build.user=" + p.buildUser + "\n"
                + "ro.build.host=" + p.buildHost + "\n"
                + "ro.build.tags=" + p.buildTags + "\n"
                + "ro.product.model=" + p.model + "\n"
                + "ro.product.brand=" + p.brand + "\n"
                + "ro.product.name=" + p.product + "\n"
                + "ro.product.device=" + p.device + "\n"
                + "ro.product.board=" + p.board + "\n"
                + "ro.board.platform=" + p.board + "\n"
                + "ro.hardware=" + p.hardware + "\n"
                + "ro.product.cpu.abi=" + p.hostAbi + "\n"
                + "ro.product.cpu.abilist=" + p.hostAbi + ",armeabi-v7a,armeabi\n"
                + "ro.product.manufacturer=" + p.manufacturer + "\n"
                + "ro.build.product=" + p.device + "\n"
                + "ro.build.fingerprint=" + p.fingerprint + "\n"
                + "ro.serialno=" + p.effectiveHardwareSerial() + "\n"
                + "ro.boot.serialno=" + p.effectiveHardwareSerial() + "\n"
                + "ro.sf.lcd_density=" + p.densityDpi + "\n"
                + "ro.debuggable=0\n"
                + "ro.secure=1\n"
                + "# end build properties\n";
        return sb.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcInputDevices(DeviceProfileConfig p) {
        java.util.List<String> devs = (p.inputDevices != null && !p.inputDevices.isEmpty())
                ? p.inputDevices
                : java.util.List.of("goodix_ts", "gpio-keys", "pmic_pwrkey");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < devs.size(); i++) {
            sb.append("I: Bus=0019 Vendor=0001 Product=0001 Version=0100\n");
            sb.append("N: Name=\"").append(devs.get(i)).append("\"\n");
            sb.append("H: Handlers=event").append(i).append("\n\n");
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] resolveTelemetrySysfs(String norm, DeviceProfileConfig p) {
        if (norm == null || p == null) {
            return null;
        }
        String out = switch (norm) {
            case "/sys/class/power_supply/battery/capacity" -> p.effectiveBatteryLevel() + "\n";
            case "/sys/class/power_supply/battery/status" -> (p.batteryStatus == null || p.batteryStatus.isEmpty() ? "Discharging" : p.batteryStatus) + "\n";
            case "/sys/class/power_supply/battery/temp" -> p.effectiveBatteryTemperatureDeciC() + "\n";
            case "/sys/class/power_supply/battery/voltage_now" -> (p.effectiveBatteryVoltageMv() * 1000L) + "\n";
            case "/sys/class/power_supply/battery/current_now" -> p.effectiveBatteryCurrentUa() + "\n";
            case "/sys/class/power_supply/usb/online" -> p.batteryUsbOnline + "\n";
            case "/sys/class/power_supply/ac/online" -> p.batteryAcOnline + "\n";
            default -> null;
        };
        if (out != null) {
            return out.getBytes(StandardCharsets.UTF_8);
        }
        if (norm.startsWith("/sys/class/thermal/thermal_zone")) {
            Matcher m = Pattern.compile("^/sys/class/thermal/thermal_zone(\\d+)/(type|temp)$").matcher(norm);
            if (m.matches()) {
                int idx = Integer.parseInt(m.group(1));
                String leaf = m.group(2);
                if (p.thermalZones != null && idx < p.thermalZones.size()) {
                    Map<String, Object> z = p.thermalZones.get(idx);
                    if ("type".equals(leaf)) {
                        return (String.valueOf(z.getOrDefault("type", "cpu-0-0")) + "\n").getBytes(StandardCharsets.UTF_8);
                    }
                    return (String.valueOf(z.getOrDefault("temp_mc", p.effectiveThermalMilliC())) + "\n").getBytes(StandardCharsets.UTF_8);
                }
                if (idx == 0) {
                    return ("type".equals(leaf) ? "soc-thermal\n" : (p.effectiveThermalMilliC() + "\n")).getBytes(StandardCharsets.UTF_8);
                }
            }
        }
        if (norm.startsWith("/sys/devices/system/cpu/cpufreq/policy") && p.cpuPolicies != null && !p.cpuPolicies.isEmpty()) {
            Matcher m = Pattern.compile("^/sys/devices/system/cpu/cpufreq/(policy\\d+)/(related_cpus|cpuinfo_min_freq|cpuinfo_max_freq|scaling_cur_freq)$").matcher(norm);
            if (m.matches()) {
                String polName = m.group(1);
                String leaf = m.group(2);
                for (Map<String, Object> pol : p.cpuPolicies) {
                    if (polName.equals(String.valueOf(pol.get("policy")))) {
                        Object val = switch (leaf) {
                            case "related_cpus" -> pol.getOrDefault("cpus", "0 1");
                            case "cpuinfo_min_freq" -> pol.getOrDefault("min_khz", 300000);
                            case "cpuinfo_max_freq" -> pol.getOrDefault("max_khz", 2800000);
                            default -> pol.getOrDefault("cur_khz", 1200000);
                        };
                        return (val + "\n").getBytes(StandardCharsets.UTF_8);
                    }
                }
            }
        }
        return null;
    }

    public static byte[] buildProcSelfStatus(DeviceProfileConfig p) {
        int pid = p.effectivePid();
        int ppid = p.effectiveZygotePpid();
        int uid = p.effectiveUid();
        int threads = p.effectiveThreadCount();
        String status = "Name:\t" + p.packageName + "\n"
                + "Umask:\t0077\n"
                + "State:\tR (running)\n"
                + "Tgid:\t" + pid + "\n"
                + "Ngid:\t0\n"
                + "Pid:\t" + pid + "\n"
                + "PPid:\t" + ppid + "\n"
                + "TracerPid:\t0\n"
                + "Uid:\t" + uid + "\t" + uid + "\t" + uid + "\t" + uid + "\n"
                + "Gid:\t" + uid + "\t" + uid + "\t" + uid + "\t" + uid + "\n"
                + "FDSize:\t512\n"
                + "Groups:\t3003 9997 20123 50123\n"
                + "VmSize:\t3481200 kB\n"
                + "VmRSS:\t284500 kB\n"
                + "Threads:\t" + threads + "\n"
                + "CapEff:\t0000000000000000\n"
                + "Seccomp:\t2\n"
                + "NoNewPrivs:\t1\n";
        return status.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcCmdline(DeviceProfileConfig p) {
        String fp = (p != null && p.fingerprint != null && !p.fingerprint.isBlank())
                ? p.fingerprint
                : "POCO/marble_global/marble:13/TKQ1.221114.001/V14.0.8.0.TMRMIXM:user/release-keys";
        String hw = (p != null && p.hardware != null && !p.hardware.isBlank()) ? p.hardware : "qcom";
        String cmd = "stack_depot_disable=on kasan=off androidboot.verifiedbootstate=green "
                + "androidboot.flash.locked=1 androidboot.vbmeta.device_state=locked "
                + "androidboot.hardware=" + hw + " swinfo.fingerprint=" + fp
                + " bootconfig rootwait ro init=/init\n";
        return cmd.getBytes(StandardCharsets.UTF_8);
    }

    public static IOResolver<AndroidFileIO> createAndroidFilesIoResolver(
            Path workDir,
            Supplier<DeviceProfileConfig> profileSupplier,
            Supplier<String> scopeKeySupplier
    ) {
        return (emulator, pathname, oflags) -> {
            if (pathname == null) {
                return null;
            }
            DeviceProfileConfig p = profileSupplier.get();
            if (p == null) {
                return null;
            }
            String norm = pathname.replaceAll("/+", "/");
            String androidFilesVirt = p.androidFilesDir();
            String legacyFilesVirt = "/data/data/" + p.packageName + "/files";
            String matchedPrefix = null;
            if (norm.equals(androidFilesVirt) || norm.startsWith(androidFilesVirt + "/")) {
                matchedPrefix = androidFilesVirt;
            } else if (norm.equals(legacyFilesVirt) || norm.startsWith(legacyFilesVirt + "/")) {
                matchedPrefix = legacyFilesVirt;
            }
            if (matchedPrefix == null) {
                return null;
            }
            String scope = scopeKeySupplier != null ? scopeKeySupplier.get() : null;
            Path androidFilesHost = (scope == null || scope.isEmpty())
                    ? workDir.resolve("android_files")
                    : workDir.resolve("android_files").resolve(scope);
            String rel = norm.equals(matchedPrefix) ? "" : norm.substring(matchedPrefix.length() + 1);
            Path hostPath = rel.isEmpty() ? androidFilesHost : androidFilesHost.resolve(rel).normalize();
            if (!hostPath.startsWith(androidFilesHost)) {
                return FileResult.failed(2);
            }
            try {
                Files.createDirectories(androidFilesHost.resolve(".msdata/mssdk/ov/.dy"));
                if (Files.isDirectory(hostPath)) {
                    return FileResult.success((AndroidFileIO) new DirectoryFileIO(oflags, norm, hostPath.toFile()));
                }
                boolean creat = (oflags & 0x40) != 0;
                boolean trunc = (oflags & 0x200) != 0;
                if (!Files.exists(hostPath)) {
                    if (!creat) {
                        return FileResult.failed(2);
                    }
                    if (hostPath.getParent() != null) {
                        Files.createDirectories(hostPath.getParent());
                    }
                    Files.createFile(hostPath);
                } else if (trunc) {
                    Files.newByteChannel(hostPath, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING).close();
                }
                return FileResult.success((AndroidFileIO) new SimpleFileIO(oflags, hostPath.toFile(), norm));
            } catch (Exception e) {
                return FileResult.failed(5);
            }
        };
    }

    private static final class LiveRandomFileIO extends ByteArrayFileIO {
        private LiveRandomFileIO(int oflags, String path) {
            super(oflags, path, nextRandomBytes(64));
        }

        private static byte[] nextRandomBytes(int len) {
            byte[] b = new byte[Math.max(1, len)];
            SECURE_RANDOM.nextBytes(b);
            return b;
        }

        @Override
        public int read(Backend backend, Pointer buffer, int count) {
            int n = Math.min(Math.max(0, count), 4096);
            if (n > 0) {
                byte[] b = new byte[n];
                SECURE_RANDOM.nextBytes(b);
                buffer.write(0, b, 0, n);
            }
            return n;
        }
    }
}
