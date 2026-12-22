package com.ide.tiktok.metasec;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.SystemPropertyHook;
import com.github.unidbg.linux.android.SystemPropertyProvider;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.file.SimpleFileIO;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Phase 3.2: Virtual File System (VFS) IOResolver & Android SystemPropertyHook.
 * Intercepts native open/read syscalls for /proc/cpuinfo, /proc/self/*, /proc/<pid>/*,
 * /system/build.prop, /proc/self/status (TracerPid: 0), /proc/self/auxv, /proc/self/mountinfo, and /proc/net/unix.
 */
public final class SandboxVfsResolver implements IOResolver<AndroidFileIO>, SystemPropertyProvider {
    private static final Pattern PROC_PID_ALIAS = Pattern.compile("^/proc/\\d+/(?:task/\\d+/)?(maps|status|cmdline|wchan|auxv|stat|mountinfo)$");
    private static final Pattern PROC_SELF_TASK_ALIAS = Pattern.compile("^/proc/self/task/\\d+/(maps|status|stat|wchan)$");

    private volatile DeviceProfileConfig profile;
    private volatile long loadedModuleBase = 0x122c0000L;
    private volatile long loadedModuleSize = 0x204000L;
    private final AtomicLong interceptedReadCount = new AtomicLong(0);
    private final Map<String, Long> pathHitCounts = new ConcurrentHashMap<>();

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
        if (updated != null) {
            this.profile = updated;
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
        SystemPropertyHook propHook = new SystemPropertyHook(emulator);
        propHook.setPropertyProvider(this);
        emulator.getMemory().addHookListener(propHook);
        return propHook;
    }

    @Override
    public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> emulator, String pathname, int oflags) {
        if (pathname == null) {
            return null;
        }
        String cleanProc = pathname.trim().replaceAll("/+$", "");
        if ("/proc".equals(cleanProc) || "/proc/self".equals(cleanProc)) {
            this.interceptedReadCount.incrementAndGet();
            this.pathHitCounts.merge(cleanProc, 1L, Long::sum);
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags,
                    cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, "self"),
                    new DirectoryFileIO.DirectoryEntry(false, String.valueOf(this.profile.effectivePid()))));
        }
        if (cleanProc.matches("^/proc/(?:self|\\d+)/fd$")) {
            this.interceptedReadCount.incrementAndGet();
            this.pathHitCounts.merge("/proc/self/fd", 1L, Long::sum);
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags,
                    cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, "0"),
                    new DirectoryFileIO.DirectoryEntry(false, "1"),
                    new DirectoryFileIO.DirectoryEntry(false, "2")));
        }
        if (cleanProc.matches("^/proc/(?:self|\\d+)/task$")) {
            this.interceptedReadCount.incrementAndGet();
            this.pathHitCounts.merge("/proc/self/task", 1L, Long::sum);
            return FileResult.success((AndroidFileIO) new DirectoryFileIO(
                    oflags,
                    cleanProc,
                    new DirectoryFileIO.DirectoryEntry(false, String.valueOf(this.profile.effectivePid()))));
        }
        String norm = normalizeProcPath(pathname);
        byte[] content = null;
        switch (norm) {
            case "/proc/cpuinfo":
                content = buildProcCpuInfo(this.profile);
                break;
            case "/proc/self/maps":
            case "/proc/self/task/maps":
                content = buildProcSelfMaps(this.profile, this.loadedModuleBase, this.loadedModuleSize);
                break;
            case "/system/build.prop":
            case "/vendor/build.prop":
                content = buildSystemBuildProp(this.profile);
                break;
            case "/proc/self/status":
                content = buildProcSelfStatus(this.profile);
                break;
            case "/proc/self/cmdline":
                content = (this.profile.packageName + "\0").getBytes(StandardCharsets.UTF_8);
                break;
            case "/proc/self/wchan":
                content = "0\n".getBytes(StandardCharsets.UTF_8);
                break;
            case "/proc/version":
                content = ("Linux version " + this.profile.kernelVersion
                        + " (build-user@build-host) (Android clang version 17.0.2) #1 SMP PREEMPT\n")
                        .getBytes(StandardCharsets.UTF_8);
                break;
            case "/proc/meminfo":
                content = buildProcMeminfo(this.profile);
                break;
            case "/proc/self/auxv":
                content = buildProcSelfAuxv();
                break;
            case "/proc/self/stat":
                content = buildProcStatForProfile(this.profile);
                break;
            case "/proc/self/mountinfo":
            case "/proc/mounts":
                content = buildProcSelfMountInfo();
                break;
            case "/proc/net/unix":
                content = buildProcNetUnix();
                break;
            case "/sys/devices/system/cpu/possible":
            case "/sys/devices/system/cpu/online":
                content = buildCpuRange(this.profile);
                break;
            case "/proc/stat":
                content = buildProcStat(this.profile);
                break;
            case "/sys/class/thermal/thermal_zone0/temp":
                content = (this.profile.effectiveThermalMilliC() + "\n").getBytes(StandardCharsets.UTF_8);
                break;
            case "/proc/sys/kernel/random/boot_id":
                content = (UUID.nameUUIDFromBytes(("boot:" + this.profile.androidId + ":" + this.profile.board)
                        .getBytes(StandardCharsets.UTF_8)).toString() + "\n").getBytes(StandardCharsets.UTF_8);
                break;
            default:
                break;
        }
        if (content != null) {
            this.interceptedReadCount.incrementAndGet();
            this.pathHitCounts.merge(norm, 1L, Long::sum);
            return FileResult.success(new ByteArrayFileIO(oflags, norm, content));
        }
        return null;
    }

    @Override
    public String getProperty(String key) {
        if (key == null) {
            return null;
        }
        DeviceProfileConfig p = this.profile;
        return switch (key) {
            case "ro.product.brand", "ro.product.system.brand", "ro.product.vendor.brand" -> p.brand;
            case "ro.product.manufacturer", "ro.product.system.manufacturer" -> p.manufacturer;
            case "ro.product.model", "ro.product.system.model", "ro.product.vendor.model" -> p.model;
            case "ro.product.name", "ro.product.system.name" -> p.product;
            case "ro.product.device", "ro.product.system.device", "ro.build.product" -> p.device;
            case "ro.hardware", "ro.boot.hardware" -> p.hardware;
            case "ro.board.platform", "ro.product.board" -> p.board;
            case "ro.build.fingerprint", "ro.system.build.fingerprint", "ro.vendor.build.fingerprint" -> p.fingerprint;
            case "ro.build.id" -> p.buildId;
            case "ro.build.date.utc" -> p.effectiveBuildDateUtc();
            case "ro.build.version.incremental", "ro.system.build.version.incremental" -> p.effectiveIncremental();
            case "ro.build.display.id" -> p.display;
            case "ro.build.version.release", "ro.system.build.version.release" -> p.osRelease;
            case "ro.build.version.sdk", "ro.system.build.version.sdk" -> String.valueOf(p.sdkInt);
            case "ro.build.version.security_patch" -> p.securityPatch;
            case "ro.build.tags" -> p.buildTags;
            case "ro.build.type" -> p.buildType;
            case "ro.build.user" -> p.buildUser;
            case "ro.build.host" -> p.buildHost;
            case "ro.product.cpu.abi", "ro.product.cpu.abilist" -> p.hostAbi;
            case "ro.sf.lcd_density" -> String.valueOf(p.densityDpi);
            case "ro.debuggable" -> "0";
            case "ro.secure" -> "1";
            case "ro.boot.verifiedbootstate" -> "green";
            case "ro.boot.flash.locked" -> "1";
            case "ro.boot.vbmeta.device_state" -> "locked";
            case "sys.usb.state", "sys.usb.config" -> "none";
            case "init.svc.adbd" -> "stopped";
            case "gsm.sim.operator.numeric", "gsm.operator.numeric" -> p.simOperator;
            case "gsm.sim.operator.alpha", "gsm.operator.alpha" -> p.networkOperatorName;
            case "gsm.sim.operator.iso-country", "gsm.operator.iso-country" -> p.simCountryIso;
            case "ro.mediatek.platform" -> (p.board != null && p.board.toLowerCase().startsWith("mt")) ? p.board : "";
            case "ro.arch" -> (p.board != null && p.board.toLowerCase().startsWith("exynos")) ? p.board : "";
            case "ro.chipname", "ro.hardware.chipname" -> p.board != null ? p.board : "";
            default -> "";
        };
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
        long startTicks = 9_000L + (pid % 8_000);
        long vSize = p.effectiveRamTotalKb() * 1400L;
        String line = pid + " (" + p.packageName + ") S 942 942 0 0 -1 1077936448 48210 0 120 0 1420 380 0 0 20 0 42 0 "
                + startTicks + " " + vSize + " 54120 18446744073709551615 1 1 0 0 0 0 4612 0 1073775864 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
        return line.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcCpuInfo(DeviceProfileConfig p) {
        String hw = p.cpuHardware == null ? "" : p.cpuHardware.toLowerCase();
        String board = p.board == null ? "" : p.board.toLowerCase();
        boolean isQcom = hw.contains("qualcomm") || hw.contains("sm") || board.contains("pineapple") || board.contains("marble") || board.contains("kalama");
        boolean isMtk = board.startsWith("mt") || hw.contains("mediatek") || hw.contains("mt");
        String bogomips = isMtk ? "26.00" : (isQcom ? "38.40" : "49.15");
        String implementer = isQcom && (hw.contains("sm8650") || hw.contains("sm7475") || hw.contains("pineapple") || hw.contains("marble")) ? "0x41" : (isMtk ? "0x41" : "0x41");
        String littlePart = isMtk ? "0xd05" : (hw.contains("sm8650") ? "0xd80" : "0xd46");
        String midPart = hw.contains("sm8650") ? "0xd81" : (hw.contains("sm7475") ? "0xd47" : "0xd47");
        String bigPart = hw.contains("sm8650") ? "0xd82" : (hw.contains("sm7475") ? "0xd44" : "0xd48");
        StringBuilder sb = new StringBuilder();
        sb.append("Processor\t: AArch64 Processor rev 1 (").append(p.cpuArch).append(")\n");
        int cores = Math.max(4, p.cpuCores);
        for (int i = 0; i < cores; i++) {
            String part = i < 4 ? littlePart : (i < cores - 1 ? midPart : bigPart);
            sb.append("processor\t: ").append(i).append("\n");
            sb.append("BogoMIPS\t: ").append(bogomips).append("\n");
            sb.append("Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n");
            sb.append("CPU implementer\t: ").append(implementer).append("\n");
            sb.append("CPU architecture: 8\n");
            sb.append("CPU variant\t: 0x2\n");
            sb.append("CPU part\t: ").append(part).append("\n");
            sb.append("CPU revision\t: 1\n\n");
        }
        sb.append("Hardware\t: ").append(p.cpuHardware).append("\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcSelfMaps(DeviceProfileConfig p) {
        return buildProcSelfMaps(p, 0x122c0000L, 0x204000L);
    }

    public static byte[] buildProcSelfMaps(DeviceProfileConfig p, long moduleBase, long moduleSize) {
        String pkg = p.packageName;
        String apkDir = p.androidApkDir();
        long inoMs = p.effectiveInode("libmetasec_ov.so", 310_000L);
        long inoEnc = p.effectiveInode("libEncryptor.so", 310_000L);
        long inoCxx = p.effectiveInode("libc++_shared.so", 310_000L);
        long inoArt = p.effectiveInode("boot.art", 90_000L);
        long base = moduleBase > 0L ? moduleBase : 0x122c0000L;
        long size = moduleSize > 0x1dc000L ? moduleSize : 0x204000L;
        long rxEnd = base + 0x1d8000L;
        long rwStart = base + 0x1dc000L;
        long rwEnd = (base + size + 0xfffL) & ~0xfffL;
        String maps = String.format("%x-%x r-xp 00000000 fe:22 %d                             %s/lib/arm64/libmetasec_ov.so\n", base, rxEnd, inoMs, apkDir)
                + String.format("%x-%x rw-p 001d8000 fe:22 %d                             %s/lib/arm64/libmetasec_ov.so\n", rwStart, rwEnd, inoMs, apkDir)
                + "12c00000-13000000 rw-p 00000000 00:00 0                                  [anon:dalvik-main space (region space)]\n"
                + String.format("6f800000-6fa80000 rw-p 00000000 fe:09 %d                             /data/dalvik-cache/arm64/system@framework@boot.art\n", inoArt)
                + "7540400000-7540411000 r-xp 00000000 fe:22 " + inoEnc + "                         " + apkDir + "/lib/arm64/libEncryptor.so\n"
                + "7540421000-7540423000 rw-p 00011000 fe:22 " + inoEnc + "                         " + apkDir + "/lib/arm64/libEncryptor.so\n"
                + "7540600000-75406e1000 r-xp 00000000 fe:22 " + inoCxx + "                         " + apkDir + "/lib/arm64/libc++_shared.so\n"
                + "76e0000000-76e00c8000 r-xp 00000000 07:38 89                             /apex/com.android.runtime/lib64/bionic/libc.so\n"
                + "76e0100000-76e0134000 r-xp 00000000 07:38 92                             /apex/com.android.runtime/lib64/bionic/libm.so\n"
                + "76e0180000-76e0188000 r-xp 00000000 07:38 95                             /apex/com.android.runtime/lib64/bionic/libdl.so\n"
                + "76e0200000-76e0340000 r-xp 00000000 07:38 104                            /apex/com.android.art/lib64/libart.so\n"
                + "76f0000000-76f0038000 r-xp 00000000 07:38 112                            /system/bin/linker64\n"
                + "7ff0000000-7ff0800000 rw-p 00000000 00:00 0                              [stack]\n";
        return maps.getBytes(StandardCharsets.UTF_8);
    }

    /** Build 64-bit little-endian ELF auxiliary vector (/proc/self/auxv) matching /proc/cpuinfo AT_HWCAP (0x119fff). */
    public static byte[] buildProcSelfAuxv() {
        ByteBuffer buf = ByteBuffer.allocate(8 * 16).order(ByteOrder.LITTLE_ENDIAN);
        buf.putLong(6L).putLong(4096L);       // AT_PAGESZ = 4096
        buf.putLong(16L).putLong(0x119fffL);  // AT_HWCAP = fp|asimd|evtstrm|aes|pmull|sha1|sha2|crc32|atomics|fphp|asimdhp
        buf.putLong(26L).putLong(0x18fL);     // AT_HWCAP2 = dcpop|asimdrdm|lrcpc|asimddp
        buf.putLong(17L).putLong(100L);       // AT_CLKTCK = 100
        buf.putLong(23L).putLong(0L);         // AT_SECURE = 0
        buf.putLong(0L).putLong(0L);          // AT_NULL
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

    public static byte[] buildProcNetUnix() {
        String netUnix = "Num       RefCount Protocol Flags    Type St Inode Path\n"
                + "0000000000000000: 00000002 00000000 00010000 0001 01 18421 /dev/socket/logdw\n"
                + "0000000000000000: 00000002 00000000 00010000 0001 01 19204 /dev/socket/zygote\n";
        return netUnix.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildCpuRange(DeviceProfileConfig p) {
        int cores = Math.max(4, p.cpuCores);
        return ("0-" + (cores - 1) + "\n").getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcStat(DeviceProfileConfig p) {
        int cores = Math.max(4, p.cpuCores);
        long btime = Math.max(1_700_000_000L, (System.currentTimeMillis() / 1000L) - 86_400L);
        StringBuilder sb = new StringBuilder();
        sb.append("cpu  142810 18420 92410 1842910 3120 0 4210 0 0 0\n");
        for (int i = 0; i < cores; i++) {
            sb.append("cpu").append(i).append(" 18210 2310 11420 230410 390 0 520 0 0 0\n");
        }
        sb.append("intr 8421024 0 0 0\n");
        sb.append("ctxt 19482104\n");
        sb.append("btime ").append(btime).append("\n");
        sb.append("processes 24810\n");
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
                + "ro.sf.lcd_density=" + p.densityDpi + "\n"
                + "ro.debuggable=0\n"
                + "ro.secure=1\n"
                + "# end build properties\n";
        return sb.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] buildProcSelfStatus(DeviceProfileConfig p) {
        int pid = p.effectivePid();
        int uid = p.effectiveUid();
        String status = "Name:\t" + p.packageName + "\n"
                + "Umask:\t0077\n"
                + "State:\tR (running)\n"
                + "Tgid:\t" + pid + "\n"
                + "Ngid:\t0\n"
                + "Pid:\t" + pid + "\n"
                + "PPid:\t942\n"
                + "TracerPid:\t0\n"
                + "Uid:\t" + uid + "\t" + uid + "\t" + uid + "\t" + uid + "\n"
                + "Gid:\t" + uid + "\t" + uid + "\t" + uid + "\t" + uid + "\n"
                + "FDSize:\t512\n"
                + "Threads:\t42\n"
                + "Seccomp:\t2\n";
        return status.getBytes(StandardCharsets.UTF_8);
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
}
