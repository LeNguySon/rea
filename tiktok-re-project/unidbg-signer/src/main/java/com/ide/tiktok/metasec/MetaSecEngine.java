package com.ide.tiktok.metasec;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.LibraryResolver;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidARM64Emulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.wrapper.DvmLong;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.github.unidbg.virtualmodule.android.AndroidModule;
import com.github.unidbg.virtualmodule.android.JniGraphics;
import com.github.unidbg.virtualmodule.android.MediaNdkModule;
import com.github.unidbg.worker.Worker;
import com.ide.tiktok.metasec.jni.BuildAndRuntimeJniTemplate;
import com.ide.tiktok.metasec.jni.ContextAndPackageJniTemplate;
import com.ide.tiktok.metasec.jni.HardwareSensorsAndDisplayJniTemplate;
import com.ide.tiktok.metasec.jni.JniMockContext;
import com.ide.tiktok.metasec.jni.MetaSecBridgeJniTemplate;
import com.ide.tiktok.metasec.jni.ModularJniRouter;
import com.ide.tiktok.metasec.jni.SystemServicesJniTemplate;
import com.ide.tiktok.metasec.patch.NativePatchManager;
import com.ide.tiktok.metasec.patch.PatchConfig;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.File;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitOption;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileAttribute;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * Unidbg ARM64 Emulation Worker for TikTok libmetasec_ov.so.
 * Implements:
 * - Phase 2: NativeMemoryGuard lifecycle (scoped allocation freeing + BaseVM
 * localRef purging) + 110.7KB CoW PT_LOAD[1] Snapshot.
 * - Phase 3.1: Modular JNI Mock Templates via ModularJniRouter
 * (BuildAndRuntime, ContextAndPackage, SystemServices, MetaSecBridge)
 * driven by external JSON DeviceProfileConfig & monotonically advancing
 * SystemClock.
 * - Phase 3.2: SandboxVfsResolver IOResolver (/proc/cpuinfo, /proc/self/maps,
 * /proc/self/auxv, /proc/self/mountinfo, /proc/net/unix,
 * /system/build.prop, /proc/self/status) + SystemPropertyHook
 * (__system_property_get).
 * - Phase 4: ResilientARM64SyscallHandler (ptrace=0, sanitized Android 14
 * uname) + SIGSEGV EventMemHook recovery.
 */
public final class MetaSecEngine implements MetaSecWorker, Worker {
    public static final int OP_DECRYPT_STR = 0x1000001;
    public static final int OP_SDK_INIT = 0x1000003;
    public static final int OP_APP_REGISTER = 0x4000001;
    public static final int OP_APP_GET = 0x4000002;
    public static final int OP_SIGN_HTTP = 0x3000001;
    public static final int OP_SIGN_WS = 0x6000001;
    public static final int OP_HANDLER_N2 = 0x2000001;
    public static final int OP_HANDLER_O2 = 0x3000001;
    public static final int OP_SET_DEVICE_ID = 0x2000002;
    public static final int OP_SET_INSTALL_ID = 0x2000003;
    public static final int OP_SET_SESSION_ID = 0x2000004;
    public static final int OP_SET_CHANNEL = OP_SET_SESSION_ID;
    public static final int OP_GET_SEC_DEVICE_TOKEN = 0x2000007;
    public static final int OP_SET_COLLECT_MODE = 0x2000009;
    public static final int OP_FRAME_SIGN = 0x200000a;
    public static final int OP_UPDATE_MS_SETTINGS = 0x200000b;
    private static final int DEFAULT_COLLECT_MODE = 504;
    private static final String DEFAULT_APP_ID = "1233";
    private static final byte[] A3_SDK_VER_CIPHER = new byte[] { 62, 97, 16, 3, 91, 125, 116, 66, 62, 36, 41, 61, 85,
            69, 10, 97, 105 };
    private static final long MAX_REQUESTS_BEFORE_RECYCLE = Long.getLong("metasec.worker.maxRequests", 5000L);
    private static final long MAX_BOOTSTRAPS_BEFORE_RECYCLE = Long.getLong("metasec.worker.maxBootstraps", 48L);
    private static final long MAX_DYNARMIC_REQUESTS_BEFORE_RECYCLE = Long.getLong("metasec.worker.dynarmicMaxRequests", 25000L);
    private static final long MAX_DYNARMIC_BOOTSTRAPS_BEFORE_RECYCLE = Long.getLong("metasec.worker.dynarmicMaxBootstraps", 120L);
    private static final boolean IS_WINDOWS = System.getProperty("os.name", "")
            .toLowerCase(java.util.Locale.ROOT)
            .contains("win");
    private static final ReentrantLock UNICORN_PROCESS_LOCK = new ReentrantLock(true);
    private static final ObjectMapper JSON_MAPPER = new ObjectMapper();

    private final AndroidEmulator emulator;
    private final VM vm;
    private final int libraryResolverSdk = 33;
    private final Module module;
    private final DvmClass nativeBridge;
    private final DvmClass appContextClass;
    private final Path workDir;
    private volatile DvmObject<?> appContext;
    private byte[] emutlsVarsSnapshot;
    private byte[] jniTlsSnapshot;
    private byte[] emutlsCtrlSnapshot;
    private final Map<String, String> prefStore = new LinkedHashMap<>();
    private final Map<String, String> goldenPrefStore = new LinkedHashMap<>();
    private final Map<String, long[]> sessionProgressByIdentity;
    private final Supplier<DeviceProfileConfig> defaultProfileSupplier;
    private final SandboxVfsResolver vfsResolver;
    private final ResilientARM64SyscallHandler syscallHandler;
    private final NativeMemoryGuard memoryGuard;
    private final NpthDlVirtualModule npthDlModule;
    private final ModularJniRouter jniRouter;
    private final UnidbgAuditTraceLogger auditLogger;
    private final NativePatchManager patchManager = new NativePatchManager();
    private final ApkVersionSignatureSpec.Spec soSpec;
    private final ApkVersionSignatureSpec.ElfRwWindow rwWindow;
    private final AtomicLong invocationCount = new AtomicLong(0);
    private final AtomicLong bootstrapCount = new AtomicLong(0);
    private final AtomicLong sessionCacheHits = new AtomicLong(0);
    private final AtomicLong sessionHandleRef = new AtomicLong(0L);
    private final boolean unicornBackend;
    private final boolean unicornActive;

    private volatile DeviceProfileConfig baseProfile;
    private volatile DeviceProfileConfig activeProfile;
    private volatile String activeSessionScopeKey = "boot";
    private volatile boolean ready;
    private volatile boolean sdkInitialized;
    private String sdkVersionStr = "v05.03.05-alpha.2";
    private String deviceId;
    private String installId;
    private volatile String boundSessionIdentityKey = "";
    private boolean bootstrappingSdk = false;

    public MetaSecEngine() throws Exception {
        this(DeviceProfileConfig::loadDefault, resolveDefaultBackend(), ApkVersionSignatureSpec.DEFAULT_APK_VERSION);
    }

    public MetaSecEngine(DeviceProfileConfig initialProfile) throws Exception {
        this(
                () -> initialProfile != null ? initialProfile : DeviceProfileConfig.loadDefault(),
                resolveDefaultBackend(),
                initialProfile != null ? initialProfile.appVersion : null);
    }

    public MetaSecEngine(Supplier<DeviceProfileConfig> defaultProfileSupplier) throws Exception {
        this(defaultProfileSupplier, resolveDefaultBackend(), null);
    }

    public MetaSecEngine(Supplier<DeviceProfileConfig> defaultProfileSupplier, String requestedBackend) throws Exception {
        this(defaultProfileSupplier, requestedBackend, null);
    }

    public MetaSecEngine(
            Supplier<DeviceProfileConfig> defaultProfileSupplier,
            String requestedBackend,
            String targetApkVersion
    ) throws Exception {
        this(defaultProfileSupplier, requestedBackend, targetApkVersion, null);
    }

    public static Map<String, long[]> createBoundedSessionProgressMap() {
        return java.util.Collections.synchronizedMap(
                new java.util.LinkedHashMap<String, long[]>(256, 0.75f, true) {
                    @Override
                    protected boolean removeEldestEntry(Map.Entry<String, long[]> eldest) {
                        return size() > 4096;
                    }
                });
    }

    public static long[] claimBoundedProgress(
            Map<String, long[]> map,
            String targetKey,
            long nativeCur,
            long fallbackColdSec) {
        synchronized (map) {
            long[] prev = map.get(targetKey);
            long prevSeq = prev != null ? prev[0] : 0L;
            long nextSeq = Math.max(nativeCur + 1L, prevSeq + 1L);
            long cs = (prev != null && prev[1] > 0L) ? prev[1] : fallbackColdSec;
            long[] next = new long[] { nextSeq, cs };
            map.put(targetKey, next);
            return next;
        }
    }

    public MetaSecEngine(
            Supplier<DeviceProfileConfig> defaultProfileSupplier,
            String requestedBackend,
            String targetApkVersion,
            Map<String, long[]> sharedSessionProgress
    ) throws Exception {
        this.sessionProgressByIdentity = sharedSessionProgress != null
                ? sharedSessionProgress
                : createBoundedSessionProgressMap();
        this.defaultProfileSupplier = defaultProfileSupplier != null ? defaultProfileSupplier : DeviceProfileConfig::loadDefault;
        String effBackend = requestedBackend == null ? "dynarmic" : requestedBackend.trim().toLowerCase(java.util.Locale.ROOT);
        boolean useDynarmic = "dynarmic".equals(effBackend) || "auto".equals(effBackend);
        DeviceProfileConfig initial = this.defaultProfileSupplier.get();
        DeviceProfileConfig base = initial != null ? initial.copy() : DeviceProfileConfig.loadDefault();
        String effVersion = (targetApkVersion != null && !targetApkVersion.isBlank())
                ? targetApkVersion.trim()
                : (base.appVersion != null && !base.appVersion.isBlank()
                        ? base.appVersion.trim()
                        : ApkVersionSignatureSpec.DEFAULT_APK_VERSION);
        this.soSpec = ApkVersionSignatureSpec.forVersion(effVersion);
        if (!this.soSpec.appVersion().equals(base.appVersion)) {
            base.appVersion = this.soSpec.appVersion();
            base.versionCode = this.soSpec.versionCode();
            base.manifestVersionCode = this.soSpec.manifestVersionCode();
            base.sdkVersionStr = this.soSpec.sdkVersionStr();
        }
        this.baseProfile = base;
        this.activeProfile = this.baseProfile.copy();
        this.deviceId = this.activeProfile.deviceId;
        this.installId = this.activeProfile.installId;
        this.sdkVersionStr = this.soSpec.appRegisterSdkVer();

        this.workDir = Files.createTempDirectory("tiktok-metasec-", new FileAttribute[0]);
        File metasec = this.materializeResource(this.soSpec.soResourcePath("libmetasec_ov.so"), "libmetasec_ov.so");
        File cxx = this.materializeResource(this.soSpec.soResourcePath("libc++_shared.so"), "libc++_shared.so");

        final ResilientARM64SyscallHandler[] handlerHolder = new ResilientARM64SyscallHandler[1];
        AndroidEmulatorBuilder builder = new AndroidEmulatorBuilder(true) {
            @Override
            public AndroidEmulator build() {
                return new AndroidARM64Emulator(this.processName, this.rootDir, this.backendFactories) {
                    @Override
                    protected com.github.unidbg.memory.Memory createMemory(
                            UnixSyscallHandler<AndroidFileIO> syscallHandler,
                            String[] envs) {
                        return new AslrRuntimeSupport.AslrAndroidElfLoader(
                                this, syscallHandler, activeProfile.effectiveProcessEnvArray());
                    }

                    @Override
                    protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                        ResilientARM64SyscallHandler h = new ResilientARM64SyscallHandler(svcMemory, activeProfile);
                        handlerHolder[0] = h;
                        return h;
                    }
                };
            }
        };
        boolean dynarmicAttached = false;
        if (useDynarmic) {
            dynarmicAttached = tryAddBackendFactory(builder, "com.github.unidbg.arm.backend.DynarmicFactory");
            if (!dynarmicAttached) {
                tryAddBackendFactory(builder, "com.github.unidbg.arm.backend.Unicorn2Factory");
            }
        } else {
            tryAddBackendFactory(builder, "com.github.unidbg.arm.backend.Unicorn2Factory");
        }
        this.unicornActive = !dynarmicAttached;
        this.unicornBackend = IS_WINDOWS && !dynarmicAttached;
        this.lockUnicorn();
        boolean initOk = false;
        UnidbgAuditTraceLogger createdLogger = null;
        try {
            builder.setProcessName(this.activeProfile.packageName);
            this.emulator = builder.build();
            this.syscallHandler = handlerHolder[0];

            Memory memory = this.emulator.getMemory();
            memory.setLibraryResolver(
                    (LibraryResolver) new AslrRuntimeSupport.SdkAlignedAndroidResolver(this.libraryResolverSdk));

            // Phase 3.2: Install Virtual File System IOResolver & SystemPropertyHook
            createdLogger = UnidbgAuditTraceLogger.fromSystemProperty(
                    () -> this.activeSessionScopeKey,
                    () -> {
                        String override = System.getProperty("metasec.audit.profile_id", "").trim();
                        if (!override.isEmpty()) {
                            return override;
                        }
                        return this.activeProfile != null ? this.activeProfile.model : "";
                    });
            this.auditLogger = createdLogger;
            if (this.syscallHandler != null) {
                this.syscallHandler.setAuditLogger(this.auditLogger);
            }
            this.vfsResolver = new SandboxVfsResolver(this.activeProfile);
            this.vfsResolver.setAuditLogger(this.auditLogger);
            this.emulator.getSyscallHandler().addIOResolver(
                    SandboxVfsResolver.createAndroidFilesIoResolver(
                            this.workDir,
                            () -> this.activeProfile,
                            () -> this.activeSessionScopeKey));
            this.emulator.getSyscallHandler().addIOResolver(this.vfsResolver);
            this.vfsResolver.installSystemPropertyHook(this.emulator);

            File apk = MetaSecEngine.resolveApk();
            if (apk != null) {
                this.vm = this.emulator.createDalvikVM(apk);
            } else {
                this.vm = this.emulator.createDalvikVM();
            }
            ModularJniRouter.ensureClassHierarchies(this.vm);

            this.appContextClass = this.vm.resolveClass(
                    "android/app/Application",
                    new DvmClass[] { this.vm.resolveClass("android/content/ContextWrapper",
                            new DvmClass[] { this.vm.resolveClass("android/content/Context", new DvmClass[0]) }) });
            this.appContext = this.appContextClass.newObject(null);

            // Phase 3.1: Composable Modular JNI Mock Templates Router
            JniMockContext jniCtx = new JniMockContext(
                    () -> this.activeProfile,
                    this.workDir,
                    () -> this.appContext,
                    this.prefStore,
                    this.sessionHandleRef);
            this.jniRouter = new ModularJniRouter(jniCtx)
                    .install(new BuildAndRuntimeJniTemplate())
                    .install(new ContextAndPackageJniTemplate())
                    .install(new SystemServicesJniTemplate())
                    .install(new HardwareSensorsAndDisplayJniTemplate())
                    .install(new MetaSecBridgeJniTemplate());
            this.jniRouter.setAuditLogger(this.auditLogger);
            this.vm.setJni(this.jniRouter);
            this.vm.setVerbose(Boolean.getBoolean("metasec.verbose"));

            // Phase 2.2 & 4.1: Native Memory Guard & SIGSEGV Trap Hook
            this.memoryGuard = new NativeMemoryGuard(this.emulator, this.vm);

            // Register Virtual NDK Modules (libandroid.so, libmediandk.so Widevine DRM,
            // libjnigraphics.so, libnpth_dl.so)
            new AndroidModule(this.emulator, this.vm).register(memory);
            new MediaNdkModule(this.emulator, this.vm).register(memory);
            new JniGraphics(this.emulator, this.vm).register(memory);
            this.npthDlModule = new NpthDlVirtualModule(this.emulator, this.vm);
            this.npthDlModule.register(memory);
            this.vfsResolver.setNpthDlModule(this.npthDlModule);
            NpthDlVirtualModule.installArtMethodBridge(this.emulator, this.vm, () -> this.activeProfile, jniCtx);

            DvmClass k = this.vm.resolveClass("ms/bd/o/k", new DvmClass[0]);
            DvmClass a0 = this.vm.resolveClass("ms/bd/o/a0", new DvmClass[] { k });
            this.vm.resolveClass("com/bytedance/mobsec/metasec/ov/MS", new DvmClass[] { a0 });
            DvmClass b0 = this.vm.resolveClass("ms/bd/o/b0", new DvmClass[0]);
            this.vm.resolveClass("com/bytedance/mobsec/metasec/ov/MSB", new DvmClass[] { b0 });
            this.nativeBridge = k;

            this.vm.loadLibrary(cxx, false);
            DalvikModule dm;
            try {
                dm = this.vm.loadLibrary(metasec, true);
            } catch (Throwable ex) {
                dm = this.vm.loadLibrary(metasec, false);
            }
            this.module = dm.getModule();
            this.rwWindow = ApkVersionSignatureSpec.parseElfRwWindow(
                    metasec.toPath(),
                    this.soSpec.rwVaddrFallback(),
                    this.module.size);
            this.vfsResolver.setLoadedModuleRange(this.module.base, this.module.size);
            try {
                this.patchManager.apply(
                        this.emulator, this.module, metasec.toPath(), this.soSpec, "libmetasec_ov.so",
                        PatchConfig.fromSystemProperty(), this.npthDlModule, this.auditLogger);
            } catch (Throwable patchErr) {
                try {
                    this.close();
                } catch (Exception ignored) {
                }
                throw patchErr instanceof Exception ex ? ex : new RuntimeException(patchErr);
            }
            if ("48.4.2".equals(this.soSpec.appVersion()) && this.module != null) {
                long signModePatchAddr = this.module.base + 0x5f920L;
                byte[] origInsn = this.emulator.getBackend().mem_read(signModePatchAddr, 4);
                if (origInsn.length == 4
                        && (origInsn[0] & 0xFF) == 0x01
                        && (origInsn[1] & 0xFF) == 0x27
                        && (origInsn[2] & 0xFF) == 0x80
                        && (origInsn[3] & 0xFF) == 0x52) {
                    // Replace `mov w1, #0x138 (312)` with `mov w1, #0x171 (369)` to match Cronet mode.
                    this.emulator.getBackend().mem_write(
                            signModePatchAddr,
                            new byte[] {0x21, 0x2E, (byte) 0x80, 0x52});
                    try {
                        this.emulator.getBackend().removeJitCodeCache(signModePatchAddr, signModePatchAddr + 4L);
                    } catch (Throwable ignored) {
                    }
                }
            }
            try {
                dm.callJNI_OnLoad((Emulator<?>) this.emulator);
            } catch (Throwable ex) {
                System.out.println("[metasec] JNI_OnLoad incomplete: " + ex);
            }
            this.goldenPrefStore.clear();
            this.memoryGuard.cleanupAfterRequest();
            this.memoryGuard.captureGoldenCpuSnapshot();
            int writableLen = (int) Math.min(this.rwWindow.memSize(), Math.max(0L, this.module.size - this.rwWindow.vaddrStart()));
            this.memoryGuard.captureGoldenMemorySnapshot(this.module.base + this.rwWindow.vaddrStart(), writableLen);
            this.capturePreBootstrapArenaSnapshot();
            this.bootstrapSdk(this.activeProfile.appId, this.deviceId, this.installId);
            this.capturePersistentTlsDescriptors();
            this.ready = true;
            if (dynarmicAttached) {
                try {
                    String dynWarmUrl = "https://" + regionHostForProfile(this.activeProfile)
                            + "/aweme/v1/feed/?aid=" + this.activeProfile.appId;
                    for (int w = 0; w < 3; w++) {
                        Map<String, String> warmOut = this.sign(dynWarmUrl, new String[0]);
                        if (!hasSignHeadersPresent(warmOut)) {
                            throw new IllegalStateException("dynarmic warm-up sign missing x-argus/x-gorgon");
                        }
                    }
                    this.memoryGuard.cleanupAfterRequest();
                } catch (Throwable warmErr) {
                    this.ready = false;
                    try {
                        this.close();
                    } catch (Exception ignored) {
                    }
                    throw warmErr instanceof Exception ex ? ex : new RuntimeException(warmErr);
                }
            }
            if (!this.resetAfterRequest()) {
                this.ready = false;
                try {
                    this.close();
                } catch (Exception ignored) {
                }
                throw new IllegalStateException("initial worker CoW arena reset failed");
            }
            this.invocationCount.set(0L);
            initOk = true;
        } finally {
            if (!initOk && createdLogger != null) {
                createdLogger.close();
            }
            this.unlockUnicorn();
        }
    }

    private void lockUnicorn() {
        if (this.unicornBackend) {
            UNICORN_PROCESS_LOCK.lock();
        }
    }

    private void unlockUnicorn() {
        if (this.unicornBackend) {
            UNICORN_PROCESS_LOCK.unlock();
        }
    }

    public static boolean tryAddBackendFactory(AndroidEmulatorBuilder builder, String className) {
        try {
            Class<?> cls = Class.forName(className);
            Object instance = cls.getConstructor(boolean.class).newInstance(Boolean.TRUE);
            if (instance instanceof BackendFactory factory) {
                builder.addBackendFactory(factory);
                return true;
            }
        } catch (ClassNotFoundException ignored) {
        } catch (Throwable err) {
            System.err.println("[metasec] backend factory unavailable (" + className + "): " + err);
        }
        return false;
    }

    private static String resolveDefaultBackend() {
        String s = System.getProperty("metasec.backend",
                System.getenv().getOrDefault("METASEC_BACKEND", IS_WINDOWS ? "unicorn2" : "dynarmic"));
        if (s == null || s.trim().isEmpty()) {
            return IS_WINDOWS ? "unicorn2" : "dynarmic";
        }
        return s.trim().toLowerCase(java.util.Locale.ROOT);
    }

    private void syncBaseProfileFromSupplier() {
        DeviceProfileConfig latest = this.defaultProfileSupplier.get();
        if (latest != null) {
            DeviceProfileConfig copy = latest.copy();
            if (this.soSpec != null && !this.soSpec.appVersion().equals(copy.appVersion)) {
                copy.appVersion = this.soSpec.appVersion();
                copy.versionCode = this.soSpec.versionCode();
                copy.manifestVersionCode = this.soSpec.manifestVersionCode();
                copy.sdkVersionStr = this.soSpec.sdkVersionStr();
            }
            this.baseProfile = copy;
        }
    }

    private void capturePreBootstrapArenaSnapshot() {
        int rwLen = (int) Math.min(this.rwWindow.memSize(), Math.max(0L, this.module.size - this.rwWindow.vaddrStart()));
        if (rwLen <= 0) {
            return;
        }
        List<long[]> ranges = new ArrayList<>();
        ranges.add(new long[] {
                this.module.base + this.rwWindow.vaddrStart(),
                rwLen
        });
        this.memoryGuard.capturePreBootstrapArena(ranges);
    }

    public static String computeSessionIdentityKey(DeviceProfileConfig p, String reqDid, String reqIid) {
        if (p == null) {
            return "";
        }
        DeviceProfileConfig merged = p.copy();
        applyRequestIds(merged, reqDid, reqIid, null);
        return computeSessionIdentityKey(merged);
    }

    private static void applyRequestIds(DeviceProfileConfig target, String reqDid, String reqIid,
            DeviceProfileConfig fallback) {
        if (reqDid != null && !reqDid.isEmpty()) {
            target.deviceId = reqDid;
        } else if (fallback != null && (target.deviceId == null || target.deviceId.isEmpty())) {
            target.deviceId = fallback.deviceId;
        }
        if (reqIid != null && !reqIid.isEmpty()) {
            target.installId = reqIid;
        } else if (fallback != null && (target.installId == null || target.installId.isEmpty())) {
            target.installId = fallback.installId;
        }
    }

    public static String computeSessionIdentityKey(DeviceProfileConfig p) {
        if (p == null) {
            return "";
        }
        try {
            Map<String, Object> map = new LinkedHashMap<>(p.toJsonObject());
            map.remove("signSeq");
            map.remove("coldStartSec");
            map.remove("requestTimestampMs");
            map.remove("uptimeSec");
            byte[] jsonBytes = JSON_MAPPER.writeValueAsBytes(map);
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(jsonBytes);
            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest) {
                sb.append(String.format("%02x", b & 0xFF));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private void syncNativeSequenceAndInstallTime(DeviceProfileConfig p) {
        this.syncNativeSequenceAndInstallTime(p, 0L);
    }

    private void syncNativeSequenceAndInstallTime(DeviceProfileConfig p, long seqOverride) {
        if (p == null || this.module == null || !this.soSpec.hasVerifiedTlsOffsets()) {
            return;
        }
        if (!this.rwWindow.contains(this.soSpec.bssSignSeqOff(), 8)
                || !this.rwWindow.contains(this.soSpec.bssInitTsOff(), 8)) {
            return;
        }
        try {
            long effSeq = Math.max(1L, seqOverride > 0L ? seqOverride : p.signSeq);
            byte[] seqBytes = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(effSeq - 1L).array();
            this.emulator.getBackend().mem_write(this.module.base + this.soSpec.bssSignSeqOff(), seqBytes);

            long effInstallSec = p.effectiveInitTsSec(p.requestTimestampMs);
            byte[] tsBytes = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(effInstallSec).array();
            this.emulator.getBackend().mem_write(this.module.base + this.soSpec.bssInitTsOff(), tsBytes);
        } catch (Throwable ignored) {
        }
    }

    private void capturePersistentTlsDescriptors() {
        if (this.module == null || !this.soSpec.hasVerifiedTlsOffsets()) {
            return;
        }
        try {
            var be = this.emulator.getBackend();
            if (this.jniTlsSnapshot == null
                    && this.rwWindow.contains(this.soSpec.bssJniTlsOff(), this.soSpec.bssJniTlsLen())) {
                byte[] jniTls = be.mem_read(this.module.base + this.soSpec.bssJniTlsOff(), this.soSpec.bssJniTlsLen());
                if (jniTls != null && jniTls.length == this.soSpec.bssJniTlsLen()) {
                    int onceVal = ByteBuffer.wrap(jniTls).order(ByteOrder.LITTLE_ENDIAN).getInt(0);
                    if (onceVal != 0) {
                        this.jniTlsSnapshot = jniTls;
                    }
                }
            }
            if ((this.emutlsCtrlSnapshot == null || this.emutlsVarsSnapshot == null)
                    && this.rwWindow.contains(this.soSpec.bssEmutlsCtrlOff(), this.soSpec.bssEmutlsCtrlLen())
                    && this.rwWindow.contains(this.soSpec.dataEmutlsVarsOff(), this.soSpec.dataEmutlsVarsLen())) {
                byte[] ctrl = be.mem_read(this.module.base + this.soSpec.bssEmutlsCtrlOff(), this.soSpec.bssEmutlsCtrlLen());
                if (ctrl != null && ctrl.length == this.soSpec.bssEmutlsCtrlLen()) {
                    ByteBuffer bb = ByteBuffer.wrap(ctrl).order(ByteOrder.LITTLE_ENDIAN);
                    int keyCreated = bb.getInt(4);
                    int onceVal = bb.getInt(8);
                    if (keyCreated != 0 && onceVal != 0) {
                        this.emutlsCtrlSnapshot = ctrl;
                        byte[] vars = be.mem_read(
                                this.module.base + this.soSpec.dataEmutlsVarsOff(),
                                this.soSpec.dataEmutlsVarsLen());
                        if (vars != null && vars.length == this.soSpec.dataEmutlsVarsLen()) {
                            this.emutlsVarsSnapshot = vars;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private void restorePersistentTlsDescriptors() {
        if (this.module == null || !this.soSpec.hasVerifiedTlsOffsets()) {
            return;
        }
        try {
            var be = this.emulator.getBackend();
            if (this.jniTlsSnapshot != null
                    && this.rwWindow.contains(this.soSpec.bssJniTlsOff(), this.jniTlsSnapshot.length)) {
                be.mem_write(this.module.base + this.soSpec.bssJniTlsOff(), this.jniTlsSnapshot);
            }
            if (this.emutlsCtrlSnapshot != null
                    && this.rwWindow.contains(this.soSpec.bssEmutlsCtrlOff(), this.emutlsCtrlSnapshot.length)) {
                be.mem_write(this.module.base + this.soSpec.bssEmutlsCtrlOff(), this.emutlsCtrlSnapshot);
            }
            if (this.emutlsVarsSnapshot != null
                    && this.rwWindow.contains(this.soSpec.dataEmutlsVarsOff(), this.emutlsVarsSnapshot.length)) {
                be.mem_write(this.module.base + this.soSpec.dataEmutlsVarsOff(), this.emutlsVarsSnapshot);
            }
        } catch (Throwable ignored) {
        }
    }

    private void refreshAppContextForBootstrap() {
        DvmObject<?> previous = this.appContext;
        if (previous != null) {
            this.memoryGuard.removeGlobalObject(previous);
        }
        this.appContext = this.appContextClass.newObject(null);
    }

    private long restorePreBootstrapArenaAndTls() {
        this.capturePersistentTlsDescriptors();
        long restoredUs = this.memoryGuard.restorePreBootstrapArenaMicros();
        if (restoredUs > 0L) {
            this.restorePersistentTlsDescriptors();
            this.refreshAppContextForBootstrap();
        }
        return restoredUs;
    }

    private void restorePrefStoreFromGolden(DeviceProfileConfig p) {
        this.prefStore.clear();
        this.prefStore.putAll(this.goldenPrefStore);
        this.seedPrefStoreFromProfile(p);
    }

    private long readNativeSignSeq() {
        if (this.module == null || !this.soSpec.hasVerifiedTlsOffsets()
                || !this.rwWindow.contains(this.soSpec.bssSignSeqOff(), 8)) {
            return Math.max(1L, this.activeProfile != null ? this.activeProfile.signSeq : 1L);
        }
        try {
            byte[] raw = this.emulator.getBackend().mem_read(this.module.base + this.soSpec.bssSignSeqOff(), 8);
            long seq = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).getLong();
            return Math.max(1L, seq);
        } catch (Throwable ignored) {
            return Math.max(1L, this.activeProfile != null ? this.activeProfile.signSeq : 1L);
        }
    }

    private void recordCurrentSessionProgress() {
        String key = this.boundSessionIdentityKey;
        if (key == null || key.isEmpty()) {
            return;
        }
        long seq = this.readNativeSignSeq();
        long fallbackCold = this.activeProfile != null
                ? this.activeProfile.effectiveInitTsSec(System.currentTimeMillis())
                : (System.currentTimeMillis() / 1000L);
        synchronized (this.sessionProgressByIdentity) {
            long[] prev = this.sessionProgressByIdentity.get(key);
            long coldSec = (prev != null && prev[1] > 0L) ? prev[1] : fallbackCold;
            long maxSeq = prev != null ? Math.max(prev[0], seq) : seq;
            this.sessionProgressByIdentity.put(key, new long[] { maxSeq, coldSec });
        }
    }

    public void runExplicitIntegritySurfaceAudit() {
        if (this.auditLogger == null) {
            return;
        }
        this.vfsResolver.getProperty("ro.boot.verifiedbootstate");
        this.vfsResolver.getProperty("ro.build.tags");
        this.vfsResolver.getProperty("persist.sys.timezone");
        this.vfsResolver.getProperty("gsm.operator.numeric");
        this.vfsResolver.getProperty("gsm.sim.operator.iso-country");
        this.vfsResolver.resolve(this.emulator, "/proc/self/maps", 0);
        this.vfsResolver.resolve(this.emulator, "/proc/self/status", 0);
        this.vfsResolver.resolve(this.emulator, "/proc/net/route", 0);
        this.jniRouter.auditTransportCapability(
                (com.github.unidbg.linux.android.dvm.BaseVM) this.vm, 4);
    }

    public Map<String, Object> restoreCoWSnapshot() {
        this.lockUnicorn();
        try {
            synchronized (this) {
                this.recordCurrentSessionProgress();
                if (this.syscallHandler != null) {
                    this.syscallHandler.resetSessionState();
                }
                long elapsedUs = this.restorePreBootstrapArenaAndTls();
                this.memoryGuard.cleanupAfterRequest();
                this.syncBaseProfileFromSupplier();
                this.activeProfile = this.baseProfile.copy();
                this.deviceId = this.activeProfile.deviceId;
                this.installId = this.activeProfile.installId;
                this.vfsResolver.setProfile(this.activeProfile);
                if (this.syscallHandler != null) {
                    this.syscallHandler.setProfile(this.activeProfile);
                }
                this.sessionHandleRef.set(0L);
                this.sdkInitialized = false;
                this.boundSessionIdentityKey = "";
                this.restorePrefStoreFromGolden(this.activeProfile);
                this.bootstrapSdk(this.activeProfile.appId, this.deviceId, this.installId);
                Map<String, Object> res = new LinkedHashMap<>();
                res.put("ok", elapsedUs > 0L);
                res.put("restored_bytes", this.memoryGuard.getGoldenMemorySnapshotSize());
                res.put("elapsed_microseconds", elapsedUs);
                res.put("session_handle", "0x" + Long.toHexString(this.getSessionHandle()));
                return res;
            }
        } finally {
            this.unlockUnicorn();
        }
    }

    public void applyStatelessRequestProfile(DeviceProfileConfig requestProfile, String reqDid,
            String reqIid) {
        this.lockUnicorn();
        try {
            synchronized (this) {
                this.syncBaseProfileFromSupplier();
                DeviceProfileConfig merged = (requestProfile != null ? requestProfile.copy() : this.baseProfile.copy());
                applyRequestIds(merged, reqDid, reqIid, requestProfile == null ? this.baseProfile : null);
                ApkVersionSignatureSpec.Spec incomingSpec = ApkVersionSignatureSpec.forVersion(merged.appVersion);
                if (!incomingSpec.appVersion().equals(this.soSpec.appVersion())) {
                    throw new IllegalArgumentException(
                            "Cross-version profile routed to MetaSecEngine("
                                    + this.soSpec.appVersion()
                                    + "): "
                                    + incomingSpec.appVersion());
                }
                String targetKey = computeSessionIdentityKey(merged);
                long claimedSeq = 0L;
                if (merged.signSeq <= 0L) {
                    long nativeCur = targetKey.equals(this.boundSessionIdentityKey) ? this.readNativeSignSeq() : 0L;
                    long refMs = merged.requestTimestampMs > 0L
                            ? merged.requestTimestampMs
                            : System.currentTimeMillis();
                    long fallbackCold = merged.coldStartSec > 0L
                            ? merged.coldStartSec
                            : merged.effectiveInitTsSec(refMs);
                    long[] claimed = claimBoundedProgress(
                            this.sessionProgressByIdentity, targetKey, nativeCur, fallbackCold);
                    claimedSeq = claimed[0];
                    if (merged.coldStartSec <= 0L && claimed[1] > 0L) {
                        merged.coldStartSec = claimed[1];
                    }
                }
                this.activeProfile = merged;
                this.vfsResolver.setProfile(merged);
                if (this.syscallHandler != null) {
                    this.syscallHandler.setProfile(merged);
                }
                if (this.getSessionHandle() == 0L || !targetKey.equals(this.boundSessionIdentityKey)) {
                    this.switchProfileCoWSession(merged, targetKey, claimedSeq);
                } else {
                    this.sessionCacheHits.incrementAndGet();
                    this.ensureIds(merged.deviceId, merged.installId);
                    if (claimedSeq > 0L || merged.signSeq > 0L || merged.firstInstallTimeMs > 0L || merged.coldStartSec > 0L || merged.uptimeSec > 0L) {
                        this.syncNativeSequenceAndInstallTime(merged, claimedSeq);
                    }
                }
            }
        } finally {
            this.unlockUnicorn();
        }
    }

    public boolean resetAfterRequest() {
        this.lockUnicorn();
        try {
            synchronized (this) {
                this.memoryGuard.cleanupAfterRequest();
                this.syncBaseProfileFromSupplier();
                this.activeProfile = this.baseProfile.copy();
                this.vfsResolver.setProfile(this.activeProfile);
                if (this.syscallHandler != null) {
                    this.syscallHandler.setProfile(this.activeProfile);
                }
                long count = this.invocationCount.incrementAndGet();
                long reqCap = this.unicornActive ? MAX_REQUESTS_BEFORE_RECYCLE : MAX_DYNARMIC_REQUESTS_BEFORE_RECYCLE;
                long bootCap = this.unicornActive ? MAX_BOOTSTRAPS_BEFORE_RECYCLE : MAX_DYNARMIC_BOOTSTRAPS_BEFORE_RECYCLE;
                return this.ready && count < reqCap && this.bootstrapCount.get() < bootCap;
            }
        } finally {
            this.unlockUnicorn();
        }
    }

    public void updateBaseProfile(DeviceProfileConfig newBase) {
        this.lockUnicorn();
        try {
            synchronized (this) {
                if (newBase != null) {
                    this.baseProfile = newBase.copy();
                    this.activeProfile = newBase.copy();
                    this.vfsResolver.setProfile(this.activeProfile);
                    if (this.syscallHandler != null) {
                        this.syscallHandler.setProfile(this.activeProfile);
                    }
                    this.ensureIds(this.activeProfile.deviceId, this.activeProfile.installId);
                    this.seedPrefStoreFromProfile(this.activeProfile);
                }
            }
        } finally {
            this.unlockUnicorn();
        }
    }

    private void seedPrefStoreFromProfile(DeviceProfileConfig p) {
        String secTok = p.secDeviceToken == null ? "" : p.secDeviceToken.trim();
        long effSeq = Math.max(1L, p.signSeq);
        String tsHex = Long.toHexString(p.effectiveFirstInstallTimeMs());
        for (String regionNs : new String[] { "-0-0-", "-0-1-" }) {
            String ns = p.appId + regionNs;
            if (!secTok.isEmpty()) {
                this.prefStore.put(ns + "sdi", secTok);
                this.prefStore.put(ns + "sdi_v2", secTok);
            } else {
                this.prefStore.remove(ns + "sdi");
                this.prefStore.remove(ns + "sdi_v2");
            }
            this.prefStore.put(ns + "ecneuq", Long.toString(effSeq));
            this.prefStore.put(ns + "semithc", tsHex);
        }
    }

    public void bootstrapSdk(String appId) {
        this.bootstrapSdk(appId, this.deviceId, this.installId);
    }

    public void bootstrapSdk(String appId, String did, String iid) {
        this.lockUnicorn();
        try {
            synchronized (this) {
                this.bootstrappingSdk = true;
                try {
                    this.bootstrapCount.incrementAndGet();
                String id = (appId == null || appId.isEmpty()) ? DEFAULT_APP_ID : appId;
                if (did != null && !did.isEmpty()) {
                    this.deviceId = did;
                    this.activeProfile.deviceId = did;
                }
                if (iid != null && !iid.isEmpty()) {
                    this.installId = iid;
                    this.activeProfile.installId = iid;
                }
                this.seedPrefStoreFromProfile(this.activeProfile);
                this.sdkVersionStr = this.soSpec.appRegisterSdkVer();
                if ("36.5.4".equals(this.soSpec.appVersion())) {
                    try {
                        DvmObject<?> ver = this.callNative(OP_DECRYPT_STR, 0, 0L, "936948",
                                new ByteArray(this.vm, A3_SDK_VER_CIPHER));
                        if (ver instanceof StringObject) {
                            String decoded = ((StringObject) ver).getValue();
                            if (decoded != null && decoded.startsWith("v") && decoded.length() < 64) {
                                this.sdkVersionStr = decoded;
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
                try {
                    this.callNative(OP_SDK_INIT, 0, 0L, null, this.appContext);
                    this.sdkInitialized = true;
                } catch (Throwable t) {
                    System.out.println("[metasec] OP_SDK_INIT failed: " + t);
                }
                String configJson = this.buildAppConfigJson(id);
                try {
                    this.callNative(OP_APP_REGISTER, 0, 0L, configJson, null);
                } catch (Throwable t) {
                    System.out.println("[metasec] OP_APP_REGISTER failed: " + t);
                }
                if (this.getSessionHandle() == 0L) {
                    try {
                        DvmObject<?> got = this.callNative(OP_APP_GET, 0, 0L, id, null);
                        if (got instanceof DvmLong) {
                            this.setSessionHandle(((DvmLong) got).getValue());
                        } else if (got != null && got.getValue() instanceof Number n) {
                            this.setSessionHandle(n.longValue());
                        }
                    } catch (Throwable ignored) {
                    }
                }
                if (this.getSessionHandle() != 0L) {
                    this.bindSessionIdentity(this.deviceId, this.installId, this.activeProfile.channel);
                }
                this.ready = true;
                if (this.getSessionHandle() != 0L) {
                    this.boundSessionIdentityKey = computeSessionIdentityKey(this.activeProfile);
                    this.warmupSigns();
                    this.syncNativeSequenceAndInstallTime(this.activeProfile);
                }
                } finally {
                    this.bootstrappingSdk = false;
                }
            }
        } finally {
            this.unlockUnicorn();
        }
    }

    private static String regionHostForProfile(DeviceProfileConfig p) {
        String iso = p != null && p.simCountryIso != null ? p.simCountryIso.trim().toLowerCase(java.util.Locale.ROOT) : "";
        return switch (iso) {
            case "us", "ca", "pr", "vi", "gu", "mp" -> "api16-normal-useast5.tiktokv.us";
            case "vn", "th", "id", "my", "sg", "ph", "tw", "hk", "jp", "kr", "au" -> "api16-normal-c-alisg.tiktokv.com";
            default -> "api16-normal-c-useast1a.tiktokv.com";
        };
    }

    private void warmupSigns() {
        DeviceProfileConfig p = this.activeProfile;
        String warmUrl = "https://" + regionHostForProfile(p) + "/aweme/v1/config/get/"
                + "?aid=" + p.appId + "&device_id=" + this.deviceId + "&iid=" + this.installId
                + "&version_name=" + p.appVersion;
        String[] warmHeaders = new String[] {
                "user-agent", p.packageName + "/" + p.versionCode
                        + " (Linux; U; Android " + p.osRelease + "; " + p.effectiveLocaleTag() + "; " + p.model
                        + "; Build/" + p.buildId + "; Cronet/TTNetVersion:" + p.appVersion + ")",
                "x-ss-stub", "D41D8CD98F00B204E9800998ECF8427E"
        };
        for (int i = 0; i < 2; ++i) {
            try {
                this.sign(warmUrl, warmHeaders);
            } catch (Throwable ignored) {
            }
        }
    }

    private static void deleteQuietly(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var stream = Files.walk(root)) {
            stream.sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (Exception ignored) {
                }
            });
        } catch (Exception ignored) {
        }
    }

    public void bindSessionIdentity(String did, String iid, String channel) {
        if (did != null && !did.isEmpty()) {
            this.deviceId = "";
        }
        if (iid != null && !iid.isEmpty()) {
            this.installId = "";
        }
        this.ensureIds(did, iid);
        long handle = this.getSessionHandle();
        try {
            this.callNative(OP_SET_SESSION_ID, 0, handle, "0", this.appContext);
        } catch (Throwable ignored) {
        }
        try {
            int effCollectMode = (this.activeProfile != null
                    && DeviceProfileConfig.isValidCollectMode(this.activeProfile.collectMode))
                            ? this.activeProfile.collectMode
                            : DEFAULT_COLLECT_MODE;
            this.callNative(OP_SET_COLLECT_MODE, effCollectMode, handle, null, null);
        } catch (Throwable ignored) {
        }
        ApkVersionSignatureSpec.Spec spec = ApkVersionSignatureSpec.forVersion(
                this.activeProfile != null ? this.activeProfile.appVersion : "");
        String effSettings = (this.activeProfile != null
                && this.activeProfile.msSettingsAndroid != null
                && !this.activeProfile.msSettingsAndroid.isEmpty())
                        ? this.activeProfile.msSettingsAndroid
                        : spec.defaultMsSettings();
        try {
            this.callNative(
                    OP_UPDATE_MS_SETTINGS,
                    0,
                    handle,
                    "ms_settings_android",
                    new StringObject(this.vm, effSettings));
        } catch (Throwable ignored) {
        }
        this.seedPrefStoreFromProfile(this.activeProfile);
        if ("48.4.2".equals(spec.appVersion())) {
            this.seed4842DefStore(did);
        }
        try {
            this.callNative(OP_HANDLER_N2, 0, handle, "cold_start", this.appContext);
        } catch (Throwable ignored) {
        }
        if ("48.4.2".equals(spec.appVersion()) && this.module != null) {
            try {
                this.module.callFunction(this.emulator, 0x13cad4L, this.module.base + 0x204758L);
                this.module.callFunction(this.emulator, 0x867d4L, this.module.base + 0x204c10L, 8, 0x41f);
            } catch (Throwable ignored) {
            }
        }
    }

    private static String deriveDeviceRtkHex(DeviceProfileConfig p, String effDid) throws Exception {
        String aid = (p != null && p.androidId != null) ? p.androidId : "";
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest((aid + "|" + effDid).getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(64);
        for (byte b : digest) {
            sb.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xFF));
        }
        return sb.substring(0, 50);
    }

    static String resolveSeedDeviceId(String did, DeviceProfileConfig p, String fallbackDid) {
        if (did != null && !did.trim().isEmpty()) {
            return did.trim();
        }
        if (p != null && p.deviceId != null && !p.deviceId.trim().isEmpty()) {
            return p.deviceId.trim();
        }
        return (fallbackDid != null && !fallbackDid.trim().isEmpty()) ? fallbackDid.trim() : "";
    }

    static String deriveDeviceDynSeed(DeviceProfileConfig p, String effDid) {
        if (p != null && p.dynSeed != null && !p.dynSeed.trim().isEmpty()) {
            return p.dynSeed.trim();
        }
        try {
            String aid = (p != null && p.androidId != null) ? p.androidId : "";
            String tok = (p != null && p.secDeviceToken != null) ? p.secDeviceToken : "";
            String base = aid + "|" + (effDid == null ? "" : effDid) + "|" + tok + "|dyn_seed_v48_4_2";
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] raw = new byte[100];
            int pos = 0;
            for (int blk = 0; pos < raw.length; blk++) {
                byte[] d = md.digest((base + "|" + blk).getBytes(StandardCharsets.UTF_8));
                int take = Math.min(d.length, raw.length - pos);
                System.arraycopy(d, 0, raw, pos, take);
                pos += take;
            }
            return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(raw).substring(0, 132);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable for dyn_seed derivation", e);
        }
    }

    private void seed4842DefStore(String did) {
        if (this.module == null || this.emulator == null) {
            return;
        }
        String effDid = resolveSeedDeviceId(did, this.activeProfile, this.deviceId);
        if (effDid.isEmpty()) {
            return;
        }
        java.util.List<com.github.unidbg.memory.MemoryBlock> blocks = new java.util.ArrayList<>();
        try {
            long store = this.module.callFunction(this.emulator, 0x120234L).longValue();
            if (store == 0L) {
                return;
            }
            long kRdk = this.allocNativeStdString("rdk2_ms", blocks);
            long vRdk = this.allocNativeStdString(effDid, blocks);
            long kRtk = this.allocNativeStdString("rtk2_ms", blocks);
            long vRtk = this.allocNativeStdString(deriveDeviceRtkHex(this.activeProfile, effDid), blocks);
            long kRsk = this.allocNativeStdString("rsk2_ms", blocks);
            long kDyn = this.allocNativeStdString("dyn_seed", blocks);
            long vDyn = this.allocNativeStdString(deriveDeviceDynSeed(this.activeProfile, effDid), blocks);
            long kTsp = this.allocNativeStdString("integrity_responsetsp", blocks);
            this.module.callFunction(this.emulator, 0x11fba4L, store, kRdk, vRdk);
            this.module.callFunction(this.emulator, 0x11fba4L, store, kRtk, vRtk);
            this.module.callFunction(this.emulator, 0x11fca0L, store, kRsk, 2);
            this.module.callFunction(this.emulator, 0x11fba4L, store, kDyn, vDyn);
            this.module.callFunction(this.emulator, 0x11fca0L, store, kTsp, (int) (System.currentTimeMillis() / 1000L));
            this.module.callFunction(this.emulator, 0x11fef8L, store);
        } catch (Throwable ignored) {
        } finally {
            for (com.github.unidbg.memory.MemoryBlock mb : blocks) {
                try {
                    mb.free();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private long allocNativeStdString(String s, java.util.List<com.github.unidbg.memory.MemoryBlock> blocks) {
        byte[] b = (s + "\0").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        com.github.unidbg.memory.MemoryBlock cs = this.emulator.getMemory().malloc(b.length, false);
        cs.getPointer().write(0, b, 0, b.length);
        com.github.unidbg.memory.MemoryBlock st = this.emulator.getMemory().malloc(24, false);
        blocks.add(cs);
        blocks.add(st);
        this.module.callFunction(this.emulator, 0x15a864L, st.getPointer(), cs.getPointer());
        return st.getPointer().peer;
    }

    public void ensureIds(String did, String iid) {
        this.lockUnicorn();
        try {
            synchronized (this) {
                long handle = this.getSessionHandle();
                if (handle == 0L) {
                    throw new IllegalStateException("no session handle");
                }
                if (did != null && !did.isEmpty()) {
                    boolean first = this.deviceId == null || this.deviceId.isEmpty();
                    boolean changed = !did.equals(this.deviceId);
                    this.deviceId = did;
                    this.activeProfile.deviceId = did;
                    if (first || changed) {
                        try {
                            this.callNative(OP_SET_DEVICE_ID, 0, handle, this.deviceId, this.appContext);
                        } catch (Throwable ignored) {
                        }
                    }
                }
                if (iid != null && !iid.isEmpty()) {
                    boolean first = this.installId == null || this.installId.isEmpty();
                    boolean changed = !iid.equals(this.installId);
                    this.installId = iid;
                    this.activeProfile.installId = iid;
                    if (first || changed) {
                        try {
                            this.callNative(OP_SET_INSTALL_ID, 0, handle, this.installId, this.appContext);
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
        } finally {
            this.unlockUnicorn();
        }
    }

    public boolean isReady() {
        return this.ready;
    }

    public boolean isSdkInitialized() {
        return this.sdkInitialized;
    }

    public long getSessionHandle() {
        return this.sessionHandleRef.get();
    }

    public void setSessionHandle(long handle) {
        this.sessionHandleRef.set(handle);
    }

    @Override
    public String getBoundSessionIdentityKey() {
        return this.boundSessionIdentityKey;
    }

    private void switchProfileCoWSession(DeviceProfileConfig target, String targetKey) {
        this.switchProfileCoWSession(target, targetKey, 0L);
    }

    private void switchProfileCoWSession(DeviceProfileConfig target, String targetKey, long claimedSeqOverride) {
        this.recordCurrentSessionProgress();
        this.memoryGuard.cleanupAfterRequest();
        if (this.syscallHandler != null) {
            this.syscallHandler.resetSessionState();
        }
        long[] savedPrev;
        synchronized (this.sessionProgressByIdentity) {
            savedPrev = this.sessionProgressByIdentity.get(targetKey);
        }
        long effSeqOverride = claimedSeqOverride > 0L ? claimedSeqOverride : target.signSeq;
        if (savedPrev != null) {
            if (claimedSeqOverride <= 0L) {
                effSeqOverride = Math.max(effSeqOverride, savedPrev[0] + 1L);
            }
            if (target.coldStartSec <= 0L && savedPrev[1] > 0L) {
                target.coldStartSec = savedPrev[1];
            }
        }
        if (this.getSessionHandle() != 0L && this.restorePreBootstrapArenaAndTls() <= 0L) {
            this.ready = false;
            throw new IllegalStateException("CoW arena restore failed during profile switch");
        }
        this.sessionHandleRef.set(0L);
        this.sdkInitialized = false;
        this.boundSessionIdentityKey = "";
        this.deviceId = target.deviceId;
        this.installId = target.installId;
        this.activeSessionScopeKey = "session";
        deleteQuietly(this.workDir.resolve("android_files").resolve("session"));
        this.restorePrefStoreFromGolden(target);
        this.bootstrapSdk(target.appId, target.deviceId, target.installId);
        if (effSeqOverride > 0L) {
            this.syncNativeSequenceAndInstallTime(this.activeProfile, effSeqOverride);
        }
    }

    private void ensureDirectExecutionBound() {
        if (this.bootstrappingSdk) {
            return;
        }
        String activeKey = computeSessionIdentityKey(this.activeProfile);
        if (this.getSessionHandle() == 0L || !activeKey.equals(this.boundSessionIdentityKey)) {
            this.switchProfileCoWSession(this.activeProfile, activeKey);
        }
    }

    private static final java.security.SecureRandom HEAP_JITTER_RNG = new java.security.SecureRandom();
    private static final int[] JITTER_SMALL_BINS = {24, 32, 48, 64};
    private final long[] bionicJitterRing = new long[512];
    private int bionicJitterCursor = 0;

    public Map<String, String> sign(String url, String[] headers) {
        this.lockUnicorn();
        try {
            synchronized (this) {
                if (!this.ready) {
                    throw new IllegalStateException("engine not ready");
                }
                this.ensureDirectExecutionBound();
                if (this.syscallHandler != null) {
                    this.syscallHandler.randomizeRequestEntropy();
                }
                long[] libcJitterPtrs = new long[0];
                com.github.unidbg.Symbol libcFreeSym = null;
                try {
                    Module libc = this.emulator.getMemory().findModule("libc.so");
                    if (libc != null) {
                        var mallocSym = libc.findSymbolByName("malloc", false);
                        libcFreeSym = libc.findSymbolByName("free", false);
                        if (mallocSym != null && libcFreeSym != null) {
                            for (int binSz : JITTER_SMALL_BINS) {
                                int stride = 1 + HEAP_JITTER_RNG.nextInt(3);
                                for (int s = 0; s < stride; s++) {
                                    Number ringPtr = mallocSym.call(this.emulator, binSz);
                                    long oldPtr = this.bionicJitterRing[this.bionicJitterCursor];
                                    this.bionicJitterRing[this.bionicJitterCursor] =
                                            ringPtr != null ? ringPtr.longValue() : 0L;
                                    this.bionicJitterCursor =
                                            (this.bionicJitterCursor + 1) % this.bionicJitterRing.length;
                                    if (oldPtr != 0L) {
                                        libcFreeSym.call(this.emulator, oldPtr);
                                    }
                                }
                            }
                        }
                    }
                } catch (Throwable ignored) {
                    libcJitterPtrs = new long[0];
                }
                try {
                    DvmObject<?> result = this.callNative(
                            OP_SIGN_HTTP,
                            0,
                            this.getSessionHandle(),
                            url,
                            new ArrayObject((DvmObject<?>[]) this.wrapStrings(headers)));
                    this.recordCurrentSessionProgress();
                    Map<String, String> out = MetaSecEngine.parseHeaderArray(result);
                    if (this.soSpec != null
                            && "48.4.2".equals(this.soSpec.appVersion())
                            && this.activeProfile != null
                            && this.activeProfile.offlineSessionFixture4842) {
                        SessionFixtureHydrator4842.hydrateSignedHeaders(
                                out,
                                this.activeProfile,
                                parseKhronosHeader(out));
                    }
                    return out;
                } finally {
                    if (libcFreeSym != null) {
                        for (int ji = libcJitterPtrs.length - 1; ji >= 0; ji--) {
                            if (libcJitterPtrs[ji] != 0L) {
                                try {
                                    libcFreeSym.call(this.emulator, libcJitterPtrs[ji]);
                                } catch (Throwable ignored) {
                                }
                            }
                        }
                    }
                    this.memoryGuard.cleanupAfterRequest();
                }
            }
        } finally {
            this.unlockUnicorn();
        }
    }

    public long getModuleBase() {
        return this.module != null ? this.module.base : 0L;
    }

    public long getStackBase() {
        return this.emulator != null ? this.emulator.getMemory().getStackBase() : 0L;
    }

    public int getLibraryResolverSdk() {
        return this.libraryResolverSdk;
    }

    public Map<String, String> signWithProfile(
            DeviceProfileConfig requestProfile,
            String url,
            String[] headers) {
        if (requestProfile != null) {
            this.applyStatelessRequestProfile(
                    requestProfile,
                    requestProfile.deviceId,
                    requestProfile.installId);
        }
        return this.sign(url, headers);
    }

    public boolean probeMissingJniExceptionSemantics() {
        this.lockUnicorn();
        try {
            synchronized (this) {
                if (this.emulator == null || this.vm == null) {
                    return false;
                }
                Memory mem = this.emulator.getMemory();
                com.github.unidbg.arm.backend.Backend bk = this.emulator.getBackend();
                com.github.unidbg.pointer.UnidbgPointer scratch = mem.mmap(
                        4096,
                        unicorn.UnicornConst.UC_PROT_READ | unicorn.UnicornConst.UC_PROT_WRITE);
                if (scratch == null) {
                    return false;
                }
                try {
                    long strPtr = scratch.peer;
                    byte[] strBytes = "com/nonexistent/GuardProbe4842\0".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    bk.mem_write(strPtr, strBytes);

                    com.sun.jna.Pointer jniEnv = ((com.github.unidbg.linux.android.dvm.DalvikVM64) this.vm).getJNIEnv();
                    com.sun.jna.Pointer fnTable = jniEnv.getPointer(0L);
                    long jniEnvPeer = ((com.github.unidbg.pointer.UnidbgPointer) jniEnv).peer;

                    long findCls = ((com.github.unidbg.pointer.UnidbgPointer) fnTable.getPointer(0x30L)).peer;
                    long excOcc = ((com.github.unidbg.pointer.UnidbgPointer) fnTable.getPointer(0x78L)).peer;
                    long excClr = ((com.github.unidbg.pointer.UnidbgPointer) fnTable.getPointer(0x88L)).peer;
                    long excChk = ((com.github.unidbg.pointer.UnidbgPointer) fnTable.getPointer(0x720L)).peer;

                    long clsRes = invokeJniEfunc(findCls, jniEnvPeer, strPtr);
                    long chk1 = invokeJniEfunc(excChk, jniEnvPeer);
                    long occ1 = invokeJniEfunc(excOcc, jniEnvPeer);
                    invokeJniEfunc(excClr, jniEnvPeer);
                    long chk2 = invokeJniEfunc(excChk, jniEnvPeer);
                    long occ2 = invokeJniEfunc(excOcc, jniEnvPeer);
                    return clsRes == 0L && chk1 == 1L && occ1 != 0L && chk2 == 0L && occ2 == 0L;
                } finally {
                    mem.munmap(scratch.peer, 4096);
                }
            }
        } finally {
            this.unlockUnicorn();
        }
    }

    private long invokeJniEfunc(long fnAddr, Number... args) {
        Number res = this.emulator.eFunc(fnAddr, args);
        return res != null ? res.longValue() : 0L;
    }

    public Map<String, Object> probeArm64VirtualCounterSemantics() {
        Map<String, Object> out = new LinkedHashMap<>();
        this.lockUnicorn();
        try {
            synchronized (this) {
                if (this.emulator == null) {
                    out.put("status", "NOT_TRIGGERED");
                    return out;
                }
                Memory mem = this.emulator.getMemory();
                com.github.unidbg.arm.backend.Backend bk = this.emulator.getBackend();
                boolean isDynarmic = bk instanceof com.github.unidbg.arm.backend.DynarmicBackend;
                com.github.unidbg.pointer.UnidbgPointer scratch = mem.mmap(
                        4096,
                        unicorn.UnicornConst.UC_PROT_READ | unicorn.UnicornConst.UC_PROT_WRITE);
                if (scratch == null) {
                    out.put("status", "NOT_TRIGGERED");
                    return out;
                }
                try {
                    byte[] code = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
                            .putInt(0xD53BE000) // mrs x0, cntfrq_el0
                            .putInt(0xD65F03C0) // ret
                            .putInt(0xD53BE040) // mrs x0, cntvct_el0
                            .putInt(0xD65F03C0) // ret
                            .array();
                    bk.mem_write(scratch.peer, code);
                    mem.mprotect(scratch.peer, 4096, unicorn.UnicornConst.UC_PROT_READ | unicorn.UnicornConst.UC_PROT_EXEC);
                    long cntfrq = invokeJniEfunc(scratch.peer);
                    if (isDynarmic) {
                        // Dynarmic implements CNTFRQ_EL0 (600 MHz) natively, but its C++ InterpreterFallback
                        // unconditionally aborts the process on MRS CNTVCT_EL0; report this gap without crashing.
                        out.put("status", "FAIL");
                        out.put("backend", "dynarmic");
                        out.put("cntfrq_hz", cntfrq);
                        out.put("samples", List.of());
                        out.put("non_zero", false);
                        out.put("error", "dynarmic InterpreterFallback aborts on MRS CNTVCT_EL0");
                        return out;
                    }
                    List<Long> samples = new ArrayList<>(5);
                    for (int i = 0; i < 5; i++) {
                        long tick = invokeJniEfunc(scratch.peer + 8L);
                        samples.add(tick);
                        if (i < 4) {
                            try {
                                Thread.sleep(1L);
                            } catch (InterruptedException ie) {
                                Thread.currentThread().interrupt();
                            }
                        }
                    }
                    boolean mono = true;
                    for (int i = 1; i < samples.size(); i++) {
                        if (samples.get(i) < samples.get(i - 1)) {
                            mono = false;
                            break;
                        }
                    }
                    boolean nonZero = cntfrq > 0L && samples.get(samples.size() - 1) > 0L;
                    boolean advances = samples.get(samples.size() - 1) > samples.get(0);
                    out.put("status", (nonZero && mono && advances) ? "PASS" : "FAIL");
                    out.put("backend", "unicorn2");
                    out.put("cntfrq_hz", cntfrq);
                    out.put("samples", samples);
                    out.put("non_zero", nonZero);
                    return out;
                } catch (Throwable err) {
                    out.put("status", "FAIL");
                    out.put("error", String.valueOf(err.getMessage()));
                    return out;
                } finally {
                    mem.munmap(scratch.peer, 4096);
                }
            }
        } finally {
            this.unlockUnicorn();
        }
    }

    private static long parseKhronosHeader(Map<String, String> headers) {
        if (headers == null) {
            return System.currentTimeMillis() / 1000L;
        }
        String raw = headers.getOrDefault("X-Khronos", headers.getOrDefault("x-khronos", ""));
        if (raw != null && !raw.isBlank()) {
            try {
                return Long.parseLong(raw.trim());
            } catch (NumberFormatException ignored) {
            }
        }
        return System.currentTimeMillis() / 1000L;
    }

    public Map<String, String> frameSign(String data, int mode) {
        this.lockUnicorn();
        try {
            synchronized (this) {
                if (!this.ready) {
                    throw new IllegalStateException("engine not ready");
                }
                this.ensureDirectExecutionBound();
                if (this.syscallHandler != null) {
                    this.syscallHandler.randomizeRequestEntropy();
                }
                try {
                    DvmObject<?> result = this.callNative(OP_FRAME_SIGN, mode, this.getSessionHandle(), data, null);
                    return MetaSecEngine.parseHeaderArray(result);
                } finally {
                    this.memoryGuard.cleanupAfterRequest();
                }
            }
        } finally {
            this.unlockUnicorn();
        }
    }

    public String resolveSecDeviceToken() {
        this.lockUnicorn();
        try {
            synchronized (this) {
                long handle = this.getSessionHandle();
                if (!this.ready || handle == 0L) {
                    return "";
                }
                try {
                    DvmObject<?> res = this.callNative(OP_GET_SEC_DEVICE_TOKEN, 0, handle, null, null);
                    if (res instanceof StringObject so && so.getValue() != null) {
                        String trimmed = so.getValue().trim();
                        if (!trimmed.isEmpty() && trimmed.length() <= 512) {
                            return trimmed;
                        }
                    }
                } catch (Throwable ignored) {
                } finally {
                    this.memoryGuard.cleanupAfterRequest();
                }
                return "";
            }
        } finally {
            this.unlockUnicorn();
        }
    }

    public Module getModule() {
        return this.module;
    }

    public VM getVm() {
        return this.vm;
    }

    public DeviceProfileConfig getActiveProfile() {
        return this.activeProfile;
    }

    public synchronized Map<String, Object> telemetrySnapshot() {
        DeviceProfileConfig snapProf = this.activeProfile != null ? this.activeProfile : this.baseProfile;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ready", this.ready);
        m.put("backend_class", this.emulator.getBackend().getClass().getSimpleName());
        m.put("sdk_initialized", this.sdkInitialized);
        m.put("session_handle", "0x" + Long.toHexString(this.getSessionHandle()));
        m.put("module_base", "0x" + Long.toHexString(this.module.base));
        m.put("module_size", this.module.size);
        m.put("vfs_loaded_module_base", "0x" + Long.toHexString(this.vfsResolver.getLoadedModuleBase()));
        m.put("active_profile_model", snapProf.model);
        m.put("pref_store_keys", this.prefStore.size());
        m.put("golden_pref_store_keys", this.goldenPrefStore.size());
        m.put("invocation_count", this.invocationCount.get());
        m.put("bootstrap_count", this.bootstrapCount.get());
        m.put("session_cache_hits", this.sessionCacheHits.get());
        m.put("local_ref_purges", this.memoryGuard.getLocalRefPurgeCount());
        m.put("freed_native_blocks", this.memoryGuard.getFreedBlockCount());
        m.put("sigsegv_recoveries", this.memoryGuard.getSigsegvRecoveryCount());
        m.put("mem_prot_recoveries", this.memoryGuard.getMemProtRecoveryCount());
        m.put("ptrace_intercepts", this.syscallHandler != null ? this.syscallHandler.getPtraceInterceptCount() : 0L);
        m.put("uname_intercepts", this.syscallHandler != null ? this.syscallHandler.getUnameInterceptCount() : 0L);
        m.put("uname_release_sanitized", snapProf.kernelVersion);
        m.put("uname_machine_sanitized", snapProf.cpuArch);
        m.put("signal_traps", this.syscallHandler != null ? this.syscallHandler.getSignalTrapCount() : 0L);
        m.put("vfs_intercepted_reads", this.vfsResolver.getInterceptedReadCount());
        m.put("vfs_path_hits", this.vfsResolver.getPathHitCounts());
        m.put("golden_cpu_snapshot_ready", this.memoryGuard.hasGoldenCpuSnapshot());
        m.put("cpu_snapshot_saves", this.memoryGuard.getContextSnapshotSaveCount());
        m.put("cow_memory_snapshot_ready", this.memoryGuard.hasGoldenMemorySnapshot());
        m.put("cow_memory_snapshot_bytes", this.memoryGuard.getGoldenMemorySnapshotSize());
        m.put("cow_memory_snapshot_restores", this.memoryGuard.getMemorySnapshotRestoreCount());
        m.put("npth_dlopen_calls", this.npthDlModule.getDlopenCount());
        m.put("npth_dlsym_calls", this.npthDlModule.getDlsymCount());
        m.put("virtual_ndk_modules",
                Arrays.asList("libandroid.so", "libmediandk.so", "libjnigraphics.so", "libnpth_dl.so"));
        m.put("jni_telemetry", this.jniRouter.telemetrySnapshot());
        return m;
    }

    private DvmObject<?> callNative(int opcode, int i2, long handle, String str, DvmObject<?> obj) {
        return this.nativeBridge.callStaticJniMethodObject(
                (Emulator<?>) this.emulator,
                "a(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;",
                new Object[] { opcode, i2, handle, str == null ? null : new StringObject(this.vm, str), obj });
    }

    private String buildAppConfigJson(String appId) {
        DeviceProfileConfig p = this.activeProfile;
        ApkVersionSignatureSpec.Spec spec = ApkVersionSignatureSpec.forVersion(p != null ? p.appVersion : "");
        String effSettings = (p != null && p.msSettingsAndroid != null && !p.msSettingsAndroid.isEmpty())
                ? p.msSettingsAndroid
                : spec.defaultMsSettings();
        List<Object> cfg = Arrays.asList(
                appId == null ? "" : appId,
                "",
                "",
                spec.metasecLicense(),
                this.sdkVersionStr == null ? "" : this.sdkVersionStr,
                p != null && p.channel != null ? p.channel : "",
                this.deviceId == null ? "" : this.deviceId,
                "",
                this.installId == null ? "" : this.installId,
                "",
                "0",
                "1",
                "5",
                Arrays.asList(),
                Arrays.asList("ms_settings_android", effSettings));
        try {
            return JSON_MAPPER.writeValueAsString(cfg);
        } catch (Exception e) {
            throw new IllegalStateException("failed to serialize MetaSec app config", e);
        }
    }

    private StringObject[] wrapStrings(String[] values) {
        StringObject[] out = new StringObject[values.length];
        for (int i = 0; i < values.length; ++i) {
            out[i] = new StringObject(this.vm, values[i] == null ? "" : values[i]);
        }
        return out;
    }

    public static boolean hasSignHeadersPresent(Map<String, String> headers) {
        if (headers == null || headers.isEmpty()) {
            return false;
        }
        boolean hasArgus = false;
        boolean hasGorgon = false;
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (entry.getKey() == null || entry.getValue() == null || entry.getValue().isEmpty()) {
                continue;
            }
            String k = entry.getKey().toLowerCase(java.util.Locale.ROOT);
            if ("x-argus".equals(k)) {
                hasArgus = true;
            } else if ("x-gorgon".equals(k)) {
                hasGorgon = true;
            }
        }
        return hasArgus && hasGorgon;
    }

    private static Map<String, String> parseHeaderArray(DvmObject<?> result) {
        LinkedHashMap<String, String> out = new LinkedHashMap<>();
        if (result == null) {
            return out;
        }
        if (result instanceof ArrayObject) {
            DvmObject<?>[] arr = (DvmObject<?>[]) ((ArrayObject) result).getValue();
            if (arr != null) {
                for (int i = 0; i + 1 < arr.length; i += 2) {
                    Object k = arr[i] == null ? null : arr[i].getValue();
                    Object v = arr[i + 1] == null ? null : arr[i + 1].getValue();
                    if (k != null && v != null) {
                        out.put(String.valueOf(k), String.valueOf(v));
                    }
                }
            }
            return out;
        }
        Object value = result.getValue();
        if (value instanceof Object[] arr) {
            for (int i = 0; i + 1 < arr.length; i += 2) {
                out.put(String.valueOf(arr[i]), String.valueOf(arr[i + 1]));
            }
        }
        return out;
    }

    private File materializeResource(String resourcePath, String fileName) throws Exception {
        Path dest = this.workDir.resolve(fileName);
        try (InputStream in = MetaSecEngine.class.getClassLoader().getResourceAsStream(resourcePath)) {
            if (in == null) {
                throw new IllegalStateException("missing classpath resource: " + resourcePath);
            }
            Files.copy(in, dest, StandardCopyOption.REPLACE_EXISTING);
        }
        return dest.toFile();
    }

    private static File resolveApk() {
        String prop = System.getProperty("metasec.apk", "").trim();
        File f;
        if (!prop.isEmpty() && (f = new File(prop)).isFile()) {
            return f;
        }
        String envApk = System.getenv("METASEC_APK");
        if (envApk != null && !envApk.isEmpty() && (f = new File(envApk)).isFile()) {
            return f;
        }
        return null;
    }

    @Override
    public void destroy() {
        this.close();
    }

    @Override
    public void close() {
        this.lockUnicorn();
        try {
            synchronized (this) {
                Arrays.fill(this.bionicJitterRing, 0L);
                try {
                    this.patchManager.revertAll();
                } catch (Exception ignored) {
                }
                try {
                    if (this.memoryGuard != null) {
                        this.memoryGuard.close();
                    }
                } catch (Exception ignored) {
                }
                try {
                    if (this.emulator != null) {
                        this.emulator.close();
                    }
                } catch (Exception ignored) {
                }
                if (this.auditLogger != null) {
                    this.auditLogger.close();
                }
            }
        } finally {
            this.unlockUnicorn();
        }
        try {
            Files.walk(this.workDir, new FileVisitOption[0])
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (Exception ignored) {
                        }
                    });
        } catch (Exception ignored) {
        }
    }
}
