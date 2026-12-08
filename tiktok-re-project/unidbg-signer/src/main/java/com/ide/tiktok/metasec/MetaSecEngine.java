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
import com.ide.tiktok.metasec.jni.JniMockContext;
import com.ide.tiktok.metasec.jni.MetaSecBridgeJniTemplate;
import com.ide.tiktok.metasec.jni.ModularJniRouter;
import com.ide.tiktok.metasec.jni.SystemServicesJniTemplate;
import java.io.File;
import java.io.InputStream;
import java.nio.file.FileVisitOption;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileAttribute;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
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
public final class MetaSecEngine implements AutoCloseable, Worker {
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
    public static final int OP_SET_COLLECT_MODE = 0x2000009;
    public static final int OP_FRAME_SIGN = 0x200000a;
    public static final int OP_UPDATE_MS_SETTINGS = 0x200000b;
    private static final int DEFAULT_COLLECT_MODE = 504;
    private static final String DEFAULT_MS_SETTINGS_ANDROID = "5d3a57922d5da57e49f3625d79d0d4669632612f6582c496d8487843468bbb85fcbe5f71fde92348b08d9efdd9971c3040dcbab55c2b2843";

    private static final String DEFAULT_APP_ID = "1233";
    private static final String METASEC_LICENSE = "Zs81WLZ0TYDnPHhokfrih9f2UVKMYsD6ygiN+al3YbsQTM5dSPr+VANPNr2yt/6QZ3JuYhSmDYBLiuwMS3cvrr+1/8cAwLDSGF69eSzBCn1V3+2mBLMP7NPqp1q3bRDYgEewnEm4DNlPCPW5U2nedHmDVvrEKzBMl8RWBPCnBmvNXNMcPonBLsZYQk+XnBO5ZUm5rFr56W5sezAigX8gmCIS9kaPMASRFaEb65F/f8pFvVlEWoxkWkVeUf8Z9pPT0ZaRrezEtk4JvuNwLu0lL1UHdxpc+feECCxfrESn8hKSFDyzg1zQ0YNT+ILxVw34ElmJ30SP74RN/dhjNJ5pDBtlu+RNtU1ebPwnGxtu79WacDkiCJjsmdrzGrGwbQ4nBl8bugOKsWV4FF/60FPwpZ8iZ+M=";
    private static final byte[] A3_SDK_VER_CIPHER = new byte[] { 62, 97, 16, 3, 91, 125, 116, 66, 62, 36, 41, 61, 85,
            69, 10, 97, 105 };
    private static final long MAX_REQUESTS_BEFORE_RECYCLE = Long.getLong("metasec.worker.maxRequests", 5000L);

    private final AndroidEmulator emulator;
    private final VM vm;
    private final Module module;
    private final DvmClass nativeBridge;
    private final Path workDir;
    private final DvmObject<?> appContext;
    private final Map<String, String> prefStore = new LinkedHashMap<>();
    private final Map<String, String> goldenPrefStore = new LinkedHashMap<>();
    private final Supplier<DeviceProfileConfig> defaultProfileSupplier;
    private final SandboxVfsResolver vfsResolver;
    private final ResilientARM64SyscallHandler syscallHandler;
    private final NativeMemoryGuard memoryGuard;
    private final NpthDlVirtualModule npthDlModule;
    private final ModularJniRouter jniRouter;
    private final AtomicLong invocationCount = new AtomicLong(0);
    private final AtomicLong sessionHandleRef = new AtomicLong(0L);

    private volatile DeviceProfileConfig baseProfile;
    private volatile DeviceProfileConfig activeProfile;
    private volatile boolean ready;
    private volatile boolean sdkInitialized;
    private String sdkVersionStr = "v05.02.09-alpha.3";
    private String deviceId;
    private String installId;

    public MetaSecEngine() throws Exception {
        this(DeviceProfileConfig::loadDefault, resolveDefaultBackend());
    }

    public MetaSecEngine(DeviceProfileConfig initialProfile) throws Exception {
        this(() -> initialProfile != null ? initialProfile : DeviceProfileConfig.loadDefault(), resolveDefaultBackend());
    }

    public MetaSecEngine(Supplier<DeviceProfileConfig> defaultProfileSupplier) throws Exception {
        this(defaultProfileSupplier, resolveDefaultBackend());
    }

    public MetaSecEngine(Supplier<DeviceProfileConfig> defaultProfileSupplier, String requestedBackend) throws Exception {
        this.defaultProfileSupplier = defaultProfileSupplier != null ? defaultProfileSupplier : DeviceProfileConfig::loadDefault;
        String effBackend = requestedBackend == null ? "dynarmic" : requestedBackend.trim().toLowerCase(java.util.Locale.ROOT);
        boolean useDynarmic = "dynarmic".equals(effBackend) || "auto".equals(effBackend);
        DeviceProfileConfig initial = this.defaultProfileSupplier.get();
        this.baseProfile = initial != null ? initial.copy() : DeviceProfileConfig.loadDefault();
        this.activeProfile = this.baseProfile.copy();
        this.deviceId = this.activeProfile.deviceId;
        this.installId = this.activeProfile.installId;
        this.sdkVersionStr = this.activeProfile.sdkVersionStr;

        this.workDir = Files.createTempDirectory("tiktok-metasec-", new FileAttribute[0]);
        File metasec = this.materializeResource("native/libmetasec_ov.so", "libmetasec_ov.so");
        File cxx = this.materializeResource("native/libc++_shared.so", "libc++_shared.so");

        final ResilientARM64SyscallHandler[] handlerHolder = new ResilientARM64SyscallHandler[1];
        AndroidEmulatorBuilder builder = new AndroidEmulatorBuilder(true) {
            @Override
            public AndroidEmulator build() {
                return new AndroidARM64Emulator(this.processName, this.rootDir, this.backendFactories) {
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
        builder.setProcessName(this.activeProfile.packageName);
        this.emulator = builder.build();
        this.syscallHandler = handlerHolder[0];

        Memory memory = this.emulator.getMemory();
        memory.setLibraryResolver((LibraryResolver) new AndroidResolver(23, new String[0]));

        // Phase 3.2: Install Virtual File System IOResolver & SystemPropertyHook
        this.vfsResolver = new SandboxVfsResolver(this.activeProfile);
        this.emulator.getSyscallHandler().addIOResolver(this.vfsResolver);
        this.vfsResolver.installSystemPropertyHook(this.emulator);

        File apk = MetaSecEngine.resolveApk();
        if (apk != null) {
            this.vm = this.emulator.createDalvikVM(apk);
        } else {
            this.vm = this.emulator.createDalvikVM();
        }

        this.appContext = this.vm.resolveClass(
                "android/app/Application",
                new DvmClass[] { this.vm.resolveClass("android/content/ContextWrapper",
                        new DvmClass[] { this.vm.resolveClass("android/content/Context", new DvmClass[0]) }) })
                .newObject(null);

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
                .install(new MetaSecBridgeJniTemplate());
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
        this.vfsResolver.setLoadedModuleRange(this.module.base, this.module.size);
        try {
            dm.callJNI_OnLoad((Emulator<?>) this.emulator);
        } catch (Throwable ex) {
            System.out.println("[metasec] JNI_OnLoad incomplete: " + ex);
        }
        this.bootstrapSdk(this.activeProfile.appId, this.deviceId, this.installId);
        this.goldenPrefStore.clear();
        this.goldenPrefStore.putAll(this.prefStore);
        this.memoryGuard.cleanupAfterRequest();
        this.memoryGuard.captureGoldenCpuSnapshot();
        // Capture Copy-on-Write (CoW) snapshot of ELF64 PT_LOAD[1] writable .data/.got
        // segment (vaddr=0x1dcc98, size=0x1b0a8 = 110,760 bytes)
        this.memoryGuard.captureGoldenMemorySnapshot(this.module.base + 0x1dcc98L, 0x1b0a8);
        this.ready = true;
        if (dynarmicAttached) {
            try {
                for (int w = 0; w < 3; w++) {
                    Map<String, String> warmOut = this.sign(
                            "https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233",
                            new String[0]);
                    if (warmOut == null || warmOut.isEmpty()
                            || !warmOut.containsKey("x-argus") || !warmOut.containsKey("x-gorgon")) {
                        throw new IllegalStateException("dynarmic warm-up sign missing x-argus/x-gorgon");
                    }
                }
                this.memoryGuard.cleanupAfterRequest();
                this.invocationCount.set(0L);
            } catch (Throwable warmErr) {
                this.ready = false;
                try {
                    this.close();
                } catch (Exception ignored) {
                }
                throw warmErr instanceof Exception ex ? ex : new RuntimeException(warmErr);
            }
        }
    }

    private static boolean tryAddBackendFactory(AndroidEmulatorBuilder builder, String className) {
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
                System.getenv().getOrDefault("METASEC_BACKEND", "dynarmic"));
        return s == null || s.trim().isEmpty() ? "dynarmic" : s.trim().toLowerCase(java.util.Locale.ROOT);
    }

    private void syncBaseProfileFromSupplier() {
        DeviceProfileConfig latest = this.defaultProfileSupplier.get();
        if (latest != null) {
            this.baseProfile = latest.copy();
        }
    }

    private void restorePrefStoreFromGolden(DeviceProfileConfig p) {
        this.prefStore.clear();
        this.prefStore.putAll(this.goldenPrefStore);
        this.seedPrefStoreFromProfile(p);
    }

    /**
     * Sub-millisecond Copy-on-Write (CoW) memory & profile restore without
     * re-running JNI_OnLoad.
     */
    public synchronized Map<String, Object> restoreCoWSnapshot() {
        long elapsedUs = this.memoryGuard.restoreGoldenMemorySnapshotMicros();
        this.memoryGuard.cleanupAfterRequest();
        this.syncBaseProfileFromSupplier();
        this.activeProfile = this.baseProfile.copy();
        this.vfsResolver.setProfile(this.activeProfile);
        if (this.syscallHandler != null) {
            this.syscallHandler.setProfile(this.activeProfile);
        }
        this.restorePrefStoreFromGolden(this.activeProfile);
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("ok", elapsedUs > 0L);
        res.put("restored_bytes", this.memoryGuard.getGoldenMemorySnapshotSize());
        res.put("elapsed_microseconds", elapsedUs);
        res.put("session_handle", "0x" + Long.toHexString(this.getSessionHandle()));
        return res;
    }

    /**
     * Apply stateless per-request DeviceProfileConfig before executing native JNI
     * signing.
     */
    public synchronized void applyStatelessRequestProfile(DeviceProfileConfig requestProfile, String reqDid,
            String reqIid) {
        this.syncBaseProfileFromSupplier();
        DeviceProfileConfig merged = (requestProfile != null ? requestProfile.copy() : this.baseProfile.copy());
        if (reqDid != null && !reqDid.isEmpty()) {
            merged.deviceId = reqDid;
        } else if (merged.deviceId == null || merged.deviceId.isEmpty()) {
            merged.deviceId = this.baseProfile.deviceId;
        }
        if (reqIid != null && !reqIid.isEmpty()) {
            merged.installId = reqIid;
        } else if (merged.installId == null || merged.installId.isEmpty()) {
            merged.installId = this.baseProfile.installId;
        }
        this.activeProfile = merged;
        this.vfsResolver.setProfile(merged);
        if (this.syscallHandler != null) {
            this.syscallHandler.setProfile(merged);
        }
        this.ensureIds(merged.deviceId, merged.installId);
        this.restorePrefStoreFromGolden(merged);
    }

    /**
     * Reset worker to clean baseline profile & golden prefStore before returning to UnidbgWorkerPool.
     */
    public synchronized boolean resetAfterRequest() {
        this.memoryGuard.cleanupAfterRequest();
        this.syncBaseProfileFromSupplier();
        this.activeProfile = this.baseProfile.copy();
        this.vfsResolver.setProfile(this.activeProfile);
        if (this.syscallHandler != null) {
            this.syscallHandler.setProfile(this.activeProfile);
        }
        this.ensureIds(this.activeProfile.deviceId, this.activeProfile.installId);
        this.restorePrefStoreFromGolden(this.activeProfile);
        long count = this.invocationCount.incrementAndGet();
        return this.ready && count < MAX_REQUESTS_BEFORE_RECYCLE;
    }

    public synchronized void updateBaseProfile(DeviceProfileConfig newBase) {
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

    private void seedPrefStoreFromProfile(DeviceProfileConfig p) {
        String idsBlob = "{"
                + "\"device_id\":\"" + (p.deviceId == null ? "" : p.deviceId) + "\","
                + "\"install_id\":\"" + (p.installId == null ? "" : p.installId) + "\","
                + "\"channel\":\"" + p.channel + "\","
                + "\"app_version\":\"" + p.appVersion + "\","
                + "\"os\":\"Android\",\"os_version\":\"" + p.osRelease + "\","
                + "\"device_type\":\"" + p.model + "\",\"device_brand\":\"" + p.brand + "\","
                + "\"resolution\":\"" + p.resolutionString() + "\",\"dpi\":" + p.densityDpi + ","
                + "\"rom\":\"" + p.buildId + "\",\"host_abi\":\"" + p.hostAbi + "\""
                + "}";
        String tsHex = Long.toHexString(System.currentTimeMillis());
        for (String regionNs : new String[] { "-0-0-", "-0-1-" }) {
            String ns = p.appId + regionNs;
            this.prefStore.put(ns + "sdi", idsBlob);
            this.prefStore.putIfAbsent(ns + "ecneuq", "1");
            this.prefStore.put(ns + "semithc", tsHex);
        }
    }

    public void bootstrapSdk(String appId) {
        this.bootstrapSdk(appId, this.deviceId, this.installId);
    }

    public void bootstrapSdk(String appId, String did, String iid) {
        String id = (appId == null || appId.isEmpty()) ? DEFAULT_APP_ID : appId;
        if (did != null && !did.isEmpty()) {
            this.deviceId = did;
        }
        if (iid != null && !iid.isEmpty()) {
            this.installId = iid;
        }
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
            this.warmupSigns();
        }
    }

    private void warmupSigns() {
        DeviceProfileConfig p = this.activeProfile;
        String warmUrl = "https://api16-normal-useast5.tiktokv.us/aweme/v1/config/get/"
                + "?aid=" + p.appId + "&device_id=" + this.deviceId + "&iid=" + this.installId
                + "&version_name=" + p.appVersion;
        String[] warmHeaders = new String[] {
                "cookie", "store-idc=useast5; tt-target-idc=useast8",
                "user-agent", p.packageName + "/" + p.appVersion
                        + " (Linux; U; Android " + p.osRelease + "; en_US; " + p.model
                        + "; Build/" + p.buildId + "; Cronet/TTNetVersion:unknown)",
                "x-ss-stub", "D41D8CD98F00B204E9800998ECF8427E"
        };
        for (int i = 0; i < 2; ++i) {
            try {
                this.sign(warmUrl, warmHeaders);
            } catch (Throwable ignored) {
            }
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
            this.callNative(OP_HANDLER_N2, 0, handle, "cold_start", this.appContext);
        } catch (Throwable ignored) {
        }
        try {
            this.callNative(OP_SET_COLLECT_MODE, DEFAULT_COLLECT_MODE, handle, null, null);
        } catch (Throwable ignored) {
        }
        try {
            this.callNative(
                    OP_UPDATE_MS_SETTINGS,
                    0,
                    handle,
                    "ms_settings_android",
                    new StringObject(this.vm, DEFAULT_MS_SETTINGS_ANDROID));
        } catch (Throwable ignored) {
        }
        this.seedPrefStoreFromProfile(this.activeProfile);
    }

    public synchronized void ensureIds(String did, String iid) {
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

    public synchronized Map<String, String> sign(String url, String[] headers) {
        if (!this.ready) {
            throw new IllegalStateException("engine not ready");
        }
        try {
            DvmObject<?> result = this.callNative(
                    OP_SIGN_HTTP,
                    0,
                    this.getSessionHandle(),
                    url,
                    new ArrayObject((DvmObject<?>[]) this.wrapStrings(headers)));
            return MetaSecEngine.parseHeaderArray(result);
        } finally {
            this.memoryGuard.cleanupAfterRequest();
        }
    }

    public synchronized Map<String, String> frameSign(String data, int mode) {
        if (!this.ready) {
            throw new IllegalStateException("engine not ready");
        }
        try {
            DvmObject<?> result = this.callNative(OP_FRAME_SIGN, mode, this.getSessionHandle(), data, null);
            return MetaSecEngine.parseHeaderArray(result);
        } finally {
            this.memoryGuard.cleanupAfterRequest();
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
        this.syncBaseProfileFromSupplier();
        this.activeProfile = this.baseProfile.copy();
        this.vfsResolver.setProfile(this.activeProfile);
        if (this.syscallHandler != null) {
            this.syscallHandler.setProfile(this.activeProfile);
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ready", this.ready);
        m.put("backend_class", this.emulator.getBackend().getClass().getSimpleName());
        m.put("sdk_initialized", this.sdkInitialized);
        m.put("session_handle", "0x" + Long.toHexString(this.getSessionHandle()));
        m.put("module_base", "0x" + Long.toHexString(this.module.base));
        m.put("module_size", this.module.size);
        m.put("vfs_loaded_module_base", "0x" + Long.toHexString(this.vfsResolver.getLoadedModuleBase()));
        m.put("active_profile_model", this.activeProfile.model);
        m.put("pref_store_keys", this.prefStore.size());
        m.put("golden_pref_store_keys", this.goldenPrefStore.size());
        m.put("invocation_count", this.invocationCount.get());
        m.put("local_ref_purges", this.memoryGuard.getLocalRefPurgeCount());
        m.put("freed_native_blocks", this.memoryGuard.getFreedBlockCount());
        m.put("sigsegv_recoveries", this.memoryGuard.getSigsegvRecoveryCount());
        m.put("mem_prot_recoveries", this.memoryGuard.getMemProtRecoveryCount());
        m.put("ptrace_intercepts", this.syscallHandler != null ? this.syscallHandler.getPtraceInterceptCount() : 0L);
        m.put("uname_intercepts", this.syscallHandler != null ? this.syscallHandler.getUnameInterceptCount() : 0L);
        m.put("uname_release_sanitized", this.activeProfile.kernelVersion);
        m.put("uname_machine_sanitized", this.activeProfile.cpuArch);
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
        String license = MetaSecEngine.jsonEscape(METASEC_LICENSE);
        String ver = MetaSecEngine.jsonEscape(this.sdkVersionStr);
        return "[\"" + MetaSecEngine.jsonEscape(appId) + "\",\"\",\"\",\""
                + license + "\",\"" + ver + "\",\"" + MetaSecEngine.jsonEscape(p.channel) + "\",\""
                + MetaSecEngine.jsonEscape(this.deviceId) + "\",\"\",\""
                + MetaSecEngine.jsonEscape(this.installId) + "\",\"\",\"0\",\"1\",\"5\",[],[\"ms_settings_android\",\""
                + DEFAULT_MS_SETTINGS_ANDROID + "\"]]";
    }

    private static String jsonEscape(String s) {
        return (s == null ? "" : s).replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private StringObject[] wrapStrings(String[] values) {
        StringObject[] out = new StringObject[values.length];
        for (int i = 0; i < values.length; ++i) {
            out[i] = new StringObject(this.vm, values[i] == null ? "" : values[i]);
        }
        return out;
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
        try {
            this.memoryGuard.close();
        } catch (Exception ignored) {
        }
        try {
            this.emulator.close();
        } catch (Exception ignored) {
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
