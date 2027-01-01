package com.ide.tiktok.metasec;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidARM64Emulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.ide.tiktok.metasec.jni.BuildAndRuntimeJniTemplate;
import com.ide.tiktok.metasec.jni.JniMockContext;
import com.ide.tiktok.metasec.jni.ModularJniRouter;
import com.ide.tiktok.metasec.patch.NativePatchManager;
import com.ide.tiktok.metasec.patch.PatchConfig;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.file.FileVisitOption;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.LinkedHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.zip.GZIPOutputStream;

/**
 * Unidbg ARM64 Emulation Worker for TikTok libEncryptor.so (ttEncrypt).
 * - JNI_OnLoad offset: 0x99c (size=124 bytes)
 * - JNINativeMethod table: 0x22008 -> EncryptorUtil.ttEncrypt([BI)[B at fnPtr=0x7af0
 * - Integrated with ModularJniRouter, NativeMemoryGuard, ResilientARM64SyscallHandler, and UnidbgWorkerPool.
 */
public final class EncryptorEngine implements AutoCloseable {
    private static final long MAX_REQUESTS_BEFORE_RECYCLE = Long.getLong("metasec.worker.maxRequests", 5000L);

    private final AndroidEmulator emulator;
    private final VM vm;
    private final Module module;
    private final DvmClass encryptorClass;
    private final Path workDir;
    private final NativeMemoryGuard memoryGuard;
    private final AtomicLong invocationCount = new AtomicLong(0);
    private final String appVersion;
    private final UnidbgAuditTraceLogger auditLogger;
    private final NativePatchManager patchManager = new NativePatchManager();
    private volatile boolean ready;

    public EncryptorEngine() throws Exception {
        this(resolveDefaultBackend(), ApkVersionSignatureSpec.DEFAULT_APK_VERSION);
    }

    public EncryptorEngine(String requestedBackend) throws Exception {
        this(requestedBackend, ApkVersionSignatureSpec.DEFAULT_APK_VERSION);
    }

    public EncryptorEngine(String requestedBackend, String targetApkVersion) throws Exception {
        ApkVersionSignatureSpec.Spec spec = ApkVersionSignatureSpec.forVersion(targetApkVersion);
        this.appVersion = spec.appVersion();
        String effBackend = requestedBackend == null ? "dynarmic" : requestedBackend.trim().toLowerCase(java.util.Locale.ROOT);
        boolean useDynarmic = "dynarmic".equals(effBackend) || "auto".equals(effBackend);
        this.workDir = Files.createTempDirectory("tiktok-encryptor-");
        File soFile = this.materializeResource(spec.soResourcePath("libEncryptor.so"), "libEncryptor.so");
        DeviceProfileConfig defaultProf = DeviceProfileConfig.loadDefault();
        this.auditLogger = UnidbgAuditTraceLogger.fromSystemProperty(
                () -> "encryptor", () -> defaultProf.model);
        boolean initOk = false;
        try {
            AndroidEmulatorBuilder builder = new AndroidEmulatorBuilder(true) {
                @Override
                public AndroidEmulator build() {
                    return new AndroidARM64Emulator(this.processName, this.rootDir, this.backendFactories) {
                        @Override
                        protected com.github.unidbg.memory.Memory createMemory(
                                UnixSyscallHandler<AndroidFileIO> syscallHandler,
                                String[] envs) {
                            return new AslrRuntimeSupport.AslrAndroidElfLoader(
                                    this, syscallHandler, defaultProf.effectiveProcessEnvArray());
                        }

                        @Override
                        protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                            ResilientARM64SyscallHandler h = new ResilientARM64SyscallHandler(svcMemory, defaultProf);
                            h.setAuditLogger(auditLogger);
                            return h;
                        }
                    };
                }
            };
            if (useDynarmic) {
                builder.addBackendFactory(new DynarmicFactory(true));
            } else {
                builder.addBackendFactory(new Unicorn2Factory(true));
            }
            builder.setProcessName(defaultProf.packageName);
            this.emulator = builder.build();
            this.emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
            SandboxVfsResolver vfs = new SandboxVfsResolver(defaultProf);
            vfs.setAuditLogger(this.auditLogger);
            this.emulator.getSyscallHandler().addIOResolver(vfs);
            vfs.installSystemPropertyHook(this.emulator);
            this.vm = this.emulator.createDalvikVM();
            JniMockContext jniCtx = new JniMockContext(() -> defaultProf, this.workDir, null, new LinkedHashMap<>(), new AtomicLong(0L));
            ModularJniRouter encRouter = new ModularJniRouter(jniCtx).install(new BuildAndRuntimeJniTemplate());
            encRouter.setAuditLogger(this.auditLogger);
            this.vm.setJni(encRouter);
            this.vm.setVerbose(Boolean.getBoolean("metasec.verbose"));
            this.memoryGuard = new NativeMemoryGuard(this.emulator, this.vm);
            this.encryptorClass = this.vm.resolveClass("com/bytedance/frameworks/encryptor/EncryptorUtil");
            DalvikModule dm = this.vm.loadLibrary(soFile, true);
            this.module = dm.getModule();
            this.patchManager.apply(
                    this.emulator, this.module, soFile.toPath(), spec, "libEncryptor.so",
                    PatchConfig.fromSystemProperty(), null, this.auditLogger);
            dm.callJNI_OnLoad(this.emulator);
            initOk = true;
        } finally {
            if (!initOk) {
                this.close();
            }
        }
        this.memoryGuard.cleanupAfterRequest();
        this.ready = true;
        if (useDynarmic) {
            try {
                byte[] sample = "warmup".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                for (int w = 0; w < 2; w++) {
                    byte[] enc = this.ttEncrypt(sample, true);
                    if (enc == null || enc.length == 0) {
                        throw new IllegalStateException("dynarmic warm-up ttEncrypt returned empty output");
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

    private static String resolveDefaultBackend() {
        String s = System.getProperty("encryptor.backend",
                System.getenv().getOrDefault("ENCRYPTOR_BACKEND", "dynarmic"));
        return s == null || s.trim().isEmpty() ? "dynarmic" : s.trim().toLowerCase(java.util.Locale.ROOT);
    }

    public String getBackendClassName() {
        return this.emulator != null && this.emulator.getBackend() != null
                ? this.emulator.getBackend().getClass().getSimpleName()
                : "unknown";
    }

    public boolean isReady() {
        return this.ready;
    }

    public Module getModule() {
        return this.module;
    }

    public boolean resetAfterRequest() {
        this.memoryGuard.cleanupAfterRequest();
        long count = this.invocationCount.incrementAndGet();
        return this.ready && count < MAX_REQUESTS_BEFORE_RECYCLE;
    }

    public static byte[] gzip(byte[] raw) throws Exception {
        return gzip(raw, 34);
    }

    public static byte[] gzip(byte[] raw, int sdkInt) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(bos)) {
            gz.write(raw);
        }
        byte[] out = bos.toByteArray();
        if (out.length > 9) {
            out[9] = (byte) (sdkInt >= 35 ? 0xFF : 0x00);
        }
        return out;
    }

    public synchronized byte[] ttEncrypt(byte[] input, boolean compressGzip) throws Exception {
        return this.ttEncrypt(input, compressGzip, 34);
    }

    public synchronized byte[] ttEncrypt(byte[] input, boolean compressGzip, int sdkInt) throws Exception {
        if (!this.ready) {
            throw new IllegalStateException("encryptor engine not ready");
        }
        try {
            byte[] payload = compressGzip ? EncryptorEngine.gzip(input, sdkInt) : input;
            DvmObject<?> ret = this.encryptorClass.callStaticJniMethodObject(
                    (Emulator<?>) this.emulator,
                    "ttEncrypt([BI)[B",
                    new ByteArray(this.vm, payload),
                    payload.length
            );
            if (ret == null || !(ret.getValue() instanceof byte[])) {
                throw new IllegalStateException("ttEncrypt returned null/non-bytes");
            }
            return (byte[]) ret.getValue();
        } finally {
            this.memoryGuard.cleanupAfterRequest();
        }
    }

    private File materializeResource(String resourcePath, String fileName) throws Exception {
        Path dest = this.workDir.resolve(fileName);
        try (InputStream in = EncryptorEngine.class.getClassLoader().getResourceAsStream(resourcePath)) {
            if (in == null) {
                throw new IllegalStateException("missing classpath resource: " + resourcePath);
            }
            Files.copy(in, dest, StandardCopyOption.REPLACE_EXISTING);
        }
        return dest.toFile();
    }

    @Override
    public void close() {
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
