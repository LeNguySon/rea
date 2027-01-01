package com.ide.tiktok.metasec;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidARM64Emulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.ide.tiktok.metasec.patch.NativePatchManager;
import com.ide.tiktok.metasec.patch.PatchConfig;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import unicorn.Arm64Const;

/** Official standalone test suite for Layer-1/Layer-2 Hardening, Hooks, Encryptor & Pool Isolation. */
public final class Layer12HardeningTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static void assertEq(Object expected, Object actual, String msg) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError(msg + ": expected=" + expected + ", actual=" + actual);
        }
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    private static void expectThrows(Runnable fn, String label) {
        try {
            fn.run();
        } catch (IllegalStateException | IllegalArgumentException ok) {
            return;
        }
        throw new AssertionError("Expected exception for " + label);
    }

    public static void main(String[] args) throws Exception {
        Path root = Path.of(".").toAbsolutePath().normalize();
        Path envPath = args.length > 0 ? Path.of(args[0])
                : Path.of("d:/SDKtiktok/targets/unidbg/48.4.2/env.json");
        Path soPath = args.length > 1 ? Path.of(args[1])
                : root.resolve("src/main/resources/native/48.4.2/libmetasec_ov.so");
        Path samplePatchPath = args.length > 2 ? Path.of(args[2])
                : root.resolve("config/patch_config_48.4.2.sample.json");
        Path workTmp = Files.createTempDirectory("layer12-hardening-test-");
        String prevAudit = System.getProperty("metasec.audit.jsonl", "");
        String prevPatch = System.getProperty("metasec.patch.config", "");
        try {
            DeviceProfileConfig baseProf = verifyEnvV5AndValidation(envPath);
            verifyVfsAndHooksSingleEmulator(baseProf, soPath, samplePatchPath, workTmp.resolve("trace1.jsonl"));
            verifyEncryptorEngineWithAudit(workTmp.resolve("trace_enc.jsonl"));
            verifyWorkerPoolParallelIsolation(baseProf);
            verifySharedPoolMonotonicAndCriticalTrace(baseProf, workTmp.resolve("trace_crit6.jsonl"));
            verifySignServer4842HydrationToggle();
            System.out.println("LAYER12_HARDENING_TEST=PASS");
        } finally {
            restoreProp("metasec.audit.jsonl", prevAudit);
            restoreProp("metasec.patch.config", prevPatch);
            Files.walk(workTmp)
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (Exception ignored) {
                        }
                    });
        }
    }

    private static void restoreProp(String key, String prev) {
        if (prev == null || prev.isEmpty()) {
            System.clearProperty(key);
        } else {
            System.setProperty(key, prev);
        }
    }

    private static DeviceProfileConfig verifyEnvV5AndValidation(Path envPath) throws Exception {
        JsonNode envJson = MAPPER.readTree(Files.readString(envPath));
        DeviceProfileConfig p1 = DeviceProfileConfig.fromJson(envJson);
        assertTrue(!p1.effectiveDnsServers().isEmpty(), "Real/default DNS servers must be non-empty");
        if (envJson.path("network").path("dns_servers").isArray()
                && !envJson.path("network").path("dns_servers").isEmpty()) {
            String firstRealDns = envJson.path("network").path("dns_servers").get(0).asText("");
            assertEq(firstRealDns, AndroidSystemPropertyResolver.resolve(p1, "net.dns1"), "real net.dns1 mapped");
        }
        assertEq("/system", p1.effectiveProcessEnviron().get("ANDROID_ROOT"), "ANDROID_ROOT mapped");
        if (envJson.path("process_environ").has("BOOTCLASSPATH")) {
            assertEq(envJson.path("process_environ").get("BOOTCLASSPATH").asText(),
                    p1.effectiveProcessEnviron().get("BOOTCLASSPATH"), "full real BOOTCLASSPATH (>512 chars)");
        }

        // Unify isCleanTokenOrEmpty control-char check with DeviceProfileConfig (0x7E ok, 0x7F rejected)
        var obj = MAPPER.createObjectNode();
        var envMap = MAPPER.createObjectNode();
        envMap.put("TILDE_OK", "abc~def");
        envMap.put("DEL_BAD", "abc\u007fdef");
        obj.set("process_environ", envMap);
        DeviceProfileConfig tildeCfg = DeviceProfileConfig.fromJson(obj);
        assertEq("abc~def", tildeCfg.processEnviron.get("TILDE_OK"), "EnvV5 accepts 0x7E tilde");
        assertEq(false, tildeCfg.processEnviron.containsKey("DEL_BAD"), "EnvV5 rejects 0x7F DEL");
        JsonNode badDelCfg = MAPPER.readTree("{\"processEnviron\":{\"DEL_BAD\":\"bad\\u007f\"}}");
        expectThrows(() -> DeviceProfileConfig.fromJson(badDelCfg), "DeviceProfileConfig rejects 0x7F");
        return p1;
    }

    private static void verifyVfsAndHooksSingleEmulator(
            DeviceProfileConfig baseProf, Path soPath, Path samplePatchPath, Path tracePath) throws Exception {
        DeviceProfileConfig p1 = baseProf.copy();
        p1.dnsServers = new ArrayList<>(List.of("9.9.9.9", "149.112.112.112"));
        p1.processEnviron.put("CUSTOM_PROFILE_TAG", "thread_A");
        PatchConfig sampleCfg = PatchConfig.fromFile(samplePatchPath);
        assertEq(false, sampleCfg.hasEnabledRulesFor("libmetasec_ov.so"), "sample disabled");
        String soSha = PatchConfig.computeSha256Hex(soPath);
        assertEq(sampleCfg.soSha256(), soSha, "sample sha256 matches libmetasec_ov.so");

        final ResilientARM64SyscallHandler[] holder = new ResilientARM64SyscallHandler[1];
        try (UnidbgAuditTraceLogger logger = new UnidbgAuditTraceLogger(tracePath, () -> "t1", () -> p1.model)) {
            AndroidEmulator emu = buildTestEmulator(p1, logger, holder);
            try {
                emu.getMemory().setLibraryResolver(new AndroidResolver(23));
                SandboxVfsResolver vfs = new SandboxVfsResolver(p1);
                vfs.setAuditLogger(logger);
                emu.getSyscallHandler().addIOResolver(vfs);

                assertEq(2, vfs.resolve(emu, "/system/bin/su", 0).errno, "su ENOENT");
                assertEq(13, vfs.resolve(emu, "/data/adb/magisk", 0).errno, "data/adb EACCES");
                assertEq(13, SandboxVfsResolver.classifyBlockedPathErrno("/system/../data/adb/x"), "dotdot adb EACCES");
                assertEq(0, SandboxVfsResolver.classifyBlockedPathErrno("/data/adb/.."), "dotdot exit ok");

                VM vm = emu.createDalvikVM();
                NpthDlVirtualModule npth = new NpthDlVirtualModule(emu, vm);
                npth.register(emu.getMemory());
                DalvikModule dm = vm.loadLibrary(soPath.toFile(), false);
                Module mod = dm.getModule();
                Module libc = emu.getMemory().findModule("libc.so");
                Symbol getenvSym = libc.findSymbolByName("getenv", false);
                String envRoot = emu.getMemory().pointer(getenvSym.call(emu, "ANDROID_ROOT").longValue()).getString(0);
                String envTag = emu.getMemory().pointer(getenvSym.call(emu, "CUSTOM_PROFILE_TAG").longValue()).getString(0);
                assertEq("/system", envRoot, "libc getenv(ANDROID_ROOT)");
                assertEq("thread_A", envTag, "libc getenv(CUSTOM_PROFILE_TAG)");

                ApkVersionSignatureSpec.Spec spec48 = ApkVersionSignatureSpec.forVersion("48.4.2");
                JsonNode typoNode = MAPPER.readTree("""
                    {"apk_version":"48.4.2","target_so":"libmetasec_ov.so","so_sha256":"%s",
                     "rules":[{"patch_id":"typo","enabled":true,"mode":"HOOK_REPLACE","hook_engine":"doby","relative_offset":"0x1000","expected_bytes_hex":"00000000"}]}
                    """.formatted(soSha));
                expectThrows(() -> PatchConfig.fromJson(typoNode), "typo hook_engine");
                PatchConfig badVer = PatchConfig.fromJson(MAPPER.readTree("""
                    {"apk_version":"40.1.4","target_so":"libmetasec_ov.so","so_sha256":"%s",
                     "rules":[{"patch_id":"r1","enabled":true,"mode":"INLINE_ARM64","relative_offset":"0x100","expected_bytes_hex":"00000000","return_value":0}]}
                    """.formatted(soSha)));
                expectThrows(() -> badVer.validateForBinary(spec48, "libmetasec_ov.so", soPath), "bad apk_version");

                Backend bk = emu.getBackend();
                byte[] orig16 = bk.mem_read(mod.base + 0x1000L, 16);
                String orig8Hex = HexFormat.of().formatHex(Arrays.copyOf(orig16, 8));
                NativePatchManager mgr = new NativePatchManager();
                PatchConfig goodInline = PatchConfig.fromJson(MAPPER.readTree("""
                    {"apk_version":"48.4.2","target_so":"libmetasec_ov.so","so_sha256":"%s",
                     "rules":[
                       {"patch_id":"inline_ok","enabled":true,"mode":"INLINE_ARM64","relative_offset":"0x1000","expected_bytes_hex":"%s","return_value":1},
                       {"patch_id":"virt_art","enabled":true,"mode":"VIRTUAL_SYMBOL","symbol":"JNI_GetCreatedJavaVMs","return_value":0}
                     ]}
                    """.formatted(soSha, orig8Hex)));
                assertEq(2, mgr.apply(emu, mod, soPath, spec48, "libmetasec_ov.so", goodInline, npth, logger), "applied 2");
                assertEq(HexFormat.of().formatHex(NativePatchManager.encodeMovX0AndRet(1)),
                        HexFormat.of().formatHex(bk.mem_read(mod.base + 0x1000L, 8)), "INLINE_ARM64 bytes");
                mgr.revertAll();
                assertEq(orig8Hex, HexFormat.of().formatHex(bk.mem_read(mod.base + 0x1000L, 8)), "revertAll restored");

                bk.reg_write(Arm64Const.UC_ARM64_REG_X8, 29L);
                bk.reg_write(Arm64Const.UC_ARM64_REG_X0, 0L);
                bk.reg_write(Arm64Const.UC_ARM64_REG_X1, 0x5401L);
                holder[0].hook(bk, 2, 0, emu);
                assertEq(-25L, bk.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue(), "ioctl TCGETS -ENOTTY");
                bk.reg_write(Arm64Const.UC_ARM64_REG_X8, 499L);
                holder[0].hook(bk, 2, 0, emu);
                assertTrue(holder[0].getUnhandledSyscallCounts().containsKey(499), "unhandled syscall 499 logged");

                // Real ARM64 runtime HOOK_REPLACE execution: both arm64_svc trampoline and dobby
                Symbol symSvc = libc.findSymbolByName("strnlen", false);
                Symbol symDobby = libc.findSymbolByName("atol", false);
                assertTrue(symSvc != null && symDobby != null, "libc hook test symbols missing");
                String svcExp = HexFormat.of().formatHex(bk.mem_read(symSvc.getAddress(), 4));
                String dobbyExp = HexFormat.of().formatHex(bk.mem_read(symDobby.getAddress(), 4));
                PatchConfig hookCfg = PatchConfig.fromJson(MAPPER.readTree("""
                    {"apk_version":"48.4.2","target_so":"libc.so","so_sha256":"%s",
                     "rules":[
                       {"patch_id":"hook_svc_rt","enabled":true,"mode":"HOOK_REPLACE","hook_engine":"arm64_svc",
                        "symbol":"strnlen","expected_bytes_hex":"%s","return_value":77},
                       {"patch_id":"hook_dobby_rt","enabled":true,"mode":"HOOK_REPLACE","hook_engine":"dobby",
                        "symbol":"atol","expected_bytes_hex":"%s","return_value":99}
                     ]}
                    """.formatted(soSha, svcExp, dobbyExp)));
                NativePatchManager hookMgr = new NativePatchManager();
                assertEq(2, hookMgr.apply(emu, libc, soPath, spec48, "libc.so", hookCfg, null, logger), "2 hooks applied");
                assertEq(77L, symSvc.call(emu, 0x1111L, 0x2222L, 0x3333L).longValue(), "arm64_svc hook return");
                assertEq(99L, symDobby.call(emu, 0x4444L, 0x5555L, 0x6666L).longValue(), "dobby hook return");
                hookMgr.revertAll();
                var sbuf = emu.getMemory().malloc(8, true);
                byte[] hiBytes = "hi\0".getBytes(StandardCharsets.US_ASCII);
                sbuf.getPointer().write(0, hiBytes, 0, hiBytes.length);
                assertEq(2L, symSvc.call(emu, sbuf.getPointer(), 8L).longValue(),
                        "arm64_svc reverted strnlen('hi', 8) == 2");
            } finally {
                emu.close();
            }
        }
        String traceText = Files.readString(tracePath);
        assertTrue(traceText.contains("\"errno\":13") && traceText.contains("\"errno\":2"), "errno 13/2 in trace");
        assertTrue(traceText.contains("\"op\":\"reverted\"") && traceText.contains("\"op\":\"unhandled_syscall\""), "audit ops");
        assertTrue(traceText.contains("\"patch_id\":\"hook_svc_rt\"") && traceText.contains("\"op\":\"invoked\"")
                && traceText.contains("\"x0\":\"0x1111\""), "arm64_svc invoked event & args");
        assertTrue(traceText.contains("\"patch_id\":\"hook_dobby_rt\"") && traceText.contains("\"x0\":\"0x4444\""),
                "dobby invoked event & args");
    }

    private static void verifyEncryptorEngineWithAudit(Path tracePath) throws Exception {
        System.setProperty("metasec.audit.jsonl", tracePath.toString());
        System.clearProperty("metasec.patch.config");
        try (EncryptorEngine enc = new EncryptorEngine("dynarmic", "48.4.2")) {
            byte[] cipher = enc.ttEncrypt("{\"probe\":1}".getBytes(StandardCharsets.UTF_8), true);
            assertTrue(cipher != null && cipher.length > 10, "EncryptorEngine ttEncrypt produced output");
            assertEq((byte) 0x74, cipher[0], "ttEncrypt magic[0]=='t'");
            assertEq((byte) 0x63, cipher[1], "ttEncrypt magic[1]=='c'");
        }
        String encTrace = Files.readString(tracePath);
        assertTrue(encTrace.contains("\"session_id\":\"encryptor\""), "EncryptorEngine audit events present");
        assertTrue(!encTrace.contains("\"source\":\"patch_manager\""), "0 patches active by default");
    }

    private static final class PoolSessionWorker implements AutoCloseable {
        DeviceProfileConfig profile;

        PoolSessionWorker(DeviceProfileConfig initial) {
            this.profile = initial;
        }

        boolean reset() {
            return this.profile != null && !this.profile.effectiveDnsServers().isEmpty();
        }

        @Override
        public void close() {
        }
    }

    private static void verifyWorkerPoolParallelIsolation(DeviceProfileConfig baseProf) throws Exception {
        System.clearProperty("metasec.audit.jsonl");
        try (UnidbgWorkerPool<PoolSessionWorker> pool = new UnidbgWorkerPool<>(
                "isolation-pool", 0, 2, 5000L,
                () -> new PoolSessionWorker(baseProf.copy()),
                PoolSessionWorker::reset)) {
            ExecutorService exec = Executors.newFixedThreadPool(2);
            try {
                Callable<Boolean> taskA = () -> {
                    PoolSessionWorker w = pool.borrowObject("sessA");
                    try {
                        DeviceProfileConfig custom = w.profile.copy();
                        custom.dnsServers = new ArrayList<>(List.of("10.10.10.1"));
                        custom.processEnviron.put("POOL_TAG", "env_A");
                        return "10.10.10.1".equals(AndroidSystemPropertyResolver.resolve(custom, "net.dns1"))
                                && "env_A".equals(custom.effectiveProcessEnviron().get("POOL_TAG"))
                                && !w.profile.processEnviron.containsKey("POOL_TAG");
                    } finally {
                        pool.returnObject(w);
                    }
                };
                Callable<Boolean> taskB = () -> {
                    PoolSessionWorker w = pool.borrowObject("sessB");
                    try {
                        DeviceProfileConfig custom = w.profile.copy();
                        custom.dnsServers = new ArrayList<>(List.of("10.20.20.2"));
                        custom.processEnviron.put("POOL_TAG", "env_B");
                        return "10.20.20.2".equals(AndroidSystemPropertyResolver.resolve(custom, "net.dns1"))
                                && "env_B".equals(custom.effectiveProcessEnviron().get("POOL_TAG"))
                                && !w.profile.processEnviron.containsKey("POOL_TAG");
                    } finally {
                        pool.returnObject(w);
                    }
                };
                List<Future<Boolean>> futures = new ArrayList<>();
                for (int i = 0; i < 6; i++) {
                    futures.add(exec.submit((i % 2 == 0) ? taskA : taskB));
                }
                for (Future<Boolean> f : futures) {
                    assertTrue(Boolean.TRUE.equals(f.get()), "Parallel pool worker isolated");
                }
            } finally {
                exec.shutdownNow();
            }
        }
    }

    private static AndroidEmulator buildTestEmulator(
            DeviceProfileConfig profile,
            UnidbgAuditTraceLogger logger,
            ResilientARM64SyscallHandler[] holder) {
        AndroidEmulatorBuilder builder = new AndroidEmulatorBuilder(true) {
            @Override
            public AndroidEmulator build() {
                return new AndroidARM64Emulator(this.processName, this.rootDir, this.backendFactories) {
                    @Override
                    protected Memory createMemory(UnixSyscallHandler<AndroidFileIO> sh, String[] envs) {
                        return new AslrRuntimeSupport.AslrAndroidElfLoader(
                                this, sh, profile.effectiveProcessEnvArray());
                    }

                    @Override
                    protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svc) {
                        ResilientARM64SyscallHandler h = new ResilientARM64SyscallHandler(svc, profile);
                        h.setAuditLogger(logger);
                        holder[0] = h;
                        return h;
                    }
                };
            }
        };
        builder.addBackendFactory(new Unicorn2Factory(true));
        builder.setProcessName(profile.packageName);
        return builder.build();
    }

    private static void verifySharedPoolMonotonicAndCriticalTrace(
            DeviceProfileConfig baseProf, Path tracePath) throws Exception {
        System.setProperty("metasec.audit.jsonl", tracePath.toString());
        Map<String, long[]> shared = MetaSecEngine.createBoundedSessionProgressMap();
        try (MetaSecEngine e1 = new MetaSecEngine(() -> baseProf.copy(), "dynarmic", "48.4.2", shared);
             MetaSecEngine e2 = new MetaSecEngine(() -> baseProf.copy(), "dynarmic", "48.4.2", shared)) {
            e1.runExplicitIntegritySurfaceAudit();
            DeviceProfileConfig reqProf = baseProf.copy();
            reqProf.deviceId = "7509040820319667719";
            reqProf.installId = "7723982751631935238";
            reqProf.secDeviceToken = "AmgJ_pool_mono_test_token";
            reqProf.offlineSessionFixture4842 = true;
            reqProf.collectMode = 603;
            reqProf.signSeq = 0L;

            List<Long> seqs = new ArrayList<>();
            List<Long> colds = new ArrayList<>();
            MetaSecEngine[] workers = new MetaSecEngine[] { e1, e2, e1, e2 };
            for (int i = 0; i < workers.length; i++) {
                DeviceProfileConfig callProf = reqProf.copy();
                callProf.signSeq = 0L;
                callProf.coldStartSec = 0L;
                var h = workers[i].signWithProfile(
                        callProf,
                        "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id="
                                + callProf.deviceId + "&iid=" + callProf.installId + "&_m=" + i,
                        new String[0]);
                String xa = h.getOrDefault("X-Argus", h.getOrDefault("x-argus", ""));
                assertTrue(SessionFixtureHydrator4842.hasTag(xa, 18)
                                && SessionFixtureHydrator4842.hasTag(xa, 24)
                                && SessionFixtureHydrator4842.hasTag(xa, 26)
                                && SessionFixtureHydrator4842.hasTag(xa, 32),
                        "Cross-worker hydrated session tags [18,24,26,32] must be present on step " + i);
                long seq = SessionFixtureHydrator4842.extractSignSeq(xa);
                long cold = SessionFixtureHydrator4842.extractColdStartSec(xa);
                seqs.add(seq);
                colds.add(cold);
            }
            for (int i = 1; i < seqs.size(); i++) {
                assertTrue(seqs.get(i) > seqs.get(i - 1),
                        "Multi-worker pool sign_seq must be strictly monotonic, got " + seqs);
                assertEq(colds.get(0), colds.get(i),
                        "Multi-worker pool coldStartSec must remain constant, got " + colds);
            }
            DeviceProfileConfig seq29Prof = reqProf.copy();
            seq29Prof.signSeq = 29L;
            var h29 = e1.signWithProfile(
                    seq29Prof,
                    "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id="
                            + seq29Prof.deviceId + "&iid=" + seq29Prof.installId + "&_m=29",
                    new String[0]);
            String xa29 = h29.getOrDefault("X-Argus", h29.getOrDefault("x-argus", ""));
            assertTrue(SessionFixtureHydrator4842.hasHydratedCoreTags(xa29),
                    "seq=29 must include all core tags including f27");
        }
        String trace = Files.readString(tracePath);
        for (String expected : new String[] {
                "/proc/self/maps", "/proc/self/status", "ro.boot.verifiedbootstate",
                "ro.build.tags", "/proc/net/route", "hasTransport", "persist.sys.timezone",
                "gsm.operator.numeric", "gsm.sim.operator.iso-country" }) {
            assertTrue(trace.contains(expected), "Audit trace missing critical evidence: " + expected);
        }
    }

    private static void verifySignServer4842HydrationToggle() throws Exception {
        JsonNode defaultReq = MAPPER.readTree(
                "{\"url\":\"https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233\",\"apk_version\":\"48.4.2\"}");
        DeviceProfileConfig pOn = SignServer.parseSignRequestProfileForTest(defaultReq);
        assertTrue(pOn.offlineSessionFixture4842,
                "SignServer 48.4.2 must enable offlineSessionFixture4842 by default when not disabled");

        JsonNode optOutReq = MAPPER.readTree(
                "{\"url\":\"https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233\",\"apk_version\":\"48.4.2\","
                        + "\"device_profile\":{\"offline_session_fixture_4842\":false}}");
        DeviceProfileConfig pOff = SignServer.parseSignRequestProfileForTest(optOutReq);
        assertTrue(!pOff.offlineSessionFixture4842,
                "SignServer 48.4.2 must honor explicit offline_session_fixture_4842=false");
    }
}
