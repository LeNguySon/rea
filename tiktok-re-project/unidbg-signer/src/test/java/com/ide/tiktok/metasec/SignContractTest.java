package com.ide.tiktok.metasec;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Self-contained contract and fail-closed verification for
 * ApkVersionSignatureSpec and SignServer.
 */
public final class SignContractTest {
        private static void assertTrue(boolean cond, String msg) {
                if (!cond) {
                        throw new AssertionError("FAILED: " + msg);
                }
        }

        private static void assertEquals(Object expected, Object actual, String msg) {
                if (expected == null ? actual != null : !expected.equals(actual)) {
                        throw new AssertionError(
                                        "FAILED: " + msg + " (expected=" + expected + ", actual=" + actual + ")");
                }
        }

        private static void assertThrows(Class<? extends Throwable> expectedType, Runnable fn, String msg) {
                try {
                        fn.run();
                } catch (Throwable t) {
                        if (expectedType.isInstance(t)) {
                                return;
                        }
                        throw new AssertionError("FAILED: " + msg + " (expected " + expectedType.getSimpleName()
                                        + ", got " + t.getClass().getSimpleName() + ": " + t.getMessage() + ")", t);
                }
                throw new AssertionError("FAILED: " + msg + " (no exception thrown)");
        }

        public static void main(String[] args) throws Exception {
                // 1. Verified versions: 36.5.4 + 40.1.4 side-by-side (EXTRACTED metadata + TLS
                // offsets)
                ApkVersionSignatureSpec.Spec v36 = ApkVersionSignatureSpec.forVersion("36.5.4");
                assertEquals("36.5.4", v36.appVersion(), "v36 appVersion");
                assertEquals("v05.02.09-ov-android", v36.sdkVersionStr(), "v36 sdkVersionStr D4 alignment");
                assertTrue(v36.verified(), "v36 verified");
                assertTrue(v36.hasVerifiedTlsOffsets(), "v36 verified TLS offsets");

                ApkVersionSignatureSpec.Spec v40 = ApkVersionSignatureSpec.forVersion("40.1.4");
                assertEquals("40.1.4", v40.appVersion(), "v40 appVersion");
                assertEquals("v05.02.00-ov-android", v40.sdkVersionStr(), "v40 sdkVersionStr");
                assertEquals(84017184, v40.sdkVersionCode(), "v40 sdkVersionCode");
                assertEquals("v05.02.00-alpha.5", v40.appRegisterSdkVer(), "v40 appRegisterSdkVer");
                assertEquals("native/40.1.4/libmetasec_ov.so", v40.soResourcePath("libmetasec_ov.so"),
                                "v40 metasec path");
                assertTrue(v40.verified(), "v40 verified");
                assertTrue(v40.hasVerifiedTlsOffsets(), "v40 verified TLS offsets");

                ApkVersionSignatureSpec.Spec v48 = ApkVersionSignatureSpec.forVersion("48.4.2");
                assertEquals("48.4.2", v48.appVersion(), "v48 appVersion");
                assertEquals("v05.03.05-ov-android", v48.sdkVersionStr(), "v48 sdkVersionStr");
                assertEquals(84084000, v48.sdkVersionCode(), "v48 sdkVersionCode");
                assertEquals("v05.03.05-alpha.2", v48.appRegisterSdkVer(), "v48 appRegisterSdkVer");
                assertEquals("native/48.4.2/libmetasec_ov.so", v48.soResourcePath("libmetasec_ov.so"),
                                "v48 metasec path");
                assertTrue(v48.verified(), "v48 verified");
                assertTrue(v48.hasVerifiedTlsOffsets(), "v48 verified TLS offsets");

                assertEquals(List.of("36.5.4", "40.1.4", "48.4.2"), ApkVersionSignatureSpec.supportedVerifiedVersions(),
                                "verified list");
                assertTrue(ApkVersionSignatureSpec.isVerifiedVersion("36.5.4"), "isVerified 36.5.4");
                assertTrue(ApkVersionSignatureSpec.isVerifiedVersion("40.1.4"), "isVerified 40.1.4");
                assertTrue(ApkVersionSignatureSpec.isVerifiedVersion("48.4.2"), "isVerified 48.4.2");
                assertTrue(!ApkVersionSignatureSpec.isVerifiedVersion("47.1.1"), "isVerified 47.1.1 false");

                // 2. ADR-0002 fail-closed: unverified / unknown versions never silently fall
                // back
                assertThrows(ApkVersionSignatureSpec.UnsupportedApkVersionException.class,
                                () -> ApkVersionSignatureSpec.forVersion("47.1.1"), "47.1.1 unverified rejected");
                assertThrows(ApkVersionSignatureSpec.UnsupportedApkVersionException.class,
                                () -> ApkVersionSignatureSpec.forVersion("99.9.9"), "99.9.9 unknown rejected");

                // Blank/null resolves to LAW-022 default 48.4.2
                assertEquals("48.4.2", ApkVersionSignatureSpec.forVersion("").appVersion(), "blank default");
                assertEquals("48.4.2", ApkVersionSignatureSpec.forVersion(null).appVersion(), "null default");
                JsonNode emptyReq = SignServer.parseStrictJsonObject("{}".getBytes(StandardCharsets.UTF_8));
                assertEquals("48.4.2", SignServer.resolveAndValidateApkVersion(emptyReq),
                                "empty payload default 48.4.2");

                // 3. ADR-0001 contract_version validation
                SignServer.validateContractVersion("1.0", "1.0");
                SignServer.validateContractVersion("1.2", null);
                SignServer.validateContractVersion(null, "1.0");
                assertThrows(SignServer.ContractVersionMismatchException.class,
                                () -> SignServer.validateContractVersion("2.0", null), "header MAJOR 2 rejected");
                assertThrows(SignServer.ContractVersionMismatchException.class,
                                () -> SignServer.validateContractVersion(null, "2.0"), "body MAJOR 2 rejected");
                assertThrows(SignServer.ContractVersionMismatchException.class,
                                () -> SignServer.validateContractVersion("1.0", "1.1"),
                                "header/body mismatch rejected");
                assertThrows(SignServer.ContractVersionMismatchException.class,
                                () -> SignServer.validateContractVersion("invalid", null), "malformed rejected");

                // 4. ADR-0001/ADR-0002 apk_version vs device_profile.appVersion cross-check
                JsonNode validReq = SignServer.parseStrictJsonObject(
                                "{\"apk_version\":\"36.5.4\",\"device_profile\":{\"appVersion\":\"36.5.4\"}}"
                                                .getBytes(StandardCharsets.UTF_8));
                assertEquals("36.5.4", SignServer.resolveAndValidateApkVersion(validReq), "matching 36.5.4");

                JsonNode conflictReq = SignServer.parseStrictJsonObject(
                                "{\"apk_version\":\"36.5.4\",\"device_profile\":{\"appVersion\":\"40.1.4\"}}"
                                                .getBytes(StandardCharsets.UTF_8));
                assertThrows(SignServer.ApkVersionConflictException.class,
                                () -> SignServer.resolveAndValidateApkVersion(conflictReq),
                                "root/profile conflict rejected");

                JsonNode ok40Req = SignServer.parseStrictJsonObject(
                                "{\"apk_version\":\"40.1.4\",\"device_profile\":{\"appVersion\":\"40.1.4\"}}"
                                                .getBytes(StandardCharsets.UTF_8));
                assertEquals("40.1.4", SignServer.resolveAndValidateApkVersion(ok40Req), "matching 40.1.4 accepted");

                JsonNode ok48Req = SignServer.parseStrictJsonObject(
                                "{\"apk_version\":\"48.4.2\",\"device_profile\":{\"appVersion\":\"48.4.2\"}}"
                                                .getBytes(StandardCharsets.UTF_8));
                assertEquals("48.4.2", SignServer.resolveAndValidateApkVersion(ok48Req), "matching 48.4.2 accepted");

                JsonNode unsupReq = SignServer.parseStrictJsonObject(
                                "{\"apk_version\":\"47.1.1\",\"device_profile\":{\"appVersion\":\"47.1.1\"}}"
                                                .getBytes(StandardCharsets.UTF_8));
                assertThrows(ApkVersionSignatureSpec.UnsupportedApkVersionException.class,
                                () -> SignServer.resolveAndValidateApkVersion(unsupReq), "unverified 47.1.1 rejected");

                JsonNode urlOnly36 = SignServer.parseStrictJsonObject(
                                "{\"url\":\"https://api16-normal-no1a.tiktokv.eu/aweme/v1/feed/?aid=1233&version_name=36.5.4\"}"
                                                .getBytes(StandardCharsets.UTF_8));
                assertEquals("36.5.4", SignServer.resolveAndValidateApkVersion(urlOnly36),
                                "url-only 36.5.4 routes to 36.5.4");

                JsonNode paramsOnly40 = SignServer.parseStrictJsonObject(
                                "{\"params\":\"aid=1233&version_name=40.1.4\"}"
                                                .getBytes(StandardCharsets.UTF_8));
                assertEquals("40.1.4", SignServer.resolveAndValidateApkVersion(paramsOnly40),
                                "params-only 40.1.4 routes to 40.1.4");

                JsonNode urlConflict = SignServer.parseStrictJsonObject(
                                "{\"apk_version\":\"48.4.2\",\"url\":\"https://api16-normal-no1a.tiktokv.eu/aweme/v1/feed/?aid=1233&version_name=36.5.4\"}"
                                                .getBytes(StandardCharsets.UTF_8));
                assertThrows(SignServer.ApkVersionConflictException.class,
                                () -> SignServer.resolveAndValidateApkVersion(urlConflict),
                                "apk_version vs url version_name conflict rejected");

                // 5. SEC-13 duplicate JSON key rejection
                boolean caughtDup = false;
                try {
                        SignServer.parseStrictJsonObject(
                                        "{\"mode\":\"fast\",\"mode\":\"native\"}".getBytes(StandardCharsets.UTF_8));
                } catch (SignServer.DuplicateJsonKeyException expected) {
                        caughtDup = true;
                }
                assertTrue(caughtDup, "duplicate JSON key throws DuplicateJsonKeyException");

                // 6. env.v5 anti-bot & 6-sensor physics consistency (48.4.2)
                DeviceProfileConfig defaultCfg = new DeviceProfileConfig();
                var defaultSensors = com.ide.tiktok.metasec.jni.SensorPhysicsProfile.buildSensors(defaultCfg);
                var defaultTypes = defaultSensors.stream().map(s -> s.type())
                                .collect(java.util.stream.Collectors.toSet());
                assertTrue(defaultTypes.containsAll(List.of(1, 2, 4, 9, 10, 11)),
                                "default sensor inventory covers 6 MetaSec sensor types");

                String envSampleJson = """
                                {
                                  "schema": "unidbg.env.v5",
                                  "apk": {"package": "com.zhiliaoapp.musically", "version_name": "48.4.2", "version_code": 2024804020},
                                  "properties": {"ro.product.model": "23049PCD8G", "ro.product.brand": "POCO", "ro.build.version.release": "13", "ro.build.version.sdk": "33"},
                                  "battery": {"capacity": 98, "status": "Full", "temp_tenths_c": 290, "voltage_mv": 4400, "current_ua": -240000},
                                  "thermal_zones": [{"type": "cpu-0-0", "temp_mc": 41200}],
                                  "input_devices": ["goodix_ts", "gpio-keys"],
                                  "sensors": [
                                    {"handle": 11, "name": "bmi26x Accelerometer Non-wakeup", "vendor": "BOSCH", "type": 1, "max_range": 78.45, "resolution": 0.002, "power_ma": 0.17, "min_delay_us": 2500, "fifo_max": 10000},
                                    {"handle": 21, "name": "qmc630x Magnetometer Non-wakeup", "vendor": "QST", "type": 2, "max_range": 4912.0, "resolution": 0.15, "power_ma": 1.1, "min_delay_us": 10000, "fifo_max": 10000},
                                    {"handle": 41, "name": "bmi26x Gyroscope Non-wakeup", "vendor": "BOSCH", "type": 4, "max_range": 34.9, "resolution": 0.001, "power_ma": 0.55, "min_delay_us": 2500, "fifo_max": 10000},
                                    {"handle": 91, "name": "gravity Non-wakeup", "vendor": "QTI", "type": 9, "max_range": 19.6, "resolution": 0.002, "power_ma": 0.72, "min_delay_us": 5000, "fifo_max": 10000},
                                    {"handle": 101, "name": "linear_acceleration", "vendor": "QTI", "type": 10, "max_range": 78.45, "resolution": 0.002, "power_ma": 0.72, "min_delay_us": 5000, "fifo_max": 10000},
                                    {"handle": 111, "name": "rotation vector Non-wakeup", "vendor": "xiaomi", "type": 11, "max_range": 1.0, "resolution": 0.0001, "power_ma": 1.82, "min_delay_us": 5000, "fifo_max": 10000}
                                  ],
                                  "sensor_samples": [
                                    {"sensor_type": 1, "timestamp_ns": 1000000000, "accuracy": 3, "values": [-0.01, 0.42, 9.78]},
                                    {"sensor_type": 2, "timestamp_ns": 1000000000, "accuracy": 3, "values": [-38.75, -18.11, 23.55]},
                                    {"sensor_type": 9, "timestamp_ns": 1000000000, "accuracy": 3, "values": [0.45, 0.15, 9.80]}
                                  ]
                                }
                                """;
                DeviceProfileConfig envCfg = DeviceProfileConfig.fromJson(
                                SignServer.parseStrictJsonObject(envSampleJson.getBytes(StandardCharsets.UTF_8)));
                assertEquals("48.4.2", envCfg.appVersion, "env.v5 apk.version_name applied");
                assertEquals("23049PCD8G", envCfg.model, "env.v5 ro.product.model applied");
                assertEquals(98, envCfg.effectiveBatteryLevel(), "env.v5 battery.capacity applied");
                assertEquals(41200, envCfg.effectiveThermalMilliC(), "env.v5 thermal_zones[0] applied");
                var phys = com.ide.tiktok.metasec.jni.SensorPhysicsProfile.forProfile(envCfg);
                String accJson = phys.accelJson();
                assertTrue(accJson.startsWith("[") && (accJson.contains("9.7") || accJson.contains("9.8")),
                                "accelJson produces gravity-consistent axis: " + accJson);
                var attHelper = com.ide.tiktok.metasec.jni.SystemServicesJniTemplate.buildKeyAttestationExtension();
                assertTrue(attHelper != null && attHelper.length > 32, "KeyAttestation OID extension encoded");
                float[] qNorth = com.ide.tiktok.metasec.jni.SensorPhysicsProfile.computeQuaternionFrom(
                                new float[] { 0.0f, 0.0f, 9.8f }, new float[] { 0.0f, 25.0f, -40.0f });
                assertTrue(Math.abs(qNorth[3] - 1.0f) < 1e-4 && Math.abs(qNorth[2]) < 1e-4,
                                "AOSP H=MxA flat North quaternion must be identity [0,0,0,1]");
                assertEquals("98\n",
                                new String(SandboxVfsResolver.resolveTelemetrySysfs(
                                                "/sys/class/power_supply/battery/capacity", envCfg),
                                                StandardCharsets.UTF_8),
                                "VFS battery capacity");
                assertEquals("41200\n",
                                new String(SandboxVfsResolver
                                                .resolveTelemetrySysfs("/sys/class/thermal/thermal_zone0/temp", envCfg),
                                                StandardCharsets.UTF_8),
                                "VFS thermal temp");

                // 7. Scorecard v2.2 anti-emulation hardening checks (S1, S4, KeyMint tag 706,
                // base.apk)
                envCfg.securityPatch = "2026-09-05";
                byte[] patchedExt = com.ide.tiktok.metasec.jni.SystemServicesJniTemplate
                                .buildKeyAttestationExtension(envCfg);
                boolean hasTag706 = false;
                for (int i = 0; i < patchedExt.length - 3; i++) {
                        if ((patchedExt[i] & 0xFF) == 0xBF && (patchedExt[i + 1] & 0xFF) == 0x85
                                        && (patchedExt[i + 2] & 0xFF) == 0x42) {
                                hasTag706 = true;
                                break;
                        }
                }
                assertTrue(hasTag706, "KeyMint extension includes tag 706 (osPatchLevel)");
                byte[] auxv = SandboxVfsResolver.buildProcSelfAuxv();
                assertEquals(13 * 16, auxv.length, "/proc/self/auxv contains 13 entries");
                byte[] auxvCustom = SandboxVfsResolver.buildProcSelfAuxv(0x12000000L);
                long atBaseVal = java.nio.ByteBuffer.wrap(auxvCustom).order(java.nio.ByteOrder.LITTLE_ENDIAN)
                                .getLong(2 * 16 + 8);
                assertEquals(0x12000000L, atBaseVal, "/proc/self/auxv AT_BASE tracks live linkerBase");
                String procStatus = new String(SandboxVfsResolver.buildProcSelfStatus(envCfg), StandardCharsets.UTF_8);
                assertTrue(procStatus.contains("CapEff:") && procStatus.contains("NoNewPrivs:")
                                && procStatus.contains("VmRSS:"),
                                "/proc/self/status contains required security/memory fields");
                byte[] stubApk = AndroidApkStubBuilder.buildMinimalApk(envCfg);
                assertTrue(new String(stubApk, StandardCharsets.US_ASCII).contains("APK Sig Block 42"),
                                "Synthetic base.apk carries APK Signing Block magic");

                // 8. TDD RED: /sys/fs/selinux/enforce VFS & 48.4.2 CoW isolation A->B->A via
                // defaultProfileSupplier
                SandboxVfsResolver vfs = new SandboxVfsResolver(envCfg);
                var selRes = vfs.resolve(null, "/sys/fs/selinux/enforce", 0);
                assertTrue(selRes != null && selRes.io != null, "/sys/fs/selinux/enforce must resolve");

                DeviceProfileConfig profA = DeviceProfileConfig.fromJson(
                                SignServer.parseStrictJsonObject(envSampleJson.getBytes(StandardCharsets.UTF_8)));
                profA.deviceId = "7509040820319667719";
                profA.installId = "7723982751631935238";
                profA.androidId = "1122334455667788";
                profA.uptimeSec = 1200L;
                DeviceProfileConfig profB = profA.copy();
                profB.deviceId = "7491827364519283746";
                profB.installId = "7712938475610293847";
                profB.androidId = "b1b2b3b4b5b6b7b8";

                var activeRef = new java.util.concurrent.atomic.AtomicReference<>(profA);
                try (MetaSecEngine cowEng = new MetaSecEngine(activeRef::get, "dynarmic", "48.4.2")) {
                        var hA1 = cowEng.sign(
                                        "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=7509040820319667719",
                                        new String[0]);
                        Thread.sleep(1100L);
                        activeRef.set(profB);
                        cowEng.resetAfterRequest();
                        var hB = cowEng.sign(
                                        "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=7491827364519283746",
                                        new String[0]);
                        activeRef.set(profA);
                        cowEng.resetAfterRequest();
                        var hA2 = cowEng.sign(
                                        "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=7509040820319667719",
                                        new String[0]);
                        assertTrue(
                                        MetaSecEngine.hasSignHeadersPresent(hA1)
                                                        && MetaSecEngine.hasSignHeadersPresent(hB)
                                                        && MetaSecEngine.hasSignHeadersPresent(hA2),
                                        "A1/B/A2 headers generated");
                        assertTrue(!hA1.getOrDefault("X-Argus", hA1.getOrDefault("x-argus", ""))
                                        .equals(hB.getOrDefault("X-Argus", hB.getOrDefault("x-argus", ""))),
                                        "Device B Argus differs");

                        // 9. TDD RED: S1 (high-48-bit 2-boot ASLR + SDK 33), S5 (JNI missing-class
                        // exception), and 48.4.2 offline hydration
                        assertTrue(cowEng.getModuleBase() > 0x1_0000_0000L, "S1 module_base must be > 4 GiB");
                        assertTrue(cowEng.getStackBase() > 0x1_0000_0000L, "S1 stack_base must be > 4 GiB");
                        assertEquals(33, cowEng.getLibraryResolverSdk(), "S1 resolver_sdk must be 33");
                        assertTrue(cowEng.probeMissingJniExceptionSemantics(),
                                        "S5 missing FindClass/GetMethodID sets and clears JNI exception");

                        try (MetaSecEngine secondBoot = new MetaSecEngine(activeRef::get, "dynarmic", "48.4.2")) {
                                assertTrue(
                                                secondBoot.getModuleBase() != cowEng.getModuleBase(),
                                                "S1 2-boot ASLR must randomize module base");
                        }

                        DeviceProfileConfig hydratedProf = profA.copy();
                        hydratedProf.secDeviceToken = "AmgJ_redacted_offline_sdi_token_48_4_2";
                        hydratedProf.offlineSessionFixture4842 = true;
                        var hHydrated = cowEng.signWithProfile(
                                        hydratedProf,
                                        "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=7509040820319667719",
                                        new String[0]);
                        assertTrue(MetaSecEngine.hasSignHeadersPresent(hHydrated),
                                        "48.4.2 offline hydrated headers present");
                        String argusHyd = hHydrated.getOrDefault("X-Argus", hHydrated.getOrDefault("x-argus", ""));
                        assertTrue(
                                        SessionFixtureHydrator4842.hasHydratedCoreTags(argusHyd),
                                        "48.4.2 hydrated X-Argus must contain f20='0', f21=369, and core tags [16,18,19,24,26,27,32]");

                        // 10. S7 /proc/cmdline & S3 ARM64 CNTFRQ_EL0/CNTVCT_EL0 probe (Dynarmic honest
                        // FAIL without abort, 0 RWX)
                        var cmdlineRes = vfs.resolve(null, "/proc/cmdline", 0);
                        assertTrue(cmdlineRes != null && cmdlineRes.io != null, "S7 /proc/cmdline must resolve");
                        var dynCntRes = cowEng.probeArm64VirtualCounterSemantics();
                        assertEquals("FAIL", String.valueOf(dynCntRes.get("status")),
                                        "Dynarmic CNTVCT_EL0 gap reported honestly");
                        assertEquals("dynarmic", String.valueOf(dynCntRes.get("backend")), "Dynarmic backend recorded");
                        assertEquals(600_000_000L, dynCntRes.get("cntfrq_hz"), "Dynarmic CNTFRQ_EL0 reads 600 MHz");

                        // 12. 48.4.2 C2ST telemetry parity (f10 seq>=37, f15.6 launchCount, tag 27/5
                        // lifecycle)
                        DeviceProfileConfig seq36Prof = hydratedProf.copy();
                        seq36Prof.collectMode = 603;
                        seq36Prof.signSeq = 36L;
                        seq36Prof.launchCount = 25;
                        var hSeq36 = cowEng.signWithProfile(
                                        seq36Prof,
                                        "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=7509040820319667719",
                                        new String[0]);
                        String argus36 = hSeq36.getOrDefault("X-Argus", hSeq36.getOrDefault("x-argus", ""));
                        assertEquals(25L, SessionFixtureHydrator4842.extractF15LaunchCount(argus36),
                                        "f15.6 reflects explicit launchCount=25");
                        assertEquals("0000000000000000", SessionFixtureHydrator4842.extractF10Hex(argus36),
                                        "f10 stays all-zero at signSeq=36");
                        assertTrue(SessionFixtureHydrator4842.hasTag(argus36, 27),
                                        "tag 27 present at signSeq=36 (>=29)");
                        assertTrue(SessionFixtureHydrator4842.hasTag(argus36, 5), "tag 5 present at collectMode=603");

                        DeviceProfileConfig seq37Prof = seq36Prof.copy();
                        seq37Prof.signSeq = 37L;
                        var hSeq37 = cowEng.signWithProfile(
                                        seq37Prof,
                                        "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=7509040820319667719",
                                        new String[0]);
                        String argus37 = hSeq37.getOrDefault("X-Argus", hSeq37.getOrDefault("x-argus", ""));
                        assertEquals("0001000000000000", SessionFixtureHydrator4842.extractF10Hex(argus37),
                                        "f10 activates 0001... at signSeq=37");
                        assertTrue(SessionFixtureHydrator4842.hasHydratedCoreTags(argus37),
                                        "seq=37 retains full hydrated core tags");

                        DeviceProfileConfig seq18Prof = hydratedProf.copy();
                        seq18Prof.collectMode = 603;
                        seq18Prof.signSeq = 18L;
                        seq18Prof.launchCount = 17;
                        var hSeq18 = cowEng.signWithProfile(
                                        seq18Prof,
                                        "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=7509040820319667719",
                                        new String[0]);
                        String argus18 = hSeq18.getOrDefault("X-Argus", hSeq18.getOrDefault("x-argus", ""));
                        assertEquals(17L, SessionFixtureHydrator4842.extractF15LaunchCount(argus18),
                                        "f15.6 reflects explicit launchCount=17");
                        assertTrue(!SessionFixtureHydrator4842.hasTag(argus18, 27),
                                        "tag 27 omitted before signSeq=29 (seq=18)");
                        assertEquals(5L, SessionFixtureHydrator4842.extractVarintTag(argus18, 29),
                                        "f29=5 when collectMode=603 and seq<29");
                        assertEquals(3L, SessionFixtureHydrator4842.extractVarintTag(argus18, 25),
                                        "f25=3 at seq=18 (ms_get_seed transition)");
                        assertTrue(SessionFixtureHydrator4842.hasTag(argus18, 5), "tag 5 present on collectMode=603");
                        assertEquals(270088L, SessionFixtureHydrator4842.extractVarintTag(argus37, 29),
                                        "f29=270088 when seq>=29");
                        assertEquals(5L, SessionFixtureHydrator4842.extractVarintTag(argus37, 25),
                                        "f25=5 when collectMode=603 and seq>=19");

                        DeviceProfileConfig preSeedProf = hydratedProf.copy();
                        preSeedProf.collectMode = 5;
                        preSeedProf.signSeq = 4L;
                        preSeedProf.dynSeed = "none";
                        var hPreSeed = cowEng.signWithProfile(
                                        preSeedProf,
                                        "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=7509040820319667719",
                                        new String[0]);
                        String argusPreSeed = hPreSeed.getOrDefault("X-Argus", hPreSeed.getOrDefault("x-argus", ""));
                        assertTrue(!SessionFixtureHydrator4842.hasTag(argusPreSeed, 18),
                                        "pre-seed dynSeed=none omits tag 18");
                        assertTrue(!SessionFixtureHydrator4842.hasTag(argusPreSeed, 19),
                                        "pre-seed dynSeed=none omits tag 19");
                        assertTrue(SessionFixtureHydrator4842.inferPreSeedFromArgus(argusPreSeed),
                                        "pre-seed Argus reports f20='none'");

                        DeviceProfileConfig coldCm5Prof = hydratedProf.copy();
                        coldCm5Prof.collectMode = 5;
                        coldCm5Prof.signSeq = 4L;
                        coldCm5Prof.launchCount = 22;
                        var hCm5 = cowEng.signWithProfile(
                                        coldCm5Prof,
                                        "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=7509040820319667719",
                                        new String[0]);
                        String argusCm5 = hCm5.getOrDefault("X-Argus", hCm5.getOrDefault("x-argus", ""));
                        assertEquals(22L, SessionFixtureHydrator4842.extractF15LaunchCount(argusCm5),
                                        "f15.6 reflects explicit launchCount=22");
                        assertTrue(!SessionFixtureHydrator4842.hasTag(argusCm5, 5),
                                        "tag 5 omitted on pre-seed collectMode=5");
                        assertTrue(!SessionFixtureHydrator4842.hasTag(argusCm5, 27),
                                        "tag 27 omitted on pre-seed seq=4");
                        assertEquals(2L, SessionFixtureHydrator4842.extractVarintTag(argusCm5, 29),
                                        "f29=2 on collectMode=5");

                        // 14. X-Gorgon prefix diversity across 40 consecutive signs + deep byte-level
                        // Argus v3.1 parity
                        byte[] f32Raw = SessionFixtureHydrator4842.extractRawTagBytes(argus37, 32);
                        assertEquals(25, f32Raw.length, "f32 must be 25 bytes");
                        int nonAsciiF32 = 0;
                        for (byte b : f32Raw) {
                                int ub = b & 0xFF;
                                if (ub >= 0x80 || ub < 0x20) {
                                        nonAsciiF32++;
                                }
                        }
                        assertTrue(nonAsciiF32 == 15 || nonAsciiF32 == 16,
                                        "f32 non-ASCII byte count must match 48.4.2 25B frame (15 or 16, got="
                                                        + nonAsciiF32 + ")");
                        assertEquals(0x00, f32Raw[12] & 0xFF, "f32[12] frame marker 0x00");
                        assertEquals(0x13, f32Raw[13] & 0xFF, "f32[13] frame marker 0x13");
                        assertEquals(0x90, f32Raw[14] & 0xFF, "f32[14] frame marker 0x90");
                        assertEquals(0x5E, f32Raw[15] & 0xFF, "f32[15] frame marker 0x5E");
                        assertEquals(0x30, f32Raw[19] & 0xFF, "f32[19] frame marker 0x30");
                        assertEquals(0x44, f32Raw[20] & 0xFF, "f32[20] frame marker 0x44");
                        assertEquals(0x6A, f32Raw[22] & 0xFF, "f32[22] frame marker 0x6A");
                        assertEquals(0x01, f32Raw[23] & 0xFF, "f32[23] frame marker 0x01");
                        assertEquals(0x8D, f32Raw[24] & 0xFF, "f32[24] frame marker 0x8D");
                        byte[] f24Raw = SessionFixtureHydrator4842.extractRawTagBytes(argus37, 24);
                        assertEquals(132, f24Raw.length, "f24 must be 132 ASCII bytes");
                        String f24Str = new String(f24Raw, StandardCharsets.US_ASCII);
                        assertTrue(!f24Str.startsWith("01"),
                                        "f24 must not use synthetic '01' prefix: " + f24Str.substring(0, 8));
                        byte[] f15Raw = SessionFixtureHydrator4842.extractRawTagBytes(argus37, 15);
                        assertTrue(f15Raw.length >= 13,
                                        "f15 must include nested sub-tags {2,5} (len=" + f15Raw.length + ")");
                        byte[] f19A = SessionFixtureHydrator4842.extractRawTagBytes(argus36, 19);
                        byte[] f19B = SessionFixtureHydrator4842.extractRawTagBytes(argus37, 19);
                        assertTrue(!java.util.Arrays.equals(f19A, f19B), "f19 must vary per request");
                        byte[] f26A = SessionFixtureHydrator4842.extractRawTagBytes(argus36, 26);
                        byte[] f26B = SessionFixtureHydrator4842.extractRawTagBytes(argus37, 26);
                        assertTrue(!java.util.Arrays.equals(f26A, f26B), "f26 must vary per request");

                        java.util.Set<String> gorgonPrefixes = new java.util.HashSet<>();
                        for (int gi = 0; gi < 40; gi++) {
                                var hg = cowEng.signWithProfile(
                                                seq37Prof,
                                                "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=7509040820319667719&_g="
                                                                + gi,
                                                new String[0]);
                                String xg = hg.getOrDefault("X-Gorgon", hg.getOrDefault("x-gorgon", ""));
                                if (xg.length() >= 12) {
                                        gorgonPrefixes.add(xg.substring(0, 12));
                                }
                        }
                        assertTrue(gorgonPrefixes.size() >= 16,
                                        "40 consecutive MetaSecEngine signs must yield >=16 unique X-Gorgon prefixes (got "
                                                        + gorgonPrefixes.size() + ")");
                }

                assertEquals("unicorn2", SdiHandshakeManager.resolveWorkerBackend("Windows 10", ""),
                                "Windows SDI worker defaults to unicorn2");
                assertEquals("unicorn2", SdiHandshakeManager.resolveWorkerBackend("Linux", ""),
                                "Linux SDI worker defaults to unicorn2");
                assertEquals("unicorn2", SdiHandshakeManager.resolveWorkerBackend("Windows 10", "unicorn2"),
                                "Explicit metasec.sdi.backend unicorn2 override is respected");
                assertEquals("dynarmic", SdiHandshakeManager.resolveWorkerBackend("Windows 10", "dynarmic"),
                                "Explicit metasec.sdi.backend dynarmic override is respected");
                assertEquals("unicorn2", SdiHandshakeManager.resolveWorkerBackend("Windows 10", "unknown"),
                                "Unknown metasec.sdi.backend falls back to unicorn2");
                List<String> workerArgs21 = SdiHandshakeManager.buildWorkerCommandArgs(
                                "java", 21, java.nio.file.Path.of("wd"), "unicorn2", "app.jar");
                assertTrue(workerArgs21.contains("--enable-native-access=ALL-UNNAMED"),
                                "JDK 21+ worker command includes --enable-native-access=ALL-UNNAMED");
                assertTrue(workerArgs21.contains("-Dmetasec.sdi.backend=unicorn2"),
                                "JDK 21+ worker command includes -Dmetasec.sdi.backend=unicorn2");
                List<String> workerArgs17 = SdiHandshakeManager.buildWorkerCommandArgs(
                                "java", 17, java.nio.file.Path.of("wd"), "unicorn2", "app.jar");
                assertTrue(!workerArgs17.contains("--enable-native-access=ALL-UNNAMED"),
                                "JDK 17 worker command omits --enable-native-access=ALL-UNNAMED");
                assertTrue(workerArgs17.contains("-Dmetasec.sdi.backend=unicorn2"),
                                "JDK 17 worker command includes -Dmetasec.sdi.backend=unicorn2");
                String redactedDiag = SdiHandshakeManager.sanitizeWorkerDiagLine(
                                "Error cookie=sid123 sessionid=abc999 Authorization: Bearer secret_tok \"raw_sdi\":\"tok_xyz\"");
                assertTrue(!redactedDiag.contains("sid123") && !redactedDiag.contains("abc999")
                                && !redactedDiag.contains("secret_tok") && !redactedDiag.contains("tok_xyz")
                                && redactedDiag.contains("[REDACTED]"),
                                "sanitizeWorkerDiagLine redacts sensitive token/cookie values");
                String longDiag = SdiHandshakeManager.sanitizeWorkerDiagLine("Error " + "x".repeat(400));
                assertEquals(323, longDiag.length(), "sanitizeWorkerDiagLine truncates lines over 320 chars");
                assertTrue(longDiag.endsWith("..."), "truncated diagnostic line ends with ellipsis");
                assertEquals(33, SdiHandshakeManager.resolveWorkerSdk(profA),
                                "SDI worker uses profile SDK level (>= 23), never hardcoded 23");

                // 13. DeviceProfileConfig launchCount parsing, copy, bounds & per-device
                // derivation
                DeviceProfileConfig lcCfg = DeviceProfileConfig.fromJson(SignServer.parseStrictJsonObject(
                                "{\"launch_count\":51}".getBytes(StandardCharsets.UTF_8)));
                assertEquals(51, lcCfg.launchCount, "launch_count JSON key parsed");
                assertEquals(51, lcCfg.copy().launchCount, "launchCount preserved in copy()");
                assertEquals(51, lcCfg.effectiveLaunchCount(),
                                "explicit launchCount returned by effectiveLaunchCount()");
                DeviceProfileConfig hdrCfg = DeviceProfileConfig.fromJson(SignServer.parseStrictJsonObject(
                                "{\"f15_hdr_cnt\":22}".getBytes(StandardCharsets.UTF_8)));
                assertEquals(22, hdrCfg.launchCount, "f15_hdr_cnt JSON alias parsed");
                JsonNode negLc = SignServer
                                .parseStrictJsonObject("{\"launch_count\":-1}".getBytes(StandardCharsets.UTF_8));
                assertThrows(IllegalArgumentException.class, () -> DeviceProfileConfig.fromJson(negLc),
                                "negative launch_count must be rejected");
                JsonNode hugeLc = SignServer
                                .parseStrictJsonObject("{\"launch_count\":100001}".getBytes(StandardCharsets.UTF_8));
                assertThrows(IllegalArgumentException.class, () -> DeviceProfileConfig.fromJson(hugeLc),
                                "launch_count > 100000 must be rejected");
                int derivedA = profA.effectiveLaunchCount();
                int derivedB = profB.effectiveLaunchCount();
                assertTrue(derivedA >= 12 && derivedA < 52, "derived launchCount stays in realistic range [12, 52)");
                assertTrue(derivedB >= 12 && derivedB < 52, "derived launchCount B stays in realistic range [12, 52)");
                assertTrue(derivedA != derivedB, "derived launchCount varies across distinct devices");

                // 11. TDD RED: Zero-hardcode DefStore seeding (resolveSeedDeviceId,
                // deriveDeviceDynSeed, dynSeed config)
                DeviceProfileConfig emptyDidProf = new DeviceProfileConfig();
                emptyDidProf.deviceId = "";
                assertEquals("", MetaSecEngine.resolveSeedDeviceId(null, emptyDidProf, ""),
                                "Blank deviceId must fail-closed to empty string without hardcoded fallback");
                assertEquals(profA.deviceId, MetaSecEngine.resolveSeedDeviceId("", profA, ""),
                                "resolveSeedDeviceId uses activeProfile.deviceId when arg is blank");

                String seedA = MetaSecEngine.deriveDeviceDynSeed(profA, profA.deviceId);
                String seedB = MetaSecEngine.deriveDeviceDynSeed(profB, profB.deviceId);
                assertEquals(132, seedA.length(), "Derived dyn_seed must be 132 chars");
                assertTrue(!seedA.matches(".*(.)\\1{7,}.*"), "Derived dyn_seed must have no repeated-char run");
                assertTrue(!seedA.equals(seedB), "Derived dyn_seed must isolate distinct devices");

                DeviceProfileConfig seedCfg = DeviceProfileConfig.fromJson(SignServer.parseStrictJsonObject(
                                "{\"dyn_seed\":\"live_server_seed_9f8e7d6c5b4a3210\"}"
                                                .getBytes(StandardCharsets.UTF_8)));
                assertEquals("live_server_seed_9f8e7d6c5b4a3210", seedCfg.dynSeed, "dyn_seed JSON key parsed");
                assertEquals("live_server_seed_9f8e7d6c5b4a3210", seedCfg.copy().dynSeed,
                                "dynSeed preserved in copy()");
                assertEquals("live_server_seed_9f8e7d6c5b4a3210",
                                MetaSecEngine.deriveDeviceDynSeed(seedCfg, profA.deviceId),
                                "Explicit profile.dynSeed takes precedence over derived seed");
                JsonNode badCtrlSeed = SignServer.parseStrictJsonObject(
                                "{\"dyn_seed\":\"bad\\nseed\"}".getBytes(StandardCharsets.UTF_8));
                assertThrows(IllegalArgumentException.class, () -> DeviceProfileConfig.fromJson(badCtrlSeed),
                                "dyn_seed with control characters must be rejected");
                JsonNode badLenSeed = SignServer.parseStrictJsonObject(
                                ("{\"dyn_seed\":\"" + "x".repeat(513) + "\"}").getBytes(StandardCharsets.UTF_8));
                assertThrows(IllegalArgumentException.class, () -> DeviceProfileConfig.fromJson(badLenSeed),
                                "dyn_seed exceeding 512 bytes must be rejected");

                assertTrue(SdiHandshakeManager.isWorkerDiagLine("BackendException: UC_ERR_READ_UNMAPPED"),
                                "isWorkerDiagLine detects BackendException");
                assertTrue(SdiHandshakeManager.isWorkerDiagLine("UnicornException: bad read"),
                                "isWorkerDiagLine detects UnicornException");
                assertTrue(SdiHandshakeManager.isWorkerDiagLine("debugger break at: 0x7000"),
                                "isWorkerDiagLine detects debugger break");
                assertTrue(SdiHandshakeManager.isWorkerDiagLine("FATAL signal 11"),
                                "isWorkerDiagLine detects FATAL");
                assertTrue(SdiHandshakeManager.isWorkerDiagLine("Error loading library"),
                                "isWorkerDiagLine detects Error");
                assertTrue(SdiHandshakeManager.isWorkerDiagLine("MemoryWrite fault"),
                                "isWorkerDiagLine detects MemoryWrite");
                assertTrue(!SdiHandshakeManager.isWorkerDiagLine("normal info line"),
                                "isWorkerDiagLine ignores routine lines");

                com.github.unidbg.linux.android.AndroidEmulatorBuilder highVaBuilder = new com.github.unidbg.linux.android.AndroidEmulatorBuilder(true) {
                        @Override
                        public com.github.unidbg.AndroidEmulator build() {
                                return new com.github.unidbg.linux.android.AndroidARM64Emulator(
                                                this.processName, this.rootDir, this.backendFactories) {
                                        @Override
                                        protected com.github.unidbg.memory.Memory createMemory(
                                                        com.github.unidbg.unix.UnixSyscallHandler<com.github.unidbg.file.linux.AndroidFileIO> sh,
                                                        String[] envs) {
                                                return new AslrRuntimeSupport.AslrAndroidElfLoader(this, sh);
                                        }
                                };
                        }
                };
                MetaSecEngine.tryAddBackendFactory(highVaBuilder, "com.github.unidbg.arm.backend.Unicorn2Factory");
                try (com.github.unidbg.AndroidEmulator hvEmu = highVaBuilder.build()) {
                        hvEmu.getMemory().setLibraryResolver(new AslrRuntimeSupport.SdkAlignedAndroidResolver(34));
                        com.github.unidbg.linux.android.dvm.VM hvVm = hvEmu.createDalvikVM();
                        NpthDlVirtualModule.installArtMethodBridge(hvEmu, hvVm, () -> profA, null);
                        com.github.unidbg.pointer.UnidbgPointer envPtr = (com.github.unidbg.pointer.UnidbgPointer) hvVm.getJNIEnv();
                        com.github.unidbg.pointer.UnidbgPointer jniFuncs = (com.github.unidbg.pointer.UnidbgPointer) envPtr.getPointer(0L);
                        long getUtfFn = jniFuncs.getPointer(0x548L).peer;
                        long relUtfFn = jniFuncs.getPointer(0x550L).peer;
                        long getCharsFn = jniFuncs.getPointer(0x528L).peer;
                        long relCharsFn = jniFuncs.getPointer(0x530L).peer;
                        String sample = "1";
                        com.github.unidbg.linux.android.dvm.StringObject soUtf = new com.github.unidbg.linux.android.dvm.StringObject(hvVm, sample);
                        int utfRef = ((com.github.unidbg.linux.android.dvm.BaseVM) hvVm).addLocalObject(soUtf);
                        com.github.unidbg.memory.MemoryBlock isCopyBlk = hvEmu.getMemory().malloc(8, true);
                        long utfPtr = hvEmu.eFunc(getUtfFn, envPtr.peer, Integer.toUnsignedLong(utfRef), isCopyBlk.getPointer().peer).longValue();
                        assertTrue(utfPtr >= 0x70_0000_0000L && (utfPtr >>> 32) != 0L,
                                        "GetStringUTFChars must return intact 64-bit high-VA pointer, got 0x" + Long.toHexString(utfPtr));
                        assertEquals((byte) 1, isCopyBlk.getPointer().getByte(0L), "GetStringUTFChars sets isCopy=1");
                        byte[] utfBytes = hvEmu.getBackend().mem_read(utfPtr, 2L);
                        assertEquals("1", new String(utfBytes, 0, 1, StandardCharsets.UTF_8), "GetStringUTFChars UTF-8 payload");
                        assertEquals((byte) 0, utfBytes[1], "GetStringUTFChars NUL terminator");
                        hvEmu.eFunc(relUtfFn, envPtr.peer, Integer.toUnsignedLong(utfRef), utfPtr);

                        com.github.unidbg.linux.android.dvm.StringObject soU16 = new com.github.unidbg.linux.android.dvm.StringObject(hvVm, sample);
                        int u16Ref = ((com.github.unidbg.linux.android.dvm.BaseVM) hvVm).addLocalObject(soU16);
                        isCopyBlk.getPointer().setByte(0L, (byte) 0);
                        long u16Ptr = hvEmu.eFunc(getCharsFn, envPtr.peer, Integer.toUnsignedLong(u16Ref), isCopyBlk.getPointer().peer).longValue();
                        assertTrue(u16Ptr >= 0x70_0000_0000L && (u16Ptr >>> 32) != 0L,
                                        "GetStringChars must return intact 64-bit high-VA pointer, got 0x" + Long.toHexString(u16Ptr));
                        assertEquals((byte) 1, isCopyBlk.getPointer().getByte(0L), "GetStringChars sets isCopy=1");
                        byte[] u16Bytes = hvEmu.getBackend().mem_read(u16Ptr, 4L);
                        assertEquals("1", new String(u16Bytes, 0, 2, StandardCharsets.UTF_16LE), "GetStringChars UTF-16LE payload");
                        assertTrue(u16Bytes[2] == 0 && u16Bytes[3] == 0, "GetStringChars UTF-16LE NUL terminator");
                        hvEmu.eFunc(relCharsFn, envPtr.peer, Integer.toUnsignedLong(u16Ref), u16Ptr);
                        isCopyBlk.free();

                        com.github.unidbg.spi.AbstractLoader<?> loader = (com.github.unidbg.spi.AbstractLoader<?>) hvEmu.getMemory();
                        int tIdx = loader.allocateThreadIndex();
                        com.github.unidbg.pointer.UnidbgPointer tStack = loader.allocateThreadStack(tIdx);
                        assertTrue(tStack != null && tStack.peer >= 0x78_0000_0000L,
                                        "allocateThreadStack must return mapped high-VA stack pointer, got 0x"
                                                        + Long.toHexString(tStack == null ? 0L : tStack.peer));
                        byte[] probeFrame = new byte[] { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, (byte) 0x88 };
                        hvEmu.getBackend().mem_write(tStack.peer - 16L, probeFrame);
                        byte[] readBack = hvEmu.getBackend().mem_read(tStack.peer - 16L, 8L);
                        assertTrue(java.util.Arrays.equals(probeFrame, readBack),
                                        "allocateThreadStack region must be writable and readable without guard");
                        loader.freeThreadIndex(tIdx);
                }

                assertTrue(SdiHandshakeManager.MAX_RESPONSE_BYTES >= 262_144,
                                "SdiHandshakeManager.MAX_RESPONSE_BYTES must accommodate /ms/dyn/task");
                assertTrue(SdiHandshakeManager.MAX_RESPONSE_B64_LEN >= 384 * 1024,
                                "SdiHandshakeManager.MAX_RESPONSE_B64_LEN must accommodate base64 /ms/dyn/task");
                try (SdiHandshakeManager capMgr = new SdiHandshakeManager(() -> profA)) {
                        assertThrows(IllegalArgumentException.class,
                                        () -> capMgr.continueStep("missing-id", 200, new byte[262_145]),
                                        "continueStep rejects payloads above 262_144 bytes");
                        assertThrows(SdiHandshakeManager.NotFoundException.class,
                                        () -> capMgr.continueStep("missing-id", 200, new byte[120_000]),
                                        "continueStep accepts 120_000-byte payload size check");
                }

                DeviceProfileConfig sdi48 = DeviceProfileConfig.loadDefault().copy();
                sdi48.appVersion = "48.4.2";
                sdi48.deviceId = "7725434632200062471";
                sdi48.installId = "7725436068086515464";
                sdi48.sdkInt = 34;
                try (SdiHandshakeManager sdiMgr = new SdiHandshakeManager(() -> sdi48)) {
                        long tStart = System.currentTimeMillis();
                        java.util.Map<String, Object> r = sdiMgr.start(sdi48, sdi48.deviceId, sdi48.installId, false);
                        assertTrue(Boolean.FALSE.equals(r.get("done")), "SDI 48.4.2 start must emit first step");
                        assertEquals("/ms/dyn/task", String.valueOf(r.get("step")), "SDI 48.4.2 start step");
                        String hsId = String.valueOf(r.getOrDefault("handshake_id", ""));
                        long t1 = System.currentTimeMillis();
                        r = sdiMgr.continueStep(hsId, 200, new byte[] { 0x08, 0x01 });
                        long step1Ms = System.currentTimeMillis() - t1;
                        assertTrue(step1Ms < 12_000L, "SDI 48.4.2 hop1 must not hang in debugger (took " + step1Ms + "ms)");
                        assertTrue(Boolean.FALSE.equals(r.get("done")), "SDI 48.4.2 hop1 must emit next step");
                        assertEquals("/ms/get_seed", String.valueOf(r.get("step")), "SDI 48.4.2 hop1 step");
                        long t2 = System.currentTimeMillis();
                        r = sdiMgr.continueStep(hsId, 200, new byte[] { 0x08, 0x01 });
                        long step2Ms = System.currentTimeMillis() - t2;
                        assertTrue(step2Ms < 12_000L, "SDI 48.4.2 hop2 must not hang in debugger (took " + step2Ms + "ms)");
                        assertTrue(Boolean.FALSE.equals(r.get("done")), "SDI 48.4.2 hop2 must emit next step");
                        assertEquals("/ms/get_seed", String.valueOf(r.get("step")), "SDI 48.4.2 hop2 step");
                        long totalMs = System.currentTimeMillis() - tStart;
                        assertTrue(totalMs < 15_000L, "SDI 48.4.2 initial 3 steps must finish fast (took " + totalMs + "ms)");
                        assertTrue(!"step_timeout".equals(String.valueOf(r.getOrDefault("error", ""))),
                                        "SDI 48.4.2 worker must not report step_timeout");
                }

                System.out.println("SignContractTest: ALL ASSERTIONS PASSED");
        }
}
