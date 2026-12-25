from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from src.device_register import generate_realistic_device
from src.hardware_dna import get_authentic_oem_pool
from src.oem_catalog import _SKU_VARIANT_CACHE, pick_retail_sku

_REPO_ROOT = Path(__file__).resolve().parents[1]
_APP_JAR = _REPO_ROOT / "unidbg-signer" / "app.jar"

_JAVA_PROBE_89 = r"""
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ide.tiktok.metasec.AndroidSystemPropertyResolver;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import com.ide.tiktok.metasec.SandboxVfsResolver;
import com.ide.tiktok.metasec.SocHardwareSpec;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Set;

public final class OemSocProbe {
    public static void main(String[] args) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode arr = mapper.readTree(new File(args[0]));
        int checked = 0;
        for (JsonNode item : arr) {
            JsonNode ud = item.get("ud");
            String board = item.get("board").asText().toLowerCase();
            String serial = item.get("serial").asText();
            int expectedCores = item.get("expected_cores").asInt();
            DeviceProfileConfig cfg = DeviceProfileConfig.fromJson(ud);
            if (!SocHardwareSpec.isKnown(cfg)) {
                throw new AssertionError("UNKNOWN_SOC:" + board + ":" + cfg.cpuHardware);
            }
            String cpuInfo = new String(SandboxVfsResolver.buildProcCpuInfo(cfg), StandardCharsets.UTF_8);
            long coreCnt = cpuInfo.lines().filter(l -> l.startsWith("processor\t:")).count();
            if (coreCnt != expectedCores) {
                throw new AssertionError("CORE_MISMATCH:" + board + " got=" + coreCnt + " exp=" + expectedCores);
            }
            String cpuRange = new String(SandboxVfsResolver.buildCpuRange(cfg), StandardCharsets.UTF_8).trim();
            if (!cpuRange.equals("0-" + (expectedCores - 1))) {
                throw new AssertionError("RANGE_MISMATCH:" + board + " got=" + cpuRange);
            }
            Set<String> impls = new LinkedHashSet<>();
            for (String ln : cpuInfo.split("\n")) {
                if (ln.startsWith("CPU implementer")) {
                    impls.add(ln.substring(ln.indexOf(':') + 1).trim());
                }
            }
            if ("sun".equals(board)) {
                if (!impls.equals(Set.of("0x51"))) {
                    throw new AssertionError("SUN_IMPL:" + impls);
                }
            } else {
                if (!impls.equals(Set.of("0x41"))) {
                    throw new AssertionError("CORTEX_IMPL:" + board + " got=" + impls);
                }
            }
            String roSerial = AndroidSystemPropertyResolver.resolve(cfg, "ro.serialno", "");
            String roBootSerial = AndroidSystemPropertyResolver.resolve(cfg, "ro.boot.serialno", "");
            if (!serial.equals(roSerial) || !serial.equals(roBootSerial)) {
                throw new AssertionError("SERIAL_MISMATCH:" + board + " py=" + serial + " ro=" + roSerial);
            }
            if (board.startsWith("erd") || board.startsWith("s5e")) {
                String roArch = AndroidSystemPropertyResolver.resolve(cfg, "ro.arch", "");
                if (!roArch.startsWith("exynos")) {
                    throw new AssertionError("EXYNOS_ARCH:" + board + " got=" + roArch);
                }
            }
            checked++;
        }
        System.out.println("OEM_CHECKED=" + checked);
    }
}
"""

_JAVA_PROBE_20 = r"""
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.VarArg;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.ide.tiktok.metasec.AndroidSystemPropertyResolver;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import com.ide.tiktok.metasec.MetaSecEngine;
import com.ide.tiktok.metasec.SandboxVfsResolver;
import com.ide.tiktok.metasec.jni.BuildAndRuntimeJniTemplate;
import com.ide.tiktok.metasec.jni.ContextAndPackageJniTemplate;
import com.ide.tiktok.metasec.jni.HardwareSensorsAndDisplayJniTemplate;
import com.ide.tiktok.metasec.jni.JniMockContext;
import com.ide.tiktok.metasec.jni.MetaSecBridgeJniTemplate;
import com.ide.tiktok.metasec.jni.ModularJniRouter;
import com.ide.tiktok.metasec.jni.SystemServicesJniTemplate;
import java.io.File;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

public final class Batch20Probe {
    private static void eq(String label, String exp, String got) {
        if (!exp.equalsIgnoreCase(got)) {
            throw new AssertionError(label + " exp=" + exp + " got=" + got);
        }
    }

    private static VarArg intVarArg(BaseVM bvm, com.github.unidbg.linux.android.dvm.DvmClass cls, String name, String args, int val) throws Exception {
        java.lang.reflect.Constructor<com.github.unidbg.linux.android.dvm.DvmMethod> ctor =
                com.github.unidbg.linux.android.dvm.DvmMethod.class.getDeclaredConstructor(
                        com.github.unidbg.linux.android.dvm.DvmClass.class, String.class, String.class, boolean.class);
        ctor.setAccessible(true);
        com.github.unidbg.linux.android.dvm.DvmMethod dm = ctor.newInstance(cls, name, args, false);
        VarArg va = new VarArg(bvm, dm) {};
        Field f = VarArg.class.getDeclaredField("args");
        f.setAccessible(true);
        @SuppressWarnings("unchecked")
        List<Object> lst = (List<Object>) f.get(va);
        lst.add(val);
        return va;
    }

    public static void main(String[] args) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode arr = mapper.readTree(new File(args[0]));
        Set<String> certs = new HashSet<>();
        Set<String> argusSet = new HashSet<>();
        Set<String> ladonSet = new HashSet<>();
        Set<Integer> camCounts = new HashSet<>();
        Path td = Files.createTempDirectory("probe20-");
        DeviceProfileConfig first = DeviceProfileConfig.fromJson(arr.get(0).get("ud"));
        try (MetaSecEngine eng = new MetaSecEngine(() -> first, "unicorn2")) {
            for (JsonNode item : arr) {
                JsonNode py = item.get("py");
                DeviceProfileConfig cfg = DeviceProfileConfig.fromJson(item.get("ud"));
                eq("mac", py.get("mac_address").asText(), cfg.effectiveWifiMac());
                eq("widevine", py.get("widevine_system_id").asText(), cfg.effectiveMediaDrmSystemId());
                eq("serial", py.get("hardware_serial").asText(), cfg.effectiveHardwareSerial());
                eq("ro.serialno", py.get("hardware_serial").asText(), AndroidSystemPropertyResolver.resolve(cfg, "ro.serialno", ""));
                eq("ro.boot.serialno", py.get("hardware_serial").asText(), AndroidSystemPropertyResolver.resolve(cfg, "ro.boot.serialno", ""));
                eq("gl_vendor", py.get("gl_vendor").asText(), cfg.effectiveGlVendor());
                eq("gl_renderer", py.get("gl_renderer").asText(), cfg.effectiveGlRenderer());
                eq("gl_version", py.get("gl_version").asText(), cfg.effectiveGlVersion());
                if (cfg.effectiveStorageTotalBytes() != py.get("storage_total_bytes").asLong()) {
                    throw new AssertionError("storage mismatch");
                }
                if (Math.abs(cfg.effectiveRefreshRate() - (float) py.get("refresh_rate").asDouble()) > 0.5f) {
                    throw new AssertionError("refresh mismatch");
                }
                String meminfo = new String(SandboxVfsResolver.buildProcMeminfo(cfg), StandardCharsets.UTF_8);
                String ramLine = meminfo.lines().findFirst().orElse("");
                if (!ramLine.contains(String.valueOf(py.get("ram_total_kb").asLong()))) {
                    throw new AssertionError("meminfo mismatch: " + ramLine);
                }
                KeyPair kp = SystemServicesJniTemplate.getOrCreateEcKeyPairForDevice(cfg);
                byte[] der = SystemServicesJniTemplate.buildX509CertificateDer(cfg, kp);
                certs.add(Base64.getEncoder().encodeToString(der));

                AndroidEmulator emu = AndroidEmulatorBuilder.for64Bit().setProcessName(cfg.packageName).build();
                VM vm = emu.createDalvikVM();
                BaseVM bvm = (BaseVM) vm;
                ModularJniRouter.ensureClassHierarchies(vm);
                DvmObject<?> appCtx = vm.resolveClass("android/app/Application").newObject(null);
                JniMockContext jctx = new JniMockContext(() -> cfg, td, () -> appCtx, new LinkedHashMap<>(), new AtomicLong(1L));
                ModularJniRouter router = new ModularJniRouter(jctx)
                        .install(new BuildAndRuntimeJniTemplate())
                        .install(new ContextAndPackageJniTemplate())
                        .install(new SystemServicesJniTemplate())
                        .install(new HardwareSensorsAndDisplayJniTemplate())
                        .install(new MetaSecBridgeJniTemplate());
                vm.setJni(router);

                String buildSer = router.getStaticObjectField(bvm, vm.resolveClass("android/os/Build"), "android/os/Build->SERIAL:Ljava/lang/String;").getValue().toString();
                eq("Build.SERIAL", py.get("hardware_serial").asText(), buildSer);

                DvmObject<?> wifiInfo = vm.resolveClass("android/net/wifi/WifiInfo").newObject(cfg);
                String macJni = router.callObjectMethod(bvm, wifiInfo, "android/net/wifi/WifiInfo->getMacAddress()Ljava/lang/String;", null).getValue().toString();
                eq("WifiInfo.mac", py.get("mac_address").asText(), macJni);

                DvmObject<?> statFs = vm.resolveClass("android/os/StatFs").newObject("/data");
                long totalB = router.callLongMethod(bvm, statFs, "android/os/StatFs->getTotalBytes()J", null);
                if (totalB != py.get("storage_total_bytes").asLong()) {
                    throw new AssertionError("StatFs mismatch exp=" + py.get("storage_total_bytes").asLong() + " got=" + totalB);
                }

                DvmObject<?> disp = vm.resolveClass("android/view/Display").newObject(cfg);
                float rr = router.callFloatMethodV(bvm, disp, "android/view/Display->getRefreshRate()F", null);
                if (Math.abs(rr - (float) py.get("refresh_rate").asDouble()) > 0.5f) {
                    throw new AssertionError("Display.refreshRate mismatch");
                }

                String glRend = router.callStaticObjectMethod(
                        bvm, vm.resolveClass("android/opengl/GLES20"), "android/opengl/GLES20->glGetString(I)Ljava/lang/String;",
                        intVarArg(bvm, vm.resolveClass("android/opengl/GLES20"), "glGetString", "(I)Ljava/lang/String;", 0x1F01))
                        .getValue().toString();
                eq("GLES20.GL_RENDERER", py.get("gl_renderer").asText(), glRend);

                DvmObject<?> sm = vm.resolveClass("android/hardware/SensorManager").newObject(cfg);
                DvmObject<?> sListObj = router.callObjectMethod(bvm, sm, "android/hardware/SensorManager->getSensorList(I)Ljava/util/List;",
                        intVarArg(bvm, vm.resolveClass("android/hardware/SensorManager"), "getSensorList", "(I)Ljava/util/List;", -1));
                List<?> sList = (List<?>) sListObj.getValue();
                if (sList == null || sList.isEmpty()) {
                    throw new AssertionError("Empty SensorManager.getSensorList(-1)");
                }
                DvmObject<?> camMgr = vm.resolveClass("android/hardware/camera2/CameraManager").newObject(cfg);
                ArrayObject cams = (ArrayObject) router.callObjectMethod(bvm, camMgr, "android/hardware/camera2/CameraManager->getCameraIdList()[Ljava/lang/String;", null);
                camCounts.add(cams.length());

                emu.close();

                eng.resetAfterRequest();
                eng.applyStatelessRequestProfile(cfg, cfg.deviceId, cfg.installId);
                Map<String, String> sig = eng.sign(
                        "https://api22-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&version_name=" + cfg.appVersion,
                        new String[] {
                                "user-agent", "com.zhiliaoapp.musically/" + cfg.versionCode + " (Linux; U; Android " + cfg.osRelease + "; " + cfg.model + ")",
                                "x-ss-req-ticket", "1766600100000"
                        });
                argusSet.add(sig.getOrDefault("x-argus", sig.getOrDefault("X-Argus", "")));
                ladonSet.add(sig.getOrDefault("x-ladon", sig.getOrDefault("X-Ladon", "")));
                Map<String, Object> tel = eng.telemetrySnapshot();
                Map<?, ?> jtel = (Map<?, ?>) tel.get("jni_telemetry");
                if (jtel != null && ((Number) jtel.get("unhandled_count")).intValue() != 0) {
                    throw new AssertionError("unhandled_sigs=" + jtel.get("unhandled_signatures"));
                }
            }
        }
        int n = arr.size();
        if (certs.size() != n || argusSet.size() != n || ladonSet.size() != n) {
            throw new AssertionError("DUPES certs=" + certs.size() + " argus=" + argusSet.size() + " ladon=" + ladonSet.size());
        }
        if (camCounts.size() < 2) {
            throw new AssertionError("CAM_NOT_DIVERSIFIED:" + camCounts);
        }
        System.out.println("BATCH20_OK=" + n + " camCounts=" + camCounts);
    }
}
"""


def _expected_cores(board: str) -> int:
    b = board.lower()
    if b in ("erd9945", "s5e9945"):
        return 10
    if b == "zuma":
        return 9
    return 8


def _run_java_probe(class_name: str, java_src: str, payload: list[dict]) -> str:
    with tempfile.TemporaryDirectory() as td:
        in_json = os.path.join(td, "in.json")
        Path(in_json).write_text(json.dumps(payload), encoding="utf-8")
        jfile = os.path.join(td, f"{class_name}.java")
        Path(jfile).write_text(java_src, encoding="utf-8")
        comp = subprocess.run(
            ["javac", "-cp", str(_APP_JAR), jfile],
            capture_output=True,
            text=True,
        )
        if comp.returncode != 0:
            raise AssertionError(f"javac failed:\n{comp.stderr}\n{comp.stdout}")
        env = os.environ.copy()
        run = subprocess.run(
            ["java", "-Dmetasec.verbose=true", "-cp", f"{_APP_JAR}{os.pathsep}{td}", class_name, in_json],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
        )
        if run.returncode != 0:
            raise AssertionError(f"java probe failed:\n{run.stderr}\n{run.stdout}")
        combined = (run.stdout or "") + "\n" + (run.stderr or "")
        for marker in ("[main]E/METASEC", "[IO-MISS]"):
            if marker in combined:
                raise AssertionError(f"Found {marker} in probe output")
        return run.stdout


class TestHardwareCrossLayerParity(unittest.TestCase):
    def test_all_89_oem_specs_cover_32_socs_without_synthetic_fallback(self) -> None:
        pool = get_authentic_oem_pool()
        self.assertGreaterEqual(len(pool), 89)
        items = []
        for idx, spec in enumerate(pool):
            prof = generate_realistic_device(region="US", template_index=idx, seed=f"oem89-{idx}")
            did = f"74000000000000{idx:05d}"
            iid = f"74100000000000{idx:05d}"
            ud = prof.to_unidbg_device_profile(device_id=did, install_id=iid, sign_seq=2)
            items.append({
                "board": spec.soc_board,
                "serial": prof.hardware_serial,
                "expected_cores": _expected_cores(spec.soc_board),
                "ud": ud,
            })
        out = _run_java_probe("OemSocProbe", _JAVA_PROBE_89, items)
        self.assertIn(f"OEM_CHECKED={len(pool)}", out)

    def test_20_distinct_devices_across_4_soc_families_cross_layer_parity_and_sign(self) -> None:
        pool = get_authentic_oem_pool()
        wanted = [
            ("sm7475", "VN"), ("pineapple", "US"), ("sun", "US"), ("kalama", "GB"),
            ("cliffs", "VN"), ("volcano", "DE"), ("crow", "BR"), ("bengal", "VN"),
            ("mt6989", "VN"), ("mt6897", "DE"), ("mt6895", "GB"), ("mt6985", "VN"),
            ("mt6886", "BR"), ("mt6789", "VN"),
            ("erd9945", "DE"), ("erd8845", "GB"), ("erd8835", "BR"), ("s5e8835", "VN"),
            ("zumapro", "US"), ("zuma", "US"),
        ]
        chosen = []
        used_idx: set[int] = set()
        for board, reg in wanted:
            idx = next(i for i, s in enumerate(pool) if s.soc_board.lower() == board and i not in used_idx)
            used_idx.add(idx)
            chosen.append((idx, reg))
        self.assertEqual(len(chosen), 20)

        profiles = [
            generate_realistic_device(region=reg, template_index=idx, seed=f"batch20-{n}")
            for n, (idx, reg) in enumerate(chosen)
        ]
        self.assertEqual(len({p.hardware_dna_hash for p in profiles}), 20)
        self.assertEqual(len({p.imei for p in profiles}), 20)
        self.assertEqual(len({p.mac_address for p in profiles}), 20)
        self.assertEqual(len({p.hardware_serial for p in profiles}), 20)
        self.assertEqual(len({p.openudid for p in profiles}), 20)

        items = []
        for n, p in enumerate(profiles):
            did = f"75000000000000{n:05d}"
            iid = f"75100000000000{n:05d}"
            ud = p.to_unidbg_device_profile(device_id=did, install_id=iid, sign_seq=3 + n)
            items.append({
                "py": {
                    "mac_address": p.mac_address,
                    "widevine_system_id": p.widevine_system_id,
                    "hardware_serial": p.hardware_serial,
                    "ram_total_kb": p.ram_total_kb,
                    "storage_total_bytes": p.storage_total_bytes,
                    "gl_vendor": p.gl_vendor,
                    "gl_renderer": p.gl_renderer,
                    "gl_version": p.gl_version,
                    "refresh_rate": p.refresh_rate,
                },
                "ud": ud,
            })
        out = _run_java_probe("Batch20Probe", _JAVA_PROBE_20, items)
        self.assertIn("BATCH20_OK=20", out)

    def test_pick_retail_sku_without_rng_varies_and_regional_weights_match_market(self) -> None:
        pool = get_authentic_oem_pool()
        multi_fp = next(fp for fp, pairs in _SKU_VARIANT_CACHE.items() if len(pairs) >= 2)
        spec = next(s for s in pool if s.build_fingerprint == multi_fp)
        drawn = {pick_retail_sku(spec) for _ in range(40)}
        self.assertGreaterEqual(len(drawn), 2)

        cn_brands = {"xiaomi", "redmi", "poco", "oppo", "realme"}
        us_brands = Counter(generate_realistic_device(region="US").device_brand.lower() for _ in range(600))
        us_cn_share = sum(us_brands[b] for b in cn_brands) / 600.0
        us_core_share = (us_brands["samsung"] + us_brands["google"] + us_brands["motorola"]) / 600.0
        self.assertLess(us_cn_share, 0.05, f"US CN share too high: {us_cn_share:.3f} {us_brands}")
        self.assertGreaterEqual(us_core_share, 0.75, f"US core share too low: {us_core_share:.3f} {us_brands}")

        vn_brands = Counter(generate_realistic_device(region="VN").device_brand.lower() for _ in range(400))
        vn_core_share = (vn_brands["samsung"] + sum(vn_brands[b] for b in cn_brands)) / 400.0
        self.assertGreaterEqual(vn_core_share, 0.75, f"VN core share too low: {vn_core_share:.3f} {vn_brands}")

    def test_default_device_profile_clean_and_sensors_have_micro_tremor_entropy(self) -> None:
        java_src = r"""
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.FloatArray;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import com.ide.tiktok.metasec.jni.JniMockContext;
import com.ide.tiktok.metasec.jni.MetaSecBridgeJniTemplate;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

public final class DefaultAndSensorProbe {
    public static void main(String[] args) throws Exception {
        DeviceProfileConfig cfg = DeviceProfileConfig.loadDefault();
        if (cfg.firstInstallTimeMs != 0L || cfg.lastUpdateTimeMs != 0L) {
            throw new AssertionError("NONZERO_DEFAULT_TIMESTAMPS:" + cfg.firstInstallTimeMs + "|" + cfg.lastUpdateTimeMs);
        }
        if (cfg.macAddress == null || cfg.macAddress.isBlank()
                || cfg.widevineSystemId == null || cfg.widevineSystemId.isBlank()
                || cfg.hardwareSerial == null || cfg.hardwareSerial.isBlank()
                || cfg.storageTotalBytes <= 0L
                || cfg.glRenderer == null || cfg.glRenderer.isBlank()
                || cfg.refreshRate < 60.0f
                || cfg.tzName == null || cfg.tzName.isBlank()
                || cfg.language == null || cfg.language.isBlank()) {
            throw new AssertionError("INCOMPLETE_DEFAULT_PROFILE");
        }
        Path td = Files.createTempDirectory("sensor-probe-");
        AndroidEmulator emu = AndroidEmulatorBuilder.for64Bit().setProcessName(cfg.packageName).build();
        VM vm = emu.createDalvikVM();
        DvmObject<?> appCtx = vm.resolveClass("android/app/Application").newObject(null);
        JniMockContext jctx = new JniMockContext(() -> cfg, td, () -> appCtx, new LinkedHashMap<>(), new AtomicLong(1L));
        Set<String> accels = new LinkedHashSet<>();
        Set<String> orients = new LinkedHashSet<>();
        for (int i = 0; i < 10; i++) {
            String acc = String.valueOf(MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, jctx, 0x1000019, 0L, null, null).getValue().getValue());
            String clean = acc.replace("[", "").replace("]", "");
            String[] parts = clean.split(",");
            double x = Double.parseDouble(parts[0]);
            double y = Double.parseDouble(parts[1]);
            double z = Double.parseDouble(parts[2]);
            double norm = Math.sqrt(x * x + y * y + z * z);
            if (norm < 9.5 || norm > 10.1) {
                throw new AssertionError("BAD_GRAVITY_NORM:" + norm);
            }
            accels.add(acc);
            float[] fa = ((FloatArray) MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, jctx, 0x1000035, 0L, null, null).getValue()).getValue();
            orients.add(String.format("%.4f,%.4f,%.4f", fa[0], fa[1], fa[2]));
        }
        emu.close();
        if (accels.size() < 5 || orients.size() < 5) {
            throw new AssertionError("STATIC_SENSORS accels=" + accels.size() + " orients=" + orients.size());
        }
        System.out.println("SENSOR_ENTROPY_OK accels=" + accels.size() + " orients=" + orients.size());
    }
}
"""
        out = _run_java_probe("DefaultAndSensorProbe", java_src, [])
        self.assertIn("SENSOR_ENTROPY_OK", out)


if __name__ == "__main__":
    unittest.main()
