from __future__ import annotations

import base64
from dataclasses import replace
import json
import os
from pathlib import Path
import queue
import subprocess
import tempfile
import threading
import unittest

from src.device_register import DeviceProfile, TikTokDeviceRegistrar, generate_realistic_device
from src.signer import sign_request
from src.ttencrypt import UnidbgEncryptor


_REPO_ROOT = Path(__file__).resolve().parents[1]
_APP_JAR = _REPO_ROOT / "unidbg-signer" / "app.jar"

_JAVA_HARNESS = r"""
import com.ide.tiktok.metasec.DeviceProfileConfig;
import com.ide.tiktok.metasec.MetaSecEngine;
import com.ide.tiktok.metasec.ResilientARM64SyscallHandler;
import com.ide.tiktok.metasec.SandboxVfsResolver;
import com.ide.tiktok.metasec.jni.ContextAndPackageJniTemplate;
import com.ide.tiktok.metasec.jni.JniMockContext;
import com.ide.tiktok.metasec.jni.MetaSecBridgeJniTemplate;
import com.ide.tiktok.metasec.jni.ModularJniRouter;
import com.ide.tiktok.metasec.jni.SystemServicesJniTemplate;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

public final class AntiVmProbe {
    private static DeviceProfileConfig xiaomiVn() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("deviceId", "7411111111111111111");
        m.put("installId", "7411111111111111112");
        m.put("openudid", "a1b2c3d4e5f60718");
        m.put("brand", "Xiaomi");
        m.put("manufacturer", "Xiaomi");
        m.put("model", "23049PCD8G");
        m.put("device", "marble");
        m.put("product", "marble_global");
        m.put("hardware", "qcom");
        m.put("board", "taro");
        m.put("cpuHardware", "Qualcomm Technologies, Inc SM7475");
        m.put("osRelease", "14");
        m.put("sdkInt", 34);
        m.put("appVersion", "36.5.4");
        m.put("versionCode", 2023605040L);
        m.put("region", "VN");
        m.put("simCountryIso", "vn");
        m.put("simOperator", "45204");
        m.put("networkOperatorName", "Viettel");
        m.put("phoneType", 1);
        m.put("networkType", 13);
        m.put("tzName", "Asia/Ho_Chi_Minh");
        m.put("tzOffsetSec", 25200);
        m.put("language", "vi");
        return DeviceProfileConfig.fromMap(m);
    }

    private static DeviceProfileConfig samsungUs() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("deviceId", "7422222222222222222");
        m.put("installId", "7422222222222222223");
        m.put("openudid", "f1e2d3c4b5a69788");
        m.put("brand", "samsung");
        m.put("manufacturer", "samsung");
        m.put("model", "SM-S928U");
        m.put("device", "e3q");
        m.put("product", "e3qsqw");
        m.put("hardware", "qcom");
        m.put("board", "pineapple");
        m.put("cpuHardware", "Qualcomm Technologies, Inc SM8650");
        m.put("osRelease", "14");
        m.put("sdkInt", 34);
        m.put("appVersion", "36.5.4");
        m.put("versionCode", 2023605040L);
        m.put("region", "US");
        m.put("simCountryIso", "us");
        m.put("simOperator", "310260");
        m.put("networkOperatorName", "T-Mobile");
        m.put("phoneType", 1);
        m.put("networkType", 13);
        m.put("tzName", "America/New_York");
        m.put("tzOffsetSec", -18000);
        m.put("language", "en");
        return DeviceProfileConfig.fromMap(m);
    }

    public static void main(String[] args) throws Exception {
        DeviceProfileConfig x = xiaomiVn();
        DeviceProfileConfig s = samsungUs();

        if (x.buildHost.contains("SWDD6215") || x.buildUser.equals("dpi") || x.display.contains("S928B")) {
            throw new AssertionError("CROSS_CONTAMINATION:" + x.buildHost + "|" + x.buildUser + "|" + x.display);
        }
        long nowMs = System.currentTimeMillis();
        if (x.effectiveFirstInstallTimeMs() > nowMs || x.effectiveLastUpdateTimeMs() > nowMs) {
            throw new AssertionError("FUTURE_INSTALL_TIME");
        }
        DeviceProfileConfig x25 = samsungUs();
        x25.securityPatch = "2025-03-01";
        String procVer = new String(
                SandboxVfsResolver.buildProcVersion(x),
                StandardCharsets.UTF_8);
        String procVer25 = new String(
                SandboxVfsResolver.buildProcVersion(x25),
                StandardCharsets.UTF_8);
        if (procVer.contains("build-user@build-host") || !procVer25.contains("UTC 2025") || procVer.equals(procVer25)) {
            throw new AssertionError("STATIC_PROC_VERSION:" + procVer + " vs " + procVer25);
        }
        String cpuInfo = new String(SandboxVfsResolver.buildProcCpuInfo(x), StandardCharsets.UTF_8);
        String maps = new String(SandboxVfsResolver.buildProcSelfMaps(x), StandardCharsets.UTF_8);
        String status = new String(SandboxVfsResolver.buildProcSelfStatus(x), StandardCharsets.UTF_8);
        String statLine = new String(SandboxVfsResolver.buildProcStatForProfile(x), StandardCharsets.UTF_8);
        if (cpuInfo.isEmpty()) {
            throw new AssertionError("EMPTY_CPUINFO");
        }
        if (maps.contains("7540400000") || maps.contains("7ff0000000")) {
            throw new AssertionError("FAKE_STATIC_MAPS");
        }
        if (status.contains("PPid:\t942\n") || status.contains("Threads:\t42\n")) {
            throw new AssertionError("STATIC_PROC_STATUS");
        }
        if (statLine.contains(" 942 942 ")) {
            throw new AssertionError("STATIC_PROC_STAT");
        }

        KeyPair kp1 = SystemServicesJniTemplate.getOrCreateEcKeyPairForDevice(x);
        byte[] der = SystemServicesJniTemplate.buildX509CertificateDer(x, kp1);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
        if (!cert.getSubjectX500Principal().getName().contains("CN=Android Keystore Key")) {
            throw new AssertionError("BAD_CERT_CN:" + cert.getSubjectX500Principal().getName());
        }

        SandboxVfsResolver vfs = new SandboxVfsResolver(x);
        Object findPtr = vfs.__system_property_find("ro.product.model");
        if (findPtr == null) {
            throw new AssertionError("NULL_SYSTEM_PROPERTY_FIND");
        }

        MetaSecEngine eng = new MetaSecEngine(() -> x, "unicorn2");
        Set<String> ladonNonces = new HashSet<>();
        for (int i = 0; i < 5; i++) {
            Map<String, String> out = eng.sign(
                    "https://api16-normal-c-useast1a.tiktokv.com/aweme/v2/feed/?aid=1233&device_id="
                            + x.deviceId + "&iid=" + x.installId,
                    new String[] { "x-ss-req-ticket", "1766500000000" });
            String ladon = out.getOrDefault("X-Ladon", out.getOrDefault("x-ladon", ""));
            byte[] raw = Base64.getDecoder().decode(ladon);
            StringBuilder hex = new StringBuilder();
            for (int j = 0; j < 4; j++) {
                hex.append(String.format("%02x", raw[j] & 0xFF));
            }
            ladonNonces.add(hex.toString());
            eng.resetAfterRequest();
            eng.applyStatelessRequestProfile(x, x.deviceId, x.installId);
        }
        if (ladonNonces.size() != 5) {
            throw new AssertionError("LADON_NONCE_COLLISION:" + ladonNonces.size());
        }

        for (int i = 0; i < 50; i++) {
            DeviceProfileConfig p = (i % 2 == 0) ? x : s;
            eng.resetAfterRequest();
            eng.applyStatelessRequestProfile(p, p.deviceId, p.installId);
            Map<String, String> res = eng.sign(
                    "https://api16-normal-c-useast1a.tiktokv.com/aweme/v2/feed/?aid=1233&i=" + i,
                    new String[] { "x-ss-req-ticket", String.valueOf(1766500100000L + i * 1000L) });
            if (!res.containsKey("X-Argus") && !res.containsKey("x-argus")) {
                throw new AssertionError("STRESS_MISSING_ARGUS:" + i);
            }
        }
        System.out.println("ANTI_VM_PROBE_OK");
        System.out.flush();
        Runtime.getRuntime().halt(0);
    }
}
"""


class UnidbgAntiVirtualizationTests(unittest.TestCase):
    def test_java_anti_virtualization_and_ladon_nonce_stress_invariants(self) -> None:
        self.assertTrue(_APP_JAR.is_file(), f"missing app.jar at {_APP_JAR}")
        with tempfile.TemporaryDirectory() as tmp:
            java_src = Path(tmp) / "AntiVmProbe.java"
            java_src.write_text(_JAVA_HARNESS, encoding="utf-8")
            cp = f"{tmp}{os.pathsep}{_APP_JAR}"
            comp = subprocess.run(
                ["javac", "-cp", str(_APP_JAR), "-d", tmp, str(java_src)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            self.assertEqual(comp.returncode, 0, f"javac failed:\n{comp.stdout}\n{comp.stderr}")
            run = subprocess.run(
                ["java", "-cp", cp, "AntiVmProbe"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                run.returncode,
                0,
                f"AntiVmProbe failed (rc={run.returncode}):\n{run.stdout}\n{run.stderr}",
            )
            self.assertIn("ANTI_VM_PROBE_OK", run.stdout)
            combined = run.stdout + "\n" + run.stderr
            self.assertNotIn("E/METASEC", combined)
            self.assertNotIn("[IO-MISS]", combined)

    def test_sdi_worker_zero_metasec_errors(self) -> None:
        cfg = {
            "deviceId": "7411111111111111111",
            "installId": "7411111111111111112",
            "openudid": "a1b2c3d4e5f60718",
            "brand": "Xiaomi",
            "manufacturer": "Xiaomi",
            "model": "23049PCD8G",
            "device": "marble",
            "product": "marble_global",
            "hardware": "qcom",
            "board": "taro",
            "osRelease": "14",
            "sdkInt": 34,
            "appVersion": "36.5.4",
            "versionCode": 2023605040,
            "region": "VN",
            "simCountryIso": "vn",
            "simOperator": "45204",
            "networkOperatorName": "Viettel",
            "phoneType": 1,
            "networkType": 13,
        }
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as sdi_wd, tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as cwd_guard:
            canary = Path(cwd_guard) / "keep_cwd.txt"
            canary.write_text("safe", encoding="utf-8")
            p = subprocess.Popen(
                [
                    "java",
                    "-Dmetasec.sdi.backend=unicorn2",
                    "-cp",
                    str(_APP_JAR),
                    "com.ide.tiktok.metasec.SdiHandshakeManager",
                    "--worker",
                ],
                cwd=cwd_guard,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            errs: list[str] = []
            q: queue.Queue[str | None] = queue.Queue()

            def _pump(stream, target_q=None, target_list=None):
                try:
                    for raw_line in stream:
                        if target_q is not None:
                            target_q.put(raw_line)
                        elif target_list is not None:
                            target_list.append(raw_line)
                finally:
                    if target_q is not None:
                        target_q.put(None)

            threading.Thread(target=_pump, args=(p.stderr, None, errs), daemon=True).start()
            threading.Thread(target=_pump, args=(p.stdout, q, None), daemon=True).start()
            assert p.stdin is not None
            p.stdin.write(json.dumps({"profile": cfg, "work_dir": str(Path(sdi_wd) / "sdi-hs-test"), "include_ri_report": True}) + "\n")
            p.stdin.flush()
            steps = 0
            worker_error = ""
            try:
                while steps < 6:
                    line = q.get(timeout=45)
                    if line is None:
                        break
                    s = line.strip()
                    if not s.startswith("@@SDI_EVT@@"):
                        errs.append(s)
                        continue
                    ev = json.loads(s[len("@@SDI_EVT@@") :])
                    if ev.get("type") == "step":
                        steps += 1
                        p.stdin.write(json.dumps({"status_code": 200, "body_b64": ""}) + "\n")
                        p.stdin.flush()
                    elif ev.get("type") == "error":
                        worker_error = str(ev.get("error") or "unknown")
                        break
                    elif ev.get("type") == "done":
                        break
            finally:
                p.kill()
                p.wait(timeout=5)
            self.assertTrue(canary.exists(), "SdiHandshakeManager deleted CWD!")
            self.assertEqual(worker_error, "", f"worker_error={worker_error}")
        joined = "\n".join(errs)
        self.assertGreaterEqual(steps, 1)
        self.assertNotIn("linker sym not found", joined)
        self.assertNotIn("acb_test act_list null", joined)
        self.assertNotIn("stack memory", joined)
        self.assertNotIn("syscall=null", joined)

    def test_python_sdk_zero_sm8650_pixel7_or_3654_hardcodes(self) -> None:
        from src.lookup import TikTokLookup
        from src.client import TikTokClient

        poco = generate_realistic_device(region="VN", seed="poco_f5_vn_001")
        poco_sm7475 = replace(poco, soc_board="sm7475", device_model="23049PCD8G", device_brand="Xiaomi", device_manufacturer="Xiaomi")
        unidbg_prof = poco_sm7475.to_unidbg_device_profile(device_id="7411111111111111111", install_id="7411111111111111112", sign_seq=3)
        self.assertNotEqual(unidbg_prof.get("cpuHardware"), "Qualcomm Technologies, Inc SM8650")
        for req_key in ("buildHost", "buildUser", "kernelVersion", "tzName", "tzOffsetSec", "language", "appVersion", "versionCode", "apkSignatureHex"):
            self.assertIn(req_key, unidbg_prof)
            self.assertTrue(str(unidbg_prof[req_key]), f"empty {req_key}")

        with self.assertRaises(ValueError):
            sign_request(
                "https://api16-normal-c-useast1a.tiktokv.com/aweme/v2/feed/?aid=1233",
                use_unidbg=False,
                fallback_python=True,
                device_profile={"osRelease": "14"},
            )

        client = TikTokClient(device_id="7411111111111111111", iid="7411111111111111112", use_unidbg=False)
        client.profile = poco_sm7475
        lookup = TikTokLookup(client)
        qp = dict(lookup.common_params(ts=1766500000))
        self.assertEqual(qp["_rticket"], "1766500000000")
        self.assertNotEqual(qp["device_type"], "Pixel 7")

        enc = UnidbgEncryptor()
        import inspect

        sig = inspect.signature(enc.encrypt)
        self.assertIn("os_api", sig.parameters)

        from src import apk_spec

        spec_40 = apk_spec.get_apk_version_spec("40.1.4")
        self.assertEqual(spec_40.version_code, 2024001040)
        poco_40 = replace(poco_sm7475, app_version="40.1.4")
        registrar = TikTokDeviceRegistrar(client)
        reg_payload = registrar.build_register_payload_dict(poco_40, now_ms=1766500000000)
        self.assertEqual(reg_payload["header"]["app_version"], "40.1.4")
        self.assertEqual(reg_payload["header"]["version_code"], 2024001040)

    def test_daemon_supervisor_passes_unicorn2_sdi_backend(self) -> None:
        from unittest.mock import patch
        from src.transport_pipeline import UnidbgDaemonSupervisor

        sup = UnidbgDaemonSupervisor(sign_server_url="http://127.0.0.1:5099/sign", jar_path=_APP_JAR)
        with (
            patch.object(sup, "check_health", side_effect=[None, {"ok": True, "ready": True}]),
            patch.object(sup, "_find_java_binary", return_value="java"),
            patch("src.transport_pipeline.subprocess.Popen") as mock_popen,
            patch("src.transport_pipeline.time.sleep", return_value=None),
        ):
            status = sup.ensure_running(startup_timeout_sec=5.0)
        self.assertEqual(status, {"ok": True, "ready": True})
        mock_popen.assert_called_once()
        cmd = mock_popen.call_args[0][0]
        self.assertIn("-Dmetasec.sdi.backend=unicorn2", cmd)


if __name__ == "__main__":
    unittest.main()
