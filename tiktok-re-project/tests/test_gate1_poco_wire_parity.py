from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.api_catalog import TIKTOK_API_CATALOG, TOKEN_GUARD_CONFIG_PATHS
from src.signer import gorgon_sign, sign_request

_UNIDBG_DIR = Path(__file__).resolve().parents[1] / "unidbg-signer"


class Gate1PocoWireParityTests(unittest.TestCase):
    def test_gorgon_v52_ignores_cookies_and_matches_rust_vector(self) -> None:
        q = "aid=1233&device_id=7712260435706414600&iid=7712262302921492242&version_name=36.5.4"
        stub = "0123456789ABCDEF0123456789ABCDEF"
        g_ck, kh = gorgon_sign(q, stub=stub, cookies="sessionid=abc; store-idc=useast5", khronos=1797493801)
        g_nock, _ = gorgon_sign(q, stub=stub, cookies="", khronos=1797493801)
        self.assertEqual(kh, "1797493801")
        self.assertEqual(g_ck, g_nock)
        self.assertEqual(g_ck, "840440980000c2ecfda222e5356dc200a532f50e01cc57f0a07b")

    def test_sign_request_rejects_silent_pixel7_fallback_when_profile_missing_model(self) -> None:
        with self.assertRaises(ValueError):
            sign_request(
                "https://api16-normal-no1a.tiktokv.eu/aweme/v1/feed/?aid=1233",
                khronos=1797562671,
                use_unidbg=False,
                device_profile={"os_version": "13", "brand": "POCO"},
            )

    def test_token_guard_catalog_paths_enable_requires_ticket_guard(self) -> None:
        missing = []
        for spec in TIKTOK_API_CATALOG.values():
            norm = "/" + spec.path.strip("/")
            if norm in TOKEN_GUARD_CONFIG_PATHS and not spec.requires_ticket_guard:
                missing.append((spec.name, spec.path))
        self.assertEqual(missing, [], f"Catalog specs in TOKEN_GUARD_CONFIG_PATHS missing flag: {missing}")

    def test_unidbg_jar_cert_vfs_jni_isolation_and_encryptor_gzip_parity(self) -> None:
        jar_path = _UNIDBG_DIR / "app.jar"
        if not jar_path.is_file():
            self.skipTest("unidbg-signer/app.jar missing")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            src = Path(td) / "Gate1ParityProbe.java"
            src.write_text(
                r'''
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ide.tiktok.metasec.*;
import com.ide.tiktok.metasec.jni.*;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;

public final class Gate1ParityProbe {
    public static void main(String[] args) throws Exception {
        ObjectMapper m = new ObjectMapper();
        DeviceProfileConfig def = DeviceProfileConfig.loadDefault();
        byte[] sigBytes = def.apkSignatureBytes();
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] d = md.digest(sigBytes);
        StringBuilder md5Hex = new StringBuilder();
        for (byte b : d) md5Hex.append(String.format("%02x", b));

        DeviceProfileConfig pA = DeviceProfileConfig.loadDefault();
        pA.brand = "POCO"; pA.manufacturer = "Xiaomi"; pA.model = "23049PCD8G";
        pA.device = "marble"; pA.board = "marble"; pA.cpuHardware = "Qualcomm Technologies, Inc SM7475";
        pA.androidId = "1111222233334444"; pA.deviceId = "7719000000000000001";
        pA.ramTotalKb = 8192000L; pA.coldStartSec = 1797562636L;

        DeviceProfileConfig pB = DeviceProfileConfig.loadDefault();
        pB.brand = "samsung"; pB.manufacturer = "samsung"; pB.model = "SM-S928B";
        pB.device = "e3q"; pB.board = "pineapple"; pB.cpuHardware = "Qualcomm Technologies, Inc SM8650";
        pB.androidId = "9999888877776666"; pB.deviceId = "7719000000000000002";
        pB.ramTotalKb = 12288000L;

        SandboxVfsResolver vfsA = new SandboxVfsResolver(pA);
        SandboxVfsResolver vfsB = new SandboxVfsResolver(pB);
        Path tmp = Files.createTempDirectory("g1-probe-");
        JniMockContext ctxA = new JniMockContext(() -> pA, tmp, null, new LinkedHashMap<>(), new AtomicLong(0));
        JniMockContext ctxB = new JniMockContext(() -> pB, tmp, null, new LinkedHashMap<>(), new AtomicLong(0));

        // Check EC KeyPair & X509 cert per device
        KeyPair kpA = SystemServicesJniTemplate.getOrCreateEcKeyPairForDevice(pA);
        KeyPair kpB = SystemServicesJniTemplate.getOrCreateEcKeyPairForDevice(pB);
        byte[] certA = SystemServicesJniTemplate.buildX509CertificateDer(pA, kpA);
        X509Certificate x509 = (X509Certificate) CertificateFactory.getInstance("X.509")
            .generateCertificate(new ByteArrayInputStream(certA));

        byte[] gz13 = EncryptorEngine.gzip("{\"k\":1}".getBytes(StandardCharsets.UTF_8), 33);
        byte[] gz15 = EncryptorEngine.gzip("{\"k\":1}".getBytes(StandardCharsets.UTF_8), 35);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sigLen", sigBytes.length);
        out.put("sigMd5", md5Hex.toString());
        out.put("utcProp", vfsA.getProperty("ro.build.date.utc"));
        out.put("incProp", vfsA.getProperty("ro.build.version.incremental"));
        out.put("buildId", pA.buildId);
        out.put("ecSame", Arrays.equals(kpA.getPublic().getEncoded(), kpB.getPublic().getEncoded()));
        out.put("certType", x509.getType());
        out.put("certIsSpki", Arrays.equals(certA, kpA.getPublic().getEncoded()));
        out.put("pidA", pA.effectivePid());
        out.put("pidB", pB.effectivePid());
        out.put("ssidA", pA.effectiveWifiSsid());
        out.put("ssidB", pB.effectiveWifiSsid());
        out.put("statA", new String(SandboxVfsResolver.buildProcStatForProfile(pA), StandardCharsets.UTF_8));
        out.put("memA", new String(SandboxVfsResolver.buildProcMeminfo(pA), StandardCharsets.UTF_8));
        out.put("memB", new String(SandboxVfsResolver.buildProcMeminfo(pB), StandardCharsets.UTF_8));
        out.put("gz13_os", gz13[9] & 0xFF);
        out.put("gz15_os", gz15[9] & 0xFF);
        out.put("userA", pA.effectiveUserName());
        pA.requestTimestampMs = 1797562671000L;
        out.put("ctxTsMs", ctxA.currentTimeMillis());
        out.put("incB", vfsB.getProperty("ro.build.version.incremental"));
        System.out.println("PROBE=" + m.writeValueAsString(out));
    }
}
''',
                encoding="utf-8",
            )
            comp = subprocess.run(
                ["javac", "--release", "21", "-encoding", "UTF-8", "-cp", str(jar_path), "-d", td, str(src)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(comp.returncode, 0, msg=f"javac probe failed (RED expected before Java fix):\n{comp.stderr}")
            proc = subprocess.run(
                ["java", "-cp", f"{td};{jar_path}", "Gate1ParityProbe"],
                capture_output=True,
                text=True,
                timeout=30,
                cwd=td,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            lines = [ln for ln in proc.stdout.splitlines() if ln.startswith("PROBE=")]
            self.assertTrue(lines, msg=proc.stdout)
            res = json.loads(lines[0][6:])
            self.assertEqual(res["sigLen"], 907)
            self.assertEqual(res["sigMd5"], "194326e82c84a639a52e5c023116f12a")
            self.assertTrue(res["utcProp"])
            self.assertNotEqual(res["incProp"], res["buildId"])
            self.assertFalse(res["ecSame"])
            self.assertEqual(res["certType"], "X.509")
            self.assertFalse(res["certIsSpki"])
            self.assertNotEqual(res["memA"], res["memB"])
            self.assertNotEqual(res["ssidA"], res["ssidB"])
            self.assertNotEqual(res["ssidA"], '"Home_5G"')
            self.assertNotEqual(res["pidA"], 14820)
            self.assertNotEqual(res["userA"], "root")
            self.assertEqual(res["ctxTsMs"], 1797562671000)
            self.assertEqual(res["gz13_os"], 0x00)
            self.assertEqual(res["gz15_os"], 0xFF)

    def test_part1_sdk_forwards_full_headers_and_cold_start_timing_to_signer(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        from unittest.mock import patch

        from src.device_register import DeviceRegistrationResult, generate_realistic_device
        from src.sdk import TikTokSDK
        from src.signer import unidbg_sign

        prof = generate_realistic_device(region="GB", template_index=0)
        reg = DeviceRegistrationResult(
            device_id="7719226065923851798",
            install_id="7719226100000000001",
            cdid=prof.cdid,
            openudid=prof.openudid,
        )
        sdk = TikTokSDK(profile=prof, registration=reg, use_unidbg=True, fallback_python=False)
        sdk._x_tt_token = "tok_test_p1_001"
        sdk._bd_kmsv = "0"
        sdk._bd_client_key = "bdk_test_1"
        sdk._sec_device_token = "MS_SEC_P1_1"
        sdk.client.import_cookies({"sessionid": "sess_p1_01", "store-idc": "no1a"})

        captured_calls: list[dict[str, object]] = []

        def fake_signer_sign(url: str, **kwargs: object) -> dict[str, str]:
            captured_calls.append({"url": url, **kwargs})
            return {
                "x-argus": "mock-argus",
                "x-gorgon": "840440980000mock",
                "x-ladon": "mock-ladon",
                "x-khronos": "1797562671",
            }

        with patch.object(sdk.signer, "sign", side_effect=fake_signer_sign):
            sdk.prepare_api_request("GET", "/aweme/v1/feed/", ts=1797562671)
            sdk.prepare_api_request("GET", "/passport/token/beat/v2/", ts=1797562671)

        self.assertEqual(len(captured_calls), 2)
        feed_call, beat_call = captured_calls

        feed_hdrs = feed_call.get("headers")
        self.assertIsInstance(feed_hdrs, dict)
        assert isinstance(feed_hdrs, dict)
        self.assertGreaterEqual(len(feed_hdrs), 15)
        for req_key in (
            "accept",
            "x-tt-dm-status",
            "x-tt-store-region",
            "x-bd-kmsv",
            "x-tt-token",
            "x-ss-dp",
            "x-ss-req-ticket",
            "tt-cold-start",
            "dur_from_cold_start",
            "x-vc-bdturing-sdk-version",
        ):
            self.assertIn(req_key, feed_hdrs)
        self.assertEqual(feed_hdrs["x-ss-req-ticket"], "1797562671123")

        beat_hdrs = beat_call.get("headers")
        self.assertIsInstance(beat_hdrs, dict)
        assert isinstance(beat_hdrs, dict)
        self.assertIn("x-tt-token", beat_hdrs)
        for stripped_key in ("tt-cold-start", "dur_from_cold_start", "accept", "x-metasec-event-source"):
            self.assertNotIn(stripped_key, beat_hdrs)

        u_prof = feed_call.get("device_profile")
        self.assertIsInstance(u_prof, dict)
        assert isinstance(u_prof, dict)
        self.assertGreater(int(u_prof.get("coldStartSec") or 0), 1_700_000_000)
        self.assertLessEqual(int(u_prof["coldStartSec"]), 1797562671)
        self.assertGreaterEqual(int(u_prof.get("uptimeSec") or 0), 900)
        self.assertEqual(int(u_prof.get("requestTimestampMs") or 0), 1797562671123)

        seen_unidbg_bodies: list[dict[str, object]] = []

        class _MockSignHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                seen_unidbg_bodies.append(json.loads(self.rfile.read(n).decode("utf-8")))
                raw = json.dumps({"ok": True, "result": {"x-argus": "a", "x-gorgon": "8404"}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockSignHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGN_URL": "", "TIKTOK_CLOUD_LEASE_TOKEN": ""}, clear=False):
                unidbg_sign(
                    "https://api16-normal-no1a.tiktokv.eu/aweme/v1/feed/?aid=1233",
                    cookies="sessionid=s1",
                    device_id="7719226065923851798",
                    iid="7719226100000000001",
                    timestamp=1797562671,
                    device_profile=u_prof,
                    headers=feed_hdrs,
                    sign_server=f"http://127.0.0.1:{srv.server_port}/sign",
                )
        finally:
            srv.shutdown()
            srv.server_close()

        self.assertEqual(len(seen_unidbg_bodies), 1)
        sent_hdrs = seen_unidbg_bodies[0].get("headers")
        self.assertIsInstance(sent_hdrs, dict)
        assert isinstance(sent_hdrs, dict)
        self.assertEqual(sent_hdrs.get("x-tt-dm-status"), feed_hdrs["x-tt-dm-status"])
        self.assertEqual(sent_hdrs.get("x-ss-req-ticket"), "1797562671123")

