from __future__ import annotations

import base64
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

    def test_ladon_poco_40_1_4_and_unidbg_vectors_match_bit_exact(self) -> None:
        import base64
        from src.signer import ladon_sign

        vectors = [
            (1797939059, "Ed6jMG16mW75Fiup55mzTkrb7Om1zk+IdqKAxOqMHLZyga2o"),
            (1798033553, "gT4wWjKGUsKH+NWIDqXc5SlQxkhUWWfcDHCUXBai7UMbxKMr"),
            (1797938305, "XUtiOTINl5HhBI1vwCrNY4OPLDbYKEZCZT4/BqjoXU6E0OIU"),
        ]
        for khr, expected in vectors:
            nonce = base64.b64decode(expected)[:4]
            self.assertEqual(ladon_sign(khr, 1233, 2142840551, nonce=nonce), expected)

        self.assertEqual(
            ladon_sign(1700000000, 1233, 2142840551, nonce=b"\x01\x02\x03\x04"),
            "AQIDBAg9q7y2FKMM0eeGFk1n4W/Q28AxEuIoF+PlPOv0uX8J",
        )

    def test_python_argus_fallback_aligns_v529_profile_f15_f23_f28_f29_f30_f33(self) -> None:
        if str(Path(__file__).resolve().parent) not in sys.path:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
        from test_apimobile_signature_parity import decode_pb, decrypt_argus_protobuf

        prof_poco_13 = {
            "model": "23049PCD8G",
            "appVersion": "40.1.4",
            "osRelease": "13",
            "sdkInt": 33,
            "channel": "googleplay",
            "signSeq": 74,
            "firstInstallTimeMs": 1_780_000_000_000,
            "coldStartSec": 1_797_562_636,
            "collectMode": 503,
        }
        sig = sign_request(
            "https://api16-normal-no1a.tiktokv.eu/aweme/v1/feed/?aid=1233&device_id=7719226065923851798&version_name=40.1.4",
            stub="70D9682D096D9F0A3A0BD09B1002EB7A",
            device_id="7719226065923851798",
            iid="7719226100000000001",
            khronos=1797562671,
            use_unidbg=False,
            device_profile=prof_poco_13,
            sec_device_token="A1p5aKSKA-i6LrIWZwKucMNq5",
        )
        pb = decrypt_argus_protobuf(sig["x-argus"])
        self.assertEqual(pb[7][0][1], b"40.1.4")
        self.assertEqual(pb[8][0][1], b"v05.02.09-ov-android")
        self.assertEqual(pb[9][0][1], 84_019_488 << 1)
        self.assertEqual(pb[16][0][1], b"A1p5aKSKA-i6LrIWZwKucMNq5")
        self.assertEqual(pb[28][0][1], 503 << 1)
        self.assertEqual(pb[29][0][1], 1 << 1)
        self.assertEqual(pb[30][0][1], 4 << 1)
        self.assertEqual(pb[33][0][1], 2 << 1)

        f15 = decode_pb(pb[15][0][1])  # type: ignore[arg-type]
        self.assertEqual(f15[1][0][1], 74 << 1)
        self.assertEqual(f15[5][0][1], 1 << 1)
        self.assertEqual(f15[7][0][1], 1_797_562_636 << 1)

        f23 = decode_pb(pb[23][0][1])  # type: ignore[arg-type]
        self.assertEqual(f23[1][0][1], b"23049PCD8G")
        self.assertEqual(f23[2][0][1], 9 << 1)
        self.assertEqual(f23[3][0][1], b"googleplay")
        self.assertEqual(f23[4][0][1], 269_524_992 << 1)
        self.assertEqual(f23[5][0][1], 13_631_488 << 1)

    def test_device_guard_iteration_1_harvests_dtoken_sign_and_omits_legacy_version_header(self) -> None:
        import base64
        from src.device_register import DeviceRegistrationResult, generate_realistic_device
        from src.device_store import DeviceStore
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            db_path = Path(td) / "dg_parity.sqlite"
            store = DeviceStore(db_path)
            prof = generate_realistic_device(region="DE", seed="dg_seed_40")
            reg = DeviceRegistrationResult(
                device_id="7719000000000000777",
                install_id="7719000000000000888",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="no1a",
                store_country="de",
            )
            store.save(prof, reg)
            sdk = TikTokSDK.from_store(region="DE", db_path=db_path, device_id=reg.device_id, auto_register=False, use_unidbg=False, fallback_python=True)

            srv_b64 = base64.b64encode(
                json.dumps({"device_token": "real_srv_dtok_v1", "dtoken_sign": "real_srv_dtoken_sign_p256"}).encode("utf-8")
            ).decode("ascii")
            resp = ApiResponse(
                status_code=200,
                url="https://log16-normal-no1a.tiktokv.eu/service/2/dsign/",
                headers={"tt-device-guard-server-data": srv_b64},
                body=b'{"message":"success"}',
                json_data={"message": "success"},
            )
            harvested = sdk._harvest_response_security_keys(resp)
            self.assertEqual(harvested["device_token"], "real_srv_dtok_v1")
            self.assertEqual(harvested["dtoken_sign"], "real_srv_dtoken_sign_p256")

            reloaded = TikTokSDK.from_store(region="DE", db_path=db_path, device_id=reg.device_id, auto_register=False, use_unidbg=False, fallback_python=True)
            req = reloaded.prepare_catalog_request("feed_v2", ts=1797939059)
            hdrs = req["headers"]
            self.assertEqual(hdrs.get("tt-device-guard-iteration-version"), "1")
            self.assertNotIn("tt-device-guard-version", hdrs)
            cd = json.loads(base64.b64decode(hdrs["tt-device-guard-client-data"]).decode("utf-8"))
            self.assertEqual(cd["device_token"], "real_srv_dtok_v1")
            self.assertEqual(cd["dtoken_sign"], "real_srv_dtoken_sign_p256")

    def test_ttencrypt_forwards_os_api_35_for_android15_gzip_header(self) -> None:
        from src.device_register import DeviceRegistrationResult, generate_realistic_device
        from src.sdk import TikTokSDK
        from src.ttencrypt import ANDROID15_GZIP_HEADER, AOSP_GZIP_HEADER, tt_decrypt, tt_encrypt

        ct34 = tt_encrypt(b'{"k":1}', compress=True, key=b"1" * 16, os_api=34)
        ct35 = tt_encrypt(b'{"k":1}', compress=True, key=b"1" * 16, os_api=35)
        self.assertEqual(tt_decrypt(ct34), b'{"k":1}')
        self.assertEqual(tt_decrypt(ct35), b'{"k":1}')

        from Crypto.Cipher import AES
        import hashlib
        d34 = hashlib.sha512(b"1" * 16).digest()
        p34 = AES.new(d34[:16], AES.MODE_CBC, d34[16:32]).decrypt(ct34[20:])
        p35 = AES.new(d34[:16], AES.MODE_CBC, d34[16:32]).decrypt(ct35[20:])
        self.assertTrue(p34.startswith(AOSP_GZIP_HEADER))
        self.assertTrue(p35.startswith(ANDROID15_GZIP_HEADER))

        prof15 = generate_realistic_device(region="US", template_index=0)
        from dataclasses import replace
        prof15 = replace(prof15, os_api=35, os_version="15")
        reg = DeviceRegistrationResult(device_id="7719000000000000111", install_id="7719000000000000222", cdid=prof15.cdid, openudid=prof15.openudid)
        sdk = TikTokSDK(profile=prof15, registration=reg, use_unidbg=False, fallback_python=True)
        req = sdk.prepare_api_request("POST", "/service/2/app_log/", json_body={"events": []}, encrypt=True, ts=1797939059)
        self.assertTrue(req["body_encrypted"])
        self.assertTrue(tt_decrypt(req["body"]).startswith(b"{"))
        raw_dec = AES.new(hashlib.sha512(req["body"][4:20]).digest()[:16], AES.MODE_CBC, hashlib.sha512(req["body"][4:20]).digest()[16:32]).decrypt(req["body"][20:])
        self.assertTrue(raw_dec.startswith(ANDROID15_GZIP_HEADER))

    def test_unidbg_bridge_opcodes_screen_dpi_tz_battery_dns_sim_gms_and_pref_isolation(self) -> None:
        jar_path = _UNIDBG_DIR / "app.jar"
        if not jar_path.is_file():
            self.skipTest("unidbg-signer/app.jar missing")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            src = Path(td) / "BridgeOpcodeProbe.java"
            src.write_text(
                r'''
import com.github.unidbg.linux.android.dvm.*;
import com.github.unidbg.linux.android.dvm.array.*;
import com.github.unidbg.linux.android.dvm.wrapper.DvmBoolean;
import com.ide.tiktok.metasec.*;
import com.ide.tiktok.metasec.jni.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;

public final class BridgeOpcodeProbe {
    public static void main(String[] args) throws Exception {
        MetaSecEngine eng = new MetaSecEngine(DeviceProfileConfig::loadDefault, "unicorn2");
        var fVm = MetaSecEngine.class.getDeclaredField("vm"); fVm.setAccessible(true);
        VM vm = (VM) fVm.get(eng);
        DeviceProfileConfig p = DeviceProfileConfig.loadDefault();
        p.widthPixels = 1080; p.heightPixels = 2400; p.densityDpi = 440;
        p.simOperator = "26201"; p.androidId = "aabbccdd11223344";

        Map<String, String> pref = new LinkedHashMap<>();
        Path tmp = Files.createTempDirectory("br-probe-");
        JniMockContext ctx = new JniMockContext(() -> p, tmp, null, pref, new AtomicLong(0));

        var resScreen = MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x10000001, 0L, null, null);
        var resDpi = MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x1000005, 0L, null, null);
        var resTz = MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x1000009, 0L, null, null);
        var resBat = MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x1000017, 0L, null, null);
        var resAcc = MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x1000019, 0L, null, null);
        var resLoc = MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x100001a, 0L, null, null);
        var resDns = MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x100001c, 0L, null, null);
        var resSimTrue = MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x100001d, 0L, null, null);
        p.simOperator = "";
        var resSimFalse = MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x100001d, 0L, null, null);
        var resGms = MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x1000000b, 0L, null, null);

        MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x1000023, 0L, new StringObject(vm, "fileA|k1"), new StringObject(vm, "valA"));
        MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x1000023, 0L, new StringObject(vm, "fileB|k1"), new StringObject(vm, "valB"));
        var gA = MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x1000022, 0L, new StringObject(vm, "fileA"), new StringObject(vm, "k1"));
        var gB = MetaSecBridgeJniTemplate.handleBridgeOpcode(vm, ctx, 0x1000022, 0L, new StringObject(vm, "fileB"), new StringObject(vm, "k1"));

        System.out.println("SCREEN=" + (resScreen.getValue() == null ? "null" : resScreen.getValue().getValue()));
        System.out.println("DPI=" + (resDpi.getValue() == null ? "null" : resDpi.getValue().getValue()));
        System.out.println("TZ=" + (resTz.getValue() == null ? "null" : resTz.getValue().getValue()));
        System.out.println("BAT=" + (resBat.getValue() == null ? "null" : resBat.getValue().getValue()));
        System.out.println("ACC=" + (resAcc.getValue() == null ? "null" : resAcc.getValue().getValue()));
        System.out.println("LOC=" + (resLoc.getValue() == null ? "null" : resLoc.getValue().getValue()));
        System.out.println("DNS=" + (resDns.getValue() == null ? "null" : resDns.getValue().getValue()));
        System.out.println("SIM_T=" + (resSimTrue.getValue() == null ? "null" : resSimTrue.getValue().getValue()));
        System.out.println("SIM_F=" + (resSimFalse.getValue() == null ? "null" : resSimFalse.getValue().getValue()));
        System.out.println("GMS=" + (resGms.getValue() instanceof IntArray ia ? Arrays.toString(ia.getValue()) : "null"));
        System.out.println("GA=" + (gA.getValue() == null ? "null" : gA.getValue().getValue()));
        System.out.println("GB=" + (gB.getValue() == null ? "null" : gB.getValue().getValue()));
        Runtime.getRuntime().halt(0);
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
                ["java", "-cp", f"{td};{jar_path}", "BridgeOpcodeProbe"],
                capture_output=True,
                text=True,
                timeout=30,
                cwd=td,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            vals = {}
            for ln in proc.stdout.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    vals[k.strip()] = v.strip()
            self.assertEqual(vals.get("SCREEN"), "1080*2400")
            self.assertEqual(vals.get("DPI"), "440")
            self.assertIn(":", vals.get("TZ", ""))
            self.assertTrue(vals.get("BAT", "").isdigit())
            self.assertTrue(vals.get("ACC", "").startswith("["))
            self.assertIn("_", vals.get("LOC", ""))
            self.assertTrue(vals.get("DNS", "").startswith("["))
            self.assertEqual(vals.get("SIM_T"), "true")
            self.assertEqual(vals.get("SIM_F"), "false")
            self.assertEqual(vals.get("GMS"), "[1, 1]")
            self.assertEqual(vals.get("GA"), "valA")
            self.assertEqual(vals.get("GB"), "valB")

    def test_local_crypto_fallback_escapes_equals_as_u003d_matching_gson(self) -> None:
        from src._local_crypto_fallback import (
            local_build_device_guard_headers,
            local_build_ticket_guard_v3_headers,
        )

        tg_headers = local_build_ticket_guard_v3_headers(
            b"seed-secret",
            None,
            "ticket-1",
            "/aweme/v1/commit/item/digg/",
            timestamp_sec=1700000000,
            ts_sign="ts_sig=abc",
            iteration_version="0",
        )
        tg_raw = base64.b64decode(tg_headers["tt-ticket-guard-client-data"]).decode("utf-8")
        self.assertIn(r"\u003d", tg_raw)
        self.assertNotIn("=", tg_raw)

        dg_headers = local_build_device_guard_headers(
            b"seed-secret",
            None,
            "d_tok=xyz",
            "/passport/user/login/",
            timestamp_sec=1700000000,
            dtoken_sign="dt_sig=123",
            iteration_version="1",
        )
        dg_raw = base64.b64decode(dg_headers["tt-device-guard-client-data"]).decode("utf-8")
        self.assertIn(r"\u003d", dg_raw)
        self.assertNotIn("=", dg_raw)

