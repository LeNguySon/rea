"""Tests for fail-closed Remote Cloud Mobile Signing Client."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from src.api_catalog import TicketGuardCoordinator, TikTokVideoUploadEngine
from src.remote_mobile_signer import REMOTE_MOBILE_SIGNER, redact_lease_tokens
from src.signer import frame_sign, sign_request
from src.ttencrypt import unidbg_tt_encrypt


class _MockCloudHandler(BaseHTTPRequestHandler):
    seen_paths: list[str] = []
    seen_auths: list[str] = []
    seen_bodies: list[dict[str, object]] = []
    fail_mode: bool = False
    expired_once_old_lease: str = ""
    client_err_status: int = 0
    error_envelope_no_data: bool = False

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/health":
            if type(self).fail_mode:
                self.send_response(503)
                self.end_headers()
                return
            raw = json.dumps({"ok": True, "service": "tup-edge-gateway"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        auth_val = str(self.headers.get("Authorization", ""))
        type(self).seen_paths.append(self.path)
        type(self).seen_auths.append(auth_val)
        type(self).seen_bodies.append(body)

        if type(self).expired_once_old_lease and auth_val == f"Bearer {type(self).expired_once_old_lease}":
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"success": False, "error": {"code": "LEASE_EXPIRED"}}).encode("utf-8"))
            return

        if type(self).client_err_status:
            self.send_response(type(self).client_err_status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"success": False, "error": {"code": "BAD_ARGS"}}).encode("utf-8"))
            return

        if type(self).error_envelope_no_data:
            raw = json.dumps({"success": False, "error": {"code": "BAD"}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if type(self).fail_mode:
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"success": False, "error": {"code": "REVOKED"}}).encode("utf-8"))
            return

        if self.path == "/v1/mobile/sign":
            payload = {
                "success": True,
                "data": {
                    "ok": True,
                    "success": True,
                    "result": {
                        "x-argus": "cloud-argus",
                        "x-gorgon": "8404cloud",
                        "x-ladon": "cloud-ladon",
                        "x-khronos": "1700000000",
                    },
                    "engine": body.get("mode", "native"),
                },
                "request_id": "req-1",
            }
        elif self.path == "/v1/mobile/frame-sign":
            payload = {
                "success": True,
                "data": {
                    "ok": True,
                    "success": True,
                    "result": {"signinfo": "cloud-si", "signvalue": "cloud-sv", "lid": "cloud-lid"},
                },
                "request_id": "req-2",
            }
        elif self.path == "/v1/mobile/ttencrypt":
            payload = {
                "success": True,
                "data": {
                    "ok": True,
                    "encrypted_b64": base64.b64encode(b"tc\x05\x10\x00\x00cloud").decode("ascii"),
                    "stub": "0123",
                    "length": 11,
                    "magic": "746305100000",
                },
                "request_id": "req-3",
            }
        elif self.path == "/v1/mobile/ticket-guard":
            payload = {
                "success": True,
                "data": {
                    "ok": True,
                    "public_key_b64": "B" + "A" * 87,
                    "headers": {"tt-ticket-guard-version": "3", "tt-ticket-guard-client-data": "cloud_tg"},
                },
                "request_id": "req-4",
            }
        elif self.path == "/v1/mobile/device-guard":
            payload = {
                "success": True,
                "data": {
                    "ok": True,
                    "public_key_b64": "B" + "A" * 87,
                    "headers": {"tt-device-guard-version": "1", "tt-device-guard-client-data": "cloud_dg"},
                },
                "request_id": "req-5",
            }
        elif self.path == "/v1/mobile/sign-envelope":
            tg_hdrs = (
                {"tt-ticket-guard-version": "3", "tt-ticket-guard-client-data": "env_tg"}
                if body.get("ticket_guard")
                else {}
            )
            dg_hdrs = (
                {"tt-device-guard-version": "1", "tt-device-guard-client-data": "env_dg"}
                if body.get("device_guard")
                else {}
            )
            payload = {
                "success": True,
                "data": {
                    "ok": True,
                    "success": True,
                    "encrypted_b64": base64.b64encode(b"tc\x05\x10\x00\x00env_body").decode("ascii"),
                    "stub": "ENV_STUB_HEX",
                    "headers": {
                        "x-argus": "env-argus",
                        "x-gorgon": "8404env",
                        "x-ladon": "env-ladon",
                        "x-khronos": "1700000000",
                        **tg_hdrs,
                        **dg_hdrs,
                    },
                },
                "request_id": "req-env",
            }
        elif self.path == "/v1/mobile/batch":
            items = body.get("items") or []
            payload = {
                "success": True,
                "data": {
                    "ok": True,
                    "items": [
                        {
                            "ok": True,
                            "success": True,
                            "result": {
                                "x-argus": f"batch-argus-{idx}",
                                "x-gorgon": f"8404batch{idx}",
                                "x-ladon": f"batch-ladon-{idx}",
                                "x-khronos": "1700000000",
                            },
                            "engine": it.get("mode", "fast"),
                        }
                        for idx, it in enumerate(items)
                    ],
                },
                "request_id": "req-batch",
            }
        elif self.path == "/v1/mobile/upload-sign":
            kind = body.get("kind")
            if kind == "tos4":
                assert "payload_sha256" in body
                payload = {
                    "success": True,
                    "data": {"ok": True, "authorization": "TOS;4.0;cloud", "headers": {"Authorization": "TOS;4.0;cloud"}},
                    "request_id": "req-6",
                }
            else:
                payload = {
                    "success": True,
                    "data": {"ok": True, "authorization": f"CLOUD-{kind}", "headers": {}},
                    "request_id": "req-6",
                }
        elif self.path == "/v1/mobile/sdi-handshake/start":
            payload = {
                "success": True,
                "data": {
                    "ok": True,
                    "handshake_token": "v1.0.hs_cloud_01.sig",
                    "done": False,
                    "step": "/ms/get_seed",
                    "request": {
                        "method": "POST",
                        "url": "https://mssdk-va.tiktokv.com/ms/get_seed?aid=1233",
                        "path": "/ms/get_seed",
                        "request_tag": "t=0;n=1",
                        "body_b64": base64.b64encode(b"\x01\x02\x03").decode("ascii"),
                    },
                    "sec_device_token": "",
                    "ri_report_sent": False,
                    "steps_completed": 1,
                },
                "request_id": "req-sdi-start",
            }
        elif self.path == "/v1/mobile/sdi-handshake/continue":
            payload = {
                "success": True,
                "data": {
                    "ok": True,
                    "handshake_token": str(body.get("handshake_token") or ""),
                    "done": True,
                    "step": "done",
                    "request": None,
                    "sec_device_token": "1_CLOUD_SDI_TOK_OK",
                    "ri_report_sent": True,
                    "steps_completed": 2,
                },
                "request_id": "req-sdi-cont",
            }
        else:
            self.send_response(404)
            self.end_headers()
            return

        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class RemoteMobileSignerTests(unittest.TestCase):
    server: ThreadingHTTPServer
    thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockCloudHandler)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}/v1/mobile"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _MockCloudHandler.seen_paths.clear()
        _MockCloudHandler.seen_auths.clear()
        _MockCloudHandler.seen_bodies.clear()
        _MockCloudHandler.fail_mode = False
        _MockCloudHandler.expired_once_old_lease = ""
        _MockCloudHandler.client_err_status = 0
        _MockCloudHandler.error_envelope_no_data = False
        REMOTE_MOBILE_SIGNER._public_key_cache.clear()
        REMOTE_MOBILE_SIGNER._lease_cache = type(REMOTE_MOBILE_SIGNER._lease_cache)()

    def test_all_mobile_signing_operations_route_to_cloud_with_lease_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lease_path = Path(tmp) / "lease.tok"
            lease_path.write_text("TUPCL1.payload.sig_secret", encoding="utf-8")
            env = {
                "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                "TIKTOK_CLOUD_LEASE_FILE": str(lease_path),
                "TIKTOK_REMOTE_SIGN_ONLY": "1",
            }
            with patch.dict(os.environ, env, clear=False):
                hdrs = sign_request("https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233", device_id="123")
                self.assertEqual(hdrs["x-argus"], "cloud-argus")

                fs = frame_sign("frame-payload", mode=0)
                self.assertEqual(fs["signvalue"], "cloud-sv")

                enc = unidbg_tt_encrypt(b"hello", compress=True)
                self.assertEqual(enc, b"tc\x05\x10\x00\x00cloud")

                tg = TicketGuardCoordinator(private_key_seed=b"1" * 32)
                tg_hdrs = tg.build_ticket_guard_v3_headers("tk1", "/passport/token/beat/v2/", timestamp_sec=1700000000)
                self.assertEqual(tg_hdrs["tt-ticket-guard-client-data"], "cloud_tg")
                dg_hdrs = tg.build_device_guard_headers("dt1", "/service/2/dsign/", timestamp_sec=1700000000)
                self.assertEqual(dg_hdrs["tt-device-guard-client-data"], "cloud_dg")

                aws_auth = TikTokVideoUploadEngine.sign_aws4_auth(
                    access_key_id="ak",
                    secret_access_key="sk",
                    region="us-east-1",
                    date_iso="20261126T000000Z",
                    date_short="20261126",
                    signed_headers="host",
                    canonical_req="GET",
                )
                self.assertEqual(aws_auth, "CLOUD-aws4")

                tos_hdrs = TikTokVideoUploadEngine.sign_tos4_chunk_auth(
                    access_key_id="ak",
                    secret_access_key="sk",
                    session_token="st",
                    region="ap-singapore-1",
                    host="tos.tiktokv.com",
                    path="/obj/1",
                    query_string="",
                    chunk_data=b"video-bytes-stay-local",
                )
                self.assertEqual(tos_hdrs["Authorization"], "TOS;4.0;cloud")

                self.assertTrue(all(a == "Bearer TUPCL1.payload.sig_secret" for a in _MockCloudHandler.seen_auths))

    def test_fail_closed_and_token_redaction_when_revoked_or_unreachable(self) -> None:
        _MockCloudHandler.fail_mode = True
        env = {
            "TIKTOK_CLOUD_SIGN_URL": self.base_url,
            "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.secret_lease_xyz.sig",
            "TIKTOK_REMOTE_SIGN_ONLY": "1",
        }
        with patch.dict(os.environ, env, clear=False):
            with self.assertRaises(PermissionError):
                sign_request("https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233", use_unidbg=False)
        self.assertEqual(
            redact_lease_tokens("Authorization: Bearer TUPCL1.abc.def failed"),
            "Authorization: [REDACTED_LEASE] failed",
        )

    def test_hot_lease_rotation_on_401_no_data_envelope_and_http_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lease_path = Path(tmp) / "lease.tok"
            lease_path.write_text("TUPCL1.old.sig", encoding="utf-8")
            _MockCloudHandler.expired_once_old_lease = "TUPCL1.old.sig"

            env = {
                "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                "TIKTOK_CLOUD_LEASE_FILE": str(lease_path),
                "TIKTOK_REMOTE_SIGN_ONLY": "1",
            }
            with patch.dict(os.environ, env, clear=False):
                # SEC-08: 401 fails closed immediately with 0 automatic retries.
                with self.assertRaises(PermissionError):
                    sign_request("https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233", device_id="123")
                # Next explicit request reads fresh lease directly from file.
                lease_path.write_text("TUPCL1.fresh.sig", encoding="utf-8")
                hdrs = sign_request("https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233", device_id="123")
                self.assertEqual(hdrs["x-argus"], "cloud-argus")
            self.assertEqual(
                _MockCloudHandler.seen_auths,
                ["Bearer TUPCL1.old.sig", "Bearer TUPCL1.fresh.sig"],
            )

        _MockCloudHandler.seen_paths.clear()
        _MockCloudHandler.expired_once_old_lease = ""
        _MockCloudHandler.error_envelope_no_data = True
        with patch.dict(
            os.environ,
            {
                "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.tok.sig",
            },
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                sign_request("https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233", device_id="123")

        _MockCloudHandler.seen_paths.clear()
        _MockCloudHandler.error_envelope_no_data = False
        _MockCloudHandler.client_err_status = 400
        with patch.dict(
            os.environ,
            {
                "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                "TIKTOK_CLOUD_SIGN_FALLBACK_URLS": self.base_url,
                "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.tok.sig",
            },
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                sign_request("https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233", device_id="123")
        self.assertEqual(len(_MockCloudHandler.seen_paths), 1)

        with patch.dict(
            os.environ,
            {
                "TIKTOK_CLOUD_SIGN_URL": "http://api.example.com/v1/mobile",
                "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.tok.sig",
                "TIKTOK_CLOUD_ALLOW_HTTP": "",
            },
            clear=False,
        ):
            with self.assertRaises(ValueError):
                sign_request("https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233", device_id="123")

    def test_ac_v3_01_and_02_one_rtt_sign_envelope_and_smart_tiering(self) -> None:
        from src.device_register import DeviceRegistrationResult, generate_realistic_device
        from src.remote_mobile_signer import resolve_cloud_sign_mode
        from src.sdk import TikTokSDK

        with patch.dict(os.environ, {"TIKTOK_CLOUD_FAST_MODE": "native"}, clear=False):
            self.assertEqual(resolve_cloud_sign_mode("/aweme/v1/feed/", category="feed"), "native")
            self.assertEqual(resolve_cloud_sign_mode("/upload/v1/tos-useast5-v-0068/slice", category="tos_chunk"), "native")

        with patch.dict(os.environ, {"TIKTOK_CLOUD_FAST_MODE": "auto"}, clear=False):
            self.assertEqual(resolve_cloud_sign_mode("/aweme/v1/feed/", category="feed"), "fast")
            self.assertEqual(resolve_cloud_sign_mode("/upload/v1/tos-useast5-v-0068/slice", category="tos_chunk"), "fast")
            self.assertEqual(resolve_cloud_sign_mode("/passport/user/login/", category="auth"), "native")
            self.assertEqual(resolve_cloud_sign_mode("/aweme/v1/create/aweme/", category="post"), "native")

        with tempfile.TemporaryDirectory() as tmp:
            lease_path = Path(tmp) / "lease.tok"
            lease_path.write_text("TUPCL1.env.sig", encoding="utf-8")
            _MockCloudHandler.seen_paths.clear()
            env = {
                "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                "TIKTOK_CLOUD_LEASE_FILE": str(lease_path),
                "TIKTOK_REMOTE_SIGN_ONLY": "1",
                "TIKTOK_CLOUD_FAST_MODE": "auto",
            }
            with patch.dict(os.environ, env, clear=False):
                prof = generate_realistic_device(region="US", seed="ac-v3-01-test")
                reg = DeviceRegistrationResult(
                    device_id="71234567890",
                    install_id="71234567891",
                    cdid=prof.cdid,
                    openudid=prof.openudid,
                    new_user=False,
                    server_time=1700000000,
                    raw_response={},
                )
                sdk = TikTokSDK(profile=prof, registration=reg, use_unidbg=True)
                try:
                    sdk._device_token = "dt_tok"
                    prepared = sdk.prepare_api_request(
                        "POST",
                        "/passport/token/beat/v2/",
                        json_body={"ping": 1},
                        encrypt=True,
                        ticket_guard_spec={
                            "ticket": "tk_1",
                            "request_path": "/passport/token/beat/v2/",
                            "timestamp_sec": 1700000000,
                        },
                    )
                finally:
                    if hasattr(sdk.client, "close"):
                        sdk.client.close()

            self.assertEqual(_MockCloudHandler.seen_paths, ["/v1/mobile/sign-envelope"])
            self.assertEqual(prepared["headers"]["x-argus"], "env-argus")
            self.assertEqual(prepared["headers"]["tt-ticket-guard-client-data"], "env_tg")
            self.assertEqual(prepared["headers"]["tt-device-guard-client-data"], "env_dg")
            self.assertEqual(prepared["body"], b"tc\x05\x10\x00\x00env_body")

    def test_429_does_not_failover_and_redaction_covers_all_cloud_tokens(self) -> None:
        _MockCloudHandler.seen_paths.clear()
        _MockCloudHandler.client_err_status = 429
        with patch.dict(
            os.environ,
            {
                "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                "TIKTOK_CLOUD_SIGN_FALLBACK_URLS": "http://127.0.0.1:9/unused",
                "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.tok.sig",
            },
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                sign_request("https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233", device_id="123")
        self.assertEqual(len(_MockCloudHandler.seen_paths), 1)

        msg = redact_lease_tokens(
            "http://usr:p@ss@1.2.3.4:8080 TUPB1.aa.bb TUPR1.cc.dd tuprt_secret123 tup_live_key999"
        )
        for secret in ("p@ss", "usr", "TUPB1.aa.bb", "TUPR1.cc.dd", "tuprt_secret123", "tup_live_key999"):
            self.assertNotIn(secret, msg)
        self.assertIn("http://***:***@1.2.3.4:8080", msg)

    def test_guard_calls_and_envelope_omit_wire_seed_by_default(self) -> None:
        _MockCloudHandler.seen_paths.clear()
        _MockCloudHandler.seen_bodies.clear()
        env = {
            "TIKTOK_CLOUD_SIGN_URL": self.base_url,
            "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.tok.sig",
            "TIKTOK_CLOUD_ALLOW_WIRE_SEED": "",
        }
        seed = b"super-secret-guard-seed-00000001"
        with patch.dict(os.environ, env, clear=False):
            REMOTE_MOBILE_SIGNER.get_ticket_guard_public_key_b64(seed)
            REMOTE_MOBILE_SIGNER.sign_ticket_guard(
                seed=seed,
                ticket="tk",
                request_path="/aweme/v1/feed/",
                timestamp_sec=1700000000,
            )
            REMOTE_MOBILE_SIGNER.sign_device_guard(
                seed=seed,
                device_token="dt",
                request_path="/service/2/dsign/",
                timestamp_sec=1700000000,
            )
            REMOTE_MOBILE_SIGNER.sign_envelope(
                url="https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/",
                device_id="dev1",
                ticket_guard={"ticket": "tk", "request_path": "/a", "private_key_seed_hex": seed.hex()},
                device_guard={"device_token": "dt", "request_path": "/b", "private_key_seed_hex": seed.hex()},
            )

        self.assertEqual(len(_MockCloudHandler.seen_bodies), 4)
        for idx in (0, 1, 2):
            body = _MockCloudHandler.seen_bodies[idx]
            self.assertNotIn("private_key_seed_hex", body)
            self.assertTrue(str(body.get("device_id", "")).startswith("seed_"))
        env_body = _MockCloudHandler.seen_bodies[3]
        self.assertNotIn("private_key_seed_hex", env_body["ticket_guard"])
        self.assertNotIn("private_key_seed_hex", env_body["device_guard"])
        self.assertTrue(str(env_body["ticket_guard"]["device_id"]).startswith("seed_"))
        self.assertTrue(str(env_body["device_guard"]["device_id"]).startswith("seed_"))

    def test_cloud_thin_overrides_export_all_required_symbols_and_refuse_local_signing(self) -> None:
        import ast
        import importlib.util
        import sys

        repo_root = Path(__file__).resolve().parents[1]
        src_dir = repo_root / "src"

        def _imported_names(mod_suffix: str) -> set[str]:
            names: set[str] = set()
            for py_path in sorted(src_dir.glob("*.py")):
                tree = ast.parse(py_path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module == mod_suffix:
                        for alias in node.names:
                            if alias.name != "*":
                                names.add(alias.name)
            return names

        def _load_shadow(mod_name: str, rel_file: str):
            spec = importlib.util.spec_from_file_location(mod_name, repo_root / rel_file)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            mod.__package__ = "src"
            sys.modules[mod_name] = mod
            spec.loader.exec_module(mod)
            return mod

        try:
            mod_s = _load_shadow("src._test_signer_cloud", "cloud_thin_overrides/signer_cloud.py")
            mod_t = _load_shadow("src._test_ttencrypt_cloud", "cloud_thin_overrides/ttencrypt_cloud.py")
        finally:
            sys.modules.pop("src._test_signer_cloud", None)
            sys.modules.pop("src._test_ttencrypt_cloud", None)

        missing_s = sorted(n for n in _imported_names("signer") if not hasattr(mod_s, n))
        missing_t = sorted(n for n in _imported_names("ttencrypt") if not hasattr(mod_t, n))
        self.assertEqual(missing_s, [])
        self.assertEqual(missing_t, [])

        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGN_URL": "", "TIKTOK_REMOTE_SIGN_ONLY": ""}, clear=False):
            for fn in (
                lambda: mod_s.gorgon_sign("a=1"),
                lambda: mod_s.ladon_sign(1700000000),
                lambda: mod_s.argus_sign("a=1"),
                lambda: mod_s.PurePythonSigner().sign("https://example.com"),
                lambda: mod_s.sign_request("https://example.com"),
                lambda: mod_s.unidbg_sign("https://example.com"),
                lambda: mod_s.frame_sign("hello"),
                lambda: mod_t.tt_encrypt(b"hello"),
                lambda: mod_t.tt_decrypt(b"tc\x05\x00" + b"0" * 32),
                lambda: mod_t.maybe_encrypt_body(b"hello", encrypt=True),
            ):
                with self.assertRaises(PermissionError):
                    fn()

        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGN_URL": "", "TIKTOK_REMOTE_SIGN_ONLY": "1"}, clear=False):
            for fn in (
                lambda: mod_s.gorgon_sign("a=1"),
                lambda: mod_s.PurePythonSigner().sign("https://example.com"),
                lambda: mod_t.tt_decrypt(b"tc\x05\x00" + b"0" * 32),
            ):
                with self.assertRaises(PermissionError):
                    fn()
            for fn in (
                lambda: mod_s.sign_request("https://example.com"),
                lambda: mod_t.maybe_encrypt_body(b"hello", encrypt=True),
            ):
                with self.assertRaises((PermissionError, RuntimeError)):
                    fn()

        with patch.dict(
            os.environ,
            {
                "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.tok.sig",
                "TIKTOK_REMOTE_SIGN_ONLY": "1",
            },
            clear=False,
        ):
            _MockCloudHandler.seen_paths.clear()
            s_hdrs = mod_s.sign_request("https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233", device_id="1")
            u_hdrs = mod_s.unidbg_sign("https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233", device_id="1")
            f_hdrs = mod_s.frame_sign("frame-data", mode=1)
            enc_raw, is_enc = mod_t.maybe_encrypt_body(b"hello=world", encrypt=True)
            enc2 = mod_t.tt_encrypt(b"hello=world", compress=True)
            self.assertEqual(s_hdrs["x-argus"], "cloud-argus")
            self.assertEqual(u_hdrs["x-argus"], "cloud-argus")
            self.assertEqual(f_hdrs["signinfo"], "cloud-si")
            self.assertTrue(is_enc)
            self.assertTrue(enc_raw.startswith(b"tc\x05\x10\x00\x00"))
            self.assertEqual(enc2, enc_raw)

    def test_remote_sign_only_blocks_local_ticket_guard_upload_and_order_hmac(self) -> None:
        from src.feature_suites import ShopCheckoutOrderSpec, ShopOrderSkuItem, TikTokShopEcommerceSuite

        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGN_URL": "", "TIKTOK_REMOTE_SIGN_ONLY": "1"}, clear=False):
            tg = TicketGuardCoordinator(private_key_seed=b"1" * 32)
            self.assertIsNone(tg._ec_priv)
            with self.assertRaises((PermissionError, RuntimeError)):
                tg.export_public_key_x962_b64()
            with self.assertRaises((PermissionError, RuntimeError)):
                tg.build_ticket_guard_v3_headers("tk", "/aweme/v1/feed/")
            with self.assertRaises((PermissionError, RuntimeError)):
                tg.build_device_guard_headers("dt", "/service/2/dsign/")
            with self.assertRaises((PermissionError, RuntimeError)):
                TikTokVideoUploadEngine.sign_aws4_auth(
                    access_key_id="ak",
                    secret_access_key="sk",
                    region="us-east-1",
                    date_iso="20261206T000000Z",
                    date_short="20261206",
                    signed_headers="host",
                    canonical_req="GET\n/\n\nhost:example\n\nhost\ne3b0",
                )
            order = ShopCheckoutOrderSpec(
                buyer_id="b1",
                items=[ShopOrderSkuItem(product_id="p1", sku_id="sku1", quantity=1, price_cents=100)],
                total_amount_cents=100,
                currency="USD",
            )
            with self.assertRaises((PermissionError, RuntimeError)):
                TikTokShopEcommerceSuite.compute_order_hmac_signature(order, 1700000000)

            with patch.dict("sys.modules", {"src._local_crypto_fallback": None}):
                with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGN_URL": "", "TIKTOK_REMOTE_SIGN_ONLY": ""}, clear=False):
                    with self.assertRaises(PermissionError):
                        tg.ree_sign("canonical")
                    with self.assertRaises(PermissionError):
                        TikTokShopEcommerceSuite.compute_order_hmac_signature(order, 1700000000)

    def test_transport_pipeline_clean_and_frozen_guards_and_ttencrypt_error_export(self) -> None:
        import importlib.util
        import sys
        from src import remote_mobile_signer as rms

        repo_root = Path(__file__).resolve().parents[1]
        tp_src = (repo_root / "src" / "transport_pipeline.py").read_text(encoding="utf-8")
        for forbidden in ("byte_passport_secret_perimeter_v2", "byte_seed_sec_v1", "byte_order_sec_v1"):
            self.assertNotIn(forbidden, tp_src)

        spec = importlib.util.spec_from_file_location("src._test_ttencrypt_err", repo_root / "cloud_thin_overrides/ttencrypt_cloud.py")
        assert spec is not None and spec.loader is not None
        mod_t = importlib.util.module_from_spec(spec)
        mod_t.__package__ = "src"
        sys.modules["src._test_ttencrypt_err"] = mod_t
        try:
            spec.loader.exec_module(mod_t)
            self.assertTrue(hasattr(mod_t, "EncryptionError"))
        finally:
            sys.modules.pop("src._test_ttencrypt_err", None)

        orig_frozen = getattr(sys, "frozen", False)
        sys.frozen = True  # type: ignore[attr-defined]
        try:
            with patch.dict(os.environ, {"TIKTOK_CLOUD_ALLOW_HTTP": "1", "TUP_CLOUD_ALLOW_WIRE_SEED": "1"}, clear=False):
                self.assertFalse(rms._allow_plain_http())
                cleaned = rms.RemoteMobileSignerClient._prepare_guard_dict(
                    {"ticket": "t", "private_key_seed_hex": "aa" * 32}
                )
                self.assertNotIn("private_key_seed_hex", cleaned)
                self.assertTrue(str(cleaned.get("device_id", "")).startswith("seed_"))
        finally:
            if orig_frozen:
                sys.frozen = orig_frozen  # type: ignore[attr-defined]
            elif hasattr(sys, "frozen"):
                delattr(sys, "frozen")

    def test_cloud_health_doctor_upload_dry_run_and_cli_help_in_remote_only_mode(self) -> None:
        import io
        import sys
        from src import remote_mobile_signer as rms
        from src.sdk import TikTokSDK, VideoUploadTask, _build_cli_parser

        with patch.dict(
            os.environ,
            {
                "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.tok.sig",
                "TIKTOK_REMOTE_SIGN_ONLY": "1",
            },
            clear=False,
        ):
            res = REMOTE_MOBILE_SIGNER.health()
            self.assertTrue(res["ready"])
            self.assertTrue(res["ok"])
            self.assertEqual(res["mode"], "cloud")
            self.assertEqual(res["service"], "tup-edge-gateway")

            with tempfile.TemporaryDirectory() as tmp:
                sdk = TikTokSDK.from_store(db_path=str(Path(tmp) / "dev.sqlite"), auto_register=False)
                with patch.object(sdk.daemon_supervisor, "ensure_running", side_effect=AssertionError("must not start local jar")):
                    h = sdk.health(auto_start=True)
                    self.assertTrue(h["ready"])
                    self.assertEqual(h["mode"], "cloud")

                bundle = sdk.video_upload_orchestrator.prepare_upload_execution_plan(
                    VideoUploadTask(caption="cloud dry run", use_studio_web_publish=False)
                )
                self.assertIn("phase5_create_aweme_request", bundle)
                self.assertNotIn("phase5_studio_web_post_request", bundle)

        orig_frozen = getattr(sys, "frozen", False)
        sys.frozen = True  # type: ignore[attr-defined]
        try:
            with patch.dict(
                os.environ,
                {"TIKTOK_CLOUD_SIGN_URL": "http://api.example.invalid/v1/mobile", "TIKTOK_CLOUD_ALLOW_HTTP": "1"},
                clear=False,
            ):
                with self.assertRaises(ValueError):
                    rms.RemoteMobileSignerClient().health()
        finally:
            if orig_frozen:
                sys.frozen = orig_frozen  # type: ignore[attr-defined]
            elif hasattr(sys, "frozen"):
                delattr(sys, "frozen")

        buf = io.StringIO()
        parser = _build_cli_parser()
        for action in parser._subparsers._actions:
            choices = getattr(action, "choices", None)
            if isinstance(choices, dict) and "upload-video" in choices:
                choices["upload-video"].print_help(buf)
                break
        help_txt = buf.getvalue()
        self.assertIn("+0.3% audio", help_txt)
        self.assertNotIn("'option_strings'", help_txt)

    def test_audit_unidbg_sandbox_delegates_to_cloud_when_enabled(self) -> None:
        from src.sdk import TikTokSDK

        long_argus = "A" * 520
        with patch.dict(
            os.environ,
            {
                "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.tok.sig",
                "TIKTOK_REMOTE_SIGN_ONLY": "1",
            },
            clear=False,
        ):
            with tempfile.TemporaryDirectory() as tmp:
                sdk = TikTokSDK.from_store(db_path=str(Path(tmp) / "dev.sqlite"), auto_register=False)
                with patch.object(
                    REMOTE_MOBILE_SIGNER,
                    "sign_http",
                    return_value={"x-argus": long_argus, "x-gorgon": "8404cloud", "x-ladon": "l", "x-khronos": "1"},
                ):
                    rep = sdk.audit_unidbg_sandbox()
                    self.assertEqual(rep.score, 100)
                    self.assertEqual(rep.passed_checks, 10)
                    self.assertEqual(rep.grade, "A+ (CLOUD_REMOTE_SIGNER_DELEGATED)")

    def test_remote_mobile_signer_enforces_tls12_minimum(self) -> None:
        import ssl
        import src.remote_mobile_signer as rms

        client = rms.RemoteMobileSignerClient()
        self.assertGreaterEqual(client._ssl_ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_hardware_and_sign_consistency_fixes_for_all_3_defects(self) -> None:
        import hashlib
        import struct
        from Crypto.Cipher import AES
        from src.crypto_utils import _MASK64, simon256_key_expansion, sm3_hash
        from src.sdk import TikTokSDK, _build_cli_parser
        from src.signer import DEFAULT_SIGN_KEY
        from src.transport_pipeline import MetaSecFrameSignEnricher, MutablePacketContext, TemporalAnchor

        def _dec_varint(buf: bytes, pos: int) -> tuple[int, int]:
            val, shift = 0, 0
            while True:
                b = buf[pos]
                pos += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    return val, pos
                shift += 7

        def _dec_pb(buf: bytes) -> dict[int, list[bytes | int]]:
            out: dict[int, list[bytes | int]] = {}
            pos = 0
            while pos < len(buf):
                tag, pos = _dec_varint(buf, pos)
                fn, wt = tag >> 3, tag & 7
                if wt == 0:
                    v, pos = _dec_varint(buf, pos)
                    out.setdefault(fn, []).append(v)
                elif wt == 2:
                    ln, pos = _dec_varint(buf, pos)
                    out.setdefault(fn, []).append(buf[pos : pos + ln])
                    pos += ln
                else:
                    break
            return out

        def _decode_argus_model(token: str) -> str:
            raw = base64.b64decode(token)
            aes_key = hashlib.md5(DEFAULT_SIGN_KEY[:16]).digest()
            aes_iv = hashlib.md5(DEFAULT_SIGN_KEY[16:]).digest()
            dec = AES.new(aes_key, AES.MODE_CBC, aes_iv).decrypt(raw[2:])
            pad = dec[-1]
            b_buf = dec[:-pad]
            rb = b_buf[1:5]
            enc_pb = b_buf[9:-2]
            arr = bytearray(enc_pb[::-1])
            xor_arr = bytes(arr[:8])
            for i in range(8, len(arr)):
                arr[i] ^= xor_arr[i % 4]
            simon_out = bytes(arr[8:])
            key_mat = sm3_hash(DEFAULT_SIGN_KEY + rb + DEFAULT_SIGN_KEY)[:32]
            rk = simon256_key_expansion(list(struct.unpack("<4Q", key_mat)))
            pt_bytes = bytearray()
            for i in range(0, len(simon_out), 16):
                x0, x1 = struct.unpack("<2Q", simon_out[i : i + 16])
                for r in range(71, -1, -1):
                    l1 = ((x0 << 1) | (x0 >> 63)) & _MASK64
                    l8 = ((x0 << 8) | (x0 >> 56)) & _MASK64
                    l2 = ((x0 << 2) | (x0 >> 62)) & _MASK64
                    prev0 = (x1 ^ (l1 & l8) ^ l2 ^ rk[r]) & _MASK64
                    x0, x1 = prev0, x0
                pt_bytes.extend(x0.to_bytes(8, "little") + x1.to_bytes(8, "little"))
            pb_pad = pt_bytes[-1]
            pb = bytes(pt_bytes[:-pb_pad])
            top = _dec_pb(pb)
            f23 = _dec_pb(bytes(top[23][0]))
            return bytes(f23[1][0]).decode("utf-8")

        # Defect 2b: Pure-Python sign_request forwards device_profile.model instead of hardcoding Pixel 7.
        py_hdrs = sign_request(
            "https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233",
            device_id="7716111111111111111",
            use_unidbg=False,
            device_profile={"model": "SM-S928B"},
        )
        self.assertEqual(_decode_argus_model(py_hdrs["x-argus"]), "SM-S928B")

        with tempfile.TemporaryDirectory() as tmp:
            db1 = str(Path(tmp) / "p1.sqlite")
            db2 = str(Path(tmp) / "p2.sqlite")
            lease_path = Path(tmp) / "lease.tok"
            lease_path.write_text("TUPCL1.payload.sig_secret", encoding="utf-8")

            # Defect 1a: Unregistered placeholder device_id with seed=None is deterministic across runs.
            sdk1 = TikTokSDK.from_store(region="US", db_path=db1, device_id="7391042900000007919", auto_register=False)
            sdk2 = TikTokSDK.from_store(region="US", db_path=db2, device_id="7391042900000007919", auto_register=False)
            self.assertEqual(sdk1.profile.device_model, sdk2.profile.device_model)
            self.assertEqual(sdk1.profile.openudid, sdk2.profile.openudid)
            self.assertEqual(sdk1.profile.imei, sdk2.profile.imei)
            self.assertEqual(sdk1.profile.hardware_dna_hash, sdk2.profile.hardware_dna_hash)

            # Defect 1b: CLI subparsers for all mobile ops accept --seed deterministically.
            parser = _build_cli_parser()
            for cmd_args in (
                ["--db", db1, "--device-id", "7391042900000007919", "token-beat", "--dry-run", "--seed", "acc-seed-42"],
                ["--db", db1, "--device-id", "7391042900000007919", "import-browser-cookie", "--cookie", "sessionid=abc", "--seed", "acc-seed-42"],
                ["--db", db1, "--device-id", "7391042900000007919", "funnel", "740001", "--seed", "acc-seed-42"],
                ["--db", db1, "--device-id", "7391042900000007919", "upload-video", "--video", "clip.mp4", "--seed", "acc-seed-42"],
                ["--db", db1, "--device-id", "7391042900000007919", "update-profile", "--nickname", "n", "--seed", "acc-seed-42"],
                ["--db", db1, "--device-id", "7391042900000007919", "reinstall", "--seed", "acc-seed-42"],
                ["--db", db1, "--device-id", "7391042900000007919", "call", "GET", "/aweme/v1/feed/", "--dry-run", "--seed", "acc-seed-42"],
                ["--db", db1, "--device-id", "7391042900000007919", "bootstrap", "--seed", "acc-seed-42"],
            ):
                parsed = parser.parse_args(cmd_args)
                self.assertEqual(parsed.seed, "acc-seed-42")

            sdk_seeded_a = TikTokSDK.from_store(region="US", db_path=db1, device_id="7391042900000007919", auto_register=False, seed="acc-seed-42")
            sdk_seeded_b = TikTokSDK.from_store(region="US", db_path=db2, device_id="7391042900000007919", auto_register=False, seed="acc-seed-42")
            self.assertEqual(sdk_seeded_a.profile.openudid, sdk_seeded_b.profile.openudid)
            self.assertEqual(sdk_seeded_a.profile.hardware_dna_hash, sdk_seeded_b.profile.hardware_dna_hash)

            # Defect 2a + Defect 3: Cloud wire payloads include top-level device_type and full frame-sign device_profile.
            env = {
                "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                "TIKTOK_CLOUD_LEASE_FILE": str(lease_path),
                "TIKTOK_REMOTE_SIGN_ONLY": "1",
            }
            with patch.dict(os.environ, env, clear=False):
                prof = {"model": "SM-S928B", "androidId": "openudid_hex_1", "deviceId": "77161", "installId": "77162"}
                REMOTE_MOBILE_SIGNER.sign_http(
                    url="https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233",
                    device_id="77161",
                    iid="77162",
                    device_profile=prof,
                    mode="fast",
                )
                self.assertEqual(_MockCloudHandler.seen_bodies[-1].get("device_type"), "SM-S928B")

                REMOTE_MOBILE_SIGNER.sign_envelope(
                    url="https://api16-normal-useast5.tiktokv.us/aweme/v1/create/aweme/?aid=1233",
                    device_id="77161",
                    iid="77162",
                    device_profile=prof,
                    mode="fast",
                )
                self.assertEqual(_MockCloudHandler.seen_bodies[-1]["sign"].get("device_type"), "SM-S928B")

                sdk_seeded_a.frame_sign("frame-via-sdk", mode=0)
                body_sdk = _MockCloudHandler.seen_bodies[-1]
                self.assertIsInstance(body_sdk.get("device_profile"), dict)
                self.assertEqual(body_sdk["device_profile"].get("model"), sdk_seeded_a.profile.device_model)
                self.assertEqual(body_sdk["device_profile"].get("androidId"), sdk_seeded_a.profile.openudid)

                ctx = MutablePacketContext(
                    method="POST",
                    path="/aweme/v1/create/aweme",
                    category="upload",
                    anchor=TemporalAnchor.now(),
                    profile=sdk_seeded_a.profile,
                    device_id="77161",
                    install_id="77162",
                    sdk=sdk_seeded_a,
                )
                MetaSecFrameSignEnricher().enrich(ctx)
                body_enricher = _MockCloudHandler.seen_bodies[-1]
                self.assertEqual(body_enricher.get("device_id"), "77161")
                self.assertEqual(body_enricher.get("iid"), "77162")
                self.assertIsInstance(body_enricher.get("device_profile"), dict)
                self.assertEqual(body_enricher["device_profile"].get("model"), sdk_seeded_a.profile.device_model)

                # Code MEDIUM-2: MetaSecFrameSignEnricher uses ctx.profile even when ctx.sdk is None.
                ctx_no_sdk = MutablePacketContext(
                    method="POST",
                    path="/aweme/v1/create/aweme",
                    category="upload",
                    anchor=TemporalAnchor.now(),
                    profile=sdk_seeded_a.profile,
                    device_id="77161",
                    install_id="77162",
                    sdk=None,
                )
                MetaSecFrameSignEnricher().enrich(ctx_no_sdk)
                body_no_sdk = _MockCloudHandler.seen_bodies[-1]
                self.assertIsInstance(body_no_sdk.get("device_profile"), dict)
                self.assertEqual(body_no_sdk["device_profile"].get("model"), sdk_seeded_a.profile.device_model)

                # Code LOW: whitespace-only model falls back cleanly to device_type on Cloud and local Pure-Python.
                REMOTE_MOBILE_SIGNER.sign_http(
                    url="https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233",
                    device_id="77161",
                    device_profile={"model": "   ", "device_type": "M2102K1G"},
                    mode="fast",
                )
                self.assertEqual(_MockCloudHandler.seen_bodies[-1].get("device_type"), "M2102K1G")

        py_ws_hdrs = sign_request(
            "https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233",
            device_id="7716111111111111111",
            use_unidbg=False,
            device_profile={"model": "   ", "device_type": "M2102K1G"},
        )
        self.assertEqual(_decode_argus_model(py_ws_hdrs["x-argus"]), "M2102K1G")

        # Code LOW: empty/whitespace seed does not clone identical devices.
        from src.device_register import generate_realistic_device

        blank_seen = {generate_realistic_device(region="US", seed="").openudid for _ in range(5)}
        self.assertGreater(len(blank_seen), 1)

        # Code MEDIUM-3: additional legacy + diagnostic subcommands accept --seed.
        for extra_args in (
            ["tiktok-interact", "feed", "--seed", "s42"],
            ["tiktok-interact", "like", "--aweme-id", "123", "--seed", "s42"],
            ["tiktok-creator", "stats", "--seed", "s42"],
            ["age-device", "--days", "30", "--seed", "s42"],
            ["audit-all", "--seed", "s42"],
        ):
            parsed_extra = parser.parse_args(extra_args)
            self.assertEqual(parsed_extra.seed, "s42")

    def test_sign_batch_chunks_items_and_handles_empty(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _MockCloudHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        _MockCloudHandler.seen_paths = []
        _MockCloudHandler.seen_bodies = []
        _MockCloudHandler.fail_mode = False
        _MockCloudHandler.client_err_status = 0
        _MockCloudHandler.error_envelope_no_data = False
        _MockCloudHandler.expired_once_old_lease = ""
        try:
            env_patch = {
                "TIKTOK_CLOUD_SIGN_URL": f"http://127.0.0.1:{server.server_port}/v1/mobile",
                "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.test.lease",
                "TIKTOK_CLOUD_ALLOW_HTTP": "1",
            }
            with patch.dict(os.environ, env_patch, clear=False):
                self.assertEqual(REMOTE_MOBILE_SIGNER.sign_batch([]), [])
                self.assertEqual(_MockCloudHandler.seen_paths, [])

                three = [
                    {"mode": "fast", "url": f"https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?i={i}"}
                    for i in range(3)
                ]
                res3 = REMOTE_MOBILE_SIGNER.sign_batch(three)
                self.assertEqual(len(res3), 3)
                self.assertEqual(res3[0]["x-argus"], "batch-argus-0")
                self.assertEqual(_MockCloudHandler.seen_paths, ["/v1/mobile/batch"])

                _MockCloudHandler.seen_paths = []
                twenty_five = [
                    {"mode": "fast", "url": f"https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?i={i}"}
                    for i in range(25)
                ]
                res25 = REMOTE_MOBILE_SIGNER.sign_batch(twenty_five)
                self.assertEqual(len(res25), 25)
                self.assertEqual(_MockCloudHandler.seen_paths, ["/v1/mobile/batch", "/v1/mobile/batch"])
                self.assertEqual(len(_MockCloudHandler.seen_bodies[-2]["items"]), 20)
                self.assertEqual(len(_MockCloudHandler.seen_bodies[-1]["items"]), 5)
        finally:
            server.shutdown()
            server.server_close()

    def test_cloud_thin_override_signatures_and_frame_sign_forwarding(self) -> None:
        import ast
        import importlib.util
        import sys
        from unittest.mock import MagicMock

        repo_root = Path(__file__).resolve().parents[1]

        def _top_sigs(rel_path: str) -> dict[str, tuple[list[str], list[str]]]:
            tree = ast.parse((repo_root / rel_path).read_text(encoding="utf-8"))
            out: dict[str, tuple[list[str], list[str]]] = {}
            for node in tree.body:
                if isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
                    if node.args.vararg is not None or node.args.kwarg is not None:
                        continue
                    out[node.name] = (
                        [a.arg for a in node.args.args],
                        [a.arg for a in node.args.kwonlyargs],
                    )
            return out

        for src_rel, ovr_rel in (
            ("src/signer.py", "cloud_thin_overrides/signer_cloud.py"),
            ("src/ttencrypt.py", "cloud_thin_overrides/ttencrypt_cloud.py"),
        ):
            src_sigs = _top_sigs(src_rel)
            ovr_sigs = _top_sigs(ovr_rel)
            for fn_name, ovr_sig in ovr_sigs.items():
                if fn_name in src_sigs:
                    self.assertEqual(
                        ovr_sig,
                        src_sigs[fn_name],
                        f"Signature drift for {fn_name} between {src_rel} and {ovr_rel}",
                    )

        spec = importlib.util.spec_from_file_location(
            "src._test_signer_cloud_frame",
            str(repo_root / "cloud_thin_overrides" / "signer_cloud.py"),
        )
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules["src._test_signer_cloud_frame"] = mod
        try:
            spec.loader.exec_module(mod)
            fake_rms = MagicMock()
            fake_rms.frame_sign.return_value = {"signinfo": "si", "signvalue": "sv"}
            with patch.object(mod, "is_cloud_mobile_signing_enabled", return_value=True), patch.object(
                mod, "REMOTE_MOBILE_SIGNER", fake_rms
            ):
                prof = {"device_type": "SM-S928B", "deviceId": "7412"}
                res = mod.frame_sign(
                    "payload-1",
                    mode=2,
                    device_id="7412",
                    iid="9988",
                    device_profile=prof,
                    timeout=7.5,
                )
            self.assertEqual(res, {"signinfo": "si", "signvalue": "sv"})
            fake_rms.frame_sign.assert_called_once_with(
                "payload-1",
                mode=2,
                device_id="7412",
                iid="9988",
                device_profile=prof,
                timeout=7.5,
            )
        finally:
            sys.modules.pop("src._test_signer_cloud_frame", None)

    def test_auto_and_fast_all_modes_route_tos_and_edge_wasm_envelopes_cleanly(self) -> None:
        from src.device_register import DeviceRegistrationResult, generate_realistic_device
        from src.remote_mobile_signer import resolve_cloud_sign_mode
        from src.sdk import TikTokSDK

        _MockCloudHandler.seen_bodies.clear()
        with patch.dict(
            os.environ,
            {
                "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                "TIKTOK_CLOUD_ALLOW_HTTP": "1",
                "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.test.lease",
                "TIKTOK_CLOUD_FAST_MODE": "auto",
            },
            clear=False,
        ):
            self.assertEqual(resolve_cloud_sign_mode("/upload/v1/tos-useast5-v-0068/slice"), "fast")
            self.assertEqual(resolve_cloud_sign_mode("/aweme/v1/feed/", category="feed"), "fast")
            self.assertEqual(resolve_cloud_sign_mode("/passport/user/login/", category="auth"), "native")
            sign_request(
                "https://tos-useast5.tiktokv.us/upload/v1/tos-useast5-v-0068/slice?uploadid=1",
                device_id="7001",
                use_unidbg=True,
            )
            sign_request(
                "https://api16-normal-useast5.tiktokv.us/passport/user/login/?aid=1233",
                device_id="7001",
                use_unidbg=True,
            )
            self.assertEqual(_MockCloudHandler.seen_bodies[-2]["mode"], "fast")
            self.assertEqual(_MockCloudHandler.seen_bodies[-1]["mode"], "native")

        _MockCloudHandler.seen_bodies.clear()
        with patch.dict(
            os.environ,
            {
                "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                "TIKTOK_CLOUD_ALLOW_HTTP": "1",
                "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.test.lease",
                "TIKTOK_CLOUD_FAST_MODE": "fast_all",
                "TIKTOK_REMOTE_SIGN_ONLY": "1",
            },
            clear=False,
        ):
            prof = generate_realistic_device(region="US", seed="edge-wasm-fast-env")
            reg = DeviceRegistrationResult(
                device_id="71234567890",
                install_id="71234567891",
                cdid=prof.cdid,
                openudid=prof.openudid,
                new_user=False,
                server_time=1700000000,
                raw_response={},
            )
            sdk = TikTokSDK(profile=prof, registration=reg, use_unidbg=True)
            sdk._device_token = "dt_tok"
            sdk.prepare_api_request("GET", "/aweme/v1/feed/")
            last_env = _MockCloudHandler.seen_bodies[-1]
            self.assertEqual(last_env["mode"], "fast")
            self.assertNotIn("device_guard", last_env)

    def test_sdi_handshake_routes_through_cloud_and_cloud_thin_override_forwards(self) -> None:
        import importlib.util
        import sys
        from unittest.mock import MagicMock
        from src.device_register import DeviceRegistrationResult, generate_realistic_device
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        prof = generate_realistic_device(region="US", seed="cloud-sdi-test")
        reg = DeviceRegistrationResult(
            device_id="71234567892",
            install_id="71234567893",
            cdid=prof.cdid,
            openudid=prof.openudid,
            new_user=False,
            server_time=1700000000,
            raw_response={},
        )
        sdk = TikTokSDK(profile=prof, registration=reg, use_unidbg=False)
        try:
            class _FakeTransport:
                def send(
                    self,
                    method: str,
                    url: str,
                    headers: dict[str, str],
                    body: bytes | None = None,
                    timeout: float = 15.0,
                ) -> ApiResponse:
                    return ApiResponse(status_code=200, url=url, headers={}, body=b"\xaa\xbb")

            with (
                patch.dict(
                    os.environ,
                    {
                        "TIKTOK_CLOUD_SIGN_URL": self.base_url,
                        "TIKTOK_CLOUD_ALLOW_HTTP": "1",
                        "TIKTOK_CLOUD_LEASE_TOKEN": "TUPCL1.test.lease",
                        "TIKTOK_REMOTE_SIGN_ONLY": "1",
                    },
                    clear=False,
                ),
                patch.object(sdk.client, "transport", _FakeTransport()),
            ):
                tok = sdk.fetch_sec_device_token(force=True)
            self.assertEqual(tok, "1_CLOUD_SDI_TOK_OK")
            self.assertEqual(
                _MockCloudHandler.seen_paths,
                ["/v1/mobile/sdi-handshake/start", "/v1/mobile/sdi-handshake/continue"],
            )
            self.assertEqual(
                _MockCloudHandler.seen_bodies[1]["handshake_token"],
                "v1.0.hs_cloud_01.sig",
            )
            self.assertEqual(
                base64.b64decode(str(_MockCloudHandler.seen_bodies[1]["body_b64"])),
                b"\xaa\xbb",
            )
        finally:
            if hasattr(sdk.client, "close"):
                sdk.client.close()

        repo_root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location(
            "src._test_signer_cloud_sdi",
            str(repo_root / "cloud_thin_overrides" / "signer_cloud.py"),
        )
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules["src._test_signer_cloud_sdi"] = mod
        try:
            spec.loader.exec_module(mod)
            fake_rms = MagicMock()
            fake_rms.sdi_handshake_start.return_value = {"ok": True, "handshake_token": "tok1", "endpoint_url": "http://c"}
            fake_rms.sdi_handshake_continue.return_value = {"ok": True, "done": True, "sec_device_token": "s1"}
            with (
                patch.object(mod, "is_cloud_mobile_signing_enabled", return_value=True),
                patch.object(mod, "REMOTE_MOBILE_SIGNER", fake_rms),
            ):
                s_res = mod.sdi_handshake_start(
                    device_id="7412",
                    iid="9988",
                    device_profile={"deviceId": "7412"},
                    include_ri_report=False,
                    timeout=9.0,
                )
                c_res = mod.sdi_handshake_continue(
                    handshake_token="tok1",
                    status_code=200,
                    body_b64="AQID",
                    endpoint_url="http://c",
                    timeout=9.0,
                )
            self.assertEqual(s_res["handshake_token"], "tok1")
            self.assertEqual(c_res["sec_device_token"], "s1")
            fake_rms.sdi_handshake_start.assert_called_once_with(
                device_id="7412",
                iid="9988",
                device_profile={"deviceId": "7412"},
                include_ri_report=False,
                timeout=9.0,
            )
            fake_rms.sdi_handshake_continue.assert_called_once_with(
                handshake_token="tok1",
                status_code=200,
                body_b64="AQID",
                endpoint_url="http://c",
                timeout=9.0,
            )
        finally:
            sys.modules.pop("src._test_signer_cloud_sdi", None)


if __name__ == "__main__":
    unittest.main()
