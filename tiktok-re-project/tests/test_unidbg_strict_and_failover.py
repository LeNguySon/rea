import argparse
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
import threading
import unittest
from unittest.mock import patch

from src.legacy_cli_compat import dispatch_legacy_cli_command, register_legacy_cli_subparsers
from src.signer import frame_sign, resolve_unidbg_endpoints, sign_request, unidbg_sign
from src.ttencrypt import EncryptionError, UnidbgEncryptor, maybe_encrypt_body


class _SignHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        if self.path == "/sign":
            body = json.dumps({
                "ok": True,
                "result": {
                    "X-Gorgon": "8404deadbeef",
                    "X-Argus": "argus_live_mock",
                    "X-Ladon": "ladon_live_mock",
                    "X-Khronos": "1796000000",
                },
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


class UnidbgStrictAndFailoverTests(unittest.TestCase):
    def test_resolve_endpoints_deduplicates_and_rewrites_suffix(self) -> None:
        with patch.dict(
            os.environ,
            {"TIKTOK_UNIDBG_URLS": "http://127.0.0.1:5099/sign, http://127.0.0.1:5100/sign"},
            clear=False,
        ):
            self.assertEqual(
                resolve_unidbg_endpoints("http://127.0.0.1:5099/sign"),
                ["http://127.0.0.1:5099/sign", "http://127.0.0.1:5100/sign"],
            )
            self.assertEqual(
                resolve_unidbg_endpoints("http://127.0.0.1:5099/sign", suffix="/frame-sign"),
                ["http://127.0.0.1:5099/frame-sign", "http://127.0.0.1:5100/frame-sign"],
            )

    def test_unidbg_sign_fails_over_to_second_healthy_node(self) -> None:
        srv = HTTPServer(("127.0.0.1", 0), _SignHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            dead_url = "http://127.0.0.1:5997/sign"
            live_url = f"http://127.0.0.1:{port}/sign"
            with patch.dict(
                os.environ,
                {"TIKTOK_UNIDBG_URLS": f"{dead_url},{live_url}"},
                clear=False,
            ):
                hdrs = unidbg_sign(
                    "https://api22-normal-c-useast1a.tiktokv.com/aweme/v1/feed/",
                    device_id="7391042900000000001",
                    sign_server=dead_url,
                    timeout=1.0,
                )
                self.assertEqual(hdrs["x-argus"], "argus_live_mock")
                self.assertEqual(hdrs["x-gorgon"], "8404deadbeef")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_strict_env_blocks_pure_python_fallback_on_sign_frame_and_encrypt(self) -> None:
        dead_url = "http://127.0.0.1:5997/sign"
        dead_enc = "http://127.0.0.1:5997/ttencrypt"
        with patch.dict(
            os.environ,
            {"TIKTOK_SIGN_STRICT": "1", "TIKTOK_UNIDBG_URLS": dead_url},
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                sign_request(
                    "https://api22-normal-c-useast1a.tiktokv.com/aweme/v1/feed/",
                    sign_server=dead_url,
                    fallback_python=True,
                )
            with self.assertRaises(RuntimeError):
                frame_sign("payload", sign_server=dead_url, timeout=0.5, fallback_python=True)
            with self.assertRaises(EncryptionError):
                UnidbgEncryptor(endpoint=dead_enc, fallback_python=True).encrypt(b"hello")
            with self.assertRaises(EncryptionError):
                maybe_encrypt_body(b"hello", encrypt=True, use_unidbg=True, ttencrypt_url=dead_enc, fallback_python=True)

    def test_legacy_tiktok_sign_oracle_strict_returns_nonzero_json_when_down(self) -> None:
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd", required=True)
        register_legacy_cli_subparsers(sub)
        args = parser.parse_args([
            "tiktok-sign",
            "--url",
            "https://api22-normal-c-useast1a.tiktokv.com/aweme/v1/feed/",
            "--oracle",
            "--oracle-strict",
            "--oracle-url",
            "http://127.0.0.1:5997/sign",
            "--json",
        ])
        buf = io.StringIO()
        with patch.dict(os.environ, {"TIKTOK_UNIDBG_URLS": "http://127.0.0.1:5997/sign"}, clear=False):
            with redirect_stdout(buf):
                rc = dispatch_legacy_cli_command(args)
        self.assertEqual(rc, 1)
        payload = json.loads(buf.getvalue())
        self.assertFalse(payload["success"])
        self.assertEqual(payload["_signature_source"], "unidbg_error")


if __name__ == "__main__":
    unittest.main()
