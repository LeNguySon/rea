from __future__ import annotations

import contextlib
import io
import json
from types import SimpleNamespace
import unittest
from unittest import mock

from src.cookie_bridge import TikTokTokenBeatManager
from src.protocols import ApiResponse
from src.exceptions import TransportError


class TestFormatTransportErrorDetail(unittest.TestCase):
    def test_classifies_proxy_failures_and_redacts_credentials(self) -> None:
        from src.transport_pipeline import format_transport_error_detail

        cases = [
            ("Received HTTP code 407 from proxy http://myuser:supersecret@1.2.3.4:8080", -407, "407"),
            ("tcp connect error: No connection could be made (os error 10061) via http://myuser:supersecret@1.2.3.4:8080", -408, "Proxy chết"),
            ("operation timed out after 15s via http://myuser:supersecret@1.2.3.4:8080", -408, "quá chậm"),
            ("dns error: getaddrinfo failed for http://myuser:supersecret@1.2.3.4:8080", -408, "DNS"),
            ("HTTP 502 Bad Gateway unexpected eof", -408, "ngắt kết nối"),
            ("SSL handshake certificate verify failed", -408, "SSL/TLS"),
        ]
        for raw_msg, expected_code, expected_substr in cases:
            code, msg = format_transport_error_detail(raw_msg, proxy_active=True)
            self.assertEqual(code, expected_code)
            self.assertIn(expected_substr, msg)
            self.assertNotIn("supersecret", msg)
            self.assertNotIn("myuser", msg)


class TestCookieBridgeFailureSpecificity(unittest.TestCase):
    def _dummy_sdk(self, responses: list[ApiResponse]) -> SimpleNamespace:
        cookie_jar = SimpleNamespace(
            export_dict=lambda: {},
            compile_cookie_header=lambda *_a, **_k: "sessionid=abc",
            import_dict=lambda *_a, **_k: None,
        )
        client = SimpleNamespace(
            execute=mock.MagicMock(side_effect=responses),
            export_cookies=lambda: {},
        )
        waf_breaker = SimpleNamespace(
            is_available=lambda _host: True,
            record_block=mock.MagicMock(),
        )
        sdk = SimpleNamespace(
            cookie_jar=cookie_jar,
            client=client,
            waf_breaker=waf_breaker,
            _x_tt_token="",
            _store_idc="useast1a",
            _store_country="US",
            device_id="7000000000000000001",
            install_id="7000000000000000002",
        )
        return sdk

    def test_verify_fails_fast_with_http_407_message(self) -> None:
        resp_407 = ApiResponse(status_code=407, headers={}, body=b"", url="https://api16-normal-c-useast1a.tiktokv.com", json_data=None)
        sdk = self._dummy_sdk([resp_407])
        mgr = TikTokTokenBeatManager(sdk)  # type: ignore[arg-type]
        with mock.patch.object(mgr, "prepare_token_beat_v2_request", return_value={"url": "https://api16-normal-c-useast1a.tiktokv.com/passport/token/beat/v2/"}):
            cookies = SimpleNamespace(
                resolve_target_cluster=lambda: "https://api16-normal-c-useast1a.tiktokv.com",
            )
            res = mgr.verify_and_fetch_account_info(cookies)  # type: ignore[arg-type]
        self.assertFalse(res.success)
        self.assertEqual(res.error_code, 407)
        self.assertIn("407", res.error_message)
        self.assertEqual(sdk.client.execute.call_count, 1)

    def test_verify_preserves_http_502_across_clusters(self) -> None:
        resp_502 = ApiResponse(status_code=502, headers={}, body=b"", url="https://api16-normal-c-useast1a.tiktokv.com", json_data=None)
        sdk = self._dummy_sdk([resp_502] * 10)
        mgr = TikTokTokenBeatManager(sdk)  # type: ignore[arg-type]
        with mock.patch.object(mgr, "prepare_token_beat_v2_request", return_value={"url": "https://api16-normal-c-useast1a.tiktokv.com/passport/token/beat/v2/"}):
            cookies = SimpleNamespace(
                resolve_target_cluster=lambda: "https://api16-normal-c-useast1a.tiktokv.com",
            )
            res = mgr.verify_and_fetch_account_info(cookies)  # type: ignore[arg-type]
        self.assertFalse(res.success)
        self.assertEqual(res.error_code, 502)
        self.assertIn("502", res.error_message)
        self.assertNotIn("No operational passport clusters available", res.error_message)


class TestSdkCliLoginErrorJson(unittest.TestCase):
    def test_login_account_and_import_cookie_emit_structured_dead_proxy_json(self) -> None:
        from src import sdk as sdk_mod

        fake_sdk = mock.MagicMock()
        fake_sdk.device_id = "7000000000000000001"
        fake_sdk.login_account_credential.side_effect = TransportError(
            "HTTP request to https://api16-normal-c-useast1a.tiktokv.com failed: tcp connect error (os error 10061) via http://u1:secret99@127.0.0.1:9999"
        )
        fake_sdk.convert_browser_cookies_to_mobile_session.side_effect = TransportError(
            "HTTP request failed: os error 10061 via http://u1:secret99@127.0.0.1:9999"
        )

        with mock.patch.object(sdk_mod.TikTokSDK, "from_store", return_value=fake_sdk):
            buf_login = io.StringIO()
            with contextlib.redirect_stdout(buf_login):
                code1 = sdk_mod.main(
                    [
                        "login-account",
                        "--credential",
                        "user1|pass1",
                        "--proxy",
                        "http://u1:secret99@127.0.0.1:9999",
                        "--live",
                    ]
                )
            self.assertEqual(code1, 1)
            payload1 = json.loads(buf_login.getvalue())
            self.assertFalse(payload1["success"])
            self.assertEqual(payload1["error_code"], -408)
            self.assertIn("Proxy chết", payload1["error_message"])
            self.assertIn("Proxy chết", payload1["message"])
            self.assertNotIn("secret99", buf_login.getvalue())

            buf_cookie = io.StringIO()
            with contextlib.redirect_stdout(buf_cookie):
                code2 = sdk_mod.main(
                    [
                        "import-browser-cookie",
                        "--cookie",
                        "sessionid=deadbeef",
                        "--proxy",
                        "http://u1:secret99@127.0.0.1:9999",
                        "--live",
                    ]
                )
            self.assertEqual(code2, 1)
            payload2 = json.loads(buf_cookie.getvalue())
            self.assertFalse(payload2["success"])
            self.assertEqual(payload2["error_code"], -408)
            self.assertIn("Proxy chết", payload2["message"])
            self.assertIn("Proxy chết", payload2["error_message"])
            self.assertNotIn("secret99", buf_cookie.getvalue())

    def test_worker_daemon_handles_dispatch_exception_without_name_error(self) -> None:
        from src import sdk as sdk_mod

        parser = sdk_mod._build_cli_parser()
        stdin_payload = json.dumps(
            {
                "args": [
                    "login-account",
                    "--credential",
                    "u|p",
                    "--proxy",
                    "http://u:secret99@127.0.0.1:9999",
                    "--live",
                ]
            }
        ) + "\n"
        fake_in = io.StringIO(stdin_payload)
        fake_out = io.StringIO()
        with (
            mock.patch("sys.stdin", fake_in),
            mock.patch("sys.stdout", fake_out),
            mock.patch.object(
                sdk_mod,
                "_dispatch_cli_args",
                side_effect=TransportError("os error 10061 via http://u:secret99@127.0.0.1:9999"),
            ),
        ):
            rc = sdk_mod._run_worker_daemon(parser)

        self.assertEqual(rc, 0)
        lines = [ln for ln in fake_out.getvalue().splitlines() if ln.strip()]
        self.assertEqual(json.loads(lines[0]), {"ready": True})
        resp = json.loads(lines[1])
        self.assertEqual(resp["exit_code"], 1)
        inner = json.loads(resp["stdout"])
        self.assertFalse(inner["success"])
        self.assertEqual(inner["error_code"], -408)
        self.assertIn("Proxy chết", inner["message"])
        self.assertIn("Proxy chết", inner["error_message"])
        self.assertNotIn("secret99", fake_out.getvalue())


if __name__ == "__main__":
    unittest.main()
