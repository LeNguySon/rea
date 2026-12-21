from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from src.sdk import main


class PasskeyCliTwoStepTests(unittest.TestCase):
    def _mock_sdk(self, begin_payload: dict | None = None, finish_payload: dict | None = None) -> MagicMock:
        sdk = MagicMock()
        sdk.device_id = "7712000000000000901"
        sdk.install_id = "7712000000000000902"
        sdk.store = object()
        sdk._cloud_token = ""
        sdk._d_ticket = ""
        sdk._oidc_device_secret = ""
        sdk._store_idc = "useast5"
        sdk._store_country = "US"
        sdk.native_auth.prepare_fido2_begin_login.return_value = {"url": "https://api16-normal-useast5.tiktokv.us/passport/fido2/begin_discoverable_user_login"}
        sdk.native_auth.prepare_fido2_finish_login.return_value = {"url": "https://api16-normal-useast5.tiktokv.us/passport/fido2/finish_discoverable_user_login"}
        sdk.client.execute.return_value = {"status_code": 200}

        def _parse(_resp: dict, label: str) -> SimpleNamespace:
            if begin_payload is not None:
                return SimpleNamespace(
                    success=True,
                    step="begin_ok",
                    user_id="",
                    username="",
                    sec_user_id="",
                    session_id="",
                    x_tt_token="",
                    challenge=None,
                    error_code=0,
                    error_message="",
                    raw_response={"data": begin_payload},
                )
            data = finish_payload or {}
            return SimpleNamespace(
                success=bool(data.get("session_id")),
                step="logged_in",
                user_id=str(data.get("user_id") or "123456"),
                username=str(data.get("username") or "passkey_user"),
                sec_user_id="MS4wLjAB_pk",
                session_id=str(data.get("session_id") or ""),
                x_tt_token=str(data.get("x_tt_token") or ""),
                challenge=None,
                error_code=0,
                error_message="",
                raw_response={"data": {"app_id": 1233}},
            )

        sdk.passport_suite._parse_auth_resp.side_effect = _parse
        return sdk

    def test_passkey_begin_returns_options_and_is_not_terminal(self) -> None:
        mock_sdk = self._mock_sdk(begin_payload={"challenge": "Y2hhbGxlbmdl", "rpId": "tiktok.com"})
        buf = io.StringIO()
        with patch("src.sdk.TikTokSDK.from_store", return_value=mock_sdk), redirect_stdout(buf):
            rc = main(
                [
                    "--db",
                    "unused.sqlite",
                    "--device-id",
                    "7712000000000000901",
                    "login-account",
                    "--method",
                    "passkey",
                    "--passkey-action",
                    "begin",
                    "--live",
                ]
            )
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["success"])
        self.assertEqual(out["step_completed"], "passkey_begin_ready")
        self.assertFalse(out["is_mobile_ready"])
        self.assertEqual(out["passkey_options"]["rpId"], "tiktok.com")
        self.assertEqual(out["passkey_options"]["challenge"], "Y2hhbGxlbmdl")
        mock_sdk.native_auth.prepare_fido2_begin_login.assert_called_once()

    def test_passkey_finish_with_assertion_calls_finish_endpoint_and_succeeds(self) -> None:
        mock_sdk = self._mock_sdk(
            finish_payload={"session_id": "sess_pk_1", "x_tt_token": "tok_pk_1", "username": "alice_pk"}
        )
        assertion_doc = {
            "assertion": {
                "id": "cred_abc",
                "rawId": "cred_abc",
                "type": "public-key",
                "response": {"authenticatorData": "AA", "clientDataJSON": "BB", "signature": "CC"},
            }
        }
        with tempfile.TemporaryDirectory() as td:
            tf = Path(td) / "assertion.json"
            tf.write_text(json.dumps(assertion_doc), encoding="utf-8")
            buf = io.StringIO()
            with patch("src.sdk.TikTokSDK.from_store", return_value=mock_sdk), redirect_stdout(buf):
                rc = main(
                    [
                        "--db",
                        "unused.sqlite",
                        "--device-id",
                        "7712000000000000901",
                        "login-account",
                        "--method",
                        "passkey",
                        "--passkey-action",
                        "finish",
                        "--ticket-file",
                        str(tf),
                        "--live",
                    ]
                )
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["success"])
        self.assertTrue(out["is_mobile_ready"])
        self.assertEqual(out["session_origin"], "mobile_native")
        self.assertEqual(out["session_id"], "sess_pk_1")
        mock_sdk.native_auth.prepare_fido2_finish_login.assert_called_once_with(assertion_doc["assertion"])

    def test_passkey_finish_rejects_missing_or_invalid_assertion_cleanly(self) -> None:
        mock_sdk = self._mock_sdk(begin_payload={"challenge": "x"})
        with tempfile.TemporaryDirectory() as td:
            tf = Path(td) / "bad.json"
            tf.write_text(json.dumps({"assertion": {"wrong": 1}}), encoding="utf-8")
            buf = io.StringIO()
            with patch("src.sdk.TikTokSDK.from_store", return_value=mock_sdk), redirect_stdout(buf):
                rc = main(
                    [
                        "--db",
                        "unused.sqlite",
                        "--device-id",
                        "7712000000000000901",
                        "login-account",
                        "--method",
                        "passkey",
                        "--passkey-action",
                        "finish",
                        "--ticket-file",
                        str(tf),
                        "--live",
                    ]
                )
        self.assertEqual(rc, 1)
        out = json.loads(buf.getvalue())
        self.assertFalse(out["success"])
        self.assertIn("assertion", out["error_message"].lower())
