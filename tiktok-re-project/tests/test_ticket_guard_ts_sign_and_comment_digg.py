import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from src.cookie_bridge import NormalizedSessionCookies, TikTokTokenBeatManager
from src.device_register import DeviceRegistrationResult, generate_realistic_device
from src.device_store import DeviceStore
from src.legacy_cli_compat import dispatch_legacy_cli_command
from src.protocols import ApiResponse
from src.remote_mobile_signer import resolve_cloud_sign_mode
from src.sdk import TikTokSDK
from src.transport_pipeline import TTNetInterceptorPipeline


def _decode_client_data(headers: dict[str, str]) -> dict:
    raw_b64 = headers.get("tt-ticket-guard-client-data", "")
    return json.loads(base64.b64decode(raw_b64).decode("utf-8"))


def _verify_req_sign(pub_b64: str, req_sign_b64: str, ticket: str, path: str, ts: int) -> bool:
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), base64.b64decode(pub_b64))
    msg = f"ticket={ticket}&path={path}&timestamp={ts}".encode("utf-8")
    try:
        pub.verify(base64.b64decode(req_sign_b64), msg, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


class TicketGuardTsSignAndCommentDiggTests(unittest.TestCase):
    def test_poco_f5_flow_12967_vector_and_sdk_signs_x_tt_token_with_ts_sign(self) -> None:
        poco_pub = "BP4jTrLsW2Ee8jEo3Gk6/REf4TyNojgbpX5aymlXn2+svoohTo6k3tfF+iHdyG4qvnydBO4Q008zFRCivik3qUQ="
        poco_cd = _decode_client_data(
            {
                "tt-ticket-guard-client-data": (
                    "eyJyZXFfY29udGVudCI6InRpY2tldCxwYXRoLHRpbWVzdGFtcCIsInJlcV9zaWduIjoiTUVVQ0lRQ0lDMUdvdG9SVzgz"
                    "OXc0cEdudWdDZGNzOTJ5bUZPMFhxVjBQelVMVC8ySVFJZ1lDVEUrK0ExZ3NUTVJFc3JyUlUvVTJjdnF3U0I3dnNR"
                    "aG12N0U5Q3BjR29cdTAwM2QiLCJ0aW1lc3RhbXAiOjE3OTczOTc4MzksInRzX3NpZ24iOiJ0cy4xLmM4YTRkM2U5"
                    "ZDYyYmE2ZDNiY2ZjOGJjYjFlM2UwNmQwN2IxZWU4NDZiNzUzMjg3Y2ZkODFkY2FmOTkxYWY5ZWJmZmJlZmI5Nzg4"
                    "MGJjZmMyZWEwNTFhMzhjM2MyOTUzYjIzNWMwMDI1OTM0ZTdmYTJlYTJmOGJlYzcyZWI4Mjk2In0="
                )
            }
        )
        poco_xtt = (
            "05f3dd7c1693b8e32c51717ef6169d679b02e18b11133e7e23ccea607aa3abf83abfdb6d74972d3d0fd13644aa791c9122ab27d6ddf54025c4c9a50ceda1896b801d6f4ab5a387b86f721a8a2e5bd1876277ce7719bc6d7496462c8465268edee9cc2"
            "--0a4e0a205a436b57b487068464b2d6b470532b89097239b63ec8e64292275f04532842ff1220664ba6939db86ca914d843dff8b5e7e1c1c471670a82c786fdd0bc2683b0f80e1801220674696b746f6b-3.0.1"
        )
        self.assertTrue(
            _verify_req_sign(
                poco_pub,
                poco_cd["req_sign"],
                poco_xtt,
                "/aweme/v1/comment/digg/",
                poco_cd["timestamp"],
            )
        )

        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk.client.import_cookies({"sessionid": "sess_only_value"})
        sdk.cookie_jar.import_dict({"sessionid": "sess_only_value"})
        sdk._x_tt_token = "0521_x_tt_token_value-3.0.1"
        sdk._ts_sign = "ts.1.abcdef0123456789"

        req = sdk.prepare_like_comment("7719724755498222358", aweme_id="7719672138738765089", ts=1797397839)
        cd = _decode_client_data(req["headers"])
        pub = req["headers"]["tt-ticket-guard-public-key"]
        self.assertEqual(cd["ts_sign"], "ts.1.abcdef0123456789")
        self.assertTrue(_verify_req_sign(pub, cd["req_sign"], "0521_x_tt_token_value-3.0.1", "/aweme/v1/comment/digg/", 1797397839))
        self.assertFalse(_verify_req_sign(pub, cd["req_sign"], "sess_only_value", "/aweme/v1/comment/digg/", 1797397839))

    def test_token_beat_manager_and_transport_pipeline_prefer_x_tt_token_and_forward_ts_sign(self) -> None:
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk._x_tt_token = "xtt_beat_tok"
        sdk._ts_sign = "ts.1.beat999"
        cookies = NormalizedSessionCookies(
            session_id="sess_web_cookie",
            sessionid_ss="sess_web_cookie",
            sid_tt="sess_web_cookie",
            sid_guard="",
            uid_tt="123",
            uid_tt_ss="123",
            passport_csrf_token="csrf",
            store_idc="no1a",
            store_country_code="de",
        )
        mgr = TikTokTokenBeatManager(sdk)
        req = mgr.prepare_token_beat_v2_request(cookies, ts=1797397840)
        cd = _decode_client_data(req["headers"])
        pub = req["headers"]["tt-ticket-guard-public-key"]
        self.assertEqual(cd["ts_sign"], "ts.1.beat999")
        self.assertTrue(_verify_req_sign(pub, cd["req_sign"], "xtt_beat_tok", "/passport/token/beat/v2/", 1797397840))

        resp = ApiResponse(
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/passport/account/info/v2/",
            headers={"x-tt-token": "xtt_from_hdr"},
            body=b'{"message":"success","data":{"user_id_str":"123","is_login":true}}',
            json_data={"message": "success", "data": {"user_id_str": "123", "is_login": True}},
        )
        parsed = mgr.parse_passport_response(resp, cookies, request_path="/passport/account/info/v2/")
        parsed_cd = _decode_client_data(parsed.ticket_guard_headers)
        parsed_pub = parsed.ticket_guard_headers["tt-ticket-guard-public-key"]
        self.assertTrue(
            _verify_req_sign(
                parsed_pub,
                parsed_cd["req_sign"],
                "xtt_from_hdr",
                "/passport/account/info/v2/",
                parsed_cd["timestamp"],
            )
        )

        tr = TTNetInterceptorPipeline.execute_stages(
            method="GET",
            base_host="https://api16-normal-no1a.tiktokv.eu",
            path="/aweme/v1/comment/digg/",
            common_params_fn=lambda a: [("aid", "1233")],
            apk_headers_fn=lambda ms: {"sdk-version": "2"},
            signer_fn=lambda u, s, c, t: {"x-argus": "a", "x-gorgon": "g", "x-khronos": str(t), "x-ladon": "l"},
            cookie_jar=sdk.cookie_jar,
            ticket_guard=sdk.ticket_guard,
            requires_ticket_guard=True,
            ticket_token="xtt_pipe_tok",
            ts_sign="ts.1.pipe77",
            ts=1797397841,
        )
        pipe_cd = _decode_client_data(tr.headers)
        self.assertEqual(pipe_cd["ts_sign"], "ts.1.pipe77")

    def test_cloud_envelope_forwards_x_tt_token_and_ts_sign(self) -> None:
        captured: list[dict] = []

        def fake_sign_envelope(**kwargs):
            captured.append(kwargs)
            return {
                "encrypted_b64": "",
                "stub": "",
                "headers": {
                    "x-argus": "argus",
                    "x-gorgon": "gorgon",
                    "x-khronos": "1797397839",
                    "x-ladon": "ladon",
                    "tt-ticket-guard-version": "3",
                    "tt-ticket-guard-client-data": "dummy",
                    "tt-ticket-guard-public-key": "dummy_pk",
                },
            }

        with patch.dict(
            os.environ,
            {"TIKTOK_CLOUD_SIGN_URL": "https://api.tikbetahub.com/v1/mobile", "TIKTOK_REMOTE_SIGN_ONLY": "1"},
            clear=False,
        ):
            with (
                patch("src.remote_mobile_signer.REMOTE_MOBILE_SIGNER.sign_envelope", side_effect=fake_sign_envelope),
                patch("src.remote_mobile_signer.REMOTE_MOBILE_SIGNER.get_ticket_guard_public_key_b64", return_value="pk"),
            ):
                sdk = TikTokSDK(use_unidbg=False, fallback_python=False)
                sdk._x_tt_token = "xtt_cloud_1"
                sdk._ts_sign = "ts.1.cloud_abc"
                sdk.client.import_cookies({"sessionid": "sess_cloud_ignored"})
                sdk.prepare_like_comment("7719724755498222358", aweme_id="7719672138738765089", ts=1797397839)
        self.assertEqual(len(captured), 1)
        tg = captured[0]["ticket_guard"]
        self.assertEqual(tg["ticket"], "xtt_cloud_1")
        self.assertEqual(tg["ts_sign"], "ts.1.cloud_abc")

    def test_harvest_server_data_and_device_store_persistence_and_rotation_clear(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db_path = Path(tmp) / "devices.sqlite"
            store = DeviceStore(db_path)
            prof = generate_realistic_device("DE", seed="ts_sign_seed")
            reg = DeviceRegistrationResult(
                device_id="7718433017027266999",
                install_id="7718434781083977999",
                cdid=prof.cdid,
                openudid=prof.openudid,
                x_tt_token="tok_init",
                store_idc="no1a",
                store_country="de",
            )
            store.save(prof, reg, cookies={"sessionid": "sess_init"}, ecdsa_private_key_hex="11" * 32)
            sdk = TikTokSDK.from_store("DE", db_path=str(db_path), device_id=reg.device_id, auto_register=False)

            srv_b64 = base64.b64encode(
                json.dumps({"tickets": [{"ticket": "tok_A", "ts_sign": "ts.1.server_aaa"}]}).encode("utf-8")
            ).decode("ascii")
            resp1 = ApiResponse(
                status_code=200,
                url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                headers={"x-tt-token": "tok_A", "tt-ticket-guard-server-data": srv_b64},
                body=b"{}",
                json_data={},
            )
            harvested1 = sdk._harvest_response_security_keys(resp1)
            self.assertEqual(harvested1.get("ts_sign"), "ts.1.server_aaa")
            self.assertEqual(sdk._ts_sign, "ts.1.server_aaa")

            persisted1 = store.get(reg.device_id)
            self.assertIsNotNone(persisted1)
            self.assertEqual(persisted1.ts_sign, "ts.1.server_aaa")

            sdk_reloaded = TikTokSDK.from_store("DE", db_path=str(db_path), device_id=reg.device_id, auto_register=False)
            self.assertEqual(sdk_reloaded._ts_sign, "ts.1.server_aaa")

            resp2 = ApiResponse(
                status_code=200,
                url="https://api16-normal-no1a.tiktokv.eu/passport/token/beat/",
                headers={"x-tt-token": "tok_B_no_ts_sign"},
                body=b"{}",
                json_data={},
            )
            sdk._harvest_response_security_keys(resp2)
            self.assertEqual(sdk._x_tt_token, "tok_B_no_ts_sign")
            self.assertEqual(sdk._ts_sign, "")
            persisted2 = store.get(reg.device_id)
            self.assertIsNotNone(persisted2)
            self.assertEqual(persisted2.ts_sign, "")

    def test_digg_endpoints_force_native_cloud_mode_under_auto(self) -> None:
        with patch.dict(os.environ, {"TIKTOK_CLOUD_FAST_MODE": "auto"}, clear=False):
            self.assertEqual(resolve_cloud_sign_mode("/aweme/v1/comment/digg/", "interaction"), "native")
            self.assertEqual(resolve_cloud_sign_mode("/aweme/v1/comment/digg/", "feed"), "native")
            self.assertEqual(resolve_cloud_sign_mode("/aweme/v1/commit/item/digg/", "feed"), "native")

    def test_tiktok_interact_surfaces_zti_1103_challenge_fail_closed(self) -> None:
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk.like_comment = lambda *a, **kw: ApiResponse(  # type: ignore[method-assign]
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/comment/digg/",
            headers={"tt-ticket-guard-result": "1103", "x-tt-passport-ztis": "2"},
            body=b'{"status_code":7,"status_msg":""}',
            json_data={"status_code": 7, "status_msg": ""},
        )
        args = SimpleNamespace(
            cmd="tiktok-interact",
            interact_subaction="like",
            aweme_id="7718356365369969942",
            comment_id="7719719650053292806",
            unlike=False,
            dry_run=False,
        )
        buf: list[str] = []
        with (
            patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
            patch("builtins.print", side_effect=lambda s: buf.append(str(s))),
        ):
            rc = dispatch_legacy_cli_command(args)
        self.assertEqual(rc, 1)
        payload = json.loads(buf[-1])
        self.assertFalse(payload["success"])
        self.assertTrue(payload.get("challenge_required"))
        self.assertEqual(payload.get("challenge_kind"), "ticket_guard")
        self.assertEqual(payload.get("ticket_guard_result"), 1103)
        self.assertTrue(payload.get("session_zti"))
        self.assertNotEqual(payload.get("error_message"), "status_code=7")
        self.assertIn("xác minh", payload.get("error_message", "").lower())

    def test_server_data_rejects_cross_token_fallback_invalid_b64_and_control_chars(self) -> None:
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk._x_tt_token = "tok_prev"
        sdk._ts_sign = "ts.1.old_valid"

        cross_b64 = base64.urlsafe_b64encode(
            json.dumps({"tickets": [{"ticket": "tok_old_other", "ts_sign": "ts.1.wrong_tok"}]}).encode("utf-8")
        ).decode("ascii").rstrip("=")
        resp_cross = ApiResponse(
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/passport/token/beat/",
            headers={"x-tt-token": "tok_rotated", "tt-ticket-guard-server-data": cross_b64},
            body=b"{}",
            json_data={},
        )
        sdk._harvest_response_security_keys(resp_cross)
        self.assertEqual(sdk._x_tt_token, "tok_rotated")
        self.assertEqual(sdk._ts_sign, "")

        ctrl_b64 = base64.b64encode(
            json.dumps({"tickets": [{"ticket": "tok_rotated", "ts_sign": "ts.1.bad\r\ninject"}]}).encode("utf-8")
        ).decode("ascii")
        resp_ctrl = ApiResponse(
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/passport/token/beat/",
            headers={"tt-ticket-guard-server-data": ctrl_b64},
            body=b"{}",
            json_data={},
        )
        sdk._harvest_response_security_keys(resp_ctrl)
        self.assertEqual(sdk._ts_sign, "")

        urlsafe_b64 = base64.urlsafe_b64encode(
            json.dumps({"tickets": [{"ticket": "tok_rotated", "ts_sign": "ts.1.urlsafe_ok"}]}).encode("utf-8")
        ).decode("ascii").rstrip("=")
        resp_ok = ApiResponse(
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/passport/token/beat/",
            headers={"tt-ticket-guard-server-data": urlsafe_b64},
            body=b"{}",
            json_data={},
        )
        sdk._harvest_response_security_keys(resp_ok)
        self.assertEqual(sdk._ts_sign, "ts.1.urlsafe_ok")

    def test_interact_fails_closed_even_when_status_code_zero_has_zti_headers_and_skips_post_fallback(self) -> None:
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        empty_zti = ApiResponse(
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/comment/digg/",
            headers={"x-tt-passport-ztis": "2"},
            body=b"",
            json_data=None,
        )
        self.assertFalse(sdk._should_fallback_to_post_null_body(empty_zti))

        sdk.like_comment = lambda *a, **kw: ApiResponse(  # type: ignore[method-assign]
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/comment/digg/",
            headers={"tt-ticket-guard-result": "1103", "x-tt-passport-ztis": "2"},
            body=b'{"status_code":0,"status_msg":""}',
            json_data={"status_code": 0, "status_msg": ""},
        )
        args = SimpleNamespace(
            cmd="tiktok-interact",
            interact_subaction="like",
            aweme_id="7718356365369969942",
            comment_id="7719719650053292806",
            unlike=False,
            dry_run=False,
        )
        buf: list[str] = []
        with (
            patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
            patch("builtins.print", side_effect=lambda s: buf.append(str(s))),
        ):
            rc = dispatch_legacy_cli_command(args)
        self.assertEqual(rc, 1)
        payload = json.loads(buf[-1])
        self.assertFalse(payload["success"])
        self.assertTrue(payload.get("challenge_required"))
        self.assertTrue(payload.get("session_zti"))

    def test_cookie_bridge_clears_stale_ts_sign_on_body_token_rotation_and_redacts_headers(self) -> None:
        from src.sdk import _redact_request_headers

        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk._x_tt_token = "old_tok_body"
        sdk._ts_sign = "ts.1.stale_body_ts"
        cookies = NormalizedSessionCookies(
            session_id="sess",
            sessionid_ss="sess",
            sid_tt="sess",
            sid_guard="",
            uid_tt="123",
            uid_tt_ss="123",
            passport_csrf_token="csrf",
            store_idc="no1a",
            store_country_code="de",
        )
        mgr = TikTokTokenBeatManager(sdk)
        resp = ApiResponse(
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/passport/token/beat/v2/",
            headers={},
            body=b'{"message":"success","data":{"user_id_str":"123","is_login":true,"token":"new_body_tok"}}',
            json_data={"message": "success", "data": {"user_id_str": "123", "is_login": True, "token": "new_body_tok"}},
        )
        mgr.parse_passport_response(resp, cookies)
        self.assertEqual(sdk._x_tt_token, "new_body_tok")
        self.assertEqual(sdk._ts_sign, "")

        red = _redact_request_headers(
            {
                "tt-ticket-guard-server-data": "secret_srv",
                "tt-ticket-guard-client-data": "secret_cli",
                "tt-device-guard-client-data": "secret_dg",
                "ts_sign": "ts.1.secret",
                "x-tt-store-idc": "no1a",
            }
        )
        self.assertEqual(red["tt-ticket-guard-server-data"], "***")
        self.assertEqual(red["tt-ticket-guard-client-data"], "***")
        self.assertEqual(red["tt-device-guard-client-data"], "***")
        self.assertEqual(red["ts_sign"], "***")
        self.assertEqual(red["x-tt-store-idc"], "no1a")

    def test_follow_user_calls_ensure_ticket_guard_ready_and_refreshes_or_fails_closed(self) -> None:
        from src.exceptions import SignatureError
        from src.legacy_cli_compat import dispatch_legacy_cli_command

        sdk_fail = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk_fail.client.import_cookies({"sessionid": "sess_follow_fail"})
        sdk_fail._x_tt_token = ""
        fail_catalog_calls: list[str] = []

        def fake_fail_catalog(name, **kwargs):
            fail_catalog_calls.append(name)
            return ApiResponse(
                status_code=200,
                url="https://api16-normal-no1a.tiktokv.eu/passport/token/beat/v2/",
                headers={},
                body=b"{}",
                json_data={"message": "success", "data": {}},
            )

        sdk_fail.call_catalog = fake_fail_catalog  # type: ignore[method-assign]
        sdk_fail.client.execute = lambda *a, **kw: (_ for _ in ()).throw(  # type: ignore[method-assign]
            AssertionError("follow network request must not fire without x-tt-token")
        )
        with self.assertRaises(SignatureError):
            sdk_fail.follow_user("1234567890")
        self.assertEqual(fail_catalog_calls, ["passport_token_beat_v2"])

        sdk_ok = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk_ok.client.import_cookies({"sessionid": "sess_follow_ok"})
        sdk_ok._x_tt_token = "tok_follow_ok"
        sdk_ok._ts_sign = ""
        ok_catalog_calls: list[str] = []
        executed_urls: list[str] = []

        def fake_ok_catalog(name, **kwargs):
            ok_catalog_calls.append(name)
            return ApiResponse(
                status_code=200,
                url="https://api16-normal-no1a.tiktokv.eu/passport/token/beat/v2/",
                headers={},
                body=b"{}",
                json_data={"message": "success", "data": {}},
            )

        sdk_ok.call_catalog = fake_ok_catalog  # type: ignore[method-assign]
        sdk_ok.client.execute = lambda req, **kw: (  # type: ignore[method-assign]
            executed_urls.append(str(req.get("url") or ""))
            or ApiResponse(
                status_code=200,
                url=str(req.get("url") or ""),
                headers={},
                body=b'{"status_code":0}',
                json_data={"status_code": 0},
            )
        )
        resp = sdk_ok.follow_user("1234567890")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(ok_catalog_calls, ["passport_token_beat_v2"])
        self.assertTrue(any("/commit/follow/user/" in u for u in executed_urls))

        cli_sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        cli_sdk.client.import_cookies({"sessionid": "sess_follow_cli"})
        cli_sdk._x_tt_token = ""
        cli_sdk.call_catalog = fake_fail_catalog  # type: ignore[method-assign]
        args = SimpleNamespace(
            cmd="tiktok-interact",
            interact_subaction="follow",
            user_id="1234567890",
            sec_user_id="",
            unique_id="",
            aweme_id="",
            unfollow=False,
            dry_run=False,
        )
        buf: list[str] = []
        with (
            patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=cli_sdk),
            patch("builtins.print", side_effect=lambda s: buf.append(str(s))),
        ):
            rc = dispatch_legacy_cli_command(args)
        self.assertEqual(rc, 1)
        payload = json.loads(buf[-1])
        self.assertFalse(payload["success"])
        self.assertEqual(payload.get("status_code"), -2)
        self.assertEqual(payload.get("challenge_kind"), "ticket_guard")

    def test_upload_video_calls_ensure_ticket_guard_ready_and_cli_emits_session_expired_on_signature_error(
        self,
    ) -> None:
        from src.exceptions import SignatureError
        from src.feature_suites import MIN_MP4_HEADER_BYTES, TikTokVideoUploadOrchestrator, VideoUploadTask
        from src.sdk import run_cli_entrypoint

        sdk_orch = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk_orch.client.import_cookies({"sessionid": "sess_upload_orch"})
        sdk_orch._x_tt_token = ""
        orch_calls: list[str] = []
        tg_spy: list[str] = []
        orig_tg = sdk_orch.ensure_ticket_guard_ready

        def wrapped_tg(endpoint_name: str = "social_interact", **kwargs) -> None:
            tg_spy.append(endpoint_name)
            return orig_tg(endpoint_name, **kwargs)

        def fake_orch_catalog(name, **kwargs):
            orch_calls.append(name)
            return ApiResponse(
                status_code=200,
                url="https://api16-normal-no1a.tiktokv.eu/passport/token/beat/v2/",
                headers={},
                body=b"{}",
                json_data={"message": "success", "data": {}},
            )

        sdk_orch.ensure_ticket_guard_ready = wrapped_tg  # type: ignore[method-assign]
        sdk_orch.call_catalog = fake_orch_catalog  # type: ignore[method-assign]
        orch = TikTokVideoUploadOrchestrator(sdk_orch)
        task = VideoUploadTask(
            video_bytes=MIN_MP4_HEADER_BYTES,
            caption="tg test",
            dry_run=False,
            use_studio_web_publish=False,
            emit_applog_precondition=False,
        )
        try:
            res = orch.execute_upload(task)
            self.assertFalse(res.success)
        except SignatureError:
            pass
        self.assertEqual(tg_spy, ["upload_authkey"])
        self.assertEqual(orch_calls, ["passport_token_beat_v2"])
        self.assertNotIn("upload_authkey", orch_calls)

        sdk_cli = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk_cli.client.import_cookies({"sessionid": "sess_upload_cli"})
        sdk_cli._x_tt_token = ""
        sdk_cli.ensure_session_trust_ready = lambda **kw: {"ok": True}  # type: ignore[method-assign]
        sdk_cli.call_catalog = lambda name, **kw: ApiResponse(  # type: ignore[method-assign]
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/passport/token/beat/v2/",
            headers={},
            body=b"{}",
            json_data={"message": "success", "data": {}},
        )
        cli_tg_spy: list[str] = []
        orig_cli_tg = sdk_cli.ensure_ticket_guard_ready

        def wrapped_cli_tg(endpoint_name: str = "social_interact", **kwargs) -> None:
            cli_tg_spy.append(endpoint_name)
            return orig_cli_tg(endpoint_name, **kwargs)

        sdk_cli.ensure_ticket_guard_ready = wrapped_cli_tg  # type: ignore[method-assign]
        buf: list[str] = []
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            vid_path = Path(tmp) / "clip.mp4"
            vid_path.write_bytes(MIN_MP4_HEADER_BYTES)
            with (
                patch.object(TikTokSDK, "from_store", return_value=sdk_cli),
                patch("builtins.print", side_effect=lambda s: buf.append(str(s))),
            ):
                rc = run_cli_entrypoint(["upload-video", "--live", "--video", str(vid_path)])
        self.assertEqual(rc, 1)
        self.assertEqual(cli_tg_spy, ["upload_authkey"])
        cli_out = json.loads(buf[-1])
        self.assertFalse(cli_out["success"])
        self.assertTrue(cli_out.get("session_expired"))
        self.assertEqual(cli_out.get("error_code"), -2)
        err_low = str(cli_out.get("error_message") or "").lower()
        for forbidden in ("ticketguard", "x-tt-token", "unidbg", "cli", "signserver"):
            self.assertNotIn(forbidden, err_low)
        self.assertTrue("phiên" in err_low or "đăng nhập" in err_low, err_low)

    def test_cookie_bridge_elevation_marks_ts_refreshed_avoiding_duplicate_token_beat(self) -> None:
        from src.cookie_bridge import TikTokBrowserToMobileSessionBridge

        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        bridge = TikTokBrowserToMobileSessionBridge(sdk)

        def fake_execute(req, **kwargs):
            url = str(req.get("url") or "")
            if "/passport/token/beat/" in url:
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={"x-tt-token": "tok_elev_1"},
                    body=b'{"message":"success","data":{"app_id":1233}}',
                    json_data={"message": "success", "data": {"app_id": 1233}},
                )
            if "/passport/account/info/" in url:
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={},
                    body=b'{"message":"success","data":{"user_id":7718088497927832615,"screen_name":"demo","app_id":1233}}',
                    json_data={
                        "message": "success",
                        "data": {"user_id": 7718088497927832615, "screen_name": "demo", "app_id": 1233},
                    },
                )
            return ApiResponse(
                status_code=200,
                url=url,
                headers={},
                body=b'{"status_code":0,"user":{"uid":"7718088497927832615"}}',
                json_data={"status_code": 0, "user": {"uid": "7718088497927832615"}},
            )

        sdk.client.execute = fake_execute  # type: ignore[method-assign]
        res = bridge.elevate_browser_cookies_to_mobile_session(
            "sessionid=sess_elev_1; store-idc=no1a; store-country-code=de",
            execute_network=True,
        )
        self.assertTrue(res.success)
        self.assertEqual(sdk._x_tt_token, "tok_elev_1")
        self.assertEqual(sdk._ts_sign, "")
        self.assertTrue(getattr(sdk, "_ticket_guard_ts_refreshed", False))

        beat_calls: list[str] = []

        def fake_beat_catalog(name, **kwargs):
            beat_calls.append(name)
            return ApiResponse(
                status_code=200,
                url="https://api16-normal-no1a.tiktokv.eu/passport/token/beat/v2/",
                headers={},
                body=b"{}",
                json_data={"message": "success", "data": {}},
            )

        sdk.call_catalog = fake_beat_catalog  # type: ignore[method-assign]
        sdk.ensure_ticket_guard_ready("like_video")
        self.assertEqual(beat_calls, [])

        sdk._harvest_response_security_keys(
            ApiResponse(
                status_code=200,
                url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/commit/follow/user/",
                headers={"x-tt-token": "tok_elev_2"},
                body=b"{}",
                json_data={},
            )
        )
        self.assertEqual(sdk._x_tt_token, "tok_elev_2")
        self.assertEqual(sdk._ts_sign, "")
        self.assertFalse(getattr(sdk, "_ticket_guard_ts_refreshed", True))

        sdk.ensure_ticket_guard_ready("follow_user")
        self.assertEqual(beat_calls, ["passport_token_beat_v2"])


if __name__ == "__main__":
    unittest.main()
