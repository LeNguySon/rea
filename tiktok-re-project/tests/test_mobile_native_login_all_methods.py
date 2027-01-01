from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from src.api_catalog import TIKTOK_API_CATALOG, Endpoints, xor5_hex_decode
from src.device_register import DeviceRegistrationResult, generate_realistic_device
from src.device_store import DeviceStore
from src.passport_native_auth import (
    SUPPORTED_LOGIN_METHODS,
    TWO_STEP_CHANNELS,
    TWO_STEP_ERROR_CODES,
    classify_login_identifier,
)
from src.protocols import ApiResponse
from src.remote_mobile_signer import redact_lease_tokens
from src.sdk import TikTokSDK
from src.transport_pipeline import STORE_REGION_PASSPORT_PATHS


class _DummyTransport:
    def __init__(self, responses: list[ApiResponse] | None = None) -> None:
        self.requests: list[dict] = []
        self._responses = list(responses or [])

    def execute_prepared(self, req: dict, timeout: float = 30.0) -> ApiResponse:
        self.requests.append(req)
        if self._responses:
            return self._responses.pop(0)
        return ApiResponse(
            status_code=200,
            url=str(req.get("url", "")),
            headers={},
            body=b'{"message":"success","data":{}}',
            json_data={"message": "success", "data": {}},
        )


class MobileNativeLoginAllMethodsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "devices.sqlite"
        self.store = DeviceStore(self.db_path)
        self.prof = generate_realistic_device(region="US", template_index=0)
        self.reg = DeviceRegistrationResult(
            device_id="7712000000000000901",
            install_id="7712000000000000902",
            cdid=self.prof.cdid,
            openudid=self.prof.openudid,
        )
        self.store.save(self.prof, self.reg, cookies={}, proxy=None)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _sdk(self) -> TikTokSDK:
        return TikTokSDK(
            profile=self.prof,
            registration=self.reg,
            store=self.store,
            use_unidbg=False,
        )

    def test_catalog_removes_fake_login_continue_and_fixes_fido2_and_region_method(self) -> None:
        self.assertNotIn("passport_login_continue_2fa", TIKTOK_API_CATALOG)
        self.assertFalse(hasattr(Endpoints, "PASSPORT_LOGIN_CONTINUE_2FA"))
        self.assertEqual(TIKTOK_API_CATALOG["passport_app_region"].method, "POST")
        self.assertEqual(
            Endpoints.PASSPORT_FIDO2_FINISH_LOGIN,
            "/passport/fido2/finish_discoverable_user_login/",
        )
        self.assertEqual(len(STORE_REGION_PASSPORT_PATHS), 27)
        self.assertNotIn("/passport/user/login", STORE_REGION_PASSPORT_PATHS)
        self.assertNotIn("/passport/app/email/code_login", STORE_REGION_PASSPORT_PATHS)
        self.assertNotIn("/passport/totp/verify_without_login", STORE_REGION_PASSPORT_PATHS)
        self.assertIn("/passport/app/region", STORE_REGION_PASSPORT_PATHS)

    def test_classify_login_identifier_picks_exactly_one_field(self) -> None:
        self.assertEqual(classify_login_identifier("User@Example.COM"), ("email", "user@example.com"))
        self.assertEqual(classify_login_identifier("alice_vn"), ("username", "alice_vn"))
        field, val = classify_login_identifier("+84901234567")
        self.assertEqual(field, "mobile")
        self.assertIn("901234567", val)

    def test_password_login_body_uses_single_xor5_identifier_and_no_synthetic_headers(self) -> None:
        sdk = self._sdk()
        for raw_id, expected_key, expected_plain in (
            ("Creator@Mail.COM", "email", "creator@mail.com"),
            ("poco_user_01", "username", "poco_user_01"),
            ("+84901234567", "mobile", "+84901234567"),
        ):
            req = sdk.native_auth.prepare_password_login(raw_id, "Secr3t!Pass", ts=1795654558)
            form = parse_qs(req["body"].decode("utf-8"))
            present_ids = [k for k in ("email", "username", "mobile") if k in form]
            self.assertEqual(present_ids, [expected_key])
            decoded_id = xor5_hex_decode(form[expected_key][0])
            self.assertEqual(decoded_id, expected_plain) if expected_key != "mobile" else self.assertIn("901234567", decoded_id)
            self.assertEqual(xor5_hex_decode(form["password"][0]), "Secr3t!Pass")
            self.assertNotIn("fixed_mix_mode", form)
            self.assertNotIn("passport-sdk-version", form)
            hdrs = {k.lower(): v for k, v in req["headers"].items()}
            self.assertEqual(hdrs.get("passport-sdk-version"), "-1")
            self.assertEqual(hdrs.get("passport-sdk-sign"), "x-tt-token")
            self.assertEqual(hdrs.get("passport-sdk-settings"), "x-tt-token")
            self.assertNotIn("x-tt-passport-ticket", hdrs)
            self.assertNotIn("x-tt-session-sign", hdrs)
            self.assertNotIn("x-tt-bypass-dp", hdrs)
            self.assertIn("support_webview=1", req["url"])
            self.assertNotIn("reg_store_region=", req["url"])

    def test_pre_login_ticket_guard_omits_client_data_while_post_login_includes_it(self) -> None:
        sdk = self._sdk()
        pre_req = sdk.native_auth.prepare_app_region("alice@example.com", ts=1795654558)
        pre_hdrs = {k.lower(): v for k, v in pre_req["headers"].items()}
        self.assertEqual(pre_hdrs.get("x-tt-bypass-dp"), "1")
        self.assertIn("reg_store_region=us", pre_req["url"])
        self.assertEqual(pre_hdrs.get("tt-ticket-guard-version"), "3")
        self.assertEqual(pre_hdrs.get("tt-ticket-guard-iteration-version"), "0")
        self.assertIn("tt-ticket-guard-public-key", pre_hdrs)
        self.assertNotIn("tt-ticket-guard-client-data", pre_hdrs)

        sdk._x_tt_token = "live_xtt_token_sample"
        post_req = sdk.native_auth.prepare_cloud_token_enable(ts=1795654559)
        post_hdrs = {k.lower(): v for k, v in post_req["headers"].items()}
        self.assertIn("tt-ticket-guard-client-data", post_hdrs)
        post_form = parse_qs(post_req["body"].decode("utf-8"))
        self.assertEqual(post_form["is_refresh"][0], "0")
        self.assertEqual(post_form["source"][0], "1")
        self.assertEqual(post_form["aid"][0], "1233")

    def test_ttp_redirect_info_enables_bypass_dp_and_routes_host(self) -> None:
        sdk = self._sdk()
        redir_resp = ApiResponse(
            status_code=200,
            url="https://api16-normal-c-alisg.tiktokv.com/passport/app/region/",
            headers={},
            body=b"{}",
            json_data={
                "message": "success",
                "data": {
                    "domain": "api16-normal-no1a.tiktokv.eu",
                    "device_redirect_info": "redir_token_xyz",
                },
            },
        )
        sdk._harvest_response_security_keys(redir_resp)
        pre_chk = sdk.native_auth.prepare_login_pre_check("alice_vn", ts=1795654560)
        self.assertTrue(pre_chk["url"].startswith("https://api16-normal-no1a.tiktokv.eu/passport/user/login/pre_check/"))
        self.assertIn("device_redirect_info=redir_token_xyz", pre_chk["url"])
        self.assertEqual(pre_chk["headers"].get("x-tt-bypass-dp"), "1")
        self.assertNotIn("reg_store_region=", pre_chk["url"])

    def test_two_step_all_6_channels_and_plaintext_totp(self) -> None:
        sdk = self._sdk()
        self.assertEqual(len(TWO_STEP_CHANNELS), 6)
        self.assertEqual(TWO_STEP_ERROR_CODES, frozenset({2020, 2025, 2031, 2032, 2033, 2046, 2067}))

        totp_req = sdk.two_step_suite.prepare_totp_verify_without_login("482019", verify_ticket="vt_123", ts=1795654560)
        totp_form = parse_qs(totp_req["body"].decode("utf-8"))
        self.assertEqual(totp_form["aid"][0], "1233")
        self.assertEqual(totp_form["code"][0], "482019")
        self.assertEqual(totp_form["verify_ticket"][0], "vt_123")
        self.assertNotIn("mix_mode", totp_form)
        self.assertNotIn("x-tt-passport-ticket", {k.lower() for k in totp_req["headers"]})

        for ch, kwargs in (
            ("totp_verify", {"code": "123456"}),
            ("email_verify", {"email": "A@B.COM", "code": "654321"}),
            ("mobile_sms_verify", {"mobile": "+84901234567", "code": "111222"}),
            ("pwd_verify", {"password": "MyPassword1"}),
            ("oauth_verify", {"platform": "google", "access_token": "tok_oa"}),
            ("push_verify", {}),
        ):
            r = sdk.native_auth.prepare_two_step_verify(ch, verify_ticket="vt_step", ts=1795654561, **kwargs)
            self.assertNotIn("/login_continue/", r["url"])

    def test_all_10_login_method_groups_builders(self) -> None:
        sdk = self._sdk()
        self.assertEqual(len(SUPPORTED_LOGIN_METHODS), 14)

        email_rst = sdk.native_auth.prepare_forced_reset_by_email_ticket("RAW_TKT_99", "NewPass!1", ts=1795654562)
        er_form = parse_qs(email_rst["body"].decode("utf-8"))
        self.assertEqual(er_form["ticket"][0], "RAW_TKT_99")
        self.assertEqual(xor5_hex_decode(er_form["password"][0]), "NewPass!1")

        mob_rst = sdk.native_auth.prepare_reset_password_by_mobile_ticket("MOB_TKT_88", "NewPass!2", ts=1795654562)
        mr_form = parse_qs(mob_rst["body"].decode("utf-8"))
        self.assertEqual(xor5_hex_decode(mr_form["ticket"][0]), "MOB_TKT_88")
        self.assertEqual(xor5_hex_decode(mr_form["password"][0]), "NewPass!2")

        one_login = sdk.native_auth.prepare_device_one_login("MS4wLjAB_sec", "dtkt_secret_1", ts=1795654562)
        self.assertEqual(one_login["method"], "GET")
        self.assertIn("/passport/device/one_login/", one_login["url"])
        q_ol = parse_qs(urlparse(one_login["url"]).query)
        self.assertEqual(xor5_hex_decode(q_ol["d_ticket"][0]), "dtkt_secret_1")

        sw = sdk.native_auth.prepare_switch_account_v2("123456", "sess_target", multi_sids="1:a", ts=1795654562)
        self.assertEqual(sw["headers"]["target-session-key"], "sess_target")
        self.assertEqual(sw["headers"]["x-tt-multi-sids"], "1:a")

        self.assertIn("/passport/mobile/send_voice_code/", sdk.native_auth.prepare_sms_send_code("+84901234567", voice=True, ts=1795654562)["url"])
        self.assertIn("/passport/mobile/sms_login_continue/", sdk.native_auth.prepare_sms_login("+84901234567", "123456", endpoint="passport_mobile_sms_login_continue", sms_code_key="sck_1", ts=1795654562)["url"])
        self.assertIn("/passport/cloud_token/login/", sdk.native_auth.prepare_cloud_token_login("ct_1", sec_user_id="sec_1", ts=1795654562)["url"])
        self.assertIn("/passport/mobile/get_qrcode/", sdk.native_auth.prepare_get_qrcode(ts=1795654562)["url"])
        self.assertIn("/passport/mobile/check_qrconnect/", sdk.native_auth.prepare_check_qrconnect("qr_tok", ts=1795654562)["url"])
        self.assertIn("/passport/open/scan_qrcode/", sdk.native_auth.prepare_scan_qrcode("qr_tok", ts=1795654562)["url"])
        self.assertIn("/passport/open/confirm_qrcode/", sdk.native_auth.prepare_confirm_qrcode("qr_tok", ts=1795654562)["url"])
        self.assertIn("/passport/auth/login_only/", sdk.native_auth.prepare_oauth_login("google", access_token="oa_1", ts=1795654562)["url"])
        self.assertIn("/passport/oidc/prepare/", sdk.native_auth.prepare_oidc_prepare(ts=1795654562)["url"])
        self.assertIn("/passport/oidc/login/", sdk.native_auth.prepare_oidc_login("u1", "id_1", "ds_1", ts=1795654562)["url"])
        self.assertIn("/passport/fido2/begin_discoverable_user_login/", sdk.native_auth.prepare_fido2_begin_login(ts=1795654562)["url"])
        fin = sdk.native_auth.prepare_fido2_finish_login({"id": "cred_1"}, ts=1795654562)
        self.assertTrue(urlparse(fin["url"]).path.endswith("/passport/fido2/finish_discoverable_user_login/"))
        self.assertIn("/passport/user/confirm_notification/", sdk.native_auth.prepare_confirm_notification("tkt_1", ts=1795654562)["url"])

    def test_totp_2fa_flow_retries_original_login_and_persists_mobile_native_session(self) -> None:
        sdk = self._sdk()
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2046, "verify_ticket": "vt_init_1"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/totp/verify_without_login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"ticket": "vt_verified_2"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/user/login/",
                    headers={
                        "x-tt-token": "xtt_native_tok_999",
                        "d-ticket": "dtkt_from_hdr_777",
                        "set-cookie": "sessionid=sess_native_123; Path=/, sid_ucp_v1=web_leak; Path=/",
                    },
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "user_id_str": "99887766",
                            "sec_user_id": "MS4wLjAB_native",
                            "username": "native_user",
                            "session_key": "sess_native_123",
                            "cloud_token": "ct_native_555",
                            "oidc_device_secret": "oidc_secret_444",
                            "app_id": 1233,
                        },
                    },
                ),
            ]
        )
        sdk.client.transport = tx
        sdk._ttp_redirect_host = "https://api16-normal-c-useast1a.tiktokv.com"
        res = sdk.login_account_credential(
            "native_user|StrongPass1|JBSWY3DPEHPK3PXP",
            elevate_network=True,
            issue_api_key=False,
        )
        self.assertTrue(res.success, res.error_message)
        self.assertEqual(res.step_completed, "totp_2fa_retry_login")
        self.assertEqual(res.session_origin, "mobile_native")
        self.assertEqual(res.d_ticket, "dtkt_from_hdr_777")
        self.assertEqual(res.cloud_token, "ct_native_555")
        self.assertEqual(res.oidc_device_secret, "oidc_secret_444")
        self.assertEqual(res.mobile_cookies.get("tt_ticket_guard_has_set_public_key"), "1")
        self.assertNotIn("sid_ucp_v1", res.mobile_cookies)
        self.assertEqual(len(tx.requests), 3)
        self.assertNotIn("/login_continue/", tx.requests[0]["url"] + tx.requests[1]["url"] + tx.requests[2]["url"])
        retry_form = parse_qs(tx.requests[2]["body"].decode("utf-8"))
        self.assertEqual(retry_form["verify_ticket"][0], "vt_verified_2")

        reloaded = self.store.get(self.reg.device_id)
        assert reloaded is not None
        self.assertEqual(reloaded.cloud_token, "ct_native_555")
        self.assertEqual(reloaded.d_ticket, "dtkt_from_hdr_777")
        self.assertEqual(reloaded.oidc_device_secret, "oidc_secret_444")
        self.assertEqual(reloaded.session_origin, "mobile_native")

    def test_redaction_covers_native_login_secrets(self) -> None:
        sample = json.dumps(
            {
                "cloud_token": "CT_SECRET_1",
                "oidc_device_secret": "OIDC_SECRET_2",
                "d_ticket": "DTKT_SECRET_3",
                "id_token": "IDTOK_SECRET_4",
                "x-tt-session-sign": "SIGN_SECRET_5",
                "x-bd-lanusk": "LANUSK_SECRET_6",
                "tt-ticket-guard-server-data": "TGSRV_SECRET_7",
            }
        )
        red = redact_lease_tokens(sample)
        for leak in (
            "CT_SECRET_1",
            "OIDC_SECRET_2",
            "DTKT_SECRET_3",
            "IDTOK_SECRET_4",
            "SIGN_SECRET_5",
            "LANUSK_SECRET_6",
            "TGSRV_SECRET_7",
        ):
            self.assertNotIn(leak, red)

    def test_verify_ticket_propagates_to_email_send_and_check_code(self) -> None:
        from src.feature_suites import AccountOnboardingSpec

        sdk = self._sdk()
        spec = AccountOnboardingSpec(identifier="user@example.com", password="pw", registration_method="email")
        send_req = sdk.passport_suite.prepare_send_otp_code(spec, verify_ticket="vt_send_1", ts=1795654563)
        send_form = parse_qs(send_req["body"].decode("utf-8"))
        self.assertEqual(send_form["verify_ticket"][0], "vt_send_1")

        chk_req = sdk.passport_suite.prepare_check_email_code(
            "user@example.com",
            "123456",
            verify_ticket="vt_chk_2",
            ts=1795654563,
        )
        chk_form = parse_qs(chk_req["body"].decode("utf-8"))
        self.assertEqual(chk_form["verify_ticket"][0], "vt_chk_2")

    def test_cli_sms_and_voice_otp_dry_run_emit_structured_json(self) -> None:
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from src.sdk import main

        sdk = self._sdk()
        for method_name, expected_path in (
            ("sms-otp", "/passport/mobile/send_code/v1/"),
            ("voice-otp", "/passport/mobile/send_voice_code/"),
        ):
            with patch("src.sdk.TikTokSDK.from_store", return_value=sdk):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(
                        [
                            "--db",
                            str(self.db_path),
                            "login-account",
                            "--method",
                            method_name,
                            "--credential",
                            "+84901234567",
                        ]
                    )
                self.assertEqual(rc, 0)
                parsed = json.loads(buf.getvalue())
                self.assertTrue(parsed["success"])
                self.assertEqual(parsed["login_mode"], method_name)
                self.assertIn(expected_path, parsed["url"])
                self.assertEqual(parsed["session_origin"], "unverified_offline")

    def test_security_guards_ttp_ssrf_2sv_fail_closed_and_web_isolation(self) -> None:
        from src.transport_pipeline import MutablePacketContext, StoreRegionPassportEnricher
        from src.hardware_dna import TemporalAnchor

        sdk = self._sdk()
        bad_redir = ApiResponse(
            status_code=200,
            url="https://api16-normal-c-alisg.tiktokv.com/passport/app/region/",
            headers={},
            body=b"{}",
            json_data={
                "message": "success",
                "data": {
                    "domain": "https://tiktok-evil.example.com",
                    "device_redirect_info": "redir_evil",
                },
            },
        )
        sdk._harvest_response_security_keys(bad_redir)
        self.assertEqual(sdk._ttp_redirect_host, "")

        web_ctx = MutablePacketContext(
            method="GET",
            path="/passport/web/account/info/",
            category="passport",
            anchor=TemporalAnchor.now(ts_sec=1795654560),
            profile=self.prof,
            host_type="web",
        )
        self.assertFalse(StoreRegionPassportEnricher().matches(web_ctx))

        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2046, "verify_ticket": "vt_1"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/totp/verify_without_login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 1105, "description": "captcha"}},
                ),
            ]
        )
        sdk.client.transport = tx
        sdk._ttp_redirect_host = "https://api16-normal-c-useast1a.tiktokv.com"
        res = sdk.login_account_credential(
            "native_user|StrongPass1|JBSWY3DPEHPK3PXP",
            elevate_network=True,
            issue_api_key=False,
        )
        self.assertFalse(res.success)
        self.assertEqual(res.session_origin, "")
        self.assertEqual(len(tx.requests), 2)

        tx_off = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/user/login/",
                    headers={"set-cookie": "sessionid=s1; Path=/, sid_ucp_v1=w1; Path=/"},
                    body=b"{}",
                    json_data={"message": "success", "data": {"user_id_str": "1", "session_key": "s1"}},
                )
            ]
        )
        sdk_off = self._sdk()
        sdk_off.cookie_jar.set_cookie("tt_chain_token", "stale_web_cookie")
        sdk_off.client.transport = tx_off
        res_off = sdk_off.login_account_credential(
            "native_user|StrongPass1",
            elevate_network=False,
            issue_api_key=False,
        )
        self.assertTrue(res_off.success)
        self.assertFalse(res_off.is_mobile_ready)
        self.assertEqual(res_off.session_origin, "unverified_offline")
        self.assertNotIn("tt_chain_token", sdk_off.cookie_jar.export_dict())
        self.assertNotIn("sid_ucp_v1", res_off.mobile_cookies)

    def test_poco_f5_passport_wire_strips_phantom_fields_and_headers(self) -> None:
        sdk = self._sdk()
        non_passport_hdrs = (
            "accept",
            "dur_from_cold_start",
            "tt-cold-start",
            "x-metasec-event-source",
            "x-metasec-pns-event-id",
            "x-net-info",
            "x-tt-dataflow-id",
            "x-tt-network-quality",
            "x-tt-request-tag",
            "x-tt-trace-log",
        )
        reg_req = sdk.native_auth.prepare_app_region("demo_user", ts=1797734100)
        reg_qs = {k: v[0] for k, v in parse_qs(urlparse(reg_req["url"]).query).items()}
        reg_hdrs = {k.lower(): v for k, v in reg_req["headers"].items()}
        reg_body = {k: v[0] for k, v in parse_qs(reg_req["body"].decode()).items()}
        self.assertEqual(reg_qs.get("support_webview"), "1")
        self.assertEqual(reg_qs.get("use_store_region_cookie"), "1")
        self.assertEqual(reg_qs.get("reg_store_region"), "us")
        self.assertNotIn("user_selected_region", reg_qs)
        self.assertNotIn("passport-sdk-version", reg_qs)
        self.assertNotIn("account_region", reg_qs)
        self.assertNotIn("device_redirect_info", reg_qs)
        self.assertLessEqual(len(reg_qs), 12)
        self.assertNotIn("priority_region", reg_body)
        self.assertNotIn("send_request_timestamp", reg_body)
        self.assertEqual(reg_hdrs.get("x-tt-bypass-dp"), "1")
        self.assertNotIn("rpc-persist-pyxis-policy-v-tnc", reg_hdrs)
        self.assertNotIn("x-ss-dp", reg_hdrs)
        self.assertNotIn("x-tt-store-region", reg_hdrs)
        for h in non_passport_hdrs:
            self.assertNotIn(h, reg_hdrs)

        alert_req = sdk.native_auth.prepare_region_alert({"api16-normal-no1a.tiktokv.eu": "-"}, "demo_user", ts=1797734101)
        alert_hdrs = {k.lower(): v for k, v in alert_req["headers"].items()}
        self.assertEqual(alert_hdrs.get("tt-ticket-guard-version"), "3")
        self.assertIn("tt-ticket-guard-public-key", alert_hdrs)
        self.assertEqual(alert_hdrs.get("tt-ticket-guard-iteration-version"), "0")
        self.assertEqual(alert_hdrs.get("x-tt-bypass-dp"), "1")

        sdk._x_tt_token = "00" + ("a" * 32)
        sdk.client.import_cookies({"sessionid": "s_live", "multi_sids": "123%3As_live"})
        cloud_req = sdk.native_auth.prepare_cloud_token_enable(ts=1797734102)
        cloud_hdrs = {k.lower(): v for k, v in cloud_req["headers"].items()}
        self.assertEqual(cloud_hdrs.get("x-bd-kmsv"), "0")
        self.assertEqual(cloud_hdrs.get("x-tt-multi-sids"), "123%3As_live")
        self.assertNotIn("x-tt-store-region", cloud_hdrs)

        beat_req = sdk.prepare_catalog_request("passport_token_beat_v2", ts=1797734103)
        beat_qs = {k: v[0] for k, v in parse_qs(urlparse(beat_req["url"]).query).items()}
        self.assertEqual(beat_qs.get("multi_login"), "1")
        self.assertEqual(beat_qs.get("use_store_region_cookie"), "1")
        self.assertNotIn("mix_mode", beat_qs)
        self.assertNotIn("priority_region", beat_qs)
        self.assertNotIn("send_request_timestamp", beat_qs)
        self.assertNotIn("account_region", beat_qs)

        info_req = sdk.prepare_catalog_request("passport_account_info_v2", ts=1797734104)
        info_qs = {k: v[0] for k, v in parse_qs(urlparse(info_req["url"]).query).items()}
        self.assertEqual(info_qs.get("multi_login"), "1")
        self.assertEqual(info_qs.get("account_sdk_source"), "app")
        self.assertEqual(info_qs.get("use_store_region_cookie"), "1")
        self.assertNotIn("priority_region", info_qs)
        self.assertNotIn("account_region", info_qs)

    def test_pre_login_handshake_and_strict_redirect_suffix_and_string_app_id(self) -> None:
        sdk = self._sdk()
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/app/region/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "domain": "webcast.tiktok.com",
                            "device_redirect_info": "bad_redirect_tok",
                        },
                    },
                ),
            ]
        )
        sdk.client.transport = tx
        sdk._harvest_response_security_keys(tx._responses[0])
        self.assertEqual(sdk._ttp_redirect_host, "")
        self.assertEqual(sdk._device_redirect_info, "")

        sdk2 = self._sdk()
        tx2 = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/app/region/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "domain": "api16-normal-no1a.tiktokv.eu",
                            "device_redirect_info": "redir_eu_tok",
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/pre_check/",
                    headers={"set-cookie": "msToken=ms_pre; Path=/, store-idc=no1a; Path=/"},
                    body=b"{}",
                    json_data={"message": "success", "data": {"login_page": 1}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                    headers={"set-cookie": "sessionid=s_str; Path=/"},
                    body=b"{}",
                    json_data={"message": "success", "data": {"user_id_str": "77", "app_id": "1459", "session_key": "s_str"}},
                ),
            ]
        )
        sdk2.client.transport = tx2
        res = sdk2.login_account_credential("native_user|StrongPass1", elevate_network=True, issue_api_key=False)
        self.assertEqual(len(tx2.requests), 5)
        self.assertIn("/passport/app/region/", tx2.requests[0]["url"])
        self.assertIn("/passport/user/login/pre_check/", tx2.requests[1]["url"])
        self.assertIn("api16-normal-no1a.tiktokv.eu/passport/user/login/", tx2.requests[2]["url"])
        self.assertIn("/passport/token/beat/v2/", tx2.requests[3]["url"])
        self.assertIn("/passport/account/info/v2/", tx2.requests[4]["url"])
        self.assertEqual(res.session_origin, "web_elevated")

    def test_pre_login_dual_cluster_region_probe_falls_back_to_useast5(self) -> None:
        sdk = self._sdk()
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/app/region/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/app/region/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "domain": "api16-normal-no1a.tiktokv.eu",
                            "device_redirect_info": "redir_from_useast5",
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/pre_check/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"login_page": "pwd"}},
                ),
            ]
        )
        sdk.client.transport = tx
        summary = sdk.native_auth.run_pre_login_region_and_check("demo_user")
        self.assertEqual(summary["region_probes"], 2)
        self.assertTrue(summary["has_redirect"])
        self.assertEqual(summary["pre_check_login_page"], "pwd")
        self.assertIn("domain", summary["region_data_keys"])
        self.assertEqual(sdk._ttp_redirect_host, "https://api16-normal-no1a.tiktokv.eu")
        self.assertEqual(len(tx.requests), 3)
        self.assertIn("useast5.tiktokv.us/passport/app/region/", tx.requests[1]["url"])
        self.assertIn("no1a.tiktokv.eu/passport/user/login/pre_check/", tx.requests[2]["url"])

    def test_proxy_tz_normalization_maps_vn_bangkok_alias_to_ho_chi_minh(self) -> None:
        from src.proxy_manager import MobileCarrierProxySynchronizer

        self.assertEqual(
            MobileCarrierProxySynchronizer._resolve_iana_tz_offset(
                "Asia/Bangkok", "Asia/Ho_Chi_Minh", 25200, region="VN"
            ),
            ("Asia/Ho_Chi_Minh", 25200),
        )
        self.assertEqual(
            MobileCarrierProxySynchronizer._resolve_iana_tz_offset(
                "America/Los_Angeles", "America/New_York", -18000, region="US"
            )[0],
            "America/Los_Angeles",
        )

    def test_harvest_domain_without_device_redirect_info_accepts_mobile_only(self) -> None:
        sdk = self._sdk()
        sdk._harvest_response_security_keys(
            ApiResponse(
                status_code=200,
                url="https://api16-normal-c-alisg.tiktokv.com/passport/app/region/",
                headers={},
                body=b"{}",
                json_data={"message": "success", "data": {"domain": "webcast.tiktok.com"}},
            )
        )
        self.assertEqual(sdk._ttp_redirect_host, "")

        sdk._harvest_response_security_keys(
            ApiResponse(
                status_code=200,
                url="https://api16-normal-c-alisg.tiktokv.com/passport/app/region/",
                headers={},
                body=b"{}",
                json_data={"message": "success", "data": {"domain": "api16-normal-no1a.tiktokv.eu"}},
            )
        )
        self.assertEqual(sdk._ttp_redirect_host, "https://api16-normal-no1a.tiktokv.eu")
        self.assertEqual(sdk._device_redirect_info, "")

    def test_hashed_id_salted_sha256_type_code_and_dual_cluster_redirect_priority(self) -> None:
        import hashlib
        from src.passport_native_auth import (
            TTP_REGION_HASH_SALT,
            infer_region_type_code,
            sha256_hashed_id,
        )

        self.assertEqual(
            sha256_hashed_id("demo_user"),
            hashlib.sha256(f"demo_user{TTP_REGION_HASH_SALT}".encode("utf-8")).hexdigest(),
        )
        self.assertEqual(sha256_hashed_id("12345", type_code="5"), "12345")
        self.assertEqual(infer_region_type_code("+84901234567"), "1")
        self.assertEqual(infer_region_type_code("user@example.com"), "2")
        self.assertEqual(infer_region_type_code("demo_user"), "3")

        sdk = self._sdk()
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-alisg.tiktokv.com/passport/app/region/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"domain": "api16-normal-c-alisg.tiktokv.com"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/app/region/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "domain": "api16-normal-no1a.tiktokv.eu",
                            "device_redirect_info": "tok_eu_no1a",
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/pre_check/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"login_page": "pwd"}},
                ),
            ]
        )
        sdk.client.transport = tx
        summary = sdk.native_auth.run_pre_login_region_and_check("demo_user")
        self.assertEqual(summary["region_probes"], 2)
        self.assertTrue(summary["has_device_redirect_info"])
        self.assertEqual(sdk._ttp_redirect_host, "https://api16-normal-no1a.tiktokv.eu")
        self.assertEqual(sdk._device_redirect_info, "tok_eu_no1a")
        self.assertIn("no1a.tiktokv.eu/passport/user/login/pre_check/", tx.requests[2]["url"])

    def test_email_ticket_verification_matches_apk_scenes_and_redacts_subject(self) -> None:
        from unittest.mock import MagicMock
        from src.feature_suites import (
            AccountOnboardingSpec,
            HotmailOtpFetchResult,
            TikTokCredentialLoginOrchestrator,
        )

        sdk = self._sdk()
        spec_empty = AccountOnboardingSpec(identifier="", password="", registration_method="email")

        send_vt = sdk.passport_suite.prepare_send_otp_code(
            spec_empty,
            verify_ticket="vt_1",
            not_login_ticket="nlt_1",
            ts=1795654563,
        )
        send_vt_form = parse_qs(send_vt["body"].decode("utf-8"), keep_blank_values=True)
        self.assertEqual(xor5_hex_decode(send_vt_form["type"][0]), "6")
        self.assertEqual(send_vt_form["verify_ticket"][0], "vt_1")
        self.assertEqual(send_vt_form["not_login_ticket"][0], "nlt_1")
        self.assertEqual(send_vt_form["email_theme"][0], "0")
        self.assertNotIn("email", send_vt_form)
        self.assertNotIn("use_passport_ticket", send_vt_form)

        chk_vt = sdk.passport_suite.prepare_check_email_code(
            "",
            "123456",
            scene_code="6",
            verify_ticket="vt_1",
            not_login_ticket="nlt_1",
            ts=1795654563,
        )
        chk_vt_form = parse_qs(chk_vt["body"].decode("utf-8"), keep_blank_values=True)
        self.assertEqual(chk_vt_form["email"][0], "")
        self.assertEqual(xor5_hex_decode(chk_vt_form["code"][0]), "123456")
        self.assertEqual(xor5_hex_decode(chk_vt_form["type"][0]), "6")
        self.assertEqual(chk_vt_form["mix_mode"][0], "1")
        self.assertEqual(chk_vt_form["fixed_mix_mode"][0], "1")
        self.assertEqual(chk_vt_form["rules_version"][0], "v2")
        self.assertEqual(chk_vt_form["verify_ticket"][0], "vt_1")
        self.assertEqual(chk_vt_form["not_login_ticket"][0], "nlt_1")

        send_pt = sdk.passport_suite.prepare_send_otp_code(
            spec_empty,
            passport_ticket="pt_1",
            ts=1795654563,
        )
        send_pt_form = parse_qs(send_pt["body"].decode("utf-8"), keep_blank_values=True)
        self.assertEqual(xor5_hex_decode(send_pt_form["type"][0]), "23")
        self.assertEqual(send_pt_form["passport_ticket"][0], "pt_1")
        self.assertEqual(send_pt_form["email_theme"][0], "2")
        self.assertNotIn("verify_ticket", send_pt_form)
        self.assertNotIn("email", send_pt_form)
        self.assertNotIn("use_passport_ticket", send_pt_form)

        chk_pt = sdk.passport_suite.prepare_check_email_code(
            "",
            "123456",
            scene_code="23",
            passport_ticket="pt_1",
            ts=1795654563,
        )
        chk_pt_form = parse_qs(chk_pt["body"].decode("utf-8"), keep_blank_values=True)
        self.assertEqual(chk_pt_form["email"][0], "")
        self.assertEqual(xor5_hex_decode(chk_pt_form["type"][0]), "23")
        self.assertEqual(chk_pt_form["passport_ticket"][0], "pt_1")
        self.assertNotIn("verify_ticket", chk_pt_form)

        ev_req = sdk.native_auth.prepare_two_step_verify(
            "email_verify",
            verify_ticket="vt_2",
            code="654321",
            email="a@b.com",
            not_login_ticket="nlt_2",
            ts=1795654563,
        )
        ev_form = parse_qs(ev_req["body"].decode("utf-8"), keep_blank_values=True)
        self.assertEqual(ev_form["email"][0], "")
        self.assertEqual(xor5_hex_decode(ev_form["type"][0]), "6")
        self.assertEqual(ev_form["verify_ticket"][0], "vt_2")
        self.assertEqual(ev_form["not_login_ticket"][0], "nlt_2")

        fake_fetcher = MagicMock()
        fake_fetcher.snapshot_seen_message_ids.return_value = set()
        fake_fetcher.poll_tiktok_otp.return_value = HotmailOtpFetchResult(
            success=True,
            email="demo@hotmail.com",
            otp_code="739154",
            message_id="msg_raw_99",
            subject="739154 is your verification code",
            provider="IMAP",
        )

        # Case A: 2046 (true 2SV) + verify_ticket + not_login_ticket -> scene 6 -> retry user/login
        sdk_a = self._sdk()
        sdk_a._ttp_redirect_host = "https://api16-normal-no1a.tiktokv.eu"
        tx_a = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {
                            "error_code": 2046,
                            "verify_ticket": "vt_init_a",
                            "not_login_ticket": "nlt_init_a",
                            "default_verify_way": "email_verify",
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/send_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/check_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"ticket": "vt_ok_a"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                    headers={"x-tt-token": "xtt_a", "d-ticket": "dt_a"},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "user_id_str": "111222",
                            "sec_user_id": "MS4wLjAB_a",
                            "username": "demo_a",
                            "session_key": "sess_a",
                            "app_id": 1233,
                        },
                    },
                ),
            ]
        )
        sdk_a.client.transport = tx_a
        orch_a = TikTokCredentialLoginOrchestrator(sdk_a, hotmail_fetcher=fake_fetcher)
        res_a = orch_a.login_with_credential(
            "demo_a|StrongPass1|demo@hotmail.com|mpw|M.ref|cid-123",
            elevate_network=True,
            issue_api_key=False,
        )
        self.assertTrue(res_a.success, res_a.error_message)
        self.assertEqual(res_a.session_origin, "mobile_native")
        self.assertNotIn("subject", res_a.flow_steps.get("3_hotmail_auto_otp", {}))
        self.assertNotIn("message_id", res_a.flow_steps.get("3_hotmail_auto_otp", {}))
        self.assertNotIn("739154", json.dumps(res_a.flow_steps))
        send_a_form = parse_qs(tx_a.requests[1]["body"].decode("utf-8"), keep_blank_values=True)
        chk_a_form = parse_qs(tx_a.requests[2]["body"].decode("utf-8"), keep_blank_values=True)
        retry_a_form = parse_qs(tx_a.requests[3]["body"].decode("utf-8"), keep_blank_values=True)
        self.assertEqual(xor5_hex_decode(send_a_form["type"][0]), "6")
        self.assertNotIn("email", send_a_form)
        self.assertEqual(send_a_form["verify_ticket"][0], "vt_init_a")
        self.assertEqual(send_a_form["not_login_ticket"][0], "nlt_init_a")
        self.assertEqual(xor5_hex_decode(chk_a_form["type"][0]), "6")
        self.assertEqual(chk_a_form["email"][0], "")
        self.assertEqual(chk_a_form["verify_ticket"][0], "vt_init_a")
        self.assertEqual(chk_a_form["not_login_ticket"][0], "nlt_init_a")
        self.assertEqual(retry_a_form["verify_ticket"][0], "vt_ok_a")
        self.assertEqual(retry_a_form["not_login_ticket"][0], "nlt_init_a")

        # Case B: 2135 with BOTH passport_ticket AND verify_ticket -> scene 23 + passport_ticket -> login_by_passport_ticket
        sdk_b = self._sdk()
        sdk_b._ttp_redirect_host = "https://api16-normal-no1a.tiktokv.eu"
        tx_b = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {
                            "error_code": 2135,
                            "passport_ticket": "pt_init_b",
                            "verify_ticket": "vt_should_not_win_b",
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/send_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/check_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"ticket": "pt_ok_b"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login_by_passport_ticket/",
                    headers={"x-tt-token": "xtt_b", "d-ticket": "dt_b"},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "user_id_str": "333444",
                            "sec_user_id": "MS4wLjAB_b",
                            "username": "demo_b",
                            "session_key": "sess_b",
                            "app_id": 1233,
                        },
                    },
                ),
            ]
        )
        sdk_b.client.transport = tx_b
        orch_b = TikTokCredentialLoginOrchestrator(sdk_b, hotmail_fetcher=fake_fetcher)
        res_b = orch_b.login_with_credential(
            "demo_b|StrongPass1|demo@hotmail.com|mpw|M.ref|cid-123",
            elevate_network=True,
            issue_api_key=False,
        )
        self.assertTrue(res_b.success, res_b.error_message)
        self.assertEqual(res_b.session_origin, "mobile_native")
        send_b_form = parse_qs(tx_b.requests[1]["body"].decode("utf-8"), keep_blank_values=True)
        chk_b_form = parse_qs(tx_b.requests[2]["body"].decode("utf-8"), keep_blank_values=True)
        self.assertEqual(xor5_hex_decode(send_b_form["type"][0]), "23")
        self.assertEqual(send_b_form["passport_ticket"][0], "pt_init_b")
        self.assertNotIn("verify_ticket", send_b_form)
        self.assertEqual(xor5_hex_decode(chk_b_form["type"][0]), "23")
        self.assertEqual(chk_b_form["email"][0], "")
        self.assertEqual(chk_b_form["passport_ticket"][0], "pt_init_b")
        self.assertNotIn("verify_ticket", chk_b_form)
        self.assertIn("/passport/user/login_by_passport_ticket/", tx_b.requests[3]["url"])

        # Case C: 2135 send_code(type=23) fails -> immediate fallback to direct email code_login (type=13), single OTP poll
        fake_fetcher.poll_tiktok_otp.reset_mock()
        sdk_c = self._sdk()
        sdk_c._ttp_redirect_host = "https://api16-normal-no1a.tiktokv.eu"
        tx_c = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {
                            "error_code": 2135,
                            "passport_ticket": "pt_init_c",
                            "verify_ticket": "vt_init_c",
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/send_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 4, "description": "bad param"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/send_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/app/email/code_login/",
                    headers={"x-tt-token": "xtt_c", "d-ticket": "dt_c"},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "user_id_str": "555666",
                            "sec_user_id": "MS4wLjAB_c",
                            "username": "demo_c",
                            "session_key": "sess_c",
                            "app_id": 1233,
                        },
                    },
                ),
            ]
        )
        sdk_c.client.transport = tx_c
        orch_c = TikTokCredentialLoginOrchestrator(sdk_c, hotmail_fetcher=fake_fetcher)
        res_c = orch_c.login_with_credential(
            "demo_c|StrongPass1|demo@hotmail.com|mpw|M.ref|cid-123",
            elevate_network=True,
            issue_api_key=False,
        )
        self.assertTrue(res_c.success, res_c.error_message)
        self.assertEqual(res_c.session_origin, "mobile_native")
        self.assertEqual(res_c.step_completed, "hotmail_email_code_login")
        self.assertEqual(fake_fetcher.poll_tiktok_otp.call_count, 1)
        self.assertEqual(res_c.flow_steps["2a_send_email_otp_passport_ticket"]["error_code"], 4)
        fb_send_form = parse_qs(tx_c.requests[2]["body"].decode("utf-8"), keep_blank_values=True)
        self.assertEqual(xor5_hex_decode(fb_send_form["type"][0]), "13")
        self.assertEqual(xor5_hex_decode(fb_send_form["email"][0]), "demo@hotmail.com")
        self.assertEqual(fb_send_form["use_passport_ticket"][0], "1")
        self.assertNotIn("passport_ticket", fb_send_form)
        self.assertNotIn("verify_ticket", fb_send_form)
        cl_c_form = parse_qs(tx_c.requests[3]["body"].decode("utf-8"), keep_blank_values=True)
        self.assertEqual(xor5_hex_decode(cl_c_form["type"][0]), "13")
        self.assertIn("/passport/app/email/code_login/", tx_c.requests[3]["url"])

    def test_cloud_token_and_device_one_login_apk_wire_parity_and_session_isolation(self) -> None:
        sdk = self._sdk()
        sdk._device_redirect_info = "pre_login_redir"
        sdk._ttp_redirect_host = "https://api16-normal-no1a.tiktokv.eu"
        sdk._x_tt_token = "xtt_live"
        sdk.cookie_jar.set_cookie("sessionid", "sess_live", domain=".tiktokv.eu")

        en_req = sdk.native_auth.prepare_cloud_token_enable(ts=1795654565)
        en_q = parse_qs(urlparse(en_req["url"]).query, keep_blank_values=True)
        self.assertNotIn("device_redirect_info", en_q)
        self.assertNotIn("x-tt-bypass-dp", en_req["headers"])
        self.assertEqual(en_req["headers"].get("x-ss-dp"), "1233")
        self.assertEqual(en_req["headers"].get("x-tt-token"), "xtt_live")

        for kw in ({"uid": "77180001"}, {"user_id": "77180001"}):
            ctl_req = sdk.native_auth.prepare_cloud_token_login("ct_tok_9", ts=1795654565, **kw)
            ctl_form = parse_qs(ctl_req["body"].decode("utf-8"), keep_blank_values=True)
            self.assertEqual(ctl_form["user_id"][0], "77180001")
            self.assertEqual(ctl_form["aid"][0], "1233")
            self.assertEqual(ctl_form["cloud_token"][0], "ct_tok_9")
            self.assertEqual(ctl_form["scene"][0], "2")
            self.assertEqual(ctl_form["client_rec"][0], "")
            self.assertEqual(ctl_form["account_sdk_source"][0], "app")
            self.assertEqual(ctl_form["multi_login"][0], "1")
            self.assertNotIn("uid", ctl_form)
            self.assertNotIn("sec_user_id", ctl_form)

        ol_req = sdk.native_auth.prepare_device_one_login(
            "MS4wLjAB_sec",
            "dtkt_raw_1",
            last_login_way=4,
            last_login_time=1795654500,
            last_login_platform="email",
            ts=1795654565,
        )
        self.assertEqual(ol_req["method"], "GET")
        self.assertIn("/passport/device/one_login/", ol_req["url"])
        ol_q = parse_qs(urlparse(ol_req["url"]).query, keep_blank_values=True)
        self.assertEqual(ol_q["encrypted"][0], "1")
        self.assertEqual(ol_q["mix_mode"][0], "1")
        self.assertEqual(ol_q["sec_user_id"][0], "MS4wLjAB_sec")
        self.assertEqual(xor5_hex_decode(ol_q["d_ticket"][0]), "dtkt_raw_1")
        self.assertEqual(ol_q["last_login_way"][0], "4")
        self.assertEqual(ol_q["last_login_time"][0], "1795654500")
        self.assertEqual(ol_q["last_login_platform"][0], "email")

        ol_plain = sdk.native_auth.prepare_device_one_login(
            "",
            "dtkt_raw_1",
            encrypted=False,
            user_id="77180001",
            ts=1795654565,
        )
        ol_plain_q = parse_qs(urlparse(ol_plain["url"]).query, keep_blank_values=True)
        self.assertEqual(ol_plain_q["encrypted"][0], "0")
        self.assertEqual(ol_plain_q["user_id"][0], "77180001")
        self.assertNotIn("sec_user_id", ol_plain_q)

        drs_req = sdk.native_auth.prepare_device_record_status_set(1, ts=1795654565)
        self.assertEqual(drs_req["method"], "POST")
        self.assertIn("/passport/user/device_record_status/set/", drs_req["url"])
        self.assertEqual(parse_qs(drs_req["body"].decode("utf-8"))["user_device_record_status"][0], "1")

        tu_req = sdk.native_auth.prepare_device_trust_users(
            last_sec_user_id="MS4wLjAB_sec",
            d_ticket="dtkt_raw_1",
            last_login_way=4,
            last_login_time=1795654500,
            last_login_platform="email",
            ts=1795654565,
        )
        self.assertEqual(tu_req["method"], "POST")
        self.assertIn("/passport/device/trust_users/", tu_req["url"])
        tu_form = parse_qs(tu_req["body"].decode("utf-8"), keep_blank_values=True)
        self.assertEqual(tu_form["last_sec_user_id"][0], "MS4wLjAB_sec")
        self.assertEqual(tu_form["d_ticket"][0], "dtkt_raw_1")
        self.assertEqual(tu_form["last_login_way"][0], "4")
        self.assertEqual(tu_form["last_login_time"][0], "1795654500")
        self.assertEqual(tu_form["last_login_platform"][0], "email")

        sv_req = sdk.native_auth.prepare_shark_safe_verify_for_cloud_token(ts=1795654565)
        self.assertEqual(sv_req["method"], "POST")
        self.assertIn("/passport/shark/safe_verify/", sv_req["url"])
        sv_form = parse_qs(sv_req["body"].decode("utf-8"), keep_blank_values=True)
        self.assertEqual(sv_form["scene"][0], "")
        self.assertEqual(sv_form["target"][0], "enable_cloud_token_login")

        lo_req = sdk.native_auth.prepare_user_logout(logout_from="user_logout", ts=1795654565)
        self.assertEqual(lo_req["method"], "POST")
        self.assertIn("/passport/user/logout/", lo_req["url"])
        self.assertEqual(parse_qs(lo_req["body"].decode("utf-8"))["logout_from"][0], "user_logout")

        sdk2 = self._sdk()
        sdk2._device_redirect_info = "stale_redir_1"
        sdk2._cloud_token = "ct_keep_1"
        sdk2.cookie_jar.set_cookie("tt_ticket_guard_has_set_public_key", "1", domain=".tiktokv.eu")
        sdk2.cookie_jar.set_cookie("sessionid_ss", "ss_1", domain=".tiktokv.eu")
        sdk2.cookie_jar.set_cookie("sid_tt", "st_1", domain=".tiktokv.eu")
        sdk2.cookie_jar.set_cookie("sid_guard", "sg_1", domain=".tiktokv.eu")
        sdk2.cookie_jar.set_cookie("uid_tt", "ut_1", domain=".tiktokv.eu")
        sdk2.cookie_jar.set_cookie("uid_tt_ss", "uts_1", domain=".tiktokv.eu")
        sdk2.cookie_jar.set_cookie("tt_session_tlb_tag", "tlb_1", domain=".tiktokv.eu")
        sdk2.cookie_jar.set_cookie("multi_sids", "1:a", domain=".tiktokv.eu")
        resp = ApiResponse(
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/passport/app/email/code_login/",
            headers={
                "x-tt-token": "xtt_fresh_1",
                "set-cookie": "d_ticket=abc%2B123%3D; Path=/, sessionid=sess_fresh_1; Path=/, store-idc=no1a; Path=/",
            },
            body=b"{}",
            json_data={"message": "success", "data": {"session_key": "sess_fresh_1", "error_code": 0}},
        )
        sdk2._harvest_response_security_keys(resp)
        self.assertEqual(sdk2._d_ticket, "abc+123=")
        self.assertEqual(sdk2._device_redirect_info, "")

        sdk2.clear_user_session_for_relogin()
        self.assertEqual(sdk2._x_tt_token, "")
        self.assertEqual(sdk2._d_ticket, "abc+123=")
        self.assertEqual(sdk2._cloud_token, "ct_keep_1")
        jar_after = {**sdk2.client.export_cookies(), **sdk2.cookie_jar.export_dict()}
        for sess_k in (
            "sessionid",
            "sessionid_ss",
            "sid_tt",
            "sid_guard",
            "uid_tt",
            "uid_tt_ss",
            "tt_session_tlb_tag",
            "multi_sids",
        ):
            self.assertNotIn(sess_k, jar_after)
        self.assertEqual(jar_after.get("store-idc"), "no1a")
        self.assertEqual(jar_after.get("tt_ticket_guard_has_set_public_key"), "1")
        self.assertEqual(jar_after.get("d_ticket"), "abc%2B123%3D")

    def test_try_enable_cloud_token_defers_on_safe_verify_2029_and_enforces_cooldown(self) -> None:
        import time as _time

        sdk = self._sdk()
        sdk._session_id = "sid_1"
        sdk._x_tt_token = "xtt_1"
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/shark/safe_verify/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {"safe": False, "error_code": 2029, "safe_verify_ticket": "svt_secret"},
                    },
                ),
            ]
        )
        sdk.client.transport = tx
        now_before = int(_time.time())
        status = sdk.native_auth.try_enable_cloud_token_if_safe()
        self.assertEqual(status["status"], "deferred_device_trust")
        self.assertFalse(status["enabled"])
        self.assertFalse(status["safe"])
        self.assertEqual(status["error_code"], 2029)
        self.assertNotIn("svt_secret", json.dumps(status))
        self.assertEqual(len(tx.requests), 1)
        self.assertIn("/passport/shark/safe_verify/", tx.requests[0]["url"])
        self.assertGreater(status["retry_after"], now_before)

        reloaded = self.store.get(self.reg.device_id)
        assert reloaded is not None
        self.assertGreater(reloaded.cloud_token_retry_after, now_before)

        status2 = sdk.native_auth.try_enable_cloud_token_if_safe()
        self.assertEqual(status2["status"], "deferred_cooldown")
        self.assertFalse(status2["enabled"])
        self.assertEqual(len(tx.requests), 1)

    def test_try_enable_cloud_token_succeeds_after_safe_true_and_retries_csrf_2035(self) -> None:
        sdk = self._sdk()
        sdk._session_id = "sid_1"
        sdk._x_tt_token = "xtt_1"
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/shark/safe_verify/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"safe": True, "error_code": 0}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/cloud_token/enable/",
                    headers={"set-cookie": "passport_csrf_token=csrf_rot_99; Path=/"},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2035, "description": "csrf"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/cloud_token/enable/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"cloud_token": "ct_fresh_secret_99"}},
                ),
            ]
        )
        sdk.client.transport = tx
        status = sdk.native_auth.try_enable_cloud_token_if_safe()
        self.assertEqual(status["status"], "enabled")
        self.assertTrue(status["enabled"])
        self.assertTrue(status["has_cloud_token"])
        self.assertNotIn("ct_fresh_secret_99", json.dumps(status))
        self.assertEqual(len(tx.requests), 3)
        first_enable_form = parse_qs(tx.requests[1]["body"].decode("utf-8"))
        self.assertEqual(first_enable_form["source"][0], "9")
        retry_hdrs = {str(k).lower(): str(v) for k, v in tx.requests[2]["headers"].items()}
        self.assertEqual(retry_hdrs.get("x-tt-passport-csrf-token"), "csrf_rot_99")
        reloaded = self.store.get(self.reg.device_id)
        assert reloaded is not None
        self.assertEqual(reloaded.cloud_token, "ct_fresh_secret_99")
        self.assertEqual(reloaded.cloud_token_retry_after, 0)

    def test_try_enable_cloud_token_rate_limit_7_sets_cooldown(self) -> None:
        import time as _time

        sdk = self._sdk()
        sdk._session_id = "sid_1"
        sdk._x_tt_token = "xtt_1"
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/shark/safe_verify/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"safe": True, "error_code": 0}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/cloud_token/enable/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 7, "description": "try later"}},
                ),
            ]
        )
        sdk.client.transport = tx
        now_before = int(_time.time())
        status = sdk.native_auth.try_enable_cloud_token_if_safe()
        self.assertEqual(status["status"], "deferred_rate_limit")
        self.assertFalse(status["enabled"])
        self.assertEqual(status["error_code"], 7)
        self.assertGreater(status["retry_after"], now_before)
        reloaded = self.store.get(self.reg.device_id)
        assert reloaded is not None
        self.assertGreater(reloaded.cloud_token_retry_after, now_before)

    def test_execute_cloud_token_login_handles_2035_8_10_and_2029(self) -> None:
        sdk = self._sdk()
        sdk._cloud_token = "ct_old_1"
        self.store.update_security_keys(self.reg.device_id, cloud_token="ct_old_1")
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/cloud_token/login/",
                    headers={"set-cookie": "passport_csrf_token=csrf_ct_1; Path=/"},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2035, "description": "csrf"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/cloud_token/login/",
                    headers={"x-tt-token": "xtt_ct_ok"},
                    body=b"{}",
                    json_data={"message": "success", "data": {"user_id_str": "123", "session_key": "sk_ok", "app_id": 1233}},
                ),
            ]
        )
        sdk.client.transport = tx
        res, meta = sdk.native_auth.execute_cloud_token_login("ct_old_1", user_id="123")
        self.assertTrue(res.success)
        self.assertTrue(meta.get("csrf_retried"))
        self.assertEqual(len(tx.requests), 2)
        self.assertEqual(
            {str(k).lower(): str(v) for k, v in tx.requests[1]["headers"].items()}.get("x-tt-passport-csrf-token"),
            "csrf_ct_1",
        )

        for code in (8, 10):
            sdk._cloud_token = f"ct_exp_{code}"
            self.store.update_security_keys(self.reg.device_id, cloud_token=f"ct_exp_{code}")
            sdk.client.transport = _DummyTransport(
                [
                    ApiResponse(
                        status_code=200,
                        url="https://api16-normal-no1a.tiktokv.eu/passport/cloud_token/login/",
                        headers={},
                        body=b"{}",
                        json_data={"message": "error", "data": {"error_code": code, "description": "expired"}},
                    )
                ]
            )
            res_exp, meta_exp = sdk.native_auth.execute_cloud_token_login(f"ct_exp_{code}", user_id="123")
            self.assertFalse(res_exp.success)
            self.assertTrue(meta_exp.get("cloud_token_invalidated"))
            self.assertEqual(sdk._cloud_token, "")
            reloaded = self.store.get(self.reg.device_id)
            assert reloaded is not None
            self.assertEqual(reloaded.cloud_token, "")

        sdk.client.transport = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/cloud_token/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2029, "description": "untrusted"}},
                )
            ]
        )
        res_ut, meta_ut = sdk.native_auth.execute_cloud_token_login("ct_ut", user_id="123")
        self.assertFalse(res_ut.success)
        self.assertEqual(res_ut.step, "device_untrusted_for_one_click")
        self.assertTrue(meta_ut.get("device_untrusted_for_one_click"))

    def test_execute_device_one_login_classifies_error_11_as_deprecated(self) -> None:
        sdk = self._sdk()
        sdk.client.transport = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/device/one_login/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {"error_code": 11, "description": "This app is not supported"},
                    },
                )
            ]
        )
        res, meta = sdk.native_auth.execute_device_one_login("MS4wLjAB_sec", "dtkt_1")
        self.assertFalse(res.success)
        self.assertEqual(res.error_code, 11)
        self.assertEqual(res.step, "device_one_login_unsupported")
        self.assertTrue(meta.get("deprecated_endpoint"))

    def test_cli_auto_fallback_device_one_login_prefer_cloud_token_and_enable_flag(self) -> None:
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from src.feature_suites import DualFormatLoginResult
        from src.sdk import main

        sdk = self._sdk()
        sdk._cloud_token = "ct_stale_cli"
        self.store.update_security_keys(self.reg.device_id, cloud_token="ct_stale_cli")
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/cloud_token/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 8, "description": "expired"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/shark/safe_verify/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"safe": False, "error_code": 2029}},
                ),
            ]
        )
        sdk.client.transport = tx
        fake_cred_res = DualFormatLoginResult(
            success=True,
            login_mode="password",
            step_completed="password_login",
            account_id="123",
            username="u1",
            device_id=self.reg.device_id,
            install_id=self.reg.install_id,
            session_id="sk_new",
            x_tt_token="xtt_new",
            is_mobile_ready=True,
            session_origin="mobile_native",
        )
        with (
            patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
            patch.object(sdk, "ensure_veteran_trust_ready"),
            patch.object(sdk, "login_account_credential", return_value=fake_cred_res) as mock_cred,
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(
                    [
                        "--db",
                        str(self.db_path),
                        "login-account",
                        "--method",
                        "auto",
                        "--credential",
                        "u1|Pass123!",
                        "--live",
                        "--enable-cloud-token",
                    ]
                )
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["success"])
        self.assertEqual(parsed["cloud_token_status"], "deferred_device_trust")
        self.assertNotIn("cloud_token_enable_warning", parsed)
        mock_cred.assert_called_once()
        self.assertEqual(sdk._cloud_token, "")

        sdk2 = self._sdk()
        sdk2._cloud_token = "ct_good_cli"
        tx2 = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/cloud_token/login/",
                    headers={"x-tt-token": "xtt_one"},
                    body=b"{}",
                    json_data={"message": "success", "data": {"user_id_str": "123", "session_key": "sk_one", "app_id": 1233}},
                )
            ]
        )
        sdk2.client.transport = tx2
        with patch("src.sdk.TikTokSDK.from_store", return_value=sdk2):
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main(
                    [
                        "--db",
                        str(self.db_path),
                        "login-account",
                        "--method",
                        "device-one-login",
                        "--live",
                    ]
                )
        self.assertEqual(rc2, 0)
        parsed2 = json.loads(buf2.getvalue())
        self.assertTrue(parsed2["success"])
        self.assertEqual(parsed2["login_mode"], "cloud-token")
        self.assertIn("/passport/cloud_token/login/", tx2.requests[0]["url"])

    def test_token_beat_enable_cloud_token_attaches_minted_token_and_respects_cooldown(self) -> None:
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from src.cookie_bridge import TokenBeatResult
        from src.sdk import _attach_rotated_mobile_session_fields, main

        sdk = self._sdk()
        sdk._cloud_token = ""
        sdk._d_ticket = "dt_beat_1"
        sdk._cloud_token_retry_after = 0
        sdk.client.transport = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/shark/safe_verify/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"safe": True, "error_code": 0}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/cloud_token/enable/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"cloud_token": "ct_from_beat_1"}},
                ),
            ]
        )
        fake_beat = TokenBeatResult(
            success=True,
            user_id="123",
            x_tt_token="xtt_beat_1",
            cluster_used="https://api16-normal-no1a.tiktokv.eu",
            store_idc="no1a",
            store_country="es",
            raw_data={"message": "success", "_http_status": 200, "data": {"error_code": 0}},
        )
        with (
            patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
            patch.object(sdk.token_beat_manager, "execute_token_beat", return_value=fake_beat),
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(
                    [
                        "--db",
                        str(self.db_path),
                        "token-beat",
                        "--enable-cloud-token",
                    ]
                )
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["cloud_token_status"], "enabled")
        self.assertEqual(parsed["cloud_token"], "ct_from_beat_1")
        self.assertEqual(parsed["d_ticket"], "dt_beat_1")

        empty_sdk = self._sdk()
        empty_sdk._cloud_token = ""
        empty_sdk._d_ticket = ""
        out_empty = _attach_rotated_mobile_session_fields({}, empty_sdk)
        self.assertNotIn("cloud_token", out_empty)
        self.assertNotIn("d_ticket", out_empty)

    def test_generate_totp_code_supports_otpauth_uri_and_rejects_invalid(self) -> None:
        from src.feature_suites import generate_totp_code

        expected = generate_totp_code("JBSWY3DPEHPK3PXP", timestamp=1_700_000_005)
        uri = "otpauth://totp/TikTok:user1?secret=jbsw%20y3dp-ehpk-3pxp%3D%3D&issuer=TikTok"
        self.assertEqual(generate_totp_code(uri, timestamp=1_700_000_005), expected)
        self.assertEqual(generate_totp_code("123456", timestamp=1_700_000_005), "123456")
        with self.assertRaises(ValueError):
            generate_totp_code("otpauth://totp/TikTok:user1?issuer=TikTok", timestamp=1_700_000_005)
        with self.assertRaises(ValueError):
            generate_totp_code("otpauth://totp/TikTok:user1?secret=INVALID!89", timestamp=1_700_000_005)

    def test_parse_dual_login_credential_supports_combined_totp_and_hotmail(self) -> None:
        from src.feature_suites import DualCredentialMode, parse_dual_login_credential

        line7 = "u1|pw1|JBSWY3DPEHPK3PXP|u1@hotmail.com|mpw|M.C5_rtok|9e5f94bc-e8a4-4e73-b8be-63364c29d753|rec@example.com"
        parsed = parse_dual_login_credential(line7)
        self.assertEqual(parsed.login_mode, DualCredentialMode.TOTP_2FA)
        self.assertEqual(parsed.totp_secret, "JBSWY3DPEHPK3PXP")
        self.assertEqual(parsed.hotmail_email, "u1@hotmail.com")
        self.assertEqual(parsed.hotmail_password, "mpw")
        self.assertEqual(parsed.hotmail_refresh_token, "M.C5_rtok")
        self.assertEqual(parsed.hotmail_client_id, "9e5f94bc-e8a4-4e73-b8be-63364c29d753")
        self.assertTrue(parsed.has_hotmail_oauth_credentials)
        self.assertEqual(parsed.recovery_email, "rec@example.com")

        line6 = "u2|pw2|JBSWY3DPEHPK3PXP|u2@hotmail.com|M.C5_rt2|9e5f94bc-e8a4-4e73-b8be-63364c29d753"
        parsed6 = parse_dual_login_credential(line6)
        self.assertEqual(parsed6.login_mode, DualCredentialMode.TOTP_2FA)
        self.assertTrue(parsed6.has_hotmail_oauth_credentials)
        self.assertEqual(parsed6.hotmail_password, "pw2")

        line4 = "u3|pw3|JBSWY3DPEHPK3PXP|u3@hotmail.com"
        parsed4 = parse_dual_login_credential(
            line4,
            hotmail_accounts_map={"u3@hotmail.com": "mp3|rt3|cid3"},
        )
        self.assertEqual(parsed4.login_mode, DualCredentialMode.TOTP_2FA)
        self.assertTrue(parsed4.has_hotmail_oauth_credentials)
        self.assertEqual(parsed4.hotmail_refresh_token, "rt3")

    def test_totp_2fa_failover_csrf_retry_and_forwards_not_login_ticket_and_profile_key(self) -> None:
        sdk = self._sdk()
        sdk.client.import_cookies({"passport_csrf_token": "csrf_old"})
        sdk._ttp_redirect_host = "https://api16-normal-useast5.tiktokv.us"
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {
                            "error_code": 2046,
                            "verify_ticket": "vt_2046",
                            "not_login_ticket": "nlt_2046",
                            "profile_key": "pk_2046",
                            "default_verify_way": "totp_verify",
                            "verify_ways": [{"verify_way": "totp_verify"}, {"verify_way": "email_verify"}],
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/totp/verify_without_login/",
                    headers={},
                    body=b"",
                    json_data={},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast2a.tiktokv.com/passport/totp/verify_without_login/",
                    headers={"set-cookie": "passport_csrf_token=csrf_new; Path=/"},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2035, "description": "csrf expired"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/totp/verify_without_login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"ticket": "tkt_from_data"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/user/login/",
                    headers={"x-tt-token": "xtt_ok", "set-cookie": "sessionid=s_ok; Path=/"},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {"user_id_str": "42", "username": "u_2fa", "session_key": "s_ok", "app_id": 1233},
                    },
                ),
            ]
        )
        sdk.client.transport = tx
        res = sdk.credential_login.login_with_credential(
            "u_2fa|StrongPass1|JBSWY3DPEHPK3PXP",
            elevate_network=True,
            issue_api_key=False,
            ts=1_700_000_010,
        )
        self.assertTrue(res.success, res.error_message)
        self.assertTrue(res.flow_steps.get("2a_totp_csrf_retried"))
        retry_form = parse_qs(tx.requests[4]["body"].decode("utf-8"))
        self.assertEqual(retry_form["verify_ticket"][0], "tkt_from_data")
        self.assertEqual(retry_form["not_login_ticket"][0], "nlt_2046")
        self.assertEqual(retry_form["profile_key"][0], "pk_2046")

    def test_totp_2fa_boundary_sleep_and_clock_skew_single_retry_no_retry_on_captcha(self) -> None:
        from unittest.mock import patch
        from src.feature_suites import generate_totp_code

        sdk = self._sdk()
        sdk._ttp_redirect_host = "https://api16-normal-useast5.tiktokv.us"
        sleeps: list[float] = []
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2046, "verify_ticket": "vt_b"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/totp/verify_without_login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2047, "description": "invalid verification code"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/totp/verify_without_login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"ticket": "vt_skew_ok"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/user/login/",
                    headers={"x-tt-token": "xtt_sk", "set-cookie": "sessionid=s_sk; Path=/"},
                    body=b"{}",
                    json_data={"message": "success", "data": {"user_id_str": "50", "session_key": "s_sk", "app_id": 1233}},
                ),
            ]
        )
        sdk.client.transport = tx
        with patch("src.feature_suites.time.time", return_value=1_700_000_008.0):
            res = sdk.credential_login.login_with_credential(
                "u_sk|StrongPass1|JBSWY3DPEHPK3PXP",
                elevate_network=True,
                issue_api_key=False,
                sleep_fn=sleeps.append,
            )
        self.assertTrue(res.success, res.error_message)
        self.assertTrue(any(s >= 2.0 for s in sleeps), f"expected boundary sleep, got {sleeps}")
        first_code = parse_qs(tx.requests[1]["body"].decode("utf-8"))["code"][0]
        second_code = parse_qs(tx.requests[2]["body"].decode("utf-8"))["code"][0]
        self.assertEqual(first_code, generate_totp_code("JBSWY3DPEHPK3PXP", timestamp=1_700_000_008))
        self.assertEqual(second_code, generate_totp_code("JBSWY3DPEHPK3PXP", timestamp=1_700_000_038))
        self.assertTrue(res.flow_steps.get("2a_totp_skew_retry", {}).get("success"))

        sdk_cap = self._sdk()
        sdk_cap._ttp_redirect_host = "https://api16-normal-useast5.tiktokv.us"
        tx_cap = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2046, "verify_ticket": "vt_c"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/totp/verify_without_login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 1105, "description": "captcha"}},
                ),
            ]
        )
        sdk_cap.client.transport = tx_cap
        res_cap = sdk_cap.credential_login.login_with_credential(
            "u_cap|StrongPass1|JBSWY3DPEHPK3PXP",
            elevate_network=True,
            issue_api_key=False,
            ts=1_700_000_010,
        )
        self.assertFalse(res_cap.success)
        self.assertEqual(len(tx_cap.requests), 2)

    def test_totp_2fa_2046_without_totp_way_returns_not_bound_or_falls_back_to_hotmail(self) -> None:
        from unittest.mock import patch
        from src.feature_suites import HotmailOtpFetchResult

        sdk = self._sdk()
        sdk._ttp_redirect_host = "https://api16-normal-useast5.tiktokv.us"
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {
                            "error_code": 2046,
                            "verify_ticket": "vt_nb",
                            "default_verify_way": "mobile_sms_verify",
                            "verify_ways": [{"verify_way": "mobile_sms_verify"}],
                        },
                    },
                )
            ]
        )
        sdk.client.transport = tx
        res = sdk.credential_login.login_with_credential(
            "u_nb|StrongPass1|JBSWY3DPEHPK3PXP",
            elevate_network=True,
            issue_api_key=False,
            ts=1_700_000_010,
        )
        self.assertFalse(res.success)
        self.assertEqual(res.step_completed, "totp_not_bound_on_account")
        self.assertIn("mobile_sms_verify", res.error_message)
        self.assertEqual(len(tx.requests), 1)

        sdk_fb = self._sdk()
        sdk_fb._ttp_redirect_host = "https://api16-normal-useast5.tiktokv.us"
        tx_fb = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {
                            "error_code": 2046,
                            "verify_ticket": "vt_fb",
                            "not_login_ticket": "nlt_fb",
                            "default_verify_way": "email_verify",
                            "verify_ways": [{"verify_way": "email_verify"}],
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/email/send_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/email/check_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"ticket": "tkt_email_fb"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/user/login/",
                    headers={"x-tt-token": "xtt_fb", "set-cookie": "sessionid=s_fb; Path=/"},
                    body=b"{}",
                    json_data={"message": "success", "data": {"user_id_str": "61", "session_key": "s_fb", "app_id": 1233}},
                ),
            ]
        )
        sdk_fb.client.transport = tx_fb
        fake_otp = HotmailOtpFetchResult(success=True, email="u_fb@hotmail.com", otp_code="654321")
        with (
            patch.object(sdk_fb.credential_login.hotmail_fetcher, "snapshot_seen_message_ids", return_value=set()),
            patch.object(sdk_fb.credential_login.hotmail_fetcher, "poll_tiktok_otp", return_value=fake_otp),
        ):
            res_fb = sdk_fb.credential_login.login_with_credential(
                "u_fb|StrongPass1|JBSWY3DPEHPK3PXP|u_fb@hotmail.com|mpw|M.C5_rt|9e5f94bc-e8a4-4e73-b8be-63364c29d753",
                elevate_network=True,
                issue_api_key=False,
                ts=1_700_000_010,
            )
        self.assertTrue(res_fb.success, res_fb.error_message)
        self.assertEqual(sum(1 for r in tx_fb.requests if "/passport/user/login/" in r["url"]), 2)

    def test_pre_login_follows_returned_region_domain_on_second_probe(self) -> None:
        sdk = self._sdk()
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/app/region/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"domain": "api16-normal-no1a.tiktokv.eu"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/app/region/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "domain": "api16-normal-no1a.tiktokv.eu",
                            "device_redirect_info": "tok_eu_2",
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/pre_check/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"login_page": 1}},
                ),
            ]
        )
        sdk.client.transport = tx
        summary = sdk.native_auth.run_pre_login_region_and_check("demo_region_user")
        self.assertEqual(summary["region_probes"], 2)
        self.assertIn("api16-normal-no1a.tiktokv.eu/passport/app/region/", tx.requests[1]["url"])

    def test_cli_login_account_redacts_otp_code_used_and_sends_auth_broadcast(self) -> None:
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from src.feature_suites import DualFormatLoginResult
        from src.sdk import main

        sdk = self._sdk()
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/app/auth_broadcast/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                )
            ]
        )
        sdk.client.transport = tx
        sdk._ttp_redirect_host = "https://api16-normal-useast5.tiktokv.us"
        fake_res = DualFormatLoginResult(
            success=True,
            login_mode="totp_2fa",
            step_completed="totp_2fa_retry_login",
            account_id="99",
            username="u_cli",
            sec_user_id="MS4wLjAB_cli",
            device_id=self.reg.device_id,
            install_id=self.reg.install_id,
            session_id="sess_cli",
            x_tt_token="xtt_cli",
            otp_code_used="482913",
            is_mobile_ready=True,
            persisted_in_store=True,
            session_origin="mobile_native",
        )
        cred_file = Path(self.tmp.name) / "cred.txt"
        cred_file.write_text("u_cli|StrongPass1|JBSWY3DPEHPK3PXP\n", encoding="utf-8")
        proxy_file = Path(self.tmp.name) / "proxy.txt"
        proxy_file.write_text("http://127.0.0.1:8080\n", encoding="utf-8")
        with (
            patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
            patch.object(sdk, "align_proxy_and_warn_geo"),
            patch.object(sdk, "ensure_veteran_trust_ready"),
            patch.object(sdk, "login_account_credential", return_value=fake_res),
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(
                    [
                        "--db",
                        str(self.db_path),
                        "login-account",
                        "--credential-file",
                        str(cred_file),
                        "--proxy-file",
                        str(proxy_file),
                        "--live",
                    ]
                )
        self.assertEqual(rc, 0)
        raw_out = buf.getvalue()
        self.assertNotIn("482913", raw_out)
        parsed = json.loads(raw_out)
        self.assertNotIn("otp_code_used", parsed)
        self.assertTrue(parsed["used_totp"])
        self.assertEqual(len(tx.requests), 1)
        self.assertIn("/passport/app/auth_broadcast/", tx.requests[0]["url"])
        bc_form = parse_qs(tx.requests[0]["body"].decode("utf-8"))
        self.assertEqual(bc_form["pre_path"][0], "/passport/user/login/")
        self.assertEqual(bc_form["final_domain"][0], "api16-normal-useast5.tiktokv.us")

    def test_security_review_regressions_ssrf_repr_cookie_collision_dryrun_and_neg_skew(self) -> None:
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from src.api_catalog import is_allowed_tiktok_hostname, validate_tiktok_https_base_url
        from src.feature_suites import DualFormatLoginResult, generate_totp_code, parse_dual_login_credential
        from src.sdk import main

        for bad_host in (
            r"evil.com\.tiktokv.com",
            "169.254.169.254?.tiktokv.com",
            "127.0.0.1#.tiktokv.com",
            ".tiktokv.com",
            "bad host.tiktokv.com",
        ):
            self.assertFalse(is_allowed_tiktok_hostname(bad_host), f"must reject {bad_host!r}")
        for bad_url in (
            "https://169.254.169.254?.tiktokv.com",
            "https://127.0.0.1#.tiktokv.com",
            r"https://evil.com\.tiktokv.com",
            "https://api16-normal-useast5.tiktokv.us:8443",
            "https://user:pw@api16-normal-useast5.tiktokv.us",
            "https://api16-normal-useast5.tiktokv.us/extra",
        ):
            with self.assertRaises(ValueError, msg=f"must reject {bad_url!r}"):
                validate_tiktok_https_base_url(bad_url, allow_loopback=False)

        with self.assertRaises(ValueError):
            generate_totp_code("otpauth://hotp/TikTok:u?secret=JBSWY3DPEHPK3PXP")
        with self.assertRaises(ValueError):
            generate_totp_code("otpauth://totp/TikTok:u?secret=JBSWY3DPEHPK3PXP&secret=KRSXG5CTMVRXEZLU")

        combined = parse_dual_login_credential(
            "u1|pw1|JBSWY3DPEHPK3PXP|u1@hotmail.com|MailSecret!9|M.C5_refresh_tok_secret|9e5f94bc-e8a4-4e73-b8be-63364c29d753|rec@example.com"
        )
        r = repr(combined)
        self.assertNotIn("MailSecret!9", r)
        self.assertNotIn("M.C5_refresh_tok_secret", r)
        self.assertEqual(combined.extra_fields, ("rec@example.com",))

        cookie_trail = parse_dual_login_credential(
            "u1|pw1|JBSWY3DPEHPK3PXP|rec@example.com|store-idc=useast5; sessionid=abc_very_long_cookie_value|note"
        )
        self.assertFalse(cookie_trail.has_hotmail_oauth_credentials)
        self.assertEqual(cookie_trail.recovery_email, "rec@example.com")
        self.assertEqual(cookie_trail.inferred_store_idc, "useast5")

        sdk = self._sdk()
        cred_file = Path(self.tmp.name) / "cred_dry.txt"
        cred_file.write_text("u_dry|StrongPass1|JBSWY3DPEHPK3PXP\n", encoding="utf-8")
        with patch("src.sdk.TikTokSDK.from_store", return_value=sdk):
            buf_dry = io.StringIO()
            with redirect_stdout(buf_dry):
                rc_dry = main(["--db", str(self.db_path), "login-account", "--credential-file", str(cred_file)])
        self.assertEqual(rc_dry, 0)
        dry_json = json.loads(buf_dry.getvalue())
        self.assertNotIn("generated_totp_code", dry_json)
        self.assertTrue(dry_json["has_generated_totp"])

        proxy_file = Path(self.tmp.name) / "proxy_em.txt"
        proxy_file.write_text("http://127.0.0.1:8080\n", encoding="utf-8")
        fake_email_res = DualFormatLoginResult(
            success=True,
            login_mode="hotmail_otp",
            step_completed="hotmail_email_code_login",
            account_id="88",
            username="u_em",
            otp_code_used="112233",
            hotmail_email="u_em@hotmail.com",
            session_origin="mobile_native",
        )
        with (
            patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
            patch.object(sdk, "align_proxy_and_warn_geo"),
            patch.object(sdk, "ensure_veteran_trust_ready"),
            patch.object(sdk, "login_account_credential", return_value=fake_email_res),
        ):
            buf_em = io.StringIO()
            with redirect_stdout(buf_em):
                rc_em = main([
                    "--db", str(self.db_path), "login-account",
                    "--credential-file", str(cred_file),
                    "--proxy-file", str(proxy_file), "--live",
                ])
        self.assertEqual(rc_em, 0)
        em_raw = buf_em.getvalue()
        self.assertNotIn("112233", em_raw)
        em_json = json.loads(em_raw)
        self.assertFalse(em_json["used_totp"])

        sdk_neg = self._sdk()
        sdk_neg._ttp_redirect_host = "https://api16-normal-useast5.tiktokv.us"
        tx_neg = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2046, "verify_ticket": "vt_n"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/totp/verify_without_login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2047, "description": "invalid code"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/totp/verify_without_login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"ticket": "vt_n_ok"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/user/login/",
                    headers={"x-tt-token": "xtt_n", "set-cookie": "sessionid=s_n; Path=/"},
                    body=b"{}",
                    json_data={"message": "success", "data": {"user_id_str": "71", "session_key": "s_n", "app_id": 1233}},
                ),
            ]
        )
        sdk_neg.client.transport = tx_neg
        res_neg = sdk_neg.credential_login.login_with_credential(
            "u_n|StrongPass1|JBSWY3DPEHPK3PXP",
            elevate_network=True,
            issue_api_key=False,
            ts=1_700_000_012,
        )
        self.assertTrue(res_neg.success, res_neg.error_message)
        self.assertEqual(
            parse_qs(tx_neg.requests[2]["body"].decode("utf-8"))["code"][0],
            generate_totp_code("JBSWY3DPEHPK3PXP", timestamp=1_700_000_012 - 30),
        )

    def test_qr_login_request_builders_and_clusters_match_apk_contract(self) -> None:
        from src.api_catalog import (
            HOST_AMER_USEAST2A,
            HOST_APAC_ALISG,
            HOST_EU_CLOVER_NO1A,
        )
        from src.passport_native_auth import HOST_AMER_USEAST5, QR_POLL_CLUSTERS

        self.assertEqual(
            QR_POLL_CLUSTERS,
            (HOST_APAC_ALISG, HOST_AMER_USEAST5, HOST_AMER_USEAST2A, HOST_EU_CLOVER_NO1A),
        )
        sdk = self._sdk()
        get_req = sdk.native_auth.prepare_get_qrcode(ts=1795654562)
        get_q = parse_qs(urlparse(get_req["url"]).query)
        self.assertEqual(get_q["service"], ["https://api-va.tiktokv.com"])
        self.assertEqual(get_q["scene"], ["0"])
        self.assertNotIn("x-tt-passport-ticket", {k.lower() for k in get_req["headers"]})
        self.assertNotIn("x-tt-session-sign", {k.lower() for k in get_req["headers"]})

        poll_req = sdk.native_auth.prepare_check_qrconnect(
            "qr_tok_abc",
            device_redirect_info="dri_xyz_123",
            ts=1795654562,
        )
        poll_q = parse_qs(urlparse(poll_req["url"]).query)
        self.assertEqual(poll_q["token"], ["qr_tok_abc"])
        self.assertEqual(poll_q["service"], ["https://api-va.tiktokv.com"])
        self.assertEqual(poll_q["scene"], ["0"])
        self.assertEqual(poll_q["device_redirect_info"], ["dri_xyz_123"])

    def test_execute_get_qrcode_handles_success_challenge_and_redacted_error(self) -> None:
        sdk = self._sdk()
        sdk.client.import_cookies({"sessionid": "stale_sess"})
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/mobile/get_qrcode/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "app_name": "TikTok",
                            "web_name": "TikTok",
                            "qrcode": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
                            "qrcode_index_url": "https://vm.tiktok.com/ZM_secret_qr/",
                            "token": "qr_token_secret_48chars",
                            "device_redirect_info": "dri_secret_171chars",
                            "expire_time": 1_800_000_420,
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/mobile/get_qrcode/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {
                            "error_code": 1105,
                            "description": "captcha required",
                            "verify_center_decision_conf": "{\"type\":\"verify\",\"verify_id\":\"v1\"}",
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/mobile/get_qrcode/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {
                            "error_code": 7,
                            "description": "fail qr_token=leaked_tok qrcode_index_url=https://vm.tiktok.com/leaked client_secret=leaked_cs",
                        },
                    },
                ),
            ]
        )
        sdk.client.transport = tx
        ok = sdk.native_auth.execute_get_qrcode()
        self.assertTrue(ok["success"])
        self.assertEqual(ok["qr_status"], "new")
        self.assertEqual(ok["token"], "qr_token_secret_48chars")
        self.assertEqual(ok["device_redirect_info"], "dri_secret_171chars")
        self.assertTrue(ok["qrcode_b64"].startswith("iVBOR"))
        self.assertEqual(ok["expire_time"], 1_800_000_420)
        self.assertGreaterEqual(ok["ttl_sec"], 0)
        self.assertNotIn("sessionid", sdk.client.export_cookies())

        chall = sdk.native_auth.execute_get_qrcode()
        self.assertFalse(chall["success"])
        self.assertEqual(chall["step_completed"], "challenge_required")
        self.assertIsNotNone(chall["challenge"])

        err = sdk.native_auth.execute_get_qrcode()
        self.assertFalse(err["success"])
        self.assertNotIn("leaked_tok", err["error_message"])
        self.assertNotIn("vm.tiktok.com/leaked", err["error_message"])
        self.assertNotIn("leaked_cs", err["error_message"])

    def test_poll_check_qrconnect_clusters_merges_states_and_persists_mobile_native(self) -> None:
        from src.transport_pipeline import is_web_only_cookie_name

        def _resp(host: str, data: dict, headers: dict | None = None) -> ApiResponse:
            return ApiResponse(
                status_code=200,
                url=f"{host}/passport/mobile/check_qrconnect/",
                headers=headers or {},
                body=b"{}",
                json_data={"message": "success", "data": data},
            )

        sdk_new = self._sdk()
        sdk_new.client.transport = _DummyTransport(
            [
                _resp("https://api16-normal-c-alisg.tiktokv.com", {"status": "new"}),
                _resp("https://api16-normal-useast5.tiktokv.us", {"status": "new"}),
                _resp("https://api16-normal-c-useast2a.tiktokv.com", {"status": "new"}),
                _resp("https://api16-normal-no1a.tiktokv.eu", {"status": "new"}),
            ]
        )
        r_new = sdk_new.native_auth.poll_check_qrconnect_clusters("qr_tok_1")
        self.assertFalse(r_new["success"])
        self.assertEqual(r_new["qr_status"], "new")
        self.assertFalse(r_new["is_mobile_ready"])

        sdk_scan = self._sdk()
        sdk_scan.client.transport = _DummyTransport(
            [
                _resp("https://api16-normal-c-alisg.tiktokv.com", {"status": "new"}),
                _resp("https://api16-normal-useast5.tiktokv.us", {"status": "new"}),
                _resp("https://api16-normal-c-useast2a.tiktokv.com", {"status": "new"}),
                _resp("https://api16-normal-no1a.tiktokv.eu", {"status": "scanned"}),
            ]
        )
        r_scan = sdk_scan.native_auth.poll_check_qrconnect_clusters("qr_tok_1")
        self.assertFalse(r_scan["success"])
        self.assertEqual(r_scan["qr_status"], "scanned")
        self.assertFalse(r_scan["is_mobile_ready"])

        sdk_ok = self._sdk()
        sdk_ok.client.transport = _DummyTransport(
            [
                _resp("https://api16-normal-c-alisg.tiktokv.com", {"status": "new"}),
                _resp(
                    "https://api16-normal-useast5.tiktokv.us",
                    {
                        "status": "confirmed",
                        "redirect_url": "https://evil.example/steal",
                        "user_data": {
                            "user_id_str": "7700112233",
                            "sec_user_id": "MS4wLjAB_qr_user",
                            "username": "qr_creator",
                            "session_key": "sess_qr_native_999",
                            "app_id": 1233,
                            "cloud_token": "ct_qr_888",
                            "oidc_device_secret": "oidc_qr_777",
                        },
                    },
                    headers={
                        "x-tt-token": "xtt_qr_native_555",
                        "set-cookie": (
                            "sessionid=sess_qr_native_999; Path=/, "
                            "d_ticket=dtkt_qr_srv_444; Path=/, "
                            "sid_ucp_v1=web_leak_ucp; Path=/, "
                            "tt_chain_token=web_leak_chain; Path=/, "
                            "tt_ticket_guard_has_set_public_key=1; Path=/"
                        ),
                    },
                ),
            ]
        )
        r_ok = sdk_ok.native_auth.poll_check_qrconnect_clusters(
            "qr_tok_1",
            device_redirect_info="dri_1",
        )
        self.assertTrue(r_ok["success"], r_ok.get("error_message"))
        self.assertEqual(r_ok["qr_status"], "confirmed")
        self.assertTrue(r_ok["is_mobile_ready"])
        self.assertTrue(r_ok["persisted_in_store"])
        self.assertEqual(r_ok["session_origin"], "mobile_native")
        self.assertEqual(r_ok["account_id"], "7700112233")
        self.assertEqual(r_ok["username"], "qr_creator")
        self.assertEqual(r_ok["sec_user_id"], "MS4wLjAB_qr_user")
        self.assertEqual(r_ok["session_id"], "sess_qr_native_999")
        self.assertEqual(r_ok["x_tt_token"], "xtt_qr_native_555")
        self.assertEqual(r_ok["d_ticket"], "dtkt_qr_srv_444")
        self.assertEqual(r_ok["cloud_token"], "ct_qr_888")
        self.assertEqual(r_ok["oidc_device_secret"], "oidc_qr_777")
        self.assertEqual(len(sdk_ok.client.transport.requests), 2)
        self.assertIn("tt_ticket_guard_has_set_public_key=1", r_ok["mobile_cookie_header"])
        self.assertNotIn("sid_ucp_v1", r_ok["mobile_cookie_header"])
        self.assertNotIn("tt_chain_token", r_ok["mobile_cookie_header"])
        persisted = sdk_ok.store.get(sdk_ok.device_id)
        self.assertIsNotNone(persisted)
        self.assertEqual(persisted.session_origin, "mobile_native")
        self.assertFalse(any(is_web_only_cookie_name(k) for k in persisted.cookies))

        sdk_web = self._sdk()
        sdk_web.client.transport = _DummyTransport(
            [
                _resp(
                    "https://api16-normal-c-alisg.tiktokv.com",
                    {
                        "status": "confirmed",
                        "user_data": {
                            "user_id_str": "7700999",
                            "session_key": "sess_web_1459",
                            "app_id": 1459,
                        },
                    },
                    headers={"set-cookie": "d_ticket=dtkt_web; Path=/"},
                )
            ]
        )
        r_web = sdk_web.native_auth.poll_check_qrconnect_clusters("qr_tok_w")
        self.assertTrue(r_web["success"])
        self.assertEqual(r_web["session_origin"], "web_elevated")
        self.assertIn("tt_ticket_guard_has_set_public_key=1", r_web["mobile_cookie_header"])
        self.assertIn("sessionid_ss=sess_web_1459", r_web["mobile_cookie_header"])
        self.assertIn("sid_tt=sess_web_1459", r_web["mobile_cookie_header"])

        sdk_exp = self._sdk()
        sdk_exp.client.transport = _DummyTransport(
            [_resp("https://api16-normal-c-alisg.tiktokv.com", {"status": "expired"})]
        )
        r_exp = sdk_exp.native_auth.poll_check_qrconnect_clusters("qr_tok_e")
        self.assertFalse(r_exp["success"])
        self.assertEqual(r_exp["qr_status"], "expired")
        self.assertEqual(len(sdk_exp.client.transport.requests), 1)

        sdk_ref = self._sdk()
        sdk_ref.client.transport = _DummyTransport(
            [_resp("https://api16-normal-c-alisg.tiktokv.com", {"status": "refused"})]
        )
        r_ref = sdk_ref.native_auth.poll_check_qrconnect_clusters("qr_tok_r")
        self.assertFalse(r_ref["success"])
        self.assertEqual(r_ref["qr_status"], "refused")
        self.assertEqual(len(sdk_ref.client.transport.requests), 1)

        sdk_ban = self._sdk()
        sdk_ban.client.transport = _DummyTransport(
            [
                _resp(
                    "https://api16-normal-c-alisg.tiktokv.com",
                    {
                        "status": "confirmed",
                        "user_data": {
                            "error_code": 1024,
                            "description": "Account has been permanently banned",
                        },
                    },
                )
            ]
        )
        r_ban = sdk_ban.native_auth.poll_check_qrconnect_clusters("qr_tok_b")
        self.assertFalse(r_ban["success"])
        self.assertTrue(r_ban["account_banned"])
        self.assertEqual(r_ban["step_completed"], "account_banned")

    def test_cli_login_account_qr_get_poll_and_redaction(self) -> None:
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from src.sdk import main

        redacted = redact_lease_tokens(
            "qr_token=tok_secret_1 qrcode_index_url=https://vm.tiktok.com/abc/ qrcode_b64=iVBORsecret client_secret=cs_999"
        )
        self.assertNotIn("tok_secret_1", redacted)
        self.assertNotIn("vm.tiktok.com/abc", redacted)
        self.assertNotIn("iVBORsecret", redacted)
        self.assertNotIn("cs_999", redacted)

        sdk = self._sdk()
        proxy_file = Path(self.tmp.name) / "proxy.txt"
        proxy_file.write_text("http://u:p@127.0.0.1:8080", encoding="utf-8")
        ticket_file = Path(self.tmp.name) / "qr_ticket.json"
        ticket_file.write_text(
            json.dumps({"token": "qr_cli_tok", "device_redirect_info": "dri_cli"}),
            encoding="utf-8",
        )

        with patch("src.sdk.TikTokSDK.from_store", return_value=sdk):
            buf_dry = io.StringIO()
            with redirect_stdout(buf_dry):
                rc_dry = main([
                    "--db", str(self.db_path), "login-account",
                    "--method", "qr", "--qr-action", "get",
                ])
        self.assertEqual(rc_dry, 0)
        dry_json = json.loads(buf_dry.getvalue())
        self.assertTrue(dry_json["dry_run"])
        self.assertEqual(dry_json["login_mode"], "qr")
        self.assertEqual(dry_json["qr_action"], "get")
        self.assertEqual(dry_json["session_origin"], "unverified_offline")

        with (
            patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
            patch.object(sdk, "align_proxy_and_warn_geo"),
            patch.object(
                sdk.native_auth,
                "execute_get_qrcode",
                return_value={
                    "success": True,
                    "step_completed": "qr_ready",
                    "qr_status": "new",
                    "qrcode_b64": "iVBORw0KGgo=",
                    "token": "qr_cli_tok",
                    "device_redirect_info": "dri_cli",
                    "expire_time": 1_800_000_420,
                    "ttl_sec": 420,
                    "challenge": None,
                    "error_code": 0,
                    "error_message": "",
                },
            ),
        ):
            buf_get = io.StringIO()
            with redirect_stdout(buf_get):
                rc_get = main([
                    "--db", str(self.db_path), "login-account",
                    "--method", "qr", "--qr-action", "get",
                    "--proxy-file", str(proxy_file), "--live",
                ])
        self.assertEqual(rc_get, 0)
        get_json = json.loads(buf_get.getvalue())
        self.assertEqual(get_json["qr_token"], "qr_cli_tok")
        self.assertEqual(get_json["qrcode_b64"], "iVBORw0KGgo=")
        self.assertEqual(get_json["device_redirect_info"], "dri_cli")
        self.assertFalse(get_json["is_mobile_ready"])

        with (
            patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
            patch.object(sdk, "align_proxy_and_warn_geo"),
            patch.object(
                sdk.native_auth,
                "poll_check_qrconnect_clusters",
                return_value={
                    "success": True,
                    "step_completed": "qr_confirmed",
                    "qr_status": "confirmed",
                    "account_id": "7700112233",
                    "username": "qr_creator",
                    "sec_user_id": "MS4wLjAB_qr",
                    "session_id": "sess_qr_cli",
                    "x_tt_token": "xtt_qr_cli",
                    "cloud_token": "",
                    "d_ticket": "dtkt_qr_cli",
                    "oidc_device_secret": "",
                    "session_origin": "mobile_native",
                    "mobile_cookie_header": "sessionid=sess_qr_cli; tt_ticket_guard_has_set_public_key=1",
                    "store_idc": "useast5",
                    "store_country": "us",
                    "is_mobile_ready": True,
                    "persisted_in_store": True,
                    "account_banned": False,
                    "challenge": None,
                    "error_code": 0,
                    "error_message": "",
                },
            ) as mock_poll,
        ):
            buf_poll = io.StringIO()
            with redirect_stdout(buf_poll):
                rc_poll = main([
                    "--db", str(self.db_path), "login-account",
                    "--method", "qr", "--qr-action", "poll",
                    "--ticket-file", str(ticket_file),
                    "--proxy-file", str(proxy_file), "--live",
                ])
        self.assertEqual(rc_poll, 0)
        mock_poll.assert_called_once_with(
            "qr_cli_tok",
            device_redirect_info="dri_cli",
            enable_cloud_token=False,
        )
        poll_json = json.loads(buf_poll.getvalue())
        self.assertTrue(poll_json["is_mobile_ready"])
        self.assertEqual(poll_json["session_origin"], "mobile_native")

        empty_ticket = Path(self.tmp.name) / "empty_qr.json"
        empty_ticket.write_text("{}", encoding="utf-8")
        with (
            patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
            patch.object(sdk, "align_proxy_and_warn_geo"),
        ):
            buf_miss = io.StringIO()
            with redirect_stdout(buf_miss):
                rc_miss = main([
                    "--db", str(self.db_path), "login-account",
                    "--method", "qr", "--qr-action", "poll",
                    "--ticket-file", str(empty_ticket),
                    "--proxy-file", str(proxy_file), "--live",
                ])
        self.assertEqual(rc_miss, 1)
        miss_json = json.loads(buf_miss.getvalue())
        self.assertFalse(miss_json["success"])

        with (
            patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
            patch.object(sdk, "align_proxy_and_warn_geo"),
            patch.object(
                sdk.native_auth,
                "poll_check_qrconnect_clusters",
                return_value={
                    "success": False,
                    "step_completed": "qr_scanned",
                    "qr_status": "scanned",
                    "error_code": 0,
                    "error_message": "",
                },
            ),
        ):
            buf_scan = io.StringIO()
            with redirect_stdout(buf_scan):
                rc_scan = main([
                    "--db", str(self.db_path), "login-account",
                    "--method", "qr", "--qr-action", "poll",
                    "--ticket-file", str(ticket_file),
                    "--proxy-file", str(proxy_file), "--live",
                ])
        self.assertEqual(rc_scan, 0)
        self.assertEqual(json.loads(buf_scan.getvalue())["qr_status"], "scanned")

    def test_qr_poll_prevents_cross_account_bleed_and_fails_closed_on_challenge(self) -> None:
        sdk_a = self._sdk()
        sdk_a.store.update_security_keys(
            sdk_a.device_id,
            x_tt_token="xtt_stale_A",
            d_ticket="dtkt_stale_A",
            cloud_token="ct_stale_A",
            oidc_device_secret="oidc_stale_A",
            ts_sign="ts.1.stale_A",
            session_key="sess_stale_A",
            session_origin="mobile_native",
            cookies={"sessionid": "sess_stale_A", "sessionid_ss": "sess_stale_A", "sid_tt": "sess_stale_A"},
        )
        sdk_b = TikTokSDK.from_store(region="US", db_path=self.db_path, device_id=sdk_a.device_id, auto_register=False)
        sdk_b.client.transport = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-alisg.tiktokv.com/passport/mobile/check_qrconnect/",
                    headers={"x-tt-token": "xtt_fresh_B"},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "status": "confirmed",
                            "user_data": {"user_id_str": "2002", "session_key": "sess_fresh_B", "app_id": 1233},
                        },
                    },
                )
            ]
        )
        res_b = sdk_b.native_auth.poll_check_qrconnect_clusters("qr_b")
        self.assertTrue(res_b["success"])
        self.assertEqual(res_b["session_id"], "sess_fresh_B")
        self.assertEqual(res_b["x_tt_token"], "xtt_fresh_B")
        self.assertEqual(res_b["cloud_token"], "")
        self.assertEqual(res_b["d_ticket"], "")
        self.assertEqual(res_b["oidc_device_secret"], "")
        self.assertIn("sessionid=sess_fresh_B", res_b["mobile_cookie_header"])
        self.assertIn("sessionid_ss=sess_fresh_B", res_b["mobile_cookie_header"])
        self.assertIn("sid_tt=sess_fresh_B", res_b["mobile_cookie_header"])
        self.assertNotIn("sess_stale_A", res_b["mobile_cookie_header"])
        persisted_b = sdk_b.store.get(sdk_b.device_id)
        self.assertEqual(persisted_b.cloud_token, "")
        self.assertEqual(persisted_b.ts_sign, "")
        self.assertEqual(persisted_b.d_ticket, "")
        self.assertEqual(persisted_b.oidc_device_secret, "")
        self.assertEqual(persisted_b.session_key, "sess_fresh_B")
        self.assertEqual(persisted_b.x_tt_token, "xtt_fresh_B")
        self.assertEqual(persisted_b.cookies.get("sessionid_ss"), "sess_fresh_B")

        sdk_empty = TikTokSDK.from_store(region="US", db_path=self.db_path, device_id=sdk_a.device_id, auto_register=False)
        sdk_empty.client.transport = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-alisg.tiktokv.com/passport/mobile/check_qrconnect/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"status": "confirmed", "user_data": {}}},
                )
            ]
        )
        res_empty = sdk_empty.native_auth.poll_check_qrconnect_clusters("qr_empty")
        self.assertFalse(res_empty["success"])
        self.assertEqual(res_empty["step_completed"], "qr_confirmed_without_session")

        sdk_ch = self._sdk()
        sdk_ch.client.transport = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-alisg.tiktokv.com/passport/mobile/check_qrconnect/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {"error_code": 1105, "verify_center_decision_conf": "{\"type\":\"verify\",\"verify_id\":\"v2\"}"},
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/mobile/check_qrconnect/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"status": "new"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast2a.tiktokv.com/passport/mobile/check_qrconnect/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"status": "new"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/mobile/check_qrconnect/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"status": "new"}},
                ),
            ]
        )
        res_ch = sdk_ch.native_auth.poll_check_qrconnect_clusters("qr_ch")
        self.assertFalse(res_ch["success"])
        self.assertEqual(res_ch["step_completed"], "challenge_required")
        self.assertIsNotNone(res_ch["challenge"])

        class _FlakyFirstTransport:
            def __init__(self) -> None:
                self.calls = 0

            def execute_prepared(self, req: dict, timeout: float = 30.0) -> ApiResponse:
                self.calls += 1
                if self.calls == 1:
                    raise RuntimeError("proxy timeout")
                return ApiResponse(
                    status_code=200,
                    url=str(req["url"]),
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"status": "scanned"}},
                )

        sdk_flaky = self._sdk()
        sdk_flaky.client.transport = _FlakyFirstTransport()
        res_flaky = sdk_flaky.native_auth.poll_check_qrconnect_clusters("qr_flaky")
        self.assertEqual(res_flaky["qr_status"], "scanned")
        self.assertEqual(sdk_flaky.client.timeout, 15.0)

    def test_cli_non_qr_ticket_switch_oauth_oidc_routes_stay_intact(self) -> None:
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from src.sdk import main

        cases = (
            ("passport-ticket", {"passport_ticket": "pt_1"}, "/passport/user/login_by_passport_ticket/"),
            ("verify-ticket", {"verify_ticket": "vt_1"}, "/passport/user/login_by_verify_ticket/"),
            ("switch", {"to_user_id": "123", "target_session_key": "sk_1"}, "/passport/account/switch/v2/"),
            ("oauth", {"platform": "google", "access_token": "oa_1"}, "/passport/auth/login_only/"),
            ("oidc", {"user_id": "123", "id_token": "idt_1", "device_secret": "ds_1"}, "/passport/oidc/login/"),
        )
        proxy_file = Path(self.tmp.name) / "proxy_r.txt"
        proxy_file.write_text("http://u:p@127.0.0.1:8080", encoding="utf-8")
        for method_name, payload, expected_path in cases:
            sdk = self._sdk()
            tx = _DummyTransport(
                [
                    ApiResponse(
                        status_code=200,
                        url=f"https://api16-normal-c-useast1a.tiktokv.com{expected_path}",
                        headers={},
                        body=b"{}",
                        json_data={"message": "success", "data": {"user_id_str": "123", "session_key": "s_ok", "app_id": 1233}},
                    )
                ]
            )
            sdk.client.transport = tx
            tkt_file = Path(self.tmp.name) / f"tkt_{method_name}.json"
            tkt_file.write_text(json.dumps(payload), encoding="utf-8")
            with (
                patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
                patch.object(sdk, "align_proxy_and_warn_geo"),
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main([
                        "--db", str(self.db_path), "login-account",
                        "--method", method_name,
                        "--ticket-file", str(tkt_file),
                        "--proxy-file", str(proxy_file), "--live",
                    ])
            self.assertEqual(rc, 0, f"{method_name} failed: {buf.getvalue()}")
            self.assertEqual(len(tx.requests), 1)
            self.assertIn(expected_path, tx.requests[0]["url"])

    def test_passport_failover_strips_stale_device_redirect_info_on_alt_hosts(self) -> None:
        from src.feature_suites import AccountOnboardingSpec

        sdk = self._sdk()
        sdk._device_redirect_info = "stale_redir_token_abc"
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-alisg.tiktokv.com/passport/email/send_code/",
                    headers={},
                    body=b"",
                    json_data={},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast2a.tiktokv.com/passport/email/send_code/",
                    headers={},
                    body=b'{"message":"success","data":{}}',
                    json_data={"message": "success", "data": {}},
                ),
            ]
        )
        sdk.client.transport = tx
        spec = AccountOnboardingSpec(identifier="demo@hotmail.com", password="", scene_code="13")
        res = sdk.passport_suite.send_otp_code(spec, send_applog_warmup=False)
        self.assertTrue(res.success, res.error_message)
        self.assertEqual(len(tx.requests), 2)
        self.assertIn("device_redirect_info=stale_redir_token_abc", tx.requests[0]["url"])
        self.assertNotIn("device_redirect_info=", tx.requests[1]["url"])
        alt_hdrs = {k.lower(): v for k, v in dict(tx.requests[1].get("headers") or {}).items()}
        self.assertNotIn("x-tt-bypass-dp", alt_hdrs)
        self.assertEqual(sdk._device_redirect_info, "")

        sdk2 = self._sdk()
        sdk2._device_redirect_info = "keep_on_total_failure"
        empty_tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-alisg.tiktokv.com/passport/email/send_code/",
                    headers={},
                    body=b"",
                    json_data={},
                )
                for _ in range(5)
            ]
        )
        sdk2.client.transport = empty_tx
        res_empty = sdk2.passport_suite.send_otp_code(spec, send_applog_warmup=False)
        self.assertFalse(res_empty.success)
        self.assertEqual(len(empty_tx.requests), 4)
        for alt_sent in empty_tx.requests[1:]:
            self.assertNotIn("device_redirect_info=", alt_sent["url"])
        self.assertEqual(sdk2._device_redirect_info, "keep_on_total_failure")

    def test_parse_auth_resp_never_returns_bare_error_when_description_empty(self) -> None:
        sdk = self._sdk()
        resp_code = ApiResponse(
            status_code=200,
            url="https://api16-normal-useastred.tiktokv.eu/passport/app/email/code_login/",
            headers={},
            body=b'{"message":"error","data":{"error_code":1203,"description":""}}',
            json_data={"message": "error", "data": {"error_code": 1203, "description": ""}},
        )
        parsed = sdk.passport_suite._parse_auth_resp(resp_code, "email_code_login")
        self.assertFalse(parsed.success)
        self.assertEqual(parsed.error_code, 1203)
        self.assertNotEqual(parsed.error_message.strip().lower(), "error")
        self.assertIn("1203", parsed.error_message)
        self.assertIn("email_code_login", parsed.error_message)

        resp_prompt = ApiResponse(
            status_code=200,
            url="https://api16-normal-useastred.tiktokv.eu/passport/app/email/code_login/",
            headers={},
            body=b'{"message":"error","data":{"error_code":1203,"description":"","prompt":"Code expired"}}',
            json_data={"message": "error", "data": {"error_code": 1203, "description": "", "prompt": "Code expired"}},
        )
        parsed_prompt = sdk.passport_suite._parse_auth_resp(resp_prompt, "email_code_login")
        self.assertEqual(parsed_prompt.error_message, "Code expired")

        resp_bare = ApiResponse(
            status_code=200,
            url="https://api16-normal-useastred.tiktokv.eu/passport/app/email/code_login/",
            headers={},
            body=b'{"message":"error","data":{}}',
            json_data={"message": "error", "data": {}},
        )
        parsed_bare = sdk.passport_suite._parse_auth_resp(resp_bare, "email_code_login")
        self.assertFalse(parsed_bare.success)
        self.assertNotEqual(parsed_bare.error_message.strip().lower(), "error")
        self.assertIn("email_code_login", parsed_bare.error_message)

    def test_hotmail_2sv_and_reset_failures_do_not_fall_through_to_email_code_login(self) -> None:
        from unittest.mock import MagicMock
        from src.feature_suites import (
            HotmailOtpFetchResult,
            PassportOperationResult,
            TikTokCredentialLoginOrchestrator,
            parse_dual_login_credential,
        )

        sdk = self._sdk()
        called_code_login = []
        sdk.passport_suite.login_with_email_code = MagicMock(side_effect=lambda *a, **kw: called_code_login.append((a, kw)))
        sdk.passport_suite.login_with_password = MagicMock(
            side_effect=[
                PassportOperationResult(
                    success=False,
                    step="password_login_failed",
                    error_code=2046,
                    verify_ticket_2fa="vt_init",
                    error_message="2sv required",
                    raw_response={"data": {"error_code": 2046, "verify_ticket": "vt_init", "not_login_ticket": "nlt_1"}},
                ),
                PassportOperationResult(
                    success=False,
                    step="password_login_failed",
                    error_code=1009,
                    error_message="password_login failed (error_code=1009, http=200)",
                    raw_response={"message": "error", "data": {"error_code": 1009, "description": ""}},
                ),
            ]
        )
        sdk.passport_suite.send_otp_code = MagicMock(
            return_value=PassportOperationResult(success=True, step="send_otp_code")
        )
        sdk.passport_suite.check_email_code = MagicMock(
            return_value=PassportOperationResult(
                success=True,
                step="check_code",
                ticket="vt_verified",
                verify_ticket_2fa="vt_verified",
            )
        )
        fake_fetcher = MagicMock()
        fake_fetcher.snapshot_seen_message_ids.return_value = set()
        fake_fetcher.poll_tiktok_otp.return_value = HotmailOtpFetchResult(
            success=True,
            email="demo@hotmail.com",
            otp_code="654321",
            message_id="msg_1",
            provider="GRAPH",
        )
        orch = TikTokCredentialLoginOrchestrator(sdk, hotmail_fetcher=fake_fetcher)
        cred = parse_dual_login_credential("demo_user|Pass1234!|demo@hotmail.com:MailPass1!")
        res = orch._execute_hotmail_otp_flow(cred, elevate_network=False, issue_api_key=False)
        self.assertFalse(res.success)
        self.assertEqual(res.step_completed, "email_2fa_login_failed")
        self.assertEqual(res.error_code, 1009)
        self.assertIn("1009", res.error_message)
        self.assertEqual(called_code_login, [], "2SV continuation failure must never reuse consumed OTP in email code_login")

        sdk2 = self._sdk()
        called_code_login2 = []
        sdk2.passport_suite.login_with_email_code = MagicMock(side_effect=lambda *a, **kw: called_code_login2.append((a, kw)))
        sdk2.passport_suite.login_with_password = MagicMock(
            return_value=PassportOperationResult(
                success=False,
                step="password_login_failed",
                error_code=1009,
                error_message="Wrong password",
                raw_response={"data": {"error_code": 1009}},
            )
        )
        sdk2.passport_suite.send_otp_code = MagicMock(
            return_value=PassportOperationResult(success=True, step="send_otp_code")
        )
        sdk2.passport_suite.check_email_code = MagicMock(
            return_value=PassportOperationResult(success=True, step="check_code", ticket="rst_tkt_1")
        )
        sdk2.passport_suite.reset_password_by_email_ticket = MagicMock(
            return_value=PassportOperationResult(
                success=False,
                step="reset_password_failed",
                error_code=2015,
                error_message="reset_password failed (error_code=2015, http=200)",
            )
        )
        orch2 = TikTokCredentialLoginOrchestrator(sdk2, hotmail_fetcher=fake_fetcher)
        res2 = orch2._execute_hotmail_otp_flow(
            cred,
            reset_password_on_otp=True,
            elevate_network=False,
            issue_api_key=False,
        )
        self.assertFalse(res2.success)
        self.assertEqual(res2.step_completed, "password_reset_failed")
        self.assertEqual(res2.error_code, 2015)
        self.assertEqual(called_code_login2, [], "Failed password reset must never reuse consumed OTP in email code_login")

    def test_email_code_login_2135_handles_idv_header_and_ticket_continuation(self) -> None:
        from unittest.mock import MagicMock
        from src.feature_suites import HotmailOtpFetchResult, TikTokCredentialLoginOrchestrator

        fake_fetcher = MagicMock()
        fake_fetcher.snapshot_seen_message_ids.return_value = set()
        fake_fetcher.poll_tiktok_otp.return_value = HotmailOtpFetchResult(
            success=True,
            email="demo@hotmail.com",
            otp_code="812345",
            message_id="msg_2135",
            provider="GRAPH",
        )

        # Case 1: code_login returns 2135 + x-tt-verify-idv-decision-conf header -> fail-closed idv_verification_required
        sdk1 = self._sdk()
        sdk1._ttp_redirect_host = "https://api16-normal-no1a.tiktokv.eu"
        tx1 = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 7, "description": "Too many attempts"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/send_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/app/email/code_login/",
                    headers={
                        "x-tt-verify-idv-decision-conf": json.dumps(
                            {
                                "code": "idv_email_risk",
                                "need_replay": True,
                                "type": "email_verify",
                                "scene": "login_idv",
                                "passport_ticket": "pt_secret_hdr_1",
                                "verify_ticket": "vt_secret_hdr_1",
                                "url": "https://verify.tiktok.com/idv?token=sec_tok_1",
                                "version": "1",
                            }
                        )
                    },
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {
                            "error_code": 2135,
                            "description": "",
                            "desc_url": "https://verify.tiktok.com/desc",
                            "passport_ticket": "pt_secret_body_1",
                            "verify_ticket": "vt_secret_body_1",
                        },
                    },
                ),
            ]
        )
        sdk1.client.transport = tx1
        orch1 = TikTokCredentialLoginOrchestrator(sdk1, hotmail_fetcher=fake_fetcher)
        res1 = orch1.login_with_credential(
            "demo_1|StrongPass1|demo@hotmail.com|mpw|M.ref|cid-123",
            elevate_network=False,
            issue_api_key=False,
        )
        self.assertFalse(res1.success)
        self.assertEqual(res1.step_completed, "idv_verification_required")
        self.assertEqual(res1.error_code, 2135)
        self.assertEqual(len(tx1.requests), 3)
        step4_1 = res1.flow_steps["4_email_code_login"]
        self.assertTrue(step4_1["idv_header_present"])
        self.assertEqual(step4_1["idv_code"], "idv_email_risk")
        self.assertTrue(step4_1["idv_need_replay"])
        self.assertEqual(step4_1["idv_type"], "email_verify")
        self.assertEqual(step4_1["idv_scene"], "login_idv")
        self.assertEqual(
            step4_1["idv_keys"],
            ["code", "need_replay", "passport_ticket", "scene", "type", "url", "verify_ticket", "version"],
        )
        self.assertTrue(step4_1["pt_present"])
        self.assertTrue(step4_1["vt_present"])
        self.assertTrue(step4_1["desc_url_present"])
        serialized_1 = json.dumps(res1.flow_steps)
        self.assertNotIn("pt_secret_hdr_1", serialized_1)
        self.assertNotIn("vt_secret_hdr_1", serialized_1)
        self.assertNotIn("pt_secret_body_1", serialized_1)
        self.assertNotIn("vt_secret_body_1", serialized_1)
        self.assertNotIn("sec_tok_1", serialized_1)

        # Case 2: code_login returns 2135 + passport_ticket + verify_ticket (no IDV header) ->
        # available_ways(passport_ticket) -> pwd_verify(verify_ticket) -> login_by_verify_ticket -> LIVE
        sdk2 = self._sdk()
        sdk2._ttp_redirect_host = "https://api16-normal-no1a.tiktokv.eu"
        tx2 = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 7, "description": "Too many attempts"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/send_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/app/email/code_login/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {
                            "error_code": 2135,
                            "description": "",
                            "passport_ticket": "pt_2135_ok",
                            "verify_ticket": "vt_2135_ok",
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/auth/available_ways/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {"has_pwd": True, "has_email": True, "has_mobile": False, "email": "d***@hotmail.com"},
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/account/verify/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"verify_ticket": "vt_upgraded_2135"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login_by_verify_ticket/",
                    headers={"x-tt-token": "xtt_2135", "d-ticket": "dt_2135"},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "user_id_str": "777888",
                            "sec_user_id": "MS4wLjAB_2135",
                            "username": "demo_2",
                            "session_key": "sess_2135",
                            "app_id": 1233,
                        },
                    },
                ),
            ]
        )
        sdk2.client.transport = tx2
        orch2 = TikTokCredentialLoginOrchestrator(sdk2, hotmail_fetcher=fake_fetcher)
        res2 = orch2.login_with_credential(
            "demo_2|StrongPass1|demo@hotmail.com|mpw|M.ref|cid-123",
            elevate_network=True,
            issue_api_key=False,
        )
        self.assertTrue(res2.success, res2.error_message)
        self.assertEqual(res2.step_completed, "hotmail_email_code_2135_completed")
        self.assertEqual(res2.session_origin, "mobile_native")
        ways_qs = parse_qs(urlparse(tx2.requests[3]["url"]).query)
        self.assertEqual(ways_qs.get("passport_ticket"), ["pt_2135_ok"])
        pwd_form = parse_qs(tx2.requests[4]["body"].decode("utf-8"))
        self.assertEqual(pwd_form["verify_ticket"][0], "vt_2135_ok")
        self.assertEqual(xor5_hex_decode(pwd_form["password"][0]), "StrongPass1")
        vt_login_form = parse_qs(tx2.requests[5]["body"].decode("utf-8"))
        self.assertEqual(vt_login_form["verify_ticket"][0], "vt_upgraded_2135")
        serialized_2 = json.dumps(res2.flow_steps)
        self.assertNotIn("pt_2135_ok", serialized_2)
        self.assertNotIn("vt_2135_ok", serialized_2)
        self.assertNotIn("vt_upgraded_2135", serialized_2)
        self.assertNotIn("d***@hotmail.com", serialized_2)

        # Case 3: code_login returns 2135 + passport_ticket only -> available_ways(has_pwd=False) -> login_by_passport_ticket -> LIVE
        sdk3 = self._sdk()
        sdk3._ttp_redirect_host = "https://api16-normal-no1a.tiktokv.eu"
        tx3 = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 7, "description": "Too many attempts"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/send_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/app/email/code_login/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {"error_code": 2135, "description": "", "passport_ticket": "pt_direct_2135", "verify_ticket": ""},
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/auth/available_ways/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"has_pwd": False, "has_email": True}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login_by_passport_ticket/",
                    headers={"x-tt-token": "xtt_pt_2135", "d-ticket": "dt_pt_2135"},
                    body=b"{}",
                    json_data={
                        "message": "success",
                        "data": {
                            "user_id_str": "888999",
                            "sec_user_id": "MS4wLjAB_pt2135",
                            "username": "demo_3",
                            "session_key": "sess_pt2135",
                            "app_id": 1233,
                        },
                    },
                ),
            ]
        )
        sdk3.client.transport = tx3
        orch3 = TikTokCredentialLoginOrchestrator(sdk3, hotmail_fetcher=fake_fetcher)
        res3 = orch3.login_with_credential(
            "demo_3|StrongPass1|demo@hotmail.com|mpw|M.ref|cid-123",
            elevate_network=True,
            issue_api_key=False,
        )
        self.assertTrue(res3.success, res3.error_message)
        self.assertEqual(res3.step_completed, "hotmail_email_code_2135_completed")
        self.assertIn("/passport/user/login_by_passport_ticket/", tx3.requests[4]["url"])

        # Case 4: code_login returns 2135 with empty tickets -> stops cleanly as idv_verification_required
        sdk4 = self._sdk()
        sdk4._ttp_redirect_host = "https://api16-normal-no1a.tiktokv.eu"
        tx4 = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 7, "description": "Too many attempts"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/send_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/app/email/code_login/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {"error_code": 2135, "description": "", "passport_ticket": "", "verify_ticket": ""},
                    },
                ),
            ]
        )
        sdk4.client.transport = tx4
        orch4 = TikTokCredentialLoginOrchestrator(sdk4, hotmail_fetcher=fake_fetcher)
        res4 = orch4.login_with_credential(
            "demo_4|StrongPass1|demo@hotmail.com|mpw|M.ref|cid-123",
            elevate_network=False,
            issue_api_key=False,
        )
        self.assertFalse(res4.success)
        self.assertEqual(res4.step_completed, "idv_verification_required")
        self.assertEqual(res4.error_code, 2135)
        self.assertEqual(len(tx4.requests), 3)
        self.assertFalse(res4.flow_steps["4_email_code_login"]["pt_present"])
        self.assertFalse(res4.flow_steps["4_email_code_login"]["vt_present"])

    def test_email_code_login_2135_fail_closed_on_continuation_challenge_idv_and_rate_limit(self) -> None:
        from unittest.mock import MagicMock
        from src.feature_suites import (
            HotmailOtpFetchResult,
            TikTokCredentialLoginOrchestrator,
            _parse_idv_decision_header,
        )

        # Duplicate case-variant empty header must not block subsequent populated header
        parsed_hdr = _parse_idv_decision_header(
            {
                "x-tt-verify-idv-decision-conf": "",
                "X-TT-Verify-IDV-Decision-Conf": json.dumps({"code": "dup_idv", "need_replay": False}),
            }
        )
        self.assertEqual(parsed_hdr.get("code"), "dup_idv")

        fake_fetcher = MagicMock()
        fake_fetcher.snapshot_seen_message_ids.return_value = set()
        fake_fetcher.poll_tiktok_otp.return_value = HotmailOtpFetchResult(
            success=True,
            email="demo@hotmail.com",
            otp_code="812345",
            message_id="msg_fc",
            provider="GRAPH",
        )

        # 1) available_ways returns BDTuring challenge (1105) -> stops immediately before pwd_verify/pt_login
        sdk_ch = self._sdk()
        sdk_ch._ttp_redirect_host = "https://api16-normal-no1a.tiktokv.eu"
        tx_ch = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 7, "description": "Too many attempts"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/send_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/app/email/code_login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2135, "passport_ticket": "pt_ch", "verify_ticket": "vt_ch"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/auth/available_ways/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 1105, "verify_center": {"verify_id": "vc_1"}}},
                ),
            ]
        )
        sdk_ch.client.transport = tx_ch
        res_ch = TikTokCredentialLoginOrchestrator(sdk_ch, hotmail_fetcher=fake_fetcher).login_with_credential(
            "demo_ch|StrongPass1|demo@hotmail.com|mpw|M.ref|cid-123",
            elevate_network=False,
            issue_api_key=False,
        )
        self.assertFalse(res_ch.success)
        self.assertEqual(res_ch.step_completed, "challenge_required")
        self.assertEqual(len(tx_ch.requests), 4)

        # 2) pwd_verify returns IDV header -> fails closed immediately without calling pt_login
        sdk_idv = self._sdk()
        sdk_idv._ttp_redirect_host = "https://api16-normal-no1a.tiktokv.eu"
        tx_idv = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 7, "description": "Too many attempts"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/send_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/app/email/code_login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2135, "passport_ticket": "pt_idv", "verify_ticket": "vt_idv"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/auth/available_ways/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"has_pwd": True}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/account/verify/",
                    headers={"x-tt-verify-idv-decision-conf": json.dumps({"code": "idv_pv", "need_replay": True})},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2135}},
                ),
            ]
        )
        sdk_idv.client.transport = tx_idv
        res_idv = TikTokCredentialLoginOrchestrator(sdk_idv, hotmail_fetcher=fake_fetcher).login_with_credential(
            "demo_idv|StrongPass1|demo@hotmail.com|mpw|M.ref|cid-123",
            elevate_network=False,
            issue_api_key=False,
        )
        self.assertFalse(res_idv.success)
        self.assertEqual(res_idv.step_completed, "idv_verification_required")
        self.assertEqual(res_idv.error_code, 2135)
        self.assertEqual(len(tx_idv.requests), 5)
        self.assertTrue(res_idv.flow_steps["4d_2135_pwd_verify"]["idv_header_present"])

        # 3) pwd_verify returns rate-limit (7 / [MAX]) -> propagates error_code=7 without calling pt_login and without leaking secret error_message into flow_steps
        sdk_rl = self._sdk()
        sdk_rl._ttp_redirect_host = "https://api16-normal-no1a.tiktokv.eu"
        tx_rl = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 7, "description": "Too many attempts"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/email/send_code/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/app/email/code_login/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 2135, "passport_ticket": "pt_rl", "verify_ticket": "vt_rl"}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/auth/available_ways/",
                    headers={},
                    body=b"{}",
                    json_data={"message": "success", "data": {"has_pwd": True}},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/passport/account/verify/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "message": "error",
                        "data": {"error_code": 7, "description": "[MAX] Too many attempts for secret@hotmail.com"},
                    },
                ),
            ]
        )
        sdk_rl.client.transport = tx_rl
        res_rl = TikTokCredentialLoginOrchestrator(sdk_rl, hotmail_fetcher=fake_fetcher).login_with_credential(
            "demo_rl|StrongPass1|demo@hotmail.com|mpw|M.ref|cid-123",
            elevate_network=False,
            issue_api_key=False,
        )
        self.assertFalse(res_rl.success)
        self.assertEqual(res_rl.error_code, 7)
        self.assertIn("[MAX]", res_rl.error_message)
        self.assertEqual(len(tx_rl.requests), 5)
        self.assertNotIn("secret@hotmail.com", json.dumps(res_rl.flow_steps))

    def test_passport_failover_follows_valid_307_redirect_and_rejects_untrusted_location(self) -> None:
        sdk = self._sdk()
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=307,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/app/email/code_login/",
                    headers={"Location": "https://api22-normal-c-useast2a.tiktokv.com/passport/app/email/code_login/?aid=1233"},
                    body=b"",
                    json_data=None,
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api22-normal-c-useast2a.tiktokv.com/passport/app/email/code_login/",
                    headers={"set-cookie": "sessionid=s_307; Path=/"},
                    body=b'{"message":"success","data":{"user_id_str":"99","app_id":"1233","session_key":"s_307"}}',
                    json_data={"message": "success", "data": {"user_id_str": "99", "app_id": "1233", "session_key": "s_307"}},
                ),
            ]
        )
        sdk.client.transport = tx
        res = sdk.passport_suite.login_with_email_code("demo@hotmail.com", "123456")
        self.assertTrue(res.success)
        self.assertEqual(res.user_id, "99")
        self.assertEqual(len(tx.requests), 2)
        self.assertIn("api22-normal-c-useast2a.tiktokv.com", tx.requests[1]["url"])

        sdk_bad = self._sdk()
        tx_bad = _DummyTransport(
            [
                ApiResponse(
                    status_code=307,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/app/email/code_login/",
                    headers={"Location": "https://evil.example.com/steal"},
                    body=b"",
                    json_data=None,
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api22-normal-c-useast2a.tiktokv.com/passport/app/email/code_login/",
                    headers={"set-cookie": "sessionid=s_alt; Path=/"},
                    body=b'{"message":"success","data":{"user_id_str":"100","app_id":"1233","session_key":"s_alt"}}',
                    json_data={"message": "success", "data": {"user_id_str": "100", "app_id": "1233", "session_key": "s_alt"}},
                ),
            ]
        )
        sdk_bad.client.transport = tx_bad
        res_bad = sdk_bad.passport_suite.login_with_email_code("demo@hotmail.com", "123456")
        self.assertTrue(res_bad.success)
        self.assertFalse(any("evil.example.com" in r["url"] for r in tx_bad.requests))

    def test_passport_failover_follows_protocol_relative_307_and_alt_host_redirect(self) -> None:
        from src.api_catalog import Endpoints
        from src.feature_suites import AccountOnboardingSpec

        self.assertEqual(Endpoints.PASSPORT_USER_CHECK_EMAIL_REGISTERED, "/passport/user/check_email_registered")

        sdk = self._sdk()
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/passport/email/send_code/",
                    headers={"tt_orcas_res": "1"},
                    body=b"",
                    json_data=None,
                ),
                ApiResponse(
                    status_code=307,
                    url="https://api16-normal-c-useast2a.tiktokv.com/passport/email/send_code/",
                    headers={"Location": "//api16-normal-c-alisg.tiktokv.com/passport/email/send_code/?aid=1233"},
                    body=b"",
                    json_data=None,
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-alisg.tiktokv.com/passport/email/send_code/",
                    headers={},
                    body=b'{"message":"success","data":{}}',
                    json_data={"message": "success", "data": {}},
                ),
            ]
        )
        sdk.client.transport = tx
        spec = AccountOnboardingSpec(identifier="demo@hotmail.com", password="", scene_code="27")
        res = sdk.passport_suite.send_otp_code(spec, send_applog_warmup=False)
        self.assertTrue(res.success, res.error_message)
        self.assertEqual(len(tx.requests), 3)
        self.assertIn("api16-normal-c-alisg.tiktokv.com", tx.requests[2]["url"])

    def test_prepare_register_verify_login_omits_birthday_type_unless_explicitly_set(self) -> None:
        from src.feature_suites import AccountOnboardingSpec

        sdk = self._sdk()
        spec_default = AccountOnboardingSpec(
            identifier="demo@hotmail.com",
            verification_code="123456",
            registration_method="email",
            scene_code="27",
            birthday="1999-05-18",
        )
        req_default = sdk.passport_suite.prepare_register_verify_login(spec_default, ts=1795654563)
        form_default = parse_qs(req_default["body"].decode("utf-8"))
        self.assertEqual(form_default["birthday"][0], "1999-05-18")
        self.assertNotIn("birthday_type", form_default)

        spec_year_only = AccountOnboardingSpec(
            identifier="demo@hotmail.com",
            verification_code="123456",
            registration_method="email",
            scene_code="27",
            birthday="1999-05-18",
            birthday_type="1",
        )
        req_year = sdk.passport_suite.prepare_register_verify_login(spec_year_only, ts=1795654563)
        form_year = parse_qs(req_year["body"].decode("utf-8"))
        self.assertEqual(form_year["birthday_type"][0], "1")

    def test_register_verify_login_mobile_1011_continues_via_sms_login_continue(self) -> None:
        from src.api_catalog import xor5_hex_encode
        from src.feature_suites import AccountOnboardingSpec

        sdk = self._sdk()
        tx = _DummyTransport(
            [
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/mobile/sms_login_only/",
                    headers={},
                    body=b'{"message":"error","data":{"error_code":1011,"description":"Account doesn\'t exist","sms_code_key":"sms_key_abc_123"}}',
                    json_data={
                        "message": "error",
                        "data": {
                            "error_code": 1011,
                            "description": "Account doesn't exist",
                            "sms_code_key": "sms_key_abc_123",
                        },
                    },
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-useast5.tiktokv.us/passport/mobile/sms_login_continue/",
                    headers={"set-cookie": "sessionid=new_phone_sid_999; Path=/"},
                    body=b'{"message":"success","data":{"user_id":778899,"sec_user_id":"MS4wLjAB_new","session_key":"new_phone_sid_999"}}',
                    json_data={
                        "message": "success",
                        "data": {
                            "user_id": 778899,
                            "sec_user_id": "MS4wLjAB_new",
                            "session_key": "new_phone_sid_999",
                        },
                    },
                ),
            ]
        )
        sdk.client.transport = tx
        spec = AccountOnboardingSpec(
            identifier="+17145550129",
            password="StrongPassword!1",
            registration_method="mobile",
            country_calling_code="1",
            verification_code="123456",
            birthday="1999-05-18",
        )
        res = sdk.passport_suite.register_verify_login(spec)
        self.assertTrue(res.success, res.error_message)
        self.assertEqual(res.user_id, "778899")
        self.assertEqual(res.session_id, "new_phone_sid_999")
        self.assertEqual(len(tx.requests), 2)
        self.assertIn("/passport/mobile/sms_login_continue/", tx.requests[1]["url"])
        cont_form = parse_qs(tx.requests[1]["body"].decode("utf-8"))
        self.assertEqual(cont_form["mobile"][0], xor5_hex_encode("+1 7145550129"))
        self.assertEqual(cont_form["sms_code_key"][0], xor5_hex_encode("sms_key_abc_123"))
        self.assertEqual(cont_form["birthday"][0], "1999-05-18")
        self.assertEqual(cont_form["multi_signup"][0], "0")
        self.assertNotIn("birthday_type", cont_form)


if __name__ == "__main__":
    unittest.main()
