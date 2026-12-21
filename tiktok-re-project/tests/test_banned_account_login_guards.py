from __future__ import annotations

import json
import unittest
from types import SimpleNamespace
from unittest import mock

from src.cookie_bridge import (
    MobileSessionElevationResult,
    TikTokCookieBridgeNormalizer,
    TikTokTokenBeatManager,
)
from src.feature_suites import (
    DualCredentialMode,
    PassportOperationResult,
    ParsedLoginCredential,
    TikTokCredentialLoginOrchestrator,
)
from src.protocols import ApiResponse
from src.sdk import TikTokSDK


def _json_resp(url: str, payload: dict, status_code: int = 200, headers: dict | None = None) -> ApiResponse:
    return ApiResponse(
        status_code=status_code,
        headers=headers or {},
        body=json.dumps(payload).encode("utf-8"),
        url=url,
        json_data=payload,
    )


class TestBannedAccountLoginGuards(unittest.TestCase):
    def _dummy_beat_manager(self) -> TikTokTokenBeatManager:
        sdk = SimpleNamespace(
            cookie_jar=SimpleNamespace(
                export_dict=lambda: {},
                compile_cookie_header=lambda *_a, **_k: "sessionid=abc",
                import_dict=lambda *_a, **_k: None,
            ),
            client=SimpleNamespace(export_cookies=lambda: {}),
            _x_tt_token="",
            _cmpl_token="",
            _store_idc="useast1a",
            _store_country="US",
            device_id="7000000000000000001",
            install_id="7000000000000000002",
            _harvest_response_security_keys=lambda _resp: {},
            ticket_guard=SimpleNamespace(build_ticket_guard_v3_headers=lambda **_k: {}),
        )
        return TikTokTokenBeatManager(sdk)  # type: ignore[arg-type]

    def test_parse_passport_response_rejects_banned_deleted_and_not_logged_in(self) -> None:
        mgr = self._dummy_beat_manager()
        cookies = TikTokCookieBridgeNormalizer.normalize("sessionid=dead_sess_01; uid_tt=77112233")
        banned_payloads = [
            {"message": "success", "data": {"user_id": 77112233, "screen_name": "dead_u", "is_blocked": 1}},
            {"message": "success", "data": {"user_id": 77112233, "user_deleted": 1}},
            {"message": "success", "data": {"user_id": 77112233, "status": 4}},
            {"message": "success", "data": {"user_id": 77112233, "account_banned": True}},
        ]
        for payload in banned_payloads:
            resp = _json_resp(
                "https://api16-normal-c-useast1a.tiktokv.com/passport/account/info/v2/",
                payload,
                headers={"x-tt-token": "xtt_dead"},
            )
            res = mgr.parse_passport_response(resp, cookies)
            self.assertFalse(res.success, f"Must reject banned payload: {payload}")
            self.assertTrue(getattr(res, "account_banned", False), f"Must set account_banned=True: {payload}")

        not_logged = _json_resp(
            "https://api16-normal-c-useast1a.tiktokv.com/passport/account/info/v2/",
            {"message": "success", "data": {"user_id": 77112233, "is_login": False}},
        )
        res_not_login = mgr.parse_passport_response(not_logged, cookies)
        self.assertFalse(res_not_login.success)
        self.assertFalse(getattr(res_not_login, "account_banned", False))

        healthy = _json_resp(
            "https://api16-normal-c-useast1a.tiktokv.com/passport/account/info/v2/",
            {
                "message": "success",
                "data": {
                    "user_id": 77112233,
                    "screen_name": "live_u",
                    "is_blocked": 0,
                    "user_deleted": False,
                    "status": 1,
                    "is_login": True,
                },
            },
            headers={"x-tt-token": "xtt_live"},
        )
        res_ok = mgr.parse_passport_response(healthy, cookies)
        self.assertTrue(res_ok.success)
        self.assertFalse(getattr(res_ok, "account_banned", False))

    def test_convert_browser_cookies_rejects_banned_from_profile_self_probe(self) -> None:
        sdk = TikTokSDK(fallback_python=True, use_unidbg=False)
        sdk.store = None
        raw_cookie = "sessionid=ban_probe_sess_01; uid_tt=77112233; store-idc=useast1a; store-country-code=us"

        def _fake_execute(req: dict) -> ApiResponse:
            url = str(req.get("url", ""))
            if "/passport/" in url:
                return _json_resp(
                    url,
                    {
                        "message": "success",
                        "data": {"user_id": 77112233, "sec_user_id": "MS4wBanProbe", "screen_name": "dead_handle"},
                    },
                    headers={"x-tt-token": "xtt_probe"},
                )
            return _json_resp(url, {"status_code": 0})

        with (
            mock.patch.object(sdk.client, "execute", side_effect=_fake_execute),
            mock.patch.object(
                sdk,
                "call_catalog",
                return_value=_json_resp(
                    "https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/user/profile/self/",
                    {"status_code": 0, "user": {"uid": "77112233", "account_banned": True}},
                ),
            ),
        ):
            elev = sdk.convert_browser_cookies_to_mobile_session(raw_cookie, execute_network=True)

        self.assertFalse(elev.success)
        self.assertTrue(getattr(elev, "account_banned", False))
        self.assertFalse(elev.is_mobile_ready)
        self.assertFalse(elev.persisted_in_store)

        with (
            mock.patch.object(sdk.client, "execute", side_effect=_fake_execute),
            mock.patch.object(
                sdk,
                "call_catalog",
                return_value=_json_resp(
                    "https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/user/profile/self/",
                    {"status_code": 0, "user": {"uid": "77112233", "is_block": False}},
                ),
            ),
        ):
            elev_ok = sdk.convert_browser_cookies_to_mobile_session(raw_cookie, execute_network=True)

        self.assertTrue(elev_ok.success)
        self.assertFalse(getattr(elev_ok, "account_banned", False))

    def test_finalize_mobile_elevation_and_web_tls_never_return_success_when_elev_fails_or_banned(self) -> None:
        sdk = TikTokSDK(fallback_python=True, use_unidbg=False)
        orch = TikTokCredentialLoginOrchestrator(sdk)
        cred = ParsedLoginCredential(
            login_mode=DualCredentialMode.PASSWORD_ONLY,
            username="dead_user",
            password="Password123!",
        )
        auth_res = PassportOperationResult(
            success=True,
            step="password_login",
            user_id="77112233",
            username="dead_user",
            session_id="dead_sess_01",
        )
        beat_ok = _json_resp(
            "https://api16-normal-c-useast1a.tiktokv.com/passport/token/beat/v2/",
            {"message": "success", "data": {"error_code": 0}},
        )
        info_banned = _json_resp(
            "https://api16-normal-c-useast1a.tiktokv.com/passport/account/info/v2/",
            {
                "message": "error",
                "data": {"error_code": 1024, "description": "Tài khoản đã bị khóa (DIE)"},
            },
        )
        with mock.patch.object(sdk, "call_catalog", side_effect=[beat_ok, info_banned]):
            res_banned = orch._finalize_mobile_elevation(
                auth_res,
                login_mode=cred.login_mode,
                step_completed="password_login_complete",
                elevate_network=True,
                flow_steps={},
            )
        self.assertFalse(res_banned.success)
        self.assertTrue(getattr(res_banned, "account_banned", False))

        beat_failed = _json_resp(
            "https://api16-normal-c-useast1a.tiktokv.com/passport/token/beat/v2/",
            {"message": "error", "data": {"error_code": 1004, "description": "Token beat failed"}},
        )
        with mock.patch.object(sdk, "call_catalog", return_value=beat_failed):
            res_failed = orch._finalize_mobile_elevation(
                auth_res,
                login_mode=cred.login_mode,
                step_completed="password_login_complete",
                elevate_network=True,
                flow_steps={},
            )
        self.assertFalse(res_failed.success)

        elev_banned = MobileSessionElevationResult(
            success=False,
            account_id="77112233",
            username="dead_user",
            device_id="7000000000000000001",
            install_id="7000000000000000002",
            is_mobile_ready=False,
            persisted_in_store=False,
            account_banned=True,
            error_code=1024,
            message="Tài khoản đã bị khóa (DIE)",
            mobile_cookies={"sessionid": "dead_sess_01"},
        )

        with (
            mock.patch.object(orch, "_collect_web_cookies", return_value={"sessionid": "dead_sess_01", "sid_tt": "dead_sess_01"}),
            mock.patch.object(sdk.cookie_bridge, "elevate_browser_cookies_to_mobile_session", return_value=elev_banned),
        ):
            res_web_tls = orch._elevate_web_tls_session(
                cred,
                proxy_url="",
                elevate_network=True,
            )
        self.assertFalse(res_web_tls.success)
        self.assertTrue(getattr(res_web_tls, "account_banned", False))

    def test_parse_auth_resp_rejects_banned_payload_even_on_http_200_success(self) -> None:
        sdk = TikTokSDK(fallback_python=True, use_unidbg=False)
        resp_banned = _json_resp(
            "https://api16-normal-c-useast1a.tiktokv.com/passport/user/login/",
            {
                "message": "success",
                "data": {
                    "error_code": 0,
                    "user_id": 77112233,
                    "is_blocked": 1,
                    "description": "Account suspended",
                },
            },
        )
        res = sdk.passport_suite._parse_auth_resp(resp_banned, "password_login")
        self.assertFalse(res.success)
        self.assertEqual(res.step, "account_banned")

        resp_2fa = _json_resp(
            "https://api16-normal-c-useast1a.tiktokv.com/passport/user/login/",
            {
                "message": "error",
                "data": {
                    "error_code": 2020,
                    "verify_ticket": "v_tkt_2fa",
                    "description": "Two-step verification required",
                },
            },
        )
        res_2fa = sdk.passport_suite._parse_auth_resp(resp_2fa, "password_login")
        self.assertFalse(res_2fa.success)
        self.assertNotEqual(res_2fa.step, "account_banned")

    def test_login_with_web_tls_rejects_banned_payload_before_cookies(self) -> None:
        sdk = TikTokSDK(fallback_python=True, use_unidbg=False)
        orch = TikTokCredentialLoginOrchestrator(sdk)
        warm_resp = _json_resp("https://www.tiktok.com/login/phone-or-email/email?lang=en", {})
        banned_post_resp = _json_resp(
            "https://www.tiktok.com/passport/web/user/login/",
            {
                "message": "success",
                "data": {"error_code": 0, "user_id": 77112233, "is_blocked": 1, "description": "Account suspended"},
            },
        )
        with (
            mock.patch.object(sdk.client, "execute", return_value=warm_resp),
            mock.patch.object(orch, "_web_tls_signed_post", return_value=banned_post_resp),
            mock.patch.object(orch, "_collect_web_cookies", return_value={"sessionid": "dead_web_sess"}),
        ):
            res = orch.login_with_web_tls("dead_user|Password123!", elevate_network=False)
        self.assertFalse(res.success)
        self.assertTrue(res.account_banned)
        self.assertEqual(res.step_completed, "account_banned")


if __name__ == "__main__":
    unittest.main()
