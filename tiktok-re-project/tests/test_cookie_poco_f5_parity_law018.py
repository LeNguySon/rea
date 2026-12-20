import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.cookie_bridge import (
    TikTokBrowserToMobileSessionBridge,
    TikTokCookieBridgeNormalizer,
    _strip_web_only_cookies,
)
from src.device_register import DeviceRegistrationResult, generate_realistic_device
from src.device_store import DeviceStore
from src.protocols import ApiResponse
from src.sdk import TikTokSDK

FORBIDDEN_WEB_COOKIES = (
    "sid_ucp_v1",
    "ssid_ucp_v1",
    "tt_chain_token",
    "passport_fe_beating_status",
    "explore_redirect_exit",
)

POCO_F5_MOBILE_22_COOKIES = (
    "sessionid",
    "sessionid_ss",
    "sid_tt",
    "sid_guard",
    "uid_tt",
    "uid_tt_ss",
    "multi_sids",
    "passport_csrf_token",
    "passport_csrf_token_default",
    "odin_tt",
    "cmpl_token",
    "msToken",
    "d_ticket",
    "install_id",
    "ttreq",
    "store-idc",
    "store-country-code",
    "store-country-code-src",
    "store-country-sign",
    "tt-target-idc",
    "tt_session_tlb_tag",
    "tt_ticket_guard_has_set_public_key",
)


class TestCookiePocoF5ParityLaw018(unittest.TestCase):
    def _sdk(self, store: DeviceStore | None = None, region: str = "US") -> TikTokSDK:
        profile = generate_realistic_device(region=region)
        return TikTokSDK(profile=profile, store=store, fallback_python=True, use_unidbg=False)

    def test_strip_web_only_cookies_removes_all_five_web_leaks_and_keeps_mobile_22(self) -> None:
        sid = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        uid = "7707263398807864353"
        ucp_sample = (
            "1.0.1-MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMAoiCIGAiJTCpvntahAB"
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAABoIdXNlYXN0MmIiIDExMTEyMjIyMzMzMzQ0NDQ1NTU1NjY2Njc3Nzc4ODg4EgZ0aWt0b2s"
        )
        raw_header = (
            f"sessionid={sid}; sessionid_ss={sid}; sid_tt={sid}; sid_guard=sg_01; "
            f"uid_tt={uid}; uid_tt_ss={uid}; multi_sids={uid}%3A{sid}; "
            "passport_csrf_token=csrf_01; passport_csrf_token_default=csrf_01; "
            "odin_tt=odin_01; cmpl_token=cmpl_01; msToken=ms_01; d_ticket=dtk_01; "
            "install_id=7719227649000343318; ttreq=1$req_01; "
            "store-idc=no1a; store-country-code=de; store-country-code-src=uid; "
            "store-country-sign=scs_01; tt-target-idc=us-eastred; "
            "tt_session_tlb_tag=sttt%7C1%7Cabc; tt_ticket_guard_has_set_public_key=1; "
            f"sid_ucp_v1={ucp_sample}; ssid_ucp_v1={ucp_sample}; "
            "tt_chain_token=chain_01; passport_fe_beating_status=true; explore_redirect_exit=1"
        )
        norm = TikTokCookieBridgeNormalizer.normalize(raw_header)
        self.assertEqual(norm.sid_ucp_v1, ucp_sample)
        self.assertEqual(norm.numeric_user_id, uid)

        mobile_dict = norm.to_mobile_dict(strip_conflicting_tlb=True)
        for web_key in FORBIDDEN_WEB_COOKIES:
            self.assertNotIn(web_key, mobile_dict, f"web cookie leaked into mobile_dict: {web_key}")
        for mob_key in POCO_F5_MOBILE_22_COOKIES:
            self.assertIn(mob_key, mobile_dict, f"missing POCO F5 mobile cookie: {mob_key}")

        stripped = _strip_web_only_cookies({k: "v" for k in (*FORBIDDEN_WEB_COOKIES, "sessionid")})
        for web_key in FORBIDDEN_WEB_COOKIES:
            self.assertNotIn(web_key, stripped)
        self.assertEqual(stripped.get("sessionid"), "v")

    def test_elevation_persists_ticket_guard_flag_sec_device_token_ts_sign_and_session_origin(self) -> None:
        sid = "b2c3d4e5f60718293a4b5c6d7e8f90a1"
        uid = "7696068656325313569"
        base_cookie = (
            f"sessionid={sid}; sessionid_ss={sid}; sid_tt={sid}; sid_guard=sg_02; "
            f"uid_tt={uid}; uid_tt_ss={uid}; multi_sids={uid}%3A{sid}; "
            "passport_csrf_token=csrf_02; odin_tt=odin_02; "
            "store-idc=useast2b; store-country-code=de; store-country-code-src=uid; "
            "tt-target-idc=us-eastred; tt_session_tlb_tag=sttt%7C1%7Cxyz; "
            "sid_ucp_v1=1.0.1-abc; ssid_ucp_v1=1.0.1-def; tt_chain_token=chain_02; "
            "passport_fe_beating_status=true; explore_redirect_exit=1"
        )

        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "devices.sqlite")
            sdk = self._sdk(store=store, region="US")
            sdk._sec_device_token = "sec_dev_tok_law018"
            sdk._ts_sign = "ts.1.law018_sig"
            sdk._sync_identity(
                DeviceRegistrationResult(
                    device_id="7718451885178766862",
                    install_id="7718451971828516622",
                    cdid=sdk.profile.cdid,
                    openudid=sdk.profile.openudid,
                )
            )

            def fake_execute(req: dict) -> ApiResponse:
                url = str(req.get("url") or "")
                if "/passport/token/beat/v2/" in url:
                    srv_data = base64.b64encode(
                        json.dumps({"ticket": "05tok_law018-3.0.1", "ts_sign_ree": "ts.1.law018_sig"}).encode("utf-8")
                    ).decode("ascii")
                    return ApiResponse(
                        url=url,
                        status_code=200,
                        headers={
                            "x-tt-token": "05tok_law018-3.0.1",
                            "tt-ticket-guard-server-data": srv_data,
                        },
                        body=b'{"message":"success","data":{"app_id":1459,"error_code":0}}',
                        json_data={"message": "success", "data": {"app_id": 1459, "error_code": 0}},
                    )
                if "/passport/account/info/v2/" in url:
                    return ApiResponse(
                        url=url,
                        status_code=200,
                        headers={"x-tt-token": "05tok_law018-3.0.1"},
                        body=b'{"message":"success","data":{"user_id_str":"7696068656325313569","username":"derekour2212","store_country":"de","store_idc":"useast2b"}}',
                        json_data={
                            "message": "success",
                            "data": {
                                "user_id_str": "7696068656325313569",
                                "username": "derekour2212",
                                "store_country": "de",
                                "store_idc": "useast2b",
                            },
                        },
                    )
                return ApiResponse(url=url, status_code=200, headers={}, body=b'{"status_code":0}', json_data={"status_code": 0})

            bridge = TikTokBrowserToMobileSessionBridge(sdk)
            with patch.object(sdk.client, "execute", side_effect=fake_execute):
                res = bridge.elevate_browser_cookies_to_mobile_session(
                    base_cookie,
                    proxy_url=None,
                    country_code="de",
                    register_device_live=False,
                    execute_network=True,
                )

            self.assertTrue(res.success)
            self.assertEqual(res.session_origin, "web_elevated")
            self.assertEqual(sdk.profile.region, "DE")
            self.assertEqual(sdk.profile.mcc_mnc, "26201")
            self.assertEqual(sdk.profile.tz_name, "Europe/Berlin")
            self.assertEqual(res.mobile_cookies.get("tt_ticket_guard_has_set_public_key"), "1")
            self.assertIn("tt_ticket_guard_has_set_public_key=1", res.mobile_cookie_header)
            for web_key in FORBIDDEN_WEB_COOKIES:
                self.assertNotIn(web_key, res.mobile_cookies)
                self.assertNotIn(f"{web_key}=", res.mobile_cookie_header)

            persisted = store.get("7718451885178766862")
            self.assertIsNotNone(persisted)
            assert persisted is not None
            self.assertEqual(persisted.cookies.get("tt_ticket_guard_has_set_public_key"), "1")
            self.assertEqual(persisted.sec_device_token, "sec_dev_tok_law018")
            self.assertEqual(persisted.ts_sign, "ts.1.law018_sig")
            for web_key in FORBIDDEN_WEB_COOKIES:
                self.assertNotIn(web_key, persisted.cookies)

            native_cookie = base_cookie + "; d_ticket=dtk_real_android"
            with patch.object(sdk.client, "execute", side_effect=fake_execute):
                res_spoofed = bridge.elevate_browser_cookies_to_mobile_session(
                    native_cookie,
                    proxy_url=None,
                    country_code="de",
                    register_device_live=False,
                    execute_network=True,
                )
            self.assertTrue(res_spoofed.success)
            self.assertEqual(res_spoofed.session_origin, "web_elevated")

            def fake_execute_beat_1233(req: dict) -> ApiResponse:
                url = str(req.get("url") or "")
                if "/passport/token/beat/v2/" in url:
                    return ApiResponse(
                        url=url,
                        status_code=200,
                        headers={"x-tt-token": "05tok_law018-3.0.1"},
                        body=b'{"message":"success","data":{"app_id":1233,"error_code":0}}',
                        json_data={"message": "success", "data": {"app_id": 1233, "error_code": 0}},
                    )
                if "/passport/account/info/v2/" in url:
                    return ApiResponse(
                        url=url,
                        status_code=200,
                        headers={"x-tt-token": "05tok_law018-3.0.1"},
                        body=b'{"message":"success","data":{"user_id_str":"7696068656325313569","username":"derekour2212","store_country":"de","store_idc":"useast2b"}}',
                        json_data={
                            "message": "success",
                            "data": {
                                "user_id_str": "7696068656325313569",
                                "username": "derekour2212",
                                "store_country": "de",
                                "store_idc": "useast2b",
                            },
                        },
                    )
                return ApiResponse(url=url, status_code=200, headers={}, body=b'{"status_code":0}', json_data={"status_code": 0})

            with patch.object(sdk.client, "execute", side_effect=fake_execute_beat_1233):
                res_1233 = bridge.elevate_browser_cookies_to_mobile_session(
                    base_cookie,
                    proxy_url=None,
                    country_code="de",
                    register_device_live=False,
                    execute_network=True,
                )
            self.assertTrue(res_1233.success)
            self.assertEqual(res_1233.session_origin, "mobile_native")

            def fake_execute_server_dticket(req: dict) -> ApiResponse:
                url = str(req.get("url") or "")
                if "/passport/token/beat/v2/" in url:
                    return ApiResponse(
                        url=url,
                        status_code=200,
                        headers={
                            "x-tt-token": "05tok_law018-3.0.1",
                            "set-cookie": "d_ticket=srv_issued_dtk; Path=/; HttpOnly",
                        },
                        body=b'{"message":"success","data":{"error_code":0}}',
                        json_data={"message": "success", "data": {"error_code": 0}},
                    )
                if "/passport/account/info/v2/" in url:
                    return ApiResponse(
                        url=url,
                        status_code=200,
                        headers={"x-tt-token": "05tok_law018-3.0.1"},
                        body=b'{"message":"success","data":{"user_id_str":"7696068656325313569","username":"derekour2212","store_country":"de","store_idc":"useast2b"}}',
                        json_data={
                            "message": "success",
                            "data": {
                                "user_id_str": "7696068656325313569",
                                "username": "derekour2212",
                                "store_country": "de",
                                "store_idc": "useast2b",
                            },
                        },
                    )
                return ApiResponse(url=url, status_code=200, headers={}, body=b'{"status_code":0}', json_data={"status_code": 0})

            with patch.object(sdk.client, "execute", side_effect=fake_execute_server_dticket):
                res_srv_dtk = bridge.elevate_browser_cookies_to_mobile_session(
                    base_cookie,
                    proxy_url=None,
                    country_code="de",
                    register_device_live=False,
                    execute_network=True,
                )
            self.assertTrue(res_srv_dtk.success)
            self.assertEqual(res_srv_dtk.session_origin, "mobile_native")

            def fake_execute_deleted_dticket(req: dict) -> ApiResponse:
                url = str(req.get("url") or "")
                if "/passport/token/beat/v2/" in url:
                    return ApiResponse(
                        url=url,
                        status_code=200,
                        headers={
                            "x-tt-token": "05tok_law018-3.0.1",
                            "set-cookie": "d_ticket=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
                        },
                        body=b'{"message":"success","data":{"error_code":0}}',
                        json_data={"message": "success", "data": {"error_code": 0}},
                    )
                if "/passport/account/info/v2/" in url:
                    return ApiResponse(
                        url=url,
                        status_code=200,
                        headers={"x-tt-token": "05tok_law018-3.0.1"},
                        body=b'{"message":"success","data":{"user_id_str":"7696068656325313569","username":"derekour2212","store_country":"de","store_idc":"useast2b"}}',
                        json_data={
                            "message": "success",
                            "data": {
                                "user_id_str": "7696068656325313569",
                                "username": "derekour2212",
                                "store_country": "de",
                                "store_idc": "useast2b",
                            },
                        },
                    )
                return ApiResponse(url=url, status_code=200, headers={}, body=b'{"status_code":0}', json_data={"status_code": 0})

            with patch.object(sdk.client, "execute", side_effect=fake_execute_deleted_dticket):
                res_del_dtk = bridge.elevate_browser_cookies_to_mobile_session(
                    base_cookie,
                    proxy_url=None,
                    country_code="de",
                    register_device_live=False,
                    execute_network=True,
                )
            self.assertTrue(res_del_dtk.success)
            self.assertEqual(res_del_dtk.session_origin, "web_elevated")

    def test_offline_mode_sets_unverified_offline_and_strips_web_cookies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "devices.sqlite")
            sdk = self._sdk(store=store, region="US")
            sdk._sec_device_token = "  sec_off_tok  "
            sdk._ts_sign = "ts.1.off"
            sdk._sync_identity(
                DeviceRegistrationResult(
                    device_id="7718451885178766899",
                    install_id="7718451971828516699",
                    cdid=sdk.profile.cdid,
                    openudid=sdk.profile.openudid,
                )
            )
            sdk.cookie_jar.import_dict({"sid_ucp_v1": "dirty_ucp", "tt_chain_token": "dirty_chain"}, domain=".tiktokv.com")
            sdk.client.import_cookies({"sid_ucp_v1": "dirty_ucp", "passport_fe_beating_status": "true"})

            raw = (
                "sessionid=c3d4e5f60718293a4b5c6d7e8f90a1b2; store-idc=no1a; "
                "store-country-code=uk; d_ticket=spoofed_offline; "
                "sid_ucp_v1=1.0.1-dirty; tt_chain_token=chain_dirty; explore_redirect_exit=1"
            )
            bridge = TikTokBrowserToMobileSessionBridge(sdk)
            res = bridge.elevate_browser_cookies_to_mobile_session(raw, execute_network=False)

            self.assertTrue(res.success)
            self.assertEqual(res.session_origin, "unverified_offline")
            self.assertEqual(res.mobile_cookies.get("tt_ticket_guard_has_set_public_key"), "1")
            self.assertIn("tt_ticket_guard_has_set_public_key=1", res.mobile_cookie_header)
            for web_key in FORBIDDEN_WEB_COOKIES:
                self.assertNotIn(web_key, res.mobile_cookies)
                self.assertNotIn(f"{web_key}=", res.mobile_cookie_header)
            persisted = store.get("7718451885178766899")
            self.assertIsNotNone(persisted)
            assert persisted is not None
            self.assertEqual(persisted.sec_device_token, "sec_off_tok")
            self.assertEqual(persisted.ts_sign, "ts.1.off")
            for web_key in FORBIDDEN_WEB_COOKIES:
                self.assertNotIn(web_key, persisted.cookies)

    def test_dirty_store_and_set_cookie_web_leaks_are_purged_everywhere(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "devices.sqlite")
            sdk = self._sdk(store=store, region="US")
            reg = DeviceRegistrationResult(
                device_id="7718451885178766877",
                install_id="7718451971828516677",
                cdid=sdk.profile.cdid,
                openudid=sdk.profile.openudid,
            )
            sdk._sync_identity(reg)
            store.save(
                sdk.profile,
                reg,
                cookies={"sessionid": "d4e5f60718293a4b5c6d7e8f90a1b2c3", "sid_ucp_v1": "dirty_store", "tt_chain_token": "dirty_chain"},
            )
            saved = store.get(reg.device_id)
            assert saved is not None
            self.assertNotIn("sid_ucp_v1", saved.cookies)
            self.assertNotIn("tt_chain_token", saved.cookies)

            sdk.cookie_jar.import_dict({"sid_ucp_v1": "pre_jar", "tt_chain_token": "pre_chain"}, domain=".tiktokv.com")
            sdk.client.import_cookies({"sid_ucp_v1": "pre_cli", "explore_redirect_exit": "1"})

            def fake_execute(req: dict) -> ApiResponse:
                url = str(req.get("url") or "")
                if "/passport/token/beat/v2/" in url:
                    sdk.client.import_cookies({"sid_ucp_v1": "resp_ucp", "tt_chain_token": "resp_chain"})
                    sdk.cookie_jar.import_dict({"sid_ucp_v1": "resp_ucp", "tt_chain_token": "resp_chain"}, domain=".tiktokv.com")
                    return ApiResponse(
                        url=url,
                        status_code=200,
                        headers={
                            "x-tt-token": "05tok_purge",
                            "set-cookie": "sid_ucp_v1=resp_ucp; Path=/, tt_chain_token=resp_chain; Path=/",
                        },
                        body=b'{"message":"success","data":{"app_id":1459,"error_code":0}}',
                        json_data={"message": "success", "data": {"app_id": 1459, "error_code": 0}},
                    )
                if "/passport/account/info/v2/" in url:
                    return ApiResponse(
                        url=url,
                        status_code=200,
                        headers={"x-tt-token": "05tok_purge"},
                        body=b'{"message":"success","data":{"user_id_str":"7696068656325313569","username":"cleanuser","store_country":"us","store_idc":"useast2a"}}',
                        json_data={
                            "message": "success",
                            "data": {
                                "user_id_str": "7696068656325313569",
                                "username": "cleanuser",
                                "store_country": "us",
                                "store_idc": "useast2a",
                            },
                        },
                    )
                return ApiResponse(url=url, status_code=200, headers={}, body=b'{"status_code":0}', json_data={"status_code": 0})

            bridge = TikTokBrowserToMobileSessionBridge(sdk)
            with patch.object(sdk.client, "execute", side_effect=fake_execute):
                res = bridge.elevate_browser_cookies_to_mobile_session(
                    "sessionid=d4e5f60718293a4b5c6d7e8f90a1b2c3; store-idc=useast2a; store-country-code=us",
                    execute_network=True,
                )
            self.assertTrue(res.success)
            for web_key in FORBIDDEN_WEB_COOKIES:
                self.assertNotIn(web_key, res.mobile_cookies)
                self.assertNotIn(f"{web_key}=", res.mobile_cookie_header)

            next_req = sdk.prepare_catalog_request("passport_account_info_v2", ts=1795610010)
            next_cookie_hdr = next_req["headers"].get("cookie", "")
            for web_key in FORBIDDEN_WEB_COOKIES:
                self.assertNotIn(f"{web_key}=", next_cookie_hdr)

    def test_strip_web_only_cookies_handles_whitespace_case_and_injection_chars(self) -> None:
        cleaned = _strip_web_only_cookies(
            {
                "  SID_UCP_V1 ": "bad",
                "TT_Chain_Token": "bad",
                "Passport-SOTL-Auth-Token-Nonce_abc": "bad",
                "bad\r\nname": "bad",
                "bad;name": "bad",
                "bad=name": "bad",
                "  sessionid  ": "good_sid",
            }
        )
        self.assertEqual(cleaned, {"sessionid": "good_sid"})

    def test_web_account_info_fallback_omits_mobile_only_cookie_keys(self) -> None:
        sdk = self._sdk(region="US")
        norm = TikTokCookieBridgeNormalizer.normalize(
            "sessionid=e5f60718293a4b5c6d7e8f90a1b2c3d4; install_id=7719227649000343318; "
            "ttreq=1$req_abc; tt_ticket_guard_has_set_public_key=1; store-country-code=us"
        )
        captured: dict = {}

        def fake_exec(req: dict) -> ApiResponse:
            captured.update(req)
            return ApiResponse(
                url=req["url"],
                status_code=200,
                headers={},
                body=b'{"message":"success","data":{"user_id_str":"123","username":"u"}}',
                json_data={"message": "success", "data": {"user_id_str": "123", "username": "u"}},
            )

        bridge = TikTokBrowserToMobileSessionBridge(sdk)
        with patch.object(sdk.client, "execute", side_effect=fake_exec):
            res = bridge.beat_manager._execute_web_account_info_fallback(norm)
        self.assertTrue(res.success)
        web_cookie = captured["headers"]["cookie"]
        self.assertIn("sessionid=e5f60718293a4b5c6d7e8f90a1b2c3d4", web_cookie)
        self.assertNotIn("tt_ticket_guard_has_set_public_key=", web_cookie)
        self.assertNotIn("install_id=", web_cookie)
        self.assertNotIn("ttreq=", web_cookie)

    def test_passport_beat_and_account_info_v2_omit_synthetic_ttp_headers(self) -> None:
        sdk = self._sdk(region="US")
        for ep in ("passport_token_beat", "passport_token_beat_v2", "passport_account_info_v2"):
            req = sdk.prepare_catalog_request(ep, ts=1795610000)
            hdrs = {k.lower(): v for k, v in req["headers"].items()}
            self.assertEqual(hdrs.get("passport-sdk-version"), "-1")
            self.assertIn("support_webview=1", req["url"])
            for forbidden_hdr in ("x-tt-passport-ticket", "x-tt-bypass-dp", "x-tt-session-sign"):
                self.assertNotIn(forbidden_hdr, hdrs, f"{ep} must not send {forbidden_hdr}")
            self.assertNotIn("reg_store_region=", req["url"])
            self.assertNotIn("user_selected_region=", req["url"])

        login_req = sdk.prepare_catalog_request("passport_user_login", ts=1795610000)
        login_hdrs = {k.lower(): v for k, v in login_req["headers"].items()}
        self.assertEqual(login_hdrs.get("passport-sdk-version"), "-1")
        self.assertEqual(login_hdrs.get("passport-sdk-sign"), "x-tt-token")
        self.assertEqual(login_hdrs.get("passport-sdk-settings"), "x-tt-token")
        self.assertIn("support_webview=1", login_req["url"])
        self.assertNotIn("x-tt-passport-ticket", login_hdrs)
        self.assertNotIn("x-tt-session-sign", login_hdrs)
        self.assertNotIn("x-tt-bypass-dp", login_hdrs)
        self.assertNotIn("reg_store_region=", login_req["url"])

        region_req = sdk.prepare_catalog_request("passport_app_region", ts=1795610000)
        region_hdrs = {k.lower(): v for k, v in region_req["headers"].items()}
        self.assertEqual(region_hdrs.get("x-tt-bypass-dp"), "1")
        self.assertIn("reg_store_region=us", region_req["url"])


if __name__ == "__main__":
    unittest.main()
