from __future__ import annotations

import gzip
import os
import sys
import unittest
from unittest.mock import patch
import urllib.parse

from src.api_catalog import (
    TOKEN_GUARD_CONFIG_PATHS,
    get_api_spec,
    validate_tiktok_https_base_url,
)
from src.creator_cli_ops import (
    delete_remote_video_cli,
    fetch_account_privacy_inbox,
    fetch_video_restriction_cli,
)
from src.device_register import generate_realistic_device
from src.protocols import ApiResponse
from src.remote_mobile_signer import REMOTE_MOBILE_SIGNER
from src.risk_monitor import RiskMonitor
from src.sdk import TikTokSDK
from src.transport_pipeline import StandardUrllibTransport, TikTokHttpDnsResolver
from src.ttencrypt import compute_x_ss_stub


class PhoneBusinessParityTests(unittest.TestCase):
    def test_token_guard_paths_include_aweme_delete(self) -> None:
        self.assertGreaterEqual(len(TOKEN_GUARD_CONFIG_PATHS), 54)
        self.assertIn("/aweme/v1/aweme/delete", TOKEN_GUARD_CONFIG_PATHS)

    def test_delete_aweme_post_null_body_matches_real_phone_wire(self) -> None:
        spec = get_api_spec("delete_aweme_post")
        self.assertEqual(spec.method, "POST")
        self.assertTrue(spec.requires_ticket_guard)

        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        req_post = sdk.advanced_video_manager.prepare_delete_video(
            "7717522198365359382",
            use_post_null_body=True,
            ts=1796876530,
        )
        self.assertEqual(req_post["method"], "POST")
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(req_post["url"]).query)
        self.assertEqual(q.get("aweme_id"), ["7717522198365359382"])
        self.assertEqual(req_post["body"], b"body=null")
        self.assertEqual(req_post["headers"].get("x-ss-stub"), "46C03B52742B3F2615A3ABDF1636B754")
        self.assertEqual(
            req_post["headers"].get("content-type"),
            "application/x-www-form-urlencoded; charset=UTF-8",
        )
        self.assertEqual(req_post["headers"].get("tt-ticket-guard-version"), "3")

        req_get = sdk.advanced_video_manager.prepare_delete_video("7717522198365359382", ts=1796876530)
        self.assertEqual(req_get["method"], "GET")
        self.assertEqual(req_get["body"], b"")

    def test_like_video_post_null_body_matches_real_phone_wire(self) -> None:
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        req_post = sdk.prepare_like_video(
            "7700194484528729345",
            digg_type=0,
            enter_from="homepage_hot",
            post_null_body=True,
            ts=1796875098,
        )
        self.assertEqual(req_post["method"], "POST")
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(req_post["url"]).query)
        self.assertEqual(q.get("aweme_id"), ["7700194484528729345"])
        self.assertEqual(q.get("type"), ["0"])
        self.assertEqual(q.get("enter_from"), ["homepage_hot"])
        self.assertEqual(q.get("friends_upvote"), ["false"])
        self.assertEqual(q.get("channel_id"), ["0"])
        self.assertEqual(req_post["body"], b"body=null")
        self.assertEqual(req_post["headers"].get("x-ss-stub"), "46C03B52742B3F2615A3ABDF1636B754")
        self.assertEqual(
            req_post["headers"].get("content-type"),
            "application/x-www-form-urlencoded; charset=UTF-8",
        )
        self.assertEqual(req_post["headers"].get("tt-ticket-guard-version"), "3")

        req_get = sdk.prepare_like_video("7700194484528729345", digg_type=1, ts=1796875098)
        self.assertEqual(req_get["method"], "GET")

    def test_update_profile_dry_run_uses_real_phone_page_from_1_and_signature_extra(self) -> None:
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        captured: list[dict] = []
        orig = sdk.prepare_catalog_request

        def spy(name_or_path: str, **kwargs):
            captured.append({"name": name_or_path, **kwargs})
            return orig(name_or_path, **kwargs)

        sdk.prepare_catalog_request = spy  # type: ignore[method-assign]
        res = sdk.update_user_profile(signature="hello", dry_run=True)
        self.assertTrue(res["success"])
        self.assertEqual(len(captured), 1)
        payload = captured[0]["payload"]
        self.assertEqual(payload.get("page_from"), "1")
        self.assertEqual(payload.get("signature"), "hello")
        self.assertEqual(payload.get("signature_extra"), "[]")

    def test_11_new_real_phone_catalog_endpoints_registered_and_signable(self) -> None:
        expected = {
            "privacy_unified_config": ("GET", "api", "/tiktok/privacy/unified_config/v1"),
            "privacy_user_settings_v2": ("GET", "api", "/tiktok/privacy/user/settings/v2"),
            "privacy_setting_restriction": ("GET", "api", "/tiktok/privacy/setting/restriction/v1"),
            "privacy_item_restriction": ("GET", "api", "/tiktok/privacy/item/restriction/v1"),
            "notice_janus_multi": ("GET", "api", "/aweme/janus/v1/notice/multi/"),
            "notice_skylight_v1": ("GET", "api", "/tiktok/notice/skylight/v1/"),
            "notice_entrance_list_v1": ("GET", "api", "/tiktok/notice/entrance/list/v1/"),
            "wallet_gateway_home_asset": ("POST", "webcast", "/webcast/api/money/tt_wallet_gateway/v1/home_page/asset"),
            "wallet_gateway_home_valuable": ("POST", "webcast", "/webcast/api/money/tt_wallet_gateway/v1/home_page/valuable"),
            "wallet_gateway_top_notices": ("GET", "webcast", "/webcast/api/money/tt_wallet_gateway/v1/top_notices"),
            "wallet_abs_status": ("GET", "webcast", "/webcast/wallet_api_tiktok/get_abs_status"),
        }
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        for name, (method, host_type, path) in expected.items():
            spec = get_api_spec(name)
            self.assertEqual(spec.method, method)
            self.assertEqual(spec.host_type, host_type)
            self.assertEqual(spec.path, path)
            req = sdk.prepare_catalog_request(name, params={"aweme_id": "123"} if name == "privacy_item_restriction" else None)
            self.assertEqual(req["method"], method)
            self.assertIn("x-argus", req["headers"])

    def test_comment_list_default_params_match_real_phone(self) -> None:
        spec = get_api_spec("comment_list")
        self.assertEqual(spec.default_params.get("ad_pricing_type"), "0")
        self.assertEqual(spec.default_params.get("forward_page_type"), "1")
        self.assertEqual(spec.default_params.get("ad_creative_id"), "0")
        self.assertEqual(spec.default_params.get("scenario"), "0")
        self.assertNotIn("ad_price_type", spec.default_params)

    def test_create_aweme_gzip_compression_and_stub_parity(self) -> None:
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        req = sdk.prepare_catalog_request("create_aweme", payload={"video_id": "v15044gf0000gzip"})
        self.assertEqual(req["headers"].get("content-encoding"), "gzip")
        self.assertEqual(req["body"][:2], b"\x1f\x8b")
        self.assertEqual(req["headers"].get("x-ss-stub"), compute_x_ss_stub(req["body"]))
        plain = gzip.decompress(req["body"]).decode("utf-8")
        self.assertIn("video_id=v15044gf0000gzip", plain)
        self.assertIn("is_hard_code=1", plain)

    def test_like_video_auto_fallbacks_to_post_null_body_on_405_or_empty_but_never_on_challenge(self) -> None:
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        calls: list[tuple[str, dict]] = []

        def fake_call_405(name: str, **kw):
            calls.append((name, kw))
            if name == "dex_like_video_get":
                return ApiResponse(status_code=405, url="https://example.invalid", headers={}, body=b"", json_data=None)
            return ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b'{"status_code":0}', json_data={"status_code": 0})

        sdk.call_catalog = fake_call_405  # type: ignore[method-assign]
        res = sdk.like_video("7700194484528729345")
        self.assertEqual(res.status_code, 200)
        self.assertEqual([c[0] for c in calls], ["dex_like_video_get", "like_video"])
        self.assertEqual(calls[1][1].get("raw_body"), b"body=null")

        calls.clear()

        def fake_call_challenge(name: str, **kw):
            calls.append((name, kw))
            return ApiResponse(
                status_code=200,
                url="https://example.invalid",
                headers={},
                body=b'{"status_code":100005}',
                json_data={"status_code": 100005},
            )

        sdk.call_catalog = fake_call_challenge  # type: ignore[method-assign]
        res2 = sdk.like_video("7700194484528729345")
        self.assertEqual(res2.json_data, {"status_code": 100005})
        self.assertEqual([c[0] for c in calls], ["dex_like_video_get"])

    def test_delete_video_uses_call_catalog_and_auto_fallbacks_to_post_null_body(self) -> None:
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        calls: list[tuple[str, dict]] = []

        def fake_call(name: str, **kw):
            calls.append((name, kw))
            if name == "delete_aweme":
                return ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b"", json_data=None)
            return ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b'{"status_code":0}', json_data={"status_code": 0})

        sdk.call_catalog = fake_call  # type: ignore[method-assign]
        out = delete_remote_video_cli(sdk, aweme_id="7717522198365359382", confirmed=True)
        self.assertTrue(out["ok"])
        self.assertEqual([c[0] for c in calls], ["delete_aweme", "delete_aweme_post"])
        self.assertEqual(calls[1][1].get("raw_body"), b"body=null")

    def test_fetch_account_privacy_inbox_and_video_restriction_parse_cleanly(self) -> None:
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)

        def fake_call(name: str, **_kw):
            payloads = {
                "privacy_unified_config": {"privacy_settings": {"is_private_account": 1}},
                "privacy_user_settings_v2": {"privacy_settings": {"comment": 1, "duet": 3, "stitch": 0, "download": 0, "direct_message": 2}},
                "privacy_setting_restriction": {"restriction_info": [{"key": "dm", "desc": "Age restriction", "res_type": 1}]},
                "notice_count": {"unread_all": 7, "unread_digg": 3, "unread_comment": 2, "unread_mention": 1, "unread_follower": 1, "dm_count": 0},
                "notice_janus_multi": {"notice_lists": [{"notice_list": [{"nid": "n1", "type": "system", "title": "System", "content": "Hello", "has_read": False, "create_time": 1796870000}]}]},
                "notice_skylight_v1": {"skylight_items": [{"id": "s1"}]},
                "notice_entrance_list_v1": {"entrance_list": [{"entrance_id": "activity", "name": "Hoạt động", "unread_count": 5}]},
                "wallet_gateway_home_asset": {"data": {"coin_balance": 240, "diamond_balance": 120, "currency": "USD"}},
                "wallet_gateway_home_valuable": {"data": {"live_reward_usd": 14.5}},
                "wallet_gateway_top_notices": {"data": {"notices": [{"id": "w1", "title": "Payout", "content": "Ready"}]}},
                "wallet_abs_status": {"data": {"is_abs_user": True, "abs_status": "verified"}},
                "privacy_item_restriction": {"status_code": 0, "restriction_info": [{"key": "duet", "desc": "Duet disabled", "res_type": 2}]},
            }
            data = payloads.get(name, {})
            return ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b"{}", json_data=data)

        sdk.call_catalog = fake_call  # type: ignore[method-assign]
        summary = fetch_account_privacy_inbox(sdk)
        self.assertTrue(summary["available"])
        self.assertTrue(summary["privacy"]["private_account"])
        self.assertEqual(summary["privacy"]["comment_filter"], "friends")
        self.assertEqual(summary["privacy"]["duet_setting"], "no_one")
        self.assertEqual(summary["privacy"]["restriction_count"], 1)
        self.assertEqual(summary["inbox"]["unread_all"], 7)
        self.assertEqual(summary["inbox"]["skylight_count"], 1)
        self.assertEqual(summary["inbox"]["entrances"][0]["name"], "Hoạt động")
        self.assertEqual(summary["wallet"]["coin_balance"], 240)
        self.assertEqual(summary["wallet"]["live_reward_cents"], 1450)
        self.assertTrue(summary["wallet"]["abs_eligible"])

        v_res = fetch_video_restriction_cli(sdk, aweme_id="7717522198365359382")
        self.assertTrue(v_res["ok"])
        self.assertEqual(len(v_res["restrictions"]), 1)

    def test_security_and_review_regressions(self) -> None:
        self.assertEqual(validate_tiktok_https_base_url("https://api16-normal-no1a.tiktokv.eu/path"), "https://api16-normal-no1a.tiktokv.eu")
        with self.assertRaises(ValueError):
            validate_tiktok_https_base_url("https://evil.example.com")
        with self.assertRaises(ValueError):
            validate_tiktok_https_base_url("http://api16-normal-c-useast1a.tiktokv.com")

        with patch.object(sys, "frozen", True, create=True), patch.dict(os.environ, {"TUP_CLOUD_ALLOW_WIRE_SEED": "1"}):
            self.assertFalse(REMOTE_MOBILE_SIGNER._allow_wire_seed())

        sdk = TikTokSDK(profile=generate_realistic_device(region="US"), use_unidbg=False, fallback_python=True)
        sdk.sync_proxy_hardware("socks5://user-country-de:pass@127.0.0.1:1080", probe_live=False)
        self.assertIn("no1a.tiktokv.eu", sdk.lookup.search_base_url)

        from types import SimpleNamespace

        mon = RiskMonitor(store=SimpleNamespace(apply_risk_signal=lambda *_a, **_kw: None))  # type: ignore[arg-type]
        sigs = mon.check_response(ApiResponse(status_code=403, url="https://api16-va.tiktokv.com/service/2/dsign/?aid=1233", headers={}, body=b""), "did1")
        self.assertEqual(sigs, [])

        with patch.dict(os.environ, {"TIKTOK_REQUIRE_PROXY": "1"}):
            resolver = TikTokHttpDnsResolver()
            self.assertEqual(resolver.resolve("api16-va.tiktokv.com"), ("161.117.70.145",))

        seen_hosts: list[str] = []
        sdk2 = TikTokSDK(profile=generate_realistic_device(region="US"), use_unidbg=False, fallback_python=True)
        sdk2._store_idc = "useast2a"
        sdk2._store_country = "DE"

        def fake_exec(req: dict):
            seen_hosts.append(urllib.parse.urlparse(req["url"]).netloc)
            if len(seen_hosts) == 1:
                return ApiResponse(status_code=200, url=req["url"], headers={"tt-idc-switch": "no1a", "content-length": "0"}, body=b"")
            return ApiResponse(status_code=200, url=req["url"], headers={}, body=b'{"status_code":0}', json_data={"status_code": 0})

        sdk2.client.execute = fake_exec  # type: ignore[method-assign]
        resp = sdk2.call_catalog("user_profile_self")
        self.assertEqual(resp.json_data, {"status_code": 0})
        self.assertEqual(len(seen_hosts), 2)
        self.assertIn("no1a.tiktokv.eu", seen_hosts[1])

        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading

        class _RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/never")
                self.end_headers()

            def log_message(self, *_args) -> None:
                return None

        srv = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            redir_resp = StandardUrllibTransport().send("GET", f"http://127.0.0.1:{srv.server_port}/test", {})
            self.assertEqual(redir_resp.status_code, 302)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
