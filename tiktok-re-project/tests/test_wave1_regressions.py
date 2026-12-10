from __future__ import annotations

import argparse
import enum
import io
import json
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace

from src.api_catalog import WafCircuitBreaker, get_api_spec, resolve_regional_host
from src.creator_cli_ops import (
    check_video_appeal_status_cli,
    fetch_creator_notices,
    fetch_remote_creator_videos,
)
from src.feature_suites import (
    TikTokAudioNotificationAndHealthSuite,
    calculate_optimal_post_hours,
    parse_traffic_source_matrix,
)
from src.legacy_cli_compat import dispatch_legacy_cli_command, register_legacy_cli_subparsers
from src.proxy_manager import redact_proxy_url


class _DummyAppealStatus(enum.Enum):
    UNDER_REVIEW = "under_review"


class Wave1RegressionTests(unittest.TestCase):
    def test_redact_proxy_url_strips_credentials(self) -> None:
        redacted = redact_proxy_url("http://user123:supersecret@10.0.0.5:8080")
        self.assertNotIn("supersecret", redacted)
        self.assertNotIn("user123", redacted)
        self.assertIn("10.0.0.5:8080", redacted)

    def test_waf_circuit_breaker_never_falls_back_web_hosts_to_api16(self) -> None:
        cb = WafCircuitBreaker(cooldown_seconds=60)
        cb.record_block("https://www.tiktok.com")
        cb.record_block("https://webcast.tiktok.com")
        self.assertEqual(cb.select_host("https://www.tiktok.com"), "https://www.tiktok.com")
        self.assertEqual(cb.select_host("https://webcast.tiktok.com"), "https://webcast.tiktok.com")

    def test_api_catalog_and_regional_enclave_contracts(self) -> None:
        beat = get_api_spec("passport_token_beat_v2")
        verify_st = get_api_spec("passport_web_verify_status")
        self.assertEqual(beat.method, "GET")
        self.assertEqual(verify_st.host_type, "web")
        maliva_host = resolve_regional_host("US", store_idc="maliva")
        self.assertNotIn("no1a.tiktokv.eu", maliva_host)

    def test_traffic_source_matrix_preserves_sub1_percent_when_scale_is_percent(self) -> None:
        frac = parse_traffic_source_matrix(
            {"key_value": [{"key": "For You", "value": 0.14}, {"key": "Search", "value": 0.86}]}
        )
        self.assertEqual(frac["for_you"], 14.0)
        self.assertEqual(frac["search"], 86.0)

        pct = parse_traffic_source_matrix(
            {"key_value": [{"key": "For You", "value": 99.5}, {"key": "Search", "value": 0.5}]}
        )
        self.assertEqual(pct["for_you"], 99.5)
        self.assertEqual(pct["search"], 0.5)

    def test_calculate_optimal_post_hours_returns_none_when_empty(self) -> None:
        res = calculate_optimal_post_hours([])
        self.assertIsNone(res["peak_hour"])
        self.assertEqual(res["peak_window"], "")

    def test_parse_unread_notice_count_supports_groups_list(self) -> None:
        summary = TikTokAudioNotificationAndHealthSuite.parse_unread_notice_count(
            {"data": {"groups": [{"group": 1, "count": 4}, {"group": 2, "count": 3}]}}
        )
        self.assertEqual(summary.unread_all, 7)

    def test_fetch_remote_creator_videos_visibility_duration_and_error(self) -> None:
        ok_sdk = SimpleNamespace(
            device_id="7463176801845829569",
            client=SimpleNamespace(export_cookies=lambda: {"uid_tt": "u1"}),
            studio_analytics_suite=SimpleNamespace(
                fetch_studio_manage_items=lambda cursor=0, size=50: {
                    "status_code": 200,
                    "items": [
                        {"item_id": "1", "visibility": 1, "duration": 1000, "status": 102},
                        {"item_id": "2", "visibility": 2, "duration": 5000, "status": 102},
                    ],
                }
            ),
            call_catalog=lambda *a, **k: SimpleNamespace(status_code=200, json_data={}, error=""),
        )
        res = fetch_remote_creator_videos(ok_sdk)  # type: ignore[arg-type]
        self.assertTrue(res["available"])
        self.assertEqual(res["items"][0]["privacy"], "public")
        self.assertEqual(res["items"][0]["duration_sec"], 1)
        self.assertEqual(res["items"][1]["privacy"], "private")

        err_sdk = SimpleNamespace(
            device_id="7463176801845829569",
            client=SimpleNamespace(export_cookies=lambda: {"uid_tt": "u1"}),
            studio_analytics_suite=SimpleNamespace(
                fetch_studio_manage_items=lambda cursor=0, size=50: {
                    "status_code": 403,
                    "error": "WAF blocked",
                    "items": [],
                }
            ),
            call_catalog=lambda *a, **k: SimpleNamespace(status_code=200, json_data={}, error=""),
        )
        err_res = fetch_remote_creator_videos(err_sdk)  # type: ignore[arg-type]
        self.assertFalse(err_res["available"])
        self.assertIn("WAF", err_res["message"])

    def test_fetch_creator_notices_handles_null_data(self) -> None:
        sdk = SimpleNamespace(
            device_id="7463176801845829569",
            call_catalog=lambda name, **kw: SimpleNamespace(
                status_code=200,
                json_data={"status_code": 0, "data": None} if name == "notice_multi" else {"status_code": 0},
                error="",
            ),
        )
        res = fetch_creator_notices(sdk)  # type: ignore[arg-type]
        self.assertTrue(res["available"])
        self.assertEqual(res["notices"], [])

    def test_check_video_appeal_status_cli_casts_enum_status(self) -> None:
        sdk = SimpleNamespace(
            call_catalog=lambda *a, **k: SimpleNamespace(status_code=404, json_data={}, error="missing"),
            creator_reapply_engine=SimpleNamespace(
                query_appeal_status=lambda account_id="": SimpleNamespace(
                    status=_DummyAppealStatus.UNDER_REVIEW,
                    ticket_id="tkt-1",
                    can_appeal=False,
                    reason="pending",
                )
            ),
        )
        out = check_video_appeal_status_cli(sdk, aweme_id="123")  # type: ignore[arg-type]
        self.assertEqual(out["status"], "under_review")
        json.dumps(out)

    def test_synthesize_legacy_cli_emits_required_device_keys(self) -> None:
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd", required=True)
        register_legacy_cli_subparsers(sub)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = dispatch_legacy_cli_command(
                parser.parse_args(["synthesize", "--profile-id", "wave1-prof", "--soc", "SM8650"])
            )
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload.get("device_id"))
        self.assertTrue(payload.get("install_id"))
        self.assertTrue(payload.get("android_version"))
        self.assertIsInstance(payload.get("hardware_dna"), dict)

    def test_creator_campaigns_parser_accepts_proxy_file_flag(self) -> None:
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd", required=True)
        register_legacy_cli_subparsers(sub)
        args = parser.parse_args(["tiktok-creator", "campaigns", "--proxy-file", "p.txt", "--json"])
        self.assertEqual(args.proxy_file, "p.txt")
        self.assertTrue(args.json)

    def test_token_beat_live_cli_handles_token_beat_result_without_http_status_attr(self) -> None:
        import sys
        import tempfile
        from unittest.mock import patch
        from src import sdk as sdk_mod
        from src.cookie_bridge import TokenBeatResult

        fake_sdk = SimpleNamespace(
            device_id="7123456789012345678",
            store=None,
            _cookie_lock=__import__("threading").RLock(),
            _x_tt_token="xtt_1",
            client=SimpleNamespace(export_cookies=lambda: {"sessionid": "a" * 32}),
            cookie_jar=SimpleNamespace(export_dict=lambda: {}),
            normalize_browser_cookies=lambda c: SimpleNamespace(numeric_user_id="1", uid_tt="1"),
            token_beat_manager=SimpleNamespace(
                execute_token_beat=lambda _n: TokenBeatResult(
                    success=True,
                    user_id="1",
                    x_tt_token="xtt_1",
                    cluster_used="https://api16-normal-no1a.tiktokv.eu",
                    raw_data={"message": "success", "data": {"error_code": 0}},
                )
            ),
        )
        with tempfile.TemporaryDirectory() as td:
            with patch.object(sdk_mod.TikTokSDK, "from_store", return_value=fake_sdk):
                with patch.object(sys, "argv", ["tiktok-sdk", "--db", f"{td}/d.db", "token-beat"]):
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = sdk_mod.main()
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["alive"])
        self.assertEqual(parsed["status_code"], 200)
        self.assertEqual(parsed["cookie_reversion_check"], "PASS")
