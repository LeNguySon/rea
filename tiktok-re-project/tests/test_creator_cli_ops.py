from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.creator_cli_ops import (
    build_full_creator_stats,
    fetch_creator_notices,
    fetch_remote_creator_videos,
    fetch_violations_and_health,
    set_remote_video_visibility_cli,
    submit_video_appeal_cli,
)
from src.legacy_cli_compat import dispatch_legacy_cli_command, register_legacy_cli_subparsers


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    register_legacy_cli_subparsers(sub)
    return parser


class _FakeClient:
    def export_cookies(self) -> dict[str, str]:
        return {"uid_tt": "100998877"}


class _FakeSdk:
    def __init__(self) -> None:
        self.device_id = "7123456789012345678"
        self.profile = SimpleNamespace(region="US")
        self.client = _FakeClient()
        self.studio_analytics_suite = SimpleNamespace(
            fetch_studio_overview_insights=lambda **_kw: {
                "follower_num_history": [{"value": 12450}],
                "vv_history": [{"date": 1795651200, "value": 150000}],
                "like_history": [{"value": 8400}],
            },
            fetch_studio_hash_count=lambda: {"total_videos": 42, "total_likes": 9900},
            fetch_publish_settings=lambda: {"enable_auto_post_check": True},
            fetch_studio_manage_items=lambda **_kw: {
                "status_code": 200,
                "views_month": 150000,
                "items": [
                    {
                        "item_id": "739900112233",
                        "desc": "Video test #fyp",
                        "video": {"duration": 68000},
                        "visibility_type": 0,
                        "statistics": {
                            "play_count": 21000,
                            "digg_count": 1200,
                            "comment_count": 35,
                            "share_count": 12,
                            "collect_count": 19,
                        },
                        "create_time": 1795600000,
                        "finish_rate": 24.5,
                        "status": 140,
                    }
                ],
            },
            fetch_video_deep_analytics=lambda aweme_id, **_kw: {
                "aweme_id": aweme_id,
                "search_terms": [{"keyword": "tutorial", "percentage": 42}],
                "traffic_sources": {"for_you": 81.2, "search": 14.5},
                "shadowban_eval": {"shadowban_status": "safe", "for_you_pct": 81.2},
                "retention": {"finish_rate": 24.5},
            },
        )
        self.payout_wallet_suite = SimpleNamespace(
            fetch_payout_wallet_status=lambda **_kw: SimpleNamespace(
                paypal_status="BOUND",
                paypal_status_vi="Đã liên kết",
                state_kyc="VERIFIED",
                balance_currency="USD",
                currency="USD",
                minimum_pay=10.0,
                balance=84.50,
            )
        )
        self.advanced_video_manager = SimpleNamespace(
            modify_visibility=lambda _id, _priv: SimpleNamespace(
                status_code=200, json_data={"status_code": 0}
            ),
            delete_video=lambda _id: SimpleNamespace(
                status_code=200, json_data={"status_code": 0}
            ),
            submit_audit_appeal=lambda _id, _text: SimpleNamespace(
                status_code=200, json_data={"status_code": 0}
            ),
        )
        self.creator_reapply_engine = SimpleNamespace(
            query_appeal_status=lambda **_kw: SimpleNamespace(
                ticket_id="tkt-1",
                status="appeal_pending",
                can_appeal=False,
                reason="Under review",
            )
        )

    def call_catalog(self, name: str, **_kw):
        mapping = {
            "user_profile_self": {
                "user": {"follower_count": 12450, "total_favorited": 9900, "aweme_count": 42}
            },
            "creator_m10n_balance_details": {
                "other_income_balance": {"units": 70, "nanos": 0},
                "tt_shop_balance": {"units": 14, "nanos": 500000000},
                "daily_estimated_income": [
                    {"time": 1795651200, "money": {"units": 12, "nanos": 400000000}},
                    {"time": 1795737600, "money": {"units": 9, "nanos": 100000000}},
                ],
                "qualified_views_count": 88000,
                "avg_rpm_usd": 1.05,
            },
            "creator_m10n_reward_analytics": {"avg_rpm_usd": 1.05, "qualified_views_count": 88000},
            "creator_m10n_all_programs": {
                "active_m10n_programs": [
                    {"m10n_project": 9, "name": "Creator Rewards Program", "requirements_met": 3, "total_requirements": 3}
                ],
                "eligible_to_apply_m10n_programs": [],
                "ineligible_to_apply_m10n_programs": [],
            },
            "creator_monetization_reapply_eligibility": {
                "is_cool_off_passed": True,
                "remaining_cool_off_days": 0,
                "followers_count": 12450,
                "views_last_30d": 150000,
                "active_strikes_count": 0,
                "can_reapply": True,
            },
            "web_moderation_penalties": {"account_penalties": [], "posts_with_penalties": []},
            "violation_list_v1": {
                "violation_infos": [
                    {
                        "aweme_id": "739900112233",
                        "violation_id": "v-01",
                        "violation_type": "unoriginal_content",
                        "reason_description": "Unoriginal clip",
                        "disqualified_timestamp": 1795651200,
                        "appeal_status": "NOT_SUBMITTED",
                    }
                ]
            },
            "creator_monetization_violation_detail": {
                "aweme_id": "739900112233",
                "violation_id": "v-01",
                "matched_start_sec": 12.0,
                "matched_end_sec": 28.0,
                "similarity_score": 0.84,
                "attempts_remaining": 1,
                "can_appeal": True,
            },
            "notice_count": {"unread_all": 2, "unread_comment": 1, "unread_mention": 1},
            "notice_multi": {
                "notices": [
                    {
                        "nid": "n-1",
                        "type": "policy",
                        "title": "Thông báo vi phạm",
                        "content": "Video #739900112233 bị loại khỏi Quỹ Thưởng",
                        "aweme_id": "739900112233",
                        "has_read": False,
                        "create_time": 1795651200,
                    }
                ]
            },
            "creator_monetization_appeal": {"status_code": 0, "status_msg": "ok"},
            "creator_monetization_appeal_status": {"appeal_status": "under_review", "ticket_id": "tkt-99"},
        }
        return SimpleNamespace(status_code=200, json_data=mapping.get(name, {}), error="")


def test_creator_cli_ops_aggregates_stats_videos_violations_notices_and_appeal(tmp_path: Path) -> None:
    sdk = _FakeSdk()
    stats = build_full_creator_stats(sdk, account_id="100998877")  # type: ignore[arg-type]
    assert stats["monetization"]["earned_cents"] == 2150
    assert stats["monetization"]["balance_cents"] == 8450
    assert stats["monetization"]["base_reward_cents"] == 7000
    assert stats["monetization"]["extra_reward_cents"] == 1450
    assert len(stats["monetization"]["daily_earnings"]) == 2
    assert stats["monetization"]["rewards_status"] == "active"
    assert stats["analytics"]["total_videos"] == 42
    assert stats["analytics"]["total_views"] == 150000

    parser = _build_parser()
    parsed_stats = parser.parse_args(
        ["tiktok-creator", "stats", "--proxy-url", "http://127.0.0.1:8080", "--country", "US", "--json"]
    )
    assert parsed_stats.proxy_url == "http://127.0.0.1:8080"
    assert parsed_stats.country == "US"

    videos = fetch_remote_creator_videos(sdk)  # type: ignore[arg-type]
    assert videos["item_count"] == 1
    assert videos["items"][0]["aweme_id"] == "739900112233"
    assert videos["items"][0]["violation_status"] == "NOT_SUBMITTED"

    viols = fetch_violations_and_health(sdk)  # type: ignore[arg-type]
    assert viols["violation_count"] == 1
    assert viols["violations"][0]["similarity_pct"] == 84.0

    notices = fetch_creator_notices(sdk)  # type: ignore[arg-type]
    assert notices["unread_all"] == 2
    assert notices["notices"][0]["notice_id"] == "n-1"

    appeal = submit_video_appeal_cli(sdk, aweme_id="739900112233", violation_id="v-01")  # type: ignore[arg-type]
    assert appeal["ok"] is True

    note_file = tmp_path / "appeal_note.txt"
    note_file.write_text("Quay dung nguyen tac 100%", encoding="utf-8")
    buf = io.StringIO()
    with patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk), redirect_stdout(buf):
        rc = dispatch_legacy_cli_command(
            parser.parse_args(
                [
                    "tiktok-creator",
                    "appeal-video",
                    "--aweme-id",
                    "739900112233",
                    "--violation-id",
                    "v-01",
                    "--note-file",
                    str(note_file),
                    "--json",
                ]
            )
        )
    assert rc == 0
    assert json.loads(buf.getvalue())["status"] == "submitted"


def test_parent_db_preserved_across_creator_subcommands_and_proxy_file_supported() -> None:
    root = argparse.ArgumentParser()
    root.add_argument("--db", default="default.db")
    root.add_argument("--region", default="US")
    root.add_argument("--device-id", default=None)
    sub = root.add_subparsers(dest="cmd", required=True)
    register_legacy_cli_subparsers(sub)

    for tail in (
        ["tiktok-creator", "stats", "--json"],
        ["tiktok-creator", "scan-penalty", "--proxy-file", "p.txt", "--json"],
        ["tiktok-creator", "strikes", "--proxy-file", "p.txt", "--json"],
        ["tiktok-creator", "videos", "--proxy-file", "p.txt", "--country", "MX", "--json"],
        ["tiktok-creator", "violations", "--proxy-file", "p.txt", "--json"],
        ["tiktok-creator", "notices", "--proxy-file", "p.txt", "--json"],
        ["tiktok-creator", "video-insights", "--aweme-id", "768", "--proxy-file", "p.txt", "--json"],
        ["tiktok-creator", "diagnose", "--proxy-file", "p.txt", "--json"],
        ["tiktok-creator", "reapply", "--yes", "--proxy-file", "p.txt", "--json"],
    ):
        args = root.parse_args(["--db", "C:/shards/shard_12.sqlite", "--region", "MX", "--device-id", "7494", *tail])
        assert args.db == "C:/shards/shard_12.sqlite"


def test_studio_views_month_and_top_level_string_video_metrics_are_extracted() -> None:
    class _TopLevelStudioSdk:
        device_id = "7494694962707960332"
        profile = SimpleNamespace(region="MX", language="en")
        client = _FakeClient()
        payout_wallet_suite = SimpleNamespace(
            fetch_payout_wallet_status=lambda include_pipo_details=False: SimpleNamespace(
                paypal_status="UNBOUND",
                paypal_status_vi="Chưa liên kết",
                state_kyc="No",
                balance_currency="GBP",
                currency="GBP",
                minimum_pay=10.0,
                balance=0.0,
            )
        )
        studio_analytics_suite = SimpleNamespace(
            fetch_studio_overview_insights=lambda date_range="DATA_DATE_RANGE_30D", tz_offset=0: {
                "views_month": 299104,
                "retention_stats": {"total_new": 270736, "total_returning": 7344},
            },
            fetch_studio_hash_count=lambda: {"total_videos": 49, "total_likes": 85998},
            fetch_publish_settings=lambda: {"status_code": 200},
            fetch_studio_manage_items=lambda cursor=0, size=50: {
                "status_code": 200,
                "item_count": 2,
                "views_month": 299104,
                "items": [
                    {
                        "item_id": "7684853491164138774",
                        "desc": "007-05",
                        "duration": 106734,
                        "play_count": "1484",
                        "like_count": "15",
                        "comment_count": "40",
                        "share_count": "3",
                        "favorite_count": "7",
                        "visibility": 1,
                        "status": 102,
                        "in_review": False,
                        "create_time": "1789269430",
                    }
                ],
            },
        )

        @staticmethod
        def call_catalog(name: str, *, params=None, payload=None):
            mapping = {
                "user_profile_self": {"user": {"follower_count": 6317}},
                "creator_m10n_all_programs": {},
            }
            return SimpleNamespace(status_code=200, json_data=mapping.get(name, {}), error="")

    sdk = _TopLevelStudioSdk()
    stats = build_full_creator_stats(sdk, account_id="sandra.jones1169")  # type: ignore[arg-type]
    assert stats["analytics"]["followers"] == 6317
    assert stats["analytics"]["views_30d"] == 299104
    assert stats["analytics"]["total_views"] == 299104
    assert stats["monetization"]["eligibility"]["views_30d"] == 299104

    videos = fetch_remote_creator_videos(sdk)  # type: ignore[arg-type]
    item = videos["items"][0]
    assert item["views"] == 1484
    assert item["likes"] == 15
    assert item["comments"] == 40
    assert item["shares"] == 3
    assert item["saves"] == 7
    assert item["duration_sec"] == 106
    assert item["privacy"] == "public"
    assert item["crp_eligible"] is True


def test_studio_web_user_origin_m10n_center_settings_and_camel_case_posts_with_penalties() -> None:
    calls: list[tuple[str, dict[str, str] | None]] = []

    class _GbViaMxSdk:
        device_id = "7463176801845829569"
        profile = SimpleNamespace(region="MX", language="es")
        client = _FakeClient()
        payout_wallet_suite = SimpleNamespace(
            fetch_payout_wallet_status=lambda include_pipo_details=False: SimpleNamespace(
                paypal_status="UNBOUND",
                paypal_status_vi="Chưa liên kết",
                state_kyc="No",
                balance_currency="",
                currency="USD",
                minimum_pay=10.0,
                balance=0.0,
            )
        )
        studio_analytics_suite = SimpleNamespace(
            fetch_studio_overview_insights=lambda date_range="DATA_DATE_RANGE_30D", tz_offset=0: {"views_month": 299104},
            fetch_studio_hash_count=lambda: {"total_videos": 49, "total_likes": 86018},
            fetch_publish_settings=lambda: {"status_code": 200},
            fetch_studio_manage_items=lambda cursor=0, size=50: {
                "status_code": 200,
                "item_count": 1,
                "views_month": 299104,
                "has_more": True,
                "next_cursor": 50,
                "items": [
                    {
                        "item_id": "7708766743874899223",
                        "desc": "613",
                        "duration": 68000,
                        "play_count": "202",
                        "like_count": "3",
                        "comment_count": "0",
                        "share_count": "0",
                        "favorite_count": "0",
                        "visibility": 1,
                        "status": 102,
                        "in_review": False,
                        "create_time": "1789269430",
                    }
                ],
            },
        )

        @staticmethod
        def call_catalog(name: str, *, params=None, payload=None):
            calls.append((name, params))
            mapping = {
                "studio_web_user": {
                    "statusCode": 0,
                    "userBaseInfo": {
                        "UserProfile": {
                            "UserBase": {
                                "Region": {"Region": "MX", "RegistrationCountry": "gb", "SystemRegion": "MX"},
                                "NickName": "Sandra Jones",
                                "Signature": "",
                            }
                        }
                    },
                },
                "user_profile_self": {"user": {"follower_count": 6319, "total_favorited": 86018, "aweme_count": 49}},
                "creator_m10n_reward_analytics": {
                    "status_code": 0,
                    "thirty_d_income": {"units": 42, "nanos": 500_000_000, "formatted_no_symbol": "42.50"},
                    "rpm": {"units": 0, "nanos": 880_000_000},
                    "selected_currency": {"code": "GBP"},
                },
                "creator_m10n_settings": {"status_code": 0, "date_reapply": "2026-12-20", "selected_currency": {"code": "GBP"}},
                "creator_m10n_all_programs": {},
                "web_moderation_penalties": {
                    "BaseResp": {"StatusCode": 0, "StatusMessage": ""},
                    "account_penalties": [],
                    "posts_with_penalties": [
                        {
                            "itemId": "7708766743874899223",
                            "post_metadata": {"create_time": "11/16/2026 01:52 PM", "title": "613"},
                        },
                        {
                            "itemId": "7696319899324534038",
                            "post_metadata": {"create_time": "10/14/2026 12:52 AM", "title": ""},
                        },
                    ],
                },
            }
            return SimpleNamespace(status_code=200, json_data=mapping.get(name, {}), error="")

    sdk = _GbViaMxSdk()
    stats = build_full_creator_stats(sdk, account_id="sandra.jones1169")  # type: ignore[arg-type]
    assert stats["analytics"]["account_country"] == "GB"
    assert stats["monetization"]["account_country"] == "GB"
    assert stats["monetization"]["earned_cents"] == 4250
    assert stats["monetization"]["rpm_micros"] == 880_000
    assert stats["monetization"]["currency"] == "GBP"
    assert stats["monetization"]["eligibility"]["reapply_available_date"] == "2026-12-20"
    assert any(n == "creator_m10n_all_programs" and (p or {}).get("region") == "GB" for n, p in calls)

    health = fetch_violations_and_health(sdk, account_id="sandra.jones1169")  # type: ignore[arg-type]
    assert health["violation_count"] == 2
    assert [v["aweme_id"] for v in health["violations"]] == ["7708766743874899223", "7696319899324534038"]
    assert health["violations"][0]["disqualified_ts"] > 0
    assert "613" in health["violations"][0]["reason"]

    videos = fetch_remote_creator_videos(sdk)  # type: ignore[arg-type]
    assert videos["items"][0]["crp_eligible"] is False
    assert videos["items"][0]["violation_status"] == "can_appeal"
    assert videos["has_more"] is True
    assert videos["next_cursor"] == 50


def test_multilingual_fyf_daily_views_audience_intel_and_penalty_transparency_enrichment() -> None:
    from src.feature_suites import (
        evaluate_fyf_shadowban_from_traffic,
        parse_studio_insights_overview,
    )

    parsed_ov = parse_studio_insights_overview(
        {
            "analytics_overview_views": {
                "list": {
                    "value": [
                        {"message": {"timestamp": 1795219200}, "value": 22301},
                        {"message": {"timestamp": 1795305600}, "value": 35218},
                    ]
                }
            },
            "analytics_overview_traffic_source": {
                "list": [{"key": "Para ti", "value": "99.8"}, {"key": "Buscar", "value": "0.2"}]
            },
        }
    )
    assert parsed_ov["views_month"] == 57519
    assert len(parsed_ov["vv_history"]) == 2
    assert parsed_ov["vv_history"][0]["timestamp"] == 1795219200
    assert parsed_ov["shadowban_status"] == "safe"
    assert parsed_ov["for_you_pct"] == 99.8

    vi_fyf = evaluate_fyf_shadowban_from_traffic({"dành cho bạn": 88.5, "khác": 11.5})
    assert vi_fyf["shadowban_status"] == "safe"
    assert vi_fyf["for_you_pct"] == 88.5

    called_catalogs: list[str] = []
    called_urls: list[str] = []

    class _FullInsightClient(_FakeClient):
        @staticmethod
        def execute(req):
            path = str(req.get("path") or req.get("url") or "")
            called_urls.append(path)
            if "gettransparencypagecontent" in path:
                return SimpleNamespace(
                    status_code=200,
                    json_data={
                        "BaseResp": {"StatusCode": 0},
                        "showAppealBtn": True,
                        "appealDetails": [{"penaltyID": "pen-881", "penaltySource": 1}],
                        "transparencyDetailPageContent": "Unoriginal or low-quality content flagged",
                    },
                )
            if "getPenaltyDetails" in path:
                return SimpleNamespace(
                    status_code=200,
                    json_data={
                        "status_code": 0,
                        "appeal_status": 0,
                        "penalties": [
                            {
                                "penalty_reason_info_list": [
                                    {"title": "Originality Issue", "content": "Not eligible for For You feed"}
                                ]
                            }
                        ],
                    },
                )
            return SimpleNamespace(status_code=200, json_data={})

    class _RichStudioSdk:
        device_id = "7463176801845829569"
        profile = SimpleNamespace(region="MX", language="es")
        client = _FullInsightClient()
        payout_wallet_suite = SimpleNamespace(
            fetch_payout_wallet_status=lambda include_pipo_details=False: SimpleNamespace(
                paypal_status="UNBOUND",
                paypal_status_vi="Chưa liên kết",
                state_kyc="No",
                balance_currency="GBP",
                currency="GBP",
                minimum_pay=10.0,
                balance=0.0,
            )
        )
        studio_analytics_suite = SimpleNamespace(
            fetch_studio_overview_insights=lambda date_range="DATA_DATE_RANGE_30D", tz_offset=0: (
                {"views_month": 299104, "retention_stats": {"total_new": 270736, "total_returning": 7344, "returning_ratio": 2.6}}
                if date_range == "DATA_DATE_RANGE_30D"
                else {
                    "views_month": 321405,
                    "vv_history": [
                        {"timestamp": 1795219200, "value": 22301},
                        {"timestamp": 1795305600, "value": 35218},
                    ],
                    "optimal_hour": 17,
                    "optimal_posting_hours": {"peak_hour": 17, "peak_window": "16:00 - 18:00", "peak_users": 72456},
                    "traffic_sources": {"para ti": 99.8, "buscar": 0.2},
                    "retention_stats": {"total_new": 270736, "total_returning": 7344, "returning_ratio": 2.6},
                }
            ),
            fetch_studio_hash_count=lambda: {"total_videos": 49, "total_likes": 86068},
            fetch_publish_settings=lambda: {"status_code": 200},
            fetch_audience_intelligence=lambda tz_offset=0: {
                "demographics": {
                    "follower_countries": [
                        {"country": "VE", "percentage": 11.1},
                        {"country": "MX", "percentage": 10.4},
                    ]
                },
                "optimal_hours": {"peak_hour": 17, "peak_window": "16:00 - 18:00", "peak_users": 72456},
            },
        )

        @staticmethod
        def prepare_api_request(method: str, path: str, *, host=None, params=None):
            return {"method": method, "path": path, "host": host, "params": params}

        @staticmethod
        def call_catalog(name: str, *, params=None, payload=None):
            called_catalogs.append(name)
            mapping = {
                "studio_web_user": {
                    "statusCode": 0,
                    "userBaseInfo": {"UserProfile": {"UserBase": {"Region": {"RegistrationCountry": "gb"}}}},
                },
                "user_profile_self": {"user": {"follower_count": 6322, "total_favorited": 86068, "aweme_count": 49}},
                "creator_m10n_all_programs": {
                    "ineligible_to_apply_m10n_programs": [
                        {
                            "name": "Creator Rewards Program",
                            "m10n_project": 9,
                            "requirements_met": 3,
                            "total_requirements": 4,
                            "access_restriction_info": {"is_access_restricted": False},
                        }
                    ]
                },
                "creator_m10n_settings": {"status_code": 0, "date_reapply": "2026-12-20"},
                "web_moderation_penalties": {
                    "BaseResp": {"StatusCode": 0},
                    "account_penalties": [],
                    "posts_with_penalties": [
                        {"itemId": "7708766743874899223", "post_metadata": {"create_time": "11/16/2026 01:52 PM", "title": "613"}}
                    ],
                },
                "violation_list_v1": {"violation_infos": []},
            }
            return SimpleNamespace(status_code=200, json_data=mapping.get(name, {}), error="")

    sdk = _RichStudioSdk()
    stats = build_full_creator_stats(sdk, account_id="sandra.jones1169")  # type: ignore[arg-type]
    assert "creator_monetization_violations" not in called_catalogs
    assert "creator_monetization_reapply_eligibility" not in called_catalogs
    assert len(stats["analytics"]["daily_views"]) == 2
    assert stats["analytics"]["daily_views"][0]["day_epoch"] == 1795219200
    assert stats["analytics"]["daily_views"][0]["value"] == 22301
    assert stats["analytics"]["optimal_hour"] == 17
    assert stats["analytics"]["optimal_posting_hours"]["peak_window"] == "16:00 - 18:00"
    assert stats["analytics"]["retention_stats"]["total_new"] == 270736
    assert stats["analytics"]["audience_intelligence"]["demographics"]["follower_countries"][0]["country"] == "VE"
    v0 = stats["health"]["violations"][0]
    assert v0["violation_id"] == "pen-881"
    assert v0["can_appeal"] is True
    assert "Originality Issue" in v0["reason"]
    assert any("gettransparencypagecontent" in u for u in called_urls)


def test_tiktok_interact_like_comment_follow_proxy_dry_run_and_status_checks() -> None:
    parser = _build_parser()
    calls: list[tuple[str, dict[str, str]]] = []

    class _InteractFakeSdk:
        _uid_to_sec_uid: dict[str, str] = {}

        def prepare_like_video(self, aweme_id: str, *, digg_type: int = 1):
            calls.append(("prepare_like", {"aweme_id": aweme_id, "digg_type": str(digg_type)}))
            return {"url": f"https://api.tiktokv.com/aweme/v1/commit/item/digg/?aweme_id={aweme_id}"}

        def prepare_post_comment(self, aweme_id: str, text: str, *, reply_id: str = ""):
            calls.append(("prepare_comment", {"aweme_id": aweme_id, "text": text, "reply_id": reply_id}))
            return {"url": "https://api.tiktokv.com/aweme/v1/comment/publish/"}

        def prepare_follow_user(self, *, user_id: str = "", sec_user_id: str = "", follow_type: int = 1, enter_from: str = ""):
            calls.append(("prepare_follow", {"user_id": user_id, "sec_user_id": sec_user_id, "enter_from": enter_from}))
            return {"url": "https://api.tiktokv.com/aweme/v1/commit/follow/user/"}

        def call_web_mirror(self, name: str, *, params=None):
            calls.append(("web_mirror", dict(params or {})))
            return SimpleNamespace(
                status_code=200,
                json_data={"user": {"uid": "7112233445566778899", "sec_uid": "MS4wLjAB_resolved"}},
            )

        def follow_user(self, *, user_id: str = "", sec_user_id: str = "", follow_type: int = 1, enter_from: str = ""):
            calls.append(("live_follow", {"user_id": user_id, "sec_user_id": sec_user_id, "follow_type": str(follow_type)}))
            return SimpleNamespace(status_code=200, json_data={"status_code": 0, "follow_status": 1})

        def run_interaction_precondition(self, action: str, aweme_id: str, *, comment_id: str = "", reply_id: str = "", reply_to_reply_id: str = ""):
            calls.append(("precondition", {"action": action, "aweme_id": aweme_id}))
            return reply_id, reply_to_reply_id

        def like_video(self, aweme_id: str, *, digg_type: int = 1):
            calls.append(("live_like", {"aweme_id": aweme_id}))
            return SimpleNamespace(status_code=200, json_data={"status_code": 8, "status_msg": "login expired"})

    fake_sdk = _InteractFakeSdk()
    with patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=fake_sdk):
        buf = io.StringIO()
        args = parser.parse_args([
            "tiktok-interact",
            "like",
            "--aweme-id",
            "https://www.tiktok.com/@creator/video/7400123456789012345",
            "--proxy-file",
            "p.tmp",
            "--dry-run",
            "--json",
        ])
        with redirect_stdout(buf):
            rc = dispatch_legacy_cli_command(args)
        assert rc == 0
        out_like = json.loads(buf.getvalue())
        assert out_like["success"] is True
        assert out_like["dry_run"] is True
        assert out_like["aweme_id"] == "7400123456789012345"

        buf_empty = io.StringIO()
        args_empty = parser.parse_args([
            "tiktok-interact",
            "comment",
            "--aweme-id",
            "7400123456789012345",
            "--text",
            "   ",
            "--dry-run",
            "--json",
        ])
        with redirect_stdout(buf_empty):
            rc_empty = dispatch_legacy_cli_command(args_empty)
        assert rc_empty == 1
        assert json.loads(buf_empty.getvalue())["success"] is False

        buf_fol = io.StringIO()
        args_fol = parser.parse_args([
            "tiktok-interact",
            "follow",
            "--target",
            "https://www.tiktok.com/@demo_creator",
            "--json",
        ])
        with redirect_stdout(buf_fol):
            rc_fol = dispatch_legacy_cli_command(args_fol)
        assert rc_fol == 0
        assert json.loads(buf_fol.getvalue())["success"] is True
        assert ("live_follow", {"user_id": "7112233445566778899", "sec_user_id": "MS4wLjAB_resolved", "follow_type": "1"}) in calls

        buf_fail = io.StringIO()
        args_fail = parser.parse_args([
            "tiktok-interact",
            "like",
            "--aweme-id",
            "7400123456789012345",
            "--json",
        ])
        with redirect_stdout(buf_fail):
            rc_fail = dispatch_legacy_cli_command(args_fail)
        assert rc_fail == 1
        fail_payload = json.loads(buf_fail.getvalue())
        assert fail_payload["success"] is False
        assert "login expired" in fail_payload["error_message"]


def test_build_full_creator_stats_marks_unavailable_when_all_core_endpoints_fail() -> None:
    class _DeadAnalytics:
        def fetch_studio_overview_insights(self, **_kw):
            raise RuntimeError("session expired")

        def fetch_audience_intelligence(self, **_kw):
            raise RuntimeError("session expired")

        def fetch_studio_hash_count(self):
            raise RuntimeError("session expired")

        def fetch_publish_settings(self):
            raise RuntimeError("session expired")

    class _DeadWallet:
        def fetch_payout_wallet_status(self, **_kw):
            raise RuntimeError("session expired")

    class _DeadSdk:
        def __init__(self) -> None:
            self.device_id = "7123456789012345678"
            self.profile = SimpleNamespace(region="US")
            self.client = _FakeClient()
            self.studio_analytics_suite = _DeadAnalytics()
            self.payout_wallet_suite = _DeadWallet()

        def call_catalog(self, _name: str, **_kw):
            return SimpleNamespace(status_code=401, json_data={}, error="HTTP 401")

    stats = build_full_creator_stats(_DeadSdk(), account_id="dead_acc")  # type: ignore[arg-type]
    assert stats["analytics"]["available"] is False
    assert stats["analytics"].get("error")
    assert stats["monetization"]["available"] is False
    assert stats["health"]["available"] is False


def test_violation_source_follows_the_violation_type_and_unknown_types_keep_tiktoks_name() -> None:
    from src.api_catalog import TikTokCreatorMonetizationSuite
    from src.creator_cli_ops import violation_source_kind, violation_type_label

    records = TikTokCreatorMonetizationSuite.parse_violations_list(
        {
            "violation_infos": [
                {"aweme_id": "1", "violation_id": "a", "violation_type": "unoriginal_content"},
                {"aweme_id": "2", "violation_id": "b", "violation_type": "community_guideline"},
                {"aweme_id": "3", "violation_id": "c", "violation_type": "Copyright_Infringement"},
                {"aweme_id": "4", "violation_id": "d"},
            ]
        }
    )
    labels = [violation_type_label(r) for r in records]
    assert labels == ["unoriginal_content", "community_guideline", "copyright_infringement", "other"]
    assert [violation_source_kind(label) for label in labels] == ["crp", "community", "community", "community"]
    assert violation_source_kind("under_one_minute") == "crp"
    assert violation_source_kind("qr_code_or_watermark") == "crp"


def test_reward_analytics_total_income_is_kept_apart_from_the_30_day_income() -> None:
    from src.feature_suites import parse_m10n_center_payload

    both = parse_m10n_center_payload(
        "https://x/tiktok/v1/creator/m10n_center/reward_analytics",
        {"status_code": 0, "thirty_d_income": "12.50", "total_income": "480.25", "rpm": "0.9"},
    )
    assert both["money_earned"] == 12.5
    assert both["earned_period"] == "30d"
    assert both["total_income"] == 480.25

    only_30d = parse_m10n_center_payload(
        "https://x/tiktok/v1/creator/m10n_center/reward_analytics",
        {"status_code": 0, "thirty_d_income": "3.00"},
    )
    assert "total_income" not in only_30d


def test_fetch_violations_and_health_cloud_thin_uses_mobile_endpoints_without_web_signing() -> None:
    import os

    seen_calls: list[str] = []

    class _CloudThinSdk:
        def __init__(self) -> None:
            self.device_id = "7123456789012345678"
            self.profile = SimpleNamespace(region="MX")
            self.client = _FakeClient()

        def call_catalog(self, name: str, **_kw):
            seen_calls.append(name)
            if name == "web_moderation_penalties":
                raise PermissionError("Web signing runs in GoLogin Orbita 139 browser.")
            if name in ("violation_list_v1", "creator_monetization_violations"):
                return SimpleNamespace(status_code=200, json_data={"status_code": 0, "violation_list": []}, error="")
            return SimpleNamespace(status_code=200, json_data={"status_code": 0}, error="")

    with patch.dict(os.environ, {"TIKTOK_REMOTE_SIGN_ONLY": "1"}, clear=False):
        res = fetch_violations_and_health(_CloudThinSdk())  # type: ignore[arg-type]

    assert "web_moderation_penalties" not in seen_calls
    assert "violation_list_v1" in seen_calls
    assert "creator_monetization_violations" in seen_calls
    assert res["available"] is True
    assert res["violations_complete"] is True
    assert res["message"] == ""
    assert res["violation_count"] == 0


def test_build_full_creator_stats_falls_back_to_mobile_m10n_on_web_html_checkpoint() -> None:
    seen_calls: list[str] = []

    class _HtmlWebM10nSdk(_FakeSdk):
        def call_catalog(self, name: str, **kw):
            seen_calls.append(name)
            if name in ("creator_m10n_balance_details", "creator_m10n_reward_analytics"):
                return SimpleNamespace(
                    status_code=200,
                    headers={"Content-Type": "text/html; charset=utf-8"},
                    body=b"<!doctype html><html><body>TikTok</body></html>",
                    json_data={},
                    error="",
                )
            if name == "mobile_m10n_balance_details":
                return super().call_catalog("creator_m10n_balance_details", **kw)
            if name == "mobile_m10n_reward_analytics":
                return super().call_catalog("creator_m10n_reward_analytics", **kw)
            return super().call_catalog(name, **kw)

    sdk = _HtmlWebM10nSdk()
    stats = build_full_creator_stats(sdk, account_id="100998877")  # type: ignore[arg-type]

    assert "creator_m10n_balance_details" in seen_calls
    assert "mobile_m10n_balance_details" in seen_calls
    assert "mobile_m10n_reward_analytics" in seen_calls
    assert stats["monetization"]["available"] is True
    assert stats["monetization"]["message"] == ""
    assert stats["monetization"]["base_reward_cents"] == 7000
    assert stats["monetization"]["balance_cents"] == 8450


def test_audience_intelligence_uses_call_catalog_and_data_insight_v2_demographics_when_v1_invalid() -> None:
    from src.feature_suites import TikTokStudioAnalyticsAndShadowbanSuite
    from src.sdk import TikTokSDK

    sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
    suite = TikTokStudioAnalyticsAndShadowbanSuite(sdk)

    reqs = suite.prepare_audience_intelligence()
    v2_url = reqs["active_hours_and_competitors_request"]["url"]
    assert "follower_age_distribution" in v2_url
    assert "follower_gender_percent" in v2_url
    assert "follower_region_percent" in v2_url
    assert "follower_city_percent" in v2_url

    called: list[str] = []

    def fake_call_catalog(name: str, **_kw):
        called.append(name)
        if name in ("studio_analytics_insights_v1", "mobile_analytics_insights_v1"):
            return SimpleNamespace(
                status_code=200,
                json_data={"status_code": 5, "status_msg": "Invalid parameters"},
                body=b'{"status_code":5}',
                headers={},
            )
        if name == "data_insight_v2":
            return SimpleNamespace(
                status_code=200,
                json_data={
                    "status_code": 0,
                    "follower_region_percent": {
                        "status": 0,
                        "value": [{"key": "MX", "value": 0.65}, {"key": "US", "value": 0.35}],
                    },
                    "follower_city_percent": {
                        "status": 0,
                        "value": [{"key": "Mexico City", "value": 0.40}],
                    },
                    "follower_age_distribution": {
                        "status": 0,
                        "value": [{"key": "18-24", "value": 0.55}, {"key": "25-34", "value": 0.30}],
                    },
                    "follower_gender_percent": {
                        "status": 0,
                        "value": [{"key": "Male", "value": 0.60}, {"key": "Female", "value": 0.40}],
                    },
                    "follower_active_history_hours": [],
                },
                body=b"{}",
                headers={},
            )
        return SimpleNamespace(status_code=200, json_data={}, body=b"{}", headers={})

    sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
    aud = suite.fetch_audience_intelligence()
    assert "data_insight_v2" in called
    demo = aud["demographics"]
    assert demo["follower_countries"][0]["country"] == "MX"
    assert demo["follower_countries"][0]["percentage"] == 65.0
    assert demo["follower_ages"][0] == {"range": "18-24", "percentage": 55.0}
    assert demo["follower_genders"][0] == {"gender": "Male", "percentage": 60.0}


def test_set_remote_video_visibility_cli_fails_closed_on_empty_or_missing_status_code() -> None:
    def _sdk_with(status_code: int, json_data: object) -> SimpleNamespace:
        return SimpleNamespace(
            advanced_video_manager=SimpleNamespace(
                modify_visibility=lambda _aweme_id, _privacy: SimpleNamespace(
                    status_code=status_code,
                    json_data=json_data,
                )
            )
        )

    res_empty_200 = set_remote_video_visibility_cli(
        _sdk_with(200, {}),  # type: ignore[arg-type]
        aweme_id="7717522198365359382",
        privacy="private",
    )
    assert res_empty_200["ok"] is False
    assert res_empty_200["status_code"] == -1
    assert "rỗng" in res_empty_200["message"].lower()

    res_none_200 = set_remote_video_visibility_cli(
        _sdk_with(200, None),  # type: ignore[arg-type]
        aweme_id="7717522198365359382",
        privacy="private",
    )
    assert res_none_200["ok"] is False
    assert res_none_200["status_code"] == -1

    res_empty_500 = set_remote_video_visibility_cli(
        _sdk_with(500, {}),  # type: ignore[arg-type]
        aweme_id="7717522198365359382",
        privacy="private",
    )
    assert res_empty_500["ok"] is False
    assert res_empty_500["status_code"] == 500

    res_missing_code = set_remote_video_visibility_cli(
        _sdk_with(200, {"extra": {"now": 1}}),  # type: ignore[arg-type]
        aweme_id="7717522198365359382",
        privacy="friends",
    )
    assert res_missing_code["ok"] is False
    assert res_missing_code["status_code"] == -1

    for bad_code in (None, True):
        res_bad_code = set_remote_video_visibility_cli(
            _sdk_with(200, {"status_code": bad_code}),  # type: ignore[arg-type]
            aweme_id="7717522198365359382",
            privacy="public",
        )
        assert res_bad_code["ok"] is False
        assert res_bad_code["status_code"] == -1

    res_ok = set_remote_video_visibility_cli(
        _sdk_with(200, {"status_code": 0, "status_msg": ""}),  # type: ignore[arg-type]
        aweme_id="7717522198365359382",
        privacy="private",
    )
    assert res_ok["ok"] is True
    assert res_ok["status_code"] == 0

    res_err = set_remote_video_visibility_cli(
        _sdk_with(200, {"status_code": 2154, "status_msg": "Video restricted"}),  # type: ignore[arg-type]
        aweme_id="7717522198365359382",
        privacy="public",
    )
    assert res_err["ok"] is False
    assert res_err["status_code"] == 2154
    assert "Video restricted" in res_err["message"]


def test_build_full_creator_stats_cloud_thin_fails_closed_on_empty_200_and_login_expired() -> None:
    import os
    from src.sdk import TikTokSDK

    for label, payload in (
        ("empty_200", {}),
        ("login_expired", {"status_code": 8, "status_msg": "Login expired"}),
    ):
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk.payout_wallet_suite = SimpleNamespace(  # type: ignore[assignment]
            fetch_payout_wallet_status=lambda include_pipo_details=False: (_ for _ in ()).throw(
                RuntimeError("wallet empty")
            )
        )
        sdk.call_catalog = lambda _name, **_kw: SimpleNamespace(  # type: ignore[method-assign]
            status_code=200,
            headers={"Content-Type": "application/json"},
            body=b"{}",
            json_data=dict(payload),
            error="",
        )
        with patch.dict(os.environ, {"TIKTOK_REMOTE_SIGN_ONLY": "1"}, clear=False):
            stats = build_full_creator_stats(sdk, account_id="100998877")

        assert stats["analytics"]["available"] is False, label
        assert stats["analytics"]["has_profile_counts"] is False, label
        assert stats["monetization"]["available"] is False, label
        assert stats["monetization"]["has_balance"] is False, label
        assert stats["monetization"]["has_earnings"] is False, label
        assert stats["health"]["available"] is False, label
        if label == "login_expired":
            combined = " ".join(
                str(x or "")
                for x in (
                    stats["analytics"].get("error"),
                    stats["monetization"].get("message"),
                    stats["health"].get("message"),
                )
            )
            assert "Login expired" in combined


def test_build_full_creator_stats_emits_verified_zero_flags_when_endpoints_succeed_with_zero() -> None:
    import os
    from src.sdk import TikTokSDK

    sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
    sdk.payout_wallet_suite = SimpleNamespace(  # type: ignore[assignment]
        fetch_payout_wallet_status=lambda include_pipo_details=False: None
    )

    def fake_catalog(name: str, **_kw):
        responses = {
            "user_profile_self_v1": {
                "status_code": 0,
                "user": {
                    "follower_count": 0,
                    "total_favorited": 0,
                    "aweme_count": 0,
                    "unique_id": "zero_creator",
                },
            },
            "mobile_m10n_balance_details": {
                "status_code": 0,
                "total_balance": {"units": "0", "nanos": 0},
            },
            "mobile_m10n_reward_analytics": {
                "status_code": 0,
                "thirty_d_income": "0.00",
                "total_income": "0.00",
                "rpm": "0.00",
            },
            "mobile_m10n_all_programs": {"status_code": 0, "programs": []},
            "mobile_m10n_settings": {"status_code": 0},
            "mobile_moderation_penalties": {"status_code": 0, "posts_with_penalties": []},
            "violation_list_v1": {"status_code": 0, "violation_list": []},
            "creator_monetization_violations": {"status_code": 0, "violation_infos": []},
        }
        return SimpleNamespace(
            status_code=200,
            headers={"Content-Type": "application/json"},
            body=b"{}",
            json_data=responses.get(name, {"status_code": 0}),
            error="",
        )

    sdk.call_catalog = fake_catalog  # type: ignore[method-assign]
    with patch.dict(os.environ, {"TIKTOK_REMOTE_SIGN_ONLY": "1"}, clear=False):
        stats = build_full_creator_stats(sdk, account_id="100998877")

    assert stats["analytics"]["available"] is True
    assert stats["analytics"]["has_profile_counts"] is True
    assert stats["analytics"]["followers"] == 0
    assert stats["analytics"]["total_videos"] == 0
    assert stats["monetization"]["available"] is True
    assert stats["monetization"]["has_balance"] is True
    assert stats["monetization"]["has_earnings"] is True
    assert stats["monetization"]["balance_cents"] == 0
    assert stats["monetization"]["earned_cents"] == 0


def test_build_full_creator_stats_single_health_call_and_bounded_pool() -> None:
    import concurrent.futures
    import os
    import threading
    import src.creator_cli_ops as creator_cli_ops

    sdk = _FakeSdk()
    health_calls = 0
    orig_health = creator_cli_ops.fetch_violations_and_health
    orig_executor = creator_cli_ops.ThreadPoolExecutor
    pool_workers: list[int] = []
    nested_detected = False
    pool_tls = threading.local()

    class _TrackedExecutor:
        def __init__(self, max_workers: int = 1, *args, **kwargs):
            nonlocal nested_detected
            if getattr(pool_tls, "in_worker", False):
                nested_detected = True
            pool_workers.append(int(max_workers))
            self._inner = orig_executor(max_workers=max_workers, *args, **kwargs)

        def submit(self, fn, /, *args, **kwargs):
            def _wrapped(*a, **kw):
                prev = getattr(pool_tls, "in_worker", False)
                pool_tls.in_worker = True
                try:
                    return fn(*a, **kw)
                finally:
                    pool_tls.in_worker = prev

            return self._inner.submit(_wrapped, *args, **kwargs)

        def __enter__(self):
            self._inner.__enter__()
            return self

        def __exit__(self, exc_type, exc, tb):
            return self._inner.__exit__(exc_type, exc, tb)

    def _counting_health(*args, **kwargs):
        nonlocal health_calls
        health_calls += 1
        return orig_health(*args, **kwargs)

    with (
        patch.dict(os.environ, {"TUP_STATS_INNER_WORKERS": "2"}, clear=False),
        patch.object(creator_cli_ops, "ThreadPoolExecutor", _TrackedExecutor),
        patch.object(creator_cli_ops, "fetch_violations_and_health", side_effect=_counting_health),
    ):
        stats = creator_cli_ops.build_full_creator_stats(
            sdk,  # type: ignore[arg-type]
            account_id="100998877",
            tz_offset=25200,
            include_videos=True,
            videos_size=25,
            include_privacy_inbox=True,
        )

    assert health_calls == 1
    assert nested_detected is False
    assert pool_workers and max(pool_workers) <= 2
    assert stats["videos"]["available"] is True
    assert stats["videos"]["item_count"] == 1
    assert stats["privacy_inbox"]["available"] is True
    assert isinstance(stats["privacy_inbox"]["wallet"], dict)


def test_mobile_only_creator_stats_uses_mobile_wallet_and_zero_web_xbogus() -> None:
    import os
    from src.api_catalog import get_api_spec
    from src.sdk import TikTokSDK

    sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
    catalog_calls: list[str] = []

    def fake_catalog(name: str, **_kw):
        catalog_calls.append(name)
        spec = get_api_spec(name)
        if spec.host_type in ("web", "webcast_web"):
            raise PermissionError("Web X-Bogus signing runs in GoLogin Orbita 139 browser.")
        responses = {
            "mobile_analytics_insights_v1": {"status_code": 0, "vv_history": [{"date": 1795651200, "value": 1200}]},
            "data_insight_v2": {"status_code": 0, "vv_history": [{"date": 1795651200, "value": 1200}]},
            "user_profile_self_v1": {
                "status_code": 0,
                "user": {"follower_count": 320, "total_favorited": 900, "aweme_count": 12, "unique_id": "mob_creator"},
            },
            "mobile_m10n_balance_details": {"status_code": 500, "status_msg": "rewards endpoint closed"},
            "mobile_m10n_reward_analytics": {"status_code": 500, "status_msg": "rewards endpoint closed"},
            "mobile_m10n_all_programs": {"status_code": 0, "programs": []},
            "mobile_m10n_settings": {"status_code": 0},
            "mobile_moderation_penalties": {"status_code": 0, "posts_with_penalties": []},
            "violation_list_v1": {"status_code": 0, "violation_list": []},
            "creator_monetization_violations": {"status_code": 0, "violation_infos": []},
            "mobile_wallet_total_balance": {"status_code": 0, "data": {"total_balance": "42.50", "currency": "EUR"}},
            "wallet_gateway_home_asset": {
                "status_code": 0,
                "data": {
                    "assets": {
                        "cash_assets": {"estimated_amount": {"amount": {"currency_code": "EUR", "amount": "42.50"}}},
                        "virtual_assets": {"virtual_assets": [{"asset_type": 1, "balance": 15}]},
                    }
                },
            },
            "wallet_abs_status": {"status_code": 0, "data": {"is_abs_on": True, "abs_status": "active"}},
            "wallet_gateway_home_valuable": {"status_code": 0, "data": {"available_amount": "0"}},
            "wallet_gateway_top_notices": {"status_code": 0, "data": {"notices": []}},
            "privacy_unified_config": {"status_code": 0, "configs": "{}"},
            "privacy_user_settings_v2": {"status_code": 0, "privacy_settings": {}},
            "privacy_setting_restriction": {"status_code": 0},
            "notice_count": {"status_code": 0, "unread_all": 0},
            "notice_janus_multi": {"status_code": 0, "notice_lists": []},
            "notice_skylight_v1": {"status_code": 0, "skylight_items": []},
            "notice_entrance_list_v1": {"status_code": 0, "entrance_list": []},
        }
        return SimpleNamespace(
            status_code=200,
            headers={"Content-Type": "application/json"},
            body=b"{}",
            json_data=responses.get(name, {"status_code": 0}),
            error="",
        )

    sdk.call_catalog = fake_catalog  # type: ignore[method-assign]
    with patch.dict(os.environ, {"TIKTOK_REMOTE_SIGN_ONLY": "1"}, clear=False):
        stats = build_full_creator_stats(sdk, account_id="100998877", include_privacy_inbox=True)

    assert stats["analytics"]["available"] is True
    assert stats["monetization"]["has_balance"] is True
    assert stats["monetization"]["balance_cents"] == 4250
    assert stats["monetization"]["currency"] == "EUR"
    assert stats["privacy_inbox"]["wallet"]["abs_status"] == "active"
    assert catalog_calls.count("wallet_gateway_home_asset") == 1
    assert catalog_calls.count("wallet_abs_status") == 1

    def fail_wallet_catalog(name: str, **_kw):
        if name in (
            "mobile_wallet_total_balance",
            "wallet_gateway_home_asset",
            "wallet_abs_status",
            "mobile_m10n_balance_details",
            "mobile_m10n_reward_analytics",
        ):
            return SimpleNamespace(status_code=503, headers={}, body=b"", json_data={}, error="HTTP 503")
        return fake_catalog(name, **_kw)

    sdk_fail = TikTokSDK(use_unidbg=False, fallback_python=True)
    sdk_fail.call_catalog = fail_wallet_catalog  # type: ignore[method-assign]
    with patch.dict(os.environ, {"TIKTOK_REMOTE_SIGN_ONLY": "1"}, clear=False):
        partial = build_full_creator_stats(sdk_fail, account_id="100998877")
    assert partial["monetization"]["has_balance"] is False
    assert partial["monetization"]["has_earnings"] is False


def test_classify_creator_errors_flags() -> None:
    from src.creator_cli_ops import classify_creator_errors

    exp = classify_creator_errors(["TikTok status_code=8: login required"], any_available=False)
    assert exp["session_expired"] is True
    assert exp["transient_error"] is False

    rl = classify_creator_errors(["HTTP 429 too many requests"], any_available=False)
    assert rl["rate_limited"] is True
    assert rl["transient_error"] is True

    infra = classify_creator_errors(["Cloud signing HTTP 530", "HTML checkpoint/WAF response"], any_available=False)
    assert infra["waf_blocked"] is True
    assert infra["transient_error"] is True

    cap = classify_creator_errors(["bdturing captcha verify required"], any_available=False)
    assert cap["captcha_required"] is True
    assert cap["transient_error"] is False

    partial_ok = classify_creator_errors(["HTTP 530"], any_available=True)
    assert partial_ok["transient_error"] is False


def test_cli_creator_stats_parses_tz_offset_and_include_flags() -> None:
    parser = _build_parser()
    args = parser.parse_args([
        "tiktok-creator",
        "stats",
        "--include-videos",
        "--videos-size",
        "30",
        "--include-privacy-inbox",
        "--tz-offset",
        "25200",
        "--json",
    ])
    assert args.include_videos is True
    assert args.videos_size == 30
    assert args.include_privacy_inbox is True
    assert args.tz_offset == 25200

    captured: dict[str, object] = {}
    sdk = _FakeSdk()

    def _fake_build(sdk_arg, **kwargs):
        captured.update(kwargs)
        return {"account_id": "1", "analytics": {}, "monetization": {}, "health": {}}

    buf = io.StringIO()
    with (
        patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
        patch("src.creator_cli_ops.build_full_creator_stats", side_effect=_fake_build),
        redirect_stdout(buf),
    ):
        rc = dispatch_legacy_cli_command(args)

    assert rc == 0
    assert captured["include_videos"] is True
    assert captured["videos_size"] == 30
    assert captured["include_privacy_inbox"] is True
    assert captured["tz_offset"] == 25200


def test_tiktok_interact_like_comment_and_comments_replies_dry_run_and_normalized_items() -> None:
    parser = _build_parser()
    calls: list[tuple[str, dict[str, str]]] = []

    class _CommentFakeSdk:
        def collected_keys_snapshot(self) -> dict[str, str]:
            return {}

        def prepare_like_comment(self, cid: str, *, aweme_id: str, digg_type: int = 1):
            calls.append(("prepare_like_comment", {"cid": cid, "aweme_id": aweme_id, "digg_type": str(digg_type)}))
            return {"url": f"https://api16-va.tiktokv.com/aweme/v1/comment/digg/?cid={cid}&aweme_id={aweme_id}&digg_type={digg_type}"}

        def like_comment(self, cid: str, *, aweme_id: str, digg_type: int = 1):
            calls.append(("live_like_comment", {"cid": cid, "aweme_id": aweme_id, "digg_type": str(digg_type)}))
            return SimpleNamespace(status_code=200, json_data={"status_code": 0})

        def prepare_catalog_request(self, spec_name: str, *, params=None):
            calls.append(("prepare_catalog", {"spec_name": spec_name, **{k: str(v) for k, v in (params or {}).items()}}))
            if spec_name == "comment_replies":
                return {"url": "https://api16-va.tiktokv.com/aweme/v1/comment/list/reply/"}
            return {"url": "https://api16-va.tiktokv.com/aweme/v2/comment/list/"}

        def call_catalog(self, spec_name: str, *, params=None):
            p = {k: str(v) for k, v in (params or {}).items()}
            calls.append(("call_catalog", {"spec_name": spec_name, **p}))
            if spec_name == "comment_replies":
                return SimpleNamespace(
                    status_code=200,
                    json_data={
                        "status_code": 0,
                        "cursor": 10,
                        "has_more": 0,
                        "comments": [
                            {
                                "cid": "7712296955028603679",
                                "aweme_id": p["item_id"],
                                "text": "Cảm ơn bạn nhé",
                                "digg_count": 3,
                                "reply_comment_total": 0,
                                "create_time": 1700000100,
                                "reply_id": p["comment_id"],
                                "user_digged": 0,
                                "user": {"unique_id": "reply_user", "nickname": "Reply User"},
                            }
                        ],
                    },
                )
            return SimpleNamespace(
                status_code=200,
                json_data={
                    "status_code": 0,
                    "cursor": 20,
                    "has_more": 1,
                    "total": 42,
                    "comments": [
                        {
                            "cid": "7712232125274424094",
                            "aweme_id": p["aweme_id"],
                            "text": "Video hay quá!",
                            "digg_count": 15,
                            "reply_comment_total": 2,
                            "create_time": 1700000000,
                            "reply_id": "0",
                            "user_digged": 0,
                            "user": {"unique_id": "top_author", "nickname": "Top Author"},
                        }
                    ],
                },
            )

    fake_sdk = _CommentFakeSdk()
    with patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=fake_sdk):
        buf = io.StringIO()
        args_like = parser.parse_args([
            "tiktok-interact",
            "like",
            "--aweme-id",
            "https://www.tiktok.com/@a/video/7712232096965676318",
            "--cid",
            "7712232125274424094",
            "--dry-run",
            "--json",
        ])
        with redirect_stdout(buf):
            assert dispatch_legacy_cli_command(args_like) == 0
        out_like = json.loads(buf.getvalue())
        assert out_like["success"] is True
        assert out_like["cid"] == "7712232125274424094"
        assert "digg_type=1" in out_like["url"]

        buf_unlike = io.StringIO()
        args_unlike = parser.parse_args([
            "tiktok-interact",
            "like",
            "--aweme-id",
            "7712232096965676318",
            "--cid",
            "7712232125274424094",
            "--unlike",
            "--dry-run",
            "--json",
        ])
        with redirect_stdout(buf_unlike):
            assert dispatch_legacy_cli_command(args_unlike) == 0
        out_unlike = json.loads(buf_unlike.getvalue())
        assert out_unlike["cid"] == "7712232125274424094"
        assert "digg_type=2" in out_unlike["url"]

        buf_top_dry = io.StringIO()
        args_top_dry = parser.parse_args([
            "tiktok-interact",
            "comments",
            "--aweme-id",
            "7712232096965676318",
            "--cursor",
            "0",
            "--count",
            "20",
            "--dry-run",
            "--json",
        ])
        with redirect_stdout(buf_top_dry):
            assert dispatch_legacy_cli_command(args_top_dry) == 0
        out_top_dry = json.loads(buf_top_dry.getvalue())
        assert "/aweme/v2/comment/list/" in out_top_dry["url"]
        assert ("prepare_catalog", {
            "spec_name": "comment_list",
            "aweme_id": "7712232096965676318",
            "cursor": "0",
            "count": "20",
            "channel_id": "0",
            "enter_from": "homepage_hot",
        }) in calls

        buf_rep_dry = io.StringIO()
        args_rep_dry = parser.parse_args([
            "tiktok-interact",
            "comments",
            "--aweme-id",
            "7712232096965676318",
            "--cid",
            "7712232125274424094",
            "--cursor",
            "0",
            "--count",
            "10",
            "--dry-run",
            "--json",
        ])
        with redirect_stdout(buf_rep_dry):
            assert dispatch_legacy_cli_command(args_rep_dry) == 0
        out_rep_dry = json.loads(buf_rep_dry.getvalue())
        assert "/aweme/v1/comment/list/reply/" in out_rep_dry["url"]
        assert out_rep_dry["parent_cid"] == "7712232125274424094"
        rep_prep = [c[1] for c in calls if c[0] == "prepare_catalog" and c[1]["spec_name"] == "comment_replies"][-1]
        assert rep_prep["item_id"] == "7712232096965676318"
        assert "aweme_id" not in rep_prep
        assert rep_prep["comment_id"] == "7712232125274424094"

        buf_top_live = io.StringIO()
        args_top_live = parser.parse_args([
            "tiktok-interact",
            "comments",
            "--aweme-id",
            "7712232096965676318",
            "--json",
        ])
        with redirect_stdout(buf_top_live):
            assert dispatch_legacy_cli_command(args_top_live) == 0
        top_json = json.loads(buf_top_live.getvalue())
        assert top_json["success"] is True
        assert top_json["aweme_id"] == "7712232096965676318"
        assert top_json["parent_cid"] == ""
        assert top_json["has_more"] is True
        assert top_json["cursor"] == 20
        assert top_json["total"] == 42
        assert len(top_json["comments"]) == 1
        assert top_json["items"] == [
            {
                "cid": "7712232125274424094",
                "aweme_id": "7712232096965676318",
                "text": "Video hay quá!",
                "author_unique_id": "top_author",
                "author_nickname": "Top Author",
                "digg_count": 15,
                "reply_comment_total": 2,
                "create_time": 1700000000,
                "reply_id": "0",
                "user_digged": 0,
            }
        ]

        buf_rep_live = io.StringIO()
        args_rep_live = parser.parse_args([
            "tiktok-interact",
            "comments",
            "--aweme-id",
            "7712232096965676318",
            "--cid",
            "7712232125274424094",
            "--json",
        ])
        with redirect_stdout(buf_rep_live):
            assert dispatch_legacy_cli_command(args_rep_live) == 0
        rep_json = json.loads(buf_rep_live.getvalue())
        assert rep_json["success"] is True
        assert rep_json["parent_cid"] == "7712232125274424094"
        assert rep_json["has_more"] is False
        assert rep_json["items"][0]["cid"] == "7712296955028603679"
        assert rep_json["items"][0]["author_unique_id"] == "reply_user"
        assert rep_json["items"][0]["reply_id"] == "7712232125274424094"


def test_mobile_only_stats_resolves_country_from_profile_includes_notices_and_caps_violation_details() -> None:
    calls: list[tuple[str, dict[str, object]]] = []

    class _MobileOnlySdk(_FakeSdk):
        def __init__(self) -> None:
            super().__init__()
            self.profile = SimpleNamespace(region="US", language="en")
            self.studio_analytics_suite = SimpleNamespace(
                fetch_studio_overview_insights=lambda **_kw: {
                    "follower_num_history": [{"value": 20500}],
                    "vv_history": [{"date": 1795651200, "value": 250000}],
                    "like_history": [{"value": 9400}],
                },
                fetch_audience_intelligence=lambda **_kw: {"demographics": {"follower_countries": []}},
            )

        def call_catalog(self, name: str, **kw):
            calls.append((name, kw))
            if name == "user_profile_self_v1":
                return SimpleNamespace(
                    status_code=200,
                    json_data={
                        "user": {
                            "region": "de",
                            "follower_count": 20500,
                            "total_favorited": 9400,
                            "aweme_count": 18,
                            "unique_id": "de_creator",
                        }
                    },
                    error="",
                )
            if name == "violation_list_v1":
                return SimpleNamespace(
                    status_code=200,
                    json_data={
                        "violation_infos": [
                            {
                                "aweme_id": f"7400000000{i:02d}",
                                "violation_id": f"viol-{i:02d}",
                                "violation_type": "unoriginal_content",
                                "reason_description": "Clip trung",
                                "disqualified_timestamp": 1795651200 - i * 60,
                                "appeal_status": "NOT_SUBMITTED",
                            }
                            for i in range(15)
                        ]
                    },
                    error="",
                )
            if name == "creator_monetization_violation_detail":
                params = kw.get("params") or {}
                return SimpleNamespace(
                    status_code=200,
                    json_data={
                        "aweme_id": params.get("aweme_id", ""),
                        "violation_id": params.get("violation_id", ""),
                        "matched_start_sec": 5.0,
                        "matched_end_sec": 15.0,
                        "similarity_score": 0.91,
                        "attempts_remaining": 1,
                        "can_appeal": True,
                    },
                    error="",
                )
            if name == "mobile_wallet_total_balance":
                return SimpleNamespace(
                    status_code=200,
                    json_data={"data": {"total_balance": "42.75", "currency": "EUR", "has_bound_pi": True, "kyc_status": "VERIFIED"}},
                    error="",
                )
            if name in ("notice_count", "notice_multi"):
                return super().call_catalog(name, **kw)
            return SimpleNamespace(status_code=200, json_data={"status_code": 0}, error="")

    sdk = _MobileOnlySdk()
    with patch("src.creator_cli_ops._is_mobile_only_mode", return_value=True):
        rep = build_full_creator_stats(sdk, account_id="acc_de", include_notices=True)  # type: ignore[arg-type]

    assert rep["analytics"]["account_country"] == "DE"
    m10n_calls = [kw for name, kw in calls if name.startswith("mobile_m10n_")]
    assert len(m10n_calls) == 4
    for kw in m10n_calls:
        assert kw.get("params") == {"region": "DE"}

    detail_calls = [name for name, _ in calls if name == "creator_monetization_violation_detail"]
    assert len(detail_calls) == 8
    assert len(rep["health"]["violations"]) == 15
    assert rep["notices"]["available"] is True
    assert rep["notices"]["notices"][0]["notice_id"] == "n-1"
    assert rep["monetization"]["paypal_status"] == "BOUND"
    assert rep["monetization"]["kyc_status"] == "VERIFIED"


def test_mobile_videos_pagination_separates_public_and_private_cursors_and_skip_violations() -> None:
    calls: list[tuple[str, dict[str, object]]] = []

    class _VideoPageSdk(_FakeSdk):
        def call_catalog(self, name: str, **kw):
            calls.append((name, kw))
            params = kw.get("params") or {}
            if name == "user_posts":
                return SimpleNamespace(
                    status_code=200,
                    json_data={
                        "aweme_list": [
                            {
                                "aweme_id": f"pub_{params.get('max_cursor')}",
                                "desc": "Pub video",
                                "video": {"duration": 65000},
                                "status": {"private_status": 0},
                                "statistics": {"play_count": 500},
                                "create_time": 1795650000,
                            }
                        ],
                        "has_more": True,
                        "max_cursor": 1795600000,
                    },
                    error="",
                )
            if name == "user_private_posts":
                return SimpleNamespace(
                    status_code=200,
                    json_data={
                        "aweme_list": [
                            {
                                "aweme_id": f"priv_{params.get('max_cursor')}",
                                "desc": "Priv video",
                                "video": {"duration": 61000},
                                "status": {"private_status": 1},
                                "statistics": {"play_count": 10},
                                "create_time": 1795640000,
                            }
                        ],
                        "has_more": False,
                        "max_cursor": 999111,
                    },
                    error="",
                )
            return SimpleNamespace(status_code=200, json_data={}, error="")

    sdk = _VideoPageSdk()
    with patch("src.creator_cli_ops._is_mobile_only_mode", return_value=True):
        p1 = fetch_remote_creator_videos(
            sdk,  # type: ignore[arg-type]
            cursor=100,
            priv_cursor=222,
            pub_has_more=True,
            priv_has_more=True,
            skip_violations=True,
        )
        assert p1["pub_has_more"] is True
        assert p1["priv_has_more"] is False
        assert p1["next_cursor"] == 1795600000
        assert p1["next_priv_cursor"] == 999111
        pub_call = [kw for n, kw in calls if n == "user_posts"][-1]
        priv_call = [kw for n, kw in calls if n == "user_private_posts"][-1]
        assert (pub_call.get("params") or {}).get("max_cursor") == "100"
        assert (priv_call.get("params") or {}).get("max_cursor") == "222"
        assert not any(n in ("violation_list_v1", "mobile_moderation_penalties", "creator_monetization_violations") for n, _ in calls)

        calls.clear()
        p2 = fetch_remote_creator_videos(
            sdk,  # type: ignore[arg-type]
            cursor=1795600000,
            priv_cursor=999111,
            pub_has_more=True,
            priv_has_more=False,
            skip_violations=True,
        )
        assert p2["item_count"] == 1
        assert [n for n, _ in calls] == ["user_posts"]


def test_video_deep_analytics_skips_web_ai_comments_in_mobile_only_and_classifies_errors() -> None:
    from src.feature_suites import TikTokStudioAnalyticsAndShadowbanSuite

    called_endpoints: list[str] = []

    class _InsightSdk:
        def __init__(self, *, expired: bool = False) -> None:
            self.profile = SimpleNamespace(language="vi", region="VN")
            self._expired = expired

        def call_catalog(self, name: str, **_kw):
            called_endpoints.append(name)
            if self._expired:
                return SimpleNamespace(
                    status_code=200,
                    json_data={"status_code": 8, "status_msg": "Login expired"},
                    error="Login expired",
                )
            return SimpleNamespace(
                status_code=200,
                json_data={
                    "status_code": 0,
                    "item_search_terms": [{"search_term": "huong dan", "rate": 0.55}],
                    "video_finish_rate_realtime": {"value": 0.312},
                },
                error="",
            )

    suite_ok = TikTokStudioAnalyticsAndShadowbanSuite(_InsightSdk(expired=False))  # type: ignore[arg-type]
    with patch("src.remote_mobile_signer.is_cloud_mobile_signing_enabled", return_value=True):
        out_ok = suite_ok.fetch_video_deep_analytics("7700112233")
    assert called_endpoints == ["data_insight_v2"]
    assert "creator_ai_comment_overview" not in called_endpoints
    assert out_ok["session_expired"] is False

    called_endpoints.clear()
    suite_exp = TikTokStudioAnalyticsAndShadowbanSuite(_InsightSdk(expired=True))  # type: ignore[arg-type]
    with patch("src.remote_mobile_signer.is_cloud_mobile_signing_enabled", return_value=True):
        out_exp = suite_exp.fetch_video_deep_analytics("7700112233")
    assert called_endpoints == ["data_insight_v2"]
    assert out_exp["session_expired"] is True


def test_all_tiktok_creator_subcommands_attach_rotated_mobile_session_and_new_cli_flags(tmp_path: Path) -> None:
    class _RotatingSdk(_FakeSdk):
        def __init__(self) -> None:
            super().__init__()
            self.cookie_jar = SimpleNamespace(
                export_dict=lambda: {"sessionid": "rot_sid_99", "uid_tt": "100998877", "store-idc": "useast2a"}
            )

        def collected_keys_snapshot(self) -> dict[str, str]:
            return {"x_tt_token": "rot_xtt_99", "cmpl_token": "rot_cmpl_99", "store_idc": "useast2a"}

    sdk = _RotatingSdk()
    parser = _build_parser()
    note_file = tmp_path / "note.txt"
    note_file.write_text("Original content", encoding="utf-8")

    commands = [
        ["tiktok-creator", "stats", "--include-notices", "--json"],
        ["tiktok-creator", "videos", "--cursor", "50", "--priv-cursor", "10", "--no-priv-more", "--skip-violations", "--json"],
        ["tiktok-creator", "video-insights", "--aweme-id", "739900112233", "--json"],
        ["tiktok-creator", "video-visibility", "--aweme-id", "739900112233", "--privacy", "private", "--json"],
        ["tiktok-creator", "video-delete", "--aweme-id", "739900112233", "--yes", "--json"],
        ["tiktok-creator", "violations", "--json"],
        ["tiktok-creator", "notices", "--json"],
        ["tiktok-creator", "appeal-video", "--aweme-id", "739900112233", "--violation-id", "v-01", "--note-file", str(note_file), "--json"],
        ["tiktok-creator", "appeal-status", "--aweme-id", "739900112233", "--json"],
        ["tiktok-creator", "privacy-inbox", "--json"],
        ["tiktok-creator", "video-restriction", "--aweme-id", "739900112233", "--json"],
    ]

    for argv in commands:
        buf = io.StringIO()
        with patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk), redirect_stdout(buf):
            dispatch_legacy_cli_command(parser.parse_args(argv))
        payload = json.loads(buf.getvalue())
        assert payload.get("session_id") == "rot_sid_99", f"missing rotated session_id for {argv}"
        assert payload.get("x_tt_token") == "rot_xtt_99", f"missing rotated x_tt_token for {argv}"
        assert "sessionid=rot_sid_99" in str(payload.get("mobile_cookie_header", "")), f"missing cookie header for {argv}"


def test_reviewer_regressions_strict_wallet_bool_appeal_fail_closed_and_partial_violations_incomplete() -> None:
    from src.creator_cli_ops import _extract_mobile_wallet_payout_and_kyc

    pp, _, kyc = _extract_mobile_wallet_payout_and_kyc(
        {"has_bound_pi": "false", "ppl_account": "0", "is_kyc_passed": "false"}
    )
    assert pp == "UNBOUND"
    assert kyc == "UNVERIFIED"

    class _EmptyAppealSdk(_FakeSdk):
        def call_catalog(self, name: str, **kw):
            if name == "creator_monetization_appeal":
                return SimpleNamespace(status_code=200, json_data={}, error="", headers={"content-type": "text/html"}, body=b"<html>waf</html>")
            if name == "violation_list_v1":
                return SimpleNamespace(status_code=502, json_data={}, error="HTTP 502 Bad Gateway")
            if name == "creator_monetization_violations":
                return SimpleNamespace(status_code=200, json_data={"status_code": 0, "violation_infos": []}, error="")
            if name == "mobile_moderation_penalties":
                return SimpleNamespace(status_code=200, json_data={"status_code": 0}, error="")
            return super().call_catalog(name, **kw)

    sdk = _EmptyAppealSdk()
    appeal_out = submit_video_appeal_cli(sdk, aweme_id="7001", violation_id="v1")  # type: ignore[arg-type]
    assert appeal_out["ok"] is False
    assert appeal_out["status"] == "rejected"
    assert appeal_out["waf_blocked"] is True

    with patch("src.creator_cli_ops._is_mobile_only_mode", return_value=True):
        health = fetch_violations_and_health(sdk)  # type: ignore[arg-type]
    assert health["violations_complete"] is False


def test_fetch_remote_creator_videos_extracts_safe_cover_url_preferring_non_heic() -> None:
    from src.creator_cli_ops import _extract_video_cover_url, _is_allowed_tiktok_media_url

    assert _is_allowed_tiktok_media_url("https://p16-sign-va.tiktokcdn.com/tos-maliva-p-0068/abc~tplv.jpeg?x-expires=1")
    assert _is_allowed_tiktok_media_url("https://p19-pu-sign-useast8.tiktokcdn-us.com/obj/cover.webp")
    assert not _is_allowed_tiktok_media_url("http://p16-sign-va.tiktokcdn.com/insecure.jpg")
    assert not _is_allowed_tiktok_media_url("https://169.254.169.254/latest/meta-data/")
    assert not _is_allowed_tiktok_media_url("https://evil.example.com/tiktokcdn.com/a.jpg")
    assert not _is_allowed_tiktok_media_url("https://user:pass@p16-sign-va.tiktokcdn.com/a.jpg")
    assert not _is_allowed_tiktok_media_url("https://:@p16-sign-va.tiktokcdn.com/a.jpg")
    assert not _is_allowed_tiktok_media_url("https://p16-sign-va.tiktokcdn.com\\evil.jpg")
    assert not _is_allowed_tiktok_media_url("https://p16-sign-va.tiktokcdn.com/\tevil.jpg")
    assert not _is_allowed_tiktok_media_url("https://www.tiktok.com/not-a-cdn-image.jpg")
    assert not _is_allowed_tiktok_media_url("https://api16-normal-c-useast1a.tiktokv.com/obj/a.jpg")

    url = _extract_video_cover_url(
        {},
        {
            "cover": {
                "url_list": [
                    "https://p16-sign-va.tiktokcdn.com/tos-maliva-p-0068/a.heic?x=1",
                    "https://p16-sign-va.tiktokcdn.com/tos-maliva-p-0068/a.jpeg?x=1",
                ]
            }
        },
    )
    assert url.endswith(".jpeg?x=1")

    class _CoverSdk:
        def call_catalog(self, name: str, **kw):
            if name == "user_posts":
                return SimpleNamespace(
                    status_code=200,
                    json_data={
                        "status_code": 0,
                        "has_more": False,
                        "aweme_list": [
                            {
                                "aweme_id": "7724001",
                                "desc": "Clip 1",
                                "create_time": 1798400000,
                                "video": {
                                    "duration": 12000,
                                    "cover": {"url_list": ["https://p16-sign-va.tiktokcdn.com/obj/c1.webp"]},
                                },
                                "statistics": {"play_count": 42},
                            },
                            {
                                "aweme_id": "7724002",
                                "desc": "Evil URL",
                                "create_time": 1798400001,
                                "video": {
                                    "duration": 5000,
                                    "cover": {"url_list": ["https://127.0.0.1/ssrf.jpg"]},
                                },
                                "statistics": {"play_count": 1},
                            },
                        ],
                    },
                    error="",
                )
            return SimpleNamespace(status_code=200, json_data={"status_code": 0, "aweme_list": []}, error="")

    with patch("src.creator_cli_ops._is_mobile_only_mode", return_value=True):
        rep = fetch_remote_creator_videos(_CoverSdk(), skip_violations=True)  # type: ignore[arg-type]
    by_id = {x["aweme_id"]: x for x in rep["items"]}
    assert by_id["7724001"]["cover_url"] == "https://p16-sign-va.tiktokcdn.com/obj/c1.webp"
    assert by_id["7724002"]["cover_url"] == ""


def test_fetch_video_covers_cli_downloads_allowed_cdn_and_blocks_ssrf_and_traversal(tmp_path: Path) -> None:
    from src.creator_cli_ops import _is_valid_image_payload, fetch_video_covers_cli

    jpeg_bytes = b"\xff\xd8\xff\xe0" + b"\x00" * 64
    heic_bytes = b"\x00\x00\x00\x18ftypheic" + b"\x00" * 16
    mp4_bytes = b"\x00\x00\x00\x18ftypisom" + b"\x00" * 16
    assert _is_valid_image_payload(jpeg_bytes)
    assert _is_valid_image_payload(heic_bytes)
    assert not _is_valid_image_payload(mp4_bytes)
    assert not _is_valid_image_payload(b"ffconcat version 1.0\nfile http://169.254.169.254/\n")
    assert not _is_valid_image_payload(b"#EXTM3U\n#EXTINF:1,\nhttp://127.0.0.1/\n")
    assert not _is_valid_image_payload(b"<svg xmlns='http://www.w3.org/2000/svg'/>")

    seen_urls: list[str] = []
    seen_ranges: list[str] = []

    class _FakeTransport:
        def execute_prepared(self, prepared: dict, timeout: float = 15.0):
            url = str(prepared.get("url") or "")
            hdrs = prepared.get("headers") or {}
            seen_urls.append(url)
            seen_ranges.append(str(hdrs.get("Range") or ""))
            if "html_err" in url:
                return SimpleNamespace(status_code=200, body=b"<html>blocked</html>", headers={"content-type": "text/html"})
            if "ffconcat_spoof" in url:
                return SimpleNamespace(
                    status_code=200,
                    body=b"ffconcat version 1.0\nfile http://127.0.0.1/a\n",
                    headers={"content-type": "image/jpeg"},
                )
            if "too_big" in url:
                return SimpleNamespace(
                    status_code=206,
                    body=jpeg_bytes,
                    headers={"content-type": "image/jpeg", "content-range": "bytes 0-67/99999999"},
                )
            if "range_ok" in url:
                return SimpleNamespace(
                    status_code=206,
                    body=jpeg_bytes,
                    headers={"content-type": "image/jpeg", "content-range": f"bytes 0-{len(jpeg_bytes) - 1}/{len(jpeg_bytes)}"},
                )
            return SimpleNamespace(status_code=200, body=jpeg_bytes, headers={"content-type": "image/jpeg"})

    sdk = SimpleNamespace(
        client=SimpleNamespace(transport=_FakeTransport()),
        profile=SimpleNamespace(user_agent="com.zhiliaoapp.musically/2023605040"),
    )
    out_dir = tmp_path / "covers"
    res = fetch_video_covers_cli(
        sdk,  # type: ignore[arg-type]
        items=[
            {"aweme_id": "7724001", "cover_url": "https://p16-sign-va.tiktokcdn.com/obj/ok.jpeg"},
            {"aweme_id": "7724004", "cover_url": "https://p16-sign-va.tiktokcdn.com/obj/range_ok.jpeg"},
            {"aweme_id": "../evil", "cover_url": "https://p16-sign-va.tiktokcdn.com/obj/ok.jpeg"},
            {"aweme_id": "7724002", "cover_url": "https://127.0.0.1/local.jpeg"},
            {"aweme_id": "7724003", "cover_url": "https://p16-sign-va.tiktokcdn.com/obj/html_err.jpeg"},
            {"aweme_id": "7724005", "cover_url": "https://p16-sign-va.tiktokcdn.com/obj/ffconcat_spoof.jpeg"},
            {"aweme_id": "7724006", "cover_url": "https://p16-sign-va.tiktokcdn.com/obj/too_big.jpeg"},
        ],
        out_dir=str(out_dir),
    )
    assert res["ok"] is True
    assert {x["aweme_id"] for x in res["downloaded"]} == {"7724001", "7724004"}
    assert all(r.startswith("bytes=0-") for r in seen_ranges)
    saved = Path(res["downloaded"][0]["raw_path"])
    assert saved.is_file()
    assert saved.read_bytes() == jpeg_bytes
    assert len(res["failed"]) == 5
    assert all("127.0.0.1" not in u for u in seen_urls)

    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps([{"aweme_id": "7724009", "cover_url": "https://p16-sign-va.tiktokcdn.com/obj/ok2.jpeg"}]),
        encoding="utf-8",
    )
    parser = _build_parser()
    buf = io.StringIO()
    args = parser.parse_args(
        ["tiktok-creator", "video-covers", "--manifest-file", str(manifest), "--out-dir", str(out_dir), "--json"]
    )
    with patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk), redirect_stdout(buf):
        rc = dispatch_legacy_cli_command(args)
    assert rc == 0
    cli_out = json.loads(buf.getvalue())
    assert cli_out["ok"] is True
    assert cli_out["downloaded"][0]["aweme_id"] == "7724009"

    buf_missing = io.StringIO()
    args_missing = parser.parse_args(
        ["tiktok-creator", "video-covers", "--manifest-file", str(tmp_path / "missing.json"), "--out-dir", str(out_dir), "--json"]
    )
    with patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk), redirect_stdout(buf_missing):
        rc_missing = dispatch_legacy_cli_command(args_missing)
    assert rc_missing == 1
    assert json.loads(buf_missing.getvalue())["ok"] is False


def test_modify_visibility_uses_apk_exact_get_method_without_fabricated_body_and_fails_closed() -> None:
    from src.api_catalog import VideoPrivacy
    from src.creator_cli_ops import set_remote_video_visibility_cli
    from src.sdk import TikTokSDK

    sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
    for priv, expected_type in (
        (VideoPrivacy.PUBLIC, "1"),
        (VideoPrivacy.PRIVATE, "2"),
        (VideoPrivacy.FRIENDS, "3"),
    ):
        req = sdk.advanced_video_manager.prepare_modify_visibility("7712491980189666582", priv, ts=1795654558)
        assert req["method"] == "GET"
        assert not req.get("body")
        assert "aweme_id=7712491980189666582" in req["url"]
        assert f"type={expected_type}" in req["url"]
        assert "privacy_level" not in req["url"]
        assert "item_id" not in req["url"]

    called: list[tuple[str, Any]] = []
    fake_sdk = SimpleNamespace(
        advanced_video_manager=SimpleNamespace(
            modify_visibility=lambda aid, p: called.append((aid, p))
            or SimpleNamespace(status_code=200, json_data={"status_code": 0})
        )
    )
    bad = set_remote_video_visibility_cli(fake_sdk, aweme_id="7712491980189666582", privacy="invalid_mode")  # type: ignore[arg-type]
    assert bad["ok"] is False
    assert called == []


def test_submit_video_appeal_uploads_evidence_images_attaches_uris_and_fails_closed_on_bad_image(tmp_path: Path) -> None:
    from src.creator_cli_ops import submit_video_appeal_cli

    png_path = tmp_path / "timeline_proof.png"
    jpg_path = tmp_path / "studio_photo.jpg"
    bad_path = tmp_path / "spoof.png"
    png_path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 48)
    jpg_path.write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 48)
    bad_path.write_bytes(b"<html>not an image</html>")

    uploaded_count = 0
    captured_crp: list[dict[str, Any]] = []
    captured_comm: list[dict[str, Any]] = []

    class _AppealEvidenceSdk:
        def __init__(self) -> None:
            self.device_id = "7431006553201164931"
            self.client = SimpleNamespace(
                execute=self._execute,
                export_cookies=lambda: {"sessionid": "sess_ok", "uid_tt": "12345"},
            )
            self.advanced_video_manager = SimpleNamespace(submit_audit_appeal=self._submit_comm)

        def prepare_catalog_request(self, name: str, **kw):
            return {"endpoint": name, **kw}

        def _execute(self, req: dict[str, Any]):
            nonlocal uploaded_count
            if req.get("endpoint") == "upload_image":
                uploaded_count += 1
                uri = f"tos-maliva-i-appeal/proof_{uploaded_count}"
                return SimpleNamespace(
                    status_code=200,
                    json_data={"status_code": 0, "data": {"uri": uri, "url_list": [f"https://p16-sign-va.tiktokcdn.com/{uri}.jpg"]}},
                    headers={"content-type": "application/json"},
                )
            return SimpleNamespace(status_code=200, json_data={"status_code": 0}, headers={})

        def call_catalog(self, name: str, **kw):
            if name == "creator_monetization_appeal":
                captured_crp.append(dict(kw.get("payload") or {}))
                return SimpleNamespace(
                    status_code=200,
                    json_data={"status_code": 0, "status_msg": "ok", "ticket_id": "tkt-crp-77"},
                    headers={"content-type": "application/json"},
                )
            return SimpleNamespace(status_code=200, json_data={"status_code": 0}, headers={})

        def _submit_comm(
            self,
            aweme_id: str,
            reason: str,
            *,
            violation_id: str = "",
            reason_code: int = 1,
            evidence_uris: list[str] | None = None,
            evidence_urls: list[str] | None = None,
        ):
            captured_comm.append(
                {
                    "aweme_id": aweme_id,
                    "reason": reason,
                    "violation_id": violation_id,
                    "reason_code": reason_code,
                    "evidence_uris": list(evidence_uris or []),
                    "evidence_urls": list(evidence_urls or []),
                }
            )
            return SimpleNamespace(
                status_code=200,
                json_data={"status_code": 0, "appeal_id": "apl-comm-88"},
                headers={"content-type": "application/json"},
            )

    sdk = _AppealEvidenceSdk()
    crp_res = submit_video_appeal_cli(
        sdk,  # type: ignore[arg-type]
        aweme_id="7724001",
        violation_id="v-101",
        kind="crp",
        reason_code=1,
        appeal_text="Original footage filmed in studio.",
        evidence_paths=[str(png_path), str(jpg_path)],
        evidence_type="timeline_project",
    )
    assert crp_res["ok"] is True
    assert crp_res["ticket_id"] == "tkt-crp-77"
    assert len(crp_res["uploaded_evidence_uris"]) == 2
    assert len(captured_crp) == 1
    assert "tos-maliva-i-appeal/proof_1" in captured_crp[0]["evidence_urls"]
    assert "tos-maliva-i-appeal/proof_2" in captured_crp[0]["evidence_urls"]

    comm_res = submit_video_appeal_cli(
        sdk,  # type: ignore[arg-type]
        aweme_id="7724002",
        violation_id="pen-202",
        kind="community",
        reason_code=2,
        appeal_text="Educational commentary.",
        evidence_paths=[str(png_path)],
        evidence_type="screenshot_proof",
    )
    assert comm_res["ok"] is True
    assert comm_res["ticket_id"] == "apl-comm-88"
    assert len(captured_comm) == 1
    assert captured_comm[0]["violation_id"] == "pen-202"
    assert captured_comm[0]["evidence_uris"] == ["tos-maliva-i-appeal/proof_3"]

    prev_crp_len = len(captured_crp)
    bad_res = submit_video_appeal_cli(
        sdk,  # type: ignore[arg-type]
        aweme_id="7724003",
        violation_id="v-103",
        kind="crp",
        reason_code=1,
        appeal_text="Should fail closed.",
        evidence_paths=[str(bad_path)],
    )
    assert bad_res["ok"] is False
    assert len(captured_crp) == prev_crp_len

    manifest = tmp_path / "evidence.json"
    manifest.write_text(
        json.dumps({"evidence_type": "raw_footage", "images": [str(png_path)]}),
        encoding="utf-8",
    )
    note_f = tmp_path / "note.txt"
    note_f.write_text("CLI manifest test", encoding="utf-8")
    parser = _build_parser()
    buf = io.StringIO()
    args = parser.parse_args(
        [
            "tiktok-creator",
            "appeal-video",
            "--aweme-id",
            "7724004",
            "--violation-id",
            "v-104",
            "--kind",
            "crp",
            "--reason-code",
            "1",
            "--note-file",
            str(note_f),
            "--evidence-manifest",
            str(manifest),
            "--json",
        ]
    )
    with patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk), redirect_stdout(buf):
        rc = dispatch_legacy_cli_command(args)
    assert rc == 0
    cli_out = json.loads(buf.getvalue())
    assert cli_out["ok"] is True
    assert len(cli_out["uploaded_evidence_uris"]) == 1


def test_check_video_appeal_status_routes_community_to_video_object_type_2() -> None:
    from src.creator_cli_ops import check_video_appeal_status_cli

    seen_calls: list[tuple[str, dict[str, Any]]] = []

    class _StatusSdk:
        device_id = "7431006553201164931"

        def call_catalog(self, name: str, **kw):
            seen_calls.append((name, dict(kw.get("params") or {})))
            if name == "appeal_status_v2":
                return SimpleNamespace(
                    status_code=200,
                    json_data={"status_code": 0, "status": 1, "punish_log_id": "pun-55", "pop_title": "Under review"},
                    headers={"content-type": "application/json"},
                )
            return SimpleNamespace(status_code=200, json_data={}, headers={})

    out = check_video_appeal_status_cli(_StatusSdk(), aweme_id="7724099", kind="community")  # type: ignore[arg-type]
    assert out["ok"] is True
    assert out["ticket_id"] == "pun-55"
    assert ("appeal_status_v2", {"object_type": "2", "object_id": "7724099", "source": "1"}) in seen_calls

    reapply_called = False

    class _FailStatusSdk:
        device_id = "7431006553201164931"

        def __init__(self) -> None:
            def _bad_reapply(**_kw):
                nonlocal reapply_called
                reapply_called = True
                return SimpleNamespace(status="none", ticket_id="", can_appeal=False, reason="")

            self.creator_reapply_engine = SimpleNamespace(query_appeal_status=_bad_reapply)

        def call_catalog(self, _name: str, **_kw):
            return SimpleNamespace(status_code=503, json_data={}, error="HTTP 503", headers={})

    fail_out = check_video_appeal_status_cli(_FailStatusSdk(), aweme_id="7724099", kind="community")  # type: ignore[arg-type]
    assert fail_out["ok"] is False
    assert fail_out["status"] == ""
    assert reapply_called is False


def test_api_catalog_exposes_ba_quit_and_mobile_m10n_task_list() -> None:
    from src.api_catalog import TIKTOK_API_CATALOG, Endpoints

    assert Endpoints.BA_QUIT == "/aweme/v1/ad/ba/quit/"
    assert "ba_quit" in TIKTOK_API_CATALOG
    assert TIKTOK_API_CATALOG["ba_quit"].method == "GET"
    assert TIKTOK_API_CATALOG["ba_quit"].path == "/aweme/v1/ad/ba/quit/"
    assert "mobile_m10n_task_list" in TIKTOK_API_CATALOG
    assert TIKTOK_API_CATALOG["mobile_m10n_task_list"].host_type == "api"
    assert TIKTOK_API_CATALOG["mobile_m10n_task_list"].path == "/tiktok/v1/creator/m10n_center/task_list"


def test_build_full_creator_stats_preserves_program_metadata_and_no_active_reapply_false_positive() -> None:
    sdk = _FakeSdk()
    orig_call = sdk.call_catalog

    def _call(name: str, **kw):
        if name in ("mobile_m10n_all_programs", "creator_m10n_all_programs"):
            return SimpleNamespace(
                status_code=200,
                json_data={
                    "active_m10n_programs": [
                        {
                            "m10n_project": 9,
                            "name": "Creator Rewards Program",
                            "requirements_met": 3,
                            "total_requirements": 3,
                            "apply_url": "aweme://webview?url=creator-incentive",
                            "program_cta_text": "View",
                            "show_red_dot": False,
                        }
                    ],
                    "eligible_to_apply_m10n_programs": [
                        {
                            "m10n_project": 15,
                            "name": "Gaming Incentive Program",
                            "requirements_met": 2,
                            "total_requirements": 2,
                            "apply_url": "aweme://roma_redirect?group=gaming",
                            "program_cta_text": "Join",
                            "show_red_dot": True,
                        }
                    ],
                    "ineligible_to_apply_m10n_programs": [],
                },
            )
        return orig_call(name, **kw)

    sdk.call_catalog = _call  # type: ignore[method-assign]
    rep = build_full_creator_stats(sdk, profile_id=1, account_id="100998877")  # type: ignore[arg-type]
    active = rep["monetization"]["programs"]["active"]
    eligible = rep["monetization"]["programs"]["eligible"]
    assert active[0]["m10n_project"] == 9
    assert active[0]["apply_url"] == "aweme://webview?url=creator-incentive"
    assert active[0]["activation_key"] == "crp"
    assert eligible[0]["m10n_project"] == 15
    assert eligible[0]["cta_text"] == "Join"
    assert eligible[0]["show_red_dot"] is True
    assert eligible[0]["activation_key"] == "gaming_incentive"
    assert rep["monetization"]["eligibility"]["can_reapply"] is False


def test_diagnose_creator_rewards_full_checks_all_gates() -> None:
    from src.creator_cli_ops import diagnose_creator_rewards_full_cli

    called: list[str] = []

    class _DiagSdk:
        device_id = "7431006553201164931"
        client = _FakeClient()

        def call_catalog(self, name: str, **_kw):
            called.append(name)
            data_map = {
                "creator_tools": {"creator_tools": [{"category": 1}, {"category": 2}]},
                "appeal_status_v2": {"status_code": 0, "status": 5, "ban_time": 0, "ban_type": 0},
                "creator_plus_features": {"creator_plus_status": 1, "features": []},
                "ba_quit_check": {"status_code": 0, "is_business_account": True, "can_quit": True},
                "mobile_m10n_all_programs": {
                    "active_m10n_programs": [],
                    "eligible_to_apply_m10n_programs": [
                        {"m10n_project": 9, "name": "Creator Rewards Program", "requirements_met": 3, "total_requirements": 3}
                    ],
                    "ineligible_to_apply_m10n_programs": [],
                },
                "video_gift_eligibility": {
                    "status_code": 0,
                    "requirements": [
                        {"key": "followers", "description": "10K followers", "status": 1},
                        {"key": "age", "description": "18+", "status": 1},
                    ],
                },
                "dex_affiliate_ttshop_showcase": {"status_code": 0, "show_entrance": True, "have_permission": False},
            }
            return SimpleNamespace(status_code=200, json_data=data_map.get(name, {}), headers={})

    out = diagnose_creator_rewards_full_cli(_DiagSdk(), account_id="100998877")  # type: ignore[arg-type]
    assert "ba_quit_check" in called
    assert "mobile_m10n_all_programs" in called
    assert "video_gift_eligibility" in called
    assert "dex_affiliate_ttshop_showcase" in called
    assert out["is_business_account"] is True
    assert out["can_quit_business_account"] is True
    assert out["video_gifts_eligible"] is True
    assert out["crp_status"] == "eligible"
    assert "business_account_conflict" in out["active_ui_gates"]
    assert "ttshop_showcase_locked" in out["active_ui_gates"]
    assert len(out["gates"]) >= 6


def test_enroll_creator_program_cli_supports_crp_video_gifts_ad_auth_quit_ba_and_lynx() -> None:
    from src.creator_cli_ops import enroll_creator_program_cli

    calls: list[tuple[str, dict[str, Any]]] = []

    class _EnrollSdk:
        device_id = "7431006553201164931"
        client = _FakeClient()

        def call_catalog(self, name: str, **kw):
            calls.append((name, dict(kw.get("payload") or kw.get("params") or {})))
            if name == "mobile_m10n_all_programs":
                return SimpleNamespace(
                    status_code=200,
                    json_data={
                        "active_m10n_programs": [],
                        "eligible_to_apply_m10n_programs": [
                            {"m10n_project": 9, "name": "Creator Rewards Program", "requirements_met": 3, "total_requirements": 3, "apply_url": "aweme://webview?url=crp"},
                            {"m10n_project": 15, "name": "Gaming Incentive Program", "requirements_met": 1, "total_requirements": 1, "apply_url": "aweme://roma_redirect?group=gaming"},
                        ],
                        "ineligible_to_apply_m10n_programs": [],
                    },
                    headers={},
                    url="https://api16-normal-useast5.tiktokv.us/tiktok/v1/creator/m10n_center/all_programs",
                )
            if name == "video_gift_eligibility":
                return SimpleNamespace(
                    status_code=200,
                    json_data={"status_code": 0, "requirements": [{"key": "age", "description": "18+", "status": 1}]},
                    headers={},
                    url="https://api16-normal-useast5.tiktokv.us/tiktok/v1/gift/eligibility/",
                )
            if name == "ba_quit_check":
                return SimpleNamespace(
                    status_code=200,
                    json_data={"status_code": 0, "is_business_account": True, "can_quit": True},
                    headers={},
                    url="https://api16-normal-useast5.tiktokv.us/aweme/v1/ad/ba/quitcheck/",
                )
            return SimpleNamespace(
                status_code=200,
                json_data={"status_code": 0, "status_msg": "ok"},
                headers={},
                url=f"https://api16-normal-useast5.tiktokv.us/{name}",
            )

        def call_resilient(self, name: str, **kw):
            return self.call_catalog(name, **kw)

    sdk = _EnrollSdk()
    crp_apply = enroll_creator_program_cli(sdk, program="crp", mode="apply")  # type: ignore[arg-type]
    assert crp_apply["ok"] is True
    assert any(c[0] == "creator_monetization_apply" for c in calls)
    assert any(c[0] == "creator_plus_enroll" for c in calls)

    calls.clear()
    vg_res = enroll_creator_program_cli(sdk, program="video_gifts", enable=True)  # type: ignore[arg-type]
    assert vg_res["ok"] is True
    assert ("video_gift_setting", {"accept_video_gift": "1"}) in calls

    calls.clear()
    ad_res = enroll_creator_program_cli(sdk, program="ad_auth", enable=True)  # type: ignore[arg-type]
    assert ad_res["ok"] is True
    assert ("ad_authorization_update", {"ad_authorization": "1"}) in calls

    calls.clear()
    ba_check = enroll_creator_program_cli(sdk, program="quit_ba", confirm_quit_ba=False)  # type: ignore[arg-type]
    assert ba_check["requires_confirmation"] is True
    assert all(c[0] != "ba_quit" for c in calls)
    ba_exec = enroll_creator_program_cli(sdk, program="quit_ba", confirm_quit_ba=True)  # type: ignore[arg-type]
    assert ba_exec["ok"] is True
    assert any(c[0] == "ba_quit" for c in calls)

    calls.clear()
    lynx_res = enroll_creator_program_cli(sdk, program="gaming_incentive")  # type: ignore[arg-type]
    assert lynx_res["ok"] is True
    assert lynx_res["requires_web_step"] is True
    assert "gaming" in lynx_res["apply_url"]


def test_cli_enroll_and_live_campaigns_subcommands() -> None:
    parser = _build_parser()
    sdk = _FakeSdk()
    sdk.call_resilient = sdk.call_catalog  # type: ignore[attr-defined]

    orig_call = sdk.call_catalog

    def _call(name: str, **kw):
        if name == "mobile_m10n_task_list":
            return SimpleNamespace(
                status_code=200,
                json_data={
                    "status_code": 0,
                    "task_list": [
                        {
                            "task_id": "t-901",
                            "title": "Spring Original Video Sprint",
                            "reward_desc": "$120 bonus",
                            "status": "available",
                            "apply_url": "aweme://roma_redirect?task=901",
                        }
                    ],
                },
                headers={},
            )
        if name == "video_gift_eligibility":
            return SimpleNamespace(
                status_code=200,
                json_data={"status_code": 0, "requirements": [{"key": "age", "description": "18+", "status": 1}]},
                headers={},
            )
        if name == "video_gift_setting":
            return SimpleNamespace(status_code=200, json_data={"status_code": 0}, headers={})
        return orig_call(name, **kw)

    sdk.call_catalog = _call  # type: ignore[method-assign]
    sdk.call_resilient = _call  # type: ignore[attr-defined]

    buf = io.StringIO()
    args = parser.parse_args(["tiktok-creator", "campaigns", "--live", "--json"])
    with patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk), redirect_stdout(buf):
        rc = dispatch_legacy_cli_command(args)
    assert rc == 0
    camp_out = json.loads(buf.getvalue())
    assert camp_out["ok"] is True
    assert camp_out["source"] == "live"
    assert any(c["title"] == "Spring Original Video Sprint" for c in camp_out["campaigns"])

    buf2 = io.StringIO()
    args2 = parser.parse_args(["tiktok-creator", "enroll", "--program", "video_gifts", "--json"])
    with patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk), redirect_stdout(buf2):
        rc2 = dispatch_legacy_cli_command(args2)
    assert rc2 == 0
    enroll_out = json.loads(buf2.getvalue())
    assert enroll_out["ok"] is True
    assert enroll_out["program"] == "video_gifts"


def test_rewards_hardening_guards_fail_closed_on_waf_status4_can_quit_false_and_unknown_program() -> None:
    from src.creator_cli_ops import (
        diagnose_creator_rewards_full_cli,
        enroll_creator_program_cli,
        fetch_creator_campaigns_cli,
    )

    called: list[str] = []

    class _EdgeSdk:
        device_id = "7431006553201164931"
        client = _FakeClient()

        def call_catalog(self, name: str, **_kw):
            called.append(name)
            if name == "ba_quit_check":
                return SimpleNamespace(status_code=200, json_data={"status_code": 0, "is_business_account": True, "can_quit": False}, headers={})
            if name == "video_gift_eligibility":
                return SimpleNamespace(status_code=200, json_data={}, body=b"<html>captcha</html>", headers={"content-type": "text/html"})
            if name == "ad_authorization_update":
                return SimpleNamespace(status_code=200, json_data={"status_code": 4, "status_msg": "denied"}, headers={})
            if name == "creator_monetization_apply":
                return SimpleNamespace(status_code=200, json_data={"status_code": 10042, "status_msg": "not eligible"}, headers={})
            if name == "creator_plus_enroll":
                return SimpleNamespace(status_code=200, json_data={"status_code": 4, "status_msg": "already"}, headers={})
            if name in ("mobile_m10n_task_list", "mobile_m10n_all_programs"):
                return SimpleNamespace(status_code=503, json_data={}, error="HTTP 503", headers={})
            return SimpleNamespace(status_code=200, json_data={"status_code": 8, "status_msg": "Login expired"}, headers={})

        def call_resilient(self, name: str, **kw):
            return self.call_catalog(name, **kw)

    sdk = _EdgeSdk()
    ba_res = enroll_creator_program_cli(sdk, program="quit_ba", confirm_quit_ba=True)  # type: ignore[arg-type]
    assert ba_res["ok"] is False
    assert ba_res["can_quit_business_account"] is False
    assert "ba_quit" not in called

    called.clear()
    vg_res = enroll_creator_program_cli(sdk, program="video_gifts", enable=True)  # type: ignore[arg-type]
    assert vg_res["ok"] is False
    assert "video_gift_setting" not in called

    ad_res = enroll_creator_program_cli(sdk, program="ad_auth", enable=True)  # type: ignore[arg-type]
    assert ad_res["ok"] is False

    crp_res = enroll_creator_program_cli(sdk, program="crp", mode="apply")  # type: ignore[arg-type]
    assert crp_res["ok"] is False
    assert crp_res["new_rewards_status"] != "active"

    unk_res = enroll_creator_program_cli(sdk, program="nonexistent_typo")  # type: ignore[arg-type]
    assert unk_res["ok"] is False

    camp_res = fetch_creator_campaigns_cli(sdk, live=True)  # type: ignore[arg-type]
    assert isinstance(camp_res, dict)
    assert camp_res["ok"] is False

    diag_res = diagnose_creator_rewards_full_cli(sdk)  # type: ignore[arg-type]
    assert diag_res["ok"] is False
    assert diag_res["session_expired"] is True


def test_payout_wallet_status_cli_parses_pipo_instruments_kicked_and_strips_jwt() -> None:
    import base64
    from src.creator_cli_ops import fetch_payout_bind_url_cli, fetch_payout_wallet_cli

    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256"}').rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(b'{"mainact":"M1988","subact":"U7788"}').rstrip(b"=").decode()
    secret_jwt = f"{hdr}.{body}.sig_secret_jwt_token"
    raw_bind = (
        f"https://eu.pipopay.com/pipo_fe/payout/next/init"
        f"?country_code=US&fp_scene_tn=scene_abc&fp_token={secret_jwt}"
    )

    pipo_posts: list[dict[str, object]] = []

    class _PayoutClient(_FakeClient):
        def execute(self, req: dict[str, object]):
            pipo_posts.append(dict(req))
            url = str(req.get("url") or "")
            if "get_session_by_token" in url:
                return SimpleNamespace(
                    status_code=200,
                    json_data={"result_code": "success", "fp_session_id": "FP_SESS_SECRET_999"},
                    error="",
                )
            return SimpleNamespace(
                status_code=200,
                json_data={
                    "response": {
                        "result_code": "success",
                        "data": {
                            "avaliable_stored_payment_method_details": [
                                {
                                    "payment_method": "PAYPALWALLET",
                                    "instrument_id": "pi_pp_001",
                                    "status": 1,
                                    "is_default": True,
                                    "masked_identity": "creator.live@gmail.com",
                                }
                            ],
                            "unavaliable_stored_payment_method_details": [
                                {
                                    "payment_method": "PAYPALWALLET",
                                    "instrument_id": "pi_pp_old",
                                    "status": 6,
                                    "masked_identity": "old***@yahoo.com",
                                }
                            ],
                            "available_cashier_payment_methods": [
                                {
                                    "payment_method": "PAYPALWALLET",
                                    "payment_method_vo": {
                                        "min_withdraw_amount": "10",
                                        "payment_currency": "USD",
                                    },
                                }
                            ],
                        },
                    }
                },
                error="",
            )

    from src.feature_suites import TikTokPayoutWalletAndPipoSuite

    class _PayoutSdk(_FakeSdk):
        def __init__(self) -> None:
            super().__init__()
            self.client = _PayoutClient()
            self.payout_wallet_suite = TikTokPayoutWalletAndPipoSuite(self)

        def call_catalog(self, name: str, **_kw):
            if name in ("mobile_payout_onboarding_v2", "webcast_payout_onboarding_v2"):
                return SimpleNamespace(
                    status_code=200,
                    json_data={
                        "status_code": 0,
                        "data": {
                            "pi_bind_status": 1,
                            "default_pi_status": 0,
                            "masked_instrument_identity": "cr***@gmail.com",
                            "kyc_status": 4,
                            "user_tax_status": 1,
                            "tax_type": "W9",
                        },
                    },
                    headers={},
                    error="",
                )
            if name in ("mobile_payout_bind_url_v1", "webcast_payout_bind_url_v1"):
                return SimpleNamespace(
                    status_code=200,
                    json_data={"status_code": 0, "data": {"binding_url": raw_bind}},
                    headers={},
                    error="",
                )
            if name == "webcast_mywallet_v2":
                return SimpleNamespace(
                    status_code=200,
                    json_data={"status_code": 0, "data": {"live_earnings_info": {"balance": "42.50", "currency": "USD"}}},
                    headers={},
                    error="",
                )
            return SimpleNamespace(status_code=200, json_data={"status_code": 0, "data": {}}, headers={}, error="")

    sdk = _PayoutSdk()
    with patch("src.creator_cli_ops._is_mobile_only_mode", return_value=True):
        st = fetch_payout_wallet_cli(sdk, account_id="acc_12")  # type: ignore[arg-type]

    assert st["ok"] is True
    assert st["paypal_status"] == "KICKED"
    assert len(st["stored_instruments"]) == 2
    assert any(it["instrument_id"] == "pi_pp_001" and it["masked_identity"] == "cr***@gmail.com" and it["is_primary"] for it in st["stored_instruments"])
    assert any(it["instrument_id"] == "pi_pp_old" and it["status"] == "KICKED" for it in st["stored_instruments"])
    assert st["minimum_pay"] == 10.0
    assert st["currency"] == "USD"
    assert st["kyc_status"] == "Yes"
    assert "W9" in st["tax_info"]
    serialized = json.dumps(st)
    assert secret_jwt not in serialized
    assert "FP_SESS_SECRET_999" not in serialized
    assert "creator.live@gmail.com" not in serialized
    for post in pipo_posts:
        hdrs = {k.lower(): v for k, v in dict(post.get("headers") or {}).items()}
        assert hdrs.get("cookie", "") == ""

    with patch("src.creator_cli_ops._is_mobile_only_mode", return_value=True):
        bu = fetch_payout_bind_url_cli(sdk, action="remove", account_id="acc_12")  # type: ignore[arg-type]
    assert bu["ok"] is True
    assert bu["action"] == "remove"
    assert bu["used_bind_url"] is True
    assert bu["host"] == "eu.pipopay.com"
    assert "aid=1988" in bu["target_url"]
    assert "page_enter_from=payout_onboarding" in bu["target_url"]

    bad_act = fetch_payout_bind_url_cli(sdk, action="steal_wallet")  # type: ignore[arg-type]
    assert bad_act["ok"] is False


def test_legacy_cli_creator_payout_subcommands_dispatch_cleanly() -> None:
    import io
    from contextlib import redirect_stdout
    from src.legacy_cli_compat import dispatch_legacy_cli_command

    parser = _build_parser()
    sdk = _FakeSdk()

    buf = io.StringIO()
    args = parser.parse_args(["tiktok-creator", "payout", "--action", "status", "--json"])
    with patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk), patch(
        "src.creator_cli_ops.fetch_payout_wallet_cli",
        return_value={"ok": True, "paypal_status": "UNBOUND", "stored_instruments": []},
    ), redirect_stdout(buf):
        rc = dispatch_legacy_cli_command(args)
    assert rc == 0
    assert json.loads(buf.getvalue())["paypal_status"] == "UNBOUND"

    buf2 = io.StringIO()
    args2 = parser.parse_args(["tiktok-creator", "payout", "--action", "bind-url", "--portal-action", "add", "--json"])
    with patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk), patch(
        "src.creator_cli_ops.fetch_payout_bind_url_cli",
        return_value={"ok": True, "action": "add", "used_bind_url": True, "host": "eu.pipopay.com", "target_url": "https://eu.pipopay.com/pipo_fe/payout/next/init?aid=1988"},
    ), redirect_stdout(buf2):
        rc2 = dispatch_legacy_cli_command(args2)
    assert rc2 == 0
    assert json.loads(buf2.getvalue())["used_bind_url"] is True


def test_payout_security_ssrf_mobile_only_and_instrument_classification_guards() -> None:
    from src.api_catalog import get_api_spec
    from src.creator_cli_ops import fetch_payout_bind_url_cli
    from src.feature_suites import (
        build_paypal_bind_url,
        extract_stored_payout_instruments,
        is_allowed_pipo_host,
    )

    for bad in (
        "https://evil.com\\.pipopay.com/pipo_fe/payout/next/init",
        "https://eu.pipopay.com:8443/pipo_fe/payout/next/init",
        "https://user:pass@eu.pipopay.com/pipo_fe/payout/next/init",
        "http://eu.pipopay.com/pipo_fe/payout/next/init",
    ):
        assert build_paypal_bind_url(bad) == "", f"must reject {bad}"
    assert is_allowed_pipo_host("evil.com\\.pipopay.com") is False

    insts = extract_stored_payout_instruments(
        {
            "available_stored_payment_method_details": [
                {"instrument_id": "dup_1", "payment_method": "PAYPALWALLET", "status": 1, "masked_identity": "a***@g.com"},
                {"instrument_id": "unk_1", "payment_method": "", "status": 1, "masked_identity": "card-1"},
            ],
            "unavailable_stored_payment_method_details": [
                {"instrument_id": "dup_1", "payment_method": "PAYPALWALLET", "status": 6, "masked_identity": "a***@g.com"},
            ],
        }
    )
    by_id = {it["instrument_id"]: it for it in insts}
    assert by_id["dup_1"]["status"] == "KICKED"
    assert by_id["unk_1"]["payment_method"] == ""
    assert by_id["unk_1"]["is_paypal"] is False

    seen_specs: list[str] = []

    class _TransientSdk(_FakeSdk):
        def call_catalog(self, name: str, **_kw):
            seen_specs.append(name)
            return SimpleNamespace(status_code=503, json_data={}, headers={}, error="503 Service Unavailable")

    with patch("src.creator_cli_ops._is_mobile_only_mode", return_value=True):
        res = fetch_payout_bind_url_cli(_TransientSdk(), action="add", account_id="99")  # type: ignore[arg-type]
    assert res["ok"] is False
    assert res["transient_error"] is True
    for sp in seen_specs:
        assert get_api_spec(sp).host_type != "webcast_web"










