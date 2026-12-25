"""Full TikTok v36.5.4 Lookup Module (cross-referenced with DetailApi, SearchApiNew, CommentApi, FeedApi)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time
import uuid
from typing import Any
from urllib.parse import urlencode

from .api_catalog import _EMEA_COUNTRIES, resolve_regional_host, validate_tiktok_https_base_url
from .apk_spec import get_apk_version_spec
from .client import TikTokClient

DEFAULT_BASE_URL = "https://api16-normal-c-useast1a.tiktokv.com"


class TikTokLookup:
    """High-level lookup client for TikTok v36.5.4 APIs with full APK parameter parity."""

    def __init__(
        self,
        client: TikTokClient | None = None,
        base_url: str = DEFAULT_BASE_URL,
        device_id: str = "7123456789012345678",
        iid: str = "7123456789012345679",
        cdid: str | None = None,
        region: str = "US",
        language: str = "en",
        search_base_url: str | None = None,
    ) -> None:
        self.base_url = validate_tiktok_https_base_url(base_url, allow_loopback=True)
        self.device_id = device_id
        self.iid = iid
        self.cdid = cdid or str(uuid.uuid4())
        self.region = region
        self.language = language
        self.client = client or TikTokClient(device_id=device_id, iid=iid)
        self._pinned_search_base_url = (
            validate_tiktok_https_base_url(search_base_url, allow_loopback=True)
            if search_base_url
            else None
        )
        self._fallback_profile: Any = None

    def _ensure_profile(self) -> Any:
        prof = getattr(self.client, "profile", None)
        if prof is not None:
            return prof
        if self._fallback_profile is None:
            from .device_register import generate_realistic_device

            self._fallback_profile = generate_realistic_device(
                region=self.region,
                seed=self.device_id or "lookup-default",
            )
        return self._fallback_profile

    @property
    def search_base_url(self) -> str:
        if self._pinned_search_base_url:
            return self._pinned_search_base_url
        idc_hint = "no1a" if (self.region or "").strip().lower() in _EMEA_COUNTRIES else ""
        return resolve_regional_host(
            region=self.region,
            store_idc=idc_hint,
            host_type="search",
        ).rstrip("/")

    @search_base_url.setter
    def search_base_url(self, value: str | None) -> None:
        self._pinned_search_base_url = (
            validate_tiktok_https_base_url(value, allow_loopback=True) if value else None
        )

    def common_params(self, ts: int | None = None) -> list[tuple[str, str]]:
        """Ordered 43 common query params matching TTNet API order."""
        now = int(ts if ts is not None else time.time())
        rticket = str(now * 1000)
        last_install = str(now - 3600)
        prof = self._ensure_profile()
        spec = get_apk_version_spec(getattr(prof, "app_version", None))
        channel = str(getattr(prof, "channel", "") or spec.channel)
        access = str(getattr(prof, "access", "") or "wifi")
        ac2 = str(getattr(prof, "ac2", "") or ("wifi5g" if access == "wifi" else access))
        return [
            ("iid", self.iid),
            ("device_id", self.device_id),
            ("ac", access),
            ("channel", channel),
            ("aid", str(self.client.aid)),
            ("app_name", "musical_ly"),
            ("version_code", str(spec.version_code)),
            ("version_name", spec.app_version),
            ("device_platform", "android"),
            ("os", "android"),
            ("ab_version", spec.app_version),
            ("ssmix", "a"),
            ("device_type", str(prof.device_model)),
            ("device_brand", str(prof.device_brand)),
            ("language", self.language),
            ("os_api", str(prof.os_api)),
            ("os_version", str(prof.os_version)),
            ("openudid", str(prof.openudid)),
            ("manifest_version_code", str(spec.manifest_version_code)),
            ("resolution", str(prof.resolution_wxh_star)),
            ("dpi", str(prof.dpi)),
            ("update_version_code", str(spec.version_code)),
            ("_rticket", rticket),
            ("is_pad", "0"),
            ("app_type", "normal"),
            ("sys_region", self.region),
            ("last_install_time", last_install),
            ("mcc_mnc", str(getattr(prof, "mcc_mnc", "") or "")),
            ("timezone_name", str(getattr(prof, "tz_name", "") or "UTC")),
            ("carrier_region_v2", str(getattr(prof, "carrier_region_v2", "") or "")),
            ("account_region", self.region),
            ("app_language", self.language),
            ("carrier_region", self.region),
            ("ac2", ac2),
            ("uoo", "0"),
            ("op_region", self.region),
            ("timezone_offset", str(prof.tz_offset)),
            ("build_number", spec.app_version),
            ("host_abi", str(prof.cpu_abi)),
            ("locale", self.language),
            ("region", self.region),
            ("ts", str(now)),
            ("cdid", self.cdid),
        ]

    def _prepare(
        self,
        method: str,
        path: str,
        query_extra: list[tuple[str, str]] | None = None,
        form_body: dict[str, Any] | None = None,
        encrypt_body: bool = False,
        ts: int | None = None,
        base_url_override: str | None = None,
    ) -> dict[str, Any]:
        now = int(ts if ts is not None else time.time())
        params = list(query_extra or []) + self.common_params(ts=now)
        target_base = (base_url_override or self.base_url).rstrip("/")
        url = self.client.build_url(f"{target_base}{path}", params)
        body = urlencode(form_body).encode("utf-8") if form_body else b""
        extra_headers = (
            {"content-type": "application/x-www-form-urlencoded; charset=UTF-8"}
            if form_body
            else None
        )
        return self.client.prepare_request(
            method,
            url,
            body=body,
            encrypt_body=encrypt_body,
            extra_headers=extra_headers,
            khronos=now,
        )

    def _execute(self, req: dict[str, Any]) -> dict[str, Any]:
        resp = self.client.execute(req)
        if isinstance(getattr(resp, "json_data", None), dict):
            return dict(resp.json_data)
        raw_body = getattr(resp, "body", b"")
        text = (
            raw_body.decode("utf-8", errors="replace")
            if isinstance(raw_body, (bytes, bytearray))
            else str(getattr(resp, "text", "") or "")
        )
        return {
            "status_code": getattr(resp, "status_code", 0),
            "text": text,
            "error": str(getattr(resp, "error", "") or ""),
        }

    # --- 8 Verified Lookup Endpoints ---

    def prepare_video_detail(self, aweme_id: str, ts: int | None = None) -> dict[str, Any]:
        return self._prepare(
            "GET",
            "/aweme/v1/aweme/detail/",
            [("aweme_id", aweme_id), ("request_source", "0")],
            ts=ts,
        )

    def get_video_detail(self, aweme_id: str) -> dict[str, Any]:
        return self._execute(self.prepare_video_detail(aweme_id))

    def prepare_multi_video_detail(self, aweme_ids: list[str], ts: int | None = None) -> dict[str, Any]:
        return self._prepare(
            "POST",
            "/aweme/v1/multi/aweme/detail/",
            form_body={"aweme_ids": json.dumps(aweme_ids, separators=(",", ":")), "request_source": "0"},
            encrypt_body=False,
            ts=ts,
        )

    def get_multi_video_detail(self, aweme_ids: list[str]) -> dict[str, Any]:
        return self._execute(self.prepare_multi_video_detail(aweme_ids))

    def prepare_user_profile(
        self, sec_user_id: str = "", user_id: str = "", ts: int | None = None
    ) -> dict[str, Any]:
        extra = [("sec_user_id", sec_user_id)] if sec_user_id else [("user_id", user_id)]
        return self._prepare("GET", "/aweme/v1/user/profile/other/", extra, ts=ts)

    def get_user_profile(self, sec_user_id: str = "", user_id: str = "") -> dict[str, Any]:
        return self._execute(self.prepare_user_profile(sec_user_id=sec_user_id, user_id=user_id))

    def prepare_user_posts(
        self, sec_user_id: str, max_cursor: int = 0, count: int = 20, ts: int | None = None
    ) -> dict[str, Any]:
        return self._prepare(
            "GET",
            "/aweme/v1/aweme/post/",
            [("sec_user_id", sec_user_id), ("max_cursor", str(max_cursor)), ("count", str(count))],
            ts=ts,
        )

    def get_user_posts(self, sec_user_id: str, max_cursor: int = 0, count: int = 20) -> dict[str, Any]:
        return self._execute(self.prepare_user_posts(sec_user_id, max_cursor=max_cursor, count=count))

    def prepare_search_videos(
        self,
        keyword: str,
        offset: int = 0,
        count: int = 20,
        sort_type: int = 0,
        publish_time: int = 0,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self._prepare(
            "POST",
            "/aweme/v1/search/item/",
            form_body={
                "keyword": keyword,
                "offset": offset,
                "count": count,
                "sort_type": sort_type,
                "publish_time": publish_time,
                "search_source": "normal_search",
            },
            ts=ts,
            base_url_override=self.search_base_url,
        )

    def search_videos(
        self, keyword: str, offset: int = 0, count: int = 20, sort_type: int = 0, publish_time: int = 0
    ) -> dict[str, Any]:
        return self._execute(
            self.prepare_search_videos(keyword, offset=offset, count=count, sort_type=sort_type, publish_time=publish_time)
        )

    def prepare_search_general(
        self, keyword: str, offset: int = 0, count: int = 20, ts: int | None = None
    ) -> dict[str, Any]:
        return self._prepare(
            "POST",
            "/aweme/v1/general/search/single/",
            form_body={
                "keyword": keyword,
                "offset": offset,
                "count": count,
                "search_source": "normal_search",
            },
            ts=ts,
            base_url_override=self.search_base_url,
        )

    def search_general(self, keyword: str, offset: int = 0, count: int = 20) -> dict[str, Any]:
        return self._execute(self.prepare_search_general(keyword, offset=offset, count=count))

    def prepare_comments(
        self, aweme_id: str, cursor: int = 0, count: int = 20, ts: int | None = None
    ) -> dict[str, Any]:
        return self._prepare(
            "GET",
            "/aweme/v2/comment/list/",
            [("aweme_id", aweme_id), ("cursor", str(cursor)), ("count", str(count)), ("load_type", "0")],
            ts=ts,
        )

    def get_comments(self, aweme_id: str, cursor: int = 0, count: int = 20) -> dict[str, Any]:
        return self._execute(self.prepare_comments(aweme_id, cursor=cursor, count=count))

    def prepare_feed(self, count: int = 6, feed_type: int = 0, ts: int | None = None) -> dict[str, Any]:
        return self._prepare(
            "GET",
            "/aweme/v2/feed/",
            [("count", str(count)), ("type", str(feed_type)), ("pull_type", "2")],
            ts=ts,
        )

    def get_feed(self, count: int = 6, feed_type: int = 0) -> dict[str, Any]:
        return self._execute(self.prepare_feed(count=count, feed_type=feed_type))


def main() -> int:
    parser = argparse.ArgumentParser(description="TikTok v36.5.4 Full Lookup CLI")
    parser.add_argument("--dry-run", action="store_true", help="Print prepared signed request without sending")
    parser.add_argument("--proxy-file", default="", help="Path to UTF-8 file containing single-line proxy URL")
    parser.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_vid = sub.add_parser("video", help="Lookup single video detail")
    p_vid.add_argument("aweme_id")

    p_usr = sub.add_parser("user", help="Lookup user profile by sec_user_id")
    p_usr.add_argument("sec_user_id")

    p_posts = sub.add_parser("posts", help="Lookup user's posted videos")
    p_posts.add_argument("sec_user_id")
    p_posts.add_argument("--count", type=int, default=20)

    p_sv = sub.add_parser("search", help="Search videos by keyword")
    p_sv.add_argument("keyword")
    p_sv.add_argument("--count", type=int, default=20)

    p_cmt = sub.add_parser("comments", help="Lookup video comments")
    p_cmt.add_argument("aweme_id")
    p_cmt.add_argument("--count", type=int, default=20)

    sub.add_parser("feed", help="Fetch recommended feed")

    args = parser.parse_args()
    try:
        lk = TikTokLookup()
        raw_proxy = ""
        if str(getattr(args, "proxy_file", "") or "").strip():
            raw_proxy = Path(str(args.proxy_file)).read_text(encoding="utf-8-sig").strip()
            if not raw_proxy:
                raise ValueError("proxy_file is empty")
            lk.client.set_proxy(raw_proxy)
        require_proxy = bool(getattr(args, "require_proxy", False)) or (
            os.environ.get("TIKTOK_REQUIRE_PROXY", "").strip() == "1"
        )
        if require_proxy and not bool(getattr(args, "dry_run", False)) and not raw_proxy:
            raise ValueError("Proxy required (--proxy-file) when --require-proxy or TIKTOK_REQUIRE_PROXY=1 is set")

        prep_map = {
            "video": lambda: lk.prepare_video_detail(args.aweme_id),
            "user": lambda: lk.prepare_user_profile(sec_user_id=args.sec_user_id),
            "posts": lambda: lk.prepare_user_posts(args.sec_user_id, count=args.count),
            "search": lambda: lk.prepare_search_videos(args.keyword, count=args.count),
            "comments": lambda: lk.prepare_comments(args.aweme_id, count=args.count),
            "feed": lambda: lk.prepare_feed(),
        }
        req = prep_map[args.cmd]()
        if args.dry_run:
            out = {k: (v.decode("utf-8", errors="replace") if isinstance(v, bytes) else v) for k, v in req.items()}
        else:
            out = lk._execute(req)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
