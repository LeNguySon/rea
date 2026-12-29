from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import inspect
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from .api_catalog import (
    AppealReasonType,
    TikTokCreatorMonetizationSuite,
    VideoPrivacy,
)
from .feature_suites import (
    PayoutWalletAuditReport,
    TikTokAudioNotificationAndHealthSuite,
    parse_m10n_center_payload,
    parse_studio_user_payload,
)

if TYPE_CHECKING:
    from .sdk import TikTokSDK

_APPEAL_REASON_MAP: dict[int, AppealReasonType] = {
    1: AppealReasonType.ORIGINAL_CREATION,
    2: AppealReasonType.LICENSED_PERMIT,
    3: AppealReasonType.FAIR_USE,
}

_PRIVACY_MAP: dict[str, VideoPrivacy] = {
    "0": VideoPrivacy.PUBLIC,
    "public": VideoPrivacy.PUBLIC,
    "1": VideoPrivacy.PRIVATE,
    "private": VideoPrivacy.PRIVATE,
    "2": VideoPrivacy.FRIENDS,
    "friends": VideoPrivacy.FRIENDS,
}


def _extract_api_error_msg(resp: Any, data: dict[str, Any]) -> str:
    hdrs = getattr(resp, "headers", None) or {}
    ctype = ""
    if isinstance(hdrs, dict):
        ctype = str(next((v for k, v in hdrs.items() if str(k).lower() == "content-type"), "") or "").lower()
    raw_body = getattr(resp, "body", b"")
    text_prefix = ""
    if isinstance(raw_body, (bytes, bytearray)) and raw_body:
        text_prefix = raw_body[:256].decode("utf-8", errors="ignore").lstrip().lower()
    elif isinstance(getattr(resp, "text", None), str):
        text_prefix = str(resp.text)[:256].lstrip().lower()
    if "text/html" in ctype or text_prefix.startswith("<!doctype") or text_prefix.startswith("<html"):
        return "HTML checkpoint/WAF response"
    if getattr(resp, "status_code", 0) not in (0, 200, 201):
        return str(data.get("status_msg") or getattr(resp, "error", "") or f"HTTP {resp.status_code}")
    st_code = data.get("status_code")
    if isinstance(st_code, int) and not isinstance(st_code, bool) and st_code != 0:
        return str(data.get("status_msg") or data.get("message") or f"TikTok status_code={st_code}")
    err_code = data.get("error_code")
    if isinstance(err_code, int) and not isinstance(err_code, bool) and err_code != 0:
        return str(data.get("description") or data.get("status_msg") or data.get("message") or f"TikTok error_code={err_code}")
    st_camel = data.get("statusCode")
    if isinstance(st_camel, int) and not isinstance(st_camel, bool) and st_camel != 0:
        return str(data.get("statusMsg") or data.get("message") or f"TikTok statusCode={st_camel}")
    base_resp = data.get("BaseResp")
    if isinstance(base_resp, dict):
        br_code = base_resp.get("StatusCode")
        if isinstance(br_code, int) and not isinstance(br_code, bool) and br_code != 0:
            return str(base_resp.get("StatusMessage") or f"TikTok BaseResp.StatusCode={br_code}")
    if str(data.get("message") or "").strip().lower() == "error":
        nested = data.get("data") if isinstance(data.get("data"), dict) else {}
        return str(nested.get("description") or data.get("status_msg") or "TikTok API error")
    return ""


def _safe_catalog_dict(
    sdk: TikTokSDK,
    endpoint_name: str,
    *,
    params: dict[str, Any] | None = None,
    payload: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str]:
    try:
        resp = sdk.call_catalog(endpoint_name, params=params, payload=payload)
        data = resp.json_data if isinstance(resp.json_data, dict) else {}
        err = _extract_api_error_msg(resp, data)
        if err:
            return data, err
        if not data:
            return {}, f"TikTok trả về phản hồi rỗng ({endpoint_name})"
        return data, ""
    except Exception as exc:
        return {}, str(exc)


def _parse_flexible_ts(raw: Any) -> int:
    if isinstance(raw, bool) or raw is None or raw == "":
        return 0
    if isinstance(raw, (int, float)):
        return int(raw)
    text = str(raw).strip()
    if not text:
        return 0
    try:
        return int(float(text))
    except ValueError:
        pass
    for fmt in ("%m/%d/%Y %I:%M %p", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return int(datetime.strptime(text, fmt).replace(tzinfo=timezone.utc).timestamp())
        except ValueError:
            continue
    return 0


def _day_epoch_and_label(raw_time: Any) -> tuple[int, str]:
    if isinstance(raw_time, bool) or raw_time is None:
        return 0, ""
    try:
        num = float(raw_time)
    except (TypeError, ValueError):
        return 0, ""
    if num <= 0:
        return 0, ""
    ts = int(num // 1000) if num > 1e11 else int(num)
    day_epoch = ts - (ts % 86400)
    try:
        label = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%d/%m")
    except (OSError, OverflowError, ValueError):
        label = ""
    return day_epoch, label


def _money_to_cents(money_obj: Any) -> int:
    if isinstance(money_obj, dict):
        try:
            units = float(money_obj.get("units", 0) or 0)
            nanos = float(money_obj.get("nanos", 0) or 0)
            return int(round((units + nanos / 1_000_000_000.0) * 100.0))
        except (TypeError, ValueError):
            return 0
    if isinstance(money_obj, (int, float)) and not isinstance(money_obj, bool):
        return int(round(float(money_obj) * 100.0))
    if isinstance(money_obj, str):
        try:
            return int(round(float(money_obj.strip()) * 100.0))
        except ValueError:
            return 0
    return 0


def _safe_int(raw: Any) -> int:
    if isinstance(raw, bool) or raw is None or raw == "":
        return 0
    try:
        return int(float(raw))
    except (TypeError, ValueError):
        return 0


def _first_int(sources: tuple[dict[str, Any], ...], *keys: str) -> int:
    for src in sources:
        if not isinstance(src, dict):
            continue
        for key in keys:
            if key in src and src[key] not in (None, ""):
                return _safe_int(src[key])
    return 0


def _last_point_value(points: Any) -> int:
    if not isinstance(points, list) or not points:
        return 0
    last = points[-1]
    if isinstance(last, dict):
        try:
            return int(float(last.get("value", 0) or 0))
        except (TypeError, ValueError):
            return 0
    return 0


def _sum_points_value(points: Any) -> int:
    if not isinstance(points, list):
        return 0
    total = 0
    for item in points:
        if isinstance(item, dict):
            try:
                total += int(float(item.get("value", 0) or 0))
            except (TypeError, ValueError):
                pass
    return total


def _stats_inner_workers(explicit: int | None = None) -> int:
    if explicit is not None:
        return max(1, min(3, int(explicit)))
    raw = str(os.environ.get("TUP_STATS_INNER_WORKERS") or "").strip()
    if raw:
        try:
            return max(1, min(3, int(raw)))
        except ValueError:
            pass
    return 3


def classify_creator_errors(errors: list[str], *, any_available: bool) -> dict[str, bool]:
    joined = " | ".join(str(e or "").strip().lower() for e in errors if str(e or "").strip())
    session_expired = any(
        tok in joined
        for tok in (
            "status_code=8",
            "status_code=9",
            "status_code=2483",
            "not logged in",
            "user not login",
            "login required",
            "login expired",
            "session expired",
            "cookie expired",
            "invalid session",
            "account_logged_out",
            "http 401",
        )
    )
    rate_limited = any(
        tok in joined
        for tok in (
            "http 429",
            "rate limit",
            "rate_limit",
            "too many requests",
            "status_code=100004",
            "frequency limit",
        )
    )
    captcha_required = any(
        tok in joined
        for tok in (
            "captcha",
            "bdturing",
            "verify_center",
            "slider",
            "puzzle",
            "status_code=1105",
        )
    )
    waf_blocked = any(
        tok in joined
        for tok in (
            "html checkpoint",
            "waf",
            "cloudflare",
            "access denied",
        )
    ) or (
        "http 403" in joined
        and any(sub in joined for sub in ("html", "checkpoint", "waf", "verify"))
    )
    transient_infra = any(
        tok in joined
        for tok in (
            "http 530",
            "http 502",
            "http 503",
            "http 504",
            "http 500",
            "timeout",
            "timed out",
            "connection",
            "reset by peer",
            "eof",
            "cloud signing",
            "sign-envelope",
            "sign server",
            "unidbg",
            "temporary",
        )
    )
    transient_error = (
        (not any_available)
        and (not session_expired)
        and (not captcha_required)
        and (waf_blocked or rate_limited or transient_infra)
    )
    return {
        "session_expired": session_expired,
        "rate_limited": rate_limited,
        "waf_blocked": waf_blocked,
        "captcha_required": captcha_required,
        "transient_error": transient_error,
    }


def _accepts_kwarg(fn: Any, kw_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == kw_name:
            return True
    return False


def _fetch_overview_pair(
    sdk: TikTokSDK,
    *,
    tz_offset: int,
    mobile_only: bool | None = None,
) -> tuple[dict[str, Any], str]:
    try:
        fn = sdk.studio_analytics_suite.fetch_studio_overview_insights
        extra: dict[str, Any] = {"mobile_only": mobile_only} if (mobile_only is not None and _accepts_kwarg(fn, "mobile_only")) else {}
        ov = fn(
            date_range="DATA_DATE_RANGE_28D",
            tz_offset=tz_offset,
            **extra,
        )
        ov_merged: dict[str, Any] = dict(ov) if isinstance(ov, dict) else {}
        if not (ov_merged.get("vv_history") or ov_merged.get("view_history")) or not ov_merged.get("optimal_posting_hours"):
            try:
                ov7 = fn(
                    date_range="DATA_DATE_RANGE_7D",
                    tz_offset=tz_offset,
                    **extra,
                )
                if isinstance(ov7, dict):
                    for k in ("vv_history", "view_history", "optimal_hour", "optimal_posting_hours", "traffic_sources", "retention_stats", "for_you_pct"):
                        if not ov_merged.get(k) and ov7.get(k) is not None:
                            ov_merged[k] = ov7[k]
                    ov_merged["views_month"] = max(
                        _safe_int(ov_merged.get("views_month")),
                        _safe_int(ov7.get("views_month")),
                    )
            except Exception:
                pass
        return ov_merged, ""
    except Exception as exc:
        return {}, str(exc)


def _fetch_audience_safe(sdk: TikTokSDK, *, tz_offset: int, mobile_only: bool | None = None) -> dict[str, Any]:
    try:
        fn = sdk.studio_analytics_suite.fetch_audience_intelligence
        extra: dict[str, Any] = {"mobile_only": mobile_only} if (mobile_only is not None and _accepts_kwarg(fn, "mobile_only")) else {}
        aud = fn(tz_offset=tz_offset, **extra)
        return aud if isinstance(aud, dict) else {}
    except Exception:
        return {}


def _fetch_hash_count_safe(sdk: TikTokSDK) -> dict[str, Any]:
    try:
        hc = sdk.studio_analytics_suite.fetch_studio_hash_count()
        return hc if isinstance(hc, dict) else {}
    except Exception:
        return {}


def _fetch_publish_settings_safe(sdk: TikTokSDK) -> dict[str, Any]:
    try:
        ps = sdk.studio_analytics_suite.fetch_publish_settings()
        return ps if isinstance(ps, dict) else {}
    except Exception:
        return {}


def _parse_float_opt(raw: Any) -> float | None:
    if isinstance(raw, bool) or raw is None or raw == "":
        return None
    if isinstance(raw, dict):
        if "amount" in raw:
            return _parse_float_opt(raw.get("amount"))
        if "units" in raw or "nanos" in raw:
            try:
                units = float(raw.get("units", 0) or 0)
                nanos = float(raw.get("nanos", 0) or 0)
                return units + nanos / 1_000_000_000.0
            except (TypeError, ValueError):
                return None
        return None
    try:
        return float(str(raw).strip())
    except (TypeError, ValueError):
        return None


MAX_VIOLATION_DETAIL_FETCHES = 8


def _extract_iso2_country_from_user(user_obj: dict[str, Any]) -> str:
    if not isinstance(user_obj, dict):
        return ""
    for key in ("region", "account_region", "iso_country_code"):
        val = str(user_obj.get(key) or "").strip().upper()
        if len(val) == 2 and val.isalpha() and val.isascii():
            return val
    return ""


def _parse_strict_bool_opt(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    return None


def _extract_mobile_wallet_payout_and_kyc(
    *sources: dict[str, Any],
) -> tuple[str, str, str]:
    paypal_status = "UNKNOWN"
    paypal_vi = "Chưa rõ"
    state_kyc = "UNKNOWN"

    for src in sources:
        if not isinstance(src, dict):
            continue
        if paypal_status == "UNKNOWN":
            raw_pp = str(src.get("paypal_status") or src.get("payout_status") or "").strip().upper()
            if raw_pp in ("BOUND", "UNBOUND", "PENDING", "DISABLED"):
                paypal_status = raw_pp
                paypal_vi = "Đã liên kết" if raw_pp == "BOUND" else ("Chưa liên kết" if raw_pp == "UNBOUND" else raw_pp)
            else:
                flag_vals = [
                    _parse_strict_bool_opt(src.get(k))
                    for k in ("has_bound_pi", "pi_bound", "payment_instrument_bound")
                    if k in src
                ]
                ppl_acc = str(src.get("ppl_account") or "").strip()
                has_ppl_acc = bool(ppl_acc) and ppl_acc.lower() not in ("false", "0", "none", "null")
                has_pi_list = isinstance(src.get("payment_instruments"), list) and len(src["payment_instruments"]) > 0
                if True in flag_vals or has_ppl_acc or has_pi_list:
                    paypal_status = "BOUND"
                    paypal_vi = "Đã liên kết"
                elif flag_vals and all(v is False for v in flag_vals):
                    paypal_status = "UNBOUND"
                    paypal_vi = "Chưa liên kết"

        if state_kyc == "UNKNOWN":
            raw_kyc = str(src.get("kyc_status") or src.get("state_kyc") or src.get("kyc_state") or "").strip().upper()
            if raw_kyc and raw_kyc != "UNKNOWN":
                state_kyc = raw_kyc
            elif "is_kyc_passed" in src:
                kyc_bool = _parse_strict_bool_opt(src.get("is_kyc_passed"))
                if kyc_bool is not None:
                    state_kyc = "VERIFIED" if kyc_bool else "UNVERIFIED"

    return paypal_status, paypal_vi, state_kyc


def _fetch_mobile_wallet_status(
    sdk: TikTokSDK,
) -> tuple[PayoutWalletAuditReport | None, dict[str, tuple[dict[str, Any], str]], str, list[str]]:
    tot_json, tot_err = _safe_catalog_dict(sdk, "mobile_wallet_total_balance")
    asset_json, asset_err = _safe_catalog_dict(sdk, "wallet_gateway_home_asset", payload={})
    val_json, val_err = _safe_catalog_dict(sdk, "wallet_gateway_home_valuable", payload={})
    abs_json, abs_err = _safe_catalog_dict(sdk, "wallet_abs_status")

    raw_cache = {
        "wallet_asset": (asset_json, asset_err),
        "wallet_valuable": (val_json, val_err),
        "wallet_abs": (abs_json, abs_err),
    }
    wallet_errors = [e for e in (tot_err, asset_err, val_err, abs_err) if e]

    tot_data = tot_json.get("data") if isinstance(tot_json.get("data"), dict) else tot_json
    asset_data = asset_json.get("data") if isinstance(asset_json.get("data"), dict) else asset_json
    val_data = val_json.get("data") if isinstance(val_json.get("data"), dict) else val_json
    abs_data = abs_json.get("data") if isinstance(abs_json.get("data"), dict) else abs_json

    balance_val: float | None = None
    if not tot_err and isinstance(tot_data, dict):
        for key in ("total_balance", "balance", "available_balance", "cash_balance", "money"):
            if key in tot_data:
                balance_val = _parse_float_opt(tot_data.get(key))
                if balance_val is not None:
                    break

    assets_obj = asset_data.get("assets") if isinstance(asset_data.get("assets"), dict) else {}
    cash_wrap = assets_obj.get("cash_assets") if isinstance(assets_obj.get("cash_assets"), dict) else {}
    est_wrap = cash_wrap.get("estimated_amount") if isinstance(cash_wrap.get("estimated_amount"), dict) else {}
    est_amt = est_wrap.get("amount") if isinstance(est_wrap.get("amount"), dict) else {}
    if balance_val is None and not asset_err and isinstance(est_amt, dict) and "amount" in est_amt:
        balance_val = _parse_float_opt(est_amt.get("amount"))
    if balance_val is None and not asset_err and isinstance(asset_data, dict):
        for key in ("balance", "cash_balance", "total_balance"):
            if key in asset_data:
                balance_val = _parse_float_opt(asset_data.get(key))
                if balance_val is not None:
                    break

    resolved_curr = ""
    if not asset_err or not tot_err or not abs_err:
        resolved_curr = str(
            (tot_data.get("currency") if not tot_err else "")
            or (tot_data.get("currency_code") if not tot_err else "")
            or (est_amt.get("currency_code") if not asset_err else "")
            or (asset_data.get("currency") if not asset_err else "")
            or (abs_data.get("currency") if not abs_err else "")
            or ""
        ).strip().upper()

    is_abs_on = bool(abs_data.get("is_abs_on")) if not abs_err else False
    is_eligible = (
        bool(abs_data.get("is_eligible") or abs_data.get("is_abs_user") or abs_data.get("eligible") or abs_data.get("enable"))
        if not abs_err
        else False
    )
    abs_status = ""
    if not abs_err and abs_data:
        abs_status = str(
            abs_data.get("abs_status")
            or abs_data.get("status")
            or ("active" if is_abs_on else ("eligible" if is_eligible else ("ineligible" if "is_eligible" in abs_data else "")))
        ).strip()

    if balance_val is None:
        return None, raw_cache, abs_status, wallet_errors

    eff_curr = resolved_curr or "USD"
    pp_status, pp_vi, kyc_st = _extract_mobile_wallet_payout_and_kyc(
        val_data if not val_err and isinstance(val_data, dict) else {},
        tot_data if not tot_err and isinstance(tot_data, dict) else {},
        asset_data if not asset_err and isinstance(asset_data, dict) else {},
    )
    report = PayoutWalletAuditReport(
        paypal_status=pp_status,
        paypal_status_vi=pp_vi,
        currency=eff_curr,
        balance=balance_val,
        balance_currency=eff_curr,
        state_kyc=kyc_st,
        raw_mywallet_v1=tot_data if isinstance(tot_data, dict) else {},
        raw_mywallet_v2=asset_data if isinstance(asset_data, dict) else {},
    )
    return report, raw_cache, abs_status, wallet_errors


def _fetch_wallet_with_cache(
    sdk: TikTokSDK,
    *,
    mobile_only: bool,
) -> tuple[Any, dict[str, tuple[dict[str, Any], str]], str, list[str]]:
    if mobile_only:
        return _fetch_mobile_wallet_status(sdk)
    try:
        rep = sdk.payout_wallet_suite.fetch_payout_wallet_status(include_pipo_details=False)
        return rep, {}, "", []
    except Exception as exc:
        return None, {}, "", [str(exc)]


def _fetch_wallet_raw_safe(sdk: TikTokSDK) -> Any:
    rep, _, _, _ = _fetch_wallet_with_cache(sdk, mobile_only=_is_mobile_only_mode())
    return rep


def _is_mobile_only_mode() -> bool:
    from .remote_mobile_signer import is_cloud_mobile_signing_enabled, is_remote_sign_only

    return bool(is_cloud_mobile_signing_enabled() or is_remote_sign_only())


def build_full_creator_stats(
    sdk: TikTokSDK,
    *,
    profile_id: int = 0,
    account_id: str = "",
    tz_offset: int = 0,
    include_videos: bool = False,
    videos_size: int = 50,
    include_privacy_inbox: bool = False,
    include_notices: bool = False,
    max_workers: int | None = None,
) -> dict[str, Any]:
    cookies = sdk.client.export_cookies()
    eff_account = account_id or str(cookies.get("uid_tt") or sdk.device_id or "")
    mobile_only = _is_mobile_only_mode()
    inner_workers = _stats_inner_workers(max_workers)

    analytics_data: dict[str, Any] = {
        "available": True,
        "has_profile_counts": False,
        "has_overview_views": False,
        "account_country": str(sdk.profile.region or "US").upper(),
        "followers": 0,
        "views_30d": 0,
        "total_views": 0,
        "likes_30d": 0,
        "total_videos": 0,
        "total_likes": 0,
        "latest_video_id": "",
        "daily_views": [],
        "optimal_hour": None,
        "optimal_posting_hours": {},
        "retention_stats": {},
        "traffic_sources": {},
        "audience_intelligence": {},
        "publish_settings": {},
    }

    with ThreadPoolExecutor(max_workers=inner_workers) as pool:
        fut_ov = pool.submit(_fetch_overview_pair, sdk, tz_offset=tz_offset, mobile_only=mobile_only)
        fut_aud = pool.submit(_fetch_audience_safe, sdk, tz_offset=tz_offset, mobile_only=mobile_only)
        fut_hc = pool.submit(_fetch_hash_count_safe, sdk) if not mobile_only else None
        fut_ps = pool.submit(_fetch_publish_settings_safe, sdk) if not mobile_only else None
        fut_studio = pool.submit(_safe_catalog_dict, sdk, "studio_web_user") if not mobile_only else None
        fut_prof = pool.submit(_safe_catalog_dict, sdk, "user_profile_self_v1" if mobile_only else "user_profile_self")
        fut_wallet = pool.submit(_fetch_wallet_with_cache, sdk, mobile_only=mobile_only)
        fut_health = pool.submit(fetch_violations_and_health, sdk, account_id=eff_account, max_workers=1)

        ov_merged, ov_err = fut_ov.result()
        aud = fut_aud.result()
        hc = fut_hc.result() if fut_hc is not None else {}
        ps = fut_ps.result() if fut_ps is not None else {}
        studio_user_json, studio_err = fut_studio.result() if fut_studio is not None else ({}, "")
        prof_json, prof_err = fut_prof.result()
        if mobile_only and (prof_err or not isinstance(prof_json.get("user"), dict)):
            fb_prof, fb_err = _safe_catalog_dict(sdk, "user_profile_self")
            if isinstance(fb_prof.get("user"), dict):
                prof_json, prof_err = fb_prof, fb_err
        wallet_obj, wallet_raw_cache, wallet_abs_status, wallet_errors = fut_wallet.result()
        health_rep = fut_health.result()

        resolved_country = analytics_data["account_country"]
        user_country_pre = _extract_iso2_country_from_user(
            prof_json.get("user") if isinstance(prof_json.get("user"), dict) else {}
        )
        if user_country_pre:
            resolved_country = user_country_pre
        studio_meta_pre = parse_studio_user_payload(studio_user_json)
        if studio_meta_pre.get("account_country"):
            resolved_country = str(studio_meta_pre["account_country"]).upper()

        m10n_region_params = {"region": resolved_country}
        m10n_prefix = "mobile_m10n_" if mobile_only else "creator_m10n_"
        fut_bal = pool.submit(_safe_catalog_dict, sdk, f"{m10n_prefix}balance_details", params=m10n_region_params)
        fut_rew = pool.submit(_safe_catalog_dict, sdk, f"{m10n_prefix}reward_analytics", params=m10n_region_params)
        fut_prog = pool.submit(_safe_catalog_dict, sdk, f"{m10n_prefix}all_programs", params=m10n_region_params)
        fut_set = pool.submit(_safe_catalog_dict, sdk, f"{m10n_prefix}settings", params=m10n_region_params)

        bal_json, bal_err = fut_bal.result()
        rew_json, rew_err = fut_rew.result()
        all_prog_json, prog_err = fut_prog.result()
        settings_json, set_err = fut_set.result()

    if ov_err:
        analytics_data["error"] = ov_err
    if ov_merged:
        vv = ov_merged.get("vv_history") or ov_merged.get("view_history") or []
        likes = ov_merged.get("like_history") or []
        fols = ov_merged.get("follower_num_history") or ov_merged.get("follower_history") or []
        analytics_data["followers"] = _last_point_value(fols)
        analytics_data["views_30d"] = max(
            _sum_points_value(vv),
            _safe_int(ov_merged.get("views_month") or ov_merged.get("total_views") or ov_merged.get("total_vv")),
        )
        analytics_data["likes_30d"] = _sum_points_value(likes)
        analytics_data["daily_views"] = []
        for p in vv:
            if not isinstance(p, dict):
                continue
            msg_meta = p.get("message") if isinstance(p.get("message"), dict) else {}
            day_epoch, date_label = _day_epoch_and_label(
                p.get("date") or p.get("time") or p.get("timestamp") or msg_meta.get("timestamp")
            )
            analytics_data["daily_views"].append(
                {
                    "day_epoch": day_epoch,
                    "date_label": date_label,
                    "value": int(float(p.get("value", 0) or 0)),
                }
            )
        if ov_merged.get("optimal_hour") is not None:
            analytics_data["optimal_hour"] = _safe_int(ov_merged.get("optimal_hour"))
        if isinstance(ov_merged.get("optimal_posting_hours"), dict):
            analytics_data["optimal_posting_hours"] = ov_merged["optimal_posting_hours"]
        if isinstance(ov_merged.get("retention_stats"), dict):
            analytics_data["retention_stats"] = ov_merged["retention_stats"]
        if isinstance(ov_merged.get("traffic_sources"), dict):
            analytics_data["traffic_sources"] = ov_merged["traffic_sources"]

    if aud:
        analytics_data["audience_intelligence"] = aud
        opt_hours = aud.get("optimal_hours") if isinstance(aud.get("optimal_hours"), dict) else {}
        if not analytics_data["optimal_posting_hours"] and opt_hours:
            analytics_data["optimal_posting_hours"] = opt_hours
        if analytics_data["optimal_hour"] is None and opt_hours.get("peak_hour") is not None:
            analytics_data["optimal_hour"] = _safe_int(opt_hours.get("peak_hour"))

    if hc:
        analytics_data["total_videos"] = int(hc.get("total_videos", 0))
        analytics_data["total_likes"] = int(hc.get("total_likes", 0))

    if ps:
        analytics_data["publish_settings"] = ps

    studio_meta = parse_studio_user_payload(studio_user_json)
    if studio_meta.get("account_country"):
        analytics_data["account_country"] = str(studio_meta["account_country"]).upper()

    user_obj = prof_json.get("user") if isinstance(prof_json.get("user"), dict) else {}
    if user_obj:
        user_country = _extract_iso2_country_from_user(user_obj)
        if user_country and not studio_meta.get("account_country"):
            analytics_data["account_country"] = user_country
        analytics_data["followers"] = int(user_obj.get("follower_count") or analytics_data["followers"] or 0)
        analytics_data["total_likes"] = int(user_obj.get("total_favorited") or analytics_data["total_likes"] or 0)
        analytics_data["total_videos"] = int(user_obj.get("aweme_count") or analytics_data["total_videos"] or 0)
        analytics_data["total_views"] = int(
            user_obj.get("total_views") or user_obj.get("play_count") or analytics_data["views_30d"] or 0
        )
        analytics_data["nickname"] = str(user_obj.get("nickname") or studio_meta.get("nickname") or "")
        analytics_data["unique_id"] = str(user_obj.get("unique_id") or "")
    else:
        if studio_meta.get("nickname"):
            analytics_data["nickname"] = str(studio_meta["nickname"])
        analytics_data["total_views"] = int(analytics_data.get("views_30d") or 0)

    has_overview_views = not bool(ov_err) and bool(ov_merged)
    has_profile_counts = (not bool(prof_err) and bool(user_obj)) or bool(hc)
    has_studio_meta = (not mobile_only) and (not bool(studio_err)) and bool(studio_meta)
    analytics_available = has_overview_views or has_profile_counts or has_studio_meta
    analytics_data["available"] = analytics_available
    analytics_data["has_profile_counts"] = has_profile_counts
    analytics_data["has_overview_views"] = has_overview_views
    if not analytics_available:
        analytics_data["error"] = ov_err or prof_err or studio_err or "analytics endpoints unavailable"

    m10n_region_params = {"region": analytics_data["account_country"]}
    if not mobile_only:
        m10n_results = {
            "balance_details": [bal_json, bal_err],
            "reward_analytics": [rew_json, rew_err],
            "all_programs": [all_prog_json, prog_err],
            "settings": [settings_json, set_err],
        }
        for ep_key, pair in m10n_results.items():
            if pair[1]:
                fb_json, fb_err = _safe_catalog_dict(sdk, f"mobile_m10n_{ep_key}", params=m10n_region_params)
                if not fb_err or fb_json:
                    pair[0], pair[1] = fb_json, fb_err
        bal_json, bal_err = m10n_results["balance_details"]
        rew_json, rew_err = m10n_results["reward_analytics"]
        all_prog_json, prog_err = m10n_results["all_programs"]
        settings_json, set_err = m10n_results["settings"]

    rew_parsed = parse_m10n_center_payload("reward_analytics", rew_json)
    settings_parsed = parse_m10n_center_payload("settings", settings_json)

    merged_m10n = {**bal_json, **rew_json}
    dash = TikTokCreatorMonetizationSuite.parse_earnings_dashboard(merged_m10n)
    base_cents = _money_to_cents(bal_json.get("other_income_balance"))
    extra_cents = _money_to_cents(bal_json.get("tt_shop_balance"))
    earned_cents = int(round(dash.recent_30d_earnings_usd * 100.0))
    if earned_cents == 0 and isinstance(rew_parsed.get("money_earned"), (int, float)):
        earned_cents = int(round(float(rew_parsed["money_earned"]) * 100.0))
    balance_cents = int(round(dash.total_balance_usd * 100.0))
    if balance_cents == 0 and (base_cents or extra_cents):
        balance_cents = base_cents + extra_cents
    rpm_micros = int(round(dash.avg_rpm_usd * 1_000_000))
    if rpm_micros == 0 and isinstance(rew_parsed.get("rpm"), (int, float)):
        rpm_micros = int(round(float(rew_parsed["rpm"]) * 1_000_000))

    total_income_raw = rew_parsed.get("total_income")
    lifetime_earned_cents = (
        int(round(float(total_income_raw) * 100.0)) if isinstance(total_income_raw, (int, float)) else 0
    )

    daily_earnings: list[dict[str, Any]] = []
    for item in dash.video_earnings_breakdown:
        if not isinstance(item, dict):
            continue
        day_epoch, date_label = _day_epoch_and_label(item.get("time") or item.get("date"))
        cents = _money_to_cents(item.get("money") if "money" in item else item.get("amount"))
        daily_earnings.append(
            {
                "day_epoch": day_epoch,
                "date_label": date_label or str(item.get("date_label") or ""),
                "earned_cents": cents,
                "qualified_views": int(item.get("qualified_views", 0) or 0),
                "rpm_micros": int(round(float(item.get("rpm_usd", 0.0) or 0.0) * 1_000_000)),
                "source_kind": str(item.get("source_kind") or "crp"),
            }
        )

    wallet_status: dict[str, Any] = {
        "paypal_status": "UNKNOWN",
        "kyc_status": "UNKNOWN",
        "currency": "USD",
    }
    if wallet_obj is not None:
        resolved_currency = (
            wallet_obj.balance_currency
            or str(rew_parsed.get("currency") or settings_parsed.get("currency") or "")
            or wallet_obj.currency
            or "USD"
        )
        wallet_status = {
            "paypal_status": wallet_obj.paypal_status,
            "paypal_status_vi": wallet_obj.paypal_status_vi,
            "kyc_status": wallet_obj.state_kyc,
            "currency": resolved_currency,
            "minimum_pay": wallet_obj.minimum_pay,
        }
        if balance_cents == 0 and (wallet_obj.balance or 0) > 0:
            balance_cents = int(round(float(wallet_obj.balance) * 100.0))
    else:
        fallback_curr = str(rew_parsed.get("currency") or settings_parsed.get("currency") or "").strip()
        if fallback_curr:
            wallet_status["currency"] = fallback_curr

    progs = TikTokCreatorMonetizationSuite.parse_m10n_all_programs(all_prog_json)
    crp = progs.crp_program
    reapply_date = str(settings_parsed.get("date_reapply") or "")
    followers_now = int(analytics_data["followers"])
    views_30d_now = int(analytics_data["views_30d"])
    analytics_data["followers"] = followers_now
    analytics_data["views_30d"] = views_30d_now
    analytics_data["total_views"] = max(int(analytics_data.get("total_views") or 0), views_30d_now)
    remaining_cool_off_days = _days_until_iso_date(reapply_date)
    is_cool_off_passed = remaining_cool_off_days == 0
    active_strikes = int(health_rep["strike_count"])
    can_reapply = bool(
        (crp is not None and crp.status_group == "eligible")
        or (
            is_cool_off_passed
            and followers_now >= 10_000
            and views_30d_now >= 100_000
            and active_strikes < 3
        )
    )

    rewards_status = "not_eligible"
    if progs.crp_program is not None:
        rewards_status = progs.crp_program.status_group
    elif balance_cents > 0 or earned_cents > 0:
        rewards_status = "active"
    elif followers_now >= 10_000 and views_30d_now >= 100_000 and health_rep["strike_count"] < 3:
        rewards_status = "eligible"

    m10n_has_data = bool(
        daily_earnings
        or balance_cents > 0
        or earned_cents > 0
        or progs.crp_program is not None
        or progs.active_programs
        or progs.eligible_programs
        or progs.ineligible_programs
        or wallet_obj is not None
    )
    has_balance = (not bool(bal_err) and bool(bal_json)) or (wallet_obj is not None)
    has_earnings = not bool(rew_err) and bool(rew_json)
    has_programs = not bool(prog_err) and bool(all_prog_json)
    has_settings = not bool(set_err) and bool(settings_json)
    monetization_available = has_balance or has_earnings or has_programs or has_settings or m10n_has_data
    m10n_msg = (
        ""
        if (monetization_available and not bal_err and not rew_err)
        else (bal_err or rew_err or prog_err or set_err)
    )
    monetization_data: dict[str, Any] = {
        "available": monetization_available,
        "has_balance": has_balance,
        "has_earnings": has_earnings,
        "message": m10n_msg,
        "account_country": analytics_data["account_country"],
        "earned_cents": earned_cents,
        "lifetime_earned_cents": max(lifetime_earned_cents, 0),
        "balance_cents": balance_cents,
        "base_reward_cents": base_cents,
        "extra_reward_cents": extra_cents,
        "rpm_micros": rpm_micros,
        "qualified_views": dash.qualified_views,
        "currency": wallet_status["currency"],
        "paypal_status": wallet_status["paypal_status"],
        "kyc_status": wallet_status["kyc_status"],
        "wallet_abs_status": wallet_abs_status,
        "rewards_status": rewards_status,
        "daily_earnings": daily_earnings,
        "programs": {
            "active": [
                {
                    "name": p.name,
                    "status_group": p.status_group,
                    "requirements_met": p.requirements_met,
                    "total_requirements": p.total_requirements,
                    "restricted": p.is_access_restricted,
                }
                for p in progs.active_programs
            ],
            "eligible": [
                {
                    "name": p.name,
                    "status_group": p.status_group,
                    "requirements_met": p.requirements_met,
                    "total_requirements": p.total_requirements,
                    "restricted": p.is_access_restricted,
                }
                for p in progs.eligible_programs
            ],
            "ineligible": [
                {
                    "name": p.name,
                    "status_group": p.status_group,
                    "requirements_met": p.requirements_met,
                    "total_requirements": p.total_requirements,
                    "restricted": p.is_access_restricted,
                }
                for p in progs.ineligible_programs
            ],
        },
        "eligibility": {
            "followers": followers_now,
            "followers_required": 10_000,
            "views_30d": views_30d_now,
            "views_30d_required": 100_000,
            "active_strikes": active_strikes,
            "is_cool_off_passed": is_cool_off_passed,
            "remaining_cool_off_days": remaining_cool_off_days,
            "can_reapply": can_reapply,
            "reapply_available_date": reapply_date,
        },
    }

    any_section_ok = bool(analytics_available or monetization_available or health_rep.get("available"))
    all_errors = [
        str(e)
        for e in (
            ov_err,
            prof_err,
            studio_err,
            bal_err,
            rew_err,
            prog_err,
            set_err,
            health_rep.get("message") or "",
            *wallet_errors,
        )
        if str(e or "").strip()
    ]
    out_payload: dict[str, Any] = {
        "profile_id": int(profile_id),
        "account_id": eff_account,
        "analytics": analytics_data,
        "monetization": monetization_data,
        "health": health_rep,
    }
    if include_videos:
        v_sub = fetch_remote_creator_videos(
            sdk,
            cursor=0,
            size=max(1, min(100, int(videos_size or 50))),
            preloaded_health=health_rep,
            max_workers=inner_workers,
        )
        out_payload["videos"] = v_sub
        if v_sub.get("available"):
            any_section_ok = True
        if v_sub.get("message"):
            all_errors.append(str(v_sub["message"]))
    if include_privacy_inbox:
        p_sub = fetch_account_privacy_inbox(
            sdk,
            preloaded_wallet=wallet_raw_cache,
            max_workers=inner_workers,
        )
        out_payload["privacy_inbox"] = p_sub
        if p_sub.get("available"):
            any_section_ok = True
        if p_sub.get("message"):
            all_errors.append(str(p_sub["message"]))
    if include_notices:
        n_sub = fetch_creator_notices(sdk)
        out_payload["notices"] = n_sub
        if n_sub.get("available"):
            any_section_ok = True
        if n_sub.get("message"):
            all_errors.append(str(n_sub["message"]))
    out_payload.update(classify_creator_errors(all_errors, any_available=any_section_ok))
    return out_payload


def _fetch_mobile_creator_videos_raw(
    sdk: TikTokSDK,
    *,
    cursor: int = 0,
    priv_cursor: int | None = None,
    pub_has_more: bool = True,
    priv_has_more: bool = True,
    size: int = 50,
    max_workers: int | None = None,
) -> dict[str, Any]:
    count_str = str(max(1, min(50, int(size))))
    cur_str = str(max(0, int(cursor)))
    eff_priv_cursor = max(0, int(cursor if priv_cursor is None else priv_cursor))
    priv_cur_str = str(eff_priv_cursor)
    pub_params = {"max_cursor": cur_str, "count": count_str, "source": "0", "filter_private": "1", "sov_client_enable": "1"}
    priv_params = {"max_cursor": priv_cur_str, "count": count_str, "sov_client_enable": "1"}
    workers = min(_stats_inner_workers(max_workers), 2)

    pub_json: dict[str, Any] = {}
    pub_err = ""
    priv_json: dict[str, Any] = {}
    priv_err = ""

    if pub_has_more and priv_has_more:
        if workers <= 1:
            pub_json, pub_err = _safe_catalog_dict(sdk, "user_posts", params=pub_params)
            priv_json, priv_err = _safe_catalog_dict(sdk, "user_private_posts", params=priv_params)
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                fut_pub = pool.submit(_safe_catalog_dict, sdk, "user_posts", params=pub_params)
                fut_priv = pool.submit(_safe_catalog_dict, sdk, "user_private_posts", params=priv_params)
                pub_json, pub_err = fut_pub.result()
                priv_json, priv_err = fut_priv.result()
    elif pub_has_more:
        pub_json, pub_err = _safe_catalog_dict(sdk, "user_posts", params=pub_params)
    elif priv_has_more:
        priv_json, priv_err = _safe_catalog_dict(sdk, "user_private_posts", params=priv_params)

    merged: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    cutoff_30d = int(datetime.now(timezone.utc).timestamp()) - (30 * 86400)
    views_30d = 0

    for raw_list, force_private in (
        (pub_json.get("aweme_list") or [], False),
        (priv_json.get("aweme_list") or [], True),
    ):
        if not isinstance(raw_list, list):
            continue
        for entry in raw_list:
            if not isinstance(entry, dict):
                continue
            aid = str(entry.get("aweme_id") or entry.get("item_id") or "")
            if aid and aid in seen_ids:
                continue
            if aid:
                seen_ids.add(aid)
            item = dict(entry)
            st_obj = item.get("status") if isinstance(item.get("status"), dict) else {}
            if force_private or _safe_int(st_obj.get("private_status")) == 1:
                item["visibility_type"] = 1
            elif _safe_int(st_obj.get("private_status")) == 2:
                item["visibility_type"] = 3
            else:
                item.setdefault("visibility_type", 0)
            if isinstance(item.get("status"), dict):
                item["in_review"] = bool(st_obj.get("in_reviewing", False))
                item["status"] = 0
            stats = item.get("statistics") if isinstance(item.get("statistics"), dict) else {}
            if _safe_int(item.get("create_time")) >= cutoff_30d:
                views_30d += _safe_int(stats.get("play_count"))
            merged.append(item)

    active_errs = [
        err for enabled, err in ((pub_has_more, pub_err), (priv_has_more, priv_err)) if enabled and err
    ]
    if ((not pub_has_more or pub_err) and (not priv_has_more or priv_err)) and active_errs and not merged:
        return {
            "status_code": 500,
            "error": active_errs[0],
            "errors": active_errs,
            "items": [],
            "views_month": 0,
            "has_more": False,
            "pub_has_more": False,
            "priv_has_more": False,
            "next_cursor": 0,
            "next_priv_cursor": 0,
        }
    out_pub_more = bool(pub_json.get("has_more")) if pub_has_more else False
    out_priv_more = bool(priv_json.get("has_more")) if priv_has_more else False
    next_pub_cur = _safe_int(pub_json.get("max_cursor")) if pub_has_more else int(cursor)
    next_priv_cur = _safe_int(priv_json.get("max_cursor")) if priv_has_more else eff_priv_cursor
    eff_next_cursor = next_pub_cur if (out_pub_more or next_pub_cur > 0) else next_priv_cur
    return {
        "status_code": 200,
        "errors": active_errs,
        "items": merged,
        "views_month": views_30d,
        "has_more": bool(out_pub_more or out_priv_more),
        "pub_has_more": out_pub_more,
        "priv_has_more": out_priv_more,
        "next_cursor": eff_next_cursor,
        "next_priv_cursor": next_priv_cur,
    }


def fetch_remote_creator_videos(
    sdk: TikTokSDK,
    *,
    cursor: int = 0,
    priv_cursor: int | None = None,
    pub_has_more: bool = True,
    priv_has_more: bool = True,
    skip_violations: bool = False,
    size: int = 50,
    preloaded_health: dict[str, Any] | None = None,
    max_workers: int | None = None,
) -> dict[str, Any]:
    if _is_mobile_only_mode():
        raw_res = _fetch_mobile_creator_videos_raw(
            sdk,
            cursor=cursor,
            priv_cursor=priv_cursor,
            pub_has_more=pub_has_more,
            priv_has_more=priv_has_more,
            size=size,
            max_workers=max_workers,
        )
    else:
        raw_res = sdk.studio_analytics_suite.fetch_studio_manage_items(cursor=cursor, size=size)
    raw_items = raw_res.get("items") or []
    violations_rep = (
        {"violations": []}
        if skip_violations
        else (
            preloaded_health
            if isinstance(preloaded_health, dict)
            else fetch_violations_and_health(sdk, max_workers=max_workers)
        )
    )
    viol_by_aweme: dict[str, dict[str, Any]] = {
        str(v.get("aweme_id") or ""): v
        for v in violations_rep.get("violations", [])
        if isinstance(v, dict) and v.get("aweme_id")
    }

    items: list[dict[str, Any]] = []
    for it in raw_items:
        if not isinstance(it, dict):
            continue
        aweme_id = str(it.get("item_id") or it.get("aweme_id") or it.get("id") or "")
        stats = it.get("statistics") if isinstance(it.get("statistics"), dict) else (
            it.get("stats") if isinstance(it.get("stats"), dict) else (
                it.get("item_stats") if isinstance(it.get("item_stats"), dict) else {}
            )
        )
        video_meta = it.get("video") if isinstance(it.get("video"), dict) else {}
        duration_ms = _first_int((video_meta, it), "duration_ms", "duration")
        duration_sec = duration_ms // 1000 if duration_ms >= 1000 else duration_ms
        if "visibility" in it and "visibility_type" not in it and "privacy_type" not in it:
            v_str = str(it.get("visibility") or "").strip().lower()
            privacy = "private" if v_str in ("2", "private") else ("friends" if v_str in ("3", "friends") else "public")
        else:
            vis_raw = it.get("visibility_type", it.get("privacy_type", 0))
            privacy = "private" if str(vis_raw) in ("1", "2", "private") and "friend" not in str(vis_raw) else (
                "friends" if "friend" in str(vis_raw) or str(vis_raw) == "3" else "public"
            )
        v_rec = viol_by_aweme.get(aweme_id)
        in_review = bool(it.get("in_review", False))
        st_code = _safe_int(it.get("status"))
        if v_rec is not None:
            viol_status = str(v_rec.get("appeal_status") or "flagged")
            viol_reason = str(v_rec.get("reason") or "")
        elif in_review or st_code not in (0, 1, 102, 140):
            viol_status = "restricted"
            viol_reason = "Bị hạn chế hoặc đang kiểm duyệt"
        else:
            viol_status = "clean"
            viol_reason = ""
        metric_sources = (stats, it)
        items.append(
            {
                "aweme_id": aweme_id,
                "title": str(it.get("desc") or it.get("title") or ""),
                "cover_url": _extract_video_cover_url(it, video_meta),
                "duration_sec": duration_sec,
                "privacy": privacy,
                "views": _first_int(metric_sources, "play_count", "playCount", "views", "vv"),
                "likes": _first_int(metric_sources, "like_count", "likeCount", "digg_count", "diggCount", "likes"),
                "comments": _first_int(metric_sources, "comment_count", "commentCount", "comments"),
                "shares": _first_int(metric_sources, "share_count", "shareCount", "shares"),
                "saves": _first_int(metric_sources, "favorite_count", "favoriteCount", "collect_count", "collectCount", "saves"),
                "posted_at": _first_int((it,), "create_time", "createTime"),
                "finish_rate": float(it.get("finish_rate", 0.0) or 0.0),
                "crp_eligible": duration_sec >= 60 and viol_status == "clean" and privacy == "public",
                "violation_status": viol_status,
                "violation_reason": viol_reason,
            }
        )

    http_st = _safe_int(raw_res.get("status_code")) if raw_res.get("status_code") is not None else 200
    err_msg = str(raw_res.get("error") or raw_res.get("status_msg") or "")
    raw_errs = [str(e) for e in (raw_res.get("errors") or ([err_msg] if err_msg else [])) if str(e or "").strip()]
    available = http_st in (0, 200, 201)
    err_flags = classify_creator_errors(raw_errs, any_available=available and bool(items))
    has_more = bool(raw_res.get("has_more", False))
    next_cur = _safe_int(raw_res.get("next_cursor") or raw_res.get("cursor"))
    return {
        "available": available,
        "message": "" if available else (err_msg or f"HTTP {http_st}"),
        **err_flags,
        "status_code": http_st,
        "item_count": len(items),
        "views_month": int(raw_res.get("views_month", 0)),
        "has_more": has_more,
        "pub_has_more": bool(raw_res.get("pub_has_more", has_more)),
        "priv_has_more": bool(raw_res.get("priv_has_more", False)),
        "next_cursor": next_cur,
        "next_priv_cursor": _safe_int(raw_res.get("next_priv_cursor", next_cur)),
        "items": items,
    }


def _days_until_iso_date(date_str: str) -> int:
    clean = str(date_str or "").strip()
    if not clean:
        return 0
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y"):
        try:
            target = datetime.strptime(clean, fmt).replace(tzinfo=timezone.utc)
            delta = (target.date() - datetime.now(timezone.utc).date()).days
            return max(0, delta)
        except ValueError:
            continue
    return 0


def _fetch_post_penalty_detail(sdk: TikTokSDK, aweme_id: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not aweme_id or (not hasattr(sdk, "web_mirror") and not hasattr(sdk, "client")):
        return out

    def _prep_web(path: str, params: dict[str, Any]) -> dict[str, Any]:
        if hasattr(sdk, "web_mirror"):
            req = sdk.web_mirror.prepare_web_mirror_request(path, params=params)
        else:
            from urllib.parse import urlencode

            req = {
                "method": "GET",
                "url": f"https://www.tiktok.com{path}?{urlencode(params)}",
                "headers": {},
            }
        req["use_web_transport"] = True
        return req

    try:
        req = _prep_web("/api/moderation/penalties/gettransparencypagecontent", {"entityId": aweme_id, "aid": "1988"})
        res = sdk.client.execute(req)
        if hasattr(sdk, "_harvest_response_security_keys"):
            sdk._harvest_response_security_keys(res)
        trans = res.json_data if isinstance(getattr(res, "json_data", None), dict) else {}
        if "showAppealBtn" in trans:
            out["can_appeal"] = bool(trans.get("showAppealBtn"))
        appeal_details = trans.get("appealDetails") or []
        if isinstance(appeal_details, list) and appeal_details and isinstance(appeal_details[0], dict):
            pid = str(appeal_details[0].get("penaltyID") or appeal_details[0].get("penaltyId") or "").strip()
            if pid:
                out["violation_id"] = pid
        content_msg = str(trans.get("transparencyDetailPageContent") or "").strip()
        if content_msg:
            out["reason"] = content_msg
    except Exception:
        pass
    try:
        req_det = _prep_web("/mod/v1/getPenaltyDetails/", {"vid": aweme_id, "aid": "1988"})
        res_det = sdk.client.execute(req_det)
        if hasattr(sdk, "_harvest_response_security_keys"):
            sdk._harvest_response_security_keys(res_det)
        det = res_det.json_data if isinstance(getattr(res_det, "json_data", None), dict) else {}
        if "appeal_status" in det:
            st = det.get("appeal_status")
            status_map = {0: "can_appeal", 1: "under_review", 2: "rejected", 3: "approved"}
            out["appeal_status"] = status_map.get(st, str(st)) if isinstance(st, int) else str(st or "")
        penalties = det.get("penalties") or []
        if isinstance(penalties, list) and penalties and isinstance(penalties[0], dict):
            reasons = penalties[0].get("penalty_reason_info_list") or []
            if isinstance(reasons, list) and reasons and isinstance(reasons[0], dict):
                title = str(reasons[0].get("title") or "").strip()
                body = str(reasons[0].get("content") or "").strip()
                joined = f"{title}: {body}" if title and body else (title or body)
                if joined:
                    out["reason"] = joined
    except Exception:
        pass
    return out


# Creator Rewards disqualification reasons: appealed through the monetization endpoint ("crp"),
# unlike Community Guidelines penalties ("community").
_CRP_VIOLATION_TYPES = frozenset({"unoriginal_content", "under_one_minute", "qr_code_or_watermark"})


def violation_type_label(rec: Any) -> str:
    """The catalogued type, or TikTok's own type string when it is one we do not catalogue (e.g. copyright)."""
    known = str(rec.violation_type.value)
    raw = str(getattr(rec, "raw_type", "") or "").strip().lower()
    return raw if known == "other" and raw else known


def violation_source_kind(type_label: str) -> str:
    return "crp" if type_label in _CRP_VIOLATION_TYPES else "community"


def fetch_violations_and_health(
    sdk: TikTokSDK,
    *,
    account_id: str = "",
    max_workers: int | None = None,
) -> dict[str, Any]:
    cookies = sdk.client.export_cookies()
    eff_acc = account_id or str(cookies.get("uid_tt") or sdk.device_id or "")
    mobile_only = _is_mobile_only_mode()
    workers = _stats_inner_workers(max_workers)

    raw_pen_err = ""
    raw_comm_err = ""
    monet_err = ""
    if workers <= 1:
        if mobile_only:
            penalties_json, raw_pen_err = _safe_catalog_dict(sdk, "mobile_moderation_penalties")
            comm_viol_json, raw_comm_err = _safe_catalog_dict(sdk, "violation_list_v1")
            monet_viol_json, monet_err = _safe_catalog_dict(sdk, "creator_monetization_violations")
            pen_err = raw_pen_err if (raw_pen_err and raw_comm_err and monet_err) else ""
            comm_err = raw_comm_err if (raw_comm_err and monet_err) else ""
        else:
            penalties_json, pen_err = _safe_catalog_dict(sdk, "web_moderation_penalties")
            comm_viol_json, comm_err = _safe_catalog_dict(sdk, "violation_list_v1")
            monet_viol_json = {}
            if not comm_err and "GoLogin Orbita" in pen_err:
                pen_err = ""
    else:
        with ThreadPoolExecutor(max_workers=min(workers, 3)) as pool:
            if mobile_only:
                fut_pen = pool.submit(_safe_catalog_dict, sdk, "mobile_moderation_penalties")
                fut_comm = pool.submit(_safe_catalog_dict, sdk, "violation_list_v1")
                fut_monet = pool.submit(_safe_catalog_dict, sdk, "creator_monetization_violations")
                penalties_json, raw_pen_err = fut_pen.result()
                comm_viol_json, raw_comm_err = fut_comm.result()
                monet_viol_json, monet_err = fut_monet.result()
                pen_err = raw_pen_err if (raw_pen_err and raw_comm_err and monet_err) else ""
                comm_err = raw_comm_err if (raw_comm_err and monet_err) else ""
            else:
                fut_pen = pool.submit(_safe_catalog_dict, sdk, "web_moderation_penalties")
                fut_comm = pool.submit(_safe_catalog_dict, sdk, "violation_list_v1")
                penalties_json, pen_err = fut_pen.result()
                comm_viol_json, comm_err = fut_comm.result()
                monet_viol_json = {}
                if not comm_err and "GoLogin Orbita" in pen_err:
                    pen_err = ""

    audited = TikTokAudioNotificationAndHealthSuite.evaluate_channel_penalties(
        penalties_json,
        account_id=eff_acc,
    )

    violations: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    all_records = list(TikTokCreatorMonetizationSuite.parse_violations_list(comm_viol_json))
    if monet_viol_json:
        all_records.extend(TikTokCreatorMonetizationSuite.parse_violations_list(monet_viol_json))

    dedup_records: list[Any] = []
    for rec in all_records:
        key = (rec.aweme_id, rec.violation_id or rec.violation_type.value)
        if key in seen:
            continue
        seen.add(key)
        dedup_records.append(rec)

    detail_targets = [
        (rec.aweme_id, rec.violation_id)
        for rec in dedup_records
        if rec.violation_id
    ][:MAX_VIOLATION_DETAIL_FETCHES]
    detail_by_key: dict[tuple[str, str], dict[str, Any]] = {}

    def _load_one_violation_detail(pair: tuple[str, str]) -> tuple[tuple[str, str], dict[str, Any]]:
        aweme_id, viol_id = pair
        d_json, d_err = _safe_catalog_dict(
            sdk,
            "creator_monetization_violation_detail",
            params={"aweme_id": aweme_id, "violation_id": viol_id},
        )
        if not d_err and d_json:
            spec = TikTokCreatorMonetizationSuite.parse_violation_detail(d_json)
            return pair, {
                "matched_start_sec": spec.matched_start_sec,
                "matched_end_sec": spec.matched_end_sec,
                "similarity_pct": round(spec.similarity_score * 100.0, 1)
                if spec.similarity_score <= 1.0
                else round(spec.similarity_score, 1),
                "attempts_remaining": spec.attempts_remaining,
                "appeal_deadline_ts": spec.appeal_deadline_ts,
                "can_appeal": spec.can_appeal,
            }
        return pair, {}

    if detail_targets:
        if workers <= 1 or len(detail_targets) == 1:
            for pair in detail_targets:
                k_pair, extra = _load_one_violation_detail(pair)
                detail_by_key[k_pair] = extra
        else:
            with ThreadPoolExecutor(max_workers=min(workers, 2, len(detail_targets))) as pool:
                for k_pair, extra in pool.map(_load_one_violation_detail, detail_targets):
                    detail_by_key[k_pair] = extra

    for rec in dedup_records:
        detail_extra = detail_by_key.get((rec.aweme_id, rec.violation_id), {}) if rec.violation_id else {}
        type_label = violation_type_label(rec)
        violations.append(
            {
                "aweme_id": rec.aweme_id,
                "violation_id": rec.violation_id,
                "source_kind": violation_source_kind(type_label),
                "violation_type": type_label,
                "reason": rec.violation_reason,
                "disqualified_ts": rec.disqualified_ts,
                "appeal_status": rec.appeal_status,
                "matched_start_sec": float(detail_extra.get("matched_start_sec", 0.0)),
                "matched_end_sec": float(detail_extra.get("matched_end_sec", 0.0)),
                "similarity_pct": float(detail_extra.get("similarity_pct", 0.0)),
                "attempts_remaining": int(detail_extra.get("attempts_remaining", 1)),
                "can_appeal": bool(
                    detail_extra.get("can_appeal", rec.appeal_status in ("NOT_SUBMITTED", "can_appeal", "none", ""))
                ),
            }
        )

    pending_posts: list[tuple[str, str, dict[str, Any]]] = []
    for post_pen in penalties_json.get("posts_with_penalties") or []:
        if not isinstance(post_pen, dict):
            continue
        aweme_id = str(
            post_pen.get("itemId")
            or post_pen.get("item_id")
            or post_pen.get("post_id")
            or post_pen.get("aweme_id")
            or ""
        )
        vid = str(post_pen.get("penalty_id") or post_pen.get("id") or "")
        key = (aweme_id, vid or "penalty")
        if key in seen:
            continue
        seen.add(key)
        pending_posts.append((aweme_id, vid, post_pen))

    enriched_by_aweme: dict[str, dict[str, Any]] = {}
    enrich_targets = [] if mobile_only else [aweme_id for aweme_id, _, _ in pending_posts[:10] if aweme_id]
    if enrich_targets:
        if workers <= 1 or len(enrich_targets) == 1:
            for aweme_id in enrich_targets:
                enriched_by_aweme[aweme_id] = _fetch_post_penalty_detail(sdk, aweme_id)
        else:
            with ThreadPoolExecutor(max_workers=min(workers, len(enrich_targets))) as pool:
                futs = {aweme_id: pool.submit(_fetch_post_penalty_detail, sdk, aweme_id) for aweme_id in enrich_targets}
                for aweme_id, fut in futs.items():
                    enriched_by_aweme[aweme_id] = fut.result()

    for aweme_id, vid, post_pen in pending_posts:
        post_meta = post_pen.get("post_metadata") if isinstance(post_pen.get("post_metadata"), dict) else {}
        title_hint = str(post_meta.get("title") or "").strip()
        default_reason = (
            f"Hạn chế hiển thị / FYP: {title_hint}" if title_hint else "Hạn chế hiển thị / FYP"
        )
        enr = enriched_by_aweme.get(aweme_id, {})
        violations.append(
            {
                "aweme_id": aweme_id,
                "violation_id": str(enr.get("violation_id") or vid),
                "source_kind": "community",
                "violation_type": str(post_pen.get("violation_type") or "community_guideline"),
                "reason": str(enr.get("reason") or post_pen.get("penalty_title") or post_pen.get("reason") or default_reason),
                "disqualified_ts": _parse_flexible_ts(
                    post_pen.get("punish_time") or post_pen.get("create_time") or post_meta.get("create_time")
                ),
                "appeal_status": str(enr.get("appeal_status") or post_pen.get("appeal_status") or "can_appeal"),
                "matched_start_sec": 0.0,
                "matched_end_sec": 0.0,
                "similarity_pct": 0.0,
                "attempts_remaining": 1,
                "can_appeal": bool(enr["can_appeal"]) if "can_appeal" in enr else bool(post_pen.get("can_appeal", True)),
            }
        )

    standing_text = audited.standing.value if hasattr(audited.standing, "value") else str(audited.standing)
    health_available = not bool(pen_err and comm_err and not violations) and not bool(pen_err and not violations)
    health_errs = [e for e in (pen_err, comm_err, raw_pen_err, raw_comm_err, monet_err) if e]
    health_flags = classify_creator_errors(health_errs, any_available=health_available)
    violations_complete = (
        (not bool(raw_pen_err) and not bool(raw_comm_err) and not bool(monet_err))
        if mobile_only
        else (not bool(pen_err) and not bool(comm_err))
    )
    return {
        "available": health_available,
        "message": pen_err or comm_err,
        **health_flags,
        "account_id": eff_acc,
        "violations_complete": violations_complete,
        "standing": standing_text,
        "standing_badge": standing_text,
        "recommended_action": audited.recommended_action,
        "strike_count": int(audited.account_penalty_count),
        "violation_count": len(violations) or int(audited.post_penalty_count),
        "abilities": [
            {
                "ability_id": ab.ability_id,
                "ability_name": ab.ability_name,
                "is_restricted": ab.is_restricted,
                "penalty_title": ab.penalty_title,
            }
            for ab in audited.abilities
        ],
        "violations": violations,
    }


def fetch_creator_notices(
    sdk: TikTokSDK,
    *,
    count: int = 25,
    approve_notice_id: str = "",
) -> dict[str, Any]:
    if approve_notice_id.strip():
        _safe_catalog_dict(
            sdk,
            "policy_notice_approve",
            payload={"notice_id": approve_notice_id.strip()},
        )

    unread_raw, _ = _safe_catalog_dict(sdk, "notice_count")
    unread = TikTokAudioNotificationAndHealthSuite.parse_unread_notice_count(unread_raw)

    list_raw, list_err = _safe_catalog_dict(
        sdk,
        "notice_multi",
        params={"count": str(max(1, min(100, count))), "max_time": "0", "min_time": "0"},
    )
    data_sub = list_raw.get("data") if isinstance(list_raw, dict) and isinstance(list_raw.get("data"), dict) else {}
    raw_items = (
        list_raw.get("notice_lists")
        or list_raw.get("notices")
        or data_sub.get("notices")
        if isinstance(list_raw, dict)
        else []
    )
    notices: list[dict[str, Any]] = []
    if isinstance(raw_items, list):
        for entry in raw_items:
            if not isinstance(entry, dict):
                continue
            sub_list = entry.get("notice_list") if isinstance(entry.get("notice_list"), list) else [entry]
            for n in sub_list:
                if not isinstance(n, dict):
                    continue
                notices.append(
                    {
                        "notice_id": str(n.get("nid") or n.get("notice_id") or n.get("id") or ""),
                        "kind": str(n.get("type") or n.get("notice_type") or "system"),
                        "title": str(n.get("title") or n.get("name") or "Thông báo hệ thống"),
                        "body": str(n.get("content") or n.get("desc") or n.get("message") or ""),
                        "aweme_id": str(n.get("aweme_id") or n.get("object_id") or ""),
                        "is_read": bool(n.get("has_read", False)),
                        "created_ts": int(n.get("create_time") or n.get("created_at") or 0),
                    }
                )
    available = not bool(list_err)
    err_flags = classify_creator_errors([list_err] if list_err else [], any_available=available)
    return {
        "available": available,
        "message": list_err,
        **err_flags,
        "unread_all": unread.unread_all,
        "unread_comment": unread.unread_comment,
        "unread_mention": unread.unread_mention,
        "notices": notices,
    }


def submit_video_appeal_cli(
    sdk: TikTokSDK,
    *,
    aweme_id: str,
    violation_id: str = "",
    kind: str = "crp",
    reason_code: int = 1,
    appeal_text: str = "",
) -> dict[str, Any]:
    text = appeal_text.strip() or "Original 1080p60 video shot and edited in-house."
    if kind.strip().lower() == "crp":
        reason_enum = _APPEAL_REASON_MAP.get(reason_code, AppealReasonType.ORIGINAL_CREATION)
        payload = TikTokCreatorMonetizationSuite.build_violation_appeal_payload(
            aweme_id=aweme_id,
            violation_id=violation_id,
            reason_type=reason_enum,
            appeal_text=text,
        )
        resp = sdk.call_catalog("creator_monetization_appeal", payload=payload)
        raw = resp.json_data if isinstance(resp.json_data, dict) else {}
        err_msg = _extract_api_error_msg(resp, raw)
        has_code = "status_code" in raw and raw.get("status_code") is not None and not isinstance(raw.get("status_code"), bool)
        st = int(raw.get("status_code", 0) or 0) if has_code else (-1 if not raw or err_msg else 0)
        ok = bool(raw) and not bool(err_msg) and resp.status_code in (200, 201) and st == 0
        err_flags = classify_creator_errors([err_msg] if err_msg else [], any_available=ok)
        return {
            "ok": ok,
            **err_flags,
            "kind": "crp",
            "aweme_id": aweme_id,
            "violation_id": violation_id,
            "status_code": st,
            "status": "submitted" if ok else "rejected",
            "message": str(raw.get("status_msg") or err_msg or ("Đã nộp đơn kháng cáo Quỹ Thưởng" if ok else "Gửi kháng cáo thất bại")),
            "raw": raw,
        }

    resp = sdk.advanced_video_manager.submit_audit_appeal(aweme_id, text)
    raw = resp.json_data if isinstance(resp.json_data, dict) else {}
    err_msg = _extract_api_error_msg(resp, raw)
    has_code = "status_code" in raw and raw.get("status_code") is not None and not isinstance(raw.get("status_code"), bool)
    st = int(raw.get("status_code", 0) or 0) if has_code else (-1 if not raw or err_msg else 0)
    ok = bool(raw) and not bool(err_msg) and resp.status_code in (200, 201) and st == 0
    err_flags = classify_creator_errors([err_msg] if err_msg else [], any_available=ok)
    return {
        "ok": ok,
        **err_flags,
        "kind": "community",
        "aweme_id": aweme_id,
        "violation_id": violation_id,
        "status_code": st,
        "status": "submitted" if ok else "rejected",
        "message": str(raw.get("status_msg") or err_msg or ("Đã nộp đơn kháng cáo video" if ok else "Gửi kháng cáo thất bại")),
        "raw": raw,
    }


def check_video_appeal_status_cli(
    sdk: TikTokSDK,
    *,
    aweme_id: str = "",
    account_id: str = "",
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": True,
        "aweme_id": aweme_id,
        "status": "none",
        "ticket_id": "",
        "can_appeal": False,
        "message": "",
    }
    err = ""
    if aweme_id.strip():
        data, err = _safe_catalog_dict(
            sdk,
            "creator_monetization_appeal_status",
            params={"aweme_id": aweme_id.strip()},
        )
        if not err and data:
            out["status"] = str(data.get("appeal_status") or data.get("status") or "under_review")
            out["ticket_id"] = str(data.get("ticket_id") or data.get("appeal_id") or "")
            out["can_appeal"] = bool(data.get("can_appeal", False))
            out["message"] = str(data.get("status_msg") or "")
            out.update(classify_creator_errors([], any_available=True))
            return out
    try:
        info = sdk.creator_reapply_engine.query_appeal_status(account_id=account_id)
        out["status"] = info.status.value if hasattr(info.status, "value") else str(info.status)
        out["ticket_id"] = info.ticket_id
        out["can_appeal"] = info.can_appeal
        out["message"] = info.reason or err
        out["ok"] = not bool(err) or bool(info.ticket_id)
    except Exception as exc:
        err = err or str(exc)
        out["ok"] = False
        out["message"] = err
    out.update(classify_creator_errors([err] if err else [], any_available=bool(out["ok"])))
    return out


def set_remote_video_visibility_cli(
    sdk: TikTokSDK,
    *,
    aweme_id: str,
    privacy: str,
) -> dict[str, Any]:
    privacy_norm = privacy.strip().lower()
    mapped = _PRIVACY_MAP.get(privacy_norm, VideoPrivacy.PUBLIC)
    resp = sdk.advanced_video_manager.modify_visibility(aweme_id, mapped)
    raw = resp.json_data if isinstance(resp.json_data, dict) else {}
    if not raw:
        st = int(getattr(resp, "status_code", 0) or -1)
        if st in (200, 201):
            st = -1
        err_msg = _extract_api_error_msg(resp, raw)
        err_flags = classify_creator_errors([err_msg] if err_msg else [], any_available=False)
        return {
            "ok": False,
            **err_flags,
            "aweme_id": aweme_id,
            "privacy": privacy_norm,
            "status_code": st,
            "message": err_msg or "TikTok trả về phản hồi rỗng khi đổi quyền riêng tư video",
        }
    raw_code = raw.get("status_code")
    if "status_code" not in raw or raw_code is None or isinstance(raw_code, bool):
        st = -1
        ok = False
        default_msg = "TikTok trả về phản hồi thiếu status_code khi đổi quyền riêng tư video"
    else:
        try:
            st = int(raw_code)
        except (TypeError, ValueError):
            st = -1
            ok = False
            default_msg = "TikTok trả về status_code không hợp lệ khi đổi quyền riêng tư video"
        else:
            ok = resp.status_code in (200, 201) and st == 0
            default_msg = "Đã cập nhật quyền riêng tư" if ok else "Đổi quyền riêng tư thất bại"
    err_msg = _extract_api_error_msg(resp, raw)
    err_flags = classify_creator_errors([err_msg] if err_msg else [], any_available=ok)
    return {
        "ok": ok,
        **err_flags,
        "aweme_id": aweme_id,
        "privacy": privacy_norm,
        "status_code": st,
        "message": str(raw.get("status_msg") or default_msg),
    }


def delete_remote_video_cli(
    sdk: TikTokSDK,
    *,
    aweme_id: str,
    confirmed: bool,
) -> dict[str, Any]:
    if not confirmed:
        return {
            "ok": False,
            "aweme_id": aweme_id,
            "status_code": 400,
            "message": "Thiếu xác nhận --yes trước khi xóa video",
        }
    resp = sdk.advanced_video_manager.delete_video(aweme_id)
    raw = resp.json_data if isinstance(resp.json_data, dict) else {}
    if not raw:
        st = int(getattr(resp, "status_code", 0) or -1)
        if st in (200, 201):
            st = -1
        err_msg = _extract_api_error_msg(resp, raw)
        err_flags = classify_creator_errors([err_msg] if err_msg else [], any_available=False)
        return {
            "ok": False,
            **err_flags,
            "aweme_id": aweme_id,
            "status_code": st,
            "message": err_msg or "TikTok trả về phản hồi rỗng khi xóa video",
        }
    st = int(raw.get("status_code", 0 if resp.status_code in (200, 201) else resp.status_code) or 0)
    ok = resp.status_code in (200, 201) and st == 0
    err_msg = _extract_api_error_msg(resp, raw)
    err_flags = classify_creator_errors([err_msg] if err_msg else [], any_available=ok)
    return {
        "ok": ok,
        **err_flags,
        "aweme_id": aweme_id,
        "status_code": st,
        "message": str(raw.get("status_msg") or ("Đã xóa video trên TikTok" if ok else "Xóa video thất bại")),
    }


def _privacy_perm_label(val: Any, *, dm_mode: bool = False) -> str:
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("everyone", "friends", "no_one", "unknown"):
            return low
        if low.isdigit():
            val = int(low)
        else:
            return "unknown" if not low else low
    if not isinstance(val, int):
        return "unknown"
    if dm_mode:
        return {1: "everyone", 2: "friends", 3: "no_one", 4: "suggested_friends"}.get(val, f"code_{val}")
    return {0: "everyone", 1: "friends", 3: "no_one", 2: "friends"}.get(val, f"code_{val}")


def _extract_restriction_items(raw: Any) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    if not isinstance(raw, dict):
        return items
    priv_r = raw.get("privacy_restriction")
    if isinstance(priv_r, dict):
        for scope_key in ("account", "item"):
            scoped = priv_r.get(scope_key)
            if isinstance(scoped, dict):
                for key, val in scoped.items():
                    if not isinstance(val, dict):
                        continue
                    show_type = val.get("show_type")
                    is_show_restricted = not isinstance(show_type, bool) and str(show_type).strip() == "1"
                    if not is_show_restricted and not val.get("restricted"):
                        continue
                    res_type = val.get("res_type") if val.get("res_type") is not None else show_type
                    label = str(val.get("desc") or val.get("reason") or key)
                    items.append({"key": str(key), "label": label, "status": f"restricted:{res_type}"})
    candidates = (
        raw.get("restriction_info")
        or raw.get("restrictions")
        or raw.get("settings")
        or raw.get("popup_agreement_results")
        or raw.get("privacy_settings")
    )
    if isinstance(candidates, list):
        for idx, entry in enumerate(candidates):
            if not isinstance(entry, dict):
                continue
            key = str(entry.get("key") or entry.get("setting_key") or entry.get("name") or f"item_{idx}")
            label = str(entry.get("desc") or entry.get("title") or entry.get("reason") or key)
            res_type = entry.get("res_type") if entry.get("res_type") is not None else entry.get("show_type")
            status = str(entry.get("status") or (f"restricted:{res_type}" if res_type not in (None, 0, "0") else "ok"))
            items.append({"key": key, "label": label, "status": status})
    elif isinstance(candidates, dict):
        for key, val in candidates.items():
            if isinstance(val, dict):
                res_type = val.get("res_type") if val.get("res_type") is not None else val.get("show_type")
                if res_type in (None, 0, "0") and not val.get("restricted"):
                    continue
                label = str(val.get("desc") or val.get("reason") or key)
                items.append({"key": str(key), "label": label, "status": f"restricted:{res_type}"})
    return items


def fetch_account_privacy_inbox(
    sdk: TikTokSDK,
    *,
    preloaded_wallet: dict[str, tuple[dict[str, Any], str]] | None = None,
    max_workers: int | None = None,
) -> dict[str, Any]:
    tasks: dict[str, tuple[str, dict[str, Any] | None, dict[str, Any] | None]] = {
        "privacy_unified": ("privacy_unified_config", None, None),
        "privacy_v2": ("privacy_user_settings_v2", None, None),
        "privacy_restr": ("privacy_setting_restriction", None, None),
        "notice_count": ("notice_count", None, None),
        "notice_janus": ("notice_janus_multi", None, None),
        "notice_skylight": ("notice_skylight_v1", None, None),
        "notice_entrance": ("notice_entrance_list_v1", None, None),
        "wallet_asset": ("wallet_gateway_home_asset", None, {}),
        "wallet_valuable": ("wallet_gateway_home_valuable", None, {}),
        "wallet_notices": ("wallet_gateway_top_notices", None, None),
        "wallet_abs": ("wallet_abs_status", None, None),
    }
    results: dict[str, tuple[dict[str, Any], str]] = {}
    if isinstance(preloaded_wallet, dict):
        for k in ("wallet_asset", "wallet_valuable", "wallet_abs"):
            if k in preloaded_wallet:
                results[k] = preloaded_wallet[k]
    pending_tasks = {k: v for k, v in tasks.items() if k not in results}
    workers = _stats_inner_workers(max_workers)
    if pending_tasks:
        if workers <= 1 or len(pending_tasks) == 1:
            for name, (ep, p, pl) in pending_tasks.items():
                results[name] = _safe_catalog_dict(sdk, ep, params=p, payload=pl)
        else:
            with ThreadPoolExecutor(max_workers=min(workers, len(pending_tasks))) as pool:
                futs = {
                    name: pool.submit(_safe_catalog_dict, sdk, ep, params=p, payload=pl)
                    for name, (ep, p, pl) in pending_tasks.items()
                }
                for name, fut in futs.items():
                    results[name] = fut.result()

    errors = [f"{k}: {err}" for k, (_, err) in results.items() if err]
    any_ok = any(not err and isinstance(data, dict) and bool(data) for data, err in results.values())

    priv_v2 = results["privacy_v2"][0]
    priv_uni = results["privacy_unified"][0]
    priv_rest = results["privacy_restr"][0]
    priv_src: dict[str, Any] = {}
    for src_dict in (priv_uni, priv_v2):
        if isinstance(src_dict, dict):
            raw_configs = src_dict.get("configs")
            if isinstance(raw_configs, str) and raw_configs.strip():
                try:
                    parsed_cfg = json.loads(raw_configs)
                except (TypeError, ValueError):
                    parsed_cfg = None
                if isinstance(parsed_cfg, dict):
                    priv_src.update(parsed_cfg)
            elif isinstance(raw_configs, dict):
                priv_src.update(raw_configs)
            priv_src.update(src_dict)
            nested = src_dict.get("privacy_settings")
            if isinstance(nested, dict):
                priv_src.update(nested)
    restrictions = _extract_restriction_items(priv_rest) or _extract_restriction_items(priv_uni)
    private_flag = bool(
        priv_src.get("is_private_account")
        or priv_src.get("private_account")
        or int(priv_src.get("secret", 0) or 0) == 1
    )

    nc_raw = results["notice_count"][0]
    unread = TikTokAudioNotificationAndHealthSuite.parse_unread_notice_count(nc_raw)
    janus_raw = results["notice_janus"][0]
    sky_raw = results["notice_skylight"][0]
    ent_raw = results["notice_entrance"][0]

    entrances: list[dict[str, Any]] = []
    cell_notices: list[dict[str, Any]] = []
    ent_list = (
        ent_raw.get("entrance_cells")
        or ent_raw.get("entrance_list")
        or ent_raw.get("entrances")
        or (ent_raw.get("data", {}).get("entrance_list") if isinstance(ent_raw.get("data"), dict) else [])
    )
    if isinstance(ent_list, list):
        for e in ent_list[:12]:
            if isinstance(e, dict):
                eid = str(e.get("entrance_id") or e.get("id") or e.get("key") or "")
                ui_info = e.get("ui_info") if isinstance(e.get("ui_info"), dict) else {}
                ename = str(ui_info.get("title") or e.get("name") or e.get("title") or e.get("key") or "Hộp thư")
                eunread = int(e.get("unread_count") or e.get("count") or 0)
                entrances.append(
                    {
                        "id": eid,
                        "name": ename,
                        "unread_count": eunread,
                    }
                )
                body_txt = str(ui_info.get("content") or "").strip()
                if body_txt:
                    cell_notices.append(
                        {
                            "notice_id": f"cell_{eid or len(cell_notices)}",
                            "kind": "inbox_cell",
                            "title": ename,
                            "body": body_txt,
                            "aweme_id": "",
                            "is_read": eunread == 0,
                            "created_ts": int(e.get("last_notice_create_time") or 0),
                        }
                    )

    sky_items = sky_raw.get("skylight_items") or sky_raw.get("items") or sky_raw.get("data")
    skylight_count = len(sky_items) if isinstance(sky_items, list) else int(sky_raw.get("count") or 0)

    recent_notices: list[dict[str, Any]] = []
    janus_list = janus_raw.get("notice_lists") or janus_raw.get("notices") or []
    if isinstance(janus_list, list):
        for grp in janus_list:
            if not isinstance(grp, dict):
                continue
            sub = grp.get("notice_list") if isinstance(grp.get("notice_list"), list) else [grp]
            for n in sub:
                if not isinstance(n, dict):
                    continue
                recent_notices.append(
                    {
                        "notice_id": str(n.get("nid") or n.get("notice_id") or n.get("id") or ""),
                        "kind": str(n.get("type") or n.get("notice_type") or "inbox"),
                        "title": str(n.get("title") or n.get("name") or "Thông báo hộp thư"),
                        "body": str(n.get("content") or n.get("desc") or n.get("message") or ""),
                        "aweme_id": str(n.get("aweme_id") or n.get("object_id") or ""),
                        "is_read": bool(n.get("has_read", False)),
                        "created_ts": int(n.get("create_time") or n.get("created_at") or 0),
                    }
                )
    if not recent_notices and cell_notices:
        recent_notices = cell_notices

    unread_all = unread.unread_all
    if unread_all == 0:
        ent_sum = sum(int(e.get("unread_count") or 0) for e in entrances)
        unread_all = ent_sum if ent_sum > 0 else TikTokAudioNotificationAndHealthSuite.parse_unread_notice_count(ent_raw).unread_all

    w_asset = results["wallet_asset"][0]
    w_val = results["wallet_valuable"][0]
    w_top = results["wallet_notices"][0]
    w_abs = results["wallet_abs"][0]
    w_asset_data = w_asset.get("data") if isinstance(w_asset.get("data"), dict) else w_asset
    w_val_data = w_val.get("data") if isinstance(w_val.get("data"), dict) else w_val
    w_abs_data = w_abs.get("data") if isinstance(w_abs.get("data"), dict) else w_abs
    w_top_data = w_top.get("data") if isinstance(w_top.get("data"), dict) else w_top

    wallet_notices: list[dict[str, str]] = []
    raw_wn = (w_top_data.get("notices") or w_top_data.get("notice_list") or w_top.get("notices") or [])
    if isinstance(raw_wn, list):
        for wn in raw_wn[:8]:
            if isinstance(wn, dict):
                wallet_notices.append(
                    {
                        "id": str(wn.get("id") or wn.get("notice_id") or ""),
                        "title": str(wn.get("title") or "Thông báo Ví"),
                        "body": str(wn.get("content") or wn.get("desc") or wn.get("message") or ""),
                    }
                )

    assets_obj = w_asset_data.get("assets") if isinstance(w_asset_data.get("assets"), dict) else {}
    va_wrap = assets_obj.get("virtual_assets") if isinstance(assets_obj.get("virtual_assets"), dict) else {}
    va_list = va_wrap.get("virtual_assets") if isinstance(va_wrap.get("virtual_assets"), list) else []
    coin_va = 0
    diamond_va = 0
    for va in va_list:
        if not isinstance(va, dict):
            continue
        atype = va.get("asset_type")
        bal = int(va.get("balance") or 0)
        if atype == 1:
            coin_va = bal
        elif atype == 2:
            diamond_va = bal
    cash_wrap = assets_obj.get("cash_assets") if isinstance(assets_obj.get("cash_assets"), dict) else {}
    est_wrap = cash_wrap.get("estimated_amount") if isinstance(cash_wrap.get("estimated_amount"), dict) else {}
    est_amt = est_wrap.get("amount") if isinstance(est_wrap.get("amount"), dict) else {}
    cash_currency = str(est_amt.get("currency_code") or "")
    try:
        cash_amount = float(est_amt.get("amount") or 0.0)
    except (TypeError, ValueError):
        cash_amount = 0.0

    coin_bal = int(
        w_asset_data.get("coin_balance")
        or w_asset_data.get("coins")
        or (w_asset_data.get("wallet") or {}).get("coins", 0)
        or coin_va
    )
    diamond_bal = int(
        w_asset_data.get("diamond_balance")
        or w_asset_data.get("diamonds")
        or (w_asset_data.get("wallet") or {}).get("diamonds", 0)
        or diamond_va
    )
    try:
        val_usd = float(w_val_data.get("live_reward_usd") or w_val_data.get("available_amount") or 0.0)
    except (TypeError, ValueError):
        val_usd = 0.0
    live_cents = int(round((val_usd if val_usd else cash_amount) * 100))
    is_abs_on = bool(w_abs_data.get("is_abs_on"))
    is_eligible = bool(w_abs_data.get("is_eligible") or w_abs_data.get("is_abs_user") or w_abs_data.get("eligible") or w_abs_data.get("enable"))
    abs_elig = is_eligible or is_abs_on
    abs_status = str(
        w_abs_data.get("abs_status")
        or w_abs_data.get("status")
        or ("active" if is_abs_on else ("eligible" if is_eligible else ("ineligible" if "is_eligible" in w_abs_data else "")))
    )
    wallet_ok = not bool(results["wallet_asset"][1] and results["wallet_valuable"][1] and results["wallet_abs"][1])

    err_flags = classify_creator_errors(errors, any_available=any_ok)
    return {
        "available": any_ok,
        "message": "" if not errors else "; ".join(errors[:3]),
        **err_flags,
        "privacy": {
            "private_account": private_flag,
            "comment_filter": _privacy_perm_label(priv_src.get("comment")),
            "duet_setting": _privacy_perm_label(priv_src.get("duet")),
            "stitch_setting": _privacy_perm_label(priv_src.get("stitch")),
            "download_setting": _privacy_perm_label(priv_src.get("download")),
            "direct_message_setting": _privacy_perm_label(priv_src.get("direct_message") or priv_src.get("chat"), dm_mode=True),
            "restriction_count": len(restrictions),
            "restrictions": restrictions,
        },
        "inbox": {
            "unread_all": unread_all,
            "unread_likes": unread.unread_digg or int(nc_raw.get("like_count") or 0),
            "unread_comments": unread.unread_comment,
            "unread_mentions": unread.unread_mention,
            "unread_followers": unread.unread_follower or int(nc_raw.get("follower_count") or nc_raw.get("fans_count") or 0),
            "unread_messages": int(nc_raw.get("dm_count") or nc_raw.get("message_count") or 0),
            "skylight_count": skylight_count,
            "entrances": entrances,
            "recent_notices": recent_notices[:25],
        },
        "wallet": {
            "available": wallet_ok,
            "currency": str(w_asset_data.get("currency") or cash_currency or w_abs_data.get("currency") or "USD"),
            "coin_balance": coin_bal,
            "diamonds_balance": diamond_bal,
            "live_reward_cents": live_cents,
            "abs_eligible": abs_elig,
            "abs_status": abs_status,
            "top_notices": wallet_notices,
        },
    }


def fetch_video_restriction_cli(sdk: TikTokSDK, *, aweme_id: str) -> dict[str, Any]:
    clean_id = str(aweme_id or "").strip()
    if not clean_id:
        return {
            "ok": False,
            "aweme_id": "",
            "status_code": 400,
            "message": "Thiếu aweme_id",
            "restrictions": [],
        }
    data, err = _safe_catalog_dict(
        sdk,
        "privacy_item_restriction",
        params={"aweme_id": clean_id},
    )
    restrictions = _extract_restriction_items(data)
    st = int(data.get("status_code", 0 if not err else -1) or 0)
    ok = (not err) and bool(data)
    err_flags = classify_creator_errors([err] if err else [], any_available=ok)
    return {
        "ok": ok,
        **err_flags,
        "aweme_id": clean_id,
        "status_code": st,
        "message": err or str(data.get("status_msg") or ("Không phát hiện hạn chế" if not restrictions else f"Có {len(restrictions)} mục hạn chế")),
        "restrictions": restrictions,
    }


_TIKTOK_MEDIA_HOST_SUFFIXES: tuple[str, ...] = (
    "tiktokcdn.com",
    "tiktokcdn-us.com",
    "tiktokcdn-eu.com",
    "tiktokcdn-in.com",
    "tiktokcdn-sg.com",
    "ibytedtos.com",
    "ibyteimg.com",
    "byteoversea.com",
    "muscdn.com",
    "ttwstatic.com",
)

_IMAGE_FTYP_BRANDS: tuple[bytes, ...] = (
    b"heic",
    b"heix",
    b"hevc",
    b"hevx",
    b"mif1",
    b"msf1",
    b"avif",
    b"avis",
)


def _is_allowed_tiktok_media_url(url: str) -> bool:
    clean = str(url or "").strip()
    if not clean or len(clean) > 2048 or any(ch in clean for ch in ("\r", "\n", "\t", "\\", "\x00")):
        return False
    try:
        parsed = urlparse(clean)
    except ValueError:
        return False
    if parsed.scheme.lower() != "https" or parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        return False
    if parsed.port not in (None, 443):
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    return any(host == suffix or host.endswith(f".{suffix}") for suffix in _TIKTOK_MEDIA_HOST_SUFFIXES)


def _collect_cover_candidates(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        s = obj.strip()
        if s:
            out.append(s)
    elif isinstance(obj, dict):
        urls = obj.get("url_list")
        if isinstance(urls, list):
            for u in urls:
                if isinstance(u, str) and u.strip():
                    out.append(u.strip())
        for key in ("url", "uri"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip().startswith("https://"):
                out.append(val.strip())
    elif isinstance(obj, list):
        for elem in obj:
            if isinstance(elem, str) and elem.strip():
                out.append(elem.strip())


def _extract_video_cover_url(it: dict[str, Any], video_meta: dict[str, Any]) -> str:
    candidates: list[str] = []
    if isinstance(video_meta, dict):
        for key in ("cover", "origin_cover", "ai_dynamic_cover", "dynamic_cover"):
            _collect_cover_candidates(video_meta.get(key), candidates)
    if isinstance(it, dict):
        for key in ("cover_url", "poster_url", "cover", "origin_cover"):
            _collect_cover_candidates(it.get(key), candidates)
    allowed = [u for u in candidates if _is_allowed_tiktok_media_url(u)]
    if not allowed:
        return ""
    for u in allowed:
        path_low = urlparse(u).path.lower()
        if not any(ext in path_low for ext in (".heic", ".heif")):
            return u
    return allowed[0]


def _is_valid_image_payload(body: bytes) -> bool:
    if not body or len(body) < 12:
        return False
    if body.startswith((b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n", b"GIF87a", b"GIF89a")):
        return True
    if body[:4] == b"RIFF" and body[8:12] == b"WEBP":
        return True
    if body[4:8] == b"ftyp" and body[8:12] in _IMAGE_FTYP_BRANDS:
        return True
    return False


def _header_value_ci(headers: Any, target: str) -> str:
    if not isinstance(headers, dict):
        return ""
    want = target.lower()
    return str(next((v for k, v in headers.items() if str(k).lower() == want), "") or "")


def _content_range_exceeds(content_range: str, max_bytes: int) -> bool:
    if "/" not in content_range:
        return False
    total_str = content_range.rsplit("/", 1)[-1].strip()
    return total_str.isdigit() and int(total_str) > max_bytes


def fetch_video_covers_cli(
    sdk: TikTokSDK,
    *,
    items: list[dict[str, Any]],
    out_dir: str,
    max_workers: int = 4,
    max_items: int = 24,
    max_bytes: int = 2 * 1024 * 1024,
) -> dict[str, Any]:
    out_root = Path(str(out_dir or "").strip())
    if not str(out_dir or "").strip():
        return {"ok": False, "message": "Thiếu out_dir", "downloaded": [], "failed": []}
    out_root.mkdir(parents=True, exist_ok=True)
    transport = getattr(getattr(sdk, "client", None), "transport", None)
    if transport is None or not hasattr(transport, "execute_prepared"):
        return {"ok": False, "message": "Transport không sẵn sàng", "downloaded": [], "failed": []}
    ua = str(getattr(getattr(sdk, "profile", None), "user_agent", "") or "TikTok/36.5.4")
    downloaded: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    valid_tasks: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in items[: max(1, min(int(max_items), 50))]:
        if not isinstance(raw, dict):
            continue
        aid = str(raw.get("aweme_id") or "").strip()
        url = str(raw.get("cover_url") or "").strip()
        if not aid or not aid.isdigit() or len(aid) > 32:
            failed.append({"aweme_id": aid, "reason": "invalid_aweme_id"})
            continue
        if aid in seen:
            continue
        seen.add(aid)
        if not _is_allowed_tiktok_media_url(url):
            failed.append({"aweme_id": aid, "reason": "disallowed_cover_url"})
            continue
        valid_tasks.append((aid, url))

    def _download_one(task: tuple[str, str]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        aid, url = task
        worker_tr = transport.clone_for_worker(min_timeout=15.0) if hasattr(transport, "clone_for_worker") else transport
        try:
            resp = worker_tr.execute_prepared(
                {
                    "method": "GET",
                    "url": url,
                    "headers": {
                        "User-Agent": ua,
                        "Accept": "image/jpeg,image/png,image/webp,*/*;q=0.8",
                        "Range": f"bytes=0-{max_bytes}",
                    },
                    "body": b"",
                },
                timeout=15.0,
            )
            status = int(getattr(resp, "status_code", 0) or 0)
            body = bytes(getattr(resp, "body", b"") or b"")
            hdrs = getattr(resp, "headers", None) or {}
            ctype = _header_value_ci(hdrs, "content-type")
            clen = _header_value_ci(hdrs, "content-length").strip()
            crange = _header_value_ci(hdrs, "content-range").strip()
            if status not in (200, 206):
                return None, {"aweme_id": aid, "reason": f"http_{status}"}
            if (clen.isdigit() and int(clen) > max_bytes) or _content_range_exceeds(crange, max_bytes):
                return None, {"aweme_id": aid, "reason": "payload_too_large"}
            if len(body) > max_bytes:
                return None, {"aweme_id": aid, "reason": "payload_too_large"}
            if not _is_valid_image_payload(body):
                return None, {"aweme_id": aid, "reason": "invalid_image_payload"}
            final_path = out_root / f"{aid}.raw"
            tmp_path = out_root / f"{aid}.{os.getpid()}.raw.tmp"
            tmp_path.write_bytes(body)
            os.replace(tmp_path, final_path)
            return {
                "aweme_id": aid,
                "raw_path": str(final_path),
                "content_type": ctype,
                "byte_len": len(body),
            }, None
        except Exception as exc:
            return None, {"aweme_id": aid, "reason": type(exc).__name__}

    workers = max(1, min(int(max_workers or 1), 6, max(1, len(valid_tasks))))
    if workers <= 1:
        results = [_download_one(t) for t in valid_tasks]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_download_one, valid_tasks))
    for ok_item, fail_item in results:
        if ok_item is not None:
            downloaded.append(ok_item)
        if fail_item is not None:
            failed.append(fail_item)
    return {
        "ok": bool(downloaded) or not failed,
        "downloaded": downloaded,
        "failed": failed,
    }


def json_dumps_pretty(payload: Any) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False)
