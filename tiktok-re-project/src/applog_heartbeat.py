"""AppLog Heartbeat Service — Module 3 of Device Trust System.

Keeps a registered device "alive" by sending periodic heartbeat calls.
TikTok expects active devices to call /service/2/app_alert_check/ and
/service/2/log_settings/ at regular intervals. Silent devices are suspicious.

Interval: 300s ± 20% jitter (matches MuMu live capture pattern).
"""

from __future__ import annotations

import asyncio
import logging
import math
import secrets
import time
from typing import TYPE_CHECKING, Any, Final

from .apk_spec import get_apk_version_spec, resolve_spec_release_build
from .hardware_dna import resolve_physical_screen_metrics

if TYPE_CHECKING:
    from .device_register import DeviceProfile
    from .device_store import DeviceStore
    from .protocols import ApiResponse
    from .risk_monitor import RiskMonitor

logger = logging.getLogger(__name__)

HEARTBEAT_INTERVAL_S = 300       # 5 minutes base interval (MuMu-verified)
HEARTBEAT_JITTER_PCT = 0.20      # ±20% random jitter
MAX_CONSECUTIVE_FAILURES = 5     # Pause heartbeat after N failures

_IANA_TIMEZONE_DISPLAY_NAMES: Final[dict[str, str]] = {
    "Asia/Ho_Chi_Minh": "Indochina Time",
    "Asia/Saigon": "Indochina Time",
    "Asia/Bangkok": "Indochina Time",
    "Asia/Phnom_Penh": "Indochina Time",
    "Asia/Vientiane": "Indochina Time",
    "Asia/Jakarta": "Western Indonesia Time",
    "Asia/Makassar": "Central Indonesia Time",
    "Asia/Jayapura": "Eastern Indonesia Time",
    "Asia/Manila": "Philippine Standard Time",
    "Asia/Singapore": "Singapore Standard Time",
    "Asia/Kuala_Lumpur": "Malaysia Time",
    "Asia/Tokyo": "Japan Standard Time",
    "Asia/Seoul": "Korean Standard Time",
    "Asia/Taipei": "Taipei Standard Time",
    "Asia/Hong_Kong": "Hong Kong Standard Time",
    "Asia/Kolkata": "India Standard Time",
    "Asia/Karachi": "Pakistan Standard Time",
    "Asia/Dhaka": "Bangladesh Standard Time",
    "Asia/Dubai": "Gulf Standard Time",
    "Asia/Riyadh": "Arabian Standard Time",
    "Asia/Qatar": "Arabian Standard Time",
    "Asia/Kuwait": "Arabian Standard Time",
    "Asia/Jerusalem": "Israel Standard Time",
    "Europe/London": "Greenwich Mean Time",
    "Europe/Dublin": "Greenwich Mean Time",
    "Europe/Lisbon": "Western European Standard Time",
    "Europe/Paris": "Central European Standard Time",
    "Europe/Berlin": "Central European Standard Time",
    "Europe/Rome": "Central European Standard Time",
    "Europe/Madrid": "Central European Standard Time",
    "Europe/Amsterdam": "Central European Standard Time",
    "Europe/Brussels": "Central European Standard Time",
    "Europe/Vienna": "Central European Standard Time",
    "Europe/Zurich": "Central European Standard Time",
    "Europe/Warsaw": "Central European Standard Time",
    "Europe/Prague": "Central European Standard Time",
    "Europe/Budapest": "Central European Standard Time",
    "Europe/Stockholm": "Central European Standard Time",
    "Europe/Oslo": "Central European Standard Time",
    "Europe/Copenhagen": "Central European Standard Time",
    "Europe/Athens": "Eastern European Standard Time",
    "Europe/Bucharest": "Eastern European Standard Time",
    "Europe/Helsinki": "Eastern European Standard Time",
    "Europe/Kyiv": "Eastern European Standard Time",
    "Europe/Istanbul": "Turkey Time",
    "Europe/Moscow": "Moscow Standard Time",
    "America/New_York": "Eastern Standard Time",
    "America/Toronto": "Eastern Standard Time",
    "America/Chicago": "Central Standard Time",
    "America/Mexico_City": "Central Standard Time",
    "America/Denver": "Mountain Standard Time",
    "America/Phoenix": "Mountain Standard Time",
    "America/Los_Angeles": "Pacific Standard Time",
    "America/Vancouver": "Pacific Standard Time",
    "America/Bogota": "Colombia Standard Time",
    "America/Lima": "Peru Standard Time",
    "America/Santiago": "Chile Standard Time",
    "America/Argentina/Buenos_Aires": "Argentina Standard Time",
    "America/Sao_Paulo": "Brasilia Standard Time",
    "Australia/Sydney": "Australian Eastern Standard Time",
    "Pacific/Auckland": "New Zealand Standard Time",
    "Africa/Cairo": "Eastern European Standard Time",
    "Africa/Johannesburg": "South Africa Standard Time",
    "Africa/Lagos": "West Africa Standard Time",
}


def resolve_timezone_display_name(tz_name: str, tz_offset: int) -> str:
    clean = (tz_name or "").strip()
    if clean in _IANA_TIMEZONE_DISPLAY_NAMES:
        return _IANA_TIMEZONE_DISPLAY_NAMES[clean]
    if tz_offset == 0:
        return "Coordinated Universal Time"
    sign = "+" if tz_offset >= 0 else "-"
    abs_sec = abs(int(tz_offset))
    hours, rem = divmod(abs_sec, 3600)
    minutes = rem // 60
    return f"GMT{sign}{hours:02d}:{minutes:02d} Standard Time"


def build_applog_custom_bundle(
    profile: DeviceProfile,
    *,
    has_session: bool = False,
) -> dict[str, Any]:
    scale = profile.dpi / 160.0
    w_dp = round(profile.width_px / scale)
    h_dp = round(profile.height_px / scale)
    xdpi, ydpi = resolve_physical_screen_metrics(profile)
    phys_inches = math.hypot(profile.width_px / xdpi, profile.height_px / ydpi)
    logical_inches_v2 = math.hypot(profile.width_px / profile.dpi, profile.height_px / profile.dpi)
    ram_kb = int(getattr(profile, "ram_total_kb", 0) or 8_388_608)
    ram_gb = max(4, round(ram_kb / 1_000_000))
    return {
        "is_foldable": profile.is_foldable,
        "screen_height_dp": h_dp,
        "priority_region": profile.region,
        "user_period": profile.user_period,
        "is_kids_mode": 0,
        "user_mode": 1 if has_session else -1,
        "screen_inches": phys_inches,
        "dark_mode_setting_value": 1,
        "apk_last_update_time": profile.effective_apk_last_update_time,
        "filter_warn": 0,
        "web_ua": profile.web_ua,
        "screen_inches_v2": logical_inches_v2,
        "screen_width_dp": w_dp,
        "ram_size": f"{ram_gb}GB",
    }


def _build_base_applog_header(
    profile: DeviceProfile,
    *,
    aid: int,
    device_id: str,
    install_id: str,
    has_session: bool,
) -> dict[str, Any]:
    carrier_reg = (profile.carrier_region or profile.sim_region or profile.region).upper()
    return {
        "aid": aid,
        "app_language": profile.language,
        "app_name": "musical_ly",
        "app_region": profile.region,
        "app_version": (spec := get_apk_version_spec(getattr(profile, "app_version", None))).app_version,
        "app_version_minor": "",
        "ab_version": spec.app_version,
        "access": profile.access or "wifi",
        "carrier": profile.carrier,
        "carrier_region": carrier_reg,
        "cdid": profile.cdid,
        "channel": "googleplay",
        "clientudid": profile.clientudid,
        "cpu_abi": profile.cpu_abi,
        "custom": build_applog_custom_bundle(profile, has_session=has_session),
        "density_dpi": profile.dpi,
        "device_brand": profile.device_brand,
        "device_id": device_id,
        "device_manufacturer": profile.device_manufacturer,
        "device_model": profile.device_model,
        "display_density": profile.display_density,
        "display_density_v2": profile.display_density_v2,
        "display_name": "TikTok",
        "install_id": install_id,
        "language": profile.language,
        "manifest_version_code": spec.manifest_version_code,
        "mcc_mnc": profile.mcc_mnc,
        "not_request_sender": profile.not_request_sender,
        "openudid": profile.openudid,
        "os": "Android",
        "os_api": profile.os_api,
        "os_version": profile.os_version,
    }


def _enrich_applog_locale_and_sdk_header(header: dict[str, Any], profile: DeviceProfile) -> None:
    spec = get_apk_version_spec(getattr(profile, "app_version", None))
    header.update(
        {
            "package": "com.zhiliaoapp.musically",
            "platform": "Android",
            "region": profile.region,
            "release_build": resolve_spec_release_build(
                getattr(profile, "app_version", None),
                profile.release_build,
            ),
            "resolution": profile.resolution_hxw,
            "resolution_v2": profile.resolution_v2_hxw,
            "rom": profile.rom,
            "rom_version": profile.rom_version,
            "sdk_version": 1,
            "sdk_version_code": 1,
            "sdk_version_name": "5.7.1-bugfix.5.2",
            "sig_hash": profile.sig_hash,
            "sim_region": profile.sim_region,
            "sys_region": profile.region,
            "timezone": profile.tz_offset // 3600,
            "timezone_name": resolve_timezone_display_name(profile.tz_name, profile.tz_offset),
            "timezone_offset": str(profile.tz_offset),
            "tz_name": profile.tz_name,
            "tz_offset": profile.tz_offset,
            "update_version_code": spec.version_code,
            "version_code": spec.version_code,
        }
    )


def build_applog_payload(
    profile: DeviceProfile,
    *,
    aid: int = 1233,
    device_id: str = "",
    install_id: str = "",
    events_v3: list[dict[str, Any]] | None = None,
    now_ms: int | None = None,
    has_session: bool = False,
    user_unique_id: str = "",
    ab_sdk_version: str = "",
) -> dict[str, Any]:
    ts_ms = int(now_ms if now_ms is not None else time.time() * 1000)
    now_s = ts_ms // 1000
    header = _build_base_applog_header(
        profile,
        aid=aid,
        device_id=device_id,
        install_id=install_id,
        has_session=has_session,
    )
    _enrich_applog_locale_and_sdk_header(header, profile)
    if not profile.new_user_mode and not profile.guest_mode and profile.google_aid:
        header["google_aid"] = profile.google_aid
    if user_unique_id:
        header["user_unique_id"] = user_unique_id
    if ab_sdk_version:
        header["ab_sdk_version"] = ab_sdk_version
    return {
        "magic_tag": "ss_app_log",
        "header": header,
        "event_v3": list(events_v3 or []),
        "local_time": now_s,
        "_gen_time": ts_ms,
        "time_sync": {"server_time": now_s, "local_time": now_s},
        "options": {"request_from": 2},
    }


def _jitter_sleep(base_s: float) -> float:
    """Return base_s ± HEARTBEAT_JITTER_PCT using cryptographic randomness."""
    n = 10_000
    rand = secrets.randbelow(2 * n + 1) - n  # [-n, n]
    return max(60.0, base_s * (1 + HEARTBEAT_JITTER_PCT * rand / n))


class AppLogHeartbeat:
    """Async heartbeat runner for a single registered device.

    Usage::

        heartbeat = AppLogHeartbeat(sdk, store, risk_monitor)
        # run as background task:
        task = asyncio.create_task(heartbeat.run(device_id))
        # to stop gracefully:
        heartbeat.stop(device_id)
    """

    def __init__(
        self,
        sdk: object,  # TikTokSDK — avoid circular import
        store: DeviceStore,
        risk_monitor: RiskMonitor,
    ) -> None:
        self._sdk = sdk
        self._store = store
        self._risk = risk_monitor
        self._stop_flags: dict[str, bool] = {}

    def stop(self, device_id: str) -> None:
        """Signal the heartbeat loop for this device to exit after current sleep."""
        self._stop_flags[device_id] = True

    async def run(self, device_id: str) -> None:
        """Coroutine: send heartbeat every ~5 min until stop() is called."""
        self._stop_flags[device_id] = False
        failures = 0
        logger.info("Heartbeat started for device=%s", device_id)

        while not self._stop_flags.get(device_id, False):
            sleep_s = _jitter_sleep(HEARTBEAT_INTERVAL_S)
            logger.debug("Heartbeat sleeping %.1fs for device=%s", sleep_s, device_id)
            await asyncio.sleep(sleep_s)

            if self._stop_flags.get(device_id):
                break

            try:
                await self._send_heartbeat(device_id)
                failures = 0
                self._risk.record_positive(device_id, "heartbeat")
            except Exception as exc:
                failures += 1
                logger.warning(
                    "Heartbeat failed (%d/%d) device=%s: %s",
                    failures, MAX_CONSECUTIVE_FAILURES, device_id, exc,
                )
                if failures >= MAX_CONSECUTIVE_FAILURES:
                    logger.error(
                        "Heartbeat paused after %d consecutive failures for device=%s",
                        failures, device_id,
                    )
                    self._store.set_status(device_id, "paused")
                    break

        logger.info("Heartbeat stopped for device=%s", device_id)
        self._stop_flags.pop(device_id, None)

    async def _send_heartbeat(self, device_id: str) -> None:
        """Send app_alert_check — the lightest keep-alive endpoint."""
        dev = self._store.get(device_id)
        if dev is None:
            raise ValueError(f"Device not found: {device_id}")

        loop = asyncio.get_running_loop()
        if hasattr(self._sdk, "send_app_alert_check"):
            resp: ApiResponse = await loop.run_in_executor(
                None,
                lambda: self._sdk.send_app_alert_check(),  # type: ignore[attr-defined]
            )
        else:
            resp = await loop.run_in_executor(
                None,
                lambda: self._sdk.call(  # type: ignore[attr-defined]
                    "GET",
                    "/service/2/app_alert_check/",
                ),
            )
        self._risk.check_response(resp, device_id, endpoint="/service/2/app_alert_check/")
        logger.debug(
            "Heartbeat ok device=%s status=%d trust=%d",
            device_id, resp.status_code, self._store.get_trust_score(device_id),
        )
