"""Risk Signal Monitor — Module 7 of Device Trust System.

Analyses every ApiResponse for TikTok risk signals and updates DeviceStore
trust_score accordingly. Detects shadowban, rate limiting, and hard blocks
before the device gets permanently flagged.

Sources:
  - akitaonrails/tiktok_analysis 14-v47-data-inventory-and-dns-blocking.md
  - Bytecode: RiskUtil.java, SecurityGuard response parsing
  - Live MuMu capture of risk=1 responses during rapid-fire testing
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
import urllib.parse

if TYPE_CHECKING:
    from .device_store import DeviceStore
    from .protocols import ApiResponse

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class RiskSignal:
    name: str
    severity: str      # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    trust_delta: int
    risk_flag: str     # written to device.risk_flags[]
    description: str


# ---------------------------------------------------------------------------
# Signal definitions — ordered from most to least severe
# ---------------------------------------------------------------------------
_SIGNALS: list[RiskSignal] = [
    # Hard server blocks
    RiskSignal("resp_risk_2",     "CRITICAL", -100, "risk_2",         "Server returned risk=2 (hard ban)"),
    RiskSignal("resp_captcha",    "CRITICAL", -80,  "captcha",        "CAPTCHA challenge in response"),
    RiskSignal("http_403",        "HIGH",     -50,  "http_403",       "HTTP 403 Forbidden"),
    RiskSignal("resp_risk_1",     "HIGH",     -50,  "risk_1",         "Server returned risk=1 (suspicious)"),
    RiskSignal("follow_blocked",  "HIGH",     -40,  "follow_blocked", "Follow action returned error"),
    RiskSignal("shadowban",       "HIGH",     -40,  "shadowban",      "Shadowban detected (empty feed x3)"),
    RiskSignal("http_401",        "MEDIUM",   -20,  "http_401",       "HTTP 401 Unauthorized"),
    RiskSignal("rate_limited",    "MEDIUM",   -15,  "rate_limited",   "Rate-limit header present"),
    RiskSignal("empty_feed",      "MEDIUM",   -10,  "empty_feed",     "Feed returned 0 items (possible shadowban)"),
    RiskSignal("comment_filtered","MEDIUM",   -10,  "comment_filtered","Comment was filtered/hidden"),
    RiskSignal("http_429",        "LOW",      -5,   "http_429",       "HTTP 429 Too Many Requests"),
]

_SIGNAL_BY_FLAG: dict[str, RiskSignal] = {s.risk_flag: s for s in _SIGNALS}
_POSITIVE_EVENTS: dict[str, int] = {
    "registered":        5,
    "log_settings_ok":  10,
    "first_feed":       15,
    "heartbeat":         2,
    "day_7_bonus":      20,
    "login_ok":         30,
}


class RiskMonitor:
    """Stateless analyser — call check_response() after every ApiResponse."""

    # Number of consecutive empty feed responses before marking shadowban
    EMPTY_FEED_SHADOWBAN_THRESHOLD = 3

    def __init__(self, store: DeviceStore) -> None:
        self._store = store
        self._empty_feed_counts: dict[str, int] = {}

    def check_response(
        self,
        resp: ApiResponse,
        device_id: str,
        endpoint: str = "",
    ) -> list[RiskSignal]:
        """Analyse response, update trust score, return triggered signals."""
        triggered: list[RiskSignal] = []

        # HTTP-level signals
        triggered += self._check_http_status(resp, device_id, endpoint)

        # JSON body signals
        if isinstance(resp.json_data, dict):
            triggered += self._check_json_body(resp.json_data, device_id, endpoint)

        # Feed-specific: empty feed tracking
        if "/feed" in endpoint or "/aweme/v2/feed" in endpoint:
            triggered += self._check_empty_feed(resp, device_id)

        # Log and update store for each triggered signal
        for signal in triggered:
            logger.warning(
                "Risk signal [%s] severity=%s delta=%d device=%s endpoint=%s",
                signal.name, signal.severity, signal.trust_delta, device_id, endpoint,
            )
            self._store.update_trust(
                device_id,
                delta=signal.trust_delta,
                event=f"risk_{signal.name}",
                event_data={"endpoint": endpoint, "severity": signal.severity},
                risk_flag=signal.risk_flag,
            )

        return triggered

    def record_positive(self, device_id: str, event_key: str) -> int:
        """Record a positive trust event (registered, heartbeat, etc.)."""
        delta = _POSITIVE_EVENTS.get(event_key, 0)
        mark_first_feed = event_key == "first_feed"
        mark_applog = event_key == "heartbeat"
        new_score = self._store.update_trust(
            device_id,
            delta=delta,
            event=event_key,
            mark_first_feed=mark_first_feed,
            mark_applog=mark_applog,
        )
        logger.info("Positive event [%s] delta=+%d device=%s new_score=%d",
                    event_key, delta, device_id, new_score)
        return new_score

    def is_shadowbanned(self, device_id: str) -> bool:
        """True if device has accumulated shadowban risk flag."""
        dev = self._store.get(device_id)
        return dev is not None and "shadowban" in dev.risk_flags

    def is_banned(self, device_id: str) -> bool:
        """True if device has risk_2 flag (hard ban)."""
        dev = self._store.get(device_id)
        return dev is not None and "risk_2" in dev.risk_flags

    # ------------------------------------------------------------------
    # Private checkers
    # ------------------------------------------------------------------

    def _check_http_status(
        self, resp: ApiResponse, device_id: str, endpoint: str = ""
    ) -> list[RiskSignal]:
        triggered = []
        code = resp.status_code
        raw_target = (endpoint or getattr(resp, "url", "") or "").strip()
        parsed_path = urllib.parse.urlparse(raw_target).path.rstrip("/")
        if code == 403 and parsed_path.endswith("/service/2/dsign"):
            return triggered
        if (
            code == 403
            and parsed_path.endswith("/service/2/log_settings")
            and isinstance(getattr(resp, "json_data", None), dict)
            and resp.json_data.get("code") == 40006
        ):
            return triggered
        flag_map = {403: "http_403", 401: "http_401", 429: "http_429"}
        if code in flag_map:
            sig = _SIGNAL_BY_FLAG[flag_map[code]]
            triggered.append(sig)
        # Rate limit header
        if "x-rate-limit-remaining" in resp.headers:
            remaining = resp.headers.get("x-rate-limit-remaining", "1")
            if remaining.isdigit() and int(remaining) < 5:
                triggered.append(_SIGNAL_BY_FLAG["rate_limited"])
        return triggered

    def _check_json_body(
        self, body: dict[str, Any], device_id: str, endpoint: str
    ) -> list[RiskSignal]:
        triggered = []
        risk = body.get("risk") or body.get("risk_code")
        if risk == 2 or risk == "2":
            triggered.append(_SIGNAL_BY_FLAG["risk_2"])
        elif risk == 1 or risk == "1":
            triggered.append(_SIGNAL_BY_FLAG["risk_1"])
        # Captcha challenge
        raw_sc = body.get("status_code") or body.get("error_code")
        inner = body.get("data") if isinstance(body.get("data"), dict) else {}
        inner_sc = inner.get("error_code") or inner.get("status_code")
        if (
            body.get("verify_type")
            or body.get("captcha")
            or body.get("need_verify")
            or body.get("verify_center_decision_conf")
            or body.get("verify_event")
            or raw_sc in (1101, 1102, 1103, 1104, 1105, 1106, 1107, 10000, 10001)
            or inner_sc in (1101, 1102, 1103, 1104, 1105, 1106, 1107, 10000, 10001)
        ):
            triggered.append(_SIGNAL_BY_FLAG["captcha"])
        # Follow blocked
        if "follow" in endpoint and body.get("status_code") not in (0, None):
            triggered.append(_SIGNAL_BY_FLAG["follow_blocked"])
        return triggered

    def _check_empty_feed(self, resp: ApiResponse, device_id: str) -> list[RiskSignal]:
        triggered = []
        if isinstance(resp.json_data, dict):
            items = resp.json_data.get("aweme_list") or resp.json_data.get("item_list") or []
            if isinstance(items, list) and len(items) == 0:
                count = self._empty_feed_counts.get(device_id, 0) + 1
                self._empty_feed_counts[device_id] = count
                triggered.append(_SIGNAL_BY_FLAG["empty_feed"])
                if count >= self.EMPTY_FEED_SHADOWBAN_THRESHOLD:
                    triggered.append(_SIGNAL_BY_FLAG["shadowban"])
                    self._empty_feed_counts[device_id] = 0  # reset counter
            else:
                self._empty_feed_counts[device_id] = 0  # got items, reset
        return triggered
