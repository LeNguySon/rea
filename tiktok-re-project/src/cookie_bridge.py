"""Browser Cookie to Mobile Native Device Session Bridge, Token Beat v2 & Session Elevation.

Distilled from `D:\\Androiky\\sdk\\python\\androiky_sdk` (`v4.118.0` .. `v4.120.6`):
- `tiktok_cookie_bridge.py`: Multi-format browser cookie parser (`Header`, `Cookie-Editor JSON`,
  `Netscape cookies.txt`, `Python dict`, `32-hex sessionid`), cross-region EU Project Clover
  (`no1a` / `ie` / `eu` / `maliva` / `alieu`) TLB cookie sanitizer (`tt-target-idc`,
  `tt-target-idc-sign`, `tt_session_tlb_tag`), and physical device ADB / WebView SQLite injector.
- `tiktok_token_beat_manager.py`: `/passport/token/beat/`, `/passport/token/beat/v2/`,
  `/passport/account/info/v2/`, and `/passport/web/account/info/` fallback with multi-cluster
  Akamai WAF (`tt_block: 2022` / HTTP 403/502) failover and REE NIST P-256 ECDSA `TicketGuard v3`.
- `tiktok_session_elevation.py`: Bridges Web Sessions (`aid=1459` / `.tiktok.com`) into Mobile
  Native Sessions (`aid=1233` / `.tiktokv.com` & `.tiktokv.eu`), binds a persistent Tier-1
  Android `DeviceProfile` + `(device_id, install_id)` + `ecdsa_private_key_hex` in SQLite
  `DeviceStore`, harvests mobile `X-Tt-Token`, `odin_tt`, `sec_user_id`, `uid_tt`, `store-idc`,
  and `store-country-code`, and promotes the device for authenticated mobile actions.
- `tiktok_batch_profile_importer.py`: Batch extraction and optional Windows DPAPI
  (`b"TAVM.secret-field.v1"`) decryption from external account SQLite databases
  (e.g., `D:\\TictokUpload411\\data\\app.db`).
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, field, replace
import hashlib
import json
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import time
from typing import TYPE_CHECKING, Any, Final
import urllib.parse

from .api_catalog import (
    HOST_AMER_USEAST1A,
    HOST_AMER_USEAST2A,
    HOST_APAC_ALISG,
    HOST_EU_CLOVER_NO1A,
    HOST_GLOBAL_VA,
    HOST_US_ENCLAVE5,
    HOST_WEB_TIKTOK,
    Endpoints,
    resolve_regional_host,
)
from .device_register import (
    DeviceProfile,
    DeviceRegistrationResult,
    TikTokDeviceRegistrar,
    _REGION_LOCALE_MAP,
    generate_realistic_device,
)
from .protocols import ApiResponse
from .sensor_profile import SensorProfile
from .transport_pipeline import (
    _WEB_ONLY_BROWSER_COOKIES,
    _WEB_ONLY_COOKIE_PREFIXES,
    is_web_only_cookie_name,
    strip_web_only_cookies,
)

if TYPE_CHECKING:
    from .sdk import TikTokSDK

_DPAPI_PREFIX: Final[str] = "dpapi:v1:"
_TAVM_DPAPI_ENTROPY: Final[bytes] = b"TAVM.secret-field.v1"

_MOBILE_COOKIE_DOMAINS: Final[tuple[str, ...]] = (
    ".tiktokv.com",
    ".tiktokv.eu",
    ".tiktokv.us",
    ".tiktok.com",
)

_FALLBACK_PASSPORT_CLUSTERS: Final[tuple[str, ...]] = (
    HOST_AMER_USEAST2A,
    HOST_AMER_USEAST1A,
    HOST_US_ENCLAVE5,
    HOST_APAC_ALISG,
    HOST_GLOBAL_VA,
    HOST_EU_CLOVER_NO1A,
)

_EU_CLOVER_IDCS: Final[frozenset[str]] = frozenset({"no1a", "ie", "eu", "alieu"})
_EU_CLOVER_COMPATIBLE_TARGET_IDCS: Final[frozenset[str]] = frozenset({
    "no1a",
    "ie",
    "eu",
    "alieu",
    "us-eastred",
    "useastred",
})
_TLB_ROUTING_COOKIES: Final[frozenset[str]] = frozenset({
    "tt-target-idc",
    "tt-target-idc-sign",
    "tt_session_tlb_tag",
})
def is_web_tiktok_host(url_or_host: str | None) -> bool:
    raw = str(url_or_host or "").strip()
    if not raw:
        return False
    parsed_host = urllib.parse.urlparse(raw).hostname if "://" in raw else raw.split(":", 1)[0].split("/", 1)[0]
    host = (parsed_host or "").strip().lower()
    return host == "tiktok.com" or host.endswith(".tiktok.com")


_strip_web_only_cookies = strip_web_only_cookies


def _purge_web_only_cookies_from_sdk(sdk: Any) -> None:
    keys_to_drop: set[str] = set(_WEB_ONLY_BROWSER_COOKIES)
    jar = getattr(sdk, "cookie_jar", None)
    client = getattr(sdk, "client", None)
    if jar is not None and hasattr(jar, "export_dict"):
        for k in jar.export_dict():
            if is_web_only_cookie_name(k):
                keys_to_drop.add(k)
    if client is not None and hasattr(client, "export_cookies"):
        for k in client.export_cookies():
            if is_web_only_cookie_name(k):
                keys_to_drop.add(k)
    if jar is not None and hasattr(jar, "delete_cookie"):
        for k in keys_to_drop:
            jar.delete_cookie(k)
    if client is not None and hasattr(client, "delete_cookies"):
        client.delete_cookies(sorted(keys_to_drop))


def _parse_passport_app_id(raw_value: Any) -> int:
    if isinstance(raw_value, bool):
        return 0
    if isinstance(raw_value, int):
        return raw_value if raw_value > 0 else 0
    s = str(raw_value or "").strip()
    return int(s) if s.isdigit() else 0


def _has_server_issued_d_ticket(headers: dict[str, Any] | None) -> bool:
    if not headers:
        return False
    for hk, hv in headers.items():
        if str(hk or "").strip().lower() not in ("set-cookie", "x-ss-set-cookie"):
            continue
        values = hv if isinstance(hv, (list, tuple)) else [hv]
        for entry in values:
            text = str(entry or "")
            for part in re.split(r",(?=\s*[A-Za-z0-9_.\-]+\s*=)", text):
                low_part = part.lower()
                if "max-age=0" in low_part or "1970" in low_part:
                    continue
                first_pair = part.split(";", 1)[0]
                if "=" not in first_pair:
                    continue
                ck_name, ck_val = first_pair.split("=", 1)
                if ck_name.strip().lower() == "d_ticket" and ck_val.strip():
                    return True
    return False


def decode_ucp_v1_token(ucp_value: str) -> dict[str, Any]:
    """Decode TikTok Unified Cookie Passport (`sid_ucp_v1` / `ssid_ucp_v1`) or v3.0.1 `x-tt-token` protobuf trailer.

    Format observed in live EU Project Clover (`no1a`) sessions:
    - Cookie: `1.0.1-<base64url_protobuf>`
      Contains 40-hex SHA1 key prefix, field 1 varint `user_id` (64-bit), field 2 varint `issued_at`,
      field 3 string `origin_idc` (e.g. `useast2b`), field 4 32-hex `session_id`, field 6 `ed25519_sig`,
      and trailing app tag (`tiktok`).
    """
    clean = (ucp_value or "").strip()
    if not clean:
        return {}
    version = ""
    raw_bytes = b""
    try:
        if "--" in clean and clean.endswith("-3.0.1"):
            version = "3.0.1"
            hex_part = clean.split("--", 1)[1].rsplit("-3.0.1", 1)[0]
            raw_bytes = bytes.fromhex(hex_part)
        elif "-" in clean:
            version, b64_part = clean.split("-", 1)
            padded = b64_part + "=" * (-len(b64_part) % 4)
            raw_bytes = base64.urlsafe_b64decode(padded)
        else:
            return {}
    except Exception:
        return {}

    result: dict[str, Any] = {"version": version, "byte_length": len(raw_bytes)}
    # Extract 40-char hex key hash if present at start
    m_sha1 = re.search(rb"([0-9a-f]{40})", raw_bytes)
    if m_sha1:
        result["key_sha1"] = m_sha1.group(1).decode("ascii")
    # Extract 32-char hex session_id (protobuf field 4: tag 0x22 = '"', length 0x20 = ' ')
    m_sess = re.search(rb'" ([0-9a-f]{32})', raw_bytes) or re.search(
        rb"(?<![0-9a-f])([0-9a-f]{32})(?![0-9a-f])", raw_bytes
    )
    if m_sess:
        result["session_id"] = m_sess.group(1).decode("ascii")
    # Extract origin IDC after protobuf tag 0x1a (field 3 string)
    m_idc = re.search(rb"\x1a([\x04-\x10])([a-z0-9_-]{4,16})", raw_bytes)
    if m_idc:
        idc_len = m_idc.group(1)[0]
        result["origin_idc"] = m_idc.group(2)[:idc_len].decode("ascii", errors="ignore")
    # Decode protobuf field 1 varint (0x08 followed by 64-bit varint user_id) inside submessage "\n\""
    idx_sub = raw_bytes.find(b'\n"\x08')
    if idx_sub != -1:
        pos = idx_sub + 3
        val = 0
        shift = 0
        while pos < len(raw_bytes):
            b = raw_bytes[pos]
            val |= (b & 0x7F) << shift
            pos += 1
            shift += 7
            if not (b & 0x80) or shift > 70:
                break
        if val > 10_000_000_000:
            result["user_id"] = str(val)
    return result


@dataclass(frozen=True, slots=True)
class NormalizedSessionCookies:
    """Normalized container for TikTok session and security cookies bridged from browser to mobile."""

    session_id: str
    sessionid_ss: str
    sid_tt: str
    sid_guard: str
    uid_tt: str
    uid_tt_ss: str
    passport_csrf_token: str
    store_idc: str = "alisg"
    store_country_code: str = "us"
    odin_tt: str = ""
    tt_chain_token: str = ""
    ms_token: str = ""
    ttwid: str = ""
    multi_sids: str = ""
    cmpl_token: str = ""
    d_ticket: str = ""
    install_id: str = ""
    numeric_user_id: str = ""
    store_country_sign: str = ""
    sid_ucp_v1: str = ""
    ssid_ucp_v1: str = ""
    s_v_web_id: str = ""
    tt_csrf_token: str = ""
    last_login_method: str = ""
    sotl_auth_nonces: dict[str, str] = field(default_factory=dict)
    extra_cookies: dict[str, str] = field(default_factory=dict)

    def should_strip_tlb_cookie(self, key: str) -> bool:
        """Check if a cross-region web TLB routing cookie conflicts with EU Project Clover or store-idc."""
        if key not in _TLB_ROUTING_COOKIES:
            return False
        idc = self.store_idc.strip().lower()
        target_idc = self.extra_cookies.get("tt-target-idc", "").strip().lower()
        if idc in _EU_CLOVER_IDCS:
            return target_idc not in _EU_CLOVER_COMPATIBLE_TARGET_IDCS
        return bool(idc and target_idc and idc != target_idc)

    def resolve_target_cluster(self) -> str:
        """Resolve optimal mobile gateway cluster matching `store-idc` and `store-country-code`."""
        return resolve_regional_host(
            region=self.store_country_code.upper() if self.store_country_code else "US",
            store_idc=self.store_idc,
            host_type="api",
        )

    def to_mobile_dict(self, *, strip_conflicting_tlb: bool = True) -> dict[str, str]:
        """Compile mobile-ready cookie dictionary with sanitized TLB tags and mobile session keys."""
        primary: dict[str, str] = {
            "sessionid": self.session_id,
            "sessionid_ss": self.sessionid_ss,
            "sid_tt": self.sid_tt,
            "sid_guard": self.sid_guard,
            "uid_tt": self.uid_tt,
            "uid_tt_ss": self.uid_tt_ss,
            "passport_csrf_token": self.passport_csrf_token,
            "passport_csrf_token_default": self.passport_csrf_token,
            "store-idc": self.store_idc,
            "store-country-code": self.store_country_code,
            "store-country-code-src": "uid",
        }
        if self.odin_tt:
            primary["odin_tt"] = self.odin_tt
        if self.install_id:
            primary["install_id"] = self.install_id
        if self.multi_sids:
            primary["multi_sids"] = self.multi_sids
        elif self.uid_tt and self.session_id:
            primary["multi_sids"] = f"{self.uid_tt}%3A{self.session_id}"
        if self.cmpl_token:
            primary["cmpl_token"] = self.cmpl_token
        if self.d_ticket:
            primary["d_ticket"] = self.d_ticket
        if self.ms_token:
            primary["msToken"] = self.ms_token

        merged = {k: v for k, v in primary.items() if v}
        for k, v in self.extra_cookies.items():
            if not k or not v or k in merged:
                continue
            k_low = k.lower()
            if k_low in _WEB_ONLY_BROWSER_COOKIES or k_low.startswith(_WEB_ONLY_COOKIE_PREFIXES):
                continue
            if strip_conflicting_tlb and self.should_strip_tlb_cookie(k):
                continue
            merged[k] = v
        merged.setdefault("tt_ticket_guard_has_set_public_key", "1")
        return merged

    def to_dict(self) -> dict[str, str]:
        """Convert normalized cookies into flat string dictionary (preserving all extra cookies)."""
        d = self.to_mobile_dict(strip_conflicting_tlb=False)
        if self.ttwid:
            d["ttwid"] = self.ttwid
        d.update({k: v for k, v in self.extra_cookies.items() if k and v})
        return d

    def to_cookie_header(self, *, mobile_sanitized: bool = True) -> str:
        """Compile cookies into an RFC 6265 `Cookie` request header string."""
        source = self.to_mobile_dict(strip_conflicting_tlb=mobile_sanitized)
        return "; ".join(f"{k}={v}" for k, v in source.items() if v)

    def to_mobile_cookie_header(self) -> str:
        """Return sanitized mobile `Cookie` header without conflicting cross-region TLB tags."""
        return self.to_cookie_header(mobile_sanitized=True)


class TikTokCookieBridgeNormalizer:
    """Multi-format parser & normalizer transforming browser cookies into mobile session cookies.

    Supports:
    1. Raw HTTP `Cookie` header string (`"sessionid=...; sid_tt=...; store-idc=alisg"`)
    2. Cookie-Editor / EditThisCookie JSON array (`[{"name": "sessionid", "value": "..."}, ...]`)
    3. JSON dictionary string or Python `dict[str, Any]` (`{"sessionid": "..."}`)
    4. Netscape `cookies.txt` tab-separated lines (`".tiktok.com\tTRUE\t/\tTRUE\t0\tsessionid\t..."`)
    5. Multi-column account pipe/colon line (`"uid|user|pass|sessionid=...; sid_tt=..."`)
    6. Bare 32-character hexadecimal `sessionid` string (`"6d85ec92382447daa0ffc5777ecb3748"`)
    """

    _HEX_32_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]{32}$")

    @classmethod
    def _parse_cookie_header_string(cls, header_str: str) -> dict[str, str]:
        cookies: dict[str, str] = {}
        cleaned = header_str.strip()
        if cleaned.lower().startswith("cookie:"):
            cleaned = cleaned[7:].strip()
        # Handle pipe-delimited account export lines where one column is a cookie header
        if "|" in cleaned and ";" in cleaned:
            for col in cleaned.split("|"):
                if "=" in col and ("sessionid" in col or "sid_tt" in col or ";" in col):
                    cleaned = col.strip()
                    break
        for part in cleaned.split(";"):
            part = part.strip()
            if not part or "=" not in part:
                continue
            k, v = part.split("=", 1)
            key_clean = k.strip()
            val_clean = v.strip().strip('"')
            if key_clean:
                cookies[key_clean] = val_clean
        return cookies

    @classmethod
    def _parse_netscape_cookies_txt(cls, text: str) -> dict[str, str]:
        cookies: dict[str, str] = {}
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("#HttpOnly_"):
                line = line[len("#HttpOnly_"):]
            elif line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) >= 7:
                name = parts[5].strip()
                value = parts[6].strip()
                if name:
                    cookies[name] = value
        return cookies

    @classmethod
    def _parse_cookie_editor_json(cls, json_payload: Any) -> dict[str, str]:
        cookies: dict[str, str] = {}
        if isinstance(json_payload, list):
            for item in json_payload:
                if isinstance(item, dict) and "name" in item and "value" in item:
                    cookies[str(item["name"]).strip()] = str(item["value"]).strip()
        elif isinstance(json_payload, dict):
            # Support nested {"cookies": [...]} or flat {"sessionid": "..."}
            if "cookies" in json_payload and isinstance(json_payload["cookies"], (list, dict)):
                return cls._parse_cookie_editor_json(json_payload["cookies"])
            for k, v in json_payload.items():
                if v is not None:
                    cookies[str(k).strip()] = str(v).strip()
        return cookies

    @classmethod
    def extract_raw_cookie_map(
        cls,
        raw: str | list[dict[str, Any]] | dict[str, Any],
    ) -> dict[str, str]:
        """Discriminate any browser cookie format and return a flat `name -> value` dictionary."""
        if isinstance(raw, (list, dict)):
            return cls._parse_cookie_editor_json(raw)

        raw_str = str(raw or "").strip()
        if not raw_str:
            return {}

        if cls._HEX_32_RE.match(raw_str):
            return {"sessionid": raw_str.lower()}

        if (raw_str.startswith("[") and raw_str.endswith("]")) or (
            raw_str.startswith("{") and raw_str.endswith("}")
        ):
            try:
                parsed_json = json.loads(raw_str)
                return cls._parse_cookie_editor_json(parsed_json)
            except Exception:
                pass

        if "\t" in raw_str and ("\n" in raw_str or raw_str.count("\t") >= 6):
            netscape = cls._parse_netscape_cookies_txt(raw_str)
            if netscape:
                return netscape

        return cls._parse_cookie_header_string(raw_str)

    @classmethod
    def normalize(
        cls,
        raw_input: str | list[dict[str, Any]] | dict[str, Any],
        *,
        default_store_idc: str = "alisg",
        default_country_code: str = "us",
        install_id: str = "",
    ) -> NormalizedSessionCookies:
        """Transform raw browser cookies of any format into mobile-ready `NormalizedSessionCookies`."""
        raw_map = cls.extract_raw_cookie_map(raw_input)
        session_id = (
            raw_map.get("sessionid")
            or raw_map.get("session_id")
            or raw_map.get("sessionid_ss")
            or raw_map.get("sid_tt")
            or ""
        ).strip()
        sessionid_ss = (raw_map.get("sessionid_ss") or session_id).strip()
        sid_tt = (raw_map.get("sid_tt") or session_id).strip()

        uid_tt = (
            raw_map.get("uid_tt")
            or raw_map.get("uid_tt_ss")
            or raw_map.get("user_id")
            or ""
        ).strip()
        uid_tt_ss = (raw_map.get("uid_tt_ss") or uid_tt).strip()

        sid_guard = (raw_map.get("sid_guard") or "").strip()
        if not sid_guard and session_id:
            now_ts = int(time.time())
            exp_str = time.strftime("%a, %d-%b-%Y %H:%M:%S GMT", time.gmtime(now_ts + 15552000))
            sid_guard = f"{session_id}%7C{now_ts}%7C15552000%7C{urllib.parse.quote(exp_str)}"
        elif sid_guard and not uid_tt and "|" in urllib.parse.unquote(sid_guard):
            pass

        passport_csrf = (
            raw_map.get("passport_csrf_token")
            or raw_map.get("passport_csrf_token_default")
            or (secrets.token_hex(16) if session_id else "")
        ).strip()

        raw_map_ci = {str(k).strip().lower(): v for k, v in raw_map.items() if k is not None}
        sid_ucp_v1 = (raw_map.get("sid_ucp_v1") or raw_map_ci.get("sid_ucp_v1") or "").strip()
        ssid_ucp_v1 = (raw_map.get("ssid_ucp_v1") or raw_map_ci.get("ssid_ucp_v1") or "").strip()
        ucp_meta = decode_ucp_v1_token(sid_ucp_v1 or ssid_ucp_v1) if (sid_ucp_v1 or ssid_ucp_v1) else {}

        raw_idc = (
            raw_map.get("store-idc")
            or raw_map.get("tt-target-idc")
            or str(ucp_meta.get("origin_idc") or "")
            or default_store_idc
            or "alisg"
        ).strip().lower()
        if raw_idc in ("eu-ttp2", "eu-ttp", "ie", "no1a", "alieu", "maliva"):
            store_idc = "no1a" if raw_idc in ("eu-ttp2", "eu-ttp", "no1a", "ie") else raw_idc
        else:
            store_idc = raw_idc

        raw_country = (raw_map.get("store-country-code") or "").strip().lower()
        if len(raw_country) > 2 and "-" in raw_country:
            raw_country = raw_country.split("-", 1)[0].strip().lower()
        fallback_country = (default_country_code or "us").strip().lower()
        if len(fallback_country) > 2 and "-" in fallback_country:
            fallback_country = fallback_country.split("-", 1)[0].strip().lower()
        if re.fullmatch(r"[a-z]{2}", raw_country):
            store_country = raw_country
        elif re.fullmatch(r"[a-z]{2}", fallback_country):
            store_country = fallback_country
        else:
            store_country = "us"

        odin_tt = (raw_map.get("odin_tt") or "").strip()
        if not odin_tt and session_id:
            odin_tt = hashlib.sha512(f"odin_tt:{session_id}:{uid_tt}".encode("utf-8")).hexdigest()

        eff_iid = (install_id or raw_map.get("install_id") or "").strip()
        multi_sids = (raw_map.get("multi_sids") or "").strip()
        if not multi_sids and uid_tt and session_id:
            multi_sids = f"{uid_tt}%3A{session_id}"

        cmpl_token = (raw_map.get("cmpl_token") or "").strip()
        d_ticket = (raw_map.get("d_ticket") or "").strip()
        tt_chain = (raw_map.get("tt_chain_token") or "").strip()
        ms_tok = (raw_map.get("msToken") or raw_map.get("ms_token") or "").strip()
        ttwid = (raw_map.get("ttwid") or "").strip()
        store_country_sign = (raw_map.get("store-country-sign") or "").strip()
        s_v_web_id = (raw_map.get("s_v_web_id") or "").strip()
        tt_csrf_token = (raw_map.get("tt_csrf_token") or "").strip()
        last_login_method = (raw_map.get("last_login_method") or "").strip()

        numeric_user_id = ""
        if uid_tt.isdigit():
            numeric_user_id = uid_tt
        elif multi_sids:
            unq_multi = urllib.parse.unquote(multi_sids)
            if ":" in unq_multi:
                cand_uid = unq_multi.split(":", 1)[0].strip()
                if cand_uid.isdigit():
                    numeric_user_id = cand_uid
        if not numeric_user_id and str(ucp_meta.get("user_id", "")).isdigit():
            numeric_user_id = str(ucp_meta["user_id"])

        sotl_nonces = {
            k: v
            for k, v in raw_map.items()
            if str(k).strip().lower().startswith("passport-sotl-auth-token-nonce_") and v
        }

        known_keys = {
            "sessionid",
            "session_id",
            "sessionid_ss",
            "sid_tt",
            "sid_guard",
            "uid_tt",
            "uid_tt_ss",
            "user_id",
            "passport_csrf_token",
            "passport_csrf_token_default",
            "store-idc",
            "store-country-code",
            "store-country-code-src",
            "odin_tt",
            "tt_chain_token",
            "msToken",
            "ms_token",
            "ttwid",
            "multi_sids",
            "cmpl_token",
            "d_ticket",
            "install_id",
        }
        extras = {k: v for k, v in raw_map.items() if k not in known_keys and v}

        return NormalizedSessionCookies(
            session_id=session_id,
            sessionid_ss=sessionid_ss,
            sid_tt=sid_tt,
            sid_guard=sid_guard,
            uid_tt=uid_tt,
            uid_tt_ss=uid_tt_ss,
            passport_csrf_token=passport_csrf,
            store_idc=store_idc,
            store_country_code=store_country,
            odin_tt=odin_tt,
            tt_chain_token=tt_chain,
            ms_token=ms_tok,
            ttwid=ttwid,
            multi_sids=multi_sids,
            cmpl_token=cmpl_token,
            d_ticket=d_ticket,
            install_id=eff_iid,
            numeric_user_id=numeric_user_id,
            store_country_sign=store_country_sign,
            sid_ucp_v1=sid_ucp_v1,
            ssid_ucp_v1=ssid_ucp_v1,
            s_v_web_id=s_v_web_id,
            tt_csrf_token=tt_csrf_token,
            last_login_method=last_login_method,
            sotl_auth_nonces=sotl_nonces,
            extra_cookies=extras,
        )


class TikTokRealDeviceCookieBridge:
    """Bridges normalized session cookies into physical Android devices/emulators via ADB & WebView SQLite."""

    _SAFE_COOKIE_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[!#$%&*+\-.^_`|~0-9A-Za-z]+$")
    _SAFE_DOMAIN_RE: Final[re.Pattern[str]] = re.compile(r"^\.?[A-Za-z0-9.\-]+$")
    _SAFE_SERIAL_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._:\-]+$")
    _SAFE_PKG_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")

    @staticmethod
    def _sql_quote(raw: str) -> str:
        cleaned = str(raw).replace("\x00", "").replace("\r", "").replace("\n", "")
        return "'" + cleaned.replace("'", "''") + "'"

    @classmethod
    def _validate_adb_targets(cls, serial: str, package_name: str) -> None:
        if serial and not cls._SAFE_SERIAL_RE.fullmatch(serial):
            raise ValueError(f"Invalid ADB serial: {serial!r}")
        if not cls._SAFE_PKG_RE.fullmatch(package_name):
            raise ValueError(f"Invalid Android package name: {package_name!r}")

    _CHROMIUM_EPOCH_OFFSET_SEC: Final[int] = 11_644_473_600

    def generate_sqlite_cookie_sql(
        self,
        cookies: NormalizedSessionCookies,
        domain: str = ".tiktok.com",
        path: str = "/",
    ) -> str:
        """Generate idempotent SQLite statements for Chromium / Android WebView `Cookies` table."""
        if not self._SAFE_DOMAIN_RE.fullmatch(domain):
            raise ValueError(f"Invalid cookie domain: {domain!r}")
        if not path.startswith("/") or any(ch in path for ch in ("\x00", "\r", "\n")):
            raise ValueError(f"Invalid cookie path: {path!r}")
        now_us = (int(time.time()) + self._CHROMIUM_EPOCH_OFFSET_SEC) * 1_000_000
        exp_us = now_us + (180 * 86400 * 1_000_000)
        q_domain = self._sql_quote(domain)
        q_path = self._sql_quote(path)
        statements = [
            "CREATE TABLE IF NOT EXISTS meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);",
            "INSERT OR IGNORE INTO meta(key, value) VALUES('mmap_status', '-1');",
            "INSERT OR IGNORE INTO meta(key, value) VALUES('version', '18');",
            "INSERT OR IGNORE INTO meta(key, value) VALUES('last_compatible_version', '18');",
            (
                "CREATE TABLE IF NOT EXISTS cookies("
                "creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, "
                "top_frame_site_key TEXT NOT NULL, name TEXT NOT NULL, "
                "value TEXT NOT NULL, encrypted_value BLOB NOT NULL, "
                "path TEXT NOT NULL, expires_utc INTEGER NOT NULL, "
                "is_secure INTEGER NOT NULL, is_httponly INTEGER NOT NULL, "
                "last_access_utc INTEGER NOT NULL, has_expires INTEGER NOT NULL, "
                "is_persistent INTEGER NOT NULL, priority INTEGER NOT NULL, "
                "samesite INTEGER NOT NULL, source_scheme INTEGER NOT NULL, "
                "source_port INTEGER NOT NULL, is_same_party INTEGER NOT NULL, "
                "last_update_utc INTEGER NOT NULL);"
            ),
            "CREATE UNIQUE INDEX IF NOT EXISTS cookies_unique_index ON cookies(host_key, top_frame_site_key, name, path);",
        ]
        for name, val in cookies.to_mobile_dict().items():
            if not self._SAFE_COOKIE_NAME_RE.fullmatch(str(name)):
                continue
            q_name = self._sql_quote(str(name))
            q_val = self._sql_quote(str(val))
            statements.append(
                f"INSERT OR REPLACE INTO cookies (creation_utc, host_key, top_frame_site_key, name, value, "
                f"encrypted_value, path, expires_utc, is_secure, is_httponly, last_access_utc, has_expires, "
                f"is_persistent, priority, samesite, source_scheme, source_port, is_same_party, last_update_utc) "
                f"VALUES ({now_us}, {q_domain}, '', {q_name}, {q_val}, X'', {q_path}, {exp_us}, 1, 1, "
                f"{now_us}, 1, 1, 1, -1, 2, 443, 0, {now_us});"
            )
        return "\n".join(statements)

    def generate_adb_injection_commands(
        self,
        cookies: NormalizedSessionCookies,
        serial: str = "",
        package_name: str = "com.zhiliaoapp.musically",
    ) -> list[str]:
        """Generate ADB shell command strings to inject cookies into Android WebView SQLite."""
        self._validate_adb_targets(serial, package_name)
        prefix = f"adb -s {serial} " if serial else "adb "
        db_path = f"/data/data/{package_name}/app_webview/Default/Cookies"
        encoded_sql = base64.b64encode(self.generate_sqlite_cookie_sql(cookies).encode("utf-8")).decode("ascii")
        return [
            f"{prefix}shell am force-stop {package_name}",
            f"{prefix}shell 'echo {encoded_sql} | base64 -d | sqlite3 {db_path}'",
            f"{prefix}shell am start -n {package_name}/com.ss.android.ugc.aweme.splash.SplashActivity",
        ]

    def inject_cookies_via_adb(
        self,
        cookies: NormalizedSessionCookies,
        serial: str = "",
        package_name: str = "com.zhiliaoapp.musically",
        timeout: float = 10.0,
    ) -> bool:
        """Execute ADB injection commands against a connected Android target via stdin."""
        try:
            self._validate_adb_targets(serial, package_name)
            base_argv = ["adb", "-s", serial] if serial else ["adb"]
            db_path = f"/data/data/{package_name}/app_webview/Default/Cookies"
            full_sql = (
                "\n".join(
                    self.generate_sqlite_cookie_sql(cookies, domain=dom)
                    for dom in (".tiktok.com", ".tiktokv.com", ".tiktokv.eu", ".tiktokv.us")
                )
                + "\n"
            )
            subprocess.run(
                [*base_argv, "shell", "am", "force-stop", package_name],
                shell=False,
                timeout=timeout,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            subprocess.run(
                [*base_argv, "shell", f"sqlite3 {db_path}"],
                input=full_sql.encode("utf-8"),
                shell=False,
                timeout=timeout,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
            )
            subprocess.run(
                [*base_argv, "shell", "am", "start", "-n", f"{package_name}/com.ss.android.ugc.aweme.splash.SplashActivity"],
                shell=False,
                timeout=timeout,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            return True
        except Exception:
            return False


_BANNED_ACCOUNT_ERROR_CODES: frozenset[int] = frozenset(
    {1020, 1023, 1024, 1025, 1044, 1051, 2006, 2141, 2149, 10008, 3002052}
)

_BANNED_BOOLEAN_FLAGS: tuple[str, ...] = (
    "is_blocked",
    "is_block",
    "user_deleted",
    "is_ban",
    "is_banned",
    "account_banned",
    "is_suspended",
    "is_account_banned",
)

_BANNED_TEXT_PHRASES: tuple[str, ...] = (
    "permanently banned",
    "account was banned",
    "account is banned",
    "account banned",
    "account has been banned",
    "your account is suspended",
    "account has been suspended",
    "user is deleted",
    "account deleted",
    "account is blocked",
    "tài khoản đã bị cấm",
    "tài khoản đã bị khóa",
    "tài khoản đã chết",
)


def _is_truthy_ban_flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return int(value) > 0
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes")
    return False


def _extract_int_or_none(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def detect_banned_account_payload(
    payload: dict[str, Any] | None,
    *,
    error_code: int = 0,
    error_message: str = "",
) -> tuple[bool, int, str]:
    """Detect banned/deleted/suspended TikTok accounts even on HTTP 200 success payloads."""
    candidates: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        candidates.append(payload)
        for key in ("data", "user"):
            sub = payload.get(key)
            if isinstance(sub, dict):
                candidates.append(sub)
        data_sub = payload.get("data")
        if isinstance(data_sub, dict) and isinstance(data_sub.get("user"), dict):
            candidates.append(data_sub["user"])

    effective_code = int(error_code or 0)
    desc_parts: list[str] = [error_message] if error_message else []
    for obj in candidates:
        for code_key in ("error_code", "status_code"):
            parsed_code = _extract_int_or_none(obj.get(code_key))
            if parsed_code and not effective_code:
                effective_code = parsed_code
            if parsed_code in _BANNED_ACCOUNT_ERROR_CODES:
                raw_desc = str(
                    obj.get("description") or obj.get("message") or obj.get("status_msg") or error_message or ""
                ).strip()
                return True, parsed_code, raw_desc or f"Tài khoản TikTok đã bị cấm hoặc đình chỉ (mã {parsed_code})"
        for txt_key in ("description", "message", "status_msg", "ban_reason"):
            txt_val = obj.get(txt_key)
            if isinstance(txt_val, str) and txt_val.strip():
                desc_parts.append(txt_val.strip())

    if effective_code in _BANNED_ACCOUNT_ERROR_CODES:
        return True, effective_code, (desc_parts[0] if desc_parts else f"Tài khoản TikTok đã bị cấm hoặc đình chỉ (mã {effective_code})")

    for obj in candidates:
        for flag_key in _BANNED_BOOLEAN_FLAGS:
            if _is_truthy_ban_flag(obj.get(flag_key)):
                return True, effective_code or 1024, f"Tài khoản TikTok đã bị cấm hoặc xóa ({flag_key})"
        ban_status_val = _extract_int_or_none(obj.get("ban_status"))
        if ban_status_val is not None and ban_status_val > 0:
            return True, effective_code or 1024, f"Tài khoản TikTok đang bị đình chỉ (ban_status={ban_status_val})"
        for status_key in ("status", "user_status", "account_status"):
            st_val = _extract_int_or_none(obj.get(status_key))
            if st_val in (3, 4):
                return True, effective_code or 1024, f"Tài khoản TikTok đã bị khóa hoặc vô hiệu hóa ({status_key}={st_val})"

    combined_text = " | ".join(desc_parts).lower()
    for phrase in _BANNED_TEXT_PHRASES:
        if phrase in combined_text:
            return True, effective_code or 1024, desc_parts[0] if desc_parts else "Tài khoản TikTok đã bị cấm hoặc đình chỉ (DIE)"

    return False, 0, ""


@dataclass(frozen=True, slots=True)
class TokenBeatResult:
    """Evaluation outcome of Passport token heartbeat (`/passport/token/beat/v2/`) and account info verification."""

    success: bool
    user_id: str = ""
    sec_user_id: str = ""
    unique_id: str = ""
    nickname: str = ""
    email: str = ""
    mobile: str = ""
    avatar_url: str = ""
    store_country: str = ""
    store_idc: str = ""
    x_tt_token: str = ""
    odin_tt: str = ""
    session_id: str = ""
    ticket_guard_headers: dict[str, str] = field(default_factory=dict)
    is_login: bool = False
    account_banned: bool = False
    error_code: int = 0
    error_message: str = ""
    cluster_used: str = ""
    harvested_cookies: dict[str, str] = field(default_factory=dict)
    raw_data: dict[str, Any] = field(default_factory=dict)
    app_id: int = 0
    server_issued_d_ticket: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class MobileSessionElevationResult:
    """Complete result of converting browser cookies into a persistent mobile Android device session."""

    success: bool
    account_id: str = ""
    username: str = ""
    nickname: str = ""
    sec_user_id: str = ""
    email: str = ""
    device_id: str = ""
    install_id: str = ""
    openudid: str = ""
    cdid: str = ""
    device_model: str = ""
    device_brand: str = ""
    os_version: str = ""
    region: str = ""
    store_idc: str = ""
    store_country: str = ""
    session_id: str = ""
    x_tt_token: str = ""
    device_token: str = ""
    cmpl_token: str = ""
    tt_ticket_guard_public_key: str = ""
    hardware_dna_hash: str = ""
    cluster_used: str = ""
    is_mobile_ready: bool = False
    persisted_in_store: bool = False
    account_banned: bool = False
    error_code: int = 0
    message: str = ""
    mobile_cookie_header: str = ""
    mobile_cookies: dict[str, str] = field(default_factory=dict)
    elevation_steps: dict[str, Any] = field(default_factory=dict)
    raw_profile: dict[str, Any] = field(default_factory=dict)
    session_origin: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TikTokTokenBeatManager:
    """Executes `/passport/token/beat/v2/`, `/passport/token/beat/`, and `/passport/account/info/v2/`
    through the full `TikTokSDK` Unidbg MetaSec + REE NIST P-256 ECDSA `TicketGuard v3` pipeline
    with automatic Multi-Cluster Akamai WAF (`tt_block=2022`) failover and Web account info fallback.
    """

    def __init__(self, sdk: TikTokSDK) -> None:
        self.sdk = sdk

    def inject_normalized_cookies_into_sdk(
        self,
        cookies: NormalizedSessionCookies,
    ) -> dict[str, str]:
        """Inject normalized browser cookies into `sdk.client` and `sdk.cookie_jar` across all mobile domains."""
        eff_cookies = NormalizedSessionCookies(
            session_id=cookies.session_id,
            sessionid_ss=cookies.sessionid_ss,
            sid_tt=cookies.sid_tt,
            sid_guard=cookies.sid_guard,
            uid_tt=cookies.uid_tt,
            uid_tt_ss=cookies.uid_tt_ss,
            passport_csrf_token=cookies.passport_csrf_token,
            store_idc=cookies.store_idc or self.sdk._store_idc or "alisg",
            store_country_code=cookies.store_country_code or self.sdk._store_country or self.sdk.profile.region.lower(),
            odin_tt=cookies.odin_tt,
            tt_chain_token=cookies.tt_chain_token,
            ms_token=cookies.ms_token,
            ttwid=cookies.ttwid,
            multi_sids=cookies.multi_sids,
            cmpl_token=cookies.cmpl_token or self.sdk._cmpl_token,
            d_ticket=cookies.d_ticket,
            install_id=self.sdk.install_id or cookies.install_id,
            extra_cookies=cookies.extra_cookies,
        )
        _purge_web_only_cookies_from_sdk(self.sdk)
        mobile_dict = eff_cookies.to_mobile_dict(strip_conflicting_tlb=True)
        mobile_dict.setdefault("tt_ticket_guard_has_set_public_key", "1")
        self.sdk.client.import_cookies(mobile_dict)
        for dom in _MOBILE_COOKIE_DOMAINS:
            self.sdk.cookie_jar.import_dict(mobile_dict, domain=dom)
        if eff_cookies.store_idc:
            self.sdk._store_idc = eff_cookies.store_idc
        if eff_cookies.store_country_code:
            self.sdk._store_country = eff_cookies.store_country_code
        return mobile_dict

    def prepare_token_beat_v2_request(
        self,
        cookies: NormalizedSessionCookies,
        *,
        host: str | None = None,
        use_v2: bool = True,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare signed wire request for `GET /passport/token/beat/v2/` (or v1) with `TicketGuard v3`."""
        self.inject_normalized_cookies_into_sdk(cookies)
        catalog_name = "passport_token_beat_v2" if use_v2 else "passport_token_beat"
        target_host = host or cookies.resolve_target_cluster()
        beat_params = (
            {
                "scene": "wap_login",
                "first_beat": "true",
                "multi_login": "1",
                "account_sdk_source": "app",
                "use_store_region_cookie": "1",
            }
            if use_v2
            else None
        )
        return self.sdk.prepare_catalog_request(
            catalog_name,
            params=beat_params,
            host=target_host,
            ts=ts,
        )

    def prepare_account_info_v2_request(
        self,
        cookies: NormalizedSessionCookies,
        *,
        host: str | None = None,
        ts: int | None = None,
        inject_cookies: bool = True,
    ) -> dict[str, Any]:
        """Prepare signed wire request for `GET /passport/account/info/v2/` with `TicketGuard v3`."""
        if inject_cookies:
            self.inject_normalized_cookies_into_sdk(cookies)
        target_host = host or cookies.resolve_target_cluster()
        return self.sdk.prepare_catalog_request(
            "passport_account_info_v2",
            params={
                "get_info_type": "1",
                "scene": "wap_login",
                "multi_login": "1",
                "account_sdk_source": "app",
                "use_store_region_cookie": "1",
            },
            host=target_host,
            ts=ts,
        )

    def _read_only_cookie_snapshot(self, cookies: NormalizedSessionCookies) -> tuple[dict[str, str], str, str]:
        client_cookies = _strip_web_only_cookies(self.sdk.client.export_cookies())
        merged_cookies = _strip_web_only_cookies(
            {**self.sdk.cookie_jar.export_dict(), **client_cookies}
        )
        odin_val = merged_cookies.get("odin_tt") or cookies.odin_tt
        sess_val = merged_cookies.get("sessionid") or cookies.session_id
        return merged_cookies, odin_val, sess_val

    def parse_passport_response(
        self,
        resp: ApiResponse,
        cookies: NormalizedSessionCookies,
        *,
        request_path: str = Endpoints.PASSPORT_ACCOUNT_INFO_V2,
        cluster: str = "",
    ) -> TokenBeatResult:
        """Parse `/passport/token/beat*` or `/passport/account/info/v2/` response & harvest `X-Tt-Token`."""
        prev_x_tt_token = getattr(self.sdk, "_x_tt_token", "") or ""
        low_hdrs = {k.lower(): v for k, v in (resp.headers or {}).items()}
        raw_resp_hdr_token = str(low_hdrs.get("x-tt-token") or "").strip()
        hdr_token = raw_resp_hdr_token or prev_x_tt_token

        data: dict[str, Any] = {}
        if isinstance(resp.json_data, dict):
            data = resp.json_data
        elif resp.body:
            try:
                parsed = json.loads(resp.body.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    data = parsed
            except Exception:
                data = {}

        msg = str(data.get("message", "")).strip().lower()
        inner = data.get("data") if isinstance(data.get("data"), dict) else {}
        err_code = int(
            inner.get("error_code")
            or data.get("error_code")
            or data.get("status_code")
            or 0
        )

        raw_err_desc = str(
            inner.get("description")
            or data.get("description")
            or data.get("message")
            or resp.error
            or ""
        )
        is_banned, ban_code, ban_msg = detect_banned_account_payload(
            data,
            error_code=err_code,
            error_message=raw_err_desc,
        )
        explicit_not_logged_in = (
            "is_login" in inner
            and (
                inner.get("is_login") is False
                or str(inner.get("is_login")).strip().lower() in ("false", "0")
            )
        )

        is_passport_ok = (
            resp.status_code == 200
            and (msg == "success" or (not msg and err_code == 0 and (inner or hdr_token)))
            and err_code == 0
        )

        if is_passport_ok and not is_banned and not explicit_not_logged_in:
            is_web_resp = is_web_tiktok_host(cluster) or is_web_tiktok_host(resp.url)
            harvested = {} if is_web_resp else self.sdk._harvest_response_security_keys(resp)
            resp_hdr_token = raw_resp_hdr_token or harvested.get("x_tt_token") or ""
            hdr_token = resp_hdr_token or prev_x_tt_token
            tg_hdrs = self.sdk.ticket_guard.build_ticket_guard_v3_headers(
                ticket=hdr_token or cookies.session_id or self.sdk.device_id or "anon_ticket",
                request_path=request_path,
                ts_sign=harvested.get("ts_sign") or getattr(self.sdk, "_ts_sign", ""),
            )
            if not is_web_resp:
                client_cookies = _strip_web_only_cookies(self.sdk.client.export_cookies())
                if client_cookies:
                    for dom in _MOBILE_COOKIE_DOMAINS:
                        self.sdk.cookie_jar.import_dict(client_cookies, domain=dom)
            merged_cookies, odin_val, sess_val = self._read_only_cookie_snapshot(cookies)
            uid = str(
                inner.get("user_id")
                or inner.get("user_id_str")
                or cookies.numeric_user_id
                or cookies.uid_tt
                or ""
            ).strip()
            sec_uid = str(
                inner.get("sec_user_id")
                or low_hdrs.get("x-tt-store-sec-uid")
                or ""
            ).strip()
            if not is_web_resp and uid and sec_uid:
                self.sdk.bind_sec_uid(uid, sec_uid)

            unique_id = str(
                inner.get("username")
                or inner.get("unique_id")
                or inner.get("login_name")
                or inner.get("screen_name")
                or inner.get("name")
                or ""
            ).strip()
            nickname = str(
                inner.get("nickname")
                or inner.get("screen_name")
                or inner.get("name")
                or unique_id
            ).strip()
            token_val = (
                resp_hdr_token
                or str(inner.get("token") or inner.get("x_tt_token") or "").strip()
                or hdr_token
            )
            if not is_web_resp and token_val:
                self.sdk._x_tt_token = token_val
                if token_val != prev_x_tt_token and not harvested.get("ts_sign"):
                    self.sdk._ts_sign = ""
                    self.sdk._ticket_guard_ts_refreshed = False
            if not is_web_resp and (
                request_path in (Endpoints.PASSPORT_TOKEN_BEAT_V2, Endpoints.PASSPORT_TOKEN_BEAT)
                or bool(harvested.get("ts_sign"))
            ):
                self.sdk._ticket_guard_ts_refreshed = True

            store_country = str(
                inner.get("store_country")
                or inner.get("country_code")
                or harvested.get("store_country")
                or low_hdrs.get("x-tt-store-region")
                or cookies.store_country_code
                or ""
            ).strip().lower()
            store_idc = str(
                inner.get("store_vdc")
                or inner.get("store_idc")
                or harvested.get("store_idc")
                or low_hdrs.get("x-tt-store-idc")
                or cookies.store_idc
                or ""
            ).strip().lower()
            if not is_web_resp and store_idc:
                self.sdk._store_idc = store_idc
            if not is_web_resp and store_country:
                self.sdk._store_country = store_country

            return TokenBeatResult(
                success=True,
                user_id=uid,
                sec_user_id=sec_uid,
                unique_id=unique_id,
                nickname=nickname,
                email=str(inner.get("email") or "").strip(),
                mobile=str(inner.get("mobile") or "").strip(),
                avatar_url=str(inner.get("avatar_url") or "").strip(),
                store_country=store_country,
                store_idc=store_idc,
                x_tt_token=token_val,
                odin_tt=odin_val,
                session_id=sess_val,
                ticket_guard_headers=tg_hdrs,
                is_login=bool(inner.get("is_login", True)),
                error_code=0,
                error_message="",
                cluster_used=cluster,
                harvested_cookies=merged_cookies,
                raw_data=data,
                app_id=_parse_passport_app_id(inner.get("app_id")),
                server_issued_d_ticket=(
                    False if is_web_resp else _has_server_issued_d_ticket(resp.headers)
                ),
            )

        tg_hdrs = self.sdk.ticket_guard.build_ticket_guard_v3_headers(
            ticket=hdr_token or cookies.session_id or self.sdk.device_id or "anon_ticket",
            request_path=request_path,
            ts_sign=getattr(self.sdk, "_ts_sign", ""),
        )
        merged_cookies, odin_val, sess_val = self._read_only_cookie_snapshot(cookies)

        if is_passport_ok and is_banned:
            return TokenBeatResult(
                success=False,
                user_id=str(inner.get("user_id") or inner.get("user_id_str") or cookies.numeric_user_id or cookies.uid_tt or "").strip(),
                session_id=sess_val,
                x_tt_token=hdr_token,
                odin_tt=odin_val,
                ticket_guard_headers=tg_hdrs,
                is_login=False,
                account_banned=True,
                error_code=ban_code or 1024,
                error_message=ban_msg,
                cluster_used=cluster,
                harvested_cookies=merged_cookies,
                raw_data=data,
            )

        if is_passport_ok and explicit_not_logged_in:
            resp_idc = str(
                low_hdrs.get("x-tt-store-idc")
                or cookies.store_idc
                or ""
            ).strip().lower()
            resp_cc = str(
                low_hdrs.get("x-tt-store-region")
                or cookies.store_country_code
                or ""
            ).strip().lower()
            return TokenBeatResult(
                success=False,
                user_id=str(inner.get("user_id") or inner.get("user_id_str") or cookies.numeric_user_id or cookies.uid_tt or "").strip(),
                store_country=resp_cc,
                store_idc=resp_idc,
                session_id=sess_val,
                x_tt_token=hdr_token,
                odin_tt=odin_val,
                ticket_guard_headers=tg_hdrs,
                is_login=False,
                account_banned=False,
                error_code=1004,
                error_message="Phiên đăng nhập không còn hiệu lực (is_login=false)",
                cluster_used=cluster,
                harvested_cookies=merged_cookies,
                raw_data=data,
            )

        resp_idc = str(low_hdrs.get("x-tt-store-idc") or "").strip().lower()
        resp_cc = str(low_hdrs.get("x-tt-store-region") or "").strip().lower()
        err_msg = str(
            inner.get("description")
            or data.get("description")
            or data.get("message")
            or resp.error
            or f"HTTP {resp.status_code}"
        )
        return TokenBeatResult(
            success=False,
            user_id=cookies.uid_tt,
            store_country=resp_cc,
            store_idc=resp_idc,
            session_id=sess_val,
            x_tt_token=hdr_token,
            odin_tt=odin_val,
            ticket_guard_headers=tg_hdrs,
            is_login=False,
            account_banned=is_banned,
            error_code=(ban_code if is_banned else err_code) or resp.status_code,
            error_message=ban_msg if is_banned else err_msg,
            cluster_used=cluster,
            harvested_cookies=merged_cookies,
            raw_data=data,
        )

    def _execute_web_account_info_fallback(
        self,
        cookies: NormalizedSessionCookies,
    ) -> TokenBeatResult:
        """Fallback to `https://www.tiktok.com/passport/web/account/info/` when mobile clusters return 404."""
        web_only_excluded = ("tt_ticket_guard_has_set_public_key", "install_id", "ttreq")
        web_cookie_hdr = "; ".join(
            f"{k}={v}"
            for k, v in cookies.to_dict().items()
            if k and v and k.lower() not in web_only_excluded
        )
        req = {
            "method": "GET",
            "url": f"{HOST_WEB_TIKTOK}{Endpoints.PASSPORT_WEB_ACCOUNT_INFO}",
            "headers": {
                "accept": "application/json, text/plain, */*",
                "cookie": web_cookie_hdr,
                "user-agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
                ),
            },
            "body": b"",
            "use_web_transport": True,
        }
        resp = self.sdk.client.execute(req)
        return self.parse_passport_response(
            resp,
            cookies,
            request_path=Endpoints.PASSPORT_WEB_ACCOUNT_INFO,
            cluster=HOST_WEB_TIKTOK,
        )

    def execute_token_beat(
        self,
        cookies: NormalizedSessionCookies,
        *,
        host: str | None = None,
        use_v2: bool = True,
    ) -> TokenBeatResult:
        """Execute `/passport/token/beat/v2/` across wire transport with automatic web fallback."""
        req = self.prepare_token_beat_v2_request(cookies, host=host, use_v2=use_v2)
        cluster = host or cookies.resolve_target_cluster()
        resp = self.sdk.client.execute(req)
        res = self.parse_passport_response(
            resp,
            cookies,
            request_path=Endpoints.PASSPORT_TOKEN_BEAT_V2 if use_v2 else Endpoints.PASSPORT_TOKEN_BEAT,
            cluster=cluster,
        )
        if not res.success and (resp.status_code == 404 or "not found" in res.error_message.lower()):
            return self._execute_web_account_info_fallback(cookies)
        return res

    def verify_and_fetch_account_info(
        self,
        cookies: NormalizedSessionCookies,
        *,
        preferred_host: str | None = None,
    ) -> TokenBeatResult:
        """Execute resilient `/passport/token/beat/v2/` + `/passport/account/info/v2/` across clusters
        with automatic Akamai WAF (`tt_block: 2022` / HTTP 403 / 502) failover.
        """
        primary = (preferred_host or cookies.resolve_target_cluster()).rstrip("/")
        candidate_clusters: list[str] = [primary]
        for fb in _FALLBACK_PASSPORT_CLUSTERS:
            fb_clean = fb.rstrip("/")
            if fb_clean not in candidate_clusters and self.sdk.waf_breaker.is_available(fb_clean):
                candidate_clusters.append(fb_clean)

        last_res = TokenBeatResult(success=False, error_message="No operational passport clusters available")
        harvested_xtt = ""
        tried_clusters: set[str] = set()
        idc_failover_attempts = 0
        idx = 0

        def _should_failover_idc(res: TokenBeatResult) -> bool:
            if res.account_banned or res.error_code in (407, 1002, 1003):
                return False
            low_err = (res.error_message or "").lower()
            return res.error_code in (8, 1004) or any(
                kw in low_err for kw in ("expired", "not login", "is_login=false", "idc")
            )

        def _enqueue_hinted_cluster(hint_idc: str, region_hint: str) -> None:
            clean_idc = (hint_idc or "").strip().lower()
            if not clean_idc:
                return
            hint_host = resolve_regional_host(
                region=region_hint or cookies.store_country_code,
                store_idc=clean_idc,
                host_type="api",
            ).rstrip("/")
            if (
                hint_host
                and hint_host not in tried_clusters
                and hint_host not in candidate_clusters[: idx + 1]
                and self.sdk.waf_breaker.is_available(hint_host)
            ):
                if hint_host in candidate_clusters:
                    candidate_clusters.remove(hint_host)
                candidate_clusters.insert(idx + 1, hint_host)

        while idx < len(candidate_clusters):
            cluster = candidate_clusters[idx]
            idx += 1
            if cluster in tried_clusters:
                continue
            tried_clusters.add(cluster)

            beat_req = self.prepare_token_beat_v2_request(cookies, host=cluster, use_v2=True)
            beat_resp = self.sdk.client.execute(beat_req)
            low_beat_hdrs = {k.lower(): v for k, v in (beat_resp.headers or {}).items()}
            if beat_resp.status_code == 407:
                return TokenBeatResult(
                    success=False,
                    error_code=407,
                    error_message="Proxy từ chối xác thực (HTTP 407 — sai tài khoản/mật khẩu hoặc IP chưa được cấp phép)",
                    cluster_used=cluster,
                )
            if beat_resp.status_code in (403, 502, 503, 504) or low_beat_hdrs.get("tt_block") == "2022":
                last_res = TokenBeatResult(
                    success=False,
                    error_code=beat_resp.status_code,
                    error_message=f"Proxy hoặc máy chủ TikTok trả lỗi HTTP {beat_resp.status_code} ({cluster})",
                    cluster_used=cluster,
                )
                self.sdk.waf_breaker.record_block(cluster)
                continue
            if beat_resp.status_code == 404 and not self.sdk._x_tt_token:
                beat_req_v1 = self.prepare_token_beat_v2_request(cookies, host=cluster, use_v2=False)
                beat_resp_v1 = self.sdk.client.execute(beat_req_v1)
                if beat_resp_v1.status_code == 200:
                    beat_resp = beat_resp_v1

            beat_res = self.parse_passport_response(
                beat_resp,
                cookies,
                request_path=Endpoints.PASSPORT_TOKEN_BEAT_V2,
                cluster=cluster,
            )
            if beat_res.x_tt_token:
                harvested_xtt = beat_res.x_tt_token
            if not beat_res.success:
                if beat_res.account_banned or beat_res.error_code in (1002, 1003):
                    return beat_res
                if _should_failover_idc(beat_res) and idc_failover_attempts < 2:
                    idc_failover_attempts += 1
                    last_res = beat_res
                    _enqueue_hinted_cluster(
                        beat_res.store_idc or low_beat_hdrs.get("x-tt-store-idc", ""),
                        beat_res.store_country or low_beat_hdrs.get("x-tt-store-region", ""),
                    )
                    continue
                if beat_res.error_code in (8, 1004):
                    return beat_res

            info_req = self.prepare_account_info_v2_request(cookies, host=cluster, inject_cookies=False)
            info_resp = self.sdk.client.execute(info_req)
            low_info_hdrs = {k.lower(): v for k, v in (info_resp.headers or {}).items()}
            if info_resp.status_code == 407:
                return TokenBeatResult(
                    success=False,
                    error_code=407,
                    error_message="Proxy từ chối xác thực (HTTP 407 — sai tài khoản/mật khẩu hoặc IP chưa được cấp phép)",
                    cluster_used=cluster,
                )
            if info_resp.status_code in (403, 502, 503, 504) or low_info_hdrs.get("tt_block") == "2022":
                last_res = TokenBeatResult(
                    success=False,
                    error_code=info_resp.status_code,
                    error_message=f"Proxy hoặc máy chủ TikTok trả lỗi HTTP {info_resp.status_code} ({cluster})",
                    cluster_used=cluster,
                )
                self.sdk.waf_breaker.record_block(cluster)
                continue

            info_res = self.parse_passport_response(
                info_resp,
                cookies,
                request_path=Endpoints.PASSPORT_ACCOUNT_INFO_V2,
                cluster=cluster,
            )
            if info_res.success:
                final_xtt = info_res.x_tt_token or harvested_xtt or self.sdk._x_tt_token
                merged_app_id = info_res.app_id or beat_res.app_id
                merged_server_dtk = info_res.server_issued_d_ticket or beat_res.server_issued_d_ticket
                if (
                    (final_xtt and final_xtt != info_res.x_tt_token)
                    or merged_app_id != info_res.app_id
                    or merged_server_dtk != info_res.server_issued_d_ticket
                ):
                    return TokenBeatResult(
                        **{
                            **info_res.to_dict(),
                            "x_tt_token": final_xtt,
                            "app_id": merged_app_id,
                            "server_issued_d_ticket": merged_server_dtk,
                        }
                    )
                return info_res

            if info_res.account_banned:
                return info_res

            if beat_res.success and beat_res.user_id and info_res.error_code not in (8, 1004):
                return beat_res
            last_res = info_res
            if _should_failover_idc(info_res) and idc_failover_attempts < 2:
                idc_failover_attempts += 1
                _enqueue_hinted_cluster(
                    info_res.store_idc or low_info_hdrs.get("x-tt-store-idc", ""),
                    info_res.store_country or low_info_hdrs.get("x-tt-store-region", ""),
                )
                continue
            if _should_failover_idc(info_res):
                return info_res

        return last_res


class TikTokBrowserToMobileSessionBridge:
    """End-to-End Browser-Cookie-to-Mobile-Native-Device Session Elevation Bridge (`aid=1459` -> `aid=1233`).

    Orchestrates:
    1. Multi-format browser cookie normalization (`TikTokCookieBridgeNormalizer.normalize`).
    2. Regional & SIM alignment (`store-country-code` / `store-idc` / `proxy_url` -> `DeviceProfile`).
    3. Device identity pinning in SQLite `DeviceStore` (reusing existing `device_id`, registering via
       `/service/2/device_register/`, or synthesizing deterministic offline DID/IID when `offline=True`).
    4. Multi-domain mobile CookieJar hydration (`.tiktokv.com`, `.tiktokv.eu`, `.tiktokv.us`) + TLB tag stripping.
    5. Cryptographic DeviceGuard `/service/2/dsign/` + Passport `/passport/token/beat/v2/` +
       `/passport/account/info/v2/` elevation handshake.
    6. Persisting mobile `x_tt_token`, `session_key`, `store_idc`, `store_country`, `passport_csrf_token`,
       and mobile cookies into SQLite `DeviceStore` with trust score promotion.
    """

    def __init__(self, sdk: TikTokSDK) -> None:
        self.sdk = sdk
        self.beat_manager = TikTokTokenBeatManager(sdk)
        self.adb_bridge = TikTokRealDeviceCookieBridge()

    def prepare_elevation_handshake_bundle(
        self,
        raw_cookies: str | list[dict[str, Any]] | dict[str, Any],
        *,
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare the 3-step deterministic wire request bundle for converting browser cookies
        to an authenticated mobile session without sending network traffic:
        1. `1_dsign_device_guard_request`: `POST /service/2/dsign/` binding REE NIST P-256 ECDSA key
        2. `2_passport_token_beat_v2_request`: `POST /passport/token/beat/v2/` with `TicketGuard v3`
        3. `3_passport_account_info_v2_request`: `GET /passport/account/info/v2/` with `TicketGuard v3`
        """
        norm = TikTokCookieBridgeNormalizer.normalize(
            raw_cookies,
            default_store_idc=self.sdk._store_idc or "alisg",
            default_country_code=self.sdk._store_country or self.sdk.profile.region.lower(),
            install_id=self.sdk.install_id,
        )
        mobile_cookies = self.beat_manager.inject_normalized_cookies_into_sdk(norm)
        target_cluster = host or norm.resolve_target_cluster()
        base_ts = ts if ts is not None else int(time.time())

        from .device_store import sanitize_real_device_token

        tok = sanitize_real_device_token(
            self.sdk._device_token,
            device_id=self.sdk.device_id,
            openudid=self.sdk.profile.openudid,
        )
        dsign_req: dict[str, Any] | None = None
        if tok:
            dg_hdrs = self.sdk.ticket_guard.build_device_guard_headers(
                device_token=tok,
                request_path=Endpoints.DSIGN_DEVICE_GUARD,
                timestamp_sec=base_ts,
                dtoken_sign=self.sdk._dtoken_sign,
            )
            dsign_req = self.sdk.prepare_api_request(
                "POST",
                Endpoints.DSIGN_DEVICE_GUARD,
                params={"token": tok},
                raw_body=hashlib.sha256(tok.encode("utf-8")).digest(),
                encrypt=True,
                host=self.sdk.effective_log_host,
                extra_headers=dg_hdrs,
                ts=base_ts,
            )
        beat_req = self.beat_manager.prepare_token_beat_v2_request(
            norm,
            host=target_cluster,
            use_v2=True,
            ts=base_ts + 1,
        )
        info_req = self.beat_manager.prepare_account_info_v2_request(
            norm,
            host=target_cluster,
            ts=base_ts + 2,
        )
        return {
            "normalized_cookies": norm,
            "mobile_cookies": mobile_cookies,
            "mobile_cookie_header": norm.to_mobile_cookie_header(),
            "target_cluster": target_cluster,
            "1_dsign_device_guard_request": dsign_req,
            "2_passport_token_beat_v2_request": beat_req,
            "3_passport_account_info_v2_request": info_req,
        }

    def _ensure_device_identity(
        self,
        norm: NormalizedSessionCookies,
        *,
        register_device_live: bool = False,
        encrypt_register: bool = True,
    ) -> tuple[str, str]:
        """Ensure the SDK has a valid `(device_id, install_id)` and persisted record in `DeviceStore`."""
        if self.sdk.device_id and self.sdk.install_id:
            if self.sdk.store is not None and self.sdk.store.get(self.sdk.device_id) is None:
                reg = self.sdk.registration or DeviceRegistrationResult(
                    device_id=self.sdk.device_id,
                    install_id=self.sdk.install_id,
                    cdid=self.sdk.profile.cdid,
                    openudid=self.sdk.profile.openudid,
                    device_token=self.sdk._device_token,
                    x_tt_token=self.sdk._x_tt_token,
                    store_idc=norm.store_idc,
                    store_country=norm.store_country_code,
                )
                self.sdk.store.save(
                    self.sdk.profile,
                    reg,
                    cookies=self.sdk.client.export_cookies(),
                    proxy=self.sdk.proxy,
                    ecdsa_private_key_hex=self.sdk._ecdsa_private_key_hex,
                )
            return self.sdk.device_id, self.sdk.install_id

        if register_device_live:
            reg_res = self.sdk.register(
                activate=True,
                encrypt_body=encrypt_register,
                persist=(self.sdk.store is not None),
            )
            return reg_res.device_id, reg_res.install_id

        # Deterministic 19-digit Android DID/IID derived from openudid + session_id when offline
        seed_hex = hashlib.sha256(
            f"mobile_did:{self.sdk.profile.openudid}:{norm.session_id}".encode("utf-8")
        ).hexdigest()
        did_int = 7400000000000000000 + (int(seed_hex[:16], 16) % 99999999999999999)
        iid_int = did_int + 1867215077642
        did_str, iid_str = str(did_int), str(iid_int)
        synth_reg = DeviceRegistrationResult(
            device_id=did_str,
            install_id=iid_str,
            cdid=self.sdk.profile.cdid,
            openudid=self.sdk.profile.openudid,
            new_user=False,
            device_token=self.sdk._device_token,
            x_tt_token=self.sdk._x_tt_token,
            store_idc=norm.store_idc,
            store_country=norm.store_country_code,
            raw_response={"device_id_str": did_str, "install_id_str": iid_str, "synthetic": True},
        )
        self.sdk._sync_identity(synth_reg)
        if self.sdk.store is not None:
            self.sdk.store.save(
                self.sdk.profile,
                synth_reg,
                cookies=self.sdk.client.export_cookies(),
                proxy=self.sdk.proxy,
                ecdsa_private_key_hex=self.sdk._ecdsa_private_key_hex,
            )
        return did_str, iid_str

    def elevate_browser_cookies_to_mobile_session(
        self,
        raw_cookies: str | list[dict[str, Any]] | dict[str, Any],
        *,
        proxy_url: str | None = None,
        country_code: str | None = None,
        preferred_host: str | None = None,
        register_device_live: bool = False,
        execute_network: bool = True,
        send_dsign: bool = False,
    ) -> MobileSessionElevationResult:
        """Convert browser cookies into a full Android Mobile Device Session pinned in SQLite `DeviceStore`."""
        default_cc = (country_code or self.sdk._store_country or self.sdk.profile.region or "us").lower()
        norm = TikTokCookieBridgeNormalizer.normalize(
            raw_cookies,
            default_store_idc=self.sdk._store_idc or "alisg",
            default_country_code=default_cc,
            install_id=self.sdk.install_id,
        )
        if not norm.session_id:
            return MobileSessionElevationResult(
                success=False,
                message="Invalid or missing 'sessionid' cookie in browser input",
            )

        if proxy_url:
            self.sdk.sync_proxy_hardware(proxy_url, probe_live=False, persist=False)
        else:
            target_cc = (norm.store_country_code or country_code or "").strip().upper()
            if target_cc == "UK":
                target_cc = "GB"
            if target_cc and target_cc != (self.sdk.profile.region or "").upper() and target_cc in _REGION_LOCALE_MAP:
                lang, tz_name, tz_offset, carrier, mcc_mnc, carrier_v2 = _REGION_LOCALE_MAP[target_cc]
                self.sdk.profile = replace(
                    self.sdk.profile,
                    region=target_cc,
                    carrier_region=target_cc,
                    sim_region=target_cc.lower(),
                    language=lang,
                    tz_name=tz_name,
                    tz_offset=tz_offset,
                    carrier=carrier,
                    mcc_mnc=mcc_mnc,
                    carrier_region_v2=carrier_v2,
                )
                self.sdk.lookup.region = target_cc
                self.sdk.lookup.language = lang
                if hasattr(self.sdk.client, "user_agent"):
                    self.sdk.client.user_agent = TikTokDeviceRegistrar._format_ua(self.sdk.profile)
                if hasattr(self.sdk, "sensor"):
                    self.sdk.sensor = SensorProfile.for_region(
                        target_cc,
                        imu_chip_name=getattr(self.sdk.profile, "imu_chip_name", "LSM6DSV16X"),
                    )

        did, iid = self._ensure_device_identity(
            norm,
            register_device_live=register_device_live,
        )
        # Re-normalize with bound install_id so mobile `install_id` cookie is populated
        norm = TikTokCookieBridgeNormalizer.normalize(
            norm.to_dict(),
            default_store_idc=norm.store_idc,
            default_country_code=norm.store_country_code,
            install_id=iid,
        )
        mobile_cookies = self.beat_manager.inject_normalized_cookies_into_sdk(norm)
        steps: dict[str, Any] = {
            "cookie_normalization": "ok",
            "device_binding": {"device_id": did, "install_id": iid},
        }

        if not execute_network:
            # Offline / dry-run conversion: synthesize deterministic mobile tokens & persist to DeviceStore
            _purge_web_only_cookies_from_sdk(self.sdk)
            offline_cookies = _strip_web_only_cookies(
                {**self.sdk.cookie_jar.export_dict(), **self.sdk.client.export_cookies()}
            )
            offline_cookies["tt_ticket_guard_has_set_public_key"] = "1"
            for dom in _MOBILE_COOKIE_DOMAINS:
                self.sdk.cookie_jar.import_dict(offline_cookies, domain=dom)
            compiled_offline_hdr = self.sdk.cookie_jar.compile_cookie_header(
                f"{preferred_host or norm.resolve_target_cluster()}{Endpoints.PASSPORT_ACCOUNT_INFO_V2}",
                inject_ttreq=True,
            )
            if "tt_ticket_guard_has_set_public_key=" not in compiled_offline_hdr:
                compiled_offline_hdr = (
                    f"{compiled_offline_hdr}; tt_ticket_guard_has_set_public_key=1"
                    if compiled_offline_hdr
                    else "tt_ticket_guard_has_set_public_key=1"
                )
            offline_sec_dev_tok = str(getattr(self.sdk, "_sec_device_token", "") or "").strip()
            synth_xtt = self.sdk._x_tt_token or hashlib.sha256(
                f"x_tt_token:{norm.session_id}:{did}:{iid}".encode("utf-8")
            ).hexdigest()
            self.sdk._x_tt_token = synth_xtt
            acc_id = norm.uid_tt or f"usr_{hashlib.md5(norm.session_id.encode('utf-8')).hexdigest()[:16]}"
            persisted_flag = False
            if self.sdk.store is not None and did:
                self.sdk.store.update_security_keys(
                    did,
                    ecdsa_private_key_hex=self.sdk._ecdsa_private_key_hex,
                    device_token=self.sdk._device_token,
                    x_tt_token=synth_xtt,
                    store_idc=norm.store_idc,
                    store_country=norm.store_country_code,
                    passport_csrf_token=norm.passport_csrf_token,
                    session_key=norm.session_id,
                    ttreq_seq_id=self.sdk._ttreq_seq_id,
                    ttreq_prev_url=self.sdk._ttreq_prev_url,
                    cookies=offline_cookies,
                    profile=self.sdk.profile,
                    hardware_dna_hash=self.sdk.profile.hardware_dna_hash,
                    proxy=self.sdk.proxy,
                    ts_sign=self.sdk._ts_sign,
                    sec_device_token=offline_sec_dev_tok,
                )
                self.sdk.store.update_trust(
                    did,
                    delta=25,
                    event="browser_cookie_bridged_offline",
                    event_data={"account_id": acc_id, "store_idc": norm.store_idc},
                    warmup_stage=2,
                    session_key=norm.session_id,
                    passport_csrf_token=norm.passport_csrf_token,
                )
                persisted_flag = True

            return MobileSessionElevationResult(
                success=True,
                account_id=acc_id,
                username=f"user_{acc_id}",
                nickname=f"user_{acc_id}",
                sec_user_id="",
                device_id=did,
                install_id=iid,
                openudid=self.sdk.profile.openudid,
                cdid=self.sdk.profile.cdid,
                device_model=self.sdk.profile.device_model,
                device_brand=self.sdk.profile.device_brand,
                os_version=self.sdk.profile.os_version,
                region=self.sdk.profile.region,
                store_idc=norm.store_idc,
                store_country=norm.store_country_code,
                session_id=norm.session_id,
                x_tt_token=synth_xtt,
                device_token=self.sdk._device_token,
                cmpl_token=self.sdk._cmpl_token,
                tt_ticket_guard_public_key=self.sdk.ticket_guard.export_public_key_x962_b64(),
                hardware_dna_hash=self.sdk.profile.hardware_dna_hash,
                cluster_used=preferred_host or norm.resolve_target_cluster(),
                is_mobile_ready=True,
                persisted_in_store=persisted_flag,
                message="Browser cookies normalized and bridged to mobile device session (offline mode)",
                mobile_cookie_header=compiled_offline_hdr,
                mobile_cookies=offline_cookies,
                elevation_steps=steps,
                session_origin="unverified_offline",
            )

        if send_dsign:
            try:
                dsign_resp = self.sdk.sync_device_guard_dsign()
                steps["dsign_device_guard"] = dsign_resp.status_code
            except Exception as exc:
                steps["dsign_device_guard"] = f"skipped ({exc})"

        beat_res = self.beat_manager.verify_and_fetch_account_info(
            norm,
            preferred_host=preferred_host,
        )
        steps["passport_token_beat_and_account_info"] = {
            "success": beat_res.success,
            "cluster_used": beat_res.cluster_used,
            "error_code": beat_res.error_code,
            "error_message": beat_res.error_message,
        }

        if not beat_res.success:
            return MobileSessionElevationResult(
                success=False,
                account_id=beat_res.user_id or norm.uid_tt,
                device_id=did,
                install_id=iid,
                openudid=self.sdk.profile.openudid,
                cdid=self.sdk.profile.cdid,
                device_model=self.sdk.profile.device_model,
                device_brand=self.sdk.profile.device_brand,
                os_version=self.sdk.profile.os_version,
                region=self.sdk.profile.region,
                store_idc=norm.store_idc,
                store_country=norm.store_country_code,
                session_id=norm.session_id,
                x_tt_token=beat_res.x_tt_token,
                tt_ticket_guard_public_key=self.sdk.ticket_guard.export_public_key_x962_b64(),
                hardware_dna_hash=self.sdk.profile.hardware_dna_hash,
                cluster_used=beat_res.cluster_used,
                is_mobile_ready=False,
                persisted_in_store=False,
                account_banned=beat_res.account_banned,
                error_code=beat_res.error_code,
                message=beat_res.error_message or "Passport token beat / account info validation failed",
                mobile_cookie_header=norm.to_mobile_cookie_header(),
                mobile_cookies=mobile_cookies,
                elevation_steps=steps,
                raw_profile=beat_res.raw_data,
            )

        try:
            prof_resp = self.sdk.call_catalog("user_profile_self_v1")
            prof_json = getattr(prof_resp, "json_data", None)
            if isinstance(prof_json, dict):
                prof_banned, prof_code, prof_msg = detect_banned_account_payload(prof_json)
                if prof_banned:
                    steps["profile_self_ban_probe"] = {"banned": True, "error_code": prof_code}
                    return MobileSessionElevationResult(
                        success=False,
                        account_id=beat_res.user_id or norm.uid_tt,
                        username=beat_res.unique_id or "",
                        nickname=beat_res.nickname or "",
                        sec_user_id=beat_res.sec_user_id,
                        email=beat_res.email,
                        device_id=did,
                        install_id=iid,
                        openudid=self.sdk.profile.openudid,
                        cdid=self.sdk.profile.cdid,
                        device_model=self.sdk.profile.device_model,
                        device_brand=self.sdk.profile.device_brand,
                        os_version=self.sdk.profile.os_version,
                        region=self.sdk.profile.region,
                        store_idc=beat_res.store_idc or norm.store_idc,
                        store_country=beat_res.store_country or norm.store_country_code,
                        session_id=beat_res.session_id or norm.session_id,
                        x_tt_token=beat_res.x_tt_token or self.sdk._x_tt_token,
                        tt_ticket_guard_public_key=self.sdk.ticket_guard.export_public_key_x962_b64(),
                        hardware_dna_hash=self.sdk.profile.hardware_dna_hash,
                        cluster_used=beat_res.cluster_used,
                        is_mobile_ready=False,
                        persisted_in_store=False,
                        account_banned=True,
                        error_code=prof_code or 1024,
                        message=prof_msg or "Tài khoản TikTok đã bị cấm hoặc đình chỉ (DIE)",
                        mobile_cookie_header=norm.to_mobile_cookie_header(),
                        mobile_cookies=mobile_cookies,
                        elevation_steps=steps,
                        raw_profile=prof_json,
                    )
        except Exception:
            pass

        final_uid = beat_res.user_id or norm.uid_tt or f"usr_{hashlib.md5(norm.session_id.encode('utf-8')).hexdigest()[:16]}"
        final_user = beat_res.unique_id or beat_res.nickname or f"user_{final_uid}"
        final_xtt = beat_res.x_tt_token or self.sdk._x_tt_token
        final_idc = beat_res.store_idc or norm.store_idc or self.sdk._store_idc
        final_cc = beat_res.store_country or norm.store_country_code or self.sdk._store_country
        final_session_id = beat_res.session_id or self.sdk.client.export_cookies().get("sessionid") or norm.session_id

        if final_uid and not mobile_cookies.get("uid_tt"):
            self.sdk.client.import_cookies({"uid_tt": final_uid, "uid_tt_ss": final_uid})
            for dom in _MOBILE_COOKIE_DOMAINS:
                self.sdk.cookie_jar.import_dict({"uid_tt": final_uid, "uid_tt_ss": final_uid}, domain=dom)

        if final_idc:
            self.sdk._store_idc = final_idc
            self.sdk.client.import_cookies({"store-idc": final_idc})
        if final_cc:
            self.sdk._store_country = final_cc
            self.sdk.client.import_cookies({"store-country-code": final_cc})

        _purge_web_only_cookies_from_sdk(self.sdk)
        fresh_client_cookies = _strip_web_only_cookies(self.sdk.client.export_cookies())
        fresh_client_cookies["tt_ticket_guard_has_set_public_key"] = "1"
        for dom in _MOBILE_COOKIE_DOMAINS:
            self.sdk.cookie_jar.import_dict(fresh_client_cookies, domain=dom)
        target_url = f"{beat_res.cluster_used or norm.resolve_target_cluster()}{Endpoints.PASSPORT_ACCOUNT_INFO_V2}"
        compiled_hdr = self.sdk.cookie_jar.compile_cookie_header(target_url, inject_ttreq=True)
        final_cookies = _strip_web_only_cookies(
            {**self.sdk.cookie_jar.export_dict(), **fresh_client_cookies}
        )
        final_cookies["tt_ticket_guard_has_set_public_key"] = "1"
        for part in compiled_hdr.split(";"):
            part = part.strip()
            if part.startswith("ttreq="):
                ttreq_val = part.split("=", 1)[1].strip()
                if ttreq_val:
                    final_cookies["ttreq"] = ttreq_val
                break
        if "tt_ticket_guard_has_set_public_key=" not in compiled_hdr:
            compiled_hdr = f"{compiled_hdr}; tt_ticket_guard_has_set_public_key=1" if compiled_hdr else "tt_ticket_guard_has_set_public_key=1"
        raw_inner = beat_res.raw_data.get("data") if isinstance(beat_res.raw_data, dict) else {}
        eff_app_id = beat_res.app_id or _parse_passport_app_id(
            raw_inner.get("app_id") if isinstance(raw_inner, dict) else 0
        )
        session_origin = (
            "mobile_native"
            if (eff_app_id == 1233 or (beat_res.server_issued_d_ticket and eff_app_id != 1459))
            else "web_elevated"
        )
        sec_dev_tok = str(getattr(self.sdk, "_sec_device_token", "") or "").strip()
        steps["harvested_live_session"] = {
            "has_x_tt_token": bool(final_xtt),
            "has_ttreq": bool(final_cookies.get("ttreq")),
            "has_d_ticket": bool(final_cookies.get("d_ticket")),
            "has_sec_device_token": bool(sec_dev_tok),
            "session_origin": session_origin,
            "cookie_count": len(final_cookies),
        }

        persisted_flag = False
        if self.sdk.store is not None and did:
            self.sdk.store.update_security_keys(
                did,
                ecdsa_private_key_hex=self.sdk._ecdsa_private_key_hex,
                device_token=self.sdk._device_token,
                x_tt_token=final_xtt,
                store_idc=final_idc,
                store_country=final_cc,
                cmpl_token=self.sdk._cmpl_token,
                passport_csrf_token=norm.passport_csrf_token,
                session_key=final_session_id,
                ttreq_seq_id=self.sdk._ttreq_seq_id,
                ttreq_prev_url=self.sdk._ttreq_prev_url,
                cookies=final_cookies,
                profile=self.sdk.profile,
                hardware_dna_hash=self.sdk.profile.hardware_dna_hash,
                proxy=self.sdk.proxy,
                ts_sign=self.sdk._ts_sign,
                sec_device_token=sec_dev_tok,
            )
            self.sdk.store.update_trust(
                did,
                delta=35,
                event="browser_cookie_elevated_to_mobile_session",
                event_data={
                    "account_id": final_uid,
                    "username": final_user,
                    "sec_user_id": beat_res.sec_user_id,
                    "store_idc": final_idc,
                    "store_country": final_cc,
                    "has_x_tt_token": bool(final_xtt),
                    "has_ttreq": bool(final_cookies.get("ttreq")),
                    "has_sec_device_token": bool(sec_dev_tok),
                    "session_origin": session_origin,
                },
                warmup_stage=3,
                session_key=final_session_id,
                passport_csrf_token=norm.passport_csrf_token,
            )
            persisted_flag = True

        return MobileSessionElevationResult(
            success=True,
            account_id=final_uid,
            username=final_user,
            nickname=beat_res.nickname or final_user,
            sec_user_id=beat_res.sec_user_id,
            email=beat_res.email,
            device_id=did,
            install_id=iid,
            openudid=self.sdk.profile.openudid,
            cdid=self.sdk.profile.cdid,
            device_model=self.sdk.profile.device_model,
            device_brand=self.sdk.profile.device_brand,
            os_version=self.sdk.profile.os_version,
            region=self.sdk.profile.region,
            store_idc=final_idc,
            store_country=final_cc,
            session_id=final_session_id,
            x_tt_token=final_xtt,
            device_token=self.sdk._device_token,
            cmpl_token=self.sdk._cmpl_token,
            tt_ticket_guard_public_key=self.sdk.ticket_guard.export_public_key_x962_b64(),
            hardware_dna_hash=self.sdk.profile.hardware_dna_hash,
            cluster_used=beat_res.cluster_used,
            is_mobile_ready=True,
            persisted_in_store=persisted_flag,
            message="Browser session cookies successfully elevated to Mobile Native Session",
            mobile_cookie_header=compiled_hdr,
            mobile_cookies=final_cookies,
            elevation_steps=steps,
            raw_profile=beat_res.raw_data,
            session_origin=session_origin,
        )


@dataclass(frozen=True, slots=True)
class ImportedBrowserProfileRecord:
    """Single profile extracted from an external browser profile database (`TictokUpload411/data/app.db`)."""

    profile_id: int
    name: str
    username: str
    tiktok_user_id: str
    sec_uid: str
    session_id: str
    proxy_id: int | None
    proxy_url: str | None
    country_code: str
    device_id: str
    install_id: str
    x_tt_token: str
    is_mobile_ready: bool
    mobile_cookies: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TikTokBatchCookieProfileImporter:
    """Extracts browser profiles from SQLite databases (such as `D:\\TictokUpload411\\data\\app.db`),
    decrypts optional Windows DPAPI (`dpapi:v1:` with `b"TAVM.secret-field.v1"` entropy) fields,
    and bridges each browser cookie profile into a pinned mobile `DeviceStore` entry.
    """

    def __init__(
        self,
        source_db_path: str | Path = r"D:\TictokUpload411\data\app.db",
    ) -> None:
        self.source_db_path = Path(source_db_path)

    @staticmethod
    def decrypt_dpapi_field(val: str | None) -> str | None:
        """Decrypt DPAPI-protected field with TAVM entropy, falling back to plaintext."""
        if not val or not val.startswith(_DPAPI_PREFIX):
            return val
        try:
            import win32crypt  # type: ignore[import-untyped]

            raw = base64.b64decode(val[len(_DPAPI_PREFIX):])
            _, dec = win32crypt.CryptUnprotectData(raw, _TAVM_DPAPI_ENTROPY, None, None, 1)
            return dec.decode("utf-8", errors="ignore")
        except Exception:
            return None

    def _resolve_proxy_url(self, conn: sqlite3.Connection, proxy_id: int | None) -> tuple[str | None, str]:
        if not proxy_id:
            return None, "us"
        cur = conn.cursor()
        cur.execute(
            "SELECT host, port, username, password, protocol, country_code FROM proxies WHERE id = ?",
            (proxy_id,),
        )
        row = cur.fetchone()
        if not row:
            return None, "us"
        host, port, user, enc_pass, proto, country = row
        pwd = self.decrypt_dpapi_field(enc_pass) or ""
        protocol = (proto or "http").lower()
        country_code = (country or "us").lower()
        if user and pwd:
            url = f"{protocol}://{user}:{pwd}@{host}:{port}"
        elif user:
            url = f"{protocol}://{user}@{host}:{port}"
        else:
            url = f"{protocol}://{host}:{port}"
        return url, country_code

    def scan_profiles(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        """Scan candidate browser profiles containing cookies from `source_db_path`."""
        if not self.source_db_path.is_file():
            return []
        conn = sqlite3.connect(self.source_db_path)
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT id, name, proxy_id, username_on_tiktok, tiktok_user_id, sec_uid
                FROM profiles
                WHERE (cookies_browser IS NOT NULL AND length(cookies_browser) > 10)
                   OR (cookies_json IS NOT NULL AND length(cookies_json) > 10)
                ORDER BY id ASC LIMIT ? OFFSET ?
                """,
                (limit, offset),
            )
            rows = cur.fetchall()
            return [
                {
                    "id": r[0],
                    "name": r[1] or "",
                    "proxy_id": r[2],
                    "username": r[3] or r[1] or "",
                    "tiktok_user_id": r[4] or "",
                    "sec_uid": r[5] or "",
                }
                for r in rows
            ]
        finally:
            conn.close()

    def import_profile_to_mobile_sdk(
        self,
        profile_id: int,
        *,
        sdk: TikTokSDK,
        verify_live: bool = False,
    ) -> ImportedBrowserProfileRecord | None:
        """Extract a single browser profile by `profile_id` and elevate it into `sdk`'s `DeviceStore`."""
        if not self.source_db_path.is_file():
            return None
        conn = sqlite3.connect(self.source_db_path)
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT id, name, proxy_id, cookies_browser, cookies_json,
                       username_on_tiktok, tiktok_user_id, sec_uid
                FROM profiles WHERE id = ?
                """,
                (profile_id,),
            )
            row = cur.fetchone()
            if not row:
                return None
            pid, name, prx_id, c_browser, c_json, uname, uid, sec_uid = row
            raw_cookie = self.decrypt_dpapi_field(c_browser or c_json)
            if not raw_cookie:
                return None
            proxy_url, country_code = self._resolve_proxy_url(conn, prx_id)
        finally:
            conn.close()

        norm = TikTokCookieBridgeNormalizer.normalize(
            raw_cookie,
            default_country_code=country_code,
        )
        if not norm.session_id:
            return None

        # Enrich uid_tt if present in profile metadata
        cookie_dict = norm.to_dict()
        if uid and not cookie_dict.get("uid_tt"):
            cookie_dict["uid_tt"] = str(uid)
            cookie_dict["uid_tt_ss"] = str(uid)
        if sec_uid and uid:
            sdk.bind_sec_uid(str(uid), str(sec_uid))

        bridge = TikTokBrowserToMobileSessionBridge(sdk)
        elev_res = bridge.elevate_browser_cookies_to_mobile_session(
            cookie_dict,
            proxy_url=proxy_url,
            country_code=country_code,
            execute_network=verify_live,
        )
        return ImportedBrowserProfileRecord(
            profile_id=int(pid),
            name=str(name or ""),
            username=elev_res.username or str(uname or name or ""),
            tiktok_user_id=elev_res.account_id or str(uid or ""),
            sec_uid=elev_res.sec_user_id or str(sec_uid or ""),
            session_id=norm.session_id,
            proxy_id=prx_id,
            proxy_url=proxy_url,
            country_code=country_code,
            device_id=elev_res.device_id,
            install_id=elev_res.install_id,
            x_tt_token=elev_res.x_tt_token,
            is_mobile_ready=elev_res.is_mobile_ready,
            mobile_cookies=elev_res.mobile_cookies,
        )
