"""Unified TikTok API Catalog & Androiky Best-Practice Protocol Suite.

Consolidated and distilled from:
1. `D:\\Androiky\\sdk\\python\\androiky_sdk` (v4.154.0+) — 100% of TikTok endpoints across all modules.
2. Direct DEX Bytecode Extraction from `com.zhiliaoapp.musically@36.5.4@arm64-v8a.apk` (`classes.dex` .. `classes49.dex`),
   recording exact `dex_sources` provenance for every bytecode-verified endpoint and adding real DEX routes
   that differ from synthetic OSS paths (e.g., `/api/v1/shop/cart/add_item_to_cart`, `/api/v1/trade/order/create`,
   `/passport/totp/*`, `/passport/fido2/*`, `/service/settings/v3/`).

Provides in a single reusable module:
1. Complete 165+ TikTok API Endpoint Registry (`TIKTOK_API_CATALOG` & `Endpoints`) across 12 domains:
   - Device Registration, Settings v2/v3, AppLog & Attestation (`/service/2/*`, `/service/settings/*`, `/top/v1`)
   - Passport Authentication, Login, OTP, Email/Mobile Register v2, 2FA, Trusted Devices, TOTP & FIDO2 Passkey (`/passport/*`)
   - Feed, Video Detail, Posts, Favorites & Search (`/aweme/v1/*`, `/aweme/v2/*`)
   - Social Interactions, Moderation, Spark Ads, Playlists & Upvotes (`/aweme/v1/commit/*`, `/tiktok/v1/upvote/*`)
   - Video Upload, Image/Contact Upload & Multipart TOS (`libbdvideouploader.so`)
   - Direct Messaging & Frontier IM (`0xfeed` binary framing + `/im/v1/*`, `/aweme/v1/im/*`)
   - Commercial Music, Copyright Precheck & Notifications
   - Live Webcast & Gift Streaming (`/webcast/*`)
   - TikTok Shop & OEC E-Commerce (both Androiky routes & exact `classes12/13.dex` `/api/v1/shop/*` + `/api/v1/trade/*` + `/aweme/v1/oec/*` routes)
   - Creator Rewards Program (CRP), Monetization, Violations & Appeals (`/tiktok/v1/creator/*`, `/tiktok/v2/violation/*`)
2. Regional Cluster & IDC Router (`resolve_regional_host`, `WafCircuitBreaker`)
3. Cronet Canonical Header Ordering & Monotonic `ttreq` Request Chain Token (`calculate_ttreq_token`)
4. ByteDance Passport Cryptography:
   - 1024-bit RSA PKCS#1 v1.5 Password Encryptor (`TikTokPasswordEncryptor`)
   - Dalvik `X.DW5.LIZIZ` XOR-5 Hex Codec (`xor5_hex_encode`, `xor5_hex_decode`) & Pure Hex Codec
   - Phone formatter (`format_mobile_for_bytecode`)
5. Zero-Trust REE NIST P-256 ECDSA `TicketGuard v3` & `DeviceGuard` Signer (`TicketGuardCoordinator`)
6. Action Precondition AppLog Telemetry Builder (`AppLogPreconditionBuilder`)
7. 360-Degree Error Taxonomist & Reproducible cURL Synthesizer (`TikTokErrorTaxonomist`)
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import enum
import hashlib
import hmac
import json
import random
import re
import secrets
import struct
import threading
import time
from typing import Any, Final
import zlib

from .apk_spec import DEFAULT_APP_VERSION

# ============================================================================
# 1. REGIONAL GATEWAY CLUSTERS, IDC ROUTING & WAF CIRCUIT BREAKER
# ============================================================================

HOST_AMER_USEAST1A: Final[str] = "https://api16-normal-c-useast1a.tiktokv.com"
HOST_AMER_USEAST2A: Final[str] = "https://api16-normal-c-useast2a.tiktokv.com"
HOST_US_ENCLAVE5: Final[str] = "https://api16-normal-useast5.tiktokv.us"
HOST_APAC_ALISG: Final[str] = "https://api16-normal-c-alisg.tiktokv.com"
HOST_EMEA_ALIEU: Final[str] = "https://api16-normal-c-alieu.tiktokv.com"
HOST_EU_CLOVER_NO1A: Final[str] = "https://api16-normal-no1a.tiktokv.eu"
HOST_GLOBAL_VA: Final[str] = "https://api16-va.tiktokv.com"
HOST_PASSPORT_API: Final[str] = "https://api.tiktokv.com"
HOST_PASSPORT_VA: Final[str] = "https://api-va.tiktokv.com"
HOST_LOG_VA: Final[str] = "https://log-va.tiktokv.com"
HOST_LOG_USEAST2A: Final[str] = "https://log16-normal-c-useast2a.tiktokv.com"
HOST_LOG_US_ENCLAVE5: Final[str] = "https://log16-normal-useast5.tiktokv.us"
HOST_LOG_EU_CLOVER_NO1A: Final[str] = "https://log16-normal-no1a.tiktokv.eu"
HOST_WEBCAST_USEAST1A: Final[str] = "https://webcast16-normal-c-useast1a.tiktokv.com"
HOST_WEBCAST_EU_NO1A: Final[str] = "https://webcast16-normal-no1a.tiktokv.eu"
HOST_WEBCAST_APAC_ALISG: Final[str] = "https://webcast16-normal-c-alisg.tiktokv.com"
HOST_WEBCAST_WEB: Final[str] = "https://webcast.tiktok.com"
HOST_INAPP_WEB_EU: Final[str] = "https://www-ttp2.tiktokw.eu"
HOST_SEARCH_EU_NO1A: Final[str] = "https://search32-normal-no1a.tiktokv.eu"
HOST_SEARCH_APAC_ALISG: Final[str] = "https://search32-normal-alisg.tiktokv.com"
HOST_SEARCH_AMER_USEAST1A: Final[str] = "https://search32-normal-useast1a.tiktokv.com"
HOST_SEARCH_AMER_USEAST2A: Final[str] = "https://search32-normal-useast2a.tiktokv.com"
HOST_VERIFY_WEBVIEW: Final[str] = "https://verification.tiktok.com/verify_center"
HOST_HTTPDNS_GLOBAL: Final[str] = "https://httpdns.byteoversea.com"
HOST_HTTPDNS_SG: Final[str] = "https://httpdns-sg.byteoversea.com"
HOST_WEB_TIKTOK: Final[str] = "https://www.tiktok.com"
HOST_TNC_APAC_ALISG: Final[str] = "https://tnc0-normal-alisg.tiktokv.com"
HOST_TNC_EU_NO1A: Final[str] = "https://tnc16-normal-no1a.tiktokv.eu"
HOST_TNC_AMER_USEAST5: Final[str] = "https://tnc16-normal-useast5.tiktokv.us"
HOST_MSSDK_APAC_ALISG: Final[str] = "https://mssdk22-normal-alisg.tiktokv.com"
HOST_MSSDK_EU_NO1A: Final[str] = "https://mssdk16-normal-no1a.tiktokv.eu"
HOST_MSSDK_AMER_USEAST5: Final[str] = "https://mssdk16-normal-useast5.tiktokv.us"
HOST_MSSDK_GLOBAL_VA: Final[str] = "https://mssdk22-normal.tiktokv.com"

_APAC_COUNTRIES: Final[frozenset[str]] = frozenset({
    "vn", "sg", "th", "id", "my", "ph", "jp", "kr", "tw", "hk",
    "in", "pk", "au", "nz", "sa", "ae", "kh", "la", "mm", "bd",
})
_EMEA_COUNTRIES: Final[frozenset[str]] = frozenset({
    "gb", "uk", "de", "fr", "it", "es", "nl", "pl", "se", "no", "fi",
    "tr", "ru", "ua", "ch", "at", "be", "cz", "ro", "ie", "pt",
})
_US_ENCLAVE_REGIONS: Final[frozenset[str]] = frozenset({"us", "as", "vi", "mp", "pr", "gu"})
_US_ENCLAVE_IDCS: Final[frozenset[str]] = frozenset({
    "useast5", "useast8", "us-eastred", "useastred", "useast1a", "useast2a", "useast2b", "maliva", "va",
})
_US_EAST2_IDCS: Final[frozenset[str]] = frozenset({"useast2a", "useast2b", "us-eastred", "useastred"})
_EU_IDCS: Final[frozenset[str]] = frozenset({"no1a", "ie", "eu", "alieu"})
_EU_WEBCAST_MIGRATED_IDCS: Final[frozenset[str]] = frozenset({"useast2b", "useastred", "us-eastred"})
_APAC_IDCS: Final[frozenset[str]] = frozenset({"alisg", "sg", "my", "my2"})


def resolve_regional_host(region: str = "US", store_idc: str = "", host_type: str = "api") -> str:
    """Resolve optimal TikTok regional cluster host from country ISO or `store-idc` cookie."""
    ht = host_type.lower()
    reg = (region or "US").strip().lower()
    idc = (store_idc or "").strip().lower()

    if ht == "log":
        if idc in _EU_IDCS:
            return HOST_LOG_EU_CLOVER_NO1A
        if idc in _US_EAST2_IDCS:
            return HOST_LOG_USEAST2A
        if idc in ("useast5", "useast8"):
            return HOST_LOG_US_ENCLAVE5
        if idc in _US_ENCLAVE_IDCS:
            return HOST_LOG_VA
        if not idc and reg in _EMEA_COUNTRIES:
            return HOST_LOG_EU_CLOVER_NO1A
        if not idc and reg in _US_ENCLAVE_REGIONS:
            return HOST_LOG_US_ENCLAVE5
        return HOST_LOG_VA
    if ht == "search":
        if idc in _EU_IDCS or (not idc and reg in _EMEA_COUNTRIES):
            return HOST_SEARCH_EU_NO1A
        if idc in _APAC_IDCS or (not idc and reg in _APAC_COUNTRIES):
            return HOST_SEARCH_APAC_ALISG
        return HOST_SEARCH_AMER_USEAST1A
    if ht == "webcast":
        if idc in _EU_IDCS or (reg in _EMEA_COUNTRIES and (not idc or idc in _EU_WEBCAST_MIGRATED_IDCS)):
            return HOST_WEBCAST_EU_NO1A
        if idc in _APAC_IDCS or (not idc and reg in _APAC_COUNTRIES):
            return HOST_WEBCAST_APAC_ALISG
        return HOST_WEBCAST_USEAST1A
    if ht == "inapp_web":
        if idc in _EU_IDCS or (not idc and reg in _EMEA_COUNTRIES):
            return HOST_INAPP_WEB_EU
        return HOST_WEB_TIKTOK
    if ht == "webcast_web":
        return HOST_WEBCAST_WEB
    if ht == "web":
        return HOST_WEB_TIKTOK
    if ht == "httpdns":
        return HOST_HTTPDNS_SG if reg in _APAC_COUNTRIES else HOST_HTTPDNS_GLOBAL
    if ht == "tnc":
        if idc in _EU_IDCS or (not idc and reg in _EMEA_COUNTRIES):
            return HOST_TNC_EU_NO1A
        if idc in _APAC_IDCS or (not idc and reg in _APAC_COUNTRIES):
            return HOST_TNC_APAC_ALISG
        return HOST_TNC_AMER_USEAST5
    if ht == "mssdk":
        if idc in _EU_IDCS or (not idc and reg in _EMEA_COUNTRIES):
            return HOST_MSSDK_EU_NO1A
        if idc in _APAC_IDCS or (not idc and reg in _APAC_COUNTRIES):
            return HOST_MSSDK_APAC_ALISG
        if idc in _US_ENCLAVE_IDCS or (not idc and reg in _US_ENCLAVE_REGIONS):
            return HOST_MSSDK_AMER_USEAST5
        return HOST_MSSDK_GLOBAL_VA

    if idc in _EU_IDCS:
        return HOST_EU_CLOVER_NO1A
    if idc in _APAC_IDCS:
        return HOST_APAC_ALISG
    if idc in _US_EAST2_IDCS:
        return HOST_AMER_USEAST2A
    if idc in ("useast5", "useast8"):
        return HOST_US_ENCLAVE5
    if idc in _US_ENCLAVE_IDCS:
        return HOST_AMER_USEAST1A
    if reg in _APAC_COUNTRIES:
        return HOST_APAC_ALISG
    if reg in _EMEA_COUNTRIES:
        return HOST_EU_CLOVER_NO1A
    return HOST_AMER_USEAST1A


def generate_tiktok_trace_id(device_id: str = "", aid: int = 1233) -> str:
    """Generate W3C trace-context compliant ByteDance trace ID (`00-{trace}-{trace[:16]}-01`)."""
    now_ms = round(time.time() * 1000)
    hex_chars = "0123456789abcdef"
    if not device_id or not device_id.isdigit():
        rand_suffix = "".join(random.choice(hex_chars) for _ in range(16))
        trace = f"{now_ms & 0xFFFFFFFF:08x}10{rand_suffix}"
    else:
        rand_pair = "".join(random.choice(hex_chars) for _ in range(2))
        trace = f"{int(device_id):016x}{rand_pair}0{int(aid):x}"
    trace_32 = (trace + "0" * 32)[:32]
    return f"00-{trace_32}-{trace_32[:16]}-01"


_TIKTOK_ALLOWED_HOST_SUFFIXES: Final[tuple[str, ...]] = (
    ".tiktokv.com",
    ".tiktokv.eu",
    ".tiktokv.us",
    ".tiktok.com",
    ".tiktokcdn.com",
    ".tiktokcdn-eu.com",
    ".tiktokw.eu",
    ".byteoversea.com",
    ".byteoversea.net",
    ".ibytedtos.com",
    ".muscdn.com",
)


_STRICT_DNS_HOSTNAME_RE: Final[re.Pattern[str]] = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$",
    re.ASCII,
)


def is_allowed_tiktok_hostname(hostname: str, *, allow_loopback: bool = False) -> bool:
    raw = (hostname or "").strip().lower()
    if not raw or any(ch in raw for ch in ("\\", "?", "#", "@", "/", " ", "\t", "\r", "\n")):
        return False
    host = raw.rstrip(".")
    if not host or host.startswith("."):
        return False
    if allow_loopback and host in ("127.0.0.1", "localhost", "::1"):
        return True
    if not _STRICT_DNS_HOSTNAME_RE.fullmatch(host):
        return False
    bare_allowed = {"tiktok.com", "tiktokv.com", "tiktokv.eu", "tiktokv.us", "byteoversea.com"}
    return host in bare_allowed or host.endswith(_TIKTOK_ALLOWED_HOST_SUFFIXES)


def validate_tiktok_https_base_url(url: str, *, allow_loopback: bool = False) -> str:
    import urllib.parse

    raw = (url or "").strip()
    if not raw:
        raise ValueError("Base URL cannot be empty")
    if any(ch in raw for ch in ("\\", "\r", "\n", "\t")):
        raise ValueError(f"Unsafe characters in TikTok URL: {raw!r}")
    parsed = urllib.parse.urlparse(raw)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError(f"Disallowed URL components in TikTok base URL: {raw!r}")
    if parsed.path not in ("", "/"):
        raise ValueError(f"Unexpected path in TikTok base URL: {raw!r}")
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()
    port = parsed.port
    is_loopback = host in ("127.0.0.1", "localhost", "::1")
    if scheme == "https":
        if not is_allowed_tiktok_hostname(host, allow_loopback=allow_loopback):
            raise ValueError(f"Disallowed TikTok host: {host!r}")
        if port not in (None, 443) and not (allow_loopback and is_loopback):
            raise ValueError(f"Disallowed port in TikTok base URL: {port!r}")
    elif allow_loopback and scheme == "http" and is_loopback:
        pass
    else:
        raise ValueError(f"Unsafe URL scheme/host for TikTok transport: {raw!r}")
    return f"{scheme}://{parsed.netloc}".rstrip("/")


class WafCircuitBreaker:
    """Tracks Akamai Edge WAF (tt_block=2022) & TLB 502 blocks and cools down regional hosts."""

    def __init__(self, cooldown_seconds: int = 900) -> None:
        self._lock = threading.RLock()
        self._cooldown_sec = cooldown_seconds
        self._blocked_until: dict[str, float] = {}

    def record_block(self, host: str) -> None:
        with self._lock:
            self._blocked_until[host.rstrip("/")] = time.time() + self._cooldown_sec

    def is_available(self, host: str) -> bool:
        key = host.rstrip("/")
        with self._lock:
            expiry = self._blocked_until.get(key)
            if expiry is None:
                return True
            if time.time() >= expiry:
                del self._blocked_until[key]
                return True
            return False

    def select_host(self, preferred: str, fallbacks: tuple[str, ...] = (
        HOST_AMER_USEAST2A, HOST_AMER_USEAST1A, HOST_APAC_ALISG, HOST_GLOBAL_VA, HOST_EU_CLOVER_NO1A
    )) -> str:
        low_pref = preferred.lower()
        if "www.tiktok.com" in low_pref or "webcast.tiktok.com" in low_pref:
            return preferred
        if self.is_available(preferred):
            return preferred
        for fb in fallbacks:
            if self.is_available(fb):
                return fb
        return preferred


# ============================================================================
# 2. COMPLETE TIKTOK API ENDPOINT CATALOG (165+ ENDPOINTS: ANDROIKY + DEX v36.5.4)
# ============================================================================

@dataclass(frozen=True, slots=True)
class ApiEndpointSpec:
    """Metadata descriptor for a single TikTok API endpoint with DEX provenance."""

    name: str
    category: str
    method: str
    path: str
    host_type: str = "api"  # "api" | "log" | "passport" | "passport_va" | "webcast" | "web" | "httpdns"
    content_type: str | None = None
    encrypt_body: bool = False
    requires_auth: bool = False
    requires_ticket_guard: bool = False
    warmup_stage: int = 1
    default_params: dict[str, str] = field(default_factory=dict)
    default_payload: dict[str, Any] = field(default_factory=dict)
    web_mirror_path: str = ""
    dex_sources: tuple[str, ...] = ()
    description: str = ""
    compress_type: str | None = None

    @property
    def bytecode_verified(self) -> bool:
        """True if this exact URI path literal was extracted from TikTok v36.5.4 classes*.dex."""
        return len(self.dex_sources) > 0


_FORM_CT: Final[str] = "application/x-www-form-urlencoded; charset=UTF-8"
_JSON_CT: Final[str] = "application/json; charset=utf-8"
_TTDATA_CT: Final[str] = "application/octet-stream;tt-data=a"


class Endpoints:
    """String path constants for direct use with `sdk.call()` or `sdk.call_catalog()`."""

    # --- 1. Device Lifecycle, Settings, AppLog & Attestation ---
    DEVICE_REGISTER = "/service/2/device_register/"
    APP_ALERT_CHECK = "/service/2/app_alert_check/"
    LOG_SETTINGS = "/service/2/log_settings/"
    APP_LOG = "/service/2/app_log/"
    APP_LOG_TEST = "/service/2/app_log_test/"
    DEVICE_SDK_STATS_COLLECT = "/service/2/device_sdk/stats_collect/"
    SERVICE_SETTINGS_V2 = "/service/settings/v2/"
    SERVICE_SETTINGS_V3 = "/service/settings/v3/"
    DSIGN_DEVICE_GUARD = "/service/2/dsign/"
    DEVICE_HEARTBEAT = "/log/2/device_heartbeat/"
    COMPLIANCE_SETTINGS = "/tiktok/v1/ultimate/cmpl/settings/"
    HTTPDNS_RESOLVE = "/v1/resolve"

    # --- 2. Passport Authentication, Login, Signup, Recovery, 2FA, TOTP & FIDO2 ---
    PASSPORT_USER_LOGIN = "/passport/user/login/"
    PASSPORT_USER_LOGIN_PRE_CHECK = "/passport/user/login/pre_check/"
    PASSPORT_USER_LOGOUT = "/passport/user/logout/"
    PASSPORT_LOGIN_BY_PASSPORT_TICKET = "/passport/user/login_by_passport_ticket/"
    PASSPORT_LOGIN_BY_VERIFY_TICKET = "/passport/user/login_by_verify_ticket/"
    PASSPORT_USER_GET_DATA_BY_TICKET = "/passport/user/get_data_by_ticket/"
    PASSPORT_USER_CONFIRM_NOTIFICATION = "/passport/user/confirm_notification/"
    PASSPORT_USER_INFO = "/passport/user/info/"
    PASSPORT_ACCOUNT_INFO_V2 = "/passport/account/info/v2/"
    PASSPORT_ACCOUNT_SWITCH_V2 = "/passport/account/switch/v2/"
    PASSPORT_ACCOUNT_VERIFY = "/passport/account/verify/"
    PASSPORT_ACCOUNT_LOOKUP_DEVICE = "/passport/account_lookup/device/"
    PASSPORT_TOKEN_BEAT = "/passport/token/beat/"
    PASSPORT_TOKEN_BEAT_V2 = "/passport/token/beat/v2/"
    PASSPORT_TOKEN_CHANGE = "/passport/token/change/"
    PASSPORT_MOBILE_SEND_CODE = "/passport/mobile/send_code/v1/"
    PASSPORT_MOBILE_SEND_VOICE_CODE = "/passport/mobile/send_voice_code/"
    PASSPORT_MOBILE_CHECK_CODE = "/passport/mobile/check_code/"
    PASSPORT_MOBILE_VALIDATE_CODE_V1 = "/passport/mobile/validate_code/v1/"
    PASSPORT_MOBILE_SMS_LOGIN = "/passport/mobile/sms_login/"
    PASSPORT_MOBILE_SMS_LOGIN_ONLY = "/passport/mobile/sms_login_only/"
    PASSPORT_MOBILE_SMS_LOGIN_CONTINUE = "/passport/mobile/sms_login_continue/"
    PASSPORT_MOBILE_REUSED_LOGIN = "/passport/mobile/mobile_reused_login/"
    PASSPORT_ORIGIN_MOBILE_LOGIN = "/passport/mobile/origin_mobile_login/"
    PASSPORT_MOBILE_GET_QRCODE = "/passport/mobile/get_qrcode/"
    PASSPORT_MOBILE_CHECK_QRCONNECT = "/passport/mobile/check_qrconnect/"
    PASSPORT_OPEN_SCAN_QRCODE = "/passport/open/scan_qrcode/"
    PASSPORT_OPEN_CONFIRM_QRCODE = "/passport/open/confirm_qrcode/"
    PASSPORT_MOBILE_LOGIN = "/passport/mobile/login/"
    PASSPORT_MOBILE_REGISTER = "/passport/mobile/register/"
    PASSPORT_MOBILE_BIND_V1 = "/passport/mobile/bind/v1/"
    PASSPORT_MOBILE_CHANGE_V1 = "/passport/mobile/change/v1/"
    PASSPORT_EMAIL_SEND_CODE = "/passport/email/send_code/"
    PASSPORT_EMAIL_CHECK_CODE = "/passport/email/check_code/"
    PASSPORT_EMAIL_LOGIN = "/passport/email/login/"
    PASSPORT_EMAIL_REGISTER_V2 = "/passport/email/register/v2/"
    PASSPORT_EMAIL_REGISTER_VERIFY = "/passport/email/register_verify/"
    PASSPORT_EMAIL_REGISTER_VERIFY_LOGIN = "/passport/email/register_verify_login/"
    PASSPORT_EMAIL_CODE_LOGIN = "/passport/app/email/code_login/"
    PASSPORT_APP_EMAIL_REGISTER_CODE_VERIFY = "/passport/app/email/register/code_verify/"
    PASSPORT_APP_EMAIL_REGISTER_TICKET_REGISTER = "/passport/app/email/register/ticket_register/"
    PASSPORT_EMAIL_BIND = "/passport/email/bind/"
    PASSPORT_EMAIL_CHANGE = "/passport/email/change/"
    PASSPORT_EMAIL_VERIFY = "/passport/email/verify/"
    PASSPORT_USER_CHECK_EMAIL_REGISTERED = "/passport/user/check_email_registered"
    PASSPORT_PASSWORD_RESET_BY_EMAIL_TICKET = "/passport/password/reset_by_email_ticket/"
    PASSPORT_PASSWORD_RESET_BY_TICKET = "/passport/password/reset_by_ticket/"
    PASSPORT_PASSWORD_FORCED_RESET_BY_EMAIL_TICKET = "/passport/password/forced_reset_by_email_ticket/"
    PASSPORT_PASSWORD_FORCED_RESET_BY_TICKET = "/passport/password/forced_reset_by_ticket/"
    PASSPORT_PASSWORD_SET = "/passport/password/set/"
    PASSPORT_PASSWORD_CHANGE = "/passport/password/change/"
    PASSPORT_PASSWORD_CHECK = "/passport/password/check/"
    PASSPORT_PASSWORD_HAS_SET = "/passport/password/has_set/"
    PASSPORT_LOGIN_NAME_CHECK = "/passport/login_name/check/"
    PASSPORT_LOGIN_NAME_REGISTER = "/passport/login_name/register/"
    PASSPORT_LOGIN_NAME_UPDATE = "/passport/login_name/update/"
    PASSPORT_APP_REGION = "/passport/app/region/"
    PASSPORT_APP_REGION_ALERT = "/passport/app/region_alert/"
    PASSPORT_APP_AUTH_BROADCAST = "/passport/app/auth_broadcast/"
    PASSPORT_APP_STORE_REGION = "/passport/app/store_region/"
    PASSPORT_CLOUD_TOKEN_ENABLE = "/passport/cloud_token/enable/"
    PASSPORT_CLOUD_TOKEN_LOGIN = "/passport/cloud_token/login/"
    PASSPORT_DEVICE_ONE_LOGIN = "/passport/device/one_login/"
    PASSPORT_DEVICE_RECORD_STATUS_GET = "/passport/user/device_record_status/get/"
    PASSPORT_DEVICE_RECORD_STATUS_SET = "/passport/user/device_record_status/set/"
    PASSPORT_DEVICE_TRUST_USERS = "/passport/device/trust_users/"
    PASSPORT_AUTH_GET_NONCE = "/passport/auth/get_nonce/"
    PASSPORT_AUTH_LOGIN = "/passport/auth/login/"
    PASSPORT_AUTH_LOGIN_ONLY = "/passport/auth/login_only/"
    PASSPORT_AUTH_VERIFY = "/passport/auth/verify/"
    PASSPORT_AUTH_ONE_LOGIN = "/passport/auth/one_login/"
    PASSPORT_OIDC_PREPARE = "/passport/oidc/prepare/"
    PASSPORT_OIDC_LOGIN = "/passport/oidc/login/"
    PASSPORT_ACCOUNT_VERIFY = "/passport/account/verify/"
    PASSPORT_SHARK_SAFE_VERIFY = "/passport/shark/safe_verify/"
    PASSPORT_SHARK_SAFE_VERIFY_V2 = "/passport/shark/safe_verify/v2/"
    PASSPORT_SHARK_SAFE_VERIFY_MANAGE = "/passport/shark/safe_verify/verification_manage/"
    PASSPORT_2FA_AVAILABLE_WAYS = "/passport/auth/available_ways/"
    PASSPORT_2FA_GET_LIST = "/passport/safe/two_step_verification/get_verification_list/"
    PASSPORT_2FA_ADD = "/passport/safe/two_step_verification/add_verification/"
    PASSPORT_2FA_REMOVE = "/passport/safe/two_step_verification/remove_verification/"
    PASSPORT_2FA_REMOVE_ALL = "/passport/safe/two_step_verification/remove_all/"
    PASSPORT_2FA_ADD_AUTH_DEVICE = "/passport/safe/two_step_verification/add_auth_device/"
    PASSPORT_2FA_REMOVE_AUTH_DEVICE = "/passport/safe/two_step_verification/remove_auth_device/"
    PASSPORT_2FA_GET_AUTH_DEVICE_LIST = "/passport/safe/two_step_verification/get_auth_device_list/"
    PASSPORT_SAFE_LOGIN_DEVICE_LIST = "/passport/safe/login_device/list/"
    PASSPORT_SAFE_RECOMMEND_DEVICE_LIST = "/passport/safe/recommend_device/list/"
    PASSPORT_TOTP_REGISTER_V2 = "/passport/totp/register/v2/"
    PASSPORT_TOTP_BIND_VERIFY = "/passport/totp/bind_verify/"
    PASSPORT_TOTP_VERIFY = "/passport/totp/verify/"
    PASSPORT_TOTP_VERIFY_WITHOUT_LOGIN = "/passport/totp/verify_without_login/"
    PASSPORT_TOTP_STATUS = "/passport/totp/status/"
    PASSPORT_TOTP_UPDATE = "/passport/totp/update/"
    PASSPORT_FIDO2_BEGIN_REGISTRATION = "/passport/fido2/begin_user_registration/"
    PASSPORT_FIDO2_FINISH_REGISTRATION = "/passport/fido2/finish_user_registration/"
    PASSPORT_FIDO2_BEGIN_LOGIN = "/passport/fido2/begin_discoverable_user_login/"
    PASSPORT_FIDO2_FINISH_LOGIN = "/passport/fido2/finish_discoverable_user_login/"
    PASSPORT_WEB_VERIFY_STATUS = "/passport/web/verify/status/"
    PASSPORT_WEB_ACCOUNT_INFO = "/passport/web/account/info/"

    # --- 3. Feed, Discovery, Video Detail, User Profile & Search ---
    FEED_V1 = "/aweme/v1/feed/"
    FEED_V2 = "/aweme/v2/feed/"
    FOLLOW_FEED_RECOMMEND = "/aweme/v1/follow/feed/recommend/"
    AWEME_DETAIL = "/aweme/v1/aweme/detail/"
    MULTI_AWEME_DETAIL = "/aweme/v1/multi/aweme/detail/"
    USER_PROFILE_OTHER = "/aweme/v1/user/profile/other/"
    USER_PROFILE_SELF = "/aweme/v1/user/profile/self/"
    USER_PROFILE_SELF_V1 = "/tiktok/user/profile/self/v1"
    USER_PRIVATE_POSTS = "/aweme/v1/private/aweme/"
    USER_SETTINGS = "/aweme/v1/user/settings/"
    USER_SET_SETTINGS = "/aweme/v1/user/set/settings/"
    USER_UNIQUEID_CHECK = "/aweme/v1/user/uniqueid/"
    USER_BLOCK = "/aweme/v1/user/block/"
    USER_BLOCK_LIST = "/aweme/v1/user/block/list/"
    USER_POSTS = "/aweme/v1/aweme/post/"
    USER_FAVORITES = "/aweme/v1/aweme/favorite/"
    USER_LISTCOLLECTION = "/aweme/v1/aweme/listcollection/"
    SEARCH_ITEM = "/aweme/v1/search/item/"
    SEARCH_GENERAL_SINGLE = "/aweme/v1/general/search/single/"
    SEARCH_GENERAL_STREAM = "/aweme/v1/general/search/stream/"
    SEARCH_USER = "/aweme/v1/discover/search/"
    SEARCH_SUG = "/aweme/v1/search/sug/"
    SEARCH_PLACE = "/aweme/v1/search/place/"
    SEARCH_PHOTO = "/aweme/v1/search/photo/"
    SEARCH_ECOM_SINGLE = "/aweme/v1/search/single/ecom/"
    CHALLENGE_DETAIL = "/aweme/v1/challenge/detail/"
    CHALLENGE_AWEME = "/aweme/v1/challenge/aweme/"

    # --- 4. Social Interactions, Advanced Video Ops, Moderation & Spark Ads ---
    COMMIT_ITEM_DIGG = "/aweme/v1/commit/item/digg/"
    COMMIT_DISLIKE_ITEM = "/aweme/v1/commit/dislike/item/"
    COMMIT_FOLLOW_USER = "/aweme/v1/commit/follow/user/"
    COMMIT_FOLLOW_REQUEST_APPROVE = "/aweme/v1/commit/follow/request/approve/"
    COMMIT_FOLLOW_REQUEST_REJECT = "/aweme/v1/commit/follow/request/reject/"
    COMMENT_LIST_V1 = "/aweme/v1/comment/list/"
    COMMENT_LIST_V2 = "/aweme/v2/comment/list/"
    COMMENT_LIST_REPLY = "/aweme/v1/comment/list/reply/"
    COMMENT_PUBLISH = "/aweme/v1/comment/publish/"
    COMMENT_DELETE = "/aweme/v1/comment/delete/"
    COMMENT_DIGG = "/aweme/v1/comment/digg/"
    COMMENT_PIN = "/aweme/v1/comment/pin/"
    COMMENT_FILTER_GET_WORDS = "/aweme/v2/comment/filter/get_words/"
    COMMENT_FILTER_UPDATE_WORDS = "/aweme/v2/comment/filter/update_words/"
    AWEME_COLLECT = "/aweme/v1/aweme/collect/"
    AWEME_STATS = "/aweme/v1/aweme/stats/"
    AWEME_TOP_PIN = "/aweme/v1/aweme/top/"
    AWEME_MODIFY_POST = "/aweme/v1/aweme/modify/post/"
    AWEME_SOUND_CHECK = "/aweme/v1/aweme/sound/check/"
    AWEME_AUDIT_DETAIL = "/aweme/v1/aweme/audit/detail/"
    AWEME_APPEAL = "/aweme/v1/aweme/appeal/"
    ITEM_PROMOTE_AUTH = "/aweme/v1/item/promote/auth/"
    ITEM_PROMOTE_CODE = "/aweme/v1/item/promote/code/"
    PLAYLIST_ITEM_ADD = "/aweme/v1/playlist/item/add/"
    TIKTOK_UPVOTE_SINGLE_PUBLISH = "/tiktok/v1/upvote/publish"
    TIKTOK_UPVOTE_PUBLISH = "/tiktok/v1/upvote/batch_publish/"
    TIKTOK_UPVOTE_DELETE = "/tiktok/v1/upvote/delete"
    TIKTOK_UPVOTE_DIGG = "/tiktok/v1/upvote/digg/"
    TIKTOK_UPVOTE_LIST = "/tiktok/v1/upvote/list"
    TIKTOK_UPVOTE_BATCH_LIST = "/tiktok/v1/upvote/batch_list"
    TIKTOK_UPVOTE_ITEM_LIST = "/tiktok/v1/upvote/item/list"
    F2F_FOLLOW = "/aweme/v3/f2f/follow/"
    REMOVE_FOLLOWER = "/aweme/v1/remove/follower/"
    FOLLOWER_LIST = "/aweme/v1/user/follower/list/"
    FOLLOWING_LIST = "/aweme/v1/user/following/list/"

    # --- 5. Video Upload, Image/Contacts Upload & Publishing (TOS + VOD) ---
    UPLOAD_AUTHKEY = "/aweme/v1/upload/authkey/"
    UPLOAD_IMAGE = "/aweme/v1/upload/image/"
    USER_COMMIT = "/aweme/v1/commit/user/"
    UPLOAD_CONTACTS = "/aweme/v1/upload/contacts/"
    UPLOAD_HASHCONTACTS = "/aweme/v1/upload/hashcontacts/"
    VOD_TOP_V1 = "/top/v1"
    CREATE_AWEME = "/aweme/v1/create/aweme/"
    AWEME_DELETE = "/aweme/v1/aweme/delete/"
    AWEME_MODIFY_VISIBILITY = "/aweme/v1/aweme/modify/visibility/"

    # --- 6. Direct Messaging (DM) & Frontier IM ---
    IM_CLOUD_TOKEN = "/aweme/v1/im/cloud/token/"
    IM_SET_CHATPRIV = "/aweme/v1/im/set/chatpriv/"
    IM_SPOTLIGHT_MULTI_RELATION = "/aweme/v1/im/spotlight/multi_relation/"
    IM_SEND_MESSAGE = "/im/v1/send_message/"
    IM_MESSAGE_SEND_V1 = "/im/message/send/v1/"
    IM_CONVERSATION_MARK_READ = "/im/v1/conversation/mark_read/"
    IM_CREATOR_INBOX_LIST = "/api/v1/im/shop_creator/creator/conversation_inbox_api/list"

    # --- 7. Commercial Audio, Music & Notifications ---
    MUSIC_DETAIL = "/aweme/v1/music/detail/"
    MUSIC_SEARCH = "/aweme/v1/music/search/"
    MUSIC_COLLECT = "/aweme/v1/music/collect/"
    MUSIC_PRECHECK = "/aweme/v1/music/precheck/"
    MUSIC_AWEME_LIST = "/aweme/v1/music/aweme/"
    MUSIC_RECOMMEND_BY_VIDEO = "/aweme/v1/music/recommend/by/video/"
    COMMERCE_MUSIC_CHOICES = "/aweme/v1/commerce/music/choices/"
    PRIVACY_UNIFIED_CONFIG = "/tiktok/privacy/unified_config/v1"
    PRIVACY_USER_SETTINGS_V2 = "/tiktok/privacy/user/settings/v2"
    PRIVACY_SETTING_RESTRICTION = "/tiktok/privacy/setting/restriction/v1"
    PRIVACY_ITEM_RESTRICTION = "/tiktok/privacy/item/restriction/v1"
    NOTICE_COUNT = "/aweme/v1/notice/count/"
    NOTICE_MULTI = "/aweme/v1/notice/multi/"
    NOTICE_JANUS_MULTI = "/aweme/janus/v1/notice/multi/"
    NOTICE_SKYLIGHT_V1 = "/tiktok/notice/skylight/v1/"
    NOTICE_ENTRANCE_LIST_V1 = "/tiktok/notice/entrance/list/v1/"
    NOTICE_LIST = "/aweme/v1/notice/list/"
    NOTICE_DELETE = "/aweme/v1/notice/del/"

    # --- 8. Live Streaming (Webcast) ---
    WEBCAST_ROOM_ENTER = "/webcast/room/enter/"
    WEBCAST_ROOM_CREATE = "/webcast/room/create/"
    WEBCAST_ROOM_CREATE_INFO = "/webcast/room/create_info/"
    WEBCAST_ROOM_CHAT = "/webcast/room/chat/"
    WEBCAST_ROOM_LIKE = "/webcast/room/like/"
    WEBCAST_ROOM_CHECK_ALIVE = "/webcast/room/check_alive/"
    WEBCAST_GIFT_SEND = "/webcast/gift/send/"
    WEBCAST_GIFT_LIST = "/webcast/gift/list/"
    WEBCAST_ROOM_INFO = "/webcast/room/info/"

    # --- 9. TikTok Shop & OEC E-Commerce (Androiky + DEX v36.5.4 Exact Paths) ---
    SHOP_PRODUCT_DETAIL = "/api/v1/shop/product/detail/"
    SHOP_SEARCH_PRODUCTS = "/api/v1/shop/search/products/"
    SHOP_SHOWCASE_LIST = "/api/v1/shop/showcase/list/"
    SHOP_CART_ADD = "/api/v1/shop/cart/add/"
    SHOP_ORDER_CREATE = "/api/v1/shop/order/create/"
    SHOP_ORDER_DETAIL = "/api/v1/shop/order/detail/"
    SHOP_AFFILIATE_BIND_ANCHOR = "/api/v1/shop/affiliate/bind_anchor/"
    # DEX-exact OEC / TikTok Shop paths in classes12.dex & classes13.dex:
    DEX_SHOP_PRODUCT_INFO_GET = "/api/v1/shop/product_info/get"
    DEX_SHOP_CART_ADD_ITEM = "/api/v1/shop/cart/add_item_to_cart"
    DEX_SHOP_CART_GET = "/api/v1/shop/cart/get_cart"
    DEX_SHOP_RECOMMEND_FEED = "/api/v1/shop/recommend/feed"
    DEX_SHOP_VOUCHER_CLAIM = "/api/v1/shop/voucher/claim"
    DEX_TRADE_ORDER_CREATE = "/api/v1/trade/order/create"
    DEX_TRADE_LIST_ORDER_GET = "/api/v1/trade/list_order/get"
    DEX_AFFILIATE_TTSHOP_SHOWCASE = "/api/v1/affiliate/account/ttshop/showcase"
    DEX_I18NSHOP_SHOWCASE_ADD = "/aweme/v1/i18nshop/showcase/add/"
    DEX_OEC_LIVE_PRODUCT_LIST = "/aweme/v1/oec/affiliate/live/product/list"
    DEX_OEC_CREATOR_RECOMMENDED_PRODUCTS = "/aweme/v1/oec/affiliate/creator/recommended_products"

    # --- 10. Creator Rewards Program (CRP), Monetization, Appeals & Health ---
    CREATOR_TOOLS = "/tiktok/v1/creator/tools/"
    CREATOR_PLUS_FEATURES = "/tiktok/v1/creator/plus/features"
    CREATOR_PLUS_ENROLL = "/tiktok/v1/creator/plus/enroll"
    CREATOR_RECORD_EVENT = "/tiktok/v1/creator/record_event"
    CREATOR_M10N_ENTRY = "/tiktok/v1/creator/m10n_center/entry"
    CREATOR_M10N_ALL_PROGRAMS = "/tiktok/v1/creator/m10n_center/all_programs"
    CREATOR_M10N_LANDING = "/tiktok/v1/creator/m10n_center/landing"
    CREATOR_M10N_BALANCE_DETAILS = "/tiktok/v1/creator/m10n_center/balance_details"
    CREATOR_M10N_REWARD_ANALYTICS = "/tiktok/v1/creator/m10n_center/reward_analytics"
    CREATOR_M10N_REWARD_ANALYTICS_PER_POST = "/tiktok/v1/creator/m10n_center/reward_analytics_per_post"
    CREATOR_M10N_SETTINGS = "/tiktok/v1/creator/m10n_center/settings"
    CREATOR_M10N_TASK_LIST = "/tiktok/v1/creator/m10n_center/task_list"
    STUDIO_PLATFORM_PAGE = "/tiktok/v1/studio_platform/page"
    WEBCAST_WALLET_TOTAL_BALANCE = "/webcast/wallet_api/get_total_balance"
    WEBCAST_VIOLATION_MULTI_STATUS = "/webcast/perception/violation/multi_status/"
    CREATOR_ACADEMY_FILTER = "/tiktok/v1/creator/academy/filter/"
    STUDIO_RESOURCES_V1 = "/tiktok/studio/resources/v1/"
    METRICS_GET_STATUS = "/aweme/v1/metrics/getStatus/"
    DATA_INSIGHT_V2 = "/aweme/v2/data/insight/"
    VIOLATION_LIST_V1 = "/aweme/v1/violation/list/"
    VIOLATION_DETAIL_V2 = "/tiktok/v2/violation/detail/"
    APPEAL_REASON_V1 = "/tiktok/v1/appeal/reason/"
    APPEAL_STATUS_V2 = "/aweme/v2/appeal/status/"
    APPEAL_COMMIT_V2 = "/aweme/v2/appeal/commit/"
    PAID_CONTENT_CREATOR_COLLECTIONS = "/tiktok/v1/paid_content/creator/collections/"
    PAID_CONTENT_CREATE_ORDER = "/tiktok/v1/paid_content/product/create_order/"
    CREATOR_MONETIZATION_STATUS = "/aweme/v1/creator/monetization/status/"
    CREATOR_MONETIZATION_APPLY = "/aweme/v1/creator/monetization/apply/"
    CREATOR_MONETIZATION_REAPPLY = "/aweme/v1/creator/monetization/reapply/"
    CREATOR_MONETIZATION_REAPPLY_ELIGIBILITY = "/aweme/v1/creator/monetization/reapply/eligibility/"
    CREATOR_MONETIZATION_DASHBOARD = "/aweme/v1/creator/monetization/dashboard/"
    CREATOR_MONETIZATION_VIOLATIONS = "/aweme/v1/creator/monetization/violations/"
    CREATOR_MONETIZATION_VIOLATION_DETAIL = "/aweme/v1/creator/monetization/violation/detail/"
    CREATOR_MONETIZATION_APPEAL = "/aweme/v1/creator/monetization/appeal/"
    CREATOR_MONETIZATION_APPEAL_STATUS = "/aweme/v1/creator/monetization/appeal/status/"
    CREATOR_MONETIZATION_EVIDENCE_UPLOAD = "/aweme/v1/creator/monetization/evidence/upload/"
    CREATOR_MONETIZATION_ACCOUNT_DISPUTE = "/aweme/v1/creator/monetization/account/dispute/"
    CREATOR_MONETIZATION_RETROACTIVE = "/aweme/v1/creator/monetization/retroactive/"
    CREATOR_ACCOUNT_HEALTH = "/aweme/v1/creator/account/health/"
    CREATOR_SUPPORT_TICKET_CREATE = "/aweme/v1/creator/support/ticket/create/"
    WEB_MODERATION_PENALTIES = "/api/moderation/penalties"
    ACCOUNT_BAN_DETAIL_V1 = "/tiktok/account/ban/detail/get/v1/"
    UGC_SOUND_COPYRIGHT_CHECK = "/tiktok/ugc_sound/check/"
    POST_EDIT_V1 = "/tiktok/post/edit/v1/"
    CONSENTBOX_SHOULD_SHOW = "/tiktok/v1/consentbox/should_show/"
    POLICY_NOTICE_APPROVE = "/aweme/v1/policy/notice/approve/"
    CREATOR_INBOX_SETTING_UPDATE_V1 = "/tiktok/notice/creator_inbox_setting/update/v1/"
    VIDEO_GIFT_ELIGIBILITY = "/tiktok/v1/gift/eligibility/"
    VIDEO_GIFT_SETTING = "/tiktok/v1/gift/setting/"
    AD_AUTHORIZATION_UPDATE = "/aweme/v1/ad/authorization/update/"
    BA_QUIT_CHECK = "/aweme/v1/ad/ba/quitcheck/"
    BA_QUIT = "/aweme/v1/ad/ba/quit/"
    STUDIO_WEB_USER = "/tiktokstudio/api/web/user"
    WEBCAST_PAYOUT_ONBOARDING_V2 = "/webcast/api/money/payout_onboarding/v2/onboarding_detail/"
    WEBCAST_PAYOUT_BIND_URL_V1 = "/webcast/api/money/payout_onboarding/v1/payment_instrument_bind_url/"
    WEBCAST_MYWALLET_V1 = "/webcast/wallet_api_tiktok/mywallet/"
    WEBCAST_MYWALLET_V2 = "/webcast/wallet_api_tiktok/v2/mywallet/"
    WEBCAST_COMPLIANCE_KYC_DETAIL = "/webcast/api/compliance/kyc/v1/info/detail"
    WEBCAST_KYC_INCENTIVE = "/webcast/wallet_api/kyc_incentive/"
    WALLET_GATEWAY_HOME_ASSET = "/webcast/api/money/tt_wallet_gateway/v1/home_page/asset"
    WALLET_GATEWAY_HOME_VALUABLE = "/webcast/api/money/tt_wallet_gateway/v1/home_page/valuable"
    WALLET_GATEWAY_TOP_NOTICES = "/webcast/api/money/tt_wallet_gateway/v1/top_notices"
    WALLET_ABS_STATUS = "/webcast/wallet_api_tiktok/get_abs_status"
    STUDIO_COUNTER_GET_HASH_COUNT = "/tiktokstudio/api/web/counter/getHashCount"
    STUDIO_MANAGE_ITEM_LIST_V1 = "/tiktok/creator/manage/item_list/v1/"
    STUDIO_ANALYTICS_INSIGHTS_V1 = "/tiktok/v1/analytics/insights/"
    CREATOR_PUBLISH_SETTING_V1 = "/tiktok/v1/creator/publish_setting/"
    CREATOR_AI_COMMENT_OVERVIEW = "/tiktok/v1/creator/ai_comment/analytics_overview"
    CREATOR_CONTENT_CHECK_CREATE = "/tiktok/v1/creator/content/check/create"
    STUDIO_WEB_PROJECT_POST_V1 = "/tiktok/web/project/post/v1/"
    STUDIO_WEB_VIDEO_UPLOAD_AUTH = "/api/v1/video/upload/auth/"
    CREATOR_DASHBOARD_OVERVIEW_WEB = "/api/creator/dashboard/overview"
    CREATOR_ACCOUNT_STANDING_WEB = "/api/creator/account/standing/"
    CREATOR_VIOLATION_WEB = "/api/creator/violation/"
    CREATOR_ITEM_LIST_WEB = "/api/creator/item/list"
    TNC_GET_DOMAINS_V5 = "/get_domains/v5/"
    MSSDK_GET_SEED = "/ms/get_seed"
    MSSDK_SDI_GET_TOKEN = "/sdi/get_token"
    MSSDK_COMMON_CONFIG = "/common_config/v1/info"
    MSSDK_RI_REPORT = "/ri/report"


def _build_catalog() -> dict[str, ApiEndpointSpec]:
    specs: list[ApiEndpointSpec] = [
        # --- 1. Device, Settings & AppLog ---
        ApiEndpointSpec("device_register", "device", "POST", Endpoints.DEVICE_REGISTER, "log", _TTDATA_CT, True, False, False, 0, dex_sources=("classes12.dex", "classes20.dex", "classes22.dex"), description="Register new Android device DNA and acquire DID/IID"),
        ApiEndpointSpec("tnc_get_domains_v5", "device", "GET", Endpoints.TNC_GET_DOMAINS_V5, "tnc", None, False, False, False, 0, description="TNC cold-start domain discovery (/get_domains/v5/)"),
        ApiEndpointSpec("mssdk_get_seed", "device", "POST", Endpoints.MSSDK_GET_SEED, "mssdk", "application/octet-stream", False, False, False, 0, description="MetaSec seed bootstrap (/ms/get_seed, native white-box payload)"),
        ApiEndpointSpec("mssdk_sdi_get_token", "device", "POST", Endpoints.MSSDK_SDI_GET_TOKEN, "mssdk", "application/octet-stream", False, False, False, 0, description="MetaSec sec_device_token exchange (/sdi/get_token, native white-box payload)"),
        ApiEndpointSpec("mssdk_common_config", "device", "POST", Endpoints.MSSDK_COMMON_CONFIG, "mssdk", "application/octet-stream", False, False, False, 0, description="MetaSec common config exchange (/common_config/v1/info, native payload)"),
        ApiEndpointSpec("mssdk_ri_report", "device", "POST", Endpoints.MSSDK_RI_REPORT, "mssdk", "application/octet-stream", False, False, False, 0, description="MetaSec device telemetry report (/ri/report, requires authentic native ciphertext)"),
        ApiEndpointSpec("app_alert_check", "device", "GET", Endpoints.APP_ALERT_CHECK, "log", None, False, False, False, 0, dex_sources=("classes12.dex", "classes20.dex"), description="Activate newly registered device and keep-alive heartbeat"),
        ApiEndpointSpec("log_settings", "device", "GET", Endpoints.LOG_SETTINGS, "log", None, False, False, False, 1, dex_sources=("classes6.dex", "classes20.dex"), description="Fetch AppLog & BDTracker collection settings"),
        ApiEndpointSpec("app_log", "device", "POST", Endpoints.APP_LOG, "log", _TTDATA_CT, True, False, False, 1, dex_sources=("classes12.dex", "classes20.dex", "classes22.dex"), description="Upload ttEncrypt-compressed batch of AppLog/BDTracker telemetry events"),
        ApiEndpointSpec("app_log_test", "device", "POST", Endpoints.APP_LOG_TEST, "log", _TTDATA_CT, True, False, False, 1, dex_sources=("classes20.dex", "classes22.dex"), description="AppLog test/verification telemetry endpoint"),
        ApiEndpointSpec("device_sdk_stats_collect", "device", "POST", Endpoints.DEVICE_SDK_STATS_COLLECT, "log", _JSON_CT, False, False, False, 1, dex_sources=("classes6.dex",), description="Report device SDK stats collection"),
        ApiEndpointSpec("service_settings_v2", "device", "GET", Endpoints.SERVICE_SETTINGS_V2, "api", None, False, False, False, 1, dex_sources=("classes6.dex",), description="Fetch legacy v2 app service settings"),
        ApiEndpointSpec("service_settings_v3", "device", "GET", Endpoints.SERVICE_SETTINGS_V3, "api", None, False, False, False, 1, default_params={"googleServiceEnable": "1"}, dex_sources=("classes6.dex", "classes20.dex"), description="Initial trust warming settings handshake (returns X-Tt-Store-Idc)"),
        ApiEndpointSpec("dsign_device_guard", "device", "POST", Endpoints.DSIGN_DEVICE_GUARD, "log", _TTDATA_CT, False, False, True, 1, description="Synchronize BDDeviceTokenInterceptor ECDSA P-256 device token (v47+)"),
        ApiEndpointSpec("device_heartbeat", "device", "GET", Endpoints.DEVICE_HEARTBEAT, "log", None, False, False, False, 1, description="Periodic device heartbeat signal"),
        ApiEndpointSpec("compliance_settings", "device", "GET", Endpoints.COMPLIANCE_SETTINGS, "api", None, False, False, False, 1, dex_sources=("classes15.dex",), description="Fetch regional privacy & compliance settings"),
        ApiEndpointSpec("httpdns_resolve", "device", "GET", Endpoints.HTTPDNS_RESOLVE, "httpdns", None, False, False, False, 0, description="Resolve TikTok domains via ByteDance HTTPDNS"),

        # --- 2. Passport & Auth (Full DEX classes15.dex + classes6.dex coverage) ---
        ApiEndpointSpec("passport_user_login", "passport", "POST", Endpoints.PASSPORT_USER_LOGIN, "api", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1", "account_sdk_source": "app", "multi_login": "1"}, dex_sources=("classes15.dex",), description="Passport password login (XOR-5 single identifier)"),
        ApiEndpointSpec("passport_user_login_pre_check", "passport", "POST", Endpoints.PASSPORT_USER_LOGIN_PRE_CHECK, "passport", _FORM_CT, False, False, True, 2, default_payload={"mix_mode": "1", "account_sdk_source": "app", "multi_login": "1"}, dex_sources=("classes15.dex",), description="Pre-check identifier routing before password login"),
        ApiEndpointSpec("passport_user_logout", "passport", "POST", Endpoints.PASSPORT_USER_LOGOUT, "passport", _FORM_CT, False, True, True, 1, dex_sources=("classes12.dex", "classes15.dex"), description="Logout authenticated Passport session"),
        ApiEndpointSpec("passport_login_by_passport_ticket", "passport", "POST", Endpoints.PASSPORT_LOGIN_BY_PASSPORT_TICKET, "passport", _FORM_CT, False, False, True, 3, dex_sources=("classes15.dex",), description="Login using a pre-validated passport_ticket"),
        ApiEndpointSpec("passport_login_by_verify_ticket", "passport", "POST", Endpoints.PASSPORT_LOGIN_BY_VERIFY_TICKET, "passport", _FORM_CT, False, False, True, 3, dex_sources=("classes15.dex",), description="Login using a safe_verify ticket"),
        ApiEndpointSpec("passport_user_get_data_by_ticket", "passport", "POST", Endpoints.PASSPORT_USER_GET_DATA_BY_TICKET, "passport", _FORM_CT, False, False, False, 2, dex_sources=("classes15.dex",), description="Poll cross-device login approval data by ticket"),
        ApiEndpointSpec("passport_user_confirm_notification", "passport", "POST", Endpoints.PASSPORT_USER_CONFIRM_NOTIFICATION, "passport", _FORM_CT, False, True, True, 3, dex_sources=("classes15.dex",), description="Confirm cross-device login approval notification"),
        ApiEndpointSpec("passport_user_info", "passport", "GET", Endpoints.PASSPORT_USER_INFO, "api", None, False, True, True, 1, description="Fetch logged-in passport user info"),
        ApiEndpointSpec("passport_account_info_v2", "passport", "GET", Endpoints.PASSPORT_ACCOUNT_INFO_V2, "api", None, False, True, True, 1, default_params={"account_sdk_source": "app", "multi_login": "1"}, dex_sources=("classes6.dex", "classes15.dex"), description="Fetch verified account identity, 2sv status & store_idc"),
        ApiEndpointSpec("passport_account_switch_v2", "passport", "POST", Endpoints.PASSPORT_ACCOUNT_SWITCH_V2, "passport", _FORM_CT, False, True, True, 2, dex_sources=("classes15.dex",), description="Switch between multi-login accounts"),
        ApiEndpointSpec("passport_account_verify", "passport", "POST", Endpoints.PASSPORT_ACCOUNT_VERIFY, "passport", _FORM_CT, False, True, True, 2, dex_sources=("classes15.dex",), description="Verify account ownership credentials"),
        ApiEndpointSpec("passport_account_lookup_device", "passport", "POST", Endpoints.PASSPORT_ACCOUNT_LOOKUP_DEVICE, "passport", _FORM_CT, False, False, False, 2, dex_sources=("classes.dex",), description="Lookup historical accounts bound to this device"),
        ApiEndpointSpec("passport_token_beat", "passport", "POST", Endpoints.PASSPORT_TOKEN_BEAT, "api", _FORM_CT, False, True, True, 1, default_payload={"account_sdk_source": "app", "mix_mode": "1"}, dex_sources=("classes6.dex",), description="Renew X-Tt-Token and validate session heartbeat (v1)"),
        ApiEndpointSpec("passport_token_beat_v2", "passport", "GET", Endpoints.PASSPORT_TOKEN_BEAT_V2, "api", None, False, True, True, 1, default_params={"account_sdk_source": "app", "multi_login": "1"}, dex_sources=("classes6.dex", "classes15.dex"), description="Renew X-Tt-Token and validate session heartbeat (v2)"),
        ApiEndpointSpec("passport_token_change", "passport", "POST", Endpoints.PASSPORT_TOKEN_CHANGE, "passport", _FORM_CT, False, True, True, 2, dex_sources=("classes6.dex",), description="Rotate session token"),
        ApiEndpointSpec("passport_mobile_send_code", "passport", "POST", Endpoints.PASSPORT_MOBILE_SEND_CODE, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1", "check_register": "0", "is6Digits": "1", "auto_read": "1"}, dex_sources=("classes6.dex", "classes15.dex"), description="Send SMS OTP code (XOR-5 obfuscated)"),
        ApiEndpointSpec("passport_mobile_send_voice_code", "passport", "POST", Endpoints.PASSPORT_MOBILE_SEND_VOICE_CODE, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes6.dex", "classes15.dex"), description="Send voice call OTP code"),
        ApiEndpointSpec("passport_mobile_check_code", "passport", "POST", Endpoints.PASSPORT_MOBILE_CHECK_CODE, "passport", _FORM_CT, False, False, False, 3, default_payload={"mix_mode": "1", "fixed_mix_mode": "1"}, dex_sources=("classes15.dex",), description="Verify mobile SMS OTP code and issue ticket"),
        ApiEndpointSpec("passport_mobile_validate_code_v1", "passport", "POST", Endpoints.PASSPORT_MOBILE_VALIDATE_CODE_V1, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Validate SMS OTP code v1"),
        ApiEndpointSpec("passport_mobile_sms_login", "passport", "POST", Endpoints.PASSPORT_MOBILE_SMS_LOGIN, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes6.dex", "classes15.dex"), description="Standard SMS OTP login"),
        ApiEndpointSpec("passport_mobile_sms_login_only", "passport", "POST", Endpoints.PASSPORT_MOBILE_SMS_LOGIN_ONLY, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1", "verify_reused_mobile": "true"}, dex_sources=("classes6.dex", "classes15.dex"), description="Login or register with SMS OTP code"),
        ApiEndpointSpec("passport_mobile_sms_login_continue", "passport", "POST", Endpoints.PASSPORT_MOBILE_SMS_LOGIN_CONTINUE, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes6.dex", "classes15.dex"), description="Continue SMS login after recycled-number confirmation"),
        ApiEndpointSpec("passport_mobile_reused_login", "passport", "POST", Endpoints.PASSPORT_MOBILE_REUSED_LOGIN, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Continue login on reused mobile number"),
        ApiEndpointSpec("passport_origin_mobile_login", "passport", "POST", Endpoints.PASSPORT_ORIGIN_MOBILE_LOGIN, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Origin mobile login continuation"),
        ApiEndpointSpec("passport_mobile_get_qrcode", "passport", "GET", Endpoints.PASSPORT_MOBILE_GET_QRCODE, "passport", None, False, False, False, 1, dex_sources=("classes15.dex",), description="Fetch QR login token and image payload"),
        ApiEndpointSpec("passport_mobile_check_qrconnect", "passport", "GET", Endpoints.PASSPORT_MOBILE_CHECK_QRCONNECT, "passport", None, False, False, False, 1, dex_sources=("classes15.dex",), description="Poll QR login confirmation across clusters"),
        ApiEndpointSpec("passport_open_scan_qrcode", "passport", "POST", Endpoints.PASSPORT_OPEN_SCAN_QRCODE, "passport", _FORM_CT, False, True, True, 2, dex_sources=("classes15.dex",), description="Mark QR login token as scanned from trusted device"),
        ApiEndpointSpec("passport_open_confirm_qrcode", "passport", "POST", Endpoints.PASSPORT_OPEN_CONFIRM_QRCODE, "passport", _FORM_CT, False, True, True, 3, dex_sources=("classes15.dex",), description="Confirm QR login token from trusted device"),
        ApiEndpointSpec("passport_mobile_login", "passport", "POST", Endpoints.PASSPORT_MOBILE_LOGIN, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes12.dex", "classes15.dex"), description="Mobile phone + password login"),
        ApiEndpointSpec("passport_mobile_register", "passport", "POST", Endpoints.PASSPORT_MOBILE_REGISTER, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes6.dex", "classes15.dex"), description="Register account via mobile number"),
        ApiEndpointSpec("passport_mobile_bind_v1", "passport", "POST", Endpoints.PASSPORT_MOBILE_BIND_V1, "passport", _FORM_CT, False, True, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Bind mobile phone number to existing account"),
        ApiEndpointSpec("passport_mobile_change_v1", "passport", "POST", Endpoints.PASSPORT_MOBILE_CHANGE_V1, "passport", _FORM_CT, False, True, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Change bound mobile phone number"),
        ApiEndpointSpec("passport_email_send_code", "passport", "POST", Endpoints.PASSPORT_EMAIL_SEND_CODE, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1", "fixed_mix_mode": "1", "account_sdk_source": "app", "multi_login": "1"}, dex_sources=("classes6.dex", "classes15.dex"), description="Send Email OTP verification code (scene 22/27/13)"),
        ApiEndpointSpec("passport_email_check_code", "passport", "POST", Endpoints.PASSPORT_EMAIL_CHECK_CODE, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1", "fixed_mix_mode": "1", "rules_version": "v2"}, dex_sources=("classes6.dex", "classes15.dex"), description="Verify email OTP and obtain data.ticket"),
        ApiEndpointSpec("passport_email_login", "passport", "POST", Endpoints.PASSPORT_EMAIL_LOGIN, "api", _FORM_CT, False, False, True, 3, default_payload={"account_sdk_source": "app", "multi_login": "1"}, dex_sources=("classes15.dex",), description="Email OTP login"),
        ApiEndpointSpec("passport_email_register_v2", "passport", "POST", Endpoints.PASSPORT_EMAIL_REGISTER_V2, "passport_va", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1", "fixed_mix_mode": "1", "account_sdk_source": "app"}, dex_sources=("classes12.dex", "classes15.dex"), description="Register new account via email + code + password (LX/Toa;->LIZIZ)"),
        ApiEndpointSpec("passport_email_register_verify", "passport", "POST", Endpoints.PASSPORT_EMAIL_REGISTER_VERIFY, "passport", _FORM_CT, False, False, False, 3, default_payload={"mix_mode": "1", "fixed_mix_mode": "1"}, dex_sources=("classes6.dex", "classes15.dex"), description="Verify email registration code"),
        ApiEndpointSpec("passport_email_register_verify_login", "passport", "POST", Endpoints.PASSPORT_EMAIL_REGISTER_VERIFY_LOGIN, "passport", _FORM_CT, False, False, False, 3, default_payload={"mix_mode": "1", "fixed_mix_mode": "1"}, dex_sources=("classes6.dex", "classes15.dex"), description="Complete email registration & auto-login"),
        ApiEndpointSpec("passport_email_code_login", "passport", "POST", Endpoints.PASSPORT_EMAIL_CODE_LOGIN, "passport", _FORM_CT, False, False, False, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Direct email OTP code login (scene 13)"),
        ApiEndpointSpec("passport_app_email_register_code_verify", "passport", "POST", Endpoints.PASSPORT_APP_EMAIL_REGISTER_CODE_VERIFY, "passport", _FORM_CT, False, False, False, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="App email registration code verification"),
        ApiEndpointSpec("passport_app_email_register_ticket_register", "passport", "POST", Endpoints.PASSPORT_APP_EMAIL_REGISTER_TICKET_REGISTER, "passport", _FORM_CT, False, False, False, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes6.dex", "classes15.dex"), description="Complete app email registration using verified ticket"),
        ApiEndpointSpec("passport_email_bind", "passport", "POST", Endpoints.PASSPORT_EMAIL_BIND, "passport", _FORM_CT, False, True, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Bind email address to account"),
        ApiEndpointSpec("passport_email_change", "passport", "POST", Endpoints.PASSPORT_EMAIL_CHANGE, "passport", _FORM_CT, False, True, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Change bound email address"),
        ApiEndpointSpec("passport_user_check_email_registered", "passport", "POST", Endpoints.PASSPORT_USER_CHECK_EMAIL_REGISTERED, "passport", _FORM_CT, False, False, True, 2, default_payload={"mix_mode": "1"}, dex_sources=("classes12.dex", "classes15.dex"), description="Check if an email address is already registered"),
        ApiEndpointSpec("passport_password_reset_by_email_ticket", "passport", "POST", Endpoints.PASSPORT_PASSWORD_RESET_BY_EMAIL_TICKET, "passport", _FORM_CT, False, False, False, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Reset password using check_code email ticket"),
        ApiEndpointSpec("passport_password_reset_by_ticket", "passport", "POST", Endpoints.PASSPORT_PASSWORD_RESET_BY_TICKET, "passport", _FORM_CT, False, False, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Reset password using generic SMS/Email recovery ticket"),
        ApiEndpointSpec("passport_password_forced_reset_by_email_ticket", "passport", "POST", Endpoints.PASSPORT_PASSWORD_FORCED_RESET_BY_EMAIL_TICKET, "passport", _FORM_CT, False, False, False, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Complete mandatory password reset via email ticket"),
        ApiEndpointSpec("passport_password_forced_reset_by_ticket", "passport", "POST", Endpoints.PASSPORT_PASSWORD_FORCED_RESET_BY_TICKET, "passport", _FORM_CT, False, False, False, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Complete mandatory password reset via mobile ticket"),
        ApiEndpointSpec("passport_password_set", "passport", "POST", Endpoints.PASSPORT_PASSWORD_SET, "passport", _FORM_CT, False, True, True, 3, default_payload={"mix_mode": "1", "rules_version": "v2", "account_sdk_source": "app", "multi_login": "1"}, dex_sources=("classes15.dex",), description="Set initial password on newly registered account"),
        ApiEndpointSpec("passport_password_change", "passport", "POST", Endpoints.PASSPORT_PASSWORD_CHANGE, "passport", _FORM_CT, False, True, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Change password on authenticated account"),
        ApiEndpointSpec("passport_password_check", "passport", "POST", Endpoints.PASSPORT_PASSWORD_CHECK, "passport", _FORM_CT, False, True, True, 2, default_payload={"mix_mode": "1"}, dex_sources=("classes6.dex", "classes15.dex"), description="Verify current password strength/match"),
        ApiEndpointSpec("passport_password_has_set", "passport", "GET", Endpoints.PASSPORT_PASSWORD_HAS_SET, "passport", None, False, True, True, 1, dex_sources=("classes6.dex", "classes15.dex"), description="Check whether account has set a password"),
        ApiEndpointSpec("passport_login_name_check", "passport", "GET", Endpoints.PASSPORT_LOGIN_NAME_CHECK, "passport", None, False, False, False, 2, dex_sources=("classes15.dex",), description="Check if desired username handle is available"),
        ApiEndpointSpec("passport_login_name_register", "passport", "POST", Endpoints.PASSPORT_LOGIN_NAME_REGISTER, "passport", _FORM_CT, False, True, True, 3, dex_sources=("classes6.dex", "classes15.dex"), description="Register initial login_name handle"),
        ApiEndpointSpec("passport_login_name_update", "passport", "POST", Endpoints.PASSPORT_LOGIN_NAME_UPDATE, "passport", _FORM_CT, False, True, True, 3, default_payload={"is_from_nickname": "true", "account_sdk_source": "app", "multi_login": "1"}, dex_sources=("classes15.dex",), description="Set or update account username handle"),
        ApiEndpointSpec("passport_app_region", "passport", "POST", Endpoints.PASSPORT_APP_REGION, "passport", _FORM_CT, False, False, False, 1, dex_sources=("classes6.dex", "classes15.dex"), description="Query passport region routing metadata and TTP redirect info"),
        ApiEndpointSpec("passport_app_region_alert", "passport", "POST", Endpoints.PASSPORT_APP_REGION_ALERT, "passport", _FORM_CT, False, False, False, 1, dex_sources=("classes15.dex",), description="Report passport region alert result after region probe"),
        ApiEndpointSpec("passport_app_auth_broadcast", "passport", "POST", Endpoints.PASSPORT_APP_AUTH_BROADCAST, "passport", _FORM_CT, False, False, False, 1, dex_sources=("classes15.dex",), description="Broadcast successful login cluster metadata across regions"),
        ApiEndpointSpec("passport_app_store_region", "passport", "POST", Endpoints.PASSPORT_APP_STORE_REGION, "passport", _FORM_CT, False, False, False, 1, dex_sources=("classes15.dex",), description="Report client store region to Passport"),
        ApiEndpointSpec("passport_cloud_token_enable", "passport", "POST", Endpoints.PASSPORT_CLOUD_TOKEN_ENABLE, "passport", _FORM_CT, False, True, True, 2, default_payload={"is_refresh": "0", "source": "1", "account_sdk_source": "app", "multi_login": "1", "aid": "1233"}, dex_sources=("classes15.dex",), description="Enable saved cloud_token one-click login for current session"),
        ApiEndpointSpec("passport_cloud_token_login", "passport", "POST", Endpoints.PASSPORT_CLOUD_TOKEN_LOGIN, "passport", _FORM_CT, False, False, True, 3, default_payload={"aid": "1233", "scene": "2", "client_rec": "", "account_sdk_source": "app", "multi_login": "1"}, dex_sources=("classes15.dex",), description="Re-authenticate via saved cloud_token without OTP/2FA"),
        ApiEndpointSpec("passport_device_one_login", "passport", "GET", Endpoints.PASSPORT_DEVICE_ONE_LOGIN, "passport", None, False, False, True, 3, default_params={"encrypted": "1", "mix_mode": "1"}, dex_sources=("classes15.dex",), description="One-tap device login via sec_user_id and XOR-5 d_ticket"),
        ApiEndpointSpec("passport_device_record_status_get", "passport", "POST", Endpoints.PASSPORT_DEVICE_RECORD_STATUS_GET, "passport", _FORM_CT, False, True, True, 2, dex_sources=("classes15.dex",), description="Query login history device record status"),
        ApiEndpointSpec("passport_device_record_status_set", "passport", "POST", Endpoints.PASSPORT_DEVICE_RECORD_STATUS_SET, "passport", _FORM_CT, False, True, True, 2, dex_sources=("classes15.dex",), description="Enable or disable login history device record status"),
        ApiEndpointSpec("passport_device_trust_users", "passport", "POST", Endpoints.PASSPORT_DEVICE_TRUST_USERS, "passport", _FORM_CT, False, False, True, 2, dex_sources=("classes15.dex",), description="Query trusted users bound to device d_ticket"),
        ApiEndpointSpec("passport_auth_get_nonce", "passport", "POST", Endpoints.PASSPORT_AUTH_GET_NONCE, "passport", _FORM_CT, False, True, True, 2, dex_sources=("classes6.dex", "classes15.dex"), description="Acquire server nonce for TOTP / OAuth / 2FA binding"),
        ApiEndpointSpec("passport_auth_login", "passport", "POST", Endpoints.PASSPORT_AUTH_LOGIN, "passport", _FORM_CT, False, False, True, 3, dex_sources=("classes15.dex",), description="Third-party OAuth login or bind-signup"),
        ApiEndpointSpec("passport_auth_login_only", "passport", "POST", Endpoints.PASSPORT_AUTH_LOGIN_ONLY, "passport", _FORM_CT, False, False, True, 3, dex_sources=("classes15.dex",), description="Third-party OAuth login without auto-registration"),
        ApiEndpointSpec("passport_auth_verify", "passport", "POST", Endpoints.PASSPORT_AUTH_VERIFY, "passport", _FORM_CT, False, False, True, 3, dex_sources=("classes15.dex",), description="Verify third-party OAuth ownership during 2SV"),
        ApiEndpointSpec("passport_auth_one_login", "passport", "POST", Endpoints.PASSPORT_AUTH_ONE_LOGIN, "passport", _FORM_CT, False, False, True, 3, dex_sources=("classes15.dex",), description="One-tap device token login"),
        ApiEndpointSpec("passport_oidc_prepare", "passport", "POST", Endpoints.PASSPORT_OIDC_PREPARE, "passport", _FORM_CT, False, False, True, 2, dex_sources=("classes15.dex",), description="Prepare Google One Tap / OIDC login session"),
        ApiEndpointSpec("passport_oidc_login", "passport", "POST", Endpoints.PASSPORT_OIDC_LOGIN, "passport", _FORM_CT, False, False, True, 3, dex_sources=("classes15.dex",), description="Complete Google One Tap / OIDC login"),
        ApiEndpointSpec("passport_account_verify", "passport", "POST", Endpoints.PASSPORT_ACCOUNT_VERIFY, "passport_va", _FORM_CT, False, True, False, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Verify account password to upgrade 2SV management verify_ticket"),
        ApiEndpointSpec("passport_email_verify", "passport", "POST", Endpoints.PASSPORT_EMAIL_VERIFY, "passport_va", _FORM_CT, False, True, True, 3, default_payload={"mix_mode": "1"}, dex_sources=("classes15.dex",), description="Verify bound email OTP to acquire data.ticket for 2SV management"),
        ApiEndpointSpec("passport_shark_safe_verify", "passport", "POST", Endpoints.PASSPORT_SHARK_SAFE_VERIFY, "passport_va", _FORM_CT, False, True, True, 3, dex_sources=("classes.dex", "classes15.dex"), description="Shark safe_verify security challenge gate (v1)"),
        ApiEndpointSpec("passport_shark_safe_verify_v2", "passport", "POST", Endpoints.PASSPORT_SHARK_SAFE_VERIFY_V2, "passport_va", _FORM_CT, False, True, True, 3, dex_sources=("classes.dex", "classes15.dex"), description="Shark safe_verify security challenge gate (v2)"),
        ApiEndpointSpec("passport_shark_safe_verify_manage", "passport", "GET", Endpoints.PASSPORT_SHARK_SAFE_VERIFY_MANAGE, "passport_va", None, False, True, True, 3, default_params={"scene": "two_step_manage"}, dex_sources=("classes15.dex",), description="Shark safe_verify gate for 2FA management"),
        ApiEndpointSpec("passport_2fa_available_ways", "passport", "GET", Endpoints.PASSPORT_2FA_AVAILABLE_WAYS, "passport_va", None, False, True, True, 3, dex_sources=("classes15.dex",), description="List available 2FA verification methods"),
        ApiEndpointSpec("passport_2fa_get_list", "passport", "GET", Endpoints.PASSPORT_2FA_GET_LIST, "passport_va", None, False, True, True, 3, default_params={"support_webview": "1"}, dex_sources=("classes15.dex",), description="List enabled 2FA verification methods"),
        ApiEndpointSpec("passport_2fa_add", "passport", "POST", Endpoints.PASSPORT_2FA_ADD, "passport_va", _FORM_CT, False, True, True, 3, dex_sources=("classes15.dex",), description="Enable a 2FA method using a safe_verify ticket"),
        ApiEndpointSpec("passport_2fa_remove", "passport", "POST", Endpoints.PASSPORT_2FA_REMOVE, "passport_va", _FORM_CT, False, True, True, 3, dex_sources=("classes15.dex",), description="Disable a specific 2FA method"),
        ApiEndpointSpec("passport_2fa_remove_all", "passport", "POST", Endpoints.PASSPORT_2FA_REMOVE_ALL, "passport_va", _FORM_CT, False, True, True, 3, dex_sources=("classes15.dex",), description="Disable all 2FA methods"),
        ApiEndpointSpec("passport_2fa_add_auth_device", "passport", "POST", Endpoints.PASSPORT_2FA_ADD_AUTH_DEVICE, "passport_va", _FORM_CT, False, True, True, 3, dex_sources=("classes15.dex",), description="Add current device to 2FA trusted devices list"),
        ApiEndpointSpec("passport_2fa_remove_auth_device", "passport", "POST", Endpoints.PASSPORT_2FA_REMOVE_AUTH_DEVICE, "passport_va", _FORM_CT, False, True, True, 3, dex_sources=("classes15.dex",), description="Remove a device from 2FA trusted devices list"),
        ApiEndpointSpec("passport_2fa_get_auth_device_list", "passport", "GET", Endpoints.PASSPORT_2FA_GET_AUTH_DEVICE_LIST, "passport_va", None, False, True, True, 2, default_params={"support_webview": "1"}, dex_sources=("classes15.dex",), description="List 2FA trusted devices"),
        ApiEndpointSpec("passport_safe_login_device_list", "passport", "GET", Endpoints.PASSPORT_SAFE_LOGIN_DEVICE_LIST, "passport_va", None, False, True, True, 2, dex_sources=("classes15.dex",), description="List active logged-in devices on account"),
        ApiEndpointSpec("passport_safe_recommend_device_list", "passport", "GET", Endpoints.PASSPORT_SAFE_RECOMMEND_DEVICE_LIST, "passport_va", None, False, True, True, 2, dex_sources=("classes15.dex",), description="List recommended devices for 2FA verification"),
        ApiEndpointSpec("passport_totp_register_v2", "passport", "POST", Endpoints.PASSPORT_TOTP_REGISTER_V2, "passport_va", _FORM_CT, False, True, True, 3, dex_sources=("classes15.dex",), description="Register authenticator app TOTP secret (v2)"),
        ApiEndpointSpec("passport_totp_bind_verify", "passport", "POST", Endpoints.PASSPORT_TOTP_BIND_VERIFY, "passport_va", _FORM_CT, False, True, True, 3, dex_sources=("classes15.dex",), description="Confirm TOTP binding with 6-digit code"),
        ApiEndpointSpec("passport_totp_verify", "passport", "POST", Endpoints.PASSPORT_TOTP_VERIFY, "passport_va", _FORM_CT, False, True, True, 3, dex_sources=("classes15.dex",), description="Verify TOTP 6-digit code"),
        ApiEndpointSpec("passport_totp_verify_without_login", "passport", "POST", Endpoints.PASSPORT_TOTP_VERIFY_WITHOUT_LOGIN, "passport_va", _FORM_CT, False, False, False, 3, dex_sources=("classes15.dex",), description="Verify TOTP code during logged-out 2FA challenge"),
        ApiEndpointSpec("passport_totp_status", "passport", "GET", Endpoints.PASSPORT_TOTP_STATUS, "passport_va", None, False, True, True, 2, dex_sources=("classes15.dex",), description="Check TOTP authenticator status"),
        ApiEndpointSpec("passport_totp_update", "passport", "POST", Endpoints.PASSPORT_TOTP_UPDATE, "passport_va", _FORM_CT, False, True, True, 3, dex_sources=("classes15.dex",), description="Rotate TOTP authenticator secret"),
        ApiEndpointSpec("passport_fido2_begin_registration", "passport", "POST", Endpoints.PASSPORT_FIDO2_BEGIN_REGISTRATION, "passport_va", _FORM_CT, False, True, False, 3, dex_sources=("classes15.dex",), description="Begin WebAuthn/FIDO2 passkey registration"),
        ApiEndpointSpec("passport_fido2_finish_registration", "passport", "POST", Endpoints.PASSPORT_FIDO2_FINISH_REGISTRATION, "passport_va", _FORM_CT, False, True, False, 3, dex_sources=("classes15.dex",), description="Finish WebAuthn/FIDO2 passkey registration"),
        ApiEndpointSpec("passport_fido2_begin_login", "passport", "POST", Endpoints.PASSPORT_FIDO2_BEGIN_LOGIN, "passport_va", _FORM_CT, False, False, False, 3, dex_sources=("classes15.dex",), description="Begin WebAuthn/FIDO2 passkey discoverable login"),
        ApiEndpointSpec("passport_fido2_finish_login", "passport", "POST", Endpoints.PASSPORT_FIDO2_FINISH_LOGIN, "passport_va", _FORM_CT, False, False, False, 3, dex_sources=("classes15.dex",), description="Finish WebAuthn/FIDO2 passkey discoverable login"),
        ApiEndpointSpec("passport_web_verify_status", "passport", "GET", Endpoints.PASSPORT_WEB_VERIFY_STATUS, "web", None, False, False, False, 1, description="Poll BDTuring verification challenge completion status"),
        ApiEndpointSpec("passport_web_account_info", "passport", "GET", Endpoints.PASSPORT_WEB_ACCOUNT_INFO, "web", None, False, True, False, 1, description="Web fallback for account info verification"),

        # --- 3. Feed, Detail, Profile & Search ---
        ApiEndpointSpec("feed_v1", "feed", "GET", Endpoints.FEED_V1, "api", None, False, False, False, 1, default_params={"type": "0", "max_cursor": "0", "min_cursor": "0", "count": "20", "pull_type": "0", "volume": "0.5", "address_book_access": "0", "gps_access": "0"}, web_mirror_path="/api/recommend/item_list/", dex_sources=("classes6.dex", "classes12.dex"), description="Fetch For You feed (v1)"),
        ApiEndpointSpec("feed", "feed", "GET", Endpoints.FEED_V2, "api", None, False, False, False, 1, default_params={"count": "6", "type": "0", "pull_type": "2"}, web_mirror_path="/api/recommend/item_list/", dex_sources=("classes6.dex", "classes12.dex", "classes16.dex"), description="Fetch For You feed (v2)"),
        ApiEndpointSpec("follow_feed_recommend", "feed", "GET", Endpoints.FOLLOW_FEED_RECOMMEND, "api", None, False, True, False, 1, dex_sources=("classes16.dex",), description="Fetch Following tab video feed"),
        ApiEndpointSpec("video_detail", "feed", "GET", Endpoints.AWEME_DETAIL, "api", None, False, False, False, 1, default_params={"request_source": "0"}, web_mirror_path="/api/item/detail/", dex_sources=("classes12.dex", "classes14.dex", "classes18.dex"), description="Fetch single video detail by aweme_id"),
        ApiEndpointSpec("multi_video_detail", "feed", "POST", Endpoints.MULTI_AWEME_DETAIL, "api", _FORM_CT, False, False, True, 1, default_payload={"request_source": "0"}, dex_sources=("classes11.dex", "classes12.dex", "classes14.dex"), description="Batch lookup multiple videos by aweme_ids JSON list"),
        ApiEndpointSpec("user_profile", "feed", "GET", Endpoints.USER_PROFILE_OTHER, "api", None, False, False, False, 2, default_params={"address_book_access": "0"}, web_mirror_path="/api/user/detail/", dex_sources=("classes11.dex", "classes12.dex", "classes14.dex"), description="Fetch public user profile by sec_user_id or user_id"),
        ApiEndpointSpec("user_profile_self", "feed", "GET", Endpoints.USER_PROFILE_SELF, "api", None, False, True, False, 1, default_params={"address_book_access": "2", "from": "0", "scene_id": "700"}, dex_sources=("classes.dex", "classes12.dex", "classes14.dex"), description="Fetch authenticated user's own profile"),
        ApiEndpointSpec("user_profile_self_v1", "feed", "GET", Endpoints.USER_PROFILE_SELF_V1, "api", None, False, True, False, 1, default_params={"scene_id": "101", "from": "0", "exp_diff": "15"}, dex_sources=("classes12.dex",), description="Fetch authenticated user's own profile (v36.5.4 primary)"),
        ApiEndpointSpec("user_private_posts", "feed", "GET", Endpoints.USER_PRIVATE_POSTS, "api", None, False, True, False, 2, default_params={"sov_client_enable": "1", "max_cursor": "0", "count": "20"}, dex_sources=("classes12.dex",), description="List private videos posted by authenticated user"),
        ApiEndpointSpec("user_settings", "feed", "GET", Endpoints.USER_SETTINGS, "api", None, False, True, False, 1, dex_sources=("classes12.dex", "classes15.dex"), description="Fetch authenticated user account settings"),
        ApiEndpointSpec("user_set_settings", "feed", "POST", Endpoints.USER_SET_SETTINGS, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes.dex", "classes14.dex"), description="Update user account privacy/preference settings"),
        ApiEndpointSpec("user_uniqueid_check", "feed", "GET", Endpoints.USER_UNIQUEID_CHECK, "api", None, False, True, False, 2, dex_sources=("classes.dex", "classes14.dex"), description="Validate or update unique_id handle"),
        ApiEndpointSpec("user_block", "feed", "POST", Endpoints.USER_BLOCK, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes9.dex",), description="Block or unblock a user"),
        ApiEndpointSpec("user_block_list", "feed", "GET", Endpoints.USER_BLOCK_LIST, "api", None, False, True, False, 2, dex_sources=("classes10.dex",), description="List blocked users"),
        ApiEndpointSpec("user_posts", "feed", "GET", Endpoints.USER_POSTS, "api", None, False, False, False, 2, default_params={"max_cursor": "0", "count": "20"}, web_mirror_path="/api/post/item_list/", dex_sources=("classes12.dex", "classes14.dex", "classes15.dex"), description="List videos posted by a user"),
        ApiEndpointSpec("user_favorites", "feed", "GET", Endpoints.USER_FAVORITES, "api", None, False, False, False, 2, default_params={"max_cursor": "0", "count": "20"}, web_mirror_path="/api/favorite/item_list/", dex_sources=("classes14.dex", "classes15.dex", "classes21.dex"), description="List videos liked/favorited by a user"),
        ApiEndpointSpec("user_listcollection", "feed", "GET", Endpoints.USER_LISTCOLLECTION, "api", None, False, True, False, 2, dex_sources=("classes14.dex", "classes15.dex"), description="List user's saved video bookmark collections"),
        ApiEndpointSpec("search_videos", "search", "POST", Endpoints.SEARCH_ITEM, "search", _FORM_CT, False, False, True, 2, default_payload={"offset": 0, "count": 20, "sort_type": 0, "publish_time": 0, "search_source": "normal_search"}, dex_sources=("classes9.dex", "classes11.dex"), description="Search videos by keyword"),
        ApiEndpointSpec("search_general", "search", "POST", Endpoints.SEARCH_GENERAL_SINGLE, "search", _FORM_CT, False, False, True, 2, default_payload={"offset": 0, "count": 20, "search_source": "normal_search"}, dex_sources=("classes11.dex",), description="Unified general search by keyword"),
        ApiEndpointSpec("search_general_stream", "search", "POST", Endpoints.SEARCH_GENERAL_STREAM, "search", _FORM_CT, False, False, True, 2, dex_sources=("classes2.dex", "classes11.dex"), description="Streaming general search endpoint"),
        ApiEndpointSpec("search_users", "search", "GET", Endpoints.SEARCH_USER, "search", None, False, False, False, 2, default_params={"cursor": "0", "count": "20", "type": "1"}, dex_sources=("classes11.dex", "classes18.dex"), description="Search user accounts by keyword"),
        ApiEndpointSpec("search_suggestions", "search", "GET", Endpoints.SEARCH_SUG, "search", None, False, False, False, 2, dex_sources=("classes11.dex", "classes19.dex"), description="Fetch search autocomplete suggestions"),
        ApiEndpointSpec("search_place", "search", "GET", Endpoints.SEARCH_PLACE, "search", None, False, False, False, 2, dex_sources=("classes11.dex",), description="Search POI locations/places"),
        ApiEndpointSpec("search_photo", "search", "POST", Endpoints.SEARCH_PHOTO, "search", _FORM_CT, False, False, True, 2, dex_sources=("classes11.dex",), description="Search photo-mode posts"),
        ApiEndpointSpec("search_ecom_single", "search", "POST", Endpoints.SEARCH_ECOM_SINGLE, "search", _FORM_CT, False, False, True, 2, dex_sources=("classes11.dex",), description="Search e-commerce products in main search"),
        ApiEndpointSpec("challenge_detail", "search", "GET", Endpoints.CHALLENGE_DETAIL, "api", None, False, False, False, 2, dex_sources=("classes10.dex", "classes16.dex", "classes18.dex"), description="Lookup hashtag/challenge metadata"),
        ApiEndpointSpec("challenge_videos", "search", "GET", Endpoints.CHALLENGE_AWEME, "api", None, False, False, False, 2, default_params={"cursor": "0", "count": "20", "query_type": "0"}, dex_sources=("classes16.dex",), description="List videos under a hashtag/challenge"),

        # --- 4. Social Interactions, Advanced Video Ops, Moderation & Spark Ads ---
        ApiEndpointSpec("like_video", "interaction", "POST", Endpoints.COMMIT_ITEM_DIGG, "api", _FORM_CT, False, True, True, 2, default_payload={"type": "1", "channel_id": "0", "enter_from": "homepage_hot", "friends_upvote": "false"}, web_mirror_path="/api/commit/item/digg/", dex_sources=("classes7.dex", "classes12.dex", "classes15.dex", "classes21.dex"), description="Like (type=1) or unlike (type=0) a video (POST / GET compatible)"),
        ApiEndpointSpec("dex_like_video_get", "interaction", "GET", Endpoints.COMMIT_ITEM_DIGG, "api", None, False, True, True, 2, default_params={"type": "1", "channel_id": "0", "enter_from": "homepage_hot", "friends_upvote": "false"}, web_mirror_path="/api/commit/item/digg/", dex_sources=("classes7.dex", "classes12.dex", "classes15.dex", "classes21.dex"), description="DEX-exact @OUO GET /aweme/v1/commit/item/digg/ (FeedActionApi.java:46 & VideoDiggVM.Nc1)"),
        ApiEndpointSpec("dislike_video", "interaction", "POST", Endpoints.COMMIT_DISLIKE_ITEM, "api", _FORM_CT, False, True, True, 1, dex_sources=("classes.dex", "classes15.dex"), description="Mark video as 'Not Interested'"),
        ApiEndpointSpec("follow_user", "interaction", "POST", Endpoints.COMMIT_FOLLOW_USER, "api", _FORM_CT, False, True, True, 2, default_payload={"type": "1", "channel_id": "0", "from": "19", "from_pre": "13", "is_network_available": "true"}, web_mirror_path="/api/commit/follow/user/", dex_sources=("classes12.dex", "classes14.dex", "classes15.dex", "classes16.dex"), description="Follow (type=1) or unfollow (type=0) a user (POST / GET compatible)"),
        ApiEndpointSpec("dex_follow_user_get", "interaction", "GET", Endpoints.COMMIT_FOLLOW_USER, "api", None, False, True, True, 2, default_params={"type": "1", "channel_id": "0", "from": "19", "from_pre": "13", "is_network_available": "true"}, web_mirror_path="/api/commit/follow/user/", dex_sources=("classes12.dex", "classes14.dex", "classes15.dex", "classes16.dex"), description="DEX-exact @OUO GET /aweme/v1/commit/follow/user/ (SocialFollowApi.java:22 & WZF.java:10)"),
        ApiEndpointSpec("f2f_follow", "interaction", "POST", Endpoints.F2F_FOLLOW, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes15.dex",), description="DEX-exact /aweme/v3/f2f/follow/ face-to-face follow (TokenGuardConfigModel.java:11)"),
        ApiEndpointSpec("remove_follower", "interaction", "POST", Endpoints.REMOVE_FOLLOWER, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes15.dex",), description="DEX-exact /aweme/v1/remove/follower/ remove a follower (TokenGuardConfigModel.java:11)"),
        ApiEndpointSpec("follow_request_approve", "interaction", "POST", Endpoints.COMMIT_FOLLOW_REQUEST_APPROVE, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes18.dex",), description="Approve a follower request on private account"),
        ApiEndpointSpec("follow_request_reject", "interaction", "POST", Endpoints.COMMIT_FOLLOW_REQUEST_REJECT, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes18.dex",), description="Reject a follower request on private account"),
        ApiEndpointSpec("comment_list_v1", "interaction", "GET", Endpoints.COMMENT_LIST_V1, "api", None, False, False, False, 1, default_params={"cursor": "0", "count": "20", "user_avatar_shrink": "64_64", "ad_price_type": "0", "offline_pin_comment": "1"}, web_mirror_path="/api/comment/list/", dex_sources=("classes9.dex",), description="Fetch video comments (v1)"),
        ApiEndpointSpec("comment_list", "interaction", "GET", Endpoints.COMMENT_LIST_V2, "api", None, False, False, False, 1, default_params={"cursor": "0", "count": "20", "load_type": "0", "user_avatar_shrink": "64_64", "ad_pricing_type": "0", "forward_page_type": "1", "ad_creative_id": "0", "scenario": "0", "offline_pin_comment": "1"}, web_mirror_path="/api/comment/list/", dex_sources=("classes9.dex", "classes12.dex"), description="Fetch video comments (v2)"),
        ApiEndpointSpec("comment_replies", "interaction", "GET", Endpoints.COMMENT_LIST_REPLY, "api", None, False, False, False, 1, default_params={"cursor": "0", "count": "20", "user_avatar_shrink": "64_64", "need_translation": "false", "author_relation_type": "-1", "is_non_personalized": "false"}, dex_sources=("classes9.dex",), description="Fetch replies to a comment"),
        ApiEndpointSpec("post_comment", "interaction", "POST", Endpoints.COMMENT_PUBLISH, "api", _FORM_CT, False, True, True, 2, default_payload={"text_extra": "[]", "image_extra": "[]", "sticker_info": "", "is_self_see": "0", "channel_id": "0", "action_type": "0", "publish_scenario": "0", "skip_rethink": "0", "current_shown_count": "0"}, web_mirror_path="/api/comment/publish/", dex_sources=("classes9.dex", "classes12.dex", "classes15.dex"), description="Publish a comment on a video (CommentApi.java:113 & CommentApiV2.java:56)"),
        ApiEndpointSpec("delete_comment", "interaction", "POST", Endpoints.COMMENT_DELETE, "api", _FORM_CT, False, True, True, 2, default_payload={"channel_id": "0", "scenario": "0"}, dex_sources=("classes9.dex", "classes12.dex"), description="Delete own comment by cid (CommentApiV2.java:29)"),
        ApiEndpointSpec("like_comment", "interaction", "POST", Endpoints.COMMENT_DIGG, "api", _FORM_CT, False, True, True, 2, default_payload={"digg_type": "1", "channel_id": "0"}, web_mirror_path="/api/comment/digg/", dex_sources=("classes9.dex", "classes15.dex"), description="Like (digg_type=1), unlike (2), dislike (3), or undislike (4) a comment"),
        ApiEndpointSpec("dex_like_comment_get", "interaction", "GET", Endpoints.COMMENT_DIGG, "api", None, False, True, True, 2, default_params={"digg_type": "1", "channel_id": "0"}, web_mirror_path="/api/comment/digg/", dex_sources=("classes9.dex", "classes15.dex"), description="DEX-exact @OUI GET /aweme/v1/comment/digg/ (CommentApi.java:88 & CommentLikeViewModel.java:159)"),
        ApiEndpointSpec("pin_comment", "interaction", "POST", Endpoints.COMMENT_PIN, "api", _FORM_CT, False, True, True, 2, default_payload={"pin_status": "1"}, description="Pin or unpin a comment on own video"),
        ApiEndpointSpec("comment_filter_get_words", "interaction", "GET", Endpoints.COMMENT_FILTER_GET_WORDS, "api", None, False, True, False, 2, dex_sources=("classes15.dex",), description="Get comment keyword filter list"),
        ApiEndpointSpec("comment_filter_update_words", "interaction", "POST", Endpoints.COMMENT_FILTER_UPDATE_WORDS, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes15.dex",), description="Update comment keyword filter list"),
        ApiEndpointSpec("collect_video", "interaction", "POST", Endpoints.AWEME_COLLECT, "api", _FORM_CT, False, True, True, 2, default_payload={"action": "1", "collect_privacy_setting": "0"}, web_mirror_path="/api/aweme/collect/", dex_sources=("classes7.dex", "classes15.dex", "classes16.dex"), description="Bookmark/collect (action=1) or uncollect (action=0) a video"),
        ApiEndpointSpec("dex_collect_video_get", "interaction", "GET", Endpoints.AWEME_COLLECT, "api", None, False, True, True, 2, default_params={"action": "1", "collect_privacy_setting": "0"}, web_mirror_path="/api/aweme/collect/", dex_sources=("classes7.dex", "classes15.dex", "classes16.dex"), description="DEX-exact @OUI GET /aweme/v1/aweme/collect/ (FavoriteAwemeApi.java:10 & C47132IeN.java:88)"),
        ApiEndpointSpec("video_stats", "interaction", "POST", Endpoints.AWEME_STATS, "api", _FORM_CT, False, False, True, 1, default_payload={"play_delta": "1"}, dex_sources=("classes6.dex", "classes7.dex", "classes12.dex"), description="Report video playback impression stats"),
        ApiEndpointSpec("pin_video_top", "interaction", "POST", Endpoints.AWEME_TOP_PIN, "api", _FORM_CT, False, True, True, 2, default_payload={"top_status": "1"}, description="Pin or unpin video to top of creator profile"),
        ApiEndpointSpec("modify_post_metadata", "interaction", "POST", Endpoints.AWEME_MODIFY_POST, "api", _FORM_CT, False, True, True, 3, description="Edit post caption / metadata after publishing"),
        ApiEndpointSpec("video_sound_copyright_check", "interaction", "GET", Endpoints.AWEME_SOUND_CHECK, "api", None, False, True, False, 2, description="Check whether published video audio was muted for copyright"),
        ApiEndpointSpec("video_audit_detail", "interaction", "GET", Endpoints.AWEME_AUDIT_DETAIL, "api", None, False, True, False, 2, description="Inspect video moderation audit & shadowban restriction detail"),
        ApiEndpointSpec("video_moderation_appeal", "interaction", "POST", Endpoints.AWEME_APPEAL, "api", _FORM_CT, False, True, True, 3, description="Submit appeal for restricted/removed video"),
        ApiEndpointSpec("spark_ads_auth", "interaction", "POST", Endpoints.ITEM_PROMOTE_AUTH, "api", _FORM_CT, False, True, True, 3, default_payload={"promote_status": "1", "auth_days": "30"}, description="Authorize video for Spark Ads promotion"),
        ApiEndpointSpec("spark_ads_code", "interaction", "GET", Endpoints.ITEM_PROMOTE_CODE, "api", None, False, True, True, 3, description="Generate Spark Ads video authorization code"),
        ApiEndpointSpec("playlist_item_add", "interaction", "POST", Endpoints.PLAYLIST_ITEM_ADD, "api", _FORM_CT, False, True, True, 2, description="Add videos to a creator playlist/series"),
        ApiEndpointSpec("upvote_publish", "interaction", "POST", Endpoints.TIKTOK_UPVOTE_SINGLE_PUBLISH, "api", _FORM_CT, False, True, True, 2, default_payload={"text": "", "skip_rethink": "0", "text_extra": "[]", "image_extra": "[]", "experiment_map": "{}"}, dex_sources=("classes9.dex",), description="DEX-exact UpvoteApi.publishUpvote (POST /tiktok/v1/upvote/publish)"),
        ApiEndpointSpec("upvote_batch_publish", "interaction", "POST", Endpoints.TIKTOK_UPVOTE_PUBLISH, "api", _FORM_CT, False, True, True, 2, default_payload={"experiment_map": "{}"}, dex_sources=("classes9.dex", "classes15.dex"), description="Repost (upvote) a batch of videos (UpvoteApi.publishUpvoteBatch)"),
        ApiEndpointSpec("upvote_delete", "interaction", "POST", Endpoints.TIKTOK_UPVOTE_DELETE, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes9.dex",), description="DEX-exact UpvoteApi.deleteUpvote (POST /tiktok/v1/upvote/delete)"),
        ApiEndpointSpec("upvote_digg", "interaction", "POST", Endpoints.TIKTOK_UPVOTE_DIGG, "api", _FORM_CT, False, True, True, 2, default_payload={"digg_type": "1"}, dex_sources=("classes9.dex",), description="Like a video repost (upvote)"),
        ApiEndpointSpec("upvote_list", "interaction", "GET", Endpoints.TIKTOK_UPVOTE_LIST, "api", None, False, False, False, 1, dex_sources=("classes9.dex",), description="DEX-exact UpvoteApi.getUpvoteList (GET /tiktok/v1/upvote/list)"),
        ApiEndpointSpec("upvote_batch_list", "interaction", "POST", Endpoints.TIKTOK_UPVOTE_BATCH_LIST, "api", _FORM_CT, False, False, True, 1, dex_sources=("classes9.dex",), description="DEX-exact UpvoteApi.getUpvoteBatchList (POST /tiktok/v1/upvote/batch_list)"),
        ApiEndpointSpec("upvote_item_list", "interaction", "GET", Endpoints.TIKTOK_UPVOTE_ITEM_LIST, "api", None, False, False, False, 1, default_params={"offset": "0", "count": "20", "scene": "0"}, dex_sources=("classes9.dex",), description="DEX-exact UpvoteApi.getRepostVideoList (GET /tiktok/v1/upvote/item/list)"),
        ApiEndpointSpec("follower_list", "interaction", "GET", Endpoints.FOLLOWER_LIST, "api", None, False, False, False, 2, default_params={"max_time": "0", "count": "20"}, dex_sources=("classes12.dex", "classes15.dex"), description="List followers of a user"),
        ApiEndpointSpec("following_list", "interaction", "GET", Endpoints.FOLLOWING_LIST, "api", None, False, False, False, 2, default_params={"max_time": "0", "count": "20"}, dex_sources=("classes15.dex", "classes18.dex"), description="List accounts followed by a user"),

        # --- 5. Video Upload, Image/Contact Upload & Publishing ---
        ApiEndpointSpec("upload_authkey", "upload", "POST", Endpoints.UPLOAD_AUTHKEY, "api", _FORM_CT, False, True, True, 3, default_payload={}, dex_sources=("classes.dex", "classes10.dex", "classes15.dex"), description="Negotiate STS2 credentials for TOS video upload"),
        ApiEndpointSpec("upload_image", "upload", "POST", Endpoints.UPLOAD_IMAGE, "api", "multipart/form-data", False, True, True, 2, dex_sources=("classes6.dex",), description="Upload avatar or photo image asset"),
        ApiEndpointSpec("commit_user", "profile", "POST", Endpoints.USER_COMMIT, "api", _FORM_CT, False, True, True, 2, default_payload={"page_from": "0"}, dex_sources=("classes12.dex", "classes15.dex"), description="Commit mobile profile updates (nickname, signature, avatar_uri)"),
        ApiEndpointSpec("upload_contacts", "upload", "POST", Endpoints.UPLOAD_CONTACTS, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes12.dex",), description="Sync address book contacts"),
        ApiEndpointSpec("upload_hashcontacts", "upload", "POST", Endpoints.UPLOAD_HASHCONTACTS, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes12.dex", "classes15.dex"), description="Sync SHA-256 hashed address book contacts"),
        ApiEndpointSpec("vod_top_v1", "upload", "GET", Endpoints.VOD_TOP_V1, "api", None, False, True, False, 3, default_params={"Version": "2020-11-19"}, description="ByteDance VOD OpenAPI (ApplyUploadInner / CommitUploadInner)"),
        ApiEndpointSpec("create_aweme", "upload", "POST", Endpoints.CREATE_AWEME, "api", _FORM_CT, False, True, True, 3, default_payload={"new_sdk": "1", "text_extra": "[]", "is_private": "0", "item_comment": "0", "item_duet": "0", "item_stitch": "0"}, dex_sources=("classes10.dex", "classes12.dex", "classes15.dex"), description="Publish uploaded TOS video to TikTok feed"),
        ApiEndpointSpec("delete_aweme", "upload", "GET", Endpoints.AWEME_DELETE, "api", None, False, True, True, 3, default_params={"delete_type": "1"}, dex_sources=("classes9.dex", "classes12.dex"), description="Delete a published video by aweme_id (FeedActionApi.java:40)"),
        ApiEndpointSpec("delete_aweme_post", "upload", "POST", Endpoints.AWEME_DELETE, "api", _FORM_CT, False, True, True, 3, default_params={"delete_type": "1"}, dex_sources=("classes9.dex", "classes12.dex"), description="Delete a published video by aweme_id via real-phone POST + body=null + TicketGuard v3"),
        ApiEndpointSpec("modify_visibility", "upload", "GET", Endpoints.AWEME_MODIFY_VISIBILITY, "api", None, False, True, True, 3, dex_sources=("classes9.dex", "classes15.dex"), description="Change video privacy setting (GET VideoPrivacySettingApi.setVideoVisibility)"),

        # --- 6. Direct Messaging (DM) & Frontier IM ---
        ApiEndpointSpec("im_cloud_token", "messaging", "GET", Endpoints.IM_CLOUD_TOKEN, "api", None, False, True, True, 2, dex_sources=("classes12.dex",), description="Fetch Frontier IM WebSocket cloud token"),
        ApiEndpointSpec("im_set_chatpriv", "messaging", "POST", Endpoints.IM_SET_CHATPRIV, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes10.dex",), description="Update Direct Message privacy permission"),
        ApiEndpointSpec("im_spotlight_multi_relation", "messaging", "GET", Endpoints.IM_SPOTLIGHT_MULTI_RELATION, "api", None, False, True, False, 2, dex_sources=("classes8.dex",), description="Fetch IM contact relationship states"),
        ApiEndpointSpec("im_send_message", "messaging", "POST", Endpoints.IM_SEND_MESSAGE, "api", _JSON_CT, False, True, True, 3, default_payload={"content_type": 7}, description="Send direct message with x-tt-dm-token"),
        ApiEndpointSpec("im_message_send_v1", "messaging", "POST", Endpoints.IM_MESSAGE_SEND_V1, "api", _JSON_CT, False, True, True, 3, description="Send direct message (v1 route)"),
        ApiEndpointSpec("im_mark_read", "messaging", "POST", Endpoints.IM_CONVERSATION_MARK_READ, "api", _JSON_CT, False, True, True, 2, description="Mark conversation messages as read"),
        ApiEndpointSpec("im_creator_inbox_list", "messaging", "GET", Endpoints.IM_CREATOR_INBOX_LIST, "api", None, False, True, True, 2, default_params={"cursor": "0", "count": "10"}, dex_sources=("classes7.dex", "classes13.dex"), description="List Creator/Shop customer support inbox threads"),

        # --- 7. Audio, Music & Notifications ---
        ApiEndpointSpec("music_detail", "music", "GET", Endpoints.MUSIC_DETAIL, "api", None, False, False, False, 1, dex_sources=("classes9.dex", "classes17.dex", "classes21.dex"), description="Fetch audio track metadata and play URL"),
        ApiEndpointSpec("music_search", "music", "GET", Endpoints.MUSIC_SEARCH, "api", None, False, False, False, 2, default_params={"offset": "0", "count": "15"}, dex_sources=("classes11.dex",), description="Search audio tracks by keyword"),
        ApiEndpointSpec("music_collect", "music", "POST", Endpoints.MUSIC_COLLECT, "api", _FORM_CT, False, True, True, 2, default_payload={"type": "1"}, dex_sources=("classes7.dex", "classes9.dex", "classes21.dex"), description="Favorite or unfavorite an audio track"),
        ApiEndpointSpec("music_precheck", "music", "POST", Endpoints.MUSIC_PRECHECK, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes.dex",), description="Run copyright precheck on audio track before publishing"),
        ApiEndpointSpec("music_aweme_list", "music", "GET", Endpoints.MUSIC_AWEME_LIST, "api", None, False, False, False, 1, default_params={"cursor": "0", "count": "20"}, dex_sources=("classes9.dex", "classes21.dex"), description="List videos using a specific audio track"),
        ApiEndpointSpec("music_recommend_by_video", "music", "GET", Endpoints.MUSIC_RECOMMEND_BY_VIDEO, "api", None, False, True, False, 2, dex_sources=("classes21.dex",), description="Recommend background music matching video clip"),
        ApiEndpointSpec("commerce_music_choices", "music", "GET", Endpoints.COMMERCE_MUSIC_CHOICES, "api", None, False, False, False, 1, default_params={"cursor": "0", "count": "20"}, dex_sources=("classes18.dex",), description="List commercial royalty-free music tracks"),
        ApiEndpointSpec("notice_count", "notification", "GET", Endpoints.NOTICE_COUNT, "api", None, False, True, False, 1, default_params={"notice_group_type": "0"}, dex_sources=("classes6.dex", "classes12.dex"), description="Fetch unread notification counts across categories"),
        ApiEndpointSpec("notice_multi", "notification", "GET", Endpoints.NOTICE_MULTI, "api", None, False, True, False, 1, default_params={"count": "20", "max_time": "0", "min_time": "0"}, dex_sources=("classes18.dex",), description="Fetch multi-category activity notifications"),
        ApiEndpointSpec("notice_janus_multi", "social", "GET", Endpoints.NOTICE_JANUS_MULTI, "api", None, False, True, False, 1, default_params={"live_entrance": "5", "req_from": "tiktok_message", "is_draw": "0", "content_type": "3", "channel_id": "81", "count": "0", "scenario": "2", "has_shown_following_popup": "false", "clean_count_type": "1", "disable_live": "1", "webcast_language": "en", "webcast_locale": "en", "webcast_sdk_version": "3560", "webcast_client_version": DEFAULT_APP_VERSION, "Ecommercemsgexpversion": "2"}, description="Fetch inbox multi-stream notice summary (real phone Janus route)"),
        ApiEndpointSpec(
            "notice_skylight_v1",
            "social",
            "GET",
            Endpoints.NOTICE_SKYLIGHT_V1,
            "api",
            None,
            False,
            True,
            False,
            1,
            default_params={
                "group": '{"group":10000,"count":2147483647}',
                "experiment_params": '[{"key":"inbox_skylight_friends_list_strategy","value":"0"},{"key":"creation_inbox_topcell_on_this_day_entrance","value":"0"},{"key":"creation_inbox_topcell_on_this_day_quit","value":"0"},{"key":"alias_consumption_switch","value":"1"}]',
                "biz_params": (
                    r'[{"parameter":"{\"webcast_language\":\"en\",\"webcast_locale\":\"en\",\"webcast_sdk_version\":\"3560\",\"webcast_client_version\":\"'
                    + DEFAULT_APP_VERSION
                    + r'\",\"live_entrance\":\"5\",\"req_from\":\"tiktok_message\",\"is_draw\":\"0\",\"content_type\":\"3\",\"channel_id\":\"81\",\"scenario\":\"2\",\"has_shown_following_popup\":\"false\"}","biz_type":3},{"parameter":"[{\"key\":\"on_this_day_support_recall_multiple_post\",\"value\":\"0\"},{\"key\":\"on_this_day_support_recall_story\",\"value\":\"0\"},{\"key\":\"on_this_day_retain_skylight_after_publish\",\"value\":\"0\"}]","biz_type":4},{"parameter":"{\"celebration_material_ready\":[],\"celebration_exit\":[],\"celebration_today\":[],\"celebration_material_number\":{}}","biz_type":7}]'
                ),
            },
            description="Fetch inbox active skylight / top notices strip",
        ),
        ApiEndpointSpec(
            "notice_entrance_list_v1",
            "social",
            "GET",
            Endpoints.NOTICE_ENTRANCE_LIST_V1,
            "api",
            None,
            False,
            True,
            False,
            1,
            default_params={
                "experiment_params": '[{"key":"nickname_instead_of_username","value":"2"},{"key":"activity_flush_strategy","value":"0"},{"key":"activity_sort_strategy","value":"0"},{"key":"inbox_activity_load_optimize_strategy","value":"0"},{"key":"use_rec_notice_follow_page","value":"0"},{"key":"creator_inbox_experiment","value":"0"},{"key":"enable_tako_entrance","value":"0"},{"key":"tiktok_ai_creator_assistant_entrance","value":"0"},{"key":"inbox_style_opt","value":"0"},{"key":"remind_users_dm_permission_receiver_v4","value":"0"},{"key":"tt_im_resend_failed_msg_permission_change","value":"0"},{"key":"inbox_creator_notification_entrance_style","value":"0"},{"key":"enable_inbox_activity_classification","value":"0"},{"key":"enable_activity_priority","value":"0"},{"key":"alias_consumption_switch","value":"1"},{"key":"inbox_system_notification_message_box","value":"2"},{"key":"inbox_system_notification_unread_flag","value":"3"},{"key":"new_followers_preload","value":"1"},{"key":"tt_merge_follow_request_into_new_follower","value":"1"},{"key":"inbox_new_follow_ordering_enable","value":"0"},{"key":"inbox_redesign_type","value":"1"},{"key":"inbox_redesign_v1_adjustment_type","value":"7"},{"key":"inbox_redesign_optimize_phase_3","value":"0"},{"key":"inbox_tts_entrance_v3","value":"2"},{"key":"system_notice_unsubscribe_experiment","value":"1"}]',
                "additional_group_list": '[{"ab_settings":{},"count":1,"cursor":"","first_read_time_in_session":0,"first_read_time_in_session_for_friend":0,"group":210,"is_mark_read":0,"max_time":0,"min_time":0}]',
                "scenario": "1",
                "need_mark_read": "false",
                "need_latest_notice_time": "false",
                "need_latest_unread_notice_time": "false",
            },
            description="Fetch inbox notification entrance buckets & unread counts",
        ),
        ApiEndpointSpec("notice_list", "notification", "GET", Endpoints.NOTICE_LIST, "api", None, False, True, False, 1, default_params={"count": "20", "max_time": "0"}, description="Fetch notification inbox list"),
        ApiEndpointSpec("notice_delete", "notification", "POST", Endpoints.NOTICE_DELETE, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes18.dex",), description="Delete a notification entry"),
        ApiEndpointSpec("privacy_unified_config", "account", "GET", Endpoints.PRIVACY_UNIFIED_CONFIG, "api", None, False, True, False, 2, description="Fetch unified account privacy configuration"),
        ApiEndpointSpec("privacy_user_settings_v2", "account", "GET", Endpoints.PRIVACY_USER_SETTINGS_V2, "api", None, False, True, False, 2, description="Fetch account privacy settings v2 (comment/duet/stitch/download/DM)"),
        ApiEndpointSpec("privacy_setting_restriction", "account", "GET", Endpoints.PRIVACY_SETTING_RESTRICTION, "api", None, False, True, False, 2, description="Fetch account-level privacy restrictions"),
        ApiEndpointSpec("privacy_item_restriction", "video_manage", "GET", Endpoints.PRIVACY_ITEM_RESTRICTION, "api", None, False, True, False, 2, description="Fetch per-video privacy and feature restrictions"),

        # --- 8. Live Streaming (Webcast) ---
        ApiEndpointSpec("live_enter_room", "live", "POST", Endpoints.WEBCAST_ROOM_ENTER, "webcast", _FORM_CT, False, True, False, 2, default_payload={"pack_level": "4"}, dex_sources=("classes4.dex", "classes6.dex", "classes12.dex"), description="Enter a TikTok Live streaming room"),
        ApiEndpointSpec("live_create_room", "live", "POST", Endpoints.WEBCAST_ROOM_CREATE, "webcast", _FORM_CT, False, True, True, 3, dex_sources=("classes4.dex", "classes6.dex"), description="Create and start a TikTok Live broadcast room"),
        ApiEndpointSpec("live_create_room_info", "live", "GET", Endpoints.WEBCAST_ROOM_CREATE_INFO, "webcast", None, False, True, False, 2, dex_sources=("classes.dex", "classes4.dex"), description="Fetch creator Live broadcast setup info"),
        ApiEndpointSpec("live_send_chat", "live", "POST", Endpoints.WEBCAST_ROOM_CHAT, "webcast", _FORM_CT, False, True, False, 3, dex_sources=("classes3.dex", "classes6.dex"), description="Send chat message in a Live room"),
        ApiEndpointSpec("live_send_like", "live", "POST", Endpoints.WEBCAST_ROOM_LIKE, "webcast", _FORM_CT, False, True, False, 2, default_payload={"count": "1"}, dex_sources=("classes4.dex",), description="Send tap likes in a Live room"),
        ApiEndpointSpec("live_check_alive", "live", "GET", Endpoints.WEBCAST_ROOM_CHECK_ALIVE, "webcast", None, False, False, False, 1, dex_sources=("classes3.dex",), description="Check whether Live room is still broadcasting"),
        ApiEndpointSpec("live_send_gift", "live", "POST", Endpoints.WEBCAST_GIFT_SEND, "webcast", _FORM_CT, False, True, True, 3, dex_sources=("classes3.dex", "classes6.dex"), description="Send diamond gift to anchor in a Live room"),
        ApiEndpointSpec("live_gift_list", "live", "GET", Endpoints.WEBCAST_GIFT_LIST, "webcast", None, False, False, False, 1, dex_sources=("classes3.dex", "classes6.dex"), description="Fetch available Live gift catalog"),
        ApiEndpointSpec("live_room_info", "live", "GET", Endpoints.WEBCAST_ROOM_INFO, "webcast", None, False, False, False, 1, dex_sources=("classes3.dex", "classes4.dex"), description="Fetch Live room metadata and viewer count"),

        # --- 9. TikTok Shop & OEC E-Commerce (Androiky + DEX v36.5.4 Exact Paths) ---
        ApiEndpointSpec("shop_product_detail", "shop", "GET", Endpoints.SHOP_PRODUCT_DETAIL, "api", None, False, False, False, 2, description="Fetch TikTok Shop product detail (Androiky route)"),
        ApiEndpointSpec("shop_search_products", "shop", "GET", Endpoints.SHOP_SEARCH_PRODUCTS, "api", None, False, False, False, 2, default_params={"cursor": "0", "count": "20"}, description="Search TikTok Shop products (Androiky route)"),
        ApiEndpointSpec("shop_showcase_list", "shop", "GET", Endpoints.SHOP_SHOWCASE_LIST, "api", None, False, False, False, 2, default_params={"cursor": "0", "count": "20"}, description="List creator affiliate product showcase (Androiky route)"),
        ApiEndpointSpec("shop_cart_add", "shop", "POST", Endpoints.SHOP_CART_ADD, "api", _FORM_CT, False, True, True, 3, description="Add product SKU to TikTok Shop cart (Androiky route)"),
        ApiEndpointSpec("shop_order_create", "shop", "POST", Endpoints.SHOP_ORDER_CREATE, "api", _FORM_CT, False, True, True, 3, description="Create TikTok Shop checkout order (Androiky route)"),
        ApiEndpointSpec("shop_order_detail", "shop", "GET", Endpoints.SHOP_ORDER_DETAIL, "api", None, False, True, True, 2, description="Fetch TikTok Shop order tracking detail (Androiky route)"),
        ApiEndpointSpec("shop_affiliate_bind_anchor", "shop", "POST", Endpoints.SHOP_AFFILIATE_BIND_ANCHOR, "api", _FORM_CT, False, True, True, 3, description="Bind affiliate product anchor to a video (Androiky route)"),
        # DEX-verified OEC/Shop endpoints:
        ApiEndpointSpec("dex_shop_product_info_get", "shop", "POST", Endpoints.DEX_SHOP_PRODUCT_INFO_GET, "api", _JSON_CT, False, False, True, 2, dex_sources=("classes12.dex", "classes13.dex"), description="DEX-exact TikTok Shop PDP product_info/get"),
        ApiEndpointSpec("dex_shop_cart_add_item", "shop", "POST", Endpoints.DEX_SHOP_CART_ADD_ITEM, "api", _JSON_CT, False, True, True, 3, dex_sources=("classes12.dex", "classes13.dex"), description="DEX-exact TikTok Shop add_item_to_cart"),
        ApiEndpointSpec("dex_shop_cart_get", "shop", "POST", Endpoints.DEX_SHOP_CART_GET, "api", _JSON_CT, False, True, True, 2, dex_sources=("classes13.dex",), description="DEX-exact TikTok Shop get_cart"),
        ApiEndpointSpec("dex_shop_recommend_feed", "shop", "GET", Endpoints.DEX_SHOP_RECOMMEND_FEED, "api", None, False, False, False, 1, dex_sources=("classes6.dex",), description="DEX-exact TikTok Shop mall recommendation feed"),
        ApiEndpointSpec("dex_shop_voucher_claim", "shop", "POST", Endpoints.DEX_SHOP_VOUCHER_CLAIM, "api", _JSON_CT, False, True, True, 2, dex_sources=("classes13.dex",), description="DEX-exact TikTok Shop claim coupon/voucher"),
        ApiEndpointSpec("dex_trade_order_create", "shop", "POST", Endpoints.DEX_TRADE_ORDER_CREATE, "api", _JSON_CT, False, True, True, 3, dex_sources=("classes12.dex", "classes13.dex"), description="DEX-exact TikTok Shop trade/order/create"),
        ApiEndpointSpec("dex_trade_list_order_get", "shop", "GET", Endpoints.DEX_TRADE_LIST_ORDER_GET, "api", None, False, True, False, 2, dex_sources=("classes.dex",), description="DEX-exact TikTok Shop buyer order history"),
        ApiEndpointSpec("dex_affiliate_ttshop_showcase", "shop", "GET", Endpoints.DEX_AFFILIATE_TTSHOP_SHOWCASE, "api", None, False, True, False, 2, dex_sources=("classes15.dex",), description="DEX-exact creator TTShop affiliate showcase"),
        ApiEndpointSpec("dex_i18nshop_showcase_add", "shop", "POST", Endpoints.DEX_I18NSHOP_SHOWCASE_ADD, "api", _FORM_CT, False, True, True, 3, dex_sources=("classes.dex", "classes13.dex"), description="DEX-exact add product to creator showcase"),
        ApiEndpointSpec("dex_oec_live_product_list", "shop", "GET", Endpoints.DEX_OEC_LIVE_PRODUCT_LIST, "api", None, False, False, False, 2, dex_sources=("classes13.dex",), description="DEX-exact Live room shopping bag product list"),
        ApiEndpointSpec("dex_oec_creator_recommended_products", "shop", "GET", Endpoints.DEX_OEC_CREATOR_RECOMMENDED_PRODUCTS, "api", None, False, True, False, 2, dex_sources=("classes.dex",), description="DEX-exact OEC affiliate recommended products for creator"),

        # --- 10. Creator Rewards Program (CRP) & Monetization ---
        ApiEndpointSpec("creator_tools", "creator", "GET", Endpoints.CREATOR_TOOLS, "api", None, False, True, True, 2, description="Fetch creator tools & monetization category list"),
        ApiEndpointSpec("creator_plus_features", "creator", "GET", Endpoints.CREATOR_PLUS_FEATURES, "api", None, False, True, True, 2, dex_sources=("classes.dex",), description="Check Creator Plus / Rewards eligibility features"),
        ApiEndpointSpec("creator_plus_enroll", "creator", "GET", Endpoints.CREATOR_PLUS_ENROLL, "api", None, False, True, True, 3, dex_sources=("classes.dex",), description="Direct wire enrollment into Creator Plus / Rewards (@OUO GET in CreatorPlusApi.java:17)"),
        ApiEndpointSpec("creator_record_event", "creator", "POST", Endpoints.CREATOR_RECORD_EVENT, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes2.dex",), description="Record creator center milestone/event"),
        ApiEndpointSpec("creator_m10n_entry", "creator", "GET", Endpoints.CREATOR_M10N_ENTRY, "web", None, False, True, True, 2, default_params={"locale": "en", "aid": "1988", "app_name": "tiktok_creator_center", "app_language": "en", "device_platform": "web_pc", "channel": "tiktok_web"}, description="Fetch monetization center entry overview"),
        ApiEndpointSpec("creator_m10n_all_programs", "creator", "GET", Endpoints.CREATOR_M10N_ALL_PROGRAMS, "web", None, False, True, True, 2, default_params={"locale": "en", "aid": "1988", "app_name": "tiktok_creator_center", "app_language": "en", "device_platform": "web_pc", "channel": "tiktok_web"}, description="List all available creator monetization programs"),
        ApiEndpointSpec("creator_m10n_landing", "creator", "GET", Endpoints.CREATOR_M10N_LANDING, "web", None, False, True, True, 2, default_params={"locale": "en", "aid": "1988", "app_name": "tiktok_creator_center", "app_language": "en", "device_platform": "web_pc", "channel": "tiktok_web"}, description="Fetch monetization center landing dashboard"),
        ApiEndpointSpec("creator_m10n_balance_details", "creator", "GET", Endpoints.CREATOR_M10N_BALANCE_DETAILS, "web", None, False, True, True, 2, default_params={"locale": "en", "aid": "1988", "app_name": "tiktok_creator_center", "app_language": "en", "device_platform": "web_pc", "channel": "tiktok_web"}, description="Fetch creator balance & payout details"),
        ApiEndpointSpec("creator_m10n_reward_analytics", "creator", "GET", Endpoints.CREATOR_M10N_REWARD_ANALYTICS, "web", None, False, True, True, 2, default_params={"locale": "en", "aid": "1988", "app_name": "tiktok_creator_center", "app_language": "en", "device_platform": "web_pc", "channel": "tiktok_web"}, description="Fetch Creator Rewards RPM & qualified views analytics"),
        ApiEndpointSpec("creator_m10n_settings", "creator", "GET", Endpoints.CREATOR_M10N_SETTINGS, "web", None, False, True, True, 2, default_params={"locale": "en", "aid": "1988", "app_name": "tiktok_creator_center", "app_language": "en", "device_platform": "web_pc", "channel": "tiktok_web"}, description="Fetch creator monetization settings"),
        ApiEndpointSpec("creator_m10n_task_list", "creator", "GET", Endpoints.CREATOR_M10N_TASK_LIST, "web", None, False, True, True, 2, default_params={"locale": "en", "aid": "1988", "app_name": "tiktok_creator_center", "app_language": "en", "device_platform": "web_pc", "channel": "tiktok_web"}, description="Fetch creator incentive campaign task list"),
        ApiEndpointSpec("creator_academy_filter", "creator", "GET", Endpoints.CREATOR_ACADEMY_FILTER, "api", None, False, True, False, 2, description="Fetch Creator Academy articles & tutorials"),
        ApiEndpointSpec("studio_resources_v1", "creator", "GET", Endpoints.STUDIO_RESOURCES_V1, "api", None, False, True, False, 2, description="Fetch TikTok Studio creator resources"),
        ApiEndpointSpec("metrics_get_status", "creator", "GET", Endpoints.METRICS_GET_STATUS, "api", None, False, True, False, 2, description="Check creator analytics metrics availability"),
        ApiEndpointSpec("data_insight_v2", "creator", "GET", Endpoints.DATA_INSIGHT_V2, "api", None, False, True, True, 2, dex_sources=("classes7.dex",), description="Fetch detailed creator data insights (v2)"),
        ApiEndpointSpec("violation_list_v1", "creator", "GET", Endpoints.VIOLATION_LIST_V1, "api", None, False, True, True, 2, default_params={"page_type": "0", "count": "20"}, dex_sources=("classes22.dex",), description="List account & video policy violations"),
        ApiEndpointSpec("violation_detail_v2", "creator", "GET", Endpoints.VIOLATION_DETAIL_V2, "api", None, False, True, True, 2, dex_sources=("classes22.dex",), description="DEX-exact /tiktok/v2/violation/detail/ inspection"),
        ApiEndpointSpec("appeal_reason_v1", "creator", "GET", Endpoints.APPEAL_REASON_V1, "api", None, False, True, False, 2, dex_sources=("classes22.dex",), description="DEX-exact /tiktok/v1/appeal/reason/ options"),
        ApiEndpointSpec("appeal_status_v2", "creator", "GET", Endpoints.APPEAL_STATUS_V2, "api", None, False, True, True, 2, default_params={"object_type": "6", "source": "1"}, dex_sources=("classes15.dex", "classes22.dex"), description="Check punishment & appeal ticket status"),
        ApiEndpointSpec("appeal_commit_v2", "creator", "POST", Endpoints.APPEAL_COMMIT_V2, "api", _FORM_CT, False, True, True, 3, description="Submit appeal commit via live /aweme/v2/appeal/commit/ route"),
        ApiEndpointSpec("paid_content_creator_collections", "creator", "GET", Endpoints.PAID_CONTENT_CREATOR_COLLECTIONS, "api", None, False, True, False, 2, default_params={"cursor": "0", "count": "10"}, dex_sources=("classes15.dex",), description="List creator Paid Content Series collections"),
        ApiEndpointSpec("paid_content_create_order", "creator", "POST", Endpoints.PAID_CONTENT_CREATE_ORDER, "api", _FORM_CT, False, True, True, 3, dex_sources=("classes15.dex", "classes18.dex"), description="Create order for Paid Content Series"),
        ApiEndpointSpec("creator_monetization_status", "creator", "GET", Endpoints.CREATOR_MONETIZATION_STATUS, "api", None, False, True, True, 2, description="Query CRP enrollment status"),
        ApiEndpointSpec("creator_monetization_apply", "creator", "POST", Endpoints.CREATOR_MONETIZATION_APPLY, "api", _FORM_CT, False, True, True, 3, default_payload={"program_type": "crp"}, description="Apply for Creator Rewards Program"),
        ApiEndpointSpec("creator_monetization_reapply", "creator", "POST", Endpoints.CREATOR_MONETIZATION_REAPPLY, "api", _FORM_CT, False, True, True, 3, default_payload={"confirm": "1"}, description="Reapply for CRP after 30-day cooldown"),
        ApiEndpointSpec("creator_monetization_reapply_eligibility", "creator", "GET", Endpoints.CREATOR_MONETIZATION_REAPPLY_ELIGIBILITY, "api", None, False, True, True, 2, description="Check 30-day cooldown & CRP reapply eligibility"),
        ApiEndpointSpec("creator_monetization_dashboard", "creator", "GET", Endpoints.CREATOR_MONETIZATION_DASHBOARD, "api", None, False, True, True, 2, description="Fetch CRP earnings dashboard"),
        ApiEndpointSpec("creator_monetization_violations", "creator", "GET", Endpoints.CREATOR_MONETIZATION_VIOLATIONS, "api", None, False, True, True, 2, default_params={"cursor": "0", "count": "20"}, description="List video monetization disqualifications"),
        ApiEndpointSpec("creator_monetization_violation_detail", "creator", "GET", Endpoints.CREATOR_MONETIZATION_VIOLATION_DETAIL, "api", None, False, True, True, 2, description="Inspect granular video violation timestamps & similarity score"),
        ApiEndpointSpec("creator_monetization_appeal", "creator", "POST", Endpoints.CREATOR_MONETIZATION_APPEAL, "api", _FORM_CT, False, True, True, 3, description="Submit video monetization disqualification appeal"),
        ApiEndpointSpec("creator_monetization_appeal_status", "creator", "GET", Endpoints.CREATOR_MONETIZATION_APPEAL_STATUS, "api", None, False, True, True, 2, description="Poll monetization appeal review status"),
        ApiEndpointSpec("creator_monetization_evidence_upload", "creator", "POST", Endpoints.CREATOR_MONETIZATION_EVIDENCE_UPLOAD, "api", "application/octet-stream", False, True, True, 3, description="Upload raw timeline/footage evidence for appeal"),
        ApiEndpointSpec("creator_monetization_account_dispute", "creator", "POST", Endpoints.CREATOR_MONETIZATION_ACCOUNT_DISPUTE, "api", _FORM_CT, False, True, True, 3, description="Submit formal dispute against account-wide CRP suspension"),
        ApiEndpointSpec("creator_monetization_retroactive", "creator", "GET", Endpoints.CREATOR_MONETIZATION_RETROACTIVE, "api", None, False, True, True, 2, description="Check retroactive view credits after successful appeal"),
        ApiEndpointSpec("creator_account_health", "creator", "GET", Endpoints.CREATOR_ACCOUNT_HEALTH, "api", None, False, True, True, 2, description="Fetch creator account strikes and policy standing"),
        ApiEndpointSpec("creator_support_ticket_create", "creator", "POST", Endpoints.CREATOR_SUPPORT_TICKET_CREATE, "api", _FORM_CT, False, True, True, 3, description="Create human support escalation ticket"),
        ApiEndpointSpec("web_moderation_penalties", "creator", "GET", Endpoints.WEB_MODERATION_PENALTIES, "web", None, False, True, False, 2, default_params={"is_ags_version": "1", "aid": "1988"}, description="Fetch account & post moderation penalties via Web API"),
        ApiEndpointSpec("account_ban_detail_v1", "creator", "GET", Endpoints.ACCOUNT_BAN_DETAIL_V1, "api", None, False, True, True, 2, dex_sources=("classes15.dex",), description="DEX-exact AppealApi.syncAccountBannedDetails (/tiktok/account/ban/detail/get/v1/)"),
        ApiEndpointSpec("ugc_sound_copyright_check", "upload", "GET", Endpoints.UGC_SOUND_COPYRIGHT_CHECK, "api", None, False, True, False, 2, dex_sources=("classes.dex",), description="DEX-exact MusicCopyrightApi.checkMusicCopyright (/tiktok/ugc_sound/check/)"),
        ApiEndpointSpec("post_edit_v1", "upload", "POST", Endpoints.POST_EDIT_V1, "api", _FORM_CT, False, True, True, 3, dex_sources=("classes3.dex",), description="DEX-exact EditPostApi.createEditPost (/tiktok/post/edit/v1/)"),
        ApiEndpointSpec("consentbox_should_show", "device", "GET", Endpoints.CONSENTBOX_SHOULD_SHOW, "api", None, False, False, False, 1, dex_sources=("classes15.dex",), description="DEX-exact PolicyNoticeApi.consentAcceptance (/tiktok/v1/consentbox/should_show/)"),
        ApiEndpointSpec("policy_notice_approve", "device", "POST", Endpoints.POLICY_NOTICE_APPROVE, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes15.dex",), description="DEX-exact PolicyNoticeApi.policyNoticeApprove (/aweme/v1/policy/notice/approve/)"),
        ApiEndpointSpec("creator_inbox_setting_update_v1", "creator", "POST", Endpoints.CREATOR_INBOX_SETTING_UPDATE_V1, "api", _FORM_CT, False, True, True, 2, dex_sources=("classes.dex",), description="DEX-exact InboxCreatorApi.updateInboxCreatorSetting (/tiktok/notice/creator_inbox_setting/update/v1/)"),
        ApiEndpointSpec("video_gift_eligibility", "creator", "GET", Endpoints.VIDEO_GIFT_ELIGIBILITY, "api", None, False, True, True, 2, dex_sources=("classes15.dex",), description="DEX-exact VideoGiftApi.getGiftEligibilityInfo (/tiktok/v1/gift/eligibility/)"),
        ApiEndpointSpec("video_gift_setting", "creator", "POST", Endpoints.VIDEO_GIFT_SETTING, "api", _FORM_CT, False, True, True, 3, default_payload={"accept_video_gift": "1"}, dex_sources=("classes15.dex",), description="DEX-exact VideoGiftApi.setGiftSettings (/tiktok/v1/gift/setting/) to activate Video Gifts"),
        ApiEndpointSpec("ad_authorization_update", "creator", "POST", Endpoints.AD_AUTHORIZATION_UPDATE, "api", _FORM_CT, False, True, True, 2, default_payload={"ad_authorization": "1"}, dex_sources=("classes15.dex",), description="DEX-exact AdAuthorizationApi.requestAdAuthorization (/aweme/v1/ad/authorization/update/)"),
        ApiEndpointSpec("ba_quit_check", "creator", "GET", Endpoints.BA_QUIT_CHECK, "api", None, False, True, False, 2, dex_sources=("classes14.dex",), description="DEX-exact CanQuitBusinessAccountApi.check (/aweme/v1/ad/ba/quitcheck/) for Business/Creator conflict"),
        ApiEndpointSpec("ba_quit", "creator", "GET", Endpoints.BA_QUIT, "api", None, False, True, True, 3, dex_sources=("classes15.dex",), description="DEX-exact AccountApiInModule.quitBusinessAccount (/aweme/v1/ad/ba/quit/) to switch Business Account to Personal"),
        ApiEndpointSpec("studio_web_user", "creator", "GET", Endpoints.STUDIO_WEB_USER, "web", None, False, True, False, 2, default_params={"needIsVerified": "true", "needProfileBio": "true"}, description="Live-verified TikTok Studio user & RegistrationCountry lookup (/tiktokstudio/api/web/user)"),
        ApiEndpointSpec("webcast_payout_onboarding_v2", "creator", "GET", Endpoints.WEBCAST_PAYOUT_ONBOARDING_V2, "webcast_web", None, False, True, False, 2, default_params={"business_line": "CREATOR_FUND", "aid": "1988"}, description="Live-verified Webcast Creator Fund payout onboarding, KYC & tax status"),
        ApiEndpointSpec("webcast_payout_bind_url_v1", "creator", "GET", Endpoints.WEBCAST_PAYOUT_BIND_URL_V1, "webcast_web", None, False, True, False, 2, default_params={"user_type": "c", "business_line": "CREATOR_FUND", "aid": "1988"}, description="Live-verified Webcast PIPO PayPal payment instrument bind URL generator"),
        ApiEndpointSpec("webcast_mywallet_v1", "creator", "GET", Endpoints.WEBCAST_MYWALLET_V1, "webcast_web", None, False, True, False, 2, default_params={"aid": "1988"}, description="Live-verified Webcast MyWallet v1 (ppl_account & can_user_ppl lookup)"),
        ApiEndpointSpec("webcast_mywallet_v2", "creator", "GET", Endpoints.WEBCAST_MYWALLET_V2, "webcast_web", None, False, True, False, 2, default_params={"aid": "1988"}, description="Live-verified Webcast MyWallet v2 live & other earnings balance"),
        ApiEndpointSpec("webcast_compliance_kyc_detail", "creator", "GET", Endpoints.WEBCAST_COMPLIANCE_KYC_DETAIL, "webcast_web", None, False, True, False, 2, default_params={"aid": "1988"}, description="Live-verified Webcast compliance CDD/KYC status detail"),
        ApiEndpointSpec("webcast_kyc_incentive", "creator", "GET", Endpoints.WEBCAST_KYC_INCENTIVE, "webcast_web", None, False, True, False, 2, default_params={"aid": "1988"}, description="Live-verified Webcast wallet KYC incentive status"),
        ApiEndpointSpec("studio_counter_get_hash_count", "creator", "GET", Endpoints.STUDIO_COUNTER_GET_HASH_COUNT, "web", None, False, True, False, 2, description="TikTok Studio 2026 fast counter (item_count total videos & like_count)"),
        ApiEndpointSpec("studio_manage_item_list_v1", "creator", "POST", Endpoints.STUDIO_MANAGE_ITEM_LIST_V1, "web", _JSON_CT, False, True, False, 2, default_payload={"cursor": 0, "size": 50, "query": {}}, description="TikTok Studio 2026 video management item_list/v1 (views, engagement, 30d views)"),
        ApiEndpointSpec("studio_analytics_insights_v1", "creator", "GET", Endpoints.STUDIO_ANALYTICS_INSIGHTS_V1, "web", None, False, True, False, 2, default_params={"is_dark_mode": "false"}, description="TikTok Studio 2026 analytics insights (rewards, RPM, traffic source FYF shadowban, active hours, demographics)"),
        ApiEndpointSpec("creator_publish_setting_v1", "creator", "GET", Endpoints.CREATOR_PUBLISH_SETTING_V1, "web", None, False, True, False, 2, default_params={"aid": "1988", "app_name": "tiktok_web"}, description="TikTok Studio publish settings (enable_auto_music_copyright_check & enable_auto_post_check)"),
        ApiEndpointSpec("creator_ai_comment_overview", "creator", "POST", Endpoints.CREATOR_AI_COMMENT_OVERVIEW, "web", _JSON_CT, False, True, False, 2, default_params={"aid": "1988", "app_name": "tiktok_web"}, description="TikTok Studio AI comment categorization & sentiment topics overview"),
        ApiEndpointSpec("creator_content_check_create", "creator", "POST", Endpoints.CREATOR_CONTENT_CHECK_CREATE, "web", _JSON_CT, False, True, False, 2, description="TikTok Studio pre-publish copyright & community guideline content check"),
        ApiEndpointSpec("studio_web_project_post_v1", "creator", "POST", Endpoints.STUDIO_WEB_PROJECT_POST_V1, "web", _JSON_CT, False, True, False, 3, default_params={"app_name": "tiktok_web", "channel": "tiktok_web", "device_platform": "web", "aid": "1988"}, description="TikTok Studio Web project/post/v1 publication endpoint"),
        ApiEndpointSpec("studio_web_video_upload_auth", "creator", "GET", Endpoints.STUDIO_WEB_VIDEO_UPLOAD_AUTH, "web", None, False, True, False, 2, default_params={"aid": "1988"}, description="TikTok Studio Web VOD upload auth token endpoint"),
        ApiEndpointSpec("creator_dashboard_overview_web", "creator", "GET", Endpoints.CREATOR_DASHBOARD_OVERVIEW_WEB, "web", None, False, True, False, 2, description="Creator Center Web revenue & dashboard overview"),
        ApiEndpointSpec("creator_account_standing_web", "creator", "GET", Endpoints.CREATOR_ACCOUNT_STANDING_WEB, "web", None, False, True, False, 2, description="Creator Center Web account standing & active strikes check"),
        ApiEndpointSpec("creator_violation_web", "creator", "GET", Endpoints.CREATOR_VIOLATION_WEB, "web", None, False, True, False, 2, description="Creator Center Web violations & penalty points history"),
        ApiEndpointSpec("creator_item_list_web", "creator", "GET", Endpoints.CREATOR_ITEM_LIST_WEB, "web", None, False, True, False, 2, description="Creator Center Web video item list"),
        ApiEndpointSpec("mobile_analytics_insights_v1", "creator", "GET", Endpoints.STUDIO_ANALYTICS_INSIGHTS_V1, "api", None, False, True, False, 2, default_params={"is_dark_mode": "false", "request_tag_from": ""}, description="Native mobile TikTok Studio analytics insights"),
        ApiEndpointSpec("mobile_m10n_landing", "creator", "GET", Endpoints.CREATOR_M10N_LANDING, "api", None, False, True, False, 2, default_params={"request_tag_from": "lynx"}, description="Native mobile monetization center landing"),
        ApiEndpointSpec("mobile_m10n_settings", "creator", "GET", Endpoints.CREATOR_M10N_SETTINGS, "api", None, False, True, False, 2, default_params={"request_tag_from": ""}, description="Native mobile monetization settings"),
        ApiEndpointSpec("mobile_m10n_all_programs", "creator", "GET", Endpoints.CREATOR_M10N_ALL_PROGRAMS, "api", None, False, True, False, 2, default_params={"request_tag_from": "lynx"}, description="Native mobile monetization all programs"),
        ApiEndpointSpec("mobile_m10n_task_list", "creator", "GET", Endpoints.CREATOR_M10N_TASK_LIST, "api", None, False, True, False, 2, default_params={"request_tag_from": "lynx"}, description="Native mobile monetization campaign task list"),
        ApiEndpointSpec("mobile_m10n_balance_details", "creator", "GET", Endpoints.CREATOR_M10N_BALANCE_DETAILS, "api", None, False, True, False, 2, default_params={"request_tag_from": "lynx"}, description="Native mobile monetization balance details"),
        ApiEndpointSpec("mobile_m10n_reward_analytics", "creator", "GET", Endpoints.CREATOR_M10N_REWARD_ANALYTICS, "api", None, False, True, False, 2, default_params={"request_tag_from": "lynx"}, description="Native mobile monetization reward analytics"),
        ApiEndpointSpec("mobile_m10n_reward_analytics_per_post", "creator", "GET", Endpoints.CREATOR_M10N_REWARD_ANALYTICS_PER_POST, "api", None, False, True, False, 2, default_params={"request_tag_from": "lynx"}, description="Native mobile per-post reward analytics"),
        ApiEndpointSpec("mobile_moderation_penalties", "creator", "GET", Endpoints.WEB_MODERATION_PENALTIES, "inapp_web", None, False, True, False, 2, default_params={"request_tag_from": "", "is_ags_version": "1"}, description="Native mobile Account Check moderation penalties"),
        ApiEndpointSpec("mobile_wallet_total_balance", "creator", "GET", Endpoints.WEBCAST_WALLET_TOTAL_BALANCE, "webcast", None, False, True, False, 2, default_params={"webcast_sdk_version": "3560", "es_version": "3"}, description="Native mobile Webcast total wallet balance"),
        ApiEndpointSpec("mobile_payout_onboarding_v2", "creator", "GET", Endpoints.WEBCAST_PAYOUT_ONBOARDING_V2, "webcast", None, False, True, False, 2, default_params={"business_line": "CREATOR_FUND", "webcast_sdk_version": "3560", "es_version": "3"}, dex_sources=("classes18.dex",), description="DEX-exact SubscribeApi.getPeriodicPayoutOnboardingNew (/webcast/api/money/payout_onboarding/v2/onboarding_detail/)"),
        ApiEndpointSpec("mobile_payout_bind_url_v1", "creator", "GET", Endpoints.WEBCAST_PAYOUT_BIND_URL_V1, "webcast", None, False, True, False, 2, default_params={"user_type": "c", "business_line": "CREATOR_FUND", "webcast_sdk_version": "3560", "es_version": "3"}, description="Mobile Webcast PIPO PayPal payment instrument bind URL generator"),
        ApiEndpointSpec("mobile_studio_platform_page", "creator", "GET", Endpoints.STUDIO_PLATFORM_PAGE, "api", None, False, True, False, 2, default_params={"has_studio_installed": "false", "ui_schema_version": "v1", "scene": "1"}, description="Native mobile TikTok Studio platform page"),
        ApiEndpointSpec("mobile_webcast_violation_multi_status", "creator", "GET", Endpoints.WEBCAST_VIOLATION_MULTI_STATUS, "webcast", None, False, True, False, 2, default_params={"webcast_sdk_version": "3560", "es_version": "3"}, description="Native mobile Webcast violation multi-status"),
        ApiEndpointSpec("wallet_gateway_home_asset", "monetization", "POST", Endpoints.WALLET_GATEWAY_HOME_ASSET, "webcast", _FORM_CT, False, True, False, 2, default_params={"request_tag_from": "h5"}, description="Mobile wallet gateway home page asset balances (coins/diamonds)"),
        ApiEndpointSpec("wallet_gateway_home_valuable", "monetization", "POST", Endpoints.WALLET_GATEWAY_HOME_VALUABLE, "webcast", _FORM_CT, False, True, False, 2, default_params={"request_tag_from": "h5"}, description="Mobile wallet gateway valuable instruments & reward summary"),
        ApiEndpointSpec("wallet_gateway_top_notices", "monetization", "GET", Endpoints.WALLET_GATEWAY_TOP_NOTICES, "webcast", None, False, True, False, 2, default_params={"request_tag_from": "h5", "view_name": "balance"}, description="Mobile wallet gateway top banner notices"),
        ApiEndpointSpec("wallet_abs_status", "monetization", "GET", Endpoints.WALLET_ABS_STATUS, "webcast", None, False, True, False, 2, default_params={"iap_currency": "USD", "request_tag_from": "h5"}, description="Mobile wallet Apple/Android Billing Service eligibility status"),
    ]
    catalog: dict[str, ApiEndpointSpec] = {}
    for s in specs:
        catalog[s.name] = s
    return catalog


TIKTOK_API_CATALOG: Final[dict[str, ApiEndpointSpec]] = _build_catalog()

# Convenience aliases matching Androiky CANONICAL_ACTION_ROUTES
_ACTION_ALIASES: Final[dict[str, str]] = {
    "like": "like_video",
    "digg": "like_video",
    "dislike": "dislike_video",
    "follow": "follow_user",
    "comment": "post_comment",
    "comment_video": "post_comment",
    "comments": "comment_list",
    "pin_video": "pin_video_top",
    "collect": "collect_video",
    "repost": "upvote_batch_publish",
    "upvote": "upvote_batch_publish",
    "token_beat": "passport_token_beat",
    "token_beat_v2": "passport_token_beat_v2",
    "settings_v3": "service_settings_v3",
    "user_info": "passport_user_info",
    "account_info": "passport_account_info_v2",
    "login": "passport_user_login",
    "logout": "passport_user_logout",
    "email_register_v2": "passport_email_register_v2",
    "search": "search_videos",
    "video": "video_detail",
    "user": "user_profile",
    "posts": "user_posts",
    "for_you_feed": "feed",
    "feed_v2": "feed",
}


def get_api_spec(name_or_path: str) -> ApiEndpointSpec:
    """Lookup an `ApiEndpointSpec` by symbolic name, alias, or URI path."""
    key = name_or_path.strip()
    if key in TIKTOK_API_CATALOG:
        return TIKTOK_API_CATALOG[key]
    alias_target = _ACTION_ALIASES.get(key.lower())
    if alias_target and alias_target in TIKTOK_API_CATALOG:
        return TIKTOK_API_CATALOG[alias_target]
    for spec in TIKTOK_API_CATALOG.values():
        if spec.path == key or spec.path.rstrip("/") == key.rstrip("/"):
            return spec
    raise KeyError(f"Unknown TikTok API endpoint {name_or_path!r}; check list_api_catalog()")


def list_api_catalog(category: str | None = None, *, bytecode_only: bool = False) -> list[ApiEndpointSpec]:
    """List all registered TikTok API endpoints, optionally filtered by category or DEX verification."""
    items = list(TIKTOK_API_CATALOG.values())
    if category:
        cat_low = category.strip().lower()
        items = [s for s in items if s.category.lower() == cat_low]
    if bytecode_only:
        items = [s for s in items if s.bytecode_verified]
    return items


# ============================================================================
# 3. CRONET CANONICAL HEADER SERIALIZER & MONOTONIC TTREQ CHAINING
# ============================================================================

CRONET_CANONICAL_HEADER_ORDER: Final[tuple[str, ...]] = (
    "cookie",
    "x-ttnet-bypass-to",
    "x-metasec-content-type",
    "x-tt-pba-enable",
    "tt-ticket-guard-public-key",
    "x-metasec-spark-event-id",
    "x-metasec-event-source",
    "tt-ticket-guard-iteration-version",
    "x-bd-kmsv",
    "x-ss-req-ticket",
    "tt-ticket-guard-version",
    "x-metasec-hybrid-origin-url",
    "x-bd-client-key",
    "x-metasec-network-zone",
    "passport-sdk-settings",
    "passport-sdk-sign",
    "sdk-version",
    "tt-ticket-guard-server-data",
    "tt-ticket-guard-client-data",
    "tt-device-guard-version",
    "tt-device-guard-iteration-version",
    "tt-device-guard-client-data",
    "x-tt-dm-status",
    "x-tt-token",
    "x-tt-passport-csrf-token",
    "passport-sdk-version",
    "x-metasec-pns-event-id",
    "x-vc-bdturing-sdk-version",
    "x-vc-bdturing-verify-ticket",
    "content-type",
    "x-ss-stub",
    "content-encoding",
    "x-bd-content-encoding",
    "x-tt-store-region",
    "x-tt-store-region-src",
    "rpc-persist-pyxis-policy-v-tnc",
    "x-ss-dp",
    "x-tt-request-tag",
    "x-tt-trace-id",
    "traceparent",
    "x-net-info",
    "x-tt-network-quality",
    "user-agent",
    "accept",
    "accept-encoding",
    "x-argus",
    "x-gorgon",
    "x-khronos",
    "x-ladon",
    "x-tython",
    "x-common-params-v2",
)


def serialize_canonical_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """Order HTTP headers deterministically per `libsscronet.so` for JA4H_b wire parity."""
    if not headers:
        return {}
    lowered = {k.lower(): v for k, v in headers.items()}
    ordered: dict[str, str] = {}
    for key in CRONET_CANONICAL_HEADER_ORDER:
        if key in lowered:
            ordered[key] = lowered.pop(key)
    for k in sorted(lowered.keys()):
        ordered[k] = lowered[k]
    return ordered


def calculate_ttreq_token(seq_id: int, now_ms: int | None = None, prev_url: str = "") -> str:
    """Calculate Cronet monotonic request chain integrity cookie (`ttreq`)."""
    ts_ms = now_ms if now_ms is not None else int(time.time() * 1000)
    url_bytes = prev_url.encode("utf-8") if prev_url else b""
    crc = zlib.crc32(url_bytes) & 0xFFFFFFFF
    raw = struct.pack(">IQI", seq_id & 0xFFFFFFFF, ts_ms & 0xFFFFFFFFFFFFFFFF, crc)
    return base64.b64encode(raw).decode("ascii")


# ============================================================================
# 4. PASSPORT CRYPTOGRAPHY: RSA PKCS#1 v1.5, XOR-5, PURE HEX & PHONE FORMAT
# ============================================================================

# Official ByteDance 1024-bit RSA public key modulus for Passport mix_mode=1
_PASSPORT_RSA_N: Final[int] = int(
    "12403673679803126743936665715978138760064972765377598818826723235650172605"
    "35041706689849514757313886367500194883461298849495796245084931306352924151"
    "60100799468972551608688461528659187313136279883584551690412850383182604889"
    "85848821035544719016142718919634586927341258079774577800889098909403561338"
    "29729864273"
)
_PASSPORT_RSA_E: Final[int] = 65537


class TikTokPasswordEncryptor:
    """ByteDance Passport RSA PKCS#1 v1.5 Password Encryptor for `mix_mode=1`."""

    def __init__(self, n: int = _PASSPORT_RSA_N, e: int = _PASSPORT_RSA_E) -> None:
        self._n = n
        self._e = e
        self._key_bytes = (n.bit_length() + 7) // 8

    def encrypt(self, password: str, salt: str = "") -> str:
        raw_msg = f"{password}{salt}".encode("utf-8") if salt else password.encode("utf-8")
        pad_len = self._key_bytes - len(raw_msg) - 3
        if pad_len < 8:
            raise ValueError("Password too long for 1024-bit RSA block")
        pad = bytearray()
        while len(pad) < pad_len:
            b = secrets.randbelow(256)
            if b != 0:
                pad.append(b)
        block = b"\x00\x02" + bytes(pad) + b"\x00" + raw_msg
        m_int = int.from_bytes(block, byteorder="big")
        c_int = pow(m_int, self._e, self._n)
        return base64.b64encode(c_int.to_bytes(self._key_bytes, byteorder="big")).decode("ascii")


def xor5_hex_encode(val: str) -> str:
    """Encode plain string using Dalvik `X.DW5.LIZIZ` XOR-5 algorithm (`b ^ 0x05` -> hex)."""
    if not val:
        return ""
    return bytes(b ^ 0x05 for b in val.encode("utf-8")).hex()


def xor5_hex_decode(hex_val: str) -> str:
    """Decode lowercase XOR-5 hex string back to plain UTF-8 string."""
    if not hex_val:
        return ""
    raw = bytes.fromhex(hex_val)
    return bytes(b ^ 0x05 for b in raw).decode("utf-8", errors="ignore")


def format_mobile_for_bytecode(raw_phone: str, default_cc: str = "84") -> str:
    """Format mobile number as `+<CC> <NationalNumber>` matching `PhoneNumberUtil.LIZ`."""
    clean = (raw_phone or "").strip()
    if not clean:
        return ""
    if " " in clean:
        return clean
    cc = default_cc.lstrip("+")
    if clean.startswith(f"+{cc}"):
        return f"+{cc} {clean[len(cc) + 1:].lstrip('0')}"
    if clean.startswith(cc) and len(clean) > len(cc) + 6:
        return f"+{cc} {clean[len(cc):].lstrip('0')}"
    return f"+{cc} {clean.lstrip('0')}"


# ============================================================================
# 5. ZERO-TRUST TICKETGUARD V3, TOKEN GUARD CONFIG & FD4 CHANNEL_ID TABLE
# ============================================================================

# Exact 32-entry `X.FD4.LIZ(String enter_from)` -> `channel_id` lookup table
# extracted dynamically from TikTok v36.5.4 `classes7.dex` inside MuMu emulator.
FD4_CHANNEL_ID_BY_ENTER_FROM: Final[dict[str, int]] = {
    "homepage_hot": 0,
    "homepage_follow": 1,
    "others_homepage": 3,
    "personal_homepage": 3,
    "challenge": 5,
    "single_song": 6,
    "playlist": 7,
    "discovery": 7,
    "other_following": 10,
    "homepage_fresh": 21,
    "general_search": 23,
    "search_result": 23,
    "photos": 23,
    "hot_search_video_board": 24,
    "fans": 26,
    "other_fans": 26,
    "message": 27,
    "task_activity": 28,
    "homepage_long_video": 80,
    "long_video_detail_page": 81,
    "homepage_friends": 199,
    "homepage_popular": 200,
    "homepage_explore": 233,
}


def resolve_channel_id(enter_from: str = "homepage_hot") -> int:
    """Resolve `channel_id` integer from `enter_from` scene matching `X.FD4.LIZ(enter_from)` (`classes7.dex`)."""
    key = (enter_from or "homepage_hot").strip().lower()
    return FD4_CHANNEL_ID_BY_ENTER_FROM.get(key, 0)


# Exact 54 protected paths in `com.ss.android.ugc.aweme.account.settings.TokenGuardConfigModel.LJJLIL`
# (`classes15.dex` & `X.C31978CgX` in `classes6.dex`) enforced by `TTTokenInterceptor` (`X.Dqh.LIZIZ`).
TOKEN_GUARD_CONFIG_PATHS: Final[frozenset[str]] = frozenset({
    "/passport/account/info/v2",
    "/passport/user/check_email_registered",
    "/passport/email/send_code",
    "/passport/email/register/v2",
    "/passport/user/login",
    "/passport/email/reset_password",
    "/passport/email/bind",
    "/passport/email/change",
    "/passport/email/verify",
    "/passport/email/unbind",
    "/passport/email/check_code",
    "/passport/mobile/send_code/v1",
    "/passport/mobile/send_voice_code",
    "/passport/mobile/sms_login_only",
    "/passport/mobile/sms_login",
    "/passport/mobile/sms_login_continue",
    "/passport/mobile/register",
    "/passport/password/reset_by_ticket",
    "/passport/mobile/bind/v1",
    "/passport/mobile/change/v1",
    "/passport/mobile/unbind",
    "/passport/password/change",
    "/passport/mobile/validate_code/v1",
    "/passport/user/login_by_passport_ticket",
    "/passport/user/login_by_verify_ticket",
    "/passport/auth/login",
    "/passport/auth/login_only",
    "/passport/auth/register",
    "/passport/Cancel_do",
    "/passport/cancel/post",
    "/passport/cancel/confirm",
    "/passport/shark/safe_verify",
    "/passport/shark/safe_verify/v2",
    "/passport/shark/safe_verify/verification_manage",
    "/passport/totp/register/v2",
    "/passport/totp/bind_verify",
    "/passport/totp/verify",
    "/passport/totp/status",
    "/passport/totp/update",
    "/passport/token/beat/v2",
    "/passport/cloud_token/enable",
    "/passport/email/bind_without_verify",
    "/passport/user/logout",
    "/passport/account/switch/v2",
    "/passport/reserved/aweme/check",
    "/passport/login_name/register",
    "/passport/login_name/update",
    "/passport/password/set",
    "/passport/password/has_set",
    "/passport/password/check",
    "/passport/safe/two_step_verification/add_verification",
    "/passport/safe/two_step_verification/remove_verification",
    "/passport/safe/two_step_verification/remove_all",
    "/passport/safe/two_step_verification/add_auth_device",
    "/passport/safe/two_step_verification/remove_auth_device",
    "/passport/safe/two_step_verification/get_verification_list",
    "/passport/safe/two_step_verification/get_auth_device_list",
    "/passport/safe/recommend_device/list",
    "/aweme/v1/commit/follow/user",
    "/aweme/v1/commit/item/digg",
    "/aweme/v1/aweme/collect",
    "/aweme/v1/comment/publish",
    "/aweme/v1/comment/digg",
    "/aweme/v1/create/aweme",
    "/tiktok/v1/upvote/batch_publish",
    "/tiktok/v1/upvote/publish",
    "/tiktok/v1/upvote/delete",
    "/tiktok/v1/upvote/digg",
    "/aweme/v3/f2f/follow",
    "/aweme/v1/remove/follower",
    "/aweme/v1/aweme/delete",
    "/aweme/v1/commit/user",
})


class TicketGuardCoordinator:
    """REE NIST P-256 ECDSA `TicketGuard v3` (`libdelta.so`) & `DeviceGuard` Signer.

    Routes through Remote Cloud Mobile Signer in cloud mode, or local fallback in dev runs.
    """

    def __init__(self, private_key_seed: bytes | None = None) -> None:
        self._seed = private_key_seed or secrets.token_bytes(32)
        self._ec_priv: Any = None
        from .remote_mobile_signer import is_cloud_mobile_signing_enabled, is_remote_sign_only

        if is_cloud_mobile_signing_enabled() or is_remote_sign_only():
            return
        try:
            from ._local_crypto_fallback import derive_local_ec_private_key

            self._ec_priv = derive_local_ec_private_key(self._seed)
        except ImportError:
            self._ec_priv = None

    def export_public_key_x962_b64(self) -> str:
        """Export 65-byte uncompressed X9.62 NIST P-256 public key (`0x04 || X || Y`) as Base64."""
        from .remote_mobile_signer import REMOTE_MOBILE_SIGNER, is_cloud_mobile_signing_enabled, is_remote_sign_only

        if is_cloud_mobile_signing_enabled():
            return REMOTE_MOBILE_SIGNER.get_ticket_guard_public_key_b64(self._seed)
        if is_remote_sign_only():
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.")
        try:
            from ._local_crypto_fallback import local_export_public_key_x962_b64
        except ImportError as exc:
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.") from exc
        return local_export_public_key_x962_b64(self._seed, self._ec_priv)

    def ree_sign(self, content_to_sign: str) -> str:
        """Sign UTF-8 string using NIST P-256 ECDSA-SHA256 ASN.1 DER (Base64 NO_WRAP)."""
        from .remote_mobile_signer import is_remote_sign_only

        if is_remote_sign_only():
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.")
        try:
            from ._local_crypto_fallback import local_ree_sign
        except ImportError as exc:
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.") from exc
        return local_ree_sign(self._seed, self._ec_priv, content_to_sign)

    def build_ticket_guard_v3_headers(
        self,
        ticket: str,
        request_path: str,
        timestamp_sec: int | None = None,
        ts_sign: str = "",
        iteration_version: str = "0",
    ) -> dict[str, str]:
        """Build bytecode-exact `tt-ticket-guard-*` headers (`LX/06ME;->getConsumerRequestContent`)."""
        ts = timestamp_sec if timestamp_sec is not None else int(time.time())
        from .remote_mobile_signer import REMOTE_MOBILE_SIGNER, is_cloud_mobile_signing_enabled, is_remote_sign_only

        if is_cloud_mobile_signing_enabled():
            return REMOTE_MOBILE_SIGNER.sign_ticket_guard(
                seed=self._seed,
                ticket=ticket,
                request_path=request_path,
                timestamp_sec=ts,
                ts_sign=ts_sign,
                iteration_version=iteration_version,
            )
        if is_remote_sign_only():
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.")
        try:
            from ._local_crypto_fallback import local_build_ticket_guard_v3_headers
        except ImportError as exc:
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.") from exc
        return local_build_ticket_guard_v3_headers(
            self._seed,
            self._ec_priv,
            ticket,
            request_path,
            ts,
            ts_sign,
            iteration_version,
        )

    def build_device_guard_headers(
        self,
        device_token: str,
        request_path: str,
        timestamp_sec: int | None = None,
        dtoken_sign: str = "",
        iteration_version: str = "1",
    ) -> dict[str, str]:
        """Build `tt-device-guard-*` headers matching `BDDeviceTokenInterceptor`."""
        ts = timestamp_sec if timestamp_sec is not None else int(time.time())
        from .remote_mobile_signer import REMOTE_MOBILE_SIGNER, is_cloud_mobile_signing_enabled, is_remote_sign_only

        if is_cloud_mobile_signing_enabled():
            return REMOTE_MOBILE_SIGNER.sign_device_guard(
                seed=self._seed,
                device_token=device_token,
                request_path=request_path,
                timestamp_sec=ts,
                dtoken_sign=dtoken_sign,
                iteration_version=iteration_version,
            )
        if is_remote_sign_only():
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.")
        try:
            from ._local_crypto_fallback import local_build_device_guard_headers
        except ImportError as exc:
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.") from exc
        return local_build_device_guard_headers(
            self._seed,
            self._ec_priv,
            device_token,
            request_path,
            ts,
            dtoken_sign,
            iteration_version,
        )


# ============================================================================
# 6. APPLOG PRECONDITION TELEMETRY BUILDER (FEED_SHOW -> VIDEO_PLAY -> SLIDE)
# ============================================================================

class AppLogPreconditionBuilder:
    """Synthesizes organic AppLog event chains (`launch` -> `feed_show` -> `video_play` -> `play_time` -> `slide_slip`).

    In Androiky (`TikTokAppLogTelemetryPipeline`), sending mutating actions (like, follow,
    comment, OTP registration) without preceding `feed_show` and `video_play` events
    triggers ByteDance's zero-event anomaly filter (shadow-drop).
    """

    def __init__(self, session_id: str = "") -> None:
        import uuid

        self.session_id = session_id or str(uuid.uuid4())
        self._event_index = 0

    def _next_idx(self) -> int:
        self._event_index += 1
        return self._event_index

    def build_browsing_chain(
        self,
        aweme_id: str = "",
        watch_duration_sec: float = 4.2,
        include_launch: bool = True,
        sensor_snapshot: dict[str, Any] | None = None,
        *,
        is_first_time: int = 0,
        launch_times: int = 1,
        user_period: int = 0,
        include_terminate: bool = True,
    ) -> list[dict[str, Any]]:
        """Return a sequenced list of `event_v3` dictionaries ready for `sdk.send_app_log()`."""
        now_ms = int(time.time() * 1000)
        events: list[dict[str, Any]] = []
        eff_aweme_id = str(aweme_id or "").strip()
        if eff_aweme_id == "7290123456789012345":
            eff_aweme_id = ""

        if include_launch:
            launch_params: dict[str, Any] = {
                "launch_from": "icon",
                "is_cold_start": 1,
                "is_first_time": int(is_first_time),
                "launch_times": max(1, int(launch_times)),
                "user_period": int(user_period),
            }
            if sensor_snapshot:
                launch_params["sensor"] = sensor_snapshot
            events.append({
                "event": "launch",
                "params": launch_params,
                "local_time_ms": now_ms - int(watch_duration_sec * 1000) - 800,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            })

        if eff_aweme_id:
            t_show = now_ms - int(watch_duration_sec * 1000) - 300
            events.append({
                "event": "feed_show",
                "params": {"aweme_id": eff_aweme_id, "page_type": "homepage_hot"},
                "local_time_ms": t_show,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            })
            events.append({
                "event": "video_play",
                "params": {"aweme_id": eff_aweme_id, "enter_from": "homepage_hot"},
                "local_time_ms": t_show + 120,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            })
            events.append({
                "event": "play_time",
                "params": {
                    "aweme_id": eff_aweme_id,
                    "duration": round(watch_duration_sec, 2),
                    "is_finish": 1 if watch_duration_sec >= 12.0 else 0,
                },
                "local_time_ms": now_ms - 100,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            })
        from .sensor_profile import KinematicTouchSynthesizer

        swipe_kin = KinematicTouchSynthesizer.synthesize_swipe(start_time_ms=now_ms - 260)
        events.append({
            "event": "slide_slip",
            "params": {
                **swipe_kin.to_applog_touch_params(),
                "page_type": "homepage_hot",
            },
            "local_time_ms": now_ms,
            "event_index": self._next_idx(),
            "session_id": self.session_id,
        })
        if include_terminate and launch_times > 1:
            events.append({
                "event": "terminate",
                "params": {
                    "duration": round(watch_duration_sec + 1.8, 2),
                    "session_id": self.session_id,
                    "user_period": int(user_period),
                },
                "local_time_ms": now_ms + 50,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            })
        return events

    def build_interaction_precondition_chain(
        self,
        *,
        aweme_id: str,
        action_type: str = "like",
        enter_from: str = "homepage_hot",
        watch_duration_sec: float | None = None,
        action_time_ms: int | None = None,
        sensor_snapshot: dict[str, Any] | None = None,
        seed: int | None = None,
    ) -> dict[str, Any]:
        """Synthesize a causally synchronized AppLog event_v3 chain + Cubic Bézier/Minimum-Jerk
        `MotionEvent` swipe & tap trajectories preceding a social interaction API call:
        `t_show < t_play < t_slide < t_tap == t_action`."""
        import math as _math
        import random as _random
        from .sensor_profile import KinematicTouchSynthesizer

        rng = _random.Random(seed if seed is not None else int(time.time() * 1000))
        t_action = int(action_time_ms if action_time_ms is not None else time.time() * 1000)
        watch_sec = float(
            watch_duration_sec
            if watch_duration_sec is not None
            else max(2.1, min(18.5, rng.lognormvariate(_math.log(4.4), 0.28)))
        )
        watch_ms = int(round(watch_sec * 1000.0))

        # 1. Swipe-up gesture arriving at the target video before t_show
        t_swipe_start = t_action - watch_ms - 320
        swipe_report = KinematicTouchSynthesizer.synthesize_swipe(
            540.0, 1840.0, 556.0, 430.0, start_time_ms=t_swipe_start, seed=seed
        )
        t_show = swipe_report.end_time_ms + 35
        t_play = t_show + 95

        # 2. Target UI button coordinates on 1080x2340 display (Heart=988,1340 | Comment=988,1520 | Follow=988,1160)
        btn_coords = {
            "like": (988.0, 1340.0, "click_digg"),
            "comment": (988.0, 1520.0, "click_comment"),
            "like_comment": (992.0, 1480.0, "click_comment_like"),
            "reply_comment": (420.0, 1510.0, "click_comment_reply"),
            "follow": (988.0, 1160.0, "click_follow"),
            "collect": (988.0, 1700.0, "click_favorite"),
            "repost": (988.0, 1860.0, "click_share"),
        }
        norm_act = action_type.lower().strip()
        tx, ty, click_event_name = btn_coords.get(norm_act, (988.0, 1340.0, "click_digg"))
        tap_report = KinematicTouchSynthesizer.synthesize_tap(
            tx, ty, start_time_ms=t_action - 68, dwell_ms=68, seed=seed
        )

        channel_id = resolve_channel_id(enter_from)
        events: list[dict[str, Any]] = [
            {
                "event": "slide_slip",
                "params": {
                    **swipe_report.to_applog_touch_params(),
                    "page_type": enter_from,
                },
                "local_time_ms": swipe_report.end_time_ms,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            },
            {
                "event": "feed_show",
                "params": {"aweme_id": aweme_id, "page_type": enter_from, "channel_id": channel_id},
                "local_time_ms": t_show,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            },
            {
                "event": "video_play",
                "params": {"aweme_id": aweme_id, "enter_from": enter_from, "channel_id": channel_id},
                "local_time_ms": t_play,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            },
            {
                "event": "play_time",
                "params": {
                    "aweme_id": aweme_id,
                    "enter_from": enter_from,
                    "duration": round(watch_sec, 2),
                    "is_finish": 1 if watch_sec >= 12.0 else 0,
                },
                "local_time_ms": tap_report.start_time_ms,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            },
        ]
        if norm_act in ("like_comment", "reply_comment"):
            open_panel_ms = max(t_play + 120, tap_report.start_time_ms - 520)
            panel_tap = KinematicTouchSynthesizer.synthesize_tap(
                988.0, 1520.0, start_time_ms=open_panel_ms - 64, dwell_ms=64, seed=seed
            )
            events.append(
                {
                    "event": "click_comment",
                    "params": {
                        "aweme_id": aweme_id,
                        "enter_from": enter_from,
                        "channel_id": channel_id,
                        **panel_tap.to_applog_touch_params(),
                    },
                    "local_time_ms": open_panel_ms,
                    "event_index": self._next_idx(),
                    "session_id": self.session_id,
                }
            )
        events.append(
            {
                "event": click_event_name,
                "params": {
                    "aweme_id": aweme_id,
                    "enter_from": enter_from,
                    "channel_id": channel_id,
                    **tap_report.to_applog_touch_params(),
                    **({"sensor": sensor_snapshot} if sensor_snapshot else {}),
                },
                "local_time_ms": t_action,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            }
        )
        return {
            "action_type": action_type.lower(),
            "aweme_id": aweme_id,
            "enter_from": enter_from,
            "channel_id": channel_id,
            "watch_duration_sec": round(watch_sec, 3),
            "causal_timeline_ms": {
                "t_swipe_end": swipe_report.end_time_ms,
                "t_feed_show": t_show,
                "t_video_play": t_play,
                "t_tap_down": tap_report.start_time_ms,
                "t_action": t_action,
            },
            "swipe_kinematics": swipe_report,
            "tap_kinematics": tap_report,
            "events_v3": events,
        }

    def build_video_publish_chain(
        self,
        *,
        video_id: str,
        creation_id: str,
        duration_ms: int = 15000,
        cover_tsp: float = 0.0,
        privacy: int = 0,
        is_hash_tag: int = 1,
        hw_codec: str = "c2.qti.avc.encoder",
        device_score: float = 88.5,
        upload_elapsed_ms: int = 0,
        shoot_way: str = "upload",
    ) -> list[dict[str, Any]]:
        """Synthesize the 4 organic BDTracker editing & publish events preceding `/aweme/v1/create/aweme/`."""
        now_ms = int(time.time() * 1000)
        elapsed_ms = max(0, int(upload_elapsed_ms))
        total_span_ms = max(random.randint(3600, 5800), elapsed_ms + random.randint(2200, 3600))
        t_enter = now_ms - total_span_ms
        t_edit = t_enter + max(900, int(total_span_ms * 0.30))
        t_cover = t_edit + max(800, int(total_span_ms * 0.35))
        t_pub = min(now_ms, max(t_cover + random.randint(250, 900), now_ms - random.randint(90, 320)))
        return [
            {
                "event": "enter_video_edit_page",
                "params": {
                    "creation_id": creation_id,
                    "shoot_way": str(shoot_way or "upload"),
                    "content_type": "video",
                    "device_score": round(device_score, 1),
                },
                "local_time_ms": t_enter,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            },
            {
                "event": "video_edit",
                "params": {
                    "creation_id": creation_id,
                    "video_id": video_id,
                    "duration_ms": int(duration_ms),
                    "hw_codec": hw_codec,
                },
                "local_time_ms": t_edit,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            },
            {
                "event": "video_cover_select",
                "params": {
                    "creation_id": creation_id,
                    "video_id": video_id,
                    "cover_tsp": round(cover_tsp, 2),
                },
                "local_time_ms": t_cover,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            },
            {
                "event": "video_publish_click",
                "params": {
                    "creation_id": creation_id,
                    "video_id": video_id,
                    "privacy": int(privacy),
                    "has_tag": int(is_hash_tag),
                    "hw_codec": hw_codec,
                },
                "local_time_ms": t_pub,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            },
        ]

    def build_video_publish_finish_events(
        self,
        *,
        aweme_id: str,
        creation_id: str,
        video_id: str,
        duration_ms: int = 0,
        privacy: int = 0,
        shoot_way: str = "upload",
    ) -> list[dict[str, Any]]:
        """Synthesize Stage 6 post-publish AppLog events (`publish_finish` / `video_publish_finish`)."""
        now_ms = int(time.time() * 1000)
        eff_way = str(shoot_way or "upload")
        common = {
            "aweme_id": str(aweme_id or ""),
            "group_id": str(aweme_id or ""),
            "creation_id": str(creation_id or ""),
            "video_id": str(video_id or ""),
            "duration_ms": int(duration_ms),
            "is_success": 1,
            "privacy": int(privacy),
            "shoot_way": eff_way,
            "content_type": "video",
        }
        return [
            {
                "event": "publish_finish",
                "params": dict(common),
                "local_time_ms": max(0, now_ms - random.randint(80, 220)),
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            },
            {
                "event": "video_publish_finish",
                "params": dict(common),
                "local_time_ms": now_ms,
                "event_index": self._next_idx(),
                "session_id": self.session_id,
            },
        ]


# ============================================================================
# 7. 360-DEGREE ERROR TAXONOMIST & REPRODUCIBLE CURL SYNTHESIZER
# ============================================================================

class TikTokErrorCategory(str, enum.Enum):
    SUCCESS = "SUCCESS"
    AUTH_EXPIRED = "AUTH_EXPIRED"
    CHALLENGE_REQUIRED = "CHALLENGE_REQUIRED"
    RATE_LIMITED = "RATE_LIMITED"
    WAF_BLOCKED = "WAF_BLOCKED"
    INVALID_TARGET = "INVALID_TARGET"
    NETWORK_TIMEOUT = "NETWORK_TIMEOUT"
    SERVER_ERROR = "SERVER_ERROR"


@dataclass(frozen=True, slots=True)
class TikTokDiagnosticReport:
    is_success: bool
    category: TikTokErrorCategory
    code: int
    message: str
    log_id: str | None
    trace_id: str | None
    verify_url: str | None
    curl_command: str
    remediation_hint: str


class TikTokErrorTaxonomist:
    """Classifies ByteDance responses into actionable categories with cURL reproduction."""

    @staticmethod
    def build_curl_command(
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        proxy_url: str | None = None,
    ) -> str:
        parts = [f'curl -X {method.upper()} "{url}"']
        if proxy_url:
            parts.append(f'--proxy "{proxy_url}"')
        if headers:
            for k, v in headers.items():
                if k.lower() == "cookie":
                    parts.append('-H "Cookie: [REDACTED_FOR_SECURITY]"')
                else:
                    parts.append(f'-H "{k}: {v}"')
        if body:
            preview = body[:128].decode("utf-8", errors="ignore")
            parts.append(f"--data '{preview}'")
        return " \\\n  ".join(parts)

    @classmethod
    def classify(
        cls,
        status_code: int,
        headers: dict[str, str],
        json_data: dict[str, Any] | list[Any] | None,
        url: str,
        method: str = "GET",
        body: bytes | None = None,
        proxy_url: str | None = None,
        request_headers: dict[str, str] | None = None,
        error: str = "",
    ) -> TikTokDiagnosticReport:
        low_hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        log_id = low_hdrs.get("x-tt-logid") or low_hdrs.get("x-tt-log-id")
        trace_id = low_hdrs.get("x-tt-trace-id")
        curl_cmd = cls.build_curl_command(method, url, request_headers or headers, body, proxy_url)

        if error or status_code == 0:
            return TikTokDiagnosticReport(
                False, TikTokErrorCategory.NETWORK_TIMEOUT, status_code,
                error or "Network transport failure", log_id, trace_id, None, curl_cmd,
                "Check proxy reachability or rotate proxy.",
            )
        if status_code == 429:
            return TikTokDiagnosticReport(
                False, TikTokErrorCategory.RATE_LIMITED, 429,
                "HTTP 429 Too Many Requests", log_id, trace_id, None, curl_cmd,
                "Apply exponential backoff with full jitter.",
            )
        if status_code == 403:
            tt_block = low_hdrs.get("tt_block", "")
            return TikTokDiagnosticReport(
                False, TikTokErrorCategory.WAF_BLOCKED, 403,
                f"HTTP 403 Forbidden (tt_block={tt_block or 'unknown'})", log_id, trace_id, None, curl_cmd,
                "Failover to alternate regional cluster via WafCircuitBreaker.",
            )

        data = json_data if isinstance(json_data, dict) else {}
        inner = data.get("data") if isinstance(data.get("data"), dict) else {}
        st_code = int(inner.get("error_code") or data.get("error_code") or data.get("status_code") or 0)
        msg = str(inner.get("description") or data.get("status_msg") or data.get("message") or "OK")

        vc = data.get("verify_center") or inner.get("verify_center")
        if status_code == 428 or st_code in (1101, 1102, 1103, 1104, 1105, 1107) or vc or data.get("verify_type"):
            vid = vc.get("verify_id", "") if isinstance(vc, dict) else ""
            v_url = f"{HOST_VERIFY_WEBVIEW}/?verify_id={vid}&aid=1233" if vid else HOST_VERIFY_WEBVIEW
            return TikTokDiagnosticReport(
                False, TikTokErrorCategory.CHALLENGE_REQUIRED, st_code or status_code,
                f"BDTuring challenge required ({msg})", log_id, trace_id, v_url, curl_cmd,
                "Hand off verify_url to human operator and inject x-vc-bdturing-verify-ticket on retry.",
            )

        if st_code in (1001, 1003, 1004, 2003) or "session expired" in msg.lower() or "login again" in msg.lower():
            return TikTokDiagnosticReport(
                False, TikTokErrorCategory.AUTH_EXPIRED, st_code,
                msg, log_id, trace_id, None, curl_cmd,
                "Run passport_token_beat to renew X-Tt-Token or re-authenticate.",
            )

        if st_code != 0 or not (200 <= status_code < 300):
            return TikTokDiagnosticReport(
                False, TikTokErrorCategory.SERVER_ERROR, st_code or status_code,
                msg, log_id, trace_id, None, curl_cmd,
                "Inspect status_code and x-tt-logid for server-side error details.",
            )

        return TikTokDiagnosticReport(
            True, TikTokErrorCategory.SUCCESS, 0,
            "OK", log_id, trace_id, None, curl_cmd,
            "Request succeeded.",
        )


# ============================================================================
# 8. NATIVE VIDEO UPLOAD & 28-FIELD PUBLICATION ENGINE (libbdvideouploader.so & AWSV4Auth.java)
# ============================================================================

class VideoPrivacy(int, enum.Enum):
    """TikTok video visibility settings (`classes10.dex`)."""

    PUBLIC = 0
    PRIVATE = 1
    FRIENDS = 2


@dataclass(frozen=True, slots=True)
class UploadAuthKeyResponse:
    """Security Token Service (STS2) credentials parsed from `/aweme/v1/upload/authkey/`."""

    access_key_id: str
    secret_access_key: str
    session_token: str
    upload_hosts: list[str]
    tos_key: str
    upload_id: str = ""
    space_name: str = "musical.ly"
    region: str = "us-east-1"
    slice_size: int = 524288
    server_slice_size: int = 0


@dataclass(frozen=True, slots=True)
class VideoSliceChunk:
    """A sliced binary video chunk with IEEE 802.3 8-character hex CRC32 checksum (`_checkCRCMatch`)."""

    part_number: int
    offset: int
    data: bytes
    crc32_hex: str


@dataclass(frozen=True, slots=True)
class ExtendedPublishVideoSpec:
    """Full 28-parameter video publication specification matching `classes10.dex` `/aweme/v1/create/aweme/`."""

    video_id: str
    caption: str = ""
    video_cover_uri: str = ""
    cover_tsp: float = 0.0
    privacy: VideoPrivacy = VideoPrivacy.PUBLIC
    allow_comment: bool = True
    allow_duet: bool = True
    allow_stitch: bool = True
    allow_react: bool = True
    shoot_way: str = "upload"
    creation_id: str = ""
    from_group_id: str = ""
    music_id: str = ""
    is_original_sound: bool = True
    aigc_label_type: int = 0
    c2pa_manifest: str = ""
    source_type: str = "1"
    anchors: list[dict[str, Any]] = field(default_factory=list)
    video_width: int = 1080
    video_height: int = 1920
    video_bitrate: int = 4500000
    video_fps: int = 30
    video_duration_ms: int = 62000  # >=60s for Creator Rewards Program qualification!
    video_codec: str = ""
    audio_codec: str = "c2.android.aac.encoder"
    is_hash_tag: int = 1
    new_post_flow: str = "1"
    post_mode: str = "0"
    upload_dur_sec: float = 0.0
    selected_asr_lang: str = "en"
    audio_bitrate: int = 0
    is_hdr: bool = False
    audio_duration_ms: int = 0
    video_edit_list_count: int = 1
    audio_edit_list_count: int = 1
    bitrate_is_stream: bool = False


class TikTokVideoUploadEngine:
    """Orchestrates the 5-Phase ByteDance VOD & TOS Multipart Video Upload Pipeline
    (`libbdvideouploader.so` + `AWSV4Auth.java` + `classes10.dex` `/aweme/v1/create/aweme/`).
    """

    def __init__(self, aid: int = 1233) -> None:
        self.aid = aid

    @staticmethod
    def calculate_slice_crc32(chunk_data: bytes) -> str:
        """Compute IEEE 802.3 8-character lowercase hex CRC32 digest matching `_checkCRCMatch`."""
        return f"{(zlib.crc32(chunk_data) & 0xFFFFFFFF):08x}"

    @classmethod
    def slice_video_bytes(cls, video_bytes: bytes, slice_size: int = 524288) -> list[VideoSliceChunk]:
        """Split binary video payload into 512 KiB chunks with precalculated IEEE 802.3 CRC32."""
        step = max(4096, int(slice_size or 524288))
        if not video_bytes:
            video_bytes = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
        chunks: list[VideoSliceChunk] = []
        for idx, offset in enumerate(range(0, len(video_bytes), step), start=1):
            part = video_bytes[offset : offset + step]
            chunks.append(
                VideoSliceChunk(
                    part_number=idx,
                    offset=offset,
                    data=part,
                    crc32_hex=cls.calculate_slice_crc32(part),
                )
            )
        return chunks

    @staticmethod
    def sign_aws4_auth(
        *,
        access_key_id: str,
        secret_access_key: str,
        region: str,
        date_iso: str,
        date_short: str,
        signed_headers: str,
        canonical_req: str,
        service: str = "tos",
    ) -> str:
        """Compute AWS4 Authorization header matching decompiled `AWSV4Auth.java`."""
        from .remote_mobile_signer import REMOTE_MOBILE_SIGNER, is_cloud_mobile_signing_enabled, is_remote_sign_only

        if is_cloud_mobile_signing_enabled():
            res = REMOTE_MOBILE_SIGNER.sign_upload(
                {
                    "kind": "aws4",
                    "access_key_id": access_key_id,
                    "secret_access_key": secret_access_key,
                    "region": region,
                    "date_iso": date_iso,
                    "date_short": date_short,
                    "signed_headers": signed_headers,
                    "canonical_req": canonical_req,
                    "service": service,
                }
            )
            return str(res["authorization"])
        if is_remote_sign_only():
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.")
        try:
            from ._local_crypto_fallback import local_sign_aws4_auth
        except ImportError as exc:
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.") from exc
        return local_sign_aws4_auth(
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            region=region,
            date_iso=date_iso,
            date_short=date_short,
            signed_headers=signed_headers,
            canonical_req=canonical_req,
            service=service,
        )

    @staticmethod
    def sign_tos4_chunk_auth(
        *,
        access_key_id: str,
        secret_access_key: str,
        session_token: str,
        region: str,
        host: str,
        path: str,
        query_string: str,
        chunk_data: bytes,
        date_iso: str = "20261126T000000Z",
        method: str = "PUT",
        storage_class: str = "STANDARD",
    ) -> dict[str, str]:
        """Compute ByteDance TOS4 chunk signature matching `TikTokTosSigner`."""
        payload_sha256 = hashlib.sha256(chunk_data or b"").hexdigest()
        from .remote_mobile_signer import REMOTE_MOBILE_SIGNER, is_cloud_mobile_signing_enabled, is_remote_sign_only

        if is_cloud_mobile_signing_enabled():
            res = REMOTE_MOBILE_SIGNER.sign_upload(
                {
                    "kind": "tos4",
                    "access_key_id": access_key_id,
                    "secret_access_key": secret_access_key,
                    "session_token": session_token,
                    "region": region,
                    "host": host,
                    "path": path,
                    "query_string": query_string,
                    "payload_sha256": payload_sha256,
                    "date_iso": date_iso,
                    "method": method,
                    "storage_class": storage_class,
                }
            )
            hdrs = res.get("headers") or {}
            return {str(k): str(v) for k, v in hdrs.items()}
        if is_remote_sign_only():
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.")
        try:
            from ._local_crypto_fallback import local_sign_tos4_chunk_auth
        except ImportError as exc:
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.") from exc
        return local_sign_tos4_chunk_auth(
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            session_token=session_token,
            region=region,
            host=host,
            path=path,
            query_string=query_string,
            payload_sha256=payload_sha256,
            date_iso=date_iso,
            method=method,
            storage_class=storage_class,
        )

    @staticmethod
    def sign_bd_hmac_sha256_v3(
        *,
        app_key: str,
        secret_key: str,
        expired_ts: int,
        user_id: str = "0",
        region: str = "GB",
        psm: str = "tiktok.post.api",
    ) -> str:
        """Synthesize BD HMAC v3 authorization (`video_config.authorization` / `img_config.authorization`)."""
        from .remote_mobile_signer import REMOTE_MOBILE_SIGNER, is_cloud_mobile_signing_enabled, is_remote_sign_only

        if is_cloud_mobile_signing_enabled():
            res = REMOTE_MOBILE_SIGNER.sign_upload(
                {
                    "kind": "bd_hmac_v3",
                    "app_key": app_key,
                    "secret_key": secret_key,
                    "expired_ts": int(expired_ts),
                    "user_id": user_id,
                    "region": region,
                    "psm": psm,
                }
            )
            return str(res["authorization"])
        if is_remote_sign_only():
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.")
        try:
            from ._local_crypto_fallback import local_sign_bd_hmac_sha256_v3
        except ImportError as exc:
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.") from exc
        return local_sign_bd_hmac_sha256_v3(
            app_key=app_key,
            secret_key=secret_key,
            expired_ts=expired_ts,
            user_id=user_id,
            region=region,
            psm=psm,
        )

    @staticmethod
    def sign_bd_hmac_sha1_v1(
        *,
        app_key: str,
        secret_key: str,
        expired_ts: int,
    ) -> str:
        """Synthesize BD HMAC v1 authorization (`vframe_config`, `aiCutAuthorization`, `captionAuthorization`)."""
        from .remote_mobile_signer import REMOTE_MOBILE_SIGNER, is_cloud_mobile_signing_enabled, is_remote_sign_only

        if is_cloud_mobile_signing_enabled():
            res = REMOTE_MOBILE_SIGNER.sign_upload(
                {
                    "kind": "bd_hmac_v1",
                    "app_key": app_key,
                    "secret_key": secret_key,
                    "expired_ts": int(expired_ts),
                }
            )
            return str(res["authorization"])
        if is_remote_sign_only():
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.")
        try:
            from ._local_crypto_fallback import local_sign_bd_hmac_sha1_v1
        except ImportError as exc:
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.") from exc
        return local_sign_bd_hmac_sha1_v1(
            app_key=app_key,
            secret_key=secret_key,
            expired_ts=expired_ts,
        )

    @staticmethod
    def _order_upload_hosts(
        cfg: dict[str, Any],
        *,
        upload_region: str,
        default_hosts: list[str],
    ) -> list[str]:
        f_host = str(cfg.get("fileHostName") or "").strip()
        v_host = str(cfg.get("videoHostName") or cfg.get("imageHostName") or cfg.get("serviceHostName") or "").strip()
        up_reg = str(upload_region or "").upper()
        is_eu_region = (
            up_reg
            in (
                "GB", "UK", "FR", "DE", "ES", "IT", "NL", "PL", "IE", "SE",
                "PT", "BE", "AT", "CH", "CZ", "RO", "GR", "DK", "FI", "NO",
                "HU", "BG", "HR", "SK", "SI", "LT", "LV", "EE", "LU", "MT",
                "CY", "IS", "LI", "EU", "NO1A", "EU-TTP", "EU-TTP2",
            )
            or up_reg.startswith("EU-")
            or "NO1A" in up_reg
        )
        hosts: list[str] = []
        if is_eu_region and f_host and f_host.startswith("api") and ("no1a" in f_host or ".eu" in f_host):
            hosts.append(f_host)
            if v_host and v_host not in hosts:
                hosts.append(v_host)
        else:
            if v_host:
                hosts.append(v_host)
            if f_host and f_host not in hosts:
                hosts.append(f_host)
        raw_hosts = cfg.get("upload_hosts")
        if isinstance(raw_hosts, list):
            for h in raw_hosts:
                hs = str(h or "").strip()
                if hs and hs not in hosts:
                    hosts.append(hs)
        return hosts or list(default_hosts)

    @staticmethod
    def parse_authkey_response(response: dict[str, Any]) -> UploadAuthKeyResponse:
        """Parse STS2 credentials from Mobile `/aweme/v1/upload/authkey/` (`video_config`)
        or Studio Web `/api/v1/video/upload/auth/` (`video_token_v5` where ByteDance spells
        the secret key `secret_acess_key`)."""
        import uuid

        if not isinstance(response, dict):
            response = {}
        if "video_config" in response and isinstance(response.get("video_config"), dict):
            v_cfg = response.get("video_config") or {}
            a2 = v_cfg.get("authorization2") or {}
            upload_region = str(v_cfg.get("uploadRegion") or response.get("store_region") or "ap-singapore-1")
            hosts = TikTokVideoUploadEngine._order_upload_hosts(
                v_cfg,
                upload_region=upload_region,
                default_hosts=["tos-d-alisg16-up.tiktokcdn.com"],
            )
            secret = a2.get("secret_access_key") or a2.get("secret_acess_key") or "SKTP_DEFAULT_STS2"
            raw_slice = int(v_cfg.get("sliceSize") or v_cfg.get("slice_size") or 0)
            return UploadAuthKeyResponse(
                access_key_id=str(a2.get("access_key_id") or "AKTP_DEFAULT_STS2"),
                secret_access_key=str(secret),
                session_token=str(a2.get("session_token") or "STTP_DEFAULT_TOKEN"),
                upload_hosts=hosts,
                tos_key=str(v_cfg.get("tos_key") or f"v09044_{uuid.uuid4().hex}"),
                upload_id=str(v_cfg.get("upload_id") or uuid.uuid4().hex),
                space_name=str(a2.get("space_name") or "musical.ly"),
                region=upload_region,
                slice_size=raw_slice or 524288,
                server_slice_size=raw_slice,
            )
        if "video_token_v5" in response and isinstance(response.get("video_token_v5"), dict):
            v5 = response.get("video_token_v5") or {}
            store_reg = str(response.get("store_region") or v5.get("store_region") or "us-east-1")
            default_vod_host = (
                "api16-core-no1a.tiktokv.eu"
                if store_reg.upper() in ("FR", "IE", "DE", "GB", "ES", "IT", "NL", "PL", "NO1A", "EU")
                else "api16-normal-c-useast1a.tiktokv.com"
            )
            raw_hosts = v5.get("upload_hosts") or v5.get("fileHostName") or default_vod_host
            hosts_v5 = [str(h) for h in raw_hosts] if isinstance(raw_hosts, list) else [str(raw_hosts)]
            secret_v5 = v5.get("secret_acess_key") or v5.get("secret_access_key") or "SKTP_DEFAULT_STS2"
            raw_slice = int(v5.get("slice_size") or v5.get("sliceSize") or 0)
            return UploadAuthKeyResponse(
                access_key_id=str(v5.get("access_key_id") or "AKTP_DEFAULT_STS2"),
                secret_access_key=str(secret_v5),
                session_token=str(v5.get("session_token") or "STTP_DEFAULT_TOKEN"),
                upload_hosts=hosts_v5,
                tos_key=str(v5.get("tos_key") or f"v09044_{uuid.uuid4().hex}"),
                upload_id=str(v5.get("upload_id") or uuid.uuid4().hex),
                space_name=str(v5.get("space_name") or "tiktok"),
                region=store_reg,
                slice_size=raw_slice or 524288,
                server_slice_size=raw_slice,
            )
        data = response.get("data", response) if isinstance(response, dict) else {}
        if not isinstance(data, dict):
            data = {}
        hosts = data.get("upload_hosts") or ["tos-va.byteoversea.com"]
        secret_data = data.get("secret_access_key") or data.get("secret_acess_key") or "SKTP_DEFAULT_STS2"
        raw_slice = int(data.get("slice_size") or data.get("sliceSize") or 0)
        return UploadAuthKeyResponse(
            access_key_id=str(data.get("access_key_id") or "AKTP_DEFAULT_STS2"),
            secret_access_key=str(secret_data),
            session_token=str(data.get("session_token") or "STTP_DEFAULT_TOKEN"),
            upload_hosts=list(hosts) if isinstance(hosts, list) else [str(hosts)],
            tos_key=str(data.get("tos_key") or f"v09044_{uuid.uuid4().hex}"),
            upload_id=str(data.get("upload_id") or uuid.uuid4().hex),
            space_name=str(data.get("space_name") or "musical.ly"),
            region=str(data.get("region") or data.get("store_region") or "us-east-1"),
            slice_size=raw_slice or 524288,
            server_slice_size=raw_slice,
        )

    @staticmethod
    def parse_image_authkey_response(response: dict[str, Any]) -> UploadAuthKeyResponse | None:
        """Parse optional `img_config` / `image_config` STS2 credentials from `/aweme/v1/upload/authkey/`."""
        if not isinstance(response, dict):
            return None
        img_cfg = response.get("img_config") if isinstance(response.get("img_config"), dict) else (
            response.get("image_config") if isinstance(response.get("image_config"), dict) else None
        )
        if not img_cfg:
            return None
        a2 = img_cfg.get("authorization2") if isinstance(img_cfg.get("authorization2"), dict) else img_cfg
        ak = str(a2.get("access_key_id") or "").strip()
        sk = str(a2.get("secret_access_key") or a2.get("secret_acess_key") or "").strip()
        st = str(a2.get("session_token") or "").strip()
        if not (ak and sk and st):
            return None
        upload_region = str(img_cfg.get("uploadRegion") or response.get("store_region") or "ap-singapore-1")
        hosts = TikTokVideoUploadEngine._order_upload_hosts(
            img_cfg,
            upload_region=upload_region,
            default_hosts=["api-va.tiktokv.com"],
        )
        return UploadAuthKeyResponse(
            access_key_id=ak,
            secret_access_key=sk,
            session_token=st,
            upload_hosts=hosts,
            tos_key="",
            upload_id="",
            space_name=str(a2.get("space_name") or img_cfg.get("space_name") or "musical.ly"),
            region=upload_region,
            slice_size=524288,
            server_slice_size=0,
        )

    @staticmethod
    def _parse_vod_sdk_param_block(raw_sdk: Any) -> dict[str, Any]:
        if isinstance(raw_sdk, dict):
            return dict(raw_sdk)
        if isinstance(raw_sdk, str) and raw_sdk.strip():
            try:
                parsed_sdk = json.loads(raw_sdk)
                if isinstance(parsed_sdk, dict):
                    return parsed_sdk
            except Exception:
                return {}
        return {}

    @staticmethod
    def _extract_vod_upload_node(
        node: dict[str, Any],
        *,
        fallback_vid: str = "",
        adv_opt: dict[str, Any] | None = None,
    ) -> dict[str, str]:
        store_infos = node.get("StoreInfos") if isinstance(node.get("StoreInfos"), list) else []
        store0 = store_infos[0] if (store_infos and isinstance(store_infos[0], dict)) else {}
        node_cfg = node.get("NodeConfig") if isinstance(node.get("NodeConfig"), dict) else {}
        adv = adv_opt if isinstance(adv_opt, dict) else {}
        raw_mode = str(node_cfg.get("UploadMode") or adv.get("UploadMode") or "").strip().lower()
        return {
            "vid": str(node.get("Vid") or fallback_vid or ""),
            "upload_host": str(node.get("UploadHost") or ""),
            "session_key": str(node.get("SessionKey") or ""),
            "store_uri": str(store0.get("StoreUri") or ""),
            "auth": str(store0.get("Auth") or ""),
            "upload_id": str(store0.get("UploadID") or ""),
            "upload_mode": raw_mode,
        }

    @staticmethod
    def parse_apply_upload_inner_response(response: dict[str, Any]) -> dict[str, Any]:
        """Parse ByteDance VOD `ApplyUploadInner` JSON response (`Result.InnerUploadAddress.UploadNodes`
        & `Result.SDKParam`) into normalized primary TCP node, `upload_mode`, `sdk_param`, and `fallback_tcp_nodes`."""
        empty: dict[str, Any] = {
            "vid": "",
            "upload_host": "",
            "session_key": "",
            "store_uri": "",
            "auth": "",
            "upload_id": "",
            "upload_mode": "",
            "sdk_param": {},
            "fallback_tcp_nodes": [],
        }
        if not isinstance(response, dict):
            return empty
        result = response.get("Result") if isinstance(response.get("Result"), dict) else response
        addr = (
            result.get("InnerUploadAddress")
            if isinstance(result.get("InnerUploadAddress"), dict)
            else (result.get("UploadAddress") if isinstance(result.get("UploadAddress"), dict) else {})
        )
        raw_nodes = addr.get("UploadNodes") if isinstance(addr.get("UploadNodes"), list) else []
        adv_opt = addr.get("AdvanceOption") if isinstance(addr.get("AdvanceOption"), dict) else {}
        fallback_vid = str(result.get("Vid") or "")

        def _is_quic_node(candidate: dict[str, Any]) -> bool:
            proto = str(candidate.get("Protocol") or "").strip().lower()
            host = str(candidate.get("UploadHost") or "").strip().lower()
            return "quic" in proto or proto in ("h3", "http3") or host.startswith("tos-quic-") or "-quic-" in host

        def _is_edge_drts_node(candidate: dict[str, Any]) -> bool:
            infos = candidate.get("StoreInfos")
            if isinstance(infos, list) and infos and isinstance(infos[0], dict):
                uri = str(infos[0].get("StoreUri") or "").strip().lower()
                return uri.startswith("drts-") or "-edge/" in uri
            return False

        non_quic_nodes = [
            n for n in raw_nodes if isinstance(n, dict) and not _is_quic_node(n)
        ]
        non_quic_nodes.sort(key=lambda n: 1 if _is_edge_drts_node(n) else 0)
        tcp_nodes = non_quic_nodes if non_quic_nodes else [n for n in raw_nodes if isinstance(n, dict)]
        node = tcp_nodes[0] if tcp_nodes else {}
        primary = TikTokVideoUploadEngine._extract_vod_upload_node(node, fallback_vid=fallback_vid, adv_opt=adv_opt)
        node_cfg = node.get("NodeConfig") if isinstance(node.get("NodeConfig"), dict) else {}

        fallback_tcp_nodes: list[dict[str, str]] = []
        for cand_node in tcp_nodes[1:]:
            extracted = TikTokVideoUploadEngine._extract_vod_upload_node(
                cand_node,
                fallback_vid=primary["vid"] or fallback_vid,
                adv_opt=adv_opt,
            )
            if (
                extracted["upload_host"]
                and extracted["store_uri"]
                and extracted["auth"]
                and extracted["session_key"]
            ):
                fallback_tcp_nodes.append(extracted)

        result_sdk = TikTokVideoUploadEngine._parse_vod_sdk_param_block(
            result.get("SDKParam") if "SDKParam" in result else result.get("SdkParam")
        )
        addr_sdk = TikTokVideoUploadEngine._parse_vod_sdk_param_block(
            addr.get("SDKParam") if "SDKParam" in addr else addr.get("SdkParam")
        )
        node_sdk = TikTokVideoUploadEngine._parse_vod_sdk_param_block(
            node.get("SDKParam") if "SDKParam" in node else node.get("SdkParam")
        )

        sdk_norm: dict[str, Any] = {}
        key_aliases = (
            ("merge_request", ("merge_request", "MergeRequest", "mergeRequest")),
            ("encryption_mode", ("encryption_mode", "EncryptionMode", "encryptionMode")),
            ("enable_omit_initupload", ("enable_omit_initupload", "EnableOmitInitupload", "enableOmitInitupload")),
            ("cover_time", ("cover_time", "CoverTime", "coverTime")),
            ("dynamic_slice_mode", ("dynamic_slice_mode", "DynamicSliceMode", "dynamicSliceMode")),
            ("low_slice_size", ("low_slice_size", "LowSliceSize", "lowSliceSize")),
            ("normal_slice_size", ("normal_slice_size", "NormalSliceSize", "normalSliceSize")),
            ("high_slice_size", ("high_slice_size", "HighSliceSize", "highSliceSize")),
            (
                "low_normal_network_threshold",
                ("low_normal_network_threshold", "LowNormalNetworkThreshold", "lowNormalNetworkThreshold"),
            ),
            (
                "normal_high_network_threshold",
                ("normal_high_network_threshold", "NormalHighNetworkThreshold", "normalHighNetworkThreshold"),
            ),
            ("slice_size_up_threshold", ("slice_size_up_threshold", "SliceSizeUpThreshold", "sliceSizeUpThreshold")),
            ("slice_size_down_threshold", ("slice_size_down_threshold", "SliceSizeDownThreshold", "sliceSizeDownThreshold")),
            ("slice_timeout", ("slice_timeout", "SliceTimeout", "sliceTimeout")),
            ("slice_retry_count", ("slice_retry_count", "SliceRetryCount", "sliceRetryCount")),
            ("max_socket_parallelism", ("max_socket_parallelism", "MaxSocketParallelism", "maxSocketParallelism")),
            ("socket_number", ("socket_number", "SocketNumber", "socketNumber")),
        )
        for src in (result_sdk, addr_sdk, adv_opt, node_cfg, node_sdk):
            if not isinstance(src, dict):
                continue
            for norm_k, aliases in key_aliases:
                for alias in aliases:
                    if alias in src and src[alias] is not None:
                        sdk_norm[norm_k] = src[alias]
                        break

        return {
            **primary,
            "sdk_param": sdk_norm,
            "fallback_tcp_nodes": fallback_tcp_nodes,
        }

    @staticmethod
    def parse_commit_upload_inner_response(
        response: dict[str, Any],
        *,
        fallback_vid: str = "",
    ) -> dict[str, Any]:
        """Parse ByteDance VOD `CommitUploadInner` JSON response (`Result.Results[0]`)
        into confirmed `video_id` (`Vid`), `video_cover_uri`, and `video_meta`."""
        if not isinstance(response, dict):
            return {"video_id": fallback_vid, "video_cover_uri": "", "video_meta": {}}
        result = response.get("Result") if isinstance(response.get("Result"), dict) else response
        results_list = result.get("Results") if isinstance(result.get("Results"), list) else []
        res0 = results_list[0] if (results_list and isinstance(results_list[0], dict)) else {}
        v_meta = res0.get("VideoMeta") if isinstance(res0.get("VideoMeta"), dict) else {}
        vid = str(res0.get("Vid") or result.get("Vid") or response.get("Vid") or fallback_vid)
        cover_uri = str(
            v_meta.get("PosterUri")
            or v_meta.get("CoverUri")
            or res0.get("PosterUri")
            or res0.get("CoverUri")
            or result.get("PosterUri")
            or ""
        )
        return {
            "video_id": vid,
            "video_cover_uri": cover_uri,
            "video_meta": dict(v_meta),
        }

    def build_vod_top_v1_request(
        self,
        *,
        method: str,
        action: str,
        auth: UploadAuthKeyResponse,
        extra_params: dict[str, str] | None = None,
        body: bytes = b"",
        host: str = "api16-normal-c-alisg.tiktokv.com",
        date_iso: str = "20261126T000000Z",
    ) -> dict[str, Any]:
        """Build & sign ByteDance VOD OpenAPI request (`/top/v1?Action=ApplyUploadInner` or `CommitUploadInner`)."""
        import urllib.parse

        date_short = date_iso[:8]
        is_web_space = str(auth.space_name or "").strip().lower() == "tiktok"
        qp = {
            "Action": action,
            "Version": "2020-11-19",
            "aid": "1988" if is_web_space else str(self.aid),
            "device_platform": "web" if is_web_space else "android",
        }
        if extra_params:
            qp.update(extra_params)
        sorted_qs = urllib.parse.urlencode(sorted(qp.items()))
        payload_hash = hashlib.sha256(body).hexdigest()
        canon_req = (
            f"{method.upper()}\n/top/v1\n{sorted_qs}\n"
            f"host:{host}\nx-amz-date:{date_iso}\nx-amz-security-token:{auth.session_token}\n\n"
            f"host;x-amz-date;x-amz-security-token\n{payload_hash}"
        )
        auth_hdr = self.sign_aws4_auth(
            access_key_id=auth.access_key_id,
            secret_access_key=auth.secret_access_key,
            region=auth.region or "us-east-1",
            date_iso=date_iso,
            date_short=date_short,
            signed_headers="host;x-amz-date;x-amz-security-token",
            canonical_req=canon_req,
            service="vod",
        )
        headers = {
            "Host": host,
            "Authorization": auth_hdr,
            "X-Amz-Date": date_iso,
            "X-Amz-Security-Token": auth.session_token,
        }
        if method.upper() == "POST":
            headers["Content-Type"] = "application/json; charset=utf-8"
        return {
            "method": method.upper(),
            "url": f"https://{host}/top/v1?{sorted_qs}",
            "headers": headers,
            "body": body,
        }

    def build_tos_init_request(
        self,
        auth: UploadAuthKeyResponse,
        *,
        date_iso: str = "20261126T000000Z",
    ) -> dict[str, Any]:
        """Phase 3a: Construct TOS initiate multipart upload request (`?uploadmode=part&phase=init`)."""
        upload_host = auth.upload_hosts[0]
        date_short = date_iso[:8]
        canon_req = (
            f"POST\n/upload/v1/{auth.tos_key}\nphase=init&uploadmode=part\n"
            f"host:{upload_host}\nx-amz-date:{date_iso}\n\nhost;x-amz-date\nUNSIGNED-PAYLOAD"
        )
        auth_hdr = self.sign_aws4_auth(
            access_key_id=auth.access_key_id,
            secret_access_key=auth.secret_access_key,
            region=auth.region,
            date_iso=date_iso,
            date_short=date_short,
            signed_headers="host;x-amz-date",
            canonical_req=canon_req,
            service="tos",
        )
        return {
            "method": "POST",
            "url": f"https://{upload_host}/upload/v1/{auth.tos_key}?uploadmode=part&phase=init",
            "headers": {
                "Host": upload_host,
                "Authorization": auth_hdr,
                "X-Amz-Security-Token": auth.session_token,
                "x-amz-date": date_iso,
            },
            "body": b"",
        }

    def build_tos_slice_transfer_request(
        self,
        auth: UploadAuthKeyResponse,
        slice_chunk: VideoSliceChunk,
        *,
        upload_id: str = "",
        date_iso: str = "20261126T000000Z",
    ) -> dict[str, Any]:
        """Phase 3b: Construct TOS slice chunk transfer request (`?phase=transfer&crc32=...`)."""
        upload_host = auth.upload_hosts[0]
        eff_uid = upload_id or auth.upload_id or "uid_default"
        date_short = date_iso[:8]
        qs = (
            f"uploadid={eff_uid}&part_number={slice_chunk.part_number}"
            f"&phase=transfer&part_offset={slice_chunk.offset}"
        )
        canon_req = (
            f"POST\n/upload/v1/{auth.tos_key}\n{qs}\n"
            f"host:{upload_host}\nx-amz-date:{date_iso}\nx-upload-content-crc32:{slice_chunk.crc32_hex}\n\n"
            f"host;x-amz-date;x-upload-content-crc32\nUNSIGNED-PAYLOAD"
        )
        auth_hdr = self.sign_aws4_auth(
            access_key_id=auth.access_key_id,
            secret_access_key=auth.secret_access_key,
            region=auth.region,
            date_iso=date_iso,
            date_short=date_short,
            signed_headers="host;x-amz-date;x-upload-content-crc32",
            canonical_req=canon_req,
            service="tos",
        )
        return {
            "method": "POST",
            "url": f"https://{upload_host}/upload/v1/{auth.tos_key}?{qs}",
            "headers": {
                "Host": upload_host,
                "Authorization": auth_hdr,
                "X-Amz-Security-Token": auth.session_token,
                "x-amz-date": date_iso,
                "X-Upload-Content-CRC32": slice_chunk.crc32_hex,
                "Content-Type": "application/octet-stream",
            },
            "body": slice_chunk.data,
        }

    def build_tos_finish_request(
        self,
        auth: UploadAuthKeyResponse,
        parts: list[VideoSliceChunk],
        *,
        upload_id: str = "",
        date_iso: str = "20261126T000000Z",
    ) -> dict[str, Any]:
        """Phase 3c: Construct TOS finish multipart upload request (`?uploadmode=part&phase=finish`)."""
        upload_host = auth.upload_hosts[0]
        eff_uid = upload_id or auth.upload_id or "uid_default"
        date_short = date_iso[:8]
        qs = f"uploadmode=part&phase=finish&uploadid={eff_uid}"
        body_dict = {"parts": [{"part_number": p.part_number, "crc32": p.crc32_hex} for p in parts]}
        body_bytes = json.dumps(body_dict, separators=(",", ":")).encode("utf-8")
        canon_req = (
            f"POST\n/upload/v1/{auth.tos_key}\n{qs}\n"
            f"host:{upload_host}\nx-amz-date:{date_iso}\n\nhost;x-amz-date\nUNSIGNED-PAYLOAD"
        )
        auth_hdr = self.sign_aws4_auth(
            access_key_id=auth.access_key_id,
            secret_access_key=auth.secret_access_key,
            region=auth.region,
            date_iso=date_iso,
            date_short=date_short,
            signed_headers="host;x-amz-date",
            canonical_req=canon_req,
            service="tos",
        )
        return {
            "method": "POST",
            "url": f"https://{upload_host}/upload/v1/{auth.tos_key}?{qs}",
            "headers": {
                "Host": upload_host,
                "Authorization": auth_hdr,
                "X-Amz-Security-Token": auth.session_token,
                "x-amz-date": date_iso,
                "Content-Type": "application/json; charset=utf-8",
            },
            "body": body_bytes,
        }

    @staticmethod
    def _sanitize_unicode_text(text: str) -> str:
        if not text:
            return ""
        return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")

    @staticmethod
    def _is_hashtag_start_char(ch: str) -> bool:
        import unicodedata

        return ch == "_" or unicodedata.category(ch)[0] in ("L", "N")

    @staticmethod
    def _is_hashtag_token_char(ch: str) -> bool:
        import unicodedata

        return ch in ("_", "\u200c") or unicodedata.category(ch)[0] in ("L", "N", "M")

    @classmethod
    def _iter_hashtag_spans(cls, text: str) -> list[tuple[int, int, str, str]]:
        out: list[tuple[int, int, str, str]] = []
        n = len(text)
        i = 0
        while i < n:
            if text[i] == "#":
                prev_blocks = i > 0 and (text[i - 1] == "/" or cls._is_hashtag_token_char(text[i - 1]))
                if not prev_blocks and i + 1 < n and cls._is_hashtag_start_char(text[i + 1]):
                    j = i + 2
                    while j < n and cls._is_hashtag_token_char(text[j]):
                        j += 1
                    out.append((i, j, text[i + 1 : j], text[i:j]))
                    i = j
                    continue
            i += 1
        return out

    @staticmethod
    def _utf16_offset(text: str, idx: int) -> int:
        clean = TikTokVideoUploadEngine._sanitize_unicode_text(text[:idx])
        return len(clean.encode("utf-16-le")) // 2

    @classmethod
    def build_caption_markup_and_text_extra(cls, caption: str) -> tuple[str, list[dict[str, Any]]]:
        """Build TikTok v40 Android `<h id="N">#tag</h>` `markup_text` and rich `text_extra` spans."""
        if not caption:
            return "", []
        caption = cls._sanitize_unicode_text(caption)
        matches: list[tuple[int, int, int, str, str]] = [
            (start, end, 1, name, raw_tok) for start, end, name, raw_tok in cls._iter_hashtag_spans(caption)
        ]
        for m in re.finditer(r"(?<![\w.])@([\w.]+)", caption):
            matches.append((m.start(), m.end(), 0, m.group(1), m.group(0)))
        matches.sort(key=lambda item: item[0])

        spans: list[dict[str, Any]] = []
        markup_parts: list[str] = []
        cursor = 0
        tag_seq = 0
        for start, end, kind, name, raw_tok in matches:
            if start < cursor:
                continue
            markup_parts.append(caption[cursor:start])
            span: dict[str, Any] = {
                "start": cls._utf16_offset(caption, start),
                "end": cls._utf16_offset(caption, end),
                "type": kind,
                "sub_type": 0,
                "line_idx": 0,
                "isDuet": False,
                "is_preset": False,
                "isTransient": False,
            }
            if kind == 1:
                tag_seq += 1
                tag_id = str(tag_seq)
                span["hashtag_name"] = name
                span["tag_id"] = tag_id
                markup_parts.append(f'<h id="{tag_id}">{raw_tok}</h>')
            else:
                span["user_id"] = name
                markup_parts.append(raw_tok)
            spans.append(span)
            cursor = end
        markup_parts.append(caption[cursor:])
        return "".join(markup_parts), spans

    @staticmethod
    def build_create_aweme_form_payload(spec: ExtendedPublishVideoSpec) -> dict[str, str]:
        """Map `ExtendedPublishVideoSpec` to the POCO F5 + `classes10.dex` `/aweme/v1/create/aweme/` form body."""
        import uuid

        c_id = spec.creation_id or str(uuid.uuid4())
        is_priv = "1" if spec.privacy == VideoPrivacy.PRIVATE else ("2" if spec.privacy == VideoPrivacy.FRIENDS else "0")
        init_priv = "private" if spec.privacy == VideoPrivacy.PRIVATE else ("friends" if spec.privacy == VideoPrivacy.FRIENDS else "public")
        dur_ms = int(spec.video_duration_ms)
        dur_str = f"{dur_ms / 1000.0:.3f}"
        upload_dur = round(max(0.01, float(spec.upload_dur_sec)), 2)
        c2pa_default = json.dumps(
            {
                "aigc_src": "",
                "c2pa_extra_data": json.dumps(
                    {
                        "aigc_percentage_type": int(spec.aigc_label_type),
                        "has_invisible_watermark": 2,
                        "generate_server_task_id": [],
                    },
                    separators=(",", ":"),
                ),
                "dedup_err": "49, 0",
                "dedup_src": "",
                "is_capcut": False,
                "is_tiktok": False,
                "total_audio": 0,
                "total_err": 0,
                "total_img": 0,
                "total_src": 1,
                "total_vid": 1,
                "upload_dur": upload_dur,
            },
            separators=(",", ":"),
        )
        c2pa_val = spec.c2pa_manifest if (spec.c2pa_manifest and spec.c2pa_manifest != "{}") else c2pa_default
        bitrate_kbps = max(1, int(spec.video_bitrate) // 1000) if int(spec.video_bitrate) > 10000 else max(1, int(spec.video_bitrate))
        dur_6f = f"{dur_ms / 1000.0:.6f}"
        total_bps = max(1, int(spec.video_bitrate))
        has_probed_audio = int(spec.audio_bitrate) > 0
        aud_codec_low = str(spec.audio_codec or "").strip().lower()
        no_audio = aud_codec_low in {"none", "silent"}
        aud_bps = 0 if no_audio else (
            int(spec.audio_bitrate) if has_probed_audio else min(128000, max(32000, total_bps // 6))
        )
        is_stream_bps = bool(spec.bitrate_is_stream or has_probed_audio or no_audio)
        vid_bps = total_bps if (is_stream_bps or total_bps <= aud_bps) else max(1, total_bps - aud_bps)
        codec_low = str(spec.video_codec or "").lower()
        is_hevc = any(k in codec_low for k in ("hevc", "265", "hvc1", "hev1"))
        is_h264 = "0" if is_hevc else "1"
        is_aac = "0" if (no_audio or (aud_codec_low and "aac" not in aud_codec_low)) else "1"
        aud_dur_ms = int(spec.audio_duration_ms) if int(spec.audio_duration_ms) > 0 else dur_ms
        aud_dur_6f = "0.000000" if no_audio else f"{aud_dur_ms / 1000.0:.6f}"
        vid_elst = str(max(0, int(spec.video_edit_list_count)))
        aud_elst = "0" if no_audio else str(max(0, int(spec.audio_edit_list_count)))
        risk_info = json.dumps(
            {
                "is_h264_codec": is_h264,
                "video_bitrate": str(vid_bps),
                "audio_bitrate": str(aud_bps),
                "max_frame_height": str(int(spec.video_height)),
                "audio_edit_list_count": aud_elst,
                "audio_duration": aud_dur_6f,
                "video_duration": dur_6f,
                "video_edit_list_count": vid_elst,
                "max_frame_width": str(int(spec.video_width)),
                "is_aac_audio": is_aac,
                "is_hdr": "1" if spec.is_hdr else "0",
            },
            separators=(",", ":"),
        )
        clean_caption = TikTokVideoUploadEngine._sanitize_unicode_text(spec.caption)
        markup_text, text_extra_spans = TikTokVideoUploadEngine.build_caption_markup_and_text_extra(clean_caption)
        shoot_pub_ms = int(
            max(18_000, round(max(float(spec.upload_dur_sec), 0.0) * 1000.0) + random.randint(15_000, 65_000))
        )
        from_gid = str(spec.from_group_id or "").strip()
        out: dict[str, str] = {
            "video_id": spec.video_id,
            "material_id": spec.video_id,
            "new_sdk": "1",
            "mixed_type": "0",
            "video_cnt": "1",
            "pic_cnt": "0",
            "origin_video_cnt": "1",
            "origin_pic_cnt": "0",
            "is_multi_content": "0",
            "content_type": "video",
            "now_media_type": "post",
            "cover_tsp": str(spec.cover_tsp),
            "text": clean_caption,
            "markup_text": markup_text,
            "caption_word_cnt": str(len(clean_caption)),
            "text_added": "0",
            "text_extra": json.dumps(text_extra_spans, separators=(",", ":")),
            "privacy_setting": str(int(spec.privacy)),
            "is_private": is_priv,
            "initial_privacy_status": init_priv,
            "item_comment": "0" if spec.allow_comment else "1",
            "item_duet": "0" if spec.allow_duet else "1",
            "item_stitch": "0" if spec.allow_stitch else "1",
            "item_react": "0" if spec.allow_react else "1",
            "allow_create_sticker": "1",
            "allow_adding_to_story": "1",
            "shoot_way": spec.shoot_way,
            "creation_id": c_id,
            "music_id": spec.music_id,
            "original": "1" if (spec.is_original_sound and not no_audio) else "0",
            "origin_volume": "50" if (spec.is_original_sound and not no_audio) else "0",
            "music_volume": "0" if not spec.music_id else "50",
            "music_selected_from": "original" if not spec.music_id else "music_library",
            "music_begin_time": "0",
            "music_end_time": str(dur_ms),
            "aigc_info": json.dumps({"aigc_label_type": spec.aigc_label_type}, separators=(",", ":")),
            "c2pa_info": c2pa_val,
            "source_type": spec.source_type,
            "anchors": json.dumps(spec.anchors, separators=(",", ":")) if spec.anchors else "[]",
            "import_video_info": json.dumps(
                [{"h": int(spec.video_height), "w": int(spec.video_width), "b": bitrate_kbps, "e": int(spec.video_fps)}],
                separators=(",", ":"),
            ),
            "video_width": str(spec.video_width),
            "video_height": str(spec.video_height),
            "video_bitrate": str(spec.video_bitrate),
            "video_fps": str(spec.video_fps),
            "file_fps": str(spec.video_fps),
            "duration": dur_str,
            "segment_count": "1",
            "segment_durations": dur_str,
            "is_long_video": "1" if dur_ms >= 60000 else "0",
            "is_tiktok_story": "0",
            "is_sub_only_video": "0",
            "is_hard_code": "0",
            "content_reuse_permission": "1",
            "audio_codec": "" if no_audio else spec.audio_codec,
            "is_hash_tag": str(spec.is_hash_tag),
            "post_mode": spec.post_mode,
            "fast_import": "1",
            "h264_high_profile": "0" if is_hevc else "1",
            "has_original_audio": "0" if no_audio else "1",
            "has_original_vframe": "2",
            "encode_hdr_type": "1" if spec.is_hdr else "0",
            "is_multi_video_upload": "false",
            "is_upload_audio_track": "false",
            "is_composer": "1",
            "is_draft": "0",
            "is_trimmed": "0",
            "is_dubbed": "0",
            "is_subtitled": "0",
            "is_text_reading": "0",
            "is_pic_in_pic_used": "0",
            "is_editor_pro_used": "0",
            "is_from_edit_tab": "0",
            "is_default_prop": "0",
            "is_diy_prop": "0",
            "is_original_filter": "1",
            "is_music_looped": "0",
            "is_commercial_sound_page": "0",
            "is_star_atlas": "0",
            "pre_check_music_copyright": "0",
            "branded_content_type": "0",
            "mature_theme_type": "0",
            "studio_content_filter_type": "0",
            "enable_auto_caption": "1",
            "enable_visual_search_entry": "1",
            "selected_asr_lang": str(spec.selected_asr_lang or "en"),
            "beautify_used": "2",
            "beautify_info": "",
            "prettify": "0",
            "filter_value": "-1.0",
            "remove_background": "0",
            "camera": "0",
            "camera_compat_level": "0",
            "use_camera_type": "0",
            "tab_name": "" if dur_ms >= 60000 else "video_15",
            "is_streaks_post": "false",
            "streaks_meta": '{"streaks_level":-1}',
            "is_with_text_template": "0",
            "private_account_allow_reshare_story_type": "0",
            "video_detection_risk_info": risk_info,
            "retry_type": "0",
            "has_text": "0",
            "text_fonts": "",
            "text_font_effect_ids": "",
            "info_sticker": "",
            "countdown_list": "",
            "interact_sticker_check": "0",
            "interaction_stickers": "[]",
            "geofencing_regions": "[]",
            "open_platform_auto_sync": "[]",
            "open_platform_extra": "",
            "open_platform_key": "",
            "playlist_id": "",
            "playlist_name": "",
            "post_trends_id": "",
            "post_trends_type": "0",
            "follow_up_first_item_id": "",
            "follow_up_item_id_groups": "",
            "follow_up_publish_from_id": "-1",
            "ibe_status_monitor": "0",
            "tts_voice_attr": "[]",
            "tts_voice_has_creator": "0",
            "tts_voice_reuse_params": "[]",
            "vc_filter_attr": "[]",
            "use_original_ugc_template": "0",
            "ugc_template_post_info": json.dumps(
                {"has_change_music": False, "is_use_editor_pro_template": "0", "use_original_pugc_template": "0"},
                separators=(",", ":"),
            ),
            "all_creation_used_functions": "select_music" if spec.music_id else "",
            "all_editor_pro_used_functions": "",
            "ai_video_tool_name": "",
            "edit_text_funcs": "[]",
            "is_editor_pro_caption_used": "0",
            "is_editorpro_ai_create": "0",
            "is_editorpro_ai_video_tool": "0",
            "publisher_identity": "",
            "text_tpl_cnt": "0",
            "text_tpl_effect_ids": "",
            "text_tpl_res_ids": "",
            "now_post_by": "0",
            "cm_preview_info": "null",
            "shoot_publish_duration": str(shoot_pub_ms),
            "tracking_events": json.dumps(
                {"content_source": "upload", "prop_selected_from": "", "last_group_id": from_gid, "from_item_id": "-1", "follow_up_last_item_id": ""},
                separators=(",", ":"),
            ),
            "publish_attribution_params": json.dumps(
                {"last_play_gid": from_gid, "lastpage_play_gid": from_gid, "lastpage_name": "homepage_hot"},
                separators=(",", ":"),
            ),
        }
        if from_gid:
            out["from_group_id"] = from_gid
        if spec.video_codec:
            out["video_codec"] = spec.video_codec
        if spec.video_cover_uri:
            out["video_cover_uri"] = spec.video_cover_uri
        return out


# ============================================================================
# 9. CREATOR REWARDS PROGRAM (CRP), VIOLATION STRIKES & RE-APPLY SUITE
# ============================================================================

class ProgramEnrollmentStatus(str, enum.Enum):
    ELIGIBLE = "eligible"
    NOT_ELIGIBLE = "not_eligible"
    ENROLLED = "enrolled"
    SUSPENDED = "suspended"
    DISQUALIFIED = "disqualified"


class ViolationType(str, enum.Enum):
    UNORIGINAL_CONTENT = "unoriginal_content"
    COMMUNITY_GUIDELINE = "community_guideline"
    UNDER_ONE_MINUTE = "under_one_minute"
    SECURITY_FRAUD = "security_fraud"
    QR_CODE_OR_WATERMARK = "qr_code_or_watermark"
    OTHER = "other"


class AppealReasonType(int, enum.Enum):
    ORIGINAL_CREATION = 1
    LICENSED_PERMIT = 2
    FAIR_USE = 3
    OTHER = 4


class EvidenceType(str, enum.Enum):
    TIMELINE_PROJECT = "timeline_project"
    RAW_FOOTAGE = "raw_footage"
    COPYRIGHT_LICENSE = "copyright_license"
    VOICEOVER_PROOF = "voiceover_proof"
    SCREENSHOT_PROOF = "screenshot_proof"


class ChannelStanding:
    GOOD_STANDING: Final[str] = "good_standing"
    POST_RESTRICTED: Final[str] = "post_restricted"
    ACCOUNT_WARNING: Final[str] = "account_warning"
    ACCOUNT_RESTRICTED: Final[str] = "account_restricted"
    CRITICAL_RESTRICTION: Final[str] = "critical_restriction"


CORE_CREATOR_ABILITIES: Final[dict[int, str]] = {
    1: "Đăng tải video / bài viết (Post Creation)",
    2: "Chỉnh sửa hồ sơ (Profile Editing)",
    3: "Bình luận & Tương tác (Comments)",
    4: "Nhắn tin trực tiếp (Direct Messages DM)",
    5: "Phát sóng trực tiếp (LIVE Streaming)",
    7: "Quảng cáo & Kiếm tiền (Ads & Monetization)",
    10: "Đề xuất FYP (For You Feed Recommendation)",
}


@dataclass(frozen=True, slots=True)
class HiddenCampaignSpec:
    name: str
    schema: str
    category: str
    description: str = ""
    reward_type: str = ""
    estimated_payout: str = ""


VERIFIED_HIDDEN_CAMPAIGNS: Final[tuple[HiddenCampaignSpec, ...]] = (
    HiddenCampaignSpec(
        name="Work with Artists",
        schema="aweme://lynxview/?bundle=pages/campaign-wall/template.js&use_spark=1&group=music_promotion_wwa&thread_strategy=2&disable_swipe=1&status_font_mode=light&channel=music_promotion_wwa_entrance&hide_nav_bar=1&use_forest=1&dynamic=1",
        category="Music Promotion",
        description="Earn cash rewards ($50-$500 per video) by creating videos using designated artist songs.",
        reward_type="Cash Payout",
        estimated_payout="$50 - $500 / video",
    ),
    HiddenCampaignSpec(
        name="CG Task Center",
        schema="aweme://roma_redirect?enter_from=creator_center&event_name=show_activityhub_page&roma_group_key=roma_schema_group_cg_task_center&roma_page_key=roma_schema_page_main",
        category="Activities",
        description="Complete creative and engagement tasks to receive direct incentive bonuses.",
        reward_type="Incentive Coins / Cash",
        estimated_payout="Variable task rewards",
    ),
    HiddenCampaignSpec(
        name="Creator Benefits",
        schema="aweme://lynxview?bdhm_bid=tiktok_creator_benefits_lynx&bdhm_pid=homepage&enter_from=creator_center&hide_nav_bar=1&should_full_screen=1&url=https%3A%2F%2Flf-main-gecko-source.tiktokcdn.com%2Fobj%2Ftiktok-teko-source-sg%2F8%2Fgecko%2Fresource%2Ftiktok_creator_benefits_lynx%2Fpages%2Fhome%2Ftemplate.js",
        category="Perks",
        description="Exclusive creator rewards, growth vouchers, and traffic boost coupons.",
        reward_type="Traffic Vouchers & Boosts",
        estimated_payout="1k - 10k view vouchers",
    ),
    HiddenCampaignSpec(
        name="All Programs (Uncensored Monetization Directory)",
        schema="aweme://creatorcenter?scene=view_all",
        category="Monetization",
        description="Uncensored monetization directory bypassing missing Category 1 tabs.",
        reward_type="Creator Rewards, Series, Gifts, Shop",
        estimated_payout="Program-dependent",
    ),
    HiddenCampaignSpec(
        name="Incentive Tasks",
        schema="aweme://webview/?url=https://inapp.tiktokv.com/falcon/incentive_campaign/task.html",
        category="Incentive Campaign",
        description="Watch, share, and invite tasks redeemable for wallet cash withdrawal.",
        reward_type="Wallet Cash Redemption",
        estimated_payout="$1 - $50 / task",
    ),
)


@dataclass(frozen=True, slots=True)
class CreatorEarningsDashboard:
    total_balance_usd: float = 0.0
    recent_30d_earnings_usd: float = 0.0
    qualified_views: int = 0
    avg_rpm_usd: float = 0.0
    video_earnings_breakdown: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class VideoViolationRecord:
    aweme_id: str
    violation_id: str
    violation_type: ViolationType = ViolationType.OTHER
    violation_reason: str = ""
    disqualified_ts: int = 0
    appeal_status: str = "NOT_SUBMITTED"
    raw_type: str = ""


@dataclass(frozen=True, slots=True)
class ViolationDetailSpec:
    aweme_id: str
    violation_id: str
    violation_type: ViolationType = ViolationType.OTHER
    matched_start_sec: float = 0.0
    matched_end_sec: float = 0.0
    similarity_score: float = 0.0
    attempts_remaining: int = 1
    appeal_deadline_ts: int = 0
    can_appeal: bool = True


@dataclass(frozen=True, slots=True)
class EvidenceAttachment:
    evidence_type: EvidenceType
    tos_uri: str
    file_name: str
    description: str = ""


@dataclass(frozen=True, slots=True)
class ReapplyEligibilityStatus:
    is_cool_off_passed: bool = False
    remaining_cool_off_days: int = 30
    followers_count: int = 0
    views_last_30d: int = 0
    active_strikes_count: int = 0
    can_reapply: bool = False
    reapply_available_date: str = ""


@dataclass(frozen=True, slots=True)
class ReinstatementPledgeSpec:
    remediation_actions: list[str] = field(default_factory=lambda: ["deleted_unoriginal_clips", "verified_1080p_60s_original_timeline"])
    compliance_pledge: bool = True
    future_content_plan: str = "100% original self-shot 1080p60 videos with timeline project files."


@dataclass(frozen=True, slots=True)
class CreatorPlusFeatureItem:
    """Single feature entry from `CreatorPlusFeature.java` (`classes3.dex`) & `ModalInfo.java` (`classes.dex`)."""

    feature_id: int
    name: str
    schema: str
    is_accessible: bool = True
    show_red_dot: bool = False
    modal_title_key: str = ""
    modal_message_key: str = ""
    modal_image: str = ""


@dataclass(frozen=True, slots=True)
class CreatorPlusFeaturesStatus:
    """Parsed `/tiktok/v1/creator/plus/features` (`CreatorPlusFeaturesResponse.java`, `classes3.dex`)."""

    creator_plus_status: int
    features: list[CreatorPlusFeatureItem]
    has_inaccessible_modal_lock: bool
    blocked_feature_ids: list[int]


@dataclass(frozen=True, slots=True)
class VideoGiftRequirementItem:
    """Single eligibility requirement from `Requirement.java` (`classes15.dex`)."""

    key: str
    description: str
    status: int


@dataclass(frozen=True, slots=True)
class VideoGiftEligibilityStatus:
    """Parsed `/tiktok/v1/gift/eligibility/` (`VideoGiftEligibilityResponse.java`, `classes15.dex`)."""

    is_eligible: bool
    requirements: list[VideoGiftRequirementItem]


@dataclass(frozen=True, slots=True)
class M10nProgramItem:
    """Single monetization program entry parsed from live `/tiktok/v1/creator/m10n_center/all_programs`."""

    m10n_project: int
    name: str
    status_group: str  # "active" | "eligible" | "ineligible"
    requirements_met: int
    total_requirements: int
    apply_url: str
    is_access_restricted: bool = False
    show_red_dot: bool = False
    program_cta_text: str = ""


@dataclass(frozen=True, slots=True)
class M10nAllProgramsCatalog:
    """Parsed live `/tiktok/v1/creator/m10n_center/all_programs` directory."""

    active_programs: list[M10nProgramItem]
    eligible_programs: list[M10nProgramItem]
    ineligible_programs: list[M10nProgramItem]
    crp_program: M10nProgramItem | None = None


@dataclass(frozen=True, slots=True)
class ReapplyDiagnosisResult:
    account_id: str
    has_missing_button: bool
    restriction_reason: str
    gradient_punishment_active: bool
    penalty_expired: bool
    remaining_cooldown_sec: int
    can_direct_enroll: bool
    suggested_action: str
    details: str
    deep_link_candidate: str = "aweme://creatorcenter?scene=view_all"
    active_ui_gates: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ChannelHealthReport:
    account_id: str
    channel_standing: str
    standing_badge: str
    standing_description: str
    account_penalty_count: int
    post_penalty_count: int
    restricted_abilities: list[dict[str, Any]]
    post_violations: list[dict[str, Any]]
    recommended_actions: str


class TikTokCreatorMonetizationSuite:
    """Unified analyzer and payload builder for Creator Rewards Program (CRP),
    Violation Strikes (`AppealApi.java`, `classes13/15/22.dex`), Channel Health,
    Evidence Dossier Appeals, and Direct Wire Re-Enrollment.
    """

    @staticmethod
    def _money_to_usd(money_obj: dict[str, Any] | None) -> float:
        if not isinstance(money_obj, dict):
            return 0.0
        units = float(money_obj.get("units", 0) or 0)
        nanos = float(money_obj.get("nanos", 0) or 0)
        return round(units + nanos / 1_000_000_000.0, 2)

    @classmethod
    def parse_earnings_dashboard(cls, response_json: dict[str, Any]) -> CreatorEarningsDashboard:
        """Parse `/tiktok/v1/creator/m10n_center/balance_details` (`{units, nanos}`) or legacy dashboard JSON."""
        if "other_income_balance" in response_json or "daily_estimated_income" in response_json:
            other_usd = cls._money_to_usd(response_json.get("other_income_balance"))
            shop_usd = cls._money_to_usd(response_json.get("tt_shop_balance"))
            daily_list = response_json.get("daily_estimated_income") or []
            recent_usd = round(
                sum(cls._money_to_usd(item.get("money")) for item in daily_list if isinstance(item, dict)),
                2,
            )
            return CreatorEarningsDashboard(
                total_balance_usd=round(other_usd + shop_usd, 2),
                recent_30d_earnings_usd=recent_usd,
                qualified_views=int(response_json.get("qualified_views_count", 0)),
                avg_rpm_usd=float(response_json.get("avg_rpm_usd", 0.0)),
                video_earnings_breakdown=list(daily_list),
            )
        data = response_json.get("dashboard", response_json) if isinstance(response_json, dict) else {}
        return CreatorEarningsDashboard(
            total_balance_usd=float(data.get("total_balance_cents", 0)) / 100.0,
            recent_30d_earnings_usd=float(data.get("recent_earnings_cents", 0)) / 100.0,
            qualified_views=int(data.get("qualified_views_count", 0)),
            avg_rpm_usd=float(data.get("avg_rpm_cents", 0)) / 100.0,
            video_earnings_breakdown=list(data.get("video_breakdown") or []),
        )

    @staticmethod
    def parse_violations_list(response_json: dict[str, Any]) -> list[VideoViolationRecord]:
        """Parse `/aweme/v1/violation/list/` (`violation_infos`) or `/aweme/v1/creator/monetization/violations/`."""
        raw_list = (
            response_json.get("violation_infos")
            or response_json.get("violations")
            or []
        )
        type_map = {
            "unoriginal_content": ViolationType.UNORIGINAL_CONTENT,
            "community_guideline": ViolationType.COMMUNITY_GUIDELINE,
            "under_one_minute": ViolationType.UNDER_ONE_MINUTE,
            "security_fraud": ViolationType.SECURITY_FRAUD,
            "qr_code_or_watermark": ViolationType.QR_CODE_OR_WATERMARK,
        }
        records: list[VideoViolationRecord] = []
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            raw_type = str(item.get("violation_type", "other") or "other").strip().lower()
            v_type = type_map.get(raw_type, ViolationType.OTHER)
            records.append(
                VideoViolationRecord(
                    aweme_id=str(item.get("aweme_id", "")),
                    violation_id=str(item.get("violation_id", "")),
                    raw_type=raw_type,
                    violation_type=v_type,
                    violation_reason=str(item.get("reason_description") or item.get("violation_reason") or ""),
                    disqualified_ts=int(item.get("disqualified_timestamp", 0) or 0),
                    appeal_status=str(item.get("appeal_status", "NOT_SUBMITTED")),
                )
            )
        return records

    @staticmethod
    def parse_violation_detail(response_json: dict[str, Any]) -> ViolationDetailSpec:
        """Parse `/aweme/v1/creator/monetization/violation/detail/` or `/tiktok/v2/violation/detail/`."""
        data = response_json.get("violation_detail", response_json) if isinstance(response_json, dict) else {}
        type_map = {
            "unoriginal_content": ViolationType.UNORIGINAL_CONTENT,
            "community_guideline": ViolationType.COMMUNITY_GUIDELINE,
            "under_one_minute": ViolationType.UNDER_ONE_MINUTE,
            "security_fraud": ViolationType.SECURITY_FRAUD,
            "qr_code_or_watermark": ViolationType.QR_CODE_OR_WATERMARK,
        }
        v_type = type_map.get(str(data.get("violation_type", "other")).lower(), ViolationType.OTHER)
        return ViolationDetailSpec(
            aweme_id=str(data.get("aweme_id", "")),
            violation_id=str(data.get("violation_id", "")),
            violation_type=v_type,
            matched_start_sec=float(data.get("matched_start_sec", 0.0) or 0.0),
            matched_end_sec=float(data.get("matched_end_sec", 0.0) or 0.0),
            similarity_score=float(data.get("similarity_score", 0.0) or 0.0),
            attempts_remaining=int(data.get("attempts_remaining", 1) or 0),
            appeal_deadline_ts=int(data.get("appeal_deadline_ts", 0) or 0),
            can_appeal=bool(data.get("can_appeal", True)),
        )

    @staticmethod
    def parse_reapply_eligibility(response_json: dict[str, Any]) -> ReapplyEligibilityStatus:
        """Parse `/aweme/v1/creator/monetization/reapply/eligibility/` 30-day cooldown & metrics status."""
        data = response_json.get("eligibility", response_json) if isinstance(response_json, dict) else {}
        return ReapplyEligibilityStatus(
            is_cool_off_passed=bool(data.get("is_cool_off_passed", False)),
            remaining_cool_off_days=int(data.get("remaining_cool_off_days", 30)),
            followers_count=int(data.get("followers_count", 0)),
            views_last_30d=int(data.get("views_last_30d", 0)),
            active_strikes_count=int(data.get("active_strikes_count", 0)),
            can_reapply=bool(data.get("can_reapply", False)),
            reapply_available_date=str(data.get("reapply_available_date", "")),
        )

    @staticmethod
    def parse_creator_plus_features(response_json: dict[str, Any]) -> CreatorPlusFeaturesStatus:
        """Parse `/tiktok/v1/creator/plus/features` (`CreatorPlusFeaturesResponse.java`, `classes3.dex`).

        Detects when `CreatorPlusFeature.is_accessible == False` and `modal_info` (`ModalInfo.java`)
        intercepts and locks the UI "Enroll / Re-apply" button.
        """
        status_code = int(response_json.get("creator_plus_status", 0) or 0)
        raw_features = response_json.get("features") or []
        parsed_features: list[CreatorPlusFeatureItem] = []
        blocked_ids: list[int] = []
        for item in raw_features:
            if not isinstance(item, dict):
                continue
            fid = int(item.get("id", 0) or 0)
            accessible = bool(item.get("is_accessible", True))
            modal = item.get("modal_info") if isinstance(item.get("modal_info"), dict) else {}
            t_key = str(modal.get("title_key") or "")
            m_key = str(modal.get("message_key") or "")
            img_obj = modal.get("image") if isinstance(modal.get("image"), dict) else {}
            url_list = img_obj.get("url_list") if isinstance(img_obj.get("url_list"), list) else []
            m_img = str(url_list[0]) if url_list else ""
            if not accessible or t_key or m_key:
                blocked_ids.append(fid)
            parsed_features.append(
                CreatorPlusFeatureItem(
                    feature_id=fid,
                    name=str(item.get("name") or ""),
                    schema=str(item.get("schema") or ""),
                    is_accessible=accessible,
                    show_red_dot=bool(item.get("show_red_dot", False)),
                    modal_title_key=t_key,
                    modal_message_key=m_key,
                    modal_image=m_img,
                )
            )
        return CreatorPlusFeaturesStatus(
            creator_plus_status=status_code,
            features=parsed_features,
            has_inaccessible_modal_lock=bool(blocked_ids),
            blocked_feature_ids=blocked_ids,
        )

    @staticmethod
    def parse_video_gift_eligibility(response_json: dict[str, Any]) -> VideoGiftEligibilityStatus:
        """Parse `/tiktok/v1/gift/eligibility/` (`VideoGiftEligibilityResponse.java`, `classes15.dex`)."""
        raw_reqs = response_json.get("requirements") or []
        reqs: list[VideoGiftRequirementItem] = []
        all_passed = True
        for item in raw_reqs:
            if not isinstance(item, dict):
                continue
            st = int(item.get("status", 0) or 0)
            if st != 1:
                all_passed = False
            reqs.append(
                VideoGiftRequirementItem(
                    key=str(item.get("key") or ""),
                    description=str(item.get("description") or ""),
                    status=st,
                )
            )
        return VideoGiftEligibilityStatus(
            is_eligible=bool(reqs) and all_passed,
            requirements=reqs,
        )

    @staticmethod
    def parse_m10n_all_programs(response_json: dict[str, Any]) -> M10nAllProgramsCatalog:
        """Parse live `/tiktok/v1/creator/m10n_center/all_programs` into active, eligible, and ineligible programs.

        Identifies `m10n_project == 9` (Creator Rewards Program) along with its `requirements_met / total_requirements`,
        `apply_url`, and `access_restriction_info.is_access_restricted`.
        """
        def _parse_group(items: Any, group_name: str) -> list[M10nProgramItem]:
            out: list[M10nProgramItem] = []
            if not isinstance(items, list):
                return out
            for it in items:
                if not isinstance(it, dict):
                    continue
                acc_info = it.get("access_restriction_info") if isinstance(it.get("access_restriction_info"), dict) else {}
                out.append(
                    M10nProgramItem(
                        m10n_project=int(it.get("m10n_project", 0) or 0),
                        name=str(it.get("name") or ""),
                        status_group=group_name,
                        requirements_met=int(it.get("requirements_met", 0) or 0),
                        total_requirements=int(it.get("total_requirements", 0) or 0),
                        apply_url=str(it.get("apply_url") or it.get("program_url") or ""),
                        is_access_restricted=bool(acc_info.get("is_access_restricted", False)),
                        show_red_dot=bool(it.get("show_red_dot", False)),
                        program_cta_text=str(it.get("program_cta_text") or ""),
                    )
                )
            return out

        active = _parse_group(response_json.get("active_m10n_programs"), "active")
        eligible = _parse_group(response_json.get("eligible_to_apply_m10n_programs"), "eligible")
        ineligible = _parse_group(response_json.get("ineligible_to_apply_m10n_programs"), "ineligible")
        crp = next((p for p in (active + eligible + ineligible) if p.m10n_project == 9 or "creator rewards" in p.name.lower()), None)
        return M10nAllProgramsCatalog(
            active_programs=active,
            eligible_programs=eligible,
            ineligible_programs=ineligible,
            crp_program=crp,
        )

    @classmethod
    def diagnose_reapply_and_penalty(
        cls,
        *,
        tools_json: dict[str, Any],
        appeal_status_json: dict[str, Any],
        plus_features_json: dict[str, Any] | None = None,
        settings_v3_json: dict[str, Any] | None = None,
        ba_quit_check_json: dict[str, Any] | None = None,
        showcase_json: dict[str, Any] | None = None,
        m10n_all_programs_json: dict[str, Any] | None = None,
        account_id: str = "",
        now_ts: int | None = None,
    ) -> ReapplyDiagnosisResult:
        """Evaluate all 6 DEX bytecode UI button-hiding gates discovered in `CreatorToolsActivity.java` (`classes15.dex`):
        1. `gradient_punishment`: `AppealStatusResponse` (`ban_time`, `status`, `punish_log_id`, `pop_content` in `/aweme/v2/appeal/status/`)
        2. `creator_plus_modal_lock`: `CreatorPlusFeature.is_accessible == False` + `ModalInfo` popup lock (`/tiktok/v1/creator/plus/features`)
        3. `business_account_conflict`: Business Account (`isProAccount` / `ba`) conflict hiding Creator Rewards (`/aweme/v1/ad/ba/quitcheck/`)
        4. `settings_v3_ab_hidden`: `SettingsManager` hiding `creator_tools_1min_plus_program` (`IncentiveSetting.java`), `cplus_Setting` (`CPlusSettings.java`), or `creator_fund_setting_entry_schema`
        5. `category_filtered`: Category 1 (Monetization) omitted from `/tiktok/v1/creator/tools/`
        6. `ttshop_showcase_locked`: `ShowCaseModel` (`show_entrance == False` or `have_permission == False` in `/api/v1/affiliate/account/ttshop/showcase`)
        """
        cur_ts = now_ts if now_ts is not None else int(time.time())
        active_gates: list[str] = []

        categories = {
            int(c.get("category", 0))
            for c in (tools_json.get("creator_tools") or [])
            if isinstance(c, dict)
        }
        cat1_missing = 1 not in categories
        if cat1_missing:
            active_gates.append("category_filtered")

        raw_ban_time = int(appeal_status_json.get("ban_time", 0) or 0)
        ban_ts = raw_ban_time // 1000 if raw_ban_time > 10_000_000_000 else raw_ban_time
        pop_content = str(appeal_status_json.get("pop_content") or "")
        punish_id = str(appeal_status_json.get("punish_log_id") or appeal_status_json.get("punish_id") or "")
        appeal_url = str(appeal_status_json.get("appeal_url") or "")
        status_val = int(appeal_status_json.get("status", 0) or 0)
        # Live dynamic verification: /aweme/v2/appeal/status/?object_type=6 returns a static template
        # (status=5, ban_time=0, ban_type=0, appeal_url="") on unbanned accounts. Only flag as punished
        # when ban_ts > 0, ban_type not in (-1, 0), punish_id is present, is_punished=True, or status in 1..4.
        is_punished = bool(
            appeal_status_json.get("is_punished", False)
            or appeal_status_json.get("ban_type", -1) not in (-1, 0)
            or ban_ts > 0
            or punish_id
            or appeal_url
            or status_val in (1, 2, 3, 4)
        )

        if is_punished and ban_ts > cur_ts:
            rem_sec = ban_ts - cur_ts
            penalty_expired = False
        elif is_punished and ban_ts == 0:
            rem_sec = 86400
            penalty_expired = False
        else:
            rem_sec = 0
            penalty_expired = True

        if not penalty_expired:
            active_gates.insert(0, "gradient_punishment")

        # Gate 2: CreatorPlusFeature.is_accessible == False + ModalInfo popup lock
        modal_locked = False
        modal_detail = ""
        if isinstance(plus_features_json, dict) and plus_features_json:
            plus_status = cls.parse_creator_plus_features(plus_features_json)
            if plus_status.has_inaccessible_modal_lock or plus_status.creator_plus_status == 3:
                modal_locked = True
                active_gates.append("creator_plus_modal_lock")
                first_blocked = next((f for f in plus_status.features if not f.is_accessible or f.modal_title_key), None)
                if first_blocked:
                    modal_detail = f"feature_id={first_blocked.feature_id} ({first_blocked.modal_title_key or 'inaccessible'})"

        # Gate 3: Business Account (isProAccount / ba) conflict hiding Creator Rewards
        ba_conflict = False
        if isinstance(ba_quit_check_json, dict) and ba_quit_check_json:
            if bool(ba_quit_check_json.get("is_business_account", False)) or bool(ba_quit_check_json.get("ba_conflict", False)):
                ba_conflict = True
                active_gates.append("business_account_conflict")

        # Gate 4: SettingsManager local AB/settings gates (CreatorToolsActivity.java:276-510)
        settings_hidden = False
        if isinstance(settings_v3_json, dict) and settings_v3_json:
            data_node = settings_v3_json.get("data", settings_v3_json) if isinstance(settings_v3_json.get("data"), dict) else settings_v3_json
            inc_prog = data_node.get("creator_tools_1min_plus_program")
            cplus_cfg = data_node.get("cplus_Setting")
            inc_missing = inc_prog is None or (isinstance(inc_prog, dict) and not inc_prog.get("creator_incentive_schema_url"))
            cplus_hidden = isinstance(cplus_cfg, dict) and not bool(cplus_cfg.get("creator_plus_should_show", True))
            if inc_missing or cplus_hidden:
                settings_hidden = True
                active_gates.append("settings_v3_ab_hidden")

        # Gate 6: TTShop Showcase permission gate (ShowCaseModel.java)
        if isinstance(showcase_json, dict) and showcase_json:
            sc_data = showcase_json.get("data", showcase_json) if isinstance(showcase_json.get("data"), dict) else showcase_json
            if not bool(sc_data.get("show_entrance", True)) or not bool(sc_data.get("have_permission", True)):
                active_gates.append("ttshop_showcase_locked")

        gates_tuple = tuple(active_gates)

        if not penalty_expired:
            return ReapplyDiagnosisResult(
                account_id=account_id,
                has_missing_button=True,
                restriction_reason="gradient_punishment",
                gradient_punishment_active=True,
                penalty_expired=False,
                remaining_cooldown_sec=rem_sec,
                can_direct_enroll=False,
                suggested_action="submit_appeal",
                details=f"Active punishment ({pop_content or punish_id or 'in_cooldown'}); submit appeal or wait {rem_sec}s.",
                active_ui_gates=gates_tuple,
            )
        if ba_conflict:
            return ReapplyDiagnosisResult(
                account_id=account_id,
                has_missing_button=True,
                restriction_reason="business_account_conflict",
                gradient_punishment_active=False,
                penalty_expired=True,
                remaining_cooldown_sec=0,
                can_direct_enroll=True,
                suggested_action="quit_business_account_and_direct_enroll",
                details="Account is in Business Account (ProAccount) mode which hides personal 1-Min+ Creator Rewards; check /aweme/v1/ad/ba/quitcheck/ and invoke direct wire enroll.",
                active_ui_gates=gates_tuple,
            )
        if modal_locked:
            return ReapplyDiagnosisResult(
                account_id=account_id,
                has_missing_button=True,
                restriction_reason="creator_plus_modal_lock",
                gradient_punishment_active=False,
                penalty_expired=True,
                remaining_cooldown_sec=0,
                can_direct_enroll=True,
                suggested_action="bypass_modal_with_direct_wire_enroll",
                details=f"CreatorPlusFeature.is_accessible=false ({modal_detail or 'ModalInfo lock'}); bypass UI modal via POST /tiktok/v1/creator/plus/enroll & /aweme/v1/creator/monetization/reapply/.",
                active_ui_gates=gates_tuple,
            )
        if settings_hidden:
            return ReapplyDiagnosisResult(
                account_id=account_id,
                has_missing_button=True,
                restriction_reason="settings_v3_ab_hidden",
                gradient_punishment_active=False,
                penalty_expired=True,
                remaining_cooldown_sec=0,
                can_direct_enroll=True,
                suggested_action="deep_link_and_direct_enroll",
                details="SettingsManager missing creator_tools_1min_plus_program (IncentiveSetting) or creator_plus_should_show=false; bypass via aweme://creatorcenter?scene=view_all and direct wire enroll.",
                active_ui_gates=gates_tuple,
            )
        if cat1_missing:
            return ReapplyDiagnosisResult(
                account_id=account_id,
                has_missing_button=True,
                restriction_reason="category_filtered",
                gradient_punishment_active=False,
                penalty_expired=True,
                remaining_cooldown_sec=0,
                can_direct_enroll=True,
                suggested_action="deep_link_and_direct_enroll",
                details="Category 1 (Monetization) omitted from menu; bypass via aweme://creatorcenter?scene=view_all and direct wire enroll.",
                active_ui_gates=gates_tuple,
            )
        return ReapplyDiagnosisResult(
            account_id=account_id,
            has_missing_button=False,
            restriction_reason="restricted_client_ui",
            gradient_punishment_active=False,
            penalty_expired=True,
            remaining_cooldown_sec=0,
            can_direct_enroll=True,
            suggested_action="direct_enroll",
            details="Penalty expired and Category 1 active; ready for direct wire enrollment (/tiktok/v1/creator/plus/enroll & /aweme/v1/creator/monetization/reapply/).",
            active_ui_gates=gates_tuple,
        )

    @staticmethod
    def audit_channel_health(
        penalties_json: dict[str, Any],
        *,
        account_id: str = "",
    ) -> ChannelHealthReport:
        """Evaluate `/api/moderation/penalties` or `/aweme/v1/creator/account/health/` across the 7 core creator abilities."""
        acc_pens = [p for p in (penalties_json.get("account_penalties") or []) if isinstance(p, dict)]
        post_pens = [p for p in (penalties_json.get("posts_with_penalties") or []) if isinstance(p, dict)]
        restricted_ids = {int(p.get("restricted_ability", 0)) for p in acc_pens}
        if 6 in restricted_ids:
            restricted_ids.update({1, 2, 3, 4, 5})

        if 14 in restricted_ids or 15 in restricted_ids:
            standing = ChannelStanding.CRITICAL_RESTRICTION
            badge = "[NGUY CƠ KHÓA KÊNH / BAN WARNING]"
            desc = "Kênh bị hạn chế đặc biệt nghiêm trọng (cấm đăng bài dài hạn hoặc nguy cơ khóa tài khoản)."
            rec = "Ngừng đăng tải ngay lập tức và gửi hồ sơ kháng cáo kèm project timeline gốc."
        elif 11 in restricted_ids and not post_pens and len(acc_pens) == 1:
            standing = ChannelStanding.ACCOUNT_WARNING
            badge = "[CẢNH BÁO VI PHẠM (FIRST WARNING)]"
            desc = "Tài khoản nhận cảnh báo vi phạm Tiêu chuẩn Cộng đồng lần đầu."
            rec = "Kiểm tra lại bản quyền âm thanh và nguyên tắc cộng đồng trước khi đăng video tiếp theo."
        elif acc_pens:
            standing = ChannelStanding.ACCOUNT_RESTRICTED
            badge = "[BỊ PHẠT GẬY TÀI KHOẢN (ACCOUNT RESTRICTED)]"
            desc = f"Tài khoản đang bị hạn chế {len(acc_pens)} tính năng cốt lõi."
            rec = "Khiếu nại các gậy vi phạm không chính xác qua /aweme/v1/creator/monetization/appeal/."
        elif post_pens:
            standing = ChannelStanding.POST_RESTRICTED
            badge = "[CÓ VIDEO VI PHẠM (POST RESTRICTED)]"
            desc = f"Có {len(post_pens)} video bị đánh gậy nguyên tắc hoặc gỡ khỏi FYP."
            rec = "Kháng cáo từng video bị đánh gậy Unoriginal / Low Quality kèm bằng chứng quay dựng gốc."
        else:
            standing = ChannelStanding.GOOD_STANDING
            badge = "[LÀNH MẠNH - TỐT (GOOD STANDING)]"
            desc = "Tài khoản và video hoàn toàn sạch, đủ tiêu chuẩn tham gia Creator Rewards Program."
            rec = "An toàn để đăng tải video >= 60s và nhận doanh thu RPM."

        abilities_report = [
            {
                "ability_id": ab_id,
                "ability_name": ab_name,
                "is_restricted": ab_id in restricted_ids,
            }
            for ab_id, ab_name in CORE_CREATOR_ABILITIES.items()
        ]
        return ChannelHealthReport(
            account_id=account_id,
            channel_standing=standing,
            standing_badge=badge,
            standing_description=desc,
            account_penalty_count=len(acc_pens),
            post_penalty_count=len(post_pens),
            restricted_abilities=abilities_report,
            post_violations=post_pens,
            recommended_actions=rec,
        )

    @staticmethod
    def build_violation_appeal_payload(
        *,
        aweme_id: str,
        violation_id: str,
        reason_type: AppealReasonType = AppealReasonType.ORIGINAL_CREATION,
        appeal_text: str = "Original 1080p60 video shot and edited in-house; timeline project proof attached.",
        evidence_attachments: list[EvidenceAttachment] | None = None,
    ) -> dict[str, str]:
        """Build form payload for `/aweme/v1/creator/monetization/appeal/`."""
        ev_list = [
            {
                "evidence_type": ev.evidence_type.value,
                "tos_uri": ev.tos_uri,
                "file_name": ev.file_name,
                "description": ev.description,
            }
            for ev in (evidence_attachments or [])
        ]
        return {
            "aweme_id": aweme_id,
            "violation_id": violation_id,
            "reason_type": str(int(reason_type)),
            "appeal_text": appeal_text,
            "evidence_dossier": json.dumps(ev_list, separators=(",", ":")),
            "evidence_urls": ",".join(ev.tos_uri for ev in (evidence_attachments or [])),
        }

    @staticmethod
    def build_reapply_pledge_payload(
        pledge: ReinstatementPledgeSpec | None = None,
    ) -> dict[str, str]:
        """Build form payload for `/aweme/v1/creator/monetization/reapply/`."""
        p = pledge or ReinstatementPledgeSpec()
        return {
            "confirm": "1",
            "compliance_pledge": "1" if p.compliance_pledge else "0",
            "remediation_actions": json.dumps(p.remediation_actions, separators=(",", ":")),
            "future_content_plan": p.future_content_plan,
        }
