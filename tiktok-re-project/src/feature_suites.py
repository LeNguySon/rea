"""Complete Androiky Functional Suites Unified on TikTok v36.5.4 Industrial SDK Architecture.

Distilled from `D:\\Androiky\\sdk\\python\\androiky_sdk` while strictly enforcing
`tiktok-re-project` architectural invariants:
- Single Source of Truth for Hardware DNA & Credentials: SQLite `DeviceStore` (`devices` + `tenant_api_keys`).
- Single Outbound Wire Pipeline: `TikTokSDK.prepare_catalog_request()` -> `PolymorphicPacketPipeline`
  (`StoreRegionPassportEnricher`, `DirectMessageFrontierTokenEnricher`, `LiveWebcastTelemetryEnricher`,
  `BtmEcommerceJsonEnricher`, `SocialInteractionEngagementEnricher`) -> `UnidbgSigner` +
  `TicketGuardCoordinator` -> `PrimpBoringSSLTransport` / `CurlCffiCronetTransport`.
- Strict Compliance & Fail-Closed Security (`AgentShield` / `AGENTS.md`):
  Never auto-solve or bypass CAPTCHA / BDTuring / `safe_verify` challenges; detect challenges
  (`1101..1107`, `HTTP 428`, `verify_center`), transition status to `challenge_pending`, return
  structured operator handoff URLs, and only inject caller-supplied `verify_ticket` for resumption.

Provides 8 Domain Functional Suites:
1. `TikTokChallengeAndTuringSuite`: BDTuring / TicketGuard / `verify_center` challenge detection,
   PNS risk scoring, `/passport/web/verify/status/` polling, and caller-ticket resumption.
2. `TikTokPassportAuthSuite`: RSA-1024 password login, XOR-5 SMS & Email OTP send/check/login
   (scenes `27` signup, `22` verify/recover, `13` direct code_login, `24` mobile), email/SMS
   `register_verify_login`, `reset_by_email_ticket`, `password/set`, `login_name/update`, and 2FA `verify_ticket` retry.
3. `TikTokTwoStepAndPasskeySuite`: 2FA (`available_ways`, `get_verification_list`, `add_verification`,
   `remove_verification`, `remove_all`, trusted devices), TOTP Authenticator (`register/v2`, `bind_verify`,
   `verify`), and FIDO2/WebAuthn Passkey (`begin/finish` registration & discoverable login).
4. `TikTokMessagingAndInboxSuite`: Frontier `0xFEED` binary frame codec (`FrontierBinaryFrame`),
   `/aweme/v1/im/cloud/token/`, `/im/v1/send_message/` (`x-tt-dm-token`), `/im/v1/conversation/mark_read/`,
   ClientACK (`cmd=102`), and Creator/Shop Inbox (`/api/v1/im/shop_creator/creator/conversation_inbox_api/list`).
5. `TikTokLiveWebcastSuite`: `/webcast/room/enter/`, `/webcast/room/chat/`, `/webcast/room/like/`,
   `/webcast/gift/send/`, `/webcast/room/info/`, `/webcast/gift/list/`, WebRTC LiveCore handshake
   context, and real-time Webcast IM message stream parser.
6. `TikTokShopEcommerceSuite`: Both DEX-exact OEC routes (`/api/v1/shop/product_info/get`,
   `/api/v1/shop/cart/add_item_to_cart`, `/api/v1/trade/order/create`, `/api/v1/shop/voucher/claim`,
   `/api/v1/affiliate/account/ttshop/showcase`) and Androiky Shop routes with `bcm_chain`,
   `x-gec-token`, `x-seed-signature`, `x-tts-risk-token`, and order anti-tamper `x-signature`.
7. `TikTokAudioNotificationAndHealthSuite`: Commercial music library, audio copyright `precheck`,
   unread activity `notice/count` & `notice/multi`, and 7-ability Channel Health & Strikes Auditor.
8. `TikTokOrganicFunnelAndGatewaySuite`: Organic engagement funnel (`aweme/detail` -> humanized
   dwell + kinematic AppLog precondition -> `comment/list` -> `like`/`comment`/`collect`) and
   Multi-Tenant `X-API-Key` (`tk_live_usr_<hex>`) Gateway Dispatcher backed by `DeviceStore`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import hashlib
import hmac
import json
import os
import random
import re
import time
from typing import TYPE_CHECKING, Any, Callable, Final
import uuid

from .api_catalog import (
    CORE_CREATOR_ABILITIES,
    HOST_AMER_USEAST1A,
    HOST_AMER_USEAST2A,
    HOST_APAC_ALISG,
    HOST_EU_CLOVER_NO1A,
    HOST_VERIFY_WEBVIEW,
    ChannelStanding,
    Endpoints,
    ExtendedPublishVideoSpec,
    ReapplyDiagnosisResult,
    TikTokCreatorMonetizationSuite,
    TikTokVideoUploadEngine,
    VideoPrivacy,
    VideoSliceChunk,
    format_mobile_for_bytecode,
    get_api_spec,
    is_allowed_tiktok_hostname,
    xor5_hex_encode,
)
from .cookie_bridge import TikTokCookieBridgeNormalizer
from .device_store import DEFAULT_DB_PATH, DeviceStore
from .protocols import ApiResponse
from .remote_mobile_signer import REMOTE_MOBILE_SIGNER, is_cloud_mobile_signing_enabled, redact_lease_tokens
from .signer import DEFAULT_WEB_UA, TikTokWebSigner, TikTokWebSignResult, sign_request
from .transport_pipeline import VideoPublishHardwareCodecEnricher
from .ttencrypt import FrontierBinaryFrame
from .vod_batch_finish import (
    VodDynamicSlicePlanner,
    build_batch_finish_payload,
    build_multi_media_data,
    build_tos_batch_finish_url,
    build_tos_finish_url,
    build_tos_init_url,
    build_tos_transfer_url,
    parse_batch_finish_response,
    parse_vod_dynamic_slice_config,
    resolve_effective_vod_upload_mode,
)

if TYPE_CHECKING:
    from .sdk import TikTokSDK

# Bytecode Scene Constants (classes15.dex: C0800Ter, EnumC0797Teo, C1353Tnm)
EMAIL_SCENE_SIGNUP: Final[str] = "27"
EMAIL_SCENE_VERIFY_RECOVER: Final[str] = "22"
EMAIL_SCENE_CODE_LOGIN: Final[str] = "13"
EMAIL_SCENE_2SV_VERIFY: Final[str] = "6"
EMAIL_SCENE_PASSPORT_TICKET_VERIFY: Final[str] = "23"
MOBILE_SCENE_REGISTER: Final[str] = "24"
MOBILE_SCENE_LOGIN: Final[str] = "373"

_CHALLENGE_GUARD_CODES: Final[frozenset[int]] = frozenset({1101, 1102, 1103, 1104, 1105, 1107})


# ============================================================================
# 1. CHALLENGE DETECTION, PNS RISK & CALLER-SUPPLIED BDTURING RESUMPTION
# ============================================================================

class TuringChallengeKind(str, Enum):
    NONE = "none"
    SLIDE_PUZZLE = "slide"
    ROTATE_3D = "rotate"
    ICON_MATCH = "icon_match"
    SMS_EMAIL_OTP = "otp"
    VERIFY_CENTER = "verify_center"
    TICKET_GUARD = "ticket_guard"
    UNKNOWN = "unknown"


class PnsRiskTier(str, Enum):
    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    BLOCKED = "blocked"


@dataclass(frozen=True, slots=True)
class ChallengeInterceptReport:
    """Structured fail-closed operator handoff report when BDTuring / Verify Center triggers."""

    is_challenge: bool
    challenge_kind: TuringChallengeKind = TuringChallengeKind.NONE
    verify_id: str = ""
    verify_url: str = ""
    ticket_guard_result: int | None = None
    error_code: int = 0
    log_id: str = ""
    pns_risk: PnsRiskTier = PnsRiskTier.SAFE
    recommended_backoff_sec: float = 0.0
    message: str = "No active challenge detected"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["challenge_kind"] = self.challenge_kind.value
        d["pns_risk"] = self.pns_risk.value
        return d


@dataclass(frozen=True, slots=True)
class TuringVerifyStatusResult:
    """Result of polling `/passport/web/verify/status/` after human operator solves challenge."""

    verify_id: str
    verify_ticket: str
    validate_token: str
    is_solved: bool
    raw_data: dict[str, Any] = field(default_factory=dict)


class TikTokChallengeAndTuringSuite:
    """Fail-closed BDTuring / TicketGuard detector & caller-supplied verify_ticket resumption manager.

    Strictly follows `AGENTS.md` & `AgentShield` rules: NEVER attempts automated CAPTCHA solving
    or bypass; surfaces `verify_url` for human UI completion and caches caller-provided `verify_ticket`.
    """

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager

    def inspect_response(self, resp: ApiResponse) -> ChallengeInterceptReport:
        """Inspect HTTP status, headers, and JSON body of an `ApiResponse` for active challenges."""
        low_hdrs = {k.lower(): str(v) for k, v in (getattr(resp, "headers", None) or {}).items()}
        log_id = low_hdrs.get("x-tt-logid") or low_hdrs.get("x-tt-log-id") or ""

        guard_res: int | None = None
        raw_guard = low_hdrs.get("tt-ticket-guard-result")
        if raw_guard and raw_guard.strip().lstrip("-").isdigit():
            guard_res = int(raw_guard.strip())

        data: dict[str, Any] = {}
        raw_json = getattr(resp, "json_data", None)
        raw_body = getattr(resp, "body", b"")
        if isinstance(raw_json, dict):
            data = raw_json
        elif raw_body:
            try:
                parsed = json.loads(raw_body.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    data = parsed
            except Exception:
                data = {}

        inner = data.get("data") if isinstance(data.get("data"), dict) else data
        raw_err_code = inner.get("error_code") or data.get("error_code") or data.get("status_code") or 0
        try:
            err_code = int(raw_err_code)
        except (TypeError, ValueError):
            err_code = 0

        # 1. Check HTTP 403 WAF block
        if resp.status_code == 403:
            return ChallengeInterceptReport(
                is_challenge=False,
                challenge_kind=TuringChallengeKind.NONE,
                ticket_guard_result=guard_res,
                error_code=403,
                log_id=log_id,
                pns_risk=PnsRiskTier.BLOCKED,
                recommended_backoff_sec=15.0,
                message="HTTP 403 Forbidden (WAF / rate limit) — rotate cluster or back off",
            )

        # 2. Check Verify Center / BDTuring JSON payload
        vc_raw = data.get("verify_center") or inner.get("verify_center")
        vc = vc_raw if isinstance(vc_raw, dict) else {}
        decision_conf = inner.get("verify_center_decision_conf")
        if isinstance(decision_conf, str) and decision_conf.strip().startswith("{"):
            try:
                parsed_dc = json.loads(decision_conf)
                if isinstance(parsed_dc, dict):
                    decision_conf = parsed_dc
            except ValueError:
                pass
        if isinstance(decision_conf, dict) and decision_conf and not vc:
            vc = decision_conf

        verify_url = str(
            vc.get("url")
            or vc.get("verify_url")
            or inner.get("verify_url")
            or inner.get("url")
            or ""
        ).strip()
        verify_type_str = str(vc.get("type") or inner.get("verify_type") or "").strip().lower()
        has_turing_hdr = bool(
            str(low_hdrs.get("bdturing-verify") or "").strip()
            or str(low_hdrs.get("x-tt-verify") or "").strip()
        )

        is_chall = (
            resp.status_code == 428
            or err_code in _CHALLENGE_GUARD_CODES
            or (guard_res is not None and guard_res in _CHALLENGE_GUARD_CODES)
            or bool(vc)
            or has_turing_hdr
            or "verification.tiktok.com" in verify_url
            or "verify_center" in verify_type_str
            or "captcha" in verify_type_str
        )

        if not is_chall:
            risk = PnsRiskTier.MEDIUM if resp.status_code >= 400 else PnsRiskTier.SAFE
            backoff = 1.5 if resp.status_code >= 400 else 0.0
            return ChallengeInterceptReport(
                is_challenge=False,
                challenge_kind=TuringChallengeKind.NONE,
                ticket_guard_result=guard_res,
                error_code=err_code,
                log_id=log_id,
                pns_risk=risk,
                recommended_backoff_sec=backoff,
                message="No active challenge detected",
            )

        vid = str(vc.get("verify_id") or data.get("verify_id") or f"vid_{uuid.uuid4().hex[:12]}")
        kind_map = {
            "slide": TuringChallengeKind.SLIDE_PUZZLE,
            "rotate": TuringChallengeKind.ROTATE_3D,
            "icon_match": TuringChallengeKind.ICON_MATCH,
            "otp": TuringChallengeKind.SMS_EMAIL_OTP,
        }
        kind = kind_map.get(verify_type_str, TuringChallengeKind.VERIFY_CENTER if verify_url else TuringChallengeKind.TICKET_GUARD)
        if not verify_url:
            reg_low = self.sdk.profile.region.lower()
            verify_url = (
                f"{HOST_VERIFY_WEBVIEW}/?verify_id={vid}&aid={self.sdk.client.aid}"
                f"&region={reg_low}&type={kind.value}&lang={self.sdk.profile.language}"
            )

        desc_safe = str(inner.get("description") or data.get("description") or data.get("message") or "").strip()[:80]
        vc_keys = sorted(str(k) for k in vc.keys())[:8]
        vc_hint = str(vc.get("decision") or vc.get("scene") or vc.get("verify_ways") or vc.get("detail") or "")[:60]
        return ChallengeInterceptReport(
            is_challenge=True,
            challenge_kind=kind,
            verify_id=vid,
            verify_url=verify_url,
            ticket_guard_result=guard_res,
            error_code=err_code or (guard_res or 1105),
            log_id=log_id,
            pns_risk=PnsRiskTier.HIGH,
            recommended_backoff_sec=3.5,
            message=(
                f"Security verification challenge detected ({kind.value}, code={err_code or guard_res or 428}, "
                f"type={verify_type_str or 'none'}, hdr={has_turing_hdr}, vc_keys={vc_keys}, vc_hint={vc_hint!r}, desc={desc_safe!r}). "
                "Stop automated retries and complete verification manually in a visible UI."
            ),
        )

    def prepare_poll_verify_status(
        self,
        verify_id: str,
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `GET /passport/web/verify/status/` request to check if operator finished solving."""
        return self.sdk.prepare_catalog_request(
            "passport_web_verify_status",
            params={"verify_id": verify_id},
            ts=ts,
        )

    def poll_verify_status(self, verify_id: str) -> TuringVerifyStatusResult:
        """Execute `/passport/web/verify/status/` and cache `verify_ticket` into `DeviceStore` if solved."""
        resp = self.sdk.call_catalog("passport_web_verify_status", params={"verify_id": verify_id})
        raw = resp.json_data if isinstance(resp.json_data, dict) else {}
        inner = raw.get("data") if isinstance(raw.get("data"), dict) else {}
        ticket = str(inner.get("verify_ticket") or "").strip()
        val_tok = str(inner.get("validate_token") or "").strip()
        status = str(inner.get("status") or "").strip().lower()
        solved = status == "success" or bool(ticket)
        if solved and ticket:
            self.sdk.cache_bdturing_ticket(ticket)
        return TuringVerifyStatusResult(
            verify_id=str(inner.get("verify_id") or verify_id),
            verify_ticket=ticket,
            validate_token=val_tok,
            is_solved=solved,
            raw_data=raw,
        )

    def apply_operator_verify_ticket(self, verify_ticket: str) -> None:
        """Persist a human-obtained `verify_ticket` into the SDK and SQLite `DeviceStore`."""
        if not verify_ticket or not verify_ticket.strip():
            raise ValueError("Caller must provide a non-empty verify_ticket")
        self.sdk.cache_bdturing_ticket(verify_ticket.strip())


# ============================================================================
# 2. PASSPORT AUTHENTICATION, REGISTRATION, OTP & RECOVERY SUITE
# ============================================================================

@dataclass(frozen=True, slots=True)
class AccountOnboardingSpec:
    """Bytecode-exact account registration / OTP login / password recovery specification."""

    identifier: str
    password: str = ""
    registration_method: str = "email"  # "email" | "mobile"
    country_calling_code: str = "84"
    birthday: str = "1999-05-18"
    verification_code: str = ""
    desired_username: str = ""
    scene_code: str = ""
    bdturing_verify_ticket: str = ""
    birthday_type: str = ""


def _parse_idv_decision_header(headers: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(headers, dict):
        return {}
    raw_val = ""
    for key, val in headers.items():
        if str(key).strip().lower() == "x-tt-verify-idv-decision-conf":
            candidate = str(val or "").strip()
            if candidate:
                raw_val = candidate
                break
    if not raw_val:
        return {}
    try:
        parsed = json.loads(raw_val)
    except ValueError:
        return {"raw_present": True}
    if not isinstance(parsed, dict):
        return {"raw_present": True}
    return {
        "code": str(parsed.get("code") or "").strip(),
        "version": str(parsed.get("version") or "").strip(),
        "type": str(parsed.get("type") or "").strip(),
        "scene": str(parsed.get("scene") or "").strip(),
        "need_replay": bool(parsed.get("need_replay")),
        "has_url": bool(str(parsed.get("url") or "").strip()),
        "pt_present": bool(str(parsed.get("passport_ticket") or "").strip()),
        "vt_present": bool(str(parsed.get("verify_ticket") or "").strip()),
        "keys": sorted(str(k) for k in parsed.keys())[:20],
    }


@dataclass(frozen=True, slots=True)
class PassportOperationResult:
    """Unified outcome of any Passport login, signup, OTP check, or recovery step."""

    success: bool
    step: str
    user_id: str = ""
    sec_user_id: str = ""
    username: str = ""
    session_id: str = field(default="", repr=False)
    x_tt_token: str = field(default="", repr=False)
    ticket: str = field(default="", repr=False)
    passport_ticket_2fa: str = field(default="", repr=False)
    verify_ticket_2fa: str = field(default="", repr=False)
    idv_decision_conf: dict[str, Any] = field(default_factory=dict, repr=False)
    challenge: ChallengeInterceptReport | None = None
    diagnostic: PassportDiagnosticVerdict | None = None
    error_code: int = 0
    error_message: str = ""
    raw_response: dict[str, Any] = field(default_factory=dict, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TikTokPassportAuthSuite:
    """Bytecode-exact (`classes15.dex` + `classes6.dex`) Passport Login, Registration & Recovery Engine.

    All requests run through `sdk.prepare_catalog_request()` -> `StoreRegionPassportEnricher` ->
    `UnidbgSigner` + `TicketGuard v3` -> `DeviceStore` token harvesting.
    """

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager
        self.turing = TikTokChallengeAndTuringSuite(sdk)

    def _parse_auth_resp(self, resp: ApiResponse, step: str) -> PassportOperationResult:
        harvested = self.sdk._harvest_response_security_keys(resp)
        idv_conf = _parse_idv_decision_header(getattr(resp, "headers", None))
        chall = self.turing.inspect_response(resp)
        raw = resp.json_data if isinstance(resp.json_data, dict) else {}
        inner = raw.get("data") if isinstance(raw.get("data"), dict) else {}
        msg = str(raw.get("message") or "").strip().lower()
        err_code = int(inner.get("error_code") or raw.get("error_code") or 0)
        if resp.status_code == 407:
            err_desc = "Proxy từ chối xác thực (HTTP 407 — sai tài khoản/mật khẩu hoặc IP chưa được cấp phép)"
        elif resp.status_code in (502, 503, 504) and not raw:
            err_desc = f"Proxy hoặc máy chủ TikTok trả lỗi HTTP {resp.status_code} (thân rỗng)"
        else:
            detail_msg = str(
                inner.get("description")
                or inner.get("prompt")
                or inner.get("error_msg")
                or raw.get("description")
                or ""
            ).strip()
            raw_msg = str(raw.get("message") or "").strip()
            if detail_msg:
                err_desc = detail_msg
            elif err_code != 0:
                err_desc = f"{step} failed (error_code={err_code}, http={resp.status_code})"
            elif raw_msg and raw_msg.lower() != "error":
                err_desc = raw_msg
            elif resp.error:
                err_desc = str(resp.error)
            elif not raw:
                err_desc = f"Empty response body (HTTP {resp.status_code})"
            else:
                err_desc = f"{step} failed (http={resp.status_code}, message=error)"
        diag_method = "email" if "email" in step else "mobile"
        diag_verdict = TikTokPassportDiagnostics.analyze_response(
            resp.status_code,
            raw if raw else "",
            method=diag_method,
            context=step,
            emit_log=False,
        )

        if chall.is_challenge:
            return PassportOperationResult(
                success=False,
                step="challenge_required",
                challenge=chall,
                diagnostic=diag_verdict,
                error_code=chall.error_code,
                error_message=chall.message,
                raw_response=raw,
            )

        uid = str(inner.get("user_id") or inner.get("user_id_str") or "").strip()
        sec_uid = str(
            inner.get("sec_user_id")
            or harvested.get("x_tt_store_sec_uid")
            or ""
        ).strip()
        if uid and sec_uid:
            self.sdk.bind_sec_uid(uid, sec_uid)

        cookies = {**self.sdk.cookie_jar.export_dict(), **self.sdk.client.export_cookies()}
        sess_id = str(inner.get("session_key") or cookies.get("sessionid") or "").strip()
        ticket_out = str(inner.get("ticket") or inner.get("email_ticket") or "").strip()
        p_tkt = str(inner.get("passport_ticket") or "").strip()
        v_tkt = str(inner.get("verify_ticket") or "").strip()
        uname = str(
            inner.get("username")
            or inner.get("unique_id")
            or inner.get("login_name")
            or inner.get("screen_name")
            or inner.get("name")
            or ""
        ).strip()

        from .cookie_bridge import detect_banned_account_payload

        is_banned, ban_code, ban_msg = detect_banned_account_payload(
            raw,
            error_code=err_code,
            error_message=err_desc,
        )
        if is_banned:
            return PassportOperationResult(
                success=False,
                step="account_banned",
                user_id=uid,
                sec_user_id=sec_uid,
                username=uname,
                session_id="",
                x_tt_token="",
                challenge=chall,
                diagnostic=diag_verdict,
                error_code=ban_code or 1024,
                error_message=ban_msg,
                raw_response=raw,
            )

        # Never classify an empty response body (HTTP 200 content-length: 0 / x-janus-info) as success
        ok = (
            resp.status_code == 200
            and bool(raw)
            and (msg == "success" or (not msg and bool(inner) and err_code == 0))
            and err_code == 0
        )
        return PassportOperationResult(
            success=ok,
            step=step if ok else f"{step}_failed",
            user_id=uid,
            sec_user_id=sec_uid,
            username=uname,
            session_id=sess_id,
            x_tt_token=self.sdk._x_tt_token,
            ticket=ticket_out,
            passport_ticket_2fa=p_tkt,
            verify_ticket_2fa=v_tkt,
            idv_decision_conf=idv_conf,
            challenge=chall,
            diagnostic=diag_verdict,
            error_code=err_code or (0 if ok else (resp.status_code if not raw else err_code)),
            error_message="" if ok else err_desc,
            raw_response=raw,
        )

    # --- Password Login (1024-bit RSA PKCS#1 v1.5 or Dalvik DW5.LIZIZ XOR-5 mix_mode=1) ---

    def _execute_passport_with_failover(
        self,
        prepare_fn: Callable[[str | None], dict[str, Any]],
    ) -> ApiResponse:
        from urllib.parse import urlparse
        from .api_catalog import validate_tiktok_https_base_url

        def _extract_trusted_redirect_host(resp_obj: ApiResponse) -> str | None:
            if resp_obj.status_code not in (301, 302, 307, 308):
                return None
            raw_loc = ""
            for k, v in (resp_obj.headers or {}).items():
                if str(k).lower() == "location":
                    raw_loc = str(v or "").strip()
                    break
            if not raw_loc:
                return None
            if raw_loc.startswith("//"):
                raw_loc = f"https:{raw_loc}"
            try:
                raw_pu = urlparse(raw_loc)
                if raw_pu.scheme.lower() != "https" or not raw_pu.netloc or raw_pu.username or raw_pu.password:
                    return None
                base_cand = f"https://{raw_pu.netloc}"
                validated = validate_tiktok_https_base_url(base_cand, allow_loopback=False)
                pu = urlparse(validated)
                h = (pu.hostname or "").lower()
                if h.endswith((".tiktokv.com", ".tiktokv.eu", ".tiktokv.us")):
                    return f"{pu.scheme}://{pu.netloc}"
            except ValueError:
                return None
            return None

        def _follow_trusted_redirects(initial_resp: ApiResponse) -> ApiResponse:
            cur = initial_resp
            for _ in range(2):
                redir_host = _extract_trusted_redirect_host(cur)
                if not redir_host:
                    break
                self.sdk._device_redirect_info = ""
                redir_req = prepare_fn(redir_host)
                cur = self.sdk.client.execute(redir_req)
                self.sdk._harvest_response_security_keys(cur)
            return cur

        req = prepare_fn(None)
        resp = self.sdk.client.execute(req)
        self.sdk._harvest_response_security_keys(resp)
        resp = _follow_trusted_redirects(resp)

        is_redirect_empty = resp.status_code in (301, 302, 307, 308) and not resp.body
        if (resp.status_code != 200 and not is_redirect_empty) or resp.body:
            return resp
        parsed = urlparse(str(req.get("url") or ""))
        current_host = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else ""
        prev_redirect_info = str(getattr(self.sdk, "_device_redirect_info", "") or "")
        succeeded_alt = False
        try:
            for alt_host in (HOST_AMER_USEAST2A, HOST_EU_CLOVER_NO1A, HOST_APAC_ALISG, HOST_AMER_USEAST1A):
                if alt_host == current_host:
                    continue
                self.sdk._device_redirect_info = ""
                alt_req = prepare_fn(alt_host)
                alt_resp = self.sdk.client.execute(alt_req)
                self.sdk._harvest_response_security_keys(alt_resp)
                alt_resp = _follow_trusted_redirects(alt_resp)
                if alt_resp.body or (alt_resp.status_code != 200 and alt_resp.status_code not in (301, 302, 307, 308)):
                    succeeded_alt = bool(alt_resp.body)
                    return alt_resp
        finally:
            if not succeeded_alt and prev_redirect_info and not getattr(self.sdk, "_device_redirect_info", ""):
                self.sdk._device_redirect_info = prev_redirect_info
        return resp

    def prepare_password_login(
        self,
        username_or_email: str,
        password: str,
        *,
        bdturing_verify_ticket: str = "",
        verify_ticket: str = "",
        not_login_ticket: str = "",
        captcha: str = "",
        profile_key: str = "",
        password_cipher: str = "xor5",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        from .passport_native_auth import classify_login_identifier

        use_xor5 = password_cipher.strip().lower() == "xor5"
        enc_pwd = xor5_hex_encode(password) if use_xor5 else self.sdk.password_encryptor.encrypt(password)
        field_name, norm_val = classify_login_identifier(username_or_email)
        payload: dict[str, Any] = {
            "mix_mode": "1",
            field_name: xor5_hex_encode(norm_val),
            "password": enc_pwd,
            "account_sdk_source": "app",
            "multi_login": "1",
        }
        if verify_ticket:
            payload["verify_ticket"] = verify_ticket
        if not_login_ticket:
            payload["not_login_ticket"] = not_login_ticket
        if captcha:
            payload["captcha"] = captcha
        if profile_key:
            payload["profile_key"] = profile_key
        return self.sdk.prepare_catalog_request(
            "passport_user_login",
            payload=payload,
            host=host,
            bdturing_verify_ticket=bdturing_verify_ticket,
            ts=ts,
        )

    def login_with_password(
        self,
        username_or_email: str,
        password: str,
        *,
        bdturing_verify_ticket: str = "",
        verify_ticket: str = "",
        not_login_ticket: str = "",
        captcha: str = "",
        profile_key: str = "",
        password_cipher: str = "xor5",
        run_pre_login: bool = True,
    ) -> PassportOperationResult:
        if (
            run_pre_login
            and not verify_ticket
            and not not_login_ticket
            and not captcha
            and not getattr(self.sdk, "_ttp_redirect_host", "")
            and hasattr(self.sdk, "native_auth")
        ):
            self.sdk.native_auth.run_pre_login_region_and_check(username_or_email)
        resp = self._execute_passport_with_failover(
            lambda h: self.prepare_password_login(
                username_or_email,
                password,
                bdturing_verify_ticket=bdturing_verify_ticket,
                verify_ticket=verify_ticket,
                not_login_ticket=not_login_ticket,
                captcha=captcha,
                profile_key=profile_key,
                password_cipher=password_cipher,
                host=h,
            )
        )
        return self._parse_auth_resp(resp, "password_login")

    # --- Send OTP Code (Email C1404Tob.LJIIJ / Mobile send_code/v1 with XOR-5) ---

    def prepare_send_otp_code(
        self,
        spec: AccountOnboardingSpec,
        *,
        verify_ticket: str = "",
        passport_ticket: str = "",
        not_login_ticket: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        if spec.registration_method.lower() == "mobile":
            formatted_mobile = format_mobile_for_bytecode(spec.identifier, spec.country_calling_code)
            scene = spec.scene_code or MOBILE_SCENE_REGISTER
            mob_payload: dict[str, Any] = {
                "mobile": xor5_hex_encode(formatted_mobile),
                "type": xor5_hex_encode(scene),
                "unbind_exist": xor5_hex_encode("0"),
                "mix_mode": "1",
                "check_register": "0",
                "is6Digits": "1",
                "auto_read": "1",
            }
            if verify_ticket:
                mob_payload["verify_ticket"] = verify_ticket
            if passport_ticket:
                mob_payload["passport_ticket"] = passport_ticket
            if not_login_ticket:
                mob_payload["not_login_ticket"] = not_login_ticket
            return self.sdk.prepare_catalog_request(
                "passport_mobile_send_code",
                payload=mob_payload,
                host=host,
                bdturing_verify_ticket=spec.bdturing_verify_ticket,
                ts=ts,
            )

        if spec.scene_code:
            scene = spec.scene_code
        elif verify_ticket:
            scene = EMAIL_SCENE_2SV_VERIFY
        elif passport_ticket:
            scene = EMAIL_SCENE_PASSPORT_TICKET_VERIFY
        else:
            scene = EMAIL_SCENE_SIGNUP
        em_theme = (
            "0"
            if (verify_ticket and not passport_ticket and scene == EMAIL_SCENE_2SV_VERIFY)
            else "2"
        )
        em_payload: dict[str, Any] = {
            "type": xor5_hex_encode(scene),
            "rule_strategies": "2",
            "email_theme": em_theme,
            "mix_mode": "1",
            "fixed_mix_mode": "1",
            "account_sdk_source": "app",
            "multi_login": "1",
        }
        clean_identifier = spec.identifier.strip()
        if clean_identifier:
            em_payload["email"] = xor5_hex_encode(clean_identifier)
        if not verify_ticket and not passport_ticket:
            em_payload["use_passport_ticket"] = "1"
        if verify_ticket:
            em_payload["verify_ticket"] = verify_ticket
        if passport_ticket:
            em_payload["passport_ticket"] = passport_ticket
        if not_login_ticket:
            em_payload["not_login_ticket"] = not_login_ticket
        return self.sdk.prepare_catalog_request(
            "passport_email_send_code",
            payload=em_payload,
            host=host,
            bdturing_verify_ticket=spec.bdturing_verify_ticket,
            ts=ts,
        )

    def send_otp_code(
        self,
        spec: AccountOnboardingSpec,
        *,
        verify_ticket: str = "",
        passport_ticket: str = "",
        not_login_ticket: str = "",
        send_applog_warmup: bool = False,
    ) -> PassportOperationResult:
        if send_applog_warmup and self.sdk.device_id:
            self.sdk.send_browsing_precondition()
        resp = self._execute_passport_with_failover(
            lambda h: self.prepare_send_otp_code(
                spec,
                verify_ticket=verify_ticket,
                passport_ticket=passport_ticket,
                not_login_ticket=not_login_ticket,
                host=h,
            )
        )
        return self._parse_auth_resp(resp, "code_sent")

    # --- Check Email OTP Code -> data.ticket (C1403Toa.LJ + C1287Tmi rules_version=v2) ---

    def prepare_check_email_code(
        self,
        email: str,
        otp_code: str,
        *,
        scene_code: str = EMAIL_SCENE_VERIFY_RECOVER,
        verify_ticket: str = "",
        passport_ticket: str = "",
        not_login_ticket: str = "",
        bdturing_verify_ticket: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "email": xor5_hex_encode(email) if email else "",
            "code": xor5_hex_encode(otp_code),
            "type": xor5_hex_encode(scene_code),
            "mix_mode": "1",
            "fixed_mix_mode": "1",
            "rules_version": "v2",
        }
        if verify_ticket:
            payload["verify_ticket"] = verify_ticket
        if passport_ticket:
            payload["passport_ticket"] = passport_ticket
        if not_login_ticket:
            payload["not_login_ticket"] = not_login_ticket
        return self.sdk.prepare_catalog_request(
            "passport_email_check_code",
            payload=payload,
            host=host,
            bdturing_verify_ticket=bdturing_verify_ticket,
            ts=ts,
        )

    def check_email_code(
        self,
        email: str,
        otp_code: str,
        *,
        scene_code: str = EMAIL_SCENE_VERIFY_RECOVER,
        verify_ticket: str = "",
        passport_ticket: str = "",
        not_login_ticket: str = "",
        bdturing_verify_ticket: str = "",
    ) -> PassportOperationResult:
        resp = self._execute_passport_with_failover(
            lambda h: self.prepare_check_email_code(
                email,
                otp_code,
                scene_code=scene_code,
                verify_ticket=verify_ticket,
                passport_ticket=passport_ticket,
                not_login_ticket=not_login_ticket,
                bdturing_verify_ticket=bdturing_verify_ticket,
                host=h,
            )
        )
        return self._parse_auth_resp(resp, "check_code")

    # --- Direct Email Code Login (C1353Tnm.LIZ, type=13 -> shortest OTP to sessionid) ---

    def prepare_email_code_login(
        self,
        email: str,
        otp_code: str,
        *,
        bdturing_verify_ticket: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_email_code_login",
            payload={
                "email": xor5_hex_encode(email),
                "code": xor5_hex_encode(otp_code),
                "type": xor5_hex_encode(EMAIL_SCENE_CODE_LOGIN),
                "mix_mode": "1",
            },
            host=host,
            bdturing_verify_ticket=bdturing_verify_ticket,
            ts=ts,
        )

    def login_with_email_code(
        self,
        email: str,
        otp_code: str,
        *,
        bdturing_verify_ticket: str = "",
    ) -> PassportOperationResult:
        resp = self._execute_passport_with_failover(
            lambda h: self.prepare_email_code_login(
                email,
                otp_code,
                bdturing_verify_ticket=bdturing_verify_ticket,
                host=h,
            )
        )
        return self._parse_auth_resp(resp, "email_code_login")

    # --- Register Verify Login (Email C1403Toa.LJIIIZ / Mobile sms_login_only) ---

    def prepare_register_verify_login(
        self,
        spec: AccountOnboardingSpec,
        *,
        ticket: str = "",
        ts: int | None = None,
    ) -> dict[str, Any]:
        if spec.registration_method.lower() == "mobile":
            formatted_mobile = format_mobile_for_bytecode(spec.identifier, spec.country_calling_code)
            payload: dict[str, Any] = {
                "mobile": xor5_hex_encode(formatted_mobile),
                "code": xor5_hex_encode(spec.verification_code),
                "mix_mode": "1",
                "verify_reused_mobile": "true",
            }
            if spec.password:
                payload["password"] = xor5_hex_encode(spec.password)
            if ticket:
                payload["ticket"] = ticket
            return self.sdk.prepare_catalog_request(
                "passport_mobile_sms_login_only",
                payload=payload,
                bdturing_verify_ticket=spec.bdturing_verify_ticket,
                ts=ts,
            )

        e_payload: dict[str, Any] = {
            "email": xor5_hex_encode(spec.identifier),
            "code": xor5_hex_encode(spec.verification_code),
            "type": xor5_hex_encode(spec.scene_code or "1"),
            "mix_mode": "1",
            "fixed_mix_mode": "1",
        }
        if spec.birthday:
            e_payload["birthday"] = spec.birthday
        if spec.birthday_type:
            e_payload["birthday_type"] = spec.birthday_type
        return self.sdk.prepare_catalog_request(
            "passport_email_register_verify_login",
            payload=e_payload,
            bdturing_verify_ticket=spec.bdturing_verify_ticket,
            ts=ts,
        )

    def prepare_sms_login_continue(
        self,
        spec: AccountOnboardingSpec,
        sms_code_key: str,
        *,
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Build /passport/mobile/sms_login_continue/ request per X/C75690Tmv + X/C75804Tol.LJFF."""
        formatted_mobile = format_mobile_for_bytecode(spec.identifier, spec.country_calling_code)
        payload: dict[str, Any] = {
            "mobile": xor5_hex_encode(formatted_mobile),
            "sms_code_key": xor5_hex_encode(sms_code_key),
            "mix_mode": "1",
            "multi_signup": "0",
        }
        if spec.birthday:
            payload["birthday"] = spec.birthday
        if spec.birthday_type:
            payload["birthday_type"] = spec.birthday_type
        return self.sdk.prepare_catalog_request(
            "passport_mobile_sms_login_continue",
            payload=payload,
            host=host,
            bdturing_verify_ticket=spec.bdturing_verify_ticket,
            ts=ts,
        )

    def sms_login_continue(
        self,
        spec: AccountOnboardingSpec,
        sms_code_key: str,
    ) -> PassportOperationResult:
        """Complete new phone signup after /passport/mobile/sms_login_only/ returns 1011 + sms_code_key."""
        resp = self._execute_passport_with_failover(
            lambda h: self.prepare_sms_login_continue(spec, sms_code_key, host=h)
        )
        return self._parse_auth_resp(resp, "sms_login_continue")

    def register_verify_login(
        self,
        spec: AccountOnboardingSpec,
        *,
        ticket: str = "",
    ) -> PassportOperationResult:
        req = self.prepare_register_verify_login(spec, ticket=ticket)
        resp = self.sdk.client.execute(req)
        result = self._parse_auth_resp(resp, "registered")
        if (
            not result.success
            and spec.registration_method.lower() == "mobile"
            and result.error_code == 1011
        ):
            raw_data = result.raw_response.get("data") if isinstance(result.raw_response, dict) else {}
            sms_code_key = str((raw_data or {}).get("sms_code_key") or "").strip()
            if sms_code_key:
                return self.sms_login_continue(spec, sms_code_key)
        return result

    # --- Password Reset by Email Ticket (C1403Toa.LIZ: XOR-5 password + RAW ticket) ---

    def prepare_reset_password_by_email_ticket(
        self,
        ticket: str,
        new_password: str,
        *,
        bdturing_verify_ticket: str = "",
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_password_reset_by_email_ticket",
            payload={
                "password": xor5_hex_encode(new_password),
                "ticket": ticket,  # RAW string per Dalvik C1403Toa.LIZ line 81
                "mix_mode": "1",
            },
            bdturing_verify_ticket=bdturing_verify_ticket,
            ts=ts,
        )

    def reset_password_by_email_ticket(
        self,
        ticket: str,
        new_password: str,
        *,
        bdturing_verify_ticket: str = "",
    ) -> PassportOperationResult:
        req = self.prepare_reset_password_by_email_ticket(
            ticket,
            new_password,
            bdturing_verify_ticket=bdturing_verify_ticket,
        )
        resp = self.sdk.client.execute(req)
        return self._parse_auth_resp(resp, "reset_by_email_ticket")

    # --- Bind Password (/passport/password/set/) & Username (/passport/login_name/update/) ---

    def prepare_set_password(
        self,
        password: str,
        *,
        bdturing_verify_ticket: str = "",
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_password_set",
            payload={
                "password": xor5_hex_encode(password),
                "mix_mode": "1",
                "rules_version": "v2",
                "account_sdk_source": "app",
                "multi_login": "1",
            },
            bdturing_verify_ticket=bdturing_verify_ticket,
            ts=ts,
        )

    def set_password(self, password: str) -> PassportOperationResult:
        resp = self.sdk.client.execute(self.prepare_set_password(password))
        return self._parse_auth_resp(resp, "password_set")

    def prepare_update_username(
        self,
        desired_username: str,
        *,
        bdturing_verify_ticket: str = "",
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_login_name_update",
            payload={
                "login_name": desired_username,
                "is_from_nickname": "true",
                "account_sdk_source": "app",
                "multi_login": "1",
            },
            bdturing_verify_ticket=bdturing_verify_ticket,
            ts=ts,
        )

    def update_username(self, desired_username: str) -> PassportOperationResult:
        resp = self.sdk.client.execute(self.prepare_update_username(desired_username))
        return self._parse_auth_resp(resp, "username_set")


# ============================================================================
# 3. TWO-STEP VERIFICATION (2FA), TOTP AUTHENTICATOR & FIDO2 PASSKEY SUITE
# ============================================================================

@dataclass(frozen=True, slots=True)
class TwoStepVerificationOutcome:
    """Normalized result of a 2FA, TOTP, or FIDO2 Passkey management call."""

    success: bool
    step: str
    available_ways: tuple[str, ...] = ()
    enabled_ways: tuple[str, ...] = ()
    totp_secret: str = ""
    totp_uri: str = ""
    fido2_options: dict[str, Any] = field(default_factory=dict)
    needs_challenge: bool = False
    challenge: ChallengeInterceptReport | None = None
    error_code: int = 0
    error_message: str = ""
    raw_response: dict[str, Any] = field(default_factory=dict)


class TikTokTwoStepAndPasskeySuite:
    """ByteDance Passport `TwoStepAuthApi`, TOTP v2, and WebAuthn/FIDO2 Passkey Manager (`classes15.dex`).

    AgentShield invariant: mutating 2FA actions (`add_verification`, `remove_verification`, `remove_all`)
    require an explicit caller-supplied `verify_ticket` from a completed `safe_verify` challenge.
    """

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager
        self.turing = TikTokChallengeAndTuringSuite(sdk)

    def _eval_2fa(self, resp: ApiResponse, step: str) -> TwoStepVerificationOutcome:
        self.sdk._harvest_response_security_keys(resp)
        chall = self.turing.inspect_response(resp)
        raw = resp.json_data if isinstance(resp.json_data, dict) else {}
        inner = raw.get("data") if isinstance(raw.get("data"), dict) else {}
        err_code = int(inner.get("error_code") or raw.get("error_code") or 0)
        err_desc = str(inner.get("description") or raw.get("message") or resp.error)

        if chall.is_challenge:
            return TwoStepVerificationOutcome(
                success=False,
                step="challenge_required",
                needs_challenge=True,
                challenge=chall,
                error_code=chall.error_code,
                error_message=chall.message,
                raw_response=raw,
            )

        ways_raw = inner.get("verify_ways") or inner.get("two_step_verify_ways") or []
        ways = tuple(str(w) for w in ways_raw) if isinstance(ways_raw, list) else ()
        ok = resp.status_code == 200 and err_code == 0
        return TwoStepVerificationOutcome(
            success=ok,
            step=step if ok else f"{step}_failed",
            available_ways=ways if step == "available_ways" else (),
            enabled_ways=ways if step == "verification_list" else (),
            totp_secret=str(inner.get("totp_secret") or inner.get("secret") or inner.get("key_uri_secret") or ""),
            totp_uri=str(inner.get("totp_key_uri") or inner.get("key_uri") or inner.get("otpauth_uri") or ""),
            fido2_options=inner.get("public_key_options") if isinstance(inner.get("public_key_options"), dict) else inner,
            error_code=err_code,
            error_message="" if ok else err_desc,
            raw_response=raw,
        )

    def prepare_list_available_ways(self, *, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request("passport_2fa_available_ways", ts=ts)

    def list_available_ways(self) -> TwoStepVerificationOutcome:
        return self._eval_2fa(self.sdk.call_catalog("passport_2fa_available_ways"), "available_ways")

    def prepare_get_verification_list(self, *, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request("passport_2fa_get_list", ts=ts)

    def get_verification_list(self) -> TwoStepVerificationOutcome:
        return self._eval_2fa(self.sdk.call_catalog("passport_2fa_get_list"), "verification_list")

    def prepare_add_verification(
        self,
        verify_way: str,
        verify_ticket: str,
        *,
        is_default: int = 1,
        ts: int | None = None,
    ) -> dict[str, Any]:
        if not verify_ticket:
            raise ValueError("AgentShield: caller must supply a valid safe_verify verify_ticket")
        eff_way = "totp_verify" if verify_way.strip().lower() == "totp" else verify_way
        return self.sdk.prepare_catalog_request(
            "passport_2fa_add",
            payload={
                "verify_ticket": verify_ticket,
                "verify_way": eff_way,
                "is_default": str(int(is_default)),
            },
            ts=ts,
        )

    def add_verification(self, verify_way: str, verify_ticket: str) -> TwoStepVerificationOutcome:
        if not verify_ticket:
            return TwoStepVerificationOutcome(
                success=False,
                step="verify_ticket_required",
                error_message="verify_ticket required from a completed safe_verify challenge",
            )
        req = self.prepare_add_verification(verify_way, verify_ticket)
        return self._eval_2fa(self.sdk.client.execute(req), "verification_added")

    def prepare_remove_verification(
        self,
        verify_way: str,
        verify_ticket: str,
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        if not verify_ticket:
            raise ValueError("AgentShield: caller must supply a valid safe_verify verify_ticket")
        return self.sdk.prepare_catalog_request(
            "passport_2fa_remove",
            payload={"verify_way": verify_way, "verify_ticket": verify_ticket},
            ts=ts,
        )

    def prepare_totp_register_v2(self, verify_ticket: str, *, ts: int | None = None) -> dict[str, Any]:
        if not verify_ticket:
            raise ValueError("AgentShield: caller must supply verify_ticket for TOTP registration")
        return self.sdk.prepare_catalog_request(
            "passport_totp_register_v2",
            payload={
                "aid": str(self.sdk.client.aid),
                "device_id": str(self.sdk.device_id or "0"),
                "verify_ticket": verify_ticket,
            },
            ts=ts,
        )

    def prepare_totp_bind_verify(
        self,
        totp_code: str,
        verify_ticket: str = "",
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        del verify_ticket
        return self.sdk.prepare_catalog_request(
            "passport_totp_bind_verify",
            payload={"aid": str(self.sdk.client.aid), "code": str(totp_code).strip()},
            ts=ts,
        )

    def prepare_totp_verify_without_login(
        self,
        totp_code: str,
        *,
        verify_ticket: str = "",
        passport_ticket: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `POST /passport/totp/verify_without_login/` (`TwoStepAuthApi.java`):
        `aid=1233` and 6-digit plaintext `code` (NO XOR-5, NO `mix_mode=1`, NO fake ticket header)."""
        payload: dict[str, Any] = {
            "aid": "1233",
            "code": str(totp_code).strip(),
        }
        eff_ticket = verify_ticket or passport_ticket
        if eff_ticket:
            payload["verify_ticket"] = eff_ticket
        return self.sdk.prepare_catalog_request(
            "passport_totp_verify_without_login",
            payload=payload,
            host=host,
            ts=ts,
        )

    def prepare_fido2_begin_registration(self, *, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_fido2_begin_registration",
            payload={"entrance": "account_settings"},
            ts=ts,
        )


# ============================================================================
# 4. DIRECT MESSAGING, FRONTIER IM (0xFEED) & CREATOR INBOX SUITE
# ============================================================================

@dataclass(frozen=True, slots=True)
class IMCloudTokenInfo:
    token: str
    expire_at: int
    frontier_hosts: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class CreatorInboxThread:
    conversation_id: str
    sender_nickname: str
    last_message: str
    unread_count: int
    updated_time: int


class TikTokMessagingAndInboxSuite:
    """Direct Messaging, Frontier `0xFEED` binary framing (`FrontierBinaryFrame`), and Creator Inbox Suite."""

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager

    def encode_frontier_im_frame(
        self,
        payload: bytes,
        *,
        service_id: int = 1015,
        cmd: int = 1,
        seq_id: int = 1,
        log_id: int = 100001,
        compress_payload: bool = True,
    ) -> bytes:
        """Encode a Frontier `0xFEED` binary WebSocket frame reusing `src/ttencrypt.py:FrontierBinaryFrame`."""
        frame = FrontierBinaryFrame(
            service_id=service_id,
            cmd=cmd,
            seq_id=seq_id,
            log_id=log_id,
            payload=payload,
        )
        return frame.encode(compress_payload=compress_payload)

    def decode_frontier_im_frame(self, wire_bytes: bytes) -> FrontierBinaryFrame:
        return FrontierBinaryFrame.decode(wire_bytes)

    def build_client_ack_payload(self, conversation_id: str, server_message_id: str, *, ack_ts: int | None = None) -> dict[str, Any]:
        return {
            "cmd": 102,
            "conversation_id": conversation_id,
            "server_message_id": server_message_id,
            "ack_time": ack_ts if ack_ts is not None else int(time.time()),
        }

    def prepare_fetch_cloud_token(self, *, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request("im_cloud_token", ts=ts)

    def prepare_send_direct_message(
        self,
        conversation_id: str,
        text: str,
        *,
        content_type: int = 7,
        client_message_id: str = "",
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `/im/v1/send_message/` JSON request; `DirectMessageFrontierTokenEnricher` automatically
        injects `client_time` and `x-tt-dm-token` before MetaSec signing."""
        msg_id = client_message_id or str(uuid.uuid4())
        return self.sdk.prepare_catalog_request(
            "im_send_message",
            payload={
                "conversation_id": conversation_id,
                "content_type": content_type,
                "text": text,
                "client_message_id": msg_id,
            },
            ts=ts,
        )

    def send_direct_message(self, conversation_id: str, text: str) -> ApiResponse:
        req = self.prepare_send_direct_message(conversation_id, text)
        resp = self.sdk.client.execute(req)
        self.sdk._harvest_response_security_keys(resp)
        return resp

    def prepare_mark_conversation_read(
        self,
        conversation_id: str,
        read_index: int,
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "im_mark_read",
            payload={"conversation_id": conversation_id, "read_index": int(read_index)},
            ts=ts,
        )

    def prepare_creator_inbox_list(
        self,
        *,
        cursor: int = 0,
        count: int = 10,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "im_creator_inbox_list",
            params={"cursor": str(cursor), "count": str(count)},
            ts=ts,
        )

    @staticmethod
    def parse_creator_inbox_response(raw_resp: dict[str, Any]) -> tuple[list[CreatorInboxThread], bool, int]:
        data = raw_resp.get("data") if isinstance(raw_resp.get("data"), dict) else {}
        convs = data.get("conversations") if isinstance(data.get("conversations"), list) else []
        threads = [
            CreatorInboxThread(
                conversation_id=str(c.get("conversation_id") or ""),
                sender_nickname=str(c.get("sender_nickname") or ""),
                last_message=str(c.get("last_message") or ""),
                unread_count=int(c.get("unread_count") or 0),
                updated_time=int(c.get("updated_time") or 0),
            )
            for c in convs
            if isinstance(c, dict)
        ]
        return threads, bool(data.get("has_more", False)), int(data.get("next_cursor") or 0)


# ============================================================================
# 5. LIVE STREAMING (WEBCAST, WEBRTC LIVECORE & GIFT / CO-HOST PARSER) SUITE
# ============================================================================

class LiveWebcastEventType(str, Enum):
    CHAT = "chat"
    GIFT = "gift"
    LIKE = "like"
    MEMBER_ENTER = "member_enter"
    COHOST_PK = "cohost_pk"
    ROOM_CLOSE = "room_close"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class LiveWebcastEvent:
    event_type: LiveWebcastEventType
    msg_id: str = ""
    user_id: str = ""
    nickname: str = ""
    content: str = ""
    gift_id: str = ""
    gift_name: str = ""
    gift_count: int = 0
    diamond_count: int = 0
    like_count: int = 0
    battle_id: str = ""
    timestamp: int = 0


@dataclass(frozen=True, slots=True)
class WebRtcLiveCoreSession:
    room_id: str
    stream_session_id: str
    role: str
    webrtc_url: str
    sdk_version: str = "1.32.0"
    log_id: str = ""

    def to_headers(self) -> dict[str, str]:
        return {
            "stream-session-id": self.stream_session_id,
            "x-tt-webrtc-role": self.role,
            "x-tt-logid": self.log_id,
            "x-live-sdk-version": self.sdk_version,
        }


class TikTokLiveWebcastSuite:
    """Live Webcast room entry, chat, likes, diamond gifts, WebRTC LiveCore & IM event parser.

    Automatically enriched by `LiveWebcastTelemetryEnricher` (`webcast_sdk_version=3560`,
    8-key Cronet `current_network_quality_info`, `x-live-ticket`, `x-live-sdk-version`).
    """

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager

    def build_webrtc_session(
        self,
        room_id: str,
        *,
        stream_session_id: str = "",
        role: str = "viewer",
    ) -> WebRtcLiveCoreSession:
        sess = stream_session_id or f"stream_sess_{uuid.uuid4().hex[:16]}"
        return WebRtcLiveCoreSession(
            room_id=room_id,
            stream_session_id=sess,
            role=role,
            webrtc_url=f"webrtc://pull-flv-l16.tiktokcdn.com/live/{room_id}.flv?stream_id={sess}",
            sdk_version="1.32.0",
            log_id=f"log_webrtc_{uuid.uuid4().hex[:16]}",
        )

    def prepare_enter_room(
        self,
        room_id: str,
        anchor_id: str,
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "live_enter_room",
            params={"room_id": str(room_id), "anchor_id": str(anchor_id)},
            payload={"room_id": str(room_id), "anchor_id": str(anchor_id), "pack_level": "4"},
            ts=ts,
        )

    def prepare_send_live_chat(
        self,
        room_id: str,
        content: str,
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "live_send_chat",
            payload={"room_id": str(room_id), "content": str(content)},
            ts=ts,
        )

    def prepare_send_live_like(
        self,
        room_id: str,
        count: int = 1,
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "live_send_like",
            payload={"room_id": str(room_id), "count": str(int(count))},
            ts=ts,
        )

    def prepare_send_live_gift(
        self,
        room_id: str,
        gift_id: str,
        *,
        to_anchor_id: str,
        count: int = 1,
        diamond_cost: int = 1,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "live_send_gift",
            payload={
                "room_id": str(room_id),
                "gift_id": str(gift_id),
                "gift_count": str(int(count)),
                "diamond_count": str(int(diamond_cost * count)),
                "to_user_id": str(to_anchor_id),
            },
            ts=ts,
        )

    @staticmethod
    def parse_webcast_im_events(payload: bytes | str | dict[str, Any]) -> list[LiveWebcastEvent]:
        if isinstance(payload, bytes):
            data = json.loads(payload.decode("utf-8"))
        elif isinstance(payload, str):
            data = json.loads(payload)
        else:
            data = payload

        events: list[LiveWebcastEvent] = []
        for m in data.get("messages", []):
            if not isinstance(m, dict):
                continue
            raw_t = str(m.get("msg_type") or "")
            if "ChatMessage" in raw_t:
                ev_t = LiveWebcastEventType.CHAT
            elif "GiftMessage" in raw_t:
                ev_t = LiveWebcastEventType.GIFT
            elif "LikeMessage" in raw_t:
                ev_t = LiveWebcastEventType.LIKE
            elif "MemberMessage" in raw_t:
                ev_t = LiveWebcastEventType.MEMBER_ENTER
            elif "LinkMic" in raw_t or "Battle" in raw_t:
                ev_t = LiveWebcastEventType.COHOST_PK
            elif "ControlMessage" in raw_t:
                ev_t = LiveWebcastEventType.ROOM_CLOSE
            else:
                ev_t = LiveWebcastEventType.UNKNOWN
            events.append(
                LiveWebcastEvent(
                    event_type=ev_t,
                    msg_id=str(m.get("msg_id") or ""),
                    user_id=str(m.get("user_id") or ""),
                    nickname=str(m.get("nickname") or ""),
                    content=str(m.get("content") or ""),
                    gift_id=str(m.get("gift_id") or ""),
                    gift_name=str(m.get("gift_name") or ""),
                    gift_count=int(m.get("gift_count") or 0),
                    diamond_count=int(m.get("diamond_count") or 0),
                    like_count=int(m.get("like_count", m.get("count", 0)) or 0),
                    battle_id=str(m.get("battle_id") or ""),
                    timestamp=int(m.get("timestamp") or 0),
                )
            )
        return events


# ============================================================================
# 6. TIKTOK SHOP & OEC GLOBAL E-COMMERCE SUITE
# ============================================================================

@dataclass(frozen=True, slots=True)
class ShopOrderSkuItem:
    product_id: str
    sku_id: str
    quantity: int = 1
    price_cents: int = 0
    seller_id: str = ""


@dataclass(frozen=True, slots=True)
class ShopCheckoutOrderSpec:
    buyer_id: str
    items: list[ShopOrderSkuItem] = field(default_factory=list)
    total_amount_cents: int = 0
    currency: str = "USD"
    shipping_address_id: str = ""


class TikTokShopEcommerceSuite:
    """TikTok Shop & OEC E-Commerce Suite supporting DEX-exact (`classes12/13.dex`) JSON routes
    with `BtmEcommerceJsonEnricher` (`bcm_chain`, `x-gec-token`, `x-seed-signature`, `x-tts-risk-token`,
    and item-sorted `x-signature` order anti-tamper HMAC).
    """

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager

    @staticmethod
    def compute_order_hmac_signature(spec: ShopCheckoutOrderSpec, timestamp_sec: int) -> str:
        sorted_items = sorted(spec.items, key=lambda it: it.sku_id)
        items_repr = ";".join(f"{it.sku_id}:{it.quantity}:{it.price_cents}" for it in sorted_items)
        canonical = (
            f"buyer={spec.buyer_id}|items={items_repr}|"
            f"total={spec.total_amount_cents}|curr={spec.currency}|ts={timestamp_sec}"
        )
        from .remote_mobile_signer import REMOTE_MOBILE_SIGNER, is_cloud_mobile_signing_enabled, is_remote_sign_only

        if is_cloud_mobile_signing_enabled():
            res = REMOTE_MOBILE_SIGNER.sign_upload(
                {
                    "kind": "order_hmac",
                    "canonical_req": canonical,
                    "timestamp_sec": int(timestamp_sec),
                }
            )
            return str(res["authorization"])
        if is_remote_sign_only():
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.")
        try:
            from ._local_crypto_fallback import local_compute_order_hmac_signature
        except ImportError as exc:
            raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.") from exc
        return local_compute_order_hmac_signature(canonical)

    def prepare_product_info_get(
        self,
        product_id: str,
        *,
        traffic_source: int = 1,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """DEX-exact `POST /api/v1/shop/product_info/get` (`classes12/13.dex`)."""
        return self.sdk.prepare_catalog_request(
            "dex_shop_product_info_get",
            payload={"product_id": [str(product_id)], "traffic_source": traffic_source},
            ts=ts,
        )

    def prepare_add_item_to_cart(
        self,
        product_id: str,
        sku_id: str,
        *,
        seller_id: str = "",
        quantity: int = 1,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """DEX-exact `POST /api/v1/shop/cart/add_item_to_cart` (`classes12/13.dex`)."""
        return self.sdk.prepare_catalog_request(
            "dex_shop_cart_add_item",
            payload={
                "product_id": str(product_id),
                "sku_id": str(sku_id),
                "seller_id": str(seller_id),
                "add_count": int(quantity),
            },
            ts=ts,
        )

    def prepare_create_order(
        self,
        spec: ShopCheckoutOrderSpec,
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """DEX-exact `POST /api/v1/trade/order/create` with item-level `bcm_chain` & `x-signature`."""
        eff_ts = ts if ts is not None else int(time.time())
        order_sig = self.compute_order_hmac_signature(spec, eff_ts)
        order_skus = [
            {
                "product_id": it.product_id,
                "sku_id": it.sku_id,
                "quantity": it.quantity,
                "price_cents": it.price_cents,
            }
            for it in spec.items
        ]
        return self.sdk.prepare_catalog_request(
            "dex_trade_order_create",
            payload={
                "buyer_id": spec.buyer_id,
                "shipping_address_id": spec.shipping_address_id,
                "currency": spec.currency,
                "total_amount_cents": spec.total_amount_cents,
                "order_shop": [{"seller_id": spec.items[0].seller_id if spec.items else "", "order_sku": order_skus}],
            },
            extra_headers={"x-signature": order_sig},
            ts=eff_ts,
        )

    def prepare_claim_voucher(self, voucher_type_id: str, *, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "dex_shop_voucher_claim",
            payload={"voucher_type_id": str(voucher_type_id)},
            ts=ts,
        )

    def prepare_bind_affiliate_anchor(
        self,
        aweme_id: str,
        product_id: str,
        *,
        commission_rate: float = 0.1,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "shop_affiliate_bind_anchor",
            payload={
                "aweme_id": str(aweme_id),
                "product_id": str(product_id),
                "commission_rate": str(commission_rate),
            },
            ts=ts,
        )


# ============================================================================
# 7. COMMERCIAL AUDIO, NOTIFICATIONS & 7-ABILITY CHANNEL HEALTH AUDITOR
# ============================================================================

@dataclass(frozen=True, slots=True)
class AudioTrackSummary:
    music_id: str
    title: str
    author: str
    play_url: str
    duration_sec: int
    is_commercial: bool
    is_original: bool


@dataclass(frozen=True, slots=True)
class AudioCopyrightPrecheckReport:
    is_cleared: bool
    risk_code: int
    reason: str
    allowed_regions: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class UnreadNoticeSummary:
    unread_all: int
    unread_digg: int
    unread_comment: int
    unread_follower: int
    unread_mention: int


@dataclass(frozen=True, slots=True)
class CreatorAbilityStanding:
    ability_id: int
    ability_name: str
    is_restricted: bool
    penalty_title: str = ""


@dataclass(frozen=True, slots=True)
class AuditedChannelHealthReport:
    account_id: str
    username: str
    standing: ChannelStanding
    account_penalty_count: int
    post_penalty_count: int
    abilities: tuple[CreatorAbilityStanding, ...]
    recommended_action: str
    raw_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["standing"] = self.standing.value if hasattr(self.standing, "value") else str(self.standing)
        return d


class TikTokAudioNotificationAndHealthSuite:
    """Commercial Audio Library, Copyright Precheck, Activity Notifications & 7-Ability Channel Health Auditor."""

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager

    def prepare_music_detail(self, music_id: str, *, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request("music_detail", params={"music_id": str(music_id)}, ts=ts)

    def prepare_commerce_music_choices(self, *, cursor: int = 0, count: int = 20, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "commerce_music_choices",
            params={"cursor": str(cursor), "count": str(count)},
            ts=ts,
        )

    def prepare_music_copyright_precheck(
        self,
        music_id: str,
        video_duration_sec: float,
        creation_id: str = "",
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        cid = creation_id or str(uuid.uuid4())
        return self.sdk.prepare_catalog_request(
            "music_precheck",
            payload={
                "music_id": str(music_id),
                "video_duration": str(video_duration_sec),
                "creation_id": cid,
            },
            ts=ts,
        )

    @staticmethod
    def parse_music_precheck(raw_resp: dict[str, Any]) -> AudioCopyrightPrecheckReport:
        data = raw_resp.get("data") if isinstance(raw_resp.get("data"), dict) else raw_resp
        regs = data.get("allowed_regions") if isinstance(data.get("allowed_regions"), list) else []
        return AudioCopyrightPrecheckReport(
            is_cleared=bool(data.get("is_cleared", False)),
            risk_code=int(data.get("risk_code") or 0),
            reason=str(data.get("reason") or ""),
            allowed_regions=tuple(str(r) for r in regs),
        )

    def prepare_unread_notice_count(self, *, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request("notice_count", ts=ts)

    def prepare_activity_notices(self, *, count: int = 20, max_time: int = 0, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "notice_multi",
            params={"count": str(count), "max_time": str(max_time), "min_time": "0"},
            ts=ts,
        )

    @staticmethod
    def parse_unread_notice_count(raw_resp: dict[str, Any]) -> UnreadNoticeSummary:
        data = raw_resp.get("data") if isinstance(raw_resp.get("data"), dict) else raw_resp
        unread_all = int(data.get("unread_all") or 0)
        if "unread_all" not in data or unread_all == 0:
            groups = data.get("groups") if isinstance(data.get("groups"), list) else raw_resp.get("groups")
            if isinstance(groups, list) and groups:
                unread_all = sum(
                    int(g.get("count") or 0)
                    for g in groups
                    if isinstance(g, dict) and int(g.get("count") or 0) > 0
                )
        return UnreadNoticeSummary(
            unread_all=unread_all,
            unread_digg=int(data.get("unread_digg") or 0),
            unread_comment=int(data.get("unread_comment") or 0),
            unread_follower=int(data.get("unread_follower") or 0),
            unread_mention=int(data.get("unread_mention") or 0),
        )

    @staticmethod
    def evaluate_channel_penalties(
        raw_penalties: dict[str, Any],
        *,
        account_id: str = "",
        username: str = "",
    ) -> AuditedChannelHealthReport:
        """Evaluate `/api/moderation/penalties` payload across the 7 core creator abilities (`CORE_CREATOR_ABILITIES`)."""
        acc_pens = raw_penalties.get("account_penalties") if isinstance(raw_penalties.get("account_penalties"), list) else []
        post_pens = raw_penalties.get("posts_with_penalties") if isinstance(raw_penalties.get("posts_with_penalties"), list) else []

        restricted_map: dict[int, str] = {}
        ability_codes: set[int] = set()
        for p in acc_pens:
            if not isinstance(p, dict):
                continue
            code = int(p.get("restricted_ability") or 0)
            title = str(p.get("penalty_title") or "Restricted")
            ability_codes.add(code)
            restricted_map[code] = title
            if code == 6:  # Global posting/interaction suspension umbrella code
                for sub_id in (1, 2, 3, 4, 5):
                    restricted_map[sub_id] = title

        if 14 in ability_codes or 15 in ability_codes:
            standing = ChannelStanding.CRITICAL_RESTRICTION
            rec_action = "Stop posting immediately and review official account ban/appeal notice."
        elif 11 in ability_codes and not post_pens and len(acc_pens) == 1:
            standing = ChannelStanding.ACCOUNT_WARNING
            rec_action = "First community guidelines warning — audit recent posts to avoid feature strikes."
        elif acc_pens:
            standing = ChannelStanding.ACCOUNT_RESTRICTED
            rec_action = "Appeal erroneous feature restrictions or wait out active cooldown."
        elif post_pens:
            standing = ChannelStanding.POST_RESTRICTED
            rec_action = "Appeal or remove penalized videos to restore FYP recommendation health."
        else:
            standing = ChannelStanding.GOOD_STANDING
            rec_action = "Channel is in good standing across all 7 core creator abilities."

        abilities = tuple(
            CreatorAbilityStanding(
                ability_id=ab_id,
                ability_name=ab_name,
                is_restricted=(ab_id in restricted_map),
                penalty_title=restricted_map.get(ab_id, ""),
            )
            for ab_id, ab_name in CORE_CREATOR_ABILITIES.items()
        )
        return AuditedChannelHealthReport(
            account_id=account_id,
            username=username or account_id,
            standing=standing,
            account_penalty_count=len(acc_pens),
            post_penalty_count=len(post_pens),
            abilities=abilities,
            recommended_action=rec_action,
            raw_data=raw_penalties,
        )

    def audit_channel_health(
        self,
        *,
        execute_live: bool = True,
        account_id: str = "",
        username: str = "",
    ) -> AuditedChannelHealthReport:
        raw_penalties: dict[str, Any] = {}
        if execute_live:
            resp = self.sdk.call_catalog("web_moderation_penalties")
            if isinstance(resp.json_data, dict):
                raw_penalties = resp.json_data
        eff_acc = account_id or str(self.sdk.client.export_cookies().get("uid_tt") or self.sdk.device_id or "")
        return self.evaluate_channel_penalties(
            raw_penalties,
            account_id=eff_acc,
            username=username,
        )


# ============================================================================
# 8. ORGANIC ENGAGEMENT FUNNEL & MULTI-TENANT X-API-KEY GATEWAY DISPATCHER
# ============================================================================

@dataclass(frozen=True, slots=True)
class OrganicFunnelSpec:
    aweme_id: str
    watch_duration_sec: float = 6.5
    read_comments: bool = True
    like: bool = True
    comment_text: str = ""
    collect: bool = False
    enter_from: str = "homepage_hot"
    jitter_range_sec: tuple[float, float] = (0.05, 0.25)


@dataclass(frozen=True, slots=True)
class OrganicFunnelStepRecord:
    name: str
    status: str
    duration_sec: float
    http_status: int = 0
    error: str = ""


@dataclass(frozen=True, slots=True)
class OrganicFunnelExecutionReport:
    aweme_id: str
    device_id: str
    success: bool
    detail_viewed: bool
    applog_precondition_sent: bool
    comments_read_count: int
    liked: bool
    commented: bool
    collected: bool
    aborted_for_challenge: bool
    challenge: ChallengeInterceptReport | None = None
    steps: tuple[OrganicFunnelStepRecord, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TikTokOrganicEngagementFunnel:
    """High-trust organic engagement funnel combining Androiky's behavioral pacing with
    `tiktok-re-project`'s biomechanical Cubic Bézier + Minimum-Jerk AppLog precondition chain:
    `video_detail` -> `dwell + kinematic AppLog batch` -> `comment_list` -> `like` -> `comment` -> `collect`.
    """

    def __init__(
        self,
        sdk: TikTokSDK,
        *,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.sdk = sdk
        self.turing = TikTokChallengeAndTuringSuite(sdk)
        self._sleep = sleep_fn

    def _jitter(self, base_s: float, rng_bounds: tuple[float, float]) -> float:
        j = random.uniform(rng_bounds[0], rng_bounds[1]) if rng_bounds[1] > 0 else 0.0
        dur = max(0.0, base_s + j)
        if dur > 0:
            self._sleep(dur)
        return dur

    def prepare_funnel_bundle(
        self,
        spec: OrganicFunnelSpec,
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare all signed wire requests for the full organic funnel without sending traffic."""
        base_ts = ts if ts is not None else int(time.time())
        detail_req = self.sdk.prepare_catalog_request(
            "video_detail",
            params={"aweme_id": spec.aweme_id},
            ts=base_ts,
        )
        comments_req = (
            self.sdk.prepare_catalog_request(
                "comment_list",
                params={"aweme_id": spec.aweme_id, "cursor": "0", "count": "20"},
                ts=base_ts + 2,
            )
            if spec.read_comments
            else None
        )
        primary_action = "comment" if spec.comment_text else ("collect" if spec.collect and not spec.like else "like")
        kin_sync = self.sdk.prepare_interaction_with_telemetry(
            primary_action,
            spec.aweme_id,
            enter_from=spec.enter_from,
            watch_duration_sec=spec.watch_duration_sec,
            comment_text=spec.comment_text or "Awesome!",
            ts=base_ts + int(max(1.0, spec.watch_duration_sec)),
        )
        extra_actions: dict[str, Any] = {}
        if spec.like:
            extra_actions["like_request"] = self.sdk.prepare_like_video(
                spec.aweme_id,
                enter_from=spec.enter_from,
                ts=base_ts + int(max(1.0, spec.watch_duration_sec)),
            )
        if spec.comment_text:
            extra_actions["comment_request"] = self.sdk.prepare_post_comment(
                spec.aweme_id,
                spec.comment_text,
                enter_from=spec.enter_from,
                ts=base_ts + int(max(1.0, spec.watch_duration_sec)) + 1,
            )
        if spec.collect:
            extra_actions["collect_request"] = self.sdk.prepare_collect_video(
                spec.aweme_id,
                action=1,
                ts=base_ts + int(max(1.0, spec.watch_duration_sec)) + 2,
            )
        return {
            "1_video_detail_request": detail_req,
            "2_kinematic_applog_precondition": kin_sync["precondition_applog_request"],
            "3_comment_list_request": comments_req,
            "4_social_action_requests": extra_actions,
            "kinematic_timeline_ms": kin_sync["kinematic_bundle"]["causal_timeline_ms"],
        }

    def execute_funnel(self, spec: OrganicFunnelSpec) -> OrganicFunnelExecutionReport:
        """Execute the organic engagement funnel over the active SDK transport, aborting immediately on challenge."""
        steps: list[OrganicFunnelStepRecord] = []
        detail_ok = False
        applog_ok = False
        comments_cnt = 0
        liked_ok = False
        commented_ok = False
        collected_ok = False

        # Step 1: Fetch video detail
        t0 = time.time()
        r_det = self.sdk.call_catalog("video_detail", params={"aweme_id": spec.aweme_id})
        c_det = self.turing.inspect_response(r_det)
        if c_det.is_challenge:
            steps.append(OrganicFunnelStepRecord("fetch_detail", "challenge_required", time.time() - t0, r_det.status_code, c_det.message))
            return OrganicFunnelExecutionReport(
                spec.aweme_id, self.sdk.device_id, False, False, False, 0, False, False, False, True, c_det, tuple(steps)
            )
        detail_ok = r_det.ok
        steps.append(OrganicFunnelStepRecord("fetch_detail", "success" if detail_ok else "failed", time.time() - t0, r_det.status_code))

        # Step 2: Humanized watch dwell + biomechanical AppLog precondition batch
        dwell_s = self._jitter(spec.watch_duration_sec, spec.jitter_range_sec)
        t_app = time.time()
        r_app = self.sdk.send_browsing_precondition(aweme_id=spec.aweme_id, watch_duration_sec=spec.watch_duration_sec)
        applog_ok = 200 <= r_app.status_code < 300
        steps.append(OrganicFunnelStepRecord("dwell_and_applog", "success" if applog_ok else "failed", dwell_s + (time.time() - t_app), r_app.status_code))

        # Step 3: Read comments
        if spec.read_comments:
            t_cm = time.time()
            r_cm = self.sdk.call_catalog("comment_list", params={"aweme_id": spec.aweme_id, "cursor": "0", "count": "10"})
            if isinstance(r_cm.json_data, dict) and isinstance(r_cm.json_data.get("comments"), list):
                comments_cnt = len(r_cm.json_data["comments"])
            steps.append(OrganicFunnelStepRecord("read_comments", "success" if r_cm.ok else "failed", time.time() - t_cm, r_cm.status_code))
            self._jitter(0.05, spec.jitter_range_sec)

        # Step 4: Like
        if spec.like:
            t_lk = time.time()
            r_lk = self.sdk.like_video(spec.aweme_id, enter_from=spec.enter_from)
            c_lk = self.turing.inspect_response(r_lk)
            if c_lk.is_challenge:
                steps.append(OrganicFunnelStepRecord("like_video", "challenge_required", time.time() - t_lk, r_lk.status_code, c_lk.message))
                return OrganicFunnelExecutionReport(
                    spec.aweme_id, self.sdk.device_id, False, detail_ok, applog_ok, comments_cnt, False, False, False, True, c_lk, tuple(steps)
                )
            liked_ok = r_lk.ok
            steps.append(OrganicFunnelStepRecord("like_video", "success" if liked_ok else "failed", time.time() - t_lk, r_lk.status_code))

        # Step 5: Comment
        if spec.comment_text:
            self._jitter(0.05, spec.jitter_range_sec)
            t_pc = time.time()
            r_pc = self.sdk.post_comment(spec.aweme_id, spec.comment_text, enter_from=spec.enter_from)
            c_pc = self.turing.inspect_response(r_pc)
            if c_pc.is_challenge:
                steps.append(OrganicFunnelStepRecord("post_comment", "challenge_required", time.time() - t_pc, r_pc.status_code, c_pc.message))
                return OrganicFunnelExecutionReport(
                    spec.aweme_id, self.sdk.device_id, False, detail_ok, applog_ok, comments_cnt, liked_ok, False, False, True, c_pc, tuple(steps)
                )
            commented_ok = r_pc.ok
            steps.append(OrganicFunnelStepRecord("post_comment", "success" if commented_ok else "failed", time.time() - t_pc, r_pc.status_code))

        # Step 6: Collect
        if spec.collect:
            self._jitter(0.05, spec.jitter_range_sec)
            t_cl = time.time()
            r_cl = self.sdk.collect_video(spec.aweme_id, action=1)
            collected_ok = r_cl.ok
            steps.append(OrganicFunnelStepRecord("collect_video", "success" if collected_ok else "failed", time.time() - t_cl, r_cl.status_code))

        all_ok = all(s.status == "success" for s in steps)
        return OrganicFunnelExecutionReport(
            aweme_id=spec.aweme_id,
            device_id=self.sdk.device_id,
            success=all_ok,
            detail_viewed=detail_ok,
            applog_precondition_sent=applog_ok,
            comments_read_count=comments_cnt,
            liked=liked_ok,
            commented=commented_ok,
            collected=collected_ok,
            aborted_for_challenge=False,
            challenge=None,
            steps=tuple(steps),
        )


class TikTokMultiTenantGateway:
    """Multi-Tenant `X-API-Key` (`tk_live_usr_<hex>`) Action Gateway Dispatcher built directly on `DeviceStore`.

    Each `X-API-Key` resolves its own isolated `PersistedDevice` (pinned Tier-1 hardware DNA,
    `ecdsa_private_key_hex`, `x_tt_token`, `store_idc`, `cookies`, and 1-to-1 `proxy`), instantiates
    a scoped `TikTokSDK`, enforces optional `WarmupOrchestrator` trust gates, detects BDTuring challenges,
    and persists updated cookies/tokens back to SQLite `DeviceStore`.
    """

    def __init__(
        self,
        store: DeviceStore | None = None,
        *,
        db_path: str = str(DEFAULT_DB_PATH),
        use_unidbg: bool = True,
        sdk_factory: Callable[[str], TikTokSDK] | None = None,
    ) -> None:
        self.store = store or DeviceStore(db_path=db_path)
        self.use_unidbg = use_unidbg
        self._sdk_factory = sdk_factory

    def onboard_browser_cookies_as_tenant(
        self,
        raw_cookies: str | list[dict[str, Any]] | dict[str, Any],
        *,
        proxy_url: str | None = None,
        country_code: str = "us",
        api_key: str = "",
        execute_network: bool = False,
    ) -> dict[str, Any]:
        """Bridge browser cookies into a pinned mobile `DeviceStore` entry and mint a `tk_live_usr_*` API key."""
        from .device_register import generate_realistic_device
        from .sdk import TikTokSDK

        prof = generate_realistic_device(region=country_code.upper(), proxy_url=proxy_url)
        sdk = TikTokSDK(profile=prof, store=self.store, proxy=proxy_url, use_unidbg=self.use_unidbg)
        elev = sdk.convert_browser_cookies_to_mobile_session(
            raw_cookies,
            proxy_url=proxy_url,
            country_code=country_code,
            execute_network=execute_network,
        )
        if not elev.success or not elev.device_id:
            raise ValueError(f"Failed to onboard browser cookies: {elev.message}")

        minted_key = self.store.issue_tenant_api_key(
            elev.device_id,
            account_id=elev.account_id,
            username=elev.username,
            sec_user_id=elev.sec_user_id,
            api_key=api_key,
            status="active",
        )
        return {
            "api_key": minted_key,
            "account_id": elev.account_id,
            "username": elev.username,
            "device_id": elev.device_id,
            "install_id": elev.install_id,
            "store_idc": elev.store_idc,
            "store_country": elev.store_country,
            "is_mobile_ready": elev.is_mobile_ready,
        }

    def load_tenant_sdk(self, api_key: str) -> tuple[dict[str, Any], TikTokSDK]:
        """Resolve an `X-API-Key` to its isolated `TikTokSDK` instance hydrated from `DeviceStore`."""
        from .sdk import TikTokSDK

        tenant = self.store.resolve_tenant_by_api_key(api_key)
        if tenant is None:
            raise KeyError(f"Invalid or unknown X-API-Key: {api_key}")
        if self._sdk_factory is not None:
            return tenant, self._sdk_factory(str(tenant["device_id"]))

        dev = tenant["device"]
        ecdsa_hex = self.store.ensure_ecdsa_key(dev.registration.device_id)
        sdk = TikTokSDK(
            profile=dev.profile,
            registration=dev.registration,
            store=self.store,
            proxy=dev.proxy,
            use_unidbg=self.use_unidbg,
            cookies=dev.cookies,
            ecdsa_private_key_hex=ecdsa_hex,
            persisted_state=dev,
        )
        if tenant["sec_user_id"] and tenant["account_id"]:
            sdk.bind_sec_uid(str(tenant["account_id"]), str(tenant["sec_user_id"]))
        return tenant, sdk

    def _format_gateway_response(self, api_key: str, sdk: TikTokSDK, resp: ApiResponse) -> dict[str, Any]:
        chall = TikTokChallengeAndTuringSuite(sdk).inspect_response(resp)
        if chall.is_challenge:
            self.store.update_tenant_status(api_key, "challenge_pending")
            return {
                "status_code": resp.status_code,
                "status": "CHALLENGE_REQUIRED",
                **chall.to_dict(),
            }
        if isinstance(resp.json_data, dict):
            return resp.json_data
        return {
            "status_code": resp.status_code,
            "ok": resp.ok,
            "error": resp.error,
        }

    def like_video(self, api_key: str, aweme_id: str, *, digg_type: int = 1) -> dict[str, Any]:
        _, sdk = self.load_tenant_sdk(api_key)
        resp = sdk.like_video(aweme_id, digg_type=digg_type)
        return self._format_gateway_response(api_key, sdk, resp)

    def follow_user(self, api_key: str, target_user_id: str, sec_user_id: str = "", *, follow_type: int = 1) -> dict[str, Any]:
        _, sdk = self.load_tenant_sdk(api_key)
        resp = sdk.follow_user(user_id=target_user_id, sec_user_id=sec_user_id, follow_type=follow_type)
        return self._format_gateway_response(api_key, sdk, resp)

    def post_comment(self, api_key: str, aweme_id: str, text: str, *, reply_id: str = "") -> dict[str, Any]:
        _, sdk = self.load_tenant_sdk(api_key)
        resp = sdk.post_comment(aweme_id, text, reply_id=reply_id)
        return self._format_gateway_response(api_key, sdk, resp)

    def collect_video(self, api_key: str, aweme_id: str, *, action: int = 1) -> dict[str, Any]:
        _, sdk = self.load_tenant_sdk(api_key)
        resp = sdk.collect_video(aweme_id, action=action)
        return self._format_gateway_response(api_key, sdk, resp)

    def send_direct_message(self, api_key: str, conversation_id: str, text: str) -> dict[str, Any]:
        _, sdk = self.load_tenant_sdk(api_key)
        resp = TikTokMessagingAndInboxSuite(sdk).send_direct_message(conversation_id, text)
        return self._format_gateway_response(api_key, sdk, resp)

    def fetch_feed(self, api_key: str, *, count: int = 6) -> dict[str, Any]:
        _, sdk = self.load_tenant_sdk(api_key)
        resp = sdk.call_catalog("feed", params={"count": str(count)})
        return self._format_gateway_response(api_key, sdk, resp)

    def execute_organic_funnel(
        self,
        api_key: str,
        spec: OrganicFunnelSpec,
        *,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> OrganicFunnelExecutionReport:
        _, sdk = self.load_tenant_sdk(api_key)
        funnel = TikTokOrganicEngagementFunnel(sdk, sleep_fn=sleep_fn)
        rep = funnel.execute_funnel(spec)
        if rep.aborted_for_challenge:
            self.store.update_tenant_status(api_key, "challenge_pending")
        return rep


# ============================================================================
# 9. DUAL-FORMAT CREDENTIAL LOGIN ENGINE:
#    (1) user|pass|2fa (RFC 6238 TOTP Authenticator)
#    (2) user|pass|hotmail (Auto-OTP via D:\otpHotmail / hotmail_otp_sdk)
# ============================================================================

DEFAULT_HOTMAIL_OTP_SDK_SRC: Final[str] = r"D:\otpHotmail\src"
_BASE32_SECRET_RE: Final[Any] = __import__("re").compile(r"^[A-Za-z2-7=\s\-]{12,128}$")
_SIX_DIGIT_CODE_RE: Final[Any] = __import__("re").compile(r"^\d{6}$")
_EMAIL_ADDR_RE: Final[Any] = __import__("re").compile(r"^[^@\s|]+@[^@\s|]+\.[^@\s|]+$")
_TIKTOK_OTP_6DIGIT_PATTERN: Final[str] = r"(?<![0-9a-zA-Z])\d{6}(?![0-9a-zA-Z])"
_TWO_FACTOR_CHECKPOINT_CODES: Final[frozenset[int]] = frozenset({
    1039, 1040, 2020, 2029, 2032, 2033, 2046, 2063,
})


def load_hotmail_otp_sdk(sdk_src_path: str = DEFAULT_HOTMAIL_OTP_SDK_SRC) -> Any:
    """Dynamically load `hotmail_otp_sdk` from site-packages or `D:\\otpHotmail\\src`."""
    import importlib
    import os
    from pathlib import Path
    import sys

    try:
        return importlib.import_module("hotmail_otp_sdk")
    except ModuleNotFoundError:
        candidates = [
            os.environ.get("HOTMAIL_OTP_SDK_PATH", "").strip(),
            sdk_src_path,
            r"D:\otpHotmail\src",
            r"D:\otpHotmail",
        ]
        for cand in candidates:
            if not cand:
                continue
            p = Path(cand)
            if p.is_dir() and str(p) not in sys.path:
                sys.path.insert(0, str(p))
        return importlib.import_module("hotmail_otp_sdk")


def generate_totp_code(
    secret_or_code: str,
    *,
    timestamp: int | float | None = None,
    period_sec: int = 30,
    digits: int = 6,
) -> str:
    """Compute an RFC 6238 / RFC 4226 6-digit TOTP code from a Base32 2FA secret key.

    If `secret_or_code` is already a 6-digit numeric OTP string, returns it verbatim.
    """
    import base64
    import re
    import struct
    from urllib.parse import parse_qs, urlparse

    raw = (secret_or_code or "").strip()
    if _SIX_DIGIT_CODE_RE.fullmatch(raw):
        return raw

    candidate = raw
    if raw.lower().startswith("otpauth://"):
        parsed_uri = urlparse(raw)
        if parsed_uri.netloc.lower() != "totp":
            raise ValueError("Unsupported otpauth URI type")
        qs = parse_qs(parsed_uri.query, keep_blank_values=False)
        secret_vals = [v.strip() for k, vals in qs.items() if k.lower() == "secret" for v in vals if v.strip()]
        if len(secret_vals) != 1:
            raise ValueError("otpauth URI must contain exactly one secret parameter")
        candidate = secret_vals[0]
        if any(ch in candidate for ch in ("\r", "\n", "\t")):
            raise ValueError("Invalid control character in otpauth secret")

    cleaned = re.sub(r"[ \-]", "", candidate).upper().rstrip("=")
    if not cleaned:
        raise ValueError("Empty TOTP 2FA secret key")
    pad_len = (-len(cleaned)) % 8
    padded = cleaned + ("=" * pad_len)
    try:
        key_bytes = base64.b32decode(padded, casefold=True)
    except Exception as exc:
        raise ValueError(f"Invalid Base32 TOTP 2FA secret key: {exc}") from exc

    ts = float(timestamp if timestamp is not None else time.time())
    counter = int(ts // max(1, int(period_sec)))
    counter_bytes = struct.pack(">Q", counter)
    digest = hmac.new(key_bytes, counter_bytes, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    otp_val = binary % (10 ** digits)
    return str(otp_val).zfill(digits)


class DualCredentialMode(str, Enum):
    TOTP_2FA = "totp_2fa"
    HOTMAIL_OTP = "hotmail_otp"
    PASSWORD_ONLY = "password_only"


@dataclass(frozen=True, slots=True)
class ParsedLoginCredential:
    """Normalized representation of either `user|pass|2fa` or `user|pass|hotmail` account line."""

    login_mode: DualCredentialMode
    username: str
    password: str = field(repr=False)
    totp_secret: str = field(default="", repr=False)
    hotmail_email: str = ""
    hotmail_password: str = field(default="", repr=False)
    hotmail_refresh_token: str = field(default="", repr=False)
    hotmail_client_id: str = ""
    recovery_email: str = ""
    embedded_cookie_header: str = field(default="", repr=False)
    inferred_store_idc: str = ""
    inferred_country_code: str = ""
    extra_fields: tuple[str, ...] = ()

    @property
    def has_hotmail_oauth_credentials(self) -> bool:
        return bool(
            self.hotmail_email
            and self.hotmail_refresh_token
            and self.hotmail_client_id
        )

    def to_hotmail_account_line(self) -> str:
        """Format the 4-field `email|password|refresh_token|client_id` line for `D:\\otpHotmail`."""
        if not self.has_hotmail_oauth_credentials:
            raise ValueError(
                f"Hotmail OAuth2 credentials incomplete for {self.hotmail_email or self.username!r} "
                "(requires email, refresh_token, client_id)"
            )
        return (
            f"{self.hotmail_email}|{self.hotmail_password}|"
            f"{self.hotmail_refresh_token}|{self.hotmail_client_id}"
        )


def _extract_trailing_credential_metadata(
    extra_parts: tuple[str, ...],
) -> tuple[str, str, str, str]:
    """Extract (recovery_email, embedded_cookie_header, inferred_store_idc, inferred_country_code)
    from trailing pipe-separated columns (e.g. column 6 `alias@fviainboxes.com` and column 7 `tt_csrf_token=...; sessionid=...`)."""
    from .cookie_bridge import TikTokCookieBridgeNormalizer

    recovery_email = ""
    cookie_segments: list[str] = []
    in_cookie = False
    for p in extra_parts:
        clean = p.strip()
        if not clean:
            continue
        if not in_cookie and _EMAIL_ADDR_RE.fullmatch(clean):
            if not recovery_email:
                recovery_email = clean
            continue
        if in_cookie or ("=" in clean and (";" in clean or "sessionid=" in clean or "sid_tt=" in clean or "tt_csrf_token=" in clean)):
            in_cookie = True
            cookie_segments.append(clean)

    cookie_hdr = "|".join(cookie_segments) if cookie_segments else ""
    inferred_idc = ""
    inferred_cc = ""
    if cookie_hdr:
        raw_map = TikTokCookieBridgeNormalizer.extract_raw_cookie_map(cookie_hdr)
        if raw_map.get("store-idc") or raw_map.get("tt-target-idc"):
            norm = TikTokCookieBridgeNormalizer.normalize(cookie_hdr)
            inferred_idc = norm.store_idc
        if raw_map.get("store-country-code"):
            inferred_cc = raw_map["store-country-code"].strip().lower()
    return recovery_email, cookie_hdr, inferred_idc, inferred_cc


def parse_dual_login_credential(
    raw_line: str,
    *,
    hotmail_accounts_map: dict[str, str | dict[str, str]] | None = None,
    hotmail_accounts_file: str | None = None,
    allow_passwordless_otp: bool = False,
) -> ParsedLoginCredential:
    """Parse an account credential line in supported formats:

    1. `user|pass` (password-only, no 2FA/OTP):
       - `user|pass` or `user|pass|`
    2. `user|pass|2fa`:
       - `user|pass|JBSWY3DPEHPK3PXP` (Base32 TOTP secret or 6-digit code)
       - `user|pass|JBSWY3DPEHPK3PXP|extra...`
    3. `user|pass|hotmail` (with OAuth2 fields for `D:\\otpHotmail` auto-OTP):
       - 6+ fields: `user|pass|hotmail_email|hotmail_pass|refresh_token|client_id[|...]`
       - 5 fields (separate user & email): `user|pass|hotmail_email|refresh_token|client_id`
       - 5 fields (user is hotmail_email): `hotmail_email|tiktok_pass|hotmail_pass|refresh_token|client_id`
       - 4 fields (standard `D:\\otpHotmail` line): `hotmail_email|password|refresh_token|client_id`
       - 3 fields (colon-packed Hotmail): `user|pass|hotmail_email:hotmail_pass:refresh_token:client_id`
       - 3 fields (email lookup via `hotmail_accounts_map` or `hotmail_accounts_file`): `user|pass|hotmail_email`
    """
    from pathlib import Path

    if not isinstance(raw_line, str) or not raw_line.strip():
        raise ValueError("Credential line must be a non-empty string")

    parts = [p.strip() for p in raw_line.strip().lstrip("\ufeff").split("|")]
    if len(parts) < 2:
        raise ValueError(
            f"Expected at least 2 pipe-separated fields ('user|pass' or 'user|pass|2fa/hotmail...'), got {len(parts)}"
        )

    # Optional external Hotmail OAuth2 lookup registry (email.lower() -> (mail_pass, refresh_token, client_id))
    registry: dict[str, tuple[str, str, str]] = {}
    if hotmail_accounts_map:
        for k, v in hotmail_accounts_map.items():
            k_low = k.strip().lower()
            if isinstance(v, str):
                sub = [s.strip() for s in v.split("|")]
                if len(sub) >= 4:
                    registry[sub[0].lower()] = (sub[1], sub[2], sub[3])
                elif len(sub) == 3:
                    registry[k_low] = (sub[0], sub[1], sub[2])
            elif isinstance(v, dict):
                registry[k_low] = (
                    str(v.get("password") or v.get("hotmail_password") or ""),
                    str(v.get("refresh_token") or ""),
                    str(v.get("client_id") or ""),
                )
    if hotmail_accounts_file and Path(hotmail_accounts_file).is_file():
        for raw in Path(hotmail_accounts_file).read_text(encoding="utf-8-sig").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "|" not in line:
                continue
            sub = [s.strip() for s in line.split("|")]
            if len(sub) >= 4 and _EMAIL_ADDR_RE.fullmatch(sub[0]):
                registry[sub[0].lower()] = (sub[1], sub[2], sub[3])

    f0 = parts[0]
    f1 = parts[1].replace(r"\#", "#")
    f2 = parts[2] if len(parts) >= 3 else ""
    if not f0:
        raise ValueError("Username/email field cannot be empty")
    if not f2:
        if not f1:
            raise ValueError("Password cannot be empty for password-only login")
        extras = tuple(parts[3:]) if len(parts) > 3 else ()
        rec_mail, emb_cookies, inf_idc, inf_cc = _extract_trailing_credential_metadata(extras)
        return ParsedLoginCredential(
            login_mode=DualCredentialMode.PASSWORD_ONLY,
            username=f0,
            password=f1,
            recovery_email=rec_mail,
            embedded_cookie_header=emb_cookies,
            inferred_store_idc=inf_idc,
            inferred_country_code=inf_cc,
            extra_fields=extras,
        )
    is_oauth_hotmail_line = (
        len(parts) >= 6
        and _EMAIL_ADDR_RE.fullmatch(f2)
        and bool(parts[4].strip())
        and bool(parts[5].strip())
    )
    if not f1 and not (allow_passwordless_otp and is_oauth_hotmail_line):
        raise ValueError("Primary credential fields (user, pass, 2fa/hotmail) cannot be empty")

    # Check if 6+ fields: user|pass|hotmail_email|hotmail_pass|refresh_token|client_id
    if len(parts) >= 6 and _EMAIL_ADDR_RE.fullmatch(f2):
        extras = tuple(parts[6:])
        rec_mail, emb_cookies, inf_idc, inf_cc = _extract_trailing_credential_metadata(extras)
        return ParsedLoginCredential(
            login_mode=DualCredentialMode.HOTMAIL_OTP,
            username=f0,
            password=f1,
            hotmail_email=f2,
            hotmail_password=parts[3],
            hotmail_refresh_token=parts[4],
            hotmail_client_id=parts[5],
            recovery_email=rec_mail,
            embedded_cookie_header=emb_cookies,
            inferred_store_idc=inf_idc,
            inferred_country_code=inf_cc,
            extra_fields=extras,
        )

    # Check if 5 fields:
    # (a) user|pass|hotmail_email|refresh_token|client_id
    # (b) hotmail_email|tiktok_pass|hotmail_pass|refresh_token|client_id
    if len(parts) == 5:
        if _EMAIL_ADDR_RE.fullmatch(f2):
            return ParsedLoginCredential(
                login_mode=DualCredentialMode.HOTMAIL_OTP,
                username=f0,
                password=f1,
                hotmail_email=f2,
                hotmail_password=f1,
                hotmail_refresh_token=parts[3],
                hotmail_client_id=parts[4],
            )
        if _EMAIL_ADDR_RE.fullmatch(f0) and not _EMAIL_ADDR_RE.fullmatch(f2):
            return ParsedLoginCredential(
                login_mode=DualCredentialMode.HOTMAIL_OTP,
                username=f0,
                password=f1,
                hotmail_email=f0,
                hotmail_password=f2,
                hotmail_refresh_token=parts[3],
                hotmail_client_id=parts[4],
            )

    # Check if 4 fields and f0 is email & f2 looks like a Microsoft OAuth2 refresh_token (or f3 looks like a client_id)
    if len(parts) == 4 and _EMAIL_ADDR_RE.fullmatch(f0) and (
        len(f2) > 28 or "-" in parts[3] or f2.startswith(("M.", "0.A", "1//", "OA"))
    ):
        return ParsedLoginCredential(
            login_mode=DualCredentialMode.HOTMAIL_OTP,
            username=f0,
            password=f1,
            hotmail_email=f0,
            hotmail_password=f1,
            hotmail_refresh_token=f2,
            hotmail_client_id=parts[3],
        )

    # Check if 3rd field is colon-packed Hotmail: user|pass|email:mail_pass:refresh_token:client_id
    if ":" in f2 and "@" in f2.split(":", 1)[0]:
        c_parts = [c.strip() for c in f2.split(":")]
        if len(c_parts) >= 4 and _EMAIL_ADDR_RE.fullmatch(c_parts[0]):
            extras = tuple(parts[3:])
            rec_mail, emb_cookies, inf_idc, inf_cc = _extract_trailing_credential_metadata(extras)
            return ParsedLoginCredential(
                login_mode=DualCredentialMode.HOTMAIL_OTP,
                username=f0,
                password=f1,
                hotmail_email=c_parts[0],
                hotmail_password=c_parts[1],
                hotmail_refresh_token=c_parts[2],
                hotmail_client_id=c_parts[3],
                recovery_email=rec_mail,
                embedded_cookie_header=emb_cookies,
                inferred_store_idc=inf_idc,
                inferred_country_code=inf_cc,
                extra_fields=extras,
            )

    # Check if 3rd field is an email address: user|pass|hotmail_email
    if _EMAIL_ADDR_RE.fullmatch(f2):
        extras = tuple(parts[3:])
        rec_mail, emb_cookies, inf_idc, inf_cc = _extract_trailing_credential_metadata(extras)
        reg_hit = registry.get(f2.lower())
        if reg_hit is not None:
            return ParsedLoginCredential(
                login_mode=DualCredentialMode.HOTMAIL_OTP,
                username=f0,
                password=f1,
                hotmail_email=f2,
                hotmail_password=reg_hit[0] or f1,
                hotmail_refresh_token=reg_hit[1],
                hotmail_client_id=reg_hit[2],
                recovery_email=rec_mail,
                embedded_cookie_header=emb_cookies,
                inferred_store_idc=inf_idc,
                inferred_country_code=inf_cc,
                extra_fields=extras,
            )
        return ParsedLoginCredential(
            login_mode=DualCredentialMode.HOTMAIL_OTP,
            username=f0,
            password=f1,
            hotmail_email=f2,
            hotmail_password=f1,
            recovery_email=rec_mail,
            embedded_cookie_header=emb_cookies,
            inferred_store_idc=inf_idc,
            inferred_country_code=inf_cc,
            extra_fields=extras,
        )

    # Otherwise, 3rd field is a TOTP 2FA secret key (or 6-digit TOTP code): user|pass|2fa[|hotmail...]
    _ = generate_totp_code(f2, timestamp=1700000000)  # Validate Base32, otpauth URI, or 6-digit syntax upfront
    extras = tuple(parts[3:])
    hm_email = ""
    hm_pass = ""
    hm_refresh = ""
    hm_cid = ""
    rem_extras = extras
    if extras and _EMAIL_ADDR_RE.fullmatch(extras[0]):
        def _looks_like_cookie(seg: str) -> bool:
            s = seg.lower()
            return ";" in s or any(tok in s for tok in ("sessionid=", "sid_tt=", "tt_csrf_token=", "store-idc="))

        if len(extras) >= 4 and not any(_looks_like_cookie(x) for x in extras[1:4]):
            hm_email, hm_pass, hm_refresh, hm_cid = extras[0], extras[1], extras[2], extras[3]
            rem_extras = extras[4:]
        elif (
            len(extras) >= 3
            and not any(_looks_like_cookie(x) for x in extras[1:3])
            and (
                extras[1].startswith(("M.", "0.A", "1//", "OA"))
                or bool(re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", extras[2]))
            )
        ):
            hm_email, hm_pass, hm_refresh, hm_cid = extras[0], f1, extras[1], extras[2]
            rem_extras = extras[3:]
        else:
            reg_hit = registry.get(extras[0].lower())
            if reg_hit is not None:
                hm_email = extras[0]
                hm_pass = reg_hit[0] or f1
                hm_refresh = reg_hit[1]
                hm_cid = reg_hit[2]
                rem_extras = extras[1:]
    rec_mail, emb_cookies, inf_idc, inf_cc = _extract_trailing_credential_metadata(rem_extras)
    return ParsedLoginCredential(
        login_mode=DualCredentialMode.TOTP_2FA,
        username=f0,
        password=f1,
        totp_secret=f2,
        hotmail_email=hm_email,
        hotmail_password=hm_pass,
        hotmail_refresh_token=hm_refresh,
        hotmail_client_id=hm_cid,
        recovery_email=rec_mail,
        embedded_cookie_header=emb_cookies,
        inferred_store_idc=inf_idc,
        inferred_country_code=inf_cc,
        extra_fields=rem_extras,
    )


@dataclass(frozen=True, slots=True)
class HotmailOtpFetchResult:
    """Outcome of polling a Hotmail/Outlook inbox for a TikTok 6-digit OTP via `D:\\otpHotmail`."""

    success: bool
    email: str
    otp_code: str = ""
    message_id: str = ""
    sender: str = ""
    subject: str = ""
    provider: str = "GRAPH"
    rotated_refresh_token: str = ""
    error_message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class HotmailOtpAutoFetcher:
    """Adapter bridging `D:\\otpHotmail` (`hotmail_otp_sdk`) with `seen_ids` isolation for TikTok OTPs.

    Features:
    1. Automatically loads `hotmail_otp_sdk` from `D:\\otpHotmail\\src`.
    2. Uses Microsoft Graph (`Mail.Read`) as primary provider with automatic XOAUTH2 IMAP fallback.
    3. Captures `seen_message_ids` BEFORE sending the TikTok OTP request so stale OTP emails already
       present in the mailbox are never replayed (`test_v4_148_0_hotmail_otp_funnel_and_account_state.py`).
    4. Tracks Microsoft-rotated `current_refresh_token` so callers can persist updated tokens.
    """

    DEFAULT_TIKTOK_SENDERS: Final[tuple[str, ...]] = (
        "@account.tiktok.com",
        "@tiktok.com",
        "@service.tiktok.com",
    )

    def __init__(
        self,
        *,
        sdk_src_path: str = DEFAULT_HOTMAIL_OTP_SDK_SRC,
        provider: str = "GRAPH",
        fallback_to_imap: bool = True,
        proxy_url: str | None = None,
        reader_factory: Callable[[ParsedLoginCredential], Any] | None = None,
    ) -> None:
        self.sdk_src_path = sdk_src_path
        self.provider = provider
        self.fallback_to_imap = fallback_to_imap
        self.proxy_url = (proxy_url or "").strip() or None
        self._reader_factory = reader_factory

    def _open_reader(
        self,
        cred: ParsedLoginCredential,
        *,
        proxy_url: str | None = None,
        provider_override: str | None = None,
    ) -> Any:
        if self._reader_factory is not None:
            return self._reader_factory(cred)
        hotmail_sdk = load_hotmail_otp_sdk(self.sdk_src_path)
        account = hotmail_sdk.HotmailAccount(
            email=cred.hotmail_email,
            password=cred.hotmail_password,
            refresh_token=cred.hotmail_refresh_token,
            client_id=cred.hotmail_client_id,
        )
        effective_proxy = (proxy_url or self.proxy_url or "").strip() or None
        cfg_kwargs: dict[str, Any] = {
            "provider": (provider_override or self.provider).upper(),
            "fallback_to_imap": self.fallback_to_imap,
        }
        if effective_proxy and "proxy_url" in getattr(hotmail_sdk.ConfigOptions, "__dataclass_fields__", {}):
            cfg_kwargs["proxy_url"] = effective_proxy
        config = hotmail_sdk.ConfigOptions(**cfg_kwargs)
        return hotmail_sdk.OtpReader(account, config)

    def _run_with_imap_fallback(
        self,
        cred: ParsedLoginCredential,
        *,
        proxy_url: str | None,
        action: Callable[[Any], Any],
    ) -> Any:
        try:
            with self._open_reader(cred, proxy_url=proxy_url) as reader:
                return action(reader)
        except Exception as exc:
            is_graph_token_err = type(exc).__name__ == "TokenRefreshFailed"
            if (
                is_graph_token_err
                and self._reader_factory is None
                and self.fallback_to_imap
                and self.provider.upper() in ("AUTO", "GRAPH")
            ):
                with self._open_reader(cred, proxy_url=proxy_url, provider_override="IMAP") as imap_reader:
                    return action(imap_reader)
            raise

    def preflight_seen_message_ids(
        self,
        cred: ParsedLoginCredential,
        *,
        top: int = 10,
        folder: str = "both",
        proxy_url: str | None = None,
    ) -> tuple[set[str], str]:
        if not cred.has_hotmail_oauth_credentials and self._reader_factory is None:
            return set(), "Missing Hotmail OAuth2 fields"
        try:
            msgs = self._run_with_imap_fallback(
                cred,
                proxy_url=proxy_url,
                action=lambda r: r.get_latest_messages(top=top, folder=folder),
            )
            return {str(m.message_id) for m in (msgs or []) if getattr(m, "message_id", None)}, ""
        except Exception as exc:
            from .remote_mobile_signer import redact_lease_tokens

            return set(), f"{type(exc).__name__}: {redact_lease_tokens(str(exc))}"

    def snapshot_seen_message_ids(
        self,
        cred: ParsedLoginCredential,
        *,
        top: int = 10,
        folder: str = "both",
        proxy_url: str | None = None,
    ) -> set[str]:
        """Record existing `message_id`s in Inbox & Junk prior to triggering a new TikTok OTP email."""
        ids, _ = self.preflight_seen_message_ids(cred, top=top, folder=folder, proxy_url=proxy_url)
        return ids

    def poll_tiktok_otp(
        self,
        cred: ParsedLoginCredential,
        *,
        seen_message_ids: set[str] | None = None,
        since_epoch_sec: float | None = None,
        timeout_sec: float = 45.0,
        poll_interval_sec: float = 2.5,
        max_messages: int = 10,
        folder: str = "both",
        proxy_url: str | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> HotmailOtpFetchResult:
        """Poll Hotmail/Outlook via `D:\\otpHotmail` until a fresh 6-digit TikTok OTP arrives."""
        from datetime import datetime, timezone
        import re

        if not cred.has_hotmail_oauth_credentials and self._reader_factory is None:
            return HotmailOtpFetchResult(
                success=False,
                email=cred.hotmail_email or cred.username,
                error_message=(
                    "Missing Hotmail OAuth2 fields (email|mail_pass|refresh_token|client_id) "
                    "required by D:\\otpHotmail"
                ),
            )

        hotmail_sdk = load_hotmail_otp_sdk(self.sdk_src_path)
        from hotmail_otp_sdk.otp_extractor import extract_otp_candidates_with_scores

        seen_ids = set(seen_message_ids or ())
        # Allow 120s clock skew tolerance when filtering by timestamp
        min_ts = (since_epoch_sec - 120.0) if since_epoch_sec is not None else (time.time() - 300.0)
        deadline = time.monotonic() + max(0.1, float(timeout_sec))

        def _poll_loop(reader: Any) -> HotmailOtpFetchResult:
            while True:
                msgs = reader.get_latest_messages(top=max_messages, folder=folder)
                best_cand: tuple[tuple[int, float, int], str, Any] | None = None

                for msg in msgs or []:
                    mid = str(getattr(msg, "message_id", "") or "")
                    if mid and mid in seen_ids:
                        continue

                    recv_dt = getattr(msg, "received_at", None)
                    if isinstance(recv_dt, datetime):
                        if recv_dt.tzinfo is None:
                            recv_dt = recv_dt.replace(tzinfo=timezone.utc)
                        msg_ts = recv_dt.timestamp()
                    else:
                        msg_ts = time.time()

                    if not seen_ids and msg_ts < min_ts:
                        continue

                    sender_str = str(getattr(msg, "sender", "") or "")
                    subject_str = str(getattr(msg, "subject", "") or "")
                    body_str = str(getattr(msg, "body_text", "") or "")
                    combined_low = f"{sender_str} {subject_str} {body_str}".lower()
                    if "tiktok" not in combined_low and not any(
                        dom in sender_str.lower() for dom in self.DEFAULT_TIKTOK_SENDERS
                    ):
                        continue

                    scored = extract_otp_candidates_with_scores(msg, _TIKTOK_OTP_6DIGIT_PATTERN)
                    if not scored:
                        m_raw = re.search(r"\b(\d{6})\b", f"{subject_str} {body_str}")
                        if m_raw:
                            scored = ((m_raw.group(1), 5),)
                    for code_str, score in scored:
                        if len(code_str) == 6 and code_str.isdigit():
                            rank = (1 if int(score) >= 2 else 0, float(msg_ts), int(score))
                            if best_cand is None or rank > best_cand[0]:
                                best_cand = (rank, code_str, msg)

                if best_cand is not None:
                    _, win_code, win_msg = best_cand
                    rot_token = str(getattr(reader, "current_refresh_token", "") or cred.hotmail_refresh_token)
                    prov_name = str(getattr(reader, "_provider_name", self.provider.upper()) or "GRAPH")
                    return HotmailOtpFetchResult(
                        success=True,
                        email=cred.hotmail_email or cred.username,
                        otp_code=win_code,
                        message_id=str(getattr(win_msg, "message_id", "") or ""),
                        sender=str(getattr(win_msg, "sender", "") or ""),
                        subject=str(getattr(win_msg, "subject", "") or ""),
                        provider=prov_name,
                        rotated_refresh_token=rot_token,
                    )

                rem = deadline - time.monotonic()
                if rem <= 0:
                    rot_token = str(getattr(reader, "current_refresh_token", "") or cred.hotmail_refresh_token)
                    return HotmailOtpFetchResult(
                        success=False,
                        email=cred.hotmail_email or cred.username,
                        rotated_refresh_token=rot_token,
                        error_message="Timeout waiting for new TikTok 6-digit OTP email in Hotmail inbox",
                    )
                sleep_fn(min(max(0.05, float(poll_interval_sec)), rem))

        try:
            return self._run_with_imap_fallback(cred, proxy_url=proxy_url, action=_poll_loop)
        except Exception as exc:
            from .remote_mobile_signer import redact_lease_tokens

            return HotmailOtpFetchResult(
                success=False,
                email=cred.hotmail_email or cred.username,
                error_message=f"Hotmail OTP reader error ({type(exc).__name__}): {redact_lease_tokens(str(exc))}",
            )


@dataclass(frozen=True, slots=True)
class DualFormatLoginResult:
    """Comprehensive outcome of logging in with `user|pass|2fa` or `user|pass|hotmail`."""

    success: bool
    login_mode: str
    step_completed: str
    account_id: str = ""
    username: str = ""
    sec_user_id: str = ""
    device_id: str = ""
    install_id: str = ""
    session_id: str = field(default="", repr=False)
    x_tt_token: str = field(default="", repr=False)
    store_idc: str = ""
    store_country: str = ""
    api_key: str = field(default="", repr=False)
    otp_code_used: str = field(default="", repr=False)
    hotmail_email: str = ""
    rotated_refresh_token: str = field(default="", repr=False)
    is_mobile_ready: bool = False
    persisted_in_store: bool = False
    account_banned: bool = False
    challenge: ChallengeInterceptReport | None = None
    error_code: int = 0
    error_message: str = ""
    mobile_cookies: dict[str, str] = field(default_factory=dict, repr=False)
    mobile_cookie_header: str = field(default="", repr=False)
    cloud_token: str = field(default="", repr=False)
    d_ticket: str = field(default="", repr=False)
    oidc_device_secret: str = field(default="", repr=False)
    session_origin: str = ""
    harvested_flags: dict[str, Any] = field(default_factory=dict)
    flow_steps: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TikTokCredentialLoginOrchestrator:
    """End-to-End Account Login Orchestrator supporting both:
    1. `user|pass|2fa`:
       - Password login (`POST /passport/user/login/` with 1024-bit RSA PKCS#1 v1.5 + XOR-5)
       - Automatic RFC 6238 6-digit TOTP generation & 2FA checkpoint completion
         (`POST /passport/totp/verify_without_login/` + retry `/passport/user/login/` with `verify_ticket`)
       - Mobile Session Elevation (`/passport/token/beat/v2/` + `/passport/account/info/v2/`) &
         SQLite `DeviceStore` persistence.
    2. `user|pass|hotmail`:
       - Pre-send `seen_message_ids` snapshot on `D:\\otpHotmail` (`hotmail_otp_sdk` Graph/IMAP)
       - Password login (`POST /passport/user/login/`) with automatic fallback to Email 2FA checkpoint
         OR Direct Email OTP Code Login (`POST /passport/email/send_code/` -> `D:\\otpHotmail` auto-OTP ->
         `POST /passport/app/email/code_login/` `type=13` or `/passport/password/reset_by_email_ticket/`)
       - Mobile Session Elevation & SQLite `DeviceStore` persistence (with optional `tk_live_usr_*` API key).
    """

    def __init__(
        self,
        sdk: TikTokSDK,
        *,
        hotmail_fetcher: HotmailOtpAutoFetcher | None = None,
    ) -> None:
        self.sdk = sdk
        self.hotmail_fetcher = hotmail_fetcher or HotmailOtpAutoFetcher()

    def prepare_dual_login_plan(
        self,
        raw_credential: str | ParsedLoginCredential,
        *,
        hotmail_accounts_map: dict[str, str | dict[str, str]] | None = None,
        hotmail_accounts_file: str | None = None,
        mock_verify_ticket: str = "v_tkt_preview_01",
        mock_passport_ticket: str = "p_tkt_preview_01",
        mock_email_otp: str = "482019",
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Build deterministic wire requests for every stage of `user|pass|2fa` or `user|pass|hotmail`
        without sending live network traffic (ideal for dry-run inspection and parity verification)."""
        cred = (
            raw_credential
            if isinstance(raw_credential, ParsedLoginCredential)
            else parse_dual_login_credential(
                raw_credential,
                hotmail_accounts_map=hotmail_accounts_map,
                hotmail_accounts_file=hotmail_accounts_file,
            )
        )
        base_ts = ts if ts is not None else int(time.time())
        step1_pwd_req = self.sdk.passport_suite.prepare_password_login(
            cred.username,
            cred.password,
            ts=base_ts,
        )

        if cred.login_mode == DualCredentialMode.PASSWORD_ONLY:
            return {
                "login_mode": cred.login_mode.value,
                "username": cred.username,
                "1_password_login_request": step1_pwd_req,
            }

        if cred.login_mode == DualCredentialMode.TOTP_2FA:
            totp_code = generate_totp_code(cred.totp_secret, timestamp=base_ts)
            step2_totp_verify_req = self.sdk.two_step_suite.prepare_totp_verify_without_login(
                totp_code,
                verify_ticket=mock_verify_ticket,
                passport_ticket=mock_passport_ticket,
                ts=base_ts + 1,
            )
            step2b_retry_login_req = self.sdk.passport_suite.prepare_password_login(
                cred.username,
                cred.password,
                verify_ticket=mock_verify_ticket,
                ts=base_ts + 2,
            )
            return {
                "login_mode": cred.login_mode.value,
                "username": cred.username,
                "generated_totp_code": totp_code,
                "1_password_login_request": step1_pwd_req,
                "2a_totp_verify_without_login_request": step2_totp_verify_req,
                "2b_passport_retry_login_request": step2b_retry_login_req,
            }

        target_email = cred.hotmail_email or cred.username
        send_code_spec = AccountOnboardingSpec(
            identifier=target_email,
            password=cred.password,
            registration_method="email",
            scene_code=EMAIL_SCENE_CODE_LOGIN,
        )
        step2_send_email_otp_req = self.sdk.passport_suite.prepare_send_otp_code(
            send_code_spec,
            ts=base_ts + 1,
        )
        step3a_email_code_login_req = self.sdk.passport_suite.prepare_email_code_login(
            target_email,
            mock_email_otp,
            ts=base_ts + 2,
        )
        step3b_2fa_retry_req = self.sdk.passport_suite.prepare_password_login(
            cred.username,
            cred.password,
            verify_ticket=mock_verify_ticket,
            ts=base_ts + 2,
        )
        return {
            "login_mode": cred.login_mode.value,
            "username": cred.username,
            "hotmail_email": target_email,
            "has_hotmail_oauth_credentials": cred.has_hotmail_oauth_credentials,
            "1_password_login_request": step1_pwd_req,
            "2_send_email_otp_request": step2_send_email_otp_req,
            "3a_direct_email_code_login_request": step3a_email_code_login_req,
            "3b_2fa_email_retry_login_request": step3b_2fa_retry_req,
        }

    @staticmethod
    def _needs_2fa_or_otp_verification(res: PassportOperationResult) -> bool:
        if res.passport_ticket_2fa or res.verify_ticket_2fa:
            return True
        if res.error_code in _TWO_FACTOR_CHECKPOINT_CODES:
            return True
        inner = res.raw_response.get("data") if isinstance(res.raw_response.get("data"), dict) else {}
        if inner.get("not_login_ticket") or inner.get("verify_ticket") or inner.get("passport_ticket"):
            return True
        desc_low = (res.error_message or "").lower()
        return any(k in desc_low for k in ("two-step", "2-step", "2fa", "totp", "verification", "verify"))

    def _finalize_mobile_elevation(
        self,
        auth_res: PassportOperationResult,
        *,
        login_mode: DualCredentialMode,
        step_completed: str,
        otp_code_used: str = "",
        hotmail_email: str = "",
        rotated_refresh_token: str = "",
        elevate_network: bool = True,
        issue_api_key: bool = True,
        flow_steps: dict[str, Any] | None = None,
    ) -> DualFormatLoginResult:
        from .cookie_bridge import _purge_web_only_cookies_from_sdk, decode_ucp_v1_token, strip_web_only_cookies

        steps = dict(flow_steps or {})
        raw_cookies = {**self.sdk.cookie_jar.export_dict(), **self.sdk.client.export_cookies()}
        if auth_res.session_id:
            raw_cookies["sessionid"] = auth_res.session_id
            raw_cookies["sessionid_ss"] = auth_res.session_id
            raw_cookies["sid_tt"] = auth_res.session_id
        if auth_res.user_id and "uid_tt" not in raw_cookies:
            raw_cookies["uid_tt"] = auth_res.user_id
        clean_cookies = strip_web_only_cookies(raw_cookies)
        clean_cookies["tt_ticket_guard_has_set_public_key"] = "1"
        _purge_web_only_cookies_from_sdk(self.sdk)
        self.sdk.cookie_jar.import_dict(clean_cookies)
        self.sdk.client.import_cookies(clean_cookies)

        final_uid = auth_res.user_id
        final_user = auth_res.username
        final_sec = auth_res.sec_user_id
        final_xtt = auth_res.x_tt_token or self.sdk._x_tt_token

        if elevate_network and (not final_xtt or not final_uid or not final_sec):
            beat_resp = self.sdk.call_catalog("passport_token_beat_v2")
            self.sdk._harvest_response_security_keys(beat_resp)
            beat_json = beat_resp.json_data if isinstance(beat_resp.json_data, dict) else {}
            beat_data = beat_json.get("data") if isinstance(beat_json.get("data"), dict) else {}
            beat_err = int(beat_data.get("error_code") or beat_json.get("error_code") or 0)
            if beat_resp.status_code != 200 or beat_err != 0:
                return DualFormatLoginResult(
                    success=False,
                    login_mode=login_mode.value,
                    step_completed="mobile_native_refresh_failed",
                    account_id=final_uid,
                    username=final_user,
                    sec_user_id=final_sec,
                    device_id=self.sdk.device_id,
                    install_id=self.sdk.install_id,
                    otp_code_used=otp_code_used,
                    hotmail_email=hotmail_email,
                    rotated_refresh_token=rotated_refresh_token,
                    is_mobile_ready=False,
                    persisted_in_store=False,
                    session_origin="",
                    error_code=beat_err or beat_resp.status_code or 1004,
                    error_message=str(beat_data.get("description") or beat_json.get("message") or "Token beat failed"),
                    flow_steps=steps,
                )
            final_xtt = final_xtt or self.sdk._x_tt_token
            info_resp = self.sdk.call_catalog("passport_account_info_v2")
            self.sdk._harvest_response_security_keys(info_resp)
            info_json = info_resp.json_data if isinstance(info_resp.json_data, dict) else {}
            from .cookie_bridge import detect_banned_account_payload

            info_banned, info_ban_code, info_ban_msg = detect_banned_account_payload(info_json)
            if info_banned:
                return DualFormatLoginResult(
                    success=False,
                    login_mode=login_mode.value,
                    step_completed="account_banned",
                    account_id=final_uid,
                    username=final_user,
                    sec_user_id=final_sec,
                    device_id=self.sdk.device_id,
                    install_id=self.sdk.install_id,
                    otp_code_used=otp_code_used,
                    hotmail_email=hotmail_email,
                    rotated_refresh_token=rotated_refresh_token,
                    account_banned=True,
                    session_origin="",
                    error_code=info_ban_code or 1024,
                    error_message=info_ban_msg,
                    flow_steps=steps,
                )
            info_data = info_json.get("data") if isinstance(info_json.get("data"), dict) else {}
            info_err = int(info_data.get("error_code") or info_json.get("error_code") or 0)
            if info_resp.status_code != 200 or not info_json or info_err != 0:
                return DualFormatLoginResult(
                    success=False,
                    login_mode=login_mode.value,
                    step_completed="mobile_native_refresh_failed",
                    account_id=final_uid,
                    username=final_user,
                    sec_user_id=final_sec,
                    device_id=self.sdk.device_id,
                    install_id=self.sdk.install_id,
                    otp_code_used=otp_code_used,
                    hotmail_email=hotmail_email,
                    rotated_refresh_token=rotated_refresh_token,
                    is_mobile_ready=False,
                    persisted_in_store=False,
                    session_origin="",
                    error_code=info_err or info_resp.status_code or 1004,
                    error_message=str(info_data.get("description") or info_json.get("message") or "Account info fetch failed"),
                    flow_steps=steps,
                )
            final_uid = final_uid or str(info_data.get("user_id_str") or info_data.get("user_id") or "").strip()
            final_sec = final_sec or str(info_data.get("sec_user_id") or "").strip()
            final_user = final_user or str(info_data.get("username") or info_data.get("screen_name") or "").strip()
            if final_uid and final_sec:
                self.sdk.bind_sec_uid(final_uid, final_sec)
            steps["mobile_native_refresh"] = {
                "has_x_tt_token": bool(final_xtt),
                "has_uid": bool(final_uid),
                "has_sec_uid": bool(final_sec),
            }

        from .cookie_bridge import _parse_passport_app_id

        inner = auth_res.raw_response.get("data") if isinstance(auth_res.raw_response.get("data"), dict) else {}
        session_origin = (
            ("mobile_native" if _parse_passport_app_id(inner.get("app_id")) != 1459 else "web_elevated")
            if elevate_network
            else "unverified_offline"
        )
        final_cloud_token = str(getattr(self.sdk, "_cloud_token", "") or inner.get("cloud_token") or "").strip()
        final_d_ticket = str(getattr(self.sdk, "_d_ticket", "") or clean_cookies.get("d_ticket") or inner.get("d_ticket") or "").strip()
        final_oidc_secret = str(getattr(self.sdk, "_oidc_device_secret", "") or inner.get("oidc_device_secret") or "").strip()
        final_user = final_user or (f"user_{final_uid}" if final_uid else "")
        final_idc = self.sdk._store_idc or clean_cookies.get("store-idc", "")
        final_cc = self.sdk._store_country or clean_cookies.get("store-country-code", "")
        final_sess = auth_res.session_id or clean_cookies.get("sessionid", "")

        if self.sdk.store is not None and not self.sdk.device_id:
            elev_fallback = self.sdk.convert_browser_cookies_to_mobile_session(
                clean_cookies,
                execute_network=False,
            )
            if elev_fallback.device_id and not self.sdk.device_id:
                self.sdk.client.device_id = elev_fallback.device_id
                self.sdk.client.iid = elev_fallback.install_id

        persisted = False
        if self.sdk.store is not None and self.sdk.device_id:
            self.sdk.store.update_security_keys(
                self.sdk.device_id,
                x_tt_token=final_xtt or None,
                store_idc=final_idc or None,
                store_country=final_cc or None,
                session_key=final_sess or None,
                cookies=clean_cookies,
                cloud_token=final_cloud_token or None,
                d_ticket=final_d_ticket or None,
                oidc_device_secret=final_oidc_secret or None,
                session_origin=session_origin,
            )
            self.sdk._session_origin = session_origin
            persisted = True

        minted_key = ""
        if issue_api_key and self.sdk.store is not None and self.sdk.device_id and final_uid:
            minted_key = self.sdk.store.issue_tenant_api_key(
                self.sdk.device_id,
                account_id=final_uid,
                username=final_user,
                sec_user_id=final_sec,
                status="active",
            )

        final_cookie_header = "; ".join(f"{k}={v}" for k, v in clean_cookies.items() if k and v)
        flags: dict[str, Any] = {
            "x_bd_client_key": self.sdk._bd_client_key,
            "x_bd_kmsv": self.sdk._bd_kmsv,
            "cmpl_token": self.sdk._cmpl_token or clean_cookies.get("cmpl_token", ""),
            "session_origin": session_origin,
        }
        for k in (
            "email_ticket",
            "id_token",
            "id_token_id",
            "oidc_device_secret",
            "successful_login_token",
            "store_geo",
            "store_vdc",
            "app_id",
        ):
            if inner.get(k) not in (None, ""):
                flags[k] = inner[k]
        if final_xtt and "--" in final_xtt and final_xtt.endswith("-3.0.1"):
            flags["x_tt_token_v3_decoded"] = decode_ucp_v1_token(final_xtt)

        steps["mobile_session_elevation"] = {
            "success": True,
            "account_banned": False,
            "device_id": self.sdk.device_id,
            "install_id": self.sdk.install_id,
            "has_x_tt_token": bool(final_xtt),
            "session_origin": session_origin,
        }

        return DualFormatLoginResult(
            success=True,
            login_mode=login_mode.value,
            step_completed=step_completed,
            account_id=final_uid,
            username=final_user,
            sec_user_id=final_sec,
            device_id=self.sdk.device_id,
            install_id=self.sdk.install_id,
            session_id=final_sess,
            x_tt_token=final_xtt,
            store_idc=final_idc,
            store_country=final_cc,
            api_key=minted_key,
            otp_code_used=otp_code_used,
            hotmail_email=hotmail_email,
            rotated_refresh_token=rotated_refresh_token,
            is_mobile_ready=bool(elevate_network),
            persisted_in_store=persisted,
            mobile_cookies=clean_cookies,
            mobile_cookie_header=final_cookie_header,
            cloud_token=final_cloud_token,
            d_ticket=final_d_ticket,
            oidc_device_secret=final_oidc_secret,
            session_origin=session_origin,
            harvested_flags=flags,
            flow_steps=steps,
        )

    @staticmethod
    def _extract_2sv_checkpoint_meta(res: PassportOperationResult) -> dict[str, Any]:
        inner = res.raw_response.get("data") if isinstance(res.raw_response.get("data"), dict) else {}
        raw_ways = inner.get("verify_ways")
        ways: list[str] = []
        if isinstance(raw_ways, list):
            for entry in raw_ways:
                if isinstance(entry, dict):
                    w = str(entry.get("verify_way") or "").strip().lower()
                elif isinstance(entry, str):
                    w = entry.strip().lower()
                else:
                    w = ""
                if w and w not in ways:
                    ways.append(w)
        return {
            "verify_ticket": (res.verify_ticket_2fa or str(inner.get("verify_ticket") or "")).strip(),
            "passport_ticket": (res.passport_ticket_2fa or str(inner.get("passport_ticket") or "")).strip(),
            "not_login_ticket": str(inner.get("not_login_ticket") or "").strip(),
            "profile_key": str(inner.get("profile_key") or "").strip(),
            "default_verify_way": str(inner.get("default_verify_way") or "").strip().lower(),
            "verify_ways": ways,
        }

    def _call_totp_verify_once(
        self,
        code: str,
        *,
        verify_ticket: str,
        passport_ticket: str,
    ) -> PassportOperationResult:
        resp = self.sdk.passport_suite._execute_passport_with_failover(
            lambda h: self.sdk.two_step_suite.prepare_totp_verify_without_login(
                code,
                verify_ticket=verify_ticket,
                passport_ticket=passport_ticket,
                host=h,
            )
        )
        return self.sdk.passport_suite._parse_auth_resp(resp, "totp_verify_without_login")

    def _execute_totp_2fa_flow(
        self,
        cred: ParsedLoginCredential,
        *,
        bdturing_verify_ticket: str = "",
        elevate_network: bool = True,
        issue_api_key: bool = True,
        proxy_url: str | None = None,
        otp_timeout_sec: float = 45.0,
        otp_poll_interval_sec: float = 2.5,
        sleep_fn: Callable[[float], None] = time.sleep,
        ts: int | None = None,
    ) -> DualFormatLoginResult:
        steps: dict[str, Any] = {}
        pwd_res = self.sdk.passport_suite.login_with_password(
            cred.username,
            cred.password,
            bdturing_verify_ticket=bdturing_verify_ticket,
        )
        steps["1_password_login"] = {
            "success": pwd_res.success,
            "step": pwd_res.step,
            "error_code": pwd_res.error_code,
            "has_session_id": bool(pwd_res.session_id),
        }

        if pwd_res.challenge and pwd_res.challenge.is_challenge:
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="challenge_required",
                challenge=pwd_res.challenge,
                error_code=pwd_res.error_code,
                error_message=pwd_res.error_message,
                flow_steps=steps,
            )

        if pwd_res.step == "account_banned":
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="account_banned",
                account_id=pwd_res.user_id,
                username=pwd_res.username or cred.username,
                account_banned=True,
                error_code=pwd_res.error_code or 1024,
                error_message=pwd_res.error_message,
                flow_steps=steps,
            )

        if pwd_res.success and pwd_res.session_id and not self._needs_2fa_or_otp_verification(pwd_res):
            return self._finalize_mobile_elevation(
                pwd_res,
                login_mode=cred.login_mode,
                step_completed="password_login_direct",
                elevate_network=elevate_network,
                issue_api_key=issue_api_key,
                flow_steps=steps,
            )

        if cred.login_mode != DualCredentialMode.TOTP_2FA:
            is_two_fa = self._needs_2fa_or_otp_verification(pwd_res)
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="2fa_required_no_secret" if is_two_fa else "password_login_failed",
                error_code=pwd_res.error_code,
                error_message=pwd_res.error_message
                or (
                    "Account requires 2FA/OTP verification but no 2FA secret or Hotmail credentials were provided"
                    if is_two_fa
                    else "Password login failed"
                ),
                flow_steps=steps,
            )

        meta = self._extract_2sv_checkpoint_meta(pwd_res)
        v_ticket = meta["verify_ticket"] or meta["not_login_ticket"]
        p_ticket = meta["passport_ticket"]
        nl_ticket = meta["not_login_ticket"]
        profile_key = meta["profile_key"]
        verify_ways: list[str] = meta["verify_ways"]
        default_way: str = meta["default_verify_way"]

        if verify_ways and "totp_verify" not in verify_ways and default_way != "totp_verify":
            steps["2sv_checkpoint"] = {
                "default_verify_way": default_way,
                "verify_ways": verify_ways,
            }
            if "email_verify" in verify_ways and cred.has_hotmail_oauth_credentials:
                return self._execute_hotmail_otp_flow(
                    cred,
                    bdturing_verify_ticket=bdturing_verify_ticket,
                    otp_timeout_sec=otp_timeout_sec,
                    otp_poll_interval_sec=otp_poll_interval_sec,
                    elevate_network=elevate_network,
                    issue_api_key=issue_api_key,
                    proxy_url=proxy_url,
                    sleep_fn=sleep_fn,
                    initial_pwd_res=pwd_res,
                )
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="totp_not_bound_on_account",
                error_code=pwd_res.error_code or 2046,
                error_message=f"totp_not_bound_on_account: available_verify_ways={','.join(verify_ways)}",
                flow_steps=steps,
            )

        if not (v_ticket or p_ticket or self._needs_2fa_or_otp_verification(pwd_res)):
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="password_login_failed",
                error_code=pwd_res.error_code,
                error_message=pwd_res.error_message or "Password login failed without 2FA checkpoint",
                flow_steps=steps,
            )

        is_static_code = bool(_SIX_DIGIT_CODE_RE.fullmatch(cred.totp_secret.strip()))
        if ts is None and not is_static_code:
            rem = 30 - (int(time.time()) % 30)
            if rem <= 3:
                sleep_fn(float(rem) + 0.5)
        totp_code = generate_totp_code(cred.totp_secret, timestamp=ts)

        prev_csrf = self.sdk.native_auth._current_csrf_cookie()
        totp_res = self._call_totp_verify_once(
            totp_code,
            verify_ticket=v_ticket,
            passport_ticket=p_ticket,
        )
        if (
            not totp_res.success
            and totp_res.step != "account_banned"
            and not (totp_res.challenge and totp_res.challenge.is_challenge)
            and totp_res.error_code == 2035
            and self.sdk.native_auth._has_rotated_csrf_cookie({}, prev_csrf)
        ):
            steps["2a_totp_csrf_retried"] = True
            totp_res = self._call_totp_verify_once(
                totp_code,
                verify_ticket=v_ticket,
                passport_ticket=p_ticket,
            )

        skew_hint = totp_res.error_code in (1016, 1202, 2015, 2021, 2047, 2050) or any(
            w in (totp_res.error_message or "").lower()
            for w in (
                "incorrect",
                "invalid code",
                "wrong code",
                "code expired",
                "expired verification",
                "totp",
            )
        )
        if (
            not totp_res.success
            and totp_res.step != "account_banned"
            and not (totp_res.challenge and totp_res.challenge.is_challenge)
            and not is_static_code
            and totp_res.error_code not in (0, 7, 1105, 1109, 2035)
            and skew_hint
        ):
            base_ts = int(ts) if ts is not None else int(time.time())
            delta = -30 if (base_ts % 30) < 15 else 30
            alt_code = generate_totp_code(cred.totp_secret, timestamp=base_ts + delta)
            if alt_code != totp_code:
                totp_res = self._call_totp_verify_once(
                    alt_code,
                    verify_ticket=v_ticket,
                    passport_ticket=p_ticket,
                )
                totp_code = alt_code
                steps["2a_totp_skew_retry"] = {
                    "success": totp_res.success,
                    "error_code": totp_res.error_code,
                }

        steps["2a_totp_verify_without_login"] = {
            "success": totp_res.success,
            "error_code": totp_res.error_code,
            "has_session_id": bool(totp_res.session_id),
        }

        if totp_res.step == "account_banned" or (totp_res.challenge and totp_res.challenge.is_challenge):
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed=totp_res.step,
                otp_code_used=totp_code,
                account_banned=(totp_res.step == "account_banned"),
                challenge=totp_res.challenge,
                error_code=totp_res.error_code,
                error_message=totp_res.error_message,
                flow_steps=steps,
            )

        if totp_res.success and totp_res.session_id:
            return self._finalize_mobile_elevation(
                totp_res,
                login_mode=cred.login_mode,
                step_completed="totp_2fa_verified",
                otp_code_used=totp_code,
                elevate_network=elevate_network,
                issue_api_key=issue_api_key,
                flow_steps=steps,
            )

        if not totp_res.success:
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="totp_2fa_failed",
                otp_code_used=totp_code,
                challenge=totp_res.challenge,
                error_code=totp_res.error_code,
                error_message=totp_res.error_message or "TOTP verification failed",
                flow_steps=steps,
            )

        success_ticket = totp_res.ticket or totp_res.verify_ticket_2fa or v_ticket or p_ticket
        cont_res = self.sdk.passport_suite.login_with_password(
            cred.username,
            cred.password,
            bdturing_verify_ticket=bdturing_verify_ticket,
            verify_ticket=success_ticket,
            not_login_ticket=nl_ticket,
            profile_key=profile_key,
            run_pre_login=False,
        )
        steps["2b_retry_login_with_verify_ticket"] = {
            "success": cont_res.success,
            "error_code": cont_res.error_code,
            "has_session_id": bool(cont_res.session_id),
        }

        if cont_res.success:
            return self._finalize_mobile_elevation(
                cont_res,
                login_mode=cred.login_mode,
                step_completed="totp_2fa_retry_login",
                otp_code_used=totp_code,
                elevate_network=elevate_network,
                issue_api_key=issue_api_key,
                flow_steps=steps,
            )

        if (
            cont_res.step != "account_banned"
            and not (cont_res.challenge and cont_res.challenge.is_challenge)
            and self._needs_2fa_or_otp_verification(cont_res)
        ):
            meta2 = self._extract_2sv_checkpoint_meta(cont_res)
            if "email_verify" in meta2["verify_ways"] and cred.has_hotmail_oauth_credentials:
                return self._execute_hotmail_otp_flow(
                    cred,
                    bdturing_verify_ticket=bdturing_verify_ticket,
                    otp_timeout_sec=otp_timeout_sec,
                    otp_poll_interval_sec=otp_poll_interval_sec,
                    elevate_network=elevate_network,
                    issue_api_key=issue_api_key,
                    proxy_url=proxy_url,
                    sleep_fn=sleep_fn,
                    initial_pwd_res=cont_res,
                )
            if meta2["verify_ways"] and "totp_verify" not in meta2["verify_ways"]:
                return DualFormatLoginResult(
                    success=False,
                    login_mode=cred.login_mode.value,
                    step_completed="two_step_unsupported_channel",
                    otp_code_used=totp_code,
                    error_code=cont_res.error_code or 2046,
                    error_message=f"two_step_unsupported_channel: {','.join(meta2['verify_ways'])}",
                    flow_steps=steps,
                )

        totp_banned = cont_res.step == "account_banned" or totp_res.step == "account_banned"
        return DualFormatLoginResult(
            success=False,
            login_mode=cred.login_mode.value,
            step_completed="account_banned" if totp_banned else "totp_2fa_failed",
            otp_code_used=totp_code,
            account_banned=totp_banned,
            challenge=cont_res.challenge or totp_res.challenge,
            error_code=cont_res.error_code or totp_res.error_code,
            error_message=cont_res.error_message or totp_res.error_message or "2FA TOTP verification failed",
            flow_steps=steps,
        )

    def _execute_hotmail_otp_flow(
        self,
        cred: ParsedLoginCredential,
        *,
        bdturing_verify_ticket: str = "",
        prefer_direct_email_code_login: bool = False,
        reset_password_on_otp: bool = False,
        otp_timeout_sec: float = 45.0,
        otp_poll_interval_sec: float = 2.5,
        elevate_network: bool = True,
        issue_api_key: bool = True,
        proxy_url: str | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        initial_pwd_res: PassportOperationResult | None = None,
    ) -> DualFormatLoginResult:
        steps: dict[str, Any] = {}
        target_email = cred.hotmail_email or cred.username
        effective_proxy = (proxy_url or getattr(self.sdk.client, "proxy", None) or "").strip() or None

        # Snapshot existing message_ids in Hotmail inbox before any OTP is triggered
        seen_ids = self.hotmail_fetcher.snapshot_seen_message_ids(cred, proxy_url=effective_proxy)
        steps["0_hotmail_seen_ids_snapshot"] = len(seen_ids)

        from .passport_native_auth import TWO_STEP_ERROR_CODES

        p_ticket = ""
        v_ticket = ""
        nl_ticket = ""
        is_true_2sv = False
        if initial_pwd_res is not None or not prefer_direct_email_code_login:
            pwd_res = (
                initial_pwd_res
                if initial_pwd_res is not None
                else self.sdk.passport_suite.login_with_password(
                    cred.username,
                    cred.password,
                    bdturing_verify_ticket=bdturing_verify_ticket,
                )
            )
            inner = pwd_res.raw_response.get("data") if isinstance(pwd_res.raw_response.get("data"), dict) else {}
            p_ticket = pwd_res.passport_ticket_2fa or str(inner.get("passport_ticket") or "").strip()
            v_ticket = pwd_res.verify_ticket_2fa or str(inner.get("verify_ticket") or "").strip()
            nl_ticket = str(inner.get("not_login_ticket") or "").strip()
            is_true_2sv = int(pwd_res.error_code or 0) in TWO_STEP_ERROR_CODES
            pwd_idv = pwd_res.idv_decision_conf if isinstance(pwd_res.idv_decision_conf, dict) else {}
            steps["1_password_login"] = {
                "success": pwd_res.success,
                "step": pwd_res.step,
                "error_code": pwd_res.error_code,
                "error_message": str(pwd_res.error_message or "")[:120],
                "is_true_2sv": is_true_2sv,
                "has_session_id": bool(pwd_res.session_id),
                "has_verify_ticket": bool(v_ticket),
                "has_passport_ticket": bool(p_ticket),
                "has_not_login_ticket": bool(nl_ticket),
                "default_verify_way": str(inner.get("default_verify_way") or ""),
                "idv_header_present": bool(pwd_idv),
                "idv_code": str(pwd_idv.get("code") or ""),
                "idv_need_replay": bool(pwd_idv.get("need_replay")),
                "idv_type": str(pwd_idv.get("type") or ""),
                "idv_keys": list(pwd_idv.get("keys") or []),
                "data_keys": sorted(str(k) for k in inner.keys())[:20],
            }
            if pwd_res.challenge and pwd_res.challenge.is_challenge:
                return DualFormatLoginResult(
                    success=False,
                    login_mode=cred.login_mode.value,
                    step_completed="challenge_required",
                    hotmail_email=target_email,
                    challenge=pwd_res.challenge,
                    error_code=pwd_res.error_code,
                    error_message=pwd_res.error_message,
                    flow_steps=steps,
                )
            if pwd_res.step == "account_banned":
                return DualFormatLoginResult(
                    success=False,
                    login_mode=cred.login_mode.value,
                    step_completed="account_banned",
                    account_id=pwd_res.user_id,
                    username=pwd_res.username or cred.username,
                    hotmail_email=target_email,
                    account_banned=True,
                    error_code=pwd_res.error_code or 1024,
                    error_message=pwd_res.error_message,
                    flow_steps=steps,
                )
            if pwd_res.success and pwd_res.session_id and not self._needs_2fa_or_otp_verification(pwd_res):
                return self._finalize_mobile_elevation(
                    pwd_res,
                    login_mode=cred.login_mode,
                    step_completed="password_login_direct",
                    hotmail_email=target_email,
                    elevate_network=elevate_network,
                    issue_api_key=issue_api_key,
                    flow_steps=steps,
                )

        if reset_password_on_otp:
            scene = EMAIL_SCENE_VERIFY_RECOVER
            send_identifier = target_email
            send_vt = ""
            send_pt = ""
            send_nlt = ""
            ticket_kind = "none"
        elif is_true_2sv and v_ticket:
            scene = EMAIL_SCENE_2SV_VERIFY
            send_identifier = ""
            send_vt = v_ticket
            send_pt = ""
            send_nlt = nl_ticket
            ticket_kind = "verify_ticket"
        elif p_ticket:
            scene = EMAIL_SCENE_PASSPORT_TICKET_VERIFY
            send_identifier = ""
            send_vt = ""
            send_pt = p_ticket
            send_nlt = nl_ticket
            ticket_kind = "passport_ticket"
        else:
            scene = EMAIL_SCENE_CODE_LOGIN
            send_identifier = target_email
            send_vt = ""
            send_pt = ""
            send_nlt = ""
            ticket_kind = "none"
        send_spec = AccountOnboardingSpec(
            identifier=send_identifier,
            password=cred.password,
            registration_method="email",
            scene_code=scene,
            bdturing_verify_ticket=bdturing_verify_ticket,
        )
        since_ts = time.time()
        send_res = self.sdk.passport_suite.send_otp_code(
            send_spec,
            verify_ticket=send_vt,
            passport_ticket=send_pt,
            not_login_ticket=send_nlt,
        )
        if (
            not send_res.success
            and ticket_kind == "passport_ticket"
            and target_email
            and send_res.step != "account_banned"
            and not (send_res.challenge and send_res.challenge.is_challenge)
        ):
            steps["2a_send_email_otp_passport_ticket"] = {
                "success": False,
                "scene_code": scene,
                "error_code": send_res.error_code,
            }
            scene = EMAIL_SCENE_CODE_LOGIN
            send_identifier = target_email
            send_vt = ""
            send_pt = ""
            send_nlt = ""
            ticket_kind = "none"
            send_spec = AccountOnboardingSpec(
                identifier=send_identifier,
                password=cred.password,
                registration_method="email",
                scene_code=scene,
                bdturing_verify_ticket=bdturing_verify_ticket,
            )
            since_ts = time.time()
            send_res = self.sdk.passport_suite.send_otp_code(send_spec)
        steps["2_send_email_otp"] = {
            "success": send_res.success,
            "scene_code": scene,
            "ticket_kind": ticket_kind,
            "error_code": send_res.error_code,
        }
        if send_res.challenge and send_res.challenge.is_challenge:
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="challenge_required",
                hotmail_email=target_email,
                challenge=send_res.challenge,
                error_code=send_res.error_code,
                error_message=send_res.error_message,
                flow_steps=steps,
            )
        if not send_res.success:
            send_banned = send_res.step == "account_banned"
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="account_banned" if send_banned else "send_email_otp_failed",
                hotmail_email=target_email,
                account_banned=send_banned,
                error_code=send_res.error_code,
                error_message=send_res.error_message or "Failed to dispatch email OTP",
                flow_steps=steps,
            )

        otp_fetch = self.hotmail_fetcher.poll_tiktok_otp(
            cred,
            seen_message_ids=seen_ids,
            since_epoch_sec=since_ts,
            timeout_sec=otp_timeout_sec,
            poll_interval_sec=otp_poll_interval_sec,
            proxy_url=effective_proxy,
            sleep_fn=sleep_fn,
        )
        steps["3_hotmail_auto_otp"] = {
            "success": otp_fetch.success,
            "provider": otp_fetch.provider,
            "has_message_id": bool(otp_fetch.message_id),
            "has_subject": bool(otp_fetch.subject),
            "error": otp_fetch.error_message,
        }
        if not otp_fetch.success or not otp_fetch.otp_code:
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="hotmail_otp_fetch_failed",
                hotmail_email=target_email,
                rotated_refresh_token=otp_fetch.rotated_refresh_token,
                error_code=408,
                error_message=otp_fetch.error_message or "Failed to retrieve OTP from Hotmail",
                flow_steps=steps,
            )

        otp_code = otp_fetch.otp_code

        if ticket_kind in ("verify_ticket", "passport_ticket") and not reset_password_on_otp:
            chk_2fa_res = self.sdk.passport_suite.check_email_code(
                "",
                otp_code,
                scene_code=scene,
                verify_ticket=v_ticket if ticket_kind == "verify_ticket" else "",
                passport_ticket=p_ticket if ticket_kind == "passport_ticket" else "",
                not_login_ticket=nl_ticket,
                bdturing_verify_ticket=bdturing_verify_ticket,
            )
            steps["4a_email_ticket_check"] = {
                "success": chk_2fa_res.success,
                "scene_code": scene,
                "ticket_kind": ticket_kind,
                "error_code": chk_2fa_res.error_code,
                "has_ticket": bool(chk_2fa_res.verify_ticket_2fa or chk_2fa_res.ticket),
            }
            if chk_2fa_res.step == "account_banned" or (chk_2fa_res.challenge and chk_2fa_res.challenge.is_challenge):
                return DualFormatLoginResult(
                    success=False,
                    login_mode=cred.login_mode.value,
                    step_completed=chk_2fa_res.step,
                    otp_code_used=otp_code,
                    hotmail_email=target_email,
                    rotated_refresh_token=otp_fetch.rotated_refresh_token,
                    account_banned=(chk_2fa_res.step == "account_banned"),
                    challenge=chk_2fa_res.challenge,
                    error_code=chk_2fa_res.error_code,
                    error_message=chk_2fa_res.error_message,
                    flow_steps=steps,
                )
            if not chk_2fa_res.success:
                return DualFormatLoginResult(
                    success=False,
                    login_mode=cred.login_mode.value,
                    step_completed="email_2fa_check_failed",
                    otp_code_used=otp_code,
                    hotmail_email=target_email,
                    rotated_refresh_token=otp_fetch.rotated_refresh_token,
                    error_code=chk_2fa_res.error_code,
                    error_message=chk_2fa_res.error_message or "Email 2FA code verification failed",
                    flow_steps=steps,
                )
            if ticket_kind == "passport_ticket":
                pt_for_login = chk_2fa_res.ticket or p_ticket
                pt_resp = self.sdk.passport_suite._execute_passport_with_failover(
                    lambda h: self.sdk.native_auth.prepare_ticket_login(
                        pt_for_login,
                        kind="passport_ticket",
                        host=h,
                    )
                )
                cont_res = self.sdk.passport_suite._parse_auth_resp(pt_resp, "passport_ticket_login")
                steps["4a_login_by_passport_ticket"] = {
                    "success": cont_res.success,
                    "error_code": cont_res.error_code,
                }
                if not cont_res.success and chk_2fa_res.ticket:
                    cont_res = self.sdk.passport_suite.login_with_password(
                        cred.username,
                        cred.password,
                        bdturing_verify_ticket=bdturing_verify_ticket,
                        verify_ticket=chk_2fa_res.ticket,
                        not_login_ticket=nl_ticket,
                    )
                    steps["4a_retry_login_email_2fa"] = {
                        "success": cont_res.success,
                        "error_code": cont_res.error_code,
                    }
            else:
                success_ticket = chk_2fa_res.verify_ticket_2fa or chk_2fa_res.ticket or v_ticket
                cont_res = self.sdk.passport_suite.login_with_password(
                    cred.username,
                    cred.password,
                    bdturing_verify_ticket=bdturing_verify_ticket,
                    verify_ticket=success_ticket,
                    not_login_ticket=nl_ticket,
                )
                steps["4a_retry_login_email_2fa"] = {
                    "success": cont_res.success,
                    "error_code": cont_res.error_code,
                }
            if cont_res.step == "account_banned" or (cont_res.challenge and cont_res.challenge.is_challenge):
                return DualFormatLoginResult(
                    success=False,
                    login_mode=cred.login_mode.value,
                    step_completed=cont_res.step,
                    otp_code_used=otp_code,
                    hotmail_email=target_email,
                    rotated_refresh_token=otp_fetch.rotated_refresh_token,
                    account_banned=(cont_res.step == "account_banned"),
                    challenge=cont_res.challenge,
                    error_code=cont_res.error_code,
                    error_message=cont_res.error_message,
                    flow_steps=steps,
                )
            if cont_res.success:
                return self._finalize_mobile_elevation(
                    cont_res,
                    login_mode=cred.login_mode,
                    step_completed="hotmail_email_2fa_completed",
                    otp_code_used=otp_code,
                    hotmail_email=target_email,
                    rotated_refresh_token=otp_fetch.rotated_refresh_token,
                    elevate_network=elevate_network,
                    issue_api_key=issue_api_key,
                    flow_steps=steps,
                )
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="email_2fa_login_failed",
                otp_code_used=otp_code,
                hotmail_email=target_email,
                rotated_refresh_token=otp_fetch.rotated_refresh_token,
                error_code=cont_res.error_code,
                error_message=cont_res.error_message
                or (
                    f"email_2fa_login_failed (error_code={cont_res.error_code})"
                    if cont_res.error_code
                    else "Email 2FA login continuation failed"
                ),
                flow_steps=steps,
            )

        # Step 4B: If password reset flow requested (check_code -> reset_by_email_ticket)
        if reset_password_on_otp:
            chk_res = self.sdk.passport_suite.check_email_code(
                target_email,
                otp_code,
                scene_code=EMAIL_SCENE_VERIFY_RECOVER,
                bdturing_verify_ticket=bdturing_verify_ticket,
            )
            steps["4b_check_email_code"] = {
                "success": chk_res.success,
                "has_ticket": bool(chk_res.ticket),
                "error_code": chk_res.error_code,
            }
            if not chk_res.success or not chk_res.ticket:
                return DualFormatLoginResult(
                    success=False,
                    login_mode=cred.login_mode.value,
                    step_completed="check_email_code_failed",
                    otp_code_used=otp_code,
                    hotmail_email=target_email,
                    rotated_refresh_token=otp_fetch.rotated_refresh_token,
                    error_code=chk_res.error_code,
                    error_message=chk_res.error_message or "check_email_code did not return data.ticket",
                    flow_steps=steps,
                )
            rst_res = self.sdk.passport_suite.reset_password_by_email_ticket(
                chk_res.ticket,
                cred.password,
                bdturing_verify_ticket=bdturing_verify_ticket,
            )
            steps["4c_reset_by_email_ticket"] = {
                "success": rst_res.success,
                "error_code": rst_res.error_code,
            }
            if rst_res.success:
                return self._finalize_mobile_elevation(
                    rst_res,
                    login_mode=cred.login_mode,
                    step_completed="hotmail_reset_by_email_ticket",
                    otp_code_used=otp_code,
                    hotmail_email=target_email,
                    rotated_refresh_token=otp_fetch.rotated_refresh_token,
                    elevate_network=elevate_network,
                    issue_api_key=issue_api_key,
                    flow_steps=steps,
                )
            rst_banned = rst_res.step == "account_banned"
            rst_chall = bool(rst_res.challenge and rst_res.challenge.is_challenge)
            rst_step = (
                "account_banned"
                if rst_banned
                else ("challenge_required" if rst_chall else "password_reset_failed")
            )
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed=rst_step,
                otp_code_used=otp_code,
                hotmail_email=target_email,
                rotated_refresh_token=otp_fetch.rotated_refresh_token,
                account_banned=rst_banned,
                challenge=rst_res.challenge,
                error_code=rst_res.error_code,
                error_message=rst_res.error_message
                or (
                    f"password_reset_failed (error_code={rst_res.error_code})"
                    if rst_res.error_code
                    else "Password reset by email ticket failed"
                ),
                flow_steps=steps,
            )

        # Step 4C: Direct Email Code Login (/passport/app/email/code_login/ type=13, C1353Tnm.LIZ)
        cl_res = self.sdk.passport_suite.login_with_email_code(
            target_email,
            otp_code,
            bdturing_verify_ticket=bdturing_verify_ticket,
        )
        cl_inner = cl_res.raw_response.get("data") if isinstance(cl_res.raw_response.get("data"), dict) else {}
        cl_pt = cl_res.passport_ticket_2fa or str(cl_inner.get("passport_ticket") or "").strip()
        cl_vt = cl_res.verify_ticket_2fa or str(cl_inner.get("verify_ticket") or "").strip()
        cl_nlt = str(cl_inner.get("not_login_ticket") or "").strip()
        cl_idv = cl_res.idv_decision_conf if isinstance(cl_res.idv_decision_conf, dict) else {}
        cl_verify_ways = [
            str(w.get("verify_way") or w.get("way") or "")
            for w in (cl_inner.get("verify_ways") or cl_inner.get("two_step_verify_ways") or [])
            if isinstance(w, dict) and (w.get("verify_way") or w.get("way"))
        ]
        steps["4_email_code_login"] = {
            "success": cl_res.success,
            "error_code": cl_res.error_code,
            "sess_present": bool(cl_res.session_id),
            "pt_present": bool(cl_pt),
            "vt_present": bool(cl_vt),
            "nlt_present": bool(cl_nlt),
            "desc_url_present": bool(str(cl_inner.get("desc_url") or "").strip()),
            "idv_header_present": bool(cl_idv),
            "idv_code": str(cl_idv.get("code") or ""),
            "idv_need_replay": bool(cl_idv.get("need_replay")),
            "idv_type": str(cl_idv.get("type") or ""),
            "idv_scene": str(cl_idv.get("scene") or ""),
            "idv_keys": list(cl_idv.get("keys") or []),
            "default_verify_way": str(cl_inner.get("default_verify_way") or ""),
            "verify_ways": cl_verify_ways,
            "data_keys": sorted(str(k) for k in cl_inner.keys())[:20],
        }
        if cl_res.success:
            return self._finalize_mobile_elevation(
                cl_res,
                login_mode=cred.login_mode,
                step_completed="hotmail_email_code_login",
                otp_code_used=otp_code,
                hotmail_email=target_email,
                rotated_refresh_token=otp_fetch.rotated_refresh_token,
                elevate_network=elevate_network,
                issue_api_key=issue_api_key,
                flow_steps=steps,
            )

        if cl_res.step == "account_banned" or (cl_res.challenge and cl_res.challenge.is_challenge):
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="account_banned" if cl_res.step == "account_banned" else "challenge_required",
                otp_code_used=otp_code,
                hotmail_email=target_email,
                rotated_refresh_token=otp_fetch.rotated_refresh_token,
                account_banned=(cl_res.step == "account_banned"),
                challenge=cl_res.challenge,
                error_code=cl_res.error_code,
                error_message=cl_res.error_message or "Email OTP code login failed",
                flow_steps=steps,
            )

        if cl_res.error_code == 2135:
            return self._continue_email_code_login_2135(
                cred=cred,
                cl_pt=cl_pt,
                cl_vt=cl_vt,
                cl_idv=cl_idv,
                otp_code=otp_code,
                target_email=target_email,
                rotated_refresh_token=otp_fetch.rotated_refresh_token,
                elevate_network=elevate_network,
                issue_api_key=issue_api_key,
                steps=steps,
            )

        return DualFormatLoginResult(
            success=False,
            login_mode=cred.login_mode.value,
            step_completed="hotmail_otp_login_failed",
            otp_code_used=otp_code,
            hotmail_email=target_email,
            rotated_refresh_token=otp_fetch.rotated_refresh_token,
            account_banned=False,
            challenge=cl_res.challenge,
            error_code=cl_res.error_code,
            error_message=cl_res.error_message or "Email OTP code login failed",
            flow_steps=steps,
        )

    def _continue_email_code_login_2135(
        self,
        *,
        cred: ParsedLoginCredential,
        cl_pt: str,
        cl_vt: str,
        cl_idv: dict[str, Any],
        otp_code: str,
        target_email: str,
        rotated_refresh_token: str,
        elevate_network: bool,
        issue_api_key: bool,
        steps: dict[str, Any],
    ) -> DualFormatLoginResult:
        def _terminal(res: PassportOperationResult) -> DualFormatLoginResult | None:
            if res.step == "account_banned" or (res.challenge and res.challenge.is_challenge):
                return DualFormatLoginResult(
                    success=False,
                    login_mode=cred.login_mode.value,
                    step_completed="account_banned" if res.step == "account_banned" else "challenge_required",
                    otp_code_used=otp_code,
                    hotmail_email=target_email,
                    rotated_refresh_token=rotated_refresh_token,
                    account_banned=(res.step == "account_banned"),
                    challenge=res.challenge,
                    error_code=res.error_code,
                    error_message=res.error_message,
                    flow_steps=steps,
                )
            if isinstance(res.idv_decision_conf, dict) and res.idv_decision_conf:
                return DualFormatLoginResult(
                    success=False,
                    login_mode=cred.login_mode.value,
                    step_completed="idv_verification_required",
                    otp_code_used=otp_code,
                    hotmail_email=target_email,
                    rotated_refresh_token=rotated_refresh_token,
                    error_code=2135,
                    error_message="idv_verification_required (error_code=2135)",
                    flow_steps=steps,
                )
            return None

        def _is_rate_or_transport_stop(res: PassportOperationResult) -> bool:
            if res.error_code in (7, -407, -408, 407, 502, 503, 504):
                return True
            low_msg = str(res.error_message or "").lower()
            return any(k in low_msg for k in ("[max]", "maximum number of attempts", "too many attempts"))

        if cl_idv or (not cl_pt and not cl_vt):
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="idv_verification_required",
                otp_code_used=otp_code,
                hotmail_email=target_email,
                rotated_refresh_token=rotated_refresh_token,
                error_code=2135,
                error_message="idv_verification_required (error_code=2135)",
                flow_steps=steps,
            )

        has_pwd: bool | None = None
        last_err_res: PassportOperationResult | None = None
        if cl_pt:
            ways_resp = self.sdk.passport_suite._execute_passport_with_failover(
                lambda h: self.sdk.prepare_catalog_request(
                    "passport_2fa_available_ways",
                    params={"passport_ticket": cl_pt},
                    host=h,
                )
            )
            ways_res = self.sdk.passport_suite._parse_auth_resp(ways_resp, "available_ways_2135")
            ways_raw = ways_res.raw_response if isinstance(ways_res.raw_response, dict) else {}
            ways_data = ways_raw.get("data") if isinstance(ways_raw.get("data"), dict) else {}
            if isinstance(ways_data.get("has_pwd"), bool):
                has_pwd = ways_data["has_pwd"]
            ways_idv = ways_res.idv_decision_conf if isinstance(ways_res.idv_decision_conf, dict) else {}
            steps["4d_2135_available_ways"] = {
                "http": ways_resp.status_code,
                "error_code": ways_res.error_code,
                "has_pwd": ways_data.get("has_pwd"),
                "has_email": ways_data.get("has_email"),
                "has_mobile": ways_data.get("has_mobile"),
                "has_oauth": ways_data.get("has_oauth"),
                "is_most_device": ways_data.get("is_most_device"),
                "safe": ways_data.get("safe"),
                "idv_header_present": bool(ways_idv),
                "idv_code": str(ways_idv.get("code") or ""),
                "data_keys": sorted(str(k) for k in ways_data.keys())[:15],
            }
            term = _terminal(ways_res)
            if term is not None:
                return term
            if not ways_res.success and _is_rate_or_transport_stop(ways_res):
                return DualFormatLoginResult(
                    success=False,
                    login_mode=cred.login_mode.value,
                    step_completed=ways_res.step or "available_ways_2135_failed",
                    otp_code_used=otp_code,
                    hotmail_email=target_email,
                    rotated_refresh_token=rotated_refresh_token,
                    error_code=ways_res.error_code,
                    error_message=ways_res.error_message,
                    flow_steps=steps,
                )

        if cl_vt and cred.password and has_pwd is not False:
            pv_resp = self.sdk.passport_suite._execute_passport_with_failover(
                lambda h: self.sdk.native_auth.prepare_two_step_verify(
                    "pwd_verify",
                    verify_ticket=cl_vt,
                    password=cred.password,
                    host=h,
                )
            )
            pv_res = self.sdk.passport_suite._parse_auth_resp(pv_resp, "pwd_verify_2135")
            upgraded_vt = pv_res.verify_ticket_2fa or pv_res.ticket
            pv_idv = pv_res.idv_decision_conf if isinstance(pv_res.idv_decision_conf, dict) else {}
            steps["4d_2135_pwd_verify"] = {
                "success": pv_res.success,
                "error_code": pv_res.error_code,
                "upgraded_vt_present": bool(upgraded_vt),
                "idv_header_present": bool(pv_idv),
                "idv_code": str(pv_idv.get("code") or ""),
            }
            term = _terminal(pv_res)
            if term is not None:
                return term
            if not pv_res.success:
                last_err_res = pv_res
                if _is_rate_or_transport_stop(pv_res):
                    return DualFormatLoginResult(
                        success=False,
                        login_mode=cred.login_mode.value,
                        step_completed=pv_res.step or "pwd_verify_2135_failed",
                        otp_code_used=otp_code,
                        hotmail_email=target_email,
                        rotated_refresh_token=rotated_refresh_token,
                        error_code=pv_res.error_code,
                        error_message=pv_res.error_message,
                        flow_steps=steps,
                    )
            if pv_res.success and (upgraded_vt or cl_vt):
                vt_resp = self.sdk.passport_suite._execute_passport_with_failover(
                    lambda h: self.sdk.native_auth.prepare_ticket_login(
                        upgraded_vt or cl_vt,
                        kind="verify_ticket",
                        host=h,
                    )
                )
                vt_res = self.sdk.passport_suite._parse_auth_resp(vt_resp, "verify_ticket_login_2135")
                vt_idv = vt_res.idv_decision_conf if isinstance(vt_res.idv_decision_conf, dict) else {}
                steps["4d_2135_vt_login"] = {
                    "success": vt_res.success,
                    "error_code": vt_res.error_code,
                    "idv_header_present": bool(vt_idv),
                    "idv_code": str(vt_idv.get("code") or ""),
                }
                term = _terminal(vt_res)
                if term is not None:
                    return term
                if vt_res.success and vt_res.session_id:
                    return self._finalize_mobile_elevation(
                        vt_res,
                        login_mode=cred.login_mode,
                        step_completed="hotmail_email_code_2135_completed",
                        otp_code_used=otp_code,
                        hotmail_email=target_email,
                        rotated_refresh_token=rotated_refresh_token,
                        elevate_network=elevate_network,
                        issue_api_key=issue_api_key,
                        flow_steps=steps,
                    )
                last_err_res = vt_res
                if _is_rate_or_transport_stop(vt_res):
                    return DualFormatLoginResult(
                        success=False,
                        login_mode=cred.login_mode.value,
                        step_completed=vt_res.step or "verify_ticket_login_2135_failed",
                        otp_code_used=otp_code,
                        hotmail_email=target_email,
                        rotated_refresh_token=rotated_refresh_token,
                        error_code=vt_res.error_code,
                        error_message=vt_res.error_message,
                        flow_steps=steps,
                    )

        if cl_pt:
            pt_resp = self.sdk.passport_suite._execute_passport_with_failover(
                lambda h: self.sdk.native_auth.prepare_ticket_login(
                    cl_pt,
                    kind="passport_ticket",
                    host=h,
                )
            )
            pt_res = self.sdk.passport_suite._parse_auth_resp(pt_resp, "passport_ticket_login_2135")
            pt_idv = pt_res.idv_decision_conf if isinstance(pt_res.idv_decision_conf, dict) else {}
            steps["4d_2135_pt_login"] = {
                "success": pt_res.success,
                "error_code": pt_res.error_code,
                "idv_header_present": bool(pt_idv),
                "idv_code": str(pt_idv.get("code") or ""),
            }
            term = _terminal(pt_res)
            if term is not None:
                return term
            if pt_res.success and pt_res.session_id:
                return self._finalize_mobile_elevation(
                    pt_res,
                    login_mode=cred.login_mode,
                    step_completed="hotmail_email_code_2135_completed",
                    otp_code_used=otp_code,
                    hotmail_email=target_email,
                    rotated_refresh_token=rotated_refresh_token,
                    elevate_network=elevate_network,
                    issue_api_key=issue_api_key,
                    flow_steps=steps,
                )
            last_err_res = pt_res

        if (
            last_err_res is not None
            and last_err_res.error_code not in (0, 2135)
            and not (isinstance(last_err_res.idv_decision_conf, dict) and last_err_res.idv_decision_conf)
        ):
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed=last_err_res.step or "hotmail_otp_login_failed",
                otp_code_used=otp_code,
                hotmail_email=target_email,
                rotated_refresh_token=rotated_refresh_token,
                error_code=last_err_res.error_code,
                error_message=last_err_res.error_message,
                flow_steps=steps,
            )

        return DualFormatLoginResult(
            success=False,
            login_mode=cred.login_mode.value,
            step_completed="idv_verification_required",
            otp_code_used=otp_code,
            hotmail_email=target_email,
            rotated_refresh_token=rotated_refresh_token,
            error_code=2135,
            error_message="idv_verification_required (error_code=2135)",
            flow_steps=steps,
        )

    def login_with_credential(
        self,
        raw_credential: str | ParsedLoginCredential,
        *,
        hotmail_accounts_map: dict[str, str | dict[str, str]] | None = None,
        hotmail_accounts_file: str | None = None,
        proxy_url: str | None = None,
        bdturing_verify_ticket: str = "",
        prefer_direct_email_code_login: bool = False,
        reset_password_on_otp: bool = False,
        send_applog_warmup: bool = False,
        otp_timeout_sec: float = 45.0,
        otp_poll_interval_sec: float = 2.5,
        elevate_network: bool = True,
        issue_api_key: bool = True,
        sleep_fn: Callable[[float], None] = time.sleep,
        ts: int | None = None,
    ) -> DualFormatLoginResult:
        """Execute end-to-end login for either `user|pass|2fa` or `user|pass|hotmail` credential."""
        cred = (
            raw_credential
            if isinstance(raw_credential, ParsedLoginCredential)
            else parse_dual_login_credential(
                raw_credential,
                hotmail_accounts_map=hotmail_accounts_map,
                hotmail_accounts_file=hotmail_accounts_file,
            )
        )
        if cred.inferred_store_idc and not self.sdk._store_idc:
            self.sdk._store_idc = cred.inferred_store_idc
        if cred.inferred_country_code and (not self.sdk._store_country or self.sdk._store_country == "us"):
            self.sdk._store_country = cred.inferred_country_code
        if proxy_url:
            self.sdk.sync_proxy_hardware(proxy_url, probe_live=False, persist=False)
        if bdturing_verify_ticket:
            self.sdk.cache_bdturing_ticket(bdturing_verify_ticket)
        if send_applog_warmup and self.sdk.device_id:
            self.sdk.send_browsing_precondition()

        if cred.login_mode in (DualCredentialMode.TOTP_2FA, DualCredentialMode.PASSWORD_ONLY):
            return self._execute_totp_2fa_flow(
                cred,
                bdturing_verify_ticket=bdturing_verify_ticket,
                elevate_network=elevate_network,
                issue_api_key=issue_api_key,
                proxy_url=proxy_url or getattr(self.sdk.client, "proxy", None),
                otp_timeout_sec=otp_timeout_sec,
                otp_poll_interval_sec=otp_poll_interval_sec,
                sleep_fn=sleep_fn,
                ts=ts,
            )
        return self._execute_hotmail_otp_flow(
            cred,
            bdturing_verify_ticket=bdturing_verify_ticket,
            prefer_direct_email_code_login=prefer_direct_email_code_login,
            reset_password_on_otp=reset_password_on_otp,
            otp_timeout_sec=otp_timeout_sec,
            otp_poll_interval_sec=otp_poll_interval_sec,
            elevate_network=elevate_network,
            issue_api_key=issue_api_key,
            proxy_url=proxy_url or getattr(self.sdk.client, "proxy", None),
            sleep_fn=sleep_fn,
        )

    def _collect_web_cookies(self) -> dict[str, str]:
        cookies: dict[str, str] = {}
        for src in (self.sdk.cookie_jar.export_dict(), self.sdk.client.export_cookies()):
            if isinstance(src, dict):
                for k, v in src.items():
                    if k and v:
                        cookies[str(k)] = str(v)
        return cookies

    def _web_tls_signed_post(
        self,
        path: str,
        payload: dict[str, str],
        *,
        ts: int | None = None,
    ) -> ApiResponse:
        eff_ts = int(ts if ts is not None else time.time())
        sep = "&" if "?" in path else "?"
        base_url = f"https://www.tiktok.com{path}{sep}aid=1459&account_sdk_source=web&language=en"
        from urllib.parse import urlencode

        body_bytes = urlencode(payload).encode("utf-8")
        cookies = self._collect_web_cookies()
        sign_res = self.sdk.web_signer.sign(
            base_url,
            payload=body_bytes,
            timestamp=eff_ts,
            seed=f"{self.sdk.device_id}:{path}:{eff_ts}",
            existing_ms_token=cookies.get("msToken", ""),
            existing_ttwid=cookies.get("ttwid", ""),
            existing_s_v_web_id=cookies.get("s_v_web_id", ""),
        )
        cookies.setdefault("msToken", sign_res.ms_token)
        cookies.setdefault("ttwid", sign_res.ttwid)
        cookies.setdefault("s_v_web_id", sign_res.s_v_web_id)
        hdrs = dict(sign_res.headers)
        hdrs.setdefault("Accept", "application/json, text/plain, */*")
        hdrs.setdefault("Accept-Language", "en-US,en;q=0.9")
        hdrs.setdefault("sec-ch-ua", '"Not;A=Brand";v="99", "Google Chrome";v="146", "Chromium";v="146"')
        hdrs.setdefault("sec-ch-ua-mobile", "?0")
        hdrs.setdefault("sec-ch-ua-platform", '"Windows"')
        hdrs.setdefault("Sec-Fetch-Site", "same-origin")
        hdrs.setdefault("Sec-Fetch-Mode", "cors")
        hdrs.setdefault("Sec-Fetch-Dest", "empty")
        hdrs["Origin"] = "https://www.tiktok.com"
        hdrs["Referer"] = "https://www.tiktok.com/login/phone-or-email/email?lang=en"
        hdrs["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
        hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items() if k and v)
        csrf = cookies.get("passport_csrf_token") or cookies.get("tt_csrf_token") or ""
        if csrf:
            hdrs["x-tt-passport-csrf-token"] = csrf
        resp = self.sdk.client.execute(
            {
                "method": "POST",
                "url": sign_res.signed_url,
                "headers": hdrs,
                "body": body_bytes,
                "use_web_transport": True,
            }
        )
        self.sdk.cookie_jar.extract_from_headers(resp.url, resp.headers)
        return resp

    def _elevate_web_tls_session(
        self,
        cred: ParsedLoginCredential,
        *,
        proxy_url: str | None,
        elevate_network: bool,
        otp_used: str = "",
        rotated_refresh_token: str = "",
    ) -> DualFormatLoginResult:
        cookies = self._collect_web_cookies()
        raw_cookie = "; ".join(f"{k}={v}" for k, v in cookies.items() if k and v)
        elev = self.sdk.cookie_bridge.elevate_browser_cookies_to_mobile_session(
            raw_cookie,
            proxy_url=proxy_url,
            register_device_live=False,
            execute_network=elevate_network,
        )
        elev_banned = bool(getattr(elev, "account_banned", False))
        has_web_sess = bool(cookies.get("sessionid") or cookies.get("sid_tt"))
        web_tls_ok = (not elev_banned) and (elev.success if elevate_network else bool(elev.success or has_web_sess))
        step_done = (
            "account_banned"
            if elev_banned
            else (
                "web_tls_elevated_mobile"
                if elev.success
                else ("web_tls_cookie_ready" if web_tls_ok else "web_tls_elevation_failed")
            )
        )
        return DualFormatLoginResult(
            success=web_tls_ok,
            login_mode=cred.login_mode.value,
            step_completed=step_done,
            account_id=elev.account_id,
            username=cred.username,
            sec_user_id=elev.sec_user_id,
            device_id=elev.device_id or self.sdk.device_id,
            install_id=elev.install_id or self.sdk.install_id,
            session_id=(elev.session_id or cookies.get("sessionid", "")) if web_tls_ok else "",
            x_tt_token=elev.x_tt_token if web_tls_ok else "",
            store_idc=elev.store_idc,
            store_country=elev.store_country,
            otp_code_used=otp_used,
            hotmail_email=cred.hotmail_email,
            rotated_refresh_token=rotated_refresh_token,
            is_mobile_ready=bool(web_tls_ok and elev.success),
            persisted_in_store=bool(web_tls_ok and elev.persisted_in_store),
            account_banned=elev_banned,
            error_code=0 if web_tls_ok else (int(getattr(elev, "error_code", 0) or (1024 if elev_banned else 1004))),
            error_message="" if web_tls_ok else str(getattr(elev, "error_message", "") or getattr(elev, "message", "") or "Mobile session elevation failed"),
            mobile_cookies=cookies if web_tls_ok else {},
        )

    def login_with_web_tls(
        self,
        raw_credential: str | ParsedLoginCredential,
        *,
        hotmail_accounts_map: dict[str, str | dict[str, str]] | None = None,
        hotmail_accounts_file: str | None = None,
        proxy_url: str | None = None,
        otp_timeout_sec: float = 45.0,
        otp_poll_interval_sec: float = 2.5,
        elevate_network: bool = True,
        ts: int | None = None,
    ) -> DualFormatLoginResult:
        cred = (
            raw_credential
            if isinstance(raw_credential, ParsedLoginCredential)
            else parse_dual_login_credential(
                raw_credential,
                hotmail_accounts_map=hotmail_accounts_map,
                hotmail_accounts_file=hotmail_accounts_file,
            )
        )
        eff_ts = int(ts if ts is not None else time.time())
        try:
            warm_resp = self.sdk.client.execute(
                {
                    "method": "GET",
                    "url": "https://www.tiktok.com/login/phone-or-email/email?lang=en",
                    "headers": {
                        "User-Agent": DEFAULT_WEB_UA,
                        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                        "Accept-Language": "en-US,en;q=0.9",
                        "Sec-Fetch-Site": "none",
                        "Sec-Fetch-Mode": "navigate",
                        "Sec-Fetch-Dest": "document",
                    },
                    "use_web_transport": True,
                }
            )
            self.sdk.cookie_jar.extract_from_headers(warm_resp.url, warm_resp.headers)
        except Exception:
            pass

        is_email = "@" in cred.username
        pwd_payload: dict[str, str] = {
            "mix_mode": "1",
            "fixed_mix_mode": "1",
            "password": xor5_hex_encode(cred.password),
            "username": xor5_hex_encode(cred.username),
        }
        if is_email:
            pwd_payload["email"] = xor5_hex_encode(cred.username)

        resp = self._web_tls_signed_post("/passport/web/user/login/", pwd_payload, ts=eff_ts)
        challenge = self.sdk.challenge_suite.inspect_response(resp)
        if challenge.is_challenge:
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="web_tls_challenge",
                username=cred.username,
                device_id=self.sdk.device_id,
                install_id=self.sdk.install_id,
                challenge=challenge,
                error_code=challenge.error_code or -1,
                error_message=challenge.message,
            )

        data = resp.json_data if isinstance(resp.json_data, dict) else {}
        inner = data.get("data") if isinstance(data.get("data"), dict) else {}
        err_code = int(inner.get("error_code") or data.get("error_code") or 0)
        from .cookie_bridge import detect_banned_account_payload

        web_banned, web_ban_code, web_ban_msg = detect_banned_account_payload(
            data,
            error_code=err_code,
            error_message=str(inner.get("description") or data.get("description") or data.get("message") or ""),
        )
        if web_banned:
            return DualFormatLoginResult(
                success=False,
                login_mode=cred.login_mode.value,
                step_completed="account_banned",
                username=cred.username,
                device_id=self.sdk.device_id,
                install_id=self.sdk.install_id,
                account_banned=True,
                error_code=web_ban_code or 1024,
                error_message=web_ban_msg,
            )
        cookies = self._collect_web_cookies()
        if any(cookies.get(k) for k in ("sessionid", "sessionid_ss", "sid_tt")):
            return self._elevate_web_tls_session(
                cred, proxy_url=proxy_url, elevate_network=elevate_network
            )

        if (
            err_code in {1015, 1027, 1028, 1052, 2046}
            or (inner.get("verify_ticket") or inner.get("not_login_ticket"))
        ) and cred.login_mode == DualCredentialMode.TOTP_2FA and cred.totp_secret:
            v_ticket = str(inner.get("verify_ticket") or inner.get("not_login_ticket") or "")
            p_ticket = str(inner.get("passport_ticket") or "")
            totp_code = generate_totp_code(cred.totp_secret, timestamp=eff_ts)
            if v_ticket:
                v_resp = self._web_tls_signed_post(
                    "/passport/web/totp/verify_without_login/",
                    {"code": xor5_hex_encode(totp_code), "verify_ticket": v_ticket, "mix_mode": "1"},
                    ts=eff_ts + 1,
                )
                v_ch = self.sdk.challenge_suite.inspect_response(v_resp)
                if v_ch.is_challenge:
                    return DualFormatLoginResult(
                        success=False,
                        login_mode=cred.login_mode.value,
                        step_completed="web_tls_totp_verify_challenge",
                        username=cred.username,
                        device_id=self.sdk.device_id,
                        install_id=self.sdk.install_id,
                        challenge=v_ch,
                        error_code=v_ch.error_code or -1,
                        error_message=v_ch.message,
                    )
            if p_ticket or v_ticket:
                lc_resp = self._web_tls_signed_post(
                    "/passport/web/user/login_continue/",
                    {
                        "passport_ticket": p_ticket or v_ticket,
                        "code": xor5_hex_encode(totp_code),
                        "mix_mode": "1",
                    },
                    ts=eff_ts + 2,
                )
                lc_ch = self.sdk.challenge_suite.inspect_response(lc_resp)
                if lc_ch.is_challenge:
                    return DualFormatLoginResult(
                        success=False,
                        login_mode=cred.login_mode.value,
                        step_completed="web_tls_login_continue_challenge",
                        username=cred.username,
                        device_id=self.sdk.device_id,
                        install_id=self.sdk.install_id,
                        challenge=lc_ch,
                        error_code=lc_ch.error_code or -1,
                        error_message=lc_ch.message,
                    )
            cookies = self._collect_web_cookies()
            if any(cookies.get(k) for k in ("sessionid", "sessionid_ss", "sid_tt")):
                return self._elevate_web_tls_session(
                    cred, proxy_url=proxy_url, elevate_network=elevate_network, otp_used=totp_code
                )

        if err_code in {1011, 1039, 1040, 1041, 2135} and cred.hotmail_email:
            effective_proxy = (proxy_url or getattr(self.sdk.client, "proxy", None) or "").strip() or None
            seen_ids = self.hotmail_fetcher.snapshot_seen_message_ids(cred, proxy_url=effective_proxy)
            since_ts = time.time()
            send_resp = self._web_tls_signed_post(
                "/passport/web/email/send_code/",
                {"email": xor5_hex_encode(cred.hotmail_email), "type": xor5_hex_encode("13"), "mix_mode": "1"},
                ts=eff_ts + 1,
            )
            send_ch = self.sdk.challenge_suite.inspect_response(send_resp)
            if send_ch.is_challenge:
                return DualFormatLoginResult(
                    success=False,
                    login_mode=cred.login_mode.value,
                    step_completed="web_tls_email_send_challenge",
                    username=cred.username,
                    device_id=self.sdk.device_id,
                    install_id=self.sdk.install_id,
                    challenge=send_ch,
                    error_code=send_ch.error_code or -1,
                    error_message=send_ch.message,
                )
            otp_res = self.hotmail_fetcher.poll_tiktok_otp(
                cred,
                seen_message_ids=seen_ids,
                since_epoch_sec=since_ts,
                timeout_sec=otp_timeout_sec,
                poll_interval_sec=otp_poll_interval_sec,
                proxy_url=effective_proxy,
            )
            if otp_res.otp_code:
                code_resp = self._web_tls_signed_post(
                    "/passport/web/email/code_login/",
                    {
                        "email": xor5_hex_encode(cred.hotmail_email),
                        "code": xor5_hex_encode(otp_res.otp_code),
                        "type": xor5_hex_encode("13"),
                        "mix_mode": "1",
                    },
                    ts=eff_ts + 2,
                )
                code_ch = self.sdk.challenge_suite.inspect_response(code_resp)
                if code_ch.is_challenge:
                    return DualFormatLoginResult(
                        success=False,
                        login_mode=cred.login_mode.value,
                        step_completed="web_tls_email_code_challenge",
                        username=cred.username,
                        device_id=self.sdk.device_id,
                        install_id=self.sdk.install_id,
                        challenge=code_ch,
                        error_code=code_ch.error_code or -1,
                        error_message=code_ch.message,
                    )
                cookies = self._collect_web_cookies()
                if any(cookies.get(k) for k in ("sessionid", "sessionid_ss", "sid_tt")):
                    return self._elevate_web_tls_session(
                        cred,
                        proxy_url=proxy_url,
                        elevate_network=elevate_network,
                        otp_used=otp_res.otp_code,
                        rotated_refresh_token=otp_res.rotated_refresh_token,
                    )

        desc = str(inner.get("description") or data.get("message") or f"web_tls_login_failed_{err_code}")
        return DualFormatLoginResult(
            success=False,
            login_mode=cred.login_mode.value,
            step_completed="web_tls_login_failed",
            username=cred.username,
            device_id=self.sdk.device_id,
            install_id=self.sdk.install_id,
            error_code=err_code or -1,
            error_message=desc,
        )


# ============================================================================
# 10. GROUP 1: TIKTOK WEB SECURITY SIGNER & WEB MIRROR FALLBACK ENGINE
#     (`tiktok_web_signer.py` + `X-Bogus` / `_signature` / `msToken` / `ttwid`
#      + SSR `__UNIVERSAL_DATA_FOR_REHYDRATION__` + OpenGraph/Search32 Bridge)
# ============================================================================

_WEB_MIRROR_DEFAULT_PATHS: Final[dict[str, str]] = {
    "user_posts": "/api/post/item_list/",
    "user_favorites": "/api/favorite/item_list/",
    "video_detail": "/api/item/detail/",
    "comment_list": "/api/comment/list/",
    "comment_list_v1": "/api/comment/list/",
    "user_profile": "/api/user/detail/",
    "feed": "/api/recommend/item_list/",
    "feed_v1": "/api/recommend/item_list/",
    "like_video": "/api/commit/item/digg/",
    "follow_user": "/api/commit/follow/user/",
    "post_comment": "/api/comment/publish/",
    "collect_video": "/api/aweme/collect/",
}


class TikTokWebMirrorEngine:
    """Signs and executes TikTok Web Mirror (`https://www.tiktok.com/api/*`, `aid=1988`/`1459`) requests
    using `TikTokWebSigner` (`X-Bogus`, `_signature`, `msToken`, `ttwid`, `s_v_web_id`) and automatically
    recovers `user_posts`, `video_detail`, and `user_profile` when an account only has a Web Browser
    cookie (`x-tt-token-appid=1459`) and Mobile `api16` returns an empty-200 gate (`tt_orcas_res: 1`)."""

    def __init__(self, sdk: TikTokSDK, *, web_signer: TikTokWebSigner | None = None) -> None:
        self.sdk = sdk
        self.web_signer = web_signer or TikTokWebSigner()

    @staticmethod
    def normalize_web_item_to_aweme(item: dict[str, Any]) -> dict[str, Any]:
        """Normalize a TikTok Web `itemStruct` (`itemList` element) into a Mobile-compatible `aweme_info` dict
        while preserving all original Web fields."""
        if not isinstance(item, dict):
            return {}
        if "aweme_id" in item and "statistics" in item:
            return dict(item)
        aweme_id = str(item.get("id") or item.get("aweme_id") or "")
        stats_raw = item.get("stats") or item.get("statsV2") or item.get("statistics") or {}
        author_raw = item.get("author") if isinstance(item.get("author"), dict) else {}
        author_stats = item.get("authorStats") if isinstance(item.get("authorStats"), dict) else {}
        statistics = {
            "aweme_id": aweme_id,
            "play_count": int(stats_raw.get("playCount", stats_raw.get("play_count", 0)) or 0),
            "digg_count": int(stats_raw.get("diggCount", stats_raw.get("digg_count", 0)) or 0),
            "comment_count": int(stats_raw.get("commentCount", stats_raw.get("comment_count", 0)) or 0),
            "share_count": int(stats_raw.get("shareCount", stats_raw.get("share_count", 0)) or 0),
            "collect_count": int(stats_raw.get("collectCount", stats_raw.get("collect_count", 0)) or 0),
            "download_count": int(stats_raw.get("downloadCount", stats_raw.get("download_count", 0)) or 0),
        }
        author = {
            **author_raw,
            "uid": str(author_raw.get("id") or author_raw.get("uid") or ""),
            "unique_id": str(author_raw.get("uniqueId") or author_raw.get("unique_id") or ""),
            "nickname": str(author_raw.get("nickname") or ""),
            "sec_uid": str(author_raw.get("secUid") or author_raw.get("sec_uid") or ""),
            "follower_count": int(author_stats.get("followerCount", author_raw.get("follower_count", 0)) or 0),
        }
        return {
            **item,
            "aweme_id": aweme_id,
            "desc": str(item.get("desc") or ""),
            "create_time": int(item.get("createTime", item.get("create_time", 0)) or 0),
            "author": author,
            "statistics": statistics,
        }

    @staticmethod
    def parse_ssr_rehydration_html(html: str) -> dict[str, Any]:
        """Extract `__DEFAULT_SCOPE__` from `<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__">` in TikTok Web HTML."""
        if not html or "__UNIVERSAL_DATA_FOR_REHYDRATION__" not in html:
            return {}
        idx = html.find("__UNIVERSAL_DATA_FOR_REHYDRATION__")
        start = html.find(">", idx)
        if start == -1:
            return {}
        end = html.find("</script>", start + 1)
        if end == -1:
            return {}
        try:
            parsed = json.loads(html[start + 1 : end])
            if isinstance(parsed, dict):
                scope = parsed.get("__DEFAULT_SCOPE__")
                return scope if isinstance(scope, dict) else parsed
        except Exception:
            pass
        return {}

    @staticmethod
    def extract_opengraph_video_meta(html: str, aweme_id: str = "") -> dict[str, Any]:
        """Parse OpenGraph / Lark metadata from `https://www.tiktok.com/@_/video/{aweme_id}` (`TelegramBot` response)."""
        import html as html_mod
        import re

        if not html:
            return {}
        meta: dict[str, str] = {}
        for m in re.finditer(
            r'<meta\s+(?:name|property)=["\']([^"\']+)["\']\s+content=["\']([^"\']*)["\']',
            html,
            re.I,
        ):
            meta[m.group(1).lower()] = html_mod.unescape(m.group(2))

        og_url = meta.get("og:url", "")
        unique_id = ""
        m_user = re.search(r"tiktok\.com/@([^/?#]+)", og_url)
        if m_user and m_user.group(1) != "_":
            unique_id = m_user.group(1)

        title = meta.get("lark:url:video_title") or meta.get("og:title") or ""
        nickname = title.replace("TikTok · ", "").strip() if "TikTok · " in title else title
        desc = meta.get("og:description") or title
        cover = meta.get("og:image") or meta.get("lark:url:video_cover_image_url") or ""
        return {
            "aweme_id": str(aweme_id),
            "unique_id": unique_id,
            "nickname": nickname,
            "desc": desc,
            "cover_url": cover,
            "og_url": og_url,
        }

    def translate_mobile_params_to_web(
        self,
        spec_name: str,
        params: dict[str, str] | list[tuple[str, str]] | None = None,
        *,
        ts: int | None = None,
    ) -> dict[str, str]:
        """Translate Mobile API query parameters (`sec_user_id`, `max_cursor`, `aweme_id`) to Web API schema
        (`secUid`, `cursor`, `itemId`) merged with `build_web_common_params()`."""
        in_map = dict(params) if isinstance(params, (dict, list)) else {}
        common = self.web_signer.build_web_common_params(
            device_id=self.sdk.device_id or "7382910492817462816",
            region=self.sdk.profile.region,
            language=self.sdk.profile.language,
            tz_name=self.sdk.profile.tz_name,
            timestamp=ts,
        )
        if spec_name in ("user_posts", "user_favorites"):
            sec_uid = in_map.get("sec_user_id") or in_map.get("secUid") or ""
            uid = in_map.get("user_id") or in_map.get("id") or ""
            if not sec_uid and uid:
                sec_uid = self.sdk.packet_pipeline.sec_uid_cache.get(uid, "")
            common["secUid"] = str(sec_uid)
            if uid:
                common["userId"] = str(uid)
            common["count"] = str(in_map.get("count") or "20")
            common["cursor"] = str(in_map.get("max_cursor") or in_map.get("cursor") or "0")
            common["coverFormat"] = "2"
        elif spec_name == "video_detail":
            aid = in_map.get("aweme_id") or in_map.get("itemId") or ""
            common["itemId"] = str(aid)
        elif spec_name in ("comment_list", "comment_list_v1"):
            common["aweme_id"] = str(in_map.get("aweme_id") or "")
            common["count"] = str(in_map.get("count") or "20")
            common["cursor"] = str(in_map.get("cursor") or "0")
            common["current_region"] = self.sdk.profile.region.upper()
        elif spec_name == "user_profile":
            sec_uid = in_map.get("sec_user_id") or in_map.get("secUid") or ""
            uid = in_map.get("user_id") or ""
            if not sec_uid and uid:
                sec_uid = self.sdk.packet_pipeline.sec_uid_cache.get(uid, "")
            if sec_uid:
                common["secUid"] = str(sec_uid)
            uname = in_map.get("unique_id") or in_map.get("uniqueId") or ""
            if uname:
                common["uniqueId"] = str(uname)
        else:
            for k, v in in_map.items():
                common[str(k)] = str(v)
        return common

    def prepare_web_mirror_request(
        self,
        name_or_path: str,
        *,
        params: dict[str, str] | list[tuple[str, str]] | None = None,
        payload: dict[str, Any] | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Build a deterministically signed TikTok Web Mirror request (`X-Bogus`, `_signature`, `msToken`, `ttwid`)."""
        import urllib.parse

        try:
            spec = get_api_spec(name_or_path)
            spec_name = spec.name
            web_path = spec.web_mirror_path or _WEB_MIRROR_DEFAULT_PATHS.get(spec.name, spec.path)
            method = spec.method
        except KeyError:
            spec_name = name_or_path
            web_path = _WEB_MIRROR_DEFAULT_PATHS.get(name_or_path, name_or_path if name_or_path.startswith("/") else f"/{name_or_path}")
            method = "POST" if payload else "GET"

        eff_ts = int(ts if ts is not None else time.time())
        web_qp = self.translate_mobile_params_to_web(spec_name, params, ts=eff_ts)
        base_url = f"https://www.tiktok.com{web_path}?{urllib.parse.urlencode(web_qp)}"
        body_str = urllib.parse.urlencode(payload) if payload else ""
        body_bytes = body_str.encode("utf-8") if body_str else b""

        _mobile_only_cookies = frozenset({
            "ttreq",
            "odin_tt",
            "install_id",
            "store-idc",
            "store-country-code",
            "store-country-code-src",
            "tt-target-idc",
            "tt-target-idc-sign",
            "passport_csrf_token_default",
        })
        cookies = {
            k: v
            for k, v in {**self.sdk.cookie_jar.export_dict(), **self.sdk.client.export_cookies()}.items()
            if k and v and k.lower() not in _mobile_only_cookies
        }
        sign_res = self.web_signer.sign(
            base_url,
            payload=body_bytes or None,
            timestamp=eff_ts,
            seed=f"{self.sdk.device_id}:{web_path}:{eff_ts}",
            existing_ms_token=cookies.get("msToken", ""),
            existing_ttwid=cookies.get("ttwid", ""),
            existing_s_v_web_id=cookies.get("s_v_web_id", ""),
        )
        cookies.setdefault("msToken", sign_res.ms_token)
        cookies.setdefault("ttwid", sign_res.ttwid)
        cookies.setdefault("s_v_web_id", sign_res.s_v_web_id)
        hdrs = {k: v for k, v in sign_res.headers.items() if k.lower() != "x-bogus"}
        hdrs.setdefault("sec-ch-ua", '"Not;A=Brand";v="99", "Google Chrome";v="146", "Chromium";v="146"')
        hdrs.setdefault("sec-ch-ua-mobile", "?0")
        hdrs.setdefault("sec-ch-ua-platform", '"Windows"')
        hdrs.setdefault("Sec-Fetch-Site", "same-origin")
        hdrs.setdefault("Sec-Fetch-Mode", "cors")
        hdrs.setdefault("Sec-Fetch-Dest", "empty")
        hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items() if k and v)
        if body_bytes:
            hdrs["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
        return {
            "method": method,
            "url": sign_res.signed_url,
            "headers": hdrs,
            "body": body_bytes,
            "use_web_transport": True,
            "web_sign_result": sign_res,
        }

    def _resolve_username_for_web_fallback(self, in_params: dict[str, str]) -> str:
        """Resolve `@unique_id` for a user from params, SDK cache, or `user_profile`."""
        uname = (in_params.get("unique_id") or in_params.get("uniqueId") or "").strip().lstrip("@")
        if uname:
            return uname
        sec_uid = (in_params.get("sec_user_id") or in_params.get("secUid") or "").strip()
        uid = (in_params.get("user_id") or "").strip()
        cache_map: dict[str, str] = getattr(self.sdk, "_user_unique_id_cache", {})
        if sec_uid and sec_uid in cache_map:
            return cache_map[sec_uid]
        if uid and uid in cache_map:
            return cache_map[uid]
        if sec_uid or uid:
            q_params: dict[str, str] = {}
            if sec_uid:
                q_params["sec_user_id"] = sec_uid
            if uid:
                q_params["user_id"] = uid
            prof_resp = self.sdk.call_catalog("user_profile", params=q_params)
            u_obj = (prof_resp.json_data or {}).get("user") if isinstance(prof_resp.json_data, dict) else None
            if isinstance(u_obj, dict):
                resolved = str(u_obj.get("unique_id") or u_obj.get("ins_id") or "").strip()
                if resolved:
                    if sec_uid:
                        cache_map[sec_uid] = resolved
                    if uid:
                        cache_map[uid] = resolved
                    return resolved
        return ""

    def call_web_mirror(
        self,
        name_or_path: str,
        *,
        params: dict[str, str] | list[tuple[str, str]] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> ApiResponse:
        """Execute a Web Mirror endpoint signed by `TikTokWebSigner`, with automatic multi-tier
        recovery (`search32-normal-*` + Web SSR `__UNIVERSAL_DATA_FOR_REHYDRATION__` + OpenGraph/oEmbed)
        so `user_posts`, `video_detail`, and `user_profile` return rich data even with Web-only cookies."""
        try:
            spec_name = get_api_spec(name_or_path).name
        except KeyError:
            spec_name = name_or_path

        in_map = dict(params) if isinstance(params, (dict, list)) else {}

        # Fast-path for video_detail: check session _aweme_detail_cache first
        aweme_cache: dict[str, dict[str, Any]] = getattr(self.sdk, "_aweme_detail_cache", {})
        if spec_name == "video_detail":
            target_vid = str(in_map.get("aweme_id") or in_map.get("itemId") or "").strip()
            if target_vid and target_vid in aweme_cache:
                cached_item = aweme_cache[target_vid]
                payload_json = {
                    "status_code": 0,
                    "status_msg": "ok",
                    "aweme_detail": cached_item,
                    "_fallback_source": "session_aweme_cache",
                }
                raw_b = json.dumps(payload_json, ensure_ascii=False).encode("utf-8")
                return ApiResponse(
                    status_code=200,
                    headers={"content-type": "application/json; charset=utf-8"},
                    body=raw_b,
                    json_data=payload_json,
                    url=f"https://www.tiktok.com/api/item/detail/?itemId={target_vid}",
                )

        # Tier 1: Execute signed Web Mirror API request
        web_req = self.prepare_web_mirror_request(name_or_path, params=params, payload=payload)
        resp = self.sdk.client.execute(web_req)
        if isinstance(resp.json_data, dict) and resp.json_data:
            data = dict(resp.json_data)
            if "itemList" in data and "aweme_list" not in data:
                norm_items = [self.normalize_web_item_to_aweme(it) for it in (data.get("itemList") or []) if isinstance(it, dict)]
                data["aweme_list"] = norm_items
                data.setdefault("status_code", int(data.get("statusCode", 0) or 0))
                for it in norm_items:
                    if it.get("aweme_id"):
                        aweme_cache[str(it["aweme_id"])] = it
            if "itemInfo" in data and isinstance(data["itemInfo"], dict) and "aweme_detail" not in data:
                ist = data["itemInfo"].get("itemStruct")
                if isinstance(ist, dict):
                    norm_it = self.normalize_web_item_to_aweme(ist)
                    data["aweme_detail"] = norm_it
                    data.setdefault("status_code", int(data.get("statusCode", 0) or 0))
                    if norm_it.get("aweme_id"):
                        aweme_cache[str(norm_it["aweme_id"])] = norm_it
            return ApiResponse(
                status_code=resp.status_code,
                url=resp.url,
                headers=resp.headers,
                body=resp.body,
                json_data=data,
                error=resp.error,
            )

        # Tier 2A: Web Mirror Fallback for `user_posts` via `search_videos` (`search32-normal-*`)
        if spec_name == "user_posts":
            uname = self._resolve_username_for_web_fallback(in_map)
            if uname:
                count_str = str(in_map.get("count") or "20")
                offset_str = str(in_map.get("max_cursor") or in_map.get("cursor") or "0")
                s_resp = self.sdk.call_catalog(
                    "search_videos",
                    payload={"keyword": uname, "count": count_str, "offset": offset_str},
                )
                s_data = s_resp.json_data if isinstance(s_resp.json_data, dict) else {}
                raw_list = s_data.get("search_item_list") or s_data.get("aweme_list") or []
                matched_awemes: list[dict[str, Any]] = []
                all_awemes: list[dict[str, Any]] = []
                target_sec = (in_map.get("sec_user_id") or in_map.get("secUid") or "").strip()
                target_uid = (in_map.get("user_id") or "").strip()
                for entry in raw_list:
                    if not isinstance(entry, dict):
                        continue
                    aw = entry.get("aweme_info") if isinstance(entry.get("aweme_info"), dict) else entry
                    if not isinstance(aw, dict) or not aw.get("aweme_id"):
                        continue
                    aweme_cache[str(aw["aweme_id"])] = aw
                    all_awemes.append(aw)
                    auth = aw.get("author") if isinstance(aw.get("author"), dict) else {}
                    a_uname = str(auth.get("unique_id") or "").strip().lower()
                    a_sec = str(auth.get("sec_uid") or "").strip()
                    a_uid = str(auth.get("uid") or "").strip()
                    if (
                        a_uname == uname.lower()
                        or (target_sec and a_sec == target_sec)
                        or (target_uid and a_uid == target_uid)
                    ):
                        matched_awemes.append(aw)
                final_list = matched_awemes or all_awemes
                if final_list:
                    out_json = {
                        "status_code": 0,
                        "status_msg": "ok",
                        "aweme_list": final_list,
                        "has_more": int(s_data.get("has_more", 0) or 0),
                        "max_cursor": int(s_data.get("cursor", 0) or 0),
                        "_fallback_source": "search32_web_mirror",
                    }
                    raw_b = json.dumps(out_json, ensure_ascii=False).encode("utf-8")
                    return ApiResponse(
                        status_code=200,
                        headers=dict(s_resp.headers or {"content-type": "application/json; charset=utf-8"}),
                        body=raw_b,
                        json_data=out_json,
                        url=web_req["url"],
                    )

        # Tier 2B: Web Mirror Fallback for `video_detail` via OpenGraph (`TelegramBot`) + `search32` + `oembed`
        if spec_name == "video_detail":
            target_vid = str(in_map.get("aweme_id") or in_map.get("itemId") or "").strip()
            if target_vid:
                og_resp = self.sdk.client.execute({
                    "method": "GET",
                    "url": f"https://www.tiktok.com/@_/video/{target_vid}",
                    "headers": {"User-Agent": "TelegramBot (like TwitterBot)", "Cookie": ""},
                    "body": None,
                    "use_web_transport": True,
                })
                og_meta = self.extract_opengraph_video_meta(og_resp.body.decode("utf-8", errors="ignore"), aweme_id=target_vid)
                author_uname = og_meta.get("unique_id", "")
                if author_uname:
                    s_resp = self.sdk.call_catalog(
                        "search_videos",
                        payload={"keyword": author_uname, "count": "20", "offset": "0"},
                    )
                    s_data = s_resp.json_data if isinstance(s_resp.json_data, dict) else {}
                    for entry in s_data.get("search_item_list") or []:
                        if not isinstance(entry, dict):
                            continue
                        aw = entry.get("aweme_info") if isinstance(entry.get("aweme_info"), dict) else entry
                        if isinstance(aw, dict) and aw.get("aweme_id"):
                            aweme_cache[str(aw["aweme_id"])] = aw
                    if target_vid in aweme_cache:
                        out_json = {
                            "status_code": 0,
                            "status_msg": "ok",
                            "aweme_detail": aweme_cache[target_vid],
                            "_fallback_source": "opengraph_search32_web_mirror",
                        }
                        raw_b = json.dumps(out_json, ensure_ascii=False).encode("utf-8")
                        return ApiResponse(
                            status_code=200,
                            headers={"content-type": "application/json; charset=utf-8"},
                            body=raw_b,
                            json_data=out_json,
                            url=web_req["url"],
                        )
                if og_meta.get("og_url") or og_meta.get("cover_url"):
                    synth_detail = {
                        "aweme_id": target_vid,
                        "desc": og_meta.get("desc", ""),
                        "author": {
                            "unique_id": author_uname,
                            "nickname": og_meta.get("nickname", ""),
                        },
                        "video": {
                            "cover": {"url_list": [og_meta["cover_url"]] if og_meta.get("cover_url") else []},
                        },
                        "share_url": og_meta.get("og_url", f"https://www.tiktok.com/@{author_uname or '_'}/video/{target_vid}"),
                        "statistics": {
                            "aweme_id": target_vid,
                            "play_count": 0,
                            "digg_count": 0,
                            "comment_count": 0,
                            "share_count": 0,
                            "collect_count": 0,
                        },
                    }
                    aweme_cache[target_vid] = synth_detail
                    out_json = {
                        "status_code": 0,
                        "status_msg": "ok",
                        "aweme_detail": synth_detail,
                        "_fallback_source": "opengraph_web_mirror",
                    }
                    raw_b = json.dumps(out_json, ensure_ascii=False).encode("utf-8")
                    return ApiResponse(
                        status_code=200,
                        headers={"content-type": "application/json; charset=utf-8"},
                        body=raw_b,
                        json_data=out_json,
                        url=web_req["url"],
                    )

        # Tier 2C: Web Mirror Fallback for `user_profile` via SSR `https://www.tiktok.com/@{unique_id}`
        if spec_name == "user_profile":
            uname = (in_map.get("unique_id") or in_map.get("uniqueId") or "").strip().lstrip("@")
            if uname:
                ssr_resp = self.sdk.client.execute({
                    "method": "GET",
                    "url": f"https://www.tiktok.com/@{uname}",
                    "headers": {"User-Agent": DEFAULT_WEB_UA, "Cookie": ""},
                    "body": None,
                    "use_web_transport": True,
                })
                scope = self.parse_ssr_rehydration_html(ssr_resp.body.decode("utf-8", errors="ignore"))
                u_detail = scope.get("webapp.user-detail") if isinstance(scope.get("webapp.user-detail"), dict) else {}
                u_info = u_detail.get("userInfo") if isinstance(u_detail.get("userInfo"), dict) else {}
                u_raw = u_info.get("user") if isinstance(u_info.get("user"), dict) else {}
                st_raw = u_info.get("stats") if isinstance(u_info.get("stats"), dict) else {}
                if u_raw:
                    norm_user = {
                        **u_raw,
                        "uid": str(u_raw.get("id") or ""),
                        "unique_id": str(u_raw.get("uniqueId") or uname),
                        "nickname": str(u_raw.get("nickname") or ""),
                        "sec_uid": str(u_raw.get("secUid") or ""),
                        "signature": str(u_raw.get("signature") or ""),
                        "follower_count": int(st_raw.get("followerCount", 0) or 0),
                        "following_count": int(st_raw.get("followingCount", 0) or 0),
                        "total_favorited": int(st_raw.get("heartCount", st_raw.get("heart", 0)) or 0),
                        "aweme_count": int(st_raw.get("videoCount", 0) or 0),
                    }
                    out_json = {
                        "status_code": 0,
                        "status_msg": "ok",
                        "user": norm_user,
                        "_fallback_source": "ssr_rehydration_web_mirror",
                    }
                    raw_b = json.dumps(out_json, ensure_ascii=False).encode("utf-8")
                    return ApiResponse(
                        status_code=200,
                        headers={"content-type": "application/json; charset=utf-8"},
                        body=raw_b,
                        json_data=out_json,
                        url=f"https://www.tiktok.com/@{uname}",
                    )

        return resp


# ============================================================================
# 11. GROUP 2A: ADVANCED VIDEO OPERATIONS, MODERATION & SPARK ADS SUITE
#     (`tiktok_advanced_video_manager.py` + `tiktok_video_manager.py`)
# ============================================================================

@dataclass(frozen=True, slots=True)
class PublishVideoSpec:
    """High-level specification for publishing or scheduling a video to TikTok feed."""

    video_id: str
    caption: str = ""
    privacy: VideoPrivacy = VideoPrivacy.PUBLIC
    allow_comment: bool = True
    allow_duet: bool = True
    allow_stitch: bool = True
    cover_tsp: float = 0.5
    music_id: str = ""


@dataclass(frozen=True, slots=True)
class VideoStats:
    """Engagement and playback statistics for a published TikTok video."""

    view_count: int = 0
    digg_count: int = 0
    comment_count: int = 0
    share_count: int = 0
    download_count: int = 0
    collect_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class SparkAdsCodeResult:
    """Result of authorizing and generating a Spark Ads promotional video code."""

    success: bool
    aweme_id: str
    auth_code: str = ""
    expire_time: int = 0
    status_code: int = 0
    raw_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class VideoAuditStatusResult:
    """Moderation audit & shadowban restriction inspection result (`/aweme/v1/aweme/audit/detail/`)."""

    aweme_id: str
    is_restricted: bool
    audit_status: int
    restriction_reason: str = ""
    can_appeal: bool = False
    raw_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class SoundCopyrightCheckResult:
    """Audio copyright mute inspection result (`/aweme/v1/aweme/sound/check/` or `/tiktok/ugc_sound/check/`)."""

    aweme_id: str
    is_muted: bool
    copyright_status: int
    reason: str = ""
    raw_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TikTokAdvancedVideoManager:
    """Specialized engine for advanced TikTok video management, post-publish editing,
    comment moderation, playlists, scheduled publishing, and Spark Ads authorization
    (`tiktok_advanced_video_manager.py` + `tiktok_video_manager.py` unified on `TikTokSDK`)."""

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager

    def _execute_and_harvest(self, req: dict[str, Any]) -> ApiResponse:
        from .sdk import _is_successful_mobile_response, _is_web_tiktok_host

        resp = self.sdk.client.execute(req)
        if (
            not _is_web_tiktok_host(resp.url)
            and _is_successful_mobile_response(resp)
            and hasattr(self.sdk, "_harvest_response_security_keys")
        ):
            self.sdk._harvest_response_security_keys(resp)
        return resp

    @staticmethod
    def _utf16_offset(text: str, py_index: int) -> int:
        return TikTokVideoUploadEngine._utf16_offset(text, py_index)

    @staticmethod
    def parse_caption_text_extra(caption: str) -> list[dict[str, Any]]:
        """Parse `#hashtags` (`type=1`) and `@mentions` (`type=0`) into TikTok `text_extra` span models using UTF-16 offsets."""
        return TikTokVideoUploadEngine.build_caption_markup_and_text_extra(caption)[1]

    @staticmethod
    def parse_video_stats(response_json: dict[str, Any]) -> VideoStats:
        """Parse raw TikTok statistics API response (or `aweme_detail`) into structured `VideoStats`."""
        if not isinstance(response_json, dict):
            return VideoStats()
        detail = response_json.get("aweme_detail") if isinstance(response_json.get("aweme_detail"), dict) else response_json
        stats = detail.get("statistics") if isinstance(detail.get("statistics"), dict) else (
            detail.get("stats") if isinstance(detail.get("stats"), dict) else detail
        )
        return VideoStats(
            view_count=int(stats.get("play_count", stats.get("playCount", 0)) or 0),
            digg_count=int(stats.get("digg_count", stats.get("diggCount", 0)) or 0),
            comment_count=int(stats.get("comment_count", stats.get("commentCount", 0)) or 0),
            share_count=int(stats.get("share_count", stats.get("shareCount", 0)) or 0),
            download_count=int(stats.get("download_count", stats.get("downloadCount", 0)) or 0),
            collect_count=int(stats.get("collect_count", stats.get("collectCount", 0)) or 0),
        )

    def prepare_create_aweme(
        self,
        spec: PublishVideoSpec | ExtendedPublishVideoSpec,
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `/aweme/v1/create/aweme/` video publication request with parsed `text_extra` spans."""
        clean_caption = TikTokVideoUploadEngine._sanitize_unicode_text(spec.caption)
        text_extra = self.parse_caption_text_extra(clean_caption)
        is_priv = "1" if spec.privacy == VideoPrivacy.PRIVATE else ("2" if spec.privacy == VideoPrivacy.FRIENDS else "0")
        payload: dict[str, str] = {
            "video_id": spec.video_id,
            "material_id": spec.video_id,
            "new_sdk": "1",
            "text": clean_caption,
            "text_extra": json.dumps(text_extra, separators=(",", ":")),
            "privacy_level": str(int(spec.privacy)),
            "is_private": is_priv,
            "allow_comment": "1" if spec.allow_comment else "0",
            "allow_duet": "1" if spec.allow_duet else "0",
            "allow_stitch": "1" if spec.allow_stitch else "0",
            "cover_tsp": str(spec.cover_tsp),
            "is_hash_tag": "1" if any(s["type"] == 1 for s in text_extra) else "0",
        }
        if spec.music_id:
            payload["music_id"] = spec.music_id
        return self.sdk.prepare_catalog_request("create_aweme", payload=payload, ts=ts)

    def publish_video(self, spec: PublishVideoSpec | ExtendedPublishVideoSpec) -> ApiResponse:
        return self._execute_and_harvest(self.prepare_create_aweme(spec))

    def prepare_scheduled_publish(
        self,
        spec: PublishVideoSpec | ExtendedPublishVideoSpec,
        schedule_timestamp: int,
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `/aweme/v1/create/aweme/` scheduled publication request (`schedule_time`, `post_mode=1`)."""
        clean_caption = TikTokVideoUploadEngine._sanitize_unicode_text(spec.caption)
        text_extra = self.parse_caption_text_extra(clean_caption)
        payload: dict[str, str] = {
            "video_id": spec.video_id,
            "material_id": spec.video_id,
            "new_sdk": "1",
            "text": clean_caption,
            "text_extra": json.dumps(text_extra, separators=(",", ":")),
            "privacy_level": str(int(spec.privacy)),
            "allow_comment": "1" if spec.allow_comment else "0",
            "allow_duet": "1" if spec.allow_duet else "0",
            "allow_stitch": "1" if spec.allow_stitch else "0",
            "cover_tsp": str(spec.cover_tsp),
            "schedule_time": str(int(schedule_timestamp)),
            "post_mode": "1",
        }
        if spec.music_id:
            payload["music_id"] = spec.music_id
        return self.sdk.prepare_catalog_request("create_aweme", payload=payload, ts=ts)

    def publish_scheduled_video(
        self,
        spec: PublishVideoSpec | ExtendedPublishVideoSpec,
        schedule_timestamp: int,
    ) -> ApiResponse:
        return self._execute_and_harvest(self.prepare_scheduled_publish(spec, schedule_timestamp))

    def prepare_pin_video(
        self,
        aweme_id: str,
        *,
        pin: bool = True,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `POST /aweme/v1/aweme/top/` to pin (`top_status=1`) or unpin (`top_status=0`) a video."""
        return self.sdk.prepare_catalog_request(
            "pin_video_top",
            payload={"aweme_id": str(aweme_id), "top_status": "1" if pin else "0"},
            ts=ts,
        )

    def pin_video(self, aweme_id: str, *, pin: bool = True) -> ApiResponse:
        return self.sdk.call_catalog(
            "pin_video_top",
            payload={"aweme_id": str(aweme_id), "top_status": "1" if pin else "0"},
        )

    def prepare_playlist_item(
        self,
        mix_id: str,
        item_ids: list[str],
        *,
        action: str = "add",
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `/aweme/v1/playlist/item/{add|delete}/` creator playlist series management request."""
        payload = {"mix_id": str(mix_id), "item_ids": ",".join(str(x) for x in item_ids), "action": str(action)}
        return self.sdk.prepare_catalog_request("playlist_item_add", payload=payload, ts=ts)

    def manage_playlist_items(self, mix_id: str, item_ids: list[str], *, action: str = "add") -> ApiResponse:
        return self._execute_and_harvest(self.prepare_playlist_item(mix_id, item_ids, action=action))

    def prepare_modify_post_metadata(
        self,
        aweme_id: str,
        new_caption: str,
        *,
        use_dex_edit_v1: bool = True,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare post-publish caption/hashtag edit (`/tiktok/post/edit/v1/` by default, or legacy `/aweme/v1/aweme/modify/post/`)."""
        clean_caption = TikTokVideoUploadEngine._sanitize_unicode_text(new_caption)
        text_extra = self.parse_caption_text_extra(clean_caption)
        endpoint = "post_edit_v1" if use_dex_edit_v1 else "modify_post_metadata"
        return self.sdk.prepare_catalog_request(
            endpoint,
            payload={
                "aweme_id": str(aweme_id),
                "text": clean_caption,
                "text_extra": json.dumps(text_extra, separators=(",", ":")),
            },
            ts=ts,
        )

    def modify_post_metadata(
        self,
        aweme_id: str,
        new_caption: str,
        *,
        use_dex_edit_v1: bool = True,
    ) -> ApiResponse:
        resp = self._execute_and_harvest(
            self.prepare_modify_post_metadata(aweme_id, new_caption, use_dex_edit_v1=use_dex_edit_v1)
        )
        if not use_dex_edit_v1 and isinstance(resp.json_data, dict) and resp.json_data.get("status_code") == 1:
            return self._execute_and_harvest(
                self.prepare_modify_post_metadata(aweme_id, new_caption, use_dex_edit_v1=True)
            )
        return resp

    @staticmethod
    def _privacy_to_modify_visibility_type(privacy: VideoPrivacy | int | str) -> tuple[str, str]:
        """Map `VideoPrivacy` (`PUBLIC=0`, `PRIVATE=1`, `FRIENDS=2`) to `/aweme/v1/aweme/modify/visibility/`
        live wire `type` (`1`=Public, `2`=Private/Privé, `3`=Friends) and `privacy_level`."""
        if isinstance(privacy, VideoPrivacy):
            p_int = int(privacy)
        elif isinstance(privacy, int) or (isinstance(privacy, str) and privacy.strip().isdigit()):
            p_int = int(privacy)
        else:
            p_int = 0
        # VideoPrivacy: PUBLIC=0 -> type=1, PRIVATE=1 -> type=2, FRIENDS=2 -> type=3
        type_map = {0: "1", 1: "2", 2: "3", 3: "3"}
        return type_map.get(p_int, "1"), str(p_int)

    def prepare_modify_visibility(
        self,
        aweme_id: str,
        privacy: VideoPrivacy | int | str,
        *,
        ts: int | None = None,
    ) -> dict[str, Any]:
        type_val, _ = self._privacy_to_modify_visibility_type(privacy)
        return self.sdk.prepare_catalog_request(
            "modify_visibility",
            params={"aweme_id": str(aweme_id), "type": type_val},
            ts=ts,
        )

    def modify_visibility(self, aweme_id: str, privacy: VideoPrivacy | int | str) -> ApiResponse:
        return self._execute_and_harvest(self.prepare_modify_visibility(aweme_id, privacy))

    def prepare_delete_video(
        self,
        aweme_id: str,
        *,
        delete_type: int = 1,
        use_post_null_body: bool = False,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `/aweme/v1/aweme/delete/` permanent video deletion request (`GET` v36.5.4 or `POST`+`body=null` v40.1.4)."""
        params = {"aweme_id": str(aweme_id), "delete_type": str(int(delete_type))}
        if use_post_null_body:
            return self.sdk.prepare_catalog_request(
                "delete_aweme_post",
                params=params,
                raw_body=b"body=null",
                extra_headers={"content-type": "application/x-www-form-urlencoded; charset=UTF-8"},
                ts=ts,
            )
        return self.sdk.prepare_catalog_request(
            "delete_aweme",
            params=params,
            ts=ts,
        )

    def delete_video(
        self,
        aweme_id: str,
        *,
        delete_type: int = 1,
        use_post_null_body: bool = False,
    ) -> ApiResponse:
        params = {"aweme_id": str(aweme_id), "delete_type": str(int(delete_type))}
        if use_post_null_body:
            return self.sdk.call_catalog(
                "delete_aweme_post",
                params=params,
                raw_body=b"body=null",
                extra_headers={"content-type": "application/x-www-form-urlencoded; charset=UTF-8"},
            )
        resp = self.sdk.call_catalog("delete_aweme", params=params)
        if not self.sdk.challenge_suite.inspect_response(resp).is_challenge and (
            resp.status_code == 405
            or (resp.status_code == 200 and (not resp.body or not isinstance(resp.json_data, dict)))
        ):
            return self.sdk.call_catalog(
                "delete_aweme_post",
                params=params,
                raw_body=b"body=null",
                extra_headers={"content-type": "application/x-www-form-urlencoded; charset=UTF-8"},
            )
        return resp

    def prepare_spark_ads_auth(
        self,
        aweme_id: str,
        *,
        duration_days: int = 30,
        promote_status: int = 1,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `POST /aweme/v1/item/promote/auth/` Spark Ads promotion authorization request."""
        return self.sdk.prepare_catalog_request(
            "spark_ads_auth",
            payload={
                "item_id": str(aweme_id),
                "promote_status": str(int(promote_status)),
                "auth_days": str(int(duration_days)),
            },
            ts=ts,
        )

    def authorize_spark_ads(self, aweme_id: str, *, duration_days: int = 30, promote_status: int = 1) -> ApiResponse:
        return self._execute_and_harvest(
            self.prepare_spark_ads_auth(aweme_id, duration_days=duration_days, promote_status=promote_status)
        )

    def prepare_spark_ads_code(self, aweme_id: str, *, ts: int | None = None) -> dict[str, Any]:
        """Prepare `GET /aweme/v1/item/promote/code/` Spark Ads code generation request."""
        return self.sdk.prepare_catalog_request(
            "spark_ads_code",
            params={"item_id": str(aweme_id)},
            ts=ts,
        )

    def fetch_spark_ads_code(self, aweme_id: str) -> SparkAdsCodeResult:
        resp = self.sdk.call_catalog("spark_ads_code", params={"item_id": str(aweme_id)})
        raw = resp.json_data if isinstance(resp.json_data, dict) else {}
        inner = raw.get("data") if isinstance(raw.get("data"), dict) else raw
        code = str(inner.get("auth_code") or inner.get("promote_code") or inner.get("code") or "")
        exp = int(inner.get("expire_time") or inner.get("expired_time") or 0)
        st = int(raw.get("status_code", 0 if resp.status_code == 200 else resp.status_code) or 0)
        return SparkAdsCodeResult(
            success=resp.status_code == 200 and st == 0,
            aweme_id=str(aweme_id),
            auth_code=code,
            expire_time=exp,
            status_code=st,
            raw_data=raw,
        )

    def prepare_sound_copyright_check(
        self,
        aweme_id: str,
        *,
        use_ugc_dex_route: bool = False,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `GET /aweme/v1/aweme/sound/check/` (or DEX `/tiktok/ugc_sound/check/`) muted audio query."""
        endpoint = "ugc_sound_copyright_check" if use_ugc_dex_route else "video_sound_copyright_check"
        return self.sdk.prepare_catalog_request(
            endpoint,
            params={"aweme_id": str(aweme_id)},
            ts=ts,
        )

    def check_sound_copyright(self, aweme_id: str, *, use_ugc_dex_route: bool = False) -> SoundCopyrightCheckResult:
        endpoint = "ugc_sound_copyright_check" if use_ugc_dex_route else "video_sound_copyright_check"
        resp = self.sdk.call_catalog(endpoint, params={"aweme_id": str(aweme_id)})
        raw = resp.json_data if isinstance(resp.json_data, dict) else {}
        inner = raw.get("data") if isinstance(raw.get("data"), dict) else raw
        muted = bool(inner.get("is_muted", False) or inner.get("mute_status", 0))
        st = int(inner.get("copyright_status", raw.get("status_code", 0)) or 0)
        reason = str(inner.get("reason") or inner.get("mute_reason") or raw.get("status_msg") or "")
        return SoundCopyrightCheckResult(
            aweme_id=str(aweme_id),
            is_muted=muted,
            copyright_status=st,
            reason=reason,
            raw_data=raw,
        )

    def prepare_audit_status(self, aweme_id: str, *, ts: int | None = None) -> dict[str, Any]:
        """Prepare `GET /aweme/v1/aweme/audit/detail/` video shadowban & moderation restriction check."""
        return self.sdk.prepare_catalog_request(
            "video_audit_detail",
            params={"aweme_id": str(aweme_id)},
            ts=ts,
        )

    def check_audit_status(self, aweme_id: str) -> VideoAuditStatusResult:
        resp = self.sdk.call_catalog("video_audit_detail", params={"aweme_id": str(aweme_id)})
        raw = resp.json_data if isinstance(resp.json_data, dict) else {}
        # On v36.5.4 (EU Clover `no1a`), legacy `/aweme/v1/aweme/audit/detail/` returns `status_code=1 ("Url does not match")`;
        # fall back to `studio_manage_item_list_v1` (`GET /tiktok/v1/creator/manage/item/list/?type=1`) where live item
        # moderation status (`in_review`, `status=140` clean, `permissions`) is exposed.
        if raw.get("status_code") == 1 or "not match" in str(raw.get("message") or "").lower():
            manage_resp = self.sdk.call_catalog(
                "studio_manage_item_list_v1",
                payload={"cursor": 0, "count": 20, "type": 1},
            )
            m_raw = manage_resp.json_data if isinstance(manage_resp.json_data, dict) else {}
            item_list = m_raw.get("item_list") if isinstance(m_raw.get("item_list"), list) else []
            matched = next(
                (it for it in item_list if isinstance(it, dict) and str(it.get("item_id") or "") == str(aweme_id)),
                None,
            )
            if isinstance(matched, dict):
                st_code = int(matched.get("status") or 0)
                in_rev = bool(matched.get("in_review", False))
                # status=140 or 0/1 is normal published/private state on `studio_manage_item_list_v1`
                is_restr = bool(in_rev or (st_code not in (0, 1, 102, 140)))
                return VideoAuditStatusResult(
                    aweme_id=str(aweme_id),
                    is_restricted=is_restr,
                    audit_status=st_code,
                    restriction_reason="in_review" if in_rev else "",
                    can_appeal=is_restr and not in_rev,
                    raw_data=matched,
                )
        inner = raw.get("audit_detail") if isinstance(raw.get("audit_detail"), dict) else (
            raw.get("data") if isinstance(raw.get("data"), dict) else raw
        )
        audit_st = int(inner.get("audit_status", inner.get("status", 0)) or 0)
        restricted = bool(inner.get("is_restricted", False) or audit_st not in (0, 1, 140))
        reason = str(inner.get("restriction_reason") or inner.get("reject_reason") or raw.get("status_msg") or "")
        can_app = bool(inner.get("can_appeal", restricted))
        return VideoAuditStatusResult(
            aweme_id=str(aweme_id),
            is_restricted=restricted,
            audit_status=audit_st,
            restriction_reason=reason,
            can_appeal=can_app,
            raw_data=raw,
        )

    def prepare_audit_appeal(
        self,
        aweme_id: str,
        appeal_reason: str,
        *,
        object_type: str = "2",
        violation_id: str = "",
        reason_code: int = 0,
        evidence_uris: list[str] | None = None,
        evidence_urls: list[str] | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, str] = {
            "object_type": str(object_type),
            "object_id": str(aweme_id),
            "reason": str(appeal_reason),
        }
        if str(violation_id or "").strip():
            payload["violation_id"] = str(violation_id).strip()
        if int(reason_code or 0) > 0:
            payload["reason_type"] = str(int(reason_code))
        clean_uris = [str(u).strip() for u in (evidence_uris or []) if str(u).strip()]
        clean_urls = [str(u).strip() for u in (evidence_urls or []) if str(u).strip()]
        if clean_uris:
            payload["image_uris"] = ",".join(clean_uris)
            payload["attachments"] = json.dumps(
                [{"uri": uri} for uri in clean_uris],
                separators=(",", ":"),
            )
        if clean_urls or clean_uris:
            payload["evidence_urls"] = ",".join(clean_urls or clean_uris)
        return self.sdk.prepare_catalog_request(
            "appeal_commit_v2",
            payload=payload,
            ts=ts,
        )

    def submit_audit_appeal(
        self,
        aweme_id: str,
        appeal_reason: str,
        *,
        violation_id: str = "",
        reason_code: int = 0,
        evidence_uris: list[str] | None = None,
        evidence_urls: list[str] | None = None,
    ) -> ApiResponse:
        return self._execute_and_harvest(
            self.prepare_audit_appeal(
                aweme_id,
                appeal_reason,
                violation_id=violation_id,
                reason_code=reason_code,
                evidence_uris=evidence_uris,
                evidence_urls=evidence_urls,
            )
        )

    def prepare_pin_comment(
        self,
        aweme_id: str,
        comment_id: str,
        *,
        pin: bool = True,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `POST /aweme/v1/comment/pin/` author comment pinning request."""
        return self.sdk.prepare_catalog_request(
            "pin_comment",
            payload={
                "aweme_id": str(aweme_id),
                "comment_id": str(comment_id),
                "pin_status": "1" if pin else "0",
            },
            ts=ts,
        )

    def pin_comment(self, aweme_id: str, comment_id: str, *, pin: bool = True) -> ApiResponse:
        return self._execute_and_harvest(self.prepare_pin_comment(aweme_id, comment_id, pin=pin))

    def prepare_delete_comment(self, comment_id: str, *, ts: int | None = None) -> dict[str, Any]:
        """Prepare `POST /aweme/v1/comment/delete/` comment deletion request."""
        return self.sdk.prepare_catalog_request(
            "delete_comment",
            payload={"cid": str(comment_id)},
            ts=ts,
        )

    def delete_comment(self, comment_id: str) -> ApiResponse:
        return self._execute_and_harvest(self.prepare_delete_comment(comment_id))

    def prepare_comment_filter_words(self, *, ts: int | None = None) -> dict[str, Any]:
        """Prepare `GET /aweme/v2/comment/filter/get_words/` comment keyword filter query."""
        return self.sdk.prepare_catalog_request("comment_filter_get_words", ts=ts)

    def get_comment_filter_words(self) -> list[str]:
        resp = self.sdk.call_catalog("comment_filter_get_words")
        raw = resp.json_data if isinstance(resp.json_data, dict) else {}
        words = raw.get("words") or (raw.get("data", {}) if isinstance(raw.get("data"), dict) else {}).get("words") or []
        return [str(w) for w in words if w] if isinstance(words, list) else []

    def prepare_update_comment_filter_words(self, words: list[str], *, ts: int | None = None) -> dict[str, Any]:
        """Prepare `POST /aweme/v2/comment/filter/update_words/` comment keyword filter update."""
        return self.sdk.prepare_catalog_request(
            "comment_filter_update_words",
            payload={"words": json.dumps([str(w) for w in words], ensure_ascii=False)},
            ts=ts,
        )

    def update_comment_filter_words(self, words: list[str]) -> ApiResponse:
        return self._execute_and_harvest(self.prepare_update_comment_filter_words(words))


# ============================================================================
# 12. GROUP 2B: PENALTY EXPIRATION SCANNER & CREATOR RE-APPLY BYPASS ENGINE
#     (`tiktok_penalty_scanner.py` + `tiktok_creator_reapply_engine.py`)
# ============================================================================

DEFAULT_CREATOR_DEEP_LINK: Final[str] = "aweme://creatorcenter?scene=view_all"
VIOLATION_APPEAL_URL: Final[str] = (
    "https://www.tiktok.com/falcon/communitysafety/page/violation-appeal/index.html"
)
REASON_RESTRICTED_CLIENT_UI: Final[str] = "restricted_client_ui"
REASON_GRADIENT_PUNISHMENT: Final[str] = "gradient_punishment"
REASON_CATEGORY_FILTERED: Final[str] = "category_filtered"
REASON_NONE: Final[str] = "none"

ACTION_DIRECT_ENROLL: Final[str] = "direct_enroll"
ACTION_APPEAL: Final[str] = "submit_appeal"
ACTION_DEEP_LINK_BYPASS: Final[str] = "deep_link_bypass"


class PenaltyVerdict:
    """Verdicts for creator account penalty cooldown status (`tiktok_penalty_scanner.py`)."""

    CLEAN: Final[str] = "clean"
    IN_COOLDOWN: Final[str] = "in_cooldown"
    APPEAL_PENDING: Final[str] = "appeal_pending"


class EligibilityVerdict:
    """Verdicts for Creator Rewards Program re-application eligibility."""

    READY_TO_APPLY: Final[str] = "ready_to_apply"
    METRICS_DEFICIT: Final[str] = "metrics_deficit"
    COOLDOWN_BLOCKED: Final[str] = "cooldown_blocked"


@dataclass(frozen=True, slots=True)
class AppealStatusInfo:
    """Status details regarding account punishment or active appeal tickets."""

    ticket_id: str = ""
    status: int = 0
    reason: str = ""
    can_appeal: bool = False
    appeal_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ReapplyExecutionResult:
    """Outcome of direct wire re-enrollment (`/tiktok/v1/creator/plus/enroll`) and ADB deep link synthesis."""

    success: bool
    status_code: int
    status_msg: str
    action_taken: str
    cluster_used: str = ""
    deep_link_dispatched: str = DEFAULT_CREATOR_DEEP_LINK
    adb_command: str = ""
    raw_response: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class AccountPenaltyAuditReport:
    """Consolidated audit report for an account's 30-day penalty cooldown and CRP re-apply eligibility."""

    account_id: str
    username: str
    penalty_verdict: str
    penalty_expired: bool
    remaining_cooldown_sec: int
    remaining_cooldown_human: str
    expiry_date_str: str
    appeal_title: str
    appeal_content: str
    appeal_url: str
    eligibility_verdict: str
    ready_to_reapply: bool
    requirements_met: int
    total_requirements: int
    missing_requirements: list[str] = field(default_factory=list)
    recommended_action: str = ""
    auto_reapply_triggered: bool = False
    auto_reapply_success: bool = False
    raw_appeal_status: dict[str, Any] = field(default_factory=dict)
    raw_tools_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def with_reapply_result(rep: AccountPenaltyAuditReport, success: bool) -> AccountPenaltyAuditReport:
    """Return an updated `AccountPenaltyAuditReport` recording the auto-reapply execution outcome."""
    return AccountPenaltyAuditReport(
        account_id=rep.account_id,
        username=rep.username,
        penalty_verdict=rep.penalty_verdict,
        penalty_expired=rep.penalty_expired,
        remaining_cooldown_sec=rep.remaining_cooldown_sec,
        remaining_cooldown_human=rep.remaining_cooldown_human,
        expiry_date_str=rep.expiry_date_str,
        appeal_title=rep.appeal_title,
        appeal_content=rep.appeal_content,
        appeal_url=rep.appeal_url,
        eligibility_verdict=rep.eligibility_verdict,
        ready_to_reapply=rep.ready_to_reapply,
        requirements_met=rep.requirements_met,
        total_requirements=rep.total_requirements,
        missing_requirements=list(rep.missing_requirements),
        recommended_action=rep.recommended_action,
        auto_reapply_triggered=True,
        auto_reapply_success=bool(success),
        raw_appeal_status=rep.raw_appeal_status,
        raw_tools_data=rep.raw_tools_data,
    )


def format_cooldown_duration(seconds: int) -> str:
    """Convert cooldown duration in seconds to a human-readable duration (`Xd Yh Zm` or `0s (Expired)`)."""
    if seconds <= 0:
        return "0s (Expired)"
    days, remainder = divmod(int(seconds), 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)
    if days > 0:
        return f"{days}d {hours}h {minutes}m"
    if hours > 0:
        return f"{hours}h {minutes}m {secs}s"
    return f"{minutes}m {secs}s"


def parse_penalty_timestamp(val: Any) -> int:
    """Extract standard unix timestamp in seconds from int (s or ms), float, or `YYYY-MM-DD` string."""
    from datetime import datetime, timezone
    import re

    if not val:
        return 0
    try:
        num = int(val)
        return num // 1000 if num > 10_000_000_000 else num
    except (ValueError, TypeError):
        match = re.search(r"(\d{4})-(\d{2})-(\d{2})", str(val))
        if match:
            try:
                dt = datetime.strptime(match.group(0), "%Y-%m-%d").replace(tzinfo=timezone.utc)
                return int(dt.timestamp())
            except Exception:
                return 0
    return 0


class TikTokCreatorReapplyEngine:
    """Engine for diagnosing missing/locked Creator Rewards Re-apply buttons, executing direct wire
    re-enrollment (`/tiktok/v1/creator/plus/enroll`), and generating SmartRouter ADB deep links."""

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
        oracle: Any = None,
        uds_bridge: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager
        self._legacy_oracle = oracle or uds_bridge

    @staticmethod
    def build_adb_intent_command(
        schema: str = DEFAULT_CREATOR_DEEP_LINK,
        package_name: str = "com.zhiliaoapp.musically",
    ) -> str:
        """Generate `adb shell am start` command to launch Creator Center deep link bypassing Lynx UI gates."""
        return f'adb shell am start -a android.intent.action.VIEW -d "{schema}" -p {package_name}'

    @staticmethod
    def dispatch_deep_link_via_adb(
        schema: str = DEFAULT_CREATOR_DEEP_LINK,
        package_name: str = "com.zhiliaoapp.musically",
        device_serial: str | None = None,
    ) -> tuple[bool, str]:
        """Dispatch deep link intent directly to a connected Android device via ADB."""
        import subprocess

        serial_arg = ["-s", device_serial] if device_serial else []
        cmd = [
            "adb",
            *serial_arg,
            "shell",
            "am",
            "start",
            "-a",
            "android.intent.action.VIEW",
            "-d",
            schema,
            "-p",
            package_name,
        ]
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10.0,
                check=False,
            )
            return res.returncode == 0, res.stdout.strip() or res.stderr.strip()
        except Exception as exc:
            return False, str(exc)

    def parse_appeal_status_info(self, data: dict[str, Any]) -> AppealStatusInfo:
        """Parse `/aweme/v2/appeal/status/` payload into `AppealStatusInfo` (respecting static `status=5` template rule)."""
        ticket = str(data.get("ticket_id") or data.get("punish_log_id") or data.get("punish_id") or "")
        pop_content = str(data.get("pop_content") or "")
        status_val = int(data.get("status", 0) or 0)
        ban_ts = parse_penalty_timestamp(data.get("ban_time"))
        punished = bool(
            data.get("is_punished", False)
            or data.get("ban_type", -1) not in (-1, 0, None, "")
            or ban_ts > 0
            or ticket
            or data.get("appeal_url")
            or status_val in (1, 2, 3, 4)
        )
        reason_str = str(data.get("punish_type") or (pop_content if punished else "") or "")
        url = str(data.get("appeal_url") or (VIOLATION_APPEAL_URL if punished else ""))
        return AppealStatusInfo(
            ticket_id=ticket,
            status=status_val,
            reason=reason_str,
            can_appeal=punished and not bool(data.get("has_appeal", False)),
            appeal_url=url,
        )

    def query_appeal_status(self, account_id: str = "") -> AppealStatusInfo:
        """Query live `/aweme/v2/appeal/status/` (`AppealApi.getUserAppealStatus`) and parse `AppealStatusInfo`."""
        cookies = self.sdk.client.export_cookies()
        obj_id = account_id or cookies.get("uid_tt") or self.sdk.device_id or "0"
        resp = self.sdk.call_catalog(
            "appeal_status_v2",
            params={"object_type": "6", "object_id": str(obj_id), "source": "1"},
        )
        raw = resp.json_data if isinstance(resp.json_data, dict) else {}
        return self.parse_appeal_status_info(raw)

    def diagnose_reapply_status(
        self,
        account_id: str = "",
        *,
        tools_json: dict[str, Any] | None = None,
        appeal_status_json: dict[str, Any] | None = None,
        plus_features_json: dict[str, Any] | None = None,
        ba_quit_check_json: dict[str, Any] | None = None,
        showcase_json: dict[str, Any] | None = None,
        m10n_all_programs_json: dict[str, Any] | None = None,
        now_ts: int | None = None,
    ) -> ReapplyDiagnosisResult:
        """Inspect creator tools, appeal status, creator plus, and optional BA/showcase/program gates."""
        cookies = self.sdk.client.export_cookies()
        eff_acc = account_id or cookies.get("uid_tt") or self.sdk.device_id or ""
        t_data = tools_json
        if t_data is None:
            r_tools = self.sdk.call_catalog("creator_tools")
            if r_tools.status_code not in (0, 200, 201) or not isinstance(r_tools.json_data, dict):
                raise RuntimeError(f"creator_tools failed: HTTP {r_tools.status_code} {getattr(r_tools, 'error', '')}")
            t_data = r_tools.json_data
        a_data = appeal_status_json
        if a_data is None:
            r_app = self.sdk.call_catalog(
                "appeal_status_v2",
                params={"object_type": "6", "object_id": str(eff_acc or "0"), "source": "1"},
            )
            if r_app.status_code not in (0, 200, 201) or not isinstance(r_app.json_data, dict):
                raise RuntimeError(f"appeal_status_v2 failed: HTTP {r_app.status_code} {getattr(r_app, 'error', '')}")
            a_data = r_app.json_data
        p_data = plus_features_json
        if p_data is None:
            r_plus = self.sdk.call_catalog("creator_plus_features")
            if r_plus.status_code not in (0, 200, 201) or not isinstance(r_plus.json_data, dict):
                raise RuntimeError(f"creator_plus_features failed: HTTP {r_plus.status_code} {getattr(r_plus, 'error', '')}")
            p_data = r_plus.json_data
        return TikTokCreatorMonetizationSuite.diagnose_reapply_and_penalty(
            tools_json=t_data,
            appeal_status_json=a_data,
            plus_features_json=p_data,
            ba_quit_check_json=ba_quit_check_json,
            showcase_json=showcase_json,
            m10n_all_programs_json=m10n_all_programs_json,
            account_id=eff_acc,
            now_ts=now_ts,
        )

    def prepare_reapply_bypass(self, *, ts: int | None = None) -> dict[str, Any]:
        """Prepare direct wire enrollment request (`GET /tiktok/v1/creator/plus/enroll`, `CreatorPlusApi.java:17`)."""
        return self.sdk.prepare_catalog_request("creator_plus_enroll", ts=ts)

    def execute_reapply_bypass(
        self,
        *,
        preferred_deep_link: str = DEFAULT_CREATOR_DEEP_LINK,
        package_name: str = "com.zhiliaoapp.musically",
    ) -> ReapplyExecutionResult:
        """Execute direct wire re-enrollment (`/tiktok/v1/creator/plus/enroll`) and synthesize ADB deep link command."""
        import urllib.parse

        resp = self.sdk.call_resilient("creator_plus_enroll")
        raw = resp.json_data if isinstance(resp.json_data, dict) else {"status_code": resp.status_code, "status_msg": resp.error}
        st_code = int(raw.get("status_code", -1 if resp.status_code != 200 else 0))
        st_msg = str(raw.get("status_msg") or "")
        ok = resp.status_code == 200 and st_code in (0, 4)
        parsed = urllib.parse.urlparse(resp.url)
        cluster = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""
        adb_cmd = self.build_adb_intent_command(schema=preferred_deep_link, package_name=package_name)
        return ReapplyExecutionResult(
            success=ok,
            status_code=st_code,
            status_msg=st_msg,
            action_taken="direct_wire_enrollment",
            cluster_used=cluster,
            deep_link_dispatched=preferred_deep_link,
            adb_command=adb_cmd,
            raw_response=raw,
        )


class TikTokPenaltyScanner:
    """Scanner for auditing TikTok creator penalties, 30-day strike cooldown expiration timestamps,
    and Creator Rewards Program re-application eligibility (`tiktok_penalty_scanner.py`)."""

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager
        self.reapply_engine = TikTokCreatorReapplyEngine(sdk)

    @staticmethod
    def evaluate_penalty(
        appeal_data: dict[str, Any],
        now_ts: int | None = None,
    ) -> tuple[str, bool, int, str, str, str, str, str]:
        """Evaluate penalty verdict, expiration status, remaining cooldown, and appeal details."""
        from datetime import datetime, timezone

        cur_ts = int(now_ts if now_ts is not None else time.time())
        ban_ts = parse_penalty_timestamp(appeal_data.get("ban_time"))
        has_appeal = bool(appeal_data.get("has_appeal", False))
        appeal_status = int(appeal_data.get("status", 0) or 0)
        punish_id = str(appeal_data.get("punish_log_id") or appeal_data.get("punish_id") or "")
        url = str(appeal_data.get("appeal_url") or "")
        is_punished = bool(
            appeal_data.get("is_punished", False)
            or appeal_data.get("ban_type", -1) not in (-1, 0, None, "")
            or ban_ts > 0
            or punish_id
            or url
            or appeal_status in (1, 2, 3, 4)
        )
        title = str(appeal_data.get("pop_title") or "") if is_punished or has_appeal else ""
        content = str(appeal_data.get("pop_content") or "") if is_punished or has_appeal else ""

        if has_appeal and appeal_status in (1, 2):
            verdict = PenaltyVerdict.APPEAL_PENDING
            expired = False
            remaining = max(0, ban_ts - cur_ts) if ban_ts > cur_ts else 0
        elif is_punished and ban_ts > cur_ts:
            verdict = PenaltyVerdict.IN_COOLDOWN
            expired = False
            remaining = ban_ts - cur_ts
        elif is_punished and 0 < ban_ts <= cur_ts:
            verdict = PenaltyVerdict.CLEAN
            expired = True
            remaining = 0
        elif is_punished and ban_ts == 0:
            verdict = PenaltyVerdict.IN_COOLDOWN
            expired = False
            remaining = 86400
        else:
            verdict = PenaltyVerdict.CLEAN
            expired = True
            remaining = 0

        human = format_cooldown_duration(remaining)
        dt_str = (
            datetime.fromtimestamp(ban_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            if ban_ts > 0
            else "None"
        )
        return verdict, expired, remaining, human, dt_str, title, content, url

    @staticmethod
    def evaluate_eligibility(
        tools_data: dict[str, Any],
        penalty_expired: bool,
        cooldown_human: str,
    ) -> tuple[str, bool, int, int, list[str], str]:
        """Assess Creator Rewards Program requirement criteria against penalty expiration status."""
        total_reqs = int(tools_data.get("total_requirements", 3) or 3)
        met_reqs = int(tools_data.get("requirements_met", 0) or 0)
        req_list = tools_data.get("requirement_list") if isinstance(tools_data.get("requirement_list"), list) else []

        # Also support `/tiktok/v1/creator/m10n_center/all_programs` or `/tiktok/v1/creator/tools/` structure
        if "requirements_met" not in tools_data and "creator_tools" in tools_data:
            categories = {
                int(c.get("category", 0))
                for c in (tools_data.get("creator_tools") or [])
                if isinstance(c, dict)
            }
            if 1 in categories:
                met_reqs = total_reqs

        missing: list[str] = []
        for item in req_list:
            if isinstance(item, dict) and not bool(item.get("is_met", True)):
                missing.append(str(item.get("name") or "Requirement item unmet"))

        if not missing and met_reqs < total_reqs:
            missing.append(f"{total_reqs - met_reqs} program criterion unmet")

        if not penalty_expired:
            verdict = EligibilityVerdict.COOLDOWN_BLOCKED
            ready = False
            action = f"Chờ hết hạn phạt ({cooldown_human}) trước khi nộp đơn"
        elif met_reqs >= total_reqs and total_reqs > 0:
            verdict = EligibilityVerdict.READY_TO_APPLY
            ready = True
            action = "Đã hết hạn phạt và đủ điều kiện! Sẵn sàng nộp đơn (Execute Re-apply)"
        else:
            verdict = EligibilityVerdict.METRICS_DEFICIT
            ready = False
            action = f"Đã hết hạn phạt nhưng thiếu tiêu chí: {', '.join(missing)}"

        return verdict, ready, met_reqs, total_reqs, missing, action

    def scan_account(
        self,
        account_id: str = "",
        username: str = "",
        *,
        appeal_data: dict[str, Any] | None = None,
        tools_data: dict[str, Any] | None = None,
        auto_reapply: bool = False,
        now_ts: int | None = None,
    ) -> AccountPenaltyAuditReport:
        """Scan a single TikTok creator account for penalty expiration and CRP re-apply eligibility."""
        cookies = self.sdk.client.export_cookies()
        eff_acc = account_id or cookies.get("uid_tt") or self.sdk.device_id or "unknown"
        a_data = appeal_data
        if a_data is None:
            r_app = self.sdk.call_catalog(
                "appeal_status_v2",
                params={"object_type": "6", "object_id": str(eff_acc), "source": "1"},
            )
            if r_app.status_code not in (0, 200, 201) or not isinstance(r_app.json_data, dict):
                raise RuntimeError(f"appeal_status_v2 failed: HTTP {r_app.status_code} {getattr(r_app, 'error', '')}")
            a_data = r_app.json_data
        t_data = tools_data
        if t_data is None:
            r_tools = self.sdk.call_catalog("creator_tools")
            if r_tools.status_code not in (0, 200, 201) or not isinstance(r_tools.json_data, dict):
                raise RuntimeError(f"creator_tools failed: HTTP {r_tools.status_code} {getattr(r_tools, 'error', '')}")
            t_data = r_tools.json_data

        p_v, p_exp, rem_s, rem_h, exp_s, title, cont, url = self.evaluate_penalty(a_data, now_ts=now_ts)
        e_v, ready, met_r, tot_r, miss_r, act = self.evaluate_eligibility(t_data, p_exp, rem_h)
        rep = AccountPenaltyAuditReport(
            account_id=str(eff_acc),
            username=username or str(eff_acc),
            penalty_verdict=p_v,
            penalty_expired=p_exp,
            remaining_cooldown_sec=rem_s,
            remaining_cooldown_human=rem_h,
            expiry_date_str=exp_s,
            appeal_title=title,
            appeal_content=cont,
            appeal_url=url,
            eligibility_verdict=e_v,
            ready_to_reapply=ready,
            requirements_met=met_r,
            total_requirements=tot_r,
            missing_requirements=miss_r,
            recommended_action=act,
            raw_appeal_status=a_data,
            raw_tools_data=t_data,
        )
        if auto_reapply and rep.ready_to_reapply:
            res = self.reapply_engine.execute_reapply_bypass()
            rep = with_reapply_result(rep, res.success)
        return rep

    def scan_all_store_accounts(
        self,
        *,
        auto_reapply: bool = False,
    ) -> list[AccountPenaltyAuditReport]:
        """Scan all persisted tenant accounts in `sdk.store` (`DeviceStore`) for penalty cooldown expiration."""
        if self.sdk.store is None:
            return [self.scan_account(auto_reapply=auto_reapply)]
        reports: list[AccountPenaltyAuditReport] = []
        gw = TikTokMultiTenantGateway(self.sdk.store)
        for tenant in self.sdk.store.list_tenants():
            api_key = str(tenant.get("api_key") or "")
            if not api_key:
                continue
            try:
                _, tenant_sdk = gw.load_tenant_sdk(api_key)
                scanner = TikTokPenaltyScanner(tenant_sdk)
                rep = scanner.scan_account(
                    account_id=str(tenant.get("account_id") or ""),
                    username=str(tenant.get("username") or ""),
                    auto_reapply=auto_reapply,
                )
                reports.append(rep)
            except Exception:
                continue
        return reports


# ============================================================================
# 13. GROUP 2C: TIKTOK PASSPORT SERVER RESPONSE DIAGNOSTIC ENGINE
#     (`tiktok_passport_diagnostics.py`)
# ============================================================================

@dataclass(frozen=True, slots=True)
class PassportDiagnosticVerdict:
    """Immutable verdict detailing the authentic ByteDance Passport server status and technical explanation."""

    status_code: int
    error_code: int
    category: str
    raw_description: str
    technical_nature: str
    actionable_recommendation: str
    is_challenge: bool = False
    is_retryable: bool = False

    def to_log_string(self, context: str = "") -> str:
        """Format verdict as a structured, human-readable industrial log message."""
        prefix = f"[{context.strip()}] " if context.strip() else ""
        lines = [
            f"=== {prefix}TIKTOK PASSPORT SERVER DIAGNOSTIC ===",
            f"  HTTP Status Code : {self.status_code}",
            f"  Error Code       : {self.error_code}",
            f"  Category         : {self.category}",
            f'  Raw Server Desc  : "{self.raw_description}"',
            f"  Technical Nature : {self.technical_nature}",
            f"  Action/Solution  : {self.actionable_recommendation}",
            f"  Retryable        : {self.is_retryable} | Challenge: {self.is_challenge}",
            "==================================================",
        ]
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TikTokPassportDiagnostics:
    """Industrial diagnostic analyzer for ByteDance Passport and Akamai Edge WAF responses."""

    @classmethod
    def explain(
        cls,
        status_code: int,
        error_code: int,
        raw_description: str = "",
        method: str = "mobile",
    ) -> PassportDiagnosticVerdict:
        """Analyze HTTP status and ByteDance Passport `error_code` to produce an exhaustive root-cause verdict."""
        if status_code in (403, 429):
            return PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=error_code or status_code,
                category="AKAMAI_EDGE_WAF_BLOCK",
                raw_description=raw_description or f"HTTP {status_code} Edge Block",
                technical_nature=(
                    "Bị chặn tại tầng Akamai CDN Edge WAF hoặc sai cụm khu vực (IDC) trước khi gói tin tới được "
                    "máy chủ Passport. Nguyên nhân: gọi khác cụm store-idc (ví dụ tài khoản EU Clover no1a gọi sang US), "
                    "TLS Fingerprint JA3/JA4, hoặc IP Proxy bị giới hạn tần suất."
                ),
                actionable_recommendation=(
                    "Đảm bảo định tuyến đúng cụm máy chủ theo store-idc (no1a.tiktokv.eu cho EU, alisg cho APAC, "
                    "useast1a cho US) và sử dụng BoringSSL Cronet transport."
                ),
                is_retryable=True,
            )

        if status_code >= 500:
            return PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=error_code or status_code,
                category="SERVER_INTERNAL_ERROR",
                raw_description=raw_description or f"HTTP {status_code}",
                technical_nature="Máy chủ nội bộ ByteDance gặp sự cố tạm thời hoặc gateway timeout.",
                actionable_recommendation="Thực hiện cơ chế backoff và thử lại sau 5-10 giây.",
                is_retryable=True,
            )

        if status_code == 200 and error_code == 0:
            return PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=0,
                category="SUCCESS",
                raw_description=raw_description or "success",
                technical_nature=(
                    "Yêu cầu được máy chủ ByteDance Passport chấp thuận thành công 100%. "
                    "Chữ ký native ARM64 Unidbg (X-Argus, X-Ladon, X-Gorgon), TicketGuard v3 và "
                    "tham số Bytecode Dalvik đã vượt qua toàn bộ các tầng bảo mật của TikTok."
                ),
                actionable_recommendation="Tiến hành bước tiếp theo trong quy trình (đọc OTP hoặc nâng cấp phiên Mobile).",
                is_retryable=False,
            )

        if error_code == 7:
            if method == "mobile":
                return PassportDiagnosticVerdict(
                    status_code=status_code,
                    error_code=7,
                    category="TELECOM_ANTI_ABUSE_VOIP_BLOCK",
                    raw_description=raw_description or "Maximum number of attempts reached. Try again later.",
                    technical_nature=(
                        "ByteDance Telecom Anti-Abuse & Carrier Fraud Filter: Máy chủ từ chối gửi SMS vì phát hiện "
                        "đầu số ảo (VoIP / Virtual Number Pool) hoặc thiết bị chưa đủ điểm Trust Score với SIM vật lý."
                    ),
                    actionable_recommendation=(
                        "Chuyển sang luồng Đăng nhập / Đăng ký bằng Email (Hotmail Auto-OTP qua D:\\otpHotmail) "
                        "hoặc dùng SIM vật lý thật."
                    ),
                    is_retryable=False,
                )
            return PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=7,
                category="EMAIL_RATE_LIMIT",
                raw_description=raw_description or "Maximum number of attempts reached.",
                technical_nature="Tần suất yêu cầu gửi mã OTP qua email vượt ngưỡng an toàn trong thời gian ngắn.",
                actionable_recommendation="Tạm dừng 60-120 giây trước khi yêu cầu gửi lại mã OTP mới.",
                is_retryable=True,
            )

        if error_code == 3052:
            return PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=3052,
                category="ACCOUNT_ALREADY_EXISTS",
                raw_description=raw_description or "Account already exists",
                technical_nature=(
                    "Định danh tài khoản (Email hoặc Số điện thoại) đã tồn tại trên cơ sở dữ liệu người dùng TikTok "
                    "và đã được liên kết với một user_id khác."
                ),
                actionable_recommendation=(
                    "Sử dụng một Email hoàn toàn mới để đăng ký, hoặc chuyển sang luồng Đăng nhập (Login) / "
                    "Direct Email OTP Code Login (/passport/app/email/code_login/ type=13)."
                ),
                is_retryable=False,
            )

        if error_code in (1703, 1202, 1203):
            return PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=error_code,
                category="OTP_EXPIRED_OR_INVALID",
                raw_description=raw_description or "Verification code expired or incorrect",
                technical_nature="Mã xác nhận OTP 6 chữ số đã hết hạn hoặc không trùng khớp với mã máy chủ vừa cấp.",
                actionable_recommendation="Yêu cầu gửi lại mã OTP mới và đảm bảo snapshot seen_message_ids trước khi gửi.",
                is_retryable=True,
            )

        if error_code in (2030, 1101, 1102, 1103, 1104, 1105, 1107):
            return PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=error_code,
                category="CAPTCHA_CHALLENGE_REQUIRED",
                raw_description=raw_description or "Verification challenge required",
                technical_nature=(
                    "Hệ thống đánh giá rủi ro ByteDance (BDTuring / Shark Safe Verify) yêu cầu hoàn thành thử thách "
                    "bảo mật Captcha trước khi cho phép tiếp tục."
                ),
                actionable_recommendation=(
                    "Chuyển trạng thái sang challenge_pending, xuất verify_url cho người vận hành giải trên UI "
                    "và truyền verify_ticket vào bdturing_verify_ticket để tiếp tục."
                ),
                is_challenge=True,
                is_retryable=True,
            )

        if error_code in (2020, 2029, 2032, 2033, 2046, 2063, 1039, 1040):
            return PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=error_code,
                category="TWO_FACTOR_AUTHENTICATION_CHECKPOINT",
                raw_description=raw_description or "2-step verification required",
                technical_nature=(
                    "Tài khoản bật bảo mật 2 lớp (2FA TOTP Authenticator hoặc Email OTP Checkpoint) hoặc đăng nhập "
                    "từ thiết bị mới cần xác minh OTP."
                ),
                actionable_recommendation=(
                    "Hoàn tất xác thực 2 bước qua /passport/totp/verify_without_login/ + thử lại /passport/user/login/ với verify_ticket "
                    "hoặc lấy OTP tự động từ Hotmail qua D:\\otpHotmail."
                ),
                is_retryable=True,
            )

        if error_code in (1001, 1002):
            return PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=error_code,
                category="MALFORMED_PARAMETERS",
                raw_description=raw_description or "Invalid parameters",
                technical_nature="Thiếu hoặc sai lệch các tham số bắt buộc trong hợp đồng Bytecode Dalvik (mix_mode, type scene).",
                actionable_recommendation="Kiểm tra lại cấu trúc payload đảm bảo khớp 100% với classes15.dex.",
                is_retryable=False,
            )

        if error_code == 1009:
            return PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=1009,
                category="INVALID_IDENTIFIER_OR_CIPHER_FORMAT",
                raw_description=raw_description or "Invalid mobile, email, or password cipher format",
                technical_nature=(
                    "Định dạng số điện thoại/email hoặc mã hóa mật khẩu không khớp chuẩn Dalvik: "
                    "(1) Số điện thoại phải có khoảng trắng '+<CC> <NationalNumber>' theo PhoneNumberUtil.LIZ; "
                    "(2) /passport/user/login/ với mix_mode=1 yêu cầu password mã hóa XOR-5 (DW5.LIZIZ) + fixed_mix_mode=1."
                ),
                actionable_recommendation=(
                    "Dùng format_mobile_for_bytecode() cho SĐT và password_cipher='xor5' cho /passport/user/login/."
                ),
                is_retryable=False,
            )

        if error_code in (1033, 1066):
            return PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=error_code,
                category="PASSWORD_REJECTED_OR_EMAIL_OTP_REQUIRED",
                raw_description=raw_description or f"Passport error {error_code}",
                technical_nature=(
                    "Mật khẩu không khớp hoặc máy chủ yêu cầu đăng nhập trực tiếp bằng mã OTP Email "
                    "(/passport/app/email/code_login/ scene=13)."
                ),
                actionable_recommendation=(
                    "Tự động chuyển sang luồng gửi mã OTP về Hotmail (/passport/email/send_code/ -> D:\\otpHotmail "
                    "-> /passport/app/email/code_login/)."
                ),
                is_retryable=True,
            )

        if error_code == 1201:
            return PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=1201,
                category="PASSWORD_POLICY_VIOLATION",
                raw_description=raw_description or "Password does not meet requirements",
                technical_nature=(
                    "Mật khẩu không thỏa mãn chính sách an toàn của ByteDance (8-20 ký tự, gồm chữ cái, chữ số và ký tự đặc biệt)."
                ),
                actionable_recommendation="Cung cấp mật khẩu mạnh tuân thủ chính sách mật khẩu ByteDance.",
                is_retryable=False,
            )

        return PassportDiagnosticVerdict(
            status_code=status_code,
            error_code=error_code,
            category="UNKNOWN_PASSPORT_ERROR",
            raw_description=raw_description or f"Error {error_code}",
            technical_nature=f"Lỗi phản hồi từ máy chủ ByteDance Passport (mã lỗi {error_code}).",
            actionable_recommendation="Kiểm tra chi tiết response JSON trong raw_response để phân tích thêm.",
            is_retryable=False,
        )

    @classmethod
    def analyze_response(
        cls,
        status_code: int,
        response_body: str | dict[str, Any] | ApiResponse,
        method: str = "mobile",
        context: str = "",
        emit_log: bool = False,
    ) -> PassportDiagnosticVerdict:
        """Parse raw response body (or `ApiResponse`), generate `PassportDiagnosticVerdict`, and optionally log it."""
        import logging

        logger = logging.getLogger("tiktok_sdk.passport_diagnostics")
        if isinstance(response_body, ApiResponse):
            status_code = response_body.status_code
            response_body = response_body.json_data if isinstance(response_body.json_data, dict) else (
                response_body.body.decode("utf-8", errors="ignore") if response_body.body else ""
            )

        is_empty = False
        raw_json: dict[str, Any] = {}
        if isinstance(response_body, dict):
            raw_json = response_body
            is_empty = len(raw_json) == 0
        elif isinstance(response_body, str):
            if not response_body.strip():
                is_empty = True
            else:
                try:
                    parsed = json.loads(response_body)
                    raw_json = parsed if isinstance(parsed, dict) else {}
                    is_empty = len(raw_json) == 0
                except Exception:
                    raw_json = {}
                    is_empty = True
        else:
            is_empty = True

        if is_empty and status_code == 200:
            verdict = PassportDiagnosticVerdict(
                status_code=status_code,
                error_code=500,
                category="EMPTY_RESPONSE_BODY",
                raw_description="Empty body (0 bytes)",
                technical_nature=(
                    "Máy chủ phản hồi HTTP 200 nhưng nội dung rỗng (0 bytes, tt_orcas_res: 1 / x-janus-info). "
                    "Nguyên nhân: gửi tới host legacy api.tiktokv.com thay vì cụm khu vực (no1a/alisg/useast1a)."
                ),
                actionable_recommendation=(
                    "Định tuyến host_type='passport' về cụm máy chủ khu vực đang hoạt động (api16-normal-no1a.tiktokv.eu, "
                    "api16-normal-c-alisg.tiktokv.com, api16-normal-c-useast1a.tiktokv.com)."
                ),
                is_retryable=True,
            )
        else:
            data = raw_json.get("data", {}) if isinstance(raw_json.get("data"), dict) else {}
            err_code = int(data.get("error_code", raw_json.get("error_code", 0)) or 0)
            err_desc = str(data.get("description") or raw_json.get("description") or raw_json.get("message") or "")
            verdict = cls.explain(
                status_code=status_code,
                error_code=err_code,
                raw_description=err_desc,
                method=method,
            )

        if emit_log:
            log_msg = verdict.to_log_string(context=context)
            if verdict.error_code == 0 and verdict.category == "SUCCESS":
                logger.info("\n%s", log_msg)
            elif verdict.is_challenge:
                logger.warning("\n%s", log_msg)
            else:
                logger.error("\n%s", log_msg)
        return verdict


# ============================================================================
# 14. PAYPAL PIPO CASHIER, PAYOUT ONBOARDING, TAX/KYC & MYWALLET SUITE
#     (`D:\TictokUpload411\src\infrastructure\tiktok\payout_wallet_client.py`)
# ============================================================================

DEFAULT_PAYOUT_BUSINESS_LINE: Final[str] = "CREATOR_FUND"
PI_KICKED_STATUSES: Final[frozenset[int]] = frozenset({2, 3, 6})
ONBOARDING_KICKED_DEFAULT_STATUSES: Final[frozenset[int]] = frozenset({1, 2, 3, 5, 6})

KYC_STATUS_MAP: Final[dict[int, str]] = {
    0: "No",
    1: "No",
    2: "No",
    3: "Pending",
    4: "Yes",
    5: "Resubmit",
    6: "Rejected",
}

COMPLIANCE_CDD_TO_STATE: Final[dict[int, str]] = {
    0: "No",
    1: "Pending",
    2: "Pending",
    3: "Pending",
    4: "Pending",
    5: "Resubmit",
    6: "Pending",
    7: "Yes",
    8: "Rejected",
    9: "Pending",
}

INCENTIVE_KYC_TO_STATE: Final[dict[int, str]] = {
    0: "No",
    1: "No",
    2: "Pending",
    3: "Yes",
    4: "Rejected",
    5: "Resubmit",
}

TAX_STATUS_MAP: Final[dict[int, str]] = {
    0: "Not Submitted",
    1: "Submitted",
    2: "Rejected",
    3: "Pending",
}

PAYPAL_STATUS_VI_MAP: Final[dict[str, str]] = {
    "BOUND": "Đã gắn PayPal",
    "UNBOUND": "Chưa gắn PayPal",
    "KICKED": "PayPal bị đá / vô hiệu",
    "VALIDATING": "Đang xác minh PayPal",
    "UNKNOWN": "Chưa rõ",
}

_REWARD_INCOME_PERIODS: Final[tuple[tuple[str, str], ...]] = (
    ("thirty_d_income", "30d"),
    ("total_income", ""),
    ("estimated_income", ""),
    ("seven_d_income", "7d"),
)


def is_allowed_pipo_host(hostname: str) -> bool:
    """Return True only for authentic TikTok PIPO cashier/callback domains (`*.pipopay.com` / `*.pipopayment.com`)."""
    import re

    host = (hostname or "").strip().rstrip(".").lower()
    if not host or "\\" in host or ".." in host or not re.fullmatch(r"[a-z0-9.-]+", host):
        return False
    if host.startswith((".", "-")) or host.endswith("-"):
        return False
    return (
        host == "pipopay.com"
        or host.endswith(".pipopay.com")
        or host == "pipopayment.com"
        or host.endswith(".pipopayment.com")
    )


def _parse_allowed_pipo_url(raw_url: str):
    import urllib.parse

    if not isinstance(raw_url, str):
        return None
    cleaned = raw_url.strip()
    if not cleaned or "\\" in cleaned or any(ch.isspace() or ord(ch) < 0x20 for ch in cleaned):
        return None
    try:
        parsed = urllib.parse.urlparse(cleaned)
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme.lower() != "https"
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or not is_allowed_pipo_host(parsed.hostname or "")
    ):
        return None
    return parsed


def decode_jwt_claims_unverified(token: str) -> dict[str, Any]:
    """Safely extract unverified JWT claims (`mainact`, `subact`) needed by PIPO cashier proxy."""
    import base64

    if not isinstance(token, str):
        return {}
    parts = token.strip().split(".")
    if len(parts) < 2 or not parts[1]:
        return {}
    payload_b64 = parts[1]
    padding = "=" * (-len(payload_b64) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload_b64 + padding)
        claims = json.loads(decoded.decode("utf-8"))
        return claims if isinstance(claims, dict) else {}
    except Exception:
        return {}


def build_paypal_bind_url(raw_binding_url: str, *, language: str = "en", aid: str = "1988") -> str:
    """Append required TikTok Studio query params so PIPO init page avoids error `c100100`.
    Returns empty string if the URL fails HTTPS or PIPO hostname allowlist validation."""
    import urllib.parse

    if not isinstance(raw_binding_url, str) or not raw_binding_url.strip():
        return ""
    parsed = _parse_allowed_pipo_url(raw_binding_url)
    if parsed is None or not parsed.hostname:
        return ""
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    defaults = {
        "aid": str(aid or "1988"),
        "language": str(language or "en"),
        "page_enter_from": "payout_onboarding",
        "source_channel": "tiktok_creator_center",
    }
    flat_items: list[tuple[str, str]] = []
    seen_keys: set[str] = set()
    for k, vals in params.items():
        seen_keys.add(k)
        for v in vals:
            flat_items.append((k, v))
    for k, v in defaults.items():
        if k not in seen_keys or not any(val for key, val in flat_items if key == k):
            flat_items.append((k, v))
    return urllib.parse.urlunparse((
        parsed.scheme,
        parsed.hostname,
        parsed.path,
        parsed.params,
        urllib.parse.urlencode(flat_items),
        parsed.fragment,
    ))


def mask_paypal_identity(identity: Any) -> str:
    """Normalize and mask unmasked PayPal email/account identifiers for safe storage & display."""
    text = str(identity or "").strip()
    if not text or text == "-":
        return ""
    if "***" in text:
        return text
    if "@" in text:
        local, domain = text.split("@", 1)
        prefix = local[:2] if len(local) >= 2 else local[:1]
        return f"{prefix}***@{domain}"
    if len(text) > 4:
        return f"{text[:2]}***{text[-2:]}"
    return text


def _unwrap_pipo_data_dict(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    resp_layer = payload.get("response")
    merged = {**payload, **resp_layer} if isinstance(resp_layer, dict) else dict(payload)
    inner = merged.get("data")
    if isinstance(inner, dict):
        return {**merged, **inner}
    return merged


def _safe_int_val(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _safe_float_val(val: Any) -> float | None:
    if val is None or isinstance(val, bool) or val == "":
        return None
    try:
        if isinstance(val, str):
            val = val.replace(",", "").strip()
        return float(val)
    except (TypeError, ValueError):
        return None


def _extract_currency_code(val: Any) -> str:
    if isinstance(val, dict):
        val = val.get("code") or val.get("currency") or val.get("symbol") or ""
    return str(val or "").strip().upper()


def _extract_money_value(val: Any) -> float | None:
    if isinstance(val, dict):
        if "units" in val or "nanos" in val:
            units = _safe_float_val(val.get("units")) or 0.0
            nanos = _safe_float_val(val.get("nanos")) or 0.0
            return round(units + nanos / 1_000_000_000.0, 6)
        return _safe_float_val(val.get("formatted_no_symbol") or val.get("amount") or val.get("value"))
    return _safe_float_val(val)


def wallet_balance(mywallet_data: Any) -> tuple[float | None, str]:
    """Extract `(balance, currency)` from a v2 `mywallet` response (`live_earnings_info`)."""
    info = _unwrap_pipo_data_dict(mywallet_data).get("live_earnings_info")
    if not isinstance(info, dict):
        return None, ""
    raw_amt = info.get("live_earnings") if info.get("live_earnings") not in (None, "") else info.get("balance")
    amount = _safe_float_val(raw_amt)
    return amount, (_extract_currency_code(info.get("currency")) if amount is not None else "")


def classify_kyc_status(
    compliance_detail: dict[str, Any] | None = None,
    kyc_incentive: dict[str, Any] | None = None,
    onboarding_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify unified KYC verification state (`Yes`, `Pending`, `Resubmit`, `Rejected`, `No`)
    across `/webcast/api/compliance/kyc/v1/info/detail`, `/webcast/wallet_api/kyc_incentive/`,
    and `/webcast/api/money/payout_onboarding/v2/onboarding_detail/`, stripping all PII."""
    comp_state = ""
    cdd_int: int | None = None
    kyc_created: bool | None = None
    if isinstance(compliance_detail, dict) and compliance_detail:
        br = compliance_detail.get("base_resp")
        valid_env = (br.get("status_code") in (None, 0)) if isinstance(br, dict) else (compliance_detail.get("status_code") in (None, 0))
        if valid_env:
            ks = compliance_detail.get("kyc_status")
            if isinstance(ks, dict) and ("created" in ks or "cdd_status" in ks):
                if "created" in ks:
                    kyc_created = bool(ks.get("created"))
                cdd_int = _safe_int_val(ks.get("cdd_status"))
                if kyc_created is False:
                    comp_state = "No"
                elif cdd_int is not None:
                    comp_state = COMPLIANCE_CDD_TO_STATE.get(cdd_int, "")

    inc_state = ""
    if isinstance(kyc_incentive, dict) and kyc_incentive.get("status_code") in (None, 0):
        inc = _unwrap_pipo_data_dict(kyc_incentive)
        uks = _safe_int_val(inc.get("user_kyc_status"))
        if uks is not None:
            inc_state = INCENTIVE_KYC_TO_STATE.get(uks, "")

    ob_state = ""
    if isinstance(onboarding_data, dict) and onboarding_data.get("status_code") in (None, 0):
        ob = _unwrap_pipo_data_dict(onboarding_data)
        ob_int = _safe_int_val(ob.get("kyc_status"))
        if ob_int is not None:
            ob_state = KYC_STATUS_MAP.get(ob_int, "")

    resolved = ""
    if "Yes" in (comp_state, inc_state, ob_state):
        resolved = "Yes"
    else:
        for cand in (comp_state, inc_state, ob_state):
            if cand in ("Pending", "Resubmit", "Rejected"):
                resolved = cand
                break
        if not resolved and any(s == "No" for s in (comp_state, inc_state, ob_state)):
            resolved = "No"

    out: dict[str, Any] = {}
    if resolved:
        out["state_kyc"] = resolved
        out["kyc_verified"] = resolved == "Yes"
    if cdd_int is not None:
        out["kyc_cdd_status"] = cdd_int
    if kyc_created is not None:
        out["kyc_created"] = kyc_created
    return out


def extract_stored_payout_instruments(pipo_pi_info: dict[str, Any] | None) -> list[dict[str, Any]]:
    raw_pipo = _unwrap_pipo_data_dict(pipo_pi_info)
    if str(raw_pipo.get("result_code") or "").lower() == "error":
        return []
    avail_raw = raw_pipo.get("avaliable_stored_payment_method_details")
    if avail_raw is None:
        avail_raw = raw_pipo.get("available_stored_payment_method_details")
    unavail_raw = raw_pipo.get("unavaliable_stored_payment_method_details")
    if unavail_raw is None:
        unavail_raw = raw_pipo.get("unavailable_stored_payment_method_details")

    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def _push(raw_list: Any, *, available_bucket: bool) -> None:
        if not isinstance(raw_list, list):
            return
        for entry in raw_list:
            if not isinstance(entry, dict):
                continue
            vo = entry.get("payment_method_vo") if isinstance(entry.get("payment_method_vo"), dict) else {}
            method = str(entry.get("payment_method") or vo.get("payment_method") or "").strip().upper()
            inst_id = str(
                entry.get("instrument_id")
                or entry.get("payment_method_token")
                or entry.get("pi_id")
                or entry.get("id")
                or ""
            ).strip()
            masked = mask_paypal_identity(
                entry.get("masked_identity")
                or entry.get("account_name")
                or entry.get("pi_display_name")
                or entry.get("display_name")
                or vo.get("masked_identity")
                or ""
            )
            ent_st = _safe_int_val(entry.get("status"))
            if not available_bucket or ent_st in PI_KICKED_STATUSES:
                status_str = "KICKED"
            elif ent_st == 5:
                status_str = "VALIDATING"
            elif ent_st == 1:
                status_str = "BOUND"
            else:
                status_str = "UNKNOWN"
            dedupe_key = (inst_id, method, masked)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            items.append(
                {
                    "instrument_id": inst_id,
                    "payment_method": method,
                    "is_paypal": "PAYPAL" in method,
                    "masked_identity": masked,
                    "status_code": ent_st if ent_st is not None else 0,
                    "status": status_str,
                    "is_available": available_bucket and status_str == "BOUND",
                    "is_primary": bool(
                        entry.get("is_default")
                        or entry.get("is_primary")
                        or vo.get("is_default")
                        or vo.get("is_primary")
                    ),
                    "currency": _extract_currency_code(vo.get("payment_currency") or entry.get("payment_currency")),
                    "min_withdraw_amount": _safe_float_val(
                        vo.get("min_withdraw_amount") or entry.get("min_withdraw_amount")
                    ),
                }
            )

    _push(unavail_raw, available_bucket=False)
    _push(avail_raw, available_bucket=True)
    return items


def classify_paypal_status(
    onboarding_data: dict[str, Any] | None = None,
    pipo_pi_info: dict[str, Any] | None = None,
    mywallet_data: dict[str, Any] | None = None,
    *,
    compliance_detail: dict[str, Any] | None = None,
    kyc_incentive: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify unified PayPal binding health: `BOUND`, `UNBOUND`, `KICKED`, `VALIDATING`, or `UNKNOWN`."""
    ob = _unwrap_pipo_data_dict(onboarding_data)
    raw_pipo = _unwrap_pipo_data_dict(pipo_pi_info)
    pipo: dict[str, Any] = {} if str(raw_pipo.get("result_code") or "").lower() == "error" else raw_pipo
    wallet = _unwrap_pipo_data_dict(mywallet_data)
    my_wallet_obj = wallet.get("my_wallet") if isinstance(wallet.get("my_wallet"), dict) else wallet

    default_pi_status = _safe_int_val(ob.get("default_pi_status"))
    pi_bind_status = _safe_int_val(ob.get("pi_bind_status"))
    ob_identity = mask_paypal_identity(ob.get("masked_instrument_identity"))

    def _method_name(item: dict[str, Any]) -> str:
        vo = item.get("payment_method_vo") if isinstance(item.get("payment_method_vo"), dict) else {}
        return str(item.get("payment_method") or vo.get("payment_method") or "").strip().upper()

    def _filter_pp(items: Any) -> list[dict[str, Any]]:
        if not isinstance(items, list):
            return []
        return [it for it in items if isinstance(it, dict) and "PAYPAL" in _method_name(it)]

    avail_raw = pipo.get("avaliable_stored_payment_method_details")
    if avail_raw is None:
        avail_raw = pipo.get("available_stored_payment_method_details")
    unavail_raw = pipo.get("unavaliable_stored_payment_method_details")
    if unavail_raw is None:
        unavail_raw = pipo.get("unavailable_stored_payment_method_details")
    avail_pp = _filter_pp(avail_raw)
    unavail_pp = _filter_pp(unavail_raw)

    min_pay: float | None = None
    cashier_currency = ""
    can_bind_cashier = False
    methods = pipo.get("available_cashier_payment_methods")
    if isinstance(methods, list):
        for m in methods:
            if isinstance(m, dict) and "PAYPAL" in _method_name(m):
                vo = m.get("payment_method_vo") if isinstance(m.get("payment_method_vo"), dict) else {}
                min_pay = _safe_float_val(vo.get("min_withdraw_amount") or m.get("min_withdraw_amount"))
                cashier_currency = _extract_currency_code(vo.get("payment_currency") or m.get("payment_currency"))
                can_bind_cashier = True
                break

    def _stored_identity(entry: dict[str, Any]) -> str:
        vo = entry.get("payment_method_vo") if isinstance(entry.get("payment_method_vo"), dict) else {}
        return mask_paypal_identity(
            entry.get("masked_identity")
            or entry.get("account_name")
            or entry.get("pi_display_name")
            or entry.get("display_name")
            or vo.get("masked_identity")
            or ""
        )

    ppl_legacy = mask_paypal_identity(my_wallet_obj.get("ppl_account") if isinstance(my_wallet_obj, dict) else "")
    status = "UNKNOWN"
    kicked_reason = ""
    pipo_identity = ""

    for entry in unavail_pp:
        pipo_identity = _stored_identity(entry) or pipo_identity
        status = "KICKED"
        kicked_reason = f"pipo_unavailable(status={entry.get('status')})"
        break

    if status != "KICKED":
        for entry in avail_pp:
            ent_st = _safe_int_val(entry.get("status"))
            ent_id = _stored_identity(entry)
            if ent_id:
                pipo_identity = ent_id
            if ent_st in PI_KICKED_STATUSES:
                status = "KICKED"
                kicked_reason = f"pipo_stored_status={ent_st}"
                break
            if ent_st == 5:
                status = "VALIDATING"
            elif ent_st == 1:
                status = "BOUND"

    if default_pi_status in ONBOARDING_KICKED_DEFAULT_STATUSES:
        status = "KICKED"
        kicked_reason = f"onboarding.default_pi_status={default_pi_status}"
    elif status == "UNKNOWN":
        if pi_bind_status == 1 or ppl_legacy:
            status = "BOUND"
        elif pi_bind_status in (0, 2) or bool(pipo) or (isinstance(my_wallet_obj, dict) and "ppl_account" in my_wallet_obj):
            status = "UNBOUND"

    identity = "" if status == "UNBOUND" else (pipo_identity or ob_identity or ppl_legacy)
    kyc_res = classify_kyc_status(
        compliance_detail=compliance_detail,
        kyc_incentive=kyc_incentive,
        onboarding_data=onboarding_data,
    )
    state_kyc = str(kyc_res.get("state_kyc") or "")

    tax_info = ""
    if "user_tax_status" in ob or "tax_type" in ob:
        st_int = _safe_int_val(ob.get("user_tax_status"))
        tax_type = str(ob.get("tax_type") or "").strip()
        if st_int is not None:
            base = TAX_STATUS_MAP.get(st_int, f"Status {st_int}")
            tax_info = f"{base} ({tax_type})" if tax_type else base
        else:
            raw_str = str(ob.get("user_tax_status") or "").strip()
            tax_info = (f"{raw_str} ({tax_type})" if tax_type else raw_str) if raw_str else tax_type

    currency = cashier_currency or str(ob.get("currency") or "").strip().upper()
    can_bind = can_bind_cashier or bool(isinstance(my_wallet_obj, dict) and my_wallet_obj.get("can_user_ppl"))
    stored_instruments = extract_stored_payout_instruments(pipo)
    if not stored_instruments and identity and status in ("BOUND", "KICKED", "VALIDATING"):
        stored_instruments = [
            {
                "instrument_id": "",
                "payment_method": "PAYPALWALLET",
                "is_paypal": True,
                "masked_identity": identity,
                "status_code": 1 if status == "BOUND" else (5 if status == "VALIDATING" else 6),
                "status": status,
                "is_available": status == "BOUND",
                "is_primary": status == "BOUND",
                "currency": currency,
                "min_withdraw_amount": min_pay,
            }
        ]

    result: dict[str, Any] = {
        "paypal_status": status,
        "paypal_status_vi": PAYPAL_STATUS_VI_MAP.get(status, status),
        "paypal_identity": identity,
        "can_bind_paypal": can_bind,
        "is_kicked_reason": kicked_reason,
        "stored_instruments": stored_instruments,
    }
    if min_pay is not None:
        result["minimum_pay"] = min_pay
    if currency:
        result["currency"] = currency
    if state_kyc:
        result["state_kyc"] = state_kyc
    if tax_info:
        result["tax_info"] = tax_info
    return result


def parse_studio_user_payload(data: dict[str, Any]) -> dict[str, Any]:
    """Extract account `RegistrationCountry` (truthful channel origin), `nickname`, and `bio`
    from `/tiktokstudio/api/web/user`."""
    if not isinstance(data, dict):
        return {}
    inner_data = data.get("data")
    base_info = data.get("userBaseInfo") or (inner_data.get("userBaseInfo") if isinstance(inner_data, dict) else None)
    if not isinstance(base_info, dict):
        return {}
    user_prof = base_info.get("UserProfile")
    if not isinstance(user_prof, dict):
        return {}
    user_base = user_prof.get("UserBase")
    if not isinstance(user_base, dict):
        return {}
    raw_region = user_base.get("Region")
    region_obj: dict[str, Any] = raw_region if isinstance(raw_region, dict) else {}

    updates: dict[str, Any] = {}
    reg_country = str(region_obj.get("RegistrationCountry") or "").strip().upper()
    if reg_country and len(reg_country) <= 8:
        updates["account_country"] = reg_country
    nick = str(user_base.get("NickName") or "").strip()
    if nick:
        updates["nickname"] = nick
    bio = user_base.get("Signature")
    if isinstance(bio, str):
        updates["bio"] = bio
    return updates


def parse_m10n_center_payload(url_lower: str, data: dict[str, Any]) -> dict[str, Any]:
    """Parse `/tiktok/v1/creator/m10n_center/{all_programs,reward_analytics,settings}` responses."""
    if not isinstance(data, dict) or data.get("status_code") not in (None, 0):
        return {}
    payload = _unwrap_pipo_data_dict(data)
    updates: dict[str, Any] = {}

    if "all_programs" in url_lower:
        programs: list[dict[str, Any]] = []
        raw_legacy = payload.get("programs") or payload.get("program_list")
        if isinstance(raw_legacy, list):
            programs.extend(p for p in raw_legacy if isinstance(p, dict))
        for key, flag in (("eligible_to_apply_m10n_programs", True), ("ineligible_to_apply_m10n_programs", False)):
            group = payload.get(key)
            if isinstance(group, list):
                for item in group:
                    if isinstance(item, dict):
                        programs.append({**item, "eligible": flag})
        if programs:
            updates["programs"] = programs
            updates["m10n_programs_json"] = json.dumps(programs, ensure_ascii=False)

    if "reward_analytics" in url_lower:
        for key, period in _REWARD_INCOME_PERIODS:
            val = payload.get(key)
            if val not in (None, ""):
                income = _extract_money_value(val)
                if income is not None:
                    updates["money_earned"] = income
                    if period:
                        updates["earned_period"] = period
                    break
        total_raw = payload.get("total_income")
        if total_raw not in (None, ""):
            total_income = _extract_money_value(total_raw)
            if total_income is not None:
                updates["total_income"] = total_income
        daily_raw = payload.get("daily_estimated_income")
        if daily_raw is not None and not isinstance(daily_raw, list):
            daily = _extract_money_value(daily_raw)
            if daily is not None:
                updates["daily_estimated_income"] = daily
        rpm_val = _extract_money_value(payload.get("rpm"))
        if rpm_val is not None:
            updates["rpm"] = rpm_val
        curr = _extract_currency_code(payload.get("selected_currency") or payload.get("currency"))
        if curr:
            updates["currency"] = curr

    if "settings" in url_lower:
        reapply = payload.get("date_reapply") or payload.get("reapply_date")
        if isinstance(reapply, str) and reapply.strip():
            updates["date_reapply"] = reapply.strip()
        curr = _extract_currency_code(payload.get("selected_currency") or payload.get("currency"))
        if curr:
            updates["currency"] = curr

    return updates


@dataclass(frozen=True, slots=True)
class PayoutWalletAuditReport:
    """Unified PayPal PIPO binding status, KYC state, tax info, wallet balance, and minimum withdrawal."""

    paypal_status: str
    paypal_status_vi: str
    paypal_identity: str = ""
    can_bind_paypal: bool = False
    is_kicked_reason: str = ""
    has_bind_url: bool = False
    minimum_pay: float | None = None
    currency: str = ""
    balance: float | None = None
    balance_currency: str = ""
    state_kyc: str = ""
    tax_info: str = ""
    stored_instruments: list[dict[str, Any]] = field(default_factory=list)
    raw_onboarding: dict[str, Any] = field(default_factory=dict)
    raw_mywallet_v1: dict[str, Any] = field(default_factory=dict)
    raw_mywallet_v2: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TikTokPayoutWalletAndPipoSuite:
    """PayPal PIPO Cashier, Webcast Payout Onboarding, KYC/Tax Classifier, and TikTok Studio Monetization Suite
    (`D:\\TictokUpload411\\src\\infrastructure\\tiktok\\payout_wallet_client.py` unified on `TikTokSDK`).

    AgentShield Invariants:
    - Enforces PIPO hostname allowlist (`*.pipopay.com` / `*.pipopayment.com`) against SSRF.
    - Strips all TikTok `Cookie` headers before dispatching requests to PIPO hosts.
    - Masks PayPal identities (`mask_paypal_identity`) and strips personal KYC PII attributes.
    """

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager

    @staticmethod
    def _pipo_request_time() -> str:
        from datetime import datetime, timezone

        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    def post_pipo_without_cookies(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        form_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Dispatch a POST request to an allowlisted PIPO host (`*.pipopay.com` / `*.pipopayment.com`)
        while strictly stripping all TikTok `Cookie` headers."""
        import urllib.parse

        parsed = _parse_allowed_pipo_url(url)
        if parsed is None:
            return {"error": "Blocked disallowed PIPO URL"}

        req_headers: dict[str, str] = {
            "User-Agent": DEFAULT_WEB_UA,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Cookie": "",  # Explicitly blank so TikTokClient never injects TikTok session cookies
        }
        if headers:
            for k, v in headers.items():
                if k.lower() != "cookie":
                    req_headers[k] = v

        body_bytes = b""
        if json_body is not None:
            req_headers.setdefault("Content-Type", "application/json")
            body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        elif form_body is not None:
            req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
            body_bytes = urllib.parse.urlencode(form_body).encode("utf-8")

        resp = self.sdk.client.execute({
            "method": "POST",
            "url": url,
            "headers": req_headers,
            "body": body_bytes,
            "use_web_transport": True,
        })
        if isinstance(resp.json_data, dict):
            out = dict(resp.json_data)
            out["_status_code"] = resp.status_code
            return out
        return {"_status_code": resp.status_code, "error": resp.error}

    def fetch_pipo_stored_pi_info(self, raw_binding_url: str) -> dict[str, Any]:
        """Use an ephemeral `binding_url` JWT to query PIPO stored payment instruments over HTTP
        (`/user/v1/get_session_by_token` -> `/pipo_fe/api/cashier_next/proxy/payout/v1/cashier/get_pi_basic_info`)."""
        import urllib.parse

        parsed = _parse_allowed_pipo_url(raw_binding_url)
        if parsed is None or not parsed.hostname:
            return {}
        qs = urllib.parse.parse_qs(parsed.query)
        fp_token = (qs.get("fp_token") or [""])[0]
        fp_scene_tn = (qs.get("fp_scene_tn") or [""])[0]
        country_code = str((qs.get("country_code") or ["US"])[0] or "US").strip().upper()
        claims = decode_jwt_claims_unverified(fp_token)
        merchant_id = str(claims.get("mainact") or "").strip()
        merchant_user_id = str(claims.get("subact") or "").strip()
        if not (fp_token and fp_scene_tn and merchant_id and merchant_user_id):
            return {}

        origin = f"https://{parsed.hostname}"
        sess_res = self.post_pipo_without_cookies(
            f"{origin}/user/v1/get_session_by_token",
            headers={"Content-Type": "application/json", "Origin": origin, "Referer": f"{origin}/"},
            json_body={
                "merchant_id": merchant_id,
                "request_time": self._pipo_request_time(),
                "biz_content": json.dumps({"merchant_user_id": merchant_user_id, "fp_token": fp_token}),
            },
        )
        unwrapped_sess = _unwrap_pipo_data_dict(sess_res)
        fp_session_id = str(unwrapped_sess.get("fp_session_id") or sess_res.get("fp_session_id") or "").strip()
        if not fp_session_id:
            return {}

        pi_url = (
            f"{origin}/pipo_fe/api/cashier_next/proxy/payout/v1/cashier/get_pi_basic_info"
            f"?fp_scene_tn={urllib.parse.quote(fp_scene_tn, safe='')}"
        )
        pi_res = self.post_pipo_without_cookies(
            pi_url,
            headers={
                "jwt": fp_token,
                "fp-session-id": fp_session_id,
                "Origin": origin,
                "Referer": f"{origin}/",
            },
            form_body={
                "merchant_id": merchant_id,
                "request_time": self._pipo_request_time(),
                "biz_content": json.dumps({
                    "biz_merchant_id": merchant_id,
                    "merchant_user_id": merchant_user_id,
                    "country_code": country_code,
                    "user_type": "all",
                    "product_code": "STANDARD_PAYOUT",
                    "source": "HOSTED_PAGE",
                }),
            },
        )
        if str(_unwrap_pipo_data_dict(pi_res).get("result_code") or "").lower() == "error":
            return {}
        return pi_res

    def prepare_paypal_bind_url_request(
        self,
        *,
        business_line: str = DEFAULT_PAYOUT_BUSINESS_LINE,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `GET /webcast/api/money/payout_onboarding/v1/payment_instrument_bind_url/`."""
        return self.sdk.prepare_catalog_request(
            "webcast_payout_bind_url_v1",
            params={"user_type": "c", "business_line": business_line, "aid": "1988"},
            ts=ts,
        )

    def _call_payout_endpoint(
        self,
        mobile_spec: str,
        web_spec: str,
        *,
        params: dict[str, Any],
        use_mobile_webcast: bool,
        allow_web_fallback: bool,
    ) -> dict[str, Any]:
        if use_mobile_webcast:
            m_resp = self.sdk.call_catalog(mobile_spec, params=params)
            m_data = m_resp.json_data if isinstance(m_resp.json_data, dict) else {}
            if m_resp.status_code == 200 and m_data and m_data.get("status_code") in (None, 0):
                return m_data
            if not allow_web_fallback:
                return m_data
        w_resp = self.sdk.call_catalog(web_spec, params={**params, "aid": "1988"})
        return w_resp.json_data if isinstance(w_resp.json_data, dict) else {}

    def get_paypal_bind_url(
        self,
        *,
        business_line: str = DEFAULT_PAYOUT_BUSINESS_LINE,
        language: str = "en",
        use_mobile_webcast: bool = False,
        allow_web_fallback: bool = True,
    ) -> str:
        """Fetch a fresh PIPO PayPal bind URL parameterized with `aid=1988` to prevent error `c100100`."""
        data = self._call_payout_endpoint(
            "mobile_payout_bind_url_v1",
            "webcast_payout_bind_url_v1",
            params={"user_type": "c", "business_line": business_line},
            use_mobile_webcast=use_mobile_webcast,
            allow_web_fallback=allow_web_fallback,
        )
        raw_url = str(_unwrap_pipo_data_dict(data).get("binding_url") or "")
        return build_paypal_bind_url(raw_url, language=language, aid="1988")

    def fetch_kyc_status(self, *, region: str = "") -> dict[str, Any]:
        """Fetch authoritative compliance & wallet-incentive KYC status with automatic US Webcast failover."""
        eff_reg = (region or self.sdk.profile.region or "").strip().upper()
        prefer_us = eff_reg == "US"
        us_host = "https://webcast.us.tiktok.com"
        global_host = "https://webcast.tiktok.com"
        primary_host = us_host if prefer_us else global_host
        fallback_host = global_host if prefer_us else us_host

        comp_resp = self.sdk.call_catalog("webcast_compliance_kyc_detail", host=primary_host)
        comp_data = comp_resp.json_data if isinstance(comp_resp.json_data, dict) else {}
        br = comp_data.get("base_resp") if isinstance(comp_data.get("base_resp"), dict) else {}
        if br.get("status_code") == 400 or comp_resp.status_code == 400:
            comp_resp = self.sdk.call_catalog("webcast_compliance_kyc_detail", host=fallback_host)
            comp_data = comp_resp.json_data if isinstance(comp_resp.json_data, dict) else {}
            used_host = fallback_host
        else:
            used_host = primary_host

        inc_resp = self.sdk.call_catalog("webcast_kyc_incentive", host=used_host)
        inc_data = inc_resp.json_data if isinstance(inc_resp.json_data, dict) else {}
        return classify_kyc_status(compliance_detail=comp_data, kyc_incentive=inc_data)

    def fetch_payout_wallet_status(
        self,
        *,
        include_pipo_details: bool = True,
        business_line: str = DEFAULT_PAYOUT_BUSINESS_LINE,
        use_mobile_webcast: bool = False,
        allow_web_fallback: bool = True,
    ) -> PayoutWalletAuditReport:
        """Collect unified PayPal status (`BOUND`/`UNBOUND`/`KICKED`), KYC, tax info, balance, and min withdrawal."""
        ob_data = self._call_payout_endpoint(
            "mobile_payout_onboarding_v2",
            "webcast_payout_onboarding_v2",
            params={"business_line": business_line},
            use_mobile_webcast=use_mobile_webcast,
            allow_web_fallback=allow_web_fallback,
        )
        w1_data: dict[str, Any] = {}
        w2_data: dict[str, Any] = {}
        comp_data: dict[str, Any] = {}
        if not use_mobile_webcast or allow_web_fallback:
            w1_resp = self.sdk.call_catalog("webcast_mywallet_v1")
            w1_data = w1_resp.json_data if isinstance(w1_resp.json_data, dict) else {}
            w2_resp = self.sdk.call_catalog("webcast_mywallet_v2")
            w2_data = w2_resp.json_data if isinstance(w2_resp.json_data, dict) else {}
            comp_resp = self.sdk.call_catalog("webcast_compliance_kyc_detail")
            comp_data = comp_resp.json_data if isinstance(comp_resp.json_data, dict) else {}

        raw_bind_url = ""
        pipo_info: dict[str, Any] = {}
        if include_pipo_details:
            b_data = self._call_payout_endpoint(
                "mobile_payout_bind_url_v1",
                "webcast_payout_bind_url_v1",
                params={"user_type": "c", "business_line": business_line},
                use_mobile_webcast=use_mobile_webcast,
                allow_web_fallback=allow_web_fallback,
            )
            raw_bind_url = str(_unwrap_pipo_data_dict(b_data).get("binding_url") or "")
            if raw_bind_url:
                pipo_info = self.fetch_pipo_stored_pi_info(raw_bind_url)

        classified = classify_paypal_status(
            onboarding_data=ob_data,
            pipo_pi_info=pipo_info,
            mywallet_data=w1_data,
            compliance_detail=comp_data,
        )
        bal, bal_curr = wallet_balance(w2_data)
        return PayoutWalletAuditReport(
            paypal_status=str(classified.get("paypal_status") or "UNKNOWN"),
            paypal_status_vi=str(classified.get("paypal_status_vi") or "Chưa rõ"),
            paypal_identity=str(classified.get("paypal_identity") or ""),
            can_bind_paypal=bool(classified.get("can_bind_paypal", False)),
            is_kicked_reason=str(classified.get("is_kicked_reason") or ""),
            has_bind_url=bool(build_paypal_bind_url(raw_bind_url)),
            minimum_pay=classified.get("minimum_pay"),
            currency=str(classified.get("currency") or ""),
            balance=bal,
            balance_currency=bal_curr,
            state_kyc=str(classified.get("state_kyc") or ""),
            tax_info=str(classified.get("tax_info") or ""),
            stored_instruments=list(classified.get("stored_instruments") or []),
            raw_onboarding=ob_data,
            raw_mywallet_v1=w1_data,
            raw_mywallet_v2=w2_data,
        )

    def fetch_studio_monetization(self, *, region: str = "") -> dict[str, Any]:
        """Fetch TikTok Studio `RegistrationCountry` (`/tiktokstudio/api/web/user`) and Monetization Center
        programs, earnings, and settings (`/tiktok/v1/creator/m10n_center/{all_programs,reward_analytics,settings}`)."""
        u_resp = self.sdk.call_catalog("studio_web_user")
        u_data = u_resp.json_data if isinstance(u_resp.json_data, dict) else {}
        merged: dict[str, Any] = parse_studio_user_payload(u_data)
        eff_region = str(merged.get("account_country") or region or self.sdk.profile.region or "GB").strip().upper()

        for spec_name, sub_path in (
            ("creator_m10n_all_programs", "all_programs"),
            ("creator_m10n_reward_analytics", "reward_analytics"),
            ("creator_m10n_settings", "settings"),
        ):
            r = self.sdk.call_catalog(spec_name, params={"region": eff_region, "locale": "en", "aid": "1988"})
            r_data = r.json_data if isinstance(r.json_data, dict) else {}
            merged.update(parse_m10n_center_payload(sub_path, r_data))
        return merged


# ============================================================================
# 15. TIKTOK STUDIO 2026 DEEP ANALYTICS, FYF SHADOWBAN & OPTIMAL HOURS SUITE
#     (`D:\TictokUpload411\src\infrastructure\tiktok\{network_sniffer,deep_analytics_parser,gologin_tiktok_client}.py`)
# ============================================================================

@dataclass(frozen=True, slots=True)
class MeasuredPostingHour:
    """Measured best posting hour of a creator channel (`optimal_hours.py`)."""

    hour: int
    window: str
    peak_users: int
    audience_hour: int = -1
    tz_offset: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def peak_window(hour: int) -> str:
    """Return the 2-hour window around a peak hour (`8 -> '07:00 - 09:00'`)."""
    return f"{(int(hour) - 1) % 24:02d}:00 - {(int(hour) + 1) % 24:02d}:00"


def measured_optimal_schedule(
    profile_or_data: dict[str, Any],
    machine_offset: int | None = None,
) -> MeasuredPostingHour | None:
    """Convert a measured peak posting hour from the profile's timezone (`tz_offset`) to the machine's clock."""
    from datetime import datetime

    if not isinstance(profile_or_data, dict):
        return None
    raw = profile_or_data.get("optimal_posting_hours_json") or profile_or_data
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
        if not isinstance(data, dict):
            return None
        hour = int(data["peak_hour"])
        users = int(data.get("peak_users") or 0)
        tz_offset = None if data.get("tz_offset") is None else int(data["tz_offset"])
    except (TypeError, ValueError, KeyError):
        return None
    if users <= 0 or not (0 <= hour <= 23):
        return None
    if tz_offset is None:
        win = data.get("peak_window")
        return MeasuredPostingHour(
            hour=hour,
            window=win if isinstance(win, str) and win else peak_window(hour),
            peak_users=users,
            audience_hour=hour,
        )
    if machine_offset is None:
        utcoff = datetime.now().astimezone().utcoffset()
        local = int(utcoff.total_seconds()) if utcoff is not None else 0
    else:
        local = int(machine_offset)
    machine_hour = round(hour + (local - tz_offset) / 3600) % 24
    return MeasuredPostingHour(
        hour=machine_hour,
        window=peak_window(machine_hour),
        peak_users=users,
        audience_hour=hour,
        tz_offset=tz_offset,
    )


def hash_count_data(res: dict[str, Any]) -> dict[str, Any]:
    """Unwrap `/tiktokstudio/api/web/counter/getHashCount` response:
    `{"CountData": {"<uid>": {"item_count": "79", "like_count": "1200"}}}` -> inner dict."""
    count_data = res.get("CountData") if isinstance(res, dict) else None
    if isinstance(count_data, dict):
        for value in count_data.values():
            if isinstance(value, dict):
                return value
    return res if isinstance(res, dict) else {}


def calculate_optimal_post_hours(matrix: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Analyze a 7-day x 24-hour matrix of follower active history (`follower_active_history_hours`)
    to determine the optimal posting window (`peak_hour`, `peak_window`, `peak_users`, `hourly_totals`)."""
    if not matrix or not isinstance(matrix, list):
        return {
            "peak_hour": None,
            "peak_window": "",
            "peak_users": 0,
            "hourly_totals": [0] * 24,
        }
    hourly_totals = [0] * 24
    valid_days = 0
    for day_item in matrix:
        if not isinstance(day_item, dict):
            continue
        vals = day_item.get("value")
        if isinstance(vals, list) and len(vals) == 24:
            valid_days += 1
            for h in range(24):
                try:
                    hourly_totals[h] += int(vals[h])
                except (ValueError, TypeError):
                    pass
    if valid_days == 0 or max(hourly_totals) == 0:
        return {
            "peak_hour": None,
            "peak_window": "",
            "peak_users": 0,
            "hourly_totals": [0] * 24,
        }
    peak_h = int(max(range(24), key=lambda h: hourly_totals[h]))
    avg_peak_users = int(round(hourly_totals[peak_h] / max(1, valid_days)))
    return {
        "peak_hour": peak_h,
        "peak_window": peak_window(peak_h),
        "peak_users": avg_peak_users,
        "hourly_totals": [int(round(v / max(1, valid_days))) for v in hourly_totals],
    }


def parse_search_terms(raw_data: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Extract SEO search keywords driving organic FYP/Search traffic (`insigh_type: item_search_terms`)."""
    if not raw_data or not isinstance(raw_data, dict):
        return []
    items = raw_data.get("value") or []
    if not isinstance(items, list):
        return []
    parsed: list[dict[str, Any]] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        kw = str(it.get("key") or "").strip()
        if not kw:
            continue
        try:
            val = float(it.get("value") or 0.0)
            pct = round(val * 100.0, 1)
        except (ValueError, TypeError):
            val, pct = 0.0, 0.0
        parsed.append({"keyword": kw, "percentage": pct, "raw_value": val})
    return sorted(parsed, key=lambda x: x["percentage"], reverse=True)


def parse_retention_data(
    raw_retention: dict[str, Any] | None,
    raw_finish: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Parse second-by-second drop-off curve points and completion rate (`video_retention_rate_realtime`)."""
    finish_rate_pct = 0.0
    if raw_finish and isinstance(raw_finish, dict):
        f_val = raw_finish.get("value")
        if isinstance(f_val, (int, float)):
            finish_rate_pct = round(float(f_val) * 100.0, 2)
    points: list[dict[str, Any]] = []
    if raw_retention and isinstance(raw_retention, dict):
        val_obj = raw_retention.get("value") or {}
        raw_list = val_obj.get("list") if isinstance(val_obj, dict) else (raw_retention.get("list") or [])
        if isinstance(raw_list, list):
            for pt in raw_list:
                if not isinstance(pt, dict):
                    continue
                try:
                    ts_ms = int(pt.get("timestamp") or 0)
                    sec = ts_ms // 1000
                    ret = round(float(pt.get("value") or 0.0) * 100.0, 1)
                    points.append({"second": sec, "retention": ret})
                except (ValueError, TypeError):
                    continue
    if finish_rate_pct == 0.0 and points:
        finish_rate_pct = points[-1]["retention"]
    return {"finish_rate": finish_rate_pct, "points": points}


def parse_traffic_source_matrix(raw_traffic: dict[str, Any] | None) -> dict[str, float]:
    """Parse traffic source percentages (`for_you`, `search`, `profile`, `following`, `sound`)."""
    if not raw_traffic or not isinstance(raw_traffic, dict):
        return {}
    val_obj = raw_traffic.get("value")
    kv_list = (
        val_obj.get("value")
        if isinstance(val_obj, dict)
        else (raw_traffic.get("key_value") or raw_traffic.get("list") or [])
    )
    if not isinstance(kv_list, list):
        return {}
    parsed_pairs: list[tuple[str, float]] = []
    for it in kv_list:
        if not isinstance(it, dict):
            continue
        k = str(it.get("key") or "").strip().lower()
        try:
            raw_v = float(it.get("value") or 0.0)
        except (ValueError, TypeError):
            raw_v = 0.0
        parsed_pairs.append((k, raw_v))
    max_raw = max((v for _, v in parsed_pairs), default=0.0)
    is_fraction = 0.0 < max_raw <= 1.0
    matrix: dict[str, float] = {}
    for k, raw_v in parsed_pairs:
        v = round(raw_v * 100.0 if is_fraction else raw_v, 1)
        if "for you" in k or any(fyf_k in k for fyf_k in _FYF_TRAFFIC_KEYS):
            matrix["for_you"] = v
        elif "search" in k or "buscar" in k or "recherch" in k or "suchen" in k or "tìm kiếm" in k:
            matrix["search"] = v
        elif "profile" in k or "perfil" in k or "profil" in k or "hồ sơ" in k:
            matrix["profile"] = v
        elif "follow" in k or "siguiendo" in k or "abonnement" in k or "đang follow" in k:
            matrix["following"] = v
        elif "sound" in k or "sonido" in k or "âm thanh" in k:
            matrix["sound"] = v
        elif k:
            matrix[k] = v
    return matrix


_FYF_TRAFFIC_KEYS: Final[tuple[str, ...]] = (
    "for_you",
    "for you",
    "para ti",
    "pour toi",
    "für dich",
    "fur dich",
    "para você",
    "para voce",
    "dành cho bạn",
    "per te",
    "fyp",
)


def evaluate_fyf_shadowban_from_traffic(traffic_matrix: dict[str, float]) -> dict[str, Any]:
    """Evaluate For You Feed (FYF) shadowban status from `traffic_matrix`:
    - `for_you >= 70.0%` -> `safe`
    - `for_you < 20.0%` -> `shadowban`
    - `20.0% <= for_you < 70.0%` -> `warning`"""
    if not traffic_matrix:
        return {"shadowban_status": "unknown", "for_you_pct": 0.0, "shadowban_reasons": ""}
    norm = {str(k).strip().lower(): float(v or 0.0) for k, v in traffic_matrix.items()}
    fyf = 0.0
    for key in _FYF_TRAFFIC_KEYS:
        if key in norm:
            fyf = norm[key]
            break
    if fyf >= 70.0:
        return {
            "shadowban_status": "safe",
            "for_you_pct": fyf,
            "shadowban_reasons": "",
        }
    if fyf < 20.0:
        return {
            "shadowban_status": "shadowban",
            "for_you_pct": fyf,
            "shadowban_reasons": (
                "Lượng người xem Dành cho bạn (FYF) tụt dưới 20%. "
                "Nghi vấn tài khoản dính shadowban hoặc hạn chế phân phối."
            ),
        }
    return {
        "shadowban_status": "warning",
        "for_you_pct": fyf,
        "shadowban_reasons": "Lượng phân phối Dành cho bạn ở mức vừa phải (20-70%).",
    }


def parse_competitor_intelligence(
    raw_users: dict[str, Any] | None,
    raw_items: dict[str, Any] | None,
) -> dict[str, Any]:
    """Parse peer creators and competitor videos watched by audience (`top10_other_creators_recommendation`)."""
    creators: list[dict[str, Any]] = []
    if raw_users and isinstance(raw_users, dict):
        u_list = raw_users.get("value") or []
        if isinstance(u_list, list):
            for u in u_list:
                if not isinstance(u, dict):
                    continue
                avatars = u.get("avatar_thumb", {}).get("url_list") or []
                creators.append({
                    "nickname": str(u.get("nickname") or ""),
                    "unique_id": str(u.get("unique_id") or ""),
                    "follower_count": int(u.get("follower_count") or 0),
                    "avatar_url": avatars[0] if avatars else "",
                    "sec_uid": str(u.get("sec_uid") or ""),
                })
    videos: list[dict[str, Any]] = []
    if raw_items and isinstance(raw_items, dict):
        i_list = raw_items.get("value") or []
        if isinstance(i_list, list):
            for it in i_list:
                if not isinstance(it, dict):
                    continue
                stats = it.get("statistics") or {}
                vid_obj = it.get("video") or {}
                play_urls = vid_obj.get("play_addr", {}).get("url_list") or []
                covers = vid_obj.get("cover", {}).get("url_list") or []
                videos.append({
                    "aweme_id": str(it.get("aweme_id") or it.get("id") or ""),
                    "desc": str(it.get("desc") or ""),
                    "play_count": int(stats.get("play_count") or 0),
                    "like_count": int(stats.get("digg_count") or 0),
                    "comment_count": int(stats.get("comment_count") or 0),
                    "share_count": int(stats.get("share_count") or 0),
                    "download_url": play_urls[0] if play_urls else "",
                    "cover_url": covers[0] if covers else "",
                })
    return {"top_creators": creators, "top_videos": videos}


def _extract_insight_v2_kv(obj: Any) -> list[dict[str, Any]]:
    if not isinstance(obj, dict):
        return []
    val = obj.get("value")
    if isinstance(val, list):
        return [it for it in val if isinstance(it, dict) and "key" in it]
    if isinstance(val, dict) and isinstance(val.get("key_value"), list):
        return [it for it in val["key_value"] if isinstance(it, dict) and "key" in it]
    if isinstance(obj.get("key_value"), list):
        return [it for it in obj["key_value"] if isinstance(it, dict) and "key" in it]
    return []


def parse_audience_demographics(
    raw_insights: dict[str, Any] | None,
    *,
    fallback_insight: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Parse audience demographics (countries, cities, age ranges, gender, 7d total viewers)
    from `/tiktok/v1/analytics/insights/` with native mobile fallback from `/aweme/v2/data/insight/`."""
    src = raw_insights if isinstance(raw_insights, dict) else {}
    fb = fallback_insight if isinstance(fallback_insight, dict) else src
    if not src and not fb:
        return {}
    countries: list[dict[str, Any]] = []
    f_country_obj = src.get("analytics_follower_country_city_percent") or {}
    for c in f_country_obj.get("key_value") or []:
        if not isinstance(c, dict):
            continue
        c_name = str(c.get("country_name") or "Other")
        c_pct = round(float(c.get("country_percent") or 0.0) * 100.0, 1)
        cities: list[dict[str, Any]] = []
        for city_group in c.get("key_value") or []:
            if isinstance(city_group, dict):
                for city_item in city_group.get("key_value") or []:
                    if isinstance(city_item, dict) and "key" in city_item:
                        cities.append({
                            "city": str(city_item.get("key")),
                            "percentage": round(float(city_item.get("value") or 0.0) * 100.0, 1),
                        })
        countries.append({"country": c_name, "percentage": c_pct, "cities": cities})

    if not countries:
        raw_cities = _extract_insight_v2_kv(fb.get("follower_city_percent"))
        city_list = [
            {"city": str(ci.get("key")), "percentage": round(float(ci.get("value") or 0.0) * 100.0, 1)}
            for ci in raw_cities
        ]
        for idx, reg in enumerate(_extract_insight_v2_kv(fb.get("follower_region_percent"))):
            countries.append({
                "country": str(reg.get("key") or "Other"),
                "percentage": round(float(reg.get("value") or 0.0) * 100.0, 1),
                "cities": city_list if idx == 0 else [],
            })

    ages: list[dict[str, Any]] = []
    for a in (src.get("analytics_follower_age_percent") or {}).get("key_value") or []:
        if isinstance(a, dict) and "key" in a:
            ages.append({
                "range": str(a.get("key")),
                "percentage": round(float(a.get("value") or 0.0) * 100.0, 1),
            })
    if not ages:
        for a in _extract_insight_v2_kv(fb.get("follower_age_distribution")):
            ages.append({
                "range": str(a.get("key")),
                "percentage": round(float(a.get("value") or 0.0) * 100.0, 1),
            })

    genders: list[dict[str, Any]] = []
    for g in (src.get("analytics_follower_gender_percent") or {}).get("key_value") or []:
        if isinstance(g, dict) and "key" in g:
            genders.append({
                "gender": str(g.get("key")),
                "percentage": round(float(g.get("value") or 0.0) * 100.0, 1),
            })
    if not genders:
        for g in _extract_insight_v2_kv(fb.get("follower_gender_percent")):
            genders.append({
                "gender": str(g.get("key")),
                "percentage": round(float(g.get("value") or 0.0) * 100.0, 1),
            })

    viewer_total = 0
    v_total_obj = src.get("analytics_viewer_total_viewer")
    if isinstance(v_total_obj, dict) and isinstance(v_total_obj.get("total"), dict):
        viewer_total = int(v_total_obj["total"].get("value") or 0)

    return {
        "follower_countries": countries,
        "follower_ages": ages,
        "follower_genders": genders,
        "viewer_total_7d": viewer_total,
    }


def parse_ai_comments(raw_ai: dict[str, Any] | None) -> dict[str, Any]:
    """Parse AI comment categorization from `/tiktok/v1/creator/ai_comment/analytics_overview`."""
    if not raw_ai or not isinstance(raw_ai, dict):
        return {}
    categories = [
        {
            "name": str(cat.get("name") or ""),
            "description": str(cat.get("description") or ""),
            "comment_count": int(cat.get("comment_count") or 0),
        }
        for cat in (raw_ai.get("category_list") or [])
        if isinstance(cat, dict)
    ]
    topic_info = raw_ai.get("comment_topic") if isinstance(raw_ai.get("comment_topic"), dict) else {}
    return {
        "eligible": bool(raw_ai.get("eligible_video")),
        "categories": categories,
        "topics_description": str(topic_info.get("description") or ""),
    }


def parse_studio_insights_overview(overview_data: dict[str, Any], *, tz_offset: int = 0) -> dict[str, Any]:
    """Parse `/tiktok/v1/analytics/insights` or `/aweme/v2/data/insight` overview payload (`network_sniffer.py`):
    - `rewards_status` (`enrolled` / `not_enrolled`), `money_earned`, `rpm`
    - `views_month` (7d/30d views sum)
    - `traffic_sources` & `shadowban_status` (`safe`, `warning`, `shadowban`)
    - `optimal_hour`, `optimal_posting_hours` (`peak_hour`, `peak_window`, `peak_users`, `hourly_totals`, `tz_offset`)
    - `retention_stats` (`total_new`, `total_returning`, `returning_ratio`)
    """
    if not isinstance(overview_data, dict):
        return {}
    overview = overview_data.get("overview") or overview_data.get("data") or overview_data
    if not isinstance(overview, dict):
        return {}
    updates: dict[str, Any] = {}

    if "analytics_overview_rewards" in overview and isinstance(overview["analytics_overview_rewards"], dict):
        rew = overview["analytics_overview_rewards"]
        msg = rew.get("message") if isinstance(rew.get("message"), dict) else {}
        st = msg.get("status")
        if st == 2:
            updates["rewards_status"] = "not_enrolled"
            updates["rpm"] = 0.0
        elif st in (0, 1):
            updates["rewards_status"] = "enrolled"
            tot_val = (rew.get("total") or {}).get("value") if isinstance(rew.get("total"), dict) else None
            rpm_val = (rew.get("rpm") or {}).get("value") if isinstance(rew.get("rpm"), dict) else None
            if tot_val is not None:
                updates["money_earned"] = float(tot_val)
                updates["earned_period"] = "7d"
            if rpm_val is not None:
                updates["rpm"] = float(rpm_val)

    if "analytics_overview_views" in overview and isinstance(overview["analytics_overview_views"], dict):
        v_list = (overview["analytics_overview_views"].get("list") or {}).get("value") or []
        if isinstance(v_list, list) and v_list:
            vv_pts: list[dict[str, Any]] = []
            sum_vv = 0
            for item in v_list:
                if not isinstance(item, dict):
                    continue
                val = int(item.get("value") or 0)
                sum_vv += val
                msg_meta = item.get("message") if isinstance(item.get("message"), dict) else {}
                ts_val = (
                    item.get("timestamp")
                    or item.get("time")
                    or item.get("date")
                    or msg_meta.get("timestamp")
                    or 0
                )
                vv_pts.append({"timestamp": ts_val, "value": val})
            if vv_pts:
                updates["vv_history"] = vv_pts
            if sum_vv > 0:
                updates["views_month"] = sum_vv

    if "analytics_overview_traffic_source" in overview and isinstance(overview["analytics_overview_traffic_source"], dict):
        ts_dict = parse_traffic_source_matrix(overview["analytics_overview_traffic_source"])
        if ts_dict:
            updates["traffic_sources"] = ts_dict
            updates.update(evaluate_fyf_shadowban_from_traffic(ts_dict))

    if "analytics_viewer_active_hours" in overview and isinstance(overview["analytics_viewer_active_hours"], dict):
        days_list = overview["analytics_viewer_active_hours"].get("list") or []
        hourly_totals: dict[int, int] = {}
        if isinstance(days_list, list):
            for day_data in days_list:
                if not isinstance(day_data, dict):
                    continue
                inner_list = (day_data.get("list") or {}).get("key_value") or []
                for h_item in inner_list:
                    if isinstance(h_item, dict):
                        try:
                            h_idx = int(h_item.get("key", 0))
                            h_val = int(h_item.get("value", 0))
                            hourly_totals[h_idx] = hourly_totals.get(h_idx, 0) + h_val
                        except (ValueError, TypeError):
                            continue
        if hourly_totals:
            best_h, best_users = max(hourly_totals.items(), key=lambda x: x[1])
            if best_users > 0:
                updates["optimal_hour"] = int(best_h)
                updates["optimal_posting_hours"] = {
                    "peak_hour": int(best_h),
                    "peak_window": peak_window(int(best_h)),
                    "peak_users": int(best_users),
                    "hourly_totals": [hourly_totals.get(h, 0) for h in range(24)],
                    "tz_offset": int(tz_offset),
                }

    new_v_data = overview.get("new_viewer")
    ret_v_data = overview.get("returning_viewer")
    if new_v_data is not None or ret_v_data is not None:
        total_new = sum(int(it.get("value") or 0) for it in (new_v_data or []) if isinstance(it, dict)) if isinstance(new_v_data, list) else 0
        total_returning = sum(int(it.get("value") or 0) for it in (ret_v_data or []) if isinstance(it, dict)) if isinstance(ret_v_data, list) else 0
        tot_all = total_new + total_returning
        ret_ratio = round((total_returning / tot_all) * 100.0, 1) if tot_all > 0 else 0.0
        updates["retention_stats"] = {
            "total_new": total_new,
            "total_returning": total_returning,
            "returning_ratio": ret_ratio,
        }

    if "vv_history" in overview and isinstance(overview["vv_history"], list):
        vv_sum = sum(int(it.get("value") or 0) for it in overview["vv_history"] if isinstance(it, dict))
        if vv_sum > 0:
            updates["views_month"] = vv_sum

    return updates


class TikTokStudioAnalyticsAndShadowbanSuite:
    """TikTok Studio 2026 Analytics Insights, FYF Shadowban Detector, Optimal Posting Hours Calculator,
    Audience Demographics, Peer Competitor Intelligence, and Pre-Publish Content Check Suite."""

    OVERVIEW_INSIGHT_TYPES: Final[tuple[str, ...]] = (
        "INSIGHT_TYPE_ANALYTICS_OVERVIEW_REWARDS",
        "INSIGHT_TYPE_ANALYTICS_OVERVIEW_VIEWS",
        "INSIGHT_TYPE_ANALYTICS_OVERVIEW_TRAFFIC_SOURCE",
        "INSIGHT_TYPE_ANALYTICS_VIEWER_ACTIVE_HOURS",
        "INSIGHT_TYPE_ANALYTICS_VIEWER_NEW_VIEWER",
    )

    DEMOGRAPHIC_INSIGHT_TYPES: Final[tuple[str, ...]] = (
        "INSIGHT_TYPE_ANALYTICS_FOLLOWER_COUNTRY_CITY_PERCENT",
        "INSIGHT_TYPE_ANALYTICS_FOLLOWER_GENDER_PERCENT",
        "INSIGHT_TYPE_ANALYTICS_FOLLOWER_AGE_PERCENT",
        "INSIGHT_TYPE_ANALYTICS_VIEWER_TOTAL_VIEWER",
    )

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager

    def prepare_studio_hash_count(self, *, ts: int | None = None) -> dict[str, Any]:
        """Prepare `GET /tiktokstudio/api/web/counter/getHashCount`."""
        return self.sdk.prepare_catalog_request("studio_counter_get_hash_count", ts=ts)

    def fetch_studio_hash_count(self) -> dict[str, int]:
        """Fetch fast video & like counters (`item_count`, `like_count`) from TikTok Studio."""
        resp = self.sdk.call_catalog("studio_counter_get_hash_count")
        counts = hash_count_data(resp.json_data if isinstance(resp.json_data, dict) else {})
        out: dict[str, int] = {}
        if "item_count" in counts:
            out["total_videos"] = int(counts["item_count"] or 0)
        if "like_count" in counts:
            out["total_likes"] = int(counts["like_count"] or 0)
        return out

    def prepare_studio_manage_items(
        self,
        *,
        cursor: int = 0,
        size: int = 50,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `POST /tiktok/creator/manage/item_list/v1/`."""
        return self.sdk.prepare_catalog_request(
            "studio_manage_item_list_v1",
            payload={"cursor": int(cursor), "size": int(size), "query": {}},
            ts=ts,
        )

    def fetch_studio_manage_items(self, *, cursor: int = 0, size: int = 50) -> dict[str, Any]:
        """Fetch creator video management list from `/tiktok/creator/manage/item_list/v1/` and compute 30-day views."""
        resp = self.sdk.call_catalog(
            "studio_manage_item_list_v1",
            payload={"cursor": int(cursor), "size": int(size), "query": {}},
        )
        data = resp.json_data if isinstance(resp.json_data, dict) else {}
        items = data.get("item_list") or data.get("creator_item_list") or data.get("items") or []
        cutoff_30d = int(time.time()) - (30 * 86400)
        views_30d = 0
        total_views = 0
        if isinstance(items, list):
            for it in items:
                if not isinstance(it, dict):
                    continue
                stats = it.get("statistics") or it.get("stats") or it.get("item_stats") or {}
                raw_v = (
                    stats.get("play_count")
                    or stats.get("playCount")
                    or it.get("play_count")
                    or it.get("playCount")
                    or it.get("views")
                    or 0
                )
                v = int(float(raw_v or 0))
                ct = int(float(it.get("create_time") or it.get("createTime") or 0))
                total_views += v
                if ct >= cutoff_30d:
                    views_30d += v
        return {
            "status_code": resp.status_code,
            "item_count": len(items) if isinstance(items, list) else 0,
            "views_month": views_30d,
            "total_observed_views": total_views,
            "has_more": bool(data.get("has_more", False)),
            "next_cursor": int(float(data.get("cursor") or data.get("next_cursor") or 0)),
            "items": items if isinstance(items, list) else [],
        }

    def prepare_studio_overview_insights(
        self,
        *,
        date_range: str = "DATA_DATE_RANGE_7D",
        tz_offset: int = 0,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `GET /tiktok/v1/analytics/insights/` overview request (rewards, views, traffic sources, active hours)."""
        from .remote_mobile_signer import is_cloud_mobile_signing_enabled, is_remote_sign_only

        type_reqs = [{"insight_type": t, "data_date_range": date_range} for t in self.OVERVIEW_INSIGHT_TYPES]
        spec_name = "mobile_analytics_insights_v1" if (is_cloud_mobile_signing_enabled() or is_remote_sign_only()) else "studio_analytics_insights_v1"
        return self.sdk.prepare_catalog_request(
            spec_name,
            params={
                "type_requests": json.dumps(type_reqs, separators=(",", ":")),
                "time_offset": str(int(tz_offset)),
                "is_dark_mode": "false",
            },
            ts=ts,
        )

    def fetch_studio_overview_insights(
        self,
        *,
        date_range: str = "DATA_DATE_RANGE_28D",
        tz_offset: int = 0,
        mobile_only: bool | None = None,
    ) -> dict[str, Any]:
        """Execute `/tiktok/v1/analytics/insights/` + `/aweme/v2/data/insight/` and return parsed overview
        including FYF shadowban verdict and optimal posting hour."""
        from .remote_mobile_signer import is_cloud_mobile_signing_enabled, is_remote_sign_only

        use_mobile = (is_cloud_mobile_signing_enabled() or is_remote_sign_only()) if mobile_only is None else bool(mobile_only)
        type_reqs = [{"insight_type": t, "data_date_range": date_range} for t in self.OVERVIEW_INSIGHT_TYPES]
        spec_name = "mobile_analytics_insights_v1" if use_mobile else "studio_analytics_insights_v1"
        resp = self.sdk.call_catalog(
            spec_name,
            params={
                "type_requests": json.dumps(type_reqs, separators=(",", ":")),
                "time_offset": str(int(tz_offset)),
                "is_dark_mode": "false",
            },
        )
        def _valid_overview_payload(r: Any) -> tuple[bool, dict[str, Any], str]:
            data = r.json_data if isinstance(getattr(r, "json_data", None), dict) else {}
            http_code = getattr(r, "status_code", 0)
            if http_code not in (0, 200, 201):
                msg = str(data.get("status_msg") or getattr(r, "error", "") or f"HTTP {http_code}")
                return False, {}, msg
            if not data:
                return False, {}, str(getattr(r, "error", "") or "empty JSON response")
            st_raw = data.get("status_code")
            if isinstance(st_raw, int) and not isinstance(st_raw, bool) and st_raw != 0:
                msg = str(data.get("status_msg") or data.get("message") or f"TikTok status_code={st_raw}")
                return False, {}, msg
            err_raw = data.get("error_code")
            if isinstance(err_raw, int) and not isinstance(err_raw, bool) and err_raw != 0:
                msg = str(data.get("description") or data.get("status_msg") or f"TikTok error_code={err_raw}")
                return False, {}, msg
            return True, data, ""

        studio_ok, raw_studio, studio_err = _valid_overview_payload(resp)
        parsed = parse_studio_insights_overview(raw_studio, tz_offset=tz_offset) if studio_ok else {}

        days_val = 7 if "7D" in str(date_range).upper() else 28
        aweme_reqs = [
            {"insigh_type": "user_rewards_data"},
            {"insigh_type": "vv_history", "days": days_val, "end_days": 1},
            {"insigh_type": "new_viewer", "days": days_val, "end_days": 1},
            {"insigh_type": "returning_viewer", "days": days_val, "end_days": 1},
        ]
        r_aweme = self.sdk.call_catalog(
            "data_insight_v2",
            params={
                "tz_offset": str(int(tz_offset)),
                "app_language": self.sdk.profile.language,
                "type_requests": json.dumps(aweme_reqs, separators=(",", ":")),
            },
        )
        aweme_ok, raw_aweme, aweme_err = _valid_overview_payload(r_aweme)
        if aweme_ok:
            aw_parsed = parse_studio_insights_overview(raw_aweme, tz_offset=tz_offset)
            for k, v in aw_parsed.items():
                if v and (k not in parsed or not parsed.get(k)):
                    parsed[k] = v
                elif k not in parsed:
                    parsed[k] = v
        if not studio_ok and not aweme_ok:
            raise RuntimeError(f"studio overview failed: {studio_err or aweme_err}")
        return parsed

    def _audience_insight_specs(
        self,
        *,
        date_range: str = "DATA_DATE_RANGE_7D",
        tz_offset: int = 0,
        mobile_only: bool | None = None,
    ) -> tuple[str, dict[str, str], dict[str, str]]:
        from .remote_mobile_signer import is_cloud_mobile_signing_enabled, is_remote_sign_only

        use_mobile = (is_cloud_mobile_signing_enabled() or is_remote_sign_only()) if mobile_only is None else bool(mobile_only)
        demo_reqs = [{"insight_type": t, "data_date_range": date_range} for t in self.DEMOGRAPHIC_INSIGHT_TYPES]
        spec_name = "mobile_analytics_insights_v1" if use_mobile else "studio_analytics_insights_v1"
        aweme_reqs = [
            {"insigh_type": "follower_city_percent"},
            {"insigh_type": "follower_age_distribution"},
            {"insigh_type": "follower_gender_percent"},
            {"insigh_type": "follower_region_percent"},
            {"insigh_type": "follower_active_history_hours", "days": 8, "end_days": 1},
            {"insigh_type": "follower_active_history_days", "days": 8, "end_days": 1},
            {"insigh_type": "top10_other_creators_recommendation"},
            {"insigh_type": "top10_other_videos_recommendation"},
        ]
        demo_params = {
            "type_requests": json.dumps(demo_reqs, separators=(",", ":")),
            "time_offset": str(int(tz_offset)),
            "is_dark_mode": "false",
        }
        aweme_params = {
            "tz_offset": str(int(tz_offset)),
            "app_language": self.sdk.profile.language,
            "type_requests": json.dumps(aweme_reqs, separators=(",", ":")),
        }
        return spec_name, demo_params, aweme_params

    def prepare_audience_intelligence(
        self,
        *,
        date_range: str = "DATA_DATE_RANGE_7D",
        tz_offset: int = 0,
        ts: int | None = None,
        mobile_only: bool | None = None,
    ) -> dict[str, Any]:
        """Prepare both demographics (`/tiktok/v1/analytics/insights/`) and mobile demographics/active-hours/competitors (`/aweme/v2/data/insight/`) requests."""
        spec_name, demo_params, aweme_params = self._audience_insight_specs(
            date_range=date_range, tz_offset=tz_offset, mobile_only=mobile_only
        )
        return {
            "demographics_request": self.sdk.prepare_catalog_request(spec_name, params=demo_params, ts=ts),
            "active_hours_and_competitors_request": self.sdk.prepare_catalog_request("data_insight_v2", params=aweme_params, ts=ts),
        }

    def fetch_audience_intelligence(self, *, tz_offset: int = 0, mobile_only: bool | None = None) -> dict[str, Any]:
        """Fetch audience demographics (countries, cities, age, gender), optimal posting hours,
        and peer competitor intelligence."""
        spec_name, demo_params, aweme_params = self._audience_insight_specs(tz_offset=tz_offset, mobile_only=mobile_only)
        r_demo = self.sdk.call_catalog(spec_name, params=demo_params)
        r_aweme = self.sdk.call_catalog("data_insight_v2", params=aweme_params)
        demo_data = r_demo.json_data if isinstance(r_demo.json_data, dict) else {}
        aweme_data = r_aweme.json_data if isinstance(r_aweme.json_data, dict) else {}

        demographics = parse_audience_demographics(demo_data, fallback_insight=aweme_data)
        raw_hours = aweme_data.get("follower_active_history_hours")
        optimal_hours = calculate_optimal_post_hours(raw_hours if isinstance(raw_hours, list) else [])
        optimal_hours["tz_offset"] = int(tz_offset)
        raw_users = aweme_data.get("viewer_also_watched_users") or aweme_data.get("top10_other_creators_recommendation")
        raw_items = aweme_data.get("viewer_also_watched_items") or aweme_data.get("top10_other_videos_recommendation")
        competitors = parse_competitor_intelligence(raw_users, raw_items)
        return {
            "demographics": demographics,
            "optimal_hours": optimal_hours,
            "competitor_intelligence": competitors,
        }

    def prepare_video_deep_analytics(
        self,
        aweme_id: str,
        *,
        tz_offset: int = 0,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `/aweme/v2/data/insight/` request for single-video SEO search terms, traffic matrix, and retention curve."""
        item_str = str(aweme_id)
        video_reqs = [
            {"insigh_type": "video_info", "aweme_id": item_str},
            {"insigh_type": "item_search_terms", "aweme_id": item_str},
            {"insigh_type": "video_traffic_source_percent_realtime", "aweme_id": item_str},
            {"insigh_type": "video_retention_rate_realtime", "aweme_id": item_str},
            {"insigh_type": "video_finish_rate_realtime", "aweme_id": item_str},
        ]
        return self.sdk.prepare_catalog_request(
            "data_insight_v2",
            params={
                "tz_offset": str(int(tz_offset)),
                "app_language": self.sdk.profile.language,
                "type_requests": json.dumps(video_reqs, separators=(",", ":")),
            },
            ts=ts,
        )

    def fetch_video_deep_analytics(self, aweme_id: str, *, tz_offset: int = 0) -> dict[str, Any]:
        """Fetch SEO search terms, retention drop-off curve, finish rate, traffic sources, and AI comment summary for a video."""
        from .creator_cli_ops import _extract_api_error_msg, _is_mobile_only_mode, classify_creator_errors

        item_str = str(aweme_id)
        video_reqs = [
            {"insigh_type": "video_info", "aweme_id": item_str},
            {"insigh_type": "item_search_terms", "aweme_id": item_str},
            {"insigh_type": "video_traffic_source_percent_realtime", "aweme_id": item_str},
            {"insigh_type": "video_retention_rate_realtime", "aweme_id": item_str},
            {"insigh_type": "video_finish_rate_realtime", "aweme_id": item_str},
        ]
        resp = self.sdk.call_catalog(
            "data_insight_v2",
            params={
                "tz_offset": str(int(tz_offset)),
                "app_language": self.sdk.profile.language,
                "type_requests": json.dumps(video_reqs, separators=(",", ":")),
            },
        )
        res = resp.json_data if isinstance(resp.json_data, dict) else {}
        err_msg = _extract_api_error_msg(resp, res)
        any_ok = not bool(err_msg) and bool(res)
        err_flags = classify_creator_errors([err_msg] if err_msg else [], any_available=any_ok)
        search_terms = parse_search_terms(res.get("item_search_terms"))
        traffic_matrix = parse_traffic_source_matrix(res.get("video_traffic_source_percent_realtime"))
        retention = parse_retention_data(
            res.get("video_retention_rate_realtime"),
            res.get("video_finish_rate_realtime"),
        )
        ai_comments = {} if _is_mobile_only_mode() else self.fetch_ai_comment_overview(aweme_id)
        return {
            "aweme_id": str(aweme_id),
            "available": any_ok,
            "message": err_msg,
            **err_flags,
            "search_terms": search_terms,
            "traffic_sources": traffic_matrix,
            "shadowban_eval": evaluate_fyf_shadowban_from_traffic(traffic_matrix),
            "retention": retention,
            "ai_comments": ai_comments,
        }

    def prepare_publish_settings(self, *, ts: int | None = None) -> dict[str, Any]:
        """Prepare `GET /tiktok/v1/creator/publish_setting/`."""
        return self.sdk.prepare_catalog_request("creator_publish_setting_v1", ts=ts)

    def fetch_publish_settings(self) -> dict[str, Any]:
        """Query `/tiktok/v1/creator/publish_setting/` to verify automated copyright and post check toggles."""
        resp = self.sdk.call_catalog("creator_publish_setting_v1")
        res = resp.json_data if isinstance(resp.json_data, dict) else {}
        keys = ("enable_auto_music_copyright_check", "enable_auto_post_check", "disable_tto_plus_showcase")
        if resp.status_code != 200 or res.get("status_code") not in (None, 0) or not any(k in res for k in keys):
            return {}
        return {
            "enable_auto_music_copyright_check": bool(res.get("enable_auto_music_copyright_check")),
            "enable_auto_post_check": bool(res.get("enable_auto_post_check")),
            "disable_tto_plus_showcase": bool(res.get("disable_tto_plus_showcase")),
            "status_code": resp.status_code,
        }

    def prepare_ai_comment_overview(self, aweme_id: str, *, ts: int | None = None) -> dict[str, Any]:
        """Prepare `POST /tiktok/v1/creator/ai_comment/analytics_overview`."""
        item_str = str(aweme_id)
        return self.sdk.prepare_catalog_request(
            "creator_ai_comment_overview",
            payload={"item_id": int(item_str) if item_str.isdigit() else item_str, "item_id_str": item_str},
            ts=ts,
        )

    def fetch_ai_comment_overview(self, aweme_id: str) -> dict[str, Any]:
        item_str = str(aweme_id)
        resp = self.sdk.call_catalog(
            "creator_ai_comment_overview",
            payload={"item_id": int(item_str) if item_str.isdigit() else item_str, "item_id_str": item_str},
        )
        return parse_ai_comments(resp.json_data if isinstance(resp.json_data, dict) else {})

    def prepare_content_precheck_create(
        self,
        creation_id: str = "",
        *,
        video_id: str = "",
        title: str = "",
        item_id: str = "",
        check_type: int = 1,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare `POST /tiktok/v1/creator/content/check/create` Studio pre-publish copyright & policy check."""
        cid = creation_id or str(uuid.uuid4())
        payload: dict[str, Any] = {
            "title": str(title),
            "item_id": str(item_id),
            "video_id": str(video_id),
            "creation_id": cid,
            "check_type": int(check_type),
        }
        return self.sdk.prepare_catalog_request("creator_content_check_create", payload=payload, ts=ts)


# ============================================================================
# 16. COMPLETE 5-STAGE VIDEO UPLOAD ORCHESTRATOR, MP4 BOX PARSER & ZERO-TRACE
#     CONTAINER SANITIZER (`tiktok_video_upload_orchestrator.py` +
#     `phone_api_uploader.py` + `upload_transport.py` + `video_sanitizer.py` +
#     `v3_hybrid_uploader.py`)
# ============================================================================

UPLOAD_FLOOR_BYTES_PER_SEC: Final[int] = 150 * 1024  # 150 KB/s floor over slow residential proxies
UPLOAD_TIMEOUT_CAP_SEC: Final[float] = 1800.0  # 30-minute ceiling for large 4K/60fps uploads
UPLOAD_SIZE_SCALE_THRESHOLD: Final[int] = 256 * 1024  # Scale timeouts above 256 KiB
DEFAULT_VIDEO_SLICE_SIZE: Final[int] = 524288  # 512 KiB default mobile slice size
AUTO_FAST_VIDEO_SLICE_SIZE: Final[int] = 2 * 1024 * 1024  # 2 MiB adaptive slice size for high-throughput TOS transfers
MIN_MP4_HEADER_BYTES: Final[bytes] = (
    b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
    b"\x00\x00\x00\x08mdat"
)


def _resolve_tos_slice_workers(slice_count: int, env_raw: str | None = None) -> int:
    raw = os.environ.get("TUP_TOS_SLICE_WORKERS") if env_raw is None else env_raw
    cap = 3
    if raw is not None and str(raw).strip():
        try:
            parsed = int(str(raw).strip())
            if parsed >= 1:
                cap = min(3, parsed)
        except ValueError:
            cap = 3
    return min(cap, max(1, int(slice_count)))


def upload_timeout_for(nbytes: int | None, base_timeout: float = 35.0) -> float:
    """Scale HTTP request timeout with payload size so multi-megabyte TOS slice uploads
    over residential/4G proxies do not abort prematurely (`upload_transport.py:21`)."""
    base = float(base_timeout)
    if not nbytes or nbytes <= UPLOAD_SIZE_SCALE_THRESHOLD:
        return base
    scaled = 30.0 + (float(nbytes) / float(UPLOAD_FLOOR_BYTES_PER_SEC))
    return min(UPLOAD_TIMEOUT_CAP_SEC, max(base, scaled))


def part_timeout_ms(chunk_size: int) -> int:
    """Calculate per-chunk transfer timeout in milliseconds (`v3_hybrid_uploader.py:66`).
    Assumes a worst-case 220 KB/s link plus 20s TLS/edge handshake overhead, bounded to [35s, 240s]."""
    transfer_sec = max(1, int(chunk_size)) / (220.0 * 1024.0)
    return int(max(35_000, min(240_000, (transfer_sec + 20.0) * 1000.0)))


def prepare_budget_sec(size_bytes: int) -> float:
    """Calculate overall upload preparation time budget in seconds (`v3_hybrid_uploader.py:72`).
    Assumes a worst-case 300 KB/s link plus 90s auth/commit/precheck margin, bounded to [120s, 900s]."""
    if size_bytes <= 0:
        return 120.0
    transfer_sec = float(size_bytes) / (300.0 * 1024.0)
    return float(max(120.0, min(900.0, transfer_sec + 90.0)))


def compose_full_caption(title: str, tags: list[str] | tuple[str, ...] | None = None) -> str:
    """Combine a clean video title and hashtag list into a single TikTok caption without duplicate `#` tags."""
    base = (title or "").strip()
    if not tags:
        return base
    existing_lower = {w.lstrip("#").lower() for w in base.split() if w.startswith("#")}
    normalized_tags: list[str] = []
    for raw_tag in tags:
        clean = str(raw_tag or "").strip().lstrip("#").strip()
        if not clean or clean.lower() in existing_lower:
            continue
        existing_lower.add(clean.lower())
        normalized_tags.append(f"#{clean}")
    if not normalized_tags:
        return base
    tag_str = " ".join(normalized_tags)
    return f"{base} {tag_str}".strip() if base else tag_str


def extract_published_aweme_id(data: dict[str, Any]) -> str:
    """Extract a confirmed 15-20 digit decimal `aweme_id` / `item_id` from a Mobile `/aweme/v1/create/aweme/`
    or Studio Web `/tiktok/web/project/post/v1/` response (`phone_api_uploader.py:43-50, 180-198`).
    Never fabricates a synthetic `aweme_<vid>` ID when TikTok returns an unconfirmed response."""
    import re

    aweme_re = re.compile(r"^\d{15,20}$")

    def _walk(node: Any, depth: int = 0) -> str:
        if depth > 5 or not isinstance(node, dict):
            return ""
        aweme_obj = node.get("aweme")
        if isinstance(aweme_obj, dict):
            candidate = str(aweme_obj.get("aweme_id") or aweme_obj.get("item_id") or "").strip()
            if aweme_re.match(candidate):
                return candidate
        for key in ("aweme_id", "item_id", "itemId"):
            val = node.get(key)
            if val is not None:
                candidate = str(val).strip()
                if aweme_re.match(candidate):
                    return candidate
        resp_list = node.get("single_post_resp_list")
        if isinstance(resp_list, list):
            for entry in resp_list:
                if isinstance(entry, dict):
                    found = _walk(entry, depth + 1)
                    if found:
                        return found
        for sub_key in ("data", "extra", "result", "project"):
            sub_val = node.get(sub_key)
            if isinstance(sub_val, dict):
                found = _walk(sub_val, depth + 1)
                if found:
                    return found
        return ""

    return _walk(data)


def extract_publish_moderation_telemetry(data: dict[str, Any]) -> dict[str, Any]:
    """Extract live creation-time moderation, quality profile, traffic tier, hashtag resolution,
    and playback token telemetry discovered on `POST /aweme/v1/create/aweme/` (`v36.5.4`):
    - `penalty_context`: `conclu_lifecycle_status` (`1920`), `conclu_lifecycle_reason` (`1928`),
      `conclu_calculated_time`, `display_penalty_type` (`0`), `status` (`140` = clean), `video_status` (`10`)
    - `quality_metrics`: `qprf` (`"1.000"`), `sr_score` (`"1.000"`), `origin_width`, `origin_height`,
      `origin_create_at` from `aweme.video.meta` (`sp_extra_info`)
    - `promote_traffic_tag`: `traffic_level` (`1011`), `version` (`"2025v1"`)
    - `resolved_hashtags`: server-resolved `tag_id`, `hashtag_name`, `is_commerce` from `aweme.text_extra`
    - `playback_crypto`: `file_hash`, `url_key`, decoded `pt` (`tiktok.post.api&/aweme/v1/create/aweme/&...`),
      decoded `signaturev3` (`video_id;file_id;item_id.<md5>`), and decoded `policy` (`{"vm":3,"uid":"..."}`).
    """
    import base64
    import urllib.parse

    if not isinstance(data, dict):
        return {}
    aweme = data.get("aweme") if isinstance(data.get("aweme"), dict) else data
    author = aweme.get("author") if isinstance(aweme.get("author"), dict) else {}
    unique_id = str(author.get("unique_id") or "")
    aweme_id = extract_published_aweme_id(data)
    share_info = aweme.get("share_info") if isinstance(aweme.get("share_info"), dict) else {}
    share_url = str(
        aweme.get("share_url")
        or share_info.get("share_url")
        or (f"https://www.tiktok.com/@{unique_id}/video/{aweme_id}" if (unique_id and aweme_id) else "")
    )

    content_model = aweme.get("content_model") if isinstance(aweme.get("content_model"), dict) else {}
    std_biz = content_model.get("standard_biz") if isinstance(content_model.get("standard_biz"), dict) else {}
    penalty_ctx = std_biz.get("penalty_context") if isinstance(std_biz.get("penalty_context"), dict) else {}

    video_obj = aweme.get("video") if isinstance(aweme.get("video"), dict) else {}
    quality_metrics: dict[str, Any] = {}
    raw_vmeta = video_obj.get("meta")
    if isinstance(raw_vmeta, str) and raw_vmeta.strip().startswith("{"):
        try:
            vmeta_dict = json.loads(raw_vmeta)
            quality_metrics["qprf"] = str(vmeta_dict.get("qprf") or "")
            quality_metrics["sr_score"] = str(vmeta_dict.get("sr_score") or "")
            sp_extra = vmeta_dict.get("sp_extra_info")
            if isinstance(sp_extra, str) and sp_extra.strip().startswith("{"):
                sp_dict = json.loads(sp_extra)
                quality_metrics.update(sp_dict)
        except Exception:
            pass

    promote_obj = aweme.get("promote") if isinstance(aweme.get("promote"), dict) else {}
    traffic_tag = (
        promote_obj.get("promote_traffic_tag")
        if isinstance(promote_obj.get("promote_traffic_tag"), dict)
        else {}
    )

    text_extra_list = aweme.get("text_extra") if isinstance(aweme.get("text_extra"), list) else []
    resolved_hashtags = [
        {
            "tag_id": str(t.get("tag_id") or ""),
            "hashtag_name": str(t.get("hashtag_name") or ""),
            "is_commerce": bool(t.get("is_commerce", False)),
            "start": int(t.get("start") or 0),
            "end": int(t.get("end") or 0),
        }
        for t in text_extra_list
        if isinstance(t, dict) and t.get("hashtag_name")
    ]

    play_addr = video_obj.get("play_addr") if isinstance(video_obj.get("play_addr"), dict) else {}
    url_list = play_addr.get("url_list") if isinstance(play_addr.get("url_list"), list) else []
    playback_crypto: dict[str, Any] = {
        "file_hash": str(play_addr.get("file_hash") or ""),
        "url_key": str(play_addr.get("url_key") or ""),
    }

    def _b64_decode_safe(val: str) -> str:
        if not val:
            return ""
        try:
            pad = "=" * ((4 - len(val) % 4) % 4)
            return base64.urlsafe_b64decode((val + pad).encode("ascii")).decode("utf-8", errors="replace")
        except Exception:
            return ""

    for u in url_list:
        if not isinstance(u, str):
            continue
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(u).query))
        if "policy" in q and "policy_decoded" not in playback_crypto:
            playback_crypto["policy_decoded"] = _b64_decode_safe(q["policy"])
        if "pt" in q and "pt_decoded" not in playback_crypto:
            playback_crypto["pt_decoded"] = _b64_decode_safe(q["pt"])
        if "signaturev3" in q and "signaturev3_decoded" not in playback_crypto:
            playback_crypto["signaturev3_decoded"] = _b64_decode_safe(q["signaturev3"])

    status_obj = aweme.get("status") if isinstance(aweme.get("status"), dict) else {}
    return {
        "aweme_id": aweme_id,
        "author_unique_id": unique_id,
        "share_url": share_url,
        "private_status": int(status_obj.get("private_status") or 0),
        "in_reviewing": bool(status_obj.get("in_reviewing", False)),
        "penalty_context": dict(penalty_ctx),
        "quality_metrics": quality_metrics,
        "promote_traffic_tag": dict(traffic_tag),
        "resolved_hashtags": resolved_hashtags,
        "playback_crypto": playback_crypto,
    }


def parse_mp4_box_metadata(video_path_or_bytes: str | Any) -> dict[str, int] | None:
    """Pure-Python ISO Base Media File Format (`MP4` / `MOV`) box parser (`v3_hybrid_uploader.py:85-169`).
    Extracts exact `width`, `height` (honoring 90°/270° `tkhd` rotation matrices), and `duration_ms`
    from `moov/mvhd` and `moov/trak/tkhd` in <1 ms without spawning `ffprobe`."""
    from pathlib import Path
    import struct

    def _iter_boxes(buf: bytes, start: int, end: int):
        pos = start
        while pos + 8 <= end:
            size, btype = struct.unpack(">I4s", buf[pos : pos + 8])
            hdr = 8
            if size == 1:
                if pos + 16 > end:
                    break
                size = struct.unpack(">Q", buf[pos + 8 : pos + 16])[0]
                hdr = 16
            elif size == 0:
                size = end - pos
            if size < hdr or pos + size > end:
                break
            yield btype, pos + hdr, pos + size
            pos += size

    def _parse_track_mdia(mdia_bytes: bytes) -> dict[str, Any]:
        md_timescale = 0
        md_duration = 0
        handler = b""
        stts_samples = 0
        stts_delta_sum = 0
        track_bytes = 0
        codec_name = ""
        is_hdr = 0
        has_stsd = False
        for mtype, ms_start, ms_end in _iter_boxes(mdia_bytes, 0, len(mdia_bytes)):
            if mtype == b"mdhd":
                mbody = mdia_bytes[ms_start:ms_end]
                if len(mbody) >= 20 and mbody[0] == 0:
                    md_timescale, md_duration = struct.unpack(">II", mbody[12:20])
                elif len(mbody) >= 32 and mbody[0] == 1:
                    md_timescale, md_duration = struct.unpack(">IQ", mbody[20:32])
            elif mtype == b"hdlr":
                hbody = mdia_bytes[ms_start:ms_end]
                if len(hbody) >= 12:
                    handler = hbody[8:12]
            elif mtype == b"minf":
                for mint, mi_start, mi_end in _iter_boxes(mdia_bytes, ms_start, ms_end):
                    if mint != b"stbl":
                        continue
                    for stype, st_start, st_end in _iter_boxes(mdia_bytes, mi_start, mi_end):
                        sbody = mdia_bytes[st_start:st_end]
                        if stype == b"stts" and len(sbody) >= 8:
                            count = struct.unpack(">I", sbody[4:8])[0]
                            for idx in range(count):
                                off = 8 + idx * 8
                                if off + 8 > len(sbody):
                                    break
                                sc, sd = struct.unpack(">II", sbody[off : off + 8])
                                stts_samples += sc
                                stts_delta_sum += sc * sd
                        elif stype == b"stsz" and len(sbody) >= 12:
                            sample_sz, sample_cnt = struct.unpack(">II", sbody[4:12])
                            if sample_sz > 0:
                                track_bytes = sample_sz * sample_cnt
                            elif 0 < sample_cnt <= 2_000_000 and len(sbody) >= 12 + sample_cnt * 4:
                                track_bytes = sum(struct.unpack_from(f">{sample_cnt}I", sbody, 12))
                        elif stype == b"stsd" and len(sbody) >= 16:
                            has_stsd = True
                            for se_type, se_start, se_end in _iter_boxes(sbody, 8, len(sbody)):
                                if se_type in (b"avc1", b"avc3"):
                                    codec_name = "h264"
                                elif se_type in (b"hvc1", b"hev1"):
                                    codec_name = "hevc"
                                elif se_type == b"vp09":
                                    codec_name = "vp9"
                                elif se_type == b"av01":
                                    codec_name = "av1"
                                elif se_type in (b"mp4a", b"enca"):
                                    codec_name = "aac"
                                elif se_type in (b"Opus", b"opus"):
                                    codec_name = "opus"
                                elif se_type in (b".mp3", b"mp3 "):
                                    codec_name = "mp3"
                                elif se_type in (b"ac-3", b"ec-3"):
                                    codec_name = "ac3"
                                if se_type in (b"mp4a", b"enca") and se_start + 28 < se_end:
                                    for ctype, cs, ce in _iter_boxes(sbody, se_start + 28, se_end):
                                        ebody = sbody[cs:ce]
                                        if ctype == b"esds" and len(ebody) > 8:
                                            epos = 4
                                            while epos + 2 < len(ebody):
                                                dtag = ebody[epos]
                                                epos += 1
                                                dlen = 0
                                                for _ in range(4):
                                                    if epos >= len(ebody):
                                                        break
                                                    b_val = ebody[epos]
                                                    epos += 1
                                                    dlen = (dlen << 7) | (b_val & 0x7F)
                                                    if not (b_val & 0x80):
                                                        break
                                                if dtag == 0x03:
                                                    if epos + 3 <= len(ebody):
                                                        flags = ebody[epos + 2]
                                                        epos += 3
                                                        if flags & 0x80 and epos < len(ebody):
                                                            epos += 2
                                                        if flags & 0x40 and epos < len(ebody):
                                                            epos += 1 + ebody[epos]
                                                        if flags & 0x20 and epos < len(ebody):
                                                            epos += 2
                                                    else:
                                                        break
                                                elif dtag == 0x04 and epos < len(ebody):
                                                    oti = ebody[epos]
                                                    if oti in (0x69, 0x6B):
                                                        codec_name = "mp3"
                                                    elif oti in (0x40, 0x66, 0x67, 0x68):
                                                        codec_name = "aac"
                                                    elif oti in (0xA5, 0xA6):
                                                        codec_name = "ac3"
                                                    elif oti == 0xAD:
                                                        codec_name = "opus"
                                                    break
                                                else:
                                                    epos += dlen
                                if se_start + 78 < se_end and se_type in (b"avc1", b"avc3", b"hvc1", b"hev1", b"vp09", b"av01", b"dvh1", b"dvhe"):
                                    if se_type in (b"dvh1", b"dvhe"):
                                        codec_name = "hevc"
                                        is_hdr = 1
                                    colr_seen_sdr = False
                                    colr_seen_hdr = False
                                    hvcc_vui_hdr = False
                                    for ctype, cs, ce in _iter_boxes(sbody, se_start + 78, se_end):
                                        cbody = sbody[cs:ce]
                                        if ctype in (b"dvcC", b"dvvC", b"dvwC"):
                                            colr_seen_hdr = True
                                        elif ctype == b"colr" and len(cbody) >= 10 and cbody[:4] in (b"nclx", b"nclc"):
                                            _prim, trc, _mtx = struct.unpack(">HHH", cbody[4:10])
                                            if trc in (16, 18):
                                                colr_seen_hdr = True
                                            else:
                                                colr_seen_sdr = True
                                        elif ctype == b"hvcC" and len(cbody) >= 23 and cbody[0] == 1:
                                            prof_idc = cbody[1] & 0x1F
                                            luma_minus8 = cbody[17] & 0x07
                                            if prof_idc == 2 and luma_minus8 >= 2:
                                                rbsp = cbody[22:].replace(b"\x00\x00\x03", b"\x00\x00")
                                                bit_val = int.from_bytes(rbsp, "big")
                                                bit_len = len(rbsp) * 8
                                                hdr_triplets = {
                                                    (1 << 24) | (9 << 16) | (16 << 8) | 9,
                                                    (1 << 24) | (9 << 16) | (18 << 8) | 9,
                                                    (1 << 24) | (9 << 16) | (16 << 8) | 10,
                                                    (1 << 24) | (9 << 16) | (18 << 8) | 10,
                                                    (1 << 24) | (9 << 16) | (16 << 8) | 0,
                                                    (1 << 24) | (9 << 16) | (18 << 8) | 0,
                                                }
                                                mask25 = (1 << 25) - 1
                                                for shift in range(max(0, bit_len - 25 + 1)):
                                                    if ((bit_val >> shift) & mask25) in hdr_triplets:
                                                        hvcc_vui_hdr = True
                                                        break
                                    if colr_seen_hdr or (hvcc_vui_hdr and not colr_seen_sdr):
                                        is_hdr = 1
                                break
        fps = 0
        if handler == b"vide" and md_timescale > 0 and stts_samples > 0 and stts_delta_sum > 0:
            fps = max(1, int(round((stts_samples * md_timescale) / stts_delta_sum)))
        dur_ms = 0
        if md_timescale > 0 and 0 < md_duration < (1 << 62):
            dur_ms = int(round((md_duration * 1000.0) / md_timescale))
        return {
            "handler": handler,
            "fps": fps,
            "duration_ms": dur_ms,
            "track_bytes": track_bytes,
            "codec_name": codec_name,
            "is_hdr": is_hdr,
            "has_stsd": has_stsd,
        }

    def _parse_moov(moov: bytes, total_file_size: int = 0) -> dict[str, Any] | None:
        duration_ms = 0
        width = 0
        height = 0
        fps = 0
        v_bytes = 0
        a_bytes = 0
        v_dur_ms = 0
        a_dur_ms = 0
        v_codec = ""
        a_codec = ""
        is_hdr = 0
        v_elst: int | None = None
        a_elst: int | None = None
        saw_video_stsd = False
        saw_audio_track = False
        for btype, body_start, body_end in _iter_boxes(moov, 0, len(moov)):
            if btype == b"mvhd":
                body = moov[body_start:body_end]
                if len(body) < 20:
                    continue
                version = body[0]
                if version == 0 and len(body) >= 20:
                    timescale, duration = struct.unpack(">II", body[12:20])
                elif version == 1 and len(body) >= 32:
                    timescale, duration = struct.unpack(">IQ", body[20:32])
                else:
                    continue
                if timescale > 0 and duration > 0 and duration < (1 << 62):
                    duration_ms = max(duration_ms, int(round((duration * 1000.0) / timescale)))
            elif btype == b"trak":
                trak_elst: int | None = None
                trak_mdia: dict[str, Any] = {}
                for ttype, t_start, t_end in _iter_boxes(moov, body_start, body_end):
                    if ttype == b"edts":
                        for etype, es, ee in _iter_boxes(moov, t_start, t_end):
                            if etype == b"elst" and ee - es >= 8:
                                trak_elst = int(struct.unpack(">I", moov[es + 4 : es + 8])[0])
                        continue
                    if ttype == b"mdia":
                        trak_mdia = _parse_track_mdia(moov[t_start:t_end])
                        if trak_mdia["fps"] > 0:
                            fps = trak_mdia["fps"]
                        continue
                    if ttype != b"tkhd":
                        continue
                    tbody = moov[t_start:t_end]
                    if len(tbody) < 84:
                        continue
                    ver = tbody[0]
                    mat_off = 40 if ver == 0 else 52
                    dim_off = 76 if ver == 0 else 88
                    if len(tbody) < dim_off + 8:
                        continue
                    w_fixed, h_fixed = struct.unpack(">II", tbody[dim_off : dim_off + 8])
                    w_px = w_fixed >> 16
                    h_px = h_fixed >> 16
                    if w_px <= 0 or h_px <= 0:
                        continue
                    a, b, _u, c, d = struct.unpack(">iiiii", tbody[mat_off : mat_off + 20])
                    if abs(a) < abs(b) and abs(d) < abs(c):
                        w_px, h_px = h_px, w_px
                    if w_px * h_px > width * height:
                        width, height = w_px, h_px
                hdlr = trak_mdia.get("handler", b"")
                if hdlr == b"vide":
                    saw_video_stsd = saw_video_stsd or bool(trak_mdia.get("has_stsd"))
                    v_bytes = max(v_bytes, int(trak_mdia.get("track_bytes") or 0))
                    v_dur_ms = max(v_dur_ms, int(trak_mdia.get("duration_ms") or 0))
                    v_codec = v_codec or str(trak_mdia.get("codec_name") or "")
                    is_hdr = max(is_hdr, int(trak_mdia.get("is_hdr") or 0))
                    if trak_elst is not None:
                        v_elst = trak_elst
                elif hdlr == b"soun":
                    saw_audio_track = True
                    a_bytes = max(a_bytes, int(trak_mdia.get("track_bytes") or 0))
                    a_dur_ms = max(a_dur_ms, int(trak_mdia.get("duration_ms") or 0))
                    a_codec = a_codec or str(trak_mdia.get("codec_name") or "")
                    if trak_elst is not None:
                        a_elst = trak_elst
        if width > 0 and height > 0 and (duration_ms > 0 or v_dur_ms > 0):
            eff_dur_ms = max(1000, v_dur_ms if v_dur_ms > 0 else duration_ms)
            out: dict[str, Any] = {"width": width, "height": height, "duration_ms": eff_dur_ms}
            if v_bytes > 0:
                out["bitrate"] = max(1, int(round((v_bytes * 8.0) / (eff_dur_ms / 1000.0))))
                out["bitrate_is_stream"] = 1
            elif total_file_size > 0:
                out["bitrate"] = max(1, int((total_file_size * 8) / (eff_dur_ms / 1000.0)))
            if a_bytes > 0:
                eff_a_ms = a_dur_ms if a_dur_ms > 0 else eff_dur_ms
                out["audio_bitrate"] = max(1, int(round((a_bytes * 8.0) / (eff_a_ms / 1000.0))))
            if a_dur_ms > 0:
                out["audio_duration_ms"] = a_dur_ms
            if fps > 0:
                out["fps"] = fps
            if v_codec:
                out["video_codec"] = v_codec
            if saw_audio_track and a_codec:
                out["audio_codec"] = a_codec
            elif saw_video_stsd and not saw_audio_track:
                out["audio_codec"] = "none"
            if is_hdr:
                out["is_hdr"] = 1
            if v_elst is not None:
                out["video_edit_list_count"] = v_elst
            if a_elst is not None:
                out["audio_edit_list_count"] = a_elst
            return out
        return None

    try:
        if isinstance(video_path_or_bytes, (bytes, bytearray, memoryview)):
            raw_bytes = bytes(video_path_or_bytes)
            for btype, b_start, b_end in _iter_boxes(raw_bytes, 0, len(raw_bytes)):
                if btype == b"moov":
                    return _parse_moov(raw_bytes[b_start:b_end], len(raw_bytes))
            return None

        p = Path(video_path_or_bytes)
        if not p.is_file():
            return None
        file_size = p.stat().st_size
        with p.open("rb") as fh:
            pos = 0
            while pos + 8 <= file_size:
                fh.seek(pos)
                hdr_bytes = fh.read(16)
                if len(hdr_bytes) < 8:
                    break
                size, btype = struct.unpack(">I4s", hdr_bytes[:8])
                hdr = 8
                if size == 1:
                    if len(hdr_bytes) < 16:
                        break
                    size = struct.unpack(">Q", hdr_bytes[8:16])[0]
                    hdr = 16
                elif size == 0:
                    size = file_size - pos
                if size < hdr or pos + size > file_size:
                    break
                if btype == b"moov":
                    body_len = size - hdr
                    if body_len > 64 * 1024 * 1024:
                        return None
                    fh.seek(pos + hdr)
                    return _parse_moov(fh.read(body_len), file_size)
                pos += size
    except OSError:
        return None
    return None


def _normalize_local_media_path(video_path: str | Any, *, resolve_fs: bool = True) -> str:
    from pathlib import Path

    raw = str(Path(video_path).resolve()) if resolve_fs else str(video_path)
    if raw.upper().startswith("\\\\?\\UNC\\"):
        unc_tail = raw[8:]
        if len(unc_tail) + 2 < 259:
            return "\\\\" + unc_tail
        return raw
    if raw.startswith("\\\\?\\") and len(raw) - 4 < 259:
        return raw[4:]
    return raw


def resolve_ffprobe_binary() -> str | None:
    """Locate `ffprobe` from `FFPROBE_PATH`/`FFPROBE_BIN`, sibling of `resolve_ffmpeg_binary()`, or `PATH`."""
    import os
    from pathlib import Path
    import shutil

    for var_name in ("FFPROBE_PATH", "FFPROBE_BIN"):
        env_path = os.environ.get(var_name, "").strip()
        if env_path and Path(env_path).is_file():
            return str(Path(env_path))
    ffmpeg_p = resolve_ffmpeg_binary()
    if ffmpeg_p is not None:
        parent = Path(ffmpeg_p).parent
        for cand_name in ("ffprobe.exe", "ffprobe"):
            cand = parent / cand_name
            if cand.is_file():
                return str(cand)
    return shutil.which("ffprobe")


def probe_video_metadata(video_path_or_bytes: str | Any) -> dict[str, Any]:
    """Return video dimensions, durations, stream bitrates, codecs, and HDR flag, combining pure-Python
    ISO-BMFF box parsing (`moov/trak/mdia/stbl`) with optional `ffprobe` enrichment."""
    from pathlib import Path
    import subprocess

    default_meta: dict[str, Any] = {"width": 720, "height": 1280, "duration_ms": 7000}
    mp4_meta = parse_mp4_box_metadata(video_path_or_bytes)
    base_meta: dict[str, Any] = dict(mp4_meta) if mp4_meta else dict(default_meta)
    if isinstance(video_path_or_bytes, (bytes, bytearray, memoryview)):
        return base_meta
    p_str = _normalize_local_media_path(video_path_or_bytes)
    if not Path(p_str).is_file():
        return base_meta
    ffprobe_bin = resolve_ffprobe_binary()
    if not ffprobe_bin:
        return base_meta
    try:
        proc = subprocess.run(
            [
                ffprobe_bin,
                "-v",
                "error",
                "-show_entries",
                "stream=codec_type,codec_name,width,height,bit_rate,duration,avg_frame_rate,color_transfer,color_primaries:format=duration,bit_rate",
                "-of",
                "json",
                "-i",
                p_str,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6.0,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return base_meta
        info = json.loads(proc.stdout)
        streams = info.get("streams") or []
        v_stream = next((s for s in streams if isinstance(s, dict) and s.get("codec_type") == "video"), {})
        if not v_stream:
            return base_meta
        a_stream = next((s for s in streams if isinstance(s, dict) and s.get("codec_type") == "audio"), {})
        fmt = info.get("format") if isinstance(info.get("format"), dict) else {}
        out: dict[str, Any] = dict(base_meta)
        if not mp4_meta:
            out["width"] = int(v_stream.get("width") or 0) or default_meta["width"]
            out["height"] = int(v_stream.get("height") or 0) or default_meta["height"]
            raw_dur = v_stream.get("duration") or fmt.get("duration") or 0
            dur_sec = float(raw_dur) if raw_dur else 7.0
            out["duration_ms"] = max(1000, int(round(dur_sec * 1000.0))) if dur_sec > 0 else default_meta["duration_ms"]
        if not out.get("fps"):
            afr = str(v_stream.get("avg_frame_rate") or "").strip()
            if "/" in afr:
                num_s, _, den_s = afr.partition("/")
                if num_s.isdigit() and den_s.isdigit() and int(den_s) > 0:
                    fps_val = int(round(int(num_s) / int(den_s)))
                    if fps_val > 0:
                        out["fps"] = fps_val
        a_bps = int(a_stream.get("bit_rate") or 0) or int(out.get("audio_bitrate") or 0)
        raw_v_bps = int(v_stream.get("bit_rate") or 0)
        fmt_bps = int(fmt.get("bit_rate") or 0)
        if raw_v_bps > 0:
            out["bitrate"] = raw_v_bps
            out["bitrate_is_stream"] = 1
        elif not out.get("bitrate_is_stream") and fmt_bps > 0:
            out["bitrate"] = max(1, fmt_bps - a_bps) if (a_bps > 0 and fmt_bps > a_bps) else fmt_bps
            out["bitrate_is_stream"] = 1 if a_bps > 0 else 0
        if a_bps > 0:
            out["audio_bitrate"] = a_bps
        raw_a_dur = a_stream.get("duration")
        if raw_a_dur:
            a_dur_sec = float(raw_a_dur)
            if a_dur_sec > 0:
                out["audio_duration_ms"] = max(1, int(round(a_dur_sec * 1000.0)))
        v_codec = str(v_stream.get("codec_name") or "").strip().lower()
        if v_codec:
            out["video_codec"] = v_codec
        if a_stream:
            a_codec = str(a_stream.get("codec_name") or "").strip().lower()
            if a_codec:
                out["audio_codec"] = a_codec
        else:
            out["audio_codec"] = "none"
        ct = str(v_stream.get("color_transfer") or "").lower()
        cp = str(v_stream.get("color_primaries") or "").lower()
        if ct in {"smpte2084", "arib-std-b67"} or "bt2020" in cp:
            out["is_hdr"] = 1
        elif "is_hdr" not in out:
            out["is_hdr"] = 0
        return out
    except Exception:
        return base_meta


@dataclass(slots=True)
class SanitizedVideoResult:
    """Holder for a Zero-Trace sanitized video file path (`video_sanitizer.py:21-35`)."""

    path: Any
    is_temp: bool = False
    command: list[str] = field(default_factory=list)

    def cleanup(self) -> None:
        from pathlib import Path

        if not self.is_temp:
            return
        try:
            Path(self.path).unlink(missing_ok=True)
        except OSError:
            pass

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "is_temp": self.is_temp,
            "command": list(self.command),
        }


def resolve_ffmpeg_binary() -> Any:
    """Locate `ffmpeg` from `FFMPEG_PATH` / `FFMPEG_BIN` environment variable or system `PATH` (`video_sanitizer.py:38-48`)."""
    import os
    from pathlib import Path
    import shutil

    for var_name in ("FFMPEG_PATH", "FFMPEG_BIN"):
        env_path = os.environ.get(var_name, "").strip()
        if env_path and Path(env_path).is_file():
            return Path(env_path)
    found = shutil.which("ffmpeg")
    return Path(found) if found else None


def build_sanitize_command(
    ffmpeg_bin: str | Any,
    input_path: str | Any,
    output_path: str | Any,
    *,
    creation_ts: str | None = None,
    reencode_audio: bool = False,
    unique_dna: bool = False,
    force_transcode: bool = False,
    strip_sei: bool = True,
    android_version: str = "14",
) -> list[str]:
    """Build the Zero-Trace FFmpeg command that strips `Lavf`, CapCut/Premiere edit IDs, chapters,
    and EXIF tags, moves `moov` atom to the front (`+faststart`), injects a fresh UTC `creation_time`,
    normalizes 44.1/48kHz audio before applying +0.3% pitch/tempo micro-shift, and optionally applies
    Level-2 Unique DNA video rendering (`unique_dna=True`) or transcode fallback for non-MP4 inputs."""
    from datetime import datetime, timedelta, timezone

    if not creation_ts:
        jitter_sec = random.randint(60, 7200)
        ts_dt = datetime.now(timezone.utc) - timedelta(seconds=jitter_sec)
        creation_ts = ts_dt.strftime("%Y-%m-%dT%H:%M:%S.000000Z")

    cmd: list[str] = [
        str(ffmpeg_bin),
        "-y",
        "-hide_banner",
        "-loglevel",
        "error",
        "-i",
        str(input_path),
        "-map",
        "0:v:0",
        "-map",
        "0:a?",
        "-sn",
        "-dn",
    ]
    if unique_dna:
        gamma = round(random.uniform(0.99, 1.01), 3)
        contrast = round(random.uniform(0.99, 1.01), 3)
        crf = str(random.choice((20, 21, 22)))
        cmd.extend([
            "-vf",
            f"scale=trunc(iw/2)*2:trunc(ih/2)*2,eq=gamma={gamma}:contrast={contrast}",
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-crf",
            crf,
            "-x264-params",
            "no-info=1",
            "-pix_fmt",
            "yuv420p",
        ])
    elif force_transcode:
        cmd.extend([
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-crf",
            "21",
            "-x264-params",
            "no-info=1",
            "-pix_fmt",
            "yuv420p",
        ])
    else:
        cmd.extend(["-c:v", "copy"])

    if strip_sei and not unique_dna and not force_transcode:
        cmd.extend(["-bsf:v", "filter_units=remove_types=6"])

    if reencode_audio or unique_dna:
        cmd.extend([
            "-c:a",
            "aac",
            "-b:a",
            "128k",
            "-af",
            "aresample=44100,asetrate=44100*1.003,aresample=44100,atempo=0.997009",
        ])
    elif force_transcode:
        cmd.extend(["-c:a", "aac", "-b:a", "128k"])
    else:
        cmd.extend(["-c:a", "copy"])

    cmd.extend([
        "-map_metadata",
        "-1",
        "-map_chapters",
        "-1",
        "-fflags",
        "+bitexact",
        "-flags:v",
        "+bitexact",
        "-flags:a",
        "+bitexact",
        "-movflags",
        "+faststart",
        "-brand",
        "mp42",
        "-metadata",
        f"creation_time={creation_ts}",
        "-metadata",
        f"com.android.version={android_version}",
        "-metadata",
        "encoder=",
        "-metadata:s:v:0",
        "handler_name=VideoHandle",
        "-metadata:s:a:0",
        "handler_name=SoundHandle",
        str(output_path),
    ])
    return cmd


def sanitize_video_for_upload(
    video_path: str | Any,
    *,
    enabled: bool = True,
    reencode_audio: bool = False,
    unique_dna: bool = False,
    timeout_sec: float = 120.0,
    fail_closed: bool = False,
    android_version: str = "14",
) -> SanitizedVideoResult:
    """Remux `video_path` into a fresh temporary `.mp4` with clean container metadata and unique MD5/CRC32
    before uploading to TikTok TOS. Automatically transcodes incompatible containers (`.mkv`/`.webm`) or
    stream-copy failures to H.264/AAC MP4 instead of silently uploading non-MP4 payloads."""
    from pathlib import Path
    import subprocess
    import tempfile

    src = Path(_normalize_local_media_path(video_path))
    if not enabled or not src.is_file():
        return SanitizedVideoResult(path=Path(video_path), is_temp=False)
    ffmpeg_bin = resolve_ffmpeg_binary()
    if ffmpeg_bin is None:
        if fail_closed:
            raise RuntimeError("FFmpeg binary not found for mandatory container sanitization")
        return SanitizedVideoResult(path=src, is_temp=False)
    fd, tmp_name = tempfile.mkstemp(prefix="tt_clean_", suffix=".mp4")
    import os

    os.close(fd)
    tmp_path = Path(tmp_name)
    probed_meta = probe_video_metadata(src)
    raw_v_codec = str(probed_meta.get("video_codec") or "").strip().lower()
    raw_a_codec = str(probed_meta.get("audio_codec") or "").strip().lower()
    is_h264_in = raw_v_codec in {"h264", "avc", "avc1"}
    is_hevc_in = raw_v_codec in {"hevc", "h265", "hvc1", "hev1"}
    needs_transcode = (
        src.suffix.lower() in {".mkv", ".webm", ".avi", ".flv"}
        or (bool(raw_v_codec) and not is_h264_in and not is_hevc_in)
    )
    eff_reencode_audio = bool(
        reencode_audio
        or (bool(raw_a_codec) and raw_a_codec not in {"aac", "mp4a", "none", "silent"})
    )
    eff_strip_sei = bool(not needs_transcode and not unique_dna and (is_h264_in or not raw_v_codec))
    cmd = build_sanitize_command(
        ffmpeg_bin,
        src,
        tmp_path,
        reencode_audio=eff_reencode_audio,
        unique_dna=unique_dna,
        force_transcode=needs_transcode,
        strip_sei=eff_strip_sei,
        android_version=android_version,
    )
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        if proc.returncode == 0 and tmp_path.exists() and tmp_path.stat().st_size >= 1024:
            return SanitizedVideoResult(path=tmp_path, is_temp=True, command=cmd)
        if not needs_transcode and not unique_dna:
            retry_cmd = build_sanitize_command(
                ffmpeg_bin,
                src,
                tmp_path,
                reencode_audio=reencode_audio,
                unique_dna=False,
                force_transcode=True,
                strip_sei=False,
                android_version=android_version,
            )
            retry_proc = subprocess.run(
                retry_cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(timeout_sec, 180.0),
                check=False,
            )
            if retry_proc.returncode == 0 and tmp_path.exists() and tmp_path.stat().st_size >= 1024:
                return SanitizedVideoResult(path=tmp_path, is_temp=True, command=retry_cmd)
            cmd = retry_cmd
            proc = retry_proc
        tmp_path.unlink(missing_ok=True)
        if fail_closed:
            err_tail = (proc.stderr or "").strip()[-240:] or f"returncode={proc.returncode}"
            raise RuntimeError(f"FFmpeg video sanitization failed ({err_tail})")
        return SanitizedVideoResult(path=src, is_temp=False, command=cmd)
    except Exception as exc:
        tmp_path.unlink(missing_ok=True)
        if fail_closed:
            raise RuntimeError(f"FFmpeg video sanitization error: {exc}") from exc
        return SanitizedVideoResult(path=src, is_temp=False, command=cmd)


def extract_video_poster_bytes(
    video_path: str | Any,
    *,
    seek_sec: float = 0.5,
    timeout_sec: float = 8.0,
) -> bytes:
    """Extract a single JPEG poster frame via `ffmpeg` (`v3_hybrid_uploader.py:221-249`)."""
    from pathlib import Path
    import subprocess

    src_str = _normalize_local_media_path(video_path)
    ffmpeg_bin = resolve_ffmpeg_binary()
    if ffmpeg_bin is None or not Path(src_str).is_file():
        return b""
    for ss in (f"{max(0.0, float(seek_sec)):.2f}", "0.00"):
        try:
            proc = subprocess.run(
                [
                    str(ffmpeg_bin),
                    "-nostdin",
                    "-v",
                    "error",
                    "-ss",
                    ss,
                    "-i",
                    src_str,
                    "-frames:v",
                    "1",
                    "-q:v",
                    "3",
                    "-f",
                    "image2pipe",
                    "-vcodec",
                    "mjpeg",
                    "pipe:1",
                ],
                capture_output=True,
                timeout=timeout_sec,
                check=False,
            )
            if proc.returncode == 0 and len(proc.stdout) >= 256 and proc.stdout[:2] == b"\xff\xd8":
                return proc.stdout
        except Exception:
            continue
    return b""


@dataclass(frozen=True, slots=True)
class CompleteVideoUploadResult:
    """Result of executing Stages 1-4 (STS2 Auth -> VOD `ApplyUploadInner` -> TOS Slice Transfer -> VOD `CommitUploadInner`)."""

    success: bool
    video_id: str
    upload_host: str = ""
    tos_key: str = ""
    slice_count: int = 0
    total_bytes: int = 0
    video_cover_uri: str = ""
    video_meta: dict[str, Any] = field(default_factory=dict)
    status_code: int = 0
    error_message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class VideoUploadTask:
    """Complete input specification for an end-to-end 5-Stage TikTok Video Upload & Feed Publication job.
    Supports both modern `TikTokSDK` arguments and legacy `D:\\TictokUpload411` (`phone_api_uploader.py` / `tiktok-upload`) fields."""

    video_path: str | Any = ""
    caption: str = ""
    tags: list[str] = field(default_factory=list)
    privacy: VideoPrivacy = VideoPrivacy.PUBLIC
    allow_comment: bool = True
    allow_duet: bool = True
    allow_stitch: bool = True
    allow_react: bool = True
    cover_tsp: float = 0.0
    music_id: str = ""
    schedule_time: int = 0
    sanitize_container: bool = False
    reencode_audio: bool = False
    unique_dna: bool = False
    post_commit_dwell_range: tuple[float, float] = (2.5, 5.0)
    post_publish_dwell_range: tuple[float, float] = (0.8, 1.8)
    use_batch_finish: bool = True
    emit_post_publish_stage6: bool = True
    use_studio_web_publish: bool = False
    run_content_precheck: bool = False
    emit_applog_precondition: bool = True
    upload_binary_only: bool = False
    slice_size: int = 0
    video_bytes: bytes = b""
    creation_id: str = ""
    aigc_label_type: int = 0
    anchors: list[dict[str, Any]] = field(default_factory=list)
    # Legacy compatibility fields (`D:\TictokUpload411` & `androiky-cli tiktok-upload`)
    account_id: str = ""
    api_key: str = ""
    chunk_size_bytes: int = 0
    dry_run: bool = False
    preflight_check: bool = False
    transport_preference: str = "auto"
    proxy_url: str | None = None
    upload_poster: bool = True
    android_version: str = ""

    @property
    def full_caption(self) -> str:
        return compose_full_caption(self.caption, self.tags)


@dataclass(frozen=True, slots=True)
class VideoUploadProgress:
    """Real-time progress snapshot emitted at each stage of the 5-stage video upload pipeline."""

    stage_index: int
    stage_name: str
    percent_complete: float
    bytes_uploaded: int
    total_bytes: int
    video_id: str = ""
    message: str = ""

    @property
    def percent(self) -> float:
        """Legacy alias for `percent_complete` (`phone_api_uploader.py:163`)."""
        return self.percent_complete

    @property
    def stage(self) -> str:
        """Legacy alias for `stage_name` (`tiktok_account_cli_handler.py:386`)."""
        return self.stage_name

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["percent"] = self.percent_complete
        out["stage"] = self.stage_name
        return out


@dataclass(frozen=True, slots=True)
class VideoUploadResult:
    """Comprehensive outcome of the 5-Stage TikTok Video Upload & Feed Publication Orchestrator."""

    success: bool
    video_id: str = ""
    aweme_id: str = ""
    share_url: str = ""
    creation_id: str = ""
    upload_host: str = ""
    tos_key: str = ""
    video_cover_uri: str = ""
    content_check_id: str = ""
    slice_count: int = 0
    total_bytes: int = 0
    video_width: int = 720
    video_height: int = 1280
    video_duration_ms: int = 7000
    is_scheduled: bool = False
    is_ambiguous: bool = False
    cookie_elevated: bool = False
    stages_completed: list[str] = field(default_factory=list)
    error_message: str = ""
    error_code: int = 0
    captcha_required: bool = False
    rate_limited: bool = False
    session_expired: bool = False
    in_reviewing: bool = False
    moderation_telemetry: dict[str, Any] = field(default_factory=dict)
    duration_sec: float = 0.0
    raw_publish_response: dict[str, Any] = field(default_factory=dict)

    @property
    def error(self) -> str:
        """Legacy alias for `error_message` (`phone_api_uploader.py:174`)."""
        return self.error_message

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["error"] = self.error_message
        return out


class TikTokVideoUploadOrchestrator:
    """Unified 5-Stage TikTok Video Upload & Feed Publication Orchestrator (`libbdvideouploader.so`
    + `AWSV4Auth.java` + `classes10.dex` `/aweme/v1/create/aweme/` + Studio Web `/tiktok/web/project/post/v1/`).

    Stages:
    0. `sanitize_and_probe`: Optional Zero-Trace FFmpeg container remuxing (`sanitize_video_for_upload`),
       pure-Python MP4 box dimension/duration probe (`probe_video_metadata`), and 4-event BDTracker
       AppLog editing precondition (`enter_video_edit_page` -> `video_edit` -> `video_cover_select`
       -> `video_publish_click`).
    1. `request_upload_auth`: Fetch STS2 credentials via Mobile `POST /aweme/v1/upload/authkey/`
       (`video_config.authorization2`) with automatic fallback to Studio Web `GET /api/v1/video/upload/auth/`
       (`video_token_v5` where ByteDance spells the secret key `secret_acess_key`).
    2. `apply_vod_upload_inner`: Sign and execute `GET /top/v1?Action=ApplyUploadInner` (AWSv4,
       `service="vod"`) on the regional VOD host (e.g. `api16-core-no1a.tiktokv.eu`), minting a live `Vid`,
       `UploadHost` (e.g. `tos-no1a16-up.tiktokcdn-eu.com`), `StoreUri`, `Auth` (`SpaceKey/musical.ly/0/:version:v2:...`),
       and `SessionKey`.
    3. `transfer_tos_slices`: Slice binary payload into 512 KiB chunks with IEEE 802.3 CRC32 checksums and
       upload to `https://{UploadHost}/upload/v1/{StoreUri}` (direct single-slice POST or multipart
       `phase=init` -> `phase=transfer` -> `phase=finish`) with `Cookie: ""` and size-scaled timeouts.
    4. `commit_vod_upload`: Sign and execute `POST /top/v1?Action=CommitUploadInner` (AWSv4,
       `service="vod"`), finalizing the VOD asset and retrieving `VideoMeta` (`Uri`, `Width`, `Height`, `Size`).
       (When `task.upload_binary_only=True`, stops here with the live minted `video_id` without posting to feed.)
    5. `publish_to_feed`: Publish the committed `video_id` via Mobile `POST /aweme/v1/create/aweme/`
       (or Studio Web `POST /tiktok/web/project/post/v1/`) with parsed `text_extra` hashtag/mention spans,
       verifying a confirmed 15-20 digit decimal `aweme_id` and setting `is_ambiguous=True` if the server
       returns an unconfirmed response after binary upload succeeded.
    """

    def __init__(
        self,
        sdk: TikTokSDK | None = None,
        *,
        transport: Any = None,
        session_store: Any = None,
        device_manager: Any = None,
    ) -> None:
        if sdk is None:
            from .sdk import TikTokSDK as _SDK

            sdk = _SDK.from_store(auto_register=False)
        self.sdk = sdk
        self._legacy_transport = transport
        self._legacy_session_store = session_store
        self._legacy_device_manager = device_manager

    @staticmethod
    def _load_task_video_bytes_and_meta(
        task: VideoUploadTask,
        *,
        allow_sanitize: bool = True,
        fail_closed: bool | None = None,
    ) -> tuple[bytes, dict[str, int], SanitizedVideoResult | None]:
        from pathlib import Path

        if task.video_bytes:
            meta = probe_video_metadata(task.video_bytes)
            return task.video_bytes, meta, None
        if task.video_path:
            src_path = Path(task.video_path)
            if src_path.is_file():
                eff_fail_closed = (allow_sanitize and task.sanitize_container) if fail_closed is None else fail_closed
                eff_android_ver = (task.android_version or "").strip() or "14"
                sanitized = (
                    sanitize_video_for_upload(
                        src_path,
                        enabled=task.sanitize_container,
                        reencode_audio=task.reencode_audio,
                        unique_dna=task.unique_dna,
                        fail_closed=eff_fail_closed,
                        android_version=eff_android_ver,
                    )
                    if allow_sanitize and (task.sanitize_container or task.unique_dna)
                    else SanitizedVideoResult(path=src_path, is_temp=False)
                )
                active_path = Path(sanitized.path)
                raw = active_path.read_bytes()
                meta = probe_video_metadata(active_path)
                return raw, meta, sanitized
        return MIN_MP4_HEADER_BYTES, {"width": 720, "height": 1280, "duration_ms": 7000}, None

    def build_extended_publish_spec(
        self,
        task: VideoUploadTask,
        *,
        video_id: str,
        video_cover_uri: str = "",
        video_meta: dict[str, int] | None = None,
        creation_id: str = "",
        upload_dur_sec: float = 0.0,
    ) -> ExtendedPublishVideoSpec:
        """Build a 28-field `ExtendedPublishVideoSpec` from a `VideoUploadTask` and probed MP4 box dimensions."""
        meta = video_meta or {"width": 720, "height": 1280, "duration_ms": 7000}
        full_text = TikTokVideoUploadEngine._sanitize_unicode_text(task.full_caption)
        spans = self.sdk.advanced_video_manager.parse_caption_text_extra(full_text)
        has_hashtag = 1 if any(s.get("type") == 1 for s in spans) else 0
        raw_v_codec = str(meta.get("video_codec") or "").strip().lower()
        is_hevc_stream = any(k in raw_v_codec for k in ("hevc", "265", "hvc1", "hev1"))
        hw_codec = VideoPublishHardwareCodecEnricher.select_hardware_video_codec(
            self.sdk.profile,
            is_hevc=is_hevc_stream,
        )
        raw_a_codec = str(meta.get("audio_codec") or "").strip().lower()
        if raw_a_codec in {"none", "silent"}:
            hw_audio_codec = "none"
        elif not raw_a_codec or "aac" in raw_a_codec or "mp4a" in raw_a_codec:
            hw_audio_codec = "c2.android.aac.encoder"
        elif raw_a_codec.startswith("c2.") or raw_a_codec.startswith("omx."):
            hw_audio_codec = raw_a_codec
        else:
            hw_audio_codec = f"c2.android.{raw_a_codec}.encoder"
        safe_cover_uri = str(video_cover_uri or "").strip()
        if safe_cover_uri and re.search(r"-(?:v|ve|vod)-", safe_cover_uri.split("/")[0]):
            safe_cover_uri = ""
        probed_bitrate = int(meta.get("bitrate") or 0)
        probed_fps = int(round(float(meta.get("fps") or 0)))
        from_gid = str(getattr(self.sdk, "_last_seen_aweme_id", "") or "").strip()
        return ExtendedPublishVideoSpec(
            video_id=video_id,
            caption=full_text,
            video_cover_uri=safe_cover_uri,
            cover_tsp=task.cover_tsp,
            privacy=task.privacy,
            allow_comment=task.allow_comment,
            allow_duet=task.allow_duet,
            allow_stitch=task.allow_stitch,
            allow_react=task.allow_react,
            shoot_way="upload",
            creation_id=creation_id or task.creation_id or str(uuid.uuid4()),
            from_group_id=from_gid,
            music_id=task.music_id,
            is_original_sound=not bool(task.music_id),
            aigc_label_type=task.aigc_label_type,
            source_type="1",
            anchors=list(task.anchors),
            video_width=int(meta.get("width") or 720),
            video_height=int(meta.get("height") or 1280),
            video_bitrate=probed_bitrate if probed_bitrate > 0 else 4500000,
            video_fps=probed_fps if probed_fps > 0 else 30,
            video_duration_ms=int(meta.get("duration_ms") or 7000),
            video_codec=hw_codec,
            audio_codec=hw_audio_codec,
            audio_bitrate=int(meta.get("audio_bitrate") or 0),
            is_hdr=bool(meta.get("is_hdr", False)),
            audio_duration_ms=int(meta.get("audio_duration_ms") or 0),
            video_edit_list_count=int(meta["video_edit_list_count"]) if "video_edit_list_count" in meta else 1,
            audio_edit_list_count=int(meta["audio_edit_list_count"]) if "audio_edit_list_count" in meta else 1,
            bitrate_is_stream=bool(meta.get("bitrate_is_stream", False)),
            is_hash_tag=has_hashtag,
            post_mode="1" if task.schedule_time > 0 else "0",
            upload_dur_sec=upload_dur_sec,
            selected_asr_lang=str(getattr(self.sdk.profile, "app_language", "") or "en"),
        )

    def build_studio_web_post_payload(
        self,
        task: VideoUploadTask,
        *,
        video_id: str,
        creation_id: str = "",
        poster_uri: str = "",
        content_check_id: str = "",
        video_meta: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        """Construct the TikTok Studio Web `POST /tiktok/web/project/post/v1/` JSON payload
        matching `v3_engine_js.py:947-1004`."""
        meta = video_meta or {"width": 720, "height": 1280, "duration_ms": 7000}
        cid = creation_id or task.creation_id or str(uuid.uuid4())
        full_text = TikTokVideoUploadEngine._sanitize_unicode_text(task.full_caption)
        text_extra = self.sdk.advanced_video_manager.parse_caption_text_extra(full_text)
        vis = int(task.privacy)
        is_self_only = vis == int(VideoPrivacy.PRIVATE)
        duet_val = 1 if (task.allow_duet and not is_self_only) else None
        stitch_val = 1 if (task.allow_stitch and not is_self_only) else None
        duration_ms = int(meta.get("duration_ms") or 7000)

        feature_info: dict[str, Any] = {
            "text": full_text,
            "text_extra": text_extra,
            "markup_text": full_text,
            "music_info": {"origin_volume": "100"},
            "poster_delay": 0,
            "cloud_edit_video_height": int(meta.get("height") or 1280),
            "cloud_edit_video_width": int(meta.get("width") or 720),
            "cloud_edit_is_use_video_canvas": False,
            "has_original_audio": 1,
            "is_upload_audio_track": False,
            "video_track_time_range_list": [
                {
                    "start_time_in_ms": 0,
                    "end_time_in_ms": duration_ms,
                }
            ],
            "mature_theme_type": 0,
        }
        if poster_uri and not re.search(r"-(?:v|ve|vod)-", str(poster_uri).split("/")[0]):
            feature_info["poster_uri"] = poster_uri
        if task.aigc_label_type:
            feature_info["aigc_type"] = int(task.aigc_label_type)

        payload: dict[str, Any] = {
            "post_common_info": {
                "creation_id": cid,
                "enter_post_page_from": 8,
                "post_type": 3,
            },
            "feature_common_info_list": [
                {
                    "geofencing_regions": [],
                    "playlist_name": "",
                    "playlist_id": "",
                    "tcm_params": '{"commerce_toggle_info":{}}',
                    "sound_exemption": 0,
                    "anchors": list(task.anchors),
                    "vedit_common_info": {
                        "draft": "",
                        "video_id": video_id,
                    },
                    "privacy_setting_info": {
                        "visibility_type": vis,
                        "allow_duet": duet_val,
                        "allow_stitch": stitch_val,
                        "allow_comment": 1 if task.allow_comment else 0,
                        "allow_content_reuse": 1,
                        "allow_ai_remix": 2,
                    },
                    "content_check_id": content_check_id,
                }
            ],
            "single_post_req_list": [
                {
                    "batch_index": 0,
                    "video_id": video_id,
                    "is_long_video": 1 if duration_ms > 60000 else 0,
                    "single_post_feature_info": feature_info,
                }
            ],
        }
        if task.schedule_time > 0:
            payload["feature_common_info_list"][0]["schedule_time"] = int(task.schedule_time)
        return payload

    def prepare_upload_execution_plan(
        self,
        task: VideoUploadTask,
        *,
        auth_response: dict[str, Any] | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare deterministic wire requests for all 5 stages of the Video Upload Pipeline
        without dispatching live network traffic."""
        video_bytes, meta, sanitized = self._load_task_video_bytes_and_meta(task, allow_sanitize=False)
        if sanitized is not None:
            sanitized.cleanup()
        creation_id = task.creation_id or str(uuid.uuid4())
        sts2_auth = self.sdk.video_uploader.parse_authkey_response(auth_response or {})
        spec = self.build_extended_publish_spec(
            task,
            video_id=sts2_auth.tos_key,
            video_meta=meta,
            creation_id=creation_id,
        )
        base_bundle = self.sdk.prepare_video_upload_pipeline(
            video_bytes,
            spec,
            auth_response=auth_response,
            ts=ts,
        )
        text_extra = self.sdk.advanced_video_manager.parse_caption_text_extra(spec.caption)
        create_form = self.sdk.video_uploader.build_create_aweme_form_payload(spec)
        create_form["creation_id"] = creation_id
        create_form["text_extra"] = json.dumps(text_extra, separators=(",", ":"))
        if task.schedule_time > 0:
            create_form["schedule_time"] = str(int(task.schedule_time))
            create_form["post_mode"] = "1"
        base_bundle["phase5_create_aweme_request"] = self.sdk.prepare_catalog_request(
            "create_aweme",
            payload=create_form,
            ts=ts,
        )
        from .remote_mobile_signer import is_remote_sign_only

        if task.use_studio_web_publish or not is_remote_sign_only():
            studio_post_body = self.build_studio_web_post_payload(
                task,
                video_id=sts2_auth.tos_key,
                creation_id=creation_id,
                video_meta=meta,
            )
            base_bundle["phase5_studio_web_post_request"] = self.sdk.prepare_catalog_request(
                "studio_web_project_post_v1",
                params={"app_name": "tiktok_web", "channel": "tiktok_web", "device_platform": "web", "aid": "1988"},
                payload=studio_post_body,
                ts=ts,
            )
        base_bundle["probed_video_metadata"] = meta
        base_bundle["full_caption"] = spec.caption
        base_bundle["text_extra"] = text_extra
        base_bundle["upload_timeout_sec"] = upload_timeout_for(len(video_bytes))
        base_bundle["prepare_budget_sec"] = prepare_budget_sec(len(video_bytes))
        return base_bundle

    @staticmethod
    def _emit_progress(
        callback: Callable[[VideoUploadProgress], None] | None,
        *,
        stage_index: int,
        stage_name: str,
        percent: float,
        bytes_uploaded: int,
        total_bytes: int,
        video_id: str = "",
        message: str = "",
    ) -> None:
        if callback is not None:
            callback(
                VideoUploadProgress(
                    stage_index=stage_index,
                    stage_name=stage_name,
                    percent_complete=round(float(percent), 2),
                    bytes_uploaded=int(bytes_uploaded),
                    total_bytes=int(total_bytes),
                    video_id=video_id,
                    message=message,
                )
            )

    @staticmethod
    def _classify_error_flags(
        status_http: int,
        payload_json: dict[str, Any] | None,
        msg: str = "",
    ) -> tuple[int, bool, bool, bool]:
        data = payload_json if isinstance(payload_json, dict) else {}
        inner = data.get("data") if isinstance(data.get("data"), dict) else {}
        raw_code = data.get("status_code")
        if raw_code is None:
            raw_code = data.get("error_code")
        if raw_code is None:
            raw_code = inner.get("error_code")
        try:
            code = int(raw_code) if raw_code is not None else 0
        except (TypeError, ValueError):
            code = 0
        low = f"{msg} {data.get('status_msg', '')} {data.get('message', '')}".lower()
        captcha = (
            code in (1101, 1102, 1103, 1104, 1105, 1106, 1107, 10000, 10001)
            or bool(data.get("verify_center_decision_conf"))
            or bool(data.get("verify_event"))
            or bool(inner.get("verify_center_decision_conf"))
            or bool(inner.get("verify_event"))
            or "captcha" in low
            or "bdturing" in low
            or "verify_center" in low
            or ("verify" in low and "human" in low)
        )
        rate_limited = (
            status_http == 429
            or code in (2149, 2154, 2155, 2485, 3002043, 3002057)
            or "too frequently" in low
            or "too fast" in low
            or "rate limit" in low
        )
        session_expired = (
            status_http == 401
            or code in (8, 9, 2483, 2484)
            or "login expired" in low
            or "not logged in" in low
            or "session expired" in low
        )
        return code, captcha, rate_limited, session_expired

    def _mobile_vod_headers(
        self,
        headers: dict[str, str],
        *,
        file_type: str = "",
        space_name: str = "",
        is_tos_upload: bool = False,
        is_web_space: bool = False,
    ) -> dict[str, str]:
        merged = dict(headers)
        if is_web_space:
            if not any(k.lower() == "user-agent" for k in merged):
                ua = str(getattr(self.sdk.client, "user_agent", "") or "").strip()
                if ua:
                    merged["User-Agent"] = ua
            return merged
        if not any(k.lower() == "user-agent" for k in merged):
            merged["User-Agent"] = f"BDFileUpload({int(time.time() * 1000)})"
        if file_type:
            merged.setdefault("X-TT-Vod-File-Type", file_type)
        if space_name:
            merged.setdefault("X-TT-Vod-Space-Name", space_name)
        merged.setdefault("x-tt-dataflow-id", "671089927")
        merged.setdefault("x-tt-request-tag", "s=-1;p=0")
        merged.setdefault("rpc-persist-pyxis-policy-v-tnc", "1")
        if is_tos_upload:
            if file_type == "video":
                merged.setdefault("X-TT-Vod-Business-TAG", "publish_video")
            merged.setdefault("Accept-Encoding", "identity")
            merged.setdefault("x-tt-pba-enable", "1")
            merged.setdefault("x-tt-pba-encode", "4020")
            merged.setdefault("x-tt-trace-id", f"00-{uuid.uuid4().hex}-{uuid.uuid4().hex[:16]}-01")
        return merged

    def _sign_tos_gorgon_headers(
        self,
        urls: list[str],
        *,
        is_web_space: bool,
    ) -> list[dict[str, str]]:
        if is_web_space or not urls:
            return [{} for _ in urls]
        did = str(getattr(self.sdk, "device_id", "") or "")
        iid = str(getattr(self.sdk, "install_id", "") or "")
        aid = int(getattr(self.sdk.client, "aid", 1233) or 1233)
        now_ts = int(time.time())
        dev_prof = self.sdk.profile.to_unidbg_device_profile(device_id=did, install_id=iid) if hasattr(self.sdk.profile, "to_unidbg_device_profile") else None

        def _pick_gorgon(raw_hdrs: dict[str, str]) -> dict[str, str]:
            out: dict[str, str] = {}
            xg = str(raw_hdrs.get("x-gorgon") or raw_hdrs.get("X-Gorgon") or "").strip()
            xk = str(raw_hdrs.get("x-khronos") or raw_hdrs.get("X-Khronos") or "").strip()
            if xg:
                out["X-Gorgon"] = xg
            if xk:
                out["X-Khronos"] = xk
            return out

        try:
            if len(urls) > 1 and is_cloud_mobile_signing_enabled():
                batch_items: list[dict[str, Any]] = []
                for idx, u in enumerate(urls):
                    from urllib.parse import urlparse as _urlparse

                    batch_items.append(
                        {
                            "mode": "fast",
                            "url": u,
                            "params": _urlparse(u).query,
                            "cookie": "",
                            "device_id": did,
                            "iid": iid,
                            "data": "",
                            "aid": aid,
                            "timestamp": now_ts + (idx // 20),
                            **({"device_profile": dev_prof} if dev_prof is not None else {}),
                        }
                    )
                signed_list = REMOTE_MOBILE_SIGNER.sign_batch(batch_items, timeout=15.0)
                return [_pick_gorgon(item) for item in signed_list]
            out_list: list[dict[str, str]] = []
            for u in urls:
                sig = sign_request(
                    u,
                    cookies="",
                    device_id=did,
                    iid=iid,
                    aid=aid,
                    khronos=now_ts,
                    use_unidbg=False,
                    fallback_python=bool(getattr(self.sdk, "fallback_python", True)),
                    device_profile=dev_prof,
                )
                out_list.append(_pick_gorgon(sig))
            return out_list
        except Exception as exc:
            import logging as _logging

            _logging.getLogger(__name__).warning("TOS fast-sign warning (non-fatal): %s", redact_lease_tokens(str(exc)))
            return [{} for _ in urls]

    def _dispatch_raw_request(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes = b"",
        timeout_sec: float = 30.0,
    ) -> ApiResponse:
        return self.sdk.client.transport.execute_prepared(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "body": body,
            },
            timeout=timeout_sec,
        )

    def _resolve_android_version(self) -> str:
        raw_os = str(getattr(self.sdk.profile, "os_version", "") or "").strip()
        m = re.match(r"^(\d+)", raw_os)
        return m.group(1) if m else "14"

    def _dispatch_tos_with_retry(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes = b"",
        timeout_sec: float = 30.0,
        max_attempts: int | None = None,
    ) -> ApiResponse:
        eff_attempts = max(1, int(max_attempts if max_attempts is not None else getattr(self, "_active_tos_max_attempts", 3)))
        resp: ApiResponse | None = None
        last_exc: Exception | None = None
        for attempt in range(eff_attempts):
            try:
                resp = self._dispatch_raw_request(
                    method=method,
                    url=url,
                    headers=headers,
                    body=body,
                    timeout_sec=timeout_sec,
                )
                if resp.status_code not in (408, 429, 500, 502, 503, 504):
                    return resp
            except Exception as exc:
                last_exc = exc
                if attempt == eff_attempts - 1:
                    raise
            if attempt < eff_attempts - 1:
                time.sleep((0.6 * (2 ** attempt)) + random.uniform(0.1, 0.45))
        if resp is None:
            raise RuntimeError(f"TOS request failed for {url}: {last_exc}")
        return resp

    def upload_poster_image_to_vod(
        self,
        sts2_auth: Any,
        poster_bytes: bytes,
        *,
        vod_host: str = "",
    ) -> str:
        """Upload a JPEG poster frame (`FileType=image`, `Scene=poster`) to ByteDance VOD/TOS
        (`tos-*-p-0037-*/...`) matching `v3_engine_js.py:695-754` (`upTop`)."""
        from datetime import datetime, timezone

        if not poster_bytes or not getattr(sts2_auth, "access_key_id", ""):
            return ""
        eff_vod_host = (vod_host or "").strip() or sts2_auth.upload_hosts[0]
        is_web_space = str(getattr(sts2_auth, "space_name", "") or "").strip().lower() == "tiktok"
        now_iso = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        apply_req = self.sdk.video_uploader.build_vod_top_v1_request(
            method="GET",
            action="ApplyUploadInner",
            auth=sts2_auth,
            extra_params={
                "FileType": "image",
                "IsInner": "1",
                "FileSize": str(len(poster_bytes)),
                "Scene": "poster",
                "SpaceName": sts2_auth.space_name,
                "s": uuid.uuid4().hex[:11],
                "device_platform": "web" if is_web_space else "android",
                "business_tag": "tiktok_video_cover_web" if is_web_space else "tiktok_video_cover",
            },
            host=eff_vod_host,
            date_iso=now_iso,
        )
        apply_hdrs = self._mobile_vod_headers(
            {**dict(apply_req["headers"]), "Cookie": ""},
            file_type="image",
            space_name=sts2_auth.space_name,
            is_web_space=is_web_space,
        )
        apply_resp = self._dispatch_raw_request(
            method="GET",
            url=apply_req["url"],
            headers=apply_hdrs,
            timeout_sec=30.0,
        )
        info = self.sdk.video_uploader.parse_apply_upload_inner_response(
            apply_resp.json_data if isinstance(apply_resp.json_data, dict) else {}
        )
        if not info["upload_host"] or not info["store_uri"] or not info["session_key"]:
            return ""
        crc_hex = self.sdk.video_uploader.calculate_slice_crc32(poster_bytes)
        tos_url = f"https://{info['upload_host']}/upload/v1/{info['store_uri']}"
        poster_sig = self._sign_tos_gorgon_headers([tos_url], is_web_space=is_web_space)[0]
        tos_resp = self._dispatch_tos_with_retry(
            method="POST",
            url=tos_url,
            headers=self._mobile_vod_headers(
                {
                    "Host": info["upload_host"],
                    "Authorization": info["auth"],
                    "Content-Type": "application/octet-stream",
                    "X-Upload-Content-CRC32": crc_hex,
                    "Cookie": "",
                    **poster_sig,
                },
                file_type="image",
                space_name=sts2_auth.space_name,
                is_tos_upload=True,
                is_web_space=is_web_space,
            ),
            body=poster_bytes,
            timeout_sec=upload_timeout_for(len(poster_bytes)),
        )
        tos_json = tos_resp.json_data if isinstance(tos_resp.json_data, dict) else {}
        tos_code = tos_json.get("code")
        if tos_resp.status_code not in (200, 201, 204, 206) or (
            tos_code is not None and int(tos_code) != 2000
        ):
            return ""
        commit_body = json.dumps({"SessionKey": info["session_key"], "Functions": []}, separators=(",", ":")).encode(
            "utf-8"
        )
        commit_req = self.sdk.video_uploader.build_vod_top_v1_request(
            method="POST",
            action="CommitUploadInner",
            auth=sts2_auth,
            extra_params={"SpaceName": sts2_auth.space_name},
            body=commit_body,
            host=eff_vod_host,
            date_iso=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
        )
        commit_hdrs = self._mobile_vod_headers(
            {**dict(commit_req["headers"]), "Cookie": ""},
            file_type="image",
            space_name=sts2_auth.space_name,
            is_web_space=is_web_space,
        )
        commit_resp = self._dispatch_raw_request(
            method="POST",
            url=commit_req["url"],
            headers=commit_hdrs,
            body=commit_body,
            timeout_sec=30.0,
        )
        c_json = commit_resp.json_data if isinstance(commit_resp.json_data, dict) else {}
        c_err = (
            (c_json.get("ResponseMetadata") or {}).get("Error")
            if isinstance(c_json.get("ResponseMetadata"), dict)
            else None
        )
        if commit_resp.status_code != 200 or (isinstance(c_err, dict) and (c_err.get("Code") or c_err.get("CodeN"))):
            return ""
        results = (c_json.get("Result") or {}).get("Results") if isinstance(c_json.get("Result"), dict) else []
        res0 = results[0] if (isinstance(results, list) and results and isinstance(results[0], dict)) else {}
        uri = str(res0.get("Uri") or res0.get("StoreUri") or info["store_uri"] or "").strip()
        if uri and re.search(r"-(?:v|ve|vod)-", uri.split("/")[0]):
            return ""
        return uri

    @staticmethod
    def _sleep_post_commit(dwell_range: tuple[float, float]) -> None:
        lo, hi = dwell_range
        if hi <= 0.0:
            return
        time.sleep(random.uniform(max(0.0, lo), max(lo, hi)))

    @staticmethod
    def _sleep_post_publish(dwell_range: tuple[float, float]) -> None:
        lo, hi = dwell_range
        if hi <= 0.0:
            return
        time.sleep(random.uniform(max(0.0, lo), max(lo, hi)))

    @staticmethod
    def _is_tos_direct_response_ok(tos_resp: ApiResponse | None) -> bool:
        if tos_resp is None or tos_resp.status_code not in (200, 201, 204, 206):
            return False
        if tos_resp.status_code == 204:
            return True
        if not isinstance(tos_resp.json_data, dict):
            return not bool(tos_resp.body.strip())
        tos_code = tos_resp.json_data.get("code")
        if tos_code is not None:
            return int(tos_code) == 2000
        return not bool(tos_resp.json_data)

    def _send_single_shot_tos_node(
        self,
        cur_node: dict[str, str],
        chunk0: Any,
        *,
        sts2_auth: Any,
        is_web_space: bool,
        base_slice_timeout: float,
    ) -> tuple[ApiResponse | None, dict[str, Any], Exception | None]:
        node_host = str(cur_node.get("upload_host") or "")
        node_uri = str(cur_node.get("store_uri") or "")
        node_auth = str(cur_node.get("auth") or "")
        base_tos_url = f"https://{node_host}/upload/v1/{node_uri}"
        direct_sig = self._sign_tos_gorgon_headers([base_tos_url], is_web_space=is_web_space)[0]
        direct_headers: dict[str, str] = self._mobile_vod_headers(
            {
                "Host": node_host,
                "Authorization": node_auth,
                "X-Upload-Content-CRC32": chunk0.crc32_hex,
                "Content-Type": "application/octet-stream",
                "Cookie": "",
                **direct_sig,
            },
            file_type="video",
            space_name=sts2_auth.space_name,
            is_tos_upload=True,
            is_web_space=is_web_space,
        )
        try:
            tos_resp = self._dispatch_tos_with_retry(
                method="POST",
                url=base_tos_url,
                headers=direct_headers,
                body=chunk0.data,
                timeout_sec=upload_timeout_for(len(chunk0.data), base_timeout=base_slice_timeout),
            )
        except Exception as direct_exc:
            return None, {}, direct_exc
        tos_json = tos_resp.json_data if isinstance(tos_resp.json_data, dict) else {}
        return tos_resp, tos_json, None

    def _commit_vod_upload_inner(
        self,
        *,
        session_key: str,
        fallback_vid: str,
        sts2_auth: Any,
        vod_host: str,
        is_web_space: bool,
    ) -> tuple[ApiResponse, dict[str, Any], dict[str, Any] | None, str]:
        from datetime import datetime, timezone

        last_resp: ApiResponse | None = None
        last_json: dict[str, Any] = {}
        last_err = ""
        for attempt in range(2):
            if attempt > 0:
                time.sleep(1.0)
            commit_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            commit_body = json.dumps(
                {"SessionKey": session_key, "Functions": [{"Name": "GetMeta"}]},
                separators=(",", ":"),
            ).encode("utf-8")
            commit_req = self.sdk.video_uploader.build_vod_top_v1_request(
                method="POST",
                action="CommitUploadInner",
                auth=sts2_auth,
                extra_params={"SpaceName": sts2_auth.space_name},
                body=commit_body,
                host=vod_host,
                date_iso=commit_ts,
            )
            commit_headers = self._mobile_vod_headers(
                {**dict(commit_req["headers"]), "Cookie": ""},
                file_type="video",
                space_name=sts2_auth.space_name,
                is_web_space=is_web_space,
            )
            last_resp = self._dispatch_raw_request(
                method="POST",
                url=commit_req["url"],
                headers=commit_headers,
                body=commit_body,
                timeout_sec=30.0,
            )
            last_json = last_resp.json_data if isinstance(last_resp.json_data, dict) else {}
            commit_err = (
                (last_json.get("ResponseMetadata") or {}).get("Error")
                if isinstance(last_json.get("ResponseMetadata"), dict)
                else None
            )
            if last_resp.status_code != 200 or (
                isinstance(commit_err, dict) and (commit_err.get("Code") or commit_err.get("CodeN"))
            ):
                last_err = (
                    commit_err.get("Message")
                    if isinstance(commit_err, dict) and commit_err.get("Message")
                    else f"HTTP {last_resp.status_code}"
                )
                if "video not found" in str(last_err).lower() and attempt == 0:
                    continue
                return last_resp, last_json, None, str(last_err)
            committed = self.sdk.video_uploader.parse_commit_upload_inner_response(
                last_json,
                fallback_vid=fallback_vid,
            )
            return last_resp, last_json, committed, ""
        assert last_resp is not None
        return last_resp, last_json, None, last_err

    def execute_upload(
        self,
        task: VideoUploadTask,
        *,
        progress_callback: Callable[[VideoUploadProgress], None] | None = None,
        dry_run: bool = False,
    ) -> VideoUploadResult:
        """Execute the 5-Stage TikTok Video Upload & Feed Publication flow (`dry_run=True` for deterministic
        simulation or `dry_run=False` for live STS2 -> VOD `ApplyUploadInner` -> TOS Slice Transfer
        -> VOD `CommitUploadInner` -> `/aweme/v1/create/aweme/` or `/tiktok/web/project/post/v1/`)."""
        from concurrent.futures import Future, ThreadPoolExecutor
        from datetime import datetime, timezone

        upload_flow_t0 = time.perf_counter()

        def _elapsed_sec() -> float:
            return round(max(time.perf_counter() - upload_flow_t0, 0.001), 3)

        eff_dry_run = bool(dry_run or getattr(task, "dry_run", False))
        creation_id = task.creation_id or str(uuid.uuid4())
        sanitized: SanitizedVideoResult | None = None
        stages_completed: list[str] = []
        media_executor: ThreadPoolExecutor | None = None
        media_future: Future[tuple[bytes, dict[str, int], SanitizedVideoResult | None]] | None = None
        total_bytes = 0
        width = 720
        height = 1280
        duration_ms = 7000
        try:
            if eff_dry_run:
                video_bytes, meta, sanitized = self._load_task_video_bytes_and_meta(
                    task,
                    allow_sanitize=False,
                )
                total_bytes = len(video_bytes)
                width = int(meta.get("width") or 720)
                height = int(meta.get("height") or 1280)
                duration_ms = int(meta.get("duration_ms") or 7000)

                self._emit_progress(
                    progress_callback,
                    stage_index=0,
                    stage_name="sanitize_and_probe",
                    percent=5.0,
                    bytes_uploaded=0,
                    total_bytes=total_bytes,
                    message=f"Probed MP4 ({width}x{height}, {duration_ms}ms, {total_bytes} bytes)",
                )
                stages_completed.append("sanitize_and_probe")

                plan = self.prepare_upload_execution_plan(task)
                dry_slice_size = max(
                    65536,
                    int(task.slice_size or task.chunk_size_bytes or DEFAULT_VIDEO_SLICE_SIZE),
                )
                slices = self.sdk.video_uploader.slice_video_bytes(video_bytes, slice_size=dry_slice_size)
                sim_vid = f"v09044g40000_{uuid.uuid4().hex[:16]}"
                sim_aweme_id = "7481293847192837461"
                self._emit_progress(
                    progress_callback,
                    stage_index=1,
                    stage_name="request_upload_auth",
                    percent=15.0,
                    bytes_uploaded=0,
                    total_bytes=total_bytes,
                    video_id=sim_vid,
                    message="Simulated STS2 UploadAuthKeyResponse",
                )
                stages_completed.append("request_upload_auth")
                self._emit_progress(
                    progress_callback,
                    stage_index=2,
                    stage_name="apply_vod_upload_inner",
                    percent=25.0,
                    bytes_uploaded=0,
                    total_bytes=total_bytes,
                    video_id=sim_vid,
                    message="Simulated VOD ApplyUploadInner",
                )
                stages_completed.append("apply_vod_upload_inner")
                uploaded = 0
                for chunk in slices:
                    uploaded += len(chunk.data)
                    pct = 25.0 + (50.0 * (uploaded / max(1, total_bytes)))
                    self._emit_progress(
                        progress_callback,
                        stage_index=3,
                        stage_name="transfer_tos_slices",
                        percent=pct,
                        bytes_uploaded=uploaded,
                        total_bytes=total_bytes,
                        video_id=sim_vid,
                        message=f"Simulated slice {chunk.part_number}/{len(slices)} (crc32={chunk.crc32_hex})",
                    )
                stages_completed.append("transfer_tos_slices")
                self._emit_progress(
                    progress_callback,
                    stage_index=4,
                    stage_name="commit_vod_upload",
                    percent=85.0,
                    bytes_uploaded=total_bytes,
                    total_bytes=total_bytes,
                    video_id=sim_vid,
                    message="Simulated VOD CommitUploadInner",
                )
                stages_completed.append("commit_vod_upload")
                if task.upload_binary_only:
                    return VideoUploadResult(
                        success=True,
                        video_id=sim_vid,
                        creation_id=creation_id,
                        upload_host="tos-va.byteoversea.com",
                        tos_key=sim_vid,
                        slice_count=len(slices),
                        total_bytes=total_bytes,
                        video_width=width,
                        video_height=height,
                        video_duration_ms=duration_ms,
                        stages_completed=stages_completed,
                        duration_sec=_elapsed_sec(),
                        raw_publish_response={"dry_run_plan_keys": sorted(plan.keys())},
                    )
                self._emit_progress(
                    progress_callback,
                    stage_index=5,
                    stage_name="publish_to_feed",
                    percent=100.0,
                    bytes_uploaded=total_bytes,
                    total_bytes=total_bytes,
                    video_id=sim_vid,
                    message=f"Simulated publish aweme_id={sim_aweme_id}",
                )
                stages_completed.append("publish_to_feed")
                return VideoUploadResult(
                    success=True,
                    video_id=sim_vid,
                    aweme_id=sim_aweme_id,
                    share_url=f"https://www.tiktok.com/@tiktok/video/{sim_aweme_id}",
                    creation_id=creation_id,
                    upload_host="tos-va.byteoversea.com",
                    tos_key=sim_vid,
                    slice_count=len(slices),
                    total_bytes=total_bytes,
                    video_width=width,
                    video_height=height,
                    video_duration_ms=duration_ms,
                    is_scheduled=task.schedule_time > 0,
                    stages_completed=stages_completed,
                    duration_sec=_elapsed_sec(),
                    raw_publish_response={"dry_run_plan_keys": sorted(plan.keys())},
                )

            if task.schedule_time > 0 and not task.use_studio_web_publish:
                return VideoUploadResult(
                    success=False,
                    creation_id=creation_id,
                    is_scheduled=True,
                    is_ambiguous=False,
                    stages_completed=stages_completed,
                    error_code=5,
                    duration_sec=_elapsed_sec(),
                    error_message=(
                        "Mobile API /aweme/v1/create/aweme/ does not support server-side schedule_time "
                        "(status_code=5); use TikTok Studio (Orbita 139 ApiBrowserCookie/BrowserDom) "
                        "or local-app scheduling."
                    ),
                )

            # Overlap local Stage 0 (FFmpeg remux + MP4 probe + disk read) behind Stage 1/2 network RTTs.
            from dataclasses import replace as _dc_replace

            eff_task = task if task.android_version else _dc_replace(task, android_version=self._resolve_android_version())
            allow_sanitize = bool(eff_task.sanitize_container or eff_task.unique_dna)
            if not allow_sanitize and eff_task.video_path:
                raw_probe = probe_video_metadata(eff_task.video_path)
                raw_v_codec = str(raw_probe.get("video_codec") or "").strip().lower()
                if raw_v_codec and raw_v_codec not in {
                    "h264",
                    "avc",
                    "avc1",
                    "hevc",
                    "h265",
                    "hvc1",
                    "hev1",
                }:
                    return VideoUploadResult(
                        success=False,
                        creation_id=creation_id,
                        stages_completed=stages_completed,
                        error_message=(
                            f"Unsupported raw video codec '{raw_v_codec}' when container sanitization is disabled; "
                            "enable sanitize_container or transcode to H.264/HEVC."
                        ),
                        duration_sec=_elapsed_sec(),
                    )
            media_executor = ThreadPoolExecutor(max_workers=1)
            media_future = media_executor.submit(
                self._load_task_video_bytes_and_meta,
                eff_task,
                allow_sanitize=allow_sanitize,
            )

            # --- LIVE STAGE 1: Fetch STS2 Upload AuthKey (`/aweme/v1/upload/authkey/` or `/api/v1/video/upload/auth/`) ---
            # Note: Studio Web `/tiktok/web/project/post/v1/` requires a `v24025...` Vid minted in `space_name="tiktok"`,
            # whereas Mobile `/aweme/v1/create/aweme/` requires a `v24044...` Vid minted in `space_name="musical.ly"`.
            auth_json: dict[str, Any] = {}
            used_studio_auth = False
            if task.use_studio_web_publish:
                web_auth_resp = self.sdk.call_catalog("studio_web_video_upload_auth", params={"aid": "1988"})
                web_auth_json = web_auth_resp.json_data if isinstance(web_auth_resp.json_data, dict) else {}
                auth_resp = web_auth_resp
                auth_json = web_auth_json
                if "video_token_v5" in web_auth_json or "video_config" in web_auth_json:
                    used_studio_auth = True
            else:
                tg_fn = getattr(self.sdk, "ensure_ticket_guard_ready", None)
                if callable(tg_fn):
                    tg_fn("upload_authkey")
                auth_resp = self.sdk.call_catalog("upload_authkey", payload={})
                auth_json = auth_resp.json_data if isinstance(auth_resp.json_data, dict) else {}
            if "video_config" not in auth_json and "video_token_v5" not in auth_json and not auth_json.get("access_key_id"):
                err_msg = str(auth_json.get("status_msg") or auth_json.get("message") or f"HTTP {auth_resp.status_code}")
                err_code, is_cap, is_rl, is_exp = self._classify_error_flags(auth_resp.status_code, auth_json, err_msg)
                return VideoUploadResult(
                    success=False,
                    creation_id=creation_id,
                    total_bytes=total_bytes,
                    video_width=width,
                    video_height=height,
                    video_duration_ms=duration_ms,
                    stages_completed=stages_completed,
                    error_message=f"Stage 1 upload_authkey failed: {err_msg}",
                    error_code=err_code,
                    captcha_required=is_cap,
                    rate_limited=is_rl,
                    session_expired=is_exp,
                    duration_sec=_elapsed_sec(),
                    raw_publish_response=auth_json,
                )

            sts2_auth = self.sdk.video_uploader.parse_authkey_response(auth_json)
            vod_host = sts2_auth.upload_hosts[0]
            self._emit_progress(
                progress_callback,
                stage_index=1,
                stage_name="request_upload_auth",
                percent=15.0,
                bytes_uploaded=0,
                total_bytes=total_bytes,
                message=f"Acquired STS2 credentials (space={sts2_auth.space_name}, region={sts2_auth.region}, host={vod_host})",
            )
            stages_completed.append("request_upload_auth")

            # --- LIVE STAGE 2: VOD `ApplyUploadInner` (`/top/v1?Action=ApplyUploadInner`) ---
            video_bytes, meta, sanitized = media_future.result()
            media_future = None
            total_bytes = len(video_bytes)
            width = int(meta.get("width") or 720)
            height = int(meta.get("height") or 1280)
            duration_ms = int(meta.get("duration_ms") or 7000)
            stages_completed.insert(0, "sanitize_and_probe")
            now_iso = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            apply_extra: dict[str, str] = {
                "FileType": "media",
                "IsInner": "1",
                "FileSize": str(total_bytes),
                "SpaceName": sts2_auth.space_name,
                "UploadNum": "1",
            }
            is_web_space = str(sts2_auth.space_name or "").strip().lower() == "tiktok"
            if not is_web_space:
                store_reg = (getattr(self.sdk, "_store_country", "") or self.sdk.profile.region or "").upper()
                from .apk_spec import get_apk_version_spec as _get_apk_spec

                _apk_vcode = str(_get_apk_spec(getattr(self.sdk.profile, "app_version", None)).version_code)
                eff_vc = str(
                    getattr(self.sdk.client, "update_version_code", "")
                    or getattr(self.sdk.profile, "update_version_code", "")
                    or getattr(self.sdk.profile, "manifest_version_code", "")
                    or _apk_vcode
                ).strip() or _apk_vcode
                apply_extra.update({
                    "UseQuic": "false",
                    "appid": str(self.sdk.client.aid),
                    "version_code": eff_vc,
                    "update_version_code": eff_vc,
                    "net_type": str(self.sdk.profile.access or "wifi"),
                    "Region": str(self.sdk.profile.region or "US").upper(),
                    "carrier_region": str(self.sdk.profile.sim_region or self.sdk.profile.region or "US").upper(),
                })
                if store_reg:
                    apply_extra["StoreRegion"] = store_reg
                if self.sdk.device_id:
                    apply_extra["did"] = str(self.sdk.device_id)
                raw_uid = str(getattr(self.sdk, "user_id", "") or "").strip()
                if raw_uid.isdigit():
                    apply_extra["uid"] = raw_uid
            from urllib.parse import urlsplit as _urlsplit

            candidate_vod_hosts: list[str] = list(sts2_auth.upload_hosts)
            auth_resp_parsed = _urlsplit(
                str(getattr(auth_resp, "url", "") or self.sdk.effective_api_host or "")
            )
            auth_resp_host = auth_resp_parsed.netloc.strip()
            auth_hostname = (auth_resp_parsed.hostname or "").strip()
            if (
                auth_resp_host
                and is_allowed_tiktok_hostname(auth_hostname)
                and auth_resp_host not in candidate_vod_hosts
            ):
                is_enclave_auth = any(
                    tok in auth_resp_host.lower()
                    for tok in (".tiktokv.eu", "useastred", "no1a", "useast5", "useast8")
                )
                if is_enclave_auth and candidate_vod_hosts and candidate_vod_hosts[0].lower() == "api-va.tiktokv.com":
                    candidate_vod_hosts.insert(0, auth_resp_host)
                else:
                    candidate_vod_hosts.append(auth_resp_host)
            apply_resp = None
            apply_json: dict[str, Any] = {}
            vod_info: dict[str, Any] = {}
            for cand_host in candidate_vod_hosts:
                apply_req = self.sdk.video_uploader.build_vod_top_v1_request(
                    method="GET",
                    action="ApplyUploadInner",
                    auth=sts2_auth,
                    extra_params=apply_extra,
                    host=cand_host,
                    date_iso=now_iso,
                )
                apply_headers = self._mobile_vod_headers(
                    {**dict(apply_req["headers"]), "Cookie": ""},
                    file_type="video",
                    space_name=sts2_auth.space_name,
                    is_web_space=is_web_space,
                )
                apply_resp = self._dispatch_raw_request(
                    method="GET",
                    url=apply_req["url"],
                    headers=apply_headers,
                    timeout_sec=30.0,
                )
                apply_json = apply_resp.json_data if isinstance(apply_resp.json_data, dict) else {}
                vod_info = self.sdk.video_uploader.parse_apply_upload_inner_response(apply_json)
                if vod_info.get("vid") and vod_info.get("upload_host") and vod_info.get("store_uri") and vod_info.get("session_key"):
                    vod_host = cand_host
                    break
            vid = str(vod_info.get("vid", ""))
            upload_host = str(vod_info.get("upload_host", ""))
            session_key = str(vod_info.get("session_key", ""))
            store_uri = str(vod_info.get("store_uri", ""))
            store_auth = str(vod_info.get("auth", ""))
            upload_id = str(vod_info.get("upload_id", ""))
            upload_mode = str(vod_info.get("upload_mode", ""))
            sdk_param = vod_info.get("sdk_param") if isinstance(vod_info.get("sdk_param"), dict) else {}
            raw_fallbacks = vod_info.get("fallback_tcp_nodes")
            fallback_tcp_nodes = [n for n in raw_fallbacks if isinstance(n, dict)] if isinstance(raw_fallbacks, list) else []
            raw_merge_req = sdk_param.get("merge_request")
            try:
                sdk_merge_request = int(raw_merge_req) if raw_merge_req is not None else None
            except (TypeError, ValueError):
                sdk_merge_request = None

            if not vid or not upload_host or not store_uri or not session_key:
                meta_err = (
                    (apply_json.get("ResponseMetadata") or {}).get("Error")
                    if isinstance(apply_json.get("ResponseMetadata"), dict)
                    else {}
                )
                err_detail = (
                    meta_err.get("Message")
                    if isinstance(meta_err, dict) and meta_err.get("Message")
                    else f"HTTP {apply_resp.status_code}"
                )
                return VideoUploadResult(
                    success=False,
                    creation_id=creation_id,
                    total_bytes=total_bytes,
                    video_width=width,
                    video_height=height,
                    video_duration_ms=duration_ms,
                    stages_completed=stages_completed,
                    error_message=f"Stage 2 ApplyUploadInner failed: {err_detail}",
                    duration_sec=_elapsed_sec(),
                    raw_publish_response=apply_json,
                )

            self._emit_progress(
                progress_callback,
                stage_index=2,
                stage_name="apply_vod_upload_inner",
                percent=25.0,
                bytes_uploaded=0,
                total_bytes=total_bytes,
                video_id=vid,
                message=f"Allocated VOD Vid={vid} on TOS edge {upload_host}/{store_uri}",
            )
            stages_completed.append("apply_vod_upload_inner")

            # --- LIVE STAGE 3: TOS Binary Slice Transfer (`https://{UploadHost}/upload/v1/{StoreUri}`) ---
            if media_future is not None:
                video_bytes, meta, sanitized = media_future.result()
                media_future = None
                total_bytes = len(video_bytes)
                width = int(meta.get("width") or 720)
                height = int(meta.get("height") or 1280)
                duration_ms = int(meta.get("duration_ms") or 7000)
                if "sanitize_and_probe" not in stages_completed:
                    stages_completed.insert(0, "sanitize_and_probe")
            self._emit_progress(
                progress_callback,
                stage_index=0,
                stage_name="sanitize_and_probe",
                percent=25.0,
                bytes_uploaded=0,
                total_bytes=total_bytes,
                video_id=vid,
                message=f"Probed MP4 ({width}x{height}, {duration_ms}ms, {total_bytes} bytes)",
            )

            dyn_cfg = parse_vod_dynamic_slice_config(sdk_param)
            explicit_slice = int(task.slice_size or task.chunk_size_bytes or 0)
            server_slice = int(getattr(sts2_auth, "server_slice_size", 0) or 0)
            use_dynamic_slices = False
            if explicit_slice > 0:
                eff_slice_size = max(65536, explicit_slice)
            elif not is_web_space and dyn_cfg.enabled:
                use_dynamic_slices = True
                eff_slice_size = VodDynamicSlicePlanner(dyn_cfg, total_bytes=total_bytes).current_slice_size
            elif server_slice > 0:
                eff_slice_size = min(4 * 1024 * 1024, max(65536, server_slice))
            else:
                eff_slice_size = max(
                    65536,
                    int(sts2_auth.slice_size or 0),
                    AUTO_FAST_VIDEO_SLICE_SIZE,
                )

            primary_node: dict[str, str] = {
                "vid": vid,
                "upload_host": upload_host,
                "session_key": session_key,
                "store_uri": store_uri,
                "auth": store_auth,
                "upload_id": upload_id,
                "upload_mode": upload_mode,
            }
            candidate_tcp_nodes: list[dict[str, str]] = [primary_node, *fallback_tcp_nodes]
            use_multipart_path = total_bytes > eff_slice_size
            tos_t0 = time.perf_counter()
            try_batch_finish = bool(task.use_batch_finish and not is_web_space and sdk_merge_request != 0)
            batch_finish_committed = False
            commit_json: dict[str, Any] = {}
            committed: dict[str, Any] = {}
            base_slice_timeout = dyn_cfg.slice_timeout_sec if (not is_web_space and sdk_param) else 35.0
            slice_retry_count = dyn_cfg.slice_retry_count if (not is_web_space and sdk_param) else 3
            self._active_tos_max_attempts = slice_retry_count
            slices: list[VideoSliceChunk] = []

            direct_chunk0: Any = None
            direct_node_idx = -1
            if not use_multipart_path:
                slices = self.sdk.video_uploader.slice_video_bytes(video_bytes, slice_size=max(1, total_bytes))
                chunk0 = slices[0]
                direct_chunk0 = chunk0
                tos_resp: ApiResponse | None = None
                tos_json: dict[str, Any] = {}
                for node_idx, cur_node in enumerate(candidate_tcp_nodes):
                    vid = str(cur_node.get("vid") or vid)
                    upload_host = str(cur_node.get("upload_host") or upload_host)
                    session_key = str(cur_node.get("session_key") or session_key)
                    store_uri = str(cur_node.get("store_uri") or store_uri)
                    store_auth = str(cur_node.get("auth") or store_auth)
                    direct_node_idx = node_idx
                    has_next_node = (node_idx + 1) < len(candidate_tcp_nodes)
                    tos_resp, tos_json, direct_exc = self._send_single_shot_tos_node(
                        cur_node,
                        chunk0,
                        sts2_auth=sts2_auth,
                        is_web_space=is_web_space,
                        base_slice_timeout=base_slice_timeout,
                    )
                    if direct_exc is not None:
                        if has_next_node:
                            import logging as _logging

                            _logging.getLogger(__name__).warning(
                                "TOS primary TCP node %s failed (%s); failing over to backup TCP node",
                                upload_host,
                                type(direct_exc).__name__,
                            )
                            continue
                        raise direct_exc
                    if has_next_node and not self._is_tos_direct_response_ok(tos_resp):
                        import logging as _logging

                        _logging.getLogger(__name__).warning(
                            "TOS primary TCP node %s rejected direct upload (%s); failing over to backup TCP node",
                            upload_host,
                            tos_resp.status_code if tos_resp is not None else 0,
                        )
                        continue
                    break
                assert tos_resp is not None
                if not self._is_tos_direct_response_ok(tos_resp):
                    return VideoUploadResult(
                        success=False,
                        video_id=vid,
                        creation_id=creation_id,
                        upload_host=upload_host,
                        tos_key=store_uri,
                        slice_count=1,
                        total_bytes=total_bytes,
                        video_width=width,
                        video_height=height,
                        video_duration_ms=duration_ms,
                        stages_completed=stages_completed,
                        error_message=f"Stage 3 TOS direct upload failed: HTTP {tos_resp.status_code} ({tos_json})",
                        duration_sec=_elapsed_sec(),
                        raw_publish_response=tos_json,
                    )
                self._emit_progress(
                    progress_callback,
                    stage_index=3,
                    stage_name="transfer_tos_slices",
                    percent=75.0,
                    bytes_uploaded=total_bytes,
                    total_bytes=total_bytes,
                    video_id=vid,
                    message=f"Uploaded single TOS payload ({total_bytes} bytes, crc32={chunk0.crc32_hex})",
                )
            else:
                import threading

                active_transport = getattr(self.sdk.client, "transport", None)
                uses_custom_dispatch = (
                    "_dispatch_raw_request" in self.__dict__
                    or type(self)._dispatch_raw_request is not TikTokVideoUploadOrchestrator._dispatch_raw_request
                )
                can_parallel_slices = (
                    not uses_custom_dispatch
                    and active_transport is not None
                    and bool(getattr(active_transport, "supports_worker_clone", False))
                )
                max_par_cfg = dyn_cfg.max_socket_parallelism if (not is_web_space and sdk_param) else 3
                eff_upload_mode = resolve_effective_vod_upload_mode(upload_mode, is_web_space=is_web_space)
                part_tokens_by_num: dict[int, str] = {}

                for node_idx, cur_node in enumerate(candidate_tcp_nodes):
                    has_next_node = (node_idx + 1) < len(candidate_tcp_nodes)
                    vid = str(cur_node.get("vid") or vid)
                    upload_host = str(cur_node.get("upload_host") or upload_host)
                    session_key = str(cur_node.get("session_key") or session_key)
                    store_uri = str(cur_node.get("store_uri") or store_uri)
                    store_auth = str(cur_node.get("auth") or store_auth)
                    upload_id = str(cur_node.get("upload_id") or "")
                    upload_mode = str(cur_node.get("upload_mode") or upload_mode)
                    eff_upload_mode = resolve_effective_vod_upload_mode(upload_mode, is_web_space=is_web_space)
                    base_tos_url = f"https://{upload_host}/upload/v1/{store_uri}"

                    if not upload_id:
                        if not is_web_space and dyn_cfg.enable_omit_initupload:
                            upload_id = str(uuid.uuid4())
                        else:
                            init_url = build_tos_init_url(base_tos_url, upload_mode=eff_upload_mode)
                            init_sig = self._sign_tos_gorgon_headers([init_url], is_web_space=is_web_space)[0]
                            init_headers: dict[str, str] = self._mobile_vod_headers(
                                {
                                    "Host": upload_host,
                                    "Authorization": store_auth,
                                    "Cookie": "",
                                    **init_sig,
                                },
                                file_type="video",
                                space_name=sts2_auth.space_name,
                                is_tos_upload=True,
                                is_web_space=is_web_space,
                            )
                            try:
                                init_resp = self._dispatch_tos_with_retry(
                                    method="POST",
                                    url=init_url,
                                    headers=init_headers,
                                    timeout_sec=30.0,
                                    max_attempts=slice_retry_count,
                                )
                            except Exception as init_exc:
                                if has_next_node:
                                    import logging as _logging

                                    _logging.getLogger(__name__).warning(
                                        "TOS primary TCP node %s init failed (%s); failing over to backup TCP node",
                                        upload_host,
                                        type(init_exc).__name__,
                                    )
                                    continue
                                raise
                            init_json = init_resp.json_data if isinstance(init_resp.json_data, dict) else {}
                            if has_next_node and init_resp.status_code in (408, 429, 500, 502, 503, 504):
                                import logging as _logging

                                _logging.getLogger(__name__).warning(
                                    "TOS primary TCP node %s init HTTP %s; failing over to backup TCP node",
                                    upload_host,
                                    init_resp.status_code,
                                )
                                continue
                            init_data = (
                                init_json.get("data")
                                if isinstance(init_json.get("data"), dict)
                                else (init_json.get("payload") if isinstance(init_json.get("payload"), dict) else {})
                            )
                            upload_id = str(
                                init_data.get("uploadid")
                                or init_data.get("upload_id")
                                or (init_json.get("Result") or {}).get("UploadID")
                                or ""
                            )
                            if not upload_id:
                                if has_next_node:
                                    continue
                                est_slices = max(2, (total_bytes + eff_slice_size - 1) // eff_slice_size)
                                return VideoUploadResult(
                                    success=False,
                                    video_id=vid,
                                    creation_id=creation_id,
                                    upload_host=upload_host,
                                    tos_key=store_uri,
                                    slice_count=est_slices,
                                    total_bytes=total_bytes,
                                    video_width=width,
                                    video_height=height,
                                    video_duration_ms=duration_ms,
                                    stages_completed=stages_completed,
                                    error_message=f"Stage 3a TOS multipart init returned no uploadid: {init_json}",
                                    duration_sec=_elapsed_sec(),
                                    raw_publish_response=init_json,
                                )

                    slices = []
                    part_tokens_by_num = {}
                    uploaded_bytes = 0

                    def _upload_one_part(
                        chunk: VideoSliceChunk,
                        part_url: str,
                        part_sig: dict[str, str],
                        transport_override: Any = None,
                    ) -> tuple[VideoSliceChunk, str, ApiResponse, float, bool]:
                        part_headers: dict[str, str] = self._mobile_vod_headers(
                            {
                                "Host": upload_host,
                                "Authorization": store_auth,
                                "Content-Type": "application/octet-stream",
                                "X-Upload-Content-CRC32": chunk.crc32_hex,
                                "Cookie": "",
                                **part_sig,
                            },
                            file_type="video",
                            space_name=sts2_auth.space_name,
                            is_tos_upload=True,
                            is_web_space=is_web_space,
                        )
                        part_timeout = upload_timeout_for(len(chunk.data), base_timeout=base_slice_timeout)
                        part_resp: ApiResponse | None = None
                        last_exc: Exception | None = None
                        had_retry = False
                        t_start = time.perf_counter()
                        for attempt in range(slice_retry_count):
                            if attempt > 0:
                                had_retry = True
                            t_start = time.perf_counter()
                            try:
                                if transport_override is not None:
                                    part_resp = transport_override.execute_prepared(
                                        {
                                            "method": "POST",
                                            "url": part_url,
                                            "headers": part_headers,
                                            "body": chunk.data,
                                        },
                                        timeout=part_timeout,
                                    )
                                else:
                                    part_resp = self._dispatch_raw_request(
                                        method="POST",
                                        url=part_url,
                                        headers=part_headers,
                                        body=chunk.data,
                                        timeout_sec=part_timeout,
                                    )
                                if part_resp.status_code not in (408, 429, 500, 502, 503, 504):
                                    break
                                had_retry = True
                            except Exception as exc:
                                last_exc = exc
                                had_retry = True
                                if attempt == slice_retry_count - 1:
                                    raise
                            if attempt < slice_retry_count - 1:
                                time.sleep((0.6 * (2 ** attempt)) + random.uniform(0.1, 0.45))
                        elapsed = max(0.001, time.perf_counter() - t_start)
                        if part_resp is None:
                            raise RuntimeError(f"TOS chunk {chunk.part_number} failed: {last_exc}")
                        return chunk, f"{chunk.part_number}:{chunk.crc32_hex}", part_resp, elapsed, had_retry

                    if not use_dynamic_slices and not has_next_node:
                        slices = self.sdk.video_uploader.slice_video_bytes(video_bytes, slice_size=eff_slice_size)
                        part_urls = [
                            build_tos_transfer_url(
                                base_tos_url,
                                upload_mode=eff_upload_mode,
                                upload_id=upload_id,
                                part_number=c.part_number,
                                offset=c.offset,
                                size=len(c.data),
                            )
                            for c in slices
                        ]
                        part_sigs = self._sign_tos_gorgon_headers(part_urls, is_web_space=is_web_space)
                        max_tos_workers = min(_resolve_tos_slice_workers(len(slices)), max_par_cfg)
                        if can_parallel_slices and active_transport is not None and max_tos_workers > 1:
                            worker_local = threading.local()
                            progress_lock = threading.Lock()

                            def _run_fixed_worker(idx_chunk: tuple[int, VideoSliceChunk]) -> tuple[VideoSliceChunk, str, ApiResponse, float, bool]:
                                idx, c = idx_chunk
                                wt = getattr(worker_local, "transport", None)
                                if wt is None:
                                    wt = active_transport.clone_for_worker(
                                        min_timeout=upload_timeout_for(len(c.data), base_timeout=base_slice_timeout)
                                    )
                                    worker_local.transport = wt
                                return _upload_one_part(c, part_urls[idx], part_sigs[idx], wt)

                            with ThreadPoolExecutor(max_workers=max_tos_workers) as slice_pool:
                                futures = [slice_pool.submit(_run_fixed_worker, (i, chunk)) for i, chunk in enumerate(slices)]
                                for fut in futures:
                                    chunk, token, part_resp, _, _ = fut.result()
                                    part_json = part_resp.json_data if isinstance(part_resp.json_data, dict) else {}
                                    part_code = part_json.get("code")
                                    if part_resp.status_code not in (200, 201, 204, 206) or (
                                        part_code is not None and int(part_code) != 2000
                                    ):
                                        for pending_fut in futures:
                                            pending_fut.cancel()
                                        return VideoUploadResult(
                                            success=False,
                                            video_id=vid,
                                            creation_id=creation_id,
                                            upload_host=upload_host,
                                            tos_key=store_uri,
                                            slice_count=len(slices),
                                            total_bytes=total_bytes,
                                            video_width=width,
                                            video_height=height,
                                            video_duration_ms=duration_ms,
                                            stages_completed=stages_completed,
                                            error_message=f"Stage 3b TOS slice {chunk.part_number} rejected: HTTP {part_resp.status_code} ({part_json})",
                                            duration_sec=_elapsed_sec(),
                                            raw_publish_response=part_json,
                                        )
                                    part_tokens_by_num[chunk.part_number] = token
                                    with progress_lock:
                                        uploaded_bytes += len(chunk.data)
                                        cur_bytes = uploaded_bytes
                                    pct = 25.0 + (50.0 * (cur_bytes / max(1, total_bytes)))
                                    self._emit_progress(
                                        progress_callback,
                                        stage_index=3,
                                        stage_name="transfer_tos_slices",
                                        percent=pct,
                                        bytes_uploaded=cur_bytes,
                                        total_bytes=total_bytes,
                                        video_id=vid,
                                        message=f"Transferred slice {chunk.part_number}/{len(slices)} ({cur_bytes}/{total_bytes} bytes)",
                                    )
                        else:
                            for i, chunk in enumerate(slices):
                                chunk, token, part_resp, _, _ = _upload_one_part(chunk, part_urls[i], part_sigs[i])
                                part_json = part_resp.json_data if isinstance(part_resp.json_data, dict) else {}
                                part_code = part_json.get("code")
                                if part_resp.status_code not in (200, 201, 204, 206) or (
                                    part_code is not None and int(part_code) != 2000
                                ):
                                    return VideoUploadResult(
                                        success=False,
                                        video_id=vid,
                                        creation_id=creation_id,
                                        upload_host=upload_host,
                                        tos_key=store_uri,
                                        slice_count=len(slices),
                                        total_bytes=total_bytes,
                                        video_width=width,
                                        video_height=height,
                                        video_duration_ms=duration_ms,
                                        stages_completed=stages_completed,
                                        error_message=f"Stage 3b TOS slice {chunk.part_number} rejected: HTTP {part_resp.status_code} ({part_json})",
                                        duration_sec=_elapsed_sec(),
                                        raw_publish_response=part_json,
                                    )
                                part_tokens_by_num[chunk.part_number] = token
                                uploaded_bytes += len(chunk.data)
                                pct = 25.0 + (50.0 * (uploaded_bytes / max(1, total_bytes)))
                                self._emit_progress(
                                    progress_callback,
                                    stage_index=3,
                                    stage_name="transfer_tos_slices",
                                    percent=pct,
                                    bytes_uploaded=uploaded_bytes,
                                    total_bytes=total_bytes,
                                    video_id=vid,
                                    message=f"Transferred slice {chunk.part_number}/{len(slices)} ({uploaded_bytes}/{total_bytes} bytes)",
                                )
                        break

                    planner = VodDynamicSlicePlanner(dyn_cfg, total_bytes=total_bytes) if use_dynamic_slices else None
                    cursor = 0
                    next_part_num = 1
                    failover_to_next_node = False
                    worker_local = threading.local()
                    max_pool_workers = min(_resolve_tos_slice_workers(3), max_par_cfg) if can_parallel_slices else 1
                    slice_pool = (
                        ThreadPoolExecutor(max_workers=max_pool_workers)
                        if (can_parallel_slices and active_transport is not None and max_pool_workers > 1)
                        else None
                    )
                    try:
                        while cursor < total_bytes:
                            cur_unit = planner.current_slice_size if planner is not None else eff_slice_size
                            if cursor == 0:
                                wave_width = 1
                            elif slice_pool is not None:
                                rem_est = max(1, (total_bytes - cursor + cur_unit - 1) // cur_unit)
                                wave_width = min(_resolve_tos_slice_workers(rem_est), max_par_cfg)
                            else:
                                wave_width = 1

                            wave_chunks: list[VideoSliceChunk] = []
                            for _ in range(wave_width):
                                if cursor >= total_bytes:
                                    break
                                chunk_len = min(total_bytes - cursor, cur_unit)
                                part_bytes = video_bytes[cursor : cursor + chunk_len]
                                wave_chunks.append(
                                    VideoSliceChunk(
                                        part_number=next_part_num,
                                        offset=cursor,
                                        data=part_bytes,
                                        crc32_hex=self.sdk.video_uploader.calculate_slice_crc32(part_bytes),
                                    )
                                )
                                cursor += chunk_len
                                next_part_num += 1

                            wave_urls = [
                                build_tos_transfer_url(
                                    base_tos_url,
                                    upload_mode=eff_upload_mode,
                                    upload_id=upload_id,
                                    part_number=c.part_number,
                                    offset=c.offset,
                                    size=len(c.data),
                                )
                                for c in wave_chunks
                            ]
                            wave_sigs = self._sign_tos_gorgon_headers(wave_urls, is_web_space=is_web_space)

                            try:
                                if slice_pool is not None and len(wave_chunks) > 1 and active_transport is not None:
                                    def _run_dyn_worker(idx_c: tuple[int, VideoSliceChunk]) -> tuple[VideoSliceChunk, str, ApiResponse, float, bool]:
                                        idx, c = idx_c
                                        wt = getattr(worker_local, "transport", None)
                                        if wt is None:
                                            wt = active_transport.clone_for_worker(
                                                min_timeout=upload_timeout_for(4_194_304, base_timeout=base_slice_timeout)
                                            )
                                            worker_local.transport = wt
                                        return _upload_one_part(c, wave_urls[idx], wave_sigs[idx], wt)

                                    futs = [slice_pool.submit(_run_dyn_worker, (i, c)) for i, c in enumerate(wave_chunks)]
                                    wave_results = [f.result() for f in futs]
                                else:
                                    wave_results = [
                                        _upload_one_part(c, wave_urls[i], wave_sigs[i]) for i, c in enumerate(wave_chunks)
                                    ]
                            except Exception as wave_exc:
                                if uploaded_bytes == 0 and has_next_node:
                                    import logging as _logging

                                    _logging.getLogger(__name__).warning(
                                        "TOS primary TCP node %s failed on slice 1 (%s); failing over to backup TCP node",
                                        upload_host,
                                        type(wave_exc).__name__,
                                    )
                                    failover_to_next_node = True
                                    break
                                raise

                            rejected_resp: tuple[VideoSliceChunk, ApiResponse, dict[str, Any]] | None = None
                            for chunk, token, part_resp, elapsed_s, had_retry in wave_results:
                                part_json = part_resp.json_data if isinstance(part_resp.json_data, dict) else {}
                                part_code = part_json.get("code")
                                if part_resp.status_code not in (200, 201, 204, 206) or (
                                    part_code is not None and int(part_code) != 2000
                                ):
                                    rejected_resp = (chunk, part_resp, part_json)
                                    break
                                slices.append(chunk)
                                part_tokens_by_num[chunk.part_number] = token
                                uploaded_bytes += len(chunk.data)
                                if planner is not None:
                                    planner.record_transfer(
                                        bytes_sent=len(chunk.data),
                                        elapsed_sec=elapsed_s,
                                        had_retry=had_retry,
                                    )
                                pct = 25.0 + (50.0 * (uploaded_bytes / max(1, total_bytes)))
                                self._emit_progress(
                                    progress_callback,
                                    stage_index=3,
                                    stage_name="transfer_tos_slices",
                                    percent=pct,
                                    bytes_uploaded=uploaded_bytes,
                                    total_bytes=total_bytes,
                                    video_id=vid,
                                    message=f"Transferred slice {chunk.part_number} ({len(chunk.data)} bytes, {uploaded_bytes}/{total_bytes})",
                                )

                            if rejected_resp is not None:
                                bad_chunk, bad_resp, bad_json = rejected_resp
                                if uploaded_bytes == 0 and has_next_node and bad_resp.status_code in (408, 429, 500, 502, 503, 504):
                                    import logging as _logging

                                    _logging.getLogger(__name__).warning(
                                        "TOS primary TCP node %s HTTP %s on slice 1; failing over to backup TCP node",
                                        upload_host,
                                        bad_resp.status_code,
                                    )
                                    failover_to_next_node = True
                                    break
                                return VideoUploadResult(
                                    success=False,
                                    video_id=vid,
                                    creation_id=creation_id,
                                    upload_host=upload_host,
                                    tos_key=store_uri,
                                    slice_count=max(1, len(slices) + len(wave_chunks)),
                                    total_bytes=total_bytes,
                                    video_width=width,
                                    video_height=height,
                                    video_duration_ms=duration_ms,
                                    stages_completed=stages_completed,
                                    error_message=f"Stage 3b TOS slice {bad_chunk.part_number} rejected: HTTP {bad_resp.status_code} ({bad_json})",
                                    duration_sec=_elapsed_sec(),
                                    raw_publish_response=bad_json,
                                )
                    finally:
                        if slice_pool is not None:
                            slice_pool.shutdown(wait=True)

                    if failover_to_next_node:
                        continue
                    break

                base_tos_url = f"https://{upload_host}/upload/v1/{store_uri}"
                part_tokens = [part_tokens_by_num[c.part_number] for c in slices]
                part_info_str = ",".join(part_tokens)

                if try_batch_finish and upload_id:
                    batch_id = str(uuid.uuid4())
                    bf_url = build_tos_batch_finish_url(
                        base_tos_url,
                        upload_mode=eff_upload_mode,
                        batch_id=batch_id,
                        upload_id=upload_id,
                    )
                    bf_sig = self._sign_tos_gorgon_headers([bf_url], is_web_space=False)[0]
                    hw_codec = VideoPublishHardwareCodecEnricher.select_hardware_video_codec(self.sdk.profile)
                    mm_json = build_multi_media_data(
                        profile=self.sdk.profile,
                        video_meta={**meta, "width": width, "height": height, "duration_ms": duration_ms},
                        creation_id=creation_id,
                        vid=vid,
                        total_bytes=total_bytes,
                        from_group_id=str(getattr(self.sdk, "_last_seen_aweme_id", "") or ""),
                        shoot_way="upload",
                        hw_codec=hw_codec,
                        user_id=str(getattr(self.sdk, "user_id", "") or ""),
                        device_id=str(getattr(self.sdk, "device_id", "") or ""),
                        aid=int(getattr(self.sdk.client, "aid", 1233) or 1233),
                    )
                    bf_body_dict = build_batch_finish_payload(
                        vid=vid,
                        store_uri=store_uri,
                        upload_id=upload_id,
                        part_info=part_info_str,
                        session_key=session_key,
                        multi_media_data_json=mm_json,
                        snapshot_time=float(task.cover_tsp),
                        sts2_secret=str(getattr(sts2_auth, "secret_access_key", "") or ""),
                        sts2_token=str(getattr(sts2_auth, "session_token", "") or ""),
                    )
                    bf_body_bytes = json.dumps(bf_body_dict, separators=(",", ":")).encode("utf-8")
                    bf_base_hdrs: dict[str, str] = {
                        "Host": upload_host,
                        "Authorization": store_auth,
                        "Content-Type": "application/json; charset=utf-8",
                        "X-Upload-With-PostUpload": "1",
                        "Cookie": "",
                        **bf_sig,
                    }
                    if getattr(sts2_auth, "session_token", ""):
                        bf_base_hdrs["X-Amz-Security-Token"] = str(sts2_auth.session_token)
                    bf_headers = self._mobile_vod_headers(
                        bf_base_hdrs,
                        file_type="video",
                        space_name=sts2_auth.space_name,
                        is_tos_upload=True,
                        is_web_space=False,
                    )
                    try:
                        bf_resp = self._dispatch_tos_with_retry(
                            method="POST",
                            url=bf_url,
                            headers=bf_headers,
                            body=bf_body_bytes,
                            timeout_sec=30.0,
                        )
                        bf_json = bf_resp.json_data if isinstance(bf_resp.json_data, dict) else {}
                        parsed_bf = (
                            parse_batch_finish_response(bf_json, fallback_vid=vid)
                            if bf_resp.status_code == 200
                            else None
                        )
                        if parsed_bf is not None:
                            batch_finish_committed = True
                            commit_json = bf_json
                            committed = parsed_bf
                        else:
                            import logging as _logging

                            _bf_data = bf_json.get("data") if isinstance(bf_json.get("data"), dict) else {}
                            _bf_msg = redact_lease_tokens(str(bf_json.get("message") or bf_json.get("msg") or ""))
                            _logging.getLogger(__name__).warning(
                                "Stage 3c TOS batch_finish fallback (http=%s code=%s msg=%s keys=%s); using phase=finish + CommitUploadInner",
                                bf_resp.status_code,
                                bf_json.get("code"),
                                _bf_msg,
                                sorted(_bf_data.keys()) if _bf_data else sorted(bf_json.keys()),
                            )
                    except Exception as bf_exc:
                        import logging as _logging

                        _logging.getLogger(__name__).warning(
                            "Stage 3c TOS batch_finish error (%s); falling back to phase=finish + CommitUploadInner",
                            redact_lease_tokens(str(bf_exc)),
                        )

                if not batch_finish_committed:
                    fin_url = build_tos_finish_url(
                        base_tos_url,
                        upload_mode=eff_upload_mode,
                        upload_id=upload_id,
                    )
                    fin_sig = self._sign_tos_gorgon_headers([fin_url], is_web_space=is_web_space)[0]
                    fin_headers: dict[str, str] = self._mobile_vod_headers(
                        {
                            "Host": upload_host,
                            "Authorization": store_auth,
                            "Content-Type": "text/plain;charset=UTF-8",
                            "Cookie": "",
                            **fin_sig,
                        },
                        file_type="video",
                        space_name=sts2_auth.space_name,
                        is_tos_upload=True,
                        is_web_space=is_web_space,
                    )
                    fin_body = part_info_str.encode("utf-8")
                    fin_resp = self._dispatch_tos_with_retry(
                        method="POST",
                        url=fin_url,
                        headers=fin_headers,
                        body=fin_body,
                        timeout_sec=30.0,
                    )
                    fin_json = fin_resp.json_data if isinstance(fin_resp.json_data, dict) else {}
                    fin_code = fin_json.get("code")
                    if fin_resp.status_code not in (200, 201, 204, 206) or (
                        fin_code is not None and int(fin_code) != 2000
                    ):
                        return VideoUploadResult(
                            success=False,
                            video_id=vid,
                            creation_id=creation_id,
                            upload_host=upload_host,
                            tos_key=store_uri,
                            slice_count=len(slices),
                            total_bytes=total_bytes,
                            video_width=width,
                            video_height=height,
                            video_duration_ms=duration_ms,
                            stages_completed=stages_completed,
                            error_message=f"Stage 3c TOS finish rejected: HTTP {fin_resp.status_code} ({fin_json})",
                            duration_sec=_elapsed_sec(),
                            raw_publish_response=fin_json,
                        )

            stages_completed.append("transfer_tos_slices")
            tos_upload_dur = max(0.01, round(time.perf_counter() - tos_t0, 2))

            # --- LIVE STAGE 4: VOD `CommitUploadInner` (skipped if `batch_finish` already returned `video_meta`) ---
            if batch_finish_committed:
                stages_completed.append("batch_finish_commit")
            else:
                _commit_resp, commit_json, committed, err_str = self._commit_vod_upload_inner(
                    session_key=session_key,
                    fallback_vid=vid,
                    sts2_auth=sts2_auth,
                    vod_host=vod_host,
                    is_web_space=is_web_space,
                )
                if committed is None and "video not found" in err_str.lower() and direct_chunk0 is not None:
                    for alt_node in candidate_tcp_nodes[direct_node_idx + 1 :]:
                        alt_resp, _alt_json, alt_exc = self._send_single_shot_tos_node(
                            alt_node,
                            direct_chunk0,
                            sts2_auth=sts2_auth,
                            is_web_space=is_web_space,
                            base_slice_timeout=base_slice_timeout,
                        )
                        if alt_exc is not None or not self._is_tos_direct_response_ok(alt_resp):
                            continue
                        alt_vid = str(alt_node.get("vid") or vid)
                        alt_host = str(alt_node.get("upload_host") or upload_host)
                        alt_uri = str(alt_node.get("store_uri") or store_uri)
                        alt_skey = str(alt_node.get("session_key") or session_key)
                        _commit_resp, commit_json, committed, err_str = self._commit_vod_upload_inner(
                            session_key=alt_skey,
                            fallback_vid=alt_vid,
                            sts2_auth=sts2_auth,
                            vod_host=vod_host,
                            is_web_space=is_web_space,
                        )
                        if committed is not None:
                            vid = alt_vid
                            upload_host = alt_host
                            store_uri = alt_uri
                            session_key = alt_skey
                            break
                if committed is None:
                    return VideoUploadResult(
                        success=False,
                        video_id=vid,
                        creation_id=creation_id,
                        upload_host=upload_host,
                        tos_key=store_uri,
                        slice_count=len(slices),
                        total_bytes=total_bytes,
                        video_width=width,
                        video_height=height,
                        video_duration_ms=duration_ms,
                        stages_completed=stages_completed,
                        error_message=f"Stage 4 CommitUploadInner failed: {err_str}",
                        duration_sec=_elapsed_sec(),
                        raw_publish_response=commit_json,
                    )

            final_vid = committed["video_id"] or vid
            raw_cover_uri = str(committed["video_cover_uri"] or "").strip()
            cover_uri = "" if (raw_cover_uri == store_uri or re.search(r"-(?:v|ve|vod)-", raw_cover_uri.split("/")[0])) else raw_cover_uri
            v_meta = committed["video_meta"]
            if int(v_meta.get("Width") or 0) > 0 and int(v_meta.get("Height") or 0) > 0:
                width = int(v_meta["Width"])
                height = int(v_meta["Height"])
            committed_bitrate = int(v_meta.get("Bitrate") or 0)
            committed_fps = float(v_meta.get("Fps") or 0)
            if float(v_meta.get("Duration") or 0) > 0:
                duration_ms = int(round(float(v_meta["Duration"]) * 1000.0))

            self._emit_progress(
                progress_callback,
                stage_index=4,
                stage_name="commit_vod_upload",
                percent=85.0,
                bytes_uploaded=total_bytes,
                total_bytes=total_bytes,
                video_id=final_vid,
                message=f"Committed VOD asset Vid={final_vid} (cover_uri={cover_uri or 'auto'})",
            )
            stages_completed.append("commit_vod_upload")

            if task.upload_binary_only:
                return VideoUploadResult(
                    success=True,
                    video_id=final_vid,
                    creation_id=creation_id,
                    upload_host=upload_host,
                    tos_key=store_uri,
                    video_cover_uri=cover_uri,
                    slice_count=len(slices),
                    total_bytes=total_bytes,
                    video_width=width,
                    video_height=height,
                    video_duration_ms=duration_ms,
                    stages_completed=stages_completed,
                    duration_sec=_elapsed_sec(),
                    raw_publish_response=commit_json,
                )

            if not cover_uri and task.upload_poster:
                from pathlib import Path as _Path

                active_file = (
                    _Path(sanitized.path)
                    if (sanitized is not None and getattr(sanitized, "path", None))
                    else (_Path(task.video_path) if task.video_path else None)
                )
                if active_file is not None and active_file.is_file():
                    try:
                        poster_bytes = extract_video_poster_bytes(active_file, seek_sec=task.cover_tsp)
                        if poster_bytes:
                            img_sts2_auth = (
                                self.sdk.video_uploader.parse_image_authkey_response(auth_json)
                                or sts2_auth
                            )
                            uploaded_poster = self.upload_poster_image_to_vod(
                                img_sts2_auth,
                                poster_bytes,
                                vod_host=vod_host,
                            )
                            if uploaded_poster and not re.search(
                                r"-(?:v|ve|vod)-",
                                uploaded_poster.split("/")[0],
                            ):
                                cover_uri = uploaded_poster
                    except Exception as poster_exc:
                        import logging as _logging

                        _logging.getLogger(__name__).warning("Best-effort poster upload skipped: %s", poster_exc)

            if batch_finish_committed and not cover_uri:
                cover_uri = "null"

            # --- LIVE STAGE 5: Feed Publication (`/aweme/v1/create/aweme/` or `/tiktok/web/project/post/v1/`) ---
            use_web_post = task.use_studio_web_publish or used_studio_auth
            content_check_id = ""
            if task.run_content_precheck and use_web_post:
                try:
                    pre_req = self.sdk.studio_analytics_suite.prepare_content_precheck_create(
                        creation_id,
                        video_id=final_vid,
                    )
                    pre_resp = self.sdk.client.execute(pre_req)
                    pre_json = pre_resp.json_data if isinstance(pre_resp.json_data, dict) else {}
                    content_check_id = str(
                        pre_json.get("content_check_id")
                        or (pre_json.get("check_result") or {}).get("content_check_id")
                        or ""
                    )
                except Exception:
                    content_check_id = ""

            if not use_web_post:
                self._sleep_post_commit(task.post_commit_dwell_range)

            eff_bitrate = committed_bitrate if committed_bitrate > 0 else int(meta.get("bitrate") or 0)
            eff_fps = (
                int(round(committed_fps))
                if committed_fps > 0
                else int(round(float(meta.get("fps") or 0)))
            )
            spec = self.build_extended_publish_spec(
                task,
                video_id=final_vid,
                video_cover_uri=cover_uri,
                video_meta={
                    "width": width,
                    "height": height,
                    "duration_ms": duration_ms,
                    "bitrate": eff_bitrate,
                    "fps": eff_fps,
                },
                creation_id=creation_id,
                upload_dur_sec=tos_upload_dur,
            )

            if task.emit_applog_precondition and not use_web_post:
                try:
                    dev_score = float(VideoPublishHardwareCodecEnricher.compute_bytebench_device_score(self.sdk.profile))
                    events = self.sdk.applog_precondition.build_video_publish_chain(
                        video_id=final_vid,
                        creation_id=creation_id,
                        duration_ms=duration_ms,
                        cover_tsp=spec.cover_tsp,
                        privacy=int(spec.privacy),
                        is_hash_tag=spec.is_hash_tag,
                        hw_codec=spec.video_codec,
                        device_score=dev_score,
                        upload_elapsed_ms=int((time.perf_counter() - upload_flow_t0) * 1000),
                        shoot_way=spec.shoot_way,
                    )
                    self.sdk.send_app_log(events, encrypt=True)
                except Exception as applog_exc:
                    import logging as _logging

                    _logging.getLogger(__name__).warning("Pre-publish AppLog dispatch warning: %s", applog_exc)

            pub_json: dict[str, Any] = {}
            pub_status_http = 0
            pub_resp_obj: ApiResponse | None = None

            try:
                if not use_web_post:
                    if (time.perf_counter() - upload_flow_t0) >= 60.0:
                        tg_refresh = getattr(self.sdk, "ensure_ticket_guard_ready", None)
                        if callable(tg_refresh):
                            try:
                                tg_refresh("create_aweme")
                            except Exception as tg_exc:
                                import logging as _logging

                                _logging.getLogger(__name__).warning(
                                    "Pre-Stage5 TicketGuard refresh warning: %s",
                                    redact_lease_tokens(str(tg_exc)),
                                )
                    create_form = self.sdk.video_uploader.build_create_aweme_form_payload(spec)
                    create_form["creation_id"] = creation_id
                    pub_resp = self.sdk.call_catalog("create_aweme", payload=create_form)
                    pub_resp_obj = pub_resp
                    pub_status_http = pub_resp.status_code
                    pub_json = pub_resp.json_data if isinstance(pub_resp.json_data, dict) else {}
                    if used_studio_auth and (pub_json.get("status_code") in (8, 2483, 2484) or not extract_published_aweme_id(pub_json)):
                        use_web_post = True

                if use_web_post and not extract_published_aweme_id(pub_json):
                    studio_body = self.build_studio_web_post_payload(
                        task,
                        video_id=final_vid,
                        creation_id=creation_id,
                        poster_uri=cover_uri,
                        content_check_id=content_check_id,
                        video_meta={"width": width, "height": height, "duration_ms": duration_ms},
                    )
                    web_pub_resp = self.sdk.call_catalog(
                        "studio_web_project_post_v1",
                        params={"app_name": "tiktok_web", "channel": "tiktok_web", "device_platform": "web", "aid": "1988"},
                        payload=studio_body,
                    )
                    pub_resp_obj = web_pub_resp
                    pub_status_http = web_pub_resp.status_code
                    if isinstance(web_pub_resp.json_data, dict):
                        pub_json = web_pub_resp.json_data
            except Exception as exc:
                from .transport_pipeline import format_transport_error_detail

                err_code, err_text = format_transport_error_detail(
                    exc,
                    proxy_active=bool(getattr(self.sdk.client, "proxy", None)),
                )
                return VideoUploadResult(
                    success=False,
                    video_id=final_vid,
                    aweme_id="",
                    creation_id=creation_id,
                    upload_host=upload_host,
                    tos_key=store_uri,
                    video_cover_uri=cover_uri,
                    content_check_id=content_check_id,
                    slice_count=len(slices),
                    total_bytes=total_bytes,
                    video_width=width,
                    video_height=height,
                    video_duration_ms=duration_ms,
                    is_scheduled=task.schedule_time > 0,
                    is_ambiguous=True,
                    stages_completed=stages_completed,
                    error_code=err_code,
                    error_message=f"Stage 5 publish transport error (ambiguous): {err_text}",
                    duration_sec=_elapsed_sec(),
                    raw_publish_response=pub_json,
                )

            aweme_id = extract_published_aweme_id(pub_json)
            root_code = pub_json.get("status_code")
            status_msg = str(pub_json.get("status_msg") or pub_json.get("message") or "")

            if aweme_id and root_code in (0, "0", None):
                telemetry = extract_publish_moderation_telemetry(pub_json)
                real_share_url = str(
                    telemetry.get("share_url") or f"https://www.tiktok.com/@tiktok/video/{aweme_id}"
                )
                stages_completed.append("publish_to_feed")
                if not use_web_post and task.emit_post_publish_stage6:
                    self._sleep_post_publish(task.post_publish_dwell_range)
                    stage6_ok = True
                    try:
                        self.sdk.call_catalog("user_profile_self")
                    except Exception as prof_exc:
                        stage6_ok = False
                        import logging as _logging

                        _logging.getLogger(__name__).warning("Stage 6 user_profile_self warning: %s", redact_lease_tokens(str(prof_exc)))
                    try:
                        finish_events = self.sdk.applog_precondition.build_video_publish_finish_events(
                            aweme_id=aweme_id,
                            creation_id=creation_id,
                            video_id=final_vid,
                            duration_ms=duration_ms,
                            privacy=int(spec.privacy),
                            shoot_way=spec.shoot_way,
                        )
                        self.sdk.send_app_log(finish_events, encrypt=True)
                    except Exception as app_exc:
                        stage6_ok = False
                        import logging as _logging

                        _logging.getLogger(__name__).warning("Stage 6 app_log warning: %s", redact_lease_tokens(str(app_exc)))
                    if stage6_ok:
                        stages_completed.append("post_publish_sync")
                self._emit_progress(
                    progress_callback,
                    stage_index=5,
                    stage_name="publish_to_feed",
                    percent=100.0,
                    bytes_uploaded=total_bytes,
                    total_bytes=total_bytes,
                    video_id=final_vid,
                    message=f"Published video aweme_id={aweme_id}",
                )
                return VideoUploadResult(
                    success=True,
                    video_id=final_vid,
                    aweme_id=aweme_id,
                    share_url=real_share_url,
                    creation_id=creation_id,
                    upload_host=upload_host,
                    tos_key=store_uri,
                    video_cover_uri=cover_uri,
                    content_check_id=content_check_id,
                    slice_count=len(slices),
                    total_bytes=total_bytes,
                    video_width=width,
                    video_height=height,
                    video_duration_ms=duration_ms,
                    is_scheduled=task.schedule_time > 0,
                    is_ambiguous=False,
                    in_reviewing=bool(telemetry.get("in_reviewing")),
                    moderation_telemetry=dict(telemetry),
                    stages_completed=stages_completed,
                    duration_sec=_elapsed_sec(),
                    raw_publish_response=pub_json,
                )

            explicit_rejection = (root_code not in (0, "0", None)) or (400 <= pub_status_http < 500)
            err_code, is_cap, is_rl, is_exp = self._classify_error_flags(pub_status_http, pub_json, status_msg)
            diag_map: dict[str, Any] = {}
            diag_parts: list[str] = []
            if pub_resp_obj is not None:
                raw_b = getattr(pub_resp_obj, "body", b"") or b""
                low_h = {str(k).lower(): str(v).strip() for k, v in (getattr(pub_resp_obj, "headers", None) or {}).items()}
                diag_map["body_len"] = len(raw_b)
                diag_parts.append(f"body_len={len(raw_b)}")
                for hdr_k, label in (
                    ("tt_orcas_res", "orcas"),
                    ("x-tt-passport-ztis", "ztis"),
                    ("tt-ticket-guard-result", "tg_res"),
                    ("tt-idc-switch", "idc"),
                    ("content-type", "ct"),
                    ("content-encoding", "ce"),
                    ("x-tt-logid", "logid"),
                ):
                    hv = low_h.get(hdr_k, "")
                    if hv:
                        safe_hv = redact_lease_tokens(hv.splitlines()[0][:64])
                        diag_map[label] = safe_hv
                        diag_parts.append(f"{label}={safe_hv}")
                if raw_b and root_code is None:
                    snip = redact_lease_tokens(raw_b[:120].decode("utf-8", errors="replace")).replace("\n", " ").strip()
                    if snip:
                        diag_map["body_head"] = snip
            diag_suffix = f", {', '.join(diag_parts)}" if diag_parts else ""
            raw_out = dict(pub_json)
            if diag_map:
                raw_out["_stage5_diag"] = diag_map
            return VideoUploadResult(
                success=False,
                video_id=final_vid,
                aweme_id="",
                creation_id=creation_id,
                upload_host=upload_host,
                tos_key=store_uri,
                video_cover_uri=cover_uri,
                content_check_id=content_check_id,
                slice_count=len(slices),
                total_bytes=total_bytes,
                video_width=width,
                video_height=height,
                video_duration_ms=duration_ms,
                is_scheduled=task.schedule_time > 0,
                is_ambiguous=not explicit_rejection,
                stages_completed=stages_completed,
                error_message=(
                    f"Stage 5 publish {'rejected' if explicit_rejection else 'unconfirmed'} after VOD commit "
                    f"(Vid={final_vid}, HTTP={pub_status_http}, status_code={root_code}, msg={status_msg}{diag_suffix})"
                ),
                error_code=err_code,
                captcha_required=is_cap,
                rate_limited=is_rl,
                session_expired=is_exp,
                duration_sec=_elapsed_sec(),
                raw_publish_response=raw_out,
            )
        finally:
            if media_future is not None:
                def _cleanup_late(fut: Any) -> None:
                    try:
                        _, _, late_sanitized = fut.result()
                        if late_sanitized is not None:
                            late_sanitized.cleanup()
                    except Exception:
                        pass

                try:
                    _, _, late_sanitized = media_future.result(timeout=5.0)
                    if late_sanitized is not None:
                        late_sanitized.cleanup()
                except TimeoutError:
                    media_future.add_done_callback(_cleanup_late)
                except Exception:
                    pass
            if media_executor is not None:
                media_executor.shutdown(wait=False)
            if sanitized is not None:
                sanitized.cleanup()


# ============================================================================
# 17. GROUP 3: MULTI-ACCOUNT FARM MANAGER, NURTURE TRUST LADDER, 4G/5G PROXY
#     POOL, PARALLEL BATCH ORCHESTRATOR & PROMETHEUS TELEMETRY EXPORTER
#     (`tiktok_account_farm_manager.py` + `tiktok_nurture_engine.py` +
#      `tiktok_proxy_pool_manager.py` + `tiktok_batch_orchestrator.py` +
#      `tiktok_farm_telemetry_exporter.py`)
# ============================================================================

_CANARY_SESSION_PREFIX: Final[str] = "CANARY_"
_DEFAULT_PROXY_MAX_FAILURES: Final[int] = 3
_PROMETHEUS_METRIC_PREFIX: Final[str] = "androiky_tiktok"


class AccountHealthStatus(str, Enum):
    """Lifecycle and operational health state of a managed TikTok account in the farm."""

    ACTIVE = "active"
    CHALLENGED = "challenged"
    EXPIRED = "expired"
    RATE_LIMITED = "rate_limited"
    SUSPENDED = "suspended"


@dataclass(slots=True)
class FarmAccountProfile:
    """Isolated security slot containing credentials, hardware DNA, and proxy assignment for an account."""

    account_id: str
    username: str
    session_id: str
    device_id: str = ""
    passport_csrf: str = ""
    store_sec_uid: str = ""
    device_brand: str = "samsung"
    device_model: str = "SM-S928B"
    android_id: str = ""
    region: str = "US"
    assigned_proxy: str = ""
    status: AccountHealthStatus = AccountHealthStatus.ACTIVE
    last_status_reason: str = ""
    total_actions: int = 0
    trust_score: int = 0
    warmup_stage: int = 0
    last_active_time: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["status"] = self.status.value
        return out


class TikTokAccountFarmManager:
    """Manages an automated multi-account TikTok farm with 5-layer isolation, SQLite `DeviceStore`
    synchronization, and zero canary token leakage (`tiktok_account_farm_manager.py`)."""

    def __init__(self, sdk: TikTokSDK | None = None, *, store: DeviceStore | None = None) -> None:
        import threading

        self.sdk = sdk
        self.store = store or (sdk.store if sdk is not None else None)
        self._lock = threading.RLock()
        self._accounts: dict[str, FarmAccountProfile] = {}
        if self.store is not None:
            self.sync_from_device_store()

    def sync_from_device_store(self) -> int:
        """Import all authenticated/registered devices and tenant bindings from SQLite `DeviceStore`."""
        if self.store is None:
            return 0
        imported = 0
        with self._lock:
            tenants_by_did: dict[str, dict[str, Any]] = {}
            for t in self.store.list_tenants():
                did = str(t.get("device_id") or "")
                if did:
                    tenants_by_did[did] = t
            for dev in self.store.list_devices():
                did = dev.registration.device_id
                if not did:
                    continue
                t_info = tenants_by_did.get(did, {})
                sess = (
                    dev.session_key
                    or dev.cookies.get("sessionid")
                    or dev.cookies.get("sid_tt")
                    or (dev.x_tt_token[:32] if dev.x_tt_token else "")
                )
                if not sess:
                    continue
                acc_id = str(t_info.get("account_id") or dev.cookies.get("uid_tt") or did)
                uname = str(t_info.get("username") or f"user_{did[-6:]}")
                st_str = str(dev.status or "active").lower()
                if "challenge" in st_str:
                    st_enum = AccountHealthStatus.CHALLENGED
                elif "ban" in st_str or "suspend" in st_str:
                    st_enum = AccountHealthStatus.SUSPENDED
                elif "expire" in st_str:
                    st_enum = AccountHealthStatus.EXPIRED
                else:
                    st_enum = AccountHealthStatus.ACTIVE
                self._accounts[acc_id] = FarmAccountProfile(
                    account_id=acc_id,
                    username=uname,
                    session_id=sess,
                    device_id=did,
                    passport_csrf=dev.passport_csrf_token or dev.cookies.get("passport_csrf_token", ""),
                    store_sec_uid=str(t_info.get("sec_user_id") or ""),
                    device_brand=dev.profile.device_brand,
                    device_model=dev.profile.device_model,
                    android_id=dev.profile.openudid,
                    region=dev.profile.region,
                    assigned_proxy=dev.proxy or "",
                    status=st_enum,
                    total_actions=dev.api_call_count,
                    trust_score=dev.trust_score,
                    warmup_stage=dev.warmup_stage,
                    last_active_time=dev.last_used_at,
                )
                imported += 1
        return imported

    @property
    def total_accounts(self) -> int:
        with self._lock:
            return len(self._accounts)

    def register_account(self, profile: FarmAccountProfile) -> bool:
        if not profile or not profile.account_id or not profile.session_id:
            return False
        with self._lock:
            self._accounts[profile.account_id] = profile
            return True

    def remove_account(self, account_id: str) -> bool:
        with self._lock:
            return bool(self._accounts.pop(account_id, None))

    def get_account(self, account_id: str) -> FarmAccountProfile | None:
        with self._lock:
            return self._accounts.get(account_id)

    def update_status(self, account_id: str, status: AccountHealthStatus, reason: str = "") -> bool:
        with self._lock:
            acc = self._accounts.get(account_id)
            if not acc:
                return False
            acc.status = status
            acc.last_status_reason = reason
            acc.last_active_time = time.time()
            if self.store is not None and acc.device_id:
                try:
                    self.store.set_status(acc.device_id, status.value)
                except Exception:
                    pass
            return True

    def get_account_status(self, account_id: str) -> AccountHealthStatus | None:
        with self._lock:
            acc = self._accounts.get(account_id)
            return acc.status if acc else None

    def list_active_accounts(self) -> list[FarmAccountProfile]:
        with self._lock:
            return [acc for acc in self._accounts.values() if acc.status == AccountHealthStatus.ACTIVE]

    def list_all_accounts(self) -> list[FarmAccountProfile]:
        with self._lock:
            return list(self._accounts.values())

    def record_action(self, account_id: str) -> None:
        with self._lock:
            acc = self._accounts.get(account_id)
            if acc:
                acc.total_actions += 1
                acc.last_active_time = time.time()

    def detect_canary_leakage(self) -> bool:
        """Verify cross-slot isolation by inspecting for duplicate `CANARY_` session tokens."""
        with self._lock:
            seen_tokens: set[str] = set()
            for acc in self._accounts.values():
                if acc.session_id.startswith(_CANARY_SESSION_PREFIX):
                    if acc.session_id in seen_tokens:
                        return True
                    seen_tokens.add(acc.session_id)
            return False


class AccountNurtureTier(str, Enum):
    """Trust tiers dictating permitted engagement actions (`tiktok_nurture_engine.py:16-22`)."""

    UNVERIFIED = "unverified"  # Score: 0 - 29
    WARMING = "warming"        # Score: 30 - 69
    MATURE = "mature"          # Score: 70 - 100


class NurtureActionType(str, Enum):
    """Granular platform interaction types (`tiktok_nurture_engine.py:24-33`)."""

    DWELL_WATCH = "dwell_watch"
    READ_COMMENTS = "read_comments"
    LIKE = "like"
    COMMENT = "comment"
    COLLECT = "collect"
    FOLLOW = "follow"


TIER_PERMISSIONS: Final[dict[AccountNurtureTier, set[NurtureActionType]]] = {
    AccountNurtureTier.UNVERIFIED: {
        NurtureActionType.DWELL_WATCH,
        NurtureActionType.READ_COMMENTS,
    },
    AccountNurtureTier.WARMING: {
        NurtureActionType.DWELL_WATCH,
        NurtureActionType.READ_COMMENTS,
        NurtureActionType.LIKE,
    },
    AccountNurtureTier.MATURE: {
        NurtureActionType.DWELL_WATCH,
        NurtureActionType.READ_COMMENTS,
        NurtureActionType.LIKE,
        NurtureActionType.COMMENT,
        NurtureActionType.COLLECT,
        NurtureActionType.FOLLOW,
    },
}


class TikTokAccountNurtureEngine:
    """Manages SQLite-persisted account trust levels, warming tiers, and interaction permission gates
    (`tiktok_nurture_engine.py`), synchronized with `DeviceStore`."""

    def __init__(
        self,
        db_path: str | Any = DEFAULT_DB_PATH,
        *,
        store: DeviceStore | None = None,
    ) -> None:
        from pathlib import Path

        p_db = Path(db_path)
        if str(db_path) != ":memory:":
            try:
                p_db.parent.mkdir(parents=True, exist_ok=True)
                self._db_path = str(p_db)
            except Exception:
                self._db_path = ":memory:"
        else:
            self._db_path = ":memory:"
        self.store = store
        try:
            self._init_db()
        except Exception:
            self._db_path = ":memory:"
            self._init_db()

    def _init_db(self) -> None:
        import sqlite3

        conn = sqlite3.connect(self._db_path)
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS account_nurture_lifecycle (
                    account_id TEXT PRIMARY KEY,
                    trust_score INTEGER NOT NULL DEFAULT 0,
                    clean_sessions_count INTEGER NOT NULL DEFAULT 0,
                    challenges_count INTEGER NOT NULL DEFAULT 0,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    def get_trust_score(self, account_id: str) -> int:
        import sqlite3

        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                "SELECT trust_score FROM account_nurture_lifecycle WHERE account_id = ?",
                (account_id,),
            ).fetchone()
            if row is not None:
                return int(row["trust_score"])
        finally:
            conn.close()
        if self.store is not None:
            dev = self.store.get(account_id)
            if dev is not None:
                return int(dev.trust_score)
        return 0

    def get_account_tier(self, account_id: str) -> AccountNurtureTier:
        score = self.get_trust_score(account_id)
        if score < 30:
            return AccountNurtureTier.UNVERIFIED
        if score < 70:
            return AccountNurtureTier.WARMING
        return AccountNurtureTier.MATURE

    def can_execute_action(self, account_id: str, action: NurtureActionType | str) -> bool:
        act = NurtureActionType(action) if isinstance(action, str) else action
        tier = self.get_account_tier(account_id)
        return act in TIER_PERMISSIONS.get(tier, set())

    def record_clean_dwell_session(self, account_id: str, dwell_seconds: int = 30) -> int:
        import sqlite3

        bonus = 10 if dwell_seconds >= 20 else 5
        conn = sqlite3.connect(self._db_path)
        try:
            conn.execute(
                """
                INSERT INTO account_nurture_lifecycle (account_id, trust_score, clean_sessions_count)
                VALUES (?, ?, 1)
                ON CONFLICT(account_id) DO UPDATE SET
                    trust_score = MIN(100, trust_score + ?),
                    clean_sessions_count = clean_sessions_count + 1,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (account_id, bonus, bonus),
            )
            conn.commit()
        finally:
            conn.close()
        if self.store is not None:
            try:
                if self.store.get(account_id) is not None:
                    self.store.update_trust(account_id, delta=bonus, event="clean_dwell_session")
            except Exception:
                pass
        return self.get_trust_score(account_id)

    def record_challenge_incident(self, account_id: str) -> int:
        import sqlite3

        penalty = 25
        conn = sqlite3.connect(self._db_path)
        try:
            conn.execute(
                """
                INSERT INTO account_nurture_lifecycle (account_id, trust_score, challenges_count)
                VALUES (?, 0, 1)
                ON CONFLICT(account_id) DO UPDATE SET
                    trust_score = MAX(0, trust_score - ?),
                    challenges_count = challenges_count + 1,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (account_id, penalty),
            )
            conn.commit()
        finally:
            conn.close()
        if self.store is not None:
            try:
                if self.store.get(account_id) is not None:
                    self.store.update_trust(account_id, delta=-penalty, event="challenge_incident")
            except Exception:
                pass
        return self.get_trust_score(account_id)


class ProxyRotationStrategy(str, Enum):
    """Proxy selection and IP rotation strategy (`tiktok_proxy_pool_manager.py:14-21`)."""

    ROUND_ROBIN = "round_robin"
    SESSION_STICKY = "session_sticky"
    LEAST_LOADED = "least_loaded"
    GEO_AFFINITY = "geo_affinity"


@dataclass(slots=True)
class ProxyServerNode:
    """Managed mobile 4G/5G or residential proxy endpoint (`tiktok_proxy_pool_manager.py:24-46`)."""

    proxy_id: str
    host: str
    port: int
    username: str = ""
    password: str = ""
    protocol: str = "http"
    region: str = "US"
    max_failures: int = _DEFAULT_PROXY_MAX_FAILURES
    consecutive_failures: int = 0
    is_quarantined: bool = False
    total_requests: int = 0
    last_rotation_time: float = field(default_factory=time.time)

    @property
    def url(self) -> str:
        if self.username and self.password:
            return f"{self.protocol}://{self.username}:{self.password}@{self.host}:{self.port}"
        return f"{self.protocol}://{self.host}:{self.port}"

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["url"] = self.url
        return out


class TikTokProxyPoolManager:
    """Enterprise 4G/5G mobile proxy pool orchestrator with auto-failover, sticky session binding,
    and dynamic IP rotation (`tiktok_proxy_pool_manager.py`)."""

    def __init__(
        self,
        strategy: ProxyRotationStrategy = ProxyRotationStrategy.ROUND_ROBIN,
    ) -> None:
        import threading

        self._strategy = strategy
        self._lock = threading.Lock()
        self._proxies: dict[str, ProxyServerNode] = {}
        self._rr_index: int = 0
        self._sticky_sessions: dict[str, str] = {}

    @property
    def pool_size(self) -> int:
        with self._lock:
            return len(self._proxies)

    @property
    def active_proxies(self) -> list[str]:
        with self._lock:
            return [p.proxy_id for p in self._proxies.values() if not p.is_quarantined]

    @property
    def quarantined_proxies(self) -> list[str]:
        with self._lock:
            return [p.proxy_id for p in self._proxies.values() if p.is_quarantined]

    def list_nodes(self) -> list[ProxyServerNode]:
        with self._lock:
            return list(self._proxies.values())

    def add_proxy(self, node: ProxyServerNode) -> bool:
        if not node or not node.proxy_id or not node.host or node.port <= 0:
            return False
        with self._lock:
            self._proxies[node.proxy_id] = node
            return True

    def remove_proxy(self, proxy_id: str) -> bool:
        with self._lock:
            return bool(self._proxies.pop(proxy_id, None))

    def _select_candidate(self, candidates: list[ProxyServerNode]) -> ProxyServerNode | None:
        if not candidates:
            return None
        if self._strategy == ProxyRotationStrategy.LEAST_LOADED:
            return min(candidates, key=lambda p: p.total_requests)
        self._rr_index = (self._rr_index + 1) % len(candidates)
        return candidates[self._rr_index]

    def get_proxy(
        self,
        preferred_region: str | None = None,
        session_key: str | None = None,
    ) -> ProxyServerNode | None:
        with self._lock:
            candidates = [p for p in self._proxies.values() if not p.is_quarantined]
            if not candidates:
                return None
            if session_key and self._strategy == ProxyRotationStrategy.SESSION_STICKY:
                pinned_id = self._sticky_sessions.get(session_key)
                if pinned_id and pinned_id in self._proxies and not self._proxies[pinned_id].is_quarantined:
                    node = self._proxies[pinned_id]
                    node.total_requests += 1
                    return node
            if preferred_region:
                regional = [p for p in candidates if p.region.upper() == preferred_region.upper()]
                if regional:
                    candidates = regional
            selected = self._select_candidate(candidates)
            if selected and session_key:
                self._sticky_sessions[session_key] = selected.proxy_id
            if selected:
                selected.total_requests += 1
            return selected

    def record_success(self, proxy_id: str) -> None:
        with self._lock:
            node = self._proxies.get(proxy_id)
            if node:
                node.consecutive_failures = 0

    def record_failure(self, proxy_id: str) -> None:
        with self._lock:
            node = self._proxies.get(proxy_id)
            if not node:
                return
            node.consecutive_failures += 1
            if node.consecutive_failures >= node.max_failures:
                node.is_quarantined = True

    def trigger_ip_rotation(self, proxy_id: str, rotation_token: str | None = None) -> bool:
        del rotation_token
        with self._lock:
            node = self._proxies.get(proxy_id)
            if not node:
                return False
            node.last_rotation_time = time.time()
            node.consecutive_failures = 0
            node.is_quarantined = False
            return True


@dataclass(frozen=True, slots=True)
class BatchExecutionTask:
    """Action payload and tenant/device selector for a single batch account task (`tiktok_batch_orchestrator.py:38-46`)."""

    account_id: str
    action_type: str
    username: str = ""
    api_key: str = ""
    device_id: str = ""
    region: str = "US"
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class BatchTaskResult:
    """Outcome and telemetry for a single executed batch account task (`tiktok_batch_orchestrator.py:49-60`)."""

    account_id: str
    username: str
    success: bool
    category: str
    status_code: int
    latency_ms: float
    error: str | None = None
    exit_code: int = 0
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class BatchRunSummary:
    """Consolidated telemetry and error breakdown for an entire batch execution (`tiktok_batch_orchestrator.py:63-72`)."""

    total_tasks: int
    succeeded: int
    failed: int
    duration_sec: float
    results: list[BatchTaskResult]
    category_breakdown: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_tasks": self.total_tasks,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "duration_sec": self.duration_sec,
            "results": [r.to_dict() for r in self.results],
            "category_breakdown": dict(self.category_breakdown),
        }


class TikTokBatchOrchestrator:
    """Coordinates parallel multi-account batch execution bounded by a strict 1..4 worker pool
    (`Ironclad Rule #5` in `tiktok_batch_orchestrator.py`), backed by `TikTokSDK` and `DeviceStore`."""

    def __init__(
        self,
        sdk: TikTokSDK,
        *,
        max_workers: int = 2,
        delay_sec: float = 0.05,
    ) -> None:
        import threading

        self.sdk = sdk
        self.max_workers = max(1, min(int(max_workers), 4))
        self._delay_sec = max(0.0, float(delay_sec))
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def reset(self) -> None:
        self._stop_event.clear()

    def _execute_single_task(
        self,
        task: BatchExecutionTask,
        *,
        dry_run: bool = True,
    ) -> BatchTaskResult:
        t0 = time.perf_counter()
        if self._stop_event.is_set():
            return BatchTaskResult(
                account_id=task.account_id,
                username=task.username,
                success=False,
                category="CANCELLED",
                status_code=0,
                latency_ms=0.0,
                error="Batch run stopped by user",
                exit_code=1,
            )
        try:
            pms = dict(task.params or {})
            if dry_run:
                if task.action_type == "upload_video":
                    up_res = self.sdk.upload_video(
                        video_path=str(pms.get("video_path") or ""),
                        caption=str(pms.get("caption") or "Batch upload #tiktok"),
                        dry_run=True,
                    )
                    out_data = {"video_id": up_res.video_id, "aweme_id": up_res.aweme_id}
                else:
                    endpoint = task.action_type if task.action_type in ("feed", "user_profile_self", "creator_tools") else "feed"
                    req = self.sdk.prepare_catalog_request(endpoint, params={k: str(v) for k, v in pms.items()})
                    out_data = {"prepared_url": req["url"][:120], "has_x_argus": bool(req["headers"].get("x-argus"))}
                if self._delay_sec > 0:
                    time.sleep(self._delay_sec * (0.8 + 0.4 * random.random()))
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return BatchTaskResult(
                    account_id=task.account_id,
                    username=task.username,
                    success=True,
                    category="SUCCESS",
                    status_code=200,
                    latency_ms=elapsed_ms,
                    error=None,
                    exit_code=0,
                    data=out_data,
                )

            # Live execution via multi-tenant gateway or direct catalog call
            if task.api_key:
                gw_res = self.sdk.multi_tenant_gateway.dispatch_request(
                    api_key=task.api_key,
                    endpoint_name=task.action_type,
                    params={k: str(v) for k, v in pms.items()},
                    execute_live=True,
                )
                ok = bool(gw_res.get("success", False))
                st_code = int(gw_res.get("status_code") or (200 if ok else 401))
                cat = "SUCCESS" if ok else str(gw_res.get("error_category") or "AUTH_EXPIRED")
                err_str = None if ok else str(gw_res.get("error") or "Gateway dispatch failed")
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return BatchTaskResult(
                    account_id=task.account_id,
                    username=task.username,
                    success=ok,
                    category=cat,
                    status_code=st_code,
                    latency_ms=elapsed_ms,
                    error=err_str,
                    exit_code=0 if ok else 2,
                    data=gw_res,
                )

            resp = self.sdk.call_catalog(task.action_type, params={k: str(v) for k, v in pms.items()})
            r_json = resp.json_data if isinstance(resp.json_data, dict) else {}
            ok = resp.status_code == 200 and r_json.get("status_code") in (0, "0", None)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return BatchTaskResult(
                account_id=task.account_id,
                username=task.username,
                success=ok,
                category="SUCCESS" if ok else "API_ERROR",
                status_code=resp.status_code,
                latency_ms=elapsed_ms,
                error=None if ok else str(r_json.get("status_msg") or f"HTTP {resp.status_code}"),
                exit_code=0 if ok else 1,
                data={"status_code": r_json.get("status_code", 0)},
            )
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return BatchTaskResult(
                account_id=task.account_id,
                username=task.username,
                success=False,
                category="SERVER_ERROR",
                status_code=500,
                latency_ms=elapsed_ms,
                error=str(exc),
                exit_code=1,
            )

    def execute_batch(
        self,
        tasks: list[BatchExecutionTask],
        *,
        progress_callback: Callable[[BatchTaskResult, int, int], None] | None = None,
        dry_run: bool = True,
    ) -> BatchRunSummary:
        import concurrent.futures

        self.reset()
        t0 = time.perf_counter()
        results: list[BatchTaskResult] = []
        breakdown: dict[str, int] = {}
        total = len(tasks)
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_task = {
                executor.submit(self._execute_single_task, task, dry_run=dry_run): task
                for task in tasks
            }
            for completed_count, future in enumerate(
                concurrent.futures.as_completed(future_to_task),
                start=1,
            ):
                if self._stop_event.is_set():
                    executor.shutdown(wait=False, cancel_futures=True)
                    break
                try:
                    res = future.result()
                except Exception as exc:
                    t_task = future_to_task[future]
                    res = BatchTaskResult(
                        account_id=t_task.account_id,
                        username=t_task.username,
                        success=False,
                        category="SERVER_ERROR",
                        status_code=500,
                        latency_ms=0.0,
                        error=str(exc),
                        exit_code=1,
                    )
                results.append(res)
                breakdown[res.category] = breakdown.get(res.category, 0) + 1
                if progress_callback is not None:
                    progress_callback(res, completed_count, total)
        elapsed = time.perf_counter() - t0
        succeeded = sum(1 for r in results if r.success)
        return BatchRunSummary(
            total_tasks=total,
            succeeded=succeeded,
            failed=total - succeeded,
            duration_sec=round(elapsed, 2),
            results=results,
            category_breakdown=breakdown,
        )


class TikTokFarmTelemetryExporter:
    """Collects SRE telemetry from `TikTokAccountFarmManager` & `TikTokProxyPoolManager`,
    generates Prometheus 0.0.4 exposition text, and exports/imports SHA-256-verified
    portable cluster snapshots (`tiktok_farm_telemetry_exporter.py`)."""

    def __init__(
        self,
        farm_manager: TikTokAccountFarmManager | None = None,
        proxy_pool_manager: TikTokProxyPoolManager | None = None,
    ) -> None:
        from collections import Counter

        self.farm_manager = farm_manager or TikTokAccountFarmManager()
        self.proxy_pool_manager = proxy_pool_manager or TikTokProxyPoolManager()
        self._signature_counts: Counter[str] = Counter()
        self._start_time = time.time()

    def record_signature(self, mode: str = "mobile") -> None:
        self._signature_counts[mode] += 1

    def _count_accounts_by_status(self) -> dict[str, int]:
        counts = {st.value.lower(): 0 for st in AccountHealthStatus}
        for acc in self.farm_manager.list_all_accounts():
            counts[acc.status.value.lower()] = counts.get(acc.status.value.lower(), 0) + 1
        return counts

    def _count_proxies_by_region(self) -> dict[str, int]:
        from collections import Counter

        counts: Counter[str] = Counter()
        for node in self.proxy_pool_manager.list_nodes():
            counts[node.region] += 1
        return dict(counts)

    def generate_prometheus_metrics(self) -> str:
        """Synthesize metrics text conforming to Prometheus 0.0.4 exposition standard."""
        lines: list[str] = [
            f"# HELP {_PROMETHEUS_METRIC_PREFIX}_farm_accounts_total Total accounts by status",
            f"# TYPE {_PROMETHEUS_METRIC_PREFIX}_farm_accounts_total gauge",
        ]
        for st_name, count in sorted(self._count_accounts_by_status().items()):
            lines.append(f'{_PROMETHEUS_METRIC_PREFIX}_farm_accounts_total{{status="{st_name}"}} {count}')

        lines.extend([
            f"# HELP {_PROMETHEUS_METRIC_PREFIX}_proxy_nodes_total Total proxy nodes by region",
            f"# TYPE {_PROMETHEUS_METRIC_PREFIX}_proxy_nodes_total gauge",
        ])
        for region, count in sorted(self._count_proxies_by_region().items()):
            lines.append(f'{_PROMETHEUS_METRIC_PREFIX}_proxy_nodes_total{{region="{region}"}} {count}')

        canary_leak = 1 if self.farm_manager.detect_canary_leakage() else 0
        lines.extend([
            f"# HELP {_PROMETHEUS_METRIC_PREFIX}_canary_leaks_total Detected canary leak count",
            f"# TYPE {_PROMETHEUS_METRIC_PREFIX}_canary_leaks_total counter",
            f"{_PROMETHEUS_METRIC_PREFIX}_canary_leaks_total {canary_leak}",
            f"# HELP {_PROMETHEUS_METRIC_PREFIX}_signatures_total Total signatures generated",
            f"# TYPE {_PROMETHEUS_METRIC_PREFIX}_signatures_total counter",
        ])
        for mode, count in sorted(self._signature_counts.items()):
            lines.append(f'{_PROMETHEUS_METRIC_PREFIX}_signatures_total{{mode="{mode}"}} {count}')

        uptime_sec = int(max(0.0, time.time() - self._start_time))
        lines.append(f"{_PROMETHEUS_METRIC_PREFIX}_uptime_seconds {uptime_sec}")
        return "\n".join(lines) + "\n"

    def export_cluster_snapshot(self) -> dict[str, Any]:
        """Serialize cluster farm and proxy state into a SHA-256-verified portable JSON snapshot."""
        accounts_data: list[dict[str, Any]] = []
        for acc in self.farm_manager.list_active_accounts():
            accounts_data.append({
                "account_id": acc.account_id,
                "username": acc.username,
                "session_id": acc.session_id,
                "device_id": acc.device_id,
                "assigned_proxy": acc.assigned_proxy,
                "status": acc.status.value,
                "device_brand": acc.device_brand,
                "device_model": acc.device_model,
                "android_id": acc.android_id,
                "region": acc.region,
            })
        payload = {
            "timestamp": int(time.time()),
            "total_accounts": len(accounts_data),
            "accounts": accounts_data,
        }
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        return {"payload": payload, "sha256": digest}

    def import_cluster_snapshot(self, snapshot: dict[str, Any]) -> int:
        """Validate SHA-256 checksum and import accounts from portable snapshot into local farm."""
        payload = snapshot.get("payload", {})
        expected_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        if expected_hash != snapshot.get("sha256", ""):
            raise ValueError("Corrupted snapshot: SHA256 checksum mismatch")
        imported = 0
        for item in payload.get("accounts", []):
            profile = FarmAccountProfile(
                account_id=str(item["account_id"]),
                username=str(item.get("username") or ""),
                session_id=str(item.get("session_id") or ""),
                device_id=str(item.get("device_id") or ""),
                device_brand=str(item.get("device_brand") or "samsung"),
                device_model=str(item.get("device_model") or "SM-S928B"),
                android_id=str(item.get("android_id") or "imported_id"),
                region=str(item.get("region") or "US"),
                assigned_proxy=str(item.get("assigned_proxy") or ""),
            )
            if self.farm_manager.register_account(profile):
                imported += 1
        return imported