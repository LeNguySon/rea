"""Unified Industrial TikTok v36.5.4 Android SDK.

Combines:
- Unidbg native emulation (libmetasec_ov.so /sign & /frame-sign + libEncryptor.so /ttencrypt)
- Persistent SQLite Device Vault (DeviceStore)
- Full 47-param & 13-header APK parity (bdinstall + SettingServiceImpl)
- Generic `call()` dispatcher for calling any TikTok API + built-in typed endpoint helpers.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import asdict
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time
import urllib.parse
from urllib.parse import urlencode
import urllib.request
import uuid
from typing import Any, Final

from .api_catalog import (
     CORE_CREATOR_ABILITIES,
     VERIFIED_HIDDEN_CAMPAIGNS,
    ApiEndpointSpec,
    AppealReasonType,
    AppLogPreconditionBuilder,
    ChannelHealthReport,
    ChannelStanding,
    CreatorEarningsDashboard,
    Endpoints,
    EvidenceAttachment,
    EvidenceType,
    ExtendedPublishVideoSpec,
    HOST_EU_CLOVER_NO1A,
    HiddenCampaignSpec,
    ProgramEnrollmentStatus,
    ReapplyDiagnosisResult,
    ReapplyEligibilityStatus,
    ReinstatementPledgeSpec,
    TicketGuardCoordinator,
    TikTokCreatorMonetizationSuite,
    TikTokDiagnosticReport,
    TikTokErrorTaxonomist,
    TikTokPasswordEncryptor,
    TikTokVideoUploadEngine,
    UploadAuthKeyResponse,
    VideoPrivacy,
    VideoSliceChunk,
    VideoViolationRecord,
    ViolationDetailSpec,
    ViolationType,
    WafCircuitBreaker,
    _APAC_COUNTRIES,
    _EMEA_COUNTRIES,
    _EU_IDCS,
    _EU_WEBCAST_MIGRATED_IDCS,
    _US_ENCLAVE_REGIONS,
    calculate_ttreq_token,
    generate_tiktok_trace_id,
    get_api_spec,
    is_allowed_tiktok_hostname,
    list_api_catalog,
    resolve_regional_host,
    serialize_canonical_headers,
    validate_tiktok_https_base_url,
)
from .client import TikTokClient
from .cookie_bridge import (
    ImportedBrowserProfileRecord,
    MobileSessionElevationResult,
    NormalizedSessionCookies,
    TikTokBatchCookieProfileImporter,
    TikTokBrowserToMobileSessionBridge,
    TikTokCookieBridgeNormalizer,
    TikTokRealDeviceCookieBridge,
    TikTokTokenBeatManager,
    TokenBeatResult,
    _strip_web_only_cookies,
    is_web_tiktok_host as _is_web_tiktok_host,
)
from .device_register import (
    DEFAULT_LOG_HOST,
    DeviceProfile,
    DeviceRegistrationResult,
    TikTokDeviceRegistrar,
    compute_metasec_collect_mode,
    generate_realistic_device,
)
from .device_store import DEFAULT_DB_PATH, DeviceStore, sanitize_real_device_token
from .device_validator import CoherenceViolation, DeviceCoherenceValidator
from .exceptions import RegistrationError, SignatureError, TransportError
from .feature_suites import (
    ACTION_APPEAL,
    ACTION_DEEP_LINK_BYPASS,
    ACTION_DIRECT_ENROLL,
    DEFAULT_CREATOR_DEEP_LINK,
    DEFAULT_HOTMAIL_OTP_SDK_SRC,
    EMAIL_SCENE_CODE_LOGIN,
    EMAIL_SCENE_SIGNUP,
    EMAIL_SCENE_VERIFY_RECOVER,
    MOBILE_SCENE_LOGIN,
    MOBILE_SCENE_REGISTER,
    REASON_CATEGORY_FILTERED,
    REASON_GRADIENT_PUNISHMENT,
    REASON_NONE,
    REASON_RESTRICTED_CLIENT_UI,
    VIOLATION_APPEAL_URL,
    AccountOnboardingSpec,
    AccountPenaltyAuditReport,
    AppealStatusInfo,
    AuditedChannelHealthReport,
    AudioCopyrightPrecheckReport,
    AudioTrackSummary,
    ChallengeInterceptReport,
    CreatorAbilityStanding,
    CreatorInboxThread,
    DualCredentialMode,
    DualFormatLoginResult,
    EligibilityVerdict,
    HotmailOtpAutoFetcher,
    HotmailOtpFetchResult,
    IMCloudTokenInfo,
    LiveWebcastEvent,
    LiveWebcastEventType,
    OrganicFunnelExecutionReport,
    OrganicFunnelSpec,
    OrganicFunnelStepRecord,
    ParsedLoginCredential,
    PassportDiagnosticVerdict,
    PassportOperationResult,
    PenaltyVerdict,
    PnsRiskTier,
    PublishVideoSpec,
    ReapplyExecutionResult,
    ShopCheckoutOrderSpec,
    ShopOrderSkuItem,
    SoundCopyrightCheckResult,
    SparkAdsCodeResult,
    TikTokAdvancedVideoManager,
    TikTokAudioNotificationAndHealthSuite,
    TikTokChallengeAndTuringSuite,
    TikTokCreatorReapplyEngine,
    TikTokCredentialLoginOrchestrator,
    TikTokLiveWebcastSuite,
    TikTokMessagingAndInboxSuite,
    TikTokMultiTenantGateway,
    TikTokOrganicEngagementFunnel,
    TikTokPassportAuthSuite,
    TikTokPassportDiagnostics,
    TikTokPenaltyScanner,
    TikTokShopEcommerceSuite,
    TikTokTwoStepAndPasskeySuite,
    TikTokWebMirrorEngine,
    TuringChallengeKind,
    TuringVerifyStatusResult,
    TwoStepVerificationOutcome,
    UnreadNoticeSummary,
    VideoAuditStatusResult,
    VideoStats,
    WebRtcLiveCoreSession,
    format_cooldown_duration,
    generate_totp_code,
    load_hotmail_otp_sdk,
    parse_dual_login_credential,
    parse_penalty_timestamp,
    with_reapply_result,
    COMPLIANCE_CDD_TO_STATE,
    DEFAULT_PAYOUT_BUSINESS_LINE,
    INCENTIVE_KYC_TO_STATE,
    KYC_STATUS_MAP,
    ONBOARDING_KICKED_DEFAULT_STATUSES,
    PAYPAL_STATUS_VI_MAP,
    PI_KICKED_STATUSES,
    TAX_STATUS_MAP,
    MeasuredPostingHour,
    PayoutWalletAuditReport,
    TikTokPayoutWalletAndPipoSuite,
    TikTokStudioAnalyticsAndShadowbanSuite,
    build_paypal_bind_url,
    calculate_optimal_post_hours,
    classify_kyc_status,
    classify_paypal_status,
    decode_jwt_claims_unverified,
    evaluate_fyf_shadowban_from_traffic,
    hash_count_data,
    is_allowed_pipo_host,
    mask_paypal_identity,
    measured_optimal_schedule,
    parse_ai_comments,
    parse_audience_demographics,
    parse_competitor_intelligence,
    parse_m10n_center_payload,
    parse_retention_data,
    parse_search_terms,
    parse_studio_insights_overview,
    parse_studio_user_payload,
    parse_traffic_source_matrix,
    peak_window,
    wallet_balance,
    CompleteVideoUploadResult,
    DEFAULT_VIDEO_SLICE_SIZE,
    MIN_MP4_HEADER_BYTES,
    SanitizedVideoResult,
    TikTokVideoUploadOrchestrator,
    UPLOAD_FLOOR_BYTES_PER_SEC,
    UPLOAD_SIZE_SCALE_THRESHOLD,
    UPLOAD_TIMEOUT_CAP_SEC,
    VideoUploadProgress,
    VideoUploadResult,
    VideoUploadTask,
    build_sanitize_command,
    compose_full_caption,
    extract_publish_moderation_telemetry,
    extract_published_aweme_id,
    extract_video_poster_bytes,
    parse_mp4_box_metadata,
    part_timeout_ms,
    prepare_budget_sec,
    probe_video_metadata,
    resolve_ffmpeg_binary,
    sanitize_video_for_upload,
    upload_timeout_for,
    AccountHealthStatus,
    AccountNurtureTier,
    BatchExecutionTask,
    BatchRunSummary,
    BatchTaskResult,
    FarmAccountProfile,
    NurtureActionType,
    ProxyRotationStrategy,
    ProxyServerNode,
    TIER_PERMISSIONS,
    TikTokAccountFarmManager,
    TikTokAccountNurtureEngine,
    TikTokBatchOrchestrator,
    TikTokFarmTelemetryExporter,
    TikTokProxyPoolManager,
)
from .hardware_dna import (
    ArgusHardwareTelemetryFrame,
    AuthenticOemSpec,
    HardwareAuditEngine,
    HardwareAuditReport,
    TemporalAnchor,
    build_10group_collector_payload,
    build_argus_telemetry_frame,
    format_cronet_network_headers,
    get_authentic_oem_pool,
)
from .oem_catalog import load_oem_catalog_specs
from .lookup import DEFAULT_BASE_URL, TikTokLookup
from .protocols import ApiResponse, FeaturePacketEnricherProtocol, PersistedDevice
from .proxy_manager import (
    CarrierSpec,
    MOBILE_CARRIERS_BY_REGION,
    MobileCarrierProxySynchronizer,
    ProxyBinding,
    ProxyNetworkProfile,
    ProxyRecord,
    align_profile_with_proxy,
    redact_proxy_url,
    validate_proxy_url,
)


def _proxy_urls_differ(proxy_a: str | None, proxy_b: str | None) -> bool:
    raw_a = (proxy_a or "").strip()
    raw_b = (proxy_b or "").strip()
    if not raw_a and not raw_b:
        return False
    try:
        norm_a = validate_proxy_url(raw_a) if raw_a else ""
    except ValueError:
        norm_a = raw_a
    try:
        norm_b = validate_proxy_url(raw_b) if raw_b else ""
    except ValueError:
        norm_b = raw_b
    return norm_a != norm_b
from .remote_mobile_signer import redact_lease_tokens
from .risk_monitor import RiskMonitor
from .legacy_cli_compat import (
    AUTHENTIC_DEVICE_CATALOG,
    LEGACY_CLI_COMMANDS,
    LegacyDisplayMetrics,
    LegacySensorSnapshot,
    LegacyTelephonySnapshot,
    MetasecUnidbgOracle,
    SynthesizedLegacyProfile,
    TenantSessionRecord,
    TikTokAccountHealthAuditor,
    TikTokCreatorMonetizationClient,
    TikTokCreatorProgramManager,
    TikTokDeviceAccountManager,
    TikTokDeviceRegisterClient,
    TikTokFirebaseSessionStore,
    TikTokHeadlessCookieLoginBridge,
    TikTokMobileSigner,
    TikTokMultiTenantGatewayDispatcher,
    TikTokPinnedDevice,
    convert_pinned_to_hardware_dna,
    dispatch_legacy_cli_command,
    generate_dynamic_device_id,
    generate_dynamic_install_id,
    register_legacy_cli_subparsers,
    resolve_default_transport,
    synthesize_device_profile,
)
from .sensor_profile import (
    ImuMotionFrame,
    KinematicTouchSynthesizer,
    KinematicTrajectoryReport,
    MEMS_IMU_CHIP_SPECS,
    MemsImuChipSpec,
    SensorAuditCheckResult,
    SensorAuditEngine,
    SensorAuditReport,
    SensorProfile,
    SyntheticMotionSample,
    WMM2025_REGIONAL_FIELDS,
    Wmm2025RegionalField,
    compute_allan_deviation,
    compute_rotation_quaternion,
    quantize_to_adc_lsb,
)
from .apk_spec import get_apk_version_spec
from .signer import (
    DEFAULT_UNIDBG_URL,
    DEFAULT_WEB_UA,
    PurePythonSigner,
    TikTokWebSigner,
    TikTokWebSignResult,
    UnidbgSigner,
    frame_sign,
    generate_s_v_web_id,
    generate_web_ttwid,
    resolve_unidbg_url,
)
from .ttencrypt import (
    TTCompressType,
    TTRequestCompressManager,
    UnidbgEncryptor,
    aosp_gzip_compress,
    compute_x_ss_stub,
    maybe_encrypt_body,
)
from .transport_pipeline import (
    AwemeStatsHardwareEnricher,
    BtmEcommerceJsonEnricher,
    CallbackPacketEnricher,
    CommonParamTimestampEnricher,
    CreatorProgramMonetizationEnricher,
    CurlCffiCronetTransport,
    DeviceSessionLifecycleManager,
    DevicesNullSanitizerEnricher,
    DirectMessageFrontierTokenEnricher,
    DoctorReport,
    FeedCompoundHardwareEnricher,
    LiveWebcastTelemetryEnricher,
    MutablePacketContext,
    NetworkAuditCheckResult,
    NetworkAuditReport,
    NetworkPacketAuditEngine,
    PolymorphicPacketPipeline,
    PrimpBoringSSLTransport,
    ResilientExecutionRunner,
    RetryPolicy,
    SearchHardwareContextEnricher,
    format_transport_error_detail,
    SecUidPairEnricher,
    StoreRegionPassportEnricher,
    TTNetInterceptorPipeline,
    TabletAndOrientationHardwareEnricher,
    TikTokHttpDnsResolver,
    TikTokPersistentCookieJar,
    TikTokQuicCronetEngine,
    TikTokSDKDoctor,
    UnidbgDaemonSupervisor,
    UnidbgNativeSandboxAuditEngine,
    UnidbgSandboxAuditEngine,
    VideoPublishHardwareCodecEnricher,
    ViolationStrikeAndAppealEnricher,
    extract_region_from_proxy_url,
    normalize_proxy_url_for_remote_dns,
    resolve_boringssl_impersonate_target,
    strip_web_only_cookies,
)
from .warmup_orchestrator import WarmupOrchestrator

DEFAULT_API_HOST = DEFAULT_BASE_URL


def _is_successful_mobile_response(resp: ApiResponse) -> bool:
    if not resp.ok:
        return False
    data = resp.json_data
    if data is None and resp.body and resp.body.lstrip().startswith(b"{"):
        try:
            data = json.loads(resp.body.decode("utf-8", errors="replace"))
        except Exception:
            data = None
    if isinstance(data, dict):
        if str(data.get("message") or "").strip().lower() == "error":
            return False
        inner = data.get("data")
        if isinstance(inner, dict) and "is_login" in inner:
            raw_is_login = inner.get("is_login")
            if raw_is_login is False or str(raw_is_login).strip().lower() in ("false", "0"):
                return False
        inner_code = inner.get("error_code") if isinstance(inner, dict) else 0
        raw_code = data.get("error_code") or 0
        raw_status = data.get("status_code") or 0
        try:
            if int(inner_code or raw_code or raw_status or 0) != 0:
                return False
        except (TypeError, ValueError):
            return False
    return True


def _attach_rotated_mobile_session_fields(
    payload: dict[str, Any],
    sdk: TikTokSDK,
    *,
    always_include_keys: bool = False,
) -> dict[str, Any]:
    snap_fn = getattr(sdk, "collected_keys_snapshot", None)
    snap_raw = snap_fn() if callable(snap_fn) else {}
    snap = snap_raw if isinstance(snap_raw, dict) else {}
    cc_raw = sdk.client.export_cookies() if hasattr(sdk, "client") and hasattr(sdk.client, "export_cookies") else {}
    client_cookies = cc_raw if isinstance(cc_raw, dict) else {}
    jar = getattr(sdk, "cookie_jar", None)
    jc_raw = jar.export_dict() if jar is not None and hasattr(jar, "export_dict") else {}
    jar_cookies = jc_raw if isinstance(jc_raw, dict) else {}
    merged_cookies = {**client_cookies, **jar_cookies}
    clean_cookies = _strip_web_only_cookies(merged_cookies)
    cookie_header = "; ".join(f"{k}={v}" for k, v in clean_cookies.items() if k and v)
    sid = str(clean_cookies.get("sessionid") or clean_cookies.get("sessionid_ss") or "")
    x_tt = str(snap.get("x_tt_token") or "")
    cmpl = str(snap.get("cmpl_token") or "")
    idc = str(snap.get("store_idc") or clean_cookies.get("store-idc") or "")
    ct = str(getattr(sdk, "_cloud_token", "") or snap.get("cloud_token") or "").strip()
    dt = str(getattr(sdk, "_d_ticket", "") or snap.get("d_ticket") or "").strip()
    if cookie_header or always_include_keys:
        payload.setdefault("mobile_cookie_header", cookie_header)
    if sid or always_include_keys:
        payload.setdefault("session_id", sid)
    if x_tt or always_include_keys:
        payload.setdefault("x_tt_token", x_tt)
    if cmpl or always_include_keys:
        payload.setdefault("cmpl_token", cmpl)
    if idc or always_include_keys:
        payload.setdefault("store_idc", idc)
    if ct or always_include_keys:
        payload.setdefault("cloud_token", ct)
    if dt or always_include_keys:
        payload.setdefault("d_ticket", dt)
    return payload


class TikTokSDK:
    """High-level APK-parity TikTok Android SDK supporting persistent devices and arbitrary API calls."""

    def __init__(
        self,
        profile: DeviceProfile | None = None,
        registration: DeviceRegistrationResult | None = None,
        *,
        store: DeviceStore | None = None,
        proxy: str | None = None,
        api_host: str = DEFAULT_API_HOST,
        log_host: str | None = None,
        use_unidbg: bool = True,
        sign_server: str | None = None,
        fallback_python: bool = True,
        cookies: dict[str, str] | None = None,
        ecdsa_private_key_hex: str = "",
        persisted_state: PersistedDevice | None = None,
    ) -> None:
        self.profile = profile or generate_realistic_device()
        self.registration = registration
        self.store = store
        self.proxy = proxy
        self.api_host = api_host.rstrip("/")
        self.log_host = log_host.rstrip("/") if log_host else None
        self.use_unidbg = use_unidbg
        resolved_sign_server = resolve_unidbg_url(sign_server)
        self.sign_server = resolved_sign_server
        self.fallback_python = fallback_python

        did = registration.device_id if registration else ""
        iid = registration.install_id if registration else ""
        imp_target, imp_os = resolve_boringssl_impersonate_target(self.profile)
        self.client = TikTokClient(
            device_id=did,
            iid=iid,
            user_agent=TikTokDeviceRegistrar._format_ua(self.profile),
            impersonate=imp_target,
            impersonate_os=imp_os,
            proxy=proxy,
            sign_server=resolved_sign_server,
            use_unidbg=use_unidbg,
            fallback_python=fallback_python,
        )
        if cookies:
            self.client.import_cookies(cookies)

        self.registrar = TikTokDeviceRegistrar(
            client=self.client,
            log_host=self.log_host,
            use_unidbg=use_unidbg,
            sign_server=resolved_sign_server,
            fallback_python=fallback_python,
            sign_seq_provider=lambda: self.next_sign_seq(persist=True),
            sec_device_token_provider=lambda: self._sec_device_token,
        )
        self.signer = UnidbgSigner(sign_server=resolved_sign_server, fallback_python=fallback_python) if use_unidbg else PurePythonSigner()
        self.encryptor = UnidbgEncryptor(
            endpoint=self.client.ttencrypt_url,
            fallback_python=fallback_python,
        )
        self.lookup = TikTokLookup(
            client=self.client,
            base_url=self.api_host,
            device_id=did or "7123456789012345678",
            iid=iid or "7123456789012345679",
            cdid=self.profile.cdid,
            region=self.profile.region,
            language=self.profile.language,
        )
        self.validator = DeviceCoherenceValidator()
        self.sensor = SensorProfile.for_region(
            self.profile.region,
            imu_chip_name=getattr(self.profile, "imu_chip_name", "LSM6DSV16X"),
        )
        self.risk_monitor = RiskMonitor(self.store) if self.store is not None else None
        self.proxy_manager = ProxyBinding(self.store) if self.store is not None else None
        self.warmup = (
            WarmupOrchestrator(self, self.store, self.risk_monitor)
            if (self.store is not None and self.risk_monitor is not None)
            else None
        )
        raw_key_hex = (
            ecdsa_private_key_hex
            or (persisted_state.ecdsa_private_key_hex if persisted_state else "")
            or secrets.token_hex(32)
        )
        self._ecdsa_private_key_hex = raw_key_hex if len(raw_key_hex) == 64 else secrets.token_hex(32)
        self.ticket_guard = TicketGuardCoordinator(private_key_seed=bytes.fromhex(self._ecdsa_private_key_hex))
        self.waf_breaker = WafCircuitBreaker()
        self.password_encryptor = TikTokPasswordEncryptor()
        self.taxonomist = TikTokErrorTaxonomist()
        self.applog_precondition = AppLogPreconditionBuilder()
        self._ttreq_seq_id = persisted_state.ttreq_seq_id if persisted_state else 0
        self._ttreq_prev_url = persisted_state.ttreq_prev_url if persisted_state else ""
        self._cookie_lock = threading.RLock()
        self.cookie_jar = TikTokPersistentCookieJar(
            seq_id=self._ttreq_seq_id,
            prev_url=self._ttreq_prev_url,
        )
        if cookies:
            self.cookie_jar.import_dict(cookies)
        self.quic_engine = self.client.quic_engine
        self.httpdns = TikTokHttpDnsResolver()
        self.curl_cffi_transport = CurlCffiCronetTransport(
            proxy_url=self.proxy,
            quic_engine=self.quic_engine,
            fallback_transport=self.client.transport,
        )
        self.resilient_runner = ResilientExecutionRunner(waf_breaker=self.waf_breaker)
        self.daemon_supervisor = UnidbgDaemonSupervisor(sign_server_url=self.sign_server)
        self.lifecycle = DeviceSessionLifecycleManager(initial_battery_pct=float(self.sensor.battery_level))
        self._device_token = sanitize_real_device_token(
            (persisted_state.device_token if persisted_state else "")
            or (registration.device_token if registration else ""),
            device_id=did,
            openudid=self.profile.openudid,
        )
        self._dtoken_sign = (persisted_state.dtoken_sign if persisted_state else "") or ""
        self._klink_egdi = (
            (persisted_state.klink_egdi if persisted_state else "")
            or (registration.klink_egdi if registration else "")
        )
        self._x_tt_token = (
            (persisted_state.x_tt_token if persisted_state else "")
            or (registration.x_tt_token if registration else "")
        )
        self._store_idc = (
            (persisted_state.store_idc if persisted_state else "")
            or (registration.store_idc if registration else "")
        )
        self._store_country = (
            (persisted_state.store_country if persisted_state else "")
            or (registration.store_country if registration else "")
            or self.profile.region.lower()
        )
        self._cmpl_token = (
            (persisted_state.cmpl_token if persisted_state else "")
            or (registration.cmpl_token if registration else "")
        )
        self._bdturing_verify_ticket = persisted_state.bdturing_verify_ticket if persisted_state else ""
        self._ts_sign = persisted_state.ts_sign if persisted_state else ""
        self._ticket_guard_ts_refreshed = False
        self._sec_device_token = (persisted_state.sec_device_token if persisted_state else "") or ""
        self._cloud_token = (persisted_state.cloud_token if persisted_state else "") or ""
        self._cloud_token_retry_after = int(
            (persisted_state.cloud_token_retry_after if persisted_state else 0) or 0
        )
        self._d_ticket = (persisted_state.d_ticket if persisted_state else "") or ""
        self._oidc_device_secret = (persisted_state.oidc_device_secret if persisted_state else "") or ""
        self._session_origin = (persisted_state.session_origin if persisted_state else "") or ""
        self._device_redirect_info = ""
        self._ttp_redirect_host = ""
        self._tnc_host_map: dict[str, str] = {}
        self._tnc_etag: str = ""
        self._sign_seq = int(persisted_state.sign_seq if persisted_state else 0)
        self._launch_times = max(1, int(persisted_state.launch_times if persisted_state else 1))
        raw_p_install = int(persisted_state.first_install_ms if persisted_state else 0)
        if raw_p_install <= 0:
            prof_inst = int(getattr(self.profile, "apk_first_install_time", 0) or 0)
            if 0 < prof_inst < 10_000_000_000:
                prof_inst *= 1000
            if prof_inst > 0:
                raw_p_install = prof_inst
            elif persisted_state is not None and persisted_state.created_at > 0:
                raw_p_install = int(persisted_state.created_at * 1000)
            else:
                raw_p_install = int(time.time() * 1000) - 45 * 86_400_000
        self._first_install_ms = raw_p_install
        self._bd_client_key = ""
        self._bd_kmsv = ""
        self._aweme_detail_cache: dict[str, dict[str, Any]] = {}
        self._user_unique_id_cache: dict[str, str] = {}
        self._proxy_geo_aligned: bool = False
        raw_last_seen = str(persisted_state.last_seen_aweme_id if persisted_state else "").strip()
        self._last_seen_aweme_id: str = "" if raw_last_seen == "7290123456789012345" else raw_last_seen
        self.packet_pipeline = PolymorphicPacketPipeline(include_defaults=True)
        self.video_uploader = TikTokVideoUploadEngine(aid=self.client.aid)
        self.creator_suite = TikTokCreatorMonetizationSuite()
        self.token_beat_manager = TikTokTokenBeatManager(self)
        self.cookie_bridge = TikTokBrowserToMobileSessionBridge(self)
        self.adb_cookie_bridge = TikTokRealDeviceCookieBridge()
        self.challenge_suite = TikTokChallengeAndTuringSuite(self)
        self.passport_suite = TikTokPassportAuthSuite(self)
        from .passport_native_auth import NativePassportAuthBuilder

        self.native_auth = NativePassportAuthBuilder(self)
        self.two_step_suite = TikTokTwoStepAndPasskeySuite(self)
        self.messaging_suite = TikTokMessagingAndInboxSuite(self)
        self.live_suite = TikTokLiveWebcastSuite(self)
        self.shop_suite = TikTokShopEcommerceSuite(self)
        self.audio_health_suite = TikTokAudioNotificationAndHealthSuite(self)
        self.organic_funnel = TikTokOrganicEngagementFunnel(self)
        self.credential_login = TikTokCredentialLoginOrchestrator(self)
        self.web_signer = TikTokWebSigner()
        self.web_mirror = TikTokWebMirrorEngine(self, web_signer=self.web_signer)
        self.advanced_video_manager = TikTokAdvancedVideoManager(self)
        self.creator_reapply_engine = TikTokCreatorReapplyEngine(self)
        self.penalty_scanner = TikTokPenaltyScanner(self)
        self.passport_diagnostics = TikTokPassportDiagnostics()
        self.payout_wallet_suite = TikTokPayoutWalletAndPipoSuite(self)
        self.studio_analytics_suite = TikTokStudioAnalyticsAndShadowbanSuite(self)
        self.video_upload_orchestrator = TikTokVideoUploadOrchestrator(self)
        self.multi_tenant_gateway = TikTokMultiTenantGateway(self.store)
        self.farm_manager = TikTokAccountFarmManager(self, store=self.store)
        self.nurture_engine = TikTokAccountNurtureEngine(
            db_path=self.store.db_path if self.store is not None else ":memory:",
            store=self.store,
        )
        self.proxy_pool_manager = TikTokProxyPoolManager()
        self.batch_orchestrator = TikTokBatchOrchestrator(self)
        self.telemetry_exporter = TikTokFarmTelemetryExporter(
            farm_manager=self.farm_manager,
            proxy_pool_manager=self.proxy_pool_manager,
        )

    @classmethod
    def from_store(
        cls,
        region: str = "US",
        *,
        db_path: str | Path = DEFAULT_DB_PATH,
        device_id: str | None = None,
        auto_register: bool = True,
        encrypt_register: bool = True,
        proxy: str | None = None,
        use_unidbg: bool = True,
        sign_server: str | None = None,
        fallback_python: bool = True,
        seed: str | None = None,
    ) -> TikTokSDK:
        """Load a persisted device from SQLite DeviceStore or register, activate, and persist a new one.

        When no device is persisted, a `seed` makes the synthesized hardware identity deterministic
        and reproducible per account (same seed -> same openudid/imei/dna), instead of random."""
        store = DeviceStore(db_path=db_path)
        persisted: PersistedDevice | None = (
            store.get(device_id) if device_id else store.get_latest(region=region)
        )
        if persisted is not None:
            ecdsa_hex = store.ensure_ecdsa_key(persisted.registration.device_id)
            sdk = cls(
                profile=persisted.profile,
                registration=persisted.registration,
                store=store,
                proxy=proxy or persisted.proxy,
                use_unidbg=use_unidbg,
                sign_server=sign_server,
                fallback_python=fallback_python,
                cookies=persisted.cookies,
                ecdsa_private_key_hex=ecdsa_hex,
                persisted_state=persisted,
            )
            if proxy and _proxy_urls_differ(proxy, persisted.proxy):
                auto_probe_reused = bool(
                    auto_register
                    and not MobileCarrierProxySynchronizer.proxy_url_has_explicit_region_or_carrier_hint(proxy)
                )
                sdk.sync_proxy_hardware(proxy, probe_live=auto_probe_reused, persist=True)
            return sdk

        target_region = extract_region_from_proxy_url(proxy, default_region=region) if proxy else region
        effective_seed = (seed or "").strip() or ((device_id or "").strip() or None)
        auto_probe_proxy = bool(
            auto_register
            and proxy
            and not MobileCarrierProxySynchronizer.proxy_url_has_explicit_region_or_carrier_hint(proxy)
        )
        sdk = cls(
            profile=generate_realistic_device(
                region=target_region,
                proxy_url=proxy,
                seed=effective_seed,
                probe_live=auto_probe_proxy,
            ),
            store=store,
            proxy=proxy,
            use_unidbg=use_unidbg,
            sign_server=sign_server,
            fallback_python=fallback_python,
        )
        if auto_register:
            sdk.register(activate=True, encrypt_body=encrypt_register, persist=True)
        return sdk

    @property
    def device_id(self) -> str:
        return self.client.device_id

    @property
    def install_id(self) -> str:
        return self.client.iid

    def next_sign_seq(self, *, persist: bool = True) -> int:
        with self._cookie_lock:
            self._sign_seq = max(0, int(self._sign_seq)) + 1
            cur_seq = self._sign_seq
            install_ms = int(self._first_install_ms)
        if persist and self.store is not None and self.device_id:
            self.store.update_security_keys(
                self.device_id,
                sign_seq=cur_seq,
                first_install_ms=install_ms,
            )
        return cur_seq

    def build_signing_device_profile(
        self,
        *,
        sign_seq: int | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        has_sess = self._has_active_user_session()
        prof = self.profile.to_unidbg_device_profile(
            device_id=self.device_id,
            install_id=self.install_id,
            has_session=has_sess,
        )
        eff_seq = int(sign_seq if sign_seq is not None else max(1, self._sign_seq))
        prof["signSeq"] = max(1, eff_seq)
        prof["firstInstallTimeMs"] = int(self._first_install_ms)
        eff_now_ms = int(now_ms if now_ms is not None and now_ms > 0 else time.time() * 1000)
        eff_now_s = max(1, eff_now_ms // 1000)
        boot_ms = int(getattr(self.lifecycle.state, "boot_timestamp_ms", 0) or 0)
        boot_s = max(1, boot_ms // 1000) if boot_ms > 0 else eff_now_s
        cold_start_sec = boot_s if boot_s <= eff_now_s else max(1, eff_now_s - 2)
        raw_inst = int(self._first_install_ms)
        inst_s = raw_inst // 1000 if raw_inst >= 10_000_000_000 else raw_inst
        if 0 < inst_s <= eff_now_s and cold_start_sec < inst_s:
            cold_start_sec = inst_s
        boot_seed = int(
            hashlib.sha256((self.device_id or self.profile.openudid or "tup").encode("utf-8")).hexdigest()[:8],
            16,
        )
        prof["coldStartSec"] = int(cold_start_sec)
        prof["uptimeSec"] = int(900 + (boot_seed % 6300) + max(0, eff_now_s - cold_start_sec))
        prof["requestTimestampMs"] = eff_now_ms
        prof["launchCount"] = int(self._launch_times)
        if str(prof.get("appVersion") or "").strip() == "48.4.2":
            prof["hydrateSessionTags"] = True
        if self._sec_device_token:
            prof["secDeviceToken"] = self._sec_device_token
        return prof

    def _persist_valid_sec_device_token(self, raw_tok: Any) -> bool:
        tok = str(raw_tok or "").strip()
        if not (0 < len(tok) <= 512 and all(0x20 <= ord(c) <= 0x7E for c in tok)):
            return False
        self._sec_device_token = tok
        if self.store is not None and self.device_id:
            self.store.update_security_keys(self.device_id, sec_device_token=tok)
        return True

    def _relay_sdi_http_request(self, req_obj: dict[str, Any], *, timeout: float = 15.0) -> ApiResponse:
        method = str(req_obj.get("method") or "POST").upper()
        raw_url = str(req_obj.get("url") or "").strip()
        request_tag = str(req_obj.get("request_tag") or "").strip()
        body_b64 = str(req_obj.get("body_b64") or "")
        parsed = urllib.parse.urlsplit(raw_url)
        allowed_paths = ("/ms/get_seed", "/sdi/get_token", "/common_config/v1/info", "/ms/dyn/task", "/ms/dyn/report", "/ri/report")
        if (
            parsed.scheme.lower() != "https"
            or not is_allowed_tiktok_hostname(parsed.hostname or "", allow_loopback=False)
            or parsed.path not in allowed_paths
        ):
            raise ValueError(f"Refusing unsafe SDI relay request: {raw_url!r}")
        mssdk_base = validate_tiktok_https_base_url(self.effective_mssdk_host, allow_loopback=False)
        target_url = f"{mssdk_base}{parsed.path}?{parsed.query}" if parsed.query else f"{mssdk_base}{parsed.path}"
        headers: dict[str, str] = {
            "content-type": "application/octet-stream",
            "accept-encoding": "gzip",
            "user-agent": self.client.user_agent,
        }
        if request_tag:
            headers["x-tt-request-tag"] = request_tag
        body_bytes = base64.b64decode(body_b64) if body_b64 else b""
        return self.client.transport.send(method, target_url, headers, body=body_bytes, timeout=timeout)

    def fetch_sec_device_token(
        self,
        *,
        force: bool = False,
        include_ri_report: bool = True,
        timeout: float = 25.0,
        max_steps: int = 10,
    ) -> str:
        if not force and self._sec_device_token:
            return self._sec_device_token
        if not self.device_id or not self.install_id:
            return self._sec_device_token
        from .remote_mobile_signer import is_cloud_mobile_signing_enabled
        from .signer import sdi_handshake_continue, sdi_handshake_start

        if not self.client.use_unidbg and not is_cloud_mobile_signing_enabled():
            return self._sec_device_token
        res = sdi_handshake_start(
            device_id=self.device_id,
            iid=self.install_id,
            device_profile=self.build_signing_device_profile(),
            include_ri_report=include_ri_report,
            sign_server=self.client.sign_server,
            timeout=timeout,
        )
        handshake_token = str(res.get("handshake_token") or res.get("handshake_id") or "").strip()
        endpoint_url = str(res.get("endpoint_url") or "").strip()
        last_worker_err = str(res.get("error") or "").strip()
        for _ in range(max(1, int(max_steps))):
            self._persist_valid_sec_device_token(res.get("sec_device_token"))
            if res.get("done"):
                break
            req_obj = res.get("request")
            if not isinstance(req_obj, dict) or not req_obj.get("url") or not handshake_token:
                break
            resp = self._relay_sdi_http_request(req_obj, timeout=timeout)
            status_code = int(resp.status_code or 0)
            if not (100 <= status_code <= 599):
                break
            raw_resp = bytes(resp.body or b"")[:262_144]
            res = sdi_handshake_continue(
                handshake_token=handshake_token,
                status_code=status_code,
                body_b64=base64.b64encode(raw_resp).decode("ascii"),
                endpoint_url=endpoint_url,
                sign_server=self.client.sign_server,
                timeout=timeout,
            )
            handshake_token = str(res.get("handshake_token") or res.get("handshake_id") or handshake_token).strip()
            endpoint_url = str(res.get("endpoint_url") or endpoint_url).strip()
            if res.get("error"):
                last_worker_err = str(res.get("error")).strip()
        self._persist_valid_sec_device_token(res.get("sec_device_token"))
        if not self._sec_device_token and last_worker_err:
            logging.getLogger(__name__).warning(
                "SDI handshake worker error: %s",
                redact_lease_tokens(redact_proxy_url(last_worker_err)),
            )
        return self._sec_device_token

    @property
    def transport(self) -> Any:
        return self.client.transport

    @transport.setter
    def transport(self, val: Any) -> None:
        self.client.transport = val

    def __enter__(self) -> TikTokSDK:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        return None

    def health(self, *, auto_start: bool = False) -> dict[str, Any]:
        """Inspect Unidbg SignServer & EncryptorEngine readiness, optionally auto-starting app.jar."""
        from .remote_mobile_signer import REMOTE_MOBILE_SIGNER, is_cloud_mobile_signing_enabled

        if is_cloud_mobile_signing_enabled():
            return REMOTE_MOBILE_SIGNER.health()
        if auto_start:
            return self.daemon_supervisor.ensure_running(auto_start=True)
        health_url = self.sign_server.rsplit("/", 1)[0] + "/health"
        parsed_health = urllib.parse.urlparse(health_url)
        if parsed_health.scheme not in ("http", "https") or (parsed_health.hostname or "").lower() not in ("127.0.0.1", "localhost", "::1"):
            raise SignatureError("health", f"Refusing non-loopback Unidbg health URL: {health_url}", None)
        try:
            with urllib.request.urlopen(health_url, timeout=3.0) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise SignatureError("health", f"Unidbg SignServer unreachable at {health_url}", exc) from exc

    def doctor(self) -> DoctorReport:
        """Execute the 100-point 7-subsystem production readiness & cryptographic parity self-test."""
        return TikTokSDKDoctor.run_diagnostics(self)

    def _sync_identity(self, res: DeviceRegistrationResult) -> None:
        self.registration = res
        self.client.device_id = res.device_id
        self.client.iid = res.install_id
        self.lookup.device_id = res.device_id
        self.lookup.iid = res.install_id
        self.lookup.cdid = self.profile.cdid
        clean_res_dtok = sanitize_real_device_token(
            res.device_token,
            device_id=res.device_id,
            openudid=self.profile.openudid,
        )
        if clean_res_dtok:
            self._device_token = clean_res_dtok
        if res.klink_egdi:
            self._klink_egdi = res.klink_egdi
        if res.x_tt_token:
            self._x_tt_token = res.x_tt_token
        if res.store_idc:
            self._store_idc = res.store_idc
        if res.store_country:
            self._store_country = res.store_country
        if res.cmpl_token:
            self._cmpl_token = res.cmpl_token

    def _harvest_response_security_keys(self, resp: ApiResponse) -> dict[str, str]:
        """Extract post-registration & runtime security tokens from HTTP response headers/cookies/JSON."""
        if _is_web_tiktok_host(resp.url):
            return {}
        low_hdrs = {k.lower(): v for k, v in (resp.headers or {}).items()}
        with self._cookie_lock:
            client_fresh = self.client.export_cookies()
            existing_jar = self.cookie_jar.export_dict()
            for ck, cv in client_fresh.items():
                if ck and cv and existing_jar.get(ck) != cv:
                    self.cookie_jar.set_cookie(ck, cv)
            updated_cookies, deleted_cookies = self.cookie_jar.extract_from_headers_detailed(resp.url, resp.headers)
            cookies = {**existing_jar, **client_fresh}
            for del_name in deleted_cookies:
                cookies.pop(del_name, None)
            if deleted_cookies:
                self.client.delete_cookies(deleted_cookies)
            cookies = {**cookies, **self.cookie_jar.export_dict(), **updated_cookies}
            web_leaks = [k for k in list(cookies.keys()) if k and k not in _strip_web_only_cookies({k: "1"})]
            cookies = _strip_web_only_cookies(cookies)
            if web_leaks:
                self.client.delete_cookies(web_leaks)
                for wl in web_leaks:
                    self.cookie_jar.delete_cookie(wl)
            if cookies:
                self.client.import_cookies(cookies)
            self._ttreq_seq_id = max(self._ttreq_seq_id, self.cookie_jar.current_sequence_id)
            if self.cookie_jar.previous_url:
                self._ttreq_prev_url = self.cookie_jar.previous_url
        data = resp.json_data if isinstance(resp.json_data, dict) else {}
        inner = data.get("data") if isinstance(data.get("data"), dict) else {}

        harvested: dict[str, str] = {}
        prev_x_tt_token = self._x_tt_token
        x_tt_tok = low_hdrs.get("x-tt-token") or str(inner.get("x_tt_token") or data.get("x_tt_token") or "")
        if x_tt_tok:
            self._x_tt_token = x_tt_tok
            harvested["x_tt_token"] = x_tt_tok

        ts_sign_arg: str | None = None
        srv_data_b64 = (low_hdrs.get("tt-ticket-guard-server-data") or "").strip()
        parsed_ts_sign = ""
        if srv_data_b64 and len(srv_data_b64) <= 16384:
            try:
                clean_b64 = srv_data_b64.rstrip("=")
                padded = clean_b64 + ("=" * (-len(clean_b64) % 4))
                raw_bytes = (
                    base64.urlsafe_b64decode(padded)
                    if ("-" in clean_b64 or "_" in clean_b64)
                    else base64.b64decode(padded, validate=True)
                )
                srv_obj = json.loads(raw_bytes.decode("utf-8"))
                tickets = srv_obj.get("tickets") if isinstance(srv_obj, dict) else None
                candidate_entries: list[dict[str, Any]] = []
                if isinstance(tickets, list) and tickets:
                    candidate_entries = [e for e in tickets[:64] if isinstance(e, dict)]
                elif isinstance(srv_obj, dict) and (srv_obj.get("ts_sign") or srv_obj.get("ts_sign_ree")):
                    candidate_entries = [srv_obj]
                if candidate_entries:
                    active_tok = self._x_tt_token
                    for entry in candidate_entries:
                        raw_ts_ree = entry.get("ts_sign_ree")
                        raw_ts_tee = entry.get("ts_sign")
                        raw_ts = (
                            raw_ts_ree
                            if isinstance(raw_ts_ree, str) and raw_ts_ree.strip()
                            else raw_ts_tee
                        )
                        raw_tok = entry.get("ticket")
                        if not isinstance(raw_ts, str):
                            continue
                        ent_ts = raw_ts.strip()
                        if (
                            not ent_ts
                            or len(ent_ts) > 512
                            or any(ord(c) < 32 or ord(c) == 127 for c in ent_ts)
                        ):
                            continue
                        ent_tok = raw_tok.strip() if isinstance(raw_tok, str) else ""
                        if active_tok:
                            if ent_tok == active_tok:
                                parsed_ts_sign = ent_ts
                                break
                            if not ent_tok and not parsed_ts_sign:
                                parsed_ts_sign = ent_ts
                        elif not parsed_ts_sign:
                            parsed_ts_sign = ent_ts
            except Exception:
                parsed_ts_sign = ""
        if parsed_ts_sign:
            self._ts_sign = parsed_ts_sign
            self._ticket_guard_ts_refreshed = True
            harvested["ts_sign"] = parsed_ts_sign
            ts_sign_arg = parsed_ts_sign
        elif x_tt_tok and x_tt_tok != prev_x_tt_token:
            self._ts_sign = ""
            self._ticket_guard_ts_refreshed = False
            ts_sign_arg = ""

        store_idc = (
            low_hdrs.get("x-tt-store-idc")
            or cookies.get("store-idc")
            or str(data.get("store_idc") or "")
        )
        if store_idc:
            self._store_idc = store_idc
            harvested["store_idc"] = store_idc

        store_cc = (
            low_hdrs.get("x-tt-store-region")
            or cookies.get("store-country-code")
            or str(data.get("store_country") or "")
        )
        if store_cc:
            self._store_country = store_cc
            harvested["store_country"] = store_cc

        raw_dg_srv = str(low_hdrs.get("tt-device-guard-server-data") or "").strip()
        dtok = ""
        dsign = ""
        if raw_dg_srv:
            parsed_dg = False
            try:
                clean_dg = raw_dg_srv.rstrip("=")
                padded_dg = clean_dg + ("=" * (-len(clean_dg) % 4))
                raw_dg_bytes = (
                    base64.urlsafe_b64decode(padded_dg)
                    if ("-" in clean_dg or "_" in clean_dg)
                    else base64.b64decode(padded_dg, validate=True)
                )
                dg_obj = json.loads(raw_dg_bytes.decode("utf-8"))
                if isinstance(dg_obj, dict):
                    parsed_dg = True
                    dtok = str(dg_obj.get("device_token") or "").strip()
                    dsign = str(dg_obj.get("dtoken_sign") or "").strip()
            except Exception:
                parsed_dg = False
            if not parsed_dg:
                dtok = raw_dg_srv
        if not dtok:
            dtok = str(data.get("device_token") or inner.get("device_token") or "").strip()
        if dtok:
            self._device_token = dtok
            harvested["device_token"] = dtok
        if dsign:
            self._dtoken_sign = dsign
            harvested["dtoken_sign"] = dsign

        egdi = str(data.get("klink_egdi") or inner.get("klink_egdi") or "")
        if egdi:
            self._klink_egdi = egdi
            harvested["klink_egdi"] = egdi

        cmpl = (
            low_hdrs.get("x-tt-cmpl-token")
            or cookies.get("cmpl_token")
            or str(data.get("cmpl_token") or inner.get("cmpl_token") or "")
        )
        if cmpl:
            self._cmpl_token = cmpl
            harvested["cmpl_token"] = cmpl

        ssid = cookies.get("ssid") or str(data.get("ssid") or "")
        if ssid:
            harvested["ssid"] = ssid

        csrf = (
            low_hdrs.get("x-tt-passport-csrf-token")
            or cookies.get("passport_csrf_token")
            or cookies.get("passport_csrf_token_default")
            or ""
        )
        if csrf:
            harvested["passport_csrf_token"] = csrf

        sess = cookies.get("sessionid") or cookies.get("sessionid_ss") or str(inner.get("session_key") or "")
        if sess:
            harvested["session_key"] = sess

        raw_sec_tok = (
            low_hdrs.get("x-ms-token")
            or low_hdrs.get("x-tt-sec-device-token")
            or str(data.get("sec_device_token") or inner.get("sec_device_token") or "")
        ).strip()
        if (
            raw_sec_tok
            and len(raw_sec_tok) <= 512
            and all(0x20 <= ord(c) <= 0x7E for c in raw_sec_tok)
        ):
            self._sec_device_token = raw_sec_tok
            harvested["sec_device_token"] = raw_sec_tok

        # Dynamic ClientKeyManager rotation (SsInterceptor.java:118-160 & ClientKeyManager.java:156-164)
        lanusk = low_hdrs.get("x-bd-lanusk") or ""
        lanusv = low_hdrs.get("x-bd-lanusv") or ""
        if lanusk and lanusv:
            self._bd_client_key = lanusk
            self._bd_kmsv = lanusv
            harvested["x_bd_client_key"] = lanusk
            harvested["x_bd_kmsv"] = lanusv

        feed_items = data.get("aweme_list") or inner.get("aweme_list")
        if isinstance(feed_items, list):
            for entry in reversed(feed_items):
                if isinstance(entry, dict):
                    raw_aweme_id = str(entry.get("aweme_id") or "").strip()
                    if raw_aweme_id != "7290123456789012345" and raw_aweme_id.isdigit() and len(raw_aweme_id) >= 10:
                        self._last_seen_aweme_id = raw_aweme_id
                        break

        # Newly observed live Passport / Clover no1a security & OIDC flags
        for hdr_key, out_key in (
            ("x-tt-store-sec-uid", "x_tt_store_sec_uid"),
            ("x-tt-token-sign", "x_tt_token_sign"),
            ("x-tt-token-appid", "x_tt_token_appid"),
            ("x-tt-session-sign", "x_tt_session_sign"),
            ("x-tt-passport-ztis", "x_tt_passport_ztis"),
            ("x-tt-paladin-process", "x_tt_paladin_process"),
            ("tt-idc-switch", "tt_idc_switch"),
            ("tt-session-tlb-tag", "tt_session_tlb_tag"),
            ("x-ss-etag", "x_ss_etag"),
            ("x-janus-info", "x_janus_info"),
        ):
            val = low_hdrs.get(hdr_key)
            if val:
                harvested[out_key] = val

        for body_key in (
            "email_ticket",
            "id_token",
            "id_token_id",
            "oidc_device_secret",
            "successful_login_token",
            "store_geo",
            "cloud_token",
            "device_redirect_info",
        ):
            bval = str(inner.get(body_key) or data.get(body_key) or "").strip()
            if bval:
                harvested[body_key] = bval

        d_tkt = (
            low_hdrs.get("d-ticket")
            or low_hdrs.get("d_ticket")
            or str(inner.get("d_ticket") or data.get("d_ticket") or "")
        ).strip()
        if not d_tkt and cookies.get("d_ticket"):
            d_tkt = urllib.parse.unquote(str(cookies.get("d_ticket") or "")).strip()
        if d_tkt:
            self._d_ticket = d_tkt
            harvested["d_ticket"] = d_tkt

        cloud_tok = harvested.get("cloud_token", "")
        if cloud_tok:
            self._cloud_token = cloud_tok

        oidc_sec = harvested.get("oidc_device_secret", "")
        if oidc_sec:
            self._oidc_device_secret = oidc_sec

        has_err_nonzero = bool(int(inner.get("error_code") or 0) != 0) if str(inner.get("error_code") or "").lstrip("-").isdigit() else False
        if (
            not has_err_nonzero
            and (harvested.get("x_tt_token") or cookies.get("sessionid") or cookies.get("sessionid_ss") or inner.get("session_key"))
        ):
            self._device_redirect_info = ""

        redirect_info = harvested.get("device_redirect_info", "")
        redir_dom = str(inner.get("domain") or inner.get("passport_domain") or "").strip()
        if redir_dom:
            from .api_catalog import validate_tiktok_https_base_url

            cand_url = redir_dom if "://" in redir_dom else f"https://{redir_dom}"
            try:
                validated = validate_tiktok_https_base_url(cand_url, allow_loopback=False)
                parsed_redir = urllib.parse.urlparse(validated)
                host_low = (parsed_redir.hostname or "").lower()
                if (
                    not parsed_redir.username
                    and not parsed_redir.password
                    and host_low.endswith((".tiktokv.com", ".tiktokv.eu", ".tiktokv.us"))
                ):
                    self._ttp_redirect_host = validated
                    if redirect_info:
                        self._device_redirect_info = redirect_info
                else:
                    logging.getLogger(__name__).warning("Ignoring non-mobile passport redirect host: %s", host_low)
            except ValueError as redir_exc:
                logging.getLogger(__name__).warning("Ignoring invalid passport redirect host: %s", redir_exc)
        elif redirect_info:
            self._device_redirect_info = redirect_info

        if self.store is not None and self.device_id:
            clean_mobile_cookies = _strip_web_only_cookies(cookies)
            self.store.update_security_keys(
                self.device_id,
                device_token=harvested.get("device_token"),
                klink_egdi=harvested.get("klink_egdi"),
                x_tt_token=harvested.get("x_tt_token"),
                store_idc=harvested.get("store_idc"),
                store_country=harvested.get("store_country"),
                cmpl_token=harvested.get("cmpl_token"),
                ssid=harvested.get("ssid"),
                passport_csrf_token=harvested.get("passport_csrf_token"),
                session_key=harvested.get("session_key"),
                ttreq_seq_id=self._ttreq_seq_id,
                ttreq_prev_url=self._ttreq_prev_url,
                cookies=clean_mobile_cookies,
                last_seen_aweme_id=self._last_seen_aweme_id or None,
                ts_sign=ts_sign_arg,
                sec_device_token=harvested.get("sec_device_token"),
                sign_seq=self._sign_seq if self._sign_seq > 0 else None,
                first_install_ms=self._first_install_ms if self._first_install_ms > 0 else None,
                cloud_token=harvested.get("cloud_token") or None,
                d_ticket=harvested.get("d_ticket"),
                oidc_device_secret=harvested.get("oidc_device_secret"),
                dtoken_sign=harvested.get("dtoken_sign"),
            )
        return harvested

    def cache_bdturing_ticket(self, verify_ticket: str) -> None:
        """Cache a solved BDTuring `x-vc-bdturing-verify-ticket` in memory and SQLite DeviceStore."""
        self._bdturing_verify_ticket = verify_ticket
        if self.store is not None and self.device_id:
            self.store.update_security_keys(self.device_id, bdturing_verify_ticket=verify_ticket)

    def register(
        self,
        *,
        activate: bool = True,
        encrypt_body: bool = True,
        persist: bool = True,
        validate_coherence: bool = True,
        bootstrap_trust: bool = False,
    ) -> DeviceRegistrationResult:
        """Register the active DeviceProfile with TikTok, bind returned IDs, and optionally run 4-step trust bootstrap."""
        if validate_coherence:
            self.validator.validate_strict(self.profile)
        res = self.registrar.register_device(
            self.profile,
            activate=activate,
            encrypt_body=encrypt_body,
        )
        if not res.device_id or not res.install_id:
            raise RegistrationError(f"Registration did not return valid DID/IID: {res.raw_response}")
        self._sync_identity(res)
        if persist and self.store is not None:
            self.store.save(
                self.profile,
                res,
                cookies=self.client.export_cookies(),
                proxy=self.proxy,
                ecdsa_private_key_hex=self._ecdsa_private_key_hex,
                sec_device_token=self._sec_device_token,
                sign_seq=self._sign_seq,
                first_install_ms=self._first_install_ms,
            )
            self.store.update_trust(
                res.device_id,
                delta=10 if activate else 5,
                event="device_registered",
                event_data={
                    "new_user": res.new_user,
                    "store_idc": self._store_idc,
                    "ecdsa_pub": self.ticket_guard.export_public_key_x962_b64()[:24],
                },
                warmup_stage=1,
                monotonic_warmup=True,
                ssid=res.ssid or None,
            )
            if self.risk_monitor is not None and res.new_user:
                self.risk_monitor.record_positive(res.device_id, "registered")
            if self.proxy and self.proxy_manager is not None:
                self.proxy_manager.bind(
                    res.device_id,
                    self.proxy,
                    expected_region=self.profile.region,
                    allow_shared=True,
                    network_mode=self.profile.access or None,
                    carrier_hint=self.profile.carrier or None,
                )
        if bootstrap_trust:
            self.bootstrap_initial_trust()
        return res

    def bootstrap_initial_trust(self, *, dwell_sec: float = 0.0) -> dict[str, Any]:
        """Execute the Full 6-Step Post-Registration Trust & Attestation Bootstrap (`Androiky v4.154.0` + `v36.5.4` DEX):
        1. `GET /service/settings/v3/?...&googleServiceEnable=1` (harvests `X-Tt-Store-Idc` & settings)
        2. `GET /service/2/log_settings/` (initializes BDTracker AppLog sampling config)
        3. `GET /tiktok/v1/ultimate/cmpl/settings/` (harvests `x-tt-cmpl-token` compliance token)
        4. `POST /service/2/dsign/` (synchronizes pinned REE NIST P-256 ECDSA `tt-ticket-guard-public-key` & `DeviceGuard` token)
        5. `POST /service/2/device_sdk/stats_collect/` (reports 10-group hardware vitality & electrochemical battery state)
        6. `POST /service/2/app_log/` (cold-start `launch` with 6-DoF gravity tilt + `feed_show` -> `video_play` -> `play_time` -> `slide_slip`)
        """
        summary: dict[str, Any] = {"device_id": self.device_id, "steps": {}}
        degraded_steps: list[str] = []
        try:
            tnc_res = self.discover_tnc_domains()
            summary["steps"]["tnc_get_domains_v5"] = tnc_res.get("status_code", 0)
        except Exception as exc:
            logging.getLogger(__name__).debug(
                "TNC domain discovery skipped during bootstrap: %s",
                redact_lease_tokens(redact_proxy_url(str(exc))),
            )
            summary["steps"]["tnc_get_domains_v5"] = 0
        from .remote_mobile_signer import is_cloud_mobile_signing_enabled

        if (
            not self._sec_device_token
            and self.device_id
            and self.install_id
            and (self.client.use_unidbg or is_cloud_mobile_signing_enabled())
        ):
            try:
                tok = self.fetch_sec_device_token()
                summary["steps"]["sdi_get_token"] = bool(tok)
                if not tok:
                    logging.getLogger(__name__).warning(
                        "sdi_get_token returned empty sec_device_token during bootstrap"
                    )
                    degraded_steps.append("sdi_get_token")
            except Exception as exc:
                logging.getLogger(__name__).warning(
                    "fetch_sec_device_token degraded during bootstrap: %s",
                    redact_lease_tokens(redact_proxy_url(str(exc))),
                )
                summary["steps"]["sdi_get_token"] = False
                degraded_steps.append("sdi_get_token")
        r_set: ApiResponse | None = None
        for attempt in range(2):
            try:
                r_set = self.call_catalog("settings_v3", params={"googleServiceEnable": "1"})
                break
            except TransportError as exc:
                low_exc = str(exc).lower()
                transient_exc = any(
                    tok in low_exc
                    for tok in (
                        "timed out",
                        "timeout",
                        "deadline elapsed",
                        "connection reset",
                        "unexpected eof",
                        "502",
                        "503",
                        "504",
                    )
                )
                if attempt == 0 and transient_exc:
                    continue
                logging.getLogger(__name__).warning(
                    "settings_v3 degraded during bootstrap: %s",
                    redact_lease_tokens(redact_proxy_url(str(exc))),
                )
                degraded_steps.append("settings_v3")
                break
        summary["steps"]["settings_v3"] = r_set.status_code if r_set is not None else 0

        r_log = self.log_settings()
        summary["steps"]["log_settings"] = r_log.status_code

        r_cmpl = self.compliance_settings()
        summary["steps"]["cmpl_settings"] = r_cmpl.status_code
        if int(r_cmpl.status_code or 0) != 200:
            logging.getLogger(__name__).warning(
                "cmpl_settings degraded during bootstrap: status=%s",
                r_cmpl.status_code,
            )
            degraded_steps.append("cmpl_settings")

        if sanitize_real_device_token(
            self._device_token,
            device_id=self.device_id,
            openudid=self.profile.openudid,
        ):
            r_dsign = self.sync_device_guard_dsign()
            summary["steps"]["dsign_device_guard"] = r_dsign.status_code

        r_stats = self.send_device_sdk_stats()
        summary["steps"]["device_sdk_stats_collect"] = r_stats.status_code

        if dwell_sec > 0.0:
            time.sleep(dwell_sec)

        r_app = self.send_browsing_precondition()
        summary["steps"]["app_log_precondition"] = r_app.status_code

        if "sdi_get_token" in degraded_steps and self._sec_device_token:
            degraded_steps.remove("sdi_get_token")
            summary["steps"]["sdi_get_token"] = True

        if degraded_steps:
            summary["degraded_steps"] = degraded_steps

        if self.store is not None and self.device_id:
            new_score = self.store.update_trust(
                self.device_id,
                delta=35,
                event="trust_bootstrap_6step_completed",
                event_data=summary["steps"],
                warmup_stage=2,
                monotonic_warmup=True,
                mark_applog=True,
            )
            summary["trust_score"] = new_score
            summary["warmup_stage"] = 2
        summary["lifecycle_state"] = {
            "is_cold_start": self.lifecycle.state.is_cold_start,
            "request_sequence_id": self.lifecycle.state.request_sequence_id,
            "dur_from_cold_start_ms": self.lifecycle.state.dur_from_cold_start_ms,
            "battery_pct": self.lifecycle.state.battery_pct,
        }
        summary["collected_keys"] = self.collected_keys_snapshot()
        return summary

    def ensure_session_trust_ready(self, *, dwell_sec: float = 0.0, send_applog: bool = True) -> bool:
        """Ensure the active device has completed initial trust bootstrap and fresh session AppLog."""
        if not self.device_id:
            return False
        dev = self.store.get(self.device_id) if self.store is not None else None
        cur_idc = (self._store_idc or "").strip().lower()
        cur_reg = (self.profile.region or "").strip().lower()
        requires_cmpl = cur_idc in _EU_IDCS or (not cur_idc and cur_reg in _EMEA_COUNTRIES)
        missing_cmpl = requires_cmpl and not self._cmpl_token
        if dev is None or dev.warmup_stage < 2 or missing_cmpl or not self._store_idc:
            self.bootstrap_initial_trust(dwell_sec=dwell_sec)
            return True
        if send_applog:
            if not self._last_seen_aweme_id:
                try:
                    self.call_catalog("feed", params={"count": "3", "pull_type": "2"})
                except Exception:
                    pass
            self.send_browsing_precondition()
        return False

    def ensure_veteran_trust_ready(
        self,
        *,
        age_days: int = 45,
        dwell_sec: float = 0.5,
    ) -> dict[str, Any]:
        """Bring the active device to a trusted long-lived veteran state before a high-risk
        password login: run the 6-step trust bootstrap (if not already done) then instantly
        backdate the install to a multi-day veteran (`user_period=1`, `warmup_stage=3`) so the
        first credential POST does not originate from a seconds-old device. No real dwell."""
        summary: dict[str, Any] = {"device_id": self.device_id}
        self.ensure_session_trust_ready(dwell_sec=dwell_sec, send_applog=False)
        if age_days <= 0:
            summary["aged"] = False
            return summary
        persisted = self.store.get(self.device_id) if (self.store and self.device_id) else None
        already_veteran = bool(
            persisted
            and persisted.warmup_stage >= 3
            and getattr(persisted.profile, "user_period", 0) == 1
        )
        if already_veteran:
            summary["aged"] = False
            summary["already_veteran"] = True
            return summary
        import hashlib as _hashlib

        seed = _hashlib.sha256(f"age:{self.profile.openudid}".encode("utf-8")).digest()
        jitter = int.from_bytes(seed[:4], "big") % 21 - 10
        effective_days = max(14, age_days + jitter)
        veteran = self.mature_to_veteran_device(age_days=effective_days)
        summary["aged"] = True
        summary["device_age_days"] = veteran.profile.device_age_days
        summary["warmup_stage"] = veteran.warmup_stage
        return summary

    _PASSIVE_WARMUP_MIN_INTERVAL_S: Final[int] = 18 * 3600
    _PASSIVE_WARMUP_STAGE3_MIN_AGE_S: Final[int] = 3 * 86_400
    _PASSIVE_WARMUP_STAGE3_MIN_ACTIVE_DAYS: Final[int] = 3
    _PASSIVE_WARMUP_STAGE3_MIN_TRUST: Final[int] = 85

    @staticmethod
    def _extract_safe_tnc_hosts(payload: Any) -> dict[str, str]:
        if not isinstance(payload, dict):
            return {}
        data = payload.get("data")
        roots = [payload] + ([data] if isinstance(data, dict) else [])
        discovered: dict[str, str] = {}

        def _consider(src_key: str, candidate: Any) -> None:
            if not isinstance(candidate, str):
                return
            host = candidate.strip().lower().rstrip(".")
            if not is_allowed_tiktok_hostname(host, allow_loopback=False):
                return
            if not host.endswith((".tiktokv.com", ".tiktokv.eu", ".tiktokv.us")):
                return
            if host.startswith("mssdk") and "-normal" in host:
                role = "mssdk"
            elif host.startswith("log") and "-normal-" in host:
                role = "log"
            elif host.startswith("api") and "-normal-" in host:
                role = "api"
            else:
                return
            discovered.setdefault(role, f"https://{host}")

        for root in roots:
            hmap = root.get("host_replace_map")
            if isinstance(hmap, dict):
                for orig, target in hmap.items():
                    _consider(str(orig), target)
            actions = root.get("ttnet_dispatch_actions")
            if isinstance(actions, list):
                for act in actions:
                    if not isinstance(act, dict):
                        continue
                    sinfo = act.get("strategy_info")
                    if isinstance(sinfo, dict):
                        for orig, target in sinfo.items():
                            _consider(str(orig), target)
                    param = act.get("param")
                    if not isinstance(param, dict):
                        continue
                    svc = str(param.get("service_name") or "")
                    p_sinfo = param.get("strategy_info")
                    if isinstance(p_sinfo, dict):
                        for orig, target in p_sinfo.items():
                            _consider(f"{svc} {orig}", target)
                    for map_key in ("host_map", "dispatch_map", "host_replace_map"):
                        inner_map = param.get(map_key)
                        if isinstance(inner_map, dict):
                            for orig, target in inner_map.items():
                                _consider(f"{svc} {orig}", target)
                    if "host" in param:
                        _consider(svc, param.get("host"))
        return discovered

    def discover_tnc_domains(self) -> dict[str, Any]:
        params = {
            "abi": self.profile.cpu_abi,
            "ac": self.profile.access or "wifi",
            "aid": "1233",
            "app_name": "musical_ly",
            "carrier_region": (self.profile.carrier_region or self.profile.region).lower(),
            "channel": "googleplay",
            "cronet_version": "e0982297_2024-08-29",
            "delay": "0",
            "device_brand": self.profile.device_brand,
            "device_id": self.device_id,
            "device_platform": "android",
            "device_type": self.profile.device_model,
            "manifest_version_code": str((tnc_spec := get_apk_version_spec(getattr(self.profile, "app_version", None))).manifest_version_code),
            "os_api": str(self.profile.os_api),
            "os_version": str(self.profile.os_version),
            "region": self.profile.region.lower(),
            "sys_region": self.profile.region.lower(),
            "tnc_src": "1",
            "ttnet_version": tnc_spec.okhttp_version,
            "update_version_code": str(tnc_spec.version_code),
            "user_id": "0",
            "version_code": tnc_spec.short_version_code,
            "version_name": tnc_spec.app_version,
        }
        extra_hdrs = {"cookie_init_done": "1"}
        if self._tnc_etag:
            extra_hdrs["local-etag"] = self._tnc_etag
        resp = self.call_catalog("tnc_get_domains_v5", params=params, extra_headers=extra_hdrs)
        status_code = int(resp.status_code or 0)
        low_hdrs = {k.lower(): v for k, v in (resp.headers or {}).items()}
        discovered: dict[str, str] = {}
        if status_code == 200:
            etag = str(low_hdrs.get("x-ss-etag") or "").strip()
            if etag:
                self._tnc_etag = etag[:128]
            if isinstance(resp.json_data, dict):
                discovered = self._extract_safe_tnc_hosts(resp.json_data)
            elif (
                isinstance(resp.body, (bytes, bytearray))
                and len(resp.body) <= 131_072
                and resp.body.lstrip().startswith(b"{")
            ):
                try:
                    discovered = self._extract_safe_tnc_hosts(json.loads(bytes(resp.body).decode("utf-8")))
                except Exception:
                    discovered = {}
            if discovered:
                cur_idc = (self._store_idc or "").strip().lower()
                cur_reg = (self.profile.region or "").strip().lower()
                is_us_enclave = cur_idc in ("useast5", "useast8") or (
                    not cur_idc and cur_reg in _US_ENCLAVE_REGIONS
                )
                if (
                    is_us_enclave
                    and "mssdk" in discovered
                    and not discovered["mssdk"].endswith(".tiktokv.us")
                ):
                    discovered = {k: v for k, v in discovered.items() if k != "mssdk"}
                self._tnc_host_map.update(discovered)
        return {
            "status_code": status_code,
            "discovered_roles": sorted(discovered.keys()),
            "has_tnc_config": status_code == 200 and bool(low_hdrs.get("x-tt-tnc-config")),
            "has_etag": bool(self._tnc_etag),
        }

    def send_ri_report(self, ciphertext: bytes, *, msgtk: str = "1") -> ApiResponse:
        if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) == 0:
            raise ValueError("send_ri_report requires non-empty native ciphertext bytes")
        ri_spec = get_apk_version_spec(getattr(self.profile, "app_version", None))
        params = {
            "aid": "1233",
            "app_ver": ri_spec.app_version,
            "bd_did": self.device_id,
            "client_type": "inhouse",
            "device_platform": "android",
            "did": self.device_id,
            "iid": self.install_id,
            "lc_id": "2142840551",
            "mode": "2",
            "msgtk": str(msgtk or "1"),
            "platform": "android",
            "region_type": "ov",
            "sdk_ver": ri_spec.ri_report_sdk_ver,
            "sdk_ver_code": ri_spec.ri_report_sdk_ver_code,
            "sdkid": "",
            "subaid": "",
            "version_code": str(ri_spec.version_code),
        }
        return self.call_catalog("mssdk_ri_report", params=params, raw_body=bytes(ciphertext))

    def run_passive_warmup_tick(self, *, now_ts: float | None = None) -> dict[str, Any]:
        if not self.device_id or self.store is None:
            raise RuntimeError("Passive warmup requires a persisted registered device")
        dev = self.store.get(self.device_id)
        if dev is None:
            raise RuntimeError(f"Unknown persisted device_id: {self.device_id}")
        r_log = self.log_settings()
        r_feed = self.call_catalog("feed", params={"count": "3", "pull_type": "2"})
        r_app = self.send_browsing_precondition()
        steps = {
            "log_settings": int(r_log.status_code or 0),
            "feed": int(r_feed.status_code or 0),
            "app_log": int(r_app.status_code or 0),
        }
        ok_count = sum(1 for code in steps.values() if code == 200)
        if ok_count < 2:
            return {
                "success": False,
                "device_id": self.device_id,
                "warmup_stage": int(dev.warmup_stage or 0),
                "trust_score": min(100, max(0, int(dev.trust_score or 0))),
                "cumulative_active_days": int(dev.cumulative_active_days or 1),
                "promoted_to_stage3": False,
                "steps": steps,
            }
        now = float(now_ts if now_ts is not None else time.time())
        last_at = float(dev.last_applog_at or 0.0)
        elapsed_since_last = now - last_at
        app_log_ok = steps["app_log"] == 200
        new_active_days = int(dev.cumulative_active_days or 1) + (
            1
            if app_log_ok and (last_at <= 0.0 or elapsed_since_last >= self._PASSIVE_WARMUP_MIN_INTERVAL_S)
            else 0
        )
        new_launches = int(dev.launch_times or 1) + 1
        delta = 10
        candidate_trust = min(100, int(dev.trust_score or 0) + delta)
        device_age_s = max(0.0, now - float(dev.created_at or now))
        can_promote = (
            device_age_s >= self._PASSIVE_WARMUP_STAGE3_MIN_AGE_S
            and new_active_days >= self._PASSIVE_WARMUP_STAGE3_MIN_ACTIVE_DAYS
            and candidate_trust >= self._PASSIVE_WARMUP_STAGE3_MIN_TRUST
        )
        target_stage = 3 if can_promote else max(int(dev.warmup_stage or 0), 2)
        new_score = self.store.update_trust(
            self.device_id,
            delta=delta,
            event="passive_warmup_tick",
            event_data=steps,
            warmup_stage=target_stage,
            monotonic_warmup=True,
            mark_applog=app_log_ok,
            mark_first_feed=(steps["feed"] == 200),
            launch_times=new_launches,
            cumulative_active_days=new_active_days,
        )
        return {
            "success": True,
            "device_id": self.device_id,
            "warmup_stage": target_stage,
            "trust_score": min(100, max(0, int(new_score))),
            "cumulative_active_days": new_active_days,
            "promoted_to_stage3": target_stage >= 3 and int(dev.warmup_stage or 0) < 3,
            "steps": steps,
        }

    @property
    def effective_api_host(self) -> str:
        """Resolve regional API gateway (`api16-normal-no1a.tiktokv.eu` for EU Clover `no1a`/EMEA, `api16-normal-c-useast1a.tiktokv.com` for Americas, `api16-normal-c-alisg.tiktokv.com` for APAC)."""
        if self.api_host != DEFAULT_API_HOST.rstrip("/"):
            return self.api_host
        tnc_api = self._tnc_host_map.get("api", "")
        if tnc_api:
            return tnc_api
        cookies = self.client.export_cookies()
        idc = self._store_idc or cookies.get("store-idc", "")
        return resolve_regional_host(region=self.profile.region, store_idc=idc, host_type="api")

    @property
    def effective_log_host(self) -> str:
        """Resolve regional log gateway (`log16-normal-no1a.tiktokv.eu` for EU Clover `no1a`/EMEA, `log16-normal-useast5.tiktokv.us` for US TDS, `log-va.tiktokv.com` for APAC/Global) to prevent `HTTP 403 tt_block=2022` cross-perimeter blocks."""
        if self.log_host and self.log_host != DEFAULT_LOG_HOST.rstrip("/"):
            return self.log_host
        tnc_log = self._tnc_host_map.get("log", "")
        if tnc_log:
            return tnc_log
        cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
        idc = self._store_idc or cookies.get("store-idc", "")
        return resolve_regional_host(region=self.profile.region, store_idc=idc, host_type="log")

    @property
    def effective_mssdk_host(self) -> str:
        tnc_mssdk = self._tnc_host_map.get("mssdk", "")
        if tnc_mssdk:
            return tnc_mssdk
        cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
        idc = self._store_idc or cookies.get("store-idc", "")
        return resolve_regional_host(region=self.profile.region, store_idc=idc, host_type="mssdk")

    @staticmethod
    def _is_actionable_idc_switch(raw_hdr: str | None) -> bool:
        val = str(raw_hdr or "").strip()
        if not val:
            return False
        cmd_part = val.split("@", 1)[0].strip()
        if not cmd_part or cmd_part == "10000":
            return False
        return True

    def _resolve_fallback_cluster_host(self, primary_host: str, host_type: str) -> str | None:
        """Select region-matched fallback cluster when primary TLB/CDN returns 502/503 or actionable `tt-idc-switch`."""
        cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
        country = (cookies.get("store-country-code") or self._store_country or self.profile.region or "").strip().lower()
        target_idc = (cookies.get("tt-target-idc") or "").strip().lower()
        primary_clean = primary_host.rstrip("/")
        candidate_idcs: list[str] = []
        if target_idc:
            candidate_idcs.append(target_idc)
        if country in _EMEA_COUNTRIES:
            candidate_idcs.extend(["no1a", "useast2a", "alisg"])
        elif country in _APAC_COUNTRIES:
            candidate_idcs.extend(["alisg", "useast2a", "useast1a"])
        else:
            candidate_idcs.extend(["useast2a", "useast1a", "alisg"])
        for fb_idc in candidate_idcs:
            fb_host = resolve_regional_host(
                region=country or self.profile.region,
                store_idc=fb_idc,
                host_type=host_type,
            ).rstrip("/")
            if fb_host and fb_host != primary_clean:
                return fb_host
        return None

    def sync_device_guard_dsign(self) -> ApiResponse:
        """Synchronize pinned ECDSA P-256 public key & server-issued device_token via `/service/2/dsign/` when present."""
        import hashlib

        tok = sanitize_real_device_token(
            self._device_token,
            device_id=self.device_id,
            openudid=self.profile.openudid,
        )
        if not tok:
            return ApiResponse(
                status_code=204,
                url="",
                headers={},
                body=b"{}",
                json_data={"skipped": True, "reason": "no_server_device_token"},
            )
        dg_hdrs = self.ticket_guard.build_device_guard_headers(
            device_token=tok,
            request_path=Endpoints.DSIGN_DEVICE_GUARD,
            dtoken_sign=self._dtoken_sign,
        )
        raw_digest = hashlib.sha256(tok.encode("utf-8")).digest()
        return self.call(
            "POST",
            Endpoints.DSIGN_DEVICE_GUARD,
            params={"token": tok},
            raw_body=raw_digest,
            encrypt=True,
            host=self.effective_log_host,
            extra_headers=dg_hdrs,
        )

    def execute_stateful_lifecycle_handshake(
        self,
        *,
        provisioned_device_id: str = "7712260435706414600",
        provisioned_install_id: str = "7712262302921492242",
        provisioned_device_token: str = "dtok_stateful_session_01",
        provisioned_tt_token: str = "0300f201_stateful_passport_token",
        ts: int = 1795654558,
    ) -> dict[str, Any]:
        """Execute and trace the complete 4-Phase Stateful Native Emulation Lifecycle
        (`1_init_environment` -> `2_register_device_pre_did` -> `3_provision_tokens_and_dsign` -> `4_stateful_authenticated_sign_request`)
        preventing 'Orphaned Requests' across Unidbg worker context switches."""
        import hashlib

        # Phase 1: init_environment (Pre-DID state: empty device_id/install_id, pinned ECDSA P-256 keypair)
        orig_did, orig_iid, orig_dtok, orig_tt = self.device_id, self.install_id, self._device_token, self._x_tt_token
        try:
            # Phase 2: register_device_pre_did (device_id="", x-tt-request-tag="t=0;n=1", tt_data=a)
            pre_reg_req = self.registrar.prepare_register_request(
                self.profile,
                ts=ts,
                encrypt_body=True,
                device_id="",
                install_id="",
            )

            # Phase 3: provision_tokens_and_dsign (hydrate issued DID/IID, pin ECDSA P-256 public key via /service/2/dsign/)
            self._sync_identity(
                DeviceRegistrationResult(
                    device_id=provisioned_device_id,
                    install_id=provisioned_install_id,
                    cdid=self.profile.cdid,
                    openudid=self.profile.openudid,
                    device_token=provisioned_device_token,
                    x_tt_token=provisioned_tt_token,
                )
            )
            self._device_token = provisioned_device_token
            self._x_tt_token = provisioned_tt_token
            dg_hdrs = self.ticket_guard.build_device_guard_headers(
                device_token=provisioned_device_token,
                request_path=Endpoints.DSIGN_DEVICE_GUARD,
                timestamp_sec=ts + 1,
                dtoken_sign=self._dtoken_sign,
            )
            dsign_req = self.prepare_api_request(
                "POST",
                Endpoints.DSIGN_DEVICE_GUARD,
                params={"token": provisioned_device_token},
                raw_body=hashlib.sha256(provisioned_device_token.encode("utf-8")).digest(),
                encrypt=True,
                host=self.effective_log_host,
                extra_headers=dg_hdrs,
                ts=ts + 1,
            )

            # Phase 4: stateful_authenticated_sign_request (post-DID tag="t=0;n=0", hydrated DID/IID in Unidbg + TicketGuard v3 + ttreq chain)
            auth_like_req = self.prepare_like_video(
                "7665165595221970198",
                digg_type=1,
                enter_from="others_homepage",
                ts=ts + 2,
            )
            return {
                "1_init_environment": {
                    "model": self.profile.device_model,
                    "openudid": self.profile.openudid,
                    "ecdsa_public_key_x962": self.ticket_guard.export_public_key_x962_b64(),
                    "hardware_dna_hash": self.profile.hardware_dna_hash,
                },
                "2_register_device_pre_did": pre_reg_req,
                "3_provision_tokens_and_dsign": dsign_req,
                "4_stateful_authenticated_sign_request": auth_like_req,
            }
        finally:
            self._device_token = orig_dtok
            self._x_tt_token = orig_tt
            if orig_did or orig_iid:
                self._sync_identity(
                    DeviceRegistrationResult(
                        device_id=orig_did,
                        install_id=orig_iid,
                        cdid=self.profile.cdid,
                        openudid=self.profile.openudid,
                    )
                )

    def send_device_sdk_stats(self) -> ApiResponse:
        """Step 5 (`Endpoints.DEVICE_SDK_STATS_COLLECT`): Dispatch hardware & session vitality telemetry to `/service/2/device_sdk/stats_collect/`."""
        stats_payload = self.lifecycle.build_stats_collect_payload(
            self.profile,
            device_id=self.device_id,
            install_id=self.install_id,
        )
        return self.call(
            "POST",
            Endpoints.DEVICE_SDK_STATS_COLLECT,
            json_body=stats_payload,
            encrypt=True,
            host=self.effective_log_host,
        )

    def reinstall_clear(
        self,
        *,
        encrypt_body: bool = True,
        probe_live: bool = False,
    ) -> DeviceRegistrationResult:
        """Simulate Android pm clear / reinstall: preserve openudid + hardware, rotate cdid + clientudid, re-register."""
        persisted_proxy = ""
        if self.store is not None and self.device_id:
            persisted = self.store.get(self.device_id)
            persisted_proxy = (persisted.proxy if persisted is not None else "") or ""
            self.profile = self.store.prepare_reinstall(self.device_id)
        else:
            from dataclasses import replace

            self.profile = replace(
                self.profile,
                cdid=str(uuid.uuid4()),
                clientudid=str(uuid.uuid4()),
            )
        if self.proxy and (probe_live or _proxy_urls_differ(self.proxy, persisted_proxy)):
            self.sync_proxy_hardware(self.proxy, probe_live=probe_live, persist=False)
        self.client.device_id = ""
        self.client.iid = ""
        return self.register(activate=True, encrypt_body=encrypt_body, persist=True)

    def common_params(
        self,
        ts: int | None = None,
        req_id: str | None = None,
        anchor: TemporalAnchor | None = None,
    ) -> list[tuple[str, str]]:
        """Return full MuMu-verified 43-param APK query params bound to the active DeviceProfile & DID/IID (Δt = 0ms)."""
        ta = anchor or TemporalAnchor.now(ts_sec=ts, sub_ms=123 if ts is not None else None)
        return self.registrar._build_api_query_params(
            self.profile,
            now_s=ta.epoch_sec,
            now_ms=ta.epoch_ms,
            device_id=self.device_id,
            iid=self.install_id,
            account_region=(self._store_country or self.profile.region).upper(),
        )

    def apk_headers(self, *, req_ticket_ms: int, has_did: bool = True) -> dict[str, str]:
        """Return full MuMu-verified APK baseline HTTP headers + Anti-Akamai / Anti-BDTuring tokens prior to MetaSec signing."""
        with self._cookie_lock:
            cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
        is_logged_in = 1 if self._has_active_user_session() else 0
        hdrs: dict[str, str] = {
            "accept": "application/json",
            "accept-encoding": "gzip",
            "passport-sdk-version": "6030790",
            "rpc-persist-pyxis-policy-v-tnc": "1",
            "sdk-version": "2",
            "user-agent": self.client.user_agent,
            "x-metasec-event-source": "native",
            "x-metasec-pns-event-id": str(uuid.uuid4()),
            "x-ss-dp": str(self.client.aid),
            "x-ss-req-ticket": str(req_ticket_ms),
            "x-tt-dm-status": f"login={is_logged_in};ct=1;rt={1 if is_logged_in else 7}",
            "x-tt-pba-enable": "1",
            "x-tt-request-tag": f"t=0;n={0 if has_did else 1}",
            "x-tt-store-region": (self._store_country or self.profile.region).lower(),
            "x-tt-store-region-src": "uid" if is_logged_in else "did",
            "x-tt-trace-id": generate_tiktok_trace_id(device_id=self.device_id, aid=self.client.aid),
            "x-vc-bdturing-sdk-version": get_apk_version_spec(getattr(self.profile, "app_version", None)).bdturing_sdk_version,
            **format_cronet_network_headers(rtt_ms=self.sensor.rtt_ms, access=self.profile.access or "wifi"),
        }
        if self._bd_client_key and self._bd_kmsv:
            hdrs["x-bd-client-key"] = self._bd_client_key
            hdrs["x-bd-kmsv"] = self._bd_kmsv
        if self._x_tt_token:
            hdrs["x-tt-token"] = self._x_tt_token
        if self._cmpl_token:
            hdrs["x-tt-cmpl-token"] = self._cmpl_token
        csrf = cookies.get("passport_csrf_token") or cookies.get("passport_csrf_token_default")
        if csrf:
            hdrs["x-tt-passport-csrf-token"] = csrf
        if self._bdturing_verify_ticket:
            hdrs["x-vc-bdturing-verify-ticket"] = self._bdturing_verify_ticket
        self.lifecycle.advance_request(now_ms=req_ticket_ms)
        hdrs.update(self.lifecycle.lifecycle_headers())
        # Sync gradual battery drain (-0.05%/req) and electrochemical voltage back to active SensorProfile
        new_lvl = int(self.lifecycle.state.battery_pct)
        object.__setattr__(self.sensor, "battery_level", new_lvl)
        object.__setattr__(self.sensor, "battery_voltage_mv", 3600 + int(new_lvl * 7.5))
        return hdrs

    def prepare_api_request(
        self,
        method: str,
        path: str,
        *,
        params: list[tuple[str, str]] | dict[str, str] | None = None,
        form: dict[str, Any] | None = None,
        json_body: dict[str, Any] | list[Any] | None = None,
        raw_body: bytes | None = None,
        encrypt: bool = False,
        compress_type: TTCompressType | str | None = None,
        host: str | None = None,
        extra_headers: dict[str, str] | None = None,
        include_common_params: bool = True,
        ts: int | None = None,
        anchor: TemporalAnchor | None = None,
        ticket_guard_spec: dict[str, Any] | None = None,
        sign_mode_hint: str | None = None,
    ) -> dict[str, Any]:
        """Build, optionally ttEncrypt (via libEncryptor.so) or TTRequestCompressManager-compress,
        and MetaSec-sign ANY TikTok APK endpoint with Δt=0ms."""
        active_anchor = anchor if anchor is not None else TemporalAnchor.now(ts_sec=ts, sub_ms=123 if ts is not None else None)
        now_s = active_anchor.epoch_sec
        now_ms = active_anchor.epoch_ms
        norm_path = path if path.startswith("/") else f"/{path}"
        if host:
            base = host.rstrip("/")
        else:
            spec: ApiEndpointSpec | None = None
            try:
                spec = get_api_spec(norm_path)
            except KeyError:
                spec = None
            if spec is not None and spec.host_type == "log":
                base = self.effective_log_host.rstrip("/")
            elif spec is not None and spec.host_type == "mssdk":
                base = self.effective_mssdk_host.rstrip("/")
            elif spec is not None and spec.host_type not in ("api", "web", "webcast_web", "passport"):
                with self._cookie_lock:
                    cur_cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
                cur_idc = self._store_idc or cur_cookies.get("store-idc", "")
                base = resolve_regional_host(
                    region=self.profile.region,
                    store_idc=cur_idc,
                    host_type=spec.host_type,
                ).rstrip("/")
            else:
                base = self.effective_api_host.rstrip("/")

        body_bytes = b""
        content_type: str | None = None
        content_encoding: str | None = None
        bd_content_encoding: str | None = None
        if raw_body is not None:
            body_bytes = raw_body
            content_type = "application/octet-stream"
        elif json_body is not None:
            body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            content_type = "application/json; charset=utf-8"
        elif form is not None:
            body_bytes = urlencode(form).encode("utf-8")
            content_type = "application/x-www-form-urlencoded; charset=UTF-8"

        from .remote_mobile_signer import (
            REMOTE_MOBILE_SIGNER,
            is_cloud_mobile_signing_enabled,
            resolve_cloud_sign_mode,
        )
        from .ttencrypt import MAX_TTENCRYPT_BODY_BYTES

        use_cloud = is_cloud_mobile_signing_enabled()
        eff_cloud_mode = sign_mode_hint or resolve_cloud_sign_mode(norm_path)
        use_cloud_envelope = bool(
            use_cloud
            and (encrypt or ticket_guard_spec is not None or bool(self._device_token))
        )
        is_bd_gzip = isinstance(compress_type, str) and compress_type.strip().lower() == "bd_gzip"

        if use_cloud_envelope:
            encrypted = bool(encrypt and body_bytes and len(body_bytes) <= MAX_TTENCRYPT_BODY_BYTES)
            final_body = body_bytes
            if not encrypted and compress_type is not None and final_body:
                if is_bd_gzip:
                    final_body, bd_content_encoding = TTRequestCompressManager.compress_body(
                        final_body,
                        compress_type="gzip",
                    )
                else:
                    final_body, content_encoding = TTRequestCompressManager.compress_body(
                        final_body,
                        compress_type=compress_type,
                    )
        else:
            final_body, encrypted = maybe_encrypt_body(
                body_bytes,
                encrypt=encrypt,
                use_unidbg=self.use_unidbg,
                ttencrypt_url=self.client.ttencrypt_url,
                fallback_python=self.fallback_python,
                os_api=int(getattr(self.profile, "os_api", 0) or 0) or None,
            )
        if encrypted:
            content_type = "application/octet-stream;tt-data=a"
        elif not use_cloud_envelope and compress_type is not None and final_body:
            if is_bd_gzip:
                final_body, bd_content_encoding = TTRequestCompressManager.compress_body(
                    final_body,
                    compress_type="gzip",
                )
            else:
                final_body, content_encoding = TTRequestCompressManager.compress_body(
                    final_body,
                    compress_type=compress_type,
                )

        query_items: list[tuple[str, str]] = []
        endpoint_items: list[tuple[str, str]] = []
        trailing_sig_items: list[tuple[str, str]] = []
        if encrypted:
            query_items.append(("tt_data", "a"))
        if params:
            raw_pairs = list(params.items()) if isinstance(params, dict) else list(params)
            for k, v in raw_pairs:
                if k in ("X-Bogus", "_signature"):
                    trailing_sig_items.append((k, v))
                else:
                    endpoint_items.append((k, v))
        norm_low = norm_path.lower().rstrip("/")
        if include_common_params:
            common_pairs = self.common_params(anchor=active_anchor)
            if norm_low in ("/passport/app/region", "/passport/app/region_alert"):
                keep_keys = {"channel", "aid", "app_name", "version_code", "sys_region", "carrier_region", "iid", "device_id"}
                common_pairs = [(k, v) for k, v in common_pairs if k in keep_keys]
            elif norm_low.startswith("/passport/"):
                common_pairs = [(k, v) for k, v in common_pairs if k != "account_region"]
            common_keys = {k for k, _ in common_pairs}
            endpoint_override = {k: v for k, v in endpoint_items if k in common_keys}
            for k, v in common_pairs:
                query_items.append((k, endpoint_override.get(k, v)))
            for k, v in endpoint_items:
                if k not in common_keys:
                    query_items.append((k, v))
        else:
            query_items.extend(endpoint_items)
        if trailing_sig_items:
            query_items.extend(trailing_sig_items)

        url = self.client.build_url(f"{base}{norm_path}", query_items)

        has_post_body_contract = method.upper() == "POST" and (
            raw_body is not None or json_body is not None or form is not None
        )
        stub_source = body_bytes if bd_content_encoding else final_body
        stub = (
            ""
            if (use_cloud_envelope and encrypted)
            else (
                compute_x_ss_stub(stub_source)
                if stub_source
                else ("D41D8CD98F00B204E9800998ECF8427E" if has_post_body_contract else "")
            )
        )
        strip_web_session = False
        with self._cookie_lock:
            cookies_dict = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
            if extra_headers and extra_headers.get("x-internal-strip-web-session") == "1":
                strip_web_session = True
                extra_headers = {k: v for k, v in extra_headers.items() if k != "x-internal-strip-web-session"}
                for s_key in ("sessionid", "sessionid_ss", "sid_tt", "sid_guard", "uid_tt", "uid_tt_ss", "multi_sids", "sid_ucp_v1", "ssid_ucp_v1"):
                    cookies_dict.pop(s_key, None)
            if self._store_idc:
                cookies_dict.setdefault("store-idc", self._store_idc)
            if self._store_country:
                cookies_dict.setdefault("store-country-code", self._store_country)
            self._ttreq_seq_id += 1
            cookies_dict.setdefault("ttreq", calculate_ttreq_token(self._ttreq_seq_id, now_ms, self._ttreq_prev_url))
            self._ttreq_prev_url = url
            self.cookie_jar._seq_id = self._ttreq_seq_id
            self.cookie_jar._prev_url = url
        req_host = (urllib.parse.urlparse(url).hostname or "").lower()
        if not (req_host == "tiktok.com" or req_host.endswith(".tiktok.com")):
            cookies_dict = strip_web_only_cookies(cookies_dict)
        cookie_hdr = "; ".join(f"{k}={v}" for k, v in cookies_dict.items())
        cur_sign_seq = self.next_sign_seq()
        unidbg_profile = self.build_signing_device_profile(sign_seq=cur_sign_seq, now_ms=now_ms)

        headers = self.apk_headers(req_ticket_ms=now_ms, has_did=bool(self.device_id and self.install_id))
        if strip_web_session:
            headers.pop("x-tt-token", None)
            headers["x-tt-dm-status"] = "login=0;ct=1;rt=7"
            headers["x-tt-store-region-src"] = "did"
        if content_type:
            headers["content-type"] = content_type
        if content_encoding:
            headers["content-encoding"] = content_encoding
        if bd_content_encoding:
            headers["x-bd-content-encoding"] = bd_content_encoding
        if stub:
            headers["x-ss-stub"] = stub
        if cookie_hdr:
            headers["cookie"] = cookie_hdr
        if extra_headers:
            headers.update(extra_headers)
        if norm_low.startswith("/passport/"):
            for drop_hdr in (
                "accept",
                "dur_from_cold_start",
                "tt-cold-start",
                "x-metasec-event-source",
                "x-metasec-pns-event-id",
                "x-net-info",
                "x-tt-dataflow-id",
                "x-tt-network-quality",
                "x-tt-request-tag",
                "x-tt-trace-log",
            ):
                headers.pop(drop_hdr, None)
            if norm_low != "/passport/app/auth_broadcast":
                headers.pop("x-tt-store-region", None)
                headers.pop("x-tt-store-region-src", None)
            is_passport_logged_in = bool(self._has_active_user_session()) and not strip_web_session
            if not is_passport_logged_in or headers.get("x-tt-bypass-dp") == "1":
                headers.pop("rpc-persist-pyxis-policy-v-tnc", None)
                headers.pop("x-ss-dp", None)
            if is_passport_logged_in:
                headers.setdefault("x-bd-kmsv", self._bd_kmsv or "0")
                if cookies_dict.get("multi_sids") and norm_low in (
                    "/passport/cloud_token/enable",
                    "/passport/token/beat/v2",
                    "/passport/account/info/v2",
                ):
                    headers.setdefault("x-tt-multi-sids", cookies_dict["multi_sids"])

        if use_cloud_envelope:
            seed_hex = self.ticket_guard._seed.hex()
            tg_arg: dict[str, Any] | None = None
            if ticket_guard_spec is not None:
                tg_ts_sign = str(
                    ticket_guard_spec["ts_sign"]
                    if "ts_sign" in ticket_guard_spec and ticket_guard_spec["ts_sign"] is not None
                    else self._ts_sign or ""
                )
                tg_arg = {
                    "ticket": str(ticket_guard_spec.get("ticket") or ""),
                    "request_path": str(ticket_guard_spec.get("request_path") or norm_path),
                    "timestamp_sec": int(ticket_guard_spec.get("timestamp_sec") or now_s),
                    "private_key_seed_hex": seed_hex,
                    "ts_sign": tg_ts_sign,
                }
            dg_arg: dict[str, Any] | None = None
            clean_dtok = sanitize_real_device_token(
                self._device_token,
                device_id=self.device_id,
                openudid=self.profile.openudid,
            )
            if clean_dtok and (eff_cloud_mode != "fast" or ticket_guard_spec is not None):
                dg_arg = {
                    "device_token": clean_dtok,
                    "request_path": norm_path,
                    "timestamp_sec": now_s,
                    "dtoken_sign": self._dtoken_sign,
                    "iteration_version": "1",
                    "private_key_seed_hex": seed_hex,
                }
            env_res = REMOTE_MOBILE_SIGNER.sign_envelope(
                url=url,
                cookies=cookie_hdr,
                device_id=self.device_id,
                iid=self.install_id,
                data_b64=base64.b64encode(final_body).decode("ascii") if (encrypted and final_body) else "",
                stub=stub,
                user_agent=self.client.user_agent,
                timestamp=now_s,
                sec_device_token=self._sec_device_token,
                device_profile=unidbg_profile,
                headers=headers,
                encrypt_body=encrypted,
                gzip=True,
                mode=eff_cloud_mode,
                ticket_guard=tg_arg,
                device_guard=dg_arg,
            )
            if encrypted and env_res["encrypted_b64"]:
                final_body = base64.b64decode(env_res["encrypted_b64"])
            if env_res["stub"]:
                stub = env_res["stub"]
                headers["x-ss-stub"] = stub
            sig_headers = env_res["headers"]
        elif use_cloud:
            sig_headers = REMOTE_MOBILE_SIGNER.sign_http(
                url=url,
                cookies=cookie_hdr,
                device_id=self.device_id,
                iid=self.install_id,
                stub=stub,
                user_agent=self.client.user_agent,
                timestamp=now_s,
                sec_device_token=self._sec_device_token,
                device_profile=unidbg_profile,
                headers=headers,
                mode=eff_cloud_mode,
            )
            if ticket_guard_spec is not None:
                tg_ts_sign = str(
                    ticket_guard_spec["ts_sign"]
                    if "ts_sign" in ticket_guard_spec and ticket_guard_spec["ts_sign"] is not None
                    else self._ts_sign or ""
                )
                headers.update(
                    self.ticket_guard.build_ticket_guard_v3_headers(
                        ticket=str(ticket_guard_spec.get("ticket") or ""),
                        request_path=str(ticket_guard_spec.get("request_path") or norm_path),
                        timestamp_sec=int(ticket_guard_spec.get("timestamp_sec") or now_s),
                        ts_sign=tg_ts_sign,
                    )
                )
            clean_dtok = sanitize_real_device_token(
                self._device_token,
                device_id=self.device_id,
                openudid=self.profile.openudid,
            )
            if clean_dtok:
                headers.update(
                    self.ticket_guard.build_device_guard_headers(
                        device_token=clean_dtok,
                        request_path=norm_path,
                        timestamp_sec=now_s,
                        dtoken_sign=self._dtoken_sign,
                    )
                )
        else:
            sig_headers = self.signer.sign(
                url,
                stub=stub,
                cookies=cookie_hdr,
                device_id=self.device_id,
                iid=self.install_id,
                user_agent=self.client.user_agent,
                khronos=now_s,
                device_profile=unidbg_profile,
                sec_device_token=self._sec_device_token,
                headers=headers,
            )
            if ticket_guard_spec is not None:
                tg_ts_sign = str(
                    ticket_guard_spec["ts_sign"]
                    if "ts_sign" in ticket_guard_spec and ticket_guard_spec["ts_sign"] is not None
                    else self._ts_sign or ""
                )
                headers.update(
                    self.ticket_guard.build_ticket_guard_v3_headers(
                        ticket=str(ticket_guard_spec.get("ticket") or ""),
                        request_path=str(ticket_guard_spec.get("request_path") or norm_path),
                        timestamp_sec=int(ticket_guard_spec.get("timestamp_sec") or now_s),
                        ts_sign=tg_ts_sign,
                    )
                )
            clean_dtok = sanitize_real_device_token(
                self._device_token,
                device_id=self.device_id,
                openudid=self.profile.openudid,
            )
            if clean_dtok:
                headers.update(
                    self.ticket_guard.build_device_guard_headers(
                        device_token=clean_dtok,
                        request_path=norm_path,
                        timestamp_sec=now_s,
                        dtoken_sign=self._dtoken_sign,
                    )
                )
        headers.update(sig_headers)
        headers = serialize_canonical_headers(headers)

        return {
            "method": method.upper(),
            "url": url,
            "headers": headers,
            "body": final_body,
            "body_encrypted": encrypted,
            "temporal_anchor_ms": now_ms,
            "execution_stages": TTNetInterceptorPipeline.STAGE_NAMES,
            "unidbg_device_profile": unidbg_profile,
        }

    def call(
        self,
        method: str,
        path: str,
        *,
        params: list[tuple[str, str]] | dict[str, str] | None = None,
        form: dict[str, Any] | None = None,
        json_body: dict[str, Any] | list[Any] | None = None,
        raw_body: bytes | None = None,
        encrypt: bool = False,
        host: str | None = None,
        extra_headers: dict[str, str] | None = None,
        include_common_params: bool = True,
        anchor: TemporalAnchor | None = None,
    ) -> ApiResponse:
        """Prepare, sign, and execute ANY TikTok APK endpoint, harvesting response tokens into DeviceStore."""
        req = self.prepare_api_request(
            method,
            path,
            params=params,
            form=form,
            json_body=json_body,
            raw_body=raw_body,
            encrypt=encrypt,
            host=host,
            extra_headers=extra_headers,
            include_common_params=include_common_params,
            anchor=anchor,
        )
        resp = self.client.execute(req)
        req_is_web = _is_web_tiktok_host(host) or _is_web_tiktok_host(resp.url)
        should_harvest = not req_is_web and _is_successful_mobile_response(resp)
        if should_harvest:
            self._harvest_response_security_keys(resp)
        if self.store is not None and self.device_id:
            touch_cookies: dict[str, str] | None = None
            if should_harvest:
                with self._cookie_lock:
                    merged_cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
                touch_cookies = _strip_web_only_cookies(merged_cookies)
            self.store.touch(
                self.device_id,
                cookies=touch_cookies,
            )
            if self.risk_monitor is not None:
                self.risk_monitor.check_response(resp, self.device_id, endpoint=path)
            if path in ("/aweme/v2/feed/", "/aweme/v1/feed/") and resp.ok and isinstance(resp.json_data, dict):
                if resp.json_data.get("aweme_list"):
                    self.store.update_trust(
                        self.device_id,
                        delta=5,
                        event="organic_feed_progress",
                        mark_first_feed=True,
                    )
        return resp

    def validate_profile(self) -> list[CoherenceViolation]:
        """Return any coherence violations on the active DeviceProfile."""
        return self.validator.validate(self.profile)

    def hardware_dna_matrix(self) -> dict[str, dict[str, Any]]:
        """Return the complete 10-group MetaSec hardware collector matrix (200+ probe points)."""
        return build_10group_collector_payload(self.profile, sensor_dict=self.sensor.to_dict())

    def argus_telemetry_frame(self) -> ArgusHardwareTelemetryFrame:
        """Build the Protobuf-serializable `ArgusHardwareTelemetryFrame` for this device."""
        return build_argus_telemetry_frame(self.profile, sensor_dict=self.sensor.to_dict())

    def audit_hardware(self) -> HardwareAuditReport:
        """Run the 12-check open-source HardwareAuditEngine (`nelenkov/android-device-check`,
        `PlayIntegrityFix`, `xTheEc0/Android-Device-Hardware-Specs-Database`, `rootbeer`,
        `trustdecision/trustdevice-android`, `AppSentinelLabs`) on the active device."""
        return HardwareAuditEngine.audit_profile(self.profile, sensor_dict=self.sensor.to_dict())

    def audit_sensors(self) -> SensorAuditReport:
        """Run the 8-check open-source `SensorAuditEngine` (`varunagrawal/allan_variance_analyzer`,
        `ori-drs/allan_variance_ros`, `Yossioren/SDIOS`, `NOAA WMM2025`, `rpng/kalibr_allan`,
        `pfizer-opensource/scikit-digital-health`) on the active `SensorProfile`."""
        return SensorAuditEngine.audit_sensor_profile(self.sensor, region=self.profile.region)

    def audit_network(self) -> NetworkAuditReport:
        """Run the 13-check bytecode & open-source `NetworkPacketAuditEngine`
        (AOSP `GZIPOutputStream`, `libEncryptor.so`, `TTRequestCompressManager`, `X.DD6`,
        `libsscronet.so`, `FoxIO-LLC/ja4`, `Frontier 0xFEED`) on the active SDK instance."""
        return NetworkPacketAuditEngine.audit_network(self)

    def audit_unidbg_sandbox(self) -> NetworkAuditReport:
        """Run the 10-check open-source `UnidbgNativeSandboxAuditEngine`
        (`Dr-TSNG/NativeDetector`, `ezsecurity-official/Android-Emulator-Hunter`,
        `Kanxue Anti-Unidbg`, `AFL++ Unicorn CoW Snapshot`, `anjia0532/unidbg-boot-server`,
        `r0ysue/r0env`, and `DEX v36.5.4 + MuMu Dynamic Social Interaction Suite`)."""
        return UnidbgNativeSandboxAuditEngine.audit_sandbox_and_interactions(self)

    def audit_all(self) -> dict[str, Any]:
        """Run all 5 independent certification & diagnostic engines (50 total checks / 500 max points):
        1. `HardwareAuditEngine` (12 checks, 100 pts)
        2. `SensorAuditEngine` (8 checks, 100 pts)
        3. `NetworkPacketAuditEngine` (13 checks, 100 pts)
        4. `UnidbgNativeSandboxAuditEngine` (10 checks, 100 pts)
        5. `TikTokSDKDoctor` (7 subsystems, 100 pts)
        """
        hw = self.audit_hardware()
        sn = self.audit_sensors()
        nw = self.audit_network()
        ub = self.audit_unidbg_sandbox()
        doc = self.doctor()
        total_score = hw.score + sn.score + nw.score + ub.score + doc.total_score
        max_score = hw.max_score + sn.max_score + nw.max_score + ub.max_score + doc.max_score
        total_passed = hw.passed_checks + sn.passed_checks + nw.passed_checks + ub.passed_checks + sum(1 for s in doc.subsystems if s.passed)
        total_checks = hw.total_checks + sn.total_checks + nw.total_checks + ub.total_checks + len(doc.subsystems)
        all_certified = hw.is_certified and sn.is_certified and nw.is_certified and ub.is_certified and (doc.total_score == 100)
        return {
            "total_score": total_score,
            "max_score": max_score,
            "passed_checks": total_passed,
            "total_checks": total_checks,
            "is_certified": all_certified,
            "grade": "A+ (FULL_STACK_INDUSTRIAL_CERTIFIED_500_OF_500)" if all_certified else "DEGRADED",
            "suites": {
                "1_hardware_dna_audit": {"score": f"{hw.score}/{hw.max_score}", "checks": f"{hw.passed_checks}/{hw.total_checks}", "grade": hw.grade},
                "2_sensor_imu_audit": {"score": f"{sn.score}/{sn.max_score}", "checks": f"{sn.passed_checks}/{sn.total_checks}", "grade": sn.grade},
                "3_network_cronet_audit": {"score": f"{nw.score}/{nw.max_score}", "checks": f"{nw.passed_checks}/{nw.total_checks}", "grade": nw.grade},
                "4_unidbg_sandbox_audit": {"score": f"{ub.score}/{ub.max_score}", "checks": f"{ub.passed_checks}/{ub.total_checks}", "grade": ub.grade},
                "5_sdk_doctor_suite": {"score": f"{doc.total_score}/{doc.max_score}", "checks": f"{sum(1 for s in doc.subsystems if s.passed)}/{len(doc.subsystems)}", "status": doc.status},
            },
        }

    def collected_keys_snapshot(self) -> dict[str, Any]:
        """Return all collected registration & anti-bot cryptographic keys pinned to this device."""
        persisted = self.store.get(self.device_id) if (self.store and self.device_id) else None
        cookies = self.client.export_cookies()
        return {
            "device_id": self.device_id,
            "install_id": self.install_id,
            "openudid": self.profile.openudid,
            "cdid": self.profile.cdid,
            "clientudid": self.profile.clientudid,
            "google_aid": self.profile.google_aid,
            "bd_did": self.registration.bd_did if self.registration else "",
            "ssid": (persisted.ssid if persisted and persisted.ssid else "") or (self.registration.ssid if self.registration else "") or cookies.get("ssid", ""),
            "device_token": self._device_token,
            "klink_egdi": self._klink_egdi,
            "x_tt_token": self._x_tt_token,
            "store_idc": self._store_idc or cookies.get("store-idc", ""),
            "store_country": self._store_country or cookies.get("store-country-code", ""),
            "cmpl_token": self._cmpl_token or cookies.get("cmpl_token", ""),
            "cloud_token": self._cloud_token,
            "d_ticket": self._d_ticket,
            "passport_csrf_token": (persisted.passport_csrf_token if persisted else "") or cookies.get("passport_csrf_token", ""),
            "bdturing_verify_ticket": self._bdturing_verify_ticket,
            "tt_ticket_guard_public_key": self.ticket_guard.export_public_key_x962_b64(),
            "ecdsa_key_pinned": bool(self._ecdsa_private_key_hex),
            "ttreq_seq_id": self._ttreq_seq_id,
            "imei": self.profile.imei,
            "sim_serial_iccid": self.profile.sim_serial_iccid,
            "mac_address": self.profile.mac_address,
            "hardware_serial": self.profile.hardware_serial,
            "widevine_system_id": self.profile.widevine_system_id,
            "build_fingerprint": self.profile.build_fingerprint,
            "hardware_dna_hash": self.profile.hardware_dna_hash,
            "sim_dna_hash": self.profile.sim_dna_hash,
            "carrier": self.profile.carrier,
            "mcc_mnc": self.profile.mcc_mnc,
            "access": self.profile.access,
            "ac2": self.profile.ac2,
            "apk_first_install_time": self.profile.apk_first_install_time,
            "apk_last_update_time": self.profile.effective_apk_last_update_time,
            "user_period": self.profile.user_period,
            "device_age_days": self.profile.device_age_days,
            "launch_times": persisted.launch_times if persisted else 1,
            "cumulative_active_days": persisted.cumulative_active_days if persisted else 1,
            "total_watch_time_sec": persisted.total_watch_time_sec if persisted else 0.0,
            "total_video_play_count": persisted.total_video_play_count if persisted else 0,
        }

    def mature_to_veteran_device(
        self,
        *,
        age_days: int = 60,
        warmup_stage: int = 3,
        min_trust_score: int = 115,
    ) -> PersistedDevice:
        """Promote the active device in SQLite `DeviceStore` into a Long-Lived Veteran Device
        (`apk_first_install_time` backdated by `age_days`, separated `apk_last_update_time`,
        `user_period=1`, multi-day `launch_times`, `cumulative_active_days`, `total_watch_time_sec`,
        `warmup_stage=3`, while preserving `hardware_dna_hash`)."""
        if self.store is None or not self.device_id:
            raise RegistrationError("Cannot mature device without an active DeviceStore and registered device_id")
        updated = self.store.mature_device_to_veteran(
            self.device_id,
            age_days=age_days,
            warmup_stage=warmup_stage,
            min_trust_score=min_trust_score,
        )
        self.profile = updated.profile
        self.registration = updated.registration
        self._ttreq_seq_id = updated.ttreq_seq_id
        self.cookie_jar._seq_id = updated.ttreq_seq_id
        if int(updated.first_install_ms or 0) > 0:
            self._first_install_ms = int(updated.first_install_ms)
        return updated

    def sync_proxy_hardware(
        self,
        proxy_url: str,
        *,
        network_mode: str | None = None,
        carrier_hint: str | None = None,
        probe_live: bool = False,
        persist: bool = True,
    ) -> ProxyNetworkProfile:
        """Bind `proxy_url` and synchronize active `DeviceProfile` SIM/carrier/locale/4G-5G radio telemetry."""
        aligned_prof, net_prof = align_profile_with_proxy(
            self.profile,
            proxy_url,
            network_mode=network_mode,
            carrier_hint=carrier_hint,
            probe_live=probe_live,
        )
        self.profile = aligned_prof
        norm_proxy = self.client.set_proxy(proxy_url) or proxy_url
        self.proxy = norm_proxy
        self.transport = self.client.transport
        self.curl_cffi_transport = CurlCffiCronetTransport(
            proxy_url=norm_proxy,
            quic_engine=self.quic_engine,
            fallback_transport=self.transport,
        )
        self.client.user_agent = TikTokDeviceRegistrar._format_ua(self.profile)
        self.lookup.region = self.profile.region
        self.lookup.language = self.profile.language
        self.sensor = SensorProfile.for_region(
            self.profile.region,
            imu_chip_name=getattr(self.profile, "imu_chip_name", "LSM6DSV16X"),
        )
        if persist and self.store is not None and self.device_id and self.proxy_manager is not None:
            self.proxy_manager.bind(
                self.device_id,
                norm_proxy,
                expected_region=self.profile.region,
                allow_shared=True,
                sync_hardware=True,
                network_mode=network_mode,
                carrier_hint=carrier_hint or self.profile.carrier,
                probe_live=False,
            )
        self._proxy_geo_aligned = bool(probe_live or getattr(net_prof, "egress_ip", ""))
        return net_prof

    def align_proxy_and_warn_geo(self, proxy_url: str) -> ProxyNetworkProfile:
        """Probe the bound proxy's live egress country and realign the active device profile to it
        BEFORE any trust bootstrap or login request, so every request in the session is geographically
        coherent. Logs a warning (never blocks) when the egress country differs from the intended
        region, since the proxy still masks the real IP."""
        intended = (self.profile.region or "").upper()
        net_prof = self.sync_proxy_hardware(proxy_url, probe_live=True, persist=True)
        self._proxy_geo_aligned = True
        egress = (net_prof.region or "").upper()
        if net_prof.egress_ip and egress and intended and egress != intended:
            logging.getLogger("tiktok_sdk.credential_login").warning(
                "Proxy egress country %s differs from intended region %s (egress_ip=%s asn=%s); "
                "device profile realigned to egress before trust bootstrap and login",
                egress,
                intended,
                net_prof.egress_ip,
                net_prof.asn_org,
            )
        return net_prof

    def trust_status(self) -> dict[str, Any]:
        """Inspect active device trust score, warmup stage, collected keys, 10-group hardware DNA & sensor telemetry."""
        violations = [str(v) for v in self.validate_profile()]
        persisted = self.store.get(self.device_id) if (self.store and self.device_id) else None
        argus_frame = self.argus_telemetry_frame()
        return {
            "device_id": self.device_id,
            "region": self.profile.region,
            "model": self.profile.device_model,
            "build_fingerprint": self.profile.build_fingerprint,
            "trust_score": persisted.trust_score if persisted else 0,
            "warmup_stage": persisted.warmup_stage if persisted else 0,
            "risk_flags": persisted.risk_flags if persisted else [],
            "proxy": re.sub(r"://[^/@]+@", "://***:***@", persisted.proxy if persisted else self.proxy)
            if (persisted.proxy if persisted else self.proxy)
            else None,
            "api_call_count": persisted.api_call_count if persisted else 0,
            "coherence_violations": violations,
            "collected_security_keys": self.collected_keys_snapshot(),
            "argus_protobuf_len_bytes": len(argus_frame.to_protobuf_bytes()),
            "gravity_norm_ms2": round(argus_frame.gravity_norm, 5),
            "hardware_audit": self.audit_hardware().to_dict(),
            "sensor_audit": self.audit_sensors().to_dict(),
            "network_audit": self.audit_network().to_dict(),
            "unidbg_sandbox_audit": self.audit_unidbg_sandbox().to_dict(),
            "sensor_snapshot": self.sensor.to_dict(),
        }

    # --- Built-in APK Core & Lookup Endpoints ---

    def _has_active_user_session(self) -> bool:
        if self._x_tt_token:
            return True
        with self._cookie_lock:
            cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
        return bool(cookies.get("sessionid") or cookies.get("sessionid_ss") or cookies.get("sid_tt"))

    def clear_user_session_for_relogin(self) -> None:
        self._x_tt_token = ""
        self._device_redirect_info = ""
        sess_cookie_names = (
            "sessionid",
            "sessionid_ss",
            "sid_tt",
            "sid_guard",
            "uid_tt",
            "uid_tt_ss",
            "tt_session_tlb_tag",
            "multi_sids",
        )
        with self._cookie_lock:
            if hasattr(self.client, "delete_cookies"):
                self.client.delete_cookies(list(sess_cookie_names))
            for name in sess_cookie_names:
                self.cookie_jar.delete_cookie(name)

    def activate(self) -> dict[str, Any]:
        return self.registrar.activate_device(self.profile, self.device_id, self.install_id)

    def send_app_alert_check(self) -> ApiResponse:
        anchor = TemporalAnchor.now()
        act_url = self.registrar.build_activate_device_url(
            self.profile,
            self.device_id,
            self.install_id,
            now_s=anchor.epoch_sec,
            now_ms=anchor.epoch_ms,
            host=self.effective_log_host,
        )
        outer_pairs = urllib.parse.parse_qsl(
            urllib.parse.urlsplit(act_url).query,
            keep_blank_values=True,
        )
        return self.call(
            "GET",
            "/service/2/app_alert_check/",
            params=outer_pairs,
            include_common_params=False,
            host=self.effective_log_host,
            anchor=anchor,
        )

    def log_settings(self) -> ApiResponse:
        return self.call("GET", "/service/2/log_settings/", host=self.effective_log_host)

    def compliance_settings(self) -> ApiResponse:
        return self.call("GET", "/tiktok/v1/ultimate/cmpl/settings/")

    def send_app_log(self, events: list[dict[str, Any]] | None = None, encrypt: bool = True) -> ApiResponse:
        payload = self.registrar.build_applog_payload_dict(
            self.profile,
            device_id=self.device_id,
            install_id=self.install_id,
            events_v3=events or [],
            has_session=self._has_active_user_session(),
        )
        if encrypt:
            return self.call("POST", "/service/2/app_log/", json_body=payload, encrypt=True, host=self.effective_log_host)
        raw_json = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        zstd_body = TTRequestCompressManager.zstd_compress(raw_json)
        return self.call(
            "POST",
            "/service/2/app_log/",
            raw_body=zstd_body,
            encrypt=False,
            host=self.effective_log_host,
            extra_headers={
                "content-type": "application/octet-stream;tt-data=b",
                "log-encode-type": "zstd",
                "log-encode-token": "0",
                "smbyttnet": "1",
            },
        )

    def send_browsing_precondition(
        self,
        aweme_id: str = "",
        watch_duration_sec: float = 4.2,
    ) -> ApiResponse:
        """Synthesize and dispatch AppLog browsing precondition (`launch` -> `feed_show` -> `video_play` -> `slide_slip` -> `terminate`)."""
        eff_aweme_id = str(aweme_id or "").strip()
        if not eff_aweme_id or eff_aweme_id == "7290123456789012345":
            eff_aweme_id = self._last_seen_aweme_id
        elif eff_aweme_id.isdigit() and len(eff_aweme_id) >= 10:
            self._last_seen_aweme_id = eff_aweme_id
            if self.store is not None and self.device_id:
                self.store.update_security_keys(self.device_id, last_seen_aweme_id=eff_aweme_id)
        persisted = self.store.get(self.device_id) if (self.store and self.device_id) else None
        launches = persisted.launch_times if persisted else (15 if self.profile.user_period == 1 else 1)
        is_first = 0 if (self.profile.user_period == 1 or launches > 1) else 1
        events = self.applog_precondition.build_browsing_chain(
            aweme_id=eff_aweme_id,
            watch_duration_sec=watch_duration_sec,
            sensor_snapshot=self.sensor.to_dict(),
            is_first_time=is_first,
            launch_times=launches,
            user_period=self.profile.user_period,
            include_terminate=(launches > 1),
        )
        return self.send_app_log(events=events, encrypt=True)

    def prepare_interaction_with_telemetry(
        self,
        action_type: str,
        aweme_id: str,
        *,
        enter_from: str = "homepage_hot",
        watch_duration_sec: float | None = 4.5,
        comment_text: str = "Awesome video!",
        comment_id: str = "",
        reply_id: str = "",
        reply_to_reply_id: str = "",
        digg_type: int = 1,
        target_user_id: str = "7506796457644917782",
        target_sec_user_id: str = "MS4wLjABAAAA_sec_uid",
        ts: int | None = None,
        seed: int | None = 42,
    ) -> dict[str, Any]:
        """Prepare a causally synchronized (1) Precondition AppLog Batch (`POST /service/2/app_log/?tt_data=a`
        containing Cubic Bézier + Minimum-Jerk `slide_slip`, `feed_show`, `video_play`, `play_time`, and `click_*`
        with coupled IMU recoil) and (2) the anchored Social Interaction Request (`like`/`comment`/`like_comment`/`reply_comment`/`follow`/`collect`/`repost`)
        sharing the exact same `TemporalAnchor` (`t_tap == _rticket == x-ss-req-ticket`) and chained `ttreq` cookie."""
        anchor = TemporalAnchor.now(ts_sec=ts, sub_ms=123 if ts is not None else None)
        kin_bundle = self.applog_precondition.build_interaction_precondition_chain(
            aweme_id=aweme_id,
            action_type=action_type,
            enter_from=enter_from,
            watch_duration_sec=watch_duration_sec,
            action_time_ms=anchor.epoch_ms,
            sensor_snapshot=self.sensor.to_dict(),
            seed=seed,
        )
        applog_payload = self.registrar.build_applog_payload_dict(
            self.profile,
            device_id=self.device_id,
            install_id=self.install_id,
            events_v3=kin_bundle["events_v3"],
            now_ms=anchor.epoch_ms - 50,
            has_session=self._has_active_user_session(),
        )
        applog_req = self.prepare_api_request(
            "POST",
            "/service/2/app_log/",
            json_body=applog_payload,
            encrypt=True,
            host=self.effective_log_host,
            ts=anchor.epoch_sec,
            anchor=anchor,
        )

        act = action_type.lower().strip()
        if act in ("comment", "reply_comment"):
            action_req = self.prepare_post_comment(
                aweme_id,
                comment_text,
                reply_id=reply_id,
                reply_to_reply_id=reply_to_reply_id,
                enter_from=enter_from,
                ts=anchor.epoch_sec,
            )
        elif act == "like_comment":
            action_req = self.prepare_like_comment(
                comment_id,
                aweme_id,
                digg_type=digg_type,
                enter_from=enter_from,
                ts=anchor.epoch_sec,
            )
        elif act == "follow":
            action_req = self.prepare_follow_user(target_user_id, target_sec_user_id, enter_from=enter_from, ts=anchor.epoch_sec)
        elif act == "collect":
            action_req = self.prepare_collect_video(aweme_id, action=1, enter_from=enter_from, ts=anchor.epoch_sec)
        elif act == "repost":
            action_req = self.prepare_repost_video(aweme_id, text=comment_text, enter_from=enter_from, ts=anchor.epoch_sec)
        else:
            action_req = self.prepare_like_video(aweme_id, digg_type=digg_type, enter_from=enter_from, ts=anchor.epoch_sec)

        return {
            "kinematic_bundle": kin_bundle,
            "precondition_applog_request": applog_req,
            "interaction_request": action_req,
        }

    def ensure_ticket_guard_ready(
        self,
        endpoint_name: str = "social_interact",
        *,
        require_authenticated: bool = False,
    ) -> None:
        with self._cookie_lock:
            cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
        has_session_cookies = bool(
            cookies.get("sessionid") or cookies.get("sessionid_ss") or cookies.get("sid_tt")
        )
        if not self._x_tt_token:
            if not has_session_cookies and not require_authenticated:
                return
            if has_session_cookies:
                self.call_catalog("passport_token_beat_v2")
            if not self._x_tt_token:
                raise SignatureError(
                    endpoint_name,
                    "Missing mobile x-tt-token required for TicketGuard v3 signature; re-import or refresh mobile session",
                    None,
                )
        elif has_session_cookies and (
            endpoint_name == "create_aweme"
            or (not self._ts_sign and not getattr(self, "_ticket_guard_ts_refreshed", False))
        ):
            self._ticket_guard_ts_refreshed = True
            self.call_catalog("passport_token_beat_v2")

    @staticmethod
    def _match_comment_reply_hierarchy(
        comments: Any,
        target_cid: str,
    ) -> tuple[bool, str, str]:
        clean_target = str(target_cid or "").strip()
        if not clean_target or not isinstance(comments, list):
            return False, clean_target, ""
        for item in comments:
            if not isinstance(item, dict):
                continue
            item_cid = str(item.get("cid") or "").strip()
            item_parent = str(item.get("reply_id") or "").strip()
            if item_cid == clean_target:
                if item_parent and item_parent != "0" and item_parent != item_cid:
                    return True, item_parent, item_cid
                return True, item_cid, ""
            replies = item.get("reply_comment")
            if isinstance(replies, list):
                for sub in replies:
                    if not isinstance(sub, dict):
                        continue
                    sub_cid = str(sub.get("cid") or "").strip()
                    if sub_cid == clean_target:
                        root_cid = str(sub.get("reply_id") or item_cid or "").strip()
                        if root_cid and root_cid != "0" and root_cid != sub_cid:
                            return True, root_cid, sub_cid
                        return True, sub_cid, ""
        return False, clean_target, ""

    @classmethod
    def _resolve_comment_reply_hierarchy(
        cls,
        comments: Any,
        target_cid: str,
    ) -> tuple[str, str]:
        _, root_cid, sub_cid = cls._match_comment_reply_hierarchy(comments, target_cid)
        return root_cid, sub_cid

    def run_interaction_precondition(
        self,
        action_type: str,
        aweme_id: str,
        *,
        comment_id: str = "",
        reply_id: str = "",
        reply_to_reply_id: str = "",
        enter_from: str = "homepage_hot",
    ) -> tuple[str, str]:
        from .api_catalog import resolve_channel_id

        with self._cookie_lock:
            cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
        has_session_state = bool(
            self.store is not None
            or self._x_tt_token
            or cookies.get("sessionid")
            or cookies.get("sessionid_ss")
            or cookies.get("sid_tt")
        )
        eff_reply = str(reply_id or "").strip()
        eff_sub_reply = str(reply_to_reply_id or "").strip()
        if "|" in eff_reply and not eff_sub_reply:
            left, right = eff_reply.split("|", 1)
            eff_reply = left.strip()
            eff_sub_reply = right.strip()
        if not has_session_state:
            return eff_reply, eff_sub_reply
        self.ensure_ticket_guard_ready(action_type, require_authenticated=(self.store is not None))

        act = action_type.lower().strip()
        clean_aweme = str(aweme_id or "").strip()
        ch_id = str(resolve_channel_id(enter_from))
        if act in ("like_comment", "reply_comment") and clean_aweme:
            cl_resp = self.call_catalog(
                "comment_list",
                params={
                    "aweme_id": clean_aweme,
                    "cursor": "0",
                    "count": "20",
                    "channel_id": ch_id,
                    "enter_from": enter_from,
                },
            )
            raw_comments = (
                cl_resp.json_data.get("comments")
                if isinstance(cl_resp.json_data, dict)
                else None
            )
            if act == "reply_comment" and eff_reply:
                if eff_sub_reply:
                    self.call_catalog(
                        "comment_replies",
                        params={
                            "item_id": clean_aweme,
                            "comment_id": eff_reply,
                            "cursor": "0",
                            "count": "20",
                            "channel_id": ch_id,
                            "enter_from": enter_from,
                        },
                    )
                else:
                    matched, resolved_root, resolved_sub = self._match_comment_reply_hierarchy(
                        raw_comments,
                        eff_reply,
                    )
                    if matched:
                        eff_reply, eff_sub_reply = resolved_root, resolved_sub
                        if eff_sub_reply:
                            self.call_catalog(
                                "comment_replies",
                                params={
                                    "item_id": clean_aweme,
                                    "comment_id": eff_reply,
                                    "cursor": "0",
                                    "count": "20",
                                    "channel_id": ch_id,
                                    "enter_from": enter_from,
                                },
                            )
                    elif isinstance(raw_comments, list):
                        expanded = 0
                        for top_item in raw_comments:
                            if not isinstance(top_item, dict) or expanded >= 3:
                                continue
                            parent_cid = str(top_item.get("cid") or "").strip()
                            total_replies = int(top_item.get("reply_comment_total") or 0)
                            if not parent_cid or total_replies <= 0:
                                continue
                            expanded += 1
                            rep_resp = self.call_catalog(
                                "comment_replies",
                                params={
                                    "item_id": clean_aweme,
                                    "comment_id": parent_cid,
                                    "cursor": "0",
                                    "count": "20",
                                    "channel_id": ch_id,
                                    "enter_from": enter_from,
                                },
                            )
                            rep_items = (
                                rep_resp.json_data.get("comments")
                                if isinstance(rep_resp.json_data, dict)
                                else None
                            )
                            sub_hit, _, _ = self._match_comment_reply_hierarchy(rep_items, eff_reply)
                            if sub_hit:
                                eff_sub_reply = eff_reply
                                eff_reply = parent_cid
                                break
        elif act in ("like", "comment") and clean_aweme and clean_aweme.isdigit():
            if self._last_seen_aweme_id != clean_aweme:
                self._last_seen_aweme_id = clean_aweme
                if self.store is not None and self.device_id:
                    self.store.update_security_keys(self.device_id, last_seen_aweme_id=clean_aweme)

        if clean_aweme:
            kin_bundle = self.applog_precondition.build_interaction_precondition_chain(
                aweme_id=clean_aweme,
                action_type=act,
                enter_from=enter_from,
                sensor_snapshot=self.sensor.to_dict(),
            )
            self.send_app_log(events=kin_bundle["events_v3"], encrypt=True)
        return eff_reply, eff_sub_reply

    def register_packet_enricher(self, enricher: FeaturePacketEnricherProtocol) -> None:
        """Register a polymorphic `FeaturePacketEnricherProtocol` (`X.C1MU<C35329DtU>`) into the outgoing packet pipeline."""
        self.packet_pipeline.register(enricher)

    def register_feature_callback(
        self,
        tag: str,
        callback: Any,
        *,
        priority: int = 100,
        category: str | None = None,
        path_prefix: str | None = None,
    ) -> CallbackPacketEnricher:
        """Register a custom feature enrichment callback that runs BEFORE compression, `X-SS-STUB`, and MetaSec signing."""
        return self.packet_pipeline.register_callback(
            tag=tag,
            callback=callback,
            priority=priority,
            category=category,
            path_prefix=path_prefix,
        )

    def bind_sec_uid(self, uid: str, sec_uid: str) -> None:
        """Bind a `uid -> sec_uid` pair in `SecUidPairEnricher` (`X.C35363Du2.LJIIIIZZ`, `classes6.dex`)."""
        self.packet_pipeline.bind_sec_uid(uid, sec_uid)

    # --- High-Level DEX v36.5.4 + MuMu Dynamic Social Interaction Suite ---

    def prepare_like_video(
        self,
        aweme_id: str,
        *,
        digg_type: int = 1,
        enter_from: str = "homepage_hot",
        friends_upvote: bool = False,
        use_dex_get: bool = True,
        post_null_body: bool = False,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare signed Video Like (`digg_type=1`) or Unlike (`digg_type=0`) request matching
        `FeedActionApi.java:46` (`@OUO("/aweme/v1/commit/item/digg/")`) & `VideoDiggVM.Nc1` (`classes7.dex`).
        """
        from .api_catalog import resolve_channel_id

        fields = {
            "aweme_id": str(aweme_id),
            "enter_from": enter_from,
            "friends_upvote": "true" if friends_upvote else "false",
            "type": str(int(digg_type)),
            "channel_id": str(resolve_channel_id(enter_from)),
        }
        if post_null_body:
            return self.prepare_catalog_request(
                "like_video",
                params=fields,
                raw_body=b"body=null",
                extra_headers={"content-type": "application/x-www-form-urlencoded; charset=UTF-8"},
                ts=ts,
            )
        if use_dex_get:
            return self.prepare_catalog_request("dex_like_video_get", params=fields, ts=ts)
        return self.prepare_catalog_request("like_video", payload=fields, ts=ts)

    def _should_fallback_to_post_null_body(self, resp: ApiResponse) -> bool:
        if self.challenge_suite.inspect_response(resp).is_challenge:
            return False
        low_hdrs = {str(k).lower(): str(v) for k, v in (resp.headers or {}).items()}
        if low_hdrs.get("x-tt-passport-ztis", "").strip() == "2":
            return False
        if low_hdrs.get("tt_orcas_res", "").strip() == "1":
            return False
        if resp.status_code == 405:
            return True
        return resp.status_code == 200 and (not resp.body or not isinstance(resp.json_data, dict))

    def like_video(
        self,
        aweme_id: str,
        *,
        digg_type: int = 1,
        enter_from: str = "homepage_hot",
        friends_upvote: bool = False,
        use_dex_get: bool = True,
        post_null_body: bool = False,
    ) -> ApiResponse:
        """Execute Video Like (`digg_type=1`) or Unlike (`digg_type=0`) on `/aweme/v1/commit/item/digg/`."""
        from .api_catalog import resolve_channel_id

        self.ensure_ticket_guard_ready("like_video")
        fields = {
            "aweme_id": str(aweme_id),
            "enter_from": enter_from,
            "friends_upvote": "true" if friends_upvote else "false",
            "type": str(int(digg_type)),
            "channel_id": str(resolve_channel_id(enter_from)),
        }
        if post_null_body:
            return self.call_catalog(
                "like_video",
                params=fields,
                raw_body=b"body=null",
                extra_headers={"content-type": "application/x-www-form-urlencoded; charset=UTF-8"},
            )
        if use_dex_get:
            resp = self.call_catalog("dex_like_video_get", params=fields)
            if self._should_fallback_to_post_null_body(resp):
                return self.call_catalog(
                    "like_video",
                    params=fields,
                    raw_body=b"body=null",
                    extra_headers={"content-type": "application/x-www-form-urlencoded; charset=UTF-8"},
                )
            return resp
        return self.call_catalog("like_video", payload=fields)

    def prepare_like_comment(
        self,
        cid: str,
        aweme_id: str,
        *,
        digg_type: int = 1,
        enter_from: str = "homepage_hot",
        use_dex_get: bool = True,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare signed Comment Like (`digg_type=1`), Unlike (`2`), Dislike (`3`), or Undislike (`4`)
        request matching `CommentApi.java:88` (`@OUI("/aweme/v1/comment/digg/")`) & `CommentLikeViewModel.java:159`.
        """
        from .api_catalog import resolve_channel_id

        fields = {
            "cid": str(cid),
            "aweme_id": str(aweme_id),
            "digg_type": str(int(digg_type)),
            "channel_id": str(resolve_channel_id(enter_from)),
        }
        if use_dex_get:
            return self.prepare_catalog_request("dex_like_comment_get", params=fields, ts=ts)
        return self.prepare_catalog_request("like_comment", payload=fields, ts=ts)

    def like_comment(
        self,
        cid: str,
        aweme_id: str,
        *,
        digg_type: int = 1,
        enter_from: str = "homepage_hot",
        use_dex_get: bool = True,
    ) -> ApiResponse:
        """Execute Comment Like/Unlike/Dislike on `/aweme/v1/comment/digg/`."""
        from .api_catalog import resolve_channel_id

        self.ensure_ticket_guard_ready("like_comment")
        fields = {
            "cid": str(cid),
            "aweme_id": str(aweme_id),
            "digg_type": str(int(digg_type)),
            "channel_id": str(resolve_channel_id(enter_from)),
        }
        if use_dex_get:
            resp = self.call_catalog("dex_like_comment_get", params=fields)
            if self._should_fallback_to_post_null_body(resp):
                return self.call_catalog("like_comment", payload=fields)
            return resp
        return self.call_catalog("like_comment", payload=fields)

    @staticmethod
    def _build_post_comment_form_payload(
        aweme_id: str,
        text: str,
        *,
        reply_id: str = "",
        reply_to_reply_id: str = "",
        enter_from: str = "homepage_hot",
        is_self_see: int = 0,
        skip_rethink: int = 0,
        publish_scenario: int = 0,
        action_type: int = 0,
        text_extra: str = "[]",
        image_extra: str = "[]",
        sticker_info: str = "",
        ad_info: str = "",
        current_shown_count: str = "0",
    ) -> dict[str, str]:
        from .api_catalog import resolve_channel_id

        clean_reply = str(reply_id or "").strip()
        if clean_reply == "0":
            clean_reply = ""
        clean_sub_reply = str(reply_to_reply_id or "").strip()
        if clean_sub_reply in ("0", clean_reply):
            clean_sub_reply = ""
        clean_ad_info = str(ad_info or "").strip()

        form: dict[str, str] = {
            "aweme_id": str(aweme_id),
            "text": str(text),
        }
        if clean_reply:
            form["reply_id"] = clean_reply
        form["text_extra"] = str(text_extra)
        form["image_extra"] = str(image_extra)
        form["sticker_info"] = str(sticker_info)
        form["is_self_see"] = str(int(is_self_see))
        if clean_sub_reply:
            form["reply_to_reply_id"] = clean_sub_reply
        form["channel_id"] = str(resolve_channel_id(enter_from))
        form["action_type"] = str(int(action_type))
        if clean_ad_info:
            form["ad_info"] = clean_ad_info
        form["publish_scenario"] = str(int(publish_scenario))
        form["skip_rethink"] = str(int(skip_rethink))
        form["current_shown_count"] = str(current_shown_count)
        return form

    def prepare_post_comment(
        self,
        aweme_id: str,
        text: str,
        *,
        reply_id: str = "",
        reply_to_reply_id: str = "",
        enter_from: str = "homepage_hot",
        is_self_see: int = 0,
        skip_rethink: int = 0,
        publish_scenario: int = 0,
        action_type: int = 0,
        text_extra: str = "[]",
        image_extra: str = "[]",
        sticker_info: str = "",
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare signed Comment Publish request matching `CommentApi.java:113-155` & `CommentApiV2.java:56-98`
        (`@OUL("/aweme/v1/comment/publish/") @OUX` FormUrlEncoded) + `TabletCommonParamsInterceptor`.
        """
        form_payload = self._build_post_comment_form_payload(
            aweme_id,
            text,
            reply_id=reply_id,
            reply_to_reply_id=reply_to_reply_id,
            enter_from=enter_from,
            is_self_see=is_self_see,
            skip_rethink=skip_rethink,
            publish_scenario=publish_scenario,
            action_type=action_type,
            text_extra=text_extra,
            image_extra=image_extra,
            sticker_info=sticker_info,
        )
        return self.prepare_catalog_request("post_comment", payload=form_payload, ts=ts)

    def post_comment(
        self,
        aweme_id: str,
        text: str,
        *,
        reply_id: str = "",
        reply_to_reply_id: str = "",
        enter_from: str = "homepage_hot",
        is_self_see: int = 0,
        skip_rethink: int = 0,
    ) -> ApiResponse:
        """Publish a comment on `/aweme/v1/comment/publish/` (live-verified `status_code=0`, returns `comment.cid`)."""
        self.ensure_ticket_guard_ready("post_comment")
        form_payload = self._build_post_comment_form_payload(
            aweme_id,
            text,
            reply_id=reply_id,
            reply_to_reply_id=reply_to_reply_id,
            enter_from=enter_from,
            is_self_see=is_self_see,
            skip_rethink=skip_rethink,
        )
        return self.call_catalog("post_comment", payload=form_payload)

    def prepare_delete_comment(
        self,
        cid: str,
        *,
        enter_from: str = "homepage_hot",
        action: int | None = None,
        scenario: int = 0,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare signed Comment Delete request matching `CommentApiV2.java:29` (`POST /aweme/v1/comment/delete/`)."""
        from .api_catalog import resolve_channel_id

        form_payload = {
            "cid": str(cid),
            "channel_id": str(resolve_channel_id(enter_from)),
            "scenario": str(int(scenario)),
        }
        if action is not None:
            form_payload["action"] = str(int(action))
        return self.prepare_catalog_request("delete_comment", payload=form_payload, ts=ts)

    def delete_comment(
        self,
        cid: str,
        *,
        enter_from: str = "homepage_hot",
        action: int | None = None,
        scenario: int = 0,
    ) -> ApiResponse:
        """Delete a comment by `cid` on `/aweme/v1/comment/delete/` (live-verified `status_code=0`)."""
        req = self.prepare_delete_comment(cid, enter_from=enter_from, action=action, scenario=scenario)
        resp = self.client.execute(req)
        self._harvest_response_security_keys(resp)
        return resp

    def prepare_follow_user(
        self,
        user_id: str = "",
        sec_user_id: str = "",
        *,
        follow_type: int = 1,
        enter_from: str = "homepage_hot",
        from_scene: int = 19,
        from_pre: int = 13,
        item_id: str = "",
        rec_type: str = "",
        use_dex_get: bool = True,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare signed Follow (`follow_type=1`) or Unfollow (`follow_type=0`) request matching
        `SocialFollowApi.java:22`, `CommonFollowApi.java:26`, and `X/WZF.java:10-46` (`classes16.dex`).
        """
        from .api_catalog import resolve_channel_id

        if user_id and sec_user_id:
            self.bind_sec_uid(user_id, sec_user_id)
        anchor = TemporalAnchor.now(ts_sec=ts, sub_ms=123 if ts is not None else None)
        fields: dict[str, str] = {
            "type": str(int(follow_type)),
            "channel_id": str(resolve_channel_id(enter_from)),
            "from": str(int(from_scene)),
            "from_pre": str(int(from_pre)),
            "action_time": str(anchor.epoch_ms),
            "is_network_available": "true",
        }
        if user_id:
            fields["user_id"] = str(user_id)
        if sec_user_id:
            fields["sec_user_id"] = str(sec_user_id)
        if item_id:
            fields["item_id"] = str(item_id)
        if rec_type:
            fields["rec_type"] = str(rec_type)
        if use_dex_get:
            return self.prepare_catalog_request("dex_follow_user_get", params=fields, ts=ts)
        return self.prepare_catalog_request("follow_user", payload=fields, ts=ts)

    def follow_user(
        self,
        user_id: str = "",
        sec_user_id: str = "",
        *,
        follow_type: int = 1,
        enter_from: str = "homepage_hot",
        from_scene: int = 19,
        from_pre: int = 13,
        item_id: str = "",
        rec_type: str = "",
        use_dex_get: bool = True,
    ) -> ApiResponse:
        """Execute Follow (`follow_type=1`) or Unfollow (`follow_type=0`) on `/aweme/v1/commit/follow/user/`."""
        self.ensure_ticket_guard_ready("follow_user")
        req = self.prepare_follow_user(
            user_id=user_id,
            sec_user_id=sec_user_id,
            follow_type=follow_type,
            enter_from=enter_from,
            from_scene=from_scene,
            from_pre=from_pre,
            item_id=item_id,
            rec_type=rec_type,
            use_dex_get=use_dex_get,
        )
        resp = self.client.execute(req)
        self._harvest_response_security_keys(resp)
        return resp

    def prepare_collect_video(
        self,
        aweme_id: str,
        *,
        action: int = 1,
        collect_privacy_setting: int = 0,
        use_dex_get: bool = True,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare signed Collect/Favorite (`action=1`) or Uncollect (`action=0`) request matching
        `FavoriteAwemeApi.java:10` (`@OUI("/aweme/v1/aweme/collect/")`) & `X/C47132IeN.java:88` (`classes7.dex`).
        """
        fields = {
            "aweme_id": str(aweme_id),
            "action": str(int(action)),
            "collect_privacy_setting": str(int(collect_privacy_setting)),
        }
        if use_dex_get:
            return self.prepare_catalog_request("dex_collect_video_get", params=fields, ts=ts)
        return self.prepare_catalog_request("collect_video", payload=fields, ts=ts)

    def collect_video(
        self,
        aweme_id: str,
        *,
        action: int = 1,
        collect_privacy_setting: int = 0,
        use_dex_get: bool = True,
    ) -> ApiResponse:
        """Execute Collect/Favorite (`action=1`) or Uncollect (`action=0`) on `/aweme/v1/aweme/collect/`."""
        fields = {
            "aweme_id": str(aweme_id),
            "action": str(int(action)),
            "collect_privacy_setting": str(int(collect_privacy_setting)),
        }
        if use_dex_get:
            return self.call_catalog("dex_collect_video_get", params=fields)
        return self.call_catalog("collect_video", payload=fields)

    def prepare_repost_video(
        self,
        aweme_id: str,
        *,
        text: str = "",
        skip_rethink: int = 0,
        batch: bool = False,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare signed Video Repost (Upvote) request matching `UpvoteApi.java:30-46` (`classes9.dex`)."""
        if batch:
            return self.prepare_catalog_request(
                "upvote_batch_publish",
                payload={"item_ids": f"[{aweme_id}]", "experiment_map": "{}"},
                ts=ts,
            )
        return self.prepare_catalog_request(
            "upvote_publish",
            payload={
                "item_id": str(aweme_id),
                "text": str(text),
                "skip_rethink": str(int(skip_rethink)),
                "text_extra": "[]",
                "image_extra": "[]",
                "experiment_map": "{}",
            },
            ts=ts,
        )

    def repost_video(
        self,
        aweme_id: str,
        *,
        text: str = "",
        skip_rethink: int = 0,
        batch: bool = False,
    ) -> ApiResponse:
        """Execute Video Repost (Upvote) on `/tiktok/v1/upvote/publish` or `/tiktok/v1/upvote/batch_publish/`."""
        req = self.prepare_repost_video(aweme_id, text=text, skip_rethink=skip_rethink, batch=batch)
        resp = self.client.execute(req)
        self._harvest_response_security_keys(resp)
        return resp

    # --- High-Level Feature Pipelines: Video Upload, Creator Programs, Violations & Re-apply ---

    def prepare_video_upload_pipeline(
        self,
        video_bytes: bytes,
        spec: ExtendedPublishVideoSpec,
        *,
        auth_response: dict[str, Any] | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Construct the complete 5-Phase Video Upload & Feed Publication bundle (`libbdvideouploader.so`
        + `AWSV4Auth.java` + `classes10.dex` `/aweme/v1/create/aweme/`):
        - `applog_precondition_events`: 4 organic BDTracker editing & publish events (`enter_video_edit_page`
          -> `video_edit` -> `video_cover_select` -> `video_publish_click`)
        - `phase1_authkey_request`: signed `/aweme/v1/upload/authkey/` with hardware SoC codec & ByteBench `device_score`
        - `phase2_vod_apply_request`: SigV4 signed `/top/v1?Action=ApplyUploadInner`
        - `phase3_tos_multipart`: SigV4 signed `init`, `transfer` chunks (with IEEE 802.3 CRC32), and `finish`
        - `phase4_vod_commit_request`: SigV4 signed `/top/v1?Action=CommitUploadInner`
        - `phase5_create_aweme_request`: Polymorphically enriched & MetaSec/TicketGuard-signed `/aweme/v1/create/aweme/`
        """
        hw_codec = VideoPublishHardwareCodecEnricher.select_hardware_video_codec(self.profile)
        dev_score = float(VideoPublishHardwareCodecEnricher.compute_bytebench_device_score(self.profile))
        creation_id = spec.creation_id or str(uuid.uuid4())
        precondition_events = self.applog_precondition.build_video_publish_chain(
            video_id=spec.video_id,
            creation_id=creation_id,
            duration_ms=spec.video_duration_ms,
            cover_tsp=spec.cover_tsp,
            privacy=int(spec.privacy),
            is_hash_tag=spec.is_hash_tag,
            hw_codec=hw_codec,
            device_score=dev_score,
        )
        phase1_authkey = self.prepare_catalog_request("upload_authkey", ts=ts)
        sts2_auth = self.video_uploader.parse_authkey_response(auth_response or {})
        phase2_vod_apply = self.video_uploader.build_vod_top_v1_request(
            method="GET",
            action="ApplyUploadInner",
            auth=sts2_auth,
            extra_params={"FileType": "media", "SpaceName": sts2_auth.space_name, "UploadNum": "1"},
        )
        slices = self.video_uploader.slice_video_bytes(video_bytes, slice_size=sts2_auth.slice_size)
        tos_init = self.video_uploader.build_tos_init_request(sts2_auth)
        tos_transfers = [self.video_uploader.build_tos_slice_transfer_request(sts2_auth, ch) for ch in slices]
        tos_finish = self.video_uploader.build_tos_finish_request(sts2_auth, slices)
        commit_body = json.dumps(
            {"SpaceName": sts2_auth.space_name, "SessionKey": f"sess_{sts2_auth.tos_key}"},
            separators=(",", ":"),
        ).encode("utf-8")
        phase4_vod_commit = self.video_uploader.build_vod_top_v1_request(
            method="POST",
            action="CommitUploadInner",
            auth=sts2_auth,
            extra_params={"SpaceName": sts2_auth.space_name},
            body=commit_body,
        )
        create_form = self.video_uploader.build_create_aweme_form_payload(spec)
        create_form["creation_id"] = creation_id
        phase5_create_aweme = self.prepare_catalog_request("create_aweme", payload=create_form, ts=ts)
        return {
            "creation_id": creation_id,
            "hardware_video_codec": hw_codec,
            "bytebench_device_score": dev_score,
            "applog_precondition_events": precondition_events,
            "phase1_authkey_request": phase1_authkey,
            "phase2_vod_apply_request": phase2_vod_apply,
            "phase3_tos_multipart": {
                "init_request": tos_init,
                "slice_transfer_requests": tos_transfers,
                "finish_request": tos_finish,
                "slice_count": len(slices),
            },
            "phase4_vod_commit_request": phase4_vod_commit,
            "phase5_create_aweme_request": phase5_create_aweme,
        }

    def upload_video(
        self,
        video_path: str = "",
        *,
        caption: str = "",
        tags: list[str] | None = None,
        privacy: VideoPrivacy = VideoPrivacy.PUBLIC,
        allow_comment: bool = True,
        allow_duet: bool = True,
        allow_stitch: bool = True,
        allow_react: bool = True,
        cover_tsp: float = 0.0,
        music_id: str = "",
        aigc_label_type: int = 0,
        schedule_time: int = 0,
        sanitize_container: bool = False,
        reencode_audio: bool = False,
        unique_dna: bool = False,
        use_studio_web_publish: bool = False,
        run_content_precheck: bool = False,
        emit_applog_precondition: bool = True,
        upload_binary_only: bool = False,
        upload_poster: bool = True,
        slice_size: int = 0,
        video_bytes: bytes = b"",
        progress_callback: Any = None,
        dry_run: bool = False,
    ) -> VideoUploadResult:
        """Execute or simulate the complete 5-Stage TikTok Video Upload & Feed Publication flow
        via `TikTokVideoUploadOrchestrator` (`sdk.video_upload_orchestrator`)."""
        task = VideoUploadTask(
            video_path=video_path,
            caption=caption,
            tags=list(tags or []),
            privacy=privacy,
            allow_comment=allow_comment,
            allow_duet=allow_duet,
            allow_stitch=allow_stitch,
            allow_react=allow_react,
            cover_tsp=cover_tsp,
            music_id=music_id,
            aigc_label_type=aigc_label_type,
            schedule_time=schedule_time,
            sanitize_container=sanitize_container,
            reencode_audio=reencode_audio,
            unique_dna=unique_dna,
            use_studio_web_publish=use_studio_web_publish,
            run_content_precheck=run_content_precheck,
            emit_applog_precondition=emit_applog_precondition,
            upload_binary_only=upload_binary_only,
            upload_poster=upload_poster,
            slice_size=slice_size,
            video_bytes=video_bytes,
        )
        return self.video_upload_orchestrator.execute_upload(
            task,
            progress_callback=progress_callback,
            dry_run=dry_run,
        )

    def prepare_creator_programs_overview(self, *, ts: int | None = None) -> dict[str, Any]:
        """Prepare signed requests for fetching Creator Rewards Program (CRP), Creator Plus,
        Monetization Center (`m10n_center`), and hidden Lynx/Roma incentive campaigns.
        """
        return {
            "creator_tools": self.prepare_catalog_request("creator_tools", ts=ts),
            "creator_plus_features": self.prepare_catalog_request("creator_plus_features", ts=ts),
            "m10n_entry": self.prepare_catalog_request("creator_m10n_entry", ts=ts),
            "m10n_all_programs": self.prepare_catalog_request("creator_m10n_all_programs", ts=ts),
            "m10n_balance_details": self.prepare_catalog_request("creator_m10n_balance_details", ts=ts),
            "m10n_reward_analytics": self.prepare_catalog_request("creator_m10n_reward_analytics", ts=ts),
            "crp_status": self.prepare_catalog_request("creator_monetization_status", ts=ts),
            "crp_dashboard": self.prepare_catalog_request("creator_monetization_dashboard", ts=ts),
            "hidden_campaigns": [asdict(c) for c in VERIFIED_HIDDEN_CAMPAIGNS],
        }

    def prepare_violation_and_strike_audit(
        self,
        *,
        aweme_id: str = "7290001112223334445",
        violation_id: str = "viol_99887766",
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare signed requests for inspecting Account Strikes, Policy Warnings,
        Video Originality Violations (`AppealApi.java`, `classes15/22.dex`), and Channel Health.
        """
        return {
            "violation_list_v1": self.prepare_catalog_request("violation_list_v1", ts=ts),
            "violation_detail_v2": self.prepare_catalog_request(
                "violation_detail_v2",
                params={"aweme_id": aweme_id, "violation_id": violation_id},
                ts=ts,
            ),
            "appeal_status_v2": self.prepare_catalog_request("appeal_status_v2", ts=ts),
            "account_ban_detail_v1": self.prepare_catalog_request("account_ban_detail_v1", ts=ts),
            "crp_video_violations": self.prepare_catalog_request("creator_monetization_violations", ts=ts),
            "crp_violation_detail": self.prepare_catalog_request(
                "creator_monetization_violation_detail",
                params={"aweme_id": aweme_id, "violation_id": violation_id},
                ts=ts,
            ),
            "video_audit_detail": self.prepare_catalog_request(
                "video_audit_detail",
                params={"aweme_id": aweme_id},
                ts=ts,
            ),
            "creator_account_health": self.prepare_catalog_request("creator_account_health", ts=ts),
            "web_moderation_penalties": self.prepare_catalog_request("web_moderation_penalties", ts=ts),
        }

    def prepare_creator_appeal_and_reapply(
        self,
        *,
        aweme_id: str = "7290001112223334445",
        violation_id: str = "viol_99887766",
        reason_type: AppealReasonType = AppealReasonType.ORIGINAL_CREATION,
        appeal_text: str = "Original 1080p60 self-shot video; timeline project proof attached.",
        evidence_bytes: bytes = b"RAW_TIMELINE_PROJECT_PROOF_BYTES",
        evidence_type: EvidenceType = EvidenceType.TIMELINE_PROJECT,
        evidence_filename: str = "timeline_project_proof.mp4",
        pledge: ReinstatementPledgeSpec | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare signed requests for uploading appeal evidence, disputing a video strike,
        checking 30-day cooldown eligibility, and re-enrolling in Creator Rewards Program
        (`/aweme/v1/creator/monetization/reapply/` & Lynx-bypass `/tiktok/v1/creator/plus/enroll`).
        """
        evidence_upload_req = self.prepare_catalog_request(
            "creator_monetization_evidence_upload",
            raw_body=evidence_bytes,
            extra_headers={
                "x-evidence-type": evidence_type.value,
                "x-evidence-filename": evidence_filename,
            },
            ts=ts,
        )
        attachment = EvidenceAttachment(
            evidence_type=evidence_type,
            tos_uri=f"tos://musical.ly/{evidence_filename}",
            file_name=evidence_filename,
            description=appeal_text,
        )
        appeal_payload = self.creator_suite.build_violation_appeal_payload(
            aweme_id=aweme_id,
            violation_id=violation_id,
            reason_type=reason_type,
            appeal_text=appeal_text,
            evidence_attachments=[attachment],
        )
        violation_appeal_req = self.prepare_catalog_request(
            "creator_monetization_appeal",
            payload=appeal_payload,
            ts=ts,
        )
        eligibility_req = self.prepare_catalog_request("creator_monetization_reapply_eligibility", ts=ts)
        pledge_payload = self.creator_suite.build_reapply_pledge_payload(pledge)
        reapply_crp_req = self.prepare_catalog_request(
            "creator_monetization_reapply",
            payload=pledge_payload,
            ts=ts,
        )
        direct_creator_plus_enroll_req = self.prepare_catalog_request("creator_plus_enroll", ts=ts)
        retroactive_payout_req = self.prepare_catalog_request(
            "creator_monetization_retroactive",
            params={"aweme_id": aweme_id},
            ts=ts,
        )
        return {
            "evidence_upload_request": evidence_upload_req,
            "violation_appeal_request": violation_appeal_req,
            "reapply_eligibility_request": eligibility_req,
            "reapply_crp_request": reapply_crp_req,
            "direct_creator_plus_enroll_request": direct_creator_plus_enroll_req,
            "retroactive_payout_request": retroactive_payout_req,
        }

    def prepare_activate_all_creator_rewards(
        self,
        *,
        pledge: ReinstatementPledgeSpec | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare signed wire requests to inspect all 6 UI button-hiding gates and activate
        100% of Creator Rewards & Monetization sub-programs discovered in `com.ss.android.ugc.aweme.creatortools.*`:
        1. `ui_gate_inspection`: `creator_tools`, `creator_plus_features`, `ba_quit_check`, `appeal_status_v2`, `reapply_eligibility`
        2. `crp_and_creator_plus_activation`: `creator_monetization_status`, `creator_monetization_apply`, `creator_monetization_reapply`, `creator_plus_enroll`
        3. `m10n_center_full_suite`: `entry`, `all_programs`, `landing`, `balance_details`, `reward_analytics`, `settings`, `task_list`
        4. `video_gifts_activation`: `video_gift_eligibility` (`GET /tiktok/v1/gift/eligibility/`) + `video_gift_setting` (`POST /tiktok/v1/gift/setting/` with `accept_video_gift=1`)
        5. `affiliate_and_series_activation`: `dex_affiliate_ttshop_showcase` (`GET /api/v1/affiliate/account/ttshop/showcase`) + `paid_content_creator_collections` (`GET /tiktok/v1/paid_content/creator/collections/`)
        6. `ad_auth_and_milestone_sync`: `ad_authorization_update` (`POST /aweme/v1/ad/authorization/update/`) + `creator_record_event` (`POST /tiktok/v1/creator/record_event`)
        """
        pledge_payload = self.creator_suite.build_reapply_pledge_payload(pledge)
        return {
            "ui_gate_inspection": {
                "creator_tools": self.prepare_catalog_request("creator_tools", ts=ts),
                "creator_plus_features": self.prepare_catalog_request("creator_plus_features", ts=ts),
                "ba_quit_check": self.prepare_catalog_request("ba_quit_check", ts=ts),
                "appeal_status_v2": self.prepare_catalog_request("appeal_status_v2", ts=ts),
                "reapply_eligibility": self.prepare_catalog_request("creator_monetization_reapply_eligibility", ts=ts),
            },
            "crp_and_creator_plus_activation": {
                "crp_status": self.prepare_catalog_request("creator_monetization_status", ts=ts),
                "crp_apply": self.prepare_catalog_request("creator_monetization_apply", ts=ts),
                "crp_reapply": self.prepare_catalog_request("creator_monetization_reapply", payload=pledge_payload, ts=ts),
                "creator_plus_enroll": self.prepare_catalog_request("creator_plus_enroll", ts=ts),
            },
            "m10n_center_full_suite": {
                "m10n_entry": self.prepare_catalog_request("creator_m10n_entry", ts=ts),
                "m10n_all_programs": self.prepare_catalog_request("creator_m10n_all_programs", ts=ts),
                "m10n_landing": self.prepare_catalog_request("creator_m10n_landing", ts=ts),
                "m10n_balance_details": self.prepare_catalog_request("creator_m10n_balance_details", ts=ts),
                "m10n_reward_analytics": self.prepare_catalog_request("creator_m10n_reward_analytics", ts=ts),
                "m10n_settings": self.prepare_catalog_request("creator_m10n_settings", ts=ts),
                "m10n_task_list": self.prepare_catalog_request("creator_m10n_task_list", ts=ts),
            },
            "video_gifts_activation": {
                "video_gift_eligibility": self.prepare_catalog_request("video_gift_eligibility", ts=ts),
                "video_gift_enable": self.prepare_catalog_request("video_gift_setting", payload={"accept_video_gift": "1"}, ts=ts),
            },
            "affiliate_and_series_activation": {
                "ttshop_showcase": self.prepare_catalog_request("dex_affiliate_ttshop_showcase", ts=ts),
                "paid_content_series": self.prepare_catalog_request("paid_content_creator_collections", ts=ts),
            },
            "ad_auth_and_milestone_sync": {
                "ad_authorization_enable": self.prepare_catalog_request("ad_authorization_update", payload={"ad_authorization": "1"}, ts=ts),
                "creator_record_event": self.prepare_catalog_request("creator_record_event", payload={"event_type": "1"}, ts=ts),
            },
            "studio_wallet_and_kyc_suite": {
                "studio_web_user": self.prepare_catalog_request("studio_web_user", ts=ts),
                "webcast_payout_onboarding_v2": self.prepare_catalog_request("webcast_payout_onboarding_v2", ts=ts),
                "webcast_mywallet_v2": self.prepare_catalog_request("webcast_mywallet_v2", ts=ts),
                "webcast_compliance_kyc_detail": self.prepare_catalog_request("webcast_compliance_kyc_detail", ts=ts),
                "webcast_kyc_incentive": self.prepare_catalog_request("webcast_kyc_incentive", ts=ts),
            },
            "hidden_lynx_roma_campaigns": [asdict(c) for c in VERIFIED_HIDDEN_CAMPAIGNS],
        }

    @staticmethod
    def _detect_avatar_image_format(raw_bytes: bytes, fallback_name: str) -> tuple[str, str]:
        import mimetypes

        if raw_bytes.startswith(b"\xff\xd8\xff"):
            return "image/jpeg", ".jpg"
        if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            return "image/png", ".png"
        if len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
            return "image/webp", ".webp"
        if raw_bytes.startswith((b"GIF87a", b"GIF89a")):
            return "image/gif", ".gif"
        mime = mimetypes.guess_type(fallback_name)[0] or "image/jpeg"
        ext = Path(fallback_name).suffix.lower() or ".jpg"
        return mime, ext

    @classmethod
    def _prepare_avatar_upload_bytes(cls, av_file: Path) -> tuple[bytes, str, str]:
        import io

        raw_bytes = av_file.read_bytes()
        mime_type, ext = cls._detect_avatar_image_format(raw_bytes, av_file.name)
        if mime_type == "image/jpeg":
            return raw_bytes, mime_type, ".jpg"
        try:
            from PIL import Image

            with Image.open(io.BytesIO(raw_bytes)) as img:
                rgb = img.convert("RGB")
                if max(rgb.size) > 1080:
                    rgb.thumbnail((1080, 1080))
                out = io.BytesIO()
                rgb.save(out, format="JPEG", quality=92)
                return out.getvalue(), "image/jpeg", ".jpg"
        except (ImportError, OSError, ValueError):
            return raw_bytes, mime_type, ext

    def _resolve_numeric_user_id(self, *, explicit_user_id: str | None = None) -> str:
        from urllib.parse import unquote
        from .cookie_bridge import decode_ucp_v1_token

        def _is_numeric_uid(val: str) -> bool:
            return len(val) >= 6 and val.isascii() and val.isdigit()

        raw_explicit = str(explicit_user_id or "").strip()
        if _is_numeric_uid(raw_explicit):
            return raw_explicit
        with self._cookie_lock:
            cookies = {**(self.client.export_cookies() or {}), **self.cookie_jar.export_dict()}
        multi_sids = unquote(str(cookies.get("multi_sids") or "").strip())
        if multi_sids:
            for item in multi_sids.split(","):
                cand = item.split(":", 1)[0].strip()
                if _is_numeric_uid(cand):
                    return cand
        for token in (
            str(getattr(self, "_x_tt_token", "") or "").strip(),
            str(cookies.get("sid_ucp_v1") or "").strip(),
            str(cookies.get("ssid_ucp_v1") or "").strip(),
        ):
            if not token:
                continue
            uid = str(decode_ucp_v1_token(token).get("user_id") or "").strip()
            if _is_numeric_uid(uid):
                return uid
        raw_uid_tt = str(cookies.get("uid_tt") or "").strip()
        if _is_numeric_uid(raw_uid_tt):
            return raw_uid_tt
        return ""

    def _resolve_profile_update_host(self) -> str:
        with self._cookie_lock:
            cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
        store_idc = (self._store_idc or cookies.get("store-idc") or "").strip().lower()
        store_country = (self._store_country or cookies.get("store-country-code") or "").strip().lower()
        if store_country in _EMEA_COUNTRIES and (
            not store_idc or store_idc in _EU_IDCS or store_idc in _EU_WEBCAST_MIGRATED_IDCS
        ):
            return self.waf_breaker.select_host(HOST_EU_CLOVER_NO1A)
        default_host = resolve_regional_host(region=self.profile.region, store_idc=store_idc, host_type="api")
        return self.waf_breaker.select_host(default_host)

    def update_user_profile(
        self,
        *,
        nickname: str | None = None,
        signature: str | None = None,
        avatar_path: str | None = None,
        user_id: str | None = None,
        dry_run: bool = False,
        commit_delay_sec: float | None = None,
    ) -> dict[str, Any]:
        """Update mobile TikTok profile fields (avatar, nickname, bio) via native Android API."""
        import random
        import uuid as _uuid

        rate_limit_codes = frozenset({100004, 2154, 102006, 3002265, 3002284})
        clean_nick = nickname.strip() if isinstance(nickname, str) and nickname.strip() else None
        clean_bio = signature if isinstance(signature, str) else None
        clean_avatar = avatar_path.strip() if isinstance(avatar_path, str) and avatar_path.strip() else None

        if clean_avatar and not Path(clean_avatar).is_file():
            return {
                "success": False,
                "status_code": -2,
                "message": f"Avatar file not found: {clean_avatar}",
                "captcha_required": False,
                "rate_limited": False,
                "nickname": "",
                "bio": "",
                "avatar_url": "",
                "unique_id": "",
            }

        if clean_nick is None and clean_bio is None and clean_avatar is None:
            return {
                "success": False,
                "status_code": -3,
                "message": "No profile fields specified (nickname/bio/avatar)",
                "captcha_required": False,
                "rate_limited": False,
                "nickname": "",
                "bio": "",
                "avatar_url": "",
                "unique_id": "",
            }

        numeric_uid = self._resolve_numeric_user_id(explicit_user_id=user_id)
        profile_host = self._resolve_profile_update_host()

        if dry_run:
            commit_payload: dict[str, str] = {"page_from": "0", "confirmed": "0"}
            if numeric_uid:
                commit_payload["uid"] = numeric_uid
            if clean_nick is not None:
                commit_payload["nickname"] = clean_nick
            if clean_bio is not None:
                commit_payload["signature"] = clean_bio
                commit_payload["signature_extra"] = "[]"
            if clean_avatar is not None:
                commit_payload["avatar_uri"] = "dry_run_avatar_uri"
                commit_payload["avatar_source"] = "1"
                commit_payload["school_type"] = "0"
            self.prepare_catalog_request("commit_user", payload=commit_payload, host=profile_host)
            return {
                "success": True,
                "status_code": 0,
                "message": "dry_run",
                "captcha_required": False,
                "rate_limited": False,
                "nickname": clean_nick or "",
                "bio": clean_bio or "",
                "avatar_url": "",
                "unique_id": "",
            }

        cookies_now = self.client.export_cookies()
        if not (cookies_now.get("sessionid") or cookies_now.get("sessionid_ss")):
            return {
                "success": False,
                "status_code": -7,
                "message": "DeviceStore session missing sessionid cookie for update-profile",
                "captcha_required": False,
                "rate_limited": False,
                "nickname": "",
                "bio": "",
                "avatar_url": "",
                "unique_id": "",
            }

        def _extract_json(resp: Any) -> dict[str, Any] | None:
            if resp is None:
                return None
            if hasattr(resp, "json_data"):
                jd = getattr(resp, "json_data", None)
                if isinstance(jd, dict):
                    return jd
            if isinstance(resp, dict):
                jd = resp.get("json_data") or resp.get("json")
                if isinstance(jd, dict):
                    return jd
            return None

        def _is_transport_cluster_miss(resp: Any) -> bool:
            http_sc = int(getattr(resp, "status_code", 0) or 0)
            if http_sc in (502, 503, 504):
                return True
            if http_sc == 200 and not getattr(resp, "body", b""):
                low_hdrs = {k.lower(): v for k, v in (getattr(resp, "headers", None) or {}).items()}
                return self._is_actionable_idc_switch(low_hdrs.get("tt-idc-switch"))
            return False

        prepared_avatar: tuple[bytes, str, str] | None = (
            self._prepare_avatar_upload_bytes(Path(clean_avatar)) if clean_avatar else None
        )

        def _upload_avatar_on_host(
            target_host: str,
            avatar_data: tuple[bytes, str, str],
        ) -> tuple[Any, str, str, dict[str, Any] | None]:
            raw_bytes, mime_type, file_ext = avatar_data
            boundary = f"----TikTokBoundary{_uuid.uuid4().hex}"
            safe_filename = f"head_{int(time.time())}{file_ext}"
            body = (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="source"\r\n\r\n'
                f"0\r\n"
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="{safe_filename}"\r\n'
                f"Content-Type: {mime_type}\r\n\r\n"
            ).encode("utf-8") + raw_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")
            img_params = {"uid": numeric_uid} if numeric_uid else None
            img_req = self.prepare_catalog_request(
                "upload_image",
                params=img_params,
                raw_body=body,
                host=target_host,
                extra_headers={"content-type": f"multipart/form-data; boundary={boundary}"},
            )
            img_resp = self.client.execute(img_req)
            if hasattr(self, "_harvest_response_security_keys"):
                try:
                    self._harvest_response_security_keys(img_resp)
                except Exception:
                    pass
            img_ch = self.challenge_suite.inspect_response(img_resp)
            img_json = _extract_json(img_resp)
            if img_ch.is_challenge or not isinstance(img_json, dict) or int(img_json.get("status_code", -1)) != 0:
                sc = int(img_json.get("status_code", -4)) if isinstance(img_json, dict) else -4
                msg = str((img_json or {}).get("status_msg") or "upload_image failed")
                return img_resp, "", "", {
                    "success": False,
                    "status_code": sc,
                    "message": msg,
                    "captcha_required": bool(img_ch.is_challenge or sc in (100005, 1105, 10000)),
                    "rate_limited": sc in rate_limit_codes,
                    "nickname": "",
                    "bio": "",
                    "avatar_url": "",
                    "unique_id": "",
                }
            data_obj = img_json.get("data") if isinstance(img_json.get("data"), dict) else {}
            uri = str(data_obj.get("uri") or img_json.get("uri") or "").strip()
            url_list = data_obj.get("url_list") if isinstance(data_obj.get("url_list"), list) else []
            av_url = str(url_list[0]) if url_list else ""
            if not uri:
                return img_resp, "", "", {
                    "success": False,
                    "status_code": -5,
                    "message": "upload_image succeeded without avatar_uri",
                    "captcha_required": False,
                    "rate_limited": False,
                    "nickname": "",
                    "bio": "",
                    "avatar_url": "",
                    "unique_id": "",
                }
            return img_resp, uri, av_url, None

        avatar_uri = ""
        uploaded_avatar_url = ""
        delay_s = float(commit_delay_sec) if commit_delay_sec is not None else random.uniform(1.2, 2.2)
        if prepared_avatar is not None:
            img_resp, avatar_uri, uploaded_avatar_url, upload_err = _upload_avatar_on_host(
                profile_host, prepared_avatar
            )
            if (
                upload_err is not None
                and not upload_err.get("captcha_required")
                and _is_transport_cluster_miss(img_resp)
            ):
                fb_upload_host = self._resolve_fallback_cluster_host(profile_host, "api")
                fb_upload_host = self.waf_breaker.select_host(fb_upload_host) if fb_upload_host else None
                if fb_upload_host and fb_upload_host != profile_host:
                    profile_host = fb_upload_host
                    img_resp, avatar_uri, uploaded_avatar_url, upload_err = _upload_avatar_on_host(
                        profile_host, prepared_avatar
                    )
            if upload_err is not None:
                return upload_err
            if delay_s > 0.0:
                time.sleep(delay_s)

        commit_payload: dict[str, str] = {"page_from": "0", "confirmed": "0"}
        if numeric_uid:
            commit_payload["uid"] = numeric_uid
        if clean_nick is not None:
            commit_payload["nickname"] = clean_nick
        if clean_bio is not None:
            commit_payload["signature"] = clean_bio
            commit_payload["signature_extra"] = "[]"
        if avatar_uri:
            commit_payload["avatar_uri"] = avatar_uri
            commit_payload["avatar_source"] = "1"
            commit_payload["school_type"] = "0"

        commit_resp = self.call_catalog("commit_user", payload=commit_payload, host=profile_host)
        commit_ch = self.challenge_suite.inspect_response(commit_resp)
        c_json = _extract_json(commit_resp)
        needs_cluster_retry = (not commit_ch.is_challenge) and (
            _is_transport_cluster_miss(commit_resp)
            or (
                prepared_avatar is not None
                and isinstance(c_json, dict)
                and int(c_json.get("status_code", -1)) == 5
            )
        )
        if needs_cluster_retry:
            fb_host = self._resolve_fallback_cluster_host(profile_host, "api")
            fb_host = self.waf_breaker.select_host(fb_host) if fb_host else None
            if fb_host and fb_host != profile_host:
                profile_host = fb_host
                if prepared_avatar is not None:
                    _, avatar_uri, uploaded_avatar_url, fb_upload_err = _upload_avatar_on_host(
                        profile_host, prepared_avatar
                    )
                    if fb_upload_err is not None:
                        return fb_upload_err
                    commit_payload["avatar_uri"] = avatar_uri
                    if delay_s > 0.0:
                        time.sleep(delay_s)
                commit_resp = self.call_catalog("commit_user", payload=commit_payload, host=profile_host)
                commit_ch = self.challenge_suite.inspect_response(commit_resp)
                c_json = _extract_json(commit_resp)
        if not isinstance(c_json, dict):
            return {
                "success": False,
                "status_code": -6,
                "message": "Invalid JSON from /aweme/v1/commit/user/",
                "captcha_required": bool(commit_ch.is_challenge),
                "rate_limited": False,
                "nickname": "",
                "bio": "",
                "avatar_url": "",
                "unique_id": "",
            }
        sc = int(c_json.get("status_code", -1))
        user_obj = c_json.get("user") if isinstance(c_json.get("user"), dict) else {}
        av_larger = user_obj.get("avatar_larger") if isinstance(user_obj.get("avatar_larger"), dict) else {}
        av_urls = av_larger.get("url_list") if isinstance(av_larger.get("url_list"), list) else []
        final_av = str(av_urls[0]) if av_urls else uploaded_avatar_url
        return {
            "success": (not commit_ch.is_challenge) and sc == 0,
            "status_code": sc,
            "message": str(c_json.get("status_msg") or ("ok" if sc == 0 else "commit_user failed")),
            "captcha_required": bool(commit_ch.is_challenge or sc in (100005, 1105, 10000)),
            "rate_limited": sc in rate_limit_codes,
            "nickname": str(user_obj.get("nickname") or (clean_nick or "")),
            "bio": str(user_obj.get("signature") if "signature" in user_obj else (clean_bio or "")),
            "avatar_url": final_av,
            "unique_id": str(user_obj.get("unique_id") or ""),
        }

    def prepare_catalog_request(
        self,
        name_or_path: str,
        *,
        params: dict[str, str] | list[tuple[str, str]] | None = None,
        payload: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
        compress_type: TTCompressType | str | None = None,
        host: str | None = None,
        extra_headers: dict[str, str] | None = None,
        bdturing_verify_ticket: str = "",
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare a signed request for any of the 229 endpoints in `TIKTOK_API_CATALOG`,
        executing the Polymorphic Feature Packet Enrichment Pipeline (`X.C1MU` / `InterfaceC32412CnX`)
        at Stage 1.5 before body compression/encryption, `X-SS-STUB`, and MetaSec signing."""
        spec: ApiEndpointSpec = get_api_spec(name_or_path)
        with self._cookie_lock:
            cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
        store_idc = self._store_idc or cookies.get("store-idc", "")
        is_web_spec = spec.host_type in ("web", "webcast_web")
        default_host = (
            self._ttp_redirect_host
            if (spec.category == "passport" and not is_web_spec and self._ttp_redirect_host)
            else resolve_regional_host(region=self.profile.region, store_idc=store_idc, host_type=spec.host_type)
        )
        resolved_host = (
            validate_tiktok_https_base_url(host, allow_loopback=True)
            if host
            else self.waf_breaker.select_host(default_host)
        )

        merged_params: dict[str, str] = dict(spec.default_params)
        norm_spec_path = spec.path.lower().rstrip("/")
        is_passport_logged_in = bool(self._has_active_user_session())
        if (
            spec.category == "passport"
            and not is_web_spec
            and not spec.requires_auth
            and not is_passport_logged_in
            and self._device_redirect_info
            and norm_spec_path not in ("/passport/app/region", "/passport/app/region_alert")
        ):
            merged_params.setdefault("device_redirect_info", self._device_redirect_info)
        if isinstance(params, dict):
            merged_params.update({k: str(v) for k, v in params.items()})
        elif isinstance(params, list):
            for k, v in params:
                merged_params[k] = str(v)

        merged_payload: dict[str, Any] = dict(spec.default_payload)
        if payload:
            merged_payload.update(payload)

        from .remote_mobile_signer import is_cloud_mobile_signing_enabled, resolve_cloud_sign_mode

        hdrs: dict[str, str] = dict(extra_headers or {})
        anchor = TemporalAnchor.now(ts_sec=ts, sub_ms=123 if ts is not None else None)
        is_web = spec.host_type in ("web", "webcast_web")
        ticket_guard_spec: dict[str, Any] | None = None
        is_passport_pre_login = (
            spec.category == "passport"
            and not self._x_tt_token
            and not cookies.get("sessionid")
        )
        if is_passport_pre_login and not is_web:
            if spec.requires_ticket_guard or norm_spec_path in (
                "/passport/app/region",
                "/passport/app/region_alert",
                "/passport/user/login/pre_check",
                "/passport/user/login",
            ):
                pub_b64 = self.ticket_guard.export_public_key_x962_b64()
                if pub_b64:
                    hdrs["tt-ticket-guard-public-key"] = pub_b64
                    hdrs["tt-ticket-guard-version"] = "3"
                    hdrs["tt-ticket-guard-iteration-version"] = "0"
        elif spec.requires_ticket_guard:
            ticket = self._x_tt_token or cookies.get("sessionid") or self.device_id or "anon_ticket"
            if is_cloud_mobile_signing_enabled() and not is_web:
                ticket_guard_spec = {
                    "ticket": ticket,
                    "request_path": spec.path,
                    "timestamp_sec": anchor.epoch_sec,
                    "ts_sign": self._ts_sign,
                }
            else:
                hdrs.update(
                    self.ticket_guard.build_ticket_guard_v3_headers(
                        ticket=ticket,
                        request_path=spec.path,
                        timestamp_sec=anchor.epoch_sec,
                        ts_sign=self._ts_sign,
                    )
                )
        csrf = cookies.get("passport_csrf_token") or cookies.get("passport_csrf_token_default")
        if csrf:
            hdrs.setdefault("x-tt-passport-csrf-token", csrf)
        active_turing_ticket = bdturing_verify_ticket or self._bdturing_verify_ticket
        if active_turing_ticket:
            hdrs["x-vc-bdturing-verify-ticket"] = active_turing_ticket

        is_json_ct = bool(spec.content_type and "json" in spec.content_type)
        is_form_ct = bool(spec.content_type and "form-urlencoded" in spec.content_type)
        form_arg: dict[str, Any] = {} if (spec.method.upper() == "POST" and not is_json_ct) else {}
        json_arg: dict[str, Any] | None = None
        if spec.method.upper() == "POST" and raw_body is None:
            if is_json_ct:
                json_arg = dict(merged_payload)
            else:
                form_arg = dict(merged_payload)

        if spec.host_type in ("web", "webcast_web"):
            return self._prepare_web_catalog_request(
                spec=spec,
                resolved_host=resolved_host,
                params=merged_params,
                json_body=merged_payload if spec.method.upper() == "POST" and raw_body is None and is_json_ct else None,
                form_body=merged_payload if spec.method.upper() == "POST" and raw_body is None and not is_json_ct else None,
                raw_body=raw_body,
                extra_headers=hdrs,
                cookies=cookies,
                anchor=anchor,
            )

        # Stage 1.5: Polymorphic Feature Packet Enrichment (X.C1MU<C35329DtU> / InterfaceC32412CnX)
        pkt_ctx = MutablePacketContext(
            method=spec.method.upper(),
            path=spec.path,
            category=spec.category,
            anchor=anchor,
            profile=self.profile,
            sensor=self.sensor,
            device_id=self.device_id,
            install_id=self.install_id,
            is_cold_start=self.lifecycle.state.is_cold_start,
            query_params=merged_params,
            headers=hdrs,
            form_body=form_arg,
            json_body=json_arg,
            sdk=self,
            host_type=spec.host_type,
        )
        self.packet_pipeline.enrich(pkt_ctx)

        final_form = pkt_ctx.form_body if (spec.method.upper() == "POST" and raw_body is None and not is_json_ct and (pkt_ctx.form_body or is_form_ct)) else None
        final_json = pkt_ctx.json_body if (spec.method.upper() == "POST" and raw_body is None and is_json_ct and pkt_ctx.json_body) else None

        eff_compress = (
            spec.compress_type
            if compress_type is None
            else (None if compress_type in ("", "none", TTCompressType.NONE) else compress_type)
        )
        prepared = self.prepare_api_request(
            spec.method,
            spec.path,
            params=pkt_ctx.query_params or None,
            form=final_form,
            json_body=final_json,
            raw_body=raw_body,
            encrypt=spec.encrypt_body,
            compress_type=eff_compress,
            host=resolved_host,
            extra_headers=pkt_ctx.headers,
            ts=ts,
            anchor=anchor,
            ticket_guard_spec=ticket_guard_spec,
            sign_mode_hint=resolve_cloud_sign_mode(spec.path, spec.category),
        )
        prepared["applied_enrichers"] = tuple(pkt_ctx.applied_enrichers)
        return prepared

    def _prepare_web_catalog_request(
        self,
        *,
        spec: ApiEndpointSpec,
        resolved_host: str,
        params: dict[str, str],
        json_body: dict[str, Any] | None,
        form_body: dict[str, Any] | None,
        raw_body: bytes | None,
        extra_headers: dict[str, str],
        cookies: dict[str, str],
        anchor: TemporalAnchor,
    ) -> dict[str, Any]:
        """Build a pure Windows Desktop Chrome 146 request for all `web` and `webcast_web` catalog endpoints
        without Android APK headers, mobile MetaSec signatures, or mobile cookie_jar bleed."""
        base = resolved_host.rstrip("/")
        norm_path = spec.path if spec.path.startswith("/") else f"/{spec.path}"
        q_items: list[tuple[str, str]] = list(params.items())
        ms_tok = cookies.get("msToken") or ""
        if ms_tok and "msToken" not in params:
            q_items.append(("msToken", ms_tok))
        url = self.client.build_url(f"{base}{norm_path}", q_items)

        body_bytes = b""
        content_type: str | None = None
        if raw_body is not None:
            body_bytes = raw_body
            content_type = "application/octet-stream"
        elif json_body is not None:
            body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            content_type = "application/json; charset=UTF-8"
        elif form_body:
            body_bytes = urlencode(form_body).encode("utf-8")
            content_type = "application/x-www-form-urlencoded; charset=UTF-8"

        web_excluded = frozenset({
            "cmpl_token", "d_ticket", "install_id", "multi_sids", "odin_tt",
            "ttreq", "store-idc", "store-country-code", "store-country-sign",
        })
        web_cookies = {
            k: v
            for k, v in cookies.items()
            if k and v is not None and k not in web_excluded
        }
        cookie_hdr = "; ".join(f"{k}={v}" for k, v in web_cookies.items())
        referer = (
            "https://www.tiktok.com/tiktokstudio/upload?lang=en"
            if spec.name in ("studio_web_video_upload_auth", "studio_web_project_post_v1")
            else "https://www.tiktok.com/tiktokstudio/content"
        )
        web_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
        web_headers: dict[str, str] = {
            "accept": "application/json, text/plain, */*",
            "accept-language": "en-US,en;q=0.9",
            "origin": "https://www.tiktok.com",
            "referer": referer,
            "sec-ch-ua": '"Not;A=Brand";v="99", "Google Chrome";v="146", "Chromium";v="146"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-site" if spec.host_type == "webcast_web" else "same-origin",
            "user-agent": web_ua,
        }
        if content_type:
            web_headers["content-type"] = content_type
        if cookie_hdr:
            web_headers["cookie"] = cookie_hdr
        csrf = cookies.get("passport_csrf_token") or cookies.get("passport_csrf_token_default")
        if csrf:
            web_headers["x-secsdk-csrf-token"] = csrf
        for k, v in extra_headers.items():
            kl = k.lower()
            if not kl.startswith(("x-argus", "x-ladon", "x-gorgon", "x-khronos", "x-tt-", "x-ss-", "x-bd-", "x-metasec", "x-vc-", "tt-ticket", "passport-sdk", "sdk-version", "rpc-persist", "dur_from_cold_start", "tt-cold-start", "x-net-info")):
                web_headers[kl] = v

        web_sig = self.web_signer.sign(
            url,
            payload=body_bytes if body_bytes else None,
            user_agent=web_ua,
            timestamp=anchor.epoch_sec,
            existing_ms_token=ms_tok,
            existing_ttwid=cookies.get("ttwid", ""),
            existing_s_v_web_id=cookies.get("s_v_web_id", ""),
        )
        if web_sig.headers.get("x-secsdk-csrf-token"):
            web_headers.setdefault("x-secsdk-csrf-token", web_sig.headers["x-secsdk-csrf-token"])

        return {
            "method": spec.method.upper(),
            "url": web_sig.signed_url,
            "headers": web_headers,
            "body": body_bytes,
            "body_encrypted": False,
            "use_web_transport": True,
            "temporal_anchor_ms": anchor.epoch_ms,
            "applied_enrichers": ("web_chrome_146_windows", "web_bogus_sign"),
        }

    def call_catalog(
        self,
        name_or_path: str,
        *,
        params: dict[str, str] | list[tuple[str, str]] | None = None,
        payload: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
        compress_type: TTCompressType | str | None = None,
        host: str | None = None,
        extra_headers: dict[str, str] | None = None,
        bdturing_verify_ticket: str = "",
        enforce_warmup: bool = False,
    ) -> ApiResponse:
        """Execute any named endpoint from `TIKTOK_API_CATALOG` with optional warmup gate & WAF tracking."""
        spec = get_api_spec(name_or_path)
        if enforce_warmup and self.warmup is not None and self.device_id:
            if spec.warmup_stage >= 2:
                self.warmup.check_action(self.device_id, "follow" if spec.warmup_stage == 2 else "post")
        req = self.prepare_catalog_request(
            name_or_path,
            params=params,
            payload=payload,
            raw_body=raw_body,
            compress_type=compress_type,
            host=host,
            extra_headers=extra_headers,
            bdturing_verify_ticket=bdturing_verify_ticket,
        )
        resp = self.client.execute(req)
        low_resp_hdrs = {k.lower(): v for k, v in (resp.headers or {}).items()}
        # Transparently recover from transient TikTok TLB / Orcas empty-200 drops (HTTP 200 content-length: 0 / x-janus-info)
        # On public read endpoints (!spec.requires_auth), a web-only sessionid (aid=1459) without a mobile x-tt-token (aid=1233)
        # triggers an empty-200 gate on /aweme/v1/aweme/post/, /aweme/v1/aweme/detail/, /aweme/v2/comment/list/, /aweme/v1/discover/search/;
        # stripping the web session cookies on retry switches the request to pure mobile device-authenticated mode.
        non_idempotent_endpoints = frozenset({
            "create_aweme",
            "studio_web_project_post_v1",
            "post_comment",
            "comment_publish",
            "dm_send",
        })
        is_non_idempotent = (
            spec.name in non_idempotent_endpoints
            or str(name_or_path or "").strip().lower() in non_idempotent_endpoints
            or "/aweme/v1/create/aweme" in str(spec.path or "")
            or "/aweme/v1/comment/publish" in str(spec.path or "")
            or "/tiktok/web/project/post/v1" in str(spec.path or "")
        )
        retry_attempt = 0
        while (
            not is_non_idempotent
            and retry_attempt < 2
            and not (host is None and self._is_actionable_idc_switch(low_resp_hdrs.get("tt-idc-switch")))
            and not (spec.requires_auth and low_resp_hdrs.get("tt_orcas_res", "").strip() == "1")
            and low_resp_hdrs.get("x-tt-passport-ztis", "").strip() != "2"
            and not self.challenge_suite.inspect_response(resp).is_challenge
            and resp.status_code == 200
            and not resp.body
            and (
                low_resp_hdrs.get("tt_orcas_res") == "1"
                or "x-janus-info" in low_resp_hdrs
                or low_resp_hdrs.get("content-length") == "0"
                or "x-tt-logid" in low_resp_hdrs
            )
        ):
            retry_attempt += 1
            retry_hdrs = dict(extra_headers or {})
            if not spec.requires_auth:
                retry_hdrs["x-internal-strip-web-session"] = "1"
            else:
                time.sleep(0.15 * retry_attempt)
            req = self.prepare_catalog_request(
                name_or_path,
                params=params,
                payload=payload,
                raw_body=raw_body,
                compress_type=compress_type,
                host=host,
                extra_headers=retry_hdrs,
                bdturing_verify_ticket=bdturing_verify_ticket,
            )
            resp = self.client.execute(req)
            low_resp_hdrs = {k.lower(): v for k, v in (resp.headers or {}).items()}

        if (
            host is None
            and not is_non_idempotent
            and not self.challenge_suite.inspect_response(resp).is_challenge
            and str(low_resp_hdrs.get("x-tt-passport-ztis") or "").strip() != "2"
            and not (spec.requires_auth and str(low_resp_hdrs.get("tt_orcas_res") or "").strip() == "1")
            and (
                resp.status_code in (502, 503, 504)
                or (resp.status_code == 403 and str(low_resp_hdrs.get("tt_block") or "").strip() == "2022")
                or (spec.host_type == "search" and resp.status_code == 403)
                or (
                    resp.status_code == 200
                    and not resp.body
                    and self._is_actionable_idc_switch(low_resp_hdrs.get("tt-idc-switch"))
                )
            )
        ):
            parsed_primary = urllib.parse.urlparse(req["url"])
            primary_base = f"{parsed_primary.scheme}://{parsed_primary.netloc}"
            fb_host = self._resolve_fallback_cluster_host(primary_base, spec.host_type)
            if fb_host:
                req = self.prepare_catalog_request(
                    name_or_path,
                    params=params,
                    payload=payload,
                    raw_body=raw_body,
                    compress_type=compress_type,
                    host=fb_host,
                    extra_headers=extra_headers,
                    bdturing_verify_ticket=bdturing_verify_ticket,
                )
                resp = self.client.execute(req)
                low_resp_hdrs = {k.lower(): v for k, v in (resp.headers or {}).items()}

        if spec.host_type not in ("web", "webcast_web"):
            self._harvest_response_security_keys(resp)
        self._index_response_entities(resp)
        # Only trip the cluster WAF circuit breaker on genuine Akamai Edge WAF blocks (tt_block=2022),
        # never on path-specific 404/502 or cross-region 403 responses.
        if low_resp_hdrs.get("tt_block") == "2022":
            parsed_host = f"{urllib.parse.urlparse(req['url']).scheme}://{urllib.parse.urlparse(req['url']).netloc}"
            self.waf_breaker.record_block(parsed_host)

        # Automatic live protocol fallbacks discovered during v36.5.4 live verification:
        # 1. `/passport/token/beat/v2/` returns HTTP 404 on EU Clover `no1a`; fallback to `passport_account_info_v2` (never v1 `/passport/token/beat/` which revokes cross-device sessions)
        if spec.name == "passport_token_beat_v2" and resp.status_code == 404:
            return self.call_catalog(
                "passport_account_info_v2",
                host=host,
                extra_headers=extra_headers,
                bdturing_verify_ticket=bdturing_verify_ticket,
            )
        # 2. `/aweme/v1/comment/list/` returns status_code=2146 ("Please upgrade TikTok") on v36.5.4; auto-upgrade to `/aweme/v2/comment/list/`
        if spec.name == "comment_list_v1" and isinstance(resp.json_data, dict) and resp.json_data.get("status_code") == 2146:
            return self.call_catalog(
                "comment_list",
                params=params,
                payload=payload,
                host=host,
                extra_headers=extra_headers,
                bdturing_verify_ticket=bdturing_verify_ticket,
            )
        # 3. Group 1 Web Mirror Fallback: when an account only has a Web Browser cookie (`aid=1459`) and mobile `api16`
        #    returns an empty-200 TLB/Orcas gate (`content-length: 0` / `tt_orcas_res: 1`) on `user_posts` or `video_detail`,
        #    automatically fall back to `self.web_mirror.call_web_mirror()`.
        from .remote_mobile_signer import is_remote_sign_only

        if (
            not is_remote_sign_only()
            and resp.status_code == 200
            and not resp.body
            and spec.name in ("user_posts", "video_detail", "user_favorites")
        ):
            try:
                web_resp = self.web_mirror.call_web_mirror(
                    spec.name,
                    params=params,
                    payload=payload,
                )
                if web_resp.body and isinstance(web_resp.json_data, dict) and web_resp.json_data:
                    self._index_response_entities(web_resp)
                    resp = web_resp
            except PermissionError:
                pass

        if self.store is not None and self.device_id:
            with self._cookie_lock:
                merged_cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
            self.store.touch(
                self.device_id,
                cookies=merged_cookies,
            )
            if self.risk_monitor is not None:
                self.risk_monitor.check_response(resp, self.device_id, endpoint=spec.path)
        return resp

    def _index_response_entities(self, resp: ApiResponse) -> None:
        """Index discovered `aweme_info` items and `(sec_uid, uid) -> unique_id` mappings from live API responses
        into bounded in-memory caches (`_aweme_detail_cache`, `_user_unique_id_cache`) for Web Mirror correlation."""
        data = resp.json_data
        if not isinstance(data, dict) or not data:
            return

        def _cache_user(u_obj: Any) -> None:
            if not isinstance(u_obj, dict):
                return
            uname = str(u_obj.get("unique_id") or u_obj.get("uniqueId") or u_obj.get("ins_id") or "").strip()
            sec = str(u_obj.get("sec_uid") or u_obj.get("secUid") or "").strip()
            uid = str(u_obj.get("uid") or u_obj.get("id") or "").strip()
            if uid and sec:
                self.bind_sec_uid(uid, sec)
            if uname:
                if sec:
                    self._user_unique_id_cache[sec] = uname
                if uid:
                    self._user_unique_id_cache[uid] = uname

        def _cache_aweme(aw: Any) -> None:
            if not isinstance(aw, dict):
                return
            inner = aw.get("aweme_info") if isinstance(aw.get("aweme_info"), dict) else aw
            aid = str(inner.get("aweme_id") or inner.get("id") or "").strip()
            if aid:
                if len(self._aweme_detail_cache) >= 500:
                    oldest_key = next(iter(self._aweme_detail_cache))
                    self._aweme_detail_cache.pop(oldest_key, None)
                self._aweme_detail_cache[aid] = inner
            _cache_user(inner.get("author"))

        _cache_user(data.get("user"))
        _cache_aweme(data.get("aweme_detail"))
        for list_key in ("aweme_list", "search_item_list", "user_list", "followers", "followings", "data"):
            items = data.get(list_key)
            if isinstance(items, list):
                for entry in items:
                    if isinstance(entry, dict):
                        if "user_info" in entry:
                            _cache_user(entry.get("user_info"))
                        elif "uid" in entry or "sec_uid" in entry:
                            _cache_user(entry)
                        _cache_aweme(entry)

    # --- Group 1 & Group 2 High-Level Convenience Methods ---

    def sign_web(
        self,
        url: str,
        payload: bytes | str | None = None,
        *,
        user_agent: str = DEFAULT_WEB_UA,
        timestamp: int | None = None,
    ) -> TikTokWebSignResult:
        """Sign a TikTok Web URL with `X-Bogus`, `_signature` (`acrawler`), `msToken`, `ttwid`, and `s_v_web_id`."""
        return self.web_signer.sign(
            url,
            payload=payload,
            user_agent=user_agent,
            timestamp=timestamp,
            seed=f"{self.device_id}:{url}",
        )

    def prepare_web_mirror_request(
        self,
        name_or_path: str,
        *,
        params: dict[str, str] | list[tuple[str, str]] | None = None,
        payload: dict[str, Any] | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Build a signed TikTok Web Mirror request (`https://www.tiktok.com/api/*`)."""
        return self.web_mirror.prepare_web_mirror_request(
            name_or_path,
            params=params,
            payload=payload,
            ts=ts,
        )

    def call_web_mirror(
        self,
        name_or_path: str,
        *,
        params: dict[str, str] | list[tuple[str, str]] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> ApiResponse:
        """Execute a TikTok Web Mirror request with automatic `search32` + SSR/OpenGraph fallback."""
        resp = self.web_mirror.call_web_mirror(name_or_path, params=params, payload=payload)
        self._index_response_entities(resp)
        return resp

    def scan_account_penalties(
        self,
        account_id: str = "",
        username: str = "",
        *,
        auto_reapply: bool = False,
    ) -> AccountPenaltyAuditReport:
        """Scan account for 30-day strike cooldown expiration and Creator Rewards re-apply eligibility."""
        return self.penalty_scanner.scan_account(
            account_id=account_id,
            username=username,
            auto_reapply=auto_reapply,
        )

    def diagnose_passport_response(
        self,
        resp: ApiResponse | dict[str, Any] | str,
        *,
        status_code: int = 200,
        method: str = "mobile",
        context: str = "",
        emit_log: bool = False,
    ) -> PassportDiagnosticVerdict:
        """Analyze a ByteDance Passport response and return an exhaustive `PassportDiagnosticVerdict`."""
        return TikTokPassportDiagnostics.analyze_response(
            status_code=resp.status_code if isinstance(resp, ApiResponse) else status_code,
            response_body=resp,
            method=method,
            context=context,
            emit_log=emit_log,
        )

    def call_resilient(
        self,
        name_or_path: str,
        *,
        params: dict[str, str] | list[tuple[str, str]] | None = None,
        payload: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
        host: str | None = None,
        extra_headers: dict[str, str] | None = None,
        bdturing_verify_ticket: str = "",
    ) -> ApiResponse:
        """Execute any catalog endpoint through `ResilientExecutionRunner` with 3-state CircuitBreaker,
        decorrelated full-jitter retry, and automatic Multi-Cluster WAF Failover + URL re-signing."""
        spec = get_api_spec(name_or_path)
        cookies = self.client.export_cookies()
        store_idc = self._store_idc or cookies.get("store-idc", "")
        primary_host = host or resolve_regional_host(
            region=self.profile.region,
            store_idc=store_idc,
            host_type=spec.host_type,
        )

        def _prepare_for_host(selected_host: str) -> dict[str, Any]:
            return self.prepare_catalog_request(
                name_or_path,
                params=params,
                payload=payload,
                raw_body=raw_body,
                host=selected_host,
                extra_headers=extra_headers,
                bdturing_verify_ticket=bdturing_verify_ticket,
            )

        resp = self.resilient_runner.execute_with_failover(
            primary_host=primary_host,
            prepare_for_host_fn=_prepare_for_host,
            dispatch_fn=self.client.execute,
        )
        req_is_web = spec.host_type in ("web", "webcast_web") or _is_web_tiktok_host(resp.url)
        should_harvest = not req_is_web and _is_successful_mobile_response(resp)
        if should_harvest:
            self._harvest_response_security_keys(resp)
        if self.store is not None and self.device_id:
            touch_cookies: dict[str, str] | None = None
            if should_harvest:
                with self._cookie_lock:
                    merged_cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
                touch_cookies = _strip_web_only_cookies(merged_cookies)
            self.store.touch(
                self.device_id,
                cookies=touch_cookies,
            )
            if self.risk_monitor is not None:
                self.risk_monitor.check_response(resp, self.device_id, endpoint=spec.path)
        return resp

    def diagnose_response(self, resp: ApiResponse, method: str = "GET") -> TikTokDiagnosticReport:
        """Run Androiky 360-degree error taxonomy & cURL synthesis on an `ApiResponse`."""
        return self.taxonomist.classify(
            status_code=resp.status_code,
            headers=resp.headers,
            json_data=resp.json_data,
            url=resp.url,
            method=method,
            proxy_url=self.proxy,
            error=resp.error,
        )

    def sign(self, url: str, *, stub: str = "", data: str = "") -> dict[str, str]:
        return self.signer.sign(
            url,
            stub=stub,
            device_id=self.device_id,
            iid=self.install_id,
            user_agent=self.client.user_agent,
            data=data,
            device_profile=self.profile.to_unidbg_device_profile(
                device_id=self.device_id,
                install_id=self.install_id,
            ),
        )

    def frame_sign(self, data: str, mode: int = 0) -> dict[str, str]:
        return frame_sign(
            data,
            mode=mode,
            sign_server=self.sign_server,
            device_id=self.device_id,
            iid=self.install_id,
            device_profile=self.profile.to_unidbg_device_profile(
                device_id=self.device_id,
                install_id=self.install_id,
            ),
            fallback_python=self.fallback_python,
        )

    def tt_encrypt(self, data: bytes, compress: bool = True) -> bytes:
        return self.encryptor.encrypt(data, compress=compress)

    # --- Browser Cookie to Mobile Native Device Session Bridge (Androiky v4.118.0 .. v4.120.6) ---

    def normalize_browser_cookies(
        self,
        raw_cookies: str | list[dict[str, Any]] | dict[str, Any],
        *,
        default_store_idc: str | None = None,
        default_country_code: str | None = None,
    ) -> NormalizedSessionCookies:
        """Parse and normalize browser cookies from Header string, Cookie-Editor JSON, Netscape cookies.txt,
        Python dict, or bare 32-hex `sessionid` into mobile-ready `NormalizedSessionCookies`."""
        return TikTokCookieBridgeNormalizer.normalize(
            raw_cookies,
            default_store_idc=default_store_idc or self._store_idc or "alisg",
            default_country_code=default_country_code or self._store_country or self.profile.region.lower(),
            install_id=self.install_id,
        )

    def prepare_browser_to_mobile_cookie_bridge(
        self,
        raw_cookies: str | list[dict[str, Any]] | dict[str, Any],
        *,
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare the 3-step deterministic wire request bundle (`1_dsign_device_guard_request`
        -> `2_passport_token_beat_v2_request` -> `3_passport_account_info_v2_request`) and hydrate
        multi-domain mobile CookieJar (`.tiktokv.com`, `.tiktokv.eu`, `.tiktokv.us`) from browser cookies."""
        return self.cookie_bridge.prepare_elevation_handshake_bundle(
            raw_cookies,
            host=host,
            ts=ts,
        )

    def convert_browser_cookies_to_mobile_session(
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
        """Convert browser cookies (`aid=1459` / `.tiktok.com`) into an authenticated Android Mobile
        Device Session (`aid=1233` / `.tiktokv.com`) pinned in SQLite `DeviceStore`, harvesting mobile
        `X-Tt-Token`, `odin_tt`, `sec_user_id`, `uid_tt`, `store-idc`, and `store-country-code`."""
        return self.cookie_bridge.elevate_browser_cookies_to_mobile_session(
            raw_cookies,
            proxy_url=proxy_url,
            country_code=country_code,
            preferred_host=preferred_host,
            register_device_live=register_device_live,
            execute_network=execute_network,
            send_dsign=send_dsign,
        )

    def execute_token_beat_v2(
        self,
        raw_cookies: str | list[dict[str, Any]] | dict[str, Any] | NormalizedSessionCookies | None = None,
        *,
        host: str | None = None,
        use_v2: bool = True,
    ) -> TokenBeatResult:
        """Execute `/passport/token/beat/v2/` (or `/passport/token/beat/`) with `TicketGuard v3`
        to renew mobile `X-Tt-Token` and validate session liveness."""
        with self._cookie_lock:
            default_cookies = {**self.client.export_cookies(), **self.cookie_jar.export_dict()}
        norm = (
            raw_cookies
            if isinstance(raw_cookies, NormalizedSessionCookies)
            else self.normalize_browser_cookies(raw_cookies if raw_cookies is not None else default_cookies)
        )
        return self.token_beat_manager.execute_token_beat(norm, host=host, use_v2=use_v2)

    def generate_adb_cookie_injection(
        self,
        raw_cookies: str | list[dict[str, Any]] | dict[str, Any] | NormalizedSessionCookies | None = None,
        *,
        serial: str = "",
        package_name: str = "com.zhiliaoapp.musically",
        domain: str = ".tiktok.com",
    ) -> dict[str, Any]:
        """Generate Chromium/Android WebView SQLite `Cookies` SQL script and ADB injection commands."""
        norm = (
            raw_cookies
            if isinstance(raw_cookies, NormalizedSessionCookies)
            else self.normalize_browser_cookies(raw_cookies if raw_cookies is not None else self.client.export_cookies())
        )
        return {
            "sqlite_sql": self.adb_cookie_bridge.generate_sqlite_cookie_sql(norm, domain=domain),
            "adb_commands": self.adb_cookie_bridge.generate_adb_injection_commands(
                norm,
                serial=serial,
                package_name=package_name,
            ),
        }

    # --- Dual-Format Account Login (`user|pass|2fa` & `user|pass|hotmail` via D:\otpHotmail) ---

    def prepare_account_login_plan(
        self,
        raw_credential: str | ParsedLoginCredential,
        *,
        hotmail_accounts_map: dict[str, str | dict[str, str]] | None = None,
        hotmail_accounts_file: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Prepare deterministic wire requests for every step of a `user|pass|2fa` or
        `user|pass|hotmail` login flow without dispatching live traffic."""
        return self.credential_login.prepare_dual_login_plan(
            raw_credential,
            hotmail_accounts_map=hotmail_accounts_map,
            hotmail_accounts_file=hotmail_accounts_file,
            ts=ts,
        )

    def login_account_credential(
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
        web_tls: bool = False,
    ) -> DualFormatLoginResult:
        """Execute end-to-end mobile login for `user|pass|2fa` (RFC 6238 TOTP) or
        `user|pass|hotmail` (with automatic OTP retrieval via `D:\\otpHotmail`),
        elevating the session to Mobile Native and persisting in SQLite `DeviceStore`."""
        if web_tls:
            return self.credential_login.login_with_web_tls(
                raw_credential,
                hotmail_accounts_map=hotmail_accounts_map,
                hotmail_accounts_file=hotmail_accounts_file,
                proxy_url=proxy_url,
                otp_timeout_sec=otp_timeout_sec,
                otp_poll_interval_sec=otp_poll_interval_sec,
                elevate_network=elevate_network,
            )
        return self.credential_login.login_with_credential(
            raw_credential,
            hotmail_accounts_map=hotmail_accounts_map,
            hotmail_accounts_file=hotmail_accounts_file,
            proxy_url=proxy_url,
            bdturing_verify_ticket=bdturing_verify_ticket,
            prefer_direct_email_code_login=prefer_direct_email_code_login,
            reset_password_on_otp=reset_password_on_otp,
            send_applog_warmup=send_applog_warmup,
            otp_timeout_sec=otp_timeout_sec,
            otp_poll_interval_sec=otp_poll_interval_sec,
            elevate_network=elevate_network,
            issue_api_key=issue_api_key,
        )


def resolve_secret_cli_arg(inline_value: str | None, file_path: str | None) -> str | None:
    if file_path:
        path = Path(file_path)
        if not path.is_file():
            raise SystemExit(f"Secret file not found: {path}")
        return path.read_text(encoding="utf-8-sig").strip() or None
    stripped = (inline_value or "").strip()
    return stripped or None


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="TikTok v36.5.4 Industrial SDK CLI")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to SQLite DeviceStore")
    parser.add_argument("--region", default="US")
    parser.add_argument("--device-id", default=None, help="Reuse specific device_id from DeviceStore")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("worker-daemon", help="Keep-alive JSONL worker daemon for zero-cold-start CLI execution")
    sub.add_parser("health", help="Check Unidbg SignServer & libEncryptor health")
    for diag_cmd, diag_help in (
        ("doctor", "Run 100-point 7-subsystem production readiness & cryptographic parity self-test"),
        ("trust", "Inspect trust score, warmup stage, risk flags & sensor telemetry"),
        ("hardware-dna", "Inspect full 10-group MetaSec hardware collector matrix (200+ probe points)"),
        ("audit-hardware", "Run 12-check OSS HardwareAuditEngine (PlayIntegrityFix / android-device-check / trustdevice)"),
        ("audit-sensors", "Run 8-check OSS SensorAuditEngine (Allan Variance / SDIOS / NOAA WMM2025 / kalibr_allan)"),
        ("audit-network", "Run 13-check DEX Bytecode & OSS NetworkPacketAuditEngine (AOSP GZIP / TTRequestCompressManager / Cronet / Frontier 0xFEED)"),
        ("audit-unidbg", "Run 10-check OSS UnidbgNativeSandboxAuditEngine (Dr-TSNG/NativeDetector / Android-Emulator-Hunter / Kanxue Anti-Unidbg / AFL++ CoW)"),
        ("audit-all", "Run all 5 certification suites (50 checks / 500 points: Hardware + Sensors + Network + Unidbg Sandbox + Doctor)"),
    ):
        p_diag = sub.add_parser(diag_cmd, help=diag_help)
        p_diag.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    sub.add_parser("devices", help="List persisted registered devices in DeviceStore")
    p_boot = sub.add_parser("bootstrap", help="Run 4-step post-registration trust warming & security key collection")
    p_boot.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing proxy URL")
    p_boot.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    p_boot.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")
    p_pw = sub.add_parser("passive-warmup-tick", help="Run one real-world passive warmup tick (log_settings + feed + app_log)")
    p_pw.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing proxy URL")
    p_pw.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    p_pw.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")

    p_apis = sub.add_parser("apis", help="List all 185+ TikTok API endpoints (Androiky + v36.5.4 DEX bytecode)")
    p_apis.add_argument("--category", default=None, help="Filter by category (device/passport/feed/search/interaction/upload/messaging/music/notification/live/shop/creator)")
    p_apis.add_argument("--bytecode-only", action="store_true", help="Only show endpoints verified directly in v36.5.4 classes*.dex")

    p_proxy = sub.add_parser("bind-proxy", help="Bind a 1-to-1 proxy to a registered device and sync SIM/mobile radio DNA")
    p_proxy.add_argument("proxy_url", nargs="?", default=None, help="e.g. http://user:pass@1.2.3.4:8080 or socks5://user-country-vn-carrier-viettel-4g:pass@1.2.3.4:1080")
    p_proxy.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing the proxy URL (preferred over positional proxy_url)")
    p_proxy.add_argument("--network-mode", default=None, choices=("wifi", "4g", "5g", "cellular_4g", "cellular_5g"), help="Override radio interface mode")
    p_proxy.add_argument("--carrier", default=None, help="Explicit mobile carrier name (e.g. Viettel, Vinaphone, Mobifone, Verizon)")
    p_proxy.add_argument("--probe-live", action="store_true", help="Probe live egress IP / ASN / country through proxy")

    p_age = sub.add_parser("age-device", help="Promote a persisted device into a Long-Lived Veteran Device (user_period=1, backdated install, multi-day history)")
    p_age.add_argument("--days", type=int, default=60, help="Device installation age in days (default: 60)")
    p_age.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")

    p_reg = sub.add_parser("register", help="Load or register a device and persist it to DeviceStore")
    p_reg.add_argument("--encrypt", action="store_true", default=True, help="Use native libEncryptor (tt_data=a)")
    p_reg.add_argument("--no-encrypt", dest="encrypt", action="store_false", help="Disable libEncryptor (testing only)")
    p_reg.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    p_reg.add_argument("--fresh", action="store_true", help="Force registering a brand new device")
    p_reg.add_argument("--bootstrap", action="store_true", help="Run 4-step post-registration trust bootstrap")
    p_reg.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing proxy URL")
    p_reg.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")
    p_reg.add_argument("--preset-index", type=int, default=None, help="Optional OEM catalog preset index (0..88)")
    p_reg.add_argument("--model", default=None, help="Optional OEM model name from catalog")

    sub.add_parser("oem-catalog", help="List user-safe OEM device catalog (89 specs)")

    p_reinstall = sub.add_parser("reinstall", help="Simulate pm clear on saved device and re-register IID")
    p_reinstall.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    p_reinstall.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing proxy URL")
    p_reinstall.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")

    p_call = sub.add_parser("call", help="Call any TikTok API endpoint path")
    p_call.add_argument("method", choices=("GET", "POST"))
    p_call.add_argument("path", help="e.g. /service/2/log_settings/ or /aweme/v2/feed/")
    p_call.add_argument("--host", default=None)
    p_call.add_argument("--encrypt", action="store_true")
    p_call.add_argument("--dry-run", action="store_true")
    p_call.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing proxy URL")
    p_call.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    p_call.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")

    p_beat = sub.add_parser("token-beat", help="Validate mobile session heartbeat via /passport/token/beat/v2/ with TicketGuard v3")
    p_beat.add_argument("--dry-run", action="store_true")
    p_beat.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing proxy URL")
    p_beat.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    p_beat.add_argument("--enable-cloud-token", action="store_true", help="Opportunistically enable cloud_token if device passes safe_verify")
    p_beat.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")

    p_cbridge = sub.add_parser("import-browser-cookie", help="Convert browser cookies (Header/JSON/Netscape/32-hex) into a pinned Mobile Device Session in DeviceStore")
    p_cbridge.add_argument("--cookie", default="", help="Raw browser cookie string, JSON array, or 32-hex sessionid")
    p_cbridge.add_argument("--cookie-file", default=None, help="Path to cookie JSON or Netscape cookies.txt file")
    p_cbridge.add_argument("--proxy", default=None, help="Optional proxy URL to bind to the mobile device")
    p_cbridge.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing proxy URL (overrides --proxy)")
    p_cbridge.add_argument("--country", default=None, help="Optional ISO country code (e.g. us, vn, de, gb)")
    p_cbridge.add_argument("--live", action="store_true", help="Execute live /passport/token/beat/v2/ & /passport/account/info/v2/ elevation")
    p_cbridge.add_argument("--register-live", action="store_true", help="Register a brand new DID/IID live via /service/2/device_register/ before elevating")
    p_cbridge.add_argument("--adb-serial", default="", help="Also generate ADB WebView SQLite injection commands for a physical device serial")
    p_cbridge.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    p_cbridge.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")

    sub.add_parser("tenants", help="List all registered multi-tenant X-API-Key bindings in DeviceStore")

    p_funnel = sub.add_parser("funnel", help="Prepare or execute organic engagement funnel (detail -> dwell/AppLog -> comments -> like/comment/collect)")
    p_funnel.add_argument("aweme_id", help="Target video aweme_id")
    p_funnel.add_argument("--watch-sec", type=float, default=6.5)
    p_funnel.add_argument("--comment", default="", help="Optional comment text")
    p_funnel.add_argument("--collect", action="store_true")
    p_funnel.add_argument("--live", action="store_true", help="Execute over live network instead of dry-run bundle preparation")
    p_funnel.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing proxy URL (overrides the persisted device proxy for this run)")
    p_funnel.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    p_funnel.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")

    p_login = sub.add_parser("login-account", help="Login TikTok account via native Mobile Passport API")
    p_login.add_argument(
        "--method",
        default="auto",
        choices=(
            "auto",
            "password",
            "email-otp",
            "sms-otp",
            "voice-otp",
            "cloud-token",
            "device-one-login",
            "qr",
            "passport-ticket",
            "verify-ticket",
            "switch",
            "oauth",
            "oidc",
            "passkey",
        ),
        help="Native Passport login method (default: auto)",
    )
    p_login.add_argument(
        "--qr-action",
        default="get",
        choices=("get", "poll"),
        help="QR login sub-action when --method qr (get: fetch QR image/token, poll: check scan/confirm status across clusters)",
    )
    p_login.add_argument(
        "--passkey-action",
        default="",
        choices=("", "begin", "finish", "auto"),
        help="Passkey sub-action when --method passkey (begin: fetch FIDO2 options, finish: submit assertion, auto: sign with saved Passkey)",
    )
    p_login.add_argument("--otp-code-file", default=None, help="DACL ephemeral file containing caller-supplied OTP or TOTP code")
    p_login.add_argument("--ticket-file", default=None, help="DACL ephemeral JSON file for ticket/token/oauth/oidc/passkey payloads")
    p_login.add_argument("--enable-cloud-token", action="store_true", help="Enable cloud_token one-click login after successful native auth")
    p_login.add_argument("--credential", default="", help="Account line: 'user|pass|2fa_secret' or 'user|pass|hotmail_email|mail_pass|refresh_token|client_id'")
    p_login.add_argument("--credential-file", default=None, help="Path to text file containing credential line(s)")
    p_login.add_argument("--hotmail-file", default=None, help="Optional file mapping 'hotmail_email|mail_pass|refresh_token|client_id' for 3-field user|pass|hotmail lines")
    p_login.add_argument("--proxy", default=None, help="Optional proxy URL to bind to the device")
    p_login.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing proxy URL (overrides --proxy)")
    p_login.add_argument("--bdturing-ticket", default="", help="Optional pre-solved x-vc-bdturing-verify-ticket")
    p_login.add_argument("--bdturing-ticket-file", default=None, help="Path to DACL ephemeral file containing pre-solved bdturing ticket (overrides --bdturing-ticket)")
    p_login.add_argument("--direct-email-otp", action="store_true", help="Skip password login and go straight to email OTP code_login (type=13)")
    p_login.add_argument("--reset-password", action="store_true", help="Use email OTP check_code + reset_by_email_ticket flow")
    p_login.add_argument("--otp-timeout", type=float, default=45.0, help="Hotmail OTP polling timeout in seconds (default: 45)")
    p_login.add_argument("--web-tls", action="store_true", help="Execute lightweight Pure TLS Web Passport login (aid=1459) and elevate to Mobile")
    p_login.add_argument("--age-days", type=int, default=45, help="Backdate a fresh device to an N-day veteran before login (0 disables aging; default: 45)")
    p_login.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    p_login.add_argument("--live", action="store_true", help="Execute live Passport login & Hotmail OTP polling instead of dry-run plan inspection")
    p_login.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")

    p_upload = sub.add_parser("upload-video", help="Execute or dry-run the 5-Stage TikTok Video Upload & Feed Publication pipeline")
    p_upload.add_argument("--video", default="", help="Path to local .mp4 video file (optional in dry-run or binary probe)")
    p_upload.add_argument("--caption", default="Original 1080p60 video #tiktok #fyp", help="Video caption text")
    p_upload.add_argument("--tags", default="", help="Comma-separated hashtags (e.g. fyp,viral)")
    p_upload.add_argument("--privacy", type=int, default=0, choices=(0, 1, 2), help="0=PUBLIC, 1=PRIVATE, 2=FRIENDS")
    p_upload.add_argument("--schedule-time", type=int, default=0, help="Unix timestamp for scheduled post (0=immediate)")
    p_upload.add_argument("--no-sanitize", action="store_true", help="Disable Zero-Trace FFmpeg container remuxing")
    p_upload.add_argument("--reencode-audio", action="store_true", help="Apply +0.3%% audio pitch/tempo micro-shift via FFmpeg")
    p_upload.add_argument("--unique-dna", action="store_true", help="Apply Level-2 Unique DNA video+audio re-encoding")
    p_upload.add_argument("--allow-comment", dest="allow_comment", action="store_true", default=True, help="Allow comments (default)")
    p_upload.add_argument("--no-comment", dest="allow_comment", action="store_false", help="Disable comments")
    p_upload.add_argument("--allow-duet", dest="allow_duet", action="store_true", default=True, help="Allow duet (default)")
    p_upload.add_argument("--no-duet", dest="allow_duet", action="store_false", help="Disable duet")
    p_upload.add_argument("--allow-stitch", dest="allow_stitch", action="store_true", default=True, help="Allow stitch (default)")
    p_upload.add_argument("--no-stitch", dest="allow_stitch", action="store_false", help="Disable stitch")
    p_upload.add_argument("--cover-tsp", type=float, default=0.0, help="Cover frame timestamp in seconds")
    p_upload.add_argument("--aigc-label", type=int, default=0, help="AIGC disclosure label type (0=none)")
    p_upload.add_argument("--studio-web", action="store_true", help="Publish via TikTok Studio Web /tiktok/web/project/post/v1/")
    p_upload.add_argument("--binary-only", action="store_true", help="Execute Stages 1-4 (STS2 -> ApplyUploadInner -> TOS -> CommitUploadInner) without feed publish")
    p_upload.add_argument("--no-poster", action="store_true", help="Skip best-effort JPEG poster upload to VOD image bucket")
    p_upload.add_argument("--cookie-file", default=None, help="Path to DACL ephemeral file with raw cookies for single-process session elevation before upload")
    p_upload.add_argument("--country", default=None, help="Optional country ISO hint when elevating cookies via --cookie-file")
    p_upload.add_argument("--slice-size", type=int, default=0, help="TOS slice size in bytes (0 = adaptive >= 2 MiB)")
    p_upload.add_argument("--proxy", default=None, help="Optional proxy URL")
    p_upload.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing proxy URL")
    p_upload.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    p_upload.add_argument("--live", action="store_true", help="Execute over live TikTok VOD/TOS servers instead of dry-run")
    p_upload.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")

    p_prof = sub.add_parser("update-profile", help="Update mobile account nickname, bio, and avatar via /aweme/v1/upload/image/ + /aweme/v1/commit/user/")
    p_prof.add_argument("--nickname", default=None, help="New display nickname")
    p_prof.add_argument("--bio", default=None, help="New profile signature/bio")
    p_prof.add_argument("--avatar", default=None, help="Path to local avatar image file")
    p_prof.add_argument("--user-id", default=None, help="Numeric TikTok user_id (uid)")
    p_prof.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing proxy URL")
    p_prof.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    p_prof.add_argument("--live", action="store_true", help="Execute over live TikTok mobile API instead of dry-run")
    p_prof.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")

    p_totp = sub.add_parser("generate-totp", help="Compute an RFC 6238 6-digit TOTP code from a Base32 2FA secret")
    p_totp.add_argument("--secret", default=None, help="Base32 TOTP 2FA secret (prefer --secret-file)")
    p_totp.add_argument("--secret-file", default=None, help="Path to DACL ephemeral file containing the Base32 TOTP 2FA secret")
    p_totp.add_argument("--period", type=int, default=30, help="TOTP time step in seconds")

    p_hotmail = sub.add_parser("fetch-hotmail-otp", help="Read the latest TikTok 6-digit OTP from a Hotmail/Outlook inbox")
    p_hotmail.add_argument("--email", default="", help="Hotmail/Outlook email address")
    p_hotmail.add_argument("--password", default=None, help="Mailbox password (prefer --password-file)")
    p_hotmail.add_argument("--password-file", default=None, help="Path to DACL ephemeral file containing the mailbox password")
    p_hotmail.add_argument("--refresh-token-file", default=None, help="Path to DACL ephemeral file containing the OAuth2 refresh token")
    p_hotmail.add_argument("--client-id", default="", help="OAuth2 application client id")
    p_hotmail.add_argument("--proxy", default=None, help="Optional proxy URL (prefer --proxy-file)")
    p_hotmail.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing the account proxy URL")
    p_hotmail.add_argument("--timeout", type=float, default=20.0, help="Seconds to wait for a fresh OTP email")
    p_hotmail.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")

    p_sec = sub.add_parser("account-security", help="Inspect or enable 2FA TOTP, FIDO2 Passkey, and linked social accounts")
    p_sec.add_argument("--action", default="status", choices=("status", "enable-totp", "enable-passkey"), help="Security operation")
    p_sec.add_argument("--credential-file", default=None, help="Path to DACL ephemeral JSON file containing account credentials")
    p_sec.add_argument("--proxy-file", default=None, help="Path to DACL ephemeral file containing proxy URL")
    p_sec.add_argument("--seed", default=None, help="Per-account opaque seed for a deterministic hardware identity")
    p_sec.add_argument("--dry-run", action="store_true", help="Inspect offline plan without live network calls")
    p_sec.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")

    register_legacy_cli_subparsers(sub)
    return parser


class _WorkerTeeStderr:
    def __init__(self, primary: Any, capture: Any) -> None:
        self._primary = primary
        self._capture = capture
        self._primary_broken = False

    def write(self, s: str) -> int:
        self._capture.write(s)
        if not self._primary_broken:
            try:
                self._primary.write(s)
                if "\n" in s:
                    self._primary.flush()
            except OSError:
                self._primary_broken = True
        return len(s)

    def flush(self) -> None:
        if not self._primary_broken:
            try:
                self._primary.flush()
            except OSError:
                self._primary_broken = True

    def reconfigure(self, *_args: object, **_kwargs: object) -> None:
        return None

    def isatty(self) -> bool:
        return False

    def __getattr__(self, name: str) -> object:
        return getattr(self._primary, name)


def _emit_upload_progress_line(
    percent: float,
    stage: str,
    message: str = "",
    stream: Any = None,
) -> None:
    target = sys.stderr if stream is None else stream
    clean_stage = str(stage or "upload_video").strip() or "upload_video"
    if clean_stage == "publish_to_feed" and float(percent) >= 100.0:
        clamped = 100
    else:
        clamped = max(1, min(99, int(round(float(percent)))))
    clean_msg = str(message or "").replace("\r", " ").replace("\n", " ").strip()
    try:
        target.write(f"[{clamped}%] {clean_stage}: {clean_msg}\n")
        target.flush()
    except OSError:
        pass


def _make_upload_progress_reporter(stream: Any = None) -> Any:
    last_key: tuple[str, int] | None = None

    def _report(progress: Any) -> None:
        nonlocal last_key
        stage_name = str(getattr(progress, "stage_name", "upload_video") or "upload_video").strip()
        raw_pct = float(getattr(progress, "percent_complete", 1.0) or 1.0)
        int_pct = 100 if (stage_name == "publish_to_feed" and raw_pct >= 100.0) else max(1, min(99, int(round(raw_pct))))
        key = (stage_name, int_pct)
        if key == last_key:
            return
        last_key = key
        msg = str(getattr(progress, "message", "") or "")
        _emit_upload_progress_line(float(int_pct), stage_name, msg, stream=stream)

    return _report


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _run_worker_daemon(parser: argparse.ArgumentParser) -> int:
    import contextlib
    import io
    import os

    _ensure_utf8_stdio()
    real_stdout = sys.stdout
    real_stderr = sys.stderr
    real_stdout.write(json.dumps({"ready": True}) + "\n")
    real_stdout.flush()

    while True:
        raw_line = sys.stdin.readline()
        if not raw_line:
            break
        line = raw_line.strip()
        if not line:
            continue
        cap_out = io.StringIO()
        cap_err = io.StringIO()
        exit_code = 1
        saved_env: dict[str, str | None] = {}
        parsed = None
        str_args: list[str] = []
        try:
            req = json.loads(line)
            job_args = req.get("args") if isinstance(req, dict) else None
            if not isinstance(job_args, list):
                raise ValueError("worker-daemon expected JSON object with 'args' list")
            job_env = req.get("env") if isinstance(req, dict) else None
            if isinstance(job_env, dict):
                for ek, ev in job_env.items():
                    if isinstance(ek, str) and ev is not None:
                        saved_env[ek] = os.environ.get(ek)
                        os.environ[ek] = str(ev)
            str_args = [str(a) for a in job_args]
            tee_err = _WorkerTeeStderr(real_stderr, cap_err)
            with contextlib.redirect_stdout(cap_out), contextlib.redirect_stderr(tee_err):
                parsed = parser.parse_args(str_args)
                if parsed.cmd == "worker-daemon":
                    raise ValueError("nested worker-daemon call rejected")
                exit_code = int(_dispatch_cli_args(parsed))
        except SystemExit as exc:
            code = exc.code
            is_int_code = isinstance(code, int) and not isinstance(code, bool)
            exit_code = code if is_int_code else (0 if code is None else 1)
            if code is not None and not is_int_code:
                cap_err.write(str(code) + "\n")
        except Exception as exc:
            proxy_active = bool(
                getattr(parsed, "proxy_file", None)
                or getattr(parsed, "proxy", None)
                or "--proxy-file" in str_args
                or "--proxy" in str_args
            )
            _ec, formatted = format_transport_error_detail(exc, proxy_active=proxy_active)
            err_text = formatted if _ec != 0 else f"{type(exc).__name__}: {formatted}"
            cap_err.write(f"{type(exc).__name__}: {formatted}\n")
            if not cap_out.getvalue().strip():
                cap_out.write(
                    json.dumps(
                        {
                            "success": False,
                            "is_ambiguous": False,
                            "error_code": _ec or -99,
                            "message": formatted,
                            "error_message": err_text,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            exit_code = 1
        finally:
            for ek, prev_v in saved_env.items():
                if prev_v is None:
                    os.environ.pop(ek, None)
                else:
                    os.environ[ek] = prev_v
        if exit_code != 0 and not cap_out.getvalue().strip():
            err_raw = cap_err.getvalue().strip() or f"CLI exited with code {exit_code}"
            _ec, formatted = format_transport_error_detail(err_raw)
            cap_out.write(
                json.dumps(
                    {
                        "success": False,
                        "is_ambiguous": False,
                        "error_code": _ec or -99,
                        "message": formatted,
                        "error_message": formatted,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
        resp = {
            "exit_code": exit_code,
            "stdout": cap_out.getvalue(),
            "stderr": cap_err.getvalue(),
        }
        real_stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        real_stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = _build_cli_parser()
    args = parser.parse_args(argv)
    if args.cmd == "worker-daemon":
        return _run_worker_daemon(parser)
    try:
        return _dispatch_cli_args(args)
    except Exception as exc:
        _ec, formatted = format_transport_error_detail(
            exc,
            proxy_active=bool(getattr(args, "proxy_file", None) or getattr(args, "proxy", None)),
        )
        print(
            json.dumps(
                {
                    "success": False,
                    "is_ambiguous": False,
                    "error_code": _ec or -99,
                    "message": formatted,
                    "error_message": f"{args.cmd} failed: {formatted}",
                },
                ensure_ascii=False,
            )
        )
        return 1


def run_cli_entrypoint(argv: list[str] | None = None) -> int:
    try:
        return main(argv)
    except SystemExit as exc:
        code = exc.code
        is_int_code = isinstance(code, int) and not isinstance(code, bool)
        exit_code = code if is_int_code else (0 if code is None else 1)
        if exit_code == 0:
            return 0
        err_msg = str(code) if code and not is_int_code else f"CLI exited with code {exit_code}"
        print(
            json.dumps(
                {
                    "success": False,
                    "is_ambiguous": False,
                    "error_message": err_msg,
                },
                ensure_ascii=False,
            )
        )
        return exit_code


def _redact_trust_payload(raw: dict[str, Any]) -> dict[str, Any]:
    out = dict(raw)
    if out.get("proxy"):
        out["proxy"] = re.sub(r"://[^/@]+@", "://***:***@", str(out["proxy"]))
    keys = out.get("collected_security_keys")
    if isinstance(keys, dict):
        masked_keys = dict(keys)
        for secret_k in (
            "device_token",
            "x_tt_token",
            "cmpl_token",
            "ssid",
            "passport_csrf_token",
            "bdturing_verify_ticket",
        ):
            val = masked_keys.get(secret_k)
            if isinstance(val, str) and val:
                masked_keys[secret_k] = f"{val[:4]}***" if len(val) > 8 else "***"
        out["collected_security_keys"] = masked_keys
    return out


def _redact_request_headers(headers: dict[str, Any]) -> dict[str, Any]:
    masked: dict[str, Any] = {}
    for hk, hv in headers.items():
        low = str(hk).lower()
        if low in (
            "cookie",
            "x-tt-token",
            "authorization",
            "x-tt-passport-csrf-token",
            "x-vc-bdturing-verify-ticket",
            "ts_sign",
            "tt-ticket-guard-server-data",
            "tt-ticket-guard-client-data",
            "tt-device-guard-client-data",
        ):
            masked[hk] = "***"
        else:
            masked[hk] = hv
    return masked


def _require_proxy_if_enforced(proxy_url: str | None, args: argparse.Namespace) -> str | None:
    clean = (proxy_url or "").strip() or None
    enforce = bool(getattr(args, "require_proxy", False)) or os.environ.get("TIKTOK_REQUIRE_PROXY", "").strip() == "1"
    if enforce and not clean:
        raise SystemExit(
            f"Proxy required for '{getattr(args, 'cmd', 'command')}' (--proxy-file/--proxy) when --require-proxy or TIKTOK_REQUIRE_PROXY=1 is set"
        )
    return clean


def _dispatch_cli_args(args: argparse.Namespace) -> int:
    if args.cmd == "generate-totp":
        secret = resolve_secret_cli_arg(args.secret, args.secret_file)
        if not secret:
            raise SystemExit("Provide --secret or --secret-file")
        period = max(1, int(args.period))
        code = generate_totp_code(secret, period_sec=period)
        remaining = period - int(time.time()) % period
        print(json.dumps({"code": code, "period_remaining_sec": remaining}, ensure_ascii=False))
        return 0
    if args.cmd == "fetch-hotmail-otp":
        email = (args.email or "").strip()
        password = resolve_secret_cli_arg(args.password, args.password_file) or ""
        refresh_token = resolve_secret_cli_arg(None, args.refresh_token_file) or ""
        proxy_url = _require_proxy_if_enforced(resolve_secret_cli_arg(args.proxy, args.proxy_file), args)
        client_id = (args.client_id or "").strip()
        if not email:
            raise SystemExit("Provide --email")
        cred = ParsedLoginCredential(
            login_mode=DualCredentialMode.HOTMAIL_OTP,
            username=email,
            password="",
            hotmail_email=email,
            hotmail_password=password,
            hotmail_refresh_token=refresh_token,
            hotmail_client_id=client_id,
        )
        result = HotmailOtpAutoFetcher(proxy_url=proxy_url).poll_tiktok_otp(
            cred,
            timeout_sec=max(1.0, float(args.timeout)),
        )
        print(json.dumps({"email": email, "code": result.otp_code, "found": result.success}, ensure_ascii=False))
        return 0
    if args.cmd in LEGACY_CLI_COMMANDS:
        return dispatch_legacy_cli_command(args)
    if args.cmd == "health":
        sdk = TikTokSDK()
        print(json.dumps(sdk.health(auto_start=True), indent=2))
        return 0
    if args.cmd == "doctor":
        sdk = TikTokSDK.from_store(region=args.region, db_path=args.db, device_id=args.device_id, auto_register=False, seed=getattr(args, "seed", None))
        print(json.dumps(sdk.doctor().to_dict(), indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "devices":
        store = DeviceStore(args.db)
        rows = [
            {
                "device_id": d.registration.device_id,
                "install_id": d.registration.install_id,
                "openudid": d.profile.openudid,
                "model": d.profile.device_model,
                "region": d.profile.region,
                "status": d.status,
                "use_count": d.use_count,
                "trust_score": d.trust_score,
                "warmup_stage": d.warmup_stage,
                "proxy": re.sub(r"://[^/@]+@", "://***:***@", d.proxy) if d.proxy else "",
                "risk_flags": d.risk_flags,
            }
            for d in store.list_devices()
        ]
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "trust":
        sdk = TikTokSDK.from_store(region=args.region, db_path=args.db, device_id=args.device_id, auto_register=False, seed=getattr(args, "seed", None))
        print(json.dumps(_redact_trust_payload(sdk.trust_status()), indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "hardware-dna":
        sdk = TikTokSDK.from_store(region=args.region, db_path=args.db, device_id=args.device_id, auto_register=False, seed=getattr(args, "seed", None))
        print(json.dumps(sdk.hardware_dna_matrix(), indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "oem-catalog":
        from .oem_catalog import pick_retail_sku

        brand_map = {
            "samsung": "Samsung",
            "google": "Google",
            "motorola": "Motorola",
        }
        region_map = {
            "Samsung": ["US", "EU", "SEA", "LATAM"],
            "Google": ["US", "EU"],
            "Motorola": ["US", "LATAM"],
            "OnePlus": ["US", "EU", "SEA"],
            "Nothing": ["EU", "US", "SEA"],
            "Xiaomi": ["SEA", "EU", "LATAM"],
            "Redmi": ["SEA", "LATAM", "EU"],
            "POCO": ["SEA", "LATAM", "EU"],
            "OPPO": ["SEA", "EU"],
            "realme": ["SEA", "LATAM"],
        }
        devices = []
        for idx, spec in enumerate(get_authentic_oem_pool()):
            norm_brand = brand_map.get(spec.brand.lower(), spec.brand)
            ram_kb, storage_b = pick_retail_sku(spec)
            devices.append(
                {
                    "preset_index": idx,
                    "brand": norm_brand,
                    "model": spec.model,
                    "os_version": spec.os_version,
                    "ram_gb": int(round(ram_kb / 1_000_000)),
                    "storage_gb": int(storage_b // 1_000_000_000),
                    "recommended_regions": region_map.get(norm_brand, ["US", "EU", "SEA"]),
                }
            )
        print(json.dumps({"success": True, "count": len(devices), "devices": devices}, ensure_ascii=False))
        return 0
    if args.cmd == "audit-hardware":
        sdk = TikTokSDK.from_store(region=args.region, db_path=args.db, device_id=args.device_id, auto_register=False, seed=getattr(args, "seed", None))
        payload = sdk.audit_hardware().to_dict()
        payload["oem_catalog_count"] = len(load_oem_catalog_specs(AuthenticOemSpec))
        payload["oem_pool_total"] = len(get_authentic_oem_pool())
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "audit-sensors":
        sdk = TikTokSDK.from_store(region=args.region, db_path=args.db, device_id=args.device_id, auto_register=False, seed=getattr(args, "seed", None))
        print(json.dumps(sdk.audit_sensors().to_dict(), indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "audit-network":
        sdk = TikTokSDK.from_store(region=args.region, db_path=args.db, device_id=args.device_id, auto_register=False, seed=getattr(args, "seed", None))
        print(json.dumps(sdk.audit_network().to_dict(), indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "audit-unidbg":
        sdk = TikTokSDK.from_store(region=args.region, db_path=args.db, device_id=args.device_id, auto_register=False, seed=getattr(args, "seed", None))
        print(json.dumps(sdk.audit_unidbg_sandbox().to_dict(), indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "audit-all":
        sdk = TikTokSDK.from_store(region=args.region, db_path=args.db, device_id=args.device_id, auto_register=False, seed=getattr(args, "seed", None))
        print(json.dumps(sdk.audit_all(), indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "bootstrap":
        boot_proxy = _require_proxy_if_enforced(resolve_secret_cli_arg(None, getattr(args, "proxy_file", None)), args)
        sdk = TikTokSDK.from_store(
            region=args.region,
            db_path=args.db,
            device_id=args.device_id,
            auto_register=True,
            encrypt_register=True,
            proxy=boot_proxy,
            seed=getattr(args, "seed", None),
        )
        print(json.dumps(sdk.bootstrap_initial_trust(), indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "passive-warmup-tick":
        tick_proxy = _require_proxy_if_enforced(resolve_secret_cli_arg(None, getattr(args, "proxy_file", None)), args)
        sdk = TikTokSDK.from_store(
            region=args.region,
            db_path=args.db,
            device_id=args.device_id,
            auto_register=False,
            proxy=tick_proxy,
            seed=getattr(args, "seed", None),
        )
        res_pw = sdk.run_passive_warmup_tick()
        print(json.dumps(res_pw, indent=2, ensure_ascii=False))
        return 0 if res_pw.get("success") else 1
    if args.cmd == "apis":
        specs = list_api_catalog(category=args.category, bytecode_only=args.bytecode_only)
        out = [
            {
                "name": s.name,
                "category": s.category,
                "method": s.method,
                "path": s.path,
                "host_type": s.host_type,
                "requires_auth": s.requires_auth,
                "ticket_guard": s.requires_ticket_guard,
                "warmup_stage": s.warmup_stage,
                "bytecode_verified": s.bytecode_verified,
                "dex_sources": list(s.dex_sources),
                "description": s.description,
            }
            for s in specs
        ]
        bc_count = sum(1 for s in specs if s.bytecode_verified)
        print(json.dumps({"total": len(out), "bytecode_verified_count": bc_count, "endpoints": out}, indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "bind-proxy":
        proxy_url_resolved = resolve_secret_cli_arg(args.proxy_url, args.proxy_file)
        if not proxy_url_resolved:
            raise SystemExit("bind-proxy requires a proxy URL: pass it as the positional argument or via --proxy-file")
        store = DeviceStore(args.db)
        pm = ProxyBinding(store)
        target_did = args.device_id
        if not target_did:
            latest = store.get_latest(region=args.region) or store.get_latest()
            if not latest:
                raise SystemExit("No persisted device found; specify --device-id or register first.")
            target_did = latest.registration.device_id
        rec = pm.bind(
            target_did,
            proxy_url_resolved,
            allow_shared=True,
            network_mode=args.network_mode,
            carrier_hint=args.carrier,
            probe_live=args.probe_live,
        )
        updated_dev = store.get(target_did)
        rec_dict = asdict(rec)
        if isinstance(rec_dict.get("proxy_url"), str) and rec_dict["proxy_url"]:
            rec_dict["proxy_url"] = re.sub(r"://[^/@]+@", "://***:***@", rec_dict["proxy_url"])
        print(
            json.dumps(
                {
                    "proxy_record": rec_dict,
                    "synced_sim_radio": {
                        "device_id": target_did,
                        "region": updated_dev.profile.region if updated_dev else rec.region,
                        "carrier": updated_dev.profile.carrier if updated_dev else rec.carrier,
                        "mcc_mnc": updated_dev.profile.mcc_mnc if updated_dev else rec.mcc_mnc,
                        "sim_serial_iccid": updated_dev.profile.sim_serial_iccid if updated_dev else "",
                        "access": updated_dev.profile.access if updated_dev else "wifi",
                        "ac2": updated_dev.profile.ac2 if updated_dev else "wifi5g",
                        "hardware_dna_hash": updated_dev.profile.hardware_dna_hash if updated_dev else "",
                        "sim_dna_hash": updated_dev.profile.sim_dna_hash if updated_dev else "",
                    },
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if args.cmd == "age-device":
        sdk = TikTokSDK.from_store(region=args.region, db_path=args.db, device_id=args.device_id, auto_register=False, seed=getattr(args, "seed", None))
        veteran = sdk.mature_to_veteran_device(age_days=args.days)
        print(
            json.dumps(
                {
                    "device_id": veteran.registration.device_id,
                    "region": veteran.profile.region,
                    "device_age_days": veteran.profile.device_age_days,
                    "user_period": veteran.profile.user_period,
                    "apk_first_install_time": veteran.profile.apk_first_install_time,
                    "apk_last_update_time": veteran.profile.effective_apk_last_update_time,
                    "launch_times": veteran.launch_times,
                    "cumulative_active_days": veteran.cumulative_active_days,
                    "total_watch_time_sec": veteran.total_watch_time_sec,
                    "total_video_play_count": veteran.total_video_play_count,
                    "trust_score": veteran.trust_score,
                    "warmup_stage": veteran.warmup_stage,
                    "hardware_dna_hash": veteran.hardware_dna_hash,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if args.cmd == "register":
        reg_proxy = _require_proxy_if_enforced(resolve_secret_cli_arg(None, getattr(args, "proxy_file", None)), args)
        template_index = getattr(args, "preset_index", None)
        if template_index is None and getattr(args, "model", None):
            target_model = args.model.strip().lower()
            for idx, spec in enumerate(get_authentic_oem_pool()):
                if spec.model.lower() == target_model:
                    template_index = idx
                    break
        bootstrap_ok = True
        bootstrap_error = ""
        if args.fresh:
            probe_fresh_proxy = bool(
                reg_proxy
                and not MobileCarrierProxySynchronizer.proxy_url_has_explicit_region_or_carrier_hint(reg_proxy)
            )
            sdk = TikTokSDK(
                profile=generate_realistic_device(
                    region=args.region,
                    template_index=template_index,
                    proxy_url=reg_proxy,
                    seed=getattr(args, "seed", None),
                    probe_live=probe_fresh_proxy,
                ),
                store=DeviceStore(args.db),
                proxy=reg_proxy,
            )
            res = sdk.register(
                activate=True,
                encrypt_body=args.encrypt,
                persist=True,
                bootstrap_trust=False,
            )
        else:
            sdk = TikTokSDK.from_store(
                region=args.region,
                db_path=args.db,
                device_id=args.device_id,
                encrypt_register=args.encrypt,
                proxy=reg_proxy,
                seed=getattr(args, "seed", None),
            )
            res = sdk.registration
        if args.bootstrap:
            try:
                boot_summary = sdk.bootstrap_initial_trust()
                degraded = boot_summary.get("degraded_steps") if isinstance(boot_summary, dict) else None
                if isinstance(degraded, list) and degraded:
                    bootstrap_error = (
                        "Máy chủ TikTok phản hồi gói cấu hình hoặc bảng tin quá chậm qua proxy — đã hoàn tất các bước tin cậy còn lại"
                        if reg_proxy
                        else "Máy chủ TikTok phản hồi gói cấu hình hoặc bảng tin quá chậm — đã hoàn tất các bước tin cậy còn lại"
                    )
            except Exception as boot_exc:
                bootstrap_ok = False
                bootstrap_error = redact_lease_tokens(
                    format_transport_error_detail(boot_exc, proxy_active=bool(reg_proxy))[1]
                )
        profile_payload = asdict(sdk.profile)
        profile_payload["hardware_dna_hash"] = sdk.profile.hardware_dna_hash
        print(
            json.dumps(
                {
                    "device_id": sdk.device_id or (res.device_id if res else ""),
                    "install_id": sdk.install_id or (res.install_id if res else ""),
                    "proxy_geo_verified": bool(
                        reg_proxy
                        and MobileCarrierProxySynchronizer.is_proxy_geo_verified(reg_proxy, require_live=True)
                    ),
                    "bootstrap_ok": bootstrap_ok,
                    "bootstrap_error": bootstrap_error,
                    "collected_keys": sdk.collected_keys_snapshot(),
                    "profile": profile_payload,
                    "registration": asdict(res) if res else None,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if args.cmd == "reinstall":
        reinstall_proxy = _require_proxy_if_enforced(resolve_secret_cli_arg(None, getattr(args, "proxy_file", None)), args)
        sdk = TikTokSDK.from_store(
            region=args.region,
            db_path=args.db,
            device_id=args.device_id,
            proxy=reinstall_proxy,
            seed=getattr(args, "seed", None),
        )
        res = sdk.reinstall_clear()
        print(json.dumps({"device_id": res.device_id, "install_id": res.install_id, "openudid": res.openudid, "cdid": sdk.profile.cdid}, indent=2))
        return 0
    if args.cmd == "account-security":
        from .security_2fa_passkey import run_account_security_action

        raw_sec_proxy = resolve_secret_cli_arg(None, getattr(args, "proxy_file", None))
        sec_proxy = _require_proxy_if_enforced(raw_sec_proxy, args) if not args.dry_run else raw_sec_proxy
        sdk = TikTokSDK.from_store(
            region=args.region,
            db_path=args.db,
            device_id=args.device_id,
            auto_register=False,
            proxy=sec_proxy,
            seed=getattr(args, "seed", None),
        )
        if args.dry_run:
            print(
                json.dumps(
                    {
                        "success": True,
                        "dry_run": True,
                        "action": args.action,
                        "enabled_ways": [],
                        "available_ways": [],
                        "has_passkey_on_server": False,
                        "linked_socials": [],
                        "error_message": "",
                    },
                    ensure_ascii=False,
                )
            )
            return 0
        cred_json_raw = resolve_secret_cli_arg(None, getattr(args, "credential_file", None)) or "{}"
        try:
            cred_dict = json.loads(cred_json_raw)
        except Exception:
            cred_dict = None
        if not isinstance(cred_dict, dict):
            bad_out = {
                "success": False,
                "action": args.action,
                "enabled_ways": [],
                "available_ways": [],
                "has_passkey_on_server": False,
                "linked_socials": [],
                "error_message": "Tệp thông tin xác thực không đúng định dạng JSON",
            }
            print(json.dumps(bad_out, indent=2, ensure_ascii=False))
            return 1
        sec_out = run_account_security_action(
            sdk,
            action=args.action,
            credentials=cred_dict,
            proxy_url=sec_proxy,
        )
        _attach_rotated_mobile_session_fields(sec_out, sdk)
        print(json.dumps(sec_out, indent=2, ensure_ascii=False))
        return 0 if sec_out.get("success") else 1
    if args.cmd == "call":
        raw_call_proxy = resolve_secret_cli_arg(None, args.proxy_file)
        call_proxy = _require_proxy_if_enforced(raw_call_proxy, args) if not args.dry_run else raw_call_proxy
        sdk = TikTokSDK.from_store(
            region=args.region,
            db_path=args.db,
            device_id=args.device_id,
            auto_register=False,
            proxy=call_proxy,
            seed=getattr(args, "seed", None),
        )
        validated_host = validate_tiktok_https_base_url(args.host, allow_loopback=True) if args.host else None
        if args.dry_run:
            req = sdk.prepare_api_request(args.method, args.path, encrypt=args.encrypt, host=validated_host)
            out: dict[str, Any] = {
                "dry_run": True,
                "status_code": 200,
                "ok": True,
            }
            for k, v in req.items():
                if k == "headers" and isinstance(v, dict):
                    out[k] = _redact_request_headers(v)
                elif isinstance(v, bytes):
                    out[k] = v.hex()[:64]
                else:
                    out[k] = v
            print(json.dumps(out, indent=2, ensure_ascii=False))
        else:
            resp = sdk.call(args.method, args.path, encrypt=args.encrypt, host=validated_host)
            call_out: dict[str, Any] = {
                "status_code": resp.status_code,
                "ok": resp.ok,
                "json": resp.json_data or resp.body[:300].decode("utf-8", "replace"),
            }
            is_web_call = _is_web_tiktok_host(validated_host) or _is_web_tiktok_host(resp.url)
            if not is_web_call and _is_successful_mobile_response(resp):
                _attach_rotated_mobile_session_fields(call_out, sdk)
            print(json.dumps(call_out, indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "token-beat":
        raw_beat_proxy = resolve_secret_cli_arg(None, args.proxy_file)
        beat_proxy = _require_proxy_if_enforced(raw_beat_proxy, args) if not args.dry_run else raw_beat_proxy
        sdk = TikTokSDK.from_store(
            region=args.region,
            db_path=args.db,
            device_id=args.device_id,
            auto_register=False,
            proxy=beat_proxy,
            seed=getattr(args, "seed", None),
        )
        with sdk._cookie_lock:
            raw_cookies = {**sdk.client.export_cookies(), **sdk.cookie_jar.export_dict()}
        norm = sdk.normalize_browser_cookies(raw_cookies)
        if args.dry_run:
            prep = sdk.token_beat_manager.prepare_token_beat_v2_request(norm)
            print(
                json.dumps(
                    {
                        "dry_run": True,
                        "status_code": 200,
                        "ok": True,
                        "session_alive": True,
                        "error_code": 0,
                        "message": "dry_run",
                        "user_id": norm.numeric_user_id or norm.uid_tt or "",
                        "x_tt_token_present": bool(sdk._x_tt_token),
                        "method": prep.get("method", "GET"),
                        "url": prep.get("url", ""),
                        "headers": _redact_request_headers(prep.get("headers") or {}),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0
        beat_res = sdk.token_beat_manager.execute_token_beat(norm)
        raw = beat_res.raw_data if isinstance(beat_res.raw_data, dict) else {}
        inner = raw.get("data") if isinstance(raw.get("data"), dict) else {}
        err_code = int(inner.get("error_code") or raw.get("error_code") or raw.get("status_code") or 0)
        msg = str(raw.get("message") or beat_res.error_message or ("success" if beat_res.success else "error"))
        session_alive = bool(beat_res.success and msg.strip().lower() == "success" and err_code == 0)
        is_mobile_beat = session_alive and not _is_web_tiktok_host(beat_res.cluster_used)
        if is_mobile_beat and sdk.store is not None and sdk.device_id:
            with sdk._cookie_lock:
                merged_cookies = {**sdk.client.export_cookies(), **sdk.cookie_jar.export_dict()}
            if beat_res.harvested_cookies:
                merged_cookies.update(beat_res.harvested_cookies)
            clean_cookies = _strip_web_only_cookies(merged_cookies)
            sdk.store.update_security_keys(
                sdk.device_id,
                x_tt_token=beat_res.x_tt_token or None,
                store_idc=beat_res.store_idc or None,
                store_country=beat_res.store_country or None,
                cookies=clean_cookies,
            )
        http_status = int(raw.get("_http_status") or (200 if (beat_res.success or raw) else 0))
        is_captcha = err_code in (1105, 1110, 10006) or "captcha" in msg.lower()
        reversion_verdict = "PASS" if session_alive else "FAIL"
        beat_out: dict[str, Any] = {
            "status_code": http_status,
            "ok": session_alive,
            "dry_run": False,
            "alive": session_alive,
            "session_alive": session_alive,
            "error_code": err_code,
            "cookie_reversion_check": reversion_verdict,
            "message": msg,
            "user_id": beat_res.user_id,
            "x_tt_token_present": bool(beat_res.x_tt_token or sdk._x_tt_token),
            "cluster_used": beat_res.cluster_used,
            "is_captcha_required": is_captcha,
        }
        if is_mobile_beat:
            if (
                getattr(args, "enable_cloud_token", False)
                and not sdk._cloud_token
                and int(time.time()) >= int(getattr(sdk, "_cloud_token_retry_after", 0) or 0)
            ):
                try:
                    ct_st = sdk.native_auth.try_enable_cloud_token_if_safe()
                    beat_out["cloud_token_status"] = str(ct_st.get("status") or "")
                except Exception as ct_exc:
                    beat_out["cloud_token_status"] = "error"
                    logging.getLogger(__name__).warning(
                        "Opportunistic cloud_token enable failed: %s", redact_lease_tokens(str(ct_exc))
                    )
            _attach_rotated_mobile_session_fields(beat_out, sdk)
        print(json.dumps(beat_out, indent=2, ensure_ascii=False))
        return 0 if session_alive else 1
    if args.cmd == "import-browser-cookie":
        raw_cookie = args.cookie
        if args.cookie_file:
            raw_cookie = Path(args.cookie_file).read_text(encoding="utf-8")
        if not raw_cookie:
            raise SystemExit("Provide --cookie or --cookie-file")
        raw_cookie_proxy = resolve_secret_cli_arg(args.proxy, args.proxy_file)
        cookie_proxy = (
            _require_proxy_if_enforced(raw_cookie_proxy, args)
            if (args.live or args.register_live)
            else raw_cookie_proxy
        )
        try:
            eff_country = (args.country or "").strip()
            if not eff_country and cookie_proxy and (args.live or args.register_live):
                if not MobileCarrierProxySynchronizer.proxy_url_has_explicit_region_or_carrier_hint(cookie_proxy):
                    geo_info = MobileCarrierProxySynchronizer.probe_proxy_geo_live(cookie_proxy, timeout=8.0)
                    eff_country = str(geo_info.get("country") or "").strip()
            eff_country = (eff_country or args.region).upper()
            sdk = TikTokSDK.from_store(
                region=eff_country,
                db_path=args.db,
                device_id=args.device_id,
                auto_register=False,
                proxy=cookie_proxy,
                seed=getattr(args, "seed", None),
            )
            if args.live and sdk.device_id and not args.register_live:
                sdk.ensure_session_trust_ready(send_applog=True)
            res = sdk.convert_browser_cookies_to_mobile_session(
                raw_cookie,
                proxy_url=cookie_proxy,
                country_code=eff_country,
                register_device_live=args.register_live,
                execute_network=args.live,
                send_dsign=args.live,
            )
            payload_out = res.to_dict()
            if not str(payload_out.get("error_message") or "").strip():
                payload_out["error_message"] = str(payload_out.get("message") or "")
            if args.adb_serial:
                payload_out["adb_injection"] = sdk.generate_adb_cookie_injection(raw_cookie, serial=args.adb_serial)
            print(json.dumps(payload_out, indent=2, ensure_ascii=False))
            return 0 if res.success else 1
        except Exception as exc:
            err_code, err_text = format_transport_error_detail(exc, proxy_active=bool(cookie_proxy))
            print(
                json.dumps(
                    {
                        "success": False,
                        "account_banned": False,
                        "error_code": err_code or -99,
                        "message": err_text,
                        "error_message": err_text,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 1
    if args.cmd == "tenants":
        store = DeviceStore(args.db)
        rows = []
        for t in store.list_tenants():
            row = dict(t)
            if row.get("proxy"):
                row["proxy"] = re.sub(r"://[^/@]+@", "://***:***@", str(row["proxy"]))
            ak = str(row.get("api_key") or "")
            if len(ak) > 12:
                row["api_key"] = f"{ak[:8]}...{ak[-4:]}"
            rows.append(row)
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "funnel":
        raw_funnel_proxy = resolve_secret_cli_arg(None, getattr(args, "proxy_file", None))
        funnel_proxy = _require_proxy_if_enforced(raw_funnel_proxy, args) if args.live else raw_funnel_proxy
        sdk = TikTokSDK.from_store(
            region=args.region,
            db_path=args.db,
            device_id=args.device_id,
            auto_register=False,
            proxy=funnel_proxy,
            seed=getattr(args, "seed", None),
        )
        f_spec = OrganicFunnelSpec(
            aweme_id=args.aweme_id,
            watch_duration_sec=args.watch_sec,
            like=True,
            comment_text=args.comment,
            collect=args.collect,
        )
        if args.live:
            sdk.ensure_session_trust_ready(send_applog=False)
            rep = sdk.organic_funnel.execute_funnel(f_spec)
            out_funnel = _attach_rotated_mobile_session_fields(rep.to_dict(), sdk)
            print(json.dumps(out_funnel, indent=2, ensure_ascii=False))
            return 0 if rep.success else 1
        bundle = sdk.organic_funnel.prepare_funnel_bundle(f_spec)
        safe_bundle = {
            "kinematic_timeline_ms": bundle["kinematic_timeline_ms"],
            "1_video_detail_url": bundle["1_video_detail_request"]["url"],
            "2_applog_encrypted_bytes": len(bundle["2_kinematic_applog_precondition"]["body"]),
            "3_comment_list_url": bundle["3_comment_list_request"]["url"] if bundle["3_comment_list_request"] else None,
            "4_social_actions": list(bundle["4_social_action_requests"].keys()),
        }
        print(json.dumps(safe_bundle, indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "login-account":
        login_proxy: str | None = None
        try:
            login_method = str(getattr(args, "method", "auto") or "auto").strip().lower()
            cred_line = args.credential.strip()
            if args.credential_file:
                for line in Path(args.credential_file).read_text(encoding="utf-8-sig").splitlines():
                    s = line.strip()
                    if s and not s.startswith("#"):
                        cred_line = s
                        break
            raw_login_proxy = resolve_secret_cli_arg(args.proxy, args.proxy_file)
            login_proxy = (
                _require_proxy_if_enforced(raw_login_proxy, args)
                if (args.live or getattr(args, "require_proxy", False))
                else raw_login_proxy
            )
            login_ticket = resolve_secret_cli_arg(args.bdturing_ticket, args.bdturing_ticket_file) or ""
            ticket_payload: dict[str, Any] = {}
            if getattr(args, "ticket_file", None):
                raw_tp = Path(args.ticket_file).read_text(encoding="utf-8-sig").strip()
                if raw_tp:
                    loaded_tp = json.loads(raw_tp)
                    if isinstance(loaded_tp, dict):
                        ticket_payload = loaded_tp

            cred_optional_methods = {"cloud-token", "device-one-login", "qr", "passport-ticket", "verify-ticket", "switch", "oauth", "oidc", "passkey"}
            if not cred_line and login_method not in cred_optional_methods:
                raise ValueError("Provide --credential or --credential-file")

            parsed_cred = None
            if login_method not in cred_optional_methods and login_method not in ("sms-otp", "voice-otp"):
                parsed_cred = parse_dual_login_credential(
                    cred_line,
                    hotmail_accounts_file=args.hotmail_file,
                    allow_passwordless_otp=bool(args.direct_email_otp or login_method == "email-otp"),
                )

            sdk = TikTokSDK.from_store(
                region=args.region,
                db_path=args.db,
                device_id=args.device_id,
                auto_register=args.live,
                encrypt_register=True,
                proxy=login_proxy,
                seed=getattr(args, "seed", None),
            )
            if login_method == "qr":
                qr_action = str(getattr(args, "qr_action", "get") or "get").strip().lower()
                if not args.live:
                    print(
                        json.dumps(
                            {
                                "success": True,
                                "dry_run": True,
                                "login_mode": "qr",
                                "qr_action": qr_action,
                                "session_origin": "unverified_offline",
                                "device_id": sdk.device_id,
                                "has_cloud_token": bool(sdk._cloud_token),
                                "has_d_ticket": bool(sdk._d_ticket),
                            },
                            indent=2,
                            ensure_ascii=False,
                        )
                    )
                    return 0
                if login_proxy:
                    sdk.align_proxy_and_warn_geo(login_proxy)
                if qr_action == "get":
                    qr_res = sdk.native_auth.execute_get_qrcode()
                    qr_ok = bool(qr_res.get("success"))
                    print(
                        json.dumps(
                            {
                                "success": qr_ok,
                                "login_mode": "qr",
                                "qr_action": "get",
                                "step_completed": str(qr_res.get("step_completed") or ("qr_ready" if qr_ok else "qr_get_failed")),
                                "qr_status": str(qr_res.get("qr_status") or ("new" if qr_ok else "error")),
                                "qrcode_b64": str(qr_res.get("qrcode_b64") or ""),
                                "qr_token": str(qr_res.get("token") or ""),
                                "device_redirect_info": str(qr_res.get("device_redirect_info") or ""),
                                "expire_time": int(qr_res.get("expire_time") or 0),
                                "ttl_sec": int(qr_res.get("ttl_sec") or 0),
                                "device_id": sdk.device_id,
                                "install_id": sdk.install_id,
                                "is_mobile_ready": False,
                                "persisted_in_store": False,
                                "session_origin": "",
                                "challenge": qr_res.get("challenge"),
                                "error_code": int(qr_res.get("error_code") or 0),
                                "error_message": str(qr_res.get("error_message") or ""),
                                "message": str(qr_res.get("error_message") or ""),
                            },
                            indent=2,
                            ensure_ascii=False,
                        )
                    )
                    return 0 if qr_ok else 1
                qr_tok = str(ticket_payload.get("token") or ticket_payload.get("qr_token") or "").strip()
                if not qr_tok:
                    raise ValueError("Missing qr token in --ticket-file")
                dri = str(ticket_payload.get("device_redirect_info") or "").strip()
                poll_res = sdk.native_auth.poll_check_qrconnect_clusters(
                    qr_tok,
                    device_redirect_info=dri,
                    enable_cloud_token=bool(getattr(args, "enable_cloud_token", False)),
                )
                poll_ok = bool(poll_res.get("success"))
                print(
                    json.dumps(
                        {
                            "success": poll_ok,
                            "login_mode": "qr",
                            "qr_action": "poll",
                            "qr_status": str(poll_res.get("qr_status") or "error"),
                            "step_completed": str(poll_res.get("step_completed") or ""),
                            "account_id": str(poll_res.get("account_id") or ""),
                            "username": str(poll_res.get("username") or ""),
                            "sec_user_id": str(poll_res.get("sec_user_id") or ""),
                            "device_id": sdk.device_id,
                            "install_id": sdk.install_id,
                            "session_id": str(poll_res.get("session_id") or ""),
                            "x_tt_token": str(poll_res.get("x_tt_token") or ""),
                            "cloud_token": str(poll_res.get("cloud_token") or ""),
                            "d_ticket": str(poll_res.get("d_ticket") or ""),
                            "oidc_device_secret": str(poll_res.get("oidc_device_secret") or ""),
                            "session_origin": str(poll_res.get("session_origin") or ""),
                            "mobile_cookie_header": str(poll_res.get("mobile_cookie_header") or ""),
                            "store_idc": str(poll_res.get("store_idc") or ""),
                            "store_country": str(poll_res.get("store_country") or ""),
                            "is_mobile_ready": bool(poll_res.get("is_mobile_ready", False)),
                            "persisted_in_store": bool(poll_res.get("persisted_in_store", False)),
                            "account_banned": bool(poll_res.get("account_banned", False)),
                            "challenge": poll_res.get("challenge"),
                            "error_code": int(poll_res.get("error_code") or 0),
                            "error_message": str(poll_res.get("error_message") or ""),
                            "message": str(poll_res.get("error_message") or ""),
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                poll_status = str(poll_res.get("qr_status") or "error")
                return 0 if (poll_ok or poll_status in ("new", "scanned", "loading")) else 1

            if login_method in cred_optional_methods:
                if args.live:
                    if login_proxy:
                        sdk.align_proxy_and_warn_geo(login_proxy)
                    effective_mode = login_method
                    meta_m: dict[str, Any] = {}
                    updated_passkey_out: dict[str, Any] | None = None
                    if login_method == "cloud-token":
                        ct = str(ticket_payload.get("cloud_token") or sdk._cloud_token or "").strip()
                        if not ct:
                            raise ValueError("Missing saved cloud_token for device")
                        res_m, meta_m = sdk.native_auth.execute_cloud_token_login(
                            ct,
                            user_id=str(ticket_payload.get("user_id") or ticket_payload.get("uid") or ""),
                        )
                    elif login_method == "device-one-login":
                        ct_pref = str(ticket_payload.get("cloud_token") or sdk._cloud_token or "").strip()
                        used_cloud_token = False
                        if ct_pref:
                            res_ct, meta_ct = sdk.native_auth.execute_cloud_token_login(
                                ct_pref,
                                user_id=str(ticket_payload.get("user_id") or ticket_payload.get("uid") or ""),
                            )
                            if res_ct.success:
                                res_m, meta_m = res_ct, meta_ct
                                effective_mode = "cloud-token"
                                used_cloud_token = True
                        if not used_cloud_token:
                            dt = str(ticket_payload.get("d_ticket") or sdk._d_ticket or "").strip()
                            suid = str(ticket_payload.get("sec_user_id") or "").strip()
                            if not dt or not suid:
                                raise ValueError("Missing d_ticket or sec_user_id for device-one-login")
                            res_m, meta_m = sdk.native_auth.execute_device_one_login(suid, dt)
                    elif login_method in ("passport-ticket", "verify-ticket"):
                        t_key = "verify_ticket" if login_method == "verify-ticket" else "passport_ticket"
                        t_val = str(ticket_payload.get(t_key) or ticket_payload.get("ticket") or "").strip()
                        if not t_val:
                            raise ValueError(f"Missing {t_key} in --ticket-file")
                        req_m = sdk.native_auth.prepare_ticket_login(t_val, kind=t_key)
                    elif login_method == "switch":
                        req_m = sdk.native_auth.prepare_switch_account_v2(
                            str(ticket_payload.get("to_user_id") or ""),
                            str(ticket_payload.get("target_session_key") or ""),
                            multi_sids=str(ticket_payload.get("multi_sids") or ""),
                        )
                    elif login_method == "oauth":
                        req_m = sdk.native_auth.prepare_oauth_login(
                            str(ticket_payload.get("platform") or ""),
                            access_token=str(ticket_payload.get("access_token") or ""),
                            code=str(ticket_payload.get("code") or ""),
                            openid=str(ticket_payload.get("openid") or ""),
                        )
                    elif login_method == "oidc":
                        req_m = sdk.native_auth.prepare_oidc_login(
                            str(ticket_payload.get("user_id") or ""),
                            str(ticket_payload.get("id_token") or ""),
                            str(ticket_payload.get("device_secret") or sdk._oidc_device_secret or ""),
                        )
                    elif login_method == "passkey":
                        from .security_2fa_passkey import build_webauthn_login_assertion

                        pk_action = str(getattr(args, "passkey_action", "") or "").strip().lower()
                        assertion_raw = ticket_payload.get("assertion")
                        saved_pk = ticket_payload.get("passkey_credential")
                        if not pk_action:
                            if isinstance(saved_pk, dict) and saved_pk.get("private_key_hex"):
                                pk_action = "auto"
                            else:
                                pk_action = "finish" if assertion_raw is not None else "begin"
                        if pk_action == "auto":
                            if not isinstance(saved_pk, dict) or not saved_pk.get("private_key_hex"):
                                raise ValueError("Missing saved 'passkey_credential' in --ticket-file for auto passkey login")
                            begin_resp = sdk.client.execute(sdk.native_auth.prepare_fido2_begin_login())
                            begin_parsed = sdk.passport_suite._parse_auth_resp(begin_resp, "passkey_begin_login")
                            if not begin_parsed.success:
                                res_m = begin_parsed
                                is_passkey_begin = False
                                req_m = None
                            else:
                                raw_b = begin_parsed.raw_response if isinstance(begin_parsed.raw_response, dict) else {}
                                inner_b = raw_b.get("data") if isinstance(raw_b.get("data"), dict) else {}
                                wa_ticket = str(inner_b.get("webauthn_ticket") or "").strip()
                                updated_pk, auto_assertion = build_webauthn_login_assertion(inner_b, saved_pk)
                                updated_passkey_out = updated_pk
                                req_m = sdk.native_auth.prepare_fido2_finish_login(
                                    auto_assertion,
                                    webauthn_ticket=wa_ticket,
                                )
                                is_passkey_begin = False
                        elif pk_action == "finish":
                            if not isinstance(assertion_raw, dict) or not assertion_raw:
                                raise ValueError("Missing non-empty 'assertion' object in --ticket-file for passkey finish")
                            has_fido_field = any(
                                k in assertion_raw
                                for k in ("id", "rawId", "response", "credential_id", "assertion", "credential_assertion_data")
                            )
                            if not has_fido_field:
                                raise ValueError("Invalid passkey assertion payload: missing WebAuthn assertion fields")
                            explicit_wa_tkt = str(ticket_payload.get("webauthn_ticket") or "").strip()
                            if explicit_wa_tkt:
                                req_m = sdk.native_auth.prepare_fido2_finish_login(
                                    assertion_raw,
                                    webauthn_ticket=explicit_wa_tkt,
                                )
                            else:
                                req_m = sdk.native_auth.prepare_fido2_finish_login(assertion_raw)
                            is_passkey_begin = False
                        else:
                            req_m = sdk.native_auth.prepare_fido2_begin_login()
                            is_passkey_begin = True
                    else:
                        is_passkey_begin = False
                        req_m = sdk.native_auth.prepare_fido2_begin_login()
                    if login_method != "passkey":
                        is_passkey_begin = False
                    passkey_options_out: dict[str, Any] | None = None
                    if login_method not in ("cloud-token", "device-one-login") and req_m is not None:
                        resp_m = sdk.client.execute(req_m)
                        res_m = sdk.passport_suite._parse_auth_resp(resp_m, f"{login_method}_login")
                    is_non_terminal = is_passkey_begin
                    terminal_ok = res_m.success and not is_non_terminal
                    persisted_m = bool(terminal_ok and sdk.store is not None and sdk.device_id)
                    raw_m = res_m.raw_response if isinstance(res_m.raw_response, dict) else {}
                    inner_m = raw_m.get("data") if isinstance(raw_m.get("data"), dict) else {}
                    if is_passkey_begin and res_m.success:
                        passkey_options_out = inner_m if inner_m else None
                    from .cookie_bridge import _parse_passport_app_id

                    origin_m = "mobile_native" if (terminal_ok and _parse_passport_app_id(inner_m.get("app_id")) != 1459) else ""
                    step_out = "passkey_begin_ready" if (is_passkey_begin and res_m.success) else res_m.step
                    out_m: dict[str, Any] = {
                        "success": res_m.success,
                        "login_mode": effective_mode,
                        "step_completed": step_out,
                        "account_id": res_m.user_id,
                        "username": res_m.username,
                        "sec_user_id": res_m.sec_user_id,
                        "device_id": sdk.device_id,
                        "install_id": sdk.install_id,
                        "session_id": res_m.session_id,
                        "x_tt_token": res_m.x_tt_token,
                        "cloud_token": sdk._cloud_token,
                        "d_ticket": sdk._d_ticket,
                        "oidc_device_secret": sdk._oidc_device_secret,
                        "session_origin": origin_m,
                        "store_idc": sdk._store_idc,
                        "store_country": sdk._store_country,
                        "is_mobile_ready": terminal_ok,
                        "persisted_in_store": persisted_m,
                        "account_banned": res_m.step == "account_banned",
                        "challenge": res_m.challenge.to_dict() if res_m.challenge else None,
                        "error_code": res_m.error_code,
                        "error_message": res_m.error_message,
                        "message": res_m.error_message,
                        "cloud_token_invalidated": bool(meta_m.get("cloud_token_invalidated", False)),
                        "csrf_retried": bool(meta_m.get("csrf_retried", False)),
                        "deprecated_endpoint": bool(meta_m.get("deprecated_endpoint", False)),
                    }
                    if passkey_options_out is not None:
                        out_m["passkey_options"] = passkey_options_out
                    if terminal_ok and updated_passkey_out is not None:
                        out_m["updated_passkey_credential"] = updated_passkey_out
                    print(json.dumps(out_m, indent=2, ensure_ascii=False))
                    return 0 if res_m.success else 1
                print(
                    json.dumps(
                        {
                            "success": True,
                            "dry_run": True,
                            "login_mode": login_method,
                            "session_origin": "unverified_offline",
                            "device_id": sdk.device_id,
                            "has_cloud_token": bool(sdk._cloud_token),
                            "has_d_ticket": bool(sdk._d_ticket),
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0

            if login_method in ("sms-otp", "voice-otp"):
                mobile_raw = str(ticket_payload.get("mobile") or (cred_line.split("|")[0] if cred_line else "")).strip()
                if not mobile_raw:
                    raise ValueError("Provide mobile number via --credential or --ticket-file for sms-otp/voice-otp")
                otp_supplied = str(
                    (resolve_secret_cli_arg(None, getattr(args, "otp_code_file", None)) or "")
                    or ticket_payload.get("otp_code")
                    or ""
                ).strip()
                if args.live:
                    if login_proxy:
                        sdk.align_proxy_and_warn_geo(login_proxy)
                    if otp_supplied:
                        req_sms = sdk.native_auth.prepare_sms_login(
                            mobile_raw,
                            otp_supplied,
                            bdturing_verify_ticket=login_ticket,
                        )
                        resp_sms = sdk.client.execute(req_sms)
                        res_sms = sdk.passport_suite._parse_auth_resp(resp_sms, f"{login_method}_login")
                        persisted_sms = bool(res_sms.success and sdk.store is not None and sdk.device_id)
                        raw_sms = res_sms.raw_response if isinstance(res_sms.raw_response, dict) else {}
                        inner_sms = raw_sms.get("data") if isinstance(raw_sms.get("data"), dict) else {}
                        from .cookie_bridge import _parse_passport_app_id

                        origin_sms = "mobile_native" if (res_sms.success and _parse_passport_app_id(inner_sms.get("app_id")) != 1459) else ""
                        out_sms: dict[str, Any] = {
                            "success": res_sms.success,
                            "login_mode": login_method,
                            "step_completed": res_sms.step,
                            "account_id": res_sms.user_id,
                            "username": res_sms.username,
                            "sec_user_id": res_sms.sec_user_id,
                            "device_id": sdk.device_id,
                            "install_id": sdk.install_id,
                            "session_id": res_sms.session_id,
                            "x_tt_token": res_sms.x_tt_token,
                            "cloud_token": sdk._cloud_token,
                            "d_ticket": sdk._d_ticket,
                            "oidc_device_secret": sdk._oidc_device_secret,
                            "session_origin": origin_sms,
                            "store_idc": sdk._store_idc,
                            "store_country": sdk._store_country,
                            "is_mobile_ready": res_sms.success,
                            "persisted_in_store": persisted_sms,
                            "account_banned": res_sms.step == "account_banned",
                            "challenge": res_sms.challenge.to_dict() if res_sms.challenge else None,
                            "error_code": res_sms.error_code,
                            "error_message": res_sms.error_message,
                            "message": res_sms.error_message,
                        }
                        print(json.dumps(out_sms, indent=2, ensure_ascii=False))
                        return 0 if res_sms.success else 1
                    req_send = sdk.native_auth.prepare_sms_send_code(
                        mobile_raw,
                        voice=(login_method == "voice-otp"),
                        bdturing_verify_ticket=login_ticket,
                    )
                    resp_send = sdk.client.execute(req_send)
                    res_send = sdk.passport_suite._parse_auth_resp(resp_send, f"{login_method}_send")
                    step_done = "voice_code_sent" if login_method == "voice-otp" else "sms_code_sent"
                    print(
                        json.dumps(
                            {
                                "success": res_send.success,
                                "login_mode": login_method,
                                "step_completed": step_done if res_send.success else res_send.step,
                                "session_origin": "",
                                "device_id": sdk.device_id,
                                "account_banned": res_send.step == "account_banned",
                                "challenge": res_send.challenge.to_dict() if res_send.challenge else None,
                                "error_code": res_send.error_code,
                                "error_message": res_send.error_message,
                                "message": res_send.error_message,
                            },
                            indent=2,
                            ensure_ascii=False,
                        )
                    )
                    return 0 if res_send.success else 1
                preview_req = (
                    sdk.native_auth.prepare_sms_login(mobile_raw, otp_supplied)
                    if otp_supplied
                    else sdk.native_auth.prepare_sms_send_code(mobile_raw, voice=(login_method == "voice-otp"))
                )
                print(
                    json.dumps(
                        {
                            "success": True,
                            "dry_run": True,
                            "login_mode": login_method,
                            "step_completed": "sms_login_preview" if otp_supplied else ("voice_code_preview" if login_method == "voice-otp" else "sms_code_preview"),
                            "url": preview_req["url"],
                            "method": preview_req["method"],
                            "session_origin": "unverified_offline",
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0

            assert parsed_cred is not None
            if args.live:
                if login_proxy:
                    sdk.align_proxy_and_warn_geo(login_proxy)
                if (
                    login_method == "auto"
                    and sdk._cloud_token
                    and not args.direct_email_otp
                    and not args.reset_password
                ):
                    try:
                        ct_auto_res, ct_auto_meta = sdk.native_auth.execute_cloud_token_login(sdk._cloud_token)
                        if ct_auto_res.success and sdk._has_active_user_session():
                            raw_a = ct_auto_res.raw_response if isinstance(ct_auto_res.raw_response, dict) else {}
                            inner_a = raw_a.get("data") if isinstance(raw_a.get("data"), dict) else {}
                            from .cookie_bridge import _parse_passport_app_id

                            origin_a = "mobile_native" if _parse_passport_app_id(inner_a.get("app_id")) != 1459 else ""
                            print(
                                json.dumps(
                                    {
                                        "success": True,
                                        "login_mode": "cloud-token",
                                        "step_completed": ct_auto_res.step,
                                        "account_id": ct_auto_res.user_id,
                                        "username": ct_auto_res.username,
                                        "sec_user_id": ct_auto_res.sec_user_id,
                                        "device_id": sdk.device_id,
                                        "install_id": sdk.install_id,
                                        "session_id": ct_auto_res.session_id,
                                        "x_tt_token": ct_auto_res.x_tt_token,
                                        "cloud_token": sdk._cloud_token,
                                        "d_ticket": sdk._d_ticket,
                                        "oidc_device_secret": sdk._oidc_device_secret,
                                        "session_origin": origin_a,
                                        "store_idc": sdk._store_idc,
                                        "store_country": sdk._store_country,
                                        "is_mobile_ready": True,
                                        "persisted_in_store": bool(sdk.store is not None and sdk.device_id),
                                        "account_banned": False,
                                        "challenge": None,
                                        "error_code": 0,
                                        "error_message": "",
                                        "message": "",
                                        "cloud_token_invalidated": False,
                                        "csrf_retried": bool(ct_auto_meta.get("csrf_retried", False)),
                                    },
                                    indent=2,
                                    ensure_ascii=False,
                                )
                            )
                            return 0
                    except Exception as ct_auto_exc:
                        logging.getLogger(__name__).warning(
                            "Auto cloud_token login fallback to credentials: %s",
                            redact_lease_tokens(str(ct_auto_exc)),
                        )
                sdk.ensure_veteran_trust_ready(age_days=args.age_days)
                login_res = sdk.login_account_credential(
                    parsed_cred,
                    hotmail_accounts_file=args.hotmail_file,
                    proxy_url=login_proxy,
                    bdturing_verify_ticket=login_ticket,
                    prefer_direct_email_code_login=(args.direct_email_otp or login_method == "email-otp"),
                    reset_password_on_otp=args.reset_password,
                    send_applog_warmup=True,
                    otp_timeout_sec=args.otp_timeout,
                    elevate_network=True,
                    issue_api_key=True,
                    web_tls=args.web_tls,
                )
                ct_enable_warning = ""
                ct_status_tag = ""
                if login_res.success and getattr(args, "enable_cloud_token", False) and not sdk._cloud_token:
                    try:
                        ct_state = sdk.native_auth.try_enable_cloud_token_if_safe()
                        ct_status_tag = str(ct_state.get("status") or "")
                        if ct_status_tag == "failed":
                            ct_enable_warning = f"cloud_token_enable_failed:{ct_state.get('error_code', 0)}"
                    except Exception as ct_exc:
                        ct_status_tag = "error"
                        ct_enable_warning = redact_lease_tokens(str(ct_exc))
                if login_res.success and login_res.sec_user_id and login_res.session_origin == "mobile_native":
                    try:
                        from urllib.parse import urlparse as _urlparse

                        raw_dom = (sdk._ttp_redirect_host or sdk.client.api_host or "").strip()
                        if raw_dom:
                            cand = raw_dom if "://" in raw_dom else f"https://{raw_dom}"
                            safe_origin = validate_tiktok_https_base_url(cand, allow_loopback=False)
                            active_domain = (_urlparse(safe_origin).hostname or "").lower()
                            if active_domain.endswith((".tiktokv.com", ".tiktokv.eu", ".tiktokv.us")) and not active_domain.startswith("."):
                                bc_req = sdk.native_auth.prepare_auth_broadcast(
                                    pre_path="/passport/user/login/",
                                    sec_uid=login_res.sec_user_id,
                                    screen_name=login_res.username,
                                    final_domain=active_domain,
                                    identifier=parsed_cred.username,
                                )
                                sdk.client.execute(bc_req)
                    except Exception as bc_exc:
                        logging.getLogger(__name__).warning(
                            "Post-login auth_broadcast skipped: %s",
                            redact_lease_tokens(str(bc_exc)),
                        )
                login_out = login_res.to_dict()
                otp_used = login_out.pop("otp_code_used", "")
                login_out["used_totp"] = bool(otp_used) and login_res.step_completed.startswith("totp_2fa")
                if ct_status_tag:
                    login_out["cloud_token_status"] = ct_status_tag
                if ct_enable_warning:
                    login_out["cloud_token_enable_warning"] = ct_enable_warning
                if isinstance(getattr(sdk, "_cloud_token", None), str):
                    login_out.setdefault("cloud_token", sdk._cloud_token)
                if isinstance(getattr(sdk, "_d_ticket", None), str):
                    login_out.setdefault("d_ticket", sdk._d_ticket)
                if isinstance(getattr(sdk, "_oidc_device_secret", None), str):
                    login_out.setdefault("oidc_device_secret", sdk._oidc_device_secret)
                login_out.setdefault("session_origin", "")
                if not str(login_out.get("message") or "").strip():
                    login_out["message"] = str(login_out.get("error_message") or "")
                print(json.dumps(login_out, indent=2, ensure_ascii=False))
                return 0 if login_res.success else 1
        except Exception as exc:
            err_code, err_text = format_transport_error_detail(exc, proxy_active=bool(login_proxy))
            print(
                json.dumps(
                    {
                        "success": False,
                        "account_banned": False,
                        "step_completed": "transport_error" if err_code else "login_failed",
                        "error_code": err_code or -99,
                        "message": err_text,
                        "error_message": err_text,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 1
        plan = sdk.prepare_account_login_plan(
            parsed_cred,
            hotmail_accounts_file=args.hotmail_file,
        )
        safe_plan: dict[str, Any] = {"login_method": login_method}
        for k, v in plan.items():
            if k == "generated_totp_code":
                safe_plan["has_generated_totp"] = bool(v)
            elif isinstance(v, dict) and "url" in v and "headers" in v:
                safe_plan[k] = {
                    "method": v.get("method"),
                    "url": v.get("url"),
                    "has_x_argus": bool(v["headers"].get("x-argus")),
                    "has_ticket_guard": v["headers"].get("tt-ticket-guard-version") == "3",
                }
            else:
                safe_plan[k] = v
        print(json.dumps(safe_plan, indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "upload-video":
        raw_upload_proxy = resolve_secret_cli_arg(None, args.proxy_file) if args.proxy_file else args.proxy
        upload_proxy = _require_proxy_if_enforced(raw_upload_proxy, args) if args.live else raw_upload_proxy
        if args.live:
            live_video_raw = str(getattr(args, "video", "") or "").strip()
            live_video_path = Path(live_video_raw) if live_video_raw else None
            if live_video_path is None or not live_video_path.is_file() or live_video_path.stat().st_size <= 0:
                err_out = {
                    "success": False,
                    "is_ambiguous": False,
                    "cookie_elevated": False,
                    "error_code": 2,
                    "error_message": (
                        f"Không tìm thấy tệp video gốc hoặc tệp video rỗng trên ổ đĩa: {live_video_raw or '(trống)'}"
                    ),
                }
                print(json.dumps(err_out, indent=2, ensure_ascii=False))
                return 1
        if args.live and int(getattr(args, "schedule_time", 0) or 0) > 0 and not args.studio_web:
            err_out = {
                "success": False,
                "is_scheduled": True,
                "is_ambiguous": False,
                "cookie_elevated": False,
                "error_code": 5,
                "error_message": (
                    "Mobile API /aweme/v1/create/aweme/ does not support server-side schedule_time "
                    "(status_code=5); use TikTok Studio (Orbita 139 ApiBrowserCookie/BrowserDom) "
                    "or local-app scheduling."
                ),
            }
            print(json.dumps(err_out, indent=2, ensure_ascii=False))
            return 1
        sdk_region = (args.country or args.region).upper() if args.country else args.region
        sdk = TikTokSDK.from_store(
            region=sdk_region,
            db_path=args.db,
            device_id=args.device_id,
            auto_register=False,
            proxy=upload_proxy,
            seed=getattr(args, "seed", None),
        )
        if args.live:
            eff_timeout = max(float(getattr(sdk.client, "timeout", 15.0) or 15.0), 30.0)
            sdk.client.timeout = eff_timeout
            if hasattr(sdk.client.transport, "timeout"):
                sdk.client.transport.timeout = eff_timeout
        cookie_elevated = False
        session_warmed = False
        try:
            if args.live and args.cookie_file:
                raw_cookie = resolve_secret_cli_arg(None, args.cookie_file)
                if raw_cookie:
                    if args.studio_web:
                        web_cookies: dict[str, str] = {}
                        trimmed_cookie = raw_cookie.strip()
                        if trimmed_cookie.startswith("["):
                            try:
                                parsed_list = json.loads(trimmed_cookie)
                                if isinstance(parsed_list, list):
                                    for item in parsed_list:
                                        if isinstance(item, dict) and item.get("name"):
                                            web_cookies[str(item["name"]).strip()] = str(item.get("value", "")).strip()
                            except json.JSONDecodeError:
                                pass
                        elif trimmed_cookie.startswith("{"):
                            try:
                                parsed_obj = json.loads(trimmed_cookie)
                                if isinstance(parsed_obj, dict):
                                    for k, v in parsed_obj.items():
                                        if k and v is not None:
                                            web_cookies[str(k).strip()] = str(v).strip()
                            except json.JSONDecodeError:
                                pass
                        norm = sdk.normalize_browser_cookies(raw_cookie)
                        norm_map = getattr(norm, "mobile_cookies", None) or {}
                        if isinstance(norm_map, dict):
                            web_cookies.update({str(k): str(v) for k, v in norm_map.items() if k and v})
                        if not (web_cookies.get("sessionid") or web_cookies.get("sessionid_ss")):
                            err_out = {
                                "success": False,
                                "is_ambiguous": False,
                                "cookie_elevated": False,
                                "error_message": "Browser cookie missing 'sessionid' for Studio Web upload",
                            }
                            print(json.dumps(err_out, indent=2, ensure_ascii=False))
                            return 1
                        sdk.client.import_cookies(web_cookies)
                    else:
                        _emit_upload_progress_line(4.0, "cookie_session", "Đang đồng bộ phiên điện thoại")
                        if sdk.device_id:
                            sdk.ensure_session_trust_ready(dwell_sec=1.2, send_applog=True)
                            session_warmed = True
                        imp_res = sdk.convert_browser_cookies_to_mobile_session(
                            raw_cookie,
                            proxy_url=upload_proxy,
                            country_code=args.country or args.region,
                            register_device_live=args.live,
                            execute_network=True,
                            send_dsign=True,
                        )
                        cookie_elevated = bool(imp_res.is_mobile_ready)
                        if not imp_res.success:
                            err_out = {
                                "success": False,
                                "is_ambiguous": False,
                                "cookie_elevated": False,
                                "error_message": f"Cookie elevation failed: {imp_res.message or getattr(imp_res, 'status', 'elevation_failed')}",
                            }
                            print(json.dumps(err_out, indent=2, ensure_ascii=False))
                            return 1
            import re as _re

            tag_list = (
                [t.strip().lstrip("#") for t in _re.split(r"[,\s]+", args.tags) if t.strip().lstrip("#")]
                if args.tags
                else []
            )
            if args.live and not args.studio_web and not session_warmed:
                sdk.ensure_session_trust_ready(dwell_sec=1.2, send_applog=True)
                session_warmed = True
            if args.live and not args.studio_web:
                tg_fn = getattr(sdk, "ensure_ticket_guard_ready", None)
                if callable(tg_fn):
                    tg_fn("upload_authkey")
            res = sdk.upload_video(
                video_path=live_video_raw if args.live else args.video,
                caption=args.caption,
                tags=tag_list,
                privacy=VideoPrivacy(args.privacy),
                allow_comment=bool(getattr(args, "allow_comment", True)),
                allow_duet=bool(getattr(args, "allow_duet", True)),
                allow_stitch=bool(getattr(args, "allow_stitch", True)),
                cover_tsp=float(getattr(args, "cover_tsp", 0.0)),
                aigc_label_type=int(getattr(args, "aigc_label", 0)),
                schedule_time=args.schedule_time,
                sanitize_container=not bool(getattr(args, "no_sanitize", False)),
                reencode_audio=bool(getattr(args, "reencode_audio", False)),
                unique_dna=bool(getattr(args, "unique_dna", False)),
                use_studio_web_publish=args.studio_web,
                upload_binary_only=args.binary_only,
                upload_poster=not bool(getattr(args, "no_poster", False)),
                slice_size=max(0, int(args.slice_size)),
                progress_callback=_make_upload_progress_reporter(),
                dry_run=not args.live,
            )
            out_payload = res.to_dict()
            out_payload["cookie_elevated"] = bool(cookie_elevated or out_payload.get("cookie_elevated"))
            out_payload.setdefault("device_id", str(sdk.device_id or ""))
            out_payload.setdefault("install_id", str(sdk.install_id or ""))
            _attach_rotated_mobile_session_fields(out_payload, sdk, always_include_keys=True)
            print(json.dumps(out_payload, indent=2, ensure_ascii=False))
            return 0 if res.success else 1
        except SignatureError as exc:
            err_text = redact_lease_tokens(format_transport_error_detail(exc, proxy_active=bool(upload_proxy))[1])
            logging.getLogger(__name__).warning("upload-video mobile session check failed: %s", err_text)
            err_out = {
                "success": False,
                "is_ambiguous": False,
                "cookie_elevated": cookie_elevated,
                "session_expired": True,
                "error_code": -2,
                "error_message": "Phiên đăng nhập di động đã hết hạn hoặc chưa sẵn sàng; vui lòng làm mới hoặc đăng nhập lại.",
            }
            print(json.dumps(err_out, indent=2, ensure_ascii=False))
            return 1
        except Exception as exc:
            err_code, err_text = format_transport_error_detail(exc, proxy_active=bool(upload_proxy))
            err_out = {
                "success": False,
                "is_ambiguous": False,
                "cookie_elevated": cookie_elevated,
                "error_code": err_code or -99,
                "error_message": err_text if err_code else f"upload-video failed: {err_text}",
            }
            print(json.dumps(err_out, indent=2, ensure_ascii=False))
            return 1
    if args.cmd == "update-profile":
        try:
            raw_prof_proxy = resolve_secret_cli_arg(None, getattr(args, "proxy_file", None))
            prof_proxy = _require_proxy_if_enforced(raw_prof_proxy, args) if args.live else raw_prof_proxy
            sdk = TikTokSDK.from_store(
                region=args.region,
                db_path=args.db,
                device_id=args.device_id,
                auto_register=False,
                proxy=prof_proxy,
                seed=getattr(args, "seed", None),
            )
            if args.live:
                sdk.ensure_session_trust_ready(dwell_sec=0.0, send_applog=False)
            out_payload = sdk.update_user_profile(
                nickname=args.nickname,
                signature=args.bio,
                avatar_path=args.avatar,
                user_id=getattr(args, "user_id", None),
                dry_run=not args.live,
            )
            out_payload.setdefault("device_id", str(sdk.device_id or ""))
            out_payload.setdefault("install_id", str(sdk.install_id or ""))
            _attach_rotated_mobile_session_fields(out_payload, sdk, always_include_keys=True)
            print(json.dumps(out_payload, indent=2, ensure_ascii=False))
            return 0 if out_payload.get("success") else 1
        except Exception as exc:
            safe_exc = redact_lease_tokens(format_transport_error_detail(exc))
            err_out = {
                "success": False,
                "status_code": -99,
                "message": f"update-profile failed: {safe_exc}",
                "captcha_required": False,
                "rate_limited": False,
                "nickname": "",
                "bio": "",
                "avatar_url": "",
                "unique_id": "",
            }
            print(json.dumps(err_out, indent=2, ensure_ascii=False))
            return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(run_cli_entrypoint())
