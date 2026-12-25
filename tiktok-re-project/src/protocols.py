"""SDK interface protocols and structured response models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from .device_register import DeviceProfile, DeviceRegistrationResult


@dataclass(frozen=True, slots=True)
class ApiResponse:
    """Unified structured response returned by all SDK HTTP calls."""

    status_code: int
    url: str
    headers: dict[str, str]
    body: bytes
    json_data: dict[str, Any] | list[Any] | None = None
    error: str = ""

    @property
    def ok(self) -> bool:
        if not (200 <= self.status_code < 300):
            return False
        if isinstance(self.json_data, dict):
            sc = self.json_data.get("status_code")
            if isinstance(sc, int) and sc != 0:
                return False
        return True


@runtime_checkable
class SignerProtocol(Protocol):
    """Contract for generating MetaSec request headers (X-Argus/Gorgon/Ladon/Khronos)."""

    def sign(
        self,
        url: str,
        *,
        stub: str = "",
        cookies: str = "",
        device_id: str = "",
        iid: str = "",
        user_agent: str = "",
        data: str = "",
        khronos: int | None = None,
        sec_device_token: str = "",
        device_profile: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, str]: ...


@runtime_checkable
class EncryptorProtocol(Protocol):
    """Contract for TikTok ttEncrypt payload encryption."""

    def encrypt(self, data: bytes, compress: bool = True) -> bytes: ...


@runtime_checkable
class FeaturePacketEnricherProtocol(Protocol):
    """Polymorphic per-feature packet enricher contract matching TikTok DEX `X.C1MU<C35329DtU>`
    (`classes.dex` / `classes16.dex`) and `X.InterfaceC32412CnX` (`classes6.dex` / `classes12.dex`).

    Executes at Stage 1.5 (after `TemporalAnchor` Δt=0ms, and BEFORE `aosp_gzip_compress`,
    `libEncryptor.so` `ttEncrypt`, `X-SS-STUB`, and `libmetasec_ov.so` signing) so every
    hardware, device, sensor, or feature field added by an enricher is cryptographically bound.
    """

    @property
    def tag(self) -> str: ...

    @property
    def priority(self) -> int: ...

    def matches(self, ctx: Any) -> bool: ...

    def enrich(self, ctx: Any) -> None: ...


@runtime_checkable
class DeviceStoreProtocol(Protocol):
    """Contract for persistent device DNA & credential storage."""

    def save(
        self,
        profile: DeviceProfile,
        result: DeviceRegistrationResult,
        *,
        cookies: dict[str, str] | None = None,
        proxy: str | None = None,
    ) -> None: ...

    def get(self, device_id: str) -> PersistedDevice | None: ...

    def get_latest(self, region: str | None = None) -> PersistedDevice | None: ...


@dataclass(frozen=True, slots=True)
class PersistedDevice:
    """Snapshot of a persisted registered device ready for reuse."""

    profile: DeviceProfile
    registration: DeviceRegistrationResult
    cookies: dict[str, str] = field(default_factory=dict)
    tnc_data: dict[str, Any] = field(default_factory=dict)
    proxy: str | None = None
    status: str = "active"
    created_at: float = 0.0
    last_used_at: float = 0.0
    use_count: int = 0
    # Trust building fields (Module 1 — Device Trust System)
    trust_score: int = 0
    warmup_stage: int = 0          # 0=fresh 1=registered 2=warmed 3=trusted
    session_key: str = ""          # Logged-in session credential
    ssid: str = ""                 # TikTok SSID cookie
    passport_csrf_token: str = ""
    last_applog_at: float = 0.0    # Last AppLog heartbeat epoch
    api_call_count: int = 0
    first_feed_at: float = 0.0     # First /aweme/v2/feed/ call epoch
    risk_flags: list[str] = field(default_factory=list)  # ["gaid_mismatch", ...]
    # Anti-Akamai & Anti-BDTuring Persisted Security Keys
    ecdsa_private_key_hex: str = ""   # 32-byte SECP256R1 seed pinning tt-ticket-guard-public-key
    device_token: str = ""            # BDDeviceTokenInterceptor token (/service/2/device_register/ & /dsign/)
    klink_egdi: str = ""              # Klink edge device identifier
    x_tt_token: str = ""              # Passport X-Tt-Token session token
    store_idc: str = ""               # Assigned regional IDC cluster (alisg, useast1a, no1a, etc.)
    store_country: str = ""           # Assigned store-country-code
    cmpl_token: str = ""              # x-tt-cmpl-token compliance token
    bdturing_verify_ticket: str = ""  # Cached x-vc-bdturing-verify-ticket for challenge resumption
    ttreq_seq_id: int = 0             # Monotonic Cronet ttreq sequence counter
    ttreq_prev_url: str = ""          # Last requested URL for Cronet ttreq CRC32 chain
    hardware_dna_hash: str = ""       # Immutable 64-char SHA-256 physical silicon identity anchor
    # Veteran / Long-Lived Device Lifecycle Counters (RangersAppLog / Keva / WarmupOrchestrator)
    launch_times: int = 1
    cumulative_active_days: int = 1
    total_watch_time_sec: float = 0.0
    total_video_play_count: int = 0
    apk_last_update_time: int = 0
    user_period: int = 0
    last_seen_aweme_id: str = ""
    ts_sign: str = ""
    sec_device_token: str = ""
    sign_seq: int = 0
    first_install_ms: int = 0
    cloud_token: str = ""
    d_ticket: str = ""
    oidc_device_secret: str = ""
    session_origin: str = ""
    cloud_token_retry_after: int = 0
    dtoken_sign: str = ""
