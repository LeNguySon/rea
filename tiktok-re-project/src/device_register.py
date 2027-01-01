"""TikTok v36.5.4 New Device Registration & Realistic Hardware Profile Generator.

Verified against:
- Bytecode: X/C106595dqo.java, X/C106584dqd.java, X/C106635drS.java, X/C106650drh.java, X/DC1.java, SettingServiceImpl.java, InitModules.java
- Reference: akitaonrails/tiktok_analysis (identity_and_request_params.md)
- Live MuMu runtime capture (com.zhiliaoapp.musically v36.5.4)
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
import math
import os
from pathlib import Path
import secrets
import sys
import time
import uuid
from typing import Any, Callable

from .api_catalog import generate_tiktok_trace_id, serialize_canonical_headers
from .applog_heartbeat import build_applog_payload
from .signer import DEFAULT_UNIDBG_URL, sign_request
from .ttencrypt import compute_x_ss_stub, encode_dd6_tt_info_url, maybe_encrypt_body, tt_decrypt
from .client import TikTokClient
from .apk_spec import get_apk_version_spec, resolve_spec_release_build
from .hardware_dna import (
    AUTHENTIC_OEM_SPECS,
    _SOC_HARDWARE_PROFILES,
    TemporalAnchor,
    compute_hardware_dna_hash,
    compute_sim_dna_hash,
    format_cronet_network_headers,
    generate_luhn_iccid,
    generate_luhn_imei,
    generate_oem_hardware_serial,
    generate_oem_mac_address,
    get_authentic_oem_pool,
    resolve_physical_screen_metrics,
    select_authentic_oem_spec,
)
from .oem_catalog import pick_retail_sku, select_oem_for_region, soc_cpu_cores

OFFICIAL_TIKTOK_SIG_HASH = "194326e82c84a639a52e5c023116f12a"
APK_RELEASE_BUILD = get_apk_version_spec(None).release_build
_EMULATOR_ANDROID_ID = "9774d56d682e549c"
DEFAULT_LOG_HOST = "https://log-va.tiktokv.com"
DEFAULT_US_LOG_HOST = "https://api16-normal-useast5.tiktokv.us"
DEFAULT_EU_LOG_HOST = "https://log16-normal-no1a.tiktokv.eu"
_US_ENCLAVE_REGIONS = frozenset({"US", "AS", "VI", "mp", "MP", "PR", "GU"})
_EMEA_LOG_REGIONS = frozenset({
    "GB", "UK", "DE", "FR", "IT", "ES", "NL", "PL", "SE", "NO", "FI",
    "TR", "RU", "UA", "CH", "AT", "BE", "CZ", "RO", "IE", "PT", "GR",
    "HU", "DK", "SK", "BG", "HR", "LT", "LV", "EE", "SI", "LU", "CY", "MT", "IS", "LI",
})


_US_EEA_COLLECT_REGIONS = _US_ENCLAVE_REGIONS | frozenset({
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR",
    "HU", "IS", "IE", "IT", "LV", "LI", "LT", "LU", "MT", "NL", "NO", "PL",
    "PT", "RO", "SK", "SI", "ES", "SE", "GB", "UK", "CH",
})


def compute_metasec_collect_mode(
    region: str,
    *,
    has_session: bool = False,
    kids_mode: bool = False,
) -> int:
    if kids_mode:
        return 10
    reg = (region or "").strip().upper()
    is_us_eea = reg in _US_EEA_COLLECT_REGIONS
    if has_session:
        return 503 if is_us_eea else 603
    return 10 if is_us_eea else 504


def resolve_log_host(region: str) -> str:
    """Route USDS territories to .tiktokv.us, EMEA to EU Clover no1a, and ROW to log-va.tiktokv.com."""
    reg = (region or "").strip().upper()
    if reg in _EMEA_LOG_REGIONS:
        return DEFAULT_EU_LOG_HOST
    return DEFAULT_US_LOG_HOST if reg in _US_ENCLAVE_REGIONS else DEFAULT_LOG_HOST

# Verified real-world Android device templates with consistent geometry & builds
_REAL_DEVICE_TEMPLATES: tuple[dict[str, Any], ...] = (
    {
        "device_brand": "google",
        "device_manufacturer": "Google",
        "device_model": "Pixel 7",
        "os_version": "13",
        "os_api": 33,
        "width_px": 1080,
        "height_px": 2400,
        "dpi": 420,
        "rom": "TQ3A.230901.001",
        "rom_version": "TQ3A.230901.001",
        "chrome_major": "126.0.6478.134",
    },
    {
        "device_brand": "samsung",
        "device_manufacturer": "samsung",
        "device_model": "SM-S928B",
        "os_version": "14",
        "os_api": 34,
        "width_px": 1080,
        "height_px": 2340,
        "dpi": 450,
        "rom": "UP1A.231005.007",
        "rom_version": "S928BXXU1AXB5",
        "chrome_major": "127.0.6533.103",
    },
    {
        "device_brand": "Xiaomi",
        "device_manufacturer": "Xiaomi",
        "device_model": "2210132G",
        "os_version": "13",
        "os_api": 33,
        "width_px": 1080,
        "height_px": 2400,
        "dpi": 440,
        "rom": "MIUI-V14.0.22.0.TMBEUXM",
        "rom_version": "miui_FUXIEEAGlobal_V14.0.22.0.TMBEUXM",
        "chrome_major": "124.0.6367.179",
    },
)

from .proxy_manager import MOBILE_CARRIERS_BY_REGION, MobileCarrierProxySynchronizer

_REGION_LOCALE_MAP: dict[str, tuple[str, str, int, str, str, str]] = {
    cc: (
        specs[0].language,
        specs[0].tz_name,
        specs[0].tz_offset,
        specs[0].carrier_name,
        specs[0].mcc_mnc,
        specs[0].mcc,
    )
    for cc, specs in MOBILE_CARRIERS_BY_REGION.items()
}
_REGION_LOCALE_MAP["UK"] = _REGION_LOCALE_MAP["GB"]


def _legacy_density_bucket(dpi: int) -> str:
    """Mirror DC1.java:27-35 / C106584dqd.java:265-278 (120/240/320 -> ldpi/hdpi/xhdpi, else mdpi)."""
    if dpi == 120:
        return "ldpi"
    if dpi == 240:
        return "hdpi"
    if dpi == 320:
        return "xhdpi"
    return "mdpi"


def _density_v2_bucket(dpi: int) -> str:
    """Mirror DC1.java:46-60 density_v2 classification."""
    if dpi <= 120:
        return "ldpi"
    if dpi <= 160:
        return "mdpi"
    if dpi <= 240:
        return "hdpi"
    if dpi <= 320:
        return "xhdpi"
    if dpi <= 480:
        return "xxhdpi"
    if dpi <= 640:
        return "xxxhdpi"
    return "xxxxhdpi"


@dataclass(frozen=True, slots=True)
class DeviceProfile:
    """Realistic hardware DNA & compliance flags for TikTok v36.5.4 registration."""

    device_brand: str
    device_manufacturer: str
    device_model: str
    os_version: str
    os_api: int
    width_px: int
    height_px: int
    dpi: int
    display_density: str
    display_density_v2: str
    rom: str
    rom_version: str
    openudid: str
    clientudid: str
    cdid: str
    google_aid: str
    apk_first_install_time: int
    web_ua: str
    region: str = "US"
    carrier_region: str = "US"
    sim_region: str = "us"
    carrier: str = "T-Mobile"
    mcc_mnc: str = "310260"
    carrier_region_v2: str = "310"
    language: str = "en"
    tz_name: str = "America/New_York"
    tz_offset: int = -18000
    cpu_abi: str = "arm64-v8a"
    sig_hash: str = OFFICIAL_TIKTOK_SIG_HASH
    release_build: str = APK_RELEASE_BUILD
    # Bytecode compliance flags (X/C106595dqo.java, X/C106635drS.java, X/C106584dqd.java)
    is_system_app: int = 0
    guest_mode: int = 0
    new_user_mode: int = 0
    gaid_limited: int = 0
    scene: int = 0
    not_request_sender: int = 0
    device_category: int = 0
    is_pad: int = 0
    is_foldable: int = 0
    # Deep Hardware DNA (10-Group Collector Matrix & Anti-Akamai / Anti-BDTuring Attestation)
    device_product: str = ""
    device_code: str = ""
    soc_board: str = ""
    build_fingerprint: str = ""
    security_patch: str = ""
    gl_vendor: str = ""
    gl_renderer: str = ""
    gl_version: str = ""
    ram_total_kb: int = 0
    storage_total_bytes: int = 0
    imei: str = ""
    sim_serial_iccid: str = ""
    mac_address: str = ""
    hardware_serial: str = ""
    widevine_system_id: str = ""
    refresh_rate: float = 120.0
    imu_chip_name: str = "LSM6DSV16X"
    # Mobile Radio & Proxy Network Access Synchronization ("wifi" | "4g" | "5g", ac2: "wifi5g" | "lte" | "nr")
    access: str = "wifi"
    ac2: str = "wifi5g"
    # Veteran / Long-Lived Device Lifecycle Flags (RangersAppLog / bdinstall / PackageManager)
    # On real aged phones, apk_first_install_time is weeks/months ago while apk_last_update_time is recent,
    # and user_period=1 marks a returning veteran user beyond initial onboarding.
    apk_last_update_time: int = 0
    user_period: int = 0
    device_age_days: int = 0
    real_height_px: int = 0
    app_version: str = ""
    channel: str = "googleplay"
    kernel_version: str = ""
    build_host: str = ""
    build_user: str = ""
    build_date_utc: int = 0
    session_cold_start_sec: int = 0

    @property
    def effective_apk_last_update_time(self) -> int:
        """Return `apk_last_update_time` if explicitly set (>0), else fall back to `apk_first_install_time`."""
        return self.apk_last_update_time if self.apk_last_update_time > 0 else self.apk_first_install_time

    @classmethod
    def from_json(cls, raw_json: str) -> Any:
        """Deserialize a legacy `dna_json` string produced by `SynthesizedLegacyProfile.to_json()`
        (`D:\\TictokUpload411\\src\\infrastructure\\androiky\\device_factory.py:18`)."""
        from .legacy_cli_compat import SynthesizedLegacyProfile

        return SynthesizedLegacyProfile.from_json(raw_json)

    @property
    def resolution_hxw(self) -> str:
        """JSON body resolution (HxW with 'x', DC1.java:42 & C106584dqd.java:279)."""
        return f"{self.height_px}x{self.width_px}"

    @property
    def resolution_v2_hxw(self) -> str:
        """WindowManager.getRealMetrics() resolution (DC1.java:65-87)."""
        eff_h = self.real_height_px if self.real_height_px > 0 else self.height_px
        return f"{eff_h}x{self.width_px}"

    @property
    def resolution_wxh_star(self) -> str:
        """URL query resolution (W*H with '*', C047M.java & MuMu capture)."""
        return f"{self.width_px}*{self.height_px}"

    @property
    def resolution(self) -> str:
        return self.resolution_hxw

    @property
    def hardware_dna_hash(self) -> str:
        """Return the immutable 64-char SHA-256 digest of this device's physical silicon identity."""
        return compute_hardware_dna_hash(self)

    @property
    def sim_dna_hash(self) -> str:
        """Return the 64-char SHA-256 digest of this device's removable SIM & mobile radio state."""
        return compute_sim_dna_hash(self)

    def _resolve_kernel_version(self) -> str:
        explicit = str(getattr(self, "kernel_version", "") or "").strip()
        if explicit:
            return explicit
        model_low = (self.device_model or "").strip().lower()
        board_low = (self.soc_board or "").strip().lower()
        for oem in get_authentic_oem_pool():
            if (model_low and oem.model.lower() == model_low) or (board_low and oem.soc_board.lower() == board_low):
                if oem.kernel_version:
                    return oem.kernel_version
        os_major = "".join(ch for ch in str(self.os_version or "14").split(".")[0] if ch.isdigit()) or "14"
        return f"6.1.57-android{os_major}-11-g8d713f9e"

    def _resolve_build_host_user(self) -> tuple[str, str]:
        host = str(getattr(self, "build_host", "") or "").strip()
        user = str(getattr(self, "build_user", "") or "").strip()
        if host and user:
            return host, user
        import hashlib
        brand_low = (self.device_brand or self.device_manufacturer or "").strip().lower()
        tag = hashlib.sha256(f"{self.device_model}|{self.rom_version}".encode("utf-8")).hexdigest()[:4]
        if any(k in brand_low for k in ("xiaomi", "poco", "redmi")):
            return host or "pangu-build-component-system", user or "builder"
        if "samsung" in brand_low:
            return host or f"SWDD{int(tag, 16) % 9000 + 1000}", user or "dpi"
        if "google" in brand_low:
            return host or f"abfarm-{tag}", user or "android-build"
        return host or f"build-{tag}", user or "android-build"

    def _resolve_build_date_utc(self) -> int:
        explicit = int(getattr(self, "build_date_utc", 0) or 0)
        if explicit > 0:
            return explicit
        from datetime import datetime, timezone
        patch = str(self.security_patch or "").strip()
        try:
            dt = datetime.strptime(patch[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return max(1_600_000_000, int(dt.timestamp()) - 4 * 86_400)
        except Exception:
            return 1_719_360_000

    def to_unidbg_device_profile(
        self,
        *,
        device_id: str = "",
        install_id: str = "",
        has_session: bool = False,
        sign_seq: int = 0,
    ) -> dict[str, Any]:
        """Serialize this `DeviceProfile` into the exact JSON schema consumed by Unidbg `DeviceProfileConfig`
        so `libmetasec_ov.so` JNI/VFS/Syscall mocks match HTTP query/headers 1:1 with zero split-brain drift."""
        first_ms = int(self.apk_first_install_time)
        if 0 < first_ms < 10_000_000_000:
            first_ms *= 1000
        update_ms = int(self.effective_apk_last_update_time)
        if 0 < update_ms < 10_000_000_000:
            update_ms *= 1000
        board_low = (self.soc_board or "").strip().lower()
        mfr_low = (self.device_manufacturer or "").strip().lower()
        code_low = (self.device_code or "").strip().lower()
        if "google" in mfr_low or board_low in ("zuma", "zumapro", "gs201", "gs101", "husky", "shiba", "cheetah", "panther"):
            hw_name = code_low or board_low or "husky"
            soc_row = _SOC_HARDWARE_PROFILES.get(board_low)
            cpu_hw = soc_row[1] if soc_row else ("Google Tensor G3" if board_low in ("zuma", "husky", "shiba") else "Google Tensor")
        elif board_low.startswith("mt") or "mediatek" in (self.gl_vendor or "").lower():
            hw_name = board_low or "mt6989"
            soc_row = _SOC_HARDWARE_PROFILES.get(board_low)
            cpu_hw = soc_row[1] if soc_row else (self.soc_board or "MT6989").upper()
        elif board_low.startswith(("s5e", "exynos", "erd")) or "exynos" in board_low:
            hw_name = board_low or "s5e9945"
            soc_row = _SOC_HARDWARE_PROFILES.get(board_low)
            cpu_hw = soc_row[1] if soc_row else f"Samsung {self.soc_board or 'Exynos'}"
        else:
            hw_name = "qcom"
            soc_row = _SOC_HARDWARE_PROFILES.get(board_low)
            if soc_row:
                cpu_hw = soc_row[1]
            elif board_low:
                cpu_hw = f"Qualcomm Technologies, Inc {board_low.upper()}"
            else:
                cpu_hw = f"Qualcomm Technologies, Inc {(self.device_code or self.device_model).upper()}"
        spec = get_apk_version_spec(getattr(self, "app_version", "") or None)
        eff_channel = str(getattr(self, "channel", "") or spec.channel)
        eff_kernel = self._resolve_kernel_version()
        eff_host, eff_user = self._resolve_build_host_user()
        eff_build_date = self._resolve_build_date_utc()
        xdpi, ydpi = resolve_physical_screen_metrics(self)
        fp_low = (self.build_fingerprint or "").strip().lower()
        model_low = (self.device_model or "").strip().lower()
        sensor_inventory: tuple[str, ...] = ()
        for oem in get_authentic_oem_pool():
            if fp_low and oem.build_fingerprint.strip().lower() == fp_low:
                sensor_inventory = oem.sensor_inventory
                break
        if not sensor_inventory and model_low:
            for oem in get_authentic_oem_pool():
                if oem.model.strip().lower() == model_low:
                    sensor_inventory = oem.sensor_inventory
                    break
        if not sensor_inventory:
            imu = (self.imu_chip_name or "LSM6DSV16X").strip()
            sensor_inventory = (f"{imu} Accelerometer", f"{imu} Gyroscope")
        net_type = 20 if (self.access or "").lower() == "5g" or "5g" in (self.ac2 or "").lower() or board_low.startswith(("sm7", "sm8", "pine", "kalama", "taro", "mt69", "s5e99", "zuma", "gs")) else 13
        out: dict[str, Any] = {
            "brand": self.device_brand,
            "manufacturer": self.device_manufacturer,
            "model": self.device_model,
            "device": self.device_code or self.device_model,
            "product": self.device_product or self.device_model,
            "hardware": hw_name,
            "board": self.soc_board or (self.device_code or "taro"),
            "cpuHardware": cpu_hw,
            "fingerprint": self.build_fingerprint,
            "buildId": self.rom,
            "display": self.rom_version or self.rom,
            "incremental": self.rom_version or self.rom,
            "buildHost": eff_host,
            "buildUser": eff_user,
            "buildDateUtc": eff_build_date,
            "osRelease": self.os_version,
            "sdkInt": int(self.os_api),
            "securityPatch": self.security_patch or "2024-07-01",
            "hostAbi": self.cpu_abi,
            "cpuArch": "aarch64" if "64" in (self.cpu_abi or "arm64-v8a") else "arm",
            "cpuCores": soc_cpu_cores(self.soc_board),
            "kernelVersion": eff_kernel,
            "androidId": self.openudid,
            "deviceId": device_id,
            "installId": install_id,
            "appVersion": spec.app_version,
            "versionCode": spec.version_code,
            "manifestVersionCode": spec.manifest_version_code,
            "channel": eff_channel,
            "packageName": spec.package_name,
            "appId": str(spec.app_id),
            "sdkVersionStr": spec.sdk_version_str,
            "apkSigHashMd5": self.sig_hash or spec.apk_sig_hash_md5,
            "apkSignatureHex": spec.apk_signature_hex,
            "msSettingsAndroid": spec.default_ms_settings,
            "simOperator": self.mcc_mnc,
            "networkOperatorName": self.carrier,
            "simCountryIso": (self.sim_region or self.region).lower(),
            "region": self.region,
            "carrier": self.carrier,
            "access": self.access or "wifi",
            "phoneType": 1,
            "networkType": net_type,
            "tzName": self.tz_name,
            "tzOffsetSec": int(self.tz_offset),
            "language": self.language,
            "imei": self.imei,
            "widthPixels": int(self.width_px),
            "heightPixels": int(self.height_px),
            "densityDpi": int(self.dpi),
            "xdpi": round(float(xdpi), 2),
            "ydpi": round(float(ydpi), 2),
            "refreshRate": float(self.refresh_rate or 120.0),
            "sensorInventory": list(sensor_inventory),
            "firstInstallTimeMs": first_ms,
            "lastUpdateTimeMs": update_ms,
            "collectMode": compute_metasec_collect_mode(
                self.region,
                has_session=has_session,
                kids_mode=bool(self.new_user_mode),
            ),
        }
        if self.mac_address:
            out["macAddress"] = self.mac_address
        if self.widevine_system_id:
            out["widevineSystemId"] = self.widevine_system_id
        if self.hardware_serial:
            out["hardwareSerial"] = self.hardware_serial
        if self.storage_total_bytes and int(self.storage_total_bytes) > 0:
            out["storageTotalBytes"] = int(self.storage_total_bytes)
        if self.gl_vendor:
            out["glVendor"] = self.gl_vendor
        if self.gl_renderer:
            out["glRenderer"] = self.gl_renderer
        if self.gl_version:
            out["glVersion"] = self.gl_version
        if self.ram_total_kb and int(self.ram_total_kb) > 0:
            out["ramTotalKb"] = int(self.ram_total_kb)
        if self.session_cold_start_sec and int(self.session_cold_start_sec) > 0:
            out["coldStartSec"] = int(self.session_cold_start_sec)
        if sign_seq > 0:
            out["signSeq"] = int(sign_seq)
        return out


def upgrade_legacy_profile_dna(profile: DeviceProfile) -> DeviceProfile:
    """Deterministically populate any missing 10-group hardware DNA fields on a legacy `DeviceProfile`
    using `profile.openudid` as the cryptographic PRNG seed so the upgraded fields are 100% immutable."""
    from dataclasses import replace

    exp_dd = _legacy_density_bucket(profile.dpi)
    exp_dd_v2 = _density_v2_bucket(profile.dpi)
    if (
        profile.imei
        and profile.sim_serial_iccid
        and profile.mac_address
        and profile.hardware_serial
        and profile.build_fingerprint
    ):
        if profile.display_density != exp_dd or profile.display_density_v2 != exp_dd_v2:
            return replace(profile, display_density=exp_dd, display_density_v2=exp_dd_v2)
        return profile
    import hashlib
    import random as _random

    oem = select_authentic_oem_spec(model=profile.device_model)
    seed_bytes = hashlib.sha256((profile.openudid or "seed").encode("utf-8")).digest()
    rng = _random.Random(int.from_bytes(seed_bytes[:8], "big"))
    tac = rng.choice(oem.gsma_tacs)
    oui = rng.choice(oem.ieee_oui_prefixes)
    return replace(
        profile,
        display_density=exp_dd,
        display_density_v2=exp_dd_v2,
        device_product=profile.device_product or oem.product,
        device_code=profile.device_code or oem.device,
        soc_board=profile.soc_board or oem.soc_board,
        build_fingerprint=profile.build_fingerprint or oem.build_fingerprint,
        security_patch=profile.security_patch or oem.security_patch,
        gl_vendor=profile.gl_vendor or oem.gl_vendor,
        gl_renderer=profile.gl_renderer or oem.gl_renderer,
        gl_version=profile.gl_version or oem.gl_version,
        ram_total_kb=profile.ram_total_kb or oem.ram_total_kb,
        storage_total_bytes=profile.storage_total_bytes or oem.storage_total_bytes,
        imei=profile.imei or generate_luhn_imei(tac, rng=rng),
        sim_serial_iccid=profile.sim_serial_iccid or generate_luhn_iccid(profile.region, profile.mcc_mnc, rng=rng),
        mac_address=profile.mac_address or generate_oem_mac_address(oui, rng=rng),
        hardware_serial=profile.hardware_serial or generate_oem_hardware_serial(oem.serial_prefix, rng=rng),
        widevine_system_id=profile.widevine_system_id or oem.widevine_system_id,
        refresh_rate=profile.refresh_rate or oem.refresh_rate,
    )


@dataclass(frozen=True, slots=True)
class DeviceRegistrationResult:
    """Parsed credentials & trust flags returned by /service/2/device_register/."""

    device_id: str
    install_id: str
    cdid: str
    openudid: str
    bd_did: str = ""
    ssid: str = ""
    device_token: str = ""
    klink_egdi: str = ""
    x_tt_token: str = ""
    store_idc: str = ""
    store_country: str = ""
    cmpl_token: str = ""
    log_id: str = ""
    new_user: bool = False
    new_user_mode: bool = False
    server_time: int = 0
    raw_response: dict[str, Any] = field(default_factory=dict)


def _imu_chip_from_inventory(sensor_inventory: tuple[str, ...]) -> str:
    for entry in sensor_inventory:
        token = (entry or "").split()[0] if entry else ""
        if token.startswith(("LSM6", "ICM4", "BMI", "MPU", "BMA")):
            return token
    return "LSM6DSV16X"


def generate_realistic_device(
    region: str = "US",
    template_index: int | None = None,
    new_user_mode: int = 0,
    guest_mode: int = 0,
    proxy_url: str | None = None,
    seed: str | None = None,
    network_mode: str | None = None,
    carrier_hint: str | None = None,
    age_days: int = 0,
    *,
    probe_live: bool = False,
    now_ms: int | None = None,
) -> DeviceProfile:
    """Generate a coherent real-world Android device profile with 10-group OEM Hardware DNA.

    - If `seed` is provided (e.g. account_id or device slot name), all Tier-1 silicon hardware
      identifiers (`openudid`, `cdid`, `clientudid`, `google_aid`, `imei`, `sim_serial_iccid`,
      `mac_address`, `hardware_serial`) are derived deterministically via SHA-256 PRNG so the exact
      same physical phone is reproduced every time, while `apk_first_install_time` uses live
      `now_ms - install_jitter_ms` (fully deterministic when `now_ms` is specified).
    - If `proxy_url` contains an embedded ISO country, mobile carrier (`viettel`, `vinaphone`, `verizon`, ...),
      or mobile radio tag (`4g`, `5g`, `lte`, `mobile`), automatically aligns SIM carrier, MCC/MNC,
      timezone, language, Luhn ICCID, and radio access (`ac`/`ac2`/`access`) with the proxy.
    - If `age_days > 0` (e.g. 60 or 120 days), backdates `apk_first_install_time` by `age_days`,
      sets a realistic recent Google Play update timestamp `apk_last_update_time`, and sets
      `user_period=1` (`RangersAppLog` returning veteran user flag).
    """
    import hashlib
    import random as _random
    from .proxy_manager import MobileCarrierProxySynchronizer
    from .transport_pipeline import extract_region_from_proxy_url

    det_rng: _random.Random | None = None
    clean_seed = seed.strip() if isinstance(seed, str) else None
    if clean_seed:
        digest = hashlib.sha256(clean_seed.encode("utf-8")).digest()
        det_rng = _random.Random(int.from_bytes(digest[:8], "big"))

    reg = (
        extract_region_from_proxy_url(proxy_url, default_region=region)
        if proxy_url
        else (region or "US").strip().upper()
    )
    if reg == "UK":
        reg = "GB"
    if reg in _REGION_LOCALE_MAP:
        lang, tz_name, tz_offset, carrier, mcc_mnc, carrier_v2 = _REGION_LOCALE_MAP[reg]
    else:
        fallback_spec = MobileCarrierProxySynchronizer.match_carrier_spec(reg)
        reg = fallback_spec.region
        lang = fallback_spec.language
        tz_name = fallback_spec.tz_name
        tz_offset = fallback_spec.tz_offset
        carrier = fallback_spec.carrier_name
        mcc_mnc = fallback_spec.mcc_mnc
        carrier_v2 = fallback_spec.mcc
    access_val = "wifi"
    ac2_val = "wifi5g"
    if proxy_url or network_mode or carrier_hint or probe_live:
        net_prof = MobileCarrierProxySynchronizer.resolve_proxy_network_profile(
            proxy_url,
            default_region=reg,
            network_mode=network_mode,
            carrier_hint=carrier_hint,
            probe_live=probe_live,
        )
        reg = net_prof.region
        lang = net_prof.language
        tz_name = net_prof.tz_name
        tz_offset = net_prof.tz_offset
        carrier = net_prof.carrier
        mcc_mnc = net_prof.mcc_mnc
        carrier_v2 = net_prof.mcc
        access_val = net_prof.access
        ac2_val = net_prof.ac2

    if template_index is not None:
        oem = select_authentic_oem_spec(template_index=template_index)
    else:
        oem = select_oem_for_region(
            get_authentic_oem_pool(),
            reg,
            det_rng,
            fallback_chooser=secrets.choice,
        )

    # Avoid emulator constant 9774d56d682e549c (AbsDeviceParamsProvider.java:90)
    while True:
        if det_rng is not None:
            openudid = f"{det_rng.getrandbits(64):016x}"
        else:
            openudid = secrets.token_hex(8)
        if openudid != _EMULATOR_ANDROID_ID:
            break

    base_now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
    if det_rng is not None:
        clientudid = str(uuid.UUID(int=det_rng.getrandbits(128), version=4))
        cdid = str(uuid.UUID(int=det_rng.getrandbits(128), version=4))
        google_aid = str(uuid.UUID(int=det_rng.getrandbits(128), version=4))
        install_jitter_ms = det_rng.randint(60_000, 3_600_000)
        if age_days > 0:
            first_install_ms = base_now_ms - int(age_days * 86_400_000) - det_rng.randint(3_600_000, 43_200_000)
            update_days_ago = min(age_days, max(1, det_rng.randint(2, min(14, max(2, age_days)))))
            last_update_ms = base_now_ms - int(update_days_ago * 86_400_000)
        else:
            first_install_ms = base_now_ms - install_jitter_ms
            last_update_ms = first_install_ms
    else:
        clientudid = str(uuid.uuid4())
        cdid = str(uuid.uuid4())
        google_aid = str(uuid.uuid4())
        install_delta_ms = secrets.randbelow(3600_000) + 60_000
        if age_days > 0:
            first_install_ms = base_now_ms - int(age_days * 86_400_000) - (secrets.randbelow(43_200_000) + 3_600_000)
            update_days_ago = min(age_days, max(1, 2 + secrets.randbelow(min(12, max(1, age_days)))))
            last_update_ms = base_now_ms - int(update_days_ago * 86_400_000) - secrets.randbelow(3_600_000)
        else:
            first_install_ms = base_now_ms - install_delta_ms
            last_update_ms = first_install_ms

    user_period_val = 1 if age_days >= 7 else 0

    dpi = int(oem.dpi)
    web_ua = (
        f"Mozilla/5.0 (Linux; Android {oem.os_version}; {oem.model} Build/{oem.build_id}; wv) "
        f"AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/{oem.chrome_major} Mobile Safari/537.36"
    )
    tac = det_rng.choice(oem.gsma_tacs) if det_rng is not None else secrets.choice(oem.gsma_tacs)
    oui = det_rng.choice(oem.ieee_oui_prefixes) if det_rng is not None else secrets.choice(oem.ieee_oui_prefixes)
    sku_ram_kb, sku_storage_bytes = pick_retail_sku(oem, det_rng)
    return DeviceProfile(
        device_brand=oem.brand,
        device_manufacturer=oem.manufacturer,
        device_model=oem.model,
        os_version=oem.os_version,
        os_api=oem.os_api,
        width_px=int(oem.width_px),
        height_px=int(oem.height_px),
        dpi=dpi,
        display_density=_legacy_density_bucket(dpi),
        display_density_v2=_density_v2_bucket(dpi),
        rom=oem.build_id,
        rom_version=oem.build_incremental,
        openudid=openudid,
        clientudid=clientudid,
        cdid=cdid,
        google_aid=google_aid,
        apk_first_install_time=first_install_ms,
        web_ua=web_ua,
        region=reg,
        carrier_region=reg,
        sim_region=reg.lower(),
        carrier=carrier,
        mcc_mnc=mcc_mnc,
        carrier_region_v2=carrier_v2,
        language=lang,
        tz_name=tz_name,
        tz_offset=tz_offset,
        new_user_mode=new_user_mode,
        guest_mode=guest_mode,
        device_product=oem.product,
        device_code=oem.device,
        soc_board=oem.soc_board,
        build_fingerprint=oem.build_fingerprint,
        security_patch=oem.security_patch,
        gl_vendor=oem.gl_vendor,
        gl_renderer=oem.gl_renderer,
        gl_version=oem.gl_version,
        ram_total_kb=sku_ram_kb,
        storage_total_bytes=sku_storage_bytes,
        imei=generate_luhn_imei(tac, rng=det_rng),
        sim_serial_iccid=generate_luhn_iccid(reg, mcc_mnc, rng=det_rng),
        mac_address=generate_oem_mac_address(oui, rng=det_rng),
        hardware_serial=generate_oem_hardware_serial(oem.serial_prefix, rng=det_rng),
        widevine_system_id=oem.widevine_system_id,
        refresh_rate=oem.refresh_rate,
        imu_chip_name=_imu_chip_from_inventory(oem.sensor_inventory),
        access=access_val,
        ac2=ac2_val,
        kernel_version=oem.kernel_version,
        app_version=(active_spec := get_apk_version_spec(None)).app_version,
        sig_hash=active_spec.apk_sig_hash_md5,
        release_build=active_spec.release_build,
        apk_last_update_time=last_update_ms,
        user_period=user_period_val,
        device_age_days=max(0, int(age_days)),
    )


class TikTokDeviceRegistrar:
    """Executes /service/2/device_register/ and /service/2/app_alert_check/ with Unidbg."""

    def __init__(
        self,
        client: TikTokClient | None = None,
        log_host: str | None = None,
        use_unidbg: bool = True,
        sign_server: str | None = None,
        fallback_python: bool = True,
        *,
        sign_seq_provider: Callable[[], int] | None = None,
        sec_device_token_provider: Callable[[], str] | None = None,
    ) -> None:
        self.log_host = log_host.rstrip("/") if log_host else None
        self.use_unidbg = use_unidbg
        self.sign_server = sign_server
        self.fallback_python = fallback_python
        self.sign_seq_provider = sign_seq_provider
        self.sec_device_token_provider = sec_device_token_provider
        self.client = client or TikTokClient(
            use_unidbg=use_unidbg,
            sign_server=sign_server,
            fallback_python=fallback_python,
        )

    def _host_for(self, profile: DeviceProfile) -> str:
        return self.log_host or resolve_log_host(profile.region)

    @staticmethod
    def _format_ua(profile: DeviceProfile) -> str:
        spec = get_apk_version_spec(getattr(profile, "app_version", "") or None)
        if spec.app_version == "48.4.2":
            cronet_sp = spec.cronet_version.replace("_", " ")
            return (
                f"{spec.package_name}/{spec.version_code} "
                f"(Linux; U; Android {profile.os_version}; {profile.language}; "
                f"{profile.device_model}; Build/{profile.rom}; "
                f"Cronet/TTNetVersion:{cronet_sp} QuicVersion:{spec.quic_version})"
            )
        return (
            f"{spec.package_name}/{spec.version_code} "
            f"(Linux; U; Android {profile.os_version}; {profile.language}; "
            f"{profile.device_model}; Build/{profile.rom};tt-ok/{spec.tt_ok_version})"
        )

    def build_register_payload_dict(
        self,
        profile: DeviceProfile,
        now_ms: int | None = None,
        req_id: str | None = None,
        engine: str = "bdinstall",
    ) -> dict[str, Any]:
        """Build ss_app_log registration JSON matching MuMu bdinstall (X.drS) or OldImpl (X.dqo)."""
        ts_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        rid = req_id or str(uuid.uuid4())
        scale = profile.dpi / 160.0
        w_dp = round(profile.width_px / scale)
        h_dp = round(profile.height_px / scale)
        xdpi, ydpi = resolve_physical_screen_metrics(profile)
        phys_inches = math.hypot(profile.width_px / xdpi, profile.height_px / ydpi)
        logical_inches_v2 = math.hypot(profile.width_px / profile.dpi, profile.height_px / profile.dpi)

        custom_bundle: dict[str, Any] = {
            "is_foldable": profile.is_foldable,
            "screen_height_dp": h_dp,
            "priority_region": profile.region,
            "user_period": profile.user_period,
            "is_kids_mode": 0,
            "user_mode": -1,
            "screen_inches": phys_inches,
            "dark_mode_setting_value": 1,
            "apk_last_update_time": profile.effective_apk_last_update_time,
            "filter_warn": 0,
            "web_ua": profile.web_ua,
            "screen_inches_v2": logical_inches_v2,
            "screen_width_dp": w_dp,
        }

        header: dict[str, Any] = {
            "os": "Android",
            "os_version": profile.os_version,
            "os_api": profile.os_api,
            "device_model": profile.device_model,
            "device_brand": profile.device_brand,
            "device_manufacturer": profile.device_manufacturer,
            "cpu_abi": profile.cpu_abi,
            "density_dpi": profile.dpi,
            "display_density": profile.display_density,
            "resolution": profile.resolution_hxw,
            "access": profile.access or "wifi",
            "rom": profile.rom,
            "rom_version": profile.rom_version,
            "language": profile.language,
            "timezone": profile.tz_offset // 3600,
            "tz_name": profile.tz_name,
            "tz_offset": profile.tz_offset,
            "sim_region": profile.sim_region,
            "carrier": profile.carrier,
            "mcc_mnc": profile.mcc_mnc,
            "clientudid": profile.clientudid,
            "openudid": profile.openudid,
            "channel": "googleplay",
            "not_request_sender": profile.not_request_sender,
            "aid": self.client.aid,
            "release_build": resolve_spec_release_build(
                getattr(profile, "app_version", "") or None,
                profile.release_build,
            ),
            "custom": custom_bundle,
            "package": (reg_spec := get_apk_version_spec(getattr(profile, "app_version", "") or None)).package_name,
            "app_version": reg_spec.app_version,
            "app_version_minor": "",
            "version_code": reg_spec.version_code,
            "update_version_code": reg_spec.version_code,
            "manifest_version_code": reg_spec.manifest_version_code,
            "display_name": "TikTok",
            "sig_hash": profile.sig_hash or reg_spec.apk_sig_hash_md5,
            "cdid": profile.cdid,
            "device_platform": "android",
            "req_id": rid,
            "guest_mode": profile.guest_mode,
            "apk_first_install_time": profile.apk_first_install_time,
            "is_system_app": profile.is_system_app,
            "region": profile.region,
            "app_language": profile.language,
            "app_region": profile.region,
            "user_agent": self._format_ua(profile),
        }
        if profile.hardware_serial:
            header["build_serial"] = profile.hardware_serial
        if profile.sim_serial_iccid:
            header["sim_serial_number"] = [{"sim_serial_number": profile.sim_serial_iccid}]
        if profile.mac_address:
            header["mc"] = profile.mac_address
        if profile.build_fingerprint:
            header["rom_fingerprint"] = profile.build_fingerprint
        if profile.security_patch:
            header["security_patch"] = profile.security_patch
        if profile.soc_board:
            header["hardware"] = profile.soc_board

        if engine == "bdinstall":
            header.update(
                {
                    "display_density_v2": profile.display_density_v2,
                    "resolution_v2": profile.resolution_v2_hxw,
                    "ab_version": reg_spec.app_version,
                    "app_name": "musical_ly",
                    "tweaked_channel": getattr(profile, "channel", "") or reg_spec.channel,
                    "git_hash": reg_spec.git_hash,
                    "sdk_version_code": reg_spec.app_sdk_version_code,
                    "sdk_target_version": 30,
                    "sdk_version": reg_spec.app_sdk_version,
                    "sdk_flavor": "i18nInner",
                }
            )
        else:
            header.update(
                {
                    "git_hash": reg_spec.legacy_git_hash,
                    "sdk_target_version": 29,
                    "sdk_version": reg_spec.bd_did_sdk_version,
                    "sdk_flavor": "global",
                    "device_category": profile.device_category,
                }
            )

        if profile.scene:
            header["scene"] = profile.scene
        if profile.new_user_mode:
            header["new_user_mode"] = 1
        elif not profile.guest_mode:
            header["gaid_limited"] = profile.gaid_limited
            header["google_aid"] = profile.google_aid

        return {
            "magic_tag": "ss_app_log",
            "header": header,
            "_gen_time": ts_ms,
        }

    def build_applog_payload_dict(
        self,
        profile: DeviceProfile,
        *,
        device_id: str = "",
        install_id: str = "",
        events_v3: list[dict[str, Any]] | None = None,
        now_ms: int | None = None,
        has_session: bool = False,
        user_unique_id: str = "",
        ab_sdk_version: str = "",
    ) -> dict[str, Any]:
        return build_applog_payload(
            profile,
            aid=self.client.aid,
            device_id=device_id,
            install_id=install_id,
            events_v3=events_v3,
            now_ms=now_ms,
            has_session=has_session,
            user_unique_id=user_unique_id,
            ab_sdk_version=ab_sdk_version,
        )

    def _build_query_params(
        self,
        profile: DeviceProfile,
        now_s: int,
        now_ms: int,
        req_id: str,
        device_id: str = "",
        iid: str = "",
    ) -> list[tuple[str, str]]:
        """Build 45+ common query params matching exact MuMu bdinstall/SettingServiceImpl order."""
        params: list[tuple[str, str]] = [
            ("req_id", req_id),
            ("device_platform", "android"),
            ("os", "android"),
            ("ssmix", "a"),
            ("_rticket", str(now_ms)),
            ("cdid", profile.cdid),
            ("channel", "googleplay"),
            ("aid", str(self.client.aid)),
            ("app_name", "musical_ly"),
            ("version_code", (q_spec := get_apk_version_spec(getattr(profile, "app_version", "") or None)).short_version_code),
            ("version_name", q_spec.app_version),
            ("manifest_version_code", str(q_spec.manifest_version_code)),
            ("update_version_code", str(q_spec.version_code)),
            ("ab_version", q_spec.app_version),
            ("resolution", profile.resolution_wxh_star),
            ("dpi", str(profile.dpi)),
            ("device_type", profile.device_model),
            ("device_brand", profile.device_brand),
            ("language", profile.language),
            ("os_api", str(profile.os_api)),
            ("os_version", profile.os_version),
            ("ac", profile.access or "wifi"),
            ("is_pad", str(profile.is_pad)),
            ("current_region", profile.region),
            ("app_type", "normal"),
            ("sys_region", profile.region),
            ("last_install_time", str(profile.effective_apk_last_update_time // 1000)),
            ("mcc_mnc", profile.mcc_mnc),
            ("timezone_name", profile.tz_name),
            ("carrier_region_v2", profile.carrier_region_v2),
            ("residence", profile.region),
            ("app_language", profile.language),
            ("carrier_region", profile.carrier_region),
            ("ac2", profile.ac2 or "wifi5g"),
            ("uoo", str(profile.gaid_limited)),
            ("op_region", profile.region),
            ("timezone_offset", str(profile.tz_offset)),
            ("build_number", q_spec.app_version),
            ("host_abi", profile.cpu_abi),
            ("locale", profile.language),
            ("region", profile.region),
            ("ts", str(now_s)),
        ]
        if iid:
            params.append(("iid", iid))
        if device_id:
            params.append(("device_id", device_id))
        params.extend(
            [
                ("openudid", profile.openudid),
                ("okhttp_version", "4.2.195.8-tiktok"),
                ("use_store_region_cookie", "1"),
            ]
        )
        return params

    def _build_api_query_params(
        self,
        profile: DeviceProfile,
        now_s: int,
        now_ms: int,
        device_id: str = "",
        iid: str = "",
        account_region: str = "",
    ) -> list[tuple[str, str]]:
        """Build 43 common query params in exact MuMu v36.5.4 TTNet API order."""
        eff_region = profile.region
        eff_account_region = account_region or eff_region
        params: list[tuple[str, str]] = []
        if iid:
            params.append(("iid", iid))
        if device_id:
            params.append(("device_id", device_id))
        params.extend(
            [
                ("ac", profile.access or "wifi"),
                ("channel", "googleplay"),
                ("aid", str(self.client.aid)),
                ("app_name", "musical_ly"),
                ("version_code", (a_spec := get_apk_version_spec(getattr(profile, "app_version", "") or None)).short_version_code),
                ("version_name", a_spec.app_version),
                ("device_platform", "android"),
                ("os", "android"),
                ("ab_version", a_spec.app_version),
                ("ssmix", "a"),
                ("device_type", profile.device_model),
                ("device_brand", profile.device_brand),
                ("language", profile.language),
                ("os_api", str(profile.os_api)),
                ("os_version", profile.os_version),
                ("openudid", profile.openudid),
                ("manifest_version_code", str(a_spec.manifest_version_code)),
                ("resolution", profile.resolution_wxh_star),
                ("dpi", str(profile.dpi)),
                ("update_version_code", str(a_spec.version_code)),
                ("_rticket", str(now_ms)),
                ("is_pad", str(profile.is_pad)),
                ("app_type", "normal"),
                ("sys_region", eff_region),
                ("last_install_time", str(profile.effective_apk_last_update_time // 1000)),
                ("mcc_mnc", profile.mcc_mnc),
                ("timezone_name", profile.tz_name),
                ("carrier_region_v2", profile.carrier_region_v2),
                ("account_region", eff_account_region),
                ("app_language", profile.language),
                ("carrier_region", profile.carrier_region),
                ("ac2", profile.ac2 or "wifi5g"),
                ("uoo", str(profile.gaid_limited)),
                ("op_region", eff_region),
                ("timezone_offset", str(profile.tz_offset)),
                ("build_number", a_spec.app_version),
                ("host_abi", profile.cpu_abi),
                ("locale", profile.language),
                ("region", eff_region),
                ("ts", str(now_s)),
                ("cdid", profile.cdid),
            ]
        )
        return params

    def prepare_register_request(
        self,
        profile: DeviceProfile,
        ts: int | None = None,
        encrypt_body: bool = True,
        engine: str = "bdinstall",
        device_id: str = "",
        install_id: str = "",
    ) -> dict[str, Any]:
        """Build /service/2/device_register/ request, compute X-SS-STUB, and sign via Unidbg."""
        anchor = TemporalAnchor.now(ts_sec=ts, sub_ms=123 if ts is not None else None)
        now_s = anchor.epoch_sec
        now_ms = anchor.epoch_ms
        req_id = str(uuid.uuid4())
        payload_dict = self.build_register_payload_dict(
            profile, now_ms=now_ms, req_id=req_id, engine=engine
        )
        if device_id:
            payload_dict["header"]["device_id"] = device_id
        if install_id:
            payload_dict["header"]["install_id"] = install_id
        raw_str = json.dumps(payload_dict, separators=(",", ":"))
        raw_bytes = raw_str.encode("utf-8")

        params = self._build_query_params(
            profile, now_s, now_ms, req_id=req_id, device_id=device_id, iid=install_id
        )
        if encrypt_body:
            params = [("tt_data", "a"), *params]
            body_bytes, _ = maybe_encrypt_body(
                raw_bytes,
                encrypt=True,
                use_unidbg=self.use_unidbg,
                ttencrypt_url=self.client.ttencrypt_url,
                fallback_python=self.fallback_python,
                os_api=profile.os_api,
            )
            content_type = "application/octet-stream;tt-data=a"
            sign_data = ""
        else:
            body_bytes = raw_bytes
            content_type = "application/json; charset=utf-8"
            sign_data = raw_str

        stub = compute_x_ss_stub(body_bytes)
        url = self.client.build_url(f"{self._host_for(profile)}/service/2/device_register/", params)
        ua = self._format_ua(profile)
        cur_seq = int(self.sign_seq_provider()) if self.sign_seq_provider is not None else 1
        sec_tok = (self.sec_device_token_provider() or "").strip() if self.sec_device_token_provider is not None else ""
        unidbg_prof = profile.to_unidbg_device_profile(
            device_id=device_id,
            install_id=install_id,
            has_session=False,
            sign_seq=max(1, cur_seq),
        )
        dna_seed = int(profile.hardware_dna_hash[:8], 16)
        cold_offset = 1 + (dna_seed % 5)
        cold_s = (
            int(profile.session_cold_start_sec)
            if int(getattr(profile, "session_cold_start_sec", 0) or 0) > 0
            else max(1, now_s - cold_offset)
        )
        unidbg_prof["coldStartSec"] = cold_s
        unidbg_prof["uptimeSec"] = 900 + (dna_seed % 6300)
        unidbg_prof["requestTimestampMs"] = now_ms
        if sec_tok:
            unidbg_prof["secDeviceToken"] = sec_tok
        net_hdrs = format_cronet_network_headers(rtt_ms=38, access=profile.access or "wifi")
        has_both_ids = bool(device_id and install_id)
        req_tag_n = 0 if has_both_ids else 1
        pre_headers = {
            "content-type": content_type,
            "accept": "application/json",
            "accept-encoding": "gzip",
            "passport-sdk-version": "6030790",
            "rpc-persist-pyxis-policy-v-tnc": "1",
            "sdk-version": "2",
            "user-agent": ua,
            "x-metasec-event-source": "native",
            "x-metasec-pns-event-id": str(uuid.uuid4()),
            "x-ss-dp": str(self.client.aid),
            "x-ss-req-ticket": anchor.rticket_str,
            "x-ss-stub": stub,
            "x-tt-dm-status": "login=0;ct=0;rt=7",
            "x-tt-pba-enable": "1",
            "x-tt-request-tag": f"t=0;n={req_tag_n}",
            "x-tt-store-region": profile.region.lower(),
            "x-tt-store-region-src": "did",
            "x-tt-trace-id": generate_tiktok_trace_id(device_id=device_id, aid=self.client.aid),
            "x-vc-bdturing-sdk-version": "2.3.8.i18n",
            **net_hdrs,
        }
        sig_headers = sign_request(
            url,
            stub=stub,
            device_id=device_id,
            iid=install_id,
            aid=self.client.aid,
            khronos=now_s,
            use_unidbg=self.use_unidbg,
            sign_server=self.sign_server,
            fallback_python=self.fallback_python,
            data=sign_data,
            user_agent=ua,
            device_profile=unidbg_prof,
            sec_device_token=sec_tok,
            headers=pre_headers,
        )
        headers = {**pre_headers, **sig_headers}
        return {
            "method": "POST",
            "url": url,
            "headers": serialize_canonical_headers(headers),
            "body": body_bytes,
            "body_encrypted": encrypt_body,
            "raw_payload": payload_dict,
            "unidbg_device_profile": unidbg_prof,
        }

    def parse_register_response(
        self,
        raw_bytes: bytes,
        fallback_openudid: str = "",
        response_headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> DeviceRegistrationResult:
        """Decrypt (if tc-framed) and extract device_id, install_id, bd_did, cdid, ssid, device_token, store_idc."""
        if not raw_bytes:
            return DeviceRegistrationResult("", "", "", fallback_openudid)
        if raw_bytes[:2] == b"tc":
            data = json.loads(tt_decrypt(raw_bytes).decode("utf-8"))
        else:
            data = json.loads(raw_bytes.decode("utf-8"))

        low_hdrs = {k.lower(): v for k, v in (response_headers or {}).items()}
        ck = cookies or {}
        did = str(data.get("device_id_str") or data.get("device_id") or "")
        iid = str(data.get("install_id_str") or data.get("install_id") or "")
        if did == "0":
            did = ""
        if iid == "0":
            iid = ""
        cdid = str(data.get("cd") or data.get("cdid") or "")
        ssid = str(data.get("ssid") or ck.get("ssid") or "")
        store_idc = str(
            low_hdrs.get("x-tt-store-idc")
            or ck.get("store-idc")
            or data.get("store_idc")
            or ""
        )
        store_country = str(
            low_hdrs.get("x-tt-store-region")
            or ck.get("store-country-code")
            or data.get("store_country")
            or ""
        )
        x_tt_token = str(low_hdrs.get("x-tt-token") or data.get("x_tt_token") or "")
        log_id = str(low_hdrs.get("x-tt-logid") or low_hdrs.get("x-tt-log-id") or "")
        return DeviceRegistrationResult(
            device_id=did,
            install_id=iid,
            cdid=cdid,
            openudid=str(data.get("openudid") or fallback_openudid),
            bd_did=str(data.get("bd_did") or ""),
            ssid=ssid,
            device_token=str(data.get("device_token") or ""),
            klink_egdi=str(data.get("klink_egdi") or ""),
            x_tt_token=x_tt_token,
            store_idc=store_idc,
            store_country=store_country,
            cmpl_token=str(ck.get("cmpl_token") or data.get("cmpl_token") or ""),
            log_id=log_id,
            new_user=bool(data.get("new_user")),
            new_user_mode=bool(data.get("new_user_mode")),
            server_time=int(data.get("server_time") or 0),
            raw_response=data,
        )

    def build_activate_device_url(
        self,
        profile: DeviceProfile,
        device_id: str,
        install_id: str,
        *,
        now_s: int,
        now_ms: int,
        req_id: str | None = None,
        host: str | None = None,
    ) -> str:
        import urllib.parse

        rid = req_id or str(uuid.uuid4())
        base_host = (host or self._host_for(profile)).rstrip("/")
        common_params = self._build_query_params(
            profile, now_s, now_ms, req_id=rid, device_id=device_id, iid=install_id
        )
        first_inst_ms = int(profile.apk_first_install_time)
        if 0 < first_inst_ms < 10_000_000_000:
            first_inst_ms *= 1000
        boot_ms = max(1_700_000_000_000, first_inst_ms - 152_176_849)
        inner_params = [
            *common_params,
            ("google_aid", profile.google_aid),
            ("gaid_limited", str(profile.gaid_limited)),
            ("timezone", f"{profile.tz_offset / 3600.0:.1f}"),
            ("carrier", profile.carrier),
            ("sim_region", (profile.sim_region or profile.region).lower()),
            ("custom_bt", str(boot_ms)),
        ]
        raw_url = self.client.build_url(f"{base_host}/service/2/app_alert_check/", inner_params)
        packed_url = encode_dd6_tt_info_url(
            raw_url,
            use_gzip=False,
            encrypt=False,
            android_b64_wrap=True,
        )
        parsed = urllib.parse.urlsplit(packed_url)
        outer_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        existing_keys = {k for k, _ in outer_pairs}
        for k, v in common_params:
            if k != "req_id" and k not in existing_keys and v:
                outer_pairs.append((k, v))
                existing_keys.add(k)
        return self.client.build_url(f"{base_host}/service/2/app_alert_check/", outer_pairs)

    def _build_activate_headers(
        self,
        profile: DeviceProfile,
        *,
        device_id: str,
        install_id: str,
        ua: str,
        rticket_str: str,
        sig_headers: dict[str, str] | None = None,
    ) -> dict[str, str]:
        req_tag_n = 0 if (device_id and install_id) else 1
        raw_headers = {
            "accept": "application/json",
            "accept-encoding": "gzip",
            "passport-sdk-version": "6030790",
            "rpc-persist-pyxis-policy-v-tnc": "1",
            "sdk-version": "2",
            "user-agent": ua,
            "x-metasec-event-source": "native",
            "x-metasec-pns-event-id": str(uuid.uuid4()),
            "x-ss-dp": str(self.client.aid),
            "x-ss-req-ticket": rticket_str,
            "x-tt-dm-status": "login=0;ct=0;rt=7",
            "x-tt-pba-enable": "1",
            "x-tt-request-tag": f"t=0;n={req_tag_n}",
            "x-tt-store-region": profile.region.lower(),
            "x-tt-store-region-src": "did",
            "x-tt-trace-id": generate_tiktok_trace_id(device_id=device_id, aid=self.client.aid),
            "x-vc-bdturing-sdk-version": "2.3.8.i18n",
            **format_cronet_network_headers(rtt_ms=36, access=profile.access or "wifi"),
            **(sig_headers or {}),
        }
        return serialize_canonical_headers(raw_headers)

    def prepare_activate_request(
        self,
        profile: DeviceProfile,
        device_id: str,
        install_id: str,
        *,
        host: str | None = None,
        anchor: TemporalAnchor | None = None,
    ) -> dict[str, Any]:
        act_anchor = anchor if anchor is not None else TemporalAnchor.now()
        now_s, now_ms = act_anchor.epoch_sec, act_anchor.epoch_ms
        url = self.build_activate_device_url(profile, device_id, install_id, now_s=now_s, now_ms=now_ms, host=host)
        ua = self._format_ua(profile)
        cur_seq = int(self.sign_seq_provider()) if self.sign_seq_provider is not None else 2
        sec_tok = (self.sec_device_token_provider() or "").strip() if self.sec_device_token_provider is not None else ""
        act_prof = profile.to_unidbg_device_profile(
            device_id=device_id, install_id=install_id, has_session=False, sign_seq=max(1, cur_seq)
        )
        dna_seed = int(profile.hardware_dna_hash[:8], 16)
        act_offset = 2 + (dna_seed % 5)
        act_prof["coldStartSec"] = (
            int(profile.session_cold_start_sec)
            if int(getattr(profile, "session_cold_start_sec", 0) or 0) > 0
            else max(1, now_s - act_offset)
        )
        act_prof["uptimeSec"] = 900 + (dna_seed % 6300) + 1
        act_prof["requestTimestampMs"] = now_ms
        if sec_tok:
            act_prof["secDeviceToken"] = sec_tok
        pre_hdrs = self._build_activate_headers(
            profile, device_id=device_id, install_id=install_id,
            ua=ua, rticket_str=act_anchor.rticket_str, sig_headers=None,
        )
        sig_headers = sign_request(
            url, device_id=device_id, iid=install_id, aid=self.client.aid, khronos=now_s,
            use_unidbg=self.use_unidbg, sign_server=self.sign_server, fallback_python=self.fallback_python,
            user_agent=ua, device_profile=act_prof, sec_device_token=sec_tok, headers=pre_hdrs,
        )
        hdrs = serialize_canonical_headers({**pre_hdrs, **sig_headers})
        return {"method": "GET", "url": url, "headers": hdrs, "body": b""}

    def activate_device(self, profile: DeviceProfile, device_id: str, install_id: str) -> dict[str, Any]:
        """Step 2 (C106810duH.java:11): GET /service/2/app_alert_check/ to activate device."""
        req = self.prepare_activate_request(profile, device_id, install_id)
        resp = self.client.execute(req)
        return resp.json_data if resp.json_data is not None else {"status_code": resp.status_code, "raw": resp.body.decode("utf-8", errors="replace")}

    def register_device(
        self,
        profile: DeviceProfile,
        activate: bool = True,
        encrypt_body: bool = True,
    ) -> DeviceRegistrationResult:
        """Send live /service/2/device_register/ (+ optional /service/2/app_alert_check/) and bind IDs."""
        req = self.prepare_register_request(profile, encrypt_body=encrypt_body)
        resp = self.client.execute(req)
        resp_hdrs = {str(k): str(v) for k, v in (resp.headers or {}).items()}
        cookies = self.client.export_cookies()
        result = self.parse_register_response(
            resp.body,
            fallback_openudid=profile.openudid,
            response_headers=resp_hdrs,
            cookies=cookies,
        )
        if result.device_id and result.install_id:
            self.client.device_id = result.device_id
            self.client.iid = result.install_id
            if activate:
                alert_resp = self.activate_device(profile, result.device_id, result.install_id)
                result.raw_response["app_alert_check"] = alert_resp
        return result


def main() -> int:
    parser = argparse.ArgumentParser(description="TikTok v36.5.4 New Device Registration CLI")
    parser.add_argument("--region", default="US", help="Region code (US, VN, GB, BR, MX)")
    parser.add_argument("--engine", default="bdinstall", choices=("bdinstall", "old"))
    parser.add_argument("--encrypt", action="store_true", default=True, help="Encrypt body with native libEncryptor (tt_data=a)")
    parser.add_argument("--no-encrypt", dest="encrypt", action="store_false", help="Disable libEncryptor (dev testing only)")
    parser.add_argument("--proxy-file", default="", help="Path to UTF-8 file containing single-line proxy URL")
    parser.add_argument("--require-proxy", action="store_true", help="Fail closed if no proxy URL was provided")
    parser.add_argument("--live", action="store_true", help="Send live request to TikTok log-va server")
    args = parser.parse_args()

    raw_proxy: str | None = None
    if str(getattr(args, "proxy_file", "") or "").strip():
        pf = Path(str(args.proxy_file))
        raw_proxy = pf.read_text(encoding="utf-8-sig").strip()
        if not raw_proxy:
            raise SystemExit(f"proxy-file is empty: {pf}")
    require_proxy = bool(getattr(args, "require_proxy", False)) or (
        os.environ.get("TIKTOK_REQUIRE_PROXY", "").strip() == "1"
    )
    if args.live and require_proxy and not raw_proxy:
        raise SystemExit("Proxy required (--proxy-file) for live registration when --require-proxy or TIKTOK_REQUIRE_PROXY=1 is set")

    profile = generate_realistic_device(region=args.region, proxy_url=raw_proxy)
    registrar = TikTokDeviceRegistrar()
    if raw_proxy:
        registrar.client.set_proxy(raw_proxy)
    if args.live:
        res = registrar.register_device(profile, encrypt_body=args.encrypt)
        print(json.dumps({"profile": asdict(profile), "result": asdict(res)}, indent=2, ensure_ascii=False))
    else:
        req = registrar.prepare_register_request(profile, encrypt_body=args.encrypt, engine=args.engine)
        out = {
            "url": req["url"],
            "headers": req["headers"],
            "body_len": len(req["body"]),
            "body_encrypted": req["body_encrypted"],
            "payload_flags": {
                k: req["raw_payload"]["header"].get(k)
                for k in (
                    "sdk_version", "sdk_flavor", "sdk_target_version", "git_hash",
                    "release_build", "resolution", "display_density", "display_density_v2",
                    "sig_hash", "carrier", "mcc_mnc", "is_system_app", "guest_mode",
                    "gaid_limited", "apk_first_install_time", "openudid",
                )
            },
            "custom_keys": sorted(req["raw_payload"]["header"]["custom"].keys()),
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
