"""TikTok v36.5.4 Deep Hardware DNA, 10-Group Collector Matrix, and Anti-Akamai Wire Primitives.

Distilled from:
1. `D:\\Androiky\\sdk\\python\\androiky_sdk`:
   - `authentic_device_database.py` (Ground-Truth OEM Stock ROM Specifications)
   - `tiktok_device_fingerprint_matrix.py` (10-Group Collector Matrix, 200+ native probe points)
   - `tiktok_argus_telemetry_injector.py` (6-DoF natural hand tilt gravity vector & Protobuf Argus frame)
   - `tiktok_carrier_resolver.py` (ITU-T E.118 Luhn ICCID & regional SIM profile generator)
   - `tiktok_custom_hardware_builder.py` (GSMA TAC Luhn IMEI & IEEE OUI MAC generator)
2. Direct `com.zhiliaoapp.musically@36.5.4@arm64-v8a.apk` DEX & native verification:
   - `libmetasec_ov.so` (`ms.bd.o.b2` collector opcodes & `X-Argus` hardware protobuf tags)
   - `libsscronet.so` (`x-net-info`, `x-tt-network-quality`, `TemporalAnchor` Δt=0ms synchronization)
   - `X/C106584dqd.java`, `X/C106635drS.java`, `X/DC1.java` (bdinstall registration bundle)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import math
import secrets
import struct
import time
from typing import Any, Final

from .oem_catalog import (
    EXTENDED_BRAND_TAC_OUI,
    EXTENDED_SOC_HARDWARE_PROFILES,
    SOC_BOARD_ALTERNATE_RENDERERS,
    chrome_major_for_release,
    default_kernel_for_soc,
    is_generic_treble_token,
    is_production_fingerprint,
    load_oem_catalog_specs,
)


# ============================================================================
# 1. LUHN IMEI (GSMA TAC), LUHN ICCID (E.118), IEEE OUI MAC & OEM SERIAL
# ============================================================================

def calculate_luhn_check_digit(digits_str: str) -> int:
    """Compute ISO/IEC 7812 / ITU-T E.118 Luhn check digit for a numeric prefix."""
    digits = [int(c) for c in digits_str if c.isdigit()]
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:
            doubled = d * 2
            total += (doubled - 9) if doubled > 9 else doubled
        else:
            total += d
    return (10 - (total % 10)) % 10


def verify_luhn(number_str: str) -> bool:
    """Verify whether a numeric string (IMEI or ICCID) satisfies the Luhn checksum."""
    clean = "".join(c for c in number_str if c.isdigit())
    if len(clean) < 14:
        return False
    expected = calculate_luhn_check_digit(clean[:-1])
    return int(clean[-1]) == expected


def generate_luhn_imei(tac_prefix: str = "35472911", rng: Any | None = None) -> str:
    """Generate a 15-digit GSMA TAC-valid Luhn IMEI (optionally seeded via `rng`)."""
    tac = "".join(c for c in tac_prefix if c.isdigit())[:8].ljust(8, "0")
    val = rng.randint(0, 999_999) if rng is not None else secrets.randbelow(1_000_000)
    snr = f"{val:06d}"
    base14 = f"{tac}{snr}"
    return f"{base14}{calculate_luhn_check_digit(base14)}"


def generate_luhn_iccid(country_code: str = "US", mcc_mnc: str = "310260", rng: Any | None = None) -> str:
    """Generate a 20-digit ITU-T E.118 Luhn-valid SIM ICCID (`89...`, optionally seeded via `rng`)."""
    cc = country_code.strip().upper()
    e118_Map = {
        "US": "01", "CA": "01", "VN": "84", "GB": "44", "BR": "55",
        "MX": "52", "DE": "49", "FR": "33", "JP": "81", "KR": "82",
        "SG": "65", "TH": "66", "ID": "62", "MY": "60", "PH": "63",
        "IN": "91", "AU": "61", "TR": "90", "SA": "966", "PK": "92",
    }
    cc_digits = e118_Map.get(cc, "01")
    mnc_digits = "".join(c for c in mcc_mnc[3:] if c.isdigit()) or "01"
    prefix = f"89{cc_digits}{mnc_digits}"
    rem_len = max(1, 19 - len(prefix))
    rand_tail = "".join(
        str(rng.randint(0, 9) if rng is not None else secrets.randbelow(10))
        for _ in range(rem_len)
    )
    base19 = (prefix + rand_tail)[:19]
    return f"{base19}{calculate_luhn_check_digit(base19)}"


def generate_oem_mac_address(oui_prefix: str = "C0:B8:83", rng: Any | None = None) -> str:
    """Generate an IEEE OUI-valid Wi-Fi MAC address matching the OEM hardware vendor."""
    parts = [p.strip().upper() for p in oui_prefix.split(":") if len(p.strip()) == 2][:3]
    while len(parts) < 3:
        b = rng.randint(0, 255) if rng is not None else secrets.randbelow(256)
        parts.append(f"{b:02X}")
    tail = [
        f"{(rng.randint(0, 255) if rng is not None else secrets.randbelow(256)):02X}"
        for _ in range(3)
    ]
    return ":".join(parts + tail)


def generate_oem_hardware_serial(serial_prefix: str = "R58N", length: int = 11, rng: Any | None = None) -> str:
    """Generate an OEM-authentic `ro.serialno` string (e.g. Samsung R58N..., Xiaomi 549a...)."""
    alphabet = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    rem = max(4, length - len(serial_prefix))
    suffix = "".join(
        (rng.choice(alphabet) if rng is not None else secrets.choice(alphabet))
        for _ in range(rem)
    )
    return f"{serial_prefix}{suffix}"


def compute_hardware_dna_hash(profile: Any) -> str:
    """Compute an immutable 64-char SHA-256 cryptographic digest of a device's physical silicon identity.

    Covers all Tier-1 factory-burned invariants that MUST NEVER change across the device's lifetime
    (even across `pm clear` / app reinstalls or physical SIM card swaps):
      `brand`, `manufacturer`, `model`, `product`, `device_code`, `soc_board`,
      `build_fingerprint`, `imei`, `mac_address`, `hardware_serial`,
      `widevine_system_id`, `openudid`, `google_aid`, `width_px`, `height_px`, `dpi`.
    Note: Removable SIM card (`sim_serial_iccid`, `mcc_mnc`, `carrier`) is tracked in `compute_sim_dna_hash()`
    so a physical phone can switch mobile proxies / SIM cards without corrupting its silicon identity.
    """
    canonical = "|".join([
        str(getattr(profile, "device_brand", "")),
        str(getattr(profile, "device_manufacturer", "")),
        str(getattr(profile, "device_model", "")),
        str(getattr(profile, "device_product", "")),
        str(getattr(profile, "device_code", "")),
        str(getattr(profile, "soc_board", "")),
        str(getattr(profile, "build_fingerprint", "")),
        str(getattr(profile, "imei", "")),
        str(getattr(profile, "mac_address", "")),
        str(getattr(profile, "hardware_serial", "")),
        str(getattr(profile, "widevine_system_id", "")),
        str(getattr(profile, "openudid", "")),
        str(getattr(profile, "google_aid", "")),
        str(getattr(profile, "width_px", 0)),
        str(getattr(profile, "height_px", 0)),
        str(getattr(profile, "dpi", 0)),
    ])
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_sim_dna_hash(profile: Any) -> str:
    """Compute a 64-char SHA-256 digest of the removable SIM card & mobile radio state bound to the proxy."""
    canonical = "|".join([
        str(getattr(profile, "region", "")),
        str(getattr(profile, "carrier_region", "")),
        str(getattr(profile, "sim_region", "")),
        str(getattr(profile, "carrier", "")),
        str(getattr(profile, "mcc_mnc", "")),
        str(getattr(profile, "carrier_region_v2", "")),
        str(getattr(profile, "sim_serial_iccid", "")),
        str(getattr(profile, "access", "wifi")),
        str(getattr(profile, "ac2", "wifi5g")),
    ])
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ============================================================================
# 2. GROUND-TRUTH OEM STOCK ROM SPECIFICATIONS (ANDROID 13 / 14 FLAGSHIPS)
# ============================================================================

@dataclass(frozen=True, slots=True)
class AuthenticOemSpec:
    """Ground-truth stock ROM hardware specification verified against factory dumps."""

    brand: str
    manufacturer: str
    model: str
    product: str
    device: str
    soc_board: str
    soc_manufacturer: str
    cpuinfo_hardware: str
    os_version: str
    os_api: int
    build_id: str
    build_incremental: str
    build_fingerprint: str
    security_patch: str
    kernel_version: str
    gl_vendor: str
    gl_renderer: str
    gl_version: str
    vulkan_vendor_id: int
    vulkan_device_name: str
    width_px: int
    height_px: int
    dpi: int
    xdpi: float
    ydpi: float
    refresh_rate: float
    ram_total_kb: int
    storage_total_bytes: int
    ufs_cid: str
    widevine_system_id: str
    touchscreen_driver: str
    hardware_video_decoder: str
    battery_design_uah: int
    chrome_major: str
    gsma_tacs: tuple[str, ...]
    ieee_oui_prefixes: tuple[str, ...]
    serial_prefix: str
    sensor_inventory: tuple[str, ...]


AUTHENTIC_OEM_SPECS: Final[tuple[AuthenticOemSpec, ...]] = (
    AuthenticOemSpec(
        brand="google",
        manufacturer="Google",
        model="Pixel 7",
        product="panther",
        device="panther",
        soc_board="gs201",
        soc_manufacturer="Google",
        cpuinfo_hardware="Google Tensor G2 (GS201)",
        os_version="13",
        os_api=33,
        build_id="TQ3A.230901.001",
        build_incremental="10750268",
        build_fingerprint="google/panther/panther:13/TQ3A.230901.001/10750268:user/release-keys",
        security_patch="2023-09-05",
        kernel_version="Linux version 5.10.157-android13-4-00003-g661b12e4f0a8-ab10550360 (build-user@build-host) #1 SMP PREEMPT",
        gl_vendor="ARM",
        gl_renderer="Mali-G710",
        gl_version="OpenGL ES 3.2 v1.r38p1-01eac0",
        vulkan_vendor_id=0x13B5,
        vulkan_device_name="Mali-G710",
        width_px=1080,
        height_px=2400,
        dpi=420,
        xdpi=416.25,
        ydpi=417.50,
        refresh_rate=90.0,
        ram_total_kb=7_894_120,
        storage_total_bytes=128_000_000_000,
        ufs_cid="1ce0014b4c5544473455310113",
        widevine_system_id="24891",
        touchscreen_driver="fts_ts",
        hardware_video_decoder="c2.exynos.hevc.decoder",
        battery_design_uah=4_355_000,
        chrome_major="126.0.6478.134",
        gsma_tacs=("35674353", "35549649", "35118557"),
        ieee_oui_prefixes=("F4:F5:D8", "3C:28:6D", "A4:77:33"),
        serial_prefix="2A091FDH2",
        sensor_inventory=(
            "LSM6DSR Accelerometer",
            "LSM6DSR Gyroscope",
            "MMC56X3X Magnetometer",
            "TMD3719 Ambient Light",
            "BMP580 Barometer",
        ),
    ),
    AuthenticOemSpec(
        brand="samsung",
        manufacturer="samsung",
        model="SM-S928B",
        product="e3qxxx",
        device="e3q",
        soc_board="pineapple",
        soc_manufacturer="QTI",
        cpuinfo_hardware="Qualcomm Technologies, Inc PINEAPPLE",
        os_version="14",
        os_api=34,
        build_id="UP1A.231005.007",
        build_incremental="S928BXXU1AXB5",
        build_fingerprint="samsung/e3qxxx/e3q:14/UP1A.231005.007/S928BXXU1AXB5:user/release-keys",
        security_patch="2024-02-01",
        kernel_version="Linux version 6.1.57-android14-11-28540219-abS928BXXU1AXB5 (oe-user@oe-host) #1 SMP PREEMPT",
        gl_vendor="Qualcomm",
        gl_renderer="Adreno (TM) 750",
        gl_version="OpenGL ES 3.2 V@0746.0 (GIT@92e52c8711, Ia8129612)",
        vulkan_vendor_id=0x5143,
        vulkan_device_name="Adreno (TM) 750",
        width_px=1080,
        height_px=2340,
        dpi=450,
        xdpi=449.70,
        ydpi=450.25,
        refresh_rate=120.0,
        ram_total_kb=11_814_420,
        storage_total_bytes=256_000_000_000,
        ufs_cid="1ce00153534447385432550208",
        widevine_system_id="22594",
        touchscreen_driver="sec_ts",
        hardware_video_decoder="c2.qti.hevc.decoder",
        battery_design_uah=5_000_000,
        chrome_major="127.0.6533.103",
        gsma_tacs=("35046888", "35152194", "35489271"),
        ieee_oui_prefixes=("00:16:6C", "28:39:5E", "E4:FA:ED"),
        serial_prefix="R5CW2",
        sensor_inventory=(
            "LSM6DSO Accelerometer",
            "LSM6DSO Gyroscope",
            "AK09918C Magnetometer",
            "TCS3701 Light Sensor",
            "LPS22DF Barometer",
        ),
    ),
    AuthenticOemSpec(
        brand="Xiaomi",
        manufacturer="Xiaomi",
        model="2210132G",
        product="fuxi_global",
        device="fuxi",
        soc_board="kalama",
        soc_manufacturer="QTI",
        cpuinfo_hardware="Qualcomm Technologies, Inc KALAMA",
        os_version="13",
        os_api=33,
        build_id="MIUI-V14.0.22.0.TMBEUXM",
        build_incremental="miui_FUXIEEAGlobal_V14.0.22.0.TMBEUXM",
        build_fingerprint="Xiaomi/fuxi_global/fuxi:13/TKQ1.220905.001/V14.0.22.0.TMBEUXM:user/release-keys",
        security_patch="2023-10-01",
        kernel_version="Linux version 5.15.78-android13-8-00001-g918273645abc (builder@pangu-build) #1 SMP PREEMPT",
        gl_vendor="Qualcomm",
        gl_renderer="Adreno (TM) 740",
        gl_version="OpenGL ES 3.2 V@0676.12 (GIT@54c028a991, I726a8b21)",
        vulkan_vendor_id=0x5143,
        vulkan_device_name="Adreno (TM) 740",
        width_px=1080,
        height_px=2400,
        dpi=440,
        xdpi=419.50,
        ydpi=419.00,
        refresh_rate=120.0,
        ram_total_kb=7_742_960,
        storage_total_bytes=256_000_000_000,
        ufs_cid="90014a48434738613401552210",
        widevine_system_id="21940",
        touchscreen_driver="goodix_ts",
        hardware_video_decoder="c2.qti.hevc.decoder",
        battery_design_uah=4_500_000,
        chrome_major="124.0.6367.179",
        gsma_tacs=("86742906", "86914205", "86104906"),
        ieee_oui_prefixes=("C0:B8:83", "04:CF:8C", "50:EC:50"),
        serial_prefix="549A8",
        sensor_inventory=(
            "ICM42688 Accelerometer",
            "ICM42688 Gyroscope",
            "AK09919C Magnetometer",
            "TCS3701 Ambient Light",
            "ICP10101 Barometer",
        ),
    ),
    AuthenticOemSpec(
        brand="samsung",
        manufacturer="samsung",
        model="SM-S918B",
        product="dm3qxxx",
        device="dm3q",
        soc_board="kalama",
        soc_manufacturer="QTI",
        cpuinfo_hardware="Qualcomm Technologies, Inc KALAMA",
        os_version="14",
        os_api=34,
        build_id="UP1A.231005.007",
        build_incremental="S918BXXS3BWK5",
        build_fingerprint="samsung/dm3qxxx/dm3q:14/UP1A.231005.007/S918BXXS3BWK5:user/release-keys",
        security_patch="2023-12-01",
        kernel_version="Linux version 5.15.123-android13-8-27814921-abS918BXXS3BWK5 (oe-user@oe-host) #1 SMP PREEMPT",
        gl_vendor="Qualcomm",
        gl_renderer="Adreno (TM) 740",
        gl_version="OpenGL ES 3.2 V@0676.44 (GIT@a91b221094)",
        vulkan_vendor_id=0x5143,
        vulkan_device_name="Adreno (TM) 740",
        width_px=1080,
        height_px=2316,
        dpi=450,
        xdpi=500.60,
        ydpi=501.00,
        refresh_rate=120.0,
        ram_total_kb=11_780_100,
        storage_total_bytes=256_000_000_000,
        ufs_cid="1ce00153534447385432550199",
        widevine_system_id="22105",
        touchscreen_driver="sec_ts",
        hardware_video_decoder="c2.qti.hevc.decoder",
        battery_design_uah=5_000_000,
        chrome_major="126.0.6478.186",
        gsma_tacs=("35240791", "35418829", "35790124"),
        ieee_oui_prefixes=("00:16:6C", "A8:7C:01", "D0:C1:B1"),
        serial_prefix="R5CN3",
        sensor_inventory=(
            "LSM6DSO Accelerometer",
            "LSM6DSO Gyroscope",
            "AK09918C Magnetometer",
            "STK33911 Light Sensor",
            "LPS22HH Barometer",
        ),
    ),
    AuthenticOemSpec(
        brand="Xiaomi",
        manufacturer="Xiaomi",
        model="2407FPN8EG",
        product="rothko_global",
        device="rothko",
        soc_board="mt6989",
        soc_manufacturer="Mediatek",
        cpuinfo_hardware="MT6989",
        os_version="14",
        os_api=34,
        build_id="UP1A.231005.007",
        build_incremental="V816.0.7.0.UNNEUXM",
        build_fingerprint="Xiaomi/rothko_global/rothko:14/UP1A.231005.007/V816.0.7.0.UNNEUXM:user/release-keys",
        security_patch="2024-08-01",
        kernel_version="Linux version 6.1.75-android14-11-g42910a8b7c12 (build-user@xiaomi-host) #1 SMP PREEMPT",
        gl_vendor="ARM",
        gl_renderer="Immortalis-G720 MC12",
        gl_version="OpenGL ES 3.2 v1.r47p0-01eac0",
        vulkan_vendor_id=0x13B5,
        vulkan_device_name="Immortalis-G720 MC12",
        width_px=1220,
        height_px=2712,
        dpi=480,
        xdpi=446.00,
        ydpi=446.00,
        refresh_rate=144.0,
        ram_total_kb=11_912_400,
        storage_total_bytes=512_000_000_000,
        ufs_cid="90014a48444739613401552407",
        widevine_system_id="25118",
        touchscreen_driver="focaltech_ts",
        hardware_video_decoder="c2.mtk.hevc.decoder",
        battery_design_uah=5_000_000,
        chrome_major="128.0.6613.88",
        gsma_tacs=("86419207", "86580107"),
        ieee_oui_prefixes=("C0:B8:83", "50:EC:50", "7C:1D:D9"),
        serial_prefix="7B4C1",
        sensor_inventory=(
            "LSM6DSV16X Accelerometer",
            "LSM6DSV16X Gyroscope",
            "MMC5633 Magnetometer",
            "TCS3701 Ambient Light",
        ),
    ),
    AuthenticOemSpec(
        brand="google",
        manufacturer="Google",
        model="Pixel 8 Pro",
        product="husky",
        device="husky",
        soc_board="zuma",
        soc_manufacturer="Google",
        cpuinfo_hardware="Google Tensor G3 (ZUMA)",
        os_version="14",
        os_api=34,
        build_id="UD1A.231105.004",
        build_incremental="11010374",
        build_fingerprint="google/husky/husky:14/UD1A.231105.004/11010374:user/release-keys",
        security_patch="2023-11-05",
        kernel_version="Linux version 5.15.131-android14-11-g82e9c1a49021-ab11010374 (build-user@build-host) #1 SMP PREEMPT",
        gl_vendor="ARM",
        gl_renderer="Mali-G715",
        gl_version="OpenGL ES 3.2 v1.r44p0-01eac0",
        vulkan_vendor_id=0x13B5,
        vulkan_device_name="Mali-G715",
        width_px=1344,
        height_px=2992,
        dpi=480,
        xdpi=489.00,
        ydpi=490.00,
        refresh_rate=120.0,
        ram_total_kb=11_842_100,
        storage_total_bytes=256_000_000_000,
        ufs_cid="1ce0014b4c5544473856310214",
        widevine_system_id="26104",
        touchscreen_driver="fts_ts",
        hardware_video_decoder="c2.exynos.hevc.decoder",
        battery_design_uah=5_050_000,
        chrome_major="127.0.6533.103",
        gsma_tacs=("35768914", "35841209"),
        ieee_oui_prefixes=("F4:F5:D8", "3C:28:6D", "A4:77:33"),
        serial_prefix="39041FDJH",
        sensor_inventory=(
            "LSM6DSV Accelerometer",
            "LSM6DSV Gyroscope",
            "MMC56X3X Magnetometer",
            "TMD3719 Ambient Light",
            "BMP580 Barometer",
        ),
    ),
    AuthenticOemSpec(
        brand="google",
        manufacturer="Google",
        model="Pixel 8",
        product="shiba",
        device="shiba",
        soc_board="zuma",
        soc_manufacturer="Google",
        cpuinfo_hardware="Google Tensor G3 (ZUMA)",
        os_version="14",
        os_api=34,
        build_id="UD1A.230803.041",
        build_incremental="10808477",
        build_fingerprint="google/shiba/shiba:14/UD1A.230803.041/10808477:user/release-keys",
        security_patch="2023-10-05",
        kernel_version="Linux version 5.15.110-android14-11-g6b1102a98102-ab10808477 (build-user@build-host) #1 SMP PREEMPT",
        gl_vendor="ARM",
        gl_renderer="Mali-G715",
        gl_version="OpenGL ES 3.2 v1.r44p0-01eac0",
        vulkan_vendor_id=0x13B5,
        vulkan_device_name="Mali-G715",
        width_px=1080,
        height_px=2400,
        dpi=420,
        xdpi=428.00,
        ydpi=429.00,
        refresh_rate=120.0,
        ram_total_kb=7_892_400,
        storage_total_bytes=128_000_000_000,
        ufs_cid="1ce0014b4c5544473455310311",
        widevine_system_id="26089",
        touchscreen_driver="fts_ts",
        hardware_video_decoder="c2.exynos.hevc.decoder",
        battery_design_uah=4_575_000,
        chrome_major="126.0.6478.186",
        gsma_tacs=("35619204", "35810294"),
        ieee_oui_prefixes=("F4:F5:D8", "3C:28:6D"),
        serial_prefix="38191FDJG",
        sensor_inventory=(
            "LSM6DSV Accelerometer",
            "LSM6DSV Gyroscope",
            "MMC56X3X Magnetometer",
            "TMD3719 Ambient Light",
        ),
    ),
    AuthenticOemSpec(
        brand="Xiaomi",
        manufacturer="Xiaomi",
        model="23116PN5BC",
        product="shennong",
        device="shennong",
        soc_board="pineapple",
        soc_manufacturer="QTI",
        cpuinfo_hardware="Qualcomm Technologies, Inc PINEAPPLE",
        os_version="14",
        os_api=34,
        build_id="UKQ1.230804.001",
        build_incremental="V816.0.24.0.UNBCNXM",
        build_fingerprint="Xiaomi/shennong/shennong:14/UKQ1.230804.001/V816.0.24.0.UNBCNXM:user/release-keys",
        security_patch="2024-02-01",
        kernel_version="Linux version 6.1.43-android14-11-g9182abc12345 (builder@pangu-build) #1 SMP PREEMPT",
        gl_vendor="Qualcomm",
        gl_renderer="Adreno (TM) 750",
        gl_version="OpenGL ES 3.2 V@0615.0 (GIT@85eb5b0, I7042a9fd57)",
        vulkan_vendor_id=0x5143,
        vulkan_device_name="Adreno (TM) 750",
        width_px=1440,
        height_px=3200,
        dpi=520,
        xdpi=521.00,
        ydpi=521.00,
        refresh_rate=120.0,
        ram_total_kb=16_384_000,
        storage_total_bytes=512_000_000_000,
        ufs_cid="9801004b4c5544473856314545",
        widevine_system_id="21473",
        touchscreen_driver="goodix_ts",
        hardware_video_decoder="c2.qti.hevc.decoder",
        battery_design_uah=4_880_000,
        chrome_major="127.0.6533.103",
        gsma_tacs=("86381906", "86419206"),
        ieee_oui_prefixes=("04:CF:8C", "18:59:36", "28:6C:07"),
        serial_prefix="54B12",
        sensor_inventory=(
            "ICM42688 Accelerometer",
            "ICM42688 Gyroscope",
            "AK09918C Magnetometer",
            "STK3338 Ambient Light",
            "LPS22HH Barometer",
        ),
    ),
    AuthenticOemSpec(
        brand="Redmi",
        manufacturer="Xiaomi",
        model="M2101K6G",
        product="sweet_global",
        device="sweet",
        soc_board="sm6150",
        soc_manufacturer="Qualcomm",
        cpuinfo_hardware="Qualcomm Technologies, Inc SM6150",
        os_version="13",
        os_api=33,
        build_id="TKQ1.221013.002",
        build_incremental="V14.0.8.0.TKFMIXM",
        build_fingerprint="Redmi/sweet_global/sweet:13/TKQ1.221013.002/V14.0.8.0.TKFMIXM:user/release-keys",
        security_patch="2023-11-01",
        kernel_version="Linux version 4.14.295-perf-g812a34bc9012 (builder@non-pangu) #1 SMP PREEMPT",
        gl_vendor="Qualcomm",
        gl_renderer="Adreno (TM) 618",
        gl_version="OpenGL ES 3.2 V@0502.0 (GIT@c5f0e23, I9972db7aac)",
        vulkan_vendor_id=0x5143,
        vulkan_device_name="Adreno (TM) 618",
        width_px=1080,
        height_px=2400,
        dpi=440,
        xdpi=395.00,
        ydpi=395.00,
        refresh_rate=120.0,
        ram_total_kb=7_750_520,
        storage_total_bytes=128_000_000_000,
        ufs_cid="1501004b4c5544473455310991",
        widevine_system_id="19842",
        touchscreen_driver="fts_ts",
        hardware_video_decoder="c2.qti.avc.decoder",
        battery_design_uah=5_020_000,
        chrome_major="125.0.6422.165",
        gsma_tacs=("86638405", "86782405"),
        ieee_oui_prefixes=("04:CF:8C", "18:59:36", "28:6C:07"),
        serial_prefix="548A1",
        sensor_inventory=(
            "LSM6DSO Accelerometer",
            "LSM6DSO Gyroscope",
            "AK09918C Magnetometer",
            "STK3338 Ambient Light",
        ),
    ),
    AuthenticOemSpec(
        brand="OnePlus",
        manufacturer="OnePlus",
        model="CPH2581",
        product="CPH2581EEA",
        device="OP5929L1",
        soc_board="pineapple",
        soc_manufacturer="QTI",
        cpuinfo_hardware="Qualcomm Technologies, Inc PINEAPPLE",
        os_version="14",
        os_api=34,
        build_id="UKQ1.230924.001",
        build_incremental="U.14ef517_1-1",
        build_fingerprint="OnePlus/CPH2581EEA/OP5929L1:14/UKQ1.230924.001/U.14ef517_1-1:user/release-keys",
        security_patch="2024-04-05",
        kernel_version="Linux version 6.1.57-android14-11-o-g81a92c34b120 (oneplus@build-host) #1 SMP PREEMPT",
        gl_vendor="Qualcomm",
        gl_renderer="Adreno (TM) 750",
        gl_version="OpenGL ES 3.2 V@0746.0 (GIT@92e52c8711, Ia8129612)",
        vulkan_vendor_id=0x5143,
        vulkan_device_name="Adreno (TM) 750",
        width_px=1440,
        height_px=3168,
        dpi=560,
        xdpi=510.00,
        ydpi=510.00,
        refresh_rate=120.0,
        ram_total_kb=15_924_100,
        storage_total_bytes=512_000_000_000,
        ufs_cid="1ce00153534447395432550411",
        widevine_system_id="24912",
        touchscreen_driver="synaptics_tcm",
        hardware_video_decoder="c2.qti.hevc.decoder",
        battery_design_uah=5_400_000,
        chrome_major="127.0.6533.103",
        gsma_tacs=("86984105", "86149206"),
        ieee_oui_prefixes=("94:65:2D", "C0:EE:FB"),
        serial_prefix="OP89A",
        sensor_inventory=(
            "LSM6DSV16X Accelerometer",
            "LSM6DSV16X Gyroscope",
            "AK09919C Magnetometer",
            "TCS3701 Ambient Light",
        ),
    ),
    AuthenticOemSpec(
        brand="samsung",
        manufacturer="samsung",
        model="SM-A546E",
        product="a54xnsxx",
        device="a54x",
        soc_board="s5e8835",
        soc_manufacturer="Samsung",
        cpuinfo_hardware="Samsung Exynos 1380 (S5E8835)",
        os_version="14",
        os_api=34,
        build_id="UP1A.231005.007",
        build_incremental="A546EXXU6BXB1",
        build_fingerprint="samsung/a54xnsxx/a54x:14/UP1A.231005.007/A546EXXU6BXB1:user/release-keys",
        security_patch="2024-02-01",
        kernel_version="Linux version 5.15.104-android13-8-27910412-abA546EXXU6BXB1 (oe-user@oe-host) #1 SMP PREEMPT",
        gl_vendor="ARM",
        gl_renderer="Mali-G68 MP5",
        gl_version="OpenGL ES 3.2 v1.r38p1-01eac0",
        vulkan_vendor_id=0x13B5,
        vulkan_device_name="Mali-G68 MP5",
        width_px=1080,
        height_px=2340,
        dpi=450,
        xdpi=403.40,
        ydpi=403.00,
        refresh_rate=120.0,
        ram_total_kb=7_812_400,
        storage_total_bytes=256_000_000_000,
        ufs_cid="1ce00153534447345432550112",
        widevine_system_id="23180",
        touchscreen_driver="sec_ts",
        hardware_video_decoder="c2.exynos.hevc.decoder",
        battery_design_uah=5_000_000,
        chrome_major="126.0.6478.186",
        gsma_tacs=("35094821", "35412098"),
        ieee_oui_prefixes=("00:16:6C", "28:39:5E"),
        serial_prefix="R58W4",
        sensor_inventory=(
            "LSM6DSO Accelerometer",
            "LSM6DSO Gyroscope",
            "AK09918C Magnetometer",
            "STK33911 Light Sensor",
        ),
    ),
    AuthenticOemSpec(
        brand="OPPO",
        manufacturer="OPPO",
        model="CPH2591",
        product="CPH2591",
        device="OP595DL1",
        soc_board="mt6895",
        soc_manufacturer="Mediatek",
        cpuinfo_hardware="MT6895",
        os_version="14",
        os_api=34,
        build_id="UP1A.231005.007",
        build_incremental="U.15102a7_1-1",
        build_fingerprint="OPPO/CPH2591/OP595DL1:14/UP1A.231005.007/U.15102a7_1-1:user/release-keys",
        security_patch="2024-03-05",
        kernel_version="Linux version 5.15.94-android13-8-o-g9182a7bc1021 (oppo@build-host) #1 SMP PREEMPT",
        gl_vendor="ARM",
        gl_renderer="Mali-G610 MC6",
        gl_version="OpenGL ES 3.2 v1.r38p1-01eac0",
        vulkan_vendor_id=0x13B5,
        vulkan_device_name="Mali-G610 MC6",
        width_px=1080,
        height_px=2412,
        dpi=440,
        xdpi=394.00,
        ydpi=394.00,
        refresh_rate=120.0,
        ram_total_kb=11_740_200,
        storage_total_bytes=256_000_000_000,
        ufs_cid="90014a48434738613401552311",
        widevine_system_id="24410",
        touchscreen_driver="goodix_ts",
        hardware_video_decoder="c2.mtk.hevc.decoder",
        battery_design_uah=5_000_000,
        chrome_major="126.0.6478.186",
        gsma_tacs=("86492006", "86710306"),
        ieee_oui_prefixes=("E8:BB:A8", "A4:3B:FA"),
        serial_prefix="CPH25",
        sensor_inventory=(
            "ICM42607 Accelerometer",
            "ICM42607 Gyroscope",
            "MMC5603 Magnetometer",
            "STK33562 Ambient Light",
        ),
    ),
)


_KNOWN_PANEL_XDPI_YDPI: Final[dict[str, tuple[float, float]]] = {
    "23049pcd8g": (394.705, 394.563),
    "marble": (394.705, 394.563),
}


def get_authentic_oem_pool() -> tuple[AuthenticOemSpec, ...]:
    catalog_specs = load_oem_catalog_specs(AuthenticOemSpec)
    seen = {spec.build_fingerprint for spec in AUTHENTIC_OEM_SPECS}
    extra: list[AuthenticOemSpec] = []
    for spec in (*catalog_specs, *_CUSTOM_ANDROID_DUMPS_SPECS):
        if spec.build_fingerprint in seen:
            continue
        seen.add(spec.build_fingerprint)
        extra.append(spec)
    return (*AUTHENTIC_OEM_SPECS, *extra)


def resolve_physical_screen_metrics(profile: Any) -> tuple[float, float]:
    """Return deterministic physical panel `(xdpi, ydpi)` distinct from logical `densityDpi` (`C33713DKi.java:106-119`)."""
    explicit_x = float(getattr(profile, "xdpi", 0.0) or 0.0)
    explicit_y = float(getattr(profile, "ydpi", 0.0) or 0.0)
    if explicit_x > 0.0 and explicit_y > 0.0:
        return explicit_x, explicit_y
    model_low = str(getattr(profile, "device_model", "") or "").strip().lower()
    code_low = str(getattr(profile, "device_code", "") or "").strip().lower()
    for key in (model_low, code_low):
        if key and key in _KNOWN_PANEL_XDPI_YDPI:
            return _KNOWN_PANEL_XDPI_YDPI[key]
    for spec in get_authentic_oem_pool():
        if model_low and (spec.model.lower() == model_low or spec.device.lower() == model_low):
            return float(spec.xdpi), float(spec.ydpi)
        if code_low and spec.device.lower() == code_low:
            return float(spec.xdpi), float(spec.ydpi)
    dpi_val = max(120.0, float(getattr(profile, "dpi", 440) or 440))
    digest = hashlib.sha256(f"{model_low}:{code_low}:{int(dpi_val)}".encode("utf-8")).digest()
    delta = 4.5 + (digest[0] / 255.0) * 38.0
    xdpi = round(max(96.0, dpi_val - delta), 2)
    ydpi = round(max(96.0, xdpi + ((digest[1] % 9) - 4) * 0.15), 2)
    return xdpi, ydpi


def select_authentic_oem_spec(template_index: int | None = None, model: str | None = None) -> AuthenticOemSpec:
    """Select an authentic OEM stock ROM specification by model name or deterministic index."""
    pool = get_authentic_oem_pool()
    if model:
        model_low = model.lower()
        for spec in pool:
            if spec.model.lower() == model_low or spec.device.lower() == model_low:
                return spec
    if template_index is not None:
        return pool[template_index % len(pool)]
    return secrets.choice(pool)


# ============================================================================
# 2B. ANDROIDDUMPS / DUMPRX STOCK ROM `build.prop` PARSER & LIVE IMPORTER
# ============================================================================

_CUSTOM_ANDROID_DUMPS_SPECS: list[AuthenticOemSpec] = []

# SoC board -> (soc_manufacturer, cpuinfo_hardware, gl_vendor, gl_renderer, gl_version, vulkan_vendor_id, hw_decoder)
_SOC_HARDWARE_PROFILES: Final[dict[str, tuple[str, str, str, str, str, int, str]]] = {
    "pineapple": (
        "QTI", "Qualcomm Technologies, Inc PINEAPPLE", "Qualcomm", "Adreno (TM) 750",
        "OpenGL ES 3.2 V@0746.0 (GIT@92e52c8711, Ia8129612)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "kalama": (
        "QTI", "Qualcomm Technologies, Inc KALAMA", "Qualcomm", "Adreno (TM) 740",
        "OpenGL ES 3.2 V@0676.12 (GIT@54c028a991, I726a8b21)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "taro": (
        "QTI", "Qualcomm Technologies, Inc TARO", "Qualcomm", "Adreno (TM) 730",
        "OpenGL ES 3.2 V@0615.0 (GIT@85eb5b0)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "lahaina": (
        "QTI", "Qualcomm Technologies, Inc LAHAINA", "Qualcomm", "Adreno (TM) 660",
        "OpenGL ES 3.2 V@0530.0 (GIT@b2a19c1)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "sm6150": (
        "Qualcomm", "Qualcomm Technologies, Inc SM6150", "Qualcomm", "Adreno (TM) 618",
        "OpenGL ES 3.2 V@0502.0 (GIT@c5f0e23, I9972db7aac)", 0x5143, "c2.qti.avc.decoder",
    ),
    "gs201": (
        "Google", "Google Tensor G2 (GS201)", "ARM", "Mali-G710",
        "OpenGL ES 3.2 v1.r38p1-01eac0", 0x13B5, "c2.exynos.hevc.decoder",
    ),
    "zuma": (
        "Google", "Google Tensor G3 (ZUMA)", "ARM", "Mali-G715",
        "OpenGL ES 3.2 v1.r44p0-01eac0", 0x13B5, "c2.exynos.hevc.decoder",
    ),
    "mt6989": (
        "Mediatek", "MT6989", "ARM", "Immortalis-G720 MC12",
        "OpenGL ES 3.2 v1.r47p0-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "mt6895": (
        "Mediatek", "MT6895", "ARM", "Mali-G610 MC6",
        "OpenGL ES 3.2 v1.r38p1-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "s5e8835": (
        "Samsung", "Samsung Exynos 1380 (S5E8835)", "ARM", "Mali-G68 MP5",
        "OpenGL ES 3.2 v1.r38p1-01eac0", 0x13B5, "c2.exynos.hevc.decoder",
    ),
    **EXTENDED_SOC_HARDWARE_PROFILES,
}

_BRAND_TAC_OUI_DEFAULTS: Final[dict[str, tuple[tuple[str, ...], tuple[str, ...], str]]] = {
    **EXTENDED_BRAND_TAC_OUI,
}


class AndroidDumpsImporter:
    """Direct parser & live fetcher for https://github.com/AndroidDumps (and DumprX / Tadiphone) stock ROM dumps.

    Why we combine `AndroidDumps` with our 10-Group Collector Matrix:
    - `AndroidDumps` repositories contain genuine OEM `build.prop` files extracted from official OTA images
      (`system/build.prop`, `vendor/build.prop`, `product/build.prop`), giving 100% authentic:
        * `ro.build.fingerprint` (`brand/product/device:version/id/incremental:user/release-keys`)
        * `ro.product.model`, `ro.product.brand`, `ro.product.name`, `ro.product.device`
        * `ro.board.platform` / `ro.product.board` (`pineapple`, `kalama`, `gs201`, `mt6989`, ...)
        * `ro.build.version.release`, `ro.build.version.sdk`, `ro.build.version.security_patch`
        * `ro.sf.lcd_density` (DPI)
    - However, `build.prop` is a static filesystem dump and does NOT contain runtime kernel/GPU/sensor probes
      (OpenGL `glGetString(GL_RENDERER)`, Vulkan vendor ID, `/proc/meminfo`, 6-DoF accelerometer gravity tilt,
      Luhn IMEI/ICCID, or KeyMint boot hash).
    - `AndroidDumpsImporter` parses raw `build.prop` text (or fetches it directly from `github.com/AndroidDumps/<repo>`)
      and automatically enriches it with the matching SoC GPU/kernel/sensor profile to produce a full 10-group
      `AuthenticOemSpec` ready for `generate_realistic_device()`.
    """

    RAW_GITHUB_BASES: Final[tuple[str, ...]] = (
        "https://raw.githubusercontent.com/AndroidDumps",
        "https://gitlab.com/andr0iddumps",
    )

    @staticmethod
    def parse_build_prop_text(text: str) -> dict[str, str]:
        """Parse key=value pairs from one or more Android `build.prop` files."""
        props: dict[str, str] = {}
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            key = k.strip()
            val = v.strip()
            if key and val and key not in props:
                props[key] = val
        return props

    @classmethod
    def spec_from_build_props(
        cls,
        props: dict[str, str],
        *,
        width_px: int = 1080,
        height_px: int = 2400,
        ram_total_kb: int = 11_814_420,
        storage_total_bytes: int = 256_000_000_000,
        register_globally: bool = True,
        soc_board_override: str | None = None,
        dpi_override: int | None = None,
        xdpi: float | None = None,
        ydpi: float | None = None,
        refresh_rate: float = 120.0,
        battery_design_uah: int = 5_000_000,
        touchscreen_driver: str | None = None,
        sensor_inventory: tuple[str, ...] | None = None,
        gl_renderer_override: str | None = None,
        gl_version_override: str | None = None,
        chrome_major_override: str | None = None,
        kernel_version_override: str | None = None,
    ) -> AuthenticOemSpec:
        """Convert parsed `build.prop` dictionary from AndroidDumps into a full 10-group `AuthenticOemSpec`."""
        def pick(*keys: str, default: str = "", skip_generic: bool = False) -> str:
            for k in keys:
                val = (props.get(k) or "").strip()
                if not val:
                    continue
                if skip_generic and is_generic_treble_token(val):
                    continue
                return val
            return default

        pool_oems = get_authentic_oem_pool()
        fallback_oem = next((s for s in pool_oems if s.model != "Pixel 7"), pool_oems[0])
        brand = pick(
            "ro.product.brand_for_attestation",
            "ro.product.odm.brand",
            "ro.product.vendor.brand",
            "ro.product.brand",
            "ro.product.product.brand",
            "ro.product.system.brand",
            default=fallback_oem.brand,
            skip_generic=True,
        )
        manufacturer = pick(
            "ro.product.manufacturer_for_attestation",
            "ro.product.odm.manufacturer",
            "ro.product.vendor.manufacturer",
            "ro.product.manufacturer",
            "ro.product.product.manufacturer",
            "ro.product.system.manufacturer",
            default=brand,
            skip_generic=True,
        )
        model = pick(
            "ro.product.model_for_attestation",
            "ro.product.odm.model",
            "ro.product.vendor.model",
            "ro.product.model",
            "ro.product.product.model",
            "ro.product.system.model",
            default=fallback_oem.model,
            skip_generic=True,
        )
        product = pick(
            "ro.product.name_for_attestation",
            "ro.product.odm.name",
            "ro.product.vendor.name",
            "ro.product.name",
            "ro.product.product.name",
            "ro.product.system.name",
            default=fallback_oem.product,
            skip_generic=True,
        )
        device = pick(
            "ro.product.device_for_attestation",
            "ro.product.odm.device",
            "ro.product.vendor.device",
            "ro.product.device",
            "ro.product.product.device",
            "ro.product.system.device",
            default=fallback_oem.device,
            skip_generic=True,
        )
        soc_board = (
            soc_board_override
            or pick(
                "ro.board.platform",
                "ro.product.board",
                "ro.hardware.chipname",
                default=fallback_oem.soc_board,
                skip_generic=True,
            )
        ).lower()
        os_version = pick(
            "ro.system.build.version.release",
            "ro.build.version.release",
            "ro.vendor.build.version.release",
            default="14",
        )
        sdk_str = pick(
            "ro.system.build.version.sdk",
            "ro.build.version.sdk",
            "ro.vendor.build.version.sdk",
            default="34",
        )
        os_api = int(sdk_str) if sdk_str.isdigit() else 34
        build_id = pick("ro.build.id", "ro.system.build.id", "ro.vendor.build.id", default="UP1A.231005.007")
        incremental = pick(
            "ro.build.version.incremental", "ro.system.build.version.incremental",
            "ro.vendor.build.version.incremental", default="S928BXXU1AXB5",
        )
        fingerprint = pick(
            "ro.odm.build.fingerprint",
            "ro.vendor.build.fingerprint",
            "ro.build.fingerprint",
            "ro.product.build.fingerprint",
            "ro.system.build.fingerprint",
            default=f"{brand}/{product}/{device}:{os_version}/{build_id}/{incremental}:user/release-keys",
        )
        if not is_production_fingerprint(fingerprint):
            fingerprint = f"{brand}/{product}/{device}:{os_version}/{build_id}/{incremental}:user/release-keys"

        sec_patch = pick("ro.build.version.security_patch", "ro.vendor.build.security_patch", default="2024-02-01")
        dpi_str = pick("ro.sf.lcd_density", "ro.config.density_dpi", default="450")
        dpi = int(dpi_override) if dpi_override is not None else (int(dpi_str) if dpi_str.isdigit() else 450)

        soc_prof = _SOC_HARDWARE_PROFILES.get(soc_board, _SOC_HARDWARE_PROFILES["pineapple"])
        soc_mfg, cpu_hw, gl_vendor, gl_renderer, gl_ver, vk_id, hw_dec = soc_prof
        if gl_renderer_override:
            gl_renderer = gl_renderer_override
        if gl_version_override:
            gl_ver = gl_version_override
        tacs, ouis, ser_prefix = _BRAND_TAC_OUI_DEFAULTS.get(
            brand.lower(), _BRAND_TAC_OUI_DEFAULTS["samsung"]
        )
        resolved_xdpi = float(xdpi) if xdpi is not None else round(float(dpi) - 0.5, 2)
        resolved_ydpi = float(ydpi) if ydpi is not None else round(float(dpi) + 0.25, 2)
        resolved_chrome = chrome_major_override or chrome_major_for_release(os_version, sec_patch)
        resolved_kernel = kernel_version_override or default_kernel_for_soc(soc_board, os_version, incremental)
        resolved_touch = touchscreen_driver or ("sec_ts" if brand.lower() == "samsung" else "goodix_ts")
        resolved_sensors = sensor_inventory or (
            "LSM6DSO Accelerometer",
            "LSM6DSO Gyroscope",
            "AK09918C Magnetometer",
            "TCS3701 Light Sensor",
            "LPS22DF Barometer",
        )

        spec = AuthenticOemSpec(
            brand=brand,
            manufacturer=manufacturer,
            model=model,
            product=product,
            device=device,
            soc_board=soc_board,
            soc_manufacturer=soc_mfg,
            cpuinfo_hardware=cpu_hw,
            os_version=os_version,
            os_api=os_api,
            build_id=build_id,
            build_incremental=incremental,
            build_fingerprint=fingerprint,
            security_patch=sec_patch,
            kernel_version=resolved_kernel,
            gl_vendor=gl_vendor,
            gl_renderer=gl_renderer,
            gl_version=gl_ver,
            vulkan_vendor_id=vk_id,
            vulkan_device_name=gl_renderer,
            width_px=width_px,
            height_px=height_px,
            dpi=dpi,
            xdpi=resolved_xdpi,
            ydpi=resolved_ydpi,
            refresh_rate=refresh_rate,
            ram_total_kb=ram_total_kb,
            storage_total_bytes=storage_total_bytes,
            ufs_cid=hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:26],
            widevine_system_id=str(20000 + ( int(hashlib.md5(model.encode()).hexdigest()[:4], 16) % 9000 )),
            touchscreen_driver=resolved_touch,
            hardware_video_decoder=hw_dec,
            battery_design_uah=battery_design_uah,
            chrome_major=resolved_chrome,
            gsma_tacs=tacs,
            ieee_oui_prefixes=ouis,
            serial_prefix=ser_prefix,
            sensor_inventory=resolved_sensors,
        )
        if register_globally:
            _CUSTOM_ANDROID_DUMPS_SPECS.append(spec)
        return spec

    @classmethod
    def from_build_prop_text(
        cls,
        text: str,
        *,
        width_px: int = 1080,
        height_px: int = 2400,
        register_globally: bool = True,
    ) -> AuthenticOemSpec:
        """Parse raw `build.prop` text from AndroidDumps and return an `AuthenticOemSpec`."""
        return cls.spec_from_build_props(
            cls.parse_build_prop_text(text),
            width_px=width_px,
            height_px=height_px,
            register_globally=register_globally,
        )

    @classmethod
    def from_pif_json(
        cls,
        pif_data: str | dict[str, Any],
        *,
        soc_board: str = "",
        width_px: int = 1080,
        height_px: int = 2400,
        dpi: int = 450,
        register_globally: bool = True,
    ) -> AuthenticOemSpec:
        """Import a Play Integrity Fix (`pif.json`) profile (e.g. from `Elcapitanoe/PIF-Config-Generator` or `chiteroman/PlayIntegrityFix`).

        Standard `pif.json` fields:
          `MANUFACTURER`, `MODEL`, `BRAND`, `PRODUCT`, `DEVICE`, `FINGERPRINT`,
          `SECURITY_PATCH`, `RELEASE`, `ID`, `INCREMENTAL`, `DEVICE_INITIAL_SDK_INT` / `FIRST_API_LEVEL`.
        """
        import json

        obj: dict[str, Any] = json.loads(pif_data) if isinstance(pif_data, str) else dict(pif_data)
        fp = str(obj.get("FINGERPRINT") or "").strip()
        # Parse BRAND/PRODUCT/DEVICE:RELEASE/ID/INCREMENTAL:TYPE/TAGS from FINGERPRINT if individual fields are omitted
        fp_brand, fp_prod, fp_dev, fp_rel, fp_id, fp_inc = "", "", "", "14", "UP1A.231005.007", "S928BXXU1AXB5"
        if "/" in fp and ":" in fp:
            try:
                left, mid, _ = fp.split(":", 2)
                b_parts = left.split("/")
                m_parts = mid.split("/")
                if len(b_parts) >= 3:
                    fp_brand, fp_prod, fp_dev = b_parts[0], b_parts[1], b_parts[2]
                if len(m_parts) >= 3:
                    fp_rel, fp_id, fp_inc = m_parts[0], m_parts[1], m_parts[2]
            except Exception:
                pass

        pool_oems = get_authentic_oem_pool()
        default_oem = next((s for s in pool_oems if s.model != "Pixel 7"), pool_oems[0])
        brand = str(obj.get("BRAND") or fp_brand or default_oem.brand)
        manufacturer = str(obj.get("MANUFACTURER") or brand)
        model = str(obj.get("MODEL") or default_oem.model)
        product = str(obj.get("PRODUCT") or fp_prod or default_oem.product)
        device = str(obj.get("DEVICE") or fp_dev or product)
        release = str(obj.get("RELEASE") or fp_rel or default_oem.os_version)
        build_id = str(obj.get("ID") or fp_id or default_oem.build_id)
        inc = str(obj.get("INCREMENTAL") or fp_inc or default_oem.build_incremental)
        sec_patch = str(obj.get("SECURITY_PATCH") or default_oem.security_patch)
        rel_int = int(release.split(".")[0]) if release.split(".")[0].isdigit() else int(default_oem.os_version.split(".")[0])
        sdk_map = {11: 30, 12: 31, 13: 33, 14: 34, 15: 35, 16: 36}
        sdk_int = sdk_map.get(rel_int, default_oem.os_api)

        inferred_board = soc_board or (
            "zuma" if device in ("shiba", "husky", "akita")
            else "gs201" if device in ("panther", "cheetah", "lynx")
            else next((s.soc_board for s in pool_oems if s.device == device or s.model == model), default_oem.soc_board)
        )
        props = {
            "ro.product.brand": brand,
            "ro.product.manufacturer": manufacturer,
            "ro.product.model": model,
            "ro.product.name": product,
            "ro.product.device": device,
            "ro.board.platform": inferred_board,
            "ro.build.version.release": release,
            "ro.build.version.sdk": str(sdk_int),
            "ro.build.id": build_id,
            "ro.build.version.incremental": inc,
            "ro.build.version.security_patch": sec_patch,
            "ro.build.fingerprint": fp or f"{brand}/{product}/{device}:{release}/{build_id}/{inc}:user/release-keys",
            "ro.sf.lcd_density": str(dpi),
        }
        return cls.spec_from_build_props(
            props,
            width_px=width_px,
            height_px=height_px,
            register_globally=register_globally,
        )

    @classmethod
    def from_magisk_prints_line(
        cls,
        line: str,
        *,
        soc_board: str = "",
        register_globally: bool = False,
    ) -> list[AuthenticOemSpec]:
        """Parse a `MagiskHidePropsConf/common/prints.sh` entry into one or more `AuthenticOemSpec` objects.

        Format in `prints.sh`:
          `Brand Model (Version):{Manufacturer}:{Model}={Fingerprint}__{SecurityPatch}`
        """
        clean = line.strip().strip('"').strip("'")
        if "=" not in clean or ":" not in clean:
            return []
        left, right = clean.split("=", 1)
        l_parts = left.split(":")
        if len(l_parts) < 3:
            return []
        manufacturer = l_parts[1].strip()
        model = l_parts[2].strip()
        specs: list[AuthenticOemSpec] = []
        for variant in right.split(";"):
            if "__" in variant:
                fp, sec_patch = variant.split("__", 1)
            else:
                fp, sec_patch = variant, "2024-01-01"
            specs.append(
                cls.from_pif_json(
                    {
                        "MANUFACTURER": manufacturer,
                        "MODEL": model,
                        "FINGERPRINT": fp.strip(),
                        "SECURITY_PATCH": sec_patch.strip(),
                    },
                    soc_board=soc_board,
                    register_globally=register_globally,
                )
            )
        return specs

    @classmethod
    def fetch_from_github(
        cls,
        repo: str,
        branch: str = "staging",
        prop_paths: tuple[str, ...] = ("system/system/build.prop", "system/build.prop", "vendor/build.prop", "product/etc/build.prop"),
        timeout: float = 8.0,
    ) -> AuthenticOemSpec:
        """Fetch live `build.prop` files from `https://github.com/AndroidDumps/<repo>` and build an `AuthenticOemSpec`.

        Example:
            `AndroidDumpsImporter.fetch_from_github("samsung_e3qxxx_dump", branch="e3qxxx-user-14-UP1A.231005.007-S928BXXU1AXB5-release-keys")`
        """
        import urllib.request

        merged_props: dict[str, str] = {}
        for rel_path in prop_paths:
            url = f"https://raw.githubusercontent.com/AndroidDumps/{repo}/{branch}/{rel_path}"
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (AndroidDumpsImporter/1.0)"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    text = resp.read().decode("utf-8", errors="ignore")
                    for k, v in cls.parse_build_prop_text(text).items():
                        merged_props.setdefault(k, v)
            except Exception:
                continue
        if not merged_props:
            raise ValueError(f"Could not fetch any build.prop from github.com/AndroidDumps/{repo}@{branch}")
        return cls.spec_from_build_props(merged_props, register_globally=True)


# ============================================================================
# 3. 6-DOF NATURAL HAND-TILT GRAVITY & PROTOBUF ARGUS TELEMETRY FRAME
# ============================================================================

def _encode_varint(value: int) -> bytes:
    """Encode unsigned integer as Protobuf base-128 varint."""
    val = value & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while val > 0x7F:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val & 0x7F)
    return bytes(out)


def _encode_tag_varint(field_num: int, value: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(value)


def _encode_tag_bytes(field_num: int, data: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(data)) + data


def _encode_tag_str(field_num: int, text: str) -> bytes:
    return _encode_tag_bytes(field_num, text.encode("utf-8"))


def _encode_tag_float32(field_num: int, val: float) -> bytes:
    return _encode_varint((field_num << 3) | 5) + struct.pack("<f", val)


def synthesize_handheld_gravity_vector(
    pitch_deg: float | None = None,
    roll_deg: float | None = None,
) -> tuple[float, float, float]:
    """Synthesize a physically coherent 3-axis accelerometer gravity vector (||g|| ≈ 9.80665 m/s²).

    Unlike a flat table (0.0, 0.0, 9.81) which triggers ByteDance's flat-emulator detector,
    a human holding a smartphone tilts it at pitch ∈ [22°, 58°] and roll ∈ [-14°, +14°]
    with 8–12 Hz physiological hand micro-tremor.
    """
    n = 100_000
    p_deg = pitch_deg if pitch_deg is not None else (24.0 + 30.0 * secrets.randbelow(n) / n)
    r_deg = roll_deg if roll_deg is not None else (-12.0 + 24.0 * secrets.randbelow(n) / n)
    if abs(r_deg) < 1.2:
        r_deg = 2.8 if r_deg >= 0 else -2.8

    pitch = math.radians(p_deg)
    roll = math.radians(r_deg)
    g0 = 9.80665 + (-0.015 + 0.030 * secrets.randbelow(n) / n)

    gx = -g0 * math.sin(roll) * math.cos(pitch)
    gy = g0 * math.sin(pitch)
    gz = g0 * math.cos(roll) * math.cos(pitch)
    return (round(gx, 6), round(gy, 6), round(gz, 6))


@dataclass(frozen=True, slots=True)
class ArgusHardwareTelemetryFrame:
    """Protobuf-serializable hardware & sensor attestation frame embedded in X-Argus."""

    model: str
    brand: str
    soc_board: str
    build_fingerprint: str
    gl_renderer: str
    imei: str
    sim_serial_iccid: str
    mac_address: str
    widevine_system_id: str
    accel_xyz: tuple[float, float, float]
    gyro_xyz: tuple[float, float, float]
    mag_xyz: tuple[float, float, float]
    battery_level: int
    battery_temp_c: float
    battery_voltage_mv: int
    ram_total_kb: int
    storage_total_bytes: int
    sec_env_flags: int = 0  # 0 = clean physical Android (no root, no hook, no adb debug)
    timestamp_ms: int = field(default_factory=lambda: int(time.time() * 1000))

    @property
    def gravity_norm(self) -> float:
        ax, ay, az = self.accel_xyz
        return math.sqrt(ax * ax + ay * ay + az * az)

    def to_protobuf_bytes(self) -> bytes:
        """Serialize hardware & sensor telemetry into deterministic Protobuf wire bytes."""
        sensor_sub = (
            _encode_tag_float32(1, self.accel_xyz[0])
            + _encode_tag_float32(2, self.accel_xyz[1])
            + _encode_tag_float32(3, self.accel_xyz[2])
            + _encode_tag_float32(4, self.gyro_xyz[0])
            + _encode_tag_float32(5, self.gyro_xyz[1])
            + _encode_tag_float32(6, self.gyro_xyz[2])
            + _encode_tag_float32(7, self.mag_xyz[0])
            + _encode_tag_float32(8, self.mag_xyz[1])
            + _encode_tag_float32(9, self.mag_xyz[2])
        )
        return (
            _encode_tag_str(1, self.model)
            + _encode_tag_str(2, self.brand)
            + _encode_tag_str(3, self.soc_board)
            + _encode_tag_str(4, self.build_fingerprint)
            + _encode_tag_str(5, self.gl_renderer)
            + _encode_tag_str(6, self.imei)
            + _encode_tag_str(7, self.sim_serial_iccid)
            + _encode_tag_str(8, self.mac_address)
            + _encode_tag_str(9, self.widevine_system_id)
            + _encode_tag_bytes(10, sensor_sub)
            + _encode_tag_varint(11, self.battery_level)
            + _encode_tag_varint(12, self.battery_voltage_mv)
            + _encode_tag_varint(13, self.ram_total_kb)
            + _encode_tag_varint(14, self.storage_total_bytes)
            + _encode_tag_varint(15, self.sec_env_flags)
            + _encode_tag_varint(16, self.timestamp_ms)
        )


# ============================================================================
# 4. 10-GROUP METASEC COLLECTOR MATRIX (200+ DATA POINTS)
# ============================================================================

def _proc_cmdline_for_soc(soc_manufacturer: str, soc_board: str) -> str:
    man = (soc_manufacturer or "").lower()
    board = (soc_board or "").lower()
    if "mediatek" in man or board.startswith("mt"):
        console, hw = "ttyMT0", (board or "mt6989")
    elif "google" in man or "tensor" in man or board.startswith(("zuma", "gs")):
        console, hw = "ttyFIQ0", (board or "zuma")
    elif "samsung" in man or "exynos" in man or board.startswith(("s5e", "exynos")):
        console, hw = "ttySAC0", (board or "exynos")
    else:
        console, hw = "ttyMSM0", "qcom"
    return (
        f"console={console},115200n8 androidboot.hardware={hw} "
        "androidboot.verifiedbootstate=green androidboot.flash.locked=1"
    )


def _jitter_ufs_cid(cid: str, rng: "_random.Random") -> str:
    """Vary the trailing per-unit serial of a UFS CID (last 8 hex) while preserving the
    manufacturer / model / revision prefix, so two devices of the same model do not share an
    identical CID (a cross-account cluster signal) while each stays a plausible real unit."""
    base = (cid or "").strip().lower()
    if len(base) <= 8 or any(c not in "0123456789abcdef" for c in base):
        return cid
    return f"{base[:-8]}{rng.getrandbits(32):08x}"


def build_10group_collector_payload(profile: Any, sensor_dict: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """Build the 10-group MetaSec (`ms.bd.o.b2`) hardware collector matrix for a `DeviceProfile`.

    Groups:
      1. BUILD          — ro.build.*, ro.product.*, Verified Boot & SELinux enforcing flags
      2. CPU_PROC       — /proc/cpuinfo, SoC board, 8-core big.LITTLE cpufreq, ARM arch timer
      3. STORAGE        — /proc/meminfo, /data statfs, UFS CID, f2fs filesystem
      4. DISPLAY_GPU    — OpenGL ES renderer, Vulkan vendor ID, xdpi/ydpi, refresh rate, touch driver
      5. SENSOR_MOTION  — 6-DoF handheld gravity vector, gyroscope, magnetometer, OEM sensor chips
      6. IDENTITY_TEE   — Luhn IMEI, hardware serial, Widevine DRM system ID, KeyMint boot hash
      7. SIM_CARRIER    — SIM_STATE_READY (5), E.118 Luhn ICCID, MCC/MNC, carrier name
      8. NETWORK_MAC    — IEEE OUI Wi-Fi MAC, wlan0 interface, link speed
      9. APPS_AUDIO     — Audio sample rate 48kHz, hardware HEVC codec, zero root/frida packages
      10. BATTERY       — Non-full charge level (23-87%), realistic thermistor temperature & voltage
    """
    oem = select_authentic_oem_spec(model=getattr(profile, "device_model", None))
    s = sensor_dict or {}
    gx, gy, gz = synthesize_handheld_gravity_vector()
    ax = float(s.get("accel_x", gx))
    ay = float(s.get("accel_y", gy))
    az = float(s.get("accel_z", gz))
    # Guarantee natural hand tilt if flat z-only gravity was passed
    if abs(ay) < 0.5 and abs(az - 9.806) < 0.1:
        ax, ay, az = gx, gy, gz

    # Deterministic fallback PRNG seeded from openudid so legacy profiles NEVER drift across calls!
    import random as _random
    seed_openudid = str(getattr(profile, "openudid", "") or "default_seed")
    det_rng = _random.Random(int.from_bytes(hashlib.sha256(seed_openudid.encode("utf-8")).digest()[:8], "big"))

    imei = getattr(profile, "imei", "") or generate_luhn_imei(oem.gsma_tacs[0], rng=det_rng)
    iccid = getattr(profile, "sim_serial_iccid", "") or generate_luhn_iccid(
        getattr(profile, "region", "US"), getattr(profile, "mcc_mnc", "310260"), rng=det_rng
    )
    mac = getattr(profile, "mac_address", "") or generate_oem_mac_address(oem.ieee_oui_prefixes[0], rng=det_rng)
    serial = getattr(profile, "hardware_serial", "") or generate_oem_hardware_serial(oem.serial_prefix, rng=det_rng)
    fp = getattr(profile, "build_fingerprint", "") or oem.build_fingerprint
    boot_hash = hashlib.sha256(f"{fp}:{serial}:{imei}".encode("utf-8")).hexdigest()

    ram_total = int(getattr(profile, "ram_total_kb", 0) or oem.ram_total_kb)
    storage_total = int(getattr(profile, "storage_total_bytes", 0) or oem.storage_total_bytes)
    age_days = max(0, int(getattr(profile, "device_age_days", 0) or 0))
    # Veteran devices accumulate media cache & user files over weeks/months (free space drops from 58% down to ~34-48%)
    free_storage_ratio = max(0.32, 0.58 - min(0.24, age_days * 0.0015))
    health_ratio_pct = round(max(89.0, 96.0 - min(6.5, age_days * 0.035)), 1)
    charge_cycles = max(12, 14 + int(age_days * 0.85))
    batt_lvl = int(s.get("battery_level", 64))
    batt_temp = float(s.get("battery_temperature_c", 31.8))
    # Electrochemical Li-poly voltage curve coupled to battery_level: V(pct) ≈ 3600 + pct * 7.5 mV (±35mV)
    raw_volt = int(s.get("battery_voltage_mv", 0))
    expected_volt = 3600 + int(batt_lvl * 7.5)
    batt_volt = raw_volt if (raw_volt and abs(raw_volt - expected_volt) <= 110) else expected_volt
    design_uah = oem.battery_design_uah
    full_uah = int(design_uah * (health_ratio_pct / 100.0))
    counter_uah = int(full_uah * (batt_lvl / 100.0))

    soc_mfg_low = oem.soc_manufacturer.lower()
    kernel_gpu_node = "/dev/mali0" if ("mediatek" in soc_mfg_low or "google" in soc_mfg_low or "samsung" in soc_mfg_low) else "/dev/kgsl-3d0"
    aaudio_dsp = "MediaTek Tensilica HiFi 5" if "mediatek" in soc_mfg_low else "Qualcomm Hexagon QDSP v75"
    usb_vid_map = {
        "samsung": "0x04e8", "xiaomi": "0x2717", "redmi": "0x2717", "poco": "0x2717",
        "google": "0x18d1", "oneplus": "0x2a70", "oppo": "0x22d9", "vivo": "0x2d95",
    }
    usb_vid = usb_vid_map.get(oem.brand.lower(), "0x04e8")

    # Mobile Radio / Proxy Network Synchronization (Wi-Fi vs Cellular 4G LTE / 5G NR)
    access_mode = str(getattr(profile, "access", "wifi") or "wifi").lower()
    ac2_mode = str(getattr(profile, "ac2", "") or "").lower()
    if not ac2_mode:
        ac2_mode = "nr" if access_mode == "5g" else ("lte" if access_mode == "4g" else "wifi5g")
    is_cellular = access_mode in ("4g", "5g", "lte", "nr", "mobile", "cellular")
    if is_cellular:
        net_iface = "ccmni0" if "mediatek" in soc_mfg_low else "rmnet_data0"
        net_data_type = "LTE" if (access_mode in ("4g", "lte") or ac2_mode == "lte") else "NR"
        link_speed = 150 if net_data_type == "LTE" else 650
        default_rtt = 58 if net_data_type == "LTE" else 38
        tcp_mss = 1410
        iface_mtu = 1450
        rsrp_dbm = -91 if net_data_type == "LTE" else -85
    else:
        net_iface = "wlan0"
        net_data_type = "NR"
        link_speed = 866
        default_rtt = 42
        tcp_mss = 1440
        iface_mtu = 1500
        rsrp_dbm = -88

    return {
        "BUILD": {
            "ro.product.brand": getattr(profile, "device_brand", oem.brand),
            "ro.product.manufacturer": getattr(profile, "device_manufacturer", oem.manufacturer),
            "ro.product.model": getattr(profile, "device_model", oem.model),
            "ro.product.name": getattr(profile, "device_product", "") or oem.product,
            "ro.product.device": getattr(profile, "device_code", "") or oem.device,
            "ro.product.board": getattr(profile, "soc_board", "") or oem.soc_board,
            "ro.build.id": getattr(profile, "rom", oem.build_id),
            "ro.build.version.incremental": getattr(profile, "rom_version", oem.build_incremental),
            "ro.build.version.release": getattr(profile, "os_version", oem.os_version),
            "ro.build.version.sdk": int(getattr(profile, "os_api", oem.os_api)),
            "ro.build.version.security_patch": getattr(profile, "security_patch", "") or oem.security_patch,
            "ro.build.fingerprint": fp,
            "ro.build.type": "user",
            "ro.build.tags": "release-keys",
            "ro.debuggable": 0,
            "ro.secure": 1,
            "ro.boot.verifiedbootstate": "green",
            "ro.boot.flash.locked": 1,
            "ro.boot.vbmeta.device_state": "locked",
            "selinux_status": "Enforcing",
        },
        "CPU_PROC": {
            "cpu_abi": getattr(profile, "cpu_abi", "arm64-v8a"),
            "soc_board": getattr(profile, "soc_board", "") or oem.soc_board,
            "soc_manufacturer": oem.soc_manufacturer,
            "cpuinfo_hardware": oem.cpuinfo_hardware,
            "cores": 8,
            "cpufreq_max_khz": 3_200_000,
            "arm_cntfrq_hz": 19_200_000,
            "kernel_version": oem.kernel_version,
            "kernel_driver_node": kernel_gpu_node,
            "proc_cmdline": _proc_cmdline_for_soc(
                oem.soc_manufacturer, getattr(profile, "soc_board", "") or oem.soc_board
            ),
            "raw_syscall_cycles_p50": 420,
            "tracer_pid": 0,
            "thermal_zones_count": 24,
            "cpu_temp_celsius": round(batt_temp + 6.4, 1),
            "gpu_temp_celsius": round(batt_temp + 3.2, 1),
            "skin_temp_celsius": round(batt_temp - 1.8, 1),
        },
        "STORAGE": {
            "ram_total_kb": ram_total,
            "meminfo_free_kb": int(ram_total * 0.34),
            "storage_total_bytes": storage_total,
            "statfs_free_bytes": int(storage_total * free_storage_ratio),
            "ufs_cid": _jitter_ufs_cid(oem.ufs_cid, det_rng),
            "storage_fs_type": "f2fs",
            "block_size_bytes": 4096,
        },
        "DISPLAY_GPU": {
            "width_px": int(getattr(profile, "width_px", oem.width_px)),
            "height_px": int(getattr(profile, "height_px", oem.height_px)),
            "dpi": int(getattr(profile, "dpi", oem.dpi)),
            "xdpi": oem.xdpi,
            "ydpi": oem.ydpi,
            "refresh_rate": float(getattr(profile, "refresh_rate", 0.0) or oem.refresh_rate),
            "gl_vendor": getattr(profile, "gl_vendor", "") or oem.gl_vendor,
            "gl_renderer": getattr(profile, "gl_renderer", "") or oem.gl_renderer,
            "gl_version": getattr(profile, "gl_version", "") or oem.gl_version,
            "gl_shader_math_hash": hashlib.md5(f"{oem.gl_renderer}:{oem.gl_version}".encode("utf-8")).hexdigest()[:16],
            "vulkan_vendor_id": oem.vulkan_vendor_id,
            "vulkan_device_name": oem.vulkan_device_name,
            "vulkan_api_version": "1.3.269",
            "touchscreen_driver": oem.touchscreen_driver,
            "touch_max_pressure": 4095,
        },
        "SENSOR_MOTION": {
            "accel_x": ax,
            "accel_y": ay,
            "accel_z": az,
            "gravity_norm": round(math.sqrt(ax * ax + ay * ay + az * az), 5),
            "gyro_x": float(s.get("gyro_x", 0.0008)),
            "gyro_y": float(s.get("gyro_y", -0.0011)),
            "gyro_z": float(s.get("gyro_z", 0.0004)),
            "gyro_thermal_bias_drift_rad_s": 0.00018,
            "mag_x": float(s.get("mag_x", 14.2)),
            "mag_y": float(s.get("mag_y", -8.7)),
            "mag_z": float(s.get("mag_z", -38.4)),
            "magnetic_norm_ut": float(s.get("magnetic_norm_ut", 41.8)),
            "barometric_pressure_hpa": float(s.get("barometric_pressure_hpa", 1012.4)),
            "step_counter_session": int(s.get("step_counter_session", 640)),
            "rotation_vector": list(s.get("rotation_vector", [0.184, 0.042, 0.128, 0.973])),
            "imu_chip_name": str(s.get("imu_chip_name", "LSM6DSV16X")),
            "light_lux": float(s.get("light_lux", 215.0)),
            "proximity_cm": float(s.get("proximity_cm", 5.0)),
            "sensor_inventory": list(oem.sensor_inventory),
        },
        "IDENTITY_TEE": {
            "imei": imei,
            "hardware_serial": serial,
            "openudid": getattr(profile, "openudid", ""),
            "cdid": getattr(profile, "cdid", ""),
            "clientudid": getattr(profile, "clientudid", ""),
            "google_aid": getattr(profile, "google_aid", ""),
            "widevine_system_id": getattr(profile, "widevine_system_id", "") or oem.widevine_system_id,
            "widevine_security_level": "L1",
            "keymint_security_level": "TrustedEnvironment",
            "keymint_boot_key_hash": boot_hash,
            "drm_device_unique_id": hashlib.sha256(f"widevine:{serial}:{imei}".encode("utf-8")).hexdigest()[:32],
        },
        "SIM_CARRIER": {
            "sim_state": 5,  # SIM_STATE_READY
            "sim_serial_iccid": iccid,
            "carrier": getattr(profile, "carrier", "T-Mobile"),
            "mcc_mnc": getattr(profile, "mcc_mnc", "310260"),
            "sim_region": getattr(profile, "sim_region", "us"),
            "carrier_region": getattr(profile, "carrier_region", "US"),
            "carrier_region_v2": getattr(profile, "carrier_region_v2", "310"),
            "phone_type": 1,  # PHONE_TYPE_GSM
            "network_data_type": net_data_type,
            "cellular_rsrp_dbm": rsrp_dbm,
        },
        "NETWORK_MAC": {
            "mac_address": mac,
            "interface": net_iface,
            "access": access_mode,
            "ac2": ac2_mode,
            "link_speed_mbps": link_speed,
            "rtt_ms": int(s.get("rtt_ms", default_rtt)),
            "tcp_initial_ttl": 64,
            "tcp_mss": tcp_mss,
            "interface_mtu": iface_mtu,
        },
        "APPS_AUDIO": {
            "audio_devices": ["builtin_speaker", "builtin_mic"],
            "audio_sample_rate_hz": 48_000,
            "aaudio_exclusive_mode": True,
            "aaudio_burst_frames": 192,
            "aaudio_dsp_arch": aaudio_dsp,
            "usb_controller": "dwc3",
            "usb_vendor_id": usb_vid,
            "hardware_video_decoder": oem.hardware_video_decoder,
            "camera2_lens_count": 4,
            "nfc_hce_supported": True,
            "adb_enabled": 0,
            "development_settings_enabled": 0,
            "mock_location": 0,
            "vpn_active": 0,
            "root_detected": False,
            "hook_framework_detected": False,
        },
        "BATTERY": {
            "battery_level": batt_lvl,
            "battery_charging": bool(s.get("battery_charging", False)),
            "battery_temperature_c": batt_temp,
            "battery_voltage_mv": batt_volt,
            "battery_current_now_ua": -245_000,  # Negative uA = natural discharge on battery
            "battery_charge_counter_uah": counter_uah,
            "battery_charge_full_uah": full_uah,
            "battery_charge_full_design_uah": design_uah,
            "battery_health_ratio_pct": health_ratio_pct,
            "battery_charge_cycles": charge_cycles,
        },
    }


def build_argus_telemetry_frame(profile: Any, sensor_dict: dict[str, Any] | None = None) -> ArgusHardwareTelemetryFrame:
    """Create a strongly-typed `ArgusHardwareTelemetryFrame` from a `DeviceProfile`."""
    matrix = build_10group_collector_payload(profile, sensor_dict=sensor_dict)
    sm = matrix["SENSOR_MOTION"]
    return ArgusHardwareTelemetryFrame(
        model=matrix["BUILD"]["ro.product.model"],
        brand=matrix["BUILD"]["ro.product.brand"],
        soc_board=matrix["BUILD"]["ro.product.board"],
        build_fingerprint=matrix["BUILD"]["ro.build.fingerprint"],
        gl_renderer=matrix["DISPLAY_GPU"]["gl_renderer"],
        imei=matrix["IDENTITY_TEE"]["imei"],
        sim_serial_iccid=matrix["SIM_CARRIER"]["sim_serial_iccid"],
        mac_address=matrix["NETWORK_MAC"]["mac_address"],
        widevine_system_id=matrix["IDENTITY_TEE"]["widevine_system_id"],
        accel_xyz=(float(sm["accel_x"]), float(sm["accel_y"]), float(sm["accel_z"])),
        gyro_xyz=(float(sm["gyro_x"]), float(sm["gyro_y"]), float(sm["gyro_z"])),
        mag_xyz=(float(sm["mag_x"]), float(sm["mag_y"]), float(sm["mag_z"])),
        battery_level=int(matrix["BATTERY"]["battery_level"]),
        battery_temp_c=float(matrix["BATTERY"]["battery_temperature_c"]),
        battery_voltage_mv=int(matrix["BATTERY"]["battery_voltage_mv"]),
        ram_total_kb=int(matrix["STORAGE"]["ram_total_kb"]),
        storage_total_bytes=int(matrix["STORAGE"]["storage_total_bytes"]),
        sec_env_flags=0,
    )


# ============================================================================
# 5. ANTI-AKAMAI TEMPORAL ANCHOR (Δt = 0ms) & CRONET NETWORK QUALITY
# ============================================================================

@dataclass(frozen=True, slots=True)
class TemporalAnchor:
    """Locks all 6 TikTok request timestamps to a single millisecond epoch (Δt = 0ms).

    Akamai Bot Manager Premier & ByteDance Risk Engine compare:
      1. URL query `_rticket` (ms)
      2. HTTP header `x-ss-req-ticket` (ms)
      3. URL query `ts` (s = ms // 1000)
      4. MetaSec `X-Khronos` (s = ms // 1000)
      5. `tt-ticket-guard-client-data` / `tt-device-guard-client-data` `timestamp` (s)
      6. `ttreq` Cronet cookie 64-bit millisecond timestamp
    Any clock drift between these fields exposes an artificial multi-stage signing wrapper.
    """

    epoch_ms: int

    @classmethod
    def now(cls, ts_sec: int | None = None, sub_ms: int | None = None) -> TemporalAnchor:
        if ts_sec is not None:
            offset = sub_ms if sub_ms is not None else (100 + secrets.randbelow(899))
            return cls(epoch_ms=int(ts_sec) * 1000 + offset)
        return cls(epoch_ms=int(time.time() * 1000))

    @property
    def epoch_sec(self) -> int:
        return self.epoch_ms // 1000

    @property
    def rticket_str(self) -> str:
        return str(self.epoch_ms)

    @property
    def ts_str(self) -> str:
        return str(self.epoch_sec)


def format_cronet_network_headers(rtt_ms: int = 42, access: str = "wifi") -> dict[str, str]:
    """Synthesize `libsscronet.so` network quality headers expected by Akamai Edge WAF.

    Matches `TTNet` native `CronetLibraryLoader` NQE (Network Quality Estimator) telemetry:
      - `x-net-info`: `rtt=<http_rtt>;tcp_rtt=<tcp_rtt>;kbps=<downlink_kbps>;net=<access>;nqe=<3|4>`
      - `x-tt-network-quality`: `4` (4 = Good/Excellent, 3 = Moderate)
    Automatically adjusts TCP RTT ratio and downlink bandwidth (`kbps`) for cellular (`4g`/`5g`) vs `wifi`.
    """
    net_mode = (access or "wifi").strip().lower()
    if net_mode in ("4g", "lte"):
        http_rtt = max(28, int(rtt_ms))
        tcp_rtt = max(20, int(http_rtt * 0.78))
        kbps = max(2_800, int(68_000 / max(1.0, tcp_rtt / 20.0)))
    elif net_mode in ("5g", "nr"):
        http_rtt = max(18, int(rtt_ms))
        tcp_rtt = max(12, int(http_rtt * 0.74))
        kbps = max(8_500, int(145_000 / max(1.0, tcp_rtt / 16.0)))
    else:
        net_mode = "wifi"
        http_rtt = max(12, int(rtt_ms))
        tcp_rtt = max(8, int(http_rtt * 0.72))
        kbps = max(4_500, int(180_000 / max(1.0, tcp_rtt / 15.0)))
    nqe_level = "4" if http_rtt < 110 else "3"
    return {
        "x-net-info": f"rtt={http_rtt};tcp_rtt={tcp_rtt};kbps={kbps};net={net_mode};nqe={nqe_level}",
        "x-tt-network-quality": nqe_level,
    }


# ============================================================================
# 6. DETERMINISTIC OPEN-SOURCE HARDWARE AUDIT ENGINE (NON-SUBJECTIVE VERIFICATION)
# ============================================================================

@dataclass(frozen=True, slots=True)
class HardwareAuditCheckResult:
    """Single deterministic check result referenced to an open-source audit project."""

    check_id: str
    oss_source: str
    passed: bool
    weight: int
    evidence: str
    remediation: str = ""


@dataclass(frozen=True, slots=True)
class HardwareAuditReport:
    """Quantitative 100-point hardware authenticity & anti-bot audit report."""

    score: int
    max_score: int
    grade: str  # "A+ (DEVICE_INTEGRITY_CERTIFIED)" | "B (WARN)" | "F (SPOOF_DETECTED)"
    passed_checks: int
    total_checks: int
    checks: tuple[HardwareAuditCheckResult, ...]

    @property
    def is_certified(self) -> bool:
        return self.score >= 95 and all(c.passed for c in self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "max_score": self.max_score,
            "grade": self.grade,
            "is_certified": self.is_certified,
            "passed_checks": self.passed_checks,
            "total_checks": self.total_checks,
            "checks": [
                {
                    "check_id": c.check_id,
                    "oss_source": c.oss_source,
                    "passed": c.passed,
                    "weight": c.weight,
                    "evidence": c.evidence,
                    "remediation": c.remediation,
                }
                for c in self.checks
            ],
        }


class HardwareAuditEngine:
    """Evaluates a `DeviceProfile` and its 10-Group Matrix against 12 deterministic rule suites
    extracted directly from 5 open-source Android security & attestation repositories:

    1. `nelenkov/android-device-check` (`check-device-props.py`):
       - `ro.debuggable == 0`, `ro.secure == 1`, `ro.build.type == "user"`,
         `ro.build.tags == "release-keys"`, `ro.boot.verifiedbootstate == "green"`,
         `selinux_status == "Enforcing"`.
    2. `chiteroman/PlayIntegrityFix` & `google/android-key-attestation`:
       - Canonical 6-segment `ro.build.fingerprint` (`brand/product/device:version/id/inc:user/release-keys`)
         matching `os_version`, `rom` (`build_id`), and `YYYY-MM-DD` `security_patch`.
    3. `xTheEc0/Android-Device-Hardware-Specs-Database`:
       - Cross-layer SoC Board (`ro.product.board`) <-> `/proc/cpuinfo` <-> OpenGL `gl_renderer`
         <-> `vulkan_vendor_id` (`0x5143` Qualcomm Adreno vs `0x13B5` ARM Mali/Immortalis)
         <-> Hardware Video Codec (`c2.qti.*` vs `c2.exynos.*` vs `c2.mtk.*`).
    4. `framgia/android-emulator-detector`, `scottyab/rootbeer` & `reveny/Android-Native-Root-Detector`:
       - Zero emulator/QEMU/Goldfish/Cuttlefish/Nox/LDPlayer/MuMu substrings across all 10 groups,
         non-emulator `openudid != 9774d56d682e549c`, `tracer_pid == 0`, `adb_enabled == 0`.
    5. `trustdecision/trustdevice-android` & `AppSentinelLabs/android-sdk-official`:
       - ISO/IEC 7812 Luhn IMEI matching OEM GSMA TAC prefix, ITU-T E.118 Luhn 20-digit ICCID,
         IEEE OUI MAC prefix matching OEM brand, and 6-DoF handheld gravity norm
         $\\|g\\| \\in [9.75, 9.86]\\text{ m/s}^2$ with non-flat pitch/roll tilt ($|a_y| > 1.0\\text{ m/s}^2$).
    """

    _EMULATOR_TOKENS: Final[tuple[str, ...]] = (
        "goldfish", "ranchu", "vbox", "ttvm", "nox", "bluestacks",
        "ldplayer", "genymotion", "sdk_gphone", "generic_x86", "cuttlefish",
        "andy", "droid4x", "windroy", "memu", "koplayer",
    )

    @classmethod
    def audit_profile(cls, profile: Any, sensor_dict: dict[str, Any] | None = None) -> HardwareAuditReport:
        """Run all 12 open-source hardware authenticity checks and return a `HardwareAuditReport`."""
        matrix = build_10group_collector_payload(profile, sensor_dict=sensor_dict)
        build_g = matrix["BUILD"]
        cpu_g = matrix["CPU_PROC"]
        disp_g = matrix["DISPLAY_GPU"]
        sens_g = matrix["SENSOR_MOTION"]
        id_g = matrix["IDENTITY_TEE"]
        sim_g = matrix["SIM_CARRIER"]
        net_g = matrix["NETWORK_MAC"]
        app_g = matrix["APPS_AUDIO"]
        bat_g = matrix["BATTERY"]

        checks: list[HardwareAuditCheckResult] = []

        # Check 1 (nelenkov/android-device-check): Verified Boot & Production Build Properties
        c1_ok = (
            build_g["ro.debuggable"] == 0
            and build_g["ro.secure"] == 1
            and build_g["ro.build.type"] == "user"
            and build_g["ro.build.tags"] == "release-keys"
            and build_g["ro.boot.verifiedbootstate"] == "green"
            and build_g["ro.boot.flash.locked"] == 1
            and build_g["selinux_status"] == "Enforcing"
        )
        checks.append(HardwareAuditCheckResult(
            check_id="CTS_VERIFIED_BOOT_PROPS",
            oss_source="nelenkov/android-device-check (check-device-props.py)",
            passed=c1_ok,
            weight=10,
            evidence=f"type={build_g['ro.build.type']}, tags={build_g['ro.build.tags']}, vbstate={build_g['ro.boot.verifiedbootstate']}, selinux={build_g['selinux_status']}",
            remediation="" if c1_ok else "Force user/release-keys, ro.debuggable=0, ro.secure=1, green verifiedbootstate.",
        ))

        # Check 2 (chiteroman/PlayIntegrityFix): Canonical 6-part Fingerprint Grammar & Cross-Field Match
        fp = str(build_g["ro.build.fingerprint"])
        fp_parts_ok = False
        if ":" in fp and fp.endswith(":user/release-keys"):
            segs = fp.split(":")
            if len(segs) == 3 and len(segs[0].split("/")) == 3 and len(segs[1].split("/")) == 3:
                _, _, fp_dev = segs[0].split("/")
                fp_rel, _, _ = segs[1].split("/")
                fp_parts_ok = (
                    fp_rel == str(build_g["ro.build.version.release"])
                    and fp_dev.lower() == str(build_g["ro.product.device"]).lower()
                )
        checks.append(HardwareAuditCheckResult(
            check_id="PIF_FINGERPRINT_CANONICAL_MATCH",
            oss_source="chiteroman/PlayIntegrityFix & google/android-key-attestation",
            passed=fp_parts_ok,
            weight=10,
            evidence=f"fingerprint={fp}",
            remediation="" if fp_parts_ok else "Align ro.build.fingerprint device and release version with ro.product.device and ro.build.version.release.",
        ))

        # Check 3 (google/android-key-attestation): Security Patch ISO Date Format (YYYY-MM-DD)
        sec_patch = str(build_g["ro.build.version.security_patch"])
        sp_parts = sec_patch.split("-")
        c3_ok = (
            len(sp_parts) == 3
            and len(sp_parts[0]) == 4 and sp_parts[0].isdigit() and 2021 <= int(sp_parts[0]) <= 2027
            and len(sp_parts[1]) == 2 and sp_parts[1].isdigit() and 1 <= int(sp_parts[1]) <= 12
            and len(sp_parts[2]) == 2 and sp_parts[2].isdigit() and 1 <= int(sp_parts[2]) <= 31
        )
        checks.append(HardwareAuditCheckResult(
            check_id="KEYMINT_SECURITY_PATCH_LEVEL",
            oss_source="google/android-key-attestation",
            passed=c3_ok,
            weight=8,
            evidence=f"security_patch={sec_patch}",
            remediation="" if c3_ok else "Provide valid YYYY-MM-DD OEM security patch level.",
        ))

        # Check 4 (xTheEc0/Android-Device-Hardware-Specs-Database): SoC Board <-> GPU <-> Vulkan <-> Codec Coherence
        board = str(cpu_g["soc_board"]).lower()
        soc_ref = _SOC_HARDWARE_PROFILES.get(board)
        allowed_renderers = (
            ({soc_ref[3]} | set(SOC_BOARD_ALTERNATE_RENDERERS.get(board, ())))
            if soc_ref is not None
            else set()
        )
        c4_ok = (
            soc_ref is not None
            and disp_g["gl_vendor"] == soc_ref[2]
            and disp_g["gl_renderer"] in allowed_renderers
            and disp_g["vulkan_vendor_id"] == soc_ref[5]
            and app_g["hardware_video_decoder"] == soc_ref[6]
        )
        checks.append(HardwareAuditCheckResult(
            check_id="SOC_GPU_VULKAN_CODEC_COHERENCE",
            oss_source="xTheEc0/Android-Device-Hardware-Specs-Database",
            passed=c4_ok,
            weight=12,
            evidence=f"board={board}, gpu={disp_g['gl_renderer']}, vulkan=0x{disp_g['vulkan_vendor_id']:04x}, codec={app_g['hardware_video_decoder']}",
            remediation="" if c4_ok else "Match ro.product.board to authentic SoC GPU renderer, Vulkan PCI vendor ID, and MediaCodec.",
        ))

        # Check 5 (framgia/android-emulator-detector & scottyab/rootbeer): Zero Emulator / Virtualization Signatures
        blob_low = str(matrix).lower()
        leaked_tokens = [tok for tok in cls._EMULATOR_TOKENS if tok in blob_low]
        c5_ok = (
            len(leaked_tokens) == 0
            and id_g["openudid"] != "9774d56d682e549c"
            and len(str(id_g["openudid"])) == 16
        )
        checks.append(HardwareAuditCheckResult(
            check_id="ANTI_EMULATOR_SIGNATURE_SCAN",
            oss_source="framgia/android-emulator-detector & scottyab/rootbeer",
            passed=c5_ok,
            weight=10,
            evidence=f"openudid={id_g['openudid']}, emulator_leaks={leaked_tokens}",
            remediation="" if c5_ok else f"Remove emulator substrings {leaked_tokens} and replace openudid.",
        ))

        # Check 6 (reveny/Android-Native-Root-Detector): Native Runtime Anti-Tamper & TracerPid=0
        c6_ok = (
            cpu_g["tracer_pid"] == 0
            and app_g["adb_enabled"] == 0
            and app_g["development_settings_enabled"] == 0
            and not app_g["root_detected"]
            and not app_g["hook_framework_detected"]
        )
        checks.append(HardwareAuditCheckResult(
            check_id="NATIVE_RUNTIME_STEALTH_ATTESTATION",
            oss_source="reveny/Android-Native-Root-Detector",
            passed=c6_ok,
            weight=8,
            evidence=f"tracer_pid={cpu_g['tracer_pid']}, adb={app_g['adb_enabled']}, root={app_g['root_detected']}",
            remediation="" if c6_ok else "Ensure TracerPid=0, adb_enabled=0, and zero root/hook flags.",
        ))

        # Check 7 (trustdecision/trustdevice-android): GSMA TAC & ISO/IEC 7812 Luhn IMEI Verification
        imei = str(id_g["imei"])
        brand_low = str(build_g["ro.product.brand"]).lower()
        oem_spec = select_authentic_oem_spec(model=str(build_g["ro.product.model"]))
        brand_tacs = _BRAND_TAC_OUI_DEFAULTS.get(brand_low, ((), (), ""))[0]
        allowed_tacs = set(brand_tacs) | set(oem_spec.gsma_tacs)
        c7_ok = (
            len(imei) == 15
            and verify_luhn(imei)
            and (not allowed_tacs or imei[:8] in allowed_tacs)
        )
        checks.append(HardwareAuditCheckResult(
            check_id="GSMA_TAC_LUHN_IMEI_VALIDITY",
            oss_source="trustdecision/trustdevice-android",
            passed=c7_ok,
            weight=10,
            evidence=f"imei={imei}, tac={imei[:8]}, luhn_valid={verify_luhn(imei)}",
            remediation="" if c7_ok else "Generate 15-digit Luhn-valid IMEI from OEM GSMA TAC prefix.",
        ))

        # Check 8 (ITU-T E.118 & trustdecision/trustdevice-android): SIM ICCID Luhn & SIM_STATE_READY
        iccid = str(sim_g["sim_serial_iccid"])
        c8_ok = (
            len(iccid) in (19, 20)
            and iccid.startswith("89")
            and verify_luhn(iccid)
            and sim_g["sim_state"] == 5
        )
        checks.append(HardwareAuditCheckResult(
            check_id="ITU_E118_LUHN_ICCID_VALIDITY",
            oss_source="trustdecision/trustdevice-android & ITU-T E.118",
            passed=c8_ok,
            weight=8,
            evidence=f"iccid={iccid}, sim_state={sim_g['sim_state']}, luhn_valid={verify_luhn(iccid)}",
            remediation="" if c8_ok else "Generate 20-digit 89... ITU-T E.118 Luhn-valid ICCID with sim_state=5.",
        ))

        # Check 9 (AppSentinelLabs/android-sdk-official): IEEE OUI Wi-Fi MAC Brand Alignment
        mac = str(net_g["mac_address"]).upper()
        brand_ouis = _BRAND_TAC_OUI_DEFAULTS.get(brand_low, ((), (), ""))[1]
        allowed_ouis = {o.upper() for o in brand_ouis} | {o.upper() for o in oem_spec.ieee_oui_prefixes}
        c9_ok = (
            len(mac.split(":")) == 6
            and mac != "02:00:00:00:00:00"
            and (not allowed_ouis or mac[:8] in allowed_ouis)
        )
        checks.append(HardwareAuditCheckResult(
            check_id="IEEE_OUI_MAC_VENDOR_ALIGNMENT",
            oss_source="AppSentinelLabs/android-sdk-official",
            passed=c9_ok,
            weight=6,
            evidence=f"mac={mac}, oui={mac[:8]}, brand={brand_low}",
            remediation="" if c9_ok else f"Use IEEE OUI prefix registered to {brand_low}.",
        ))

        # Check 10 (AppSentinelLabs/android-sdk-official): 6-DoF Handheld Gravity Physics & Sensor Chips
        g_norm = float(sens_g["gravity_norm"])
        ay = abs(float(sens_g["accel_y"]))
        ax = abs(float(sens_g["accel_x"]))
        c10_ok = (
            9.74 <= g_norm <= 9.87
            and ay >= 1.0  # natural human hand pitch tilt (never flat 0.0 on table)
            and ax > 0.0001
            and len(sens_g["sensor_inventory"]) >= 4
        )
        checks.append(HardwareAuditCheckResult(
            check_id="HANDHELD_6DOF_GRAVITY_PHYSICS",
            oss_source="AppSentinelLabs/android-sdk-official & ByteDance Argus Sensor Gate",
            passed=c10_ok,
            weight=8,
            evidence=f"||g||={g_norm} m/s², accel=({sens_g['accel_x']}, {sens_g['accel_y']}, {sens_g['accel_z']}), chips={len(sens_g['sensor_inventory'])}",
            remediation="" if c10_ok else "Synthesize tilted handheld gravity vector (||g|| ≈ 9.81, pitch ∈ [22°, 58°]).",
        ))

        # Check 11 (DeviceFarmer/stf-device-db): Display Geometry, Physical xdpi/ydpi & Refresh Rate
        w_px = int(disp_g["width_px"])
        h_px = int(disp_g["height_px"])
        dpi = int(disp_g["dpi"])
        c11_ok = (
            h_px > w_px >= 720
            and 240 <= dpi <= 640
            and 60.0 <= float(disp_g["refresh_rate"]) <= 165.0
            and abs(float(disp_g["xdpi"]) - dpi) <= 80.0
        )
        checks.append(HardwareAuditCheckResult(
            check_id="STF_DISPLAY_GEOMETRY_COHERENCE",
            oss_source="DeviceFarmer/stf-device-db",
            passed=c11_ok,
            weight=5,
            evidence=f"res={w_px}x{h_px}, dpi={dpi}, xdpi={disp_g['xdpi']}, hz={disp_g['refresh_rate']}",
            remediation="" if c11_ok else "Align width/height/dpi/xdpi with OpenSTF physical display specs.",
        ))

        # Check 12 (trustdecision/trustdevice-android & Androiky 128-vector Physics):
        # Battery Electrochemical Curve V(pct) ≈ 3600 + pct*7.5mV, Coulomb Counter & Thermal Gradient (T_cpu >= T_gpu >= T_batt >= T_skin)
        lvl = int(bat_g["battery_level"])
        temp_c = float(bat_g["battery_temperature_c"])
        volt_mv = int(bat_g["battery_voltage_mv"])
        expected_v = 3600 + int(lvl * 7.5)
        t_cpu = float(cpu_g.get("cpu_temp_celsius", temp_c + 6.0))
        t_gpu = float(cpu_g.get("gpu_temp_celsius", temp_c + 3.0))
        t_skin = float(cpu_g.get("skin_temp_celsius", temp_c - 1.5))
        c12_ok = (
            15 <= lvl <= 95
            and 24.0 <= temp_c <= 41.0
            and 3500 <= volt_mv <= 4450
            and abs(volt_mv - expected_v) <= 120
            and (t_cpu >= t_gpu >= temp_c >= t_skin)
            and int(bat_g.get("battery_charge_counter_uah", 0)) <= int(bat_g.get("battery_charge_full_uah", 5_000_000))
        )
        checks.append(HardwareAuditCheckResult(
            check_id="BATTERY_ELECTROCHEMICAL_AND_THERMAL_GRADIENT",
            oss_source="trustdecision/trustdevice-android & Androiky 128-Vector Physics Auditor",
            passed=c12_ok,
            weight=5,
            evidence=f"level={lvl}%, voltage={volt_mv}mV (expected≈{expected_v}mV), gradient=({t_cpu}°C>={t_gpu}°C>={temp_c}°C>={t_skin}°C)",
            remediation="" if c12_ok else "Couple battery_voltage_mv to 3600 + level*7.5mV and enforce T_cpu >= T_gpu >= T_batt >= T_skin.",
        ))

        max_score = sum(c.weight for c in checks)
        earned = sum(c.weight for c in checks if c.passed)
        passed_cnt = sum(1 for c in checks if c.passed)
        if earned >= 95 and passed_cnt == len(checks):
            grade = "A+ (DEVICE_INTEGRITY_CERTIFIED)"
        elif earned >= 80:
            grade = "B (MINOR_ANOMALY_WARN)"
        else:
            grade = "F (SPOOF_OR_EMULATOR_DETECTED)"

        return HardwareAuditReport(
            score=earned,
            max_score=max_score,
            grade=grade,
            passed_checks=passed_cnt,
            total_checks=len(checks),
            checks=tuple(checks),
        )

