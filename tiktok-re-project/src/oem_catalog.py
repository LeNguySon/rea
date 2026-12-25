from __future__ import annotations

from collections import defaultdict
from functools import lru_cache
import json
from pathlib import Path
import secrets
import sys
import threading
from typing import Any, Callable, Final

DEFAULT_CATALOG_PATH: Final[Path] = (
    Path(__file__).resolve().parent.parent / "data" / "oem_device_catalog.json"
)

NON_PROD_FINGERPRINT_MARKERS: Final[tuple[str, ...]] = (
    ":eng/",
    ":userdebug/",
    "test-keys",
    "dev-keys",
    "eng.root",
    "_beta",
    "canary",
    "generic_system",
    "aosp_",
    "emulator",
    "vsoc_",
    "sdk_gphone",
)

GENERIC_TREBLE_TOKENS: Final[frozenset[str]] = frozenset({
    "qssi",
    "qssi_64",
    "missi",
    "missi_phone_global",
    "missi_phone_cn_only64",
    "miproduct",
    "mivendor",
    "ossi",
    "mainline",
    "generic",
    "mssi_64_ww_armv82",
    "sys_mssi_64_ww_armv82",
    "alps",
    "magic",
    "unknown",
    "android",
    "qti",
    "qualcomm",
    "system_ext_qcom",
    "common",
    "mgvi_64_armv82",
    "mgvi_64_64only_ww_armv82",
})

EXTENDED_SOC_HARDWARE_PROFILES: Final[dict[str, tuple[str, str, str, str, str, int, str]]] = {
    "sun": (
        "QTI", "Qualcomm Technologies, Inc SUN", "Qualcomm", "Adreno (TM) 830",
        "OpenGL ES 3.2 V@0800.0 (GIT@4c1a9f2d80, I3b9e14a02)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "cliffs": (
        "QTI", "Qualcomm Technologies, Inc CLIFFS", "Qualcomm", "Adreno (TM) 735",
        "OpenGL ES 3.2 V@0746.12 (GIT@7b21e4a809, I51c02d714)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "volcano": (
        "QTI", "Qualcomm Technologies, Inc VOLCANO", "Qualcomm", "Adreno (TM) 810",
        "OpenGL ES 3.2 V@0781.0 (GIT@8d40c1f522, I1a7e93b40)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "sm7475": (
        "QTI", "Qualcomm Technologies, Inc SM7475", "Qualcomm", "Adreno (TM) 725",
        "OpenGL ES 3.2 V@0615.50 (GIT@5e81ec0141, Icc5bd9b9d5)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "ukee": (
        "QTI", "Qualcomm Technologies, Inc UKEE", "Qualcomm", "Adreno (TM) 725",
        "OpenGL ES 3.2 V@0615.50 (GIT@5e81ec0141, Icc5bd9b9d5)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "crow": (
        "QTI", "Qualcomm Technologies, Inc CROW", "Qualcomm", "Adreno (TM) 720",
        "OpenGL ES 3.2 V@0676.53 (GIT@3f74b2a901, I9c21d4e60)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "parrot": (
        "QTI", "Qualcomm Technologies, Inc PARROT", "Qualcomm", "Adreno (TM) 710",
        "OpenGL ES 3.2 V@0615.77 (GIT@2a61c9e405, I4d10f8b23)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "cape": (
        "QTI", "Qualcomm Technologies, Inc CAPE", "Qualcomm", "Adreno (TM) 730",
        "OpenGL ES 3.2 V@0615.48 (GIT@a190d4c211, I82b71e930)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "bengal": (
        "QTI", "Qualcomm Technologies, Inc BENGAL", "Qualcomm", "Adreno (TM) 610",
        "OpenGL ES 3.2 V@0502.41 (GIT@6c43e1a928, I3a12c8d55)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "holi": (
        "QTI", "Qualcomm Technologies, Inc HOLI", "Qualcomm", "Adreno (TM) 619",
        "OpenGL ES 3.2 V@0502.45 (GIT@9e51b2c714, I6d49a1e32)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "blair": (
        "QTI", "Qualcomm Technologies, Inc BLAIR", "Qualcomm", "Adreno (TM) 619",
        "OpenGL ES 3.2 V@0530.51 (GIT@1d82f4a630, I7c20b9f41)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "pitti": (
        "QTI", "Qualcomm Technologies, Inc PITTI", "Qualcomm", "Adreno (TM) 613",
        "OpenGL ES 3.2 V@0615.65 (GIT@4b73e8c102, I2f90a5d66)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "ravelin": (
        "QTI", "Qualcomm Technologies, Inc RAVELIN", "Qualcomm", "Adreno (TM) 613",
        "OpenGL ES 3.2 V@0615.62 (GIT@5c82d1b904, I1e47f3a88)", 0x5143, "c2.qti.hevc.decoder",
    ),
    "zumapro": (
        "Google", "Google Tensor G4 (ZUMAPRO)", "ARM", "Mali-G715",
        "OpenGL ES 3.2 v1.r49p0-01eac0", 0x13B5, "c2.exynos.hevc.decoder",
    ),
    "laguna": (
        "Google", "Google Tensor G5 (LAGUNA)", "Imagination Technologies", "PowerVR DXT-48-1536",
        "OpenGL ES 3.2 build 24.2@6603887", 0x1010, "c2.exynos.hevc.decoder",
    ),
    "mt6991": (
        "Mediatek", "MT6991", "ARM", "Immortalis-G925 MC12",
        "OpenGL ES 3.2 v1.r51p0-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "mt6897": (
        "Mediatek", "MT6897", "ARM", "Mali-G615 MC6",
        "OpenGL ES 3.2 v1.r47p0-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "mt6899": (
        "Mediatek", "MT6899", "ARM", "Mali-G720 MC7",
        "OpenGL ES 3.2 v1.r49p0-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "mt6878": (
        "Mediatek", "MT6878", "ARM", "Mali-G615 MC2",
        "OpenGL ES 3.2 v1.r47p0-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "mt6886": (
        "Mediatek", "MT6886", "ARM", "Mali-G610 MC4",
        "OpenGL ES 3.2 v1.r44p0-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "mt6855": (
        "Mediatek", "MT6855", "Imagination Technologies", "IMG BXM-8-256",
        "OpenGL ES 3.2 build 23.3@6512818", 0x1010, "c2.mtk.hevc.decoder",
    ),
    "mt6835": (
        "Mediatek", "MT6835", "ARM", "Mali-G57 MC2",
        "OpenGL ES 3.2 v1.r38p1-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "mt6789": (
        "Mediatek", "MT6789", "ARM", "Mali-G57 MC2",
        "OpenGL ES 3.2 v1.r38p1-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "mt6768": (
        "Mediatek", "MT6768", "ARM", "Mali-G52 MC2",
        "OpenGL ES 3.2 v1.r32p1-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "s5e9945": (
        "Samsung", "Samsung Exynos 2400 (S5E9945)", "Samsung Electronics Co., Ltd.", "Samsung Xclipse 940",
        "OpenGL ES 3.2 Angle (Samsung Xclipse 940)", 0x144D, "c2.exynos.hevc.decoder",
    ),
    "s5e8845": (
        "Samsung", "Samsung Exynos 1480 (S5E8845)", "Samsung Electronics Co., Ltd.", "Samsung Xclipse 530",
        "OpenGL ES 3.2 Angle (Samsung Xclipse 530)", 0x144D, "c2.exynos.hevc.decoder",
    ),
    "s5e8855": (
        "Samsung", "Samsung Exynos 1580 (S5E8855)", "Samsung Electronics Co., Ltd.", "Samsung Xclipse 540",
        "OpenGL ES 3.2 Angle (Samsung Xclipse 540)", 0x144D, "c2.exynos.hevc.decoder",
    ),
    "s5e8825": (
        "Samsung", "Samsung Exynos 1280 (S5E8825)", "ARM", "Mali-G68",
        "OpenGL ES 3.2 v1.r38p1-01eac0", 0x13B5, "c2.exynos.hevc.decoder",
    ),
    "s5e9925": (
        "Samsung", "Samsung Exynos 2200 (S5E9925)", "Samsung Electronics Co., Ltd.", "Samsung Xclipse 920",
        "OpenGL ES 3.2 Angle (Samsung Xclipse 920)", 0x144D, "c2.exynos.hevc.decoder",
    ),
    "s5e8535": (
        "Samsung", "Samsung Exynos 1330 (S5E8535)", "ARM", "Mali-G68 MP2",
        "OpenGL ES 3.2 v1.r38p1-01eac0", 0x13B5, "c2.exynos.hevc.decoder",
    ),
    "mt6877": (
        "Mediatek", "MT6877", "ARM", "Mali-G68 MC4",
        "OpenGL ES 3.2 v1.r38p1-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "mt6983": (
        "Mediatek", "MT6983", "ARM", "Mali-G710 MC10",
        "OpenGL ES 3.2 v1.r41p0-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "mt6985": (
        "Mediatek", "MT6985", "ARM", "Immortalis-G715 MC11",
        "OpenGL ES 3.2 v1.r44p0-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "mt6893": (
        "Mediatek", "MT6893", "ARM", "Mali-G77 MC9",
        "OpenGL ES 3.2 v1.r38p1-01eac0", 0x13B5, "c2.mtk.hevc.decoder",
    ),
    "erd9945": (
        "Samsung", "Samsung Exynos 2400 (S5E9945)", "Samsung Electronics Co., Ltd.", "Samsung Xclipse 940",
        "OpenGL ES 3.2 Angle (Samsung Xclipse 940)", 0x144D, "c2.exynos.hevc.decoder",
    ),
    "erd8845": (
        "Samsung", "Samsung Exynos 1480 (S5E8845)", "Samsung Electronics Co., Ltd.", "Samsung Xclipse 530",
        "OpenGL ES 3.2 Angle (Samsung Xclipse 530)", 0x144D, "c2.exynos.hevc.decoder",
    ),
    "erd8835": (
        "Samsung", "Samsung Exynos 1380 (S5E8835)", "ARM", "Mali-G68 MP5",
        "OpenGL ES 3.2 v1.r38p1-01eac0", 0x13B5, "c2.exynos.hevc.decoder",
    ),
    "erd8535": (
        "Samsung", "Samsung Exynos 1330 (S5E8535)", "ARM", "Mali-G68 MP2",
        "OpenGL ES 3.2 v1.r38p1-01eac0", 0x13B5, "c2.exynos.hevc.decoder",
    ),
}

SOC_BOARD_ALTERNATE_RENDERERS: Final[dict[str, tuple[str, ...]]] = {
    "taro": ("Adreno (TM) 725",),
    "pineapple": ("Adreno (TM) 735",),
    "crow": ("Adreno (TM) 710",),
    "parrot": ("Adreno (TM) 720",),
    "mt6877": ("Mali-G68 MC4", "Mali-G68 MP4"),
}

EXTENDED_BRAND_TAC_OUI: Final[dict[str, tuple[tuple[str, ...], tuple[str, ...], str]]] = {
    "samsung": (
        ("35046888", "35152194", "35240791", "35094821", "35412098", "35584912", "35692014", "35731048"),
        ("00:16:6C", "28:39:5E", "E4:FA:ED", "A8:7C:01", "D0:C1:B1", "34:14:5F", "98:52:B1"),
        "R5CW2",
    ),
    "xiaomi": (
        ("86742906", "86914205", "86381906", "86419207", "86580107", "86241807"),
        ("C0:B8:83", "04:CF:8C", "50:EC:50", "7C:1D:D9", "18:59:36", "28:6C:07"),
        "549A8",
    ),
    "redmi": (
        ("86638405", "86782405", "86512906", "86843107"),
        ("04:CF:8C", "18:59:36", "28:6C:07", "7C:1D:D9"),
        "548B1",
    ),
    "poco": (
        ("86742906", "86392006", "86921407"),
        ("04:CF:8C", "50:EC:50", "7C:1D:D9"),
        "547C2",
    ),
    "google": (
        ("35674353", "35549649", "35118557", "35768914", "35841209", "35619204", "35810294", "35912408"),
        ("F4:F5:D8", "3C:28:6D", "A4:77:33", "D8:6C:63"),
        "48291FDAS",
    ),
    "oneplus": (
        ("86984105", "86149206", "86472107"),
        ("94:65:2D", "C0:EE:FB", "E8:BB:A8"),
        "OP89A",
    ),
    "oppo": (
        ("86492006", "86710306", "86319507"),
        ("E8:BB:A8", "A4:3B:FA", "68:3E:34"),
        "CPH26",
    ),
    "realme": (
        ("86581206", "86794306", "86284507"),
        ("34:4B:50", "E8:BB:A8", "B0:D5:9D"),
        "RMX39",
    ),
    "vivo": (
        ("86541906", "86812006", "86401707"),
        ("D8:32:E3", "70:4D:7B", "FC:1A:11"),
        "VV24A",
    ),
    "iqoo": (
        ("86541906", "86812006", "86629407"),
        ("D8:32:E3", "70:4D:7B"),
        "IQ24A",
    ),
    "motorola": (
        ("35481209", "35729108", "35904127"),
        ("60:BE:B5", "A4:70:D6", "F8:CF:C5"),
        "ZY22J",
    ),
    "nothing": (
        ("35891204", "35941806"),
        ("C8:28:32", "2C:BE:EB"),
        "NT25A",
    ),
    "honor": (
        ("86192806", "86341007", "86729107"),
        ("48:DB:50", "D4:B1:10", "28:31:52"),
        "HN24A",
    ),
}

_REGIONAL_BRAND_WEIGHTS: Final[dict[str, dict[str, float]]] = {
    "US": {
        "samsung": 5.5, "google": 2.5, "motorola": 2.4, "oneplus": 1.0,
        "nothing": 0.4, "xiaomi": 0.05, "redmi": 0.03, "poco": 0.03,
        "oppo": 0.03, "realme": 0.03, "vivo": 0.03, "iqoo": 0.02, "honor": 0.03,
    },
    "VN": {
        "samsung": 2.6, "xiaomi": 2.4, "redmi": 2.4, "poco": 1.8, "oppo": 2.2,
        "vivo": 1.9, "realme": 1.7, "oneplus": 1.0, "google": 0.7,
        "motorola": 0.4, "nothing": 0.6, "honor": 1.1, "iqoo": 0.8,
    },
    "EU": {
        "samsung": 3.5, "xiaomi": 2.3, "redmi": 1.9, "poco": 1.4, "google": 1.8,
        "motorola": 1.5, "oneplus": 1.2, "oppo": 1.2, "realme": 1.1,
        "honor": 1.2, "nothing": 1.0, "vivo": 0.8, "iqoo": 0.4,
    },
    "LATAM": {
        "samsung": 3.6, "motorola": 3.2, "xiaomi": 2.2, "redmi": 2.2, "poco": 1.4,
        "realme": 1.1, "oppo": 1.0, "vivo": 0.9, "honor": 1.0,
        "google": 0.6, "oneplus": 0.5, "nothing": 0.4, "iqoo": 0.3,
    },
}
_SEA_REGIONS: Final[frozenset[str]] = frozenset({"VN", "TH", "ID", "PH", "MY", "SG"})
_EU_REGIONS: Final[frozenset[str]] = frozenset({
    "GB", "UK", "DE", "FR", "IT", "ES", "NL", "PL", "SE", "NO", "FI", "DK",
    "AT", "BE", "CH", "PT", "IE", "GR", "CZ", "RO", "HU", "BG", "HR", "SK",
})
_LATAM_REGIONS: Final[frozenset[str]] = frozenset({"BR", "MX", "AR", "CO", "CL", "PE", "EC"})

_SKU_VARIANT_CACHE: dict[str, tuple[tuple[int, int], ...]] = {}
_SKU_LOCK = threading.Lock()
_MAX_CATALOG_BYTES: Final[int] = 8 * 1024 * 1024


def is_generic_treble_token(value: str) -> bool:
    clean = (value or "").strip().lower()
    if not clean:
        return True
    return clean in GENERIC_TREBLE_TOKENS or clean.startswith(("qssi", "missi", "mssi_", "generic_"))


def is_production_fingerprint(fp: str) -> bool:
    low = (fp or "").strip().lower()
    if not low or not low.endswith(":user/release-keys"):
        return False
    if any(marker in low for marker in NON_PROD_FINGERPRINT_MARKERS):
        return False
    segs = fp.strip().split(":")
    if len(segs) != 3:
        return False
    left, mid, _ = segs
    l_parts = left.split("/")
    m_parts = mid.split("/")
    if len(l_parts) != 3 or len(m_parts) != 3:
        return False
    if any(not p or is_generic_treble_token(p) for p in l_parts):
        return False
    return all(bool(p) for p in m_parts)


def chrome_major_for_release(os_version: str, security_patch: str = "") -> str:
    rel_head = (os_version or "14").split(".")[0]
    rel = int(rel_head) if rel_head.isdigit() else 14
    year_month = security_patch[:7] if len(security_patch) >= 7 else ""
    if rel >= 16:
        return "141.0.7390.111" if year_month >= "2025-10" else "138.0.7204.179"
    if rel == 15:
        if year_month >= "2025-05":
            return "136.0.7103.125"
        if year_month >= "2025-02":
            return "133.0.6943.137"
        return "131.0.6778.200"
    if rel == 14:
        if year_month >= "2024-09":
            return "130.0.6723.107"
        if year_month >= "2024-05":
            return "127.0.6533.103"
        return "126.0.6478.186"
    return "125.0.6422.165"


def default_kernel_for_soc(soc_board: str, os_version: str, build_incremental: str) -> str:
    rel_head = (os_version or "14").split(".")[0]
    rel = int(rel_head) if rel_head.isdigit() else 14
    board = (soc_board or "").lower()
    if rel >= 16:
        base = "6.6.77-android15-8" if board in ("sun", "mt6991", "zumapro", "laguna") else "6.1.115-android14-11"
    elif rel == 15:
        base = "6.6.56-android15-8" if board in ("sun", "mt6991", "volcano", "mt6899", "s5e8855") else "6.1.99-android14-11"
    elif rel == 14:
        base = "6.1.57-android14-11" if board in ("pineapple", "mt6989", "cliffs", "s5e9945", "s5e8845") else "5.15.123-android13-8"
    else:
        base = "5.10.157-android13-4" if board in ("gs201", "sm7475", "taro") else "5.15.78-android13-8"
    inc = "".join(c for c in (build_incremental or "1") if c.isalnum() or c in "._-")[:24] or "1"
    return f"Linux version {base}-ab{inc} (build-user@build-host) #1 SMP PREEMPT"


@lru_cache(maxsize=2)
def _load_catalog_cached(
    spec_cls: type[Any],
    catalog_path_str: str,
    mtime_ns: int,
) -> tuple[tuple[Any, ...], dict[str, tuple[tuple[int, int], ...]]]:
    del mtime_ns
    path = Path(catalog_path_str)
    if not path.is_file() or path.stat().st_size > _MAX_CATALOG_BYTES:
        return (), {}
    payload = json.loads(path.read_text(encoding="utf-8"))
    entries = payload.get("devices", []) if isinstance(payload, dict) else []
    allowed_fields = set(spec_cls.__dataclass_fields__.keys())
    seen_fps: set[str] = set()
    specs: list[Any] = []
    sku_map: dict[str, tuple[tuple[int, int], ...]] = {}
    for item in entries:
        if not isinstance(item, dict):
            continue
        fp = str(item.get("build_fingerprint") or "").strip()
        if not is_production_fingerprint(fp) or fp in seen_fps:
            continue
        try:
            os_api = int(item.get("os_api") or 0)
        except (ValueError, TypeError):
            continue
        if os_api not in (33, 34, 35, 36):
            continue
        kwargs: dict[str, Any] = {}
        for key in allowed_fields:
            if key not in item:
                continue
            val = item[key]
            if key in ("gsma_tacs", "ieee_oui_prefixes", "sensor_inventory") and isinstance(val, list):
                val = tuple(str(x) for x in val)
            kwargs[key] = val
        if len(kwargs) != len(allowed_fields):
            continue
        seen_fps.add(fp)
        specs.append(spec_cls(**kwargs))
        raw_skus = item.get("ram_storage_skus")
        if isinstance(raw_skus, list):
            parsed_pairs: list[tuple[int, int]] = []
            for pair in raw_skus:
                if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                    continue
                try:
                    ram_kb, storage_b = int(pair[0]), int(pair[1])
                except (ValueError, TypeError):
                    continue
                if ram_kb >= 4_000_000 and storage_b >= 64_000_000_000:
                    parsed_pairs.append((ram_kb, storage_b))
            if parsed_pairs:
                sku_map[fp] = tuple(parsed_pairs)
    return tuple(specs), sku_map


def resolve_catalog_path(catalog_path: Path | None = None) -> Path:
    if catalog_path is not None:
        return catalog_path
    candidates: list[Path] = []
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidates.append(Path(str(meipass)) / "data" / "oem_device_catalog.json")
        exe_dir = Path(sys.executable).resolve().parent
        candidates.append(exe_dir / "data" / "oem_device_catalog.json")
        candidates.append(exe_dir / "_internal" / "data" / "oem_device_catalog.json")
    candidates.append(DEFAULT_CATALOG_PATH)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


def load_oem_catalog_specs(
    spec_cls: type[Any],
    catalog_path: Path | None = None,
) -> tuple[Any, ...]:
    path = resolve_catalog_path(catalog_path)
    try:
        mtime_ns = path.stat().st_mtime_ns
    except OSError:
        return ()
    resolved = path.resolve()
    specs, sku_map = _load_catalog_cached(spec_cls, str(resolved), mtime_ns)
    if catalog_path is None or resolved == resolve_catalog_path().resolve():
        with _SKU_LOCK:
            _SKU_VARIANT_CACHE.clear()
            _SKU_VARIANT_CACHE.update(sku_map)
    return specs


def clear_oem_catalog_cache() -> None:
    _load_catalog_cached.cache_clear()
    with _SKU_LOCK:
        _SKU_VARIANT_CACHE.clear()


def soc_cpu_cores(soc_board: str) -> int:
    board = (soc_board or "").strip().lower()
    if board in ("erd9945", "s5e9945"):
        return 10
    if board == "zuma":
        return 9
    return 8


def pick_retail_sku(spec: Any, rng: Any | None = None) -> tuple[int, int]:
    fp = str(getattr(spec, "build_fingerprint", ""))
    with _SKU_LOCK:
        variants = _SKU_VARIANT_CACHE.get(fp)
    if not variants:
        return int(spec.ram_total_kb), int(spec.storage_total_bytes)
    if rng is not None:
        return variants[rng.randint(0, len(variants) - 1)]
    return secrets.choice(variants)


def _region_weight_bucket(region: str) -> dict[str, float] | None:
    reg = (region or "").strip().upper()
    if reg == "US":
        return _REGIONAL_BRAND_WEIGHTS["US"]
    if reg in _SEA_REGIONS:
        return _REGIONAL_BRAND_WEIGHTS["VN"]
    if reg in _EU_REGIONS:
        return _REGIONAL_BRAND_WEIGHTS["EU"]
    if reg in _LATAM_REGIONS:
        return _REGIONAL_BRAND_WEIGHTS["LATAM"]
    return None


def select_oem_for_region(
    pool: tuple[Any, ...],
    region: str,
    rng: Any | None = None,
    *,
    fallback_chooser: Callable[[tuple[Any, ...]], Any] | None = None,
) -> Any:
    if not pool:
        raise ValueError("OEM pool is empty")
    chooser = rng if rng is not None else secrets.SystemRandom()
    weights_by_brand = _region_weight_bucket(region)
    if weights_by_brand is None or len(pool) <= 1:
        if rng is None and fallback_chooser is not None:
            return fallback_chooser(pool)
        return pool[chooser.randint(0, len(pool) - 1)]
    by_brand: dict[str, list[Any]] = defaultdict(list)
    for spec in pool:
        by_brand[str(spec.brand).strip().lower()].append(spec)
    brands = sorted(by_brand.keys())
    brand_weights = [max(0.02, float(weights_by_brand.get(b, 0.8))) for b in brands]
    total_w = sum(brand_weights)
    draw = chooser.random() * total_w
    acc = 0.0
    chosen_brand = brands[-1]
    for b, w in zip(brands, brand_weights):
        acc += w
        if draw <= acc:
            chosen_brand = b
            break
    bucket = by_brand[chosen_brand]
    return bucket[chooser.randint(0, len(bucket) - 1)]
