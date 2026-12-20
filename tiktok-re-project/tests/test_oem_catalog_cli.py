import io
import json
from contextlib import redirect_stdout

from src.device_register import generate_realistic_device
from src.hardware_dna import get_authentic_oem_pool
from src.legacy_cli_compat import AUTHENTIC_DEVICE_CATALOG, synthesize_device_profile
from src.sdk import main

_ALLOWED_CATALOG_KEYS = {
    "preset_index",
    "brand",
    "model",
    "os_version",
    "ram_gb",
    "storage_gb",
    "recommended_regions",
}

_FORBIDDEN_FINGERPRINT_KEYS = {
    "build_fingerprint",
    "soc_board",
    "gl_renderer",
    "tacs",
    "gsma_tacs",
    "oui",
    "ieee_oui_prefixes",
    "kernel_version",
    "ufs_cid",
    "widevine_system_id",
    "cpuinfo_hardware",
    "build_id",
}


def test_oem_catalog_cli_returns_89_user_safe_devices() -> None:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(["oem-catalog"])
    assert rc == 0
    payload = json.loads(buf.getvalue())
    assert payload["success"] is True
    assert payload["count"] == 89
    devices = payload["devices"]
    assert len(devices) == 89

    for idx, dev in enumerate(devices):
        assert set(dev.keys()) == _ALLOWED_CATALOG_KEYS
        assert dev["preset_index"] == idx
        assert isinstance(dev["brand"], str) and dev["brand"]
        assert isinstance(dev["model"], str) and dev["model"]
        assert isinstance(dev["os_version"], str) and dev["os_version"]
        assert isinstance(dev["ram_gb"], int) and dev["ram_gb"] >= 4
        assert isinstance(dev["storage_gb"], int) and dev["storage_gb"] >= 64
        assert isinstance(dev["recommended_regions"], list) and len(dev["recommended_regions"]) > 0
        assert not (_FORBIDDEN_FINGERPRINT_KEYS & set(dev.keys()))


def test_register_cli_accepts_preset_index_and_selects_exact_device() -> None:
    pool = get_authentic_oem_pool()
    for idx in (0, 42, len(pool) - 1):
        prof = generate_realistic_device(region="US", template_index=idx, seed=f"seed-{idx}")
        assert prof.device_model == pool[idx].model
        assert prof.os_version == pool[idx].os_version


def test_legacy_cli_compat_supports_all_89_specs() -> None:
    pool = get_authentic_oem_pool()
    assert len(pool) == 89
    assert len(AUTHENTIC_DEVICE_CATALOG) == 80

    last_idx = len(pool) - 1
    prof = synthesize_device_profile(preset_index=last_idx, region="US")
    assert prof.model == pool[last_idx].model
