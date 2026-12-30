"""TDD tests for REaTictok local signer.py 48.4.2 parity & sdk.py launchCount propagation."""

from __future__ import annotations

import json
import sys
from pathlib import Path

_REATICTOK_ROOT = Path(__file__).resolve().parents[1]
_SDK_INTERNAL_SRC = Path(r"d:\SDKtiktok\src")
if str(_REATICTOK_ROOT) not in sys.path:
    sys.path.insert(0, str(_REATICTOK_ROOT))
if str(_SDK_INTERNAL_SRC) not in sys.path:
    sys.path.insert(0, str(_SDK_INTERNAL_SRC))

from src import signer  # noqa: E402
from src.device_store import DeviceStore  # noqa: E402
from src.sdk import TikTokSDK  # noqa: E402
from tiktok_signing_internal.reference._argus_decoder import decode_argus  # noqa: E402


def test_signer_py_4842_argus_and_dynamic_gorgon_parity() -> None:
    xa36 = signer.argus_sign(
        "aid=1233&device_id=7509040820319667719",
        khronos=1798513451,
        device_id="7509040820319667719",
        app_version="48.4.2",
        device_type="23049PCD8G",
        sec_device_token="AmgJ_poco33_sdi_7a9c2e410",
        os_version="13",
        sdk_int=33,
        sign_seq=36,
        cold_start_sec=1798513433,
        collect_mode=603,
        header_count=25,
    )
    dec36 = decode_argus(xa36, apk_version="48.4.2")
    assert dec36["f21_const"] == 369
    assert dec36["f25_const"] == 5
    assert dec36["f30_const"] == 3
    assert dec36["f20_env_code"] == "0"
    assert dec36["f15_hdr_cnt"] == 25
    assert dec36["f10_env_flags_hex"] == "0000000000000000"
    assert {16, 18, 19, 24, 26, 27, 32}.issubset(set(dec36["raw_tag_keys"]))
    assert {31, 34, 35, 36}.issubset(set(dec36["raw_tag_keys"]))

    xa37 = signer.argus_sign(
        "aid=1233&device_id=7509040820319667719",
        khronos=1798513451,
        device_id="7509040820319667719",
        app_version="48.4.2",
        device_type="23049PCD8G",
        sec_device_token="AmgJ_poco33_sdi_7a9c2e410",
        os_version="13",
        sdk_int=33,
        sign_seq=37,
        cold_start_sec=1798513433,
        collect_mode=603,
        header_count=25,
    )
    dec37 = decode_argus(xa37, apk_version="48.4.2")
    assert dec37["f10_env_flags_hex"] == "0001000000000000"
    assert dec37["f32_non_ascii_ratio"] >= 0.25
    assert dec37["f32_entropy"] >= 4.0
    assert dec37["f24_starts_01"] is False
    assert dec37["f15_raw_len"] >= 13 and 5 in dec37["f15_sub_tags"]
    assert dec37["f19_digest_hex"] != dec36["f19_digest_hex"]
    assert dec37["f26_sub_hex"] != dec36["f26_sub_hex"]

    xa_cm5 = signer.argus_sign(
        "aid=1233&device_id=7509040820319667719",
        khronos=1798513451,
        device_id="7509040820319667719",
        app_version="48.4.2",
        device_type="23049PCD8G",
        sec_device_token="AmgJ_poco33_sdi_7a9c2e410",
        os_version="13",
        sdk_int=33,
        sign_seq=4,
        cold_start_sec=1798513451,
        collect_mode=5,
        header_count=17,
    )
    dec_cm5 = decode_argus(xa_cm5, apk_version="48.4.2")
    assert dec_cm5["f25_const"] == 3
    assert dec_cm5["f29_mode"] == 2
    assert 5 not in set(dec_cm5["raw_tag_keys"])
    assert 27 not in set(dec_cm5["raw_tag_keys"])

    prefixes = {
        signer.gorgon_sign("aid=1233&_i=1", khronos=1798513451, app_version="48.4.2")[0][:12]
        for _ in range(16)
    }
    assert len(prefixes) >= 2


def test_sdk_build_signing_device_profile_includes_launch_count(tmp_path: Path) -> None:
    store = DeviceStore(tmp_path / "devices.sqlite")
    sdk = TikTokSDK(store=store, use_unidbg=False, fallback_python=True)
    prof = sdk.build_signing_device_profile(sign_seq=12)
    assert int(prof.get("launchCount", 0)) >= 1
    assert prof.get("hydrateSessionTags") is True
    assert json.loads(json.dumps(prof))["launchCount"] == prof["launchCount"]
