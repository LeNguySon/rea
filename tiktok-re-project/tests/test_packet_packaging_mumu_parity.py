from __future__ import annotations

import base64
import importlib.util
from pathlib import Path
import sys
import unittest
import urllib.parse

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.client import TikTokClient
from src.device_register import TikTokDeviceRegistrar, generate_realistic_device
from src.sdk import ApiResponse, TikTokSDK
from src.ttencrypt import (
    AOSP_GZIP_HEADER,
    aosp_gzip_compress,
    aosp_gzip_decompress,
    decode_dd6_tt_info_query,
    encode_dd6_tt_info_url,
    is_aosp_gzip_header,
)


def _load_cloud_ttencrypt():
    path = REPO_ROOT / "cloud_thin_overrides" / "ttencrypt_cloud.py"
    spec = importlib.util.spec_from_file_location("src._test_ttencrypt_cloud", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestPacketPackagingMuMuParity(unittest.TestCase):
    def test_metasec_engine_source_matches_live_dmtsec_c2_config(self) -> None:
        src = (
            REPO_ROOT
            / "unidbg-signer"
            / "src"
            / "main"
            / "java"
            / "com"
            / "ide"
            / "tiktok"
            / "metasec"
            / "MetaSecEngine.java"
        ).read_text(encoding="utf-8")
        self.assertIn("5d3a57922d5da57e49f3625d79d0d4669632612f6582c496d8487843468bbb85fcbe5f71fde92348b08d9efdd9971c3040dcbab55c2b2843", src)
        self.assertIn("ms_settings_android", src)
        self.assertNotIn(",0,-1,5,[],[]]", src)
        self.assertIn("\\\"0\\\",\\\"1\\\",\\\"5\\\"", src)
        self.assertNotIn("callNative(OP_SET_CHANNEL, 0, handle, channel", src)
        self.assertNotIn("callNative(0x2000009, 0, handle", src)
        self.assertIn("-0-1-", src)

    def test_client_key_manager_omits_fake_default_pin_before_server_rotation(self) -> None:
        sdk = TikTokSDK(fallback_python=True)
        hdrs = sdk.apk_headers(req_ticket_ms=1796740661203)
        self.assertNotIn("x-bd-client-key", hdrs)
        self.assertNotIn("x-bd-kmsv", hdrs)

        reg = TikTokDeviceRegistrar(use_unidbg=False, fallback_python=True)
        prof = generate_realistic_device(region="US", template_index=0)
        reg_req = reg.prepare_register_request(prof, encrypt_body=False)
        self.assertNotIn("x-bd-client-key", reg_req["headers"])
        self.assertNotIn("x-bd-kmsv", reg_req["headers"])

        resp = ApiResponse(
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/passport/user/login/",
            headers={"x-bd-lanusk": "mumu_real_81char_kms_client_key_token", "x-bd-lanusv": "0"},
            body=b"{}",
        )
        harvested = sdk._harvest_response_security_keys(resp)
        self.assertEqual(harvested.get("x_bd_client_key"), "mumu_real_81char_kms_client_key_token")
        self.assertEqual(harvested.get("x_bd_kmsv"), "0")
        hdrs_after = sdk.apk_headers(req_ticket_ms=1796740661204)
        self.assertEqual(hdrs_after.get("x-bd-client-key"), "mumu_real_81char_kms_client_key_token")
        self.assertEqual(hdrs_after.get("x-bd-kmsv"), "0")

    def test_accept_encoding_matches_mumu_gzip_only(self) -> None:
        sdk = TikTokSDK(fallback_python=True)
        self.assertEqual(sdk.apk_headers(req_ticket_ms=1796740661203)["accept-encoding"], "gzip")

        client = TikTokClient(use_unidbg=False, fallback_python=True)
        req = client.prepare_request("GET", "https://api16-normal-no1a.tiktokv.eu/aweme/v1/user/")
        self.assertEqual(req["headers"]["accept-encoding"], "gzip")

        reg = TikTokDeviceRegistrar(use_unidbg=False, fallback_python=True)
        prof = generate_realistic_device(region="US", template_index=0)
        self.assertEqual(reg.prepare_register_request(prof, encrypt_body=False)["headers"]["accept-encoding"], "gzip")

    def test_dd6_tt_info_encrypts_with_ttencrypt_and_base64_flag8_wrapping(self) -> None:
        orig_url = (
            "https://log16-normal-no1a.tiktokv.eu/service/2/app_alert_check/"
            "?aid=1233&app_version=36.5.4&device_id=7716888641111111111"
            "&region=IT&mcc_mnc=22210&device_type=SM-S918B&os_version=15&channel=googleplay"
        )
        packed_url = encode_dd6_tt_info_url(orig_url)
        raw_query = urllib.parse.urlsplit(packed_url).query
        self.assertIn("tt_info=", raw_query)
        self.assertIn("%0A", raw_query)

        qs = urllib.parse.parse_qs(raw_query)
        b64_val = qs["tt_info"][0].replace("\n", "").replace("\r", "")
        pad = "=" * ((4 - len(b64_val) % 4) % 4)
        raw_blob = base64.urlsafe_b64decode(b64_val + pad)
        self.assertEqual(raw_blob[:2], b"tc")

        restored = decode_dd6_tt_info_query(packed_url)
        self.assertIn("mcc_mnc=22210", restored)
        self.assertIn("device_type=SM-S918B", restored)

        gz_only_url = encode_dd6_tt_info_url(orig_url, encrypt=False)
        self.assertIn("mcc_mnc=22210", decode_dd6_tt_info_query(gz_only_url))

    def test_android15_gzip_os_byte_support_and_backward_compat(self) -> None:
        from src import ttencrypt as tte

        sample = b'{"magic_tag":"ss_app_log","header":{"aid":1233,"os_version":"15"}}'
        gz_aosp = aosp_gzip_compress(sample)
        self.assertEqual(gz_aosp[:10], AOSP_GZIP_HEADER)
        self.assertTrue(is_aosp_gzip_header(gz_aosp))

        gz_a15 = aosp_gzip_compress(sample, os_byte=0xFF)
        self.assertEqual(gz_a15[:10], tte.ANDROID15_GZIP_HEADER)
        self.assertEqual(gz_a15[10:], gz_aosp[10:])
        self.assertTrue(is_aosp_gzip_header(gz_a15))
        self.assertEqual(aosp_gzip_decompress(gz_a15), sample)

        cloud_tte = _load_cloud_ttencrypt()
        cloud_a15 = cloud_tte.aosp_gzip_compress(sample, os_byte=0xFF)
        self.assertEqual(cloud_a15, gz_a15)
        self.assertTrue(cloud_tte.is_aosp_gzip_header(cloud_a15))

    def test_cloud_thin_dd6_tt_info_fails_closed_when_offline(self) -> None:
        cloud_tte = _load_cloud_ttencrypt()
        orig_url = "https://log16-normal-no1a.tiktokv.eu/service/2/app_alert_check/?aid=1233&region=IT"
        with self.assertRaises(PermissionError):
            cloud_tte.encode_dd6_tt_info_url(orig_url, encrypt=True)
        gz_url = cloud_tte.encode_dd6_tt_info_url(orig_url, encrypt=False)
        self.assertIn("region=IT", cloud_tte.decode_dd6_tt_info_query(gz_url))
        tc_url = encode_dd6_tt_info_url(orig_url, encrypt=True)
        with self.assertRaises(PermissionError):
            cloud_tte.decode_dd6_tt_info_query(tc_url)

    def test_tt_decrypt_rejects_native_ciphertext_and_audit_network_works_in_cloud_mode(self) -> None:
        from unittest.mock import patch
        from src.exceptions import EncryptionError
        from src.ttencrypt import NATIVE_TTENCRYPT_MAGIC, tt_decrypt

        with self.assertRaises(EncryptionError):
            tt_decrypt(NATIVE_TTENCRYPT_MAGIC + b"\x00" * 112)

        sdk = TikTokSDK(fallback_python=True)
        with (
            patch("src.remote_mobile_signer.is_cloud_mobile_signing_enabled", return_value=True),
            patch(
                "src.remote_mobile_signer.REMOTE_MOBILE_SIGNER.ttencrypt",
                return_value=NATIVE_TTENCRYPT_MAGIC + b"\xaa" * 160,
            ),
            patch(
                "src.remote_mobile_signer.REMOTE_MOBILE_SIGNER.sign_envelope",
                return_value={
                    "encrypted_b64": base64.b64encode(NATIVE_TTENCRYPT_MAGIC + b"\xaa" * 160).decode(),
                    "stub": "0123456789ABCDEF0123456789ABCDEF",
                    "headers": {
                        "x-gorgon": "840480980000" + "a" * 40,
                        "x-khronos": "1796740661",
                        "x-ladon": "A" * 48,
                        "x-argus": "B" * 644,
                    },
                },
            ),
            patch(
                "src.remote_mobile_signer.REMOTE_MOBILE_SIGNER.sign_http",
                return_value={
                    "x-gorgon": "840480980000" + "a" * 40,
                    "x-khronos": "1796740661",
                    "x-ladon": "A" * 48,
                    "x-argus": "B" * 644,
                },
            ),
        ):
            report = sdk.audit_network()
            c5 = next(c for c in report.checks if c.check_id == "TTREQUEST_COMPRESS_MANAGER_ZSTD_BROTLI_DD6")
            self.assertTrue(c5.passed, c5.evidence)


if __name__ == "__main__":
    unittest.main()
