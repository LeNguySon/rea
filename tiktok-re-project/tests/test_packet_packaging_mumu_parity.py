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
        metasec_dir = (
            REPO_ROOT
            / "unidbg-signer"
            / "src"
            / "main"
            / "java"
            / "com"
            / "ide"
            / "tiktok"
            / "metasec"
        )
        src = (metasec_dir / "MetaSecEngine.java").read_text(encoding="utf-8")
        spec_src = (metasec_dir / "ApkVersionSignatureSpec.java").read_text(encoding="utf-8")
        self.assertIn("5d3a57922d5da57e49f3625d79d0d4669632612f6582c496d8487843468bbb85fcbe5f71fde92348b08d9efdd9971c3040dcbab55c2b2843", src + spec_src)
        self.assertIn("ms_settings_android", src)
        self.assertNotIn(",0,-1,5,[],[]]", src)
        self.assertRegex(src, r'"0",\s*"1",\s*"5"')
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
            patch(
                "src.remote_mobile_signer.REMOTE_MOBILE_SIGNER.get_ticket_guard_public_key_b64",
                return_value="B" + "A" * 87,
            ),
        ):
            report = sdk.audit_network()
            c5 = next(c for c in report.checks if c.check_id == "TTREQUEST_COMPRESS_MANAGER_ZSTD_BROTLI_DD6")
            self.assertTrue(c5.passed, c5.evidence)

    def test_cronet_akamai_h2_fingerprint_and_chrome107_transport_match_live_mumu(self) -> None:
        from src.transport_pipeline import (
            CRONET_AKAMAI_H2_FINGERPRINT,
            CurlCffiCronetTransport,
            compute_akamai_h2_fingerprint,
        )

        expected_h2 = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
        self.assertEqual(CRONET_AKAMAI_H2_FINGERPRINT, expected_h2)
        self.assertEqual(compute_akamai_h2_fingerprint(), expected_h2)
        cffi = CurlCffiCronetTransport()
        self.assertEqual(cffi.impersonate, "chrome107")
        self.assertEqual(cffi.wire_fingerprint_spec()["akamai_h2"], expected_h2)
        if cffi.has_native_curl_cffi:
            self.assertEqual(getattr(cffi._cffi_session, "akamai", None), expected_h2)
        cffi_h3 = CurlCffiCronetTransport(http_version="v3")
        if cffi_h3.has_native_curl_cffi:
            self.assertIsNone(getattr(cffi_h3._cffi_session, "akamai", None))

    def test_delete_video_uses_get_with_delete_type_1_matching_mumu(self) -> None:
        sdk = TikTokSDK(fallback_python=True)
        req = sdk.advanced_video_manager.prepare_delete_video("7716931500930764071", ts=1796745533)
        self.assertEqual(req["method"], "GET")
        self.assertIn("/aweme/v1/aweme/delete/", req["url"])
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(req["url"]).query)
        self.assertEqual(q.get("aweme_id"), ["7716931500930764071"])
        self.assertEqual(q.get("delete_type"), ["1"])
        self.assertEqual(req["body"], b"")

    def test_delete_comment_matches_comment_api_v2_form_fields(self) -> None:
        sdk = TikTokSDK(fallback_python=True)
        req = sdk.prepare_delete_comment("7716961506659681046", ts=1796745357)
        form = urllib.parse.parse_qs(req["body"].decode("utf-8"))
        self.assertEqual(form.get("cid"), ["7716961506659681046"])
        self.assertEqual(form.get("channel_id"), ["0"])
        self.assertEqual(form.get("scenario"), ["0"])
        self.assertNotIn("action", form)

    def test_email_send_otp_and_appeal_commit_v2_match_live_mumu(self) -> None:
        from src.feature_suites import AccountOnboardingSpec

        sdk = TikTokSDK(fallback_python=True)
        send_req = sdk.passport_suite.prepare_send_otp_code(
            AccountOnboardingSpec(
                identifier="test_user@hotmail.com",
                password="DummyPassword!1",
                registration_method="email",
            ),
            ts=1796746472,
        )
        form = urllib.parse.parse_qs(send_req["body"].decode("utf-8"))
        self.assertEqual(form.get("rule_strategies"), ["2"])
        self.assertEqual(form.get("email_theme"), ["2"])
        self.assertEqual(form.get("use_passport_ticket"), ["1"])

        appeal_req = sdk.advanced_video_manager.prepare_audit_appeal(
            "7716931500930764071",
            "original_creation",
            ts=1796746500,
        )
        self.assertEqual(appeal_req["method"], "POST")
        self.assertIn("/aweme/v2/appeal/commit/", appeal_req["url"])

    def test_regular_api_and_lookup_use_mumu_43_param_order(self) -> None:
        from src.lookup import TikTokLookup

        expected_43 = [
            "iid", "device_id", "ac", "channel", "aid", "app_name", "version_code",
            "version_name", "device_platform", "os", "ab_version", "ssmix",
            "device_type", "device_brand", "language", "os_api", "os_version",
            "openudid", "manifest_version_code", "resolution", "dpi",
            "update_version_code", "_rticket", "is_pad", "app_type", "sys_region",
            "last_install_time", "mcc_mnc", "timezone_name", "carrier_region_v2",
            "account_region", "app_language", "carrier_region", "ac2", "uoo",
            "op_region", "timezone_offset", "build_number", "host_abi", "locale",
            "region", "ts", "cdid",
        ]
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk.client.device_id = "7716881565980624397"
        sdk.client.iid = "7716881629197010702"
        like_req = sdk.prepare_like_video("7400000000000000001", ts=1796825089)
        qkeys = [k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlparse(like_req["url"]).query)]
        self.assertEqual(qkeys[:43], expected_43)
        self.assertNotIn("req_id", qkeys)
        self.assertNotIn("okhttp_version", qkeys)
        self.assertNotIn("use_store_region_cookie", qkeys)
        self.assertEqual(like_req["headers"].get("x-tt-request-tag"), "t=0;n=0")

        lk = TikTokLookup(device_id="7716881565980624397", iid="7716881629197010702")
        lk_keys = [k for k, _ in lk.common_params(ts=1796825089)]
        self.assertEqual(lk_keys, expected_43)


if __name__ == "__main__":
    unittest.main()
