from __future__ import annotations

import asyncio
from dataclasses import replace
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
import urllib.parse

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.applog_heartbeat import AppLogHeartbeat
from src.client import TikTokClient
from src.device_register import (
    DeviceProfile,
    DeviceRegistrationResult,
    TikTokDeviceRegistrar,
    generate_realistic_device,
    upgrade_legacy_profile_dna,
)
from src.device_store import DeviceStore
from src.hardware_dna import AUTHENTIC_OEM_SPECS, compute_hardware_dna_hash
from src.proxy_manager import MOBILE_CARRIERS_BY_REGION
from src.sdk import ApiResponse, TikTokSDK
from src.transport_pipeline import _SUPPORTED_PROXY_COUNTRIES
from src.ttencrypt import TTRequestCompressManager, decode_dd6_tt_info_query, tt_decrypt

BDINSTALL_ONLY_HEADER_KEYS = frozenset(
    {
        "req_id",
        "apk_first_install_time",
        "is_system_app",
        "user_agent",
        "build_serial",
        "sim_serial_number",
        "mc",
        "rom_fingerprint",
        "security_patch",
        "hardware",
        "git_hash",
        "sdk_target_version",
        "sdk_flavor",
        "device_platform",
        "tweaked_channel",
        "guest_mode",
        "gaid_limited",
    }
)


class TestPocoDynamicWireParity(unittest.TestCase):
    def test_d1_applog_schema_excludes_bdinstall_keys_and_supports_zstd_tt_data_b(self) -> None:
        prof = generate_realistic_device(region="VN", template_index=0, seed="poco-d1-seed", now_ms=1_797_562_676_000)
        sdk = TikTokSDK(profile=prof, use_unidbg=False, fallback_python=True)
        sdk.client.device_id = "7719226065923851798"
        sdk.client.iid = "7719227649000343318"

        captured_calls: list[dict[str, object]] = []
        orig_call = sdk.call

        def spy_call(method: str, path: str, **kwargs: object) -> ApiResponse:
            captured_calls.append({"method": method, "path": path, **kwargs})
            return ApiResponse(
                status_code=200,
                url=f"https://log-va.tiktokv.com{path}",
                headers={"content-type": "application/json"},
                body=b'{"magic_tag":"ss_app_log","message":"success"}',
                json_data={"magic_tag": "ss_app_log", "message": "success"},
            )

        sdk.call = spy_call  # type: ignore[method-assign]
        sdk.send_app_log(events=[{"event": "launch", "params": {}}], encrypt=True)
        self.assertEqual(len(captured_calls), 1)
        payload = captured_calls[0]["json_body"]
        self.assertIsInstance(payload, dict)
        assert isinstance(payload, dict)
        hdr = payload["header"]

        leaked = BDINSTALL_ONLY_HEADER_KEYS & set(hdr.keys())
        self.assertEqual(leaked, set(), f"BDInstall-only keys leaked into AppLog header: {sorted(leaked)}")
        self.assertIs(type(hdr["sdk_version"]), int)
        self.assertEqual(hdr["sdk_version"], 1)
        self.assertIs(type(hdr["sdk_version_code"]), int)
        self.assertEqual(hdr["sdk_version_code"], 1)
        self.assertEqual(hdr["sdk_version_name"], "5.7.1-bugfix.5.2")
        self.assertEqual(hdr["platform"], "Android")
        self.assertEqual(hdr["tz_name"], "Asia/Ho_Chi_Minh")
        self.assertIsInstance(hdr["timezone_offset"], str)
        self.assertEqual(hdr["timezone_offset"], "25200")
        self.assertNotEqual(hdr["timezone_name"], hdr["tz_name"])
        self.assertIn("Time", hdr["timezone_name"])
        self.assertTrue(str(hdr["custom"].get("ram_size", "")).endswith("GB"))
        self.assertEqual(hdr["custom"]["user_mode"], -1)
        self.assertEqual(payload.get("options"), {"request_from": 2})
        self.assertIn("local_time", payload)
        self.assertIn("time_sync", payload)

        sdk.cookie_jar.set_cookie("sessionid", "logged_in_session_value", domain=".tiktokv.com")
        bundle = sdk.prepare_interaction_with_telemetry(
            "like",
            "7412345678901234567",
            ts=1_797_562_680,
        )
        sdk.call = orig_call  # type: ignore[method-assign]
        executed_reqs: list[dict[str, object]] = []

        def fake_exec(req: dict[str, object]) -> ApiResponse:
            executed_reqs.append(req)
            return ApiResponse(
                status_code=200,
                url=str(req["url"]),
                headers={"content-type": "application/json"},
                body=b'{"magic_tag":"ss_app_log","message":"success"}',
                json_data={"magic_tag": "ss_app_log", "message": "success"},
            )

        with patch.object(sdk.client, "execute", side_effect=fake_exec):
            sdk.send_app_log(events=[{"event": "video_play", "params": {"group_id": "7412345"}}], encrypt=False)

        self.assertEqual(len(executed_reqs), 1)
        zreq = executed_reqs[0]
        zhdrs = {str(k).lower(): str(v) for k, v in dict(zreq["headers"]).items()}  # type: ignore[arg-type]
        self.assertEqual(zhdrs.get("content-type"), "application/octet-stream;tt-data=b")
        self.assertEqual(zhdrs.get("log-encode-type"), "zstd")
        self.assertEqual(zhdrs.get("log-encode-token"), "0")
        self.assertEqual(zhdrs.get("smbyttnet"), "1")
        self.assertNotIn("content-encoding", zhdrs)
        decompressed = json.loads(TTRequestCompressManager.zstd_decompress(bytes(zreq["body"])).decode("utf-8"))  # type: ignore[arg-type]
        self.assertEqual(decompressed["magic_tag"], "ss_app_log")
        self.assertEqual(decompressed["header"]["custom"]["user_mode"], 1)
        self.assertEqual(BDINSTALL_ONLY_HEADER_KEYS & set(decompressed["header"].keys()), set())
        self.assertIn("precondition_applog_request", bundle)
        pre_body = json.loads(tt_decrypt(bytes(bundle["precondition_applog_request"]["body"])).decode("utf-8"))
        self.assertEqual(BDINSTALL_ONLY_HEADER_KEYS & set(pre_body["header"].keys()), set())
        self.assertEqual(pre_body["header"]["custom"]["user_mode"], 1)
        self.assertEqual(pre_body["header"]["sdk_version"], 1)

    def test_d2_screen_inches_differs_from_screen_inches_v2_and_preserves_hardware_dna_hash(self) -> None:
        reg = TikTokDeviceRegistrar(use_unidbg=False, fallback_python=True)
        for idx in range(len(AUTHENTIC_OEM_SPECS)):
            prof = generate_realistic_device(region="US", template_index=idx, now_ms=1_797_562_676_000)
            before_hash = compute_hardware_dna_hash(prof)
            payload = reg.build_register_payload_dict(prof, now_ms=1_797_562_676_000)
            custom = payload["header"]["custom"]
            self.assertNotEqual(
                custom["screen_inches"],
                custom["screen_inches_v2"],
                f"Template idx={idx} ({prof.device_model}) leaked identical screen_inches == screen_inches_v2",
            )
            self.assertEqual(payload["header"]["display_density"], "mdpi")
            self.assertEqual(len(custom), 13)
            self.assertEqual(compute_hardware_dna_hash(prof), before_hash)

        poco_base = generate_realistic_device(region="VN", template_index=2, seed="poco-f5-23049pcd8g", now_ms=1_797_562_676_000)
        poco_prof: DeviceProfile = replace(
            poco_base,
            device_brand="POCO",
            device_manufacturer="Xiaomi",
            device_model="23049PCD8G",
            device_code="marble",
            width_px=1080,
            height_px=2176,
            real_height_px=2400,
            dpi=440,
            display_density="xxhdpi",
        )
        poco_hash_before = compute_hardware_dna_hash(poco_prof)
        upgraded_poco = upgrade_legacy_profile_dna(poco_prof)
        self.assertEqual(compute_hardware_dna_hash(upgraded_poco), poco_hash_before)
        self.assertEqual(upgraded_poco.display_density, "mdpi")
        self.assertEqual(upgraded_poco.display_density_v2, "xxhdpi")

        poco_reg = reg.build_register_payload_dict(upgraded_poco, now_ms=1_797_562_676_000)
        self.assertEqual(poco_reg["header"]["resolution"], "2176x1080")
        self.assertEqual(poco_reg["header"]["resolution_v2"], "2400x1080")
        self.assertAlmostEqual(poco_reg["header"]["custom"]["screen_inches"], 6.15643667, places=6)
        self.assertAlmostEqual(poco_reg["header"]["custom"]["screen_inches_v2"], 5.52107907, places=6)

        dpi120_prof = replace(poco_base, device_model="Custom120DpiPanel", device_code="cust120", dpi=120)
        dpi120_reg = reg.build_register_payload_dict(dpi120_prof, now_ms=1_797_562_676_000)
        self.assertNotEqual(
            dpi120_reg["header"]["custom"]["screen_inches"],
            dpi120_reg["header"]["custom"]["screen_inches_v2"],
        )
        self.assertEqual(set(_SUPPORTED_PROXY_COUNTRIES) - {"UK"}, set(MOBILE_CARRIERS_BY_REGION.keys()))

        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "poco_real_height_roundtrip.sqlite")
            reg_res = DeviceRegistrationResult(
                device_id="7719226065923851798",
                install_id="7719227649000343318",
                cdid=upgraded_poco.cdid,
                openudid=upgraded_poco.openudid,
            )
            store.save(upgraded_poco, reg_res)
            loaded = store.get("7719226065923851798")
            assert loaded is not None
            self.assertEqual(loaded.profile.real_height_px, 2400)
            self.assertEqual(loaded.profile.resolution_hxw, "2176x1080")
            self.assertEqual(loaded.profile.resolution_v2_hxw, "2400x1080")

    def test_d3_d4_activate_device_and_heartbeat_pack_dd6_tt_info_and_full_ttnet_headers(self) -> None:
        responses = [
            {
                "device_id": 7719226065923851798,
                "device_id_str": "7719226065923851798",
                "install_id": 7719227649000343318,
                "install_id_str": "7719227649000343318",
                "new_user": 1,
            },
            {"message": "success", "data": {"is_activated": 1}},
        ]
        captured_requests: list[dict[str, object]] = []
        signed_urls: list[str] = []
        client = TikTokClient(use_unidbg=False, fallback_python=True)

        def fake_execute(req: dict[str, object]) -> SimpleNamespace:
            captured_requests.append(req)
            body_obj = responses.pop(0)
            return SimpleNamespace(
                status_code=200,
                headers={"content-type": "application/json"},
                body=json.dumps(body_obj).encode("utf-8"),
                json_data=body_obj,
            )

        def fake_sign(url: str, **kwargs: object) -> dict[str, str]:
            signed_urls.append(url)
            return {
                "x-argus": "A" * 600,
                "x-ladon": "L" * 48,
                "x-gorgon": "8404" + "a" * 48,
                "x-khronos": "1797562677",
            }

        registrar = TikTokDeviceRegistrar(client=client, use_unidbg=False, fallback_python=True)
        prof = generate_realistic_device(region="VN", seed="poco-d3-d4-seed", now_ms=1_797_562_676_000)
        with (
            patch.object(client, "execute", side_effect=fake_execute),
            patch("src.device_register.sign_request", side_effect=fake_sign),
        ):
            res = registrar.register_device(prof, activate=True, encrypt_body=False)

        self.assertEqual(res.device_id, "7719226065923851798")
        self.assertEqual(len(captured_requests), 2)

        reg_req, act_req = captured_requests[0], captured_requests[1]
        reg_hdrs = {str(k).lower(): str(v) for k, v in dict(reg_req["headers"]).items()}  # type: ignore[arg-type]
        self.assertEqual(reg_hdrs.get("x-ss-dp"), "1233")
        self.assertTrue(str(reg_hdrs.get("x-tt-trace-id", "")).startswith("00-"))

        act_url = str(act_req["url"])
        self.assertEqual(signed_urls[1], act_url)
        raw_q = urllib.parse.urlsplit(act_url).query
        self.assertIn("tt_info=", raw_q)
        self.assertTrue("%0A" in raw_q or "%0a" in raw_q)
        outer_pairs = urllib.parse.parse_qsl(raw_q, keep_blank_values=True)
        outer_keys = [k for k, _ in outer_pairs]
        self.assertEqual(outer_keys[:3], ["aid", "device_id", "tt_info"])
        self.assertEqual(outer_keys.count("aid"), 1)
        self.assertEqual(outer_keys.count("device_id"), 1)
        self.assertIn("device_platform", outer_keys)
        self.assertIn("use_store_region_cookie", outer_keys)

        inner_q = decode_dd6_tt_info_query(act_url)
        inner_map = dict(urllib.parse.parse_qsl(inner_q, keep_blank_values=True))
        for expected_key in ("req_id", "google_aid", "mcc_mnc", "carrier", "sim_region", "custom_bt"):
            self.assertIn(expected_key, inner_map)
        self.assertEqual(inner_map["mcc_mnc"], "45204")

        act_hdrs = {str(k).lower(): str(v) for k, v in dict(act_req["headers"]).items()}  # type: ignore[arg-type]
        for req_hdr, expected_val in (
            ("x-ss-dp", "1233"),
            ("x-tt-pba-enable", "1"),
            ("sdk-version", "2"),
            ("x-tt-dm-status", "login=0;ct=0;rt=7"),
            ("passport-sdk-version", "6030790"),
            ("rpc-persist-pyxis-policy-v-tnc", "1"),
            ("x-vc-bdturing-sdk-version", "2.3.8.i18n"),
            ("x-tt-request-tag", "t=0;n=0"),
        ):
            self.assertEqual(act_hdrs.get(req_hdr), expected_val)
        self.assertTrue(str(act_hdrs.get("x-tt-trace-id", "")).startswith("00-"))

        sdk = TikTokSDK(profile=prof, use_unidbg=False, fallback_python=True)
        sdk.client.device_id = "7719226065923851798"
        sdk.client.iid = "7719227649000343318"
        sdk.cookie_jar.set_cookie("sessionid", "auth_hb_sess_01", domain=".tiktokv.com")
        hb_reqs: list[dict[str, object]] = []
        hb_signed_cookies: list[str] = []

        def fake_hb_exec(req: dict[str, object]) -> ApiResponse:
            hb_reqs.append(req)
            return ApiResponse(
                status_code=200,
                url=str(req["url"]),
                headers={"content-type": "application/json"},
                body=b'{"message":"success","data":{"is_activated":1}}',
                json_data={"message": "success", "data": {"is_activated": 1}},
            )

        orig_signer_sign = sdk.signer.sign

        def spy_signer_sign(url: str, **kw: object) -> dict[str, str]:
            hb_signed_cookies.append(str(kw.get("cookies") or ""))
            return orig_signer_sign(url, **kw)  # type: ignore[arg-type]

        store_mock = MagicMock()
        store_mock.get.return_value = SimpleNamespace(device_id="7719226065923851798")
        store_mock.get_trust_score.return_value = 95
        sdk.store = store_mock
        risk_mock = MagicMock()
        hb = AppLogHeartbeat(sdk, store_mock, risk_mock)
        with (
            patch.object(sdk.client, "execute", side_effect=fake_hb_exec),
            patch.object(sdk.signer, "sign", side_effect=spy_signer_sign),
        ):
            asyncio.run(hb._send_heartbeat("7719226065923851798"))

        self.assertEqual(len(hb_reqs), 1)
        hb_url = str(hb_reqs[0]["url"])
        hb_hdrs = {str(k).lower(): str(v) for k, v in dict(hb_reqs[0]["headers"]).items()}  # type: ignore[arg-type]
        self.assertTrue(hb_url.startswith(sdk.effective_log_host))
        self.assertIn("/service/2/app_alert_check/", hb_url)
        self.assertIn("tt_info=", urllib.parse.urlsplit(hb_url).query)
        self.assertEqual(hb_hdrs.get("x-tt-dm-status"), "login=1;ct=1;rt=1")
        self.assertIn("sessionid=auth_hb_sess_01", hb_hdrs.get("cookie", ""))
        self.assertIn("ttreq=", hb_hdrs.get("cookie", ""))
        self.assertEqual(hb_signed_cookies, [hb_hdrs["cookie"]])
        store_mock.touch.assert_called_once()


if __name__ == "__main__":
    unittest.main()
