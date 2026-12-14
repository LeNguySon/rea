from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.api_catalog import HOST_AMER_USEAST2A, HOST_EU_CLOVER_NO1A
from src.cookie_bridge import TikTokCookieBridgeNormalizer
from src.device_register import DeviceRegistrationResult
from src.protocols import ApiResponse
from src.sdk import TikTokSDK


class TestLoginCookieBridgeHardening(unittest.TestCase):
    def test_normalize_ignores_store_country_sign_and_validates_iso2(self) -> None:
        raw_cookie = (
            "sessionid=abc123session; "
            "store-idc=no1a; "
            "tt-target-idc=eu-ttp2; "
            "store-country-sign=MEIEDN2BYGTNV3tPVJKCbQQg3x1AMtArTFR7JVhO4AD-dYmw"
        )
        norm = TikTokCookieBridgeNormalizer.normalize(
            raw_cookie,
            default_store_idc="alisg",
            default_country_code="de",
        )
        self.assertEqual(norm.store_idc, "no1a")
        self.assertEqual(norm.store_country_code, "de")
        self.assertNotIn("meied", norm.store_country_code.lower())

        norm_bad_default = TikTokCookieBridgeNormalizer.normalize(
            "sessionid=abc123; store-country-sign=MEIED999",
            default_country_code="not_a_country",
        )
        self.assertEqual(norm_bad_default.store_country_code, "us")

    def test_verify_and_fetch_account_info_fails_over_idc_cluster_on_1004_and_stops_on_ban(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sdk = TikTokSDK.from_store(
                region="US",
                db_path=Path(tmpdir) / "devices.sqlite",
                auto_register=False,
                seed="idc_failover_seed",
            )
            cookies = TikTokCookieBridgeNormalizer.normalize(
                "sessionid=live_cookie_123; store-idc=no1a; store-country-code=de",
                default_country_code="de",
            )
            seen_hosts: list[str] = []

            def fake_exec(req):  # type: ignore[no-untyped-def]
                url = str(req["url"] if isinstance(req, dict) else req.url)
                seen_hosts.append(url)
                if url.startswith(HOST_EU_CLOVER_NO1A):
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={"x-tt-store-idc": "useast2a", "x-tt-store-region": "us"},
                        body=b"{}",
                        json_data={"message": "error", "data": {"error_code": 1004, "description": "IDC mismatch"}},
                    )
                if url.startswith(HOST_AMER_USEAST2A):
                    if "token/beat" in url:
                        return ApiResponse(
                            status_code=200,
                            url=url,
                            headers={"x-tt-token": "xtt_useast2a_ok", "x-tt-store-idc": "useast2a", "x-tt-store-region": "us"},
                            body=b"{}",
                            json_data={"message": "success", "data": {"is_login": True, "user_id": 7711223344}},
                        )
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={"x-tt-token": "xtt_useast2a_ok", "x-tt-store-idc": "useast2a", "x-tt-store-region": "us"},
                        body=b"{}",
                        json_data={
                            "message": "success",
                            "data": {"is_login": True, "user_id_str": "7711223344", "username": "idc_ok_user"},
                        },
                    )
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 8, "description": "Login expired"}},
                )

            with patch.object(sdk.client, "execute", side_effect=fake_exec):
                res = sdk.cookie_bridge.beat_manager.verify_and_fetch_account_info(cookies)

            self.assertTrue(res.success, res.error_message)
            self.assertEqual(res.cluster_used, HOST_AMER_USEAST2A)
            self.assertEqual(res.x_tt_token, "xtt_useast2a_ok")
            self.assertGreaterEqual(len(seen_hosts), 2)

            ban_calls: list[str] = []

            def fake_ban_exec(req):  # type: ignore[no-untyped-def]
                ban_calls.append(str(req["url"] if isinstance(req, dict) else req.url))
                return ApiResponse(
                    status_code=200,
                    url=ban_calls[-1],
                    headers={},
                    body=b"{}",
                    json_data={"message": "error", "data": {"error_code": 1004, "description": "account banned"}},
                )

            with patch.object(sdk.client, "execute", side_effect=fake_ban_exec):
                ban_res = sdk.cookie_bridge.beat_manager.verify_and_fetch_account_info(cookies)

            self.assertFalse(ban_res.success)
            self.assertTrue(ban_res.account_banned)
            self.assertEqual(len(ban_calls), 1)

    def test_elevate_returns_device_brand_and_updates_reused_device_profile_hardware(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "devices.sqlite"
            seed_sdk = TikTokSDK.from_store(
                region="US",
                db_path=db_path,
                auto_register=False,
                seed="elev_brand_seed",
            )
            did = "7412345678901234567"
            iid = "7412345678909999999"
            assert seed_sdk.store is not None
            seed_sdk.store.save(
                seed_sdk.profile,
                DeviceRegistrationResult(
                    device_id=did,
                    install_id=iid,
                    cdid=seed_sdk.profile.cdid,
                    openudid=seed_sdk.profile.openudid,
                ),
                proxy="",
            )
            sdk = TikTokSDK.from_store(
                region="US",
                db_path=db_path,
                device_id=did,
                auto_register=False,
                seed="elev_brand_seed",
            )
            self.assertEqual(sdk.device_id, did)

            def fake_exec(req):  # type: ignore[no-untyped-def]
                url = str(req["url"] if isinstance(req, dict) else req.url)
                if "token/beat" in url:
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={"x-tt-token": "xtt_live_1"},
                        body=b"{}",
                        json_data={"message": "success", "data": {"is_login": True, "user_id": 7755667788}},
                    )
                if "account/info" in url:
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={"x-tt-token": "xtt_live_1", "x-tt-store-idc": "no1a", "x-tt-store-region": "de"},
                        body=b"{}",
                        json_data={
                            "message": "success",
                            "data": {"is_login": True, "user_id_str": "7755667788", "username": "brand_user", "sec_user_id": "sec_1"},
                        },
                    )
                return ApiResponse(status_code=200, url=url, headers={}, body=b"{}", json_data={"status_code": 0, "user": {}})

            with (
                patch.object(sdk, "sync_device_guard_dsign", return_value=ApiResponse(status_code=200, url="", headers={}, body=b"{}", json_data={})),
                patch.object(sdk.client, "execute", side_effect=fake_exec),
            ):
                res = sdk.convert_browser_cookies_to_mobile_session(
                    "sessionid=sess_brand_1; store-idc=no1a; store-country-code=de",
                    proxy_url="http://user:pass@185.48.55.21:6497",
                    country_code="DE",
                    execute_network=True,
                    send_dsign=False,
                )

            self.assertTrue(res.success, res.message)
            self.assertEqual(res.device_brand, sdk.profile.device_brand)
            self.assertTrue(bool(res.device_brand.strip()))

            stored = sdk.store.get(did)
            assert stored is not None
            self.assertEqual(stored.proxy, "http://user:pass@185.48.55.21:6497")
            self.assertEqual(stored.profile.hardware_dna_hash, sdk.profile.hardware_dna_hash)
            with sdk.store._conn() as conn:  # noqa: SLF001
                row = conn.execute(
                    "SELECT hardware_dna_hash, profile_json, proxy, x_tt_token, session_key, cookies_json FROM devices WHERE device_id = ?",
                    (did,),
                ).fetchone()
                assert row is not None
                self.assertEqual(row["hardware_dna_hash"], sdk.profile.hardware_dna_hash)
                self.assertEqual(row["proxy"], "http://user:pass@185.48.55.21:6497")
                self.assertEqual(row["x_tt_token"], "xtt_live_1")
                self.assertEqual(row["session_key"], "sess_brand_1")
                prof_saved = json.loads(row["profile_json"])
                self.assertEqual(prof_saved["device_brand"], sdk.profile.device_brand)
                cookies_saved = json.loads(row["cookies_json"])
                self.assertEqual(cookies_saved.get("sessionid"), "sess_brand_1")


if __name__ == "__main__":
    unittest.main()
