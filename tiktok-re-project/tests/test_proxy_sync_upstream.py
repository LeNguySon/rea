"""TDD tests for upstream TikTokSDK.from_store & reinstall_clear proxy-network sync."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.device_register import DeviceRegistrationResult, generate_realistic_device
from src.device_store import DeviceStore
from src.proxy_manager import MobileCarrierProxySynchronizer
from src.sdk import TikTokSDK


class TestUpstreamProxyDeviceSync(unittest.TestCase):
    def setUp(self) -> None:
        MobileCarrierProxySynchronizer.clear_geo_probe_cache()

    def tearDown(self) -> None:
        MobileCarrierProxySynchronizer.clear_geo_probe_cache()

    def _seed_store(self, db_path: Path, *, region: str = "US", proxy: str = "http://u:p@1.1.1.1:8080") -> str:
        store = DeviceStore(db_path=db_path)
        prof = generate_realistic_device(region=region, proxy_url=proxy, seed="sync-seed-1", age_days=10)
        did = "7700000000000001111"
        reg = DeviceRegistrationResult(
            device_id=did,
            install_id="7800000000000001111",
            cdid=prof.cdid,
            openudid=prof.openudid,
            ssid="ssid_1",
            store_country=region.lower(),
            new_user=True,
        )
        store.save(prof, reg, proxy=proxy, status="active")
        return did

    def test_from_store_persisted_device_realigns_network_when_proxy_changes(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db_path = Path(tmp) / "devices.sqlite"
            did = self._seed_store(db_path, region="US", proxy="http://u:p@1.1.1.1:8080")

            sdk = TikTokSDK.from_store(
                region="US",
                db_path=db_path,
                device_id=did,
                proxy="http://user-country-de:p@2.2.2.2:8080",
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )
            self.assertEqual(sdk.profile.region, "DE")
            self.assertEqual(sdk.profile.language, "de")
            self.assertEqual(sdk.profile.tz_name, "Europe/Berlin")
            self.assertTrue(sdk.profile.mcc_mnc.startswith("262"))

            reloaded = DeviceStore(db_path=db_path).get(did)
            self.assertIsNotNone(reloaded)
            self.assertEqual(reloaded.profile.region, "DE")

    def test_from_store_persisted_device_probes_live_geo_when_auto_register_enabled(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db_path = Path(tmp) / "devices.sqlite"
            did = self._seed_store(db_path, region="DE", proxy="http://user-country-de:p@1.1.1.1:8080")

            with patch.object(
                MobileCarrierProxySynchronizer,
                "probe_proxy_geo_live",
                return_value={
                    "country": "US",
                    "timezone": "America/Los_Angeles",
                    "org": "AS21928 T-Mobile USA, Inc.",
                    "ip": "198.51.100.5",
                },
            ) as mock_probe:
                sdk = TikTokSDK.from_store(
                    region="DE",
                    db_path=db_path,
                    device_id=did,
                    proxy="http://u:p@9.9.9.9:8080",
                    auto_register=True,
                    use_unidbg=False,
                    fallback_python=True,
                )
            mock_probe.assert_called_once()
            self.assertEqual(sdk.profile.region, "US")
            self.assertEqual(sdk.profile.tz_name, "America/Los_Angeles")
            self.assertEqual(sdk.profile.tz_offset, -28800)
            self.assertEqual(sdk.profile.mcc_mnc, "310260")

    def test_reinstall_clear_syncs_hardware_with_active_proxy(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db_path = Path(tmp) / "devices.sqlite"
            did = self._seed_store(db_path, region="US", proxy="http://u:p@1.1.1.1:8080")
            store = DeviceStore(db_path=db_path)
            persisted = store.get(did)
            sdk = TikTokSDK(
                profile=persisted.profile,
                registration=persisted.registration,
                store=store,
                proxy="http://user-country-jp:p@3.3.3.3:8080",
                use_unidbg=False,
                fallback_python=True,
                persisted_state=persisted,
            )

            seen_regions: list[tuple[str, str, str]] = []

            def _fake_register(**_kw):
                seen_regions.append((sdk.profile.region, sdk.profile.tz_name, sdk.profile.mcc_mnc))
                return persisted.registration

            with patch.object(sdk, "register", side_effect=_fake_register):
                sdk.reinstall_clear(encrypt_body=True)

            self.assertEqual(len(seen_regions), 1)
            self.assertEqual(seen_regions[0][0], "JP")
            self.assertEqual(seen_regions[0][1], "Asia/Tokyo")
            self.assertTrue(seen_regions[0][2].startswith("440"))

    def test_resolve_regional_host_routes_us_tds_useast5_to_enclave5_api(self) -> None:
        from src.api_catalog import HOST_AMER_USEAST1A, HOST_US_ENCLAVE5, resolve_regional_host

        self.assertEqual(
            resolve_regional_host(region="US", store_idc="useast5", host_type="api"),
            HOST_US_ENCLAVE5,
        )
        self.assertEqual(
            resolve_regional_host(region="US", store_idc="useast8", host_type="api"),
            HOST_US_ENCLAVE5,
        )
        self.assertEqual(
            resolve_regional_host(region="US", store_idc="useast1a", host_type="api"),
            HOST_AMER_USEAST1A,
        )

    def test_us_enclave5_log_host_tnc_mssdk_guard_and_log_settings_40006(self) -> None:
        from unittest.mock import patch
        from src.api_catalog import HOST_LOG_US_ENCLAVE5, HOST_MSSDK_AMER_USEAST5, resolve_regional_host
        from src.device_register import DeviceRegistrationResult, generate_realistic_device
        from src.device_store import DeviceStore
        from src.protocols import ApiResponse
        from src.risk_monitor import RiskMonitor
        from src.sdk import TikTokSDK

        self.assertEqual(HOST_LOG_US_ENCLAVE5, "https://log16-normal-useast5.tiktokv.us")
        self.assertEqual(resolve_regional_host(region="US", store_idc="useast5", host_type="log"), HOST_LOG_US_ENCLAVE5)
        self.assertEqual(resolve_regional_host(region="US", store_idc="useast8", host_type="log"), HOST_LOG_US_ENCLAVE5)
        self.assertEqual(resolve_regional_host(region="US", store_idc="", host_type="log"), HOST_LOG_US_ENCLAVE5)

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "us5.sqlite"
            store = DeviceStore(db)
            prof = generate_realistic_device(region="US", seed="us5_log_tnc")
            reg = DeviceRegistrationResult(
                device_id="7497000000000000901",
                install_id="7497000000000000902",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="useast5",
                store_country="us",
            )
            store.save(prof, reg)
            sdk = TikTokSDK.from_store(
                region="US",
                db_path=db,
                device_id=reg.device_id,
                use_unidbg=False,
                fallback_python=True,
            )
            self.assertEqual(sdk.effective_log_host, HOST_LOG_US_ENCLAVE5)
            tnc_resp = ApiResponse(
                status_code=200,
                url="https://tnc16-normal-useast5.tiktokv.us/get_domains/v5/",
                headers={"x-ss-etag": "etag-us5", "x-tt-tnc-config": "epoch:1"},
                body=b"",
                json_data={
                    "data": {
                        "ttnet_dispatch_actions": [
                            {
                                "param": {
                                    "strategy_info": {
                                        "api-va.tiktokv.com": "api16-normal-useast5.tiktokv.us",
                                        "log-va.tiktokv.com": "log16-normal-useast5.tiktokv.us",
                                        "mssdk-va.tiktokv.com": "mssdk22-normal.tiktokv.com",
                                    }
                                }
                            }
                        ]
                    }
                },
            )
            with patch.object(sdk, "call_catalog", return_value=tnc_resp):
                sdk.discover_tnc_domains()
            self.assertEqual(sdk.effective_log_host, "https://log16-normal-useast5.tiktokv.us")
            self.assertEqual(sdk.effective_mssdk_host, HOST_MSSDK_AMER_USEAST5)

            mon = RiskMonitor(store)
            log_403 = ApiResponse(
                status_code=403,
                url="https://log16-normal-useast5.tiktokv.us/service/2/log_settings/",
                headers={},
                body=b'{"code":40006,"message":"no schema found"}',
                json_data={"code": 40006, "message": "no schema found"},
            )
            self.assertEqual(mon.check_response(log_403, reg.device_id, endpoint="/service/2/log_settings/"), [])


if __name__ == "__main__":
    unittest.main()
