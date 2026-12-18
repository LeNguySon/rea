from __future__ import annotations

import hashlib
from pathlib import Path
import random
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from src.client import TikTokClient
from src.device_register import (
    DeviceProfile,
    DeviceRegistrationResult,
    TikTokDeviceRegistrar,
    generate_realistic_device,
)
from src.device_store import DeviceStore
from src.hardware_dna import select_authentic_oem_spec
from src.proxy_manager import MOBILE_CARRIERS_BY_REGION, MobileCarrierProxySynchronizer
from src.sdk import ApiResponse, TikTokSDK


def _legacy_seed_silicon_snapshot(seed: str) -> dict[str, str]:
    digest = hashlib.sha256(seed.strip().encode("utf-8")).digest()
    rng = random.Random(int.from_bytes(digest[:8], "big"))
    from src.hardware_dna import (
        AUTHENTIC_OEM_SPECS,
        generate_luhn_imei,
        generate_oem_hardware_serial,
        generate_oem_mac_address,
    )

    oem = AUTHENTIC_OEM_SPECS[rng.randint(0, len(AUTHENTIC_OEM_SPECS) - 1)]
    while True:
        openudid = f"{rng.getrandbits(64):016x}"
        if openudid != "9774d56d682e549c":
            break
    clientudid = str(uuid.UUID(int=rng.getrandbits(128), version=4))
    cdid = str(uuid.UUID(int=rng.getrandbits(128), version=4))
    google_aid = str(uuid.UUID(int=rng.getrandbits(128), version=4))
    _ = rng.randint(60_000, 3_600_000)
    tac = rng.choice(oem.gsma_tacs)
    oui = rng.choice(oem.ieee_oui_prefixes)
    imei = generate_luhn_imei(tac, rng=rng)
    _ = rng.randint(0, 9)  # unused placeholder check avoided below
    return {
        "model": oem.model,
        "openudid": openudid,
        "clientudid": clientudid,
        "cdid": cdid,
        "google_aid": google_aid,
        "imei": imei,
        "oui": oui,
        "serial_prefix": oem.serial_prefix,
    }


class TestDeviceRegistrationHardening(unittest.TestCase):
    def test_seeded_device_uses_live_install_time_while_preserving_exact_silicon_dna(self) -> None:
        seed = "tup_account_seed_2026_99"
        expected = _legacy_seed_silicon_snapshot(seed)
        before_ms = int(time.time() * 1000)
        prof = generate_realistic_device(region="VN", seed=seed)
        after_ms = int(time.time() * 1000)

        self.assertEqual(prof.device_model, expected["model"])
        self.assertEqual(prof.openudid, expected["openudid"])
        self.assertEqual(prof.clientudid, expected["clientudid"])
        self.assertEqual(prof.cdid, expected["cdid"])
        self.assertEqual(prof.google_aid, expected["google_aid"])
        self.assertEqual(prof.imei, expected["imei"])

        self.assertGreaterEqual(prof.apk_first_install_time, before_ms - 3_700_000)
        self.assertLessEqual(prof.apk_first_install_time, after_ms - 60_000)

        fixed_now = 1_797_500_000_000
        det_a = generate_realistic_device(region="VN", seed=seed, now_ms=fixed_now)
        det_b = generate_realistic_device(region="VN", seed=seed, now_ms=fixed_now)
        self.assertEqual(det_a.apk_first_install_time, det_b.apk_first_install_time)
        self.assertEqual(det_a.hardware_dna_hash, prof.hardware_dna_hash)

    def test_global_60_plus_regions_have_authentic_itu_mcc_mnc_without_us_or_gb_cross_poisoning(self) -> None:
        required_regions = (
            "US", "VN", "GB", "BR", "MX", "SG", "TH", "ID", "PH", "MY",
            "DE", "FR", "JP", "KR", "ES", "IT", "NL", "PL", "CA", "AU",
            "TW", "HK", "IN", "PK", "BD", "TR", "AE", "SA", "QA", "KW",
            "IL", "EG", "ZA", "NG", "MA", "KE", "AR", "CO", "CL", "PE",
            "EC", "RO", "CZ", "HU", "SE", "NO", "DK", "FI", "CH", "AT",
            "BE", "IE", "PT", "GR", "BG", "HR", "SK", "UA", "KZ", "NZ",
            "RU",
        )
        from src.device_validator import DeviceCoherenceValidator
        from src.transport_pipeline import extract_region_from_proxy_url

        validator = DeviceCoherenceValidator()
        for cc in required_regions:
            self.assertIn(cc, MOBILE_CARRIERS_BY_REGION, f"missing carrier spec for {cc}")
            prof = generate_realistic_device(region=cc, seed=f"cc_{cc}")
            validator.validate_strict(prof)
            self.assertEqual(prof.region, cc)
            self.assertEqual(prof.carrier_region, cc)
            self.assertEqual(prof.sim_region, cc.lower())
            self.assertEqual(
                extract_region_from_proxy_url(f"http://user-country-{cc.lower()}:pw@gate.proxy.io:8080", default_region="ZZ"),
                cc,
            )
            if cc != "US":
                self.assertNotEqual(prof.carrier_region_v2, "310", f"{cc} poisoned with US MCC 310")
                self.assertNotEqual(prof.mcc_mnc, "310260", f"{cc} poisoned with US T-Mobile 310260")
            if cc != "GB":
                self.assertNotEqual(prof.carrier_region_v2, "234", f"{cc} poisoned with GB MCC 234")
        self.assertEqual(
            extract_region_from_proxy_url("http://user-country-uk:pw@gate.proxy.io:8080", default_region="US"),
            "GB",
        )

    def test_live_registration_with_untagged_proxy_probes_geo_via_proxy_and_caches_result(self) -> None:
        raw_proxy = "http://Tgygaz:secretPass@160.250.166.89:24883"
        MobileCarrierProxySynchronizer.clear_geo_probe_cache()
        fake_geo = {
            "ip": "160.250.166.89",
            "country": "VN",
            "org": "AS7552 Viettel Group",
            "timezone": "Asia/Ho_Chi_Minh",
        }
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "shard_00.sqlite"
            with (
                patch.object(
                    MobileCarrierProxySynchronizer,
                    "probe_proxy_geo_live",
                    return_value=fake_geo,
                ) as mock_probe,
                patch.object(
                    TikTokDeviceRegistrar,
                    "register_device",
                    return_value=DeviceRegistrationResult(
                        device_id="7491112223334445556",
                        install_id="7491112223334445557",
                        cdid="11111111-2222-4333-8444-555555555555",
                        openudid="277e8d0361c88040",
                        store_idc="alisg",
                        store_country="vn",
                        new_user=True,
                    ),
                ) as mock_reg,
            ):
                sdk = TikTokSDK.from_store(
                    region="US",
                    db_path=db_path,
                    auto_register=True,
                    proxy=raw_proxy,
                    use_unidbg=False,
                    fallback_python=True,
                    seed="acc_vn_proxy_1",
                )
                self.assertEqual(mock_probe.call_count, 1)
                self.assertEqual(sdk.profile.region, "VN")
                self.assertEqual(sdk.profile.carrier, "Viettel")
                self.assertEqual(sdk.profile.mcc_mnc, "45204")
                self.assertEqual(sdk.profile.tz_name, "Asia/Ho_Chi_Minh")
                reg_prof: DeviceProfile = mock_reg.call_args.args[0]
                self.assertEqual(reg_prof.region, "VN")

                net2 = MobileCarrierProxySynchronizer.resolve_proxy_network_profile(
                    raw_proxy, default_region="US", probe_live=True
                )
                self.assertEqual(net2.region, "VN")
                self.assertEqual(mock_probe.call_count, 1)

    def test_zero_synthetic_dtok_fabrication_and_dsign_skipped_when_no_server_device_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "shard_01.sqlite"
            store = DeviceStore(db_path)
            sdk = TikTokSDK(
                profile=generate_realistic_device(region="DE", seed="de_clean_tok"),
                store=store,
                use_unidbg=False,
                fallback_python=True,
            )
            elev = sdk.cookie_bridge.elevate_browser_cookies_to_mobile_session(
                "sessionid=11223344556677889900aabbccddeeff; sid_tt=11223344556677889900aabbccddeeff; store-idc=no1a; store-country-code=de",
                country_code="DE",
                execute_network=False,
            )
            self.assertTrue(elev.success)
            self.assertEqual(elev.device_token, "")
            persisted = store.get(elev.device_id)
            assert persisted is not None
            self.assertEqual(persisted.device_token, "")

            store.update_security_keys(elev.device_id, device_token=f"dtok_{elev.device_id}")
            reloaded = TikTokSDK.from_store(
                region="DE",
                db_path=db_path,
                device_id=elev.device_id,
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )
            self.assertEqual(reloaded._device_token, "")
            feed_req = reloaded.prepare_catalog_request("feed_v2")
            self.assertNotIn("tt-device-guard-version", feed_req["headers"])
            self.assertNotIn("tt-device-guard-client-data", feed_req["headers"])

            called_paths: list[str] = []

            def _fake_call(method: str, path: str, **kwargs: object) -> ApiResponse:
                called_paths.append(path)
                return ApiResponse(status_code=200, url=f"https://api16-normal-no1a.tiktokv.eu{path}", headers={}, body=b"{}", json_data={"status_code": 0})

            with patch.object(reloaded, "call", side_effect=_fake_call):
                summary = reloaded.bootstrap_initial_trust()
            self.assertNotIn("/service/2/dsign/", called_paths)
            self.assertNotIn("dsign_device_guard", summary["steps"])

    def test_register_and_activate_advance_monotonic_sign_seq_and_regional_collect_mode(self) -> None:
        from src.sdk import compute_metasec_collect_mode

        self.assertEqual(compute_metasec_collect_mode("US", has_session=False), 10)
        self.assertEqual(compute_metasec_collect_mode("DE", has_session=False), 10)
        self.assertEqual(compute_metasec_collect_mode("GB", has_session=False), 10)
        self.assertEqual(compute_metasec_collect_mode("VN", has_session=False), 504)
        self.assertEqual(compute_metasec_collect_mode("US", has_session=True), 503)
        self.assertEqual(compute_metasec_collect_mode("DE", has_session=True), 503)
        self.assertEqual(compute_metasec_collect_mode("VN", has_session=True), 603)

        captured_profiles: list[dict[str, object]] = []

        def _fake_sign_request(url: str, **kwargs: object) -> dict[str, str]:
            dp = kwargs.get("device_profile")
            if isinstance(dp, dict):
                captured_profiles.append(dict(dp))
            return {
                "x-gorgon": "840480980000" + "a" * 40,
                "x-khronos": "1797500000",
                "x-ladon": "L" * 48,
                "x-argus": "A" * 644,
            }

        def _fake_execute(req: dict[str, object]) -> ApiResponse:
            url = str(req["url"])
            if "/service/2/device_register/" in url:
                body = b'{"device_id_str":"7499000000000000111","install_id_str":"7499000000000000222","new_user":1}'
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={"x-tt-store-idc": "no1a", "x-tt-store-region": "de"},
                    body=body,
                    json_data={"device_id_str": "7499000000000000111", "install_id_str": "7499000000000000222", "new_user": 1},
                )
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"message":"success"}', json_data={"message": "success"})

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "shard_seq.sqlite"
            store = DeviceStore(db_path)
            prof = generate_realistic_device(region="DE", seed="de_seq_01", now_ms=1_797_500_000_000)
            sdk = TikTokSDK(profile=prof, store=store, use_unidbg=False, fallback_python=True)

            with (
                patch("src.device_register.sign_request", side_effect=_fake_sign_request),
                patch.object(sdk.signer, "sign", side_effect=_fake_sign_request),
                patch.object(sdk.client, "execute", side_effect=_fake_execute),
            ):
                res = sdk.register(activate=True, encrypt_body=False, persist=True)
                self.assertEqual(res.device_id, "7499000000000000111")
                self.assertEqual(len(captured_profiles), 2)
                self.assertEqual(captured_profiles[0].get("signSeq"), 1)
                self.assertEqual(captured_profiles[0].get("collectMode"), 10)
                self.assertEqual(captured_profiles[1].get("signSeq"), 2)
                self.assertEqual(captured_profiles[1].get("collectMode"), 10)

                persisted = store.get("7499000000000000111")
                assert persisted is not None
                self.assertEqual(persisted.sign_seq, 2)

                sdk._x_tt_token = "0300_authenticated_tok"
                _ = sdk.prepare_catalog_request("feed_v2")
                self.assertEqual(captured_profiles[-1].get("signSeq"), 3)
                self.assertEqual(captured_profiles[-1].get("collectMode"), 503)

    def test_short_carrier_keywords_never_collide_on_proxy_credentials_or_hostnames(self) -> None:
        tricky_proxy = "http://tiktok1:keepass_auth_edu_tim@peer.speed-node.com:8080"
        self.assertFalse(MobileCarrierProxySynchronizer.proxy_url_has_explicit_region_or_carrier_hint(tricky_proxy))
        net = MobileCarrierProxySynchronizer.resolve_proxy_network_profile(
            tricky_proxy,
            default_region="US",
            probe_live=False,
        )
        self.assertEqual(net.region, "US")
        self.assertEqual(net.mcc, "310")

        explicit_carrier_proxy = "http://u-carrier-viettel:keepass@1.2.3.4:8080"
        self.assertTrue(MobileCarrierProxySynchronizer.proxy_url_has_explicit_region_or_carrier_hint(explicit_carrier_proxy))
        net_vn = MobileCarrierProxySynchronizer.resolve_proxy_network_profile(
            explicit_carrier_proxy,
            default_region="US",
            probe_live=False,
        )
        self.assertEqual(net_vn.region, "VN")
        self.assertEqual(net_vn.carrier, "Viettel")

    def test_post_register_proxy_bind_preserves_live_probed_non_default_carrier_and_timezone_in_sqlite(self) -> None:
        raw_proxy = "198.51.100.77:9000:tiktok1:keepass_auth"
        MobileCarrierProxySynchronizer.clear_geo_probe_cache()
        fake_geo = {
            "ip": "198.51.100.77",
            "country": "US",
            "org": "AS7018 AT&T Services, Inc.",
            "timezone": "America/Los_Angeles",
        }
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "shard_att.sqlite"
            with (
                patch.object(MobileCarrierProxySynchronizer, "probe_proxy_geo_live", return_value=fake_geo) as mock_probe,
                patch.object(
                    TikTokDeviceRegistrar,
                    "register_device",
                    return_value=DeviceRegistrationResult(
                        device_id="7492222222222222111",
                        install_id="7492222222222222222",
                        cdid="11111111-2222-4333-8444-666666666666",
                        openudid="377e8d0361c88041",
                        store_idc="maliva",
                        store_country="us",
                        new_user=True,
                    ),
                ),
            ):
                sdk = TikTokSDK.from_store(
                    region="US",
                    db_path=db_path,
                    auto_register=True,
                    proxy=raw_proxy,
                    use_unidbg=False,
                    fallback_python=True,
                    seed="acc_us_att_la",
                )
                self.assertEqual(mock_probe.call_count, 1)
                self.assertEqual(sdk.profile.carrier, "AT&T")
                self.assertEqual(sdk.profile.mcc_mnc, "310410")
                self.assertEqual(sdk.profile.tz_name, "America/Los_Angeles")

                assert sdk.store is not None
                stored = sdk.store.get("7492222222222222111")
                assert stored is not None
                self.assertEqual(stored.profile.carrier, "AT&T")
                self.assertEqual(stored.profile.mcc_mnc, "310410")
                self.assertEqual(stored.profile.tz_name, "America/Los_Angeles")
                self.assertEqual(stored.profile.sim_serial_iccid, sdk.profile.sim_serial_iccid)

                net_cached = MobileCarrierProxySynchronizer.resolve_proxy_network_profile(
                    "http://tiktok1:keepass_auth@198.51.100.77:9000",
                    default_region="US",
                    probe_live=True,
                )
                self.assertEqual(net_cached.carrier, "AT&T")
                self.assertEqual(mock_probe.call_count, 1)

    def test_probe_proxy_geo_live_never_bypasses_proxy_or_leaks_credentials_or_caches_429(self) -> None:
        import logging
        import os
        from src.proxy_manager import redact_proxy_url

        MobileCarrierProxySynchronizer.clear_geo_probe_cache()
        tricky_cred_url = "http://user1:pa/ss@word@127.0.0.1:9"
        redacted = redact_proxy_url(tricky_cred_url)
        self.assertNotIn("pa/ss", redacted)
        self.assertNotIn("word", redacted)

        with patch.dict(os.environ, {"NO_PROXY": "*", "no_proxy": "*"}, clear=False):
            with self.assertLogs("src.proxy_manager", level=logging.DEBUG) as cm:
                out = MobileCarrierProxySynchronizer.probe_proxy_geo_live(tricky_cred_url, timeout=0.25)
            self.assertEqual(out, {})
            joined_logs = "\n".join(cm.output)
            self.assertNotIn("pa/ss", joined_logs)
            self.assertNotIn("pa%2Fss", joined_logs)
            self.assertNotIn("word", joined_logs)
            self.assertNotIn("user1", joined_logs)

        class _Fake429Resp:
            status_code = 429

            def json(self) -> dict[str, object]:
                return {"status": 429, "error": "Too Many Requests"}

        class _FakePrimpClient:
            def __init__(self, **kwargs: object) -> None:
                self.headers: dict[str, str] = {}

            def get(self, url: str, **kwargs: object) -> _Fake429Resp:
                return _Fake429Resp()

        with patch("primp.Client", _FakePrimpClient):
            res_429 = MobileCarrierProxySynchronizer.resolve_proxy_network_profile(
                "http://u:p@198.51.100.88:8080",
                default_region="US",
                probe_live=True,
            )
            self.assertEqual(res_429.egress_ip, "")
            self.assertEqual(len(MobileCarrierProxySynchronizer._GEO_PROBE_CACHE), 0)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "shard_bundle.sqlite"
            sdk = TikTokSDK(
                profile=generate_realistic_device(region="DE", seed="de_bundle_clean"),
                store=DeviceStore(db_path),
                use_unidbg=False,
                fallback_python=True,
            )
            bundle = sdk.cookie_bridge.prepare_elevation_handshake_bundle(
                "sessionid=11223344556677889900aabbccddeeff; sid_tt=11223344556677889900aabbccddeeff; store-idc=no1a; store-country-code=de"
            )
            self.assertIsNone(bundle["1_dsign_device_guard_request"])


if __name__ == "__main__":
    unittest.main()
