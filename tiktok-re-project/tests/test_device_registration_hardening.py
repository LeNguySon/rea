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
        generate_luhn_imei,
        get_authentic_oem_pool,
    )
    from src.oem_catalog import pick_retail_sku, select_oem_for_region

    oem = select_oem_for_region(get_authentic_oem_pool(), "VN", rng)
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
    _ = pick_retail_sku(oem, rng)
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

    def test_reinstall_preserves_non_default_carrier_timezone_and_warmup_stage_without_geo_cache(self) -> None:
        MobileCarrierProxySynchronizer.clear_geo_probe_cache()
        cases = (
            ("VN", "Vinaphone", "45202", "Asia/Ho_Chi_Minh", "198.51.100.11:8080:u:p", "7493333333333333101", "7493333333333333201"),
            ("US", "AT&T", "310410", "America/Los_Angeles", "198.51.100.12:8080:u:p", "7493333333333333102", "7493333333333333202"),
        )
        try:
            with tempfile.TemporaryDirectory() as tmp:
                for cc, carrier, mcc_mnc, tz_name, proxy_raw, did, iid in cases:
                    db_path = Path(tmp) / f"reinstall_{cc}.sqlite"
                    store = DeviceStore(db_path)
                    fake_geo = {
                        "ip": proxy_raw.split(":", 1)[0],
                        "country": cc,
                        "org": f"AS1000 {carrier}",
                        "timezone": tz_name,
                    }
                    with (
                        patch.object(MobileCarrierProxySynchronizer, "probe_proxy_geo_live", return_value=fake_geo),
                        patch.object(
                            TikTokDeviceRegistrar,
                            "register_device",
                            return_value=DeviceRegistrationResult(
                                device_id=did,
                                install_id=iid,
                                cdid="11111111-2222-4333-8444-777777777777",
                                openudid="477e8d0361c88042",
                                store_idc="alisg" if cc == "VN" else "maliva",
                                store_country=cc.lower(),
                                new_user=True,
                            ),
                        ),
                    ):
                        sdk = TikTokSDK.from_store(
                            region=cc,
                            db_path=db_path,
                            auto_register=True,
                            proxy=proxy_raw,
                            use_unidbg=False,
                            fallback_python=True,
                            seed=f"reinstall_keep_{cc}",
                        )
                        store.update_trust(did, delta=10, event="bootstrapped", warmup_stage=2)

                    MobileCarrierProxySynchronizer.clear_geo_probe_cache()
                    with patch.object(
                        TikTokDeviceRegistrar,
                        "register_device",
                        return_value=DeviceRegistrationResult(
                            device_id=did,
                            install_id=iid,
                            cdid="22222222-3333-4444-8555-888888888888",
                            openudid="477e8d0361c88042",
                            store_idc="alisg" if cc == "VN" else "maliva",
                            store_country=cc.lower(),
                            new_user=False,
                        ),
                    ):
                        reloaded = TikTokSDK.from_store(
                            region=cc,
                            db_path=db_path,
                            device_id=did,
                            auto_register=False,
                            proxy=proxy_raw,
                            use_unidbg=False,
                            fallback_python=True,
                        )
                        reloaded.reinstall_clear()

                    stored = store.get(did)
                    assert stored is not None
                    self.assertEqual(stored.profile.carrier, carrier)
                    self.assertEqual(stored.profile.mcc_mnc, mcc_mnc)
                    self.assertEqual(stored.profile.tz_name, tz_name)
                    self.assertGreaterEqual(stored.warmup_stage, 2)
        finally:
            MobileCarrierProxySynchronizer.clear_geo_probe_cache()

    def test_cli_register_emits_proxy_geo_verified_and_profile_hardware_dna_hash(self) -> None:
        import io
        import json
        from contextlib import redirect_stdout
        from src import sdk as sdk_mod

        MobileCarrierProxySynchronizer.clear_geo_probe_cache()
        fake_geo = {
            "ip": "198.51.100.55",
            "country": "VN",
            "org": "AS45899 VNPT Vinaphone",
            "timezone": "Asia/Ho_Chi_Minh",
        }
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db_path = Path(tmp) / "cli_reg.sqlite"
                proxy_file = Path(tmp) / "proxy.txt"
                proxy_file.write_text("http://u:p@198.51.100.55:8080", encoding="utf-8")
                buf = io.StringIO()
                with (
                    patch.object(MobileCarrierProxySynchronizer, "probe_proxy_geo_live", return_value=fake_geo),
                    patch.object(
                        TikTokDeviceRegistrar,
                        "register_device",
                        return_value=DeviceRegistrationResult(
                            device_id="7494444444444444111",
                            install_id="7494444444444444222",
                            cdid="33333333-4444-4555-8666-999999999999",
                            openudid="577e8d0361c88043",
                            store_idc="alisg",
                            store_country="vn",
                            new_user=True,
                        ),
                    ),
                    redirect_stdout(buf),
                ):
                    rc = sdk_mod.main([
                        "--db", str(db_path),
                        "--region", "US",
                        "register", "--fresh",
                        "--proxy-file", str(proxy_file),
                        "--require-proxy",
                    ])
                self.assertEqual(rc, 0)
                out = json.loads(buf.getvalue())
                self.assertIs(out.get("proxy_geo_verified"), True)
                self.assertEqual(len(str((out.get("profile") or {}).get("hardware_dna_hash") or "")), 64)
        finally:
            MobileCarrierProxySynchronizer.clear_geo_probe_cache()

    def test_proxy_bind_region_mismatch_error_redacts_proxy_credentials(self) -> None:
        from src.proxy_manager import ProxyBinding

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "proxy_redact.sqlite"
            store = DeviceStore(db_path)
            prof = generate_realistic_device(region="VN", seed="vn_redact_bind")
            reg = DeviceRegistrationResult(
                device_id="7495555555555555111",
                install_id="7495555555555555222",
                cdid=prof.cdid,
                openudid=prof.openudid,
            )
            store.save(prof, reg)
            mgr = ProxyBinding(store)
            secret_proxy = "http://secretUser42:secretPass99@198.51.100.70:8080"
            mgr.register_proxy(secret_proxy, region="US")
            with self.assertRaises(ValueError) as ctx:
                mgr.bind("7495555555555555111", secret_proxy, expected_region="VN", sync_hardware=False)
            self.assertNotIn("secretUser42", str(ctx.exception))
            self.assertNotIn("secretPass99", str(ctx.exception))

    def test_probe_proxy_geo_live_falls_back_to_ipwhois_on_ipinfo_429_via_same_proxy(self) -> None:
        MobileCarrierProxySynchronizer.clear_geo_probe_cache()
        requested_urls: list[str] = []
        seen_proxies: list[str] = []

        class _Resp:
            def __init__(self, code: int, payload: dict[str, object]) -> None:
                self.status_code = code
                self._payload = payload

            def json(self) -> dict[str, object]:
                return self._payload

        class _FakePrimpClient:
            def __init__(self, **kwargs: object) -> None:
                self.headers: dict[str, str] = {}
                seen_proxies.append(str(kwargs.get("proxy") or ""))

            def get(self, url: str, **kwargs: object) -> _Resp:
                requested_urls.append(url)
                if "ipinfo.io" in url:
                    return _Resp(429, {"error": "rate_limited"})
                return _Resp(
                    200,
                    {
                        "success": True,
                        "ip": "198.51.100.9",
                        "country_code": "VN",
                        "connection": {"org": "VNPT Vinaphone"},
                        "timezone": {"id": "Asia/Ho_Chi_Minh"},
                    },
                )

        try:
            with patch("primp.Client", _FakePrimpClient):
                res = MobileCarrierProxySynchronizer.probe_proxy_geo_live(
                    "http://u:p@198.51.100.9:8080",
                    timeout=2.0,
                )
            self.assertEqual(res.get("country"), "VN")
            self.assertEqual(res.get("org"), "VNPT Vinaphone")
            self.assertEqual(res.get("timezone"), "Asia/Ho_Chi_Minh")
            self.assertEqual(len(requested_urls), 2)
            self.assertEqual(seen_proxies, ["http://u:p@198.51.100.9:8080"])

            class _TimeoutFirstClient:
                def __init__(self, **kwargs: object) -> None:
                    self.headers: dict[str, str] = {}

                def get(self, url: str, **kwargs: object) -> _Resp:
                    if "ipinfo.io" in url:
                        raise TimeoutError("ipinfo timed out via http://u:p@198.51.100.9:8080")
                    return _Resp(
                        200,
                        {
                            "success": True,
                            "ip": "198.51.100.10",
                            "country_code": "DE",
                            "connection": {"isp": "Deutsche Telekom"},
                            "timezone": {"id": "Europe/Berlin"},
                        },
                    )

            with patch("primp.Client", _TimeoutFirstClient):
                res_to = MobileCarrierProxySynchronizer.probe_proxy_geo_live(
                    "http://u:p@198.51.100.10:8080",
                    timeout=2.0,
                )
            self.assertEqual(res_to.get("country"), "DE")
            self.assertEqual(res_to.get("org"), "Deutsche Telekom")
            self.assertEqual(res_to.get("timezone"), "Europe/Berlin")
        finally:
            MobileCarrierProxySynchronizer.clear_geo_probe_cache()

    def test_register_device_defaults_to_encrypted_body(self) -> None:
        import inspect

        default_val = inspect.signature(TikTokDeviceRegistrar.register_device).parameters["encrypt_body"].default
        self.assertIs(default_val, True)

    def test_parse_geo_probe_payload_rejects_null_coercion_bad_ip_and_bounds_lengths(self) -> None:
        self.assertEqual(MobileCarrierProxySynchronizer._parse_geo_probe_payload({"success": False, "ip": "1.1.1.1"}), {})
        parsed = MobileCarrierProxySynchronizer._parse_geo_probe_payload(
            {
                "ip": "not-an-ip",
                "country": None,
                "country_code": None,
                "org": None,
                "connection": {"org": "X" * 400},
                "timezone": {"id": "Asia/" + ("T" * 100)},
            }
        )
        self.assertEqual(parsed, {})
        valid_partial = MobileCarrierProxySynchronizer._parse_geo_probe_payload(
            {
                "ip": "198.51.100.42",
                "country": None,
                "org": None,
                "connection": {"org": "X" * 400},
                "timezone": {"id": "Asia/" + ("T" * 100)},
            }
        )
        self.assertEqual(valid_partial["ip"], "198.51.100.42")
        self.assertEqual(valid_partial["country"], "")
        self.assertEqual(len(valid_partial["org"]), 256)
        self.assertEqual(len(valid_partial["timezone"]), 64)
        self.assertNotIn("None", valid_partial.values())

    def test_probe_proxy_geo_live_falls_through_on_countryless_200_and_returns_partial_if_all_lack_country(self) -> None:
        MobileCarrierProxySynchronizer.clear_geo_probe_cache()

        class _Resp:
            def __init__(self, code: int, payload: dict[str, object]) -> None:
                self.status_code = code
                self._payload = payload

            def json(self) -> dict[str, object]:
                return self._payload

        seen_fallback: list[str] = []

        class _FallbackClient:
            def __init__(self, **kwargs: object) -> None:
                self.headers: dict[str, str] = {}
                self.closed = False

            def get(self, url: str, **kwargs: object) -> _Resp:
                seen_fallback.append(url)
                if "ipinfo.io" in url:
                    return _Resp(200, {"ip": "198.51.100.20", "country": None})
                return _Resp(
                    200,
                    {
                        "success": True,
                        "ip": "198.51.100.20",
                        "country_code": "JP",
                        "connection": {"org": "NTT Communications"},
                        "timezone": {"id": "Asia/Tokyo"},
                    },
                )

            def close(self) -> None:
                self.closed = True

        class _AllCountrylessClient:
            def __init__(self, **kwargs: object) -> None:
                self.headers: dict[str, str] = {}

            def get(self, url: str, **kwargs: object) -> _Resp:
                return _Resp(200, {"ip": "198.51.100.21"})

        try:
            with patch("primp.Client", _FallbackClient):
                res = MobileCarrierProxySynchronizer.probe_proxy_geo_live("http://u:p@198.51.100.20:8080", timeout=2.0)
            self.assertEqual(len(seen_fallback), 2)
            self.assertEqual(res["country"], "JP")
            self.assertEqual(res["timezone"], "Asia/Tokyo")

            with patch("primp.Client", _AllCountrylessClient):
                partial = MobileCarrierProxySynchronizer.probe_proxy_geo_live("http://u:p@198.51.100.21:8080", timeout=2.0)
            self.assertEqual(partial["ip"], "198.51.100.21")
            self.assertEqual(partial["country"], "")
        finally:
            MobileCarrierProxySynchronizer.clear_geo_probe_cache()

    def test_redact_proxy_url_and_validate_proxy_region_redact_embedded_credentials(self) -> None:
        import logging
        from src.proxy_manager import ProxyBinding, redact_proxy_url

        samples = (
            ("http://u:p word'q@198.51.100.1:8080", ("p word'q",)),
            ("http://user1:pa/ss@word@127.0.0.1:9", ("user1", "pa/ss", "word")),
            (
                "failed http://alice:pwOne@198.51.100.1:8080 and http://bob:pwTwo@198.51.100.2:8080",
                ("alice", "pwOne", "bob", "pwTwo"),
            ),
            ("proxy http://userA:passA@1.2.3.4:8080: connection refused", ("userA", "passA")),
            ("ConnectError(<http://userB:passB@1.2.3.4:8080>)", ("userB", "passB")),
            ("proxy http://userC:passC@1.2.3.4:8080] failed", ("userC", "passC")),
            ("http://myuser:mypass@1.2.3.4:8080:extra", ("myuser", "mypass")),
            ("proxy err 198.51.100.9:8080:uName:sSecret99 timeout", ("uName", "sSecret99")),
            ("wrapped <198.51.100.9:8080:uWrap:sWrap99>", ("uWrap", "sWrap99")),
        )
        for raw, forbidden in samples:
            out = redact_proxy_url(raw)
            for token in forbidden:
                self.assertNotIn(token, out)

        import time as _time

        for label, payload in (
            ("50k_a", "http://" + ("a" * 50_000)),
            ("25k_at_a", "http://" + ("a@" * 25_000)),
            ("50k_shorthand", "a." * 25_000),
            ("30k_ipv6_prefix", "http://" + ("@[a" * 10_000)),
        ):
            t0 = _time.perf_counter()
            out = redact_proxy_url(payload)
            elapsed_ms = (_time.perf_counter() - t0) * 1000.0
            self.assertIsInstance(out, str)
            self.assertLess(elapsed_ms, 50.0, f"{label} took {elapsed_ms:.2f} ms")

        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "geo_redact.sqlite")
            mgr = ProxyBinding(store)
            secret_proxy = "http://geoUser7:geoPass88@198.51.100.50:8080"
            mgr.register_proxy(secret_proxy, region="US")
            with patch(
                "urllib.request.build_opener",
                side_effect=RuntimeError(f"boom via {secret_proxy} and 198.51.100.50:8080:geoUser7:geoPass88"),
            ):
                with self.assertLogs("src.proxy_manager", level=logging.WARNING) as cm:
                    ok = mgr.validate_proxy_region(secret_proxy, "US", probe_online=True, timeout=0.1)
            self.assertFalse(ok)
            joined = "\n".join(cm.output)
            self.assertNotIn("geoUser7", joined)
            self.assertNotIn("geoPass88", joined)

    def test_is_proxy_geo_verified_require_live_and_monotonic_warmup(self) -> None:
        MobileCarrierProxySynchronizer.clear_geo_probe_cache()
        hint_proxy = "http://user-country-vn:pass@198.51.100.60:8080"
        try:
            self.assertTrue(MobileCarrierProxySynchronizer.is_proxy_geo_verified(hint_proxy))
            self.assertFalse(MobileCarrierProxySynchronizer.is_proxy_geo_verified(hint_proxy, require_live=True))
            with patch.object(
                MobileCarrierProxySynchronizer,
                "probe_proxy_geo_live",
                return_value={"ip": "198.51.100.60", "country": "VN", "org": "VNPT", "timezone": "Asia/Ho_Chi_Minh"},
            ):
                MobileCarrierProxySynchronizer.resolve_proxy_network_profile(
                    hint_proxy,
                    default_region="US",
                    probe_live=True,
                )
            self.assertTrue(MobileCarrierProxySynchronizer.is_proxy_geo_verified(hint_proxy, require_live=True))
        finally:
            MobileCarrierProxySynchronizer.clear_geo_probe_cache()

        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "mono_warmup.sqlite")
            prof = generate_realistic_device(region="VN", seed="mono_warmup_seed")
            did = "7496666666666666111"
            store.save(prof, DeviceRegistrationResult(device_id=did, install_id="7496666666666666222", cdid=prof.cdid, openudid=prof.openudid))
            store.update_trust(did, delta=10, warmup_stage=3, monotonic_warmup=True)
            store.update_trust(did, delta=5, warmup_stage=1, monotonic_warmup=True)
            dev = store.get(did)
            assert dev is not None
            self.assertEqual(dev.warmup_stage, 3)

    def test_resolve_proxy_does_not_cache_countryless_partial_probe(self) -> None:
        MobileCarrierProxySynchronizer.clear_geo_probe_cache()
        try:
            with patch.object(
                MobileCarrierProxySynchronizer,
                "probe_proxy_geo_live",
                return_value={"ip": "198.51.100.77", "country": "", "org": "", "timezone": ""},
            ):
                MobileCarrierProxySynchronizer.resolve_proxy_network_profile(
                    "http://u:p@198.51.100.77:8080",
                    default_region="US",
                    probe_live=True,
                )
            self.assertEqual(len(MobileCarrierProxySynchronizer._GEO_PROBE_CACHE), 0)
            self.assertFalse(
                MobileCarrierProxySynchronizer.is_proxy_geo_verified(
                    "http://u:p@198.51.100.77:8080",
                    require_live=True,
                )
            )
        finally:
            MobileCarrierProxySynchronizer.clear_geo_probe_cache()

    def test_geo_probe_byte_cap_and_no_redirect_and_prepare_register_encrypt_default(self) -> None:
        import inspect
        from src.proxy_manager import ProxyBinding, _GEO_PROBE_MAX_BYTES, _NoRedirectHandler

        oversized = b'{"ip":"1.2.3.4","country":"VN","pad":"' + (b"x" * (_GEO_PROBE_MAX_BYTES + 10)) + b'"}'

        class _BigResp:
            status_code = 200
            content = oversized

            def json(self) -> dict[str, object]:
                raise AssertionError("resp.json() must not be called when content exceeds byte cap")

        class _BigClient:
            def __init__(self, **kwargs: object) -> None:
                self.headers: dict[str, str] = {}

            def get(self, url: str, **kwargs: object) -> _BigResp:
                return _BigResp()

        with patch("primp.Client", _BigClient):
            self.assertEqual(
                MobileCarrierProxySynchronizer.probe_proxy_geo_live("http://u:p@198.51.100.81:8080", timeout=1.0),
                {},
            )

        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "geo_cap.sqlite")
            mgr = ProxyBinding(store)
            proxy_url = "http://u:p@198.51.100.82:8080"
            mgr.register_proxy(proxy_url, region="VN")
            captured_handlers: list[object] = []

            class _FakeHttpResp:
                def __enter__(self) -> _FakeHttpResp:
                    return self

                def __exit__(self, *args: object) -> None:
                    return None

                def read(self, n: int = -1) -> bytes:
                    return oversized[:n] if n > 0 else oversized

            class _FakeOpener:
                def open(self, url: str, timeout: float = 5.0) -> _FakeHttpResp:
                    return _FakeHttpResp()

            def _fake_build_opener(*handlers: object) -> _FakeOpener:
                captured_handlers.extend(handlers)
                return _FakeOpener()

            with patch("urllib.request.build_opener", side_effect=_fake_build_opener):
                self.assertFalse(mgr.validate_proxy_region(proxy_url, "VN", probe_online=True, timeout=0.5))
            self.assertTrue(any(isinstance(h, _NoRedirectHandler) for h in captured_handlers))

        default_enc = inspect.signature(TikTokDeviceRegistrar.prepare_register_request).parameters["encrypt_body"].default
        self.assertIs(default_enc, True)

    def test_settings_v3_and_feed_use_extended_transport_timeout_and_specific_timeout_detail(self) -> None:
        from src.transport_pipeline import TikTokTransportAdapter, format_transport_error_detail

        seen_timeouts: list[tuple[str, float]] = []

        class _CaptureTransport(TikTokTransportAdapter):
            def send(
                self,
                method: str,
                url: str,
                headers: dict[str, str],
                body: bytes | None = None,
                timeout: float = 15.0,
            ) -> ApiResponse:
                seen_timeouts.append((url, timeout))
                return ApiResponse(status_code=200, url=url, headers={}, body=b"{}", json_data={})

        tr = _CaptureTransport()
        tr.execute_prepared({"method": "GET", "url": "https://api.tiktokv.com/service/settings/v3/?aid=1233", "headers": {}}, timeout=15.0)
        tr.execute_prepared({"method": "GET", "url": "https://api16-core-c-alisg.tiktokv.com/aweme/v1/feed/?count=6", "headers": {}}, timeout=15.0)
        tr.execute_prepared({"method": "GET", "url": "https://log.tiktokv.com/service/2/log_settings/?aid=1233", "headers": {}}, timeout=15.0)

        self.assertGreaterEqual(seen_timeouts[0][1], 35.0)
        self.assertGreaterEqual(seen_timeouts[1][1], 30.0)
        self.assertEqual(seen_timeouts[2][1], 15.0)

        code_ep, msg_ep = format_transport_error_detail(
            "HTTP request to https://api.tiktokv.com/service/settings/v3/?aid=1233 failed: TimeoutError: timed out",
            proxy_active=True,
        )
        self.assertEqual(code_ep, -408)
        self.assertIn("Máy chủ TikTok phản hồi gói cấu hình hoặc bảng tin quá chậm", msg_ep)

        code_generic, msg_generic = format_transport_error_detail(
            "curl: (28) Operation timed out after 15000 milliseconds",
            proxy_active=True,
        )
        self.assertEqual(code_generic, -408)
        self.assertIn("Proxy quá chậm hoặc đã chết", msg_generic)

    def test_bootstrap_initial_trust_retries_settings_v3_and_cli_register_preserves_device_id_on_bootstrap_failure(self) -> None:
        import argparse
        import contextlib
        import io
        import json
        from src.exceptions import TransportError
        from src.sdk import _dispatch_cli_args

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "shard_boot.sqlite"
            store = DeviceStore(db_path)
            prof = generate_realistic_device(region="MX", seed="mx_boot_01", now_ms=1_797_500_000_000)
            sdk = TikTokSDK(profile=prof, store=store, use_unidbg=False, fallback_python=True)
            sdk.client.device_id = "7723570448965174785"
            sdk.client.iid = "7723570782836115220"
            sdk.registration = DeviceRegistrationResult(
                device_id="7723570448965174785",
                install_id="7723570782836115220",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="alisg",
                store_country="mx",
                new_user=True,
            )
            store.save(prof, sdk.registration)

            attempts = {"settings_v3": 0}

            def _flaky_catalog(name: str, **kwargs: object) -> ApiResponse:
                if name == "settings_v3":
                    attempts["settings_v3"] += 1
                    raise TransportError("HTTP request to https://api.tiktokv.com/service/settings/v3/ failed: timed out")
                return ApiResponse(status_code=200, url=f"https://api.tiktokv.com/{name}", headers={}, body=b"{}", json_data={"status_code": 0})

            with (
                patch.object(sdk, "discover_tnc_domains", return_value={"status_code": 200}),
                patch.object(sdk, "call_catalog", side_effect=_flaky_catalog),
                patch.object(sdk, "log_settings", return_value=ApiResponse(200, "https://log.tiktokv.com/service/2/log_settings/", {}, b"{}", {"status_code": 0})),
                patch.object(sdk, "compliance_settings", return_value=ApiResponse(200, "https://api.tiktokv.com/cmpl/", {}, b"{}", {"status_code": 0})),
                patch.object(sdk, "send_device_sdk_stats", return_value=ApiResponse(200, "https://api.tiktokv.com/stats/", {}, b"{}", {"status_code": 0})),
                patch.object(sdk, "send_browsing_precondition", return_value=ApiResponse(200, "https://log.tiktokv.com/service/2/app_log/", {}, b"{}", {"status_code": 0})),
            ):
                summary = sdk.bootstrap_initial_trust()

            self.assertEqual(attempts["settings_v3"], 2)
            self.assertEqual(summary.get("warmup_stage"), 2)
            self.assertIn("settings_v3", summary.get("degraded_steps", []))

            auth_attempts = {"settings_v3": 0}

            def _auth407_catalog(name: str, **kwargs: object) -> ApiResponse:
                if name == "settings_v3":
                    auth_attempts["settings_v3"] += 1
                    raise TransportError("HTTP 407 Proxy Authentication Required")
                return ApiResponse(status_code=200, url=f"https://api.tiktokv.com/{name}", headers={}, body=b"{}", json_data={"status_code": 0})

            with (
                patch.object(sdk, "discover_tnc_domains", return_value={"status_code": 200}),
                patch.object(sdk, "call_catalog", side_effect=_auth407_catalog),
                patch.object(sdk, "log_settings", return_value=ApiResponse(200, "https://log.tiktokv.com/service/2/log_settings/", {}, b"{}", {"status_code": 0})),
                patch.object(sdk, "compliance_settings", return_value=ApiResponse(200, "https://api.tiktokv.com/cmpl/", {}, b"{}", {"status_code": 0})),
                patch.object(sdk, "send_device_sdk_stats", return_value=ApiResponse(200, "https://api.tiktokv.com/stats/", {}, b"{}", {"status_code": 0})),
                patch.object(sdk, "send_browsing_precondition", return_value=ApiResponse(200, "https://log.tiktokv.com/service/2/app_log/", {}, b"{}", {"status_code": 0})),
            ):
                _ = sdk.bootstrap_initial_trust()
            self.assertEqual(auth_attempts["settings_v3"], 1)

            db_cli = Path(tmp) / "shard_cli_reg.sqlite"

            def _fake_reg_save(
                self_sdk: TikTokSDK,
                *,
                activate: bool = True,
                encrypt_body: bool = True,
                persist: bool = True,
                bootstrap_trust: bool = False,
            ) -> DeviceRegistrationResult:
                res = DeviceRegistrationResult(
                    device_id="7499111222333444555",
                    install_id="7499111222333444556",
                    cdid=self_sdk.profile.cdid,
                    openudid=self_sdk.profile.openudid,
                    store_idc="alisg",
                    store_country="mx",
                    new_user=True,
                )
                self_sdk.registration = res
                self_sdk.client.device_id = res.device_id
                self_sdk.client.iid = res.install_id
                if persist and self_sdk.store is not None:
                    self_sdk.store.save(self_sdk.profile, res)
                if bootstrap_trust:
                    self_sdk.bootstrap_initial_trust()
                return res

            args = argparse.Namespace(
                cmd="register",
                fresh=True,
                encrypt=True,
                bootstrap=True,
                region="MX",
                db=str(db_cli),
                device_id=None,
                seed="mx_cli_seed_01",
                proxy_file=None,
                require_proxy=False,
                preset_index=None,
                model=None,
            )
            buf = io.StringIO()
            with (
                patch.object(TikTokSDK, "register", _fake_reg_save),
                patch.object(TikTokSDK, "bootstrap_initial_trust", side_effect=TransportError("log_settings timed out")),
                contextlib.redirect_stdout(buf),
            ):
                rc = _dispatch_cli_args(args)

            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["device_id"], "7499111222333444555")
            self.assertFalse(payload["bootstrap_ok"])
            self.assertTrue(bool(payload.get("bootstrap_error")))

    def test_proxy_manager_bind_updates_stale_proxy_pool_region_when_device_geo_backfilled(self) -> None:
        from dataclasses import replace
        from src.device_register import DeviceRegistrationResult

        raw_proxy = "http://u1:p1@185.48.55.15:6491"
        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "shard_00.sqlite")
            prof_us = generate_realistic_device(region="US", seed="mx_backfill_01")
            sdk = TikTokSDK(profile=prof_us, store=store, use_unidbg=False, fallback_python=True)
            assert sdk.proxy_manager is not None
            reg = DeviceRegistrationResult(
                device_id="7723085490240931342",
                install_id="7723085656352425741",
                cdid=prof_us.cdid,
                openudid=prof_us.openudid,
            )
            store.save(prof_us, reg, proxy=raw_proxy)
            sdk.proxy_manager.bind("7723085490240931342", raw_proxy, expected_region="US", probe_live=False)

            prof_mx = replace(prof_us, region="MX")
            store.save(prof_mx, reg, proxy=raw_proxy)
            rec = sdk.proxy_manager.bind(
                "7723085490240931342",
                raw_proxy,
                expected_region="MX",
                allow_shared=True,
                probe_live=False,
            )
            self.assertEqual(rec.region, "MX")

    def test_generate_realistic_device_populates_default_app_version(self) -> None:
        from src.apk_spec import get_apk_version_spec

        prof = generate_realistic_device(region="MX", seed="mx_app_ver_01", now_ms=1_797_500_000_000)
        self.assertEqual(prof.app_version, get_apk_version_spec(None).app_version)

    def test_bootstrap_initial_trust_warns_and_marks_degraded_on_sdi_and_cmpl_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "shard_warn.sqlite"
            store = DeviceStore(db_path)
            prof = generate_realistic_device(region="MX", seed="mx_warn_01", now_ms=1_797_500_000_000)
            sdk = TikTokSDK(profile=prof, store=store, use_unidbg=True, fallback_python=True)
            sdk.client.device_id = "7723570448965174901"
            sdk.client.iid = "7723570782836115902"
            sdk.registration = DeviceRegistrationResult(
                device_id="7723570448965174901",
                install_id="7723570782836115902",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="alisg",
                store_country="mx",
                new_user=True,
            )
            store.save(prof, sdk.registration)
            ok_resp = ApiResponse(200, "https://api16-normal-c-alisg.tiktokv.com/ok", {}, b"{}", {"status_code": 0})
            cmpl_404 = ApiResponse(404, "https://api16-core-c-alisg.tiktokv.com/tiktok/v1/ultimate/cmpl/settings/", {}, b"404", None)
            with (
                patch.object(sdk, "discover_tnc_domains", return_value={"status_code": 200}),
                patch.object(sdk, "fetch_sec_device_token", side_effect=RuntimeError("http://u1:sProxyPass@198.51.100.9:8080 boom")),
                patch.object(sdk, "call_catalog", return_value=ok_resp),
                patch.object(sdk, "log_settings", return_value=ok_resp),
                patch.object(sdk, "compliance_settings", return_value=cmpl_404),
                patch.object(sdk, "send_device_sdk_stats", return_value=ok_resp),
                patch.object(sdk, "send_browsing_precondition", return_value=ok_resp),
                self.assertLogs("src.sdk", level="WARNING") as cm,
            ):
                summary = sdk.bootstrap_initial_trust()
            self.assertFalse(summary["steps"]["sdi_get_token"])
            self.assertEqual(summary["steps"]["cmpl_settings"], 404)
            self.assertIn("sdi_get_token", summary.get("degraded_steps", []))
            self.assertIn("cmpl_settings", summary.get("degraded_steps", []))
            joined = "\n".join(cm.output)
            self.assertNotIn("sProxyPass", joined)
            self.assertIn("cmpl_settings", joined)

            with (
                patch.object(sdk, "discover_tnc_domains", return_value={"status_code": 200}),
                patch.object(sdk, "fetch_sec_device_token", return_value=""),
                patch.object(sdk, "call_catalog", return_value=ok_resp),
                patch.object(sdk, "log_settings", return_value=ok_resp),
                patch.object(sdk, "compliance_settings", return_value=ok_resp),
                patch.object(sdk, "send_device_sdk_stats", return_value=ok_resp),
                patch.object(sdk, "send_browsing_precondition", return_value=ok_resp),
                self.assertLogs("src.sdk", level="WARNING") as cm_empty,
            ):
                summary_empty = sdk.bootstrap_initial_trust()
            self.assertIn("sdi_get_token", summary_empty.get("degraded_steps", []))
            self.assertTrue(any("sdi_get_token" in line or "sec_device_token" in line for line in cm_empty.output))


if __name__ == "__main__":
    unittest.main()
