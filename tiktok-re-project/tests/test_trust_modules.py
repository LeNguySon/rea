"""Unit test suite for the TikTok Device Trust System (Modules 1 through 7).

Tests:
1. DeviceStore trust scoring, audit events, risk flags, and idempotent schema migration.
2. DeviceCoherenceValidator across regions, emulator markers, DPI buckets, and OS API mappings.
3. SensorProfile realistic non-zero telemetry & Southern/Northern hemisphere magnetometer polarity.
4. WarmupOrchestrator stage gates (WarmupRequired) and progression rules.
5. ProxyBinding 1-Device-1-Proxy-1-Region enforcement and rotation trust penalty.
6. RiskMonitor HTTP & JSON body risk signal detection (risk=1, risk=2, captcha, shadowban).
7. TikTokSDK integrated trust_status() and coherence check.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
import uuid

from src import (
    AOSP_GZIP_HEADER,
    AUTHENTIC_OEM_SPECS,
    FRONTIER_FRAME_MAGIC,
    FrontierBinaryFrame,
    TIKTOK_API_CATALOG,
    compute_x_ss_stub,
    AlpnProtocol,
    AndroidDumpsImporter,
    ApiResponse,
    AppLogPreconditionBuilder,
    BionicRadioStateMachine,
    BreakerState,
    CircuitBreaker,
    DeviceCoherenceValidator,
    DeviceRegistrationResult,
    DeviceSessionLifecycleManager,
    DeviceStore,
    DeviceStoreError,
    DnsResolutionEntry,
    Endpoints,
    HardwareAuditEngine,
    HttpDnsCache,
    ImuMotionFrame,
    MEMS_IMU_CHIP_SPECS,
    MOBILE_CARRIERS_BY_REGION,
    MobileCarrierProxySynchronizer,
    NetworkPacketAuditEngine,
    ProxyBinding,
    ProxyNetworkProfile,
    RadioState,
    ResilientExecutionRunner,
    RetryPolicy,
    RiskMonitor,
    SensorAuditEngine,
    SensorProfile,
    TTCompressType,
    TTNetInterceptorPipeline,
    TTRequestCompressManager,
    TemporalAnchor,
    TicketGuardCoordinator,
    TikTokErrorCategory,
    TikTokErrorTaxonomist,
    TikTokHttpDnsResolver,
    TikTokPasswordEncryptor,
    TikTokPersistentCookieJar,
    TikTokQuicCronetEngine,
    TikTokSDK,
    TikTokSDKDoctor,
    WMM2025_REGIONAL_FIELDS,
    WafCircuitBreaker,
    WarmupOrchestrator,
    WarmupRequired,
    ZSTD_FRAME_MAGIC,
    align_profile_with_proxy,
    aosp_gzip_compress,
    aosp_gzip_decompress,
    build_10group_collector_payload,
    build_argus_telemetry_frame,
    calculate_ttreq_token,
    compute_allan_deviation,
    compute_hardware_dna_hash,
    compute_rotation_quaternion,
    compute_sim_dna_hash,
    decode_dd6_tt_info_query,
    encode_dd6_tt_info_url,
    extract_region_from_proxy_url,
    format_cronet_network_headers,
    format_mobile_for_bytecode,
    generate_luhn_iccid,
    generate_luhn_imei,
    generate_oem_hardware_serial,
    generate_oem_mac_address,
    generate_realistic_device,
    generate_tiktok_trace_id,
    get_api_spec,
    is_aosp_gzip_header,
    list_api_catalog,
    normalize_proxy_url_for_remote_dns,
    resolve_regional_host,
    serialize_canonical_headers,
    synthesize_handheld_gravity_vector,
    upgrade_legacy_profile_dna,
    validate_proxy_url,
    verify_luhn,
    xor5_hex_decode,
    xor5_hex_encode,
)


class DeviceTrustSystemTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "trust_vault.sqlite"
        self.store = DeviceStore(self.db_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _save_dummy_device(self, did: str = "7712000000000000101", region: str = "VN") -> str:
        profile = generate_realistic_device(region=region, template_index=2)
        res = DeviceRegistrationResult(
            device_id=did,
            install_id="7712000000000000102",
            cdid=profile.cdid,
            openudid=profile.openudid,
            new_user=True,
            server_time=1795610000,
        )
        self.store.save(profile, res)
        return did

    def test_coherence_validator_accepts_realistic_profiles_and_catches_mismatches(self) -> None:
        validator = DeviceCoherenceValidator()
        for region in ("US", "VN", "GB", "BR", "MX"):
            profile = generate_realistic_device(region=region)
            violations = validator.validate(profile)
            self.assertEqual(violations, [], f"Unexpected violations for {region}: {violations}")

        bad_profile = replace(
            generate_realistic_device(region="VN"),
            language="en",
            tz_name="America/New_York",
            openudid="9774d56d682e549c",
            os_api=34,
            os_version="12",
        )
        violations = validator.validate(bad_profile)
        rules = {v.rule for v in violations}
        self.assertIn("region_language", rules)
        self.assertIn("region_timezone", rules)
        self.assertIn("emulator_android_id", rules)
        self.assertIn("os_api_version", rules)
        with self.assertRaises(ValueError):
            validator.validate_strict(bad_profile)

    def test_sensor_profile_non_zero_jitter_and_hemisphere_polarity(self) -> None:
        vn_sensor = SensorProfile.for_region("VN")
        vn_sensor.assert_no_exact_zeros()
        d_vn = vn_sensor.to_dict()
        self.assertGreaterEqual(int(d_vn["battery_level"]), 23)
        self.assertLessEqual(int(d_vn["battery_level"]), 87)
        self.assertLess(float(d_vn["mag_z"]), 0.0)
        self.assertGreaterEqual(float(d_vn["barometric_pressure_hpa"]), 990.0)
        self.assertAlmostEqual(float(d_vn["quaternion_norm"]), 1.0, places=3)

        br_sensor = SensorProfile.for_region("BR")
        br_sensor.assert_no_exact_zeros()
        self.assertGreater(br_sensor.mag_z, 0.0)

        # Verify 100/100 Open-Source SensorAuditEngine across Northern & Southern hemisphere regions
        for reg in ("VN", "US", "BR", "GB", "JP", "ID", "AU"):
            sp = SensorProfile.for_region(reg)
            report = SensorAuditEngine.audit_sensor_profile(sp, region=reg)
            self.assertEqual(
                report.score,
                100,
                f"SensorAuditEngine failed for {reg}: {[c for c in report.checks if not c.passed]}",
            )
            self.assertTrue(report.is_certified)

        # Verify Biomechanical Touch Recoil & Allan Deviation on 50Hz IMU stream
        before_ax = vn_sensor.accel_x
        vn_sensor.apply_touch_recoil(pressure=0.75, contact_size=1.1, delta_ms=10.0)
        self.assertNotEqual(vn_sensor.accel_x, before_ax)
        self.assertEqual(SensorAuditEngine.audit_sensor_profile(vn_sensor, region="VN").score, 100)

    def test_device_store_trust_events_and_warmup_gates(self) -> None:
        did = self._save_dummy_device()
        risk = RiskMonitor(self.store)
        sdk = TikTokSDK(store=self.store, use_unidbg=False)
        warmup = WarmupOrchestrator(sdk, self.store, risk)

        # Fresh device at stage 0 cannot execute stage-2 'follow' or stage-3 'post'
        with self.assertRaises(WarmupRequired) as ctx:
            warmup.check_action(did, "follow")
        self.assertEqual(ctx.exception.required_stage, 2)

        score = risk.record_positive(did, "registered")
        self.assertEqual(score, 5)
        score = risk.record_positive(did, "log_settings_ok")
        self.assertEqual(score, 15)
        score = risk.record_positive(did, "first_feed")
        self.assertEqual(score, 30)

        self.store.update_trust(
            did,
            delta=45,
            event="manual_warmup",
            warmup_stage=2,
            session_key="sess_abc",
            ssid="ssid_xyz",
        )
        # Stage 2 allows 'follow', still blocks stage-3 'post'
        warmup.check_action(did, "follow")
        with self.assertRaises(WarmupRequired):
            warmup.check_action(did, "post")

        persisted = self.store.get(did)
        self.assertIsNotNone(persisted)
        assert persisted is not None
        self.assertEqual(persisted.trust_score, 75)
        self.assertEqual(persisted.warmup_stage, 2)
        self.assertEqual(persisted.session_key, "sess_abc")
        self.assertGreater(persisted.first_feed_at, 0.0)

        events = self.store.get_events(did)
        self.assertGreaterEqual(len(events), 4)

    def test_risk_monitor_detects_ban_signals_and_shadowban(self) -> None:
        did = self._save_dummy_device()
        self.store.update_trust(did, delta=100, event="seed")
        risk = RiskMonitor(self.store)

        # 3 consecutive empty feeds trigger shadowban
        empty_resp = ApiResponse(
            status_code=200,
            url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v2/feed/",
            headers={},
            body=b"{}",
            json_data={"status_code": 0, "aweme_list": []},
        )
        for _ in range(3):
            risk.check_response(empty_resp, did, endpoint="/aweme/v2/feed/")
        self.assertTrue(risk.is_shadowbanned(did))

        # Server risk=2 marks hard ban
        ban_resp = ApiResponse(
            status_code=200,
            url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/commit/follow/user/",
            headers={},
            body=b"{}",
            json_data={"status_code": 0, "risk": 2},
        )
        risk.check_response(ban_resp, did, endpoint="/aweme/v1/commit/follow/user/")
        self.assertTrue(risk.is_banned(did))
        self.assertEqual(self.store.get_trust_score(did), 0)

    def test_risk_monitor_ignores_optional_dsign_403_probe(self) -> None:
        did = self._save_dummy_device("7712000000000000200", region="DE")
        self.store.update_trust(did, delta=95, event="seed")
        risk = RiskMonitor(self.store)

        dsign_403 = ApiResponse(
            status_code=403,
            url="https://log22-normal-alisg.tiktokv.com/service/2/dsign/",
            headers={},
            body=b"",
            json_data=None,
        )
        signals = risk.check_response(dsign_403, did, endpoint="/service/2/dsign/")
        self.assertEqual(signals, [])
        self.assertEqual(self.store.get_trust_score(did), 95)

        feed_403 = ApiResponse(
            status_code=403,
            url="https://api16-normal-c-useast2a.tiktokv.com/aweme/v1/feed/",
            headers={},
            body=b"",
            json_data=None,
        )
        feed_signals = risk.check_response(feed_403, did, endpoint="/aweme/v1/feed/")
        self.assertTrue(any(s.risk_flag == "http_403" for s in feed_signals))
        self.assertEqual(self.store.get_trust_score(did), 45)

    def test_proxy_binding_one_device_one_proxy_and_rotation_penalty(self) -> None:
        did1 = self._save_dummy_device("7712000000000000201", region="VN")
        did2 = self._save_dummy_device("7712000000000000202", region="VN")
        self.store.update_trust(did1, delta=50, event="seed")

        pm = ProxyBinding(self.store)
        self.assertEqual(validate_proxy_url("socks5://103.1.2.3:1080"), "socks5://103.1.2.3:1080")
        self.assertEqual(
            validate_proxy_url("198.51.100.10:6305:demo_user:demo_pass"),
            "http://demo_user:demo_pass@198.51.100.10:6305",
        )
        with self.assertRaises(ValueError):
            validate_proxy_url("ftp://1.2.3.4:21")

        rec = pm.bind(did1, "http://103.10.20.30:8080")
        self.assertEqual(rec.bound_device_id, did1)
        self.assertEqual(pm.get_proxy(did1), "http://103.10.20.30:8080")

        # Second device cannot hijack the same proxy (1-Device-1-Proxy rule)
        with self.assertRaises(ValueError):
            pm.bind(did2, "http://103.10.20.30:8080")

        # Region mismatch rejected
        pm.register_proxy("http://45.1.1.1:8080", region="US")
        with self.assertRaises(ValueError):
            pm.bind(did1, "http://45.1.1.1:8080")

        # Rotating proxy penalises trust score by -15
        pm.rotate_proxy(did1, "http://103.10.20.31:8080")
        self.assertEqual(pm.get_proxy(did1), "http://103.10.20.31:8080")
        self.assertEqual(self.store.get_trust_score(did1), 35)
        # Old proxy is now released and available for did2
        rec2 = pm.bind(did2, "http://103.10.20.30:8080")
        self.assertEqual(rec2.bound_device_id, did2)

    def test_sdk_trust_status_snapshot(self) -> None:
        did = self._save_dummy_device("7712000000000000301", region="VN")
        self.store.update_trust(did, delta=25, event="init", warmup_stage=1)
        sdk = TikTokSDK.from_store(region="VN", db_path=self.db_path, device_id=did)
        status = sdk.trust_status()
        self.assertEqual(status["device_id"], did)
        self.assertEqual(status["trust_score"], 25)
        self.assertEqual(status["warmup_stage"], 1)
        self.assertEqual(status["coherence_violations"], [])
        self.assertIn("accel_z", status["sensor_snapshot"])

    def test_androiky_api_catalog_coverage_and_lookup(self) -> None:
        all_specs = list_api_catalog()
        self.assertGreaterEqual(len(all_specs), 180)
        bc_specs = list_api_catalog(bytecode_only=True)
        self.assertGreaterEqual(len(bc_specs), 140)

        categories = {s.category for s in all_specs}
        for expected_cat in (
            "device", "passport", "feed", "search", "interaction",
            "upload", "messaging", "music", "notification", "live", "shop", "creator",
        ):
            self.assertIn(expected_cat, categories)

        # Lookup by name, alias, and path + verify DEX bytecode provenance
        like_spec = get_api_spec("like")
        self.assertEqual(like_spec.path, Endpoints.COMMIT_ITEM_DIGG)
        self.assertTrue(like_spec.bytecode_verified)
        self.assertIn("classes15.dex", like_spec.dex_sources)

        self.assertEqual(get_api_spec("follow").path, Endpoints.COMMIT_FOLLOW_USER)
        self.assertEqual(get_api_spec(Endpoints.PASSPORT_TOKEN_BEAT_V2).name, "passport_token_beat_v2")
        self.assertEqual(get_api_spec("settings_v3").path, Endpoints.SERVICE_SETTINGS_V3)
        self.assertTrue(get_api_spec("dex_shop_cart_add_item").bytecode_verified)
        self.assertTrue(get_api_spec("passport_totp_register_v2").bytecode_verified)
        self.assertTrue(get_api_spec("passport_fido2_begin_login").bytecode_verified)
        self.assertEqual(get_api_spec("creator_m10n_reward_analytics").category, "creator")

    def test_androiky_passport_crypto_ticket_guard_and_headers(self) -> None:
        # XOR-5 round-trip
        enc = xor5_hex_encode("user@example.com")
        self.assertNotEqual(enc, "user@example.com".encode().hex())
        self.assertEqual(xor5_hex_decode(enc), "user@example.com")
        self.assertEqual(format_mobile_for_bytecode("0912345678", "84"), "+84 912345678")

        # 1024-bit RSA PKCS#1 v1.5 password encryption
        rsa_cipher = TikTokPasswordEncryptor().encrypt("SecretPass123!")
        import base64
        self.assertEqual(len(base64.b64decode(rsa_cipher)), 128)

        # TicketGuard v3 & DeviceGuard ECDSA P-256 headers
        tg = TicketGuardCoordinator()
        tg_hdrs = tg.build_ticket_guard_v3_headers("sess_123", "/aweme/v1/commit/item/digg/", timestamp_sec=1795610000)
        self.assertEqual(tg_hdrs["tt-ticket-guard-version"], "3")
        self.assertTrue(tg_hdrs["tt-ticket-guard-public-key"])
        self.assertTrue(tg_hdrs["tt-ticket-guard-client-data"])

        dg_hdrs = tg.build_device_guard_headers("tok_abc", "/service/2/dsign/", timestamp_sec=1795610000)
        self.assertEqual(dg_hdrs["tt-device-guard-iteration-version"], "1")
        self.assertNotIn("tt-device-guard-version", dg_hdrs)
        self.assertTrue(dg_hdrs["tt-device-guard-client-data"])
        dg_hdrs_v0 = tg.build_device_guard_headers("tok_abc", "/service/2/dsign/", timestamp_sec=1795610000, iteration_version="0")
        self.assertEqual(dg_hdrs_v0["tt-device-guard-version"], "1")

        # Cronet header ordering, ttreq token & W3C trace ID
        ttreq = calculate_ttreq_token(1, 1795610000123, "https://api16-normal-c-alisg.tiktokv.com/aweme/v2/feed/")
        self.assertEqual(len(base64.b64decode(ttreq)), 16)
        trace_id = generate_tiktok_trace_id("7712105018745095681", 1233)
        self.assertTrue(trace_id.startswith("00-") and trace_id.endswith("-01"))

        ordered = serialize_canonical_headers({
            "X-Ladon": "l",
            "X-Khronos": "k",
            "X-Gorgon": "g",
            "X-Argus": "a",
            "X-Tython": "t",
            "Accept-Encoding": "gzip",
            "User-Agent": "ua",
            "X-Tt-Trace-Id": "tid",
            "X-SS-DP": "1233",
            "X-SS-STUB": "stub",
            "Content-Type": "application/x-www-form-urlencoded",
            "sdk-version": "2",
            "x-tt-pba-enable": "1",
            "Cookie": "c=1",
        })
        keys = list(ordered.keys())
        expected_seq = [
            "cookie",
            "x-tt-pba-enable",
            "sdk-version",
            "content-type",
            "x-ss-stub",
            "x-ss-dp",
            "x-tt-trace-id",
            "user-agent",
            "accept-encoding",
            "x-argus",
            "x-gorgon",
            "x-khronos",
            "x-ladon",
            "x-tython",
        ]
        self.assertEqual(keys, expected_seq)

    def test_sdk_prepare_catalog_request_and_diagnostics(self) -> None:
        did = self._save_dummy_device("7712000000000000401", region="VN")
        sdk = TikTokSDK.from_store(region="VN", db_path=self.db_path, device_id=did)
        req = sdk.prepare_catalog_request(
            "like_video",
            payload={"aweme_id": "7399999999999999999"},
            bdturing_verify_ticket="turing_tkt_001",
            ts=1795610000,
        )
        self.assertIn("api16-normal-c-alisg.tiktokv.com/aweme/v1/commit/item/digg/", req["url"])
        self.assertEqual(req["headers"]["tt-ticket-guard-version"], "3")
        self.assertEqual(req["headers"]["x-vc-bdturing-verify-ticket"], "turing_tkt_001")
        self.assertIn("ttreq=", req["headers"]["cookie"])
        self.assertIn("x-tt-trace-id", req["headers"])

        # AppLog browsing precondition chain
        chain = sdk.applog_precondition.build_browsing_chain(
            aweme_id="7399999999999999999",
            sensor_snapshot=sdk.sensor.to_dict(),
        )
        self.assertEqual([e["event"] for e in chain], ["launch", "feed_show", "video_play", "play_time", "slide_slip"])

        # Error taxonomist classification
        challenge_resp = ApiResponse(
            status_code=200,
            url=req["url"],
            headers={"x-tt-logid": "202611250001"},
            body=b"{}",
            json_data={"status_code": 1105, "verify_center": {"verify_id": "vid_999"}},
        )
        diag = sdk.diagnose_response(challenge_resp, method="POST")
        self.assertEqual(diag.category, TikTokErrorCategory.CHALLENGE_REQUIRED)
        self.assertIn("vid_999", diag.verify_url or "")
        self.assertIn("curl -X POST", diag.curl_command)

    def test_10group_hardware_dna_luhn_gravity_and_argus_protobuf(self) -> None:
        self.assertGreaterEqual(len(AUTHENTIC_OEM_SPECS), 5)
        for idx in range(len(AUTHENTIC_OEM_SPECS)):
            profile = generate_realistic_device(region="VN", template_index=idx)
            self.assertEqual(len(profile.imei), 15)
            self.assertTrue(verify_luhn(profile.imei), f"Invalid IMEI Luhn: {profile.imei}")
            self.assertEqual(len(profile.sim_serial_iccid), 20)
            self.assertTrue(verify_luhn(profile.sim_serial_iccid), f"Invalid ICCID Luhn: {profile.sim_serial_iccid}")
            self.assertEqual(len(profile.mac_address.split(":")), 6)
            self.assertTrue(profile.build_fingerprint.endswith(":user/release-keys"))
            self.assertGreater(profile.ram_total_kb, 4_000_000)

            matrix = build_10group_collector_payload(profile)
            expected_groups = {
                "BUILD", "CPU_PROC", "STORAGE", "DISPLAY_GPU", "SENSOR_MOTION",
                "IDENTITY_TEE", "SIM_CARRIER", "NETWORK_MAC", "APPS_AUDIO", "BATTERY",
            }
            self.assertEqual(set(matrix.keys()), expected_groups)
            self.assertEqual(matrix["BUILD"]["ro.debuggable"], 0)
            self.assertEqual(matrix["BUILD"]["ro.secure"], 1)
            self.assertEqual(matrix["SIM_CARRIER"]["sim_state"], 5)
            self.assertFalse(matrix["APPS_AUDIO"]["root_detected"])

            frame = build_argus_telemetry_frame(profile)
            self.assertAlmostEqual(frame.gravity_norm, 9.80665, delta=0.05)
            # Natural hand tilt: pitch causes Y acceleration > 2.0 m/s² (never flat 0.0)
            self.assertGreater(abs(frame.accel_xyz[1]), 2.0)
            pb = frame.to_protobuf_bytes()
            self.assertGreater(len(pb), 120)
            self.assertIn(profile.device_model.encode("utf-8"), pb)

        # Validator catches corrupted IMEI / ICCID / test-keys build_fingerprint
        validator = DeviceCoherenceValidator()
        bad_hw = replace(
            generate_realistic_device(region="US"),
            imei="354729110000000",  # wrong check digit
            build_fingerprint="google/panther/panther:13/TQ3A/123:eng/test-keys",
        )
        rules = {v.rule for v in validator.validate(bad_hw)}
        self.assertIn("imei_luhn", rules)
        self.assertIn("build_fingerprint_keys", rules)

        # Verify AndroidDumps build.prop parser & 10-group enrichment
        sample_android_dump_prop = """
        # begin build properties from github.com/AndroidDumps
        ro.product.brand=oneplus
        ro.product.manufacturer=OnePlus
        ro.product.model=CPH2581
        ro.product.name=CPH2581EEA
        ro.product.device=OP5929L1
        ro.board.platform=pineapple
        ro.build.version.release=14
        ro.build.version.sdk=34
        ro.build.id=UKQ1.230924.001
        ro.build.version.incremental=14.0.0.602(EX01)
        ro.build.version.security_patch=2024-04-05
        ro.build.fingerprint=OnePlus/CPH2581EEA/OP5929L1:14/UKQ1.230924.001/U.14ef517_1-1:user/release-keys
        ro.sf.lcd_density=480
        """
        imported_spec = AndroidDumpsImporter.from_build_prop_text(
            sample_android_dump_prop, register_globally=False
        )
        self.assertEqual(imported_spec.model, "CPH2581")
        self.assertEqual(imported_spec.soc_board, "pineapple")
        self.assertEqual(imported_spec.gl_renderer, "Adreno (TM) 750")
        self.assertEqual(imported_spec.os_api, 34)
        self.assertTrue(imported_spec.build_fingerprint.endswith(":user/release-keys"))

        # Verify PIF JSON (PlayIntegrityFix / Elcapitanoe/PIF-Config-Generator) & MagiskHidePropsConf prints.sh import
        pif_spec = AndroidDumpsImporter.from_pif_json(
            {
                "MANUFACTURER": "Google",
                "MODEL": "Pixel 8 Pro",
                "BRAND": "google",
                "PRODUCT": "husky",
                "DEVICE": "husky",
                "FINGERPRINT": "google/husky/husky:14/UD1A.231105.004/11010374:user/release-keys",
                "SECURITY_PATCH": "2023-11-05",
            },
            register_globally=False,
        )
        self.assertEqual(pif_spec.model, "Pixel 8 Pro")
        self.assertEqual(pif_spec.soc_board, "zuma")
        self.assertEqual(pif_spec.gl_renderer, "Mali-G715")

        prints_specs = AndroidDumpsImporter.from_magisk_prints_line(
            "Google Pixel 7 (13):Google:Pixel 7=google/panther/panther:13/TD1A.220804.031/9071314:user/release-keys__2022-10-05",
            register_globally=False,
        )
        self.assertEqual(len(prints_specs), 1)
        self.assertEqual(prints_specs[0].device, "panther")
        self.assertEqual(prints_specs[0].security_patch, "2022-10-05")

        # Verify 12-Check Open-Source HardwareAuditEngine across all 12 OEM templates (must score 100/100 A+)
        self.assertGreaterEqual(len(AUTHENTIC_OEM_SPECS), 12)
        for idx in range(len(AUTHENTIC_OEM_SPECS)):
            p = generate_realistic_device(region="VN", template_index=idx)
            report = HardwareAuditEngine.audit_profile(p)
            self.assertEqual(
                report.score,
                100,
                f"OEM template #{idx} ({p.device_model}) failed audit: {[c for c in report.checks if not c.passed]}",
            )
            self.assertTrue(report.is_certified)
            self.assertEqual(report.grade, "A+ (DEVICE_INTEGRITY_CERTIFIED)")
            self.assertEqual(report.passed_checks, 12)

        # Verify HardwareAuditEngine catches spoofed/mismatched SoC <-> GPU, flat-table gravity, and bad IMEI
        spoofed = replace(
            generate_realistic_device(region="US", template_index=1),  # SM-S928B (pineapple / Adreno 750)
            gl_renderer="Mali-G710",  # Mismatched ARM GPU on Qualcomm pineapple board!
            imei="350468880000001",   # Invalid Luhn check digit (valid check digit for 35046888000000 is 0)
            openudid="9774d56d682e549c",  # Emulator constant
        )
        bad_report = HardwareAuditEngine.audit_profile(
            spoofed,
            sensor_dict={"accel_x": 0.0, "accel_y": 0.0, "accel_z": 9.81},
        )
        self.assertFalse(bad_report.is_certified)
        failed_ids = {c.check_id for c in bad_report.checks if not c.passed}
        self.assertIn("SOC_GPU_VULKAN_CODEC_COHERENCE", failed_ids)
        self.assertIn("GSMA_TAC_LUHN_IMEI_VALIDITY", failed_ids)
        self.assertIn("ANTI_EMULATOR_SIGNATURE_SCAN", failed_ids)

    def test_ecdsa_key_pinning_security_key_harvesting_and_temporal_anchor(self) -> None:
        did = "7712000000000000501"
        profile = generate_realistic_device(region="VN", template_index=1)
        res = DeviceRegistrationResult(
            device_id=did,
            install_id="7712000000000000502",
            cdid=profile.cdid,
            openudid=profile.openudid,
            bd_did="bddid_999",
            ssid="ssid_init_001",
            device_token="dtok_initial_123",
            klink_egdi="egdi_456",
            store_idc="alisg",
            store_country="vn",
            new_user=True,
            server_time=1795610000,
        )
        self.store.save(profile, res)

        # Load SDK twice from DeviceStore: tt-ticket-guard-public-key MUST remain identical!
        sdk1 = TikTokSDK.from_store(region="VN", db_path=self.db_path, device_id=did)
        sdk2 = TikTokSDK.from_store(region="VN", db_path=self.db_path, device_id=did)
        pub1 = sdk1.ticket_guard.export_public_key_x962_b64()
        pub2 = sdk2.ticket_guard.export_public_key_x962_b64()
        self.assertEqual(pub1, pub2)

        # Simulate harvesting post-registration tokens from response headers & JSON
        fake_resp = ApiResponse(
            status_code=200,
            url="https://api16-normal-c-alisg.tiktokv.com/service/settings/v3/",
            headers={
                "X-Tt-Token": "01cc8899aabbccddeeff",
                "X-Tt-Store-Idc": "alisg",
                "X-Tt-Store-Region": "vn",
                "X-Tt-Cmpl-Token": "cmpl_tok_777",
            },
            body=b"{}",
            json_data={"status_code": 0, "device_token": "dtok_upgraded_888"},
        )
        harvested = sdk1._harvest_response_security_keys(fake_resp)
        self.assertEqual(harvested["x_tt_token"], "01cc8899aabbccddeeff")
        self.assertEqual(harvested["cmpl_token"], "cmpl_tok_777")
        self.assertEqual(harvested["device_token"], "dtok_upgraded_888")
        sdk1.cache_bdturing_ticket("bdturing_solved_999")

        # Reload from SQLite and verify all harvested keys are persisted & auto-injected into wire request
        sdk_reloaded = TikTokSDK.from_store(region="VN", db_path=self.db_path, device_id=did)
        snap = sdk_reloaded.collected_keys_snapshot()
        self.assertEqual(snap["x_tt_token"], "01cc8899aabbccddeeff")
        self.assertEqual(snap["cmpl_token"], "cmpl_tok_777")
        self.assertEqual(snap["device_token"], "dtok_upgraded_888")
        self.assertEqual(snap["bdturing_verify_ticket"], "bdturing_solved_999")
        self.assertEqual(snap["tt_ticket_guard_public_key"], pub1)

        req = sdk_reloaded.prepare_catalog_request("feed_v2")
        hdrs = req["headers"]
        # Anti-Akamai & Anti-BDTuring headers present
        self.assertEqual(hdrs["x-tt-token"], "01cc8899aabbccddeeff")
        self.assertEqual(hdrs["x-tt-cmpl-token"], "cmpl_tok_777")
        self.assertEqual(hdrs["x-vc-bdturing-verify-ticket"], "bdturing_solved_999")
        self.assertEqual(hdrs["tt-device-guard-iteration-version"], "1")
        self.assertNotIn("tt-device-guard-version", hdrs)
        self.assertEqual(hdrs["tt-ticket-guard-public-key"], pub1)
        self.assertNotIn("x-bd-client-key", hdrs)
        self.assertNotIn("x-bd-kmsv", hdrs)
        self.assertEqual(hdrs["x-tt-store-region"], "vn")
        self.assertIn("rtt=", hdrs["x-net-info"])
        self.assertEqual(uuid.UUID(hdrs["x-metasec-pns-event-id"]).version, 4)

        # Verify TemporalAnchor Δt = 0ms synchronization across URL _rticket, ts, x-ss-req-ticket, and X-Khronos
        anchor_ms = req["temporal_anchor_ms"]
        self.assertEqual(hdrs["x-ss-req-ticket"], str(anchor_ms))
        self.assertIn(f"_rticket={anchor_ms}", req["url"])
        self.assertIn(f"ts={anchor_ms // 1000}", req["url"])
        self.assertAlmostEqual(int(hdrs["x-khronos"]), anchor_ms // 1000, delta=1)
        self.assertEqual(req["execution_stages"], TTNetInterceptorPipeline.STAGE_NAMES)

    def test_cookie_jar_7stage_pipeline_resilience_failover_and_doctor_100(self) -> None:
        # 1. Remote DNS proxy normalization (socks5 -> socks5h)
        self.assertEqual(normalize_proxy_url_for_remote_dns("socks5://103.1.2.3:1080"), "socks5h://103.1.2.3:1080")
        self.assertEqual(normalize_proxy_url_for_remote_dns("http://103.1.2.3:8080"), "http://103.1.2.3:8080")

        # 2. RFC 6265 CookieJar Set-Cookie & x-ss-set-cookie parsing + monotonic ttreq chaining
        jar = TikTokPersistentCookieJar()
        extracted = jar.extract_from_headers(
            "https://api16-normal-c-alisg.tiktokv.com/service/2/device_register/",
            {
                "Set-Cookie": "store-idc=alisg; Domain=.tiktokv.com; Path=/; Max-Age=86400, store-country-code=vn; Domain=.tiktokv.com; Path=/",
                "x-ss-set-cookie": "passport_csrf_token=csrf_abc123; Domain=.tiktokv.com; Path=/",
            },
        )
        self.assertEqual(extracted, 3)
        self.assertEqual(jar.get("store-idc"), "alisg")
        self.assertEqual(jar.get("store-country-code"), "vn")
        self.assertEqual(jar.get("passport_csrf_token"), "csrf_abc123")

        c_hdr1 = jar.compile_cookie_header("https://api16-normal-c-alisg.tiktokv.com/aweme/v2/feed/", now_ms=1795610000123)
        self.assertEqual(jar.current_sequence_id, 1)
        self.assertIn("store-idc=alisg", c_hdr1)
        self.assertIn("ttreq=", c_hdr1)

        # 3. BionicRadioStateMachine RRC_IDLE -> RRC_CONNECTED & QUIC ALPN h3 -> h2 fallback
        radio = BionicRadioStateMachine(idle_timeout_sec=5.0)
        self.assertEqual(radio.current_state, RadioState.RRC_IDLE)
        d1 = radio.next_delay_sec()
        self.assertGreaterEqual(d1, 0.045)
        self.assertEqual(radio.current_state, RadioState.RRC_CONNECTED)
        d2 = radio.next_delay_sec()
        self.assertLessEqual(d2, 0.030)

        quic = TikTokQuicCronetEngine()
        self.assertEqual(quic.negotiate_alpn("api16-normal-c-alisg.tiktokv.com"), AlpnProtocol.HTTP3)
        self.assertEqual(quic.negotiate_alpn("api16-normal-c-alisg.tiktokv.com", proxy_url="http://1.2.3.4:8080"), AlpnProtocol.HTTP2)
        quic.record_fallback("api16-normal-c-alisg.tiktokv.com")
        self.assertEqual(quic.negotiate_alpn("api16-normal-c-alisg.tiktokv.com"), AlpnProtocol.HTTP2)

        # 4. HTTPDNS Cache TTL hit & eviction
        dns_cache = HttpDnsCache()
        import time
        dns_cache.put(DnsResolutionEntry("api16-normal-c-alisg.tiktokv.com", ("161.117.70.145",), ttl=60.0, resolved_at=time.time()))
        self.assertIsNotNone(dns_cache.get("api16-normal-c-alisg.tiktokv.com"))
        self.assertEqual(dns_cache.hit_count, 1)
        dns_cache.put(DnsResolutionEntry("expired.tiktokv.com", ("1.1.1.1",), ttl=1.0, resolved_at=time.time() - 10.0))
        self.assertIsNone(dns_cache.get("expired.tiktokv.com"))
        self.assertEqual(dns_cache.eviction_count, 1)

        # 5. 3-State CircuitBreaker & Multi-Cluster WAF Failover with URL re-signing
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout_sec=10.0)
        self.assertEqual(cb.state(100.0), BreakerState.CLOSED)
        cb.record_failure(100.0)
        cb.record_failure(101.0)
        self.assertEqual(cb.state(102.0), BreakerState.OPEN)
        self.assertFalse(cb.allow_request(102.0))
        self.assertEqual(cb.state(112.0), BreakerState.HALF_OPEN)
        self.assertTrue(cb.allow_request(112.0))
        cb.record_success()
        self.assertEqual(cb.state(113.0), BreakerState.CLOSED)

        runner = ResilientExecutionRunner(retry_policy=RetryPolicy(max_attempts=3, base_delay_sec=0.001), sleep_fn=lambda _: None)
        visited_hosts: list[str] = []

        def _fake_prepare(host: str) -> dict[str, object]:
            visited_hosts.append(host)
            return {"method": "GET", "url": f"{host}/aweme/v2/feed/", "headers": {}, "body": b""}

        def _fake_dispatch(req: dict[str, object]) -> ApiResponse:
            url = str(req["url"])
            if "alisg" in url:
                return ApiResponse(status_code=403, url=url, headers={"tt_block": "2022"}, body=b"Blocked")
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"status_code":0}', json_data={"status_code": 0})

        failover_resp = runner.execute_with_failover(
            primary_host="https://api16-normal-c-alisg.tiktokv.com",
            prepare_for_host_fn=_fake_prepare,
            dispatch_fn=_fake_dispatch,
        )
        self.assertEqual(failover_resp.status_code, 200)
        self.assertEqual(len(visited_hosts), 2)
        self.assertIn("alisg", visited_hosts[0])
        self.assertNotIn("alisg", visited_hosts[1])

        # 6. TikTokSDKDoctor 100/100 full production self-test
        did = self._save_dummy_device("7712000000000000601", region="VN")
        sdk = TikTokSDK.from_store(region="VN", db_path=self.db_path, device_id=did)
        doc = sdk.doctor()
        self.assertEqual(doc.total_score, 100, f"Doctor failed subsystems: {[s for s in doc.subsystems if not s.passed]}")
        self.assertEqual(doc.status, "HEALTHY (100/100)")

        # 7. Proxy Region Auto-Alignment & Cold-to-Warm Lifecycle Evolution
        self.assertEqual(extract_region_from_proxy_url("socks5://user-country-vn:pass@gate.io:1080"), "VN")
        self.assertEqual(extract_region_from_proxy_url("http://1.2.3.4:8080?region=sg"), "SG")
        self.assertEqual(extract_region_from_proxy_url("socks5h://br.residential.proxy.io:9000"), "BR")
        auto_prof = generate_realistic_device(region="US", proxy_url="socks5://u-country-vn:p@1.2.3.4:1080")
        self.assertEqual(auto_prof.region, "VN")
        self.assertEqual(auto_prof.language, "vi")
        self.assertTrue(auto_prof.sim_serial_iccid.startswith("8984"))

        lc = DeviceSessionLifecycleManager(initial_battery_pct=70.0)
        st1 = lc.advance_request()
        self.assertTrue(st1.is_cold_start)
        self.assertEqual(lc.lifecycle_headers()["tt-cold-start"], "1")
        st2 = lc.advance_request()
        self.assertFalse(st2.is_cold_start)
        self.assertEqual(lc.lifecycle_headers()["tt-cold-start"], "0")
        self.assertEqual(st2.battery_pct, 69.95)
        stats_payload = lc.build_stats_collect_payload(auto_prof, did, "7712000000000000602")
        self.assertEqual(stats_payload["is_cold_start"], 0)
        self.assertEqual(stats_payload["seq_id"], 2)

        # 8. Deterministic Seeded Profile Synthesis, Legacy DNA Upgrade & Hardware DNA Hash Immutability Guard
        seeded_a = generate_realistic_device(region="VN", seed="account_slot_001", now_ms=1_797_500_000_000)
        seeded_b = generate_realistic_device(region="VN", seed="account_slot_001", now_ms=1_797_500_000_000)
        self.assertEqual(seeded_a, seeded_b)
        self.assertEqual(seeded_a.hardware_dna_hash, seeded_b.hardware_dna_hash)
        self.assertEqual(len(seeded_a.hardware_dna_hash), 64)

        # Legacy profile with empty IMEI/MAC/ICCID is deterministically upgraded without random drift
        legacy_prof = replace(seeded_a, imei="", sim_serial_iccid="", mac_address="", hardware_serial="")
        up1 = upgrade_legacy_profile_dna(legacy_prof)
        up2 = upgrade_legacy_profile_dna(legacy_prof)
        self.assertEqual(up1, up2)
        self.assertTrue(verify_luhn(up1.imei))
        self.assertTrue(verify_luhn(up1.sim_serial_iccid))
        self.assertEqual(
            build_10group_collector_payload(legacy_prof)["IDENTITY_TEE"]["imei"],
            build_10group_collector_payload(legacy_prof)["IDENTITY_TEE"]["imei"],
        )

        # DeviceStore enforces strict hardware_dna_hash immutability across the device's lifetime
        did_imm = "7712000000000000701"
        res_imm = DeviceRegistrationResult(
            device_id=did_imm,
            install_id="7712000000000000702",
            cdid=seeded_a.cdid,
            openudid=seeded_a.openudid,
            new_user=True,
        )
        self.store.save(seeded_a, res_imm)
        persisted_imm = self.store.get(did_imm)
        assert persisted_imm is not None
        self.assertEqual(persisted_imm.hardware_dna_hash, seeded_a.hardware_dna_hash)

        # Reinstall (pm clear) rotates cdid + clientudid while preserving hardware_dna_hash!
        reinstalled_prof = self.store.prepare_reinstall(did_imm)
        self.assertNotEqual(reinstalled_prof.cdid, seeded_a.cdid)
        self.assertNotEqual(reinstalled_prof.clientudid, seeded_a.clientudid)
        self.assertEqual(reinstalled_prof.openudid, seeded_a.openudid)
        self.assertEqual(reinstalled_prof.hardware_dna_hash, seeded_a.hardware_dna_hash)
        self.store.save(reinstalled_prof, replace(res_imm, install_id="7712000000000000703"))

        # Attempting to mutate physical silicon fields (e.g. IMEI or openudid) on an existing device_id raises DeviceStoreError!
        mutated_silicon = replace(seeded_a, imei=generate_luhn_imei("35046888"))
        with self.assertRaises(DeviceStoreError):
            self.store.save(mutated_silicon, res_imm)

        # 9. Proxy <-> Mobile Carrier SIM & 4G/5G Radio Hardware Synchronization
        # 9a. Auto-detect Vietnamese Vinaphone 4G mobile proxy and align SIM + Radio across all layers
        vn_4g_proxy = "socks5://user-country-vn-carrier-vinaphone-4g:secret@mobile.proxy.vn:1080"
        aligned_4g, net_4g = align_profile_with_proxy(seeded_a, vn_4g_proxy)
        self.assertEqual(net_4g.region, "VN")
        self.assertEqual(net_4g.carrier, "Vinaphone")
        self.assertEqual(net_4g.mcc_mnc, "45202")
        self.assertEqual(net_4g.network_mode, "cellular_4g")
        self.assertEqual(net_4g.access, "4g")
        self.assertEqual(net_4g.ac2, "lte")
        self.assertEqual(aligned_4g.carrier, "Vinaphone")
        self.assertEqual(aligned_4g.mcc_mnc, "45202")
        self.assertEqual(aligned_4g.access, "4g")
        self.assertEqual(aligned_4g.ac2, "lte")
        self.assertTrue(aligned_4g.sim_serial_iccid.startswith("898402"))
        self.assertTrue(verify_luhn(aligned_4g.sim_serial_iccid))
        # Physical Tier-1 silicon hash MUST remain 100% immutable after SIM / mobile proxy alignment!
        self.assertEqual(aligned_4g.hardware_dna_hash, seeded_a.hardware_dna_hash)
        self.assertNotEqual(aligned_4g.sim_dna_hash, seeded_a.sim_dna_hash)

        # Verify 10-Group Matrix, Registration Payload, Query Params, and Cronet x-net-info sync
        mat_4g = build_10group_collector_payload(aligned_4g)
        self.assertIn(mat_4g["NETWORK_MAC"]["interface"], ("rmnet_data0", "ccmni0"))
        self.assertEqual(mat_4g["NETWORK_MAC"]["access"], "4g")
        self.assertEqual(mat_4g["NETWORK_MAC"]["ac2"], "lte")
        self.assertEqual(mat_4g["NETWORK_MAC"]["tcp_mss"], 1410)
        self.assertEqual(mat_4g["SIM_CARRIER"]["network_data_type"], "LTE")
        self.assertEqual(mat_4g["SIM_CARRIER"]["carrier"], "Vinaphone")
        self.assertEqual(mat_4g["SIM_CARRIER"]["mcc_mnc"], "45202")
        self.assertEqual(HardwareAuditEngine.audit_profile(aligned_4g).score, 100)

        # 9b. Auto-detect US Verizon 5G NR mobile proxy and verify sdk.sync_proxy_hardware() + ProxyBinding persistence
        us_5g_proxy = "http://u-country-us-isp-verizon-5g:pass@gate.us.proxy:8080"
        sdk.sync_proxy_hardware(us_5g_proxy, persist=True)
        self.assertEqual(sdk.profile.region, "US")
        self.assertEqual(sdk.profile.carrier, "Verizon")
        self.assertEqual(sdk.profile.mcc_mnc, "311480")
        self.assertEqual(sdk.profile.access, "5g")
        self.assertEqual(sdk.profile.ac2, "nr")
        req_5g = sdk.prepare_catalog_request("feed_v2", ts=1700000000)
        self.assertIn("ac=5g", req_5g["url"])
        self.assertIn("ac2=nr", req_5g["url"])
        self.assertIn("mcc_mnc=311480", req_5g["url"])
        self.assertIn("net=5g", req_5g["headers"]["x-net-info"])

        persisted_after_sync = self.store.get(did)
        assert persisted_after_sync is not None
        self.assertEqual(persisted_after_sync.profile.carrier, "Verizon")
        self.assertEqual(persisted_after_sync.profile.mcc_mnc, "311480")
        self.assertEqual(persisted_after_sync.profile.access, "5g")
        self.assertEqual(persisted_after_sync.profile.ac2, "nr")

        # 10. Veteran / Long-Lived Device Lifecycle Flags (RangersAppLog user_period=1, separated install/update times, multi-day history)
        orig_dna_hash = sdk.profile.hardware_dna_hash
        veteran = sdk.mature_to_veteran_device(age_days=90, warmup_stage=3, min_trust_score=120)
        self.assertEqual(veteran.profile.hardware_dna_hash, orig_dna_hash)
        self.assertEqual(veteran.profile.user_period, 1)
        self.assertEqual(veteran.profile.device_age_days, 90)
        self.assertLess(veteran.profile.apk_first_install_time, veteran.profile.effective_apk_last_update_time)
        self.assertFalse(veteran.registration.new_user)
        self.assertGreaterEqual(veteran.cumulative_active_days, 60)
        self.assertGreaterEqual(veteran.launch_times, 120)
        self.assertGreater(veteran.total_watch_time_sec, 1000.0)
        self.assertGreater(veteran.total_video_play_count, 1000)
        self.assertEqual(veteran.warmup_stage, 3)
        self.assertGreaterEqual(veteran.trust_score, 120)

        # Verify ss_app_log registration & AppLog headers reflect user_period=1 and separated apk_last_update_time
        vet_payload = sdk.registrar.build_register_payload_dict(sdk.profile)
        self.assertEqual(vet_payload["header"]["custom"]["user_period"], 1)
        self.assertEqual(vet_payload["header"]["apk_first_install_time"], veteran.profile.apk_first_install_time)
        self.assertEqual(
            vet_payload["header"]["custom"]["apk_last_update_time"],
            veteran.profile.effective_apk_last_update_time,
        )
        self.assertEqual(len(vet_payload["header"]["custom"]), 13)

        # Verify AppLog browsing chain includes is_first_time=0, launch_times>=120, user_period=1, and terminate session event
        vet_events = sdk.applog_precondition.build_browsing_chain(
            is_first_time=0,
            launch_times=veteran.launch_times,
            user_period=veteran.profile.user_period,
            include_terminate=True,
        )
        self.assertEqual(vet_events[0]["event"], "launch")
        self.assertEqual(vet_events[0]["params"]["is_first_time"], 0)
        self.assertEqual(vet_events[0]["params"]["launch_times"], veteran.launch_times)
        self.assertEqual(vet_events[0]["params"]["user_period"], 1)
        self.assertEqual(vet_events[-1]["event"], "terminate")

        # Verify 10-Group Matrix reflects natural storage usage and battery cycle aging while keeping 100/100 audit score
        vet_mat = sdk.hardware_dna_matrix()
        self.assertGreater(vet_mat["BATTERY"]["battery_charge_cycles"], 70)
        self.assertEqual(sdk.audit_hardware().score, 100)

        # 11. Deep Network Stack, AOSP GZIPOutputStream, TTRequestCompressManager, X.DD6 & Frontier 0xFEED Audit (100/100)
        raw_sample = b'{"magic_tag":"ss_app_log","header":{"aid":1233,"app_version":"36.5.4"},"_gen_time":1795610000123}' * 2
        aosp_gz = aosp_gzip_compress(raw_sample)
        self.assertEqual(aosp_gz[:10], AOSP_GZIP_HEADER)
        self.assertTrue(is_aosp_gzip_header(aosp_gz))
        self.assertEqual(aosp_gzip_decompress(aosp_gz), raw_sample)

        # TTRequestCompressManager gzip / zstd / br + min 100B threshold
        _, enc_none = TTRequestCompressManager.compress_body(b"tiny_body", compress_type="gzip")
        self.assertIsNone(enc_none)
        z_blob, z_enc = TTRequestCompressManager.compress_body(raw_sample, compress_type=TTCompressType.ZSTD)
        self.assertEqual(z_enc, "zstd")
        self.assertTrue(z_blob.startswith(ZSTD_FRAME_MAGIC))
        self.assertEqual(TTRequestCompressManager.decompress_body(z_blob, "zstd"), raw_sample)

        # X.DD6 tt_info query compression & ClientKeyManager x-bd-lanusk / x-bd-lanusv dynamic rotation
        orig_url = "https://log-va.tiktokv.com/service/2/app_alert_check/?aid=1233&app_version=36.5.4&device_id=7712&region=VN&carrier=Viettel"
        dd6_packed_url = encode_dd6_tt_info_url(orig_url)
        self.assertIn("tt_info=", dd6_packed_url)
        self.assertIn("carrier=Viettel", decode_dd6_tt_info_query(dd6_packed_url))

        # ClientKeyManager dynamic header rotation on response
        lanus_resp = ApiResponse(
            status_code=200,
            url="https://api16-normal-c-alisg.tiktokv.com/passport/user/login/",
            headers={"x-bd-lanusk": "client_key_rotated_v2", "x-bd-lanusv": "2"},
            body=b"{}",
        )
        harvested_lanus = sdk._harvest_response_security_keys(lanus_resp)
        self.assertEqual(harvested_lanus.get("x_bd_client_key"), "client_key_rotated_v2")
        self.assertEqual(sdk.apk_headers(req_ticket_ms=1795610000123)["x-bd-client-key"], "client_key_rotated_v2")
        self.assertEqual(sdk.apk_headers(req_ticket_ms=1795610000123)["x-bd-kmsv"], "2")

        # Frontier 0xFEED 20-byte big-endian binary frame codec
        ff = FrontierBinaryFrame(service_id=1015, cmd=1, seq_id=99, log_id=123456789, payload=raw_sample)
        ff_bytes = ff.encode(compress_payload=True)
        self.assertEqual(ff_bytes[:2], b"\xfe\xed")
        self.assertTrue(is_aosp_gzip_header(ff_bytes[20:]))
        self.assertEqual(FrontierBinaryFrame.decode(ff_bytes).payload, raw_sample)

        # Full 13-check NetworkPacketAuditEngine 100/100 score (FoxIO JA4H/JA4T, Akamai H2, Kaitai RFC 1952, NIST Entropy, Polymorphic C1MU Chain)
        net_report = sdk.audit_network()
        self.assertEqual(net_report.total_checks, 13)
        self.assertEqual(
            net_report.score,
            100,
            f"NetworkPacketAuditEngine failed checks: {[c for c in net_report.checks if not c.passed]}",
        )
        self.assertTrue(net_report.is_certified)

        # 12. Extensible Custom Polymorphic Feature Enricher Registration (Before X-SS-STUB & MetaSec Signing)
        sdk.register_feature_callback(
            tag="custom_hardware_vitality",
            category="interaction",
            callback=lambda ctx: ctx.form_body.update({
                "hw_soc_board": ctx.profile.soc_board,
                "hw_battery_mv": str(ctx.sensor.battery_voltage_mv),
            }),
        )
        like_req = sdk.prepare_catalog_request("like_video", payload={"aweme_id": "7290001112223334445"})
        like_body_str = like_req["body"].decode("utf-8")
        self.assertIn("custom_hardware_vitality", like_req["applied_enrichers"])
        self.assertIn("tablet_orientation", like_req["applied_enrichers"])
        self.assertIn("common_param", like_req["applied_enrichers"])
        self.assertIn(f"hw_soc_board={sdk.profile.soc_board}", like_body_str)
        self.assertIn("is_pad=0", like_body_str)
        self.assertIn("send_request_timestamp=", like_body_str)
        # Verify X-SS-STUB matches the enriched POST body (enrichment happened BEFORE MD5 stub & MetaSec signing)
        self.assertEqual(like_req["headers"]["x-ss-stub"], compute_x_ss_stub(like_req["body"]))

        # Verify all 12 built-in polymorphic domain enrichers (including Live Webcast 3560, Video Codec, DM Frontier, Search)
        live_enter = sdk.prepare_catalog_request("live_enter_room", payload={"room_id": "73999111222", "anchor_id": "6800112233445566778"})
        self.assertIn("live_webcast", live_enter["applied_enrichers"])
        self.assertIn("webcast_sdk_version=3560", live_enter["url"])
        self.assertIn("current_network_quality_info=", live_enter["url"])
        self.assertEqual(live_enter["headers"]["tt-ticket-guard-enabled"], "true")
        self.assertTrue(live_enter["headers"]["x-live-ticket"].startswith("live_tkt_"))

        pub_req = sdk.prepare_catalog_request("create_aweme", payload={"video_id": "v09044g40000test"})
        self.assertNotIn("content-encoding", pub_req["headers"])
        pub_body = pub_req["body"].decode("utf-8")
        self.assertIn("video_publish_codec", pub_req["applied_enrichers"])
        self.assertIn("video_codec=c2.", pub_body)
        self.assertIn("is_hard_code=0", pub_body)

        dm_send = sdk.prepare_catalog_request("im_send_message", payload={"conversation_id": "0:1:100:200", "text": "xin chao"})
        self.assertIn("dm_frontier_token", dm_send["applied_enrichers"])
        self.assertEqual(len(dm_send["headers"]["x-tt-dm-token"]), 64)
        self.assertEqual(dm_send["headers"]["x-ss-stub"], compute_x_ss_stub(dm_send["body"]))

        # 13. Full 5-Phase Video Upload Pipeline, Creator Programs, Violation Strikes & Re-apply Suite
        from src import AppealReasonType, ChannelStanding, EvidenceType, ExtendedPublishVideoSpec, VideoPrivacy

        vid_spec = ExtendedPublishVideoSpec(
            video_id="v09044g40000c_crp_65sec",
            caption="Original 1080p60 Creator Rewards Video #fyp #creator",
            privacy=VideoPrivacy.PUBLIC,
            video_duration_ms=65000,
        )
        upload_bundle = sdk.prepare_video_upload_pipeline(b"FAKE_MP4_VIDEO_STREAM" * 128, vid_spec)
        self.assertEqual(len(upload_bundle["applog_precondition_events"]), 4)
        self.assertEqual(upload_bundle["applog_precondition_events"][0]["event"], "enter_video_edit_page")
        self.assertEqual(upload_bundle["applog_precondition_events"][-1]["event"], "video_publish_click")
        self.assertIn("AWS4-HMAC-SHA256", upload_bundle["phase2_vod_apply_request"]["headers"]["Authorization"])
        self.assertIn("AWS4-HMAC-SHA256", upload_bundle["phase3_tos_multipart"]["init_request"]["headers"]["Authorization"])
        self.assertEqual(upload_bundle["phase3_tos_multipart"]["slice_count"], 1)
        p5_req = upload_bundle["phase5_create_aweme_request"]
        self.assertNotIn("content-encoding", p5_req["headers"])
        p5_body = p5_req["body"].decode("utf-8")
        self.assertIn("video_publish_codec", p5_req["applied_enrichers"])
        self.assertIn("device_score=", p5_body)
        self.assertEqual(p5_req["headers"]["x-ss-stub"], compute_x_ss_stub(p5_req["body"]))

        # Creator Rewards Program & Hidden Lynx/Roma Campaigns
        creator_overview = sdk.prepare_creator_programs_overview()
        self.assertIn("creator_monetization", creator_overview["creator_plus_features"]["applied_enrichers"])
        self.assertIn("enter_from=creator_center", creator_overview["creator_plus_features"]["url"])
        self.assertIn("web_chrome_146_windows", creator_overview["m10n_all_programs"]["applied_enrichers"])
        self.assertEqual(len(creator_overview["hidden_campaigns"]), 5)
        dash = sdk.creator_suite.parse_earnings_dashboard({
            "other_income_balance": {"units": 1250, "nanos": 500000000},
            "tt_shop_balance": {"units": 340, "nanos": 250000000},
            "qualified_views_count": 1850000,
            "avg_rpm_usd": 0.86,
        })
        self.assertEqual(dash.total_balance_usd, 1590.75)
        self.assertEqual(dash.qualified_views, 1850000)

        # Violation Strikes, Granular Similarity Audit & Channel Health
        strike_audit = sdk.prepare_violation_and_strike_audit(aweme_id="7290001112223334445", violation_id="v_101")
        self.assertIn("violation_appeal_context", strike_audit["appeal_status_v2"]["applied_enrichers"])
        self.assertIn("object_type=6", strike_audit["appeal_status_v2"]["url"])
        self.assertIn("ssaid=", strike_audit["appeal_status_v2"]["url"])
        v_detail = sdk.creator_suite.parse_violation_detail({
            "violation_detail": {
                "aweme_id": "7290001112223334445",
                "violation_id": "v_101",
                "violation_type": "unoriginal_content",
                "matched_start_sec": 4.5,
                "matched_end_sec": 19.0,
                "similarity_score": 0.92,
                "attempts_remaining": 1,
                "can_appeal": True,
            }
        })
        self.assertEqual(v_detail.similarity_score, 0.92)
        health_rep = sdk.creator_suite.audit_channel_health({
            "account_penalties": [],
            "posts_with_penalties": [{"post": {"id": "7290001112223334445", "title": "Clip 1"}, "post_penalties": [{"title": "Unoriginal content"}]}],
        })
        self.assertEqual(health_rep.channel_standing, ChannelStanding.POST_RESTRICTED)

        # Re-apply Diagnosis (Cooldown Expired + Category 1 Filtered -> Deep Link & Direct Wire Enroll)
        diag = sdk.creator_suite.diagnose_reapply_and_penalty(
            tools_json={"creator_tools": [{"category": 2}]},
            appeal_status_json={"status": 0, "ban_time": 1600000000},
            account_id=did,
            now_ts=1795610000,
        )
        self.assertTrue(diag.penalty_expired)
        self.assertTrue(diag.can_direct_enroll)
        self.assertEqual(diag.restriction_reason, "category_filtered")

        # Appeal Evidence Upload & Reapply Bundle
        reapply_bundle = sdk.prepare_creator_appeal_and_reapply(
            aweme_id="7290001112223334445",
            violation_id="v_101",
            reason_type=AppealReasonType.ORIGINAL_CREATION,
            evidence_type=EvidenceType.TIMELINE_PROJECT,
        )
        self.assertEqual(
            reapply_bundle["evidence_upload_request"]["headers"]["x-evidence-type"],
            "timeline_project",
        )
        self.assertIn(
            "violation_appeal_context",
            reapply_bundle["reapply_crp_request"]["applied_enrichers"],
        )
        self.assertEqual(
            reapply_bundle["reapply_crp_request"]["headers"]["x-ss-stub"],
            compute_x_ss_stub(reapply_bundle["reapply_crp_request"]["body"]),
        )

        # 14. All 6 UI Button-Hiding Gates (CreatorPlusFeature ModalInfo, BusinessAccount Conflict, SettingsManager 1Min+ Program) & Full Reward Activation
        modal_diag = sdk.creator_suite.diagnose_reapply_and_penalty(
            tools_json={"creator_tools": [{"category": 1}, {"category": 2}]},
            appeal_status_json={"status": 0, "ban_time": 0},
            plus_features_json={
                "creator_plus_status": 1,
                "features": [
                    {
                        "id": 101,
                        "name": "Creator Rewards Program",
                        "schema": "aweme://lynxview/?channel=creator_rewards",
                        "is_accessible": False,
                        "show_red_dot": True,
                        "modal_info": {
                            "title_key": "cplus_ineligible_modal_title",
                            "message_key": "cplus_ineligible_modal_desc",
                        },
                    }
                ],
            },
            account_id=did,
            now_ts=1795610000,
        )
        self.assertTrue(modal_diag.has_missing_button)
        self.assertEqual(modal_diag.restriction_reason, "creator_plus_modal_lock")
        self.assertEqual(modal_diag.suggested_action, "bypass_modal_with_direct_wire_enroll")
        self.assertIn("creator_plus_modal_lock", modal_diag.active_ui_gates)

        vg_status = sdk.creator_suite.parse_video_gift_eligibility({
            "requirements": [
                {"key": "followers_10k", "description": "At least 10,000 followers", "status": 1},
                {"key": "age_18", "description": "At least 18 years old", "status": 1},
            ]
        })
        self.assertTrue(vg_status.is_eligible)
        self.assertEqual(len(vg_status.requirements), 2)

        full_activation = sdk.prepare_activate_all_creator_rewards(ts=1795610000)
        self.assertIn("/tiktok/v1/gift/eligibility/", full_activation["video_gifts_activation"]["video_gift_eligibility"]["url"])
        self.assertIn("/tiktok/v1/gift/setting/", full_activation["video_gifts_activation"]["video_gift_enable"]["url"])
        self.assertIn(
            "accept_video_gift=1",
            full_activation["video_gifts_activation"]["video_gift_enable"]["body"].decode("utf-8"),
        )
        self.assertIn("/aweme/v1/ad/ba/quitcheck/", full_activation["ui_gate_inspection"]["ba_quit_check"]["url"])
        self.assertIn("/aweme/v1/ad/authorization/update/", full_activation["ad_auth_and_milestone_sync"]["ad_authorization_enable"]["url"])
        self.assertIn("https://www.tiktok.com/tiktok/v1/creator/m10n_center/all_programs", full_activation["m10n_center_full_suite"]["m10n_all_programs"]["url"])
        self.assertIn("https://webcast.tiktok.com/webcast/wallet_api_tiktok/v2/mywallet/", full_activation["studio_wallet_and_kyc_suite"]["webcast_mywallet_v2"]["url"])

        # Verify live-verified static unbanned /aweme/v2/appeal/status/?object_type=6 template (status=5, ban_time=0) does NOT cause false-positive gradient_punishment
        live_unbanned_diag = sdk.creator_suite.diagnose_reapply_and_penalty(
            tools_json={"creator_tools": [{"category": 2}]},
            appeal_status_json={
                "status_code": 0,
                "status": 5,
                "ban_time": 0,
                "ban_type": 0,
                "appeal_type": 6,
                "appeal_url": "",
                "pop_content": "Your account is temporarily suspended due to multiple violations of our Community Guidelines.",
            },
            account_id=did,
            now_ts=1795610000,
        )
        self.assertTrue(live_unbanned_diag.penalty_expired)
        self.assertFalse(live_unbanned_diag.gradient_punishment_active)
        self.assertEqual(live_unbanned_diag.restriction_reason, "category_filtered")
        self.assertTrue(live_unbanned_diag.can_direct_enroll)

        m10n_cat = sdk.creator_suite.parse_m10n_all_programs({
            "active_m10n_programs": [{"m10n_project": 22, "name": "Activities", "requirements_met": 0, "total_requirements": 0, "apply_url": "aweme://roma_redirect"}],
            "eligible_to_apply_m10n_programs": [{"m10n_project": 15, "name": "Gaming Incentive Program", "requirements_met": 0, "total_requirements": 0, "apply_url": "aweme://roma_redirect", "program_cta_text": "Join"}],
            "ineligible_to_apply_m10n_programs": [{"m10n_project": 9, "name": "Creator Rewards Program", "requirements_met": 2, "total_requirements": 4, "apply_url": "aweme://webview?url=creator-incentive", "show_red_dot": True}],
        })
        self.assertIsNotNone(m10n_cat.crp_program)
        assert m10n_cat.crp_program is not None
        self.assertEqual(m10n_cat.crp_program.m10n_project, 9)
        self.assertEqual(m10n_cat.crp_program.requirements_met, 2)
        self.assertEqual(m10n_cat.crp_program.total_requirements, 4)

        # 15. Verify all 6 Specialized Signature Families across Catalog & Polymorphic Pipeline
        # 15a. Web / Studio / Creator Center X-Bogus (28-char) + _signature + msToken + x-secsdk-csrf-token
        m10n_req = full_activation["m10n_center_full_suite"]["m10n_all_programs"]
        self.assertIn("web_bogus_sign", m10n_req["applied_enrichers"])
        self.assertIn("X-Bogus=", m10n_req["url"])
        self.assertIn("_signature=_02B4Z6wo00f01", m10n_req["url"])
        self.assertIn("msToken=", m10n_req["url"])
        import urllib.parse

        qs_xb = urllib.parse.parse_qs(urllib.parse.urlparse(m10n_req["url"]).query).get("X-Bogus", [""])[0]
        self.assertEqual(len(qs_xb), 28)
        self.assertNotIn("x-bogus", {k.lower() for k in m10n_req["headers"]})
        self.assertTrue(m10n_req["headers"]["x-secsdk-csrf-token"].startswith("000100000001"))

        # 15b. TikTok Shop & OEC x-gec-token, x-seed-signature, x-tts-risk-token, and x-signature
        shop_order_req = sdk.prepare_catalog_request(
            "dex_trade_order_create",
            payload={"order_shop": [{"order_sku": [{"sku_id": "1001"}]}]},
            ts=1795610000,
        )
        self.assertIn("btm_ecom", shop_order_req["applied_enrichers"])
        self.assertTrue(shop_order_req["headers"]["x-gec-token"].startswith("gec_v1_"))
        self.assertEqual(len(shop_order_req["headers"]["x-seed-signature"]), 64)
        self.assertTrue(shop_order_req["headers"]["x-tts-risk-token"].startswith("tts_risk_"))
        self.assertEqual(len(shop_order_req["headers"]["x-signature"]), 64)

        # 15c. Passport StoreRegion/AccountRetrofit interceptors (POCO F5 v40.1.4 wire parity — zero fake headers)
        pass_req = sdk.prepare_catalog_request("passport_user_login", ts=1795610000)
        self.assertIn("store_region", pass_req["applied_enrichers"])
        self.assertIn("support_webview=1", pass_req["url"])
        self.assertEqual(pass_req["headers"]["passport-sdk-version"], "-1")
        self.assertEqual(pass_req["headers"]["passport-sdk-sign"], "x-tt-token")
        self.assertEqual(pass_req["headers"]["passport-sdk-settings"], "x-tt-token")
        self.assertNotIn("x-tt-bypass-dp", pass_req["headers"])
        self.assertNotIn("x-tt-session-sign", pass_req["headers"])
        self.assertNotIn("x-tt-passport-ticket", pass_req["headers"])

        # 15d. Native MetaSec frame_sign (ms.bd.o.k.a opcode 0x200000a -> x-ms-signinfo / x-ms-signvalue / x-ms-lid)
        enroll_req = full_activation["crp_and_creator_plus_activation"]["creator_plus_enroll"]
        self.assertEqual(enroll_req["method"], "GET")
        self.assertIn("metasec_frame_sign", enroll_req["applied_enrichers"])
        self.assertIn("x-ms-signinfo", enroll_req["headers"])
        self.assertIn("x-ms-signvalue", enroll_req["headers"])
        self.assertIn("x-ms-lid", enroll_req["headers"])

        # 15e. ByteDance TOS4-HMAC-SHA256 (TOS;4.0;Credential=...), HMAC-SHA256:3.0, and HMAC-SHA1:1.0
        tos4_hdrs = sdk.video_uploader.sign_tos4_chunk_auth(
            access_key_id="AKTP123",
            secret_access_key="SKTP456",
            session_token="STS2789",
            region="gb",
            host="api16-core-no1a.tiktokv.eu",
            path="/upload/v1/v09044_key",
            query_string="part_number=1&phase=transfer&uploadmode=part",
            chunk_data=b"VIDEO_CHUNK_BYTES",
        )
        self.assertTrue(tos4_hdrs["Authorization"].startswith("TOS;4.0;Credential=AKTP123/"))
        self.assertEqual(len(tos4_hdrs["x-tos-content-sha256"]), 64)
        hmac_v3 = sdk.video_uploader.sign_bd_hmac_sha256_v3(
            app_key="0ecdcce03b3a45c68e627fa43105e756",
            secret_key="SKTP456",
            expired_ts=1798222167,
            user_id=did,
            region="GB",
        )
        self.assertTrue(hmac_v3.startswith("HMAC-SHA256:3.0:1798222167:"))
        hmac_v1 = sdk.video_uploader.sign_bd_hmac_sha1_v1(
            app_key="e98cb19e3d5b4b04a9675ac9c9167d51",
            secret_key="SKTP456",
            expired_ts=1798222167,
        )
        self.assertTrue(hmac_v1.startswith("HMAC-SHA1:1.0:1798222167:"))

        # 15f. Pumbaa x-tt-dataflow-id & 100% POST host_type='api' TicketGuard v3 coverage
        self.assertEqual(enroll_req["headers"]["x-tt-dataflow-id"], "671088910")
        self.assertEqual(enroll_req["headers"]["x-tt-trace-log"], "01")
        from src import TIKTOK_API_CATALOG
        missing_post_tg = [
            s.name for s in TIKTOK_API_CATALOG.values()
            if s.method == "POST" and s.host_type == "api" and not s.requires_ticket_guard
        ]
        self.assertEqual(missing_post_tg, [])

        # 15g. Project Clover EU/UK (no1a/GB) log-gateway isolation prevents cross-perimeter TLB 403 tt_block=2022
        from src import (
            FD4_CHANNEL_ID_BY_ENTER_FROM,
            TOKEN_GUARD_CONFIG_PATHS,
            resolve_channel_id,
            resolve_regional_host,
        )
        self.assertEqual(
            resolve_regional_host(region="GB", store_idc="no1a", host_type="log"),
            "https://log16-normal-no1a.tiktokv.eu",
        )
        self.assertEqual(
            resolve_regional_host(region="VN", store_idc="alisg", host_type="log"),
            "https://log-va.tiktokv.com",
        )
        self.assertEqual(
            resolve_regional_host(region="US", store_idc="useast5", host_type="log"),
            "https://api16-normal-useast5.tiktokv.us",
        )

        # 16. DEX v36.5.4 + MuMu Dynamic Social Interaction Suite (Like Video, Comment, Like Comment, Follow, Collect, Repost)
        self.assertEqual(resolve_channel_id("homepage_hot"), 0)
        self.assertEqual(resolve_channel_id("others_homepage"), 3)
        self.assertEqual(resolve_channel_id("general_search"), 23)
        self.assertEqual(resolve_channel_id("homepage_explore"), 233)
        self.assertGreaterEqual(len(FD4_CHANNEL_ID_BY_ENTER_FROM), 23)
        self.assertIn("/aweme/v1/commit/item/digg", TOKEN_GUARD_CONFIG_PATHS)
        self.assertIn("/aweme/v1/commit/follow/user", TOKEN_GUARD_CONFIG_PATHS)
        self.assertIn("/aweme/v1/comment/publish", TOKEN_GUARD_CONFIG_PATHS)
        self.assertIn("/aweme/v1/comment/digg", TOKEN_GUARD_CONFIG_PATHS)
        self.assertIn("/aweme/v1/aweme/collect", TOKEN_GUARD_CONFIG_PATHS)
        self.assertIn("/aweme/v1/commit/user", TOKEN_GUARD_CONFIG_PATHS)

        # 16a. DEX-exact @OUO GET Video Like (FeedActionApi.java:46 & VideoDiggVM.Nc1)
        dex_digg_req = sdk.prepare_like_video("7665165595221970198", digg_type=1, enter_from="others_homepage", ts=1795654558)
        self.assertEqual(dex_digg_req["method"], "GET")
        self.assertIn("social_interaction", dex_digg_req["applied_enrichers"])
        self.assertIn("aweme_id=7665165595221970198", dex_digg_req["url"])
        self.assertIn("enter_from=others_homepage", dex_digg_req["url"])
        self.assertIn("friends_upvote=false", dex_digg_req["url"])
        self.assertIn("channel_id=3", dex_digg_req["url"])
        self.assertEqual(dex_digg_req["headers"]["passport-sdk-version"], "6030790")
        self.assertEqual(dex_digg_req["headers"]["tt-ticket-guard-version"], "3")

        # 16b. DEX-exact @OUL POST Comment Publish (CommentApi.java:113 & CommentApiV2.java:56)
        cmt_pub_req = sdk.prepare_post_comment("7665165595221970198", "Awesome content!", enter_from="homepage_hot", ts=1795654558)
        self.assertEqual(cmt_pub_req["method"], "POST")
        cmt_pub_body = cmt_pub_req["body"].decode("utf-8")
        self.assertIn("social_interaction", cmt_pub_req["applied_enrichers"])
        self.assertIn("tablet_orientation", cmt_pub_req["applied_enrichers"])
        self.assertIn("aweme_id=7665165595221970198", cmt_pub_body)
        self.assertIn("text=Awesome+content%21", cmt_pub_body)
        self.assertIn("channel_id=0", cmt_pub_body)
        self.assertIn("action_type=0", cmt_pub_body)
        self.assertIn("publish_scenario=0", cmt_pub_body)
        self.assertIn("skip_rethink=0", cmt_pub_body)
        self.assertIn("is_self_see=0", cmt_pub_body)
        self.assertIn("is_pad=0", cmt_pub_body)
        self.assertIn("is_landscape=0", cmt_pub_body)
        self.assertEqual(cmt_pub_req["headers"]["x-ss-stub"], compute_x_ss_stub(cmt_pub_req["body"]))

        # 16c. DEX-exact @OUI GET Comment Like (CommentApi.java:88 & CommentLikeViewModel.java:159)
        cmt_digg_req = sdk.prepare_like_comment("7712271196364915478", "7665165595221970198", digg_type=1, ts=1795654558)
        self.assertEqual(cmt_digg_req["method"], "GET")
        self.assertIn("cid=7712271196364915478", cmt_digg_req["url"])
        self.assertIn("aweme_id=7665165595221970198", cmt_digg_req["url"])
        self.assertIn("digg_type=1", cmt_digg_req["url"])
        self.assertIn("channel_id=0", cmt_digg_req["url"])
        self.assertIn("is_pad=0", cmt_digg_req["url"])
        self.assertEqual(cmt_digg_req["headers"]["tt-ticket-guard-version"], "3")

        # 16d. DEX-exact @OUO GET Follow User (SocialFollowApi.java:22 & WZF.java:10-46) + SecUidPairEnricher
        fol_req = sdk.prepare_follow_user(
            user_id="7506796457644917782",
            sec_user_id="MS4wLjABAAAA_author_sec_uid",
            follow_type=1,
            enter_from="others_homepage",
            from_scene=19,
            from_pre=13,
            item_id="7665165595221970198",
            ts=1795654558,
        )
        self.assertEqual(fol_req["method"], "GET")
        self.assertIn("user_id=7506796457644917782", fol_req["url"])
        self.assertIn("sec_user_id=MS4wLjABAAAA_author_sec_uid", fol_req["url"])
        self.assertIn("channel_id=3", fol_req["url"])
        self.assertIn("from=19", fol_req["url"])
        self.assertIn("from_pre=13", fol_req["url"])
        self.assertIn("action_time=1795654558123", fol_req["url"])
        self.assertIn("is_network_available=true", fol_req["url"])
        self.assertEqual(fol_req["headers"]["tt-ticket-guard-version"], "3")

        # 16e. DEX-exact @OUI GET Collect Video (FavoriteAwemeApi.java:10) & POST Repost (UpvoteApi.java:30)
        col_req = sdk.prepare_collect_video("7665165595221970198", action=1, ts=1795654558)
        self.assertEqual(col_req["method"], "GET")
        self.assertIn("aweme_id=7665165595221970198", col_req["url"])
        self.assertIn("action=1", col_req["url"])
        self.assertIn("collect_privacy_setting=0", col_req["url"])

        rep_req = sdk.prepare_repost_video("7665165595221970198", text="Great video!", ts=1795654558)
        self.assertEqual(rep_req["method"], "POST")
        self.assertIn("item_id=7665165595221970198", rep_req["body"].decode("utf-8"))
        self.assertEqual(rep_req["headers"]["x-ss-stub"], compute_x_ss_stub(rep_req["body"]))

        # 17. Open-Source Unidbg Native Sandbox & Interaction Audit Engine (10/10 = 100/100 A+)
        sandbox_audit = sdk.audit_unidbg_sandbox()
        self.assertEqual(sandbox_audit.score, 100)
        self.assertEqual(sandbox_audit.max_score, 100)
        self.assertEqual(sandbox_audit.passed_checks, 10)
        self.assertEqual(sandbox_audit.total_checks, 10)
        self.assertTrue(sandbox_audit.is_certified)
        self.assertEqual(sandbox_audit.grade, "A+ (UNIDBG_SANDBOX_AND_INTERACTION_CERTIFIED)")

    def test_group1_web_signer_mirror_and_group2_video_penalty_diagnostics(self) -> None:
        from src import (
            EligibilityVerdict,
            PenaltyVerdict,
            PublishVideoSpec,
            TikTokPassportDiagnostics,
            TikTokWebSigner,
            VideoPrivacy,
            format_cooldown_duration,
            parse_penalty_timestamp,
            with_reapply_result,
        )

        sdk = TikTokSDK(
            profile=generate_realistic_device(region="US"),
            registration=DeviceRegistrationResult(
                device_id="7381112223334445556",
                install_id="7389998887776665554",
                openudid="a1b2c3d4e5f60718",
                cdid="b3a8d8e8-2e4d-4b02-81c9-09a734f92011",
            ),
            use_unidbg=False,
        )

        # 1. Group 1: TikTokWebSigner & TikTokWebMirrorEngine
        ws = TikTokWebSigner()
        sign_res = ws.sign("https://www.tiktok.com/api/post/item_list/?secUid=MS4wLjABAAAA_test&count=20&cursor=0", timestamp=1795654558)
        self.assertTrue(sign_res.success)
        self.assertEqual(len(sign_res.x_bogus), 28)
        self.assertEqual(len(sign_res.ms_token), 107)
        self.assertTrue(sign_res.signature_web.startswith("_02B4Z6wo00f01"))
        self.assertTrue(sign_res.ttwid.startswith("1%7C"))
        self.assertTrue(sign_res.s_v_web_id.startswith("verify_"))
        self.assertIn("X-Bogus=", sign_res.signed_url)
        self.assertIn("_signature=", sign_res.signed_url)
        self.assertIn("msToken=", sign_res.signed_url)

        web_mirror_req = sdk.prepare_web_mirror_request(
            "user_posts",
            params={"sec_user_id": "MS4wLjABAAAA_test", "count": "15", "max_cursor": "0"},
            ts=1795654558,
        )
        self.assertEqual(web_mirror_req["method"], "GET")
        self.assertIn("https://www.tiktok.com/api/post/item_list/", web_mirror_req["url"])
        self.assertIn("secUid=MS4wLjABAAAA_test", web_mirror_req["url"])
        self.assertIn("X-Bogus=", web_mirror_req["url"])
        self.assertIn("ttwid=", web_mirror_req["headers"]["Cookie"])

        norm_aweme = sdk.web_mirror.normalize_web_item_to_aweme({
            "id": "7688175077757553943",
            "desc": "Web item test #tiktok",
            "createTime": 1795000000,
            "stats": {"playCount": 374175, "diggCount": 17632, "commentCount": 324, "shareCount": 458, "collectCount": 4624},
            "author": {"id": "7506796457644917782", "uniqueId": "swall.pain", "nickname": "Swall Pain"},
        })
        self.assertEqual(norm_aweme["aweme_id"], "7688175077757553943")
        self.assertEqual(norm_aweme["statistics"]["play_count"], 374175)
        self.assertEqual(norm_aweme["author"]["unique_id"], "swall.pain")

        og_html = (
            '<meta property="og:url" content="https://www.tiktok.com/@swall.pain/video/7688175077757553943"/>'
            '<meta name="lark:url:video_title" content="TikTok · Swall Pain"/>'
            '<meta property="og:image" content="https://p16-common-sign.tiktokcdn.com/cover.jpeg"/>'
        )
        og_meta = sdk.web_mirror.extract_opengraph_video_meta(og_html, aweme_id="7688175077757553943")
        self.assertEqual(og_meta["unique_id"], "swall.pain")
        self.assertEqual(og_meta["nickname"], "Swall Pain")

        # 2. Group 2A: TikTokAdvancedVideoManager
        avm = sdk.advanced_video_manager
        spans = avm.parse_caption_text_extra("Hello @swall.pain check #fyp and #viral")
        self.assertEqual(len(spans), 3)
        self.assertEqual(spans[0]["type"], 0)
        self.assertEqual(spans[0]["user_id"], "swall.pain")
        self.assertEqual(spans[1]["type"], 1)
        self.assertEqual(spans[1]["hashtag_name"], "fyp")

        pin_req = avm.prepare_pin_video("7688175077757553943", pin=True, ts=1795654558)
        self.assertIn("/aweme/v1/aweme/top/", pin_req["url"])
        self.assertIn("top_status=1", pin_req["body"].decode("utf-8"))

        sched_spec = PublishVideoSpec(video_id="v09044_sched", caption="Scheduled #creator @tiktok", privacy=VideoPrivacy.PUBLIC)
        sched_req = avm.prepare_scheduled_publish(sched_spec, schedule_timestamp=1796000000, ts=1795654558)
        self.assertNotIn("content-encoding", sched_req["headers"])
        sched_body = sched_req["body"].decode("utf-8")
        self.assertIn("schedule_time=1796000000", sched_body)
        self.assertIn("post_mode=1", sched_body)

        spark_auth_req = avm.prepare_spark_ads_auth("7688175077757553943", duration_days=60, ts=1795654558)
        self.assertIn("/aweme/v1/item/promote/auth/", spark_auth_req["url"])
        self.assertIn("auth_days=60", spark_auth_req["body"].decode("utf-8"))

        spark_code_req = avm.prepare_spark_ads_code("7688175077757553943", ts=1795654558)
        self.assertIn("/aweme/v1/item/promote/code/", spark_code_req["url"])
        self.assertIn("item_id=7688175077757553943", spark_code_req["url"])

        parsed_stats = avm.parse_video_stats(norm_aweme)
        self.assertEqual(parsed_stats.view_count, 374175)
        self.assertEqual(parsed_stats.digg_count, 17632)
        self.assertEqual(parsed_stats.collect_count, 4624)

        # 3. Group 2B: TikTokPenaltyScanner & TikTokCreatorReapplyEngine
        self.assertEqual(format_cooldown_duration(0), "0s (Expired)")
        self.assertEqual(format_cooldown_duration(90061), "1d 1h 1m")
        self.assertEqual(parse_penalty_timestamp("2026-12-01"), 1796083200)

        # Static unbanned template (status=5, ban_time=0, ban_type=0) -> CLEAN
        rep_clean = sdk.penalty_scanner.scan_account(
            account_id="7506796457644917782",
            username="swall.pain",
            appeal_data={"status": 5, "ban_time": 0, "ban_type": 0, "pop_content": "template"},
            tools_data={"total_requirements": 3, "requirements_met": 3},
            now_ts=1795654558,
        )
        self.assertEqual(rep_clean.penalty_verdict, PenaltyVerdict.CLEAN)
        self.assertTrue(rep_clean.penalty_expired)
        self.assertEqual(rep_clean.eligibility_verdict, EligibilityVerdict.READY_TO_APPLY)
        self.assertTrue(rep_clean.ready_to_reapply)
        rep_applied = with_reapply_result(rep_clean, True)
        self.assertTrue(rep_applied.auto_reapply_triggered)
        self.assertTrue(rep_applied.auto_reapply_success)

        # Active cooldown -> IN_COOLDOWN & COOLDOWN_BLOCKED
        rep_cool = sdk.penalty_scanner.scan_account(
            account_id="7506796457644917782",
            username="swall.pain",
            appeal_data={"is_punished": True, "ban_time": 1795654558 + 86400 * 5, "status": 3},
            tools_data={"total_requirements": 3, "requirements_met": 3},
            now_ts=1795654558,
        )
        self.assertEqual(rep_cool.penalty_verdict, PenaltyVerdict.IN_COOLDOWN)
        self.assertFalse(rep_cool.penalty_expired)
        self.assertEqual(rep_cool.eligibility_verdict, EligibilityVerdict.COOLDOWN_BLOCKED)
        self.assertFalse(rep_cool.ready_to_reapply)

        adb_cmd = sdk.creator_reapply_engine.build_adb_intent_command()
        self.assertIn("aweme://creatorcenter?scene=view_all", adb_cmd)

        # 4. Group 2C: TikTokPassportDiagnostics
        v_ok = TikTokPassportDiagnostics.explain(200, 0, "success")
        self.assertEqual(v_ok.category, "SUCCESS")
        v_1009 = TikTokPassportDiagnostics.explain(200, 1009, "Invalid format")
        self.assertEqual(v_1009.category, "INVALID_IDENTIFIER_OR_CIPHER_FORMAT")
        v_2fa = TikTokPassportDiagnostics.explain(200, 2046, "2FA required")
        self.assertEqual(v_2fa.category, "TWO_FACTOR_AUTHENTICATION_CHECKPOINT")
        self.assertTrue(v_2fa.is_retryable)
        v_empty = TikTokPassportDiagnostics.analyze_response(200, "", context="send_code")
        self.assertEqual(v_empty.category, "EMPTY_RESPONSE_BODY")
        self.assertIn("TIKTOK PASSPORT SERVER DIAGNOSTIC", v_empty.to_log_string("send_code"))

        # 5. Creator Payout Wallet, PIPO Cashier & TikTok Studio 2026 Deep Analytics / FYF Shadowban Suite
        from src import (
            build_paypal_bind_url,
            calculate_optimal_post_hours,
            classify_kyc_status,
            classify_paypal_status,
            evaluate_fyf_shadowban_from_traffic,
            hash_count_data,
            is_allowed_pipo_host,
            mask_paypal_identity,
            measured_optimal_schedule,
            parse_audience_demographics,
            parse_retention_data,
            parse_search_terms,
            parse_studio_insights_overview,
            parse_studio_user_payload,
            wallet_balance,
        )

        self.assertTrue(is_allowed_pipo_host("cashier.pipopay.com"))
        self.assertTrue(is_allowed_pipo_host("api.pipopayment.com"))
        self.assertFalse(is_allowed_pipo_host("evil.com"))
        self.assertEqual(mask_paypal_identity("creator2026@gmail.com"), "cr***@gmail.com")

        bind_url = build_paypal_bind_url("https://cashier.pipopay.com/init?fp_token=eyJ.eyJtYWluYWN0IjoiMSIsInN1YmFjdCI6IjIifQ.sig")
        self.assertIn("page_enter_from=payout_onboarding", bind_url)
        self.assertIn("source_channel=tiktok_creator_center", bind_url)
        self.assertEqual(build_paypal_bind_url("https://evil.com/init?fp_token=123"), "")

        kyc_res = classify_kyc_status(
            compliance_detail={"status_code": 0, "kyc_status": {"created": True, "cdd_status": 7}},
            onboarding_data={"status_code": 0, "data": {"kyc_status": 4, "user_tax_status": 1, "tax_type": "W-8BEN"}},
        )
        self.assertEqual(kyc_res["state_kyc"], "Yes")
        self.assertTrue(kyc_res["kyc_verified"])

        pp_kicked = classify_paypal_status(
            onboarding_data={"status_code": 0, "data": {"default_pi_status": 2, "kyc_status": 4, "user_tax_status": 1, "tax_type": "W-8BEN"}},
            pipo_pi_info={
                "response": {
                    "result_code": "success",
                    "data": {
                        "unavailable_stored_payment_method_details": [
                            {"payment_method": "PAYPAL", "status": 2, "masked_identity": "cr***@gmail.com"}
                        ],
                        "available_cashier_payment_methods": [
                            {"payment_method": "PAYPAL", "min_withdraw_amount": 50.0, "payment_currency": "USD"}
                        ],
                    },
                }
            },
        )
        self.assertEqual(pp_kicked["paypal_status"], "KICKED")
        self.assertEqual(pp_kicked["paypal_identity"], "cr***@gmail.com")
        self.assertEqual(pp_kicked["minimum_pay"], 50.0)
        self.assertEqual(pp_kicked["tax_info"], "Submitted (W-8BEN)")
        self.assertEqual(pp_kicked["state_kyc"], "Yes")

        bal_amt, bal_curr = wallet_balance({"data": {"live_earnings_info": {"live_earnings": "1,234.50", "currency": "GBP"}}})
        self.assertEqual(bal_amt, 1234.50)
        self.assertEqual(bal_curr, "GBP")

        studio_u = parse_studio_user_payload({
            "userBaseInfo": {
                "UserProfile": {
                    "UserBase": {
                        "NickName": "Swall Pain",
                        "Signature": "Original Creator",
                        "Region": {"RegistrationCountry": "gb", "SystemRegion": "mx"},
                    }
                }
            }
        })
        self.assertEqual(studio_u["account_country"], "GB")
        self.assertEqual(studio_u["nickname"], "Swall Pain")

        self.assertEqual(hash_count_data({"CountData": {"750679": {"item_count": "117", "like_count": "111084"}}})["item_count"], "117")

        # Studio 2026 Overview Insights & FYF Shadowban (<20% For You -> shadowban)
        overview_parsed = parse_studio_insights_overview(
            {
                "analytics_overview_rewards": {
                    "message": {"status": 1},
                    "total": {"value": 420.75},
                    "rpm": {"value": 0.92},
                },
                "analytics_overview_views": {
                    "list": {"value": [{"value": 150000}, {"value": 224175}]}
                },
                "analytics_overview_traffic_source": {
                    "key_value": [
                        {"key": "For You", "value": 0.14},
                        {"key": "Personal Profile", "value": 0.66},
                        {"key": "Search", "value": 0.20},
                    ]
                },
                "analytics_viewer_active_hours": {
                    "list": [
                        {"list": {"key_value": [{"key": "19", "value": 4200}, {"key": "20", "value": 5800}]}}
                    ]
                },
                "new_viewer": [{"value": 80000}],
                "returning_viewer": [{"value": 20000}],
            },
            tz_offset=3600,
        )
        self.assertEqual(overview_parsed["rewards_status"], "enrolled")
        self.assertEqual(overview_parsed["money_earned"], 420.75)
        self.assertEqual(overview_parsed["rpm"], 0.92)
        self.assertEqual(overview_parsed["views_month"], 374175)
        self.assertEqual(overview_parsed["shadowban_status"], "shadowban")
        self.assertEqual(overview_parsed["optimal_hour"], 20)
        self.assertEqual(overview_parsed["optimal_posting_hours"]["peak_window"], "19:00 - 21:00")
        self.assertEqual(overview_parsed["retention_stats"]["returning_ratio"], 20.0)

        sched = measured_optimal_schedule({"optimal_posting_hours_json": overview_parsed["optimal_posting_hours"]}, machine_offset=3600)
        self.assertIsNotNone(sched)
        assert sched is not None
        self.assertEqual(sched.hour, 20)
        self.assertEqual(sched.peak_users, 5800)

        # Verify WebAndStudioBogusEnricher signs all new Studio/Creator endpoints
        ins_req = sdk.studio_analytics_suite.prepare_studio_overview_insights(tz_offset=3600, ts=1795654558)
        self.assertIn("web_bogus_sign", ins_req["applied_enrichers"])
        self.assertIn("X-Bogus=", ins_req["url"])
        self.assertIn("INSIGHT_TYPE_ANALYTICS_OVERVIEW_REWARDS", ins_req["url"])

        bind_req = sdk.payout_wallet_suite.prepare_paypal_bind_url_request(ts=1795654558)
        self.assertIn("web_bogus_sign", bind_req["applied_enrichers"])
        self.assertIn("/webcast/api/money/payout_onboarding/v1/payment_instrument_bind_url/", bind_req["url"])

        # 6. 5-Stage Video Upload Orchestrator, Dual STS2 Auth, MP4 Box Parser & Zero-Trace Sanitizer
        from src import (
            VideoUploadProgress,
            VideoUploadTask,
            build_sanitize_command,
            compose_full_caption,
            extract_publish_moderation_telemetry,
            extract_published_aweme_id,
            parse_mp4_box_metadata,
            part_timeout_ms,
            prepare_budget_sec,
            upload_timeout_for,
        )
        import struct

        # Dual STS2 AuthKey parser: Studio Web `video_token_v5` with ByteDance typo `secret_acess_key`
        sts2_web = sdk.video_uploader.parse_authkey_response(
            {
                "status_code": 0,
                "store_region": "fr",
                "video_token_v5": {
                    "access_key_id": "AKTPY2YzMDg0",
                    "secret_acess_key": "81239a7d48439d82",
                    "session_token": "STS2_FR_TOKEN",
                    "space_name": "tiktok",
                },
            }
        )
        self.assertEqual(sts2_web.access_key_id, "AKTPY2YzMDg0")
        self.assertEqual(sts2_web.secret_access_key, "81239a7d48439d82")
        self.assertEqual(sts2_web.space_name, "tiktok")
        self.assertEqual(sts2_web.region, "fr")
        self.assertEqual(sts2_web.upload_hosts[0], "api16-core-no1a.tiktokv.eu")

        # VOD ApplyUploadInner & CommitUploadInner response parsers
        apply_parsed = sdk.video_uploader.parse_apply_upload_inner_response(
            {
                "Result": {
                    "InnerUploadAddress": {
                        "UploadNodes": [
                            {
                                "Vid": "v24044gl0000dc444kvog65msi5bo32g",
                                "UploadHost": "tos-no1a16-up.tiktokcdn-eu.com",
                                "SessionKey": "eyJ2IjoiMS4wIn0=",
                                "StoreInfos": [
                                    {
                                        "StoreUri": "tos-no1a-v-0068-no/o8FUF9fDkEj",
                                        "Auth": "SpaceKey/musical.ly/0/:version:v2:eyJ",
                                        "UploadID": "1736cd15-d854-4666",
                                    }
                                ],
                            }
                        ]
                    }
                }
            }
        )
        self.assertEqual(apply_parsed["vid"], "v24044gl0000dc444kvog65msi5bo32g")
        self.assertEqual(apply_parsed["upload_host"], "tos-no1a16-up.tiktokcdn-eu.com")
        self.assertEqual(apply_parsed["store_uri"], "tos-no1a-v-0068-no/o8FUF9fDkEj")
        self.assertEqual(apply_parsed["auth"], "SpaceKey/musical.ly/0/:version:v2:eyJ")

        commit_parsed = sdk.video_uploader.parse_commit_upload_inner_response(
            {
                "Result": {
                    "Results": [
                        {
                            "Vid": "v24044gl0000dc444kvog65msi5bo32g",
                            "VideoMeta": {
                                "Uri": "tos-no1a-v-0068-no/oAIDrCAt7VTEEB",
                                "Height": 1920,
                                "Width": 1080,
                                "Size": 1048576,
                            },
                        }
                    ]
                }
            }
        )
        self.assertEqual(commit_parsed["video_id"], "v24044gl0000dc444kvog65msi5bo32g")
        self.assertEqual(commit_parsed["video_cover_uri"], "")
        self.assertEqual(commit_parsed["video_meta"]["Width"], 1080)
        poster_parsed = sdk.video_uploader.parse_commit_upload_inner_response(
            {
                "Result": {
                    "Results": [
                        {
                            "Vid": "v24044gl0000dc444kvog65msi5bo32g",
                            "VideoMeta": {"Uri": "tos-no1a-v-0068-no/oAIDrCAt7VTEEB", "PosterUri": "tos-no1a-p-0037-no/poster_ok"},
                        }
                    ]
                }
            }
        )
        self.assertEqual(poster_parsed["video_cover_uri"], "tos-no1a-p-0037-no/poster_ok")

        # Pure-Python MP4 box parser (with 90-degree rotation matrix swap: 1920x1080 -> 1080x1920, 62.5s)
        mvhd_body = struct.pack(">BBBBIII", 0, 0, 0, 0, 0, 0, 1000) + struct.pack(">I", 62500) + (b"\x00" * 80)
        mvhd_box = struct.pack(">I4s", 8 + len(mvhd_body), b"mvhd") + mvhd_body
        # tkhd v0: 40 bytes before 3x3 matrix, 36 bytes matrix, 8 bytes width/height (16.16 fixed point)
        # 90-degree rotation matrix: a=0, b=65536, u=0, c=-65536, d=0 -> swaps width (1920) & height (1080) to 1080x1920!
        tkhd_prefix = b"\x00" * 40
        tkhd_matrix = struct.pack(">iiiii", 0, 65536, 0, -65536, 0) + (b"\x00" * 16)
        tkhd_dims = struct.pack(">II", 1920 << 16, 1080 << 16)
        tkhd_body = tkhd_prefix + tkhd_matrix + tkhd_dims
        tkhd_box = struct.pack(">I4s", 8 + len(tkhd_body), b"tkhd") + tkhd_body
        trak_box = struct.pack(">I4s", 8 + len(tkhd_box), b"trak") + tkhd_box
        moov_payload = mvhd_box + trak_box
        moov_box = struct.pack(">I4s", 8 + len(moov_payload), b"moov") + moov_payload
        synthetic_mp4 = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + moov_box

        mp4_meta = parse_mp4_box_metadata(synthetic_mp4)
        self.assertIsNotNone(mp4_meta)
        assert mp4_meta is not None
        self.assertEqual(mp4_meta["width"], 1080)
        self.assertEqual(mp4_meta["height"], 1920)
        self.assertEqual(mp4_meta["duration_ms"], 62500)

        # Size-scaled upload timeout, caption composer, strict 15-20 digit aweme_id extraction & FFmpeg command builder
        self.assertEqual(upload_timeout_for(64 * 1024, base_timeout=12.0), 12.0)
        self.assertGreater(upload_timeout_for(15 * 1024 * 1024, base_timeout=12.0), 120.0)
        self.assertGreaterEqual(part_timeout_ms(1024 * 1024), 35000)
        self.assertGreaterEqual(prepare_budget_sec(20 * 1024 * 1024), 120.0)
        self.assertEqual(
            compose_full_caption("New video #fyp", ["fyp", "#viral", "creator"]),
            "New video #fyp #viral #creator",
        )
        self.assertEqual(
            extract_published_aweme_id({"status_code": 0, "aweme": {"aweme_id": "7688175077757553943"}}),
            "7688175077757553943",
        )
        self.assertEqual(
            extract_published_aweme_id({"status_code": 0, "single_post_resp_list": [{"item_id": "7712092335475016737"}]}),
            "7712092335475016737",
        )
        self.assertEqual(extract_published_aweme_id({"status_code": 0, "aweme_id": "aweme_v24044"}), "")

        ff_cmd = build_sanitize_command("ffmpeg", "in.mp4", "out.mp4", creation_ts="2026-11-26T12:00:00.000000Z", reencode_audio=True)
        self.assertIn("+faststart", ff_cmd)
        self.assertIn("aresample=44100,asetrate=44100*1.003,aresample=44100,atempo=0.997009", ff_cmd)

        # End-to-end 5-Stage VideoUploadOrchestrator dry-run with progress callback
        progress_events: list[VideoUploadProgress] = []
        up_res = sdk.upload_video(
            caption="Industrial v36.5.4 test #tiktok",
            tags=["fyp", "viral"],
            video_bytes=synthetic_mp4,
            progress_callback=progress_events.append,
            dry_run=True,
        )
        self.assertTrue(up_res.success)
        self.assertFalse(up_res.is_ambiguous)
        self.assertEqual(up_res.video_width, 1080)
        self.assertEqual(up_res.video_height, 1920)
        self.assertEqual(up_res.video_duration_ms, 62500)
        self.assertEqual(len(up_res.stages_completed), 6)
        self.assertGreaterEqual(len(progress_events), 6)

        # Verify live-discovered /aweme/v1/create/aweme/ moderation, quality, traffic & playback crypto telemetry extractor
        pub_telem = extract_publish_moderation_telemetry(
            {
                "status_code": 0,
                "aweme": {
                    "aweme_id": "7712491980189666582",
                    "share_url": "https://www.tiktok.com/@demo_creator_5481/video/7712491980189666582?_r=1",
                    "author": {"unique_id": "demo_creator_5481"},
                    "status": {"private_status": 1, "in_reviewing": False},
                    "content_model": {
                        "standard_biz": {
                            "penalty_context": {
                                "conclu_lifecycle_status": 1920,
                                "conclu_lifecycle_reason": 1928,
                                "display_penalty_type": 0,
                                "status": 140,
                                "video_status": 10,
                            }
                        }
                    },
                    "promote": {"promote_traffic_tag": {"traffic_level": 1011, "version": "2025v1"}},
                    "text_extra": [
                        {"tag_id": "9798", "hashtag_name": "tiktok", "is_commerce": False, "start": 25, "end": 32}
                    ],
                    "video": {
                        "meta": '{"qprf":"1.000","sr_score":"1.000","sp_extra_info":"{\\"origin_width\\":720,\\"origin_height\\":1280}"}',
                        "play_addr": {
                            "file_hash": "f1ba7b7c0acaeb70120537b686248830",
                            "url_key": "v24044gl0000dc44d6nog65qbfmgjh6g_h264_720p_666708",
                            "url_list": [
                                "https://api16-normal-no1a.tiktokv.eu/aweme/v1/play/?policy=eyJ2bSI6MywidWlkIjoiNzcxMjA5MjMzNTQ3NTAxNjczNyJ9&pt=dGlrdG9rLnBvc3QuYXBpJi9hd2VtZS92MS9jcmVhdGUvYXdlbWUv&signaturev3=dmlkZW9faWQ7ZmlsZV9pZDtpdGVtX2lkLjA5ZmE4ZDNi"
                            ],
                        },
                    },
                },
            }
        )
        self.assertEqual(pub_telem["aweme_id"], "7712491980189666582")
        self.assertEqual(pub_telem["author_unique_id"], "demo_creator_5481")
        self.assertEqual(pub_telem["penalty_context"]["status"], 140)
        self.assertEqual(pub_telem["quality_metrics"]["qprf"], "1.000")
        self.assertEqual(pub_telem["quality_metrics"]["origin_width"], 720)
        self.assertEqual(pub_telem["promote_traffic_tag"]["traffic_level"], 1011)
        self.assertEqual(pub_telem["resolved_hashtags"][0]["tag_id"], "9798")
        self.assertIn("tiktok.post.api", pub_telem["playback_crypto"]["pt_decoded"])
        self.assertIn("video_id;file_id;item_id", pub_telem["playback_crypto"]["signaturev3_decoded"])

        vis_req_priv = sdk.advanced_video_manager.prepare_modify_visibility("7712491980189666582", VideoPrivacy.PRIVATE, ts=1795654558)
        self.assertIn("type=2", vis_req_priv["url"])
        edit_req_dex = sdk.advanced_video_manager.prepare_modify_post_metadata("7712491980189666582", "Updated #fyp", ts=1795654558)
        self.assertIn("/tiktok/post/edit/v1/", edit_req_dex["url"])

        # 7. Group 3: Multi-Account Farm Manager, Nurture Trust Ladder, 4G/5G Proxy Pool, Batch Orchestrator & Prometheus Telemetry
        from src import (
            AccountHealthStatus,
            AccountNurtureTier,
            BatchExecutionTask,
            FarmAccountProfile,
            NurtureActionType,
            ProxyRotationStrategy,
            ProxyServerNode,
            TikTokAccountNurtureEngine,
            TikTokProxyPoolManager,
        )
        import tempfile

        # Farm Manager & Canary Leakage Guard
        sdk.farm_manager.register_account(
            FarmAccountProfile(
                account_id="7712092335475016737",
                username="demo_creator_5481",
                session_id="00000000000000000000000000000001",
                device_id="7431006553201164931",
                region="FR",
                assigned_proxy="http://127.0.0.1:8080",
            )
        )
        self.assertGreaterEqual(sdk.farm_manager.total_accounts, 1)
        self.assertFalse(sdk.farm_manager.detect_canary_leakage())
        sdk.farm_manager.record_action("7712092335475016737")
        acc_loaded = sdk.farm_manager.get_account("7712092335475016737")
        self.assertIsNotNone(acc_loaded)
        assert acc_loaded is not None
        self.assertEqual(acc_loaded.total_actions, 1)

        # Nurture Trust Ladder (UNVERIFIED -> WARMING -> MATURE)
        with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as tf:
            nurture_db = tf.name
        nurture = TikTokAccountNurtureEngine(db_path=nurture_db)
        self.assertEqual(nurture.get_account_tier("acc_1"), AccountNurtureTier.UNVERIFIED)
        self.assertFalse(nurture.can_execute_action("acc_1", NurtureActionType.LIKE))
        for _ in range(3):
            nurture.record_clean_dwell_session("acc_1", dwell_seconds=30)
        self.assertEqual(nurture.get_account_tier("acc_1"), AccountNurtureTier.WARMING)
        self.assertTrue(nurture.can_execute_action("acc_1", NurtureActionType.LIKE))
        self.assertFalse(nurture.can_execute_action("acc_1", NurtureActionType.FOLLOW))
        for _ in range(4):
            nurture.record_clean_dwell_session("acc_1", dwell_seconds=30)
        self.assertEqual(nurture.get_account_tier("acc_1"), AccountNurtureTier.MATURE)
        self.assertTrue(nurture.can_execute_action("acc_1", NurtureActionType.FOLLOW))
        nurture.record_challenge_incident("acc_1")
        self.assertEqual(nurture.get_trust_score("acc_1"), 45)

        # 4G/5G Proxy Pool Manager (Sticky session, region affinity, quarantine & IP rotation)
        pool = TikTokProxyPoolManager(strategy=ProxyRotationStrategy.SESSION_STICKY)
        pool.add_proxy(ProxyServerNode(proxy_id="fr_4g_1", host="10.0.0.1", port=8001, region="FR", max_failures=2))
        pool.add_proxy(ProxyServerNode(proxy_id="us_4g_1", host="10.0.0.2", port=8002, region="US", max_failures=2))
        sel_fr = pool.get_proxy(preferred_region="FR", session_key="sess_fr")
        self.assertIsNotNone(sel_fr)
        assert sel_fr is not None
        self.assertEqual(sel_fr.proxy_id, "fr_4g_1")
        pool.record_failure("fr_4g_1")
        pool.record_failure("fr_4g_1")
        self.assertIn("fr_4g_1", pool.quarantined_proxies)
        pool.trigger_ip_rotation("fr_4g_1")
        self.assertIn("fr_4g_1", pool.active_proxies)

        # Batch Orchestrator (Bounded 1..4 workers)
        batch_summary = sdk.batch_orchestrator.execute_batch(
            [
                BatchExecutionTask(account_id="7712092335475016737", username="demo_creator_5481", action_type="feed"),
                BatchExecutionTask(account_id="7712092335475016737", username="demo_creator_5481", action_type="upload_video"),
            ],
            dry_run=True,
        )
        self.assertEqual(batch_summary.total_tasks, 2)
        self.assertEqual(batch_summary.succeeded, 2)

        # Prometheus Telemetry Exporter & SHA-256 Cluster Snapshot
        sdk.telemetry_exporter.record_signature("mobile")
        prom_text = sdk.telemetry_exporter.generate_prometheus_metrics()
        self.assertIn('androiky_tiktok_farm_accounts_total{status="active"}', prom_text)
        self.assertIn('androiky_tiktok_signatures_total{mode="mobile"} 1', prom_text)
        snap = sdk.telemetry_exporter.export_cluster_snapshot()
        self.assertEqual(len(snap["sha256"]), 64)
        self.assertGreaterEqual(sdk.telemetry_exporter.import_cluster_snapshot(snap), 1)

    def test_legacy_cli_compat_and_tictokupload411_adapters(self) -> None:
        import argparse
        import io
        import json
        from contextlib import redirect_stdout
        from src import (
            AUTHENTIC_DEVICE_CATALOG,
            LEGACY_CLI_COMMANDS,
            TikTokCreatorProgramManager,
            TikTokDeviceAccountManager,
            TikTokFirebaseSessionStore,
            TikTokPinnedDevice,
            TikTokVideoUploadOrchestrator,
            VideoPrivacy,
            VideoUploadTask,
            convert_pinned_to_hardware_dna,
            dispatch_legacy_cli_command,
            generate_dynamic_device_id,
            generate_dynamic_install_id,
            register_legacy_cli_subparsers,
            synthesize_device_profile,
        )

        # 1. Verify all 24 legacy CLI subcommands register cleanly
        self.assertEqual(len(LEGACY_CLI_COMMANDS), 24)
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd", required=True)
        register_legacy_cli_subparsers(sub)

        # Test tiktok-sign (web mode)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = dispatch_legacy_cli_command(
                parser.parse_args(["tiktok-sign", "--url", "https://www.tiktok.com/api/post/item_list/?aid=1988", "--mode", "web", "--json"])
            )
        self.assertEqual(rc, 0)
        web_sign_json = json.loads(buf.getvalue())
        self.assertEqual(web_sign_json["mode"], "web")
        self.assertTrue(web_sign_json["x_bogus"].startswith("DFSzsw"))

        # Test tiktok-coherence
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = dispatch_legacy_cli_command(
                parser.parse_args(["tiktok-coherence", "--model", "SM-S928B", "--country", "fr", "--json"])
            )
        self.assertEqual(rc, 0)
        coh_json = json.loads(buf.getvalue())
        self.assertTrue(coh_json["is_coherent"])
        self.assertGreaterEqual(coh_json["total_collectors_simulated"], 212)

        # Test tiktok-bridge
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = dispatch_legacy_cli_command(
                parser.parse_args(["tiktok-bridge", "--cookie", "0123456789abcdef0123456789abcdef", "--json"])
            )
        self.assertEqual(rc, 0)
        br_json = json.loads(buf.getvalue())
        self.assertEqual(br_json["session_id"], "0123456789abcdef0123456789abcdef")
        self.assertIn("INSERT OR REPLACE INTO cookies", br_json["sql_statement"])

        # Test tiktok-creator campaigns & deep-link
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = dispatch_legacy_cli_command(parser.parse_args(["tiktok-creator", "campaigns", "--json"]))
        self.assertEqual(rc, 0)
        camps = json.loads(buf.getvalue())
        self.assertGreaterEqual(len(camps), 3)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = dispatch_legacy_cli_command(parser.parse_args(["tiktok-creator", "deep-link", "--scene", "creator_plus", "--json"]))
        self.assertEqual(rc, 0)
        dl_json = json.loads(buf.getvalue())
        self.assertIn("aweme://lynxview", dl_json["schema"])

        # Test synthesize & config
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = dispatch_legacy_cli_command(parser.parse_args(["synthesize", "--profile-id", "prof-411", "--soc", "SM8650"]))
        self.assertEqual(rc, 0)
        syn_json = json.loads(buf.getvalue())
        self.assertTrue(syn_json["luhn_valid"])

        # 2. Verify D:\TictokUpload411 Python adapters
        self.assertIn("SM-S928B", AUTHENTIC_DEVICE_CATALOG)
        did = generate_dynamic_device_id("seed-411")
        iid = generate_dynamic_install_id("seed-411")
        self.assertEqual(len(did), 19)
        self.assertEqual(len(iid), 19)
        synth = synthesize_device_profile("prof-411", "seed-411", "SM8650")
        self.assertEqual(synth.model, "SM-S928B")
        self.assertGreater(synth.display_metrics.width_px, 0)

        pinned = TikTokPinnedDevice(
            device_id=did,
            install_id=iid,
            openudid=synth.android_id,
            cdid="11111111-2222-4333-8444-555555555555",
            brand=synth.brand,
            model=synth.model,
            sim_country="fr",
        )
        dna = convert_pinned_to_hardware_dna(pinned)
        self.assertEqual(dna.device_model, "SM-S928B")

        # Verify legacy TikTokVideoUploadOrchestrator & VideoUploadTask kwargs used by phone_api_uploader.py
        orch = TikTokVideoUploadOrchestrator(
            session_store=TikTokFirebaseSessionStore(),
            device_manager=TikTokDeviceAccountManager(),
            transport=None,
        )
        task_411 = VideoUploadTask(
            video_path="",
            account_id="acc_411",
            api_key="tt_live_test",
            caption="Legacy Upload Test",
            privacy=VideoPrivacy.PUBLIC,
            chunk_size_bytes=524288,
            dry_run=True,
            video_bytes=b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom",
        )
        res_411 = orch.execute_upload(task_411)
        self.assertTrue(res_411.success)
        self.assertEqual(res_411.error, "")
        self.assertGreaterEqual(res_411.duration_sec, 0.0)

        # Verify TikTokCreatorProgramManager money conversion for creator_stats_service.py
        pm = TikTokCreatorProgramManager()
        dash = pm.parse_dashboard_response(
            {
                "other_income_balance": {"units": 42, "nanos": 500000000},
                "tt_shop_balance": {"units": 10, "nanos": 250000000},
            }
        )
        self.assertAlmostEqual(dash.total_balance_usd, 52.75, places=2)

    def test_upload_parallel_stage0_and_adaptive_2mib_slice_size(self) -> None:
        import time
        from src import (
            TikTokDeviceAccountManager,
            TikTokFirebaseSessionStore,
            TikTokVideoUploadOrchestrator,
            VideoPrivacy,
            VideoUploadTask,
        )
        from src.feature_suites import AUTO_FAST_VIDEO_SLICE_SIZE

        orch = TikTokVideoUploadOrchestrator(
            session_store=TikTokFirebaseSessionStore(),
            device_manager=TikTokDeviceAccountManager(),
            transport=None,
        )
        big_bytes = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + (b"\x01" * (3 * 1024 * 1024))
        task_auto = VideoUploadTask(
            video_path="",
            caption="Adaptive slice speed test",
            privacy=VideoPrivacy.PUBLIC,
            slice_size=0,
            video_bytes=big_bytes,
        )
        seen_threads: list[str] = []
        orig_loader = orch._load_task_video_bytes_and_meta

        def wrapped_loader(t: VideoUploadTask, *, allow_sanitize: bool = True) -> Any:
            import threading

            seen_threads.append(threading.current_thread().name)
            time.sleep(0.02)
            return orig_loader(t, allow_sanitize=allow_sanitize)

        class MockResp:
            def __init__(self, status_code: int, json_data: dict[str, Any]) -> None:
                self.status_code = status_code
                self.json_data = json_data

        orch._load_task_video_bytes_and_meta = wrapped_loader  # type: ignore[method-assign]
        orch.sdk.call_catalog = lambda name, **kwargs: MockResp(  # type: ignore[method-assign]
            200,
            {
                "video_config": {
                    "fileHostName": "vod.tiktokv.com",
                    "authorization2": {
                        "access_key_id": "ak_test",
                        "secret_access_key": "sk_test",
                        "session_token": "st_test",
                        "space_name": "musical.ly",
                    },
                }
            }
            if name == "upload_authkey"
            else {"data": {"aweme": {"aweme_id": "7499999999999999999"}}, "status_code": 0},
        )
        orch.sdk.send_applog_events = lambda *a, **kw: None  # type: ignore[method-assign]

        def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 20.0) -> Any:
            if "ApplyUploadInner" in url:
                return MockResp(
                    200,
                    {
                        "Result": {
                            "InnerUploadAddress": {
                                "UploadNodes": [
                                    {
                                        "Vid": "v24044_test",
                                        "UploadHost": "tos.example.com",
                                        "SessionKey": "skey_1",
                                        "StoreInfos": [{"StoreUri": "tos/v1.mp4", "Auth": "auth_1"}],
                                    }
                                ]
                            }
                        }
                    },
                )
            if "CommitUploadInner" in url:
                return MockResp(200, {"Result": {"Results": [{"Vid": "v24044_test", "VideoMeta": {"Width": 720, "Height": 1280}}]}})
            if "phase=init" in url:
                return MockResp(200, {"code": 2000, "data": {"uploadid": "up_1"}})
            return MockResp(200, {"code": 2000})

        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        res = orch.execute_upload(task_auto, dry_run=False)
        self.assertTrue(res.success, res.error_message)
        self.assertEqual(AUTO_FAST_VIDEO_SLICE_SIZE, 2 * 1024 * 1024)
        self.assertEqual(res.slice_count, 2)
        self.assertIn("sanitize_and_probe", res.stages_completed)
        self.assertTrue(seen_threads and "MainThread" not in seen_threads[0])

    def test_parallel_tos_multipart_over_local_http_and_worker_daemon(self) -> None:
        from contextlib import redirect_stdout
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        from src import TikTokDeviceAccountManager, TikTokFirebaseSessionStore, TikTokVideoUploadOrchestrator, VideoPrivacy, VideoUploadTask
        from src.transport_pipeline import StandardUrllibTransport

        # Verify parse_authkey_response prioritizes videoHostName (VOD /top/v1) before fileHostName
        parsed_auth = TikTokVideoUploadOrchestrator(
            session_store=TikTokFirebaseSessionStore(),
            device_manager=TikTokDeviceAccountManager(),
            transport=None,
        ).sdk.video_uploader.parse_authkey_response(
            {
                "video_config": {
                    "fileHostName": "tos-d-alisg16-up.tiktokcdn.com",
                    "videoHostName": "api-va.tiktokv.com",
                    "authorization2": {"access_key_id": "ak", "secret_access_key": "sk", "session_token": "st"},
                }
            }
        )
        self.assertEqual(parsed_auth.upload_hosts[0], "api-va.tiktokv.com")

        seen_parts: list[tuple[int, str]] = []
        active_lock = threading.Lock()
        active_cnt = [0]
        peak_cnt = [0]
        finish_body: list[bytes] = []

        class MockTosHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                _ = (format, args)

            def do_GET(self) -> None:
                if "ApplyUploadInner" in self.path:
                    payload = json.dumps({
                        "Result": {
                            "InnerUploadAddress": {
                                "UploadNodes": [
                                    {
                                        "Vid": "v24044_http",
                                        "UploadHost": f"127.0.0.1:{self.server.server_port}",
                                        "SessionKey": "skey_http",
                                        "StoreInfos": [{"StoreUri": "tos/v1.mp4", "Auth": "auth_http"}],
                                    }
                                ]
                            }
                        }
                    }).encode("utf-8")
                else:
                    payload = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                if "CommitUploadInner" in self.path:
                    payload = b'{"Result":{"Results":[{"Vid":"v24044_http","VideoMeta":{"Width":720,"Height":1280}}]}}'
                elif "phase=init" in self.path:
                    payload = b'{"code":2000,"data":{"uploadid":"up_http_1"}}'
                elif "phase=transfer" in self.path:
                    with active_lock:
                        active_cnt[0] += 1
                        peak_cnt[0] = max(peak_cnt[0], active_cnt[0])
                    try:
                        import time

                        time.sleep(0.03)
                        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                        pnum = int(q["part_number"][0])
                        with active_lock:
                            seen_parts.append((pnum, self.headers.get("X-Upload-Content-CRC32", "")))
                    finally:
                        with active_lock:
                            active_cnt[0] -= 1
                    payload = b'{"code":2000}'
                elif "phase=finish" in self.path:
                    finish_body.append(raw)
                    payload = b'{"code":2000}'
                else:
                    payload = b'{"code":2000}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        import io
        import json
        import urllib.parse
        from src.sdk import _build_cli_parser, _run_worker_daemon

        server = ThreadingHTTPServer(("127.0.0.1", 0), MockTosHandler)
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()
        try:
            port = server.server_address[1]
            orch = TikTokVideoUploadOrchestrator(
                session_store=TikTokFirebaseSessionStore(),
                device_manager=TikTokDeviceAccountManager(),
                transport=None,
            )

            class LocalHttpTransport(StandardUrllibTransport):
                def execute_prepared(self, prepared: dict[str, Any], timeout: float = 15.0) -> Any:
                    u = str(prepared["url"]).replace("https://", "http://")
                    return self.send(
                        method=str(prepared["method"]),
                        url=u,
                        headers=dict(prepared["headers"]),
                        body=prepared.get("body"),
                        timeout=timeout,
                    )

                def clone_for_worker(self, *, min_timeout: float = 120.0) -> Any:
                    return LocalHttpTransport(proxy_url=self.proxy_url)

            class MockResp:
                def __init__(self, status_code: int, json_data: dict[str, Any]) -> None:
                    self.status_code = status_code
                    self.json_data = json_data

            orch.sdk.client.transport = LocalHttpTransport()
            orch.sdk.send_applog_events = lambda *a, **kw: None  # type: ignore[method-assign]

            def mock_catalog(name: str, **kwargs: Any) -> MockResp:
                if name == "upload_authkey":
                    return MockResp(
                        200,
                        {
                            "video_config": {
                                "fileHostName": f"127.0.0.1:{port}",
                                "authorization2": {
                                    "access_key_id": "ak_test",
                                    "secret_access_key": "sk_test",
                                    "session_token": "st_test",
                                    "space_name": "musical.ly",
                                },
                            }
                        },
                    )
                return MockResp(200, {"data": {"aweme": {"aweme_id": "7533333333333333333"}}, "status_code": 0})

            orch.sdk.call_catalog = mock_catalog  # type: ignore[method-assign]
            payload_5m = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + (b"\x02" * (5 * 1024 * 1024))
            res = orch.execute_upload(
                VideoUploadTask(
                    video_path="",
                    caption="Parallel HTTP slices",
                    privacy=VideoPrivacy.PUBLIC,
                    slice_size=0,
                    video_bytes=payload_5m,
                ),
                dry_run=False,
            )
            self.assertTrue(res.success, res.error_message)
            self.assertEqual(res.slice_count, 3)
            self.assertGreaterEqual(peak_cnt[0], 2, f"expected >=2 concurrent TOS slice workers, got {peak_cnt[0]}")
            self.assertEqual(len(seen_parts), 3)
            fin_tokens = finish_body[0].decode("utf-8").split(",")
            self.assertEqual([int(t.split(":")[0]) for t in fin_tokens], [1, 2, 3])
        finally:
            server.shutdown()
            server.server_close()

        # Verify worker-daemon executes multiple JSONL commands sequentially in 1 warm Python process
        import sys

        in_buf = io.StringIO(
            json.dumps({"args": ["upload-video", "--caption", "w1", "--slice-size", "2097152"]}) + "\n"
            + json.dumps({"args": ["upload-video", "--caption", "w2"]}) + "\n"
        )
        out_buf = io.StringIO()
        orig_stdin = sys.stdin
        try:
            sys.stdin = in_buf
            with redirect_stdout(out_buf):
                rc = _run_worker_daemon(_build_cli_parser())
        finally:
            sys.stdin = orig_stdin
        self.assertEqual(rc, 0)
        lines = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(lines[0], {"ready": True})
        self.assertEqual(lines[1]["exit_code"], 0)
        self.assertEqual(lines[2]["exit_code"], 0)
        self.assertTrue(json.loads(lines[1]["stdout"])["success"])
        self.assertTrue(json.loads(lines[2]["stdout"])["success"])


if __name__ == "__main__":
    unittest.main()
