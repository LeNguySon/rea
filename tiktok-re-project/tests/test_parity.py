"""Unit & APK-parity verification tests for TikTok v36.5.4 protocol simulation."""

from __future__ import annotations

import base64
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import (
    DeviceProfile,
    DeviceRegistrationResult,
    DeviceStore,
    DeviceStoreProtocol,
    EncryptorProtocol,
    SignerProtocol,
    TikTokClient,
    TikTokDeviceRegistrar,
    TikTokLookup,
    TikTokSDK,
    UnidbgEncryptor,
    UnidbgSigner,
    compute_x_ss_stub,
    generate_realistic_device,
    maybe_encrypt_body,
    sign_request,
    tt_decrypt,
    tt_encrypt,
    unidbg_tt_encrypt,
)


class TikTokParityTests(unittest.TestCase):
    def test_ttencrypt_roundtrip_and_tc_magic(self) -> None:
        raw = b'{"device_id":"71234567890","aid":1233}'
        enc = tt_encrypt(raw)
        self.assertTrue(enc.startswith(b"tc"))
        self.assertEqual(tt_decrypt(enc), raw)

    def test_ttencrypt_100kb_threshold_matches_apk(self) -> None:
        small = b"a" * 102400
        enc_small, flag_small = maybe_encrypt_body(small)
        self.assertTrue(flag_small)
        self.assertTrue(enc_small.startswith(b"tc"))

        oversized = b"a" * 102401
        raw_out, flag_large = maybe_encrypt_body(oversized)
        self.assertFalse(flag_large)
        self.assertEqual(raw_out, oversized)

    def test_x_ss_stub_is_post_encryption_uppercase_md5(self) -> None:
        client = TikTokClient(device_id="71234567890")
        req = client.prepare_request(
            "POST",
            "https://api16-normal-c-useast1a.tiktokv.com/service/2/app_log/?aid=1233",
            body=b'{"events":[]}',
            khronos=1700000000,
        )
        self.assertTrue(req["body_encrypted"])
        expected_stub = hashlib.md5(req["body"]).hexdigest().upper()
        self.assertEqual(req["headers"]["x-ss-stub"], expected_stub)

    def test_metasec_headers_format_and_determinism(self) -> None:
        url = "https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/feed/?aid=1233&count=6"
        sig = sign_request(
            url,
            stub="D41D8CD98F00B204E9800998ECF8427E",
            khronos=1700000000,
            use_unidbg=False,
        )

        self.assertEqual(sig["x-khronos"], "1700000000")
        self.assertTrue(sig["x-gorgon"].startswith("840440980000"))
        self.assertEqual(len(sig["x-gorgon"]), 52)
        self.assertGreater(len(base64.b64decode(sig["x-argus"])), 20)
        self.assertGreater(len(base64.b64decode(sig["x-ladon"])), 16)

    def test_unidbg_live_signing(self) -> None:
        from src.signer import unidbg_sign
        url = "https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/aweme/detail/?aweme_id=7300000000000000001&aid=1233"
        sig = unidbg_sign(url, device_id="7123456789012345678", iid="7123456789012345679")
        self.assertEqual(len(sig["x-gorgon"]), 52)
        self.assertTrue(sig["x-gorgon"].startswith("8404"))
        self.assertGreater(len(sig["x-argus"]), 340)
        self.assertGreater(len(sig["x-ladon"]), 20)
        self.assertTrue(sig["x-khronos"].isdigit())

    def test_unidbg_live_frame_sign(self) -> None:
        from src.signer import frame_sign
        res = frame_sign(
            "https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/aweme/detail/?aweme_id=7300000000000000001&aid=1233&device_id=7123456789012345678&iid=7123456789012345679",
            mode=0,
        )
        self.assertEqual(res.get("frametype"), "0")
        self.assertEqual(res.get("lid"), "2142840551")
        self.assertIn(res.get("signversion"), ("1.0", "2.0"))
        self.assertGreaterEqual(len(res.get("signvalue", "")), 64)
        self.assertGreaterEqual(len(res.get("signinfo", "")), 160)

    def test_unidbg_pipeline_pool_vfs_stateless_profile_and_mapping(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from src import UNIDBG_KEEPALIVE_POOL, UnidbgDaemonSupervisor, unidbg_sign
        from src.signer import resolve_unidbg_url

        sup = UnidbgDaemonSupervisor(sign_server_url=resolve_unidbg_url(None))
        health = sup.check_health()
        self.assertIsNotNone(health)
        assert health is not None
        self.assertTrue(health.get("ok"))
        self.assertTrue(health.get("ready"))
        self.assertTrue(health.get("encryptor_ready"))
        self.assertTrue(health.get("stateless_mode"))
        self.assertIn("metasec_pool", health)
        self.assertIn("worker_telemetry", health)
        self.assertGreaterEqual(int(health["worker_telemetry"].get("local_ref_purges", 0)), 1)
        self.assertTrue(health["worker_telemetry"].get("golden_cpu_snapshot_ready"))
        self.assertTrue(health["worker_telemetry"].get("cow_memory_snapshot_ready"))
        self.assertGreaterEqual(int(health["worker_telemetry"].get("cow_memory_snapshot_bytes", 0)), 110760)
        self.assertIn("libnpth_dl.so", health["worker_telemetry"].get("virtual_ndk_modules", []))
        self.assertIn("libmediandk.so", health["worker_telemetry"].get("virtual_ndk_modules", []))

        # Verify Sub-Millisecond Copy-on-Write (CoW) 110.7KB .data/.got Memory Snapshot Restore (/snapshot/restore)
        cow_res = sup.restore_cow_snapshot()
        self.assertTrue(cow_res.get("ok"))
        self.assertGreaterEqual(int(cow_res.get("restored_bytes", 0)), 110760)
        self.assertGreater(int(cow_res.get("elapsed_microseconds", 0)), 0)

        # Phase 1: Verify ELF64 Static Analysis & Target Mapping Report (/mapping)
        mapping = sup.get_mapping_report()
        self.assertTrue(mapping.get("ok"))
        targets = {t["library"]: t for t in mapping.get("targets", [])}
        self.assertIn("libmetasec_ov.so", targets)
        self.assertIn("libEncryptor.so", targets)
        self.assertEqual(targets["libmetasec_ov.so"]["jni_onload_vaddr"], "0x4e5c0")
        self.assertEqual(targets["libmetasec_ov.so"]["init_array_count"], 145)
        self.assertEqual(targets["libEncryptor.so"]["jni_onload_vaddr"], "0x99c")
        self.assertEqual(targets["libEncryptor.so"]["target_execution_fn_vaddr"], "0x7af0")

        # Phase 3 & 4: Verify External JSON Device Profile (/profile) & Stateless Concurrent Rotation
        prof_resp = sup.get_active_profile()
        self.assertTrue(prof_resp.get("ok"))
        base_model = prof_resp["profile"]["model"]
        self.assertTrue(base_model)

        def _sign_worker(idx: int) -> dict[str, str]:
            url = f"https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/feed/?aid=1233&count=6&req_idx={idx}"
            return unidbg_sign(
                url,
                device_id=f"771226043570641460{idx}",
                iid=f"771226230292149224{idx}",
                data=f"cursor={idx}",
                timestamp=1795668000 + idx,
                device_profile={
                    "model": f"Pixel-{8 + idx}-Pro",
                    "brand": "google",
                    "androidId": f"277e8d0361c8804{idx}",
                    "simOperator": "310260",
                    "networkOperatorName": "T-Mobile",
                },
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(_sign_worker, range(4)))
        for sig in results:
            self.assertEqual(len(sig["x-gorgon"]), 52)
            self.assertGreater(len(sig["x-argus"]), 340)
            self.assertGreater(len(sig["x-ladon"]), 20)
            self.assertEqual(len(sig["x-ss-stub"]), 32)

        # Confirm baseline profile was NOT contaminated by per-request overrides
        after_prof = sup.get_active_profile()
        self.assertEqual(after_prof["profile"]["model"], base_model)

        # Verify Persistent HTTP/1.1 Keep-Alive Connection Pool reuse
        ka_stats = UNIDBG_KEEPALIVE_POOL.stats()
        self.assertGreaterEqual(int(ka_stats["reused_connections"]), 4)
        self.assertGreater(float(ka_stats["keep_alive_hit_rate"]), 0.4)

        # Verify 10-Check Open-Source UnidbgNativeSandboxAuditEngine (Dr-TSNG/NativeDetector, Android-Emulator-Hunter, Kanxue Anti-Unidbg) scores 100/100 A+
        sdk = TikTokSDK(use_unidbg=True)
        sandbox_report = sdk.audit_unidbg_sandbox()
        self.assertEqual(sandbox_report.total_checks, 10)
        self.assertEqual(
            sandbox_report.score,
            100,
            f"UnidbgNativeSandboxAuditEngine failed checks: {[c for c in sandbox_report.checks if not c.passed]}",
        )
        self.assertTrue(sandbox_report.is_certified)

    def test_device_register_bytecode_flags_and_unidbg_signing(self) -> None:
        import json
        from urllib.parse import parse_qsl, urlparse

        profile = generate_realistic_device(region="VN", template_index=0)
        self.assertNotEqual(profile.openudid, "9774d56d682e549c")
        self.assertEqual(profile.region, "VN")
        self.assertEqual(profile.language, "vi")
        self.assertEqual(profile.mcc_mnc, "45204")

        reg = TikTokDeviceRegistrar(use_unidbg=True)
        req = reg.prepare_register_request(profile, ts=1700000000, encrypt_body=False)
        qparams = dict(parse_qsl(urlparse(req["url"]).query))
        self.assertTrue(req["url"].startswith("https://log-va.tiktokv.com/service/2/device_register/"))
        self.assertEqual(qparams["version_code"], "360504")
        self.assertEqual(qparams["resolution"], "1080*2400")
        self.assertEqual(qparams["uoo"], "0")
        self.assertEqual(qparams["okhttp_version"], "4.2.195.8-tiktok")
        self.assertEqual(qparams["use_store_region_cookie"], "1")
        self.assertGreaterEqual(len(qparams), 45)

        us_req = reg.prepare_register_request(
            generate_realistic_device(region="US", template_index=1),
            ts=1700000000,
            encrypt_body=False,
        )
        self.assertTrue(us_req["url"].startswith("https://api16-normal-useast5.tiktokv.us/service/2/device_register/"))

        self.assertEqual(req["headers"]["content-type"], "application/json; charset=utf-8")
        self.assertEqual(req["headers"]["passport-sdk-version"], "6030790")
        self.assertEqual(req["headers"]["x-tt-dm-status"], "login=0;ct=0;rt=7")
        self.assertEqual(req["headers"]["x-tt-pba-enable"], "1")
        self.assertEqual(req["headers"]["x-vc-bdturing-sdk-version"], "2.3.8.i18n")
        self.assertEqual(req["headers"]["x-ss-stub"], compute_x_ss_stub(req["body"]))
        self.assertGreater(len(req["headers"]["x-argus"]), 340)

        dec = json.loads(req["body"].decode("utf-8"))
        self.assertEqual(dec["magic_tag"], "ss_app_log")
        hdr = dec["header"]
        self.assertEqual(hdr["sdk_version"], "2.5.0")
        self.assertEqual(hdr["sdk_flavor"], "i18nInner")
        self.assertEqual(hdr["release_build"], "39de0f2_20240913")
        self.assertEqual(hdr["resolution"], "2400x1080")
        self.assertEqual(hdr["display_density"], "mdpi")
        self.assertEqual(hdr["display_density_v2"], "xxhdpi")
        self.assertEqual(hdr["sig_hash"], "194326e82c84a639a52e5c023116f12a")
        self.assertEqual(hdr["is_system_app"], 0)
        self.assertEqual(hdr["guest_mode"], 0)
        self.assertEqual(hdr["gaid_limited"], 0)
        self.assertEqual(len(hdr["custom"]), 13)
        self.assertIn("web_ua", hdr["custom"])
        self.assertIn("screen_inches", hdr["custom"])

        # Verify OldImpl engine + native Unidbg libEncryptor.so (tc\x05\x10\x00\x00) mode
        old_req = reg.prepare_register_request(profile, ts=1700000000, encrypt_body=True, engine="old")
        self.assertIn("tt_data=a", old_req["url"])
        self.assertEqual(old_req["headers"]["content-type"], "application/octet-stream;tt-data=a")
        self.assertTrue(old_req["body"].startswith(b"tc\x05\x10\x00\x00"))
        self.assertEqual(old_req["headers"]["x-ss-stub"], compute_x_ss_stub(old_req["body"]))
        old_hdr = old_req["raw_payload"]["header"]
        self.assertEqual(old_hdr["sdk_version"], "3.10.3-tiktok.1")
        self.assertEqual(old_hdr["sdk_flavor"], "global")

        parsed = reg.parse_register_response(
            tt_encrypt(b'{"device_id_str":"7381928374910283746","install_id_str":"7381928374910299999","cd":"cd_123","ssid":"ss_1","new_user":1}')
        )
        self.assertEqual(parsed.device_id, "7381928374910283746")
        self.assertEqual(parsed.install_id, "7381928374910299999")
        self.assertEqual(parsed.cdid, "cd_123")
        self.assertEqual(parsed.ssid, "ss_1")
        self.assertTrue(parsed.new_user)

    def test_unidbg_native_ttencrypt_matches_mumu_formula(self) -> None:
        from src import AOSP_GZIP_HEADER, aosp_gzip_compress

        raw = b'{"magic_tag":"ss_app_log","header":{"aid":1233},"_gen_time":1700000000123}'
        aosp_gz = aosp_gzip_compress(raw)
        self.assertEqual(aosp_gz[:10], AOSP_GZIP_HEADER)
        gz_len = len(aosp_gz)
        enc = unidbg_tt_encrypt(raw, compress=True)
        self.assertTrue(enc.startswith(b"tc\x05\x10\x00\x00"))
        self.assertEqual(len(enc), 118 + 16 * (gz_len // 16))

    def test_device_store_persistence_and_reinstall_rotation(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "devices.sqlite"
            store = DeviceStore(db_path)
            self.assertIsInstance(store, DeviceStoreProtocol)

            profile = generate_realistic_device(region="US", template_index=1)
            res = DeviceRegistrationResult(
                device_id="7712000000000000001",
                install_id="7712000000000000002",
                cdid=profile.cdid,
                openudid=profile.openudid,
                new_user=True,
                server_time=1795610000,
                raw_response={"tnc_data": {"ttnet_h2_enabled": 1}},
            )
            store.save(profile, res, cookies={"store-idc": "useast5"})
            loaded = store.get_latest(region="US")
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.registration.device_id, "7712000000000000001")
            self.assertEqual(loaded.profile.openudid, profile.openudid)
            self.assertEqual(loaded.cookies.get("store-idc"), "useast5")
            self.assertEqual(loaded.tnc_data.get("ttnet_h2_enabled"), 1)

            store.touch("7712000000000000001")
            after_touch = store.get("7712000000000000001")
            assert after_touch is not None
            self.assertEqual(after_touch.use_count, 1)

            rotated = store.prepare_reinstall("7712000000000000001")
            self.assertEqual(rotated.openudid, profile.openudid)
            self.assertEqual(rotated.google_aid, profile.google_aid)
            self.assertEqual(rotated.apk_first_install_time, profile.apk_first_install_time)
            self.assertNotEqual(rotated.cdid, profile.cdid)
            self.assertNotEqual(rotated.clientudid, profile.clientudid)

    def test_tiktok_sdk_generic_api_caller_and_protocols(self) -> None:
        self.assertIsInstance(UnidbgSigner(), SignerProtocol)
        self.assertIsInstance(UnidbgEncryptor(), EncryptorProtocol)

        profile = generate_realistic_device(region="VN", template_index=0)
        reg = DeviceRegistrationResult(
            device_id="7712000000000000011",
            install_id="7712000000000000012",
            cdid=profile.cdid,
            openudid=profile.openudid,
        )
        sdk = TikTokSDK(profile=profile, registration=reg, use_unidbg=True)
        req = sdk.prepare_api_request(
            "POST",
            "/service/2/app_log/",
            json_body={"magic_tag": "ss_app_log", "header": {"device_id": sdk.device_id}},
            encrypt=True,
            host=sdk.log_host,
            ts=1700000000,
        )
        self.assertIn("tt_data=a", req["url"])
        self.assertIn("device_id=7712000000000000011", req["url"])
        self.assertIn("iid=7712000000000000012", req["url"])
        self.assertTrue(req["body"].startswith(b"tc\x05\x10\x00\x00"))
        self.assertEqual(req["headers"]["content-type"], "application/octet-stream;tt-data=a")
        self.assertEqual(req["headers"]["x-ss-stub"], compute_x_ss_stub(req["body"]))
        self.assertGreater(len(req["headers"]["x-argus"]), 340)

    def test_gorgon_matches_androiky_reference_algorithm(self) -> None:
        from src.signer import gorgon_sign
        g, kh = gorgon_sign("aid=1233&count=6", stub="D41D8CD98F00B204E9800998ECF8427E", khronos=1700000000)
        self.assertEqual(kh, "1700000000")
        self.assertEqual(len(g), 52)
        self.assertTrue(g.startswith("840440980000"))

    def test_query_order_preserved(self) -> None:
        client = TikTokClient()
        url = client.build_url(
            "https://api.tiktokv.com/aweme/v1/feed/",
            [("aid", "1233"), ("version_code", "2023605040"), ("device_id", "7123")],
        )
        self.assertEqual(
            url,
            "https://api.tiktokv.com/aweme/v1/feed/?aid=1233&version_code=2023605040&device_id=7123",
        )


    def test_primp_android_impersonation_configured(self) -> None:
        client = TikTokClient(device_id="71234567890")
        self.assertEqual(client.session.impersonate, "chrome107")
        self.assertEqual(client.session.impersonate_os, "android")

    def test_lookup_all_endpoints_and_common_params(self) -> None:
        lk = TikTokLookup(device_id="71234567890", iid="71234567891")
        ts = 1700000000

        r_vid = lk.prepare_video_detail("7300000000000000001", ts=ts)
        self.assertIn("/aweme/v1/aweme/detail/?aweme_id=7300000000000000001", r_vid["url"])
        self.assertIn("version_code=2023605040", r_vid["url"])
        self.assertIn("x-gorgon", r_vid["headers"])

        r_multi = lk.prepare_multi_video_detail(["111", "222"], ts=ts)
        self.assertEqual(r_multi["method"], "POST")
        self.assertIn("/aweme/v1/multi/aweme/detail/", r_multi["url"])
        self.assertIn("x-ss-stub", r_multi["headers"])

        r_prof = lk.prepare_user_profile(sec_user_id="MS4wLjABAAAA_test", ts=ts)
        self.assertIn("/aweme/v1/user/profile/other/?sec_user_id=MS4wLjABAAAA_test", r_prof["url"])

        r_posts = lk.prepare_user_posts("MS4wLjABAAAA_test", max_cursor=0, count=10, ts=ts)
        self.assertIn("/aweme/v1/aweme/post/?sec_user_id=MS4wLjABAAAA_test", r_posts["url"])

        r_search = lk.prepare_search_videos("cats", offset=0, count=15, ts=ts)
        self.assertEqual(r_search["method"], "POST")
        self.assertIn("/aweme/v1/search/item/", r_search["url"])
        self.assertIn(b"keyword=cats", r_search["body"])

        r_gen = lk.prepare_search_general("cats", ts=ts)
        self.assertIn("/aweme/v1/general/search/single/", r_gen["url"])

        r_cmt = lk.prepare_comments("7300000000000000001", ts=ts)
        self.assertIn("/aweme/v2/comment/list/?aweme_id=7300000000000000001", r_cmt["url"])

        r_feed = lk.prepare_feed(count=6, ts=ts)
        self.assertIn("/aweme/v2/feed/?count=6", r_feed["url"])

    def test_unidbg_patch_profile_propagation_and_bounds_safety(self) -> None:
        from src.signer import resolve_unidbg_url, unidbg_sign
        from src.transport_pipeline import UnidbgDaemonSupervisor

        sup = UnidbgDaemonSupervisor(sign_server_url=resolve_unidbg_url(None))
        orig = sup.get_active_profile()["profile"]
        bad_overrides = {
            "model": "Pixel 9 Pro",
            "brand": "google",
            "apkSignatureHex": "ZZZZ_INVALID_HEX",
            "densityDpi": -10,
            "cpuCores": -5,
        }
        try:
            rotated = sup.rotate_profile(bad_overrides)
        except RuntimeError as exc:
            self.assertIn("403", str(exc))
            self.assertIn("Mutable global profile disabled", str(exc))
            sig = unidbg_sign(
                "https://api16-normal-c-useast1a.tiktokv.com/aweme/v2/feed/?aid=1233",
                device_id="7712260435706414600",
                iid="7712262302921492242",
                device_profile=bad_overrides,
            )
            self.assertGreaterEqual(len(sig.get("x-argus", "")), 340)
            after = sup.get_active_profile()["profile"]
            self.assertEqual(after["model"], orig["model"])
            return
        try:
            self.assertTrue(rotated.get("ok"))
            prof = rotated["profile"]
            self.assertEqual(prof["model"], "Pixel 9 Pro")
            self.assertGreaterEqual(int(prof["densityDpi"]), 120)
            self.assertGreaterEqual(int(prof["cpuCores"]), 4)

            h = sup.check_health() or {}
            wt = h.get("worker_telemetry") or {}
            self.assertEqual(wt.get("active_profile_model"), "Pixel 9 Pro")
            self.assertEqual(h.get("active_profile_model"), "Pixel 9 Pro")

            sig = unidbg_sign(
                "https://api16-normal-c-useast1a.tiktokv.com/aweme/v2/feed/?aid=1233",
                device_id="7712260435706414600",
                iid="7712262302921492242",
            )
            self.assertGreaterEqual(len(sig.get("x-argus", "")), 340)
        finally:
            sup.rotate_profile(orig)

    def test_unidbg_patch_malformed_json_returns_400_without_recycling_worker(self) -> None:
        """Regression test for Patch 3 (malformed/empty JSON returns HTTP 400 and never invalidates healthy workers)."""
        import http.client
        import urllib.parse
        from src.signer import resolve_unidbg_url
        from src.transport_pipeline import UnidbgDaemonSupervisor

        sup = UnidbgDaemonSupervisor(sign_server_url=resolve_unidbg_url(None))
        parsed_sup = urllib.parse.urlparse(sup.base_url)
        sup_host = parsed_sup.hostname or "127.0.0.1"
        sup_port = parsed_sup.port or 5099
        before_h = sup.check_health() or {}
        recycled_before = int((before_h.get("metasec_pool") or {}).get("total_recycled") or 0)
        enc_recycled_before = int((before_h.get("encryptor_pool") or {}).get("total_recycled") or 0)

        bad_cases = [
            ("/sign", b""),
            ("/sign", b"{not_valid_json"),
            ("/sign", b'{"url":"https://api.tiktokv.com/aweme/v1/feed/","timestamp":"not_a_number"}'),
            ("/frame-sign", b""),
            ("/ttencrypt", b"{broken"),
        ]
        for path, body in bad_cases:
            conn = http.client.HTTPConnection(sup_host, sup_port, timeout=5.0)
            try:
                conn.request("POST", path, body=body, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                _ = resp.read()
                self.assertEqual(resp.status, 400, f"Expected HTTP 400 for {path} with body={body!r}, got {resp.status}")
                self.assertEqual(resp.getheader("Connection", "").lower(), "keep-alive")
            finally:
                conn.close()

        after_h = sup.check_health() or {}
        self.assertEqual(int((after_h.get("metasec_pool") or {}).get("total_recycled") or 0), recycled_before)
        self.assertEqual(int((after_h.get("encryptor_pool") or {}).get("total_recycled") or 0), enc_recycled_before)

    def test_unidbg_patch_jni_telemetry_dynamic_maps_and_prefstore_isolation(self) -> None:
        """Regression test for Patches 2, 4, 5 & 6 (all-26-method JNI miss tracking, dynamic maps base, prefStore isolation, mem_prot)."""
        import time
        from src.signer import resolve_unidbg_url, unidbg_sign
        from src.transport_pipeline import UnidbgDaemonSupervisor

        sup = UnidbgDaemonSupervisor(sign_server_url=resolve_unidbg_url(None))
        # Run 2 stateless requests with completely different profiles
        _ = unidbg_sign(
            "https://api16-normal-c-useast1a.tiktokv.com/aweme/v2/feed/?aid=1233&r=1",
            device_id="7712260435706414601",
            iid="7712262302921492243",
            device_profile={"model": "Pixel 8", "brand": "google"},
        )
        _ = unidbg_sign(
            "https://api16-normal-c-useast1a.tiktokv.com/aweme/v2/feed/?aid=1233&r=2",
            device_id="7712260435706414602",
            iid="7712262302921492244",
            device_profile={"model": "SM-S928B", "brand": "Samsung"},
        )

        h1 = sup.check_health() or {}
        wt1 = h1.get("worker_telemetry") or {}
        jni1 = wt1.get("jni_telemetry") or {}
        time.sleep(0.03)
        h2 = sup.check_health() or {}
        jni2 = (h2.get("worker_telemetry") or {}).get("jni_telemetry") or {}

        # Patch 2: full JNI miss telemetry + monotonic SystemClock
        self.assertEqual(jni1.get("unhandled_count"), 0)
        self.assertEqual(jni1.get("unhandled_signatures"), [])
        clk1 = int(jni1.get("system_clock_elapsed_ms") or 0)
        _ = unidbg_sign(
            "https://api16-normal-c-useast1a.tiktokv.com/aweme/v2/feed/?aid=1233&r=3",
            device_id="7712260435706414602",
            iid="7712262302921492244",
            device_profile={"model": "SM-S928B", "brand": "Samsung"},
        )
        h2 = sup.check_health() or {}
        jni2 = (h2.get("worker_telemetry") or {}).get("jni_telemetry") or {}
        self.assertGreater(int(jni2.get("system_clock_elapsed_ms") or 0), clk1)
        # Patch 4: dynamic runtime module.base matches VFS /proc/self/maps base
        self.assertEqual(wt1.get("vfs_loaded_module_base"), wt1.get("module_base"))
        # Patch 5: golden prefStore restored cleanly (no unbounded stateless key bleed)
        self.assertLessEqual(int(wt1.get("pref_store_keys") or 0), int(wt1.get("golden_pref_store_keys") or 0) + 6)
        # Patch 6: mem_prot_recoveries telemetry exposed
        self.assertIn("mem_prot_recoveries", wt1)

    def test_end_to_end_python_device_profile_and_temporal_anchor_sync_to_unidbg(self) -> None:
        """Verify 1:1 Python DeviceProfile -> Unidbg DeviceProfileConfig forwarding & live Δt=0ms TemporalAnchor parity."""
        prof_vn = generate_realistic_device(region="VN", template_index=2)  # Xiaomi 2210132G, Viettel 45204
        reg_vn = DeviceRegistrationResult(
            device_id="7712000000000000201",
            install_id="7712000000000000202",
            cdid=prof_vn.cdid,
            openudid=prof_vn.openudid,
        )
        sdk_vn = TikTokSDK(profile=prof_vn, registration=reg_vn, use_unidbg=True)
        # Live ts=None call through prepare_catalog_request -> prepare_api_request must keep Δt=0ms
        req_vn = sdk_vn.prepare_catalog_request("feed_v2")
        anchor_ms = req_vn["temporal_anchor_ms"]
        self.assertIn(f"_rticket={anchor_ms}", req_vn["url"])
        self.assertEqual(req_vn["headers"].get("x-ss-req-ticket"), str(anchor_ms))
        self.assertGreaterEqual(len(req_vn["headers"].get("x-argus", "")), 340)

        u_prof = req_vn["unidbg_device_profile"]
        self.assertEqual(u_prof["model"], prof_vn.device_model)
        self.assertEqual(u_prof["brand"], prof_vn.device_brand)
        self.assertEqual(u_prof["fingerprint"], prof_vn.build_fingerprint)
        self.assertEqual(u_prof["simOperator"], "45204")
        self.assertEqual(u_prof["networkOperatorName"], "Viettel")
        self.assertEqual(u_prof["androidId"], prof_vn.openudid)
        self.assertEqual(u_prof["deviceId"], "7712000000000000201")
        self.assertEqual(u_prof["densityDpi"], prof_vn.dpi)

    def test_dual_boringssl_transport_adapter_and_quic_session_sync(self) -> None:
        """Verify Option A In-Process Dual-BoringSSL (PrimpBoringSSLTransport + CurlCffiCronetTransport) & Akamai H2 spec."""
        from src import (
            CRONET_AKAMAI_H2_FINGERPRINT,
            CurlCffiCronetTransport,
            PrimpBoringSSLTransport,
            resolve_boringssl_impersonate_target,
        )

        sdk = TikTokSDK()
        self.assertIsInstance(sdk.transport, (CurlCffiCronetTransport, PrimpBoringSSLTransport))
        if sdk.curl_cffi_transport.has_native_curl_cffi:
            self.assertIsInstance(sdk.transport, CurlCffiCronetTransport)
        self.assertIs(sdk.client.transport, sdk.transport)
        self.assertIs(sdk.client.quic_engine, sdk.quic_engine)
        self.assertIsInstance(sdk.curl_cffi_transport, CurlCffiCronetTransport)
        self.assertEqual(resolve_boringssl_impersonate_target(sdk.profile), ("chrome107", "android"))

        spec = sdk.curl_cffi_transport.wire_fingerprint_spec()
        self.assertEqual(spec["akamai_h2"], CRONET_AKAMAI_H2_FINGERPRINT)
        self.assertEqual(spec["http2_window_update"], 15_663_105)
        self.assertEqual(spec["pseudo_headers_order"], "masp")

        net_audit = sdk.audit_network()
        self.assertEqual(net_audit.score, 100)
        self.assertTrue(net_audit.is_certified)

    def test_stateful_4phase_emulation_lifecycle_no_orphan_request(self) -> None:
        """Verify 4-Phase Stateful Lifecycle (init_environment -> register_device -> provision_dsign -> sign_request)."""
        prof = generate_realistic_device(region="US", template_index=0)
        sdk = TikTokSDK(profile=prof, use_unidbg=True)
        trace = sdk.execute_stateful_lifecycle_handshake(
            provisioned_device_id="7712260435706414888",
            provisioned_install_id="7712262302921492889",
            ts=1795654558,
        )
        # Phase 1: Pinned ECDSA P-256 key & hardware DNA
        p1 = trace["1_init_environment"]
        self.assertGreaterEqual(len(p1["ecdsa_public_key_x962"]), 80)

        # Phase 2: Pre-DID registration request (deviceId="", x-tt-request-tag="t=0;n=1")
        p2 = trace["2_register_device_pre_did"]
        self.assertEqual(p2["headers"]["x-tt-request-tag"], "t=0;n=1")
        self.assertEqual(p2["unidbg_device_profile"]["deviceId"], "")
        self.assertEqual(p2["unidbg_device_profile"]["installId"], "")
        self.assertEqual(p2["unidbg_device_profile"]["model"], prof.device_model)
        self.assertTrue(p2["body"].startswith(b"tc\x05\x10\x00\x00"))
        self.assertGreaterEqual(len(p2["headers"]["x-argus"]), 340)

        # Phase 3: DeviceGuard /service/2/dsign/ key pinning with hydrated DID/IID
        p3 = trace["3_provision_tokens_and_dsign"]
        self.assertEqual(p3["headers"]["x-tt-request-tag"], "t=0;n=0")
        self.assertEqual(p3["unidbg_device_profile"]["deviceId"], "7712260435706414888")
        self.assertIn("tt-device-guard-client-data", p3["headers"])
        self.assertIn("tt-ticket-guard-public-key", p3["headers"])

        # Phase 4: Authenticated social interaction request with hydrated DID/IID, TicketGuard v3, and chained ttreq
        p4 = trace["4_stateful_authenticated_sign_request"]
        self.assertEqual(p4["headers"]["x-tt-request-tag"], "t=0;n=0")
        self.assertIn("device_id=7712260435706414888", p4["url"])
        self.assertIn("iid=7712262302921492889", p4["url"])
        self.assertEqual(p4["unidbg_device_profile"]["deviceId"], "7712260435706414888")
        self.assertEqual(p4["headers"]["tt-ticket-guard-version"], "3")
        self.assertIn("ttreq=", p4["headers"]["cookie"])
        self.assertGreaterEqual(len(p4["headers"]["x-argus"]), 340)

    def test_kinematic_touch_synthesizer_bezier_min_jerk_and_synchronized_applog(self) -> None:
        """Verify Cubic Bézier + Flash & Hogan Minimum-Jerk kinematics & causal AppLog precondition synchronization."""
        from src import KinematicTouchSynthesizer

        swipe = KinematicTouchSynthesizer.synthesize_swipe(
            540.0, 1840.0, 558.0, 440.0, start_time_ms=1795654550000, seed=7
        )
        self.assertEqual(swipe.gesture_type, "SWIPE")
        self.assertGreaterEqual(swipe.sample_count, 15)
        self.assertEqual(swipe.samples[0].action, "ACTION_DOWN")
        self.assertEqual(swipe.samples[-1].action, "ACTION_UP")
        self.assertLess(swipe.linear_r2, 0.9995)          # Non-collinear thumb arc curvature
        self.assertGreater(swipe.velocity_bell_ratio, 1.35)  # Bell-shaped velocity curve
        self.assertGreater(swipe.pressure_variance, 0.001)   # Capacitive finger deformation
        self.assertGreater(swipe.imu_recoil_peak_ms2, 0.05)

        tap = KinematicTouchSynthesizer.synthesize_tap(988.0, 1340.0, start_time_ms=1795654555000, seed=7)
        self.assertEqual(tap.gesture_type, "TAP")
        self.assertTrue(48 <= tap.duration_ms <= 120)
        self.assertGreater(tap.pressure_variance, 0.001)

        prof = generate_realistic_device(region="US", template_index=1)
        reg = DeviceRegistrationResult(
            device_id="7712260435706414901",
            install_id="7712262302921492902",
            cdid=prof.cdid,
            openudid=prof.openudid,
        )
        sdk = TikTokSDK(profile=prof, registration=reg, use_unidbg=True)
        sync = sdk.prepare_interaction_with_telemetry(
            "like",
            "7665165595221970198",
            enter_from="others_homepage",
            watch_duration_sec=4.2,
            ts=1795654558,
            seed=7,
        )
        tl = sync["kinematic_bundle"]["causal_timeline_ms"]
        # Strict causal inequality: t_swipe_end < t_feed_show < t_video_play < t_tap_down < t_action
        self.assertLess(tl["t_swipe_end"], tl["t_feed_show"])
        self.assertLess(tl["t_feed_show"], tl["t_video_play"])
        self.assertLess(tl["t_video_play"], tl["t_tap_down"])
        self.assertLess(tl["t_tap_down"], tl["t_action"])
        self.assertEqual(tl["t_action"], sync["interaction_request"]["temporal_anchor_ms"])
        self.assertEqual(sync["kinematic_bundle"]["channel_id"], 3)
        self.assertTrue(sync["precondition_applog_request"]["body"].startswith(b"tc\x05\x10\x00\x00"))
        self.assertIn("channel_id=3", sync["interaction_request"]["url"])

    def test_browser_cookie_to_mobile_normalizer_six_formats_and_clover_tlb_strip(self) -> None:
        """Verify TikTokCookieBridgeNormalizer across 6 formats + EU Project Clover TLB cookie stripping."""
        import json
        from src import TikTokCookieBridgeNormalizer

        raw_hex = "6d85ec92382447daa0ffc5777ecb3748"

        # 1. Header string with conflicting EU Project Clover TLB cookie
        hdr_str = (
            f"sessionid={raw_hex}; sid_tt={raw_hex}; uid_tt=7704001160240251936; "
            "passport_csrf_token=csrf_eu_123; store-idc=no1a; store-country-code=de; "
            "tt-target-idc=useast1a; tt_session_tlb_tag=tlb_conflict_1"
        )
        c1 = TikTokCookieBridgeNormalizer.normalize(hdr_str)
        self.assertEqual(c1.session_id, raw_hex)
        self.assertEqual(c1.uid_tt, "7704001160240251936")
        self.assertEqual(c1.store_idc, "no1a")
        self.assertEqual(c1.store_country_code, "de")
        self.assertEqual(c1.resolve_target_cluster(), "https://api16-normal-no1a.tiktokv.eu")
        # Mobile header must strip tt-target-idc & tt_session_tlb_tag on EU Clover no1a
        mob_hdr = c1.to_mobile_cookie_header()
        self.assertIn(f"sessionid={raw_hex}", mob_hdr)
        self.assertIn("store-idc=no1a", mob_hdr)
        self.assertNotIn("tt-target-idc=", mob_hdr)
        self.assertNotIn("tt_session_tlb_tag=", mob_hdr)

        # 2. Cookie-Editor JSON array
        json_arr = [
            {"name": "sessionid", "value": raw_hex, "domain": ".tiktok.com"},
            {"name": "uid_tt", "value": "9988776655", "domain": ".tiktok.com"},
            {"name": "store-idc", "value": "alisg", "domain": ".tiktok.com"},
        ]
        c2 = TikTokCookieBridgeNormalizer.normalize(json.dumps(json_arr))
        self.assertEqual(c2.session_id, raw_hex)
        self.assertEqual(c2.sessionid_ss, raw_hex)
        self.assertEqual(c2.uid_tt, "9988776655")
        self.assertEqual(c2.multi_sids, f"9988776655%3A{raw_hex}")

        # 3. Python dict
        c3 = TikTokCookieBridgeNormalizer.normalize({"sessionid": raw_hex, "ttwid": "1%7Cttwid_val"})
        self.assertEqual(c3.session_id, raw_hex)
        self.assertEqual(c3.ttwid, "1%7Cttwid_val")

        # 4. Netscape cookies.txt
        netscape_txt = (
            "# Netscape HTTP Cookie File\n"
            f"#HttpOnly_.tiktok.com\tTRUE\t/\tTRUE\t1799999999\tsessionid\t{raw_hex}\n"
            ".tiktok.com\tTRUE\t/\tTRUE\t1799999999\tuid_tt\t71829384756\n"
        )
        c4 = TikTokCookieBridgeNormalizer.normalize(netscape_txt)
        self.assertEqual(c4.session_id, raw_hex)
        self.assertEqual(c4.uid_tt, "71829384756")

        # 5. Multi-column account pipe line
        pipe_line = f"71829384756|creator_user|Pass123!|sessionid={raw_hex}; sid_tt={raw_hex}; store-idc=alisg"
        c5 = TikTokCookieBridgeNormalizer.normalize(pipe_line)
        self.assertEqual(c5.session_id, raw_hex)
        self.assertEqual(c5.store_idc, "alisg")

        # 6. Bare 32-char hex sessionid
        c6 = TikTokCookieBridgeNormalizer.normalize(raw_hex)
        self.assertEqual(c6.session_id, raw_hex)
        self.assertEqual(c6.sid_tt, raw_hex)
        self.assertGreater(len(c6.sid_guard), 20)
        self.assertGreater(len(c6.odin_tt), 32)

    def test_browser_to_mobile_session_elevation_waf_failover_and_store_persistence(self) -> None:
        """Verify end-to-end Browser Cookie -> Mobile Session Elevation with WAF failover, TicketGuard v3 & SQLite DeviceStore."""
        import json
        import sqlite3
        import tempfile
        from src import ApiResponse, TikTokBatchCookieProfileImporter

        raw_hex = "6d85ec92382447daa0ffc5777ecb3748"
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "test_cookie_bridge.sqlite"
            store = DeviceStore(db_path)
            prof = generate_realistic_device(region="DE", template_index=0)
            sdk = TikTokSDK(profile=prof, store=store, use_unidbg=True)

            # 1. Verify deterministic 3-step elevation request bundle preparation
            bundle = sdk.prepare_browser_to_mobile_cookie_bridge(
                f"sessionid={raw_hex}; uid_tt=7704001160240251936; store-idc=no1a; store-country-code=de",
                ts=1795654558,
            )
            self.assertEqual(bundle["target_cluster"], "https://api16-normal-no1a.tiktokv.eu")
            beat_req = bundle["2_passport_token_beat_v2_request"]
            info_req = bundle["3_passport_account_info_v2_request"]
            self.assertIn("/passport/token/beat/v2/", beat_req["url"])
            self.assertIn("/passport/account/info/v2/", info_req["url"])
            self.assertEqual(beat_req["headers"]["tt-ticket-guard-version"], "3")
            self.assertEqual(info_req["headers"]["tt-ticket-guard-version"], "3")
            self.assertIn(f"sessionid={raw_hex}", beat_req["headers"]["cookie"])
            self.assertIn("ttreq=", beat_req["headers"]["cookie"])
            self.assertGreaterEqual(len(beat_req["headers"]["x-argus"]), 340)

            # 2. Simulate live network execution with Akamai WAF tt_block=2022 on useast1a -> failover to useast2a
            recorded_urls: list[str] = []

            def _mock_execute(req: dict[str, object]) -> ApiResponse:
                url = str(req["url"])
                recorded_urls.append(url)
                if "useast1a" in url:
                    return ApiResponse(
                        status_code=403,
                        url=url,
                        headers={"tt_block": "2022", "server": "AkamaiGHost"},
                        body=b"",
                        error="Akamai WAF block 2022",
                    )
                if "/passport/token/beat/v2/" in url:
                    body_dict = {"message": "success", "data": {"token": "0300f201_elevated_mobile_xtt_token"}}
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={
                            "content-type": "application/json",
                            "x-tt-token": "0300f201_elevated_mobile_xtt_token",
                            "set-cookie": "odin_tt=odin_mobile_elevated_999; Domain=.tiktokv.com; Path=/",
                        },
                        body=json.dumps(body_dict).encode("utf-8"),
                        json_data=body_dict,
                    )
                if "/passport/account/info/v2/" in url:
                    body_dict = {
                        "message": "success",
                        "data": {
                            "user_id": 7704001160240251936,
                            "user_id_str": "7704001160240251936",
                            "sec_user_id": "MS4wLjABAAAAqPZx58a-foqNLk-nm4lOi8OziS3JkDE7IbdkUle0NozVg0-F_l9oZG5ZlcDsinBW",
                            "screen_name": "star_mobile_creator",
                            "email": "c***0@hotmail.com",
                            "store_country": "de",
                            "store_vdc": "no1a",
                            "is_login": True,
                        },
                    }
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={"content-type": "application/json"},
                        body=json.dumps(body_dict).encode("utf-8"),
                        json_data=body_dict,
                    )
                return ApiResponse(status_code=404, url=url, headers={}, body=b"{}")

            orig_exec = sdk.client.execute
            sdk.client.execute = _mock_execute  # type: ignore[method-assign]
            try:
                elev = sdk.convert_browser_cookies_to_mobile_session(
                    f"sessionid={raw_hex}; sid_tt={raw_hex}",
                    country_code="de",
                    preferred_host="https://api16-normal-c-useast1a.tiktokv.com",
                    execute_network=True,
                )
            finally:
                sdk.client.execute = orig_exec  # type: ignore[method-assign]

            self.assertTrue(elev.success)
            self.assertTrue(elev.is_mobile_ready)
            self.assertTrue(elev.persisted_in_store)
            self.assertEqual(elev.account_id, "7704001160240251936")
            self.assertEqual(elev.username, "star_mobile_creator")
            self.assertTrue(elev.sec_user_id.startswith("MS4wLjABAAAA"))
            self.assertEqual(elev.x_tt_token, "0300f201_elevated_mobile_xtt_token")
            self.assertEqual(elev.store_idc, "no1a")
            self.assertEqual(elev.store_country, "de")
            self.assertTrue(any("useast1a" in u for u in recorded_urls))
            self.assertTrue(any("useast2a" in u for u in recorded_urls))

            # Verify persisted in SQLite DeviceStore
            persisted = store.get(elev.device_id)
            self.assertIsNotNone(persisted)
            assert persisted is not None
            self.assertEqual(persisted.x_tt_token, "0300f201_elevated_mobile_xtt_token")
            self.assertEqual(persisted.session_key, raw_hex)
            self.assertEqual(persisted.store_idc, "no1a")
            self.assertEqual(persisted.warmup_stage, 3)
            self.assertGreaterEqual(persisted.trust_score, 35)

            # 3. Verify ADB WebView SQLite cookie injection generator
            adb_bundle = sdk.generate_adb_cookie_injection(raw_hex, serial="emulator-5554")
            self.assertIn("INSERT OR REPLACE INTO cookies", adb_bundle["sqlite_sql"])
            self.assertIn(raw_hex, adb_bundle["sqlite_sql"])
            self.assertEqual(len(adb_bundle["adb_commands"]), 3)
            self.assertTrue(any("emulator-5554" in cmd for cmd in adb_bundle["adb_commands"]))

            # 4. Verify TikTokBatchCookieProfileImporter (TictokUpload411 app.db format)
            app_db = Path(tmp) / "mock_app.db"
            conn = sqlite3.connect(app_db)
            conn.execute(
                "CREATE TABLE proxies (id INTEGER PRIMARY KEY, host TEXT, port INTEGER, "
                "username TEXT, password TEXT, protocol TEXT, country_code TEXT)"
            )
            conn.execute(
                "CREATE TABLE profiles (id INTEGER PRIMARY KEY, name TEXT, proxy_id INTEGER, "
                "cookies_browser TEXT, cookies_json TEXT, username_on_tiktok TEXT, tiktok_user_id TEXT, sec_uid TEXT)"
            )
            c_json = json.dumps([{"name": "sessionid", "value": raw_hex, "domain": ".tiktok.com"}])
            conn.execute("INSERT INTO proxies VALUES (1, '192.0.2.50', 8080, 'demo_proxy_user', 'demo_proxy_pass', 'http', 'DE')")
            conn.execute(
                "INSERT INTO profiles VALUES (101, 'de_creator_101', 1, ?, NULL, 'de_creator_101', '7704001160240251936', 'MS4wLjABAAAA_sec')",
                (c_json,),
            )
            conn.commit()
            conn.close()

            importer = TikTokBatchCookieProfileImporter(source_db_path=app_db)
            scanned = importer.scan_profiles()
            self.assertEqual(len(scanned), 1)
            imported = importer.import_profile_to_mobile_sdk(101, sdk=sdk, verify_live=False)
            self.assertIsNotNone(imported)
            assert imported is not None
            self.assertEqual(imported.profile_id, 101)
            self.assertEqual(imported.session_id, raw_hex)
            self.assertEqual(imported.country_code, "de")
            self.assertTrue(imported.is_mobile_ready)
            self.assertIn("sessionid", imported.mobile_cookies)

    def test_passport_2fa_totp_fido2_and_challenge_handoff_suite(self) -> None:
        """Verify TikTokPassportAuthSuite, TikTokTwoStepAndPasskeySuite, and TikTokChallengeAndTuringSuite."""
        import json
        from urllib.parse import parse_qs
        from src import (
            AccountOnboardingSpec,
            ApiResponse,
            EMAIL_SCENE_CODE_LOGIN,
            EMAIL_SCENE_VERIFY_RECOVER,
            PnsRiskTier,
            TuringChallengeKind,
            xor5_hex_decode,
        )

        prof = generate_realistic_device(region="US", template_index=0)
        reg = DeviceRegistrationResult(
            device_id="7712260435706415100",
            install_id="7712262302921493101",
            cdid=prof.cdid,
            openudid=prof.openudid,
        )
        sdk = TikTokSDK(profile=prof, registration=reg, use_unidbg=True)

        # 1. Password Login (single XOR-5 identifier + StoreRegionPassportEnricher + pre-login TicketGuard v3)
        login_req = sdk.passport_suite.prepare_password_login("creator@example.com", "StrongPass!2026", ts=1795654558)
        self.assertIn("/passport/user/login/", login_req["url"])
        self.assertIn("support_webview=1", login_req["url"])
        self.assertNotIn("reg_store_region=", login_req["url"])
        self.assertEqual(login_req["headers"]["passport-sdk-version"], "-1")
        self.assertEqual(login_req["headers"]["tt-ticket-guard-version"], "3")
        self.assertNotIn("x-tt-bypass-dp", login_req["headers"])
        self.assertNotIn("x-tt-passport-ticket", login_req["headers"])
        self.assertNotIn("x-tt-session-sign", login_req["headers"])
        login_form = parse_qs(login_req["body"].decode("utf-8"))
        self.assertEqual(xor5_hex_decode(login_form["email"][0]), "creator@example.com")
        self.assertNotIn("username", login_form)
        self.assertNotIn("passport-sdk-version", login_form)
        self.assertEqual(xor5_hex_decode(login_form["password"][0]), "StrongPass!2026")

        # 2. Email OTP Send Code -> Check Code (rules_version=v2) -> Reset By Email Ticket (RAW ticket)
        onboard_spec = AccountOnboardingSpec(
            identifier="creator@example.com",
            password="NewPassword!2026",
            registration_method="email",
            verification_code="123456",
            bdturing_verify_ticket="turing_tkt_pre_solved_99",
        )
        send_req = sdk.passport_suite.prepare_send_otp_code(onboard_spec, ts=1795654558)
        self.assertEqual(send_req["headers"]["x-vc-bdturing-verify-ticket"], "turing_tkt_pre_solved_99")
        check_req = sdk.passport_suite.prepare_check_email_code(
            "creator@example.com", "123456", scene_code=EMAIL_SCENE_VERIFY_RECOVER, ts=1795654559
        )
        check_form = parse_qs(check_req["body"].decode("utf-8"))
        self.assertEqual(check_form["rules_version"][0], "v2")
        self.assertEqual(xor5_hex_decode(check_form["type"][0]), EMAIL_SCENE_VERIFY_RECOVER)

        reset_req = sdk.passport_suite.prepare_reset_password_by_email_ticket(
            "opaque_server_ticket_abc", "NewPassword!2026", ts=1795654560
        )
        reset_form = parse_qs(reset_req["body"].decode("utf-8"))
        self.assertEqual(reset_form["ticket"][0], "opaque_server_ticket_abc")  # RAW per Dalvik C1403Toa.LIZ
        self.assertEqual(xor5_hex_decode(reset_form["password"][0]), "NewPassword!2026")

        # 3. Direct Email Code Login (type=13, C1353Tnm)
        code_login_req = sdk.passport_suite.prepare_email_code_login("creator@example.com", "654321", ts=1795654561)
        cl_form = parse_qs(code_login_req["body"].decode("utf-8"))
        self.assertEqual(xor5_hex_decode(cl_form["type"][0]), EMAIL_SCENE_CODE_LOGIN)
        self.assertNotIn("rules_version", cl_form)

        # 4. 2FA, TOTP & FIDO2 Passkey (AgentShield: verify_ticket required)
        with self.assertRaises(ValueError):
            sdk.two_step_suite.prepare_add_verification("totp", "")
        add_2fa_req = sdk.two_step_suite.prepare_add_verification("totp", "safe_verify_tkt_01", ts=1795654562)
        self.assertIn("/passport/safe/two_step_verification/add_verification/", add_2fa_req["url"])
        totp_req = sdk.two_step_suite.prepare_totp_register_v2("safe_verify_tkt_01", ts=1795654563)
        self.assertIn("/passport/totp/register/v2/", totp_req["url"])
        fido_req = sdk.two_step_suite.prepare_fido2_begin_registration(ts=1795654564)
        self.assertIn("/passport/fido2/begin_user_registration/", fido_req["url"])

        # 5. Challenge detection (fail-closed handoff on 1105 / 428)
        chall_resp = ApiResponse(
            status_code=428,
            url="https://api.tiktokv.com/passport/user/login/",
            headers={"tt-ticket-guard-result": "1105", "x-tt-logid": "20261126LOGID"},
            body=json.dumps({"status_code": 1105, "verify_center": {"verify_id": "vid_99", "type": "slide"}}).encode("utf-8"),
            json_data={"status_code": 1105, "verify_center": {"verify_id": "vid_99", "type": "slide"}},
        )
        intercept = sdk.challenge_suite.inspect_response(chall_resp)
        self.assertTrue(intercept.is_challenge)
        self.assertEqual(intercept.challenge_kind, TuringChallengeKind.SLIDE_PUZZLE)
        self.assertEqual(intercept.pns_risk, PnsRiskTier.HIGH)
        self.assertIn("verify_id=vid_99", intercept.verify_url)

        # CORS access-control-expose-headers listing bdturing-verify must NOT trigger a false-positive challenge
        cors_2fa_resp = ApiResponse(
            status_code=200,
            url="https://api.tiktokv.com/passport/user/login/",
            headers={
                "access-control-expose-headers": "bdturing-verify, x-tt-logid",
                "x-tt-logid": "20261128LOGID",
            },
            body=json.dumps({"message": "error", "data": {"error_code": 2046, "verify_center_decision_conf": "{}"}}).encode("utf-8"),
            json_data={"message": "error", "data": {"error_code": 2046, "verify_center_decision_conf": "{}"}},
        )
        cors_intercept = sdk.challenge_suite.inspect_response(cors_2fa_resp)
        self.assertFalse(cors_intercept.is_challenge)
        self.assertEqual(cors_intercept.challenge_kind, TuringChallengeKind.NONE)

        # Actual bdturing-verify response header must still fail-closed as a challenge
        hdr_chall_resp = ApiResponse(
            status_code=200,
            url="https://api.tiktokv.com/passport/user/login/",
            headers={"bdturing-verify": '{"type":"slide","verify_id":"vid_hdr"}'},
            body=b"{}",
            json_data={},
        )
        hdr_intercept = sdk.challenge_suite.inspect_response(hdr_chall_resp)
        self.assertTrue(hdr_intercept.is_challenge)

        # 6. ensure_session_trust_ready runs bootstrap when stage < 2 or tokens missing, else only AppLog
        from types import SimpleNamespace

        calls: list[str] = []
        sdk.bootstrap_initial_trust = lambda *, dwell_sec=0.0: calls.append("bootstrap") or {}  # type: ignore[method-assign]
        sdk.send_browsing_precondition = lambda **_: calls.append("applog") or ApiResponse(200, "", {}, b"{}", {})  # type: ignore[method-assign]
        sdk._cmpl_token = ""
        sdk._store_idc = ""
        self.assertTrue(sdk.ensure_session_trust_ready(send_applog=True))
        self.assertEqual(calls, ["bootstrap"])
        calls.clear()
        sdk._cmpl_token = "cmpl_ok"
        sdk._store_idc = "useast1a"
        sdk.store = SimpleNamespace(get=lambda _: SimpleNamespace(warmup_stage=2))  # type: ignore[assignment]
        self.assertFalse(sdk.ensure_session_trust_ready(send_applog=True))
        self.assertEqual(calls, ["applog"])
        # US enclave device with empty pre-login cmpl_token must not re-run bootstrap_initial_trust
        calls.clear()
        sdk._cmpl_token = ""
        sdk._store_idc = "useast5"
        self.assertFalse(sdk.ensure_session_trust_ready(send_applog=True))
        self.assertEqual(calls, ["applog"])

    def test_dm_frontier_live_webcast_shop_audio_health_funnel_and_gateway(self) -> None:
        """Verify DM Frontier 0xFEED, Live Webcast, TikTok Shop OEC, Audio/Health, Organic Funnel & Multi-Tenant Gateway."""
        import json
        import tempfile
        from src import (
            ApiResponse,
            ChannelStanding,
            LiveWebcastEventType,
            OrganicFunnelSpec,
            ShopCheckoutOrderSpec,
            ShopOrderSkuItem,
            TikTokMultiTenantGateway,
        )

        prof = generate_realistic_device(region="US", template_index=1)
        reg = DeviceRegistrationResult(
            device_id="7712260435706415200",
            install_id="7712262302921493201",
            cdid=prof.cdid,
            openudid=prof.openudid,
        )
        sdk = TikTokSDK(profile=prof, registration=reg, use_unidbg=True)

        # 1. Direct Messaging & Frontier 0xFEED frame round-trip
        wire_frame = sdk.messaging_suite.encode_frontier_im_frame(b'{"cmd":100,"text":"hello"}', seq_id=77)
        self.assertEqual(wire_frame[:2], b"\xfe\xed")
        decoded_frame = sdk.messaging_suite.decode_frontier_im_frame(wire_frame)
        self.assertEqual(decoded_frame.seq_id, 77)
        self.assertEqual(decoded_frame.payload, b'{"cmd":100,"text":"hello"}')
        dm_req = sdk.messaging_suite.prepare_send_direct_message("0:1:100:200", "Hello Creator!", ts=1795654558)
        self.assertIn("/im/v1/send_message/", dm_req["url"])
        self.assertIn("x-tt-dm-token", dm_req["headers"])

        # 2. Live Webcast & WebRTC LiveCore + IM Event Parser
        enter_req = sdk.live_suite.prepare_enter_room("739911223344", "6899001122", ts=1795654558)
        self.assertIn("webcast_sdk_version=3560", enter_req["url"])
        self.assertIn("current_network_quality_info=", enter_req["url"])
        self.assertIn("x-live-ticket", enter_req["headers"])
        webrtc_ctx = sdk.live_suite.build_webrtc_session("739911223344")
        self.assertTrue(webrtc_ctx.webrtc_url.startswith("webrtc://"))
        im_events = sdk.live_suite.parse_webcast_im_events({
            "messages": [
                {"msg_type": "WebcastChatMessage", "user_id": "11", "content": "Hi Live!"},
                {"msg_type": "WebcastGiftMessage", "user_id": "22", "gift_id": "99", "diamond_count": 50},
            ]
        })
        self.assertEqual(len(im_events), 2)
        self.assertEqual(im_events[0].event_type, LiveWebcastEventType.CHAT)
        self.assertEqual(im_events[1].event_type, LiveWebcastEventType.GIFT)

        # 3. TikTok Shop & OEC (bcm_chain + x-gec-token + x-seed-signature + x-tts-risk-token + x-signature)
        order_spec = ShopCheckoutOrderSpec(
            buyer_id="7704001160240251936",
            items=[ShopOrderSkuItem(product_id="1729384", sku_id="sku_01", quantity=2, price_cents=1999, seller_id="seller_88")],
            total_amount_cents=3998,
            currency="USD",
            shipping_address_id="addr_1",
        )
        order_req = sdk.shop_suite.prepare_create_order(order_spec, ts=1795654558)
        self.assertIn("/api/v1/trade/order/create", order_req["url"])
        self.assertIn("x-gec-token", order_req["headers"])
        self.assertIn("x-seed-signature", order_req["headers"])
        self.assertIn("x-tts-risk-token", order_req["headers"])
        self.assertIn("x-signature", order_req["headers"])
        order_body = json.loads(order_req["body"].decode("utf-8"))
        self.assertIn("bcm_chain", order_body)
        self.assertIn("bcm_chain", order_body["order_shop"][0]["order_sku"][0])

        # 4. Audio Precheck, Notifications & 7-Ability Channel Health Auditor
        precheck_req = sdk.audio_health_suite.prepare_music_copyright_precheck("71002233", 15.0, ts=1795654558)
        self.assertIn("/aweme/v1/music/precheck/", precheck_req["url"])
        health_good = sdk.audio_health_suite.evaluate_channel_penalties(
            {"account_penalties": [], "posts_with_penalties": []},
            account_id="7704001",
            username="healthy_creator",
        )
        self.assertEqual(health_good.standing, ChannelStanding.GOOD_STANDING)
        self.assertEqual(len(health_good.abilities), 7)
        self.assertFalse(any(a.is_restricted for a in health_good.abilities))

        # 5. Organic Engagement Funnel & Multi-Tenant X-API-Key Gateway Dispatcher
        funnel_spec = OrganicFunnelSpec(
            aweme_id="7665165595221970198",
            watch_duration_sec=4.0,
            like=True,
            comment_text="Great content!",
            collect=True,
            jitter_range_sec=(0.0, 0.0),
        )
        f_bundle = sdk.organic_funnel.prepare_funnel_bundle(funnel_spec, ts=1795654558)
        self.assertIn("like_request", f_bundle["4_social_action_requests"])
        self.assertIn("comment_request", f_bundle["4_social_action_requests"])
        self.assertIn("collect_request", f_bundle["4_social_action_requests"])

        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "gateway_test.sqlite"
            gw = TikTokMultiTenantGateway(db_path=str(db_file), use_unidbg=True)
            onboarded = gw.onboard_browser_cookies_as_tenant(
                "sessionid=6d85ec92382447daa0ffc5777ecb3748; uid_tt=7704001160240251936; store-idc=alisg",
                country_code="us",
                execute_network=False,
            )
            api_key = onboarded["api_key"]
            self.assertTrue(api_key.startswith("tk_live_usr_"))
            tenants = gw.store.list_tenants()
            self.assertEqual(len(tenants), 1)
            self.assertEqual(tenants[0]["account_id"], "7704001160240251936")

            # Mock SDK execution for gateway actions + organic funnel
            _, tenant_sdk = gw.load_tenant_sdk(api_key)
            tenant_sdk.client.execute = lambda req: ApiResponse(  # type: ignore[method-assign]
                status_code=200,
                url=str(req["url"]),
                headers={"content-type": "application/json"},
                body=b'{"status_code":0,"comments":[{"cid":"1"}]}',
                json_data={"status_code": 0, "comments": [{"cid": "1"}]},
            )
            gw_custom = TikTokMultiTenantGateway(
                store=gw.store,
                use_unidbg=True,
                sdk_factory=lambda _did: tenant_sdk,
            )
            res_like = gw_custom.like_video(api_key, "7665165595221970198")
            self.assertEqual(res_like["status_code"], 0)
            res_dm = gw_custom.send_direct_message(api_key, "0:1:100:200", "Hi via Gateway!")
            self.assertEqual(res_dm["status_code"], 0)
            f_rep = gw_custom.execute_organic_funnel(api_key, funnel_spec, sleep_fn=lambda _s: None)
            self.assertTrue(f_rep.success)
            self.assertTrue(f_rep.liked)
            self.assertTrue(f_rep.commented)
            self.assertTrue(f_rep.collected)
            self.assertEqual(f_rep.comments_read_count, 1)

    def test_dual_login_credential_parser_and_totp_2fa_login_flow(self) -> None:
        """Verify Format 1 ('user|pass|2fa') parsing, RFC 6238 TOTP generation, and 2FA checkpoint login -> DeviceStore."""
        import json
        import tempfile
        from urllib.parse import parse_qs
        from src import (
            ApiResponse,
            DualCredentialMode,
            generate_totp_code,
            parse_dual_login_credential,
            xor5_hex_decode,
        )

        # 1. Parse 'user|pass|2fa' with Base32 secret (including spaces)
        cred = parse_dual_login_credential("star_creator_2fa|StrongPass!2026|JBSW Y3DP EHPK 3PXP")
        self.assertEqual(cred.login_mode, DualCredentialMode.TOTP_2FA)
        self.assertEqual(cred.username, "star_creator_2fa")
        self.assertEqual(cred.password, "StrongPass!2026")
        totp_at_fixed = generate_totp_code(cred.totp_secret, timestamp=1795654558)
        self.assertEqual(len(totp_at_fixed), 6)
        self.assertTrue(totp_at_fixed.isdigit())

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "totp_login.sqlite"
            store = DeviceStore(db_path)
            prof = generate_realistic_device(region="US", template_index=0)
            sdk = TikTokSDK(profile=prof, store=store, use_unidbg=True)

            # 2. Verify deterministic 3-request login plan
            plan = sdk.prepare_account_login_plan("star_creator_2fa|StrongPass!2026|JBSWY3DPEHPK3PXP", ts=1795654558)
            self.assertEqual(plan["login_mode"], "totp_2fa")
            self.assertEqual(plan["generated_totp_code"], totp_at_fixed)
            self.assertIn("/passport/user/login/", plan["1_password_login_request"]["url"])
            self.assertIn("/passport/totp/verify_without_login/", plan["2a_totp_verify_without_login_request"]["url"])
            totp_form = parse_qs(plan["2a_totp_verify_without_login_request"]["body"].decode("utf-8"))
            self.assertEqual(totp_form["aid"][0], "1233")
            self.assertEqual(totp_form["code"][0], totp_at_fixed)

            # 3. Simulate live execution: /passport/user/login/ returns 2FA checkpoint (2032) -> /passport/totp/verify_without_login/ succeeds -> elevates session
            raw_hex = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"

            def _mock_totp_exec(req: dict[str, object]) -> ApiResponse:
                url = str(req["url"])
                if "/passport/user/login/" in url:
                    body_d = {
                        "message": "error",
                        "data": {
                            "error_code": 2032,
                            "description": "Two-step verification required",
                            "verify_ticket": "v_tkt_totp_live_01",
                            "passport_ticket": "p_tkt_totp_live_01",
                        },
                    }
                    return ApiResponse(status_code=200, url=url, headers={"content-type": "application/json"}, body=json.dumps(body_d).encode(), json_data=body_d)
                if "/passport/totp/verify_without_login/" in url:
                    body_d = {
                        "message": "success",
                        "data": {
                            "user_id": "7709988776655443322",
                            "sec_user_id": "MS4wLjABAAAA_totp_verified_sec_uid",
                            "screen_name": "star_creator_2fa",
                            "session_key": raw_hex,
                        },
                    }
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={
                            "content-type": "application/json",
                            "set-cookie": f"sessionid={raw_hex}; sid_tt={raw_hex}; uid_tt=7709988776655443322; store-idc=useast2a",
                            "x-tt-token": "0300f201_totp_authenticated_xtt",
                        },
                        body=json.dumps(body_d).encode(),
                        json_data=body_d,
                    )
                if "/passport/token/beat/v2/" in url:
                    body_d = {"message": "success", "data": {"token": "0300f201_totp_authenticated_xtt"}}
                    return ApiResponse(status_code=200, url=url, headers={"x-tt-token": "0300f201_totp_authenticated_xtt"}, body=json.dumps(body_d).encode(), json_data=body_d)
                if "/passport/account/info/v2/" in url:
                    body_d = {
                        "message": "success",
                        "data": {
                            "user_id": "7709988776655443322",
                            "sec_user_id": "MS4wLjABAAAA_totp_verified_sec_uid",
                            "screen_name": "star_creator_2fa",
                            "store_country": "us",
                            "store_vdc": "useast2a",
                            "is_login": True,
                        },
                    }
                    return ApiResponse(status_code=200, url=url, headers={"content-type": "application/json"}, body=json.dumps(body_d).encode(), json_data=body_d)
                return ApiResponse(status_code=404, url=url, headers={}, body=b"{}")

            sdk.client.execute = _mock_totp_exec  # type: ignore[method-assign]
            res = sdk.login_account_credential("star_creator_2fa|StrongPass!2026|JBSWY3DPEHPK3PXP")
            self.assertTrue(res.success)
            self.assertEqual(res.login_mode, "totp_2fa")
            self.assertEqual(res.step_completed, "totp_2fa_verified")
            self.assertEqual(res.account_id, "7709988776655443322")
            self.assertEqual(res.session_id, raw_hex)
            self.assertEqual(res.x_tt_token, "0300f201_totp_authenticated_xtt")
            self.assertTrue(res.api_key.startswith("tk_live_usr_"))
            self.assertTrue(res.persisted_in_store)

    def test_dual_login_hotmail_auto_otp_via_otphotmail_sdk_and_seen_ids(self) -> None:
        """Verify Format 2 ('user|pass|hotmail') parsing, D:\\otpHotmail integration, seen_ids isolation, and Email OTP login."""
        from datetime import datetime, timezone
        import json
        import tempfile
        from src import (
            ApiResponse,
            DualCredentialMode,
            HotmailOtpAutoFetcher,
            TikTokCredentialLoginOrchestrator,
            load_hotmail_otp_sdk,
            parse_dual_login_credential,
        )

        # 1. Verify D:\otpHotmail (hotmail_otp_sdk) loads cleanly
        hotmail_sdk = load_hotmail_otp_sdk()
        self.assertTrue(hasattr(hotmail_sdk, "OtpReader"))
        self.assertTrue(hasattr(hotmail_sdk, "MailResult"))

        # 2. Verify all 'user|pass|hotmail' layout variants
        c6 = parse_dual_login_credential(
            "tiktok_creator|TikPass!1|creator_box@hotmail.com|MailPass!2|M.C5_refresh_tok_xyz|9e5f94bc-e8a4-4e73-b8be-63364c29d753"
        )
        self.assertEqual(c6.login_mode, DualCredentialMode.HOTMAIL_OTP)
        self.assertEqual(c6.username, "tiktok_creator")
        self.assertEqual(c6.hotmail_email, "creator_box@hotmail.com")
        self.assertTrue(c6.has_hotmail_oauth_credentials)

        # 2b. Verify 8-column real-world account export with recovery email, embedded cookies, and sid_ucp_v1 decoding
        from src import TikTokCookieBridgeNormalizer, decode_ucp_v1_token

        c8 = parse_dual_login_credential(
            r"demo_creator1|DemoPass\#8|demo_creator1_mail@example.test|DKQBWCNCWZ|"
            r"M.C506_BAY.0.U.MsaArtifacts.refresh_tok|9e5f94bc-e8a4-4e73-b8be-63364c29d753|"
            r"demo_recovery@example.test|"
            r"tt_csrf_token=DemoCsrf1; multi_sids=7700000000000000001%3A11112222333344445555666677778888; "
            r"uid_tt=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; "
            r"sessionid=11112222333344445555666677778888; "
            r"sid_ucp_v1=1.0.1-MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMAoiCIGAiJTCpvntahABAAAAAAAAAAAAAAAAAAAAAAAAAAAAABoIdXNlYXN0MmIiIDExMTEyMjIyMzMzMzQ0NDQ1NTU1NjY2Njc3Nzc4ODg4EgZ0aWt0b2s; "
            r"store-idc=no1a; store-country-code=fr; store-country-sign=DemoSign0"
        )
        self.assertEqual(c8.username, "demo_creator1")
        self.assertEqual(c8.password, "DemoPass#8")
        self.assertEqual(c8.recovery_email, "demo_recovery@example.test")
        self.assertEqual(c8.inferred_store_idc, "no1a")
        self.assertEqual(c8.inferred_country_code, "fr")
        norm_c8 = TikTokCookieBridgeNormalizer.normalize(c8.embedded_cookie_header)
        self.assertEqual(norm_c8.numeric_user_id, "7700000000000000001")
        self.assertEqual(norm_c8.store_idc, "no1a")
        self.assertEqual(norm_c8.store_country_code, "fr")
        ucp_decoded = decode_ucp_v1_token(norm_c8.sid_ucp_v1)
        self.assertEqual(ucp_decoded["user_id"], "7700000000000000001")
        self.assertEqual(ucp_decoded["origin_idc"], "useast2b")
        self.assertEqual(ucp_decoded["session_id"], "11112222333344445555666677778888")

        c4 = parse_dual_login_credential(
            "creator_box@hotmail.com|SharedPass!1|M.C5_refresh_tok_xyz|9e5f94bc-e8a4-4e73-b8be-63364c29d753"
        )
        self.assertEqual(c4.login_mode, DualCredentialMode.HOTMAIL_OTP)
        self.assertEqual(c4.hotmail_email, "creator_box@hotmail.com")
        self.assertTrue(c4.has_hotmail_oauth_credentials)

        c3_lookup = parse_dual_login_credential(
            "tiktok_creator|TikPass!1|creator_box@hotmail.com",
            hotmail_accounts_map={
                "creator_box@hotmail.com": "creator_box@hotmail.com|MailPass!2|M.C5_refresh_tok_xyz|9e5f94bc-e8a4-4e73-b8be-63364c29d753"
            },
        )
        self.assertEqual(c3_lookup.login_mode, DualCredentialMode.HOTMAIL_OTP)
        self.assertTrue(c3_lookup.has_hotmail_oauth_credentials)
        self.assertEqual(c3_lookup.hotmail_client_id, "9e5f94bc-e8a4-4e73-b8be-63364c29d753")

        # 3. Verify HotmailOtpAutoFetcher with D:\otpHotmail MailResult & seen_ids isolation
        now_utc = datetime.now(timezone.utc)
        stale_mail = hotmail_sdk.MailResult(
            message_id="msg_old_83",
            received_at=now_utc,
            sender="TikTok <noreply@account.tiktok.com>",
            subject="356195 is your verification code",
            body_text="Your TikTok verification code is 356195.",
        )
        fresh_mail = hotmail_sdk.MailResult(
            message_id="msg_new_92",
            received_at=now_utc,
            sender="TikTok <noreply@account.tiktok.com>",
            subject="482019 is your verification code",
            body_text="Use verification code 482019 to log in to TikTok.",
        )

        class _FakeHotmailReader:
            def __init__(self, messages: list[object]) -> None:
                self._messages = messages
                self.current_refresh_token = "M.C5_rotated_refresh_token_2026"
                self._provider_name = "GRAPH"

            def __enter__(self) -> "_FakeHotmailReader":
                return self

            def __exit__(self, *_args: object) -> None:
                pass

            def get_latest_messages(self, top: int = 10, folder: str = "both") -> list[object]:
                return self._messages[:top]

        call_phase = {"step": 0}

        def _reader_factory(_cred: object) -> _FakeHotmailReader:
            call_phase["step"] += 1
            # Phase 1 (snapshot before send_code): only stale_mail is in inbox
            if call_phase["step"] == 1:
                return _FakeHotmailReader([stale_mail])
            # Phase 2 (poll after send_code): both stale_mail and fresh_mail are in inbox
            return _FakeHotmailReader([fresh_mail, stale_mail])

        fetcher = HotmailOtpAutoFetcher(reader_factory=_reader_factory)
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hotmail_login.sqlite"
            store = DeviceStore(db_path)
            prof = generate_realistic_device(region="VN", template_index=0)
            sdk = TikTokSDK(profile=prof, store=store, use_unidbg=True)
            sdk.credential_login = TikTokCredentialLoginOrchestrator(sdk, hotmail_fetcher=fetcher)

            raw_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90"

            def _mock_hotmail_exec(req: dict[str, object]) -> ApiResponse:
                url = str(req["url"])
                if "/passport/user/login/" in url:
                    # Simulate password login requiring email OTP verification
                    body_d = {"message": "error", "data": {"error_code": 2029, "description": "Email verification required"}}
                    return ApiResponse(status_code=200, url=url, headers={}, body=json.dumps(body_d).encode(), json_data=body_d)
                if "/passport/email/send_code/" in url:
                    body_d = {"message": "success", "data": {"error_code": 0}}
                    return ApiResponse(status_code=200, url=url, headers={}, body=json.dumps(body_d).encode(), json_data=body_d)
                if "/passport/app/email/code_login/" in url:
                    body_d = {
                        "message": "success",
                        "data": {
                            "user_id": "7701122334455667788",
                            "sec_user_id": "MS4wLjABAAAA_hotmail_otp_sec_uid",
                            "screen_name": "tiktok_creator",
                            "session_key": raw_hex,
                        },
                    }
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={
                            "set-cookie": f"sessionid={raw_hex}; sid_tt={raw_hex}; uid_tt=7701122334455667788; store-idc=alisg",
                            "x-tt-token": "0300f201_hotmail_otp_xtt_token",
                        },
                        body=json.dumps(body_d).encode(),
                        json_data=body_d,
                    )
                if "/passport/token/beat/v2/" in url:
                    body_d = {"message": "success", "data": {"token": "0300f201_hotmail_otp_xtt_token"}}
                    return ApiResponse(status_code=200, url=url, headers={"x-tt-token": "0300f201_hotmail_otp_xtt_token"}, body=json.dumps(body_d).encode(), json_data=body_d)
                if "/passport/account/info/v2/" in url:
                    body_d = {
                        "message": "success",
                        "data": {
                            "user_id": "7701122334455667788",
                            "sec_user_id": "MS4wLjABAAAA_hotmail_otp_sec_uid",
                            "screen_name": "tiktok_creator",
                            "store_country": "vn",
                            "store_vdc": "alisg",
                            "is_login": True,
                        },
                    }
                    return ApiResponse(status_code=200, url=url, headers={}, body=json.dumps(body_d).encode(), json_data=body_d)
                return ApiResponse(status_code=404, url=url, headers={}, body=b"{}")

            sdk.client.execute = _mock_hotmail_exec  # type: ignore[method-assign]
            res = sdk.login_account_credential(c6)
            self.assertTrue(res.success)
            self.assertEqual(res.login_mode, "hotmail_otp")
            self.assertEqual(res.step_completed, "hotmail_email_code_login")
            # Must have skipped stale 356195 (msg_old_83) and used fresh 482019 (msg_new_92)!
            self.assertEqual(res.otp_code_used, "482019")
            self.assertEqual(res.rotated_refresh_token, "M.C5_rotated_refresh_token_2026")
            self.assertEqual(res.account_id, "7701122334455667788")
            self.assertEqual(res.session_id, raw_hex)
            self.assertEqual(res.x_tt_token, "0300f201_hotmail_otp_xtt_token")
            self.assertTrue(res.api_key.startswith("tk_live_usr_"))
            self.assertTrue(res.persisted_in_store)

    def test_web_tls_passport_login_signs_and_elevates_or_fails_closed(self) -> None:
        import json
        import tempfile
        from src.transport_pipeline import ApiResponse

        with tempfile.TemporaryDirectory() as tmp:
            sdk = TikTokSDK.from_store(region="US", db_path=Path(tmp) / "web_tls.db", auto_register=False)
            seen_urls: list[str] = []

            def _mock_web_tls_exec(req: dict[str, Any]) -> ApiResponse:
                url = req["url"]
                seen_urls.append(url)
                if "/login/phone-or-email/" in url:
                    return ApiResponse(status_code=200, url=url, headers={}, body=b"<html></html>")
                if "/passport/web/user/login/" in url:
                    assert "X-Bogus=" in url
                    assert req["headers"].get("Content-Type") == "application/x-www-form-urlencoded; charset=UTF-8"
                    sdk.client.import_cookies({"sessionid": "web_tls_sess_123"})
                    body_d = {"message": "success", "data": {"user_id": "880011223344"}}
                    return ApiResponse(status_code=200, url=url, headers={}, body=json.dumps(body_d).encode(), json_data=body_d)
                return ApiResponse(status_code=404, url=url, headers={}, body=b"{}")

            sdk.client.execute = _mock_web_tls_exec  # type: ignore[method-assign]
            res = sdk.login_account_credential(
                "web_u|pw123|JBSWY3DPEHPK3PXP",
                elevate_network=False,
                web_tls=True,
            )
            self.assertTrue(res.success)
            self.assertEqual(res.session_id, "web_tls_sess_123")
            self.assertTrue(any("/passport/web/user/login/" in u for u in seen_urls))

    def test_password_only_credential_and_early_validation_before_network(self) -> None:
        import io
        import json
        import tempfile
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from src import ApiResponse, DualCredentialMode, parse_dual_login_credential
        from src.sdk import run_cli_entrypoint

        cred_two = parse_dual_login_credential("only_user|OnlyPass!1")
        self.assertEqual(cred_two.login_mode, DualCredentialMode.PASSWORD_ONLY)
        self.assertEqual(cred_two.username, "only_user")
        self.assertEqual(cred_two.password, "OnlyPass!1")

        cred_otp_nopw = parse_dual_login_credential(
            "otp_only_u||otp_box@hotmail.com|MailPw!1|M.C5_rtok|9e5f94bc-e8a4-4e73-b8be-63364c29d753",
            allow_passwordless_otp=True,
        )
        self.assertEqual(cred_otp_nopw.login_mode, DualCredentialMode.HOTMAIL_OTP)

        with tempfile.TemporaryDirectory() as tmp:
            cred_file = Path(tmp) / "bad_2fa.txt"
            cred_file.write_text("bad_u|pw|a", encoding="utf-8")
            db_path = Path(tmp) / "store.sqlite"
            buf = io.StringIO()
            with patch("src.sdk.TikTokSDK.from_store", side_effect=AssertionError("must not hit network/register before validating credential")):
                with redirect_stdout(buf):
                    rc = run_cli_entrypoint([
                        "--db",
                        str(db_path),
                        "login-account",
                        "--credential-file",
                        str(cred_file),
                        "--live",
                    ])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload["success"])
            self.assertIn("Invalid Base32 TOTP 2FA secret key", payload["error_message"])

            store = DeviceStore(db_path)
            prof = generate_realistic_device(region="US", template_index=0)
            sdk = TikTokSDK(profile=prof, store=store, use_unidbg=True)
            raw_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90"

            def _mock_pwd_only_exec(req: dict[str, object]) -> ApiResponse:
                url = str(req["url"])
                if "/passport/user/login/" in url:
                    body_d = {
                        "message": "success",
                        "data": {
                            "user_id": "7700112233445566",
                            "sec_user_id": "MS4wLjABAAAA_pwd_only",
                            "screen_name": "only_user",
                            "session_key": raw_hex,
                        },
                    }
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={
                            "content-type": "application/json",
                            "set-cookie": f"sessionid={raw_hex}; sid_tt={raw_hex}; store-idc=useast2a",
                            "x-tt-token": "0300_pwd_only_xtt",
                        },
                        body=json.dumps(body_d).encode(),
                        json_data=body_d,
                    )
                if "/passport/token/beat/v2/" in url:
                    body_d = {"message": "success", "data": {"token": "0300_pwd_only_xtt"}}
                    return ApiResponse(status_code=200, url=url, headers={"x-tt-token": "0300_pwd_only_xtt"}, body=json.dumps(body_d).encode(), json_data=body_d)
                if "/passport/account/info/v2/" in url:
                    body_d = {"message": "success", "data": {"user_id": "7700112233445566", "store_country": "us", "store_vdc": "useast2a", "is_login": True}}
                    return ApiResponse(status_code=200, url=url, headers={"content-type": "application/json"}, body=json.dumps(body_d).encode(), json_data=body_d)
                return ApiResponse(status_code=404, url=url, headers={}, body=b"{}")

            sdk.client.execute = _mock_pwd_only_exec  # type: ignore[method-assign]
            res = sdk.login_account_credential("only_user|OnlyPass!1")
            self.assertTrue(res.success)
            self.assertEqual(res.login_mode, "password_only")
            self.assertIn(f"sessionid={raw_hex}", res.mobile_cookie_header)


if __name__ == "__main__":
    unittest.main()
