import sqlite3
import unittest
import urllib.parse

from src.api_catalog import (
    ExtendedPublishVideoSpec,
    HOST_EU_CLOVER_NO1A,
    TikTokVideoUploadEngine,
    UploadAuthKeyResponse,
    VideoPrivacy,
    resolve_regional_host,
)
from src.cookie_bridge import (
    TikTokCookieBridgeNormalizer,
    TikTokRealDeviceCookieBridge,
)
from src.feature_suites import TikTokVideoUploadOrchestrator, VideoUploadTask
from src.protocols import ApiResponse
from src.sdk import TikTokSDK


class TestCookieAndUploadV36Parity(unittest.TestCase):
    def _sdk(self) -> TikTokSDK:
        return TikTokSDK(fallback_python=True, use_unidbg=False)

    def test_us_eastred_cookie_with_eu_country_routes_to_us_and_strips_web_only_cookies(self) -> None:
        synthetic_sid = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        synthetic_uid = "7707263398807864353"
        raw_header = (
            f"sessionid={synthetic_sid}; sessionid_ss={synthetic_sid}; sid_tt={synthetic_sid}; "
            f"d_ticket=dticket_synthetic_01; cmpl_token=cmpl_synthetic_01; "
            f"multi_sids={synthetic_uid}%3A{synthetic_sid}; "
            f"store-country-code=de; store-country-code-src=uid; "
            f"store-idc=US-EastRed; tt-target-idc=us-eastred; "
            f"tt-target-idc-sign=sign_synthetic; tt_session_tlb_tag=sttt%7C4%7Csynthetic; "
            f"s_v_web_id=verify_synthetic_web; tiktok_webapp_theme=light; "
            f"tiktok_webapp_theme_source=auto; x-web-secsdk-uid=web_sec_uid; "
            f"perf_feed_cache=true; gd_random=rand123"
        )
        norm = TikTokCookieBridgeNormalizer.normalize(raw_header)
        self.assertEqual(norm.store_idc, "us-eastred")
        self.assertEqual(norm.numeric_user_id, synthetic_uid)
        self.assertEqual(norm.d_ticket, "dticket_synthetic_01")

        cluster = norm.resolve_target_cluster()
        self.assertNotEqual(cluster, HOST_EU_CLOVER_NO1A)
        self.assertTrue("useast" in cluster or ".tiktokv.us" in cluster, f"Expected US cluster, got {cluster}")
        self.assertNotEqual(
            resolve_regional_host(region="DE", store_idc="US-EastRed", host_type="api"),
            HOST_EU_CLOVER_NO1A,
        )

        mobile_dict = norm.to_mobile_dict(strip_conflicting_tlb=True)
        self.assertEqual(mobile_dict.get("d_ticket"), "dticket_synthetic_01")
        self.assertEqual(mobile_dict.get("tt-target-idc"), "us-eastred")
        for forbidden_web_key in (
            "tiktok_webapp_theme",
            "tiktok_webapp_theme_source",
            "s_v_web_id",
            "x-web-secsdk-uid",
            "perf_feed_cache",
            "gd_random",
        ):
            self.assertNotIn(forbidden_web_key, mobile_dict)

    def test_eu_clover_no1a_with_us_eastred_target_matches_mumu_v36_and_strips_web_only_leaks(self) -> None:
        synthetic_sid = "b2c3d4e5f60718293a4b5c6d7e8f90a1"
        synthetic_uid = "7716514521204081697"
        raw_header = (
            f"sessionid={synthetic_sid}; sessionid_ss={synthetic_sid}; sid_tt={synthetic_sid}; "
            f"multi_sids={synthetic_uid}%3A{synthetic_sid}; cmpl_token=cmpl_eu_01; "
            "store-idc=no1a; store-country-code=it; store-country-code-src=uid; "
            "tt-target-idc=us-eastred; tt_session_tlb_tag=sttt%7C1%7Csynthetic_tlb; "
            "cookie-consent=%7B%22optional%22:true%7D; last_login_method=email; "
            "passport-sotl-auth-token-nonce_SynthNonce01=SynthNonce01; "
            "ttwid=1%7Csynthetic_ttwid_value; tt_csrf_token=csrf_web_01"
        )
        norm = TikTokCookieBridgeNormalizer.normalize(raw_header)
        self.assertEqual(norm.store_idc, "no1a")
        self.assertEqual(norm.store_country_code, "it")
        self.assertEqual(norm.resolve_target_cluster(), HOST_EU_CLOVER_NO1A)
        self.assertEqual(norm.ttwid, "1%7Csynthetic_ttwid_value")
        self.assertEqual(norm.to_dict().get("ttwid"), "1%7Csynthetic_ttwid_value")

        mobile_dict = norm.to_mobile_dict(strip_conflicting_tlb=True)
        self.assertEqual(mobile_dict.get("tt-target-idc"), "us-eastred")
        self.assertEqual(mobile_dict.get("tt_session_tlb_tag"), "sttt%7C1%7Csynthetic_tlb")
        for web_only_key in (
            "cookie-consent",
            "last_login_method",
            "passport-sotl-auth-token-nonce_SynthNonce01",
            "ttwid",
            "tt_csrf_token",
        ):
            self.assertNotIn(web_only_key, mobile_dict)

        conflict_norm = TikTokCookieBridgeNormalizer.normalize(
            f"sessionid={synthetic_sid}; store-idc=no1a; store-country-code=de; "
            "tt-target-idc=useast1a; tt_session_tlb_tag=tlb_conflict_1"
        )
        conflict_mobile = conflict_norm.to_mobile_dict(strip_conflicting_tlb=True)
        self.assertNotIn("tt-target-idc", conflict_mobile)
        self.assertNotIn("tt_session_tlb_tag", conflict_mobile)

    def test_live_elevation_harvests_fresh_server_cookies_x_tt_token_and_ttreq(self) -> None:
        sdk = self._sdk()
        old_sid = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        fresh_sid = "f0e1d2c3b4a5968778695a4b3c2d1e0f"
        fresh_xtt = "04f0e1d2c3b4a5968778695a4b3c2d1e0f_live_token"
        fresh_odin = "fresh_odin_server_value_01"
        fresh_dticket = "fresh_dticket_server_01"
        raw_browser_cookie = (
            f"sessionid={old_sid}; sessionid_ss={old_sid}; sid_tt={old_sid}; "
            "store-idc=no1a; store-country-code=it; tt-target-idc=us-eastred; "
            "tt_session_tlb_tag=sttt%7C1%7Csynthetic_tlb; "
            "cookie-consent=yes; ttwid=1%7Cweb_only_ttwid; "
            "passport-sotl-auth-token-nonce_xyz=xyz"
        )

        from src.device_register import DeviceRegistrationResult

        sdk._sync_identity(
            DeviceRegistrationResult(
                device_id="7716888645374691000",
                install_id="7716888645374691094",
                cdid=sdk.profile.cdid,
                openudid=sdk.profile.openudid,
            )
        )

        def fake_execute(req: dict) -> ApiResponse:
            url = req.get("url", "")
            if "/passport/token/beat" in url:
                sdk.client.import_cookies({
                    "sessionid": fresh_sid,
                    "sessionid_ss": fresh_sid,
                    "sid_tt": fresh_sid,
                    "odin_tt": fresh_odin,
                    "d_ticket": fresh_dticket,
                })
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={
                        "X-Tt-Token": fresh_xtt,
                        "Set-Cookie": f"sessionid={fresh_sid}; Path=/; HttpOnly",
                    },
                    body=b'{"message":"success","data":{"error_code":0}}',
                    json_data={"message": "success", "data": {"error_code": 0}},
                )
            if "/passport/account/info/v2/" in url:
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={"X-Tt-Token": fresh_xtt},
                    body=b'{"message":"success","data":{"user_id":7716514521204081697,"username":"platostark_synth","sec_user_id":"MS4wLjAB_synth","store_idc":"no1a","store_country":"it"}}',
                    json_data={
                        "message": "success",
                        "data": {
                            "user_id": 7716514521204081697,
                            "username": "platostark_synth",
                            "sec_user_id": "MS4wLjAB_synth",
                            "store_idc": "no1a",
                            "store_country": "it",
                        },
                    },
                )
            return ApiResponse(status_code=200, url=url, headers={}, body=b"{}", json_data={})

        sdk.client.execute = fake_execute
        res = sdk.cookie_bridge.elevate_browser_cookies_to_mobile_session(
            raw_browser_cookie,
            country_code="it",
            register_device_live=False,
            execute_network=True,
            send_dsign=True,
        )
        self.assertTrue(res.success)
        self.assertEqual(res.x_tt_token, fresh_xtt)
        self.assertEqual(res.session_id, fresh_sid)
        self.assertEqual(res.mobile_cookies.get("sessionid"), fresh_sid)
        self.assertEqual(res.mobile_cookies.get("odin_tt"), fresh_odin)
        self.assertEqual(res.mobile_cookies.get("d_ticket"), fresh_dticket)
        self.assertTrue(res.mobile_cookies.get("ttreq"), "Live elevation must harvest ttreq")
        self.assertIn(f"sessionid={fresh_sid}", res.mobile_cookie_header)
        self.assertIn("ttreq=", res.mobile_cookie_header)
        for web_key in ("cookie-consent", "ttwid", "passport-sotl-auth-token-nonce_xyz"):
            self.assertNotIn(web_key, res.mobile_cookies)
            self.assertNotIn(f"{web_key}=", res.mobile_cookie_header)

    def test_webview_sqlite_cookie_sql_includes_top_frame_site_key_column(self) -> None:
        norm = TikTokCookieBridgeNormalizer.normalize(
            [
                {"name": "sessionid", "value": "11223344556677889900aabbccddeeff"},
                {"name": "store-idc", "value": "useast5"},
                {
                    "name": "pwn', '1', '/', 1, 1, 1, 1, 1, 1, 1); CREATE TABLE pwned(x TEXT); --",
                    "value": "hostile",
                },
            ]
        )
        bridge = TikTokRealDeviceCookieBridge()
        sql = bridge.generate_sqlite_cookie_sql(norm)
        self.assertIn("top_frame_site_key", sql)
        self.assertNotIn("CREATE TABLE pwned", sql)
        mem = sqlite3.connect(":memory:")
        mem.executescript(sql)
        tables = {r[0] for r in mem.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertEqual(tables, {"cookies", "meta"})
        meta_map = dict(mem.execute("SELECT key, value FROM meta").fetchall())
        self.assertEqual(meta_map.get("version"), "18")
        self.assertEqual(meta_map.get("last_compatible_version"), "18")
        row = mem.execute("SELECT expires_utc, last_update_utc FROM cookies WHERE name='sessionid'").fetchone()
        self.assertIsNotNone(row)
        self.assertGreater(row[0], 13_000_000_000_000_000)
        self.assertGreater(row[1], 13_000_000_000_000_000)
        with self.assertRaises(ValueError):
            bridge.generate_sqlite_cookie_sql(norm, domain=".tiktok.com'; DROP TABLE cookies; --")
        with self.assertRaises(ValueError):
            bridge.generate_adb_injection_commands(norm, serial="127.0.0.1; rm -rf /")

    def test_large_8mb_video_chunking_and_libbdvideouploader_wire_headers(self) -> None:
        payload_8mb = (b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + (b"\x5a\xa5\xc3\x3c" * 2_162_688))[:8_650_752]
        self.assertGreater(len(payload_8mb), 6 * 1024 * 1024)

        chunks_2m = TikTokVideoUploadEngine.slice_video_bytes(payload_8mb, slice_size=2 * 1024 * 1024)
        self.assertEqual(len(chunks_2m), 5)
        self.assertEqual([c.part_number for c in chunks_2m], [1, 2, 3, 4, 5])
        self.assertEqual([c.offset for c in chunks_2m], [0, 2097152, 4194304, 6291456, 8388608])
        self.assertEqual(b"".join(c.data for c in chunks_2m), payload_8mb)

        auth = UploadAuthKeyResponse(
            access_key_id="AKTP_SYNTH",
            secret_access_key="SKTP_SYNTH",
            session_token="STTP_SYNTH",
            space_name="musical.ly",
            upload_hosts=["tos-useast5-up.tiktokcdn-us.com"],
            tos_key="tos-useast5-v-0068-tx/synth_key",
            upload_id="up_synth_8mb",
            region="US-EAST",
        )
        engine = TikTokVideoUploadEngine()
        req = engine.build_tos_slice_transfer_request(auth, chunks_2m[1], upload_id="up_synth_8mb")
        parsed_url = urllib.parse.urlparse(req["url"])
        qs_keys = list(urllib.parse.parse_qs(parsed_url.query).keys())
        self.assertEqual(qs_keys, ["uploadid", "part_number", "phase", "part_offset"])
        self.assertNotIn("crc32=", req["url"])
        self.assertIn("X-Upload-Content-CRC32", req["headers"])
        self.assertNotIn("X-Tos-Crc32", req["headers"])
        self.assertNotIn("Content-CRC32", req["headers"])
        self.assertNotIn("Content-Range", req["headers"])

        sdk = self._sdk()
        orch = TikTokVideoUploadOrchestrator(sdk)
        captured_raw: list[dict] = []

        def fake_dispatch(*, method: str, url: str, headers: dict, body: bytes = b"", timeout_sec: float = 20.0) -> ApiResponse:
            captured_raw.append({"method": method, "url": url, "headers": dict(headers), "body_len": len(body), "body": body if len(body) < 512 else b""})
            if "Action=ApplyUploadInner" in url:
                return ApiResponse(
                    url=url,
                    status_code=200,
                    headers={},
                    body=b"{}",
                    json_data={
                        "Result": {
                            "InnerUploadAddress": {
                                "UploadNodes": [
                                    {
                                        "Vid": "v15044gf0000synth8mb",
                                        "UploadHost": "tos-useast5-up.tiktokcdn-us.com",
                                        "SessionKey": "sess_key_synth",
                                        "StoreInfos": [
                                            {
                                                "StoreUri": "tos-useast5-v-0068-tx/synth_8mb",
                                                "Auth": "SpaceKey/musical.ly/0/:version:v2:synth",
                                                "UploadID": "up_live_8mb",
                                            }
                                        ],
                                    }
                                ]
                            }
                        }
                    },
                )
            if "phase=transfer" in url or "phase=finish" in url:
                return ApiResponse(url=url, status_code=200, headers={}, body=b'{"code":2000}', json_data={"code": 2000})
            if "Action=CommitUploadInner" in url:
                return ApiResponse(
                    url=url,
                    status_code=200,
                    headers={},
                    body=b"{}",
                    json_data={"Result": {"Results": [{"Vid": "v15044gf0000synth8mb", "VideoMeta": {"Width": 720, "Height": 1280, "Duration": 28.0}}]}},
                )
            return ApiResponse(url=url, status_code=200, headers={}, body=b"{}", json_data={})

        orch._dispatch_raw_request = fake_dispatch  # type: ignore[method-assign]
        sdk.call_catalog = lambda name, **kw: (  # type: ignore[method-assign]
            ApiResponse(
                url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/upload/authkey/",
                status_code=200,
                headers={},
                body=b"{}",
                json_data={
                    "video_config": {
                        "fileHostName": "api16-core-useast5.tiktokv.us",
                        "authorization2": {
                            "access_key_id": "AKTP_SYNTH",
                            "secret_access_key": "SKTP_SYNTH",
                            "session_token": "STTP_SYNTH",
                            "space_name": "musical.ly",
                        },
                    }
                },
            )
            if name == "upload_authkey"
            else ApiResponse(
                url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/create/aweme/",
                status_code=200,
                headers={},
                body=b"{}",
                json_data={"status_code": 0, "aweme": {"aweme_id": "7490001112223334445"}},
            )
        )

        res = orch.execute_upload(
            VideoUploadTask(
                video_bytes=payload_8mb,
                caption="Chunking verification #test",
                privacy=VideoPrivacy.PRIVATE,
                emit_applog_precondition=False,
                run_content_precheck=False,
            )
        )
        self.assertTrue(res.success, res.error_message)
        self.assertEqual(res.slice_count, 5)
        transfer_calls = [c for c in captured_raw if "phase=transfer" in c["url"]]
        self.assertEqual(len(transfer_calls), 5)
        for tc in transfer_calls:
            self.assertNotIn("crc32=", tc["url"])
            self.assertIn("X-Upload-Content-CRC32", tc["headers"])
            self.assertEqual(tc["headers"].get("Cookie"), "")
            self.assertNotIn("Content-CRC32", tc["headers"])
            self.assertNotIn("X-Tos-Crc32", tc["headers"])
            self.assertNotIn("Content-Range", tc["headers"])
        finish_calls = [c for c in captured_raw if "phase=finish" in c["url"]]
        self.assertEqual(len(finish_calls), 1)
        expected_finish = ",".join(f"{c.part_number}:{c.crc32_hex}" for c in chunks_2m).encode("utf-8")
        self.assertEqual(finish_calls[0]["body"], expected_finish)

    def test_create_aweme_v36_5_4_form_fields_use_is_hard_code_and_omit_obsolete_keys(self) -> None:
        sdk = self._sdk()
        spec = ExtendedPublishVideoSpec(
            video_id="v15044gf0000synth",
            caption="Test #v36",
            privacy=VideoPrivacy.PRIVATE,
            video_duration_ms=28000,
            video_fps=30,
        )
        form = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec)
        self.assertEqual(form.get("is_hard_code"), "1")
        self.assertEqual(form.get("file_fps"), "30")
        self.assertEqual(form.get("is_long_video"), "0")
        self.assertNotIn("is_hardcode", form)
        self.assertNotIn("video_duration_ms", form)
        self.assertNotIn("new_post_flow", form)

        import gzip as _gzip

        pub_req = sdk.prepare_catalog_request("create_aweme", payload={"video_id": "v15044gf0000synth"})
        self.assertEqual(pub_req["headers"].get("content-encoding"), "gzip")
        self.assertEqual(pub_req["body"][:2], b"\x1f\x8b")
        pub_body = _gzip.decompress(pub_req["body"]).decode("utf-8")
        self.assertIn("is_hard_code=1", pub_body)
        self.assertNotIn("is_hardcode=", pub_body)

        auth_req = sdk.prepare_catalog_request("upload_authkey", payload={})
        auth_body = (auth_req.get("body") or b"").decode("utf-8", errors="ignore")
        self.assertNotIn("hw_video_codec", auth_body)

    def test_unidbg_device_profile_syncs_soc_hardware_and_ttencrypt_url_handles_bare_origin(self) -> None:
        from dataclasses import replace
        from src.device_register import generate_realistic_device
        from src.signer import resolve_unidbg_endpoints
        from src.ttencrypt import resolve_unidbg_ttencrypt_url

        pixel = replace(
            generate_realistic_device(region="US"),
            device_brand="google",
            device_manufacturer="Google",
            device_model="Pixel 8 Pro",
            device_code="husky",
            soc_board="zuma",
        )
        prof = pixel.to_unidbg_device_profile(device_id="7716917916013168141", install_id="7716917989807884045")
        self.assertEqual(prof["hardware"], "husky")
        self.assertIn("Tensor", prof["cpuHardware"])
        self.assertEqual(resolve_unidbg_ttencrypt_url("http://127.0.0.1:5099"), "http://127.0.0.1:5099/ttencrypt")
        self.assertEqual(resolve_unidbg_ttencrypt_url("http://127.0.0.1:5099/sign"), "http://127.0.0.1:5099/ttencrypt")
        self.assertEqual(
            resolve_unidbg_endpoints("http://127.0.0.1:5099", suffix="/ttencrypt")[0],
            "http://127.0.0.1:5099/ttencrypt",
        )

    def test_mumu_wave2_and_wave3_dm_status_and_applog_schema_parity(self) -> None:
        sdk_out = self._sdk()
        hdrs_out = sdk_out.apk_headers(req_ticket_ms=1796736859848, has_did=True)
        self.assertEqual(hdrs_out.get("x-tt-dm-status"), "login=0;ct=1;rt=7")

        sdk = self._sdk()
        sdk.client.import_cookies({"sessionid": "11223344556677889900aabbccddeeff"})
        hdrs = sdk.apk_headers(req_ticket_ms=1796736859848, has_did=True)
        self.assertEqual(hdrs.get("x-tt-dm-status"), "login=1;ct=1;rt=1")
        self.assertEqual(hdrs.get("passport-sdk-version"), "6030790")
        self.assertEqual(hdrs.get("sdk-version"), "2")
        self.assertEqual(hdrs.get("x-vc-bdturing-sdk-version"), "2.3.8.i18n")

        captured: list[dict] = []

        def fake_call(method: str, path: str, **kwargs):
            captured.append({"method": method, "path": path, "json_body": kwargs.get("json_body")})
            return ApiResponse(status_code=200, url=path, headers={}, body=b'{"magic_tag":"ss_app_log","message":"success"}')

        sdk.call = fake_call  # type: ignore[method-assign]
        sdk.send_app_log(events=[{"event": "launch", "params": {}}], encrypt=True)
        self.assertEqual(len(captured), 1)
        body = captured[0]["json_body"]
        self.assertIn("time_sync", body)
        self.assertIn("server_time", body["time_sync"])
        self.assertIn("local_time", body["time_sync"])
        hdr = body["header"]
        for key in ("platform", "sys_region", "carrier_region", "timezone_name", "timezone_offset", "sdk_version_name"):
            self.assertIn(key, hdr, f"Missing live MuMu AppLog header key: {key}")
        self.assertEqual(hdr["platform"], "Android")

    def test_mumu_wave4_useastred_vod_fallback_pns_uuid_and_create_aweme_parity(self) -> None:
        import json
        import uuid as _uuid

        sdk = self._sdk()
        hdrs = sdk.apk_headers(req_ticket_ms=1796738130805, has_did=True)
        pns_id = hdrs["x-metasec-pns-event-id"]
        self.assertFalse(pns_id.startswith("pns_v1_"))
        self.assertEqual(_uuid.UUID(pns_id).version, 4)

        spec = ExtendedPublishVideoSpec(
            video_id="v26044gc0000synth",
            caption="wave4 private",
            privacy=VideoPrivacy.PRIVATE,
            video_width=720,
            video_height=1280,
            video_bitrate=5822000,
            video_fps=30,
            video_duration_ms=10000,
        )
        form = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec)
        self.assertIn("c2pa_info", form)
        self.assertNotIn("c2pa", form)
        c2pa_obj = json.loads(form["c2pa_info"])
        self.assertIn("is_tiktok", c2pa_obj)
        self.assertEqual(form["content_type"], "video")
        self.assertEqual(form["now_media_type"], "post")
        self.assertEqual(form["initial_privacy_status"], "private")
        self.assertEqual(form["video_cnt"], "1")
        self.assertEqual(form["pic_cnt"], "0")
        self.assertEqual(form["is_multi_content"], "0")
        self.assertEqual(form["mixed_type"], "0")
        self.assertEqual(form["segment_count"], "1")
        self.assertEqual(form["segment_durations"], "10.000")
        self.assertEqual(form["allow_create_sticker"], "1")
        self.assertEqual(form["allow_adding_to_story"], "1")
        imp = json.loads(form["import_video_info"])
        self.assertEqual(imp, [{"h": 1280, "w": 720, "b": 5822, "e": 30}])

        orch = TikTokVideoUploadOrchestrator(sdk)
        sdk._store_country = "IT"
        captured_urls: list[str] = []

        def fake_call_catalog(name: str, **kwargs):
            if name == "upload_authkey":
                auth_payload = {
                    "status_code": 0,
                    "video_config": {
                        "videoHostName": "api-va.tiktokv.com",
                        "fileHostName": "tos-useast2a16-up.tiktokcdn.com",
                        "uploadRegion": "US",
                        "sliceSize": 524288,
                        "authorization2": {
                            "access_key_id": "AKTP_USEASTRED",
                            "secret_access_key": "SKTP_USEASTRED",
                            "session_token": "STTP_USEASTRED",
                            "space_name": "musical.ly",
                        },
                    },
                }
                return ApiResponse(
                    status_code=200,
                    url="https://api16-core-useastred.tiktokv.eu/aweme/v1/upload/authkey/",
                    headers={},
                    body=json.dumps(auth_payload).encode("utf-8"),
                    json_data=auth_payload,
                )
            pub_payload = {"status_code": 0, "aweme": {"aweme_id": "7716931500930764071"}}
            return ApiResponse(
                status_code=200,
                url="https://api16-core-useastred.tiktokv.eu/aweme/v1/create/aweme/",
                headers={},
                body=json.dumps(pub_payload).encode("utf-8"),
                json_data=pub_payload,
            )

        def fake_dispatch(*, method: str, url: str, headers: dict, body: bytes = b"", timeout_sec: float = 20.0) -> ApiResponse:
            captured_urls.append(url)
            if "Action=ApplyUploadInner" in url:
                if "api-va.tiktokv.com" in url:
                    err_payload = {"ResponseMetadata": {"Error": {"CodeN": 100029, "Code": "CheckAuthenticationError"}}}
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={},
                        body=json.dumps(err_payload).encode("utf-8"),
                        json_data=err_payload,
                    )
                ok_payload = {
                    "Result": {
                        "InnerUploadAddress": {
                            "UploadNodes": [{
                                "Vid": "v26044gc0000synth",
                                "UploadHost": "tos-useast2b19-up.tiktokcdn-eu.com",
                                "SessionKey": "sk_eu_red",
                                "StoreInfos": [{"StoreUri": "tos-useast2a-v-0068c001-euttp/vid", "Auth": "auth_eu", "UploadID": "up_eu"}],
                            }]
                        }
                    }
                }
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={},
                    body=json.dumps(ok_payload).encode("utf-8"),
                    json_data=ok_payload,
                )
            if "Action=CommitUploadInner" in url:
                c_payload = {"Result": {"Results": [{"Vid": "v26044gc0000synth", "VideoMeta": {"Width": 720, "Height": 1280, "Duration": 10.0}}]}}
                return ApiResponse(status_code=200, url=url, headers={}, body=json.dumps(c_payload).encode("utf-8"), json_data=c_payload)
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch._dispatch_raw_request = fake_dispatch  # type: ignore[method-assign]
        res = orch.execute_upload(
            VideoUploadTask(
                video_bytes=b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + b"\x00" * 1024,
                caption="wave4 private",
                privacy=VideoPrivacy.PRIVATE,
                run_content_precheck=False,
                emit_applog_precondition=False,
            ),
            dry_run=False,
        )
        self.assertTrue(res.success, res.error_message)
        apply_urls = [u for u in captured_urls if "Action=ApplyUploadInner" in u]
        self.assertEqual(len(apply_urls), 1)
        self.assertIn("api16-core-useastred.tiktokv.eu", apply_urls[0])
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(apply_urls[0]).query)
        self.assertEqual(qs.get("UseQuic"), ["false"])
        self.assertEqual(qs.get("appid"), ["1233"])
        self.assertEqual(qs.get("version_code"), ["2023605040"])
        self.assertEqual(qs.get("StoreRegion"), ["IT"])

    def test_mumu_sweeps_a_to_e_mobile_phone_apis_parity(self) -> None:
        import os
        from types import SimpleNamespace
        from unittest.mock import patch
        from src.api_catalog import TIKTOK_API_CATALOG, resolve_regional_host
        from src.creator_cli_ops import (
            build_full_creator_stats,
            fetch_remote_creator_videos,
            fetch_violations_and_health,
        )

        self.assertEqual(
            resolve_regional_host(region="IT", store_idc="no1a", host_type="webcast"),
            "https://webcast16-normal-no1a.tiktokv.eu",
        )
        self.assertEqual(
            resolve_regional_host(region="IT", store_idc="no1a", host_type="inapp_web"),
            "https://www-ttp2.tiktokw.eu",
        )
        self.assertEqual(
            resolve_regional_host(region="US", store_idc="useast5", host_type="inapp_web"),
            "https://www.tiktok.com",
        )

        for name in (
            "user_profile_self_v1",
            "user_private_posts",
            "mobile_analytics_insights_v1",
            "mobile_m10n_landing",
            "mobile_m10n_settings",
            "mobile_m10n_all_programs",
            "mobile_m10n_balance_details",
            "mobile_m10n_reward_analytics",
            "mobile_m10n_reward_analytics_per_post",
            "mobile_moderation_penalties",
            "mobile_wallet_total_balance",
            "mobile_studio_platform_page",
            "mobile_webcast_violation_multi_status",
        ):
            self.assertIn(name, TIKTOK_API_CATALOG, f"Missing live-verified mobile spec: {name}")
            self.assertNotIn(TIKTOK_API_CATALOG[name].host_type, ("web", "webcast_web"))

        sdk = self._sdk()
        sdk._store_idc = "no1a"
        sdk.client.import_cookies({"sessionid": "a" * 32, "uid_tt": "7716514521204081697"})

        pen_req = sdk.prepare_catalog_request("mobile_moderation_penalties")
        self.assertIn("www-ttp2.tiktokw.eu/api/moderation/penalties", pen_req["url"])
        self.assertIn("is_ags_version=1", pen_req["url"])
        self.assertFalse(bool(pen_req.get("use_web_transport")))

        tfa_req = sdk.prepare_catalog_request("passport_2fa_get_list")
        self.assertIn("support_webview=1", tfa_req["url"])

        sent_commit: list[dict] = []

        def fake_exec_commit(req: dict) -> ApiResponse:
            sent_commit.append(req)
            return ApiResponse(status_code=200, url=req["url"], headers={}, body=b'{"status_code":0}', json_data={"status_code": 0})

        sdk.client.execute = fake_exec_commit  # type: ignore[method-assign]
        prof_res = sdk.update_user_profile(signature="hello", dry_run=False)
        self.assertTrue(prof_res["success"])
        commit_body = urllib.parse.parse_qs(sent_commit[0]["body"].decode("utf-8"))
        self.assertEqual(commit_body.get("uid"), ["7716514521204081697"])
        self.assertEqual(commit_body.get("page_from"), ["1"])
        self.assertEqual(commit_body.get("signature"), ["hello"])
        self.assertEqual(commit_body.get("signature_extra"), ["[]"])

        called_specs: list[str] = []

        class _MobileOnlyFakeSdk:
            def __init__(self) -> None:
                self.device_id = "7716917918994744865"
                self.profile = SimpleNamespace(region="IT", language="en")
                self.client = SimpleNamespace(export_cookies=lambda: {"uid_tt": "7716514521204081697", "sessionid": "a" * 32})
                self.studio_analytics_suite = SimpleNamespace(
                    fetch_studio_overview_insights=lambda **_kw: {"views_month": 500},
                    fetch_audience_intelligence=lambda **_kw: {},
                    fetch_studio_hash_count=lambda: {},
                    fetch_publish_settings=lambda: {},
                    fetch_studio_manage_items=lambda **_kw: (_ for _ in ()).throw(PermissionError("web blocked")),
                )
                self.payout_wallet_suite = SimpleNamespace(fetch_payout_wallet_status=lambda **_kw: None)

            def call_catalog(self, name: str, **_kw):
                called_specs.append(name)
                if name in ("web_moderation_penalties", "studio_manage_item_list_v1", "studio_web_user"):
                    raise PermissionError("Web endpoint blocked in mobile-only mode")
                if name == "mobile_moderation_penalties":
                    return ApiResponse(
                        status_code=200,
                        url="https://www-ttp2.tiktokw.eu/api/moderation/penalties",
                        headers={},
                        body=b"{}",
                        json_data={
                            "status_code": 0,
                            "account_penalties": [{"penalty_id": "acc_1", "reason": "strike"}],
                            "posts_with_penalties": [{"itemId": "7716931500930764071", "penalty_id": "p_1", "penalty_title": "Originality"}],
                        },
                    )
                if name == "user_profile_self_v1":
                    return ApiResponse(
                        status_code=200,
                        url="https://api16-core-no1a.tiktokv.eu/tiktok/user/profile/self/v1",
                        headers={},
                        body=b"{}",
                        json_data={"status_code": 0, "user": {"follower_count": 42, "total_favorited": 100, "aweme_count": 2, "unique_id": "platostark6682"}},
                    )
                if name == "user_posts":
                    return ApiResponse(
                        status_code=200,
                        url="https://api16-core-no1a.tiktokv.eu/aweme/v1/aweme/post/",
                        headers={},
                        body=b"{}",
                        json_data={"status_code": 0, "aweme_list": [{"aweme_id": "7710001", "desc": "pub", "statistics": {"play_count": 120}, "video": {"duration": 12000}}]},
                    )
                if name == "user_private_posts":
                    return ApiResponse(
                        status_code=200,
                        url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/private/aweme/",
                        headers={},
                        body=b"{}",
                        json_data={"status_code": 0, "aweme_list": [{"aweme_id": "7716931500930764071", "desc": "priv", "status": {"private_status": 1}, "statistics": {"play_count": 0}, "video": {"duration": 10000}}]},
                    )
                return ApiResponse(status_code=200, url="https://api16-normal-no1a.tiktokv.eu/", headers={}, body=b"{}", json_data={"status_code": 0})

        with patch.dict(os.environ, {"TIKTOK_REMOTE_SIGN_ONLY": "1"}, clear=False):
            fake = _MobileOnlyFakeSdk()
            viol_rep = fetch_violations_and_health(fake)  # type: ignore[arg-type]
            self.assertTrue(viol_rep["available"])
            self.assertEqual(viol_rep["strike_count"], 1)
            self.assertEqual(len(viol_rep["violations"]), 1)
            self.assertEqual(viol_rep["violations"][0]["aweme_id"], "7716931500930764071")
            self.assertIn("mobile_moderation_penalties", called_specs)
            self.assertNotIn("web_moderation_penalties", called_specs)

            stats_rep = build_full_creator_stats(fake, account_id="7716514521204081697")  # type: ignore[arg-type]
            self.assertEqual(stats_rep["analytics"]["followers"], 42)
            self.assertIn("mobile_m10n_all_programs", called_specs)
            self.assertIn("mobile_m10n_reward_analytics", called_specs)
            self.assertIn("user_profile_self_v1", called_specs)

            vids_rep = fetch_remote_creator_videos(fake)  # type: ignore[arg-type]
            self.assertTrue(vids_rep["available"])
            self.assertEqual(vids_rep["item_count"], 2)
            by_id = {v["aweme_id"]: v for v in vids_rep["items"]}
            self.assertEqual(by_id["7710001"]["privacy"], "public")
            self.assertEqual(by_id["7716931500930764071"]["privacy"], "private")


if __name__ == "__main__":
    unittest.main()
