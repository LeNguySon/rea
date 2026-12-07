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
        self.assertEqual(tables, {"cookies"})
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

        pub_req = sdk.prepare_catalog_request("create_aweme", payload={"video_id": "v15044gf0000synth"})
        pub_body = pub_req["body"].decode("utf-8")
        self.assertIn("is_hard_code=1", pub_body)
        self.assertNotIn("is_hardcode=", pub_body)

        auth_req = sdk.prepare_catalog_request("upload_authkey", payload={})
        auth_body = (auth_req.get("body") or b"").decode("utf-8", errors="ignore")
        self.assertNotIn("hw_video_codec", auth_body)


if __name__ == "__main__":
    unittest.main()
