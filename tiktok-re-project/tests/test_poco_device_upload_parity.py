import json
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from src.api_catalog import ExtendedPublishVideoSpec, TikTokVideoUploadEngine, VideoPrivacy
from src.feature_suites import TikTokAdvancedVideoManager, VideoUploadTask


def _minimal_mp4_bytes(size: int = 2048) -> bytes:
    head = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
    return head + b"\x00" * max(0, size - len(head))


class TestPocoDeviceUploadParity(unittest.TestCase):
    def test_build_create_aweme_form_payload_generates_markup_text_and_rich_text_extra(self) -> None:
        spec = ExtendedPublishVideoSpec(
            video_id="v26044gc0000dcg3u5nog65tmd1q4130",
            caption="Poco F5 live parity test #test #fyp",
            privacy=VideoPrivacy.PRIVATE,
            video_width=576,
            video_height=1024,
            video_bitrate=6_194_000,
            video_fps=30,
            video_duration_ms=6000,
            upload_dur_sec=3.2,
        )
        form = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec)
        self.assertEqual(form["text"], "Poco F5 live parity test #test #fyp")
        self.assertEqual(form["markup_text"], 'Poco F5 live parity test <h id="1">#test</h> <h id="2">#fyp</h>')
        self.assertEqual(form["caption_word_cnt"], str(len(spec.caption)))
        self.assertEqual(form["text_added"], "0")

        spans = json.loads(form["text_extra"])
        self.assertEqual(len(spans), 2)
        self.assertEqual(spans[0]["hashtag_name"], "test")
        self.assertEqual(spans[0]["tag_id"], "1")
        self.assertEqual(spans[1]["hashtag_name"], "fyp")
        self.assertEqual(spans[1]["tag_id"], "2")
        for span in spans:
            self.assertEqual(span["sub_type"], 0)
            self.assertEqual(span["line_idx"], 0)
            self.assertIs(span["isDuet"], False)
            self.assertIs(span["is_preset"], False)
            self.assertIs(span["isTransient"], False)

        emoji_caption = "🔥 #fyp @alice"
        markup, helper_spans = TikTokVideoUploadEngine.build_caption_markup_and_text_extra(emoji_caption)
        self.assertEqual(markup, '🔥 <h id="1">#fyp</h> @alice')
        self.assertEqual(helper_spans[0]["hashtag_name"], "fyp")
        self.assertEqual(helper_spans[0]["start"], 3)
        self.assertEqual(helper_spans[0]["end"], 7)
        self.assertEqual(helper_spans[0]["tag_id"], "1")
        self.assertEqual(helper_spans[1]["user_id"], "alice")
        self.assertEqual(helper_spans[1]["start"], 8)
        self.assertEqual(helper_spans[1]["end"], 14)

        mgr_spans = TikTokAdvancedVideoManager.parse_caption_text_extra(emoji_caption)
        self.assertEqual(mgr_spans, helper_spans)

    def test_build_create_aweme_form_payload_includes_poco_c2pa_and_organic_creation_fields(self) -> None:
        spec_short = ExtendedPublishVideoSpec(
            video_id="v26044gc0000poco",
            caption="clip #fyp",
            privacy=VideoPrivacy.PRIVATE,
            video_width=576,
            video_height=1024,
            video_bitrate=6_194_000,
            video_fps=30,
            video_duration_ms=6000,
            upload_dur_sec=2.5,
        )
        form = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec_short)
        c2pa = json.loads(form["c2pa_info"])
        self.assertEqual(c2pa["total_audio"], 0)
        c2pa_extra = json.loads(c2pa["c2pa_extra_data"])
        self.assertEqual(c2pa_extra["aigc_percentage_type"], 0)
        self.assertEqual(c2pa_extra["has_invisible_watermark"], 2)
        self.assertEqual(c2pa["total_vid"], 1)
        self.assertEqual(c2pa["total_src"], 1)
        self.assertGreater(c2pa["upload_dur"], 0.0)

        expected = {
            "fast_import": "1",
            "h264_high_profile": "1",
            "has_original_audio": "1",
            "has_original_vframe": "2",
            "encode_hdr_type": "0",
            "is_multi_video_upload": "false",
            "is_upload_audio_track": "false",
            "is_composer": "1",
            "is_draft": "0",
            "is_trimmed": "0",
            "is_original_filter": "1",
            "beautify_used": "2",
            "filter_value": "-1.0",
            "origin_volume": "50",
            "music_volume": "0",
            "music_selected_from": "original",
            "music_begin_time": "0",
            "music_end_time": "6000",
            "enable_auto_caption": "1",
            "selected_asr_lang": "en",
            "tab_name": "video_15",
            "branded_content_type": "0",
            "mature_theme_type": "0",
            "studio_content_filter_type": "0",
            "geofencing_regions": "[]",
            "interaction_stickers": "[]",
            "tts_voice_attr": "[]",
            "vc_filter_attr": "[]",
        }
        for k, v in expected.items():
            self.assertEqual(form.get(k), v, f"mismatch on {k}")

        self.assertGreaterEqual(int(form["shoot_publish_duration"]), 8500)
        self.assertIsInstance(json.loads(form["tracking_events"]), dict)
        self.assertIsInstance(json.loads(form["publish_attribution_params"]), dict)
        self.assertIsInstance(json.loads(form["ugc_template_post_info"]), dict)

        spec_long = ExtendedPublishVideoSpec(
            video_id="v26044gc0000long",
            caption="long clip",
            privacy=VideoPrivacy.PUBLIC,
            video_duration_ms=65000,
        )
        form_long = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec_long)
        self.assertEqual(form_long["tab_name"], "")

    def test_mobile_vod_headers_match_bdfileupload_and_isolate_web_space(self) -> None:
        from src.sdk import TikTokSDK

        sdk = TikTokSDK(fallback_python=True)
        orch = sdk.video_upload_orchestrator

        mob = orch._mobile_vod_headers(
            {"Host": "tos-useast2b16-up.tiktokcdn-eu.com", "Cookie": ""},
            file_type="video",
            space_name="musical.ly",
            is_tos_upload=True,
            is_web_space=False,
        )
        self.assertRegex(mob.get("User-Agent", ""), r"^BDFileUpload\(\d+\)$")
        self.assertEqual(mob.get("X-TT-Vod-File-Type"), "video")
        self.assertEqual(mob.get("X-TT-Vod-Space-Name"), "musical.ly")
        self.assertEqual(mob.get("Accept-Encoding"), "identity")
        self.assertEqual(mob.get("x-tt-pba-enable"), "1")
        self.assertEqual(mob.get("rpc-persist-pyxis-policy-v-tnc"), "1")
        self.assertRegex(mob.get("x-tt-trace-id", ""), r"^00-[0-9a-f]{32}-[0-9a-f]{16}-01$")
        self.assertEqual(mob.get("Cookie"), "")

        web = orch._mobile_vod_headers(
            {"Host": "tos-va.tiktokcdn.com", "Cookie": ""},
            file_type="video",
            space_name="tiktok",
            is_tos_upload=True,
            is_web_space=True,
        )
        self.assertNotIn("BDFileUpload", web.get("User-Agent", ""))
        self.assertNotIn("X-TT-Vod-File-Type", web)
        self.assertNotIn("X-TT-Vod-Space-Name", web)
        self.assertNotIn("x-tt-pba-enable", web)
        self.assertNotIn("rpc-persist-pyxis-policy-v-tnc", web)

    def test_execute_upload_sends_dynamic_version_uid_and_bdfileupload_headers(self) -> None:
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        def _run_case(user_id: str, extra_cookies: dict[str, str] | None = None) -> tuple[list[dict[str, object]], object]:
            sdk = TikTokSDK(fallback_python=True)
            sdk.client.update_version_code = "2024001040"
            sdk.user_id = user_id
            if extra_cookies:
                sdk.client.import_cookies(extra_cookies)

            def fake_call_catalog(name: str, **kwargs: object) -> ApiResponse:
                if name == "upload_authkey":
                    return ApiResponse(
                        status_code=200,
                        url="https://api16-va.tiktokv.com/aweme/v1/upload/authkey/",
                        headers={},
                        body=b"{}",
                        json_data={
                            "video_config": {
                                "fileHostName": "api-va.tiktokv.com",
                                "uploadRegion": "US",
                                "sliceSize": 524288,
                                "authorization2": {
                                    "access_key_id": "AK_POCO",
                                    "secret_access_key": "SK_POCO",
                                    "session_token": "ST_POCO",
                                    "space_name": "musical.ly",
                                },
                            }
                        },
                    )
                return ApiResponse(
                    status_code=200,
                    url="https://api16-va.tiktokv.com/aweme/v1/create/aweme/",
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "aweme": {"aweme_id": "7719999999999999999"}},
                )

            raw_calls: list[dict[str, object]] = []

            def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 30.0) -> ApiResponse:
                raw_calls.append({"method": method, "url": url, "headers": dict(headers), "body_len": len(body)})
                if "ApplyUploadInner" in url:
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={},
                        body=b"{}",
                        json_data={
                            "Result": {
                                "InnerUploadAddress": {
                                    "UploadNodes": [
                                        {
                                            "Vid": "v26044gc_poco",
                                            "UploadHost": "tos-useast2b16-up.tiktokcdn-eu.com",
                                            "SessionKey": "skey_poco",
                                            "StoreInfos": [{"StoreUri": "tos-useast2a-v-0068-euttp/abc", "Auth": "auth_poco"}],
                                        }
                                    ]
                                }
                            }
                        },
                    )
                if "CommitUploadInner" in url:
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={},
                        body=b"{}",
                        json_data={"Result": {"Results": [{"Vid": "v26044gc_poco", "VideoMeta": {"Width": 576, "Height": 1024}}]}},
                    )
                return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

            sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
            orch = sdk.video_upload_orchestrator
            orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
            orch._dispatch_tos_with_retry = fake_raw  # type: ignore[method-assign]

            with tempfile.TemporaryDirectory() as tmpdir:
                clip = Path(tmpdir) / "poco.mp4"
                clip.write_bytes(_minimal_mp4_bytes(2048))
                res = orch.execute_upload(
                    VideoUploadTask(
                        video_path=str(clip),
                        caption="Poco parity #test",
                        privacy=VideoPrivacy.PRIVATE,
                        emit_applog_precondition=False,
                        upload_poster=False,
                        post_commit_dwell_range=(0.0, 0.0),
                    ),
                    dry_run=False,
                )
            return raw_calls, res

        calls, res = _run_case("7716514521204081697")
        self.assertTrue(res.success, getattr(res, "error_message", ""))
        apply_call = next(c for c in calls if "ApplyUploadInner" in str(c["url"]))
        apply_url = str(apply_call["url"])
        self.assertIn("version_code=2024001040", apply_url)
        self.assertIn("update_version_code=2024001040", apply_url)
        self.assertIn("uid=7716514521204081697", apply_url)
        apply_hdrs = apply_call["headers"]
        assert isinstance(apply_hdrs, dict)
        self.assertRegex(str(apply_hdrs.get("User-Agent", "")), r"^BDFileUpload\(\d+\)$")
        self.assertEqual(apply_hdrs.get("X-TT-Vod-File-Type"), "video")
        self.assertEqual(apply_hdrs.get("X-TT-Vod-Space-Name"), "musical.ly")
        self.assertEqual(apply_hdrs.get("Cookie"), "")

        tos_call = next(c for c in calls if "/upload/v1/" in str(c["url"]))
        tos_hdrs = tos_call["headers"]
        assert isinstance(tos_hdrs, dict)
        self.assertRegex(str(tos_hdrs.get("User-Agent", "")), r"^BDFileUpload\(\d+\)$")
        self.assertEqual(tos_hdrs.get("X-TT-Vod-File-Type"), "video")
        self.assertEqual(tos_hdrs.get("X-TT-Vod-Space-Name"), "musical.ly")
        self.assertEqual(tos_hdrs.get("Accept-Encoding"), "identity")
        self.assertEqual(tos_hdrs.get("x-tt-pba-enable"), "1")
        self.assertEqual(tos_hdrs.get("rpc-persist-pyxis-policy-v-tnc"), "1")
        self.assertIn("x-tt-trace-id", tos_hdrs)
        self.assertEqual(tos_hdrs.get("Cookie"), "")

        neg_calls, neg_res = _run_case("", extra_cookies={"uid_tt": "deadbeef1234"})
        self.assertTrue(neg_res.success, getattr(neg_res, "error_message", ""))
        neg_apply_url = str(next(c for c in neg_calls if "ApplyUploadInner" in str(c["url"]))["url"])
        self.assertNotIn("uid=", neg_apply_url)

    def test_live_mobile_upload_rejects_server_schedule_before_stage1(self) -> None:
        from src.sdk import TikTokSDK

        sdk = TikTokSDK(fallback_python=True)
        catalog_calls: list[str] = []
        raw_calls: list[str] = []

        def fail_catalog(name: str, **kwargs: object) -> object:
            catalog_calls.append(name)
            raise AssertionError(f"call_catalog({name}) must not run when live MobileFeed has schedule_time")

        def fail_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 30.0) -> object:
            raw_calls.append(url)
            raise AssertionError(f"_dispatch_raw_request({url}) must not run")

        sdk.call_catalog = fail_catalog  # type: ignore[method-assign]
        orch = sdk.video_upload_orchestrator
        orch._dispatch_raw_request = fail_raw  # type: ignore[method-assign]
        orch._dispatch_tos_with_retry = fail_raw  # type: ignore[method-assign]

        with tempfile.TemporaryDirectory() as tmpdir:
            clip = Path(tmpdir) / "sched.mp4"
            clip.write_bytes(_minimal_mp4_bytes(2048))
            res = sdk.upload_video(
                video_path=str(clip),
                caption="sched #test",
                privacy=VideoPrivacy.PUBLIC,
                schedule_time=1797299400,
                use_studio_web_publish=False,
                dry_run=False,
            )
            dry_res = sdk.upload_video(
                video_path=str(clip),
                caption="sched dry #test",
                privacy=VideoPrivacy.PUBLIC,
                schedule_time=1797299400,
                use_studio_web_publish=False,
                dry_run=True,
            )

        self.assertFalse(res.success)
        self.assertTrue(res.is_scheduled)
        self.assertFalse(res.is_ambiguous)
        self.assertEqual(res.error_code, 5)
        self.assertEqual(res.stages_completed, [])
        self.assertIn("schedule_time", res.error_message)
        self.assertEqual(catalog_calls, [])
        self.assertEqual(raw_calls, [])
        self.assertTrue(dry_res.success)
        self.assertTrue(dry_res.is_scheduled)

    def test_dispatch_raw_request_preserves_web_space_without_bdfileupload_leak(self) -> None:
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        sdk = TikTokSDK(fallback_python=True)
        sdk.client.user_agent = ""
        captured: list[dict[str, object]] = []

        def fake_execute_prepared(prepared: dict[str, object], timeout: float = 30.0) -> ApiResponse:
            captured.append(prepared)
            return ApiResponse(status_code=200, url=str(prepared["url"]), headers={}, body=b"{}", json_data={})

        sdk.client.transport.execute_prepared = fake_execute_prepared  # type: ignore[method-assign]
        orch = sdk.video_upload_orchestrator
        web_hdrs = orch._mobile_vod_headers({"Host": "tos-va.tiktokcdn.com"}, is_web_space=True)
        orch._dispatch_raw_request(method="GET", url="https://vod-va.tiktokv.com/", headers=web_hdrs)

        self.assertEqual(len(captured), 1)
        sent_hdrs = captured[0]["headers"]
        assert isinstance(sent_hdrs, dict)
        self.assertNotIn("BDFileUpload", str(sent_hdrs.get("User-Agent", "")))
        for mobile_hdr in (
            "X-TT-Vod-File-Type",
            "X-TT-Vod-Space-Name",
            "x-tt-pba-enable",
            "rpc-persist-pyxis-policy-v-tnc",
        ):
            self.assertNotIn(mobile_hdr, sent_hdrs)

    def test_origin_volume_zero_for_non_original_sound_and_caption_regex_ignores_emails_and_urls(self) -> None:
        spec = ExtendedPublishVideoSpec(
            video_id="v1",
            caption="x",
            is_original_sound=False,
            music_id="123",
        )
        form = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec)
        self.assertEqual(form["origin_volume"], "0")
        self.assertEqual(form["original"], "0")
        self.assertEqual(form["music_volume"], "50")

        markup, spans = TikTokVideoUploadEngine.build_caption_markup_and_text_extra(
            "Email contact@gmail.com https://a.com/#top C#dev #real @alice"
        )
        self.assertEqual(
            markup,
            'Email contact@gmail.com https://a.com/#top C#dev <h id="1">#real</h> @alice',
        )
        self.assertEqual(len(spans), 2)
        self.assertEqual(spans[0]["type"], 1)
        self.assertEqual(spans[0]["hashtag_name"], "real")
        self.assertEqual(spans[1]["type"], 0)
        self.assertEqual(spans[1]["user_id"], "alice")

    def test_cli_upload_video_rejects_live_mobile_schedule_before_warmup_or_elevation(self) -> None:
        import contextlib
        import io
        from unittest.mock import patch
        from src import sdk as sdk_mod

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_db = str(Path(tmpdir) / "probe.db")
            clip = Path(tmpdir) / "clip.mp4"
            clip.write_bytes(_minimal_mp4_bytes(1024))
            buf = io.StringIO()
            with (
                patch.object(
                    sdk_mod.TikTokSDK,
                    "from_store",
                    side_effect=AssertionError("TikTokSDK.from_store must not run"),
                ),
                contextlib.redirect_stdout(buf),
            ):
                rc = sdk_mod.main(
                    [
                        "--db",
                        tmp_db,
                        "--region",
                        "US",
                        "upload-video",
                        "--live",
                        "--video",
                        str(clip),
                        "--schedule-time",
                        "1797299400",
                    ]
                )
        payload = json.loads(buf.getvalue())
        self.assertEqual(rc, 1)
        self.assertIs(payload["success"], False)
        self.assertIs(payload["is_scheduled"], True)
        self.assertIs(payload["is_ambiguous"], False)
        self.assertEqual(payload["error_code"], 5)

    def test_upload_authkey_sends_empty_body_and_poco_create_aweme_organic_context(self) -> None:
        from src.api_catalog import AppLogPreconditionBuilder
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        sdk = TikTokSDK(fallback_python=True)
        auth_req = sdk.prepare_catalog_request("upload_authkey", payload={})
        self.assertEqual(auth_req["body"], b"")
        self.assertIn("application/x-www-form-urlencoded", str(auth_req["headers"].get("content-type", "")))

        ai_req = sdk.prepare_catalog_request("upload_authkey", payload={"purpose": "AI"})
        self.assertIn(b"purpose=AI", ai_req["body"])

        sdk._harvest_response_security_keys(
            ApiResponse(
                status_code=200,
                url="https://api16-normal-no1a.tiktokv.eu/aweme/v2/feed/",
                headers={},
                body=b"{}",
                json_data={"status_code": 0, "aweme_list": [{"aweme_id": "7412345678901234567"}]},
            )
        )
        self.assertEqual(sdk._last_seen_aweme_id, "7412345678901234567")

        orch = sdk.video_upload_orchestrator
        task = VideoUploadTask(video_path="clip.mp4", caption="poco #fyp", privacy=VideoPrivacy.PRIVATE)
        self.assertEqual(task.cover_tsp, 0.0)
        spec = orch.build_extended_publish_spec(task, video_id="v26044poco")
        self.assertEqual(spec.cover_tsp, 0.0)
        self.assertEqual(spec.shoot_way, "upload")
        self.assertEqual(spec.from_group_id, "7412345678901234567")

        form = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec)
        self.assertEqual(form["cover_tsp"], "0.0")
        self.assertEqual(form["is_hard_code"], "0")
        self.assertGreaterEqual(int(form["shoot_publish_duration"]), 18_000)
        self.assertEqual(form["from_group_id"], "7412345678901234567")
        attr = json.loads(form["publish_attribution_params"])
        self.assertEqual(attr["last_play_gid"], "7412345678901234567")
        self.assertEqual(attr["lastpage_play_gid"], "7412345678901234567")
        tev = json.loads(form["tracking_events"])
        self.assertEqual(tev["last_group_id"], "7412345678901234567")

        chain = AppLogPreconditionBuilder().build_video_publish_chain(video_id="v26044poco", creation_id="cid-1")
        self.assertEqual(chain[0]["params"]["shoot_way"], "upload")
        self.assertEqual(chain[2]["params"]["cover_tsp"], 0.0)

    def test_send_browsing_precondition_ignores_synthetic_placeholder_aweme_id(self) -> None:
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        sdk = TikTokSDK(fallback_python=True)
        sdk.send_app_log = lambda *a, **kw: ApiResponse(status_code=200, url="https://log", headers={}, body=b"{}", json_data={})  # type: ignore[method-assign]

        sdk.send_browsing_precondition()
        self.assertEqual(sdk._last_seen_aweme_id, "")

        sdk.send_browsing_precondition(aweme_id="7712345678901234567")
        self.assertEqual(sdk._last_seen_aweme_id, "7712345678901234567")

    def test_harvest_lanusk_on_non_feed_and_omits_empty_on_feed_without_headers(self) -> None:
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        sdk = TikTokSDK(fallback_python=True)
        non_feed = ApiResponse(
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/passport/token/beat/",
            headers={"x-bd-lanusk": "lanusk_tok_123", "x-bd-lanusv": "1.2"},
            body=b"{}",
            json_data={"message": "success"},
        )
        harvested_non_feed = sdk._harvest_response_security_keys(non_feed)
        self.assertEqual(harvested_non_feed.get("x_bd_client_key"), "lanusk_tok_123")
        self.assertEqual(harvested_non_feed.get("x_bd_kmsv"), "1.2")

        feed_no_hdr = ApiResponse(
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/aweme/v2/feed/",
            headers={},
            body=b"{}",
            json_data={"status_code": 0, "aweme_list": [{"aweme_id": "7499000111222333444"}]},
        )
        harvested_feed = sdk._harvest_response_security_keys(feed_no_hdr)
        self.assertEqual(sdk._last_seen_aweme_id, "7499000111222333444")
        self.assertNotIn("x_bd_client_key", harvested_feed)
        self.assertNotIn("x_bd_kmsv", harvested_feed)

    def test_last_seen_aweme_id_persists_across_store_sessions_and_cold_offline_skips_placeholder(self) -> None:
        from src.device_store import DeviceStore
        from src.device_register import DeviceRegistrationResult, generate_realistic_device
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "devices_shard_10.sqlite"
            store = DeviceStore(db_path=db_path)
            profile = generate_realistic_device(region="US")
            reg = DeviceRegistrationResult(
                device_id="7799000000000000101",
                install_id="7799000000000000102",
                cdid=profile.cdid,
                openudid=profile.openudid,
                raw_response={},
            )
            store.save(profile, reg)

            sdk_cold = TikTokSDK.from_store(db_path=db_path, device_id=reg.device_id, auto_register=False)
            sent_cold: list[list[dict[str, object]]] = []
            sdk_cold.send_app_log = lambda events=None, *, encrypt=True: sent_cold.append(list(events or [])) or ApiResponse(200, "https://log", {}, b"{}", {})  # type: ignore[method-assign]
            sdk_cold.send_browsing_precondition()
            self.assertEqual(len(sent_cold), 1)
            cold_json = json.dumps(sent_cold[0])
            self.assertNotIn("7290123456789012345", cold_json)
            self.assertFalse(any(ev.get("event") in ("feed_show", "video_play", "play_time") for ev in sent_cold[0]))

            sdk_cold._harvest_response_security_keys(
                ApiResponse(
                    status_code=200,
                    url="https://api16-va.tiktokv.com/aweme/v2/feed/",
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "aweme_list": [{"aweme_id": "7511223344556677889"}]},
                )
            )

            sdk_reopened = TikTokSDK.from_store(db_path=db_path, device_id=reg.device_id, auto_register=False)
            self.assertEqual(sdk_reopened._last_seen_aweme_id, "7511223344556677889")
            sent_warm: list[list[dict[str, object]]] = []
            sdk_reopened.send_app_log = lambda events=None, *, encrypt=True: sent_warm.append(list(events or [])) or ApiResponse(200, "https://log", {}, b"{}", {})  # type: ignore[method-assign]
            sdk_reopened.send_browsing_precondition()
            self.assertEqual(len(sent_warm), 1)
            warm_json = json.dumps(sent_warm[0])
            self.assertIn("7511223344556677889", warm_json)
            self.assertNotIn("7290123456789012345", warm_json)

            spec = sdk_reopened.video_upload_orchestrator.build_extended_publish_spec(
                VideoUploadTask(video_path="clip.mp4", caption="x", privacy=VideoPrivacy.PRIVATE),
                video_id="v1",
            )
            form = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec)
            self.assertEqual(form["from_group_id"], "7511223344556677889")
            self.assertEqual(json.loads(form["publish_attribution_params"])["last_play_gid"], "7511223344556677889")
            self.assertEqual(json.loads(form["publish_attribution_params"])["lastpage_play_gid"], "7511223344556677889")
            self.assertEqual(json.loads(form["tracking_events"])["last_group_id"], "7511223344556677889")

    def test_stream_upload_mode_batch_finish_dashed_uuid_and_omit_initupload(self) -> None:
        import hashlib
        from unittest.mock import patch
        from urllib.parse import parse_qs, urlsplit
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        uuid_v4_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        orig_bytes = _minimal_mp4_bytes(3_500_000)
        orig_sha256 = hashlib.sha256(orig_bytes).hexdigest()

        def _run_stream_case(*, batch_finish_status: int) -> tuple[list[dict[str, object]], dict[int, tuple[int, bytes]], object]:
            sdk = TikTokSDK(fallback_python=True)
            raw_calls: list[dict[str, object]] = []
            received_parts: dict[int, tuple[int, bytes]] = {}

            def fake_call_catalog(name: str, **kwargs: object) -> ApiResponse:
                if name == "upload_authkey":
                    auth_data = {
                        "video_config": {
                            "fileHostName": "api16-core-no1a.tiktokv.eu",
                            "uploadRegion": "DE",
                            "authorization2": {"access_key_id": "AK_STRM", "secret_access_key": "SK_STRM", "session_token": "ST_STRM", "space_name": "musical.ly"},
                        }
                    }
                    return ApiResponse(200, "https://api16-normal-no1a.tiktokv.eu/aweme/v1/upload/authkey/", {}, b"{}", auth_data)
                return ApiResponse(200, "https://api16-normal-no1a.tiktokv.eu/aweme/v1/create/aweme/", {}, b"{}", {"status_code": 0, "aweme": {"aweme_id": "7719580039917915425"}})

            def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 30.0) -> ApiResponse:
                raw_calls.append({"method": method, "url": url, "headers": dict(headers), "body": bytes(body)})
                if "Action=ApplyUploadInner" in url and "FileType=image" not in url:
                    node0 = {
                        "Vid": "v26044gc0000stream01",
                        "UploadHost": "tos-useast2b16-up.tiktokcdn-eu.com",
                        "Protocol": "tcp",
                        "SessionKey": "skey_stream_01",
                        "NodeConfig": {"UploadMode": "stream"},
                        "StoreInfos": [{"StoreUri": "tos-useast2a-v-0068-euttp/oU1AEhgCABi2", "Auth": "auth_stream_01", "UploadID": ""}],
                    }
                    sdk_p = {"dynamic_slice_mode": 1, "enable_omit_initupload": 1, "merge_request": 1, "low_slice_size": 1048576, "normal_slice_size": 2097152, "high_slice_size": 4194304, "max_socket_parallelism": 1}
                    return ApiResponse(200, url, {}, b"{}", {"Result": {"InnerUploadAddress": {"UploadNodes": [node0]}, "SDKParam": sdk_p}})
                if "phase=transfer" in url:
                    qs = parse_qs(urlsplit(url).query)
                    received_parts[int(qs["part_number"][0])] = (int(qs["part_offset"][0]), bytes(body))
                    return ApiResponse(200, url, {}, b'{"code":2000}', {"code": 2000})
                if "phase=batch_finish" in url:
                    if batch_finish_status != 200:
                        return ApiResponse(batch_finish_status, url, {}, b'{"code":5000}', {"code": 5000})
                    meta = {"Uri": "tos-useast2a-v-0068-euttp/oU1AEhgCABi2", "Width": 1080, "Height": 1920, "Duration": 20.0, "Size": len(orig_bytes)}
                    return ApiResponse(200, url, {}, b"{}", {"code": 2000, "data": {"post_upload_resp": {"results": [{"vid": "v26044gc0000stream01", "video_meta": meta}]}}})
                if "Action=CommitUploadInner" in url:
                    return ApiResponse(200, url, {}, b"{}", {"Result": {"Results": [{"Vid": "v26044gc0000stream01", "VideoMeta": {"Width": 1080, "Height": 1920}}]}})
                return ApiResponse(200, url, {}, b'{"code":2000}', {"code": 2000})

            sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
            orch = sdk.video_upload_orchestrator
            orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
            orch._dispatch_tos_with_retry = fake_raw  # type: ignore[method-assign]

            with (
                tempfile.TemporaryDirectory() as tmpdir,
                patch("src.feature_suites.sign_request", return_value={"x-gorgon": "8404strm", "x-khronos": "1700000200"}),
            ):
                clip = Path(tmpdir) / "stream_orig.mp4"
                clip.write_bytes(orig_bytes)
                res = orch.execute_upload(
                    VideoUploadTask(
                        video_path=str(clip),
                        caption="poco stream parity",
                        privacy=VideoPrivacy.PRIVATE,
                        emit_applog_precondition=False,
                        upload_poster=False,
                        post_commit_dwell_range=(0.0, 0.0),
                        post_publish_dwell_range=(0.0, 0.0),
                    ),
                    dry_run=False,
                )
            return raw_calls, received_parts, res

        calls, parts, res = _run_stream_case(batch_finish_status=200)
        self.assertTrue(res.success, getattr(res, "error_message", ""))
        self.assertIn("batch_finish_commit", res.stages_completed)
        self.assertFalse(any("phase=init" in str(c["url"]) for c in calls))
        self.assertFalse(any("phase=finish" in str(c["url"]) for c in calls))
        self.assertFalse(any("Action=CommitUploadInner" in str(c["url"]) for c in calls))

        transfer_calls = [c for c in calls if "phase=transfer" in str(c["url"])]
        self.assertGreaterEqual(len(transfer_calls), 2)
        seen_upload_ids: set[str] = set()
        for tc in transfer_calls:
            qs = parse_qs(urlsplit(str(tc["url"])).query)
            self.assertEqual(qs.get("uploadmode"), ["stream"])
            self.assertEqual(qs.get("offset"), ["0"])
            self.assertEqual(qs.get("retrans"), ["0"])
            self.assertEqual(int(qs["size"][0]), len(bytes(tc["body"])))
            seen_upload_ids.add(qs["uploadid"][0])
        self.assertEqual(len(seen_upload_ids), 1)
        gen_upload_id = next(iter(seen_upload_ids))
        self.assertRegex(gen_upload_id, uuid_v4_re)

        ordered = [chunk for _, (_, chunk) in sorted(parts.items(), key=lambda kv: kv[1][0])]
        reassembled = b"".join(ordered)
        self.assertEqual(len(reassembled), len(orig_bytes))
        self.assertEqual(hashlib.sha256(reassembled).hexdigest(), orig_sha256)

        bf_call = next(c for c in calls if "phase=batch_finish" in str(c["url"]))
        bf_qs = parse_qs(urlsplit(str(bf_call["url"])).query)
        self.assertEqual(bf_qs.get("uploadmode"), ["stream"])
        self.assertEqual(bf_qs.get("uploadid"), [gen_upload_id])
        self.assertRegex(bf_qs["batchid"][0], uuid_v4_re)
        bf_body = json.loads(bytes(bf_call["body"]).decode("utf-8"))
        self.assertEqual(bf_body["post_upload_param"]["success_vids"], ["tos-useast2a-v-0068-euttp/oU1AEhgCABi2"])
        self.assertIn("used_hosts", bf_body["post_upload_param"])
        self.assertIsNone(bf_body["post_upload_param"]["used_hosts"])

        fb_calls, _, fb_res = _run_stream_case(batch_finish_status=500)
        self.assertTrue(fb_res.success, getattr(fb_res, "error_message", ""))
        fin_call = next(c for c in fb_calls if "phase=finish" in str(c["url"]))
        self.assertEqual(parse_qs(urlsplit(str(fin_call["url"])).query).get("uploadmode"), ["stream"])
        self.assertTrue(any("Action=CommitUploadInner" in str(c["url"]) for c in fb_calls))

    def test_dynamic_slice_planner_adapts_1_2_4_mb_at_300_500_kbps(self) -> None:
        from src.vod_batch_finish import VodDynamicSlicePlanner, parse_vod_dynamic_slice_config

        cfg = parse_vod_dynamic_slice_config(
            {
                "dynamic_slice_mode": 1,
                "low_slice_size": 1_048_576,
                "normal_slice_size": 2_097_152,
                "high_slice_size": 4_194_304,
                "low_normal_network_threshold": 300,
                "normal_high_network_threshold": 500,
                "slice_size_up_threshold": 1,
                "slice_size_down_threshold": 1,
            }
        )
        self.assertTrue(cfg.enabled)
        planner = VodDynamicSlicePlanner(cfg, total_bytes=16 * 1024 * 1024)
        self.assertEqual(planner.current_slice_size, 2_097_152)

        planner.record_transfer(bytes_sent=2_097_152, elapsed_sec=2.5, had_retry=False)
        self.assertEqual(planner.current_slice_size, 4_194_304)

        planner.record_transfer(bytes_sent=4_194_304, elapsed_sec=10.0, had_retry=False)
        self.assertEqual(planner.current_slice_size, 2_097_152)

        planner.record_transfer(bytes_sent=2_097_152, elapsed_sec=8.0, had_retry=False)
        self.assertEqual(planner.current_slice_size, 1_048_576)

        planner.record_transfer(bytes_sent=1_048_576, elapsed_sec=1.2, had_retry=False)
        self.assertEqual(planner.current_slice_size, 4_194_304)

        planner.record_transfer(bytes_sent=4_194_304, elapsed_sec=2.0, had_retry=True)
        self.assertEqual(planner.current_slice_size, 1_048_576)

        clamped = parse_vod_dynamic_slice_config({"dynamic_slice_mode": 1, "low_slice_size": 4096, "high_slice_size": 99_000_000})
        self.assertEqual(clamped.low_slice_size, 262_144)
        self.assertEqual(clamped.high_slice_size, 4_194_304)


if __name__ == "__main__":
    unittest.main()
