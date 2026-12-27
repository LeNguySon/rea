from __future__ import annotations

import gzip
import json
import unittest
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from src.api_catalog import ExtendedPublishVideoSpec, TikTokVideoUploadEngine, VideoPrivacy
from src.feature_suites import TikTokVideoUploadOrchestrator, VideoUploadTask
from src.sdk import TikTokSDK
from src.transport_pipeline import ApiResponse, compute_x_ss_stub
from src.vod_batch_finish import build_multi_media_data


def _minimal_mp4_bytes(size: int = 2048) -> bytes:
    head = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
    return head + b"\x00" * max(0, size - len(head))


class TestLongVideoUploadParity(unittest.TestCase):
    def test_long_video_create_aweme_form_matches_poco_f5_305s_capture(self) -> None:
        spec = ExtendedPublishVideoSpec(
            video_id="v1c044g50000dcojc8fog65mvl94uiag",
            caption="",
            privacy=VideoPrivacy.PUBLIC,
            video_width=720,
            video_height=1280,
            video_bitrate=354226,
            video_fps=30,
            video_duration_ms=305000,
            video_cover_uri="null",
            upload_dur_sec=8.5,
        )
        form = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec)
        self.assertEqual(form["is_long_video"], "1")
        self.assertEqual(form["tab_name"], "")
        self.assertEqual(form["duration"], "305.000")
        self.assertEqual(form["segment_durations"], "305.000")
        self.assertEqual(form["music_end_time"], "305000")
        self.assertEqual(form["origin_video_cnt"], "1")
        self.assertEqual(form["origin_pic_cnt"], "0")
        self.assertEqual(form["enable_visual_search_entry"], "1")
        self.assertEqual(form["is_streaks_post"], "false")
        self.assertEqual(form["streaks_meta"], '{"streaks_level":-1}')
        self.assertEqual(form["is_with_text_template"], "0")
        self.assertEqual(form["private_account_allow_reshare_story_type"], "0")

        risk = json.loads(form["video_detection_risk_info"])
        self.assertEqual(risk["video_duration"], "305.000000")
        self.assertEqual(risk["audio_duration"], "305.000000")
        self.assertEqual(risk["max_frame_width"], "720")
        self.assertEqual(risk["max_frame_height"], "1280")
        self.assertEqual(risk["is_h264_codec"], "1")
        self.assertEqual(risk["is_aac_audio"], "1")
        self.assertEqual(risk["is_hdr"], "0")
        self.assertEqual(risk["video_edit_list_count"], "1")
        self.assertEqual(risk["audio_edit_list_count"], "1")
        self.assertGreater(int(risk["video_bitrate"]), 0)
        self.assertGreater(int(risk["audio_bitrate"]), 0)

        c2pa = json.loads(form["c2pa_info"])
        extra = json.loads(c2pa["c2pa_extra_data"])
        self.assertEqual(extra["aigc_percentage_type"], 0)
        self.assertEqual(extra["has_invisible_watermark"], 2)
        self.assertEqual(extra["generate_server_task_id"], [])

    def test_bd_gzip_sets_x_bd_content_encoding_and_stub_from_uncompressed_body(self) -> None:
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        payload = TikTokVideoUploadEngine.build_create_aweme_form_payload(
            ExtendedPublishVideoSpec(
                video_id="v1c044g50000dcojc8fog65mvl94uiag",
                video_width=720,
                video_height=1280,
                video_duration_ms=305000,
            )
        )
        req = sdk.prepare_catalog_request("create_aweme", payload=payload, compress_type="bd_gzip")
        self.assertNotIn("content-encoding", req["headers"])
        self.assertEqual(req["headers"].get("x-bd-content-encoding"), "gzip")
        self.assertEqual(req["body"][:2], b"\x1f\x8b")
        uncompressed = gzip.decompress(req["body"])
        self.assertIn(b"video_id=v1c044g50000dcojc8fog65mvl94uiag", uncompressed)
        self.assertEqual(req["headers"].get("x-ss-stub"), compute_x_ss_stub(uncompressed))
        self.assertNotEqual(req["headers"].get("x-ss-stub"), compute_x_ss_stub(req["body"]))

    def test_batch_finish_multi_media_data_and_tos_headers_match_poco_f5_305s(self) -> None:
        prof = SimpleNamespace(
            device_model="23049PCD8G",
            device_brand="POCO",
            os_version="13",
            hardware="qcom",
            app_version="48.4.2",
        )
        mm_raw = build_multi_media_data(
            profile=prof,
            video_meta={"width": 720, "height": 1280, "bitrate": 354226, "fps": 30, "duration_ms": 305000},
            creation_id="31e62b6d-efd4-4406-9a36-1b57fa58bfce",
            vid="v1c044g50000dcojc8fog65mvl94uiag",
            total_bytes=13505935,
        )
        mm = json.loads(mm_raw)
        self.assertEqual(mm["te_composition_file_duration"], 305000)
        self.assertEqual(mm["te_composition_video_frame_rate"], 30)
        self.assertEqual(mm["te_composition_video_resolution_width"], 720)
        self.assertEqual(mm["te_composition_video_resolution_height"], 1280)
        self.assertEqual(mm["not_edit_is_reencode"], 0)
        self.assertEqual(mm["te_publish_type"], 1)
        self.assertIs(mm["upload_HD"], False)
        self.assertEqual(mm["upload_HD_button"], 1)
        self.assertEqual(mm["te_audio_type"], 1)
        self.assertEqual(mm["te_source_type"], "tt")

        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        orch = TikTokVideoUploadOrchestrator(sdk)
        vid_hdrs = orch._mobile_vod_headers(
            {"Host": "tos-quic-bkk9a.tiktokcdn.com", "Cookie": ""},
            file_type="video",
            space_name="musical.ly",
            is_tos_upload=True,
            is_web_space=False,
        )
        self.assertEqual(vid_hdrs.get("X-TT-Vod-Business-TAG"), "publish_video")
        self.assertEqual(vid_hdrs.get("x-tt-pba-encode"), "4020")

        img_hdrs = orch._mobile_vod_headers(
            {"Host": "tos-my216-up.tiktokcdn.com", "Cookie": ""},
            file_type="image",
            space_name="musical.ly",
            is_tos_upload=True,
            is_web_space=False,
        )
        self.assertNotIn("X-TT-Vod-Business-TAG", img_hdrs)

    def test_stage5_empty_200_diagnostic_surfaces_gate_headers_and_refreshes_tg_after_long_transfer(self) -> None:
        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        tg_calls: list[str] = []
        clock_val = [100.0]

        def fake_tg(endpoint: str = "social_interact", **_kw: Any) -> None:
            tg_calls.append(endpoint)

        def fake_call_catalog(name: str, **kwargs: Any) -> ApiResponse:
            if name == "upload_authkey":
                return ApiResponse(
                    status_code=200,
                    url="https://api22-core-c-alisg.tiktokv.com/aweme/v1/upload/authkey/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "video_config": {
                            "spaceName": "musical.ly",
                            "uploadRegion": "VN",
                            "fileHostName": "api16-core-c-alisg.tiktokv.com",
                            "authorization2": {
                                "access_key_id": "AK",
                                "secret_access_key": "SK",
                                "session_token": "ST",
                            },
                        }
                    },
                )
            if name == "create_aweme":
                return ApiResponse(
                    status_code=200,
                    url="https://api22-core-c-alisg.tiktokv.com/aweme/v1/create/aweme/",
                    headers={
                        "tt_orcas_res": "1",
                        "x-tt-passport-ztis": "2",
                        "tt-ticket-guard-result": "1105",
                        "tt-idc-switch": "1",
                        "x-tt-logid": "20261228LOGID99",
                        "content-type": "application/json",
                        "set-cookie": "sessionid=SUPER_SECRET_COOKIE_VALUE",
                    },
                    body=b"",
                    json_data=None,
                )
            return ApiResponse(status_code=200, url="https://api22-core-c-alisg.tiktokv.com/", headers={}, body=b"{}", json_data={})

        def fake_raw(method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 30.0) -> ApiResponse:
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
                                        "Vid": "v1c044g50000longdiagtest",
                                        "UploadHost": "tos-my216-up.tiktokcdn.com",
                                        "SessionKey": "skey_test",
                                        "StoreInfos": [{"StoreUri": "tos-alisg-v/k", "Auth": "auth_k"}],
                                        "Protocol": "tcp",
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
                    json_data={
                        "Result": {
                            "Results": [
                                {
                                    "Vid": "v1c044g50000longdiagtest",
                                    "VideoMeta": {"Width": 720, "Height": 1280, "Duration": 305.0, "Bitrate": 354226},
                                }
                            ]
                        }
                    },
                )
            clock_val[0] += 95.0
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

        sdk.ensure_ticket_guard_ready = fake_tg  # type: ignore[method-assign]
        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch = TikTokVideoUploadOrchestrator(sdk)
        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        orch._sleep_post_commit = lambda _r: None  # type: ignore[method-assign]

        with patch("src.feature_suites.time.perf_counter", side_effect=lambda: clock_val[0]):
            res = orch.execute_upload(
                VideoUploadTask(
                    video_bytes=_minimal_mp4_bytes(2048),
                    caption="long diag",
                    upload_poster=False,
                    emit_applog_precondition=False,
                ),
                dry_run=False,
            )

        self.assertFalse(res.success)
        self.assertIn("body_len=0", res.error_message)
        self.assertIn("orcas=1", res.error_message)
        self.assertIn("ztis=2", res.error_message)
        self.assertIn("tg_res=1105", res.error_message)
        self.assertIn("idc=1", res.error_message)
        self.assertIn("logid=20261228LOGID99", res.error_message)
        self.assertNotIn("SUPER_SECRET_COOKIE_VALUE", res.error_message)
        diag = res.raw_publish_response.get("_stage5_diag")
        self.assertIsInstance(diag, dict)
        self.assertEqual(diag["body_len"], 0)
        self.assertEqual(diag["orcas"], "1")
        self.assertIn("create_aweme", tg_calls)


if __name__ == "__main__":
    unittest.main()
