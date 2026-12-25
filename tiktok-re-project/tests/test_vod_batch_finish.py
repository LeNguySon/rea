from __future__ import annotations

import contextlib
import io
import json
import logging
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.api_catalog import TikTokVideoUploadEngine, VideoPrivacy
from src.feature_suites import VideoUploadTask
from src.protocols import ApiResponse
from src.sdk import TikTokSDK


def _mp4_payload(size: int = 150_000) -> bytes:
    head = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
    return head + b"\x11" * max(0, size - len(head))


class TestVodBatchFinishAndStage6(unittest.TestCase):
    def test_parse_apply_upload_inner_keeps_legacy_keys_and_extracts_mode_and_sdk_param(self) -> None:
        raw = {
            "Result": {
                "InnerUploadAddress": {
                    "AdvanceOption": {
                        "UploadMode": "Part",
                        "MaxSocketParallelism": 4,
                    },
                    "UploadNodes": [
                        {
                            "Vid": "v26044poco001",
                            "UploadHost": "tos-no1a-up.tiktokcdn-eu.com",
                            "SessionKey": "skey_poco_01",
                            "NodeConfig": {"UploadMode": "part"},
                            "SdkParam": json.dumps(
                                {
                                    "merge_request": 1,
                                    "encryption_mode": 0,
                                    "enable_omit_initupload": 0,
                                    "cover_time": 0.0,
                                    "low_slice_size": 262144,
                                    "normal_slice_size": 524288,
                                    "high_slice_size": 1048576,
                                    "max_socket_parallelism": 4,
                                }
                            ),
                            "StoreInfos": [
                                {
                                    "StoreUri": "tos-no1a-v-0037/poco001",
                                    "Auth": "auth_poco_01",
                                    "UploadID": "upid_poco_01",
                                }
                            ],
                        }
                    ],
                }
            }
        }
        parsed = TikTokVideoUploadEngine.parse_apply_upload_inner_response(raw)
        self.assertEqual(parsed["vid"], "v26044poco001")
        self.assertEqual(parsed["upload_host"], "tos-no1a-up.tiktokcdn-eu.com")
        self.assertEqual(parsed["session_key"], "skey_poco_01")
        self.assertEqual(parsed["store_uri"], "tos-no1a-v-0037/poco001")
        self.assertEqual(parsed["auth"], "auth_poco_01")
        self.assertEqual(parsed["upload_id"], "upid_poco_01")
        self.assertEqual(parsed.get("upload_mode"), "part")
        sdk_param = parsed.get("sdk_param")
        self.assertIsInstance(sdk_param, dict)
        assert isinstance(sdk_param, dict)
        self.assertEqual(sdk_param.get("merge_request"), 1)
        self.assertEqual(sdk_param.get("encryption_mode"), 0)
        self.assertEqual(sdk_param.get("normal_slice_size"), 524288)
        self.assertEqual(sdk_param.get("max_socket_parallelism"), 4)

    def test_vod_batch_finish_builders_and_parser_match_poco_contract(self) -> None:
        from src.vod_batch_finish import (
            build_batch_finish_payload,
            build_multi_media_data,
            parse_batch_finish_response,
        )

        sdk = TikTokSDK(fallback_python=True)
        mm_json = build_multi_media_data(
            profile=sdk.profile,
            video_meta={"width": 1080, "height": 1920, "bitrate": 4_200_000, "fps": 30, "duration_ms": 12500},
            creation_id="cid-poco-99",
            vid="v26044poco002",
            total_bytes=654_321,
            from_group_id="7400000000000000011",
            user_id="7716514521204081697",
            device_id="7410000000000000001",
        )
        mm = json.loads(mm_json)
        self.assertEqual(mm["te_os"], 1)
        self.assertIn("te_ve_version", mm)
        self.assertTrue(str(mm["te_system"]).startswith("Android "))
        self.assertEqual(mm["te_is_fast_import"], 1)
        self.assertEqual(mm["te_import_resolution"], "1080*1920")
        self.assertEqual(mm["te_import_video_bit_rate"], 4_200_000)
        self.assertEqual(mm["te_import_video_fps"], 30)
        self.assertEqual(mm["te_import_file_duration"], 12500)
        self.assertEqual(mm["bit_depth"], "8bit")
        for req_key in ("creation_data", "app_info", "device_info", "media_sources", "other_info", "user_info", "result"):
            self.assertIn(req_key, mm)

        body = build_batch_finish_payload(
            vid="v26044poco002",
            store_uri="tos-no1a-v-0037/poco002",
            upload_id="upid_002",
            part_info="1:aaaaaaaa,2:bbbbbbbb",
            session_key="skey_002",
            multi_media_data_json=mm_json,
            snapshot_time=0.0,
            sts2_secret="SK_POCO_002",
            sts2_token="ST_POCO_002",
        )
        bpi_list = body["batch_parts_info"]
        self.assertIsInstance(bpi_list, list)
        self.assertEqual(len(bpi_list), 1)
        bpi = bpi_list[0]
        self.assertEqual(bpi["encrypt_key"], "")
        self.assertEqual(bpi["encrypt_mode"], 0)
        self.assertEqual(bpi["part_info"], "1:aaaaaaaa,2:bbbbbbbb")
        self.assertEqual(bpi["storeid"], "tos-no1a-v-0037/poco002")
        self.assertEqual(bpi["uploadid"], "upid_002")
        self.assertEqual(bpi["vid"], "v26044poco002")

        pup = body["post_upload_param"]
        self.assertEqual(pup["functions"], [{"name": "snapshot", "input": {"snapshot_time": 0.0}}])
        self.assertEqual(pup["multi_media_data"], {"v26044poco002": mm_json})
        self.assertEqual(pup["multi_metadata"], {"v26044poco002": ""})
        self.assertEqual(pup["session_key"], "skey_002")
        self.assertEqual(pup["sts2_secret"], "SK_POCO_002")
        self.assertEqual(pup["sts2_token"], "ST_POCO_002")
        self.assertEqual(pup["success_vids"], ["tos-no1a-v-0037/poco002"])
        self.assertIn("used_hosts", pup)
        self.assertIsNone(pup["used_hosts"])

        ok_resp = parse_batch_finish_response(
            {
                "code": 2000,
                "data": {
                    "post_upload_resp": {
                        "results": [
                            {
                                "vid": "v26044poco002",
                                "video_meta": {
                                    "Uri": "tos-no1a-v-0037/poco002",
                                    "Width": 1080,
                                    "Height": 1920,
                                    "Duration": 12.5,
                                    "Bitrate": 4150000,
                                    "Fps": 30,
                                    "Format": "mp4",
                                    "Size": 654321,
                                    "Codec": "h264",
                                },
                            }
                        ]
                    }
                },
            },
            fallback_vid="fallback_v",
        )
        assert ok_resp is not None
        self.assertEqual(ok_resp["video_id"], "v26044poco002")
        self.assertEqual(ok_resp["video_meta"]["Width"], 1080)
        self.assertEqual(ok_resp["video_meta"]["Duration"], 12.5)

        self.assertIsNone(parse_batch_finish_response({"code": 4001, "data": {}}))
        self.assertIsNone(parse_batch_finish_response({"code": 2000, "data": {}}))

    def test_execute_upload_uses_batch_finish_gorgon_fast_sign_and_stage6_without_commit(self) -> None:
        sdk = TikTokSDK(fallback_python=True)
        sdk.client.import_cookies({"sessionid": "SECRET_COOKIE_XYZ"})
        sdk._x_tt_token = "SECRET_XTT_XYZ"
        sdk._last_seen_aweme_id = "7488000111222333444"

        catalog_calls: list[tuple[str, dict[str, object]]] = []
        applog_batches: list[list[dict[str, object]]] = []
        raw_calls: list[dict[str, object]] = []

        def fake_call_catalog(name: str, **kwargs: object) -> ApiResponse:
            catalog_calls.append((name, dict(kwargs)))
            if name == "upload_authkey":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/upload/authkey/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "video_config": {
                            "fileHostName": "api16-core-no1a.tiktokv.eu",
                            "uploadRegion": "DE",
                            "sliceSize": 65536,
                            "authorization2": {
                                "access_key_id": "AK_BF",
                                "secret_access_key": "SK_BF",
                                "session_token": "ST_BF",
                                "space_name": "musical.ly",
                            },
                        }
                    },
                )
            if name == "create_aweme":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/create/aweme/",
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "aweme": {"aweme_id": "7799111222333444555"}},
                )
            if name == "user_profile_self":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/user/profile/self/",
                    headers={"x-tt-cmpl-token": "cmpl_stage6"},
                    body=b"{}",
                    json_data={"status_code": 0, "user": {"uid": "123"}},
                )
            return ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b"{}", json_data={})

        def fake_send_app_log(events: list[dict[str, object]] | None = None, *, encrypt: bool = True) -> ApiResponse:
            applog_batches.append(list(events or []))
            return ApiResponse(status_code=200, url="https://log16.tiktokv.com/service/2/app_log/", headers={}, body=b"{}", json_data={"status_code": 0})

        def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 30.0) -> ApiResponse:
            raw_calls.append({"method": method, "url": url, "headers": dict(headers), "body": bytes(body)})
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
                                        "Vid": "v26044bf_01",
                                        "UploadHost": "tos-no1a-up.tiktokcdn-eu.com",
                                        "SessionKey": "skey_bf_01",
                                        "SdkParam": {"merge_request": 1, "encryption_mode": 0},
                                        "StoreInfos": [
                                            {
                                                "StoreUri": "tos-no1a-v-0037/bf01",
                                                "Auth": "auth_bf_01",
                                                "UploadID": "upid_bf_01",
                                            }
                                        ],
                                    }
                                ]
                            }
                        }
                    },
                )
            if "phase=batch_finish" in url:
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={},
                    body=b"{}",
                    json_data={
                        "code": 2000,
                        "data": {
                            "post_upload_resp": {
                                "results": [
                                    {
                                        "vid": "v26044bf_01",
                                        "video_meta": {
                                            "Uri": "tos-no1a-v-0037/bf01",
                                            "Width": 1080,
                                            "Height": 1920,
                                            "Duration": 9.4,
                                            "Bitrate": 3800000,
                                            "Fps": 30,
                                            "Format": "mp4",
                                        },
                                    }
                                ]
                            }
                        },
                    },
                )
            if "CommitUploadInner" in url or "FileType=image" in url:
                raise AssertionError(f"Unexpected fallback call {url} when batch_finish succeeded")
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        sdk.send_app_log = fake_send_app_log  # type: ignore[method-assign]
        orch = sdk.video_upload_orchestrator
        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        orch._dispatch_tos_with_retry = fake_raw  # type: ignore[method-assign]

        log_buf = io.StringIO()
        handler = logging.StreamHandler(log_buf)
        root_logger = logging.getLogger()
        root_logger.addHandler(handler)
        err_buf = io.StringIO()
        out_buf = io.StringIO()
        try:
            with (
                tempfile.TemporaryDirectory() as tmpdir,
                patch("src.feature_suites.sign_request", return_value={"x-gorgon": "8404test", "x-khronos": "1700000100"}),
                contextlib.redirect_stderr(err_buf),
                contextlib.redirect_stdout(out_buf),
            ):
                clip = Path(tmpdir) / "bf.mp4"
                clip.write_bytes(_mp4_payload(150_000))
                res = orch.execute_upload(
                    VideoUploadTask(
                        video_path=str(clip),
                        caption="batch finish test #fyp",
                        privacy=VideoPrivacy.PRIVATE,
                        slice_size=65536,
                        post_commit_dwell_range=(0.0, 0.0),
                        post_publish_dwell_range=(0.0, 0.0),
                    ),
                    dry_run=False,
                )
        finally:
            root_logger.removeHandler(handler)

        self.assertTrue(res.success, res.error_message)
        self.assertGreater(res.duration_sec, 0.0)
        self.assertEqual(res.video_width, 1080)
        self.assertEqual(res.video_height, 1920)
        self.assertEqual(res.video_duration_ms, 9400)
        self.assertIn("batch_finish_commit", res.stages_completed)
        self.assertIn("post_publish_sync", res.stages_completed)

        bf_calls = [c for c in raw_calls if "phase=batch_finish" in str(c["url"])]
        self.assertEqual(len(bf_calls), 1)
        bf_url = str(bf_calls[0]["url"])
        self.assertIn("uploadmode=part", bf_url)
        self.assertIn("batchid=", bf_url)
        self.assertIn("uploadid=upid_bf_01", bf_url)
        bf_hdrs = bf_calls[0]["headers"]
        assert isinstance(bf_hdrs, dict)
        self.assertEqual(bf_hdrs.get("X-Upload-With-PostUpload"), "1")
        self.assertEqual(bf_hdrs.get("X-Amz-Security-Token"), "ST_BF")
        self.assertIn("application/json", str(bf_hdrs.get("Content-Type", "")))
        self.assertRegex(str(bf_hdrs.get("User-Agent", "")), r"^BDFileUpload\(\d+\)$")
        self.assertEqual(bf_hdrs.get("X-TT-Vod-File-Type"), "video")
        self.assertEqual(bf_hdrs.get("X-TT-Vod-Space-Name"), "musical.ly")
        self.assertEqual(bf_hdrs.get("X-Gorgon"), "8404test")
        self.assertEqual(bf_hdrs.get("X-Khronos"), "1700000100")
        self.assertEqual(bf_hdrs.get("Cookie"), "")
        self.assertNotIn("X-Argus", bf_hdrs)
        self.assertNotIn("X-Ladon", bf_hdrs)

        bf_json = json.loads(bytes(bf_calls[0]["body"]).decode("utf-8"))
        self.assertIsInstance(bf_json["batch_parts_info"], list)
        self.assertEqual(len(bf_json["batch_parts_info"]), 1)
        self.assertEqual(bf_json["batch_parts_info"][0]["encrypt_mode"], 0)
        self.assertEqual(bf_json["post_upload_param"]["session_key"], "skey_bf_01")
        self.assertEqual(bf_json["post_upload_param"]["sts2_secret"], "SK_BF")
        self.assertEqual(bf_json["post_upload_param"]["sts2_token"], "ST_BF")
        self.assertIn("v26044bf_01", bf_json["post_upload_param"]["multi_media_data"])

        create_calls = [kw for nm, kw in catalog_calls if nm == "create_aweme"]
        self.assertEqual(len(create_calls), 1)
        create_payload = create_calls[0].get("payload")
        assert isinstance(create_payload, dict)
        self.assertEqual(create_payload.get("video_cover_uri"), "null")
        self.assertEqual(create_payload.get("from_group_id"), "7488000111222333444")

        self.assertIn("user_profile_self", [nm for nm, _ in catalog_calls])
        all_events = [e.get("event") for b in applog_batches for e in b]
        self.assertTrue(any(ev in ("publish_finish", "video_publish_finish") for ev in all_events))

        leaked_text = log_buf.getvalue() + err_buf.getvalue() + out_buf.getvalue()
        for secret in ("SECRET_COOKIE_XYZ", "SECRET_XTT_XYZ", "SK_BF"):
            self.assertNotIn(secret, leaked_text)

    def test_execute_upload_falls_back_cleanly_when_batch_finish_fails(self) -> None:
        sdk = TikTokSDK(fallback_python=True)
        seen_urls: list[str] = []

        def fake_call_catalog(name: str, **kwargs: object) -> ApiResponse:
            if name == "upload_authkey":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/upload/authkey/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "video_config": {
                            "fileHostName": "api-va.tiktokv.com",
                            "uploadRegion": "US",
                            "sliceSize": 65536,
                            "authorization2": {
                                "access_key_id": "AK_FB",
                                "secret_access_key": "SK_FB",
                                "session_token": "ST_FB",
                                "space_name": "musical.ly",
                            },
                        }
                    },
                )
            if name == "create_aweme":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/create/aweme/",
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "aweme": {"aweme_id": "7799000000000000001"}},
                )
            return ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b"{}", json_data={"status_code": 0})

        def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 30.0) -> ApiResponse:
            seen_urls.append(url)
            if "Action=ApplyUploadInner" in url and "FileType=image" not in url:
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
                                        "Vid": "v26044fb_01",
                                        "UploadHost": "tos-va-up.tiktokcdn-us.com",
                                        "SessionKey": "skey_fb_01",
                                        "StoreInfos": [{"StoreUri": "tos-va-v-0068/fb01", "Auth": "auth_fb", "UploadID": "upid_fb"}],
                                    }
                                ]
                            }
                        }
                    },
                )
            if "Action=ApplyUploadInner" in url and "FileType=image" in url:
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
                                        "Vid": "img_fb_01",
                                        "UploadHost": "tos-va-up.tiktokcdn-us.com",
                                        "SessionKey": "skey_img_fb",
                                        "StoreInfos": [{"StoreUri": "tos-va-p-0037/imgfb", "Auth": "auth_img"}],
                                    }
                                ]
                            }
                        }
                    },
                )
            if "phase=batch_finish" in url:
                return ApiResponse(status_code=400, url=url, headers={}, body=b'{"code":4000}', json_data={"code": 4000})
            if "Action=CommitUploadInner" in url:
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={},
                    body=b"{}",
                    json_data={"Result": {"Results": [{"Vid": "v26044fb_01", "VideoMeta": {"Width": 720, "Height": 1280}}]}},
                )
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch = sdk.video_upload_orchestrator
        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        orch._dispatch_tos_with_retry = fake_raw  # type: ignore[method-assign]

        with (
            tempfile.TemporaryDirectory() as tmpdir,
            patch("src.feature_suites.extract_video_poster_bytes", return_value=b"\xff\xd8\xff\xe0poster"),
        ):
            clip = Path(tmpdir) / "fb.mp4"
            clip.write_bytes(_mp4_payload(150_000))
            res = orch.execute_upload(
                VideoUploadTask(
                    video_path=str(clip),
                    caption="fallback test",
                    privacy=VideoPrivacy.PRIVATE,
                    slice_size=65536,
                    emit_applog_precondition=False,
                    post_commit_dwell_range=(0.0, 0.0),
                    post_publish_dwell_range=(0.0, 0.0),
                ),
                dry_run=False,
            )

        self.assertTrue(res.success, res.error_message)
        self.assertTrue(any("phase=batch_finish" in u for u in seen_urls))
        self.assertTrue(any("phase=finish" in u for u in seen_urls))
        self.assertTrue(any("Action=CommitUploadInner" in u for u in seen_urls))
        self.assertTrue(any("FileType=image" in u for u in seen_urls))
        self.assertEqual(res.video_cover_uri, "tos-va-p-0037/imgfb")

    def test_web_space_isolates_tos_and_disables_batch_finish_and_stage6_failure_is_non_fatal(self) -> None:
        sdk = TikTokSDK(fallback_python=True)
        orch = sdk.video_upload_orchestrator

        web_signed = orch._sign_tos_gorgon_headers(["https://tos-va.tiktokcdn.com/upload/v1/k?phase=transfer"], is_web_space=True)
        self.assertEqual(web_signed, [{}])

        with patch("src.feature_suites.REMOTE_MOBILE_SIGNER") as mock_remote, patch(
            "src.feature_suites.is_cloud_mobile_signing_enabled", return_value=True
        ):
            mock_remote.sign_batch.return_value = [
                {"x-gorgon": "8404b1", "x-khronos": "1700000001", "x-argus": "drop", "x-ladon": "drop"},
                {"x-gorgon": "8404b2", "x-khronos": "1700000002", "x-argus": "drop"},
            ]
            batch_hdrs = orch._sign_tos_gorgon_headers(
                [
                    "https://tos-no1a-up.tiktokcdn-eu.com/upload/v1/k?part_number=1&phase=transfer",
                    "https://tos-no1a-up.tiktokcdn-eu.com/upload/v1/k?part_number=2&phase=transfer",
                ],
                is_web_space=False,
            )
            self.assertEqual(
                batch_hdrs,
                [
                    {"X-Gorgon": "8404b1", "X-Khronos": "1700000001"},
                    {"X-Gorgon": "8404b2", "X-Khronos": "1700000002"},
                ],
            )
            mock_remote.sign_batch.assert_called_once()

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
                            "sliceSize": 65536,
                            "authorization2": {
                                "access_key_id": "AK_S6",
                                "secret_access_key": "SK_S6",
                                "session_token": "ST_S6",
                                "space_name": "musical.ly",
                            },
                        }
                    },
                )
            if name == "user_profile_self":
                raise RuntimeError("transient stage6 self-profile error")
            return ApiResponse(
                status_code=200,
                url="https://api16-va.tiktokv.com/aweme/v1/create/aweme/",
                headers={},
                body=b"{}",
                json_data={"status_code": 0, "aweme": {"aweme_id": "7799888877776666555"}},
            )

        def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 30.0) -> ApiResponse:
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
                                        "Vid": "v26044s6",
                                        "UploadHost": "tos-va-up.tiktokcdn-us.com",
                                        "SessionKey": "skey_s6",
                                        "StoreInfos": [{"StoreUri": "tos-va-v-0068/s6", "Auth": "auth_s6"}],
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
                    json_data={"Result": {"Results": [{"Vid": "v26044s6", "VideoMeta": {"Width": 720, "Height": 1280}}]}},
                )
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        orch._dispatch_tos_with_retry = fake_raw  # type: ignore[method-assign]
        with tempfile.TemporaryDirectory() as tmpdir:
            clip = Path(tmpdir) / "s6.mp4"
            clip.write_bytes(_mp4_payload(4096))
            res = orch.execute_upload(
                VideoUploadTask(
                    video_path=str(clip),
                    caption="stage6 non fatal",
                    privacy=VideoPrivacy.PRIVATE,
                    upload_poster=False,
                    post_commit_dwell_range=(0.0, 0.0),
                    post_publish_dwell_range=(0.0, 0.0),
                ),
                dry_run=False,
            )
        self.assertTrue(res.success)
        self.assertEqual(res.aweme_id, "7799888877776666555")

    def test_parse_batch_finish_response_handles_stringified_and_nested_result_envelopes(self) -> None:
        from src.vod_batch_finish import parse_batch_finish_response

        stringified = {
            "code": 2000,
            "data": {
                "post_upload_resp": json.dumps(
                    {
                        "Result": {
                            "Results": [
                                {
                                    "Vid": "v26044str",
                                    "VideoMeta": {
                                        "Uri": "tos-no1a-v-0037/str001",
                                        "Width": 720,
                                        "Height": 1280,
                                        "Duration": 8.0,
                                        "PosterUri": "tos-no1a-p-0037/poster_str",
                                    },
                                }
                            ]
                        }
                    }
                )
            },
        }
        parsed_str = parse_batch_finish_response(stringified, fallback_vid="fallback_s")
        assert parsed_str is not None
        self.assertEqual(parsed_str["video_id"], "v26044str")
        self.assertEqual(parsed_str["video_cover_uri"], "tos-no1a-p-0037/poster_str")
        self.assertEqual(parsed_str["video_meta"]["Height"], 1280)

        nested_dict = {
            "code": 2000,
            "data": {
                "post_upload_resp": {
                    "Result": {
                        "Results": [
                            {
                                "Vid": "v26044nested",
                                "VideoMeta": {
                                    "Uri": "tos-va-v-0068/nested001",
                                    "Width": 1080,
                                    "Height": 1920,
                                },
                            }
                        ]
                    }
                }
            },
        }
        parsed_nested = parse_batch_finish_response(nested_dict, fallback_vid="fallback_n")
        assert parsed_nested is not None
        self.assertEqual(parsed_nested["video_id"], "v26044nested")
        self.assertEqual(parsed_nested["video_meta"]["Width"], 1080)

    def test_single_slice_video_uses_direct_tos_without_batch_finish_and_populates_duration_sec(self) -> None:
        sdk = TikTokSDK(fallback_python=True)
        raw_urls: list[str] = []

        def fake_call_catalog(name: str, **kwargs: object) -> ApiResponse:
            if name == "upload_authkey":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/upload/authkey/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "video_config": {
                            "fileHostName": "api16-core-no1a.tiktokv.eu",
                            "uploadRegion": "DE",
                            "sliceSize": 524288,
                            "authorization2": {
                                "access_key_id": "AK_1S",
                                "secret_access_key": "SK_1S",
                                "session_token": "ST_1S",
                                "space_name": "musical.ly",
                            },
                        }
                    },
                )
            if name == "create_aweme":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/create/aweme/",
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "aweme": {"aweme_id": "7799222333444555666"}},
                )
            return ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b"{}", json_data={"status_code": 0})

        def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 30.0) -> ApiResponse:
            raw_urls.append(url)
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
                                        "Vid": "v26044oneslice",
                                        "UploadHost": "tos-no1a-up.tiktokcdn-eu.com",
                                        "SessionKey": "skey_1s",
                                        "SdkParam": {"merge_request": 1},
                                        "StoreInfos": [{"StoreUri": "tos-no1a-v-0037/1s", "Auth": "auth_1s", "UploadID": "upid_1s"}],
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
                    json_data={"Result": {"Results": [{"Vid": "v26044oneslice", "VideoMeta": {"Width": 720, "Height": 1280}}]}},
                )
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch = sdk.video_upload_orchestrator
        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        orch._dispatch_tos_with_retry = fake_raw  # type: ignore[method-assign]

        with tempfile.TemporaryDirectory() as tmpdir:
            clip = Path(tmpdir) / "small.mp4"
            clip.write_bytes(_mp4_payload(40_000))
            res = orch.execute_upload(
                VideoUploadTask(
                    video_path=str(clip),
                    caption="small 1 slice",
                    privacy=VideoPrivacy.PRIVATE,
                    emit_applog_precondition=False,
                    upload_poster=False,
                    post_commit_dwell_range=(0.0, 0.0),
                    post_publish_dwell_range=(0.0, 0.0),
                ),
                dry_run=False,
            )
            self.assertTrue(res.success, res.error_message)
            self.assertEqual(res.slice_count, 1)
            self.assertGreater(res.duration_sec, 0.0)
            self.assertFalse(any("phase=batch_finish" in u for u in raw_urls))
            self.assertFalse(any("phase=init" in u for u in raw_urls))
            self.assertTrue(any("Action=CommitUploadInner" in u for u in raw_urls))

            dry_res = orch.execute_upload(
                VideoUploadTask(video_path=str(clip), caption="dry", privacy=VideoPrivacy.PRIVATE),
                dry_run=True,
            )
            self.assertTrue(dry_res.success)
            self.assertGreater(dry_res.duration_sec, 0.0)

            sdk.call_catalog = lambda *a, **kw: ApiResponse(500, "https://fail", {}, b"{}", {"status_code": 500})  # type: ignore[method-assign]
            fail_res = orch.execute_upload(
                VideoUploadTask(
                    video_path=str(clip),
                    caption="fail duration",
                    privacy=VideoPrivacy.PRIVATE,
                    emit_applog_precondition=False,
                ),
                dry_run=False,
            )
            self.assertFalse(fail_res.success)
            self.assertGreater(fail_res.duration_sec, 0.0)

    def test_parse_apply_upload_inner_deprioritizes_tos_quic_host_even_without_quic_protocol(self) -> None:
        parsed = TikTokVideoUploadEngine.parse_apply_upload_inner_response(
            {
                "Result": {
                    "InnerUploadAddress": {
                        "UploadNodes": [
                            {
                                "Vid": "v26044quic",
                                "UploadHost": "tos-quic-fra4a.tiktokcdn-eu.com",
                                "SessionKey": "sk_quic",
                                "Protocol": "tcp",
                                "StoreInfos": [{"StoreUri": "drts-fra4a-vt-0000-edge/edge1", "Auth": "a_quic"}],
                            },
                            {
                                "Vid": "v26044quic",
                                "UploadHost": "tos-fra16-up.tiktokcdn-eu.com",
                                "SessionKey": "sk_tcp",
                                "Protocol": "tcp",
                                "StoreInfos": [{"StoreUri": "tos-fra-v-0037/std1", "Auth": "a_tcp"}],
                            },
                        ]
                    }
                }
            }
        )
        self.assertEqual(parsed["upload_host"], "tos-fra16-up.tiktokcdn-eu.com")
        self.assertEqual(parsed["store_uri"], "tos-fra-v-0037/std1")
        self.assertEqual(parsed["session_key"], "sk_tcp")

    def test_small_direct_upload_fails_over_when_primary_returns_missing_code_or_403(self) -> None:
        sdk = TikTokSDK(fallback_python=True)
        called_tos_hosts: list[str] = []

        def fake_call_catalog(name: str, **kwargs: object) -> ApiResponse:
            if name == "upload_authkey":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/upload/authkey/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "video_config": {
                            "fileHostName": "api16-core-no1a.tiktokv.eu",
                            "uploadRegion": "DE",
                            "sliceSize": 524288,
                            "authorization2": {
                                "access_key_id": "AK_FO",
                                "secret_access_key": "SK_FO",
                                "session_token": "ST_FO",
                                "space_name": "musical.ly",
                            },
                        }
                    },
                )
            if name == "create_aweme":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/create/aweme/",
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "aweme": {"aweme_id": "7799555666777888999"}},
                )
            return ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b"{}", json_data={"status_code": 0})

        def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 30.0) -> ApiResponse:
            del method, headers, body, timeout_sec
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
                                        "Vid": "v26044failover",
                                        "UploadHost": "tos-node1.tiktokcdn-eu.com",
                                        "SessionKey": "sk_1",
                                        "StoreInfos": [{"StoreUri": "tos-fra-v-0037/node1", "Auth": "a1"}],
                                    },
                                    {
                                        "Vid": "v26044failover",
                                        "UploadHost": "tos-fra16-up.tiktokcdn-eu.com",
                                        "SessionKey": "sk_2",
                                        "StoreInfos": [{"StoreUri": "tos-fra-v-0037/ok2", "Auth": "a2"}],
                                    },
                                ]
                            }
                        }
                    },
                )
            if "/upload/v1/" in url:
                called_tos_hosts.append(url)
                if "tos-fra16-up.tiktokcdn-eu.com" not in url:
                    return ApiResponse(status_code=200, url=url, headers={}, body=b'{"error":"edge rejected"}', json_data={"error": "edge rejected"})
                return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})
            if "CommitUploadInner" in url:
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={},
                    body=b"{}",
                    json_data={"Result": {"Results": [{"Vid": "v26044failover", "VideoMeta": {"Width": 720, "Height": 1280}}]}},
                )
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch = sdk.video_upload_orchestrator
        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        orch._dispatch_tos_with_retry = fake_raw  # type: ignore[method-assign]

        with tempfile.TemporaryDirectory() as tmpdir:
            clip = Path(tmpdir) / "tiny.mp4"
            clip.write_bytes(_mp4_payload(12_000))
            res = orch.execute_upload(
                VideoUploadTask(
                    video_path=str(clip),
                    caption="failover edge",
                    privacy=VideoPrivacy.PRIVATE,
                    emit_applog_precondition=False,
                    upload_poster=False,
                    post_commit_dwell_range=(0.0, 0.0),
                    post_publish_dwell_range=(0.0, 0.0),
                ),
                dry_run=False,
            )
            self.assertTrue(res.success, res.error_message)
            self.assertEqual(res.upload_host, "tos-fra16-up.tiktokcdn-eu.com")
            self.assertEqual(len(called_tos_hosts), 2)

    def test_small_direct_commit_fails_over_when_edge_node_returns_video_not_found(self) -> None:
        sdk = TikTokSDK(fallback_python=True)
        committed_sessions: list[str] = []

        def fake_call_catalog(name: str, **kwargs: object) -> ApiResponse:
            if name == "upload_authkey":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/upload/authkey/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "video_config": {
                            "fileHostName": "api16-core-no1a.tiktokv.eu",
                            "uploadRegion": "DE",
                            "sliceSize": 524288,
                            "authorization2": {
                                "access_key_id": "AK_VN",
                                "secret_access_key": "SK_VN",
                                "session_token": "ST_VN",
                                "space_name": "musical.ly",
                            },
                        }
                    },
                )
            if name == "create_aweme":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/create/aweme/",
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "aweme": {"aweme_id": "7799666777888999000"}},
                )
            return ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b"{}", json_data={"status_code": 0})

        def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 30.0) -> ApiResponse:
            del method, headers, timeout_sec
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
                                        "Vid": "v26044nf",
                                        "UploadHost": "tos-fra16-up.tiktokcdn-eu.com",
                                        "SessionKey": "sk_origin",
                                        "StoreInfos": [{"StoreUri": "tos-fra-v-0037/node1", "Auth": "a1"}],
                                    },
                                    {
                                        "Vid": "v26044nf",
                                        "UploadHost": "tos-no1a-up.tiktokcdn-eu.com",
                                        "SessionKey": "sk_backup",
                                        "StoreInfos": [{"StoreUri": "tos-no1a-v-0037/node2", "Auth": "a2"}],
                                    },
                                ]
                            }
                        }
                    },
                )
            if "/upload/v1/" in url:
                return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})
            if "CommitUploadInner" in url:
                parsed_body = json.loads(body.decode("utf-8"))
                skey = str(parsed_body.get("SessionKey") or "")
                committed_sessions.append(skey)
                if skey == "sk_origin":
                    return ApiResponse(
                        status_code=200,
                        url=url,
                        headers={},
                        body=b"{}",
                        json_data={"ResponseMetadata": {"Error": {"CodeN": 100040, "Code": "InvalidVideo", "Message": "video not found"}}},
                    )
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={},
                    body=b"{}",
                    json_data={"Result": {"Results": [{"Vid": "v26044nf", "VideoMeta": {"Width": 720, "Height": 1280}}]}},
                )
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch = sdk.video_upload_orchestrator
        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        orch._dispatch_tos_with_retry = fake_raw  # type: ignore[method-assign]

        with tempfile.TemporaryDirectory() as tmpdir, patch("time.sleep", lambda _s: None):
            clip = Path(tmpdir) / "tiny_nf.mp4"
            clip.write_bytes(_mp4_payload(12_000))
            res = orch.execute_upload(
                VideoUploadTask(
                    video_path=str(clip),
                    caption="retry commit",
                    privacy=VideoPrivacy.PRIVATE,
                    emit_applog_precondition=False,
                    upload_poster=False,
                    post_commit_dwell_range=(0.0, 0.0),
                    post_publish_dwell_range=(0.0, 0.0),
                ),
                dry_run=False,
            )
            self.assertTrue(res.success, res.error_message)
            self.assertEqual(res.upload_host, "tos-no1a-up.tiktokcdn-eu.com")
            self.assertIn("sk_origin", committed_sessions)
            self.assertIn("sk_backup", committed_sessions)


if __name__ == "__main__":
    unittest.main()
