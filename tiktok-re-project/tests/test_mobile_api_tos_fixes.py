import unittest
from src.feature_suites import VideoPrivacy, VideoUploadTask, build_sanitize_command
from src.sdk import TikTokSDK


class TestMobileApiTosFixes(unittest.TestCase):
    def _sdk(self) -> TikTokSDK:
        return TikTokSDK(fallback_python=True)

    def test_eu_authkey_prioritizes_eu_api_file_host_before_us_video_host(self) -> None:
        sdk = self._sdk()
        parsed = sdk.video_uploader.parse_authkey_response(
            {
                "video_config": {
                    "videoHostName": "api-va.tiktokv.com",
                    "fileHostName": "api16-core-no1a.tiktokv.eu",
                    "uploadRegion": "GB",
                    "authorization2": {
                        "access_key_id": "AKTP_EU",
                        "secret_access_key": "SKTP_EU",
                        "session_token": "STTP_EU",
                        "space_name": "musical.ly",
                    },
                }
            }
        )
        self.assertEqual(parsed.upload_hosts[0], "api16-core-no1a.tiktokv.eu")
        self.assertIn("api-va.tiktokv.com", parsed.upload_hosts)

    def test_sanitize_command_uses_android_mediamuxer_handlers_not_apple_core_media(self) -> None:
        cmd = build_sanitize_command("ffmpeg", "in.mp4", "out.mp4")
        joined = " ".join(cmd)
        self.assertIn("handler_name=VideoHandle", joined)
        self.assertIn("handler_name=SoundHandle", joined)
        self.assertNotIn("Core Media", joined)

    def test_build_extended_publish_spec_strips_video_tos_uri_from_cover_and_uses_upload_shoot_way(self) -> None:
        sdk = self._sdk()
        task = VideoUploadTask(video_path="clip.mp4", caption="hello", privacy=VideoPrivacy.PRIVATE)
        spec = sdk.video_upload_orchestrator.build_extended_publish_spec(
            task,
            video_id="v24044gl0000test",
            video_cover_uri="tos-no1a-v-0068c001-no/oMALYjGeLAq9Jdlu",
            video_meta={"width": 720, "height": 1280, "duration_ms": 4000, "bitrate": 1950000, "fps": 29},
        )
        self.assertEqual(spec.video_cover_uri, "")
        self.assertEqual(spec.shoot_way, "upload")
        self.assertEqual(spec.video_bitrate, 1950000)
        self.assertEqual(spec.video_fps, 29)

        # Authentic image bucket (-p-) poster URI is preserved
        spec_img = sdk.video_upload_orchestrator.build_extended_publish_spec(
            task,
            video_id="v24044gl0000test",
            video_cover_uri="tos-no1a-p-0037-no/realPosterUri",
            video_meta={"width": 720, "height": 1280, "duration_ms": 4000},
        )
        self.assertEqual(spec_img.video_cover_uri, "tos-no1a-p-0037-no/realPosterUri")

    def test_studio_web_payload_drops_video_bucket_uri_from_poster_uri(self) -> None:
        sdk = self._sdk()
        task = VideoUploadTask(video_path="clip.mp4", caption="hello", privacy=VideoPrivacy.PRIVATE)
        payload = sdk.video_upload_orchestrator.build_studio_web_post_payload(
            task,
            video_id="v24025gl0000test",
            poster_uri="tos-no1a-v-0068c001-no/videoNotImage",
        )
        feature_info = payload["single_post_req_list"][0]["single_post_feature_info"]
        self.assertNotIn("poster_uri", feature_info)

    def test_parse_authkey_tracks_server_slice_size_and_parse_image_authkey(self) -> None:
        sdk = self._sdk()
        with_slice = sdk.video_uploader.parse_authkey_response(
            {
                "video_config": {
                    "fileHostName": "api16-core-no1a.tiktokv.eu",
                    "uploadRegion": "DE",
                    "sliceSize": 524288,
                    "authorization2": {
                        "access_key_id": "AK_V",
                        "secret_access_key": "SK_V",
                        "session_token": "ST_V",
                        "space_name": "musical.ly",
                    },
                },
                "img_config": {
                    "fileHostName": "api16-core-no1a.tiktokv.eu",
                    "uploadRegion": "DE",
                    "authorization2": {
                        "access_key_id": "AK_IMG",
                        "secret_access_key": "SK_IMG",
                        "session_token": "ST_IMG",
                        "space_name": "tiktok_cover",
                    },
                },
            }
        )
        self.assertEqual(with_slice.server_slice_size, 524288)
        self.assertEqual(with_slice.slice_size, 524288)

        without_slice = sdk.video_uploader.parse_authkey_response(
            {
                "video_config": {
                    "fileHostName": "vod.tiktokv.com",
                    "authorization2": {
                        "access_key_id": "AK_V",
                        "secret_access_key": "SK_V",
                        "session_token": "ST_V",
                    },
                }
            }
        )
        self.assertEqual(without_slice.server_slice_size, 0)
        self.assertEqual(without_slice.slice_size, 524288)
        self.assertIsNone(sdk.video_uploader.parse_image_authkey_response({"video_config": {}}))

        img_auth = sdk.video_uploader.parse_image_authkey_response(
            {
                "img_config": {
                    "fileHostName": "api16-core-no1a.tiktokv.eu",
                    "uploadRegion": "DE",
                    "authorization2": {
                        "access_key_id": "AK_IMG",
                        "secret_access_key": "SK_IMG",
                        "session_token": "ST_IMG",
                        "space_name": "tiktok_cover",
                    },
                }
            }
        )
        self.assertIsNotNone(img_auth)
        assert img_auth is not None
        self.assertEqual(img_auth.access_key_id, "AK_IMG")
        self.assertEqual(img_auth.space_name, "tiktok_cover")
        self.assertEqual(img_auth.upload_hosts[0], "api16-core-no1a.tiktokv.eu")

    def test_sanitize_video_for_upload_forwards_profile_android_version(self) -> None:
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch
        from src.feature_suites import sanitize_video_for_upload

        captured_cmds: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
            captured_cmds.append(list(cmd))
            Path(cmd[-1]).write_bytes(b"\x00" * 2048)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "clip.mp4"
            src.write_bytes(b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 2048)
            with (
                patch("src.feature_suites.resolve_ffmpeg_binary", return_value=Path("ffmpeg")),
                patch("subprocess.run", side_effect=fake_run),
            ):
                res = sanitize_video_for_upload(src, android_version="13")
                if res.is_temp:
                    Path(res.path).unlink(missing_ok=True)

        self.assertEqual(len(captured_cmds), 1)
        joined = " ".join(captured_cmds[0])
        self.assertIn("com.android.version=13", joined)

    def test_execute_upload_uses_server_slice_size_and_profile_os_version(self) -> None:
        import dataclasses
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch
        from src.protocols import ApiResponse

        sdk = self._sdk()
        sdk.profile = dataclasses.replace(sdk.profile, os_version="13")
        seen_cmds: list[list[str]] = []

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
                                "access_key_id": "AK",
                                "secret_access_key": "SK",
                                "session_token": "ST",
                                "space_name": "musical.ly",
                            },
                        }
                    },
                )
            return ApiResponse(
                status_code=200,
                url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/create/aweme/",
                headers={},
                body=b"{}",
                json_data={"status_code": 0, "aweme": {"aweme_id": "7715441304599031234"}},
            )

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch = sdk.video_upload_orchestrator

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
                                        "Vid": "v24044_512k",
                                        "UploadHost": "tos-no1a16-up.tiktokcdn-eu.com",
                                        "SessionKey": "skey_512",
                                        "StoreInfos": [{"StoreUri": "tos-no1a-v-0037/abc", "Auth": "auth_ok"}],
                                    }
                                ]
                            }
                        }
                    },
                )
            if "phase=init" in url:
                return ApiResponse(status_code=200, url=url, headers={}, body=b"{}", json_data={"code": 2000, "data": {"uploadid": "up512"}})
            if "CommitUploadInner" in url:
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={},
                    body=b"{}",
                    json_data={"Result": {"Results": [{"Vid": "v24044_512k", "VideoMeta": {"Width": 720, "Height": 1280}}]}},
                )
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

        def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
            seen_cmds.append(list(cmd))
            Path(cmd[-1]).write_bytes(b"\x00\x00\x00\x18ftypmp42" + b"\x00" * (1536 * 1024 - 24))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "clip15.mp4"
            src.write_bytes(b"\x00\x00\x00\x18ftypmp42" + b"\x00" * (1536 * 1024 - 24))
            with (
                patch("src.feature_suites.resolve_ffmpeg_binary", return_value=Path("ffmpeg")),
                patch("subprocess.run", side_effect=fake_run),
            ):
                res = orch.execute_upload(
                    VideoUploadTask(
                        video_path=str(src),
                        caption="slice parity",
                        privacy=VideoPrivacy.PRIVATE,
                        emit_applog_precondition=False,
                        upload_poster=False,
                        sanitize_container=True,
                    ),
                    dry_run=False,
                )

        self.assertTrue(res.success, res.error_message)
        self.assertEqual(res.slice_count, 3)
        self.assertTrue(seen_cmds)
        self.assertIn("com.android.version=13", " ".join(seen_cmds[0]))


if __name__ == "__main__":
    unittest.main()
