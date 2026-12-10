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


if __name__ == "__main__":
    unittest.main()
