import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from src.feature_suites import VideoPrivacy, VideoUploadTask
from src.sdk import TikTokSDK, _dispatch_cli_args


class TestStudioWebUploadFixes(unittest.TestCase):
    def _make_sdk(self) -> TikTokSDK:
        return TikTokSDK(fallback_python=True)

    def test_studio_web_requests_omit_android_common_params_and_set_web_headers(self) -> None:
        sdk = self._make_sdk()
        auth_req = sdk.prepare_catalog_request("studio_web_video_upload_auth", params={"aid": "1988"})
        post_req = sdk.prepare_catalog_request(
            "studio_web_project_post_v1",
            params={"app_name": "tiktok_web", "channel": "tiktok_web", "device_platform": "web", "aid": "1988"},
            payload={"post_common_info": {"creation_id": "cid-1"}},
        )
        for req in (auth_req, post_req):
            url = req["url"]
            self.assertNotIn("device_platform=android", url)
            self.assertNotIn("app_name=musical_ly", url)
            self.assertNotIn("okhttp_version=", url)
            self.assertNotIn("device_score=", url)
            lower_hdrs = {k.lower(): v for k, v in req["headers"].items()}
            self.assertIn("tiktok.com/tiktokstudio/upload", lower_hdrs.get("referer", ""))
            self.assertEqual(lower_hdrs.get("origin"), "https://www.tiktok.com")
            self.assertIn("Chrome/", lower_hdrs.get("user-agent", ""))
            for forbidden in (
                "x-argus",
                "x-ladon",
                "x-gorgon",
                "x-khronos",
                "passport-sdk-version",
                "sdk-version",
                "x-metasec-event-source",
                "dur_from_cold_start",
                "x-tt-dm-status",
            ):
                self.assertNotIn(forbidden, lower_hdrs)

        web_auth = sdk.video_uploader.parse_authkey_response(
            {
                "video_token_v5": {
                    "access_key_id": "ak",
                    "secret_acess_key": "sk",
                    "session_token": "st",
                    "space_name": "tiktok",
                }
            }
        )
        vod_req = sdk.video_uploader.build_vod_top_v1_request(
            method="GET",
            action="ApplyUploadInner",
            auth=web_auth,
            extra_params={"SpaceName": "tiktok"},
            host="api16-core-no1a.tiktokv.eu",
        )
        self.assertIn("aid=1988", vod_req["url"])
        self.assertIn("device_platform=web", vod_req["url"])
        self.assertNotIn("device_platform=android", vod_req["url"])

    def test_studio_web_stage1_failure_does_not_fallback_to_mobile_authkey(self) -> None:
        sdk = self._make_sdk()
        calls: list[str] = []

        def fake_call_catalog(name: str, **kwargs):
            calls.append(name)
            return SimpleNamespace(status_code=200, json_data={"status_code": 8, "status_msg": "session expired"}, headers={}, body=b"{}")

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        with tempfile.NamedTemporaryFile(suffix=".mp4", delete=False) as tf:
            tf.write(b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 128)
            vpath = tf.name
        try:
            res = sdk.upload_video(
                video_path=vpath,
                caption="test",
                privacy=VideoPrivacy.PRIVATE,
                use_studio_web_publish=True,
                sanitize_container=False,
                dry_run=False,
            )
            self.assertFalse(res.success)
            self.assertFalse(res.is_ambiguous)
            self.assertEqual(calls, ["studio_web_video_upload_auth"])
        finally:
            Path(vpath).unlink(missing_ok=True)

    def test_cli_studio_web_loads_browser_cookies_directly_without_mobile_elevation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cookie_file = Path(tmp) / "cookies.json"
            cookie_file.write_text(
                json.dumps([
                    {"name": "sessionid", "value": "a" * 32},
                    {"name": "ttwid", "value": "ttwid_test_val"},
                    {"name": "msToken", "value": "ms_test_val"},
                ]),
                encoding="utf-8",
            )
            video_file = Path(tmp) / "clip.mp4"
            video_file.write_bytes(b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 64)

            mock_sdk = self._make_sdk()
            mock_sdk.convert_browser_cookies_to_mobile_session = MagicMock(side_effect=AssertionError("must not elevate"))
            mock_sdk.ensure_session_trust_ready = MagicMock()
            fake_res = SimpleNamespace(
                success=True,
                to_dict=lambda: {"success": True, "aweme_id": "7715421575406685462", "is_ambiguous": False},
            )
            mock_sdk.upload_video = MagicMock(return_value=fake_res)

            args = SimpleNamespace(
                cmd="upload-video",
                db=str(Path(tmp) / "dev.sqlite"),
                region="US",
                country="US",
                device_id="",
                proxy=None,
                proxy_file=None,
                cookie_file=str(cookie_file),
                video=str(video_file),
                caption="hi",
                tags="",
                privacy=1,
                schedule_time=0,
                no_sanitize=True,
                reencode_audio=False,
                studio_web=True,
                binary_only=False,
                slice_size=0,
                live=True,
            )
            with patch("src.sdk.TikTokSDK.from_store", return_value=mock_sdk):
                rc = _dispatch_cli_args(args)
            self.assertEqual(rc, 0)
            mock_sdk.convert_browser_cookies_to_mobile_session.assert_not_called()
            imported = mock_sdk.client.export_cookies()
            self.assertEqual(imported.get("sessionid"), "a" * 32)
            self.assertEqual(imported.get("ttwid"), "ttwid_test_val")


if __name__ == "__main__":
    unittest.main()
