from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.api_catalog import ChannelStanding, TikTokVideoUploadEngine, VideoPrivacy
from src.exceptions import EncryptionError
from src.device_register import DEFAULT_EU_LOG_HOST, resolve_log_host
from src.feature_suites import (
    AuditedChannelHealthReport,
    TikTokAudioNotificationAndHealthSuite,
    TikTokVideoUploadOrchestrator,
    VideoUploadTask,
    sanitize_video_for_upload,
)
from src.protocols import ApiResponse
from src.sdk import TikTokSDK
from src.signer import resolve_unidbg_url
from src.transport_pipeline import (
    PrimpBoringSSLTransport,
    TikTokPersistentCookieJar,
    _collapse_response_headers,
)
from src.ttencrypt import maybe_encrypt_body, resolve_unidbg_ttencrypt_url


class TestMobileApiHardening(unittest.TestCase):
    def test_resolve_unidbg_url_and_ttencrypt_url_respect_env_dynamically(self) -> None:
        with patch.dict(
            os.environ,
            {
                "TIKTOK_UNIDBG_URL": "http://127.0.0.1:5199/sign",
                "TIKTOK_UNIDBG_TTENCRYPT_URL": "",
            },
        ):
            self.assertEqual(resolve_unidbg_url(), "http://127.0.0.1:5199/sign")
            self.assertEqual(resolve_unidbg_ttencrypt_url(), "http://127.0.0.1:5199/ttencrypt")

    def test_maybe_encrypt_body_strict_mode_fails_closed(self) -> None:
        with patch.dict(os.environ, {"TIKTOK_SIGN_STRICT": "1"}):
            with self.assertRaises(EncryptionError):
                maybe_encrypt_body(
                    b"hello=world",
                    encrypt=True,
                    use_unidbg=True,
                    ttencrypt_url="http://127.0.0.1:1/unreachable-ttencrypt",
                    fallback_python=True,
                )

    def test_collapse_response_headers_and_extract_newline_set_cookie(self) -> None:
        jar = TikTokPersistentCookieJar()
        collapsed = _collapse_response_headers(
            {"Set-Cookie": "sessionid=abc123; Path=/; HttpOnly\nsid_tt=xyz789; Path=/"}
        )
        jar.extract_from_headers("https://api16-normal-no1a.tiktokv.eu", collapsed)
        cookies = jar.export_dict()
        self.assertEqual(cookies.get("sessionid"), "abc123")
        self.assertEqual(cookies.get("sid_tt"), "xyz789")

    def test_primp_clone_for_worker_fails_closed_when_proxy_client_fails(self) -> None:
        transport = PrimpBoringSSLTransport(object(), proxy_url="http://127.0.0.1:8080")
        with patch("primp.Client", side_effect=RuntimeError("proxy init failed")):
            with self.assertRaises(RuntimeError):
                transport.clone_for_worker()

    def test_commit_upload_inner_never_falls_back_to_video_uri_as_cover(self) -> None:
        parsed = TikTokVideoUploadEngine.parse_commit_upload_inner_response(
            {
                "Result": {
                    "Results": [
                        {
                            "Vid": "v24044abc",
                            "Uri": "tos-no1a-v-0037/video_only",
                            "VideoMeta": {"Width": 720, "Height": 1280},
                        }
                    ]
                }
            }
        )
        self.assertEqual(parsed["video_cover_uri"], "")

        sdk = TikTokSDK.from_store(auto_register=False)
        orch = TikTokVideoUploadOrchestrator(sdk)
        spec = orch.build_extended_publish_spec(
            VideoUploadTask(caption="hi"),
            video_id="v24044abc",
            video_cover_uri="tos-no1a-vod-0037/bad_video_bucket",
        )
        self.assertEqual(spec.video_cover_uri, "")
        studio = orch.build_studio_web_post_payload(
            VideoUploadTask(caption="hi", aigc_label_type=2),
            video_id="v24044abc",
            poster_uri="tos-no1a-ve-0037/bad_ve_bucket",
        )
        self.assertNotIn("poster_uri", studio["single_post_req_list"][0]["single_post_feature_info"])
        self.assertEqual(studio["single_post_req_list"][0]["single_post_feature_info"]["aigc_type"], 2)

    def test_tt_data_query_param_omitted_unless_encrypted(self) -> None:
        sdk = TikTokSDK.from_store(use_unidbg=False, fallback_python=True, auto_register=False)
        req_plain = sdk.prepare_api_request("POST", "/aweme/v1/create/aweme/", form={"text": "hi"}, encrypt=False)
        req_empty = sdk.prepare_api_request("POST", "/aweme/v1/create/aweme/", encrypt=True)
        self.assertNotIn("tt_data=a", req_plain["url"])
        self.assertNotIn("tt_data=a", req_empty["url"])

    def test_sdk_transport_property_tracks_proxy_swap(self) -> None:
        sdk = TikTokSDK.from_store(auto_register=False)
        before = sdk.transport
        sdk.client.set_proxy("http://user:pass@127.0.0.1:8888")
        self.assertIs(sdk.transport, sdk.client.transport)
        self.assertIsNot(before, sdk.transport)

    def test_channel_health_suite_and_report_to_dict(self) -> None:
        report = AuditedChannelHealthReport(
            account_id="123",
            username="u123",
            standing=ChannelStanding.GOOD_STANDING,
            account_penalty_count=0,
            post_penalty_count=0,
            abilities=(),
            recommended_action="ok",
        )
        d = report.to_dict()
        self.assertEqual(d["standing"], "good_standing")
        sdk = TikTokSDK.from_store(auto_register=False)
        suite = TikTokAudioNotificationAndHealthSuite(sdk)
        res = suite.audit_channel_health(execute_live=False)
        self.assertEqual(res.standing, ChannelStanding.GOOD_STANDING)

    def test_stage5_publish_transport_exception_returns_ambiguous_true(self) -> None:
        sdk = TikTokSDK.from_store(auto_register=False)
        orch = TikTokVideoUploadOrchestrator(sdk)

        def fake_call_catalog(name: str, **kwargs):
            if name == "upload_authkey":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/upload/authkey/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "video_config": {
                            "fileHostName": "vod.tiktokv.com",
                            "authorization2": {
                                "access_key_id": "ak",
                                "secret_access_key": "sk",
                                "session_token": "st",
                                "space_name": "musical.ly",
                            },
                        }
                    },
                )
            if name == "create_aweme":
                raise ConnectionError("socket reset mid-publish")
            return ApiResponse(status_code=200, url="https://example.com", headers={}, body=b"{}", json_data={"status_code": 0})

        def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 20.0):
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
                                        "Vid": "v24044ambig",
                                        "UploadHost": "tos-no1a.example.com",
                                        "SessionKey": "skey",
                                        "StoreInfos": [{"StoreUri": "tos-no1a-v-0037/abc", "Auth": "a"}],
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
                    json_data={"Result": {"Results": [{"Vid": "v24044ambig", "VideoMeta": {"Width": 720, "Height": 1280}}]}},
                )
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        res = orch.execute_upload(
            VideoUploadTask(
                video_bytes=b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + b"\x00" * 2048,
                caption="stage5 ambig",
                emit_applog_precondition=False,
            ),
            dry_run=False,
        )
        self.assertFalse(res.success)
        self.assertTrue(res.is_ambiguous)
        self.assertEqual(res.video_id, "v24044ambig")
        self.assertIn("ambiguous", res.error_message.lower())

    def test_resolve_log_host_routes_emea_to_eu(self) -> None:
        self.assertEqual(resolve_log_host("FR"), DEFAULT_EU_LOG_HOST)
        self.assertEqual(resolve_log_host("DE"), DEFAULT_EU_LOG_HOST)
        self.assertNotEqual(resolve_log_host("US"), DEFAULT_EU_LOG_HOST)

    def test_sanitize_video_for_upload_fail_closed_when_ffmpeg_missing(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".mp4", delete=False) as tf:
            tf.write(b"\x00" * 4096)
            tmp_path = Path(tf.name)
        try:
            with patch("src.feature_suites.resolve_ffmpeg_binary", return_value=None):
                with self.assertRaises(RuntimeError):
                    sanitize_video_for_upload(tmp_path, enabled=True, fail_closed=True)
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_worker_daemon_emits_structured_json_when_dispatch_fails_without_stdout(self) -> None:
        import io
        import sys
        from src import sdk as sdk_mod

        fake_stdin = io.StringIO(json.dumps({"args": ["devices"]}) + "\n")
        fake_stdout = io.StringIO()
        parser = sdk_mod._build_cli_parser()
        with (
            patch.object(sys, "stdin", fake_stdin),
            patch.object(sys, "stdout", fake_stdout),
            patch.object(sdk_mod, "_dispatch_cli_args", side_effect=RuntimeError("boom")),
        ):
            rc = sdk_mod._run_worker_daemon(parser)
        self.assertEqual(rc, 0)
        lines = [json.loads(line) for line in fake_stdout.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0]["ready"])
        self.assertEqual(lines[1]["exit_code"], 1)
        inner = json.loads(lines[1]["stdout"])
        self.assertFalse(inner["success"])
        self.assertFalse(inner["is_ambiguous"])
        self.assertIn("RuntimeError: boom", inner["error_message"])


if __name__ == "__main__":
    unittest.main()
