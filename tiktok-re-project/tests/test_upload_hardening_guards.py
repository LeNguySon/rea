from __future__ import annotations

import contextlib
from dataclasses import dataclass
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import MagicMock, patch

from src.api_catalog import AppLogPreconditionBuilder, TikTokVideoUploadEngine
from src.feature_suites import (
    TikTokAdvancedVideoManager,
    TikTokVideoUploadOrchestrator,
    VideoUploadTask,
    build_sanitize_command,
    upload_timeout_for,
)
from src.sdk import TikTokSDK
from src.transport_pipeline import ApiResponse, PrimpBoringSSLTransport
from src.ttencrypt import compute_x_ss_stub


class UploadHardeningGuardsTest(unittest.TestCase):
    def test_applog_chain_uses_upload_shoot_way_and_non_fixed_jitter(self) -> None:
        builder = AppLogPreconditionBuilder()
        events = builder.build_video_publish_chain(video_id="v24044test", creation_id="cid-1")
        self.assertEqual(len(events), 4)
        self.assertEqual(events[0]["params"]["shoot_way"], "upload")
        ts_list = [e["local_time_ms"] for e in events]
        self.assertEqual(ts_list, sorted(ts_list))

    def test_upload_calls_real_send_app_log_never_phantom_method(self) -> None:
        sdk = TikTokSDK.from_store(auto_register=False)
        called: list[tuple[Any, bool]] = []
        sdk.send_app_log = lambda events, encrypt=True: called.append((events, encrypt))  # type: ignore[method-assign]

        def fake_call_catalog(name: str, **kwargs: Any) -> ApiResponse:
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
                            "authorization2": {
                                "access_key_id": "AK",
                                "secret_access_key": "SK",
                                "session_token": "ST",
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
                    json_data={
                        "status_code": 0,
                        "aweme": {
                            "aweme_id": "7715441304599039999",
                            "share_url": "https://www.tiktok.com/@test/video/7715441304599039999",
                            "status": {"in_reviewing": True},
                        },
                    },
                )
            if name == "user_profile_self":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/user/profile/self/",
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "user": {"uid": "123"}},
                )
            raise AssertionError(f"unexpected catalog call {name}")

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch = TikTokVideoUploadOrchestrator(sdk)

        vod_uas: list[str] = []

        def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 20.0) -> ApiResponse:
            merged = orch._mobile_vod_headers(headers)
            vod_uas.append(merged.get("User-Agent", ""))
            if "ApplyUploadInner" in url:
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={},
                    body=b"{}",
                    json_data={
                        "Result": {
                            "InnerUploadAddress": {
                                "UploadNodes": [{
                                    "Vid": "v24044abc123",
                                    "UploadHost": "tos-no1a16-up.tiktokcdn-eu.com",
                                    "SessionKey": "skey",
                                    "StoreInfos": [{"StoreUri": "tos-no1a-v-0037/abc", "Auth": "a"}],
                                }]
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
                    json_data={"Result": {"Results": [{"Vid": "v24044abc123", "VideoMeta": {"Width": 720, "Height": 1280}}]}},
                )
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        res = orch.execute_upload(
            VideoUploadTask(video_bytes=b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 2048, caption="hello #fyp"),
            dry_run=False,
        )
        self.assertTrue(res.success, res.error_message)
        self.assertEqual(len(called), 2)
        self.assertTrue(all(enc for _, enc in called))
        self.assertTrue(res.in_reviewing)
        self.assertTrue(all(ua for ua in vod_uas))

    def test_create_aweme_empty_200_never_retries(self) -> None:
        sdk = TikTokSDK.from_store(auto_register=False)
        calls = 0

        def fake_exec(req: dict[str, Any]) -> ApiResponse:
            nonlocal calls
            calls += 1
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={"content-length": "0", "x-tt-logid": "log-1"},
                body=b"",
                json_data=None,
            )

        sdk.client.execute = fake_exec  # type: ignore[method-assign]
        resp = sdk.call_catalog("create_aweme", payload={"text": "hi"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(calls, 1)

    def test_mobile_upload_never_silently_falls_back_to_studio_web(self) -> None:
        sdk = TikTokSDK.from_store(auto_register=False)
        seen: list[str] = []

        def fake_call_catalog(name: str, **kwargs: Any) -> ApiResponse:
            seen.append(name)
            return ApiResponse(
                status_code=200,
                url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/upload/authkey/",
                headers={},
                body=b"{}",
                json_data={"status_code": 8, "status_msg": "Login expired"},
            )

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch = TikTokVideoUploadOrchestrator(sdk)
        res = orch.execute_upload(
            VideoUploadTask(video_bytes=b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 2048, caption="test"),
            dry_run=False,
        )
        self.assertFalse(res.success)
        self.assertEqual(seen, ["upload_authkey"])
        self.assertTrue(res.session_expired)
        self.assertEqual(res.error_code, 8)

    def test_utf16_text_extra_offsets_with_emoji(self) -> None:
        caption = "🔥 #fyp @alice"
        spans = TikTokAdvancedVideoManager.parse_caption_text_extra(caption)
        # '🔥' is 2 UTF-16 code units + ' ' is 1 -> '#fyp' starts at 3, ends at 7
        self.assertEqual(spans[0]["hashtag_name"], "fyp")
        self.assertEqual(spans[0]["start"], 3)
        self.assertEqual(spans[0]["end"], 7)
        self.assertEqual(spans[1]["user_id"], "alice")
        self.assertEqual(spans[1]["start"], 8)
        self.assertEqual(spans[1]["end"], 14)

    def test_48khz_audio_filter_normalizes_before_asetrate_and_unique_dna_encodes(self) -> None:
        cmd_audio = build_sanitize_command("ffmpeg", "in.mp4", "out.mp4", reencode_audio=True)
        af_idx = cmd_audio.index("-af")
        self.assertTrue(cmd_audio[af_idx + 1].startswith("aresample=44100,asetrate=44100*1.003"))

        cmd_dna = build_sanitize_command("ffmpeg", "in.mp4", "out.mp4", unique_dna=True)
        self.assertIn("-vf", cmd_dna)
        self.assertIn("libx264", cmd_dna)

    def test_eu_region_covers_full_eea_and_eu_ttp(self) -> None:
        for reg in ("PT", "BE", "AT", "CH", "CZ", "RO", "eu-ttp", "eu-ttp2"):
            auth = TikTokVideoUploadEngine.parse_authkey_response({
                "video_config": {
                    "uploadRegion": reg,
                    "fileHostName": "api16-core-no1a.tiktokv.eu",
                    "videoHostName": "api16-normal-c-useast1a.tiktokv.com",
                    "authorization2": {"access_key_id": "A", "secret_access_key": "S", "session_token": "T"},
                }
            })
            self.assertEqual(auth.upload_hosts[0], "api16-core-no1a.tiktokv.eu", f"failed for {reg}")

    def test_primp_transport_uses_extended_timeout_session(self) -> None:
        base_session = MagicMock()
        transport = PrimpBoringSSLTransport(base_session, enable_radio_jitter=False, timeout=15.0)
        ext_session = MagicMock()
        ext_resp = MagicMock(status_code=200, headers={}, content=b'{"code":2000}', text='{"code":2000}')
        ext_resp.json.return_value = {"code": 2000}
        ext_session.request.return_value = ext_resp
        transport._timeout_sessions[60] = ext_session
        res = transport.send("POST", "https://tos-no1a16-up.tiktokcdn-eu.com/upload/v1/x", {}, b"123", timeout=55.0)
        self.assertEqual(res.status_code, 200)
        ext_session.request.assert_called_once()
        base_session.request.assert_not_called()

    def test_create_aweme_default_is_uncompressed_form_to_avoid_status_code_5(self) -> None:
        import gzip

        sdk = TikTokSDK.from_store(auto_register=False)
        req = sdk.prepare_catalog_request("create_aweme", payload={"video_id": "v26044gc0000test"})
        self.assertNotIn("content-encoding", req["headers"])
        self.assertFalse(req["body"].startswith(b"\x1f\x8b"))
        self.assertIn("video_id=v26044gc0000test", req["body"].decode("utf-8"))
        self.assertEqual(req["headers"].get("x-ss-stub"), compute_x_ss_stub(req["body"]))

        opt_gzip = sdk.prepare_catalog_request(
            "create_aweme",
            payload={"video_id": "v26044gc0000test"},
            compress_type="gzip",
        )
        self.assertEqual(opt_gzip["headers"].get("content-encoding"), "gzip")
        self.assertTrue(opt_gzip["body"].startswith(b"\x1f\x8b"))
        self.assertIn("video_id=v26044gc0000test", gzip.decompress(opt_gzip["body"]).decode("utf-8"))

    def test_upload_timeout_for_small_and_tail_chunks_never_drops_to_12s(self) -> None:
        self.assertEqual(upload_timeout_for(0), 35.0)
        self.assertEqual(upload_timeout_for(64 * 1024), 35.0)
        self.assertEqual(upload_timeout_for(256 * 1024), 35.0)
        self.assertGreater(upload_timeout_for(15 * 1024 * 1024), 120.0)
        self.assertEqual(upload_timeout_for(64 * 1024, base_timeout=12.0), 12.0)

    def test_upload_video_cli_formats_curl_timeout_as_proxy_error(self) -> None:
        from src.sdk import _dispatch_cli_args

        with tempfile.TemporaryDirectory() as tmpdir:
            proxy_file = Path(tmpdir) / "proxy.txt"
            proxy_file.write_text("http://user:pass@127.0.0.1:8888", encoding="utf-8")

            mock_sdk = SimpleNamespace(
                client=SimpleNamespace(timeout=15.0, transport=SimpleNamespace(timeout=15.0)),
                ensure_session_trust_ready=MagicMock(),
                upload_video=MagicMock(
                    side_effect=RuntimeError(
                        "Failed to perform, curl: (28) Operation timed out after 12011 milliseconds with 0 bytes received."
                    )
                ),
            )
            args = SimpleNamespace(
                cmd="upload-video",
                live=True,
                require_proxy=True,
                proxy=None,
                proxy_file=str(proxy_file),
                cookie_file=None,
                studio_web=False,
                video="dummy.mp4",
                caption="",
                tags="",
                privacy=0,
                schedule_time=0,
                no_sanitize=False,
                reencode_audio=False,
                unique_dna=False,
                allow_comment=True,
                allow_duet=True,
                allow_stitch=True,
                cover_tsp=0.5,
                aigc_label=0,
                binary_only=False,
                slice_size=0,
                region="US",
                country=None,
                db=None,
                device_id=None,
                seed=None,
            )
            stdout_buf = io.StringIO()
            with (
                patch("src.sdk.TikTokSDK.from_store", return_value=mock_sdk),
                contextlib.redirect_stdout(stdout_buf),
            ):
                rc = _dispatch_cli_args(args)
            self.assertEqual(rc, 1)
            out = json.loads(stdout_buf.getvalue())
            self.assertFalse(out["success"])
            self.assertEqual(out["error_code"], -408)
            self.assertIn("Proxy quá chậm hoặc đã chết", out["error_message"])
            self.assertNotIn("curl: (28)", out["error_message"])

    def test_single_slice_direct_tos_retries_transient_502_and_exception(self) -> None:
        sdk = TikTokSDK.from_store(auto_register=False)

        def fake_call_catalog(name: str, **kwargs: Any) -> ApiResponse:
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
                json_data={"status_code": 0, "aweme": {"aweme_id": "7715441304599038888"}},
            )

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch = TikTokVideoUploadOrchestrator(sdk)
        tos_attempts = 0

        def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 20.0) -> ApiResponse:
            nonlocal tos_attempts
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
                                        "Vid": "v24044retry",
                                        "UploadHost": "tos-no1a16-up.tiktokcdn-eu.com",
                                        "SessionKey": "skey",
                                        "StoreInfos": [{"StoreUri": "tos-no1a-v-0037/abc", "Auth": "a"}],
                                    }
                                ]
                            }
                        }
                    },
                )
            if "/upload/v1/" in url:
                tos_attempts += 1
                if tos_attempts == 1:
                    raise RuntimeError("proxy EOF")
                if tos_attempts == 2:
                    return ApiResponse(status_code=502, url=url, headers={}, body=b"{}", json_data={"message": "bad gateway"})
                return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})
            if "CommitUploadInner" in url:
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={},
                    body=b"{}",
                    json_data={"Result": {"Results": [{"Vid": "v24044retry", "VideoMeta": {"Width": 720, "Height": 1280}}]}},
                )
            return ApiResponse(status_code=200, url=url, headers={}, body=b"{}", json_data={})

        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        with patch("src.feature_suites.time.sleep", return_value=None):
            res = orch.execute_upload(
                VideoUploadTask(
                    video_bytes=b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 2048,
                    caption="retry direct tos",
                    emit_applog_precondition=False,
                ),
                dry_run=False,
            )

        self.assertTrue(res.success, res.error_message)
        self.assertEqual(tos_attempts, 3)

    def test_execute_upload_uploads_poster_to_image_bucket_and_fails_safe_on_error(self) -> None:
        sdk = TikTokSDK.from_store(auto_register=False)
        captured_create_payloads: list[dict[str, Any]] = []
        image_apply_urls: list[str] = []

        def fake_call_catalog(name: str, **kwargs: Any) -> ApiResponse:
            if name == "upload_authkey":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/upload/authkey/",
                    headers={},
                    body=b"{}",
                    json_data={
                        "video_config": {
                            "videoHostName": "api-va.tiktokv.com",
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
                                "space_name": "musical.ly",
                            },
                        },
                    },
                )
            if name == "create_aweme":
                captured_create_payloads.append(dict(kwargs.get("payload") or {}))
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/create/aweme/",
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "aweme": {"aweme_id": "7715441304599037777"}},
                )
            if name == "user_profile_self":
                return ApiResponse(
                    status_code=200,
                    url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/user/profile/self/",
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "user": {"uid": "123"}},
                )
            raise AssertionError(f"unexpected catalog call {name}")

        sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
        orch = TikTokVideoUploadOrchestrator(sdk)

        def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", timeout_sec: float = 20.0) -> ApiResponse:
            if "Action=ApplyUploadInner" in url and "FileType=image" in url:
                image_apply_urls.append(url)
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
                                        "Vid": "img123",
                                        "UploadHost": "tos-no1a16-up.tiktokcdn-eu.com",
                                        "SessionKey": "img_skey",
                                        "StoreInfos": [{"StoreUri": "tos-no1a-p-0037-no/real_poster_123", "Auth": "img_auth"}],
                                    }
                                ]
                            }
                        }
                    },
                )
            if "Action=ApplyUploadInner" in url:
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
                                        "Vid": "v24044poster",
                                        "UploadHost": "tos-no1a16-up.tiktokcdn-eu.com",
                                        "SessionKey": "vid_skey",
                                        "StoreInfos": [{"StoreUri": "tos-no1a-v-0037/vid123", "Auth": "vid_auth"}],
                                    }
                                ]
                            }
                        }
                    },
                )
            if "Action=CommitUploadInner" in url:
                return ApiResponse(
                    status_code=200,
                    url=url,
                    headers={},
                    body=b"{}",
                    json_data={
                        "Result": {
                            "Results": [
                                {
                                    "Vid": "v24044poster",
                                    "VideoMeta": {"Width": 720, "Height": 1280},
                                }
                            ]
                        }
                    },
                )
            return ApiResponse(status_code=200, url=url, headers={}, body=b'{"code":2000}', json_data={"code": 2000})

        orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "clip_poster.mp4"
            src.write_bytes(b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 2048)
            with patch("src.feature_suites.extract_video_poster_bytes", return_value=b"\xff\xd8" + b"\x00" * 300):
                res = orch.execute_upload(
                    VideoUploadTask(
                        video_path=str(src),
                        caption="poster upload",
                        sanitize_container=False,
                        emit_applog_precondition=False,
                    ),
                    dry_run=False,
                )

            self.assertTrue(res.success, res.error_message)
            self.assertEqual(res.video_cover_uri, "tos-no1a-p-0037-no/real_poster_123")
            self.assertEqual(captured_create_payloads[-1].get("video_cover_uri"), "tos-no1a-p-0037-no/real_poster_123")
            self.assertEqual(len(image_apply_urls), 1)
            self.assertIn("api16-core-no1a.tiktokv.eu", image_apply_urls[0])

            # Best-effort fail-safe: poster upload crash must not abort video publish
            with (
                patch("src.feature_suites.extract_video_poster_bytes", return_value=b"\xff\xd8" + b"\x00" * 300),
                patch.object(orch, "upload_poster_image_to_vod", side_effect=RuntimeError("poster edge timeout")),
            ):
                res_safe = orch.execute_upload(
                    VideoUploadTask(
                        video_path=str(src),
                        caption="poster failsafe",
                        sanitize_container=False,
                        emit_applog_precondition=False,
                    ),
                    dry_run=False,
                )

        self.assertTrue(res_safe.success, res_safe.error_message)
        self.assertEqual(res_safe.video_cover_uri, "")
        self.assertNotIn("video_cover_uri", captured_create_payloads[-1])


if __name__ == "__main__":
    unittest.main()
