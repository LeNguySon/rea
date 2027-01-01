from __future__ import annotations

import hashlib
import io
import json
import shutil
import struct
import subprocess
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api_catalog import TikTokVideoUploadEngine, VideoPrivacy
from src.feature_suites import (
    TikTokVideoUploadOrchestrator,
    VideoUploadTask,
    probe_video_metadata,
    resolve_ffmpeg_binary,
    sanitize_video_for_upload,
)
from src.sdk import TikTokSDK, _build_cli_parser, _dispatch_cli_args


def _find_test_ffmpeg() -> Path | None:
    bundled = Path(r"C:\Users\sonson\AppData\Local\TictokUpPhone\runtime\bin\ffmpeg.exe")
    if bundled.is_file():
        return bundled
    resolved = resolve_ffmpeg_binary()
    if resolved is not None and Path(resolved).is_file():
        return Path(resolved)
    found = shutil.which("ffmpeg")
    return Path(found) if found else None


def _make_vp9_mp4_with_attached_pic(tmp_path: Path, ffmpeg: Path) -> Path:
    """Create a real MP4 matching YouTube/yt-dlp downloads: VP9 video + AAC audio + PNG cover + Lavf tag."""
    cover_png = tmp_path / "cover.png"
    out_mp4 = tmp_path / "yt_vp9_clip.mp4"
    subprocess.run(
        [
            str(ffmpeg),
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=blue:s=320x568:d=1.2:r=30",
            "-frames:v",
            "1",
            str(cover_png),
        ],
        check=True,
    )
    subprocess.run(
        [
            str(ffmpeg),
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc=size=320x568:rate=30:duration=1.5",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:sample_rate=44100:duration=1.5",
            "-i",
            str(cover_png),
            "-map",
            "0:v:0",
            "-map",
            "1:a:0",
            "-map",
            "2:v:0",
            "-c:v:0",
            "libvpx-vp9",
            "-deadline",
            "realtime",
            "-cpu-used",
            "8",
            "-c:a",
            "aac",
            "-c:v:1",
            "png",
            "-disposition:v:1",
            "attached_pic",
            str(out_mp4),
        ],
        check=True,
    )
    return out_mp4


def _make_h264_mp4_with_extra_streams(tmp_path: Path, ffmpeg: Path) -> Path:
    """Create an H.264 MP4 containing attached PNG pic, subtitle track, Lavf encoder, and trailing moov."""
    cover_png = tmp_path / "thumb.png"
    srt_file = tmp_path / "subs.srt"
    out_mp4 = tmp_path / "h264_dirty.mp4"
    srt_file.write_text("1\n00:00:00,000 --> 00:00:01,000\nhello\n", encoding="utf-8")
    subprocess.run(
        [
            str(ffmpeg),
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=red:s=320x568:d=1.0:r=30",
            "-frames:v",
            "1",
            str(cover_png),
        ],
        check=True,
    )
    subprocess.run(
        [
            str(ffmpeg),
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc=size=320x568:rate=30:duration=1.5",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=520:sample_rate=44100:duration=1.5",
            "-i",
            str(cover_png),
            "-i",
            str(srt_file),
            "-map",
            "0:v:0",
            "-map",
            "1:a:0",
            "-map",
            "2:v:0",
            "-map",
            "3:s:0",
            "-c:v:0",
            "libx264",
            "-preset",
            "ultrafast",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-c:v:1",
            "png",
            "-disposition:v:1",
            "attached_pic",
            "-c:s",
            "mov_text",
            str(out_mp4),
        ],
        check=True,
    )
    return out_mp4


def _top_level_boxes(path: Path) -> list[str]:
    data = path.read_bytes()
    out: list[str] = []
    pos = 0
    while pos + 8 <= len(data):
        sz, bt = struct.unpack(">I4s", data[pos : pos + 8])
        if sz == 1 and pos + 16 <= len(data):
            sz = struct.unpack(">Q", data[pos + 8 : pos + 16])[0]
        elif sz == 0:
            sz = len(data) - pos
        out.append(bt.decode("latin1", errors="replace"))
        if sz < 8:
            break
        pos += sz
    return out


def test_sanitize_transcodes_vp9_mp4_to_h264_and_strips_attached_pic_and_lavf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ffmpeg = _find_test_ffmpeg()
    if ffmpeg is None:
        pytest.skip("ffmpeg not available")
    monkeypatch.setenv("FFMPEG_BIN", str(ffmpeg))

    raw_clip = _make_vp9_mp4_with_attached_pic(tmp_path, ffmpeg)
    raw_meta = probe_video_metadata(raw_clip)
    assert raw_meta.get("video_codec") == "vp9"

    res = sanitize_video_for_upload(raw_clip, enabled=True, fail_closed=True)
    try:
        assert res.is_temp is True
        clean_path = Path(res.path)
        clean_meta = probe_video_metadata(clean_path)
        assert clean_meta.get("video_codec") == "h264"
        assert clean_meta.get("audio_codec") == "aac"
        probe_out = subprocess.run(
            [str(ffmpeg), "-hide_banner", "-i", str(clean_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        ).stderr
        assert "attached pic" not in probe_out.lower()
        assert "lavf" not in probe_out.lower()
        boxes = _top_level_boxes(clean_path)
        assert "moov" in boxes and "mdat" in boxes
        assert boxes.index("moov") < boxes.index("mdat")
    finally:
        res.cleanup()


def test_sanitize_remuxes_h264_with_faststart_and_drops_data_and_attached_pic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ffmpeg = _find_test_ffmpeg()
    if ffmpeg is None:
        pytest.skip("ffmpeg not available")
    monkeypatch.setenv("FFMPEG_BIN", str(ffmpeg))

    dirty_h264 = _make_h264_mp4_with_extra_streams(tmp_path, ffmpeg)
    assert probe_video_metadata(dirty_h264).get("video_codec") == "h264"

    res = sanitize_video_for_upload(dirty_h264, enabled=True, fail_closed=True)
    try:
        assert res.is_temp is True
        clean_path = Path(res.path)
        assert "-c:v" in res.command and res.command[res.command.index("-c:v") + 1] == "copy"
        clean_meta = probe_video_metadata(clean_path)
        assert clean_meta.get("video_codec") == "h264"
        probe_out = subprocess.run(
            [str(ffmpeg), "-hide_banner", "-i", str(clean_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        ).stderr
        assert "attached pic" not in probe_out.lower()
        assert "mov_text" not in probe_out.lower()
        assert "lavf" not in probe_out.lower()
        boxes = _top_level_boxes(clean_path)
        assert boxes.index("moov") < boxes.index("mdat")
    finally:
        res.cleanup()


def test_live_upload_fails_closed_instead_of_claiming_vp9_is_h264(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ffmpeg = _find_test_ffmpeg()
    if ffmpeg is None:
        pytest.skip("ffmpeg not available")
    monkeypatch.setenv("FFMPEG_BIN", str(ffmpeg))

    vp9_clip = _make_vp9_mp4_with_attached_pic(tmp_path, ffmpeg)
    sdk = TikTokSDK(fallback_python=True)
    orch = TikTokVideoUploadOrchestrator(sdk)

    def _never_network(*_a, **_kw):
        raise AssertionError("incompatible untranscoded vp9 must fail closed before network upload")

    sdk.call_catalog = _never_network  # type: ignore[method-assign]
    res = orch.execute_upload(
        VideoUploadTask(
            video_path=str(vp9_clip),
            caption="vp9 blocked if unsanitized",
            privacy=VideoPrivacy.PRIVATE,
            sanitize_container=False,
        ),
        dry_run=False,
    )
    assert res.success is False
    assert "vp9" in res.error_message.lower()


def test_batch_finish_uploads_real_jpeg_poster_when_poster_uri_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ffmpeg = _find_test_ffmpeg()
    if ffmpeg is None:
        pytest.skip("ffmpeg not available")
    monkeypatch.setenv("FFMPEG_BIN", str(ffmpeg))

    clip = tmp_path / "poster_bf_h264.mp4"
    subprocess.run(
        [
            str(ffmpeg),
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=480x854:rate=30:duration=2.5",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=520:sample_rate=44100:duration=2.5",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-b:v",
            "1800k",
            "-minrate",
            "1600k",
            "-maxrate",
            "2500k",
            "-bufsize",
            "600k",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            str(clip),
        ],
        check=True,
    )
    assert clip.stat().st_size > 262_144
    sdk = TikTokSDK(fallback_python=True)
    orch = TikTokVideoUploadOrchestrator(sdk)
    create_payloads: list[dict[str, str]] = []
    seen_urls: list[str] = []

    def fake_catalog(name: str, **kwargs):
        if name == "upload_authkey":
            return SimpleNamespace(
                status_code=200,
                url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/upload/authkey/",
                json_data={
                    "video_config": {
                        "fileHostName": "api-va.tiktokv.com",
                        "authorization2": {
                            "access_key_id": "ak",
                            "secret_access_key": "sk",
                            "session_token": "st",
                            "space_name": "musical.ly",
                        },
                    },
                    "img_config": {
                        "authorization2": {
                            "access_key_id": "ak_img",
                            "secret_access_key": "sk_img",
                            "session_token": "st_img",
                            "space_name": "musical.ly",
                        }
                    },
                },
            )
        if name == "create_aweme":
            create_payloads.append(dict(kwargs.get("payload") or {}))
            return SimpleNamespace(
                status_code=200,
                json_data={"status_code": 0, "aweme": {"aweme_id": "7726000111222333444"}},
            )
        return SimpleNamespace(status_code=200, json_data={})

    def fake_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", **_kwargs):
        del method, headers, body
        seen_urls.append(url)
        if "Action=ApplyUploadInner" in url and "FileType=media" in url:
            return SimpleNamespace(
                status_code=200,
                json_data={
                    "Result": {
                        "SDKParam": {"dynamic_slice_mode": 1, "low_slice_size": 262144, "normal_slice_size": 262144, "high_slice_size": 262144},
                        "InnerUploadAddress": {
                            "UploadNodes": [
                                {
                                    "Vid": "v24044vid01",
                                    "SessionKey": "skey_v",
                                    "UploadHost": "tos-va.tiktokcdn.com",
                                    "StoreInfos": [{"StoreUri": "tos-maliva-v-0068/v1", "Auth": "a1", "UploadID": "up1"}],
                                }
                            ]
                        },
                    }
                },
            )
        if "phase=batch_finish" in url:
            return SimpleNamespace(
                status_code=200,
                json_data={
                    "code": 2000,
                    "data": {
                        "post_upload_resp": {
                            "results": [
                                {
                                    "vid": "v24044vid01",
                                    "video_meta": {"Uri": "tos-maliva-v-0068/v1", "Width": 320, "Height": 568, "Duration": 2.5},
                                }
                            ]
                        }
                    },
                },
            )
        if "Action=ApplyUploadInner" in url and "FileType=image" in url:
            return SimpleNamespace(
                status_code=200,
                json_data={
                    "Result": {
                        "InnerUploadAddress": {
                            "UploadNodes": [
                                {
                                    "SessionKey": "skey_img",
                                    "UploadHost": "tos-va.tiktokcdn.com",
                                    "StoreInfos": [{"StoreUri": "tos-maliva-p-0037/poster_real_01", "Auth": "a_img"}],
                                }
                            ]
                        }
                    }
                },
            )
        if "Action=CommitUploadInner" in url:
            return SimpleNamespace(
                status_code=200,
                json_data={"Result": {"Results": [{"Uri": "tos-maliva-p-0037/poster_real_01"}]}},
            )
        return SimpleNamespace(status_code=200, json_data={"code": 2000, "data": {"uploadid": "up1"}})

    sdk.call_catalog = fake_catalog  # type: ignore[method-assign]
    sdk.send_app_log = lambda *_a, **_kw: True  # type: ignore[method-assign]
    orch._dispatch_raw_request = fake_raw  # type: ignore[method-assign]
    orch._dispatch_tos_with_retry = fake_raw  # type: ignore[method-assign]
    orch._sleep_post_commit = lambda _r: None  # type: ignore[method-assign]
    orch._sleep_post_publish = lambda _r: None  # type: ignore[method-assign]

    res = orch.execute_upload(
        VideoUploadTask(
            video_path=str(clip),
            caption="poster parity #fyp",
            privacy=VideoPrivacy.PRIVATE,
            sanitize_container=True,
            upload_poster=True,
        ),
        dry_run=False,
    )
    assert res.success is True, res.error_message
    assert any("phase=batch_finish" in u for u in seen_urls)
    assert "batch_finish_commit" in res.stages_completed
    assert res.video_cover_uri == "tos-maliva-p-0037/poster_real_01"
    assert create_payloads[-1].get("video_cover_uri") == "tos-maliva-p-0037/poster_real_01"


def test_cli_upload_video_respects_sanitize_reencode_and_unique_dna_flags(tmp_path: Path) -> None:
    clip = tmp_path / "cli_clip.mp4"
    clip.write_bytes(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom")

    def _run_cli(extra_args: list[str]) -> dict[str, object]:
        captured: dict[str, object] = {}

        class _FakeSdk:
            device_id = "7123"
            install_id = "7456"

            def __init__(self) -> None:
                self.client = SimpleNamespace(timeout=15.0, transport=SimpleNamespace(timeout=15.0))

            def collected_keys_snapshot(self) -> dict[str, str]:
                return {}

            def ensure_session_trust_ready(self, *, dwell_sec: float = 0.0, send_applog: bool = True) -> bool:
                return False

            def upload_video(self, **kwargs: object) -> object:
                captured.update(kwargs)
                return SimpleNamespace(to_dict=lambda: {"success": True}, success=True)

        parser = _build_cli_parser()
        args = parser.parse_args(
            ["--db", str(tmp_path / "t.db"), "--region", "US", "upload-video", "--video", str(clip), *extra_args]
        )
        with patch.object(TikTokSDK, "from_store", return_value=_FakeSdk()), redirect_stdout(io.StringIO()):
            rc = _dispatch_cli_args(args)
        assert rc == 0
        return captured

    default_kw = _run_cli(["--live"])
    assert default_kw["sanitize_container"] is True
    assert default_kw["reencode_audio"] is False
    assert default_kw["unique_dna"] is False

    flagged_kw = _run_cli(["--reencode-audio", "--unique-dna"])
    assert flagged_kw["sanitize_container"] is True
    assert flagged_kw["reencode_audio"] is True
    assert flagged_kw["unique_dna"] is True

    raw_kw = _run_cli(["--no-sanitize"])
    assert raw_kw["sanitize_container"] is False


def test_create_aweme_form_includes_v4842_editor_ai_fields() -> None:
    from src.api_catalog import ExtendedPublishVideoSpec, TikTokVideoUploadEngine

    form = TikTokVideoUploadEngine.build_create_aweme_form_payload(
        ExtendedPublishVideoSpec(video_id="v1c044g50000dcrj5q7og65gcftk8bg0", caption="clip #fyp")
    )
    expected = {
        "ai_video_tool_name": "",
        "edit_text_funcs": "[]",
        "is_editor_pro_caption_used": "0",
        "is_editorpro_ai_create": "0",
        "is_editorpro_ai_video_tool": "0",
        "publisher_identity": "",
        "text_tpl_cnt": "0",
        "text_tpl_effect_ids": "",
        "text_tpl_res_ids": "",
    }
    for key, val in expected.items():
        assert form.get(key) == val, f"missing or mismatched {key}"


def test_mobile_vod_headers_include_v4842_request_tag_and_dataflow_id() -> None:
    sdk = TikTokSDK(fallback_python=True)
    orch = sdk.video_upload_orchestrator
    mob_apply = orch._mobile_vod_headers(
        {"Host": "api22-core-c-alisg.tiktokv.com", "Cookie": ""},
        file_type="video",
        space_name="musical.ly",
        is_tos_upload=False,
        is_web_space=False,
    )
    assert mob_apply.get("x-tt-request-tag") == "s=-1;p=0"
    assert mob_apply.get("x-tt-dataflow-id") == "671089927"
    assert mob_apply.get("rpc-persist-pyxis-policy-v-tnc") == "1"

    web_apply = orch._mobile_vod_headers(
        {"Host": "vod-ap-southeast-1.byteplusapi.com", "Cookie": ""},
        file_type="video",
        space_name="tiktok",
        is_tos_upload=False,
        is_web_space=True,
    )
    assert "x-tt-request-tag" not in web_apply
    assert "x-tt-dataflow-id" not in web_apply
