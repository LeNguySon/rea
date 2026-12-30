from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src import feature_suites
from src.api_catalog import ExtendedPublishVideoSpec, TikTokVideoUploadEngine
from src.feature_suites import TikTokVideoUploadOrchestrator, VideoUploadTask
from src.sdk import TikTokSDK


def _ffmpeg_bin() -> str:
    found = shutil.which("ffmpeg")
    if not found:
        pytest.skip("ffmpeg binary not available on test host")
    return found


def _make_mp4(out_path: Path, extra_args: list[str]) -> Path:
    tail_movflags = [] if "-movflags" in extra_args else ["-movflags", "+faststart"]
    cmd = [
        _ffmpeg_bin(),
        "-y",
        "-hide_banner",
        "-loglevel",
        "error",
        "-f",
        "lavfi",
        "-i",
        "testsrc=size=360x640:rate=30:duration=1.5",
        *extra_args,
        *tail_movflags,
        str(out_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    assert proc.returncode == 0, f"ffmpeg failed: {proc.stderr}"
    assert out_path.is_file() and out_path.stat().st_size > 512
    return out_path


def test_real_h264_aac_mp4_pure_python_and_full_create_aweme_consistency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mp4 = _make_mp4(
        tmp_path / "h264_aac.mp4",
        [
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:sample_rate=44100:duration=1.55",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-b:v",
            "800k",
            "-c:a",
            "aac",
            "-b:a",
            "96k",
        ],
    )
    # Simulate customer Windows PC with tup-ffmpeg-win64 (no ffprobe.exe installed!)
    monkeypatch.setattr(feature_suites, "resolve_ffprobe_binary", lambda: None)

    meta_path = feature_suites.probe_video_metadata(str(mp4))
    meta_bytes = feature_suites.probe_video_metadata(mp4.read_bytes())
    assert meta_path == meta_bytes
    assert meta_path["width"] == 360
    assert meta_path["height"] == 640
    assert meta_path["fps"] == 30
    assert meta_path["video_codec"] == "h264"
    assert meta_path["audio_codec"] == "aac"
    assert meta_path["bitrate_is_stream"] == 1
    assert meta_path["bitrate"] > 50_000
    assert meta_path["audio_bitrate"] > 10_000
    assert meta_path["audio_duration_ms"] >= 1500
    assert not meta_path.get("is_hdr")

    sdk = TikTokSDK(fallback_python=True)
    orch = TikTokVideoUploadOrchestrator(sdk)
    task = VideoUploadTask(video_path=str(mp4), caption="organic #fyp")
    spec = orch.build_extended_publish_spec(task, video_id="v_h264", video_meta=meta_path)
    form = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec)
    ri = json.loads(form["video_detection_risk_info"])
    imp = json.loads(form["import_video_info"])

    # Android Hardware MediaCodec names preserved across all SoC families (no FFmpeg "h264"/"aac" leak!)
    assert form["video_codec"] in {"c2.qti.avc.encoder", "c2.mtk.avc.encoder", "c2.exynos.h264.encoder"}
    assert form["audio_codec"] == "c2.android.aac.encoder"
    assert form["h264_high_profile"] == "1"
    assert form["encode_hdr_type"] == "0"
    assert form["has_original_audio"] == "1"
    assert form["origin_volume"] == "50"
    # Exact cross-field bitrate & codec coherence
    assert ri["is_h264_codec"] == "1"
    assert ri["is_aac_audio"] == "1"
    assert ri["is_hdr"] == "0"
    assert ri["video_bitrate"] == form["video_bitrate"] == str(meta_path["bitrate"])
    assert ri["audio_bitrate"] == str(meta_path["audio_bitrate"])
    assert imp[0]["b"] == max(1, meta_path["bitrate"] // 1000)
    assert ri["max_frame_width"] == form["video_width"] == "360"
    assert ri["max_frame_height"] == form["video_height"] == "640"


def test_real_hevc_hdr10_mp4_pure_python_and_cross_field_coherence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mp4 = _make_mp4(
        tmp_path / "hevc_hdr10.mp4",
        [
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=880:sample_rate=48000:duration=1.5",
            "-c:v",
            "libx265",
            "-pix_fmt",
            "yuv420p10le",
            "-color_primaries",
            "bt2020",
            "-color_trc",
            "smpte2084",
            "-colorspace",
            "bt2020nc",
            "-x265-params",
            "colorprim=bt2020:transfer=smpte2084:colormatrix=bt2020nc:log-level=error",
            "-tag:v",
            "hvc1",
            "-c:a",
            "aac",
            "-b:a",
            "128k",
        ],
    )
    monkeypatch.setattr(feature_suites, "resolve_ffprobe_binary", lambda: None)
    meta = feature_suites.probe_video_metadata(str(mp4))
    assert meta["video_codec"] == "hevc"
    assert meta["audio_codec"] == "aac"
    assert meta.get("is_hdr") == 1

    sdk = TikTokSDK(fallback_python=True)
    orch = TikTokVideoUploadOrchestrator(sdk)
    spec = orch.build_extended_publish_spec(
        VideoUploadTask(video_path=str(mp4), caption="hdr10 #4k"),
        video_id="v_hevc_hdr",
        video_meta=meta,
    )
    form = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec)
    ri = json.loads(form["video_detection_risk_info"])

    assert form["video_codec"] in {"c2.qti.hevc.encoder", "c2.mtk.hevc.encoder", "c2.exynos.hevc.encoder"}
    assert form["h264_high_profile"] == "0"
    assert form["encode_hdr_type"] == "1"
    assert ri["is_h264_codec"] == "0"
    assert ri["is_hdr"] == "1"
    assert ri["is_aac_audio"] == "1"
    assert ri["video_bitrate"] == form["video_bitrate"]

    # Negative guard: 10-bit HEVC with explicit SDR BT.709 colr atom must NOT be misclassified as HDR
    sdr10_mp4 = _make_mp4(
        tmp_path / "hevc_sdr10.mp4",
        [
            "-an",
            "-c:v",
            "libx265",
            "-pix_fmt",
            "yuv420p10le",
            "-color_primaries",
            "bt709",
            "-color_trc",
            "bt709",
            "-colorspace",
            "bt709",
            "-movflags",
            "+write_colr+faststart",
            "-x265-params",
            "log-level=error",
            "-tag:v",
            "hvc1",
        ],
    )
    meta_sdr10 = feature_suites.probe_video_metadata(str(sdr10_mp4))
    assert meta_sdr10["video_codec"] == "hevc"
    assert not meta_sdr10.get("is_hdr")


def test_real_silent_mp4_and_non_aac_mp3_mp4_coherence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    silent_mp4 = _make_mp4(
        tmp_path / "silent.mp4",
        ["-an", "-c:v", "libx264", "-pix_fmt", "yuv420p"],
    )
    monkeypatch.setattr(feature_suites, "resolve_ffprobe_binary", lambda: None)
    meta_silent = feature_suites.probe_video_metadata(str(silent_mp4))
    assert meta_silent["video_codec"] == "h264"
    assert meta_silent["audio_codec"] == "none"
    assert "audio_bitrate" not in meta_silent

    sdk = TikTokSDK(fallback_python=True)
    orch = TikTokVideoUploadOrchestrator(sdk)
    spec_s = orch.build_extended_publish_spec(
        VideoUploadTask(video_path=str(silent_mp4), caption="silent"),
        video_id="v_silent",
        video_meta=meta_silent,
    )
    form_s = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec_s)
    ri_s = json.loads(form_s["video_detection_risk_info"])
    assert form_s["has_original_audio"] == "0"
    assert form_s["origin_volume"] == "0"
    assert form_s["original"] == "0"
    assert form_s["audio_codec"] == ""
    assert ri_s["audio_bitrate"] == "0"
    assert ri_s["is_aac_audio"] == "0"
    assert ri_s["audio_duration"] == "0.000000"
    assert ri_s["audio_edit_list_count"] == "0"

    mp3_mp4 = _make_mp4(
        tmp_path / "mp3_audio.mp4",
        [
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:sample_rate=44100:duration=1.5",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "libmp3lame",
            "-b:a",
            "128k",
        ],
    )
    meta_mp3 = feature_suites.probe_video_metadata(str(mp3_mp4))
    assert meta_mp3["audio_codec"] == "mp3"
    spec_m = orch.build_extended_publish_spec(
        VideoUploadTask(video_path=str(mp3_mp4), caption="mp3"),
        video_id="v_mp3",
        video_meta=meta_mp3,
    )
    form_m = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec_m)
    ri_m = json.loads(form_m["video_detection_risk_info"])
    assert form_m["audio_codec"] == "c2.android.mp3.encoder"
    assert form_m["has_original_audio"] == "1"
    assert ri_m["is_aac_audio"] == "0"
    assert int(ri_m["audio_bitrate"]) > 10_000


def test_ffprobe_enrichment_preserves_mp4_fps_and_avoids_double_audio_subtraction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mp4 = tmp_path / "sample.mp4"
    mp4.write_bytes(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom")

    monkeypatch.setattr(
        feature_suites,
        "parse_mp4_box_metadata",
        lambda _: {"width": 1080, "height": 1920, "duration_ms": 10000, "fps": 60, "bitrate": 3000000},
    )
    monkeypatch.setattr(feature_suites, "resolve_ffprobe_binary", lambda: "ffprobe")

    # Case A: ffprobe returns empty streams on synthetic test MP4 -> must NOT wipe fps=60!
    class _EmptyProc:
        returncode = 0
        stdout = json.dumps({"streams": [], "format": {}})

    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: _EmptyProc())
    meta_empty = feature_suites.probe_video_metadata(str(mp4))
    assert meta_empty["fps"] == 60
    assert meta_empty["bitrate"] == 3000000

    # Case B: ffprobe reports only container format.bit_rate=4228000 and audio bit_rate=128000
    class _FmtOnlyProc:
        returncode = 0
        stdout = json.dumps(
            {
                "streams": [
                    {
                        "codec_type": "video",
                        "codec_name": "hevc",
                        "width": 1920,
                        "height": 1080,
                        "color_transfer": "arib-std-b67",
                        "color_primaries": "bt2020",
                    },
                    {"codec_type": "audio", "codec_name": "aac", "bit_rate": "128000", "duration": "10.021"},
                ],
                "format": {"duration": "10.000", "bit_rate": "4228000"},
            }
        )

    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: _FmtOnlyProc())
    meta = feature_suites.probe_video_metadata(str(mp4))
    assert meta["fps"] == 60
    assert meta["bitrate"] == 4_100_000
    assert meta["bitrate_is_stream"] == 1
    assert meta["audio_bitrate"] == 128_000
    assert meta["audio_duration_ms"] == 10_021
    assert meta["is_hdr"] == 1

    sdk = TikTokSDK(fallback_python=True)
    orch = TikTokVideoUploadOrchestrator(sdk)
    spec = orch.build_extended_publish_spec(
        VideoUploadTask(video_path=str(mp4), caption="fmt fallback"),
        video_id="v_fmt",
        video_meta=meta,
    )
    form = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec)
    ri = json.loads(form["video_detection_risk_info"])
    # Audio bitrate is NOT subtracted a second time!
    assert form["video_bitrate"] == "4100000"
    assert ri["video_bitrate"] == "4100000"
    assert ri["audio_bitrate"] == "128000"
    assert ri["audio_duration"] == "10.021000"
    assert ri["video_duration"] == "10.000000"


def test_resolve_ffprobe_binary_discovers_sibling_of_ffmpeg_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_ffmpeg = tmp_path / "ffmpeg.exe"
    fake_ffprobe = tmp_path / "ffprobe.exe"
    fake_ffmpeg.write_bytes(b"MZ")
    fake_ffprobe.write_bytes(b"MZ")
    monkeypatch.setenv("FFMPEG_PATH", str(fake_ffmpeg))
    monkeypatch.delenv("FFPROBE_PATH", raising=False)
    monkeypatch.delenv("FFPROBE_BIN", raising=False)
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    assert feature_suites.resolve_ffprobe_binary() == str(fake_ffprobe)


def test_end_to_end_prepare_upload_execution_plan_wire_body_and_soc_codec_matrix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace
    import urllib.parse
    from src.transport_pipeline import VideoPublishHardwareCodecEnricher

    # 1. Verify all 3 Android SoC families for both H.264 and HEVC
    for hw_str, brand, exp_avc, exp_hevc in (
        ("qcom", "POCO", "c2.qti.avc.encoder", "c2.qti.hevc.encoder"),
        ("mt6895", "Xiaomi", "c2.mtk.avc.encoder", "c2.mtk.hevc.encoder"),
        ("tensor", "google", "c2.exynos.h264.encoder", "c2.exynos.hevc.encoder"),
    ):
        prof = SimpleNamespace(hardware=hw_str, device_brand=brand)
        assert VideoPublishHardwareCodecEnricher.select_hardware_video_codec(prof, is_hevc=False) == exp_avc
        assert VideoPublishHardwareCodecEnricher.select_hardware_video_codec(prof, is_hevc=True) == exp_hevc

    # 2. 10-bit SDR HEVC WITHOUT colr box (pure VUI check) must NOT trigger false HDR
    sdr10_no_colr = _make_mp4(
        tmp_path / "hevc_sdr10_nocolr.mp4",
        [
            "-an",
            "-c:v",
            "libx265",
            "-pix_fmt",
            "yuv420p10le",
            "-x265-params",
            "colorprim=bt709:transfer=bt709:colormatrix=bt709:log-level=error",
            "-tag:v",
            "hvc1",
        ],
    )
    monkeypatch.setattr(feature_suites, "resolve_ffprobe_binary", lambda: None)
    meta_nocolr = feature_suites.probe_video_metadata(str(sdr10_no_colr))
    assert meta_nocolr["video_codec"] == "hevc"
    assert not meta_nocolr.get("is_hdr")

    # 3. End-to-end prepare_upload_execution_plan wire body check (with real ffprobe enabled!)
    monkeypatch.undo()
    hdr_mp4 = _make_mp4(
        tmp_path / "e2e_hevc_hdr.mp4",
        [
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=660:sample_rate=48000:duration=1.5",
            "-c:v",
            "libx265",
            "-pix_fmt",
            "yuv420p10le",
            "-color_primaries",
            "bt2020",
            "-color_trc",
            "arib-std-b67",
            "-colorspace",
            "bt2020nc",
            "-x265-params",
            "colorprim=bt2020:transfer=arib-std-b67:colormatrix=bt2020nc:log-level=error",
            "-tag:v",
            "hvc1",
            "-c:a",
            "aac",
            "-b:a",
            "96k",
        ],
    )
    sdk = TikTokSDK(fallback_python=True)
    orch = TikTokVideoUploadOrchestrator(sdk)
    plan = orch.prepare_upload_execution_plan(
        VideoUploadTask(video_path=str(hdr_mp4), caption="e2e hlg #hdr"),
        auth_response={
            "video_config": {
                "authorization2": {
                    "access_key_id": "ak",
                    "secret_access_key": "sk",
                    "session_token": "st",
                    "space_name": "musical.ly",
                },
                "appKey": "ak",
            }
        },
        ts=1_798_600_000,
    )
    req = plan["phase5_create_aweme_request"]
    raw_body = req["body"].decode("utf-8") if isinstance(req["body"], (bytes, bytearray)) else str(req["body"])
    parsed_form = {k: v[0] for k, v in urllib.parse.parse_qs(raw_body, keep_blank_values=True).items()}
    ri = json.loads(parsed_form["video_detection_risk_info"])
    assert ri["is_h264_codec"] == "0"
    assert ri["is_hdr"] == "1"
    assert ri["is_aac_audio"] == "1"
    assert int(ri["video_bitrate"]) > 10_000
    assert int(ri["audio_bitrate"]) > 10_000
    assert parsed_form["video_bitrate"] == ri["video_bitrate"]
    assert parsed_form["h264_high_profile"] == "0"
    assert parsed_form["encode_hdr_type"] == "1"
    assert parsed_form["video_codec"].endswith(".hevc.encoder")
    assert parsed_form["audio_codec"] == "c2.android.aac.encoder"

