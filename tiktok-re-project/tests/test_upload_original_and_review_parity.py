from __future__ import annotations

import hashlib
import inspect
import json
import struct
from contextlib import redirect_stdout
import io
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.api_catalog import (
    AppLogPreconditionBuilder,
    ExtendedPublishVideoSpec,
    TikTokVideoUploadEngine,
    VideoPrivacy,
)
from src.feature_suites import (
    TikTokVideoUploadOrchestrator,
    VideoUploadTask,
    parse_mp4_box_metadata,
)
from src.sdk import TikTokSDK, _build_cli_parser, _dispatch_cli_args


def _mp4_box(box_type: bytes, payload: bytes) -> bytes:
    return struct.pack(">I4s", 8 + len(payload), box_type) + payload


def _build_synthetic_mp4(
    *,
    width: int = 1080,
    height: int = 1920,
    duration_sec: float = 10.0,
    fps: int = 60,
    extra_mdat_bytes: int = 2048,
) -> bytes:
    timescale = 1000
    dur_units = int(round(duration_sec * timescale))
    mvhd_payload = (
        struct.pack(">B3sIII", 0, b"\x00\x00\x00", 0, 0, timescale)
        + struct.pack(">I", dur_units)
        + b"\x00" * 80
    )
    tkhd_payload = bytearray(84)
    tkhd_payload[0] = 0
    struct.pack_into(">iiiii", tkhd_payload, 40, 0x10000, 0, 0, 0, 0x10000)
    struct.pack_into(">II", tkhd_payload, 76, width << 16, height << 16)

    md_timescale = fps * 1000
    total_samples = int(round(duration_sec * fps))
    sample_delta = 1000
    mdhd_payload = struct.pack(
        ">B3sIIIIHH",
        0,
        b"\x00\x00\x00",
        0,
        0,
        md_timescale,
        total_samples * sample_delta,
        0,
        0,
    )
    hdlr_payload = struct.pack(">B3sI4s", 0, b"\x00\x00\x00", 0, b"vide") + b"\x00" * 12
    stts_payload = struct.pack(">B3sIII", 0, b"\x00\x00\x00", 1, total_samples, sample_delta)
    stbl = _mp4_box(b"stts", stts_payload)
    minf = _mp4_box(b"stbl", stbl)
    mdia = _mp4_box(b"mdhd", mdhd_payload) + _mp4_box(b"hdlr", hdlr_payload) + _mp4_box(b"minf", minf)
    trak = _mp4_box(b"tkhd", bytes(tkhd_payload)) + _mp4_box(b"mdia", mdia)
    moov = _mp4_box(b"moov", _mp4_box(b"mvhd", mvhd_payload) + _mp4_box(b"trak", trak))
    ftyp = _mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2mp41")
    mdat = _mp4_box(b"mdat", b"RAW_ORIG_MARKER_" + b"\xab" * max(0, extra_mdat_bytes - 16))
    return ftyp + moov + mdat


def test_defaults_disable_ffmpeg_mutation_and_enable_post_commit_dwell() -> None:
    task = VideoUploadTask()
    assert task.sanitize_container is False
    assert task.reencode_audio is False
    assert task.unique_dna is False
    assert task.post_commit_dwell_range == (2.5, 5.0)

    sig = inspect.signature(TikTokSDK.upload_video)
    assert sig.parameters["sanitize_container"].default is False
    assert sig.parameters["reencode_audio"].default is False
    assert sig.parameters["unique_dna"].default is False


def test_c2pa_info_defaults_to_real_video_counts_and_upload_duration() -> None:
    spec = ExtendedPublishVideoSpec(
        video_id="v24044g40000test",
        caption="orig",
        privacy=VideoPrivacy.PRIVATE,
        video_width=1080,
        video_height=1920,
        video_bitrate=1_234_000,
        video_fps=60,
        video_duration_ms=10_000,
        upload_dur_sec=2.347,
    )
    form = TikTokVideoUploadEngine.build_create_aweme_form_payload(spec)
    c2pa = json.loads(form["c2pa_info"])
    assert c2pa["total_vid"] == 1
    assert c2pa["total_src"] == 1
    assert c2pa["upload_dur"] == 2.35


def test_parse_mp4_box_metadata_extracts_fps_and_bitrate_pure_python(tmp_path: Path) -> None:
    clip = tmp_path / "orig_60fps.mp4"
    raw = _build_synthetic_mp4(width=1080, height=1920, duration_sec=8.0, fps=60, extra_mdat_bytes=8000)
    clip.write_bytes(raw)
    meta = parse_mp4_box_metadata(clip)
    assert meta is not None
    assert meta["width"] == 1080
    assert meta["height"] == 1920
    assert meta["duration_ms"] == 8000
    assert meta["fps"] == 60
    expected_bitrate = int((len(raw) * 8) / 8.0)
    assert abs(meta["bitrate"] - expected_bitrate) <= 8


def test_build_video_publish_chain_scales_to_actual_upload_elapsed_ms() -> None:
    engine = AppLogPreconditionBuilder(session_id="sess_1")
    events = engine.build_video_publish_chain(
        video_id="v24044",
        creation_id="cid-scale",
        duration_ms=8000,
        upload_elapsed_ms=25_000,
    )
    ts = [int(ev["local_time_ms"]) for ev in events]
    assert len(ts) == 4
    assert ts[0] < ts[1] < ts[2] < ts[3]
    assert (ts[3] - ts[0]) >= 25_000


def test_execute_upload_sends_exact_original_bytes_with_dwell_applog_and_no_web_precheck(tmp_path: Path) -> None:
    raw = _build_synthetic_mp4(width=1080, height=1920, duration_sec=10.0, fps=60, extra_mdat_bytes=4096)
    expected_sha256 = hashlib.sha256(raw).hexdigest()
    clip = tmp_path / "original.mp4"
    clip.write_bytes(raw)

    sdk = TikTokSDK(fallback_python=True)
    sdk._store_country = "US"
    orch = TikTokVideoUploadOrchestrator(sdk)

    captured_tos_bytes: list[bytes] = []
    captured_catalog_calls: list[tuple[str, dict[str, object]]] = []
    captured_client_urls: list[str] = []
    captured_applog_args: list[tuple[int, dict[str, object]]] = []
    call_order: list[str] = []

    def fake_call_catalog(name: str, **kwargs):
        captured_catalog_calls.append((name, dict(kwargs)))
        if name == "upload_authkey":
            return SimpleNamespace(
                status_code=200,
                url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/upload/authkey/",
                json_data={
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
            )
        if name == "create_aweme":
            call_order.append("create_aweme")
            return SimpleNamespace(
                status_code=200,
                json_data={"status_code": 0, "aweme": {"aweme_id": "7799887766554433221"}},
            )
        raise AssertionError(f"Unexpected catalog call: {name}")

    def fake_dispatch_raw(*, method: str, url: str, headers: dict[str, str], body: bytes = b"", **_kwargs):
        del method, headers
        if "Action=ApplyUploadInner" in url:
            call_order.append("apply_vod")
            return SimpleNamespace(
                status_code=200,
                json_data={
                    "Result": {
                        "InnerUploadAddress": {
                            "UploadNodes": [
                                {
                                    "Vid": "v24044g40000orig",
                                    "SessionKey": "sk_orig",
                                    "UploadHost": "tos-va.tiktokcdn.com",
                                    "StoreInfos": [{"StoreUri": "tos-maliva-v-0068/orig1", "Auth": "auth_1"}],
                                }
                            ]
                        }
                    }
                },
            )
        if "/upload/v1/" in url:
            call_order.append("tos_upload")
            captured_tos_bytes.append(body)
            return SimpleNamespace(status_code=200, json_data={"code": 2000})
        if "Action=CommitUploadInner" in url:
            call_order.append("commit_vod")
            return SimpleNamespace(
                status_code=200,
                json_data={"Result": {"Results": [{"Vid": "v24044g40000orig", "VideoMeta": {}}]}},
            )
        raise AssertionError(f"Unexpected raw URL: {url}")

    dwell_calls: list[tuple[float, float]] = []

    def fake_sleep_post_commit(dwell_range: tuple[float, float]) -> None:
        call_order.append("post_commit_dwell")
        dwell_calls.append(dwell_range)

    orig_chain = sdk.applog_precondition.build_video_publish_chain

    def spy_chain(**kwargs):
        evs = orig_chain(**kwargs)
        captured_applog_args.append((len(evs), dict(kwargs)))
        return evs

    sdk.call_catalog = fake_call_catalog  # type: ignore[method-assign]
    sdk.send_app_log = lambda *_a, **_kw: True  # type: ignore[method-assign]
    sdk.client.execute = lambda req: captured_client_urls.append(str(getattr(req, "url", ""))) or SimpleNamespace(status_code=200, json_data={})  # type: ignore[method-assign]
    sdk.applog_precondition.build_video_publish_chain = spy_chain  # type: ignore[method-assign]
    orch._dispatch_raw_request = fake_dispatch_raw  # type: ignore[method-assign]
    orch._dispatch_tos_with_retry = fake_dispatch_raw  # type: ignore[method-assign]
    orch._sleep_post_commit = fake_sleep_post_commit  # type: ignore[method-assign]

    with patch("src.feature_suites.sanitize_video_for_upload", side_effect=AssertionError("must not call FFmpeg sanitize")):
        res = orch.execute_upload(
            VideoUploadTask(
                video_path=str(clip),
                caption="raw clip #fyp",
                privacy=VideoPrivacy.PRIVATE,
                upload_poster=False,
                run_content_precheck=True,
                post_commit_dwell_range=(2.5, 5.0),
            ),
            dry_run=False,
        )

    assert res.success is True
    assert hashlib.sha256(b"".join(captured_tos_bytes)).hexdigest() == expected_sha256
    assert call_order.index("commit_vod") < call_order.index("post_commit_dwell") < call_order.index("create_aweme")
    assert dwell_calls == [(2.5, 5.0)]
    assert not any("/tiktok/v1/creator/content/check/create" in u for u in captured_client_urls)
    assert captured_applog_args and "upload_elapsed_ms" in captured_applog_args[0][1]

    create_payload = next(kw["payload"] for name, kw in captured_catalog_calls if name == "create_aweme")
    c2pa = json.loads(create_payload["c2pa_info"])
    assert c2pa["total_vid"] == 1
    assert c2pa["total_src"] == 1
    assert c2pa["upload_dur"] > 0.0
    assert int(create_payload["video_fps"]) == 60
    assert int(create_payload["video_width"]) == 1080
    assert int(create_payload["video_height"]) == 1920
    assert int(create_payload["video_bitrate"]) > 0


def test_cli_upload_video_warms_session_with_applog_and_forces_original_video(tmp_path: Path) -> None:
    clip = tmp_path / "cli_orig.mp4"
    clip.write_bytes(_build_synthetic_mp4(extra_mdat_bytes=512))

    trust_calls: list[dict[str, object]] = []
    upload_kwargs: dict[str, object] = {}

    class _FakeSdk:
        device_id = "7123"
        install_id = "7456"

        def __init__(self) -> None:
            self.client = SimpleNamespace(
                timeout=15.0,
                transport=SimpleNamespace(timeout=15.0),
                export_cookies=lambda: {"sessionid": "sid"},
            )

        def collected_keys_snapshot(self) -> dict[str, str]:
            return {}

        def ensure_session_trust_ready(self, *, dwell_sec: float = 0.0, send_applog: bool = True) -> bool:
            trust_calls.append({"dwell_sec": dwell_sec, "send_applog": send_applog})
            return False

        def upload_video(self, **kwargs: object) -> object:
            upload_kwargs.update(kwargs)
            return SimpleNamespace(to_dict=lambda: {"success": True}, success=True)

    parser = _build_cli_parser()
    args = parser.parse_args(
        [
            "--db",
            str(tmp_path / "test.db"),
            "--region",
            "US",
            "upload-video",
            "--video",
            str(clip),
            "--caption",
            "hello",
            "--live",
        ]
    )
    out_buf = io.StringIO()
    with patch.object(TikTokSDK, "from_store", return_value=_FakeSdk()), redirect_stdout(out_buf):
        rc = _dispatch_cli_args(args)

    assert rc == 0
    assert len(trust_calls) == 1
    assert trust_calls[0]["send_applog"] is True
    assert float(trust_calls[0]["dwell_sec"]) > 0.0
    assert upload_kwargs["sanitize_container"] is False
    assert upload_kwargs["reencode_audio"] is False
    assert upload_kwargs["unique_dna"] is False
