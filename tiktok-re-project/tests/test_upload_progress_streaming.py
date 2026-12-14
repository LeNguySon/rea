from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import sys
from types import SimpleNamespace
from unittest.mock import patch

import src.sdk as sdk_mod
from src.feature_suites import VideoUploadProgress


def test_worker_tee_stderr_streams_live_survives_oserror_and_reconfigures() -> None:
    tee_cls = sdk_mod._WorkerTeeStderr
    capture = io.StringIO()

    class _FlakyPrimary(io.StringIO):
        def __init__(self) -> None:
            super().__init__()
            self.fail = False
            self.flushed = 0

        def write(self, s: str) -> int:
            if self.fail:
                raise OSError(22, "Invalid argument")
            return super().write(s)

        def flush(self) -> None:
            self.flushed += 1
            if self.fail:
                raise OSError(22, "Invalid argument")

    primary = _FlakyPrimary()
    tee = tee_cls(primary, capture)
    tee.reconfigure(encoding="utf-8", errors="replace")
    assert tee.isatty() is False

    tee.write("[25%] apply_vod_upload_inner: Khởi tạo\n")
    assert "[25%] apply_vod_upload_inner: Khởi tạo\n" in primary.getvalue()
    assert primary.flushed >= 1

    primary.fail = True
    tee.write("[50%] transfer_tos_slices: Uploading\n")
    tee.flush()
    assert "[50%] transfer_tos_slices: Uploading\n" in capture.getvalue()


def test_make_upload_progress_reporter_dedups_clamps_and_survives_oserror() -> None:
    out = io.StringIO()
    reporter = sdk_mod._make_upload_progress_reporter(stream=out)

    reporter(VideoUploadProgress(0, "sanitize_and_probe", 5.0, 0, 100, "", "probe"))
    reporter(VideoUploadProgress(3, "transfer_tos_slices", 45.2, 45, 100, "", "slice 1"))
    reporter(VideoUploadProgress(3, "transfer_tos_slices", 45.4, 46, 100, "", "slice 2"))
    reporter(VideoUploadProgress(3, "transfer_tos_slices", 100.0, 100, 100, "", "all slices"))
    reporter(VideoUploadProgress(5, "publish_to_feed", 100.0, 100, 100, "123", "published"))

    lines = [line for line in out.getvalue().splitlines() if line.strip()]
    assert lines == [
        "[5%] sanitize_and_probe: probe",
        "[45%] transfer_tos_slices: slice 1",
        "[99%] transfer_tos_slices: all slices",
        "[100%] publish_to_feed: published",
    ]

    class _BrokenStream:
        def write(self, _s: str) -> int:
            raise OSError(22, "Invalid argument")

        def flush(self) -> None:
            raise OSError(22, "Invalid argument")

    broken_reporter = sdk_mod._make_upload_progress_reporter(stream=_BrokenStream())
    broken_reporter(VideoUploadProgress(0, "sanitize_and_probe", 5.0, 0, 100, "", "ok"))


def test_worker_daemon_streams_progress_to_real_stderr_before_stdout_response() -> None:
    req = json.dumps({"args": ["fake-cmd"]}) + "\n"
    stdin_buf = io.StringIO(req)
    stdout_lines: list[str] = []
    events: list[str] = []

    class _RecordingStdout(io.StringIO):
        def write(self, s: str) -> int:
            if s.strip() and not s.strip().startswith('{"ready"'):
                events.append("stdout")
                stdout_lines.append(s)
            return super().write(s)

    class _RecordingStderr(io.StringIO):
        def write(self, s: str) -> int:
            if "[42%]" in s:
                events.append("stderr")
            return super().write(s)

    fake_stdout = _RecordingStdout()
    fake_stderr = _RecordingStderr()

    def _fake_dispatch(_parsed: object) -> int:
        print("[42%] transfer_tos_slices: uploading chunk", file=sys.stderr, flush=True)
        print(json.dumps({"success": True}))
        return 0

    class _FakeParser:
        def parse_args(self, _args: list[str]) -> object:
            return SimpleNamespace(cmd="fake-cmd")

    with (
        patch.object(sys, "stdin", stdin_buf),
        patch.object(sys, "stdout", fake_stdout),
        patch.object(sys, "stderr", fake_stderr),
        patch.object(sdk_mod, "_dispatch_cli_args", side_effect=_fake_dispatch),
    ):
        rc = sdk_mod._run_worker_daemon(_FakeParser())  # type: ignore[arg-type]

    assert rc == 0
    assert events == ["stderr", "stdout"]
    assert "[42%] transfer_tos_slices: uploading chunk" in fake_stderr.getvalue()
    resp = json.loads(stdout_lines[-1])
    assert resp["exit_code"] == 0
    assert "[42%] transfer_tos_slices: uploading chunk" in resp["stderr"]


def test_upload_video_cli_passes_progress_callback_and_streams_cookie_step() -> None:
    captured: dict[str, object] = {}

    class _FakeUploadSdk:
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

        def upload_video(self, **kwargs: object) -> object:
            captured.update(kwargs)
            cb = kwargs.get("progress_callback")
            assert callable(cb)
            cb(VideoUploadProgress(3, "transfer_tos_slices", 55.0, 55, 100, "", "uploading"))
            return SimpleNamespace(to_dict=lambda: {"success": True}, success=True)

    parser = sdk_mod._build_cli_parser()
    args = parser.parse_args(
        [
            "--db",
            "test.db",
            "--region",
            "US",
            "upload-video",
            "--video",
            "clip.mp4",
            "--caption",
            "hello",
        ]
    )
    err_buf = io.StringIO()
    out_buf = io.StringIO()
    with (
        patch.object(sdk_mod.TikTokSDK, "from_store", return_value=_FakeUploadSdk()),
        redirect_stdout(out_buf),
        redirect_stderr(err_buf),
    ):
        rc = sdk_mod._dispatch_cli_args(args)

    assert rc == 0
    assert callable(captured.get("progress_callback"))
    assert "[55%] transfer_tos_slices: uploading" in err_buf.getvalue()


def test_resolve_tos_slice_workers_respects_env_bounds_and_slice_count() -> None:
    import src.feature_suites as fs_mod

    resolver = fs_mod._resolve_tos_slice_workers
    assert resolver(5, None) == 3
    assert resolver(5, "") == 3
    assert resolver(5, "bad") == 3
    assert resolver(5, "0") == 3
    assert resolver(5, "1") == 1
    assert resolver(5, "2") == 2
    assert resolver(5, "3") == 3
    assert resolver(5, "99") == 3
    assert resolver(2, "3") == 2
    assert resolver(1, "3") == 1
    with patch.dict("os.environ", {"TUP_TOS_SLICE_WORKERS": "2"}):
        assert resolver(5) == 2


def _run_orchestrator_tos_slices(
    tmp_path,
    *,
    slice_count: int,
    tos_workers_env: str,
) -> dict[str, object]:
    import concurrent.futures
    import threading
    import src.feature_suites as fs_mod

    state_lock = threading.Lock()
    transfer_calls = 0
    clone_calls = 0
    pool_sizes: list[int | None] = []
    real_executor = concurrent.futures.ThreadPoolExecutor

    class _FakeWorkerTransport:
        def execute_prepared(self, prepared: dict[str, object], timeout: float = 0.0):
            nonlocal transfer_calls
            url = str(prepared.get("url") or "")
            if "phase=transfer" in url:
                with state_lock:
                    transfer_calls += 1
                return SimpleNamespace(status_code=200, json_data={"code": 2000}, text="")
            if "upload" in url and ("?uploads" in url or "uploadID=" in url or "phase=finish" in url):
                return SimpleNamespace(status_code=200, json_data={"code": 2000, "payload": {"uploadID": "up_1"}}, text="")
            return SimpleNamespace(status_code=200, json_data={"Result": {"Results": [{"Vid": "vid_1", "VideoMeta": {}}]}}, text="")

    class _FakeTransport(_FakeWorkerTransport):
        supports_worker_clone = True

        def clone_for_worker(self, **_kwargs):
            nonlocal clone_calls
            with state_lock:
                clone_calls += 1
            return _FakeWorkerTransport()

    class _MockSdk:
        device_id = "7123"
        effective_api_host = "https://api16-normal-c-useast1a.tiktokv.com"
        profile = SimpleNamespace(region="US", access="wifi", sim_region="US")
        advanced_video_manager = SimpleNamespace(parse_caption_text_extra=lambda _t: [])
        video_uploader = SimpleNamespace(
            parse_authkey_response=lambda _j: SimpleNamespace(
                space_name="tiktok",
                region="us-east",
                upload_hosts=["tos-va.tiktokcdn.com"],
            ),
            build_vod_top_v1_request=lambda **_kw: {"url": "https://tos-va.tiktokcdn.com/top/v1", "headers": {}},
            parse_apply_upload_inner_response=lambda _j: {
                "vid": "vid_1",
                "upload_host": "tos-va.tiktokcdn.com",
                "session_key": "sk_1",
                "store_uri": "tos-uri-1",
                "auth": "auth_1",
                "upload_id": "up_1",
            },
            build_tos_init_request=lambda **_kw: {"url": "https://tos-va.tiktokcdn.com/upload/v1/tos-uri-1?uploads", "headers": {}, "body": b""},
            build_tos_slice_transfer_request=lambda **_kw: None,
            build_tos_finish_request=lambda **_kw: {"url": "https://tos-va.tiktokcdn.com/upload/v1/tos-uri-1?uploadID=up_1", "headers": {}, "body": b""},
            slice_video_bytes=lambda payload, slice_size=65536: [
                SimpleNamespace(
                    part_number=idx + 1,
                    offset=idx * slice_size,
                    data=payload[idx * slice_size : (idx + 1) * slice_size],
                    crc32_hex=f"{idx + 1:08x}",
                )
                for idx in range(max(1, len(payload) // slice_size))
            ],
            parse_commit_upload_inner_response=lambda _j, **_kw: {"video_id": "vid_1", "video_cover_uri": "", "video_meta": {}},
            build_create_aweme_form_payload=lambda _spec: {},
        )
        client = SimpleNamespace(
            aid=1233,
            transport=_FakeTransport(),
            export_cookies=lambda: {"sessionid": "sid"},
        )

        def call_catalog(self, name: str, **_kw):
            if name in ("upload_authkey", "studio_web_video_upload_auth"):
                return SimpleNamespace(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com",
                    json_data={
                        "video_config": {"space_name": "tiktok", "uploadDomain": "tos-va.tiktokcdn.com"},
                        "access_key_id": "ak",
                    },
                )
            return SimpleNamespace(status_code=200, json_data={"status_code": 0, "aweme": {"aweme_id": "7123456789012345678"}}, text="")

    orch = fs_mod.TikTokVideoUploadOrchestrator(_MockSdk())
    video_file = tmp_path / f"tiny_{slice_count}_{tos_workers_env}.mp4"
    payload = b"0" * (65536 * slice_count)
    video_file.write_bytes(payload)
    task = fs_mod.VideoUploadTask(
        video_path=str(video_file),
        caption="test",
        sanitize_container=False,
        upload_poster=False,
        emit_applog_precondition=False,
        slice_size=65536,
    )

    def _recording_executor(*args, **kwargs):
        pool_sizes.append(kwargs.get("max_workers"))
        return real_executor(*args, **kwargs)

    with (
        patch.dict("os.environ", {"TUP_TOS_SLICE_WORKERS": tos_workers_env}),
        patch.object(orch, "_load_task_video_bytes_and_meta", return_value=(payload, {"width": 720, "height": 1280, "duration_ms": 1000}, None)),
        patch.object(concurrent.futures, "ThreadPoolExecutor", side_effect=_recording_executor),
    ):
        result = orch.execute_upload(task, dry_run=False)

    return {
        "result": result,
        "transfer_calls": transfer_calls,
        "clone_calls": clone_calls,
        "pool_sizes": pool_sizes,
    }


def test_orchestrator_skips_thread_pool_when_tos_slice_workers_is_one(tmp_path) -> None:
    stats = _run_orchestrator_tos_slices(tmp_path, slice_count=3, tos_workers_env="1")
    assert stats["result"].success is True
    assert stats["transfer_calls"] == 3
    assert stats["clone_calls"] == 0
    assert stats["pool_sizes"] == [1]


def test_orchestrator_uses_configured_max_workers_two_for_parallel_tos_slices(tmp_path) -> None:
    stats = _run_orchestrator_tos_slices(tmp_path, slice_count=4, tos_workers_env="2")
    assert stats["result"].success is True
    assert stats["transfer_calls"] == 4
    assert stats["clone_calls"] >= 1
    assert stats["pool_sizes"] == [1, 2]
