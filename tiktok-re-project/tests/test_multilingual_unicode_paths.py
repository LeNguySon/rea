from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from src.api_catalog import TikTokVideoUploadEngine
from src.feature_suites import MIN_MP4_HEADER_BYTES, TikTokAdvancedVideoManager

REPO_ROOT = Path(__file__).resolve().parents[1]

MULTILINGUAL_DIR_NAME = "Mi Mê Xe_東京_Видео_فيديو_วิดีโอ_हिन्दी_한국어_וידאו_Βίντεο_🎬"
MULTILINGUAL_FILE_NAME = (
    "1m65 ngón chân chạm đất - Đại gia đổ xăng 50k 𠀋 東京 Видео فيديو วิดีโอ हिन्दी #shortvideo-(1080p30).mp4"
)
MULTILINGUAL_CAPTION = (
    "1m65 ngón chân chạm đất - Đại gia đổ xăng 50k 🎬 𠀋 "
    "#shortvideo #วิดีโอ #हिन्दी #Đa\u0323i #東京 #Видео #العربية #한국어"
)


class MultilingualUnicodePathsTests(unittest.TestCase):
    def _clean_non_utf8_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.pop("PYTHONUTF8", None)
        env.pop("PYTHONIOENCODING", None)
        return env

    def test_worker_daemon_preserves_all_world_language_paths_and_captions_without_pythonutf8(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tup_i18n_") as tmp:
            base = Path(tmp) / MULTILINGUAL_DIR_NAME
            base.mkdir(parents=True, exist_ok=True)
            video_file = base / MULTILINGUAL_FILE_NAME
            real_mp4_bytes = MIN_MP4_HEADER_BYTES + (b"\x00" * 4096)
            video_file.write_bytes(real_mp4_bytes)
            db_path = base / "devices_Đại_東京_🎬.sqlite"

            proc = subprocess.Popen(
                [sys.executable, "-u", "-m", "src.sdk", "worker-daemon"],
                cwd=str(REPO_ROOT),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self._clean_non_utf8_env(),
            )
            assert proc.stdin is not None and proc.stdout is not None
            try:
                ready_raw = proc.stdout.readline().decode("utf-8")
                self.assertEqual(json.loads(ready_raw).get("ready"), True)

                req = {
                    "args": [
                        "--db",
                        str(db_path),
                        "--region",
                        "US",
                        "upload-video",
                        "--video",
                        str(video_file),
                        "--caption",
                        MULTILINGUAL_CAPTION,
                        "--tags",
                        "fyp,วิดีโอ,東京",
                        "--privacy",
                        "2",
                        "--no-sanitize",
                    ],
                    "env": {},
                }
                wire = (json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8")
                proc.stdin.write(wire)
                proc.stdin.flush()

                resp_line = proc.stdout.readline().decode("utf-8")
                resp = json.loads(resp_line)
                self.assertEqual(resp["exit_code"], 0, msg=f"worker stderr={resp.get('stderr')}")
                out = json.loads(resp["stdout"])
                self.assertTrue(out["success"], msg=f"upload-video output={out}")
                self.assertEqual(out["total_bytes"], len(real_mp4_bytes))

                # Also verify live mode rejects missing multilingual file immediately (never falls back to MIN_MP4_HEADER_BYTES)
                missing_video = base / "Không_Tồn_Tại_東京_Видео_🎬.mp4"
                proxy_file = base / "proxy_Đại_東京.txt"
                proxy_file.write_text("http://127.0.0.1:18080", encoding="utf-8")
                live_req = {
                    "args": [
                        "--db",
                        str(db_path),
                        "--region",
                        "US",
                        "upload-video",
                        "--video",
                        str(missing_video),
                        "--caption",
                        MULTILINGUAL_CAPTION,
                        "--privacy",
                        "2",
                        "--proxy-file",
                        str(proxy_file),
                        "--live",
                    ],
                    "env": {"TIKTOK_REQUIRE_PROXY": "1"},
                }
                proc.stdin.write((json.dumps(live_req, ensure_ascii=False) + "\n").encode("utf-8"))
                proc.stdin.flush()
                live_resp = json.loads(proc.stdout.readline().decode("utf-8"))
                self.assertNotEqual(live_resp["exit_code"], 0)
                live_out = json.loads(live_resp["stdout"])
                self.assertFalse(live_out["success"])
                self.assertFalse(live_out.get("is_ambiguous", True))
                self.assertIn("video", str(live_out.get("error_message", "")).lower())
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
                proc.terminate()
                proc.wait(timeout=5)
                proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()

    def test_utf16_offset_and_caption_markup_handle_combining_marks_smp_emoji_and_lone_surrogates(self) -> None:
        import urllib.parse
        from src.api_catalog import ExtendedPublishVideoSpec

        dirty_caption = "Đại\udc90 🎬 𠀋 #\u0301 #วิดีโอ #हिन्दी #Đa\u0323i #東京 #Видео #العربية #ویدیو\u200cها"
        markup, spans = TikTokVideoUploadEngine.build_caption_markup_and_text_extra(dirty_caption)
        self.assertTrue(markup)
        tag_names = [s.get("hashtag_name") for s in spans if s.get("type") == 1]
        self.assertEqual(
            tag_names,
            ["วิดีโอ", "हिन्दी", "Đa\u0323i", "東京", "Видео", "العربية", "ویدیو\u200cها"],
        )
        adv_spans = TikTokAdvancedVideoManager.parse_caption_text_extra(dirty_caption)
        self.assertEqual(len(adv_spans), 7)
        self.assertEqual(TikTokAdvancedVideoManager._utf16_offset("A🎬B\udc90C", 4), 5)

        form = TikTokVideoUploadEngine.build_create_aweme_form_payload(
            ExtendedPublishVideoSpec(video_id="v24044test", caption=dirty_caption)
        )
        encoded = urllib.parse.urlencode(form).encode("utf-8")
        self.assertIn(b"v24044test", encoded)
        self.assertNotIn("\udc90", form["text"])

    def test_leading_hyphen_and_extreme_special_char_filename_via_worker_daemon_and_ffprobe(self) -> None:
        from src.feature_suites import (
            _normalize_local_media_path,
            extract_video_poster_bytes,
            probe_video_metadata,
        )

        self.assertEqual(
            _normalize_local_media_path(r"\\?\UNC\nas01\videos\Đại_東京_🎬.mp4", resolve_fs=False),
            r"\\nas01\videos\Đại_東京_🎬.mp4",
        )

        with tempfile.TemporaryDirectory(prefix="tup_spec_") as tmp:
            special_dir = Path(tmp) / "Thư Mục #1 [100%] $50 A&B O'Reilly (v2) @shop; ~test_東京_🎬"
            special_dir.mkdir(parents=True, exist_ok=True)
            hyphen_name = "- #1 [1080p] 100% $50 A&B O'Reilly (v2) @shop; ~test_Đại_東京_🎬.mp4"
            mp4 = special_dir / hyphen_name
            real_bytes = MIN_MP4_HEADER_BYTES + (b"\x00" * 1024)
            mp4.write_bytes(real_bytes)

            prev_cwd = Path.cwd()
            try:
                os.chdir(special_dir)
                meta = probe_video_metadata(hyphen_name)
                self.assertGreater(meta["width"], 0)
                _ = extract_video_poster_bytes(hyphen_name, timeout_sec=2.0)
            finally:
                os.chdir(prev_cwd)

            db_path = special_dir / "-devices #1 [100%]_Đại_🎬.sqlite"
            proc = subprocess.Popen(
                [sys.executable, "-u", "-m", "src.sdk", "worker-daemon"],
                cwd=str(REPO_ROOT),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self._clean_non_utf8_env(),
            )
            assert proc.stdin is not None and proc.stdout is not None
            try:
                self.assertEqual(json.loads(proc.stdout.readline().decode("utf-8")).get("ready"), True)
                req = {
                    "args": [
                        f"--db={db_path}",
                        "--region=US",
                        "upload-video",
                        f"--video={mp4}",
                        "--caption=-- SALE 50% -- Đại gia 100% $50 A&B #shortvideo",
                        "--tags=-fyp,100%",
                        "--privacy=2",
                        "--no-sanitize",
                    ],
                    "env": {},
                }
                proc.stdin.write((json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8"))
                proc.stdin.flush()
                resp = json.loads(proc.stdout.readline().decode("utf-8"))
                self.assertEqual(resp["exit_code"], 0, msg=f"stderr={resp.get('stderr')}")
                out = json.loads(resp["stdout"])
                self.assertTrue(out["success"])
                self.assertEqual(out["total_bytes"], len(real_bytes))
            finally:
                proc.stdin.close()
                proc.terminate()
                proc.wait(timeout=5)
                proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
