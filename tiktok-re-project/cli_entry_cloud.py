"""Standalone Cloud-Thin PyInstaller CLI Entry Point for `tiktok-re-cli.exe`."""

from __future__ import annotations

import os
import sys

os.environ["TIKTOK_REMOTE_SIGN_ONLY"] = "1"


def _force_utf8_stdio() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


_force_utf8_stdio()

from src.sdk import run_cli_entrypoint  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(run_cli_entrypoint())
