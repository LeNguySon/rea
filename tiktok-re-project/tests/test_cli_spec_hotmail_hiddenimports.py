from __future__ import annotations

import ast
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

from src import sdk as sdk_module


class CliSpecHotmailHiddenImportsTests(unittest.TestCase):
    REQUIRED_HIDDEN_IMPORTS = (
        "hotmail_otp_sdk",
        "hotmail_otp_sdk.otp_extractor",
        "hotmail_otp_sdk.reader",
        "hotmail_otp_sdk.providers",
        "hotmail_otp_sdk.token_manager",
        "html.parser",
        "html.entities",
        "imaplib",
        "email.message",
        "email.parser",
        "email.utils",
    )

    def test_cloud_and_onedir_specs_bundle_hotmail_otp_stdlib_dependencies(self) -> None:
        root = pathlib.Path(__file__).resolve().parents[1]
        for spec_name in ("tiktok-re-cli-cloud.spec", "tiktok-re-cli-onedir.spec"):
            content = (root / spec_name).read_text(encoding="utf-8")
            for mod in self.REQUIRED_HIDDEN_IMPORTS:
                self.assertIn(mod, content, f"{spec_name} missing hiddenimport {mod!r}")
        cloud_spec = (root / "tiktok-re-cli-cloud.spec").read_text(encoding="utf-8")
        tree = ast.parse(cloud_spec)
        excludes_values: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "excludes" and isinstance(node.value, ast.List):
                for elt in node.value.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        excludes_values.append(elt.value)
        self.assertIn("src.crypto_utils", excludes_values)
        self.assertIn("src._local_crypto_fallback", excludes_values)

    def test_require_proxy_fails_closed_for_sensitive_commands(self) -> None:
        cases = (
            ["sdk", "fetch-hotmail-otp", "--email", "demo@example.test", "--require-proxy"],
            ["sdk", "login-account", "--credential", "u|p|S3CR3T", "--live", "--require-proxy"],
            ["sdk", "register", "--require-proxy"],
            ["sdk", "reinstall", "--require-proxy"],
            ["sdk", "bootstrap", "--require-proxy"],
            ["sdk", "call", "GET", "/service/2/log_settings/", "--require-proxy"],
            ["sdk", "token-beat", "--require-proxy"],
            ["sdk", "import-browser-cookie", "--cookie", "sessionid=0000", "--live", "--require-proxy"],
            ["sdk", "funnel", "7700000000000000001", "--live", "--require-proxy"],
            ["sdk", "upload-video", "--live", "--require-proxy"],
            ["sdk", "update-profile", "--nickname", "x", "--live", "--require-proxy"],
        )
        for argv in cases:
            with self.subTest(argv=argv):
                with patch.object(sys, "argv", argv):
                    with self.assertRaises(SystemExit) as ctx:
                        sdk_module.main()
                    self.assertIn("Proxy required", str(ctx.exception))

    def test_env_require_proxy_blocks_legacy_creator_and_allows_dry_run_and_valid_proxy_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(pathlib.Path(tmp) / "devices.sqlite")
            px_file = pathlib.Path(tmp) / "proxy.txt"
            px_file.write_text("http://demo:demo@192.0.2.50:8080\n", encoding="utf-8")

            with patch.dict(os.environ, {"TIKTOK_REQUIRE_PROXY": "1"}):
                for argv in (
                    ["sdk", "--db", db_path, "tiktok-creator", "stats"],
                    ["sdk", "--db", db_path, "token-beat"],
                    ["sdk", "--db", db_path, "upload-video", "--live"],
                    ["sdk", "--db", db_path, "tiktok-interact", "feed"],
                    ["sdk", "--db", db_path, "tiktok-upload", "--video", "demo.mp4"],
                ):
                    with self.subTest(env_blocked=argv):
                        with patch.object(sys, "argv", argv):
                            with self.assertRaises(SystemExit) as ctx:
                                sdk_module.main()
                            self.assertIn("Proxy required", str(ctx.exception))

                with patch.object(sys, "argv", ["sdk", "--db", db_path, "upload-video", "--caption", "demo"]):
                    self.assertEqual(sdk_module.main(), 0)

                with patch.object(sys, "argv", ["sdk", "--db", db_path, "login-account", "--credential", "u|p|JBSWY3DPEHPK3PXP"]):
                    self.assertEqual(sdk_module.main(), 0)

                with patch.object(sys, "argv", ["sdk", "--db", db_path, "tiktok-interact", "feed", "--dry-run"]):
                    self.assertEqual(sdk_module.main(), 0)

                with patch.object(
                    sys,
                    "argv",
                    ["sdk", "--db", db_path, "call", "GET", "/service/2/log_settings/", "--dry-run", "--proxy-file", str(px_file)],
                ):
                    self.assertEqual(sdk_module.main(), 0)

            for argv in (
                ["sdk", "--db", db_path, "tiktok-creator", "stats", "--require-proxy"],
                ["sdk", "--db", db_path, "tiktok-interact", "feed", "--require-proxy"],
            ):
                with self.subTest(flag_blocked=argv):
                    with patch.object(sys, "argv", argv):
                        with self.assertRaises(SystemExit) as ctx:
                            sdk_module.main()
                        self.assertIn("Proxy required", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
