from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src import sdk as sdk_module
from src.sdk import resolve_secret_cli_arg


def test_secret_file_overrides_inline_value_and_strips_whitespace(tmp_path: Path) -> None:
    secret = tmp_path / "proxy.txt"
    secret.write_text("﻿  http://u:p@1.2.3.4:8080 \r\n", encoding="utf-8")
    assert resolve_secret_cli_arg("http://inline", str(secret)) == "http://u:p@1.2.3.4:8080"


def test_missing_secret_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        resolve_secret_cli_arg(None, str(tmp_path / "absent.txt"))


def test_inline_value_used_when_no_file_and_blank_becomes_none() -> None:
    assert resolve_secret_cli_arg(" tick ", None) == "tick"
    assert resolve_secret_cli_arg("  ", None) is None
    assert resolve_secret_cli_arg(None, None) is None


def _run_main(argv: list[str]) -> MagicMock:
    fake_sdk = MagicMock()
    fake_sdk.prepare_account_login_plan.return_value = {}
    fake_result = MagicMock()
    fake_result.success = True
    fake_result.to_dict.return_value = {}
    fake_sdk.login_account_credential.return_value = fake_result
    fake_sdk.convert_browser_cookies_to_mobile_session.return_value = fake_result
    with patch.object(sdk_module.TikTokSDK, "from_store", return_value=fake_sdk) as from_store, patch(
        "sys.argv", ["sdk", *argv]
    ):
        assert sdk_module.main() == 0
    fake_sdk.from_store_mock = from_store
    return fake_sdk


def test_login_account_reads_proxy_and_ticket_from_files(tmp_path: Path) -> None:
    cred = tmp_path / "cred.txt"
    cred.write_text("user|pass|JBSWY3DPEHPK3PXP\n", encoding="utf-8")
    proxy = tmp_path / "proxy.txt"
    proxy.write_text("http://u:secret@1.2.3.4:8080\n", encoding="utf-8")
    ticket = tmp_path / "ticket.txt"
    ticket.write_text("ticket_abc\n", encoding="utf-8")

    fake = _run_main([
        "login-account",
        "--credential-file", str(cred),
        "--proxy-file", str(proxy),
        "--bdturing-ticket-file", str(ticket),
        "--live",
    ])

    assert fake.from_store_mock.call_args.kwargs["proxy"] == "http://u:secret@1.2.3.4:8080"
    login_kwargs = fake.login_account_credential.call_args.kwargs
    assert login_kwargs["proxy_url"] == "http://u:secret@1.2.3.4:8080"
    assert login_kwargs["bdturing_verify_ticket"] == "ticket_abc"


def test_import_browser_cookie_reads_proxy_from_file(tmp_path: Path) -> None:
    cookie = tmp_path / "cookie.txt"
    cookie.write_text("sessionid=abc", encoding="utf-8")
    proxy = tmp_path / "proxy.txt"
    proxy.write_text("socks5://u:secret@1.2.3.4:1080", encoding="utf-8")

    fake = _run_main([
        "import-browser-cookie",
        "--cookie-file", str(cookie),
        "--proxy-file", str(proxy),
    ])

    assert fake.from_store_mock.call_args.kwargs["proxy"] == "socks5://u:secret@1.2.3.4:1080"
    cookie_kwargs = fake.convert_browser_cookies_to_mobile_session.call_args.kwargs
    assert cookie_kwargs["proxy_url"] == "socks5://u:secret@1.2.3.4:1080"


def test_call_subcommand_reads_proxy_from_file(tmp_path: Path) -> None:
    proxy = tmp_path / "proxy.txt"
    proxy.write_text("http://u:beat_secret@1.2.3.4:8080\n", encoding="utf-8")
    fake_sdk = MagicMock()
    fake_sdk.prepare_api_request.return_value = {"url": "https://x"}
    with patch.object(sdk_module.TikTokSDK, "from_store", return_value=fake_sdk) as from_store, patch(
        "sys.argv", ["sdk", "call", "GET", "/passport/token/beat/v2/", "--proxy-file", str(proxy), "--dry-run"]
    ):
        assert sdk_module.main() == 0
    assert from_store.call_args.kwargs["proxy"] == "http://u:beat_secret@1.2.3.4:8080"
