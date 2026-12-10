from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src import sdk as sdk_module
from src.feature_suites import generate_totp_code


def _run_main_capture(argv: list[str], capsys: pytest.CaptureFixture[str]) -> dict:
    with patch("sys.argv", ["sdk", *argv]):
        assert sdk_module.main() == 0
    return json.loads(capsys.readouterr().out.strip().splitlines()[-1])


def test_generate_totp_reads_secret_file_and_matches_reference(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = tmp_path / "totp.txt"
    secret.write_text("JBSWY3DPEHPK3PXP\n", encoding="utf-8")

    payload = _run_main_capture(["generate-totp", "--secret-file", str(secret)], capsys)

    assert payload["code"] == generate_totp_code("JBSWY3DPEHPK3PXP")
    assert len(payload["code"]) == 6 and payload["code"].isdigit()
    assert 1 <= payload["period_remaining_sec"] <= 30


def test_generate_totp_requires_a_secret(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("sys.argv", ["sdk", "generate-totp"]), pytest.raises(SystemExit):
        sdk_module.main()


def test_fetch_hotmail_otp_returns_found_code_and_email(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    password = tmp_path / "pw.txt"
    password.write_text("mail_secret\n", encoding="utf-8")
    fetch_result = MagicMock(otp_code="246810", success=True)

    with patch.object(
        sdk_module.HotmailOtpAutoFetcher, "poll_tiktok_otp", return_value=fetch_result
    ) as poll:
        payload = _run_main_capture(
            [
                "fetch-hotmail-otp",
                "--email",
                "victim@hotmail.com",
                "--password-file",
                str(password),
            ],
            capsys,
        )

    cred = poll.call_args.args[0]
    assert cred.hotmail_email == "victim@hotmail.com"
    assert cred.hotmail_password == "mail_secret"
    assert payload == {"email": "victim@hotmail.com", "code": "246810", "found": True}


def test_fetch_hotmail_otp_requires_email(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("sys.argv", ["sdk", "fetch-hotmail-otp"]), pytest.raises(SystemExit):
        sdk_module.main()


def test_fetch_hotmail_otp_reads_proxy_file_and_passes_to_fetcher_and_sdk_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    proxy_file = tmp_path / "proxy.txt"
    proxy_file.write_text("http://u:p@127.0.0.1:8899\n", encoding="utf-8")
    fetch_result = MagicMock(otp_code="998877", success=True)
    seen_init: list[str | None] = []

    orig_init = sdk_module.HotmailOtpAutoFetcher.__init__

    def _capture_init(self, *args, **kwargs):
        seen_init.append(kwargs.get("proxy_url"))
        orig_init(self, *args, **kwargs)

    with (
        patch.object(sdk_module.HotmailOtpAutoFetcher, "__init__", _capture_init),
        patch.object(
            sdk_module.HotmailOtpAutoFetcher, "poll_tiktok_otp", return_value=fetch_result
        ),
    ):
        payload = _run_main_capture(
            [
                "fetch-hotmail-otp",
                "--email",
                "victim@hotmail.com",
                "--proxy-file",
                str(proxy_file),
            ],
            capsys,
        )

    assert seen_init == ["http://u:p@127.0.0.1:8899"]
    assert payload == {"email": "victim@hotmail.com", "code": "998877", "found": True}


def test_hotmail_fetcher_passes_proxy_url_into_otphotmail_config_options() -> None:
    from src.feature_suites import DualCredentialMode, HotmailOtpAutoFetcher, ParsedLoginCredential

    cred = ParsedLoginCredential(
        login_mode=DualCredentialMode.HOTMAIL_OTP,
        username="u@hotmail.com",
        password="p",
        hotmail_email="u@hotmail.com",
        hotmail_password="mp",
        hotmail_refresh_token="rt_val",
        hotmail_client_id="cid_val",
    )
    fetcher = HotmailOtpAutoFetcher(proxy_url="socks5h://su:sp@127.0.0.1:1080")
    reader = fetcher._open_reader(cred)
    try:
        assert reader.options.proxy_url == "socks5h://su:sp@127.0.0.1:1080"
    finally:
        reader.close()


def test_hotmail_oauth_works_without_mailbox_password() -> None:
    from src.feature_suites import DualCredentialMode, HotmailOtpAutoFetcher, ParsedLoginCredential

    cred = ParsedLoginCredential(
        login_mode=DualCredentialMode.HOTMAIL_OTP,
        username="u@hotmail.com",
        password="",
        hotmail_email="u@hotmail.com",
        hotmail_password="",
        hotmail_refresh_token="rt_val",
        hotmail_client_id="cid_val",
    )
    assert cred.has_hotmail_oauth_credentials is True
    reader = HotmailOtpAutoFetcher(proxy_url="http://u:p@127.0.0.1:8080")._open_reader(cred)
    try:
        assert reader.account.email == "u@hotmail.com"
        assert reader.account.refresh_token == "rt_val"
        assert reader.options.proxy_url == "http://u:p@127.0.0.1:8080"
    finally:
        reader.close()


def test_poll_tiktok_otp_prefers_newer_6_digit_code_over_older_verification_code() -> None:
    from datetime import datetime, timezone
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from src.feature_suites import DualCredentialMode, HotmailOtpAutoFetcher, ParsedLoginCredential

    newer = SimpleNamespace(
        message_id="m_new",
        received_at=datetime(2026, 11, 29, 13, 21, 43, tzinfo=timezone.utc),
        sender="noreply@account.tiktok.com",
        subject="767751 is your 6-digit code",
        body_text="767751 is your 6-digit code for TikTok.",
    )
    older = SimpleNamespace(
        message_id="m_old",
        received_at=datetime(2026, 11, 8, 6, 52, 0, tzinfo=timezone.utc),
        sender="noreply@account.tiktok.com",
        subject="471762 is your verification code",
        body_text="471762 is your verification code.",
    )

    class _FakeReader:
        current_refresh_token = "rt_val"
        _provider_name = "GRAPH"

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return None

        def get_latest_messages(self, top=10, folder="both"):
            return [newer, older]

    cred = ParsedLoginCredential(
        login_mode=DualCredentialMode.HOTMAIL_OTP,
        username="u@hotmail.com",
        password="",
        hotmail_email="u@hotmail.com",
        hotmail_password="",
        hotmail_refresh_token="rt_val",
        hotmail_client_id="cid_val",
    )
    res = HotmailOtpAutoFetcher(reader_factory=lambda _c: _FakeReader()).poll_tiktok_otp(
        cred, since_epoch_sec=0.0, timeout_sec=1.0
    )
    assert res.success is True
    assert res.otp_code == "767751"
    assert res.message_id == "m_new"


def test_hotmail_otp_fetcher_falls_back_to_imap_on_graph_token_refresh_failed() -> None:
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from src.feature_suites import DualCredentialMode, HotmailOtpAutoFetcher, ParsedLoginCredential

    class TokenRefreshFailed(Exception):
        pass

    providers_tried: list[str] = []

    class _FallbackReader:
        def __init__(self, provider: str) -> None:
            self._provider_name = provider
            self.current_refresh_token = "rt_val"

        def __enter__(self) -> "_FallbackReader":
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def get_latest_messages(self, top=10, folder="both"):
            if self._provider_name in ("AUTO", "GRAPH"):
                raise TokenRefreshFailed("Microsoft rejected the refresh token or client id.")
            return [
                SimpleNamespace(
                    message_id="m_imap_1",
                    sender="noreply@account.tiktok.com",
                    subject="654321 is your verification code",
                    body_text="Your verification code is 654321",
                    received_at=datetime.now(timezone.utc),
                )
            ]

    fetcher = HotmailOtpAutoFetcher(fallback_to_imap=True)

    def _fake_open_reader(_cred, *, proxy_url=None, provider_override=None):
        prov = (provider_override or fetcher.provider).upper()
        providers_tried.append(prov)
        return _FallbackReader(prov)

    fetcher._open_reader = _fake_open_reader  # type: ignore[method-assign]
    cred = ParsedLoginCredential(
        login_mode=DualCredentialMode.HOTMAIL_OTP,
        username="u@hotmail.com",
        password="",
        hotmail_email="u@hotmail.com",
        hotmail_password="",
        hotmail_refresh_token="rt_val",
        hotmail_client_id="cid_val",
    )
    res = fetcher.poll_tiktok_otp(cred, since_epoch_sec=0.0, timeout_sec=1.0)
    assert providers_tried == ["GRAPH", "IMAP"]
    assert res.success is True
    assert res.otp_code == "654321"
    assert res.provider == "IMAP"
