from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from src.protocols import ApiResponse
from src.sdk import main as cli_main
from src.security_2fa_passkey import (
    build_webauthn_login_assertion,
    build_webauthn_registration_attestation,
    extract_linked_socials_from_account_info,
    run_account_security_action,
)


def _b64url_decode(val: str) -> bytes:
    pad = "=" * ((4 - (len(val) % 4)) % 4)
    return base64.urlsafe_b64decode(val + pad)


def test_webauthn_es256_registration_and_login_signature_verifies_cryptographically() -> None:
    reg_options = {
        "challenge": "dGVzdC1jaGFsbGVuZ2UtMTIzNDU2",
        "rp": {"id": "tiktok.com", "name": "TikTok"},
        "user": {
            "id": "dXNlci03NzE4MDAwMQ",
            "name": "creator_vn",
            "displayName": "Creator VN",
        },
    }
    cred_bundle, reg_payload = build_webauthn_registration_attestation(
        reg_options,
        device_label="SM-S928B",
    )
    assert cred_bundle["rp_id"] == "tiktok.com"
    assert len(cred_bundle["private_key_hex"]) == 64
    assert cred_bundle["device_label"] == "SM-S928B"
    assert reg_payload["type"] == "public-key"
    assert reg_payload["id"] == cred_bundle["credential_id"]

    client_data = json.loads(_b64url_decode(reg_payload["response"]["clientDataJSON"]).decode("utf-8"))
    assert client_data["type"] == "webauthn.create"
    assert client_data["challenge"] == "dGVzdC1jaGFsbGVuZ2UtMTIzNDU2"
    assert client_data["origin"] == "android:apk-key-hash:kEGAPpG8uBS0tDmftchakWQLdV5ei6doE4FL9M8qtbo"
    assert client_data["androidPackageName"] == "com.zhiliaoapp.musically"
    assert "crossOrigin" not in client_data
    assert reg_payload["response"]["publicKeyAlgorithm"] == -7
    assert reg_payload["response"]["transports"] == ["internal", "hybrid"]
    assert len(_b64url_decode(reg_payload["response"]["authenticatorData"])) > 37
    spki_bytes = _b64url_decode(reg_payload["response"]["publicKey"])
    assert len(spki_bytes) == 91

    login_options = {
        "challenge": "bG9naW4tY2hhbGxlbmdlLTk5ODg3Nw",
        "rpId": "tiktok.com",
    }
    updated_bundle, assertion = build_webauthn_login_assertion(login_options, cred_bundle)
    assert updated_bundle["sign_count"] == 1
    assert assertion["id"] == cred_bundle["credential_id"]
    assert assertion["type"] == "public-key"

    auth_data = _b64url_decode(assertion["response"]["authenticatorData"])
    assert len(auth_data) == 37
    assert auth_data[:32] == hashlib.sha256(b"tiktok.com").digest()
    assert auth_data[32] == 0x05
    assert int.from_bytes(auth_data[33:37], "big") == 1

    login_client_bytes = _b64url_decode(assertion["response"]["clientDataJSON"])
    login_client_data = json.loads(login_client_bytes.decode("utf-8"))
    assert login_client_data["origin"] == "android:apk-key-hash:kEGAPpG8uBS0tDmftchakWQLdV5ei6doE4FL9M8qtbo"
    assert login_client_data["androidPackageName"] == "com.zhiliaoapp.musically"
    assert "crossOrigin" not in login_client_data
    sig_der = _b64url_decode(assertion["response"]["signature"])
    priv_int = int(cred_bundle["private_key_hex"], 16)
    pub_key = ec.derive_private_key(priv_int, ec.SECP256R1()).public_key()
    signed_msg = auth_data + hashlib.sha256(login_client_bytes).digest()
    pub_key.verify(sig_der, signed_msg, ec.ECDSA(hashes.SHA256()))

    updated_bundle_2, assertion_2 = build_webauthn_login_assertion(login_options, updated_bundle)
    assert updated_bundle_2["sign_count"] == 2
    auth_data_2 = _b64url_decode(assertion_2["response"]["authenticatorData"])
    assert int.from_bytes(auth_data_2[33:37], "big") == 2


def test_enable_totp_fails_closed_when_passport_2fa_add_fails_and_server_list_lacks_totp() -> None:
    fake_sdk = MagicMock()
    fake_sdk.device_id = "7723570000000000002"
    fake_sdk.install_id = "7723570000000000998"
    fake_sdk.client.aid = 1233
    fake_sdk._harvest_response_security_keys = MagicMock()

    def _call_catalog(name: str, **kwargs):
        if name == "passport_shark_safe_verify_manage":
            return _ok_resp({"message": "success", "data": {"verify_ticket": "vt_manage_02"}})
        if name == "passport_totp_register_v2":
            return _ok_resp({"message": "success", "data": {"secret": "JBSWY3DPEHPK3PXP"}})
        if name == "passport_totp_bind_verify":
            return _ok_resp({"message": "success", "data": {"error_code": 0}})
        if name == "passport_2fa_add":
            return _ok_resp({"message": "error", "data": {"error_code": 2046, "description": "Rate limited"}})
        if name == "passport_2fa_get_list":
            return _ok_resp({"message": "success", "data": {"verify_ways": ["email"]}})
        if name == "passport_2fa_available_ways":
            return _ok_resp({"message": "success", "data": {"verify_ways": ["email"]}})
        if name == "passport_account_info_v2":
            return _ok_resp({"message": "success", "data": {"connects": []}})
        raise AssertionError(f"unexpected catalog call: {name}")

    fake_sdk.call_catalog.side_effect = _call_catalog
    res = run_account_security_action(fake_sdk, action="enable-totp", credentials={})
    assert res["success"] is False
    assert "totp" not in res["enabled_ways"]


def test_extract_linked_socials_normalizes_tiktok_connects() -> None:
    account_info = {
        "connects": [
            {"platform": "google", "platform_screen_name": "creator@gmail.com"},
            {"platform": "ins", "platform_screen_name": "@insta_handle"},
            {"platform": "youtube", "platform_screen_name": "Channel YT"},
            {"platform": "twitter", "platform_screen_name": "@x_user"},
        ]
    }
    socials = extract_linked_socials_from_account_info(account_info)
    assert socials == [
        {"platform": "Google", "handle": "creator@gmail.com", "note": "Đồng bộ từ TikTok"},
        {"platform": "Instagram", "handle": "@insta_handle", "note": "Đồng bộ từ TikTok"},
        {"platform": "YouTube", "handle": "Channel YT", "note": "Đồng bộ từ TikTok"},
        {"platform": "X (Twitter)", "handle": "@x_user", "note": "Đồng bộ từ TikTok"},
    ]


def _ok_resp(payload: dict) -> ApiResponse:
    return ApiResponse(
        status_code=200,
        url="https://api22-normal-c-useast2a.tiktokv.com/passport/",
        headers={},
        body=json.dumps(payload).encode("utf-8"),
        json_data=payload,
    )


def test_enable_totp_and_passkey_actions_execute_full_passport_flows() -> None:
    fake_sdk = MagicMock()
    fake_sdk.device_id = "7723570000000000001"
    fake_sdk.install_id = "7723570000000000999"
    fake_sdk.client.aid = 1233
    fake_sdk.profile.device_model = "Pixel 9 Pro"
    fake_sdk._harvest_response_security_keys = MagicMock()

    def _call_catalog(name: str, **kwargs):
        if name in ("passport_shark_safe_verify_manage", "passport_shark_safe_verify"):
            return _ok_resp({"message": "success", "data": {"verify_ticket": "vt_manage_01"}})
        if name == "passport_totp_register_v2":
            return _ok_resp(
                {
                    "message": "success",
                    "data": {
                        "secret": "JBSWY3DPEHPK3PXP",
                        "key_uri": "otpauth://totp/TikTok:u1?secret=JBSWY3DPEHPK3PXP",
                    },
                }
            )
        if name in ("passport_totp_bind_verify", "passport_2fa_add"):
            return _ok_resp({"message": "success", "data": {"error_code": 0}})
        if name == "passport_2fa_get_list":
            return _ok_resp({"message": "success", "data": {"verify_ways": ["totp", "email"]}})
        if name == "passport_2fa_available_ways":
            return _ok_resp(
                {"message": "success", "data": {"verify_ways": ["totp", "email", "passkey"]}}
            )
        if name == "passport_account_info_v2":
            return _ok_resp(
                {
                    "message": "success",
                    "data": {
                        "email": "c***@gmail.com",
                        "connects": [{"platform": "google", "platform_screen_name": "c@gmail.com"}],
                    },
                }
            )
        if name == "passport_fido2_begin_registration":
            return _ok_resp(
                {
                    "message": "success",
                    "data": {
                        "public_key_options": {
                            "challenge": "cmVnLWNoYWxsZW5nZS0wMQ",
                            "rp": {"id": "tiktok.com"},
                            "user": {"id": "dWlkLTE", "name": "u1"},
                        }
                    },
                }
            )
        if name == "passport_fido2_finish_registration":
            return _ok_resp({"message": "success", "data": {"error_code": 0}})
        raise AssertionError(f"unexpected catalog call: {name}")

    fake_sdk.call_catalog.side_effect = _call_catalog

    totp_res = run_account_security_action(fake_sdk, action="enable-totp", credentials={})
    assert totp_res["success"] is True
    assert totp_res["totp_secret"] == "JBSWY3DPEHPK3PXP"
    assert "totp" in totp_res["enabled_ways"]

    pk_res = run_account_security_action(fake_sdk, action="enable-passkey", credentials={})
    assert pk_res["success"] is True
    assert pk_res["passkey_credential"]["device_label"] == "Pixel 9 Pro"
    assert len(pk_res["passkey_credential"]["private_key_hex"]) == 64

    st_res = run_account_security_action(fake_sdk, action="status", credentials={})
    assert st_res["success"] is True
    assert st_res["has_passkey_on_server"] is True
    assert len(st_res["linked_socials"]) == 1


def test_account_security_cli_enforces_require_proxy_fail_closed(tmp_path: Path) -> None:
    db_file = tmp_path / "devices.sqlite"
    with pytest.raises(SystemExit):
        cli_main(
            [
                "--db",
                str(db_file),
                "--region",
                "US",
                "--device-id",
                "7723570000000000001",
                "account-security",
                "--action",
                "status",
                "--require-proxy",
            ]
        )


def test_real_phone_poco_f5_wire_parity_for_2fa_and_fido2() -> None:
    from urllib.parse import parse_qs, urlparse
    from src.api_catalog import TOKEN_GUARD_CONFIG_PATHS, xor5_hex_decode
    from src.device_register import DeviceRegistrationResult
    from src.sdk import TikTokSDK

    assert "/passport/shark/safe_verify/verification_manage" in TOKEN_GUARD_CONFIG_PATHS
    assert "/passport/totp/register/v2" in TOKEN_GUARD_CONFIG_PATHS
    assert "/passport/totp/bind_verify" in TOKEN_GUARD_CONFIG_PATHS
    assert "/passport/totp/verify" in TOKEN_GUARD_CONFIG_PATHS
    assert "/passport/totp/status" in TOKEN_GUARD_CONFIG_PATHS
    assert "/passport/totp/update" in TOKEN_GUARD_CONFIG_PATHS

    sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
    sdk._sync_identity(
        DeviceRegistrationResult(
            device_id="7723570000000000777",
            install_id="7723570000000000888",
            cdid=sdk.profile.cdid,
            openudid=sdk.profile.openudid,
        )
    )
    sdk._x_tt_token = "0300f201_real_mobile_tok"
    sdk.client.import_cookies(
        {
            "sessionid": "a" * 32,
            "passport_csrf_token": "csrf_poco_f5_01",
            "tt_ticket_guard_has_set_public_key": "1",
        }
    )
    captured: list[dict] = []

    def _fake_execute(req: dict) -> ApiResponse:
        captured.append(req)
        path = urlparse(req["url"]).path
        if path == "/passport/shark/safe_verify/verification_manage/":
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={},
                body=b"{}",
                json_data={"message": "success", "data": {"safe": False, "ticket": "unverified_sv_tkt_01"}},
            )
        if path == "/passport/account/verify/":
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={},
                body=b"{}",
                json_data={"message": "success", "data": {"ticket": "verified_2sv_tkt_02"}},
            )
        if path == "/passport/totp/register/v2/":
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={},
                body=b"{}",
                json_data={
                    "message": "success",
                    "data": {
                        "totp_secret": "JBSWY3DPEHPK3PXP",
                        "totp_key_uri": "otpauth://totp/TikTok:user?secret=JBSWY3DPEHPK3PXP",
                    },
                },
            )
        if path == "/passport/totp/bind_verify/":
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={},
                body=b"{}",
                json_data={"message": "success", "data": {"error_code": 0}},
            )
        if path == "/passport/safe/two_step_verification/get_verification_list/":
            already_added = any(urlparse(r["url"]).path.endswith("/add_verification/") for r in captured)
            ways = [{"verify_way": "email_verify", "is_available": True}]
            if already_added:
                ways.append({"verify_way": "totp_verify", "is_available": True})
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={},
                body=b"{}",
                json_data={
                    "message": "success",
                    "data": {
                        "default_verify_way": "totp_verify" if already_added else "email_verify",
                        "two_step_verify_ways": ways,
                    },
                },
            )
        if path == "/passport/safe/two_step_verification/add_verification/":
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={},
                body=b"{}",
                json_data={"message": "success", "data": {"default_verify_way": "totp_verify"}},
            )
        if path == "/passport/auth/available_ways/":
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={},
                body=b"{}",
                json_data={
                    "message": "success",
                    "data": {"has_email": True, "has_pwd": True, "has_mobile": False, "email": "p***@hotmail.com"},
                },
            )
        if path == "/passport/account/info/v2/":
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={},
                body=b"{}",
                json_data={"message": "success", "data": {"connects": []}},
            )
        if path == "/passport/fido2/begin_user_registration/":
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={},
                body=b"{}",
                json_data={
                    "message": "success",
                    "data": {
                        "challenge": "cG9jby1mNS1yZWctY2hhbGxlbmdl",
                        "rp": {"id": "tiktok.com", "name": "TikTok"},
                        "user": {"id": "dWlkLTc3MjM1Nw", "name": "poco_user", "displayName": "Poco User"},
                        "webauthn_ticket": "wa_reg_ticket_99",
                        "user_exists": False,
                    },
                },
            )
        if path == "/passport/fido2/finish_user_registration/":
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={},
                body=b"{}",
                json_data={"message": "success", "data": {"error_code": 0}},
            )
        raise AssertionError(f"unexpected request path: {path}")

    with patch.object(sdk.client, "execute", side_effect=_fake_execute):
        totp_res = run_account_security_action(
            sdk,
            action="enable-totp",
            credentials={"password": "MyStrongPass!1"},
        )
        assert totp_res["success"] is True
        assert totp_res["totp_secret"] == "JBSWY3DPEHPK3PXP"
        assert "email_verify" in totp_res["available_ways"]
        assert "pwd_verify" in totp_res["available_ways"]

        sv_req = next(r for r in captured if "/verification_manage/" in r["url"])
        assert sv_req["method"] == "GET"
        assert parse_qs(urlparse(sv_req["url"]).query)["scene"] == ["two_step_manage"]
        assert sv_req["headers"].get("tt-ticket-guard-version") == "3"

        pw_req = next(r for r in captured if "/passport/account/verify/" in r["url"])
        pw_form = parse_qs(pw_req["body"].decode("utf-8"))
        assert xor5_hex_decode(pw_form["password"][0]) == "MyStrongPass!1"
        assert pw_form["verify_ticket"] == ["unverified_sv_tkt_01"]

        reg_req = next(r for r in captured if "/passport/totp/register/v2/" in r["url"])
        reg_form = parse_qs(reg_req["body"].decode("utf-8"))
        assert reg_form["aid"] == ["1233"]
        assert reg_form["device_id"] == ["7723570000000000777"]
        assert reg_form["verify_ticket"] == ["verified_2sv_tkt_02"]
        assert reg_req["headers"].get("tt-ticket-guard-version") == "3"
        assert reg_req["headers"].get("x-tt-passport-csrf-token") == "csrf_poco_f5_01"

        bind_req = next(r for r in captured if "/passport/totp/bind_verify/" in r["url"])
        bind_form = parse_qs(bind_req["body"].decode("utf-8"))
        assert bind_form["aid"] == ["1233"]
        assert len(bind_form["code"][0]) == 6 and bind_form["code"][0].isdigit()
        assert bind_req["headers"].get("tt-ticket-guard-version") == "3"
        assert bind_req["headers"].get("tt-ticket-guard-client-data")
        assert "mix_mode" not in bind_form
        assert "verify_ticket" not in bind_form

        add_req = next(r for r in captured if "/add_verification/" in r["url"])
        add_form = parse_qs(add_req["body"].decode("utf-8"))
        assert add_form["verify_ticket"] == ["verified_2sv_tkt_02"]
        assert "totp_verify" in add_form["verify_way"][0].split(",")
        assert "email_verify" in add_form["verify_way"][0].split(",")
        assert add_form["is_default"] in (["0"], ["1"])
        assert "mix_mode" not in add_form

        captured.clear()
        pk_res = run_account_security_action(sdk, action="enable-passkey", credentials={})
        assert pk_res["success"] is True

        b_req = next(r for r in captured if "/begin_user_registration/" in r["url"])
        assert "application/x-www-form-urlencoded" in b_req["headers"]["content-type"]
        b_form = parse_qs(b_req["body"].decode("utf-8"))
        assert b_form["entrance"] == ["account_settings"]

        f_req = next(r for r in captured if "/finish_user_registration/" in r["url"])
        assert "application/x-www-form-urlencoded" in f_req["headers"]["content-type"]
        f_form = parse_qs(f_req["body"].decode("utf-8"))
        assert f_form["entrance"] == ["account_settings"]
        assert f_form["webauthn_ticket"] == ["wa_reg_ticket_99"]
        creation_obj = json.loads(f_form["credential_creation_data"][0])
        assert creation_obj["type"] == "public-key"

    login_begin = sdk.native_auth.prepare_fido2_begin_login(ts=1795654565)
    assert "application/x-www-form-urlencoded" in login_begin["headers"]["content-type"]
    login_fin = sdk.native_auth.prepare_fido2_finish_login(
        {"id": "cred_1", "rawId": "cred_1", "type": "public-key", "response": {}},
        webauthn_ticket="wa_login_tkt_77",
        ts=1795654566,
    )
    assert urlparse(login_fin["url"]).path == "/passport/fido2/finish_discoverable_user_login/"
    assert "application/x-www-form-urlencoded" in login_fin["headers"]["content-type"]
    lf_form = parse_qs(login_fin["body"].decode("utf-8"))
    assert lf_form["entrance"] == ["account_settings"]
    assert lf_form["webauthn_ticket"] == ["wa_login_tkt_77"]
    assert json.loads(lf_form["credential_assertion_data"][0])["id"] == "cred_1"


def test_safe_verify_missing_safe_flag_email_xor5_type_and_empty_desc_error_code() -> None:
    from unittest.mock import MagicMock, patch
    from urllib.parse import parse_qs, urlparse

    from src.api_catalog import xor5_hex_decode
    from src.client import ApiResponse
    from src.device_register import DeviceRegistrationResult
    from src.sdk import TikTokSDK
    from src.security_2fa_passkey import run_account_security_action

    sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
    sdk._sync_identity(
        DeviceRegistrationResult(
            device_id="7723570000000000999",
            install_id="7723570000000000998",
            cdid=sdk.profile.cdid,
            openudid=sdk.profile.openudid,
        )
    )
    sdk._x_tt_token = "0300f201_real_mobile_tok_2"
    sdk.client.import_cookies({"sessionid": "b" * 32, "passport_csrf_token": "csrf_02"})
    captured: list[dict] = []

    def _fake_execute_email_upgrade(req: dict) -> ApiResponse:
        captured.append(req)
        path = urlparse(req["url"]).path
        if path == "/passport/safe/two_step_verification/get_verification_list/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"two_step_verify_ways": []}})
        if path == "/passport/shark/safe_verify/verification_manage/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {"message": "success", "data": {"ticket": "unverified_missing_safe_tkt"}},
            )
        if path == "/passport/account/verify/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {"message": "error", "data": {"description": "", "error_code": 1009}},
            )
        if path == "/passport/email/send_code/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"error_code": 0}})
        if path == "/passport/email/verify/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "error", "data": {"error_code": 1001}})
        if path == "/passport/email/check_code/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {"message": "success", "data": {"ticket": "email_upgraded_tkt_88"}},
            )
        if path == "/passport/totp/register/v2/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {"message": "error", "data": {"description": "", "error_code": 2031}},
            )
        raise AssertionError(f"unexpected path: {path}")

    fake_otp = MagicMock(success=True, otp_code="654321")
    with (
        patch.object(sdk.client, "execute", side_effect=_fake_execute_email_upgrade),
        patch(
            "src.security_2fa_passkey.HotmailOtpAutoFetcher.preflight_seen_message_ids",
            return_value=({"old_id_0"}, ""),
        ),
        patch("src.security_2fa_passkey.HotmailOtpAutoFetcher.poll_tiktok_otp", return_value=fake_otp),
    ):
        res = run_account_security_action(
            sdk,
            action="enable-totp",
            credentials={
                "email": "test@hotmail.com",
                "password": "WrongOrUnsetPassword1!",
                "refresh_token": "rt_dummy",
                "client_id": "cid_dummy",
            },
        )
        assert res["success"] is False
        assert res["error_message"] != "error"
        assert "2031" in res["error_message"]

        send_req = next(r for r in captured if "/passport/email/send_code/" in r["url"])
        send_form = parse_qs(send_req["body"].decode("utf-8"))
        assert xor5_hex_decode(send_form["type"][0]) == "6"
        assert send_form["verify_ticket"] == ["unverified_missing_safe_tkt"]
        assert "email" not in send_form

        chk_req = next(r for r in captured if "/passport/email/check_code/" in r["url"])
        chk_form = parse_qs(chk_req["body"].decode("utf-8"))
        assert xor5_hex_decode(chk_form["type"][0]) == "6"
        assert xor5_hex_decode(chk_form["code"][0]) == "654321"
        assert chk_form["verify_ticket"] == ["unverified_missing_safe_tkt"]

        reg_req = next(r for r in captured if "/passport/totp/register/v2/" in r["url"])
        reg_form = parse_qs(reg_req["body"].decode("utf-8"))
        assert reg_form["verify_ticket"] == ["email_upgraded_tkt_88"]


def test_safe_verify_defaults_hotmail_client_id_snapshots_seen_ids_and_signals_expired_oauth() -> None:
    from unittest.mock import MagicMock, patch
    from urllib.parse import urlparse

    from src.client import ApiResponse
    from src.device_register import DeviceRegistrationResult
    from src.sdk import TikTokSDK
    from src.security_2fa_passkey import run_account_security_action

    sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
    sdk._sync_identity(
        DeviceRegistrationResult(
            device_id="7723570000000001111",
            install_id="7723570000000001112",
            cdid=sdk.profile.cdid,
            openudid=sdk.profile.openudid,
        )
    )
    sdk._x_tt_token = "0300f201_real_mobile_tok_3"
    sdk.client.import_cookies({"sessionid": "c" * 32, "passport_csrf_token": "csrf_03"})

    def _fake_exec(req: dict) -> ApiResponse:
        path = urlparse(req["url"]).path
        if path == "/passport/safe/two_step_verification/get_verification_list/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"two_step_verify_ways": []}})
        if path == "/passport/shark/safe_verify/verification_manage/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"safe": False, "ticket": "uv_03"}})
        if path == "/passport/account/verify/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "error", "data": {"description": "", "error_code": 3053}})
        if path == "/passport/email/send_code/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"error_code": 0}})
        raise AssertionError(f"unexpected path: {path}")

    dead_otp = MagicMock(
        success=False,
        otp_code="",
        error_message="Hotmail OTP reader error (TokenRefreshFailed): Microsoft rejected the refresh token or client id.",
    )
    with (
        patch.object(sdk.client, "execute", side_effect=_fake_exec),
        patch(
            "src.security_2fa_passkey.HotmailOtpAutoFetcher.preflight_seen_message_ids",
            return_value=({"msg_old_1"}, ""),
        ) as snap_mock,
        patch(
            "src.security_2fa_passkey.HotmailOtpAutoFetcher.poll_tiktok_otp",
            return_value=dead_otp,
        ) as poll_mock,
    ):
        res = run_account_security_action(
            sdk,
            action="enable-totp",
            credentials={
                "email": "user@hotmail.com",
                "password": "MailPassNotTikTokPass!",
                "refresh_token": "M.C555_expired_rt",
                "client_id": "",
            },
        )
        assert res["success"] is False
        assert res["error_message"] == "Token Hotmail đã hết hạn hoặc bị thu hồi"
        assert snap_mock.call_count == 1
        passed_cred = poll_mock.call_args.args[0]
        assert passed_cred.hotmail_client_id == "9e5f94bc-e8a4-4e73-b8be-63364c29d753"
        assert poll_mock.call_args.kwargs.get("seen_message_ids") == {"msg_old_1"}


def test_web_elevated_app_id_1459_session_fails_fast_without_wasting_safe_verify_or_hotmail() -> None:
    from unittest.mock import patch
    from urllib.parse import urlparse

    from src.client import ApiResponse
    from src.device_register import DeviceRegistrationResult
    from src.sdk import TikTokSDK
    from src.security_2fa_passkey import run_account_security_action

    sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
    sdk._sync_identity(
        DeviceRegistrationResult(
            device_id="7723085490240931342",
            install_id="7723085656352425741",
            cdid=sdk.profile.cdid,
            openudid=sdk.profile.openudid,
        )
    )
    sdk._x_tt_token = "0300_web_elevated_tok"
    sdk.client.import_cookies({"sessionid": "d" * 32, "passport_csrf_token": "csrf_web_1459"})
    called_paths: list[str] = []

    def _fake_exec(req: dict) -> ApiResponse:
        path = urlparse(req["url"]).path
        called_paths.append(path)
        if path == "/passport/safe/two_step_verification/get_verification_list/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "error", "data": {"description": "", "error_code": 3053}})
        if path == "/passport/auth/available_ways/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {}})
        if path == "/passport/account/info/v2/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {
                    "message": "success",
                    "data": {
                        "app_id": 1459,
                        "device_id": 0,
                        "email": "k***0@hotmail.com",
                        "connects": [],
                        "username": "ray1g0f1204",
                    },
                },
            )
        if path == "/passport/fido2/begin_user_registration/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "error", "data": {"description": "", "error_code": 7}})
        raise AssertionError(f"should not call {path} on app_id=1459 session")

    with patch.object(sdk.client, "execute", side_effect=_fake_exec):
        st = run_account_security_action(sdk, action="status", credentials={})
        assert st["success"] is True
        assert st["session_origin"] == "web_elevated"
        assert st["requires_mobile_native_login"] is True

        called_paths.clear()
        totp_res = run_account_security_action(
            sdk,
            action="enable-totp",
            credentials={"email": "k@hotmail.com", "refresh_token": "rt_1"},
        )
        assert totp_res["success"] is False
        assert totp_res["session_origin"] == "web_elevated"
        assert totp_res["requires_mobile_native_login"] is True
        assert "Đăng Nhập Điện Thoại Trực Tiếp" in totp_res["error_message"]
        assert "/passport/shark/safe_verify/verification_manage/" not in called_paths

        called_paths.clear()
        pk_res = run_account_security_action(
            sdk,
            action="enable-passkey",
            credentials={"email": "k@hotmail.com", "refresh_token": "rt_1"},
        )
        assert pk_res["success"] is False
        assert pk_res["session_origin"] == "web_elevated"
        assert pk_res["requires_mobile_native_login"] is True
        assert "Đăng Nhập Điện Thoại Trực Tiếp" in pk_res["error_message"]
        assert "/passport/shark/safe_verify/verification_manage/" not in called_paths


def test_enable_totp_from_empty_2sv_sends_two_ways_on_first_add_without_burning_single_use_ticket() -> None:
    from unittest.mock import patch
    from urllib.parse import parse_qs, urlparse

    from src.client import ApiResponse
    from src.device_register import DeviceRegistrationResult
    from src.sdk import TikTokSDK
    from src.security_2fa_passkey import run_account_security_action

    sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
    sdk._sync_identity(
        DeviceRegistrationResult(
            device_id="7723613734958335508",
            install_id="7723613734958335509",
            cdid=sdk.profile.cdid,
            openudid=sdk.profile.openudid,
        )
    )
    sdk._x_tt_token = "0300f201_real_mobile_tok_112"
    sdk.client.import_cookies({"sessionid": "e" * 32, "passport_csrf_token": "csrf_112"})

    used_add_tickets: set[str] = set()
    enabled = False
    add_calls: list[dict[str, list[str]]] = []

    def _fake_exec(req: dict) -> ApiResponse:
        nonlocal enabled
        path = urlparse(req["url"]).path
        if path == "/passport/safe/two_step_verification/get_verification_list/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {
                    "message": "success",
                    "data": {
                        "default_verify_way": "totp_verify" if enabled else "",
                        "two_step_verify_ways": [
                            {"verify_way": "pwd_verify", "is_available": enabled},
                            {"verify_way": "totp_verify", "is_available": enabled},
                        ],
                    },
                },
            )
        if path == "/passport/shark/safe_verify/verification_manage/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {"message": "success", "data": {"safe": False, "ticket": "sv_unverified_112"}},
            )
        if path == "/passport/account/verify/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {"message": "success", "data": {"ticket": "single_use_pwd_ticket_112"}},
            )
        if path == "/passport/totp/register/v2/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {"message": "success", "data": {"totp_secret": "JBSWY3DPEHPK3PXP"}},
            )
        if path == "/passport/totp/bind_verify/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"error_code": 0}})
        if path == "/passport/safe/two_step_verification/add_verification/":
            form = parse_qs(req["body"].decode("utf-8"))
            add_calls.append(form)
            tkt = form["verify_ticket"][0]
            if tkt in used_add_tickets:
                return ApiResponse(
                    200,
                    req["url"],
                    {},
                    b"{}",
                    {"message": "error", "data": {"error_code": 2027, "description": "ticket expired"}},
                )
            used_add_tickets.add(tkt)
            ways = [w for w in form["verify_way"][0].split(",") if w]
            if len(ways) < 2:
                return ApiResponse(
                    200,
                    req["url"],
                    {},
                    b"{}",
                    {"message": "error", "data": {"error_code": 7, "description": "invalid parameters"}},
                )
            enabled = True
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"default_verify_way": "totp_verify"}})
        if path == "/passport/auth/available_ways/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"has_pwd": True, "has_email": True}})
        if path == "/passport/account/info/v2/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"app_id": 1233, "connects": []}})
        raise AssertionError(f"unexpected path: {path}")

    with patch.object(sdk.client, "execute", side_effect=_fake_exec):
        res = run_account_security_action(
            sdk,
            action="enable-totp",
            credentials={"password": "ValidPassword112!"},
        )
        assert res["success"] is True, f"got error: {res}"
        assert len(add_calls) == 1
        assert add_calls[0]["verify_way"] == ["pwd_verify,totp_verify"]


def test_enable_totp_upgrades_safe_true_ticket_via_password_then_email_verify_on_code_7() -> None:
    from types import SimpleNamespace
    from urllib.parse import parse_qs, urlparse
    from src.device_register import DeviceRegistrationResult
    from src.sdk import TikTokSDK

    sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
    sdk._sync_identity(
        DeviceRegistrationResult(
            device_id="7723613797810325012",
            install_id="7723613802592175890",
            cdid=sdk.profile.cdid,
            openudid=sdk.profile.openudid,
        )
    )
    sdk._x_tt_token = "0300f201_real_mobile_tok_113"
    sdk.client.import_cookies({"sessionid": "f" * 32, "passport_csrf_token": "csrf_113"})

    reg_tickets: list[str] = []
    email_verify_forms: list[dict[str, list[str]]] = []
    add_forms: list[dict[str, list[str]]] = []
    enabled = False

    def _fake_exec(req: dict) -> ApiResponse:
        nonlocal enabled
        path = urlparse(req["url"]).path
        if path == "/passport/safe/two_step_verification/get_verification_list/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {
                    "message": "success",
                    "data": {
                        "default_verify_way": "totp_verify" if enabled else "",
                        "two_step_verify_ways": [
                            {"verify_way": "email_verify", "is_available": enabled},
                            {"verify_way": "totp_verify", "is_available": enabled},
                        ],
                    },
                },
            )
        if path == "/passport/shark/safe_verify/verification_manage/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {"message": "success", "data": {"safe": True, "ticket": "sv_safe_unverified_113"}},
            )
        if path == "/passport/account/verify/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {"message": "success", "data": {"ticket": "pwd_ticket_113"}},
            )
        if path == "/passport/email/send_code/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {"message": "success", "data": {"has_account": True}},
            )
        if path == "/passport/email/verify/":
            form = parse_qs(req["body"].decode("utf-8"))
            email_verify_forms.append(form)
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {"message": "success", "data": {"ticket": "email_verified_ticket_113"}},
            )
        if path == "/passport/totp/register/v2/":
            form = parse_qs(req["body"].decode("utf-8"))
            tkt = form["verify_ticket"][0]
            reg_tickets.append(tkt)
            if tkt != "email_verified_ticket_113":
                return ApiResponse(
                    200,
                    req["url"],
                    {"tt-ticket-guard-result": "0"},
                    b"{}",
                    {"message": "error", "data": {"error_code": 7, "description": ""}},
                )
            return ApiResponse(
                200,
                req["url"],
                {"tt-ticket-guard-result": "0"},
                b"{}",
                {"message": "success", "data": {"totp_secret": "JBSWY3DPEHPK3PXP"}},
            )
        if path == "/passport/totp/bind_verify/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"error_code": 0}})
        if path == "/passport/safe/two_step_verification/add_verification/":
            form = parse_qs(req["body"].decode("utf-8"))
            add_forms.append(form)
            enabled = True
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"default_verify_way": "totp_verify"}})
        if path == "/passport/auth/available_ways/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"has_pwd": True, "has_email": True}})
        if path == "/passport/account/info/v2/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"app_id": 1233, "connects": []}})
        raise AssertionError(f"unexpected path: {path}")

    with (
        patch.object(sdk.client, "execute", side_effect=_fake_exec),
        patch("src.security_2fa_passkey.HotmailOtpAutoFetcher") as mock_fetcher_cls,
    ):
        inst = mock_fetcher_cls.return_value
        inst.preflight_seen_message_ids.return_value = (set(), "")
        inst.poll_tiktok_otp.return_value = SimpleNamespace(success=True, otp_code="654321", error_message="")

        res = run_account_security_action(
            sdk,
            action="enable-totp",
            credentials={
                "password": "ValidPassword113!",
                "email": "test113@hotmail.com",
                "refresh_token": "M.C555_test_refresh_token",
            },
        )
        assert res["success"] is True, f"got error: {res}"
        assert reg_tickets == [
            "sv_safe_unverified_113",
            "pwd_ticket_113",
            "email_verified_ticket_113",
        ]
        assert len(email_verify_forms) == 1
        assert add_forms[0]["verify_way"] == ["email_verify,totp_verify"]


def test_enable_totp_fails_closed_on_3103_newly_logged_in_device_cooldown() -> None:
    from urllib.parse import urlparse
    from src.device_register import DeviceRegistrationResult
    from src.sdk import TikTokSDK

    sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
    sdk._sync_identity(
        DeviceRegistrationResult(
            device_id="7723613797810325012",
            install_id="7723613802592175890",
            cdid=sdk.profile.cdid,
            openudid=sdk.profile.openudid,
        )
    )
    sdk._x_tt_token = "0300f201_real_mobile_tok_113"
    sdk.client.import_cookies({"sessionid": "f" * 32})
    called_paths: list[str] = []

    def _fake_exec(req: dict) -> ApiResponse:
        path = urlparse(req["url"]).path
        called_paths.append(path)
        if path == "/passport/safe/two_step_verification/get_verification_list/":
            return ApiResponse(200, req["url"], {}, b"{}", {"message": "success", "data": {"two_step_verify_ways": []}})
        if path == "/passport/shark/safe_verify/verification_manage/":
            return ApiResponse(
                200,
                req["url"],
                {},
                b"{}",
                {
                    "message": "error",
                    "data": {
                        "error_code": 3103,
                        "description": "Settings cannot be changed for security reasons, please try again later",
                    },
                },
            )
        raise AssertionError(f"must fail-closed on 3103 without calling {path}")

    with patch.object(sdk.client, "execute", side_effect=_fake_exec):
        res = run_account_security_action(
            sdk,
            action="enable-totp",
            credentials={"password": "ValidPassword113!", "email": "test@hotmail.com", "refresh_token": "rt"},
        )
        assert res["success"] is False
        assert "3103" in res["error_message"]
        assert "/passport/totp/register/v2/" not in called_paths


