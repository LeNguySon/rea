from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .api_catalog import xor5_hex_encode
from .feature_suites import (
    DualCredentialMode,
    HotmailOtpAutoFetcher,
    ParsedLoginCredential,
    generate_totp_code,
)

_TIKTOK_ANDROID_PACKAGE = "com.zhiliaoapp.musically"
_TIKTOK_ANDROID_APK_KEY_HASH_ORIGIN = (
    "android:apk-key-hash:kEGAPpG8uBS0tDmftchakWQLdV5ei6doE4FL9M8qtbo"
)
_P256_SPKI_DER_PREFIX = base64.b64decode("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE")

_PLATFORM_LABEL_MAP: dict[str, str] = {
    "google": "Google",
    "facebook": "Facebook",
    "fb": "Facebook",
    "apple": "Apple",
    "instagram": "Instagram",
    "ins": "Instagram",
    "youtube": "YouTube",
    "yt": "YouTube",
    "twitter": "X (Twitter)",
    "x": "X (Twitter)",
    "line": "Line",
    "kakao": "Kakao",
    "kakaotalk": "Kakao",
}

_CANONICAL_2SV_WAY_MAP: dict[str, str] = {
    "totp": "totp_verify",
    "totp_verify": "totp_verify",
    "authenticator": "totp_verify",
    "email": "email_verify",
    "email_verify": "email_verify",
    "mail": "email_verify",
    "sms": "mobile_sms_verify",
    "mobile": "mobile_sms_verify",
    "mobile_sms": "mobile_sms_verify",
    "mobile_sms_verify": "mobile_sms_verify",
    "pwd": "pwd_verify",
    "password": "pwd_verify",
    "pwd_verify": "pwd_verify",
}


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _normalize_challenge_b64url(raw_val: Any) -> str:
    if isinstance(raw_val, bytes):
        return _b64url_encode(raw_val)
    text = str(raw_val or "").strip()
    if not text:
        raise ValueError("Missing WebAuthn challenge from TikTok FIDO2 options")
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    try:
        decoded = base64.urlsafe_b64decode(text + pad)
        return _b64url_encode(decoded)
    except Exception:
        return _b64url_encode(text.encode("utf-8"))


def _cbor_uint_header(major: int, value: int) -> bytes:
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value <= 0xFF:
        return bytes([prefix | 24, value])
    if value <= 0xFFFF:
        return bytes([prefix | 25]) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes([prefix | 26]) + value.to_bytes(4, "big")
    return bytes([prefix | 27]) + value.to_bytes(8, "big")


def _cbor_encode(value: Any) -> bytes:
    if isinstance(value, bool):
        return bytes([0xF5 if value else 0xF4])
    if isinstance(value, int):
        if value >= 0:
            return _cbor_uint_header(0, value)
        return _cbor_uint_header(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_uint_header(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _cbor_uint_header(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        body = b"".join(_cbor_encode(item) for item in value)
        return _cbor_uint_header(4, len(value)) + body
    if isinstance(value, dict):
        encoded_pairs = [(_cbor_encode(k), _cbor_encode(v)) for k, v in value.items()]
        encoded_pairs.sort(key=lambda pair: (len(pair[0]), pair[0]))
        body = b"".join(k_b + v_b for k_b, v_b in encoded_pairs)
        return _cbor_uint_header(5, len(encoded_pairs)) + body
    raise TypeError(f"Unsupported CBOR value type: {type(value).__name__}")


def _unwrap_public_key_options(options: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(options, dict):
        return {}
    for key in ("public_key_options", "publicKey", "public_key", "options"):
        sub = options.get(key)
        if isinstance(sub, dict) and sub:
            return sub
    return options


def build_webauthn_registration_attestation(
    public_key_options: dict[str, Any],
    *,
    device_label: str = "",
) -> tuple[dict[str, Any], dict[str, Any]]:
    opts = _unwrap_public_key_options(public_key_options)
    challenge_b64 = _normalize_challenge_b64url(opts.get("challenge"))
    rp_obj = opts.get("rp") if isinstance(opts.get("rp"), dict) else {}
    rp_id = str(rp_obj.get("id") or opts.get("rpId") or opts.get("rp_id") or "tiktok.com").strip()
    user_obj = opts.get("user") if isinstance(opts.get("user"), dict) else {}
    user_handle = str(user_obj.get("id") or opts.get("user_id") or "").strip()

    priv_key = ec.generate_private_key(ec.SECP256R1())
    priv_nums = priv_key.private_numbers()
    priv_hex = f"{priv_nums.private_value:064x}"
    x_bytes = priv_nums.public_numbers.x.to_bytes(32, "big")
    y_bytes = priv_nums.public_numbers.y.to_bytes(32, "big")

    cred_id_bytes = secrets.token_bytes(32)
    cred_id_b64 = _b64url_encode(cred_id_bytes)
    cose_pub = _cbor_encode({1: 2, 3: -7, -1: 1, -2: x_bytes, -3: y_bytes})
    spki_pub = _P256_SPKI_DER_PREFIX + x_bytes + y_bytes

    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    flags = bytes([0x45])
    sign_count_bytes = (0).to_bytes(4, "big")
    aaguid = b"\x00" * 16
    cred_len = len(cred_id_bytes).to_bytes(2, "big")
    auth_data = rp_hash + flags + sign_count_bytes + aaguid + cred_len + cred_id_bytes + cose_pub
    attestation_object = _cbor_encode(
        {
            "fmt": "none",
            "attStmt": {},
            "authData": auth_data,
        }
    )
    client_data_bytes = json.dumps(
        {
            "type": "webauthn.create",
            "challenge": challenge_b64,
            "origin": _TIKTOK_ANDROID_APK_KEY_HASH_ORIGIN,
            "androidPackageName": _TIKTOK_ANDROID_PACKAGE,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    clean_label = str(device_label or "").strip() or "Android Device"
    cred_bundle = {
        "credential_id": cred_id_b64,
        "private_key_hex": priv_hex,
        "rp_id": rp_id,
        "user_handle": user_handle,
        "device_label": clean_label,
        "sign_count": 0,
        "created_at": int(time.time()),
    }
    reg_payload = {
        "id": cred_id_b64,
        "rawId": cred_id_b64,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "clientExtensionResults": {},
        "response": {
            "attestationObject": _b64url_encode(attestation_object),
            "authenticatorData": _b64url_encode(auth_data),
            "clientDataJSON": _b64url_encode(client_data_bytes),
            "publicKey": _b64url_encode(spki_pub),
            "publicKeyAlgorithm": -7,
            "transports": ["internal", "hybrid"],
        },
    }
    return cred_bundle, reg_payload


def build_webauthn_login_assertion(
    public_key_options: dict[str, Any],
    cred_bundle: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    if not isinstance(cred_bundle, dict):
        raise ValueError("Missing saved Passkey credential bundle")
    cred_id = str(cred_bundle.get("credential_id") or "").strip()
    priv_hex = str(cred_bundle.get("private_key_hex") or "").strip()
    if not cred_id or len(priv_hex) != 64:
        raise ValueError("Invalid saved Passkey credential bundle")

    opts = _unwrap_public_key_options(public_key_options)
    challenge_b64 = _normalize_challenge_b64url(opts.get("challenge"))
    rp_obj = opts.get("rp") if isinstance(opts.get("rp"), dict) else {}
    rp_id = str(
        opts.get("rpId")
        or opts.get("rp_id")
        or rp_obj.get("id")
        or cred_bundle.get("rp_id")
        or "tiktok.com"
    ).strip()
    next_count = max(1, int(cred_bundle.get("sign_count") or 0) + 1)

    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    auth_data = rp_hash + bytes([0x05]) + next_count.to_bytes(4, "big")
    client_data_bytes = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": _TIKTOK_ANDROID_APK_KEY_HASH_ORIGIN,
            "androidPackageName": _TIKTOK_ANDROID_PACKAGE,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    priv_key = ec.derive_private_key(int(priv_hex, 16), ec.SECP256R1())
    signed_data = auth_data + hashlib.sha256(client_data_bytes).digest()
    sig_der = priv_key.sign(signed_data, ec.ECDSA(hashes.SHA256()))

    updated_bundle = dict(cred_bundle)
    updated_bundle["sign_count"] = next_count
    user_handle = str(cred_bundle.get("user_handle") or "").strip()
    resp_obj: dict[str, Any] = {
        "authenticatorData": _b64url_encode(auth_data),
        "clientDataJSON": _b64url_encode(client_data_bytes),
        "signature": _b64url_encode(sig_der),
    }
    if user_handle:
        resp_obj["userHandle"] = user_handle

    assertion = {
        "id": cred_id,
        "rawId": cred_id,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "clientExtensionResults": {},
        "response": resp_obj,
    }
    return updated_bundle, assertion


def extract_linked_socials_from_account_info(info_data: dict[str, Any]) -> list[dict[str, str]]:
    if not isinstance(info_data, dict):
        return []
    connects = info_data.get("connects")
    if not isinstance(connects, list):
        return []
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for entry in connects:
        if not isinstance(entry, dict):
            continue
        raw_plat = str(entry.get("platform") or entry.get("name") or "").strip().lower()
        if not raw_plat:
            continue
        platform = _PLATFORM_LABEL_MAP.get(raw_plat, "Khác")
        handle = str(
            entry.get("platform_screen_name")
            or entry.get("screen_name")
            or entry.get("email")
            or entry.get("platform_uid")
            or raw_plat
        ).strip()
        if not handle:
            continue
        dedup_key = (platform, handle.lower())
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        out.append(
            {
                "platform": platform,
                "handle": handle,
                "note": "Đồng bộ từ TikTok",
            }
        )
    return out


def _extract_ways(inner: dict[str, Any], *, include_twosv_booleans: bool = False) -> list[str]:
    result: list[str] = []
    ways_raw = inner.get("verify_ways") or inner.get("two_step_verify_ways") or inner.get("ways") or []
    if isinstance(ways_raw, str):
        result.extend(w.strip().lower() for w in ways_raw.split(",") if w.strip())
    elif isinstance(ways_raw, list):
        for item in ways_raw:
            if isinstance(item, str) and item.strip():
                result.append(item.strip().lower())
            elif isinstance(item, dict):
                name = str(item.get("verify_way") or item.get("name") or item.get("type") or "").strip().lower()
                is_on = item.get("is_available", item.get("enabled", True))
                if name and is_on:
                    result.append(name)
    if include_twosv_booleans:
        for flag_key, way_name in (
            ("has_email", "email_verify"),
            ("has_mobile", "mobile_sms_verify"),
            ("has_pwd", "pwd_verify"),
            ("has_oauth", "oauth_verify"),
        ):
            if inner.get(flag_key) is True and way_name not in result:
                result.append(way_name)
    return result


def _canonicalize_2sv_ways_for_add(existing_ways: list[str], new_way: str) -> list[str]:
    ordered: list[str] = []
    for raw in (*existing_ways, new_way):
        mapped = _CANONICAL_2SV_WAY_MAP.get(str(raw or "").strip().lower(), "")
        if mapped and mapped not in ordered:
            ordered.append(mapped)
    return ordered or ["totp_verify"]


_DEFAULT_HOTMAIL_OAUTH_CLIENT_ID = "9e5f94bc-e8a4-4e73-b8be-63364c29d753"
_HOTMAIL_TOKEN_EXPIRED_MARKERS = (
    "invalid_grant",
    "tokenrefreshfailed",
    "rejected the refresh token",
    "token refresh failed",
    "aadsts",
    "invalid_client",
    "empty refresh_token",
    "http 400",
    "http 401",
    "no mailbox scope",
    "xoauth2",
    "authenticate failed",
    "unauthorized",
    "credentials incomplete",
    "expired",
    "revoked",
    "missing hotmail oauth2",
)


def _is_hotmail_token_expired_error(raw_err: str) -> bool:
    low = str(raw_err or "").strip().lower()
    return bool(low) and any(m in low for m in _HOTMAIL_TOKEN_EXPIRED_MARKERS)


def _classify_hotmail_otp_failure(raw_err: str) -> str:
    if _is_hotmail_token_expired_error(raw_err):
        return "Token Hotmail đã hết hạn hoặc bị thu hồi"
    return "Không lấy được mã OTP xác minh từ hộp thư kịp thời"


def _is_truthy_safe_flag(val: Any) -> bool:
    return val is True or (isinstance(val, str) and val.strip().lower() == "true")


def _fmt_step_err(default_vi: str, msg: str, code: int) -> str:
    if msg and msg != default_vi and not msg.startswith(default_vi):
        base = f"{default_vi} — {msg}"
    else:
        base = msg or default_vi
    if code and str(code) not in base:
        return f"{base} (mã {code})"
    return base


def _resp_inner_and_err(sdk: Any, resp: Any) -> tuple[dict[str, Any], int, str]:
    sdk._harvest_response_security_keys(resp)
    raw = resp.json_data if isinstance(resp.json_data, dict) else {}
    inner = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    err_code = int(inner.get("error_code") or raw.get("error_code") or 0)
    desc = str(inner.get("description") or "").strip()
    raw_msg = str(raw.get("message") or "").strip()
    if raw_msg.lower() in ("success", "error"):
        raw_msg = ""
    err_msg = desc or raw_msg or str(getattr(resp, "error", "") or "").strip()
    if err_msg.lower() in ("success", "error"):
        err_msg = ""
    return inner, err_code, err_msg


_BROWSER_SESSION_NEEDS_NATIVE_LOGIN_MSG = (
    "Hồ sơ đang dùng phiên trình duyệt — hãy Đăng Nhập Điện Thoại Trực Tiếp trước khi bật 2FA hoặc Passkey"
)


def _session_origin_from_account_info(inner_info: dict[str, Any], code_list: int = 0) -> tuple[str, bool]:
    try:
        app_id = int(inner_info.get("app_id") or 0)
    except (TypeError, ValueError):
        app_id = 0
    if app_id == 1459 or (app_id == 0 and code_list == 3053):
        return "web_elevated", True
    if app_id == 1233:
        return "mobile_native", False
    return "", False


def _collect_remote_security_snapshot(sdk: Any) -> dict[str, Any]:
    enabled_ways: list[str] = []
    available_ways: list[str] = []
    linked_socials: list[dict[str, str]] = []
    email_masked = ""
    mobile_masked = ""
    has_passkey_server = False
    first_err = ""
    any_ok = False
    session_origin = ""
    requires_native = False

    resp_list = sdk.call_catalog("passport_2fa_get_list")
    inner_list, code_list, msg_list = _resp_inner_and_err(sdk, resp_list)
    if resp_list.status_code == 200 and code_list == 0:
        any_ok = True
        enabled_ways = _extract_ways(inner_list)
        if bool(inner_list.get("is_passkey_signup_account")):
            has_passkey_server = True
    elif msg_list and not first_err:
        first_err = msg_list

    resp_ways = sdk.call_catalog("passport_2fa_available_ways")
    inner_ways, code_ways, msg_ways = _resp_inner_and_err(sdk, resp_ways)
    if resp_ways.status_code == 200 and code_ways == 0:
        any_ok = True
        available_ways = _extract_ways(inner_ways, include_twosv_booleans=True)
        email_masked = str(inner_ways.get("email") or "").strip()
        mobile_masked = str(inner_ways.get("mobile") or "").strip()
        if bool(
            inner_ways.get("has_passkey")
            or inner_ways.get("has_fido2")
            or inner_ways.get("is_passkey_signup_account")
        ):
            has_passkey_server = True
    elif msg_ways and not first_err:
        first_err = msg_ways

    resp_info = sdk.call_catalog("passport_account_info_v2")
    inner_info, code_info, msg_info = _resp_inner_and_err(sdk, resp_info)
    if resp_info.status_code == 200 and code_info == 0:
        any_ok = True
        session_origin, requires_native = _session_origin_from_account_info(inner_info, code_list)
        linked_socials = extract_linked_socials_from_account_info(inner_info)
        email_masked = str(inner_info.get("email") or email_masked or "").strip()
        mobile_masked = str(inner_info.get("mobile") or mobile_masked or "").strip()
        if bool(
            inner_info.get("has_passkey")
            or inner_info.get("passkey_enabled")
            or inner_info.get("is_passkey_signup_account")
        ):
            has_passkey_server = True
    elif code_list == 3053:
        session_origin, requires_native = "web_elevated", True
    elif msg_info and not first_err:
        first_err = msg_info

    for way in (*enabled_ways, *available_ways):
        if "passkey" in way or "fido" in way:
            has_passkey_server = True

    out: dict[str, Any] = {
        "success": any_ok,
        "enabled_ways": sorted(set(enabled_ways)),
        "available_ways": sorted(set(available_ways)),
        "has_passkey_on_server": has_passkey_server,
        "linked_socials": linked_socials,
        "email_masked": email_masked,
        "mobile_masked": mobile_masked,
        "requires_mobile_native_login": requires_native,
        "error_message": "" if any_ok else (first_err or "Không đọc được trạng thái bảo mật từ TikTok"),
    }
    if session_origin:
        out["session_origin"] = session_origin
    return out


def _ensure_sdk_ticket_guard(sdk: Any) -> None:
    from .remote_mobile_signer import is_cloud_mobile_signing_enabled

    if (
        not getattr(sdk, "_ts_sign", "")
        and hasattr(sdk, "ensure_ticket_guard_ready")
        and (getattr(sdk, "store", None) is not None or is_cloud_mobile_signing_enabled())
    ):
        setattr(sdk, "_ticket_guard_ts_refreshed", False)
        sdk.ensure_ticket_guard_ready("account_security")


def _extract_safe_verify_ticket(inner: dict[str, Any]) -> str:
    return str(
        inner.get("verify_ticket")
        or inner.get("ticket")
        or inner.get("safe_verify_ticket")
        or inner.get("passport_ticket")
        or ""
    ).strip()


def _acquire_safe_verify_ticket_with_way(
    sdk: Any,
    credentials: dict[str, Any],
    *,
    proxy_url: str | None = None,
    force_verify: bool = False,
) -> tuple[str, str, str]:
    explicit = str(credentials.get("verify_ticket") or "").strip()
    if explicit:
        return explicit, "", ""

    _ensure_sdk_ticket_guard(sdk)
    unverified_ticket = ""
    resp_sv = sdk.call_catalog("passport_shark_safe_verify_manage")
    inner_sv, code_sv, msg_sv = _resp_inner_and_err(sdk, resp_sv)
    sv_ticket = _extract_safe_verify_ticket(inner_sv)
    if code_sv == 3103 and not sv_ticket:
        return (
            "",
            "",
            "TikTok tạm khóa thay đổi cài đặt bảo mật trên thiết bị vừa đăng nhập mới — vui lòng thử lại sau (mã 3103)",
        )
    if resp_sv.status_code == 200 and code_sv in (0, 2029) and sv_ticket:
        if not force_verify and code_sv == 0 and _is_truthy_safe_flag(inner_sv.get("safe")):
            return sv_ticket, "", ""
        unverified_ticket = sv_ticket
    else:
        _ensure_sdk_ticket_guard(sdk)
        resp_sv1 = sdk.call_catalog(
            "passport_shark_safe_verify",
            payload={"scene": "", "target": "two_step_verification"},
        )
        inner_sv1, code_sv1, msg_sv1 = _resp_inner_and_err(sdk, resp_sv1)
        sv1_ticket = _extract_safe_verify_ticket(inner_sv1)
        if code_sv1 == 3103 and not sv1_ticket:
            return (
                "",
                "",
                "TikTok tạm khóa thay đổi cài đặt bảo mật trên thiết bị vừa đăng nhập mới — vui lòng thử lại sau (mã 3103)",
            )
        if resp_sv1.status_code == 200 and code_sv1 in (0, 2029) and sv1_ticket:
            if not force_verify and code_sv1 == 0 and _is_truthy_safe_flag(inner_sv1.get("safe")):
                return sv1_ticket, "", ""
            unverified_ticket = sv1_ticket
        elif code_sv or code_sv1:
            msg_sv = _fmt_step_err(
                "Không khởi tạo được phiên xác minh bảo mật TikTok",
                msg_sv or msg_sv1,
                code_sv or code_sv1,
            )

    password = str(credentials.get("password") or "").strip()
    pw_err = ""
    pw_code = 0
    if password:
        _ensure_sdk_ticket_guard(sdk)
        pw_payload: dict[str, str] = {
            "password": xor5_hex_encode(password),
            "mix_mode": "1",
        }
        if unverified_ticket:
            pw_payload["verify_ticket"] = unverified_ticket
        resp_pw = sdk.call_catalog("passport_account_verify", payload=pw_payload)
        inner_pw, code_pw, msg_pw = _resp_inner_and_err(sdk, resp_pw)
        ticket = _extract_safe_verify_ticket(inner_pw)
        if (resp_pw.status_code != 200 or code_pw != 0 or not ticket) and "verify_ticket" in pw_payload:
            pw_plain = {k: v for k, v in pw_payload.items() if k != "verify_ticket"}
            resp_pw = sdk.call_catalog("passport_account_verify", payload=pw_plain)
            inner_pw, code_pw, msg_pw = _resp_inner_and_err(sdk, resp_pw)
            ticket = _extract_safe_verify_ticket(inner_pw)
        if resp_pw.status_code == 200 and code_pw == 0 and ticket:
            return ticket, "pwd_verify", ""
        pw_code = code_pw
        pw_err = _fmt_step_err("Xác minh mật khẩu chủ tài khoản thất bại", msg_pw, code_pw)

    email = str(credentials.get("email") or "").strip()
    email_pw = str(credentials.get("email_password") or "").strip()
    refresh_tok = str(credentials.get("refresh_token") or "").strip()
    client_id = str(credentials.get("client_id") or "").strip() or (
        _DEFAULT_HOTMAIL_OAUTH_CLIENT_ID if refresh_tok else ""
    )
    email_err = ""
    if email and (email_pw or refresh_tok):
        cred = ParsedLoginCredential(
            login_mode=DualCredentialMode.HOTMAIL_OTP,
            username=email,
            password="",
            hotmail_email=email,
            hotmail_password=email_pw,
            hotmail_refresh_token=refresh_tok,
            hotmail_client_id=client_id,
        )
        fetcher = HotmailOtpAutoFetcher(proxy_url=proxy_url)
        seen_ids, preflight_err = fetcher.preflight_seen_message_ids(cred, proxy_url=proxy_url)
        if _is_hotmail_token_expired_error(preflight_err):
            email_err = "Token Hotmail đã hết hạn hoặc bị thu hồi"
        else:
            _ensure_sdk_ticket_guard(sdk)
            send_ts = time.time()
            send_payload: dict[str, str] = {
                "type": xor5_hex_encode("6"),
                "email_theme": "0",
                "mix_mode": "1",
                "fixed_mix_mode": "1",
            }
            if unverified_ticket:
                send_payload["verify_ticket"] = unverified_ticket
            else:
                send_payload["email"] = xor5_hex_encode(email)
            resp_send = sdk.call_catalog("passport_email_send_code", payload=send_payload)
            _, code_send, msg_send = _resp_inner_and_err(sdk, resp_send)
            if (resp_send.status_code != 200 or code_send != 0) and unverified_ticket:
                _ensure_sdk_ticket_guard(sdk)
                fallback_send = {
                    "email": xor5_hex_encode(email),
                    "type": xor5_hex_encode("6"),
                    "email_theme": "0",
                    "mix_mode": "1",
                }
                resp_send = sdk.call_catalog("passport_email_send_code", payload=fallback_send)
                _, code_send, msg_send = _resp_inner_and_err(sdk, resp_send)
            if resp_send.status_code == 200 and code_send == 0:
                otp_res = fetcher.poll_tiktok_otp(
                    cred,
                    seen_message_ids=seen_ids,
                    since_epoch_sec=send_ts,
                    timeout_sec=35.0,
                )
                if otp_res.success and otp_res.otp_code:
                    _ensure_sdk_ticket_guard(sdk)
                    ver_payload: dict[str, str] = {
                        "code": xor5_hex_encode(otp_res.otp_code),
                        "type": xor5_hex_encode("6"),
                        "mix_mode": "1",
                    }
                    if unverified_ticket:
                        ver_payload["verify_ticket"] = unverified_ticket
                    resp_ver = sdk.call_catalog("passport_email_verify", payload=ver_payload)
                    inner_ver, code_ver, msg_ver = _resp_inner_and_err(sdk, resp_ver)
                    ticket = _extract_safe_verify_ticket(inner_ver)
                    if (resp_ver.status_code != 200 or code_ver != 0 or not ticket) and "verify_ticket" in ver_payload:
                        _ensure_sdk_ticket_guard(sdk)
                        plain_ver = {k: v for k, v in ver_payload.items() if k != "verify_ticket"}
                        resp_ver = sdk.call_catalog("passport_email_verify", payload=plain_ver)
                        inner_ver, code_ver, msg_ver = _resp_inner_and_err(sdk, resp_ver)
                        ticket = _extract_safe_verify_ticket(inner_ver)
                    if resp_ver.status_code != 200 or code_ver != 0 or not ticket:
                        _ensure_sdk_ticket_guard(sdk)
                        chk_payload: dict[str, str] = {
                            "email": "" if unverified_ticket else xor5_hex_encode(email),
                            "code": xor5_hex_encode(otp_res.otp_code),
                            "type": xor5_hex_encode("6"),
                            "mix_mode": "1",
                            "fixed_mix_mode": "1",
                        }
                        if unverified_ticket:
                            chk_payload["verify_ticket"] = unverified_ticket
                        resp_chk = sdk.call_catalog("passport_email_check_code", payload=chk_payload)
                        inner_chk, code_chk, msg_chk = _resp_inner_and_err(sdk, resp_chk)
                        ticket = _extract_safe_verify_ticket(inner_chk)
                        if resp_chk.status_code == 200 and code_chk == 0 and ticket:
                            return ticket, "email_verify", ""
                        email_err = _fmt_step_err(
                            "Xác nhận mã OTP email thất bại",
                            msg_ver or msg_chk,
                            code_ver or code_chk,
                        )
                    else:
                        return ticket, "email_verify", ""
                else:
                    email_err = _classify_hotmail_otp_failure(getattr(otp_res, "error_message", ""))
            else:
                email_err = _fmt_step_err("TikTok từ chối gửi mã OTP xác minh qua email", msg_send, code_send)

    if not password and not (email and (email_pw or refresh_tok)) and unverified_ticket:
        if inner_sv.get("safe") is None:
            return unverified_ticket, "", ""

    if email_err and (not pw_err or pw_code == 3053 or "Token Hotmail" in email_err):
        return "", "", email_err
    if email_err and pw_err:
        return "", "", f"{pw_err}; {email_err}"
    if email_err:
        return "", "", email_err
    if pw_err:
        return "", "", pw_err
    if msg_sv:
        return "", "", msg_sv
    return "", "", "TikTok yêu cầu xác minh chủ tài khoản (cần phiên điện thoại hợp lệ kèm Email nhận OTP hoặc mật khẩu)"


def _acquire_safe_verify_ticket(
    sdk: Any,
    credentials: dict[str, Any],
    *,
    proxy_url: str | None = None,
    force_verify: bool = False,
) -> tuple[str, str]:
    tkt, _way, err = _acquire_safe_verify_ticket_with_way(
        sdk,
        credentials,
        proxy_url=proxy_url,
        force_verify=force_verify,
    )
    return tkt, err


def run_account_security_action(
    sdk: Any,
    *,
    action: str,
    credentials: dict[str, Any],
    proxy_url: str | None = None,
) -> dict[str, Any]:
    act = str(action or "status").strip().lower()
    if act == "status":
        snap = _collect_remote_security_snapshot(sdk)
        snap["action"] = "status"
        return snap

    if act == "enable-totp":
        resp_pre = sdk.call_catalog("passport_2fa_get_list")
        inner_pre, code_pre, _ = _resp_inner_and_err(sdk, resp_pre)
        if code_pre == 3053:
            return {
                "success": False,
                "action": "enable-totp",
                "session_origin": "web_elevated",
                "requires_mobile_native_login": True,
                "error_message": _BROWSER_SESSION_NEEDS_NATIVE_LOGIN_MSG,
            }
        pre_ways = _extract_ways(inner_pre) if (resp_pre.status_code == 200 and code_pre == 0) else []
        pre_default = str(inner_pre.get("default_verify_way") or "").strip() if code_pre == 0 else ""
        if "default_verify_way" in inner_pre and not pre_default:
            pre_ways = []

        verify_ticket, verified_way, ticket_err = _acquire_safe_verify_ticket_with_way(
            sdk,
            credentials,
            proxy_url=proxy_url,
        )
        if not verify_ticket:
            return {
                "success": False,
                "action": "enable-totp",
                "error_message": ticket_err,
            }
        _ensure_sdk_ticket_guard(sdk)
        reg_payload = {
            "aid": str(sdk.client.aid),
            "device_id": str(getattr(sdk, "device_id", "") or "0"),
            "verify_ticket": verify_ticket,
        }
        resp_reg = sdk.call_catalog("passport_totp_register_v2", payload=reg_payload)
        inner_reg, code_reg, msg_reg = _resp_inner_and_err(sdk, resp_reg)
        has_pwd_cred = bool(str(credentials.get("password") or "").strip())
        has_email_cred = bool(
            str(credentials.get("email") or "").strip()
            and (
                str(credentials.get("email_password") or "").strip()
                or str(credentials.get("refresh_token") or "").strip()
            )
        )
        upgrade_err = ""
        if code_reg in (7, 1105, 2029, 2046) and verified_way == "" and has_pwd_cred:
            pwd_only_creds = {"password": credentials["password"]}
            pw_ticket, pw_way, pw_up_err = _acquire_safe_verify_ticket_with_way(
                sdk,
                pwd_only_creds,
                proxy_url=proxy_url,
                force_verify=True,
            )
            if pw_ticket:
                verify_ticket = pw_ticket
                verified_way = pw_way or "pwd_verify"
                _ensure_sdk_ticket_guard(sdk)
                reg_payload["verify_ticket"] = verify_ticket
                resp_reg = sdk.call_catalog("passport_totp_register_v2", payload=reg_payload)
                inner_reg, code_reg, msg_reg = _resp_inner_and_err(sdk, resp_reg)
            elif pw_up_err:
                upgrade_err = pw_up_err
        if code_reg in (7, 1105, 2029, 2046) and verified_way != "email_verify" and has_email_cred:
            email_only_creds = {k: v for k, v in credentials.items() if k != "password"}
            em_ticket, em_way, em_up_err = _acquire_safe_verify_ticket_with_way(
                sdk,
                email_only_creds,
                proxy_url=proxy_url,
                force_verify=True,
            )
            if em_ticket:
                verify_ticket = em_ticket
                verified_way = em_way or "email_verify"
                _ensure_sdk_ticket_guard(sdk)
                reg_payload["verify_ticket"] = verify_ticket
                resp_reg = sdk.call_catalog("passport_totp_register_v2", payload=reg_payload)
                inner_reg, code_reg, msg_reg = _resp_inner_and_err(sdk, resp_reg)
            elif em_up_err:
                upgrade_err = em_up_err
        if code_reg != 0 and "Token Hotmail đã hết hạn" in upgrade_err:
            return {
                "success": False,
                "action": "enable-totp",
                "error_message": upgrade_err,
            }
        if code_reg == 1366:
            _ensure_sdk_ticket_guard(sdk)
            resp_reg = sdk.call_catalog("passport_totp_update", payload=reg_payload)
            inner_reg, code_reg, msg_reg = _resp_inner_and_err(sdk, resp_reg)
        totp_secret = str(
            inner_reg.get("totp_secret")
            or inner_reg.get("secret")
            or inner_reg.get("key_uri_secret")
            or ""
        ).strip()
        if not totp_secret:
            key_uri = str(inner_reg.get("totp_key_uri") or inner_reg.get("key_uri") or "").strip()
            if "secret=" in key_uri:
                from urllib.parse import parse_qs, urlparse

                totp_secret = str(parse_qs(urlparse(key_uri).query).get("secret", [""])[0] or "").strip()
        if resp_reg.status_code != 200 or code_reg != 0 or not totp_secret:
            low_h = {k.lower(): str(v).strip() for k, v in (getattr(resp_reg, "headers", {}) or {}).items()}
            tg_res = low_h.get("tt-ticket-guard-result", "")
            if tg_res and tg_res != "0":
                return {
                    "success": False,
                    "action": "enable-totp",
                    "requires_mobile_native_login": True,
                    "error_message": "Khoá xác thực phiên thiết bị chưa đồng bộ — hãy bấm Đăng Nhập Điện Thoại Trực Tiếp lại 1 lần trước khi bật 2FA",
                }
            return {
                "success": False,
                "action": "enable-totp",
                "error_message": _fmt_step_err(
                    "TikTok không cấp được khoá 2FA mới cho tài khoản này",
                    msg_reg,
                    code_reg,
                ),
            }
        _ensure_sdk_ticket_guard(sdk)
        totp_code = generate_totp_code(totp_secret)
        resp_bind = sdk.call_catalog(
            "passport_totp_bind_verify",
            payload={
                "aid": str(sdk.client.aid),
                "code": totp_code,
            },
        )
        inner_bind, code_bind, msg_bind = _resp_inner_and_err(sdk, resp_bind)
        if resp_bind.status_code != 200 or code_bind != 0:
            return {
                "success": False,
                "action": "enable-totp",
                "error_message": _fmt_step_err(
                    "Không xác nhận được mã 2FA 6 số với TikTok",
                    msg_bind,
                    code_bind,
                ),
            }
        bind_ticket = str(inner_bind.get("verify_ticket") or inner_bind.get("ticket") or verify_ticket).strip()
        seed_ways = list(pre_ways)
        if not seed_ways:
            companion = verified_way
            if not companion:
                if str(credentials.get("password") or "").strip():
                    companion = "pwd_verify"
                elif str(credentials.get("email") or "").strip():
                    companion = "email_verify"
            if companion:
                seed_ways = [companion]
        ways_for_add = _canonicalize_2sv_ways_for_add(seed_ways, "totp_verify")
        is_def_val = "0" if pre_default else "1"
        _ensure_sdk_ticket_guard(sdk)
        resp_add = sdk.call_catalog(
            "passport_2fa_add",
            payload={
                "verify_ticket": bind_ticket,
                "verify_way": ",".join(ways_for_add),
                "is_default": is_def_val,
            },
        )
        _, code_add, msg_add = _resp_inner_and_err(sdk, resp_add)
        snap = _collect_remote_security_snapshot(sdk)
        remote_ways = list(snap.get("enabled_ways", []))
        totp_confirmed = any("totp" in str(w).lower() for w in remote_ways)
        if (resp_add.status_code != 200 or code_add != 0) and not totp_confirmed:
            return {
                "success": False,
                "action": "enable-totp",
                "enabled_ways": remote_ways,
                "available_ways": snap.get("available_ways", []),
                "has_passkey_on_server": bool(snap.get("has_passkey_on_server")),
                "linked_socials": snap.get("linked_socials", []),
                "error_message": _fmt_step_err(
                    "TikTok từ chối kích hoạt phương thức 2FA trên tài khoản",
                    msg_add,
                    code_add,
                ),
            }
        enabled = sorted(set([*remote_ways, "totp_verify"]))
        return {
            "success": True,
            "action": "enable-totp",
            "totp_secret": totp_secret,
            "enabled_ways": enabled,
            "available_ways": snap.get("available_ways", []),
            "has_passkey_on_server": bool(snap.get("has_passkey_on_server")),
            "linked_socials": snap.get("linked_socials", []),
            "error_message": "",
        }

    if act == "enable-passkey":
        begin_payload: dict[str, Any] = {"entrance": "account_settings"}
        resp_begin = sdk.call_catalog("passport_fido2_begin_registration", payload=begin_payload)
        inner_begin, code_begin, msg_begin = _resp_inner_and_err(sdk, resp_begin)
        if resp_begin.status_code != 200 or code_begin != 0 or not inner_begin:
            resp_info_chk = sdk.call_catalog("passport_account_info_v2")
            inner_info_chk, code_info_chk, _ = _resp_inner_and_err(sdk, resp_info_chk)
            sess_orig_chk, req_native_chk = (
                _session_origin_from_account_info(inner_info_chk)
                if (resp_info_chk.status_code == 200 and code_info_chk == 0)
                else ("", False)
            )
            if req_native_chk:
                return {
                    "success": False,
                    "action": "enable-passkey",
                    "session_origin": sess_orig_chk or "web_elevated",
                    "requires_mobile_native_login": True,
                    "error_message": _BROWSER_SESSION_NEEDS_NATIVE_LOGIN_MSG,
                }
            verify_ticket, ticket_err = _acquire_safe_verify_ticket(sdk, credentials, proxy_url=proxy_url)
            if not verify_ticket:
                return {
                    "success": False,
                    "action": "enable-passkey",
                    "error_message": _fmt_step_err(
                        "Không khởi tạo được đăng ký Passkey trên TikTok",
                        msg_begin or ticket_err,
                        code_begin,
                    ),
                }
            begin_payload["verify_ticket"] = verify_ticket
            resp_begin = sdk.call_catalog("passport_fido2_begin_registration", payload=begin_payload)
            inner_begin, code_begin, msg_begin = _resp_inner_and_err(sdk, resp_begin)
            if resp_begin.status_code != 200 or code_begin != 0:
                return {
                    "success": False,
                    "action": "enable-passkey",
                    "error_message": _fmt_step_err(
                        "Không nhận được thử thách đăng ký Passkey từ TikTok",
                        msg_begin,
                        code_begin,
                    ),
                }
        webauthn_ticket = str(inner_begin.get("webauthn_ticket") or "").strip()
        device_label = str(getattr(getattr(sdk, "profile", None), "device_model", "") or "Android Phone").strip()
        cred_bundle, reg_attestation = build_webauthn_registration_attestation(
            inner_begin,
            device_label=device_label,
        )
        fin_payload: dict[str, str] = {
            "entrance": "account_settings",
            "credential_creation_data": json.dumps(reg_attestation, separators=(",", ":")),
            "webauthn_ticket": webauthn_ticket,
        }
        resp_fin = sdk.call_catalog("passport_fido2_finish_registration", payload=fin_payload)
        _, code_fin, msg_fin = _resp_inner_and_err(sdk, resp_fin)
        if resp_fin.status_code != 200 or code_fin != 0:
            return {
                "success": False,
                "action": "enable-passkey",
                "error_message": _fmt_step_err(
                    "TikTok từ chối hoàn tất đăng ký Passkey cho thiết bị này",
                    msg_fin,
                    code_fin,
                ),
            }
        snap = _collect_remote_security_snapshot(sdk)
        return {
            "success": True,
            "action": "enable-passkey",
            "passkey_credential": cred_bundle,
            "passkey_label": device_label,
            "enabled_ways": snap.get("enabled_ways", []),
            "available_ways": snap.get("available_ways", []),
            "has_passkey_on_server": True,
            "linked_socials": snap.get("linked_socials", []),
            "error_message": "",
        }

    raise ValueError(f"Unsupported account-security action: {action!r}")
