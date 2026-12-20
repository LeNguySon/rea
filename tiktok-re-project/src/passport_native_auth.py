"""Native Mobile Passport Auth builders (POCO F5 v40.1.4 + APK v36.5.4 parity).

Covers pre-login region routing, all 10 platform-supported login method groups (8 P0 + 2 P1),
and the 6-channel 2SV challenge resolver (retry original login endpoint with `verify_ticket`).
Zero synthetic `x-tt-passport-ticket` / `x-tt-session-sign` headers and zero `/login_continue/`.
"""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import logging
import re
import time
from typing import TYPE_CHECKING, Any, Final

from .api_catalog import (
    HOST_AMER_USEAST2A,
    HOST_APAC_ALISG,
    format_mobile_for_bytecode,
    xor5_hex_encode,
)

HOST_AMER_USEAST5: Final[str] = "https://api16-normal-useast5.tiktokv.us"
DEFAULT_CLOUD_TOKEN_COOLDOWN_SEC: Final[int] = 86_400

if TYPE_CHECKING:
    from .sdk import TikTokSDK

TWO_STEP_ERROR_CODES: Final[frozenset[int]] = frozenset({
    2020,
    2025,
    2031,
    2032,
    2033,
    2046,
    2067,
})

TWO_STEP_CHANNELS: Final[tuple[str, ...]] = (
    "totp_verify",
    "email_verify",
    "mobile_sms_verify",
    "pwd_verify",
    "oauth_verify",
    "push_verify",
)

SUPPORTED_LOGIN_METHODS: Final[tuple[str, ...]] = (
    "auto",
    "password",
    "email-otp",
    "sms-otp",
    "voice-otp",
    "cloud-token",
    "device-one-login",
    "qr",
    "passport-ticket",
    "verify-ticket",
    "switch",
    "oauth",
    "oidc",
    "passkey",
)

QR_POLL_CLUSTERS: Final[tuple[str, ...]] = (
    HOST_APAC_ALISG,
    HOST_AMER_USEAST5,
    HOST_AMER_USEAST2A,
)

_PHONE_RE = re.compile(r"^\+?\d{7,15}$")


def classify_login_identifier(raw_identifier: str, *, country_calling_code: str = "") -> tuple[str, str]:
    """Return `(field_name, normalized_value)` with strictly one of `email`, `mobile`, `username`."""
    cleaned = str(raw_identifier or "").strip()
    if "@" in cleaned:
        return "email", cleaned.lower()
    compact = cleaned.replace(" ", "").replace("-", "")
    if _PHONE_RE.match(compact):
        return "mobile", format_mobile_for_bytecode(compact, country_calling_code)
    return "username", cleaned


TTP_REGION_HASH_SALT: Final[str] = "aDy0TUhtql92P7hScCs97YWMT-jub2q9"


def infer_region_type_code(identifier: str) -> str:
    field_name, _ = classify_login_identifier(identifier)
    return {"mobile": "1", "email": "2", "username": "3"}.get(field_name, "3")


def sha256_hashed_id(identifier: str, *, type_code: str = "3") -> str:
    val = str(identifier or "").strip()
    if str(type_code) in ("5", "6"):
        return val
    if len(val) == 64 and all(c in "0123456789abcdef" for c in val.lower()):
        return val.lower()
    norm = val.lower() if str(type_code) == "2" else val
    return hashlib.sha256(f"{norm}{TTP_REGION_HASH_SALT}".encode("utf-8")).hexdigest()


class NativePassportAuthBuilder:
    """Stateless wire-exact request builder for TikTok Mobile Passport authentication."""

    def __init__(self, sdk: TikTokSDK) -> None:
        self.sdk = sdk

    def prepare_app_region(
        self,
        identifier: str,
        *,
        type_code: str | None = None,
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        eff_type = str(type_code) if type_code is not None else infer_region_type_code(identifier)
        hashed = sha256_hashed_id(identifier, type_code=eff_type)
        return self.sdk.prepare_catalog_request(
            "passport_app_region",
            payload={"hashed_id": hashed, "type": eff_type},
            host=host,
            ts=ts,
        )

    def prepare_region_alert(
        self,
        result_map: dict[str, Any],
        identifier: str,
        *,
        type_code: str | None = None,
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        eff_type = str(type_code) if type_code is not None else infer_region_type_code(identifier)
        hashed = sha256_hashed_id(identifier, type_code=eff_type)
        return self.sdk.prepare_catalog_request(
            "passport_app_region_alert",
            payload={"result": json.dumps(result_map, separators=(",", ":")), "hashed_id": hashed, "type": eff_type},
            host=host,
            ts=ts,
        )

    def prepare_login_pre_check(
        self,
        identifier: str,
        *,
        country_calling_code: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        field_name, norm_val = classify_login_identifier(identifier, country_calling_code=country_calling_code)
        return self.sdk.prepare_catalog_request(
            "passport_user_login_pre_check",
            payload={
                "account_sdk_source": "app",
                "multi_login": "1",
                "mix_mode": "1",
                field_name: xor5_hex_encode(norm_val),
            },
            host=host,
            ts=ts,
        )

    def run_pre_login_region_and_check(
        self,
        identifier: str,
        *,
        country_calling_code: str = "",
    ) -> dict[str, Any]:
        """Run POCO F5 pre-login handshake (`app/region/` dual-cluster -> `login/pre_check/`) fail-soft."""
        from .remote_mobile_signer import redact_lease_tokens

        log = logging.getLogger(__name__)
        summary: dict[str, Any] = {
            "region_status": 0,
            "region_probes": 0,
            "region_data_keys": [],
            "region_domain": "",
            "region_country_code": "",
            "pre_check_status": 0,
            "pre_check_login_page": "",
            "has_redirect": False,
        }
        def _record_region_meta(resp_obj: Any) -> None:
            from urllib.parse import urlparse as _urlparse
            from .api_catalog import validate_tiktok_https_base_url

            r_json = getattr(resp_obj, "json_data", None)
            if not (isinstance(r_json, dict) and isinstance(r_json.get("data"), dict)):
                return
            r_data = r_json["data"]
            summary["region_data_keys"] = sorted(set(summary["region_data_keys"]) | set(r_data.keys()))
            raw_dom = str(r_data.get("domain") or r_data.get("passport_domain") or "").strip().lower()
            if raw_dom:
                cand_url = raw_dom if "://" in raw_dom else f"https://{raw_dom}"
                try:
                    safe_origin = validate_tiktok_https_base_url(cand_url, allow_loopback=False)
                    safe_host = (_urlparse(safe_origin).hostname or "").lower()
                    if safe_host.endswith((".tiktokv.com", ".tiktokv.eu", ".tiktokv.us")) and not safe_host.startswith("."):
                        summary["region_domain"] = safe_host
                except ValueError:
                    pass
            cc = str(r_data.get("country_code") or "").strip()[:8]
            if cc and cc != "-":
                summary["region_country_code"] = cc

        primary_url = ""
        try:
            reg_req = self.prepare_app_region(identifier)
            primary_url = str(reg_req.get("url") or "")
            reg_resp = self.sdk.client.execute(reg_req)
            summary["region_probes"] = 1
            summary["region_status"] = int(getattr(reg_resp, "status_code", 0) or 0)
            _record_region_meta(reg_resp)
            self.sdk._harvest_response_security_keys(reg_resp)
            summary["has_redirect"] = bool(getattr(self.sdk, "_ttp_redirect_host", ""))
        except Exception as exc:
            log.warning("Pre-login app/region primary skipped: %s", redact_lease_tokens(str(exc)))

        has_redir_tok = bool(getattr(self.sdk, "_device_redirect_info", ""))
        summary["has_device_redirect_info"] = has_redir_tok
        if not (summary["has_redirect"] and has_redir_tok):
            from urllib.parse import urlparse as _urlparse

            primary_host = (_urlparse(primary_url).hostname or "").lower()
            reg_dom = summary["region_domain"]
            if reg_dom and primary_host != reg_dom:
                alt_host = f"https://{reg_dom}"
            else:
                alt_host = HOST_APAC_ALISG if "useast5" in primary_host else HOST_AMER_USEAST5
            try:
                alt_req = self.prepare_app_region(identifier, host=alt_host)
                alt_resp = self.sdk.client.execute(alt_req)
                summary["region_probes"] += 1
                if summary["region_status"] == 0:
                    summary["region_status"] = int(getattr(alt_resp, "status_code", 0) or 0)
                _record_region_meta(alt_resp)
                self.sdk._harvest_response_security_keys(alt_resp)
                summary["has_redirect"] = bool(getattr(self.sdk, "_ttp_redirect_host", ""))
                summary["has_device_redirect_info"] = bool(getattr(self.sdk, "_device_redirect_info", ""))
            except Exception as exc:
                log.warning("Pre-login app/region secondary skipped: %s", redact_lease_tokens(str(exc)))

        try:
            pre_req = self.prepare_login_pre_check(identifier, country_calling_code=country_calling_code)
            pre_resp = self.sdk.client.execute(pre_req)
            summary["pre_check_status"] = int(getattr(pre_resp, "status_code", 0) or 0)
            pre_json = getattr(pre_resp, "json_data", None)
            if isinstance(pre_json, dict) and isinstance(pre_json.get("data"), dict):
                summary["pre_check_login_page"] = str(pre_json["data"].get("login_page") or "")
            self.sdk._harvest_response_security_keys(pre_resp)
        except Exception as exc:
            log.warning("Pre-login login/pre_check skipped: %s", redact_lease_tokens(str(exc)))
        return summary

    def prepare_auth_broadcast(
        self,
        *,
        pre_path: str,
        sec_uid: str,
        screen_name: str,
        final_domain: str,
        identifier: str,
        type_code: str | None = None,
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        eff_type = str(type_code) if type_code is not None else infer_region_type_code(identifier)
        hashed = sha256_hashed_id(identifier, type_code=eff_type)
        return self.sdk.prepare_catalog_request(
            "passport_app_auth_broadcast",
            payload={
                "pre_path": pre_path,
                "sec_uid": sec_uid,
                "screen_name": screen_name,
                "final_domain": final_domain,
                "hashed_id": hashed,
                "type": eff_type,
            },
            host=host,
            ts=ts,
        )

    def prepare_password_login(
        self,
        identifier: str,
        password: str,
        *,
        country_calling_code: str = "",
        verify_ticket: str = "",
        not_login_ticket: str = "",
        captcha: str = "",
        profile_key: str = "",
        bdturing_verify_ticket: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        field_name, norm_val = classify_login_identifier(identifier, country_calling_code=country_calling_code)
        payload: dict[str, Any] = {
            "mix_mode": "1",
            "account_sdk_source": "app",
            "multi_login": "1",
            field_name: xor5_hex_encode(norm_val),
            "password": xor5_hex_encode(password),
        }
        if verify_ticket:
            payload["verify_ticket"] = verify_ticket
        if not_login_ticket:
            payload["not_login_ticket"] = not_login_ticket
        if captcha:
            payload["captcha"] = captcha
        if profile_key:
            payload["profile_key"] = profile_key
        return self.sdk.prepare_catalog_request(
            "passport_user_login",
            payload=payload,
            host=host,
            bdturing_verify_ticket=bdturing_verify_ticket,
            ts=ts,
        )

    def prepare_sms_send_code(
        self,
        mobile: str,
        *,
        country_calling_code: str = "",
        scene_code: str = "373",
        voice: bool = False,
        verify_ticket: str = "",
        bdturing_verify_ticket: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        formatted = format_mobile_for_bytecode(mobile, country_calling_code)
        payload: dict[str, Any] = {
            "mobile": xor5_hex_encode(formatted),
            "type": xor5_hex_encode(str(scene_code)),
            "mix_mode": "1",
            "check_register": "0",
        }
        if not voice:
            payload["unbind_exist"] = xor5_hex_encode("0")
            payload["is6Digits"] = "1"
            payload["auto_read"] = "1"
        if verify_ticket:
            payload["verify_ticket"] = verify_ticket
        return self.sdk.prepare_catalog_request(
            "passport_mobile_send_voice_code" if voice else "passport_mobile_send_code",
            payload=payload,
            host=host,
            bdturing_verify_ticket=bdturing_verify_ticket,
            ts=ts,
        )

    def prepare_sms_login(
        self,
        mobile: str,
        code: str,
        *,
        country_calling_code: str = "",
        endpoint: str = "passport_mobile_sms_login_only",
        sms_code_key: str = "",
        profile_key: str = "",
        verify_ticket: str = "",
        bdturing_verify_ticket: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        formatted = format_mobile_for_bytecode(mobile, country_calling_code)
        payload: dict[str, Any] = {
            "mobile": xor5_hex_encode(formatted),
            "code": xor5_hex_encode(code),
            "mix_mode": "1",
        }
        if sms_code_key:
            payload["sms_code_key"] = sms_code_key
        if profile_key:
            payload["profile_key"] = profile_key
        if verify_ticket:
            payload["verify_ticket"] = verify_ticket
        return self.sdk.prepare_catalog_request(
            endpoint,
            payload=payload,
            host=host,
            bdturing_verify_ticket=bdturing_verify_ticket,
            ts=ts,
        )

    def prepare_mobile_check_code(
        self,
        mobile: str,
        code: str,
        *,
        country_calling_code: str = "",
        scene_code: str = "373",
        verify_ticket: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        formatted = format_mobile_for_bytecode(mobile, country_calling_code)
        payload: dict[str, Any] = {
            "mobile": xor5_hex_encode(formatted),
            "code": xor5_hex_encode(code),
            "type": xor5_hex_encode(str(scene_code)),
            "mix_mode": "1",
            "fixed_mix_mode": "1",
        }
        if verify_ticket:
            payload["verify_ticket"] = verify_ticket
        return self.sdk.prepare_catalog_request(
            "passport_mobile_check_code",
            payload=payload,
            host=host,
            ts=ts,
        )

    def prepare_two_step_verify(
        self,
        channel: str,
        *,
        verify_ticket: str,
        not_login_ticket: str = "",
        code: str = "",
        password: str = "",
        email: str = "",
        mobile: str = "",
        country_calling_code: str = "",
        platform: str = "",
        access_token: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        norm_ch = channel.strip().lower()
        if norm_ch == "totp_verify":
            return self.sdk.prepare_catalog_request(
                "passport_totp_verify_without_login",
                payload={
                    "aid": "1233",
                    "code": str(code).strip(),
                    "verify_ticket": verify_ticket,
                },
                host=host,
                ts=ts,
            )
        if norm_ch == "email_verify":
            email_payload: dict[str, Any] = {
                "email": "",
                "code": xor5_hex_encode(code),
                "type": xor5_hex_encode("6"),
                "mix_mode": "1",
                "fixed_mix_mode": "1",
                "rules_version": "v2",
                "verify_ticket": verify_ticket,
            }
            if not_login_ticket:
                email_payload["not_login_ticket"] = not_login_ticket
            return self.sdk.prepare_catalog_request(
                "passport_email_check_code",
                payload=email_payload,
                host=host,
                ts=ts,
            )
        if norm_ch == "mobile_sms_verify":
            return self.prepare_mobile_check_code(
                mobile,
                code,
                country_calling_code=country_calling_code,
                verify_ticket=verify_ticket,
                host=host,
                ts=ts,
            )
        if norm_ch == "pwd_verify":
            return self.sdk.prepare_catalog_request(
                "passport_account_verify",
                payload={
                    "password": xor5_hex_encode(password),
                    "mix_mode": "1",
                    "verify_ticket": verify_ticket,
                },
                host=host,
                ts=ts,
            )
        if norm_ch == "oauth_verify":
            payload_oa: dict[str, Any] = {
                "platform": platform,
                "verify_ticket": verify_ticket,
            }
            if access_token:
                payload_oa["access_token"] = access_token
            if code:
                payload_oa["code"] = code
            return self.sdk.prepare_catalog_request(
                "passport_auth_verify",
                payload=payload_oa,
                host=host,
                ts=ts,
            )
        if norm_ch == "push_verify":
            return self.sdk.prepare_catalog_request(
                "passport_user_get_data_by_ticket",
                payload={"ticket": verify_ticket},
                host=host,
                ts=ts,
            )
        raise ValueError(f"Unsupported 2SV channel: {channel}")

    def prepare_reset_password_by_mobile_ticket(
        self,
        ticket: str,
        new_password: str,
        *,
        forced: bool = False,
        bdturing_verify_ticket: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_password_forced_reset_by_ticket" if forced else "passport_password_reset_by_ticket",
            payload={
                "password": xor5_hex_encode(new_password),
                "ticket": xor5_hex_encode(ticket),
                "mix_mode": "1",
            },
            host=host,
            bdturing_verify_ticket=bdturing_verify_ticket,
            ts=ts,
        )

    def prepare_forced_reset_by_email_ticket(
        self,
        ticket: str,
        new_password: str,
        *,
        bdturing_verify_ticket: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_password_forced_reset_by_email_ticket",
            payload={
                "password": xor5_hex_encode(new_password),
                "ticket": ticket,
                "mix_mode": "1",
            },
            host=host,
            bdturing_verify_ticket=bdturing_verify_ticket,
            ts=ts,
        )

    def prepare_cloud_token_enable(self, *, is_refresh: str = "0", source: str = "1", host: str | None = None, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_cloud_token_enable",
            payload={
                "is_refresh": str(is_refresh),
                "source": str(source),
                "account_sdk_source": "app",
                "multi_login": "1",
                "aid": "1233",
            },
            host=host,
            ts=ts,
        )

    def prepare_cloud_token_login(
        self,
        cloud_token: str,
        *,
        user_id: str = "",
        uid: str = "",
        scene: str = "2",
        client_rec: str = "",
        sec_user_id: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        del sec_user_id
        payload: dict[str, Any] = {
            "aid": "1233",
            "cloud_token": cloud_token,
            "scene": str(scene),
            "client_rec": str(client_rec),
            "account_sdk_source": "app",
            "multi_login": "1",
        }
        eff_uid = str(user_id or uid or "").strip()
        if eff_uid:
            payload["user_id"] = eff_uid
        return self.sdk.prepare_catalog_request(
            "passport_cloud_token_login",
            payload=payload,
            host=host,
            ts=ts,
        )

    def prepare_device_one_login(
        self,
        sec_user_id: str,
        d_ticket: str,
        *,
        encrypted: bool = True,
        user_id: str = "",
        last_login_way: int | None = None,
        last_login_time: int | None = None,
        last_login_platform: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        params: dict[str, str] = {
            "encrypted": "1" if encrypted else "0",
            "mix_mode": "1",
            "d_ticket": xor5_hex_encode(d_ticket),
        }
        if encrypted:
            if sec_user_id:
                params["sec_user_id"] = sec_user_id
        else:
            eff_uid = str(user_id or sec_user_id or "").strip()
            if eff_uid:
                params["user_id"] = eff_uid
        if last_login_way is not None:
            params["last_login_way"] = str(int(last_login_way))
        if last_login_time is not None:
            params["last_login_time"] = str(int(last_login_time))
        if last_login_platform:
            params["last_login_platform"] = str(last_login_platform)
        return self.sdk.prepare_catalog_request(
            "passport_device_one_login",
            params=params,
            host=host,
            ts=ts,
        )

    def prepare_device_record_status_set(
        self,
        status: int = 1,
        *,
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_device_record_status_set",
            payload={"user_device_record_status": str(int(status))},
            host=host,
            ts=ts,
        )

    def prepare_device_trust_users(
        self,
        *,
        last_sec_user_id: str = "",
        d_ticket: str = "",
        last_login_way: int = -1,
        last_login_time: int = 0,
        last_login_platform: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_device_trust_users",
            payload={
                "last_sec_user_id": str(last_sec_user_id),
                "d_ticket": str(d_ticket),
                "last_login_way": str(int(last_login_way)),
                "last_login_time": str(int(last_login_time)),
                "last_login_platform": str(last_login_platform),
            },
            host=host,
            ts=ts,
        )

    def prepare_shark_safe_verify_for_cloud_token(
        self,
        *,
        scene: str = "",
        target: str = "enable_cloud_token_login",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_shark_safe_verify",
            payload={"scene": str(scene), "target": str(target)},
            host=host,
            ts=ts,
        )

    def prepare_user_logout(
        self,
        *,
        logout_from: str = "user_logout",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_user_logout",
            payload={"logout_from": str(logout_from)},
            host=host,
            ts=ts,
        )

    def prepare_ticket_login(
        self,
        ticket: str,
        *,
        kind: str = "passport_ticket",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        if kind == "verify_ticket":
            return self.sdk.prepare_catalog_request(
                "passport_login_by_verify_ticket",
                payload={"verify_ticket": ticket, "account_sdk_source": "app", "multi_login": "1"},
                host=host,
                ts=ts,
            )
        return self.sdk.prepare_catalog_request(
            "passport_login_by_passport_ticket",
            payload={"passport_ticket": ticket, "account_sdk_source": "app", "multi_login": "1"},
            host=host,
            ts=ts,
        )

    def prepare_switch_account_v2(
        self,
        to_user_id: str,
        target_session_key: str,
        *,
        multi_sids: str = "",
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        extra = {"target-session-key": target_session_key}
        if multi_sids:
            extra["x-tt-multi-sids"] = multi_sids
        return self.sdk.prepare_catalog_request(
            "passport_account_switch_v2",
            payload={"to_user_id": str(to_user_id), "multi_login": "1"},
            extra_headers=extra,
            host=host,
            ts=ts,
        )

    def prepare_get_qrcode(self, *, host: str | None = None, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request("passport_mobile_get_qrcode", host=host, ts=ts)

    def prepare_check_qrconnect(self, token: str, *, host: str | None = None, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_mobile_check_qrconnect",
            params={"token": token},
            host=host,
            ts=ts,
        )

    def prepare_scan_qrcode(self, token: str, *, host: str | None = None, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request("passport_open_scan_qrcode", payload={"token": token}, host=host, ts=ts)

    def prepare_confirm_qrcode(self, token: str, *, host: str | None = None, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request("passport_open_confirm_qrcode", payload={"token": token}, host=host, ts=ts)

    def prepare_oauth_login(
        self,
        platform: str,
        *,
        access_token: str = "",
        code: str = "",
        openid: str = "",
        login_only: bool = True,
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"platform": platform, "multi_login": "1", "account_sdk_source": "app"}
        if access_token:
            payload["access_token"] = access_token
        if code:
            payload["code"] = code
        if openid:
            payload["openid"] = openid
        return self.sdk.prepare_catalog_request(
            "passport_auth_login_only" if login_only else "passport_auth_login",
            payload=payload,
            host=host,
            ts=ts,
        )

    def prepare_oidc_prepare(self, *, host: str | None = None, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request("passport_oidc_prepare", payload={"account_sdk_source": "app"}, host=host, ts=ts)

    def prepare_oidc_login(
        self,
        user_id: str,
        id_token: str,
        device_secret: str,
        *,
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_oidc_login",
            payload={
                "user_id": str(user_id),
                "id_token": id_token,
                "device_secret": device_secret,
                "account_sdk_source": "app",
                "multi_login": "1",
            },
            host=host,
            ts=ts,
        )

    def prepare_fido2_begin_login(self, *, host: str | None = None, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_fido2_begin_login",
            payload={"aid": self.sdk.client.aid},
            host=host,
            ts=ts,
        )

    def prepare_fido2_finish_login(self, assertion: dict[str, Any], *, host: str | None = None, ts: int | None = None) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_fido2_finish_login",
            payload=dict(assertion),
            host=host,
            ts=ts,
        )

    def prepare_confirm_notification(
        self,
        ticket: str,
        *,
        approve: bool = True,
        host: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        return self.sdk.prepare_catalog_request(
            "passport_user_confirm_notification",
            payload={"ticket": ticket, "result": "1" if approve else "0"},
            host=host,
            ts=ts,
        )

    def _persist_cloud_token_state(
        self,
        *,
        cloud_token: str | None = None,
        retry_after: int | None = None,
    ) -> None:
        if cloud_token is not None:
            self.sdk._cloud_token = cloud_token
        if retry_after is not None:
            self.sdk._cloud_token_retry_after = int(retry_after)
        if self.sdk.store is not None and self.sdk.device_id:
            self.sdk.store.update_security_keys(
                self.sdk.device_id,
                cloud_token=cloud_token,
                cloud_token_retry_after=retry_after,
            )

    def _has_rotated_csrf_cookie(self, harvested: dict[str, Any], prev_csrf: str) -> bool:
        new_csrf = str(harvested.get("passport_csrf_token") or "").strip()
        if new_csrf and new_csrf != prev_csrf:
            return True
        cookies = {**self.sdk.client.export_cookies(), **self.sdk.cookie_jar.export_dict()}
        jar_csrf = str(
            cookies.get("passport_csrf_token") or cookies.get("passport_csrf_token_default") or ""
        ).strip()
        return bool(jar_csrf and jar_csrf != prev_csrf)

    def _current_csrf_cookie(self) -> str:
        cookies = {**self.sdk.client.export_cookies(), **self.sdk.cookie_jar.export_dict()}
        return str(
            cookies.get("passport_csrf_token") or cookies.get("passport_csrf_token_default") or ""
        ).strip()

    def try_enable_cloud_token_if_safe(
        self,
        *,
        source: str = "9",
        is_refresh: str = "0",
        cooldown_sec: int = DEFAULT_CLOUD_TOKEN_COOLDOWN_SEC,
        force_check: bool = False,
        host: str | None = None,
    ) -> dict[str, Any]:
        if self.sdk._cloud_token and str(is_refresh) == "0":
            return {
                "status": "already_enabled",
                "enabled": True,
                "has_cloud_token": True,
                "error_code": 0,
            }
        now_s = int(time.time())
        if not force_check and int(getattr(self.sdk, "_cloud_token_retry_after", 0) or 0) > now_s:
            return {
                "status": "deferred_cooldown",
                "enabled": False,
                "has_cloud_token": bool(self.sdk._cloud_token),
                "retry_after": int(self.sdk._cloud_token_retry_after),
                "error_code": 0,
            }
        sv_req = self.prepare_shark_safe_verify_for_cloud_token(host=host)
        sv_resp = self.sdk.client.execute(sv_req)
        self.sdk._harvest_response_security_keys(sv_resp)
        sv_json = sv_resp.json_data if isinstance(sv_resp.json_data, dict) else {}
        sv_data = sv_json.get("data") if isinstance(sv_json.get("data"), dict) else {}
        safe_flag = sv_data.get("safe") is True
        sv_err = int(sv_data.get("error_code") or 0)
        if not safe_flag:
            retry_ts = now_s + max(60, int(cooldown_sec))
            self._persist_cloud_token_state(retry_after=retry_ts)
            return {
                "status": "deferred_device_trust",
                "enabled": False,
                "safe": False,
                "error_code": sv_err or 2029,
                "retry_after": retry_ts,
                "has_cloud_token": False,
            }
        prev_csrf = self._current_csrf_cookie()
        ct_req = self.prepare_cloud_token_enable(is_refresh=is_refresh, source=source, host=host)
        ct_resp = self.sdk.client.execute(ct_req)
        harvested = self.sdk._harvest_response_security_keys(ct_resp)
        ct_res = self.sdk.passport_suite._parse_auth_resp(ct_resp, "cloud_token_enable")
        csrf_retried = False
        if not ct_res.success and ct_res.error_code == 2035 and self._has_rotated_csrf_cookie(harvested, prev_csrf):
            csrf_retried = True
            ct_req = self.prepare_cloud_token_enable(is_refresh=is_refresh, source=source, host=host)
            ct_resp = self.sdk.client.execute(ct_req)
            self.sdk._harvest_response_security_keys(ct_resp)
            ct_res = self.sdk.passport_suite._parse_auth_resp(ct_resp, "cloud_token_enable")
        if ct_res.success:
            self._persist_cloud_token_state(
                cloud_token=self.sdk._cloud_token or None,
                retry_after=0,
            )
            return {
                "status": "enabled",
                "enabled": True,
                "safe": True,
                "error_code": 0,
                "has_cloud_token": bool(self.sdk._cloud_token),
                "csrf_retried": csrf_retried,
            }
        if ct_res.error_code in (7, 2029):
            retry_ts = now_s + max(60, int(cooldown_sec))
            self._persist_cloud_token_state(retry_after=retry_ts)
            status_tag = "deferred_rate_limit" if ct_res.error_code == 7 else "deferred_device_trust"
            return {
                "status": status_tag,
                "enabled": False,
                "safe": True,
                "error_code": ct_res.error_code,
                "retry_after": retry_ts,
                "has_cloud_token": False,
                "csrf_retried": csrf_retried,
            }
        return {
            "status": "failed",
            "enabled": False,
            "safe": True,
            "error_code": ct_res.error_code,
            "has_cloud_token": False,
            "csrf_retried": csrf_retried,
        }

    def execute_cloud_token_login(
        self,
        cloud_token: str,
        *,
        user_id: str = "",
        scene: str = "2",
        host: str | None = None,
    ) -> tuple[Any, dict[str, Any]]:
        self.sdk.clear_user_session_for_relogin()
        prev_csrf = self._current_csrf_cookie()
        req = self.prepare_cloud_token_login(cloud_token, user_id=user_id, scene=scene, host=host)
        resp = self.sdk.client.execute(req)
        harvested = self.sdk._harvest_response_security_keys(resp)
        res = self.sdk.passport_suite._parse_auth_resp(resp, "cloud-token_login")
        meta: dict[str, Any] = {
            "csrf_retried": False,
            "cloud_token_invalidated": False,
            "device_untrusted_for_one_click": False,
        }
        if not res.success and res.error_code == 2035 and self._has_rotated_csrf_cookie(harvested, prev_csrf):
            meta["csrf_retried"] = True
            req = self.prepare_cloud_token_login(cloud_token, user_id=user_id, scene=scene, host=host)
            resp = self.sdk.client.execute(req)
            self.sdk._harvest_response_security_keys(resp)
            res = self.sdk.passport_suite._parse_auth_resp(resp, "cloud-token_login")
        if not res.success and res.error_code in (8, 10):
            self._persist_cloud_token_state(cloud_token="")
            meta["cloud_token_invalidated"] = True
        elif not res.success and res.error_code == 2029:
            meta["device_untrusted_for_one_click"] = True
            res = replace(res, step="device_untrusted_for_one_click")
        return res, meta

    def execute_device_one_login(
        self,
        sec_user_id: str,
        d_ticket: str,
        *,
        encrypted: bool = True,
        user_id: str = "",
        last_login_way: int | None = None,
        last_login_time: int | None = None,
        last_login_platform: str = "",
        host: str | None = None,
    ) -> tuple[Any, dict[str, Any]]:
        self.sdk.clear_user_session_for_relogin()
        req = self.prepare_device_one_login(
            sec_user_id,
            d_ticket,
            encrypted=encrypted,
            user_id=user_id,
            last_login_way=last_login_way,
            last_login_time=last_login_time,
            last_login_platform=last_login_platform,
            host=host,
        )
        resp = self.sdk.client.execute(req)
        self.sdk._harvest_response_security_keys(resp)
        res = self.sdk.passport_suite._parse_auth_resp(resp, "device-one-login_login")
        meta: dict[str, Any] = {"deprecated_endpoint": False}
        if not res.success and res.error_code == 11:
            meta["deprecated_endpoint"] = True
            res = replace(res, step="device_one_login_unsupported")
        return res, meta
