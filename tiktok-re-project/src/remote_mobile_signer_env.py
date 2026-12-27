"""Environment, redaction, and Drift D5 routing helpers for `remote_mobile_signer`."""

from __future__ import annotations

import hashlib
import os
import re
import sys
from typing import Any

from tiktok_signing_sdk.config import SignRoutingPolicy
from tiktok_signing_sdk.constants import DEFAULT_APP_VERSION
from tiktok_signing_sdk.errors import SigningError, ValidationError
from tiktok_signing_sdk.redaction import redact_text
from tiktok_signing_sdk.registry import ApkVersionRegistry
from tiktok_signing_sdk.routing import resolve_sign_mode
from tiktok_signing_sdk.validation import (
    sanitize_sec_device_token as _sdk_sanitize_sec_device_token,
    sanitize_sign_headers as _sdk_sanitize_sign_headers,
)

_REGISTRY = ApkVersionRegistry.default()

_EXTRA_JSON_SECRET_RE = re.compile(
    r'("(?:oidc_device_secret|id_token|x-tt-session-sign|x-bd-lanusk|qr_token|qrcode_index_url|'
    r'qrcode_b64|client_secret|totp_secret|private_key_hex|webauthn_ticket|'
    r'credential_creation_data|credential_assertion_data)"\s*:\s*")([^"]*)(")',
    re.IGNORECASE,
)
_EXTRA_KV_SECRET_RE = re.compile(
    r"\b(oidc_device_secret|id_token|x-tt-session-sign|x-bd-lanusk|qr_token|qrcode_index_url|"
    r"qrcode_b64|client_secret|totp_secret|private_key_hex|webauthn_ticket)\s*([=:])\s*([^\s&,;\"']+)",
    re.IGNORECASE,
)


def redact_lease_tokens(text: str) -> str:
    """Redact Cloud lease tokens, API keys, cookies, Passport/2FA/Passkey secrets, and proxy credentials."""
    redacted = redact_text(str(text or "")).replace("[REDACTED_TOKEN]", "[REDACTED_LEASE]")
    redacted = redacted.replace("Authorization: [REDACTED]", "Authorization: [REDACTED_LEASE]")
    redacted = _EXTRA_JSON_SECRET_RE.sub(r"\1[REDACTED]\3", redacted)
    return _EXTRA_KV_SECRET_RE.sub(r"\1\2[REDACTED]", redacted)


def is_cloud_mobile_signing_enabled() -> bool:
    return bool(
        os.environ.get("TIKTOK_CLOUD_SIGN_URL", "").strip()
        or os.environ.get("TIKTOK_REMOTE_SIGN_ONLY", "").strip().lower() in ("1", "true", "yes")
    )


def is_remote_sign_only() -> bool:
    return os.environ.get("TIKTOK_REMOTE_SIGN_ONLY", "").strip().lower() in ("1", "true", "yes")


def resolve_cloud_mobile_endpoints() -> list[str]:
    raw_items = [os.environ.get("TIKTOK_CLOUD_SIGN_URL", "").strip()]
    raw_items.extend(
        x.strip() for x in os.environ.get("TIKTOK_CLOUD_SIGN_FALLBACK_URLS", "").split(",")
    )
    out: list[str] = []
    for raw in raw_items:
        norm = raw.rstrip("/")
        norm = norm[: -len("/sign")] if norm.endswith("/sign") else norm
        if norm and norm not in out:
            out.append(norm)
    return out


def sanitize_sign_headers(headers: dict[str, str] | None) -> dict[str, str]:
    try:
        return _sdk_sanitize_sign_headers(headers)
    except ValidationError as exc:
        raise ValueError(exc.message) from exc


def sanitize_sec_device_token(raw: str | None) -> str:
    if raw is None or raw == "":
        return ""
    try:
        return _sdk_sanitize_sec_device_token(raw)
    except ValidationError as exc:
        raise ValueError(exc.message) from exc


def parse_routing_policy() -> SignRoutingPolicy:
    raw = os.environ.get("TIKTOK_CLOUD_FAST_MODE", "native").strip().lower()
    if raw in ("fast_safe", "fast_all"):
        return "fast_safe"
    return "auto" if raw == "auto" else "native_only"


def resolve_cloud_sign_mode(path: str, category: str = "", default_mode: str = "native") -> str:
    """Resolve signing tier via unified Drift D5 / ADR-0003 policy."""
    policy = parse_routing_policy()
    if policy == "native_only":
        return "native"
    apk_ver = os.environ.get("TIKTOK_APK_VERSION", "").strip() or DEFAULT_APP_VERSION
    try:
        spec = _REGISTRY.resolve(apk_ver, environment="production")
    except SigningError:
        return "native"
    resolved = resolve_sign_mode(path=path, apk_spec=spec, policy=policy, category=category)
    return resolved if resolved == "fast" else default_mode


def is_loopback_host(host: str) -> bool:
    return host.strip().lower().strip("[]") in ("localhost", "127.0.0.1", "::1")


def allow_plain_http() -> bool:
    if bool(getattr(sys, "frozen", False)):
        return False
    return os.environ.get("TIKTOK_CLOUD_ALLOW_HTTP", "").strip().lower() in ("1", "true", "yes")


def guard_device_handle(seed: bytes) -> str:
    return "seed_" + hashlib.sha256(seed).hexdigest()[:32]


def allow_wire_seed() -> bool:
    return (not bool(getattr(sys, "frozen", False))) and (
        os.environ.get("TUP_CLOUD_ALLOW_WIRE_SEED", "").strip() == "1"
    )


def prepare_guard_dict(spec: dict[str, Any]) -> dict[str, Any]:
    out = dict(spec)
    if allow_wire_seed():
        return out
    raw_seed_hex = str(out.pop("private_key_seed_hex", "") or "").strip()
    if not str(out.get("device_id") or "").strip() and raw_seed_hex:
        try:
            seed_bytes = bytes.fromhex(raw_seed_hex)
        except ValueError:
            seed_bytes = raw_seed_hex.encode("utf-8")
        out["device_id"] = guard_device_handle(seed_bytes)
    return out
