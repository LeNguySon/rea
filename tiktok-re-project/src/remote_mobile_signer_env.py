"""Environment, redaction, and Drift D5 routing helpers for `remote_mobile_signer`."""

from __future__ import annotations

import hashlib
import os
import re
import sys
from typing import Any

from tiktok_signing_sdk.config import SignRoutingPolicy, parse_ohttp_verifying_keys_hex
from tiktok_signing_sdk.errors import ConfigError, SigningError, ValidationError
from tiktok_signing_sdk.redaction import redact_text
from tiktok_signing_sdk.registry import ApkVersionRegistry
from tiktok_signing_sdk.routing import resolve_sign_mode
from tiktok_signing_sdk.validation import (
    sanitize_sec_device_token as _sdk_sanitize_sec_device_token,
)
from tiktok_signing_sdk.validation import (
    sanitize_sign_headers as _sdk_sanitize_sign_headers,
)

from .apk_spec import DEFAULT_APP_VERSION

_REGISTRY = ApkVersionRegistry.default()

_EXTRA_JSON_SECRET_RE = re.compile(
    r'("(?:oidc_device_secret|id_token|x-tt-session-sign|x-bd-lanusk|qr_token|qrcode_index_url|'
    r"qrcode_b64|client_secret|totp_secret|private_key_hex|private_key_pem|private_key_seed_hex|"
    r'device_key_hex|webauthn_ticket|credential_creation_data|credential_assertion_data)"\s*:\s*")'
    r'([^"]*)(")',
    re.IGNORECASE,
)
_EXTRA_KV_SECRET_RE = re.compile(
    r"\b(oidc_device_secret|id_token|x-tt-session-sign|x-bd-lanusk|qr_token|qrcode_index_url|"
    r"qrcode_b64|client_secret|totp_secret|private_key_hex|private_key_pem|private_key_seed_hex|"
    r"device_key_hex|webauthn_ticket)\s*([=:])\s*([^\s&,;\"']+)",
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
        norm = norm.removesuffix("/sign")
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


def resolve_cloud_ohttp_and_device_env(
    default_env: str, *, frozen: bool, any_http: bool
) -> dict[str, Any]:
    """Resolve and validate OHTTP V2 mutual-auth and P-256/CNG/Ed25519 sender-proof env options."""
    raw_env = os.environ.get("TIKTOK_CLOUD_OHTTP_ENVIRONMENT", "").strip().lower()
    if raw_env:
        if raw_env not in ("production", "staging", "test"):
            raise ValueError("Invalid TIKTOK_CLOUD_OHTTP_ENVIRONMENT")
        if frozen and raw_env == "test":
            raise ValueError("Refusing test environment in frozen build")
        if any_http and raw_env == "production":
            raise ValueError("Refusing plaintext http:// in production environment")
        eff_env = raw_env
    else:
        eff_env = default_env

    truthy, falsy = ("1", "true", "yes"), ("0", "false", "no")
    raw_req = os.environ.get("TIKTOK_CLOUD_OHTTP_REQUIRED", "").strip().lower()
    raw_en = os.environ.get("TIKTOK_CLOUD_OHTTP_ENABLED", "").strip().lower()
    if raw_req in truthy and raw_en in falsy:
        raise ConfigError(
            "Refusing unauthenticated OHTTP encryption downgrade",
            code="OHTTP_DOWNGRADE_REFUSED",
        )
    ohttp_req = raw_req in truthy
    ohttp_en = ohttp_req or (raw_en in truthy)
    pinned_vk = os.environ.get("TIKTOK_CLOUD_OHTTP_PINNED_VERIFYING_KEY_HEX", "").strip()
    env_vk = os.environ.get("TIKTOK_CLOUD_OHTTP_VERIFYING_KEY_HEX", "").strip()
    if pinned_vk:
        pinned_set = set(parse_ohttp_verifying_keys_hex(pinned_vk))
        if env_vk and not set(parse_ohttp_verifying_keys_hex(env_vk)).issubset(pinned_set):
            raise ConfigError(
                "Refusing unauthenticated override of pinned OHTTP verifying key",
                code="UNTRUSTED_CONFIG_OVERRIDE",
            )
        eff_vk = pinned_vk
    else:
        eff_vk = env_vk

    raw_gen = os.environ.get("TIKTOK_CLOUD_OHTTP_MIN_GENERATION", "0").strip() or "0"
    if not raw_gen.isdigit():
        raise ConfigError(
            "Invalid TIKTOK_CLOUD_OHTTP_MIN_GENERATION", code="INVALID_OHTTP_GENERATION"
        )
    dk_file = os.environ.get("TIKTOK_CLOUD_DEVICE_KEY_FILE", "").strip()
    dk_hex = "" if dk_file else os.environ.get("TIKTOK_CLOUD_DEVICE_KEY_HEX", "").strip()
    return {
        "environment": eff_env,
        "ohttp_enabled": ohttp_en,
        "ohttp_required": ohttp_req,
        "ohttp_bundle_verifying_key_hex": eff_vk,
        "ohttp_expected_service_id": os.environ.get("TIKTOK_CLOUD_OHTTP_SERVICE_ID", "").strip(),
        "ohttp_min_generation": int(raw_gen),
        "ca_bundle_path": os.environ.get("TIKTOK_CLOUD_CA_BUNDLE", "").strip(),
        "device_key_file": dk_file,
        "device_key_hex": dk_hex,
        "device_cng_provider": os.environ.get("TIKTOK_CLOUD_CNG_PROVIDER", "").strip(),
        "device_cng_key_name": os.environ.get("TIKTOK_CLOUD_CNG_KEY_NAME", "").strip(),
        "device_pubkey_hex": os.environ.get("TIKTOK_CLOUD_DEVICE_PUBKEY_HEX", "").strip(),
    }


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
