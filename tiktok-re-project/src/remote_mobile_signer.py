"""Fail-closed Remote Cloud Mobile Signing facade backed by public `tiktok_signing_sdk`."""

from __future__ import annotations

import base64
import hashlib
import os
import ssl
import sys
import threading
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from tiktok_signing_sdk.config import SigningConfig, resolve_lease_from_file
from tiktok_signing_sdk.constants import CONTRACT_VERSION, MAX_RESPONSE_BYTES
from tiktok_signing_sdk.errors import AuthError, ConfigError, SigningError
from tiktok_signing_sdk.session_tracker import SessionTelemetryTracker
from tiktok_signing_sdk.transport.cloud import CloudTransportAdapter

from .apk_spec import DEFAULT_APP_VERSION
from .remote_mobile_signer_env import (
    allow_plain_http as _allow_plain_http,
)
from .remote_mobile_signer_env import (
    allow_wire_seed as _allow_wire_seed_fn,
)
from .remote_mobile_signer_env import (
    guard_device_handle as _guard_device_handle_fn,
)
from .remote_mobile_signer_env import (
    is_cloud_mobile_signing_enabled,
    is_remote_sign_only,
    redact_lease_tokens,
    resolve_cloud_mobile_endpoints,
    resolve_cloud_sign_mode,
    sanitize_sign_headers,
)
from .remote_mobile_signer_env import (
    is_loopback_host as _is_loopback_host,
)
from .remote_mobile_signer_env import (
    parse_routing_policy as _parse_routing_policy,
)
from .remote_mobile_signer_env import (
    prepare_guard_dict as _prepare_guard_dict_fn,
)
from .remote_mobile_signer_env import (
    resolve_cloud_ohttp_and_device_env as _resolve_ohttp_and_device_env,
)
from .remote_mobile_signer_env import (
    sanitize_sec_device_token as _sanitize_sec_device_token,
)

__all__ = [
    "MAX_RESPONSE_BYTES",
    "REMOTE_MOBILE_SIGNER",
    "RemoteMobileSignerClient",
    "is_cloud_mobile_signing_enabled",
    "is_remote_sign_only",
    "redact_lease_tokens",
    "resolve_cloud_mobile_endpoints",
    "resolve_cloud_sign_mode",
    "sanitize_sign_headers",
]


@dataclass
class _CachedLease:
    path: str = ""
    mtime_ns: int = -1
    token: str = ""


class RemoteMobileSignerClient:
    """Fail-closed Cloud signing client delegating transport to `tiktok_signing_sdk`."""

    def __init__(self, max_pool_size: int = 32, *, device_signer: Any = None) -> None:
        self._max_pool_size = max_pool_size
        self._device_signer = device_signer
        self._lock = threading.Lock()
        self._lease_cache = _CachedLease()
        self._public_key_cache: dict[str, str] = {}
        self._adapters: dict[tuple[Any, ...], CloudTransportAdapter] = {}
        self._session_tracker = SessionTelemetryTracker()
        self._ssl_ctx = ssl.create_default_context()
        self._ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if hasattr(ssl.TLSVersion, "TLSv1_3"):
            self._ssl_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        self._ssl_ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
        self._ssl_ctx.check_hostname = True
        self._ssl_ctx.verify_mode = ssl.CERT_REQUIRED

    def __repr__(self) -> str:
        return (
            f"RemoteMobileSignerClient(max_pool_size={self._max_pool_size}, "
            f"cached_adapters={len(self._adapters)}, "
            f"has_device_signer={self._device_signer is not None})"
        )

    @staticmethod
    def _effective_apk_version(device_profile: dict[str, Any] | None = None) -> str:
        if isinstance(device_profile, dict):
            for key in ("appVersion", "version_name", "app_version"):
                val = str(device_profile.get(key) or "").strip()
                if val:
                    return val
        return os.environ.get("TIKTOK_APK_VERSION", "").strip() or DEFAULT_APP_VERSION

    @staticmethod
    def _extract_device_type(device_profile: dict[str, Any] | None) -> str:
        if not isinstance(device_profile, dict):
            return ""
        for key in ("model", "device_type"):
            val = str(device_profile.get(key) or "").strip()
            if val:
                return val
        return ""

    _guard_device_handle = staticmethod(_guard_device_handle_fn)
    _allow_wire_seed = staticmethod(_allow_wire_seed_fn)
    _prepare_guard_dict = staticmethod(_prepare_guard_dict_fn)

    def _read_lease_token(self, *, force_reload: bool = False) -> str:
        del force_reload
        lease_file = os.environ.get("TIKTOK_CLOUD_LEASE_FILE", "").strip()
        if lease_file:
            try:
                return resolve_lease_from_file(lease_file)
            except ConfigError as exc:
                raise RuntimeError(f"Cannot read TIKTOK_CLOUD_LEASE_FILE: {exc.message}") from exc
        env_tok = os.environ.get("TIKTOK_CLOUD_LEASE_TOKEN", "").strip()
        if env_tok:
            return env_tok
        raise RuntimeError("Missing cloud session lease (set TIKTOK_CLOUD_LEASE_FILE or TIKTOK_CLOUD_LEASE_TOKEN)")

    @staticmethod
    def _resolve_env_and_auth(endpoints: list[str], require_auth: bool) -> tuple[str, str, str, str]:
        frozen = bool(getattr(sys, "frozen", False))
        any_http = any(urlparse(u).scheme.lower() == "http" for u in endpoints)
        all_loopback = all(_is_loopback_host(urlparse(u).hostname or "") for u in endpoints)
        if any_http and (frozen or (not all_loopback and not _allow_plain_http())):
            raise ValueError(f"Refusing plaintext http:// cloud mobile signer for endpoints {endpoints}")
        api_key = os.environ.get("TIKTOK_CLOUD_API_KEY", "").strip()
        lease_file = os.environ.get("TIKTOK_CLOUD_LEASE_FILE", "").strip()
        lease_tok = "" if (api_key or lease_file) else os.environ.get("TIKTOK_CLOUD_LEASE_TOKEN", "").strip()
        if not (api_key or lease_file or lease_tok):
            if require_auth:
                raise RuntimeError(
                    "Missing cloud session lease (set TIKTOK_CLOUD_LEASE_FILE or TIKTOK_CLOUD_LEASE_TOKEN)"
                )
            lease_tok = "health-probe-no-auth"
        env_mode = "test" if (any_http and not frozen) else "production"
        return env_mode, api_key, lease_file, lease_tok

    def _get_adapter(self, *, require_auth: bool = True) -> CloudTransportAdapter:
        endpoints = resolve_cloud_mobile_endpoints()
        if not endpoints:
            raise RuntimeError("TIKTOK_CLOUD_SIGN_URL is not configured")
        frozen = bool(getattr(sys, "frozen", False))
        any_http = any(urlparse(u).scheme.lower() == "http" for u in endpoints)
        default_env, api_key, lease_file, lease_tok = self._resolve_env_and_auth(endpoints, require_auth)
        try:
            mutual_opts = _resolve_ohttp_and_device_env(
                default_env, frozen=frozen, any_http=any_http
            )
        except ConfigError as exc:
            raise self._translate_error(exc) from exc
        env_mode = str(mutual_opts["environment"])
        allow_wire = self._allow_wire_seed() and env_mode != "production"
        allow_http = any_http and (env_mode != "production") and not frozen
        apk_ver = os.environ.get("TIKTOK_APK_VERSION", "").strip() or DEFAULT_APP_VERSION
        key = (
            tuple(endpoints),
            hashlib.sha256(api_key.encode("utf-8")).hexdigest() if api_key else "",
            lease_file,
            hashlib.sha256(lease_tok.encode("utf-8")).hexdigest() if lease_tok else "",
            env_mode,
            allow_wire,
            allow_http,
            apk_ver,
            mutual_opts["ohttp_enabled"],
            mutual_opts["ohttp_required"],
            mutual_opts["ohttp_bundle_verifying_key_hex"],
            mutual_opts["ohttp_expected_service_id"],
            mutual_opts["ohttp_min_generation"],
            mutual_opts["ca_bundle_path"],
            mutual_opts["device_key_file"],
            hashlib.sha256(str(mutual_opts["device_key_hex"]).encode("utf-8")).hexdigest()
            if mutual_opts["device_key_hex"]
            else "",
            mutual_opts["device_cng_provider"],
            mutual_opts["device_cng_key_name"],
            mutual_opts["device_pubkey_hex"],
            id(self._device_signer) if self._device_signer is not None else 0,
        )
        with self._lock:
            cached = self._adapters.get(key)
            if cached is not None:
                return cached
        try:
            cfg_kwargs: dict[str, Any] = {
                "transport": "cloud",
                "base_url": endpoints[0],
                "fallback_urls": tuple(endpoints[1:]),
                "apk_version": apk_ver,
                "routing_policy": _parse_routing_policy(),
                "environment": env_mode,
                "api_key": api_key,
                "lease_file": lease_file,
                "lease_token": lease_tok,
                "strict": True,
                "allow_wire_seed": allow_wire,
                "allow_insecure_test_http": allow_http,
            }
            supported_fields = getattr(SigningConfig, "__dataclass_fields__", {})
            if mutual_opts["ohttp_required"] and "ohttp_required" not in supported_fields:
                raise ConfigError(
                    "Installed tiktok-signing-sdk does not support mandatory OHTTP "
                    "(upgrade tiktok-signing-sdk before enabling TIKTOK_CLOUD_OHTTP_REQUIRED=1)."
                )
            for opt_key in (
                "ohttp_enabled",
                "ohttp_required",
                "ohttp_bundle_verifying_key_hex",
                "ohttp_expected_service_id",
                "ohttp_min_generation",
                "ca_bundle_path",
                "device_key_file",
                "device_key_hex",
                "device_cng_provider",
                "device_cng_key_name",
                "device_pubkey_hex",
            ):
                if opt_key in supported_fields and mutual_opts.get(opt_key) not in ("", None):
                    cfg_kwargs[opt_key] = mutual_opts[opt_key]
            if self._device_signer is not None and "device_signer" in supported_fields:
                cfg_kwargs["device_signer"] = self._device_signer
            cfg = SigningConfig(**cfg_kwargs)
        except ConfigError as exc:
            raise self._translate_error(exc) from exc
        adapter = CloudTransportAdapter(cfg)
        with self._lock:
            self._adapters[key] = adapter
        return adapter

    @staticmethod
    def _translate_error(exc: SigningError) -> BaseException:
        msg = redact_lease_tokens(exc.message)
        if isinstance(exc, AuthError):
            return PermissionError(msg)
        if isinstance(exc, ConfigError) and exc.code in ("INVALID_URL", "INSECURE_TRANSPORT"):
            return ValueError(msg)
        return RuntimeError(msg)

    def _build_sign_dict(self, **kw: Any) -> dict[str, Any]:
        url = str(kw.get("url") or "")
        prof = kw.get("device_profile")
        payload: dict[str, Any] = {
            "contract_version": CONTRACT_VERSION, "apk_version": self._effective_apk_version(prof),
            "mode": str(kw.get("mode") or "native"), "url": url, "params": urlparse(url).query,
            "cookie": str(kw.get("cookies") or ""), "device_id": str(kw.get("device_id") or ""),
            "iid": str(kw.get("iid") or ""), "data": str(kw.get("data") or ""),
        }
        if kw.get("stub"):
            payload["stub"] = str(kw["stub"]).upper()
        for opt in ("data_b64", "user_agent"):
            if kw.get(opt):
                payload[opt] = kw[opt]
        for int_opt in ("timestamp", "aid"):
            if kw.get(int_opt) is not None:
                payload[int_opt] = int(kw[int_opt])
        clean_sec = _sanitize_sec_device_token(kw.get("sec_device_token"))
        if clean_sec:
            payload["sec_device_token"] = clean_sec
        if prof is not None:
            payload["device_profile"] = prof
            dev_type = self._extract_device_type(prof)
            if dev_type:
                payload["device_type"] = dev_type
        clean_hdrs = sanitize_sign_headers(kw.get("headers"))
        if clean_hdrs:
            payload["headers"] = clean_hdrs
        return self._session_tracker.apply(payload)

    def sign_http(
        self,
        *,
        timeout: float = 15.0,
        idempotency_key: str | None = None,
        max_retries: int = 0,
        **kwargs: Any,
    ) -> dict[str, str]:
        try:
            return (
                self._get_adapter()
                .sign(
                    self._build_sign_dict(**kwargs),
                    timeout_sec=timeout,
                    idempotency_key=idempotency_key,
                    max_retries=max_retries,
                )
                .headers
            )
        except SigningError as exc:
            raise self._translate_error(exc) from exc

    def frame_sign(
        self, data: str, mode: int = 0, *, device_id: str = "", iid: str = "",
        device_profile: dict[str, Any] | None = None, timeout: float = 10.0,
    ) -> dict[str, str]:
        prof_did = str(device_profile.get("deviceId") or "").strip() if isinstance(device_profile, dict) else ""
        prof_iid = str(device_profile.get("installId") or "").strip() if isinstance(device_profile, dict) else ""
        eff_did = str(device_id or "").strip() or prof_did
        eff_iid = str(iid or "").strip() or prof_iid
        payload: dict[str, Any] = {
            "contract_version": CONTRACT_VERSION, "apk_version": self._effective_apk_version(device_profile),
            "data": data, "mode": mode,
        }
        if eff_did:
            payload["device_id"] = eff_did
        if eff_iid:
            payload["iid"] = eff_iid
        if device_profile is not None:
            payload["device_profile"] = device_profile
        try:
            return self._get_adapter().frame_sign(payload, timeout_sec=timeout).headers
        except SigningError as exc:
            raise self._translate_error(exc) from exc

    def ttencrypt(
        self, data: bytes, *, gzip: bool = True, mode: str = "native",
        os_api: int | None = None, timeout: float = 10.0,
    ) -> bytes:
        payload: dict[str, Any] = {
            "contract_version": CONTRACT_VERSION, "mode": mode,
            "data_b64": base64.b64encode(data).decode("ascii"), "gzip": bool(gzip),
        }
        if os_api is not None:
            payload["os_api"] = int(os_api)
        try:
            return self._get_adapter().ttencrypt(payload, timeout_sec=timeout).encrypted_bytes
        except SigningError as exc:
            raise self._translate_error(exc) from exc

    def get_ticket_guard_public_key_b64(self, seed: bytes, *, timeout: float = 10.0) -> str:
        cache_key = hashlib.sha256(seed).hexdigest()
        with self._lock:
            if cached := self._public_key_cache.get(cache_key):
                return cached
        payload: dict[str, Any] = {
            "contract_version": CONTRACT_VERSION, "device_id": self._guard_device_handle(seed),
            "public_key_only": True,
        }
        if self._allow_wire_seed():
            payload["private_key_seed_hex"] = seed.hex()
        try:
            res = self._get_adapter().ticket_guard(payload, timeout_sec=timeout)
        except SigningError as exc:
            raise self._translate_error(exc) from exc
        if not res.public_key_b64:
            raise RuntimeError("Cloud /ticket-guard returned empty public_key_b64")
        with self._lock:
            self._public_key_cache[cache_key] = res.public_key_b64
        return res.public_key_b64

    def sign_ticket_guard(
        self, *, seed: bytes, ticket: str, request_path: str, timestamp_sec: int,
        ts_sign: str = "", iteration_version: str = "0", timeout: float = 10.0,
    ) -> dict[str, str]:
        payload: dict[str, Any] = {
            "contract_version": CONTRACT_VERSION, "device_id": self._guard_device_handle(seed),
            "ticket": ticket, "request_path": request_path, "timestamp_sec": int(timestamp_sec),
            "ts_sign": ts_sign, "iteration_version": iteration_version, "public_key_only": False,
        }
        if self._allow_wire_seed():
            payload["private_key_seed_hex"] = seed.hex()
        try:
            return self._get_adapter().ticket_guard(payload, timeout_sec=timeout).headers
        except SigningError as exc:
            raise self._translate_error(exc) from exc

    def sign_device_guard(
        self, *, seed: bytes, device_token: str, request_path: str, timestamp_sec: int,
        dtoken_sign: str = "", iteration_version: str = "1", timeout: float = 10.0,
    ) -> dict[str, str]:
        payload: dict[str, Any] = {
            "contract_version": CONTRACT_VERSION, "device_id": self._guard_device_handle(seed),
            "device_token": device_token, "request_path": request_path, "timestamp_sec": int(timestamp_sec),
            "dtoken_sign": dtoken_sign, "iteration_version": iteration_version, "public_key_only": False,
        }
        if self._allow_wire_seed():
            payload["private_key_seed_hex"] = seed.hex()
        try:
            return self._get_adapter().device_guard(payload, timeout_sec=timeout).headers
        except SigningError as exc:
            raise self._translate_error(exc) from exc

    def sign_upload(self, payload: dict[str, Any], *, timeout: float = 10.0) -> dict[str, Any]:
        wire = {**payload, "contract_version": CONTRACT_VERSION}
        try:
            res = self._get_adapter().upload_sign(wire, timeout_sec=timeout)
        except SigningError as exc:
            raise self._translate_error(exc) from exc
        return {"ok": True, "authorization": res.authorization, "headers": res.headers}

    def sign_envelope(
        self, *, encrypt_body: bool = False, gzip: bool = True, mode: str = "native",
        ticket_guard: dict[str, Any] | None = None, device_guard: dict[str, Any] | None = None,
        timeout: float = 15.0, **sign_kwargs: Any,
    ) -> dict[str, Any]:
        sign_payload = self._build_sign_dict(mode=mode, **sign_kwargs)
        req_payload: dict[str, Any] = {
            "contract_version": CONTRACT_VERSION, "apk_version": sign_payload["apk_version"],
            "mode": mode, "encrypt_body": bool(encrypt_body), "gzip": bool(gzip), "sign": sign_payload,
        }
        if ticket_guard is not None:
            req_payload["ticket_guard"] = self._prepare_guard_dict(ticket_guard)
        if device_guard is not None:
            req_payload["device_guard"] = self._prepare_guard_dict(device_guard)
        try:
            res = self._get_adapter().sign_envelope(req_payload, timeout_sec=timeout)
        except SigningError as exc:
            raise self._translate_error(exc) from exc
        return {"encrypted_b64": res.encrypted_b64, "stub": res.stub, "headers": res.headers}

    def sign_batch(self, items: list[dict[str, Any]], *, timeout: float = 20.0) -> list[dict[str, str]]:
        if not items:
            return []
        prepared: list[dict[str, Any]] = []
        for raw_item in items:
            copied = dict(raw_item)
            copied.setdefault("contract_version", CONTRACT_VERSION)
            copied.setdefault("apk_version", self._effective_apk_version(copied.get("device_profile")))
            if "sec_device_token" in copied:
                clean_tok = _sanitize_sec_device_token(str(copied.get("sec_device_token") or ""))
                if clean_tok:
                    copied["sec_device_token"] = clean_tok
                else:
                    copied.pop("sec_device_token", None)
            prepared.append(copied)
        try:
            return [item.headers for item in self._get_adapter().sign_batch(prepared, timeout_sec=timeout).confirmed]
        except SigningError as exc:
            raise self._translate_error(exc) from exc

    def _sdi_dict(self, res: Any) -> dict[str, Any]:
        return {
            "ok": True, "handshake_token": res.handshake_token, "done": res.done, "step": res.step,
            "request": res.request, "sec_device_token": res.sec_device_token,
            "ri_report_sent": res.ri_report_sent, "steps_completed": res.steps_completed,
            "endpoint_url": res.endpoint_url,
        }

    def sdi_handshake_start(
        self, *, device_id: str, iid: str, device_profile: dict[str, Any] | None = None,
        include_ri_report: bool = True, timeout: float = 15.0,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contract_version": CONTRACT_VERSION, "apk_version": self._effective_apk_version(device_profile),
            "device_id": str(device_id or "").strip(), "iid": str(iid or "").strip(),
            "include_ri_report": bool(include_ri_report),
        }
        if device_profile:
            payload["device_profile"] = dict(device_profile)
        try:
            return self._sdi_dict(self._get_adapter().sdi_handshake_start(payload, timeout_sec=timeout))
        except SigningError as exc:
            raise self._translate_error(exc) from exc

    def sdi_handshake_continue(
        self, *, handshake_token: str, status_code: int, body_b64: str,
        endpoint_url: str = "", timeout: float = 15.0,
    ) -> dict[str, Any]:
        payload = {
            "handshake_token": str(handshake_token or "").strip(), "status_code": int(status_code),
            "body_b64": str(body_b64 or ""), "endpoint_url": endpoint_url.strip(),
        }
        try:
            return self._sdi_dict(
                self._get_adapter().sdi_handshake_continue(payload, timeout_sec=timeout)
            )
        except SigningError as exc:
            raise self._translate_error(exc) from exc

    def health(self, *, timeout: float = 5.0) -> dict[str, Any]:
        try:
            res = self._get_adapter(require_auth=False).health(timeout_sec=timeout)
        except SigningError as exc:
            raise self._translate_error(exc) from exc
        return {
            "ready": res.ready, "ok": res.ok, "mode": "cloud", "service": res.service,
            "endpoint": res.endpoint, "encryptor_ready": res.encryptor_ready,
            "session_handle": "cloud-edge", "contract_version": res.contract_version,
            "supported_apk_versions": list(res.supported_apk_versions),
        }


REMOTE_MOBILE_SIGNER = RemoteMobileSignerClient()
