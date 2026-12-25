"""Fail-closed Remote Cloud Mobile Signing Client for `D:\\TictokCloudServer`."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import http.client
import json
import os
from pathlib import Path
import queue
import re
import socket
import ssl
import sys
import threading
from typing import Any
from urllib.parse import urlparse

_TOKEN_REDACT_RE = re.compile(
    r"(Bearer\s+)[A-Za-z0-9._-]+|TUPCL1\.[A-Za-z0-9._-]+|TUPB1\.[A-Za-z0-9._-]+|TUPR1\.[A-Za-z0-9._-]+|tuprt_[A-Za-z0-9_-]+|tup_live_[A-Za-z0-9_-]+|tk_live_usr_[A-Za-z0-9_-]+",
    re.IGNORECASE,
)
_PROXY_CRED_RE = re.compile(r"(https?|socks5h?|socks4)://[^/\s]+@", re.IGNORECASE)
_SECRET_KV_REDACT_RE = re.compile(
    r"((?:sessionid|sessionid_ss|sid_tt|uid_tt|multi_sids|x-tt-multi-sids|target-session-key|x-tt-token|x-tt-cmpl-token|x-vc-bdturing-verify-ticket|x-tt-sec-device-token|x-tt-session-sign|x-bd-lanusk|x-bd-client-key|tt-ticket-guard-server-data|x-ms-token|sec_device_token|secDeviceToken|secret_key|cloud_token|oidc_device_secret|device_secret|id_token|d_ticket|d-ticket|passport_ticket|verify_ticket|not_login_ticket|profile_key|device_redirect_info|qr_token|qrcode_index_url|qrcode_b64|client_secret|otp_code|otp_code_used|generated_totp_code|password|hotmail_password|refresh_token|totp_secret|totp_2fa|access_token|successful_login_token)[\"']?\s*[:=]\s*[\"']?)[^\"'\s;,&}]+",
    re.IGNORECASE,
)
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


def redact_lease_tokens(text: str) -> str:
    redacted = _PROXY_CRED_RE.sub(r"\1://***:***@", str(text or ""))
    redacted = _SECRET_KV_REDACT_RE.sub(r"\1[REDACTED]", redacted)
    return _TOKEN_REDACT_RE.sub("[REDACTED_LEASE]", redacted)


def is_cloud_mobile_signing_enabled() -> bool:
    return bool(
        os.environ.get("TIKTOK_CLOUD_SIGN_URL", "").strip()
        or os.environ.get("TIKTOK_REMOTE_SIGN_ONLY", "").strip().lower() in ("1", "true", "yes")
    )


def is_remote_sign_only() -> bool:
    return os.environ.get("TIKTOK_REMOTE_SIGN_ONLY", "").strip().lower() in ("1", "true", "yes")


def resolve_cloud_mobile_endpoints() -> list[str]:
    candidates: list[str] = []
    primary = os.environ.get("TIKTOK_CLOUD_SIGN_URL", "").strip()
    if primary:
        candidates.append(primary)
    extra = os.environ.get("TIKTOK_CLOUD_SIGN_FALLBACK_URLS", "")
    for item in extra.split(","):
        u = item.strip()
        if u:
            candidates.append(u)
    out: list[str] = []
    seen: set[str] = set()
    for raw in candidates:
        norm = raw.rstrip("/")
        if norm.endswith("/sign"):
            norm = norm[: -len("/sign")]
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


@dataclass
class _CachedLease:
    path: str = ""
    mtime_ns: int = -1
    token: str = ""


class _CloudAuthRejectedError(PermissionError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class _NonRetryableClientError(RuntimeError):
    pass


def _is_loopback_host(host: str) -> bool:
    norm = host.strip().lower().strip("[]")
    return norm in ("localhost", "127.0.0.1", "::1")


_CLOUD_FAST_SAFE_CATEGORIES = frozenset({
    "feed",
    "stats",
    "creator_stats",
    "heartbeat",
    "discovery",
    "analytics",
})

_CLOUD_FAST_SAFE_PREFIXES = (
    "/aweme/v1/feed",
    "/aweme/v2/feed",
    "/aweme/v1/user/profile",
    "/aweme/v1/aweme/post",
    "/tiktok/v1/creator/",
)

_CLOUD_NATIVE_SENSITIVE_MARKERS = (
    "passport",
    "login",
    "register",
    "device_register",
    "commit",
    "publish",
    "create",
    "frame",
    "security",
    "verify",
    "captcha",
    "wallet",
    "payout",
    "2fa",
    "two_step",
    "digg",
    "comment",
)


_SIGNED_OUTPUT_HEADERS = frozenset({"x-argus", "x-gorgon", "x-ladon", "x-khronos", "x-cylons", "cookie", "user-agent", "x-ss-stub"})
_MAX_SIGN_EXTRA_HEADERS = 32


def _has_ctl_chars(val: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val)


def sanitize_sign_headers(headers: dict[str, str] | None) -> dict[str, str]:
    if not headers:
        return {}
    clean: dict[str, str] = {}
    for raw_k, raw_v in headers.items():
        hk = str(raw_k or "").strip().lower()
        hv = "" if raw_v is None else str(raw_v)
        if _has_ctl_chars(hk) or _has_ctl_chars(hv):
            raise ValueError(f"sign header {hk!r} contains control characters")
        if not hk or hk.startswith(":") or hk in _SIGNED_OUTPUT_HEADERS:
            continue
        if len(hk) > 128 or len(hv) > 4096:
            continue
        clean[hk] = hv
        if len(clean) >= _MAX_SIGN_EXTRA_HEADERS:
            break
    return clean


def _sanitize_sec_device_token(raw: str | None) -> str:
    if not raw:
        return ""
    trimmed = str(raw).strip()
    if not trimmed:
        return ""
    if len(trimmed) > 512:
        raise ValueError("sec_device_token exceeds 512-byte limit")
    if any(ord(c) < 0x20 or ord(c) > 0x7E for c in trimmed):
        raise ValueError("sec_device_token contains invalid control or non-ASCII characters")
    return trimmed


def resolve_cloud_sign_mode(path: str, category: str = "", default_mode: str = "native") -> str:
    mode_cfg = os.environ.get("TIKTOK_CLOUD_FAST_MODE", "").strip().lower()
    norm_path = (path or "").strip().lower()
    norm_cat = (category or "").strip().lower()
    if mode_cfg == "native_only":
        return "native"
    if norm_cat in ("tos_chunk", "tos_upload") or norm_path.startswith("/upload/v1/"):
        return "fast"
    if mode_cfg == "fast_all":
        if any(marker in norm_path for marker in _CLOUD_NATIVE_SENSITIVE_MARKERS):
            return "native"
        if norm_cat in _CLOUD_FAST_SAFE_CATEGORIES or any(
            norm_path.startswith(prefix) for prefix in _CLOUD_FAST_SAFE_PREFIXES
        ):
            return "fast"
    return default_mode


def _allow_plain_http() -> bool:
    if bool(getattr(sys, "frozen", False)):
        return False
    return os.environ.get("TIKTOK_CLOUD_ALLOW_HTTP", "").strip().lower() in ("1", "true", "yes")


class RemoteMobileSignerClient:
    def __init__(self, max_pool_size: int = 32) -> None:
        self._max_pool_size = max_pool_size
        self._pools: dict[tuple[str, str, int], queue.LifoQueue[http.client.HTTPConnection]] = {}
        self._lock = threading.Lock()
        self._lease_cache = _CachedLease()
        self._ssl_ctx = ssl.create_default_context()
        self._ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._public_key_cache: dict[str, str] = {}

    def _read_lease_token(self, *, force_reload: bool = False) -> str:
        lease_file = os.environ.get("TIKTOK_CLOUD_LEASE_FILE", "").strip()
        if lease_file:
            p = Path(lease_file)
            try:
                st = p.stat()
                if not force_reload:
                    with self._lock:
                        if self._lease_cache.path == lease_file and self._lease_cache.mtime_ns == st.st_mtime_ns:
                            return self._lease_cache.token
                tok = p.read_text(encoding="utf-8").strip()
                with self._lock:
                    self._lease_cache = _CachedLease(path=lease_file, mtime_ns=st.st_mtime_ns, token=tok)
                return tok
            except OSError as exc:
                raise RuntimeError(f"Cannot read TIKTOK_CLOUD_LEASE_FILE: {exc}") from exc
        env_tok = os.environ.get("TIKTOK_CLOUD_LEASE_TOKEN", "").strip()
        if env_tok:
            return env_tok
        raise RuntimeError("Missing cloud session lease (set TIKTOK_CLOUD_LEASE_FILE or TIKTOK_CLOUD_LEASE_TOKEN)")

    def _get_queue(self, scheme: str, host: str, port: int) -> queue.LifoQueue[http.client.HTTPConnection]:
        key = (scheme, host, port)
        with self._lock:
            q = self._pools.get(key)
            if q is None:
                q = queue.LifoQueue(maxsize=self._max_pool_size)
                self._pools[key] = q
            return q

    def _make_conn(self, scheme: str, host: str, port: int, timeout: float) -> http.client.HTTPConnection:
        if scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout, context=self._ssl_ctx)
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def _post_one(
        self,
        base_url: str,
        subpath: str,
        payload: dict[str, Any],
        lease: str,
        timeout: float,
    ) -> dict[str, Any]:
        parsed = urlparse(base_url)
        scheme = (parsed.scheme or "https").lower()
        if scheme not in ("https", "http"):
            raise ValueError(f"Unsupported cloud mobile signer scheme: {base_url}")
        host = parsed.hostname or ""
        if not host:
            raise ValueError(f"Invalid cloud mobile signer base URL: {base_url}")
        if scheme == "http" and not _is_loopback_host(host) and not _allow_plain_http():
            raise ValueError(
                f"Refusing plaintext http:// cloud mobile signer for non-loopback host {host}; set https:// or TIKTOK_CLOUD_ALLOW_HTTP=1 for dev"
            )
        port = parsed.port or (443 if scheme == "https" else 80)
        base_path = parsed.path.rstrip("/")
        eff_sub = subpath if subpath.startswith("/") else f"/{subpath}"
        full_path = f"{base_path}{eff_sub}"
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        host_hdr = host if ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)) else f"{host}:{port}"
        headers = {
            "Host": host_hdr,
            "Connection": "keep-alive",
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Content-Length": str(len(body_bytes)),
            "Authorization": f"Bearer {lease}",
            "User-Agent": "TUP-Client/1.0",
        }
        q = self._get_queue(scheme, host, port)
        last_exc: Exception | None = None
        for attempt in range(2):
            conn: http.client.HTTPConnection | None = None
            from_pool = False
            try:
                conn = q.get_nowait()
                conn.timeout = timeout
                if getattr(conn, "sock", None) is not None:
                    conn.sock.settimeout(timeout)
                from_pool = True
            except Exception:
                conn = self._make_conn(scheme, host, port, timeout)

            try:
                if getattr(conn, "sock", None) is None:
                    conn.connect()
                if getattr(conn, "sock", None) is not None:
                    try:
                        conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError:
                        pass
                conn.request("POST", full_path, body=body_bytes, headers=headers)
                resp = conn.getresponse()
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    conn.close()
                    raise _NonRetryableClientError("Cloud signing response exceeded 2 MiB limit")
                status = resp.status
                if resp.will_close:
                    conn.close()
                else:
                    try:
                        q.put_nowait(conn)
                    except Exception:
                        conn.close()
                if status in (401, 403):
                    msg = redact_lease_tokens(raw.decode("utf-8", errors="replace"))
                    raise _CloudAuthRejectedError(status, f"Cloud signing authorization rejected ({status}): {msg}")
                if status in (400, 422, 429):
                    msg = redact_lease_tokens(raw.decode("utf-8", errors="replace"))
                    raise _NonRetryableClientError(f"Cloud signing client error HTTP {status} on {base_url}{eff_sub}: {msg}")
                if status >= 400:
                    msg = redact_lease_tokens(raw.decode("utf-8", errors="replace"))
                    raise RuntimeError(f"Cloud signing HTTP {status} on {base_url}{eff_sub}: {msg}")
                parsed_json = json.loads(raw.decode("utf-8"))
                if isinstance(parsed_json, dict) and "success" in parsed_json:
                    if not parsed_json.get("success"):
                        err_obj = parsed_json.get("error") or {}
                        raise _NonRetryableClientError(redact_lease_tokens(str(err_obj)))
                    data = parsed_json.get("data")
                    if isinstance(data, dict):
                        return data
                    raise RuntimeError("Cloud signing server returned success envelope without object data")
                if isinstance(parsed_json, dict):
                    return parsed_json
                raise RuntimeError("Cloud signing server returned non-object JSON")
            except (PermissionError, _NonRetryableClientError):
                raise
            except Exception as exc:
                last_exc = exc
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                if not from_pool or attempt == 1:
                    break
        raise RuntimeError(redact_lease_tokens(f"Cloud signing request to {base_url}{eff_sub} failed: {last_exc}"))

    def _post_across_endpoints(
        self,
        endpoints: list[str],
        subpath: str,
        payload: dict[str, Any],
        lease: str,
        timeout: float,
    ) -> dict[str, Any]:
        last_err: Exception | None = None
        for base_url in endpoints:
            try:
                return self._post_one(base_url, subpath, payload, lease, timeout)
            except (PermissionError, _NonRetryableClientError, ValueError):
                raise
            except Exception as exc:
                last_err = exc
        assert last_err is not None
        raise last_err

    def request_mobile(
        self,
        subpath: str,
        payload: dict[str, Any],
        *,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        endpoints = resolve_cloud_mobile_endpoints()
        if not endpoints:
            raise RuntimeError("TIKTOK_CLOUD_SIGN_URL is not configured")
        lease = self._read_lease_token()
        try:
            return self._post_across_endpoints(endpoints, subpath, payload, lease, timeout)
        except _CloudAuthRejectedError as exc:
            if exc.status == 401 and os.environ.get("TIKTOK_CLOUD_LEASE_FILE", "").strip():
                refreshed = self._read_lease_token(force_reload=True)
                if refreshed and refreshed != lease:
                    return self._post_across_endpoints(endpoints, subpath, payload, refreshed, timeout)
            raise

    @staticmethod
    def _extract_device_type(device_profile: dict[str, Any] | None) -> str:
        if not isinstance(device_profile, dict):
            return ""
        for key in ("model", "device_type"):
            val = device_profile.get(key)
            if val is not None:
                trimmed = str(val).strip()
                if trimmed:
                    return trimmed
        return ""

    def sign_http(
        self,
        *,
        url: str,
        cookies: str = "",
        device_id: str = "",
        iid: str = "",
        data: str = "",
        stub: str = "",
        data_b64: str = "",
        user_agent: str = "",
        timestamp: int | str | None = None,
        aid: int | None = None,
        sec_device_token: str = "",
        device_profile: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        mode: str = "native",
        timeout: float = 15.0,
    ) -> dict[str, str]:
        payload: dict[str, Any] = {
            "mode": mode,
            "url": url,
            "params": urlparse(url).query,
            "cookie": cookies,
            "device_id": device_id,
            "iid": iid,
            "data": data,
        }
        if stub:
            payload["stub"] = stub.upper()
        if data_b64:
            payload["data_b64"] = data_b64
        if user_agent:
            payload["user_agent"] = user_agent
        if timestamp is not None:
            payload["timestamp"] = int(timestamp)
        if aid is not None:
            payload["aid"] = int(aid)
        clean_sec_tok = _sanitize_sec_device_token(sec_device_token)
        if clean_sec_tok:
            payload["sec_device_token"] = clean_sec_tok
        if device_profile is not None:
            payload["device_profile"] = device_profile
            dev_type = self._extract_device_type(device_profile)
            if dev_type:
                payload["device_type"] = dev_type
        clean_hdrs = sanitize_sign_headers(headers)
        if clean_hdrs:
            payload["headers"] = clean_hdrs
        res = self.request_mobile("/sign", payload, timeout=timeout)
        inner = res.get("result")
        if not res.get("ok") or not isinstance(inner, dict):
            raise RuntimeError(redact_lease_tokens(f"Cloud /sign invalid payload: {res}"))
        return {str(k).lower(): str(v) for k, v in inner.items()}

    def frame_sign(
        self,
        data: str,
        mode: int = 0,
        *,
        device_id: str = "",
        iid: str = "",
        device_profile: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> dict[str, str]:
        eff_did = str(device_id or "").strip()
        eff_iid = str(iid or "").strip()
        if isinstance(device_profile, dict):
            if not eff_did and device_profile.get("deviceId"):
                eff_did = str(device_profile["deviceId"]).strip()
            if not eff_iid and device_profile.get("installId"):
                eff_iid = str(device_profile["installId"]).strip()
        payload: dict[str, Any] = {"data": data, "mode": mode}
        if eff_did:
            payload["device_id"] = eff_did
        if eff_iid:
            payload["iid"] = eff_iid
        if device_profile is not None:
            payload["device_profile"] = device_profile
        res = self.request_mobile("/frame-sign", payload, timeout=timeout)
        inner = res.get("result")
        if not res.get("ok") or not isinstance(inner, dict):
            raise RuntimeError(redact_lease_tokens(f"Cloud /frame-sign invalid payload: {res}"))
        return {str(k).lower(): str(v) for k, v in inner.items()}

    def ttencrypt(
        self,
        data: bytes,
        *,
        gzip: bool = True,
        mode: str = "native",
        os_api: int | None = None,
        timeout: float = 10.0,
    ) -> bytes:
        payload: dict[str, Any] = {
            "mode": mode,
            "data_b64": base64.b64encode(data).decode("ascii"),
            "gzip": bool(gzip),
        }
        if os_api is not None:
            payload["os_api"] = int(os_api)
        res = self.request_mobile("/ttencrypt", payload, timeout=timeout)
        enc_b64 = res.get("encrypted_b64")
        if not res.get("ok") or not enc_b64:
            raise RuntimeError(redact_lease_tokens(f"Cloud /ttencrypt invalid payload: {res}"))
        return base64.b64decode(str(enc_b64))

    @staticmethod
    def _guard_device_handle(seed: bytes) -> str:
        return "seed_" + hashlib.sha256(seed).hexdigest()[:32]

    @staticmethod
    def _allow_wire_seed() -> bool:
        return (not bool(getattr(sys, "frozen", False))) and (
            os.environ.get("TUP_CLOUD_ALLOW_WIRE_SEED", "").strip() == "1"
        )

    @classmethod
    def _prepare_guard_dict(cls, spec: dict[str, Any]) -> dict[str, Any]:
        out = dict(spec)
        if cls._allow_wire_seed():
            return out
        raw_seed_hex = str(out.pop("private_key_seed_hex", "") or "").strip()
        if not str(out.get("device_id") or "").strip() and raw_seed_hex:
            try:
                seed_bytes = bytes.fromhex(raw_seed_hex)
            except ValueError:
                seed_bytes = raw_seed_hex.encode("utf-8")
            out["device_id"] = cls._guard_device_handle(seed_bytes)
        return out

    def get_ticket_guard_public_key_b64(self, seed: bytes, *, timeout: float = 10.0) -> str:
        cache_key = hashlib.sha256(seed).hexdigest()
        with self._lock:
            cached = self._public_key_cache.get(cache_key)
        if cached:
            return cached
        payload: dict[str, Any] = {
            "device_id": self._guard_device_handle(seed),
            "public_key_only": True,
        }
        if self._allow_wire_seed():
            payload["private_key_seed_hex"] = seed.hex()
        res = self.request_mobile("/ticket-guard", payload, timeout=timeout)
        pk = str(res.get("public_key_b64") or "")
        if not pk:
            raise RuntimeError("Cloud /ticket-guard returned empty public_key_b64")
        with self._lock:
            self._public_key_cache[cache_key] = pk
        return pk

    def sign_ticket_guard(
        self,
        *,
        seed: bytes,
        ticket: str,
        request_path: str,
        timestamp_sec: int,
        ts_sign: str = "",
        iteration_version: str = "0",
        timeout: float = 10.0,
    ) -> dict[str, str]:
        payload: dict[str, Any] = {
            "device_id": self._guard_device_handle(seed),
            "ticket": ticket,
            "request_path": request_path,
            "timestamp_sec": int(timestamp_sec),
            "ts_sign": ts_sign,
            "iteration_version": iteration_version,
            "public_key_only": False,
        }
        if self._allow_wire_seed():
            payload["private_key_seed_hex"] = seed.hex()
        res = self.request_mobile("/ticket-guard", payload, timeout=timeout)
        hdrs = res.get("headers")
        if not res.get("ok") or not isinstance(hdrs, dict):
            raise RuntimeError("Cloud /ticket-guard returned invalid headers")
        return {str(k): str(v) for k, v in hdrs.items()}

    def sign_device_guard(
        self,
        *,
        seed: bytes,
        device_token: str,
        request_path: str,
        timestamp_sec: int,
        dtoken_sign: str = "",
        iteration_version: str = "1",
        timeout: float = 10.0,
    ) -> dict[str, str]:
        payload: dict[str, Any] = {
            "device_id": self._guard_device_handle(seed),
            "device_token": device_token,
            "request_path": request_path,
            "timestamp_sec": int(timestamp_sec),
            "dtoken_sign": dtoken_sign,
            "iteration_version": iteration_version,
            "public_key_only": False,
        }
        if self._allow_wire_seed():
            payload["private_key_seed_hex"] = seed.hex()
        res = self.request_mobile("/device-guard", payload, timeout=timeout)
        hdrs = res.get("headers")
        if not res.get("ok") or not isinstance(hdrs, dict):
            raise RuntimeError("Cloud /device-guard returned invalid headers")
        return {str(k): str(v) for k, v in hdrs.items()}

    def sign_upload(self, payload: dict[str, Any], *, timeout: float = 10.0) -> dict[str, Any]:
        res = self.request_mobile("/upload-sign", payload, timeout=timeout)
        if not res.get("ok"):
            raise RuntimeError("Cloud /upload-sign failed")
        return res

    def sign_envelope(
        self,
        *,
        url: str,
        cookies: str = "",
        device_id: str = "",
        iid: str = "",
        data: str = "",
        data_b64: str = "",
        stub: str = "",
        user_agent: str = "",
        timestamp: int | str | None = None,
        aid: int | None = None,
        sec_device_token: str = "",
        device_profile: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        encrypt_body: bool = False,
        gzip: bool = True,
        mode: str = "native",
        ticket_guard: dict[str, Any] | None = None,
        device_guard: dict[str, Any] | None = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        sign_payload: dict[str, Any] = {
            "mode": mode,
            "url": url,
            "params": urlparse(url).query,
            "cookie": cookies,
            "device_id": device_id,
            "iid": iid,
            "data": data,
        }
        if stub:
            sign_payload["stub"] = stub.upper()
        if data_b64:
            sign_payload["data_b64"] = data_b64
        if user_agent:
            sign_payload["user_agent"] = user_agent
        if timestamp is not None:
            sign_payload["timestamp"] = int(timestamp)
        if aid is not None:
            sign_payload["aid"] = int(aid)
        clean_sec_tok = _sanitize_sec_device_token(sec_device_token)
        if clean_sec_tok:
            sign_payload["sec_device_token"] = clean_sec_tok
        if device_profile is not None:
            sign_payload["device_profile"] = device_profile
            dev_type = self._extract_device_type(device_profile)
            if dev_type:
                sign_payload["device_type"] = dev_type
        clean_hdrs = sanitize_sign_headers(headers)
        if clean_hdrs:
            sign_payload["headers"] = clean_hdrs

        req_payload: dict[str, Any] = {
            "mode": mode,
            "encrypt_body": bool(encrypt_body),
            "gzip": bool(gzip),
            "sign": sign_payload,
        }
        if ticket_guard is not None:
            req_payload["ticket_guard"] = self._prepare_guard_dict(ticket_guard)
        if device_guard is not None:
            req_payload["device_guard"] = self._prepare_guard_dict(device_guard)

        res = self.request_mobile("/sign-envelope", req_payload, timeout=timeout)
        hdrs = res.get("headers")
        if not res.get("ok") or not isinstance(hdrs, dict):
            raise RuntimeError(redact_lease_tokens(f"Cloud /sign-envelope invalid payload: {res}"))
        return {
            "encrypted_b64": str(res.get("encrypted_b64") or ""),
            "stub": str(res.get("stub") or ""),
            "headers": {str(k).lower(): str(v) for k, v in hdrs.items()},
        }

    def sign_batch(
        self,
        items: list[dict[str, Any]],
        *,
        timeout: float = 20.0,
    ) -> list[dict[str, str]]:
        if not items:
            return []
        all_results: list[dict[str, str]] = []
        chunk_size = 20
        for start in range(0, len(items), chunk_size):
            raw_chunk = items[start : start + chunk_size]
            chunk: list[dict[str, Any]] = []
            for raw_item in raw_chunk:
                copied = dict(raw_item)
                if "sec_device_token" in copied:
                    clean_tok = _sanitize_sec_device_token(str(copied.get("sec_device_token") or ""))
                    if clean_tok:
                        copied["sec_device_token"] = clean_tok
                    else:
                        copied.pop("sec_device_token", None)
                chunk.append(copied)
            res = self.request_mobile("/batch", {"items": chunk}, timeout=timeout)
            raw_items = res.get("items")
            if not res.get("ok") or not isinstance(raw_items, list) or len(raw_items) != len(chunk):
                raise RuntimeError(redact_lease_tokens(f"Cloud /batch invalid payload: {res}"))
            for item_resp in raw_items:
                if not isinstance(item_resp, dict) or not item_resp.get("ok"):
                    raise RuntimeError(redact_lease_tokens(f"Cloud /batch item failed: {item_resp}"))
                inner = item_resp.get("result")
                if not isinstance(inner, dict):
                    raise RuntimeError("Cloud /batch item missing result dict")
                all_results.append({str(k).lower(): str(v) for k, v in inner.items()})
        return all_results

    def sdi_handshake_start(
        self,
        *,
        device_id: str,
        iid: str,
        device_profile: dict[str, Any] | None = None,
        include_ri_report: bool = True,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        endpoints = resolve_cloud_mobile_endpoints()
        if not endpoints:
            raise RuntimeError("TIKTOK_CLOUD_SIGN_URL is not configured")
        payload: dict[str, Any] = {
            "device_id": str(device_id or "").strip(),
            "iid": str(iid or "").strip(),
            "include_ri_report": bool(include_ri_report),
        }
        if device_profile:
            payload["device_profile"] = dict(device_profile)
        lease = self._read_lease_token()
        last_exc: Exception | None = None
        for base_url in endpoints:
            try:
                res = self._post_one(base_url, "/sdi-handshake/start", payload, lease, timeout)
                res_copy = dict(res)
                res_copy["endpoint_url"] = base_url
                return res_copy
            except (PermissionError, _NonRetryableClientError):
                raise
            except Exception as exc:
                last_exc = exc
        raise RuntimeError(redact_lease_tokens(f"Cloud sdi-handshake/start failed: {last_exc}"))

    def sdi_handshake_continue(
        self,
        *,
        handshake_token: str,
        status_code: int,
        body_b64: str,
        endpoint_url: str = "",
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        endpoints = [endpoint_url.strip()] if endpoint_url.strip() else resolve_cloud_mobile_endpoints()
        if not endpoints:
            raise RuntimeError("TIKTOK_CLOUD_SIGN_URL is not configured")
        payload = {
            "handshake_token": str(handshake_token or "").strip(),
            "status_code": int(status_code),
            "body_b64": str(body_b64 or ""),
        }
        lease = self._read_lease_token()
        res = self._post_one(endpoints[0], "/sdi-handshake/continue", payload, lease, timeout)
        res_copy = dict(res)
        res_copy["endpoint_url"] = endpoints[0]
        return res_copy

    def health(self, *, timeout: float = 5.0) -> dict[str, Any]:
        endpoints = resolve_cloud_mobile_endpoints()
        if not endpoints:
            raise RuntimeError("TIKTOK_CLOUD_SIGN_URL is not configured")
        last_err: Exception | None = None
        for base_url in endpoints:
            parsed = urlparse(base_url)
            scheme = (parsed.scheme or "https").lower()
            if scheme not in ("https", "http"):
                raise ValueError(f"Unsupported cloud mobile signer scheme: {base_url}")
            host = parsed.hostname or ""
            if not host:
                raise ValueError(f"Invalid cloud mobile signer base URL: {base_url}")
            if scheme == "http" and not _is_loopback_host(host) and not _allow_plain_http():
                raise ValueError(
                    f"Refusing plaintext http:// cloud mobile signer for non-loopback host {host}; set https:// or TIKTOK_CLOUD_ALLOW_HTTP=1 for dev"
                )
            port = parsed.port or (443 if scheme == "https" else 80)
            host_hdr = host if ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)) else f"{host}:{port}"
            conn = self._make_conn(scheme, host, port, timeout)
            try:
                conn.request(
                    "GET",
                    "/health",
                    headers={
                        "Host": host_hdr,
                        "Accept": "application/json",
                        "Connection": "close",
                        "User-Agent": "TUP-Client/1.0",
                    },
                )
                resp = conn.getresponse()
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise _NonRetryableClientError("Cloud health response exceeded 2 MiB limit")
                if resp.status != 200:
                    msg = redact_lease_tokens(raw.decode("utf-8", errors="replace"))
                    raise RuntimeError(f"Cloud health HTTP {resp.status} on {scheme}://{host}:{port}/health: {msg}")
                parsed_json = json.loads(raw.decode("utf-8"))
                if not isinstance(parsed_json, dict) or not parsed_json.get("ok"):
                    raise RuntimeError(f"Cloud health unhealthy response from {scheme}://{host}:{port}/health")
                return {
                    "ready": True,
                    "ok": True,
                    "mode": "cloud",
                    "service": str(parsed_json.get("service") or "tup-edge-gateway"),
                    "endpoint": f"{scheme}://{host}:{port}",
                    "encryptor_ready": True,
                    "session_handle": "cloud-edge",
                }
            except (ValueError, _NonRetryableClientError):
                raise
            except Exception as exc:
                last_err = exc
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
        raise RuntimeError(redact_lease_tokens(f"Cloud health check failed: {last_err}"))


REMOTE_MOBILE_SIGNER = RemoteMobileSignerClient()
