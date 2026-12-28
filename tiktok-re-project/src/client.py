"""Cronet/Android-parity HTTP client for TikTok v36.5.4 using primp (Rust/BoringSSL)."""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from typing import Any, Iterable
from urllib.parse import urlencode

try:
    import primp
except ImportError:  # pragma: no cover - fallback when primp is not installed in a consumer venv
    primp = None  # type: ignore[assignment]

from .api_catalog import generate_tiktok_trace_id, serialize_canonical_headers
from .apk_spec import get_apk_version_spec
from .exceptions import TransportError
from .hardware_dna import get_authentic_oem_pool
from .protocols import ApiResponse
from .signer import resolve_unidbg_url, sign_request
from .transport_pipeline import (
    CurlCffiCronetTransport,
    PrimpBoringSSLTransport,
    StandardUrllibTransport,
    TemporalAnchor,
    TikTokQuicCronetEngine,
    TikTokTransportAdapter,
    format_cronet_network_headers,
    normalize_proxy_url_for_remote_dns,
)
from .ttencrypt import compute_x_ss_stub, maybe_encrypt_body, resolve_unidbg_ttencrypt_url

def build_default_user_agent(seed: str = "", app_version: str | None = None) -> str:
    spec = get_apk_version_spec(app_version)
    pool = get_authentic_oem_pool()
    candidates = [oem for oem in pool if oem.model != "Pixel 7"] or list(pool)
    idx = int.from_bytes(hashlib.sha256((seed or "tup-client-ua").encode("utf-8")).digest()[:4], "big") % len(candidates)
    oem = candidates[idx]
    return (
        f"com.zhiliaoapp.musically/{spec.version_code} "
        f"(Linux; U; Android {oem.os_version}; en; {oem.model}; Build/{oem.build_id};tt-ok/{spec.tt_ok_version})"
    )


DEFAULT_UA = build_default_user_agent(seed="tup-client-ua")


class TikTokClient:
    """HTTP client using primp (Android/Chrome TLS+HTTP2), native libEncryptor, and Unidbg/MetaSec signing."""

    def __init__(
        self,
        device_id: str = "",
        iid: str = "",
        aid: int = 1233,
        user_agent: str = "",
        impersonate: str = "chrome107",
        impersonate_os: str = "android",
        proxy: str | None = None,
        timeout: float = 15.0,
        sign_server: str | None = None,
        use_unidbg: bool = True,
        fallback_python: bool = True,
    ) -> None:
        self.device_id = device_id
        self.iid = iid
        self.aid = aid
        self.user_agent = user_agent or build_default_user_agent(seed=device_id or "tup-client-ua")
        eff_sign = resolve_unidbg_url(sign_server)
        self.sign_server = eff_sign
        self.ttencrypt_url = resolve_unidbg_ttencrypt_url(eff_sign.rsplit("/", 1)[0] + "/ttencrypt")
        self.use_unidbg = use_unidbg
        self.fallback_python = fallback_python
        self.impersonate = impersonate
        self.impersonate_os = impersonate_os
        self.timeout = timeout
        self.proxy = normalize_proxy_url_for_remote_dns(proxy)
        self.quic_engine = TikTokQuicCronetEngine()
        self._cookie_lock = threading.RLock()
        self._cookie_cache: dict[str, str] = {}
        self._deleted_cookies: set[str] = set()
        self.session: Any = None
        self._web_transport: TikTokTransportAdapter | None = None
        self.transport: TikTokTransportAdapter = self._init_transport()

    def _init_transport(self) -> TikTokTransportAdapter:
        cffi_target = self.impersonate if "_" not in self.impersonate else "chrome107"
        cronet = CurlCffiCronetTransport(
            proxy_url=self.proxy,
            impersonate=cffi_target,
            quic_engine=self.quic_engine,
        )
        if "_" not in self.impersonate and cronet.has_native_curl_cffi:
            self.session = cronet._cffi_session
            return cronet
        if primp is not None:
            primp_target = "chrome_146" if "_" not in self.impersonate else self.impersonate
            self.session = primp.Client(
                impersonate=primp_target,
                impersonate_os=self.impersonate_os,
                proxy=self.proxy,
                timeout=self.timeout,
                cookie_store=True,
                follow_redirects=False,
            )
            self.session.headers = {}
            return PrimpBoringSSLTransport(
                self.session,
                quic_engine=self.quic_engine,
                proxy_url=self.proxy,
                impersonate=primp_target,
                impersonate_os=self.impersonate_os,
                timeout=self.timeout,
            )
        if cronet.has_native_curl_cffi:
            self.session = cronet._cffi_session
            return cronet
        return StandardUrllibTransport(proxy_url=self.proxy)

    def get_web_transport(self) -> TikTokTransportAdapter:
        """Return a lazy Windows Desktop Chrome BoringSSL transport matching `host_type in ('web', 'webcast_web')`."""
        with self._cookie_lock:
            if self._web_transport is not None:
                return self._web_transport
            if primp is not None:
                web_session = primp.Client(
                    impersonate="chrome_146",
                    impersonate_os="windows",
                    proxy=self.proxy,
                    timeout=self.timeout,
                    cookie_store=False,
                    follow_redirects=False,
                )
                web_session.headers = {}
                self._web_transport = PrimpBoringSSLTransport(
                    web_session,
                    quic_engine=self.quic_engine,
                    proxy_url=self.proxy,
                    impersonate="chrome_146",
                    impersonate_os="windows",
                    timeout=self.timeout,
                )
                return self._web_transport
            self._web_transport = self.transport
            return self._web_transport

    def set_proxy(self, proxy: str | None) -> str | None:
        """Bind or rotate the underlying BoringSSL `primp.Client` proxy while preserving session cookies & QUIC state."""
        with self._cookie_lock:
            existing_cookies = self.export_cookies()
            self.proxy = normalize_proxy_url_for_remote_dns(proxy)
            self._web_transport = None
            self.transport = self._init_transport()
            if existing_cookies:
                self.import_cookies(existing_cookies)
            return self.proxy

    def export_cookies(self) -> dict[str, str]:
        with self._cookie_lock:
            merged = dict(self._cookie_cache)
            try:
                if hasattr(self.session, "get_cookies"):
                    for dom in (
                        "https://api16-normal-c-useast1a.tiktokv.com",
                        "https://api16-normal-c-useast2a.tiktokv.com",
                        "https://api16-normal-useast5.tiktokv.us",
                        "https://api16-normal-c-alisg.tiktokv.com",
                        "https://api16-normal-no1a.tiktokv.eu",
                        "https://www.tiktok.com",
                    ):
                        try:
                            c_map = self.session.get_cookies(dom)
                            if isinstance(c_map, dict):
                                for k, v in c_map.items():
                                    sk = str(k)
                                    if sk and sk not in self._deleted_cookies and v is not None and str(v) != "":
                                        merged[sk] = str(v)
                        except Exception:
                            pass
                elif hasattr(self.session, "cookies"):
                    for k, v in dict(self.session.cookies).items():
                        sk = str(k)
                        if sk and sk not in self._deleted_cookies and v is not None and str(v) != "":
                            merged[sk] = str(v)
            except Exception:
                pass
            for dk in self._deleted_cookies:
                merged.pop(dk, None)
            self._cookie_cache = dict(merged)
            return merged

    def import_cookies(self, cookies: dict[str, str]) -> None:
        if not cookies:
            return
        with self._cookie_lock:
            clean = {str(k): str(v) for k, v in cookies.items() if k and v is not None and str(v) != ""}
            for k in clean:
                self._deleted_cookies.discard(k)
            self._cookie_cache.update(clean)
            try:
                if hasattr(self.session, "set_cookies"):
                    for dom in (
                        "https://api16-normal-c-useast1a.tiktokv.com",
                        "https://api16-normal-c-useast2a.tiktokv.com",
                        "https://api16-normal-useast5.tiktokv.us",
                        "https://api16-normal-c-alisg.tiktokv.com",
                        "https://api16-normal-no1a.tiktokv.eu",
                        "https://www.tiktok.com",
                    ):
                        try:
                            self.session.set_cookies(dom, clean)
                        except Exception:
                            pass
                elif hasattr(self.session, "cookies"):
                    self.session.cookies.update(clean)
            except Exception:
                pass

    def delete_cookies(self, names: Iterable[str]) -> None:
        clean_names = [str(n).strip() for n in (names or ()) if str(n).strip()]
        if not clean_names:
            return
        with self._cookie_lock:
            cleared = {n: "" for n in clean_names}
            for n in clean_names:
                self._cookie_cache.pop(n, None)
                self._deleted_cookies.add(n)
            try:
                if hasattr(self.session, "set_cookies"):
                    for dom in (
                        "https://api16-normal-c-useast1a.tiktokv.com",
                        "https://api16-normal-c-useast2a.tiktokv.com",
                        "https://api16-normal-useast5.tiktokv.us",
                        "https://api16-normal-c-alisg.tiktokv.com",
                        "https://api16-normal-no1a.tiktokv.eu",
                        "https://www.tiktok.com",
                    ):
                        try:
                            self.session.set_cookies(dom, cleared)
                        except Exception:
                            pass
                elif hasattr(self.session, "cookies"):
                    jar = self.session.cookies
                    for n in clean_names:
                        if hasattr(jar, "delete"):
                            try:
                                jar.delete(n)
                            except Exception:
                                pass
                        elif hasattr(jar, "pop"):
                            try:
                                jar.pop(n, None)
                            except Exception:
                                pass
            except Exception:
                pass

    def build_url(self, base_url: str, params: list[tuple[str, str]] | dict[str, str]) -> str:
        """Preserve exact parameter order when building URL before signing."""
        if not params:
            return base_url
        qs = urlencode(params, safe=":/")
        sep = "&" if "?" in base_url else "?"
        return f"{base_url}{sep}{qs}"

    def prepare_request(
        self,
        method: str,
        url: str,
        body: bytes = b"",
        encrypt_body: bool = True,
        extra_headers: dict[str, str] | None = None,
        cookies: str = "",
        khronos: int | None = None,
    ) -> dict[str, Any]:
        """Prepare final URL, encrypted body, X-SS-STUB, and MetaSec headers in exact APK order."""
        anchor = TemporalAnchor.now(ts_sec=khronos)
        ts = anchor.epoch_sec
        prof = getattr(self, "profile", None)
        final_body, encrypted = maybe_encrypt_body(
            body,
            encrypt=encrypt_body,
            use_unidbg=self.use_unidbg,
            ttencrypt_url=self.ttencrypt_url,
            fallback_python=self.fallback_python,
            os_api=getattr(prof, "os_api", None),
        )
        stub = compute_x_ss_stub(final_body) if final_body else ""
        cookie_hdr = cookies or "; ".join(f"{k}={v}" for k, v in self.export_cookies().items())
        cookies_map = self.export_cookies()
        is_logged_in = 1 if cookies_map.get("sessionid") else 0
        has_did = bool(self.device_id and self.iid)
        net_hdrs = format_cronet_network_headers(rtt_ms=38, access=getattr(prof, "access", None) or "wifi")
        headers: dict[str, str] = {
            "accept": "application/json",
            "accept-encoding": "gzip",
            "passport-sdk-version": "6030790",
            "rpc-persist-pyxis-policy-v-tnc": "1",
            "sdk-version": "2",
            "user-agent": self.user_agent,
            "x-metasec-event-source": "native",
            "x-metasec-pns-event-id": str(uuid.uuid4()),
            "x-ss-dp": str(self.aid),
            "x-ss-req-ticket": anchor.rticket_str,
            "x-tt-dm-status": f"login={is_logged_in};ct=1;rt={1 if is_logged_in else 7}",
            "x-tt-pba-enable": "1",
            "x-tt-request-tag": f"t=0;n={0 if has_did else 1}",
            "x-tt-store-region": (cookies_map.get("store-country-code") or getattr(prof, "region", "") or "us").lower(),
            "x-tt-store-region-src": "uid" if is_logged_in else "did",
            "x-tt-trace-id": generate_tiktok_trace_id(device_id=self.device_id, aid=self.aid),
            "x-vc-bdturing-sdk-version": "2.3.8.i18n",
            **net_hdrs,
        }
        if encrypted:
            headers["content-type"] = "application/octet-stream;tt-data=a"
        if stub:
            headers["x-ss-stub"] = stub
        if cookie_hdr:
            headers["cookie"] = cookie_hdr
        if extra_headers:
            headers.update(extra_headers)
        sign_kwargs: dict[str, Any] = {}
        if prof is not None and hasattr(prof, "to_unidbg_device_profile"):
            ud = prof.to_unidbg_device_profile(
                device_id=self.device_id,
                install_id=self.iid,
                has_session=bool(is_logged_in),
            )
            if int(ud.get("coldStartSec") or 0) <= 0:
                dna_hex = getattr(prof, "hardware_dna_hash", "") or ""
                cold_off = 1 + (int(dna_hex[:8], 16) % 5) if len(dna_hex) >= 8 else 2
                ud["coldStartSec"] = max(1, ts - cold_off)
            ud.setdefault("requestTimestampMs", anchor.epoch_ms)
            sign_kwargs["device_profile"] = ud
        sig_headers = sign_request(
            url,
            stub=stub,
            cookies=cookie_hdr,
            device_id=self.device_id,
            iid=self.iid,
            aid=self.aid,
            khronos=ts,
            use_unidbg=self.use_unidbg,
            sign_server=self.sign_server,
            fallback_python=self.fallback_python,
            user_agent=self.user_agent,
            headers=headers,
            **sign_kwargs,
        )
        headers.update(sig_headers)
        headers = serialize_canonical_headers(headers)

        return {
            "method": method.upper(),
            "url": url,
            "headers": headers,
            "body": final_body,
            "body_encrypted": encrypted,
        }

    @staticmethod
    def decode_protobuf_feed_response(raw_bytes: bytes) -> dict[str, Any] | None:
        """Decode binary `application/x-protobuf` `FeedItemList` responses (e.g. `/aweme/v2/feed/`)
        into a structured dictionary compatible with `/aweme/v1/feed/` (`status_code`, `has_more`, `aweme_list`)."""
        import re as _re

        if not raw_bytes or len(raw_bytes) < 16:
            return None
        # Verify FeedItemList header prefix: field 1 (0x08 status_code), field 2 (0x10 min_cursor)
        if raw_bytes[0] != 0x08:
            return None
        status_code = raw_bytes[1]
        has_more = 1 if b"\x18\x00 \x01" in raw_bytes[:32] or b" \x01*" in raw_bytes[:32] else 0
        items: list[dict[str, Any]] = []
        seen_awemes: set[str] = set()
        # Match AwemeStruct entries: \n\x13<19-digit aweme_id>\x12<len><desc>
        for m in _re.finditer(rb"\n\x13([0-9]{19})(?:\x12([\x00-\x7f])([^\x00-\x1f]{0,127}))?", raw_bytes):
            aid = m.group(1).decode("ascii")
            if aid in seen_awemes:
                continue
            seen_awemes.add(aid)
            desc = ""
            if m.group(2) and m.group(3):
                d_len = m.group(2)[0]
                desc = m.group(3)[:d_len].decode("utf-8", errors="replace")
            items.append({"aweme_id": aid, "desc": desc})
        if not items and status_code != 0:
            return None
        return {
            "status_code": int(status_code),
            "min_cursor": 0,
            "max_cursor": 0,
            "has_more": has_more,
            "wire_format": "application/x-protobuf",
            "aweme_count": len(items),
            "aweme_list": items,
        }

    def execute(self, prepared: dict[str, Any]) -> ApiResponse:
        """Execute a prepared signed request through the active In-Process BoringSSL Transport Adapter."""
        try:
            active_transport = self.get_web_transport() if prepared.get("use_web_transport") else self.transport
            resp = active_transport.execute_prepared(prepared, timeout=self.timeout)
            if resp.json_data is None and resp.body:
                ct = ""
                for k, v in (resp.headers or {}).items():
                    if k.lower() == "content-type":
                        ct = v.lower()
                        break
                if "protobuf" in ct or (resp.body[:2] == b"\x08\x00" and len(resp.body) > 64):
                    decoded_pb = self.decode_protobuf_feed_response(resp.body)
                    if decoded_pb is not None:
                        return ApiResponse(
                            status_code=resp.status_code,
                            headers=resp.headers,
                            body=resp.body,
                            url=resp.url,
                            json_data=decoded_pb,
                            error=resp.error,
                        )
            return resp
        except Exception as exc:
            raise TransportError(f"HTTP request to {prepared['url']} failed: {exc}") from exc

    def request(
        self,
        method: str,
        base_url: str,
        params: list[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes = b"",
        encrypt_body: bool = True,
        extra_headers: dict[str, str] | None = None,
        cookies: str = "",
        timeout: int = 15,
    ):
        url = self.build_url(base_url, params or {})
        req = self.prepare_request(
            method,
            url,
            body=body,
            encrypt_body=encrypt_body,
            extra_headers=extra_headers,
            cookies=cookies,
        )
        return self.session.request(
            req["method"],
            req["url"],
            headers=req["headers"],
            content=req["body"] if req["body"] else None,
        )
