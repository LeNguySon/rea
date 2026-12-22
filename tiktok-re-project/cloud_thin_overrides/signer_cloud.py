"""Cloud-Thin Signer Override (Zero local mobile signing algorithms)."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import secrets
import time
from typing import Any
from urllib.parse import urlparse

from .remote_mobile_signer import (
    REMOTE_MOBILE_SIGNER,
    is_cloud_mobile_signing_enabled,
    resolve_cloud_sign_mode,
)

DEFAULT_UNIDBG_URL = ""
DEFAULT_WEB_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/146.0.0.0 Safari/537.36"
)
TIKTOK_SHIFTED_ALPHABET = "Dkdpgh4ZKsQB80/Mfvw36XI1R25-WUAlEi7NLboqYTOPuzmFjJnryx9HVGcaStCe"


def is_strict_signing(fallback_python: bool = False) -> bool:
    return True


def resolve_unidbg_url(sign_server: str | None = None) -> str:
    return ""


def resolve_unidbg_endpoints(primary_url: str | None = None, *, suffix: str | None = None) -> list[str]:
    return []


class UnidbgKeepAliveClient:
    def request_json(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        raise PermissionError("Local Unidbg is disabled in cloud-thin builds; activate a cloud session.")

    def post_json(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        raise PermissionError("Local Unidbg is disabled in cloud-thin builds; activate a cloud session.")

    def stats(self) -> dict[str, Any]:
        return {}


UNIDBG_KEEPALIVE_POOL = UnidbgKeepAliveClient()


def _require_cloud_mobile_signing() -> None:
    if not is_cloud_mobile_signing_enabled():
        raise PermissionError("Local mobile signing is disabled in cloud-thin builds; activate a cloud session.")


def gorgon_sign(*args: Any, **kwargs: Any) -> tuple[str, str]:
    raise PermissionError("Local mobile signing is disabled in cloud-thin builds.")


def ladon_sign(*args: Any, **kwargs: Any) -> str:
    raise PermissionError("Local mobile signing is disabled in cloud-thin builds.")


def argus_sign(*args: Any, **kwargs: Any) -> str:
    raise PermissionError("Local mobile signing is disabled in cloud-thin builds.")


def unidbg_sign(
    url: str,
    cookies: str = "",
    device_id: str = "",
    iid: str = "",
    data: str = "",
    stub: str = "",
    data_b64: str = "",
    user_agent: str = "",
    timestamp: int | str | None = None,
    device_profile: dict[str, Any] | None = None,
    sign_server: str | None = None,
    timeout: float = 15.0,
    sec_device_token: str = "",
    headers: dict[str, str] | None = None,
) -> dict[str, str]:
    _require_cloud_mobile_signing()
    return REMOTE_MOBILE_SIGNER.sign_http(
        url=url,
        cookies=cookies,
        device_id=device_id,
        iid=iid,
        data=data,
        stub=stub,
        data_b64=data_b64,
        user_agent=user_agent,
        timestamp=timestamp,
        sec_device_token=sec_device_token,
        device_profile=device_profile,
        headers=headers,
        mode="native",
        timeout=timeout,
    )


def frame_sign(
    data: str,
    mode: int = 0,
    sign_server: str | None = None,
    timeout: float = 10.0,
    *,
    device_id: str = "",
    iid: str = "",
    device_profile: dict[str, Any] | None = None,
    fallback_python: bool = True,
) -> dict[str, str]:
    _require_cloud_mobile_signing()
    return REMOTE_MOBILE_SIGNER.frame_sign(
        data,
        mode=mode,
        device_id=device_id,
        iid=iid,
        device_profile=device_profile,
        timeout=timeout,
    )


def sdi_handshake_start(
    *,
    device_id: str,
    iid: str,
    device_profile: dict[str, Any] | None = None,
    include_ri_report: bool = True,
    sign_server: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    _require_cloud_mobile_signing()
    return REMOTE_MOBILE_SIGNER.sdi_handshake_start(
        device_id=device_id,
        iid=iid,
        device_profile=device_profile,
        include_ri_report=include_ri_report,
        timeout=timeout,
    )


def sdi_handshake_continue(
    *,
    handshake_token: str,
    status_code: int,
    body_b64: str,
    endpoint_url: str = "",
    sign_server: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    _require_cloud_mobile_signing()
    return REMOTE_MOBILE_SIGNER.sdi_handshake_continue(
        handshake_token=handshake_token,
        status_code=status_code,
        body_b64=body_b64,
        endpoint_url=endpoint_url,
        timeout=timeout,
    )


def sign_request(
    url: str,
    stub: str = "",
    cookies: str = "",
    device_id: str = "",
    iid: str = "",
    aid: int = 1233,
    khronos: int | None = None,
    use_unidbg: bool = True,
    sign_server: str | None = None,
    fallback_python: bool = True,
    data: str = "",
    data_b64: str = "",
    user_agent: str = "",
    device_profile: dict[str, Any] | None = None,
    sec_device_token: str = "",
    headers: dict[str, str] | None = None,
) -> dict[str, str]:
    _require_cloud_mobile_signing()
    eff_mode = resolve_cloud_sign_mode(urlparse(url).path, default_mode="native") if use_unidbg else "fast"
    return REMOTE_MOBILE_SIGNER.sign_http(
        url=url,
        cookies=cookies,
        device_id=device_id,
        iid=iid,
        data=data,
        stub=stub,
        data_b64=data_b64,
        user_agent=user_agent,
        timestamp=khronos,
        aid=aid,
        sec_device_token=sec_device_token,
        device_profile=device_profile,
        headers=headers,
        mode=eff_mode,
    )


class UnidbgSigner:
    def __init__(
        self,
        sign_server: str = DEFAULT_UNIDBG_URL,
        aid: int = 1233,
        fallback_python: bool = True,
    ) -> None:
        self.sign_server = sign_server
        self.aid = aid
        self.fallback_python = False

    def sign(
        self,
        url: str,
        *,
        stub: str = "",
        cookies: str = "",
        device_id: str = "",
        iid: str = "",
        user_agent: str = "",
        data: str = "",
        khronos: int | None = None,
        device_profile: dict[str, Any] | None = None,
        sec_device_token: str = "",
        headers: dict[str, str] | None = None,
    ) -> dict[str, str]:
        return sign_request(
            url,
            stub=stub,
            cookies=cookies,
            device_id=device_id,
            iid=iid,
            aid=self.aid,
            khronos=khronos,
            use_unidbg=True,
            sign_server=self.sign_server,
            fallback_python=False,
            data=data,
            user_agent=user_agent,
            device_profile=device_profile,
            sec_device_token=sec_device_token,
            headers=headers,
        )


class PurePythonSigner:
    def __init__(self, aid: int = 1233) -> None:
        self.aid = aid

    def sign(self, *args: Any, **kwargs: Any) -> dict[str, str]:
        raise PermissionError("Pure-Python local mobile signing is disabled in cloud-thin builds.")


def compute_x_bogus(*args: Any, **kwargs: Any) -> str:
    raise PermissionError("Web X-Bogus signing runs in GoLogin Orbita 139 browser.")


def generate_acrawler_signature(*args: Any, **kwargs: Any) -> str:
    raise PermissionError("Web acrawler signing runs in GoLogin Orbita 139 browser.")


def generate_web_ms_token(seed: str = "", length: int = 107) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
    if not seed:
        return "".join(alphabet[b % len(alphabet)] for b in secrets.token_bytes(length))
    digest = hashlib.sha512(seed.encode("utf-8")).digest() + hashlib.sha512(f"{seed}:2".encode("utf-8")).digest()
    return "".join(alphabet[digest[i % len(digest)] % len(alphabet)] for i in range(length))


def generate_web_ttwid(seed: str = "", timestamp: int | None = None) -> str:
    ts = int(timestamp if timestamp is not None else time.time())
    u1 = hashlib.md5(f"ttwid1:{seed}:{ts}".encode("utf-8")).hexdigest() if seed else secrets.token_hex(16)
    u2 = hashlib.md5(f"ttwid2:{seed}:{ts}".encode("utf-8")).hexdigest() if seed else secrets.token_hex(16)
    raw_header = f"1%7C{u1}:{ts}:{u2}"
    e1 = hashlib.sha256(raw_header.encode("utf-8")).digest()
    e2 = hashlib.sha512(f"{raw_header}:{u2}".encode("utf-8")).digest()
    encoded = base64.urlsafe_b64encode(e1 + e2).decode("ascii").rstrip("=")
    return f"1%7C{encoded}_{u1}"


def generate_s_v_web_id(seed: str = "", timestamp_ms: int | None = None) -> str:
    now_ms = int(timestamp_ms if timestamp_ms is not None else time.time() * 1000)
    now_hex = f"{now_ms:x}"
    tail = hashlib.md5(f"svweb:{seed}:{now_ms}".encode("utf-8")).hexdigest() if seed else secrets.token_hex(16)
    return f"verify_{now_hex}_{tail}"


@dataclass(frozen=True, slots=True)
class TikTokWebSignResult:
    success: bool
    x_bogus: str
    ms_token: str
    signature_web: str
    ttwid: str
    s_v_web_id: str
    x_secsdk_csrf_token: str
    x_khronos: int
    x_ss_stub: str
    signed_url: str
    headers: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "x_bogus": self.x_bogus,
            "ms_token": self.ms_token,
            "signature_web": self.signature_web,
            "ttwid": self.ttwid,
            "s_v_web_id": self.s_v_web_id,
            "x_secsdk_csrf_token": self.x_secsdk_csrf_token,
            "x_khronos": self.x_khronos,
            "x_ss_stub": self.x_ss_stub,
            "signed_url": self.signed_url,
            "headers": dict(self.headers),
        }


class TikTokWebSigner:
    def __init__(self, user_agent: str = DEFAULT_WEB_UA) -> None:
        self.user_agent = user_agent or DEFAULT_WEB_UA

    def generate_ms_token(self, length: int = 107, *, seed: str = "") -> str:
        return generate_web_ms_token(seed=seed, length=length)

    def generate_ttwid(self, *, seed: str = "", timestamp: int | None = None) -> str:
        return generate_web_ttwid(seed=seed, timestamp=timestamp)

    def generate_s_v_web_id(self, *, seed: str = "", timestamp_ms: int | None = None) -> str:
        return generate_s_v_web_id(seed=seed, timestamp_ms=timestamp_ms)

    def build_web_common_params(
        self,
        *,
        device_id: str = "",
        region: str = "US",
        language: str = "en",
        tz_name: str = "America/New_York",
        aid: str = "1988",
        timestamp: int | None = None,
        ms_token: str = "",
    ) -> dict[str, str]:
        ts = int(timestamp if timestamp is not None else time.time())
        did = device_id or "7382910492817462816"
        reg = (region or "US").upper()
        lang = (language or "en").lower()
        return {
            "WebIdLastTime": str(ts - 86400),
            "aid": str(aid),
            "app_language": lang,
            "app_name": "tiktok_web",
            "browser_language": f"{lang}-{reg}",
            "browser_name": "Mozilla",
            "browser_online": "true",
            "browser_platform": "Win32",
            "browser_version": self.user_agent.replace("Mozilla/", ""),
            "channel": "tiktok_web",
            "cookie_enabled": "true",
            "device_id": str(did),
            "device_platform": "web_pc",
            "focus_state": "true",
            "from_page": "user",
            "history_len": "4",
            "is_fullscreen": "false",
            "is_page_visible": "true",
            "language": lang,
            "os": "windows",
            "priority_region": reg,
            "referer": "https://www.tiktok.com/",
            "region": reg,
            "screen_height": "1080",
            "screen_width": "1920",
            "tz_name": tz_name,
            "webcast_language": lang,
            **({"msToken": ms_token} if ms_token else {}),
        }

    def generate_acrawler_signature(self, *args: Any, **kwargs: Any) -> str:
        raise PermissionError("Web acrawler signing runs in GoLogin Orbita 139 browser.")

    def generate_x_bogus(self, *args: Any, **kwargs: Any) -> str:
        raise PermissionError("Web X-Bogus signing runs in GoLogin Orbita 139 browser.")

    def append_x_bogus_to_url(self, *args: Any, **kwargs: Any) -> str:
        raise PermissionError("Web X-Bogus signing runs in GoLogin Orbita 139 browser.")

    def sign_web_request(self, *args: Any, **kwargs: Any) -> dict[str, str]:
        raise PermissionError("Web signing runs in GoLogin Orbita 139 browser.")

    def sign(self, *args: Any, **kwargs: Any) -> TikTokWebSignResult:
        raise PermissionError("Web signing runs in GoLogin Orbita 139 browser.")
