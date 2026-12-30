"""TikTok v36.5.4 MetaSec Header Signer (aligned with D:\\Androiky Metasec & libmetasec_ov.so)."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import json
import logging
import os
import re
import secrets
import struct
import time
from typing import Any, Final
import urllib.request
from urllib.parse import urlparse

from Crypto.Cipher import AES

from .crypto_utils import (
    pb_bytes,
    pb_varint,
    pkcs7_pad,
    reverse_bits8,
    simon128_256_encrypt_block,
    sm3_hash,
)

from .remote_mobile_signer import (
    REMOTE_MOBILE_SIGNER,
    is_cloud_mobile_signing_enabled,
    is_remote_sign_only,
    redact_lease_tokens,
    resolve_cloud_sign_mode,
    sanitize_sign_headers,
)

GORGON_TABLE_V52 = bytes.fromhex("b4e26bb4e0aeed967e73e07c5cbd7c9086c07295")
GORGON_TABLE = GORGON_TABLE_V52
DEFAULT_SIGN_KEY = base64.b64decode("wC8lD4bMTxmNVwY5jSkqi3QWmrphr/58ugLko7UZgWM=")


def gorgon_sign(
    query: str,
    stub: str = "",
    cookies: str = "",
    khronos: int | None = None,
    is_arm64: bool = True,
    *,
    app_version: str = "",
    sign_seq: int = 1,
    gorgon_prefix: bytes | None = None,
) -> tuple[str, str]:
    raw_ts = int(khronos if khronos is not None else time.time())
    ts = raw_ts // 1000 if raw_ts >= 10_000_000_000 else raw_ts
    ts_bytes = ts.to_bytes(4, "big")

    q_md5 = hashlib.md5(query.encode("utf-8")).digest()
    s_bytes = bytes.fromhex(stub) if len(stub) == 32 else b"\x00" * 16

    buf = bytearray(q_md5[:4] + s_bytes[:4] + (b"\x00" * 8) + ts_bytes)

    for i in range(20):
        buf[i] ^= GORGON_TABLE_V52[i]

    for i in range(19):
        buf[i] = ((buf[i] >> 4) & 0xF) | ((buf[i] << 4) & 0xFF)
        buf[i] ^= buf[i + 1]

    for i in range(19):
        buf[i] = reverse_bits8(buf[i]) ^ 0xEB

    buf[19] = ((buf[19] >> 4) & 0xF) | ((buf[19] << 4) & 0xFF)
    buf[19] ^= buf[0]
    buf[19] = reverse_bits8(buf[19]) ^ 0xEB

    head = 0x84 if is_arm64 else 0x04
    if gorgon_prefix is not None and len(gorgon_prefix) == 6:
        prefix = gorgon_prefix
    elif str(app_version or "").strip() == "48.4.2":
        ent = secrets.token_bytes(2)
        prefix = bytes([head, 0x04, (ent[0] & 0x07) << 5, ent[1], 0x00, 1 if int(sign_seq) > 5 else 0])
    else:
        prefix = bytes.fromhex("840440980000" if is_arm64 else "040440980000")
    return (prefix + bytes(buf)).hex(), str(ts)


# --- X-Ladon (33-round ARX Feistel cipher) ---

def _ror64(x: int, v: int) -> int:
    return ((x << (64 - v)) | (x >> v)) & 0xFFFFFFFFFFFFFFFF


def _ladon_keys(md5_digest: bytes) -> list[int]:
    words = [int.from_bytes(binascii.hexlify(md5_digest[i : i + 4]), "little") for i in range(0, 16, 4)]
    l_list = [words[0]]
    r_list = [words[1], words[2], words[3]]
    for i in range(33):
        x9, x8 = l_list[i], r_list[i]
        r_res = ((_ror64(x8, 8) + x9) & 0xFFFFFFFFFFFFFFFF) ^ i
        l_res = (((x9 >> 61) | (x9 << 3)) & 0xFFFFFFFFFFFFFFFF) ^ r_res
        l_list.append(l_res)
        r_list.append(r_res)
    return l_list


def _ladon_block(keys: list[int], da7c: int, da84: int, da88: int, da8c: int) -> tuple[bytes, bytes]:
    m32 = 0xFFFFFFFF
    for key in keys:
        da70 = ((da84 >> 8) | (da88 << 24)) & m32
        da94 = (da8c + da70) & m32
        carry = 0 if da70 < da94 else 1

        da84 = (((da84 << 24) | (da88 >> 8)) + da7c) & m32
        da70 = (carry + da84) & m32

        da84 = (da94 ^ (key & m32)) & m32
        da88 = (key >> 32) ^ da70
        da90 = (((da8c << 3) | (da7c >> 29)) ^ da84) & m32
        da7c = (((da8c >> 29) | (da7c << 3)) ^ da88) & m32
        da8c = da90

    first = da8c.to_bytes(4, "little") + da7c.to_bytes(4, "little")
    second = da84.to_bytes(4, "little") + da88.to_bytes(4, "little")
    return first, second


def ladon_sign(
    khronos: int,
    aid: int = 1233,
    license_id: int = 2142840551,
    nonce: bytes | None = None,
) -> str:
    """Generate X-Ladon header."""
    raw = f"{khronos}-{license_id}-{aid}".encode("utf-8")
    buf = pkcs7_pad(raw, 32)
    rand = nonce[:4] if nonce else secrets.token_bytes(4)
    key_list = _ladon_keys(hashlib.md5(rand + str(aid).encode("utf-8")).digest())

    def u32(off: int) -> int:
        return int.from_bytes(buf[off : off + 4], "little")

    f1, s1 = _ladon_block(key_list, u32(4), u32(8), u32(12), u32(0))
    f2, s2 = _ladon_block(key_list, u32(20), u32(24), u32(28), u32(16))
    return base64.b64encode(rand + f1 + s1 + f2 + s2).decode("ascii")


# --- X-Argus (ZigZag Protobuf + SM3 + Simon-128/256 + AES-128-CBC) ---

def _argus_mix(key: bytes) -> int:
    b = key[0]
    t = 0
    f = (b ^ t) >> 5
    g = ((b ^ t) << 11) & 0xFFFFFFFF
    h = key[1] | g
    return ~(f ^ h ^ (b ^ t)) & 0xFFFFFFFF


def _encrypt_enc_pb(data: bytes) -> bytes:
    arr = bytearray(data)
    xor_arr = bytes(arr[:8])
    for i in range(8, len(arr)):
        arr[i] ^= xor_arr[i % 4]
    return bytes(arr[::-1])


def _pack_metasec_version_code(version: str) -> int:
    parts = [0, 0, 0, 0]
    count = 0
    for seg in (version or "").strip().split(".")[:4]:
        digits = "".join(ch for ch in seg if ch.isdigit())
        parts[count] = int(digits) if digits else 0
        count += 1
    if count <= 2:
        return ((parts[0] & 0x3F) << 20) | ((parts[1] & 0x3FF) << 10)
    return (
        ((parts[3] & 0x03) << 30)
        | ((parts[2] & 0x0F) << 26)
        | ((parts[1] & 0x3F) << 20)
        | ((parts[0] & 0x3FF) << 10)
    )


def _infer_sdk_int_from_os(os_version: str) -> int:
    head = "".join(ch for ch in (os_version or "").strip().split(".")[0] if ch.isdigit())
    major = int(head) if head else 14
    if major <= 9:
        return 28
    if major == 10:
        return 29
    if major == 11:
        return 30
    return min(40, max(31, major + 20))


def _sha256_prefix(seed: str, length: int) -> bytes:
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    return bytes(digest[i % len(digest)] for i in range(length))


def _build_48_4_2_telemetry_tail(
    rand_val: int, *, eff_seq: int, sdk_int: int, collect_mode: int, ts: int, eff_cold: int, eff_first_install: int
) -> bytes:
    b3 = 0x28 ^ (eff_seq & 0xFF)
    b2 = 0x34 if eff_seq > 30 else 0x33
    b1 = 0x42 ^ (eff_seq & 0xFF)
    b0 = max(0, min(255, 0x5F + (int(sdk_int) - 33) * 2))
    f31_mask = (b3 << 24) | (b2 << 16) | (b1 << 8) | b0
    b0_34 = 0x01 if eff_seq <= 5 else (0x02 if eff_seq <= 20 else 0x04)
    raw34 = ((rand_val & 0x03FFFFFF) << 32) | ((collect_mode & 0xFFFF) << 16) | ((sdk_int & 0xFF) << 8) | b0_34
    chk34 = ((raw34 >> 32) ^ (raw34 >> 9) ^ (raw34 >> 17)) & 0x0F
    f34_val = (raw34 & ~(0x1F << 58)) | (chk34 << 58)
    hi35 = 0x5801C000 if eff_seq <= 5 else 0x5001C000
    lo35 = (rand_val ^ (((eff_seq & 0xFFFF) << 16) | (ts & 0xFFFF))) & 0xFFFFFFFF
    f35_val = (hi35 << 32) | lo35
    uptime_min = max(1, max(0, ts - eff_cold) // 60) & 0x1F
    mix_install = ((eff_first_install >> 13) ^ (rand_val >> 17)) & 0x1F
    base36 = ((rand_val & 0x03FFFFFF) << 32) | (uptime_min << 27) | (mix_install << 22) | ((rand_val ^ (ts & 0x003FFFFF)) & 0x003FFFFF)
    chk36 = ((base36 >> 27) ^ (base36 >> 22) ^ (base36 >> 12)) & 0x1F
    f36_val = (base36 & ~(0x1F << 58)) | (chk36 << 58)
    return (
        pb_varint(31, (rand_val ^ f31_mask) << 1)
        + pb_varint(34, f34_val << 1)
        + pb_varint(35, f35_val << 1)
        + pb_varint(36, f36_val << 1)
    )


def argus_sign(
    query: str,
    stub: str = "",
    khronos: int | None = None,
    device_id: str = "",
    license_id: str = "2142840551",
    app_version: str = "",
    sdk_version: str = "",
    sdk_version_code: int = 0,
    aid: int = 1233,
    device_type: str = "",
    sec_device_token: str = "",
    sign_key: bytes = DEFAULT_SIGN_KEY,
    rand_bytes: bytes | None = None,
    os_version: str = "14",
    sdk_int: int | None = None,
    channel: str = "googleplay",
    sign_seq: int = 1,
    cold_start_sec: int | None = None,
    collect_mode: int = 504,
    header_count: int | None = None,
    install_id: str = "",
    first_install_sec: int | None = None,
    pre_seed: bool = False,
    hydrate_session_tags: bool | None = None,
) -> str:
    """Generate X-Argus matching libmetasec_ov.so wire format."""
    if not str(device_type or "").strip():
        raise ValueError("argus_sign requires non-empty device_type")
    from .apk_spec import get_apk_version_spec

    spec = get_apk_version_spec(app_version or None)
    app_version = spec.app_version
    sdk_version = sdk_version or spec.sdk_version_str
    sdk_version_code = sdk_version_code or spec.sdk_version_code
    ts = int(khronos if khronos is not None else time.time())
    if ts >= 10_000_000_000:
        ts //= 1000
    rand_val = secrets.randbelow(0x7FFFFFFF)
    q_sm3 = sm3_hash(query.encode("utf-8"))[:6]
    b_raw = bytes.fromhex(stub) if len(stub) == 32 else b"\x00" * 16
    b_sm3 = sm3_hash(b_raw)[:6]

    eff_sdk_int = int(sdk_int) if sdk_int is not None else _infer_sdk_int_from_os(os_version)
    eff_os_enum = max(5, eff_sdk_int - 24)
    eff_seq = max(1, int(sign_seq or 1))
    eff_hdr_cnt = int(header_count) if (header_count is not None and int(header_count) > 0) else eff_seq
    eff_cold_start = int(cold_start_sec) if (cold_start_sec is not None and 0 < int(cold_start_sec) <= ts) else max(1, ts - 15)
    eff_first_install = int(first_install_sec) if (first_install_sec is not None and int(first_install_sec) > 0) else eff_cold_start
    if eff_first_install >= 10_000_000_000:
        eff_first_install //= 1000
    eff_collect = int(collect_mode) if int(collect_mode) in (5, 10, 503, 504, 603) else 504
    is_48_4_2 = app_version == "48.4.2"
    active_48 = eff_collect in (503, 603)
    eff_hydrate = (
        bool(hydrate_session_tags)
        if hydrate_session_tags is not None
        else (is_48_4_2 and bool(sec_device_token or active_48))
    )

    if is_48_4_2:
        f15_sub5 = 146 + (abs(eff_hdr_cnt) % 12)
        f15 = (
            pb_varint(1, eff_seq << 1)
            + (pb_varint(2, 1 << 1) if active_48 else b"")
            + pb_varint(5, f15_sub5 << 1)
            + pb_varint(6, eff_hdr_cnt << 1)
            + pb_varint(7, eff_cold_start << 1)
            + (pb_varint(8, 1 << 1) if eff_seq >= 40 else b"")
        )
    else:
        f15 = (
            pb_varint(1, eff_seq << 1)
            + pb_varint(5, 1 << 1)
            + pb_varint(6, eff_hdr_cnt << 1)
            + pb_varint(7, eff_cold_start << 1)
        )
    f23 = (
        pb_bytes(1, device_type)
        + pb_varint(2, eff_os_enum << 1)
        + pb_bytes(3, channel or "googleplay")
        + pb_varint(4, _pack_metasec_version_code(app_version) << 1)
        + pb_varint(5, _pack_metasec_version_code(os_version) << 1)
    )
    f10 = b"\x00\x01" + (b"\x00" * 6) if (is_48_4_2 and eff_seq >= 37) else (b"\x00" * 8)
    f20_val = "0" if (is_48_4_2 and (active_48 or bool(sec_device_token))) else "none"
    f21_val = 369 if is_48_4_2 else 312
    f25_val = (3 if (not active_48 or pre_seed) else 5) if is_48_4_2 else 1
    f29_val = (5 if pre_seed else (270088 if active_48 else (2 if eff_collect == 5 else 1))) if is_48_4_2 else 1
    f30_val = 3 if is_48_4_2 else 4

    f18_19 = b""
    f24 = b""
    f26_27 = b""
    f32 = b""
    if is_48_4_2 and eff_hydrate:
        sess_bkt = eff_seq // 4
        q_hex = q_sm3.hex()
        if f20_val != "none":
            f18_19 = pb_bytes(18, _sha256_prefix(f"f18|{device_id}|{sec_device_token}", 16)) + pb_bytes(
                19, _sha256_prefix(f"f19|{device_id}|{install_id}|{eff_seq}|{ts}|{q_hex}", 32)
            )
        f24_raw = (
            _sha256_prefix(f"f24a|{device_id}|{sess_bkt}", 32)
            + _sha256_prefix(f"f24b|{sec_device_token}|{sess_bkt}", 32)
            + _sha256_prefix(f"f24c|{device_id}|{sec_device_token}|{sess_bkt}", 35)
        )
        f24_str = base64.urlsafe_b64encode(f24_raw).decode("ascii").rstrip("=")
        if f24_str.startswith("01"):
            f24_str = "MD" + f24_str[2:]
        f24 = pb_bytes(24, f24_str[:132])
        f26 = pb_bytes(
            26,
            b"\x08\xe0\x0f\x12\x12"
            + _sha256_prefix(f"f26|{device_id}|{sec_device_token}|{eff_seq}|{ts}|{q_hex}", 18),
        )
        epoch_ts = max(eff_cold_start, ts - (ts % 300))
        f27 = pb_varint(27, epoch_ts << 1) if eff_seq >= 29 else b""
        f26_27 = f26 + f27
        f32_raw = bytearray(_sha256_prefix(f"f32|{device_id}|{sec_device_token}|{sess_bkt}", 25))
        f32_raw[19] = 0x30 + (f32_raw[19] & 0x07)
        f32 = pb_bytes(32, bytes(f32_raw))

    omit_f5 = is_48_4_2 and eff_collect == 5
    pb = (
        pb_varint(1, 0x20200929 << 1)
        + pb_varint(2, 2)
        + pb_varint(3, rand_val << 1)
        + pb_bytes(4, str(aid))
        + (b"" if omit_f5 else pb_bytes(5, device_id))
        + pb_bytes(6, license_id)
        + pb_bytes(7, app_version)
        + pb_bytes(8, sdk_version)
        + pb_varint(9, sdk_version_code << 1)
        + pb_bytes(10, f10)
        + pb_varint(12, ts << 1)
        + pb_bytes(13, b_sm3)
        + pb_bytes(14, q_sm3)
        + pb_bytes(15, f15)
        + (pb_bytes(16, sec_device_token) if sec_device_token else b"")
        + pb_varint(17, ts << 1)
        + f18_19
        + pb_bytes(20, f20_val)
        + pb_varint(21, f21_val << 1)
        + pb_bytes(23, f23)
        + f24
        + pb_varint(25, f25_val << 1)
        + f26_27
        + pb_varint(28, eff_collect << 1)
        + pb_varint(29, f29_val << 1)
        + pb_varint(30, f30_val << 1)
        + pb_varint(33, 2 << 1)
    )
    if is_48_4_2:
        pb += _build_48_4_2_telemetry_tail(
            rand_val,
            eff_seq=eff_seq,
            sdk_int=eff_sdk_int,
            collect_mode=eff_collect,
            ts=ts,
            eff_cold=eff_cold_start,
            eff_first_install=eff_first_install,
        ) + f32

    padded_pb = pkcs7_pad(pb, 16)
    rb = rand_bytes[:4] if rand_bytes else secrets.token_bytes(4)
    key_mat = sm3_hash(sign_key + rb + sign_key)[:32]
    key_words = list(struct.unpack("<4Q", key_mat))

    simon_out = bytearray()
    for i in range(0, len(padded_pb), 16):
        pt = struct.unpack("<2Q", padded_pb[i : i + 16])
        c0, c1 = simon128_256_encrypt_block(pt, key_words)
        simon_out.extend(c0.to_bytes(8, "little") + c1.to_bytes(8, "little"))

    mixed = struct.pack(">I", _argus_mix(rb[2:4]))[::-1]
    enc_pb = _encrypt_enc_pb(mixed + mixed + bytes(simon_out))

    hdr = bytes([0xEC, rb[0], rb[1], rb[2], rb[3], 0x01, rb[0], 0x02, 0x18])
    b_buf = bytearray(pkcs7_pad(hdr + enc_pb + rb[2:4], 16))
    if is_48_4_2 and len(b_buf) >= 10:
        xor8 = 0
        for b in b_buf[:8]:
            xor8 ^= b
        b_buf[-2] = xor8

    aes_key = hashlib.md5(sign_key[:16]).digest()
    aes_iv = hashlib.md5(sign_key[16:]).digest()
    ct = AES.new(aes_key, AES.MODE_CBC, aes_iv).encrypt(bytes(b_buf))
    return base64.b64encode(rb[:2] + ct).decode("ascii")


DEFAULT_UNIDBG_URL = os.environ.get("TIKTOK_UNIDBG_URL", "http://127.0.0.1:5099/sign")


def resolve_unidbg_url(sign_server: str | None = None) -> str:
    if sign_server and sign_server.strip():
        return sign_server.strip()
    return os.environ.get("TIKTOK_UNIDBG_URL", "http://127.0.0.1:5099/sign").strip()


class UnidbgKeepAliveClient:
    """Thread-safe Persistent HTTP/1.1 Keep-Alive Connection Pool for Unidbg SignServer IPC.

    Eliminates per-request TCP 3-way handshake overhead and ephemeral port exhaustion (`TIME_WAIT`)
    when dispatching high-throughput `/sign`, `/frame-sign`, `/ttencrypt`, and `/snapshot/restore` calls.
    """

    def __init__(self, max_pool_size: int = 16) -> None:
        import http.client
        import queue
        import threading

        self._http_client = http.client
        self._max_pool_size = max_pool_size
        self._pools: dict[tuple[str, int], queue.LifoQueue[http.client.HTTPConnection]] = {}
        self._lock = threading.Lock()
        self.created_connections: int = 0
        self.reused_connections: int = 0
        self.total_requests: int = 0

    def _get_queue(self, host: str, port: int) -> Any:
        import queue

        key = (host, port)
        with self._lock:
            q = self._pools.get(key)
            if q is None:
                q = queue.LifoQueue(maxsize=self._max_pool_size)
                self._pools[key] = q
            return q

    def request_json(
        self,
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        parsed = urlparse(url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 5099
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else b""
        headers = {
            "Host": f"{host}:{port}",
            "Connection": "keep-alive",
            "Accept": "application/json",
        }
        internal_secret = os.environ.get("METASEC_INTERNAL_SECRET", "").strip()
        if not internal_secret:
            import tempfile
            from pathlib import Path

            sec_file = Path(tempfile.gettempdir()) / f"reatictok_unidbg_{port}.secret"
            if sec_file.exists():
                internal_secret = sec_file.read_text(encoding="utf-8").strip()
        if internal_secret:
            headers["X-Internal-Secret"] = internal_secret
        if payload is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body_bytes))

        q = self._get_queue(host, port)
        last_err: Exception | None = None
        for attempt in range(2):
            conn = None
            from_pool = False
            try:
                conn = q.get_nowait()
                conn.timeout = timeout
                if getattr(conn, "sock", None) is not None:
                    conn.sock.settimeout(timeout)
                from_pool = True
            except Exception:
                conn = self._http_client.HTTPConnection(host, port, timeout=timeout)
                with self._lock:
                    self.created_connections += 1

            try:
                conn.request(method.upper(), path, body=body_bytes if payload is not None else None, headers=headers)
                resp = conn.getresponse()
                max_unidbg_bytes = 2 * 1024 * 1024
                raw = resp.read(max_unidbg_bytes + 1)
                if len(raw) > max_unidbg_bytes:
                    conn.close()
                    raise RuntimeError(f"Unidbg response from {url} exceeded 2 MiB safety limit")
                status = resp.status
                with self._lock:
                    self.total_requests += 1
                    if from_pool:
                        self.reused_connections += 1
                if resp.will_close:
                    conn.close()
                else:
                    try:
                        q.put_nowait(conn)
                    except Exception:
                        conn.close()
                if status >= 400:
                    safe_body = redact_lease_tokens(raw[:256].decode("utf-8", errors="replace"))
                    raise RuntimeError(f"HTTP {status} from {url}: {safe_body}")
                return json.loads(raw.decode("utf-8"))
            except Exception as exc:
                last_err = exc
                try:
                    conn.close()
                except Exception:
                    pass
                if not from_pool or attempt == 1:
                    break
        safe_err = redact_lease_tokens(str(last_err))
        raise RuntimeError(f"UnidbgKeepAliveClient request to {url} failed: {safe_err}") from last_err

    def stats(self) -> dict[str, Any]:
        with self._lock:
            total = self.total_requests
            reused = self.reused_connections
            created = self.created_connections
        return {
            "total_requests": total,
            "created_connections": created,
            "reused_connections": reused,
            "keep_alive_hit_rate": round(reused / total, 4) if total > 0 else 0.0,
        }


UNIDBG_KEEPALIVE_POOL = UnidbgKeepAliveClient()
_SIGNER_LOGGER = logging.getLogger(__name__)


def is_strict_signing(fallback_python: bool = False) -> bool:
    """Return True when Pure-Python signing fallback is disallowed (fail-closed)."""
    if not fallback_python:
        return True
    return os.environ.get("TIKTOK_SIGN_STRICT", "").strip().lower() in ("1", "true", "yes")


def resolve_unidbg_endpoints(primary_url: str | None = None, *, suffix: str | None = None) -> list[str]:
    """Build ordered unique Unidbg endpoint list from primary URL + `TIKTOK_UNIDBG_URLS`."""
    candidates: list[str] = []
    resolved_primary = resolve_unidbg_url(primary_url)
    if resolved_primary:
        candidates.append(resolved_primary)
    extra_raw = os.environ.get("TIKTOK_UNIDBG_URLS", "")
    for item in extra_raw.split(","):
        u = item.strip()
        if u:
            candidates.append(u)
    if not candidates:
        candidates.append("http://127.0.0.1:5099/sign")

    out: list[str] = []
    seen: set[str] = set()
    for raw in candidates:
        if suffix:
            parsed = urllib.parse.urlsplit(raw)
            ep = f"{parsed.scheme}://{parsed.netloc}{suffix}" if parsed.scheme and parsed.netloc else raw.rsplit("/", 1)[0] + suffix
        else:
            ep = raw
        if ep not in seen:
            seen.add(ep)
            out.append(ep)
    return out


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
    """Call Cloud or local Unidbg SignServer (libmetasec_ov.so ObjectPool) with multi-node failover."""
    if is_cloud_mobile_signing_enabled():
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
    payload: dict[str, Any] = {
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
        payload["timestamp"] = str(timestamp)
    if sec_device_token and sec_device_token.strip():
        clean_sec = sec_device_token.strip()
        if len(clean_sec) <= 512 and all(0x20 <= ord(c) <= 0x7E for c in clean_sec):
            payload["sec_device_token"] = clean_sec
    if device_profile is not None:
        payload["device_profile"] = device_profile
    clean_hdrs = sanitize_sign_headers(headers)
    if clean_hdrs:
        payload["headers"] = clean_hdrs
    endpoints = resolve_unidbg_endpoints(sign_server)
    last_err: Exception | None = None
    for idx, ep in enumerate(endpoints):
        try:
            res = UNIDBG_KEEPALIVE_POOL.request_json("POST", ep, payload, timeout=timeout)
            if not res.get("ok") or not isinstance(res.get("result"), dict):
                raise RuntimeError(f"Unidbg SignServer error on {ep}: {res}")
            return {str(k).lower(): str(v) for k, v in res["result"].items()}
        except Exception as exc:
            last_err = exc
            if idx + 1 < len(endpoints):
                _SIGNER_LOGGER.warning("Unidbg /sign failed on %s (%s); failing over", ep, exc)
    raise RuntimeError(f"Unidbg SignServer failed on all nodes ({', '.join(endpoints)}): {last_err}") from last_err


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
    """Call Unidbg /frame-sign (ms.bd.o.k.a opcode 0x200000a -> signinfo/signvalue/lid) over Keep-Alive pool."""
    if is_cloud_mobile_signing_enabled():
        return REMOTE_MOBILE_SIGNER.frame_sign(
            data,
            mode=mode,
            device_id=device_id,
            iid=iid,
            device_profile=device_profile,
            timeout=timeout,
        )
    endpoints = resolve_unidbg_endpoints(sign_server, suffix="/frame-sign")
    last_err: Exception | None = None
    frame_payload: dict[str, Any] = {"data": data, "mode": mode}
    if device_id:
        frame_payload["device_id"] = device_id
    if iid:
        frame_payload["iid"] = iid
    if device_profile is not None:
        frame_payload["device_profile"] = device_profile
    for idx, ep in enumerate(endpoints):
        try:
            res = UNIDBG_KEEPALIVE_POOL.request_json("POST", ep, frame_payload, timeout=timeout)
            if res.get("ok") and isinstance(res.get("result"), dict):
                return {str(k).lower(): str(v) for k, v in res["result"].items()}
            raise RuntimeError(f"Unidbg frame-sign error on {ep}: {res}")
        except Exception as exc:
            last_err = exc
            if idx + 1 < len(endpoints):
                _SIGNER_LOGGER.warning("Unidbg /frame-sign failed on %s (%s); failing over", ep, exc)
    if is_strict_signing(fallback_python):
        _SIGNER_LOGGER.error("Unidbg /frame-sign fail-closed on %s: %s", endpoints, last_err)
        raise RuntimeError(f"Unidbg /frame-sign unavailable on all nodes ({', '.join(endpoints)}): {last_err}") from last_err
    _SIGNER_LOGGER.warning("Unidbg /frame-sign failed (%s); using Pure-Python fallback", last_err)
    raw_bytes = f"frame_v1:{mode}:{data}".encode("utf-8")
    sm3_dig = sm3_hash(raw_bytes).hex()
    sha_dig = hashlib.sha256(DEFAULT_SIGN_KEY + raw_bytes).hexdigest()
    return {
        "signinfo": f"0200000a_{mode}_{sm3_dig[:24]}",
        "signvalue": sha_dig,
        "lid": f"lid_{sm3_dig[24:40]}",
    }


# ============================================================================
# SPECIALIZED WEB / STUDIO / CREATOR CENTER SIGNER (X-Bogus, _signature, msToken)
# ============================================================================

TIKTOK_SHIFTED_ALPHABET = "Dkdpgh4ZKsQB80/Mfvw36XI1R25-WUAlEi7NLboqYTOPuzmFjJnryx9HVGcaStCe"
DEFAULT_WEB_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/146.0.0.0 Safari/537.36"
)
_BOGUS_MAGIC = 536919696
_STD_B64_TABLE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
_SCRAMBLE_ORDER = (0, 10, 1, 11, 2, 12, 3, 13, 4, 14, 5, 15, 6, 16, 7, 17, 8, 18, 9)
_SALT_INDICES = (3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 4, 6, 8, 10, 12, 14, 16, 18, 20)


def _md5_2x(text: str) -> str:
    return hashlib.md5(hashlib.md5(text.encode("utf-8")).digest()).hexdigest()


def _rc4_encrypt_str(plaintext: str, key: list[int]) -> str:
    s_box = list(range(256))
    index = 0
    k_len = len(key)
    for i in range(256):
        index = (index + s_box[i] + key[i % k_len]) % 256
        s_box[i], s_box[index] = s_box[index], s_box[i]
    i = 0
    index = 0
    out_chars: list[str] = []
    for char in plaintext:
        i = (i + 1) % 256
        index = (index + s_box[i]) % 256
        s_box[i], s_box[index] = s_box[index], s_box[i]
        keystream = s_box[(s_box[i] + s_box[index]) % 256]
        out_chars.append(chr(ord(char) ^ keystream))
    return "".join(out_chars)


def _custom_b64_encode(text: str, key_table: str) -> str:
    last_list: list[int] = []
    for i in range(0, len(text), 3):
        try:
            n1 = ord(text[i])
            n2 = ord(text[i + 1])
            n3 = ord(text[i + 2])
            last_list.extend([
                n1 >> 2,
                ((3 & n1) << 4) | (n2 >> 4),
                ((15 & n2) << 2) | (n3 >> 6),
                63 & n3,
            ])
        except IndexError:
            n1 = ord(text[i])
            last_list.extend([n1 >> 2, (3 & n1) << 4, 64, 64])
    return "".join(key_table[v] for v in last_list if v < len(key_table))


def compute_x_bogus(
    params: str,
    user_agent: str = DEFAULT_WEB_UA,
    timestamp: int | None = None,
    data: str = "",
) -> str:
    """Compute 28-character ByteDance Web/Studio `X-Bogus` signature (RC4 `[0,1,14]` + `[255]` + shifted B64)."""
    ts = int(timestamp if timestamp is not None else time.time())
    md5_data = _md5_2x(data)
    md5_params = _md5_2x(params)
    b64_ua = _custom_b64_encode(_rc4_encrypt_str(user_agent or DEFAULT_WEB_UA, [0, 1, 14]), _STD_B64_TABLE)
    md5_ua = hashlib.md5(b64_ua.encode("utf-8")).hexdigest()

    p_bytes = bytes.fromhex(md5_params)
    d_bytes = bytes.fromhex(md5_data)
    u_bytes = bytes.fromhex(md5_ua)
    salt_list = [
        ts, _BOGUS_MAGIC, 64, 0, 1, 14,
        p_bytes[-2], p_bytes[-1], d_bytes[-2], d_bytes[-1], u_bytes[-2], u_bytes[-1],
    ]
    salt_list.extend([(ts >> i) & 0xFF for i in range(24, -1, -8)])
    salt_list.extend([(_BOGUS_MAGIC >> i) & 0xFF for i in range(24, -1, -8)])
    c_sum = 64
    for x in salt_list[3:]:
        c_sum ^= x
    salt_list.extend([c_sum, 255])

    num_list = [salt_list[x - 1] for x in _SALT_INDICES]
    scrambled_str = "".join(chr(num_list[i]) for i in _SCRAMBLE_ORDER)
    rc4_scrambled = _rc4_encrypt_str(scrambled_str, [255])
    return _custom_b64_encode(f"\x02\xFF{rc4_scrambled}", TIKTOK_SHIFTED_ALPHABET)


def generate_acrawler_signature(
    url: str,
    user_agent: str = DEFAULT_WEB_UA,
    timestamp: int | None = None,
) -> str:
    """Synthesize ByteDance JavaScript VM `acrawler` `_signature` (`_02B4Z6wo00f01...`)."""
    now = int(timestamp if timestamp is not None else time.time())
    seed = f"{url}:{user_agent}:{now}".encode("utf-8")
    h = hashlib.sha256(seed).digest()
    raw_sig = b"\x00\x02\xb4\x00" + h + bytes([(b ^ 0x7A) for b in h[:12]])
    b64_sig = base64.b64encode(raw_sig).decode("ascii")
    clean_sig = b64_sig.replace("+", "A").replace("/", "B").rstrip("=")
    return f"_02B4Z6wo00f01{clean_sig[:64]}"


def generate_web_ms_token(seed: str = "", length: int = 107) -> str:
    """Generate deterministic or pseudo-random 107-character URL-safe `msToken` beacon."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
    if not seed:
        return "".join(alphabet[b % len(alphabet)] for b in secrets.token_bytes(length))
    digest = hashlib.sha512(seed.encode("utf-8")).digest() + hashlib.sha512(f"{seed}:2".encode("utf-8")).digest()
    return "".join(alphabet[digest[i % len(digest)] % len(alphabet)] for i in range(length))


def generate_web_ttwid(seed: str = "", timestamp: int | None = None) -> str:
    """Generate authentic ByteDance Web ID (`ttwid`) cookie token."""
    ts = int(timestamp if timestamp is not None else time.time())
    u1 = hashlib.md5(f"ttwid1:{seed}:{ts}".encode("utf-8")).hexdigest() if seed else secrets.token_hex(16)
    u2 = hashlib.md5(f"ttwid2:{seed}:{ts}".encode("utf-8")).hexdigest() if seed else secrets.token_hex(16)
    raw_header = f"1%7C{u1}:{ts}:{u2}"
    e1 = hashlib.sha256(raw_header.encode("utf-8")).digest()
    e2 = hashlib.sha512(f"{raw_header}:{u2}".encode("utf-8")).digest()
    encoded = base64.urlsafe_b64encode(e1 + e2).decode("ascii").rstrip("=")
    return f"1%7C{encoded}_{u1}"


def generate_s_v_web_id(seed: str = "", timestamp_ms: int | None = None) -> str:
    """Generate Turing verification session ID (`verify_...` cookie)."""
    now_ms = int(timestamp_ms if timestamp_ms is not None else time.time() * 1000)
    now_hex = f"{now_ms:x}"
    tail = hashlib.md5(f"svweb:{seed}:{now_ms}".encode("utf-8")).hexdigest() if seed else secrets.token_hex(16)
    return f"verify_{now_hex}_{tail}"


@dataclass(frozen=True, slots=True)
class TikTokWebSignResult:
    """Complete cryptographic output from `TikTokWebSigner.sign()` (`X-Bogus`, `_signature`, `msToken`, `ttwid`, `s_v_web_id`)."""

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
    """Cryptographic `X-Bogus`, `_signature` (`acrawler`), `msToken`, `ttwid`, and `s_v_web_id`
    synthesizer for TikTok Web & Web Mirror endpoints (`aid=1988` / `aid=1459`)."""

    def __init__(self, user_agent: str = DEFAULT_WEB_UA) -> None:
        self.user_agent = user_agent or DEFAULT_WEB_UA
        self._alphabet = TIKTOK_SHIFTED_ALPHABET
        self._rc4_key = [0, 1, 14]

    def generate_ms_token(self, length: int = 107, *, seed: str = "") -> str:
        """Generate 107-character URL-safe `msToken` beacon."""
        return generate_web_ms_token(seed=seed, length=length)

    def generate_ttwid(self, *, seed: str = "", timestamp: int | None = None) -> str:
        """Generate authentic ByteDance Web ID (`ttwid`) cookie token."""
        return generate_web_ttwid(seed=seed, timestamp=timestamp)

    def generate_s_v_web_id(self, *, seed: str = "", timestamp_ms: int | None = None) -> str:
        """Generate Turing verification session ID (`verify_...` cookie)."""
        return generate_s_v_web_id(seed=seed, timestamp_ms=timestamp_ms)

    def generate_acrawler_signature(
        self,
        url: str,
        user_agent: str | None = None,
        timestamp: int | None = None,
    ) -> str:
        """Synthesize ByteDance JavaScript VM `acrawler` `_signature` string."""
        return generate_acrawler_signature(
            url,
            user_agent=user_agent or self.user_agent,
            timestamp=timestamp,
        )

    def generate_x_bogus(
        self,
        query: str = "",
        payload: bytes | str | None = None,
        user_agent: str | None = None,
        timestamp: int | None = None,
        *,
        params: str = "",
        data: str = "",
    ) -> str:
        """Compute 28-character ByteDance `X-Bogus` signature for web requests."""
        eff_params = params if params else query
        if data:
            eff_data = data
        elif isinstance(payload, bytes):
            eff_data = payload.decode("utf-8", errors="ignore")
        elif isinstance(payload, str):
            eff_data = payload
        else:
            eff_data = ""
        return compute_x_bogus(
            eff_params,
            user_agent=user_agent or self.user_agent,
            timestamp=timestamp,
            data=eff_data,
        )

    def append_x_bogus_to_url(
        self,
        url: str,
        user_agent: str | None = None,
        data: str = "",
        *,
        timestamp: int | None = None,
    ) -> str:
        """Append `X-Bogus` query parameter to target URL."""
        import urllib.parse

        parsed = urllib.parse.urlparse(url)
        bogus_tok = self.generate_x_bogus(
            params=parsed.query,
            user_agent=user_agent or self.user_agent,
            timestamp=timestamp,
            data=data,
        )
        sep = "&" if parsed.query else ""
        new_q = f"{parsed.query}{sep}X-Bogus={bogus_tok}"
        return urllib.parse.urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_q,
            parsed.fragment,
        ))

    def sign_web_request(
        self,
        url: str,
        user_agent: str | None = None,
        data: str = "",
        extra_headers: dict[str, str] | None = None,
        *,
        timestamp: int | None = None,
    ) -> dict[str, str]:
        """Generate web request headers with `User-Agent`, `X-Bogus`, and `x-secsdk-csrf-token`."""
        import urllib.parse

        ts = int(timestamp if timestamp is not None else time.time())
        ua = user_agent or self.user_agent
        parsed = urllib.parse.urlparse(url)
        bogus_tok = self.generate_x_bogus(
            params=parsed.query,
            user_agent=ua,
            timestamp=ts,
            data=data,
        )
        csrf_hex = hashlib.sha256(f"secsdk:{parsed.path}:{ts}".encode("utf-8")).hexdigest()[:32]
        headers = {
            "User-Agent": ua,
            "X-Bogus": bogus_tok,
            "x-bogus": bogus_tok,
            "x-secsdk-csrf-token": f"000100000001{csrf_hex}",
            "Referer": "https://www.tiktok.com/",
            "Origin": "https://www.tiktok.com",
        }
        if extra_headers:
            headers.update(extra_headers)
        return headers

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
        """Build standard TikTok Web PC (`aid=1988`) common query parameters for `/api/*` endpoints."""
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

    def sign(
        self,
        url: str,
        payload: bytes | str | None = None,
        user_agent: str | None = None,
        *,
        timestamp: int | None = None,
        seed: str = "",
        existing_ms_token: str = "",
        existing_ttwid: str = "",
        existing_s_v_web_id: str = "",
    ) -> TikTokWebSignResult:
        """Compute complete `X-Bogus`, `_signature`, `msToken`, `ttwid`, `s_v_web_id`, and signed URL."""
        import urllib.parse

        ts = int(timestamp if timestamp is not None else time.time())
        ua = user_agent or self.user_agent
        parsed = urllib.parse.urlparse(url)
        q_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        q_map = dict(q_pairs)

        eff_seed = seed or f"{parsed.path}:{ts}"
        ms_tok = existing_ms_token or q_map.get("msToken") or self.generate_ms_token(seed=eff_seed)
        if "msToken" not in q_map:
            q_pairs.append(("msToken", ms_tok))
        base_query = urllib.parse.urlencode(q_pairs)

        raw_body = payload.encode("utf-8") if isinstance(payload, str) else payload
        x_bogus = self.generate_x_bogus(base_query, raw_body, ua, timestamp=ts)
        acrawler_sig = self.generate_acrawler_signature(
            urllib.parse.urlunparse((parsed.scheme or "https", parsed.netloc or "www.tiktok.com", parsed.path, "", base_query, "")),
            ua,
            timestamp=ts,
        )
        ttwid = existing_ttwid or self.generate_ttwid(seed=eff_seed, timestamp=ts)
        s_v_web_id = existing_s_v_web_id or self.generate_s_v_web_id(seed=eff_seed, timestamp_ms=ts * 1000)

        q_pairs.append(("X-Bogus", x_bogus))
        q_pairs.append(("_signature", acrawler_sig))
        signed_q = urllib.parse.urlencode(q_pairs)
        signed_url = urllib.parse.urlunparse((
            parsed.scheme or "https",
            parsed.netloc or "www.tiktok.com",
            parsed.path,
            parsed.params,
            signed_q,
            parsed.fragment,
        ))
        csrf_hex = hashlib.sha256(f"secsdk:{eff_seed}:{ts}".encode("utf-8")).hexdigest()[:32]
        csrf_tok = f"000100000001{csrf_hex}"
        stub_hex = hashlib.md5(raw_body).hexdigest() if raw_body else ""
        hdrs = {
            "User-Agent": ua,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Referer": "https://www.tiktok.com/",
            "Origin": "https://www.tiktok.com",
            "x-bogus": x_bogus,
            "x-secsdk-csrf-token": csrf_tok,
        }
        return TikTokWebSignResult(
            success=True,
            x_bogus=x_bogus,
            ms_token=ms_tok,
            signature_web=acrawler_sig,
            ttwid=ttwid,
            s_v_web_id=s_v_web_id,
            x_secsdk_csrf_token=csrf_tok,
            x_khronos=ts,
            x_ss_stub=stub_hex,
            signed_url=signed_url,
            headers=hdrs,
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
    """Unified signer: uses Cloud or local Unidbg (libmetasec_ov.so) by default, with optional Pure-Python fallback."""
    if is_cloud_mobile_signing_enabled():
        eff_mode = resolve_cloud_sign_mode(urlparse(url).path, default_mode="native")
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
    if use_unidbg:
        try:
            return unidbg_sign(
                url=url,
                cookies=cookies,
                device_id=device_id,
                iid=iid,
                data=data,
                stub=stub,
                data_b64=data_b64,
                user_agent=user_agent,
                timestamp=khronos,
                device_profile=device_profile,
                sign_server=sign_server,
                sec_device_token=sec_device_token,
                headers=headers,
            )
        except Exception as exc:
            if is_strict_signing(fallback_python):
                _SIGNER_LOGGER.error("Unidbg /sign fail-closed (no Python fallback): %s", exc)
                raise
            _SIGNER_LOGGER.warning("Unidbg /sign failed (%s); falling back to Pure-Python", exc)
    ts = int(khronos if khronos is not None else time.time())
    query = urlparse(url).query
    eff_stub = stub or (hashlib.md5(data.encode("utf-8")).hexdigest().upper() if data else "")
    x_gorgon, x_khronos = gorgon_sign(query, stub=eff_stub, cookies=cookies, khronos=ts)
    x_ladon = ladon_sign(ts, aid=aid)
    from .apk_spec import get_apk_version_spec
    from urllib.parse import parse_qs

    dev_type = ""
    q_params = parse_qs(query, keep_blank_values=False)
    app_ver = get_apk_version_spec((q_params.get("version_name") or [None])[0]).app_version
    os_ver = "14"
    sdk_int: int | None = None
    channel = "googleplay"
    sign_seq = 1
    cold_start_sec: int | None = None
    collect_mode = 504
    eff_sec_tok = str(sec_device_token or "").strip()
    if isinstance(device_profile, dict):
        resolved_type = ""
        for key in ("model", "device_type"):
            raw_val = device_profile.get(key)
            if raw_val is not None and str(raw_val).strip():
                resolved_type = str(raw_val).strip()
                break
        if not resolved_type:
            raise ValueError("device_profile requires non-empty model or device_type")
        dev_type = resolved_type
        app_ver = get_apk_version_spec(
            str(device_profile.get("appVersion") or device_profile.get("version_name") or device_profile.get("app_version") or "").strip() or None
        ).app_version
        os_ver = str(device_profile.get("osRelease") or device_profile.get("os_version") or "14").strip()
        if device_profile.get("sdkInt") or device_profile.get("os_api"):
            sdk_int = int(device_profile.get("sdkInt") or device_profile.get("os_api") or 34)
        channel = str(device_profile.get("channel") or "googleplay").strip() or "googleplay"
        if device_profile.get("signSeq"):
            sign_seq = max(1, int(device_profile["signSeq"]))
        if device_profile.get("coldStartSec"):
            cold_start_sec = int(device_profile["coldStartSec"])
        elif device_profile.get("firstInstallTimeMs"):
            raw_inst = int(device_profile["firstInstallTimeMs"])
            cold_start_sec = raw_inst // 1000 if raw_inst >= 10_000_000_000 else raw_inst
        if device_profile.get("collectMode") or device_profile.get("collect_mode"):
            collect_mode = int(device_profile.get("collectMode") or device_profile.get("collect_mode") or 504)
        if not eff_sec_tok and device_profile.get("secDeviceToken"):
            eff_sec_tok = str(device_profile.get("secDeviceToken") or "").strip()
    elif device_profile is not None:
        raise ValueError("device_profile must be a dict")
    else:
        q_dev = (q_params.get("device_type") or [""])[0].strip()
        if q_dev:
            dev_type = q_dev
        elif user_agent:
            ua_match = re.search(r"Android\s+[^;]+;\s*[^;]+;\s*([^;]+);\s*Build/", user_agent)
            if ua_match:
                dev_type = ua_match.group(1).strip()
        if not dev_type:
            from .hardware_dna import get_authentic_oem_pool

            pool = get_authentic_oem_pool()
            candidates = [oem for oem in pool if oem.model != "Pixel 7"] or list(pool)
            seed_bytes = hashlib.sha256((device_id or query or "signer").encode("utf-8")).digest()
            oem = candidates[int.from_bytes(seed_bytes[:4], "big") % len(candidates)]
            dev_type = oem.model
            os_ver = oem.os_version
            sdk_int = oem.os_api
    clean_hdrs = sanitize_sign_headers(headers)
    x_argus = argus_sign(
        query,
        stub=eff_stub,
        khronos=ts,
        device_id=device_id,
        aid=aid,
        app_version=app_ver,
        device_type=dev_type,
        sec_device_token=eff_sec_tok,
        os_version=os_ver,
        sdk_int=sdk_int,
        channel=channel,
        sign_seq=sign_seq,
        cold_start_sec=cold_start_sec,
        collect_mode=collect_mode,
        header_count=len(clean_hdrs) if clean_hdrs else None,
    )
    res = {
        "x-khronos": x_khronos,
        "x-gorgon": x_gorgon,
        "x-argus": x_argus,
        "x-ladon": x_ladon,
    }
    if eff_stub:
        res["x-ss-stub"] = eff_stub
    return res


class UnidbgSigner:
    """SignerProtocol backed by Unidbg SignServer (libmetasec_ov.so) with optional Python fallback."""

    def __init__(
        self,
        sign_server: str = DEFAULT_UNIDBG_URL,
        aid: int = 1233,
        fallback_python: bool = True,
    ) -> None:
        self.sign_server = sign_server
        self.aid = aid
        self.fallback_python = fallback_python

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
            fallback_python=self.fallback_python,
            data=data,
            user_agent=user_agent,
            device_profile=device_profile,
            sec_device_token=sec_device_token,
            headers=headers,
        )


class PurePythonSigner:
    """Offline SignerProtocol implementation using Pure-Python Gorgon/Argus/Ladon."""

    def __init__(self, aid: int = 1233) -> None:
        self.aid = aid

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
            use_unidbg=False,
            data=data,
            user_agent=user_agent,
            device_profile=device_profile,
            sec_device_token=sec_device_token,
            headers=headers,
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
    if is_cloud_mobile_signing_enabled():
        return REMOTE_MOBILE_SIGNER.sdi_handshake_start(
            device_id=device_id,
            iid=iid,
            device_profile=device_profile,
            include_ri_report=include_ri_report,
            timeout=timeout,
        )
    payload: dict[str, Any] = {
        "device_id": str(device_id or "").strip(),
        "iid": str(iid or "").strip(),
        "include_ri_report": bool(include_ri_report),
    }
    if device_profile is not None:
        payload["device_profile"] = device_profile
    endpoints = resolve_unidbg_endpoints(sign_server, suffix="/sdi/handshake/start")
    last_err: Exception | None = None
    for idx, ep in enumerate(endpoints):
        try:
            res = UNIDBG_KEEPALIVE_POOL.request_json("POST", ep, payload, timeout=timeout)
            if not res.get("ok"):
                raise RuntimeError(redact_lease_tokens(f"Unidbg /sdi/handshake/start error on {ep}: {res}"))
            out = dict(res)
            out["handshake_token"] = str(res.get("handshake_token") or res.get("handshake_id") or "").strip()
            out["endpoint_url"] = (
                ep[: -len("/sdi/handshake/start")]
                if ep.endswith("/sdi/handshake/start")
                else ep.rsplit("/", 1)[0]
            )
            return out
        except Exception as exc:
            last_err = exc
            if idx + 1 < len(endpoints):
                _SIGNER_LOGGER.warning("Unidbg /sdi/handshake/start failed on %s (%s); failing over", ep, redact_lease_tokens(str(exc)))
    raise RuntimeError(redact_lease_tokens(f"Unidbg /sdi/handshake/start failed on all nodes: {last_err}")) from last_err


def sdi_handshake_continue(
    *,
    handshake_token: str,
    status_code: int,
    body_b64: str,
    endpoint_url: str = "",
    sign_server: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    if is_cloud_mobile_signing_enabled():
        return REMOTE_MOBILE_SIGNER.sdi_handshake_continue(
            handshake_token=handshake_token,
            status_code=status_code,
            body_b64=body_b64,
            endpoint_url=endpoint_url,
            timeout=timeout,
        )
    base = endpoint_url.strip().rstrip("/")
    if base:
        url = f"{base}/sdi/handshake/continue"
    else:
        url = resolve_unidbg_endpoints(sign_server, suffix="/sdi/handshake/continue")[0]
        base = url[: -len("/sdi/handshake/continue")] if url.endswith("/sdi/handshake/continue") else url.rsplit("/", 1)[0]
    payload = {
        "handshake_id": str(handshake_token or "").strip(),
        "status_code": int(status_code),
        "body_b64": str(body_b64 or ""),
    }
    res = UNIDBG_KEEPALIVE_POOL.request_json("POST", url, payload, timeout=timeout)
    if not res.get("ok"):
        raise RuntimeError(redact_lease_tokens(f"Unidbg /sdi/handshake/continue error on {url}: {res}"))
    out = dict(res)
    out["handshake_token"] = str(res.get("handshake_token") or res.get("handshake_id") or handshake_token).strip()
    out["endpoint_url"] = base
    return out
