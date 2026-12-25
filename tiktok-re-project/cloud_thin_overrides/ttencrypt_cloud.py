"""Cloud-Thin TTEncrypt & Compression Framing Override (Zero local encryption algorithms)."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import enum
import gzip
import hashlib
import math
import struct
from typing import Any, Final
import urllib.parse
import zlib

from .exceptions import EncryptionError
from .remote_mobile_signer import REMOTE_MOBILE_SIGNER, is_cloud_mobile_signing_enabled

MAX_TTENCRYPT_BODY_BYTES: Final[int] = 102400
MIN_TT_COMPRESS_BODY_BYTES: Final[int] = 100
MAX_TT_COMPRESS_BODY_BYTES: Final[int] = 1048576
AOSP_GZIP_HEADER: Final[bytes] = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x00"
ANDROID15_GZIP_HEADER: Final[bytes] = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff"
NATIVE_TTENCRYPT_MAGIC: Final[bytes] = b"tc\x05\x10\x00\x00"
ZSTD_FRAME_MAGIC: Final[bytes] = b"\x28\xb5\x2f\xfd"
DEFAULT_UNIDBG_TTENCRYPT_URL = ""


def resolve_unidbg_ttencrypt_url(endpoint: str | None = None) -> str:
    return ""


def _require_cloud_mobile_signing() -> None:
    if not is_cloud_mobile_signing_enabled():
        raise PermissionError("Local ttEncrypt is disabled in cloud-thin builds; activate a cloud session.")


def gzip_os_byte_for_sdk_int(os_api: int | None) -> int:
    return 0xFF if (os_api is not None and int(os_api) >= 35) else 0x00


def aosp_gzip_compress(data: bytes, level: int = 6, *, os_byte: int = 0x00) -> bytes:
    compressor = zlib.compressobj(
        level=level,
        method=zlib.DEFLATED,
        wbits=-zlib.MAX_WBITS,
        memLevel=8,
        strategy=zlib.Z_DEFAULT_STRATEGY,
    )
    deflated = compressor.compress(data) + compressor.flush(zlib.Z_FINISH)
    crc32_val = zlib.crc32(data) & 0xFFFFFFFF
    isize_val = len(data) & 0xFFFFFFFF
    hdr = AOSP_GZIP_HEADER if (os_byte & 0xFF) == 0x00 else (AOSP_GZIP_HEADER[:9] + bytes((os_byte & 0xFF,)))
    return hdr + deflated + struct.pack("<II", crc32_val, isize_val)


def aosp_gzip_decompress(blob: bytes) -> bytes:
    return gzip.decompress(blob)


def is_aosp_gzip_header(blob: bytes) -> bool:
    return len(blob) >= 18 and blob[:10] in (AOSP_GZIP_HEADER, ANDROID15_GZIP_HEADER)


def inspect_rfc1952_gzip_stream(gz_blob: bytes, expected_plaintext: bytes | None = None) -> dict[str, Any]:
    if len(gz_blob) < 18:
        return {"valid": False, "reason": "too_short"}
    hdr = gz_blob[:10]
    mtime, xfl, os_byte = struct.unpack("<IBB", hdr[4:10])
    first_deflate_byte = gz_blob[10]
    bfinal = first_deflate_byte & 0x01
    btype = (first_deflate_byte >> 1) & 0x03
    crc32_trailer, isize_trailer = struct.unpack("<II", gz_blob[-8:])
    try:
        plain = aosp_gzip_decompress(gz_blob)
    except Exception as exc:
        return {"valid": False, "reason": f"decompress_error: {exc}"}
    calc_crc32 = zlib.crc32(plain) & 0xFFFFFFFF
    calc_isize = len(plain) & 0xFFFFFFFF
    plain_match = True if expected_plaintext is None else (plain == expected_plaintext)
    valid = (
        hdr in (AOSP_GZIP_HEADER, ANDROID15_GZIP_HEADER)
        and mtime == 0
        and xfl == 0
        and os_byte in (0, 0xFF)
        and btype in (1, 2)
        and crc32_trailer == calc_crc32
        and isize_trailer == calc_isize
        and plain_match
    )
    return {
        "valid": valid,
        "header_hex": hdr.hex(),
        "mtime": mtime,
        "xfl": xfl,
        "os": os_byte,
        "deflate_bfinal": bfinal,
        "deflate_btype": btype,
        "crc32_hex": f"{crc32_trailer:08x}",
        "isize": isize_trailer,
    }


def compute_shannon_byte_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    entropy = 0.0
    for c in counts:
        if c > 0:
            p = c / n
            entropy -= p * math.log2(p)
    return round(entropy, 5)


def expected_native_ttencrypt_length(
    raw_or_gz_len: int,
    *,
    is_already_gzipped: bool = True,
    raw_data: bytes | None = None,
) -> int:
    gz_len = len(aosp_gzip_compress(raw_data)) if raw_data is not None else raw_or_gz_len
    if gz_len <= 0:
        return 0
    return 118 + 16 * (gz_len // 16)


def tt_encrypt(data: bytes, compress: bool = True, key: bytes | None = None, *, os_api: int | None = None) -> bytes:
    _require_cloud_mobile_signing()
    inner = aosp_gzip_compress(data, os_byte=gzip_os_byte_for_sdk_int(os_api)) if compress else data
    return REMOTE_MOBILE_SIGNER.ttencrypt(inner, gzip=False, mode="native", os_api=os_api)


def tt_decrypt(blob: bytes) -> bytes:
    raise PermissionError("Local tt_decrypt is disabled in cloud-thin builds.")


def unidbg_tt_encrypt(
    data: bytes,
    compress: bool = True,
    endpoint: str = DEFAULT_UNIDBG_TTENCRYPT_URL,
    timeout: float = 5.0,
    *,
    os_api: int | None = None,
) -> bytes:
    _require_cloud_mobile_signing()
    inner = aosp_gzip_compress(data, os_byte=gzip_os_byte_for_sdk_int(os_api)) if compress else data
    return REMOTE_MOBILE_SIGNER.ttencrypt(inner, gzip=False, mode="native", os_api=os_api, timeout=timeout)


class UnidbgEncryptor:
    def __init__(self, endpoint: str = DEFAULT_UNIDBG_TTENCRYPT_URL, fallback_python: bool = True) -> None:
        self.endpoint = endpoint
        self.fallback_python = False

    def encrypt(self, data: bytes, compress: bool = True, *, os_api: int | None = None) -> bytes:
        return unidbg_tt_encrypt(data, compress=compress, endpoint=self.endpoint, os_api=os_api)


def maybe_encrypt_body(
    data: bytes,
    encrypt: bool = True,
    use_unidbg: bool = False,
    ttencrypt_url: str | None = None,
    fallback_python: bool = True,
    *,
    os_api: int | None = None,
) -> tuple[bytes, bool]:
    if not encrypt or not data or len(data) > MAX_TTENCRYPT_BODY_BYTES:
        return data, False
    _require_cloud_mobile_signing()
    inner = aosp_gzip_compress(data, os_byte=gzip_os_byte_for_sdk_int(os_api))
    return REMOTE_MOBILE_SIGNER.ttencrypt(inner, gzip=False, mode="native", os_api=os_api), True


def compute_x_ss_stub(body: bytes) -> str:
    if not body:
        return ""
    return hashlib.md5(body).hexdigest().upper()


class TTCompressType(int, enum.Enum):
    NONE = 0
    GZIP = 1
    BROTLI = 2
    ZSTD = 3


class TTRequestCompressManager:
    MIN_BODY_SIZE: Final[int] = MIN_TT_COMPRESS_BODY_BYTES
    MAX_BODY_SIZE: Final[int] = MAX_TT_COMPRESS_BODY_BYTES
    DEFAULT_BROTLI_QUALITY: Final[int] = 4
    DEFAULT_ZSTD_LEVEL: Final[int] = 6

    @classmethod
    def zstd_compress(cls, data: bytes, level: int = DEFAULT_ZSTD_LEVEL) -> bytes:
        try:
            import zstandard as zstd  # type: ignore

            return bytes(zstd.ZstdCompressor(level=level).compress(data))
        except Exception:
            pass
        try:
            import zstd as _zstd  # type: ignore

            return bytes(_zstd.compress(data, level))
        except Exception:
            pass
        n = len(data)
        if n < 256:
            fhd, fcs = b"\x20", struct.pack("<B", n)
        elif n < 65536 + 256:
            fhd, fcs = b"\x60", struct.pack("<H", n - 256)
        else:
            fhd, fcs = b"\xa0", struct.pack("<I", n)
        bh_int = 1 | (0 << 1) | (n << 3)
        return ZSTD_FRAME_MAGIC + fhd + fcs + bh_int.to_bytes(3, "little") + data

    @classmethod
    def zstd_decompress(cls, blob: bytes) -> bytes:
        if not blob.startswith(ZSTD_FRAME_MAGIC):
            raise ValueError("Invalid Zstandard frame magic")
        try:
            import zstandard as zstd  # type: ignore

            return bytes(zstd.ZstdDecompressor().decompress(blob))
        except Exception:
            pass
        try:
            import zstd as _zstd  # type: ignore

            return bytes(_zstd.decompress(blob))
        except Exception:
            pass
        fhd = blob[4]
        idx = 5 + (1 if fhd == 0x20 else 2 if fhd == 0x60 else 4 if fhd == 0xA0 else 0)
        bh_int = int.from_bytes(blob[idx : idx + 3], "little")
        idx += 3
        return blob[idx : idx + (bh_int >> 3)]

    @classmethod
    def brotli_compress(cls, data: bytes, quality: int = DEFAULT_BROTLI_QUALITY) -> bytes:
        try:
            import brotli  # type: ignore

            return bytes(brotli.compress(data, quality=quality))
        except Exception:
            n = len(data)
            if n == 0:
                return b"\x06"
            return b"BR04" + struct.pack("<I", n) + zlib.compress(data, level=4)

    @classmethod
    def brotli_decompress(cls, blob: bytes) -> bytes:
        try:
            import brotli  # type: ignore

            if not blob.startswith(b"BR04"):
                return bytes(brotli.decompress(blob))
        except Exception:
            pass
        if blob.startswith(b"BR04") and len(blob) >= 8:
            return zlib.decompress(blob[8:])
        raise ValueError("Unable to decompress Brotli payload")

    @classmethod
    def compress_body(
        cls,
        data: bytes,
        *,
        compress_type: TTCompressType | str = TTCompressType.GZIP,
        force: bool = False,
        min_size: int = MIN_BODY_SIZE,
        max_size: int = MAX_BODY_SIZE,
    ) -> tuple[bytes, str | None]:
        if not data:
            return data, None
        n = len(data)
        if not force and (n < min_size or n > max_size):
            return data, None
        if isinstance(compress_type, str):
            ct_low = compress_type.strip().lower()
            if ct_low in ("gzip", "gz"):
                ct = TTCompressType.GZIP
            elif ct_low in ("zstd", "zstandard"):
                ct = TTCompressType.ZSTD
            elif ct_low in ("br", "brotli"):
                ct = TTCompressType.BROTLI
            else:
                ct = TTCompressType.NONE
        else:
            ct = compress_type
        if ct == TTCompressType.GZIP:
            return aosp_gzip_compress(data), "gzip"
        if ct == TTCompressType.ZSTD:
            return cls.zstd_compress(data, level=cls.DEFAULT_ZSTD_LEVEL), "zstd"
        if ct == TTCompressType.BROTLI:
            return cls.brotli_compress(data, quality=cls.DEFAULT_BROTLI_QUALITY), "br"
        return data, None

    @classmethod
    def decompress_body(cls, blob: bytes, content_encoding: str = "") -> bytes:
        if not blob:
            return b""
        enc = (content_encoding or "").strip().lower()
        if "gzip" in enc or blob[:2] == b"\x1f\x8b":
            return aosp_gzip_decompress(blob)
        if "zstd" in enc or blob.startswith(ZSTD_FRAME_MAGIC):
            return cls.zstd_decompress(blob)
        if "br" in enc or blob.startswith(b"BR04"):
            return cls.brotli_decompress(blob)
        if "deflate" in enc:
            try:
                return zlib.decompress(blob)
            except zlib.error:
                return zlib.decompress(blob, -zlib.MAX_WBITS)
        return blob


DD6_RETAINED_QUERY_KEYS: Final[tuple[str, ...]] = ("aid", "app_version", "tt_data", "device_id", "bd_did")


def _android_b64_urlsafe_encode(data: bytes, *, wrap: bool = True) -> str:
    encoded = base64.urlsafe_b64encode(data).decode("ascii")
    if not wrap:
        return encoded
    lines = [encoded[i : i + 76] for i in range(0, len(encoded), 76)]
    return "\n".join(lines) + ("\n" if lines else "")


def encode_dd6_tt_info_url(
    url: str,
    *,
    use_gzip: bool = True,
    encrypt: bool = True,
    use_unidbg: bool = False,
    ttencrypt_url: str | None = None,
    fallback_python: bool = True,
    android_b64_wrap: bool = True,
    os_byte: int = 0x00,
    os_api: int | None = None,
) -> str:
    parsed = urllib.parse.urlparse(url)
    if not parsed.query:
        return url
    qmap = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    retained = [(k, qmap[k]) for k in DD6_RETAINED_QUERY_KEYS if k in qmap and qmap[k]]
    eff_os_byte = gzip_os_byte_for_sdk_int(os_api) if (os_api is not None and os_byte == 0x00) else os_byte
    raw_query_bytes = parsed.query.encode("utf-8")
    packed = aosp_gzip_compress(raw_query_bytes, os_byte=eff_os_byte) if use_gzip else raw_query_bytes
    if encrypt:
        _require_cloud_mobile_signing()
        packed = REMOTE_MOBILE_SIGNER.ttencrypt(packed, gzip=False, mode="native", os_api=os_api)
    retained.append(("tt_info", _android_b64_urlsafe_encode(packed, wrap=android_b64_wrap)))
    return urllib.parse.urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path, parsed.params, urllib.parse.urlencode(retained), parsed.fragment)
    )


def decode_dd6_tt_info_query(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query)
    if "tt_info" not in qs or not qs["tt_info"]:
        return parsed.query
    b64_val = "".join(qs["tt_info"][0].split())
    pad = "=" * ((4 - len(b64_val) % 4) % 4)
    raw = base64.urlsafe_b64decode(b64_val + pad)
    if raw[:2] == b"tc":
        raw = tt_decrypt(raw)
    return aosp_gzip_decompress(raw).decode("utf-8") if raw[:2] == b"\x1f\x8b" else raw.decode("utf-8")


FRONTIER_FRAME_MAGIC: Final[int] = 0xFEED
FRONTIER_HEADER_FORMAT: Final[str] = ">HBBIIQ"
FRONTIER_HEADER_SIZE: Final[int] = struct.calcsize(FRONTIER_HEADER_FORMAT)


@dataclass(frozen=True, slots=True)
class FrontierBinaryFrame:
    service_id: int
    cmd: int
    seq_id: int
    log_id: int
    payload: bytes
    version: int = 1
    magic: int = FRONTIER_FRAME_MAGIC

    def encode(self, *, compress_payload: bool = True) -> bytes:
        body = aosp_gzip_compress(self.payload) if (compress_payload and self.payload) else self.payload
        header = struct.pack(
            FRONTIER_HEADER_FORMAT,
            self.magic,
            self.version,
            self.cmd,
            self.service_id,
            self.seq_id,
            self.log_id,
        )
        return header + body

    @classmethod
    def decode(cls, wire_bytes: bytes, *, auto_decompress: bool = True) -> "FrontierBinaryFrame":
        if len(wire_bytes) < FRONTIER_HEADER_SIZE:
            raise ValueError(f"Frontier frame too short ({len(wire_bytes)} < {FRONTIER_HEADER_SIZE} bytes)")
        magic, ver, cmd, srv_id, seq_id, log_id = struct.unpack(
            FRONTIER_HEADER_FORMAT,
            wire_bytes[:FRONTIER_HEADER_SIZE],
        )
        if magic != FRONTIER_FRAME_MAGIC:
            raise ValueError(f"Invalid Frontier frame magic 0x{magic:04x}")
        body = wire_bytes[FRONTIER_HEADER_SIZE:]
        if auto_decompress and body[:2] == b"\x1f\x8b":
            body = aosp_gzip_decompress(body)
        return cls(service_id=srv_id, cmd=cmd, seq_id=seq_id, log_id=log_id, payload=body, version=ver, magic=magic)
