"""Low-level crypto primitives: SM3 hash, Simon-128/128 cipher, PKCS7, Protobuf wire writer."""

from __future__ import annotations

import struct

# --- PKCS7 Padding ---

def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid padded data length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid PKCS7 padding")
    return data[:-pad_len]


# --- SM3 Cryptographic Hash (GB/T 32905-2016) ---

_SM3_IV = (
    0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
    0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
)


def _rotl32(x: int, n: int) -> int:
    n &= 31
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _sm3_cf(v: list[int], block: bytes) -> list[int]:
    w = list(struct.unpack(">16I", block))
    for j in range(16, 68):
        x = w[j - 16] ^ w[j - 9] ^ _rotl32(w[j - 3], 15)
        p1 = x ^ _rotl32(x, 15) ^ _rotl32(x, 23)
        w.append((p1 ^ _rotl32(w[j - 13], 7) ^ w[j - 6]) & 0xFFFFFFFF)
    w1 = [(w[j] ^ w[j + 4]) & 0xFFFFFFFF for j in range(64)]

    a, b, c, d, e, f, g, h = v
    for j in range(64):
        tj = 0x79CC4519 if j < 16 else 0x7A879D8A
        ss1 = _rotl32((_rotl32(a, 12) + e + _rotl32(tj, j)) & 0xFFFFFFFF, 7)
        ss2 = ss1 ^ _rotl32(a, 12)
        if j < 16:
            ff = a ^ b ^ c
            gg = e ^ f ^ g
        else:
            ff = (a & b) | (a & c) | (b & c)
            gg = (e & f) | ((~e & 0xFFFFFFFF) & g)
        tt1 = (ff + d + ss2 + w1[j]) & 0xFFFFFFFF
        tt2 = (gg + h + ss1 + w[j]) & 0xFFFFFFFF
        d = c
        c = _rotl32(b, 9)
        b = a
        a = tt1
        h = g
        g = _rotl32(f, 19)
        f = e
        e = tt2 ^ _rotl32(tt2, 9) ^ _rotl32(tt2, 17)

    return [x ^ y for x, y in zip(v, (a, b, c, d, e, f, g, h))]


def sm3_hash(data: bytes) -> bytes:
    bit_len = len(data) * 8
    padded = data + b"\x80"
    while (len(padded) % 64) != 56:
        padded += b"\x00"
    padded += struct.pack(">Q", bit_len)

    v = list(_SM3_IV)
    for i in range(0, len(padded), 64):
        v = _sm3_cf(v, padded[i : i + 64])
    return struct.pack(">8I", *v)


# --- Simon-128/256 Block Cipher (72 rounds, used in X-Argus) ---

_Z3 = 0x3DC94C3A046D678B
_MASK64 = 0xFFFFFFFFFFFFFFFF


def _rotr64(x: int, n: int) -> int:
    return ((x >> n) | (x << (64 - n))) & _MASK64


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64


def reverse_bits8(x: int) -> int:
    x = ((x & 0x55) << 1) | ((x & 0xAA) >> 1)
    x = ((x & 0x33) << 2) | ((x & 0xCC) >> 2)
    return ((x & 0x0F) << 4) | ((x & 0xF0) >> 4)


def simon256_key_expansion(k: list[int]) -> list[int]:
    key = list(k[:4]) + [0] * 68
    for i in range(4, 72):
        tmp = _rotr64(key[i - 1], 3) ^ key[i - 3]
        tmp ^= _rotr64(tmp, 1)
        z_bit = 1 if (_Z3 & (1 << ((i - 4) % 62))) else 0
        key[i] = ((~key[i - 4]) & _MASK64) ^ tmp ^ z_bit ^ 3
    return key


def simon128_256_encrypt_block(pt: tuple[int, int], key_words: list[int]) -> tuple[int, int]:
    rk = simon256_key_expansion(key_words)
    x_i, x_i1 = pt[0], pt[1]
    for i in range(72):
        f = _rotl64(x_i1, 1) & _rotl64(x_i1, 8)
        x_i, x_i1 = x_i1, (x_i ^ f ^ _rotl64(x_i1, 2) ^ rk[i]) & _MASK64
    return x_i, x_i1


# --- Minimal Protobuf Wire Encoder ---

def _encode_varint(value: int) -> bytes:
    out = bytearray()
    v = value & 0xFFFFFFFFFFFFFFFF
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def pb_varint(field_num: int, value: int | None) -> bytes:
    if value is None:
        return b""
    return _encode_varint((field_num << 3) | 0) + _encode_varint(value)


def pb_bytes(field_num: int, value: bytes | str | None) -> bytes:
    if value is None:
        return b""
    raw = value.encode("utf-8") if isinstance(value, str) else value
    if not raw:
        return b""
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(raw)) + raw
