"""Local fallback cryptography for developer/offline test runs of REaTictok.

Excluded from customer Cloud-Thin builds by `tiktok-re-cli-cloud.spec`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Final

_SHOP_ORDER_SECRET: Final[bytes] = b"byte_order_sec_v1"
_SHOP_SEED_SECRET: Final[bytes] = b"byte_seed_sec_v1"
_PASSPORT_SECRET: Final[bytes] = b"byte_passport_secret_perimeter_v2"
_SECP256R1_ORDER: Final[int] = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def derive_local_ec_private_key(seed: bytes) -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric import ec

        priv_int = int.from_bytes(hashlib.sha256(seed).digest(), "big") % (_SECP256R1_ORDER - 1) + 1
        return ec.derive_private_key(priv_int, ec.SECP256R1())
    except Exception:
        return None


def local_export_public_key_x962_b64(seed: bytes, ec_priv: Any) -> str:
    if ec_priv is not None:
        from cryptography.hazmat.primitives import serialization

        raw = ec_priv.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        return base64.b64encode(raw).decode("ascii")
    pub_sim = b"\x04" + hashlib.sha512(seed).digest()
    return base64.b64encode(pub_sim).decode("ascii")


def local_ree_sign(seed: bytes, ec_priv: Any, content_to_sign: str) -> str:
    if ec_priv is not None:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        der = ec_priv.sign(content_to_sign.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(der).decode("ascii")
    digest = hmac.new(seed, content_to_sign.encode("utf-8"), hashlib.sha256).digest()
    r, s = digest[:16].rjust(32, b"\x01"), digest[16:].rjust(32, b"\x01")
    der_sim = b"\x30\x44\x02\x20" + r + b"\x02\x20" + s
    return base64.b64encode(der_sim).decode("ascii")


def local_build_ticket_guard_v3_headers(
    seed: bytes,
    ec_priv: Any,
    ticket: str,
    request_path: str,
    timestamp_sec: int | None = None,
    ts_sign: str = "",
    iteration_version: str = "0",
) -> dict[str, str]:
    ts = timestamp_sec if timestamp_sec is not None else int(time.time())
    norm_path = request_path if request_path.startswith("/") else f"/{request_path}"
    canonical = f"ticket={ticket}&path={norm_path}&timestamp={ts}"
    req_sign = local_ree_sign(seed, ec_priv, canonical)
    client_obj = {
        "req_content": "ticket,path,timestamp",
        "req_sign": req_sign,
        "timestamp": ts,
        "ts_sign": ts_sign,
    }
    client_b64 = base64.b64encode(
        json.dumps(client_obj, separators=(",", ":"))
        .replace("=", "\\u003d")
        .encode("utf-8")
    ).decode("ascii")
    return {
        "tt-ticket-guard-version": "3",
        "tt-ticket-guard-iteration-version": iteration_version,
        "tt-ticket-guard-public-key": local_export_public_key_x962_b64(seed, ec_priv),
        "tt-ticket-guard-client-data": client_b64,
    }


def local_build_device_guard_headers(
    seed: bytes,
    ec_priv: Any,
    device_token: str,
    request_path: str,
    timestamp_sec: int | None = None,
    dtoken_sign: str = "",
    iteration_version: str = "1",
) -> dict[str, str]:
    ts = timestamp_sec if timestamp_sec is not None else int(time.time())
    norm_path = request_path if request_path.startswith("/") else f"/{request_path}"
    canonical = f"device_token={device_token}&path={norm_path}&timestamp={ts}"
    dreq_sign = local_ree_sign(seed, ec_priv, canonical)
    payload_obj = {
        "device_token": device_token,
        "timestamp": ts,
        "req_content": "device_token,path,timestamp",
        "dtoken_sign": dtoken_sign,
        "dreq_sign": dreq_sign,
    }
    b64_data = base64.b64encode(
        json.dumps(payload_obj, separators=(",", ":"))
        .replace("=", "\\u003d")
        .encode("utf-8")
    ).decode("ascii")
    out = {
        "tt-device-guard-iteration-version": iteration_version,
        "tt-device-guard-client-data": b64_data,
        "tt-ticket-guard-public-key": local_export_public_key_x962_b64(seed, ec_priv),
    }
    if iteration_version == "0":
        out["tt-device-guard-version"] = "1"
    return out


def local_sign_aws4_auth(
    *,
    access_key_id: str,
    secret_access_key: str,
    region: str,
    date_iso: str,
    date_short: str,
    signed_headers: str,
    canonical_req: str,
    service: str = "tos",
) -> str:
    req_hash = hashlib.sha256(canonical_req.encode("utf-8")).hexdigest()
    scope = f"{date_short}/{region}/{service}/aws4_request"
    string_to_sign = f"AWS4-HMAC-SHA256\n{date_iso}\n{scope}\n{req_hash}"
    k_date = hmac.new(f"AWS4{secret_access_key}".encode("utf-8"), date_short.encode("utf-8"), hashlib.sha256).digest()
    k_region = hmac.new(k_date, region.encode("utf-8"), hashlib.sha256).digest()
    k_service = hmac.new(k_region, service.encode("utf-8"), hashlib.sha256).digest()
    k_signing = hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()
    sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"


def local_sign_tos4_chunk_auth(
    *,
    access_key_id: str,
    secret_access_key: str,
    session_token: str,
    region: str,
    host: str,
    path: str,
    query_string: str,
    payload_sha256: str,
    date_iso: str = "20261126T000000Z",
    method: str = "PUT",
    storage_class: str = "STANDARD",
) -> dict[str, str]:
    date_short = date_iso[:8]
    norm_path = path if path.startswith("/") else f"/{path}"
    hdrs_to_sign = {
        "host": host,
        "x-amz-security-token": session_token,
        "x-tos-content-sha256": payload_sha256,
        "x-tos-date": date_iso,
        "x-tos-storage-class": storage_class,
    }
    sorted_keys = sorted(hdrs_to_sign.keys())
    signed_headers = ";".join(sorted_keys)
    canonical_headers = "".join(f"{k}:{hdrs_to_sign[k]}\n" for k in sorted_keys)
    canonical_req = (
        f"{method.upper()}\n{norm_path}\n{query_string}\n"
        f"{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    )
    req_hash = hashlib.sha256(canonical_req.encode("utf-8")).hexdigest()
    scope = f"{date_short}/{region}/tos/request"
    str_to_sign = f"TOS4-HMAC-SHA256\n{date_iso}\n{scope}\n{req_hash}"
    k_date = hmac.new(b"TOS" + secret_access_key.encode("utf-8"), date_short.encode("utf-8"), hashlib.sha256).digest()
    k_region = hmac.new(k_date, region.encode("utf-8"), hashlib.sha256).digest()
    k_service = hmac.new(k_region, b"tos", hashlib.sha256).digest()
    k_signing = hmac.new(k_service, b"request", hashlib.sha256).digest()
    sig = hmac.new(k_signing, str_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    out = dict(hdrs_to_sign)
    out["Authorization"] = f"TOS;4.0;Credential={access_key_id}/{scope};SignedHeaders={signed_headers};Signature={sig}"
    return out


def local_sign_bd_hmac_sha256_v3(
    *,
    app_key: str,
    secret_key: str,
    expired_ts: int,
    user_id: str = "0",
    region: str = "GB",
    psm: str = "tiktok.post.api",
) -> str:
    policy_str = (
        f"UploadScene:GENERAL,HitRURestrictPolicy:false,AppId:1233,UserId:{user_id},"
        f"PriorityRegion:{region.upper()},StoreRegion:{region.upper()},BlockInvalidSession:true,psm:{psm}"
    )
    policy_b64 = base64.b64encode(policy_str.encode("utf-8")).decode("ascii")
    msg = f"{expired_ts}:{app_key}:{policy_b64}".encode("utf-8")
    sig_b64 = base64.b64encode(hmac.new(secret_key.encode("utf-8"), msg, hashlib.sha256).digest()).decode("ascii")
    return f"HMAC-SHA256:3.0:{expired_ts}:{app_key}:{sig_b64}:{policy_b64}"


def local_sign_bd_hmac_sha1_v1(
    *,
    app_key: str,
    secret_key: str,
    expired_ts: int,
) -> str:
    msg = f"{expired_ts}:{app_key}".encode("utf-8")
    sig_b64 = base64.b64encode(hmac.new(secret_key.encode("utf-8"), msg, hashlib.sha1).digest()).decode("ascii")
    return f"HMAC-SHA1:1.0:{expired_ts}:{app_key}:{sig_b64}"


def local_compute_order_hmac_signature(canonical: str) -> str:
    return hmac.new(_SHOP_ORDER_SECRET, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def local_sign_passport_session_header(did: str, ts: int) -> str:
    sess_msg = f"{did}:{did}:{ts}".encode("utf-8")
    return hmac.new(_PASSPORT_SECRET, sess_msg, hashlib.sha256).hexdigest()


def local_sign_shop_seed_header(reg_low: str, norm_path: str, ts: int) -> str:
    seed_msg = f"seed_{reg_low}:{norm_path}:{ts}".encode("utf-8")
    return hmac.new(_SHOP_SEED_SECRET, seed_msg, hashlib.sha256).hexdigest()


def local_sign_shop_order_header(did: str, norm_path: str, reg_low: str, ts: int) -> str:
    order_canonical = f"buyer={did}|path={norm_path}|region={reg_low}|ts={ts}".encode("utf-8")
    return hmac.new(_SHOP_ORDER_SECRET, order_canonical, hashlib.sha256).hexdigest()
