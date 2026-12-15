"""ByteDance VOD `phase=batch_finish` payload builder, VE SDK telemetry, and response parser.

Zero local mobile signing constants or algorithms (Cloud-Thin PYZ clean, LAW-014).
"""

from __future__ import annotations

import json
import re
import time
from typing import Any


def _extract_os_version(profile: Any) -> str:
    raw = str(getattr(profile, "os_version", "") or "").strip()
    m = re.match(r"^(\d+(?:\.\d+)?)", raw)
    return m.group(1) if m else "14"


def _normalize_encode_type(codec: str) -> str:
    low = (codec or "").strip().lower()
    if "hevc" in low or "265" in low:
        return "hevc"
    return "h264"


def build_multi_media_data(
    *,
    profile: Any,
    video_meta: dict[str, Any],
    creation_id: str,
    vid: str,
    total_bytes: int,
    from_group_id: str = "",
    shoot_way: str = "upload",
    hw_codec: str = "c2.qti.avc.encoder",
    user_id: str = "",
    device_id: str = "",
    aid: int = 1233,
) -> str:
    """Build VE/Effect SDK `multi_media_data[vid]` telemetry JSON string aligned with POCO F5."""
    width = max(1, int(video_meta.get("width") or 720))
    height = max(1, int(video_meta.get("height") or 1280))
    bitrate = max(1, int(video_meta.get("bitrate") or 4_500_000))
    fps = max(1, int(round(float(video_meta.get("fps") or 30))))
    duration_ms = max(1000, int(video_meta.get("duration_ms") or 7000))
    os_ver = _extract_os_version(profile)
    dev_model = str(getattr(profile, "device_model", "") or "23049PCD8G").strip()
    dev_brand = str(getattr(profile, "device_brand", "") or "POCO").strip()
    soc_hw = str(getattr(profile, "hardware", "") or getattr(profile, "soc_board", "") or "qcom").strip()
    app_ver = str(getattr(profile, "app_version", "") or "36.5.4").strip()
    encode_type = _normalize_encode_type(hw_codec)

    payload: dict[str, Any] = {
        "te_os": 1,
        "te_ve_version": "16.5.0.0",
        "te_system": f"Android {os_ver}",
        "te_user_device": dev_model,
        "te_is_fast_import": 1,
        "te_import_resolution": f"{width}*{height}",
        "te_import_video_bit_rate": bitrate,
        "te_import_video_fps": fps,
        "te_import_file_encode_type": encode_type,
        "te_import_file_duration": duration_ms,
        "bit_depth": "8bit",
        "creation_data": {
            "creation_id": str(creation_id or ""),
            "shoot_way": str(shoot_way or "upload"),
            "from_group_id": str(from_group_id or ""),
            "is_fast_import": 1,
            "is_hard_code": 0,
            "content_type": "video",
        },
        "app_info": {
            "aid": int(aid),
            "app_version": app_ver,
            "sdk_version": "16.5.0.0",
        },
        "device_info": {
            "brand": dev_brand,
            "model": dev_model,
            "os_version": os_ver,
            "hardware": soc_hw,
            "device_id": str(device_id or ""),
        },
        "media_sources": [
            {
                "vid": str(vid or ""),
                "type": "video",
                "width": width,
                "height": height,
                "bitrate": bitrate,
                "fps": fps,
                "duration_ms": duration_ms,
                "size": max(0, int(total_bytes)),
                "encode_type": encode_type,
                "hw_codec": hw_codec,
            }
        ],
        "other_info": {
            "capture_mode": "upload",
            "timestamp_ms": int(time.time() * 1000),
        },
        "user_info": {
            "uid": str(user_id or ""),
        },
        "result": {
            "status": 0,
            "err_code": 0,
        },
    }
    return json.dumps(payload, separators=(",", ":"))


def build_batch_finish_payload(
    *,
    vid: str,
    store_uri: str,
    upload_id: str,
    part_info: str,
    session_key: str,
    multi_media_data_json: str,
    snapshot_time: float = 0.0,
    sts2_secret: str = "",
    sts2_token: str = "",
) -> dict[str, Any]:
    """Build JSON body for `POST /upload/v1/{store_uri}?uploadmode=part&batchid=...&phase=batch_finish`."""
    post_upload_param: dict[str, Any] = {
        "functions": [
            {
                "name": "snapshot",
                "input": {"snapshot_time": float(snapshot_time)},
            }
        ],
        "multi_media_data": {str(vid): str(multi_media_data_json)},
        "multi_metadata": {str(vid): ""},
        "session_key": str(session_key),
    }
    if sts2_secret:
        post_upload_param["sts2_secret"] = str(sts2_secret)
    if sts2_token:
        post_upload_param["sts2_token"] = str(sts2_token)
    return {
        "batch_parts_info": [
            {
                "encrypt_key": "",
                "encrypt_mode": 0,
                "part_info": str(part_info),
                "storeid": str(store_uri),
                "uploadid": str(upload_id),
                "vid": str(vid),
            }
        ],
        "post_upload_param": post_upload_param,
    }


def _normalize_video_meta(raw: dict[str, Any]) -> dict[str, Any]:
    key_map = {
        "uri": "Uri",
        "width": "Width",
        "height": "Height",
        "duration": "Duration",
        "bitrate": "Bitrate",
        "fps": "Fps",
        "format": "Format",
        "size": "Size",
        "codec": "Codec",
        "poster_uri": "PosterUri",
        "cover_uri": "CoverUri",
    }
    out = dict(raw)
    for low_k, pascal_k in key_map.items():
        if pascal_k not in out and low_k in raw:
            out[pascal_k] = raw[low_k]
    return out


def parse_batch_finish_response(
    response_json: dict[str, Any],
    *,
    fallback_vid: str = "",
) -> dict[str, Any] | None:
    """Parse `phase=batch_finish` JSON (`data.post_upload_resp.results[0].video_meta`) into
    `parse_commit_upload_inner_response` shape, or return `None` to trigger safe fallback."""
    if not isinstance(response_json, dict):
        return None
    raw_code = response_json.get("code")
    try:
        if raw_code is None or int(raw_code) != 2000:
            return None
    except (TypeError, ValueError):
        return None

    data = response_json.get("data")
    if not isinstance(data, dict):
        data = response_json.get("payload") if isinstance(response_json.get("payload"), dict) else None
    if not isinstance(data, dict):
        return None

    post_resp = data.get("post_upload_resp")
    if post_resp is None:
        post_resp = data.get("PostUploadResp")
    if isinstance(post_resp, str):
        try:
            post_resp = json.loads(post_resp)
        except ValueError:
            return None
    if not isinstance(post_resp, dict):
        return None

    inner_result = post_resp.get("Result")
    if not isinstance(inner_result, dict):
        inner_result = post_resp.get("result") if isinstance(post_resp.get("result"), dict) else None
    results_container = inner_result if isinstance(inner_result, dict) else post_resp
    results = results_container.get("results")
    if not isinstance(results, list):
        results = results_container.get("Results") if isinstance(results_container.get("Results"), list) else []
    if not results or not isinstance(results[0], dict):
        return None

    res0 = results[0]
    raw_meta = res0.get("video_meta")
    if not isinstance(raw_meta, dict):
        raw_meta = res0.get("VideoMeta") if isinstance(res0.get("VideoMeta"), dict) else {}
    if not raw_meta:
        return None

    v_meta = _normalize_video_meta(raw_meta)
    has_signal = any(
        v_meta.get(k) not in (None, "", 0, 0.0)
        for k in ("Uri", "Width", "Height", "Duration", "Bitrate", "Size")
    )
    if not has_signal:
        return None

    vid = str(res0.get("vid") or res0.get("Vid") or fallback_vid or "").strip()
    cover_uri = str(
        v_meta.get("PosterUri")
        or v_meta.get("CoverUri")
        or res0.get("poster_uri")
        or res0.get("PosterUri")
        or res0.get("cover_uri")
        or res0.get("CoverUri")
        or ""
    )
    return {
        "video_id": vid or fallback_vid,
        "video_cover_uri": cover_uri,
        "video_meta": v_meta,
    }
