"""ByteDance VOD `phase=batch_finish` payload builder, VE SDK telemetry, and response parser.

Zero local mobile signing constants or algorithms (Cloud-Thin PYZ clean, LAW-014).
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
import time
from typing import Any, Final

from .apk_spec import get_apk_version_spec

MIN_DYNAMIC_SLICE_BYTES: Final[int] = 262_144
MAX_DYNAMIC_SLICE_BYTES: Final[int] = 4_194_304
DEFAULT_LOW_SLICE_BYTES: Final[int] = 1_048_576
DEFAULT_NORMAL_SLICE_BYTES: Final[int] = 2_097_152
DEFAULT_HIGH_SLICE_BYTES: Final[int] = 4_194_304
DEFAULT_LOW_NORMAL_KBPS: Final[float] = 300.0
DEFAULT_NORMAL_HIGH_KBPS: Final[float] = 500.0


def _clamp_int(raw: Any, default: int, lo: int, hi: int) -> int:
    try:
        val = int(raw) if raw is not None and str(raw).strip() != "" else default
    except (TypeError, ValueError):
        val = default
    return max(lo, min(hi, val))


def _clamp_float(raw: Any, default: float, lo: float, hi: float) -> float:
    try:
        val = float(raw) if raw is not None and str(raw).strip() != "" else default
    except (TypeError, ValueError):
        val = default
    return max(lo, min(hi, val))


@dataclass(frozen=True)
class VodDynamicSliceConfig:
    enabled: bool = False
    low_slice_size: int = DEFAULT_LOW_SLICE_BYTES
    normal_slice_size: int = DEFAULT_NORMAL_SLICE_BYTES
    high_slice_size: int = DEFAULT_HIGH_SLICE_BYTES
    low_normal_kbps: float = DEFAULT_LOW_NORMAL_KBPS
    normal_high_kbps: float = DEFAULT_NORMAL_HIGH_KBPS
    up_threshold: int = 1
    down_threshold: int = 1
    enable_omit_initupload: bool = False
    slice_timeout_sec: float = 40.0
    slice_retry_count: int = 3
    max_socket_parallelism: int = 3


def parse_vod_dynamic_slice_config(sdk_param: dict[str, Any] | None) -> VodDynamicSliceConfig:
    """Parse & clamp `Result.SDKParam` dynamic slice and transport parameters."""
    params = sdk_param if isinstance(sdk_param, dict) else {}
    has_size_keys = any(
        params.get(k) is not None for k in ("low_slice_size", "normal_slice_size", "high_slice_size")
    )
    raw_mode = params.get("dynamic_slice_mode")
    if raw_mode is not None and str(raw_mode).strip() != "":
        enabled = _clamp_int(raw_mode, 0, 0, 1) == 1
    else:
        enabled = has_size_keys

    low = _clamp_int(params.get("low_slice_size"), DEFAULT_LOW_SLICE_BYTES, MIN_DYNAMIC_SLICE_BYTES, MAX_DYNAMIC_SLICE_BYTES)
    normal = _clamp_int(params.get("normal_slice_size"), DEFAULT_NORMAL_SLICE_BYTES, low, MAX_DYNAMIC_SLICE_BYTES)
    high = _clamp_int(params.get("high_slice_size"), DEFAULT_HIGH_SLICE_BYTES, normal, MAX_DYNAMIC_SLICE_BYTES)
    lo_kbps = _clamp_float(params.get("low_normal_network_threshold"), DEFAULT_LOW_NORMAL_KBPS, 10.0, 50_000.0)
    hi_kbps = _clamp_float(params.get("normal_high_network_threshold"), DEFAULT_NORMAL_HIGH_KBPS, lo_kbps, 100_000.0)
    omit_init = _clamp_int(params.get("enable_omit_initupload"), 0, 0, 1) == 1

    return VodDynamicSliceConfig(
        enabled=enabled,
        low_slice_size=low,
        normal_slice_size=normal,
        high_slice_size=high,
        low_normal_kbps=lo_kbps,
        normal_high_kbps=hi_kbps,
        up_threshold=_clamp_int(params.get("slice_size_up_threshold"), 1, 1, 10),
        down_threshold=_clamp_int(params.get("slice_size_down_threshold"), 1, 1, 10),
        enable_omit_initupload=omit_init,
        slice_timeout_sec=_clamp_float(params.get("slice_timeout"), 40.0, 35.0, 300.0),
        slice_retry_count=_clamp_int(params.get("slice_retry_count"), 3, 3, 5),
        max_socket_parallelism=_clamp_int(params.get("max_socket_parallelism"), 3, 1, 3),
    )


class VodDynamicSlicePlanner:
    """`BDDynamicSlice.cpp` 3-tier slice size state machine (`1 MB` / `2 MB` / `4 MB`)."""

    def __init__(self, config: VodDynamicSliceConfig, *, total_bytes: int) -> None:
        self.config = config
        self.total_bytes = max(0, int(total_bytes))
        self._sizes = (config.low_slice_size, config.normal_slice_size, config.high_slice_size)
        self._level = 0 if self.total_bytes <= config.low_slice_size else 1
        self._up_counter = 0
        self._down_counter = 0

    @property
    def current_slice_size(self) -> int:
        return self._sizes[self._level]

    def next_chunk_len(self, remaining_bytes: int) -> int:
        rem = max(0, int(remaining_bytes))
        return min(rem, self.current_slice_size)

    def record_transfer(self, *, bytes_sent: int, elapsed_sec: float, had_retry: bool = False) -> int:
        speed_kbps = (max(0, int(bytes_sent)) / 1024.0) / max(0.001, float(elapsed_sec))
        if had_retry or speed_kbps <= self.config.low_normal_kbps:
            self._down_counter += 1
            self._up_counter = 0
            if self._down_counter >= self.config.down_threshold:
                self._level = 0
                self._down_counter = 0
        elif speed_kbps > self.config.normal_high_kbps:
            self._up_counter += 1
            self._down_counter = 0
            if self._up_counter >= self.config.up_threshold:
                self._level = 2
                self._up_counter = 0
        else:
            self._up_counter = 0
            self._down_counter = 0
            self._level = 1
        return self.current_slice_size


def resolve_effective_vod_upload_mode(raw_upload_mode: str, *, is_web_space: bool = False) -> str:
    if not is_web_space and str(raw_upload_mode or "").strip().lower() == "stream":
        return "stream"
    return "part"


def build_tos_init_url(base_tos_url: str, *, upload_mode: str = "part") -> str:
    mode = "stream" if str(upload_mode or "").strip().lower() == "stream" else "part"
    return f"{base_tos_url}?uploadmode={mode}&phase=init"


def build_tos_transfer_url(
    base_tos_url: str,
    *,
    upload_mode: str,
    upload_id: str,
    part_number: int,
    offset: int,
    size: int,
) -> str:
    if str(upload_mode or "").strip().lower() == "stream":
        return (
            f"{base_tos_url}?uploadmode=stream&uploadid={upload_id}"
            f"&part_number={part_number}&phase=transfer&offset=0&size={size}"
            f"&retrans=0&part_offset={offset}"
        )
    return f"{base_tos_url}?uploadid={upload_id}&part_number={part_number}&phase=transfer&part_offset={offset}"


def build_tos_batch_finish_url(
    base_tos_url: str,
    *,
    upload_mode: str,
    batch_id: str,
    upload_id: str,
) -> str:
    mode = "stream" if str(upload_mode or "").strip().lower() == "stream" else "part"
    return f"{base_tos_url}?uploadmode={mode}&batchid={batch_id}&phase=batch_finish&uploadid={upload_id}"


def build_tos_finish_url(base_tos_url: str, *, upload_mode: str, upload_id: str) -> str:
    mode = "stream" if str(upload_mode or "").strip().lower() == "stream" else "part"
    return f"{base_tos_url}?uploadmode={mode}&phase=finish&uploadid={upload_id}"


def _extract_os_version(profile: Any) -> str:
    raw = str(getattr(profile, "os_version", "") or "").strip()
    m = re.match(r"^(\d+(?:\.\d+)?)", raw)
    return m.group(1) if m else "14"


def _normalize_encode_type(codec: str) -> str:
    low = (codec or "").strip().lower()
    if "hevc" in low or "265" in low:
        return "hevc"
    return "h264"


def _build_media_source_entry(
    *, vid: str, width: int, height: int, bitrate: int, fps: int, duration_ms: int, total_bytes: int, encode_type: str, hw_codec: str
) -> dict[str, Any]:
    return {
        "vid": str(vid or ""), "type": "video", "width": width, "height": height,
        "bitrate": bitrate, "fps": fps, "duration_ms": duration_ms,
        "size": max(0, int(total_bytes)), "encode_type": encode_type, "hw_codec": hw_codec,
    }


def build_multi_media_data(
    *, profile: Any, video_meta: dict[str, Any], creation_id: str, vid: str, total_bytes: int,
    from_group_id: str = "", shoot_way: str = "upload", hw_codec: str = "c2.qti.avc.encoder",
    user_id: str = "", device_id: str = "", aid: int = 1233,
) -> str:
    """Build VE/Effect SDK `multi_media_data[vid]` telemetry JSON string aligned with POCO F5."""
    width, height = max(1, int(video_meta.get("width") or 720)), max(1, int(video_meta.get("height") or 1280))
    bitrate = max(1, int(video_meta.get("bitrate") or 4_500_000))
    fps, duration_ms = max(1, int(round(float(video_meta.get("fps") or 30)))), max(1000, int(video_meta.get("duration_ms") or 7000))
    os_ver, encode_type = _extract_os_version(profile), _normalize_encode_type(hw_codec)
    dev_model = str(getattr(profile, "device_model", "") or "").strip()
    if not dev_model:
        raise ValueError("build_multi_media_data requires profile with device_model")
    dev_brand = str(getattr(profile, "device_brand", "") or "").strip() or dev_model
    soc_hw = str(getattr(profile, "hardware", "") or getattr(profile, "soc_board", "") or "").strip()
    spec = get_apk_version_spec(getattr(profile, "app_version", None))
    app_ver = spec.app_version
    payload: dict[str, Any] = {
        "te_os": 1, "te_ve_version": "16.5.0.0", "te_system": f"Android {os_ver}", "te_user_device": dev_model,
        "not_edit_is_reencode": 0, "te_composition_file_duration": duration_ms,
        "te_composition_video_frame_rate": fps, "te_composition_video_resolution_width": width,
        "te_composition_video_resolution_height": height, "te_audio_type": 1, "te_source_type": "tt",
        "te_publish_type": 1, "upload_HD_button": 1, "upload_HD": False,
        "te_is_fast_import": 1, "te_import_resolution": f"{width}*{height}", "te_import_video_bit_rate": bitrate,
        "te_import_video_fps": fps, "te_import_file_encode_type": encode_type, "te_import_file_duration": duration_ms,
        "bit_depth": "8bit",
        "creation_data": {
            "creation_id": str(creation_id or ""), "shoot_way": str(shoot_way or "upload"),
            "from_group_id": str(from_group_id or ""), "is_fast_import": 1, "is_hard_code": 0, "content_type": "video",
        },
        "app_info": {"aid": int(aid), "app_version": app_ver, "sdk_version": "16.5.0.0"},
        "device_info": {"brand": dev_brand, "model": dev_model, "os_version": os_ver, "hardware": soc_hw, "device_id": str(device_id or "")},
        "media_sources": [_build_media_source_entry(vid=vid, width=width, height=height, bitrate=bitrate, fps=fps, duration_ms=duration_ms, total_bytes=total_bytes, encode_type=encode_type, hw_codec=hw_codec)],
        "other_info": {"capture_mode": "upload", "timestamp_ms": int(time.time() * 1000)},
        "user_info": {"uid": str(user_id or "")},
        "result": {"status": 0, "err_code": 0},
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
    """Build JSON body for `POST /upload/v1/{store_uri}?uploadmode=...&batchid=...&phase=batch_finish`."""
    post_upload_param: dict[str, Any] = {
        "functions": [{"name": "snapshot", "input": {"snapshot_time": float(snapshot_time)}}],
        "multi_media_data": {str(vid): str(multi_media_data_json)},
        "multi_metadata": {str(vid): ""},
        "session_key": str(session_key),
    }
    if sts2_secret:
        post_upload_param["sts2_secret"] = str(sts2_secret)
    if sts2_token:
        post_upload_param["sts2_token"] = str(sts2_token)
    post_upload_param["success_vids"] = [str(store_uri)]
    post_upload_param["used_hosts"] = None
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
        "uri": "Uri", "width": "Width", "height": "Height", "duration": "Duration",
        "bitrate": "Bitrate", "fps": "Fps", "format": "Format", "size": "Size",
        "codec": "Codec", "poster_uri": "PosterUri", "cover_uri": "CoverUri",
    }
    out = dict(raw)
    for low_k, pascal_k in key_map.items():
        if pascal_k not in out and low_k in raw:
            out[pascal_k] = raw[low_k]
    return out


def _extract_batch_finish_results(response_json: dict[str, Any]) -> list[Any]:
    if not isinstance(response_json, dict):
        return []
    try:
        if response_json.get("code") is None or int(response_json["code"]) != 2000:
            return []
    except (TypeError, ValueError):
        return []
    data = response_json.get("data") if isinstance(response_json.get("data"), dict) else response_json.get("payload")
    if not isinstance(data, dict):
        return []
    post_resp = data.get("post_upload_resp") if data.get("post_upload_resp") is not None else data.get("PostUploadResp")
    if isinstance(post_resp, str):
        try:
            post_resp = json.loads(post_resp)
        except ValueError:
            return []
    if not isinstance(post_resp, dict):
        return []
    inner = post_resp.get("Result") if isinstance(post_resp.get("Result"), dict) else post_resp.get("result")
    container = inner if isinstance(inner, dict) else post_resp
    results = container.get("results") if isinstance(container.get("results"), list) else container.get("Results")
    return results if isinstance(results, list) else []


def parse_batch_finish_response(response_json: dict[str, Any], *, fallback_vid: str = "") -> dict[str, Any] | None:
    """Parse `phase=batch_finish` JSON (`data.post_upload_resp.results[0].video_meta`) or return `None`."""
    results = _extract_batch_finish_results(response_json)
    if not results or not isinstance(results[0], dict):
        return None
    res0 = results[0]
    raw_meta = res0.get("video_meta") if isinstance(res0.get("video_meta"), dict) else res0.get("VideoMeta")
    if not isinstance(raw_meta, dict) or not raw_meta:
        return None
    v_meta = _normalize_video_meta(raw_meta)
    if not any(v_meta.get(k) not in (None, "", 0, 0.0) for k in ("Uri", "Width", "Height", "Duration", "Bitrate", "Size")):
        return None
    vid = str(res0.get("vid") or res0.get("Vid") or fallback_vid or "").strip()
    cover_uri = str(
        v_meta.get("PosterUri") or v_meta.get("CoverUri")
        or res0.get("poster_uri") or res0.get("PosterUri")
        or res0.get("cover_uri") or res0.get("CoverUri") or ""
    )
    return {"video_id": vid or fallback_vid, "video_cover_uri": cover_uri, "video_meta": v_meta}
