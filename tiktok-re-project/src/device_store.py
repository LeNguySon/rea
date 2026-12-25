"""Persistent SQLite Device Vault for storing and reusing registered TikTok devices."""

from __future__ import annotations

import contextlib
from dataclasses import asdict, replace
import json
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import threading
import time
from typing import Any, Iterator
import uuid

from .device_register import (
    DeviceProfile,
    DeviceRegistrationResult,
    upgrade_legacy_profile_dna,
)
from .exceptions import DeviceStoreError
from .hardware_dna import compute_hardware_dna_hash
from .protocols import PersistedDevice
from .transport_pipeline import strip_web_only_cookies


def _resolve_default_db_path() -> Path:
    if getattr(sys, "frozen", False):
        exe_root = Path(sys.executable).resolve().parents[1] / "data" / "devices.sqlite"
        if exe_root.parent.exists():
            return exe_root
        return Path.cwd() / "data" / "devices.sqlite"
    return Path(__file__).resolve().parents[1] / "data" / "devices.sqlite"


DEFAULT_DB_PATH = _resolve_default_db_path()


_SYNTHETIC_DTOK_RE = re.compile(r"^dtok_(?:\d{15,22}|[0-9a-fA-F]{16})$")


def sanitize_real_device_token(
    raw_token: str | None,
    *,
    device_id: str = "",
    openudid: str = "",
) -> str:
    tok = str(raw_token or "").strip()
    if not tok or len(tok) > 1024:
        return ""
    if not all(0x20 <= ord(c) <= 0x7E for c in tok):
        return ""
    if device_id and tok == f"dtok_{device_id}":
        return ""
    if openudid and tok == f"dtok_{openudid}":
        return ""
    if _SYNTHETIC_DTOK_RE.fullmatch(tok):
        return ""
    return tok


def _dataclass_kwargs(cls: type, data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if k in cls.__dataclass_fields__}


class DeviceStore:
    """Thread-safe SQLite store pinning hardware DNA, server IDs, cookies, and usage state."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self._lock = threading.RLock()
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextlib.contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = sqlite3.connect(self.db_path, timeout=15.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 15000;")
            try:
                yield conn
                conn.commit()
            except sqlite3.Error as exc:
                conn.rollback()
                raise DeviceStoreError(f"SQLite error: {exc}") from exc
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY,
                    install_id TEXT NOT NULL,
                    openudid TEXT NOT NULL,
                    cdid TEXT NOT NULL,
                    clientudid TEXT NOT NULL,
                    region TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    proxy TEXT,
                    profile_json TEXT NOT NULL,
                    registration_json TEXT NOT NULL,
                    cookies_json TEXT NOT NULL DEFAULT '{}',
                    tnc_json TEXT NOT NULL DEFAULT '{}',
                    created_at REAL NOT NULL,
                    last_used_at REAL NOT NULL,
                    use_count INTEGER NOT NULL DEFAULT 0,
                    trust_score INTEGER NOT NULL DEFAULT 0,
                    warmup_stage INTEGER NOT NULL DEFAULT 0,
                    session_key TEXT NOT NULL DEFAULT '',
                    ssid TEXT NOT NULL DEFAULT '',
                    passport_csrf_token TEXT NOT NULL DEFAULT '',
                    last_applog_at REAL NOT NULL DEFAULT 0,
                    api_call_count INTEGER NOT NULL DEFAULT 0,
                    first_feed_at REAL NOT NULL DEFAULT 0,
                    risk_flags_json TEXT NOT NULL DEFAULT '[]',
                    ecdsa_private_key_hex TEXT NOT NULL DEFAULT '',
                    device_token TEXT NOT NULL DEFAULT '',
                    klink_egdi TEXT NOT NULL DEFAULT '',
                    x_tt_token TEXT NOT NULL DEFAULT '',
                    store_idc TEXT NOT NULL DEFAULT '',
                    store_country TEXT NOT NULL DEFAULT '',
                    cmpl_token TEXT NOT NULL DEFAULT '',
                    bdturing_verify_ticket TEXT NOT NULL DEFAULT '',
                    ttreq_seq_id INTEGER NOT NULL DEFAULT 0,
                    ttreq_prev_url TEXT NOT NULL DEFAULT '',
                    hardware_dna_hash TEXT NOT NULL DEFAULT '',
                    launch_times INTEGER NOT NULL DEFAULT 1,
                    cumulative_active_days INTEGER NOT NULL DEFAULT 1,
                    total_watch_time_sec REAL NOT NULL DEFAULT 0.0,
                    total_video_play_count INTEGER NOT NULL DEFAULT 0,
                    apk_last_update_time INTEGER NOT NULL DEFAULT 0,
                    user_period INTEGER NOT NULL DEFAULT 0,
                    last_seen_aweme_id TEXT NOT NULL DEFAULT '',
                    ts_sign TEXT NOT NULL DEFAULT '',
                    sec_device_token TEXT NOT NULL DEFAULT '',
                    sign_seq INTEGER NOT NULL DEFAULT 0,
                    first_install_ms INTEGER NOT NULL DEFAULT 0,
                    cloud_token TEXT NOT NULL DEFAULT '',
                    d_ticket TEXT NOT NULL DEFAULT '',
                    oidc_device_secret TEXT NOT NULL DEFAULT '',
                    session_origin TEXT NOT NULL DEFAULT '',
                    cloud_token_retry_after INTEGER NOT NULL DEFAULT 0,
                    dtoken_sign TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_devices_region_status ON devices(region, status, last_used_at)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS device_events ("
                "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
                "  device_id TEXT NOT NULL,"
                "  event_type TEXT NOT NULL,"
                "  event_data_json TEXT NOT NULL DEFAULT '{}',"
                "  created_at REAL NOT NULL"
                ")"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_device ON device_events(device_id, created_at)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tenant_api_keys (
                    api_key TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    username TEXT NOT NULL DEFAULT '',
                    sec_user_id TEXT NOT NULL DEFAULT '',
                    device_id TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at REAL NOT NULL,
                    last_used_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_tenant_keys_account ON tenant_api_keys(account_id)"
            )
            # Migrate existing DB: add new columns if absent (idempotent)
            existing = {r[1] for r in conn.execute("PRAGMA table_info(devices)")}
            new_cols = {
                "trust_score": "INTEGER NOT NULL DEFAULT 0",
                "warmup_stage": "INTEGER NOT NULL DEFAULT 0",
                "session_key": "TEXT NOT NULL DEFAULT ''",
                "ssid": "TEXT NOT NULL DEFAULT ''",
                "passport_csrf_token": "TEXT NOT NULL DEFAULT ''",
                "last_applog_at": "REAL NOT NULL DEFAULT 0",
                "api_call_count": "INTEGER NOT NULL DEFAULT 0",
                "first_feed_at": "REAL NOT NULL DEFAULT 0",
                "risk_flags_json": "TEXT NOT NULL DEFAULT '[]'",
                "ecdsa_private_key_hex": "TEXT NOT NULL DEFAULT ''",
                "device_token": "TEXT NOT NULL DEFAULT ''",
                "klink_egdi": "TEXT NOT NULL DEFAULT ''",
                "x_tt_token": "TEXT NOT NULL DEFAULT ''",
                "store_idc": "TEXT NOT NULL DEFAULT ''",
                "store_country": "TEXT NOT NULL DEFAULT ''",
                "cmpl_token": "TEXT NOT NULL DEFAULT ''",
                "bdturing_verify_ticket": "TEXT NOT NULL DEFAULT ''",
                "ttreq_seq_id": "INTEGER NOT NULL DEFAULT 0",
                "ttreq_prev_url": "TEXT NOT NULL DEFAULT ''",
                "hardware_dna_hash": "TEXT NOT NULL DEFAULT ''",
                "launch_times": "INTEGER NOT NULL DEFAULT 1",
                "cumulative_active_days": "INTEGER NOT NULL DEFAULT 1",
                "total_watch_time_sec": "REAL NOT NULL DEFAULT 0.0",
                "total_video_play_count": "INTEGER NOT NULL DEFAULT 0",
                "apk_last_update_time": "INTEGER NOT NULL DEFAULT 0",
                "user_period": "INTEGER NOT NULL DEFAULT 0",
                "last_seen_aweme_id": "TEXT NOT NULL DEFAULT ''",
                "ts_sign": "TEXT NOT NULL DEFAULT ''",
                "sec_device_token": "TEXT NOT NULL DEFAULT ''",
                "sign_seq": "INTEGER NOT NULL DEFAULT 0",
                "first_install_ms": "INTEGER NOT NULL DEFAULT 0",
                "cloud_token": "TEXT NOT NULL DEFAULT ''",
                "d_ticket": "TEXT NOT NULL DEFAULT ''",
                "oidc_device_secret": "TEXT NOT NULL DEFAULT ''",
                "session_origin": "TEXT NOT NULL DEFAULT ''",
                "cloud_token_retry_after": "INTEGER NOT NULL DEFAULT 0",
                "dtoken_sign": "TEXT NOT NULL DEFAULT ''",
            }
            for col, typedef in new_cols.items():
                if col not in existing:
                    conn.execute(f"ALTER TABLE devices ADD COLUMN {col} {typedef}")

    def save(
        self,
        profile: DeviceProfile,
        result: DeviceRegistrationResult,
        *,
        cookies: dict[str, str] | None = None,
        proxy: str | None = None,
        status: str = "active",
        ecdsa_private_key_hex: str = "",
        ts_sign: str = "",
        sec_device_token: str = "",
        sign_seq: int = 0,
        first_install_ms: int = 0,
        dtoken_sign: str = "",
        strict_immutability: bool = True,
    ) -> None:
        if not result.device_id or not result.install_id:
            raise DeviceStoreError("Cannot persist unregistered device without device_id and install_id")
        now = time.time()
        upgraded_profile = upgrade_legacy_profile_dna(profile)
        dna_hash = compute_hardware_dna_hash(upgraded_profile)
        tnc_data = result.raw_response.get("tnc_data") if isinstance(result.raw_response, dict) else {}
        ck = strip_web_only_cookies(cookies or {})
        ecdsa_hex = ecdsa_private_key_hex or secrets.token_hex(32)
        ssid_val = result.ssid or ck.get("ssid", "")
        store_idc_val = result.store_idc or ck.get("store-idc", "")
        store_cc_val = result.store_country or ck.get("store-country-code", "")
        csrf_val = ck.get("passport_csrf_token") or ck.get("passport_csrf_token_default", "")
        cmpl_val = result.cmpl_token or ck.get("cmpl_token", "")
        raw_prof_install = int(getattr(upgraded_profile, "apk_first_install_time", 0) or 0)
        if 0 < raw_prof_install < 10_000_000_000:
            raw_prof_install *= 1000
        eff_first_install_ms = int(first_install_ms) if int(first_install_ms or 0) > 0 else (raw_prof_install if raw_prof_install > 0 else int(now * 1000))
        raw_sec_tok = str(sec_device_token or "").strip()
        eff_sec_tok = raw_sec_tok if (len(raw_sec_tok) <= 512 and all(0x20 <= ord(c) <= 0x7E for c in raw_sec_tok)) else ""
        eff_device_tok = sanitize_real_device_token(
            result.device_token,
            device_id=result.device_id,
            openudid=upgraded_profile.openudid,
        )
        if eff_device_tok != result.device_token:
            result = replace(result, device_token=eff_device_tok)
        eff_sign_seq = max(0, int(sign_seq or 0))
        with self._conn() as conn:
            if strict_immutability:
                prev_row = conn.execute(
                    "SELECT openudid, hardware_dna_hash, profile_json FROM devices WHERE device_id = ?",
                    (result.device_id,),
                ).fetchone()
                if prev_row is not None:
                    prev_openudid = str(prev_row["openudid"] or "")
                    prev_hash = str(prev_row["hardware_dna_hash"] or "")
                    if not prev_hash and prev_row["profile_json"]:
                        prev_prof = upgrade_legacy_profile_dna(
                            DeviceProfile(**_dataclass_kwargs(DeviceProfile, json.loads(prev_row["profile_json"])))
                        )
                        prev_hash = compute_hardware_dna_hash(prev_prof)
                    if prev_openudid and prev_openudid != upgraded_profile.openudid:
                        raise DeviceStoreError(
                            f"Hardware DNA Immutability Violation for device_id={result.device_id}: "
                            f"openudid cannot mutate from {prev_openudid!r} to {upgraded_profile.openudid!r}"
                        )
                    if prev_hash and prev_hash != dna_hash:
                        raise DeviceStoreError(
                            f"Hardware DNA Immutability Violation for device_id={result.device_id}: "
                            f"hardware_dna_hash drifted ({prev_hash[:16]} != {dna_hash[:16]})"
                        )
            conn.execute(
                """
                INSERT INTO devices (
                    device_id, install_id, openudid, cdid, clientudid, region,
                    status, proxy, profile_json, registration_json, cookies_json,
                    tnc_json, created_at, last_used_at, use_count,
                    ssid, passport_csrf_token, ecdsa_private_key_hex,
                    device_token, klink_egdi, x_tt_token, store_idc, store_country, cmpl_token,
                    hardware_dna_hash, apk_last_update_time, user_period, ts_sign,
                    sec_device_token, sign_seq, first_install_ms, dtoken_sign
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    install_id = excluded.install_id,
                    cdid = excluded.cdid,
                    clientudid = excluded.clientudid,
                    region = excluded.region,
                    status = excluded.status,
                    proxy = COALESCE(excluded.proxy, devices.proxy),
                    profile_json = excluded.profile_json,
                    registration_json = excluded.registration_json,
                    cookies_json = excluded.cookies_json,
                    tnc_json = excluded.tnc_json,
                    last_used_at = excluded.last_used_at,
                    ssid = CASE WHEN excluded.ssid != '' THEN excluded.ssid ELSE devices.ssid END,
                    passport_csrf_token = CASE WHEN excluded.passport_csrf_token != '' THEN excluded.passport_csrf_token ELSE devices.passport_csrf_token END,
                    ecdsa_private_key_hex = CASE WHEN devices.ecdsa_private_key_hex != '' THEN devices.ecdsa_private_key_hex ELSE excluded.ecdsa_private_key_hex END,
                    device_token = CASE WHEN excluded.device_token != '' THEN excluded.device_token ELSE devices.device_token END,
                    klink_egdi = CASE WHEN excluded.klink_egdi != '' THEN excluded.klink_egdi ELSE devices.klink_egdi END,
                    x_tt_token = CASE WHEN excluded.x_tt_token != '' THEN excluded.x_tt_token ELSE devices.x_tt_token END,
                    store_idc = CASE WHEN excluded.store_idc != '' THEN excluded.store_idc ELSE devices.store_idc END,
                    store_country = CASE WHEN excluded.store_country != '' THEN excluded.store_country ELSE devices.store_country END,
                    cmpl_token = CASE WHEN excluded.cmpl_token != '' THEN excluded.cmpl_token ELSE devices.cmpl_token END,
                    hardware_dna_hash = CASE WHEN devices.hardware_dna_hash != '' THEN devices.hardware_dna_hash ELSE excluded.hardware_dna_hash END,
                    apk_last_update_time = excluded.apk_last_update_time,
                    user_period = excluded.user_period,
                    ts_sign = CASE WHEN excluded.ts_sign != '' THEN excluded.ts_sign ELSE devices.ts_sign END,
                    sec_device_token = CASE WHEN excluded.sec_device_token != '' THEN excluded.sec_device_token ELSE devices.sec_device_token END,
                    dtoken_sign = CASE WHEN excluded.dtoken_sign != '' THEN excluded.dtoken_sign ELSE devices.dtoken_sign END,
                    sign_seq = MAX(devices.sign_seq, excluded.sign_seq),
                    first_install_ms = CASE WHEN devices.first_install_ms > 0 THEN devices.first_install_ms ELSE excluded.first_install_ms END
                """,
                (
                    result.device_id,
                    result.install_id,
                    upgraded_profile.openudid,
                    upgraded_profile.cdid,
                    upgraded_profile.clientudid,
                    upgraded_profile.region,
                    status,
                    proxy,
                    json.dumps(asdict(upgraded_profile), separators=(",", ":")),
                    json.dumps(asdict(result), separators=(",", ":")),
                    json.dumps(ck, separators=(",", ":")),
                    json.dumps(tnc_data if isinstance(tnc_data, dict) else {}, separators=(",", ":")),
                    now,
                    now,
                    ssid_val,
                    csrf_val,
                    ecdsa_hex,
                    result.device_token,
                    result.klink_egdi,
                    result.x_tt_token,
                    store_idc_val,
                    store_cc_val,
                    cmpl_val,
                    dna_hash,
                    upgraded_profile.effective_apk_last_update_time,
                    upgraded_profile.user_period,
                    ts_sign,
                    eff_sec_tok,
                    eff_sign_seq,
                    eff_first_install_ms,
                    dtoken_sign.strip(),
                ),
            )

    @staticmethod
    def _row_to_persisted(row: sqlite3.Row) -> PersistedDevice:
        p_dict: dict[str, Any] = json.loads(row["profile_json"])
        r_dict: dict[str, Any] = json.loads(row["registration_json"])
        row_keys = set(row.keys())
        ecdsa_hex = (row["ecdsa_private_key_hex"] if "ecdsa_private_key_hex" in row_keys else "") or ""
        prof = upgrade_legacy_profile_dna(DeviceProfile(**_dataclass_kwargs(DeviceProfile, p_dict)))
        dna_hash = (
            (row["hardware_dna_hash"] if "hardware_dna_hash" in row_keys else "")
            or compute_hardware_dna_hash(prof)
        )
        raw_first_ms = int((row["first_install_ms"] if "first_install_ms" in row_keys else 0) or 0)
        if raw_first_ms <= 0:
            prof_install = int(getattr(prof, "apk_first_install_time", 0) or 0)
            if 0 < prof_install < 10_000_000_000:
                prof_install *= 1000
            raw_first_ms = prof_install if prof_install > 0 else int(float(row["created_at"]) * 1000)
        if "device_token" in r_dict:
            r_dict["device_token"] = sanitize_real_device_token(
                str(r_dict.get("device_token") or ""),
                device_id=str(r_dict.get("device_id") or ""),
                openudid=prof.openudid,
            )
        raw_sec_tok = str((row["sec_device_token"] if "sec_device_token" in row_keys else "") or "").strip()
        clean_sec_tok = (
            raw_sec_tok
            if (0 < len(raw_sec_tok) <= 512 and all(0x20 <= ord(c) <= 0x7E for c in raw_sec_tok))
            else ""
        )
        persisted_raw = {
            "profile": prof,
            "registration": DeviceRegistrationResult(**_dataclass_kwargs(DeviceRegistrationResult, r_dict)),
            "cookies": json.loads(row["cookies_json"] or "{}"),
            "tnc_data": json.loads(row["tnc_json"] or "{}"),
            "proxy": row["proxy"],
            "status": row["status"],
            "created_at": float(row["created_at"]),
            "last_used_at": float(row["last_used_at"]),
            "use_count": int(row["use_count"]),
            "trust_score": int((row["trust_score"] if "trust_score" in row_keys else 0) or 0),
            "warmup_stage": int((row["warmup_stage"] if "warmup_stage" in row_keys else 0) or 0),
            "session_key": (row["session_key"] if "session_key" in row_keys else "") or "",
            "ssid": (row["ssid"] if "ssid" in row_keys else "") or "",
            "passport_csrf_token": (row["passport_csrf_token"] if "passport_csrf_token" in row_keys else "") or "",
            "last_applog_at": float((row["last_applog_at"] if "last_applog_at" in row_keys else 0) or 0),
            "api_call_count": int((row["api_call_count"] if "api_call_count" in row_keys else 0) or 0),
            "first_feed_at": float((row["first_feed_at"] if "first_feed_at" in row_keys else 0) or 0),
            "risk_flags": json.loads((row["risk_flags_json"] if "risk_flags_json" in row_keys else "[]") or "[]"),
            "ecdsa_private_key_hex": ecdsa_hex,
            "device_token": sanitize_real_device_token(
                (row["device_token"] if "device_token" in row_keys else "") or "",
                device_id=str(r_dict.get("device_id") or ""),
                openudid=prof.openudid,
            ),
            "klink_egdi": (row["klink_egdi"] if "klink_egdi" in row_keys else "") or "",
            "x_tt_token": (row["x_tt_token"] if "x_tt_token" in row_keys else "") or "",
            "store_idc": (row["store_idc"] if "store_idc" in row_keys else "") or "",
            "store_country": (row["store_country"] if "store_country" in row_keys else "") or "",
            "cmpl_token": (row["cmpl_token"] if "cmpl_token" in row_keys else "") or "",
            "bdturing_verify_ticket": (row["bdturing_verify_ticket"] if "bdturing_verify_ticket" in row_keys else "") or "",
            "ttreq_seq_id": int((row["ttreq_seq_id"] if "ttreq_seq_id" in row_keys else 0) or 0),
            "ttreq_prev_url": (row["ttreq_prev_url"] if "ttreq_prev_url" in row_keys else "") or "",
            "hardware_dna_hash": dna_hash,
            "launch_times": int((row["launch_times"] if "launch_times" in row_keys else 1) or 1),
            "cumulative_active_days": int((row["cumulative_active_days"] if "cumulative_active_days" in row_keys else 1) or 1),
            "total_watch_time_sec": float((row["total_watch_time_sec"] if "total_watch_time_sec" in row_keys else 0.0) or 0.0),
            "total_video_play_count": int((row["total_video_play_count"] if "total_video_play_count" in row_keys else 0) or 0),
            "apk_last_update_time": int((row["apk_last_update_time"] if "apk_last_update_time" in row_keys else prof.effective_apk_last_update_time) or prof.effective_apk_last_update_time),
            "user_period": int((row["user_period"] if "user_period" in row_keys else prof.user_period) or prof.user_period),
            "last_seen_aweme_id": (row["last_seen_aweme_id"] if "last_seen_aweme_id" in row_keys else "") or "",
            "ts_sign": (row["ts_sign"] if "ts_sign" in row_keys else "") or "",
            "sec_device_token": clean_sec_tok,
            "sign_seq": int((row["sign_seq"] if "sign_seq" in row_keys else 0) or 0),
            "first_install_ms": raw_first_ms,
            "cloud_token": (row["cloud_token"] if "cloud_token" in row_keys else "") or "",
            "d_ticket": (row["d_ticket"] if "d_ticket" in row_keys else "") or "",
            "oidc_device_secret": (row["oidc_device_secret"] if "oidc_device_secret" in row_keys else "") or "",
            "session_origin": (row["session_origin"] if "session_origin" in row_keys else "") or "",
            "cloud_token_retry_after": int(
                (row["cloud_token_retry_after"] if "cloud_token_retry_after" in row_keys else 0) or 0
            ),
            "dtoken_sign": (row["dtoken_sign"] if "dtoken_sign" in row_keys else "") or "",
        }
        return PersistedDevice(**_dataclass_kwargs(PersistedDevice, persisted_raw))

    def get(self, device_id: str) -> PersistedDevice | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
            return self._row_to_persisted(row) if row else None

    def get_latest(self, region: str | None = None, status: str = "active") -> PersistedDevice | None:
        with self._conn() as conn:
            order_clause = (
                "ORDER BY (CASE WHEN x_tt_token != '' OR (cookies_json != '{}' AND cookies_json != '') THEN 1 ELSE 0 END) DESC, "
                "last_used_at DESC LIMIT 1"
            )
            if region:
                row = conn.execute(
                    f"SELECT * FROM devices WHERE region = ? AND status = ? {order_clause}",
                    (region.upper(), status),
                ).fetchone()
            else:
                row = conn.execute(
                    f"SELECT * FROM devices WHERE status = ? {order_clause}",
                    (status,),
                ).fetchone()
            return self._row_to_persisted(row) if row else None

    def list_devices(self, limit: int = 50) -> list[PersistedDevice]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM devices ORDER BY last_used_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self._row_to_persisted(r) for r in rows]

    def touch(self, device_id: str, cookies: dict[str, str] | None = None) -> None:
        with self._conn() as conn:
            if cookies is not None:
                conn.execute(
                    "UPDATE devices SET last_used_at = ?, use_count = use_count + 1, cookies_json = ? WHERE device_id = ?",
                    (time.time(), json.dumps(cookies, separators=(",", ":")), device_id),
                )
            else:
                conn.execute(
                    "UPDATE devices SET last_used_at = ?, use_count = use_count + 1 WHERE device_id = ?",
                    (time.time(), device_id),
                )

    def set_status(self, device_id: str, status: str) -> None:
        with self._conn() as conn:
            conn.execute("UPDATE devices SET status = ? WHERE device_id = ?", (status, device_id))

    def prepare_reinstall(self, device_id: str) -> DeviceProfile:
        """Simulate Android pm clear / app reinstall: keep hardware + openudid + GAID, rotate cdid + clientudid."""
        rec = self.get(device_id)
        if rec is None:
            raise DeviceStoreError(f"Unknown device_id for reinstall rotation: {device_id}")
        return replace(rec.profile, cdid=str(uuid.uuid4()), clientudid=str(uuid.uuid4()))

    # ------------------------------------------------------------------
    # Trust building API (Module 1 — Device Trust System)
    # ------------------------------------------------------------------

    def update_trust(
        self,
        device_id: str,
        *,
        delta: int = 0,
        event: str = "",
        event_data: dict[str, Any] | None = None,
        warmup_stage: int | None = None,
        session_key: str | None = None,
        ssid: str | None = None,
        passport_csrf_token: str | None = None,
        risk_flag: str | None = None,
        clear_risk_flag: str | None = None,
        mark_first_feed: bool = False,
        mark_applog: bool = False,
        monotonic_warmup: bool = False,
        launch_times: int | None = None,
        cumulative_active_days: int | None = None,
    ) -> int:
        """Update trust score and optional trust fields. Returns new trust_score."""
        now = time.time()
        with self._conn() as conn:
            # Fetch current state
            row = conn.execute(
                "SELECT trust_score, risk_flags_json, first_feed_at FROM devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            if row is None:
                raise DeviceStoreError(f"Unknown device_id: {device_id}")
            new_score = min(100, max(0, int(row["trust_score"] or 0) + delta))
            flags: list[str] = json.loads(row["risk_flags_json"] or "[]")
            if risk_flag and risk_flag not in flags:
                flags.append(risk_flag)
            if clear_risk_flag and clear_risk_flag in flags:
                flags.remove(clear_risk_flag)

            # Build SET clauses dynamically
            sets: list[str] = ["trust_score = ?", "api_call_count = api_call_count + 1"]
            params: list[Any] = [new_score]
            sets.append("risk_flags_json = ?")
            params.append(json.dumps(flags))
            if warmup_stage is not None:
                sets.append("warmup_stage = MAX(warmup_stage, ?)" if monotonic_warmup else "warmup_stage = ?")
                params.append(warmup_stage)
            if session_key is not None:
                sets.append("session_key = ?")
                params.append(session_key)
            if ssid is not None:
                sets.append("ssid = ?")
                params.append(ssid)
            if passport_csrf_token is not None:
                sets.append("passport_csrf_token = ?")
                params.append(passport_csrf_token)
            if mark_applog:
                sets.append("last_applog_at = ?")
                params.append(now)
            if mark_first_feed and not float(row["first_feed_at"] or 0):
                sets.append("first_feed_at = ?")
                params.append(now)
            if launch_times is not None:
                sets.append("launch_times = MAX(launch_times, ?)")
                params.append(max(1, int(launch_times)))
            if cumulative_active_days is not None:
                sets.append("cumulative_active_days = MAX(cumulative_active_days, ?)")
                params.append(max(1, int(cumulative_active_days)))
            params.append(device_id)
            conn.execute(f"UPDATE devices SET {', '.join(sets)} WHERE device_id = ?", params)

            # Append audit event
            if event:
                conn.execute(
                    "INSERT INTO device_events (device_id, event_type, event_data_json, created_at) VALUES (?, ?, ?, ?)",
                    (device_id, event, json.dumps(event_data or {}), now),
                )
        return new_score

    def update_security_keys(
        self,
        device_id: str,
        *,
        ecdsa_private_key_hex: str | None = None,
        device_token: str | None = None,
        klink_egdi: str | None = None,
        x_tt_token: str | None = None,
        store_idc: str | None = None,
        store_country: str | None = None,
        cmpl_token: str | None = None,
        bdturing_verify_ticket: str | None = None,
        ssid: str | None = None,
        passport_csrf_token: str | None = None,
        session_key: str | None = None,
        ttreq_seq_id: int | None = None,
        ttreq_prev_url: str | None = None,
        cookies: dict[str, str] | None = None,
        profile: DeviceProfile | None = None,
        hardware_dna_hash: str | None = None,
        proxy: str | None = None,
        last_seen_aweme_id: str | None = None,
        ts_sign: str | None = None,
        sec_device_token: str | None = None,
        sign_seq: int | None = None,
        first_install_ms: int | None = None,
        cloud_token: str | None = None,
        d_ticket: str | None = None,
        oidc_device_secret: str | None = None,
        session_origin: str | None = None,
        cloud_token_retry_after: int | None = None,
        dtoken_sign: str | None = None,
        clear_session_tokens: bool = False,
    ) -> None:
        """Persist collected post-registration security tokens, IDC routing tags, ECDSA key seed, and hardware alignment."""
        sets: list[str] = ["last_used_at = ?"]
        params: list[Any] = [time.time()]
        clean_dtok = (
            sanitize_real_device_token(device_token, device_id=device_id)
            if device_token is not None
            else None
        )
        mapping: dict[str, Any] = {
            "ecdsa_private_key_hex": ecdsa_private_key_hex,
            "device_token": clean_dtok,
            "klink_egdi": klink_egdi,
            "x_tt_token": x_tt_token,
            "store_idc": store_idc,
            "store_country": store_country,
            "cmpl_token": cmpl_token,
            "bdturing_verify_ticket": bdturing_verify_ticket,
            "ssid": ssid,
            "passport_csrf_token": passport_csrf_token,
            "session_key": session_key,
            "ttreq_seq_id": ttreq_seq_id,
            "ttreq_prev_url": ttreq_prev_url,
            "proxy": proxy,
            "last_seen_aweme_id": last_seen_aweme_id,
            "ts_sign": ts_sign,
            "sec_device_token": (
                sec_device_token.strip()
                if isinstance(sec_device_token, str)
                and 0 < len(sec_device_token.strip()) <= 512
                and all(0x20 <= ord(c) <= 0x7E for c in sec_device_token.strip())
                else None
            ),
            "cloud_token": cloud_token,
            "d_ticket": d_ticket,
            "oidc_device_secret": oidc_device_secret,
            "session_origin": session_origin,
            "dtoken_sign": dtoken_sign.strip() if isinstance(dtoken_sign, str) else None,
        }
        for col, val in mapping.items():
            if col in ("ts_sign", "device_token", "cloud_token", "dtoken_sign") and val is not None:
                sets.append(f"{col} = ?")
                params.append(val)
            elif (
                clear_session_tokens
                and col in ("x_tt_token", "d_ticket", "oidc_device_secret", "session_key")
                and val is not None
            ):
                sets.append(f"{col} = ?")
                params.append(val)
            elif val is not None and val != "":
                sets.append(f"{col} = ?")
                params.append(val)
        if cloud_token_retry_after is not None and int(cloud_token_retry_after) >= 0:
            sets.append("cloud_token_retry_after = ?")
            params.append(int(cloud_token_retry_after))
        if sign_seq is not None and int(sign_seq) >= 0:
            sets.append("sign_seq = MAX(sign_seq, ?)")
            params.append(int(sign_seq))
        if first_install_ms is not None and int(first_install_ms) > 0:
            sets.append("first_install_ms = CASE WHEN first_install_ms > 0 THEN first_install_ms ELSE ? END")
            params.append(int(first_install_ms))
        if profile is not None:
            prof_dict = asdict(profile)
            eff_hash = hardware_dna_hash or profile.hardware_dna_hash or compute_hardware_dna_hash(profile)
            sets.append("profile_json = ?")
            params.append(json.dumps(prof_dict, separators=(",", ":")))
            if profile.region:
                sets.append("region = ?")
                params.append(profile.region)
            if eff_hash:
                sets.append("hardware_dna_hash = ?")
                params.append(eff_hash)
        elif hardware_dna_hash:
            sets.append("hardware_dna_hash = ?")
            params.append(hardware_dna_hash)
        if cookies is not None:
            sets.append("cookies_json = ?")
            params.append(json.dumps(strip_web_only_cookies(cookies), separators=(",", ":")))
        params.append(device_id)
        with self._conn() as conn:
            conn.execute(f"UPDATE devices SET {', '.join(sets)} WHERE device_id = ?", params)

    def ensure_ecdsa_key(self, device_id: str) -> str:
        """Return the device's pinned 32-byte SECP256R1 private key hex, generating and saving if absent."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT ecdsa_private_key_hex, profile_json FROM devices WHERE device_id = ?", (device_id,)
            ).fetchone()
            if row is None:
                raise DeviceStoreError(f"Unknown device_id: {device_id}")
            p_dict: dict[str, Any] = json.loads(row["profile_json"])
            prof = upgrade_legacy_profile_dna(DeviceProfile(**_dataclass_kwargs(DeviceProfile, p_dict)))
            dna_hash = compute_hardware_dna_hash(prof)
            current = (row["ecdsa_private_key_hex"] or "").strip()
            if len(current) == 64:
                conn.execute(
                    "UPDATE devices SET profile_json = ?, hardware_dna_hash = ? WHERE device_id = ?",
                    (json.dumps(asdict(prof), separators=(",", ":")), dna_hash, device_id),
                )
                return current
            new_key = secrets.token_hex(32)
            conn.execute(
                "UPDATE devices SET ecdsa_private_key_hex = ?, profile_json = ?, hardware_dna_hash = ? WHERE device_id = ?",
                (new_key, json.dumps(asdict(prof), separators=(",", ":")), dna_hash, device_id),
            )
            return new_key

    def get_trust_score(self, device_id: str) -> int:
        """Return current trust_score for a device."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT trust_score FROM devices WHERE device_id = ?", (device_id,)
            ).fetchone()
            return int(row["trust_score"] or 0) if row else 0

    def get_events(self, device_id: str, limit: int = 50) -> list[dict[str, Any]]:
        """Return audit event log for a device."""
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT event_type, event_data_json, created_at FROM device_events"
                " WHERE device_id = ? ORDER BY created_at DESC LIMIT ?",
                (device_id, limit),
            ).fetchall()
            return [
                {
                    "event": r["event_type"],
                    "data": json.loads(r["event_data_json"] or "{}"),
                    "ts": float(r["created_at"]),
                }
                for r in rows
            ]

    def mature_device_to_veteran(
        self,
        device_id: str,
        *,
        age_days: int = 60,
        launch_times: int | None = None,
        cumulative_active_days: int | None = None,
        total_watch_time_sec: float | None = None,
        total_video_play_count: int | None = None,
        warmup_stage: int = 3,
        min_trust_score: int = 115,
    ) -> PersistedDevice:
        """Promote a persisted device into a Long-Lived Veteran Device in SQLite (`devices` + `device_events`).

        Synchronizes all OSS / RangersAppLog / Keva / WarmupOrchestrator longevity flags:
          1. Backdates `apk_first_install_time` by `age_days` and separates `apk_last_update_time` (recent Google Play update).
          2. Sets `user_period = 1` (`RangersAppLog` returning veteran user flag).
          3. Backdates SQLite `created_at` (`now - age_days*86400`) and `first_feed_at` (`created_at + 45s`) so
             `WarmupOrchestrator` time-in-stage gates (`72h` Stage 1 + `4d` Stage 2) are 100% satisfied.
          4. Populates realistic multi-day session counters (`launch_times`, `cumulative_active_days`,
             `total_watch_time_sec`, `total_video_play_count`, `use_count`, `api_call_count`, `ttreq_seq_id`).
          5. Preserves physical Tier-1 silicon `hardware_dna_hash` 100% unchanged!
        """
        import hashlib
        import random as _random

        persisted = self.get(device_id)
        if persisted is None:
            raise DeviceStoreError(f"Unknown device_id for veteran maturation: {device_id}")

        days = max(7, int(age_days))
        seed_bytes = hashlib.sha256(f"veteran:{persisted.profile.openudid}:{days}".encode("utf-8")).digest()
        rng = _random.Random(int.from_bytes(seed_bytes[:8], "big"))

        now_s = time.time()
        now_ms = int(now_s * 1000)
        first_install_ms = now_ms - (days * 86_400_000) - rng.randint(7_200_000, 43_200_000)
        update_days_ago = min(days - 1, rng.randint(2, min(14, max(3, days // 3))))
        last_update_ms = now_ms - (update_days_ago * 86_400_000) - rng.randint(600_000, 14_400_000)

        act_days = cumulative_active_days if cumulative_active_days is not None else max(7, int(days * rng.uniform(0.68, 0.92)))
        launches = launch_times if launch_times is not None else max(act_days * 2, int(act_days * rng.uniform(2.8, 5.4)))
        videos = total_video_play_count if total_video_play_count is not None else max(launches * 12, int(launches * rng.uniform(18.0, 42.0)))
        watch_sec = total_watch_time_sec if total_watch_time_sec is not None else round(videos * rng.uniform(11.5, 24.8), 1)

        aged_profile = replace(
            persisted.profile,
            apk_first_install_time=first_install_ms,
            apk_last_update_time=last_update_ms,
            user_period=1,
            device_age_days=days,
            new_user_mode=0,
        )
        aged_reg = replace(
            persisted.registration,
            new_user=False,
            new_user_mode=False,
        )
        created_at_s = first_install_ms / 1000.0
        first_feed_s = created_at_s + rng.uniform(35.0, 140.0)
        last_applog_s = now_s - rng.uniform(15.0, 240.0)
        new_trust = max(persisted.trust_score, min_trust_score)
        new_use_count = max(persisted.use_count, launches)
        new_api_calls = max(persisted.api_call_count, launches * 9 + videos // 3)
        new_ttreq_seq = max(persisted.ttreq_seq_id, launches * 6)
        dna_hash = compute_hardware_dna_hash(aged_profile)

        with self._conn() as conn:
            conn.execute(
                """
                UPDATE devices SET
                    profile_json = ?,
                    registration_json = ?,
                    created_at = ?,
                    last_used_at = ?,
                    first_feed_at = ?,
                    last_applog_at = ?,
                    use_count = ?,
                    api_call_count = ?,
                    trust_score = ?,
                    warmup_stage = ?,
                    ttreq_seq_id = ?,
                    launch_times = ?,
                    cumulative_active_days = ?,
                    total_watch_time_sec = ?,
                    total_video_play_count = ?,
                    apk_last_update_time = ?,
                    first_install_ms = ?,
                    user_period = ?,
                    hardware_dna_hash = ?
                WHERE device_id = ?
                """,
                (
                    json.dumps(asdict(aged_profile), separators=(",", ":")),
                    json.dumps(asdict(aged_reg), separators=(",", ":")),
                    created_at_s,
                    now_s,
                    first_feed_s,
                    last_applog_s,
                    new_use_count,
                    new_api_calls,
                    new_trust,
                    warmup_stage,
                    new_ttreq_seq,
                    launches,
                    act_days,
                    watch_sec,
                    videos,
                    last_update_ms,
                    first_install_ms,
                    1,
                    dna_hash,
                    device_id,
                ),
            )
            conn.execute(
                "INSERT INTO device_events (device_id, event_type, event_data_json, created_at) VALUES (?, ?, ?, ?)",
                (
                    device_id,
                    "device_matured_to_veteran",
                    json.dumps({
                        "age_days": days,
                        "apk_first_install_time": first_install_ms,
                        "apk_last_update_time": last_update_ms,
                        "user_period": 1,
                        "launch_times": launches,
                        "cumulative_active_days": act_days,
                        "total_watch_time_sec": watch_sec,
                        "total_video_play_count": videos,
                        "warmup_stage": warmup_stage,
                        "trust_score": new_trust,
                    }),
                    now_s,
                ),
            )
        updated = self.get(device_id)
        assert updated is not None
        return updated

    # ------------------------------------------------------------------
    # Multi-Tenant X-API-Key Binding (Androiky Gateway Parity)
    # ------------------------------------------------------------------

    def issue_tenant_api_key(
        self,
        device_id: str,
        *,
        account_id: str,
        username: str = "",
        sec_user_id: str = "",
        api_key: str = "",
        status: str = "active",
    ) -> str:
        """Bind or update a multi-tenant `tk_live_usr_<hex>` X-API-Key pointing to `device_id`."""
        if self.get(device_id) is None:
            raise DeviceStoreError(f"Cannot issue tenant X-API-Key for unknown device_id: {device_id}")
        now = time.time()
        eff_key = api_key or f"tk_live_usr_{secrets.token_hex(16)}"
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO tenant_api_keys (
                    api_key, account_id, username, sec_user_id, device_id, status, created_at, last_used_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(api_key) DO UPDATE SET
                    account_id = excluded.account_id,
                    username = CASE WHEN excluded.username != '' THEN excluded.username ELSE tenant_api_keys.username END,
                    sec_user_id = CASE WHEN excluded.sec_user_id != '' THEN excluded.sec_user_id ELSE tenant_api_keys.sec_user_id END,
                    device_id = excluded.device_id,
                    status = excluded.status,
                    last_used_at = excluded.last_used_at
                """,
                (eff_key, account_id, username, sec_user_id, device_id, status, now, now),
            )
        return eff_key

    def resolve_tenant_by_api_key(self, api_key: str) -> dict[str, Any] | None:
        """Resolve `(tenant_metadata, PersistedDevice)` for an `X-API-Key`."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM tenant_api_keys WHERE api_key = ?",
                (api_key,),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE tenant_api_keys SET last_used_at = ? WHERE api_key = ?",
                (time.time(), api_key),
            )
        dev = self.get(str(row["device_id"]))
        if dev is None:
            return None
        return {
            "api_key": str(row["api_key"]),
            "account_id": str(row["account_id"]),
            "username": str(row["username"]),
            "sec_user_id": str(row["sec_user_id"]),
            "device_id": str(row["device_id"]),
            "status": str(row["status"]),
            "created_at": float(row["created_at"]),
            "last_used_at": float(row["last_used_at"]),
            "device": dev,
        }

    def update_tenant_status(self, api_key: str, status: str) -> bool:
        """Update status (`active`, `challenge_pending`, `suspended`) for a tenant `X-API-Key`."""
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE tenant_api_keys SET status = ?, last_used_at = ? WHERE api_key = ?",
                (status, time.time(), api_key),
            )
            return cur.rowcount > 0

    def delete_tenant_api_key(self, api_key: str) -> bool:
        """Revoke and delete a tenant `X-API-Key`."""
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM tenant_api_keys WHERE api_key = ?", (api_key,))
            return cur.rowcount > 0

    def list_tenants(self, limit: int = 100) -> list[dict[str, Any]]:
        """List all registered multi-tenant `X-API-Key` bindings with their pinned device metadata."""
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM tenant_api_keys ORDER BY last_used_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            dev = self.get(str(r["device_id"]))
            out.append({
                "api_key": str(r["api_key"]),
                "account_id": str(r["account_id"]),
                "username": str(r["username"]),
                "sec_user_id": str(r["sec_user_id"]),
                "device_id": str(r["device_id"]),
                "status": str(r["status"]),
                "region": dev.profile.region if dev else "",
                "model": dev.profile.device_model if dev else "",
                "proxy": dev.proxy if dev else None,
                "trust_score": dev.trust_score if dev else 0,
                "warmup_stage": dev.warmup_stage if dev else 0,
                "has_x_tt_token": bool(dev.x_tt_token) if dev else False,
            })
        return out
