from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from datetime import date
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from typing import Any, Final
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.device_register import generate_realistic_device
from src.device_validator import DeviceCoherenceValidator
from src.hardware_dna import (
    AUTHENTIC_OEM_SPECS,
    AndroidDumpsImporter,
    AuthenticOemSpec,
    HardwareAuditEngine,
    _CUSTOM_ANDROID_DUMPS_SPECS,
    _SOC_HARDWARE_PROFILES,
)
from src.oem_catalog import (
    DEFAULT_CATALOG_PATH,
    is_generic_treble_token,
    is_production_fingerprint,
)

ALLOWED_HOSTS: Final[frozenset[str]] = frozenset({"dumps.tadiphone.dev", "raw.githubusercontent.com"})
MAX_PROP_BYTES: Final[int] = 262_144
PARTITION_ORDER: Final[tuple[str, ...]] = (
    "my_manifest/build.prop",
    "odm/etc/build.prop",
    "mi_ext/etc/build.prop",
    "vendor/build.prop",
    "product/etc/build.prop",
    "system/system/build.prop",
)
ADB_SAFE_PROP_KEYS: Final[frozenset[str]] = frozenset({
    "ro.product.brand", "ro.product.manufacturer", "ro.product.model", "ro.product.name", "ro.product.device",
    "ro.product.vendor.brand", "ro.product.vendor.manufacturer", "ro.product.vendor.model", "ro.product.vendor.name", "ro.product.vendor.device",
    "ro.product.odm.brand", "ro.product.odm.manufacturer", "ro.product.odm.model", "ro.product.odm.name", "ro.product.odm.device",
    "ro.product.brand_for_attestation", "ro.product.model_for_attestation", "ro.product.name_for_attestation", "ro.product.device_for_attestation",
    "ro.board.platform", "ro.product.board", "ro.hardware.chipname", "ro.soc.model", "ro.soc.manufacturer",
    "ro.build.id", "ro.build.fingerprint", "ro.build.version.release", "ro.build.version.sdk",
    "ro.build.version.incremental", "ro.build.version.security_patch", "ro.sf.lcd_density",
})
_PII_PROP_TOKENS: Final[tuple[str, ...]] = ("serial", "imei", "mac", "wifi.addr", "bt.addr", "phone", "meid", "imsi", "iccid")
_API_BY_REL: Final[dict[str, int]] = {"13": 33, "14": 34, "15": 35, "16": 36}
_VALIDATE_LOCK = threading.Lock()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _safe_fetch_text(url: str, timeout: float = 10.0) -> str | None:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if (
        parsed.scheme != "https"
        or host not in ALLOWED_HOSTS
        or parsed.port not in (None, 443)
        or parsed.username
        or parsed.password
    ):
        raise ValueError(f"Blocked non-allowlisted harvest URL host: {host}")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(url, headers={"User-Agent": "TUP-OEM-Harvester/1.0"})
    for attempt in range(2):
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(MAX_PROP_BYTES + 1)
                if len(raw) > MAX_PROP_BYTES:
                    return None
                return raw.decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            if exc.code in (429, 502, 503, 504) and attempt == 0:
                time.sleep(1.2)
                continue
            return None
        except Exception:
            if attempt == 0:
                time.sleep(0.8)
                continue
            return None
    return None


def _merge_partition_props(partition_texts: list[tuple[str, str]]) -> dict[str, str]:
    merged: dict[str, str] = {}
    for _, text in partition_texts:
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            key, val = k.strip(), v.strip()
            if not key or not val or any(tok in key.lower() for tok in _PII_PROP_TOKENS):
                continue
            if key == "ro.board.platform":
                if not is_generic_treble_token(val):
                    merged[key] = val
                continue
            if key not in merged or is_generic_treble_token(merged[key]):
                merged[key] = val
    return merged


def _pick_real_fingerprint(props: dict[str, str], target_device: str, os_rel: str) -> str:
    candidates = (
        props.get("ro.odm.build.fingerprint", ""),
        props.get("ro.vendor.build.fingerprint", ""),
        props.get("ro.build.fingerprint", ""),
        props.get("ro.product.build.fingerprint", ""),
        props.get("ro.system.build.fingerprint", ""),
    )
    dev_low = target_device.lower()
    for fp in candidates:
        fp = fp.strip()
        if not is_production_fingerprint(fp):
            continue
        segs = fp.split(":")
        _, _, fp_dev = segs[0].split("/")
        fp_rel, _, _ = segs[1].split("/")
        if fp_dev.lower() == dev_low and fp_rel.split(".")[0] == os_rel.split(".")[0]:
            return fp
    for fp in candidates:
        fp = fp.strip()
        if not is_production_fingerprint(fp):
            continue
        segs = fp.split(":")
        _, _, fp_dev = segs[0].split("/")
        if fp_dev.lower() == dev_low:
            return fp
    return ""


def _resolve_identity_and_validate(
    props: dict[str, str],
    meta: dict[str, Any],
    source_url: str,
) -> tuple[dict[str, Any] | None, str]:
    brand_raw = next(
        (props[k].strip() for k in (
            "ro.product.brand_for_attestation", "ro.product.odm.brand",
            "ro.product.vendor.brand", "ro.product.brand",
        ) if props.get(k) and not is_generic_treble_token(props[k])),
        "",
    )
    device_raw = next(
        (props[k].strip() for k in (
            "ro.product.device_for_attestation", "ro.product.odm.device",
            "ro.product.vendor.device", "ro.product.device",
        ) if props.get(k) and not is_generic_treble_token(props[k])),
        "",
    )
    model_raw = next(
        (props[k].strip() for k in (
            "ro.product.model_for_attestation", "ro.product.odm.model",
            "ro.product.vendor.model", "ro.product.model",
        ) if props.get(k) and not is_generic_treble_token(props[k])),
        "",
    )
    product_raw = next(
        (props[k].strip() for k in (
            "ro.product.name_for_attestation", "ro.product.odm.name",
            "ro.product.vendor.name", "ro.product.name",
        ) if props.get(k) and not is_generic_treble_token(props[k])),
        "",
    )
    if not (brand_raw and device_raw and model_raw):
        return None, "missing_identity"
    if any(bad in model_raw.lower() for bad in ("for arm64", "system image", "for arm")):
        return None, f"generic_model:{model_raw}"

    os_rel = (
        props.get("ro.system.build.version.release")
        or props.get("ro.build.version.release")
        or props.get("ro.vendor.build.version.release")
        or ""
    ).strip()
    os_major = os_rel.split(".")[0]
    if os_major not in _API_BY_REL:
        return None, f"unsupported_os:{os_rel}"
    fp = _pick_real_fingerprint(props, device_raw, os_major)
    if not fp:
        return None, "no_valid_release_fingerprint"

    left, mid, _ = fp.split(":")
    fp_brand, fp_prod, fp_dev = left.split("/")
    fp_rel, fp_id, fp_inc = mid.split("/")
    if fp_rel.split(".")[0] not in _API_BY_REL:
        return None, f"fp_os_mismatch:{fp_rel}"
    os_ver = fp_rel.split(".")[0]
    os_api = _API_BY_REL[os_ver]

    board = (
        str(meta.get("soc") or "").strip().lower()
        or next(
            (props[k].strip().lower() for k in (
                "ro.board.platform", "ro.product.board", "ro.hardware.chipname",
            ) if props.get(k) and not is_generic_treble_token(props[k])),
            "",
        )
    )
    if board not in _SOC_HARDWARE_PROFILES:
        return None, f"unknown_soc:{board}"

    clean_props = dict(props)
    clean_props.update({
        "ro.product.brand_for_attestation": fp_brand if fp_brand.lower() == brand_raw.lower() else brand_raw,
        "ro.product.device_for_attestation": fp_dev,
        "ro.product.name_for_attestation": fp_prod or product_raw or fp_dev,
        "ro.product.model_for_attestation": model_raw,
        "ro.system.build.version.release": os_ver,
        "ro.system.build.version.sdk": str(os_api),
        "ro.build.id": fp_id,
        "ro.build.version.incremental": fp_inc,
        "ro.odm.build.fingerprint": fp,
        "ro.build.fingerprint": fp,
    })
    skus = meta.get("skus") or [[int(meta.get("ram_kb", 7_812_400)), int(meta.get("storage_b", 256_000_000_000))]]
    base_ram, base_storage = int(skus[0][0]), int(skus[0][1])

    spec = AndroidDumpsImporter.spec_from_build_props(
        clean_props,
        width_px=int(meta["w"]),
        height_px=int(meta["h"]),
        ram_total_kb=base_ram,
        storage_total_bytes=base_storage,
        register_globally=False,
        soc_board_override=board,
        dpi_override=int(meta["dpi"]),
        xdpi=float(meta["xdpi"]),
        ydpi=float(meta["ydpi"]),
        refresh_rate=float(meta.get("hz", 120.0)),
        battery_design_uah=int(meta.get("batt", 5_000_000)),
        touchscreen_driver=meta.get("touch"),
        sensor_inventory=tuple(meta["sensors"]) if meta.get("sensors") else None,
        gl_renderer_override=meta.get("gl_renderer"),
        gl_version_override=meta.get("gl_version"),
        kernel_version_override=meta.get("kernel"),
    )
    if not is_production_fingerprint(spec.build_fingerprint):
        return None, "spec_fp_rejected"

    with _VALIDATE_LOCK:
        _CUSTOM_ANDROID_DUMPS_SPECS.append(spec)
        try:
            prof = generate_realistic_device(region="US", seed=f"harvest_check_{spec.build_fingerprint}")
            from src.device_register import _density_v2_bucket, _legacy_density_bucket
            from src.hardware_dna import generate_luhn_imei, generate_oem_hardware_serial, generate_oem_mac_address
            prof = prof.__class__(
                **{
                    **asdict(prof),
                    "device_brand": spec.brand,
                    "device_manufacturer": spec.manufacturer,
                    "device_model": spec.model,
                    "device_product": spec.product,
                    "device_code": spec.device,
                    "soc_board": spec.soc_board,
                    "os_version": spec.os_version,
                    "os_api": spec.os_api,
                    "rom": spec.build_id,
                    "rom_version": spec.build_incremental,
                    "build_fingerprint": spec.build_fingerprint,
                    "security_patch": spec.security_patch,
                    "gl_vendor": spec.gl_vendor,
                    "gl_renderer": spec.gl_renderer,
                    "gl_version": spec.gl_version,
                    "width_px": spec.width_px,
                    "height_px": spec.height_px,
                    "dpi": spec.dpi,
                    "display_density": _legacy_density_bucket(spec.dpi),
                    "display_density_v2": _density_v2_bucket(spec.dpi),
                    "refresh_rate": spec.refresh_rate,
                    "ram_total_kb": spec.ram_total_kb,
                    "storage_total_bytes": spec.storage_total_bytes,
                    "widevine_system_id": spec.widevine_system_id,
                    "imei": generate_luhn_imei(spec.gsma_tacs[0]),
                    "mac_address": generate_oem_mac_address(spec.ieee_oui_prefixes[0]),
                    "hardware_serial": generate_oem_hardware_serial(spec.serial_prefix),
                }
            )
            DeviceCoherenceValidator().validate_strict(prof)
            report = HardwareAuditEngine.audit_profile(prof)
            if report.score != 100 or report.passed_checks != 12:
                failed = [c.check_id for c in report.checks if not c.passed]
                return None, f"audit_{report.score}:{','.join(failed)}"
        except Exception as exc:
            return None, f"validate_err:{type(exc).__name__}:{exc}"
        finally:
            _CUSTOM_ANDROID_DUMPS_SPECS.pop()

    entry = asdict(spec)
    entry["gsma_tacs"] = list(spec.gsma_tacs)
    entry["ieee_oui_prefixes"] = list(spec.ieee_oui_prefixes)
    entry["sensor_inventory"] = list(spec.sensor_inventory)
    entry["ram_storage_skus"] = [[int(r), int(s)] for r, s in skus]
    entry["source_url"] = source_url
    entry["verified_at"] = date.today().isoformat()
    return entry, "ok"


def _harvest_one_tadiphone(item: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    repo = str(item["repo"])
    if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", repo):
        raise ValueError(f"Invalid Tadiphone repo identifier: {repo}")
    branch = str(item["branch"])
    qs = urllib.parse.urlencode({"h": branch})
    parts: list[tuple[str, str]] = []
    for part in PARTITION_ORDER:
        url = f"https://dumps.tadiphone.dev/dumps/{repo}/plain/{part}?{qs}"
        txt = _safe_fetch_text(url)
        if txt:
            parts.append((part, txt))
        time.sleep(0.06)
    if not parts:
        return None, "no_props"
    props = _merge_partition_props(parts)
    src = f"https://dumps.tadiphone.dev/dumps/{repo}/?h={branch}"
    return _resolve_identity_and_validate(props, item, src)


def harvest_from_adb(serial: str) -> dict[str, Any] | None:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}", serial):
        raise ValueError(f"Invalid ADB serial identifier: {serial}")
    def _sh(cmd: str) -> str:
        res = subprocess.run(
            ["adb", "-s", serial, "shell", cmd],
            capture_output=True, text=True, timeout=15, check=False,
        )
        return res.stdout if res.returncode == 0 else ""

    raw_props = _sh("getprop")
    props: dict[str, str] = {}
    for line in raw_props.splitlines():
        m = re.match(r"^\[([^\]]+)\]:\s*\[(.*)\]$", line.strip())
        if not m:
            continue
        k, v = m.group(1).strip(), m.group(2).strip()
        if k in ADB_SAFE_PROP_KEYS and v:
            props[k] = v
    size_out = _sh("wm size")
    sm = re.search(r"Physical size:\s*(\d+)x(\d+)", size_out)
    w, h = (int(sm.group(1)), int(sm.group(2))) if sm else (1080, 2400)
    den_out = _sh("wm density")
    dm = re.search(r"Physical density:\s*(\d+)", den_out)
    dpi = int(dm.group(1)) if dm else int(props.get("ro.sf.lcd_density", "440"))
    disp_out = _sh("dumpsys display")
    xdpi, ydpi = float(dpi), float(dpi)
    xm = re.search(r"\((\d+(?:\.\d+)?)\s*x\s*(\d+(?:\.\d+)?)\)\s*dpi", disp_out)
    if xm:
        xdpi, ydpi = float(xm.group(1)), float(xm.group(2))
    gl_out = _sh("dumpsys SurfaceFlinger | grep -m1 'GLES:'")
    gl_renderer, gl_version = None, None
    gm = re.search(r"GLES:\s*[^,]+,\s*([^,]+),\s*(OpenGL ES [^\r\n]+)", gl_out)
    if gm:
        gl_renderer = gm.group(1).strip()
        gl_version = gm.group(2).strip().split(" (Date:")[0].strip()
    mem_out = _sh("head -n 1 /proc/meminfo")
    mm = re.search(r"MemTotal:\s*(\d+)\s*kB", mem_out)
    ram_kb = int(mm.group(1)) if mm else 7_812_400
    kernel_raw = _sh("cat /proc/version").strip()
    kernel = (
        re.sub(r"\s*\(Android \(.*", " #1 SMP PREEMPT", kernel_raw)[:140]
        if kernel_raw.startswith("Linux version ")
        else None
    )
    soc_model = props.get("ro.soc.model", "").lower()
    soc_override = soc_model if soc_model in _SOC_HARDWARE_PROFILES else None
    meta = {
        "w": w, "h": h, "dpi": dpi, "xdpi": xdpi, "ydpi": ydpi, "hz": 120.0,
        "batt": 5_000_000, "skus": [[ram_kb, 256_000_000_000]],
        "soc": soc_override, "gl_renderer": gl_renderer, "gl_version": gl_version, "kernel": kernel,
    }
    entry, reason = _resolve_identity_and_validate(props, meta, "adb:redacted")
    if entry is None:
        print(f"ADB skip: {reason}", file=sys.stderr)
    return entry


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--from-tadiphone", action="store_true")
    parser.add_argument("--targets", default=str(Path(__file__).with_name("tadiphone_targets.json")))
    parser.add_argument("--from-adb", default="")
    parser.add_argument("--from-build-prop", default="")
    parser.add_argument("--from-pif", default="")
    parser.add_argument("--output", default=str(DEFAULT_CATALOG_PATH))
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args(argv)

    existing_fps = {s.build_fingerprint for s in AUTHENTIC_OEM_SPECS}
    collected: list[dict[str, Any]] = []
    out_path = Path(args.output)
    if args.validate_only:
        data = json.loads(out_path.read_text(encoding="utf-8"))
        fps = [d["build_fingerprint"] for d in data.get("devices", [])]
        bad = [fp for fp in fps if not is_production_fingerprint(fp)]
        print(f"validate-only: total={len(fps)} unique={len(set(fps))} bad_fp={len(bad)}")
        return 1 if bad or len(fps) != len(set(fps)) else 0

    if args.from_adb:
        adb_entry = harvest_from_adb(args.from_adb.strip())
        if adb_entry and adb_entry["build_fingerprint"] not in existing_fps:
            existing_fps.add(adb_entry["build_fingerprint"])
            collected.append(adb_entry)
            print(f"ADB OK: {adb_entry['brand']} {adb_entry['model']} ({adb_entry['device']}) A{adb_entry['os_version']}")

    if args.from_build_prop:
        bp_text = Path(args.from_build_prop).read_text(encoding="utf-8", errors="ignore")
        bp_props = AndroidDumpsImporter.parse_build_prop_text(bp_text)
        entry, reason = _resolve_identity_and_validate(bp_props, {"w": 1080, "h": 2400, "dpi": 440, "xdpi": 400.0, "ydpi": 400.0}, "file:build.prop")
        if entry and entry["build_fingerprint"] not in existing_fps:
            existing_fps.add(entry["build_fingerprint"])
            collected.append(entry)
        else:
            print(f"build.prop skip: {reason}", file=sys.stderr)

    if args.from_pif:
        spec = AndroidDumpsImporter.from_pif_json(Path(args.from_pif).read_text(encoding="utf-8"), register_globally=False)
        print(f"PIF parsed: {spec.brand} {spec.model} valid_fp={is_production_fingerprint(spec.build_fingerprint)}")

    if args.from_tadiphone:
        targets = json.loads(Path(args.targets).read_text(encoding="utf-8"))["sources"]
        skips: dict[str, int] = {}
        with ThreadPoolExecutor(max_workers=2) as pool:
            futs = {pool.submit(_harvest_one_tadiphone, t): t["repo"] for t in targets}
            for fut in as_completed(futs):
                repo = futs[fut]
                entry, reason = fut.result()
                if entry is None:
                    skips[reason] = skips.get(reason, 0) + 1
                    print(f"SKIP {repo:22s}: {reason}")
                    continue
                if entry["build_fingerprint"] in existing_fps:
                    skips["duplicate"] = skips.get("duplicate", 0) + 1
                    continue
                existing_fps.add(entry["build_fingerprint"])
                collected.append(entry)
                print(f"OK   {repo:22s}: {entry['brand']} {entry['model']} | {entry['soc_board']} | A{entry['os_version']} | {entry['security_patch']}")
        print(f"SKIP_SUMMARY: {skips}")

    if not collected:
        print("No devices collected; existing catalog left untouched.")
        return 0 if args.from_pif and not (args.from_tadiphone or args.from_adb or args.from_build_prop) else 1
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 1,
        "generated_at": date.today().isoformat(),
        "count": len(collected),
        "devices": collected,
    }
    tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp_path, out_path)
    print(f"WROTE {len(collected)} verified OEM devices -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
