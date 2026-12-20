from __future__ import annotations

from collections import Counter
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import harvest_oem_catalog as harvester
from src.device_register import generate_realistic_device
from src.device_validator import DeviceCoherenceValidator
from src.hardware_dna import (
    AUTHENTIC_OEM_SPECS,
    AndroidDumpsImporter,
    AuthenticOemSpec,
    HardwareAuditEngine,
    get_authentic_oem_pool,
    verify_luhn,
)
from src.oem_catalog import (
    DEFAULT_CATALOG_PATH,
    clear_oem_catalog_cache,
    is_production_fingerprint,
    load_oem_catalog_specs,
)


class TestOemCatalogDiversity(unittest.TestCase):
    def test_catalog_loads_60_plus_unique_verified_specs_and_preserves_base_12(self) -> None:
        clear_oem_catalog_cache()
        t0 = time.perf_counter()
        catalog = load_oem_catalog_specs(AuthenticOemSpec)
        cold_ms = (time.perf_counter() - t0) * 1000.0
        t1 = time.perf_counter()
        _ = load_oem_catalog_specs(AuthenticOemSpec)
        warm_ms = (time.perf_counter() - t1) * 1000.0

        self.assertGreaterEqual(len(catalog), 60)
        self.assertLess(cold_ms, 200.0)
        self.assertLess(warm_ms, 5.0)

        pool = get_authentic_oem_pool()
        self.assertGreaterEqual(len(pool), 72)
        self.assertEqual(pool[:12], AUTHENTIC_OEM_SPECS)

        fps = [s.build_fingerprint for s in pool]
        self.assertEqual(len(fps), len(set(fps)), "duplicate build_fingerprint found in pool")

        raw_json = json.loads(DEFAULT_CATALOG_PATH.read_text(encoding="utf-8"))
        for entry in raw_json["devices"]:
            self.assertTrue(entry.get("source_url"))
            self.assertTrue(entry.get("verified_at"))

    def test_every_pool_spec_passes_strict_coherence_and_100_point_hardware_audit(self) -> None:
        validator = DeviceCoherenceValidator()
        pool = get_authentic_oem_pool()
        forbidden = (":eng/", ":userdebug/", "test-keys", "_beta", "canary", "generic_system", "for arm64", "qssi", "missi", "ossi")
        for idx, spec in enumerate(pool):
            fp_low = spec.build_fingerprint.lower()
            self.assertTrue(is_production_fingerprint(spec.build_fingerprint), f"bad fp #{idx}: {spec.build_fingerprint}")
            for bad in forbidden:
                self.assertNotIn(bad, fp_low, f"forbidden token {bad} in {spec.build_fingerprint}")
                self.assertNotIn(bad, spec.model.lower(), f"forbidden token {bad} in model {spec.model}")
            self.assertIn(spec.os_api, (33, 34, 35, 36))
            self.assertRegex(spec.security_patch, r"^\d{4}-\d{2}-\d{2}$")
            self.assertRegex(spec.chrome_major, r"^\d{3}\.\d+\.\d+\.\d+$")

            for reg in ("US", "VN"):
                prof = generate_realistic_device(region=reg, template_index=idx, seed=f"audit_{reg}_{idx}")
                validator.validate_strict(prof)
                self.assertTrue(verify_luhn(prof.imei))
                self.assertTrue(verify_luhn(prof.sim_serial_iccid))
                self.assertIn(prof.mac_address[:8].upper(), {o.upper() for o in spec.ieee_oui_prefixes})
                report = HardwareAuditEngine.audit_profile(prof)
                self.assertEqual(
                    report.score,
                    100,
                    f"spec #{idx} ({spec.brand} {spec.model} {spec.soc_board}) failed: {[c.check_id for c in report.checks if not c.passed]}",
                )
                self.assertEqual(report.passed_checks, 12)
                self.assertTrue(report.is_certified)

    def test_10000_seeded_devices_zero_collisions_and_regional_weighting(self) -> None:
        seen_openudid: set[str] = set()
        seen_dna: set[str] = set()
        us_brands: Counter[str] = Counter()
        vn_brands: Counter[str] = Counter()
        os_versions: Counter[str] = Counter()

        for i in range(5000):
            p_us = generate_realistic_device(region="US", seed=f"us_seed_{i}", now_ms=1_797_500_000_000)
            p_vn = generate_realistic_device(region="VN", seed=f"vn_seed_{i}", now_ms=1_797_500_000_000)
            seen_openudid.add(p_us.openudid)
            seen_openudid.add(p_vn.openudid)
            seen_dna.add(p_us.hardware_dna_hash)
            seen_dna.add(p_vn.hardware_dna_hash)
            us_brands[p_us.device_brand.lower()] += 1
            vn_brands[p_vn.device_brand.lower()] += 1
            os_versions[p_us.os_version] += 1
            os_versions[p_vn.os_version] += 1

        self.assertEqual(len(seen_openudid), 10_000)
        self.assertEqual(len(seen_dna), 10_000)
        self.assertGreaterEqual(len(us_brands), 8)
        self.assertGreaterEqual(len(vn_brands), 8)
        for rel in ("13", "14", "15", "16"):
            self.assertGreater(os_versions[rel], 0, f"missing Android {rel} in 10k draw")

        us_west = us_brands["samsung"] + us_brands["google"] + us_brands["motorola"]
        vn_west = vn_brands["samsung"] + vn_brands["google"] + vn_brands["motorola"]
        us_asia = us_brands["xiaomi"] + us_brands["redmi"] + us_brands["poco"] + us_brands["oppo"] + us_brands["realme"]
        vn_asia = vn_brands["xiaomi"] + vn_brands["redmi"] + vn_brands["poco"] + vn_brands["oppo"] + vn_brands["realme"]
        self.assertGreater(us_west, vn_west)
        self.assertGreater(vn_asia, us_asia)

        det1 = generate_realistic_device(region="VN", seed="repeat_check_42", now_ms=1_797_500_000_000)
        det2 = generate_realistic_device(region="VN", seed="repeat_check_42", now_ms=1_797_500_000_000)
        self.assertEqual(det1.hardware_dna_hash, det2.hardware_dna_hash)
        self.assertEqual(det1.ram_total_kb, det2.ram_total_kb)
        self.assertEqual(det1.storage_total_bytes, det2.storage_total_bytes)

    def test_importer_skips_generic_treble_placeholders_and_harvester_guards_url_and_adb_pii(self) -> None:
        raw_props = {
            "ro.product.system.brand": "qti",
            "ro.product.system.device": "qssi_64",
            "ro.product.system.model": "missi system image for arm64",
            "ro.product.product.device": "miproduct",
            "ro.product.odm.brand": "Xiaomi",
            "ro.product.odm.manufacturer": "Xiaomi",
            "ro.product.odm.device": "dada",
            "ro.product.odm.name": "dada_global",
            "ro.product.odm.model": "24129PN74G",
            "ro.board.platform": "sun",
            "ro.system.build.version.release": "15",
            "ro.system.build.version.sdk": "35",
            "ro.odm.build.fingerprint": "Xiaomi/dada_global/dada:15/AQ3A.240812.002/OS2.0.102.0.VOCMIXM:user/release-keys",
            "ro.build.version.security_patch": "2025-03-01",
            "ro.sf.lcd_density": "480",
        }
        spec = AndroidDumpsImporter.spec_from_build_props(raw_props, register_globally=False)
        self.assertEqual(spec.brand, "Xiaomi")
        self.assertEqual(spec.device, "dada")
        self.assertEqual(spec.model, "24129PN74G")
        self.assertEqual(spec.gl_renderer, "Adreno (TM) 830")
        self.assertEqual(spec.os_api, 35)

        with self.assertRaises(ValueError):
            harvester._safe_fetch_text("https://evil.example.com/build.prop")
        with self.assertRaises(ValueError):
            harvester._safe_fetch_text("http://dumps.tadiphone.dev/dumps/google/tokay/plain/system/system/build.prop")
        with self.assertRaises(ValueError):
            harvester._safe_fetch_text("https://dumps.tadiphone.dev:8443/dumps/google/tokay/plain/system/system/build.prop")
        with self.assertRaises(ValueError):
            harvester.harvest_from_adb("--bad-serial")
        unseeded = generate_realistic_device(region="US", seed=None)
        self.assertIn(unseeded.os_api, (33, 34, 35, 36))

        fake_getprop = "\n".join([
            "[ro.serialno]: [SECRET_SERIAL_999]",
            "[ro.boot.serialno]: [SECRET_BOOT_999]",
            "[persist.radio.imei]: [351111111111111]",
            "[ro.wifi.mac.addr]: [AA:BB:CC:DD:EE:FF]",
            "[ro.product.brand]: [POCO]",
            "[ro.product.manufacturer]: [Xiaomi]",
            "[ro.product.model]: [23049PCD8G]",
            "[ro.product.name]: [marble_global]",
            "[ro.product.device]: [marble]",
            "[ro.board.platform]: [taro]",
            "[ro.soc.model]: [SM7475]",
            "[ro.build.id]: [TKQ1.221114.001]",
            "[ro.build.version.incremental]: [V14.0.8.0.TMRMIXM]",
            "[ro.build.version.release]: [13]",
            "[ro.build.version.sdk]: [33]",
            "[ro.build.version.security_patch]: [2023-11-01]",
            "[ro.build.fingerprint]: [POCO/marble_global/marble:13/TKQ1.221114.001/V14.0.8.0.TMRMIXM:user/release-keys]",
            "[ro.sf.lcd_density]: [440]",
        ])
        def _fake_adb(cmd: list[str], **_kwargs: object) -> MagicMock:
            shell_cmd = cmd[-1]
            if shell_cmd == "getprop":
                return MagicMock(returncode=0, stdout=fake_getprop)
            if shell_cmd == "wm size":
                return MagicMock(returncode=0, stdout="Physical size: 1080x2400\n")
            if shell_cmd == "wm density":
                return MagicMock(returncode=0, stdout="Physical density: 440\n")
            if shell_cmd.startswith("cat /proc/version"):
                return MagicMock(returncode=0, stdout=fake_getprop)
            return MagicMock(returncode=0, stdout="")

        with patch.object(harvester.subprocess, "run", side_effect=_fake_adb):
            entry = harvester.harvest_from_adb("FAKE_SERIAL")
        self.assertIsNotNone(entry)
        serialized = json.dumps(entry)
        self.assertNotIn("SECRET_SERIAL_999", serialized)
        self.assertNotIn("SECRET_BOOT_999", serialized)
        self.assertNotIn("351111111111111", serialized)
        self.assertNotIn("AA:BB:CC:DD:EE:FF", serialized)

    def test_resolve_catalog_path_frozen_meipass_loads_full_catalog_and_skus(self) -> None:
        from src import oem_catalog

        clear_oem_catalog_cache()
        try:
            with tempfile.TemporaryDirectory() as td:
                meipass = Path(td)
                target = meipass / "data" / "oem_device_catalog.json"
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(DEFAULT_CATALOG_PATH, target)
                with (
                    patch.object(sys, "frozen", True, create=True),
                    patch.object(sys, "_MEIPASS", str(meipass), create=True),
                ):
                    resolved = oem_catalog.resolve_catalog_path()
                    self.assertEqual(resolved.resolve(), target.resolve())
                    specs = load_oem_catalog_specs(AuthenticOemSpec)
                    self.assertGreaterEqual(len(specs), 77)
                    self.assertGreaterEqual(len(get_authentic_oem_pool()), 89)
                    self.assertTrue(oem_catalog._SKU_VARIANT_CACHE)
                    first_fp = next(iter(oem_catalog._SKU_VARIANT_CACHE))
                    sample_spec = next(s for s in specs if s.build_fingerprint == first_fp)
                    self.assertIn(
                        oem_catalog.pick_retail_sku(sample_spec),
                        oem_catalog._SKU_VARIANT_CACHE[first_fp],
                    )
        finally:
            clear_oem_catalog_cache()

    def test_resolve_catalog_path_frozen_executable_fallbacks(self) -> None:
        from src import oem_catalog

        with tempfile.TemporaryDirectory() as td:
            exe_dir = Path(td)
            internal_cat = exe_dir / "_internal" / "data" / "oem_device_catalog.json"
            direct_cat = exe_dir / "data" / "oem_device_catalog.json"
            internal_cat.parent.mkdir(parents=True, exist_ok=True)
            internal_cat.write_text('{"devices": []}', encoding="utf-8")
            with (
                patch.object(sys, "frozen", True, create=True),
                patch.object(sys, "_MEIPASS", str(exe_dir / "nonexistent_meipass"), create=True),
                patch.object(sys, "executable", str(exe_dir / "tiktok-re-cli.exe")),
            ):
                self.assertEqual(oem_catalog.resolve_catalog_path().resolve(), internal_cat.resolve())
                direct_cat.parent.mkdir(parents=True, exist_ok=True)
                direct_cat.write_text('{"devices": []}', encoding="utf-8")
                self.assertEqual(oem_catalog.resolve_catalog_path().resolve(), direct_cat.resolve())

    def test_pyinstaller_specs_bundle_oem_catalog_and_fail_closed(self) -> None:
        for spec_name in ("tiktok-re-cli-cloud.spec", "tiktok-re-cli-onedir.spec"):
            spec_text = (ROOT / spec_name).read_text(encoding="utf-8")
            self.assertIn("oem_device_catalog.json", spec_text, spec_name)
            self.assertIn("'src.oem_catalog'", spec_text, spec_name)
            self.assertIn("RuntimeError", spec_text, spec_name)
            self.assertIn("'data'", spec_text, spec_name)

    def test_audit_hardware_cli_reports_oem_catalog_counts_offline(self) -> None:
        from src import sdk as sdk_mod

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "probe.db"
            parser = sdk_mod._build_cli_parser()
            args = parser.parse_args(
                ["--db", str(db_path), "--region", "US", "--device-id", "7349182374919901", "audit-hardware"]
            )
            buf = io.StringIO()
            with (
                patch.dict(os.environ, {"TIKTOK_CLOUD_SIGN_URL": ""}, clear=False),
                contextlib.redirect_stdout(buf),
            ):
                rc = sdk_mod._dispatch_cli_args(args)
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertGreaterEqual(int(payload["oem_catalog_count"]), 77)
            self.assertGreaterEqual(int(payload["oem_pool_total"]), 89)


if __name__ == "__main__":
    unittest.main()
