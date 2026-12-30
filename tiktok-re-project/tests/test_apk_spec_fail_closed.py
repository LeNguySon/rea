"""Fail-closed APK version registry verification for REaTictok."""

from __future__ import annotations

import unittest

from src.apk_spec import (
    DEFAULT_APP_VERSION,
    get_apk_version_spec,
    get_verified_apk_version_spec,
    resolve_spec_release_build,
    supported_verified_apk_versions,
)


class ApkSpecFailClosedTests(unittest.TestCase):
    def test_verified_36_5_4_and_40_1_4_and_48_4_2_rejects_unverified(self) -> None:
        self.assertEqual(supported_verified_apk_versions(), ("36.5.4", "40.1.4", "48.4.2"))
        self.assertEqual(DEFAULT_APP_VERSION, "48.4.2")
        spec = get_verified_apk_version_spec(DEFAULT_APP_VERSION)
        self.assertTrue(spec.verified)
        self.assertEqual(spec.sdk_version_str, "v05.03.05-ov-android")
        self.assertEqual(spec.sdk_version_code, 84084000)
        self.assertEqual(spec.release_build, "f0b4bac_20261223")

        spec36 = get_verified_apk_version_spec("36.5.4")
        self.assertTrue(spec36.verified)
        self.assertEqual(spec36.sdk_version_str, "v05.02.09-ov-android")

        spec40 = get_verified_apk_version_spec("40.1.4")
        self.assertTrue(spec40.verified)
        self.assertEqual(spec40.sdk_version_str, "v05.02.00-ov-android")
        self.assertEqual(spec40.sdk_version_code, 84017184)
        self.assertEqual(spec40.cronet_version, "b09ff604_2025-04-18")

        spec48 = get_verified_apk_version_spec("48.4.2")
        self.assertTrue(spec48.verified)
        self.assertEqual(spec48.sdk_version_str, "v05.03.05-ov-android")
        self.assertEqual(spec48.sdk_version_code, 84084000)
        self.assertEqual(spec48.release_build, "f0b4bac_20261223")
        self.assertEqual(spec48.cronet_version, "61c46069_2026-11-11")

        self.assertEqual(resolve_spec_release_build(None, "39de0f2_20240913"), "f0b4bac_20261223")
        self.assertEqual(resolve_spec_release_build("36.5.4", "f0b4bac_20261223"), "39de0f2_20240913")
        self.assertEqual(resolve_spec_release_build(None, "custom_build_99"), "custom_build_99")
        self.assertEqual(resolve_spec_release_build("40.1.4", "f0b4bac_20261223"), "")
        self.assertEqual(resolve_spec_release_build("40.1.4", ""), "")
        self.assertEqual(resolve_spec_release_build("40.1.4", "PENDING_RE"), "")
        self.assertEqual(resolve_spec_release_build("40.1.4", "verified_40_build"), "verified_40_build")

        unverified = get_apk_version_spec("47.1.1")
        self.assertFalse(unverified.verified)
        with self.assertRaises(ValueError):
            get_verified_apk_version_spec("47.1.1")
        with self.assertRaises(ValueError):
            get_apk_version_spec("99.9.9")


if __name__ == "__main__":
    unittest.main()
