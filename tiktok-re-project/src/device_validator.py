"""Device Coherence Validator — Module 2 of Device Trust System.

Detects contradictions between device flags before sending to TikTok.
TikTok cross-checks: carrier_region ↔ sim_region ↔ mcc_mnc ↔ timezone_name ↔ language.
A mismatch is an instant trust signal reduction on the server side.

Verified rules derived from:
  - akitaonrails/tiktok_analysis identity_and_request_params.md
  - Bytecode X/C106584dqd.java, X/C106635drS.java cross-field validations
  - Live MuMu capture of coherent device profiles
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import NamedTuple

from .device_register import DeviceProfile
from .hardware_dna import verify_luhn


class CoherenceRule(NamedTuple):
    name: str
    description: str


# ---------------------------------------------------------------------------
# Region consistency table
# Format: region -> (expected_lang, tz_name_prefix, mcc_prefixes, carrier_substrings)
# ---------------------------------------------------------------------------
_REGION_RULES: dict[str, tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = {
    "US": (("en",), ("America/", "Pacific/Honolulu", "Pacific/Guam"), ("310", "311", "312", "313", "314", "316"), ("T-Mobile", "AT&T", "Verizon", "Cricket", "Boost", "Metro")),
    "VN": (("vi",), ("Asia/Ho_Chi_Minh", "Asia/Saigon"), ("452",), ("Viettel", "Vinaphone", "Mobifone", "Vietnamobile", "Gmobile")),
    "GB": (("en",), ("Europe/London",), ("234", "235"), ("EE", "O2", "Vodafone", "Three", "BT")),
    "BR": (("pt",), ("America/",), ("724", "725"), ("Claro", "Oi", "TIM", "Vivo", "Nextel")),
    "MX": (("es",), ("America/",), ("334",), ("Telcel", "AT&T", "Movistar", "Unefon")),
    "IN": (("hi", "en"), ("Asia/Kolkata", "Asia/Calcutta"), ("404", "405"), ("Jio", "Airtel", "BSNL", "Vi", "Vodafone")),
    "ID": (("id",), ("Asia/",), ("510", "511"), ("Telkomsel", "Indosat", "XL", "Smartfren", "Tri")),
    "TH": (("th",), ("Asia/Bangkok",), ("520",), ("AIS", "DTAC", "True", "DTAC TriNet")),
    "PH": (("en", "tl"), ("Asia/Manila",), ("515",), ("Smart", "Globe", "Sun", "DITO")),
    "JP": (("ja",), ("Asia/Tokyo",), ("440", "441"), ("NTT", "Docomo", "SoftBank", "au", "Rakuten")),
    "KR": (("ko",), ("Asia/Seoul",), ("450",), ("SK", "KT", "LG")),
    "DE": (("de",), ("Europe/Berlin",), ("262",), ("Telekom", "Vodafone", "O2", "E-Plus")),
    "FR": (("fr",), ("Europe/Paris",), ("208",), ("Orange", "SFR", "Free", "Bouygues")),
    "SA": (("ar",), ("Asia/Riyadh",), ("420",), ("STC", "Mobily", "Zain")),
    "EG": (("ar",), ("Africa/Cairo",), ("602",), ("Mobinil", "Orange", "Etisalat", "Vodafone")),
    "NG": (("en",), ("Africa/Lagos",), ("621",), ("MTN", "Airtel", "Glo", "9mobile")),
    "RU": (("ru",), ("Europe/", "Asia/"), ("250",), ("MTS", "Beeline", "MegaFon", "Tele2")),
    "TR": (("tr",), ("Europe/Istanbul",), ("286",), ("Turkcell", "Vodafone", "Turk Telekom")),
    "PK": (("ur", "en"), ("Asia/Karachi",), ("410", "411"), ("Jazz", "Telenor", "Zong", "Ufone")),
    "BD": (("bn", "en"), ("Asia/Dhaka",), ("470",), ("Grameenphone", "Banglalink", "Robi", "Airtel")),
}

# os_api → android version string
_API_TO_VERSION: dict[int, str] = {
    21: "5.0", 22: "5.1", 23: "6.0", 24: "7.0", 25: "7.1",
    26: "8.0", 27: "8.1", 28: "9",   29: "10",  30: "11",
    31: "12",  32: "12L", 33: "13",  34: "14",  35: "15",  36: "16",
}


@dataclass(frozen=True, slots=True)
class CoherenceViolation:
    rule: str
    field: str
    actual: str
    expected: str
    severity: str  # "ERROR" | "WARNING"

    def __str__(self) -> str:
        return f"[{self.severity}] {self.rule}: {self.field}={self.actual!r} (expected {self.expected})"


class DeviceCoherenceValidator:
    """Validates that all device flags are mutually consistent.

    TikTok's server cross-checks these fields — mismatches lower trust score.
    Call validate() before sending the registration request.
    """

    def validate(self, profile: DeviceProfile) -> list[CoherenceViolation]:
        """Return list of violations. Empty list = coherent device."""
        violations: list[CoherenceViolation] = []
        self._check_region_consistency(profile, violations)
        self._check_os_api_version(profile, violations)
        self._check_resolution_portrait(profile, violations)
        self._check_dpi_density_consistency(profile, violations)
        self._check_tz_offset_range(profile, violations)
        self._check_emulator_markers(profile, violations)
        self._check_hardware_dna_luhn_and_fingerprint(profile, violations)
        return violations

    def validate_strict(self, profile: DeviceProfile) -> None:
        """Raise ValueError if any ERROR-level violation is found."""
        violations = self.validate(profile)
        errors = [v for v in violations if v.severity == "ERROR"]
        if errors:
            msg = "; ".join(str(v) for v in errors)
            raise ValueError(f"Device profile coherence errors: {msg}")

    # ------------------------------------------------------------------
    # Individual rule checks
    # ------------------------------------------------------------------

    def _check_region_consistency(
        self, profile: DeviceProfile, out: list[CoherenceViolation]
    ) -> None:
        region = profile.region.upper()
        rule = _REGION_RULES.get(region)
        if rule is None:
            return  # Unknown region — skip (don't block uncommon regions)

        expected_langs, tz_prefixes, mcc_prefixes, carrier_substrings = rule

        if profile.language not in expected_langs:
            out.append(CoherenceViolation(
                rule="region_language", field="language",
                actual=profile.language, expected="/".join(expected_langs), severity="ERROR",
            ))

        if not any(profile.tz_name.startswith(p) for p in tz_prefixes):
            out.append(CoherenceViolation(
                rule="region_timezone", field="tz_name",
                actual=profile.tz_name, expected=f"starts with one of {tz_prefixes!r}", severity="ERROR",
            ))

        # MCC prefix check (carrier_region_v2 is 3-digit MCC)
        if not any(profile.carrier_region_v2.startswith(p) for p in mcc_prefixes):
            out.append(CoherenceViolation(
                rule="region_mcc", field="carrier_region_v2",
                actual=profile.carrier_region_v2,
                expected=f"one of MCC prefixes {mcc_prefixes}",
                severity="ERROR",
            ))

        # Carrier name plausibility (warning only — carrier names vary)
        if carrier_substrings:
            carrier_ok = any(sub.lower() in profile.carrier.lower() for sub in carrier_substrings)
            if not carrier_ok:
                out.append(CoherenceViolation(
                    rule="region_carrier", field="carrier",
                    actual=profile.carrier,
                    expected=f"one of {carrier_substrings[:3]}...",
                    severity="WARNING",
                ))

        # sim_region should be lowercase region
        if profile.sim_region.upper() != region:
            out.append(CoherenceViolation(
                rule="sim_region_match", field="sim_region",
                actual=profile.sim_region, expected=region.lower(), severity="WARNING",
            ))

        # carrier_region should match region
        if profile.carrier_region.upper() != region:
            out.append(CoherenceViolation(
                rule="carrier_region_match", field="carrier_region",
                actual=profile.carrier_region, expected=region, severity="WARNING",
            ))

    def _check_os_api_version(
        self, profile: DeviceProfile, out: list[CoherenceViolation]
    ) -> None:
        expected = _API_TO_VERSION.get(profile.os_api)
        if expected and profile.os_version != expected:
            out.append(CoherenceViolation(
                rule="os_api_version", field="os_version",
                actual=profile.os_version,
                expected=f"{expected} for api={profile.os_api}",
                severity="ERROR",
            ))

    def _check_resolution_portrait(
        self, profile: DeviceProfile, out: list[CoherenceViolation]
    ) -> None:
        # Phones in portrait: height > width
        if profile.height_px <= profile.width_px and not profile.is_pad:
            out.append(CoherenceViolation(
                rule="portrait_orientation", field="resolution",
                actual=f"{profile.width_px}x{profile.height_px}",
                expected="height_px > width_px for portrait phone",
                severity="WARNING",
            ))

    def _check_dpi_density_consistency(
        self, profile: DeviceProfile, out: list[CoherenceViolation]
    ) -> None:
        dpi = profile.dpi
        # density_v2 bucket rules (DC1.java:46-60)
        if dpi <= 120:
            expected_v2 = "ldpi"
        elif dpi <= 160:
            expected_v2 = "mdpi"
        elif dpi <= 240:
            expected_v2 = "hdpi"
        elif dpi <= 320:
            expected_v2 = "xhdpi"
        elif dpi <= 480:
            expected_v2 = "xxhdpi"
        elif dpi <= 640:
            expected_v2 = "xxxhdpi"
        else:
            expected_v2 = "xxxxhdpi"

        if profile.display_density_v2 != expected_v2:
            out.append(CoherenceViolation(
                rule="dpi_density_v2", field="display_density_v2",
                actual=profile.display_density_v2,
                expected=f"{expected_v2} for dpi={dpi}",
                severity="ERROR",
            ))

    def _check_tz_offset_range(
        self, profile: DeviceProfile, out: list[CoherenceViolation]
    ) -> None:
        # UTC offset must be in range [-12h, +14h] in seconds
        if not (-43200 <= profile.tz_offset <= 50400):
            out.append(CoherenceViolation(
                rule="tz_offset_range", field="tz_offset",
                actual=str(profile.tz_offset),
                expected="between -43200 and 50400 seconds",
                severity="ERROR",
            ))

    def _check_emulator_markers(
        self, profile: DeviceProfile, out: list[CoherenceViolation]
    ) -> None:
        _EMULATOR_ANDROID_ID = "9774d56d682e549c"
        if profile.openudid == _EMULATOR_ANDROID_ID:
            out.append(CoherenceViolation(
                rule="emulator_android_id", field="openudid",
                actual=profile.openudid,
                expected="random 16-char hex (not emulator constant)",
                severity="ERROR",
            ))
        # Known emulator models
        _EMULATOR_MODELS = {"Android SDK built for x86", "Android SDK built for x86_64",
                            "sdk_gphone_x86", "generic_x86", "Emulator64"}
        if any(em in profile.device_model for em in _EMULATOR_MODELS):
            out.append(CoherenceViolation(
                rule="emulator_model", field="device_model",
                actual=profile.device_model,
                expected="real hardware model (not emulator)",
                severity="ERROR",
            ))

    def _check_hardware_dna_luhn_and_fingerprint(
        self, profile: DeviceProfile, out: list[CoherenceViolation]
    ) -> None:
        if profile.imei and (len(profile.imei) != 15 or not verify_luhn(profile.imei)):
            out.append(CoherenceViolation(
                rule="imei_luhn", field="imei",
                actual=profile.imei,
                expected="15-digit GSMA TAC Luhn-valid IMEI",
                severity="ERROR",
            ))
        if profile.sim_serial_iccid and (len(profile.sim_serial_iccid) < 19 or not verify_luhn(profile.sim_serial_iccid)):
            out.append(CoherenceViolation(
                rule="iccid_luhn", field="sim_serial_iccid",
                actual=profile.sim_serial_iccid,
                expected="19/20-digit ITU-T E.118 Luhn-valid ICCID",
                severity="ERROR",
            ))
        if profile.build_fingerprint and ("test-keys" in profile.build_fingerprint or ":eng/" in profile.build_fingerprint):
            out.append(CoherenceViolation(
                rule="build_fingerprint_keys", field="build_fingerprint",
                actual=profile.build_fingerprint,
                expected="production :user/release-keys stock ROM fingerprint",
                severity="ERROR",
            ))
