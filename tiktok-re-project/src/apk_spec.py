from __future__ import annotations

from dataclasses import dataclass
from typing import Final

DEFAULT_APP_VERSION: Final[str] = "36.5.4"
DEFAULT_CHANNEL: Final[str] = "googleplay"
DEFAULT_PACKAGE_NAME: Final[str] = "com.zhiliaoapp.musically"
DEFAULT_APP_ID: Final[int] = 1233
OFFICIAL_TIKTOK_SIG_HASH: Final[str] = "194326e82c84a639a52e5c023116f12a"
DEFAULT_MS_SETTINGS_ANDROID: Final[str] = (
    "5d3a57922d5da57e49f3625d79d0d4669632612f6582c496"
    "d8487843468bbb85fcbe5f71fde92348b08d9efdd9971c30"
    "40dcbab55c2b2843"
)
CERT_MUSICAL_LY_907B_HEX: Final[str] = (
    "308203873082026fa003020102020432c7a2f7300d06092a864886f70d01010b05003074310b3009060355040613023836"
    "3111300f060355040813085368616e676861693111300f060355040713085368616e6768616931183016060355040a130f"
    "6d75736963616c2e6c7920496e632e3110300e060355040b1307616e64726f6964311330110603550403130a6d757369"
    "63616c2e6c79301e170d3135303432383034323731375a170d3430303432313034323731375a3074310b300906035504"
    "06130238363111300f060355040813085368616e676861693111300f060355040713085368616e676861693118301606"
    "0355040a130f6d75736963616c2e6c7920496e632e3110300e060355040b1307616e64726f6964311330110603550403"
    "130a6d75736963616c2e6c7930820122300d06092a864886f70d01010105000382010f003082010a0282010100af12"
    "e34c0b031e41e6c99ac3b636d4253aa7584ebc9ae4c59244b02979b80969279f32e6e3dfe01a0d7cb6ed4000e8923dd9"
    "0d7171a337864f6a64c590db204baab97f013fe8c7defe3cab4c16b24cb6959a3cffb9905723c0a1116d002a9cfd721c"
    "1e7a16383d47e27ed4387f8dccba6e44d5741da5cb7a295f8c32b52750c3ed5a56f494ff3d667ca3d59c9c3573bf6856"
    "677279b84d45d80c53b3a941911abbe9b15cea636abf9ba63e99b2c9ed7afa48fa2f09681fdd559f4792ecf5a2604001"
    "8efaf7bd411adb0d52e2a5ad8424a776f543583a7e926c6b0337caa4aefa23f9afe52c9933a1fc6e73bc93db8d4e2ab4"
    "50c2de90648dd19cd7d09c5652bf0203010001a321301f301d0603551d0e0416041422eb1a0c5448d5ffb28177f145df"
    "f7ecf6c1fe21300d06092a864886f70d01010b050003820101002f3427639582fa699602cb08659baaf722cc11ce2e29"
    "784130f6b46a5a20637eae4f19106a2433aad8433e1f3e26c2904895666f9f4f461c36f37029c251c7060d9c55453ad3"
    "90375a34bb7855900238590046d7618e02a2cc91bebf9a1fadb9d220bc92c184723c366b6cbffe938bb0ae802f960f8"
    "7039d1b7c613ba84282845b97fcecad7468decea3d836f7545369193df04d7406c6a02d0bf70dff36476d3d4b578c229"
    "296bf8a357049fe7e577993707d2942c4998b2335c0da96894afbd638a17d863c97f7fde2a87845f87b770200df2e8eb"
    "720ad3f4fa9fce89ea29e6cfa2fd0d3c4e7eb10f3b4a29a50dbea3bda6ff378c1d14bc009af66db0a16d2"
)


@dataclass(frozen=True, slots=True)
class ApkVersionSignatureSpec:
    app_version: str
    version_code: int
    manifest_version_code: int
    short_version_code: str
    sdk_version_str: str
    sdk_version_code: int
    ri_report_sdk_ver: str
    ri_report_sdk_ver_code: str
    apk_sig_hash_md5: str
    apk_signature_hex: str
    default_ms_settings: str
    package_name: str = DEFAULT_PACKAGE_NAME
    app_id: int = DEFAULT_APP_ID
    channel: str = DEFAULT_CHANNEL
    release_build: str = "39de0f2_20240913"
    git_hash: str = "81c34bf"
    legacy_git_hash: str = "78b0c0b"
    app_sdk_version: str = "2.5.0"
    app_sdk_version_code: int = 2050090
    bd_did_sdk_version: str = "3.10.3-tiktok.1"
    okhttp_version: str = "4.2.195.8-tiktok"
    cronet_version: str = "e0982297_2024-08-29"
    tt_ok_version: str = "3.12.13.4-tiktok"


APK_VERSION_SPECS: Final[dict[str, ApkVersionSignatureSpec]] = {
    "36.5.4": ApkVersionSignatureSpec(
        app_version="36.5.4",
        version_code=2023605040,
        manifest_version_code=2023605040,
        short_version_code="360504",
        sdk_version_str="v05.02.09-ov-android",
        sdk_version_code=84019488,
        ri_report_sdk_ver="v05.02.09-alpha.3",
        ri_report_sdk_ver_code="84017184",
        apk_sig_hash_md5=OFFICIAL_TIKTOK_SIG_HASH,
        apk_signature_hex=CERT_MUSICAL_LY_907B_HEX,
        default_ms_settings=DEFAULT_MS_SETTINGS_ANDROID,
    ),
    "40.1.4": ApkVersionSignatureSpec(
        app_version="40.1.4",
        version_code=2024001040,
        manifest_version_code=2024001040,
        short_version_code="400104",
        sdk_version_str="v05.02.09-ov-android",
        sdk_version_code=84019488,
        ri_report_sdk_ver="v05.02.09-ov-android",
        ri_report_sdk_ver_code="84019488",
        apk_sig_hash_md5=OFFICIAL_TIKTOK_SIG_HASH,
        apk_signature_hex=CERT_MUSICAL_LY_907B_HEX,
        default_ms_settings=DEFAULT_MS_SETTINGS_ANDROID,
    ),
    "47.1.1": ApkVersionSignatureSpec(
        app_version="47.1.1",
        version_code=2024701010,
        manifest_version_code=2024701010,
        short_version_code="470101",
        sdk_version_str="v05.02.09-ov-android",
        sdk_version_code=84019488,
        ri_report_sdk_ver="v05.02.09-ov-android",
        ri_report_sdk_ver_code="84019488",
        apk_sig_hash_md5=OFFICIAL_TIKTOK_SIG_HASH,
        apk_signature_hex=CERT_MUSICAL_LY_907B_HEX,
        default_ms_settings=DEFAULT_MS_SETTINGS_ANDROID,
    ),
}


def get_apk_version_spec(app_version: str | None = None) -> ApkVersionSignatureSpec:
    ver = str(app_version or "").strip() or DEFAULT_APP_VERSION
    if ver in APK_VERSION_SPECS:
        return APK_VERSION_SPECS[ver]
    parts = [p for p in ver.split(".") if p.isdigit()]
    if len(parts) == 3:
        maj, min_p, pat = (int(parts[0]), int(parts[1]), int(parts[2]))
        if 1 <= maj <= 99 and 0 <= min_p <= 99 and 0 <= pat <= 99:
            vcode = 2000000000 + maj * 1_000_000 + min_p * 10_000 + pat * 100
            short_vc = f"{maj:02d}{min_p:02d}{pat:02d}"
            return ApkVersionSignatureSpec(
                app_version=ver,
                version_code=vcode,
                manifest_version_code=vcode,
                short_version_code=short_vc,
                sdk_version_str="v05.02.09-ov-android",
                sdk_version_code=84019488,
                ri_report_sdk_ver="v05.02.09-ov-android",
                ri_report_sdk_ver_code="84019488",
                apk_sig_hash_md5=OFFICIAL_TIKTOK_SIG_HASH,
                apk_signature_hex=CERT_MUSICAL_LY_907B_HEX,
                default_ms_settings=DEFAULT_MS_SETTINGS_ANDROID,
            )
    raise ValueError(f"Unsupported app_version: {ver!r}")
