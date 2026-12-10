"""Backward-compatible `androiky_sdk.tiktok_session_elevation` submodule for `D:\\TictokUpload411`."""

from .legacy_cli_compat import (
    TenantSessionRecord,
    TikTokDeviceAccountManager,
    TikTokFirebaseSessionStore,
    TikTokHeadlessCookieLoginBridge,
    TikTokPinnedDevice,
    convert_pinned_to_hardware_dna,
)

__all__ = [
    "TenantSessionRecord",
    "TikTokDeviceAccountManager",
    "TikTokFirebaseSessionStore",
    "TikTokHeadlessCookieLoginBridge",
    "TikTokPinnedDevice",
    "convert_pinned_to_hardware_dna",
]
