"""Typed domain exception hierarchy for the TikTok v36.5.4 SDK."""

from __future__ import annotations


class TikTokSDKError(Exception):
    """Base exception for all TikTok SDK errors."""


class SignatureError(TikTokSDKError):
    """Raised when MetaSec / Unidbg header or frame signing fails."""

    def __init__(self, stage: str, reason: str, cause: Exception | None = None) -> None:
        super().__init__(f"Signature failed at '{stage}': {reason}")
        self.stage = stage
        self.reason = reason
        if cause is not None:
            self.__cause__ = cause


class EncryptionError(TikTokSDKError):
    """Raised when native libEncryptor / ttEncrypt encryption or decryption fails."""


class TransportError(TikTokSDKError):
    """Raised on HTTP/TLS/network transport failures."""


class RegistrationError(TikTokSDKError):
    """Raised when /service/2/device_register/ fails to issue valid IDs."""


class DeviceStoreError(TikTokSDKError):
    """Raised on SQLite persistence or device vault lookup errors."""
