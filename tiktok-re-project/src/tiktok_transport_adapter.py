"""Backward-compatible `androiky_sdk.tiktok_transport_adapter` submodule for `D:\\TictokUpload411`."""

from .legacy_cli_compat import resolve_default_transport
from .transport_pipeline import (
    CurlCffiCronetTransport,
    PrimpBoringSSLTransport,
    StandardUrllibTransport,
    TikTokTransportAdapter,
)

__all__ = [
    "CurlCffiCronetTransport",
    "PrimpBoringSSLTransport",
    "StandardUrllibTransport",
    "TikTokTransportAdapter",
    "resolve_default_transport",
]
