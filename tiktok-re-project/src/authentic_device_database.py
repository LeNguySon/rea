"""Backward-compatible `androiky_sdk.authentic_device_database` submodule for `D:\\TictokUpload411`."""

from .hardware_dna import AUTHENTIC_OEM_SPECS, AuthenticOemSpec, select_authentic_oem_spec
from .legacy_cli_compat import AUTHENTIC_DEVICE_CATALOG

__all__ = [
    "AUTHENTIC_DEVICE_CATALOG",
    "AUTHENTIC_OEM_SPECS",
    "AuthenticOemSpec",
    "select_authentic_oem_spec",
]
