from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src import sdk as sdk_module
from src.proxy_manager import ProxyRecord


def _make_proxy_record(proxy_url: str = "http://u:p@198.51.100.1:8080") -> ProxyRecord:
    return ProxyRecord(
        proxy_url=proxy_url,
        region="VN",
        status="active",
        bound_device_id="dev_bp_01",
        carrier="Viettel",
        mcc_mnc="45201",
    )


def _run_bind_proxy(argv: list[str], proxy_url: str = "http://u:p@198.51.100.1:8080") -> MagicMock:
    fake_rec = _make_proxy_record(proxy_url)
    fake_binding = MagicMock()
    fake_binding.bind.return_value = fake_rec

    fake_device = MagicMock()
    fake_device.profile.region = "VN"
    fake_device.profile.carrier = "Viettel"
    fake_device.profile.mcc_mnc = "45201"
    fake_device.profile.sim_serial_iccid = ""
    fake_device.profile.access = "4g"
    fake_device.profile.ac2 = "4g"
    fake_device.profile.hardware_dna_hash = ""
    fake_device.profile.sim_dna_hash = ""

    fake_store = MagicMock()
    fake_store.get.return_value = fake_device

    with (
        patch.object(sdk_module, "DeviceStore", return_value=fake_store),
        patch.object(sdk_module, "ProxyBinding", return_value=fake_binding),
        patch("sys.argv", ["sdk", "--device-id", "dev_bp_01", *argv]),
    ):
        assert sdk_module.main() == 0

    return fake_binding


def test_bind_proxy_reads_url_from_proxy_file(tmp_path: Path) -> None:
    proxy_file = tmp_path / "proxy_secret.tmp"
    proxy_file.write_text("http://u:file_secret@198.51.100.1:8080\n", encoding="utf-8")

    binding = _run_bind_proxy(
        ["bind-proxy", "--proxy-file", str(proxy_file)],
        proxy_url="http://u:file_secret@198.51.100.1:8080",
    )

    call_args = binding.bind.call_args
    assert call_args.args[1] == "http://u:file_secret@198.51.100.1:8080"


def test_bind_proxy_positional_url_still_works() -> None:
    binding = _run_bind_proxy(
        ["bind-proxy", "http://u:pass@198.51.100.2:8080"],
        proxy_url="http://u:pass@198.51.100.2:8080",
    )

    call_args = binding.bind.call_args
    assert call_args.args[1] == "http://u:pass@198.51.100.2:8080"


def test_bind_proxy_requires_either_positional_or_file() -> None:
    with pytest.raises(SystemExit):
        with (
            patch.object(sdk_module, "DeviceStore", MagicMock()),
            patch.object(sdk_module, "ProxyBinding", MagicMock()),
            patch("sys.argv", ["sdk", "--device-id", "dev_bp_01", "bind-proxy"]),
        ):
            sdk_module.main()


def test_bind_proxy_file_missing_raises_system_exit(tmp_path: Path) -> None:
    missing = tmp_path / "absent.tmp"
    with pytest.raises(SystemExit):
        with (
            patch.object(sdk_module, "DeviceStore", MagicMock()),
            patch.object(sdk_module, "ProxyBinding", MagicMock()),
            patch("sys.argv", ["sdk", "--device-id", "dev_bp_01", "bind-proxy", "--proxy-file", str(missing)]),
        ):
            sdk_module.main()
