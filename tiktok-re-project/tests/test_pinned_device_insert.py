import tempfile
import unittest
from pathlib import Path

from src.legacy_cli_compat import TikTokDeviceAccountManager, TikTokPinnedDevice


class PinnedDeviceInsertTests(unittest.TestCase):
    def test_insert_device_does_not_pass_unknown_registration_fields(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            mgr = TikTokDeviceAccountManager(database_path=str(Path(tmp) / "custom_devices.sqlite"))
            device = TikTokPinnedDevice(
                device_id="7431006553201164931",
                install_id="7431006553201164932",
                openudid="a1b2c3d4e5f60718",
                cdid="11111111-2222-3333-4444-555555555555",
                clientuuid="99999999-8888-7777-6666-555555555555",
            )
            mgr._insert_device(device)

            persisted = mgr.store.get(device.device_id)
            self.assertIsNotNone(persisted)
            self.assertEqual(persisted.registration.device_id, device.device_id)
            self.assertEqual(persisted.profile.clientudid, device.clientuuid)


if __name__ == "__main__":
    unittest.main()
