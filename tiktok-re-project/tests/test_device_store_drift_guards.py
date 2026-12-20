import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from src.device_register import DeviceRegistrationResult
from src.device_store import DeviceStore, _dataclass_kwargs
from src.legacy_cli_compat import (
    TikTokDeviceAccountManager,
    TikTokFirebaseSessionStore,
    TikTokPinnedDevice,
)


def _mgr(tmp: str) -> TikTokDeviceAccountManager:
    return TikTokDeviceAccountManager(database_path=str(Path(tmp) / "custom_devices.sqlite"))


def _device(openudid: str = "a1b2c3d4e5f60718") -> TikTokPinnedDevice:
    return TikTokPinnedDevice(
        device_id="7431006553201164931",
        install_id="7431006553201164932",
        openudid=openudid,
        cdid="11111111-2222-3333-4444-555555555555",
        clientuuid="99999999-8888-7777-6666-555555555555",
    )


class DataclassKwargsGuardTests(unittest.TestCase):
    def test_dataclass_kwargs_drops_unknown_keys(self) -> None:
        kwargs = _dataclass_kwargs(
            DeviceRegistrationResult,
            {"device_id": "1", "install_id": "2", "cdid": "c", "openudid": "o", "clientudid": "x", "raw": {}},
        )
        self.assertNotIn("clientudid", kwargs)
        self.assertNotIn("raw", kwargs)
        self.assertEqual(kwargs["device_id"], "1")
        DeviceRegistrationResult(**kwargs)

    def test_row_to_persisted_tolerates_unknown_registration_key(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            mgr = _mgr(tmp)
            mgr._insert_device(_device())
            db = mgr.store.db_path
            with sqlite3.connect(db) as conn:
                row = conn.execute("SELECT registration_json FROM devices").fetchone()
                payload = json.loads(row[0])
                payload["clientudid"] = "should-be-ignored"
                payload["legacy_removed_field"] = 1
                conn.execute("UPDATE devices SET registration_json = ?", (json.dumps(payload),))
            persisted = mgr.store.get("7431006553201164931")
            self.assertIsNotNone(persisted)
            self.assertEqual(persisted.registration.device_id, "7431006553201164931")


class SessionStoreTenantLookupTests(unittest.TestCase):
    def test_get_session_by_api_key_does_not_raise_on_missing_key(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            store = TikTokFirebaseSessionStore(database_path=str(Path(tmp) / "custom_devices.sqlite"))
            self.assertIsNone(store.get_session_by_api_key("tk_live_usr_does_not_exist"))

    def test_get_session_by_api_key_resolves_issued_tenant(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            mgr = _mgr(tmp)
            mgr._insert_device(_device())
            mgr.store.issue_tenant_api_key(
                "7431006553201164931", account_id="acc-1", username="nick", api_key="tk_test_key"
            )
            store = TikTokFirebaseSessionStore(database_path=str(mgr.store.db_path))
            rec = store.get_session_by_api_key("tk_test_key")
            self.assertIsNotNone(rec)


class DeviceStorePragmaTests(unittest.TestCase):
    def test_conn_sets_15s_busy_timeout_and_wal_mode(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            store = DeviceStore(Path(tmp) / "shard.sqlite")
            with store._conn() as conn:
                busy_timeout = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
                journal_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            self.assertEqual(busy_timeout, 15000)
            self.assertEqual(journal_mode, "wal")

    def test_cloud_token_retry_after_and_explicit_clear(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            mgr = _mgr(tmp)
            mgr._insert_device(_device())
            did = "7431006553201164931"
            initial = mgr.store.get(did)
            self.assertIsNotNone(initial)
            self.assertEqual(initial.cloud_token_retry_after, 0)

            mgr.store.update_security_keys(did, cloud_token="ct_saved_1", cloud_token_retry_after=1900000000)
            saved = mgr.store.get(did)
            self.assertIsNotNone(saved)
            self.assertEqual(saved.cloud_token, "ct_saved_1")
            self.assertEqual(saved.cloud_token_retry_after, 1900000000)

            mgr.store.update_security_keys(did, cloud_token=None)
            kept = mgr.store.get(did)
            self.assertIsNotNone(kept)
            self.assertEqual(kept.cloud_token, "ct_saved_1")

            mgr.store.update_security_keys(did, cloud_token="", cloud_token_retry_after=0)
            cleared = mgr.store.get(did)
            self.assertIsNotNone(cleared)
            self.assertEqual(cleared.cloud_token, "")
            self.assertEqual(cleared.cloud_token_retry_after, 0)


if __name__ == "__main__":
    unittest.main()
