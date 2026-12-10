"""Regression tests for pre-login device authenticity hardening.

Covers `TikTokSDK.ensure_veteran_trust_ready` (instant backdating of a fresh device to a
long-lived veteran before a high-risk password login) and the proxy egress-country warning
in `CredentialLoginSuite.login_with_credential`. The 6-step trust bootstrap is a network call,
so it is patched to a no-op; these tests exercise only the new orchestration logic.
"""

from __future__ import annotations

from pathlib import Path
import logging
import tempfile
import unittest
from unittest import mock

from src import (
    DeviceRegistrationResult,
    DeviceStore,
    ProxyNetworkProfile,
    TikTokSDK,
    generate_realistic_device,
)


class VeteranLoginPrepTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self._tmp.name) / "devices.sqlite")
        self.store = DeviceStore(self.db_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _save_device(self, did: str, region: str = "US", warmup_stage: int = 1) -> str:
        profile = generate_realistic_device(region=region, template_index=2)
        res = DeviceRegistrationResult(
            device_id=did,
            install_id="7712000000000000902",
            cdid=profile.cdid,
            openudid=profile.openudid,
            new_user=True,
            server_time=1795610000,
        )
        self.store.save(profile, res)
        self.store.update_trust(did, delta=10, event="init", warmup_stage=warmup_stage)
        return did

    def _sdk(self, did: str, region: str = "US") -> TikTokSDK:
        return TikTokSDK.from_store(region=region, db_path=self.db_path, device_id=did, use_unidbg=False)

    def test_fresh_device_is_backdated_to_a_veteran_before_login(self) -> None:
        did = self._save_device("7712000000000000911", warmup_stage=1)
        sdk = self._sdk(did)
        with mock.patch.object(sdk, "ensure_session_trust_ready", return_value=False) as boot:
            summary = sdk.ensure_veteran_trust_ready(age_days=45)
        boot.assert_called_once()
        self.assertTrue(summary["aged"])
        persisted = self.store.get(did)
        assert persisted is not None
        self.assertEqual(persisted.profile.user_period, 1)
        self.assertEqual(persisted.warmup_stage, 3)
        self.assertGreaterEqual(persisted.profile.device_age_days, 14)

    def test_already_veteran_device_is_not_rematured(self) -> None:
        did = self._save_device("7712000000000000912", warmup_stage=1)
        sdk = self._sdk(did)
        with mock.patch.object(sdk, "ensure_session_trust_ready", return_value=False):
            sdk.ensure_veteran_trust_ready(age_days=45)
        first_install = self.store.get(did).profile.apk_first_install_time
        sdk2 = self._sdk(did)
        with mock.patch.object(sdk2, "ensure_session_trust_ready", return_value=False):
            summary = sdk2.ensure_veteran_trust_ready(age_days=45)
        self.assertFalse(summary["aged"])
        self.assertTrue(summary.get("already_veteran"))
        self.assertEqual(self.store.get(did).profile.apk_first_install_time, first_install)

    def test_age_days_zero_disables_backdating(self) -> None:
        did = self._save_device("7712000000000000913", warmup_stage=1)
        sdk = self._sdk(did)
        with mock.patch.object(sdk, "ensure_session_trust_ready", return_value=False):
            summary = sdk.ensure_veteran_trust_ready(age_days=0)
        self.assertFalse(summary["aged"])
        self.assertNotEqual(self.store.get(did).profile.user_period, 1)

    def test_backdating_age_jitter_is_deterministic_per_device(self) -> None:
        did = self._save_device("7712000000000000914", warmup_stage=1)
        sdk = self._sdk(did)
        captured: list[int] = []
        real = sdk.mature_to_veteran_device

        def spy(*, age_days: int = 60, **kw):
            captured.append(age_days)
            return real(age_days=age_days, **kw)

        with mock.patch.object(sdk, "ensure_session_trust_ready", return_value=False), mock.patch.object(
            sdk, "mature_to_veteran_device", side_effect=spy
        ):
            sdk.ensure_veteran_trust_ready(age_days=45)
        self.assertEqual(len(captured), 1)
        self.assertGreaterEqual(captured[0], 14)
        self.assertLessEqual(abs(captured[0] - 45), 10)

    def test_proxy_egress_country_mismatch_warns_but_does_not_block(self) -> None:
        did = self._save_device("7712000000000000915", region="VN", warmup_stage=3)
        sdk = self._sdk(did, region="VN")
        us_egress = ProxyNetworkProfile(
            region="US",
            carrier="Verizon",
            mcc="311",
            mnc="480",
            mcc_mnc="311480",
            language="en",
            tz_name="America/New_York",
            tz_offset=-18000,
            network_mode="wifi",
            access="wifi",
            ac2="wifi5g",
            egress_ip="45.1.2.3",
            asn_org="AS000 Example",
        )
        with mock.patch.object(sdk, "sync_proxy_hardware", return_value=us_egress) as sync:
            with self.assertLogs("tiktok_sdk.credential_login", level="WARNING") as cm:
                net_prof = sdk.align_proxy_and_warn_geo("http://user:pass@1.2.3.4:8080")
        sync.assert_called_once()
        self.assertTrue(sync.call_args.kwargs["probe_live"])
        self.assertEqual(net_prof.region, "US")
        self.assertTrue(any("differs from intended region" in m for m in cm.output))

    def test_proxy_egress_matching_region_does_not_warn(self) -> None:
        did = self._save_device("7712000000000000916", region="US", warmup_stage=3)
        sdk = self._sdk(did, region="US")
        us_egress = ProxyNetworkProfile(
            region="US", carrier="Verizon", mcc="311", mnc="480", mcc_mnc="311480",
            language="en", tz_name="America/New_York", tz_offset=-18000,
            network_mode="wifi", access="wifi", ac2="wifi5g",
            egress_ip="45.1.2.3", asn_org="AS000 Example",
        )
        logger = logging.getLogger("tiktok_sdk.credential_login")
        with mock.patch.object(sdk, "sync_proxy_hardware", return_value=us_egress):
            with mock.patch.object(logger, "warning") as warn:
                sdk.align_proxy_and_warn_geo("http://user:pass@1.2.3.4:8080")
        warn.assert_not_called()


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    unittest.main()
