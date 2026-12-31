from __future__ import annotations

import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from src import sdk as sdk_mod
from src.api_catalog import resolve_regional_host
from src.device_register import DeviceRegistrationResult, generate_realistic_device
from src.device_store import DeviceStore
from src.protocols import ApiResponse
from src.sdk import TikTokSDK


class TestTncAndPassiveWarmup(unittest.TestCase):
    def test_resolve_regional_host_supports_tnc_and_mssdk_across_regions(self) -> None:
        self.assertEqual(resolve_regional_host(region="VN", host_type="tnc"), "https://tnc0-normal-alisg.tiktokv.com")
        self.assertEqual(resolve_regional_host(region="DE", host_type="tnc"), "https://tnc16-normal-no1a.tiktokv.eu")
        self.assertEqual(resolve_regional_host(region="US", host_type="tnc"), "https://tnc16-normal-useast5.tiktokv.us")
        self.assertEqual(resolve_regional_host(region="VN", host_type="mssdk"), "https://mssdk22-normal-alisg.tiktokv.com")
        self.assertEqual(resolve_regional_host(region="FR", host_type="mssdk"), "https://mssdk16-normal-no1a.tiktokv.eu")
        self.assertEqual(resolve_regional_host(region="US", host_type="mssdk"), "https://mssdk16-normal-useast5.tiktokv.us")

    def test_extract_safe_tnc_hosts_filters_ssrf_and_accepts_tiktok_domains(self) -> None:
        payload = {
            "data": {
                "host_replace_map": {
                    "api16-normal-c-useast1a.tiktokv.com": "api16-normal-c-alisg.tiktokv.com.",
                    "api16-cross-cdn": "evil-api.tiktokcdn.com",
                    "api16-cross-web": "www.tiktok.com",
                    "api16-evil": "evil.example.com",
                    "api16-ip": "127.0.0.1",
                    "api16-creds": "http://u:p@api16-normal-c-alisg.tiktokv.com",
                    "api16-suffix": "api.tiktokv.com.evil.com",
                    "log16-normal.tiktokv.com": "log16-normal-no1a.tiktokv.eu",
                },
                "ttnet_dispatch_actions": [
                    {"param": {"service_name": "mssdk", "host": "mssdk22-normal-alisg.tiktokv.com"}},
                    {"param": {"service_name": "mssdk", "host": "169.254.169.254"}},
                ],
            }
        }
        discovered = TikTokSDK._extract_safe_tnc_hosts(payload)
        self.assertEqual(
            discovered,
            {
                "api": "https://api16-normal-c-alisg.tiktokv.com",
                "log": "https://log16-normal-no1a.tiktokv.eu",
                "mssdk": "https://mssdk22-normal-alisg.tiktokv.com",
            },
        )
        strategy_payload = {
            "data": {
                "ttnet_dispatch_actions": [
                    {
                        "param": {
                            "host_group": ["mssdk-sg.tiktokv.com", "mssdk-va.tiktokv.com"],
                            "strategy_info": {"mssdk-va.tiktokv.com": "mssdk22-normal.tiktokv.com"},
                        }
                    }
                ]
            }
        }
        self.assertEqual(
            TikTokSDK._extract_safe_tnc_hosts(strategy_payload),
            {"mssdk": "https://mssdk22-normal.tiktokv.com"},
        )

    def test_discover_tnc_updates_effective_host_and_bootstrap_tolerates_tnc_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "tnc.sqlite")
            prof = generate_realistic_device(region="VN", seed="tnc_seed_1")
            reg = DeviceRegistrationResult(
                device_id="7497000000000000101",
                install_id="7497000000000000102",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="alisg",
                store_country="vn",
            )
            store.save(prof, reg)
            sdk = TikTokSDK.from_store(region="VN", db_path=Path(tmp) / "tnc.sqlite", device_id=reg.device_id, use_unidbg=False, fallback_python=True)

            tnc_resp = ApiResponse(
                status_code=200,
                url="https://tnc0-normal-alisg.tiktokv.com/get_domains/v5/",
                headers={"x-ss-etag": "etag-abc", "x-tt-tnc-config": "epoch:1"},
                body=b"",
                json_data={"data": {"host_replace_map": {"api16-normal-c-alisg.tiktokv.com": "api22-normal-c-alisg.tiktokv.com"}}},
            )
            with patch.object(sdk, "call_catalog", return_value=tnc_resp) as mock_call:
                out = sdk.discover_tnc_domains()
            self.assertEqual(out["status_code"], 200)
            self.assertTrue(out["has_etag"])
            self.assertIn("api", out["discovered_roles"])
            self.assertEqual(sdk.effective_api_host, "https://api22-normal-c-alisg.tiktokv.com")
            self.assertIn("cronet_version", mock_call.call_args.kwargs["params"])

            err_resp = ApiResponse(
                status_code=403,
                url="https://tnc0-normal-alisg.tiktokv.com/get_domains/v5/",
                headers={"x-ss-etag": "bad-etag", "x-tt-tnc-config": "epoch:9"},
                body=b"",
                json_data={"data": {"host_replace_map": {"api16-normal-c-alisg.tiktokv.com": "api99-normal-c-alisg.tiktokv.com"}}},
            )
            with patch.object(sdk, "call_catalog", return_value=err_resp):
                out_err = sdk.discover_tnc_domains()
            self.assertEqual(out_err["status_code"], 403)
            self.assertEqual(out_err["discovered_roles"], [])
            self.assertFalse(out_err["has_tnc_config"])
            self.assertEqual(sdk._tnc_etag, "etag-abc")
            self.assertEqual(sdk.effective_api_host, "https://api22-normal-c-alisg.tiktokv.com")

            ok_resp = ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b"{}", json_data={})
            with (
                patch.object(sdk, "discover_tnc_domains", side_effect=RuntimeError("proxy 198.51.100.9:8080:uName:sSecret99 timeout")),
                patch.object(sdk, "call_catalog", return_value=ok_resp),
                patch.object(sdk, "log_settings", return_value=ok_resp),
                patch.object(sdk, "compliance_settings", return_value=ok_resp),
                patch.object(sdk, "send_device_sdk_stats", return_value=ok_resp),
                patch.object(sdk, "send_browsing_precondition", return_value=ok_resp),
                self.assertLogs("src.sdk", level="DEBUG") as cm,
            ):
                boot = sdk.bootstrap_initial_trust()
            self.assertEqual(boot["steps"]["tnc_get_domains_v5"], 0)
            self.assertEqual(boot["warmup_stage"], 2)
            self.assertFalse(any("sSecret99" in line for line in cm.output))

    def test_send_ri_report_rejects_empty_and_sends_17_poco_params(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "ri.sqlite")
            prof = generate_realistic_device(region="VN", seed="ri_seed_1")
            reg = DeviceRegistrationResult(
                device_id="7497000000000000201",
                install_id="7497000000000000202",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="alisg",
                store_country="vn",
            )
            store.save(prof, reg)
            sdk = TikTokSDK.from_store(region="VN", db_path=Path(tmp) / "ri.sqlite", device_id=reg.device_id, use_unidbg=False, fallback_python=True)

            with self.assertRaises(ValueError):
                sdk.send_ri_report(b"")
            with self.assertRaises(ValueError):
                sdk.send_ri_report("not-bytes")  # type: ignore[arg-type]

            ok_resp = ApiResponse(status_code=200, url="https://mssdk22-normal-alisg.tiktokv.com/ri/report", headers={}, body=b"\x08\x00")
            with patch.object(sdk, "call_catalog", return_value=ok_resp) as mock_call:
                resp = sdk.send_ri_report(b"\x01\x02\x03\x04", msgtk="1")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(mock_call.call_args.args[0], "mssdk_ri_report")
            params = mock_call.call_args.kwargs["params"]
            self.assertEqual(len(params), 17)
            self.assertEqual(params["msgtk"], "1")
            self.assertEqual(params["mode"], "2")
            self.assertEqual(params["region_type"], "ov")
            self.assertEqual(mock_call.call_args.kwargs["raw_body"], b"\x01\x02\x03\x04")

    def test_passive_warmup_tick_enforces_spacing_and_real_age_and_require_proxy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "pw.sqlite"
            store = DeviceStore(db_path)
            prof = generate_realistic_device(region="VN", seed="pw_seed_1")
            did = "7497000000000000301"
            reg = DeviceRegistrationResult(
                device_id=did,
                install_id="7497000000000000302",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="alisg",
                store_country="vn",
            )
            store.save(prof, reg)
            store.update_trust(did, delta=68, event="boot", warmup_stage=2, monotonic_warmup=True)
            orig_first_install = store.get(did).first_install_ms  # type: ignore[union-attr]
            sdk = TikTokSDK.from_store(region="VN", db_path=db_path, device_id=did, use_unidbg=False, fallback_python=True)
            ok_resp = ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b"{}", json_data={})

            t0 = time.time()
            with (
                patch.object(sdk, "log_settings", return_value=ok_resp),
                patch.object(sdk, "call_catalog", return_value=ok_resp),
                patch.object(sdk, "send_browsing_precondition", return_value=ok_resp),
            ):
                r_day0_a = sdk.run_passive_warmup_tick(now_ts=t0)
                r_day0_b = sdk.run_passive_warmup_tick(now_ts=t0 + 60.0)
            self.assertEqual(r_day0_a["cumulative_active_days"], 2)
            self.assertEqual(r_day0_b["cumulative_active_days"], 2)
            self.assertEqual(r_day0_b["warmup_stage"], 2)
            self.assertFalse(r_day0_b["promoted_to_stage3"])

            with store._conn() as conn:
                conn.execute("UPDATE devices SET created_at = ?, last_applog_at = ? WHERE device_id = ?", (t0 - 4 * 86_400, t0 - 20 * 3600, did))
            with (
                patch.object(sdk, "log_settings", return_value=ok_resp),
                patch.object(sdk, "call_catalog", return_value=ok_resp),
                patch.object(sdk, "send_browsing_precondition", return_value=ok_resp),
            ):
                r_day4 = sdk.run_passive_warmup_tick(now_ts=t0)
            self.assertTrue(r_day4["promoted_to_stage3"])
            self.assertEqual(r_day4["warmup_stage"], 3)
            self.assertEqual(r_day4["cumulative_active_days"], 3)
            self.assertEqual(store.get(did).first_install_ms, orig_first_install)  # type: ignore[union-attr]

            with self.assertRaises(SystemExit):
                sdk_mod.main(["--db", str(db_path), "--region", "VN", "--device-id", did, "passive-warmup-tick", "--require-proxy"])

    def test_passive_warmup_tick_leaves_store_unchanged_when_fewer_than_two_steps_succeed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "pw_fail.sqlite"
            store = DeviceStore(db_path)
            prof = generate_realistic_device(region="VN", seed="pw_fail_seed")
            did = "7497000000000000309"
            reg = DeviceRegistrationResult(
                device_id=did,
                install_id="7497000000000000310",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="alisg",
                store_country="vn",
            )
            store.save(prof, reg)
            store.update_trust(did, delta=82, event="boot", warmup_stage=2, monotonic_warmup=True)
            t0 = time.time()
            with store._conn() as conn:
                conn.execute(
                    "UPDATE devices SET created_at = ?, last_applog_at = ?, cumulative_active_days = 2, launch_times = 2 WHERE device_id = ?",
                    (t0 - 5 * 86_400, t0 - 20 * 3600, did),
                )
            before = store.get(did)
            assert before is not None
            sdk = TikTokSDK.from_store(region="VN", db_path=db_path, device_id=did, use_unidbg=False, fallback_python=True)
            fail_resp = ApiResponse(status_code=500, url="https://example.invalid", headers={}, body=b"")
            ok_resp = ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b"{}", json_data={})

            with (
                patch.object(sdk, "log_settings", return_value=fail_resp),
                patch.object(sdk, "call_catalog", return_value=fail_resp),
                patch.object(sdk, "send_browsing_precondition", return_value=fail_resp),
            ):
                r0 = sdk.run_passive_warmup_tick(now_ts=t0)
            self.assertFalse(r0["success"])
            self.assertFalse(r0["promoted_to_stage3"])
            self.assertEqual(r0["warmup_stage"], 2)

            with (
                patch.object(sdk, "log_settings", return_value=ok_resp),
                patch.object(sdk, "call_catalog", return_value=fail_resp),
                patch.object(sdk, "send_browsing_precondition", return_value=fail_resp),
            ):
                r1 = sdk.run_passive_warmup_tick(now_ts=t0)
            self.assertFalse(r1["success"])
            self.assertFalse(r1["promoted_to_stage3"])

            after = store.get(did)
            assert after is not None
            self.assertEqual(after.warmup_stage, before.warmup_stage)
            self.assertEqual(after.trust_score, before.trust_score)
            self.assertEqual(after.cumulative_active_days, before.cumulative_active_days)
            self.assertEqual(after.launch_times, before.launch_times)
            self.assertEqual(after.last_applog_at, before.last_applog_at)

    def test_prepare_api_request_routes_log_settings_to_effective_log_host_when_host_omitted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "log_host.sqlite")
            prof = generate_realistic_device(region="DE", seed="log_host_de")
            reg = DeviceRegistrationResult(
                device_id="7497000000000000301",
                install_id="7497000000000000302",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="no1a",
                store_country="de",
            )
            store.save(prof, reg)
            sdk = TikTokSDK.from_store(
                region="DE",
                db_path=Path(tmp) / "log_host.sqlite",
                device_id=reg.device_id,
                use_unidbg=False,
                fallback_python=True,
            )

            req_default = sdk.prepare_api_request("GET", "/service/2/log_settings/", ts=1797562671)
            self.assertTrue(req_default["url"].startswith(sdk.effective_log_host))
            self.assertIn("/service/2/log_settings/", req_default["url"])

            req_override = sdk.prepare_api_request(
                "GET",
                "/service/2/log_settings/",
                host="https://custom-log.tiktokv.eu",
                ts=1797562671,
            )
            self.assertTrue(req_override["url"].startswith("https://custom-log.tiktokv.eu/service/2/log_settings/"))

    def test_warmup_orchestrator_stage0_to_1_routes_log_settings_to_effective_log_host(self) -> None:
        import asyncio
        from src.risk_monitor import RiskMonitor
        from src.warmup_orchestrator import WarmupOrchestrator

        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "warmup_log.sqlite")
            prof = generate_realistic_device(region="DE", seed="warmup_log_de")
            reg = DeviceRegistrationResult(
                device_id="7497000000000000401",
                install_id="7497000000000000402",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="no1a",
                store_country="de",
            )
            store.save(prof, reg)
            sdk = TikTokSDK.from_store(
                region="DE",
                db_path=Path(tmp) / "warmup_log.sqlite",
                device_id=reg.device_id,
                use_unidbg=False,
                fallback_python=True,
            )
            seen_urls: list[str] = []

            def fake_execute(prepared: dict[str, object]) -> ApiResponse:
                u = str(prepared.get("url") or "")
                seen_urls.append(u)
                return ApiResponse(status_code=200, url=u, headers={}, body=b"{}", json_data={"status_code": 0})

            sdk.client.execute = fake_execute  # type: ignore[method-assign]
            orch = WarmupOrchestrator(sdk, store, RiskMonitor(store))

            async def _no_sleep(_sec: float) -> None:
                return None

            dev = store.get(reg.device_id)
            assert dev is not None
            with patch("src.warmup_orchestrator.asyncio.sleep", side_effect=_no_sleep):
                asyncio.run(orch._stage0_to_1(reg.device_id, dev))

            log_urls = [u for u in seen_urls if "/service/2/log_settings/" in u]
            self.assertEqual(len(log_urls), 1)
            self.assertTrue(log_urls[0].startswith(sdk.effective_log_host))

    def test_extract_safe_tnc_hosts_skips_core_and_unregional_hosts(self) -> None:
        payload = {
            "data": {
                "ttnet_dispatch_actions": [
                    {
                        "param": {
                            "strategy_info": {
                                "api22-core-c-alisg.tiktokv.com": "api16-core-c-alisg.tiktokv.com",
                                "api22-normal.tiktokv.com": "api16-normal.tiktokv.com",
                                "i.sgsnssdk.com": "api.tiktokv.com",
                                "log.byteoversea.com": "log.tiktokv.com",
                                "mssdk-va.tiktokv.com": "mssdk22-normal.tiktokv.com",
                            }
                        }
                    },
                    {
                        "param": {
                            "strategy_info": {
                                "api-sg.tiktokv.com": "api16-normal-c-alisg.tiktokv.com",
                                "log-sg.tiktokv.com": "log16-normal-c-alisg.tiktokv.com",
                            }
                        }
                    },
                ]
            }
        }
        discovered = TikTokSDK._extract_safe_tnc_hosts(payload)
        self.assertEqual(
            discovered,
            {
                "mssdk": "https://mssdk22-normal.tiktokv.com",
                "api": "https://api16-normal-c-alisg.tiktokv.com",
                "log": "https://log16-normal-c-alisg.tiktokv.com",
            },
        )

    def test_bootstrap_clears_sdi_degraded_when_later_step_populates_sec_device_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = DeviceStore(Path(tmp) / "boot_sdi.sqlite")
            prof = generate_realistic_device(region="US", seed="boot_sdi_seed")
            reg = DeviceRegistrationResult(
                device_id="7497000000000000501",
                install_id="7497000000000000502",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="useast5",
                store_country="us",
            )
            store.save(prof, reg)
            sdk = TikTokSDK.from_store(
                region="US",
                db_path=Path(tmp) / "boot_sdi.sqlite",
                device_id=reg.device_id,
                use_unidbg=False,
                fallback_python=True,
            )
            ok_resp = ApiResponse(status_code=200, url="https://api16-normal-useast5.tiktokv.us", headers={}, body=b"{}", json_data={})

            def _stats_populates_sdt() -> ApiResponse:
                sdk._sec_device_token = "ms_tok_from_stats_116"
                return ok_resp

            with (
                patch("src.remote_mobile_signer.is_cloud_mobile_signing_enabled", return_value=True),
                patch.object(sdk.ticket_guard, "export_public_key_x962_b64", return_value="BB_mock_pub_key"),
                patch.object(sdk, "discover_tnc_domains", return_value={"status_code": 200}),
                patch.object(sdk, "fetch_sec_device_token", side_effect=RuntimeError("Upstream error (502)")),
                patch.object(sdk, "call_catalog", return_value=ok_resp),
                patch.object(sdk, "log_settings", return_value=ok_resp),
                patch.object(sdk, "compliance_settings", return_value=ok_resp),
                patch.object(sdk, "send_device_sdk_stats", side_effect=_stats_populates_sdt),
                patch.object(sdk, "send_browsing_precondition", return_value=ok_resp),
            ):
                boot = sdk.bootstrap_initial_trust()
            self.assertTrue(boot["steps"]["sdi_get_token"])
            self.assertNotIn("sdi_get_token", boot.get("degraded_steps", []))


if __name__ == "__main__":
    unittest.main()
