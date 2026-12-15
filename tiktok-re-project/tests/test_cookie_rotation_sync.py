import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from src.device_store import DeviceStore
from src.protocols import ApiResponse
from src.sdk import TikTokSDK, generate_realistic_device
from src.transport_pipeline import TikTokPersistentCookieJar, _collapse_response_headers


class _FakeGetAllHeaders:
    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._pairs = pairs

    def keys(self) -> list[str]:
        seen: list[str] = []
        for k, _ in self._pairs:
            if k not in seen:
                seen.append(k)
        return seen

    def get_all(self, key: str) -> list[str]:
        lk = key.lower()
        return [v for k, v in self._pairs if k.lower() == lk]


class _FakeGetListHeaders:
    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._pairs = pairs

    def keys(self) -> list[str]:
        seen: list[str] = []
        for k, _ in self._pairs:
            if k not in seen:
                seen.append(k)
        return seen

    def get_list(self, key: str) -> list[str]:
        lk = key.lower()
        return [v for k, v in self._pairs if k.lower() == lk]


class _FakeMultiItemsHeaders:
    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._pairs = pairs

    def multi_items(self) -> list[tuple[str, str]]:
        return list(self._pairs)


class TestCookieRotationSync(unittest.TestCase):
    def test_harvest_rotates_cookies_and_tokens_without_stale_domain_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "devices.sqlite"
            store = DeviceStore(db_path)
            profile = generate_realistic_device(region="DE", seed="rot_test_001")
            dev_id = "7420000000000000011"
            iid = "7420000000000000012"
            from src.device_register import DeviceRegistrationResult

            reg = DeviceRegistrationResult(
                device_id=dev_id,
                install_id=iid,
                cdid=profile.cdid,
                openudid=profile.openudid,
                device_token="OLD_DTOK",
                x_tt_token="OLD_XTT",
                store_idc="useast2a",
                store_country="us",
            )
            store.save(profile, reg, status="activated")
            pinned_ecdsa = store.ensure_ecdsa_key(dev_id)
            store.update_security_keys(
                dev_id,
                x_tt_token="OLD_XTT",
                store_idc="useast2a",
                store_country="us",
                cookies={
                    "sessionid": "OLD_SID",
                    "sid_tt": "OLD_SID_TT",
                    "store-idc": "useast2a",
                    "ttwid": "WEB_ONLY_DROP",
                },
            )

            sdk = TikTokSDK.from_store(
                region="DE",
                db_path=db_path,
                device_id=dev_id,
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )
            resp = ApiResponse(
                status_code=200,
                url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/feed/",
                headers={
                    "Set-Cookie": (
                        "sessionid=NEW_SID; Domain=.tiktokv.eu; Path=/; Max-Age=3600\n"
                        "sid_tt=NEW_SID_TT; Domain=.tiktokv.com; Path=/; Expires=Tue, 19 Jan 2038 03:14:07 GMT"
                    ),
                    "x-ss-set-cookie": "cmpl_token=NEW_CMPL; Domain=.tiktokv.eu; Path=/",
                    "x-tt-token": "NEW_XTT",
                    "x-tt-store-idc": "no1a",
                    "x-tt-store-region": "de",
                },
                body=b"{}",
                json_data={"status_code": 0},
            )
            sdk._harvest_response_security_keys(resp)

            jar_map = sdk.cookie_jar.export_dict()
            client_map = sdk.client.export_cookies()
            persisted = store.get(dev_id)
            assert persisted is not None

            for cmap in (jar_map, client_map, persisted.cookies):
                self.assertEqual(cmap.get("sessionid"), "NEW_SID")
                self.assertEqual(cmap.get("sid_tt"), "NEW_SID_TT")
                self.assertEqual(cmap.get("cmpl_token"), "NEW_CMPL")

            self.assertNotIn("ttwid", persisted.cookies)
            self.assertEqual(persisted.x_tt_token, "NEW_XTT")
            self.assertEqual(persisted.store_idc, "no1a")
            self.assertEqual(persisted.store_country, "de")
            self.assertEqual(persisted.cmpl_token, "NEW_CMPL")
            self.assertEqual(persisted.session_key, "NEW_SID")
            self.assertEqual(persisted.ecdsa_private_key_hex, pinned_ecdsa)

            reloaded = TikTokSDK.from_store(
                region="DE",
                db_path=db_path,
                device_id=dev_id,
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )
            self.assertEqual(reloaded.cookie_jar.export_dict().get("sessionid"), "NEW_SID")
            self.assertEqual(reloaded.cookie_jar.export_dict().get("sid_tt"), "NEW_SID_TT")
            self.assertEqual(reloaded._x_tt_token, "NEW_XTT")
            self.assertEqual(reloaded._store_idc, "no1a")

    def test_harvest_deletes_expired_and_max_age_zero_cookies_everywhere(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "devices.sqlite"
            store = DeviceStore(db_path)
            profile = generate_realistic_device(region="US", seed="rot_exp_002")
            dev_id = "7420000000000000021"
            iid = "7420000000000000022"
            from src.device_register import DeviceRegistrationResult

            reg = DeviceRegistrationResult(
                device_id=dev_id,
                install_id=iid,
                cdid=profile.cdid,
                openudid=profile.openudid,
            )
            store.save(profile, reg, status="activated")
            store.update_security_keys(
                dev_id,
                cookies={
                    "sessionid": "LIVE_SID",
                    "odin_tt": "OLD_ODIN",
                    "d_ticket": "OLD_DTICKET",
                    "sid_guard": "KEEP_GUARD",
                },
            )

            sdk = TikTokSDK.from_store(
                region="US",
                db_path=db_path,
                device_id=dev_id,
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )
            resp = ApiResponse(
                status_code=200,
                url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/feed/",
                headers={
                    "Set-Cookie": (
                        "odin_tt=deleted; Domain=.tiktokv.com; Path=/; Max-Age=0\n"
                        "d_ticket=; Domain=.tiktokv.eu; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
                    )
                },
                body=b"{}",
                json_data={"status_code": 0},
            )
            sdk._harvest_response_security_keys(resp)

            jar_map = sdk.cookie_jar.export_dict()
            client_map = sdk.client.export_cookies()
            persisted = store.get(dev_id)
            assert persisted is not None

            for cmap in (jar_map, client_map, persisted.cookies):
                self.assertNotIn("odin_tt", cmap)
                self.assertNotIn("d_ticket", cmap)
                self.assertEqual(cmap.get("sessionid"), "LIVE_SID")
                self.assertEqual(cmap.get("sid_guard"), "KEEP_GUARD")

            reloaded = TikTokSDK.from_store(
                region="US",
                db_path=db_path,
                device_id=dev_id,
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )
            self.assertNotIn("odin_tt", reloaded.cookie_jar.export_dict())
            self.assertNotIn("d_ticket", reloaded.cookie_jar.export_dict())

    def test_collapse_response_headers_supports_get_all_get_list_and_multi_items_with_commas(self) -> None:
        pairs = [
            ("Set-Cookie", "odin_tt=dead; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),
            ("Set-Cookie", "sessionid=FRESH_99; Path=/; Expires=Tue, 19 Jan 2038 03:14:07 GMT; HttpOnly"),
            ("x-ss-set-cookie", "cmpl_token=C99; Path=/; Max-Age=7200"),
        ]
        containers: list[object] = [
            _FakeGetAllHeaders(pairs),
            _FakeGetListHeaders(pairs),
            _FakeMultiItemsHeaders(pairs),
        ]
        try:
            from curl_cffi.requests import Headers as CurlHeaders

            ch = CurlHeaders()
            for k, v in pairs:
                ch.append(k, v)
            containers.append(ch)
        except Exception:
            pass

        for raw_hdrs in containers:
            collapsed = _collapse_response_headers(raw_hdrs)
            self.assertIn("\n", collapsed["set-cookie"])
            jar = TikTokPersistentCookieJar()
            jar.set_cookie("odin_tt", "OLD_ODIN", domain=".tiktokv.com")
            updated, deleted = jar.extract_from_headers_detailed(
                "https://api16-normal-c-useast1a.tiktokv.com/passport/token/beat/",
                collapsed,
            )
            self.assertIn("odin_tt", deleted)
            self.assertEqual(updated.get("sessionid"), "FRESH_99")
            self.assertEqual(updated.get("cmpl_token"), "C99")
            exported = jar.export_dict()
            self.assertNotIn("odin_tt", exported)
            self.assertEqual(exported.get("sessionid"), "FRESH_99")
            self.assertEqual(exported.get("cmpl_token"), "C99")

    def test_attach_rotated_mobile_session_fields_strips_web_only_and_zero_leak_stderr(self) -> None:
        from src.sdk import _attach_rotated_mobile_session_fields

        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk.client.import_cookies(
            {
                "sessionid": "ROT_SID_1",
                "sid_tt": "ROT_SIDTT_1",
                "ttwid": "WEB_ONLY_1",
                "s_v_web_id": "WEB_ONLY_2",
                "tt_csrf_token": "WEB_ONLY_3",
                "store-idc": "no1a",
            }
        )
        sdk._x_tt_token = "ROT_XTT_1"
        sdk._cmpl_token = "ROT_CMPL_1"
        sdk._store_idc = "no1a"

        err_buf = io.StringIO()
        out_payload: dict[str, object] = {"success": True}
        with contextlib.redirect_stderr(err_buf):
            _attach_rotated_mobile_session_fields(out_payload, sdk)

        hdr = str(out_payload.get("mobile_cookie_header") or "")
        self.assertIn("sessionid=ROT_SID_1", hdr)
        self.assertIn("sid_tt=ROT_SIDTT_1", hdr)
        self.assertNotIn("ttwid=", hdr)
        self.assertNotIn("s_v_web_id=", hdr)
        self.assertNotIn("tt_csrf_token=", hdr)
        self.assertEqual(out_payload.get("session_id"), "ROT_SID_1")
        self.assertEqual(out_payload.get("x_tt_token"), "ROT_XTT_1")
        self.assertEqual(out_payload.get("cmpl_token"), "ROT_CMPL_1")
        self.assertEqual(out_payload.get("store_idc"), "no1a")
        self.assertEqual(err_buf.getvalue(), "")

    def test_legacy_cli_compat_attaches_rotated_session_for_creator_stats_and_interact(self) -> None:
        import argparse
        import json
        from unittest import mock

        from src.legacy_cli_compat import dispatch_legacy_cli_command

        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk.client.device_id = "7420000000000000099"
        sdk.client.import_cookies({"sessionid": "CLI_SID_88", "sid_tt": "CLI_SIDTT_88"})
        sdk._x_tt_token = "CLI_XTT_88"
        sdk._cmpl_token = "CLI_CMPL_88"
        sdk._store_idc = "no1a"

        stats_args = argparse.Namespace(
            cmd="tiktok-creator",
            creator_subaction="stats",
            account_id="acc_88",
            profile=0,
            tz_offset=0,
            include_videos=False,
            videos_size=50,
            include_privacy_inbox=False,
        )
        out_stats = io.StringIO()
        err_stats = io.StringIO()
        with (
            mock.patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
            mock.patch(
                "src.creator_cli_ops.build_full_creator_stats",
                return_value={"success": True, "analytics": {}, "monetization": {}},
            ),
            contextlib.redirect_stdout(out_stats),
            contextlib.redirect_stderr(err_stats),
        ):
            rc = dispatch_legacy_cli_command(stats_args)
        self.assertEqual(rc, 0)
        parsed_stats = json.loads(out_stats.getvalue())
        self.assertEqual(parsed_stats.get("session_id"), "CLI_SID_88")
        self.assertEqual(parsed_stats.get("x_tt_token"), "CLI_XTT_88")
        self.assertEqual(parsed_stats.get("cmpl_token"), "CLI_CMPL_88")
        self.assertEqual(parsed_stats.get("store_idc"), "no1a")
        self.assertIn("sessionid=CLI_SID_88", str(parsed_stats.get("mobile_cookie_header") or ""))
        self.assertEqual(err_stats.getvalue(), "")

        interact_args = argparse.Namespace(
            cmd="tiktok-interact",
            interact_subaction="feed",
            count=2,
            live=True,
            dry_run=False,
        )
        out_inter = io.StringIO()
        err_inter = io.StringIO()
        feed_resp = ApiResponse(
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/feed/",
            headers={},
            body=b"{}",
            json_data={"status_code": 0},
        )
        with (
            mock.patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
            mock.patch.object(sdk, "call_catalog", return_value=feed_resp),
            contextlib.redirect_stdout(out_inter),
            contextlib.redirect_stderr(err_inter),
        ):
            rc_inter = dispatch_legacy_cli_command(interact_args)
        self.assertEqual(rc_inter, 0)
        parsed_inter = json.loads(out_inter.getvalue())
        self.assertEqual(parsed_inter.get("session_id"), "CLI_SID_88")
        self.assertIn("sid_tt=CLI_SIDTT_88", str(parsed_inter.get("mobile_cookie_header") or ""))
        self.assertEqual(err_inter.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
