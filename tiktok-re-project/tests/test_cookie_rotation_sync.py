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

    def test_token_beat_cli_strips_web_only_for_store_and_emits_rotated_session_when_alive(self) -> None:
        import argparse
        import json
        from types import SimpleNamespace
        from unittest import mock

        from src.device_register import DeviceRegistrationResult
        from src.sdk import _dispatch_cli_args

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "devices.sqlite"
            store = DeviceStore(db_path)
            profile = generate_realistic_device(region="DE", seed="tb_rot_001")
            dev_id = "7420000000000000101"
            reg = DeviceRegistrationResult(
                device_id=dev_id,
                install_id="7420000000000000102",
                cdid=profile.cdid,
                openudid=profile.openudid,
                x_tt_token="OLD_TB_XTT",
                store_idc="no1a",
                store_country="de",
            )
            store.save(profile, reg, status="activated")

            sdk = TikTokSDK.from_store(
                region="DE",
                db_path=db_path,
                device_id=dev_id,
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )
            sdk.client.import_cookies(
                {
                    "sessionid": "OLD_TB_SID",
                    "ttwid": "WEB_ONLY_TB",
                    "s_v_web_id": "WEB_ONLY_SV",
                }
            )
            sdk._x_tt_token = "NEW_TB_XTT"
            sdk._cmpl_token = "NEW_TB_CMPL"
            sdk._store_idc = "no1a"

            alive_res = SimpleNamespace(
                success=True,
                raw_data={"_http_status": 200, "message": "success", "data": {"error_code": 0}},
                error_message="",
                harvested_cookies={
                    "sessionid": "NEW_TB_SID",
                    "sid_tt": "NEW_TB_SIDTT",
                    "ttwid": "WEB_ONLY_DROP",
                },
                x_tt_token="NEW_TB_XTT",
                store_idc="no1a",
                store_country="de",
                user_id="12345",
                cluster_used="https://api16-normal-no1a.tiktokv.eu",
            )
            sdk.cookie_jar.set_cookie("sessionid", "NEW_TB_SID", domain=".tiktokv.eu")
            sdk.cookie_jar.set_cookie("sid_tt", "NEW_TB_SIDTT", domain=".tiktokv.eu")

            beat_args = argparse.Namespace(
                cmd="token-beat",
                dry_run=False,
                proxy_file=None,
                seed=None,
                require_proxy=False,
                region="DE",
                db=str(db_path),
                device_id=dev_id,
            )
            out_buf = io.StringIO()
            with (
                mock.patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
                mock.patch.object(sdk.token_beat_manager, "execute_token_beat", return_value=alive_res),
                contextlib.redirect_stdout(out_buf),
            ):
                rc = _dispatch_cli_args(beat_args)
            self.assertEqual(rc, 0)
            payload = json.loads(out_buf.getvalue())
            self.assertEqual(payload.get("session_id"), "NEW_TB_SID")
            self.assertEqual(payload.get("x_tt_token"), "NEW_TB_XTT")
            self.assertEqual(payload.get("cmpl_token"), "NEW_TB_CMPL")
            self.assertEqual(payload.get("store_idc"), "no1a")
            self.assertIn("sessionid=NEW_TB_SID", str(payload.get("mobile_cookie_header") or ""))
            self.assertNotIn("ttwid=", str(payload.get("mobile_cookie_header") or ""))

            persisted = store.get(dev_id)
            assert persisted is not None
            self.assertEqual(persisted.cookies.get("sessionid"), "NEW_TB_SID")
            self.assertNotIn("ttwid", persisted.cookies)
            self.assertNotIn("s_v_web_id", persisted.cookies)

            dead_res = SimpleNamespace(
                success=False,
                raw_data={"_http_status": 200, "message": "error", "data": {"error_code": 8}},
                error_message="session expired",
                harvested_cookies={},
                x_tt_token="",
                store_idc="",
                store_country="",
                user_id="",
                cluster_used="https://api16-normal-no1a.tiktokv.eu",
            )
            out_dead = io.StringIO()
            with (
                mock.patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
                mock.patch.object(sdk.token_beat_manager, "execute_token_beat", return_value=dead_res),
                contextlib.redirect_stdout(out_dead),
            ):
                rc_dead = _dispatch_cli_args(beat_args)
            self.assertEqual(rc_dead, 1)
            dead_payload = json.loads(out_dead.getvalue())
            self.assertNotIn("mobile_cookie_header", dead_payload)
            self.assertNotIn("session_id", dead_payload)
            self.assertNotIn("x_tt_token", dead_payload)

    def test_call_cli_live_emits_rotated_mobile_session_fields(self) -> None:
        import argparse
        import json
        from unittest import mock

        from src.sdk import _dispatch_cli_args

        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk.client.device_id = "7420000000000000103"
        sdk.client.import_cookies({"sessionid": "CALL_ROT_SID", "sid_tt": "CALL_ROT_SIDTT"})
        sdk._x_tt_token = "CALL_ROT_XTT"
        sdk._cmpl_token = "CALL_ROT_CMPL"
        sdk._store_idc = "no1a"

        call_args = argparse.Namespace(
            cmd="call",
            method="GET",
            path="/aweme/v1/user/profile/self/",
            host=None,
            encrypt=False,
            dry_run=False,
            proxy_file=None,
            seed=None,
            require_proxy=False,
            region="DE",
            db="",
            device_id="7420000000000000103",
        )
        ok_resp = ApiResponse(
            status_code=200,
            url="https://api16-normal-no1a.tiktokv.eu/aweme/v1/user/profile/self/",
            headers={},
            body=b'{"status_code":0}',
            json_data={"status_code": 0},
        )
        out_buf = io.StringIO()
        with (
            mock.patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
            mock.patch.object(sdk, "call", return_value=ok_resp),
            contextlib.redirect_stdout(out_buf),
        ):
            rc = _dispatch_cli_args(call_args)
        self.assertEqual(rc, 0)
        parsed = json.loads(out_buf.getvalue())
        self.assertEqual(parsed.get("session_id"), "CALL_ROT_SID")
        self.assertEqual(parsed.get("x_tt_token"), "CALL_ROT_XTT")
        self.assertEqual(parsed.get("cmpl_token"), "CALL_ROT_CMPL")
        self.assertEqual(parsed.get("store_idc"), "no1a")
        self.assertIn("sessionid=CALL_ROT_SID", str(parsed.get("mobile_cookie_header") or ""))

    def test_legacy_tiktok_2fa_and_exec_harvest_and_attach_rotated_session(self) -> None:
        import argparse
        import json
        from unittest import mock

        from src.device_register import DeviceRegistrationResult
        from src.legacy_cli_compat import dispatch_legacy_cli_command

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "devices.sqlite"
            store = DeviceStore(db_path)
            profile = generate_realistic_device(region="US", seed="legacy_rot_001")
            dev_id = "7420000000000000105"
            reg = DeviceRegistrationResult(
                device_id=dev_id,
                install_id="7420000000000000106",
                cdid=profile.cdid,
                openudid=profile.openudid,
                x_tt_token="OLD_2FA_XTT",
                store_idc="useast1a",
                store_country="us",
            )
            store.save(profile, reg, status="activated")
            store.update_security_keys(dev_id, cookies={"sessionid": "STORE_2FA_SID"})

            sdk = TikTokSDK.from_store(
                region="US",
                db_path=db_path,
                device_id=dev_id,
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )

            args_2fa = argparse.Namespace(
                cmd="tiktok-2fa",
                action="list-ways",
                way="totp",
                verify_ticket="",
                session_id="",
                live=True,
            )
            resp_2fa = ApiResponse(
                status_code=200,
                url="https://api16-normal-c-useast1a.tiktokv.com/passport/safe/two_step_verification/get_available_ways/",
                headers={
                    "Set-Cookie": "sessionid=ROT_2FA_SID; Domain=.tiktokv.com; Path=/",
                    "x-tt-token": "ROT_2FA_XTT",
                },
                body=b'{"message":"success","data":{}}',
                json_data={"message": "success", "data": {}},
            )
            out_2fa = io.StringIO()
            with (
                mock.patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
                mock.patch.object(sdk.two_step_suite, "prepare_list_available_ways", return_value={"method": "GET", "url": resp_2fa.url, "headers": {}}),
                mock.patch.object(sdk.client, "execute", return_value=resp_2fa),
                contextlib.redirect_stdout(out_2fa),
            ):
                rc_2fa = dispatch_legacy_cli_command(args_2fa)
            self.assertEqual(rc_2fa, 0)
            p2fa = json.loads(out_2fa.getvalue())
            self.assertEqual(p2fa.get("session_id"), "ROT_2FA_SID")
            self.assertEqual(p2fa.get("x_tt_token"), "ROT_2FA_XTT")
            self.assertIn("sessionid=ROT_2FA_SID", str(p2fa.get("mobile_cookie_header") or ""))
            persisted_2fa = store.get(dev_id)
            assert persisted_2fa is not None
            self.assertEqual(persisted_2fa.cookies.get("sessionid"), "ROT_2FA_SID")

            exec_mob_args = argparse.Namespace(
                cmd="tiktok-exec",
                method="GET",
                url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/user/profile/self/",
                payload="",
                dry_run=False,
            )
            resp_mob = ApiResponse(
                status_code=200,
                url=exec_mob_args.url,
                headers={
                    "Set-Cookie": "sessionid=ROT_EXEC_SID; Domain=.tiktokv.com; Path=/",
                    "x-tt-token": "ROT_EXEC_XTT",
                },
                body=b'{"status_code":0}',
                json_data={"status_code": 0},
            )
            out_mob = io.StringIO()
            with (
                mock.patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
                mock.patch.object(sdk, "prepare_api_request", return_value={"method": "GET", "url": exec_mob_args.url, "headers": {}}),
                mock.patch.object(sdk.client, "execute", return_value=resp_mob),
                contextlib.redirect_stdout(out_mob),
            ):
                rc_mob = dispatch_legacy_cli_command(exec_mob_args)
            self.assertEqual(rc_mob, 0)
            pmob = json.loads(out_mob.getvalue())
            self.assertEqual(pmob.get("session_id"), "ROT_EXEC_SID")
            self.assertEqual(pmob.get("x_tt_token"), "ROT_EXEC_XTT")
            persisted_mob = store.get(dev_id)
            assert persisted_mob is not None
            self.assertEqual(persisted_mob.cookies.get("sessionid"), "ROT_EXEC_SID")

            exec_web_args = argparse.Namespace(
                cmd="tiktok-exec",
                method="GET",
                url="https://www.tiktok.com/passport/web/account/info/",
                payload="",
                dry_run=False,
            )
            resp_web = ApiResponse(
                status_code=200,
                url=exec_web_args.url,
                headers={
                    "Set-Cookie": "sessionid=WEB_LEAK_SID; Domain=.tiktok.com; Path=/",
                    "x-tt-token": "WEB_LEAK_XTT",
                },
                body=b'{"message":"success"}',
                json_data={"message": "success"},
            )
            out_web = io.StringIO()
            with (
                mock.patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
                mock.patch.object(sdk, "prepare_api_request", return_value={"method": "GET", "url": exec_web_args.url, "headers": {}}),
                mock.patch.object(sdk.client, "execute", return_value=resp_web),
                contextlib.redirect_stdout(out_web),
            ):
                rc_web = dispatch_legacy_cli_command(exec_web_args)
            self.assertEqual(rc_web, 0)
            pweb = json.loads(out_web.getvalue())
            self.assertNotIn("mobile_cookie_header", pweb)
            self.assertNotIn("session_id", pweb)
            persisted_web = store.get(dev_id)
            assert persisted_web is not None
            self.assertEqual(persisted_web.cookies.get("sessionid"), "ROT_EXEC_SID")

    def test_advanced_video_manager_methods_harvest_rotated_cookies(self) -> None:
        from unittest import mock

        from src.device_register import DeviceRegistrationResult
        from src.feature_suites import PublishVideoSpec, TikTokAdvancedVideoManager, VideoPrivacy

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "devices.sqlite"
            store = DeviceStore(db_path)
            profile = generate_realistic_device(region="US", seed="adv_vid_rot")
            dev_id = "7420000000000000107"
            reg = DeviceRegistrationResult(
                device_id=dev_id,
                install_id="7420000000000000108",
                cdid=profile.cdid,
                openudid=profile.openudid,
            )
            store.save(profile, reg, status="activated")
            sdk = TikTokSDK.from_store(
                region="US",
                db_path=db_path,
                device_id=dev_id,
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )
            mgr = TikTokAdvancedVideoManager(sdk)
            spec = PublishVideoSpec(video_id="v24044_test", caption="hello #fyp")
            calls: list[tuple[str, object]] = [
                ("publish_video", lambda: mgr.publish_video(spec)),
                ("publish_scheduled_video", lambda: mgr.publish_scheduled_video(spec, 1_800_000_000)),
                ("manage_playlist_items", lambda: mgr.manage_playlist_items("mix_1", ["123"])),
                ("modify_post_metadata", lambda: mgr.modify_post_metadata("123", "cap #tag")),
                ("modify_visibility", lambda: mgr.modify_visibility("123", VideoPrivacy.PUBLIC)),
                ("authorize_spark_ads", lambda: mgr.authorize_spark_ads("123")),
                ("submit_audit_appeal", lambda: mgr.submit_audit_appeal("123", "original")),
                ("pin_comment", lambda: mgr.pin_comment("123", "456")),
                ("delete_comment", lambda: mgr.delete_comment("456")),
                ("update_comment_filter_words", lambda: mgr.update_comment_filter_words(["spam"])),
            ]
            for idx, (label, fn) in enumerate(calls, start=1):
                sid = f"ADV_SID_{idx}"
                xtt = f"ADV_XTT_{idx}"
                fake_resp = ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/test/",
                    headers={
                        "Set-Cookie": f"sessionid={sid}; Domain=.tiktokv.com; Path=/",
                        "x-tt-token": xtt,
                    },
                    body=b'{"status_code":0}',
                    json_data={"status_code": 0},
                )
                with (
                    mock.patch.object(sdk, "prepare_catalog_request", return_value={"method": "POST", "url": fake_resp.url, "headers": {}}),
                    mock.patch.object(sdk.client, "execute", return_value=fake_resp),
                ):
                    fn()
                persisted = store.get(dev_id)
                assert persisted is not None
                self.assertEqual(persisted.cookies.get("sessionid"), sid, msg=f"failed cookie harvest on {label}")
                self.assertEqual(persisted.x_tt_token, xtt, msg=f"failed x_tt_token harvest on {label}")

    def test_sdk_call_and_clis_block_web_touch_pollution_and_failed_or_passport_errors(self) -> None:
        import argparse
        import json
        from types import SimpleNamespace
        from unittest import mock

        from src.device_register import DeviceRegistrationResult
        from src.legacy_cli_compat import dispatch_legacy_cli_command
        from src.sdk import _dispatch_cli_args

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "devices.sqlite"
            store = DeviceStore(db_path)
            profile = generate_realistic_device(region="US", seed="law009_guard_01")
            dev_id = "7420000000000000109"
            reg = DeviceRegistrationResult(
                device_id=dev_id,
                install_id="7420000000000000110",
                cdid=profile.cdid,
                openudid=profile.openudid,
                x_tt_token="PINNED_XTT",
                store_idc="useast1a",
                store_country="us",
            )
            store.save(profile, reg, status="activated")
            store.update_security_keys(dev_id, cookies={"sessionid": "PINNED_MOB_SID"})
            sdk = TikTokSDK.from_store(
                region="US",
                db_path=db_path,
                device_id=dev_id,
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )

            mob_resp = ApiResponse(
                status_code=200,
                url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/user/profile/self/",
                headers={
                    "Set-Cookie": (
                        "sessionid=CLEAN_MOB_SID; Domain=.tiktokv.com; Path=/\n"
                        "ttwid=WEB_POLLUTE_1; Domain=.tiktokv.com; Path=/"
                    ),
                    "x-tt-token": "CLEAN_MOB_XTT",
                },
                body=b'{"status_code":0}',
                json_data={"status_code": 0},
            )
            with (
                mock.patch.object(sdk, "prepare_api_request", return_value={"method": "GET", "url": mob_resp.url, "headers": {}}),
                mock.patch.object(sdk.client, "execute", return_value=mob_resp),
            ):
                sdk.call("GET", "/aweme/v1/user/profile/self/")
            persisted = store.get(dev_id)
            assert persisted is not None
            self.assertEqual(persisted.cookies.get("sessionid"), "CLEAN_MOB_SID")
            self.assertNotIn("ttwid", persisted.cookies)

            web_resp = ApiResponse(
                status_code=200,
                url="https://www.tiktok.com/passport/web/account/info/",
                headers={"Set-Cookie": "sessionid=WEB_OVERWRITE_BAD; Domain=.tiktok.com; Path=/"},
                body=b'{"message":"success"}',
                json_data={"message": "success"},
            )
            with (
                mock.patch.object(sdk, "prepare_api_request", return_value={"method": "GET", "url": web_resp.url, "headers": {}}),
                mock.patch.object(sdk.client, "execute", return_value=web_resp),
            ):
                sdk.call("GET", "/passport/web/account/info/", host="https://www.tiktok.com")
            persisted_web = store.get(dev_id)
            assert persisted_web is not None
            self.assertEqual(persisted_web.cookies.get("sessionid"), "CLEAN_MOB_SID")

            for host, fake_resp in [
                ("https://www.tiktok.com", web_resp),
                (
                    None,
                    ApiResponse(
                        status_code=200,
                        url="https://api16-normal-c-useast1a.tiktokv.com/passport/safe/two_step_verification/get_available_ways/",
                        headers={},
                        body=b'{"message":"error","data":{"error_code":8}}',
                        json_data={"message": "error", "data": {"error_code": 8}},
                    ),
                ),
            ]:
                call_args = argparse.Namespace(
                    cmd="call",
                    method="GET",
                    path="/passport/safe/two_step_verification/get_available_ways/",
                    host=host,
                    encrypt=False,
                    dry_run=False,
                    proxy_file=None,
                    seed=None,
                    require_proxy=False,
                    region="US",
                    db=str(db_path),
                    device_id=dev_id,
                )
                out_call = io.StringIO()
                with (
                    mock.patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
                    mock.patch.object(sdk, "call", return_value=fake_resp),
                    contextlib.redirect_stdout(out_call),
                ):
                    _dispatch_cli_args(call_args)
                parsed_call = json.loads(out_call.getvalue())
                self.assertNotIn("mobile_cookie_header", parsed_call)
                self.assertNotIn("session_id", parsed_call)

            beat_args = argparse.Namespace(
                cmd="token-beat",
                dry_run=False,
                proxy_file=None,
                seed=None,
                require_proxy=False,
                region="US",
                db=str(db_path),
                device_id=dev_id,
            )
            dead_beat = SimpleNamespace(
                success=False,
                raw_data={"_http_status": 200, "message": "error", "data": {"error_code": 8}},
                error_message="expired",
                harvested_cookies={"sessionid": "DEAD_SHOULD_NOT_SAVE"},
                x_tt_token="DEAD_XTT",
                store_idc="no1a",
                store_country="de",
                user_id="",
                cluster_used="https://api16-normal-c-useast1a.tiktokv.com",
            )
            with (
                mock.patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
                mock.patch.object(sdk.token_beat_manager, "execute_token_beat", return_value=dead_beat),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                _dispatch_cli_args(beat_args)
            persisted_dead = store.get(dev_id)
            assert persisted_dead is not None
            self.assertEqual(persisted_dead.cookies.get("sessionid"), "CLEAN_MOB_SID")
            self.assertEqual(persisted_dead.x_tt_token, "CLEAN_MOB_XTT")

            web_beat = SimpleNamespace(
                success=True,
                raw_data={"_http_status": 200, "message": "success", "data": {"error_code": 0}},
                error_message="",
                harvested_cookies={"sessionid": "WEB_BEAT_SID"},
                x_tt_token="WEB_BEAT_XTT",
                store_idc="no1a",
                store_country="de",
                user_id="123",
                cluster_used="https://www.tiktok.com",
            )
            out_web_beat = io.StringIO()
            with (
                mock.patch("src.sdk.TikTokSDK.from_store", return_value=sdk),
                mock.patch.object(sdk.token_beat_manager, "execute_token_beat", return_value=web_beat),
                contextlib.redirect_stdout(out_web_beat),
            ):
                _dispatch_cli_args(beat_args)
            self.assertNotIn("mobile_cookie_header", json.loads(out_web_beat.getvalue()))

            err_2fa_resp = ApiResponse(
                status_code=200,
                url="https://api16-normal-c-useast1a.tiktokv.com/passport/safe/two_step_verification/get_available_ways/",
                headers={},
                body=b'{"message":"error","data":{"error_code":8}}',
                json_data={"message": "error", "data": {"error_code": 8}},
            )
            args_2fa = argparse.Namespace(
                cmd="tiktok-2fa",
                action="list-ways",
                way="totp",
                verify_ticket="",
                session_id="",
                live=True,
            )
            out_2fa_err = io.StringIO()
            with (
                mock.patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
                mock.patch.object(sdk.two_step_suite, "prepare_list_available_ways", return_value={"method": "GET", "url": err_2fa_resp.url, "headers": {}}),
                mock.patch.object(sdk.client, "execute", return_value=err_2fa_resp),
                contextlib.redirect_stdout(out_2fa_err),
            ):
                rc_2fa_err = dispatch_legacy_cli_command(args_2fa)
            self.assertNotEqual(rc_2fa_err, 0)
            self.assertNotIn("mobile_cookie_header", json.loads(out_2fa_err.getvalue()))

            err_exec_resp = ApiResponse(
                status_code=500,
                url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/user/profile/self/",
                headers={},
                body=b'{"status_code":5}',
                json_data={"status_code": 5},
            )
            args_exec = argparse.Namespace(
                cmd="tiktok-exec",
                method="GET",
                url=err_exec_resp.url,
                payload="",
                dry_run=False,
            )
            out_exec_err = io.StringIO()
            with (
                mock.patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
                mock.patch.object(sdk, "prepare_api_request", return_value={"method": "GET", "url": err_exec_resp.url, "headers": {}}),
                mock.patch.object(sdk.client, "execute", return_value=err_exec_resp),
                contextlib.redirect_stdout(out_exec_err),
            ):
                rc_exec_err = dispatch_legacy_cli_command(args_exec)
            self.assertNotEqual(rc_exec_err, 0)
            self.assertNotIn("mobile_cookie_header", json.loads(out_exec_err.getvalue()))

    def test_unmocked_token_beat_dead_and_web_fallback_do_not_overwrite_device_store(self) -> None:
        from unittest import mock

        from src.device_register import DeviceRegistrationResult

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "devices.sqlite"
            store = DeviceStore(db_path)
            profile = generate_realistic_device(region="US", seed="law006_beat_red_01")
            dev_id = "7420000000000000201"
            reg = DeviceRegistrationResult(
                device_id=dev_id,
                install_id="7420000000000000202",
                cdid=profile.cdid,
                openudid=profile.openudid,
                x_tt_token="good_saved_xtt",
                store_idc="useast1a",
                store_country="us",
            )
            store.save(profile, reg, status="activated")
            store.update_security_keys(
                dev_id,
                x_tt_token="good_saved_xtt",
                cookies={"sessionid": "good_saved_sid", "sid_tt": "good_saved_sid"},
            )
            sdk = TikTokSDK.from_store(
                region="US",
                db_path=db_path,
                device_id=dev_id,
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )
            with sdk._cookie_lock:
                raw_cookies = {**sdk.client.export_cookies(), **sdk.cookie_jar.export_dict()}
            norm = sdk.normalize_browser_cookies(raw_cookies)

            passport_err_resp = ApiResponse(
                status_code=200,
                url="https://api16-normal-c-useast1a.tiktokv.com/passport/token/beat/v2/",
                headers={
                    "set-cookie": "sessionid=; Max-Age=0; Domain=.tiktokv.com; Path=/",
                    "x-tt-token": "bad_xtt",
                },
                body=b'{"message":"error","data":{"error_code":8}}',
                json_data={"message": "error", "data": {"error_code": 8}},
            )
            with (
                mock.patch.object(
                    sdk.token_beat_manager,
                    "prepare_token_beat_v2_request",
                    return_value={"method": "GET", "url": passport_err_resp.url, "headers": {}},
                ),
                mock.patch.object(sdk.client, "execute", return_value=passport_err_resp),
            ):
                res_err = sdk.token_beat_manager.execute_token_beat(norm)
            self.assertFalse(res_err.success)
            persisted_a = store.get(dev_id)
            assert persisted_a is not None
            self.assertEqual(persisted_a.cookies.get("sessionid"), "good_saved_sid")
            self.assertEqual(persisted_a.x_tt_token, "good_saved_xtt")
            self.assertEqual(sdk._x_tt_token, "good_saved_xtt")
            self.assertEqual(sdk.cookie_jar.export_dict().get("sessionid"), "good_saved_sid")

            not_login_resp = ApiResponse(
                status_code=200,
                url="https://api16-normal-c-useast1a.tiktokv.com/passport/token/beat/v2/",
                headers={
                    "set-cookie": "sessionid=dead_rot; Domain=.tiktokv.com; Path=/",
                    "x-tt-store-idc": "no1a",
                    "x-tt-store-region": "de",
                },
                body=b'{"message":"success","data":{"user_id":123,"is_login":false}}',
                json_data={"message": "success", "data": {"user_id": 123, "is_login": False}},
            )
            with (
                mock.patch.object(
                    sdk.token_beat_manager,
                    "prepare_token_beat_v2_request",
                    return_value={"method": "GET", "url": not_login_resp.url, "headers": {}},
                ),
                mock.patch.object(sdk.client, "execute", return_value=not_login_resp),
            ):
                res_not_login = sdk.token_beat_manager.execute_token_beat(norm)
            self.assertFalse(res_not_login.success)
            self.assertEqual(res_not_login.store_idc, "no1a")
            self.assertEqual(res_not_login.store_country, "de")
            persisted_b = store.get(dev_id)
            assert persisted_b is not None
            self.assertEqual(persisted_b.cookies.get("sessionid"), "good_saved_sid")
            self.assertEqual(sdk.cookie_jar.export_dict().get("sessionid"), "good_saved_sid")

            resp_404 = ApiResponse(
                status_code=404,
                url="https://api16-normal-c-useast1a.tiktokv.com/passport/token/beat/v2/",
                headers={},
                body=b"{}",
                json_data={},
            )
            web_fallback_ok = ApiResponse(
                status_code=200,
                url="https://www.tiktok.com/passport/web/account/info/",
                headers={
                    "set-cookie": (
                        "sessionid=web_sid; Domain=.tiktok.com; Path=/\n"
                        "tt_csrf_token=web_csrf; Domain=.tiktok.com; Path=/"
                    ),
                },
                body=b'{"message":"success","data":{"user_id":123,"is_login":true}}',
                json_data={"message": "success", "data": {"user_id": 123, "is_login": True}},
            )
            with (
                mock.patch.object(
                    sdk.token_beat_manager,
                    "prepare_token_beat_v2_request",
                    return_value={"method": "GET", "url": resp_404.url, "headers": {}},
                ),
                mock.patch.object(sdk.client, "execute", side_effect=[resp_404, web_fallback_ok]),
            ):
                res_web = sdk.token_beat_manager.execute_token_beat(norm)
            self.assertTrue(res_web.success)
            persisted_c = store.get(dev_id)
            assert persisted_c is not None
            self.assertEqual(persisted_c.cookies.get("sessionid"), "good_saved_sid")
            self.assertNotIn("tt_csrf_token", persisted_c.cookies)
            jar_c = sdk.cookie_jar.export_dict()
            self.assertEqual(jar_c.get("sessionid"), "good_saved_sid")
            self.assertNotIn("tt_csrf_token", jar_c)

    def test_sdk_call_and_call_resilient_do_not_harvest_or_touch_cookies_on_failed_mobile_response(self) -> None:
        from unittest import mock

        from src.device_register import DeviceRegistrationResult

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "devices.sqlite"
            store = DeviceStore(db_path)
            profile = generate_realistic_device(region="US", seed="law006_call_red_02")
            dev_id = "7420000000000000203"
            reg = DeviceRegistrationResult(
                device_id=dev_id,
                install_id="7420000000000000204",
                cdid=profile.cdid,
                openudid=profile.openudid,
                x_tt_token="good_saved_xtt",
                store_idc="useast1a",
                store_country="us",
            )
            store.save(profile, reg, status="activated")
            store.update_security_keys(
                dev_id,
                x_tt_token="good_saved_xtt",
                cookies={"sessionid": "good_saved_sid"},
            )
            sdk = TikTokSDK.from_store(
                region="US",
                db_path=db_path,
                device_id=dev_id,
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )

            bad_responses = [
                ApiResponse(
                    status_code=500,
                    url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/user/profile/self/",
                    headers={"Set-Cookie": "sessionid=bad500; Domain=.tiktokv.com; Path=/"},
                    body=b"error",
                    json_data=None,
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/user/profile/self/",
                    headers={"Set-Cookie": "sessionid=; Max-Age=0; Domain=.tiktokv.com; Path=/"},
                    body=b'{"status_code":8,"status_msg":"Please log in"}',
                    json_data={"status_code": 8, "status_msg": "Please log in"},
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/user/profile/self/",
                    headers={"Set-Cookie": "sessionid=bad1004; Domain=.tiktokv.com; Path=/"},
                    body=b'{"message":"error","data":{"error_code":1004}}',
                    json_data={"message": "error", "data": {"error_code": 1004}},
                ),
            ]
            for bad_resp in bad_responses:
                with (
                    mock.patch.object(sdk, "prepare_api_request", return_value={"method": "GET", "url": bad_resp.url, "headers": {}}),
                    mock.patch.object(sdk.client, "execute", return_value=bad_resp),
                ):
                    sdk.call("GET", "/aweme/v1/user/profile/self/")
                persisted_call = store.get(dev_id)
                assert persisted_call is not None
                self.assertEqual(persisted_call.cookies.get("sessionid"), "good_saved_sid")
                self.assertEqual(sdk.cookie_jar.export_dict().get("sessionid"), "good_saved_sid")

                with (
                    mock.patch.object(sdk, "prepare_catalog_request", return_value={"method": "GET", "url": bad_resp.url, "headers": {}}),
                    mock.patch.object(sdk.client, "execute", return_value=bad_resp),
                ):
                    sdk.call_resilient("user_profile_self")
                persisted_res = store.get(dev_id)
                assert persisted_res is not None
                self.assertEqual(persisted_res.cookies.get("sessionid"), "good_saved_sid")
                self.assertEqual(sdk.cookie_jar.export_dict().get("sessionid"), "good_saved_sid")

    def test_tiktok_exec_and_video_manager_do_not_harvest_on_failed_mobile_response(self) -> None:
        import argparse
        import json
        from unittest import mock

        from src.device_register import DeviceRegistrationResult
        from src.feature_suites import PublishVideoSpec, TikTokAdvancedVideoManager
        from src.legacy_cli_compat import dispatch_legacy_cli_command

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "devices.sqlite"
            store = DeviceStore(db_path)
            profile = generate_realistic_device(region="US", seed="law006_exec_red_03")
            dev_id = "7420000000000000205"
            reg = DeviceRegistrationResult(
                device_id=dev_id,
                install_id="7420000000000000206",
                cdid=profile.cdid,
                openudid=profile.openudid,
                x_tt_token="good_saved_xtt",
                store_idc="useast1a",
                store_country="us",
            )
            store.save(profile, reg, status="activated")
            store.update_security_keys(
                dev_id,
                x_tt_token="good_saved_xtt",
                cookies={"sessionid": "good_saved_sid"},
            )
            sdk = TikTokSDK.from_store(
                region="US",
                db_path=db_path,
                device_id=dev_id,
                auto_register=False,
                use_unidbg=False,
                fallback_python=True,
            )
            bad_cases = [
                ApiResponse(
                    status_code=500,
                    url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/user/profile/self/",
                    headers={"Set-Cookie": "sessionid=; Max-Age=0; Domain=.tiktokv.com; Path=/"},
                    body=b"error",
                    json_data=None,
                ),
                ApiResponse(
                    status_code=200,
                    url="https://api16-normal-c-useast1a.tiktokv.com/aweme/v1/user/profile/self/",
                    headers={"Set-Cookie": "sessionid=; Max-Age=0; Domain=.tiktokv.com; Path=/"},
                    body=b'{"status_code":8}',
                    json_data={"status_code": 8},
                ),
            ]
            for bad_resp in bad_cases:
                args_exec = argparse.Namespace(
                    cmd="tiktok-exec",
                    method="GET",
                    url=bad_resp.url,
                    payload="",
                    dry_run=False,
                )
                out_exec = io.StringIO()
                with (
                    mock.patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
                    mock.patch.object(sdk, "prepare_api_request", return_value={"method": "GET", "url": bad_resp.url, "headers": {}}),
                    mock.patch.object(sdk.client, "execute", return_value=bad_resp),
                    contextlib.redirect_stdout(out_exec),
                ):
                    dispatch_legacy_cli_command(args_exec)
                self.assertNotIn("mobile_cookie_header", json.loads(out_exec.getvalue()))
                persisted_e = store.get(dev_id)
                assert persisted_e is not None
                self.assertEqual(persisted_e.cookies.get("sessionid"), "good_saved_sid")
                self.assertEqual(sdk.cookie_jar.export_dict().get("sessionid"), "good_saved_sid")

                mgr = TikTokAdvancedVideoManager(sdk)
                with (
                    mock.patch.object(sdk, "prepare_catalog_request", return_value={"method": "POST", "url": bad_resp.url, "headers": {}}),
                    mock.patch.object(sdk.client, "execute", return_value=bad_resp),
                ):
                    mgr.publish_video(PublishVideoSpec(video_id="v_red_1", caption="test"))
                persisted_m = store.get(dev_id)
                assert persisted_m is not None
                self.assertEqual(persisted_m.cookies.get("sessionid"), "good_saved_sid")
                self.assertEqual(sdk.cookie_jar.export_dict().get("sessionid"), "good_saved_sid")


if __name__ == "__main__":
    unittest.main()
