import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from src.api_catalog import TIKTOK_API_CATALOG
from src.sdk import TikTokSDK, _build_cli_parser, main


class TestApiAnomalyGuards(unittest.TestCase):
    def test_all_28_web_and_webcast_web_endpoints_emit_zero_android_leaks_and_use_windows_chrome_146(self) -> None:
        sdk = TikTokSDK(fallback_python=True)
        sdk.client.import_cookies({"sessionid": "a" * 32, "msToken": "ms_tok_1", "passport_csrf_token": "csrf_1"})
        sdk.cookie_jar.set_cookie("ttreq", "mobile_only_ttreq_must_not_bleed")

        web_specs = [s for s in TIKTOK_API_CATALOG.values() if s.host_type in ("web", "webcast_web")]
        self.assertGreaterEqual(len(web_specs), 28)

        forbidden_hdrs = (
            "x-argus",
            "x-ladon",
            "x-gorgon",
            "x-khronos",
            "passport-sdk-version",
            "sdk-version",
            "x-metasec-event-source",
            "dur_from_cold_start",
            "x-tt-dm-status",
            "x-ss-req-ticket",
        )
        for spec in web_specs:
            req = sdk.prepare_catalog_request(spec.name)
            url = req["url"]
            lower_hdrs = {k.lower(): v for k, v in req["headers"].items()}
            self.assertNotIn("device_platform=android", url, f"Android param leaked on {spec.name}")
            self.assertNotIn("app_name=musical_ly", url, f"Android app_name leaked on {spec.name}")
            self.assertNotIn("okhttp_version=", url, f"OkHttp param leaked on {spec.name}")
            self.assertNotIn("device_score=", url, f"Android device_score leaked on {spec.name}")
            self.assertTrue(req.get("use_web_transport"), f"Missing use_web_transport on {spec.name}")
            self.assertIn("Chrome/146.0.0.0", lower_hdrs.get("user-agent", ""), f"Wrong UA on {spec.name}")
            self.assertEqual(lower_hdrs.get("sec-ch-ua-platform"), '"Windows"', f"Wrong platform on {spec.name}")
            self.assertNotIn("mobile_only_ttreq_must_not_bleed", lower_hdrs.get("cookie", ""), f"Mobile cookie_jar bled on {spec.name}")
            for bad in forbidden_hdrs:
                self.assertNotIn(bad, lower_hdrs, f"Android header {bad} leaked on {spec.name}")

    def test_web_transport_uses_chrome_146_windows_impersonation(self) -> None:
        sdk = TikTokSDK(fallback_python=True)
        wt = sdk.client.get_web_transport()
        self.assertEqual(getattr(wt, "impersonate", ""), "chrome_146")
        self.assertEqual(getattr(wt, "impersonate_os", ""), "windows")

    def test_register_and_reinstall_cli_parsers_accept_proxy_file_and_pass_proxy(self) -> None:
        parser = _build_cli_parser()
        reg_args = parser.parse_args(["register", "--fresh", "--encrypt", "--proxy-file", "p.txt"])
        self.assertEqual(reg_args.proxy_file, "p.txt")
        reinst_args = parser.parse_args(["reinstall", "--proxy-file", "p2.txt"])
        self.assertEqual(reinst_args.proxy_file, "p2.txt")

        with tempfile.TemporaryDirectory() as tmp:
            pfile = Path(tmp) / "proxy.txt"
            pfile.write_text("http://user:pass@1.2.3.4:8080", encoding="utf-8")
            fake_sdk = MagicMock()
            fake_sdk.reinstall_clear.return_value = MagicMock(
                device_id="7490000000000000001",
                install_id="7490000000000000002",
                openudid="a" * 16,
            )
            fake_sdk.profile.cdid = "cdid-1"
            with patch("src.sdk.TikTokSDK.from_store", return_value=fake_sdk) as mock_from_store:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["--db", str(Path(tmp) / "d.db"), "reinstall", "--proxy-file", str(pfile)])
                self.assertEqual(rc, 0)
                self.assertEqual(mock_from_store.call_args.kwargs.get("proxy"), "http://user:pass@1.2.3.4:8080")

    def test_cli_main_emits_structured_json_on_unhandled_exception(self) -> None:
        with patch("src.sdk._dispatch_cli_args", side_effect=RuntimeError("proxy unreachable")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["call", "GET", "/aweme/v2/feed/"])
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertFalse(data["success"])
        self.assertFalse(data["is_ambiguous"])
        self.assertIn("proxy unreachable", data["error_message"])

    def test_bootstrap_accepts_proxy_file_and_login_enables_encrypted_register(self) -> None:
        parser = _build_cli_parser()
        boot_args = parser.parse_args(["bootstrap", "--proxy-file", "p_boot.txt"])
        self.assertEqual(boot_args.proxy_file, "p_boot.txt")

        with tempfile.TemporaryDirectory() as tmp:
            pfile = Path(tmp) / "proxy.txt"
            pfile.write_text("http://u:p@1.2.3.4:8080", encoding="utf-8")
            fake_sdk = MagicMock()
            fake_sdk.bootstrap_initial_trust.return_value = {"device_id": "7490000000000000001"}
            with patch("src.sdk.TikTokSDK.from_store", return_value=fake_sdk) as mock_from_store:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["--db", str(Path(tmp) / "d.db"), "bootstrap", "--proxy-file", str(pfile)])
                self.assertEqual(rc, 0)
                self.assertEqual(mock_from_store.call_args.kwargs.get("proxy"), "http://u:p@1.2.3.4:8080")
                self.assertTrue(mock_from_store.call_args.kwargs.get("encrypt_register"))

            cred_file = Path(tmp) / "cred.txt"
            cred_file.write_text("user|pass|JBSWY3DPEHPK3PXP", encoding="utf-8")
            fake_sdk.login_account_credential.return_value = MagicMock(success=True, to_dict=lambda: {"success": True})
            with patch("src.sdk.TikTokSDK.from_store", return_value=fake_sdk) as mock_from_store:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(
                        [
                            "--db",
                            str(Path(tmp) / "d.db"),
                            "login-account",
                            "--credential-file",
                            str(cred_file),
                            "--proxy-file",
                            str(pfile),
                            "--live",
                        ]
                    )
                self.assertEqual(rc, 0)
                self.assertTrue(mock_from_store.call_args.kwargs.get("encrypt_register"))

    def test_primp_mobile_and_web_sessions_strip_browser_default_headers_and_live_wire_is_clean(self) -> None:
        import base64
        import socket
        import threading

        sdk = TikTokSDK(fallback_python=True)
        self.assertEqual(dict(sdk.client.session.headers), {})
        self.assertEqual(dict(sdk.client.get_web_transport().session.headers), {})
        self.assertEqual(dict(sdk.client.transport.clone_for_worker().session.headers), {})

        captured: list[dict[str, str]] = []
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(4)
        srv.settimeout(3.0)

        def _serve_once() -> None:
            try:
                conn, _ = srv.accept()
                conn.settimeout(2.0)
                raw = b""
                while b"\r\n\r\n" not in raw:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                lines = raw.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace").split("\r\n")
                hdrs: dict[str, str] = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                captured.append(hdrs)
                body = b'{"status_code":0}'
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body
                )
                conn.close()
            finally:
                srv.close()

        t = threading.Thread(target=_serve_once, daemon=True)
        t.start()
        wire_sdk = TikTokSDK(proxy=f"http://wireu:wirep@127.0.0.1:{port}", use_unidbg=False, fallback_python=True)
        resp = wire_sdk.call("GET", "/passport/token/beat/v2/", host="http://api16-normal-c-useast1a.tiktokv.com")
        t.join(timeout=3.0)

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(captured), 1)
        expected_auth = "Basic " + base64.b64encode(b"wireu:wirep").decode()
        self.assertEqual(captured[0].get("proxy-authorization"), expected_auth)
        for forbidden in (
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "sec-fetch-user",
            "upgrade-insecure-requests",
            "priority",
        ):
            self.assertNotIn(forbidden, captured[0], f"Browser header {forbidden} leaked onto mobile wire")

    def test_web_tls_login_uses_web_transport_and_extracts_cookies(self) -> None:
        from src.protocols import ApiResponse

        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sent: list[dict] = []

        def _fake_exec(req: dict) -> ApiResponse:
            sent.append(req)
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={"set-cookie": "sessionid=abc123def456; Path=/; Domain=.tiktok.com"},
                body=b'{"message":"success","data":{}}',
                json_data={"message": "success", "data": {}},
            )

        sdk.client.execute = _fake_exec  # type: ignore[method-assign]
        resp = sdk.credential_login._web_tls_signed_post("/passport/web/user/login/", {"mix_mode": "1"}, ts=1700000000)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(sent[0].get("use_web_transport"))
        low_hdrs = {k.lower(): v for k, v in sent[0]["headers"].items()}
        self.assertEqual(low_hdrs.get("sec-fetch-mode"), "cors")
        self.assertEqual(low_hdrs.get("sec-fetch-dest"), "empty")
        self.assertNotIn("upgrade-insecure-requests", low_hdrs)
        self.assertEqual(sdk.cookie_jar.export_dict().get("sessionid"), "abc123def456")

    def test_creator_stats_handles_none_wallet_balance_without_type_error(self) -> None:
        from src.creator_cli_ops import build_full_creator_stats
        from src.protocols import ApiResponse

        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk.client.execute = lambda req: ApiResponse(  # type: ignore[method-assign]
            status_code=200,
            url=req.get("url", ""),
            headers={},
            body=b'{"status_code":0,"data":{"status_code":0}}',
            json_data={"status_code": 0, "data": {"status_code": 0}},
        )
        rep = build_full_creator_stats(sdk, account_id="1")
        self.assertIn("monetization", rep)

    def test_web_mirror_uses_web_transport_without_ttreq_bleed_or_frozen_dataclass_crash(self) -> None:
        from src.protocols import ApiResponse

        sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
        sdk.client.import_cookies({"sessionid": "a" * 32})
        sdk.cookie_jar.set_cookie("ttreq", "mobile_ttreq_must_stay_out")
        seen: list[dict] = []

        def _fake_exec(req: dict) -> ApiResponse:
            seen.append(req)
            return ApiResponse(
                status_code=200,
                url=req["url"],
                headers={},
                body=b'{"statusCode":0,"userInfo":{"user":{"id":"123","secUid":"MS4w"}}}',
                json_data={"statusCode": 0, "userInfo": {"user": {"id": "123", "secUid": "MS4w"}}},
            )

        sdk.client.execute = _fake_exec  # type: ignore[method-assign]
        resp = sdk.call_web_mirror("user_profile", params={"unique_id": "demo_creator"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json_data["userInfo"]["user"]["id"], "123")
        self.assertTrue(seen[0].get("use_web_transport"))
        self.assertNotIn("mobile_ttreq_must_stay_out", seen[0]["headers"].get("Cookie", ""))
        self.assertNotIn("X-Bogus", seen[0]["headers"])

    def test_curl_cffi_cronet_transport_initializes_cleanly_and_routes_via_proxy(self) -> None:
        import base64
        import socket
        import threading
        from src.transport_pipeline import CurlCffiCronetTransport

        captured: list[dict[str, str]] = []
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(4)
        srv.settimeout(3.0)

        def _serve_once() -> None:
            try:
                conn, _ = srv.accept()
                conn.settimeout(2.0)
                raw = b""
                while b"\r\n\r\n" not in raw:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                lines = raw.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace").split("\r\n")
                hdrs: dict[str, str] = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                captured.append(hdrs)
                body = b'{"status_code":0}'
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body
                )
                conn.close()
            finally:
                srv.close()

        t = threading.Thread(target=_serve_once, daemon=True)
        t.start()
        transport = CurlCffiCronetTransport(proxy_url=f"http://cfuser:cfpass@127.0.0.1:{port}")
        self.assertTrue(transport.has_native_curl_cffi)
        resp = transport.send(
            "GET",
            "http://api16-normal-c-useast1a.tiktokv.com/passport/token/beat/v2/",
            headers={"user-agent": "com.zhiliaoapp.musically/2023605040 (Linux; U; Android 14; en; SM-S928B; tt-ok/3.12.13.4-tiktok)"},
        )
        t.join(timeout=3.0)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(captured), 1)
        expected_auth = "Basic " + base64.b64encode(b"cfuser:cfpass").decode()
        self.assertEqual(captured[0].get("proxy-authorization"), expected_auth)
        for forbidden in ("sec-ch-ua", "sec-fetch-mode", "sec-fetch-dest", "upgrade-insecure-requests"):
            self.assertNotIn(forbidden, captured[0], f"Browser header {forbidden} leaked on curl_cffi mobile wire")

    def test_update_user_profile_handles_real_api_response_dataclass_and_requires_session(self) -> None:
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        with tempfile.TemporaryDirectory() as td:
            sdk = TikTokSDK.from_store(region="us", db_path=str(Path(td) / "devices.sqlite"), auto_register=False)
            no_sess = sdk.update_user_profile(nickname="NoSess", dry_run=False)
            self.assertFalse(no_sess["success"])
            self.assertEqual(no_sess["status_code"], -7)

            sdk.client.import_cookies({"sessionid": "real_mob_sess_123"})
            calls: list[dict] = []

            def _fake_exec(req: dict) -> ApiResponse:
                calls.append(req)
                if "/aweme/v1/upload/image/" in req["url"]:
                    return ApiResponse(
                        status_code=200,
                        url=req["url"],
                        headers={},
                        body=b"{}",
                        json_data={"status_code": 0, "data": {"uri": "tos-av/123", "url_list": ["https://cdn.test/av.jpg"]}},
                    )
                return ApiResponse(
                    status_code=200,
                    url=req["url"],
                    headers={},
                    body=b"{}",
                    json_data={
                        "status_code": 0,
                        "status_msg": "ok",
                        "user": {
                            "nickname": "NewNick",
                            "signature": "NewBio",
                            "unique_id": "newhandle",
                            "avatar_larger": {"url_list": ["https://cdn.test/av_big.jpg"]},
                        },
                    },
                )

            av = Path(td) / "av.jpg"
            av.write_bytes(b"\xff\xd8\xff\xe0JFIF")
            with patch.object(sdk.client, "execute", side_effect=_fake_exec):
                res = sdk.update_user_profile(nickname="NewNick", signature="NewBio", avatar_path=str(av), dry_run=False)
        self.assertTrue(res["success"], res)
        self.assertEqual(res["nickname"], "NewNick")
        self.assertEqual(res["bio"], "NewBio")
        self.assertEqual(res["unique_id"], "newhandle")
        self.assertEqual(res["avatar_url"], "https://cdn.test/av_big.jpg")
        self.assertEqual(len(calls), 2)

    def test_collect_and_call_catalog_failover_from_tlb_502_to_emea_cluster(self) -> None:
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        with tempfile.TemporaryDirectory() as td:
            sdk = TikTokSDK.from_store(region="DE", db_path=str(Path(td) / "devices.sqlite"), auto_register=False)
            sdk._store_idc = "useast2b"
            sdk.client.import_cookies({"sessionid": "real_mob_sess_123", "store-country-code": "de", "store-idc": "useast2b"})
            urls: list[str] = []

            def _fake_exec(req: dict) -> ApiResponse:
                urls.append(req["url"])
                if len(urls) == 1:
                    return ApiResponse(
                        status_code=502,
                        url=req["url"],
                        headers={"tt-idc-switch": "10000@20261209214153", "server": "TLB"},
                        body=b"<html>502 Bad Gateway</html>",
                        json_data=None,
                    )
                return ApiResponse(
                    status_code=200,
                    url=req["url"],
                    headers={"content-type": "application/json"},
                    body=b'{"status_code":0,"status_msg":"saved"}',
                    json_data={"status_code": 0, "status_msg": "saved"},
                )

            with patch.object(sdk.client, "execute", side_effect=_fake_exec):
                resp = sdk.collect_video("7693527527591087393", action=1)

        self.assertEqual(resp.status_code, 200)
        self.assertEqual((resp.json_data or {}).get("status_code"), 0)
        self.assertEqual(len(urls), 2)
        self.assertIn("api16-normal-c-useast2a.tiktokv.com", urls[0])
        self.assertIn("api16-normal-no1a.tiktokv.eu", urls[1])

    def test_tiktok_lookup_search_routes_to_search_host_for_region(self) -> None:
        from src.client import TikTokClient
        from src.lookup import TikTokLookup

        client = TikTokClient(use_unidbg=False, fallback_python=True)
        lk = TikTokLookup(
            client=client,
            base_url="https://api16-normal-c-useast2a.tiktokv.com",
            region="DE",
        )
        req_gen = lk.prepare_search_general("music", ts=1796871142)
        req_vid = lk.prepare_search_videos("music", ts=1796871142)
        self.assertTrue(req_gen["url"].startswith("https://search32-normal-no1a.tiktokv.eu/aweme/v1/general/search/single/"))
        self.assertTrue(req_vid["url"].startswith("https://search32-normal-no1a.tiktokv.eu/aweme/v1/search/item/"))

    def test_all_non_web_catalog_endpoints_never_invoke_web_bogus_or_leak_xbogus(self) -> None:
        import importlib.util
        import os
        import sys
        from unittest.mock import patch

        cloud_spec = importlib.util.spec_from_file_location(
            "src._test_signer_cloud_guard",
            Path(__file__).resolve().parents[1] / "cloud_thin_overrides" / "signer_cloud.py",
        )
        assert cloud_spec is not None and cloud_spec.loader is not None
        cloud_signer = importlib.util.module_from_spec(cloud_spec)
        sys.modules["src._test_signer_cloud_guard"] = cloud_signer
        try:
            cloud_spec.loader.exec_module(cloud_signer)
            with patch("src.signer.compute_x_bogus", cloud_signer.compute_x_bogus), patch(
                "src.signer.generate_acrawler_signature", cloud_signer.generate_acrawler_signature
            ), patch(
                "src.signer.frame_sign",
                return_value={"x-ms-signinfo": "s", "x-ms-signvalue": "v", "x-ms-lid": "l"},
            ):
                sdk = TikTokSDK(use_unidbg=False, fallback_python=True)
                sdk.web_signer = cloud_signer.TikTokWebSigner()  # type: ignore[assignment]
                for spec in TIKTOK_API_CATALOG.values():
                    if spec.host_type in ("web", "webcast_web"):
                        continue
                    req = sdk.prepare_catalog_request(spec.name)
                    lower_hdrs = {k.lower(): v for k, v in req["headers"].items()}
                    self.assertNotIn("web_bogus_sign", req.get("applied_enrichers", ()), spec.name)
                    self.assertNotIn("X-Bogus=", req["url"], spec.name)
                    self.assertNotIn("_signature=", req["url"], spec.name)
                    self.assertNotIn("x-bogus", lower_hdrs, spec.name)
                    self.assertNotIn("x-secsdk-csrf-token", lower_hdrs, spec.name)

                with patch.dict(os.environ, {"TIKTOK_REMOTE_SIGN_ONLY": "1"}, clear=False):
                    from src.creator_cli_ops import (
                        build_full_creator_stats,
                        fetch_account_privacy_inbox,
                        fetch_remote_creator_videos,
                    )
                    from src.protocols import ApiResponse

                    called_urls: list[str] = []

                    def _fake_http(req: dict) -> ApiResponse:
                        url = str(req.get("url") or "")
                        called_urls.append(url)
                        return ApiResponse(
                            status_code=200,
                            url=url,
                            headers={"content-type": "application/json"},
                            body=b"{}",
                            json_data={
                                "status_code": 0,
                                "user": {"follower_count": 12, "aweme_count": 3, "total_favorited": 45, "unique_id": "ok_mob"},
                                "aweme_list": [{"aweme_id": "77001", "desc": "hi", "statistics": {"play_count": 99}, "video": {"duration": 5000}}],
                                "privacy_settings": {"is_private_account": 0},
                            },
                        )

                    with patch.object(
                        sdk.signer,
                        "sign",
                        return_value={"X-Argus": "a", "X-Ladon": "l", "X-Gorgon": "g", "X-Khronos": "1"},
                    ), patch(
                        "src.remote_mobile_signer.REMOTE_MOBILE_SIGNER.sign_http",
                        return_value={"X-Argus": "a", "X-Ladon": "l", "X-Gorgon": "g", "X-Khronos": "1"},
                    ), patch.object(sdk.client, "execute", side_effect=_fake_http):
                        stats = build_full_creator_stats(sdk, account_id="12")
                        vids = fetch_remote_creator_videos(sdk)
                        inbox = fetch_account_privacy_inbox(sdk)

                    self.assertTrue(stats["analytics"]["available"], stats)
                    self.assertEqual(stats["analytics"]["followers"], 12)
                    self.assertTrue(vids["available"], vids)
                    self.assertTrue(inbox["available"], inbox)
                    self.assertTrue(any("/tiktok/v1/analytics/insights/" in u for u in called_urls))
                    self.assertTrue(any("/tiktok/v1/creator/m10n_center/" in u for u in called_urls))
                    self.assertTrue(any("/api/moderation/penalties" in u for u in called_urls))
                    self.assertFalse(any("X-Bogus=" in u or "_signature=" in u for u in called_urls))
        finally:
            sys.modules.pop("src._test_signer_cloud_guard", None)

    def test_update_user_profile_uses_numeric_uid_apk_avatar_fields_normalizes_webp_and_flags_3002284(self) -> None:
        import io
        import tempfile
        from pathlib import Path
        from urllib.parse import parse_qs, urlparse
        from unittest.mock import patch
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK, _build_cli_parser

        parser = _build_cli_parser()
        parsed_cli = parser.parse_args(["update-profile", "--user-id", "7722624110915994646", "--nickname", "Demo"])
        self.assertEqual(parsed_cli.user_id, "7722624110915994646")

        with tempfile.TemporaryDirectory() as td:
            sdk = TikTokSDK.from_store(region="mx", db_path=str(Path(td) / "devices.sqlite"), auto_register=False)
            hashed_uid_tt = "53077a25b1b30000111122223333444455556666777788889999aaaabbbbcccc"
            sdk.client.import_cookies({"sessionid": "real_mob_sess_mx", "uid_tt": hashed_uid_tt})
            calls: list[dict] = []

            def _fake_exec(req: dict) -> ApiResponse:
                calls.append(req)
                if "/aweme/v1/upload/image/" in req["url"]:
                    return ApiResponse(
                        status_code=200,
                        url=req["url"],
                        headers={},
                        body=b"{}",
                        json_data={"status_code": 0, "data": {"uri": "tos-avt-0068/abc", "url_list": ["https://cdn.test/a.jpg"]}},
                    )
                return ApiResponse(
                    status_code=200,
                    url=req["url"],
                    headers={},
                    body=b"{}",
                    json_data={
                        "status_code": 3002284,
                        "status_msg": "No te apresures, estás editando demasiado rápido.",
                    },
                )

            fake_webp_jpg = Path(td) / "disguised_webp.jpg"
            try:
                from PIL import Image

                buf = io.BytesIO()
                Image.new("RGB", (16, 16), color=(120, 80, 200)).save(buf, format="WEBP")
                fake_webp_jpg.write_bytes(buf.getvalue())
                pil_available = True
            except ImportError:
                fake_webp_jpg.write_bytes(b"RIFF\x24\x00\x00\x00WEBPVP8 " + b"\x00" * 24)
                pil_available = False

            slept: list[float] = []
            with patch.object(sdk.client, "execute", side_effect=_fake_exec), patch(
                "src.sdk.time.sleep", side_effect=lambda s: slept.append(float(s))
            ):
                res = sdk.update_user_profile(
                    avatar_path=str(fake_webp_jpg),
                    user_id="7722624110915994646",
                    dry_run=False,
                    commit_delay_sec=1.5,
                )

        self.assertFalse(res["success"])
        self.assertEqual(res["status_code"], 3002284)
        self.assertTrue(res["rate_limited"], res)
        self.assertEqual(len(calls), 2)
        self.assertEqual(slept, [1.5])

        up_req, commit_req = calls[0], calls[1]
        up_qs = parse_qs(urlparse(up_req["url"]).query)
        self.assertEqual(up_qs.get("uid"), ["7722624110915994646"])
        up_body = up_req["body"]
        self.assertIn(b'name="source"\r\n\r\n0\r\n', up_body)
        if pil_available:
            self.assertIn(b"Content-Type: image/jpeg\r\n\r\n\xff\xd8\xff", up_body)
        else:
            self.assertIn(b"Content-Type: image/webp\r\n\r\nRIFF", up_body)
            self.assertNotIn(b"Content-Type: image/jpeg\r\n\r\nRIFF", up_body)

        commit_qs = parse_qs(commit_req["body"].decode("utf-8"))
        self.assertEqual(commit_qs.get("uid"), ["7722624110915994646"])
        self.assertNotEqual(commit_qs.get("uid"), [hashed_uid_tt])
        self.assertEqual(commit_qs.get("avatar_uri"), ["tos-avt-0068/abc"])
        self.assertEqual(commit_qs.get("avatar_source"), ["1"])
        self.assertEqual(commit_qs.get("school_type"), ["0"])
        self.assertEqual(commit_qs.get("confirmed"), ["0"])
        self.assertEqual(commit_qs.get("page_from"), ["0"])

    def test_update_user_profile_never_sends_hashed_uid_tt_when_numeric_uid_missing(self) -> None:
        import sys
        import tempfile
        from pathlib import Path
        from urllib.parse import parse_qs
        from unittest.mock import patch
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        with tempfile.TemporaryDirectory() as td:
            sdk = TikTokSDK.from_store(region="us", db_path=str(Path(td) / "devices.sqlite"), auto_register=False)
            hashed_uid_tt = "ae4348a2c1b27affe077fe28b657c6dc0ea0390ce7228d2a97c5acd6e52ffcec"
            sdk.client.import_cookies({"sessionid": "real_mob_sess_us", "uid_tt": hashed_uid_tt})
            calls: list[dict] = []

            def _fake_exec(req: dict) -> ApiResponse:
                calls.append(req)
                return ApiResponse(
                    status_code=200,
                    url=req["url"],
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "status_msg": "ok", "user": {"nickname": "Clean"}},
                )

            with patch.object(sdk.client, "execute", side_effect=_fake_exec):
                res = sdk.update_user_profile(nickname="Clean", dry_run=False, commit_delay_sec=0.0)
                self.assertTrue(res["success"])
            body_qs = parse_qs(calls[0]["body"].decode("utf-8"))
            self.assertNotIn("uid", body_qs)

            calls.clear()
            sdk.cookie_jar.set_cookie("multi_sids", "7718088497927832615%3Areal_mob_sess_us")
            with patch.object(sdk.client, "execute", side_effect=_fake_exec):
                res2 = sdk.update_user_profile(
                    nickname="FromMulti", user_id="١٢٣٤٥٦٧٨", dry_run=False, commit_delay_sec=0.0
                )
                self.assertTrue(res2["success"])
            body_qs2 = parse_qs(calls[0]["body"].decode("utf-8"))
            self.assertEqual(body_qs2.get("uid"), ["7718088497927832615"])

            webp_raw = Path(td) / "raw_webp.jpg"
            webp_raw.write_bytes(b"RIFF\x24\x00\x00\x00WEBPVP8 " + b"\x00" * 24)
            with patch.dict(sys.modules, {"PIL": None, "PIL.Image": None}):
                out_bytes, out_mime, out_ext = TikTokSDK._prepare_avatar_upload_bytes(webp_raw)
            self.assertEqual(out_mime, "image/webp")
            self.assertEqual(out_ext, ".webp")
            self.assertTrue(out_bytes.startswith(b"RIFF"))

    def test_update_user_profile_pins_eu_clover_no1a_for_emea_migrated_useastred_accounts(self) -> None:
        import tempfile
        from pathlib import Path
        from urllib.parse import urlparse
        from unittest.mock import patch
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        with tempfile.TemporaryDirectory() as td:
            sdk = TikTokSDK.from_store(region="mx", db_path=str(Path(td) / "devices.sqlite"), auto_register=False)
            sdk._store_idc = "US-EastRed"
            sdk._store_country = "de"
            sdk.client.import_cookies({
                "sessionid": "real_mob_sess_de",
                "store-idc": "US-EastRed",
                "store-country-code": "de",
                "tt-target-idc": "us-eastred",
            })
            jpg = Path(td) / "avatar.jpg"
            jpg.write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9")

            hosts: list[tuple[str, str]] = []

            def _fake_exec(req: dict) -> ApiResponse:
                parsed = urlparse(req["url"])
                hosts.append((parsed.netloc, parsed.path))
                if "/aweme/v1/upload/image/" in parsed.path:
                    return ApiResponse(
                        status_code=200,
                        url=req["url"],
                        headers={},
                        body=b"{}",
                        json_data={"status_code": 0, "data": {"uri": "tos-no1a-avt-0068c001-no/abc123", "url_list": ["https://cdn.test/a.jpg"]}},
                    )
                return ApiResponse(
                    status_code=200,
                    url=req["url"],
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "status_msg": "", "user": {"nickname": "DeUser"}},
                )

            with patch.object(sdk.client, "execute", side_effect=_fake_exec):
                res = sdk.update_user_profile(
                    avatar_path=str(jpg),
                    user_id="7722631239563904022",
                    dry_run=False,
                    commit_delay_sec=0.0,
                )

        self.assertTrue(res["success"], res)
        self.assertEqual(
            hosts,
            [
                ("api16-normal-no1a.tiktokv.eu", "/aweme/v1/upload/image/"),
                ("api16-normal-no1a.tiktokv.eu", "/aweme/v1/commit/user/"),
            ],
        )

    def test_update_user_profile_reuploads_avatar_on_fallback_cluster_after_502_or_status_5(self) -> None:
        import tempfile
        from pathlib import Path
        from urllib.parse import parse_qs, urlparse
        from unittest.mock import patch
        from src.protocols import ApiResponse
        from src.sdk import TikTokSDK

        with tempfile.TemporaryDirectory() as td:
            jpg = Path(td) / "avatar.jpg"
            jpg.write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9")

            sdk = TikTokSDK.from_store(region="us", db_path=str(Path(td) / "d1.sqlite"), auto_register=False)
            sdk._store_idc = "useast1a"
            sdk._store_country = "us"
            sdk.client.import_cookies({"sessionid": "real_mob_sess_us", "store-idc": "useast1a", "store-country-code": "us"})
            calls_502: list[tuple[str, str, str]] = []

            def _exec_502(req: dict) -> ApiResponse:
                parsed = urlparse(req["url"])
                if "/aweme/v1/upload/image/" in parsed.path:
                    uri = f"tos-{parsed.netloc.split('.')[0]}/img1"
                    calls_502.append((parsed.netloc, "upload", uri))
                    return ApiResponse(
                        status_code=200,
                        url=req["url"],
                        headers={},
                        body=b"{}",
                        json_data={"status_code": 0, "data": {"uri": uri, "url_list": ["https://cdn.test/1.jpg"]}},
                    )
                av_uri = parse_qs(req["body"].decode("utf-8")).get("avatar_uri", [""])[0]
                calls_502.append((parsed.netloc, "commit", av_uri))
                if "useast1a" in parsed.netloc:
                    return ApiResponse(status_code=502, url=req["url"], headers={}, body=b"", json_data=None)
                return ApiResponse(
                    status_code=200,
                    url=req["url"],
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "status_msg": "", "user": {}},
                )

            with patch.object(sdk.client, "execute", side_effect=_exec_502):
                res_502 = sdk.update_user_profile(
                    avatar_path=str(jpg),
                    user_id="7722631239563904022",
                    dry_run=False,
                    commit_delay_sec=0.0,
                )

            self.assertTrue(res_502["success"], res_502)
            self.assertEqual(len(calls_502), 4, calls_502)
            self.assertEqual(calls_502[2][1], "upload")
            self.assertEqual(calls_502[3][1], "commit")
            self.assertEqual(calls_502[2][0], calls_502[3][0])
            self.assertEqual(calls_502[3][2], calls_502[2][2])
            self.assertNotEqual(calls_502[0][0], calls_502[2][0])

            sdk2 = TikTokSDK.from_store(region="us", db_path=str(Path(td) / "d2.sqlite"), auto_register=False)
            sdk2._store_idc = "useast1a"
            sdk2._store_country = "us"
            sdk2.client.import_cookies({"sessionid": "real_mob_sess_us2", "store-idc": "useast1a", "store-country-code": "us"})
            calls_err5: list[tuple[str, str, str]] = []

            def _exec_err5(req: dict) -> ApiResponse:
                parsed = urlparse(req["url"])
                if "/aweme/v1/upload/image/" in parsed.path:
                    uri = f"tos-{parsed.netloc.split('.')[0]}/img2"
                    calls_err5.append((parsed.netloc, "upload", uri))
                    return ApiResponse(
                        status_code=200,
                        url=req["url"],
                        headers={},
                        body=b"{}",
                        json_data={"status_code": 0, "data": {"uri": uri, "url_list": ["https://cdn.test/2.jpg"]}},
                    )
                av_uri = parse_qs(req["body"].decode("utf-8")).get("avatar_uri", [""])[0]
                calls_err5.append((parsed.netloc, "commit", av_uri))
                if "useast1a" in parsed.netloc:
                    return ApiResponse(
                        status_code=200,
                        url=req["url"],
                        headers={},
                        body=b"{}",
                        json_data={"status_code": 5, "status_msg": "Parámetros no válidos"},
                    )
                return ApiResponse(
                    status_code=200,
                    url=req["url"],
                    headers={},
                    body=b"{}",
                    json_data={"status_code": 0, "status_msg": "", "user": {}},
                )

            with patch.object(sdk2.client, "execute", side_effect=_exec_err5):
                res_err5 = sdk2.update_user_profile(
                    avatar_path=str(jpg),
                    user_id="7722631239563904022",
                    dry_run=False,
                    commit_delay_sec=0.0,
                )

            self.assertTrue(res_err5["success"], res_err5)
            self.assertEqual(len(calls_err5), 4, calls_err5)
            self.assertEqual(calls_err5[2][0], calls_err5[3][0])
            self.assertEqual(calls_err5[3][2], calls_err5[2][2])


if __name__ == "__main__":
    unittest.main()
