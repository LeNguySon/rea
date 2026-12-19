from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import tempfile
import unittest
import urllib.parse
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from src.device_register import DeviceRegistrationResult, generate_realistic_device
from src.device_store import DeviceStore
from src.legacy_cli_compat import dispatch_legacy_cli_command, register_legacy_cli_subparsers
from src.protocols import ApiResponse
from src.remote_mobile_signer import resolve_cloud_sign_mode
from src.sdk import SignatureError, TikTokSDK


def _verify_ticket_guard_headers(
    headers: dict[str, str],
    *,
    expected_ticket: str,
    expected_path: str,
    expected_ts_sign: str,
) -> None:
    low = {k.lower(): v for k, v in headers.items()}
    assert low.get("tt-ticket-guard-version") == "3", f"missing version=3 in {low}"
    assert low.get("tt-ticket-guard-iteration-version") == "0"
    pub_b64 = low["tt-ticket-guard-public-key"]
    pub_raw = base64.b64decode(pub_b64)
    assert len(pub_raw) == 65 and pub_raw[0] == 0x04

    client_b64 = low["tt-ticket-guard-client-data"]
    pad = "=" * (-len(client_b64) % 4)
    payload = json.loads(base64.b64decode(client_b64 + pad).decode("utf-8"))
    assert payload.get("req_content") == "ticket,path,timestamp", payload
    assert payload.get("ts_sign") == expected_ts_sign, payload
    ts = int(payload.get("timestamp") or 0)
    assert ts > 0, payload
    signed_msg = f"ticket={expected_ticket}&path={expected_path}&timestamp={ts}".encode("utf-8")

    sig_raw = base64.b64decode(payload["req_sign"])
    if len(sig_raw) == 64:
        r = int.from_bytes(sig_raw[:32], "big")
        s = int.from_bytes(sig_raw[32:], "big")
        der_sig = encode_dss_signature(r, s)
    else:
        der_sig = sig_raw
    pub_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub_raw)
    pub_key.verify(der_sig, signed_msg, ec.ECDSA(hashes.SHA256()))


class TestSocialInteractionSignatures(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "devices_test.sqlite"
        self.store = DeviceStore(self.db_path)
        self.profile = generate_realistic_device(region="US", seed="social-sig-seed-01")
        self.seed_hex = "3a" * 32
        self.ts_sign = "ts.v2.pinned_server_grant_01"
        self.sec_device_token = "A4w-PinnedSecDeviceToken_01"
        self.first_install_ms = 1730000000123
        self.reg = DeviceRegistrationResult(
            device_id="7412345678901234567",
            install_id="7412345678907654321",
            cdid=self.profile.cdid,
            openudid=self.profile.openudid,
            new_user=0,
            device_token="dtok_pinned_01",
            x_tt_token="0300f1a2b3c4d5e6f708192a3b4c5d6e02000000",
            store_idc="maliva",
            store_country="us",
        )
        self.store.save(
            self.profile,
            self.reg,
            cookies={"sessionid": "mob_sess_01", "sid_tt": "mob_sid_01"},
            ecdsa_private_key_hex=self.seed_hex,
            ts_sign=self.ts_sign,
            sec_device_token=self.sec_device_token,
            sign_seq=10,
            first_install_ms=self.first_install_ms,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_sdk(self) -> TikTokSDK:
        sdk = TikTokSDK.from_store(
            region="US",
            db_path=self.db_path,
            device_id=self.reg.device_id,
            auto_register=False,
            fallback_python=True,
        )
        sdk.signer.sign = lambda url, **kw: {
            "x-argus": f"argus_seq_{kw.get('device_profile', {}).get('signSeq')}_sec_{kw.get('sec_device_token')}",
            "x-gorgon": "84044098000011223344556677889900aabbccdd",
            "x-khronos": str(kw.get("khronos", 1735000000)),
            "x-ladon": "ladon_test_payload",
        }
        return sdk

    def test_cloud_sign_mode_locks_all_comment_and_digg_paths_to_native_even_under_fast_all(self) -> None:
        with patch.dict(os.environ, {"TIKTOK_CLOUD_FAST_MODE": "fast_all"}, clear=False):
            for path in (
                "/aweme/v1/commit/item/digg/",
                "/aweme/v1/comment/publish/",
                "/aweme/v1/comment/digg/",
                "/aweme/v2/comment/list/",
                "/aweme/v1/comment/list/reply/",
            ):
                self.assertEqual(resolve_cloud_sign_mode(path, category="discovery"), "native", path)

    def test_four_interaction_requests_carry_valid_ecdsa_ticket_guard_stub_and_monotonic_sign_seq(self) -> None:
        sdk = self._make_sdk()
        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False):
            req_like_vid = sdk.prepare_like_video("7400000000000000001", ts=1735000100)
            req_cmt_vid = sdk.prepare_post_comment(
                "7400000000000000001",
                "Video hay quá 🔥 素晴らしい",
                ts=1735000105,
            )
            req_like_cmt = sdk.prepare_like_comment(
                "7411111111111111111",
                "7400000000000000001",
                ts=1735000110,
            )
            req_reply_cmt = sdk.prepare_post_comment(
                "7400000000000000001",
                "Cảm ơn bạn nhé!",
                reply_id="7411111111111111111",
                reply_to_reply_id="7422222222222222222",
                ts=1735000115,
            )

        self.assertEqual(req_like_vid["method"], "GET")
        self.assertNotIn("x-ss-stub", {k.lower() for k in req_like_vid["headers"]})
        _verify_ticket_guard_headers(
            req_like_vid["headers"],
            expected_ticket=self.reg.x_tt_token,
            expected_path="/aweme/v1/commit/item/digg/",
            expected_ts_sign=self.ts_sign,
        )

        self.assertEqual(req_cmt_vid["method"], "POST")
        cmt_low = {k.lower(): v for k, v in req_cmt_vid["headers"].items()}
        expected_stub = hashlib.md5(req_cmt_vid["body"]).hexdigest().upper()
        self.assertEqual(cmt_low.get("x-ss-stub"), expected_stub)
        _verify_ticket_guard_headers(
            req_cmt_vid["headers"],
            expected_ticket=self.reg.x_tt_token,
            expected_path="/aweme/v1/comment/publish/",
            expected_ts_sign=self.ts_sign,
        )

        self.assertEqual(req_like_cmt["method"], "GET")
        self.assertNotIn("x-ss-stub", {k.lower() for k in req_like_cmt["headers"]})
        _verify_ticket_guard_headers(
            req_like_cmt["headers"],
            expected_ticket=self.reg.x_tt_token,
            expected_path="/aweme/v1/comment/digg/",
            expected_ts_sign=self.ts_sign,
        )

        reply_body_qs = dict(urllib.parse.parse_qsl(req_reply_cmt["body"].decode("utf-8"), keep_blank_values=True))
        self.assertEqual(reply_body_qs.get("reply_id"), "7411111111111111111")
        self.assertEqual(reply_body_qs.get("reply_to_reply_id"), "7422222222222222222")
        reply_low = {k.lower(): v for k, v in req_reply_cmt["headers"].items()}
        self.assertEqual(reply_low.get("x-ss-stub"), hashlib.md5(req_reply_cmt["body"]).hexdigest().upper())
        _verify_ticket_guard_headers(
            req_reply_cmt["headers"],
            expected_ticket=self.reg.x_tt_token,
            expected_path="/aweme/v1/comment/publish/",
            expected_ts_sign=self.ts_sign,
        )

        seqs = [
            r["unidbg_device_profile"]["signSeq"]
            for r in (req_like_vid, req_cmt_vid, req_like_cmt, req_reply_cmt)
        ]
        self.assertEqual(seqs, [11, 12, 13, 14])
        for r in (req_like_vid, req_cmt_vid, req_like_cmt, req_reply_cmt):
            self.assertEqual(r["unidbg_device_profile"]["secDeviceToken"], self.sec_device_token)
            self.assertEqual(r["unidbg_device_profile"]["firstInstallTimeMs"], self.first_install_ms)

    def test_post_comment_routes_through_call_catalog_without_duplicate_retry_on_empty_200(self) -> None:
        sdk = self._make_sdk()
        executed_urls: list[str] = []

        def _fake_exec(req: dict[str, object]) -> ApiResponse:
            executed_urls.append(str(req["url"]))
            return ApiResponse(
                status_code=200,
                headers={"content-length": "0", "x-tt-logid": "20261217230000ABCD"},
                body=b"",
                json_data=None,
                url=str(req["url"]),
            )

        sdk.client.execute = _fake_exec
        orig_call_catalog = sdk.call_catalog
        catalog_names: list[str] = []

        def _spy_catalog(name_or_path: str, **kw: object) -> ApiResponse:
            catalog_names.append(name_or_path)
            return orig_call_catalog(name_or_path, **kw)

        sdk.call_catalog = _spy_catalog  # type: ignore[method-assign]
        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False):
            resp = sdk.post_comment("7400000000000000001", "Không bắn lặp comment")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("post_comment", catalog_names)
        publish_calls = [u for u in executed_urls if "/aweme/v1/comment/publish/" in u]
        self.assertEqual(len(publish_calls), 1, f"post_comment must never auto-retry on empty-200: {executed_urls}")

    def test_missing_x_tt_token_preflights_token_beat_v2_and_fails_closed_if_still_absent(self) -> None:
        sdk = self._make_sdk()
        sdk._x_tt_token = ""
        sdk._ts_sign = ""
        called_paths: list[str] = []

        def _exec_refresh_ok(req: dict[str, object]) -> ApiResponse:
            url = str(req["url"])
            parsed_path = urllib.parse.urlparse(url).path
            called_paths.append(parsed_path)
            if "/passport/token/beat/v2/" in parsed_path:
                srv_json = json.dumps({
                    "tickets": [
                        {
                            "ticket": "0300fresh_token_after_beat",
                            "ts_sign": "ts.v2.fresh_after_beat",
                        }
                    ]
                }).encode("utf-8")
                return ApiResponse(
                    status_code=200,
                    headers={
                        "x-tt-token": "0300fresh_token_after_beat",
                        "tt-ticket-guard-server-data": base64.b64encode(srv_json).decode("ascii"),
                    },
                    body=b'{"message":"success","data":{}}',
                    json_data={"message": "success", "data": {}},
                    url=url,
                )
            _verify_ticket_guard_headers(
                req["headers"],
                expected_ticket="0300fresh_token_after_beat",
                expected_path="/aweme/v1/comment/digg/",
                expected_ts_sign="ts.v2.fresh_after_beat",
            )
            return ApiResponse(
                status_code=200,
                headers={"tt-ticket-guard-result": "0"},
                body=b'{"status_code":0,"is_digg_successful":true}',
                json_data={"status_code": 0, "is_digg_successful": True},
                url=url,
            )

        sdk.client.execute = _exec_refresh_ok
        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False):
            resp = sdk.like_comment("7411111111111111111", "7400000000000000001")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(called_paths, ["/passport/token/beat/v2/", "/aweme/v1/comment/digg/"])

        sdk_dead = self._make_sdk()
        sdk_dead._x_tt_token = ""
        sdk_dead._ts_sign = ""
        sdk_dead.client.execute = lambda req: ApiResponse(
            status_code=200,
            headers={},
            body=b'{"message":"error","data":{"error_code":1004}}',
            json_data={"message": "error", "data": {"error_code": 1004}},
            url=str(req["url"]),
        )
        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False):
            with self.assertRaises(SignatureError):
                sdk_dead.like_video("7400000000000000001")

    def test_prepare_interaction_with_telemetry_supports_like_comment_and_reply_comment(self) -> None:
        sdk = self._make_sdk()
        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False):
            bundle_lc = sdk.prepare_interaction_with_telemetry(
                "like_comment",
                "7400000000000000001",
                comment_id="7411111111111111111",
                ts=1735000200,
            )
            bundle_rc = sdk.prepare_interaction_with_telemetry(
                "reply_comment",
                "7400000000000000001",
                comment_text="Đồng ý 100%!",
                reply_id="7411111111111111111",
                reply_to_reply_id="7422222222222222222",
                ts=1735000210,
            )

        self.assertIn("/aweme/v1/comment/digg/", bundle_lc["interaction_request"]["url"])
        self.assertIn("cid=7411111111111111111", bundle_lc["interaction_request"]["url"])
        ev_names_lc = [e["event"] for e in bundle_lc["kinematic_bundle"]["events_v3"]]
        self.assertIn("click_comment_like", ev_names_lc)

        self.assertIn("/aweme/v1/comment/publish/", bundle_rc["interaction_request"]["url"])
        rc_qs = dict(
            urllib.parse.parse_qsl(
                bundle_rc["interaction_request"]["body"].decode("utf-8"),
                keep_blank_values=True,
            )
        )
        self.assertEqual(rc_qs.get("reply_id"), "7411111111111111111")
        self.assertEqual(rc_qs.get("reply_to_reply_id"), "7422222222222222222")
        ev_names_rc = [e["event"] for e in bundle_rc["kinematic_bundle"]["events_v3"]]
        self.assertIn("click_comment_reply", ev_names_rc)

    def test_cli_tiktok_interact_executes_causal_preconditions_text_file_and_subcomment_reply(self) -> None:
        sdk = self._make_sdk()
        called_paths: list[tuple[str, dict[str, str]]] = []

        def _fake_exec(req: dict[str, object]) -> ApiResponse:
            url = str(req["url"])
            path = urllib.parse.urlparse(url).path
            body_bytes = req.get("body") if isinstance(req.get("body"), (bytes, bytearray)) else b""
            form_map: dict[str, str] = {}
            if path == "/aweme/v1/comment/publish/" and body_bytes:
                form_map = dict(urllib.parse.parse_qsl(bytes(body_bytes).decode("utf-8"), keep_blank_values=True))
            called_paths.append((path, form_map))
            if path == "/aweme/v2/comment/list/":
                return ApiResponse(
                    status_code=200,
                    headers={},
                    body=b"{}",
                    json_data={
                        "status_code": 0,
                        "comments": [
                            {
                                "cid": "7411111111111111111",
                                "text": "Root comment",
                                "reply_id": "0",
                                "reply_comment": [
                                    {
                                        "cid": "7422222222222222222",
                                        "text": "Nested reply",
                                        "reply_id": "7411111111111111111",
                                    }
                                ],
                            }
                        ],
                    },
                    url=url,
                )
            if path == "/aweme/v1/comment/publish/":
                return ApiResponse(
                    status_code=200,
                    headers={"tt-ticket-guard-result": "0"},
                    body=b"{}",
                    json_data={"status_code": 0, "comment": {"cid": "7499999999999999999"}},
                    url=url,
                )
            return ApiResponse(
                status_code=200,
                headers={"tt-ticket-guard-result": "0"},
                body=b"{}",
                json_data={"status_code": 0},
                url=url,
            )

        sdk.client.execute = _fake_exec
        text_file = Path(self._tmp.name) / "comment_utf8.txt"
        multilang_text = "Hay lắm ạ! 🎉 日本語テスト 한국어 العربية"
        text_file.write_text(multilang_text, encoding="utf-8")

        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd", required=True)
        register_legacy_cli_subparsers(sub)
        args = parser.parse_args([
            "tiktok-interact",
            "comment",
            "--aweme-id",
            "7400000000000000001",
            "--text-file",
            str(text_file),
            "--reply-id",
            "7422222222222222222",
            "--json",
        ])
        buf = io.StringIO()
        with (
            patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
            patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False),
            redirect_stdout(buf),
        ):
            rc = dispatch_legacy_cli_command(args)

        self.assertEqual(rc, 0, buf.getvalue())
        out = json.loads(buf.getvalue())
        self.assertTrue(out["success"])
        self.assertEqual(out["cid"], "7499999999999999999")
        just_paths = [p for p, _ in called_paths]
        self.assertIn("/aweme/v2/comment/list/", just_paths)
        self.assertIn("/service/2/app_log/", just_paths)
        self.assertEqual(just_paths[-1], "/aweme/v1/comment/publish/")
        publish_form = called_paths[-1][1]
        self.assertEqual(publish_form.get("text"), multilang_text)
        self.assertEqual(publish_form.get("reply_id"), "7411111111111111111")
        self.assertEqual(publish_form.get("reply_to_reply_id"), "7422222222222222222")

    def test_cli_like_comment_executes_comment_list_precondition_and_fails_closed_on_zti_1103(self) -> None:
        sdk = self._make_sdk()
        called_paths: list[str] = []

        def _fake_exec(req: dict[str, object]) -> ApiResponse:
            url = str(req["url"])
            path = urllib.parse.urlparse(url).path
            called_paths.append(path)
            if path == "/aweme/v1/comment/digg/":
                return ApiResponse(
                    status_code=200,
                    headers={"tt-ticket-guard-result": "1103", "x-tt-token": "0300rotated_on_zti"},
                    body=b'{"status_code":0}',
                    json_data={"status_code": 0},
                    url=url,
                )
            return ApiResponse(
                status_code=200,
                headers={"tt-ticket-guard-result": "0"},
                body=b'{"status_code":0,"comments":[]}',
                json_data={"status_code": 0, "comments": []},
                url=url,
            )

        sdk.client.execute = _fake_exec
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd", required=True)
        register_legacy_cli_subparsers(sub)
        args = parser.parse_args([
            "tiktok-interact",
            "like",
            "--aweme-id",
            "7400000000000000001",
            "--cid",
            "7411111111111111111",
            "--json",
        ])
        buf = io.StringIO()
        with (
            patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
            patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False),
            redirect_stdout(buf),
        ):
            rc = dispatch_legacy_cli_command(args)

        self.assertEqual(rc, 1, buf.getvalue())
        out = json.loads(buf.getvalue())
        self.assertFalse(out["success"])
        self.assertTrue(out.get("session_zti"))
        self.assertEqual(out.get("x_tt_token"), "0300rotated_on_zti")
        self.assertIn("/aweme/v2/comment/list/", called_paths)
        self.assertIn("/service/2/app_log/", called_paths)
        self.assertEqual(called_paths[-1], "/aweme/v1/comment/digg/")

    def test_poco_f5_and_apk_v36_1to1_wire_parity_for_all_four_flows(self) -> None:
        sdk = self._make_sdk()
        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False):
            top_cmt = sdk.prepare_post_comment("7400000000000000001", "Top level comment", ts=1735000300)
            lvl1_reply = sdk.prepare_post_comment(
                "7400000000000000001",
                "Reply to root comment",
                reply_id="7411111111111111111",
                ts=1735000305,
            )
            lvl2_reply = sdk.prepare_post_comment(
                "7400000000000000001",
                "Reply to nested sub-comment",
                reply_id="7411111111111111111",
                reply_to_reply_id="7422222222222222222",
                ts=1735000310,
            )
            cl_req = sdk.prepare_catalog_request(
                "comment_list",
                params={"aweme_id": "7400000000000000001", "cursor": "0", "count": "20", "enter_from": "homepage_hot"},
                ts=1735000315,
            )
            rep_list_req = sdk.prepare_catalog_request(
                "comment_replies",
                params={"comment_id": "7411111111111111111", "item_id": "7400000000000000001", "cursor": "0", "count": "20"},
                ts=1735000320,
            )

        top_form = dict(urllib.parse.parse_qsl(top_cmt["body"].decode("utf-8"), keep_blank_values=True))
        self.assertNotIn("reply_id", top_form)
        self.assertNotIn("reply_to_reply_id", top_form)
        self.assertNotIn("ad_info", top_form)
        self.assertEqual(top_form.get("is_pad"), "0")
        self.assertEqual(top_form.get("is_landscape"), "0")

        lvl1_form = dict(urllib.parse.parse_qsl(lvl1_reply["body"].decode("utf-8"), keep_blank_values=True))
        self.assertEqual(lvl1_form.get("reply_id"), "7411111111111111111")
        self.assertNotIn("reply_to_reply_id", lvl1_form)
        self.assertNotIn("ad_info", lvl1_form)

        lvl2_form = dict(urllib.parse.parse_qsl(lvl2_reply["body"].decode("utf-8"), keep_blank_values=True))
        self.assertEqual(lvl2_form.get("reply_id"), "7411111111111111111")
        self.assertEqual(lvl2_form.get("reply_to_reply_id"), "7422222222222222222")
        self.assertNotIn("ad_info", lvl2_form)

        cl_qs = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(cl_req["url"]).query, keep_blank_values=True))
        cl_low = {k.lower(): v for k, v in cl_req["headers"].items()}
        self.assertEqual(cl_low.get("check_preload"), "true")
        self.assertEqual(cl_qs.get("ad_pricing_type"), "0")
        self.assertNotIn("ad_price_type", cl_qs)
        self.assertEqual(cl_qs.get("is_landscape"), "0")

        rep_qs = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(rep_list_req["url"]).query, keep_blank_values=True))
        self.assertEqual(rep_qs.get("comment_id"), "7411111111111111111")
        self.assertEqual(rep_qs.get("item_id"), "7400000000000000001")
        self.assertEqual(rep_qs.get("need_translation"), "false")
        self.assertEqual(rep_qs.get("author_relation_type"), "-1")
        self.assertEqual(rep_qs.get("is_non_personalized"), "false")
        self.assertEqual(rep_qs.get("is_landscape"), "0")

        called_precond_paths: list[str] = []

        def _exec_expand_replies(req: dict[str, object]) -> ApiResponse:
            url = str(req["url"])
            path = urllib.parse.urlparse(url).path
            called_precond_paths.append(path)
            if path == "/aweme/v2/comment/list/":
                return ApiResponse(
                    status_code=200,
                    headers={},
                    body=b"{}",
                    json_data={
                        "status_code": 0,
                        "comments": [
                            {
                                "cid": "7411111111111111111",
                                "text": "Root thread with non-inlined replies",
                                "reply_id": "0",
                                "reply_comment_total": 4,
                                "reply_comment": [],
                            }
                        ],
                    },
                    url=url,
                )
            if path == "/aweme/v1/comment/list/reply/":
                return ApiResponse(
                    status_code=200,
                    headers={},
                    body=b"{}",
                    json_data={
                        "status_code": 0,
                        "comments": [
                            {
                                "cid": "7422222222222222222",
                                "text": "Expanded sub-reply",
                                "reply_id": "7411111111111111111",
                            }
                        ],
                    },
                    url=url,
                )
            return ApiResponse(status_code=200, headers={}, body=b"{}", json_data={"status_code": 0}, url=url)

        sdk.client.execute = _exec_expand_replies
        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False):
            root_id, sub_id = sdk.run_interaction_precondition(
                "reply_comment",
                "7400000000000000001",
                reply_id="7422222222222222222",
            )
        self.assertEqual((root_id, sub_id), ("7411111111111111111", "7422222222222222222"))
        self.assertIn("/aweme/v2/comment/list/", called_precond_paths)
        self.assertIn("/aweme/v1/comment/list/reply/", called_precond_paths)
        self.assertIn("/service/2/app_log/", called_precond_paths)

    def test_cli_like_video_empty_200_fails_closed_with_humanized_vietnamese_message(self) -> None:
        sdk = self._make_sdk()
        sdk.client.execute = lambda req: ApiResponse(
            status_code=200,
            headers={"content-length": "0", "tt-ticket-guard-result": "0"},
            body=b"",
            json_data=None,
            url=str(req["url"]),
        )
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd", required=True)
        register_legacy_cli_subparsers(sub)
        args = parser.parse_args([
            "tiktok-interact",
            "like",
            "--aweme-id",
            "7400000000000000001",
            "--json",
        ])
        buf = io.StringIO()
        with (
            patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
            patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False),
            redirect_stdout(buf),
        ):
            rc = dispatch_legacy_cli_command(args)

        self.assertEqual(rc, 1)
        out = json.loads(buf.getvalue())
        self.assertFalse(out["success"])
        self.assertTrue(out.get("empty_response"))
        self.assertTrue(out.get("requires_browser_session_fallback"))
        self.assertNotEqual(out.get("error_message"), "status_code=200")
        self.assertIn("phản hồi rỗng", out.get("error_message", ""))
        err_msg = out.get("error_message", "")
        self.assertIn("Tự động (Ưu tiên API Điện Thoại)", err_msg)
        self.assertIn("Qua Trình Duyệt Hồ Sơ", err_msg)
        err_low = err_msg.lower()
        for forbidden in ("orbita", "dom", "cdp", "orcas", "1459", "ticket_guard", "zti", "unidbg"):
            self.assertNotIn(forbidden, err_low)

    def test_cli_non_video_like_empty_200_keeps_generic_message_without_browser_fallback(self) -> None:
        sdk = self._make_sdk()
        sdk.client.execute = lambda req: ApiResponse(
            status_code=200,
            headers={"content-length": "0", "tt-ticket-guard-result": "0", "tt_orcas_res": "1"},
            body=b"",
            json_data=None,
            url=str(req["url"]),
        )
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd", required=True)
        register_legacy_cli_subparsers(sub)
        for cli_args in (
            ["tiktok-interact", "like", "--aweme-id", "7400000000000000001", "--cid", "7400000000000000002", "--no-precondition", "--json"],
            ["tiktok-interact", "follow", "--user-id", "7400000000000000003", "--sec-user-id", "MS4wLjABAAAA_test", "--json"],
        ):
            args = parser.parse_args(cli_args)
            buf = io.StringIO()
            with (
                patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
                patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False),
                redirect_stdout(buf),
            ):
                rc = dispatch_legacy_cli_command(args)

            self.assertEqual(rc, 1)
            out = json.loads(buf.getvalue())
            self.assertFalse(out["success"])
            self.assertTrue(out.get("empty_response"))
            self.assertFalse(out.get("requires_browser_session_fallback", False))
            self.assertIn("kiểm tra lại vùng proxy", out.get("error_message", ""))

    def test_harvest_security_keys_extracts_ts_sign_ree_and_server_data_v1(self) -> None:
        sdk = self._make_sdk()
        srv_v2_ree = base64.b64encode(
            json.dumps(
                {
                    "tickets": [
                        {
                            "ticket": "0300rotated_ree_tok_01",
                            "ts_sign": None,
                            "ts_sign_ree": "ts.3.ree_only_grant_01",
                        }
                    ]
                }
            ).encode("utf-8")
        ).decode("ascii")
        resp_ree = ApiResponse(
            status_code=200,
            headers={
                "x-tt-token": "0300rotated_ree_tok_01",
                "tt-ticket-guard-server-data": srv_v2_ree,
            },
            body=b'{"message":"success","data":{}}',
            json_data={"message": "success", "data": {}},
            url="https://api16-normal-c-useast2a.tiktokv.com/passport/token/beat/v2/",
        )
        harvested = sdk._harvest_response_security_keys(resp_ree)
        self.assertEqual(sdk._ts_sign, "ts.3.ree_only_grant_01")
        self.assertEqual(harvested.get("ts_sign"), "ts.3.ree_only_grant_01")
        persisted = self.store.get(self.reg.device_id)
        assert persisted is not None
        self.assertEqual(persisted.ts_sign, "ts.3.ree_only_grant_01")

        srv_v1 = base64.b64encode(
            json.dumps({"ticket": "0300rotated_v1_tok_02", "ts_sign": "ts.1.v1_grant_02"}).encode("utf-8")
        ).decode("ascii")
        resp_v1 = ApiResponse(
            status_code=200,
            headers={
                "x-tt-token": "0300rotated_v1_tok_02",
                "tt-ticket-guard-server-data": srv_v1,
            },
            body=b'{"message":"success","data":{}}',
            json_data={"message": "success", "data": {}},
            url="https://api16-normal-c-useast2a.tiktokv.com/passport/account/info/v2/",
        )
        sdk._harvest_response_security_keys(resp_v1)
        self.assertEqual(sdk._ts_sign, "ts.1.v1_grant_02")

    def test_passport_elevation_requests_carry_wap_login_and_passport_sdk_sign_headers(self) -> None:
        sdk = self._make_sdk()
        norm = sdk.normalize_browser_cookies("sessionid=11223344556677889900aabbccddeeff; store-idc=useast2b")
        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False):
            beat_req = sdk.token_beat_manager.prepare_token_beat_v2_request(norm, ts=1735000200)
            info_req = sdk.token_beat_manager.prepare_account_info_v2_request(norm, ts=1735000201)

        beat_hdrs = {k.lower(): v for k, v in beat_req["headers"].items()}
        info_hdrs = {k.lower(): v for k, v in info_req["headers"].items()}
        for hdrs in (beat_hdrs, info_hdrs):
            self.assertEqual(hdrs.get("passport-sdk-sign"), "x-tt-token")
            self.assertEqual(hdrs.get("passport-sdk-settings"), "x-tt-token")
            self.assertIn("tt_ticket_guard_has_set_public_key=1", hdrs.get("cookie", ""))

        beat_qs = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(beat_req["url"]).query))
        info_qs = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(info_req["url"]).query))
        self.assertEqual(beat_qs.get("scene"), "wap_login")
        self.assertEqual(beat_qs.get("multi_login"), "1")
        self.assertEqual(beat_qs.get("use_store_region_cookie"), "1")
        self.assertEqual(info_qs.get("scene"), "wap_login")
        self.assertEqual(info_qs.get("get_info_type"), "1")
        self.assertEqual(info_qs.get("multi_login"), "1")
        self.assertEqual(info_qs.get("use_store_region_cookie"), "1")

    def test_us_eastred_routes_to_useast2a_and_tnc_probe_tt_idc_switch_preserves_device_only_retry(self) -> None:
        from src.api_catalog import HOST_AMER_USEAST2A, HOST_EU_CLOVER_NO1A, resolve_regional_host

        self.assertEqual(
            resolve_regional_host(region="DE", store_idc="us-eastred", host_type="api"),
            HOST_AMER_USEAST2A,
        )
        self.assertEqual(
            resolve_regional_host(region="DE", store_idc="useastred", host_type="api"),
            HOST_AMER_USEAST2A,
        )

        sdk = self._make_sdk()
        sdk._store_country = "de"
        sdk._store_idc = "no1a"
        self.assertEqual(
            sdk._resolve_fallback_cluster_host(HOST_EU_CLOVER_NO1A, "api"),
            HOST_AMER_USEAST2A,
        )
        self.assertEqual(
            sdk._resolve_fallback_cluster_host(HOST_AMER_USEAST2A, "api"),
            HOST_EU_CLOVER_NO1A,
        )

        seen_requests: list[dict[str, object]] = []

        def _fake_video_detail_exec(req: dict[str, object]) -> ApiResponse:
            seen_requests.append(req)
            low_h = {str(k).lower(): str(v) for k, v in dict(req.get("headers") or {}).items()}
            if "x-tt-token" in low_h or "sessionid=" in low_h.get("cookie", ""):
                return ApiResponse(
                    status_code=200,
                    headers={"content-length": "0", "tt-idc-switch": "10000@20261217121901", "x-tt-logid": "LOG1"},
                    body=b"",
                    json_data=None,
                    url=str(req["url"]),
                )
            return ApiResponse(
                status_code=200,
                headers={"tt-idc-switch": "10000@20261217121901"},
                body=b'{"status_code":0,"aweme_detail":{"aweme_id":"7400000000000000001"}}',
                json_data={"status_code": 0, "aweme_detail": {"aweme_id": "7400000000000000001"}},
                url=str(req["url"]),
            )

        sdk._store_idc = "useast2b"
        sdk.client.execute = _fake_video_detail_exec
        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False):
            vd_resp = sdk.call_catalog("video_detail", params={"aweme_id": "7400000000000000001"})
        self.assertEqual((vd_resp.json_data or {}).get("status_code"), 0)
        self.assertEqual(len(seen_requests), 2)
        self.assertTrue(str(seen_requests[1]["url"]).startswith(HOST_AMER_USEAST2A))

    def test_like_video_tt_orcas_res_1_skips_redundant_retries_and_post_fallback(self) -> None:
        sdk = self._make_sdk()
        sdk._store_idc = "useast2b"
        seen_calls: list[dict[str, object]] = []

        def _fake_orcas_exec(req: dict[str, object]) -> ApiResponse:
            seen_calls.append(req)
            return ApiResponse(
                status_code=200,
                headers={
                    "content-length": "0",
                    "tt_orcas_res": "1",
                    "tt-ticket-guard-result": "0",
                    "tt-idc-switch": "10000@20261218033907",
                },
                body=b"",
                json_data=None,
                url=str(req["url"]),
            )

        sdk.client.execute = _fake_orcas_exec
        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False):
            resp = sdk.like_video("7720183741099920641")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(seen_calls), 1)

    def test_call_catalog_empty_200_non_actionable_idc_switch_does_not_fallback_cluster(self) -> None:
        from src.api_catalog import HOST_AMER_USEAST2A, HOST_EU_CLOVER_NO1A

        sdk = self._make_sdk()
        sdk._store_country = "de"
        sdk._store_idc = "useast2b"
        seen_urls: list[str] = []

        def _fake_benign_switch(req: dict[str, object]) -> ApiResponse:
            seen_urls.append(str(req["url"]))
            return ApiResponse(
                status_code=200,
                headers={"content-length": "0", "tt-idc-switch": "10000@20261218033907"},
                body=b"",
                json_data=None,
                url=str(req["url"]),
            )

        sdk.client.execute = _fake_benign_switch
        with (
            patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False),
            patch("src.sdk.time.sleep"),
        ):
            sdk.call_catalog("dex_like_video_get", params={"aweme_id": "7720183741099920641"})
        self.assertTrue(all(u.startswith(HOST_AMER_USEAST2A) for u in seen_urls))
        self.assertFalse(any(u.startswith(HOST_EU_CLOVER_NO1A) for u in seen_urls))

        actionable_urls: list[str] = []

        def _fake_actionable_switch(req: dict[str, object]) -> ApiResponse:
            u = str(req["url"])
            actionable_urls.append(u)
            if u.startswith(HOST_AMER_USEAST2A):
                return ApiResponse(
                    status_code=200,
                    headers={"content-length": "0", "tt-idc-switch": "20001@20261218033907"},
                    body=b"",
                    json_data=None,
                    url=u,
                )
            return ApiResponse(
                status_code=200,
                headers={},
                body=b'{"status_code":0}',
                json_data={"status_code": 0},
                url=u,
            )

        sdk.client.execute = _fake_actionable_switch
        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False):
            resp = sdk.call_catalog("dex_like_video_get", params={"aweme_id": "7720183741099920641"})
        self.assertEqual((resp.json_data or {}).get("status_code"), 0)
        self.assertEqual(len(actionable_urls), 2)
        self.assertTrue(actionable_urls[0].startswith(HOST_AMER_USEAST2A))
        self.assertTrue(actionable_urls[1].startswith(HOST_EU_CLOVER_NO1A))

        self.assertFalse(sdk._is_actionable_idc_switch("@20261218033907"))

        for hdr_set in (
            {"content-length": "0", "tt-idc-switch": "20001@20261218033907", "tt_orcas_res": "1"},
            {"content-length": "0", "tt-idc-switch": "20001@20261218033907", "x-tt-passport-ztis": "2"},
            {"content-length": "0", "tt-idc-switch": "20001@20261218033907", "tt-ticket-guard-result": "1103"},
            {"content-length": "0", "tt-idc-switch": "20001@20261218033907", "tt-ticket-guard-result": "1101"},
        ):
            blocked_urls: list[str] = []

            def _fake_blocked_switch(req: dict[str, object], _h: dict[str, str] = hdr_set, _u: list[str] = blocked_urls) -> ApiResponse:
                _u.append(str(req["url"]))
                return ApiResponse(status_code=200, headers=_h, body=b"", json_data=None, url=str(req["url"]))

            sdk.client.execute = _fake_blocked_switch
            with (
                patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False),
                patch("src.sdk.time.sleep"),
            ):
                sdk.call_catalog("dex_like_video_get", params={"aweme_id": "7720183741099920641"})
            self.assertTrue(all(u.startswith(HOST_AMER_USEAST2A) for u in blocked_urls), hdr_set)
            self.assertFalse(any(u.startswith(HOST_EU_CLOVER_NO1A) for u in blocked_urls), hdr_set)

    def test_cli_like_video_malformed_tg_header_fails_closed_without_browser_fallback(self) -> None:
        sdk = self._make_sdk()
        sdk.client.execute = lambda req: ApiResponse(
            status_code=200,
            headers={"content-length": "0", "tt-ticket-guard-result": "1103;retry"},
            body=b"",
            json_data=None,
            url=str(req["url"]),
        )
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd", required=True)
        register_legacy_cli_subparsers(sub)
        args = parser.parse_args(["tiktok-interact", "like", "--aweme-id", "7400000000000000001", "--no-precondition", "--json"])
        buf = io.StringIO()
        with (
            patch("src.legacy_cli_compat._resolve_sdk_for_args", return_value=sdk),
            patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False),
            redirect_stdout(buf),
        ):
            rc = dispatch_legacy_cli_command(args)

        self.assertEqual(rc, 1)
        out = json.loads(buf.getvalue())
        self.assertFalse(out["success"])
        self.assertTrue(out.get("empty_response"))
        self.assertFalse(out.get("requires_browser_session_fallback", False))

    def test_call_catalog_public_read_tt_orcas_res_1_preserves_strip_web_session_retry(self) -> None:
        sdk = self._make_sdk()
        seen_reqs: list[dict[str, object]] = []

        def _fake_public_orcas(req: dict[str, object]) -> ApiResponse:
            seen_reqs.append(req)
            low_h = {str(k).lower(): str(v) for k, v in dict(req.get("headers") or {}).items()}
            if "x-tt-token" in low_h or "sessionid=" in low_h.get("cookie", ""):
                return ApiResponse(
                    status_code=200,
                    headers={"content-length": "0", "tt_orcas_res": "1"},
                    body=b"",
                    json_data=None,
                    url=str(req["url"]),
                )
            return ApiResponse(
                status_code=200,
                headers={},
                body=b'{"status_code":0,"aweme_detail":{"aweme_id":"7400000000000000001"}}',
                json_data={"status_code": 0, "aweme_detail": {"aweme_id": "7400000000000000001"}},
                url=str(req["url"]),
            )

        sdk._store_idc = "useast2b"
        sdk.client.execute = _fake_public_orcas
        with patch.dict(os.environ, {"TIKTOK_CLOUD_SIGNER_URL": ""}, clear=False):
            resp = sdk.call_catalog("video_detail", params={"aweme_id": "7400000000000000001"})
        self.assertEqual((resp.json_data or {}).get("status_code"), 0)
        self.assertEqual(len(seen_reqs), 2)


if __name__ == "__main__":
    unittest.main()
