from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

from Crypto.Cipher import AES

from src.crypto_utils import sm3_hash
from src.device_register import DeviceProfile, DeviceRegistrationResult, generate_realistic_device
from src.device_store import DeviceStore, _dataclass_kwargs
from src.feature_suites import TikTokVideoUploadOrchestrator
from src.protocols import PersistedDevice
from src.remote_mobile_signer import RemoteMobileSignerClient, resolve_cloud_sign_mode
from src.sdk import ApiResponse, TikTokSDK
from src.signer import DEFAULT_SIGN_KEY, UNIDBG_KEEPALIVE_POOL

_REPO_ROOT = Path(__file__).resolve().parents[1]
_UNIDBG_DIR = _REPO_ROOT / "unidbg-signer"
_MASK64 = 0xFFFFFFFFFFFFFFFF
_SIMON_Z3 = 0x3DC94C3A046D678B


def _simon256_rk(key_words: list[int]) -> list[int]:
    rk = list(key_words) + [0] * 68
    for i in range(4, 72):
        tmp = ((rk[i - 1] >> 3) | (rk[i - 1] << 61)) & _MASK64
        tmp ^= rk[i - 3]
        tmp ^= ((tmp >> 1) | (tmp << 63)) & _MASK64
        z_bit = (_SIMON_Z3 >> ((i - 4) % 62)) & 1
        rk[i] = ((~rk[i - 4]) ^ tmp ^ z_bit ^ 3) & _MASK64
    return rk


def _dec_varint(buf: bytes, pos: int) -> tuple[int, int]:
    res = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, pos
        shift += 7
    raise ValueError("truncated varint")


def decode_pb(buf: bytes) -> dict[int, list[tuple[int, int | bytes]]]:
    out: dict[int, list[tuple[int, int | bytes]]] = {}
    pos = 0
    while pos < len(buf):
        tag, pos = _dec_varint(buf, pos)
        fn, wt = tag >> 3, tag & 7
        if wt == 0:
            v, pos = _dec_varint(buf, pos)
            out.setdefault(fn, []).append((0, v))
        elif wt == 2:
            ln, pos = _dec_varint(buf, pos)
            out.setdefault(fn, []).append((2, buf[pos : pos + ln]))
            pos += ln
        elif wt == 5:
            out.setdefault(fn, []).append((5, buf[pos : pos + 4]))
            pos += 4
        elif wt == 1:
            out.setdefault(fn, []).append((1, buf[pos : pos + 8]))
            pos += 8
        else:
            raise ValueError(f"unexpected wire_type={wt} at field={fn}")
    return out


def decrypt_argus_protobuf(token: str) -> dict[int, list[tuple[int, int | bytes]]]:
    raw = base64.b64decode(token)
    aes_key = hashlib.md5(DEFAULT_SIGN_KEY[:16]).digest()
    aes_iv = hashlib.md5(DEFAULT_SIGN_KEY[16:]).digest()
    dec = AES.new(aes_key, AES.MODE_CBC, aes_iv).decrypt(raw[2:])
    b_buf = dec[: -dec[-1]]
    rb = raw[:2] + b_buf[-2:]
    arr = bytearray(b_buf[9:-2][::-1])
    xor_arr = bytes(arr[:8])
    for i in range(8, len(arr)):
        arr[i] ^= xor_arr[i % 4]
    simon_out = bytes(arr[8:])
    key_mat = sm3_hash(DEFAULT_SIGN_KEY + rb + DEFAULT_SIGN_KEY)[:32]
    rk = _simon256_rk(list(struct.unpack("<4Q", key_mat)))
    pt = bytearray()
    for i in range(0, len(simon_out), 16):
        x0, x1 = struct.unpack("<2Q", simon_out[i : i + 16])
        for r in range(71, -1, -1):
            l1 = ((x0 << 1) | (x0 >> 63)) & _MASK64
            l8 = ((x0 << 8) | (x0 >> 56)) & _MASK64
            l2 = ((x0 << 2) | (x0 >> 62)) & _MASK64
            prev0 = (x1 ^ (l1 & l8) ^ l2 ^ rk[r]) & _MASK64
            x0, x1 = prev0, x0
        pt.extend(x0.to_bytes(8, "little") + x1.to_bytes(8, "little"))
    return decode_pb(bytes(pt[: -pt[-1]]))


class ApiMobileSignatureConsistencyTests(unittest.TestCase):
    def _sample_profile_and_reg(self, did: str = "7711111111111111111") -> tuple[DeviceProfile, DeviceRegistrationResult]:
        prof = generate_realistic_device(region="US", seed=did)
        reg = DeviceRegistrationResult(
            device_id=did,
            install_id="7711111111111111112",
            cdid=prof.cdid,
            openudid=prof.openudid,
        )
        return prof, reg

    def test_ws1_resolve_cloud_sign_mode_locks_native_for_stateful_api_sequences(self) -> None:
        with mock.patch.dict(os.environ, {"TIKTOK_CLOUD_FAST_MODE": "auto"}, clear=False):
            self.assertEqual(resolve_cloud_sign_mode("/aweme/v1/feed/", category="feed"), "native")
            self.assertEqual(resolve_cloud_sign_mode("/aweme/v2/feed/", category="feed"), "native")
            self.assertEqual(resolve_cloud_sign_mode("/aweme/v1/user/profile/self/", category="stats"), "native")
            self.assertEqual(resolve_cloud_sign_mode("/tiktok/v1/creator/analytics/", category="creator_stats"), "native")
            self.assertEqual(resolve_cloud_sign_mode("/aweme/v1/create/aweme/"), "native")
            self.assertEqual(resolve_cloud_sign_mode("/aweme/v1/comment/digg/"), "native")
            self.assertEqual(resolve_cloud_sign_mode("/upload/v1/tos-useast5-v-0068/abc", category="tos_chunk"), "fast")

    def test_ws2_and_ws3_device_store_persists_sec_device_token_sign_seq_and_immutable_first_install_ms(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db_path = Path(tmp) / "legacy_shard.sqlite"
            with contextlib.closing(sqlite3.connect(db_path)) as conn:
                with conn:
                    conn.execute(
                        """
                        CREATE TABLE devices (
                            device_id TEXT PRIMARY KEY,
                            install_id TEXT NOT NULL,
                            openudid TEXT NOT NULL,
                            cdid TEXT NOT NULL,
                            clientudid TEXT NOT NULL,
                            region TEXT NOT NULL,
                            status TEXT NOT NULL DEFAULT 'active',
                            proxy TEXT,
                            profile_json TEXT NOT NULL,
                            registration_json TEXT NOT NULL,
                            cookies_json TEXT NOT NULL DEFAULT '{}',
                            tnc_json TEXT NOT NULL DEFAULT '{}',
                            created_at REAL NOT NULL,
                            last_used_at REAL NOT NULL,
                            use_count INTEGER NOT NULL DEFAULT 0
                        )
                        """
                    )
            store = DeviceStore(db_path)
            prof, reg = self._sample_profile_and_reg()
            store.save(prof, reg)
            loaded = store.get(reg.device_id)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertIsInstance(loaded, PersistedDevice)
            self.assertEqual(loaded.sec_device_token, "")
            self.assertEqual(loaded.sign_seq, 0)
            self.assertGreater(loaded.first_install_ms, 0)
            initial_install_ms = loaded.first_install_ms

            filtered = _dataclass_kwargs(
                PersistedDevice,
                {
                    "profile": loaded.profile,
                    "registration": loaded.registration,
                    "sec_device_token": "MS_SEC_TOK_001",
                    "sign_seq": 7,
                    "first_install_ms": initial_install_ms,
                    "future_unknown_col": "ignored",
                },
            )
            self.assertEqual(filtered["sec_device_token"], "MS_SEC_TOK_001")
            self.assertEqual(filtered["sign_seq"], 7)
            self.assertNotIn("future_unknown_col", filtered)

            store.update_security_keys(reg.device_id, sec_device_token="MS_SEC_TOK_ROTATED_99", sign_seq=15)
            reloaded = store.get(reg.device_id)
            assert reloaded is not None
            self.assertEqual(reloaded.sec_device_token, "MS_SEC_TOK_ROTATED_99")
            self.assertEqual(reloaded.sign_seq, 15)
            self.assertEqual(reloaded.first_install_ms, initial_install_ms)

    def test_ws2_and_ws3_sdk_harvests_sec_device_token_increments_sign_seq_and_forwards_to_cloud_signer(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            store = DeviceStore(Path(tmp) / "shard_01.sqlite")
            prof, reg = self._sample_profile_and_reg("7744444444444444444")
            store.save(prof, reg, cookies={"sessionid": "sess_test_123", "store-idc": "useast5"})
            sdk = TikTokSDK.from_store(db_path=store.db_path, device_id=reg.device_id)

            fake_resp = ApiResponse(
                status_code=200,
                headers={"x-ms-token": "1_SERVER_SEC_DEVICE_TOKEN_V52_OK"},
                body=b'{"status_code":0}',
                url="https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233",
            )
            harvested = sdk._harvest_response_security_keys(fake_resp)
            self.assertEqual(harvested.get("sec_device_token"), "1_SERVER_SEC_DEVICE_TOKEN_V52_OK")

            persisted_after = store.get(reg.device_id)
            assert persisted_after is not None
            self.assertEqual(persisted_after.sec_device_token, "1_SERVER_SEC_DEVICE_TOKEN_V52_OK")
            fixed_install_ms = persisted_after.first_install_ms
            self.assertGreater(fixed_install_ms, 0)

            client = RemoteMobileSignerClient()
            seen_requests: list[tuple[str, dict[str, object]]] = []

            def fake_request_mobile(endpoint: str, payload: dict[str, object], *, timeout: float = 15.0) -> dict[str, object]:
                seen_requests.append((endpoint, json.loads(json.dumps(payload))))
                if endpoint == "/sign-envelope":
                    return {
                        "ok": True,
                        "encrypted_b64": "",
                        "stub": "",
                        "headers": {
                            "x-argus": "arg",
                            "x-gorgon": "840440980000aa",
                            "x-ladon": "lad",
                            "x-khronos": "1797495000",
                        },
                    }
                return {
                    "ok": True,
                    "result": {
                        "x-argus": "arg",
                        "x-gorgon": "840440980000aa",
                        "x-ladon": "lad",
                        "x-khronos": "1797495000",
                    },
                }

            client.request_mobile = fake_request_mobile  # type: ignore[method-assign]
            seq1 = sdk.next_sign_seq()
            seq2 = sdk.next_sign_seq()
            self.assertEqual((seq1, seq2), (1, 2))
            p_dict = sdk.build_signing_device_profile(sign_seq=seq2)
            self.assertEqual(p_dict["signSeq"], 2)
            self.assertEqual(p_dict["firstInstallTimeMs"], fixed_install_ms)

            client.sign_http(
                url="https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233",
                cookies="sessionid=sess_test_123",
                device_id=reg.device_id,
                iid=reg.install_id,
                sec_device_token=sdk._sec_device_token,
                device_profile=p_dict,
                mode="native",
            )
            client.sign_envelope(
                url="https://api16-normal-useast5.tiktokv.us/aweme/v1/create/aweme/?aid=1233",
                cookies="sessionid=sess_test_123",
                device_id=reg.device_id,
                iid=reg.install_id,
                sec_device_token=sdk._sec_device_token,
                device_profile=p_dict,
                mode="native",
            )
            self.assertEqual(seen_requests[0][0], "/sign")
            self.assertEqual(seen_requests[0][1]["sec_device_token"], "1_SERVER_SEC_DEVICE_TOKEN_V52_OK")
            self.assertEqual(seen_requests[1][0], "/sign-envelope")
            sign_inner = seen_requests[1][1]["sign"]
            assert isinstance(sign_inner, dict)
            self.assertEqual(sign_inner["sec_device_token"], "1_SERVER_SEC_DEVICE_TOKEN_V52_OK")

            sdk_reopened = TikTokSDK.from_store(db_path=store.db_path, device_id=reg.device_id)
            self.assertEqual(sdk_reopened.next_sign_seq(), 3)
            self.assertEqual(sdk_reopened.build_signing_device_profile(sign_seq=3)["firstInstallTimeMs"], fixed_install_ms)

    def test_ws4_mobile_tos_attaches_only_gorgon_khronos_and_web_space_attaches_zero_mobile_headers(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            store = DeviceStore(Path(tmp) / "shard_tos.sqlite")
            prof, reg = self._sample_profile_and_reg("7755555555555555555")
            store.save(prof, reg)
            sdk = TikTokSDK.from_store(db_path=store.db_path, device_id=reg.device_id)
            orch = TikTokVideoUploadOrchestrator(sdk)
            urls = ["https://tos-useast5-v-0068.tiktokcdn-us.com/upload/v1/tos-useast5-v-0068/slice1"]
            with mock.patch(
                "src.feature_suites.sign_request",
                return_value={
                    "x-gorgon": "840440980000c2ecfda222e5356dc200a532f50e01cc57f0a07b",
                    "x-khronos": "1797495000",
                    "x-argus": "MUST_NOT_LEAK_ON_TOS",
                    "x-ladon": "MUST_NOT_LEAK_ON_TOS",
                    "cookie": "sessionid=MUST_NOT_LEAK",
                },
            ) as mocked_sign:
                mob_hdrs = orch._sign_tos_gorgon_headers(urls, is_web_space=False)
                self.assertEqual(mocked_sign.call_args.kwargs.get("use_unidbg"), False)
                self.assertEqual(set(mob_hdrs[0].keys()), {"X-Gorgon", "X-Khronos"})
                self.assertNotIn("X-Argus", mob_hdrs[0])
                self.assertNotIn("X-Ladon", mob_hdrs[0])
                self.assertNotIn("Cookie", mob_hdrs[0])
                web_hdrs = orch._sign_tos_gorgon_headers(urls, is_web_space=True)
                self.assertEqual(web_hdrs, [{}])

    def test_ws4_cloud_thin_override_contains_zero_local_crypto_and_forwards_sec_device_token(self) -> None:
        thin_src = (_REPO_ROOT / "cloud_thin_overrides" / "signer_cloud.py").read_text(encoding="utf-8")
        for forbidden in ("DEFAULT_SIGN_KEY", "GORGON_TABLE", "simon128_256", "AES.new", "sm3_hash"):
            self.assertNotIn(forbidden, thin_src)
        self.assertIn("sec_device_token", thin_src)

    def test_review_regressions_web_x_ms_token_isolation_veteran_maturation_and_error_redaction(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            store = DeviceStore(Path(tmp) / "shard_reg.sqlite")
            prof, reg = self._sample_profile_and_reg("7766666666666666666")
            store.save(prof, reg)
            sdk = TikTokSDK.from_store(db_path=store.db_path, device_id=reg.device_id)
            try:
                mob_resp = ApiResponse(
                    status_code=200,
                    headers={"x-ms-token": "1_MOBILE_SEC_TOK_ANCHOR_OK"},
                    body=b'{"status_code":0}',
                    url="https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233",
                )
                sdk._harvest_response_security_keys(mob_resp)
                self.assertEqual(sdk._sec_device_token, "1_MOBILE_SEC_TOK_ANCHOR_OK")

                web_resp = ApiResponse(
                    status_code=200,
                    headers={"x-ms-token": "WEB_MSTOKEN_MUST_NEVER_CONTAMINATE_MOBILE"},
                    body=b'{"statusCode":0}',
                    url="https://www.tiktok.com/api/recommend/item_list/?aid=1988",
                )
                web_harvested = sdk._harvest_response_security_keys(web_resp)
                self.assertEqual(web_harvested, {})
                self.assertEqual(sdk._sec_device_token, "1_MOBILE_SEC_TOK_ANCHOR_OK")
                reloaded_before_age = store.get(reg.device_id)
                assert reloaded_before_age is not None
                self.assertEqual(reloaded_before_age.sec_device_token, "1_MOBILE_SEC_TOK_ANCHOR_OK")

                aged = sdk.mature_to_veteran_device(age_days=45)
                self.assertNotEqual(aged.first_install_ms, reloaded_before_age.first_install_ms)
                self.assertEqual(aged.first_install_ms, aged.profile.apk_first_install_time)
                self.assertEqual(sdk._first_install_ms, aged.first_install_ms)
                reloaded_after_age = store.get(reg.device_id)
                assert reloaded_after_age is not None
                self.assertEqual(reloaded_after_age.first_install_ms, aged.first_install_ms)
                self.assertEqual(
                    sdk.build_signing_device_profile(sign_seq=1)["firstInstallTimeMs"],
                    aged.first_install_ms,
                )
            finally:
                if hasattr(sdk.client, "close"):
                    sdk.client.close()

        with self.assertRaises(RuntimeError) as err_ctx:
            UNIDBG_KEEPALIVE_POOL.request_json(
                "POST",
                "http://127.0.0.1:9/sign",
                {"url": "https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/"},
                timeout=0.2,
            )
        self.assertIn("UnidbgKeepAliveClient request to http://127.0.0.1:9/sign failed", str(err_ctx.exception))

    def test_ws2_ws3_ws4_unidbg_metasec_engine_isolates_devices_without_sdi_or_model_leak(self) -> None:
        jar_path = _UNIDBG_DIR / "app.jar"
        if not jar_path.is_file():
            self.skipTest("unidbg-signer/app.jar not present")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            classes_dir = Path(tmp) / "classes"
            classes_dir.mkdir(parents=True, exist_ok=True)
            java_sources = [
                str(p)
                for p in (_UNIDBG_DIR / "src" / "main" / "java").rglob("*.java")
                if p.name not in ("SignServer.java", "Bootstrap.java", "SignTwice.java")
            ]
            gradle_cache = Path.home() / ".gradle" / "caches" / "modules-2" / "files-2.1"
            extra_jars: list[str] = []
            if gradle_cache.is_dir():
                for pat in ("jackson-databind-*.jar", "jackson-core-*.jar", "jackson-annotations-*.jar", "unidbg-unicorn2-*.jar", "unidbg-dynarmic-*.jar"):
                    found = [str(j) for j in gradle_cache.rglob(pat) if "sources" not in j.name and "javadoc" not in j.name]
                    if found:
                        extra_jars.append(sorted(found)[-1])
            if len(extra_jars) < 5:
                self.skipTest("Required jackson/unidbg compile jars not found in local Gradle cache")
            harness_path = Path(tmp) / "WorkerIsolationProbe.java"
            harness_path.write_text(
                """
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import com.ide.tiktok.metasec.MetaSecEngine;
import java.util.Map;

public class WorkerIsolationProbe {
    public static void main(String[] args) throws Exception {
        System.setProperty("metasec.backend", "unicorn2");
        ObjectMapper mapper = new ObjectMapper();
        DeviceProfileConfig base = DeviceProfileConfig.loadDefault();
        base.deviceId = "7700000000000000000";
        base.installId = "7700000000000000001";
        base.model = "BOOT_MODEL_UNUSED";
        try (MetaSecEngine worker = new MetaSecEngine(() -> base, "unicorn2")) {
            DeviceProfileConfig devA = DeviceProfileConfig.fromJson(mapper.readTree(
                "{\\"deviceId\\":\\"7711111111111111111\\",\\"installId\\":\\"7711111111111111112\\","
                + "\\"model\\":\\"M2102K1G\\",\\"appVersion\\":\\"36.5.4\\","
                + "\\"secDeviceToken\\":\\"1_MS_SEC_TOK_DEV_A_111_OK\\",\\"signSeq\\":12,"
                + "\\"firstInstallTimeMs\\":1780000000000}"
            ));
            worker.applyStatelessRequestProfile(devA, devA.deviceId, devA.installId);
            Map<String, String> outA = worker.sign(
                "https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233&device_id=7711111111111111111&version_name=36.5.4",
                new String[] { "cookie", "sessionid=aaa" }
            );
            System.out.println("OUT_A=" + outA.getOrDefault("X-Argus", outA.getOrDefault("x-argus", "")));
            worker.resetAfterRequest();

            DeviceProfileConfig devB = DeviceProfileConfig.fromJson(mapper.readTree(
                "{\\"deviceId\\":\\"7722222222222222222\\",\\"installId\\":\\"7722222222222222223\\","
                + "\\"model\\":\\"23049PCD8G\\",\\"appVersion\\":\\"40.1.4\\","
                + "\\"secDeviceToken\\":\\"1_MS_SEC_TOK_DEV_B_222_OK\\",\\"signSeq\\":37,"
                + "\\"firstInstallTimeMs\\":1785000000000}"
            ));
            worker.applyStatelessRequestProfile(devB, devB.deviceId, devB.installId);
            Map<String, String> outB = worker.sign(
                "https://api16-normal-useast5.tiktokv.us/aweme/v1/create/aweme/?aid=1233&device_id=7722222222222222222&version_name=40.1.4",
                new String[] { "cookie", "sessionid=bbb", "x-ss-stub", "D41D8CD98F00B204E9800998ECF8427E" }
            );
            System.out.println("OUT_B=" + outB.getOrDefault("X-Argus", outB.getOrDefault("x-argus", "")));
            worker.resetAfterRequest();

            DeviceProfileConfig devC = DeviceProfileConfig.fromJson(mapper.readTree(
                "{\\"deviceId\\":\\"7733333333333333333\\",\\"installId\\":\\"7733333333333333334\\","
                + "\\"model\\":\\"SM-S928B\\",\\"appVersion\\":\\"36.5.4\\","
                + "\\"secDeviceToken\\":\\"\\",\\"signSeq\\":1,"
                + "\\"firstInstallTimeMs\\":1782000000000}"
            ));
            worker.applyStatelessRequestProfile(devC, devC.deviceId, devC.installId);
            Map<String, String> outC = worker.sign(
                "https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233&device_id=7733333333333333333&version_name=36.5.4",
                new String[] { "cookie", "sessionid=ccc" }
            );
            System.out.println("OUT_C=" + outC.getOrDefault("X-Argus", outC.getOrDefault("x-argus", "")));
        }
    }
}
""",
                encoding="utf-8",
            )
            compile_cp = ";".join([str(jar_path), *extra_jars])
            cp = ";".join([str(classes_dir), str(jar_path), *extra_jars])
            comp = subprocess.run(
                ["javac", "--release", "21", "-encoding", "UTF-8", "-d", str(classes_dir), "-cp", compile_cp, *java_sources, str(harness_path)],
                capture_output=True,
                text=True,
            )
            if comp.returncode != 0:
                self.fail(f"javac failed:\n{comp.stderr}\n{comp.stdout}")
            proc = subprocess.run(
                ["java", f"-XX:ErrorFile={tmp}/hs_err.log", "-cp", cp, "WorkerIsolationProbe"],
                check=True,
                capture_output=True,
                text=True,
                cwd=tmp,
            )
            tokens: dict[str, str] = {}
            for line in proc.stdout.splitlines():
                if line.startswith(("OUT_A=", "OUT_B=", "OUT_C=")):
                    k, v = line.split("=", 1)
                    tokens[k] = v.strip()

            pb_a = decrypt_argus_protobuf(tokens["OUT_A"])
            self.assertEqual(pb_a[5][0][1], b"7711111111111111111")
            self.assertEqual(pb_a[7][0][1], b"36.5.4")
            self.assertEqual(pb_a[8][0][1], b"v05.02.09-ov-android")
            self.assertEqual(pb_a[16][0][1], b"1_MS_SEC_TOK_DEV_A_111_OK")
            f23_a = decode_pb(pb_a[23][0][1])  # type: ignore[arg-type]
            self.assertEqual(f23_a[1][0][1], b"M2102K1G")
            f15_a = decode_pb(pb_a[15][0][1])  # type: ignore[arg-type]
            self.assertEqual(int(f15_a[1][0][1]) >> 1, 12)
            self.assertEqual(int(f15_a[7][0][1]) >> 1, 1_780_000_000)

            pb_b = decrypt_argus_protobuf(tokens["OUT_B"])
            self.assertEqual(pb_b[5][0][1], b"7722222222222222222")
            self.assertEqual(pb_b[7][0][1], b"40.1.4")
            self.assertEqual(pb_b[16][0][1], b"1_MS_SEC_TOK_DEV_B_222_OK")
            f23_b = decode_pb(pb_b[23][0][1])  # type: ignore[arg-type]
            self.assertEqual(f23_b[1][0][1], b"23049PCD8G")
            f15_b = decode_pb(pb_b[15][0][1])  # type: ignore[arg-type]
            self.assertEqual(int(f15_b[1][0][1]) >> 1, 37)
            self.assertEqual(int(f15_b[7][0][1]) >> 1, 1_785_000_000)

            pb_c = decrypt_argus_protobuf(tokens["OUT_C"])
            self.assertEqual(pb_c[5][0][1], b"7733333333333333333")
            f16_c = pb_c.get(16, [(2, b"")])[0][1]
            self.assertEqual(f16_c, b"")
            f23_c = decode_pb(pb_c[23][0][1])  # type: ignore[arg-type]
            self.assertEqual(f23_c[1][0][1], b"SM-S928B")


if __name__ == "__main__":
    unittest.main()
