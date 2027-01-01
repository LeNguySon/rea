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
                + "\\"model\\":\\"M2102K1G\\",\\"appVersion\\":\\"48.4.2\\","
                + "\\"secDeviceToken\\":\\"1_MS_SEC_TOK_DEV_A_111_OK\\",\\"signSeq\\":12,"
                + "\\"firstInstallTimeMs\\":1780000000000}"
            ));
            worker.applyStatelessRequestProfile(devA, devA.deviceId, devA.installId);
            Map<String, String> outA = worker.sign(
                "https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233&device_id=7711111111111111111&version_name=48.4.2",
                new String[] { "cookie", "sessionid=aaa" }
            );
            System.out.println("OUT_A=" + outA.getOrDefault("X-Argus", outA.getOrDefault("x-argus", "")));
            System.out.println("TOK_A=" + worker.resolveSecDeviceToken());
            worker.resetAfterRequest();

            DeviceProfileConfig devB = DeviceProfileConfig.fromJson(mapper.readTree(
                "{\\"deviceId\\":\\"7722222222222222222\\",\\"installId\\":\\"7722222222222222223\\","
                + "\\"model\\":\\"23049PCD8G\\",\\"appVersion\\":\\"48.4.2\\","
                + "\\"secDeviceToken\\":\\"1_MS_SEC_TOK_DEV_B_222_OK\\",\\"signSeq\\":37,"
                + "\\"firstInstallTimeMs\\":1785000000000}"
            ));
            worker.applyStatelessRequestProfile(devB, devB.deviceId, devB.installId);
            Map<String, String> outB = worker.sign(
                "https://api16-normal-useast5.tiktokv.us/aweme/v1/create/aweme/?aid=1233&device_id=7722222222222222222&version_name=48.4.2",
                new String[] { "cookie", "sessionid=bbb", "x-ss-stub", "D41D8CD98F00B204E9800998ECF8427E" }
            );
            System.out.println("OUT_B=" + outB.getOrDefault("X-Argus", outB.getOrDefault("x-argus", "")));
            System.out.println("TOK_B=" + worker.resolveSecDeviceToken());
            worker.resetAfterRequest();

            DeviceProfileConfig devC = DeviceProfileConfig.fromJson(mapper.readTree(
                "{\\"deviceId\\":\\"7733333333333333333\\",\\"installId\\":\\"7733333333333333334\\","
                + "\\"model\\":\\"SM-S928B\\",\\"appVersion\\":\\"48.4.2\\","
                + "\\"secDeviceToken\\":\\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\\",\\"signSeq\\":1,"
                + "\\"firstInstallTimeMs\\":1782000000000}"
            ));
            worker.applyStatelessRequestProfile(devC, devC.deviceId, devC.installId);
            Map<String, String> outC = worker.sign(
                "https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233&device_id=7733333333333333333&version_name=48.4.2",
                new String[] { "cookie", "sessionid=ccc" }
            );
            System.out.println("OUT_C=" + outC.getOrDefault("X-Argus", outC.getOrDefault("x-argus", "")));
            System.out.println("TOK_C=" + worker.resolveSecDeviceToken());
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
                if line.startswith(("OUT_A=", "OUT_B=", "OUT_C=", "TOK_A=", "TOK_B=", "TOK_C=")):
                    k, v = line.split("=", 1)
                    tokens[k] = v.strip()

            self.assertEqual(tokens.get("TOK_A"), "1_MS_SEC_TOK_DEV_A_111_OK")
            self.assertEqual(tokens.get("TOK_B"), "1_MS_SEC_TOK_DEV_B_222_OK")
            self.assertEqual(tokens.get("TOK_C"), "")

            pb_a = decrypt_argus_protobuf(tokens["OUT_A"])
            self.assertEqual(pb_a[5][0][1], b"7711111111111111111")
            self.assertEqual(pb_a[7][0][1], b"48.4.2")
            self.assertEqual(pb_a[8][0][1], b"v05.03.05-ov-android")
            self.assertEqual(pb_a[16][0][1], b"1_MS_SEC_TOK_DEV_A_111_OK")
            f23_a = decode_pb(pb_a[23][0][1])  # type: ignore[arg-type]
            self.assertEqual(f23_a[1][0][1], b"M2102K1G")
            f15_a = decode_pb(pb_a[15][0][1])  # type: ignore[arg-type]
            self.assertEqual(int(f15_a[1][0][1]) >> 1, 12)
            self.assertEqual(int(f15_a[7][0][1]) >> 1, 1_780_000_000)

            pb_b = decrypt_argus_protobuf(tokens["OUT_B"])
            self.assertEqual(pb_b[5][0][1], b"7722222222222222222")
            self.assertEqual(pb_b[7][0][1], b"48.4.2")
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

    def test_ws5_fetch_sec_device_token_multi_step_local_unidbg_regional_rewrite_and_persist(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            store = DeviceStore(Path(td) / "devices.sqlite")
            prof = generate_realistic_device("VN")
            reg = DeviceRegistrationResult(
                device_id="7744444444444444444",
                install_id="7744444444444444445",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="alisg",
                store_country="vn",
            )
            store.save(prof, reg)
            sdk = TikTokSDK(profile=prof, store=store, persisted_state=store.get(reg.device_id), use_unidbg=True)
            sdk.client.device_id = reg.device_id
            sdk.client.iid = reg.install_id
            sdk._store_idc = "alisg"
            sdk.cookie_jar.set_cookie("sid_ucp_v1", "web_only_should_strip")
            sdk.cookie_jar.set_cookie("ttwid", "web_only_ttwid")
            sdk.cookie_jar.set_cookie("store-idc", "alisg")
            try:
                signer_calls: list[tuple[str, str, dict]] = []
                relay_calls: list[tuple[str, str, dict[str, str], bytes | None]] = []

                def fake_request_json(method: str, url: str, payload: dict, timeout: float = 15.0) -> dict:
                    signer_calls.append((method, url, payload))
                    if url.endswith("/sdi/handshake/start"):
                        self.assertTrue(payload["include_ri_report"])
                        return {
                            "ok": True,
                            "handshake_id": "hs-001",
                            "done": False,
                            "step": "/ms/get_seed",
                            "request": {
                                "method": "POST",
                                "url": "https://mssdk-va.tiktokv.com/ms/get_seed?aid=1233&mode=2",
                                "path": "/ms/get_seed",
                                "request_tag": "t=0;n=1",
                                "body_b64": base64.b64encode(b"\x01\x02\x03").decode("ascii"),
                            },
                            "sec_device_token": "",
                            "ri_report_sent": False,
                            "steps_completed": 1,
                        }
                    if url.endswith("/sdi/handshake/continue"):
                        self.assertEqual(payload["handshake_id"], "hs-001")
                        self.assertEqual(payload["status_code"], 200)
                        step_no = sum(1 for _, u, _ in signer_calls if u.endswith("/sdi/handshake/continue"))
                        if step_no == 1:
                            self.assertEqual(base64.b64decode(payload["body_b64"]), b"\x11\x22")
                            return {
                                "ok": True,
                                "handshake_id": "hs-001",
                                "done": False,
                                "step": "/sdi/get_token",
                                "request": {
                                    "method": "POST",
                                    "url": "https://mssdk-va.tiktokv.com/sdi/get_token?aid=1233&mode=2",
                                    "path": "/sdi/get_token",
                                    "request_tag": "t=0;n=1",
                                    "body_b64": base64.b64encode(b"\x04\x05").decode("ascii"),
                                },
                                "sec_device_token": "",
                                "ri_report_sent": False,
                                "steps_completed": 2,
                            }
                        if step_no == 2:
                            self.assertEqual(base64.b64decode(payload["body_b64"]), b"\x33\x44")
                            return {
                                "ok": True,
                                "handshake_id": "hs-001",
                                "done": False,
                                "step": "/ri/report",
                                "request": {
                                    "method": "POST",
                                    "url": "https://mssdk-va.tiktokv.com/ri/report?aid=1233&mode=2",
                                    "path": "/ri/report",
                                    "request_tag": "t=0;n=1",
                                    "body_b64": base64.b64encode(b"\x06\x07").decode("ascii"),
                                },
                                "sec_device_token": "1_SDI_ACTIVE_TOKEN_OK",
                                "ri_report_sent": False,
                                "steps_completed": 3,
                            }
                        self.assertEqual(base64.b64decode(payload["body_b64"]), b"\x55\x66")
                        return {
                            "ok": True,
                            "handshake_id": "hs-001",
                            "done": True,
                            "step": "done",
                            "request": None,
                            "sec_device_token": "1_SDI_ACTIVE_TOKEN_OK",
                            "ri_report_sent": True,
                            "steps_completed": 3,
                        }
                    raise AssertionError(f"Unexpected URL: {url}")

                relay_bodies = [b"\x11\x22", b"\x33\x44", b"\x55\x66"]

                class FakeTransport:
                    def send(
                        self,
                        method: str,
                        url: str,
                        headers: dict[str, str],
                        body: bytes | None = None,
                        timeout: float = 15.0,
                    ) -> ApiResponse:
                        idx = len(relay_calls)
                        relay_calls.append((method, url, dict(headers), body))
                        return ApiResponse(status_code=200, url=url, headers={}, body=relay_bodies[idx])

                with (
                    mock.patch.dict(os.environ, {"TIKTOK_CLOUD_SIGN_URL": "", "TIKTOK_REMOTE_SIGN_ONLY": ""}, clear=False),
                    mock.patch("src.signer.UNIDBG_KEEPALIVE_POOL.request_json", side_effect=fake_request_json),
                    mock.patch.object(sdk.client, "transport", FakeTransport()),
                ):
                    tok = sdk.fetch_sec_device_token(force=True)

                self.assertEqual(tok, "1_SDI_ACTIVE_TOKEN_OK")
                self.assertEqual(sdk._sec_device_token, "1_SDI_ACTIVE_TOKEN_OK")
                self.assertEqual(len(signer_calls), 4)
                self.assertEqual(len(relay_calls), 3)
                self.assertEqual(relay_calls[0][1], "https://mssdk22-normal-alisg.tiktokv.com/ms/get_seed?aid=1233&mode=2")
                self.assertEqual(relay_calls[1][1], "https://mssdk22-normal-alisg.tiktokv.com/sdi/get_token?aid=1233&mode=2")
                self.assertEqual(relay_calls[2][1], "https://mssdk22-normal-alisg.tiktokv.com/ri/report?aid=1233&mode=2")
                for _, _, hdrs, _ in relay_calls:
                    self.assertEqual(hdrs.get("x-tt-request-tag"), "t=0;n=1")
                    self.assertEqual(hdrs.get("content-type"), "application/octet-stream")
                    self.assertNotIn("cookie", hdrs)
                reloaded = store.get(reg.device_id)
                assert reloaded is not None
                self.assertEqual(reloaded.sec_device_token, "1_SDI_ACTIVE_TOKEN_OK")
                self.assertEqual(sdk.build_signing_device_profile()["secDeviceToken"], "1_SDI_ACTIVE_TOKEN_OK")
            finally:
                if hasattr(sdk.client, "close"):
                    sdk.client.close()

    def test_ws5_fetch_sec_device_token_ssrf_caps_failure_preservation_and_bootstrap_redaction(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            store = DeviceStore(Path(td) / "devices.sqlite")
            prof = generate_realistic_device("US")
            reg = DeviceRegistrationResult(
                device_id="7744444444444444451",
                install_id="7744444444444444452",
                cdid=prof.cdid,
                openudid=prof.openudid,
                store_idc="useast5",
                store_country="us",
            )
            store.save(prof, reg)
            sdk = TikTokSDK(profile=prof, store=store, persisted_state=store.get(reg.device_id), use_unidbg=True)
            sdk.client.device_id = reg.device_id
            sdk.client.iid = reg.install_id
            try:
                with mock.patch.dict(os.environ, {"TIKTOK_CLOUD_SIGN_URL": "", "TIKTOK_REMOTE_SIGN_ONLY": ""}, clear=False):
                    with self.assertRaises(ValueError):
                        sdk._relay_sdi_http_request({"method": "POST", "url": "https://evil.example.com/ms/get_seed"})
                    with self.assertRaises(ValueError):
                        sdk._relay_sdi_http_request({"method": "POST", "url": "https://mssdk-va.tiktokv.com/aweme/v1/feed/"})
                    with self.assertRaises(ValueError):
                        sdk._relay_sdi_http_request({"method": "POST", "url": "https://mssdk-va.tiktokv.com/passport/user/login/"})
                    with mock.patch.object(sdk.client, "transport", mock.MagicMock(send=lambda m, u, h, body=None, timeout=15.0: ApiResponse(status_code=200, url=u, headers={}, body=b"ok"))):
                        cfg_resp = sdk._relay_sdi_http_request({"method": "POST", "url": "https://mssdk-va.tiktokv.com/common_config/v1/info?aid=1233", "body_b64": "AQID"})
                        self.assertEqual(cfg_resp.status_code, 200)
                        self.assertIn("/common_config/v1/info", cfg_resp.url)
                        dyn_task_resp = sdk._relay_sdi_http_request({"method": "POST", "url": "https://mssdk-va.tiktokv.com/ms/dyn/task?aid=1233", "body_b64": "AQID"})
                        self.assertEqual(dyn_task_resp.status_code, 200)
                        self.assertIn("/ms/dyn/task", dyn_task_resp.url)
                        dyn_rep_resp = sdk._relay_sdi_http_request({"method": "POST", "url": "https://mssdk-va.tiktokv.com/ms/dyn/report?aid=1233", "body_b64": "AQID"})
                        self.assertEqual(dyn_rep_resp.status_code, 200)
                        self.assertIn("/ms/dyn/report", dyn_rep_resp.url)

                    seen_continue_bodies: list[bytes] = []

                    def fake_oversized(method: str, url: str, payload: dict, timeout: float = 15.0) -> dict:
                        if url.endswith("/sdi/handshake/start"):
                            return {
                                "ok": True,
                                "handshake_id": "hs-cap",
                                "done": False,
                                "step": "/ms/dyn/task",
                                "request": {
                                    "method": "POST",
                                    "url": "https://mssdk-va.tiktokv.com/ms/dyn/task?aid=1233",
                                    "path": "/ms/dyn/task",
                                    "request_tag": "t=0;n=1",
                                    "body_b64": "AQID",
                                },
                                "sec_device_token": "",
                            }
                        seen_continue_bodies.append(base64.b64decode(payload["body_b64"]))
                        return {"ok": True, "handshake_id": "hs-cap", "done": True, "step": "done", "request": None, "sec_device_token": "1_CAP_OK"}

                    class _CapTransport:
                        def __init__(self, body_len: int) -> None:
                            self._resp = ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b"Z" * body_len)

                        def send(self, *args: object, **kwargs: object) -> ApiResponse:
                            return self._resp

                    with (
                        mock.patch("src.signer.UNIDBG_KEEPALIVE_POOL.request_json", side_effect=fake_oversized),
                        mock.patch.object(sdk.client, "transport", _CapTransport(120_000)),
                    ):
                        self.assertEqual(sdk.fetch_sec_device_token(force=True), "1_CAP_OK")
                    self.assertEqual(len(seen_continue_bodies), 1)
                    self.assertEqual(len(seen_continue_bodies[0]), 120_000)

                    seen_continue_bodies.clear()
                    with (
                        mock.patch("src.signer.UNIDBG_KEEPALIVE_POOL.request_json", side_effect=fake_oversized),
                        mock.patch.object(sdk.client, "transport", _CapTransport(300_000)),
                    ):
                        self.assertEqual(sdk.fetch_sec_device_token(force=True), "1_CAP_OK")
                    self.assertEqual(len(seen_continue_bodies), 1)
                    self.assertEqual(len(seen_continue_bodies[0]), 262_144)

                    continue_calls: list[dict] = []

                    def fake_status_zero(method: str, url: str, payload: dict, timeout: float = 15.0) -> dict:
                        if url.endswith("/sdi/handshake/start"):
                            return {
                                "ok": True,
                                "handshake_id": "hs-zero",
                                "done": False,
                                "step": "/ms/get_seed",
                                "request": {
                                    "method": "POST",
                                    "url": "https://mssdk-va.tiktokv.com/ms/get_seed?aid=1233",
                                    "path": "/ms/get_seed",
                                    "request_tag": "t=0;n=1",
                                    "body_b64": "AQID",
                                },
                                "sec_device_token": "",
                            }
                        continue_calls.append(payload)
                        return {"ok": True, "handshake_id": "hs-zero", "done": True, "sec_device_token": "BAD_OVERWRITE"}

                    class _ZeroTransport:
                        def send(self, *args: object, **kwargs: object) -> ApiResponse:
                            return ApiResponse(status_code=0, url="https://example.invalid", headers={}, body=b"")

                    with (
                        mock.patch("src.signer.UNIDBG_KEEPALIVE_POOL.request_json", side_effect=fake_status_zero),
                        mock.patch.object(sdk.client, "transport", _ZeroTransport()),
                    ):
                        preserved = sdk.fetch_sec_device_token(force=True)
                    self.assertEqual(preserved, "1_CAP_OK")
                    self.assertEqual(sdk._sec_device_token, "1_CAP_OK")
                    self.assertEqual(continue_calls, [])

                    sdk.client.use_unidbg = False
                    with mock.patch("src.signer.sdi_handshake_start") as mock_start:
                        self.assertEqual(sdk.fetch_sec_device_token(force=True), "1_CAP_OK")
                    mock_start.assert_not_called()

                    sdk.client.use_unidbg = True
                    sdk._sec_device_token = ""
                    order: list[str] = []
                    ok_resp = ApiResponse(status_code=200, url="https://example.invalid", headers={}, body=b"{}", json_data={})

                    def fake_tnc() -> dict[str, object]:
                        order.append("tnc")
                        return {"status_code": 200}

                    def fake_fetch() -> str:
                        order.append("sdi")
                        raise RuntimeError("proxy socks5://uName:sSecret99@198.51.100.9:8080 TUPCL1.secret.lease")

                    with (
                        mock.patch.object(sdk, "discover_tnc_domains", side_effect=fake_tnc),
                        mock.patch.object(sdk, "fetch_sec_device_token", side_effect=fake_fetch),
                        mock.patch.object(sdk, "call_catalog", return_value=ok_resp),
                        mock.patch.object(sdk, "log_settings", return_value=ok_resp),
                        mock.patch.object(sdk, "compliance_settings", return_value=ok_resp),
                        mock.patch.object(sdk, "send_device_sdk_stats", return_value=ok_resp),
                        mock.patch.object(sdk, "send_browsing_precondition", return_value=ok_resp),
                        self.assertLogs("src.sdk", level="DEBUG") as cm,
                    ):
                        boot = sdk.bootstrap_initial_trust()
                    self.assertEqual(order, ["tnc", "sdi"])
                    self.assertFalse(boot["steps"]["sdi_get_token"])
                    self.assertFalse(any("sSecret99" in line for line in cm.output))
                    self.assertFalse(any("TUPCL1.secret.lease" in line for line in cm.output))
            finally:
                if hasattr(sdk.client, "close"):
                    sdk.client.close()

    def test_ws5_unidbg_app_jar_sdi_handshake_manager_emits_real_get_seed(self) -> None:
        jar_path = _UNIDBG_DIR / "app.jar"
        if not jar_path.is_file():
            self.skipTest("unidbg-signer/app.jar not present")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            src = Path(td) / "SdiProbe.java"
            src.write_text(
                "import com.fasterxml.jackson.databind.ObjectMapper;\n"
                "import com.ide.tiktok.metasec.DeviceProfileConfig;\n"
                "import com.ide.tiktok.metasec.SdiHandshakeManager;\n"
                "import java.util.Map;\n"
                "public class SdiProbe {\n"
                "  public static void main(String[] args) throws Exception {\n"
                "    ObjectMapper m = new ObjectMapper();\n"
                "    DeviceProfileConfig p = DeviceProfileConfig.loadDefault();\n"
                '    p.deviceId = "7497000000000000901";\n'
                '    p.installId = "7497000000000000902";\n'
                "    try (SdiHandshakeManager mgr = new SdiHandshakeManager(() -> p)) {\n"
                "      Map<String, Object> r = mgr.start(p, p.deviceId, p.installId, true);\n"
                '      System.out.println("STEP1=" + m.writeValueAsString(r));\n'
                "      DeviceProfileConfig p36 = p.copy();\n"
                '      p36.appVersion = "36.5.4";\n'
                "      Map<String, Object> r36 = mgr.start(p36, p36.deviceId, p36.installId, true);\n"
                '      System.out.println("STEP1_V36=" + m.writeValueAsString(r36));\n'
                "    }\n"
                '    System.out.println("CLEAN_AFTER_CLOSE=true");\n'
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            comp = subprocess.run(
                ["javac", "--release", "21", "-cp", str(jar_path), "-d", td, str(src)],
                capture_output=True,
                text=True,
            )
            if comp.returncode != 0:
                self.fail(f"javac failed:\n{comp.stderr}\n{comp.stdout}")
            iso_tmp = Path(td) / "iso_tmp"
            iso_tmp.mkdir()
            env = {
                **os.environ,
                "TMPDIR": str(iso_tmp),
                "TMP": str(iso_tmp),
                "TEMP": str(iso_tmp),
            }
            proc = subprocess.run(
                [
                    "java",
                    f"-XX:ErrorFile={td}/hs_err.log",
                    f"-Djava.io.tmpdir={iso_tmp}",
                    f"-Djna.tmpdir={iso_tmp}",
                    "-cp",
                    f"{td};{jar_path}",
                    "SdiProbe",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                cwd=td,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, msg=f"java failed:\n{proc.stderr}\n{proc.stdout}")
            step_lines = [ln for ln in proc.stdout.splitlines() if ln.startswith("STEP1=")]
            self.assertTrue(step_lines, msg=f"Missing STEP1 line in stdout:\n{proc.stdout}")
            data = json.loads(step_lines[0][6:])
            self.assertTrue(data["ok"])
            self.assertFalse(data["done"])
            self.assertEqual(data["step"], "/ms/dyn/task")
            req = data["request"]
            self.assertTrue(req["url"].startswith("https://"))
            self.assertIn("/ms/dyn/task", req["url"])
            self.assertTrue(req["request_tag"])
            self.assertGreater(len(base64.b64decode(req["body_b64"])), 0)
            step36_lines = [ln for ln in proc.stdout.splitlines() if ln.startswith("STEP1_V36=")]
            self.assertTrue(step36_lines, msg=f"Missing STEP1_V36 line in stdout:\n{proc.stdout}")
            data36 = json.loads(step36_lines[0][10:])
            self.assertTrue(data36["ok"])
            self.assertFalse(data36["done"])
            self.assertEqual(data36["step"], "/ms/dyn/task")
            req36 = data36["request"]
            self.assertTrue(req36["url"].startswith("https://"))
            self.assertIn("/ms/dyn/task", req36["url"])
            self.assertTrue(req36["request_tag"])
            self.assertGreater(len(base64.b64decode(req36["body_b64"])), 0)
            self.assertIn("CLEAN_AFTER_CLOSE=true", proc.stdout)
            self.assertEqual(list(Path(td).glob("hs_err*")), [])
            leftovers = [
                p.name
                for p in iso_tmp.iterdir()
                if p.name.startswith(("sdi-hs-", "jna", "nativelib-loader", "hs_err"))
            ]
            self.assertEqual(leftovers, [], msg=f"Temp files leaked after close: {leftovers}")

    def test_resolve_regional_host_routes_useast2_log_idc_to_log16_useast2a(self) -> None:
        from src.api_catalog import HOST_LOG_USEAST2A, resolve_regional_host

        self.assertEqual(resolve_regional_host(region="MX", store_idc="useast2b", host_type="log"), HOST_LOG_USEAST2A)
        self.assertEqual(resolve_regional_host(region="MX", store_idc="useast2a", host_type="log"), HOST_LOG_USEAST2A)

    def test_ws6_unidbg_cow_restore_preserves_tls_and_app_context_beyond_64_switches(self) -> None:
        jar_path = _UNIDBG_DIR / "app.jar"
        if not jar_path.is_file():
            self.skipTest("unidbg-signer/app.jar missing")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            src = Path(td) / "CowTlsStressProbe.java"
            src.write_text(
                """
import com.github.unidbg.Emulator;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import com.ide.tiktok.metasec.MetaSecEngine;
import com.ide.tiktok.metasec.NativeMemoryGuard;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Map;

public final class CowTlsStressProbe {
    private static long readU64(Emulator<?> emu, long addr) {
        return ByteBuffer.wrap(emu.getBackend().mem_read(addr, 8)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    public static void main(String[] args) throws Exception {
        MetaSecEngine eng = new MetaSecEngine(DeviceProfileConfig::loadDefault, "unicorn2");
        Field fEmu = MetaSecEngine.class.getDeclaredField("emulator");
        fEmu.setAccessible(true);
        Emulator<?> emu = (Emulator<?>) fEmu.get(eng);
        Field fGuard = MetaSecEngine.class.getDeclaredField("memoryGuard");
        fGuard.setAccessible(true);
        NativeMemoryGuard guard = (NativeMemoryGuard) fGuard.get(eng);
        long ctxAddr = eng.getModule().base + 0x1ffc60L;

        for (int i = 0; i < 75; i++) {
            boolean isA = (i % 2 == 1);
            DeviceProfileConfig p = DeviceProfileConfig.loadDefault();
            p.model = isA ? "Pixel 8" : "SM-S928B";
            p.brand = isA ? "google" : "Samsung";
            p.deviceId = (isA ? "774100000000000" : "774200000000000") + String.format("%04d", i);
            p.installId = (isA ? "774100000000001" : "774200000000001") + String.format("%04d", i);
            p.secDeviceToken = isA ? "1_MS_SEC_TOK_DEV_A_075_OK" : "1_MS_SEC_TOK_DEV_B_075_OK";
            if (i == 38) {
                eng.restoreCoWSnapshot();
            }
            eng.applyStatelessRequestProfile(p, p.deviceId, p.installId);
            Map<String, String> out = eng.sign(
                    "https://api16-normal-c-useast1a.tiktokv.com/aweme/v2/feed/?aid=1233&i=" + i,
                    new String[0]);
            if (i == 1 || i == 73 || i == 74) {
                System.out.println("CTX_" + i + "=" + readU64(emu, ctxAddr));
                System.out.println("GOBJ_" + i + "=" + guard.getGlobalObjectCount());
                System.out.println("ARGUS_" + i + "=" + out.getOrDefault("X-Argus", out.getOrDefault("x-argus", "")));
            }
        }
        Runtime.getRuntime().halt(0);
    }
}
""",
                encoding="utf-8",
            )
            comp = subprocess.run(
                ["javac", "--release", "21", "-encoding", "UTF-8", "-cp", str(jar_path), "-d", td, str(src)],
                capture_output=True,
                text=True,
            )
            if comp.returncode != 0:
                self.fail(f"javac failed:\n{comp.stderr}\n{comp.stdout}")
            proc = subprocess.run(
                ["java", f"-XX:ErrorFile={td}/hs_err.log", "-cp", f"{td};{jar_path}", "CowTlsStressProbe"],
                capture_output=True,
                text=True,
                timeout=120,
                cwd=td,
            )
            self.assertEqual(proc.returncode, 0, msg=f"java failed:\n{proc.stderr}\n{proc.stdout}")
            self.assertNotIn("Fatal: SDK not init", proc.stderr)
            self.assertNotIn("exit with code:", proc.stdout)
            vals: dict[str, str] = {}
            for line in proc.stdout.splitlines():
                if "=" in line and line.startswith(("CTX_", "GOBJ_", "ARGUS_")):
                    k, v = line.split("=", 1)
                    vals[k] = v.strip()
            self.assertNotEqual(int(vals["CTX_1"]), 0)
            self.assertNotEqual(int(vals["CTX_74"]), 0)
            self.assertLessEqual(int(vals["GOBJ_74"]), int(vals["GOBJ_1"]) + 2)
            pb_73 = decrypt_argus_protobuf(vals["ARGUS_73"])
            pb_74 = decrypt_argus_protobuf(vals["ARGUS_74"])
            self.assertEqual(pb_73[16][0][1], b"1_MS_SEC_TOK_DEV_A_075_OK")
            self.assertEqual(pb_74[16][0][1], b"1_MS_SEC_TOK_DEV_B_075_OK")
            self.assertEqual(decode_pb(pb_73[23][0][1])[1][0][1], b"Pixel 8")  # type: ignore[arg-type]
            self.assertEqual(decode_pb(pb_74[23][0][1])[1][0][1], b"SM-S928B")  # type: ignore[arg-type]

    def test_step1a_warm_session_reuse_avoids_rebootstrap_and_worker_pool_prefers_affine_worker(self) -> None:
        jar_path = _UNIDBG_DIR / "app.jar"
        if not jar_path.is_file():
            self.skipTest("unidbg-signer/app.jar not present")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            classes_dir = Path(td) / "classes"
            classes_dir.mkdir(parents=True, exist_ok=True)
            java_sources = [
                str(p)
                for p in (_UNIDBG_DIR / "src" / "main" / "java").rglob("*.java")
                if p.name not in ("Bootstrap.java", "SignTwice.java")
            ]
            probe = Path(td) / "Step1ASessionCacheProbe.java"
            probe.write_text(
                """
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ide.tiktok.metasec.DeviceProfileConfig;
import com.ide.tiktok.metasec.MetaSecEngine;
import com.ide.tiktok.metasec.MetaSecWorker;
import com.ide.tiktok.metasec.UnidbgWorkerPool;
import java.util.Map;

public class Step1ASessionCacheProbe {
    private static long num(Map<String, Object> m, String key) {
        Object v = m.get(key);
        return v instanceof Number n ? n.longValue() : -1L;
    }

    public static void main(String[] args) throws Exception {
        System.setProperty("metasec.backend", "unicorn2");
        ObjectMapper mapper = new ObjectMapper();
        DeviceProfileConfig devA1 = DeviceProfileConfig.fromJson(mapper.readTree(
            "{\\"deviceId\\":\\"7710009000000000001\\",\\"installId\\":\\"7720008000000000001\\","
            + "\\"model\\":\\"23127PN0CG\\",\\"appVersion\\":\\"36.5.4\\",\\"osRelease\\":\\"14\\",\\"sdkInt\\":34,"
            + "\\"secDeviceToken\\":\\"1_MS_STEP1A_A_111\\",\\"signSeq\\":12,\\"firstInstallTimeMs\\":1780000000000}"
        ));
        DeviceProfileConfig devA2 = DeviceProfileConfig.fromJson(mapper.readTree(
            "{\\"deviceId\\":\\"7710009000000000001\\",\\"installId\\":\\"7720008000000000001\\","
            + "\\"model\\":\\"23127PN0CG\\",\\"appVersion\\":\\"36.5.4\\",\\"osRelease\\":\\"14\\",\\"sdkInt\\":34,"
            + "\\"secDeviceToken\\":\\"1_MS_STEP1A_A_111\\",\\"signSeq\\":13,\\"firstInstallTimeMs\\":1780000000000}"
        ));
        DeviceProfileConfig devB = DeviceProfileConfig.fromJson(mapper.readTree(
            "{\\"deviceId\\":\\"7710009000123456789\\",\\"installId\\":\\"7720008000198765432\\","
            + "\\"model\\":\\"SM-S931B\\",\\"appVersion\\":\\"36.5.4\\",\\"osRelease\\":\\"15\\",\\"sdkInt\\":35,"
            + "\\"secDeviceToken\\":\\"\\",\\"signSeq\\":25,\\"firstInstallTimeMs\\":1782000000000}"
        ));
        try (MetaSecEngine eng = new MetaSecEngine(() -> DeviceProfileConfig.loadDefault(), "unicorn2")) {
            eng.applyStatelessRequestProfile(devA1, devA1.deviceId, devA1.installId);
            Map<String, String> r1 = eng.sign(
                "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=" + devA1.deviceId,
                new String[] { "cookie", "sessionid=aaa" }
            );
            eng.resetAfterRequest();
            Map<String, Object> t1 = eng.telemetrySnapshot();

            eng.applyStatelessRequestProfile(devA2, devA2.deviceId, devA2.installId);
            Map<String, String> r2 = eng.sign(
                "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=" + devA2.deviceId,
                new String[] { "cookie", "sessionid=aaa" }
            );
            eng.resetAfterRequest();
            Map<String, Object> t2 = eng.telemetrySnapshot();

            eng.applyStatelessRequestProfile(devB, devB.deviceId, devB.installId);
            Map<String, String> r3 = eng.sign(
                "https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233&device_id=" + devB.deviceId,
                new String[] { "cookie", "sessionid=bbb" }
            );
            Map<String, Object> t3 = eng.telemetrySnapshot();

            System.out.println("BOOT=" + num(t1, "bootstrap_count") + "," + num(t2, "bootstrap_count") + "," + num(t3, "bootstrap_count"));
            System.out.println("HITS=" + num(t1, "session_cache_hits") + "," + num(t2, "session_cache_hits") + "," + num(t3, "session_cache_hits"));
            System.out.println("COW=" + num(t1, "cow_memory_snapshot_restores") + "," + num(t2, "cow_memory_snapshot_restores") + "," + num(t3, "cow_memory_snapshot_restores"));
            System.out.println("ARGUS2=" + r2.getOrDefault("x-argus", r2.getOrDefault("X-Argus", "")));
            System.out.println("ARGUS3=" + r3.getOrDefault("x-argus", r3.getOrDefault("X-Argus", "")));
        }

        String keyA = MetaSecEngine.computeSessionIdentityKey(devA1);
        String keyB = MetaSecEngine.computeSessionIdentityKey(devB);
        UnidbgWorkerPool<MetaSecWorker> pool = new UnidbgWorkerPool<>(
                "aff-test",
                2,
                2,
                4000L,
                () -> new MetaSecEngine(() -> DeviceProfileConfig.loadDefault(), "unicorn2"),
                MetaSecWorker::resetAfterRequest,
                MetaSecWorker::getBoundSessionIdentityKey
        );
        MetaSecWorker wA = pool.borrowObject(keyA);
        wA.applyStatelessRequestProfile(devA1, devA1.deviceId, devA1.installId);
        wA.sign("https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233", new String[0]);
        pool.returnObject(wA);

        MetaSecWorker wB = pool.borrowObject(keyB);
        wB.applyStatelessRequestProfile(devB, devB.deviceId, devB.installId);
        wB.sign("https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233", new String[0]);
        pool.returnObject(wB);

        MetaSecWorker wA2 = pool.borrowObject(keyA);
        wA2.applyStatelessRequestProfile(devA2, devA2.deviceId, devA2.installId);
        wA2.sign("https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233", new String[0]);
        long hitsA = ((Number) wA2.telemetrySnapshot().get("session_cache_hits")).longValue();
        pool.returnObject(wA2);

        MetaSecWorker wB2 = pool.borrowObject(keyB);
        wB2.applyStatelessRequestProfile(devB, devB.deviceId, devB.installId);
        wB2.sign("https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233", new String[0]);
        long hitsB = ((Number) wB2.telemetrySnapshot().get("session_cache_hits")).longValue();
        pool.returnObject(wB2);

        System.out.println("POOL_HITS=" + hitsA + "," + hitsB);
        System.out.flush();
        Runtime.getRuntime().halt(0);
    }
}
""",
                encoding="utf-8",
            )
            comp = subprocess.run(
                ["javac", "--release", "21", "-encoding", "UTF-8", "-d", str(classes_dir), "-cp", str(jar_path), *java_sources, str(probe)],
                capture_output=True,
                text=True,
            )
            if comp.returncode != 0:
                self.fail(f"javac failed:\n{comp.stderr}\n{comp.stdout}")
            proc = subprocess.run(
                ["java", f"-XX:ErrorFile={td}/hs_err.log", "-cp", f"{classes_dir};{jar_path}", "Step1ASessionCacheProbe"],
                capture_output=True,
                text=True,
                timeout=120,
                cwd=td,
            )
            self.assertEqual(proc.returncode, 0, msg=f"java failed:\n{proc.stderr}\n{proc.stdout}")
            vals: dict[str, str] = {}
            for line in proc.stdout.splitlines():
                if "=" in line and line.startswith(("BOOT=", "HITS=", "COW=", "ARGUS2=", "ARGUS3=", "POOL_HITS=")):
                    k, v = line.split("=", 1)
                    vals[k] = v.strip()
            b1, b2, b3 = [int(x) for x in vals["BOOT"].split(",")]
            h1, h2, h3 = [int(x) for x in vals["HITS"].split(",")]
            c1, c2, c3 = [int(x) for x in vals["COW"].split(",")]
            self.assertEqual(b2, b1)
            self.assertEqual(b3, b2 + 1)
            self.assertGreaterEqual(h2, h1 + 1)
            self.assertEqual(h3, h2)
            self.assertEqual(c2, c1)
            self.assertGreater(c3, c2)
            pb2 = decrypt_argus_protobuf(vals["ARGUS2"])
            self.assertEqual(pb2[16][0][1], b"1_MS_STEP1A_A_111")
            self.assertEqual(int(decode_pb(pb2[15][0][1])[1][0][1]) >> 1, 13)  # type: ignore[arg-type]
            self.assertEqual(decode_pb(pb2[23][0][1])[1][0][1], b"23127PN0CG")  # type: ignore[arg-type]
            pb3 = decrypt_argus_protobuf(vals["ARGUS3"])
            self.assertEqual(pb3.get(16, [(2, b"")])[0][1], b"")
            self.assertEqual(decode_pb(pb3[23][0][1])[1][0][1], b"SM-S931B")  # type: ignore[arg-type]
            pa, pb = [int(x) for x in vals["POOL_HITS"].split(",")]
            self.assertGreaterEqual(pa, 1)
            self.assertGreaterEqual(pb, 1)

    def test_step1b_signserver_and_compose_enable_dynarmic_on_linux_with_windows_guard(self) -> None:
        sign_server_java = (_UNIDBG_DIR / "src" / "main" / "java" / "com" / "ide" / "tiktok" / "metasec" / "SignServer.java").read_text(encoding="utf-8")
        self.assertIn("resolveDefaultMetasecBackend", sign_server_java)
        self.assertIn('"unicorn2"', sign_server_java)
        self.assertIn('"dynarmic"', sign_server_java)
        deploy_dir = _REPO_ROOT.parent.parent / "TictokCloudServer" / "deploy"
        if deploy_dir.is_dir():
            for fname in ("docker-compose.yml", "docker-compose.win10-16g.yml"):
                txt = (deploy_dir / fname).read_text(encoding="utf-8")
                self.assertIn("${METASEC_BACKEND:-dynarmic}", txt, msg=f"{fname} should default METASEC_BACKEND=dynarmic")
            env_ex = (deploy_dir / ".env.example").read_text(encoding="utf-8")
            self.assertIn("METASEC_BACKEND=dynarmic", env_ex)
        mse_java = (_UNIDBG_DIR / "src" / "main" / "java" / "com" / "ide" / "tiktok" / "metasec" / "MetaSecEngine.java").read_text(encoding="utf-8")
        self.assertIn("hasSignHeadersPresent", mse_java)
        self.assertNotIn('!warmOut.containsKey("x-argus")', mse_java)
        self.assertIn("MAX_DYNARMIC_BOOTSTRAPS_BEFORE_RECYCLE", mse_java)

    def test_step1a_worker_pool_grows_dedicated_workers_on_miss_up_to_max_active(self) -> None:
        jar_path = _UNIDBG_DIR / "app.jar"
        if not jar_path.is_file():
            self.skipTest("unidbg-signer/app.jar not present")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            classes_dir = Path(td) / "classes"
            classes_dir.mkdir(parents=True, exist_ok=True)
            pool_src = _UNIDBG_DIR / "src" / "main" / "java" / "com" / "ide" / "tiktok" / "metasec" / "UnidbgWorkerPool.java"
            probe = Path(td) / "PoolGrowthProbe.java"
            probe.write_text(
                """
import com.ide.tiktok.metasec.UnidbgWorkerPool;
import java.util.concurrent.atomic.AtomicInteger;

public class PoolGrowthProbe {
    static final class DummyWorker implements AutoCloseable {
        String key = "";
        int switchCount = 0;
        void bind(String k) {
            if (!k.equals(this.key)) {
                this.switchCount++;
                this.key = k;
            }
        }
        public void close() {}
    }

    public static void main(String[] args) throws Exception {
        AtomicInteger created = new AtomicInteger(0);
        try (UnidbgWorkerPool<DummyWorker> pool = new UnidbgWorkerPool<>(
                "growth",
                1,
                3,
                2000L,
                () -> {
                    created.incrementAndGet();
                    return new DummyWorker();
                },
                w -> true,
                w -> w.key
        )) {
            for (int r = 0; r < 6; r++) {
                String k = "dev_" + (r % 3);
                DummyWorker w = pool.borrowObject(k);
                w.bind(k);
                pool.returnObject(w);
            }
            DummyWorker w0 = pool.borrowObject("dev_0");
            DummyWorker w1 = pool.borrowObject("dev_1");
            DummyWorker w2 = pool.borrowObject("dev_2");
            System.out.println("CREATED=" + created.get() + " SWITCHES=" + w0.switchCount + "," + w1.switchCount + "," + w2.switchCount);
            pool.returnObject(w0);
            pool.returnObject(w1);
            pool.returnObject(w2);
        }
    }
}
""",
                encoding="utf-8",
            )
            comp = subprocess.run(
                ["javac", "--release", "21", "-encoding", "UTF-8", "-d", str(classes_dir), str(pool_src), str(probe)],
                capture_output=True,
                text=True,
            )
            if comp.returncode != 0:
                self.fail(f"javac failed:\n{comp.stderr}\n{comp.stdout}")
            proc = subprocess.run(
                ["java", "-cp", str(classes_dir), "PoolGrowthProbe"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, msg=f"java failed:\n{proc.stderr}\n{proc.stdout}")
            self.assertIn("CREATED=3 SWITCHES=1,1,1", proc.stdout)

    def test_step1a_compute_session_identity_key_applies_top_level_ids(self) -> None:
        jar_path = _UNIDBG_DIR / "app.jar"
        if not jar_path.is_file():
            self.skipTest("unidbg-signer/app.jar not present")
        sign_server_src = (_UNIDBG_DIR / "src" / "main" / "java" / "com" / "ide" / "tiktok" / "metasec" / "SignServer.java").read_text(encoding="utf-8")
        self.assertIn("MetaSecEngine.computeSessionIdentityKey(", sign_server_src)
        self.assertNotIn("computeSessionIdentityKey(parsed.reqProfile)", sign_server_src)
        self.assertNotIn("computeSessionIdentityKey(reqProfile)", sign_server_src)
        self.assertNotIn("computeSessionIdentityKey(parsedItems.get(i).reqProfile)", sign_server_src)

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            classes_dir = Path(td) / "classes"
            classes_dir.mkdir(parents=True, exist_ok=True)
            java_sources = [
                str(p)
                for p in (_UNIDBG_DIR / "src" / "main" / "java").rglob("*.java")
                if p.name not in ("Bootstrap.java", "SignTwice.java")
            ]
            probe = Path(td) / "SessionKeyProbe.java"
            probe.write_text(
                "\n".join([
                    "import com.ide.tiktok.metasec.DeviceProfileConfig;",
                    "import com.ide.tiktok.metasec.MetaSecEngine;",
                    "public class SessionKeyProbe {",
                    "  public static void main(String[] args) {",
                    "    DeviceProfileConfig base = DeviceProfileConfig.loadDefault();",
                    "    DeviceProfileConfig expected = base.copy();",
                    "    expected.deviceId = \"7712260435706414602\";",
                    "    expected.installId = \"7712262302921492244\";",
                    "    String kMerged = MetaSecEngine.computeSessionIdentityKey(base, \"7712260435706414602\", \"7712262302921492244\");",
                    "    String kExp = MetaSecEngine.computeSessionIdentityKey(expected);",
                    "    if (!kMerged.equals(kExp)) { throw new AssertionError(kMerged + \" != \" + kExp); }",
                    "    System.out.println(\"KEY_MATCH=\" + kMerged);",
                    "  }",
                    "}",
                ]),
                encoding="utf-8",
            )
            comp = subprocess.run(
                ["javac", "--release", "21", "-encoding", "UTF-8", "-d", str(classes_dir), "-cp", str(jar_path), *java_sources, str(probe)],
                capture_output=True,
                text=True,
            )
            if comp.returncode != 0:
                self.fail(f"javac failed:\n{comp.stderr}\n{comp.stdout}")
            proc = subprocess.run(
                ["java", "-cp", f"{classes_dir};{jar_path}", "SessionKeyProbe"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, msg=f"java failed:\n{proc.stderr}\n{proc.stdout}")
            self.assertIn("KEY_MATCH=", proc.stdout)

    def test_step1e_signserver_batch_endpoint_groups_by_device_and_preserves_order(self) -> None:
        jar_path = _UNIDBG_DIR / "app.jar"
        if not jar_path.is_file():
            self.skipTest("unidbg-signer/app.jar not present")
        import socket
        import time
        import urllib.request

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            classes_dir = Path(td) / "classes"
            classes_dir.mkdir(parents=True, exist_ok=True)
            java_sources = [
                str(p)
                for p in (_UNIDBG_DIR / "src" / "main" / "java").rglob("*.java")
                if p.name not in ("Bootstrap.java", "SignTwice.java")
            ]
            comp = subprocess.run(
                ["javac", "--release", "21", "-encoding", "UTF-8", "-d", str(classes_dir), "-cp", str(jar_path), *java_sources],
                capture_output=True,
                text=True,
            )
            if comp.returncode != 0:
                self.fail(f"javac failed:\n{comp.stderr}\n{comp.stdout}")

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]

            env = {
                **os.environ,
                "METASEC_ALLOW_INSECURE_NO_SECRET": "true",
                "METASEC_BACKEND": "unicorn2",
                "ENCRYPTOR_BACKEND": "unicorn2",
            }
            proc = subprocess.Popen(
                [
                    "java",
                    "-Dmetasec.bind=127.0.0.1",
                    "-Dmetasec.backend=unicorn2",
                    "-Dmetasec.pool.minIdle=1",
                    "-Dmetasec.pool.maxActive=1",
                    "-Dmetasec.workerProcess=false",
                    "-cp",
                    f"{classes_dir};{jar_path}",
                    "com.ide.tiktok.metasec.SignServer",
                    str(port),
                ],
                cwd=td,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                health = None
                deadline = time.time() + 60.0
                while time.time() < deadline:
                    if proc.poll() is not None:
                        out = proc.stdout.read() if proc.stdout else ""
                        self.fail(f"SignServer exited early rc={proc.returncode}:\n{out}")
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2.0) as resp:
                            if resp.status == 200:
                                health = json.loads(resp.read().decode("utf-8"))
                                if health.get("ready"):
                                    break
                    except Exception:
                        time.sleep(0.5)
                self.assertIsNotNone(health, "SignServer /health did not become ready")
                self.assertTrue(health.get("ready"))
                self.assertTrue(health.get("batch"))
                self.assertEqual((health.get("worker_telemetry") or {}).get("backend_class"), "Unicorn2Backend")

                prof_a = {
                    "deviceId": "7710009000000000101",
                    "installId": "7720008000000000101",
                    "model": "23127PN0CG",
                    "appVersion": "48.4.2",
                    "osRelease": "14",
                    "sdkInt": 34,
                    "secDeviceToken": "1_MS_SEC_TOK_BATCH_111_OK",
                    "signSeq": 12,
                    "firstInstallTimeMs": 1780000000000,
                }
                prof_a2 = {**prof_a, "signSeq": 13}
                prof_b = {
                    "deviceId": "7710009000123456102",
                    "installId": "7720008000198765102",
                    "model": "SM-S931B",
                    "appVersion": "48.4.2",
                    "osRelease": "15",
                    "sdkInt": 35,
                    "secDeviceToken": "",
                    "signSeq": 25,
                    "firstInstallTimeMs": 1782000000000,
                }
                batch_payload = {
                    "items": [
                        {
                            "url": "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=" + prof_a["deviceId"],
                            "device_id": prof_a["deviceId"],
                            "iid": prof_a["installId"],
                            "device_profile": prof_a,
                            "headers": {"cookie": "sessionid=aaa"},
                        },
                        {
                            "url": "https://api16-normal-useast5.tiktokv.us/aweme/v1/feed/?aid=1233&device_id=" + prof_b["deviceId"],
                            "device_id": prof_b["deviceId"],
                            "iid": prof_b["installId"],
                            "device_profile": prof_b,
                            "headers": {"cookie": "sessionid=bbb"},
                        },
                        {
                            "url": "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/?aid=1233&device_id=" + prof_a2["deviceId"],
                            "device_id": prof_a2["deviceId"],
                            "iid": prof_a2["installId"],
                            "device_profile": prof_a2,
                            "headers": {"cookie": "sessionid=aaa"},
                        },
                    ]
                }
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/batch",
                    data=json.dumps(batch_payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=30.0) as resp:
                    self.assertEqual(resp.status, 200)
                    body = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(body.get("ok"))
                items = body["items"]
                self.assertEqual(len(items), 3)
                pb0 = decrypt_argus_protobuf(items[0]["result"]["x-argus"])
                pb1 = decrypt_argus_protobuf(items[1]["result"]["x-argus"])
                pb2 = decrypt_argus_protobuf(items[2]["result"]["x-argus"])
                self.assertIn(16, pb0, msg=f"pb0 keys={sorted(pb0.keys())} body0={items[0]}")
                self.assertEqual(pb0[16][0][1], b"1_MS_SEC_TOK_BATCH_111_OK")
                self.assertEqual(decode_pb(pb0[23][0][1])[1][0][1], b"23127PN0CG")  # type: ignore[arg-type]
                self.assertEqual(int(decode_pb(pb0[15][0][1])[1][0][1]) >> 1, 12)  # type: ignore[arg-type]
                self.assertEqual(pb1.get(16, [(2, b"")])[0][1], b"")
                self.assertEqual(decode_pb(pb1[23][0][1])[1][0][1], b"SM-S931B")  # type: ignore[arg-type]
                self.assertEqual(decode_pb(pb2[23][0][1])[1][0][1], b"23127PN0CG")  # type: ignore[arg-type]
                self.assertEqual(int(decode_pb(pb2[15][0][1])[1][0][1]) >> 1, 13)  # type: ignore[arg-type]
                self.assertIn(16, pb2, msg=f"pb2 keys={sorted(pb2.keys())} body2={items[2]}")
                self.assertEqual(pb2[16][0][1], b"1_MS_SEC_TOK_BATCH_111_OK")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    unittest.main()
