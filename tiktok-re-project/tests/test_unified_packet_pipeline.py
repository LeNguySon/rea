from unittest.mock import patch

import pytest

from src.client import TikTokClient
from src.device_register import TikTokDeviceRegistrar, generate_realistic_device
from src.remote_mobile_signer import REMOTE_MOBILE_SIGNER, resolve_cloud_sign_mode
from src.transport_pipeline import CurlCffiCronetTransport


def test_client_prepare_request_unifies_region_os_api_mode_and_cronet_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TIKTOK_CLOUD_SIGN_URL", "https://api.tikbetahub.com/v1/mobile")
    monkeypatch.setenv("TIKTOK_CLOUD_LEASE_TOKEN", "TUPCL1.test.lease")
    monkeypatch.setenv("TIKTOK_CLOUD_ONLY", "1")
    prof = generate_realistic_device(region="VN", seed="unified-client-test")
    client = TikTokClient(use_unidbg=False, fallback_python=False)
    client.device_id = "7411111111111111111"
    client.iid = "7411111111111111112"
    client.profile = prof

    captured_tt: list[dict] = []
    captured_sign: list[dict] = []

    def fake_tt(payload: bytes, *, os_api: int = 33, **_kw) -> bytes:
        captured_tt.append({"os_api": os_api, "len": len(payload)})
        return b"tc\x05\x10" + payload

    def fake_sign(*_a, **kw) -> dict[str, str]:
        captured_sign.append(
            {
                "mode": kw.get("mode"),
                "coldStartSec": (kw.get("device_profile") or {}).get("coldStartSec"),
            }
        )
        return {"x-argus": "a", "x-gorgon": "g", "x-ladon": "l", "x-khronos": str(kw.get("timestamp", 0))}

    with (
        patch.object(REMOTE_MOBILE_SIGNER, "ttencrypt", side_effect=fake_tt),
        patch.object(REMOTE_MOBILE_SIGNER, "sign_http", side_effect=fake_sign),
    ):
        pkt = client.prepare_request(
            "POST",
            "https://api22-normal-c-alisg.tiktokv.com/aweme/v1/discover/search/",
            body=b"keyword=test",
            encrypt_body=True,
        )

    hdrs = pkt["headers"]
    assert hdrs["x-tt-store-region"] == prof.region.lower()
    assert "x-net-info" in hdrs
    assert "x-tt-network-quality" in hdrs
    assert "x-tt-trace-id" in hdrs
    assert captured_tt and captured_tt[0]["os_api"] == prof.os_api
    assert captured_sign and captured_sign[0]["mode"] == resolve_cloud_sign_mode("/aweme/v1/discover/search/")
    assert int(captured_sign[0]["coldStartSec"] or 0) > 0


def test_register_device_uses_resolve_cloud_sign_mode_under_cloud_thin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TIKTOK_CLOUD_SIGN_URL", "https://api.tikbetahub.com/v1/mobile")
    monkeypatch.setenv("TIKTOK_CLOUD_LEASE_TOKEN", "TUPCL1.test.lease")
    monkeypatch.setenv("TIKTOK_CLOUD_ONLY", "1")
    prof = generate_realistic_device(region="VN", seed="unified-register-test")
    client = TikTokClient(use_unidbg=False, fallback_python=False)
    registrar = TikTokDeviceRegistrar(client=client, use_unidbg=False, fallback_python=False)

    captured_sign: list[dict] = []

    def fake_tt(payload: bytes, *, os_api: int = 33, **_kw) -> bytes:
        return b"tc\x05\x10" + payload

    def fake_sign(*_a, **kw) -> dict[str, str]:
        captured_sign.append({"mode": kw.get("mode")})
        return {"x-argus": "a", "x-gorgon": "g", "x-ladon": "l", "x-khronos": "1798167295"}

    with (
        patch.object(REMOTE_MOBILE_SIGNER, "ttencrypt", side_effect=fake_tt),
        patch.object(REMOTE_MOBILE_SIGNER, "sign_http", side_effect=fake_sign),
    ):
        registrar.prepare_register_request(prof, encrypt_body=True)

    assert captured_sign and captured_sign[0]["mode"] == resolve_cloud_sign_mode("/service/2/device_register/")


def test_curl_cffi_transport_fails_closed_instead_of_urllib_fallback_under_proxy() -> None:
    transport = CurlCffiCronetTransport(proxy_url="socks5h://user:pass@127.0.0.1:1080", fallback_transport=None)
    transport._cffi_session = None
    with pytest.raises(RuntimeError, match="StandardUrllibTransport"):
        transport.send("GET", "https://api16-normal-c-alisg.tiktokv.com/aweme/v1/feed/", headers={})
