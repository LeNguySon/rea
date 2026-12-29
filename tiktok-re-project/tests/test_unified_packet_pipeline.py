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


def test_import_browser_cookie_auto_detects_proxy_country_when_omitted(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    import src.sdk as sdk_mod
    from src.proxy_manager import MobileCarrierProxySynchronizer

    captured: dict[str, str] = {}

    class FakeRes:
        success = True
        def to_dict(self) -> dict:
            return {"success": True, "session_origin": "web_elevated"}

    class FakeSdk:
        device_id = ""
        def convert_browser_cookies_to_mobile_session(self, raw_cookie: str, **kw) -> FakeRes:
            captured["country_code"] = str(kw.get("country_code") or "")
            return FakeRes()

    def fake_from_store(region: str = "US", **_kw) -> FakeSdk:
        captured["from_store_region"] = region
        return FakeSdk()

    monkeypatch.setattr(MobileCarrierProxySynchronizer, "probe_proxy_geo_live", classmethod(lambda cls, _p, timeout=8.0: {"country": "MX", "timezone": "America/Mexico_City"}))
    monkeypatch.setattr(sdk_mod.TikTokSDK, "from_store", classmethod(lambda cls, region="US", **kw: fake_from_store(region=region, **kw)))

    rc = sdk_mod.main([
        "--db", str(tmp_path / "ds.sqlite"),
        "import-browser-cookie",
        "--cookie", "sessionid=82ec559cb77b03681c64ab4d08fc94ce",
        "--proxy", "http://u:p@185.48.55.15:6491",
        "--register-live",
        "--live",
    ])
    assert rc == 0
    assert captured["from_store_region"] == "MX"
    assert captured["country_code"].upper() == "MX"


def test_curl_cffi_cronet_transport_applies_4842_quic_profile() -> None:
    transport = CurlCffiCronetTransport(http_version="v3", fallback_transport=None)
    spec = transport.wire_fingerprint_spec()
    assert spec.get("quic_ja4") == "q13d0310h3_55b375c5d22e_cd85d2d88918"
    assert "initial_max_data=15728640" in str(spec.get("quic_transport_parameters", "")) or "4:15728640" in str(spec.get("quic_transport_parameters", ""))
    assert transport.has_native_curl_cffi
