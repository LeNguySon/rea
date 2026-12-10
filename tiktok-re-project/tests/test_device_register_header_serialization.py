from __future__ import annotations

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from src.client import TikTokClient
from src.device_register import TikTokDeviceRegistrar, generate_realistic_device


class DeviceRegisterHeaderSerializationTests(unittest.TestCase):
    def test_register_device_and_app_alert_check_serialize_headers_without_name_error(self) -> None:
        responses = [
            {
                "device_id": 7440500926900413955,
                "device_id_str": "7440500926900413955",
                "install_id": 7440502794115491597,
                "install_id_str": "7440502794115491597",
                "new_user": 1,
            },
            {"status_code": 0, "message": "success"},
        ]
        captured_requests: list[dict[str, object]] = []
        client = TikTokClient(use_unidbg=False, fallback_python=True)

        def fake_execute(req: dict[str, object]) -> SimpleNamespace:
            captured_requests.append(req)
            payload = responses.pop(0)
            return SimpleNamespace(
                status_code=200,
                headers={"content-type": "application/json"},
                body=json.dumps(payload).encode("utf-8"),
                json_data=payload,
            )

        registrar = TikTokDeviceRegistrar(client=client, use_unidbg=False, fallback_python=True)
        profile = generate_realistic_device(region="MX", seed="header-serialization-test")
        sig_stub = {
            "X-Argus": "test-argus",
            "X-Ladon": "test-ladon",
            "X-Gorgon": "test-gorgon",
            "X-Khronos": "1733000000",
        }
        with (
            patch.object(client, "execute", side_effect=fake_execute),
            patch("src.device_register.sign_request", return_value=sig_stub),
        ):
            res = registrar.register_device(profile, activate=True, encrypt_body=False)

        self.assertEqual(res.device_id, "7440500926900413955")
        self.assertEqual(res.install_id, "7440502794115491597")
        self.assertEqual(len(captured_requests), 2)
        for req in captured_requests:
            self.assertIsInstance(req["headers"], dict)


if __name__ == "__main__":
    unittest.main()
