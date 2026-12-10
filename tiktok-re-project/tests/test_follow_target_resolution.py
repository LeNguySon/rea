import argparse
import io
import json
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from src import legacy_cli_compat


class TestFollowTargetResolution(unittest.TestCase):
    def _run_follow_cli(self, sdk_mock: MagicMock, target: str) -> tuple[int, dict]:
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd", required=True)
        legacy_cli_compat.register_legacy_cli_subparsers(sub)
        args = parser.parse_args(
            [
                "tiktok-interact",
                "follow",
                "--target",
                target,
                "--json",
            ]
        )
        buf = io.StringIO()
        with (
            patch.object(legacy_cli_compat, "_resolve_sdk_for_args", return_value=sdk_mock),
            redirect_stdout(buf),
        ):
            rc = legacy_cli_compat.dispatch_legacy_cli_command(args)
        return rc, json.loads(buf.getvalue())

    def test_follow_resolves_handle_via_mobile_search_users_even_when_web_mirror_empty(self) -> None:
        sdk = MagicMock()
        sdk.packet_pipeline.sec_uid_cache = {}
        sdk.call_catalog.return_value = SimpleNamespace(
            status_code=200,
            json_data={
                "status_code": 0,
                "user_list": [
                    {"user_info": {"unique_id": "other_user", "uid": "111", "sec_uid": "MS4w_other"}},
                    {"user_info": {"unique_id": "charlidamelio", "uid": "5831967", "sec_uid": "MS4w_charli"}},
                ],
            },
        )
        sdk.follow_user.return_value = SimpleNamespace(
            status_code=200,
            json_data={"status_code": 0, "follow_status": 1},
            error="",
        )

        rc, out = self._run_follow_cli(sdk, "https://www.tiktok.com/@charlidamelio")
        self.assertEqual(rc, 0)
        self.assertTrue(out["success"])
        sdk.follow_user.assert_called_once_with(
            user_id="5831967",
            sec_user_id="MS4w_charli",
            follow_type=1,
            enter_from="others_homepage",
        )
        sdk.call_web_mirror.assert_not_called()

    def test_follow_falls_back_to_search_videos_author_then_web_mirror(self) -> None:
        sdk = MagicMock()
        sdk.packet_pipeline.sec_uid_cache = {}
        sdk.call_catalog.side_effect = [
            SimpleNamespace(status_code=200, json_data={"status_code": 0, "user_list": []}),
            SimpleNamespace(
                status_code=200,
                json_data={
                    "status_code": 0,
                    "search_item_list": [
                        {
                            "aweme_info": {
                                "author": {
                                    "unique_id": "ray1g0f1204",
                                    "uid": "7100001",
                                    "sec_uid": "MS4w_ray",
                                }
                            }
                        }
                    ],
                },
            ),
        ]
        sdk.follow_user.return_value = SimpleNamespace(
            status_code=200,
            json_data={"status_code": 0, "follow_status": 1},
            error="",
        )

        rc, out = self._run_follow_cli(sdk, "@ray1g0f1204")
        self.assertEqual(rc, 0)
        self.assertTrue(out["success"])
        sdk.follow_user.assert_called_once_with(
            user_id="7100001",
            sec_user_id="MS4w_ray",
            follow_type=1,
            enter_from="others_homepage",
        )


if __name__ == "__main__":
    unittest.main()
