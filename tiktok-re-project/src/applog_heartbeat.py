"""AppLog Heartbeat Service — Module 3 of Device Trust System.

Keeps a registered device "alive" by sending periodic heartbeat calls.
TikTok expects active devices to call /service/2/app_alert_check/ and
/service/2/log_settings/ at regular intervals. Silent devices are suspicious.

Interval: 300s ± 20% jitter (matches MuMu live capture pattern).
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .device_store import DeviceStore
    from .protocols import ApiResponse
    from .risk_monitor import RiskMonitor

logger = logging.getLogger(__name__)

HEARTBEAT_INTERVAL_S = 300       # 5 minutes base interval (MuMu-verified)
HEARTBEAT_JITTER_PCT = 0.20      # ±20% random jitter
MAX_CONSECUTIVE_FAILURES = 5     # Pause heartbeat after N failures


def _jitter_sleep(base_s: float) -> float:
    """Return base_s ± HEARTBEAT_JITTER_PCT using cryptographic randomness."""
    n = 10_000
    rand = secrets.randbelow(2 * n + 1) - n  # [-n, n]
    return max(60.0, base_s * (1 + HEARTBEAT_JITTER_PCT * rand / n))


class AppLogHeartbeat:
    """Async heartbeat runner for a single registered device.

    Usage::

        heartbeat = AppLogHeartbeat(sdk, store, risk_monitor)
        # run as background task:
        task = asyncio.create_task(heartbeat.run(device_id))
        # to stop gracefully:
        heartbeat.stop(device_id)
    """

    def __init__(
        self,
        sdk: object,  # TikTokSDK — avoid circular import
        store: DeviceStore,
        risk_monitor: RiskMonitor,
    ) -> None:
        self._sdk = sdk
        self._store = store
        self._risk = risk_monitor
        self._stop_flags: dict[str, bool] = {}

    def stop(self, device_id: str) -> None:
        """Signal the heartbeat loop for this device to exit after current sleep."""
        self._stop_flags[device_id] = True

    async def run(self, device_id: str) -> None:
        """Coroutine: send heartbeat every ~5 min until stop() is called."""
        self._stop_flags[device_id] = False
        failures = 0
        logger.info("Heartbeat started for device=%s", device_id)

        while not self._stop_flags.get(device_id, False):
            sleep_s = _jitter_sleep(HEARTBEAT_INTERVAL_S)
            logger.debug("Heartbeat sleeping %.1fs for device=%s", sleep_s, device_id)
            await asyncio.sleep(sleep_s)

            if self._stop_flags.get(device_id):
                break

            try:
                await self._send_heartbeat(device_id)
                failures = 0
                self._risk.record_positive(device_id, "heartbeat")
            except Exception as exc:
                failures += 1
                logger.warning(
                    "Heartbeat failed (%d/%d) device=%s: %s",
                    failures, MAX_CONSECUTIVE_FAILURES, device_id, exc,
                )
                if failures >= MAX_CONSECUTIVE_FAILURES:
                    logger.error(
                        "Heartbeat paused after %d consecutive failures for device=%s",
                        failures, device_id,
                    )
                    self._store.set_status(device_id, "paused")
                    break

        logger.info("Heartbeat stopped for device=%s", device_id)
        self._stop_flags.pop(device_id, None)

    async def _send_heartbeat(self, device_id: str) -> None:
        """Send app_alert_check — the lightest keep-alive endpoint."""
        dev = self._store.get(device_id)
        if dev is None:
            raise ValueError(f"Device not found: {device_id}")

        # TikTokSDK.call() is sync; run in executor to avoid blocking loop
        loop = asyncio.get_event_loop()
        resp: ApiResponse = await loop.run_in_executor(
            None,
            lambda: self._sdk.call(  # type: ignore[attr-defined]
                "GET",
                "/service/2/app_alert_check/",
            ),
        )
        self._risk.check_response(resp, device_id, endpoint="/service/2/app_alert_check/")
        logger.debug(
            "Heartbeat ok device=%s status=%d trust=%d",
            device_id, resp.status_code, self._store.get_trust_score(device_id),
        )
