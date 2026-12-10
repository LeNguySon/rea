"""Warmup Orchestrator — Module 4 of Device Trust System.

Executes a staged warmup sequence to build TikTok device trust score
before performing sensitive actions (follow, like, comment, post).

Stages:
  0 → FRESH      just registered
  1 → REGISTERED log_settings + first_feed called (trust ≥ 30)
  2 → WARMED     7+ days old, heartbeat active, light interaction (trust ≥ 70)
  3 → TRUSTED    full API access permitted (trust ≥ 100)

Each stage has minimum trust requirement AND minimum time-in-stage.
Attempting a restricted action below required stage raises WarmupRequired.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .device_store import DeviceStore
    from .protocols import PersistedDevice
    from .risk_monitor import RiskMonitor

logger = logging.getLogger(__name__)


class WarmupRequired(Exception):
    """Raised when an action is attempted before the device is warmed up enough."""

    def __init__(self, action: str, required_stage: int, current_stage: int, trust: int) -> None:
        super().__init__(
            f"Action '{action}' requires warmup_stage>={required_stage} "
            f"(current={current_stage}, trust={trust}). "
            f"Run WarmupOrchestrator.advance() first."
        )
        self.action = action
        self.required_stage = required_stage
        self.current_stage = current_stage
        self.trust = trust


# Action → minimum warmup stage required
ACTION_STAGE_REQUIREMENTS: dict[str, int] = {
    # Stage 1 (REGISTERED) — basic read-only
    "log_settings":     1,
    "app_alert_check":  1,
    "feed":             1,
    # Stage 2 (WARMED) — light interactions
    "search":           2,
    "user_profile":     2,
    "like":             2,
    "follow":           2,
    "comment":          2,
    # Stage 3 (TRUSTED) — sensitive actions
    "post":             3,
    "dm":               3,
    "login":            3,
    "live":             3,
}

# Minimum seconds in stage before advancing (anti-rush heuristic)
STAGE_MIN_DURATION_S: dict[int, float] = {
    0: 30.0,          # 30 seconds after registration
    1: 72 * 3600.0,   # 72 hours (3 days) in REGISTERED
    2: 4 * 86400.0,   # 4 more days in WARMED before TRUSTED
}

# Trust thresholds to advance stage
STAGE_TRUST_THRESHOLDS: dict[int, int] = {
    0: 20,   # advance 0→1 when trust ≥ 20
    1: 60,   # advance 1→2 when trust ≥ 60
    2: 100,  # advance 2→3 when trust ≥ 100
}


def _sleep_jitter(base_s: float, pct: float = 0.30) -> float:
    """Return base ± pct% jitter (cryptographically safe)."""
    n = 10_000
    rand = secrets.randbelow(2 * n + 1) - n
    return max(1.0, base_s * (1 + pct * rand / n))


class WarmupOrchestrator:
    """Runs the multi-stage warmup for a device using TikTokSDK.

    Designed for async use but each step calls sync SDK methods via executor.
    """

    def __init__(
        self,
        sdk: object,       # TikTokSDK
        store: DeviceStore,
        risk_monitor: RiskMonitor,
    ) -> None:
        self._sdk = sdk
        self._store = store
        self._risk = risk_monitor

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def check_action(self, device_id: str, action: str) -> None:
        """Raise WarmupRequired if device is not ready for `action`."""
        required = ACTION_STAGE_REQUIREMENTS.get(action, 0)
        if required == 0:
            return
        dev = self._store.get(device_id)
        if dev is None:
            raise ValueError(f"Unknown device: {device_id}")
        if dev.warmup_stage < required:
            raise WarmupRequired(action, required, dev.warmup_stage, dev.trust_score)

    async def advance(self, device_id: str) -> int:
        """Run the next warmup stage step. Returns new warmup_stage."""
        dev = self._store.get(device_id)
        if dev is None:
            raise ValueError(f"Unknown device: {device_id}")

        stage = dev.warmup_stage
        logger.info("Warmup advance: device=%s current_stage=%d trust=%d",
                    device_id, stage, dev.trust_score)

        if stage == 0:
            return await self._stage0_to_1(device_id, dev)
        elif stage == 1:
            return await self._stage1_to_2(device_id, dev)
        elif stage == 2:
            return await self._stage2_to_3(device_id, dev)
        else:
            logger.info("Device=%s already at max warmup stage=3", device_id)
            return 3

    async def run_forever(self, device_id: str) -> None:
        """Drive warmup stages automatically until TRUSTED (stage 3)."""
        while True:
            dev = self._store.get(device_id)
            if dev is None or dev.warmup_stage >= 3:
                break
            new_stage = await self.advance(device_id)
            if new_stage == dev.warmup_stage:
                # Not ready to advance yet — wait and retry
                await asyncio.sleep(_sleep_jitter(3600.0))

    # ------------------------------------------------------------------
    # Stage implementations
    # ------------------------------------------------------------------

    async def _stage0_to_1(self, device_id: str, dev: PersistedDevice) -> int:
        """Stage 0 → 1: Call log_settings + first feed. Min 30s after registration."""
        since_reg = time.time() - dev.created_at
        if since_reg < STAGE_MIN_DURATION_S[0]:
            wait = STAGE_MIN_DURATION_S[0] - since_reg + _sleep_jitter(10)
            logger.info("Stage0: waiting %.1fs before first API calls", wait)
            await asyncio.sleep(wait)

        loop = asyncio.get_event_loop()

        # 1. log_settings
        await asyncio.sleep(_sleep_jitter(3.0))
        resp = await loop.run_in_executor(
            None, lambda: self._sdk.call("GET", "/service/2/log_settings/")
        )
        self._risk.check_response(resp, device_id, "/service/2/log_settings/")
        if resp.ok:
            self._risk.record_positive(device_id, "log_settings_ok")

        # 2. First feed
        await asyncio.sleep(_sleep_jitter(5.0))
        resp = await loop.run_in_executor(
            None, lambda: self._sdk.call("GET", "/aweme/v2/feed/")
        )
        self._risk.check_response(resp, device_id, "/aweme/v2/feed/")
        if resp.ok:
            self._risk.record_positive(device_id, "first_feed")

        new_trust = self._store.get_trust_score(device_id)
        new_stage = 1 if new_trust >= STAGE_TRUST_THRESHOLDS[0] else 0
        if new_stage == 1:
            self._store.update_trust(device_id, delta=0, event="stage_1", warmup_stage=1)
            logger.info("Device=%s advanced to stage 1 (trust=%d)", device_id, new_trust)
        return new_stage

    async def _stage1_to_2(self, device_id: str, dev: PersistedDevice) -> int:
        """Stage 1 → 2: Needs 72h in stage + trust ≥ 60."""
        stage_1_start = dev.created_at  # approximation; could use first_feed_at
        time_in_stage = time.time() - stage_1_start
        min_time = STAGE_MIN_DURATION_S[1]

        if time_in_stage < min_time:
            remaining = min_time - time_in_stage
            logger.info(
                "Stage1: device=%s needs %.1f more hours before stage 2",
                device_id, remaining / 3600,
            )
            return 1  # caller will sleep and retry

        new_trust = self._store.get_trust_score(device_id)
        if new_trust < STAGE_TRUST_THRESHOLDS[1]:
            logger.info("Stage1: trust=%d < %d, not ready for stage 2",
                        new_trust, STAGE_TRUST_THRESHOLDS[1])
            return 1

        self._store.update_trust(device_id, delta=0, event="stage_2", warmup_stage=2)
        logger.info("Device=%s advanced to stage 2 WARMED (trust=%d)", device_id, new_trust)
        return 2

    async def _stage2_to_3(self, device_id: str, dev: PersistedDevice) -> int:
        """Stage 2 → 3: Needs 4 more days + trust ≥ 100."""
        # Use first_feed_at as stage-2 start if available
        stage_start = dev.first_feed_at if dev.first_feed_at else dev.created_at
        time_in_stage = time.time() - stage_start
        min_time = STAGE_MIN_DURATION_S[2]

        if time_in_stage < min_time:
            remaining = min_time - time_in_stage
            logger.info(
                "Stage2: device=%s needs %.1f more days before TRUSTED",
                device_id, remaining / 86400,
            )
            return 2

        new_trust = self._store.get_trust_score(device_id)
        if new_trust < STAGE_TRUST_THRESHOLDS[2]:
            logger.info("Stage2: trust=%d < %d, not ready for TRUSTED",
                        new_trust, STAGE_TRUST_THRESHOLDS[2])
            return 2

        self._store.update_trust(device_id, delta=0, event="stage_3", warmup_stage=3)
        logger.info("Device=%s advanced to stage 3 TRUSTED (trust=%d)", device_id, new_trust)
        return 3
