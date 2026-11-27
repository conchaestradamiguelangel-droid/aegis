"""Bounded, nonblocking handoff from the detector to the observation workers."""

import asyncio
from collections import deque
import logging
from types import SimpleNamespace
import time

logger = logging.getLogger(__name__)


class ObservationInbox:
    LIMIT = 1024
    BATCH = 64

    def __init__(self, journal, outbox, *, notify, clock=time.time):
        self.journal = journal
        self.outbox = outbox
        self.notify = notify
        self.clock = clock
        self.items = deque()
        self.in_flight_window = None
        self.lost = 0
        self._unreported = 0
        self._window = 0
        self._wake = asyncio.Event()
        self._stopped = False
        self._task = None
        self.outbox.delivery_cutoff = self._delivery_cutoff

    def offer(self, detection):
        if self._stopped or len(self.items) >= self.LIMIT:
            self.lost += 1
            self._unreported += 1
            if self.lost % 256 == 1:
                logger.error("[AEGIS.OUTBOX] Observation inbox rejected %d alerts; not persisted", self.lost)
            self._wake.set()
            return False
        self._window = max(self._window, int(self.clock() // 60) * 60)
        # Drop the potentially large per-profile evidence map. The forensic path
        # retains it. The journal gets bounded origin and indicator references.
        limit = self.outbox.ORIGIN_LIMIT
        observation = SimpleNamespace(
            detection_id=detection.detection_id[:32], detection_type=detection.detection_type,
            source_ips=tuple(detection.source_ips[:limit]), origins_complete=len(detection.source_ips) <= limit,
            indicators=tuple(value[:96] for value in detection.indicators[:12]
                             if isinstance(value, str) and not value.startswith("IPs: ")
                             and "IPs distintas activas en ventana" not in value),
        )
        self.items.append((observation, self._window))
        self._wake.set()
        return True

    def _delivery_cutoff(self):
        if self.in_flight_window is not None:
            return min(self.clock(), self.in_flight_window)
        return min(self.clock(), self.items[0][1]) if self.items else self.clock()

    def _write_journal(self, batch):
        for observation, window in batch:
            self.journal.observe(observation, observed_at=window)

    async def drain_once(self):
        batch = [self.items.popleft() for _ in range(min(self.BATCH, len(self.items)))]
        if batch:
            self.in_flight_window = batch[0][1]
        lost, self._unreported = self._unreported, 0
        try:
            if batch:
                await self.outbox._io(self._write_journal, batch)
        except (OSError, ValueError) as exc:
            logger.error("[AEGIS.OUTBOX] Journal batch failed: %s", type(exc).__name__)
        try:
            await self.outbox.submit_batch(batch if self.notify else [], ingress_lost=lost)
        finally:
            self.in_flight_window = None

    async def _loop(self):
        while not self._stopped or self.items or self._unreported:
            if self.items or self._unreported:
                await self.drain_once()
                continue
            self._wake.clear()
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=5)
            except TimeoutError:
                await self.outbox._io(self.journal.flush)
                await self.outbox.submit_batch([])

    def start(self):
        if self._task is None:
            self._stopped = False
            self._task = asyncio.create_task(self._loop(), name="aegis.observation_inbox")

    async def close(self):
        self._stopped = True
        self._wake.set()
        if self._task is not None:
            await self._task
            self._task = None
        else:
            while self.items or self._unreported:
                await self.drain_once()
        await self.outbox._io(self.journal.close)
        await self.outbox.submit_batch([])
