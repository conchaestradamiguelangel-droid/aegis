"""Exercise the live wiring with a temporary log and mocked operator transport."""

import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from core.aegis import AegisSystem
from core.coordinated_alert_log import CoordinatedAlertLog
from core.observation_outbox import ObservationOutbox
from core.observation_inbox import ObservationInbox
from core.persistence import CheckpointManager
from integrations import telegram_alerts
from layers import detector


class OperationalAlerts(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.state = Path(self.enterContext(TemporaryDirectory()))
        self.clock = SimpleNamespace(now=100.0)
        clock = SimpleNamespace(monotonic=lambda: self.clock.now)
        self.enterContext(patch.object(detector, "time", clock))
        self.enterContext(patch.object(telegram_alerts, "time", clock))
        self.system = self.new_system()

    def new_system(self, notify=True):
        system = AegisSystem.__new__(AegisSystem)
        system.detector = detector.AegisDetector()
        system._persistence = CheckpointManager(self.state)
        system._coordinated_alerts = CoordinatedAlertLog(system._persistence.logs_dir, clock=lambda: self.clock.now)
        self.addCleanup(system._coordinated_alerts.close)
        system._webhook = system._syslog = None
        for name in ("minefield", "forensic", "shield", "lockdown", "amtd", "bubble", "learning", "twin", "surface"):
            setattr(system, name, Mock())
        system._enlil = Mock()
        system._on_detection_jump = AsyncMock()
        system._on_detection_lockdown = AsyncMock()
        system._telegram = None
        if notify:
            system._telegram = telegram_alerts.TelegramAlerter(telegram_alerts.AlertConfig("fixture", "fixture"))
            system._telegram.deliver_observation = AsyncMock(return_value=42)
        system._observation_outbox = ObservationOutbox(system._persistence.logs_dir / "outbox.sqlite3",
                                                      system._telegram.deliver_observation if notify else None,
                                                      clock=lambda: self.clock.now)
        system._observation_inbox = ObservationInbox(system._coordinated_alerts, system._observation_outbox,
                                                    notify=notify, clock=lambda: self.clock.now)
        system._connect_layers()
        self.block_ip = Mock()
        system.detector.register_jump_callback(self.block_ip)
        system.detector.register_lockdown_callback(self.block_ip)
        return system

    async def asyncSetUp(self):
        async def inline(executor, fn, *args):
            return fn(*args)

        self.enterContext(patch.object(asyncio.get_running_loop(), "run_in_executor", side_effect=inline))
        self.enterContext(patch.object(telegram_alerts.urllib.request, "urlopen", side_effect=AssertionError("unexpected HTTP")))

    async def event(self, at, ip, path):
        self.clock.now = 100.0 + at
        await self.system.detector.register_network_event(ip, 8080, path)
        if self.system._observation_inbox.items:
            await self.system._observation_inbox.drain_once()

    async def overlap(self, path="/health", start=0, sources=("192.0.2.10", "198.51.100.20")):
        first, second = sources
        for step, ip in ((0, first), (0.2, second), (0.8, first), (1.0, second)):
            await self.event(start + step, ip, path)

    def records(self):
        self.assertTrue(self.system._coordinated_alerts.flush())
        log = self.system._coordinated_alerts.path
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]

    async def assert_observation_only(self):
        self.system._on_detection_jump.assert_not_awaited()
        self.system._on_detection_lockdown.assert_not_awaited()
        self.system.lockdown.execute.assert_not_called()
        self.system.bubble.open_session.assert_not_called()
        self.system._enlil.on_threat_detected.assert_not_called()
        self.block_ip.assert_not_called()
        rows = self.records()
        entry = rows[-1]
        self.assertEqual(entry["type"], "COORDINATED")
        self.assertEqual(entry["status"], "needs_review")
        self.assertEqual(entry["count"], 1)
        self.assertEqual(sum("origin" in row for row in rows), 2)
        self.system.forensic.on_detection_event.assert_called_once()
        self.system._telegram.deliver_observation.assert_not_awaited()
        self.clock.now = 120.0
        await self.system._observation_outbox.tick()
        self.system._telegram.deliver_observation.assert_awaited_once()
        self.assertEqual(rows[0]["sample"], self.system._telegram.deliver_observation.await_args.args[0]["sample"])

    async def test_benign_monitor_overlap_is_visible_without_containment(self):
        with self.assertNoLogs("aegis.detector", level="WARNING"):
            await self.overlap()
        await self.assert_observation_only()

    async def test_simulated_distributed_activity_is_visible_without_containment(self):
        await self.overlap(path="/fixture-target")
        await self.assert_observation_only()

    async def test_independent_detection_still_requests_containment(self):
        await self.overlap()
        await self.event(1.3, "198.51.100.20", "/fixture-one")
        await self.event(1.6, "198.51.100.20", "/fixture-two")
        self.system._on_detection_jump.assert_not_awaited()
        self.system._on_detection_lockdown.assert_awaited_once()
        self.assertEqual(self.system._on_detection_lockdown.await_args.args[0].detection_type.value, "RECON_PATTERN")

    async def test_two_observed_incidents_in_same_minute_each_reach_outbox(self):
        await self.overlap()
        await self.overlap(start=6, sources=("203.0.113.1", "203.0.113.2"))
        with self.system._observation_outbox._db() as db:
            rows = db.execute("SELECT sample, state, count FROM notices").fetchall()
        references = {row["sample"] for row in rows}
        self.assertEqual(len(references), 2)
        self.assertTrue(all(row["state"] == "PENDING" and row["count"] == 1 for row in rows))
        self.assertEqual(references, {row["sample"] for row in self.records() if "sample" in row})
        self.block_ip.assert_not_called()
        self.system._enlil.on_threat_detected.assert_not_called()

    async def test_repeated_alerts_count_even_on_send_failure(self):
        self.system._telegram.deliver_observation.return_value = None
        await self.overlap()
        await self.event(1.2, "198.51.100.20", "/health")
        await self.event(1.4, "198.51.100.20", "/health")
        self.assertEqual(self.records()[-1]["count"], 3)
        self.clock.now = 120.0
        await self.system._observation_outbox.tick()
        self.system._telegram.deliver_observation.assert_awaited_once()
        self.assertEqual(self.system._telegram.deliver_observation.await_args.args[0]["count"], 3)
        await self.overlap(start=61)
        self.assertEqual(len({row["window"] for row in self.records()}), 2)

    async def test_simulated_restart_keeps_records_without_notifier(self):
        await self.overlap()
        before = self.records()
        self.assertTrue(self.system._coordinated_alerts.close())
        self.system = self.new_system(notify=False)
        self.assertEqual(self.records(), before)
        await self.overlap(start=10)
        self.assertEqual(self.records()[:-1], before)
        self.assertEqual(self.records()[-1]["count"], 2)

    async def test_journal_failure_keeps_detector_and_operator_running(self):
        with self.assertLogs("core.coordinated_alert_log", "ERROR"):
            with patch.object(self.system._coordinated_alerts, "_write", side_effect=OSError("fixture failure")):
                await self.overlap()
        self.assertEqual(self.system._coordinated_alerts.persisted_count, 0)
        self.clock.now = 120.0
        await self.system._observation_outbox.tick()
        self.system._telegram.deliver_observation.assert_awaited_once()
        self.system._on_detection_jump.assert_not_awaited()
        self.system._on_detection_lockdown.assert_not_awaited()
