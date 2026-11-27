import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

from core.aegis import AegisSystem
from core.observation_outbox import ObservationOutbox
from integrations import telegram_alerts
from layers import detector


def sample(sequence, sources):
    return SimpleNamespace(detection_id=f"sample-{sequence}", source_ips=sources, indicators=("fixture",),
                           detection_type=detector.DetectionType.COORDINATED)


def client_load():
    """30 fixture clients, 5915 observations over ten UTC minutes."""
    clients = [f"192.0.2.{i}" for i in range(1, 31)]
    for minute in range(10):
        count = 592 if minute < 5 else 591
        for index in range(count):
            # 30 distinct overlapping cohorts per minute, with repeated observations.
            yield sample(f"{minute}-{index}", [clients[index % 30], clients[(index + 1) % 30]]), 600 + minute * 60


async def detector_burst(module, alert_callback):
    engine = module.AegisDetector()
    engine.register_alert_callback(alert_callback)
    requested = Mock()
    engine.register_lockdown_callback(requested)
    benign = [f"2001:db8::{n:x}" for n in range(1, 800)]
    independent = "2001:db8:1::1"
    clock = SimpleNamespace(now=100.0)
    with patch.object(module, "time", SimpleNamespace(monotonic=lambda: clock.now)):
        for ip in benign:
            engine._active._get_profile(ip).add_event("fixture", "/health", 8080)
        profile = engine._active._get_profile(independent)
        for port in (8001, 8002):
            profile.add_event("fixture", "", port)
        clock.now += 10
        tasks = [asyncio.create_task(engine.register_network_event(ip, 8080, "/health")) for ip in benign]
        tasks.append(asyncio.create_task(engine.register_network_event(independent, 8003, "")))
        await asyncio.sleep(0)
    return engine, requested, tasks


class ObservationPressureTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.clock = 600.0
        self.outbox = ObservationOutbox(root / "notices.sqlite3", AsyncMock(return_value=42), clock=lambda: self.clock)

        async def inline(fn, *args):
            return fn(*args)

        self.outbox._io = inline

    async def test_30_clients_produce_at_most_60_notices_with_all_counts(self):
        observations = list(client_load())
        self.assertEqual(len(observations), 5915)
        for start in range(0, len(observations), 64):
            accepted = await self.outbox.submit_batch(observations[start:start + 64])
            self.assertNotIn(None, accepted)
        with self.outbox._db() as db:
            periods = db.execute("SELECT window,count(*),sum(count) FROM notices GROUP BY window").fetchall()
            remainders = db.execute("SELECT count(*) FROM notices WHERE id LIKE '%-RESTO'").fetchone()[0]
            resto = db.execute("SELECT origins,origins_complete,samples FROM notices WHERE id='600-RESTO'").fetchone()
        self.assertEqual([tuple(row)[1:] for row in periods], [(6, 592)] * 5 + [(6, 591)] * 5)
        self.assertEqual(remainders, 10)
        self.assertTrue(resto["origins_complete"])
        self.assertGreater(len(json.loads(resto["origins"])), 5)
        self.assertEqual(len(json.loads(resto["samples"])), 5)

    async def test_blocked_sqlite_cannot_occupy_detector_semaphore(self):
        from core.observation_inbox import ObservationInbox

        entered, release = asyncio.Event(), asyncio.Event()
        original = self.outbox._io

        async def blocked(fn, *args):
            if fn == self.outbox._admit_batch:
                entered.set()
                await release.wait()
            return await original(fn, *args)

        self.outbox._io = blocked
        journal = Mock()
        inbox = ObservationInbox(journal, self.outbox, notify=True, clock=lambda: self.clock)
        system = AegisSystem.__new__(AegisSystem)
        system._observation_inbox = inbox
        inbox.offer(sample("setup", ["192.0.2.10"]))
        worker = asyncio.create_task(inbox.drain_once())
        await entered.wait()
        engine, requested, tasks = await detector_burst(detector, system._on_detection_alert)
        try:
            self.assertFalse(worker.done())
            self.assertTrue(all(task.done() for task in tasks))
            self.assertEqual(engine._total_events_discarded, 0)
            requested.assert_called_once()
            self.assertEqual(requested.call_args.args[0].detection_type.value, "EXPLORATION")
            self.assertEqual(inbox.lost, 0)
        finally:
            release.set()
            await asyncio.gather(*tasks, worker)
        queued = len(inbox.items)
        self.assertGreater(queued, 700)
        await inbox.close()
        with self.outbox._db() as db:
            self.assertEqual(db.execute("SELECT sum(count) FROM notices").fetchone()[0], queued + 1)

    async def test_inbox_rejection_is_recorded_and_does_not_replace_existing_notice(self):
        from core.observation_inbox import ObservationInbox

        inbox = ObservationInbox(Mock(), self.outbox, notify=True, clock=lambda: self.clock)
        inbox.LIMIT = 1
        self.assertTrue(inbox.offer(sample("first", ["192.0.2.1"])))
        with self.assertLogs("core.observation_inbox", "ERROR"):
            self.assertFalse(inbox.offer(sample("excess", ["192.0.2.2"])))
        await inbox.drain_once()
        with self.outbox._db() as db:
            self.assertEqual(db.execute("SELECT count FROM losses WHERE reason='inbox_full'").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT sample FROM notices").fetchone()[0], "sample-first")

    async def test_pending_inbox_window_seals_only_after_repeats_are_counted(self):
        from core.observation_inbox import ObservationInbox

        inbox = ObservationInbox(Mock(), self.outbox, notify=True, clock=lambda: self.clock)
        sources = ["192.0.2.1", "192.0.2.2"]
        inbox.offer(sample("first", sources))
        await inbox.drain_once()
        inbox.offer(sample("repeat", sources))
        self.clock = 660.0
        await self.outbox.tick()
        self.outbox.send.assert_not_awaited()
        await inbox.drain_once()
        await self.outbox.tick()
        self.outbox.send.assert_awaited_once()
        self.assertEqual(self.outbox.send.await_args.args[0]["count"], 2)

    async def test_provider_sees_five_origins_total_and_stable_retry_reference(self):
        await self.outbox.submit(sample("test", [f"192.0.2.{i}" for i in range(1, 9)]))
        notice = self.outbox._claim(660)
        self.assertEqual((len(notice["origin_samples"]), notice["origin_total"]), (5, 8))
        self.outbox._finish(notice, None, 660)
        retry = self.outbox._claim(675)
        self.assertEqual(retry["id"], notice["id"])
        notifier = telegram_alerts.TelegramAlerter(telegram_alerts.AlertConfig("fixture", "fixture"))
        transport = MagicMock()
        response = transport.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = b'{"ok":true,"result":{"message_id":42}}'
        with patch.object(telegram_alerts.urllib.request, "urlopen", transport):
            self.assertEqual(notifier._deliver_observation(retry), 42)
        text = json.loads(transport.call_args.args[0].data)["text"]
        self.assertIn("total: 8", text)
        self.assertIn("Reintento 2; posible duplicado", text)
        self.assertIn(notice["id"], text)
        self.assertNotIn("192.0.2.6", text)
