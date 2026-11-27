import asyncio
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from core.observation_outbox import ObservationOutbox
from integrations import telegram_alerts


def observation(sample="first", ips=("192.0.2.10", "198.51.100.20"), evidence=("fixture",)):
    return SimpleNamespace(detection_id=sample, source_ips=ips, indicators=evidence,
                           detection_type=SimpleNamespace(value="COORDINATED"))


class OutboxTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "notices.sqlite3"
        self.now = 120.0
        self.send = AsyncMock(return_value=42)
        self.outbox = self.new_outbox()

    def new_outbox(self):
        outbox = ObservationOutbox(self.path, self.send, clock=lambda: self.now)

        async def inline(fn, *args):
            return fn(*args)

        outbox._io = inline
        return outbox

    def rows(self):
        with self.outbox._db() as db:
            return [dict(row) for row in db.execute("SELECT * FROM notices ORDER BY id")]

    async def test_pending_before_send_and_explicit_acceptance(self):
        notice_id = await self.outbox.submit(observation())
        self.assertEqual(self.rows()[0]["state"], "PENDING")
        await self.outbox.tick()
        self.send.assert_not_awaited()

        async def check_in_flight(notice):
            self.assertEqual(self.rows()[0]["state"], "IN_FLIGHT")
            self.assertEqual(notice["id"], notice_id)
            return 42

        self.send.side_effect = check_in_flight
        self.now = 180
        await self.outbox.tick()
        entry, = self.rows()
        self.assertEqual((entry["state"], entry["message_id"], entry["attempts"]), ("ACCEPTED_BY_PROVIDER", 42, 1))
        await self.outbox.tick()
        self.send.assert_awaited_once()

    async def test_outage_and_controlled_recovery(self):
        self.send.side_effect = [TimeoutError(), None, 42]
        await self.outbox.submit(observation())
        self.now = 180
        await self.outbox.tick()
        self.assertEqual((self.rows()[0]["state"], self.rows()[0]["due"]), ("RETRY_PENDING", 195))
        self.now = 194
        await self.outbox.tick()
        self.send.assert_awaited_once()
        self.now = 195
        await self.outbox.tick()
        self.assertEqual(self.rows()[0]["due"], 225)
        self.now = 225
        await self.outbox.tick()
        self.assertEqual(self.rows()[0]["state"], "ACCEPTED_BY_PROVIDER")
        self.assertEqual(self.send.await_count, 3)

    async def test_persistent_failure_caps_exponential_delay(self):
        self.send.return_value = None
        await self.outbox.submit(observation())
        self.now = 180
        delays = []
        for _ in range(10):
            await self.outbox.tick()
            due = self.rows()[0]["due"]
            delays.append(due - self.now)
            self.now = due
        self.assertEqual(delays, [15, 30, 60, 120, 240, 480, 900, 900, 900, 900])

    async def test_restart_recovers_both_pending_and_interrupted(self):
        interrupted = await self.outbox.submit(observation())
        another = await self.outbox.submit(observation("second", ("203.0.113.8",)))
        self.now = 180
        in_flight = self.outbox._claim(self.now)["id"]
        pending = next(key for key in (interrupted, another) if key != in_flight)
        self.outbox = self.new_outbox()
        await self.outbox.tick()
        self.assertEqual(self.send.await_args.args[0]["id"], pending)
        rows = {row["id"]: row for row in self.rows()}
        self.assertEqual(rows[in_flight]["state"], "RETRY_PENDING")
        self.now = 195
        await self.outbox.tick()
        self.assertEqual(self.send.await_args.args[0]["id"], in_flight)
        self.assertEqual({row["state"] for row in self.rows()}, {"ACCEPTED_BY_PROVIDER"})

    async def test_distinct_groups_remain_and_repeats_include_a_counter(self):
        with patch.object(self.outbox, "_admit_batch", wraps=self.outbox._admit_batch) as writes:
            first = await self.outbox.submit(observation())
            batch = [(observation("repeat"), 120)] * 50
            for _ in range(2):
                self.assertEqual(await self.outbox.submit_batch(batch), [first] * 50)
            second = await self.outbox.submit(observation("second", evidence=("independent fixture",)))
            self.now = 180
            await self.outbox.tick()
            self.now = 185
            await self.outbox.tick()
            self.assertEqual(writes.call_count, 4)
        self.assertNotEqual(first, second)
        delivered = {call.args[0]["id"]: (call.args[0]["sample"], call.args[0]["count"]) for call in self.send.await_args_list}
        self.assertEqual(delivered, {first: ("first", 101), second: ("second", 1)})

    async def test_persistence_failure_is_visible_and_no_send_occurs(self):
        with self.assertLogs("core.observation_outbox", "ERROR"):
            with patch.object(self.outbox, "_admit_batch", side_effect=sqlite3.OperationalError("fixture")):
                self.assertIsNone(await self.outbox.submit(observation()))
                self.assertEqual(self.outbox.pending_losses["db_failure"], 1)
        self.now = 180
        await self.outbox.tick()
        self.assertEqual(self.rows(), [])
        self.send.assert_not_awaited()
        await self.outbox.submit_batch([])
        with self.outbox._db() as db:
            self.assertEqual(db.execute("SELECT count FROM losses WHERE reason='db_failure'").fetchone()[0], 1)

    async def test_failed_ack_commit_resumes_database_transition_without_resend(self):
        await self.outbox.submit(observation())
        self.now = 180
        with self.assertLogs("core.observation_outbox", "ERROR"):
            with patch.object(self.outbox, "_finish", side_effect=sqlite3.OperationalError("fixture")):
                await self.outbox.tick()
        self.assertEqual(self.rows()[0]["state"], "IN_FLIGHT")
        await self.outbox.tick()
        self.send.assert_awaited_once()
        self.assertEqual(self.rows()[0]["state"], "ACCEPTED_BY_PROVIDER")

    async def test_global_pause_prevents_burst_during_provider_outage(self):
        self.send.side_effect = [None, 42, 42]
        await self.outbox.submit(observation())
        await self.outbox.submit(observation("second", ("203.0.113.8",)))
        self.now = 180
        await self.outbox.tick()
        self.now = 185
        await self.outbox.tick()
        self.send.assert_awaited_once()
        self.now = 195
        await self.outbox.tick()
        self.now = 200
        await self.outbox.tick()
        self.assertEqual({row["state"] for row in self.rows()}, {"ACCEPTED_BY_PROVIDER"})

    async def test_capacity_does_not_evict_pending_notices(self):
        self.outbox.MAX_PENDING = 1
        first = await self.outbox.submit(observation())
        with self.assertLogs("core.observation_outbox", "ERROR") as errors:
            self.assertIsNone(await self.outbox.submit(observation("second", ("203.0.113.8",))))
        self.assertIn("outbox_full", errors.output[0])
        self.assertEqual([(row["id"], row["state"]) for row in self.rows()], [(first, "PENDING")])
        self.assertEqual(await self.outbox.submit(observation()), first)
        self.assertEqual(self.rows()[0]["count"], 2)
        with self.outbox._db() as db:
            self.assertEqual(db.execute("SELECT count FROM losses WHERE reason='outbox_full'").fetchone()[0], 1)

    async def test_clean_stop_allows_pending_provider_confirmation_to_commit(self):
        entered, release = asyncio.Event(), asyncio.Event()

        async def slow_send(notice):
            entered.set()
            await release.wait()
            return 42

        self.send.side_effect = slow_send
        await self.outbox.submit(observation())
        self.now = 180
        self.outbox.start()
        await entered.wait()
        closing = asyncio.create_task(self.outbox.close())
        await asyncio.sleep(0)
        self.assertFalse(closing.done())
        release.set()
        await closing
        self.assertEqual(self.rows()[0]["state"], "ACCEPTED_BY_PROVIDER")


class TelegramAcceptanceTests(unittest.TestCase):
    def test_http_200_is_insufficient_without_valid_acceptance_body(self):
        notifier = telegram_alerts.TelegramAlerter(telegram_alerts.AlertConfig("fixture", "fixture"))
        transport = MagicMock()
        response = transport.return_value.__enter__.return_value
        response.status = 200
        cases = [(b"not json", None), ({"ok": False}, None), ({"ok": True, "result": {}}, None),
                 ({"ok": True, "result": {"message_id": True}}, None),
                 ({"ok": True, "result": {"message_id": 42}}, 42)]
        with patch.object(telegram_alerts.urllib.request, "urlopen", transport):
            for body, expected in cases:
                with self.subTest(body=body):
                    response.read.return_value = body if isinstance(body, bytes) else json.dumps(body).encode()
                    self.assertEqual(notifier._deliver_observation({"id": "stable", "sample": "sample-id", "count": 7}), expected)
        text = json.loads(transport.call_args.args[0].data)["text"]
        self.assertIn("stable", text)
        self.assertIn("sample-id", text)
        self.assertIn("agrupadas: 7", text)
        self.assertIn("pendiente de revisión", text)
