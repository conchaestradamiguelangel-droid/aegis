import asyncio
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from core.forensic_archive import EvidenceError, ForensicArchive
from layers.detector import AegisDetector, DetectionEvent, DetectionType, ThreatConfidence
from layers.forensic import AegisForensic


def evidence(index, ip="192.0.2.10"):
    return DetectionEvent(str(index), datetime.now(timezone.utc), DetectionType.COORDINATED,
                          ThreatConfidence.HIGH, [ip], ["indicator"],
                          {"original": b"\x00\xff", "index": index}, "ALERT", 0)


class ForensicArchiveTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        state = self.enterContext(tempfile.TemporaryDirectory())
        self.layer = AegisForensic(SimpleNamespace(incidents_dir=Path(state)))

        async def inline(batch):
            return self.layer.archive._commit(batch)

        self.layer.archive._io = inline

    async def test_eviction_is_recoverable_and_corruption_is_detected(self):
        layer = self.layer
        for index in range(0, 96, 16):
            await asyncio.gather(*(layer.on_detection_event(evidence(i)) for i in range(index, index + 16)))
        profile, = layer._incidents.values()
        self.assertEqual(profile.total_events, 96)
        self.assertEqual([event.detection_id for event in profile.detection_events], list(map(str, range(64, 96))))
        restarted = ForensicArchive(layer.archive.path)
        records = list(restarted.records(profile.incident_id))
        self.assertEqual([row["seq"] for row in records], list(range(1, 97)))
        self.assertEqual(records[0]["evidence"]["evidence"]["original"], {"$bytes_hex": "00ff"})
        with closing(sqlite3.connect(restarted.path)) as db, db:
            db.execute("UPDATE evidence SET payload='{}' WHERE seq=1")
        with self.assertRaises(EvidenceError):
            list(restarted.records(profile.incident_id))

    async def test_failed_write_does_not_report_or_evict_evidence(self):
        layer = self.layer
        await layer.on_detection_event(evidence(1))
        profile, = layer._incidents.values()

        async def fail(batch):
            raise sqlite3.OperationalError("simulated full disk")

        layer.archive._io = fail
        with self.assertLogs("aegis.forensic", level="ERROR") as logs:
            await layer.on_detection_event(evidence(2))
        self.assertIn("Evidence not persisted", logs.output[0])
        self.assertEqual(layer.evidence_failures, 1)
        self.assertEqual(profile.total_events, 1)
        self.assertEqual(profile.detection_events[0].detection_id, "1")
        self.assertEqual(len(list(layer.archive.records(profile.incident_id))), 1)

    async def test_detector_admission_continues_while_disk_is_waiting(self):
        layer = self.layer
        from layers import detector as detector_module
        clock = SimpleNamespace(now=100.0)
        self.enterContext(patch.object(detector_module, "time", SimpleNamespace(monotonic=lambda: clock.now)))
        detector = AegisDetector()
        detector.register_forensic_callback(layer.on_detection_event)
        lockdowns = []
        detector.register_lockdown_callback(lockdowns.append)
        reached_disk, release = asyncio.Event(), asyncio.Event()

        async def wait_disk(batch):
            reached_disk.set()
            await release.wait()
            return layer.archive._commit(batch)

        layer.archive._io = wait_disk
        for ip in ("192.0.2.10", "192.0.2.11"):
            for port in (8001, 8002):
                clock.now += 30
                await detector.register_network_event(ip, port, "/fixture")
        clock.now += 30
        first = asyncio.create_task(detector.register_network_event("192.0.2.10", 8003, "/fixture"))
        for _ in range(10):
            if reached_disk.is_set():
                break
            await asyncio.sleep(0)
        self.assertTrue(reached_disk.is_set())
        self.assertEqual(detector._event_semaphore._value, 500)
        pressure = asyncio.gather(*(detector.register_network_event("192.0.2.12", 80) for _ in range(800)))
        containment = asyncio.create_task(detector.register_network_event("192.0.2.11", 8003, "/fixture"))
        for _ in range(10):
            if len(lockdowns) == 2:
                break
            await asyncio.sleep(0)
        while_waiting = [item.source_ips for item in lockdowns
                         if item.detection_type is DetectionType.EXPLORATION]
        release.set()
        await asyncio.gather(first, containment, pressure)
        self.assertEqual(while_waiting, [["192.0.2.10"], ["192.0.2.11"]])
        self.assertEqual(detector._total_events_discarded, 0)
