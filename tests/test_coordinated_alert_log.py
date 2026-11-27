import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from core.coordinated_alert_log import CoordinatedAlertLog


def event(i=0, ips=("192.0.2.10", "198.51.100.20"), indicators=("Coincidencia temporal",)):
    return SimpleNamespace(detection_id=f"test-{i}", source_ips=ips, indicators=indicators)


class AlertLogTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.now = 180.0

    def journal(self, **limits):
        journal = CoordinatedAlertLog(self.directory, clock=lambda: self.now,
                                      retry_clock=lambda: self.now, **limits)
        self.addCleanup(journal.close)
        return journal

    def rows(self, path):
        return [json.loads(line) for line in path.read_bytes().splitlines()]

    def test_600_events_from_two_origins_are_compact_and_counted(self):
        journal = self.journal()
        with patch.object(journal, "_open", wraps=journal._open) as opened:
            for i in range(600):
                journal.observe(event(i))
            self.assertTrue(journal.close())
            opened.assert_called_once()
        rows = self.rows(journal.path)
        self.assertEqual(rows[-1]["count"], 600)
        self.assertEqual({row["origin"] for row in rows if "origin" in row}, set(event().source_ips))
        self.assertEqual(sum("indicator" in row for row in rows), 1)
        self.assertEqual(journal.records_written, 14)
        self.assertLess(journal.path.stat().st_size, 2048)

    def test_200_origins_and_long_indicators_remain_identifiable_and_bounded(self):
        journal = self.journal()
        ips = [f"2001:db8::{i:x}" for i in range(1, 201)]
        journal.observe(event(7, ips, ("IPs: " + str(ips), "aviso-" + "🛡\\" * 500, "Indicador nuevo")))
        self.assertTrue(journal.close())
        rows = self.rows(journal.path)
        self.assertEqual({row["origin"] for row in rows if "origin" in row}, set(ips))
        self.assertTrue(all(row.get("sample") == "test-7" for row in rows if "origin" in row))
        self.assertIn("Indicador nuevo", [row.get("indicator") for row in rows])
        self.assertEqual(max(row["count"] for row in rows if "count" in row), 1)
        self.assertLessEqual(max(map(len, journal.path.read_bytes().splitlines(keepends=True))), journal.RECORD_BYTES)
        for i in range(600):
            journal.observe(event(i, [f"2001:db8:1::{i:x}"]))
        self.assertLessEqual(len(journal._seen), journal.CACHE_LIMIT)
        self.assertLessEqual(len(journal._pending_evidence), journal.PENDING_LIMIT)

    def test_three_rotations_preserve_numbering_and_only_expire_oldest(self):
        journal = self.journal(max_bytes=512, keep=2)
        previous = {}
        for i in range(100):
            journal.observe(event(i, [f"2001:db8::{i:x}"]))
            archives = {n: path.read_bytes() for n, path in journal._archives()}
            for number in previous.keys() & archives.keys():
                self.assertEqual(previous[number], archives[number])
            expired = previous.keys() - archives.keys()
            if expired:
                self.assertEqual(len(archives), 2)
                self.assertLess(max(expired), min(archives))
            previous = archives
            if 3 in archives:
                break
        self.assertEqual(list(previous), [2, 3])
        self.assertTrue(all(0 < len(data) <= 512 for data in previous.values()))
        self.assertTrue(all(json.loads(line) for data in previous.values() for line in data.splitlines()))

    def test_restart_recovers_count_and_evidence_then_starts_new_minute(self):
        first = self.journal()
        for i in range(65):
            first.observe(event(i))
        self.assertTrue(first.close())
        second = self.journal()
        self.assertEqual(second.persisted_count, 65)
        second.observe(event(65))
        self.assertTrue(second.flush())
        self.assertEqual(second.records_written, 1)
        self.now += 60
        second.observe(event(66))
        self.assertTrue(second.close())
        counts = [(r["window"], r["count"]) for r in self.rows(second.path) if "count" in r]
        self.assertEqual(counts, [(180, 1), (180, 65), (180, 66), (240, 1)])

    def test_write_failure_is_visible_and_uncommitted_then_recovers(self):
        journal = self.journal()
        with self.assertLogs("core.coordinated_alert_log", "ERROR") as errors:
            with patch.object(journal, "_write", side_effect=OSError("fixture failure")):
                self.assertFalse(journal.observe(event()))
                self.assertFalse(journal.observe(event(1)))
        self.assertIn("not persisted", errors.output[0])
        self.assertEqual(journal.persisted_count, 0)
        self.assertEqual(journal.write_failures, 1)
        self.now += 5
        self.assertTrue(journal.flush())
        self.assertEqual(journal.persisted_count, 2)

    def test_unclean_restart_ignores_a_torn_tail_and_keeps_last_written_count(self):
        first = self.journal()
        first.observe(event())
        first.observe(event(1))  # Only the first count reached the OS.
        first._close_file()
        with first.path.open("ab") as stream:
            stream.write(b'{"window":180,"count":999}')  # Lost trailing newline.
        with self.assertLogs("core.coordinated_alert_log", "WARNING"):
            second = self.journal()
        self.assertEqual(second.persisted_count, 1)
        second.observe(event(2))
        self.assertTrue(second.close())
        with self.assertLogs("core.coordinated_alert_log", "WARNING"):
            recovered = self.journal()
        self.assertEqual(recovered.persisted_count, 2)
        # The fixture simulates process termination, so discard its old in-memory batch.
        first._pending_count = 0

    def test_short_write_is_rolled_back_and_retried_without_double_counting(self):
        journal = self.journal()
        self.assertTrue(journal.observe(event()))
        self.assertFalse(journal.observe(event(1)))
        original = journal.path.read_bytes()
        stream = journal._file

        def short_write(data):
            return stream.write(data[:len(data) // 2])

        with self.assertLogs("core.coordinated_alert_log", "ERROR"):
            with patch.object(journal, "_file", SimpleNamespace(write=short_write, truncate=stream.truncate)):
                self.assertFalse(journal.flush())
        self.assertEqual(journal.path.read_bytes(), original)
        self.assertEqual(journal.persisted_count, 1)
        self.now += 5
        self.assertTrue(journal.flush())
        self.assertEqual(self.rows(journal.path)[-1]["count"], 2)
