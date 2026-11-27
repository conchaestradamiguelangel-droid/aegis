"""Compact observation journal (one writer, UTC-minute windows).

Records are JSONL, at most 512 bytes. An origin/indicator record identifies the
event that introduced it. A count record is cumulative for its window, not a
delta: readers take the last count for each window across archives and active
file. Archive numbers increase and the four newest archives are kept, plus the
active file (1 MiB each by default); the oldest expires only on a new rotation.
Recovery streams retained records for the current UTC minute. The cache keeps
512 recent evidence keys and at most 64 pending evidence records. Once a key
leaves the cache, a later observation can write that evidence again.

Open files are reused. Successful unbuffered writes reach the OS, not necessarily
durable media: there is no fsync. Repeated observations are committed in batches
of 64, on window change, on the periodic service checkpoint, or on clean stop.
An abrupt stop can lose buffered observations; a power loss can also lose bytes
held by the OS. I/O failures leave uncommitted counts pending and are logged.
A sustained outage can exhaust the evidence buffer or prevent a minute from
closing. Losses are counted and logged in both cases.
"""

from collections import OrderedDict
import json
import logging
import os
from pathlib import Path
import time

logger = logging.getLogger(__name__)


class CoordinatedAlertLog:
    RECORD_BYTES = 512
    CACHE_LIMIT = 512
    PENDING_LIMIT = 64
    COUNT_BATCH = 64
    BASENAME = "coordinated_alerts"

    def __init__(self, directory: Path, *, max_bytes=1024 * 1024, keep=4,
                 clock=time.time, retry_clock=time.monotonic):
        if max_bytes < self.RECORD_BYTES or keep < 1:
            raise ValueError("Invalid coordinated alert retention limits")
        self.path = Path(directory) / f"{self.BASENAME}.jsonl"
        self._max_bytes = max_bytes
        self._keep = keep
        self._clock = clock
        self._retry_clock = retry_clock
        self._window = self._minute()
        self._file = None
        self._size = 0
        self._seen = OrderedDict()
        self._pending_evidence = {}
        self._pending_count = 0
        self.persisted_count = 0
        self.records_written = 0
        self.write_failures = 0
        self.dropped_events = 0
        self.dropped_evidence = 0
        self._retry_at = 0.0
        self._unsafe_tail = False
        self._recover()

    def _minute(self):
        return int(self._clock() // 60) * 60

    def _archives(self):
        files = []
        for path in self.path.parent.glob(f"{self.BASENAME}.*.jsonl"):
            number = path.name.split(".")[-2]
            if number.isascii() and number.isdecimal():
                files.append((int(number), path))
        return sorted(files)

    def _recover(self):
        try:
            paths = [path for _, path in self._archives()[-self._keep:]]
            for path in (*paths, self.path):
                if not path.exists():
                    continue
                with path.open("rb") as stream:
                    while line := stream.readline(self.RECORD_BYTES + 1):
                        if not line.endswith(b"\n") or len(line) > self.RECORD_BYTES:
                            # Drain one corrupt or incomplete line with a bounded buffer.
                            while line and not line.endswith(b"\n"):
                                line = stream.readline(self.RECORD_BYTES + 1)
                            logger.warning("[AEGIS.ALERTS] Invalid record length in %s", path.name)
                            continue
                        try:
                            row = json.loads(line)
                        except (ValueError, UnicodeError):
                            logger.warning("[AEGIS.ALERTS] Invalid record in %s", path.name)
                            continue
                        if not isinstance(row, dict) or row.get("window") != self._window:
                            continue
                        if type(row.get("count")) is int:
                            self.persisted_count = max(self.persisted_count, row["count"])
                        for kind in ("origin", "indicator"):
                            if isinstance(row.get(kind), str):
                                self._remember((kind, row[kind]))
        except OSError as exc:
            self._failure(exc)
            self._unsafe_tail = True  # A failed read leaves the cumulative baseline unknown.

    def _remember(self, key):
        self._seen[key] = None
        self._seen.move_to_end(key)
        if len(self._seen) > self.CACHE_LIMIT:
            self._seen.popitem(last=False)

    @staticmethod
    def _text(value, limit):
        printable = "".join(char for char in value[:limit] if char.isprintable())
        return printable.encode("utf-8", errors="replace")[:limit].decode("utf-8", errors="ignore")

    def _evidence(self, detection):
        for ip in detection.source_ips:
            if isinstance(ip, str) and (value := self._text(ip, 48)):
                yield "origin", value
        for indicator in detection.indicators:
            if not isinstance(indicator, str) or indicator.startswith("IPs: "):
                continue
            if "IPs distintas activas en ventana" in indicator:
                continue  # Generated cardinality, not an independent indicator.
            if value := self._text(indicator, 96):
                yield "indicator", value

    def observe(self, detection, *, observed_at=None):
        """Record an event. True means written to the OS; False means pending or failed."""
        minute = self._minute() if observed_at is None else int(observed_at // 60) * 60
        if minute > self._window:
            if not self.flush():
                self.dropped_events += 1  # Do not attribute it to the wrong minute.
                if self.dropped_events % self.COUNT_BATCH == 1:
                    logger.error("[AEGIS.ALERTS] Unrecorded observations at minute rollover: %d", self.dropped_events)
                return False
            self._window = minute
            self._seen.clear()
            self.persisted_count = 0

        self._pending_count += 1
        event_id = self._text(detection.detection_id, 32)
        complete = True
        for key in self._evidence(detection):
            if key in self._seen:
                self._seen.move_to_end(key)
            elif key not in self._pending_evidence:
                if len(self._pending_evidence) >= self.PENDING_LIMIT and not self.flush():
                    self.dropped_evidence += 1
                    complete = False
                    if self.dropped_evidence % self.COUNT_BATCH == 1:
                        logger.error("[AEGIS.ALERTS] Unrecorded evidence above buffer limit: %d", self.dropped_evidence)
                    continue
                self._pending_evidence[key] = event_id
        if self._pending_evidence or self._pending_count >= self.COUNT_BATCH:
            return self.flush() and complete
        return self._pending_count == 0 and complete

    def _open(self):
        descriptor = os.open(self.path, os.O_CREAT | os.O_APPEND | os.O_RDWR | getattr(os, "O_BINARY", 0), 0o600)
        self._file = os.fdopen(descriptor, "a+b", buffering=0)
        self._size = self._file.seek(0, os.SEEK_END)
        if self._size:
            self._file.seek(-1, os.SEEK_END)
            if self._file.read(1) != b"\n":
                self._write(b"!\n")  # Keep a torn trailing record invalid and separate.

    def _close_file(self):
        if self._file is not None:
            stream, self._file = self._file, None
            stream.close()

    def _rotate(self):
        self._close_file()
        archives = self._archives()
        next_number = archives[-1][0] + 1 if archives else 1
        self.path.rename(self.path.with_name(f"{self.BASENAME}.{next_number:08d}.jsonl"))
        excess = max(0, len(archives) + 1 - self._keep)
        for _, expired in archives[:excess]:
            expired.unlink()
        self._open()

    def _write(self, line):
        try:
            if self._file.write(line) != len(line):
                raise OSError("short journal write")
        except OSError:
            try:
                self._file.truncate(self._size)
            except OSError:
                self._unsafe_tail = True  # Never retry ambiguous bytes in this process.
            raise
        self._size += len(line)

    def _append(self, record):
        line = (json.dumps({"window": self._window, **record}, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        if len(line) > self.RECORD_BYTES:
            raise OSError("coordinated alert record above size limit")
        if self._file is None:
            self._open()
        if self._size + len(line) > self._max_bytes:
            self._rotate()
        self._write(line)
        self.records_written += 1

    def _failure(self, exc):
        self.write_failures += 1
        self._retry_at = self._retry_clock() + 5
        logger.error("[AEGIS.ALERTS] Journal failure (%s); %d observations not persisted",
                     type(exc).__name__, self._pending_count)

    def flush(self, *, force=False):
        if not self._pending_evidence and not self._pending_count:
            return True
        if self._unsafe_tail or (not force and self._retry_clock() < self._retry_at):
            return False
        try:
            for kind, value in tuple(self._pending_evidence):
                key = (kind, value)
                self._append({kind: value, "sample": self._pending_evidence[key]})
                del self._pending_evidence[key]
                self._remember(key)
            if self._pending_count:
                total = self.persisted_count + self._pending_count
                self._append({"count": total, "type": "COORDINATED", "status": "needs_review"})
                self.persisted_count, self._pending_count = total, 0
        except OSError as exc:
            self._failure(exc)
            return False
        return True

    def close(self):
        persisted = self.flush(force=True)
        try:
            self._close_file()
        except OSError as exc:
            self._failure(exc)
            return False
        return persisted
