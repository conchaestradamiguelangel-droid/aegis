"""Original C7 evidence beside existing incident summaries; append only.

SQLite FULL commits acknowledge ingestion. The bounded staging queue has no
durability claim: a caller waits for its commit and receives a visible error
if admission or writing fails. At capacity, keep existing evidence and reject
new writes. The SHA-256 chain detects corruption relative to a trusted head;
it is not a signature or an external anchor against a full database rewrite.
"""

import asyncio
from collections import deque
from contextlib import closing, contextmanager
from dataclasses import fields, is_dataclass
from datetime import datetime
from enum import Enum
import json
import os
from pathlib import Path
import sqlite3
from types import SimpleNamespace

from core.log_chain import _hash_entry


class EvidenceError(Exception):
    pass


def _encode(value):
    if isinstance(value, bytes):
        return {"$bytes_hex": value.hex()}
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return {field.name: getattr(value, field.name) for field in fields(value)}
    if isinstance(value, SimpleNamespace):
        return vars(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    raise TypeError(f"Unsupported evidence field: {type(value).__name__}")


class ForensicArchive:
    MAX_RECORD_BYTES = 1024 * 1024
    MAX_PAGES = 65_536  # 256 MiB at 4 KiB per page, plus SQLite transaction overhead.
    MAX_PENDING = 64
    BATCH_SIZE = 16
    GENESIS = "0" * 64

    def __init__(self, path):
        self.path = Path(path)
        self._queue = deque()
        self._worker = None

    @contextmanager
    def _writer(self):
        descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600)
        os.close(descriptor)
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.execute("PRAGMA page_size=4096")
            db.execute(f"PRAGMA max_page_count={self.MAX_PAGES}")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE IF NOT EXISTS heads (incident TEXT PRIMARY KEY, seq INTEGER, sig TEXT)")
            db.execute("""CREATE TABLE IF NOT EXISTS evidence (incident TEXT, seq INTEGER, kind TEXT,
                       payload TEXT, prev_sig TEXT, sig TEXT, PRIMARY KEY(incident,seq))""")
            yield db

    def _commit(self, batch):
        results = []
        with self._writer() as db:
            db.execute("BEGIN IMMEDIATE")
            for incident, kind, event, _ in batch:
                try:
                    payload = json.dumps(event, default=_encode, ensure_ascii=False, sort_keys=True, allow_nan=False)
                    if len(payload.encode()) > self.MAX_RECORD_BYTES:
                        raise ValueError("Record exceeds archive limit")
                except (TypeError, ValueError, OverflowError, RecursionError) as exc:
                    results.append(EvidenceError(type(exc).__name__))
                    continue
                head = db.execute("SELECT seq,sig FROM heads WHERE incident=?", (incident,)).fetchone()
                seq, previous = (head[0] + 1, head[1]) if head else (1, self.GENESIS)
                signature = self._signature(incident, seq, kind, payload, previous)
                db.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?)", (incident, seq, kind, payload, previous, signature))
                db.execute("INSERT OR REPLACE INTO heads VALUES (?,?,?)", (incident, seq, signature))
                results.append(seq)
        return results

    @staticmethod
    def _signature(incident, seq, kind, payload, previous):
        return _hash_entry({"incident": incident, "seq": seq, "kind": kind,
                            "payload": payload, "prev_sig": previous})

    async def _io(self, batch):
        return await asyncio.get_running_loop().run_in_executor(None, self._commit, batch)

    async def append(self, incident, kind, event):
        if len(self._queue) >= self.MAX_PENDING:
            raise EvidenceError("archive admission full")
        result = asyncio.get_running_loop().create_future()
        self._queue.append((incident, kind, event, result))
        if self._worker is None:
            self._worker = asyncio.create_task(self._drain(), name="aegis.forensic_archive")
        outcome = await asyncio.shield(result)
        if isinstance(outcome, EvidenceError):
            raise outcome
        return outcome

    async def _drain(self):
        try:
            while self._queue:
                batch = [self._queue.popleft() for _ in range(min(len(self._queue), self.BATCH_SIZE))]
                try:
                    results = await self._io(batch)
                except (OSError, sqlite3.Error) as exc:
                    results = [EvidenceError(type(exc).__name__)] * len(batch)
                for (_, _, _, future), outcome in zip(batch, results, strict=True):
                    future.set_result(outcome)
        finally:
            self._worker = None

    def records(self, incident):
        """Stream verified records. Exhaust the iterator to validate the tail."""
        with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("BEGIN")
            head = db.execute("SELECT seq,sig FROM heads WHERE incident=?", (incident,)).fetchone()
            last = (0, self.GENESIS)
            for seq, kind, payload, previous, signature in db.execute(
                    "SELECT seq,kind,payload,prev_sig,sig FROM evidence WHERE incident=? ORDER BY seq", (incident,)):
                if (seq != last[0] + 1 or previous != last[1]
                        or signature != self._signature(incident, seq, kind, payload, previous)):
                    raise EvidenceError(f"Invalid evidence chain for {incident} at sequence {seq}")
                last = (seq, signature)
                yield {"incident": incident, "seq": seq, "kind": kind, "evidence": json.loads(payload), "sig": signature}
            if (head or (0, self.GENESIS)) != last:
                raise EvidenceError(f"Evidence chain head mismatch for {incident}")
