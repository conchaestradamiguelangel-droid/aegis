"""Durable, single-service outbox for operator observations.

Group a cohort within a UTC minute and send once the window closes. New groups
are committed before being eligible to send. Repeat increments are batched; an
abrupt exit can lose the latest in-memory increments, not the durable group.
Telegram offers no idempotency key for sendMessage. Recovery requeues interrupted
attempts after a delay; an uncertain delivery can be duplicated with the same ID.
The queue keeps at most 2048 undelivered and 512 accepted records; accepted
records also expire after seven days. Capacity errors never evict pending work.
"""

import asyncio
from collections import OrderedDict
from contextlib import closing, contextmanager
from functools import partial
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
import sqlite3
import time

logger = logging.getLogger(__name__)


class ObservationOutbox:
    MAX_PENDING = 2048
    MAX_ACCEPTED = 512
    ACCEPTED_SECONDS = 7 * 86400
    HOT_LIMIT = 512
    COUNT_BATCH = 64
    POLL_SECONDS = 5
    MIN_RETRY = 15
    MAX_RETRY = 900
    MAX_PAGES = 1024

    def __init__(self, path, send, *, clock=time.time):
        self.path = Path(path)
        self.send = send
        self.clock = clock
        self._known = OrderedDict()
        self._increments = {}
        self._buffered = 0
        self._lock = asyncio.Lock()
        self._task = None
        self._stop_requested = asyncio.Event()
        self._result = None
        self._recovered = False
        self._provider_not_before = 0.0
        self._admit_not_before = 0.0

    @contextmanager
    def _db(self):
        # Secure the empty file before SQLite ever writes identifying data.
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous=FULL")
            db.execute(f"PRAGMA max_page_count={self.MAX_PAGES}")
            db.execute("""CREATE TABLE IF NOT EXISTS notices (
                id TEXT PRIMARY KEY, window INTEGER NOT NULL, sample TEXT NOT NULL,
                count INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN
                ('PENDING','IN_FLIGHT','ACCEPTED_BY_PROVIDER','RETRY_PENDING')),
                attempts INTEGER NOT NULL, due REAL NOT NULL, accepted_at REAL, message_id INTEGER
            )""")
            yield db

    async def _io(self, fn, *args):
        return await asyncio.get_running_loop().run_in_executor(None, partial(fn, *args))

    def _put(self, notice_id, window, sample):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("UPDATE notices SET count=count+1 WHERE id=?", (notice_id,)).rowcount:
                return
            pending = db.execute("SELECT count(*) FROM notices WHERE state!='ACCEPTED_BY_PROVIDER'").fetchone()[0]
            if pending >= self.MAX_PENDING:
                raise sqlite3.OperationalError("observation outbox at capacity")
            db.execute("INSERT INTO notices VALUES (?,?,?,1,'PENDING',0,?,NULL,NULL)",
                       (notice_id, window, sample, window + 60))

    def _add_counts(self, counts):
        with self._db() as db:
            db.executemany("UPDATE notices SET count=count+? WHERE id=?", counts)

    async def _flush_locked(self):
        if self._increments:
            task = asyncio.create_task(self._io(self._add_counts, [(count, key) for key, count in self._increments.items()]))
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                # The SQLite thread may have committed; reconcile before releasing the lock.
                await task
                self._increments.clear()
                self._buffered = 0
                raise
            self._increments.clear()
            self._buffered = 0

    @staticmethod
    def _identity(detection, window):
        # Varying cardinality and order of the generated IP summary do not split a group.
        origins = sorted(set(detection.source_ips))
        evidence = sorted({indicator[:96] for indicator in detection.indicators
                           if not indicator.startswith("IPs: ") and "IPs distintas activas en ventana" not in indicator})
        material = json.dumps([detection.detection_type.value, origins, evidence], separators=(",", ":"))
        return f"{window}-{sha256(material.encode()).hexdigest()[:24]}"

    async def submit(self, detection):
        async with self._lock:
            now = self.clock()
            if self._stop_requested.is_set() or now < self._admit_not_before:
                return None
            window = int(now // 60) * 60
            notice_id = self._identity(detection, window)
            try:
                if notice_id not in self._known:
                    await self._io(self._put, notice_id, window, detection.detection_id[:32])
                    self._known[notice_id] = None
                    if len(self._known) > self.HOT_LIMIT:
                        self._known.popitem(last=False)
                else:
                    if self._buffered >= self.COUNT_BATCH:
                        await self._flush_locked()
                    self._known.move_to_end(notice_id)
                    self._increments[notice_id] = self._increments.get(notice_id, 0) + 1
                    self._buffered += 1
                return notice_id
            except (OSError, sqlite3.Error) as exc:
                self._admit_not_before = now + self.POLL_SECONDS
                logger.error("[AEGIS.OUTBOX] Observation not recorded (%s): %s", notice_id,
                             "capacity reached" if "at capacity" in str(exc) else type(exc).__name__)
                return None

    def _recover(self, now):
        with self._db() as db:
            interrupted = db.execute("SELECT id, attempts FROM notices WHERE state='IN_FLIGHT'").fetchall()
            db.executemany("UPDATE notices SET state='RETRY_PENDING',due=? WHERE id=?",
                           ((now + self._backoff(row["attempts"]), row["id"]) for row in interrupted))
            self._prune(db, now)

    def _prune(self, db, now):
        db.execute("DELETE FROM notices WHERE state='ACCEPTED_BY_PROVIDER' AND accepted_at<?",
                   (now - self.ACCEPTED_SECONDS,))
        db.execute("""DELETE FROM notices WHERE id IN (SELECT id FROM notices
            WHERE state='ACCEPTED_BY_PROVIDER' ORDER BY accepted_at DESC, id DESC LIMIT -1 OFFSET ?)""",
                   (self.MAX_ACCEPTED,))

    def _claim(self, now):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT * FROM notices WHERE state IN ('PENDING','RETRY_PENDING')
                                AND due<=? ORDER BY due, id LIMIT 1""", (now,)).fetchone()
            if row is None:
                return None
            db.execute("UPDATE notices SET state='IN_FLIGHT', attempts=attempts+1 WHERE id=?", (row["id"],))
            return {**dict(row), "state": "IN_FLIGHT", "attempts": row["attempts"] + 1}

    def _finish(self, notice, message_id, now):
        with self._db() as db:
            if type(message_id) is int and message_id > 0:
                db.execute("UPDATE notices SET state='ACCEPTED_BY_PROVIDER', accepted_at=?, message_id=? WHERE id=?",
                           (now, message_id, notice["id"]))
                self._prune(db, now)
            else:
                db.execute("UPDATE notices SET state='RETRY_PENDING', due=? WHERE id=?",
                           (now + self._backoff(notice["attempts"]), notice["id"]))

    def _backoff(self, attempts):
        return min(self.MAX_RETRY, self.MIN_RETRY * 2 ** min(max(0, attempts - 1), 6))

    async def tick(self):
        """Process at most one notice. The service's single worker paces submissions."""
        try:
            if not self._recovered:
                await self._io(self._recover, self.clock())
                self._recovered = True
            async with self._lock:
                await self._flush_locked()
                if self._result is None:
                    if self.clock() < self._provider_not_before:
                        return
                    notice = await self._io(self._claim, self.clock())
            if self._result is None:
                if notice is None:
                    return
                try:
                    message_id = await self.send(notice)
                except Exception as exc:
                    logger.warning("[AEGIS.OUTBOX] Transport failure: %s", type(exc).__name__)
                    message_id = None
                now = self.clock()
                if type(message_id) is not int or message_id <= 0:
                    self._provider_not_before = now + self.MIN_RETRY
                self._result = (notice, message_id, now)
            # If the database fails here, retry this transition before sending again.
            await self._io(self._finish, *self._result)
            self._result = None
        except (OSError, sqlite3.Error) as exc:
            logger.error("[AEGIS.OUTBOX] Worker persistence failure: %s", type(exc).__name__)

    async def _loop(self):
        while not self._stop_requested.is_set():
            await self.tick()
            try:
                await asyncio.wait_for(self._stop_requested.wait(), timeout=self.POLL_SECONDS)
            except TimeoutError:
                pass

    def start(self):
        if self._task is None:
            self._stop_requested.clear()
            self._task = asyncio.create_task(self._loop(), name="aegis.observation_outbox")

    async def close(self):
        self._stop_requested.set()
        if self._task is not None:
            await self._task
            self._task = None
        try:
            async with self._lock:
                await self._flush_locked()
        except (OSError, sqlite3.Error) as exc:
            logger.error("[AEGIS.OUTBOX] Repeat counts not flushed at shutdown: %s", type(exc).__name__)
