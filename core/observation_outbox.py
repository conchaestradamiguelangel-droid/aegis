"""Durable, single-service outbox for operator observations.

Up to five cohorts and one RESTO group are admitted per UTC minute. A bounded
inbox batches SQLite transactions; a committed group is eligible only after its
minute closes and earlier inbox observations have been processed.
Telegram offers no idempotency key for sendMessage. Recovery requeues interrupted
attempts after a delay; an uncertain delivery can be duplicated with the same ID.
The queue keeps at most 2048 undelivered and 512 accepted records; accepted
records also expire after seven days. Capacity errors never evict pending work.
Up to 1024 distinct addresses are tracked per notice. Above that limit (or for
legacy notices with missing evidence), the displayed count is a lower bound.
Previously persisted legacy groups are retained even if they exceed the new cap.
"""

import asyncio
from collections import Counter
from contextlib import closing, contextmanager
from functools import partial
from hashlib import sha256
from ipaddress import ip_address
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
    GROUP_LIMIT = 5
    ORIGIN_LIMIT = 1024
    POLL_SECONDS = 5
    MIN_RETRY = 15
    MAX_RETRY = 900
    MAX_PAGES = 1024

    def __init__(self, path, send, *, clock=time.time):
        self.path = Path(path)
        self.send = send
        self.clock = clock
        self.pending_losses = Counter()
        self.delivery_cutoff = lambda: self.clock()
        self._lock = asyncio.Lock()
        self._task = None
        self._stop_requested = asyncio.Event()
        self._result = None
        self._recovered = False
        self._provider_not_before = 0.0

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
            columns = {row[1] for row in db.execute("PRAGMA table_info(notices)")}
            if "origins" not in columns:
                db.execute("ALTER TABLE notices ADD COLUMN origins TEXT NOT NULL DEFAULT '[]'")
            if "origins_complete" not in columns:
                db.execute("ALTER TABLE notices ADD COLUMN origins_complete INTEGER NOT NULL DEFAULT 0")
            if "samples" not in columns:
                db.execute("ALTER TABLE notices ADD COLUMN samples TEXT NOT NULL DEFAULT '{}'")
            db.execute("CREATE INDEX IF NOT EXISTS notices_window ON notices(window)")
            db.execute("CREATE TABLE IF NOT EXISTS losses (reason TEXT PRIMARY KEY, count INTEGER NOT NULL)")
            yield db

    async def _io(self, fn, *args):
        return await asyncio.get_running_loop().run_in_executor(None, partial(fn, *args))

    @staticmethod
    def _identity(detection, window, origins):
        # Varying cardinality and order of the generated IP summary do not split a group.
        evidence = sorted({indicator[:96] for indicator in detection.indicators
                           if isinstance(indicator, str) and not indicator.startswith("IPs: ")
                           and "IPs distintas activas en ventana" not in indicator})
        material = json.dumps([detection.detection_type.value, origins, evidence], separators=(",", ":"))
        return f"{window}-{sha256(material.encode()).hexdigest()[:24]}"

    @classmethod
    def _origins(cls, detection):
        valid = set()
        complete = getattr(detection, "origins_complete", True)
        for source in detection.source_ips[:cls.ORIGIN_LIMIT]:
            try:
                valid.add(str(ip_address(source.split("%", 1)[0])))
            except (ValueError, AttributeError):
                complete = False
        return sorted(valid), complete and len(detection.source_ips) <= cls.ORIGIN_LIMIT

    def _admit_batch(self, observations, losses):
        results = []
        rejected = Counter(losses)
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            pending = db.execute("SELECT count(*) FROM notices WHERE state!='ACCEPTED_BY_PROVIDER'").fetchone()[0]
            windows = {}
            touched = {}
            for detection, window in observations:
                groups = windows.get(window)
                if groups is None:
                    groups = {row["id"]: dict(row) for row in db.execute("SELECT * FROM notices WHERE window=?", (window,))}
                    windows[window] = groups
                origins, complete = self._origins(detection)
                cohort = self._identity(detection, window, origins)
                remainder = f"{window}-RESTO"
                key = cohort if cohort in groups or len(groups) - (remainder in groups) < self.GROUP_LIMIT else remainder
                row = groups.get(key)
                sample = detection.detection_id[:32]
                if row is None:
                    if pending >= self.MAX_PENDING:
                        rejected["outbox_full"] += 1
                        results.append(None)
                        continue
                    row = groups[key] = {"id": key, "window": window, "sample": sample, "count": 0,
                                         "state": "PENDING", "origins": [], "origins_complete": True, "samples": {}}
                    pending += 1
                elif row["state"] not in ("PENDING", "RETRY_PENDING"):
                    rejected["sealed_window"] += 1
                    results.append(None)
                    continue
                if key not in touched and isinstance(row["origins"], str):
                    row["origins"] = json.loads(row["origins"])
                    row["samples"] = json.loads(row["samples"])
                union = set(row["origins"]).union(origins)
                row["origins_complete"] = row["origins_complete"] and complete and len(union) <= self.ORIGIN_LIMIT
                row["origins"] = sorted(union)[:self.ORIGIN_LIMIT]
                if len(row["samples"]) < 5:
                    row["samples"].setdefault(cohort, sample)
                row["count"] += 1
                touched[key] = row
                results.append(key)
            for row in touched.values():
                db.execute("""INSERT INTO notices (id,window,sample,count,state,attempts,due,origins,origins_complete,samples)
                    VALUES (?,?,?,?,'PENDING',0,?,?,?,?) ON CONFLICT(id) DO UPDATE SET count=excluded.count,
                    origins=excluded.origins, origins_complete=excluded.origins_complete, samples=excluded.samples""",
                           (row["id"], row["window"], row["sample"], row["count"], row["window"] + 60,
                            json.dumps(row["origins"]), int(row["origins_complete"]), json.dumps(row["samples"])))
            db.executemany("INSERT INTO losses VALUES (?,?) ON CONFLICT(reason) DO UPDATE SET count=count+excluded.count",
                           rejected.items())
        return results, rejected - Counter(losses)

    async def submit_batch(self, observations, *, ingress_lost=0):
        async with self._lock:
            if ingress_lost:
                self.pending_losses["inbox_full"] += ingress_lost
            if not observations and not self.pending_losses:
                return []
            try:
                results, new_losses = await self._io(self._admit_batch, observations, dict(self.pending_losses))
            except (OSError, sqlite3.Error, ValueError) as exc:
                self.pending_losses["db_failure"] += len(observations)
                logger.error("[AEGIS.OUTBOX] Could not persist %d notices or loss counters: %s; counters pending=%s",
                             len(observations), type(exc).__name__, dict(self.pending_losses))
                return [None] * len(observations)
            self.pending_losses.clear()
            if new_losses:
                logger.error("[AEGIS.OUTBOX] Notices rejected; counters persisted: %s", dict(new_losses))
            return results

    async def submit(self, detection):
        return (await self.submit_batch([(detection, int(self.clock() // 60) * 60)]))[0]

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

    def _claim(self, now, cutoff=None):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT * FROM notices WHERE state IN ('PENDING','RETRY_PENDING')
                                AND due<=? AND window+60<=? ORDER BY due, id LIMIT 1""",
                             (now, now if cutoff is None else cutoff)).fetchone()
            if row is None:
                return None
            db.execute("UPDATE notices SET state='IN_FLIGHT', attempts=attempts+1 WHERE id=?", (row["id"],))
            origins = json.loads(row["origins"])
            return {**dict(row), "state": "IN_FLIGHT", "attempts": row["attempts"] + 1,
                    "origin_samples": origins[:5], "origin_total": len(origins),
                    "references": list(json.loads(row["samples"]).values())}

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
            async with self._lock:
                if not self._recovered:
                    await self._io(self._recover, self.clock())
                    self._recovered = True
                if self._result is None:
                    if self.clock() < self._provider_not_before:
                        return
                    notice = await self._io(self._claim, self.clock(), self.delivery_cutoff())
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
        except (OSError, sqlite3.Error, ValueError) as exc:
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
        await self.submit_batch([])
