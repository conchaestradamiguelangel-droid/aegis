
import asyncio
import io
import json
import time
import urllib.error
from email.utils import formatdate
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import integrations.enlil_connector as mod


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setenv("ENLIL_BRIDGE_ENABLED", "true")
    monkeypatch.setenv("AEGIS_ENLIL_STATE_DB", str(tmp_path / "only-mock.db"))
    clock = [1800000000.0]
    monkeypatch.setattr(mod, "time", SimpleNamespace(time=lambda: clock[0], monotonic=time.monotonic))
    monkeypatch.setattr(mod.urllib.request, "urlopen", Mock(side_effect=AssertionError("Real HTTP forbidden")))
    c = mod.EnlilConnector("http://mock.invalid", "mock-not-a-secret")
    payload = {"query": "mock", "budget_tier": "full"}
    with c._state() as db:
        db.execute("INSERT INTO bridge_pending VALUES ('D1',?,'RECON_PATTERN','pending',NULL)", (json.dumps(payload),))
    return c, payload, clock


def run(c, payload):
    c._inflight += 1
    c._active_ids.add("D1")
    asyncio.run(c._send_and_log(payload, "RECON_PATTERN", "D1"))


def reject(c, monkeypatch, detail, header=None, get=False):
    err = urllib.error.HTTPError("http://mock.invalid", 429, "rate", {"Retry-After": header} if header is not None else {}, io.BytesIO(json.dumps({"detail": detail}).encode()))
    http = Mock(side_effect=err)
    monkeypatch.setattr(mod.urllib.request, "urlopen", http)
    if not get:
        c._get_sync = lambda rid: {"status": "not_found"}
    return http


@pytest.mark.parametrize("detail,reason", [
    ("Budget mensual agotado (2,006,814/2,000,000 tokens).", "monthly_quota"),
    ("Límite mensual alcanzado: 200/200 decretos usados este mes.", "monthly_quota"),
    ("Límite de prueba alcanzado: 5/5 decretos usados.", "quota_unverified"),
    ("unknown rejection", "quota_unverified"),
])
def test_quota_pauses_without_repeated_http(setup, monkeypatch, detail, reason):
    c, p, clock = setup
    http = reject(c, monkeypatch, detail)
    run(c, p)
    clock[0] += 86400 * 40  # No blind restart at a new month.
    for _ in range(3): run(c, p)
    assert http.call_count == 1
    with c._state() as db:
        assert db.execute("SELECT paused_reason FROM bridge_retry").fetchone()[0] == reason
        assert db.execute("SELECT status FROM bridge_pending").fetchone()[0] == "pending"


@pytest.mark.parametrize("header,delay", [("120", 120), ("0", 60), ("bad", 60), (None, 60), ("7200", 7200)])
def test_temporal_wait_persisted_and_respects_header(setup, monkeypatch, header, delay):
    c, p, clock = setup
    http = reject(c, monkeypatch, "Límite de 12 consultas/hora alcanzado.", header)
    run(c, p)
    c = mod.EnlilConnector("http://mock.invalid", "mock")  # Simulated restart.
    for _ in range(3): run(c, p)
    assert http.call_count == 1
    with c._state() as db:
        row = db.execute("SELECT * FROM bridge_retry").fetchone()
        assert row["next_attempt"] == clock[0] + delay
        assert row["paused_reason"] is None
    clock[0] += delay
    assert c._ready("D1")


def test_retry_after_http_date(setup, monkeypatch):
    c, p, clock = setup
    reject(c, monkeypatch, "temporary", formatdate(clock[0] + 300, usegmt=True))
    run(c, p)
    with c._state() as db:
        assert db.execute("SELECT next_attempt FROM bridge_retry").fetchone()[0] == clock[0] + 300


def test_bounded_attempts_and_backoff(setup):
    c, p, clock = setup
    for _ in range(8):
        c._defer_rate_limit("D1", mod._BridgeRateLimit("temporary_rate"))
        with c._state() as db:
            row = db.execute("SELECT * FROM bridge_retry").fetchone()
        assert row["next_attempt"] - clock[0] <= 3600
        clock[0] = row["next_attempt"]
    assert row["paused_reason"] == "retry_exhausted"
    assert not c._ready("D1")


def test_verified_renewal_recovers_existing_server_operation_no_post(setup, monkeypatch):
    c, p, clock = setup
    reject(c, monkeypatch, "Budget mensual agotado")
    run(c, p)
    c = mod.EnlilConnector("http://mock.invalid", "mock")
    assert not c._ready("D1")
    with pytest.raises(ValueError): c.resume_after_quota_verified("D1")
    assert c.resume_after_quota_verified("D1", verified=True)
    assert not c.resume_after_quota_verified("D1", verified=True)
    c._get_sync = Mock(return_value={"status": "done", "decree_id": "existing"})
    c._post_sync = Mock(side_effect=AssertionError("Duplicate inference"))
    run(c, p)
    c._post_sync.assert_not_called()
    with c._state() as db:
        assert db.execute("SELECT status FROM bridge_pending").fetchone()[0] == "done"
        assert db.execute("SELECT count(*) FROM bridge_pending").fetchone()[0] == 1


def test_quota_on_get_also_pauses(setup, monkeypatch):
    c, p, clock = setup
    http = reject(c, monkeypatch, "Budget mensual agotado", get=True)
    run(c, p); run(c, p)
    assert http.call_count == 1
    assert not c._ready("D1")


def test_bridge_off_no_recovery_or_sends(setup, monkeypatch):
    c, p, clock = setup
    monkeypatch.setenv("ENLIL_BRIDGE_ENABLED", "false")
    c = mod.EnlilConnector("http://mock.invalid", "mock")
    async def start():
        await c.start()
        assert c._recovery is None
    asyncio.run(start())
    c._get_sync = Mock(side_effect=AssertionError("Bridge OFF"))
    run(c, p)
    c._get_sync.assert_not_called()


def test_recovery_loop_excludes_paused_requests(setup, monkeypatch):
    c, p, clock = setup
    reject(c, monkeypatch, "Budget mensual agotado")
    run(c, p)
    c = mod.EnlilConnector("http://mock.invalid", "mock")
    c._get_sync = Mock(side_effect=AssertionError("Paused"))
    async def recover():
        await c.start()
        await asyncio.sleep(.02)
        await c.close()
    asyncio.run(recover())
    c._get_sync.assert_not_called()



def test_verified_renewal_posts_same_id_once_then_only_polls(setup, monkeypatch):
    c, p, clock = setup
    reject(c, monkeypatch, "Budget mensual agotado")
    run(c, p)
    original = None
    with c._state() as db:
        original = tuple(db.execute("SELECT request_id,payload,status FROM bridge_pending").fetchone())
    assert c.resume_after_quota_verified("D1", verified=True)
    with c._state() as db:
        assert tuple(db.execute("SELECT request_id,payload,status FROM bridge_pending").fetchone()) == original
    c._get_sync = Mock(side_effect=[{"status": "not_found"}, {"status": "running", "decree_id": "one"}, {"status": "done", "decree_id": "one"}])
    c._post_sync = Mock(return_value={"status": "queued", "decree_id": "one"})
    run(c, p); run(c, p); run(c, p)
    c._post_sync.assert_called_once_with(p, "D1")


def test_repeated_temporary_http_increases_persisted_wait(setup, monkeypatch):
    c, p, clock = setup
    reject(c, monkeypatch, "Límite de 12 consultas/hora alcanzado.")
    run(c, p)
    clock[0] += 60
    c = mod.EnlilConnector("http://mock.invalid", "mock")
    reject(c, monkeypatch, "Límite de 12 consultas/hora alcanzado.")
    run(c, p)
    with c._state() as db:
        row = db.execute("SELECT * FROM bridge_retry").fetchone()
        assert row["attempts"] == 2
        assert row["next_attempt"] == clock[0] + 120
