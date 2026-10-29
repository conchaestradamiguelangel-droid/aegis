import asyncio
import json
from types import SimpleNamespace
import pytest
from integrations.enlil_connector import EnlilConnector


def connector(tmp_path, monkeypatch):
    monkeypatch.setenv("ENLIL_BRIDGE_ENABLED", "true")
    monkeypatch.setenv("AEGIS_ENLIL_STATE_DB", str(tmp_path / "pending.db"))
    return EnlilConnector("http://127.0.0.1:1", "mock")


def seed(c, status="pending"):
    p={"query":"alert detection_id=D1","context":"","budget_tier":"full"}
    with c._state() as db:
        db.execute("INSERT INTO bridge_pending VALUES ('D1',?,'RECON_PATTERN',?,NULL)",(json.dumps(p),status))
    return p


def execute(c,p):
    c._inflight += 1
    c._active_ids.add("D1")
    asyncio.run(c._send_and_log(p,"RECON_PATTERN","D1"))


def test_accepted_lost_connection_restart_only_reads(tmp_path, monkeypatch):
    c=connector(tmp_path,monkeypatch);p=seed(c,"accepted")
    del c
    c=connector(tmp_path,monkeypatch)
    calls=[]
    c._get_sync=lambda rid:{"status":"done","decree_id":"stored","decree_status":"complete","synthesis":"result"}
    c._post_sync=lambda p, rid:calls.append(p)
    execute(c,p)
    assert calls==[]
    with c._state() as db:
        r=db.execute("SELECT * FROM bridge_pending").fetchone()
        assert r["status"]=="done" and json.loads(r["result"])["decree_id"]=="stored"


def test_lost_ack_recovers_without_second_post(tmp_path,monkeypatch):
    c=connector(tmp_path,monkeypatch);p=seed(c)
    calls=[]
    c._get_sync=lambda rid:{"status":"not_found"}
    def lost(payload, request_id):
        calls.append(payload)
        return None
    c._post_sync=lost
    execute(c,p)
    c._get_sync=lambda rid:{"status":"running","decree_id":"stored"}
    execute(c,p)
    assert len(calls)==1


def test_accepted_missing_never_resubmits(tmp_path,monkeypatch):
    c=connector(tmp_path,monkeypatch);p=seed(c,"accepted")
    c._get_sync=lambda rid:{"status":"not_found"}
    calls=[];c._post_sync=lambda p, rid:calls.append(p)
    execute(c,p)
    assert calls==[]


def test_polling_does_not_hold_defence_or_connection(tmp_path,monkeypatch):
    c=connector(tmp_path,monkeypatch);p=seed(c,"accepted")
    c._get_sync=lambda rid:{"status":"running","decree_id":"stored"}
    async def run():
        await c.start()
        await asyncio.sleep(.05)
        assert c._inflight==0
        with c._state() as db:
            assert db.execute("SELECT status FROM bridge_pending").fetchone()[0]=="accepted"
        await c.close()
    asyncio.run(run())


def test_acceptance_persisted_then_decree_retrieved_without_second_inference(tmp_path, monkeypatch):
    c = connector(tmp_path, monkeypatch)
    payload = seed(c)
    posts = []
    c._get_sync = lambda request_id: {"status": "not_found"}
    def accept(body, request_id):
        assert request_id == "D1"
        posts.append((request_id, body))
        return {"request_id": request_id, "status": "queued", "decree_id": "persisted"}
    c._post_sync = accept
    execute(c, payload)
    with c._state() as db:
        row = db.execute("SELECT * FROM bridge_pending WHERE request_id='D1'").fetchone()
        assert row["status"] == "accepted"
        assert json.loads(row["result"])["decree_id"] == "persisted"

    # The requester process restarts before the Council finishes.
    c = connector(tmp_path, monkeypatch)
    c._post_sync = accept
    c._get_sync = lambda request_id: {
        "request_id": request_id, "status": "done", "decree_id": "persisted",
        "decree_status": "complete", "synthesis": "complete persisted result",
    }
    execute(c, payload)
    assert len(posts) == 1
    with c._state() as db:
        row = db.execute("SELECT * FROM bridge_pending WHERE request_id='D1'").fetchone()
        assert row["status"] == "done"
        assert json.loads(row["result"])["synthesis"] == "complete persisted result"
