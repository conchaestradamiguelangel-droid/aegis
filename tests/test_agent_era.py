"""AI-tool secrets as bait, one ban per IPv6 /64 and the signed ledger."""
import asyncio
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from integrations.mace_connector import MaceConnector  # noqa: E402
from integrations.mace_proxy import Blocklist, MaceProxy  # noqa: E402
from layers.http_guard import STACK_RULES, HttpGuard, Verdict  # noqa: E402

CANARY = "ak_prod_" + "a1" * 20


def test_ai_tool_secrets_are_bait():
    guard = HttpGuard(CANARY)
    for path in ("/.cursor/mcp.json", "/.claude/settings.local.json", "/.claude/.credentials.json",
                 "/.codex/config.toml", "/.continue/config.json", "/.anthropic/config.json",
                 "/.mcp.json", "/.claude.json", "/claude_desktop_config.json", "/.cursorrules",
                 "/.config/anthropic/credentials/default.json", "/.vscode/mcp.json",
                 "/.aider.conf.yml", "/app/.Gemini/settings.json"):
        verdict = guard.inspect(path)
        assert verdict and verdict.rule == "ai_tool_secrets", path
        body, status, _ = guard.decoy_response(verdict)
        assert status == 200 and CANARY.encode() in body, path


def test_public_discovery_and_ordinary_pages_are_left_alone():
    guard = HttpGuard(CANARY)
    for path in ("/.well-known/mcp.json", "/.well-known/security.txt", "/openapi.json", "/mcp",
                 "/openai/models", "/blog/claude-code", "/docs/cursor.json", "/.claudeignore"):
        assert guard.inspect(path) is None, path
    # A site may really publish these: bait only if the app says it does not have them
    for path in ("/mcp.json", "/openai.json", "/config/azure-openai.json"):
        assert guard.inspect(path).rule in STACK_RULES, path


def test_one_ipv6_ban_covers_the_whole_64():
    blocked = Blocklist()
    blocked.block("2001:db8:1:2::10", ttl_s=60)
    assert blocked.is_blocked("2001:db8:1:2:ffff:ffff:ffff:1")
    assert not blocked.is_blocked("2001:db8:1:3::10")
    restored = Blocklist()
    restored.restore_from_checkpoint(blocked.to_checkpoint())
    assert restored.is_blocked("2001:db8:1:2::99")
    restored.unblock("2001:db8:1:2::1")
    assert not restored.is_blocked("2001:db8:1:2::99")


def test_ipv4_bans_stay_per_address():
    blocked = Blocklist()
    blocked.block("203.0.113.7", ttl_s=60)
    assert blocked.is_blocked("203.0.113.7") and blocked.is_blocked("::ffff:203.0.113.7")
    assert not blocked.is_blocked("203.0.113.8")


def test_second_signature_from_the_same_64_is_banned():
    async def main():
        connector = MaceConnector(proxy=MaceProxy(target_url="http://127.0.0.1:1", listen_port=0))
        verdict = Verdict("signature", "traversal", "path")
        await connector.on_guard("2001:db8:9:9::1", verdict)
        await connector.on_guard("2001:db8:9:9::2", verdict)
        assert connector._proxy.blocklist.is_blocked("2001:db8:9:9::3")

    asyncio.run(main())


def test_ledger_is_signed_and_tampering_shows(tmp_path):
    ledger_module = pytest.importorskip("core.signed_ledger")
    path, key = tmp_path / "ledger.jsonl", tmp_path / "key"

    async def write(*paths):
        ledger = ledger_module.SignedLedger(path, key)
        for item in paths:
            ledger.record(ip="203.0.113.7", kind="decoy", rule="env_file", method="GET", path=item)
        await ledger.flush()
        return ledger

    public_key = asyncio.run(write("/.env", "/a/.env")).public_key
    asyncio.run(write("/b/.env"))  # the chain goes on after a restart
    ok, detail = ledger_module.verify(path, public_key)
    assert ok, detail
    assert detail.startswith("3 entries")

    original = path.read_bytes()
    path.write_bytes(original.replace(b"203.0.113.7", b"203.0.113.8", 1))
    assert not ledger_module.verify(path, public_key)[0]
    lines = original.splitlines(keepends=True)
    path.write_bytes(b"".join(lines[1:]))  # an entry removed
    assert not ledger_module.verify(path, public_key)[0]
    path.write_bytes(original + b'{"seq": 4')  # interrupted write
    assert not ledger_module.verify(path, public_key)[0]
    asyncio.run(write("/c/.env"))
    ok, detail = ledger_module.verify(path, public_key)
    assert ok and detail.startswith("4 entries"), detail

    rotating = ledger_module.SignedLedger(tmp_path / "small.jsonl", key)
    rotating.MAX_BYTES = 1

    async def twice():
        for item in ("/.env", "/b/.env"):
            rotating.record(ip="203.0.113.7", kind="decoy", rule="env_file", method="GET", path=item)
            await rotating.flush()

    asyncio.run(twice())
    ok, detail = ledger_module.verify(tmp_path / "small.jsonl", public_key)
    assert ok and detail.startswith("1 entries after entry 1"), detail
    assert ledger_module.verify(tmp_path / "small.jsonl.1", public_key)[0]

    other_key = tmp_path / "other"
    other = ledger_module.SignedLedger(tmp_path / "other.jsonl", other_key).public_key
    assert not ledger_module.verify(path, other)[0]
