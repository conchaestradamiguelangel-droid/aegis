"""
AEGIS — a ban must survive a restart, both a clean stop and a crash.

Run: python tests/test_block_persistence.py
"""
import asyncio
import os
import socket
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.aegis import AegisSystem
from layers.http_guard import Verdict

ATTACKER = "203.0.113.50"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def boot(state_dir: str):
    aegis = AegisSystem(installation_id="AEGIS-TEST", state_dir=state_dir, decoy_ports=[], shield_enabled=False)
    await aegis.start()
    await aegis.start_mace_integration(target_url="http://127.0.0.1:9", listen_port=free_port())
    return aegis


async def shutdown(aegis):
    await aegis.stop_mace_integration()
    await aegis.stop()


async def ban(aegis):
    await aegis._mace_connector.on_guard(ATTACKER, Verdict("decoy", "env_file", "path"), "GET", "/.env")
    assert aegis._mace_proxy.blocklist.is_blocked(ATTACKER), "the decoy hit did not ban"


async def main():
    with tempfile.TemporaryDirectory() as state:
        first = await boot(state)
        await ban(first)
        await shutdown(first)
        second = await boot(state)
        clean = second._mace_proxy.blocklist.is_blocked(ATTACKER)
        await shutdown(second)

    with tempfile.TemporaryDirectory() as state:
        first = await boot(state)
        await ban(first)
        # Crash: no stop(), no final checkpoint. Only what is already on disk counts.
        await first._mace_proxy.stop()
        second = await boot(state)
        crash = second._mace_proxy.blocklist.is_blocked(ATTACKER)
        await shutdown(second)

    print(f"ban survives clean restart: {clean}")
    print(f"ban survives crash:         {crash}")
    return 0 if clean and crash else 1


if __name__ == "__main__":
    os.chdir(Path(__file__).resolve().parent.parent)
    sys.exit(asyncio.run(main()))
