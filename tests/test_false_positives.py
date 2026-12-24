"""Tráfico normal frente a ataques, a través del proxy real y con bloqueo real."""
import asyncio
import os
import sys

import aiohttp
import pytest
from aiohttp import web

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from integrations.mace_connector import MaceConnector  # noqa: E402
from integrations.mace_proxy import MaceProxy          # noqa: E402
from layers.detector import AegisDetector              # noqa: E402

PAGE = ["/mace/", "/mace/icon.svg", "/mace/manifest.json", "/mace/stats"]
EXISTING = set(PAGE) | {"/", "/mace/chat", "/health"}


async def _upstream(request):
    if request.path.startswith("/private/"):
        return web.Response(status=401)
    return web.Response(text="ok", status=200 if request.path in EXISTING else 404)


def _run(scenario):
    """Levanta upstream + proxy + detector y ejecuta el escenario."""
    async def main():
        app = web.Application()
        app.router.add_route("*", "/{p:.*}", _upstream)
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]

        detector = AegisDetector()
        proxy = MaceProxy(
            target_url=f"http://127.0.0.1:{port}",
            listen_host="127.0.0.1",
            listen_port=0,
            on_request=detector.register_network_event,
            on_response=detector.register_response,
            trusted_proxies="127.0.0.1",
        )
        connector = MaceConnector(proxy=proxy)
        proxy._blocklist = connector._proxy.blocklist
        detector.register_jump_callback(connector.on_detection)
        detector.register_lockdown_callback(connector.on_detection)
        await proxy.start()
        pport = proxy._site._server.sockets[0].getsockname()[1]
        try:
            async with aiohttp.ClientSession() as session:
                async def hit(path, ip="203.0.113.7", method="GET"):
                    async with session.request(
                        method, f"http://127.0.0.1:{pport}{path}",
                        headers={"X-Forwarded-For": ip},
                    ) as r:
                        await r.read()
                        status = r.status
                    await asyncio.sleep(0.02)  # deja correr la inspección
                    return status

                def blocked(ip="203.0.113.7"):
                    return proxy.blocklist.is_blocked(ip)

                await scenario(hit, blocked)
        finally:
            await proxy.stop()
            await runner.cleanup()

    asyncio.run(main())


# ── Tráfico normal: no debe bloquearse ────────────────────────────────────

def test_browser_page_load_with_favicon():
    async def scenario(hit, blocked):
        for path in PAGE + ["/favicon.ico", "/apple-touch-icon.png"]:
            await hit(path)
        assert not blocked()
        assert await hit("/mace/stats") == 200
    _run(scenario)


def test_visitor_loads_chats_and_reloads():
    async def scenario(hit, blocked):
        for _ in range(3):
            for path in PAGE:
                await hit(path)
        for _ in range(3):
            assert await hit("/mace/chat", method="POST") == 200
        assert not blocked()
    _run(scenario)


def test_two_broken_links_are_tolerated():
    async def scenario(hit, blocked):
        for path in PAGE + ["/mace/old", "/mace/typo"]:
            await hit(path)
        assert not blocked()
    _run(scenario)


def test_reading_several_pages_is_not_automation():
    async def scenario(hit, blocked):
        for _ in range(30):
            for path in PAGE:
                await hit(path)
        assert not blocked()
    _run(scenario)


def test_stale_asset_links_are_tolerated():
    async def scenario(hit, blocked):
        for n in range(6):
            await hit(f"/mace/old-{n}.png")
        assert not blocked()
    _run(scenario)


def test_password_prompt_on_several_resources_is_not_recon():
    async def scenario(hit, blocked):
        for path in ["/private/", "/private/app.js", "/private/manifest.json", "/private/icon.svg"]:
            assert await hit(path) == 401
        assert not blocked()
    _run(scenario)


# ── Ataques: deben seguir bloqueados ──────────────────────────────────────

GUESSES = ["/admin", "/backup.zip", "/server-status", "/actuator/env", "/config.php",
           "/phpmyadmin/", "/db.sql", "/old", "/dev", "/private.key"]


def test_scanner_blocked_after_ten_misses():
    async def scenario(hit, blocked):
        for path in GUESSES[:9]:
            await hit(path)
        assert not blocked()
        await hit(GUESSES[9])
        assert blocked()
        assert await hit("/mace/") == 403
    _run(scenario)


def test_scanner_mixing_real_pages_is_blocked():
    async def scenario(hit, blocked):
        for path in ["/", "/mace/", "/mace/icon.svg"] + GUESSES:
            await hit(path)
        assert blocked()
    _run(scenario)


def test_flood_on_one_existing_path_is_blocked():
    async def scenario(hit, blocked):
        statuses = [await hit("/mace/stats") for _ in range(230)]
        assert blocked()
        assert statuses.index(403) <= 201
    _run(scenario)


def test_attacker_does_not_block_others():
    async def scenario(hit, blocked):
        for path in GUESSES:
            await hit(path, ip="198.51.100.9")
        assert blocked("198.51.100.9")
        assert await hit("/mace/") == 200
    _run(scenario)
