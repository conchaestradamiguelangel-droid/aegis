"""The proxy in front of a real upstream: streaming, forged headers, cross-site requests."""
import asyncio
import base64
import logging
import os
import socket
import sys
import time

import aiohttp
from aiohttp import web

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from integrations import mace_proxy  # noqa: E402
from layers.http_guard import HttpGuard  # noqa: E402

CANARY = "ak_prod_" + "a1" * 20
OTHER_SITE = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}


def _port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _upstream(request):
    if request.path == "/stream":
        response = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await response.prepare(request)
        for _ in range(4):
            await response.write(b"data: x\n\n")
            await asyncio.sleep(0.4)
        return response
    if request.path == "/cut":
        response = web.StreamResponse(headers={"Content-Length": "1000"})
        await response.prepare(request)
        await response.write(b"x" * 10)
        request.transport.close()
        return response
    if request.path == "/empty":
        return web.Response(status=204)
    if request.path == "/cached":
        return web.Response(status=304, headers={"ETag": '"v1"'})
    if request.path == "/cookies":
        response = web.Response(text="ok")
        response.set_cookie("a", "1")
        response.set_cookie("b", "2")
        return response
    if request.path == "/asked":
        return web.json_response({name: request.headers.getall(name, []) for name in
                                  ("Accept", "Accept-Encoding", "User-Agent")})
    return web.json_response({name: request.headers.getall(name, []) for name in
                              ("X-Forwarded-For", "X-Real-IP", "Forwarded", "X-Forwarded-Host")})


def _run(scenario):
    async def main():
        app = web.Application()
        app.router.add_route("*", "/{p:.*}", _upstream)
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        upstream_port, listen = _port(), _port()
        await web.TCPSite(runner, "127.0.0.1", upstream_port).start()
        banned = []

        async def on_guard(ip, verdict, method, path):
            banned.append(verdict.rule)

        proxy = mace_proxy.MaceProxy(
            target_url=f"http://127.0.0.1:{upstream_port}", listen_host="127.0.0.1", listen_port=listen,
            guard=HttpGuard(CANARY), on_guard=on_guard, guard_mode="block")
        await proxy.start()
        try:
            async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session:
                await scenario(session, f"http://127.0.0.1:{listen}", banned, proxy)
        finally:
            await proxy.stop()
            await runner.cleanup()

    asyncio.run(main())


def test_stream_arrives_as_it_is_produced():
    async def scenario(session, base, banned, proxy):
        start = time.perf_counter()
        async with session.get(base + "/stream") as response:
            await response.content.readany()
            assert time.perf_counter() - start < 1.0
            assert (await response.content.read()).count(b"data:") >= 3

    _run(scenario)


def test_broken_upstream_answer_is_not_passed_off_as_complete():
    async def scenario(session, base, banned, proxy):
        try:
            async with session.get(base + "/cut") as response:
                body = await response.read()
                assert response.status >= 500 or len(body) == 1000, "truncated body looked fine"
        except aiohttp.ClientError:
            pass

    _run(scenario)


def test_bodyless_answers_and_several_cookies():
    async def scenario(session, base, banned, proxy):
        async with session.get(base + "/empty") as response:
            assert response.status == 204 and await response.read() == b""
        async with session.get(base + "/cached") as response:
            assert response.status == 304 and response.headers["ETag"] == '"v1"'
        async with session.head(base + "/x") as response:
            assert response.status == 200
        async with session.get(base + "/cookies") as response:
            assert len(response.headers.getall("Set-Cookie")) == 2

    _run(scenario)


def test_client_cannot_forge_its_address_or_host():
    async def scenario(session, base, banned, proxy):
        forged = {"x-forwarded-for": "1.2.3.4", "x-real-ip": "1.2.3.4",
                  "Forwarded": "for=1.2.3.4", "X-Forwarded-Host": "evil.example"}
        async with session.get(base + "/echo", headers=forged) as response:
            seen = await response.json()
        assert seen == {"X-Forwarded-For": ["127.0.0.1"], "X-Real-IP": ["127.0.0.1"],
                        "Forwarded": [], "X-Forwarded-Host": []}

    _run(scenario)


def test_nothing_is_asked_of_the_app_that_the_visitor_did_not_ask():
    async def scenario(session, base, banned, proxy):
        skip = ("Accept", "Accept-Encoding", "User-Agent")
        async with aiohttp.ClientSession(skip_auto_headers=skip) as bare:
            async with bare.get(base + "/asked") as response:
                assert await response.json() == {name: [] for name in skip}

    _run(scenario)


def test_another_web_page_cannot_get_a_visitor_banned():
    async def scenario(session, base, banned, proxy):
        for path in ("/.env", "/?q=%27%20OR%201=1--", "/?k=" + CANARY):
            async with session.get(base + path, headers=OTHER_SITE) as response:
                await response.read()
        assert banned == []
        async with session.get(base + "/.env") as response:
            await response.read()
        async with session.get(base + "/", headers={**OTHER_SITE, "Authorization": "Bearer " + CANARY}) as response:
            assert response.status == 403
        assert banned == ["env_file", "canary_reuse"]

    _run(scenario)


def test_decoy_variants_are_caught():
    guard = HttpGuard(CANARY)
    for path in ("/.env;x", "/.env%20", "/.env~", "/%2eENV", "/.env/"):
        assert guard.inspect(path).rule == "env_file", path
    assert guard.inspect("/environment") is None


def test_large_bodies_cannot_exhaust_memory():
    async def scenario(session, base, banned, proxy):
        proxy._buffered = 16 * mace_proxy._MAX_BODY  # budget already in use
        async with session.post(base + "/echo", data=b"x" * (2 << 20)) as response:
            assert response.status == 503
        async with session.post(base + "/echo", data=b"small") as response:
            assert response.status == 200
        proxy._buffered = 0
        async with session.post(base + "/echo", data=b"x" * (2 << 20)) as response:
            assert response.status == 200
        assert proxy._buffered == 0

    _run(scenario)


def test_webhook_body_is_one_slack_and_discord_accept():
    from integrations.webhook_alerts import _shape

    incident = {"source": "AEGIS", "incident_type": "CREDENTIAL_THEFT", "source_ip": "198.51.100.2"}
    assert "198.51.100.2" in _shape("https://hooks.slack.com/services/T/B/x", incident)["text"]
    assert "CREDENTIAL_THEFT" in _shape("https://discord.com/api/webhooks/1/x", incident)["content"]
    assert _shape("https://siem.example.com/in", incident) == incident


def test_bait_key_is_recognised_however_it_comes_back():
    guard = HttpGuard(CANARY)
    basic = "Basic " + base64.b64encode(("deploy:" + CANARY).encode()).decode()
    for headers in ({"Authorization": basic}, {"Private-Token": CANARY}, {"apikey": CANARY}):
        assert guard.inspect("/api", headers).kind == "honeytoken", list(headers)
    assert guard.inspect("/api", {"Authorization": "Basic not-base64!!"}) is None


def test_credential_files_hand_out_the_bait():
    guard = HttpGuard(CANARY)
    for path in ("/.git-credentials", "/.netrc", "/service-account.json", "/gcp-service-account.json",
                 "/aws-credentials.json", "/app/.Git-Credentials"):
        verdict = guard.inspect(path)
        assert verdict and verdict.kind == "decoy", path
        body, status, _ = guard.decoy_response(verdict)
        assert status == 200 and CANARY.encode() in body, path


def test_archives_a_site_may_offer_are_only_bait_if_it_has_none():
    guard = HttpGuard(CANARY)
    for path in ("/backup.zip", "/backups.tar.gz", "/www.zip", "/db.7z", "/.npmrc"):
        assert guard.inspect(path).rule in ("backup_archive", "dev_dotfile"), path
    for path in ("/downloads/app-1.2.zip", "/theme.zip", "/photos.tar.gz", "/accounts.json"):
        assert guard.inspect(path) is None, path


def test_garbage_does_not_fill_the_log():
    records = []

    class Keep(logging.Handler):
        def emit(self, record):
            records.append(record)

    async def scenario(session, base, banned, proxy):
        reader, writer = await asyncio.open_connection("127.0.0.1", int(base.rsplit(":", 1)[1]))
        writer.write(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x18\x04")
        await writer.drain()
        assert b"400" in await asyncio.wait_for(reader.read(64), 5)
        writer.close()

    handler = Keep(level=logging.ERROR)
    logging.getLogger("aiohttp.server").addHandler(handler)
    try:
        _run(scenario)
    finally:
        logging.getLogger("aiohttp.server").removeHandler(handler)
    assert records == []
