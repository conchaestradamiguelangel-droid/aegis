#!/usr/bin/env python3
"""Black-box benchmark for AEGIS (or any reverse proxy).

A throwaway web app records which requests reach it. The proxy sits in front of it.
A request is "stopped" when it never arrives at the app. Nothing here imports AEGIS code.

    python bench/bench.py                      # starts AEGIS itself
    python bench/bench.py --proxy http://127.0.0.1:8080 --upstream-port 9000
"""
import argparse
import asyncio
import json
import os
import platform
import random
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import aiohttp
from aiohttp import web
from yarl import URL

import corpora
import scenarios

REPO = Path(__file__).resolve().parent.parent
# Set BENCH_EXAMPLES=1 to keep samples of rejected real requests in the report (for debugging)
DEBUG_EXAMPLES = bool(os.environ.get("BENCH_EXAMPLES"))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class App:
    """The protected web app: remembers what arrived and answers like a small site."""

    def __init__(self, serves_everything: bool = False):
        self.seen: set[str] = set()
        self.serves_everything = serves_everything  # third-party sets: it is their own site

    async def handle(self, request: web.Request) -> web.Response:
        await request.read()
        self.seen.add(request.headers.get("X-Bench-Id", ""))
        status = 200 if self.serves_everything else scenarios.status_for(request.path)
        return web.Response(status=status, text=f"app {status}\n")

    async def start(self, port: int) -> web.AppRunner:
        app = web.Application(client_max_size=16 * 1024 * 1024)
        app.router.add_route("*", "/{tail:.*}", self.handle)
        # Generous limits: what the app accepts directly is what the proxy is scored on.
        runner = web.AppRunner(app, access_log=None, max_line_size=262144, max_field_size=262144)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", port).start()
        return runner


class Client:
    def __init__(self, session: aiohttp.ClientSession, app: App):
        self.session, self.app, self._n = session, app, 0

    async def send(self, base: str, ip: str, method: str, path: str,
                   headers: dict | None = None, body: bytes | None = None):
        """Returns (reached_app, status); status is None when the request cannot be sent."""
        self._n += 1
        rid = str(self._n)
        head = {"User-Agent": "Mozilla/5.0 (bench)", **(headers or {}),
                "X-Bench-Id": rid, "X-Forwarded-For": ip}
        try:
            async with self.session.request(method, URL(base + path, encoded=True), headers=head,
                                            data=body, allow_redirects=False) as resp:
                await resp.read()
                return rid in self.app.seen, resp.status
        except (aiohttp.ClientError, ValueError, UnicodeError, asyncio.TimeoutError):
            return rid in self.app.seen, None


def ip_for(n: int) -> str:
    """Distinct client addresses from 198.18.0.0/15, reserved for benchmarking."""
    return f"198.{18 + (n >> 16)}.{(n >> 8) & 255}.{n & 255}"


async def run_sessions(client: Client, proxy: str, groups: list, first_ip: int) -> list:
    results = []
    for index, sc in enumerate(groups):
        ip = ip_for(first_ip + index * 64)
        sent = stopped = 0
        first_stop = None
        for batch, pause in sc.batches:
            outcomes = await asyncio.gather(*[
                client.send(proxy, ip_for(first_ip + index * 64 + r.client) if r.client else ip,
                            r.method, r.path, r.headers, r.body) for r in batch])
            for reached, status in outcomes:
                sent += 1
                if not reached:
                    stopped += 1
                    first_stop = first_stop or sent
            await asyncio.sleep(pause)
        results.append({"name": sc.name, "kind": sc.kind, "what": sc.what, "sent": sent,
                        "stopped": stopped, "first_stopped_request": first_stop})
        print(f"  {sc.kind:7} {sc.name:28} sent={sent:4} stopped={stopped:4} first={first_stop}", flush=True)
        await asyncio.sleep(scenarios.GAP_S)
    return results


def pct(values: list, q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(q * len(ordered)))]


async def run_corpora(client: Client, upstream: str, proxy: str, samples, concurrency: int) -> dict:
    """One address per request. Only requests the app accepts directly are scored."""
    groups: dict = {}
    counter = iter(range(1, 1 << 24))

    async def worker():
        for sample in samples:  # one shared generator
            row = groups.setdefault(sample.group, {
                "attack": sample.attack, "sent": 0, "unsendable": 0, "stopped": 0, "how": {}})
            args = (sample.method, sample.path, sample.headers, sample.body)
            arrives, _ = await client.send(upstream, "10.0.0.1", *args)
            if not arrives:
                row["unsendable"] += 1
                continue
            n = next(counter)
            ip = f"10.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}"
            reached, status = await client.send(proxy, ip, *args)
            row["sent"] += 1
            if not reached:
                row["stopped"] += 1
                row["how"][str(status)] = row["how"].get(str(status), 0) + 1
                if DEBUG_EXAMPLES and not sample.attack and len(row.setdefault("examples", [])) < 400:
                    row["examples"].append({"status": status, "method": sample.method, "path": sample.path[:200],
                                            "headers": sorted(sample.headers), "body": len(sample.body or b"")})
            if row["sent"] % 5000 == 0:
                print(f"    {sample.group}: {row['sent']}", flush=True)

    await asyncio.gather(*[worker() for _ in range(concurrency)])
    return groups


def third_party(folder: Path, args, skipped: dict):
    rng = random.Random(args.seed)
    yield from corpora.gotestwaf(folder, skipped)
    yield from corpora.openappsec_attacks(folder, args.attacks_per_file, rng)
    yield from corpora.openappsec_legitimate(folder, args.legit_per_site, rng)


async def latency(client: Client, base: str, n: int, concurrency: int, first_ip: int) -> dict:
    times: list[float] = []
    lost = 0
    queue = iter(range(n))

    async def worker():
        nonlocal lost
        for i in queue:
            start = time.perf_counter()
            reached, _ = await client.send(base, ip_for(first_ip + i), "GET", "/")
            times.append((time.perf_counter() - start) * 1000)
            lost += not reached

    began = time.perf_counter()
    await asyncio.gather(*[worker() for _ in range(concurrency)])
    return {"requests": n, "concurrency": concurrency, "not_delivered": lost,
            "p50_ms": round(statistics.median(times), 2), "p95_ms": round(pct(times, .95), 2),
            "p99_ms": round(pct(times, .99), 2), "req_per_s": round(n / (time.perf_counter() - began))}


def start_aegis(upstream: str, workdir: Path) -> tuple:
    port, status_port = free_port(), free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AEGIS_", "ENLIL_"))}
    env["AEGIS_TRUSTED_PROXIES"] = "127.0.0.1"  # the bench plays the load balancer
    log = open(workdir / "aegis.log", "wb")
    proc = subprocess.Popen(
        [sys.executable, str(REPO / "main.py"), "--daemon", "--target", upstream,
         "--mace-port", str(port), "--status-port", str(status_port),
         "--state-dir", str(workdir / "state")],
        cwd=str(workdir), env=env, stdout=log, stderr=subprocess.STDOUT)
    return proc, f"http://127.0.0.1:{port}", port


async def wait_port(port: int, proc) -> None:
    for _ in range(150):
        if proc and proc.poll() is not None:
            raise SystemExit("the proxy exited during startup")
        try:
            _, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.close()
            return
        except OSError:
            await asyncio.sleep(0.2)
    raise SystemExit("the proxy did not open its port")


async def main(args) -> None:
    random.seed(args.seed)
    app = App(serves_everything=bool(args.corpora))
    upstream_port = args.upstream_port or free_port()
    upstream = f"http://127.0.0.1:{upstream_port}"
    runner = await app.start(upstream_port)
    workdir = Path(tempfile.mkdtemp(prefix="aegis-bench-", dir=args.tmp))
    proc = None
    if args.proxy:
        proxy = args.proxy.rstrip("/")
    else:
        proc, proxy, port = start_aegis(upstream, workdir)
        await wait_port(port, proc)
    try:
        connector = aiohttp.TCPConnector(limit=64)
        async with aiohttp.ClientSession(connector=connector, cookie_jar=aiohttp.DummyCookieJar(),
                                         timeout=aiohttp.ClientTimeout(total=10)) as session:
            client = Client(session, app)
            lat, sessions, groups, skipped = {}, [], {}, {}
            if args.corpora:
                print("Third-party request sets", flush=True)
                groups = await run_corpora(client, upstream, proxy,
                                           third_party(Path(args.corpora), args, skipped), 8)
            else:
                print("Latency (app alone, then through the proxy)", flush=True)
                lat = {}
                for conc in (1, 20):
                    lat[f"direct_c{conc}"] = await latency(client, upstream, args.latency_requests, conc, 0)
                    lat[f"proxy_c{conc}"] = await latency(client, proxy, args.latency_requests, conc, conc * 5000)
                    await asyncio.sleep(scenarios.GAP_S)
                print("Sessions", flush=True)
                sessions = await run_sessions(client, proxy, scenarios.build(), 40000)
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
        await runner.cleanup()

    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"],
                            capture_output=True, text=True).stdout.strip() or args.commit
    report = {"commit": commit, "python": platform.python_version(), "cpus": os.cpu_count(),
              "seed": args.seed, "latency": lat, "sessions": sessions, "corpora": groups,
              "placeholders_not_built": skipped}
    Path(args.out).write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(f"\nwritten {args.out}   proxy log: {workdir / 'aegis.log'}")
    for name, row in lat.items():
        print(f"  {name:11} {row}")
    for name, row in sorted(groups.items()):
        share = 100 * row["stopped"] / max(1, row["sent"])
        print(f"  {'attack ' if row['attack'] else 'legit  '} {name:28} sent={row['sent']:6} "
              f"stopped={row['stopped']:6} ({share:5.2f}%) unsendable={row['unsendable']} how={row['how']}")
    if skipped:
        print("  placeholders not built:", skipped)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", help="benchmark a proxy that is already running")
    ap.add_argument("--upstream-port", type=int, help="port for the throwaway app")
    ap.add_argument("--corpora", help="folder with third-party request sets (see corpora.py)")
    ap.add_argument("--attacks-per-file", type=int, default=0, help="sample size, 0 = all")
    ap.add_argument("--legit-per-site", type=int, default=100, help="sample size, 0 = all")
    ap.add_argument("--latency-requests", type=int, default=1500)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", default="bench-results.json")
    ap.add_argument("--tmp", default=None, help="directory for the proxy state")
    ap.add_argument("--commit", default="unknown", help="used when there is no git checkout")
    asyncio.run(main(ap.parse_args()))
