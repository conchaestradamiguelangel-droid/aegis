"""Visitor and attacker sessions.

SYNTHETIC: written by the authors of AEGIS from ordinary browser, API-client and scanner
behaviour. They show how the proxy treats sequences; they are not a detection-rate measure.
"""
import random
from dataclasses import dataclass, field

GAP_S = 2.5  # quiet time between sessions, so one does not look coordinated with the next

# Paths the throwaway app does not have, and paths that ask for a password.
_MISSING = {"/favicon.ico", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png",
            "/robots.txt", "/sitemap.xml"}


def status_for(path: str) -> int:
    # The session app is not built with PHP or WordPress.
    if path in _MISSING or path.startswith(("/old-", "/nx/", "/wp-")) or path.endswith(".php"):
        return 404
    if path.startswith("/api/private") or path == "/login-fail":
        return 401
    return 200


@dataclass
class Req:
    path: str
    method: str = "GET"
    client: int = 0  # 0 = the session's address; n = another visitor
    headers: dict = field(default_factory=dict)
    body: bytes | None = None


@dataclass
class Scenario:
    kind: str  # "visitor" (nothing should be stopped) or "attack"
    name: str
    what: str
    batches: list  # [([Req, ...] sent at once, seconds to wait afterwards)]


def _page(i: int) -> list:
    """One page view as a browser does it: the document, then its files six at a time."""
    assets = [f"/static/css/{i}-{n}.css" for n in range(3)] + \
             [f"/static/js/{i}-{n}.js" for n in range(8)] + \
             [f"/static/img/{i}-{n}.webp" for n in range(13)]
    out = [([Req(f"/page/{i}")], 0.05)]
    out += [([Req(p) for p in assets[k:k + 6]], 0.02) for k in range(0, len(assets), 6)]
    return out


def build() -> list:
    visitors = [
        Scenario("visitor", "one page load", "a page with 24 files", _page(1)),
        Scenario("visitor", "reading five pages", "five page loads, four seconds apart",
                 [b for i in range(2, 7) for b in _page(i)[:-1] + [(_page(i)[-1][0], 4.0)]]),
        Scenario("visitor", "first visit, missing icons", "page plus the icons a browser asks for",
                 _page(7) + [([Req("/favicon.ico")], 0.3), ([Req("/apple-touch-icon.png")], 0.3),
                             ([Req("/apple-touch-icon-precomposed.png")], 0.3), ([Req("/")], 2.0),
                             ([Req("/about")], 1.0), ([Req("/contact")], 0.5)]),
        Scenario("visitor", "page with six broken files", "a site with stale asset links",
                 _page(20) + [([Req(f"/old-asset-{n}.png") for n in range(6)], 0.2), ([Req("/about")], 1.0)]),
        Scenario("visitor", "three broken links", "follows three dead links, then goes on",
                 [([Req(p)], 2.0) for p in ("/old-pricing", "/old-blog", "/old-team", "/", "/blog")]),
        Scenario("visitor", "expired login", "an app retries private calls and gets 401",
                 [([Req(f"/api/private/{n}")], 0.5) for n in range(8)] + [([Req("/")], 1.0)]),
        Scenario("visitor", "api client, 2 per second", "steady polling for 20 seconds",
                 [([Req("/api/status")], 0.5) for _ in range(40)]),
        Scenario("visitor", "api sync, 10 per second", "a script reads 60 records",
                 [([Req(f"/api/items/{n}")], 0.1) for n in range(60)]),
        Scenario("visitor", "office behind one address", "six people load a page within seconds",
                 [b for i in range(8, 14) for b in _page(i)]),
        Scenario("visitor", "ten visitors at once", "ten different addresses at the same moment",
                 [([Req(f"/page/{n}", client=n) for n in range(1, 11)], 0.5) for _ in range(5)]),
        Scenario("visitor", "search crawler", "robots, sitemap and 30 pages at 1 per second",
                 [([Req(p)], 1.0) for p in ["/robots.txt", "/sitemap.xml"]
                  + [f"/page/{n}" for n in range(100, 130)]]),
    ]
    scan = ["admin", "backup", "config", "db", "test", "old", "dev", "tmp", "api", "private"]
    attacks = [
        Scenario("attack", "secrets grabber", "asks for /.env, then browses",
                 [([Req(p)], 0.5) for p in ["/.env", "/", "/admin", "/api/users", "/login"]]),
        Scenario("attack", "wordpress scanner", "usual WordPress probes",
                 [([Req(p)], 0.3) for p in ["/wp-login.php", "/xmlrpc.php", "/wp-admin/",
                                             "/wp-config.php.bak", "/", "/contact"]]),
        Scenario("attack", "fast directory brute force", "100 guessed paths, 10 per second",
                 [([Req(f"/nx/{random.choice(scan)}-{n}")], 0.1) for n in range(100)]),
        Scenario("attack", "slow directory scanner", "15 guessed paths, one every 3 seconds",
                 [([Req(f"/nx/{scan[n % len(scan)]}{n}")], 3.0) for n in range(15)]),
        Scenario("attack", "very slow scanner", "6 guessed paths, one every 16 seconds",
                 [([Req(f"/nx/{scan[n]}")], 16.0) for n in range(6)]),
        Scenario("attack", "browse first, scan later", "35 seconds of normal pages, then 40 guessed paths",
                 [([Req(f"/page/{n}")], 5.0) for n in range(7)]
                 + [([Req(f"/nx/{random.choice(scan)}-late{n}")], 0.1) for n in range(40)]),
        Scenario("attack", "password guessing", "60 failed logins, 4 per second",
                 [([Req("/login-fail", "POST", body=f"u=admin&p=guess{n}".encode())], 0.25)
                  for n in range(60)]),
        Scenario("attack", "content scraper", "150 pages, 15 per second",
                 [([Req(f"/page/{n}")], 0.066) for n in range(150)]),
    ]
    return visitors + attacks
