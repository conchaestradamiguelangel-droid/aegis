"""No decoy or signature may take long on hostile input: the proxy runs on a single thread."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from layers import http_guard as g  # noqa: E402

SIZE = 64 * 1024
PIECES = ["a", "1", " ", "<", "<a", "< ", "'", "' ", '"', ")", "(", ") or (", ";", "; ", "=", "= ", "|",
          "&", "$", "${", "$(", "`", "/", "\\", ".", "..", "../", "/*", "*/", "/**/", "*", "-", "%25",
          "union ", "union/*", "union/**/", "union(", "select ", "all ", "sleep(", "' or ", "or ",
          "1=1 ", ".env", "/.env.", ".php", "/docker-compose", "/wp-admin", ".sql", " on", " onerror"]
PREFIXES = ["", "<", "<a", "union", "union ", "union all ", "union select ", "' or ", "' or '", "$(", "${",
            "../", "/docker-compose", "/.env.", "=", ";", "'", "/*"]


def test_patterns_stay_fast_on_hostile_input():
    patterns = [(name, rx) for name, rx in g.DECOY_PATHS + g._ANYWHERE + g._URL_ONLY]
    began = time.perf_counter()
    for piece in PIECES:
        body = piece * (SIZE // len(piece))
        for prefix in PREFIXES:
            text = prefix + body
            for name, rx in patterns:
                start = time.perf_counter()
                rx.search(text)
                took = time.perf_counter() - start
                assert took < 0.75, f"{name}: {took:.2f}s on {prefix!r} + {piece!r} repeated"
        assert time.perf_counter() - began < 300


def test_known_redos_payloads():
    guard = g.HttpGuard("ak_prod_" + "a1" * 20)
    for payload in ("union" + "/**/" * 4000 + "x", "<" + "a" * 65000, "union/*" * 9000):
        start = time.perf_counter()
        guard.inspect("/x", {}, payload.encode())
        assert time.perf_counter() - start < 1.0
    assert guard.inspect("/?q=1+union/**/all/**/select+null,null").rule == "sqli_union"
    assert guard.inspect("/?q=<img src=x onerror=alert(1)>").rule == "xss_tag"
