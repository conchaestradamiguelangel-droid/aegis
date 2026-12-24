# AEGIS benchmark

Black box: a throwaway web app records what reaches it, the proxy sits in front, and a request
counts as **stopped** when it never arrives. The bench imports no AEGIS code.

```bash
python bench/bench.py                 # starts AEGIS itself, writes bench-results.json
python bench/bench.py --proxy http://127.0.0.1:8080 --upstream-port 9000   # any other proxy
```

Each session comes from its own address (198.18.0.0/15, sent as `X-Forwarded-For`).

## Third-party request sets

Nothing in these was written by us. Download into one folder and pass it with `--corpora`:

```bash
git clone https://github.com/wallarm/gotestwaf                                   # MIT, testcases/
curl -O https://downloads.openappsec.io/waf-comparison-project/malicious.zip     # 0.5 MB
curl -O https://downloads.openappsec.io/waf-comparison-project/legitimate.zip    # 1.2 GB
python bench/bench.py --corpora . --legit-per-site 50
```

Each request is sent once from its own address, so this scores the per-request rules only, not
behaviour over a session. Only requests the app accepts when asked directly are scored. GoTestWAF
placeholders are rebuilt here and are an approximation; RawRequest, GraphQL and gRPC are not built.

24 December 2026. Seed 1, all malicious requests, 50 legitimate requests from each of 692 sites.

| Legitimate requests rejected (ideal: 0) | 003fa42 | with header, body and stack-decoy fixes |
|---|---|---|
| openappsec, real browsing | 2264 / 34569 (6.55%) | 26 / 34569 (0.08%) |
| GoTestWAF false-positive texts | 1 / 141 | 1 / 141 |

| Attack payloads stopped (same in both) | stopped | share |
|---|---|---|
| openappsec log4shell | 192 / 220 | 87.3% |
| openappsec SQL injection | 295 / 916 | 32.2% |
| openappsec shellshock | 12 / 48 | 25.0% |
| openappsec path traversal | 5900 / 28314 | 20.8% |
| openappsec XXE | 14 / 70 | 20.0% |
| openappsec XSS | 5682 / 41888 | 13.6% |
| openappsec command injection | 26 / 2468 | 1.1% |
| **openappsec, all** | **12121 / 73924** | **16.4%** |
| GoTestWAF attacks | 54 / 662 | 8.2% |

**AEGIS is not a web application firewall.** Its signatures miss most attack payloads.

## Sessions

The sessions in `scenarios.py` are **synthetic and written by the authors of AEGIS**. They show how
sequences are treated; they are not a detection rate.

### Results, 24 December 2026

Shared 4 CPU server, Python 3.12, single run. `91a5771` is the published code; "fix" raises the
rate threshold from 5 to 40 requests per second (over 5 s) and needs 10 missing paths in 30 s
instead of 3, counted in a sliding window.

Requests stopped, out of requests sent:

| Visitor session (ideal: 0) | 91a5771 | fix |
|---|---|---|
| one page load | 0 / 25 | 0 / 25 |
| reading five pages | 100 / 125 | 0 / 125 |
| first visit, missing icons | 6 / 31 | 0 / 31 |
| page with six broken files | 7 / 32 | 0 / 32 |
| three broken links | 2 / 5 | 0 / 5 |
| expired login | 0 / 9 | 0 / 9 |
| API client, 2 per second | 0 / 40 | 0 / 40 |
| API sync, 10 per second | 35 / 60 | 0 / 60 |
| office behind one address | 125 / 150 | 0 / 150 |
| ten visitors at once | 0 / 50 | 0 / 50 |
| search crawler | 0 / 32 | 0 / 32 |

| Attack session | 91a5771 | fix |
|---|---|---|
| secrets grabber | 5 / 5 | 5 / 5 |
| WordPress scanner (app without WordPress) | 6 / 6 | 5 / 6 |
| fast directory brute force | 97 / 100 | 90 / 100 |
| slow directory scanner (1 per 3 s) | 12 / 15 | 5 / 15 |
| very slow scanner (1 per 16 s) | 0 / 6 | 0 / 6 |
| browse first, scan later | 15 / 47 | 30 / 47 |
| password guessing, 4 per second | 0 / 60 | 0 / 60 |
| content scraper, 15 per second | 125 / 150 | 0 / 150 |

Latency (`GET /`, milliseconds, fix):

| | p50 | p95 | p99 | requests/s |
|---|---|---|---|---|
| app alone, 1 at a time | 0.47 | 0.64 | 0.76 | 2025 |
| through AEGIS, 1 at a time | 1.65 | 2.44 | 3.14 | 580 |
| app alone, 20 at a time | 6.84 | 8.28 | 14.93 | 2768 |
| through AEGIS, 20 at a time | 20.19 | 32.22 | 46.86 | 939 |

## Known gaps

- Password guessing is not stopped: 401 is deliberately ignored.
- A scanner slower than one new path every 3 seconds is not stopped unless it touches a decoy.
- With the fix, a scraper below 40 requests per second is not stopped.
