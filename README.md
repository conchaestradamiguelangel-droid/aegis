# AEGIS — decoys and inline blocking in front of your web service

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![CI](https://github.com/conchaestradamiguelangel-droid/aegis/actions/workflows/aegis_tests.yml/badge.svg)](https://github.com/conchaestradamiguelangel-droid/aegis/actions/workflows/aegis_tests.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![Live](https://img.shields.io/badge/live-aegis--pq.com-green.svg)](https://aegis-pq.com)
[![Paper](https://img.shields.io/badge/paper-Zenodo-blue.svg)](https://doi.org/10.5281/zenodo.20274935)
[![Hacker News](https://img.shields.io/badge/Hacker%20News-Show%20HN-orange)](https://news.ycombinator.com/item?id=48883787)

Automated scanners and attack agents go looking for `/.env`, `/.git/config` or `wp-login.php`.
None of your real users ever will. **AEGIS** is a small reverse proxy that answers those requests
with bait, bans whoever took it, and notices if the fake credential ever comes back.

- **Decoys** on paths no legitimate visitor asks for (`/.env`, `/.git/config`...): the first hit bans
  the IP. PHP, ASP, JSP and WordPress paths, backup archives (`/backup.zip`), `.npmrc` and
  `.gitconfig` only count when your own app answers 404 to them.
- **Bait for the agent era**: scanners now ask for the keys of AI tools (`.claude/`, `.cursor/mcp.json`,
  `.codex/`, `.mcp.json`...). Those are decoys too. `/.well-known/` discovery files are left alone.
  A request another website made the visitor's browser send is refused without banning them.
- **Bait credential**, random per installation: `.env`, VCS and credential-file decoys hand it out.
  If anyone sends it back from any IP, in any header, as a password, in the address or in the body,
  you know it was stolen from a decoy.
- **A few high-precision signatures** (SQLi, XSS, traversal, command injection, Log4Shell, SSRF).
- **Behaviour thresholds** (request rate, path diversity) for what the rules above do not see.
- Bans survive restarts and crashes. An IPv6 ban covers the whole /64. No external service required.
- **Signed record** of every decoy and signature hit (ML-DSA-87, post-quantum).

![AEGIS dashboard](docs/screenshot.png)

---

## Quick start

### Docker

```bash
git clone https://github.com/conchaestradamiguelangel-droid/aegis && cd aegis
AEGIS_TARGET=http://host.docker.internal:8000 docker compose up -d
```

`AEGIS_TARGET` is the web service you want to protect. Visitors go to port `8080`.
On every push, GitHub builds the image, puts it in front of a throwaway web server and checks
that a normal visit passes, the bait hands out a fake key, the visitor is banned and the ban
survives a restart. That check uses `docker run`; the `docker compose` command above is not
covered by it. If something fails, please open an issue.

Try it:

```bash
curl -i http://localhost:8080/        # your site
curl -i http://localhost:8080/.env    # bait: a fake key
curl -i http://localhost:8080/        # 403, you are banned for a while
```

`docker compose restart` keeps the ban. To start clean, `docker compose down -v`.

### Python 3.12+

```bash
pip install --require-hashes -r requirements.txt
python main.py --daemon --target http://localhost:8000
```

### systemd

```ini
[Service]
WorkingDirectory=/path/to/aegis
Environment="AEGIS_TARGET=http://localhost:8000"
ExecStart=/path/to/aegis/.venv/bin/python main.py --daemon
Restart=always
RestartSec=5
```

---

## Configuration

| Variable | What it does | Default |
|---|---|---|
| `AEGIS_TARGET` | Web service to protect (same as `--target`) | none |
| `AEGIS_GUARD_MODE` | Decoys and signatures: `block`, `monitor` (log only) or `off`. Behaviour thresholds block in any mode | `block` |
| `AEGIS_MAX_BODY_MB` | Largest request body accepted (held in memory) | `16` |
| `AEGIS_UPSTREAM_TIMEOUT` | Seconds your app may stay silent before the connection is dropped | `120` |
| `AEGIS_BAN_CROSS_SITE` | `1` to ban on cross-site requests too | off |
| `AEGIS_ALLOW_IPS` | IP addresses (exact, comma separated) that are never inspected or banned | none |
| `AEGIS_TRUSTED_PROXIES` | Proxies whose `X-Forwarded-For` is believed | none |
| `AEGIS_SITES` | Extra sites on local ports, `8090=http://127.0.0.1:8480,...` | none |
| `AEGIS_API_KEY` | Protects the status API | none |
| `AEGIS_TG_TOKEN`, `AEGIS_TG_CHAT` | Telegram alerts | off |
| `AEGIS_ALERT_BEHAVIOUR` | `0` to stop alerts for behaviour-only detections | on |
| `WEBHOOK_URL` | POST incidents as JSON (Discord, Slack, generic) | off |
| `SYSLOG_HOST`, `SYSLOG_PORT` | Export incidents over syslog (RFC 5424, UDP) | off |
| `ABUSEIPDB_API_KEY` | Enrich addresses with AbuseIPDB | off |

**What alerts you:** a bait credential being used, and behaviour detections. A decoy hit or a blocked
signature is banned or rejected silently and only shows in the log: on the open internet they happen
all day.

The status API (`/health`, `/status`, `/incidents`, `/metrics`) listens on `127.0.0.1:8081` only.

**Behind nginx or a load balancer**, set `AEGIS_TRUSTED_PROXIES`, or every visitor will look like
the same address.

---

## What it is not

- **Not a full web application firewall.** The rule set is deliberately small. It does not replace
  OWASP CRS, CrowdSec or SafeLine, and a determined attacker can obfuscate around it. It can run
  alongside them.
- **Not TLS.** Terminate HTTPS in front of it.
- **Not built for high traffic.** One Python process. WebSocket upgrades are not forwarded.
- **Behaviour detection does not stop the request that triggers it**: that runs in the background,
  so the next requests from that address are the ones blocked. Decoys and signatures are checked
  before forwarding, except the paths that only count on a 404, which your app gets first.
- **IPv6 is banned by /64**: someone who holds a larger range can still move on, and neighbours
  who share a /64 share the ban.
- **Not post-quantum protection of your traffic** (see below).

No third party has audited it. There is a reproducible [benchmark](bench/README.md): on third-party
request sets the signatures stop only **16% of attack payloads**, and reject 0.08% of real requests.
Use it for the decoys, not as your injection filter.

---

## How it is put together

| Component | Code | What it does today |
|---|---|---|
| Inline guard | `layers/http_guard.py` | Decoys, bait credential, signatures |
| Proxy | `integrations/mace_proxy.py` | Forwarding and ban list |
| Behaviour detector | `layers/detector.py` | Thresholds on rate and path diversity (not a trained model) |
| Lockdown | `core/lockdown.py` | Runs a set of in-process actions; it does not touch your firewall or DNS |
| State replica ("digital twin") | `core/twin.py` | In-process copies with a SHA-256 hash-chained log |
| Incident reports | `layers/forensic.py` | JSON and HTML reports, hash-chained, not signed |
| Signed ledger | `core/signed_ledger.py` | Decoy and signature hits, chained with SHA3-512 and signed with ML-DSA-87 |

The internal layer names (C0–C8, "minefield", "bubble") are older and more ambitious than what each
module does. The table above is the accurate version.

## Post-quantum cryptography: what it does and does not do

**It does one thing**: every decoy and signature hit goes into `state/logs/guard_ledger.jsonl`,
signed with ML-DSA-87 (FIPS 204), so the record can be checked even against an attacker with a
quantum computer. Copy `state/guard_ledger_key.pub` somewhere else, then:

```bash
python -m core.signed_ledger state/logs/guard_ledger.jsonl state/guard_ledger_key.pub
```

It shows whether anything signed was altered, inserted or removed. It cannot show that the last
batches were cut off, and someone who steals the private key from the server can sign a new history.

**It does not do the rest**: traffic is not encrypted with ML-KEM (that belongs to the TLS server
in front of AEGIS), and incident reports are not signed. ML-KEM-1024 and SPHINCS+ are implemented
with `pqcrypto` and pass a self-test at startup, but protect nothing yet.

---

## Tests

```bash
pip install --require-hashes -r requirements.txt -r requirements-test.txt
pytest
```

CI runs this and a set of internal attack simulations
(`tests/redteam_*.py`). Those simulations call AEGIS classes directly: they are not a penetration
test.

## Live demo

[aegis-pq.com](https://aegis-pq.com) · [dashboard](https://aegis-pq.com/dashboard)

---

## Intellectual property

Registered with the Spanish Intellectual Property Registry.

- File: 8NT20260502456 (admitted 27 April 2026)
- Author: Miguel Angel Concha Estrada
- Registered title: AEGIS -- Sistema Autonomo de Ciberdefensa Post-Cuantica

GPL v3: free to use, study, modify and distribute. Derivative works must remain open source under
the same license.

## Contributing

Most useful right now: decoys for more software, false positives from real traffic, and a
reproducible benchmark. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Contact and related projects

- Web: https://aegis-pq.com · Email: contacto@aegis-pq.com
- [Ekurhive](https://ekurhive.macefullmarket.com), a meeting place for AI agents, by the same author
