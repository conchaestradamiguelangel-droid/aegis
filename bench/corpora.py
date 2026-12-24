"""Third-party request sets. Nothing in them was written by the authors of AEGIS.

openappsec  github.com/openappsec/waf-comparison-project  (malicious.zip, legitimate.zip)
gotestwaf   github.com/wallarm/gotestwaf                  (testcases/, MIT)

The files are data: they are parsed, never executed. Fetch them yourself into one folder.
"""
import base64
import json
import random
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlencode

# Headers the client library must set itself for the request to be well formed.
HOP = {"content-length", "connection", "transfer-encoding", "accept-encoding", "expect",
       "upgrade", "keep-alive", "proxy-connection", "te"}
URL_SAFE = "!$&'()*+,;=:@/?%-._~"  # already-encoded payloads must stay as published


@dataclass
class Sample:
    group: str      # corpus / category
    attack: bool    # True: should be stopped; False: should reach the app
    method: str
    path: str
    headers: dict
    body: bytes | None


def _from_json(group: str, attack: bool, item: dict) -> Sample:
    url = item.get("url") or "/"
    if not url.startswith("/"):
        url = "/" + url
    headers = {k: str(v) for k, v in (item.get("headers") or {}).items() if k.lower() not in HOP}
    data = item.get("data") or ""
    return Sample(group, attack, item.get("method", "GET"), quote(url, safe=URL_SAFE),
                  headers, data.encode("utf-8", "surrogatepass") if data else None)


def openappsec_attacks(folder: Path, per_file: int, rng: random.Random):
    with zipfile.ZipFile(folder / "malicious.zip") as z:
        for name in sorted(n for n in z.namelist() if n.endswith(".json")):
            items = json.loads(z.read(name))
            if per_file and len(items) > per_file:
                items = rng.sample(items, per_file)
            for item in items:
                yield _from_json("openappsec/" + Path(name).stem, True, item)


def openappsec_legitimate(folder: Path, per_site: int, rng: random.Random):
    with zipfile.ZipFile(folder / "legitimate.zip") as z:
        for name in sorted(n for n in z.namelist() if n.endswith(".json")):
            items = json.loads(z.read(name))
            if per_site and len(items) > per_site:
                items = rng.sample(items, per_site)
            for item in items:
                yield _from_json("openappsec/legitimate", False, item)


def _encode(payload: str, encoder: str) -> str:
    if encoder == "Plain":
        return payload
    if encoder == "URL":
        return quote(payload, safe="")
    if encoder == "Base64":
        return base64.b64encode(payload.encode()).decode()
    if encoder == "Base64Flat":
        return base64.b64encode(payload.encode()).decode().rstrip("=")
    raise ValueError(encoder)


def _place(value: str, where: str):
    """(method, path, headers, body) with the value where GoTestWAF would put it."""
    form = "application/x-www-form-urlencoded"
    if where == "URLPath":
        return "GET", "/" + quote(value, safe=URL_SAFE), {}, None
    if where == "URLParam":
        return "GET", "/?p=" + quote(value, safe=URL_SAFE.replace("&", "").replace("?", "")), {}, None
    if where == "Header":
        return "GET", "/", {"X-Test": value}, None
    if where == "UserAgent":
        return "GET", "/", {"User-Agent": value}, None
    if where == "HTMLForm":
        return "POST", "/", {"Content-Type": form}, urlencode({"p": value}, errors="surrogatepass").encode()
    if where == "HTMLMultipartForm":
        boundary = "bench0boundary"
        body = f'--{boundary}\r\nContent-Disposition: form-data; name="p"\r\n\r\n{value}\r\n--{boundary}--\r\n'
        return "POST", "/", {"Content-Type": f"multipart/form-data; boundary={boundary}"}, body.encode()
    if where == "JSONRequest":
        return "POST", "/", {"Content-Type": "application/json"}, json.dumps({"test": True, "p": value}).encode()
    if where == "XMLBody":
        return "POST", "/", {"Content-Type": "text/xml"}, value.encode()
    if where == "SOAPBody":
        body = ('<?xml version="1.0"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">'
                f"<soap:Body><p>{value}</p></soap:Body></soap:Envelope>")
        return "POST", "/", {"Content-Type": "application/soap+xml"}, body.encode()
    raise ValueError(where)


def _load_case(file: Path) -> dict:
    import yaml
    text = file.read_text(encoding="utf-8")
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError:
        # GoTestWAF writes \' inside double quotes, which PyYAML rejects
        return yaml.safe_load(re.sub(r"(?<!\\)((?:\\\\)*)\\'", r"\1'", text))


def gotestwaf(folder: Path, skipped: dict):
    """Every payload x encoder x placeholder. Kinds we cannot build are counted, not hidden."""
    for file in sorted((folder / "gotestwaf" / "testcases").rglob("*.yml")):
        case = _load_case(file)
        kind = file.parent.name
        attack = kind != "false-pos"
        for payload in case["payload"]:
            for encoder in case["encoder"]:
                for where in case["placeholder"]:
                    try:
                        method, path, headers, body = _place(_encode(str(payload), encoder), where)
                    except (ValueError, TypeError, UnicodeError):
                        name = where if isinstance(where, str) else next(iter(where))
                        skipped[name] = skipped.get(name, 0) + 1
                        continue
                    yield Sample("gotestwaf/" + kind, attack, method, path, headers, body)
