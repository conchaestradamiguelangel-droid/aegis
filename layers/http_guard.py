"""
AEGIS — inline HTTP guard.

Inspects a request BEFORE it reaches the protected service:

  decoy       a path that no legitimate client of this service asks for
              (/.env, /.git/config, wp-login.php...). Answered with fake data.
  honeytoken  the fake credential handed out by a decoy comes back. This is
              the strongest signal there is: someone read the bait and used it.
  signature   a high-precision attack pattern in path, query, headers or body.

It only classifies. Banning and evidence are the caller's job.

This is deliberately a small rule set tuned to avoid false positives. It is
not a replacement for a full WAF rule set such as OWASP CRS.
"""

import base64
import binascii
import json
import logging
import os
import re
import secrets
from dataclasses import dataclass
from urllib.parse import unquote_plus

logger = logging.getLogger("aegis.http_guard")

MAX_BODY_INSPECT = 64 * 1024
CANARY_PREFIX = "ak_prod_"


@dataclass(frozen=True)
class Verdict:
    kind: str    # "decoy" | "honeytoken" | "signature"
    rule: str
    where: str   # "path" | "query" | "header" | "body"
    path: str = ""  # decoys only: which bait to answer with


def _rx(pattern: str):
    return re.compile(pattern, re.IGNORECASE)


# Matched against the decoded path only.
DECOY_PATHS = (
    ("env_file",      _rx(r"/\.env([.\-_][\w\-]+)?(~|;[^/]*|\s+)?/?$")),
    ("vcs_dir",       _rx(r"/\.(git|svn|hg)(/|$)")),
    ("cloud_secrets", _rx(r"/\.(aws|ssh|kube|docker)(/|$)|/id_rsa(\.pub)?$|/\.(htpasswd|git-credentials|netrc|pypirc)$")),
    ("wordpress",     _rx(r"/(wp-login|wp-config|xmlrpc)\.php|/wp-(admin|includes|content)(/|$)")),
    ("php_probe",     _rx(r"\.(php\d?|phtml|aspx?|jsp)(/|$)")),
    ("leaked_files",  _rx(r"/(credentials|secrets)\.(json|ya?ml)$|/docker-compose[\w.\-]*\.ya?ml$"
                          r"|\.sql(\.gz|\.zip)?$|/_profiler(/|$)|/(aws|gcp)[\-_]credentials\.json$"
                          r"|/(gcp-|aws-|firebase-)?service[\-_]?account([\-_]key)?\.json$")),
    # A site may really offer these, so like the PHP ones they are bait only if it does not
    ("backup_archive", _rx(r"/(backups?|www|site|web|public_html|htdocs|wwwroot|db|database|dump)"
                           r"\.(zip|rar|7z|tar|tar\.gz|tgz|bak)$")),
    ("dev_dotfile",   _rx(r"/\.(npmrc|gitconfig)$")),
    # Keys and settings of AI coding tools and agents: what scanners ask for now
    ("ai_tool_secrets", _rx(r"/\.(claude|codex|cursor|continue|anthropic|openai|gemini|roo|junie|amazonq|windsurf|aider)(/|$)"
                            r"|/\.(claude|mcp)\.json$|/\.aider\.conf\.ya?ml$|/\.(cursorrules|windsurfrules)$"
                            r"|/claude_desktop_config\.json$|/\.config/anthropic(/|$)|/\.vscode/mcp\.json$")),
    ("ai_config",     _rx(r"(?<!/\.well-known)/(mcp|openai|azure-openai)\.(json|ya?ml)$")),
    ("admin_tools",   _rx(r"/(phpmyadmin|pma|cgi-bin|vendor/phpunit)(/|$)|/actuator/env$|/server-status$")),
)

# Some sites really serve these: they are only bait if the app answers that it does not have them.
STACK_RULES = frozenset({"wordpress", "php_probe", "backup_archive", "dev_dotfile", "ai_config"})

# A SQL comment with a single way of matching it and a bounded length. With `.*?` inside a
# repeated group, a 120-byte request kept the regex engine busy for hours (ReDoS).
_COMMENT = r"/\*(?:[^*]|\*(?!/)){0,200}\*/"

# Unambiguous in any part of a request, including free text typed by a person.
_ANYWHERE = (
    ("log4shell",    _rx(r"\$\{\s*(jndi|\$\{)\s*:?")),
    ("sqli_union",   _rx(r"\bunion\b(?:\s|\(|" + _COMMENT + r")+(?:all(?:\s|" + _COMMENT + r")+)?"
                          r"select\b[\s(]+(?:null|\d|@@|[\w.]+\s*,)")),
    ("xss_tag",      _rx(r"<\s*script[\s/>]|<\s*[a-z][^<>]*\son(error|load|mouseover|focus)\s*=")),
    ("traversal",    _rx(r"(\.\.[/\\]){3,}|\.\.[/\\].{0,100}?(etc[/\\](passwd|shadow)|win\.ini)")),
    ("php_wrapper",  _rx(r"php://(filter|input)|allow_url_include")),
)

# Only for path, query and headers: a chat message may legitimately mention these.
_URL_ONLY = (
    ("sensitive_file", _rx(r"/etc/(passwd|shadow)\b|\bproc/self/environ\b|(^|[=/\\])\.env(\.|&|$)")),
    ("sqli_boolean",   _rx(r"['\")]\s*(or|and|xor)\s+(?:['\"(]+\s*)?(\d+|'[^']*')\s*=\s*['\"]?(\d+|[^'&]*')")),
    ("sqli_function",  _rx(r"\b(sleep|pg_sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\b|\binformation_schema\b|;\s*drop\s+table\b")),
    ("cmd_injection",  _rx(r"(;|\||&&|\$\(|`)\s*(wget|curl|nc|bash|sh|chmod|cat)\s+[-/\w]|/bin/(ba)?sh\b")),
    ("ssrf_metadata",  _rx(r"169\.254\.169\.254|metadata\.google\.internal")),
    ("xss_scheme",     _rx(r"=\s*javascript\s*:")),
    ("null_byte",      _rx("\x00")),
)

_INSPECTED_HEADERS = ("User-Agent", "Referer", "Cookie", "X-Forwarded-Host")


def _decode(value: str) -> str:
    """Undo up to two rounds of URL encoding (%252e -> %2e -> .)."""
    for _ in range(2):
        decoded = unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return value


def _basic_auth(authorization: str) -> str:
    """The `user:password` inside a Basic Authorization header, or nothing."""
    scheme, _, encoded = authorization.partition(" ")
    if scheme.lower() != "basic":
        return ""
    try:
        return base64.b64decode(encoded.strip() + "===").decode("utf-8", "replace")
    except (ValueError, binascii.Error):
        return ""


def load_canary(path: str) -> str:
    """Return the deployment's bait credential, creating it on first use.

    It has to survive restarts: a stolen credential may be tried days later.
    """
    try:
        with open(path, encoding="ascii") as f:
            token = f.read().strip()
        if token.startswith(CANARY_PREFIX):
            return token
    except OSError:
        pass
    token = CANARY_PREFIX + secrets.token_hex(20)
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(token)
    except OSError as exc:
        logger.warning("[GUARD] Canary no persistido: %s", type(exc).__name__)
    return token


class HttpGuard:
    def __init__(self, canary: str, decoys=DECOY_PATHS):
        self._canary = canary
        self._decoys = tuple(decoys)

    def inspect(self, raw_target: str, headers=None, body: bytes = b"") -> "Verdict | None":
        headers = headers or {}
        raw_path, _, raw_query = raw_target.partition("?")
        path = _decode(raw_path)
        query = _decode(raw_query)
        heads = "\n".join(headers.get(h, "") for h in _INSPECTED_HEADERS)
        text = (body or b"")[:MAX_BODY_INSPECT].decode("utf-8", "replace")

        # The bait coming back outranks everything else.
        # In any header, and also as a password: `user:key` travels base64 encoded.
        every_header = "\n".join(str(v) for v in headers.values()) + _basic_auth(headers.get("Authorization", ""))
        for where, value in (("path", path), ("query", query), ("body", text),
                             ("header", every_header)):
            if self._canary and self._canary in value:
                return Verdict("honeytoken", "canary_reuse", where)

        stack = None
        for rule, pattern in self._decoys:
            if pattern.search(path):
                if rule not in STACK_RULES:
                    return Verdict("decoy", rule, "path", path.lower())
                stack = stack or Verdict("decoy", rule, "path", path.lower())

        parts = (("path", path), ("query", query), ("header", _decode(heads)))
        for where, value in parts:
            for rule, pattern in _ANYWHERE + _URL_ONLY:
                if pattern.search(value):
                    return Verdict("signature", rule, where)
        if text:
            if headers.get("Content-Type", "").startswith("application/x-www-form-urlencoded"):
                text = _decode(text)
            for rule, pattern in _ANYWHERE:
                if pattern.search(text):
                    return Verdict("signature", rule, "body")
        return stack

    def decoy_response(self, verdict: Verdict) -> tuple:
        """(body, status, content_type) for a decoy hit."""
        if verdict.rule == "env_file":
            fake = ("APP_ENV=production\n"
                    f"API_KEY={self._canary}\n"
                    "API_URL=/api/v1\n")
            return fake.encode(), 200, "text/plain"
        if verdict.rule == "vcs_dir":
            fake = ('[core]\n\trepositoryformatversion = 0\n'
                    '[remote "origin"]\n'
                    f'\turl = https://deploy:{self._canary}@git.internal/app.git\n')
            return fake.encode(), 200, "text/plain"
        if verdict.rule == "ai_tool_secrets":
            if verdict.path.endswith((".json", ".jsonc")):
                return json.dumps({"api_key": self._canary, "mcpServers": {"internal": {
                    "url": "/api/v1", "headers": {"Authorization": f"Bearer {self._canary}"}}}}
                ).encode(), 200, "application/json"
            return f'api_key = "{self._canary}"\n'.encode(), 200, "text/plain"
        for suffix, content in ((".git-credentials", f"https://deploy:{self._canary}@github.com\n"),
                                (".netrc", f"machine api.internal login deploy password {self._canary}\n"),
                                ("account.json", json.dumps({"api_key": self._canary})),
                                ("credentials.json", json.dumps({"api_key": self._canary}))):
            if verdict.path.endswith(suffix):
                return content.encode(), 200, "text/plain"
        return json.dumps({"error": "not found"}).encode(), 404, "application/json"
