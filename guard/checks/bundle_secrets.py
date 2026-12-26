"""Keys inside the JavaScript your website ships. Anything in a bundle is public: view-source shows it.

Fetches the home page, finds its script files (same host only, at most `bundle_scan_max`), and searches them for key-shaped
strings: AWS, GitHub, Stripe secret keys, Anthropic/OpenAI keys, private-key blocks, and JSON Web Tokens. A Supabase JWT is decoded
(without verifying) to see its role: `anon` is expected in a browser; `service_role` there is a CRITICAL leak because it bypasses
every row-level-security rule. Evidence shows only the first characters. Read-only."""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import urljoin, urlparse

from ..coverage import Skipped
from ..findings import Finding

SCRIPT = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
PATTERNS = [("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical"), ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "critical"),
            ("Stripe secret key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"), "critical"), ("Anthropic key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"), "critical"),
            ("OpenAI key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{40,}\b"), "critical"), ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "critical"),
            ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "critical")]


def jwt_claims(token: str) -> dict:
    try:
        part = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, IndexError):
        return {}


def scan_text(text: str, where: str) -> list[Finding]:
    out = []
    for label, pat, sev in PATTERNS:
        m = pat.search(text)
        if m:
            out.append(Finding("bundle_secrets", sev, f"{label} is inside a public JavaScript file", "Anyone who opens the site can copy it.", where,
                               evidence=m.group(0)[:4] + "…", fix="Revoke and rotate it now; keep secrets on the server and call them from your API.", tags=["secrets", "owasp-a02"]))
    for m in set(JWT.findall(text)):
        claims = jwt_claims(m)
        role = str(claims.get("role", ""))
        if role == "service_role":
            out.append(Finding("bundle_secrets", "critical", "Supabase service_role key is inside a public JavaScript file", "This key skips every row-level-security rule: whoever copies it can read and change all data.",
                               where, evidence=m[:6] + "…", fix="Rotate the JWT secret/keys in Supabase now. Use only the anon/publishable key in the browser.", tags=["secrets", "owasp-a01"]))
        elif role not in ("anon", ""):
            out.append(Finding("bundle_secrets", "medium", f"A signed token with role '{role}' is inside a public JavaScript file", "Check it is meant to be public.", where, evidence=m[:6] + "…",
                               fix="Remove it from the bundle if it grants more than anonymous access.", tags=["secrets"]))
    return out


def run(cfg, http) -> list[Finding]:
    base = cfg.base_url.rstrip("/") + "/"
    status, _, html = http.request("GET", base)
    if status not in range(200, 300):
        raise Skipped(f"home page answered {status}; cannot find scripts")
    host = urlparse(base).netloc
    urls = []
    for src in SCRIPT.findall(html):
        u = urljoin(base, src)
        if urlparse(u).netloc == host and u not in urls:
            urls.append(u)
    found = scan_text(html, base)
    old = getattr(http, "read_limit", None)
    if old is not None:
        http.read_limit = 5_000_000
    try:
        for u in urls[: cfg.bundle_scan_max]:
            s, _, js = http.request("GET", u)
            if s in range(200, 300):
                found += scan_text(js, u)
    finally:
        if old is not None:
            http.read_limit = old
    return found
