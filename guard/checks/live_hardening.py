"""Four small live checks about how the deployed app answers. All read-only.

host_headers   A forged Host / X-Forwarded-Host header must not appear in the response (password-reset links and caches get poisoned).
https_redirect Plain http:// must redirect to https:// (only when base_url is https; localhost is skipped).
response_leaks JSON answers on probe_paths and list_routes must not contain keys such as password_hash, secret, api_key, token, otp,
               card/aadhaar/pan numbers, or stack traces. Reports the key name, never the value.
webhooks       `webhook_paths` are POSTed an unsigned, empty event. A route that accepts it (2xx) trusts anyone."""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from ..coverage import Skipped
from ..findings import Finding

SENSITIVE_KEY = re.compile(r"^(password(_hash)?|passwd|hashed_password|secret|client_secret|api_?key|service_?role|private_?key|access_?token|refresh_?token|otp|totp_secret|"
                           r"card_?number|cvv|aadhaar|pan_?number|ssn)$", re.I)
TRACE = re.compile(r"Traceback \(most recent call last\)|\bat [\w.$]+\([\w./:-]+:\d+:\d+\)|psycopg\w*\.errors|sqlalchemy\.exc|syntaxerror at or near", re.I)
EVIL_HOST = "guard-forged-host.invalid"


def host_evaluate(path: str, status: int, headers: dict, body: str) -> list[Finding]:
    hay = body + " ".join(f"{k}: {v}" for k, v in headers.items())
    if EVIL_HOST in hay:
        return [Finding("host_headers", "medium", f"Forged Host header is reflected: {path}", "The server used an attacker-supplied host name in its answer. In links it builds (password reset, email verification) "
                        "or in cached pages, that lets an attacker poison them.", path, evidence=f"X-Forwarded-Host: {EVIL_HOST}", fix="Build absolute links from a configured public URL, and set allowed hosts (TrustedHostMiddleware / ALLOWED_HOSTS).", tags=["owasp-a05"])]
    return []


def run_host_headers(cfg, http) -> list[Finding]:
    found = []
    for p in cfg.probe_slice():
        s, h, b = http.request("GET", cfg.base_url.rstrip("/") + p, {"X-Forwarded-Host": EVIL_HOST, "X-Host": EVIL_HOST, "X-Forwarded-Server": EVIL_HOST})
        found += host_evaluate(p, s, h, b)
    return found


def run_https_redirect(cfg, http) -> list[Finding]:
    u = urlparse(cfg.base_url)
    if u.scheme != "https":
        raise Skipped("base_url is not https", applicable=False)
    plain = "http://" + u.netloc + (u.path or "/")
    has = hasattr(http, "follow_redirects")
    if has:
        http.follow_redirects = False
    try:
        status, headers, _ = http.request("GET", plain)
    finally:
        if has:
            http.follow_redirects = True
    if status == 0:
        return []  # port 80 closed: nothing is served in clear text
    loc = headers.get("location", "")
    if status in (301, 302, 303, 307, 308) and loc.startswith("https://"):
        return [] if status in (301, 308) else [Finding("https_redirect", "info", f"http redirects to https with a temporary {status}", "Use a permanent redirect (301/308) so browsers remember it.", plain, tags=["owasp-a02"])]
    return [Finding("https_redirect", "medium", "Plain http is served without redirecting to https", f"{plain} answered {status}" + (f" and sent the visitor to {loc}" if loc else "") + ". Logins and cookies can travel unencrypted.",
                    plain, fix="Redirect all http traffic to https at your host, and send an HSTS header.", tags=["owasp-a02"])]


def walk_keys(node, path=""):
    if isinstance(node, dict):
        for k, v in node.items():
            if SENSITIVE_KEY.match(str(k)) and v not in (None, "", False):
                yield f"{path}.{k}".lstrip(".")
            yield from walk_keys(v, f"{path}.{k}")
    elif isinstance(node, list):
        for item in node[:20]:
            yield from walk_keys(item, path + "[]")


def leak_evaluate(path: str, body: str) -> list[Finding]:
    out = []
    try:
        keys = sorted(set(walk_keys(json.loads(body))))
    except ValueError:
        keys = []
    if keys:
        out.append(Finding("response_leaks", "high", f"Response contains sensitive fields: {path}", "These fields should never leave the server: " + ", ".join(keys[:8]), path,
                           evidence=", ".join(keys[:8]), fix="Return an explicit response model (an allow-list of fields) instead of the whole row.", tags=["owasp-a02", "data-exposure"]))
    if TRACE.search(body):
        out.append(Finding("response_leaks", "medium", f"Response shows a stack trace or database error: {path}", "Internal details help an attacker.", path,
                           fix="Return a generic error body in production and log the details server-side.", tags=["owasp-a05"]))
    return out


def run_response_leaks(cfg, http) -> list[Finding]:
    paths = list(cfg.probe_slice()) + [(r if isinstance(r, str) else r["path"]) for r in cfg.list_routes]
    headers = cfg.auth_headers("response_leaks")
    if headers is None:
        raise Skipped("response_leaks uses a token that is not set")
    found = []
    for p in dict.fromkeys(paths):
        s, _, b = http.request("GET", cfg.base_url.rstrip("/") + p, headers)
        if s:
            found += leak_evaluate(p, b)
    return found


def run_webhooks(cfg, http) -> list[Finding]:
    if not cfg.webhook_paths:
        raise Skipped("no webhook_paths configured")
    found = []
    for p in cfg.webhook_paths:
        s, _, _ = http.request("POST", cfg.base_url.rstrip("/") + p, {}, {"type": "guard.test", "id": "evt_guard_unsigned"})
        if 200 <= s < 300:
            found.append(Finding("webhooks", "high", f"Webhook accepts an unsigned request: {p}", f"POST with no signature answered {s}. Anyone can send fake payment or message events.", p,
                                 evidence=f"status={s}", fix="Verify the provider's signature (HMAC of the raw body, compared in constant time) and reject anything else with 401/403.", tags=["owasp-a08"]))
    return found
