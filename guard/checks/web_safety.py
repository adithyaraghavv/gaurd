"""Web-facing risks found in code. Reads files only (Python through `ast`, JavaScript/HTML by pattern).

XSS sinks, tokens kept in localStorage, cookies set without Secure/HttpOnly/SameSite, CSV exports that do not neutralise
formulas, WebSocket servers with no Origin check, GraphQL with no depth/alias limit, a client IP read from X-Forwarded-For,
outbound calls with no timeout, and login/sign-up forms with no bot protection.

Several rules apply only when the app has the feature (GraphQL, WebSockets, CSV export); otherwise they stay silent.
Heuristics: a mitigation this reader cannot see (a proxy, a library default) will not be recognised."""
from __future__ import annotations

import ast
import re

from .. import files as filesmod
from ..checks_util import ACCEPT, is_test
from ..coverage import Skipped
from ..findings import Finding
from ..pyscan import line_of, python_routes, read_js, read_python

SESSIONISH = re.compile(r"session|token|auth|jwt|sid\b|refresh|access", re.I)
SANITIZER = re.compile(r"DOMPurify|sanitize|xss\(|sanitizeHtml|escapeHtml", re.I)
SINKS = [
    (r"dangerouslySetInnerHTML", "React dangerouslySetInnerHTML"), (r"\.(inner|outer)HTML\s*=(?!=)", "innerHTML/outerHTML assignment"),
    (r"insertAdjacentHTML\(", "insertAdjacentHTML"), (r"document\.write(ln)?\(", "document.write"), (r"\bv-html\b", "Vue v-html"),
    (r"\{@html\b", "Svelte {@html}"), (r"bypassSecurityTrust\w+|\$sce\.trustAs", "Angular trust bypass"),
]
CSV_USE = re.compile(r"csv\.(writer|DictWriter)\b|to_csv\(|(type|media_type|mimetype|content[-_]type)['\"]?\s*[:=,(]\s*['\"]text/csv|Papa\.unparse|json2csv|csv-stringify|createObjectCSV", re.I)  # producing CSV, not accepting an upload
CSV_SAFE = re.compile(r"""["'`]=\+-@|\[=\+\\?-@\]|in\s*\(\s*["']=["']|startswith\(\s*\(\s*["']=|formula|csv_?(safe|escape|sanitize)|sanitize_?csv|escape_?csv|safe_?cell|lstrip\(["'`]=""", re.I)
GRAPHQL = re.compile(r"graphql|apollo-server|strawberry|graphene|ariadne|type-graphql", re.I)
GRAPHQL_LIMITS = re.compile(r"depthLimit|depth_limit|queryDepth|maxDepth|max_depth|complexity|costAnalysis|maxAliases|max_aliases|aliasLimit|persisted|armor", re.I)
CAPTCHA = re.compile(r"recaptcha|hcaptcha|turnstile|captcha|botd|friendlycaptcha", re.I)


def _f(sev, title, detail, where, fix, tags=("owasp-a03",)):
    return Finding("web_safety", sev, title, detail, where, fix=fix + " " + ACCEPT, tags=list(tags))


def xss_and_storage_findings(py, js) -> list[Finding]:
    out = []
    for s in js:
        sanitised = bool(SANITIZER.search(s.text))
        seen = set()
        for pat, label in SINKS:
            m = re.search(pat, s.text)
            if m and label not in seen:
                seen.add(label)
                out.append(_f("low" if sanitised else "medium", f"XSS sink: {label}",
                              "Rendering text as HTML lets any script in that text run in your users' browsers" +
                              (" (a sanitiser is present in this file; confirm it covers this value)." if sanitised else "."),
                              f"{s.path}:{line_of(s.text, m.start())}", "Render as text (React escapes by default), or sanitise with DOMPurify first.", tags=("owasp-a03", "xss")))
        for m in re.finditer(r"""(local|session)Storage\s*(?:\.setItem\(|\[)\s*['"`]([^'"`]*)['"`]""", s.text):
            if SESSIONISH.search(m.group(2)):
                kind = m.group(1)
                out.append(_f("medium" if kind == "local" else "low", f"Sign-in token kept in {kind}Storage ('{m.group(2)}')",
                              "Any script on the page (one XSS bug, one compromised dependency) can read it and take over the account.",
                              f"{s.path}:{line_of(s.text, m.start())}", "Keep session tokens in an HttpOnly, Secure, SameSite cookie.", tags=("owasp-a07",)))
    for s in py:
        for call in (c for c in ast.walk(s.tree) if isinstance(c, ast.Call)):
            fn = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")
            if fn in {"mark_safe", "Markup"} and call.args and not isinstance(call.args[0], ast.Constant):
                out.append(_f("medium", f"XSS sink: {fn}() on a computed value", "Marking text as safe HTML disables escaping.",
                              f"{s.path}:{call.lineno}", "Escape it, or sanitise with bleach/nh3 first.", tags=("owasp-a03", "xss")))
    return out


def cookie_findings(py, js) -> list[Finding]:
    out = []
    for s in py:
        for call in (c for c in ast.walk(s.tree) if isinstance(c, ast.Call)):
            if isinstance(call.func, ast.Attribute) and call.func.attr == "set_cookie":
                kws = {k.arg for k in call.keywords}
                name = ast.unparse(call.args[0]) if call.args else ast.unparse(next((k.value for k in call.keywords if k.arg == "key"), ast.Constant("")))
                missing = [f for f in ("secure", "httponly", "samesite") if f not in kws]
                if missing:
                    out.append(_f("medium" if SESSIONISH.search(name) else "low", f"Cookie {name} set without {', '.join(missing)}",
                                  "Without Secure it travels over plain http; without HttpOnly scripts can read it; without SameSite it is sent on cross-site requests.",
                                  f"{s.path}:{call.lineno}", "Set secure=True, httponly=True, samesite='lax' (or 'strict').", tags=("owasp-a05", "cookies")))
    for s in js:
        for m in re.finditer(r"\bres\.cookie\(\s*['\"`]([^'\"`]+)['\"`]\s*,[^;]*", s.text):
            seg = m.group(0)
            missing = [f for f in ("httpOnly", "secure", "sameSite") if f not in seg]
            if missing:
                out.append(_f("medium" if SESSIONISH.search(m.group(1)) else "low", f"Cookie '{m.group(1)}' set without {', '.join(missing)}",
                              "Missing cookie flags expose it to scripts, plain http or cross-site requests.", f"{s.path}:{line_of(s.text, m.start())}",
                              "Set { httpOnly: true, secure: true, sameSite: 'lax' }.", tags=("owasp-a05", "cookies")))
        for m in re.finditer(r"document\.cookie\s*=\s*[`'\"]([^=`'\"]*)=", s.text):
            if SESSIONISH.search(m.group(1)):
                out.append(_f("medium", f"Sign-in cookie '{m.group(1)}' written from JavaScript", "A cookie set by script cannot be HttpOnly, so any script can read it.",
                              f"{s.path}:{line_of(s.text, m.start())}", "Set the session cookie from the server with HttpOnly.", tags=("owasp-a05", "cookies")))
    return out


def csv_findings(py, js, corpus: str) -> list[Finding]:
    users = [s for s in py + js if not is_test(s.path) and CSV_USE.search(s.text)]
    if not users or CSV_SAFE.search(corpus):
        return []
    s = users[0]
    m = CSV_USE.search(s.text)
    return [_f("medium", "CSV export does not neutralise spreadsheet formulas",
               f"{len(users)} file(s) write CSV and nothing in the project prefixes cells that start with = + - @. A client named `=HYPERLINK(\"http://evil\",\"x\")` "
               "becomes a live formula (data theft or code execution) when the coach opens the export.", f"{s.path}:{line_of(s.text, m.start())}",
               "Prefix any cell starting with = + - @ (or a tab/CR) with a single quote before writing it.", tags=("owasp-a03", "csv"))]


def websocket_findings(py, js) -> list[Finding]:
    out = []
    for s in py:
        for r in python_routes(s):
            if r.method != "WS":
                continue
            origin = re.search(r"origin|check_origin|allowed_origins", r.text, re.I)
            auth = re.search(r"token|auth|Depends|jwt|verify|session|cookie|user", r.text, re.I)
            if not origin:
                out.append(_f("high" if not auth else "medium", f"WebSocket '{r.path}' does not check the Origin" + ("" if auth else " or the caller"),
                              "Any website can open this socket from a visitor's browser, riding their cookies (cross-site WebSocket hijacking).",
                              r.where, "Reject connections whose Origin header is not yours, and authenticate the first message or the cookie.", tags=("owasp-a01", "websocket")))
    for s in js:
        for m in re.finditer(r"new\s+(?:WebSocketServer|WebSocket\.Server|Server)\(([^;]*)", s.text):
            if not re.search(r"ws|socket\.io|WebSocket", s.text, re.I):
                continue
            seg = m.group(1)[:400]
            if re.search(r"origin\s*:\s*(['\"]\*['\"]|true)", seg):
                out.append(_f("high", "WebSocket/socket.io server allows every origin", "cors origin '*' lets any site connect.", f"{s.path}:{line_of(s.text, m.start())}",
                              "List your own origins.", tags=("owasp-a01", "websocket")))
            elif not re.search(r"verifyClient|allowRequest|origin|cors", s.text, re.I):
                out.append(_f("medium", "WebSocket server has no Origin check", "No verifyClient/allowRequest/origin check found.", f"{s.path}:{line_of(s.text, m.start())}",
                              "Check the Origin header and authenticate the connection.", tags=("owasp-a01", "websocket")))
    return out


def graphql_findings(py, js, corpus: str) -> list[Finding]:
    if not GRAPHQL.search(corpus):
        return []
    out = []
    first = next((s for s in py + js if GRAPHQL.search(s.text)), None)
    where = first.path if first else "."
    if not GRAPHQL_LIMITS.search(corpus):
        out.append(_f("medium", "GraphQL endpoint has no depth, complexity or alias limit",
                      "One request can ask for the same expensive field a thousand times with aliases (bypassing per-request rate limits) or nest queries "
                      "deeply, so a single call can overload the server.", where, "Add depth and complexity limits and cap aliases per query.", tags=("owasp-a04", "graphql")))
    m = re.search(r"introspection\s*[:=]\s*(true|True)", corpus)
    if m:
        out.append(_f("low", "GraphQL introspection is switched on", "Introspection hands attackers a full map of your API.", where,
                      "Turn it off in production.", tags=("owasp-a05", "graphql")))
    return out


def network_findings(py, js) -> list[Finding]:
    out = []
    for s in py:
        for call in (c for c in ast.walk(s.tree) if isinstance(c, ast.Call)):
            dotted, kws = ast.unparse(call.func), {k.arg: k.value for k in call.keywords}
            where = f"{s.path}:{call.lineno}"
            if re.fullmatch(r"requests\.(get|post|put|patch|delete|head|request)", dotted) and "timeout" not in kws:
                out.append(_f("medium", f"Outbound call {dotted}() has no timeout", "requests waits forever by default: one slow provider can pin every worker.",
                              where, "Pass timeout=(connect, read), for example timeout=10.", tags=("reliability",)))
            elif dotted in {"urllib.request.urlopen", "urlopen"} and "timeout" not in kws and len(call.args) < 3:
                out.append(_f("medium", "Outbound call urlopen() has no timeout", "The default is to wait forever.", where, "Pass timeout=10.", tags=("reliability",)))
            elif dotted in {"smtplib.SMTP", "smtplib.SMTP_SSL", "socket.create_connection"} and "timeout" not in kws and len(call.args) < 3:
                out.append(_f("low", f"{dotted}() has no timeout", "A hung mail or socket call blocks the worker.", where, "Pass timeout=10.", tags=("reliability",)))
            elif re.fullmatch(r"httpx\.\w+", dotted) and isinstance(kws.get("timeout"), ast.Constant) and kws["timeout"].value is None:
                out.append(_f("medium", f"{dotted}() disables its timeout", "timeout=None waits forever.", where, "Set a finite timeout.", tags=("reliability",)))
    for s in js:
        if not re.search(r"axios", s.text):
            continue
        for m in re.finditer(r"\baxios\.(get|post|put|patch|delete)\(([^;]*)", s.text):
            if "timeout" not in m.group(2) and not re.search(r"axios\.defaults\.timeout|timeout\s*:", s.text):
                out.append(_f("low", "axios call has no timeout", "axios waits forever by default.", f"{s.path}:{line_of(s.text, m.start())}",
                              "Set a timeout on the request or axios.defaults.timeout.", tags=("reliability",)))
                break
    return out


def forwarded_findings(py, js) -> list[Finding]:
    out = []
    for s in py + js:
        for m in re.finditer(r"x-forwarded-for[^\n]{0,160}", s.text, re.I):
            if re.search(r"split\(\s*['\"],['\"]\s*\)\s*\[\s*0\s*\]|\[\s*0\s*\]", m.group(0)) and not re.search(r"trusted|proxies|TRUSTED", s.text):
                out.append(_f("medium", "Client IP is read from X-Forwarded-For",
                              "Anyone can send that header, so per-IP rate limits and IP allow-lists can be bypassed by rotating a fake value.",
                              f"{s.path}:{line_of(s.text, m.start())}", "Take the IP your trusted proxy appends (the last hop you trust), or use the platform's real-client-IP header.",
                              tags=("owasp-a07",)))
                break
        if re.search(r"""trust\s*proxy['"]?\s*,?\s*true""", s.text):
            out.append(_f("low", "Express trusts every proxy ('trust proxy': true)", "req.ip can be spoofed with X-Forwarded-For.", s.path,
                          "Set trust proxy to the number of proxies you really have.", tags=("owasp-a07",)))
    return out


def bot_findings(js, corpus: str, source_dir: str) -> list[Finding]:
    forms = [s for s in js if re.search(r"""type\s*=\s*\{?["']password["']""", s.text) and re.search(r"sign\s*-?up|register|log\s*-?in|sign\s*-?in", s.text, re.I)]
    if not forms or CAPTCHA.search(corpus):
        return []
    toml = ""
    for p in filesmod.walk(source_dir, (".toml",), all_files=True):
        if p.name == "config.toml":
            try:
                toml += p.read_text(errors="replace")
            except OSError:
                pass
    if re.search(r"\[auth\.captcha\]", toml):
        return []
    return [_f("low", "No bot protection on sign-up or login", f"{len(forms)} form(s) take passwords and nothing mentions a captcha (Turnstile, hCaptcha, reCAPTCHA). "
               "Bots can create accounts and test stolen passwords at scale.", forms[0].path,
               "Add a captcha to sign-up and login (and enable it in your auth provider).", tags=("owasp-a07",))]


def run(cfg, http) -> list[Finding]:
    py, js = read_python(cfg.source_dir), read_js(cfg.source_dir)
    if not py and not js:
        raise Skipped("no Python or JavaScript source found", applicable=False)
    corpus = "\n".join(s.text for s in py + js)
    found = (xss_and_storage_findings(py, js) + cookie_findings(py, js) + csv_findings(py, js, corpus) + websocket_findings(py, js)
             + graphql_findings(py, js, corpus) + network_findings(py, js) + forwarded_findings(py, js) + bot_findings(js, corpus, cfg.source_dir))
    return filesmod.only_changed(found)
