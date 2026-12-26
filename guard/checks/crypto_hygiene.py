"""Cryptography and authentication mistakes, found in code (Python through `ast`, JavaScript by pattern). Reads files only.

Password hashing (use Argon2id/bcrypt/scrypt, never md5/sha*), tokens made from `random`/`Math.random`, secrets compared with `==`
(timing attack), JWT verification switched off or the algorithm chosen by the token, AES-ECB/CBC without authentication
(padding oracle), OAuth logins that trust an unverified email (nOAuth), SAML signature checks switched off, one-time codes that
can be replayed, and TLS verification disabled.

Heuristics: a mitigation this reader cannot see will not be recognised. Record such a case under accepted_risks."""
from __future__ import annotations

import ast
import re

from .. import files as filesmod
from ..checks_util import ACCEPT
from ..coverage import Skipped
from ..findings import Finding
from ..pyscan import line_of, read_js, read_python

SECURITY_WORDS = re.compile(r"token|secret|otp|passw|nonce|salt|session|invite|reset|csrf|api_?key|apikey|auth|\bpin\b|verif", re.I)
SECRET_NAMES = re.compile(r"signature|hmac|digest|token|secret|api_?key|apikey|password|passwd|\bhash\b|otp|\bmac\b|csrf", re.I)
PASSWORDY = re.compile(r"(?<![a-z])(pass(word|wd|phrase)?|pwd)", re.I)  # a password, not a server secret
CONFIG_ROOTS = {"settings", "config", "cfg", "conf", "env", "os", "environ", "app_settings"}
RANDOM_FUNCS = {"random", "randint", "randrange", "choice", "choices", "sample", "getrandbits", "uniform"}


def _f(sev, title, detail, where, fix, tags=("owasp-a02",)):
    return Finding("crypto_hygiene", sev, title, detail, where, fix=fix + " " + ACCEPT, tags=list(tags))


def _line(src, node) -> str:
    lines = src.text.splitlines()
    return lines[node.lineno - 1] if 0 < node.lineno <= len(lines) else ""


def hash_random_findings(py) -> list[Finding]:
    out = []
    for s in py:
        funcs = [n for n in ast.walk(s.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for call in (c for c in ast.walk(s.tree) if isinstance(c, ast.Call)):
            dotted, where = ast.unparse(call.func), f"{s.path}:{call.lineno}"
            line = _line(s, call)
            if re.fullmatch(r"hashlib\.(md5|sha1)", dotted):
                pw = bool(PASSWORDY.search(ast.unparse(call)) or PASSWORDY.search(line))
                out.append(_f("high" if pw else "medium", f"Weak hash {dotted}()" + (" used on a password" if pw else ""),
                              "md5 and sha1 are broken for security use" + (" and far too fast for passwords: billions of guesses a second." if pw else "."),
                              where, "Use Argon2id (or bcrypt/scrypt) for passwords and sha256+ for integrity."))
            elif re.fullmatch(r"hashlib\.sha(224|256|384|512)", dotted) and PASSWORDY.search(ast.unparse(call)):
                out.append(_f("high", f"Fast hash {dotted}() used on a password",
                              "A plain SHA hash can be tried billions of times a second; a stolen table is cracked in hours.", where,
                              "Use Argon2id (or bcrypt/scrypt) with a per-user salt."))
            elif dotted.startswith("random.") and dotted.split(".")[-1] in RANDOM_FUNCS:
                owner = next((f.name for f in funcs if f.lineno <= call.lineno <= (f.end_lineno or f.lineno)), "")
                if SECURITY_WORDS.search(line) or SECURITY_WORDS.search(owner):
                    out.append(_f("high", f"Predictable random for a security value: {dotted}()",
                                  "random is not cryptographically secure: its outputs can be predicted from a few samples.", where,
                                  "Use the secrets module (secrets.token_urlsafe, secrets.randbelow)."))
            elif dotted in {"crypt.crypt", "uuid.uuid1"} and SECURITY_WORDS.search(line):
                out.append(_f("medium", f"{dotted}() is not suitable for security values", "Predictable or weak.", where,
                              "Use secrets.token_urlsafe()."))
    return out


def timing_findings(py, js) -> list[Finding]:
    out = []
    for s in py:
        for cmp_ in (c for c in ast.walk(s.tree) if isinstance(c, ast.Compare)):
            if not any(isinstance(o, (ast.Eq, ast.NotEq)) for o in cmp_.ops):
                continue
            sides = [cmp_.left, *cmp_.comparators]
            if any(isinstance(x, ast.Constant) and (x.value is None or isinstance(x.value, (bool, int))) for x in sides):
                continue
            if any(isinstance(x, ast.Call) and _name(x.func) in {"len", "int", "type"} for x in sides):
                continue
            def config_like(x) -> bool:
                root = x
                while isinstance(root, (ast.Attribute, ast.Subscript, ast.Call)):
                    root = root.value if isinstance(root, (ast.Attribute, ast.Subscript)) else root.func
                return isinstance(root, ast.Name) and (root.id in CONFIG_ROOTS or root.id.isupper())
            if all(config_like(x) for x in sides):
                continue  # two configuration values compared at startup: no attacker input, no timing channel
            texts = [ast.unparse(x) for x in sides]
            if sum(1 for t in texts if SECRET_NAMES.search(t)) >= 1 and not any(isinstance(x, ast.Constant) for x in sides):
                out.append(_f("medium", "Secret or signature compared with ==/!= (timing attack)",
                              f"`{ast.unparse(cmp_)[:80]}` stops at the first different character, so the time it takes leaks how much was right.",
                              f"{s.path}:{cmp_.lineno}", "Compare with hmac.compare_digest(a, b).", tags=("owasp-a02", "timing")))
    for s in js:
        for m in re.finditer(r"""(?<![\w.])([\w.\[\]'"]*?(?:signature|hmac|digest|token|secret|apiKey|password|otp)[\w.\[\]'"]*)\s*(===|!==|==|!=)\s*([\w.\[\]'"(]+)""", s.text, re.I):
            line = s.text[s.text.rfind("\n", 0, m.start()) + 1: s.text.find("\n", m.end())]
            if re.search(r"timingSafeEqual|null|undefined|typeof|length|true|false|\b\d+\b", m.group(0)) or "timingSafeEqual" in line:
                continue
            out.append(_f("medium", "Secret or signature compared with ===/!== (timing attack)", "The comparison stops at the first different character.",
                          f"{s.path}:{line_of(s.text, m.start())}", "Compare with crypto.timingSafeEqual().", tags=("owasp-a02", "timing")))
    return out


def _name(node) -> str:
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""


def jwt_findings(py, js) -> list[Finding]:
    out = []
    for s in py:
        for call in (c for c in ast.walk(s.tree) if isinstance(c, ast.Call)):
            if not (isinstance(call.func, ast.Attribute) and call.func.attr == "decode" and re.search(r"jwt", ast.unparse(call.func.value), re.I)):
                continue
            where, kws = f"{s.path}:{call.lineno}", {k.arg: k.value for k in call.keywords}
            if (isinstance(kws.get("verify"), ast.Constant) and kws["verify"].value is False) or \
                    re.search(r"verify_signature['\"]?\s*:\s*False", ast.unparse(kws.get("options", ast.Constant(0)))):
                out.append(_f("high", "JWT signature verification is switched off",
                              "Anyone can forge a token with any claims.", where, "Always verify the signature and pin the algorithm.",
                              tags=("owasp-a07",)))
                continue
            alg = kws.get("algorithms")
            if alg is None and len(call.args) < 3:
                out.append(_f("medium", "JWT decoded without pinning the algorithm", "Without `algorithms=[...]` the library may accept what the token says.",
                              where, "Pass algorithms=[...] with only the one you issue.", tags=("owasp-a07",)))
            elif alg is not None:
                text = ast.unparse(alg)
                if re.search(r"['\"]none['\"]", text, re.I):
                    out.append(_f("high", "JWT accepts the 'none' algorithm", "An unsigned token would be accepted.", where,
                                  "Remove 'none' from algorithms.", tags=("owasp-a07",)))
                elif re.search(r"HS\d+", text) and re.search(r"(RS|ES|PS)\d+", text):
                    out.append(_f("high", "JWT accepts both HMAC and public-key algorithms (algorithm confusion)",
                                  "An attacker can sign an HS256 token using your public key as the secret.", where,
                                  "Accept exactly one family of algorithms per key.", tags=("owasp-a07",)))
                elif isinstance(alg, ast.List) and len(alg.elts) == 1 and isinstance(alg.elts[0], ast.Name):
                    fn = next((f for f in ast.walk(s.tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.lineno <= call.lineno <= (f.end_lineno or 0)), None)
                    if fn and "get_unverified_header" in ast.unparse(fn):
                        out.append(_f("low", "JWT algorithm is taken from the token's own header",
                                      "The algorithm list comes from the unverified token. That is safe only when the key chosen for each algorithm "
                                      "cannot be used with another (a secret for HS256, a public key for RS256). Confirm it.", where,
                                      "Pin the algorithm from configuration, or keep a strict algorithm-to-key map.", tags=("owasp-a07",)))
    for s in js:
        for m in re.finditer(r"\bjwt\.(decode|verify)\(([^;]*)", s.text):
            line = line_of(s.text, m.start())
            seg = m.group(2)[:300]
            if m.group(1) == "decode":
                out.append(_f("medium", "jwt.decode() does not verify the signature", "jsonwebtoken's decode() only reads the token.",
                              f"{s.path}:{line}", "Use jwt.verify() with an algorithms option.", tags=("owasp-a07",)))
            elif "algorithms" not in seg:
                out.append(_f("medium", "jwt.verify() without an algorithms option", "Pin the algorithm so a token cannot choose it.",
                              f"{s.path}:{line}", "Pass { algorithms: ['HS256'] } (or the one you use).", tags=("owasp-a07",)))
            if re.search(r"algorithms\s*:\s*\[[^\]]*['\"]none['\"]", seg, re.I):
                out.append(_f("high", "JWT accepts the 'none' algorithm", "An unsigned token would be accepted.", f"{s.path}:{line}",
                              "Remove 'none'.", tags=("owasp-a07",)))
    return out


def misc_findings(py, js) -> list[Finding]:
    out = []
    for s in py + js:
        t = s.text
        if re.search(r"MODE_ECB|modes\.ECB|-ecb['\"]|AES/ECB", t):
            m = re.search(r"MODE_ECB|modes\.ECB|-ecb['\"]|AES/ECB", t)
            out.append(_f("high", "AES in ECB mode", "ECB encrypts identical blocks identically and leaks the structure of the data.",
                          f"{s.path}:{line_of(t, m.start())}", "Use an authenticated mode (AES-GCM) or Fernet."))
        m = re.search(r"MODE_CBC|modes\.CBC|aes-\d+-cbc|AES/CBC", t, re.I)
        if m and not re.search(r"hmac|GCM|AEAD|authenticat|Fernet|\bmac\b", t, re.I):
            out.append(_f("medium", "AES-CBC without authentication (padding oracle)",
                          "Without a MAC, different error messages or timings for bad padding let an attacker decrypt data byte by byte.",
                          f"{s.path}:{line_of(t, m.start())}", "Use AES-GCM, or encrypt-then-MAC with HMAC."))
        if re.search(r"authlib|oauth|oidc|id_token|userinfo|msal|passport|next-?auth|google-auth|openid", t, re.I) and \
                re.search(r"""(claims|userinfo|profile|payload|id_token|user_info)[\[.(]\s*['"]?email['"]?|\.get\(\s*['"]email['"]""", t) and \
                not re.search(r"email_verified|emailVerified|verified_email", t):
            m = re.search(r"""(claims|userinfo|profile|payload|id_token|user_info)[\[.(]\s*['"]?email['"]?|\.get\(\s*['"]email['"]""", t)
            out.append(_f("medium", "OAuth/OIDC login uses the provider's email without checking it is verified (nOAuth)",
                          "Some providers let a user set any email on their own tenant; matching accounts by it lets them take over yours.",
                          f"{s.path}:{line_of(t, m.start())}", "Require email_verified, and match accounts by the provider's stable `sub`, not the email.",
                          tags=("owasp-a07",)))
        if re.search(r"saml", t, re.I):
            m = re.search(r"wantAssertionsSigned['\"]?\s*[:=]\s*(false|False)|want_assertions_signed['\"]?\s*[:=]\s*False|['\"]strict['\"]\s*:\s*(False|false)|"
                          r"wantMessagesSigned['\"]?\s*[:=]\s*(false|False)|validate_signature\s*=\s*False", t)
            if m:
                out.append(_f("high", "SAML signature checks are switched off", "Anyone can forge an assertion and log in as any user (SAML bypass).",
                              f"{s.path}:{line_of(t, m.start())}", "Require signed assertions and strict validation.", tags=("owasp-a07",)))
        if re.search(r"\b(totp|pyotp|otplib|speakeasy|two_?factor|2fa|mfa|verify_otp|otp_verify|verify_code)\b", t, re.I) and \
                not re.search(r"used|consumed|invalidate|replay|last_used|last_otp|last_counter|burn|already", t, re.I):
            m = re.search(r"\b(totp|pyotp|otplib|speakeasy|two_?factor|2fa|mfa|verify_otp|otp_verify|verify_code)\b", t, re.I)
            out.append(_f("medium", "One-time codes may be replayable (no sign of single use)",
                          "A 2FA code should work once: nothing here marks a code as used, so a code seen once (a shoulder, a proxy) can be reused "
                          "inside its window. Heuristic.", f"{s.path}:{line_of(t, m.start())}",
                          "Store the last accepted counter/code per user and reject a repeat; rate-limit attempts.", tags=("owasp-a07",)))
        for m in re.finditer(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*[=:]\s*['\"]?0|_create_unverified_context|ssl\.CERT_NONE|InsecureRequestWarning", t):
            if re.search(r"requests|httpx|urllib|axios|https|ssl|tls|NODE_TLS", t):
                out.append(_f("high", "TLS certificate verification is disabled", "A network attacker can impersonate the server you are calling.",
                              f"{s.path}:{line_of(t, m.start())}", "Remove it; fix the certificate instead."))
                break
    return out


def run(cfg, http) -> list[Finding]:
    py, js = read_python(cfg.source_dir), read_js(cfg.source_dir)
    if not py and not js:
        raise Skipped("no Python or JavaScript source found", applicable=False)
    found = hash_random_findings(py) + timing_findings(py, js) + jwt_findings(py, js) + misc_findings(py, js)
    for s in js:  # JavaScript: Math.random and weak hashes
        for m in re.finditer(r"Math\.random\(\)", s.text):
            line = s.text[s.text.rfind("\n", 0, m.start()) + 1: s.text.find("\n", m.end())]
            if SECURITY_WORDS.search(line):
                found.append(_f("high", "Predictable random for a security value: Math.random()", "Math.random is not cryptographically secure.",
                                f"{s.path}:{line_of(s.text, m.start())}", "Use crypto.randomBytes() / crypto.randomUUID() / crypto.getRandomValues()."))
        for m in re.finditer(r"createHash\(\s*['\"](md5|sha1|sha256|sha512)['\"]\s*\)([^;\n]*)", s.text):
            pw = PASSWORDY.search(m.group(2))
            if m.group(1) in {"md5", "sha1"} or pw:
                found.append(_f("high" if pw else "medium", f"Weak hash {m.group(1)}" + (" used on a password" if pw else ""),
                                "Fast or broken hashes must not protect passwords.", f"{s.path}:{line_of(s.text, m.start())}",
                                "Use argon2/bcrypt/scrypt for passwords."))
    return filesmod.only_changed(found)
