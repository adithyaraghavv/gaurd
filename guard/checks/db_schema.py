"""Static schema checks over SQL migrations (Postgres/Supabase). Reads files only.

1. Foreign keys with no index. Postgres does not index them for you, so a `sum()`, `count()` or join over the child table
   scans every row: a dues list took 6 to 10 seconds at 5,000 clients and 129 ms once `payments.membership_id` had an index.
2. Tables the signed-out role (`anon`) may still touch. A blanket `REVOKE ... ON ALL TABLES` only covers tables that exist
   when it runs; newer tables get Supabase's default grants (including TRUNCATE, which row-level security does not stop).
3. Row-level security switched on with no policy at all (house rule: every table has an explicit policy, even deny-all).
4. Unique email/username columns that are case-sensitive ("Admin@x.com" and "admin@x.com" become two accounts; Unicode
   look-alikes make it worse).
5. Columns that hold card numbers, plain passwords, national IDs or health data, which need a reason and protection."""
from __future__ import annotations

import re

from .. import files as filesmod
from ..checks_util import ACCEPT, is_test
from ..coverage import Skipped
from ..findings import Finding
from ..pyscan import JS_SUFFIXES
from ..sqlscan import bare, ident, parse_create_table, split_statements, split_top_level
from . import db_rules

INDEX = re.compile(r'create\s+(unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?(?:"?\w+"?\s+)?on\s+(?:only\s+)?'
                   r'((?:"[^"]+"|\w+)(?:\.(?:"[^"]+"|\w+))?)\s*(?:using\s+\w+\s*)?\((.*)\)', re.I | re.S)
ALTER_TABLE = re.compile(r'alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?((?:"[^"]+"|\w+)(?:\.(?:"[^"]+"|\w+))?)\s+(.*)$', re.I | re.S)
USAGE_WORDS = re.compile(r"\b(join|sum\s*\(|count\s*\(|exists|group\s+by|in\s*\(\s*select|where)\b", re.I)

CARD = re.compile(r"(card_?(number|no|num)\b|^cc_?(num|number)|\bcvv\b|\bcvc\b|card_?pan|pan_?number)", re.I)
CARD_OK = re.compile(r"last_?4|last_?four|masked|brand|token|fingerprint|exp", re.I)
PASSWORD_COL = re.compile(r"^(password|passwd|pwd|pass)$", re.I)
NATIONAL_ID = re.compile(r"aadhaar|aadhar|\bssn\b|social_?security|passport|national_?id|tax_?id|pan_?card|driving_?licen|licen[cs]e_?(no|number)|religion|caste|biometric|fingerprint|face_?(id|print)|ethnic|sexual_?orient|political", re.I)
HEALTH = re.compile(r"injur|medical|diagnos|medication|blood_?(group|type|pressure)|pregnan|allerg|disease|disabilit|health", re.I)
DOB = re.compile(r"(^|_)(dob|date_?of_?birth|birth_?date|birthday)($|_)", re.I)
ENCRYPTION = re.compile(r"pgp_sym_encrypt|pgsodium|\bvault\.|pgcrypto|\bFernet\b|AESGCM|createCipheriv|crypto_secretbox", re.I)
IDENTITY = re.compile(r"^(email|e_mail|username|user_name|handle|login)$", re.I)


def _statements(source_dir: str) -> list[tuple[str, str]]:
    return [(str(p), st) for p, sql in db_rules.sql_files(source_dir) for st in split_statements(sql)]


def _index_columns(expr: str) -> list[str]:
    """Leading column names of an index definition; a lower(x) expression is reported as `lower(x)`."""
    cols = []
    for part in split_top_level(expr):
        part = re.sub(r"\s+(asc|desc|nulls\s+(first|last))\b", "", part, flags=re.I).strip()
        fn = re.match(r"(lower|upper|citext|btrim|trim)\s*\(\s*\"?(\w+)\"?\s*(?:::\s*\w+)?\s*\)", part, re.I)
        if fn:
            cols.append(f"{fn.group(1).lower()}({fn.group(2).lower()})")
        else:
            m = re.match(r'"?([A-Za-z_]\w*)"?', part)
            cols.append(m.group(1).lower() if m else part.lower())
    return cols


def schema(stmts: list[tuple[str, str]]) -> dict:
    """Tables, foreign keys and indexes gathered across every migration, in file order."""
    tables: dict[str, dict] = {}
    indexes: dict[str, list[dict]] = {}
    for pos, (path, st) in enumerate(stmts):
        t = parse_create_table(st)
        if t:
            if t["schema"] in ("public", ""):
                t.update(path=path, pos=pos)
                tables.setdefault(t["name"], t)
            continue
        m = ALTER_TABLE.match(st)
        if m:
            name = bare(m.group(1))
            if name not in tables:
                continue
            for action in split_top_level(m.group(2)):
                low = action.lower().lstrip()
                if not low.startswith("add"):
                    continue
                body = re.sub(r"^add\s+(column\s+)?(if\s+not\s+exists\s+)?", "", action.strip(), flags=re.I)
                fake = parse_create_table(f"create table {name} ({body})")
                if fake:
                    tables[name]["columns"] += fake["columns"]
                    tables[name]["foreign_keys"] += fake["foreign_keys"]
                    tables[name]["uniques"] += fake["uniques"]
                    if fake["primary_key"] and not tables[name]["primary_key"]:
                        tables[name]["primary_key"] = fake["primary_key"]
            continue
        m = INDEX.match(st)
        if m:
            partial = bool(re.search(r"\)\s*(include\s*\([^)]*\)\s*)?where\b", st, re.I))
            indexes.setdefault(bare(m.group(2)), []).append({"unique": bool(m.group(1)), "partial": partial,
                                                             "columns": _index_columns(m.group(3))})
    return {"tables": tables, "indexes": indexes}


def _indexed(table: dict, indexes: list[dict], cols: list[str]) -> bool:
    """True when some full (non-partial) index, primary key or unique constraint can serve a lookup on the key. Postgres can
    use a btree for equality on its leading columns in any order, so an index like (coach_id, client_id, paid_on) serves the
    key (client_id, coach_id). The rule: the longest run of the index's leading columns that belong to the key must include
    the key's first column (the child's own id)."""
    keyset = set(cols)
    candidates = [table["primary_key"], *table["uniques"], *[i["columns"] for i in indexes if not i.get("partial")]]
    for c in candidates:
        prefix = []
        for col in c or []:
            if col not in keyset:
                break
            prefix.append(col)
        if prefix and cols[0] in prefix:
            return True
    return False


def _used_in_queries(table: str, col: str, corpus: str) -> bool:
    for i, m in enumerate(re.finditer(rf"\b{re.escape(col)}\b", corpus)):
        if i > 60:
            break
        window = corpus[max(0, m.start() - 250): m.end() + 250]
        if re.search(rf"\b{re.escape(table)}\b", window) and USAGE_WORDS.search(window):
            return True
    return False


def foreign_key_findings(sch: dict, corpus: str) -> list[Finding]:
    out: list[Finding] = []
    for name, t in sch["tables"].items():
        seen = set()
        for fk in t["foreign_keys"]:
            cols = fk["columns"]
            key = cols[0]
            if key in seen or _indexed(t, sch["indexes"].get(name, []), cols):
                continue
            seen.add(key)
            used = any(_used_in_queries(name, c, corpus) for c in cols)
            out.append(Finding(
                "db_schema", "medium" if used else "low", f"Foreign key '{name}.{', '.join(cols)}' has no index",
                f"Postgres does not index foreign keys. Joins, sum()/count() subqueries and deletes on '{fk['ref_table']}' "
                f"scan the whole '{name}' table" + (" (this column is used in joins or aggregates in your code)." if used else "."),
                t["path"], fix=f"CREATE INDEX ON {name} ({', '.join(cols)}); then time the slow list again. " + ACCEPT,
                tags=["performance"]))
    return out


def anon_coverage_findings(stmts: list[tuple[str, str]], sch: dict) -> list[Finding]:
    """Tables created in `public` that no REVOKE ... FROM anon reaches (order matters: a blanket revoke covers only the
    tables that already exist; ALTER DEFAULT PRIVILEGES covers only tables created afterwards)."""
    blob = " ".join(st for _, st in stmts)
    supabase = any("supabase" in {p.lower() for p in re.split(r"[\\/]", path)} for path, _ in stmts) or \
        re.search(r"\b(to|from)\s+[\w\s,\"]*\banon\b", blob, re.I)
    if not supabase:
        return []
    explicit: set[str] = set()
    blanket_after: list[int] = []   # cover tables created BEFORE this statement
    default_before: list[int] = []  # cover tables created AFTER this statement
    for pos, (_, st) in enumerate(stmts):
        low = st.lower()
        if low.startswith("alter default privileges"):
            if "revoke" in low and re.search(r"\bon\s+tables\b", low) and re.search(r"\bfrom\b[^;]*\b(anon|public)\b", low):
                default_before.append(pos)
            continue
        if re.match(r"do\b", low) and "revoke" in low and re.search(r"\btables?\b|%i|format", low) and "anon" in low:
            blanket_after.append(pos)
            continue
        m = re.match(r"revoke\s+(.+?)\s+on\s+(.+?)\s+from\s+(.+)$", st, re.I | re.S)
        if not m or not {ident(r) for r in split_top_level(m.group(3))} & {"anon", "public"}:
            continue
        target = m.group(2).strip()
        if re.match(r"all\s+tables\s+in\s+schema", target, re.I):
            blanket_after.append(pos)
        elif not re.match(r"(function|routine|procedure|sequence|schema|database|type|domain|all\s+(functions|sequences|routines))\b", target, re.I):
            explicit |= {bare(x) for x in split_top_level(re.sub(r"^table\s+", "", target, flags=re.I))}
    out = []
    for name, t in sch["tables"].items():
        pos = t["pos"]
        if name in explicit or any(b > pos for b in blanket_after) or any(d < pos for d in default_before):
            continue
        out.append(Finding("db_schema", "medium", f"Table '{name}' may be reachable by the signed-out role",
                           "No REVOKE ... FROM anon covers this table. A blanket revoke only reaches tables that already "
                           "existed when it ran, and Supabase grants new tables to anon by default, including TRUNCATE, which "
                           "row-level security does not stop.", t["path"],
                           fix=f"REVOKE ALL ON {name} FROM anon, and add `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON "
                               "TABLES FROM anon;` so future tables are covered too. " + ACCEPT, tags=["owasp-a01"]))
    return out


def rls_policy_findings(stmts: list[tuple[str, str]], sch: dict) -> list[Finding]:
    protected: set[str] = set()
    with_policy: set[str] = set()
    for _, st in stmts:
        protected |= db_rules.protected_tables(st)
        p = db_rules.parse_policy(st)
        if p:
            with_policy.add(bare(p["table"]))
        elif re.match(r"do\b", st, re.I) and re.search(r"create\s+policy", st, re.I) and re.search(r"%I|format|execute", st, re.I):
            with_policy |= set(db_rules.LITERAL.findall(st))  # policies created in a loop over a list of table names
    out = []
    for name in sorted(protected - with_policy):
        t = sch["tables"].get(name)
        if t:
            out.append(Finding("db_schema", "low", f"Table '{name}' has row-level security but no policy",
                               "With RLS on and no policy nobody signed in can read or change it. That may be intended (service "
                               "role only), but an explicit deny-all policy makes the intent visible and survives a mistake.",
                               t["path"], fix=f"CREATE POLICY {name}_deny_all ON {name} FOR ALL USING (false); " + ACCEPT,
                               tags=["owasp-a01"]))
    return out


def identity_findings(sch: dict) -> list[Finding]:
    out = []
    for name, t in sch["tables"].items():
        expr_unique = {c for i in sch["indexes"].get(name, []) if i["unique"] for c in i["columns"]}
        for col in t["columns"]:
            if not IDENTITY.match(col["name"]):
                continue
            if not (col["unique"] or [col["name"]] in t["uniques"] or any(i["unique"] and i["columns"] == [col["name"]] for i in sch["indexes"].get(name, []))):
                continue
            if "citext" in col["type"] or f"lower({col['name']})" in expr_unique:
                continue
            out.append(Finding("db_schema", "low", f"Unique '{name}.{col['name']}' is case-sensitive",
                               "'Admin@x.com' and 'admin@x.com' are different values, so one person can hold two accounts, or "
                               "impersonate another with a look-alike spelling (Unicode and case variants).", t["path"],
                               fix=f"Use citext, or CREATE UNIQUE INDEX ON {name} (lower({col['name']})), and normalise the value on "
                                   "sign-up. " + ACCEPT, tags=["owasp-a07"]))
    return out


def pii_findings(sch: dict, corpus: str) -> list[Finding]:
    encrypted = bool(ENCRYPTION.search(corpus))
    out = []
    for name, t in sch["tables"].items():
        groups: dict[str, list[str]] = {}
        for c in t["columns"]:
            n = c["name"]
            if CARD.search(n) and not CARD_OK.search(n):
                groups.setdefault("card", []).append(n)
            elif PASSWORD_COL.match(n):
                groups.setdefault("password", []).append(n)
            elif NATIONAL_ID.search(n):
                groups.setdefault("id", []).append(n)
            elif HEALTH.search(n):
                groups.setdefault("health", []).append(n)
            elif DOB.search(n):
                groups.setdefault("dob", []).append(n)
        for kind, cols in groups.items():
            listing = ", ".join(cols)
            if kind == "card":
                out.append(Finding("db_schema", "critical", f"Card data column in '{name}': {listing}",
                                   "Full card numbers and CVV must never be stored (PCI DSS). Keep only the payment provider's "
                                   "token and the last 4 digits.", t["path"], fix="Remove the column; store the provider's token.",
                                   tags=["pci", "owasp-a02"]))
            elif kind == "password":
                out.append(Finding("db_schema", "high", f"Column '{name}.{listing}' looks like a plain password",
                                   "A column called 'password' is usually plaintext. Store a salted slow hash (Argon2id) and name "
                                   "it password_hash, or let an auth provider hold passwords.", t["path"],
                                   fix="Hash with Argon2id (or bcrypt/scrypt); never store or log the password. " + ACCEPT,
                                   tags=["owasp-a02"]))
            elif kind in ("id", "health"):
                what = "government ID or other highly sensitive personal data" if kind == "id" else "health data (a special category)"
                out.append(Finding("db_schema", "low" if encrypted else "medium", f"'{name}' stores {what}: {listing}",
                                   "Collect it only if you need it, restrict who can read it, encrypt it at rest, and set how long "
                                   "you keep it (GDPR/DPDP)." + (" Encryption code exists in this project; confirm it covers this column." if encrypted else ""),
                                   t["path"], fix="Document why it is needed and its retention; encrypt the column. " + ACCEPT,
                                   tags=["privacy"]))
            else:
                out.append(Finding("db_schema", "low", f"'{name}' stores date of birth: {listing}",
                                   "If under-age people can sign up, you need a parent's consent or an age gate (COPPA/DPDP).",
                                   t["path"], fix="Add an age check at sign-up, or drop the column if you do not need it. " + ACCEPT,
                                   tags=["privacy"]))
    return out


def project_corpus(source_dir: str) -> str:
    """Query-bearing text (SQL, Python, JS/TS) used to see whether a column appears in joins and aggregates."""
    parts = []
    for p in filesmod.walk(source_dir, (".sql", ".py") + JS_SUFFIXES, all_files=True):
        if is_test(str(p)):
            continue
        try:
            parts.append(p.read_text(errors="replace"))
        except OSError:
            continue
    return "\n".join(parts)


def run(cfg, http) -> list[Finding]:
    stmts = _statements(cfg.source_dir)
    if not stmts:
        raise Skipped("no .sql files found under source_dir", applicable=False)
    sch = schema(stmts)
    if not sch["tables"]:
        raise Skipped("no CREATE TABLE statements found in the SQL files", applicable=False)
    corpus = project_corpus(cfg.source_dir)
    found = (foreign_key_findings(sch, corpus) + anon_coverage_findings(stmts, sch) + rls_policy_findings(stmts, sch)
             + identity_findings(sch) + pii_findings(sch, corpus))
    return filesmod.only_changed(found)
