"""Money correctness, checked statically. Built from real bugs:

1. A money-writing route with nothing that stops a double tap: five identical simultaneous requests recorded five payments.
   The balance check only stopped overpaying. Look for an idempotency key, a unique constraint, a row lock or a duplicate window
   in the route (or the helpers it calls). The live `duplicate_submit` check can then prove it against staging.
2. A fixed-width counter. `lpad(n::text, 4, '0')` TRUNCATES, so the 10,000th receipt became '1000', collided with an existing one
   and the payment failed. (Python/JS zero-padding grows instead of truncating, which is a smaller risk.)
3. Money stored as a float (it cannot hold 0.1 exactly) or as a locale-dependent `money` type.
4. Money rows that are deleted or edited in place, instead of corrected with a reversing entry (credit note).

Heuristics: a protection that lives somewhere this reader cannot see (a proxy, a database trigger) will not be recognised.
Record such a case under accepted_risks."""
from __future__ import annotations

import ast
import re

from .. import files as filesmod
from ..checks_util import ACCEPT, is_test
from ..coverage import Skipped
from ..findings import Finding
from ..pyscan import WRITE_METHODS, all_routes, expanded_text, functions, line_of, read_js, read_python
from ..sqlscan import parse_create_table, split_statements
from . import db_rules

MONEY_PATH = re.compile(r"payment|\bpay\b|collect|refund|charge|invoice|receipt|checkout|transfer|wallet|credit|debit|subscri|"
                        r"membership|order|purchase|top-?up|payout|settle|write-?off|void|billing|donat", re.I)
STRONG_MONEY = re.compile(r"payment|collect|refund|charge|checkout|payout|transfer|\bpay\b", re.I)
WRITE_EVIDENCE = re.compile(r"(insert\s+into|update|upsert|insert_row\(|\.add\(|\.create\(|\.save\()[^;\n]{0,90}"
                            r"(payment|refund|receipt|invoice|order|transaction|ledger|charge|payout|credit|membership|subscription|wallet)", re.I)
PROTECTION = re.compile(r"idempoten|on\s+conflict|for\s+update|\bunique\b|dedup|request_id|client_request|nonce|already[\s_]*(paid|exists|processed|recorded|done)|"
                        r"duplicate|advisory_lock|pg_advisory|with_for_update|select_for_update|get_or_create|upsert|serializable|event_id|"
                        r"UniqueViolation|IntegrityError|unique_violation", re.I)
MONEY_COL = re.compile(r"(^|_)(amount|price|total|balance|fee|fees|paid|due|refund|cost|charge|tax|discount|payout|salary|commission|mrp)(_|$)", re.I)
NOT_MONEY = re.compile(r"paise|cents|minor|pct|percent|ratio|count|_id$|_at$|_on$|date|currency|status|kind|type|method|note", re.I)
INT_UNITS = re.compile(r"paise|cents|minor", re.I)
FLOAT_TYPES = ("real", "float", "float4", "float8", "double precision", "double", "money")
MONEY_TABLE = r"\w*(payment|receipt|invoice|ledger|transaction|refund|charge|payout|credit_note)\w*"
DELETE_MONEY = re.compile(rf"\bdelete\s+from\s+(?:\w+\.)?({MONEY_TABLE})\b", re.I)
EDIT_MONEY = re.compile(rf"\bupdate\s+(?:\w+\.)?({MONEY_TABLE})\s+set\s+[^;]*?\b((?:amount|total|price)\w*)\s*=", re.I | re.S)
LPAD = re.compile(r"\blpad\s*\(\s*(.+?)\s*,\s*(\d+)\s*(?:,\s*'[^']*'\s*)?\)", re.I | re.S)
COUNTERISH = re.compile(r"::\s*text|to_char|nextval|seq|counter|number|\bn\b|count|\bno\b|receipt|invoice|serial|next_", re.I)
PY_PAD = re.compile(r"""\{[^{}]*:0(\d+)d\}|%0(\d+)d|\.zfill\(\s*(\d+)\s*\)|\.rjust\(\s*(\d+)\s*,\s*['"]0['"]\s*\)""")
JS_PAD = re.compile(r"""\.padStart\(\s*(\d+)\s*,\s*['"`]0['"`]\s*\)""")
ID_WORDS = re.compile(r"receipt|invoice|number|\bno\b|code|\bref\b|serial|seq|counter|order", re.I)


def route_findings(py, js, corpus: str) -> list[Finding]:
    funcs = functions(py)
    project_has_idempotency = bool(re.search(r"idempoten", corpus, re.I))
    out = []
    for r in all_routes(py, js):
        if r.method not in WRITE_METHODS or r.method == "DELETE":
            continue
        name = getattr(r.node, "name", "") if r.node is not None else ""
        if not (MONEY_PATH.search(r.path) or MONEY_PATH.search(name)):
            continue
        text = expanded_text(r, funcs) if r.kind == "py" else r.text
        if not WRITE_EVIDENCE.search(text) or PROTECTION.search(text) or re.search(r"idempoten", " ".join(p[0] for p in r.params), re.I):
            continue
        strong = bool(STRONG_MONEY.search(r.path) or STRONG_MONEY.search(name))
        out.append(Finding(
            "money", "high" if strong and not project_has_idempotency else "medium",
            f"Money route '{r.key}' has no duplicate-submit protection",
            "It writes money records but nothing in the route (or the helpers it calls) stops a double tap or a retry: no "
            "idempotency key, unique constraint, row lock or duplicate window. Five identical simultaneous requests would "
            "record five payments." + ("" if not project_has_idempotency else " Other routes in this project do use idempotency."),
            r.where, fix="Require an Idempotency-Key (store it with a UNIQUE constraint and return the first result on a repeat), or lock "
                         "the parent row (SELECT ... FOR UPDATE) and reject an identical request inside a short window. Also lock the "
                         "button synchronously in the web app, not after a re-render. Confirm with the live `duplicate_submit` check. " + ACCEPT,
            tags=["money", "owasp-a04"]))
    return out


def counter_findings(texts: list[tuple[str, str]]) -> list[Finding]:
    out = []
    for path, text in texts:
        if is_test(path):
            continue
        is_sql = path.endswith(".sql")
        for m in LPAD.finditer(text):
            width = int(m.group(2))
            counter = bool(COUNTERISH.search(m.group(1)))
            out.append(Finding(
                "money", "high" if counter else "medium", f"lpad() to width {width} truncates longer values",
                f"`lpad(x, {width}, ...)` CUTS a longer value to {width} characters. A counter that reaches {10 ** width} "
                f"would be silently shortened (the {10 ** width:,}th receipt becomes '{str(10 ** width)[:width]}'), collide with "
                "an existing number and fail or overwrite.", f"{path}:{line_of(text, m.start())}",
                fix="Use a width that cannot overflow, or handle overflow explicitly: `case when length(n::text) > W then n::text else "
                    "lpad(n::text, W, '0') end`. Test the counter past its width. " + ACCEPT, tags=["money"]))
        if is_sql:
            continue
        pad = PY_PAD if path.endswith(".py") else JS_PAD
        for m in pad.finditer(text):
            line = text[text.rfind("\n", 0, m.start()) + 1: text.find("\n", m.end()) if text.find("\n", m.end()) != -1 else len(text)]
            if not ID_WORDS.search(line):
                continue
            width = next((g for g in m.groups() if g), "?")
            out.append(Finding("money", "low", f"Zero-padded number of fixed width {width} in an identifier",
                               "Padding grows past its width instead of truncating, but anything that assumes the width (a column "
                               "size, a validation, a sort order) breaks at the next power of ten.",
                               f"{path}:{line_of(text, m.start())}", fix="Test the counter past its width and make sure nothing "
                               "assumes a fixed length. " + ACCEPT, tags=["money"]))
    return out


def column_findings(source_dir: str, py) -> list[Finding]:
    out = []
    for path, sql in db_rules.sql_files(source_dir):
        for st in split_statements(sql):
            t = parse_create_table(st)
            if not t:
                continue
            for c in t["columns"]:
                n, typ = c["name"], c["type"]
                if INT_UNITS.search(n) and not typ.startswith(("int", "bigint", "smallint", "serial", "bigserial")):
                    out.append(Finding("money", "medium", f"'{t['name']}.{n}' is named in minor units but typed '{typ}'",
                                       "A *_paise/_cents column should be an integer.", str(path),
                                       fix="Use integer or bigint. " + ACCEPT, tags=["money"]))
                elif MONEY_COL.search(n) and not NOT_MONEY.search(n) and typ.split("(")[0].strip() in FLOAT_TYPES:
                    out.append(Finding("money", "high", f"Money stored as {typ}: '{t['name']}.{n}'",
                                       "Floating-point numbers cannot hold amounts like 0.1 exactly, so sums drift; the money type "
                                       "depends on locale.", str(path),
                                       fix="Store integer minor units (paise or cents) in a bigint column. " + ACCEPT, tags=["money"]))
    for s in py:
        for node in ast.walk(s.tree):
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and isinstance(node.annotation, ast.Name):
                n = node.target.id
                if node.annotation.id == "float" and MONEY_COL.search(n) and not NOT_MONEY.search(n) and not is_test(s.path):
                    out.append(Finding("money", "low", f"Money as float in a model: '{n}'", "Use integer minor units "
                                       "(or Decimal) for money in request and response models.", f"{s.path}:{node.lineno}",
                                       fix="Annotate it int (paise/cents). " + ACCEPT, tags=["money"]))
    return out


def rewrite_findings(texts: list[tuple[str, str]]) -> list[Finding]:
    out = []
    for path, text in texts:
        if is_test(path) or "seed" in path.lower().split("/")[-1]:
            continue
        for m in DELETE_MONEY.finditer(text):
            out.append(Finding("money", "medium", f"Money rows are deleted from '{m.group(1)}'",
                               "Deleting a payment or receipt erases the audit trail. Corrections should be reversing entries "
                               "(a void, refund or credit note stored as a negative row) so the history always adds up.",
                               f"{path}:{line_of(text, m.start())}", fix="Record a credit note instead of deleting. " + ACCEPT,
                               tags=["money"]))
        for m in EDIT_MONEY.finditer(text):
            out.append(Finding("money", "medium", f"A money amount is edited in place in '{m.group(1)}'",
                               "Changing an amount on an existing payment row rewrites history.",
                               f"{path}:{line_of(text, m.start())}", fix="Add a correcting row (credit note) instead of "
                               "updating the original. " + ACCEPT, tags=["money"]))
    return out


def run(cfg, http) -> list[Finding]:
    py, js = read_python(cfg.source_dir), read_js(cfg.source_dir)
    texts = [(s.path, s.text) for s in py + js] + [(str(p), t) for p, t in db_rules.sql_files(cfg.source_dir)]
    if not texts:
        raise Skipped("no source files found under source_dir", applicable=False)
    corpus = "\n".join(t for _, t in texts)
    found = (route_findings(py, js, corpus) + counter_findings(texts) + column_findings(cfg.source_dir, py)
             + rewrite_findings(texts))
    return filesmod.only_changed(found)
