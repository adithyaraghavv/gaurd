"""A small SQL scanner shared by the static database checks.

It does just enough lexing to avoid the mistakes regexes make on real migration files: comments are dropped,
and `;` only ends a statement when it is outside a string, a quoted identifier and a dollar-quoted body
(function bodies and DO blocks keep their text, so callers can still look inside them)."""
from __future__ import annotations

import re

_DOLLAR = re.compile(r"\$([A-Za-z_]\w*)?\$")


def split_statements(sql: str) -> list[str]:
    """Statements without comments, in file order. Empty statements are dropped."""
    out: list[str] = []
    buf: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        c = sql[i]
        two = sql[i:i + 2]
        if two == "--":
            j = sql.find("\n", i)
            i = n if j == -1 else j
            buf.append(" ")
            continue
        if two == "/*":  # block comments nest in Postgres
            depth, i = 1, i + 2
            while i < n and depth:
                if sql[i:i + 2] == "/*":
                    depth, i = depth + 1, i + 2
                elif sql[i:i + 2] == "*/":
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            buf.append(" ")
            continue
        if c in ("'", '"'):
            j = i + 1
            while j < n:
                if sql[j] == c:
                    if sql[j + 1:j + 2] == c:  # doubled quote is an escaped quote
                        j += 2
                        continue
                    break
                j += 1
            buf.append(sql[i:j + 1])
            i = j + 1
            continue
        if c == "$":
            m = _DOLLAR.match(sql, i)
            if m:
                tag = m.group(0)
                j = sql.find(tag, m.end())
                j = n if j == -1 else j + len(tag)
                buf.append(sql[i:j])
                i = j
                continue
        if c == ";":
            stmt = "".join(buf).strip()
            if stmt:
                out.append(stmt)
            buf = []
            i += 1
            continue
        buf.append(c)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        out.append(tail)
    return out


def strip_comments(sql: str) -> str:
    return ";\n".join(split_statements(sql))


def ident(raw: str) -> str:
    """`"public"."Notes"` -> `public.notes` (lower-cased, quotes removed)."""
    return raw.replace('"', "").strip().lower()


def bare(raw: str) -> str:
    """The table or function name without its schema: `public.notes` -> `notes`."""
    return ident(raw).rsplit(".", 1)[-1]


def split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split on `sep` outside quotes and brackets (for column lists, VALUES tuples, role lists)."""
    parts, depth, cur, quote = [], 0, [], ""
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == sep and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if cur or parts:
        parts.append("".join(cur).strip())
    return [p for p in parts if p]


_NAME = r'(?:"[^"]+"|\w+)(?:\s*\.\s*(?:"[^"]+"|\w+))?'
CREATE_TABLE = re.compile(rf"create\s+(?:unlogged\s+|temp(?:orary)?\s+)?table\s+(?:if\s+not\s+exists\s+)?({_NAME})\s*\(", re.I)
REFERENCES = re.compile(rf"\breferences\s+({_NAME})\s*(?:\(([^)]*)\))?", re.I)
CONSTRAINT_WORDS = ("constraint", "primary key", "foreign key", "unique", "check", "exclude", "like")


def parse_create_table(stmt: str) -> dict | None:
    """One CREATE TABLE as {name, schema, columns: [{name, type, unique, primary, references}], primary_key,
    uniques, foreign_keys: [{columns, ref_table, ref_columns}]}. Enough structure for schema checks; not a full parser."""
    m = CREATE_TABLE.match(stmt.strip())
    if not m:
        return None
    full = ident(m.group(1))
    schema, _, name = full.rpartition(".")
    start = stmt.index("(", m.end() - 1)
    depth, i, end = 0, start, len(stmt)
    for i in range(start, len(stmt)):
        ch = stmt[i]
        depth += ch == "("
        depth -= ch == ")"
        if depth == 0:
            end = i
            break
    out = {"name": name, "schema": schema or "public", "columns": [], "primary_key": [], "uniques": [],
           "foreign_keys": []}
    for part in split_top_level(stmt[start + 1:end]):
        low = part.lower().lstrip()
        if low.startswith(CONSTRAINT_WORDS):
            body = re.sub(r"^constraint\s+\S+\s+", "", low)
            cols = lambda text: [ident(c) for c in split_top_level(text)]  # noqa: E731
            if body.startswith("primary key"):
                out["primary_key"] = cols(re.search(r"\(([^)]*)\)", body).group(1))
            elif body.startswith("unique"):
                m2 = re.search(r"\(([^)]*)\)", body)
                if m2:
                    out["uniques"].append(cols(m2.group(1)))
            elif body.startswith("foreign key"):
                m2 = re.search(r"foreign\s+key\s*\(([^)]*)\)\s*references\s+(" + _NAME + r")\s*(?:\(([^)]*)\))?", part, re.I)
                if m2:
                    out["foreign_keys"].append({"columns": cols(m2.group(1)), "ref_table": ident(m2.group(2)),
                                                "ref_columns": cols(m2.group(3) or "")})
            continue
        cm = re.match(rf"({_NAME}|\w+)\s+(.*)$", part.strip(), re.S)
        if not cm:
            continue
        col, rest = ident(cm.group(1)), cm.group(2)
        tm = re.match(r"([A-Za-z_][\w ]*?(?:\s*\([^)]*\))?(?:\s*\[\s*\])?)(?=\s+(?:not|null|default|primary|unique|references|check|constraint|generated|collate)\b|$)", rest, re.I)
        typ = (tm.group(1) if tm else rest.split()[0]).strip().lower()
        ref = REFERENCES.search(rest)
        column = {"name": col, "type": typ, "primary": bool(re.search(r"\bprimary\s+key\b", rest, re.I)),
                  "unique": bool(re.search(r"\bunique\b", rest, re.I)), "references": None}
        if ref:
            column["references"] = {"table": ident(ref.group(1)), "columns": [ident(c) for c in split_top_level(ref.group(2) or "")]}
            out["foreign_keys"].append({"columns": [col], "ref_table": ident(ref.group(1)),
                                        "ref_columns": [ident(c) for c in split_top_level(ref.group(2) or "")]})
        if column["primary"] and not out["primary_key"]:
            out["primary_key"] = [col]
        if column["unique"]:
            out["uniques"].append([col])
        out["columns"].append(column)
    return out
