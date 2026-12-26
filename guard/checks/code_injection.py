"""Injection and unsafe-execution patterns, found in code (Python through `ast`, JavaScript by pattern). Reads files only.

- SQL built by string formatting. Every value must be a bound parameter. A query that formats only fixed column lists is
  reported as informational (reviewed pattern); one that formats anything the caller could influence is high.
- Command injection (`os.system`, `shell=True`, `exec`) and code injection (`eval`, `exec`, `new Function`).
- Server-side template injection (`render_template_string(user_text)`, `ejs.render(user_text)`).
- Unsafe deserialization (`pickle.loads`, `yaml.load` without SafeLoader).
- XML parsers open to external entities (XXE) or entity bombs.
- Regular expressions with nested quantifiers (ReDoS): one hostile string can pin a CPU core.
- JavaScript prototype pollution (deep merge of user data, old lodash).

They are heuristics: a pattern that is safe for a reason this reader cannot see (the value is checked earlier, the data is
trusted) will still be reported. Record such a case under accepted_risks."""
from __future__ import annotations

import ast
import re

from .. import files as filesmod
from ..checks_util import ACCEPT
from ..coverage import Skipped
from ..findings import Finding
from ..pyscan import line_of, read_js, read_python

SQL_CALLS = {"execute", "executemany", "executescript", "query", "raw", "text", "fetch", "fetchrow", "fetchval"}
NUMERIC_CASTS = {"int", "float", "len", "bool", "abs", "round"}
SAFE_SQL_HELPERS = {"Identifier", "SQL", "Literal", "quote_ident", "escape_identifier", "quote_identifier", "like_escape"}
RE_FUNCS = {"compile", "match", "search", "fullmatch", "sub", "subn", "findall", "finditer", "split"}
JS_SQL = re.compile(r"""\.(query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\(\s*(`[^`]*`|["'][^"']*["']\s*\+[^)]*)""")


# ---- SQL by string formatting -------------------------------------------------------------------------------------
def _name(node) -> str:
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""


ELEMS = "\0elems:"
IDENT_HINT = re.compile(r"\b(cols?|columns?|fields?|keys?|tables?|order|sort|direction|clause|where|conds?|conditions?|marks|placeholders?|sets?)\b", re.I)


def build_env(fn) -> dict:
    """What each local name can hold: every value assigned to it (including `+=`), the element of a loop's iterable for a
    loop variable, and, under ELEMS+name, everything appended to a list."""
    env: dict = {}
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    env.setdefault(t.id, []).append(n.value)
                elif isinstance(t, (ast.Tuple, ast.List)) and isinstance(n.value, (ast.Tuple, ast.List)) and len(t.elts) == len(n.value.elts):
                    for tt, vv in zip(t.elts, n.value.elts):  # where, params = [], {}
                        if isinstance(tt, ast.Name):
                            env.setdefault(tt.id, []).append(vv)
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and isinstance(n.target, ast.Name) and getattr(n, "value", None) is not None:
            env.setdefault(n.target.id, []).append(n.value)
        elif isinstance(n, (ast.For, ast.AsyncFor)) and isinstance(n.target, ast.Name):
            env.setdefault(n.target.id, []).append(ast.Subscript(value=n.iter, slice=ast.Constant(0), ctx=ast.Load()))
        elif isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Attribute) \
                and n.value.func.attr in {"append", "extend", "insert", "add"} and isinstance(n.value.func.value, ast.Name) and n.value.args:
            env.setdefault(ELEMS + n.value.func.value.id, []).extend(n.value.args[-1:])
    return env


def composable(node) -> bool:
    """A psycopg.sql composition (sql.SQL(...).format(sql.Identifier(x)), .join(...)): psycopg escapes every piece."""
    if isinstance(node, ast.Call):
        if _name(node.func) in SAFE_SQL_HELPERS or ast.unparse(node.func).startswith(("sql.", "psycopg.sql.")):
            return True
        return isinstance(node.func, ast.Attribute) and composable(node.func.value)
    if isinstance(node, ast.BinOp):
        return composable(node.left) or composable(node.right)
    return isinstance(node, ast.Attribute) and ast.unparse(node).startswith(("sql.", "psycopg.sql."))


def safe_expr(node, env: dict, depth: int = 4) -> bool:
    """True when the expression can only produce a fixed string: constants, ALL_CAPS names, variables only ever assigned such
    things, joins of such lists, loop variables over fixed lists, numeric casts and psycopg composables."""
    if isinstance(node, ast.Constant):
        return True
    if composable(node):
        return True
    if isinstance(node, ast.Name):
        if node.id.isupper():
            return True
        return depth > 0 and node.id in env and all(safe_expr(v, env, depth - 1) for v in env[node.id])
    if isinstance(node, ast.Attribute):
        return node.attr.isupper()
    if isinstance(node, ast.Subscript):
        return depth > 0 and (safe_expr(node.value, env, depth - 1) or safe_iterable(node.value, env, depth - 1)) and safe_expr(node.slice, env, depth - 1)
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) or (isinstance(v, ast.FormattedValue) and safe_expr(v.value, env, depth)) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return safe_expr(node.left, env, depth) and safe_expr(node.right, env, depth)
    if isinstance(node, (ast.Tuple, ast.List)):
        return all(safe_expr(e, env, depth) for e in node.elts)
    if isinstance(node, ast.IfExp):
        return safe_expr(node.body, env, depth) and safe_expr(node.orelse, env, depth)
    if isinstance(node, ast.Call):
        fn = _name(node.func)
        if fn in NUMERIC_CASTS:
            return True
        if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and len(node.args) == 1:
            return safe_expr(node.func.value, env, depth) and safe_iterable(node.args[0], env, depth)
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"format", "strip", "lower", "upper", "split"}:
            return safe_expr(node.func.value, env, depth) and all(safe_expr(a, env, depth) for a in node.args + [k.value for k in node.keywords])
    return False


def safe_iterable(node, env: dict, depth: int = 4) -> bool:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(safe_expr(e, env, depth) for e in node.elts)
    if isinstance(node, ast.Name):
        if node.id.isupper():
            return True
        return (depth > 0 and node.id in env and all(safe_iterable(v, env, depth - 1) for v in env[node.id])
                and all(safe_expr(e, env, depth - 1) for e in env.get(ELEMS + node.id, [])))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):  # ["%s"] * len(cols)
        return safe_iterable(node.left, env, depth) and safe_expr(node.right, env, depth)
    if isinstance(node, (ast.ListComp, ast.GeneratorExp)):
        local = dict(env)
        for g in node.generators:
            if not (safe_iterable(g.iter, env, depth) or safe_expr(g.iter, env, depth)):
                return False
            for t in ast.walk(g.target):
                if isinstance(t, ast.Name):
                    local[t.id] = [ast.Constant("x")]  # an element of a fixed list is itself fixed
        return safe_expr(node.elt, local, depth)
    if isinstance(node, ast.Call) and _name(node.func) in {"sorted", "list", "tuple", "set", "reversed", "map", "range"} and node.args:
        return all(safe_iterable(a, env, depth) or safe_expr(a, env, depth) or composable(a) for a in node.args)
    return composable(node)


def _is_dynamic(node) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant))
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"


def unsafe_parts(node, env: dict, depth: int = 5, seen: frozenset = frozenset()) -> list:
    """The leaf expressions that make a built query unsafe: parameters, `*dict` unpacking, unknown calls. Variables are
    followed back to what was assigned or appended to them, so a leaf is something real (`col`, `q`), not a container."""
    if not isinstance(node, ast.Name) and (safe_expr(node, env) or isinstance(node, ast.Constant)):
        return []
    if depth <= 0:
        return [node]
    nxt = lambda n: unsafe_parts(n, env, depth - 1, seen)  # noqa: E731
    if isinstance(node, ast.Name):
        # Follow the variable even when what was ASSIGNED to it is safe: something unsafe may have been appended later.
        if node.id.isupper():
            return []
        if node.id in seen or node.id not in env:
            return [node]
        seen = seen | {node.id}
        out = []
        for v in env[node.id] + env.get(ELEMS + node.id, []):
            out += unsafe_parts(v, env, depth - 1, seen)
        return out
    if isinstance(node, ast.JoinedStr):
        return [x for v in node.values if isinstance(v, ast.FormattedValue) for x in nxt(v.value)]
    if isinstance(node, ast.BinOp):
        return nxt(node.left) + nxt(node.right)
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return [x for e in node.elts for x in nxt(e)]
    if isinstance(node, ast.IfExp):
        return nxt(node.body) + nxt(node.orelse)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"join", "format"}:
        return nxt(node.func.value) + [x for a in node.args + [k.value for k in node.keywords] for x in nxt(a)]
    return [node]


def _identifier_like(leaf) -> bool:
    """`*data` unpacks a dict's KEYS, and names such as col/cols/table/order are identifiers, not values."""
    return isinstance(leaf, ast.Starred) or bool(IDENT_HINT.search(ast.unparse(leaf)))


def sql_findings(py) -> list[Finding]:
    unsafe, fixed = [], []
    for s in py:
        module_env = build_env(ast.Module(body=[n for n in s.tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))], type_ignores=[]))
        for fn in (n for n in ast.walk(s.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            env = {**module_env, **build_env(fn)}
            for call in (c for c in ast.walk(fn) if isinstance(c, ast.Call)):
                if _name(call.func) not in SQL_CALLS or not call.args:
                    continue
                arg = call.args[0]
                if isinstance(arg, ast.Name) and not arg.id.isupper() and len(env.get(arg.id, [])) == 1:
                    arg = env[arg.id][0]  # query = f"..."; execute(query)
                if isinstance(arg, ast.Call) and _name(arg.func) in {"SQL", "text"} and arg.args and not composable(arg.args[0]):
                    arg = arg.args[0]
                if composable(arg) or not _is_dynamic(arg):
                    continue
                key = (s.path, call.lineno)
                if safe_expr(arg, env):
                    fixed.append(key)
                else:
                    leaves = unsafe_parts(arg, env) or [arg]
                    bad = [ast.unparse(v)[:60] for v in leaves]
                    unsafe.append((key, ", ".join(dict.fromkeys(bad))[:120], all(_identifier_like(v) for v in leaves)))
    out = []
    seen = set()
    for (path, line), bad, identifier in unsafe:
        if (path, line) in seen:
            continue
        seen.add((path, line))
        if identifier:
            out.append(Finding("code_injection", "medium", "Identifiers formatted into SQL come from a variable (confirm they are fixed)",
                               f"`{bad}` is placed into the query text. If it holds names (columns, a table, a sort) it must come from a "
                               "fixed list or a validated model, never straight from request JSON.", f"{path}:{line}",
                               fix="Build identifiers with psycopg.sql.Identifier or check each against an allow-list. " + ACCEPT, tags=["owasp-a03"]))
        else:
            out.append(Finding("code_injection", "high", "SQL is built by string formatting with a non-constant value",
                               f"`{bad}` is placed straight into the query text. If any part comes from a request, this is SQL injection.",
                               f"{path}:{line}", fix="Bind every value as a parameter (`%s`/`$1` plus a params tuple); build identifiers with "
                               "psycopg.sql.Identifier or an allow-list. " + ACCEPT, tags=["owasp-a03"]))
    fixed = sorted(set(fixed) - seen)
    if fixed:
        shown = "; ".join(f"{p}:{l}" for p, l in fixed[:12]) + (f"; ... and {len(fixed) - 12} more" if len(fixed) > 12 else "")
        out.append(Finding("code_injection", "info", f"{len(fixed)} queries are built by formatting fixed text (reviewed pattern)",
                           "These insert only constants, fixed column lists, conditions appended from fixed strings or numeric casts, "
                           "never a value a caller controls. Listed so a reviewer can confirm them once.", f"{fixed[0][0]}:{fixed[0][1]}",
                           evidence=shown, tags=["owasp-a03"]))
    return out


# ---- command, code and template injection ---------------------------------------------------------------------------
def exec_findings(py) -> list[Finding]:
    out = []
    for s in py:
        file_text = s.text
        for call in (c for c in ast.walk(s.tree) if isinstance(c, ast.Call)):
            f = call.func
            dotted = ast.unparse(f)
            arg = call.args[0] if call.args else None
            dynamic = arg is not None and not isinstance(arg, ast.Constant)
            where = f"{s.path}:{call.lineno}"
            if dotted in {"os.system", "os.popen"} and dynamic:
                out.append(Finding("code_injection", "high", f"Command injection risk: {dotted}() with a built command",
                                   "A command assembled from variables runs through the shell, so a value containing `;` or `$(...)` "
                                   "runs more than intended.", where, fix="Use subprocess.run([...list...]) with shell=False and validate arguments. " + ACCEPT,
                                   tags=["owasp-a03"]))
            elif dotted.startswith("subprocess.") and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in call.keywords) and dynamic:
                out.append(Finding("code_injection", "high", f"Command injection risk: {dotted}(shell=True) with a built command",
                                   "shell=True with a command built from variables lets a crafted value run extra commands.", where,
                                   fix="Pass a list of arguments and drop shell=True. " + ACCEPT, tags=["owasp-a03"]))
            elif dotted in {"eval", "exec"} and dynamic:
                out.append(Finding("code_injection", "high", f"{dotted}() runs a computed string as code",
                                   "Anything that reaches this call can run arbitrary code on your server.", where,
                                   fix="Parse data with json/ast.literal_eval; never execute text. " + ACCEPT, tags=["owasp-a03"]))
            elif _name(f) in {"render_template_string", "from_string"} and dynamic or \
                    (dotted in {"Template", "jinja2.Template", "mako.template.Template"} and dynamic and re.search(r"jinja2|mako|django\.template|tornado\.template", file_text)):
                out.append(Finding("code_injection", "high", "Server-side template injection: a template is built from variable text",
                                   "If any part of the template text comes from a user, they can run code through the template engine "
                                   "(`{{ ... }}`).", where, fix="Render fixed template files with the data passed as variables, never as template text. " + ACCEPT,
                                   tags=["owasp-a03"]))
            elif dotted in {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "marshal.load", "dill.loads", "jsonpickle.decode", "yaml.unsafe_load"}:
                out.append(Finding("code_injection", "high", f"Unsafe deserialization: {dotted}()",
                                   "Loading pickled or marshalled data from anyone who can influence it runs their code.", where,
                                   fix="Use JSON (or a schema library) for data from outside. " + ACCEPT, tags=["owasp-a08"]))
            elif dotted == "yaml.load" and not any(k.arg == "Loader" and "Safe" in ast.unparse(k.value) for k in call.keywords) \
                    and not (len(call.args) > 1 and "Safe" in ast.unparse(call.args[1])):
                out.append(Finding("code_injection", "high", "Unsafe deserialization: yaml.load() without SafeLoader",
                                   "Plain yaml.load can build arbitrary Python objects.", where,
                                   fix="Use yaml.safe_load(). " + ACCEPT, tags=["owasp-a08"]))
    return out


JS_EXEC = [
    (re.compile(r"""\b(?:exec|execSync)\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+)"""), "Command injection risk: exec() with a built command"),
    (re.compile(r"""\beval\(\s*(?!["'`])"""), "eval() runs a computed string as code"),
    (re.compile(r"""\bnew\s+Function\(\s*(?!["'`])"""), "new Function() builds code from a computed string"),
    (re.compile(r"""\b(?:ejs|pug|nunjucks)\.(?:render|compile|renderString)\(\s*(?!["'`])|\bHandlebars\.compile\(\s*(?!["'`])|\b_\.template\(\s*(?!["'`])"""),
     "Server-side template injection: a template is built from variable text"),
]


def js_findings(js) -> list[Finding]:
    out = []
    for s in js:
        for m in JS_SQL.finditer(s.text):
            body = m.group(2)
            exprs = re.findall(r"\$\{([^}]*)\}", body)
            if body.startswith("`") and all(re.fullmatch(r"[A-Z][A-Z0-9_.]*", e.strip()) for e in exprs) and exprs:
                continue
            if body.startswith("`") and not exprs:
                continue
            out.append(Finding("code_injection", "high", "SQL is built by string formatting with a non-constant value",
                               "A template literal or concatenation puts a value straight into the query text (SQL injection if it "
                               "comes from a request).", f"{s.path}:{line_of(s.text, m.start())}",
                               fix="Use placeholders ($1, ?) and pass values separately. " + ACCEPT, tags=["owasp-a03"]))
        for pat, title in JS_EXEC:
            for m in pat.finditer(s.text):
                kind = "high"
                out.append(Finding("code_injection", kind, title, "Anything that reaches this call can run attacker-chosen code or commands.",
                                   f"{s.path}:{line_of(s.text, m.start())}", fix="Never execute or template-compile text that came from outside. " + ACCEPT,
                                   tags=["owasp-a03"]))
    return out


# ---- XXE ------------------------------------------------------------------------------------------------------------
def xxe_findings(py, js, corpus: str) -> list[Finding]:
    out = []
    defused = bool(re.search(r"\bdefusedxml\b", corpus))
    for s in py:
        for call in (c for c in ast.walk(s.tree) if isinstance(c, ast.Call)):
            dotted = ast.unparse(call.func)
            where = f"{s.path}:{call.lineno}"
            if re.fullmatch(r"(etree|lxml\.etree)\.(parse|fromstring|XML|iterparse)", dotted) and "lxml" in s.text:
                if not re.search(r"resolve_entities\s*=\s*False", s.text):
                    out.append(Finding("code_injection", "medium", "XML parsed with lxml without disabling entity resolution (XXE)",
                                       "A crafted XML document can make the parser read local files or call internal URLs.", where,
                                       fix="Create the parser with XMLParser(resolve_entities=False, no_network=True), or use defusedxml. " + ACCEPT,
                                       tags=["owasp-a05"]))
            elif re.fullmatch(r"(ET|ElementTree|etree|xml\.etree\.ElementTree)\.(parse|fromstring|XML|iterparse)|(minidom|xml\.dom\.minidom)\.(parse|parseString)|xml\.sax\.(parse|parseString)", dotted) \
                    and "lxml" not in s.text and not defused:
                out.append(Finding("code_injection", "low", f"XML parsed with the standard library: {dotted}()",
                                   "The standard XML parsers are open to entity-expansion (billion laughs) attacks on untrusted input.", where,
                                   fix="Use the defusedxml package for any XML that comes from outside. " + ACCEPT, tags=["owasp-a05"]))
    for s in js:
        for m in re.finditer(r"libxmljs\w*\.parseXml\w*\([^)]*noent\s*:\s*true", s.text):
            out.append(Finding("code_injection", "high", "libxmljs parses XML with noent: true (XXE)",
                               "noent turns on external entity expansion.", f"{s.path}:{line_of(s.text, m.start())}",
                               fix="Remove noent: true. " + ACCEPT, tags=["owasp-a05"]))
    return out


# ---- ReDoS ----------------------------------------------------------------------------------------------------------
_DELIM = re.compile(r"(\\n|\\r|\\t|\\s|[ ,;:|/\-])")
_WS = {"\\n", "\\r", "\\t", "\\s", " "}


def _excludes(atom: str, delim: str) -> bool:
    """True when a repeated atom can never match the group's leading delimiter (so the repetition cannot swallow it)."""
    if atom == ".":
        return delim in {"\\n", "\\r"}
    if atom == "\\S":
        return delim in _WS
    if atom in ("\\w", "\\d"):
        return delim in _WS or delim in {",", ";", ":", "|", "/", "-"}
    if atom.startswith("[^"):
        cls = atom[2:-1]
        return delim in cls or delim.replace("\\", "") in cls.replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t") or (delim == "\\s" and "\\s" in cls)
    return False


def _linear(inner: str) -> bool:
    r"""A group like (?:\n(?!x).*) or (?:,\s*[^,]+): it starts with a delimiter that its own repeated parts cannot match, so
    each repetition has exactly one way to split the input and backtracking stays linear."""
    body = re.sub(r"^\?[:=!]", "", inner)
    m = _DELIM.match(body)
    if not m:
        return False
    rest = re.sub(r"\(\?[=!<][^)]*\)", "", body[m.end():])  # lookarounds consume nothing
    atoms = re.findall(r"(\.|\\S|\\w|\\d|\[\^[^\]]*\])(?:\+|\*|\{\d+,\d*\})", rest)
    return bool(atoms) and all(_excludes(a, m.group(1)) for a in atoms)


def redos_risk(pattern: str) -> str | None:
    r"""A reason when the pattern has a repeated group that itself repeats over characters its own boundary can also match
    (the classic catastrophic-backtracking shape, like (a+)+ or (\w+\s?)+$)."""
    stack: list[int] = []
    i, n = 0, len(pattern)
    in_class = False
    while i < n:
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            stack.append(i)
        elif c == ")" and stack:
            start = stack.pop()
            inner = pattern[start + 1:i]
            tail = pattern[i + 1:i + 8]
            outer = re.match(r"(\+|\*|\{\d+,\d*\})", tail)
            if outer and not tail.startswith(("+?", "*?")) and re.search(r"(?<!\\)(\+|\*|\{\d+,\d*\})", re.sub(r"\[[^\]]*\]|\\.", "x", inner)):
                if _linear(inner):
                    i += 1
                    continue
                broad = bool(re.search(r"\.|\\w|\\S|\\D|\[\^|\\s", inner))
                return "a repeated group contains its own repetition" + (" over a broad character set" if broad else "")
        i += 1
    return None


def redos_findings(py, js) -> list[Finding]:
    out = []
    for s in py:
        for call in (c for c in ast.walk(s.tree) if isinstance(c, ast.Call)):
            dotted = ast.unparse(call.func)
            if dotted.split(".")[0] in {"re", "regex"} and dotted.split(".")[-1] in RE_FUNCS and call.args:
                arg = call.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    why = redos_risk(arg.value)
                    if why:
                        out.append(Finding("code_injection", "medium", f"Regular expression open to catastrophic backtracking (ReDoS): {arg.value[:50]}",
                                           f"{why.capitalize()}. A crafted input of a few dozen characters can keep one CPU core busy for minutes.",
                                           f"{s.path}:{call.lineno}", fix="Remove the nested repetition, anchor it, cap the input length, or use a linear-time engine (re2). " + ACCEPT,
                                           tags=["owasp-a05"]))
                elif dotted.endswith("compile") and not isinstance(arg, ast.Constant) and not _name(getattr(arg, "func", arg)) == "escape" \
                        and re.search(r"request|input|body|param|query|user", ast.unparse(arg)):
                    out.append(Finding("code_injection", "medium", "A regular expression is built from request data",
                                       "A user who can choose the pattern can choose a catastrophic one.", f"{s.path}:{call.lineno}",
                                       fix="Escape the value with re.escape() or never compile user input. " + ACCEPT, tags=["owasp-a05"]))
    lit = re.compile(r"""(?:^|[=(:,\[!&|?{};])\s*/((?![*/])(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+)/[dgimsuyv]*""", re.M)
    for s in js:
        for m in list(lit.finditer(s.text)) + list(re.finditer(r"""new RegExp\(\s*["']([^"']+)["']""", s.text)):
            why = redos_risk(m.group(1))
            if why:
                out.append(Finding("code_injection", "medium", f"Regular expression open to catastrophic backtracking (ReDoS): {m.group(1)[:50]}",
                                   f"{why.capitalize()}.", f"{s.path}:{line_of(s.text, m.start())}",
                                   fix="Remove the nested repetition or cap the input length. " + ACCEPT, tags=["owasp-a05"]))
    return out


# ---- prototype pollution --------------------------------------------------------------------------------------------
def pollution_findings(js, source_dir: str) -> list[Finding]:
    out = []
    user = r"req\b|body|query|params|input|payload|userData|data\b"
    for s in js:
        for m in re.finditer(rf"\b(?:_|lodash)\.(merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)\(([^)\n]*)\)", s.text):
            if re.search(user, m.group(2)):
                out.append(Finding("code_injection", "medium", f"Possible prototype pollution: lodash {m.group(1)}() with request data",
                                   "Deep-merging user-controlled objects lets `__proto__` or `constructor.prototype` keys change every object in the process.",
                                   f"{s.path}:{line_of(s.text, m.start())}", fix="Validate keys against an allow-list, strip __proto__/constructor/prototype, or use Object.create(null) targets and a safe merge. " + ACCEPT,
                                   tags=["owasp-a08"]))
        for m in re.finditer(r"function\s+(merge|deepMerge|extend|deepExtend|deepAssign|mergeDeep)\w*\s*\(", s.text):
            body = s.text[m.start():m.start() + 1200]
            if re.search(r"\[\s*key\s*\]\s*=|\[\s*k\s*\]\s*=", body) and not re.search(r"__proto__|hasOwn|prototype|Object\.create\(null\)", body):
                out.append(Finding("code_injection", "medium", f"Home-made deep merge '{m.group(1)}…' does not guard against prototype pollution",
                                   "A recursive copy of user-supplied keys without blocking `__proto__` is the classic prototype-pollution bug.",
                                   f"{s.path}:{line_of(s.text, m.start())}", fix="Skip __proto__, constructor and prototype keys. " + ACCEPT, tags=["owasp-a08"]))
    from ..files import walk
    for p in walk(source_dir, ("package.json",), all_files=True):
        try:
            v = re.search(r'"lodash"\s*:\s*"[\^~>=\s]*(\d+)\.(\d+)\.(\d+)', p.read_text())
        except OSError:
            continue
        if v and tuple(map(int, v.groups())) < (4, 17, 21):
            out.append(Finding("code_injection", "medium", "lodash older than 4.17.21 (prototype-pollution fixes)",
                               "Versions before 4.17.21 have known prototype-pollution and command-injection advisories.", str(p),
                               fix="Upgrade lodash to 4.17.21 or later. " + ACCEPT, tags=["owasp-a06"]))
    return out


def run(cfg, http) -> list[Finding]:
    py, js = read_python(cfg.source_dir), read_js(cfg.source_dir)
    if not py and not js:
        raise Skipped("no Python or JavaScript source found", applicable=False)
    corpus = "\n".join(s.text for s in py + js)
    found = (sql_findings(py) + exec_findings(py) + js_findings(js) + xxe_findings(py, js, corpus) + redos_findings(py, js)
             + pollution_findings(js, cfg.source_dir))
    return filesmod.only_changed(found)
