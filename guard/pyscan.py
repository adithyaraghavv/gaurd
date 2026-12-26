"""Shared source readers for the code checks: Python through the standard `ast` module (so a pattern inside a string
or a comment is never mistaken for code), JavaScript/TypeScript through careful regular expressions.

Everything here is read-only and has no dependencies. A file that does not parse is skipped, never an error."""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from .checks_util import is_test
from .files import walk

JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
HTTP_ATTRS = {"get", "post", "put", "patch", "delete", "head", "options", "route", "api_route", "websocket"}
JS_ROUTE = re.compile(r"""\b(?:app|router|server|api|routes?|r)\.(get|post|put|patch|delete|all)\s*\(\s*(['"`])([^'"`]+)\2""")
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass
class Source:
    path: str
    text: str
    tree: ast.AST | None = None  # Python only


@dataclass
class Route:
    method: str
    path: str
    file: str
    line: int
    kind: str                      # "py" or "js"
    text: str                      # the handler's source (Python function, or the JS segment up to the next route)
    node: ast.AST | None = None    # the Python function
    deco: ast.Call | None = None   # the Python decorator call
    params: list[tuple[str, str, str | None]] = field(default_factory=list)  # (name, annotation, default)

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"

    @property
    def where(self) -> str:
        return f"{self.file}:{self.line}"


def read_python(source_dir: str, include_tests: bool = False) -> list[Source]:
    """Every Python file under source_dir with its parse tree. Context matters (a model defined in one file and used by
    a route in another), so this reads the whole project even in --diff-since mode; callers filter findings."""
    out = []
    for p in walk(source_dir, (".py",), all_files=True):
        sp = str(p)
        if not include_tests and is_test(sp):
            continue
        try:
            text = p.read_text(errors="replace")
            out.append(Source(sp, text, ast.parse(text)))
        except (OSError, SyntaxError, ValueError):
            continue
    return out


def read_js(source_dir: str, include_tests: bool = False, all_files: bool = True) -> list[Source]:
    out = []
    for p in walk(source_dir, JS_SUFFIXES + (".html", ".htm"), all_files=all_files):
        sp = str(p)
        if not include_tests and is_test(sp):
            continue
        try:
            out.append(Source(sp, p.read_text(errors="replace")))
        except OSError:
            continue
    return out


def _first_str(call: ast.Call) -> str | None:
    if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        return call.args[0].value
    for kw in call.keywords:
        if kw.arg == "path" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return None


def router_prefixes(src: Source) -> dict[str, str]:
    """{variable: prefix} for `router = APIRouter(prefix="/clients/{client_id}")` and `bp = Blueprint(..., url_prefix="/x")`,
    so a route's path is reported as the URL a client actually calls."""
    out: dict[str, str] = {}
    for node in ast.walk(src.tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and isinstance(node.value.func, (ast.Name, ast.Attribute)):
            for kw in node.value.keywords:
                if kw.arg in ("prefix", "url_prefix") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            out[t.id] = kw.value.value.rstrip("/")
    return out


def python_routes(src: Source) -> list[Route]:
    """Functions decorated like @router.post("/x"), @app.get("/x"), @bp.route("/x", methods=[...])."""
    out: list[Route] = []
    prefixes = router_prefixes(src)
    for node in ast.walk(src.tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for deco in node.decorator_list:
            if not (isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute) and deco.func.attr in HTTP_ATTRS):
                continue
            path = _first_str(deco)
            if path is None:
                continue
            owner = deco.func.value.id if isinstance(deco.func.value, ast.Name) else ""
            path = prefixes.get(owner, "") + path
            attr = deco.func.attr
            methods = [attr.upper()]
            if attr in ("route", "api_route"):
                methods = ["GET"]
                for kw in deco.keywords:
                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                        methods = [e.value.upper() for e in kw.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)] or ["GET"]
            if attr == "websocket":
                methods = ["WS"]
            args = node.args
            defaults = [None] * (len(args.args) - len(args.defaults)) + list(args.defaults)
            params = [(a.arg, ast.unparse(a.annotation) if a.annotation else "", ast.unparse(d) if d is not None else None)
                      for a, d in zip(args.args, defaults)]
            params += [(a.arg, ast.unparse(a.annotation) if a.annotation else "", ast.unparse(d) if d is not None else None)
                       for a, d in zip(args.kwonlyargs, args.kw_defaults)]
            text = ast.get_source_segment(src.text, node) or ""
            for m in methods:
                out.append(Route(m, path, src.path, node.lineno, "py", text, node, deco, params))
    return out


def js_routes(src: Source) -> list[Route]:
    """Express/Koa-style routes. The handler text is everything up to the next route declaration (an approximation)."""
    matches = list(JS_ROUTE.finditer(src.text))
    out = []
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else min(len(src.text), m.start() + 6000)
        line = src.text.count("\n", 0, m.start()) + 1
        out.append(Route(m.group(1).upper(), m.group(3), src.path, line, "js", src.text[m.start():end]))
    return out


def all_routes(py: list[Source], js: list[Source]) -> list[Route]:
    routes: list[Route] = []
    for s in py:
        routes += python_routes(s)
    for s in js:
        routes += js_routes(s)
    return routes


def class_fields(py: list[Source]) -> dict[str, list[tuple[str, str]]]:
    """{class name: [(field, annotation)]} for every class in the project (request models are usually Pydantic)."""
    out: dict[str, list[tuple[str, str]]] = {}
    for s in py:
        for node in ast.walk(s.tree):
            if isinstance(node, ast.ClassDef):
                fields = [(n.target.id, ast.unparse(n.annotation)) for n in node.body
                          if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)]
                out.setdefault(node.name, []).extend(fields)
    return out


def functions(py: list[Source]) -> dict[str, tuple[Source, ast.AST]]:
    """Module-level and method functions by simple name (first definition wins): lets a check follow a handler into
    the helper that does the real work."""
    out: dict[str, tuple[Source, ast.AST]] = {}
    for s in py:
        for node in ast.walk(s.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.setdefault(node.name, (s, node))
    return out


def callee_names(node: ast.AST) -> set[str]:
    names = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            if isinstance(n.func, ast.Name):
                names.add(n.func.id)
            elif isinstance(n.func, ast.Attribute):
                names.add(n.func.attr)
    return names


def expanded_text(route: Route, funcs: dict, depth: int = 2) -> str:
    """The handler's source plus the source of the project functions it calls (to `depth` levels), so a protection that
    lives in a helper still counts."""
    if route.node is None:
        return route.text
    seen: set[str] = set()
    parts = [route.text]
    frontier = [route.node]
    for _ in range(depth):
        nxt = []
        for node in frontier:
            for name in callee_names(node):
                if name in funcs and name not in seen and name != getattr(route.node, "name", ""):
                    seen.add(name)
                    src, fn = funcs[name]
                    parts.append(ast.get_source_segment(src.text, fn) or "")
                    nxt.append(fn)
        frontier = nxt
    return "\n".join(parts)


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def rel(path: str, root: str) -> str:
    try:
        return str(Path(path).resolve().relative_to(Path(root).resolve()))
    except ValueError:
        return path
