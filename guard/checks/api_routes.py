"""Static analysis of your API routes (FastAPI/Flask-style Python through the `ast` module, Express-style JavaScript by
pattern). Reads files only. Built from real bugs:

1. A route that takes `coach_id` (tenant) or `role` from the client. Identity must come from the verified session.
2. List routes: no paging, a hard cap with no way to reach older rows, or a search applied AFTER the cap in Python
   ("Recent payments shows the newest 300, so searching for an older receipt finds nothing").
3. Webhook routes that do not verify a signature (forged WhatsApp or payment events).
4. Uploads read whole into memory, or typed by the file name instead of the file's bytes.
5. Handlers that write local files or keep state in the process: they break the moment a second server starts.
6. Raw request bodies with no validation model; routes with no response model (every column is returned).
7. A database query inside a loop (N+1): fast with 10 rows, slow with 5,000.

These are heuristics. A protection that lives in middleware this reader cannot see will not be recognised; record such a case
under accepted_risks."""
from __future__ import annotations

import ast
import re

from .. import files as filesmod
from ..checks_util import ACCEPT
from ..coverage import Skipped
from ..findings import Finding
from ..pyscan import all_routes, class_fields, expanded_text, functions, read_js, read_python

DEFAULT_FORBIDDEN = ("coach_id", "tenant_id", "org_id", "organization_id", "studio_id", "gym_id", "owner_id", "account_id",
                     "workspace_id", "company_id", "role", "is_admin", "is_staff", "is_superuser", "permissions")
PAGING = {"limit", "offset", "page", "page_size", "per_page", "cursor", "after", "before", "skip", "take", "size", "page_token"}
SEARCH_PARAMS = {"q", "search", "query", "term", "keyword", "filter", "text"}
SQLISH = {"execute", "executemany", "fetch", "fetchall", "fetchone", "fetchrow", "fetchval", "query", "raw", "filter", "where", "text"}
DB_READ = {"execute", "fetchone", "fetchall", "fetchrow", "fetchval", "query", "raw", "first", "one"}
VERIFY = re.compile(r"hmac|signature|verify|compare_digest|construct_?event|svix|x-hub|stripe-signature|razorpay|webhook_secret|timingSafeEqual|validate_signature|checksum", re.I)
CONTENT_SNIFF = re.compile(r"magic|imghdr|filetype|sniff|signature|PIL|Image\.open|mimetypes|puremagic|file_type|detect_type", re.I)
FILE_WRITE = re.compile(r"""open\([^)]*['"][wa]b?\+?['"]|\.write_bytes\(|\.write_text\(|shutil\.(copy|copyfile|move)\(|os\.(rename|replace)\(|\.save\(""")
VALIDATORS = re.compile(r"\b(zod|joi|yup|celebrate|express-validator|ajv|class-validator|valibot|superstruct|pydantic|marshmallow)\b", re.I)
MUTATORS = {"append", "extend", "update", "add", "pop", "setdefault", "clear", "remove", "insert", "popitem", "discard"}


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(w.capitalize() for w in rest)


def client_field_findings(routes, classes, forbidden) -> list[Finding]:
    out: list[Finding] = []
    for r in routes:
        if r.kind == "py":
            for name, ann, default in r.params:
                if name in forbidden and "Depends" not in ann and "Depends" not in (default or ""):
                    out.append(_authority(r, name, "as a parameter"))
                for cls in {w for w in re.findall(r"[A-Za-z_]\w*", ann) if w in classes}:
                    for fname, _ in classes[cls]:
                        if fname in forbidden:
                            out.append(_authority(r, fname, f"in the request model {cls}"))
        else:
            for f in forbidden:
                pat = rf"req\.(body|query|params)\.({re.escape(f)}|{re.escape(_camel(f))})\b|\{{[^}}]*\b({re.escape(f)}|{re.escape(_camel(f))})\b[^}}]*\}}\s*=\s*req\.(body|query|params)"
                if re.search(pat, r.text):
                    out.append(_authority(r, f, "from req.body/query/params"))
    seen, uniq = set(), []
    for f in out:
        k = (f.target, f.title)
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return uniq


def _authority(r, name: str, where: str) -> Finding:
    return Finding("api_routes", "high", f"Route '{r.key}' takes '{name}' from the client",
                   f"'{name}' arrives {where}. Who the caller is, which studio they belong to and what they may do must come from "
                   "the verified session on the server; a client that can set it can act as someone else.", r.where,
                   fix=f"Remove '{name}' from the request and read it from the authenticated identity. If this route is "
                       "deliberately for an admin to set it, say so. " + ACCEPT, tags=["owasp-a01"])


def _used_in_query(node: ast.AST, param: str) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            fn = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            if fn in SQLISH and any(isinstance(x, ast.Name) and x.id == param for x in ast.walk(n)):
                return True
    return False


def _aggregate(kind: str, sev: str, title: str, detail: str, fix: str, items: list) -> list[Finding]:
    """One finding listing every route (readable, and one accepted_risks entry can cover them all)."""
    if not items:
        return []
    shown = "; ".join(f"{k} ({w})" for k, w in items[:15]) + (f"; ... and {len(items) - 15} more" if len(items) > 15 else "")
    return [Finding("api_routes", sev, title.format(n=len(items)), detail, items[0][1], evidence=shown, fix=fix + " " + ACCEPT,
                    tags=["performance"])]


def list_findings(routes, funcs) -> list[Finding]:
    out: list[Finding] = []
    unbounded, capped_routes = [], []
    for r in routes:
        if r.kind != "py" or r.method != "GET" or r.node is None:
            continue
        ret_list = False
        for k in (r.deco.keywords if r.deco else []):
            if k.arg == "response_model" and re.search(r"\b(list|List|Sequence|Iterable)\b", ast.unparse(k.value)):
                ret_list = True
        if not ret_list and not re.search(r"fetchall\(\)|\.all\(\)", r.text):
            continue
        text = expanded_text(r, funcs)
        names = {p[0] for p in r.params}
        has_paging = bool(names & PAGING)
        capped = re.search(r"\blimit\s+(\d+)\b", text, re.I)
        any_limit = capped or re.search(r"\blimit\b\s*(%s|%\(|:\w|\?|\$\d|\{)", text, re.I)
        if not has_paging and not any_limit:
            unbounded.append((r.key, r.where))
        elif not has_paging and capped and int(capped.group(1)) >= 10:
            capped_routes.append((f"{r.key} [{capped.group(1)} rows]", r.where))
        if capped:
            for name in names & SEARCH_PARAMS:
                if not _used_in_query(r.node, name):
                    out.append(Finding("api_routes", "medium", f"'{r.key}' filters by '{name}' after the {capped.group(1)}-row cap",
                                       f"The query is limited to {capped.group(1)} rows and '{name}' is not part of it, so it is "
                                       "applied afterwards in Python: searching for an older record finds nothing.", r.where,
                                       fix="Put the filter in the SQL WHERE clause, before the LIMIT. " + ACCEPT, tags=["performance"]))
    out += _aggregate("unbounded", "medium", "{n} list route(s) have no paging or limit",
                      "These routes return every matching row. That is fine with 20 rows and an outage with 50,000. Lists that "
                      "belong to one client are naturally small; look hardest at the ones that grow without end (payments, "
                      "messages, notes, history).", "Add limit/offset (or a cursor) with a maximum, and return a total or next-page token.",
                      unbounded)
    out += _aggregate("capped", "low", "{n} list route(s) are capped with no paging",
                      "Rows beyond the cap cannot be reached: the newest page is all anyone ever sees.",
                      "Add limit/offset or a cursor so older rows can be paged to.", capped_routes)
    return out


def webhook_findings(routes, funcs) -> list[Finding]:
    out = []
    for r in routes:
        if r.method != "POST" or not re.search(r"webhook|hook|callback|ipn|notify", r.path, re.I):
            continue
        text = expanded_text(r, funcs) if r.kind == "py" else r.text
        if not VERIFY.search(text):
            out.append(Finding("api_routes", "high", f"Webhook route '{r.key}' does not verify a signature",
                               "Anyone who finds the URL can post forged events (a fake 'payment succeeded', a fake WhatsApp "
                               "message). Providers sign every webhook for exactly this reason.", r.where,
                               fix="Verify the provider's signature header over the raw body with a constant-time compare, and "
                                   "reject missing or invalid signatures before doing anything. Confirm with the live `webhooks` check. " + ACCEPT,
                               tags=["owasp-a07"]))
    return out


def upload_findings(routes, funcs) -> list[Finding]:
    out = []
    for r in routes:
        if r.kind == "py":
            if not any("UploadFile" in a or "File(" in (d or "") for _, a, d in r.params):
                continue
            text = expanded_text(r, funcs)
            if re.search(r"\.read\(\s*\)", text):
                out.append(Finding("api_routes", "medium", f"Upload route '{r.key}' reads the whole file into memory",
                                   "`.read()` with no size loads a file of any size, so one large upload can exhaust memory.", r.where,
                                   fix="Read with a cap (`read(MAX + 1)`) and refuse anything bigger; also set a body-size limit at the "
                                       "proxy. " + ACCEPT, tags=["owasp-a04"]))
            if re.search(r"content_type|\.filename", text) and not CONTENT_SNIFF.search(text):
                out.append(Finding("api_routes", "low", f"Upload route '{r.key}' trusts the file name or content type",
                                   "The browser chooses both. A script renamed `.jpg` passes.", r.where,
                                   fix="Check the file's first bytes (magic numbers) and decide the type from them. " + ACCEPT,
                                   tags=["owasp-a04"]))
        elif re.search(r"multer|formidable|busboy|req\.file", r.text) and not re.search(r"limits|maxFileSize|fileSize", r.text):
            out.append(Finding("api_routes", "medium", f"Upload route '{r.key}' has no size limit",
                               "No `limits`/`maxFileSize` is set for the upload.", r.where,
                               fix="Set a file size limit and check the file's bytes. " + ACCEPT, tags=["owasp-a04"]))
    return out


def state_findings(py, routes) -> list[Finding]:
    out = []
    module_state: dict[str, set[str]] = {}
    for s in py:
        names = set()
        for node in s.tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                n = node.targets[0].id
                v = node.value
                mutable = isinstance(v, (ast.Dict, ast.List, ast.Set)) or (
                    isinstance(v, ast.Call) and getattr(v.func, "id", getattr(v.func, "attr", "")) in
                    {"dict", "list", "set", "defaultdict", "Counter", "OrderedDict", "deque"})
                if mutable and not n.isupper():
                    names.add(n)
        module_state[s.path] = names
    for r in routes:
        if r.kind != "py" or r.node is None:
            continue
        if FILE_WRITE.search(r.text):
            out.append(Finding("api_routes", "medium", f"Route '{r.key}' writes to the local disk",
                               "Files written inside a request vanish on a redeploy and are invisible to a second server.", r.where,
                               fix="Store files in object storage (Supabase Storage, S3) and keep only the key in the database. " + ACCEPT,
                               tags=["scalability"]))
        state = module_state.get(r.file, set())
        hit = None
        for n in ast.walk(r.node):
            if isinstance(n, ast.Global):
                hit = n.names[0]
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in MUTATORS \
                    and isinstance(n.func.value, ast.Name) and n.func.value.id in state:
                hit = n.func.value.id
            elif isinstance(n, (ast.Assign, ast.AugAssign)):
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                for t in targets:
                    if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id in state:
                        hit = t.value.id
        if hit:
            out.append(Finding("api_routes", "low", f"Route '{r.key}' keeps state in the process ('{hit}')",
                               "Process memory is lost on a restart and not shared between servers, so a second server sees "
                               "different data (counters reset, caches disagree, limits are bypassed).", r.where,
                               fix="Keep shared state in the database or a cache (Redis). " + ACCEPT, tags=["scalability"]))
    return out


def validation_findings(routes, corpus: str) -> list[Finding]:
    out = []
    for r in routes:
        if r.kind == "py":
            if re.search(r"request\.get_json\(|await\s+request\.json\(|request\.json\b|json\.loads\(\s*await\s+request\.body", r.text) \
                    and not re.search(r"model_validate|parse_obj|validate\(|Schema|\.load\(", r.text):
                out.append(Finding("api_routes", "low", f"Route '{r.key}' reads a raw request body with no validation",
                                   "Whatever the client sends goes straight in: wrong types, huge values, unexpected fields.", r.where,
                                   fix="Declare a Pydantic model (or schema) for the body and let the framework validate it. " + ACCEPT,
                                   tags=["owasp-a03"]))
    js = [r for r in routes if r.kind == "js" and "req.body" in r.text]
    if js and not VALIDATORS.search(corpus):
        r = js[0]
        out.append(Finding("api_routes", "low", "No input-validation library found for the Express routes",
                           f"{len(js)} route(s) read req.body and none of zod, joi, yup, express-validator or ajv is used.", r.where,
                           fix="Validate every body, query and param against a schema. " + ACCEPT, tags=["owasp-a03"]))
    return out


def response_model_findings(routes) -> list[Finding]:
    out = []
    for r in routes:
        if r.kind != "py" or r.node is None or r.deco is None or r.method in ("WS", "DELETE"):
            continue
        if r.deco.func.attr in ("route", "api_route"):
            continue  # Flask-style routes have no response models
        kws = {k.arg: k.value for k in r.deco.keywords}
        if "response_model" in kws or "response_class" in kws or r.node.returns is not None:
            continue
        if isinstance(kws.get("status_code"), ast.Constant) and kws["status_code"].value == 204:
            continue
        for n in ast.walk(r.node):
            if isinstance(n, ast.Return) and n.value is not None:
                text = ast.unparse(n.value)
                if re.search(r"fetchone|fetchall|\.first\(|\.one\(|\.all\(\)", text) or (isinstance(n.value, ast.Name) and n.value.id in {"row", "rows", "result", "user", "record"}):
                    out.append(Finding("api_routes", "low", f"Route '{r.key}' has no response model",
                                       "A database row is returned as it is, so every column goes to the client, including ones "
                                       "added later (hashes, internal flags, other people's ids).", r.where,
                                       fix="Declare response_model with only the fields the client needs. " + ACCEPT,
                                       tags=["owasp-a01"]))
                    break
    return out


def n_plus_one_findings(py, route_files: set[str]) -> list[Finding]:
    out = []
    for s in py:
        if s.path not in route_files:
            continue
        for fn in (n for n in ast.walk(s.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            hit = None
            for loop in ast.walk(fn):
                if not isinstance(loop, (ast.For, ast.AsyncFor, ast.While, ast.ListComp, ast.GeneratorExp, ast.SetComp, ast.DictComp)):
                    continue
                for call in ast.walk(loop):
                    if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr in DB_READ and call.args:
                        arg = call.args[0]
                        sql = arg.value if isinstance(arg, ast.Constant) and isinstance(arg.value, str) else (
                            "".join(v.value for v in arg.values if isinstance(v, ast.Constant)) if isinstance(arg, ast.JoinedStr) else "")
                        if re.match(r"\s*(with\s|select\s)", sql, re.I):
                            hit = call.lineno
                            break
                if hit:
                    break
            if hit:
                out.append(Finding("api_routes", "medium", f"Query inside a loop in '{fn.name}' (possible N+1)",
                                   "One query per row is fast with 10 rows and slow with 5,000: 5,000 round trips to the database.",
                                   f"{s.path}:{hit}", fix="Fetch everything in one query (JOIN, or `= ANY(%s)`) and group in Python. " + ACCEPT,
                                   tags=["performance"]))
    return out


def run(cfg, http) -> list[Finding]:
    py, js = read_python(cfg.source_dir), read_js(cfg.source_dir)
    routes = all_routes(py, js)
    if not routes:
        raise Skipped("no API routes found (FastAPI/Flask/Express patterns)", applicable=False)
    funcs, classes = functions(py), class_fields(py)
    forbidden = set(getattr(cfg, "forbidden_client_fields", None) or DEFAULT_FORBIDDEN)
    corpus = "\n".join(s.text for s in py + js)
    found = (client_field_findings(routes, classes, forbidden) + list_findings(routes, funcs) + webhook_findings(routes, funcs)
             + upload_findings(routes, funcs) + state_findings(py, routes) + validation_findings(routes, corpus)
             + response_model_findings(routes) + n_plus_one_findings(py, {r.file for r in routes if r.kind == "py"}))
    return filesmod.only_changed(found)
