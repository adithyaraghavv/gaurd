"""Architecture rules enforced from code: "this folder must never import that module".

Example (config): "import_rules": [{"path": "apps/api/app/ai", "forbid": ["app.whatsapp", "app.messaging"], "reason": "AI may only draft; a coach sends"}]
Every Python/JavaScript file under `path` is checked; an import whose module equals, or sits below, a forbidden name is a finding.
Only imports are checked (not dynamic `importlib` calls), so this is a guard rail, not a proof."""
from __future__ import annotations

import ast
import re

from .. import files as filesmod
from ..coverage import Skipped
from ..findings import Finding
from ..pyscan import line_of, read_js, read_python


def _hits(module: str, forbidden: list[str]) -> str | None:
    norm = module.lstrip("./")
    for f in forbidden:
        f = f.lstrip("./")
        if norm == f or norm.startswith(f + ".") or norm.startswith(f + "/") or norm.endswith("/" + f.split(".")[-1]) and "/" in norm and f.split(".")[-1] == norm.split("/")[-1]:
            return f
    return None


def run(cfg, http) -> list[Finding]:
    if not cfg.import_rules:
        raise Skipped("no import_rules configured (example: AI code must never import the messaging module)", applicable=False)
    py, js = read_python(cfg.source_dir), read_js(cfg.source_dir)
    out = []
    for rule in cfg.import_rules:
        prefix = rule["path"].strip("/")
        reason = rule.get("reason", "")
        for s in py:
            if prefix not in s.path.replace("\\", "/"):
                continue
            for n in ast.walk(s.tree):
                mods = []
                if isinstance(n, ast.Import):
                    mods = [a.name for a in n.names]
                elif isinstance(n, ast.ImportFrom) and n.module:
                    mods = [n.module] + [f"{n.module}.{a.name}" for a in n.names]
                for m in mods:
                    hit = _hits(m, rule["forbid"])
                    if hit:
                        out.append(Finding("import_rules", "high", f"Forbidden import: {s.path} imports {m}", reason or f"Files under {prefix} must not import {hit}.", f"{s.path}:{n.lineno}",
                                           fix="Remove the import; move the shared piece to a neutral module, or change the rule deliberately.", tags=["architecture"]))
                        break
        for s in js:
            if prefix not in s.path.replace("\\", "/"):
                continue
            for m in re.finditer(r"""(?:from\s+|require\(\s*|import\(\s*|import\s+)['"]([^'"]+)['"]""", s.text):
                hit = _hits(m.group(1), rule["forbid"])
                if hit:
                    out.append(Finding("import_rules", "high", f"Forbidden import: {s.path} imports {m.group(1)}", reason or f"Files under {prefix} must not import {hit}.",
                                       f"{s.path}:{line_of(s.text, m.start())}", fix="Remove the import or change the rule deliberately.", tags=["architecture"]))
    return filesmod.only_changed(out)
