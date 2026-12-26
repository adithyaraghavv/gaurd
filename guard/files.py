"""Small helper to walk source files, skipping dependency and build folders."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build",
             ".next", "guard_out", ".mypy_cache", ".pytest_cache", "vendor"}
MAX_BYTES = 1_000_000

# Set by `guard scan --diff-since`: when not None, only these (resolved) files are reported as changed.
CHANGED: set[Path] | None = None


def only_changed(findings: list) -> list:
    """Keep findings whose file changed (all of them when no --diff-since restriction is active). A finding's target
    is `path` or `path:line`."""
    if CHANGED is None:
        return findings
    return [f for f in findings if is_changed(str(f.target).rsplit(":", 1)[0] if ":" in str(f.target) else f.target)]


def is_changed(path) -> bool:
    """True when no diff restriction is active, or the file is in the changed set."""
    return CHANGED is None or Path(path).resolve() in CHANGED


def walk(root: str, suffixes: tuple[str, ...], all_files: bool = False, max_bytes: int = MAX_BYTES) -> Iterator[Path]:
    """Source files under root. With a diff restriction active only changed files come back, unless
    `all_files` is set (cross-file checks need the whole picture for context and filter their findings)."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if name.endswith(suffixes):
                p = Path(dirpath) / name
                if not all_files and not is_changed(p):
                    continue
                try:
                    if p.stat().st_size <= max_bytes:
                        yield p
                except OSError:
                    continue
