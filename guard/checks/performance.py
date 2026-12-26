"""Speed and size of real responses (read-only GETs).

Samples each path in `probe_paths` and `list_routes` `latency_samples` times and reports the p95. For list routes it also checks
whether the answer is silently cut at a round number (a cap such as 100, 500 or 1000 rows with no way to page further) and whether
big responses are compressed. It cannot create 5,000 rows for you: seed staging with that many rows first, then run it, to see
whether the list still answers in `list_slow_ms`.

  p95 above p95_ms_limit (default 1000)       -> medium (low when under twice the limit)
  a list route slower than list_slow_ms       -> high
  list answers exactly 50/100/200/250/500/1000/5000 items -> medium (a hidden cap: later rows are unreachable)
  a response over 100 KB with no compression  -> low"""
from __future__ import annotations

import json
import time

from ..coverage import Skipped
from ..findings import Finding

CAPS = {10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000, 10000}


def p95(values: list[float]) -> float:
    s = sorted(values)
    return s[min(len(s) - 1, int(round(0.95 * (len(s) - 1))))]


def item_count(text: str) -> int | None:
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if isinstance(data, dict):
        for k in ("items", "data", "results", "rows", "records"):
            if isinstance(data.get(k), list):
                return len(data[k])
        return None
    return len(data) if isinstance(data, list) else None


def evaluate(path: str, ms: list[float], statuses: list[int], text: str, headers: dict, cfg, is_list: bool) -> list[Finding]:
    out = []
    ok = [m for m, s in zip(ms, statuses) if 200 <= s < 300]
    if not ok:
        return out
    q = p95(ok)
    if is_list and q > cfg.list_slow_ms:
        out.append(Finding("performance", "high", f"List is slow: {path}", f"p95 {q:.0f} ms over {len(ok)} requests (limit {cfg.list_slow_ms} ms). With more rows it only gets worse.",
                           path, evidence=f"p95={q:.0f}ms", fix="Page the list in the database (limit/offset or keyset), index the filter and sort columns, and drop N+1 queries.", tags=["performance"]))
    elif q > cfg.p95_ms_limit:
        out.append(Finding("performance", "medium" if q > 2 * cfg.p95_ms_limit else "low", f"Slow response: {path}", f"p95 {q:.0f} ms over {len(ok)} requests (limit {cfg.p95_ms_limit} ms).",
                           path, evidence=f"p95={q:.0f}ms", fix="Profile the route; add indexes, cache, or move work out of the request.", tags=["performance"]))
    n = item_count(text) if is_list else None
    if n in CAPS:
        out.append(Finding("performance", "medium", f"List looks capped at {n} items: {path}", f"It returned exactly {n} items. If there are more rows, the rest are unreachable and search only sees these.",
                           path, evidence=f"items={n}", fix="Add paging (next cursor/offset) and apply search and filters in the query BEFORE the limit.", tags=["performance", "data-loss"]))
    if len(text) > 100_000 and "content-encoding" not in headers:
        out.append(Finding("performance", "low", f"Large response is not compressed: {path}", f"{len(text) // 1024} KB with no Content-Encoding.", path,
                           fix="Enable gzip or brotli (your host or a middleware).", tags=["performance"]))
    return out


def run(cfg, http) -> list[Finding]:
    paths = [(p, False) for p in cfg.probe_slice()] + [((r if isinstance(r, str) else r["path"]), True) for r in cfg.list_routes]
    paths = [(p, l) for p, l in paths if p and p != "/"] or [(p, False) for p in cfg.probe_slice()]
    if not paths:
        raise Skipped("no probe_paths or list_routes configured")
    base, found = cfg.base_url.rstrip("/"), []
    for path, is_list in paths:
        name = "tenant_a"
        for r in cfg.list_routes:
            if isinstance(r, dict) and r.get("path") == path and r.get("token"):
                name = r["token"]
        tok = cfg.token(name)
        headers = {"Authorization": f"Bearer {tok}", "Accept-Encoding": "gzip"} if tok else {"Accept-Encoding": "gzip"}
        ms, statuses, text, h = [], [], "", {}
        for _ in range(max(3, cfg.latency_samples)):
            t = time.perf_counter()
            s, h, text = http.request("GET", base + path, headers)
            ms.append((time.perf_counter() - t) * 1000)
            statuses.append(s)
        found += evaluate(path, ms, statuses, text, h, cfg, is_list)
    return found
