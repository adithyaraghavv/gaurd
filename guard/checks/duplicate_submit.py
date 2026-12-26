"""Double-tap test for routes that move money or create records.

Fires `duplicate_submit_count` identical requests at the same instant (threads) and looks at what came back. A correct route
accepts ONE and refuses or returns the SAME result for the rest. Two or more successes with different ids/receipt numbers means a
double tap, a retry or a flaky network can charge a customer twice.

WRITES DATA. Use staging with throw-away data. Each target: {"path", "method" (default POST), "body", "token" (a name from
`tokens`, "tenant_a" ...; default tenant A), "id_field" (the response field that identifies what was created; default: tries
id / payment_id / receipt_no / receipt_number / reference)}."""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor

from ..coverage import Skipped
from ..findings import Finding

ID_FIELDS = ("id", "payment_id", "receipt_no", "receipt_number", "reference", "order_id", "invoice_id", "transaction_id")


def _ids(text: str, field: str) -> str | None:
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        data = data["data"]
    if isinstance(data, dict):
        for k in ([field] if field else ID_FIELDS):
            if data.get(k) not in (None, ""):
                return str(data[k])
    return None


def evaluate(target: dict, results: list[tuple[int, str]]) -> list[Finding]:
    """results: (status, body) for every simultaneous request."""
    where = f"{target.get('method', 'POST')} {target['path']}"
    ok = [(s, b) for s, b in results if 200 <= s < 300]
    failures = [s for s, _ in results if s == 0 or s >= 500]
    out = []
    if failures and len(failures) == len(results):
        raise Skipped(f"every request to {where} failed (status {sorted(set(failures))}); nothing to judge")
    if len(ok) >= 2:
        ids = [i for i in (_ids(b, target.get("id_field", "")) for _, b in ok) if i]
        distinct = set(ids)
        if len(distinct) >= 2 or (not ids and len({b for _, b in ok}) >= 1 and len(ok) == len(results)):
            out.append(Finding("duplicate_submit", "high", f"Double-tap creates {len(distinct) or len(ok)} records: {where}",
                               f"{len(results)} identical requests at the same instant; {len(ok)} succeeded" +
                               (f" with {len(distinct)} different ids." if len(distinct) >= 2 else " and no identifying field could be compared."),
                               where, evidence=f"statuses={sorted(s for s, _ in results)} ids={sorted(distinct)[:5]}",
                               fix="Make the write idempotent: an Idempotency-Key header or client-generated request id with a unique constraint, "
                                   "a database lock/`select ... for update` on the parent row, or a unique key on (parent, amount, day). "
                                   "Disable the button while the request is in flight as well, but never rely on that alone.", tags=["money", "race"]))
    if any(s >= 500 for s, _ in results) and ok:
        out.append(Finding("duplicate_submit", "medium", f"Simultaneous requests cause server errors: {where}",
                           "Some of the identical requests returned 5xx under concurrency, which often means an unhandled unique-violation or deadlock.",
                           where, evidence=f"statuses={sorted(s for s, _ in results)}", fix="Catch the conflict and return 409 (or the first result).", tags=["race"]))
    return out


def run(cfg, http) -> list[Finding]:
    if not cfg.duplicate_submit_targets:
        raise Skipped("no duplicate_submit_targets configured (it writes data, so it only runs on routes you name)")
    base, found = cfg.base_url.rstrip("/"), []
    n = cfg.duplicate_submit_count
    for target in cfg.duplicate_submit_targets:
        name = target.get("token") or "tenant_a"
        tok = cfg.token(name)
        if tok is None:
            raise Skipped(f"duplicate_submit uses token '{name}', which is not set")
        headers = {"Authorization": f"Bearer {tok}"} if tok else {}
        url, method = base + target["path"], target.get("method", "POST").upper()

        def fire(_):
            status, _, text = http.request(method, url, headers, target.get("body", {}))
            return status, text

        with ThreadPoolExecutor(max_workers=n) as pool:
            results = list(pool.map(fire, range(n)))
        found += evaluate(target, results)
    return found
