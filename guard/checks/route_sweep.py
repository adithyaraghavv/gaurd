"""Every route, as every role. Catches the "forgot to protect one route" bug: a screen hides the button, but the API route
behind it answers anyone.

Reads the OpenAPI schema, then calls each route (GET only unless `route_sweep_writes`) as anonymous and as every role in `tokens`
(plus tenant_a / tenant_b). Expected access comes from `route_roles` ("GET /clients": ["owner", "staff"]); a route not listed
is allowed only for `route_default_roles` (default ["owner"]) and `public_routes` are open to everyone.

  anonymous gets 2xx on a route that is not public            -> high  (no login needed)
  a role that is not allowed gets 2xx                          -> high  (wrong role gets in)
  an allowed role is refused (401/403)                         -> info  (rules or tokens may be wrong)

Path parameters are filled from `tenant_a_ids`; a route that needs an id you did not give is skipped and counted.
Writes (route_sweep_writes) send an empty body, so a missing check could create or change data. Staging only."""
from __future__ import annotations

from ..coverage import Skipped
from ..findings import Finding
from .. import openapi
from .tenant_routes import fill, load_spec

OK = range(200, 300)


def allowed_for(cfg, key: str) -> set[str]:
    if key in cfg.public_routes:
        return {"*"}
    return set(cfg.route_roles.get(key, cfg.route_default_roles))


def evaluate(key: str, allowed: set[str], answers: dict[str, int]) -> list[Finding]:
    out = []
    if "*" not in allowed and answers.get("anonymous") in OK:
        out.append(Finding("route_sweep", "high", f"No login needed: {key}", "The route answered a caller with no token.", key,
                           evidence=f"anonymous -> {answers['anonymous']}", fix="Require authentication on the route (a dependency or middleware), or list it under public_routes if it is meant to be open.",
                           tags=["owasp-a01"]))
    for role, status in answers.items():
        if role == "anonymous":
            continue
        if "*" not in allowed and role not in allowed and status in OK:
            out.append(Finding("route_sweep", "high", f"Wrong role gets in: {key} as '{role}'", f"The role '{role}' is not allowed on this route but got {status}.", key,
                               evidence=f"{role} -> {status}; allowed: {sorted(allowed)}", fix="Enforce the role on the server for this route (not only in the UI).", tags=["owasp-a01"]))
    return out


def run(cfg, http) -> list[Finding]:
    base = cfg.base_url.rstrip("/")
    spec = load_spec(cfg, http, cfg.auth_headers("route_sweep") or {})
    roles = {"anonymous": ""}
    for name in {"tenant_a", "tenant_b", *cfg.tokens}:
        tok = cfg.token(name)
        if tok:
            roles[name] = tok
    if len(roles) == 1:
        raise Skipped("no tokens set: route_sweep needs at least one logged-in role to compare with anonymous")
    methods = ("GET", "PUT", "PATCH", "POST", "DELETE") if cfg.route_sweep_writes else ("GET",)
    ops = [o for o in openapi.operations(spec, with_params_only=False) if o.method in methods][: cfg.route_sweep_max]
    ids, found, skipped = dict(cfg.tenant_a_ids), [], 0
    for op in ops:
        if any(p not in ids for p in op.params):
            skipped += 1
            continue
        key, allowed = op.key, allowed_for(cfg, op.key)
        url = base + fill(op.template, ids)
        answers = {}
        for role, tok in roles.items():
            answers[role] = http.request(op.method, url, {"Authorization": f"Bearer {tok}"} if tok else {}, {} if op.method != "GET" else None)[0]
        found += evaluate(key, allowed, answers)
    if skipped:
        found.append(Finding("route_sweep", "info", f"{skipped} route(s) skipped: they need ids you did not give", "Add them to tenant_a_ids to include them.", "", tags=["coverage-note"]))
    return found
