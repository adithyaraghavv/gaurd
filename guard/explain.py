"""`guard doctor --explain <check>`: what a check does, what it needs, whether it writes data, and an example."""
from __future__ import annotations

# name -> (what it does, needs, writes data?, example config)
DOCS: dict[str, tuple[str, list[str], bool, str]] = {
    "tenant": (
        "Cross-tenant test. For each resource tenant A owns, requests it as A (must work), with no login (must "
        "fail) and as tenant B (must fail). A 200 with an empty body counts as 'no data', not a leak.",
        ["tenant_a_token and tenant_b_token: two real test users from DIFFERENT tenants (two workspaces, studios, "
         "shops...). Tokens go in environment variables, written as \"ENV:NAME\".",
         "tenant_a_resources: paths of data tenant A owns that really contain something."],
        False,
        '"tenant_a_token": "ENV:TENANT_A_TOKEN", "tenant_b_token": "ENV:TENANT_B_TOKEN",\n'
        '"tenant_a_resources": ["/api/clients/<an id tenant A owns>"]'),
    "tenant_routes": (
        "Goes further than `tenant`: reads your OpenAPI schema, finds every route that takes an id, and tries each "
        "one as tenant B against tenant A's ids, including file and signed-link routes. Write routes (PUT, PATCH, "
        "POST, DELETE) are only tried when you turn them on.",
        ["Everything `tenant` needs.", "An OpenAPI schema: openapi_path (default /openapi.json) or openapi_file.",
         "Write routes: tenant_write_checks=true, and ideally tenant_write_bodies with a valid body per route."],
        True,
        '"openapi_path": "/openapi.json", "tenant_a_ids": {"client_id": "<id>"}, "tenant_write_checks": false'),
    "access": (
        "Role rules. For apps whose users have roles (staff, client, admin) rather than tenants: each rule names a "
        "caller, a path and what must happen (denied, empty or allowed).",
        ["tokens: one named token per role, from environment variables.",
         "access_checks: the rules."],
        False,
        '"tokens": {"client": "ENV:CLIENT_TOKEN"},\n'
        '"access_checks": [{"name": "client cannot list staff", "path": "/api/staff", "caller": "client", "expect": "denied"}]'),
    "injection": (
        "Sends a single quote and a true/false pair to inputs and looks for database errors or response "
        "differences. Never destructive.",
        ["injection_params (query parameters) and/or injection_targets (filter syntax, JSON bodies, /rpc routes)."],
        False,
        '"injection_params": ["q"],\n"injection_targets": [{"path": "/rpc/search", "method": "POST", "body": {"q": "{payload}"}}]'),
    "mass_assignment": (
        "Sends privileged fields (role, is_admin, tenant_id, owner_id) to your own create/update routes and checks "
        "whether the server stored them.",
        ["mass_assignment_targets: the create/update routes to try."],
        True, '"mass_assignment_targets": [{"path": "/api/profile", "method": "PATCH", "body": {"name": "x"}}]'),
    "upload": (
        "Uploads harmless files with risky names and types (.php, .html, .svg with script) and flags the ones the "
        "server accepts.",
        ["upload_path and upload_field."], True, '"upload_path": "/api/upload", "upload_field": "file"'),
    "ratelimit": (
        "Sends rapid failed logins and checks that the server eventually answers 429.",
        ["rate_limit_path: your login route."], True, '"rate_limit_path": "/api/auth/login", "rate_limit_attempts": 30'),
    "headers": (
        "Security response headers, reported once per host. Page-only headers (CSP, framing) are only expected on "
        "HTML; HSTS is not expected on local plain http.",
        ["probe_paths."], False, '"probe_paths": ["/", "/api/health"]'),
    "cors": ("Whether a site you do not own may read responses, especially with credentials.",
             ["probe_paths."], False, ""),
    "cookies": ("Session cookies missing HttpOnly, Secure or SameSite.", ["probe_paths."], False, ""),
    "exposed": ("Public .env, .git, database dumps and debug pages, verified by content.", [], False, ""),
    "jwt": ("Tokens with no expiry or alg=none, and (live) whether the server accepts forged copies of your own token.",
            ["tenant_a_token."], False, ""),
    "ai": ("AI-app code problems (keys in the browser, model output reaching eval or raw HTML) and, live, "
           "prompt-injection leaks of canary strings.",
           ["Live part: ai_endpoint and ai_canaries."], False,
           '"ai_endpoint": {"path": "/api/chat", "method": "POST", "field": "message"}, "ai_canaries": ["<a secret string in your system prompt>"]'),
    "db_rules": ("Static: SQL tables without row-level security and policies that match every row.",
                 ["SQL migration files under source_dir."], False, ""),
    "db_access": ("Static: SECURITY DEFINER search_path, functions anyone can run, views without security_invoker, "
                  "grants beyond policies, public buckets and bucket size limits, service keys in client files.",
                  ["SQL migration files and front-end files under source_dir."], False, ""),
    "supabase_audit": (
        "Supabase / Postgres configuration audit, strictly read-only. Reads supabase/config.toml auth settings, "
        "imports a JSON export of Supabase's own advisors (which is where leaked-password protection shows up), and "
        "can read a live database's catalog with SELECT statements only.",
        ["Any of: supabase/config.toml; supabase_advisors_file; db_audit_url with db_audit_allowed_hosts and psql."],
        False,
        '"supabase_advisors_file": "advisors.json",\n"db_audit_url": "ENV:STAGING_DB_URL", "db_audit_allowed_hosts": ["db.<staging-ref>.supabase.co"]'),
    "prod_config": (
        "Static lint of env files and settings code for things that must not ship: demo or debug logins on, "
        "wildcard CORS, debug mode, default or short secrets, plain http or localhost URLs, missing security headers "
        "and rate limiting. Reads files only; never connects to anything.",
        ["Env files (.env.production and similar) and settings code under source_dir."], False, ""),
    "semgrep": ("Code-pattern scanner (outside tool).", ["semgrep installed: pip install semgrep (pin the version)."], False, ""),
    "gitleaks": ("Secret scanner (outside tool).", ["gitleaks installed; see `guard doctor --install` and scanners.lock."], False, ""),
    "trivy": ("Dependency vulnerability scanner (outside tool).", ["trivy installed; see `guard doctor --install` and scanners.lock."], False, ""),
    # ---- round 3 ----
    "db_schema": ("Static (SQL migrations): foreign-key columns with no index (slow joins and deletes), every table has RLS, a policy and no anon privilege, unique emails that differ by case, and personal data (card, ID, health, birth date) stored in clear.",
                  ["SQL migration files under source_dir."], False, ""),
    "money": ("Static: routes that move money without duplicate-submit protection, `lpad` receipt numbers that truncate past their width, float money columns, and money rows deleted or edited in place instead of reversed.",
              ["Python or JavaScript routes and SQL under source_dir."], False, ""),
    "api_routes": ("Static: routes that accept coach_id/tenant_id/role from the client, list routes with no paging (or a cap and no way past it), webhooks with no signature check, uploads with no size or type limit, local-disk writes, in-process state, raw bodies, missing response models, N+1 queries.",
                   ["Route files under source_dir. Optional: forbidden_client_fields."], False, '"forbidden_client_fields": ["coach_id", "role"]'),
    "code_injection": ("Static: SQL built by string formatting (variables are traced to where they come from), command/eval/template injection, unsafe deserialization (pickle, yaml.load), XXE, ReDoS patterns, prototype pollution and old lodash.",
                       ["Python or JavaScript under source_dir."], False, ""),
    "crypto_hygiene": ("Static: md5/sha on passwords, random for tokens, `==` on secrets, JWT verification off / no algorithm pinned / algorithm confusion, AES-ECB or unauthenticated CBC, nOAuth, SAML signature flags off, replayable 2FA codes, disabled TLS verification.",
                       ["Python or JavaScript under source_dir."], False, ""),
    "web_safety": ("Static: XSS sinks, tokens in localStorage, cookies without flags, CSV exports that do not neutralise formulas, WebSockets with no Origin check, GraphQL with no depth limit, X-Forwarded-For trust, outbound calls with no timeout, no bot protection on login.",
                   ["Front-end and back-end files under source_dir."], False, ""),
    "legal_a11y": ("Static: privacy/terms/refund/cookie pages, trackers without consent, third-party SDK list, data-deletion path, unsubscribe, alt text, keyboard access, pre-ticked boxes, urgency messages and claims, large images. Prompts for a human, not rulings.",
                   ["Front-end files under source_dir."], False, ""),
    "repo_hygiene": ("Secrets in git history (masked), key inventory vs .env.example, Dependabot/Renovate, tests and CI, error monitoring. With live checks on and `gh` logged in it also reads GitHub settings (branch protection, secret scanning, alerts), read-only.",
                     ["A git repository. Optional: the gh CLI; github_repo, github_branch."], False, '"github_repo": "owner/name"'),
    "import_rules": ("Static: folders that must never import certain modules (for example AI code must not import the messaging module).",
                     ["import_rules."], False,
                     '"import_rules": [{"path": "apps/api/app/ai", "forbid": ["app.whatsapp"], "reason": "AI only drafts; a person sends"}]'),
    "duplicate_submit": ("Fires the same money/create request several times at once and reports a double-tap (two successes with different ids).",
                         ["duplicate_submit_targets and a token. Staging only."], True,
                         '"duplicate_submit_targets": [{"path": "/api/clients/<id>/payments", "body": {"amount_paise": 100}, "token": "owner"}], "duplicate_submit_count": 5'),
    "route_sweep": ("Calls every route in your OpenAPI schema as anonymous and as every role in `tokens`, and reports routes anyone can call or that the wrong role can call.",
                    ["An OpenAPI schema; tokens; route_roles / route_default_roles / public_routes. Writes only with route_sweep_writes."], True,
                    '"route_roles": {"GET /clients": ["owner", "staff"]}, "route_default_roles": ["owner"], "public_routes": ["GET /health"]'),
    "performance": ("Measures p95 latency of probe_paths and list_routes, flags lists that look capped at 50/100/500/1000, slow lists and uncompressed big responses. Seed staging with 5,000+ rows first for a meaningful list test.",
                    ["probe_paths and/or list_routes."], False, '"list_routes": ["/api/clients"], "list_slow_ms": 2000, "p95_ms_limit": 1000'),
    "bundle_secrets": ("Reads the JavaScript your home page loads and looks for keys, including a Supabase service_role token.",
                       ["base_url."], False, '"bundle_scan_max": 12'),
    "host_headers": ("Sends a forged Host / X-Forwarded-Host and reports if the app echoes it.", ["probe_paths."], False, ""),
    "https_redirect": ("Checks that plain http redirects to https.", ["An https base_url."], False, ""),
    "response_leaks": ("Looks for fields like password_hash, secret, api_key or a stack trace in JSON answers.", ["probe_paths / list_routes; a token for logged-in routes."], False, ""),
    "webhooks": ("POSTs an unsigned event to each webhook path; any 2xx means anyone can fake events.", ["webhook_paths."], True, '"webhook_paths": ["/webhooks/razorpay"]'),
    "pip-audit": ("Python dependency vulnerabilities (outside tool, an alternative to trivy for Python).", ["pip-audit installed; a requirements.txt."], False, ""),
    "npm": ("JavaScript dependency vulnerabilities through `npm audit` (an alternative to trivy for JavaScript).", ["npm installed; a package-lock.json."], False, ""),
}


def explain(name: str) -> str:
    key = name.strip().lower()
    if key not in DOCS:
        return f"Unknown check '{name}'. Known checks: {', '.join(sorted(DOCS))}"
    what, needs, writes, example = DOCS[key]
    lines = [f"{key}", "", what, "", "Needs:"] + [f"  - {n}" for n in (needs or ["nothing; it works without configuration"])]
    lines += ["", "Writes data to your app: " + ("YES. Use staging with dummy data only." if writes else "no (read-only)")]
    if example:
        lines += ["", "Example (guard.config.json):", *(f"  {x}" for x in example.splitlines())]
    return "\n".join(lines)