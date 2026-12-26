"""The master list: every item from the launch checklists you gave guard, and how guard covers it.

How: `static`  guard reads your files, no setup
     `live`    guard calls your STAGING site (needs tokens/config; some write data)
     `tool`    an outside scanner or the platform's own read-only API (semgrep, gitleaks, trivy, pip-audit, npm audit, gh)
     `manual`  guard cannot decide it; it is a launch-readiness item for a human (`guard doctor --catalog` lists them)
An item can have several. Nothing on the lists is dropped: if guard cannot test it, it says so here.

`guard doctor --catalog` prints this table. A test makes sure every check named here exists and every manual id is real."""
from __future__ import annotations

# (area, item, [checks], [manual readiness ids], how)
CATALOG: list[tuple[str, str, list[str], list[str], str]] = [
    # ---- data separation and permissions
    ("Access", "A coach/tenant can never see another's data (RLS)", ["db_rules", "db_schema", "tenant", "tenant_routes", "supabase_audit"], [], "static+live"),
    ("Access", "Every table has RLS, a policy, no anon privilege, fixed search_path", ["db_schema", "db_rules", "db_access", "supabase_audit"], [], "static+live"),
    ("Access", "A client only sees their own rows; roles can only do what they should", ["access", "route_sweep", "tenant_routes"], [], "live"),
    ("Access", "Every route, as every role (and logged out)", ["route_sweep"], [], "live"),
    ("Access", "No route accepts coach_id / role / is_admin from the client", ["api_routes", "mass_assignment"], [], "static+live"),
    ("Access", "Direct object reference (IDOR) by changing an id", ["tenant_routes", "tenant"], [], "live"),
    ("Access", "Admin panel not guessable / protected", ["exposed", "route_sweep"], [], "live"),
    ("Access", "Architecture rules (AI code must not import the messaging module)", ["import_rules"], [], "static"),
    # ---- injection and input
    ("Input", "SQL injection (string-built queries and live probes)", ["code_injection", "injection"], [], "static+live"),
    ("Input", "Command, eval, template injection; unsafe deserialization", ["code_injection"], [], "static"),
    ("Input", "XSS (innerHTML, dangerouslySetInnerHTML, |safe)", ["web_safety"], [], "static"),
    ("Input", "CSV / spreadsheet formula injection in exports", ["web_safety"], [], "static"),
    ("Input", "XML external entities; ReDoS; prototype pollution", ["code_injection"], [], "static"),
    ("Input", "File uploads: size, type, executable files", ["upload", "api_routes", "db_access"], [], "static+live"),
    ("Input", "Webhooks must verify signatures", ["api_routes", "webhooks"], [], "static+live"),
    ("Input", "Server-side validation (not only the form)", ["api_routes"], [], "static"),
    # ---- sign-in
    ("Sign-in", "Password hashing, token randomness, constant-time compares", ["crypto_hygiene"], [], "static"),
    ("Sign-in", "JWT: algorithm pinned, expiry, none/confusion", ["jwt", "crypto_hygiene"], [], "static+live"),
    ("Sign-in", "Rate limits on login and expensive routes, spoofed X-Forwarded-For", ["ratelimit", "web_safety"], [], "static+live"),
    ("Sign-in", "Bot protection (captcha) on sign-up and login", ["web_safety", "supabase_audit"], [], "static"),
    ("Sign-in", "OAuth email verified (nOAuth); SAML signatures; 2FA code reuse", ["crypto_hygiene"], [], "static"),
    ("Sign-in", "Cookies HttpOnly / Secure / SameSite; tokens not in localStorage", ["cookies", "web_safety"], [], "static+live"),
    ("Sign-in", "Hosted-auth settings, own logins, session length", ["supabase_audit"], ["hosted_auth_settings", "own_logins"], "static+manual"),
    # ---- money
    ("Money", "Double-tap / double-submit on payment routes", ["money", "duplicate_submit"], [], "static+live"),
    ("Money", "Receipt/invoice counters that truncate (lpad at 10,000)", ["money"], [], "static"),
    ("Money", "Money stored as integers (paise), never floats", ["money"], [], "static"),
    ("Money", "Payments/invoices are reversed, not edited or deleted", ["money"], [], "static"),
    # ---- speed and scale
    ("Scale", "Foreign keys have indexes (slow joins, slow deletes)", ["db_schema"], [], "static"),
    ("Scale", "Lists are paged, filter before the limit, fast at 5,000+ rows", ["api_routes", "performance"], [], "static+live"),
    ("Scale", "N+1 queries; response time p95; compression", ["api_routes", "performance"], [], "static+live"),
    ("Scale", "Outbound calls have timeouts; retries; queues", ["web_safety"], [], "static"),
    ("Scale", "Stateless: no local-disk uploads or in-process state", ["api_routes"], [], "static"),
    ("Scale", "Images lazy-loaded, WebP; bundle size", ["legal_a11y"], [], "static"),
    # ---- secrets, supply chain, repo
    ("Secrets", "No keys in code, git history or shipped JavaScript", ["repo_hygiene", "bundle_secrets", "gitleaks", "db_access"], [], "static+live+tool"),
    ("Secrets", "Key inventory; rotate leaked keys", ["repo_hygiene"], ["list_every_key", "limit_api_keys"], "static+manual"),
    ("Supply chain", "Vulnerable dependencies; lock files; Dependabot", ["trivy", "pip-audit", "npm", "repo_hygiene"], [], "tool+static"),
    ("Supply chain", "GitHub branch protection, secret scanning, alerts", ["repo_hygiene"], [], "tool (gh, read-only)"),
    # ---- config and hardening
    ("Hardening", "Security headers, CORS, HTTPS redirect, Host-header poisoning", ["headers", "cors", "https_redirect", "host_headers"], [], "live"),
    ("Hardening", "Exposed .env / .git / debug pages / source maps", ["exposed"], [], "live"),
    ("Hardening", "Production refuses unsafe settings (debug, default secrets)", ["prod_config"], [], "static"),
    ("Hardening", "Responses leak no password hashes, tokens or stack traces", ["response_leaks", "api_routes"], [], "static+live"),
    ("Hardening", "WebSocket origin; GraphQL depth/alias limits", ["web_safety"], [], "static"),
    ("Hardening", "Domain registrar lock, DNS, remove old access", [], ["registrar_lock", "remove_access"], "manual"),
    # ---- AI
    ("AI", "AI sees only the selected client's data; prompt injection; keys in browser", ["ai", "import_rules"], [], "static+live"),
    # ---- legal and honesty
    ("Legal", "Privacy policy, terms, refund and cookie pages", ["legal_a11y"], ["privacy_policy", "terms_of_service"], "static+manual"),
    ("Legal", "Cookie consent before trackers; list of third-party services", ["legal_a11y"], [], "static"),
    ("Legal", "Data deletion path; unsubscribe; age gate for date of birth", ["legal_a11y", "db_schema"], ["data_deletion_process"], "static+manual"),
    ("Legal", "Personal data minimised and encrypted (card, ID, health)", ["db_schema"], [], "static"),
    ("Legal", "Dark patterns, unsupported claims, fake reviews", ["legal_a11y"], [], "static (prompts)"),
    ("Accessibility", "Alt text, keyboard access, focus outlines", ["legal_a11y"], [], "static"),
    # ---- reliability and process
    ("Reliability", "Tests exist and CI runs them; integration tests", ["repo_hygiene"], [], "static"),
    ("Reliability", "Error monitoring, tracing, structured logs, backups", ["repo_hygiene"], ["error_alerts", "backups_restore"], "static+manual"),
    ("Process", "Independent review or pen test before launch", [], ["independent_review"], "manual"),
    ("Process", "Report before fixing; never apply migrations or push during a scan", [], [], "built into the /guard command"),
]
