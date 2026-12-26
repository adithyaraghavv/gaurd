from . import (access, ai, api_routes, bundle_secrets, code_injection, cookies, cors, crypto_hygiene, db_access, db_rules,
               db_schema, duplicate_submit, exposed, headers, import_rules, injection, jwt, legal_a11y, live_hardening,
               mass_assignment, money, performance, prod_config, ratelimit, repo_hygiene, route_sweep, supabase_audit,
               tenant, tenant_routes, upload, web_safety)

ALL_CHECKS = {
    "headers": headers.run,
    "cors": cors.run,
    "cookies": cookies.run,
    "exposed": exposed.run,
    "tenant": tenant.run,
    "tenant_routes": tenant_routes.run,
    "access": access.run,
    "jwt": jwt.run,
    "injection": injection.run,
    "mass_assignment": mass_assignment.run,
    "upload": upload.run,
    "ratelimit": ratelimit.run,
    "db_rules": db_rules.run,
    "db_access": db_access.run,
    "supabase_audit": supabase_audit.run,
    "prod_config": prod_config.run,
    "ai": ai.run,
    # round 3: static (read your files)
    "db_schema": db_schema.run,
    "money": money.run,
    "api_routes": api_routes.run,
    "code_injection": code_injection.run,
    "crypto_hygiene": crypto_hygiene.run,
    "web_safety": web_safety.run,
    "legal_a11y": legal_a11y.run,
    "repo_hygiene": repo_hygiene.run,
    "import_rules": import_rules.run,
    # round 3: live (call your staging site)
    "duplicate_submit": duplicate_submit.run,
    "route_sweep": route_sweep.run,
    "performance": performance.run,
    "bundle_secrets": bundle_secrets.run,
    "host_headers": live_hardening.run_host_headers,
    "https_redirect": live_hardening.run_https_redirect,
    "response_leaks": live_hardening.run_response_leaks,
    "webhooks": live_hardening.run_webhooks,
}

# These run without network (http=None); their live parts are skipped then.
OFFLINE_OK = {"db_rules", "db_access", "supabase_audit", "prod_config", "ai", "jwt", "db_schema", "money", "api_routes", "code_injection",
              "crypto_hygiene", "web_safety", "legal_a11y", "repo_hygiene", "import_rules"}

# Checks that look at cfg.probe_paths (only the first cfg.max_probe_paths are used).
PROBE_PATH_CHECKS = {"headers", "cors", "cookies", "injection"}
