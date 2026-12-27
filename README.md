# guard

**A self-owned security and launch-readiness testing kit for the apps you build, with an auto-fix loop for Claude Code.**

guard reads your code and probes your *staging* app for the mistakes that hurt small products most: one customer seeing another customer's data, a payment charged twice, a key shipped in JavaScript, a list that silently stops at 100 rows. When it finds something serious it hands the problem to your coding agent, waits for the fix, tests again, and repeats until clean. Then it tells you, in plain English, what was found, what changed and what it could **not** verify.

- **One command:** `/guard` in Claude Code, or `guard scan` in a terminal.
- **Zero third-party Python dependencies.** The standard library only, so there is no package here that can be poisoned, and the whole kit is readable in an afternoon.
- **Safe by default.** Live checks refuse any host you did not list and anything that looks like production.
- **Honest by design.** A scan that skipped work says `PARTIAL`, never "clean". Manual items it cannot judge stay open until *you* sign them off.
- **Any stack.** Python/FastAPI, Node/Express, React, Supabase/Postgres, plain SQL. Nothing is tied to one product.

---

## Contents

1. [What guard is (and is not)](#what-guard-is-and-is-not)
2. [Quick start](#quick-start)
3. [How it works](#how-it-works)
4. [Using guard with Claude Code](#using-guard-with-claude-code)
5. [The checks](#the-checks)
6. [Launch checklist coverage](#launch-checklist-coverage)
7. [Live testing against staging](#live-testing-against-staging)
8. [Reading a report honestly](#reading-a-report-honestly)
9. [Configuration reference](#configuration-reference)
10. [CLI reference](#cli-reference)
11. [Output files and exit codes](#output-files-and-exit-codes)
12. [Launch readiness (the manual items)](#launch-readiness-the-manual-items)
13. [Scanners and pinned installs](#scanners-and-pinned-installs)
14. [CI/CD and scheduled scans](#cicd-and-scheduled-scans)
15. [Safety model](#safety-model)
16. [Project structure](#project-structure)
17. [Adding your own check](#adding-your-own-check)
18. [Development and testing](#development-and-testing)
19. [Limitations and status](#limitations-and-status)
20. [Troubleshooting](#troubleshooting)
21. [FAQ](#faq)

---

## What guard is (and is not)

guard is a **repeatable safety net**, not a pentest. It has four kinds of coverage, and every report says which kind each result came from:

| Kind | What it means | Setup |
|---|---|---|
| **static** | guard reads your files: Python, JavaScript/TypeScript, SQL migrations, config. Nothing is sent anywhere | none |
| **live** | guard calls your **staging** site with test tokens | staging URL, two test tenants, tokens |
| **tool** | an outside scanner or the platform's read-only API: semgrep, gitleaks, trivy, pip-audit, npm audit, the `gh` CLI | install the tool |
| **manual** | things no scanner can decide (is the privacy policy accurate? was a backup restore tested?) | you sign them off |

What it is **not**: a substitute for code review, a penetration test of business logic, or proof that an app is secure. A clean report means "the common, high-value mistakes guard knows about were not found", nothing more. See [Limitations](#limitations-and-status) and [TRUST.md](TRUST.md).

---

## Quick start

Install once, then use `/guard` in any project.

```bash
# 1. Install guard (the repository is spelled "gaurd")
git clone https://github.com/adithyaraghavv/gaurd.git
pip install ./gaurd

# 2. One-time Claude Code setup: installs the /guard command for every project
guard setup
```

From now on, in any project: open Claude Code in the project folder and type `/guard`. The first time, it sets itself up (`guard init`, adds guard's files to `.gitignore`) and runs the full loop.

**Requirements:** Python 3.10+. semgrep, gitleaks, trivy, pip-audit, npm and gh are optional; every other check works without them.

**Without Claude Code** (plain command line):

```bash
cd your-app
guard init --base-url https://staging.yourapp.example   # writes guard.config.json and GUARD_SETUP.md
guard doctor                  # what is installed, configured and missing
guard scan --no-live          # code only: safe to run anywhere, sends nothing
guard scan --dry-run          # lists every request a live scan WOULD send; sends none
guard scan                    # code + live checks against staging (after you set "setup_complete": true)
```

Useful first commands:

```bash
guard doctor --catalog        # every launch-checklist item and how guard covers it
guard doctor --explain money  # what one check does, what it needs, whether it writes data
```

---

## How it works

guard has four moving parts: **checks** that find problems, a **scope guard** that keeps network traffic on systems you own, a **coverage ledger** that records what actually ran, and a **fix loop** that turns findings into fixes and re-tests them.

### The fix loop

This is what happens in Claude Code each time Claude finishes a task:

```mermaid
flowchart TD
    A([You build a feature in Claude Code]) --> B[Claude finishes and tries to stop]
    B --> C{{Stop hook runs: guard gate}}
    C -->|nothing changed in the repo| Z([Claude is allowed to stop])
    C --> D[Run the offline checks: static scanners and code checks]
    D --> E{Serious issues found?}
    E -->|yes, still within max rounds| F[Claude is sent back with guard_out/fix_tasks.md]
    F --> G[Claude fixes the root causes]
    G --> B
    E -->|yes, max rounds reached| H[Claude explains what is left and why]
    H --> Z
    E -->|no, but fixes were made| I[Claude gives you the plain-English summary]
    I --> Z
    E -->|no, nothing was ever found| Z
```

1. When Claude tries to finish, the **Stop hook** runs `guard gate`.
2. The gate runs every check that needs no network (the "offline" set, below).
3. If anything at or above `fail_on` (default `high`) is found, the stop is blocked and Claude gets `fix_tasks.md`: a prioritised list with the file, the problem and a suggested fix.
4. Claude fixes the issues and the hook runs again, for up to `max_fix_rounds` (default 5).
5. When the scan is clean after fixes, Claude must present a plain-English summary before it can stop.
6. If the issues cannot be fixed in time, Claude stops and explains what remains.

The gate **never** runs live checks on its own. Those run only when you ask (`/guard` or `guard scan`).

Rules the agent follows in every round (installed in the `/guard` command and your `CLAUDE.md`):

- **Report first, then fix.** On round one it tells you what the scan found before changing anything.
- **Never apply a database migration.** It writes the migration *file* and shows it to you.
- **Never commit, push, merge or open a pull request** as part of a scan unless you ask.
- **Never ask for or print a secret.** Reports show only the first characters of a key.
- **Never edit guard, its config or its scope**, never add ignore comments to hide a finding, and never add `--allow-partial`, `accepted_risks` or `launch_signoffs` itself.

### Architecture

```mermaid
flowchart LR
    CFG[guard.config.json] --> CLI[guard CLI]
    CLI --> TOOLS[Tool stage: semgrep, gitleaks, trivy, pip-audit, npm audit]
    CLI --> STATIC[Static checks: read files only]
    CLI --> SG{Scope guard}
    SG -->|only allow-listed staging hosts| LIVE[Live checks: call staging]
    TOOLS --> COV[Coverage ledger: ran / skipped / off / not applicable]
    STATIC --> COV
    LIVE --> COV
    COV --> R[Findings]
    R --> ACC[accepted_risks filter]
    ACC --> REP[report.md / report.json / report.sarif]
    ACC --> FIX[fix_tasks.md]
    ACC --> SUM[summary.md + launch readiness]
    ACC --> HIST[history.json: fixed vs open across rounds]
```

Every network request goes through **one** gate, the scope guard. A host that is not in `allowed_hosts`, or that looks like production, is refused and the scan aborts with exit code 3 before anything is sent.

### What a check is

A check is one file in `guard/checks/` exposing `run(cfg, http) -> list[Finding]`. `http` is `None` offline, so network checks are skipped automatically. A check can raise `Skipped(reason, applicable=...)`:

| Status in the report | Meaning |
|---|---|
| `ran` | executed and reported (possibly zero findings) |
| `SKIPPED` | it should have run but could not (missing token, unreadable schema). Counts against coverage |
| `off (by choice)` | you switched it off (`--no-live`, `--only`) |
| `not applicable` | nothing to check (no GraphQL, no SQL files, no routes). Not a gap |

A check that crashes is reported as `SKIPPED`, never as clean, and never stops the rest of the scan.

### Offline vs live

Offline checks (`OFFLINE_OK`) run in the Stop hook and in `guard scan --no-live`: `db_rules`, `db_access`, `db_schema`, `supabase_audit` (file parts), `prod_config`, `ai`, `jwt` (decode only), `money`, `api_routes`, `code_injection`, `crypto_hygiene`, `web_safety`, `legal_a11y`, `repo_hygiene` (git history; the GitHub-settings part is live only), `import_rules`. Everything else needs a staging URL.

### Findings and severities

Every finding has a check, a severity, a title, a detail, a target (file:line or URL), optional evidence (never a full secret) and a fix. Severities: `info`, `low`, `medium`, `high`, `critical`. Only findings at or above `fail_on` block the loop.

---

## Using guard with Claude Code

`guard setup` installs these into your user-level Claude Code folder (`~/.claude/`), so they apply to every project:

| What | Where | What it does |
|---|---|---|
| `/guard` command | `~/.claude/commands/guard.md` | Sets guard up in the project if needed, runs the full fix loop, ends with the summary |
| Rules | a marked block in `~/.claude/CLAUDE.md` | Standing quality and security rules, including "do not weaken guard to hide a finding" (skip with `--no-rules`) |
| **Stop hook** (optional) | `~/.claude/settings.json` | Added with `guard setup --hook`. Runs `guard gate` when Claude finishes, in projects that have a `guard.config.json` |

`guard setup --project` installs the same into the current project (`./.claude`), so teammates who clone the repo get it. Setup is idempotent: it never overwrites your other settings and never adds anything twice. Set `GUARD_GATE=off` to switch the hook off for a session. The hook does nothing without a `guard.config.json` and nothing when the repo has no changes.

### Claude Code in the browser (cloud sessions)

A cloud session cannot see `~/.claude` on your computer, so install guard into the project and let the command bootstrap guard itself:

```bash
cd your-app
git checkout -b guard-test
guard setup --project --repo adithyaraghavv/gaurd
git add .claude CLAUDE.md .gitignore
git commit -m "Add guard"
git push -u origin guard-test
```

Start a **new** browser session on that repo and branch and type `/guard`. Because of `--repo`, the command adds your guard repo to the session (read access), clones it and runs `pip install`.

To pin the version cloud sessions use, install from a commit in the environment's setup script:

```bash
pip install --force-reinstall git+https://github.com/adithyaraghavv/gaurd.git@<commit-sha>
```

### What a session looks like

```
You:     Add a notes feature with a database table.
Claude:  (builds it, tries to finish)
Hook:    2 blocking issues: table 'notes' has no row-level security;
         secret key exposed to the browser (app.js:1). Fix round 1 of 5.
Claude:  (enables RLS with an owner policy, moves the key to a server-only variable)
Hook:    All blocking issues fixed after 2 rounds. Present the summary.
Claude:  Found 2 high-severity issues, fixed both, 2 rounds, nothing left open,
         and here is what guard could not verify: ...
```

---

## The checks

34 checks plus the tool stage. `guard doctor --explain <check>` prints what any of them does, what it needs, and whether it writes data.

### Access and data separation

| Check | Kind | What it finds |
|---|---|---|
| `tenant` | live | User B reading user A's data, and routes that work with no login (IDOR / broken access control). A `200` with an empty body is correct row-level-security behaviour, not a leak |
| `tenant_routes` | live | Reads your OpenAPI schema and tries **every** id-bearing route as tenant B against tenant A's ids, including file and signed-link routes. Writes only when you turn them on |
| `route_sweep` | live | Every route as anonymous and as every role in `tokens`: routes anyone can call, and roles that get in where they should not |
| `access` | live | Role rules you write (caller, path, expected `denied` / `empty` / `allowed`) |
| `db_rules` | static | SQL tables without row-level security; policies that match every row, judged by command and role |
| `db_access` | static | `SECURITY DEFINER` without a fixed `search_path`; functions anyone can run; views without `security_invoker`; grants wider than policies; public storage buckets, unscoped storage policies, buckets that accept any file type; service-role keys in front-end files |
| `db_schema` | static | Foreign keys with no index (slow joins and deletes); every table has RLS, a policy and no anonymous privilege; case-sensitive unique emails; personal data stored in clear (card, ID, health, date of birth) |
| `api_routes` | static | `coach_id` / `tenant_id` / `role` accepted from the client; lists with no paging or capped with no way past the cap; webhooks with no signature check; uploads with no size or type limit; local-disk writes and in-process state; raw JSON bodies; missing response models; N+1 queries |
| `mass_assignment` | live, writes | A client being able to set `role`, `is_admin`, `tenant_id`, `owner_id` |
| `import_rules` | static | "This folder must never import that module" (for example AI code must not import the messaging module) |

### Injection and input

| Check | Kind | What it finds |
|---|---|---|
| `code_injection` | static | SQL built by string formatting (variables traced back to where they come from; psycopg composition and fixed lists are recognised); command, `eval` and template injection; unsafe deserialisation (pickle, `yaml.load`); XXE; ReDoS patterns; prototype pollution and old lodash |
| `injection` | live | SQL injection signs: database errors after a single quote, true/false response differences. Never destructive |
| `web_safety` | static | XSS sinks (`innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `\|safe`); CSV exports that do not neutralise `=+-@` formulas; WebSocket servers with no Origin check; GraphQL with no depth/alias limit; outbound calls with no timeout |
| `upload` | live, writes | Dangerous file types accepted (`.php`, `.html`, `.svg` with script, `.exe`) |
| `webhooks` | live | An unsigned, empty event is POSTed to each path in `webhook_paths`; any 2xx means anyone can fake events |

### Sign-in and cryptography

| Check | Kind | What it finds |
|---|---|---|
| `crypto_hygiene` | static | md5/sha on passwords; `random` / `Math.random` for tokens; `==` on secrets (timing attack); JWT verification off, no algorithm pinned, HS/RS confusion, `none`; AES-ECB and unauthenticated CBC; OAuth login trusting an unverified email (nOAuth); SAML signature flags off; replayable 2FA codes; TLS verification disabled |
| `jwt` | static + live | Tokens that never expire or use `alg=none`; the server accepting forged copies of your own test token |
| `ratelimit` | live, writes | No throttling on your login route |
| `cookies` | live | Session cookies missing `HttpOnly`, `Secure` or `SameSite` |
| `web_safety` | static | Tokens in `localStorage`; cookies set without flags; client IP read from `X-Forwarded-For`; no captcha on login/sign-up |

### Money

| Check | Kind | What it finds |
|---|---|---|
| `money` | static | Routes that write money with no duplicate-submit protection; `lpad` receipt/invoice numbers that **truncate** past their width (10,000 becomes 0000); float money columns and `*_paise` columns that are not integers; payment rows deleted or edited in place instead of reversed |
| `duplicate_submit` | live, **writes** | Fires the same request N times at the same instant and reports two or more successes with different ids (a double tap or retry that would charge twice) |

### Speed and scale

| Check | Kind | What it finds |
|---|---|---|
| `performance` | live | p95 latency of probe paths and `list_routes`; lists that look **capped** (exactly 50/100/500/1000 rows); slow lists; big uncompressed responses |
| `api_routes` | static | unpaged lists, search that runs after the row cap, N+1 queries, local-disk state |
| `db_schema` | static | missing foreign-key indexes |

### Hardening, secrets and supply chain

| Check | Kind | What it finds |
|---|---|---|
| `headers` | live | Missing security headers (HSTS, CSP, nosniff, referrer policy, framing), server version leaks |
| `cors` | live | A site you do not own being allowed to read responses, especially with credentials |
| `exposed` | live | Public `.env`, `.git`, database dumps, debug pages. Verified by content, so single-page apps do not cause false alarms |
| `host_headers` | live | A forged `Host` / `X-Forwarded-Host` reflected in responses (reset-link and cache poisoning) |
| `https_redirect` | live | Plain `http://` not redirecting to `https://` |
| `response_leaks` | live | Fields such as `password_hash`, `secret`, `api_key`, `otp` in JSON answers, and stack traces. Reports key names, never values |
| `bundle_secrets` | live | Keys inside the JavaScript your site ships, including a decoded Supabase `service_role` token |
| `prod_config` | static | Debug mode, demo/auth-bypass switches, wildcard CORS, default or short secrets, plain-http or localhost URLs, missing security headers or rate limiting. Never prints a secret |
| `repo_hygiene` | static + `gh` | Secrets in git history (masked, size-capped, non-UTF-8 safe); key inventory vs `.env.example`; Dependabot/Renovate; tests and CI; error monitoring and logging; and, when live and `gh` is logged in, GitHub branch protection, secret scanning, push protection and alerts (read-only) |
| `supabase_audit` | static + live | Read-only audit: weak auth settings in `supabase/config.toml` (password length, captcha, session limits, anonymous sign-ins, redirects); import of Supabase's advisors export; optional live catalog look (RLS, policies, grants incl. anonymous TRUNCATE, functions, views, buckets) with SELECTs only |
| `ai` | static + live | Model keys in the browser; model output reaching `eval` or raw HTML; prompt-injection leaks via canary strings |

### Legal, privacy and accessibility (prompts for a human)

| Check | Kind | What it finds |
|---|---|---|
| `legal_a11y` | static | Missing privacy, terms, refund and cookie pages; trackers loaded with no consent mechanism; inventory of third-party SDKs; no data-deletion path; messages with no unsubscribe; images without `alt`; clickable `div`s a keyboard cannot reach; removed focus outlines; pre-ticked consent boxes; urgency messages and claims that need evidence; hard-coded reviews; large images and missing lazy-loading |

These are **prompts**, never rulings: guard cannot tell whether a policy is accurate or a claim is true.

### Tool stage

| Tool | Role |
|---|---|
| semgrep | code patterns (OWASP top ten ruleset) |
| gitleaks | secrets in the working tree and history |
| trivy | dependency vulnerabilities (any language) |
| pip-audit | Python dependency vulnerabilities from `requirements.txt` |
| npm audit | JavaScript dependency vulnerabilities from `package-lock.json` |

Any one of trivy, pip-audit or npm audit satisfies the dependency-scan requirement; gitleaks and semgrep are separate requirements. A missing required tool makes the result `PARTIAL`.

### The most valuable live check: tenant isolation

For any app where users own data (studios, shops, teams, accounts), create two test accounts that must never see each other's data. Put account A's resource URLs in `tenant_a_resources` and both tokens in the config. guard requests each resource as the owner (must work), with no login (must fail) and as the other user (must fail). Any other result is `critical`.

---

## Launch checklist coverage

`guard doctor --catalog` prints the master list: every item from the launch checklists (data separation, injection, sign-in, money, speed, secrets, supply chain, hardening, AI, legal, accessibility, reliability, process), the checks that cover it, and the manual readiness items attached to it. **Nothing is silently dropped**: if guard cannot test an item, the catalog says it is manual.

```
Money
  - Double-tap / double-submit on payment routes
      how: static+live; checks: money, duplicate_submit
  - Receipt/invoice counters that truncate (lpad at 10,000)
      how: static; checks: money
```

A test keeps the catalog honest: every check it names must exist, and every manual id must be a real readiness item.

---

## Live testing against staging

Live checks need a running **staging** copy of your app with **dummy data**. They are refused until you complete setup.

1. `guard init --base-url https://staging.yourapp.example` writes `guard.config.json` and `GUARD_SETUP.md` (a step-by-step guide to creating two test tenants and their tokens). guard refuses production-looking hosts here.
2. Create two test tenants, each with a user. Export tokens as environment variables and reference them as `"ENV:NAME"`. Tokens are never written into the file.
3. Fill in the routes that matter (`tenant_a_resources`, `probe_paths`, `list_routes`, and so on).
4. Set `"setup_complete": true`. Until you do, live scans exit 3 and send nothing. They are also refused while `base_url` is a placeholder (`.example`, `.invalid`, `.test`).
5. Run `guard scan --dry-run` to see every request a live scan would make.

### Which live checks write data

| Check | What it writes | Control |
|---|---|---|
| `mass_assignment` | PATCH/POST to the routes you list | `mass_assignment_targets` |
| `upload` | harmless test files | `upload_path` |
| `ratelimit` | up to 100 failed logins | `rate_limit_attempts` |
| `duplicate_submit` | N identical money/create requests | `duplicate_submit_targets`, `duplicate_submit_count` (2–20) |
| `route_sweep` | empty-body writes on every route | off unless `route_sweep_writes` is true |
| `tenant_routes` | tries writes as tenant B | off unless `tenant_write_checks` is true. **If isolation is broken, a write can change or delete tenant A's data** |
| `webhooks` | one unsigned event per path | `webhook_paths` |

Everything else (headers, CORS, cookies, exposed, host headers, https redirect, response leaks, bundle secrets, performance) only reads.

### Seeding data for the speed test

`performance` cannot create 5,000 rows for you. To test whether a list still answers in `list_slow_ms` at scale and is not secretly capped, seed staging with 5,000+ rows first, then run it. A list that returns exactly 50, 100, 500 or 1,000 items is flagged as probably capped.

---

## Reading a report honestly

`guard scan` prints one line first, and it never reads like a pass when most of the work did not run:

```
PARTIAL: 3 of 8 scanner checks did not run (semgrep, gitleaks, trivy); 11 live checks off; coverage 21%. 0 finding(s) in the checks that ran. This is NOT a pass.
```

- `FAIL:` leads when something blocks.
- `COMPLETE:` appears only when every applicable check ran.
- **Exit code 4** means a required scanner did not run. `--allow-partial` accepts that on purpose; the report still says PARTIAL. Switching checks off yourself (`--no-live`, `--only`) shows in the table but does not cause exit 4.
- Checks skipped on the previous scan are listed first in the next report, with what happened to them.

Every report and summary opens with a **What ran** table. The summary says **CLEAN** only when no blocking issue remains *and* nothing was skipped. Otherwise it says "no blocking issues found, but this is not a full clean" and names what did not run.

`guard doctor` lists which scanners are installed, whether live scans are allowed, which tokens are set and which checks your config enables. It changes nothing and sends nothing.

### Accepting a known false alarm

Static checks are heuristics; an unrecognised mitigation is a false positive. The coding agent must not hide it, and the scan must not stay red forever. **You** add it to `accepted_risks`:

```json
"accepted_risks": [
  {"check": "db_rules", "title": "Public read policy * on 'plans' *",
   "reason": "Pricing plans are shown on the public website", "owner": "adi", "expires": "2027-06-30"}
]
```

It stops blocking but is always listed under **Accepted risks** in `report.md`, `summary.md` and `fix_tasks.md` with its reason and owner. After the expiry date it blocks again. An entry that matches nothing is reported as stale. If a check is wrong in general, fix the check in this repo so every app benefits.

---

## Configuration reference

`guard init` writes a starter file. Every key is optional except where a check needs it. Secrets use `"ENV:VAR_NAME"` and are read from the environment.

### Core

| Key | Default | Meaning |
|---|---|---|
| `setup_complete` | `false` in a fresh file | **Live scans are refused until you review the file and set this to `true`** |
| `base_url` | `""` | Staging URL for live checks |
| `allowed_hosts` | `[]` | **Required for live checks.** Only these hosts may be contacted |
| `allow_production` | `false` | Allow hosts that look like production. Leave off |
| `source_dir` | `"."` | Folder scanned by the code checks |
| `fail_on` | `"high"` | Lowest severity that blocks |
| `max_fix_rounds` | `5` | Fix rounds before the loop stops and reports |
| `accepted_risks` | `[]` | Reviewed, accepted findings: `check`, `title` and/or `target` (`*` allowed), `reason`, `owner`, optional `expires` (YYYY-MM-DD). Only the project owner adds these |
| `launch_signoffs` | `{}` | Manual items **you** verified: `{"backups_restore": {"by", "date", "note", "expires"}}`. guard never fills this in |

### Tokens and tenants

| Key | Default | Meaning |
|---|---|---|
| `tenant_a_token`, `tenant_b_token` | `""` | Test-user tokens from two different tenants |
| `tenant_a_resources` | `[]` | Paths owned by tenant A, such as `/api/items/123` |
| `tenant_a_ids` | `{}` | Tenant A's ids by parameter name: `{"client_id": "abc"}` |
| `tokens` | `{}` | Named tokens for roles: `{"staff": "ENV:STAFF_TOKEN", "client": "ENV:CLIENT_TOKEN"}` |
| `check_tokens` | `{}` | Which token each check uses: `{"injection": "anonymous", "upload": "staff"}`. Default is tenant A |
| `access_checks` | `[]` | Role rules for the `access` check |
| `openapi_path`, `openapi_file` | `"/openapi.json"`, `""` | Where `tenant_routes` and `route_sweep` read the schema |
| `tenant_write_checks`, `tenant_write_bodies` | `false`, `{}` | Let `tenant_routes` try writes; valid bodies by `"METHOD /path/{param}"` |

### Round 3 checks

| Key | Default | Used by | Meaning |
|---|---|---|---|
| `forbidden_client_fields` | built-in list | `api_routes` | Fields a client must never choose (default: `coach_id`, `tenant_id`, `org_id`, `role`, `is_admin`, `permissions`, ...) |
| `route_roles` | `{}` | `route_sweep` | Roles allowed per route: `{"GET /clients": ["owner", "staff"]}` |
| `route_default_roles` | `["owner"]` | `route_sweep` | Roles allowed on a route not listed above |
| `public_routes` | `[]` | `route_sweep` | Routes open to everyone: `["GET /health"]` |
| `route_sweep_writes`, `route_sweep_max` | `false`, `200` | `route_sweep` | Also try write methods (empty body); route cap |
| `duplicate_submit_targets` | `[]` | `duplicate_submit` | `{"path", "method", "body", "token", "id_field"}` per route |
| `duplicate_submit_count` | `5` | `duplicate_submit` | Simultaneous identical requests (2–20) |
| `list_routes` | `[]` | `performance`, `response_leaks` | List routes to time: strings or `{"path", "token"}` |
| `list_slow_ms`, `p95_ms_limit`, `latency_samples` | `2000`, `1000`, `10` | `performance` | Slow-list limit, general p95 limit, requests per path |
| `webhook_paths` | `[]` | `webhooks` | Webhook routes that must refuse unsigned events |
| `bundle_scan_max` | `12` | `bundle_secrets` | JavaScript files fetched from the home page |
| `import_rules` | `[]` | `import_rules` | `{"path", "forbid": [...], "reason"}` |
| `min_password_length` | `8` | `supabase_audit` | Minimum accepted `minimum_password_length` |
| `github_repo`, `github_branch` | `""`, `""` | `repo_hygiene` | `owner/name` (default: from the git remote) and branch (default: the repo's default) |

### Older live checks

| Key | Default | Meaning |
|---|---|---|
| `probe_paths`, `max_probe_paths` | `["/"]`, `5` | Routes for the header, CORS, cookie, injection, performance and leak checks; paths beyond the cap are reported unchecked |
| `injection_params` | `[]` | Query parameters to test for SQL injection |
| `injection_targets` | `[]` | Inputs that are not query strings; `{payload}` marks the spot |
| `rate_limit_path`, `rate_limit_attempts` | `""`, `30` | Login route to throttle-test (max 100 requests) |
| `mass_assignment_targets` | `[]` | `{"path", "method", "body"}` endpoints |
| `upload_path`, `upload_field` | `""`, `"file"` | Upload endpoint and form field |
| `ai_endpoint`, `ai_canaries` | `{}`, `[]` | Chat endpoint and secret strings that must never be echoed |
| `supabase_advisors_file` | `""` | A JSON export of Supabase's advisors that you saved |
| `db_audit_url`, `db_audit_allowed_hosts` | `""`, `[]` | Read-only live catalog audit. Needs `psql`; only listed, non-production hosts; SELECTs inside a READ ONLY transaction. Use a read-only database role |

### Example

```json
{
  "setup_complete": true,
  "base_url": "https://staging.yourapp.example",
  "allowed_hosts": ["staging.yourapp.example"],
  "source_dir": ".",
  "tenant_a_token": "ENV:TENANT_A_TOKEN",
  "tenant_b_token": "ENV:TENANT_B_TOKEN",
  "tokens": {"owner": "ENV:OWNER_TOKEN", "staff": "ENV:STAFF_TOKEN"},
  "tenant_a_resources": ["/api/clients/123"],
  "tenant_a_ids": {"client_id": "123"},
  "probe_paths": ["/", "/api/health"],
  "list_routes": ["/api/clients", "/api/payments"],
  "route_roles": {"GET /clients": ["owner", "staff"]},
  "public_routes": ["GET /health"],
  "duplicate_submit_targets": [
    {"path": "/api/clients/123/payments", "body": {"amount_paise": 100}, "token": "owner"}
  ],
  "webhook_paths": ["/webhooks/razorpay"],
  "import_rules": [
    {"path": "apps/api/app/ai", "forbid": ["app.whatsapp"], "reason": "AI only drafts; a person sends"}
  ],
  "rate_limit_path": "/api/auth/login",
  "fail_on": "high"
}
```

---

## CLI reference

| Command | Purpose |
|---|---|
| `guard init [--base-url URL]` | Write `guard.config.json` and `GUARD_SETUP.md`. Refuses production-looking hosts |
| `guard scan` | Run the checks (see flags below) |
| `guard gate` | The Stop-hook entry point: offline checks, then allow or block the stop |
| `guard doctor` | What is installed, configured and missing |
| `guard doctor --explain <check>` | What a check does, needs, and whether it writes data |
| `guard doctor --catalog` | Every launch-checklist item and how guard covers it |
| `guard doctor --install [tool ...]` | Install gitleaks/trivy from versions **you** pinned in `scanners.lock` |
| `guard diff-base` | Print the commit to diff against, even when the repo has no `main` |
| `guard setup [--hook] [--project] [--repo OWNER/NAME] [--no-rules]` | Install `/guard`, rules and the optional Stop hook |

`guard scan` flags:

| Flag | Meaning |
|---|---|
| `-c, --config FILE` | Config path (default `guard.config.json`) |
| `-o, --out DIR` | Output folder (default `guard_out`) |
| `--no-live` | Skip every network check |
| `--only NAME ...` | Run only these checks (or `static`) |
| `--dry-run` | List every request a live scan would send; send none |
| `--diff-since COMMIT` / `auto` | Only report on files changed since a commit |
| `--allow-partial` | Exit 0 even when a required scanner did not run. A human decision, never the agent's |

### Scanning only what changed

```bash
guard scan --diff-since auto
```

SQL and config checks still read the whole project for context (a table can be protected by a file you did not touch) and report only changed files. gitleaks and trivy cannot be limited to changed files and say so.

---

## Output files and exit codes

Everything is written to `guard_out/` (git-ignored):

| File | Purpose |
|---|---|
| `report.md` | Human-readable findings, sorted by severity, with the What-ran table |
| `report.json` | The same for scripts and dashboards |
| `report.sarif` | For GitHub code scanning |
| `fix_tasks.md` | Instructions and the issue list for the coding agent |
| `summary.md` | Plain-English summary: fixed, open, left for you, launch readiness |
| `history.json` | Memory across rounds, used to tell fixed from still open |

| Command | Exit | Meaning |
|---|---|---|
| `guard scan` | `0` | No blocking findings |
| | `1` | Blocking findings exist |
| | `2` | Config error |
| | `3` | **Scope blocked** (host not allowed) or **live scan refused** (setup not complete, placeholder host). Nothing was sent |
| | `4` | **Partial:** no blocking findings, but a required scanner did not run |
| `guard gate` | `0` | Claude may stop |
| | `2` | Claude is sent back to fix issues, or to present the summary |

---

## Launch readiness (the manual items)

Every report ends with the items no scanner can check. There are 37 in four groups; **14 are required** and hold the status at **NOT READY TO LAUNCH** until you sign each one off. The rest are advisory: shown, but they do not hold the status.

| Group | Required items | Advisory examples |
|---|---|---|
| `launch` | independent review or pen test; error alerts reach a person; backups on and a restore tested; written incident plan; who to notify if data leaks | |
| `settings` | hosted sign-in settings checked; every service account is yours with 2FA; registrar lock; access removed for leavers; API keys limited; every key listed and exposed ones rotated | fraud checks; sign-up and traffic alerts |
| `legal` | privacy policy; terms of service; a person can ask for data deletion | refund policy; cookie consent; form consents; data minimisation; third-party SDK audit; dark patterns and hidden fees; fake reviews and claims; accessibility review; business details; children's data; licences; unsubscribe |
| `architecture` | | caching plan; horizontal scaling; job queue; load balancing; circuit breakers; auto-rollback; p95 monitoring; patching; debounced search |

Sign off in `guard.config.json`, with who and when:

```json
"launch_signoffs": {
  "backups_restore": {"by": "adi", "date": "2026-11-12", "note": "Restored last night's backup to a scratch DB", "expires": "2027-05-01"}
}
```

A sign-off is **your statement**, shown as "not verified by guard". The coding agent is told never to add one.

---

## Scanners and pinned installs

guard never chooses a scanner version, download address or checksum. You write `scanners.lock` once, after checking each release yourself (start from `scanners.lock.example`):

```bash
guard doctor --install        # gitleaks and trivy, only what the lock file says
```

Every download must be https, must match its SHA-256 in the lock file, and is deleted and refused on any mismatch, placeholder, missing platform or unlisted tool. Only the one named binary is taken from an archive. Tools go in `~/.guard/bin` (or `GUARD_TOOLS_DIR`) and are found automatically. semgrep, pip-audit and npm are installed the usual way (pin the versions and verify them yourself).

---

## CI/CD and scheduled scans

`.github/workflows/guard.yml` (copy it into your app) provides:

- **On every pull request:** the static scan, with results uploaded to GitHub code scanning.
- **Every Monday (and on demand):** a live scan of staging. On problems it opens a GitHub issue with the summary and keeps the full report as an artifact.

Set these repository secrets for the live job: `GUARD_CONFIG_JSON` (your config), `TENANT_A_TOKEN`, `TENANT_B_TOKEN`. If the guard repo is private, store a read-only token as a secret and use it in the install URL. A `Dockerfile` is included for running guard in a container.

---

## Safety model

- **Scope guard.** Live checks refuse any host not in `allowed_hosts`, and refuse production-looking hosts (`prod`, `production`, `www.`, `app.`) unless `allow_production` is set. One gate covers every request.
- **Staging only, dummy data only.** See [which live checks write data](#which-live-checks-write-data).
- **No exploitation.** Probes send a quote character, forged copies of *your own* test token, unsigned empty events and harmless test files. They check responses; they do not extract data.
- **Read-only database and GitHub access.** `supabase_audit` sends only `SELECT` inside a `READ ONLY` transaction and refuses anything else. The GitHub-settings part of `repo_hygiene` uses `gh api -X GET` only.
- **Secrets are masked.** Evidence shows the first few characters of a key and its length, never the value. Tokens come from environment variables; the config and output folder are git-ignored.
- **No network at import time, no telemetry.** guard sends nothing anywhere except to hosts you list.
- **Honest agent rules.** `fix_tasks.md`, the `/guard` command and `CLAUDE.md` tell the agent to report first, fix root causes, never apply migrations, never commit or push during a scan, and never weaken guard. A determined agent could still try, so review diffs, especially anything under `.claude/` or the guard config.

Only test systems you own or have written permission to test.

---

## Project structure

```
guard/
├── guard/
│   ├── cli.py            # commands: init, scan, gate, setup, doctor, diff-base
│   ├── config.py         # settings, validation, the starter config
│   ├── scope.py          # scope guard and the one HTTP client
│   ├── coverage.py       # ran / skipped / off / not applicable; the PARTIAL line
│   ├── findings.py       # the Finding record
│   ├── loop.py           # fix-loop memory, fix_tasks, summary, stop decisions
│   ├── report.py         # markdown, JSON, SARIF
│   ├── accept.py         # accepted_risks
│   ├── readiness.py      # the 37 manual launch items and the status line
│   ├── catalog.py        # master list: checklist item -> checks / manual items
│   ├── explain.py        # guard doctor --explain
│   ├── runners.py        # semgrep / gitleaks / trivy / pip-audit / npm audit wrappers
│   ├── scanners.py       # pinned scanner installer (scanners.lock)
│   ├── dryrun.py         # guard scan --dry-run
│   ├── gitdiff.py        # diff-base, --diff-since, bounded git reads
│   ├── files.py          # source-file walker, changed-file filter
│   ├── sqlscan.py        # SQL statement splitter and CREATE TABLE parser
│   ├── pyscan.py         # Python/JS route and function reader shared by static checks
│   ├── checks_util.py    # test-path detection, the accepted_risks hint
│   ├── openapi.py        # OpenAPI route discovery
│   ├── bodies.py         # is a response body empty?
│   ├── claude_setup.py   # `guard setup`
│   ├── assets.py         # the /guard command and rules text that setup installs
│   └── checks/           # one file per check (see "The checks")
├── tests/                # 567 unit tests
├── .github/workflows/guard.yml
├── Dockerfile
├── TRUST.md              # what guard does and does not protect against
├── scanners.lock.example
└── guard.config.example.json
```

---

## Adding your own check

A check is one file with a `run` function returning findings. `http` is `None` offline.

```python
# guard/checks/robots.py
from ..coverage import Skipped
from ..findings import Finding

def run(cfg, http):
    if not cfg.base_url:
        raise Skipped("no base_url configured")
    status, _, body = http.request("GET", cfg.base_url.rstrip("/") + "/robots.txt")
    if status == 200 and "/admin" in body:
        return [Finding("robots", "low", "robots.txt reveals an admin path",
                        "Disallowed paths advertise sensitive routes.", cfg.base_url,
                        fix="Remove sensitive paths from robots.txt and protect them with auth.")]
    return []
```

Then:

1. Add it to `ALL_CHECKS` in `guard/checks/__init__.py` (and to `OFFLINE_OK` if it needs no network).
2. Add an entry to `DOCS` in `guard/explain.py`. A test fails if any check is undocumented.
3. Add it to `guard/catalog.py` under the checklist item it covers.
4. Add unit tests for its pure logic in `tests/`. Prefer a function that takes plain data (like `evaluate(...)`) so it is testable without a network.

Guidelines that keep checks trustworthy: raise `Skipped(applicable=False)` when the feature is absent (so it is not counted as a gap); never include a full secret in `evidence`; phrase heuristics as questions to confirm, with a severity that matches the evidence; and never put real provider-pattern keys in tests (GitHub push protection will reject the push).

---

## Development and testing

```bash
python3 -m unittest discover -s tests            # the whole suite (567 tests, 1 skipped)
python3 -m unittest tests.test_round3_money      # one module
python3 -W error -c "import guard.checks.legal_a11y"   # catches SyntaxWarnings
```

- The suite needs no network and no outside tools. One test needs a real Postgres and is skipped without it.
- Live checks are tested against fake HTTP; static checks against inline source strings and temporary directories.
- Before releasing, run guard on a real project and compare the findings with what is actually true. Tune a heuristic when it is noisy, and add a regression test for each false positive you fix.

---

## Limitations and status

**What guard is not**

- It is not a full penetration test. It catches common, high-value mistakes, not complex business-logic flaws.
- A clean report does not mean your app is secure. Code review, parameterised queries, row-level security and dependency updates still matter.
- It cannot tell whether your features work for real users.
- Static checks are heuristics. A mitigation guard cannot see (a proxy, a library default, a dashboard setting) produces a false positive; record it under `accepted_risks`. `db_rules` and `db_schema` read only `.sql` files, not policies created in a dashboard.
- The legal and accessibility findings are prompts. They do not decide compliance.

**Verification status**

- **Real and tested:** all checks are real code with unit tests (567 pass, 1 skipped for needing Postgres). Static checks were also run against a real FastAPI + Supabase project and tuned until each remaining finding was true.
- **Tested against fakes, not a running app:** the live checks (`duplicate_submit`, `route_sweep`, `performance`, `bundle_secrets`, `host_headers`, `https_redirect`, `response_leaks`, `webhooks`) were exercised with fake HTTP. Try them on staging before relying on them.
- **Not yet verified:** the Stop hook inside a live Claude Code session, the semgrep / gitleaks / trivy / pip-audit wrappers against every tool version (they are tested on sample output), and the `gh` settings read against every account type (admin-only settings are reported as "needs admin access").

See [TRUST.md](TRUST.md) for the full trust model.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `guard: command not found` | `pip install ./gaurd` did not put scripts on `PATH`; use `python3 -m guard.cli` or fix `PATH` |
| `--explain` or `--catalog` is unrecognised | An old guard is installed. Reinstall: `pip install --force-reinstall git+https://github.com/adithyaraghavv/gaurd.git@<commit>` |
| Exit 3, nothing sent | `setup_complete` is not `true`, `base_url` is a placeholder, or the host is not in `allowed_hosts` / looks like production. Run `guard scan --dry-run` to see why |
| Exit 4 / `PARTIAL` | A required scanner is missing. `guard doctor` shows which; install it, or pass `--allow-partial` yourself if you accept the gap |
| A live check says `SKIPPED` | The reason is in the What-ran table: usually a missing token, schema or config key |
| `route_sweep` skips many routes | Those routes need ids; add them to `tenant_a_ids` |
| `repo_hygiene` says GitHub settings skipped | `gh` is not installed or not logged in (`gh auth login`), or you lack admin rights to that setting |
| Git-history scan covers few commits | Shallow clone. The note in the report says how many commits were read; `git fetch --unshallow` to read more |
| A finding is wrong | Do not silence the check. Add an `accepted_risks` entry with a reason, or fix the heuristic and add a regression test |

---

## FAQ

**Why not just use an existing pentest tool?**
Existing tools are powerful but run code and models you did not write. guard is small enough to audit, and its job is different: a repeatable safety net wired into your coding agent, plus a launch checklist. It complements deeper tools.

**Does it call any AI model itself?**
No. guard finds and reports; your coding agent (Claude Code) does the fixing.

**Does it send my code anywhere?**
No. Static checks read local files. The only network traffic is to the staging hosts you list (and `gh`, if you run live checks with it logged in).

**Will the hook slow Claude down?**
It skips the scan when nothing in the repo changed. semgrep, if installed, is the slowest part.

**Can I run it without Claude Code?**
Yes. `guard scan` works anywhere and the CI workflow runs it on GitHub. Only the automatic fix loop needs Claude Code.

**Is it safe to run live checks on production?**
No, and guard refuses by default. Use staging with dummy data.

**What if a finding is a false positive?**
Tell your agent to say so in its summary with the reason, then add an `accepted_risks` entry yourself. If the check is wrong in general, fix the check here so every app benefits.
