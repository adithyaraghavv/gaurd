"""Repository and process hygiene. Mostly reads your files and git history; the GitHub-settings part makes read-only GET
requests through the `gh` CLI and runs only when live checks are on.

1. Secrets in git: sensitive files that are tracked now, sensitive file names that were committed in the past (still in history), and
   key-shaped strings in recently added lines. A secret ever committed must be rotated: deleting the file does not remove it.
2. Key inventory: every secret-like environment variable the code reads, and which of them `.env.example` does not document.
3. Dependency updates: is Dependabot or Renovate configured?
4. Reliability signals: tests exist and CI runs them; error monitoring, tracing and structured logging.
5. GitHub settings (read-only): default-branch protection, secret scanning, push protection, vulnerability alerts, collaborators.

Heuristics: guard is not a replacement for gitleaks; it catches the common cases without needing to install anything."""
from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from pathlib import Path

from .. import files as filesmod
from ..checks_util import ACCEPT, is_test
from ..coverage import Skipped
from ..findings import Finding
from ..gitdiff import GitError, _git, git_capped, in_repo
from ..pyscan import read_js, read_python

SENSITIVE_NAME = re.compile(r"(^|/)(\.env(\.[^/]*)?|[^/]*\.pem|id_rsa[^/]*|id_ed25519[^/]*|[^/]*\.p12|[^/]*\.pfx|[^/]*\.keystore|[^/]*\.jks|"
                            r"[^/]*service[-_]?account[^/]*\.json|credentials(\.json)?|\.pypirc|\.netrc|\.htpasswd|terraform\.tfstate)$", re.I)
SAFE_NAME = re.compile(r"\.(example|sample|template|dist|defaults?)$|\.env\.(example|sample|template|dist)$", re.I)
PLACEHOLDER = re.compile(r"example|changeme|change-me|xxxx|your[-_ ]|replace|dummy|fake|sample|placeholder|test|0000|1234", re.I)
SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")), ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")), ("Stripe live key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b")),
    ("Anthropic key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")), ("OpenAI key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b")),
    ("SendGrid key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b")), ("Twilio key", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("Hard-coded credential", re.compile(r"""(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b['"]?\s*[:=]\s*['"]([A-Za-z0-9/+_\-]{20,})['"]""")),
]
SECRETISH = re.compile(r"KEY|SECRET|TOKEN|PASSWORD|PASSWD|DSN|CREDENTIAL|PRIVATE|SIGNING|DATABASE_URL|WEBHOOK", re.I)
PUBLICISH = re.compile(r"PUBLIC|PUBLISHABLE|ANON|_ID$|(?<!DATABASE)(?<!DB)(?<!REDIS)(?<!MONGO)(?<!AMQP)(?<!BROKER)_URL$", re.I)  # a database URL embeds a password: not public
MAX_HISTORY_COMMITS, MAX_HISTORY_BYTES = 400, 15_000_000


def _f(sev, title, detail, where, fix, evidence="", tags=("secrets",)):
    return Finding("repo_hygiene", sev, title, detail, where, evidence=evidence, fix=fix + " " + ACCEPT, tags=list(tags))


def _mask(value: str) -> str:
    return value[:4] + "…" + f"({len(value)} chars)"


def git_secret_findings(root: str) -> tuple[list[Finding], str]:
    """(findings, note about how much history was read)."""
    if not in_repo(root):
        raise Skipped("not a git repository", applicable=False)
    out: list[Finding] = []
    tracked = _git(["ls-files"], root).splitlines()
    for name in tracked:
        if SENSITIVE_NAME.search(name) and not SAFE_NAME.search(name) and not is_test(name):
            if name.endswith(".npmrc"):
                continue
            out.append(_f("critical", f"Sensitive file is committed to git: {name}", "Anyone who can read the repository can read it, and it stays in history after deletion.",
                          name, "Remove it from git (git rm --cached), add it to .gitignore, and rotate every secret it held."))
    shallow = _git(["rev-parse", "--is-shallow-repository"], root).strip() == "true"
    count = int(_git(["rev-list", "--count", "--all"], root).strip() or 0)
    note = f"read {min(count, MAX_HISTORY_COMMITS)} of {count} commit(s)" + ("; SHALLOW clone, older history not available" if shallow else "")
    try:
        names = _git(["log", "--all", "--diff-filter=A", "--name-only", "--pretty=format:@%h", f"-n{MAX_HISTORY_COMMITS * 5}"], root).splitlines()
    except GitError:
        names = []
    commit, seen = "", set(tracked)
    for line in names:
        if line.startswith("@"):
            commit = line[1:]
        elif line and line not in seen and SENSITIVE_NAME.search(line) and not SAFE_NAME.search(line) and not is_test(line):
            seen.add(line)
            out.append(_f("high", f"Sensitive file was committed in the past: {line}", f"Added in commit {commit} and still readable in git history, even though it is no longer tracked.",
                          line, "Treat every secret it held as leaked and rotate it; rewrite history (git filter-repo) only after rotating."))
    try:
        diff = git_capped(["log", f"-n{MAX_HISTORY_COMMITS}", "--all", "-p", "--no-color", "-U0", "--diff-filter=AM", "--pretty=format:@%h"], root, MAX_HISTORY_BYTES)
    except GitError:
        diff = ""
    path, commit, found = "", "", set()
    for line in diff[:MAX_HISTORY_BYTES].splitlines():
        if line.startswith("@") and len(line) < 20:
            commit = line[1:]
        elif line.startswith("diff --git"):
            path = line.split(" b/", 1)[-1]
        elif line.startswith("+") and not line.startswith("+++") and path and not is_test(path) and not path.endswith((".lock", "package-lock.json", ".svg", ".map")) \
                and not SAFE_NAME.search(path):
            for kind, pat in SECRET_PATTERNS:
                m = pat.search(line)
                if m and not PLACEHOLDER.search(m.group(0)) and (kind, path) not in found:
                    found.add((kind, path))
                    secret = m.group(1) if m.groups() else m.group(0)
                    out.append(_f("high", f"{kind} found in git history: {path}", f"Added in commit {commit}. Anything ever committed is readable by everyone with repository access.",
                                  path, "Rotate it now; remove it from the code and, once rotated, from history.", evidence=_mask(secret)))
    return out, note


def key_inventory(py, js, root: str) -> list[Finding]:
    names: dict[str, str] = {}
    for s in py:
        for n in ast.walk(s.tree):
            if isinstance(n, ast.Subscript) and re.search(r"environ$", ast.unparse(n.value)) and isinstance(n.slice, ast.Constant):
                names.setdefault(str(n.slice.value), s.path)
            elif isinstance(n, ast.Call) and re.search(r"(getenv|environ\.get)$", ast.unparse(n.func)) and n.args and isinstance(n.args[0], ast.Constant):
                names.setdefault(str(n.args[0].value), s.path)
            elif isinstance(n, ast.ClassDef) and any("BaseSettings" in ast.unparse(b) for b in n.bases):
                for f in n.body:
                    if isinstance(f, ast.AnnAssign) and isinstance(f.target, ast.Name):
                        names.setdefault(f.target.id.upper(), s.path)
    for s in js:
        for m in re.finditer(r"""(?:process\.env|import\.meta\.env)(?:\.([A-Z][A-Z0-9_]*)|\[['"]([A-Z][A-Z0-9_]*)['"]\])""", s.text):
            names.setdefault(m.group(1) or m.group(2), s.path)
    secret = {k: v for k, v in names.items() if SECRETISH.search(k) and not PUBLICISH.search(k)}
    if not secret:
        return []
    documented: set[str] = set()
    for p in filesmod.walk(root, (".example", ".sample", ".template"), all_files=True):
        if ".env" in p.name:
            try:
                documented |= {ln.split("=", 1)[0].strip().removeprefix("export ").strip() for ln in p.read_text().splitlines() if "=" in ln and not ln.lstrip().startswith("#")}
            except OSError:
                pass
    first = next(iter(secret.values()))
    out = [Finding("repo_hygiene", "info", f"Key inventory: the code reads {len(secret)} secret-like variable(s)",
                   "Keep one list of every key: where it lives, who can see it, and how to rotate it. Variables found:", first,
                   evidence=", ".join(sorted(secret)[:40]), tags=["secrets", "inventory"])]
    missing = sorted(k for k in secret if k not in documented)
    if documented and missing:
        out.append(_f("low", f"{len(missing)} secret-like variable(s) are not listed in .env.example", "A new developer (or a fresh deploy) cannot know they are needed, and nobody reviews them.",
                      first, "Add each one to .env.example with a placeholder value.", evidence=", ".join(missing[:30])))
    return out


def process_findings(root: str, corpus: str) -> list[Finding]:
    out = []
    manifests = [p for p in filesmod.walk(root, ("package.json", "requirements.txt", "pyproject.toml", "go.mod", "Gemfile", "Cargo.toml"), all_files=True)]
    if manifests and not any(Path(root, n).exists() for n in (".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".renovaterc", ".github/renovate.json")):
        out.append(_f("low", "No automated dependency-update config (Dependabot or Renovate)", "Known-vulnerable packages are never flagged for you, and updates pile up.",
                      str(manifests[0]), "Add .github/dependabot.yml for each ecosystem, and turn on Dependabot alerts.", tags=("supply-chain",)))
    tests = [p for p in filesmod.walk(root, (".py", ".ts", ".tsx", ".js", ".jsx"), all_files=True) if is_test(str(p)) and re.search(r"test_|_test\.|\.test\.|\.spec\.", p.name)]
    if manifests and not tests:
        out.append(_f("medium", "No tests found", "Nothing checks that the app still works after a change.", str(manifests[0]), "Add at least integration tests for sign-in, permissions and money.", tags=("reliability",)))
    ci = ""
    for p in list(Path(root, ".github", "workflows").glob("*.y*ml")) + [Path(root, ".gitlab-ci.yml"), Path(root, ".circleci", "config.yml")]:
        try:
            ci += p.read_text()
        except OSError:
            pass
    if tests and not re.search(r"pytest|npm (run )?test|vitest|jest|go test|cargo test|unittest|yarn test|pnpm test", ci):
        out.append(_f("low", "No CI workflow runs the tests", "Tests that nobody runs before merging do not protect the main branch.", ".github/workflows", "Run the tests on every pull request.", tags=("reliability",)))
    if tests and not re.search(r"testcontainers|TestClient|supertest|httpx\.AsyncClient|test_client|psycopg\.connect|createTestClient", "\n".join(p.read_text(errors="replace") for p in tests[:60] if p.exists())):
        out.append(Finding("repo_hygiene", "info", "Only unit-style tests were detected", "No test seems to exercise the real API or a real database (TestClient, supertest, a test database). "
                           "Integration tests catch the permission and money bugs unit tests miss.", str(tests[0]), tags=["reliability"]))
    if manifests and corpus:
        if not re.search(r"sentry_sdk|@sentry|rollbar|bugsnag|honeybadger|datadog|newrelic|appsignal|logrocket|raygun", corpus, re.I):
            out.append(_f("low", "No error monitoring found", "When the live app errors nobody is told (Sentry, Rollbar, Datadog...).", str(manifests[0]), "Add error monitoring and route alerts to a person.", tags=("reliability",)))
        if not re.search(r"opentelemetry|otel|jaeger|zipkin|dd-trace|ddtrace|newrelic", corpus, re.I):
            out.append(Finding("repo_hygiene", "info", "No tracing (OpenTelemetry) found", "Traces show which step of a slow request is slow. Optional for small apps.", str(manifests[0]), tags=["reliability"]))
        if not re.search(r"structlog|python-json-logger|loguru|pino|winston|bunyan|JSONFormatter|logging\.config", corpus, re.I) and len(re.findall(r"\bprint\(|console\.log\(", corpus)) > 20:
            out.append(_f("low", "No structured logging", "Server code uses print/console.log; logs cannot be searched by user, request or error.", str(manifests[0]), "Use a JSON logger with request ids.", tags=("reliability",)))
    return out


def _gh(path: str) -> tuple[int, object]:
    p = subprocess.run(["gh", "api", "-X", "GET", path], capture_output=True, text=True, timeout=40)
    if p.returncode == 0:
        try:
            return 200, json.loads(p.stdout) if p.stdout.strip() else {}
        except ValueError:
            return 200, {}
    m = re.search(r"HTTP (\d{3})", p.stderr)
    if not m and re.search(r"gh auth login|not logged|authentication", p.stderr, re.I):
        return 401, p.stderr.strip()[:120]
    return (int(m.group(1)) if m else 0), p.stderr.strip()[:160]


def repo_name(cfg) -> str:
    if getattr(cfg, "github_repo", ""):
        return cfg.github_repo
    try:
        url = _git(["remote", "get-url", "origin"], cfg.source_dir).strip()
    except GitError:
        return ""
    m = re.search(r"github\.com[:/]+([^/]+)/([^/]+?)(?:\.git)?$", url)
    return f"{m.group(1)}/{m.group(2)}" if m else ""


def github_findings(cfg, gh=_gh) -> list[Finding]:
    repo = repo_name(cfg)
    if not repo:
        raise Skipped("no GitHub repository found (set github_repo, or add a github.com remote)", applicable=False)
    out, notes = [], []
    status, info = gh(f"repos/{repo}")
    if status == 401:
        raise Skipped("gh is not logged in (run `gh auth login`)")
    if status != 200 or not isinstance(info, dict):
        raise Skipped(f"could not read {repo} through gh (status {status})")
    branch = getattr(cfg, "github_branch", "") or info.get("default_branch", "main")
    sa = info.get("security_and_analysis") or {}
    if sa:
        if (sa.get("secret_scanning") or {}).get("status") == "disabled":
            out.append(_f("medium", "GitHub secret scanning is off", "GitHub will not warn you when a key is pushed.", repo, "Settings > Code security > Secret scanning: enable.", tags=("secrets",)))
        if (sa.get("secret_scanning_push_protection") or {}).get("status") == "disabled":
            out.append(_f("low", "GitHub push protection is off", "Keys are not blocked before they reach the repository.", repo, "Enable push protection.", tags=("secrets",)))
        if (sa.get("dependabot_security_updates") or {}).get("status") == "disabled":
            out.append(_f("low", "Dependabot security updates are off", "Vulnerable dependencies are not fixed automatically.", repo, "Enable Dependabot security updates.", tags=("supply-chain",)))
    else:
        notes.append("security settings need admin access to read")
    st, prot = gh(f"repos/{repo}/branches/{branch}/protection")
    if st == 404 and "not protected" in str(prot).lower():
        out.append(_f("medium", f"Default branch '{branch}' is not protected", "Anyone with write access can push straight to it, force-push over it or delete it.", repo,
                      "Settings > Branches: require pull requests and status checks, and block force pushes.", tags=("process",)))
    elif st == 200 and isinstance(prot, dict):
        if not prot.get("required_pull_request_reviews"):
            out.append(_f("low", f"'{branch}' does not require a pull-request review", "Changes can land without a second pair of eyes.", repo, "Require at least one approving review.", tags=("process",)))
        if (prot.get("allow_force_pushes") or {}).get("enabled"):
            out.append(_f("medium", f"Force pushes are allowed on '{branch}'", "History (and any evidence in it) can be rewritten.", repo, "Disable force pushes.", tags=("process",)))
    else:
        notes.append("branch protection could not be read (needs admin access)")
    st, _ = gh(f"repos/{repo}/vulnerability-alerts")
    if st == 404:
        out.append(_f("medium", "GitHub vulnerability alerts (Dependabot alerts) are off", "You are not told when a dependency has a known vulnerability.", repo, "Settings > Code security: enable Dependabot alerts.", tags=("supply-chain",)))
    st, people = gh(f"repos/{repo}/collaborators?per_page=100")
    if st == 200 and isinstance(people, list):
        out.append(Finding("repo_hygiene", "info", f"{len(people)} people have access to the repository", "Review the list and remove anyone who no longer needs access.", repo,
                           evidence=", ".join(p.get("login", "?") for p in people[:30]), tags=["process"]))
    for n in notes:
        out.append(Finding("repo_hygiene", "info", n, "", tags=["coverage-note"]))
    return out


def run(cfg, http) -> list[Finding]:
    root = cfg.source_dir
    py, js = read_python(root), read_js(root)
    corpus = "\n".join(s.text for s in py + js)
    found, notes = [], []
    try:
        gs, note = git_secret_findings(root)
        found += gs
        notes.append(note)
    except (Skipped, GitError):
        notes.append("git history not available")
    found += key_inventory(py, js, root) + process_findings(root, corpus)
    if http is not None and shutil.which("gh"):
        try:
            found += github_findings(cfg)
            notes.append("GitHub settings read")
        except Skipped as e:
            notes.append(f"GitHub settings skipped: {e.reason}")
        except (subprocess.TimeoutExpired, OSError):
            notes.append("GitHub settings skipped: gh failed")
    elif http is not None:
        notes.append("GitHub settings skipped: gh CLI not installed")
    found.append(Finding("repo_hygiene", "info", "; ".join(notes), "", tags=["coverage-note"]))
    return filesmod.only_changed(found)
