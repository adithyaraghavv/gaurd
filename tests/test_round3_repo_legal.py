"""Round 3: repository hygiene (git secrets, key inventory, process, GitHub settings) and legal/accessibility signals."""
import ast
import subprocess
import tempfile
import unittest
from pathlib import Path

from guard import pyscan
from guard.checks import legal_a11y as la
from guard.checks import repo_hygiene as rh
from guard.config import Config
from guard.coverage import Skipped


def titles(fs):
    return [f.title for f in fs]


def sev(fs):
    return [f.severity for f in fs]


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, check=True, capture_output=True)


class GitSecretTests(unittest.TestCase):
    def repo(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        git(t.name, "init", "-q", "-b", "main")
        return t.name

    def commit(self, d, files, msg="c"):
        for name, text in files.items():
            p = Path(d) / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        git(d, "add", "-A")
        git(d, "commit", "-q", "-m", msg)

    FAKE = "AKIA" + "ABCDEFGHIJKLMNOP"  # shaped like an AWS key but built here, so no real secret exists in this file

    def test_a_tracked_env_file_is_critical_and_example_files_are_not(self):
        d = self.repo()
        self.commit(d, {".env": "A=1", ".env.example": "A=", "src/app.py": "x = 1"})
        f, _ = rh.git_secret_findings(d)
        self.assertEqual((sev(f), titles(f)), (["critical"], ["Sensitive file is committed to git: .env"]))

    def test_a_file_removed_later_is_still_in_history(self):
        d = self.repo()
        self.commit(d, {".env.production": "A=1", "a.py": "x=1"}, "add secret")
        git(d, "rm", "-q", ".env.production")
        git(d, "commit", "-q", "-m", "remove it")
        f, _ = rh.git_secret_findings(d)
        self.assertEqual(sev(f), ["high"])
        self.assertIn("still readable in git history", f[0].detail)

    def test_a_key_in_an_added_line_is_found_and_masked(self):
        d = self.repo()
        self.commit(d, {"config.py": f'AWS_KEY = "{self.FAKE}"\n'})
        f, _ = rh.git_secret_findings(d)
        self.assertEqual(titles(f), ["AWS access key found in git history: config.py"])
        self.assertNotIn(self.FAKE, repr(f[0].to_dict()))     # the report never repeats the secret
        self.assertIn("AKIA", f[0].evidence)

    def test_tests_placeholders_and_lockfiles_are_ignored(self):
        d = self.repo()
        self.commit(d, {"tests/test_x.py": f'K = "{self.FAKE}"', "a.py": 'password = "changeme-changeme-changeme-123"', "package-lock.json": '"x": "AKIA' + "ABCDEFGHIJKLMNOP" + '"'})
        f, _ = rh.git_secret_findings(d)
        self.assertEqual(f, [])

    def test_non_utf8_bytes_in_history_do_not_crash(self):
        d = self.repo()
        (Path(d) / "latin.txt").write_bytes(b"caf\xe9 \x93quoted\x94\n")
        git(d, "add", "-A")
        git(d, "commit", "-q", "-m", "latin-1")
        f, note = rh.git_secret_findings(d)
        self.assertEqual(f, [])
        self.assertIn("commit", note)

    def test_not_a_git_repo_is_not_applicable(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(Skipped) as cm:
            rh.git_secret_findings(d)
        self.assertFalse(cm.exception.applicable)


class KeyInventoryTests(unittest.TestCase):
    def run_inv(self, py_text="", js_text="", example=None):
        with tempfile.TemporaryDirectory() as d:
            if example is not None:
                (Path(d) / ".env.example").write_text(example)
            py = [pyscan.Source("a.py", py_text, ast.parse(py_text))] if py_text else []
            js = [pyscan.Source("a.js", js_text)] if js_text else []
            return rh.key_inventory(py, js, d)

    def test_inventory_lists_secret_like_variables_and_skips_public_ones(self):
        f = self.run_inv("import os\nA = os.environ['STRIPE_SECRET_KEY']\nB = os.getenv('DATABASE_URL')\nC = os.environ.get('SENTRY_DSN')\nD = os.environ['APP_ENV']\n", "const k = import.meta.env.VITE_PUBLIC_KEY; const s = process.env.SMTP_PASSWORD;")
        self.assertEqual(sev(f), ["info"])
        for name in ("STRIPE_SECRET_KEY", "DATABASE_URL", "SENTRY_DSN", "SMTP_PASSWORD"):
            self.assertIn(name, f[0].evidence)
        self.assertNotIn("APP_ENV", f[0].evidence)
        self.assertNotIn("VITE_PUBLIC_KEY", f[0].evidence)

    def test_pydantic_settings_fields_count(self):
        f = self.run_inv("class Settings(BaseSettings):\n    anthropic_api_key: str = ''\n    port: int = 1\n")
        self.assertIn("ANTHROPIC_API_KEY", f[0].evidence)

    def test_undocumented_variables_are_reported_when_an_example_exists(self):
        f = self.run_inv("import os\nA = os.environ['STRIPE_SECRET_KEY']\nB = os.environ['JWT_SECRET']\n", example="JWT_SECRET=\n")
        self.assertEqual(sev(f), ["info", "low"])
        self.assertIn("STRIPE_SECRET_KEY", f[1].evidence)
        self.assertNotIn("JWT_SECRET", f[1].evidence)

    def test_nothing_secret_nothing_reported(self):
        self.assertEqual(self.run_inv("import os\nA = os.environ['PORT']"), [])


class ProcessTests(unittest.TestCase):
    def test_missing_dependency_updates_tests_ci_and_monitoring(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "requirements.txt").write_text("fastapi\n")
            (Path(d) / "tests").mkdir()
            (Path(d) / "tests" / "test_a.py").write_text("def test_x(): pass\n" * 1)
            got = titles(rh.process_findings(d, "print('x')\n" * 25))
            self.assertIn("No automated dependency-update config (Dependabot or Renovate)", got)
            self.assertIn("No CI workflow runs the tests", got)
            self.assertIn("No error monitoring found", got)
            self.assertIn("No structured logging", got)
            self.assertIn("Only unit-style tests were detected", got)

    def test_a_configured_project_is_quiet(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".github" / "workflows").mkdir(parents=True)
            (Path(d) / ".github" / "dependabot.yml").write_text("version: 2\n")
            (Path(d) / ".github" / "workflows" / "ci.yml").write_text("run: pytest\n")
            (Path(d) / "requirements.txt").write_text("fastapi\n")
            (Path(d) / "tests").mkdir()
            (Path(d) / "tests" / "test_a.py").write_text("from fastapi.testclient import TestClient\ndef test_x(): pass\n")
            got = [f for f in rh.process_findings(d, "import sentry_sdk, structlog, opentelemetry") if f.severity != "info"]
            self.assertEqual(got, [])

    def test_no_tests_at_all_is_medium(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "package.json").write_text("{}")
            self.assertIn(("medium", "No tests found"), [(f.severity, f.title) for f in rh.process_findings(d, "")])


class GithubSettingsTests(unittest.TestCase):
    def fake(self, table):
        def gh(path):
            for key, value in table.items():
                if path.startswith(key):
                    return value
            return 404, "Not Found"
        return gh

    CFG = Config(github_repo="me/app") if "github_repo" in Config.__dataclass_fields__ else None

    def cfg(self):
        c = Config()
        c.github_repo = "me/app"
        return c

    def test_unprotected_branch_scanning_off_and_alerts_off(self):
        gh = self.fake({"repos/me/app/branches": (404, "Branch not protected"), "repos/me/app/vulnerability-alerts": (404, "Not Found"),
                        "repos/me/app/collaborators": (200, [{"login": "a"}, {"login": "b"}]),
                        "repos/me/app": (200, {"default_branch": "main", "security_and_analysis": {"secret_scanning": {"status": "disabled"}, "secret_scanning_push_protection": {"status": "disabled"}}})})
        got = titles(rh.github_findings(self.cfg(), gh))
        for t in ("Default branch 'main' is not protected", "GitHub secret scanning is off", "GitHub push protection is off", "GitHub vulnerability alerts (Dependabot alerts) are off", "2 people have access to the repository"):
            self.assertIn(t, got)

    def test_a_protected_branch_with_reviews_is_quiet_and_force_push_is_flagged(self):
        prot = {"required_pull_request_reviews": {"required_approving_review_count": 1}, "allow_force_pushes": {"enabled": True}}
        gh = self.fake({"repos/me/app/branches": (200, prot), "repos/me/app/vulnerability-alerts": (200, {}), "repos/me/app/collaborators": (403, "x"),
                        "repos/me/app": (200, {"default_branch": "main", "security_and_analysis": {"secret_scanning": {"status": "enabled"}}})})
        got = titles(rh.github_findings(self.cfg(), gh))
        self.assertEqual(got, ["Force pushes are allowed on 'main'"])

    def test_not_logged_in_or_unreadable_is_a_visible_skip(self):
        with self.assertRaises(Skipped) as cm:
            rh.github_findings(self.cfg(), self.fake({"repos/me/app": (401, "gh auth login")}))
        self.assertIn("not logged in", cm.exception.reason)
        with self.assertRaises(Skipped):
            rh.github_findings(self.cfg(), self.fake({"repos/me/app": (404, "Not Found")}))

    def test_repository_name_is_read_from_the_remote(self):
        with tempfile.TemporaryDirectory() as d:
            git(d, "init", "-q")
            git(d, "remote", "add", "origin", "git@github.com:acme/widgets.git")
            c = Config(source_dir=d)
            self.assertEqual(rh.repo_name(c), "acme/widgets")
            git(d, "remote", "set-url", "origin", "https://github.com/acme/widgets")
            self.assertEqual(rh.repo_name(c), "acme/widgets")

    def test_no_github_remote_is_not_applicable(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(Skipped) as cm:
            git(d, "init", "-q")
            rh.github_findings(Config(source_dir=d))
        self.assertFalse(cm.exception.applicable)

    def test_the_whole_check_never_calls_github_when_live_checks_are_off(self):
        called = []
        original = rh.github_findings
        rh.github_findings = lambda *a, **k: called.append(1) or []
        try:
            with tempfile.TemporaryDirectory() as d:
                (Path(d) / "a.py").write_text("x = 1")
                rh.run(Config(source_dir=d), None)
        finally:
            rh.github_findings = original
        self.assertEqual(called, [])


class LegalTests(unittest.TestCase):
    def test_missing_policies_are_reported_but_refund_and_cookies_only_when_relevant(self):
        got = titles(la.doc_findings("<a href='/home'>Home</a>", ""))
        self.assertEqual(got, ["No privacy policy page or link found", "No terms of service page or link found"])
        got = titles(la.doc_findings("<a>Home</a> razorpay checkout gtag('config')", ""))
        self.assertIn("No refund and cancellation policy page or link found", got)
        self.assertIn("No cookie policy page or link found", got)

    def test_a_route_a_link_or_a_file_name_counts(self):
        self.assertEqual(la.doc_findings("<Route path='/privacy' /> <a href='/terms-of-service'>", ""), [])
        self.assertEqual(la.doc_findings("x", "public/privacy-policy.html\npublic/terms.md"), [])

    def test_trackers_without_consent_and_the_sdk_inventory(self):
        f = la.tracker_findings("<script src='https://www.googletagmanager.com/gtag/js'></script> import Stripe from 'stripe'")
        self.assertEqual(sev(f), ["info", "medium"])
        self.assertIn("Google Analytics", f[0].evidence)
        self.assertIn("Stripe", f[0].evidence)
        self.assertEqual([x.severity for x in la.tracker_findings("gtag('x'); import CookieConsent from 'react-cookie-consent'")], ["info"])

    def test_deletion_and_unsubscribe(self):
        self.assertEqual(len(la.deletion_findings("def list_clients(): pass", True)), 1)
        self.assertEqual(la.deletion_findings("def delete_account(user): pass", True), [])
        self.assertEqual(la.deletion_findings("def list_clients(): pass", False), [])
        self.assertEqual(len(la.email_findings("import smtplib\nsend_mail(x)")), 1)
        self.assertEqual(la.email_findings("import smtplib\nbody += 'Reply STOP to opt out'"), [])
        self.assertEqual(la.email_findings("print('no email')"), [])


class A11yAndHonestyTests(unittest.TestCase):
    def find(self, text, path="Page.tsx"):
        return la.a11y_and_honesty_findings([pyscan.Source(path, text)])

    def test_images_without_alt_and_clickable_divs(self):
        f = self.find('<img src="a.png" /><img src="b.png" alt="" /><div onClick={go}>x</div><div onClick={go} role="button" tabIndex={0}>y</div>')
        self.assertEqual(sorted(titles(f)), ["1 click handler(s) on non-interactive elements in Page.tsx", "1 image(s) without alt text in Page.tsx"])

    def test_focus_outline_removed_without_a_replacement(self):
        self.assertEqual(len(self.find('<button className="px-2 outline-none">x</button>')), 1)
        self.assertEqual(self.find('<button className="px-2 outline-none focus-visible:ring-2">x</button>'), [])

    def test_pre_ticked_consent_urgency_claims_and_reviews(self):
        self.assertEqual(len(self.find('<label>Marketing emails <input type="checkbox" defaultChecked /></label>')), 1)
        self.assertEqual(self.find('<label>Remember me <input type="checkbox" defaultChecked /></label>'), [])
        self.assertTrue([t for t in titles(self.find("<p>Only 3 spots left!</p>")) if "urgency or scarcity" in t])
        self.assertTrue([t for t in titles(self.find("<p>100% safe and clinically proven</p>")) if "claim" in t])
        self.assertEqual(len(self.find("const reviews = [{ name: 'A', rating: 5 }];")), 1)

    def test_lazy_loading_is_only_suggested_for_many_unlazy_images(self):
        self.assertEqual(self.find('<img alt="a" src="1.png" /><img alt="b" src="2.png" />'), [])
        f = self.find('<img alt="a" src="1.png" /><img alt="b" src="2.png" /><img alt="c" src="3.png" />')
        self.assertEqual(titles(f), ["3 images are not lazy-loaded"])
        self.assertEqual(self.find('<img alt="a" loading="lazy" src="1.png" /><img alt="b" loading="lazy" src="2.png" /><img alt="c" loading="lazy" src="3.png" />'), [])

    def test_large_images(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "public").mkdir()
            (Path(d) / "public" / "hero.png").write_bytes(b"x" * 400_000)
            (Path(d) / "public" / "icon.png").write_bytes(b"x" * 1000)
            f = la.image_findings(d)
            self.assertEqual(titles(f), ["1 large image(s) that could be WebP"])
            self.assertIn("hero.png", f[0].evidence)


class WholeCheckTests(unittest.TestCase):
    def test_not_applicable_without_source(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(Skipped):
            la.run(Config(source_dir=d), None)

    def test_end_to_end_front_end(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "App.tsx").write_text("export default () => <img src='a.png' />;")
            got = titles(la.run(Config(source_dir=d), None))
            self.assertIn("No privacy policy page or link found", got)
            self.assertIn("1 image(s) without alt text in App.tsx", got)


if __name__ == "__main__":
    unittest.main()
