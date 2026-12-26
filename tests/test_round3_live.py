"""Round 3: live checks, import rules, runners and coverage (all with fake HTTP; nothing touches a network)."""
import base64
import json
import tempfile
import unittest
from pathlib import Path

from guard import coverage, runners
from guard.checks import bundle_secrets as bs
from guard.checks import duplicate_submit as ds
from guard.checks import import_rules as ir
from guard.checks import live_hardening as lh
from guard.checks import performance as perf
from guard.checks import route_sweep as rs
from guard.checks import supabase_audit
from guard.config import Config
from guard.coverage import Skipped


def sev(fs):
    return [f.severity for f in fs]


def b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")


def fake_jwt(role):
    return f"eyJhbGciOiJIUzI1NiJ9.{b64({'role': role})}.signaturesignature"


class FakeHTTP:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def request(self, method, url, headers=None, body=None):
        self.calls.append((method, url, headers or {}, body))
        r = self.routes.get((method, url.split("//", 1)[-1].split("/", 1)[-1].join(["/", ""]) if False else url))
        if callable(r):
            return r(method, url, headers or {}, body)
        return r or (404, {}, "")


class DuplicateSubmitTests(unittest.TestCase):
    T = {"path": "/pay", "method": "POST"}

    def test_two_successes_with_different_ids_is_a_double_tap(self):
        f = ds.evaluate(self.T, [(201, '{"id": "a"}'), (201, '{"id": "b"}'), (409, "{}")])
        self.assertEqual((sev(f), f[0].title.startswith("Double-tap")), (["high"], True))
        self.assertNotIn("Idempotency", "") 

    def test_one_success_and_conflicts_is_correct(self):
        self.assertEqual(ds.evaluate(self.T, [(201, '{"id": "a"}'), (409, "{}"), (409, "{}")]), [])

    def test_same_id_returned_to_everyone_is_idempotent(self):
        self.assertEqual(ds.evaluate(self.T, [(201, '{"id": "a"}'), (200, '{"id": "a"}')]), [])

    def test_server_errors_under_concurrency_are_reported(self):
        f = ds.evaluate(self.T, [(201, '{"id": "a"}'), (500, "boom"), (409, "{}")])
        self.assertEqual(sev(f), ["medium"])

    def test_total_failure_is_a_skip_not_a_pass(self):
        with self.assertRaises(Skipped):
            ds.evaluate(self.T, [(0, "x"), (0, "x")])

    def test_wrapped_data_and_custom_id_field(self):
        f = ds.evaluate({"path": "/p", "id_field": "receipt_no"}, [(201, '{"data": {"receipt_no": 7}}'), (201, '{"data": {"receipt_no": 8}}')])
        self.assertEqual(sev(f), ["high"])

    def test_unconfigured_is_skipped_and_the_run_sends_n_requests(self):
        with self.assertRaises(Skipped):
            ds.run(Config(base_url="http://localhost:1"), None)
        cfg = Config(base_url="http://localhost:1", tenant_a_token="t", duplicate_submit_count=4, duplicate_submit_targets=[{"path": "/pay", "body": {"a": 1}}])
        http = FakeHTTP({})
        http.request = lambda *a, **k: (409, {}, "{}")
        calls = []
        orig = http.request
        http.request = lambda *a, **k: calls.append(a) or orig(*a, **k)
        ds.run(cfg, http)
        self.assertEqual(len(calls), 4)


class RouteSweepTests(unittest.TestCase):
    def test_anonymous_and_wrong_role_access(self):
        f = rs.evaluate("GET /clients", {"owner"}, {"anonymous": 200, "owner": 200, "staff": 200, "client": 403})
        self.assertEqual(sorted(x.title for x in f), ["No login needed: GET /clients", "Wrong role gets in: GET /clients as 'staff'"])
        self.assertEqual(rs.evaluate("GET /clients", {"owner", "staff"}, {"anonymous": 401, "owner": 200, "staff": 200, "client": 403}), [])

    def test_public_routes_are_open_to_everyone(self):
        cfg = Config(public_routes=["GET /health"])
        self.assertEqual(rs.allowed_for(cfg, "GET /health"), {"*"})
        self.assertEqual(rs.evaluate("GET /health", {"*"}, {"anonymous": 200, "owner": 200}), [])
        self.assertEqual(rs.allowed_for(cfg, "GET /x"), {"owner"})

    def test_whole_run_over_a_schema_file(self):
        with tempfile.TemporaryDirectory() as d:
            spec = {"openapi": "3.0.0", "paths": {"/clients": {"get": {}}, "/health": {"get": {}}, "/clients/{client_id}": {"get": {}}}}
            Path(d, "spec.json").write_text(json.dumps(spec))
            cfg = Config(base_url="http://localhost:8000", source_dir=d, openapi_file="spec.json", tenant_a_token="a", tokens={"staff": "s"}, public_routes=["GET /health"])

            def answer(method, url, headers, body):
                return (200, {}, "{}") if url.endswith(("/clients", "/health")) else (404, {}, "")
            http = FakeHTTP({})
            http.request = lambda m, u, h=None, b=None: answer(m, u, h or {}, b)
            f = rs.run(cfg, http)
            titles = sorted(x.title for x in f)
            self.assertIn("No login needed: GET /clients", titles)
            self.assertIn("Wrong role gets in: GET /clients as 'staff'", titles)
            self.assertNotIn("No login needed: GET /health", titles)
            self.assertTrue([x for x in f if "skipped" in x.title])  # the {client_id} route needs an id

    def test_needs_a_logged_in_role(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "spec.json").write_text(json.dumps({"paths": {"/x": {"get": {}}}}))
            with self.assertRaises(Skipped):
                rs.run(Config(base_url="http://localhost:1", source_dir=d, openapi_file="spec.json"), FakeHTTP({}))


class PerformanceTests(unittest.TestCase):
    def cfg(self):
        return Config(list_slow_ms=100, p95_ms_limit=50)

    def test_p95_and_item_counts(self):
        self.assertEqual(perf.p95([1, 2, 3, 4, 100]), 100)
        self.assertEqual(perf.item_count('{"items": [1,2]}'), 2)
        self.assertEqual(perf.item_count("[1,2,3]"), 3)
        self.assertIsNone(perf.item_count("not json"))

    def test_slow_capped_and_uncompressed(self):
        body = json.dumps([{"i": i} for i in range(100)])
        f = perf.evaluate("/clients", [300.0] * 5, [200] * 5, body, {}, self.cfg(), True)
        self.assertEqual(sorted(sev(f)), ["high", "medium"])  # slow list, and exactly 100 items = a hidden cap
        f = perf.evaluate("/x", [80.0] * 5, [200] * 5, "x" * 200_000, {}, self.cfg(), False)
        self.assertEqual(sorted(sev(f)), ["low", "low"])  # slow-ish (limit 50) and uncompressed

    def test_a_fast_short_list_is_quiet_and_failures_are_ignored(self):
        self.assertEqual(perf.evaluate("/c", [5.0] * 5, [200] * 5, "[1,2,3]", {}, self.cfg(), True), [])
        self.assertEqual(perf.evaluate("/c", [900.0] * 5, [500] * 5, "", {}, self.cfg(), True), [])


class BundleSecretTests(unittest.TestCase):
    def test_service_role_is_critical_and_anon_is_fine(self):
        f = bs.scan_text(f"var k='{fake_jwt('service_role')}';", "app.js")
        self.assertEqual(sev(f), ["critical"])
        self.assertNotIn(fake_jwt("service_role"), repr(f[0].to_dict()))
        self.assertEqual(bs.scan_text(f"var k='{fake_jwt('anon')}';", "app.js"), [])
        self.assertEqual(sev(bs.scan_text(f"var k='{fake_jwt('admin')}';", "app.js")), ["medium"])

    def test_key_shapes(self):
        built = "AKIA" + "ABCDEFGHIJKLMNOP"
        f = bs.scan_text(f"const a = '{built}';", "app.js")
        self.assertEqual(sev(f), ["critical"])
        self.assertTrue(f[0].evidence.startswith("AKIA"))
        self.assertLess(len(f[0].evidence), 8)

    def test_run_fetches_only_same_host_scripts(self):
        html = '<script src="/a.js"></script><script src="https://cdn.other.com/b.js"></script>'
        seen = []

        def req(method, url, headers=None, body=None):
            seen.append(url)
            return (200, {}, html if url.endswith("/") else f"var k='{fake_jwt('service_role')}';")
        http = FakeHTTP({})
        http.request = req
        f = bs.run(Config(base_url="http://localhost:3000"), http)
        self.assertEqual(sev(f), ["critical"])
        self.assertFalse([u for u in seen if "other.com" in u])


class HardeningTests(unittest.TestCase):
    def test_forged_host_reflection(self):
        self.assertEqual(sev(lh.host_evaluate("/", 200, {}, f"<a href='https://{lh.EVIL_HOST}/reset'>")), ["medium"])
        self.assertEqual(lh.host_evaluate("/", 200, {}, "<a href='/reset'>"), [])

    def test_https_redirect(self):
        for status, loc, expected in ((301, "https://x/", []), (200, "", ["medium"]), (302, "https://x/", ["info"]), (0, "", [])):
            http = FakeHTTP({})
            http.request = lambda *a, s=status, l=loc, **k: (s, {"location": l}, "")
            self.assertEqual(sev(lh.run_https_redirect(Config(base_url="https://staging.example.org"), http)), expected, (status, loc))
        with self.assertRaises(Skipped):
            lh.run_https_redirect(Config(base_url="http://localhost:8000"), FakeHTTP({}))

    def test_sensitive_fields_and_stack_traces_never_echo_values(self):
        f = lh.leak_evaluate("/users", json.dumps([{"id": 1, "email": "a@b.c", "password_hash": "$2b$12$abcdefghijklmnopqrstuv"}]))
        self.assertEqual(sev(f), ["high"])
        self.assertNotIn("$2b$", repr(f[0].to_dict()))
        self.assertEqual(lh.leak_evaluate("/users", json.dumps({"id": 1, "token": None, "otp": ""})), [])
        self.assertEqual(sev(lh.leak_evaluate("/x", 'Traceback (most recent call last):\n  File "a.py"')), ["medium"])

    def test_unsigned_webhooks(self):
        http = FakeHTTP({})
        http.request = lambda m, u, h=None, b=None: (200, {}, "ok") if u.endswith("/open") else (401, {}, "no")
        f = lh.run_webhooks(Config(base_url="http://localhost:1", webhook_paths=["/open", "/signed"]), http)
        self.assertEqual([x.target for x in f], ["/open"])
        with self.assertRaises(Skipped):
            lh.run_webhooks(Config(base_url="http://localhost:1"), http)


class ImportRuleTests(unittest.TestCase):
    def test_forbidden_imports(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "app" / "ai").mkdir(parents=True)
            (Path(d) / "app" / "ai" / "draft.py").write_text("from app.whatsapp import send\nimport app.whatsapp.client\nfrom app import whatsapp\nimport json\n")
            (Path(d) / "app" / "ai" / "ok.py").write_text("import json\n")
            (Path(d) / "app" / "routes.py").write_text("from app.whatsapp import send\n")  # outside the rule's folder
            cfg = Config(source_dir=d, import_rules=[{"path": "app/ai", "forbid": ["app.whatsapp"], "reason": "AI only drafts"}])
            f = ir.run(cfg, None)
            self.assertEqual(len(f), 3)
            self.assertTrue(all("draft.py" in x.target for x in f))
            self.assertIn("AI only drafts", f[0].detail)

    def test_javascript_imports_and_no_rules(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "ai").mkdir()
            (Path(d) / "ai" / "a.ts").write_text("import { send } from '../messaging/whatsapp';\n")
            f = ir.run(Config(source_dir=d, import_rules=[{"path": "ai", "forbid": ["messaging/whatsapp"]}]), None)
            self.assertEqual(len(f), 1)
            with self.assertRaises(Skipped) as cm:
                ir.run(Config(source_dir=d), None)
            self.assertFalse(cm.exception.applicable)

    def test_bad_rules_are_a_config_error(self):
        with self.assertRaises(ValueError):
            Config(import_rules=[{"path": "x"}]).check_config()


class ConfigTests(unittest.TestCase):
    def test_new_fields_validate(self):
        for bad in ({"duplicate_submit_count": 1}, {"duplicate_submit_count": 99}, {"route_roles": {"nonsense": ["a"]}}, {"duplicate_submit_targets": [{"body": {}}]}):
            with self.assertRaises(ValueError, msg=bad):
                Config(**bad).check_config()
        Config(route_roles={"GET /clients": ["owner"]}, duplicate_submit_targets=[{"path": "/p"}]).check_config()


class SupabaseAdditionTests(unittest.TestCase):
    def test_min_password_length_is_configurable(self):
        text = "[auth]\nminimum_password_length = 8\n[auth.captcha]\nenabled = true\n[auth.sessions]\ntimebox = \"1d\"\n"
        self.assertEqual(supabase_audit.config_findings("c.toml", text), [])
        self.assertEqual(len(supabase_audit.config_findings("c.toml", text, 12)), 1)

    def test_missing_captcha_and_sessions_are_low(self):
        f = supabase_audit.config_findings("c.toml", "[auth]\nminimum_password_length = 12\n")
        self.assertEqual(sorted(x.title for x in f), ["Bot protection (captcha) is off for sign-up and sign-in", "Sessions never expire on their own"])

    def test_anonymous_truncate_grant_is_found(self):
        def fetch(name):
            return {"tables": [{"relname": "t", "relrowsecurity": True}], "policies": [], "functions": [],
                    "grants": [{"table_name": "t", "grantee": "anon", "privilege_type": "TRUNCATE"}]}.get(name, [])
        f = supabase_audit.live_findings("staging-db", fetch)
        self.assertTrue([x for x in f if "TRUNCATE" in x.title])


class RunnerTests(unittest.TestCase):
    def test_pip_audit_and_npm_audit_output(self):
        pip = json.dumps({"dependencies": [{"name": "django", "version": "3.0", "vulns": [{"id": "PYSEC-1", "fix_versions": ["3.2"], "description": "bad"}]}, {"name": "ok", "version": "1", "vulns": []}]})
        f = runners.parse_pip_audit(pip)
        self.assertEqual((sev(f), f[0].title, f[0].fix), (["high"], "PYSEC-1 in django 3.0", "Upgrade to 3.2"))
        npm = json.dumps({"vulnerabilities": {"lodash": {"severity": "moderate", "range": "<4.17.21", "via": [{"title": "Prototype Pollution"}], "fixAvailable": True}}})
        f = runners.parse_npm_audit(npm)
        self.assertEqual((sev(f), f[0].title), (["medium"], "lodash: Prototype Pollution"))
        self.assertEqual(runners.parse_pip_audit(""), [])
        self.assertEqual(runners.parse_npm_audit(""), [])

    def test_any_dependency_scanner_satisfies_the_dependency_requirement(self):
        C = coverage.Coverage
        missing = [C("trivy (dependency scan)", coverage.SKIPPED, "x"), C("semgrep (code scan)", coverage.RAN, "")]
        self.assertEqual([c.name for c in coverage.required_missing(missing)], ["trivy (dependency scan)"])
        with_audit = missing + [C("pip-audit (Python dependency scan)", coverage.RAN, "")]
        self.assertEqual(coverage.required_missing(with_audit), [])
        gone = [C("gitleaks (secret scan)", coverage.SKIPPED, "x"), C("pip-audit (Python dependency scan)", coverage.RAN, "")]
        self.assertEqual(len(coverage.required_missing(gone)), 1)  # a dependency scan never stands in for the secret scan


if __name__ == "__main__":
    unittest.main()
