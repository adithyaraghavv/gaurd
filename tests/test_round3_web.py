"""Round 3: web-facing risks."""
import ast
import tempfile
import unittest
from pathlib import Path

from guard import pyscan
from guard.checks import web_safety as w
from guard.config import Config
from guard.coverage import Skipped


def titles(fs):
    return [f.title for f in fs]


def sev(fs):
    return [f.severity for f in fs]


def py(text, path="app/a.py"):
    return pyscan.Source(path, text, ast.parse(text))


def js(text, path="a.js"):
    return pyscan.Source(path, text)


class XssAndStorageTests(unittest.TestCase):
    def test_each_sink_is_found_once_per_file(self):
        text = "el.innerHTML = x;\nel.innerHTML = y;\n<div dangerouslySetInnerHTML={{__html: h}} />\n<p v-html='h'></p>\ndocument.write(x)"
        f = w.xss_and_storage_findings([], [js(text)])
        self.assertEqual(len(f), 4)
        self.assertTrue(all(x.severity == "medium" for x in f))

    def test_a_sanitiser_in_the_file_lowers_it(self):
        f = w.xss_and_storage_findings([], [js("import DOMPurify from 'dompurify';\nel.innerHTML = DOMPurify.sanitize(x);")])
        self.assertEqual(sev(f), ["low"])

    def test_plain_text_rendering_is_fine(self):
        self.assertEqual(w.xss_and_storage_findings([], [js("el.textContent = x; const a = <p>{x}</p>;")]), [])

    def test_python_mark_safe_on_a_variable(self):
        self.assertEqual(len(w.xss_and_storage_findings([py("from django.utils.safestring import mark_safe\ndef a(x):\n    return mark_safe(x)")], [])), 1)
        self.assertEqual(w.xss_and_storage_findings([py("def a():\n    return mark_safe('<b>x</b>')")], []), [])

    def test_tokens_in_local_storage(self):
        f = w.xss_and_storage_findings([], [js("localStorage.setItem('access_token', t);")])
        self.assertEqual((sev(f), titles(f)), (["medium"], ["Sign-in token kept in localStorage ('access_token')"]))
        self.assertEqual(sev(w.xss_and_storage_findings([], [js("sessionStorage.setItem('auth', t)")])), ["low"])
        self.assertEqual(w.xss_and_storage_findings([], [js("localStorage.setItem('theme', 'dark')")]), [])


class CookieTests(unittest.TestCase):
    def test_python_cookies_missing_flags(self):
        f = w.cookie_findings([py("def a(resp):\n    resp.set_cookie('session', v)")], [])
        self.assertEqual(sev(f), ["medium"])
        self.assertIn("secure, httponly, samesite", f[0].title)
        self.assertEqual(sev(w.cookie_findings([py("def a(resp):\n    resp.set_cookie('theme', v)")], [])), ["low"])

    def test_complete_flags_are_fine(self):
        self.assertEqual(w.cookie_findings([py("def a(r):\n    r.set_cookie('session', v, secure=True, httponly=True, samesite='lax')")], []), [])

    def test_express_cookies_and_document_cookie(self):
        self.assertEqual(sev(w.cookie_findings([], [js("res.cookie('token', t);")])), ["medium"])
        self.assertEqual(w.cookie_findings([], [js("res.cookie('token', t, { httpOnly: true, secure: true, sameSite: 'lax' });")]), [])
        self.assertEqual(len(w.cookie_findings([], [js("document.cookie = 'session=' + t;")])), 1)
        self.assertEqual(w.cookie_findings([], [js("document.cookie = 'theme=dark';")]), [])


class CsvTests(unittest.TestCase):
    def test_exports_without_formula_protection(self):
        s = py("import csv\ndef export(rows, f):\n    w = csv.writer(f)\n    w.writerows(rows)")
        self.assertEqual(titles(w.csv_findings([s], [], s.text)), ["CSV export does not neutralise spreadsheet formulas"])
        j = js("const blob = new Blob([csv], { type: 'text/csv' });")
        self.assertEqual(len(w.csv_findings([], [j], j.text)), 1)

    def test_any_evidence_of_escaping_in_the_project_clears_it(self):
        s = py("import csv\ndef export(rows, f):\n    w = csv.writer(f)")
        for helper in ("def csv_safe(v): return \"'\" + v if v[:1] in '=+-@' else v", "if cell.startswith(('=', '+', '-', '@')): cell = \"'\" + cell"):
            self.assertEqual(w.csv_findings([s], [], s.text + "\n" + helper), [], helper)

    def test_importing_csv_is_not_exporting_it(self):
        j = js('<input type="file" accept=".csv,text/csv" />')
        self.assertEqual(w.csv_findings([], [j], j.text), [])
        s = py("import csv\ndef read(f):\n    return csv.DictReader(f)")
        self.assertEqual(w.csv_findings([s], [], s.text), [])


class WebSocketTests(unittest.TestCase):
    def test_a_socket_with_no_origin_or_auth_is_high(self):
        f = w.websocket_findings([py('@app.websocket("/ws")\nasync def ws(sock):\n    await sock.accept()')], [])
        self.assertEqual(sev(f), ["high"])

    def test_with_auth_but_no_origin_is_medium_and_with_origin_is_fine(self):
        self.assertEqual(sev(w.websocket_findings([py('@app.websocket("/ws")\nasync def ws(sock, token=Depends(auth)):\n    await sock.accept()')], [])), ["medium"])
        self.assertEqual(w.websocket_findings([py('@app.websocket("/ws")\nasync def ws(sock):\n    if sock.headers["origin"] != OK: return\n    await sock.accept()')], []), [])

    def test_node_servers(self):
        self.assertEqual(sev(w.websocket_findings([], [js("const io = new Server(http, { cors: { origin: '*' } }); // socket.io")])), ["high"])
        self.assertEqual(sev(w.websocket_findings([], [js("const wss = new WebSocketServer({ port: 8080 });")])), ["medium"])
        self.assertEqual(w.websocket_findings([], [js("const wss = new WebSocketServer({ port: 8080, verifyClient: check });")]), [])


class GraphqlTests(unittest.TestCase):
    def test_only_applies_to_graphql_apps(self):
        self.assertEqual(w.graphql_findings([py("x = 1")], [], "x = 1"), [])

    def test_missing_limits_and_introspection(self):
        s = js("const server = new ApolloServer({ typeDefs, resolvers, introspection: true }); // graphql")
        f = w.graphql_findings([], [s], s.text)
        self.assertEqual(sorted(sev(f)), ["low", "medium"])

    def test_limits_clear_it(self):
        s = js("const server = new ApolloServer({ validationRules: [depthLimit(7)] }); // graphql")
        self.assertEqual(w.graphql_findings([], [s], s.text), [])


class NetworkTests(unittest.TestCase):
    def test_outbound_calls_without_timeouts(self):
        text = "import requests, urllib.request, smtplib\ndef a(u):\n    requests.get(u)\n    urllib.request.urlopen(u)\n    smtplib.SMTP('h')"
        f = w.network_findings([py(text)], [])
        self.assertEqual(sorted(sev(f)), ["low", "medium", "medium"])

    def test_timeouts_are_fine(self):
        text = "import requests, httpx\ndef a(u):\n    requests.get(u, timeout=10)\n    httpx.get(u)\n"
        self.assertEqual(w.network_findings([py(text)], []), [])
        self.assertEqual(sev(w.network_findings([py("import httpx\ndef a(u):\n    httpx.get(u, timeout=None)")], [])), ["medium"])

    def test_axios(self):
        self.assertEqual(len(w.network_findings([], [js("axios.get(url)")])), 1)
        self.assertEqual(w.network_findings([], [js("axios.get(url, { timeout: 5000 })")]), [])


class ForwardedForTests(unittest.TestCase):
    def test_first_hop_of_x_forwarded_for(self):
        f = w.forwarded_findings([py("def ip(request):\n    return request.headers.get('x-forwarded-for').split(',')[0]")], [])
        self.assertEqual(sev(f), ["medium"])
        self.assertEqual(len(w.forwarded_findings([], [js("const ip = req.headers['x-forwarded-for'].split(',')[0];")])), 1)

    def test_a_trusted_proxy_list_or_real_ip_is_fine(self):
        self.assertEqual(w.forwarded_findings([py("TRUSTED_PROXIES = ['10.0.0.1']\ndef ip(r):\n    return r.headers.get('x-forwarded-for').split(',')[0]")], []), [])
        self.assertEqual(w.forwarded_findings([py("def ip(request):\n    return request.client.host")], []), [])

    def test_express_trust_proxy_true(self):
        self.assertEqual(sev(w.forwarded_findings([], [js("app.set('trust proxy', true);")])), ["low"])


class BotTests(unittest.TestCase):
    FORM = "<form><input type='password' /> sign in</form>"

    def run_bot(self, extra="", toml=""):
        with tempfile.TemporaryDirectory() as d:
            if toml:
                (Path(d) / "supabase").mkdir()
                (Path(d) / "supabase" / "config.toml").write_text(toml)
            s = js(self.FORM + extra, "Login.html")
            return w.bot_findings([s], s.text, d)

    def test_a_password_form_without_a_captcha(self):
        self.assertEqual(sev(self.run_bot()), ["low"])

    def test_a_captcha_anywhere_or_in_the_auth_config_clears_it(self):
        self.assertEqual(self.run_bot(" <div class='cf-turnstile'></div> turnstile"), [])
        self.assertEqual(self.run_bot(toml="[auth.captcha]\nenabled = true\n"), [])


class WholeCheckTests(unittest.TestCase):
    def test_not_applicable_without_code(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(Skipped):
            w.run(Config(source_dir=d), None)

    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.js").write_text("localStorage.setItem('token', t); el.innerHTML = x;")
            self.assertEqual(len(w.run(Config(source_dir=d), None)), 2)


if __name__ == "__main__":
    unittest.main()
