"""Round 3: static analysis of API routes."""
import ast
import tempfile
import unittest
from pathlib import Path

from guard import pyscan
from guard.checks import api_routes as ar
from guard.config import Config
from guard.coverage import Skipped


def titles(fs):
    return [f.title for f in fs]


def sev(fs):
    return [f.severity for f in fs]


def py(text, path="app/routes.py"):
    return pyscan.Source(path, text, ast.parse(text))


def js(text, path="server.js"):
    return pyscan.Source(path, text)


def routes_of(*sources):
    pys = [s for s in sources if s.tree is not None]
    jss = [s for s in sources if s.tree is None]
    return pys, jss, pyscan.all_routes(pys, jss)


class ClientFieldTests(unittest.TestCase):
    def find(self, *sources, forbidden=ar.DEFAULT_FORBIDDEN):
        pys, _, routes = routes_of(*sources)
        return ar.client_field_findings(routes, pyscan.class_fields(pys), set(forbidden))

    def test_a_tenant_id_parameter_is_high(self):
        f = self.find(py('@router.get("/clients")\ndef l(coach_id: str, db): pass'))
        self.assertEqual((sev(f), titles(f)), (["high"], ["Route 'GET /clients' takes 'coach_id' from the client"]))

    def test_an_identity_from_a_dependency_is_fine(self):
        self.assertEqual(self.find(py('@router.get("/c")\ndef l(role: str = Depends(get_role)): pass')), [])
        self.assertEqual(self.find(py('@router.get("/c")\ndef l(me: Me, db: Db): pass')), [])

    def test_a_request_model_with_a_role_field_is_found_across_files(self):
        model = py("class StaffIn(BaseModel):\n    name: str\n    role: str\n", "app/schemas.py")
        route = py('@router.post("/staff")\ndef add(body: StaffIn, db): pass')
        f = self.find(model, route)
        self.assertEqual(titles(f), ["Route 'POST /staff' takes 'role' from the client"])
        self.assertIn("StaffIn", f[0].detail)

    def test_wrapped_annotations_are_resolved(self):
        model = py("class P(BaseModel):\n    is_admin: bool\n", "app/s.py")
        route = py('@router.patch("/me")\ndef upd(body: Annotated[P | None, Body()], db): pass')
        self.assertEqual(len(self.find(model, route)), 1)

    def test_response_models_and_innocent_fields_are_not_flagged(self):
        model = py("class Out(BaseModel):\n    coach_id: str\nclass In(BaseModel):\n    name: str\n", "app/s.py")
        route = py('@router.post("/x", response_model=Out)\ndef add(body: In, db): pass')
        self.assertEqual(self.find(model, route), [])

    def test_express_reads_in_both_spellings(self):
        f = self.find(js("router.post('/x', (req, res) => { const t = req.body.tenantId; })"))
        self.assertEqual(len(f), 1)
        f = self.find(js("router.post('/x', (req, res) => { const { coach_id, name } = req.body; })"))
        self.assertEqual(len(f), 1)
        self.assertEqual(self.find(js("router.post('/x', (req, res) => { const n = req.body.name; })")), [])

    def test_the_forbidden_list_is_configurable(self):
        self.assertEqual(len(self.find(py('@router.get("/c")\ndef l(studio_slug: str): pass'), forbidden=["studio_slug"])), 1)


class ListRouteTests(unittest.TestCase):
    def find(self, text):
        pys, _, routes = routes_of(py(text))
        return ar.list_findings(routes, pyscan.functions(pys))

    def test_an_unbounded_list_is_reported_in_one_aggregated_finding(self):
        text = '''
@router.get("/payments", response_model=list[PaymentOut])
def a(db): return db.execute("select * from payments").fetchall()
@router.get("/notes", response_model=list[NoteOut])
def b(db): return db.execute("select * from notes").fetchall()
'''
        f = self.find(text)
        self.assertEqual(titles(f), ["2 list route(s) have no paging or limit"])
        self.assertIn("GET /payments", f[0].evidence)
        self.assertIn("GET /notes", f[0].evidence)

    def test_paging_parameters_or_a_sql_limit_parameter_are_fine(self):
        self.assertEqual(self.find('@router.get("/p", response_model=list[X])\ndef a(db, limit: int = 50, offset: int = 0): return db.execute("select 1").fetchall()'), [])
        self.assertEqual(self.find('@router.get("/p", response_model=list[X])\ndef a(db): return db.execute("select 1 limit %s", (5,)).fetchall()'), [])

    def test_a_hard_cap_with_no_paging_is_low_and_names_the_cap(self):
        f = self.find('@router.get("/recent", response_model=list[X])\ndef a(db): return db.execute("select * from p order by d desc limit 300").fetchall()')
        self.assertEqual((sev(f), titles(f)), (["low"], ["1 list route(s) are capped with no paging"]))
        self.assertIn("[300 rows]", f[0].evidence)

    def test_search_applied_after_the_cap_is_found(self):
        text = '''
@router.get("/payments", response_model=list[X])
def a(db, q: str = ""):
    rows = db.execute("select * from payments order by d desc limit 300").fetchall()
    return [r for r in rows if q in r["receipt"]]
'''
        got = titles(self.find(text))
        self.assertIn("'GET /payments' filters by 'q' after the 300-row cap", got)

    def test_search_inside_the_query_is_fine(self):
        text = '''
@router.get("/payments", response_model=list[X])
def a(db, q: str = ""):
    return db.execute("select * from payments where receipt ilike %s order by d desc limit 300", (f"%{q}%",)).fetchall()
'''
        self.assertNotIn("filters by", " ".join(titles(self.find(text))))

    def test_a_limit_in_a_helper_counts(self):
        text = '''
def fetch(db): return db.execute("select * from t limit %s", (10,)).fetchall()
@router.get("/p", response_model=list[X])
def a(db): return fetch(db)
'''
        self.assertEqual(self.find(text), [])

    def test_single_item_and_write_routes_are_ignored(self):
        self.assertEqual(self.find('@router.get("/p/{id}")\ndef a(db, id): return db.execute("select 1").fetchone()'), [])
        self.assertEqual(self.find('@router.post("/p", response_model=list[X])\ndef a(db): return db.execute("select 1").fetchall()'), [])


class WebhookTests(unittest.TestCase):
    def find(self, *sources):
        pys, _, routes = routes_of(*sources)
        return ar.webhook_findings(routes, pyscan.functions(pys))

    def test_an_unsigned_webhook_is_high(self):
        f = self.find(py('@router.post("/webhooks/razorpay")\nasync def hook(request):\n    body = await request.json()\n    mark_paid(body)'))
        self.assertEqual((sev(f), titles(f)), (["high"], ["Webhook route 'POST /webhooks/razorpay' does not verify a signature"]))

    def test_every_form_of_verification_counts_including_in_a_helper(self):
        for check in ("hmac.compare_digest(a, b)", "signature_ok(secret, body, header)", "stripe.Webhook.construct_event(b, s, k)", "verify_webhook(request)"):
            text = f'@router.post("/webhooks/x")\nasync def hook(request):\n    {check}\n'
            self.assertEqual(self.find(py(text)), [], check)
        text = 'def check(r):\n    return hmac.compare_digest(a, b)\n@router.post("/webhooks/x")\nasync def hook(request):\n    check(request)\n'
        self.assertEqual(self.find(py(text)), [])

    def test_non_webhook_and_get_routes_are_ignored(self):
        self.assertEqual(self.find(py('@router.post("/clients")\ndef a(): pass')), [])
        self.assertEqual(self.find(py('@router.get("/webhooks/whatsapp")\ndef verify(): pass')), [])

    def test_express_webhooks(self):
        self.assertEqual(len(self.find(js("app.post('/webhook/stripe', (req, res) => { handle(req.body) })"))), 1)
        self.assertEqual(self.find(js("app.post('/webhook/stripe', (req, res) => { stripe.webhooks.constructEvent(req.rawBody, sig, k) })")), [])


class UploadTests(unittest.TestCase):
    def find(self, text, path="app/r.py"):
        s = py(text, path) if path.endswith(".py") else js(text, path)
        pys, _, routes = routes_of(s)
        return ar.upload_findings(routes, pyscan.functions(pys))

    def test_reading_the_whole_upload_is_medium(self):
        f = self.find('@router.post("/up")\nasync def up(file: UploadFile):\n    data = await file.read()\n')
        self.assertIn("Upload route 'POST /up' reads the whole file into memory", titles(f))

    def test_a_capped_read_is_fine(self):
        f = self.find('@router.post("/up")\ndef up(file: UploadFile):\n    data = file.file.read(MAX + 1)\n')
        self.assertEqual(f, [])

    def test_trusting_the_name_or_content_type(self):
        f = self.find('@router.post("/up")\ndef up(file: UploadFile):\n    if file.content_type != "image/png": raise X\n    data = file.file.read(5)\n')
        self.assertEqual(titles(f), ["Upload route 'POST /up' trusts the file name or content type"])
        ok = self.find('@router.post("/up")\ndef up(file: UploadFile):\n    if file.content_type != "image/png": raise X\n    kind = sniff_image_type(file.file.read(5))\n')
        self.assertEqual(ok, [])

    def test_multer_without_limits(self):
        self.assertEqual(len(self.find("router.post('/up', upload.single('f'), (req, res) => { use(req.file) })", "up.js")), 1)
        self.assertEqual(self.find("router.post('/up', multer({ limits: { fileSize: 1e6 } }).single('f'), (req, res) => { use(req.file) })", "up.js"), [])


class StateTests(unittest.TestCase):
    def find(self, text):
        pys, _, routes = routes_of(py(text))
        return ar.state_findings(pys, routes)

    def test_writing_local_files_in_a_handler(self):
        f = self.find('@router.post("/up")\ndef up(data):\n    open("/tmp/x", "wb").write(data)\n')
        self.assertEqual(titles(f), ["Route 'POST /up' writes to the local disk"])
        self.assertEqual(len(self.find('@router.post("/up")\ndef up(data):\n    Path(p).write_bytes(data)\n')), 1)

    def test_reading_files_is_fine(self):
        self.assertEqual(self.find('@router.get("/x")\ndef g():\n    return open("a.txt").read()\n'), [])

    def test_mutating_module_level_state(self):
        text = 'cache = {}\n@router.get("/x")\ndef g(k):\n    cache[k] = 1\n    return cache\n'
        self.assertEqual(titles(self.find(text)), ["Route 'GET /x' keeps state in the process ('cache')"])
        self.assertEqual(len(self.find('seen = []\n@router.post("/x")\ndef p(v):\n    seen.append(v)\n')), 1)
        self.assertEqual(len(self.find('n = 0\n@router.post("/x")\ndef p():\n    global n\n    n += 1\n')), 1)

    def test_constants_and_reads_are_ignored(self):
        self.assertEqual(self.find('DEMO = {"a": 1}\n@router.get("/x")\ndef g():\n    return DEMO["a"]\n'), [])
        self.assertEqual(self.find('cache = {}\n@router.get("/x")\ndef g(k):\n    return cache.get(k)\n'), [])


class ValidationAndResponseTests(unittest.TestCase):
    def test_raw_json_body(self):
        pys, _, routes = routes_of(py('@router.post("/x")\nasync def a(request):\n    d = await request.json()\n    save(d)'))
        self.assertEqual(len(ar.validation_findings(routes, "")), 1)

    def test_validated_bodies_are_fine(self):
        pys, _, routes = routes_of(py('@router.post("/x")\nasync def a(request):\n    d = Model.model_validate(await request.json())'))
        self.assertEqual(ar.validation_findings(routes, ""), [])

    def test_express_without_and_with_a_validator(self):
        s = js("router.post('/x', (req, res) => { save(req.body) })")
        _, _, routes = routes_of(s)
        self.assertEqual(len(ar.validation_findings(routes, s.text)), 1)
        self.assertEqual(ar.validation_findings(routes, s.text + " const { z } = require('zod')"), [])

    def find_rm(self, text):
        _, _, routes = routes_of(py(text))
        return ar.response_model_findings(routes)

    def test_a_row_returned_without_a_response_model(self):
        f = self.find_rm('@router.get("/me")\ndef me(db):\n    return db.execute("select * from users").fetchone()')
        self.assertEqual(titles(f), ["Route 'GET /me' has no response model"])

    def test_response_model_annotation_204_and_delete_are_fine(self):
        self.assertEqual(self.find_rm('@router.get("/me", response_model=Out)\ndef me(db):\n    return db.execute("select 1").fetchone()'), [])
        self.assertEqual(self.find_rm('@router.get("/me")\ndef me(db) -> Out:\n    return db.execute("select 1").fetchone()'), [])
        self.assertEqual(self.find_rm('@router.post("/x", status_code=204)\ndef x(db):\n    return db.execute("select 1").fetchone()'), [])
        self.assertEqual(self.find_rm('@router.delete("/x")\ndef x(db):\n    return db.execute("select 1").fetchone()'), [])


class NPlusOneTests(unittest.TestCase):
    def find(self, text, in_route_file=True):
        s = py(text)
        return ar.n_plus_one_findings([s], {s.path} if in_route_file else set())

    def test_a_select_inside_a_loop(self):
        text = 'def render(db, ids):\n    out = []\n    for i in ids:\n        out.append(db.execute("select * from t where id = %s", (i,)).fetchone())\n    return out\n'
        f = self.find(text)
        self.assertEqual(titles(f), ["Query inside a loop in 'render' (possible N+1)"])
        self.assertEqual(sev(f), ["medium"])

    def test_a_select_inside_a_comprehension(self):
        self.assertEqual(len(self.find('def r(db, ids):\n    return [db.execute("select 1 from t where id = %s", (i,)).fetchone() for i in ids]\n')), 1)

    def test_writes_in_a_loop_and_queries_outside_loops_are_not_flagged(self):
        self.assertEqual(self.find('def r(db, rows):\n    for x in rows:\n        db.execute("insert into t values (%s)", (x,))\n'), [])
        self.assertEqual(self.find('def r(db):\n    rows = db.execute("select * from t").fetchall()\n    for x in rows:\n        print(x)\n'), [])

    def test_files_without_routes_are_left_alone(self):
        text = 'def job(db, ids):\n    for i in ids:\n        db.execute("select 1 from t where id = %s", (i,)).fetchone()\n'
        self.assertEqual(self.find(text, in_route_file=False), [])


class WholeCheckTests(unittest.TestCase):
    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "api.py").write_text(
                'router = APIRouter(prefix="/studio")\n'
                '@router.post("/webhooks/pay")\nasync def hook(request):\n    pass\n'
                '@router.get("/clients", response_model=list[C])\ndef l(coach_id: str, db):\n    return db.execute("select 1").fetchall()\n')
            got = titles(ar.run(Config(source_dir=d), None))
            self.assertIn("Webhook route 'POST /studio/webhooks/pay' does not verify a signature", got)
            self.assertIn("Route 'GET /studio/clients' takes 'coach_id' from the client", got)
            self.assertIn("1 list route(s) have no paging or limit", got)

    def test_not_applicable_without_routes(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(Skipped) as cm:
            (Path(d) / "lib.py").write_text("x = 1")
            ar.run(Config(source_dir=d), None)
        self.assertFalse(cm.exception.applicable)

    def test_a_syntax_error_in_one_file_does_not_stop_the_rest(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "broken.py").write_text("def (:")
            (Path(d) / "ok.py").write_text('@router.post("/webhooks/x")\nasync def h(r): pass\n')
            self.assertEqual(len(ar.run(Config(source_dir=d), None)), 1)


if __name__ == "__main__":
    unittest.main()
