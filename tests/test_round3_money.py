"""Round 3: money correctness (duplicate submits, padded counters, money types, deleted money rows)."""
import ast
import tempfile
import unittest
from pathlib import Path

from guard import pyscan
from guard.checks import money
from guard.config import Config
from guard.coverage import Skipped


def titles(fs):
    return [f.title for f in fs]


def sev(fs):
    return [f.severity for f in fs]


def src(text, path="app/routes.py"):
    return pyscan.Source(path, text, ast.parse(text))


def route_findings(text, corpus="", js=()):
    return money.route_findings([src(text)], list(js), corpus or text)


class RoutePrefixTests(unittest.TestCase):
    def test_router_prefix_is_part_of_the_path(self):
        s = src('router = APIRouter(prefix="/clients/{client_id}")\n@router.post("/payments")\ndef add(client_id): pass\n@app.get("/health")\ndef h(): pass')
        self.assertEqual([r.key for r in pyscan.python_routes(s)], ["POST /clients/{client_id}/payments", "GET /health"])


class DuplicateSubmitTests(unittest.TestCase):
    UNSAFE = '''
@router.post("/payments")
def add_payment(client_id, body, db):
    return db.execute("insert into payments (client_id, amount_paise) values (%s, %s) returning *", (client_id, body.amount)).fetchone()
'''

    def test_a_money_route_with_no_protection_is_reported(self):
        f = route_findings(self.UNSAFE)
        self.assertEqual(titles(f), ["Money route 'POST /payments' has no duplicate-submit protection"])
        self.assertEqual(sev(f), ["high"])  # a payment route, and the project never mentions idempotency
        self.assertIn("Five identical simultaneous requests", f[0].detail)

    def test_severity_drops_to_medium_when_the_project_uses_idempotency_elsewhere(self):
        f = money.route_findings([src(self.UNSAFE)], [], "headers: Idempotency-Key is used on /orders")
        self.assertEqual(sev(f), ["medium"])

    def test_each_kind_of_protection_is_recognised(self):
        for guard_line in ("db.execute('select * from memberships where id = %s for update', (m,))",
                           "key = request.headers['Idempotency-Key']", "# on conflict (request_id) do nothing",
                           "if already_paid(x): raise HTTPException(409)", "caught = (UniqueViolation, IntegrityError)",
                           "with advisory_lock(client_id): pass"):
            text = f'@router.post("/payments")\ndef add(client_id, db):\n    {guard_line}\n    db.execute("insert into payments values (1)")\n'
            self.assertEqual(route_findings(text), [], guard_line)

    def test_protection_inside_a_helper_counts(self):
        text = '''
def record(db, c):
    db.execute("select 1 from memberships where id = %s for update", (c,))
    db.execute("insert into payments values (1)")
@router.post("/payments")
def add(db, c):
    return record(db, c)
'''
        self.assertEqual(route_findings(text), [])

    def test_a_route_that_does_not_write_money_is_ignored(self):
        text = '@router.post("/payments/preview")\ndef preview(db):\n    return db.execute("select sum(amount) from payments").fetchall()\n'
        self.assertEqual(route_findings(text), [])

    def test_reads_deletes_and_non_money_routes_are_ignored(self):
        self.assertEqual(route_findings('@router.get("/payments")\ndef l(db): return db.execute("insert into payments values (1)")'), [])
        self.assertEqual(route_findings('@router.delete("/payments/{id}")\ndef d(db): db.execute("insert into payments values (1)")'), [])
        self.assertEqual(route_findings('@router.post("/notes")\ndef n(db): db.execute("insert into notes values (1)")'), [])

    def test_an_idempotency_parameter_counts(self):
        text = '@router.post("/payments")\ndef add(db, idempotency_key: str = Header(...)):\n    db.execute("insert into payments values (1)")\n'
        self.assertEqual(route_findings(text), [])

    def test_express_routes_are_read_too(self):
        js = pyscan.Source("pay.js", "router.post('/charge', async (req, res) => { await db.query('insert into payments (a) values ($1)', [req.body.a]); res.send('ok') })")
        self.assertEqual(len(money.route_findings([], [js], js.text)), 1)
        ok = pyscan.Source("pay.js", "router.post('/charge', async (req, res) => { const key = req.headers['idempotency-key']; await db.query('insert into payments (a) values ($1) on conflict (key) do nothing'); })")
        self.assertEqual(money.route_findings([], [ok], ok.text), [])


class PaddedCounterTests(unittest.TestCase):
    def find(self, text, path="m.sql"):
        return money.counter_findings([(path, text)])

    def test_lpad_truncation_is_high_for_a_counter(self):
        f = self.find("select 'R-' || lpad(n::text, 4, '0') as receipt_no from seq;")
        self.assertEqual((sev(f), titles(f)), (["high"], ["lpad() to width 4 truncates longer values"]))
        self.assertIn("'1000'", f[0].detail)          # the 10,000th receipt becomes 1000
        self.assertIn("10,000", f[0].detail)

    def test_lpad_of_something_else_is_medium(self):
        self.assertEqual(sev(self.find("select lpad(name, 10, ' ') from t")), ["medium"])

    def test_lpad_is_found_in_application_strings_and_across_lines(self):
        self.assertEqual(len(self.find('q = "select lpad(\\n nextval(\'s\')::text, 6, \'0\')"', "app.py")), 1)

    def test_python_and_js_padding_is_low_and_only_for_identifiers(self):
        self.assertEqual(sev(self.find('receipt_no = f"R-{n:04d}"', "a.py")), ["low"])
        self.assertEqual(sev(self.find('invoice_number = str(n).zfill(5)', "a.py")), ["low"])
        self.assertEqual(sev(self.find("const receiptNo = String(n).padStart(4, '0')", "a.js")), ["low"])
        self.assertEqual(self.find('day = f"{d:02d}"', "a.py"), [])  # a date, not an identifier

    def test_tests_are_ignored(self):
        self.assertEqual(self.find("select lpad(n::text, 4, '0')", "tests/test_x.sql"), [])


class MoneyTypeTests(unittest.TestCase):
    def cols(self, sql):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "m.sql").write_text(sql)
            return money.column_findings(d, [])

    def test_float_money_is_high(self):
        f = self.cols("create table p (id int, amount real, total_price double precision, balance float8, fee money);")
        self.assertEqual(sorted(sev(f)), ["high"] * 4)

    def test_integer_minor_units_and_non_money_floats_are_fine(self):
        self.assertEqual(self.cols("create table p (amount_paise bigint, weight_kg real, discount_pct real, paid_on date, amount_count int);"), [])

    def test_a_paise_column_that_is_not_an_integer(self):
        f = self.cols("create table p (amount_paise numeric(12,2), price_cents text);")
        self.assertEqual(sev(f), ["medium", "medium"])

    def test_float_money_in_a_pydantic_model(self):
        s = src("class PayIn(BaseModel):\n    amount: float\n    weight_kg: float\n    discount_pct: float\n")
        f = money.column_findings(".", [s])
        self.assertEqual(titles(f), ["Money as float in a model: 'amount'"])


class RewriteTests(unittest.TestCase):
    def find(self, text, path="app/x.py"):
        return money.rewrite_findings([(path, text)])

    def test_deleting_money_rows(self):
        f = self.find('db.execute("delete from payments where id = %s", (i,))')
        self.assertEqual(titles(f), ["Money rows are deleted from 'payments'"])
        self.assertIn("credit note", f[0].fix)

    def test_editing_an_amount_in_place(self):
        f = self.find('db.execute("update payments set amount_paise = %s where id = %s")')
        self.assertEqual(titles(f), ["A money amount is edited in place in 'payments'"])

    def test_other_tables_seeds_and_tests_are_ignored(self):
        self.assertEqual(self.find('db.execute("delete from notes")'), [])
        self.assertEqual(self.find('db.execute("update payments set note = %s")'), [])
        self.assertEqual(self.find('delete from payments', "app/seed.py"), [])
        self.assertEqual(self.find('delete from payments', "tests/test_a.py"), [])


class WholeCheckTests(unittest.TestCase):
    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "api.py").write_text('router = APIRouter(prefix="/clients/{cid}")\n@router.post("/payments")\n'
                                            'def add(db):\n    db.execute("insert into payments values (1)")\n')
            (Path(d) / "m.sql").write_text("create table payments (id int, amount real);")
            found = money.run(Config(source_dir=d), None)
            got = titles(found)
            self.assertIn("Money route 'POST /clients/{cid}/payments' has no duplicate-submit protection", got)
            self.assertIn("Money stored as real: 'payments.amount'", got)

    def test_not_applicable_without_source(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(Skipped):
            money.run(Config(source_dir=d), None)


if __name__ == "__main__":
    unittest.main()
