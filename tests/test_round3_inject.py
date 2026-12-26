"""Round 3: injection and unsafe-execution patterns."""
import ast
import tempfile
import unittest
from pathlib import Path

from guard import pyscan
from guard.checks import code_injection as ci
from guard.config import Config
from guard.coverage import Skipped


def titles(fs):
    return [f.title for f in fs]


def sev(fs):
    return [f.severity for f in fs]


def py(text, path="app/x.py"):
    return pyscan.Source(path, text, ast.parse(text))


def js(text, path="s.js"):
    return pyscan.Source(path, text)


class SqlTests(unittest.TestCase):
    def find(self, text):
        return ci.sql_findings([py(text)])

    def test_a_request_value_in_an_f_string_is_high(self):
        f = self.find('def a(db, name):\n    return db.execute(f"select * from t where name = \'{name}\'").fetchall()')
        self.assertEqual((sev(f), titles(f)), (["high"], ["SQL is built by string formatting with a non-constant value"]))
        self.assertIn("name", f[0].detail)

    def test_percent_formatting_and_concatenation_are_high(self):
        self.assertEqual(sev(self.find('def a(db, n):\n    db.execute("select * from t where n = %s" % n)')), ["high"])
        self.assertEqual(sev(self.find('def a(db, n):\n    db.execute("select * from t where n = " + n)')), ["high"])
        self.assertEqual(sev(self.find('def a(db, n):\n    db.execute("select * from t where n = {}".format(n))')), ["high"])

    def test_a_variable_holding_the_query_is_followed(self):
        f = self.find('def a(db, n):\n    q = f"select * from t where n = {n}"\n    db.execute(q)')
        self.assertEqual(sev(f), ["high"])

    def test_bound_parameters_are_never_flagged(self):
        self.assertEqual(self.find('def a(db, n):\n    db.execute("select * from t where n = %s", (n,))'), [])
        self.assertEqual(self.find('def a(db, n):\n    db.execute("select * from t where n = %(n)s", {"n": n})'), [])

    def test_fixed_text_is_informational_only(self):
        text = 'COLUMNS = "id, name"\ndef a(db):\n    db.execute(f"select {COLUMNS} from t")\n'
        f = self.find(text)
        self.assertEqual((sev(f), titles(f)), (["info"], ["1 queries are built by formatting fixed text (reviewed pattern)"]))

    def test_a_where_built_from_appended_fixed_strings_is_recognised(self):
        text = '''
def a(db, status, q):
    where, params = [], {}
    if status:
        where.append("c.status = %(status)s")
        params["status"] = status
    if q:
        clause = "c.name ilike %(q)s"
        clause += " or c.phone like %(q)s"
        where.append(f"({clause})")
    cond = f"where {' and '.join(where)}" if where else ""
    return db.execute(f"select * from clients c {cond}", params).fetchall()
'''
        self.assertEqual(sev(self.find(text)), ["info"])

    def test_one_unsafe_append_spoils_the_where(self):
        text = 'def a(db, q):\n    where = []\n    where.append(f"name = \'{q}\'")\n    db.execute(f"select 1 where {\' and \'.join(where)}")\n'
        self.assertEqual(sev(self.find(text)), ["high"])

    def test_loop_variables_over_fixed_lists_are_fine_over_parameters_they_are_not(self):
        self.assertEqual(sev(self.find('def a(db):\n    for t in ["a", "b"]:\n        db.execute(f"select count(*) from {t}")')), ["info"])
        # a table name from a caller reads as an identifier: "confirm it is fixed" (medium); an arbitrary value is high
        self.assertEqual(sev(self.find('def a(db, tables):\n    for t in tables:\n        db.execute(f"select count(*) from {t}")')), ["medium"])
        self.assertEqual(sev(self.find('def a(db, rows):\n    for t in rows:\n        db.execute(f"select count(*) from {t}")')), ["high"])

    def test_psycopg_composition_is_safe(self):
        text = '''
from psycopg import sql
def a(db, table, cols):
    q = sql.SQL("insert into {t} ({c}) values ({v})").format(
        t=sql.Identifier(table), c=sql.SQL(", ").join(map(sql.Identifier, cols)), v=sql.SQL(", ").join(sql.Placeholder() * len(cols)))
    db.execute(q, [1])
'''
        self.assertEqual(self.find(text), [])

    def test_identifier_like_names_are_medium_not_high(self):
        f = self.find('def a(db, data):\n    cols = ["id", *data]\n    db.execute(f"insert into t ({\', \'.join(cols)}) values (1)")')
        self.assertEqual(sev(f), ["medium"])
        self.assertIn("Identifiers", f[0].title)

    def test_text_and_raw_wrappers_are_checked(self):
        self.assertEqual(sev(self.find('def a(s, n):\n    s.execute(text(f"select {n}"))')), ["high"])

    def test_express_template_literals(self):
        f = ci.js_findings([js("db.query(`select * from t where id = ${req.params.id}`)")])
        self.assertEqual(sev(f), ["high"])
        self.assertEqual(ci.js_findings([js("db.query('select * from t where id = $1', [id])")]), [])
        self.assertEqual(ci.js_findings([js("db.query(`select * from ${TABLE}`)")]), [])
        self.assertEqual(sev(ci.js_findings([js("db.query('select * from t where id = ' + id)")])), ["high"])


class ExecTests(unittest.TestCase):
    def find(self, text):
        return ci.exec_findings([py(text)])

    def test_shell_and_eval_with_variable_input(self):
        self.assertEqual(sev(self.find('import os\ndef a(x):\n    os.system("ls " + x)')), ["high"])
        self.assertEqual(sev(self.find('import subprocess\ndef a(x):\n    subprocess.run(f"ls {x}", shell=True)')), ["high"])
        self.assertEqual(sev(self.find('def a(x):\n    eval(x)')), ["high"])
        self.assertEqual(sev(self.find('def a(x):\n    exec(x)')), ["high"])

    def test_constants_and_argument_lists_are_fine(self):
        self.assertEqual(self.find('import os, subprocess\ndef a(x):\n    os.system("ls")\n    subprocess.run(["ls", x])\n    eval("1+1")'), [])

    def test_template_injection(self):
        f = self.find('def a(t):\n    return render_template_string(t)')
        self.assertEqual(titles(f), ["Server-side template injection: a template is built from variable text"])
        self.assertEqual(self.find('def a():\n    return render_template_string("<p>hi</p>")'), [])
        self.assertEqual(len(self.find('from jinja2 import Template\ndef a(t):\n    return Template(t).render()')), 1)
        self.assertEqual(self.find('from string import Template\ndef a(t):\n    return Template(t).substitute()'), [])

    def test_unsafe_deserialization(self):
        for code in ("pickle.loads(b)", "pickle.load(f)", "marshal.loads(b)", "yaml.load(s)", "yaml.unsafe_load(s)", "jsonpickle.decode(s)"):
            self.assertEqual(sev(self.find(f"def a(b, f, s):\n    {code}")), ["high"], code)
        for ok in ("yaml.safe_load(s)", "yaml.load(s, Loader=yaml.SafeLoader)", "yaml.load(s, yaml.SafeLoader)", "json.loads(s)"):
            self.assertEqual(self.find(f"def a(s):\n    {ok}"), [], ok)

    def test_javascript_exec_eval_and_templates(self):
        for code in ("exec(`ls ${dir}`)", "execSync('ls ' + dir)", "eval(userCode)", "new Function(body)", "ejs.render(req.body.t)",
                     "Handlebars.compile(tpl)", "_.template(text)"):
            self.assertTrue(ci.js_findings([js(code)]), code)
        for ok in ("exec('ls')", "eval('1')", "ejs.render('<%= x %>', data)", "ejs.renderFile(path, data)"):
            self.assertEqual(ci.js_findings([js(ok)]), [], ok)


class XxeTests(unittest.TestCase):
    def find(self, text):
        return ci.xxe_findings([py(text)], [], text)

    def test_lxml_without_disabling_entities(self):
        f = self.find("from lxml import etree\ndef a(x):\n    return etree.fromstring(x)")
        self.assertEqual((sev(f), len(f)), (["medium"], 1))
        self.assertEqual(self.find("from lxml import etree\np = etree.XMLParser(resolve_entities=False)\ndef a(x):\n    return etree.fromstring(x, p)"), [])

    def test_standard_library_parsers_are_low_unless_defusedxml_is_used(self):
        f = self.find("import xml.etree.ElementTree as ET\ndef a(x):\n    return ET.fromstring(x)")
        self.assertEqual(sev(f), ["low"])
        self.assertEqual(self.find("import defusedxml\nimport xml.etree.ElementTree as ET\ndef a(x):\n    return ET.fromstring(x)"), [])

    def test_libxmljs_noent(self):
        f = ci.xxe_findings([], [js("libxmljs.parseXml(xml, { noent: true })")], "")
        self.assertEqual(sev(f), ["high"])
        self.assertEqual(ci.xxe_findings([], [js("libxmljs.parseXml(xml)")], ""), [])

    def test_no_xml_no_findings(self):
        self.assertEqual(self.find("def a(): return 1"), [])


class RedosTests(unittest.TestCase):
    def test_the_classic_shapes_are_flagged(self):
        for pat in (r"(a+)+", r"(\w+\s?)+$", r"(.*a){10,}x", r"(x+x+)+y", r"(.*)*", r"([a-z]+\.)+"):
            self.assertTrue(ci.redos_risk(pat), pat)

    def test_linear_patterns_are_not(self):
        for pat in (r"(?:\n(?!x).*)*", r"(?:,\s*[^,]+)*", r"(a|b)+", r"\d+(\.\d+)?", r"([A-Z][a-z]+ )?", r"(?:\s+\w+)?", r"^[a-z0-9._-]+@[a-z0-9.-]+$"):
            self.assertIsNone(ci.redos_risk(pat), pat)

    def test_escaped_parens_and_classes_do_not_confuse_it(self):
        self.assertIsNone(ci.redos_risk(r"\(a+\)+"))
        self.assertIsNone(ci.redos_risk(r"[(a+)]+"))

    def test_python_and_javascript_patterns_are_found(self):
        f = ci.redos_findings([py('import re\nR = re.compile(r"(a+)+$")')], [])
        self.assertEqual((sev(f), len(f)), (["medium"], 1))
        f = ci.redos_findings([], [js("const re = /^(\\w+\\s?)+$/;")])
        self.assertEqual(len(f), 1)
        self.assertEqual(ci.redos_findings([py('import re\nR = re.compile(r"^[a-z]+$")')], []), [])

    def test_a_pattern_built_from_request_data(self):
        f = ci.redos_findings([py("import re\ndef a(request):\n    return re.compile(request.args['q'])")], [])
        self.assertEqual(titles(f), ["A regular expression is built from request data"])
        self.assertEqual(ci.redos_findings([py("import re\ndef a(request):\n    return re.compile(re.escape(request.args['q']))")], []), [])


class PollutionTests(unittest.TestCase):
    def test_lodash_merge_with_request_data(self):
        f = ci.pollution_findings([js("_.merge(config, req.body)")], ".")
        self.assertEqual((sev(f), len(f)), (["medium"], 1))
        self.assertEqual(ci.pollution_findings([js("_.merge(a, b)")], "."), [])

    def test_a_home_made_merge_without_a_guard(self):
        bad = "function deepMerge(target, source) { for (const key in source) { target[key] = source[key]; } return target; }"
        good = "function deepMerge(target, source) { for (const key in source) { if (key === '__proto__') continue; target[key] = source[key]; } }"
        self.assertEqual(len(ci.pollution_findings([js(bad)], ".")), 1)
        self.assertEqual(ci.pollution_findings([js(good)], "."), [])

    def test_old_lodash_in_package_json(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "package.json").write_text('{"dependencies": {"lodash": "^4.17.15"}}')
            self.assertEqual(titles(ci.pollution_findings([], d)), ["lodash older than 4.17.21 (prototype-pollution fixes)"])
            (Path(d) / "package.json").write_text('{"dependencies": {"lodash": "^4.17.21"}}')
            self.assertEqual(ci.pollution_findings([], d), [])


class WholeCheckTests(unittest.TestCase):
    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.py").write_text('import os, re\ndef a(db, n, x):\n    db.execute(f"select {n}")\n    os.system("ls " + x)\n    re.compile(r"(a+)+")\n')
            got = titles(ci.run(Config(source_dir=d), None))
            self.assertIn("SQL is built by string formatting with a non-constant value", got)
            self.assertIn("Command injection risk: os.system() with a built command", got)
            self.assertTrue(any("ReDoS" in t for t in got))

    def test_not_applicable_without_code(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(Skipped) as cm:
            ci.run(Config(source_dir=d), None)
        self.assertFalse(cm.exception.applicable)


if __name__ == "__main__":
    unittest.main()
