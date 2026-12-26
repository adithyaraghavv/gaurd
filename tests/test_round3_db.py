"""Round 3: database schema checks (foreign-key indexes, anon coverage, RLS policies, identities, sensitive columns)."""
import tempfile
import unittest
from pathlib import Path

from guard.checks import db_schema
from guard.config import Config
from guard.coverage import Skipped
from guard.sqlscan import parse_create_table, split_statements


def stmts(sql, path="supabase/migrations/1.sql"):
    return [(path, s) for s in split_statements(sql)]


def titles(fs):
    return [f.title for f in fs]


def sev(fs):
    return [f.severity for f in fs]


class ParserTests(unittest.TestCase):
    def test_columns_keys_and_references(self):
        t = parse_create_table("""create table public.payments (
            id uuid primary key, membership_id uuid references memberships(id), amount integer not null check (amount <> 0),
            email citext unique, unique (a, b), constraint fk foreign key (c, d) references x(c, d))""")
        self.assertEqual((t["name"], t["schema"], t["primary_key"]), ("payments", "public", ["id"]))
        self.assertEqual([c["name"] for c in t["columns"]], ["id", "membership_id", "amount", "email"])
        self.assertEqual(t["columns"][3]["type"], "citext")
        self.assertIn(["email"], t["uniques"])
        self.assertIn(["a", "b"], t["uniques"])
        self.assertEqual([fk["columns"] for fk in t["foreign_keys"]], [["membership_id"], ["c", "d"]])

    def test_not_a_create_table(self):
        self.assertIsNone(parse_create_table("insert into t values (1)"))


class ForeignKeyIndexTests(unittest.TestCase):
    def run_fk(self, sql, corpus=""):
        st = stmts(sql)
        return db_schema.foreign_key_findings(db_schema.schema(st), corpus)

    BASE = ("create table memberships (id uuid primary key);"
            "create table payments (id uuid primary key, membership_id uuid references memberships(id));")

    def test_unindexed_foreign_key_is_reported(self):
        f = self.run_fk(self.BASE)
        self.assertEqual(titles(f), ["Foreign key 'payments.membership_id' has no index"])
        self.assertEqual(sev(f), ["low"])

    def test_it_is_medium_when_the_column_is_used_in_a_join_or_sum(self):
        corpus = "select sum(p.amount) from payments p join memberships m on m.id = p.membership_id"
        self.assertEqual(sev(self.run_fk(self.BASE, corpus)), ["medium"])

    def test_an_index_fixes_it_including_one_added_later_and_with_ordering_words(self):
        for idx in ("create index on payments (membership_id);", "create index idx on public.payments using btree (membership_id desc);",
                    "create index concurrently if not exists i on payments (membership_id, id);"):
            self.assertEqual(self.run_fk(self.BASE + idx), [], idx)

    def test_primary_key_or_unique_leading_column_counts(self):
        self.assertEqual(self.run_fk("create table a (id int primary key);create table b (a_id int references a(id), n int, primary key (a_id, n));"), [])
        self.assertEqual(self.run_fk("create table a (id int primary key);create table b (a_id int references a(id), unique (a_id));"), [])

    def test_only_the_leading_column_of_a_composite_index_helps(self):
        sql = self.BASE + "create index on payments (id, membership_id);"
        self.assertEqual(len(self.run_fk(sql)), 1)

    def test_composite_foreign_keys_need_an_index_that_starts_with_the_first_column(self):
        base = "create table a (x int, y int, primary key (x, y)); create table b (x int, y int, foreign key (x, y) references a(x, y));"
        self.assertEqual(len(self.run_fk(base)), 1)
        self.assertEqual(self.run_fk(base + "create index on b (x, y);"), [])
        self.assertEqual(self.run_fk(base + "create index on b (x);"), [])         # serves lookups by the child column
        self.assertEqual(self.run_fk(base + "create index on b (x, created);"), [])
        self.assertEqual(self.run_fk(base + "create index on b (y, x, created);"), [])  # tenant-first order is fine too
        self.assertEqual(len(self.run_fk(base + "create index on b (y);")), 1)     # must include the key's first column
        self.assertEqual(len(self.run_fk(base + "create index on b (y, created, x);")), 1)  # x is not in the leading run

    def test_alter_table_add_column_and_add_constraint_are_followed(self):
        sql = ("create table a (id int primary key); create table b (id int primary key);"
               "alter table b add column a_id int references a(id);")
        self.assertEqual(titles(self.run_fk(sql)), ["Foreign key 'b.a_id' has no index"])
        sql2 = ("create table a (id int primary key); create table b (id int primary key, a_id int);"
                "alter table b add constraint fk foreign key (a_id) references a(id);")
        self.assertEqual(titles(self.run_fk(sql2)), ["Foreign key 'b.a_id' has no index"])

    def test_a_partial_index_does_not_cover_a_foreign_key(self):
        sql = self.BASE + "create unique index on payments (membership_id) where membership_id is not null;"
        self.assertEqual(len(self.run_fk(sql)), 1)

    def test_two_keys_starting_with_the_same_column_are_one_finding(self):
        sql = ("create table m (id int, c int, primary key (id, c)); create table p (id int primary key, mid int, c int, "
               "foreign key (mid, c) references m(id, c), foreign key (mid) references m2(id));")
        self.assertEqual(len(self.run_fk(sql)), 1)

    def test_the_tenant_first_index_pattern_of_a_multi_tenant_app_is_fine(self):
        sql = ("create table clients (id uuid, coach_id uuid, primary key (id, coach_id));"
               "create table payments (id uuid primary key, coach_id uuid, client_id uuid, foreign key (client_id, coach_id) references clients(id, coach_id));"
               "create index payments_client_paid on payments (coach_id, client_id, paid_on);")
        self.assertEqual(self.run_fk(sql), [])

    def test_tables_in_other_schemas_are_ignored(self):
        self.assertEqual(self.run_fk("create table auth.t (id int primary key, u int references x(id));"), [])


class AnonCoverageTests(unittest.TestCase):
    def cover(self, sql):
        st = stmts(sql)
        return titles(db_schema.anon_coverage_findings(st, db_schema.schema(st)))

    T = "create table {n} (id int primary key);"

    def test_a_table_created_after_a_blanket_revoke_is_not_covered(self):
        sql = self.T.format(n="a") + "revoke all on all tables in schema public from anon;" + self.T.format(n="b")
        self.assertEqual(self.cover(sql), ["Table 'b' may be reachable by the signed-out role"])

    def test_default_privileges_cover_later_tables_only(self):
        sql = (self.T.format(n="a") + "alter default privileges in schema public revoke all on tables from anon;" + self.T.format(n="b"))
        self.assertEqual(self.cover(sql), ["Table 'a' may be reachable by the signed-out role"])

    def test_a_per_table_revoke_covers_it_whenever_it_runs(self):
        sql = self.T.format(n="a") + self.T.format(n="b") + "revoke all on a, b from anon;"
        self.assertEqual(self.cover(sql), [])
        self.assertEqual(self.cover(self.T.format(n="a") + "revoke all on table public.a from anon, authenticated;"), [])

    def test_revoking_from_other_roles_does_not_count(self):
        self.assertEqual(len(self.cover(self.T.format(n="a") + "revoke all on a from authenticated;")), 1)

    def test_a_do_loop_that_revokes_acts_as_a_blanket(self):
        loop = "do $$ declare t text; begin for t in select tablename from pg_tables loop execute format('revoke all on %I from anon', t); end loop; end $$;"
        self.assertEqual(self.cover(self.T.format(n="a") + loop), [])
        self.assertEqual(len(self.cover(self.T.format(n="a") + loop + self.T.format(n="late"))), 1)

    def test_projects_without_an_anon_role_are_left_alone(self):
        st = stmts(self.T.format(n="a"), path="db/1.sql")
        self.assertEqual(db_schema.anon_coverage_findings(st, db_schema.schema(st)), [])

    def test_the_finding_explains_truncate(self):
        st = stmts(self.T.format(n="a") + "revoke all on all tables in schema public from anon;" + self.T.format(n="b"))
        f = db_schema.anon_coverage_findings(st, db_schema.schema(st))[0]
        self.assertIn("TRUNCATE", f.detail)
        self.assertIn("ALTER DEFAULT PRIVILEGES", f.fix)


class RlsPolicyTests(unittest.TestCase):
    def find(self, sql):
        st = stmts(sql)
        return titles(db_schema.rls_policy_findings(st, db_schema.schema(st)))

    def test_rls_without_a_policy(self):
        sql = "create table a (id int); alter table a enable row level security;"
        self.assertEqual(self.find(sql), ["Table 'a' has row-level security but no policy"])

    def test_any_policy_including_deny_all_is_enough(self):
        sql = "create table a (id int); alter table a enable row level security; create policy p on a for all using (false);"
        self.assertEqual(self.find(sql), [])

    def test_loop_created_policies_count(self):
        sql = ("create table a (id int); alter table a enable row level security;"
               "do $$ declare t text; begin foreach t in array array['a'] loop execute format('create policy %I on public.%I for all using (true)', t || '_p', t); end loop; end $$;")
        self.assertEqual(self.find(sql), [])

    def test_tables_without_rls_are_not_this_rule(self):
        self.assertEqual(self.find("create table a (id int);"), [])


class IdentityTests(unittest.TestCase):
    def find(self, sql):
        return titles(db_schema.identity_findings(db_schema.schema(stmts(sql))))

    def test_plain_unique_email_is_case_sensitive(self):
        self.assertEqual(self.find("create table u (id int primary key, email text unique);"), ["Unique 'u.email' is case-sensitive"])
        self.assertEqual(self.find("create table u (id int, email text, unique (email));"), ["Unique 'u.email' is case-sensitive"])

    def test_citext_or_a_lower_index_is_fine(self):
        self.assertEqual(self.find("create table u (id int, email citext unique);"), [])
        self.assertEqual(self.find("create table u (id int, email text); create unique index on u (lower(email));"), [])

    def test_a_unique_index_on_the_raw_column_is_still_case_sensitive(self):
        self.assertEqual(len(self.find("create table u (id int, username text); create unique index on u (username);")), 1)

    def test_non_identity_columns_are_ignored(self):
        self.assertEqual(self.find("create table u (id int, code text unique);"), [])


class SensitiveColumnTests(unittest.TestCase):
    def find(self, sql, corpus=""):
        return db_schema.pii_findings(db_schema.schema(stmts(sql)), corpus)

    def test_card_data_is_critical_but_last4_and_tokens_are_fine(self):
        f = self.find("create table p (id int, card_number text, cvv text);")
        self.assertEqual(sev(f), ["critical"])
        self.assertEqual(self.find("create table p (id int, card_last4 text, card_token text, card_brand text);"), [])

    def test_a_column_named_password_is_flagged_but_password_hash_is_not(self):
        self.assertEqual(sev(self.find("create table u (id int, password text);")), ["high"])
        self.assertEqual(self.find("create table u (id int, password_hash text);"), [])

    def test_ids_and_health_data_are_medium_and_lower_when_encryption_exists(self):
        sql = "create table c (id int, aadhaar_no text, injury_flags text[]);"
        f = self.find(sql)
        self.assertEqual(sorted(sev(f)), ["medium", "medium"])
        enc = self.find(sql, "select pgp_sym_encrypt(x, k)")
        self.assertEqual(sorted(sev(enc)), ["low", "low"])
        self.assertIn("Encryption code exists", enc[0].detail)

    def test_date_of_birth_mentions_age_consent(self):
        f = self.find("create table c (id int, dob date);")
        self.assertEqual(sev(f), ["low"])
        self.assertIn("age", f[0].detail)

    def test_findings_are_grouped_per_table_and_kind(self):
        f = self.find("create table c (id int, aadhaar_no text, passport_no text);")
        self.assertEqual(len(f), 1)
        self.assertIn("aadhaar_no, passport_no", f[0].title)


class WholeCheckTests(unittest.TestCase):
    def test_end_to_end_over_a_temp_project(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d) / "supabase" / "migrations"
            m.mkdir(parents=True)
            (m / "0001.sql").write_text("create table memberships (id uuid primary key);"
                                        "create table payments (id uuid primary key, membership_id uuid references memberships(id), card_number text);")
            (m / "0002.sql").write_text("revoke all on all tables in schema public from anon; create table later (id int primary key);")
            (Path(d) / "app.py").write_text("q = 'select sum(amount) from payments p join memberships m on p.membership_id = m.id'")
            found = db_schema.run(Config(source_dir=d), None)
            got = titles(found)
            self.assertIn("Foreign key 'payments.membership_id' has no index", got)
            self.assertIn("Card data column in 'payments': card_number", got)
            self.assertIn("Table 'later' may be reachable by the signed-out role", got)
            self.assertEqual(next(f for f in found if "membership_id" in f.title).severity, "medium")  # used in app.py

    def test_not_applicable_without_sql(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(Skipped) as cm:
            db_schema.run(Config(source_dir=d), None)
        self.assertFalse(cm.exception.applicable)


if __name__ == "__main__":
    unittest.main()
