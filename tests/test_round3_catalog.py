import unittest

from guard import assets, catalog, readiness
from guard.checks import ALL_CHECKS, OFFLINE_OK
from guard.coverage import TOOLS
from guard.explain import DOCS


class CatalogTests(unittest.TestCase):
    def test_every_named_check_and_manual_item_exists(self):
        known = set(ALL_CHECKS) | set(TOOLS) | {"pip-audit", "npm"}
        for area, item, checks, manual, how in catalog.CATALOG:
            for c in checks:
                self.assertIn(c, known, item)
            for m in manual:
                self.assertIn(m, readiness.ITEMS, item)

    def test_every_new_check_appears_in_the_catalog_and_is_explained(self):
        used = {c for _, _, checks, _, _ in catalog.CATALOG for c in checks}
        for name in ALL_CHECKS:
            self.assertIn(name, DOCS)
        for name in ("db_schema", "money", "api_routes", "code_injection", "crypto_hygiene", "web_safety", "legal_a11y", "repo_hygiene",
                     "import_rules", "duplicate_submit", "route_sweep", "performance", "bundle_secrets", "host_headers", "https_redirect", "response_leaks", "webhooks"):
            self.assertIn(name, used)

    def test_static_checks_work_without_a_network(self):
        for name in ("db_schema", "money", "api_routes", "code_injection", "crypto_hygiene", "web_safety", "legal_a11y", "repo_hygiene", "import_rules"):
            self.assertIn(name, OFFLINE_OK)
        for name in ("duplicate_submit", "route_sweep", "performance", "bundle_secrets", "webhooks"):
            self.assertNotIn(name, OFFLINE_OK)

    def test_the_command_tells_the_agent_to_report_first_and_never_apply_migrations(self):
        text = assets.COMMAND_MD
        for phrase in ("report first, then fix", "never apply a migration", "Never commit, push", "Never ask me for a secret"):
            self.assertIn(phrase, text)
        self.assertIn("Never apply a database migration", assets.RULES_MD)


if __name__ == "__main__":
    unittest.main()
