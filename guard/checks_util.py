"""Small helpers shared by the check modules (kept outside guard/checks so they can be imported without circles)."""
from __future__ import annotations

import re

TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures|e2e|examples?|mocks?|stories)(/|$)|\.(test|spec|stories)\.[jt]sx?$|(^|/)(test_[^/]*|conftest)\.py$|_test\.py$", re.I)
ACCEPT = "If this is intended, record it under accepted_risks in guard.config.json with a reason and an owner."


def is_test(path: str) -> bool:
    return bool(TEST_PATH.search(path.replace("\\", "/")))
