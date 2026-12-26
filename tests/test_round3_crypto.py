"""Round 3: cryptography and authentication mistakes."""
import ast
import tempfile
import unittest
from pathlib import Path

from guard import pyscan
from guard.checks import crypto_hygiene as ch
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


class HashRandomTests(unittest.TestCase):
    def find(self, text):
        return ch.hash_random_findings([py(text)])

    def test_md5_sha1_and_fast_hashes_on_passwords(self):
        self.assertEqual(sev(self.find("import hashlib\ndef h(password):\n    return hashlib.md5(password.encode()).hexdigest()")), ["high"])
        self.assertEqual(sev(self.find("import hashlib\ndef h(x):\n    return hashlib.sha1(x).hexdigest()")), ["medium"])
        self.assertEqual(sev(self.find("import hashlib\ndef h(password):\n    return hashlib.sha256(password.encode()).hexdigest()")), ["high"])

    def test_sha256_for_integrity_and_slow_hashes_are_fine(self):
        self.assertEqual(self.find("import hashlib\ndef h(data):\n    return hashlib.sha256(data).hexdigest()"), [])
        self.assertEqual(self.find("import hashlib\ndef h(password, salt):\n    return hashlib.pbkdf2_hmac('sha256', password, salt, 600000)"), [])

    def test_random_for_tokens_is_high_but_dice_are_fine(self):
        self.assertEqual(sev(self.find("import random\ndef make_token():\n    return ''.join(random.choices('abc', k=32))")), ["high"])
        self.assertEqual(sev(self.find("import random\nreset_code = random.randint(100000, 999999)")), ["high"])
        self.assertEqual(self.find("import random\ndef roll():\n    return random.randint(1, 6)"), [])
        self.assertEqual(self.find("import secrets\ndef make_token():\n    return secrets.token_urlsafe(32)"), [])

    def test_deriving_a_key_from_a_server_secret_is_not_password_hashing(self):
        self.assertEqual(self.find("import hashlib\nclass S:\n    def __init__(self, secret):\n        self.k = hashlib.sha256(f'media:{secret}'.encode()).digest()"), [])

    def test_math_random_in_javascript(self):
        f = ch.run(Config(source_dir=self._dir({"a.js": "const sessionToken = Math.random().toString(36);"})), None)
        self.assertEqual(sev(f), ["high"])
        g = ch.run(Config(source_dir=self._dir({"a.js": "const dice = Math.floor(Math.random() * 6);"})), None)
        self.assertEqual(g, [])

    def _dir(self, files):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        for n, t in files.items():
            (Path(d.name) / n).write_text(t)
        return d.name

    def test_js_password_hashing(self):
        d = self._dir({"a.js": "const h = crypto.createHash('sha256').update(password).digest('hex');\nconst m = crypto.createHash('md5').update(x).digest();"})
        self.assertEqual(sorted(sev(ch.run(Config(source_dir=d), None))), ["high", "medium"])


class TimingTests(unittest.TestCase):
    def test_secrets_compared_with_equals(self):
        f = ch.timing_findings([py("def v(sig, expected_signature):\n    return sig == expected_signature")], [])
        self.assertEqual(sev(f), ["medium"])
        self.assertEqual(len(ch.timing_findings([py("def v(token, stored):\n    if token != stored:\n        raise X")], [])), 1)

    def test_constant_time_compare_and_ordinary_comparisons_are_fine(self):
        self.assertEqual(ch.timing_findings([py("def v(a, b):\n    return hmac.compare_digest(a, b)")], []), [])
        self.assertEqual(ch.timing_findings([py("def v(token):\n    return token is None or token == ''")], []), [])
        self.assertEqual(ch.timing_findings([py("def v(status, x):\n    return status == x")], []), [])
        self.assertEqual(ch.timing_findings([py("def v(token):\n    return len(token) == 32")], []), [])

    def test_two_configuration_values_compared_at_startup_are_not_a_timing_channel(self):
        text = "def create(settings):\n    if settings.jwt_secret == DEV_JWT_SECRET:\n        raise RuntimeError('default secret')"
        self.assertEqual(ch.timing_findings([py(text)], []), [])
        self.assertEqual(len(ch.timing_findings([py("def v(token, settings):\n    return token == settings.api_token")], [])), 1)

    def test_javascript(self):
        self.assertEqual(len(ch.timing_findings([], [js("if (req.headers.signature === expected) ok();")])), 1)
        self.assertEqual(ch.timing_findings([], [js("if (crypto.timingSafeEqual(a, b)) ok(); const t = token === null;")]), [])


class JwtTests(unittest.TestCase):
    def find(self, text):
        return ch.jwt_findings([py(text)], [])

    def test_verification_off_none_and_missing_algorithms(self):
        self.assertEqual(sev(self.find("import jwt\ndef a(t):\n    return jwt.decode(t, verify=False)")), ["high"])
        self.assertEqual(sev(self.find("import jwt\ndef a(t):\n    return jwt.decode(t, options={'verify_signature': False})")), ["high"])
        self.assertEqual(sev(self.find("import jwt\ndef a(t, k):\n    return jwt.decode(t, k, algorithms=['HS256', 'none'])")), ["high"])
        self.assertEqual(sev(self.find("import jwt\ndef a(t, k):\n    return jwt.decode(t, k)")), ["medium"])

    def test_algorithm_confusion(self):
        self.assertEqual(sev(self.find("import jwt\ndef a(t, k):\n    return jwt.decode(t, k, algorithms=['HS256', 'RS256'])")), ["high"])

    def test_a_pinned_algorithm_is_fine(self):
        self.assertEqual(self.find("import jwt\ndef a(t, k):\n    return jwt.decode(t, k, algorithms=['HS256'], audience='x')"), [])

    def test_algorithm_from_the_token_header_is_a_low_review_item(self):
        text = "import jwt\ndef a(t, k):\n    alg = jwt.get_unverified_header(t)['alg']\n    return jwt.decode(t, k, algorithms=[alg])"
        f = self.find(text)
        self.assertEqual((sev(f), titles(f)), (["low"], ["JWT algorithm is taken from the token's own header"]))

    def test_jsonwebtoken(self):
        for code, expected in (("jwt.decode(token)", 1), ("jwt.verify(token, secret)", 1), ("jwt.verify(token, secret, { algorithms: ['HS256'] })", 0),
                               ("jwt.verify(token, secret, { algorithms: ['none'] })", 1)):
            self.assertGreaterEqual(len(ch.jwt_findings([], [js(code)])), expected, code)
        self.assertEqual(ch.jwt_findings([], [js("jwt.verify(token, secret, { algorithms: ['HS256'] })")]), [])


class MiscTests(unittest.TestCase):
    def find(self, text, path="a.py"):
        s = py(text, path) if path.endswith(".py") else js(text, path)
        return ch.misc_findings([s] if s.tree is not None else [], [s] if s.tree is None else [])

    def test_ecb_and_unauthenticated_cbc(self):
        self.assertEqual(sev(self.find("from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_ECB)")), ["high"])
        self.assertEqual(sev(self.find("from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_CBC, iv)")), ["medium"])
        self.assertEqual(self.find("from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_CBC, iv)\nmac = hmac.new(k2, ct, 'sha256')"), [])
        self.assertEqual(self.find("from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_GCM)"), [])
        self.assertEqual(sev(self.find("const d = crypto.createDecipheriv('aes-256-cbc', k, iv);", "a.js")), ["medium"])

    def test_oauth_email_without_verification(self):
        bad = "from authlib.integrations import client\ndef cb(claims):\n    user = find_by_email(claims['email'])"
        self.assertEqual(titles(self.find(bad)), ["OAuth/OIDC login uses the provider's email without checking it is verified (nOAuth)"])
        self.assertEqual(self.find(bad + "\n    assert claims['email_verified']"), [])
        self.assertEqual(self.find("def f(claims):\n    return claims['email']"), [])  # no OAuth library: not this rule

    def test_saml_validation_switched_off(self):
        self.assertEqual(sev(self.find("settings = {'saml': 1, 'security': {'wantAssertionsSigned': False}}")), ["high"])
        self.assertEqual(self.find("settings = {'saml': 1, 'security': {'wantAssertionsSigned': True}}"), [])

    def test_otp_without_single_use(self):
        self.assertEqual(sev(self.find("import pyotp\ndef check(u, code):\n    return pyotp.TOTP(u.secret).verify(code)")), ["medium"])
        self.assertEqual(self.find("import pyotp\ndef check(u, code):\n    ok = pyotp.TOTP(u.secret).verify(code)\n    mark_used(u, code)"), [])

    def test_tls_verification_disabled(self):
        self.assertEqual(sev(self.find("import requests\nrequests.get(u, verify=False)")), ["high"])
        self.assertEqual(sev(self.find("const agent = new https.Agent({ rejectUnauthorized: false });", "a.js")), ["high"])
        self.assertEqual(self.find("import requests\nrequests.get(u, verify=True)"), [])


class WholeCheckTests(unittest.TestCase):
    def test_not_applicable_without_code(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(Skipped) as cm:
            ch.run(Config(source_dir=d), None)
        self.assertFalse(cm.exception.applicable)

    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.py").write_text("import hashlib, random\ndef make_token():\n    return random.random()\ndef h(password):\n    return hashlib.md5(password)\n")
            self.assertEqual(sorted(sev(ch.run(Config(source_dir=d), None))), ["high", "high"])


if __name__ == "__main__":
    unittest.main()
