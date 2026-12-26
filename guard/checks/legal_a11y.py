"""Legal, privacy, accessibility and honesty signals in the front end and back end. Reads files only.

What a scanner CAN see: a privacy policy or terms page that is linked or routed; trackers loaded with no consent mechanism; a list of
third-party services to audit; a way to delete a person's data; an unsubscribe link in messages; images with no alt text, clickable
`div`s a keyboard cannot reach, hidden focus outlines; pre-ticked consent boxes, urgency messages and claims that need evidence;
hard-coded reviews.

What it CANNOT decide (and the manual launch checklist covers): whether the policies are accurate, whether colour contrast is enough,
whether fees are hidden, whether claims are true. These findings are prompts for a human, never a ruling.

Applies only when the project has a front end (or a back end for the deletion/unsubscribe rules); otherwise it is not applicable."""
from __future__ import annotations

import re
from pathlib import Path

from .. import files as filesmod
from ..checks_util import ACCEPT, is_test
from ..coverage import Skipped
from ..findings import Finding
from ..pyscan import line_of, read_js, read_python
from . import db_rules

DOCS = {
    "privacy": (re.compile(r"privacy", re.I), "medium", "privacy policy"),
    "terms": (re.compile(r"terms(?:[-_ ]?(?:of[-_ ]?(?:service|use)|and[-_ ]?conditions|&))?|\btos\b", re.I), "medium", "terms of service"),
    "refund": (re.compile(r"refund|cancell?ation[-_ ]policy|return[-_ ]policy", re.I), "low", "refund and cancellation policy"),
    "cookies": (re.compile(r"cookie[-_ ]?(policy|notice)", re.I), "low", "cookie policy"),
}
PAYMENTS = re.compile(r"razorpay|stripe|paypal|checkout|payment|cashfree|paytm|phonepe", re.I)
TRACKERS = re.compile(r"google-analytics|googletagmanager|gtag\(|react-ga|\bfbq\(|connect\.facebook\.net|hotjar|clarity\.ms|mixpanel|segment\.(?:com|io)|analytics-next|amplitude|posthog|matomo|snaptr|doubleclick|adsbygoogle", re.I)
CONSENT = re.compile(r"cookieconsent|cookie-consent|react-cookie-consent|onetrust|cookiebot|klaro|termly|iubenda|osano|usercentrics|consent-?manager|cookie_?banner|consentbanner|cookie ?consent", re.I)
SDKS = {"Google Analytics": r"google-analytics|googletagmanager|gtag\(|react-ga", "Meta Pixel": r"fbq\(|connect\.facebook\.net", "Hotjar": r"hotjar",
        "Microsoft Clarity": r"clarity\.ms", "Mixpanel": r"mixpanel", "Segment": r"segment\.(com|io)|analytics-next", "Amplitude": r"amplitude", "PostHog": r"posthog",
        "Sentry": r"@sentry|sentry_sdk", "Stripe": r"stripe", "Razorpay": r"razorpay", "PayPal": r"paypal", "Intercom": r"intercom", "Crisp": r"crisp\.chat",
        "Zendesk": r"zendesk", "Tawk.to": r"tawk\.to", "Google Fonts": r"fonts\.(googleapis|gstatic)\.com", "Google Maps": r"maps\.googleapis\.com",
        "reCAPTCHA": r"recaptcha", "Firebase": r"firebase", "Auth0": r"auth0", "Clerk": r"clerk", "Supabase": r"supabase", "YouTube embed": r"youtube\.com/embed"}
DELETION = re.compile(r"delete[_-]?(account|my[_-]?(data|account)|user)|erase|erasure|forget[_-]?me|anonymi[sz]e|data[-_]deletion|deletion[-_]request|right[-_]to[-_]be[-_]forgotten|gdpr|dpdp", re.I)
EMAIL_LIBS = re.compile(r"smtplib|sendgrid|nodemailer|resend|mailgun|postmark|boto3.*ses|send_mail|sendmail|mailersend|brevo|sendinblue|django\.core\.mail", re.I)
UNSUB = re.compile(r"unsubscribe|List-Unsubscribe|opt[ _-]?out|\bSTOP\b|checkin_opt_out", re.I)
IMG_NO_ALT = re.compile(r"<img\b(?![^>]*\balt\s*=)[^>]*>", re.I | re.S)
CLICK_DIV = re.compile(r"<(?:div|span)\b(?=[^>]*\bonClick\s*=)(?![^>]*(?:role\s*=|onKeyDown|onKeyPress|onKeyUp|tabIndex))[^>]*>", re.I | re.S)
URGENCY = re.compile(r"only\s+\d+\s+(left|spots?|seats?|slots?|remaining)|\bhurry\b|limited[- ]time|offer\s+ends|last\s+chance|\d+\s+(people|users)\s+(are\s+)?(viewing|watching|bought)", re.I)
CLAIMS = re.compile(r"guaranteed\s+(results?|returns?)|100%\s+(safe|secure|guaranteed|natural|effective)|\bno\.?\s*1\b|number one|best in (india|the world|class)|clinically (proven|tested)|risk[- ]free|lose\s+\d+\s?(kg|lbs?|pounds)|\bcure[sd]?\b|unhackable|(bank|military)[- ]grade", re.I)
BIG_IMG = 150_000
SKIP_IMG_DIRS = {"docs", "e2e", "test-results", "playwright-report", "screenshots", "tests", "__tests__", "fixtures"}


def _f(sev, title, detail, where, fix, tags=("compliance",)):
    return Finding("legal_a11y", sev, title, detail, where, fix=fix + " " + ACCEPT, tags=list(tags))


def doc_findings(corpus: str, names: str) -> list[Finding]:
    hay = corpus + "\n" + names
    out = []
    for key, (pat, sev, label) in DOCS.items():
        if pat.search(hay):
            continue
        if key == "refund" and not PAYMENTS.search(corpus):
            continue
        if key == "cookies" and not (TRACKERS.search(corpus) or re.search(r"document\.cookie|set_cookie|res\.cookie", corpus)):
            continue
        out.append(_f(sev, f"No {label} page or link found", f"Nothing in the front end routes or links to a {label}. Many jurisdictions require one before you collect personal data or take payment (GDPR, DPDP, consumer law).",
                      ".", f"Publish a {label} and link it from the footer and the sign-up form."))
    return out


def tracker_findings(corpus: str) -> list[Finding]:
    out = []
    found = [name for name, pat in SDKS.items() if re.search(pat, corpus, re.I)]
    if found:
        out.append(Finding("legal_a11y", "info", f"{len(found)} third-party service(s) found: audit what each one receives", "Every script or SDK you load can see your users' data and may set its own cookies. "
                           "Check each one's data handling and list it in your privacy policy.", ".", evidence=", ".join(found), tags=["privacy", "inventory"]))
    if TRACKERS.search(corpus) and not CONSENT.search(corpus):
        out.append(_f("medium", "Trackers are loaded with no cookie-consent mechanism", "Analytics or advertising scripts are present, but no consent banner or consent manager is. Where consent is required "
                      "(EU/UK, increasingly India) they must not run until the visitor agrees.", ".", "Add a consent manager and load trackers only after consent.", tags=("privacy",)))
    return out


def deletion_findings(corpus: str, has_personal_data: bool) -> list[Finding]:
    if not has_personal_data or DELETION.search(corpus):
        return []
    return [_f("medium", "No way to delete a person's data was found", "Nothing in the code looks like an account/data deletion or erasure feature. People have a right to ask for their data to be deleted (GDPR, DPDP), and you need a way to do it.",
               ".", "Add a delete/anonymise-account action (or a documented manual process) that also removes backups' retention exposure and third-party copies.", tags=("privacy",))]


def email_findings(corpus: str) -> list[Finding]:
    if EMAIL_LIBS.search(corpus) and not UNSUB.search(corpus):
        return [_f("medium", "Messages are sent but no unsubscribe or opt-out was found", "The code sends email, but nothing offers an unsubscribe link, a List-Unsubscribe header or a STOP reply. Marketing messages need one (CAN-SPAM, GDPR, TRAI); transactional ones may not.",
                   ".", "Add a one-click unsubscribe to every marketing message and honour it immediately.", tags=("compliance",))]
    return []


def a11y_and_honesty_findings(js) -> list[Finding]:
    out = []
    imgs = lazy = 0
    for s in js:
        if not s.path.endswith((".tsx", ".jsx", ".html", ".htm", ".vue", ".svelte")):
            continue
        n = len(IMG_NO_ALT.findall(s.text))
        if n:
            out.append(_f("low", f"{n} image(s) without alt text in {Path(s.path).name}", "Screen-reader users get nothing for an image with no alt attribute. Use alt=\"\" for decorative ones.",
                          s.path, "Add a meaningful alt (or alt=\"\" if purely decorative).", tags=("accessibility",)))
        n = len(CLICK_DIV.findall(s.text))
        if n:
            out.append(_f("low", f"{n} click handler(s) on non-interactive elements in {Path(s.path).name}", "A clickable div/span cannot be reached or activated with the keyboard.",
                          s.path, "Use a <button> (or add role, tabIndex and key handlers).", tags=("accessibility",)))
        for m in re.finditer(r"""class(?:Name)?\s*=\s*["'{`][^"'`]*\boutline-none\b[^"'`]*""", s.text):
            if not re.search(r"focus(-visible)?:(ring|border|outline|shadow)", m.group(0)):
                out.append(_f("low", f"Focus outline removed with no replacement in {Path(s.path).name}", "Keyboard users cannot see where they are.", f"{s.path}:{line_of(s.text, m.start())}",
                              "Add focus-visible:ring (or a visible outline).", tags=("accessibility",)))
                break
        imgs += len(re.findall(r"<img\b", s.text))
        lazy += len(re.findall(r"<img\b[^>]*\bloading\s*=", s.text, re.S))
        for m in re.finditer(r"<input[^>]*(defaultChecked|\bchecked\b)[^>]*>", s.text, re.S):
            window = s.text[max(0, m.start() - 200): m.end() + 200]
            if re.search(r"newsletter|marketing|promo|offers|updates|share|consent|subscribe|terms", window, re.I):
                out.append(_f("low", f"Pre-ticked consent or marketing box in {Path(s.path).name}", "A box that is already ticked is not valid consent and is a classic dark pattern.",
                              f"{s.path}:{line_of(s.text, m.start())}", "Leave consent and marketing boxes unticked.", tags=("dark-pattern",)))
                break
        for label, pat, text in (("urgency or scarcity message", URGENCY, "Make sure it is true; invented urgency is a dark pattern and misleading advertising."),
                                 ("claim that needs evidence", CLAIMS, "Health, safety, results and ranking claims need proof you can show.")):
            m = pat.search(s.text)
            if m and not is_test(s.path):
                out.append(_f("low", f"Possible {label}: '{m.group(0)[:40]}'", text, f"{s.path}:{line_of(s.text, m.start())}", "Check it is true, or remove it.", tags=("dark-pattern",)))
        if re.search(r"(testimonials|reviews|ratings)\s*[:=]\s*\[", s.text) and re.search(r"rating\s*:\s*5|stars?\s*:\s*5", s.text):
            out.append(_f("low", f"Hard-coded reviews or testimonials in {Path(s.path).name}", "Reviews written into the code must be real, from real consenting people; fake reviews are unlawful in many places.",
                          s.path, "Load real reviews from data you can attribute, or remove them.", tags=("dark-pattern",)))
    if imgs >= 3 and lazy == 0:
        out.append(_f("low", f"{imgs} images are not lazy-loaded", "Every image downloads on page load, slowing the first view on phones.", ".", "Add loading=\"lazy\" to images below the fold.", tags=("performance",)))
    return out


def image_findings(root: str) -> list[Finding]:
    big = []
    for p in filesmod.walk(root, (".png", ".jpg", ".jpeg", ".bmp", ".gif"), all_files=True, max_bytes=50_000_000):
        if set(p.parts) & SKIP_IMG_DIRS or "node_modules" in p.parts:
            continue
        size = p.stat().st_size
        if size > BIG_IMG:
            big.append((size, str(p)))
    if not big:
        return []
    big.sort(reverse=True)
    return [Finding("legal_a11y", "low", f"{len(big)} large image(s) that could be WebP", "Big PNG/JPEG files slow every page that shows them; WebP/AVIF is usually 25-60% smaller.",
                    big[0][1], evidence="; ".join(f"{Path(p).name} {size // 1024} KB" for size, p in big[:6]),
                    fix="Convert to WebP/AVIF and serve responsive sizes. " + ACCEPT, tags=["performance"])]


def run(cfg, http) -> list[Finding]:
    root = cfg.source_dir
    js, py = read_js(root), read_python(root)
    front = [s for s in js if s.path.endswith((".tsx", ".jsx", ".html", ".htm", ".vue", ".svelte"))]
    if not js and not py:
        raise Skipped("no source files found under source_dir", applicable=False)
    texts = [s.text for s in js]
    pkg = []
    for p in filesmod.walk(root, ("package.json",), all_files=True):
        try:
            pkg.append(p.read_text(errors="replace"))
        except OSError:
            pass
    corpus_front = "\n".join(texts + pkg)
    corpus_all = "\n".join(texts + [s.text for s in py] + [t for _, t in db_rules.sql_files(root)])
    names = "\n".join(str(p.relative_to(root)) if str(p).startswith(root) else str(p) for p in filesmod.walk(root, (".md", ".mdx", ".html", ".htm", ".txt", ".tsx", ".jsx"), all_files=True))
    found = []
    if front:
        found += doc_findings(corpus_front, names) + tracker_findings(corpus_front) + a11y_and_honesty_findings(js) + image_findings(root)
    personal = bool(re.search(r"create\s+table[^;]*\b(users?|clients?|customers?|members?|patients?|profiles?)\b", corpus_all, re.I) or re.search(r"\b(email|phone)\b", corpus_all))
    found += deletion_findings(corpus_all, personal and (bool(front) or bool(py)))
    found += email_findings(corpus_all)
    if not found and not front and not personal:
        raise Skipped("no front end or personal data detected", applicable=False)
    return filesmod.only_changed(found)
