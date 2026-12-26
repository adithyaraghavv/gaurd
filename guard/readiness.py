"""Launch readiness: the manual items no scanner can verify.

Guard never marks these as passed. Required items keep the launch status at NOT READY until the project owner signs each
one off in `launch_signoffs` (who, when, optional note and expiry). Advisory items are decisions worth making (a job
queue, load balancing) but they do not hold the status back. A sign-off is the owner's statement, not guard's finding,
and the report says so. The coding agent is told not to add sign-offs itself."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date

CATEGORIES = {
    "launch": "Launch essentials",
    "settings": "Accounts and hosted settings",
    "legal": "Legal and privacy",
    "architecture": "Architecture and performance decisions",
}

# id -> (title, detail, category, required)
ITEMS: dict[str, tuple[str, str, str, bool]] = {
    # --- launch essentials (required) ---
    "independent_review": (
        "Independent human review or penetration test",
        "Someone other than the author (or the coding agent) has reviewed the code and the deployed app, or a pen test has "
        "been done. Scanners catch common mistakes, not business-logic flaws.", "launch", True),
    "error_alerts": (
        "Error alerts reach a person",
        "When the live app errors, crashes or is attacked, a named person is notified (not just a log nobody reads).",
        "launch", True),
    "backups_restore": (
        "Backups are on and a restore has been tested",
        "Backups exist AND someone has restored one into a scratch environment and checked the data.", "launch", True),
    "incident_plan": (
        "Written incident plan",
        "Who does what in the first hour of an incident: who decides, who fixes, who talks to users.", "launch", True),
    "breach_contacts": (
        "Who to notify if data leaks",
        "A written list of who must be told (affected users, any regulator, payment and platform providers) and how to "
        "reach them.", "launch", True),
    # --- accounts and hosted settings ---
    "hosted_auth_settings": (
        "Hosted sign-in settings checked in the dashboard",
        "Confirm emails on, leaked-password protection on, password length, sign-up captcha, safe redirect list and "
        "automatic log-out. Guard can only confirm these from an advisors export or supabase/config.toml.",
        "settings", True),
    "own_logins": (
        "Every service account belongs to you, with 2FA",
        "Domain, hosting, database, payments, email and GitHub are registered to you or your company (not a freelancer, "
        "an old employee or a tool), with two-factor sign-in.", "settings", True),
    "registrar_lock": (
        "Domain registrar lock is on",
        "The domain cannot be transferred away without your approval, and its auto-renew and contact email are yours.",
        "settings", True),
    "remove_access": (
        "Access removed for people who no longer need it",
        "Former collaborators, freelancers and test accounts are removed from the repo, hosting, database and dashboards.",
        "settings", True),
    "limit_api_keys": (
        "API keys limited to what each one needs",
        "Each third-party key has the narrowest scope, an IP or origin limit where offered, and a spend cap.",
        "settings", True),
    "list_every_key": (
        "Every key and secret is listed, and exposed ones rotated",
        "You hold a list of every key (guard's key inventory helps), know where each is used, and any key that was ever "
        "pasted into chat, a commit or a screenshot has been rotated.", "settings", True),
    "fraud_checks": (
        "Payment fraud checks switched on",
        "Your payment provider's fraud and risk rules are enabled (only if you take payments).", "settings", False),
    "signup_alerts": (
        "Alerts for sign-up and traffic spikes",
        "You are told when sign-ups or requests jump suddenly (bots, credential stuffing, a bill shock).",
        "settings", False),
    # --- legal and privacy ---
    "privacy_policy": (
        "Privacy policy is published and accurate",
        "It says what you collect, why, who receives it, how long you keep it, and how to reach you.", "legal", True),
    "terms_of_service": (
        "Terms of service are published",
        "Plain terms covering the service, payment, cancellation, acceptable use and liability.", "legal", True),
    "data_deletion_process": (
        "A person can ask for their data to be deleted",
        "There is a working way (in the app or by email) to export and delete a person's data, and you know who handles it.",
        "legal", True),
    "refund_policy": (
        "Refund and cancellation policy is published", "Clear and linked at checkout (if you take payments).", "legal", False),
    "cookie_policy_consent": (
        "Cookie policy and consent banner",
        "Non-essential cookies and trackers only load after consent, and the policy lists them.", "legal", False),
    "form_consents": (
        "Consent is collected where the law needs it",
        "Sign-up and marketing forms ask for consent, unticked by default, and record it.", "legal", False),
    "data_minimization": (
        "You collect only the data you need",
        "Every sensitive field (health, ID numbers, date of birth) has a reason, a retention period and access limits.",
        "legal", False),
    "third_party_sdks": (
        "Third-party SDKs have been audited",
        "You know what each analytics, chat, payment or ad SDK sends out and have a contract or policy for it.",
        "legal", False),
    "dark_patterns_fees": (
        "No dark patterns or hidden fees",
        "No pre-ticked boxes, fake urgency, hard-to-cancel flows or fees revealed only at the last step.", "legal", False),
    "fake_reviews_claims": (
        "Reviews are real and claims are supported",
        "Testimonials are from real, consenting people; health, safety and results claims have evidence.", "legal", False),
    "accessibility_review": (
        "Accessibility reviewed: contrast and keyboard use",
        "Text has enough colour contrast and every action works with a keyboard and a screen reader.", "legal", False),
    "business_details": (
        "Business details are shown",
        "Legal name, address and a contact route (and tax or registration numbers where required) are on the site.",
        "legal", False),
    "kids_data_consent": (
        "Children's data and age consent handled",
        "If under-age people can use the app, a parent's consent is collected; if not, an age gate keeps them out.",
        "legal", False),
    "licenses_fonts_images": (
        "Fonts, images and code are licensed for your use",
        "You have the right to use every font, stock image and third-party asset commercially.", "legal", False),
    "unsubscribe_emails": (
        "Marketing messages can be unsubscribed from",
        "Every marketing email and message has a working unsubscribe or STOP, honoured at once.", "legal", False),
    # --- architecture and performance decisions (advisory) ---
    "caching": ("A caching plan exists", "Slow, popular reads are cached (and the cache is invalidated correctly).",
                "architecture", False),
    "horizontal_scaling": ("You know how to add more servers",
                           "The app can run on more than one server, and scheduled jobs would not run twice.",
                           "architecture", False),
    "job_queue": ("Slow work runs in a job queue",
                  "Emails, reports, video and WhatsApp sends happen outside the web request, with retries.",
                  "architecture", False),
    "load_balancing": ("Traffic can be spread across servers", "A load balancer or platform routing is in place.",
                       "architecture", False),
    "circuit_breakers": ("Calls to other services fail safely",
                         "A slow or down provider cannot take your whole app down: timeouts, retries, circuit breakers.",
                         "architecture", False),
    "auto_rollbacks": ("A bad release can be rolled back quickly",
                       "You know the exact steps (or they are automatic) to return to the previous version.",
                       "architecture", False),
    "p95_monitoring": ("Slow requests are watched (p95 latency)", "You see the 95th-percentile response time and are alerted when it climbs.",
                       "architecture", False),
    "infra_patching": ("Servers and proxies are kept patched",
                       "Protocol-level attacks (HTTP/2 rapid reset, request smuggling) are handled by keeping the web "
                       "server, proxy and platform up to date.", "architecture", False),
    "debounce_search": ("Search boxes wait for the user to stop typing", "Typing does not fire a request on every keystroke.",
                        "architecture", False),
}


@dataclass
class Item:
    id: str
    title: str
    detail: str
    signed_off: bool
    category: str = "launch"
    required: bool = True
    by: str = ""
    on: str = ""
    note: str = ""
    expired: bool = False


def validate(raw: dict | None) -> dict:
    """Return cleaned sign-offs or raise ValueError saying which one is wrong."""
    clean: dict = {}
    for key, entry in (raw or {}).items():
        if key not in ITEMS:
            raise ValueError(f"launch_signoffs has unknown item '{key}'; use one of {sorted(ITEMS)}")
        if not isinstance(entry, dict):
            raise ValueError(f"launch_signoffs['{key}'] must be an object")
        unknown = set(entry) - {"by", "date", "note", "expires"}
        if unknown:
            raise ValueError(f"launch_signoffs['{key}'] has unknown keys {sorted(unknown)}")
        for need in ("by", "date"):
            if not str(entry.get(need, "")).strip():
                raise ValueError(f"launch_signoffs['{key}'] needs '{need}' (who signed off, and when)")
        for dkey in ("date", "expires"):
            val = str(entry.get(dkey, "") or "").strip()
            if val:
                try:
                    date.fromisoformat(val)
                except ValueError as ex:
                    raise ValueError(f"launch_signoffs['{key}'] '{dkey}' must be YYYY-MM-DD") from ex
        clean[key] = {k: str(entry.get(k, "") or "").strip() for k in ("by", "date", "note", "expires")}
    return clean


def items(signoffs: dict | None, today: date | None = None) -> list[Item]:
    today = today or date.today()
    out = []
    for key, (title, detail, cat, req) in ITEMS.items():
        s = (signoffs or {}).get(key)
        if not s:
            out.append(Item(key, title, detail, False, cat, req))
            continue
        lapsed = bool(s["expires"]) and date.fromisoformat(s["expires"]) < today
        out.append(Item(key, title, detail, not lapsed, cat, req, s["by"], s["date"], s["note"], lapsed))
    return out


def required(its: list[Item]) -> list[Item]:
    return [i for i in its if i.required]


def is_ready(its: list[Item]) -> bool:
    """Ready only when every REQUIRED item is signed off. Advisory items never hold the status back."""
    return all(i.signed_off for i in required(its))


def status_line(its: list[Item]) -> str:
    req = required(its)
    open_req = sum(1 for i in req if not i.signed_off)
    open_adv = sum(1 for i in its if not i.required and not i.signed_off)
    adv = f" ({open_adv} advisory item(s) also open)" if open_adv else ""
    if open_req:
        return f"NOT READY TO LAUNCH. {open_req} of {len(req)} required manual item(s) are still open{adv}."
    return ("ALL REQUIRED MANUAL ITEMS SIGNED OFF by the owner. Guard cannot verify them; the scan result above is "
            f"separate and only covers the automated checks.{adv}")


def to_markdown(its: list[Item]) -> list[str]:
    lines = ["## Launch readiness: manual items", "", f"**{status_line(its)}**", "",
             "Guard cannot check these and never marks them as passed. Only the project owner can sign one off, "
             "in `launch_signoffs` in guard.config.json. Required items hold the status at NOT READY; advisory items are "
             "decisions worth making.", ""]
    for cat, label in CATEGORIES.items():
        group = [i for i in its if i.category == cat]
        if not group:
            continue
        lines += [f"### {label}", ""]
        for i in group:
            tag = "" if i.required else " _(advisory)_"
            if i.signed_off:
                extra = f" ({i.note})" if i.note else ""
                lines.append(f"- [signed off by {i.by} on {i.on}; not verified by guard] **{i.title}**{extra}{tag}")
            else:
                why = " Sign-off expired." if i.expired else ""
                lines.append(f"- [ ] **{i.title}**.{why} {i.detail}{tag}")
        lines.append("")
    return lines


def to_json(its: list[Item]) -> dict:
    return {"ready": is_ready(its), "status": status_line(its),
            "items": [{"id": i.id, "title": i.title, "category": i.category, "required": i.required,
                       "signed_off": i.signed_off, "by": i.by, "date": i.on, "expired": i.expired} for i in its]}
