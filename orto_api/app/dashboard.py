"""The business's own dashboard at /dashboard (D6a).

- Its own login, never the Owner's and never the admin token: first start prints a one-time
  setup code on the server console; the business makes its account (email + strong
  password, scrypt) and sets up an authenticator app (TOTP) with 10 single-use backup codes.
  An emailed code (the business's own mail server) is the backup second step. No SMS.
- Forgot password: an email link (single use, 30 minutes) PLUS an authenticator or backup
  code. After a reset every login ends and waiting money limit raises wait at least 24
  hours from the reset (logged).
- Every choice a person makes goes through "Are you sure?" (a single-use token bound to the
  login, the choice and its target, 5 minutes). Saving money limits and changing the
  password or the second step also ask for the password and a current code.
- Pages: the Changes map (home: the day's numbers, "Waiting for you" as its first branch,
  then one assistant's rules), Assistants & rules (with the 3-box money screen, "Add
  assistant" from 3 ready-made assistant rules, and the check set), Trusted websites, Trusted
  payees, Logbook (a sealed receipt per decision), Reports (sealed proof reports; the
  monthly report email) and Settings. Server-rendered HTML, a strict CSP
  (the style sheet is served by Orto itself), HttpOnly SameSite=Strict cookie (Secure over
  https), CSRF token per login, Origin/Sec-Fetch-Site checks (a login-side POST without
  either is refused), no CORS.
- Waits after wrong tries never lock the owner out: per client address (or per known
  device: the orto_device cookie, signed and keyed, set after a full login), per login for
  choices made while logged in; the account-wide wait only hides whether a password from
  an unknown device was right. "Please wait" never uses up an "Are you sure?" token.
- Phone/PC alerts (D6c, Web Push): a home-screen web app (manifest + icons) and ONE small
  script, alerts-worker.js: the service worker (shows the alert, a tap opens /dashboard/)
  and, only on the "Alerts on this device" page reached after password + code + "Are you
  sure?", the few lines that subscribe this browser. Every other page has no script.
"""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import hmac
import ipaddress
import json
import os
import re
import time
from collections import OrderedDict
from datetime import date, datetime, timedelta, timezone
from html import escape
from http.cookies import SimpleCookie
from typing import Any, Callable, NamedTuple
from urllib.parse import parse_qs, quote, urlsplit

from fastapi import FastAPI, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.background import BackgroundTask

from orto import two_step
from orto.audit import proof, record_decision, register_reasons
from orto.job_card import (
    money_hold,
    profile as profile_store,
    supplier_limits as supplier_mod,
    templates,
)
from orto.job_card.accounts import (
    REMEMBER_SECONDS,
    AccountBusy,
    AccountError,
    AccountStore,
    pin_problem,
    valid_email,
)
from orto.job_card.alerts import AlertError
from orto.job_card.approvals import SENSITIVE_MARK_START, ApprovalError
from orto.job_card.card import MONEY_NAMES, PATTERNS_HELP, JobCard, JobCardError
from orto.job_card.card_changes import (
    START_PART,
    _value_text,
    card_parts,
    count_changes,
    part_label,
)
from orto.job_card.check_switches import (
    ALWAYS_ON,
    IMMEDIATE_OFF,
    OPTIONAL,
    SwitchError as CheckSwitchError,
)
from orto.job_card.limits import PLAIN_NAMES, LimitError, OverCardError, is_raise, money_text
from orto.job_card.owner_notes import MAX_LENGTH as NOTE_MAX, NoteError, clean_text
from orto.job_card.rules import SUPPLIER_KEY, readable_summary, split_details
from orto.job_card.suggest import MAX_Q as SUGGEST_MAX_Q
from orto.job_card.supplier_limits import SupplierLimitError, money_text as sup_money_text
from orto.job_card.switch_on import SwitchError
from orto.job_card.trusted_payees import PayeeError
from orto.job_card.trusted_recipients import RecipientError
from orto.job_card.trusted_sites import SiteError, normalize_host
from orto.job_card.warning_words import WordError
from orto.mailer import MailError
from orto.util import get_logger

from . import web_app

LOGGER = get_logger()
COOKIE = "orto_dashboard"
NEXT_COOKIE = "orto_next"  # the page a form was on when the login ended
DEVICE_COOKIE = "orto_device"  # a device that completed a login before (signed, keyed)
DEVICE_SECONDS = 180 * 24 * 3600
RESET_COOKIE = "orto_reset"  # the forgot-password link token, kept out of the page
# "Remember this device" (E-PHONE-LOGIN): a random token, only its keyed hash is stored; the
# PIN opens the dashboard on this device for up to 30 days
REMEMBER_COOKIE = "orto_remember"
PATH = "/dashboard"
MAX_FORM_BYTES = 8192
FEEDBACK_EMAIL = ""  # set in the official installers only
MAX_BIG_FORM_BYTES = 65536  # assistant rules text or a sealed report in a form
MAX_FORM_FIELDS = 20
PROFILE_DAMAGED = (
    "The profile file (orto_profile.db) was changed outside Orto, so Orto does not trust it. "
    "Nothing was saved. Restore the file from a backup, or stop Orto and remove it to start "
    "the profile again."
)
RESET_HOLD_SECONDS = 24 * 3600

CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; manifest-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)
# Only the "Alerts on this device" page may run Orto's own script (same origin, no inline).
ALERTS_CSP = CSP + "; script-src 'self'; connect-src 'self'; worker-src 'self'"
# The pages with an Add box (words, trusted recipients, trusted websites, suppliers) may run
# Orto's own suggestions script (same origin, no inline) and ask the same server for matches.
SUGGEST_CSP = CSP + "; script-src 'self'; connect-src 'self'"
SUGGEST_JS_PATH = "/dashboard/assets/suggest.js"
# Pages with a password or PIN box get a "Show" button from Orto's own small script.
SHOWPW_CSP = CSP + "; script-src 'self'"
SHOWPW_JS_PATH = "/dashboard/assets/showpw.js"
HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",  # no-referrer makes Chrome send Origin: null on our own form posts (refused)
    "Cache-Control": "no-store",
}

MENU = [
    ("changes", "Changes map", PATH + "/"),
    ("assistants", "Assistants & rules", PATH + "/assistants"),
    ("products", "Products", PATH + "/products"),
    ("websites", "Trusted websites", PATH + "/websites"),
    ("payees", "Trusted payees", PATH + "/payees"),
    ("suppliers", "Suppliers", PATH + "/suppliers"),  # Coming soon until SUPPLIERS_LIVE
    ("recipients", "Trusted recipients", PATH + "/recipients"),
    ("words", "Warning words", PATH + "/words"),
    ("logbook", "Logbook", PATH + "/logbook"),
    ("reports", "Reports", PATH + "/reports"),
    ("help", "Help", PATH + "/help"),
]

# The 3 boxes per money action (and one row for all money together). The labels say who
# decides: the AI assistant alone, or never (not even with your Yes).
MONEY_ROWS = {
    "refund": ("Refunds", [
        ("free_each:refund", "Pays by itself up to: each time"),
        ("free_day:refund", "Pays by itself up to: per day"),
        ("hard_each:refund", "Never, even with your Yes"),
    ]),
    "payment": ("Payments to suppliers", [
        ("free_each:payment", "Pays by itself up to: each time"),
        ("free_day:payment", "Pays by itself up to: per day"),
        ("hard_each:payment", "Never, even with your Yes"),
    ]),
    "all": ("All money together", [
        ("free_day:all", "Pays by itself up to: per day, all money"),
        ("hard_each:all", "Never, even with your Yes: each"),
        ("hard_day", "Never, even with your Yes: per day"),
    ]),
}  # fmt: skip
# What each row is about, and the verb for the plain sentence under it.
MONEY_ABOUT = {
    "refund": ("Money back to a customer for an order.", "refunds"),
    "payment": ("Paying a supplier's invoice.", "pays"),
    "all": ("Refunds and payments added up. These limits apply on top of the rows above.", ""),
}
_AMOUNT = re.compile(r"\d{1,9}(\.\d{1,2})?")
_CURRENCY = re.compile(r"[A-Z]{3}")

USED_TEXT = "Already in the system. Remove it first to add it again."
SUPPLIER_ACTIONS = ("supplier_limits", "supplier_details")  # PIN (and a code for a raise)
WAIT_TEXT = "Too many wrong tries. Please wait a few minutes and try again."
DONE = {
    "saved": ("ok", "Saved. Lower limits apply now; higher limits wait 24 hours."),
    "nothing": ("ok", "Nothing changed."),
    "changed": (
        "bad",
        "The limits changed while you looked. Nothing was changed. Please look again.",
    ),
    "checked": ("ok", "Saved. This assistant's money follows its limits again."),
    "setting_now": ("ok", "Saved. This stricter setting works at once."),
    "setting_wait": (
        "ok",
        "Saved. For an assistant that is on, this looser setting starts after 24 hours; you "
        "can cancel it on Waiting for you until then.",
    ),
    "setting_bad": ("bad", "That setting cannot be changed here. Nothing was changed."),
    "badcode": (
        "bad",
        "That password or code was not right. Each code works once: wait for the next code (up "
        "to 30 seconds). Nothing was changed.",
    ),
    "gone": ("bad", "That choice was already made or has expired. Nothing was changed."),
    "yes": ("ok", "Done: you said Yes. Your AI assistant may now do this action once."),
    "no": ("bad", "Done: you said No. The action is blocked: your AI assistant does not do it."),
    "cancelled": ("ok", "Done: the raise is cancelled. The old limit stays."),
    "about_saved": ("ok", "Saved."),
    "about_bad": (
        "bad",
        "That was not saved. Your name can have at most 80 characters and your company at most 120.",
    ),
    "fb_saved": ("ok", "Saved on this computer. Nothing was sent."),
    "fb_done": ("ok", "Marked as done."),
    "fb_deleted": ("ok", "That note is deleted."),
    "fb_gone": ("bad", "That note is gone. Nothing was changed."),
    "fb_off": ("bad", "Notes cannot be saved right now. Nothing was changed."),
    "note_added": ("ok", "Your note is saved."),
    "note_saved": ("ok", "Your note is changed."),
    "note_deleted": ("ok", "Your note is deleted."),
    "note_bad": ("bad", "That note was not saved. Write 1 to 500 characters (at most 5 lines)."),
    "note_gone": ("bad", "That note or node is gone. Nothing was changed."),
    "password": (
        "ok",
        "Your password is changed. Every other login was logged out and remembered devices "
        "are forgotten.",
    ),
    "others": ("ok", "Every other login was logged out and remembered devices are forgotten."),
    "authenticator": ("ok", "Your new authenticator app is now used for logging in."),
    "badamount": ("bad", "Write amounts like 100 or 99.50 (no commas). Nothing was changed."),
    "weak": ("bad", "That new password was not accepted. Nothing was changed."),
    "nomatch": ("bad", "The two new passwords are not the same. Nothing was changed."),
    "overcard": (
        "bad",
        "That is more than the rules maximum shown under the box. To go above it, ask your Orto "
        "administrator: only they can raise the rules maximum. Nothing was changed.",
    ),
    "wait": ("bad", WAIT_TEXT),
    "badreport": (
        "bad",
        "That report or receipt cannot be made or downloaded. Nothing was changed.",
    ),
    "nolog": ("bad", "The logbook is off, so Orto cannot make reports or receipts."),
    "alerts_off": ("ok", "Done: that device gets no more alerts."),
    "link_once": (
        "ok",
        "Done: that one message may go ahead once. The website is still not trusted.",
    ),
    "link_trust": (
        "ok",
        "Saved. The website is trusted after 24 hours. You can cancel until then.",
    ),
    "link_nothing": (
        "bad",
        "Nothing was changed (already trusted, or a name that cannot be trusted).",
    ),
    "link_changed": (
        "bad",
        "The lists changed while you looked. Nothing was changed. Please look again.",
    ),
    "site_wait": ("ok", "Saved. This takes effect after 24 hours. You can cancel until then."),
    "site_now": ("ok", "Done. This works at once."),
    "site_cancelled": ("ok", "Done: the waiting change is cancelled."),
    "payee_wait": ("ok", "Saved. The payee is trusted after 24 hours. You can cancel until then."),
    "payee_removed": ("ok", "Done: the payee is off the trusted list. This works at once."),
    "payee_cancelled": ("ok", "Done: the waiting payee is cancelled."),
    "payee_nothing": ("bad", "Nothing was changed (already trusted, or nothing to trust)."),
    "supplier_saved": ("ok", "Saved."),
    "supplier_lowered": ("ok", "Saved. The lower limits apply now."),
    "supplier_raise": (
        "ok",
        "Saved. The higher limits start after 24 hours; until then the old limits apply. "
        "You can cancel until then.",
    ),
    "supplier_mixed": (
        "ok",
        "Saved. The lower limits apply now. The higher ones start after 24 hours; you can "
        "cancel until then.",
    ),
    "supplier_cancelled": ("ok", "Done: the higher limits are cancelled. The old limits stay."),
    "supplier_changed": (
        "bad",
        "The limits changed while you looked. Nothing was changed. Please look again.",
    ),
    "supplier_bad": ("bad", "Those limits cannot be saved. Nothing was changed."),
    "recipient_wait": (
        "ok",
        "Saved. The address is trusted after 24 hours. You can cancel until then.",
    ),
    "recipient_removed": ("ok", "Done: the address is off the trusted list. This works at once."),
    "recipient_cancelled": ("ok", "Done: the waiting address is cancelled."),
    "check_wait": (
        "ok",
        "Saved. The product is switched off after 24 hours. You can cancel until then.",
    ),
    "check_on": ("ok", "Done: the product is on. This works at once."),
    "check_off_now": ("ok", "Done: the product is switched off. This works at once."),
    "check_cancelled": ("ok", "Done: the waiting switch-off is cancelled. The product stays on."),
    "check_nothing": (
        "bad",
        "Nothing was changed (it was already like that, or it cannot be switched).",
    ),
    "recipient_nothing": ("bad", "Nothing was changed (already trusted, or nothing to trust)."),
    "word_added": ("ok", "Done: the word is on the list. This works at once."),
    "word_wait": (
        "ok",
        "Saved. The word is switched off after 24 hours. You can cancel until then.",
    ),
    "word_on": ("ok", "Done: the word is on. This works at once."),
    "word_deleted": ("ok", "Done: the word is deleted."),
    "word_cancelled": ("ok", "Done: the waiting switch-off is cancelled. The word stays on."),
    "word_nothing": ("bad", "Nothing changed. The page may be out of date; reload and try again."),
    "pin": (
        "ok",
        "Your PIN is saved. Every other remembered device must log in with the password and "
        "code again.",
    ),
    "pin_weak": (
        "bad",
        "That PIN was not accepted: use 6 digits that are not a pattern (not 123456, 111111, "
        "121212 or similar). Nothing was changed.",
    ),
    "pin_nomatch": ("bad", "The two PINs are not the same. Nothing was changed."),
    "device_off": ("ok", "Done: that device is no longer remembered."),
    "badpin": (
        "bad",
        "That PIN or code was not right. Each code works once: wait for the next code (up to "
        "30 seconds). Nothing was changed.",
    ),
    "switch_wait": (
        "ok",
        "Saved. The assistant is switched on after 24 hours. You can cancel until then.",
    ),
    "switch_cancelled": (
        "ok",
        "Done: the waiting switch-on is cancelled. The assistant stays off.",
    ),
    "switch_paused": ("ok", "Done: the assistant is paused. This works at once."),
    "switch_off": ("ok", "Done: the assistant is off and its key no longer works."),
    "switch_changed": (
        "bad",
        "The rules file changed while you looked (or cannot be used). Nothing was switched on.",
    ),
}

# Message checks (Owner, Dec 10): not part of this version yet. They are shown by name only with
# a "Coming soon" tag: no text, no On/Off, no way to switch one on. ONE table: when a check
# starts to work (Update 2), move its name out of this tuple.
COMING_SOON_LATER = (  # reveal in a later release: NOT shown anywhere, keep the names
    "Anonymize", "BanCode", "BanCompetitors", "BanSubstrings", "BanTopics", "Bias", "Code",
    "Deanonymize", "EmotionDetection", "FactualConsistency", "Gibberish", "InvisibleText",
    "JSON", "Language", "LanguageSame", "MaliciousURLs", "NoRefusal", "PromptInjection",
    "ReadingTime", "Regex", "Relevance", "Sensitive", "Sentiment", "TokenLimit", "Toxicity",
    "URLReachability", "Orto MCP plug",
)  # fmt: skip
# The only name shown (Owner, Dec 11): one "Coming soon" entry, no text, no release number.
COMING_SOON_CHECKS = ("Message checks",)


def _lines(text: str) -> str:
    """Browsers send a text box with CR LF line ends: one form for checking and saving."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


ASSISTANT_ADDED = "You added a new assistant from ready-made assistant rules."
# Old cards with "mode: trial" still load and work the same as enforce; they are not marked.
# review finding 10: shown on every page after login while money waits after a store reset
_BANNER: contextvars.ContextVar[str] = contextvars.ContextVar("orto_dashboard_banner", default="")
_WAIT_LEFT: contextvars.ContextVar[int] = contextvars.ContextVar(
    "orto_dashboard_wait_left", default=0
)
_OFF_PRODUCTS: contextvars.ContextVar[frozenset] = contextvars.ContextVar(
    "orto_dashboard_off_products", default=frozenset()
)
# menu key -> product name (check_switches.OPTIONAL): a product that is switched off leaves the menu
MENU_PRODUCTS = {"words": "words", "recipients": "recipients"}
_WAITING_N: contextvars.ContextVar[int] = contextvars.ContextVar(
    "orto_dashboard_waiting_n", default=0
)
ASSISTANT_SETTING = "You changed a setting of an assistant (its rules file)."
register_reasons([ASSISTANT_ADDED, ASSISTANT_SETTING])


def card_limits(card: Any) -> dict[str, tuple[Any, Any]]:
    """The assistant rules' money limits (name -> (cents or None, currency)): the ceiling."""
    money = getattr(card, "money", None) or {}
    cur = getattr(card, "currency", None)
    return {n: (money.get(n), cur if money.get(n) is not None else None) for n in MONEY_NAMES}


# ---- small helpers -------------------------------------------------------------------------


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'s' if n != 1 else ''}"


def _blocked_warning(names: str) -> str:
    return (
        f"WARNING: {names} is on your blocked list. Going on moves it from the blocked "
        "list to the trusted list in one step. It stays blocked for 24 hours."
    )


def parse_form(
    body: bytes,
    max_fields: int = MAX_FORM_FIELDS,
    max_bytes: int = MAX_FORM_BYTES,
    keep_blank: bool = True,
) -> dict[str, str] | None:
    """A small url-encoded form: one value per name; empty values are kept unless keep_blank
    is False."""
    if len(body) > max_bytes:
        return None
    try:
        fields = parse_qs(
            body.decode("ascii"), keep_blank_values=keep_blank, max_num_fields=max_fields
        )
    except (UnicodeDecodeError, ValueError):
        return None
    if any(len(v) != 1 for v in fields.values()):
        return None
    return {k: v[0] for k, v in fields.items()}


def parse_amount(text: str) -> int | None | str:
    """'100' / '99.5' / '99.50' -> cents; '' -> None (empty box); anything else -> 'bad'."""
    text = (text or "").strip()
    if not text:
        return None
    if not text.isascii() or _AMOUNT.fullmatch(text) is None:
        return "bad"
    whole, _, part = text.partition(".")
    return int(whole) * 100 + int((part + "00")[:2])


def amount_box(cents: Any) -> str:
    if cents is None:
        return ""
    return f"{cents // 100}.{cents % 100:02d}"


def when(ts: str) -> str:
    """'2026-12-03T10:42:00.000000Z' -> 'Dec 3, 10:42 UTC'."""
    try:
        moment = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ")
    except (TypeError, ValueError):
        return str(ts)
    return f"{moment.strftime('%b')} {moment.day}, {moment.strftime('%H:%M')} UTC"


def is_link_record(rec: dict[str, Any]) -> bool:
    """A logbook row about a link the link check stopped (blocked, would block, waiting)."""
    rule = str(rec.get("rule") or "")
    reason = str(rec.get("reason") or "")
    return rule.removeprefix("would_block:").removeprefix("would_wait:").startswith("link_") or (
        ": a link " in reason
    )


def plain_reason(rec: dict[str, Any]) -> str:
    """The reason of a logbook row. Old rows stored "Trial: " in front: it is not shown."""
    return str(rec.get("reason") or "").removeprefix("Trial: ")


PRODUCT_CHECKS = (
    "check_switches", "warning_words", "trusted_recipients", "trusted_payees", "trusted_sites",
    "supplier_limits",
)  # fmt: skip


def status_word(rec: dict[str, Any]) -> tuple[str, str]:
    """(plain status word, colour class) for one logbook row. Rows with a "would_" rule are
    old trial rows (before Dec 7, when trial mode only showed what it would block)."""
    rule = str(rec.get("rule") or "")
    check = rec.get("check")
    if check == "account":
        return ("Wrong try", "red") if rule == "login_failed" else ("Account", "grey")
    if check == "store":
        return "System", "grey"
    if check == "money_limit":
        return "Money limit", "amber"
    if check in PRODUCT_CHECKS:  # product switches and the person's own lists
        waits = rule.endswith(("_requested", "_held", "_pending")) or rule == "word_wait"
        return ("Waiting", "amber") if waits else ("Done", "green")
    link = is_link_record(rec)
    if rule == "waiting_for_person":
        return ("Link waits for you" if link else "Waiting for you"), "amber"
    if link and rule == "would_wait":
        return "Link would wait for you (trial)", "amber"
    if link and rule.startswith("would_"):
        return "Link would be blocked (trial)", "amber"
    if link and not rec.get("allowed"):
        return "Link blocked", "red"
    if rule.startswith("would_"):
        return "Would block (trial)", "amber"
    if rule == "approved_by_person":
        return "You said yes", "green"
    if rule == "denied_by_person":
        return "You said no", "red"
    if rec.get("allowed") and rule.startswith("allowed_cleaned"):
        return "Allowed", "green"
    return ("Allowed", "green") if rec.get("allowed") else ("Blocked", "red")


def same_site(request: Request, secure: bool, require: bool = False) -> bool:
    """A POST must come from this site: Origin (if sent) is this site, and Sec-Fetch-Site
    (if sent) says same-origin (or none: typed by the person). require=True (the login
    side, where there is no CSRF token yet): a POST with neither header is refused."""
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site is not None and fetch_site not in ("same-origin", "none"):
        return False
    origin = request.headers.get("origin")
    if origin is None:
        return fetch_site is not None or not require
    host = request.headers.get("host", "")
    schemes = {request.url.scheme} | ({"https"} if secure else set())
    return bool(host) and any(
        hmac.compare_digest(origin.encode(), f"{s}://{host}".encode()) for s in schemes
    )


# ---- look ----------------------------------------------------------------------------------

THEME_COOKIE = "orto_theme"
THEMES = {"dark": "Dark", "light": "Light", "device": "Same as my device"}
THEME_SECONDS = 365 * 24 * 3600
_THEME: contextvars.ContextVar[str] = contextvars.ContextVar("orto_dashboard_theme", default="dark")
_HERE: contextvars.ContextVar[str] = contextvars.ContextVar("orto_dashboard_here", default="")
_BACK_OK = re.compile(
    r"/dashboard(/[A-Za-z0-9._~%:@!$'()*+,;=/-]*)?(\?[A-Za-z0-9._~%:@!$'()*+,;=/&?-]*)?"
)


def theme_of(raw: str | None) -> str:
    """The saved theme from a cookie value: only a known word counts, anything else is Dark."""
    return raw if raw in THEMES else "dark"


def safe_back(raw: str | None) -> str:
    """A place on this dashboard to return to (never another site), else the Overview."""
    if (
        raw and raw.startswith(PATH) and "//" not in raw and "\\" not in raw
        and _BACK_OK.fullmatch(raw)
    ):  # fmt: skip
        return raw
    return PATH + "/"


class ThemeMiddleware:
    """Reads the theme cookie (a known word only) and the page being asked for, so every page
    of the dashboard can draw itself in the chosen theme. No script is involved."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].startswith(PATH):
            jar = {}
            for key, value in scope.get("headers", []):
                if key == b"cookie":
                    jar = SimpleCookie()
                    try:
                        jar.load(value.decode("latin-1"))
                    except Exception:
                        jar = {}
            morsel = jar.get(THEME_COOKIE) if jar else None
            _THEME.set(theme_of(morsel.value if morsel else None))
            query = scope.get("query_string", b"").decode("latin-1")
            _HERE.set(scope["path"] + ("?" + query if query else ""))
            _TOUR.set(_tour_from(scope["path"], query) if scope.get("method") == "GET" else 0)
        await self.app(scope, receive, send)


# ---- the guided tour (Step C): server-rendered, no script, no inline style ----
# One table. Each step: the real page, the target key (data-tour="key" in that page's markup),
# a short title, one plain sentence, what to click, whether the target is a link that carries the
# tour on (click) or only points (look), and what to say when the target is not on the page.
_TOUR: contextvars.ContextVar[int] = contextvars.ContextVar("orto_dashboard_tour", default=0)


class TourStep(NamedTuple):
    page: str
    target: str
    title: str
    text: str
    hint: str
    click: bool = False
    missing: str = ""


TOUR_STEPS = (
    TourStep(
        "/",
        "map",
        "Your Changes map",
        "This map shows what each assistant may do and what changed lately. Open a part to "
        "see the details in plain words.",
        "Nothing to click yet. Press Next.",
    ),
    TourStep(
        "/",
        "waiting",
        "Waiting for you",
        "When an assistant wants to do something that needs your OK, it waits here. You "
        "answer Yes or No. No answer in time counts as No.",
        "Press Next.",
    ),
    TourStep(
        "/",
        "menu-assistants",
        "Assistants & rules",
        "This is where your assistants and their rules live.",
        'Click "Assistants & rules" in the menu.',
        True,
    ),
    TourStep(
        "/assistants",
        "addbtn",
        "Add an assistant",
        "Press this button to give a new assistant its rules.",
        'Click "Add assistant".',
        True,
    ),
    TourStep(
        "/assistants/add",
        "tpl-support",
        "Ready-made rules",
        "Pick a ready-made set: Customer support, Sales questions or Bookings. You may make "
        "it stricter, never looser than the ready-made one.",
        'Click "Use this one".',
        True,
    ),
    TourStep(
        "/assistants/add?template=support",
        "rules",
        "The rules",
        "Each line is one rule in plain words. The rules apply from the first day.",
        "Press Next.",
    ),
    TourStep(
        "/assistants",
        "switchon",
        "Switch an assistant on",
        "Switching on asks for your PIN and a code from your authenticator app. It starts "
        "after 24 hours, and you can cancel until then.",
        "Press Next.",
        missing="Nothing to switch on here: add an assistant first. If you already added "
        "one, it is already waiting or on, so there is no Switch on button.",
    ),
    TourStep(
        "/assistants",
        "money",
        "Money limits",
        "For an assistant that can move money, set how much it may pay alone each time and "
        "each day, and what it may never do. Stricter works at once, looser waits 24 hours.",
        "Press Next.",
        missing="The Money limits button appears once you have an assistant that can move money.",
    ),
    TourStep(
        "/products",
        "menu-products",
        "Products",
        "Here you turn each product on or off with a slide switch: the link check, the "
        "sensitive-data warning, warning words and trusted recipients. On works at once; "
        "off asks for your PIN and a code.",
        "Press Next.",
    ),
    TourStep(
        "/websites",
        "menu-websites",
        "Trusted websites",
        "Websites your assistants may open, and sites that are always blocked.",
        "Press Next.",
    ),
    TourStep(
        "/suppliers",
        "menu-suppliers",
        "Suppliers",
        "Only the people and firms on this list may be paid. Here you see each supplier, "
        "its limits and what was paid. Adding one asks for your PIN and a code.",
        "Press Next.",
    )
    if supplier_mod.SUPPLIERS_LIVE
    else TourStep(
        "/payees",
        "menu-payees",
        "Trusted payees",
        "Only the people and firms on this list may be paid. Adding one asks for "
        "your PIN and a code.",
        "Press Next.",
    ),
    TourStep(
        "/recipients",
        "menu-recipients",
        "Trusted recipients",
        "Email addresses your assistants may write to without asking you. A message with "
        "a card number, ID number or bank account number still waits for your Yes.",
        "Press Next.",
        missing="Trusted recipients is switched off, so it is not in the menu. Switch it "
        "on in Products.",
    ),
    TourStep(
        "/words",
        "menu-words",
        "Warning words",
        "A message with one of these words waits for your Yes. Adding a word works at "
        "once; each word has a slide switch: On at once, Off asks for your PIN and a code.",
        "Press Next.",
        missing="Warning words is switched off, so it is not in the menu. Switch it on "
        "in Products.",
    ),
    TourStep(
        "/logbook",
        "menu-logbook",
        "Logbook",
        "Everything an assistant tried is written here: allowed, waiting or blocked.",
        "Press Next.",
    ),
    TourStep(
        "/reports",
        "menu-reports",
        "Reports",
        "Make a signed report of a time period, to keep or to show someone.",
        "Press Next.",
    ),
    TourStep(
        "/settings",
        "settings",
        "Settings",
        "Your PIN, alerts on this phone, the About you box, the theme and your login.",
        "Press Next.",
    ),
    TourStep(
        "/feedback",
        "feedback",
        "Something does not work",
        "Write down what went wrong, in your own words, so it can be fixed.",
        "Press Next.",
    ),
    TourStep(
        "/help",
        "menu-help",
        "Help",
        "You are done. Help brings this back any time.",
        "Press Next to finish.",
    ),
)
TOUR_K = len(TOUR_STEPS)
TOUR_KEYS = tuple(dict.fromkeys(s.target for s in TOUR_STEPS))
_TOUR_NO_ID = ("settings", "feedback", "money") + tuple(
    k for k in TOUR_KEYS if k.startswith("menu-")
)
_TOUR_MENU_OPEN = ("settings", "feedback")  # in the phone menu's lower part


def _tour_from(path: str, query: str) -> int:
    """The tour step asked for (1..K) when it belongs to this page, else 0 (normal page)."""
    try:
        args = parse_qs(query[:300])
    except ValueError:
        return 0
    raw = (args.get("tour") or [""])[0]
    if not (raw.isascii() and raw.isdigit() and len(raw) <= 3 and 1 <= int(raw) <= TOUR_K):
        return 0
    n = int(raw)
    page, _, want = TOUR_STEPS[n - 1].page.partition("?")
    if path.rstrip("/") != (PATH + page).rstrip("/"):
        return 0
    if want:
        key, _, value = want.partition("=")
        if (args.get(key) or [""])[0] != value:
            return 0
    return n


def _tour_active() -> tuple[int, TourStep] | None:
    n = _TOUR.get()
    return (n, TOUR_STEPS[n - 1]) if n else None


def _tour_url(n: int) -> str:
    page = TOUR_STEPS[n - 1].page
    return f"{PATH}{page}{'&' if '?' in page else '?'}tour={n}#tourhere"


def _tt(key: str, href: str | None = None) -> str:
    """Markup for a tour target: its href (a click target carries the tour to the next step)
    and data-tour="key" (and the id the page scrolls to while it is the active target)."""
    now = _tour_active()
    on = now is not None and now[1].target == key
    out = f'data-tour="{key}"'
    if on and key not in _TOUR_NO_ID:
        out += ' id="tourhere"'
    if href is not None:  # last, so the link reads href="..." right before its text
        out += f' href="{_tour_url(now[0] + 1) if on and now[1].click else href}"'
    return out


def _tour_body_attr() -> str:
    now = _tour_active()
    if not now:
        return ""
    return f' data-tour-on="{now[1].target}" data-tour-act="{"click" if now[1].click else "look"}"'


def _tour_card(body: str) -> str:
    """The callout at the bottom of a tour page (Back, Next, Skip tour)."""
    now = _tour_active()
    if not now:
        return ""
    n, step = now
    note = ""
    if f'data-tour="{step.target}"' not in body:
        note = f'<p class="tour-note">{escape(step.missing or "This part is not on the page right now.")}</p>'
    back = f'<a class="button" href="{_tour_url(n - 1)}">Back</a>' if n > 1 else ""
    nxt = _tour_url(n + 1) if n < TOUR_K else PATH + "/help"
    skip = PATH + step.page
    return (
        f'<aside class="tour-card" role="region" aria-label="Tour">'
        f'<p class="tour-step">Step {n} of {TOUR_K}</p>'
        f'<p class="tour-title">{escape(step.title)}</p><p>{escape(step.text)}</p>{note}'
        f'<p class="muted tour-hint">{escape(step.hint)}</p>'
        f'<div class="tour-acts">{back}<a class="button main" href="{nxt}">'
        f"{'Finish' if n == TOUR_K else 'Next'}</a>"
        f'<a class="tour-skip" href="{skip}">Skip tour</a></div></aside>'
    )


def _tour_css() -> str:
    on = ",".join(f'body[data-tour-on="{k}"] [data-tour="{k}"]' for k in TOUR_KEYS)
    click = ",".join(
        f'body[data-tour-act="click"][data-tour-on="{k}"] [data-tour="{k}"]' for k in TOUR_KEYS
    )

    def pe(sel: str, part: str) -> str:
        return ",".join(f"{s}::{part}" for s in sel.split(","))

    return (
        f"{on}{{position:relative;z-index:30;outline:3px solid var(--teal);outline-offset:3px;"
        "border-radius:10px;animation:tourpulse 1.6s ease-in-out infinite}\n"
        f'{pe(on, "before")}{{content:"";position:absolute;left:28px;top:100%;margin-top:5px;'
        "border:10px solid transparent;border-top:0;border-bottom-color:var(--teal);z-index:70;"
        "pointer-events:none}\n"
        f'{pe(on, "after")}{{content:"Look here";position:absolute;left:10px;top:100%;'
        "margin-top:15px;padding:4px 12px;border-radius:99px;background:var(--teal);"
        "color:var(--on-teal);font:700 14px/1.3 Inter,system-ui,sans-serif;white-space:nowrap;"
        "z-index:70;pointer-events:none;box-shadow:0 6px 16px var(--shadow);"
        "text-decoration:none;font-weight:700;border:0;transform:none;width:auto;height:auto}\n"
        f'{pe(click, "after")}{{content:"Click here"}}\n'
        "@keyframes tourpulse{0%,100%{box-shadow:0 0 0 0 rgba(45,224,194,.55)}"
        "50%{box-shadow:0 0 0 9px rgba(45,224,194,0)}}\n"
        + ",".join(f'body[data-tour-on="{k}"] nav [data-tour="{k}"]' for k in TOUR_KEYS)
        + "{margin-bottom:38px}\n"  # room for the label under a menu item
        'body[data-tour-on="rules"] [data-tour="rules"]{display:block;margin-bottom:40px}\n'
        "body[data-tour-on] main{padding-bottom:340px}\n"
        "body[data-tour-on] nav{padding-bottom:56px}\n"
        "#tourhere{scroll-margin-top:110px}\n"
        "a.button.main{background:var(--grad);color:var(--on-teal);border-color:transparent}\n"
        ".tour-card{position:fixed;left:50%;transform:translateX(-50%);"
        "bottom:max(12px,env(safe-area-inset-bottom,0px));width:min(560px,calc(100% - 24px));"
        "z-index:90;background:var(--bg);border:2px solid var(--teal);border-radius:18px;"
        "padding:12px 16px;box-shadow:0 20px 50px var(--shadow)}\n"
        ".tour-card p{margin:3px 0}\n"
        ".tour-step{font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;"
        "color:var(--teal)}\n"
        '.tour-title{font:700 18px/1.25 "Space Grotesk",Inter,sans-serif}\n'
        ".tour-note{color:var(--amber);font-weight:600}\n"
        ".tour-hint{font-weight:600}\n"
        ".tour-acts{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:8px}\n"
        ".tour-skip{margin-left:auto;color:var(--muted)}\n"
        ".welcome{position:fixed;inset:0;z-index:100;display:flex;align-items:center;"
        "justify-content:center;padding:16px;background:rgba(0,0,0,.6)}\n"
        ".welcome .card{max-width:420px;background:var(--bg);border:2px solid var(--teal);"
        "text-align:center;margin:0}\n"
        ".welcome .row{justify-content:center}\n"
        "@media (prefers-reduced-motion:reduce){body[data-tour-on] [data-tour]{animation:none}}\n"
    )


def _welcome_card() -> str:
    return (
        '<div class="welcome" role="dialog" aria-label="Welcome"><div class="card">'
        "<h2>Welcome to Orto</h2><p>Take a 2-minute tour?</p>"
        '<div class="row"><a class="button main" href="' + PATH + '/?tour=1">Start the tour</a>'
        f'<a class="button" href="{PATH}/">Not now</a></div>'
        '<p class="muted">You can start it again any time from Help.</p></div></div>'
    )


TOUR_TOPICS = (
    ("Changes map", "A picture of what each assistant may do and what changed lately.", 1),
    (
        "Waiting for you",
        "Things an assistant cannot do without your Yes. No answer counts as No.",
        2,
    ),
    ("Assistants & rules", "Your assistants and their rules, in plain words.", 3),
    (
        "Add an assistant (ready-made rules)",
        "Start from ready-made rules for support, sales or bookings, then make them stricter.",
        4,
    ),
    (
        "Switch an assistant on",
        "Needs your PIN and a code from your authenticator app, and starts after 24 hours.",
        7,
    ),
    ("Money limits", "How much an assistant may pay alone, and what it may never do.", 8),
    (
        "Products",
        "Turn the link check, the sensitive-data warning, warning words and trusted recipients on or off.",
        9,
    ),
    ("Trusted websites", "The websites an assistant may open, and the ones that are blocked.", 10),
    (
        ("Suppliers", "The people and firms an assistant may pay, with a limit for each.", 11)
        if supplier_mod.SUPPLIERS_LIVE
        else ("Trusted payees", "The people and firms an assistant may pay.", 11)
    ),
    ("Trusted recipients", "The email addresses an assistant may write to without asking.", 12),
    (
        "Warning words",
        "Words that make a message wait for your Yes, like invoice or IBAN. You choose the list.",
        13,
    ),
    ("Logbook", "Everything an assistant tried, and what happened.", 14),
    ("Reports", "A signed report of a time period, to keep or to show someone.", 15),
    (
        "Settings (PIN, alerts, About you)",
        "Your PIN, alerts on this phone, who you are, theme and login.",
        16,
    ),
    ("Something does not work", "Write down what went wrong, and send it to the Orto team.", 17),
    ("Help", "This page. It brings the tour back any time.", 18),
)


def render_help(csrf) -> str:
    topics = "".join(
        f'<section class="card"><b>{escape(name)}</b><br><span class="muted">{escape(text)}</span><br>'
        f'<a class="button" href="{_tour_url(n)}">Show me</a></section>'
        for name, text, n in TOUR_TOPICS
    )
    return shell(
        "Help",
        "help",
        csrf,
        "<p>Orto stands between your assistants and the things that matter: money, websites and "
        "private data. This page explains every part in plain words.</p>"
        f'<p><a class="button main" href="{_tour_url(1)}">Start the tour</a></p>'
        '<section class="card"><h2>The three colour words</h2>'
        '<p><span class="word green">Allowed</span> the assistant may do it.<br>'
        '<span class="word amber">Waiting for you</span> it needs your Yes first.<br>'
        '<span class="word red">Blocked</span> it is not allowed, whatever it says.</p>'
        '<p class="muted">When you change a rule: stricter works at once, looser waits '
        "24 hours.</p>"
        '<p class="muted" id="retry-note">After you press Allow once, the assistant can retry a '
        "blocked answer that carried an approval id.</p></section>"
        f"<h2>Every part</h2>{topics}",
    )


# One colour palette for the dashboard and the /approvals page (dark, and light).
PALETTE_DARK = (
    "--bg:#040706;--card:rgba(13,19,19,.72);--card2:rgba(255,255,255,.035);"
    "--line:rgba(255,255,255,.1);--edge:rgba(255,255,255,.14);--text:#f3f6f5;--sub:#c3cdcb;"
    "--muted:#8fa29b;--green:#6fd48e;--red:#ff8a80;--amber:#f0b35a;--teal:rgb(45,224,194);"
    "--blue:rgb(29,140,255);--glass:rgba(5,9,9,.72);--on-teal:#03140f;"
    "--inset:rgba(255,255,255,.05);--shadow:rgba(0,0,0,.5);--glow1:rgba(45,224,194,.13);"
    "--glow2:rgba(29,140,255,.09);--amber-bg:rgba(240,179,90,.13);--wash:rgba(45,224,194,.07);"
    "--grad:linear-gradient(100deg,rgb(45,224,194),rgb(29,140,255));color-scheme:dark"
)
PALETTE_LIGHT = (
    "--bg:#f1f5f4;--card:rgba(255,255,255,.82);--card2:rgba(15,24,22,.03);--line:#d5e0dc;"
    "--edge:#c3d1cc;--text:#0f1816;--sub:#33423d;--muted:#55645f;--green:#147a43;"
    "--red:#c0392b;--amber:#9a6200;--teal:#0f7f72;--blue:#1458c8;--glass:rgba(241,245,244,.82);"
    "--on-teal:#fff;--inset:rgba(255,255,255,.9);--shadow:rgba(20,50,44,.16);"
    "--glow1:rgba(15,127,114,.10);--glow2:rgba(20,88,200,.07);--amber-bg:rgba(154,98,0,.09);"
    "--wash:rgba(15,127,114,.06);--grad:linear-gradient(100deg,#0f7f72,#1458c8);"
    "color-scheme:light"
)
STYLE = (
    (
        f":root{{{PALETTE_DARK}}}\n"
        f":root[data-theme=light]{{{PALETTE_LIGHT}}}\n"
        f"@media (prefers-color-scheme:light){{:root:not([data-theme]){{{PALETTE_LIGHT}}}}}\n"
    )
    + """*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--text)}
body{background:radial-gradient(900px 520px at 78% -8%,var(--glow1),transparent 70%),var(--bg)}
body::before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;
background:radial-gradient(760px 480px at 6% 4%,var(--glow2),transparent 70%)}
body{font:15px/1.55 Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--text)}
h1,h2,.brand{font-family:"Space Grotesk",Inter,system-ui,sans-serif;letter-spacing:-.02em}
h1{font-size:28px;line-height:1.15;margin:4px 0 6px}
h2{font-size:19px;margin:22px 0 8px}
header{position:sticky;top:0;z-index:5;display:flex;justify-content:space-between;
align-items:center;gap:12px;padding:12px 20px;
padding-top:calc(12px + env(safe-area-inset-top,0px));border-bottom:1px solid var(--line)}
header::before{content:"";position:absolute;inset:0;z-index:-1;background:var(--glass);
backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}
header::after{content:"";position:absolute;left:12%;right:12%;bottom:-1px;height:1px;
background:linear-gradient(90deg,transparent,var(--teal),transparent);opacity:.35}
.brand{display:inline-flex;align-items:center;min-height:32px;text-decoration:none;color:var(--text)}
.brand svg{display:block}
.brand .t{stroke:var(--teal)}
.brand .tf{fill:var(--teal)}
.brand .beta{font-size:.68rem;font-weight:600;letter-spacing:.04em;margin-left:6px;padding:1px 6px;border-radius:6px;border:1px solid var(--teal);color:var(--teal);text-transform:uppercase}
.top{display:flex;gap:14px;align-items:center;flex-wrap:wrap;justify-content:flex-end}
.top a.muted,.top button.link{display:inline-flex;align-items:center;min-height:44px}
.top form{margin:0}
.themebtn{display:inline-flex;align-items:center;gap:6px;min-height:44px;padding:0 14px;
border-radius:99px;border:1px solid var(--edge);background:var(--card2);color:var(--sub);
font:500 11px/1 "JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;letter-spacing:.12em;
text-transform:uppercase;cursor:pointer}
.themebtn b{color:var(--text);font-weight:600}
.themeset{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}
.themeset form{margin:0}
.themeset button{border-radius:99px}
.themeset button[aria-pressed=true]{background:var(--grad);color:var(--on-teal);border-color:transparent}
.shell{display:grid;grid-template-columns:220px 1fr;min-height:calc(100vh - 57px)}
nav{border-right:1px solid var(--line);padding:16px 10px;position:absolute;top:100%;left:0;width:220px;
height:calc(100vh - 57px);overflow-y:auto;background:var(--bg)}
nav a{display:block;padding:9px 12px;border-radius:10px;text-decoration:none;
color:var(--muted);margin-bottom:2px}
nav a.on{background:var(--card);color:var(--text);border:1px solid var(--line)}
main{padding:20px;max-width:980px;width:100%;grid-column:2}
.narrow{max-width:520px;margin:0 auto;padding:20px 16px}
.muted{color:var(--muted);font-size:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:16px;
margin:12px 0;box-shadow:inset 0 1px 0 var(--inset)}
.tiles{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
.tile .n{font-family:"Space Grotesk",Inter,sans-serif;font-size:34px;font-weight:700}
.green{color:var(--green)}.red{color:var(--red)}.amber{color:var(--amber)}
.grey{color:var(--muted)}
.word{font-weight:700}
.tag{display:inline-block;font-size:12px;font-weight:600;padding:1px 7px;border-radius:9px;
border:1px solid var(--amber);color:var(--amber);margin-left:6px;vertical-align:middle}
.tag.soon{color:var(--muted);border:1px dashed var(--line)}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:9px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:500;font-size:13px}
.boxes{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.zones{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin:10px 0 4px}
.zone{border:1px solid var(--line);border-left:3px solid;border-radius:10px;padding:8px 10px;
font-size:13px}
.zone span{display:block;color:var(--text);font-weight:400;margin-top:2px}
.say{margin:10px 0 0}
code.tool{font-size:12px;color:var(--muted)}
.legend{font-size:13px}
.legend>span{margin-right:14px}
.legend .dot{display:inline-block;width:10px;height:10px;border-radius:50%;
background:currentColor;margin:0 6px 0 12px;vertical-align:-1px}
.legend .dot:first-child{margin-left:0}
label{display:block;font-size:13px;color:var(--muted);margin-top:8px}
textarea{width:100%;min-height:340px;border-radius:12px;border:1px solid var(--line);
background:var(--bg);color:var(--text);font:14px/1.5 "JetBrains Mono",ui-monospace,Menlo,
Consolas,monospace;padding:10px 12px;margin:4px 0 8px}
details summary{cursor:pointer;font-weight:600;min-height:32px}
pre.help{white-space:pre-wrap;font-size:13px;color:var(--muted)}
pre.copy{white-space:pre-wrap;font-size:13px;-webkit-user-select:all;user-select:all;
background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px;overflow-x:auto}
.on-off{font-weight:700}
button.switch{display:inline-flex;align-items:center;gap:10px;min-height:44px;min-width:44px;
padding:0 6px;border:0;border-radius:99px;background:transparent;color:var(--text);
line-height:1;cursor:pointer}
button.switch .track{position:relative;display:inline-block;flex:none;width:52px;height:30px;
border-radius:99px;background:var(--muted);border:1px solid var(--edge);transition:background .15s}
button.switch .track::after{content:"";position:absolute;top:3px;left:3px;width:22px;height:22px;
border-radius:50%;background:var(--bg);box-shadow:0 1px 3px rgba(0,0,0,.35);
transition:transform .15s}
button.switch[aria-pressed=true] .track{background:var(--green)}
button.switch[aria-pressed=true] .track::after{transform:translateX(22px)}
button.switch .state{min-width:2.2em;font-weight:700;text-align:left}
button.switch[aria-pressed=true] .state{color:var(--green)}
button.switch[aria-pressed=false] .state{color:var(--muted)}
button.switch:focus-visible{outline:3px solid var(--teal);outline-offset:2px}
button.switch:disabled{cursor:default;opacity:.85}
button.switch.pending .state{color:var(--amber);min-width:0}
@media (prefers-reduced-motion:reduce){button.switch .track,button.switch .track::after{transition:none}}
input{width:100%;min-height:44px;border-radius:12px;border:1px solid var(--line);
background:var(--bg);color:var(--text);font:inherit;padding:0 12px;margin:4px 0 8px}
button,.button{display:inline-block;min-height:44px;padding:0 18px;border-radius:12px;
border:1px solid var(--line);background:transparent;color:var(--text);font:inherit;
font-weight:600;cursor:pointer;text-decoration:none;line-height:42px}
button.main{background:var(--grad);color:var(--on-teal);border-color:transparent}
button.yes{background:var(--green);color:var(--on-teal);border-color:transparent}
button.no{border-color:var(--red);color:var(--red)}
button.link{border:0;min-height:0;padding:0;line-height:inherit;color:var(--muted);
font-weight:400;text-decoration:underline}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.row .grow{flex:1}
.msg{border-left:3px solid var(--amber);padding:8px 12px;margin:12px 0;background:var(--card);
border-radius:0 10px 10px 0}
.msg.ok{border-color:var(--green)}.msg.bad{border-color:var(--red)}
code,.code{font-family:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;
word-break:break-all}
.code.big,.codes{-webkit-user-select:all;user-select:all}
.savedbox{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px}
.savedtick{width:26px;min-height:26px;height:26px;margin:0}
.savedlabel{margin:0;font-size:16px;color:var(--text)}.savedbox .nextlink,.savedbox .nexthint{flex-basis:100%}
.nextlink{opacity:.35;pointer-events:none}.nexthint{margin-top:6px}
.savedtick:checked ~ .nextlink{opacity:1;pointer-events:auto}.savedtick:checked ~ .nexthint{display:none}
@media print{header,.savedbox,.nexthint{display:none}}
.codes{display:grid;grid-template-columns:repeat(2,1fr);gap:6px;font-size:18px}
ul.plain{padding-left:18px}
label.check{display:flex;gap:10px;align-items:center;font-size:15px;color:var(--text);margin:8px 0 12px}
label.check input{width:22px;min-height:22px;height:22px;margin:0}
.big{font-size:20px}
.mapwrap{padding:8px}
.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.cm-how{margin:6px 0 22px;padding:14px 18px;border:1px solid var(--line);border-radius:16px;
background:var(--card);color:var(--sub);font-size:14px}
.cm-how b{color:var(--text)}
.backlink{display:none;margin:0 0 12px}
.backlink a{display:inline-flex;align-items:center;min-height:44px}
@media (max-width:760px){.backlink{display:block}.cm-more{display:none}}
.cm-mono,.cm-idx{font:500 11px/1.4 "JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;
letter-spacing:.16em;text-transform:uppercase;color:var(--muted)}
.cm-root{position:relative;margin:0 auto 30px;max-width:620px}
.cm-root::after{content:"";position:absolute;left:50%;top:100%;height:30px;width:1px;
background:linear-gradient(var(--teal),var(--line))}
.cm-rootd,.cm-part{position:relative;background:var(--card);border:1px solid var(--line);
border-radius:20px;
box-shadow:inset 0 1px 0 var(--inset),0 14px 34px -22px var(--shadow);
transition:border-color .25s,box-shadow .25s,transform .25s}
.cm-rootd{overflow:hidden;border-color:var(--edge);
box-shadow:inset 0 1px 0 var(--inset),0 0 0 1px transparent,0 22px 60px -28px var(--teal)}
.cm-rootd::before{content:"";position:absolute;left:0;right:0;top:0;height:2px;background:var(--grad)}
.cm-rootd::after{content:"";position:absolute;left:50%;top:-90px;width:340px;height:170px;
transform:translateX(-50%);background:radial-gradient(closest-side,var(--glow1),transparent);
pointer-events:none}
.cm-rootd summary,.cm-part summary{position:relative;z-index:1;display:grid;
grid-template-columns:1fr auto;align-items:center;gap:4px 10px;min-height:76px;
padding:14px 18px;cursor:pointer;list-style:none;border-radius:20px}
.cm-rootd summary{min-height:84px;padding-right:46px}
.cm-rootd summary .cm-tags{grid-row:1/3}
summary::-webkit-details-marker{display:none}
.cm-rootd summary::after,.cm-part summary::after{content:"";position:absolute;right:20px;bottom:24px;
width:8px;height:8px;border-right:2px solid var(--muted);
border-bottom:2px solid var(--muted);transform:rotate(45deg);transition:transform .25s}
.cm-rootd[open]>summary::after,.cm-part[open]>summary::after{transform:rotate(-135deg);bottom:20px}
.cm-rootd summary::after{top:50%;bottom:auto;margin-top:-6px}
.cm-ass{display:flex;flex-direction:column;gap:2px}
.cm-ass b{font:600 22px/1.2 Inter,system-ui,sans-serif;letter-spacing:-.02em;display:flex;
align-items:center;gap:10px}
.cm-led{width:10px;height:10px;border-radius:50%;background:var(--teal);
box-shadow:0 0 0 4px var(--wash),0 0 14px var(--teal)}
.cm-name{grid-column:1/-1;grid-row:2;padding-right:22px;font:600 17px/1.3 Inter,system-ui,sans-serif;
letter-spacing:-.01em}
.cm-idx{grid-column:1;grid-row:1;white-space:nowrap}
.cm-tags{grid-column:2;grid-row:1;display:flex;align-items:center;gap:8px;flex-wrap:wrap;
justify-content:flex-end}
.cm-grid{position:relative;display:grid;grid-template-columns:repeat(4,1fr);gap:44px 16px;
align-items:start;padding-top:22px}
.cm-grid::before{content:"";position:absolute;left:calc(12.5% - 6px);right:calc(12.5% - 6px);
top:0;height:1px;background:linear-gradient(90deg,transparent,var(--teal) 18%,var(--blue) 82%,transparent);
opacity:.7}
.cm-grid:has(>[open])::before{display:none}
.cm-part::before{content:"";position:absolute;left:50%;top:-23px;height:22px;width:1px;
background:linear-gradient(var(--teal),var(--line))}
.cm-part::after{content:"";position:absolute;left:50%;top:-24px;width:5px;height:5px;
margin-left:-2px;border-radius:50%;background:var(--teal);opacity:.8}
.cm-part[open]{grid-column:1/-1;border-color:var(--edge);
box-shadow:inset 0 1px 0 var(--inset),0 24px 60px -30px var(--teal)}
.cm-part summary:hover,.cm-rootd summary:hover{background:var(--card2)}
.cm-part:hover{border-color:var(--edge);transform:translateY(-1px)}
.cm-part:focus-within,.cm-rootd:focus-within{border-color:var(--teal)}
.cm-part.lit{border-color:rgba(45,224,194,.28);
background:linear-gradient(180deg,var(--wash),transparent 60%),var(--card);
box-shadow:inset 0 1px 0 var(--inset),0 0 26px -10px var(--teal)}
.cm-part.wait{border-color:rgba(240,179,90,.45);
background:linear-gradient(180deg,var(--amber-bg),transparent 60%),var(--card);
box-shadow:inset 0 1px 0 var(--inset),0 0 26px -10px var(--amber)}
.cm-part.wait::before{background:linear-gradient(var(--amber),var(--line))}
.cm-part.wait::after{background:var(--amber)}
.cm-badge{display:inline-flex;align-items:center;justify-content:center;min-width:26px;height:26px;
padding:0 9px;border-radius:99px;background:var(--grad);color:var(--on-teal);
font:700 13px/1 Inter,system-ui,sans-serif;box-shadow:0 0 16px -2px var(--teal)}
.cm-badge.wait{background:var(--amber);box-shadow:0 0 16px -2px var(--amber)}
:root[data-theme=light] .cm-badge.wait{color:#fff}
.cm-wait{font:600 11px/1 "JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;
letter-spacing:.12em;text-transform:uppercase;color:var(--amber)}
.cm-notes{font-size:12px;color:var(--muted)}
.cm-body{position:relative;z-index:1;padding:0 18px 18px}
.cm-lines{list-style:none;margin:0 0 10px;padding:0;display:grid;
grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:8px}
.cm-lines a{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-height:44px;padding:8px 14px;
border:1px solid var(--line);border-radius:14px;text-decoration:none;font-size:14px;
background:var(--card2);transition:border-color .2s,background-color .2s}
.cm-lines a:hover,.cm-lines a.sel{border-color:var(--teal);background:var(--wash)}
.cm-detail{padding:4px 16px 8px;border:1px solid var(--line);border-radius:16px;
background:var(--card2)}
.cm-detail h3{font:500 11px/1.4 "JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;
letter-spacing:.16em;text-transform:uppercase;margin:16px 0 6px;color:var(--muted)}
.cm-detail h3:first-child{margin-top:12px;color:var(--text);font-size:12px}
.cm-detail .card{margin:8px 0;border-radius:14px}
.cm-detail button,.cm-detail .button{border-radius:99px;padding:0 20px;
line-height:42px}
.cm-detail .button{border-color:var(--edge)}
.cm-detail button.main{box-shadow:0 8px 22px -12px var(--teal)}
@media (max-width:1000px){.cm-grid{grid-template-columns:repeat(2,1fr)}
.cm-grid::before{left:calc(25% - 8px);right:calc(25% - 8px)}}
@media (max-width:760px){.cm-grid{grid-template-columns:1fr;gap:14px;padding:0 0 0 22px}
.cm-grid::before{display:block;left:6px;right:auto;top:-30px;bottom:30px;width:1px;height:auto;
background:linear-gradient(var(--teal),var(--blue) 70%,transparent)}
.cm-grid:has(>[open])::before{display:block}
.cm-part::before{left:-16px;top:38px;width:16px;height:1px;
background:linear-gradient(90deg,var(--teal),var(--line))}
.cm-part.wait::before{background:linear-gradient(90deg,var(--amber),var(--line))}
.cm-part::after{left:-19px;top:36px;margin:0}
.cm-root{margin-bottom:34px}.cm-root::after{left:6px;height:34px}
.cm-body{padding:0 12px 14px}.cm-detail{padding:2px 12px 6px}
.cm-rootd summary,.cm-part summary{min-height:68px;padding:12px 14px}
.cm-lines{grid-template-columns:1fr}.cm-rootd summary{padding-right:46px}}
.teal{color:var(--teal)}
textarea.notebox{min-height:90px}
.note{border-top:1px solid var(--line);padding-top:6px}
.notetext{white-space:pre-wrap;word-break:break-word;margin:4px 0}
.card.change{background:var(--card2)}
.menu-toggle,.menu-btn,.menu-scrim,.navfoot{display:none}
.hbadge{display:inline-flex;align-items:center;justify-content:center;gap:6px;margin-left:auto;
min-height:36px;padding:0 12px;border-radius:99px;border:1px solid var(--amber);
background:var(--amber-bg);color:var(--amber);font-weight:700;text-decoration:none}
@media (max-width:760px){
.shell{grid-template-columns:1fr}
.menu-toggle{display:block;position:fixed!important;left:-9999px!important;top:0;width:1px!important;
height:1px!important;min-height:0!important;padding:0!important;margin:0!important;border:0!important;opacity:0}
.menu-btn{display:flex;flex-direction:column;justify-content:center;gap:5px;width:48px;height:48px;
padding:0 13px;flex:none;border-radius:14px;border:1px solid var(--line);background:var(--card);cursor:pointer}
.menu-btn i{display:block;height:2px;border-radius:2px;background:var(--text);transition:transform .22s ease,opacity .22s ease}
.menu-toggle:checked ~ header .menu-btn i:nth-child(1){transform:translateY(7px) rotate(45deg)}
.menu-toggle:checked ~ header .menu-btn i:nth-child(2){opacity:0}
.menu-toggle:checked ~ header .menu-btn i:nth-child(3){transform:translateY(-7px) rotate(-45deg)}
.menu-toggle:focus-visible ~ header .menu-btn,nav a:focus-visible,nav button:focus-visible{
outline:2px solid var(--teal);outline-offset:2px}
header{position:sticky;top:0;z-index:60;justify-content:flex-start;gap:12px;padding:10px 14px;
padding-top:calc(10px + env(safe-area-inset-top,0px))}
header .top{display:none}
.hbadge{display:inline-flex;align-items:center;justify-content:center;gap:6px;margin-left:auto;
min-width:44px;min-height:44px;padding:0 12px;border-radius:99px;border:1px solid var(--amber);
background:var(--amber-bg);color:var(--amber);font-weight:700;text-decoration:none}
.menu-scrim{display:block;position:fixed;inset:0;z-index:40;background:rgba(0,0,0,.55);opacity:0;
visibility:hidden;pointer-events:none;touch-action:none;overscroll-behavior:contain;
transition:opacity .22s ease,visibility 0s linear .22s}
nav{position:absolute;left:0;right:0;top:100%;width:auto;height:auto;z-index:50;display:flex;
flex-direction:column;gap:2px;max-height:calc(100vh - 68px - env(safe-area-inset-top,0px));
max-height:calc(100dvh - 68px - env(safe-area-inset-top,0px));overflow-y:auto;
overscroll-behavior:contain;-webkit-overflow-scrolling:touch;border:0;
padding:6px 12px 14px;background:var(--glass);
backdrop-filter:blur(22px) saturate(140%);-webkit-backdrop-filter:blur(22px) saturate(140%);
border-radius:0 0 26px 26px;border-bottom:1px solid var(--line);
box-shadow:0 30px 60px -20px var(--shadow);opacity:0;transform:translateY(-12px);visibility:hidden;
pointer-events:none;transition:opacity .22s ease,transform .22s ease,visibility 0s linear .22s}
nav::after{content:"";position:absolute;left:12%;right:12%;bottom:-1px;height:2px;
background:linear-gradient(90deg,transparent,var(--teal),var(--blue),transparent)}
.menu-toggle:checked ~ header nav{opacity:1;transform:none;visibility:visible;pointer-events:auto;
transition:opacity .22s ease,transform .22s ease,visibility 0s}
.menu-toggle:checked ~ .shell .menu-scrim{opacity:1;visibility:visible;pointer-events:auto;
transition:opacity .22s ease,visibility 0s}
@media (prefers-reduced-motion:reduce){nav,.menu-scrim,.menu-btn i{transition:none!important}}
nav a{display:flex;align-items:center;justify-content:space-between;min-height:44px;padding:0 16px;
margin:0;font-size:16px;color:var(--text);border:1px solid transparent;border-radius:14px}
nav a.on{background:var(--wash);border-color:var(--edge);box-shadow:inset 3px 0 0 var(--teal);font-weight:600}
.navfoot{display:flex;flex-wrap:wrap;align-items:center;gap:0 4px;margin-top:4px;padding-top:4px;
border-top:1px solid var(--line)}
.navfoot form{margin:0}
.navfoot a{min-height:44px;font-size:15px;color:var(--muted);padding:0 12px}
.navfoot .themebtn,.navfoot button.link{display:flex;align-items:center;min-height:44px;padding:0 12px;
border:0;border-radius:12px;background:none;color:var(--muted);font:inherit;font-size:15px;
letter-spacing:0;text-transform:none;text-decoration:none;cursor:pointer;text-align:left}
.navfoot .themebtn b{color:var(--teal);font-weight:600}
main{padding:16px;grid-column:1}
.tiles,.boxes,.zones{grid-template-columns:1fr}
}
.badge{display:inline-block;min-width:20px;padding:0 6px;margin-left:6px;border-radius:99px;
background:var(--amber);color:var(--bg);font-size:12px;font-weight:700;line-height:20px;
text-align:center}
.waitcard .ttl{font-size:18px;font-weight:700;margin:6px 0;overflow-wrap:anywhere}
.acts button,.acts .button{min-width:150px;text-align:center}
.help summary{color:var(--muted);font-weight:500}
td.why{font-weight:600}
.filters a{display:inline-flex;align-items:center;min-height:44px;padding:0 12px}
a.inl{display:inline-block;padding:10px 0}
tr.day td{background:var(--card);color:var(--muted);padding:8px}
@media (max-width:600px){
body{overflow-wrap:anywhere}
table,thead,tbody,tr,td{display:block;width:100%}
thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
tr{display:flex;flex-direction:column;border:1px solid var(--line);border-radius:14px;
padding:10px 12px;margin:10px 0;background:var(--card)}
td{border:0;padding:2px 0}
td::before{content:attr(data-label);display:block;color:var(--muted);font-size:12px}
tr.day{padding:2px 12px;border:0;background:none;margin:14px 0 0}
tr.day td{background:none;padding:0}
td.why{order:-1;font-size:16px}
td.why::before{content:none}
.acts button,.acts form,.acts .button{flex:1 1 140px}
.acts button{width:100%}
}
.soonitem{display:block;padding:9px 12px;color:var(--muted);margin-bottom:2px}
.sg-list{list-style:none;margin:6px 0 0;padding:0;border:1px solid var(--edge);
border-radius:12px;background:var(--bg);overflow:hidden}
.sg-list[hidden],.sg-note[hidden]{display:none}
.sg-opt{display:flex;justify-content:space-between;align-items:center;gap:10px;
padding:9px 12px;border-top:1px solid var(--line);overflow-wrap:anywhere}
.sg-opt:first-child{border-top:0}
.sg-badge{flex:none;border:1px solid var(--red);color:var(--red);border-radius:99px;
padding:1px 10px;font-size:12px;white-space:nowrap}
.sg-note{border-left:3px solid var(--amber);padding:6px 12px;margin:8px 0;
background:var(--card2);border-radius:0 10px 10px 0;color:var(--text)}
button:disabled{opacity:.45;cursor:not-allowed}
.pill{display:inline-block;border-radius:99px;padding:1px 10px;font-size:12px;
border:1px solid var(--line);white-space:nowrap}
.pill.ok{color:var(--green);border-color:var(--green)}
.pill.wait{color:var(--amber);border-color:var(--amber)}
.sup-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px 14px;
margin:10px 0}
.sup-grid div{min-width:0}
.sup-grid dt{color:var(--muted);font-size:13px}
.sup-grid dd{margin:0;font-weight:600;overflow-wrap:anywhere}
.sup-boxes{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:0 12px}
.sup-note{margin:6px 0;border-left:3px solid var(--edge);padding:2px 10px;overflow-wrap:anywhere}
.pwbox{display:flex;gap:8px;align-items:stretch}
.pwbox input{flex:1;min-width:0}
.pwbox button.pwshow{flex:none;min-width:64px;min-height:44px;padding:0 12px;border-radius:10px;
border:1px solid var(--edge);background:transparent;color:var(--muted);font:inherit;cursor:pointer}
.pwbox button.pwshow:focus-visible{outline:3px solid var(--teal);outline-offset:2px}
body{cursor:default;caret-color:transparent}
input,textarea,select,[contenteditable]{caret-color:auto}
input:not([type=checkbox]):not([type=radio]),textarea{cursor:text}
label,button,.button,h1,h2,h3,nav,summary,.brand,.pill{-webkit-user-select:none;user-select:none}
label.check,label.check input{cursor:pointer}
input:disabled{opacity:.45;cursor:not-allowed}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
"""
)
STYLE += _tour_css()


def _doc(
    title: str,
    body: str,
    refresh: bool = False,
    script: bool = False,
    body_attr: str = "",
    suggest: bool = False,
) -> str:
    meta = '<meta http-equiv="refresh" content="60">' if refresh else ""
    js = f'<script src="{PATH}/alerts-worker.js" defer></script>' if script else ""
    if suggest:
        js += f'<script src="{SUGGEST_JS_PATH}" defer></script>'
    if 'type="password"' in body:
        js += f'<script src="{SHOWPW_JS_PATH}" defer></script>'
    theme = _THEME.get()
    mark = f' data-theme="{theme}"' if theme in ("dark", "light") else ""
    return (
        f'<!doctype html><html lang="en"{mark}><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{escape(title)} - Orto</title>{meta}"
        f'<link rel="manifest" href="{PATH}/manifest.webmanifest">'
        f'<link rel="icon" href="{PATH}/icon-32.png" sizes="32x32" type="image/png">'
        f'<link rel="apple-touch-icon" href="{PATH}/icon-180.png">'
        '<meta name="theme-color" content="#040706">'
        f'<link rel="stylesheet" href="{PATH}/style.css">{js}</head><body{body_attr}>{body}</body></html>'
    )


def wait_words(seconds: int) -> str:
    """How long to wait, in plain words (rounded up): "30 seconds", "3 minutes"."""
    seconds = max(1, int(seconds))
    if seconds < 60:
        return _plural(seconds, "second")
    minutes = -(-seconds // 60)
    return _plural(minutes, "minute")


def wait_text(seconds: int) -> str:
    if seconds <= 0:
        return WAIT_TEXT
    return f"Too many wrong tries. Please wait {wait_words(seconds)} and try again. Nothing was changed."


def _message(message: tuple[str, str] | None) -> str:
    if not message:
        return ""
    kind, text = message
    if text == WAIT_TEXT:  # say how long, when this login knows it
        text = wait_text(_WAIT_LEFT.get())
    return f'<p class="msg {escape(kind)}" role="status">{escape(text)}</p>'


# The Orto logo ("Scan line", Owner Dec 6): the simple mark and the wordmark, drawn inline so
# it needs no extra file and no inline style (the colours come from style.css, light and dark).
BRAND_SVG = (
    '<svg viewBox="0 0 95 32" width="78" height="26" aria-hidden="true" focusable="false">'
    '<circle cx="16" cy="16" r="10.6" fill="none" stroke="currentColor" stroke-width="2.8"/>'
    '<path class="tf" d="M8.61 15.6H23.39A7.4 7.4 0 1 1 8.61 15.6Z" fill="#4fd1bd" opacity=".55"/>'
    '<path class="t" d="M1 12.6H31" stroke="#4fd1bd" stroke-width="2.6"/>'
    '<g transform="translate(41 1)" fill="none" stroke="currentColor" stroke-width="2.9">'
    '<circle cx="9.3" cy="15" r="7.8"/><path d="M22.9 24V11M22.9 17.6C22.9 14 25 12.45 29.2 12.45"/>'
    '<path d="M34.4 7V19.8C34.4 21.9 35.4 22.55 38.2 22.55M31.2 12.45H38.4"/>'
    '<circle cx="47.5" cy="17.5" r="5.2"/></g></svg>'
)


def _brand() -> str:
    return f'<a class="brand" href="{PATH}/" aria-label="Orto beta">{BRAND_SVG}<span class="beta">beta</span></a>'


def plain_page(title: str, body: str, message: tuple[str, str] | None = None) -> str:
    """A page before login (no menu)."""
    return _doc(
        title,
        f"<header>{_brand()}</header>"
        f'<div class="narrow"><h1>{escape(title)}</h1>{_message(message)}{body}</div>',
    )


def shell(
    title: str, active: str, csrf: str, body: str, message=None, refresh=False, suggest=False
) -> str:
    """A page after login: glass header, the menu (bottom bar on a phone)."""
    count = _WAITING_N.get()
    live = supplier_mod.SUPPLIERS_LIVE

    def menu_item(key: str, text: str, href: str) -> str:
        if key == "suppliers" and not live:  # Coming soon: a name and a tag, nothing to click
            return f'<span class="soonitem">{escape(text)} <span class="tag soon">Coming soon</span></span>'
        return (
            f'<a class="{"on" if key == active or (key == "changes" and active == "waiting") else ""}"'
            f" {_tt('menu-' + key, href)}>{escape(text)}</a>"
        )

    links = "".join(
        menu_item(key, text, href)
        for key, text, href in MENU
        if MENU_PRODUCTS.get(key) not in _OFF_PRODUCTS.get() and not (key == "payees" and live)
    )
    top = (
        f'<div class="top"><a class="muted" {_tt("settings", PATH + "/settings")}>Settings</a>'
        f'<a class="muted" href="{PATH}/help">Help</a>'
        f'<a class="muted" {_tt("feedback", PATH + "/feedback")}>Something does not work</a>'
        f'<form method="post" action="{PATH}/logout">{_csrf(csrf)}'
        '<button class="link" type="submit">Log out</button></form></div>'
    )
    badge = (
        f'<a class="hbadge" href="{PATH}/#waiting" aria-label="{count} waiting for you">{count}'
        '<span aria-hidden="true"> waiting</span></a>'
        if count
        else ""
    )
    burger = (
        '<label class="menu-btn" for="menu" role="button" aria-label="Open menu">'
        "<i></i><i></i><i></i></label>"
    )
    settings_on = ' class="on"' if active == "settings" else ""
    feedback_on = ' class="on"' if active == "feedback" else ""
    foot = (
        '<div class="navfoot">'
        f"<a{settings_on} {_tt('settings', PATH + '/settings')}>Settings</a>"
        f"<a{feedback_on} {_tt('feedback', PATH + '/feedback')}>Something does not work</a>{_theme_cycle(csrf, True)}"
        f'<form method="post" action="{PATH}/logout">{_csrf(csrf)}'
        '<button class="link" type="submit">Log out</button></form></div>'
    )
    main = f"<main><h1>{escape(title)}</h1>{_banner()}{_message(message)}{body}</main>"
    now = _tour_active()
    opened = ""
    if now and (now[1].target.startswith("menu-") or now[1].target in _TOUR_MENU_OPEN):
        opened = " checked"  # the phone menu is shown open so the arrow can be seen
    return _doc(
        title,
        f'<input class="menu-toggle" type="checkbox" id="menu" aria-label="Menu"{opened}>'
        f'<header>{burger}{_brand()}{badge}{top}<nav aria-label="Menu">{links}{foot}</nav></header>'
        '<div class="shell">'
        '<label class="menu-scrim" for="menu" aria-hidden="true"></label>'
        f"{main}</div>" + _tour_card(main + links + top + foot),
        refresh,
        body_attr=_tour_body_attr(),
        suggest=suggest,
    )


def _theme_form(
    csrf: str, choice: str, label: str, css: str = "", pressed: bool | None = None
) -> str:
    state = "" if pressed is None else f' aria-pressed="{"true" if pressed else "false"}"'
    return (
        f'<form method="post" action="{PATH}/theme">{_csrf(csrf)}{_hidden("theme", choice)}'
        f'{_hidden("back", _HERE.get())}<button class="{css}" type="submit"{state}>'
        f"{escape(label)}</button></form>"
    )


def _theme_cycle(csrf: str, arrow: bool = False) -> str:
    """The compact switch (top bar / phone menu): one button that moves to the next theme."""
    now = _THEME.get()
    nxt = {"dark": "light", "light": "device", "device": "dark"}[now]
    if arrow:
        now_word = "Device" if now == "device" else THEMES[now]
        nxt_word = "Device" if nxt == "device" else THEMES[nxt]
        label = f"Theme: <b>{escape(now_word)}</b>&nbsp;&rarr;&nbsp;{escape(nxt_word)}"
    else:
        label = f"Theme <b>{escape(THEMES[now] if now != 'device' else 'Device')}</b>"
    return (
        f'<form method="post" action="{PATH}/theme">{_csrf(csrf)}{_hidden("theme", nxt)}'
        f"{_hidden('back', _HERE.get())}"
        f'<button class="themebtn" type="submit" title="Change to: {escape(THEMES[nxt])}">'
        f"{label}</button></form>"
    )


def _theme_section(csrf: str) -> str:
    now = _THEME.get()
    buttons = "".join(
        _theme_form(csrf, key, label, "", key == now) for key, label in THEMES.items()
    )
    return (
        '<section class="card"><h2>Theme</h2><p class="muted">How the dashboard looks. '
        "&quot;Same as my device&quot; follows your phone or computer.</p>"
        f'<div class="themeset">{buttons}</div></section>'
    )


def _banner() -> str:
    text = _BANNER.get()
    if not text:
        return ""
    return f'<p class="msg bad" role="alert"><b>{escape(text)}</b></p>'


def any_raise(in_force: dict, values: dict, currency: Any) -> bool:
    """Does saving `values` raise any money limit in force (review finding 18)?"""
    for name, value in values.items():
        old = in_force.get(name, (None, None))
        if is_raise(name, old[0], old[1], value, currency if value is not None else None):
            return True
    return False


def _csrf(csrf: str) -> str:
    return f'<input type="hidden" name="csrf" value="{escape(csrf, quote=True)}">'


def _hidden(name: str, value: str) -> str:
    return f'<input type="hidden" name="{escape(name, quote=True)}" value="{escape(value, quote=True)}">'


def _field(
    label: str, name: str, kind: str = "text", auto: str = "off", value: str = "", fid: str = ""
) -> str:
    fid = fid or "f_" + re.sub(r"[^a-z0-9]", "_", name.lower())
    val = f' value="{escape(value, quote=True)}"' if value else ""
    return (
        f'<label for="{fid}">{escape(label)}</label>'
        f'<input id="{fid}" name="{escape(name, quote=True)}" type="{kind}" '
        f'autocomplete="{auto}"{val}>'
    )


def _pin_field(label: str, name: str) -> str:
    """A 6-digit PIN box: no more than 6 characters can be typed, a number keypad on
    phones, and the browser asks for exactly 6 numbers before it sends the form."""
    return (
        f'<label for="f_{name}">{escape(label)}</label>'
        f'<input id="f_{name}" name="{name}" type="password" autocomplete="off" '
        'inputmode="numeric" maxlength="6" minlength="6" pattern="[0-9]{6}" '
        'title="6 numbers" required>'
    )


def _suggest_field(
    label: str, name: str, kind: str, auto: str, sg_kind: str, part: str = "", fid: str = ""
) -> str:
    """A text box with the suggestions list under it (see SUGGEST_JS in web_app.py): what is
    already in the system and matches what is typed. Works without the script too."""
    fid = fid or "f_" + re.sub(r"[^a-z0-9]", "_", name.lower())
    return (
        f'<div class="sg"><label for="{fid}">{escape(label)}</label>'
        f'<input id="{fid}" name="{escape(name, quote=True)}" type="{kind}" autocomplete="{auto}" '
        f'data-sg-kind="{escape(sg_kind, quote=True)}" data-sg-part="{escape(part, quote=True)}" '
        f'data-sg-list="sg-list-{fid}" data-sg-note="sg-note-{fid}">'
        f'<ul class="sg-list" id="sg-list-{fid}" aria-label="Already in the system" hidden></ul>'
        f'<p class="sg-note" id="sg-note-{fid}" role="status" hidden>{escape(USED_TEXT)}</p></div>'
    )


def _code_field(label: str = "Code from your authenticator app, or a backup code") -> str:
    return _field(label, "code", "text", "one-time-code")


# ---- pages before login ---------------------------------------------------------------------


def render_setup(message=None, keep: dict | None = None) -> str:
    """`keep` = what was typed in the boxes that are not passwords, given back after a mistake
    (a password is never sent back to the page)."""
    keep = keep or {}
    return plain_page(
        "Make your Orto account",
        '<p class="muted">This is your own login for this Orto. The one-time setup code is '
        "shown in the window where Orto was started.</p>"
        f'<form class="card" method="post" action="{PATH}/setup">'
        + _field(
            "Setup code (from the Orto window)", "setup_code", value=keep.get("setup_code", "")
        )
        + _field("Your email address", "email", "email", "username", keep.get("email", ""))
        + _field("Password (at least 12 characters)", "password", "password", "new-password")
        + _field("Password again", "password2", "password", "new-password")
        + _field("Your name (optional)", "name", "text", "name", keep.get("name", ""))
        + _field("Company (optional)", "company", "text", "organization", keep.get("company", ""))
        + '<button class="main" type="submit">Make my account</button></form>',
        message,
    )


def render_enroll(
    secret: str, email: str, csrf: str, message=None, action="setup", confirm: str = ""
) -> str:
    uri = two_step.otpauth_uri(secret, email)
    if action == "setup":
        target, extra = f"{PATH}/setup/two-step", ""
    else:  # moving to a new app: finished only with this page's single-use token
        target, extra = f"{PATH}/settings/authenticator/finish", _hidden("confirm", confirm)
    return plain_page(
        "Set up your authenticator app",
        '<div class="card"><h2>Step 1: add Orto to your authenticator app</h2>'
        "<p>On your phone, tap the button. Your authenticator app opens and adds Orto by "
        "itself.</p>"
        f'<p><a class="button main" href="{escape(uri, quote=True)}">Open in authenticator app</a></p>'
        "<p>That did not work, or you use another device? Choose <b>add account</b> and "
        "<b>enter a setup key</b> in the app, then type this key (touch it to select it, "
        "then copy it):</p>"
        f'<p class="code big">{escape(two_step.group(secret))}</p>'
        '<p class="muted">Account: Orto. Type of key: time based.</p>'
        + _warning(
            "Save this key now. It stays on this page until you press the button below."
            if action == "setup"
            else "Keep this key until the new app works here. It is shown only once."
        )
        + "</div>"
        f'<form class="card" method="post" action="{target}">{_csrf(csrf)}{extra}'
        "<h2>Step 2: type the code</h2>"
        + _field("The 6-digit code the app shows now", "code", "text", "one-time-code")
        + '<button class="main" type="submit">Turn on two-step login</button></form>',
        message,
    )


def render_new_app_again(csrf: str, confirm: str, message=None) -> str:
    """A wrong code while moving to a new app: try again. The key is never shown again."""
    return plain_page(
        "Set up your authenticator app",
        '<p class="muted">The key is shown only once. If you did not add it to the new app, '
        f'<a href="{PATH}/settings">start again from Settings</a>. This must be finished '
        "within 10 minutes.</p>"
        f'<form class="card" method="post" action="{PATH}/settings/authenticator/finish">'
        f"{_csrf(csrf)}{_hidden('confirm', confirm)}"
        + _field("The 6-digit code the new app shows now", "code", "text", "one-time-code")
        + '<button class="main" type="submit">Turn on the new app</button></form>',
        message,
    )


def render_backup_codes(codes: list[str], next_url: str = PATH) -> str:
    items = "".join(f"<span>{escape(c)}</span>" for c in codes)
    return plain_page(
        "Your backup codes",
        '<div class="card"><p>Write these 10 codes down and keep them somewhere safe. Each '
        "works <b>once</b>, instead of a code from your app (for example when you lose your "
        "phone). Save these now. They stay on this page until you press Continue.</p>"
        f'<div class="codes code">{items}</div>'
        '<p class="muted">To copy them, touch the codes to select them. To print them, use '
        "the print function of your browser (the menu, or Ctrl+P).</p></div>"
        '<div class="savedbox"><input id="f_saved" class="savedtick" type="checkbox">'
        '<label class="savedlabel" for="f_saved">I saved my backup codes</label>'
        f'<a class="button main nextlink" href="{escape(next_url, quote=True)}">Continue</a>'
        '<p class="muted nexthint">Tick the box above to continue.</p></div>',
    )


def _remember_box(checked: bool = False) -> str:
    on = " checked" if checked else ""
    return (
        '<label class="check" for="f_remember"><input id="f_remember" name="remember" '
        f'type="checkbox" value="1"{on}>Remember this device for 30 days</label>'
        '<p class="muted">Then your 6-digit Orto PIN opens the dashboard on this device. '
        "Only on your own phone or computer.</p>"
    )


def _remember_no_pin() -> str:
    """No PIN yet: the box works the same; the next page (the code) also asks for a new
    6-digit PIN, and then this device is remembered."""
    return (
        '<label class="check" for="f_remember"><input id="f_remember" name="remember" '
        'type="checkbox" value="1">Remember this device for 30 days</label>'
        '<p class="muted">You have no PIN yet. If you tick this, you choose a 6-digit PIN on '
        "the next page. Then the PIN opens the dashboard on this device. Only on your own "
        "phone or computer.</p>"
    )


def render_login(
    message=None, unlock_link: bool = False, has_pin: bool = True, email: str = ""
) -> str:
    unlock = (
        f'<p><a class="button" href="{PATH}/unlock">Unlock with PIN</a></p>' if unlock_link else ""
    )
    return plain_page(
        "Log in",
        unlock
        + f'<form class="card" method="post" action="{PATH}/login">'
        + _field("Email address", "email", "email", "username", email)
        + _field("Password", "password", "password", "current-password")
        + (_remember_box() if has_pin else _remember_no_pin())
        + '<button class="main" type="submit">Next</button></form>'
        f'<p><a class="muted" href="{PATH}/forgot">Forgot your password?</a></p>',
        message,
    )


def render_unlock(message=None) -> str:
    """A remembered device: the PIN only. The password is always offered instead."""
    return plain_page(
        "Unlock with PIN",
        f'<form class="card" method="post" action="{PATH}/unlock">'
        + _pin_field("Your 6-digit Orto PIN", "pin")
        + '<button class="main" type="submit">Unlock</button></form>'
        f'<p><a class="button" href="{PATH}/login">Use my password instead</a></p>'
        '<p class="muted">After 5 wrong PINs this device is forgotten and your password and a '
        "code are needed.</p>"
        f'<form method="post" action="{PATH}/unlock/forget">'
        '<button class="link" type="submit">Forget this device</button></form>',
        message,
    )


def render_second(
    csrf: str, message=None, email_ready: bool = True, remember: bool = False,
    new_pin: bool = False,
) -> str:  # fmt: skip
    """The login's second step (the code). new_pin: "Remember this device" was ticked and
    no PIN is set yet, so the person also chooses one here (password and code = the same
    proof the PIN settings page asks for)."""
    keep = _hidden("remember", "1") if remember else ""
    pin = ""
    if new_pin:
        pin = (
            '<p class="muted">To remember this device, choose your 6-digit Orto PIN. On this '
            "device the PIN opens the dashboard after the login ends.</p>"
            + _pin_field("New 6-digit PIN", "new_pin")
            + _pin_field("New PIN again", "new_pin2")
        )
    email_form = ""
    if email_ready:
        email_form = (
            f'<form method="post" action="{PATH}/login/email-code">{_csrf(csrf)}{keep}'
            '<button type="submit">No phone? Email me a code</button></form>'
        )
    return plain_page(
        "Second step",
        f'<form class="card" method="post" action="{PATH}/login/second">{_csrf(csrf)}{keep}'
        + _field(
            "Code from your authenticator app, a backup code, or the code we emailed you",
            "code",
            "text",
            "one-time-code",
        )
        + pin
        + '<button class="main" type="submit">Log in</button></form>'
        + email_form,
        message,
    )


def render_forgot(message=None) -> str:
    return plain_page(
        "Forgot your password?",
        '<p class="muted">We email you a link. To choose a new password you also need a code '
        "from your authenticator app or one of your backup codes.</p>"
        f'<form class="card" method="post" action="{PATH}/forgot">'
        + _field("Your email address", "email", "email", "username")
        + '<button class="main" type="submit">Email me a link</button></form>',
        message,
    )


FORGOT_NEEDS_EMAIL = (
    "Forgot password needs email to be set up on this Orto. Ask the person who runs it."
)


def local_reset_ok(host: str | None, email_ready: bool) -> bool:
    """The desktop app's forgot password (no email): only when the desktop launcher set
    ORTO_DESKTOP=1, email is NOT set up and the request comes from this computer itself.
    The flag is required: behind a proxy on a server every visitor looks like 127.0.0.1."""
    return not email_ready and desktop_here(host)


def desktop_here(host: str | None) -> bool:
    """The desktop launcher set ORTO_DESKTOP=1 and the request comes from this computer
    itself (a loopback address)."""
    if os.environ.get("ORTO_DESKTOP") != "1" or not host:
        return False
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def remember_secure(scheme: str, host: str | None) -> bool:
    """The remembered-device cookie is Secure, except in the desktop app on plain
    http://127.0.0.1 (browsers such as Safari drop a Secure cookie sent over http)."""
    return not (scheme == "http" and desktop_here(host))


def render_forgot_here(message=None) -> str:
    """Forgot password in the desktop app (no email link), step 1: show it is you."""
    return plain_page(
        "Forgot your password?",
        '<p class="muted">Forgot your password? Step 1 of 2: show it is you. Type your email '
        "address and a code from your authenticator app, or one of your backup codes.</p>"
        f'<form class="card" method="post" action="{PATH}/forgot">'
        + _field("Your email address", "email", "email", "username")
        + _code_field()
        + '<button class="main" type="submit">Continue</button></form>',
        message,
    )


def render_new_password_here(ticket: str, message=None) -> str:
    """Step 2 (only after step 1 proved who it is): the new password twice."""
    return plain_page(
        "Choose a new password",
        '<p class="muted">Step 2 of 2: choose a new password.</p>'
        f'<form class="card" method="post" action="{PATH}/forgot/new-password">'
        + _hidden("ticket", ticket)
        + _field("New password (at least 12 characters)", "password", "password", "new-password")
        + _field("New password again", "password2", "password", "new-password")
        + '<button class="main" type="submit">Save new password</button></form>'
        '<p class="muted">After this, every login is logged out, and a raised money limit '
        "waits at least 24 hours.</p>",
        message,
    )


def render_reset(message=None) -> str:
    return plain_page(
        "Choose a new password",
        f'<form class="card" method="post" action="{PATH}/reset">'
        + _field("New password (at least 12 characters)", "password", "password", "new-password")
        + _field("New password again", "password2", "password", "new-password")
        + _code_field()
        + '<button class="main" type="submit">Save new password</button></form>'
        '<p class="muted">After this, every login is logged out, and a raised money limit '
        "waits at least 24 hours.</p>",
        message,
    )


# What an "Are you sure?" page showed, kept on the server by its single-use token, so a wrong
# PIN or code can show the SAME page again. Never taken from the form: the text on a
# confirmation page must always come from Orto itself.
_VIEWS: "OrderedDict[str, str]" = OrderedDict()
_VIEWS_MAX = 500


def _remember_view(token: str, view: str) -> None:
    _VIEWS[token] = view
    while len(_VIEWS) > _VIEWS_MAX:
        _VIEWS.popitem(last=False)


def _take_view(token: Any) -> str | None:
    return _VIEWS.pop(token, None) if isinstance(token, str) else None


def render_confirm(
    csrf: str, confirm: str, question: str, items: list[str], button: str, kind: str = "main",
    ask_password: bool = False, new_password: bool = False, back: str = PATH,
    hidden: dict[str, str] | None = None, new_pin: bool = False, ask_pin: bool = False,
    ask_code: bool = False, pin_hint: bool = False, warnings: list[str] | None = None,
    ask_password_only: bool = False, message: tuple[str, str] | None = None,
) -> str:  # fmt: skip
    """The "Are you sure?" page. With ask_password: the password and a current code. With
    ask_pin: the 6-digit PIN (and with ask_code a current code, no password). pin_hint: a
    one-line tip to set a PIN (asked instead of the password then). warnings: lines shown
    in red at the top of the list (e.g. rules looser than its ready-made set)."""
    listing = "".join(f'<li class="red">{escape(w)}</li>' for w in warnings or [])
    listing += "".join(f"<li>{escape(i)}</li>" for i in items)
    fields = "".join(_hidden(k, v) for k, v in (hidden or {}).items())
    if new_password:
        fields += _field("New password (at least 12 characters)", "new_password", "password",
                         "new-password")  # fmt: skip
        fields += _field("New password again", "new_password2", "password", "new-password")
    if new_pin:
        fields += _pin_field("New 6-digit PIN", "new_pin")
        fields += _pin_field("New PIN again", "new_pin2")
        fields += _remember_box(checked=True)
    if ask_pin:
        fields += _pin_field("Your 6-digit Orto PIN", "pin")
        if ask_code:
            fields += _field("Code from your authenticator app, or a backup code", "code",
                             "text", "one-time-code")  # fmt: skip
    if ask_password:
        fields += _field("Your password", "password", "password", "current-password")
        fields += _code_field()
    if ask_password_only:  # a stricter choice without a PIN set: the password, no code
        fields += _field("Your password", "password", "password", "current-password")
    if pin_hint:
        fields += (
            f'<p class="muted">Tip: <a href="{PATH}/settings/pin">set a 6-digit PIN</a> to use '
            "it here instead of your password.</p>"
        )
    if not (hidden or new_password or new_pin):
        # the same page can be shown again after a wrong PIN or code (display only: what the
        # choice does is stored on the server with the single-use token)
        view = json.dumps(
            {"q": question, "i": items, "b": button, "k": kind, "back": back, "w": warnings or [],
             "a": {"ask_password": ask_password, "ask_password_only": ask_password_only,
                   "ask_pin": ask_pin, "ask_code": ask_code, "pin_hint": pin_hint}},
            separators=(",", ":"),
        )  # fmt: skip
        if len(view) <= 8000 and confirm:
            _remember_view(confirm, view)
    return plain_page(
        "Are you sure?",
        f'<div class="card"><p>{escape(question)}</p>'
        + (f'<ul class="plain">{listing}</ul>' if listing else "")
        + f'<form method="post" action="{PATH}/confirm">{_csrf(csrf)}{_hidden("confirm", confirm)}'
        + fields
        + f'<div class="row"><button class="{escape(kind)}" type="submit">{escape(button)}</button>'
        f'<a class="button" href="{escape(back, quote=True)}">Go back</a></div></form></div>',
        message,
    )


# ---- pages after login ----------------------------------------------------------------------


def _plain_subject(subject: str) -> str:
    """A tool name in plain words: issue_refund -> Refunds, close_account -> Close account."""
    if subject == "issue_refund":
        return "Refunds"
    if re.fullmatch(r"[a-z0-9]+(_[a-z0-9]+)+", subject):
        return subject.replace("_", " ").capitalize()
    return subject


def _held_note(rec: dict[str, Any], held: dict[str, Any] | None) -> str:
    """A held link row: the website name and a link to Waiting while it still waits."""
    origin = str(rec.get("data_origin") or "")
    if held is None or ", held ap_" not in ", " + origin:
        return ""
    approval_id = origin[origin.index("held ap_") + 5 :].split(",")[0].strip()
    link = held.get(approval_id)
    if link is None:
        return '<br><span class="muted">Already answered or expired.</span>'
    hosts = list(dict.fromkeys(link["on_blocked_list"] + link["hosts"]))
    return (
        f"<br>Website: <b>{escape(_hosts_text(hosts))}</b> · "
        f'<a class="inl" href="{PATH}/waiting">Waits for you: answer on Waiting</a>'
    )


def _log_rows(
    records: list[dict[str, Any]], csrf: str | None = None, held: dict[str, Any] | None = None,
    by_day: bool = False,
) -> str:  # fmt: skip
    if not records:
        return '<p class="muted">Nothing here yet.</p>'
    rows = []
    day = ""
    for rec in records:
        if by_day:
            this_day = when(rec.get("ts", "")).split(",")[0]
            if this_day != day:
                day = this_day
                rows.append(f'<tr class="day"><td colspan="6"><b>{escape(day)}</b></td></tr>')
        word, colour = status_word(rec)
        who = rec.get("helper_id") or ""
        subject = _plain_subject(str(rec.get("subject") or ""))
        if rec.get("check") == "money_limit":
            subject = PLAIN_NAMES.get(subject, "all limits" if subject == "all" else subject)
        if rec.get("check") == "check_switches":  # "links" -> "Link check"
            subject = (OPTIONAL.get(subject) or (subject.capitalize(),))[0]
        elif rec.get("check") == "trusted_recipients":
            subject = "Trusted recipients"
        origin = str(rec.get("data_origin") or "")
        if is_link_record(rec) and "link #" in origin:  # a keyed hash, never the link itself
            subject += " (" + origin[origin.index("link #") :][:18] + ")"
        receipt = ""
        if csrf is not None:
            receipt = (
                f'<td data-label="Proof"><form method="post" action="{PATH}/receipt">{_csrf(csrf)}'
                f"{_hidden('seq', str(rec.get('seq', '')))}"
                '<button class="link" type="submit">Receipt</button></form></td>'
            )
        shown = when(rec.get("ts", ""))
        if by_day and "," in shown:
            shown = shown.split(", ", 1)[1]
        rows.append(
            f'<tr><td data-label="When">{escape(shown)}</td>'
            f'<td class="word {colour}" data-label="Status">{escape(word)}</td>'
            f'<td data-label="Assistant">{escape(str(who))}</td>'
            f'<td data-label="What">{escape(subject)}{_held_note(rec, held)}</td>'
            f'<td class="why" data-label="Why">{escape(plain_reason(rec))}</td>'
            f"{receipt}</tr>"
        )
    extra = "<th>Proof</th>" if csrf is not None else ""
    return (
        "<table><thead><tr><th>When</th><th>Status</th><th>Assistant</th><th>What</th>"
        f"<th>Why</th>{extra}</tr></thead><tbody>{''.join(rows)}</tbody></table>"
    )


def _warning(text: str) -> str:
    return f'<p class="msg bad" role="status">{escape(text)}</p>' if text else ""


def _pin_nudge() -> str:
    return (
        '<div class="card" id="pin-nudge"><p class="word amber">Set a 6-digit PIN so Orto can '
        "remember this device.</p>"
        '<p class="muted">Then you open Orto with your PIN for 30 days, and Yes takes only '
        "your PIN.</p>"
        f'<a class="button" href="{PATH}/settings/pin">Set a PIN</a></div>'
    )


_MONEY_TITLE = re.compile(r"^(Refund|Payment) of (\d+\.\d\d [A-Z]{3})(.*)$")


def _waiting_title(item: dict[str, Any]) -> tuple[str, str]:
    """('Refund 90.00 EUR', extra note): a plain title, never the raw tool name."""
    summary = split_details(str(item.get("summary") or ""))[0]
    m = _MONEY_TITLE.match(summary)
    if m:
        return f"{m.group(1)} {m.group(2)}", re.sub(
            r"\s*\(warning: .*?\?\)", "", m.group(3)
        ).strip()
    tool = str(item.get("tool") or "")
    head = summary.split(" (", 1)[0]
    extra = summary[len(head) :].strip()
    extra = re.sub(r"\s*\(warning: .*?\?\)", "", extra).strip()  # shown once, in red, below
    to = re.match(r"\(to ([^()]{1,200})\)", extra)
    if to:
        extra = "To: " + to.group(1) + extra[to.end() :]
    if head.startswith("Action "):
        head = tool.replace("_", " ").strip().capitalize() or "An action"
    return head, extra


OVER_TEXT = {
    "day": "Over the daily limit: a Yes will not let this through.",
    "each": "Over the limit for one action: a Yes will not let this through.",
    "together": (
        "Together with the other waiting items this goes over the daily limit: "
        "a Yes may not let all of them through."
    ),
}


WRITTEN_BY = "Written by your assistant (not by Orto)."
WRITTEN_MAX = 80  # characters of assistant-written text shown on a card
WAITING_SHOWN = 30  # cards on the Waiting page; the rest is counted ("N more")


def _money_lines(item: dict[str, Any], payee_shown: bool = False) -> str:
    """For a money action (refund, payment): the tool, who (masked), the order or invoice,
    the reason (first 60 characters, or "private data inside") and a bank account that is
    not trusted (first 4 and last 4 only), with a red line. Never a full number or message."""
    summary, details = split_details(str(item.get("summary") or ""))
    if not details and not _MONEY_TITLE.match(summary):
        return ""
    rows = [("Tool", str(item.get("tool") or "").replace("_", " ").strip() or "unknown")]
    names = (("who", "Customer or payee"), ("ref", "Order or invoice"), ("reason", "Reason"))
    mine = [(label, details[key]) for key, label in names if details.get(key)]
    rows += mine
    if summary.startswith("Refund") and not details.get("who"):
        rows.insert(1, ("Customer", "not given by the assistant"))
    if details.get("account") and not payee_shown:  # the payee lines already show it
        rows.append(("Goes to account", details["account"]))
    written = {label for label, _ in mine}  # text the assistant wrote: short, and said so
    html = "".join(
        f'<p class="muted">{escape(label)}: <b>{escape(value[:WRITTEN_MAX])}</b></p>'
        if label in written
        else f'<p class="muted">{escape(label)}: <b>{escape(value[:100])}</b></p>'
        for label, value in rows
    )
    if mine:
        html += f'<p class="muted">{WRITTEN_BY}</p>'
    if details.get("untrusted") == "other":
        html += '<p class="msg bad"><b>Goes to a destination that is not trusted.</b></p>'
    elif details.get("untrusted"):
        html += '<p class="msg bad"><b>Goes to a bank account that is not trusted.</b></p>'
    if details.get("supplier") == "over":
        html += '<p class="msg bad"><b>Above this supplier\'s limit.</b></p>'
    elif details.get("supplier") == "unreadable":
        html += (
            '<p class="msg bad"><b>This supplier\'s limits cannot be read, so you check every '
            "payment to it.</b></p>"
        )
    if item.get("over") in OVER_TEXT:
        html += f'<p class="msg bad"><b>{escape(OVER_TEXT[item["over"]])}</b></p>'
    return html


def _minutes_left(item: dict[str, Any]) -> str:
    minutes = max(0, int(item["seconds_left"])) // 60
    return f"{_plural(minutes, 'minute')} left"


def _by_time(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(items, key=lambda i: int(i["seconds_left"]))


def render_overview(
    csrf, counts, waiting, map_html: str, message=None, warning: str = "", has_pin: bool = True,
    welcome: bool = False,
) -> str:  # fmt: skip
    """The home page (Owner Dec 8): everything that needs doing first (waiting items with a
    Yes/No link), the day's numbers, then the Changes map (collapsed, details on click)."""
    summary = (
        f'<p class="muted" id="today">Today: {counts["allowed"]} allowed, {counts["blocked"]} blocked. '
        f"Waiting now: {counts['waiting']} (the same ask repeated counts once; logins and settings are not counted).</p>"
    )
    items = _by_time(waiting) if isinstance(waiting, list) else []
    if items:
        rows = "".join(
            '<div class="card waitcard"><div class="row"><span class="word amber">Waiting'
            f'</span><span class="muted">{escape(_minutes_left(i))} · no answer = No</span></div>'
            f'<p class="ttl">{escape(_waiting_title(i)[0])}</p>'
            + (
                f'<p class="muted">{escape(_waiting_title(i)[1])}</p>'
                if _waiting_title(i)[1]
                else ""
            )
            + (
                f'<p class="msg bad"><b>{escape(_sensitive_short(i))}</b></p>'
                if _sensitive_short(i)
                else ""
            )
            + _money_lines(i)
            + f'<p class="muted">Assistant: {escape(str(i["helper_id"]))}</p>'
            f'<div class="row acts"><a class="button yes" href="{PATH}/waiting">Yes or No</a></div>'
            "</div>"
            for i in items[:5]
        )
        more = (
            f'<p class="muted"><a href="{PATH}/waiting">and {len(items) - 5} more</a></p>'
            if len(items) > 5
            else ""
        )
        head, opened, inner = f"Waiting for you ({len(items)})", " open", rows + more
    else:
        head, opened, inner = "Waiting for you (0)", "", '<p class="muted">Nothing waiting.</p>'
    wait = (
        f'<details class="cm-part lit wait" id="waiting"{opened}><summary>'
        f'<span class="cm-name" {_tt("waiting")}>{head}</span><span class="cm-idx">Waiting</span></summary>'
        f'<div class="cm-body">{inner}</div></details>'
    )
    grid = '<div class="cm-grid">'
    if grid in map_html:
        map_html = map_html.replace(grid, grid + wait, 1)
    else:
        map_html = f"{grid}{wait}</div>{map_html}"
    return shell(
        "Changes map",
        "changes",
        csrf,
        _warning(warning)
        + ("" if has_pin else _pin_nudge())
        + summary
        + map_html
        + f'<p class="muted"><a href="{PATH}/logbook">See everything in the Logbook</a>. '
        'Times are in UTC. "Today" starts at midnight UTC.</p>'
        + (_welcome_card() if welcome else ""),
        message,
        refresh=True,
    )


def _back_to_assistants() -> str:
    """A link back to the assistants list, shown on phone pages only (the menu is a drop-down)."""
    return f'<p class="backlink"><a href="{PATH}/assistants">&larr; Back to Assistants &amp; rules</a></p>'


def _slide_switch(
    csrf: str, path: str, field: str, value: str, name: str, on: bool, waiting: str = ""
) -> str:
    """A slide switch (CSS only): a submit button in its own POST form (with the csrf), a pill
    track with a round knob and the word On or Off. Pressing it posts to `path` with the
    hidden `field`=`value`. waiting: a switch-off is waiting; the text is e.g. "Off in 24
    hours" and the switch shows Off and does nothing (the Cancel button next to it does the work)."""
    word = "On" if on else "Off"
    label = name  # the switch itself says On/Off (aria-pressed); the label names the product
    inner = f'<span class="track"></span><span class="state">{word}</span>'
    pressed = "true" if on else "false"
    if waiting:
        button = (
            f'<button class="switch pending" type="button" disabled aria-pressed="false" '
            f'aria-label="{escape(label)}"><span class="track"></span>'
            f'<span class="state">{escape(waiting)}</span></button>'
        )
    else:
        button = (
            f'<button class="switch" type="submit" aria-pressed="{pressed}" '
            f'aria-label="{escape(label)}">{inner}</button>'
        )
    return f'<form method="post" action="{PATH}{path}">{_csrf(csrf)}{_hidden(field, value)}{button}</form>'


def _switch_form(csrf: str, helper: str, what: str, label: str, kind: str = "no") -> str:
    return (
        f'<form method="post" action="{PATH}/assistants/switch">{_csrf(csrf)}'
        f"{_hidden('helper', helper)}{_hidden('what', what)}"
        f'<button class="{kind}" type="submit">{escape(label)}</button></form>'
    )


def _switch_row(csrf: str, helper: str, state: dict[str, Any] | None) -> str:
    """One new card on "Assistants & rules": its state and the buttons that fit."""
    status = (state or {}).get("status", "off")
    if status == "pending":
        word = "Waiting: " + _hours_left(state["seconds_left"]) + ". You can cancel until then."
        buttons = _switch_form(csrf, helper, "cancel", "Cancel")
    elif status == "active":
        if state.get("has_token"):
            word = "On. Its key was shown once; a new key replaces it at once."
            token_button = _switch_form(csrf, helper, "token", "Make a new key")
        else:
            word = "On. Show its key once and give it to your assistant."
            token_button = _switch_form(csrf, helper, "token", "Show its key (once)", "main")
        buttons = (
            token_button
            + _switch_form(csrf, helper, "pause", "Pause")
            + _switch_form(csrf, helper, "off", "Switch off")
        )
    elif status == "paused":
        word = "Paused (switching it on again waits 24 hours)."
        buttons = _switch_form(csrf, helper, "on", "Switch on again", "main") + _switch_form(
            csrf, helper, "off", "Switch off"
        )
    else:
        word = "Off (the rules apply from the day you switch it on)."
        if status == "refused":
            word = (
                "Off: its rules file was changed after it was switched on, so it was not "
                "switched on. Switch it on again to use the rules as it is now."
            )
        buttons = _switch_form(csrf, helper, "on", "Switch on", "main")
    if (state or {}).get("money") and status in ("active", "paused"):
        buttons += (
            f'<a class="button" href="{PATH}/assistants/{quote(helper, safe="")}/money">'
            "Money limits</a>"
        )
    if status in ("active", "paused"):
        buttons += (
            f'<a class="button" href="{PATH}/assistants/{quote(helper, safe="")}/connect">'
            "Connect</a>"
        )
    if status != "pending":
        buttons += (
            f'<a class="button" href="{PATH}/assistants/{quote(helper, safe="")}/settings">'
            "Settings</a>"
        )
    return f'<li><b>{escape(helper)}</b> · {escape(word)}<div class="row">{buttons}</div></li>'


def render_assistants(
    csrf, guards: dict[str, Any], message=None, new_cards: list[str] | None = None,
    switch: dict[str, dict[str, Any]] | None = None, switch_note: str = "",
) -> str:  # fmt: skip
    cards = [
        f'<p><a class="button" {_tt("addbtn", PATH + "/assistants/add")}>Add assistant</a> '
        f'<a class="button" href="{PATH}/websites">Trusted websites</a> '
        + (
            f'<a class="button" href="{PATH}/suppliers">Suppliers</a></p>'
            if supplier_mod.SUPPLIERS_LIVE
            else f'<a class="button" href="{PATH}/payees">Trusted payees</a></p>'
        )
    ]
    for helper, guard in sorted(guards.items()):
        card = guard.job_card
        mode = "On"
        money = any(k in ("payment", "refund", "money") for k in card.tools.values())
        link = (
            f'<a class="button" {_tt("money", PATH + "/assistants/" + quote(helper, safe="") + "/money")}>'
            "Money limits</a>"
            if money
            else '<span class="muted">Moves no money.</span>'
        )
        settings = (
            f' <a class="button" href="{PATH}/assistants/{quote(helper, safe="")}/settings">'
            "Settings</a>"
            f' <a class="button" href="{PATH}/assistants/{quote(helper, safe="")}/changes">'
            "Changes map</a>"
            f' <a class="button" href="{PATH}/assistants/{quote(helper, safe="")}/connect">'
            "Connect</a>"
        )
        cards.append(
            f'<section class="card"><h2>{escape(helper)}</h2>'
            f"<p>{escape(card.description)}</p>"
            f'<p class="muted">Rules: {escape(card.job_id)} · {escape(mode)} · rules run until '
            f"{escape(card.ends_on.isoformat())}</p>"
            f"<p>May do: {escape(', '.join(sorted(card.tools)) or 'nothing')}</p>{link}"
            f"{settings}</section>"
        )
    if not guards and not new_cards:
        cards.append(
            '<p class="muted">No assistant has rules yet. Choose "Add assistant", or add a '
            "rules file (assistant rules) in the Orto settings.</p>"
        )
    if (new_cards or switch_note) and switch is not None:
        cards.append(
            '<section class="card" '
            + _tt("switchon")
            + '><h2>New assistants (from "Add assistant")</h2>'
            '<p class="muted">Switching one on asks for your PIN and a code from your '
            "authenticator app and starts after 24 hours (you can cancel until then). Then "
            "Orto then makes its key and shows it once here. Pause and Switch off work at once."
            "</p>"
            + (_warning(switch_note) if switch_note else "")
            + '<ul class="plain">'
            + "".join(_switch_row(csrf, n, switch.get(n)) for n in new_cards)
            + "</ul></section>"
        )
    elif new_cards:
        cards.append(
            '<section class="card" '
            + _tt("switchon")
            + "><h2>New assistants, not switched on yet</h2>"
            '<p class="muted">Saved here. '
            + escape(
                switch_note
                or "The person who runs Orto must switch them on, in the Orto settings files. Then Orto starts again."
            )
            + '</p><ul class="plain">'
            + "".join(f"<li>{escape(n)}</li>" for n in new_cards)
            + "</ul></section>"
        )
    cards.append(
        f'<p class="muted">Choose which products are on: <a href="{PATH}/products">Products</a></p>'
    )
    return shell("Assistants & rules", "assistants", csrf, "".join(cards), message)


def _product_row(csrf: str, item: dict[str, Any]) -> str:
    """One product you can switch: its title, one plain sentence and a slide switch (On = off
    after the wait; Off = on at once). A waiting switch-off shows On, a note and Cancel."""
    name, title = item["name"], item["title"]
    if item["off"]:
        extra = _slide_switch(csrf, "/products/on", "check", name, title, False)
    elif item["seconds_left"] is not None:
        left = escape(_hours_left(item["seconds_left"]).removeprefix("active in "))
        extra = (
            _slide_switch(
                csrf, "/products/off", "check", name, title, True, waiting=f"Off in {left}"
            )
            + f'<form method="post" action="{PATH}/products/cancel">{_csrf(csrf)}'
            f'{_hidden("check", name)}<button class="no" type="submit" '
            f'aria-label="Cancel switching off {escape(title, quote=True)}">Cancel</button></form>'
        )
    else:
        extra = _slide_switch(csrf, "/products/off", "check", name, title, True)
    return (
        f"<tr><td><b>{escape(title)}</b><br>"
        f'<span class="muted">{escape(item["text"])}</span></td>'
        f'<td><div class="row">{extra}</div></td></tr>'
    )


def render_products(
    csrf: str, products: list[dict[str, Any]] | None, message=None, recipients_damaged: bool = False
) -> str:
    """The Products page: always on (no switch), the products you can switch, and the ones
    that are Coming soon (name and tag only). products None = the settings cannot be read."""
    always = "".join(
        f'<tr><td><b>{escape(name)}</b><br><span class="muted">{escape(text)}</span></td>'
        '<td><span class="on-off green">Always on</span></td></tr>'
        for name, text in ALWAYS_ON
    )
    if products is None:
        switches = _warning(
            "The settings of the products cannot be read. Link check, Sensitive-data warning "
            "and Warning words stay on. Trusted recipients counts as off: only the customer "
            "gets a message without waiting. Nothing can be switched until the person who "
            "runs Orto has looked at it."
        )
    else:
        switches = "<table>" + "".join(_product_row(csrf, i) for i in products) + "</table>"
    if recipients_damaged:
        switches = _warning(RECIPIENTS_DAMAGED) + switches
    soon = "".join(
        f'<tr><td>{escape(n)}</td><td><span class="tag soon">Coming soon</span></td></tr>'
        for n in COMING_SOON_CHECKS + (() if supplier_mod.SUPPLIERS_LIVE else ("Suppliers",))
    )
    body = (
        f'<section class="card"><h3>Always on</h3><table>{always}</table></section>'
        f'<section class="card"><h3>Products you can switch</h3>{switches}'
        '<p class="muted">Switching one on works at once. Switching one off asks for your '
        "PIN and a code, then waits 24 hours; you can cancel until then. The one exception is "
        "Trusted recipients: switching it off makes Orto stricter, so it asks for your PIN "
        "and a code and works at once.</p></section>"
        f'<section class="card"><h3>Coming soon</h3><table>{soon}</table></section>'
    )
    return shell("Products", "products", csrf, body, message)


RECIPIENTS_DAMAGED = (
    "The list of trusted addresses was changed or damaged outside Orto, so Orto cannot "
    "trust it. No address is trusted now: every message to someone other than the customer "
    "waits for your Yes. To fix it, ask the person who runs Orto to reset the list "
    "(python -m orto reset-store recipients --yes-i-am-sure); then add your addresses again."
)


def _off_notice(title: str) -> str:
    return (
        '<section class="card"><p>This product is switched off. Switch it on in '
        f'<a href="{PATH}/products">Products</a>.</p></section>'
    )


def render_add_choose(csrf) -> str:
    cards = []
    for key, item in templates.TEMPLATES.items():
        first = str(item["plain"]).split(". ")[0].rstrip(".") + "."
        rest = str(item["plain"])[len(first) :].strip()  # the description is shown once
        cards.append(  # noqa: PERF401
            f'<section class="card"><h2>{escape(item["title"])}</h2>'
            f"<p>{escape(first)}</p>"
            + (
                f"<details><summary>Details</summary><p>{escape(rest)}</p></details>"
                if rest
                else ""
            )
            + f'<a class="button" {_tt("tpl-" + key, PATH + "/assistants/add?template=" + key)}>Use this one</a>'
            "</section>"
        )
    return shell(
        "Add assistant",
        "assistants",
        csrf,
        _back_to_assistants()
        + '<p class="muted">Start from ready-made assistant rules, then make it stricter if you '
        "like. The rules apply from the first day.</p>" + "".join(cards),
    )


def _radio(name: str, value: str, label: str, checked: bool) -> str:
    on = " checked" if checked else ""
    return (
        f'<label class="check"><input type="radio" name="{escape(name, quote=True)}" '
        f'value="{escape(value, quote=True)}"{on}> {escape(label)}</label>'
    )


REPLY_CHOICES = (
    ("customer", "Replies only to the customer it talks with (and your own addresses); any "
     "other address waits for your Yes. Recommended."),
    ("any", "Replies may go to any address. Looser: it waits 24 hours, also when you change "
     "it later in the assistant's settings (PIN and a code)."),
)  # fmt: skip
REFUND_CHOICES = (
    ("auto", "Small refunds go automatically within the AI-alone limits (larger ones wait "
     "for your Yes)."),
    ("wait", "Every refund waits for my Yes, whatever the amount."),
)  # fmt: skip


def _settings_fields(key: str, replies: str, refunds: str) -> str:
    """The two choices of "Add assistant" (review findings 7 and 11)."""
    out = (
        '<fieldset class="card"><legend>Who replies may go to</legend>'
        + "".join(_radio("replies", v, t, v == replies) for v, t in REPLY_CHOICES)
        + "</fieldset>"
    )
    if "refund" in templates.template_card(key).tools.values():
        out += (
            '<fieldset class="card"><legend>Small refunds</legend>'
            + "".join(_radio("refunds", v, t, v == refunds) for v, t in REFUND_CHOICES)
            + "</fieldset>"
        )
    return out


def render_add_edit(
    csrf, key: str, text: str, message=None, replies: str = "customer", refunds: str = "auto"
) -> str:
    item = templates.TEMPLATES[key]
    return shell(
        f"Add assistant: {item['title']}",
        "assistants",
        csrf,
        _back_to_assistants() + f"<p>{escape(item['plain'])}</p>"
        '<p class="muted">Each line is one rule in plain words. You may remove lines, lower '
        "amounts, change the assistant name, what it does and the end date (at most 90 days "
        "from today). Lines that allow more than the ready-made rules are blocked. Keep "
        "<code>mode: enforce</code>.</p>"
        f'<form method="post" action="{PATH}/assistants/add">{_csrf(csrf)}'
        f"{_hidden('template', key)}"
        f'<label for="f_card" {_tt("rules")}>Assistant rules</label>'
        f'<textarea id="f_card" name="card" spellcheck="false">{escape(text)}</textarea>'
        '<p class="muted">The choices below set the lines "replies only to the customer" and '
        '"every refund waits for my Yes" in the rules.</p>'
        + _settings_fields(key, replies, refunds)
        + '<div class="row"><button class="main" type="submit">Check and save</button>'
        f'<a class="button" href="{PATH}/assistants/add">Go back</a></div></form>'
        "<details><summary>Every line Orto understands</summary>"
        f'<pre class="help">{escape(PATTERNS_HELP)}</pre></details>',
        message,
    )


def render_settings_of(csrf, helper: str, view: dict[str, Any], message=None) -> str:
    """An assistant's settings (review findings 7 and 11): who replies may go to, and
    whether every refund waits. Stricter works at once; looser asks the PIN and a code and
    waits 24 hours (for an assistant that is on)."""
    card, file_card = view["card"], view.get("file_card")

    def row(setting: str, title: str, on: bool, file_on: bool | None, on_text: str,
            off_text: str, to_on: str, to_off: str) -> str:  # fmt: skip
        state = on_text if on else off_text
        note = ""
        if file_on is not None and file_on != on:
            note = (
                '<p class="muted">Changed in the rules file: the looser setting waits 24 hours '
                "(see Waiting for you).</p>"
            )
        button = ""
        if view["editable"]:
            want = not (file_on if file_on is not None else on)
            label = to_on if want else to_off
            kind = "main" if want else "no"
            button = (
                f'<form method="post" action="{PATH}/assistants/{quote(helper, safe="")}/settings">'
                f"{_csrf(csrf)}{_hidden('setting', setting)}{_hidden('on', '1' if want else '0')}"
                f'<button class="{kind}" type="submit">{escape(label)}</button></form>'
            )
        return (
            f'<section class="card"><h2>{escape(title)}</h2><p>{escape(state)}</p>{note}'
            f"{button}</section>"
        )

    body = [
        row(
            "replies",
            "Who replies may go to",
            card.only_customer,
            None if file_card is None else file_card.only_customer,
            "On: a reply, email or text message goes only to the customer it talks with (and "
            "your own addresses and numbers); any other address waits for your Yes.",
            "Off: replies may go to any address.",
            "Replies only to the customer (works at once)",
            "Allow replies to any address (PIN and a code; waits 24 hours)",
        )  # fmt: skip
    ]
    if "refund" in card.tools.values():
        body.append(
            row(
                "refunds",
                "Small refunds",
                card.refunds_wait,
                None if file_card is None else file_card.refunds_wait,
                "Every refund waits for your Yes, whatever the amount.",
                "Small refunds go automatically within the AI-alone limits (larger ones wait "
                "for your Yes).",
                "Every refund waits for my Yes (works at once)",
                "Let small refunds go automatically (PIN and a code; waits 24 hours)",
            )  # fmt: skip
        )
    if not view["editable"]:
        body.append(f'<p class="muted">{escape(view["note"])}</p>')
    body.append(f'<a class="button" href="{PATH}/assistants">Back to assistants</a>')
    return shell(
        f"Settings: {helper}", "assistants", csrf, _back_to_assistants() + "".join(body), message
    )


def render_add_saved(csrf, helper: str, path: str) -> str:
    return shell(
        "Assistant saved",
        "assistants",
        csrf,
        f'<div class="card"><p>The assistant rules for <b>{escape(helper)}</b> are saved.</p>'
        f'<p class="muted">Rules file on this computer: <code>{escape(path)}</code></p>'
        "<p>Switch it on from <b>Assistants &amp; rules</b> (PIN and a code; it starts after "
        "24 hours, then Orto shows its key once). Or the person who runs Orto adds "
        "this rules file to the Orto settings (<code>job_cards</code>, with a key under "
        "<code>helper_tokens</code>) and starts Orto again. Its rules apply "
        "from the first day.</p>"
        f'<a class="button" href="{PATH}/assistants">Back to assistants</a></div>',
    )


def money_rows_for(card: Any) -> list[str]:
    kinds = set(card.tools.values())
    rows = [k for k in ("refund", "payment") if k in kinds]
    return rows + ["all"]


def money_say(key: str, in_force: dict, currency: Any) -> tuple[str, list[tuple[str, str, str]]]:
    """The plain sentence under a money row, and its three zones (colour, who, when).
    Text only: the checks themselves live in the assistant rules rules."""

    def val(name: str) -> Any:
        return in_force.get(name, (None,))[0]

    def amt(cents: Any) -> str:
        return money_text(cents, currency or "")

    if key == "all":
        free, each, day = val("free_day:all"), val("hard_each:all"), val("hard_day")
        parts = []
        if free:
            parts.append(f"Together, the AI assistant moves up to {amt(free)} per day on its own.")
        never = [f"over {amt(each)} in one action" for _ in [0] if each is not None]
        never += [f"over {amt(day)} in one day" for _ in [0] if day is not None]
        if never:
            parts.append(f"Never {' or '.join(never)}, not even with your Yes.")
        return " ".join(parts) or "No limits for all money together.", []
    verb = MONEY_ABOUT[key][1]
    each, day = val(f"free_each:{key}"), val(f"free_day:{key}")
    hards = [v for v in (val(f"hard_each:{key}"), val("hard_each:all")) if v is not None]
    hard = min(hards) if hards else None
    if each:
        green = f"up to {amt(each)} each" + (f", up to {amt(day)} in total per day" if day else "")
        say = [f"Up to {amt(each)}, the AI assistant {verb} on its own"
               + (f" (up to {amt(day)} in total per day)" if day else "") + "."]  # fmt: skip
    else:
        green = "never on its own"
        say = [f"The AI assistant never {verb} on its own."]
    if hard is None:
        amber = f"above {amt(each)}" if each else "every amount"
        say.append("Above that, it asks you first." if each else "It always asks you first.")
    elif each and hard > each:
        amber = f"from {amt(each)} to {amt(hard)}"
        say.append(f"From {amt(each)} to {amt(hard)}, it asks you first.")
    elif not each:
        amber = f"up to {amt(hard)}"
        say.append(f"Up to {amt(hard)}, it asks you first.")
    else:
        amber = "never: there is no amount in between"
    zones = [
        ("green", "The assistant does it by itself", green),
        ("amber", "The assistant asks you first", f"{amber}: you get an alert and say Yes or No"),
        ("red", "Never, not even with your Yes",
         f"over {amt(hard)}" if hard is not None else "no hard limit in this row"),
    ]  # fmt: skip
    if hard is not None:
        say.append(f"Over {amt(hard)}, never.")
    return " ".join(say), zones


def render_money(
    csrf, helper, card, in_force, currency, pending, recent, message=None
) -> str:  # fmt: skip
    rows = []
    ceilings = card_limits(card)

    def card_max(name: str) -> str:
        cents, cur = ceilings.get(name, (None, None))
        text = money_text(cents, cur or currency or "") if cents is not None else "no maximum"
        return f'<span class="muted cardmax">Maximum: {escape(text)}</span>'

    for key in money_rows_for(card):
        title, boxes = MONEY_ROWS[key]
        inputs = "".join(
            "<div>"
            + _field(label, name, "text", "off", amount_box(in_force.get(name, (None,))[0]))
            + card_max(name)
            + "</div>"
            for name, label in boxes
        )
        code = ""  # the raw tool names (issue_refund ...) mean nothing to the owner
        say, zones = money_say(key, in_force, currency)
        band = "".join(
            f'<div class="zone {c}"><b>{escape(who)}</b><span>{escape(when_)}</span></div>'
            for c, who, when_ in zones
        )
        rows.append(f'<section class="card"><h2>{escape(title)}</h2>'
                    f'<p class="muted">{escape(MONEY_ABOUT[key][0])}{code}</p>'
                    + (f'<div class="zones">{band}</div>' if band else "")
                    + f'<div class="boxes">{inputs}</div><p class="say">{escape(say)}</p></section>')  # fmt: skip
    cur_field = (
        _hidden("currency", currency)
        if currency
        else _field("Currency (3 letters, e.g. EUR)", "currency", "text", "off")
    )
    form = (
        f'<form method="post" action="{PATH}/assistants/{quote(helper, safe="")}/money">'
        f"{_csrf(csrf)}{cur_field}"
        + "".join(rows)
        + '<button class="main" type="submit">Save limits</button></form>'
    )
    waits = []
    for item in pending:
        waits.append(  # noqa: PERF401
            '<section class="card"><div class="row"><span class="word amber">Raise waiting'
            f'</span><span class="muted">{escape(_hours_left(item["seconds_left"]))}</span></div>'
            f"<p>{escape(item['what'])}: from {escape(item['old'])} to {escape(item['new'])}</p>"
            f'<form method="post" action="{PATH}/waiting/cancel-raise">{_csrf(csrf)}'
            f"{_hidden('raise_id', item['raise_id'])}{_hidden('back', 'money:' + helper)}"
            '<button class="no" type="submit">Cancel this raise</button></form></section>'
        )
    help_more = (
        '<details class="help"><summary>How this works</summary>'
        '<p class="legend"><span class="dot green"></span>The assistant does it by itself '
        '<span class="dot amber"></span>The assistant asks you first: you say Yes or No '
        '<span class="dot red"></span>Never, not even with your Yes</p>'
        '<p class="muted"><b>Pays by itself up to</b>: up to this amount, your assistant does it on its '
        "own. Above it, Orto asks you first, and nothing happens until you say Yes or No. An "
        'empty "Pays by itself up to" box means it always asks you first. <b>Never, even with your Yes</b>: '
        "above this amount Orto blocks it, even if you say Yes. An empty box here means no "
        "hard limit in that row. Under each box, the maximum is the most this assistant's "
        "rules allow: you can raise a limit back up to it, never above it. Only your Orto "
        "administrator can raise the maximum itself. Lowering only asks for your PIN (no PIN set: "
        'your password) and "Are you sure?"; raising asks for your PIN and a code (no PIN set: '
        "your password and a code).</p></details>"
    )
    body = (
        ("<h2>Waiting raises</h2>" + "".join(waits) if waits else "")
        + f'<p class="muted">Amounts in {escape(currency or "your currency")}. Empty box = none. '
        "Lowering a limit works at once; raising one waits 24 hours, and you can cancel it "
        "until then. You can raise a limit up to the maximum shown under its box; to go "
        "above the maximum, ask your Orto administrator.</p>"
        + help_more
        + form
        + "<h2>Recent money decisions</h2>"
        + _log_rows(recent)
    )
    return shell(
        f"Money limits: {helper}", "assistants", csrf, _back_to_assistants() + body, message
    )


def _hours_left(seconds: int) -> str:
    """Time until a waiting change applies, rounded UP (just after a 24-hour wait starts it
    says 24 hours, never 23; never "0 minutes" while it still waits)."""
    seconds = max(0, int(seconds))
    minutes = max(1, -(-seconds // 60))
    if minutes >= 60:
        hours = -(-seconds // 3600)
        return f"active in {_plural(hours, 'hour')}"
    return f"active in {_plural(minutes, 'minute')}"


def render_logbook(csrf, records, show, message=None, system: bool = False, held=None) -> str:
    sys_q = "&system=1" if system else ""
    links = "".join(
        f'<a href="{PATH}/logbook?show={key}{sys_q}" class="{"word" if key == show else "muted"}">'
        f"{text}</a>"
        for key, text in (
            ("all", "Everything"),
            ("blocked", "Blocked"),
            ("allowed", "Allowed"),
            ("links", "Links"),
        )  # fmt: skip
    )
    if not system:
        records = [r for r in records if r.get("check") != "store"]
        toggle = f'<a href="{PATH}/logbook?show={show}&system=1">Show system notes</a>'
    else:
        toggle = f'<a href="{PATH}/logbook?show={show}">Hide system notes</a>'
    note = ""
    if show == "links":
        note = (
            '<p class="muted">Links Orto stopped: blocked or waiting for you. Orto never keeps the link '
            "itself, only a short code for it (the same link always gets the same code).</p>"
        )
    return shell(
        "Logbook",
        "logbook",
        csrf,
        f'<p class="row filters">{links}</p><p class="muted filters">{toggle}</p>{note}'
        f"{_log_rows(records, csrf, held, by_day=True)}"
        '<p class="muted">Newest first. The logbook keeps no message or customer text, only '
        'what was decided and why. "Receipt" makes a sealed proof of one decision that you can '
        "share.</p>",
        message,
    )


def _hosts_text(hosts: list[str]) -> str:
    return ", ".join(hosts) if hosts else "a website"


def _link_card(csrf: str, item: dict[str, Any], held: dict[str, Any]) -> str:
    aid = item["approval_id"]
    minutes = max(0, int(item["seconds_left"])) // 60
    hosts = list(dict.fromkeys(held["on_blocked_list"] + held["hosts"]))
    if held["on_blocked_list"]:
        reason = (
            "This link goes to a website on your blocked list: "
            f"{_hosts_text(held['on_blocked_list'])}."
        )
    else:
        reason = (
            f"This link goes to {_hosts_text(hosts)}, which is not on your trusted list. "
            "The assistant was told Blocked, because it may only send links you trust. You may "
            "allow it once or trust the website."
        )
        near = held.get("similar") or {}
        if near:
            first = next(iter(near))
            reason = f"Looks a lot like {near[first]}: check it is the real one. " + reason

    def choice(which: str, kind: str, label: str) -> str:
        return (
            f'<form method="post" action="{PATH}/waiting/link">{_csrf(csrf)}'
            f"{_hidden('approval_id', aid)}{_hidden('choice', which)}"
            f'<button class="{kind}" type="submit">{escape(label)}</button></form>'
        )

    return (
        '<section class="card waitcard"><div class="row"><span class="word amber">Link waits'
        f'</span><span class="muted">{minutes} minutes left · no answer = No</span></div>'
        f"<p>{escape(readable_summary(str(item['summary'])))}</p>"
        + _sensitive_line(item)
        + f"<p>Website: <b>{escape(_hosts_text(hosts))}</b></p><p>{escape(reason)}</p>"
        f'<p class="muted">Assistant: {escape(str(item["helper_id"]))}</p>'
        '<p class="muted">Allow this once: only this one message goes ahead. Always trust '
        "this website: every link to it is allowed after 24 hours (you can cancel).</p>"
        '<div class="row acts">'
        + choice("once", "yes", "Allow this once")
        + choice("trust", "main", "Always trust this website")
        + f'<form method="post" action="{PATH}/waiting/answer">{_csrf(csrf)}'
        f"{_hidden('approval_id', aid)}{_hidden('answer', 'no')}"
        '<button class="no" type="submit">No, block</button></form>' + "</div></section>"
    )


_PAYEE_REASON = {
    "payee_not_trusted": "This bank account is not on your trusted payee list.",
    "payee_new_account": "New bank account for this supplier: it is not on your trusted "
    "payee list. Check with the supplier (by phone, not by replying to the email) first.",
    "payee_missing": "This payment names no bank account or payee id, so Orto cannot check "
    "who gets the money.",
}


def _payee_lines(payee: dict[str, Any]) -> str:
    accounts = ", ".join(payee["accounts"]) or (
        "no bank account (another kind of destination)"
        if payee["reason"] == "payee_not_trusted"
        else "no account given"
    )
    name = f" · supplier: <b>{escape(payee['name'])}</b>" if payee["name"] else ""
    return (
        f"<p>Account: <b>{escape(accounts)}</b>{name}</p>"
        f"<p>{escape(_PAYEE_REASON.get(payee['reason'], ''))} Orto holds it because your "
        "assistant may only pay people you trust.</p>"
    )


def _sensitive_line(item: dict[str, Any]) -> str:
    """The plain warning for an action with a card number or ID number (else ""), taken
    from the summary's own mark (see orto.job_card.rules SENSITIVE_MARKS)."""
    summary = str(item.get("summary") or "")
    if SENSITIVE_MARK_START not in summary:
        return ""
    text = summary.split(SENSITIVE_MARK_START, 1)[1].split("?)", 1)[0] + "?"
    return (
        f'<p class="msg bad"><b>Warning: This {escape(text)}</b> Check that it really should '
        "go out. Orto never shows a card or account number.</p>"
    )


def _sensitive_short(item: dict[str, Any]) -> str:
    """One line for the home card: "Card number inside" (never the number or the message)."""
    summary = str(item.get("summary") or "")
    if SENSITIVE_MARK_START not in summary:
        return ""
    text = summary.split(SENSITIVE_MARK_START, 1)[1].split("?)", 1)[0]
    m = re.match(
        r'(?:message|action) contains (?:a |an )?(the word "[^"]{1,60}"|.+?)(?: \(IBAN\))?\.', text
    )
    if not m:
        return ""
    what = m.group(1)
    what = "warning " + what[4:] if what.startswith("the word") else what
    return f"{what[:1].upper()}{what[1:]} inside"


def render_waiting(
    csrf, items, raises, message=None, held=None, danger=None, payees=None, offer_alerts=False,
    recipients=None,
) -> str:  # fmt: skip
    held = held or {}
    payees = payees or {}
    recipients = recipients or {}
    cards = []
    ordered = _by_time(items)
    for item in ordered[:WAITING_SHOWN]:
        aid = item["approval_id"]
        if aid in held:
            cards.append(_link_card(csrf, item, held[aid]))
            continue
        hidden = _csrf(csrf) + _hidden("approval_id", aid)
        payee = payees.get(aid)
        title, extra = _waiting_title(item)
        if recipients.get(aid) is not None:  # the "To:" line below names the address
            extra = re.sub(r"^To: [^()]*", "", extra).strip()
        trust = ""
        if payee is not None and payee["can_trust"]:
            trust = (
                f'<form method="post" action="{PATH}/waiting/payee">{hidden}'
                '<button class="main" type="submit">Always trust this payee</button></form>'
            )
        to = recipients.get(aid)
        trust_to = ""
        if to is not None:
            trust_to = (
                f'<form method="post" action="{PATH}/waiting/recipient">{hidden}'
                '<button class="main" type="submit">Always trust this address</button></form>'
            )
        cards.append(
            '<section class="card waitcard"><div class="row"><span class="word amber">Waiting for you'
            f'</span><span class="muted">{escape(_minutes_left(item))} · no answer = No</span></div>'
            f'<p class="ttl">{escape(title)}</p>'
            + (f'<p class="muted">{escape(extra)}</p>' if extra else "")
            + (_payee_lines(payee) if payee is not None else "")
            + _money_lines(item, payee_shown=payee is not None)
            + _sensitive_line(item)
            + (
                f"<p>To: <b>{escape(', '.join(to['addresses']))}</b> (not a trusted address)</p>"
                if to is not None
                else ""
            )
            + f'<p class="muted">Assistant: {escape(str(item["helper_id"]))}</p>'
            '<div class="row acts">'
            f'<form method="post" action="{PATH}/waiting/answer">{hidden}'
            f'{_hidden("answer", "yes")}<button class="yes" type="submit">Yes, allow</button></form>'
            f'<form method="post" action="{PATH}/waiting/answer">{hidden}'
            f'{_hidden("answer", "no")}<button class="no" type="submit">No, block</button></form>'
            + trust
            + trust_to
            + "</div>"
            '<details class="help"><summary>What do the buttons do?</summary>'
            '<p class="muted">Yes: your AI assistant does this action once. No: it is blocked.'
            + (
                " Always trust this payee: its payments no longer wait because of the payee, "
                "after 24 hours (you can cancel); this payment still needs Yes or No."
                if trust
                else ""
            )
            + (
                " Always trust this address: messages to it no longer wait, after 24 hours "
                "(you can cancel); a message with a card number, ID number, bank account number or warning word still waits; "
                "this message still needs Yes or No."
                if trust_to
                else ""
            )
            + "</p></details></section>"
        )
    if len(ordered) > WAITING_SHOWN:
        cards.append(
            f'<p class="msg bad"><b>{len(ordered) - WAITING_SHOWN} more waiting.</b> '
            "Answer these first: the next ones show up here.</p>"
        )
    if not cards:
        cards.append('<p class="muted">Nothing is waiting for you.</p>')
    raise_cards = []
    for item in raises:
        card_change = item.get("kind") == "card"  # a looser line in a rules file
        raise_cards.append(  # noqa: PERF401
            '<section class="card"><div class="row"><span class="word amber">'
            + ("Looser rule waiting" if card_change else "Raise waiting")
            + f'</span><span class="muted">{escape(_hours_left(item["seconds_left"]))}</span></div>'
            f"<p>{escape(item['what'])} ({escape(str(item['helper_id']))}): from "
            f"{escape(item['old'])} to {escape(item['new'])}</p>"
            f'<form method="post" action="{PATH}/waiting/cancel-raise">{_csrf(csrf)}'
            f"{_hidden('raise_id', item['raise_id'])}{_hidden('back', 'waiting')}"
            '<button class="no" type="submit">'
            + ("Cancel this change" if card_change else "Cancel this raise")
            + "</button></form></section>"
        )
    body = (
        "<p>Your AI assistant wants to do these actions. Orto holds each one: nothing happens "
        "until you say Yes or No.</p>" + "".join(cards)
    )
    if offer_alerts:
        body += (
            '<section class="card"><p>Get an alert on this phone or computer when something '
            "waits for you, so you do not have to keep this page open.</p>"
            f'<form method="post" action="{PATH}/settings/alerts">{_csrf(csrf)}'
            '<button class="main" type="submit">Get an alert when something waits</button>'
            "</form></section>"
        )
    if danger:
        rows = "".join(
            f"<li>{escape(when(r.get('ts', '')))}: {escape(str(r.get('reason') or '').removeprefix('Trial: '))}</li>"
            for r in danger
        )
        body += (
            "<h2>Links blocked with no choice</h2>"
            '<section class="card"><p class="muted">These links look dangerous (code links, '
            "look-alikes, bad websites). Orto keeps them blocked and gives no button.</p>"
            f'<ul class="plain">{rows}</ul></section>'
        )
    if raise_cards:
        body += (
            "<h2>Raised money limits and looser rules (wait 24 hours)</h2>"
            '<p class="muted">A looser line in an assistant\'s rules file waits 24 hours too; '
            "a stricter line works at once.</p>" + "".join(raise_cards)
        )
    body += (
        '<p class="muted">This page refreshes every minute. No answer before the time runs out '
        "counts as No: the action is blocked.</p>"
    )
    return shell("Waiting for you", "waiting", csrf, body, message, refresh=True)


def _site_form(csrf: str, action: str, host: str, label: str, kind: str = "no") -> str:
    return (
        f'<form method="post" action="{PATH}/websites/{action}">{_csrf(csrf)}'
        f'{_hidden("host", host)}<button class="{kind}" type="submit">{escape(label)}</button></form>'
    )


def render_websites(csrf, view: dict[str, Any], message=None) -> str:
    def rows(items: list[dict[str, Any]], remove: str, label: str) -> str:
        if not items:
            return '<p class="muted">None.</p>'
        return "".join(
            f'<section class="card"><div class="row"><b>{escape(i["host"])}</b>'
            f"{_site_form(csrf, remove, i['host'], label)}</div></section>"
            for i in items
        )

    def from_file(hosts: list[str]) -> str:
        return "".join(
            f'<section class="card"><div class="row"><b>{escape(h)}</b>'
            '<span class="muted">From the rules file</span></div></section>'
            for h in hosts
        )

    file_hosts = [
        h for h in view.get("from_file", []) if h not in {t["host"] for t in view["trusted"]}
    ]
    waits = "".join(
        '<section class="card"><div class="row"><span class="word amber">Waiting</span>'
        f'<span class="muted">{escape(_hours_left(i["seconds_left"]))}</span></div>'
        f"<p>{escape(i['what'].capitalize())}: <b>{escape(i['host'])}</b></p>"
        f'<form method="post" action="{PATH}/websites/cancel">{_csrf(csrf)}'
        f"{_hidden('change_id', i['change_id'])}"
        '<button class="no" type="submit">Cancel this change</button></form></section>'
        for i in view["pending"]
    )

    def add(action: str, label: str, button: str) -> str:
        fid = "f_host_" + action.replace("-", "_")
        box = (
            _suggest_field(label, "host", "text", "off", "websites", fid=fid)
            if action == "add-trusted"
            else _field(label, "host", "text", "off", fid=fid)
        )
        return (
            f'<form method="post" action="{PATH}/websites/{action}">{_csrf(csrf)}{box}'
            f'<button class="main" type="submit" data-sg-submit>{escape(button)}</button></form>'
        )

    body = (
        "<h2>Trusted websites</h2>"
        + (
            rows(view["trusted"], "remove-trusted", "Remove")
            if view["trusted"] or not file_hosts
            else ""
        )
        + from_file(file_hosts)
        + "<h3>Add a trusted website</h3>"
        + add("add-trusted", "Website to trust (like shop.example)", "Trust this website")
        + "<h2>Waiting changes</h2>"
        + (waits or '<p class="muted">Nothing is waiting.</p>')
        + "<h2>Blocked websites</h2>"
        + rows(view["blocked"], "remove-blocked", "Take off the blocked list")
        + "<h3>Block a website</h3>"
        + add("add-blocked", "Website to block (like bad.example)", "Block this website")
        + '<details class="help"><summary>How this works</summary>'
        "<p>Your assistant may be set to send only links you trust. Then it can send links "
        "to the websites on this list (and the ones in its assistant rules), and nothing else. "
        "Websites on the blocked list are always blocked.</p>"
        "<p>Making things looser (trusting a website, taking one off the blocked list) asks for "
        "your PIN and a code (no PIN yet: your password and a code), "
        "and then waits 24 hours. You can cancel until then. Making things stricter works at "
        "once.</p></details>"
    )
    return shell("Trusted websites", "websites", csrf, body, message, suggest=True)


def render_payees(csrf, view: dict[str, Any], message=None) -> str:
    def who(item: dict[str, Any]) -> str:
        name = f" · {escape(item['name'])}" if item["name"] else ""
        return f"<b>{escape(', '.join(item['account']) or '****')}</b>{name}"

    def button(action: str, pid: str, label: str) -> str:
        return (
            f'<form method="post" action="{PATH}/payees/{action}">{_csrf(csrf)}'
            f'{_hidden("payee_id", pid)}<button class="no" type="submit">{escape(label)}</button>'
            "</form>"
        )

    trusted = "".join(
        f'<section class="card"><div class="row">{who(i)}'
        f"{button('remove', i['payee_id'], 'Remove')}</div></section>"
        for i in view["trusted"]
    )
    waits = "".join(
        '<section class="card"><div class="row"><span class="word amber">Waiting</span>'
        f'<span class="muted">{escape(_hours_left(i["seconds_left"]))}</span></div>'
        f"<p>Trust this payee: {who(i)}</p>"
        f"{button('cancel', i['payee_id'], 'Cancel this change')}</section>"
        for i in view["pending"]
    )
    body = (
        "<h2>Trusted payees</h2>"
        + (trusted or f'<p class="muted">{_none_yet(view["pending"])}</p>')
        + "<h3>Add a trusted payee</h3>"
        + f'<form method="post" action="{PATH}/payees/add">{_csrf(csrf)}'
        + _suggest_field("Bank account number or payee id", "account", "text", "off", "payees")
        + _suggest_field(
            "Supplier name (optional)",
            "name",
            "text",
            "off",
            "payees",
            "name",
            fid="f_supplier_name",
        )
        + '<button class="main" type="submit" data-sg-submit>Trust this payee</button></form>'
        "<h2>Waiting changes</h2>"
        + (waits or '<p class="muted">Nothing is waiting.</p>')
        + '<details class="help"><summary>How this works</summary>'
        "<p>Your assistant may be set to pay only people you trust. Then a payment to a "
        "bank account or payee that is not on this list always waits for your Yes, even when "
        "it is small. A known supplier with a new bank account counts as unknown. Your money "
        "limits still apply.</p>"
        "<p>Adding a payee asks for your PIN and a code (no PIN yet: your password "
        "and a code), and starts after 24 hours. You can cancel until then. "
        "Removing one works at once.</p>"
        "<p>Orto does not keep the full account number. You only see the last 4 characters."
        "</p></details>"
    )
    return shell("Trusted payees", "payees", csrf, body, message, suggest=True)


def _sup_money(cents: Any, cur: str) -> str:
    return sup_money_text(cents, cur)


def _sup_totals(item: dict[str, Any], which: int) -> str:
    totals = item.get("totals") or {}
    if not totals:
        return "0"
    return ", ".join(f"{_sup_money(v[which], c)}" for c, v in sorted(totals.items()))


def render_suppliers(csrf, view: dict[str, Any], message=None) -> str:
    """The Suppliers page: every trusted supplier with its masked account, status, limits,
    what was paid today and this month, last use, the owner's note; everything is changed
    here. `view` = {"trusted", "pending" (as TrustedPayees.overview), "limits_damaged"}."""

    def post(action: str, pid: str, label: str, css: str = "no") -> str:
        return (
            f'<form method="post" action="{PATH}/{action}">{_csrf(csrf)}'
            f'{_hidden("payee_id", pid)}<button class="{css}" type="submit">{escape(label)}'
            "</button></form>"
        )

    def who(item: dict[str, Any]) -> str:
        return escape(", ".join(item["wide"]) or "****")

    damaged = view.get("limits_damaged")
    cards = []
    for i in view["trusted"]:
        pid = i["payee_id"]
        lim, pend = i.get("limits"), i.get("pending")
        cur = (lim or {}).get("cur") or (pend or {}).get("cur") or "EUR"

        def cell(field: str, label: str, lim=lim) -> str:
            if damaged:
                text = "cannot be read"
            elif lim is None or lim.get(field) is None:
                text = "no limit of its own"
            else:
                text = "up to " + _sup_money(lim[field], lim["cur"])
            return f'<div><dt>{label}</dt><dd class="val">{escape(text)}</dd></div>'

        note = f'<p class="sup-note">{escape(i["note"])}</p>' if i.get("note") else ""
        pending = ""
        if pend:
            parts = ", ".join(
                f"{label} {_sup_money(pend[f], pend['cur'])}"
                if pend[f] is not None
                else f"{label} no limit"
                for f, label in (
                    ("each", "each payment"),
                    ("day", "per day"),
                    ("month", "per month"),
                )
                if f in pend["fields"]
            )
            pending = (
                '<div class="msg"><b>A higher limit is waiting</b> '
                f"({escape(parts)}). It starts in {escape(_hours_left(pend['seconds_left']).removeprefix('active in '))}. "
                "Until then the old limits apply.</div>"
                f'<form method="post" action="{PATH}/suppliers/cancel-raise">{_csrf(csrf)}'
                f'{_hidden("raise_id", pend["raise_id"])}<button class="no" type="submit">'
                "Cancel the higher limit</button></form>"
            )
        limit_form = ""
        if not damaged:

            def box(field: str, label: str, lim=lim) -> str:
                value = amount_box(lim.get(field)) if lim else ""
                return _field(label, field, "text", "off", value=value,
                              fid=f"f_{field}_{pid}")  # fmt: skip

            limit_form = (
                f'<form method="post" action="{PATH}/suppliers/limits">{_csrf(csrf)}{_hidden("payee_id", pid)}'
                '<div class="sup-boxes">'
                + _field("Currency", "currency", "text", "off", value=cur, fid=f"f_cur_{pid}")
                + box("each", "Each payment, up to")
                + box("day", "Per day, up to")
                + box("month", "Per month, up to")
                + '</div><p class="muted">Leave a box empty for no limit of its own. Lowering a limit '
                "needs your PIN and works at once. Raising one, or adding limits to a supplier that has "
                "none, needs your PIN and a code and starts after 24 hours.</p>"
                '<button class="main" type="submit">Save limits</button></form>'
            )
        cards.append(
            '<section class="card sup">'
            f'<div class="row"><b class="grow">{escape(i["name"] or "(no name)")}</b>'
            '<span class="pill ok">Trusted</span></div>'
            f'<p class="muted">{who(i)}</p>{note}'
            '<dl class="sup-grid">'
            + cell("each", "Each payment")
            + cell("day", "Per day")
            + cell("month", "Per month")
            + f'<div><dt>Paid today</dt><dd class="val">{escape(_sup_totals(i, 0))}</dd></div>'
            f'<div><dt>Paid this month</dt><dd class="val">{escape(_sup_totals(i, 1))}</dd></div>'
            f'<div><dt>Last used</dt><dd class="val">{escape(i.get("last") or "not in the last 90 days")}</dd></div>'
            "</dl>" + pending + '<details class="help"><summary>Change this supplier</summary>'
            f'<form method="post" action="{PATH}/suppliers/details">{_csrf(csrf)}{_hidden("payee_id", pid)}'
            + _field("Name", "name", "text", "off", value=i["name"], fid=f"f_name_{pid}")
            + _field(
                "Note for yourself (up to 200 characters)",
                "note",
                "text",
                "off",
                value=i.get("note", ""),
                fid=f"f_note_{pid}",
            )  # fmt: skip
            + '<button class="main" type="submit">Save name and note</button></form>'
            + limit_form
            + post("payees/remove", pid, "Remove this supplier")
            + "</details></section>"
        )
    waits = "".join(
        '<section class="card sup"><div class="row"><b class="grow">'
        f"{escape(i['name'] or '(no name)')}</b>"
        f'<span class="pill wait">Starts in {escape(_hours_left(i["seconds_left"]).removeprefix("active in "))}'
        f'</span></div><p class="muted">{who(i)}</p>'
        + post("payees/cancel", i["payee_id"], "Cancel this change")
        + "</section>"
        for i in view["pending"]
    )
    notice = ""
    if damaged:
        notice = _warning(
            "The limits of the suppliers cannot be read, so they are ignored and every payment to "
            "a trusted supplier waits for your Yes. Nothing about the limits can be changed until "
            "the person who runs Orto has looked at it."
        )
    body = (
        notice
        + "<h2>Your suppliers</h2>"
        + ("".join(cards) or f'<p class="muted">{_none_yet(view["pending"])}</p>')
        + (f"<h2>Starting soon</h2>{waits}" if waits else "")
        + "<h3>Add a supplier</h3>"
        + f'<form method="post" action="{PATH}/payees/add">{_csrf(csrf)}'
        + _suggest_field(
            "Bank account number or payee id", "account", "text", "off", "payees"
        )  # fmt: skip
        + _suggest_field(
            "Supplier name (optional)",
            "name",
            "text",
            "off",
            "payees",
            "name",
            fid="f_supplier_name",
        )  # fmt: skip
        + '<button class="main" type="submit" data-sg-submit>Trust this supplier</button></form>'
        '<details class="help"><summary>How this works</summary>'
        "<p>Your assistant may be set to pay only people you trust. Then a payment to a "
        "bank account or payee that is not on this list always waits for your Yes, even when "
        "it is small. A known supplier with a new bank account counts as unknown. Your money "
        "limits still apply.</p>"
        "<p>A supplier can have its own limits: each payment, per day and per month. A payment "
        "to that supplier goes without asking only when it is within these limits and within "
        "your overall limits. Above a supplier's limit it waits for your Yes. A supplier with "
        "no limits of its own follows your overall limits.</p>"
        "<p>Adding a supplier asks for your PIN and a code (no PIN yet: your password "
        "and a code), and starts after 24 hours. You can cancel until then. Removing one works "
        "at once, with no wait. Changing the name or note asks for your PIN.</p>"
        "<p>Lowering a limit needs your PIN and works at once. Raising a limit, or giving "
        "limits to a supplier that has none, needs your PIN and a code and starts after 24 "
        "hours; you can cancel until then, and the old limits apply meanwhile.</p>"
        "<p>Orto does not keep the full account number. You only see the first 4 and the last 4 "
        "characters (older suppliers only show the last 4).</p></details>"
    )
    return shell("Suppliers", "suppliers", csrf, body, message, suggest=True)


def _none_yet(pending: list) -> str:
    """The empty list line: say so when a new one is only waiting (24 hours)."""
    return f"None active yet; {len(pending)} waiting (see below)." if pending else "None yet."


def render_recipients(csrf, view: dict[str, Any], message=None) -> str:
    def button(action: str, rid: str, label: str, who: str = "") -> str:
        return (
            f'<form method="post" action="{PATH}/recipients/{action}">{_csrf(csrf)}'
            f'{_hidden("recipient_id", rid)}<button class="no" type="submit" '
            f'aria-label="{escape(label + " " + who, quote=True)}">{escape(label)}'
            "</button></form>"
        )

    trusted = "".join(
        f'<section class="card"><div class="row"><b>{escape(i["address"])}</b>'
        f"{button('remove', i['recipient_id'], 'Remove', i['address'])}</div></section>"
        for i in view["trusted"]
    )
    waits = "".join(
        '<section class="card"><div class="row"><span class="word amber">Waiting</span>'
        f'<span class="muted">{escape(_hours_left(i["seconds_left"]))}</span></div>'
        f"<p>Trust this address: <b>{escape(i['address'])}</b></p>"
        f"{button('cancel', i['recipient_id'], 'Cancel this change', i['address'])}</section>"
        for i in view["pending"]
    )
    body = (
        (trusted or f'<p class="muted">{_none_yet(view["pending"])}</p>')
        + "<h3>Add a trusted email address</h3>"
        + f'<form method="post" action="{PATH}/recipients/add">{_csrf(csrf)}'
        + _suggest_field(
            "Email address (one full address, like name@example.com)",
            "address",
            "email",
            "off",
            "recipients",
        )  # fmt: skip
        + '<button class="main" type="submit" data-sg-submit>Trust this address</button></form>'
        "<h2>Waiting changes</h2>"
        + (waits or '<p class="muted">Nothing is waiting.</p>')
        + '<details class="help"><summary>How this works</summary>'
        "<p>If an assistant is set to reply only to the customer, a message to "
        "any other address waits for your Yes. A message to an address on this list goes out "
        "without waiting. Only full addresses can be trusted, never a whole domain.</p>"
        "<p>A message with a card number, ID number, bank account number or warning word "
        "always waits for your Yes. This is true even for a trusted address.</p>"
        "<p>Adding an address asks for your PIN and a code (no PIN yet: your password and a "
        "code), and starts after 24 hours. You can cancel until then. Removing one works at "
        "once.</p>"
        "<p>Orto does not keep the full address. You only see its first letters and the "
        "domain.</p></details>"
    )
    return shell("Trusted recipients", "recipients", csrf, body, message, suggest=True)


def render_words(csrf, view: dict[str, Any] | None, message=None) -> str:
    """The Warning words page: the list, a slide switch per word (Off waits 24 hours, On is at once), delete (Off words only), add."""
    if view is None:
        note = _warning(
            "The list of warning words cannot be read, so the ready-made starter list applies "
            "(invoice, bank details, IBAN, account number, payment link, routing number). "
            "Nothing can be changed until the person who runs Orto has looked at it."
        )
        return shell("Warning words", "words", csrf, note, message)

    def button(action: str, word: str, label: str) -> str:
        return (
            f'<form method="post" action="{PATH}/words/{action}">{_csrf(csrf)}'
            f'{_hidden("word", word)}<button class="no" type="submit" '
            f'aria-label="{escape(label + " " + word, quote=True)}">{escape(label)}'
            "</button></form>"
        )

    rows = ""
    for item in view["words"]:
        word = item["word"]
        if not item["on"]:
            right = _slide_switch(csrf, "/words/on", "word", word, word, False) + button(
                "delete", word, "Delete"
            )
        elif item["seconds_left"] is not None:
            left = _hours_left(item["seconds_left"]).removeprefix("active in ")
            right = _slide_switch(
                csrf, "/words/off", "word", word, word, True, waiting=f"Off in {left}"
            ) + button("cancel", word, "Cancel")
        else:
            right = _slide_switch(csrf, "/words/off", "word", word, word, True)
        rows += (
            f'<section class="card"><div class="row"><b>{escape(word)}</b>'
            f'<span class="grow"></span>{right}</div></section>'
        )
    body = (
        (rows or '<p class="muted">No warning words.</p>')
        + "<h3>Add a word</h3>"
        + f'<form method="post" action="{PATH}/words/add">{_csrf(csrf)}'
        + _suggest_field(
            "A word or a short phrase (letters, digits, spaces, hyphens)",
            "word",
            "text",
            "off",
            "words",
        )  # fmt: skip
        + '<button class="main" type="submit" data-sg-submit>Add this word</button></form>'
        + f'<p class="muted">{len(view["words"])} of {view["max"]} words.</p>'
        '<details class="help"><summary>How this works</summary>'
        "<p>When something your assistant is about to send holds one of these words, it waits "
        "for your Yes on the Waiting for you page. Capital letters do not matter. Whole words "
        'only: "invoice" catches "Invoice 12" and "invoices", but not "invoicer". '
        "Simple plurals count too (the end -s, -es, or y becoming -ies).</p>"
        "<p>Each word has a switch. Adding a word works at once and it starts On. Switching a "
        "word On works at once. Switching a word Off asks for your PIN and a code (no PIN "
        "yet: your password and a code), and takes 24 hours; until then the word still "
        "warns, and you can cancel. A word that is Off checks nothing, so you can Delete it "
        "at once.</p>"
        "<p>A card number, a bank account number (IBAN) or an ID number always waits for "
        "your Yes too. Only you can change this list: your assistants cannot.</p>"
        f'<p>If you switch the Sensitive-data warning off on the <a href="{PATH}/products">'
        "Products page</a>, the words are not checked either.</p></details>"
    )
    return shell("Warning words", "words", csrf, body, message, suggest=True)


def _seal_note() -> str:
    """What the seal on a downloaded report or receipt does. Desktop users have no command
    line, so only a server install names the check command."""
    text = (
        "Every report and receipt carries a seal: any change to a downloaded file, even one "
        "letter, breaks it. Keep the files you download as your proof."
    )
    if os.environ.get("ORTO_DESKTOP") != "1":
        text += (
            " To check a file, run on the computer where Orto runs: "
            "<code>python -m orto.audit verify-report FILE</code>."
        )
    return f'<p class="muted">{text}</p>'


def render_reports(
    csrf, warning: str, last_monthly: dict[str, str] | None, first: str, last: str, message=None
) -> str:  # fmt: skip
    monthly = (
        f"<p>Last monthly report emailed: {escape(last_monthly['month'])}, seal "
        f"<code>{escape(last_monthly['seal'])}</code></p>"
        if last_monthly
        else '<p class="muted">No monthly report was emailed yet.</p>'
    )
    return shell(
        "Reports",
        "reports",
        csrf,
        _warning(warning) + '<section class="card"><h2>Proof report</h2>'
        "<p>A sealed report for the days you choose: per assistant how much was allowed, "
        "blocked and needed you, the most common block reasons, and whether the "
        "logbook checks out. You can download it as a web page (HTML) and as a data file (JSON) and "
        "share it. It holds no message or customer text.</p>"
        f'<form method="post" action="{PATH}/reports/make">{_csrf(csrf)}'
        '<div class="boxes"><div>'
        + _field("First day (UTC)", "first", "date", "off", first)
        + "</div><div>"
        + _field("Last day (UTC)", "last", "date", "off", last)
        + '</div></div><button class="main" type="submit">Make proof report</button></form>'
        "</section>"
        '<section class="card"><h2>Monthly report by email</h2>'
        "<p>At the start of each month Orto emails you a sealed report of the month before. "
        "Each one names the seal of the report before it and the logbook's newest record, so "
        'if Orto was wiped or reset, the next email says "previous report missing".</p>'
        + monthly
        + "</section>"
        '<section class="card"><h2>Receipts</h2><p>For one decision, open the '
        f'<a href="{PATH}/logbook">Logbook</a> and choose "Receipt".</p></section>' + _seal_note(),
        message,
    )


def render_token_once(csrf: str, helper: str, token: str, base: str = "", info=None) -> str:
    connect = _connect_example(helper, base, info or {}, token) if base else ""
    return shell(
        "The assistant's key",
        "assistants",
        csrf,
        f'<div class="card"><p>The key for <b>{escape(helper)}</b>. It is shown only now: '
        "Orto keeps no copy it could show again. Put it in your assistant as its "
        "key (Authorization: Bearer ...).</p>"
        f'<p class="code big">{escape(token)}</p>'
        '<p class="muted">Lost it? Choose "Make a new key": the old one stops working at '
        "once.</p>"
        f'<a class="button" href="{PATH}/assistants">Back to assistants</a></div>' + connect,
    )


CONNECT_KEY = "PUT-THE-KEY-HERE"  # stands in for the key, which Orto shows only once


def _connect_example(helper: str, base: str, info: dict[str, Any], token: str | None) -> str:
    """Copy-ready code for this assistant: Orto's address, its name, the key (only on the
    page that shows the key once) and one of its own actions."""
    tools = list(info.get("tools") or [])
    reads = set(info.get("reads") or [])
    calm = info.get("calm") or [
        t for t in tools if t not in reads
    ]  # an action that answers "allowed"
    tool = calm[0] if calm else tools[0] if tools else "my_action"
    extra = ', "customer_id": "cust-42"' if tool in reads else ""
    py_extra = ', customer_id="cust-42"' if tool in reads else ""
    key = token or CONNECT_KEY
    code = (
        "import json, urllib.request\n\n"
        f'ORTO = "{base}"\n'
        f'KEY = "{key}"\n'
        f'NAME = "{helper}"\n\n\n'
        "def ask_orto(action, details, conversation, **more):\n"
        '    body = {"tool": action, "args": details, "helper_id": NAME,\n'
        '            "session_id": conversation, **more}\n'
        "    request = urllib.request.Request(\n"
        '        ORTO + "/check/action", data=json.dumps(body).encode(), method="POST",\n'
        '        headers={"Content-Type": "application/json", "Authorization": "Bearer " + KEY})\n'
        "    try:\n"
        "        with urllib.request.urlopen(request, timeout=10) as answer:\n"
        "            return json.load(answer)\n"
        "    except Exception:  # no answer from Orto: never go ahead\n"
        '        return {"allowed": False, "state": "blocked", "reason": "Orto did not answer"}\n\n\n'
        f'answer = ask_orto("{tool}", {{}}, "chat-1"{py_extra})\n'
        'print(answer["state"], "-", answer["reason"])\n'
    )
    request = (
        f"POST {base}/check/action\n"
        f"Authorization: Bearer {key}\n"
        "Content-Type: application/json\n\n"
        f'{{"tool": "{tool}", "args": {{}}, "helper_id": "{helper}", "session_id": "chat-1"{extra}}}'
    )
    key_note = (
        "The key is filled in. Copy the code now: this page is the only time it shows."
        if token
        else f"Replace {CONNECT_KEY} with the key Orto showed you once. Lost it? Make a new "
        "key on Assistants & rules."
    )
    return (
        '<section class="card"><h2>Connect it: copy this into its program</h2>'
        f"<p>{escape(key_note)} It needs Python 3, nothing else. The program tries one of its "
        "own actions and prints Orto's answer.</p>"
        f'<pre class="copy">{escape(code)}</pre>'
        "<h3>In another language</h3>"
        "<p>Send this request before each action, and read the answer:</p>"
        f'<pre class="copy">{escape(request)}</pre>'
        '<p class="muted">The answer: {"allowed": true or false, "state": "allowed", '
        '"blocked" or "waiting", "reason": "...", "approval_id": "..."}</p>'
        '<h3>Follow the answer</h3><ul class="plain">'
        "<li><b>allowed</b>: the program does the action.</li>"
        "<li><b>blocked</b>: it does not. The reason says why.</li>"
        "<li><b>waiting</b>: it tells the customer that a person must say Yes first. After "
        "your Yes on the dashboard, it asks again with the same action, the same session_id "
        "and the approval_id. A Yes works once.</li>"
        "<li>One session_id per conversation with a customer. Never reuse it.</li>"
        + (
            "<li>Actions that read customer data ("
            + escape(", ".join(sorted(reads)))
            + ") also send the customer's id as customer_id.</li>"
            if reads
            else ""
        )
        + (
            "<li>Replies send the customer's own email address or phone number as "
            "customer_contact, taken from your own records, never from the AI.</li>"
            if info.get("contact")
            else ""
        )
        + "</ul></section>"
    )


def render_connect(csrf: str, helper: str, base: str, info: dict[str, Any]) -> str:
    """Connect your assistant: where it stands, then copy-ready code (no key: shown once)."""
    status = info.get("status")
    on = status in ("active", "config")
    last = info.get("last")
    steps = [
        ("Switched on", on, "Yes" if on else (
            "Paused: switch it on again first." if status == "paused"
            else "Not yet: switching on takes 24 hours." if status == "pending"
            else "Not yet: switch it on on Assistants & rules.")),
        ("Its key", on and info.get("has_token", True), "Shown once" if info.get("has_token", True)
         else 'Not done yet: press "Show its key (once)" on Assistants & rules.'),
        ("First question from it", bool(last), "Last heard: " + _iso_utc(last) if last
         else "Not yet. Run the code below, then press Check again."),
    ]  # fmt: skip
    rows = "".join(
        f'<li><span class="word {"green" if done else "amber"}">{"Done" if done else "Open"}'
        f"</span> <b>{escape(name)}</b>: {escape(text)}</li>"
        for name, done, text in steps
    )
    tools = info.get("tools") or []
    return shell(
        "Connect " + helper,
        "assistants",
        csrf,
        f'<div class="card"><p>Connect <b>{escape(helper)}</b>: its program asks Orto before '
        "each action and follows the answer.</p>"
        f'<ul class="plain">{rows}</ul>'
        f'<div class="row"><a class="button" href="{PATH}/assistants/'
        f'{quote(helper, safe="")}/connect">Check again</a>'
        f'<a class="button" href="{PATH}/assistants">Back to assistants</a></div></div>'
        + ('<p class="muted">Its actions: ' + escape(", ".join(tools)) + ".</p>" if tools else "")
        + _connect_example(helper, base, info, None),
    )


def _iso_utc(ts: Any) -> str:
    try:
        when = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return str(ts)
    return when.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def render_proof_result(csrf, doc: dict[str, Any], who: dict[str, str] | None = None) -> str:
    receipt = doc.get("kind") == proof.KIND_RECEIPT
    sealed = proof.compact(doc)
    buttons = "".join(
        f'<form method="post" action="{PATH}/reports/download">{_csrf(csrf)}'
        f"{_hidden('format', fmt)}{_hidden('sealed', sealed)}"
        f'<button type="submit">{label}</button></form>'
        for fmt, label in (
            ("html", "Download web page (HTML)"),
            ("json", "Download data file (JSON)"),
        )
    )
    chain = doc["chain"]
    verified = (
        '<p class="word green">Logbook chain verified: YES</p>'
        if chain["verified"]
        else f'<p class="word red">Logbook chain verified: NO ({escape(chain["problem"])})</p>'
    )
    lines = "".join(f"<li>{escape(line)}</li>" for line in proof.summary_lines(doc))
    about = f'<p class="muted">{escape(proof.RECEIPT_ABOUT)}</p>' if receipt else ""
    who = who or {}
    if who.get("name") or who.get("company"):  # shown here only; the sealed report is unchanged
        about += (
            '<p class="muted">Made for: '
            + escape(", ".join(v for v in (who.get("name"), who.get("company")) if v))
            + "</p>"
        )
    return shell(
        "Receipt" if receipt else "Proof report",
        "logbook" if receipt else "reports",
        csrf,
        about + verified + f'<div class="card"><ul class="plain">{lines}</ul>'
        f'<p class="muted">Seal: <code>{escape(doc["seal"])}</code></p>'
        f'<div class="row">{buttons}</div></div>' + _seal_note(),
    )


def _alerts_section(csrf: str, devices: list[dict[str, Any]] | None) -> str:
    if devices is None:
        return ""
    rows = "".join(
        f'<tr><td>{escape(d["label"] or "Device")}</td><td class="muted">'
        f"{escape(datetime.fromtimestamp(float(d['made']), timezone.utc).strftime('%Y-%m-%d %H:%M UTC'))}"
        f'</td><td><form method="post" action="{PATH}/alerts/remove">{_csrf(csrf)}'
        f'{_hidden("device", d["id"])}<button class="link" type="submit">Remove</button>'
        "</form></td></tr>"
        for d in devices
    )
    listing = (
        f"<table><tr><th>Device</th><th>Added</th><th></th></tr>{rows}</table>"
        if devices
        else '<p class="muted">No device gets alerts yet.</p>'
    )
    return (
        '<section class="card"><h2>Alerts on this device</h2>'
        "<p>Get a short alert on this phone or computer when an action waits for you, a money "
        "limit raise starts, a new device logs in, or the monthly report could not "
        "be emailed. It is free and needs no app store. Alerts never hold customer data, "
        "links or amounts; tapping one only opens this dashboard.</p>"
        f'<form method="post" action="{PATH}/settings/alerts">{_csrf(csrf)}'
        '<button type="submit">Turn on alerts on this device</button></form>'
        f"{listing}</section>"
    )


def render_alerts_on(csrf: str, token: str, public_key: str) -> str:
    """The only page with a script: it subscribes this browser (one-time token)."""
    return _doc(
        "Alerts on this device",
        f"<header>{_brand()}</header>"
        '<div class="narrow"><h1>Alerts on this device</h1>'
        '<div class="card"><p>Press the button, then allow alerts when the browser asks. This '
        "works for the next 5 minutes.</p>"
        '<p class="muted">On an iPhone or iPad: first add Orto to the home screen (Share, Add '
        "to Home Screen), open it from there and turn alerts on in its Settings.</p>"
        '<button class="main" type="button" id="orto-alerts-on" '
        f'data-key="{escape(public_key, quote=True)}" data-token="{escape(token, quote=True)}" '
        f'data-csrf="{escape(csrf, quote=True)}">Turn on alerts</button>'
        '<p id="orto-alerts-status" role="status"></p>'
        f'<a class="button" href="{PATH}/settings">Back to Settings</a></div></div>',
        script=True,
    )


def _about_section(csrf: str, who: dict[str, str] | None) -> str:
    if who is None:
        return ""
    return (
        '<section class="card"><h2>About you</h2>'
        '<p class="muted">Optional. Shown on your proof reports and added to a note you send '
        "to the Orto team. Saved only on this computer.</p>"
        f'<form method="post" action="{PATH}/about">{_csrf(csrf)}'
        + _field("Your name (optional)", "name", "text", "name", who.get("name", ""))
        + _field("Company (optional)", "company", "text", "organization", who.get("company", ""))
        + '<button type="submit">Save</button></form></section>'
    )


def _note_text(note: dict[str, Any], who: dict[str, str]) -> str:
    """The note as plain text to send: name and company first, only when the owner filled them."""
    lines = []
    if who.get("name"):
        lines.append(f"Name: {who['name']}")
    if who.get("company"):
        lines.append(f"Company: {who['company']}")
    lines += [
        f"Something does not work: {note['title']}", "",
        "What I did:", note["did"], "", "What I expected:", note["expected"], "",
        "What happened:", note["happened"],
    ]  # fmt: skip
    return "\n".join(lines)


def render_feedback(
    csrf: str,
    notes: list[dict[str, Any]],
    who: dict[str, str],
    message=None,
    form: dict[str, str] | None = None,
) -> str:
    form = form or {}

    def area(label: str, name: str) -> str:
        return (
            f'<label for="fb_{name}">{escape(label)}</label>'
            f'<textarea class="notebox" id="fb_{name}" name="{name}" '
            f'maxlength="{profile_store.MAX_BODY}">{escape(form.get(name, ""))}</textarea>'
        )

    entry = (
        f'<form class="card" method="post" action="{PATH}/feedback">{_csrf(csrf)}'
        + _field("Short title", "title", "text", "off", form.get("title", ""))
        + area("What I did", "did")
        + area("What I expected", "expected")
        + area("What happened", "happened")
        + '<p class="muted">Saved only on this computer. Nothing is sent by itself. '
        "Do not type passwords or customer details.</p>"
        '<button class="main" type="submit">Save this note</button></form>'
    )
    cards = []
    for n in notes:
        text = _note_text(n, who)
        if FEEDBACK_EMAIL:
            link = quote(f"Orto: {n['title']}"[:150], safe="")
            href = f"mailto:{FEEDBACK_EMAIL}?subject={link}&body={quote(text, safe='')}"
            send = f'<a class="button" href="{escape(href, quote=True)}">Send to the Orto team</a>'
        else:
            send = (
                '<p class="muted">Copy this and send it to the person who set up Orto for '
                "you.</p>"
                f'<textarea class="notebox" readonly rows="8">{escape(text)}</textarea>'
            )
        done = n["status"] == "done"
        buttons = (
            ""
            if done
            else f'<form method="post" action="{PATH}/feedback/done">{_csrf(csrf)}'
            f'{_hidden("note_id", n["id"])}<button type="submit">Mark done</button></form>'
        )
        made = datetime.fromtimestamp(float(n["made"]), timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        cards.append(
            f'<section class="card"><h3>{escape(n["title"])}</h3>'
            f'<p class="muted">{escape(made)} - {"Done" if done else "Open"}</p>'
            f"<p><b>What I did:</b> {escape(n['did'])}</p>"
            f"<p><b>What I expected:</b> {escape(n['expected'])}</p>"
            f"<p><b>What happened:</b> {escape(n['happened'])}</p>"
            f'<div class="row">{buttons}'
            f'<form method="post" action="{PATH}/feedback/delete">{_csrf(csrf)}'
            f'{_hidden("note_id", n["id"])}<button class="no" type="submit">Delete</button></form>'
            f"</div>{send}</section>"
        )
    listing = (
        "<h2>Your saved notes</h2>" + "".join(cards)
        if cards
        else '<p class="muted">No notes yet.</p>'
    )
    return shell("Something does not work", "feedback", csrf, entry + listing, message)


def render_settings(csrf, email, codes_left, message=None, devices=None, who=None) -> str:
    def choice(action: str, button: str, text: str) -> str:
        return (
            f'<section class="card"><p>{escape(text)}</p>'
            f'<form method="post" action="{PATH}/settings/{action}">{_csrf(csrf)}'
            f'<button type="submit">{escape(button)}</button></form></section>'
        )

    return shell(
        "Settings",
        "",
        csrf,
        _alerts_section(csrf, devices)
        + _about_section(csrf, who)
        + f'<p class="muted">Logged in as {escape(email)}. Two-step login is on. '
        f"{_plural(codes_left, 'backup code')} left.</p>"
        + choice(
            "password", "Change password", "Choose a new password. Every other login is logged out."
        )  # fmt: skip
        + choice(
            "backup-codes",
            "Make new backup codes",
            "Make 10 new backup codes. The old ones stop working.",
        )  # fmt: skip
        + choice(
            "authenticator",
            "Move to a new authenticator app",
            "Use a new phone or app for the codes. The old app works until the new one is set up.",
        )  # fmt: skip
        + choice(
            "logout-others",
            "Log out everywhere else",
            "End every other login to this dashboard. Remembered devices are forgotten too.",
        )  # fmt: skip
        + '<section class="card"><p>Open the dashboard on your phone with a 6-digit PIN, and '
        "see or remove the devices that are remembered.</p>"
        f'<a class="button" href="{PATH}/settings/pin">PIN and remembered devices</a></section>'
        + _theme_section(csrf),
        message,
    )


WRONG_CODE = (
    "That code was not right. Each code works once. Wait for the next code (up to 30 s). "
    "Nothing was changed."
)
WRONG_PW_CODE = (
    "That password or code was not right. Each code works once. Wait for the next code (up to "
    "30 s). Nothing was changed."
)


# ---- Changes map (the owner's mind map of an assistant's rules and what changed) ------------

MAP_BRANCHES = [
    ("actions", "Actions"),
    ("money", "Money limits"),
    ("links", "Links / websites"),
    ("payees", "Payees"),
    ("customer", "Customer data & replies"),
    ("person", "Needs a person"),
    ("mode", "Mode & end date"),
    ("notes", "Notes"),
]
_BRANCH_OF = {
    "use": "actions",
    "money": "money", "no_money": "money",
    "website": "links", "only_my_links": "links", "links_person": "links",
    "only_my_payees": "payees",
    "reads": "customer", "text": "customer", "reply": "customer", "only_customer": "customer",
    "email": "customer", "internal": "customer", "internal_address": "customer",
    "internal_number": "customer", "no_send": "customer",
    "needs_person": "person", "refunds_wait": "person",
    "mode": "mode", "ends": "mode", "job": "mode", "job_id": "mode", "show": "mode",
    "helper": "mode", "card": "mode",
}  # fmt: skip
_MAP_VALUE = {"mode", "ends", "job", "job_id", "money"}  # the leaf also shows the value


def map_branch_of(part: str) -> str:
    return _BRANCH_OF.get(part.partition(":")[0], "actions")


def _short(text: str, size: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= size else text[: size - 1] + "…"


def map_node_label(node: str, parts: dict[str, str]) -> str:
    """The plain name of a node key (root, a branch, "p:<part>")."""
    if node == "root":
        return "The assistant"
    if node.startswith("p:"):
        return parts.get(node[2:]) or part_label(node[2:])
    return dict(MAP_BRANCHES).get(node, "The assistant")


def map_model(
    in_force: dict[str, Any], history: list[dict[str, Any]], notes: list[dict[str, Any]]
) -> dict[str, Any]:
    """What the map draws: branch -> leaves, counts, waiting parts, notes per node."""
    counts = count_changes(history)
    waiting = {i["part"] for i in history if i["part"] != START_PART and i["status"] == "requested"}
    by_node: dict[str, list[dict[str, Any]]] = {}
    for note in notes:
        by_node.setdefault(note["node"], []).append(note)
    leaves: dict[str, list[dict[str, Any]]] = {key: [] for key, _t in MAP_BRANCHES}
    labels: dict[str, str] = {}
    for part in set(in_force) | set(counts):
        if part == START_PART:
            continue
        family = part.partition(":")[0]
        label = part_label(part)
        if part in in_force and family in _MAP_VALUE:
            label += ": " + _value_text(part, in_force[part])
        elif part not in in_force:
            label += " (removed)"
        labels[part] = label
        leaves[map_branch_of(part)].append(
            {"node": "p:" + part, "part": part, "label": label, "count": counts.get(part, 0),
             "waiting": part in waiting, "notes": len(by_node.get("p:" + part, []))}
        )  # fmt: skip
    for rows in leaves.values():
        rows.sort(key=lambda r: (not r["waiting"], not r["count"], r["label"].lower()))
    leaves["notes"] = [
        {"node": "notes", "part": "", "label": _short(n["text"], 40), "count": 0,
         "waiting": False, "notes": 0, "anchor": "n-" + n["id"]}
        for n in notes
    ]  # fmt: skip
    branches = []
    for key, title in MAP_BRANCHES:
        rows = leaves[key]
        branches.append(
            {"node": key, "label": title, "leaves": rows,
             "count": sum(r["count"] for r in rows),
             "waiting": any(r["waiting"] for r in rows),
             "notes": len(notes) if key == "notes" else len(by_node.get(key, []))}
        )  # fmt: skip
    nodes = {"root", *(b["node"] for b in branches)} | {
        r["node"] for b in branches for r in b["leaves"]
    }
    return {
        "branches": branches, "counts": counts, "waiting": waiting, "labels": labels,
        "total": sum(counts.values()), "any_waiting": bool(waiting),
        "notes_root": len(by_node.get("root", [])), "nodes": nodes, "by_node": by_node,
    }  # fmt: skip


def _change_card(csrf: str, helper: str, item: dict[str, Any]) -> str:
    way = {
        "stricter": ("green", "Stricter: works at once"),
        "looser": ("amber", "Looser: waits 24 hours"),
        "neutral": ("grey", "Works at once"),
        "new": ("grey", "Started"),
    }.get(item["direction"], ("grey", item["direction"]))
    status, extra, cancel = item["status"], "", ""
    if status == "requested":
        state = '<span class="word amber">Waiting</span>'
        extra = f" It starts {_utc(item['active_at'])} unless you cancel it."
        cancel = (
            f'<form method="post" action="{PATH}/waiting/cancel-raise">{_csrf(csrf)}'
            f"{_hidden('raise_id', item['id'])}{_hidden('back', 'changes:' + helper)}"
            '<button class="no" type="submit">Cancel this change</button></form>'
        )
    elif status == "active":
        state = '<span class="word teal">Active</span>'
    elif status == "cancelled":
        state = '<span class="word grey">Cancelled</span>'
        extra = " The old rule stayed."
    elif status == "money":
        state = '<span class="word teal">Follows the money limit rule</span>'
    else:
        state = '<span class="word grey">Replaced by a newer change</span>'
    return (
        f'<section class="card change"><p><b>{escape(item["label"])}</b> '
        f'<span class="muted">{escape(_utc(item["requested"]))}</span></p>'
        f"<p>{escape(item.get('line') or item['old_text'] + ' → ' + item['new_text'])}</p>"
        f'<p><span class="word {way[0]}">{escape(way[1])}</span> · {state}'
        f"{escape(extra)}</p>{cancel}</section>"
    )


def _note_forms(csrf: str, base: str, node: str, note: dict[str, Any] | None) -> str:
    """The add form (note None) or the edit form of one note."""
    action = "edit" if note else "add"
    fid = f"note-{action}-" + re.sub(r"[^a-z0-9]", "-", node.lower())
    return (
        f'<form method="post" action="{escape(base)}/notes">{_csrf(csrf)}'
        f"{_hidden('action', action)}{_hidden('node', node)}"
        + (_hidden("note_id", note["id"]) if note else "")
        + f'<label for="{fid}">{"Change your note" if note else "Add a note"} '
        f"(at most {NOTE_MAX} characters)</label>"
        f'<textarea class="notebox" id="{fid}" name="text" maxlength="{NOTE_MAX}" '
        f"required>{escape(note['text']) if note else ''}</textarea>"
        f'<button class="main" type="submit">{"Save note" if note else "Add note"}</button>'
        + (
            f' <a class="button" href="{escape(base)}?node={quote(node, safe="")}#detail">Cancel</a>'
            if note
            else ""
        )
        + "</form>"
    )


def _count_words(count: int) -> str:
    return f"changed {_plural(count, 'time')}"


def _badges(count: int, waiting: bool, notes: int, wrap: bool = False) -> str:
    out = ""
    if count:
        out += (
            f'<span class="cm-badge{" wait" if waiting else ""}" '
            f'title="{_count_words(count)}"><span class="vh">{_count_words(count)}: </span>'
            f"{count}</span>"
        )
    if waiting:
        out += '<span class="cm-wait">Waiting</span>'
    if notes:
        out += f'<span class="cm-notes">{_plural(notes, "note")}</span>'
    return f'<span class="cm-tags">{out}</span>' if wrap else out


def _root_badges(model: dict[str, Any]) -> str:
    """The badge on the assistant: while things wait for you, the number of waiting ITEMS
    (the same number as the badge in the top bar); otherwise how often its rules changed."""
    items = _WAITING_N.get()
    if not items:
        return _badges(model["total"], model["any_waiting"], model["notes_root"], True)
    text = f"{items} waiting for you"
    notes = model["notes_root"]
    return (
        '<span class="cm-tags">'
        f'<span class="cm-badge wait" title="{text}"><span class="vh">{text}: </span>{items}</span>'
        '<span class="cm-wait">Waiting</span>'
        + (f'<span class="cm-notes">{_plural(notes, "note")}</span>' if notes else "")
        + "</span>"
    )


def _changes_map_body(
    csrf: str, helper: str, in_force: dict[str, Any], history: list[dict[str, Any]],
    notes: list[dict[str, Any]] | None, node: str = "root", edit: str = "", message=None,
    notes_on: bool = True,
) -> str:  # fmt: skip
    base = f"{PATH}/assistants/{quote(helper, safe='')}/changes"
    notes = notes or []
    model = map_model(in_force, history, notes)
    if node not in model["nodes"]:
        node = "root"
    labels = model["labels"]

    def link(target: str, anchor: str = "detail") -> str:
        return f"{escape(base)}?node={quote(target, safe='')}#{escape(anchor)}"

    def detail(this: str, selected: bool) -> str:
        """What changed (with the time), the owner's notes and the add-note form of one node."""
        if this == "root":
            shown = [h for h in history if h["part"] != START_PART]
        elif this.startswith("p:"):
            shown = [h for h in history if h["part"] == this[2:]]
        elif this == "notes":
            shown = []
        else:
            shown = [
                h for h in history if h["part"] != START_PART and map_branch_of(h["part"]) == this
            ]
        mark = ' id="detail"' if selected else ""
        out = [f'<div class="cm-detail"{mark}>']
        if this.startswith("p:"):
            out.append(f"<h3>{escape(map_node_label(this, labels))}</h3>")
        if this != "notes":
            out.append("<h3>What changed</h3>")
            out.append(
                "".join(_change_card(csrf, helper, h) for h in reversed(shown))
                or '<p class="muted">Nothing here has changed yet.</p>'
            )
        out.append("<h3>Your notes</h3>")
        if not notes_on:
            out.append('<p class="muted">Notes are not available (no logbook).</p>')
        else:
            here = notes if this == "notes" else model["by_node"].get(this, [])
            if not here:
                out.append('<p class="muted">No notes yet.</p>')
            for note in here:
                on = (
                    f' <span class="muted">on {escape(map_node_label(note["node"], labels))}</span>'
                    if this == "notes"
                    else ""
                )
                if edit == note["id"]:
                    out.append(
                        f'<div class="note" id="n-{escape(note["id"])}">'
                        f"{_note_forms(csrf, base, this, note)}</div>"
                    )
                    continue
                out.append(
                    f'<div class="note" id="n-{escape(note["id"])}"><p class="notetext">'
                    f'{escape(note["text"])}</p><p class="muted">{escape(_utc(note["made"]))}{on}</p>'
                    f'<div class="row"><a class="button" href="{escape(base)}?node='
                    f"{quote(this, safe='')}&amp;edit={quote(note['id'], safe='')}#n-"
                    f'{escape(note["id"])}">Edit</a>'
                    f'<form method="post" action="{escape(base)}/notes">{_csrf(csrf)}'
                    f"{_hidden('action', 'delete')}{_hidden('node', this)}"
                    f"{_hidden('note_id', note['id'])}"
                    '<button class="no" type="submit">Delete</button></form></div></div>'
                )
            if this != "notes":
                out.append(_note_forms(csrf, base, this, None))
            else:
                out.append('<p class="muted">Add a note on any other part.</p>')
        out.append(f'<p><a class="button cm-close" href="{escape(base)}">Close</a></p></div>')
        return "".join(out)

    def part(number: int, branch: dict[str, Any]) -> str:
        key = branch["node"]
        leaf_nodes = {leaf["node"] for leaf in branch["leaves"]}
        opened = node == key or (node in leaf_nodes and key != "notes")
        lines = ""
        if key != "notes" and branch["leaves"]:
            lines = (
                '<ul class="cm-lines">'
                + "".join(
                    f'<li><a class="{"sel" if leaf["node"] == node else ""}" '
                    f'href="{link(leaf["node"])}">{escape(leaf["label"])}'
                    f"{_badges(leaf['count'], leaf['waiting'], leaf['notes'])}</a></li>"
                    for leaf in branch["leaves"]
                )
                + "</ul>"
            )
            if node in leaf_nodes:
                lines += f'<p><a href="{link(key)}">Show the whole part</a></p>'
        here = node if node in leaf_nodes else key
        return (
            f'<details class="cm-part{" lit" if branch["count"] else ""}'
            f'{" wait" if branch["waiting"] else ""}"{" open" if opened else ""}>'
            f'<summary><span class="cm-name">{escape(branch["label"])}</span>'
            f'<span class="cm-idx">Part {number:02d}</span>'
            f"{_badges(branch['count'], branch['waiting'], branch['notes'], True)}</summary>"
            f'<div class="cm-body">{lines}{detail(here, opened and node == here)}</div></details>'
        )

    root_open = node == "root" and (bool(edit) or message is not None)
    root = (
        '<div class="cm-root"><details class="cm-rootd"' + (" open" if root_open else "") + ">"
        f'<summary><span class="cm-ass"><span class="cm-mono">Assistant</span>'
        f'<b><span class="cm-led"></span>{escape(helper)}</b></span>'
        f"{_root_badges(model)}</summary>"
        f'<div class="cm-body">{detail("root", root_open)}</div></details></div>'
    )
    body = (
        '<p class="cm-how"><b>How it works:</b> the assistant sits on top and its rules are '
        "split into parts. A number on a part is how often it changed. Tap a part to see what "
        'changed and when.<span class="cm-more"> You can also keep your own notes. This page '
        "only shows things: it never changes what the assistant may do.</span></p>"
        f'{root}<div class="cm-grid">{"".join(part(i, b) for i, b in enumerate(model["branches"], 1))}</div>'
    )
    return body


def render_changes_map(
    csrf: str, helper: str, in_force: dict[str, Any], history: list[dict[str, Any]],
    notes: list[dict[str, Any]] | None, node: str = "root", edit: str = "", message=None,
    notes_on: bool = True,
) -> str:  # fmt: skip
    body = _changes_map_body(csrf, helper, in_force, history, notes, node, edit, message, notes_on)
    return shell(f"Changes map: {helper}", "changes", csrf, _back_to_assistants() + body, message)


def _changes_choose_body(helpers: list[str]) -> str:
    rows = "".join(
        f'<li><a class="button" href="{PATH}/assistants/{quote(h, safe="")}/changes">'
        f"{escape(h)}</a></li>"
        for h in helpers
    )
    body = (
        '<p class="muted">Choose an assistant to see its rules as a map and what changed.</p>'
        + (f'<ul class="plain">{rows}</ul>' if rows else '<p class="muted">No assistant yet.</p>')
    )
    return body


def render_changes_choose(csrf: str, helpers: list[str]) -> str:
    return shell("Changes map", "changes", csrf, _changes_choose_body(helpers))


def _utc(ts: Any) -> str:
    return datetime.fromtimestamp(float(ts), timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def render_pin(csrf: str, has_pin: bool, devices: list[dict[str, Any]], message=None) -> str:
    """Settings > PIN: set or change the PIN (password + code), the remembered devices."""
    state = (
        "Your PIN is set. Changing it forgets every remembered device."
        if has_pin
        else "No PIN is set: every login needs your password and a code (as now)."
    )
    rows = "".join(
        f"<tr><td>{escape(d['label'])}{' (this device)' if d['this'] else ''}</td>"
        f'<td class="muted">{escape(_utc(d["made"]))}</td>'
        f'<td class="muted">{escape(_utc(d["expires"]))}</td>'
        f'<td><form method="post" action="{PATH}/settings/devices/remove">{_csrf(csrf)}'
        f'{_hidden("device", d["pub"])}<button class="link" type="submit">Remove</button>'
        "</form></td></tr>"
        for d in devices
    )
    listing = (
        f"<table><tr><th>Device</th><th>Remembered</th><th>Ends</th><th></th></tr>{rows}</table>"
        if devices
        else '<p class="muted">No device is remembered.</p>'
    )
    return shell(
        "PIN and remembered devices",
        "",
        csrf,
        '<section class="card"><h2>Orto PIN</h2>'
        f"<p>{escape(state)}</p>"
        "<p>The PIN also replaces your password when you say Yes or change a limit.</p>"
        '<p class="muted">On a remembered device the PIN opens the dashboard after the login '
        "ends (8 hours, or 30 minutes without use). 5 wrong PINs and the device is forgotten. "
        "Your password always works instead.</p>"
        f'<form method="post" action="{PATH}/settings/pin">{_csrf(csrf)}'
        f'<button type="submit">{"Change my PIN" if has_pin else "Set a PIN"}</button></form>'
        "</section>"
        '<section class="card"><h2>Remembered devices</h2>'
        "<p>Each is remembered for up to 30 days from its last full login. A new device always "
        "needs your password and a code first.</p>"
        f"{listing}</section>"
        f'<a class="button" href="{PATH}/settings">Back to Settings</a>',
        message,
    )


# ---- routes ----------------------------------------------------------------------------------


def register_dashboard_routes(
    app: FastAPI,
    config: Any,
    accounts: AccountStore,
    mailer: Any,
    approvals: Any,
    limits: Any,
    helper_guards: dict[str, Any],
    audit: Any,
    monthly: Any = None,
    alerts: Any = None,
    switched: Any = None,
) -> None:
    dash = config.dashboard
    cards_dir = (
        os.path.join(os.path.dirname(os.path.abspath(audit.path)), templates.FOLDER)
        if audit is not None
        else None
    )

    def report_warning() -> str:
        if monthly is None:
            return "Monthly reports are not emailed, because the logbook or email is not set up."
        return monthly.problem()

    def run_monthly() -> None:
        if monthly is not None:
            monthly.maybe_run()

    secure_cfg = bool(dash.secure_cookie or config.approvals.secure_cookie)

    def limit_stores() -> list[Any]:
        """Every money limit store in use (normally one, shared by all assistants)."""
        stores, seen = [], set()
        guards = list(helper_guards.values())
        if switched is not None:  # assistants switched on here (their guards built so far)
            guards += switched.guards()
        for store in [limits] + [g._card_rules.limits for g in guards if g._card_rules is not None]:
            if store is not None and id(store) not in seen:
                seen.add(id(store))
                stores.append(store)
        return stores

    app.state.limit_stores = limit_stores

    def card_changes() -> Any:
        """The record of every assistant's rules file as last applied (None: no logbook)."""
        return getattr(app.state, "card_changes", None)

    def all_raises() -> list[dict[str, Any]]:
        """Waiting money limit raises, then waiting looser rules file changes."""
        out = []
        for store in limit_stores():
            out += store.pending()
        changes = card_changes()
        if changes is not None:
            out += changes.pending()
        return out

    def login_html(message=None, unlock_link: bool = False, email: str = "") -> str:
        return render_login(message, unlock_link, has_pin=accounts.has_pin(), email=email)

    def html(text: str, code: int = 200) -> HTMLResponse:
        if 'type="password"' in text:  # the "Show" button script (same origin, nothing inline)
            return HTMLResponse(
                text, status_code=code, headers={**HEADERS, "Content-Security-Policy": SHOWPW_CSP}
            )
        return HTMLResponse(text, status_code=code, headers=HEADERS)

    def html_sg(text: str, code: int = 200) -> HTMLResponse:
        """A page with an Add box: it may run Orto's own suggestions script (same origin)."""
        return HTMLResponse(
            text, status_code=code, headers={**HEADERS, "Content-Security-Policy": SUGGEST_CSP}
        )

    def go(url: str, done: str = "") -> RedirectResponse:
        target = url + (f"?done={done}" if done else "")
        return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER, headers=HEADERS)

    def set_login(response: Response, sid: str, request: Request) -> Response:
        secure = secure_cfg or request.url.scheme == "https"
        response.set_cookie(
            COOKIE, sid, max_age=8 * 3600, path=PATH, httponly=True, samesite="strict",
            secure=secure,
        )  # fmt: skip
        return response

    def clear_login(response: Response) -> Response:
        response.delete_cookie(COOKIE, path=PATH)
        return response

    def set_device(response: Response, request: Request) -> Response:
        """After a full login: this device is known (its own wait, never the account's)."""
        token = accounts.device_token()
        if token:
            secure = secure_cfg or request.url.scheme == "https"
            response.set_cookie(
                DEVICE_COOKIE, token, max_age=DEVICE_SECONDS, path=PATH, httponly=True,
                samesite="strict", secure=secure,
            )  # fmt: skip
        return response

    def remember_is_secure(request: Request) -> bool:
        host = request.client.host if request.client else None
        return secure_cfg or remember_secure(request.url.scheme, host)

    def set_remember(response: Response, token: str, request: Request) -> Response:
        """The remembered-device cookie: HttpOnly, SameSite=Strict, 30 days, and Secure
        except in the desktop app on plain http from this computer (remember_secure)."""
        response.set_cookie(
            REMEMBER_COOKIE, token, max_age=REMEMBER_SECONDS, path=PATH, httponly=True,
            samesite="strict", secure=remember_is_secure(request),
        )  # fmt: skip
        return response

    def clear_remember(response: Response, request: Request) -> Response:
        response.delete_cookie(REMEMBER_COOKIE, path=PATH, secure=remember_is_secure(request),
                               httponly=True, samesite="strict")  # fmt: skip
        return response

    def remember_of(request: Request) -> str | None:
        return request.cookies.get(REMEMBER_COOKIE)

    async def remember_now(response: Response, request: Request, sid: str) -> Response:
        """After a full login with "Remember this device" ticked (only if a PIN is set)."""
        label = web_app.device_label(request.headers.get("user-agent"))
        token = await asyncio.to_thread(accounts.remember_device, sid, label)
        return set_remember(response, token, request) if token else response

    def ask_kwargs(kind: str) -> dict[str, bool]:
        """What an "Are you sure?" page asks. "pin": a Yes to a waiting action; "pin_code":
        loosening (money-limit raise, trusting or unblocking a website). With no PIN set
        yet: the password and a current code, as before, with a tip to set a PIN."""
        if not accounts.has_pin():
            if kind == "lower":  # review finding 18: stricter, so no code
                return {"ask_password_only": True, "pin_hint": True}
            return {"ask_password": True, "pin_hint": True}
        return {"ask_pin": True, "ask_code": kind == "pin_code"}

    def money_helpers() -> list[str]:
        """Every assistant that moves money (config cards, and dashboard assistants whose
        guard was built)."""
        guards = list(helper_guards.values())
        if switched is not None:
            guards += switched.guards()
        return sorted({g.job_card.helper_id for g in guards if g.job_card.moves_money})

    def banner_text() -> str:
        """Review finding 10: "Check and save your money limits" on every page while any
        assistant's money still waits after a store reset."""
        text = ""
        try:
            if audit is not None and money_hold.reset_seq(audit) is not None:
                if money_hold.held(audit, money_helpers()):
                    text = money_hold.BANNER
        except Exception as exc:  # noqa: BLE001 (fail closed: show it)
            LOGGER.error("Dashboard: store reset check failed", error_type=type(exc).__name__)
            text = money_hold.BANNER
        return text

    def ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def bucket_of(request: Request) -> str:
        """Whose wrong tries count: a known device's own, else the client address's."""
        device = accounts.device_id(request.cookies.get(DEVICE_COOKIE))
        return "dev:" + device if device else ip(request)

    async def busy(request: Request, exc: AccountBusy) -> HTMLResponse:
        text = "Orto is busy checking other logins. Please wait a few seconds and try again."
        return html(plain_page("Please wait", "", ("bad", text)), 429)

    app.add_exception_handler(AccountBusy, busy)

    def sid_of(request: Request) -> str | None:
        return request.cookies.get(COOKIE)

    async def form_of(request: Request, big: bool = False) -> dict[str, str]:
        limit = MAX_BIG_FORM_BYTES if big else MAX_FORM_BYTES
        body = await request.body()
        request.state.too_big = len(body) > limit
        return parse_form(body, max_bytes=limit) or {}

    def refused() -> HTMLResponse:
        LOGGER.warning("Dashboard: request from another site refused")
        return html(plain_page("Please use this page itself", ""), 403)

    def wait_page(render: Callable[..., str], bucket: str) -> HTMLResponse:
        """The lockout page: says how long to wait (nothing was tried)."""
        return html(render(message=("bad", wait_text(accounts.wait_left(bucket)))), 429)

    async def off_products() -> frozenset:
        """The products switched off right now (they leave the menu). Damaged store: none."""
        store = getattr(app.state, "check_switches", None)
        if store is None:
            return frozenset()
        try:
            return await asyncio.to_thread(store.off_names)
        except ValueError:
            return frozenset()

    async def full(request: Request) -> tuple[str | None, str | None]:
        """(sid, csrf) of a full login, else (None, None)."""
        sid = sid_of(request)
        stage = await asyncio.to_thread(accounts.stage, sid)
        if stage != "full":
            return None, None
        _BANNER.set(await asyncio.to_thread(banner_text))  # set here, not in the thread
        _OFF_PRODUCTS.set(await off_products())
        _WAITING_N.set(len(await asyncio.to_thread(approvals.pending)) if approvals else 0)
        _WAIT_LEFT.set(await asyncio.to_thread(accounts.wait_left, accounts.login_bucket(sid)))
        return sid, accounts.csrf(sid)

    async def post_ok(request: Request, big: bool = False) -> tuple[str | None, dict[str, str]]:
        """A POST from a full login with the right CSRF token: (sid, form), else (None, {})."""
        if not same_site(request, secure_cfg):
            return None, {}
        sid = sid_of(request)
        form = await form_of(request, big)
        if await asyncio.to_thread(accounts.stage, sid) != "full":
            return None, {}
        if not accounts.csrf_ok(sid, form.get("csrf")):
            LOGGER.warning("Dashboard: choice without a valid CSRF token")
            return None, {}
        return sid, form

    def again(request: Request) -> HTMLResponse:
        """Login ended (or a bad token) in the middle of a form. The login cookie is left
        alone (a forged request must not be able to log anyone out). The page the form was on
        is remembered, so after the next login the person comes back to it."""
        if getattr(request.state, "too_big", False):
            text = "That text is too big, so nothing was changed. Please make it shorter and try again."
            return html(plain_page("Too big", "", ("bad", text)), 413)
        text = (
            "Your login ended, so nothing was changed. Log in again and you come back to this page."
        )
        response = html(login_html(("bad", text)), 403)
        came_from = urlsplit(request.headers.get("referer") or "").path
        target = safe_back(came_from)
        if came_from and target != PATH + "/":
            response.set_cookie(
                NEXT_COOKIE, target, max_age=3600, path=PATH, httponly=True,
                samesite="strict", secure=secure_cfg or request.url.scheme == "https",
            )  # fmt: skip
        return response

    def after_login(request: Request) -> RedirectResponse:
        """Where a full login goes: the page it was on when it ended (once), else home."""
        target = safe_back(request.cookies.get(NEXT_COOKIE))
        response = go(target if request.cookies.get(NEXT_COOKIE) else PATH)
        response.delete_cookie(NEXT_COOKIE, path=PATH)
        return response

    # ---- theme (Dark / Light / Same as my device): one cookie, no script ----

    app.add_middleware(ThemeMiddleware)

    @app.post(PATH + "/theme", include_in_schema=False)
    async def theme_choice(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        choice = form.get("theme", "")
        response = go(safe_back(form.get("back")))
        if choice in THEMES:  # a word we know; anything else changes nothing
            secure = secure_cfg or request.url.scheme == "https"
            response.set_cookie(
                THEME_COOKIE, choice, max_age=THEME_SECONDS, path=PATH, httponly=True,
                samesite="lax", secure=secure,
            )  # fmt: skip
        return response

    # ---- style ----

    @app.get(PATH + "/style.css", include_in_schema=False)
    async def dashboard_style():
        headers = dict(HEADERS)
        headers["Cache-Control"] = "public, max-age=3600"
        return Response(STYLE, media_type="text/css", headers=headers)

    # ---- the home-screen web app: manifest, icons, the one script ----

    @app.get(PATH + "/manifest.webmanifest", include_in_schema=False)
    async def dashboard_manifest():
        headers = dict(HEADERS)
        headers["Cache-Control"] = "public, max-age=3600"
        return Response(web_app.MANIFEST, media_type="application/manifest+json", headers=headers)

    @app.get(PATH + "/icon-{size}.png", include_in_schema=False)
    async def dashboard_icon(size: str):
        if size not in web_app.ICON_FILES:
            return Response(status_code=404, headers=HEADERS)
        headers = dict(HEADERS)
        headers["Cache-Control"] = "public, max-age=86400"
        png = await asyncio.to_thread(web_app.icon_png, size)
        return Response(png, media_type="image/png", headers=headers)

    @app.get(PATH + "/alerts-worker.js", include_in_schema=False)
    async def dashboard_worker():
        headers = dict(HEADERS)
        headers["Content-Security-Policy"] = "default-src 'none'; img-src 'self'"
        headers["Cache-Control"] = "no-cache"
        return Response(web_app.WORKER_JS, media_type="text/javascript", headers=headers)

    # ---- first start ----

    @app.get(PATH + "/setup", include_in_schema=False)
    async def setup_page():
        # The desktop app opens this page at every start: once the account exists, the home
        # page decides (still logged in -> home, remembered device -> PIN, else -> login).
        if await asyncio.to_thread(accounts.exists):
            return go(PATH)
        return html(render_setup())

    @app.post(PATH + "/setup", include_in_schema=False)
    async def setup_post(request: Request):
        if not same_site(request, secure_cfg, require=True):
            return refused()
        if await asyncio.to_thread(accounts.exists):
            return go(PATH + "/login")
        form = await form_of(request)
        if form.get("password") != form.get("password2"):
            return html(render_setup(("bad", "The two passwords are not the same."), form), 400)
        email, password = form.get("email"), form.get("password")
        about_name, about_company = form.get("name", ""), form.get("company", "")
        problem = (
            "Your name can have at most 80 characters and your company at most 120."
            if len(about_name.strip()) > profile_store.MAX_NAME
            or len(about_company.strip()) > profile_store.MAX_COMPANY
            else "Please type a valid email address."
            if not valid_email(email)
            else two_step.password_problem(password, email.strip().lower())
        )
        if problem:  # checked first: only setup code tries count towards the wait
            return html(render_setup(("bad", problem), form), 400)
        if not await asyncio.to_thread(accounts.try_start, ip(request)):
            return wait_page(render_setup, ip(request))
        try:
            sid = await asyncio.to_thread(
                accounts.create, form.get("setup_code"), form.get("email"), form.get("password")
            )
        except AccountError as exc:
            return html(render_setup(("bad", str(exc)), form), 400)
        accounts.succeeded(ip(request))
        if (about_name.strip() or about_company.strip()) and profile_of() is not None:
            try:  # optional: a problem here never stops the account
                await asyncio.to_thread(profile_of().set_who, about_name, about_company)
            except (profile_store.ProfileError, ValueError):
                pass
        return set_login(go(PATH + "/setup/two-step"), sid, request)

    pending_codes: dict[str, tuple[float, list[str], str]] = {}

    @app.get(PATH + "/setup/two-step", include_in_schema=False)
    async def enroll_page(request: Request):
        sid = sid_of(request)
        secret = await asyncio.to_thread(accounts.enroll_secret, sid)
        if secret is None or accounts.stage(sid) != "enroll":
            return go(PATH)
        return html(render_enroll(secret, accounts.email() or "", accounts.csrf(sid)))

    @app.post(PATH + "/setup/two-step", include_in_schema=False)
    async def enroll_post(request: Request):
        if not same_site(request, secure_cfg, require=True):
            return refused()
        sid = sid_of(request)
        form = await form_of(request)
        if accounts.stage(sid) != "enroll" or not accounts.csrf_ok(sid, form.get("csrf")):
            return again(request)
        bucket = accounts.login_bucket(sid)
        if not await asyncio.to_thread(accounts.try_start, bucket):
            return wait_page(login_html, bucket)
        done = await asyncio.to_thread(accounts.finish_enroll, sid, form.get("code"))
        if done is None:
            secret = accounts.enroll_secret(sid) or ""
            text = "That code did not work. Check the key and the time on your phone."
            return html(
                render_enroll(secret, accounts.email() or "", accounts.csrf(sid), ("bad", text)),
                400,
            )
        new_sid, codes = done
        accounts.succeeded(bucket)
        pending_codes[new_sid] = (time.time() + 1800, codes, PATH)
        return set_device(set_login(go(PATH + "/backup-codes"), new_sid, request), request)

    # The codes stay on a page you can reload until you press Continue (after ticking the
    # box). Kept only in memory, for 30 minutes at most.
    @app.get(PATH + "/backup-codes", include_in_schema=False)
    async def backup_codes_page(request: Request):
        sid = sid_of(request)
        now = time.time()
        for key in [k for k, v in pending_codes.items() if v[0] < now]:
            del pending_codes[key]
        entry = pending_codes.get(sid or "")
        if entry is None or await asyncio.to_thread(accounts.stage, sid) != "full":
            return go(PATH)
        return html(render_backup_codes(entry[1], PATH + "/backup-codes/done"))

    @app.get(PATH + "/backup-codes/done", include_in_schema=False)
    async def backup_codes_done(request: Request):
        entry = pending_codes.pop(sid_of(request) or "", None)
        return go(entry[2] if entry else PATH)

    # ---- login ----

    @app.get(PATH, include_in_schema=False)
    @app.get(PATH + "/", include_in_schema=False)  # the web app's start_url (inside its scope)
    async def overview(request: Request, done: str = ""):
        if not await asyncio.to_thread(accounts.exists):
            return go(PATH + "/setup")
        sid = sid_of(request)
        stage = await asyncio.to_thread(accounts.stage, sid)
        if stage == "enroll":
            return go(PATH + "/setup/two-step")
        if stage == "second":
            return go(PATH + "/login/second")
        if stage != "full":
            if await asyncio.to_thread(accounts.remembered, remember_of(request)):
                return go(PATH + "/unlock")
            return go(PATH + "/login")
        _BANNER.set(await asyncio.to_thread(banner_text))
        _OFF_PRODUCTS.set(await off_products())
        pending_now = await asyncio.to_thread(approvals.pending) if approvals else []
        pending_now = await asyncio.to_thread(with_over, pending_now)
        _WAITING_N.set(len(pending_now))
        start = datetime.now(timezone.utc).strftime("%Y-%m-%dT00:00:00.000000Z")
        counts = {"allowed": 0, "blocked": 0, "waiting": 0}
        if audit is not None:
            counts = await asyncio.to_thread(audit.counts, start)
        if approvals is not None:  # "needed you" = the Waiting list = the top-bar badge
            counts["waiting"] = len(pending_now)
        csrf = accounts.csrf(sid)
        welcome = False
        store = profile_of()
        if store is not None:  # the one-time welcome (never again once shown or the tour begun)
            try:
                if not await asyncio.to_thread(store.tutorial_seen):
                    await asyncio.to_thread(store.set_tutorial_seen, True)
                    welcome = not _TOUR.get()
            except (profile_store.ProfileError, ValueError):
                welcome = False
        helpers = await changes_helpers()
        if len(helpers) == 1:
            data = await asyncio.to_thread(changes_data, helpers[0])
        else:
            data = None
        if data is not None:
            map_html = '<h2 ' + _tt("map") + '>Rules and changes</h2>' + _changes_map_body(
                csrf, helpers[0], data["in_force"], data["history"], data["notes"],
                notes_on=data["notes_on"],
            )  # fmt: skip
        else:
            map_html = (
                "<h2 " + _tt("map") + ">Rules and changes</h2>" + _changes_choose_body(helpers)
            )
        response = html(
            render_overview(
                csrf,
                counts,
                pending_now,
                map_html,
                DONE.get(done),
                report_warning(),
                await asyncio.to_thread(accounts.has_pin),
                welcome,
            )  # fmt: skip
        )
        response.background = BackgroundTask(run_monthly)
        return response

    @app.get(PATH + "/help", include_in_schema=False)
    async def help_page(request: Request):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        return html(render_help(csrf))

    @app.get(PATH + "/login", include_in_schema=False)
    async def login_page(request: Request):
        if not await asyncio.to_thread(accounts.exists):
            return go(PATH + "/setup")
        unlock = await asyncio.to_thread(accounts.remembered, remember_of(request))
        return html(login_html(unlock_link=unlock))

    @app.post(PATH + "/login", include_in_schema=False)
    async def login_post(request: Request):
        if not same_site(request, secure_cfg, require=True):
            return refused()
        bucket = bucket_of(request)
        form = await form_of(request)
        # the try is counted BEFORE the password is checked (parallel requests skip nothing)
        if not await asyncio.to_thread(accounts.try_start, bucket):
            return wait_page(login_html, bucket)
        sid = await asyncio.to_thread(accounts.login, form.get("email"), form.get("password"))
        if sid is None:
            await asyncio.to_thread(accounts.account_failed)
            if bucket.startswith("dev:") or not await asyncio.to_thread(accounts.account_busy):
                wrong = "That email or password is not right."
                return html(login_html(("bad", wrong), email=form.get("email", "")), 401)
            # many wrong tries in total: a wrong password from an unknown device is not
            # revealed (a second step that never works); the owner is never locked out
            sid = await asyncio.to_thread(accounts.decoy_login)
        else:  # a right password is not a wrong try (the second step has its own count)
            await asyncio.to_thread(accounts.succeeded, bucket, False)
        # a new cookie at every step: an old cookie (also one set by someone else) never
        # becomes a login
        old = sid_of(request)
        if old:
            accounts.logout(old)
        keep = "?remember=1" if form.get("remember") == "1" else ""
        target = (
            PATH + "/login/second" + keep
            if accounts.stage(sid) == "second"
            else PATH + "/setup/two-step"
        )
        return set_login(go(target), sid, request)

    @app.get(PATH + "/login/second", include_in_schema=False)
    async def second_page(request: Request, remember: str = ""):
        sid = sid_of(request)
        if accounts.stage(sid) != "second":
            return go(PATH + "/login")
        keep = remember == "1"
        new_pin = keep and not await asyncio.to_thread(accounts.has_pin)
        return html(
            render_second(
                accounts.csrf(sid),
                email_ready=mailer.configured,
                remember=keep,
                new_pin=new_pin,
            )  # fmt: skip
        )

    @app.post(PATH + "/login/second", include_in_schema=False)
    async def second_post(request: Request):
        if not same_site(request, secure_cfg, require=True):
            return refused()
        sid = sid_of(request)
        form = await form_of(request)
        if accounts.stage(sid) != "second" or not accounts.csrf_ok(sid, form.get("csrf")):
            return again(request)
        keep = form.get("remember") == "1"
        new_pin = keep and not await asyncio.to_thread(accounts.has_pin)
        if new_pin:  # checked before the code, so a code is never used up for a typo
            pin_text = None
            if form.get("new_pin") != form.get("new_pin2"):
                pin_text = "The two PINs are not the same. Please type them again."
            elif pin_problem(form.get("new_pin")):
                pin_text = DONE["pin_weak"][1].replace(" Nothing was changed.", "")
            if pin_text:
                return html(
                    render_second(accounts.csrf(sid), ("bad", pin_text), mailer.configured,
                                  keep, new_pin), 400,
                )  # fmt: skip
        bucket = bucket_of(request)
        if not await asyncio.to_thread(accounts.try_start, bucket):
            return wait_page(login_html, bucket)
        new = await asyncio.to_thread(
            accounts.second_step, sid, form.get("code"), bucket.startswith("dev:")
        )
        if new is None:
            await asyncio.to_thread(accounts.account_failed)
            if accounts.stage(sid) != "second":  # too many wrong codes: start again
                return clear_login(
                    html(login_html(("bad", "Too many wrong codes. Please log in again.")), 401)
                )
            text = (
                "That code did not work. Each code works once. Wait for the next code (up to 30 s)."
            )
            if await asyncio.to_thread(
                accounts.account_busy
            ):  # the same for a hidden wrong password
                text = (
                    "That code did not work. There were many wrong tries, so app codes are "
                    "paused for up to 15 minutes. You can use a backup code now."
                )
            return html(
                render_second(accounts.csrf(sid), ("bad", text), mailer.configured, keep,
                              new_pin), 401,
            )  # fmt: skip
        accounts.succeeded(bucket)
        if alerts is not None and not bucket.startswith("dev:"):
            alerts.notify("new_device")  # never waits, never raises
        response = set_device(set_login(after_login(request), new, request), request)
        if new_pin:  # the password and a code were just typed: the same proof as Settings
            try:
                await asyncio.to_thread(accounts.set_pin, form.get("new_pin"))
            except AccountError:
                return set_device(set_login(go(PATH + "/settings/pin", "pin_weak"), new,
                                            request), request)  # fmt: skip
        if keep:
            response = await remember_now(response, request, new)
        return response

    @app.post(PATH + "/login/email-code", include_in_schema=False)
    async def email_code(request: Request):
        if not same_site(request, secure_cfg, require=True):
            return refused()
        sid = sid_of(request)
        form = await form_of(request)
        if accounts.stage(sid) != "second" or not accounts.csrf_ok(sid, form.get("csrf")):
            return again(request)
        csrf = accounts.csrf(sid)
        keep = form.get("remember") == "1"
        np = keep and not await asyncio.to_thread(accounts.has_pin)
        made = await asyncio.to_thread(accounts.email_code, sid)
        if made is None:
            text = "A code was sent less than a minute ago. Please check your email."
            return html(render_second(csrf, ("bad", text), mailer.configured, keep, np), 429)
        to, code = made
        try:
            if to:  # (empty: a hidden wrong password; it looks the same, nothing is sent)
                await asyncio.to_thread(
                    mailer.send, to, "Your Orto login code",
                    f"Your Orto login code is {code}. It works once, for 10 minutes.\n\n"
                    "If you did not try to log in, change your Orto password.",
                )  # fmt: skip
        except MailError:
            text = "The email could not be sent. Use your authenticator app or a backup code."
            return html(render_second(csrf, ("bad", text), mailer.configured, keep, np), 503)
        text = "We emailed you an 8-digit code. It works once, for 10 minutes."
        return html(render_second(csrf, ("ok", text), mailer.configured, keep, np))

    # ---- a remembered device: unlock with the PIN ----

    @app.get(PATH + "/unlock", include_in_schema=False)
    async def unlock_page(request: Request):
        if not await asyncio.to_thread(accounts.remembered, remember_of(request)):
            return clear_remember(go(PATH + "/login"), request)
        return html(render_unlock())

    @app.post(PATH + "/unlock", include_in_schema=False)
    async def unlock_post(request: Request):
        # no CSRF token before login: same-site headers are required, and the remembered
        # cookie is SameSite=Strict (another site's form never carries it)
        if not same_site(request, secure_cfg, require=True):
            return refused()
        form = await form_of(request)
        new, result, left = await asyncio.to_thread(
            accounts.unlock, remember_of(request), form.get("pin")
        )
        if new is not None:
            old = sid_of(request)
            if old:  # a new cookie: an old one never becomes a login
                accounts.logout(old)
            return set_login(after_login(request), new, request)
        if result == "wrong":
            text = f"That PIN is not right. {left} {'try' if left == 1 else 'tries'} left."
            return html(render_unlock(("bad", text)), 401)
        text = (
            "Too many wrong PINs: this device is forgotten. Please log in with your password "
            "and a code."
            if result == "dropped"
            else "This device is not remembered any more. Please log in with your password."
        )
        return clear_remember(html(login_html(("bad", text)), 401), request)

    @app.post(PATH + "/unlock/forget", include_in_schema=False)
    async def unlock_forget(request: Request):
        if not same_site(request, secure_cfg, require=True):
            return refused()
        await asyncio.to_thread(accounts.forget_this_device, remember_of(request))
        text = "This device is forgotten. Next time, log in with your password and a code."
        return clear_remember(html(login_html(("ok", text))), request)

    @app.post(PATH + "/logout", include_in_schema=False)
    async def logout(request: Request):
        if not same_site(request, secure_cfg):
            return refused()
        sid = sid_of(request)
        form = await form_of(request)
        if accounts.csrf_ok(sid, form.get("csrf")):
            await asyncio.to_thread(accounts.logout, sid)
        return clear_login(go(PATH + "/login"))

    # ---- forgot password ----

    def email_ready() -> bool:
        return bool(dash.site_url) and bool(mailer.configured)

    def here_ok(request: Request) -> bool:
        """The reset on this computer is allowed for this request (desktop app only)."""
        return local_reset_ok(request.client.host if request.client else None, email_ready())

    @app.get(PATH + "/forgot", include_in_schema=False)
    async def forgot_page(request: Request):
        return html(render_forgot_here() if here_ok(request) else render_forgot())

    @app.post(PATH + "/forgot", include_in_schema=False)
    async def forgot_post(request: Request):
        if not same_site(request, secure_cfg, require=True):
            return refused()
        if not email_ready():
            if here_ok(request):
                return await reset_here(request)
            return html(render_forgot(("bad", FORGOT_NEEDS_EMAIL)), 503)
        form = await form_of(request)
        text = (
            "If that is the address of this Orto's account, we sent a link. It works once, "
            "for 30 minutes."
        )
        # the check and the email happen after the answer is sent: the answer takes the
        # same time whether or not the address is the account's
        response = html(render_forgot(("ok", text)))
        response.background = BackgroundTask(send_reset_link, form.get("email"))
        return response

    def here_bucket(request: Request) -> str:
        bucket = bucket_of(request)
        # every address here is this computer (and the local server trusts a forwarded
        # address from 127.0.0.1): one shared count, so 127.0.0.2, .3 ... skip nothing
        return bucket if bucket.startswith("dev:") else "this-computer"

    def here_bind(request: Request) -> str:
        """A step-2 ticket only works for the same client address and device cookie."""
        return ip(request) + "|" + request.cookies.get(DEVICE_COOKIE, "")[:200]

    async def reset_here(request: Request) -> HTMLResponse:
        """Desktop forgot password, step 1: account email + authenticator or backup code.
        Wrong email and wrong code get the same answer; every try counts in the same
        wrong-try wait as a login (no emailed link proves anything here). Right: the code
        is used up and step 2 (the new password) is shown with a short-lived ticket."""
        form = await form_of(request)
        bucket = here_bucket(request)
        if not await asyncio.to_thread(accounts.try_start, bucket):
            return wait_page(render_forgot_here, bucket)
        ticket = await asyncio.to_thread(
            accounts.check_reset_proof, form.get("email"), form.get("code"), here_bind(request)
        )
        if ticket is None:
            await asyncio.to_thread(accounts.account_failed)
            text = (
                "That email or code did not work. Use a code from your authenticator app or "
                "a backup code. Nothing was changed."
            )
            return html(render_forgot_here(("bad", text)), 401)
        return html(render_new_password_here(ticket))

    @app.post(PATH + "/forgot/new-password", include_in_schema=False)
    async def new_password_here(request: Request):
        """Desktop forgot password, step 2: the new password twice, with the step-1 ticket."""
        if not same_site(request, secure_cfg, require=True):
            return refused()
        if not here_ok(request):
            return html(render_forgot(("bad", FORGOT_NEEDS_EMAIL)), 503)
        form = await form_of(request)
        ticket = form.get("ticket", "")
        result, why = await asyncio.to_thread(
            accounts.reset_with_ticket, ticket, here_bind(request), form.get("password"),
            form.get("password2"),
        )  # fmt: skip
        if result == "again":
            return html(render_new_password_here(ticket, ("bad", why)), 400)
        if result == "over":
            text = f"{why} Too many tries. Start again."
            return html(render_forgot_here(("bad", text)), 400)
        if result != "ok":
            return html(render_forgot_here(("bad", "This took too long. Start again.")), 400)
        return await after_reset(here_bucket(request), request)

    def send_reset_link(email: Any) -> None:
        made = accounts.start_reset(email)
        if made is None:
            return
        to, token = made
        link = dash.site_url.rstrip("/") + f"{PATH}/reset?token={quote(token, safe='')}"
        try:
            mailer.send(
                to, "Choose a new Orto password",
                f"Open this link to choose a new Orto password (it works once, for 30 "
                f"minutes):\n\n{link}\n\nYou also need a code from your authenticator app "
                "or a backup code. If you did not ask for this, you can ignore this email.",
            )  # fmt: skip
        except MailError:
            LOGGER.error("Dashboard: the forgot-password email could not be sent")

    @app.get(PATH + "/reset", include_in_schema=False)
    async def reset_page(request: Request, token: str = ""):
        gone = "This link was already used or has expired. Ask for a new one."
        if token:  # the emailed link: the token moves to a cookie, out of the address bar
            if not await asyncio.to_thread(accounts.reset_link_ok, token):
                return html(render_forgot(("bad", gone)), 400)
            response = go(PATH + "/reset")
            secure = secure_cfg or request.url.scheme == "https"
            response.set_cookie(
                RESET_COOKIE, token, max_age=30 * 60, path=PATH + "/reset", httponly=True,
                samesite="lax", secure=secure,
            )  # fmt: skip
            return response
        if not await asyncio.to_thread(accounts.reset_link_ok, request.cookies.get(RESET_COOKIE)):
            return html(render_forgot(("bad", gone)), 400)
        return html(render_reset())

    @app.post(PATH + "/reset", include_in_schema=False)
    async def reset_post(request: Request):
        if not same_site(request, secure_cfg, require=True):
            return refused()
        form = await form_of(request)
        token = form.get("token") or request.cookies.get(RESET_COOKIE, "")
        if form.get("password") != form.get("password2"):
            return html(render_reset(("bad", "The two passwords are not the same.")), 400)
        # the link proves the email: only this address's (or device's) own wrong tries
        # make it wait, never the account-wide count
        bucket = bucket_of(request)
        if not await asyncio.to_thread(accounts.try_start, bucket):
            text = wait_text(accounts.wait_left(bucket))
            return html(render_reset(("bad", text)), 429)
        try:
            result = await asyncio.to_thread(
                accounts.reset_password, token, form.get("password"), form.get("code")
            )
        except AccountError as exc:
            return html(render_reset(("bad", str(exc))), 400)
        if result == "bad_link":
            text = "This link was already used or has expired. Ask for a new one."
            return html(render_forgot(("bad", text)), 400)
        if result == "bad_code":
            text = (
                "That code did not work. Use a code from your authenticator app or a backup code."
            )
            return html(render_reset(("bad", text)), 401)
        response = await after_reset(bucket, request)
        response.delete_cookie(RESET_COOKIE, path=PATH + "/reset")
        return response

    async def after_reset(bucket: str, request: Request) -> HTMLResponse:
        """After a password reset (emailed link, or on this computer): the wrong-try count
        starts again, every waiting looser change waits 24 hours, and the person logs in."""
        accounts.succeeded(bucket)
        until = accounts.clock() + RESET_HOLD_SECONDS
        holds = [(store.hold_raises_until, "money limits") for store in limit_stores()]
        if card_changes() is not None:  # a looser rules file change waits 24 hours too
            holds.append((card_changes().hold_until, "rules file changes"))
        sites = getattr(app.state, "trusted_sites", None)
        if sites is not None:  # a waiting trusted-website change waits 24 hours too
            holds.append((sites.hold_until, "trusted websites"))
        payee_store = getattr(app.state, "trusted_payees", None)
        if payee_store is not None:  # and so does a waiting trusted payee
            holds.append((payee_store.hold_until, "trusted payees"))
        supplier_store = getattr(app.state, "supplier_limits", None)
        if supplier_store is not None:  # and a waiting raise of a supplier's limits
            holds.append((supplier_store.hold_until, "higher supplier limits"))
        recipient_store = getattr(app.state, "trusted_recipients", None)
        if recipient_store is not None:  # and a waiting trusted email address
            holds.append((recipient_store.hold_until, "trusted recipients"))
        check_store = getattr(app.state, "check_switches", None)
        if check_store is not None:  # and a waiting switch-off of a check
            holds.append((check_store.hold_until, "switching off products"))
        word_store = getattr(app.state, "warning_words", None)
        if word_store is not None:  # and a waiting switch-off of a warning word
            holds.append((word_store.hold_until, "switching off warning words"))
        if switched is not None:  # and so does a waiting switch-on of an assistant
            holds.append((switched.store.hold_until, "switching on assistants"))
        failed = []
        for hold, what in holds:  # review finding 20: one damaged store never stops the rest
            try:
                await asyncio.to_thread(hold, until)
            except Exception as exc:  # noqa: PERF203
                LOGGER.error("Password reset: a waiting change could not be held", store=what,
                             error_type=type(exc).__name__)  # fmt: skip
                failed.append(what)
        text = (
            "Your password is changed and every login was logged out (remembered devices "
            "too). Please log in."
        )
        if failed:
            text += (
                " Warning: the waiting changes for "
                + ", ".join(dict.fromkeys(failed))
                + " could not be kept (that file is damaged); check them after you log in."
            )
        return clear_remember(clear_login(html(login_html(("ok", text)))), request)

    # ---- pages after login ----

    @app.get(PATH + "/assistants", include_in_schema=False)
    async def assistants_page(request: Request, done: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        new_cards, switch, note = await switch_view()
        if switched is not None and switch:
            for name in new_cards:  # active or paused: a "Money limits" link if it moves money
                if switch.get(name, {}).get("status") in ("active", "paused"):
                    guard = await asyncio.to_thread(money_guard, name)
                    if guard is not None and guard.job_card.moves_money:
                        switch[name] = dict(switch[name], money=True)
        return html(
            render_assistants(
                csrf, helper_guards, DONE.get(done), new_cards, switch, note
            )  # fmt: skip
        )

    async def switch_view() -> tuple[list[str], dict[str, Any] | None, str]:
        """(new card names, helper -> switch-on state or None when off, a note)."""
        names = templates.saved_cards(cards_dir) if cards_dir else []
        if switched is None:
            note = ""
            if not dash.switch_on:
                note = (
                    "Switching on from the dashboard is turned off in the Orto settings. "
                    "The person who runs Orto must switch them on, in the settings files. "
                    "Then Orto starts again."
                )
            return [n for n in names if n not in helper_guards], None, note
        try:
            state = await asyncio.to_thread(switched.store.overview)
        except ValueError:
            return (
                [n for n in names if n not in helper_guards],
                {},
                "The store of switched-on assistants was changed outside Orto. Every "
                "assistant switched on here is blocked until the person who runs Orto "
                "resets it.",
            )
        names = sorted(set(names) | set(state))
        return [n for n in names if n not in helper_guards], state, ""

    @app.post(PATH + "/assistants/switch", include_in_schema=False)
    async def switch_ask(request: Request):
        """The "Are you sure?" page of switching on, cancelling, pausing, switching off or
        showing the token of a new assistant."""
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        back = PATH + "/assistants"
        helper, what = form.get("helper", ""), form.get("what", "")
        names, state, _note = await switch_view()
        if switched is None or state is None or helper not in names:
            return go(back, "gone")
        current = state.get(helper, {}).get("status", "off")
        if what == "on":
            if current in ("pending", "active"):
                return go(back, "gone")
            try:
                text, card = await asyncio.to_thread(switched.store.read, helper)
                if switched.card_check is not None:
                    switched.card_check(card)
            except SwitchError as exc:
                return html(plain_page("Cannot switch on", "", ("bad", str(exc))), 409)
            mac = switched.store.text_mac(helper, text)
            token = accounts.ask(sid, "switch_on", json.dumps({"helper": helper, "mac": mac}))
            items = [
                "May do: " + (", ".join(sorted(card.tools)) or "nothing"),
                "Its rules apply from the first day",
                f"Rules run until {card.ends_on.isoformat()}",
            ]  # fmt: skip
            if card.needs_person:
                items.append("Waits for your Yes for: " + ", ".join(sorted(card.needs_person)))
            if card.moves_money:
                items.append(f"Moves money (limits in {card.currency or 'your rules'})")
            items.append(
                "It starts after 24 hours; you can cancel until then. Then Orto makes its "
                "key and shows it once on this page."
            )
            # review finding 8: a card edited on the server may allow more than its
            # ready-made set; every such line is shown in red before the PIN is asked
            title, wider = await asyncio.to_thread(templates.closest_widening, card)
            warnings = [f"Looser than the ready-made rules '{title}': {line}" for line in wider]
            return html(
                render_confirm(
                    form["csrf"],
                    token,
                    f"Switch on the assistant '{helper}'?",
                    items,
                    "Yes, switch it on",
                    "yes",
                    back=back,
                    warnings=warnings,
                    **ask_kwargs("pin_code"),
                )  # fmt: skip
            )
        if what == "token":
            if current != "active":
                return go(back, "gone")
            token = accounts.ask(sid, "switch_token", helper)
            items = ["The key is shown once, on the next page. Orto keeps only a coded copy of it."]
            if state[helper]["has_token"]:
                items.insert(0, "The key it has now stops working at once.")
            return html(
                render_confirm(
                    form["csrf"],
                    token,
                    f"Make the key for '{helper}'?",
                    items,
                    "Yes, show it",
                    "main",
                    back=back,
                    **ask_kwargs("pin"),
                )  # fmt: skip
            )
        asks = {
            "cancel": ("pending", f"Cancel switching on '{helper}'?", "It stays off."),
            "pause": ("active", f"Pause '{helper}'?", "It stops at once; its key is kept."),
            "off": (
                "any",
                f"Switch off '{helper}'?",
                "It stops at once and its key no longer works.",
            ),
        }
        if what not in asks:
            return go(back, "gone")
        need, question, effect = asks[what]
        if (need != "any" and current != need) or (need == "any" and current in ("off", "")):
            return go(back, "gone")
        token = accounts.ask(sid, "switch_" + what, helper)
        return html(
            render_confirm(
                form["csrf"],
                token,
                question,
                [effect],
                "Yes, do it",
                "no",
                back=back,
            )  # fmt: skip
        )

    @app.get(PATH + "/assistants/add", include_in_schema=False)
    async def add_page(request: Request, template: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        if template in templates.TEMPLATES:
            return html(render_add_edit(csrf, template, templates.template_text(template)))
        return html(render_add_choose(csrf))

    @app.post(PATH + "/assistants/add", include_in_schema=False)
    async def add_post(request: Request):
        sid, form = await post_ok(request, big=True)
        if sid is None:
            return again(request)
        key, text = form.get("template", ""), _lines(form.get("card", ""))
        if key not in templates.TEMPLATES:
            return go(PATH + "/assistants/add")
        replies, refunds = form.get("replies", "customer"), form.get("refunds", "auto")
        if replies not in ("customer", "any") or refunds not in ("auto", "wait"):
            return go(PATH + "/assistants/add")
        # review findings 7 and 11: the two choices set their lines in the rules
        text = templates.with_settings(text, replies == "customer", refunds == "wait")
        choices = {"replies": replies, "refunds": refunds}
        if cards_dir is None:
            text_bad = "Adding an assistant needs the logbook on (Orto keeps the rules next to it)."
            return html(render_add_edit(form["csrf"], key, text, ("bad", text_bad), **choices),
                        400)  # fmt: skip
        try:
            card = await asyncio.to_thread(
                templates.check, key, text, set(helper_guards), None, replies == "any"
            )
        except JobCardError as exc:
            return html(render_add_edit(form["csrf"], key, text, ("bad", str(exc)), **choices), 400)
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        token = accounts.ask(
            sid, "add_assistant",
            json.dumps({"template": key, "sha": digest, "any_reply": replies == "any"}),
        )  # fmt: skip
        items = [
            "May do: " + (", ".join(sorted(card.tools)) or "nothing"),
            "Its rules apply from the first day",
            f"Rules run until {card.ends_on.isoformat()}",
            "Replies: only to the customer it talks with (and your own addresses); any other "
            "address waits for your Yes"
            if card.only_customer
            else "Replies: to any address (looser than the ready-made rules)",
        ]
        if card.moves_money and "refund" in card.tools.values():
            items.append(
                "Refunds: every refund waits for your Yes"
                if card.refunds_wait
                else "Refunds: small ones go automatically within the AI-alone limits"
            )
        if card.needs_person:
            items.append("Waits for your Yes for: " + ", ".join(sorted(card.needs_person)))
        if card.moves_money:
            items.append(f"Moves money (limits in {card.currency or 'your rules'})")
        return html(
            render_confirm(
                form["csrf"],
                token,
                f"Save the new assistant '{card.helper_id}'?",
                items,
                "Yes, save it",
                back=f"{PATH}/assistants/add?template={key}",
                hidden={"card": text},
            )  # fmt: skip
        )

    def money_guard(helper: str) -> Any:
        """The guard of a config card, else of an assistant switched on here (active or
        paused): the same money screen and rules for both."""
        guard = helper_guards.get(helper)
        if guard is None and switched is not None:
            try:
                guard = switched.guard_for_helper(helper)
            except ValueError:  # the store was changed outside Orto: nothing to show
                guard = None
        return guard

    def with_over(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Waiting money items that a Yes could not let through (a hard limit would stop the
        retry) get "over": "day" or "each" (read from the limits store, nothing counted)."""
        out = []
        for item in items:
            if _MONEY_TITLE.match(str(item.get("summary") or "")):
                try:
                    guard = money_guard(str(item.get("helper_id")))
                    rules = guard._card_rules if guard is not None else None
                    over = rules.over_limit(item["summary"]) if rules is not None else None
                except Exception:  # noqa: BLE001 (cannot tell: no note)
                    over = None
                if over:
                    item = {**item, "over": over}
            out.append(item)
        # several waiting items that fit alone but not together (a Yes on all of them would
        # be voided for the last ones at retry)
        groups: dict[str, list[int]] = {}
        for n, item in enumerate(out):
            if not item.get("over") and _MONEY_TITLE.match(str(item.get("summary") or "")):
                groups.setdefault(str(item.get("helper_id")), []).append(n)
        for helper, numbers in groups.items():
            if len(numbers) < 2:
                continue
            try:
                guard = money_guard(helper)
                rules = guard._card_rules if guard is not None else None
                if rules is not None and rules.over_together([out[n]["summary"] for n in numbers]):
                    for n in numbers:
                        out[n] = {**out[n], "over": "together"}
            except Exception:  # noqa: BLE001 (cannot tell: no note)
                continue
        return out

    def money_state(helper: str) -> tuple[Any, Any, dict, str | None]:
        guard = money_guard(helper)
        if guard is None or guard._card_rules is None or guard._card_rules.limits is None:
            return None, None, {}, None
        rules = guard._card_rules
        try:
            rules._sync()  # brings matured raises into force
        except Exception as exc:
            LOGGER.error("Dashboard: money limits cannot be read", error_type=type(exc).__name__)
            raise
        store = rules.limits
        in_force = store.in_force(rules.card.helper_id)
        currency = rules.card.currency or min(
            (c for _n, (v, c) in in_force.items() if v is not None and c), default=None
        )
        return guard, store, in_force, currency

    saved_kind: dict[str, str] = {}  # helper -> "lower" | "raise" | "mixed" (shown once)

    def saved_message(helper: str, pending: list[dict[str, Any]]) -> tuple[str, str]:
        """R3-7: "Saved" says what was lowered, what was raised and until when a raise waits."""
        kind = saved_kind.pop(helper, "")
        lower = "The lower limits apply now."
        waits = max((p["seconds_left"] for p in pending), default=0)
        until = _utc(accounts.clock() + waits)
        raised = (
            f"The higher limits wait until {until} ({_hours_left(waits)}). "
            "You can cancel until then."
        )
        text = {"lower": lower, "raise": raised, "mixed": f"{lower} {raised}"}.get(kind)
        return ("ok", f"Saved. {text}") if text else DONE["saved"]

    @app.get(PATH + "/assistants/{helper}/money", include_in_schema=False)
    async def money_page(helper: str, request: Request, done: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        guard, store, in_force, currency = await asyncio.to_thread(money_state, helper)
        if guard is None:
            return go(PATH + "/assistants")
        pending = [p for p in await asyncio.to_thread(store.pending) if p["helper_id"] == helper]
        recent: list[dict] = []
        if audit is not None:
            rows = await asyncio.to_thread(audit.query, None, None, None, None, 500)
            recent = [
                r for r in rows
                if r.get("helper_id") == helper and r.get("check") in ("money_action", "money_limit")
            ][:10]  # fmt: skip
        return html(
            render_money(
                csrf,
                helper,
                guard.job_card,
                in_force,
                currency,
                pending,
                recent,
                saved_message(helper, pending) if done == "saved" else DONE.get(done),
            )  # fmt: skip
        )

    @app.post(PATH + "/assistants/{helper}/money", include_in_schema=False)
    async def money_post(helper: str, request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        guard, store, in_force, currency = await asyncio.to_thread(money_state, helper)
        if guard is None:
            return go(PATH + "/assistants")
        back = f"{PATH}/assistants/{quote(helper, safe='')}/money"
        currency = currency or (form.get("currency") or "").strip().upper()
        if not _CURRENCY.fullmatch(currency or ""):
            return go(back, "badamount")
        names = [n for key in money_rows_for(guard.job_card) for n, _l in MONEY_ROWS[key][1]]
        values: dict[str, int | None] = {}
        lines = []
        for name in names:
            if name not in form:
                continue
            value = parse_amount(form[name])
            if value == "bad":
                return go(back, "badamount")
            old = in_force.get(name, (None, None))
            old_value = old[0] if old[1] in (None, currency) else None
            if value == old_value and (value is None or old[1] == currency):
                continue
            values[name] = value
            label = dict(MONEY_ROWS["all"][1] + MONEY_ROWS["refund"][1] + MONEY_ROWS["payment"][1])
            row_title = next(t for k, (t, b) in MONEY_ROWS.items() if name in dict(b))
            new_cur = currency if value is not None else None
            ceiling = card_limits(guard.job_card).get(name, (None, None))
            if is_raise(name, ceiling[0], ceiling[1], value, new_cur):
                return go(back, "overcard")  # the assistant rules are the ceiling
            raises = is_raise(name, old[0], old[1], value, new_cur)
            lines.append(
                f"{row_title} ({label[name]}): {money_text(old[0], old[1])} -> "
                f"{money_text(value, currency)} ({'waits 24 hours' if raises else 'applies now'})"
            )
        held = await asyncio.to_thread(money_hold.is_held, audit, guard.job_card.helper_id)
        if not values and not held:
            return go(back, "nothing")
        if held:  # review finding 10: saving them again ends the wait for every payment
            if not values:
                lines.append("No amount changes: the limits stay as they are.")
            lines.append(
                "After the store reset every payment and refund waits for your Yes. Saving "
                "these limits lets money follow them again."
            )
        # review finding 18: lowering only = the PIN (no PIN set: the password), no code;
        # any raise, or ending the wait after a store reset = the PIN and a code
        lower = not held and not any_raise(in_force, values, currency)
        target = json.dumps({"helper": helper, "values": values, "currency": currency,
                             "lower": lower}, sort_keys=True)  # fmt: skip
        token = accounts.ask(sid, "limits", target)
        asks = ask_kwargs("lower" if lower else "pin_code")
        return html(
            render_confirm(
                form["csrf"],
                token,
                f"Save these money limits for {helper}?",
                lines,
                "Yes, save these limits",
                back=back,
                **asks,
            )  # fmt: skip
        )

    def settings_view(helper: str) -> dict[str, Any] | None:
        """The settings of one assistant: the card in force, the card file (dashboard
        assistants), whether it can be changed here, and the file text's hash."""
        guard = helper_guards.get(helper)
        if guard is not None:
            return {
                "card": guard.job_card, "file_card": None, "editable": False, "sha": "",
                "note": "This assistant's rules file is on this computer: the person who runs "
                "Orto changes these lines there (a looser one waits 24 hours).",
            }  # fmt: skip
        if cards_dir is None or helper not in templates.saved_cards(cards_dir):
            return None
        try:
            text = templates.read_card(cards_dir, helper)
            file_card = JobCard.parse(text, source=f"the rules of '{helper}'")
        except JobCardError:
            return None
        status_now = "off"
        if switched is not None:
            try:
                status_now = switched.store.overview().get(helper, {}).get("status", "off")
            except ValueError:
                return None
        card = file_card
        if status_now in ("active", "paused"):
            guard = money_guard(helper)
            if guard is not None:
                try:
                    guard._refresh_card()  # a looser change whose 24 hours are over
                except Exception as exc:  # noqa: BLE001 (shown as in force before)
                    LOGGER.error("Dashboard: rules record", error_type=type(exc).__name__)
                card = guard.job_card
        return {
            "card": card, "file_card": file_card, "editable": status_now != "pending",
            "sha": hashlib.sha256(text.encode("utf-8")).hexdigest(), "text": text,
            "status": status_now,
            "note": "Switching on waits: cancel it first to change a setting.",
        }  # fmt: skip

    def connect_info(helper: str) -> dict[str, Any] | None:
        """What the Connect page needs, or None for an assistant Orto does not know."""
        if helper in helper_guards:  # listed in the config: its key is set there
            guard, info = helper_guards[helper], {"status": "config", "has_token": True}
        else:
            state = switched.store.overview().get(helper) if switched is not None else None
            if state is None:
                return None
            info = {"status": state.get("status"), "has_token": bool(state.get("has_token"))}
            guard = money_guard(helper)
        card = guard.job_card if guard is not None else None
        if card is not None:
            busy = card.needs_person | card.reply_tools | card.text_tools | set(card.customer_reads)
            calm = [
                t for t, kind in sorted(card.tools.items()) if kind == "plain" and t not in busy
            ]
            info.update(tools=sorted(card.tools), reads=list(card.customer_reads),
                        contact=card.only_customer, calm=calm)  # fmt: skip
        info["last"] = audit.last_seen(helper) if audit is not None else None
        return info

    def orto_address(request: Request) -> str:
        return str(request.base_url).rstrip("/")

    @app.get(PATH + "/assistants/{helper}/connect", include_in_schema=False)
    async def assistant_connect(helper: str, request: Request):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        try:
            info = await asyncio.to_thread(connect_info, helper)
        except ValueError:  # a store changed outside Orto: Assistants & rules says so
            info = None
        if info is None:
            return go(PATH + "/assistants")
        return html(render_connect(csrf, helper, orto_address(request), info))

    @app.get(PATH + "/assistants/{helper}/settings", include_in_schema=False)
    async def assistant_settings(helper: str, request: Request, done: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        view = await asyncio.to_thread(settings_view, helper)
        if view is None:
            return go(PATH + "/assistants")
        return html(render_settings_of(csrf, helper, view, DONE.get(done)))

    @app.post(PATH + "/assistants/{helper}/settings", include_in_schema=False)
    async def assistant_settings_ask(helper: str, request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        back = f"{PATH}/assistants/{quote(helper, safe='')}/settings"
        view = await asyncio.to_thread(settings_view, helper)
        setting, on = form.get("setting"), form.get("on")
        if view is None or not view["editable"] or setting not in ("replies", "refunds"):
            return go(back, "setting_bad")
        if on not in ("0", "1") or (
            setting == "refunds" and "refund" not in view["file_card"].tools.values()
        ):
            return go(back, "setting_bad")
        want = on == "1"
        looser = not want  # off = replies to any address / small refunds alone again
        target = json.dumps({"helper": helper, "setting": setting, "on": want,
                             "sha": view["sha"]}, sort_keys=True)  # fmt: skip
        token = accounts.ask(sid, "card_setting", target)
        if setting == "replies":
            question = (
                f"Let replies of '{helper}' go only to the customer it talks with?"
                if want
                else f"Let replies of '{helper}' go to any address?"
            )
        else:
            question = (
                f"Let every refund of '{helper}' wait for your Yes?"
                if want
                else f"Let small refunds of '{helper}' go automatically within the AI-alone limits?"
            )
        items = (
            ["This is looser. For an assistant that is on it starts after 24 hours; you can "
             "cancel it on Waiting for you until then."]
            if looser
            else ["This is stricter and works at once."]
        )  # fmt: skip
        asks = ask_kwargs("pin_code") if looser else {}
        return html(
            render_confirm(
                form["csrf"],
                token,
                question,
                items,
                "Yes, change it",
                "main" if want else "no",
                back=back,
                **asks,
            )  # fmt: skip
        )

    @app.get(PATH + "/logbook", include_in_schema=False)
    async def logbook_page(request: Request, show: str = "all", done: str = "", system: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        show = show if show in ("all", "blocked", "allowed", "links") else "all"
        allowed = {"all": None, "blocked": False, "allowed": True, "links": None}[show]
        records = []
        if audit is not None:
            many = 2000 if show == "links" else 200
            records = await asyncio.to_thread(audit.query, allowed, None, None, None, many)
            if show == "links":
                records = [r for r in records if is_link_record(r)][:200]
        items = await asyncio.to_thread(approvals.pending) if approvals else []
        held = await asyncio.to_thread(held_by_id, items)
        return html(render_logbook(csrf, records, show, DONE.get(done), system == "1", held))

    @app.get(PATH + "/waiting", include_in_schema=False)
    async def waiting_page(request: Request, done: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        items = await asyncio.to_thread(approvals.pending) if approvals else []
        items = await asyncio.to_thread(with_over, items)
        raises = await asyncio.to_thread(all_raises)
        held = await asyncio.to_thread(held_by_id, items)
        danger = await asyncio.to_thread(danger_links) if sites_of() is not None else []
        payees = await asyncio.to_thread(payees_by_id, items)
        recipients = await asyncio.to_thread(recipients_by_id, items)
        offer = alerts is not None and not await asyncio.to_thread(alerts.store.devices)
        return html(
            render_waiting(
                csrf,
                items,
                raises,
                ("bad", too_late[0][1]) if done == "late" and too_late else DONE.get(done),
                held,
                danger,
                payees,
                offer,
                recipients,
            )  # fmt: skip
        )

    asked_about: dict[str, str] = {}  # approval id -> "what (assistant)" shown on "Are you sure?"
    too_late: list[tuple[str, str]] = []  # the last Yes that came too late: (done key, text)

    def remember_ask(aid: str, item: dict[str, Any]) -> None:
        asked_about[aid] = f"{readable_summary(item['summary'])} ({item['helper_id']})"
        while len(asked_about) > 200:
            asked_about.pop(next(iter(asked_about)))

    def late_yes(aid: str, exc: ApprovalError, name: str = "") -> RedirectResponse:
        """A Yes for something that is no longer waiting: name it and say what happened."""
        name = name or asked_about.pop(aid, "")
        if not name:
            return go(PATH + "/waiting", "gone")
        if "expired" in str(exc):
            text = (f'Too late: "{name}" was not answered in time, so it was blocked. '
                    "Your Yes did nothing and the assistant did not do it.")  # fmt: skip
        else:
            text = f'"{name}" was already answered, so your Yes changed nothing.'
        too_late[:] = [("late", text)]
        return go(PATH + "/waiting", "late")

    @app.post(PATH + "/waiting/answer", include_in_schema=False)
    async def waiting_answer(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        answer, aid = form.get("answer"), form.get("approval_id")
        items = await asyncio.to_thread(approvals.pending) if approvals else []
        found = [i for i in items if i["approval_id"] == aid]
        if answer not in ("yes", "no") or not found:
            return go(PATH + "/waiting", "gone")
        item = found[0]
        if answer == "yes" and (await asyncio.to_thread(held_by_id, found)):
            return go(PATH + "/waiting", "gone")  # a held link has its own two choices
        if answer == "yes":
            question = f"Yes, allow: {readable_summary(item['summary'])} ({item['helper_id']})?"
            button, kind = "Yes, allow", "yes"
            effect = "Your AI assistant may then do this action once. A second try needs a new Yes."
        else:
            question = f"No, block: {readable_summary(item['summary'])} ({item['helper_id']})?"
            button, kind = "No, block", "no"
            effect = "The action is blocked: your AI assistant does not do it."
        remember_ask(aid, item)
        token = accounts.ask(sid, "approve" if answer == "yes" else "deny", aid)
        asks = ask_kwargs("pin") if answer == "yes" else {}  # "No, block": stricter, no PIN
        return html(
            render_confirm(
                form["csrf"],
                token,
                question,
                [effect],
                button,
                kind,
                back=PATH + "/waiting",
                **asks,
            )  # fmt: skip
        )

    @app.post(PATH + "/waiting/cancel-raise", include_in_schema=False)
    async def waiting_cancel_raise(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        rid = form.get("raise_id")
        found = [i for i in await asyncio.to_thread(all_raises) if i["raise_id"] == rid]
        back_key = form.get("back", "waiting")
        if back_key.startswith("money:") and (
            back_key[6:] in helper_guards
            or await asyncio.to_thread(money_guard, back_key[6:]) is not None
        ):
            back = f"{PATH}/assistants/{quote(back_key[6:], safe='')}/money"
        elif back_key.startswith("changes:") and len(back_key) < 200:
            back = f"{PATH}/assistants/{quote(back_key[8:], safe='')}/changes"
        else:
            back_key, back = "waiting", PATH + "/waiting"
        if not found:
            return go(back, "gone")
        item = found[0]
        question = (
            f"Cancel the raise of '{item['what']}' for {item['helper_id']} from {item['old']} "
            f"to {item['new']}? The old limit stays."
        )
        if item.get("kind") == "card":
            question = (
                f"Cancel the looser change of '{item['what']}' for {item['helper_id']} from "
                f"{item['old']} to {item['new']}? The old rule stays (change the rules file "
                "to ask again)."
            )
        token = accounts.ask(sid, "cancel_limit", json.dumps({"id": rid, "back": back_key}))
        return html(
            render_confirm(
                form["csrf"], token, question, [], "Yes, cancel the raise", "no", back=back
            )  # fmt: skip
        )

    # ---- your name/company and the "Something does not work" notes ----

    def profile_of() -> Any:
        return getattr(app.state, "profile", None)

    async def who_of() -> dict[str, str] | None:
        store = profile_of()
        if store is None:
            return None
        try:
            return await asyncio.to_thread(store.who)
        except ValueError:  # damaged: the profile is left out, never guessed
            return None

    async def feedback_view(csrf: str, message=None, form=None, code: int = 200):
        store = profile_of()
        try:
            notes = await asyncio.to_thread(store.notes)
            who = await asyncio.to_thread(store.who)
        except ValueError:  # changed outside Orto while running: say so, never a bare 500
            return html(
                plain_page("Please check the profile file", "", ("bad", PROFILE_DAMAGED)), 500
            )
        return html(render_feedback(csrf, notes, who, message, form), code)

    @app.get(PATH + "/feedback", include_in_schema=False)
    async def feedback_page(request: Request, done: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        if profile_of() is None:
            return go(PATH, "fb_off")
        return await feedback_view(csrf, DONE.get(done))

    @app.post(PATH + "/feedback", include_in_schema=False)
    async def feedback_save(request: Request):
        sid, form = await post_ok(request, big=True)
        if sid is None:
            return again(request)
        store = profile_of()
        if store is None:
            return go(PATH, "fb_off")
        try:
            await asyncio.to_thread(
                store.add_note,
                form.get("title"),
                form.get("did"),
                form.get("expected"),
                form.get("happened"),
            )
        except profile_store.ProfileError as exc:
            return await feedback_view(
                form["csrf"], ("bad", f"{exc} Nothing was saved."), form, 400
            )
        return go(PATH + "/feedback", "fb_saved")

    @app.post(PATH + "/feedback/done", include_in_schema=False)
    async def feedback_done(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        store = profile_of()
        if store is None:
            return go(PATH, "fb_off")
        ok = await asyncio.to_thread(store.mark_done, form.get("note_id"))
        return go(PATH + "/feedback", "fb_done" if ok else "fb_gone")

    @app.post(PATH + "/feedback/delete", include_in_schema=False)
    async def feedback_delete(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        note_id = form.get("note_id", "")
        store = profile_of()
        found = store is not None and any(
            n["id"] == note_id for n in await asyncio.to_thread(store.notes)
        )
        if not found:
            return go(PATH + "/feedback", "fb_gone")
        token = accounts.ask(sid, "feedback_delete", note_id)
        return html(
            render_confirm(
                form["csrf"],
                token,
                "Delete this note?",
                ["It is deleted from this computer and cannot be brought back."],
                "Yes, delete it",
                "no",
                back=PATH + "/feedback",
            )  # fmt: skip
        )

    @app.post(PATH + "/about", include_in_schema=False)
    async def about_save(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        store = profile_of()
        if store is None:
            return go(PATH + "/settings", "fb_off")
        try:
            await asyncio.to_thread(store.set_who, form.get("name"), form.get("company"))
        except profile_store.ProfileError:
            return go(PATH + "/settings", "about_bad")
        except ValueError:
            return html(
                plain_page("Please check the profile file", "", ("bad", PROFILE_DAMAGED)), 500
            )
        return go(PATH + "/settings", "about_saved")

    # ---- Changes map and the owner's notes ----

    def notes_of() -> Any:
        return getattr(app.state, "owner_notes", None)

    async def changes_helpers() -> list[str]:
        names = set(helper_guards)
        new_cards, switch, _note = await switch_view()
        for name in new_cards:
            if (switch or {}).get(name, {}).get("status") in ("active", "paused"):
                names.add(name)
        return sorted(names)

    def limit_events(helper: str, limit_store: Any) -> list[dict[str, Any]]:
        """Money limit changes made on the dashboard, in the same shape as the rules file
        changes: waiting raises (amber, with the date they start), raises that started and
        lowered limits (in force, teal), and cancelled raises."""
        now = time.time()
        out: list[dict[str, Any]] = []
        for item in limit_store.pending():
            if item["helper_id"] != helper:
                continue
            start = now + item["seconds_left"]
            out.append({
                "id": item["raise_id"], "part": "money:" + item["limit"],
                "label": item["what"], "old_text": item["old"], "new_text": item["new"],
                "direction": "looser", "status": "requested",
                "requested": start - limit_store.raise_seconds, "active_at": start,
            })  # fmt: skip
        if audit is None:
            return out
        words = {
            "limit_lowered_by_person": ("stricter", "active", "You lowered it: works at once."),
            "limit_raise_active": ("looser", "active", "A raise started after 24 hours."),
            "limit_raise_cancelled": ("looser", "cancelled", "A raise was cancelled."),
        }
        for rec in audit.query(None, "money_limit", None, None, 500):
            if rec.get("helper_id") != helper or rec.get("rule") not in words:
                continue
            way, state, line = words[rec["rule"]]
            try:
                made = datetime.strptime(rec["ts"], "%Y-%m-%dT%H:%M:%S.%fZ")
                stamp = made.replace(tzinfo=timezone.utc).timestamp()
            except (TypeError, ValueError, KeyError):
                continue
            name = str(rec.get("subject") or "")
            out.append({
                "id": "audit-" + str(rec.get("seq", stamp)), "part": "money:" + name,
                "label": PLAIN_NAMES.get(name, name), "old_text": "", "new_text": "",
                "line": line, "direction": way, "status": state, "requested": stamp,
                "active_at": stamp,
            })  # fmt: skip
        return out

    def changes_data(helper: str) -> dict[str, Any] | None:
        guard = money_guard(helper)
        if guard is None:
            return None
        in_force: dict[str, Any] = {}
        history: list[dict[str, Any]] = []
        notes: list[dict[str, Any]] = []
        problems = []
        record = card_changes()
        if record is not None:
            try:
                in_force, history = record.in_force(helper), record.history(helper)
            except ValueError:  # the store was changed outside Orto
                problems.append("The record of rule changes cannot be read.")
        if not in_force:
            in_force = card_parts(guard.job_card)
        try:  # the money limits: exactly what the Money limits page shows
            _g, limit_store, limits_now, _cur = money_state(helper)
            if limit_store is not None:
                for name, (value, cur) in limits_now.items():
                    key = "money:" + name
                    if value is not None or key in in_force:
                        in_force[key] = [value, cur]
                history = sorted(
                    history + limit_events(helper, limit_store), key=lambda h: h["requested"]
                )
        except (LimitError, ValueError, OSError):
            problems.append("The money limits cannot be read.")
        store = notes_of()
        if store is not None:
            try:
                notes = store.notes(helper)
            except ValueError:
                problems.append("The notes cannot be read.")
        return {"in_force": in_force, "history": history, "notes": notes,
                "notes_on": store is not None, "problem": " ".join(problems)}  # fmt: skip

    @app.get(PATH + "/changes", include_in_schema=False)
    async def changes_choose(request: Request):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        helpers = await changes_helpers()
        if len(helpers) == 1:
            return go(f"{PATH}/assistants/{quote(helpers[0], safe='')}/changes")
        return html(render_changes_choose(csrf, helpers))

    @app.get(PATH + "/assistants/{helper}/changes", include_in_schema=False)
    async def changes_page(
        helper: str, request: Request, node: str = "root", edit: str = "", done: str = ""
    ):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        data = await asyncio.to_thread(changes_data, helper)
        if data is None:
            return go(PATH + "/assistants")
        message = ("bad", data["problem"]) if data["problem"] else DONE.get(done)
        return html(
            render_changes_map(
                csrf,
                helper,
                data["in_force"],
                data["history"],
                data["notes"],
                node[:300],
                edit[:60],
                message,
                data["notes_on"],
            )  # fmt: skip
        )

    @app.post(PATH + "/assistants/{helper}/changes/notes", include_in_schema=False)
    async def changes_notes(helper: str, request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        data = await asyncio.to_thread(changes_data, helper)
        store = notes_of()
        if data is None or store is None:
            return go(PATH + "/assistants")
        model = map_model(data["in_force"], data["history"], data["notes"])
        node = form.get("node", "root")
        if node not in model["nodes"]:
            node = "root"
        base = f"{PATH}/assistants/{quote(helper, safe='')}/changes"

        def back(done: str, anchor: str = "detail") -> RedirectResponse:
            target = f"{base}?node={quote(node, safe='')}&done={done}#{anchor}"
            return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER, headers=HEADERS)

        action, note_id = form.get("action"), form.get("note_id", "")
        try:
            if action == "add" and node != "notes":
                await asyncio.to_thread(store.add, helper, node, form.get("text"))
                return back("note_added")
            if action == "edit":
                clean_text(form.get("text"))
                ok = await asyncio.to_thread(store.edit, helper, note_id, form.get("text"))
                return back("note_saved" if ok else "note_gone")
            if action == "delete":
                ok = await asyncio.to_thread(store.delete, helper, note_id)
                return back("note_deleted" if ok else "note_gone")
        except NoteError:
            return back("note_bad")
        except ValueError:  # the notes store was changed outside Orto
            LOGGER.error("Dashboard: the owner notes cannot be read")
            return back("note_gone")
        return back("note_gone")

    # ---- "only my links": held links and the websites page ----

    def sites_of() -> Any:
        return getattr(app.state, "trusted_sites", None)

    def held_by_id(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """The held links among these waiting approvals (approval id -> held link)."""
        store = sites_of()
        if store is None:
            return {}
        try:
            wanted = {i["approval_id"] for i in items}
            return {h["approval_id"]: h for h in store.held() if h["approval_id"] in wanted}
        except ValueError:  # a damaged store: no choices are shown, links stay blocked
            LOGGER.error("Dashboard: the trusted website store cannot be read")
            return {}

    def danger_links() -> list[dict[str, Any]]:
        """The latest links blocked with no choice (code links, look-alikes, bad websites)."""
        if audit is None:
            return []
        records = audit.query(False, None, None, None, 200)
        rules = [
            r for r in records
            if is_link_record(r) and str(r.get("rule") or "").startswith("link_")
            and r.get("rule") not in ("link_not_trusted", "link_site_blocked")
        ]  # fmt: skip
        return rules[:5]

    async def websites_view() -> dict[str, Any] | None:
        store = sites_of()
        if store is None:
            return None
        try:
            view = await asyncio.to_thread(store.overview)
        except ValueError:
            LOGGER.error("Dashboard: the trusted website store cannot be read")
            return None
        guards = list(helper_guards.values())
        if switched is not None:
            guards += switched.guards()
        names: dict[str, None] = {}
        for g in guards:  # read-only: websites the rules files themselves name
            for h in getattr(g.job_card, "websites", None) or []:
                names[str(h)] = None
        return {**view, "from_file": sorted(names)}

    async def websites_reply(csrf: str, message=None, code: int = 200) -> HTMLResponse:
        view = await websites_view()
        if view is None:
            return html(
                shell("Trusted websites", "websites", csrf,
                      '<p class="muted">The website lists are not available.</p>', message),
                503,
            )  # fmt: skip
        return html_sg(render_websites(csrf, view, message), code)

    @app.get(PATH + "/websites", include_in_schema=False)
    async def websites_page(request: Request, done: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        return await websites_reply(csrf, DONE.get(done))

    @app.post(PATH + "/waiting/link", include_in_schema=False)
    async def waiting_link(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        choice, aid = form.get("choice"), form.get("approval_id")
        items = await asyncio.to_thread(approvals.pending) if approvals else []
        found = [i for i in items if i["approval_id"] == aid]
        held = (await asyncio.to_thread(held_by_id, found)).get(aid) if found else None
        if choice not in ("once", "trust") or held is None:
            return go(PATH + "/waiting", "gone")
        item = found[0]
        hosts = list(dict.fromkeys(held["on_blocked_list"] + held["hosts"]))
        name = _hosts_text(hosts)
        if choice == "once":
            token = accounts.ask(sid, "link_once", aid)
            return html(
                render_confirm(
                    form["csrf"],
                    token,
                    f"Allow this link once: {readable_summary(item['summary'])}?",
                    [
                        f"Website: {name}.",
                        "Only this one message goes ahead. The website stays untrusted, and the "
                        "next link to it waits for your Yes again.",
                    ],
                    "Yes, allow this once",
                    "yes",
                    back=PATH + "/waiting",
                    **ask_kwargs("pin"),
                )  # fmt: skip
            )
        shows = [f"Website: {name}."]
        if held["on_blocked_list"]:
            shows.insert(0, _blocked_warning(", ".join(held["on_blocked_list"])))
        shows.append("It is trusted after 24 hours. You can cancel until then.")
        target = json.dumps({"id": aid, "hosts": hosts, "moves": held["on_blocked_list"]})
        token = accounts.ask(sid, "link_trust", target)
        return html(
            render_confirm(
                form["csrf"],
                token,
                f"Always trust {name}?",
                shows,
                "Yes, always trust it",
                "yes",
                back=PATH + "/waiting",
                **ask_kwargs("pin_code"),
            )  # fmt: skip
        )

    async def site_ask(request: Request, action: str, loosen: bool, what: str, effect: str):
        """The "Are you sure?" page of one change on the websites page."""
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        host = form.get("host", "")
        try:
            host = normalize_host(host, for_trust=(action == "site_trust"))
        except SiteError as exc:
            return await websites_reply(form["csrf"], ("bad", str(exc)), 400)
        view = await websites_view()
        if view is None:
            return await websites_reply(form["csrf"], None)
        if action == "site_trust" and (
            host in [t["host"] for t in view["trusted"]]
            or host
            in [p["host"] for p in view.get("pending", []) if p["kind"] in ("trust", "move")]
        ):  # active or waiting: remove it first
            return await websites_reply(form["csrf"], ("bad", USED_TEXT), 400)
        shows = [effect]
        data: dict[str, Any] = {"host": host}
        if action == "site_trust" and host in [b["host"] for b in view["blocked"]]:
            shows.insert(0, _blocked_warning(host))
            data["move"] = True
        token = accounts.ask(sid, action, json.dumps(data))
        return html(
            render_confirm(
                form["csrf"],
                token,
                f"{what} {host}?",
                shows,
                "Yes, do it",
                "yes" if loosen else "no",
                back=PATH + "/websites",
                **(ask_kwargs("pin_code") if loosen else {}),
            )  # fmt: skip
        )

    @app.post(PATH + "/websites/add-trusted", include_in_schema=False)
    async def websites_add_trusted(request: Request):
        return await site_ask(
            request, "site_trust", True, "Trust the website",
            "It is trusted after 24 hours. You can cancel until then.",
        )  # fmt: skip

    @app.post(PATH + "/websites/remove-blocked", include_in_schema=False)
    async def websites_remove_blocked(request: Request):
        return await site_ask(
            request, "site_unblock", True, "Take off the blocked list:",
            "It stays blocked for 24 hours, then it is off the blocked list. You can cancel until then.",
        )  # fmt: skip

    @app.post(PATH + "/websites/remove-trusted", include_in_schema=False)
    async def websites_remove_trusted(request: Request):
        return await site_ask(
            request, "site_untrust", False, "Take off the trusted list:",
            "Links to it wait for your Yes again at once.",
        )  # fmt: skip

    @app.post(PATH + "/websites/add-blocked", include_in_schema=False)
    async def websites_add_blocked(request: Request):
        return await site_ask(
            request, "site_block", False, "Block the website",
            "Links to it are blocked at once, also when the assistant rules name it.",
        )  # fmt: skip

    @app.post(PATH + "/websites/cancel", include_in_schema=False)
    async def websites_cancel(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        view = await websites_view()
        found = [c for c in (view or {"pending": []})["pending"]
                 if c["change_id"] == form.get("change_id")]  # fmt: skip
        if not found:
            return go(PATH + "/websites", "gone")
        token = accounts.ask(sid, "site_cancel", found[0]["change_id"])
        return html(
            render_confirm(
                form["csrf"],
                token,
                f"Cancel this waiting change for {found[0]['host']}? ({found[0]['what']})",
                ["Nothing changes: the lists stay as they are."],
                "Yes, cancel it",
                "no",
                back=PATH + "/websites",
            )  # fmt: skip
        )

    # ---- "only my payees": the payees page and "Always trust this payee" ----

    def payees_of() -> Any:
        return getattr(app.state, "trusted_payees", None)

    def payees_by_id(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """The payments among these waiting approvals that wait for their payee."""
        store = payees_of()
        if store is None:
            return {}
        try:
            wanted = {i["approval_id"] for i in items}
            return {h["approval_id"]: h for h in store.held() if h["approval_id"] in wanted}
        except ValueError:  # a damaged store: no "Always trust" is offered
            LOGGER.error("Dashboard: the trusted payee store cannot be read")
            return {}

    def suppliers_of() -> Any:
        return getattr(app.state, "supplier_limits", None)

    def money_totals_of() -> Any:
        """The money totals Orto already keeps (the same file the assistants count into)."""
        guards = list(helper_guards.values())
        if switched is not None:
            guards += switched.guards()
        for g in guards:
            rules = g._card_rules
            if rules is not None and getattr(rules, "store", None) is not None:
                return rules.store
        return None

    def suppliers_data() -> dict[str, Any] | None:
        """The Suppliers page's data (blocking: run in a thread): the trusted payees with
        their limits, waiting raises, totals and last use. None: the payee list is damaged."""
        store = payees_of()
        if store is None:
            return None
        view = store.overview()
        limits_store, limits, damaged = suppliers_of(), {}, False
        if limits_store is None:
            damaged = False
        else:
            try:
                limits = limits_store.overview()
            except ValueError:
                damaged = True
        totals_store = money_totals_of()
        for item in view["trusted"] + view["pending"]:
            mine = limits.get(item["payee_id"]) or {}
            item["limits"] = mine.get("limits")
            if item in view["trusted"]:  # a raise of the limits that waits 24 hours
                item["pending"] = mine.get("pending")
            item["totals"], item["last"] = {}, None
            if totals_store is not None:
                try:
                    key = SUPPLIER_KEY + item["payee_id"]
                    item["totals"] = totals_store.key_totals(key)
                    item["last"] = totals_store.last_day(key)
                except Exception as exc:  # noqa: BLE001 (the page shows no totals)
                    LOGGER.error(
                        "Dashboard: supplier totals not read", error_type=type(exc).__name__
                    )
        view["limits_damaged"] = damaged
        return view

    async def payees_view() -> dict[str, Any] | None:
        store = payees_of()
        if store is None:
            return None
        try:
            return await asyncio.to_thread(store.overview)
        except ValueError:
            LOGGER.error("Dashboard: the trusted payee store cannot be read")
            return None

    async def suppliers_reply(csrf: str, message=None, code: int = 200) -> HTMLResponse:
        view = None
        if payees_of() is not None:
            try:
                view = await asyncio.to_thread(suppliers_data)
            except ValueError:
                LOGGER.error("Dashboard: the trusted payee store cannot be read")
        if view is None:
            return html_sg(
                shell("Suppliers", "suppliers", csrf,
                      '<p class="muted">The supplier list is not available.</p>', message),
                503,
            )  # fmt: skip
        return html_sg(render_suppliers(csrf, view, message), code)

    def live() -> bool:
        """Is the Suppliers tab live? (Coming soon in Release 1: see SUPPLIERS_LIVE.)"""
        return supplier_mod.SUPPLIERS_LIVE

    def sup_back() -> str:
        """Where the payee choices lead back to: the Suppliers page, else Trusted payees."""
        return PATH + ("/suppliers" if live() else "/payees")

    def not_live() -> Response:
        return Response(status_code=404, headers=HEADERS)

    async def payees_reply(csrf: str, message=None, code: int = 200) -> HTMLResponse:
        if live():
            return await suppliers_reply(csrf, message, code)
        view = await payees_view()
        if view is None:
            return html_sg(
                shell("Trusted payees", "payees", csrf,
                      '<p class="muted">The payee list is not available.</p>', message),
                503,
            )  # fmt: skip
        return html_sg(render_payees(csrf, view, message), code)

    @app.get(PATH + "/suppliers", include_in_schema=False)
    async def suppliers_page(request: Request, done: str = ""):
        if not live():
            return not_live()
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        return await suppliers_reply(csrf, DONE.get(done))

    @app.get(PATH + "/payees", include_in_schema=False)
    async def payees_page(request: Request, done: str = ""):
        """Trusted payees (live: the old address of the Suppliers page)."""
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        if live():
            return go(PATH + "/suppliers", done if done in DONE else "")
        return await payees_reply(csrf, DONE.get(done))

    @app.post(PATH + "/payees/add", include_in_schema=False)
    async def payees_add(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        store = payees_of()
        if store is None:
            return go(sup_back(), "gone")
        try:  # the account is sealed for the "Are you sure?" step: never kept plain
            if await asyncio.to_thread(store.find_account, form.get("account", "")) is not None:
                raise PayeeError(USED_TEXT)  # active or waiting: remove it first
            sealed, shown = await asyncio.to_thread(
                store.seal_request, form.get("account", ""), form.get("name", "")
            )
        except PayeeError as exc:
            return await payees_reply(form["csrf"], ("bad", str(exc)), 400)
        except ValueError:
            return await payees_reply(form["csrf"], None)
        items = [f"Account: {shown['account']}."]
        if shown["name"]:
            items.append(f"Supplier: {shown['name']}.")
        items.append(
            "Payments to it no longer wait because of the payee after 24 hours (money limits "
            "still apply). You can cancel until then."
        )
        token = accounts.ask(sid, "payee_add", sealed)
        return html(
            render_confirm(
                form["csrf"],
                token,
                f"Trust the payee {shown['account']}?",
                items,
                "Yes, trust this payee",
                "yes",
                back=sup_back(),
                **ask_kwargs("pin_code"),
            )  # fmt: skip
        )

    async def payee_ask(request: Request, action: str) -> Response:
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        view = await payees_view()
        where = "trusted" if action == "payee_remove" else "pending"
        found = [p for p in (view or {where: []})[where] if p["payee_id"] == form.get("payee_id")]
        if not found:
            return go(sup_back(), "gone")
        item = found[0]
        name = ", ".join(item["account"]) + (f" ({item['name']})" if item["name"] else "")
        token = accounts.ask(sid, action, item["payee_id"])
        if action == "payee_remove":
            question, effect = (
                f"Remove the payee {name}?",
                ("Payments to it wait for your Yes again, at once."),
            )
            button = "Yes, remove it"
        else:
            question, effect = (
                f"Cancel trusting the payee {name}?",
                ("Nothing changes: payments to it keep waiting for your Yes."),
            )
            button = "Yes, cancel it"
        return html(
            render_confirm(
                form["csrf"], token, question, [effect], button, "no", back=sup_back()
            )  # fmt: skip
        )

    @app.post(PATH + "/payees/remove", include_in_schema=False)
    async def payees_remove(request: Request):
        return await payee_ask(request, "payee_remove")

    @app.post(PATH + "/payees/cancel", include_in_schema=False)
    async def payees_cancel(request: Request):
        return await payee_ask(request, "payee_cancel")

    # ---- suppliers: name and note, limits (lower at once, higher after 24 hours) ----

    async def supplier_of(form: dict[str, str]) -> dict[str, Any] | None:
        """The trusted supplier the form names (with its limits), or None."""
        view = None
        try:
            view = await asyncio.to_thread(suppliers_data)
        except ValueError:
            LOGGER.error("Dashboard: the trusted payee store cannot be read")
        found = [i for i in (view or {"trusted": []})["trusted"]
                 if i["payee_id"] == form.get("payee_id")]  # fmt: skip
        if not found:
            return None
        found[0]["limits_damaged"] = bool(view["limits_damaged"])
        return found[0]

    @app.post(PATH + "/suppliers/details", include_in_schema=False)
    async def suppliers_details(request: Request):
        if not live():
            return not_live()
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        item = await supplier_of(form)
        if item is None:
            return go(PATH + "/suppliers", "gone")
        name, note = " ".join(form.get("name", "").split()), " ".join(form.get("note", "").split())
        if len(name) > 120 or len(note) > 200 or not (name + note).isprintable():
            return await suppliers_reply(
                form["csrf"],
                ("bad", "The name can have at most 120 characters and the note at most 200."),
                400,
            )
        if name == item["name"] and note == item.get("note", ""):
            return go(PATH + "/suppliers", "nothing")
        target = json.dumps({"id": item["payee_id"], "name": name, "note": note}, sort_keys=True)
        token = accounts.ask(sid, "supplier_details", target)
        lines = [f"Supplier: {item['wide'][0] if item['wide'] else '****'}.",
                 f"Name: {name or '(none)'}.", f"Note: {note or '(none)'}."]  # fmt: skip
        return html(
            render_confirm(
                form["csrf"],
                token,
                "Save the name and the note of this supplier?",
                lines,
                "Yes, save",
                "yes",
                back=PATH + "/suppliers",
                **ask_kwargs("lower"),
            )  # fmt: skip
        )

    @app.post(PATH + "/suppliers/limits", include_in_schema=False)
    async def suppliers_limits(request: Request):
        if not live():
            return not_live()
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        item = await supplier_of(form)
        limits_store = suppliers_of()
        if item is None or limits_store is None or item["limits_damaged"]:
            return go(PATH + "/suppliers", "gone")
        currency = (form.get("currency") or "").strip().upper()
        values = {f: parse_amount(form.get(f, "")) for f in ("each", "day", "month")}
        if not _CURRENCY.fullmatch(currency) or "bad" in values.values():
            return go(PATH + "/suppliers", "badamount")
        kind = await asyncio.to_thread(
            limits_store.classify,
            item["payee_id"],
            currency,
            values["each"],
            values["day"],
            values["month"],
        )
        if kind == "same":
            return go(PATH + "/suppliers", "nothing")
        old = item.get("limits")
        lines = []
        for field, label in (("each", "Each payment"), ("day", "Per day"), ("month", "Per month")):
            was = _sup_money((old or {}).get(field), (old or {}).get("cur", currency))
            now = _sup_money(values[field], currency)
            if was != now:
                lines.append(f"{label}: {was} -> {now}")
        lower = kind == "lower"
        lines.append(
            "The lower limits apply now."
            if lower
            else "This starts after 24 hours. Until then the old limits apply. You can cancel until then."
        )
        target = json.dumps({"id": item["payee_id"], "cur": currency, "lower": lower, **values},
                            sort_keys=True)  # fmt: skip
        token = accounts.ask(sid, "supplier_limits", target)
        return html(
            render_confirm(
                form["csrf"],
                token,
                "Save the limits of this supplier?",
                lines,
                "Yes, save these limits",
                "yes",
                back=PATH + "/suppliers",
                **ask_kwargs("lower" if lower else "pin_code"),
            )  # fmt: skip
        )

    @app.post(PATH + "/suppliers/cancel-raise", include_in_schema=False)
    async def suppliers_cancel_raise(request: Request):
        if not live():
            return not_live()
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        limits_store = suppliers_of()
        try:
            waiting = limits_store.overview() if limits_store is not None else {}
        except ValueError:
            waiting = {}
        rid = form.get("raise_id")
        if not any((v.get("pending") or {}).get("raise_id") == rid for v in waiting.values()):
            return go(PATH + "/suppliers", "gone")
        token = accounts.ask(sid, "supplier_cancel", rid)
        return html(
            render_confirm(
                form["csrf"],
                token,
                "Cancel the higher limits of this supplier?",
                ["Nothing changes: the old limits stay."],
                "Yes, cancel them",
                "no",
                back=PATH + "/suppliers",
            )  # fmt: skip
        )

    # ---- the suggestions under the Add boxes (one small script, matches only) ----

    SUGGEST_KINDS = ("words", "recipients", "websites", "payees")
    suggest_times: dict[str, list[float]] = {}

    def _script(js: str) -> Response:
        headers = dict(HEADERS)
        headers["Content-Security-Policy"] = "default-src 'none'"
        headers["Cache-Control"] = "no-cache"
        return Response(js, media_type="text/javascript", headers=headers)

    @app.get(SHOWPW_JS_PATH, include_in_schema=False)
    async def showpw_script():
        return _script(web_app.SHOWPW_JS)

    @app.get(SUGGEST_JS_PATH, include_in_schema=False)
    async def suggest_script():
        return _script(web_app.SUGGEST_JS)

    def suggest_json(items: list, code: int = 200) -> Response:
        return Response(
            json.dumps({"items": items}),
            status_code=code,
            media_type="application/json",
            headers=HEADERS,
        )

    @app.get(PATH + "/suggest", include_in_schema=False)
    async def suggest(request: Request, kind: str = "", q: str = "", part: str = ""):
        if not same_site(request, secure_cfg):
            return suggest_json([], 403)
        sid = sid_of(request)
        if await asyncio.to_thread(accounts.stage, sid) != "full":
            return suggest_json([], 401)
        now = time.time()  # at most 60 asks a minute per login
        times = [t for t in suggest_times.get(sid or "", []) if now - t < 60]
        if len(times) >= 60:
            suggest_times[sid or ""] = times
            return suggest_json([], 429)
        times.append(now)
        suggest_times[sid or ""] = times
        if len(suggest_times) > 1000:
            suggest_times.clear()
        typed = " ".join(q.split())
        if (
            kind not in SUGGEST_KINDS
            or not 1 <= len(typed) <= SUGGEST_MAX_Q
            or part not in ("", "name")
        ):
            return suggest_json([], 400)
        store = {"words": words_of, "recipients": recipients_of, "websites": sites_of,
                 "payees": payees_of}[kind]()  # fmt: skip
        if store is None:
            return suggest_json([])
        try:
            if kind == "payees":
                items = await asyncio.to_thread(store.suggest, typed, part == "name")
            else:
                items = await asyncio.to_thread(store.suggest, typed)
        except (ValueError, AttributeError):
            return suggest_json([])
        return suggest_json(items[:5])

    @app.post(PATH + "/waiting/payee", include_in_schema=False)
    async def waiting_payee(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        aid = form.get("approval_id")
        items = await asyncio.to_thread(approvals.pending) if approvals else []
        found = [i for i in items if i["approval_id"] == aid]
        payee = (await asyncio.to_thread(payees_by_id, found)).get(aid) if found else None
        if payee is None or not payee["can_trust"]:
            return go(PATH + "/waiting", "gone")
        shown = ", ".join(payee["accounts"])
        items_shown = [f"Account: {shown}."]
        if payee["name"]:
            items_shown.append(f"Supplier: {payee['name']}.")
        items_shown += [
            "It is trusted after 24 hours. You can cancel until then on the Payees page.",
            "This payment itself still waits for your Yes or No.",
        ]
        token = accounts.ask(sid, "payee_trust", aid)
        return html(
            render_confirm(
                form["csrf"],
                token,
                f"Always trust the payee {shown}?",
                items_shown,
                "Yes, always trust it",
                "yes",
                back=PATH + "/waiting",
                **ask_kwargs("pin_code"),
            )  # fmt: skip
        )

    # ---- trusted recipients: the page and "Always trust this address" ----

    def recipients_of() -> Any:
        return getattr(app.state, "trusted_recipients", None)

    def recipients_by_id(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """The messages among these waiting approvals that wait for an unknown address."""
        store = recipients_of()
        if store is None:
            return {}
        try:
            switches = switches_of()
            if switches is not None and switches.is_off("recipients"):
                return {}  # switched off: no "Always trust this address"
            wanted = {i["approval_id"] for i in items}
            return {h["approval_id"]: h for h in store.held() if h["approval_id"] in wanted}
        except ValueError:  # a damaged store: no "Always trust" is offered
            LOGGER.error("Dashboard: the trusted recipient store cannot be read")
            return {}

    async def recipients_reply(csrf: str, message=None, code: int = 200) -> HTMLResponse:
        store = recipients_of()
        if "recipients" in await off_products():
            return html(shell("Trusted recipients", "recipients", csrf,
                              _off_notice("Trusted recipients"), message))  # fmt: skip
        view = None
        if store is not None:
            try:
                view = await asyncio.to_thread(store.overview)
            except ValueError:
                LOGGER.error("Dashboard: the trusted recipient store cannot be read")
        if view is None:
            return html(
                shell("Trusted recipients", "recipients", csrf,
                      _warning(RECIPIENTS_DAMAGED), message),
                503,
            )  # fmt: skip
        return html_sg(render_recipients(csrf, view, message), code)

    @app.get(PATH + "/recipients", include_in_schema=False)
    async def recipients_page(request: Request, done: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        return await recipients_reply(csrf, DONE.get(done))

    @app.post(PATH + "/recipients/add", include_in_schema=False)
    async def recipients_add(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        store = recipients_of()
        if store is None:
            return go(PATH + "/recipients", "gone")
        try:  # the address is sealed for the "Are you sure?" step: never kept plain
            if await asyncio.to_thread(store.is_used, form.get("address", "")):
                raise RecipientError(USED_TEXT)
            sealed, shown = await asyncio.to_thread(store.seal_request, form.get("address", ""))
        except RecipientError as exc:
            return await recipients_reply(form["csrf"], ("bad", str(exc)), 400)
        except ValueError:
            return await recipients_reply(form["csrf"], None)
        items = [
            f"Address: {shown}.",
            "Messages to it no longer wait for your Yes after 24 hours. A message with a "
            "card number, ID number, bank account number or warning word still waits. You can cancel until then.",
        ]
        token = accounts.ask(sid, "recipient_add", sealed)
        return html(
            render_confirm(
                form["csrf"],
                token,
                f"Trust the address {shown}?",
                items,
                "Yes, trust this address",
                "yes",
                back=PATH + "/recipients",
                **ask_kwargs("pin_code"),
            )  # fmt: skip
        )

    async def recipient_ask(request: Request, action: str) -> Response:
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        store = recipients_of()
        try:
            view = await asyncio.to_thread(store.overview) if store is not None else None
        except ValueError:
            view = None
        where = "trusted" if action == "recipient_remove" else "pending"
        found = [
            r for r in (view or {where: []})[where]
            if r["recipient_id"] == form.get("recipient_id")
        ]  # fmt: skip
        if not found:
            return go(PATH + "/recipients", "gone")
        item = found[0]
        token = accounts.ask(sid, action, item["recipient_id"])
        if action == "recipient_remove":
            question, effect = (
                f"Remove the address {item['address']}?",
                ("Messages to it wait for your Yes again, at once."),
            )
            button = "Yes, remove it"
        else:
            question, effect = (
                f"Cancel trusting the address {item['address']}?",
                ("Nothing changes: messages to it keep waiting for your Yes."),
            )
            button = "Yes, cancel it"
        return html(
            render_confirm(
                form["csrf"], token, question, [effect], button, "no", back=PATH + "/recipients"
            )  # fmt: skip
        )

    @app.post(PATH + "/recipients/remove", include_in_schema=False)
    async def recipients_remove(request: Request):
        return await recipient_ask(request, "recipient_remove")

    @app.post(PATH + "/recipients/cancel", include_in_schema=False)
    async def recipients_cancel(request: Request):
        return await recipient_ask(request, "recipient_cancel")

    # ---- the warning words: the page, add, switch off (24 hours), on, cancel, delete (dashboard only) ----

    def words_of() -> Any:
        return getattr(app.state, "warning_words", None)

    async def words_reply(csrf: str, message=None, code: int = 200) -> HTMLResponse:
        store = words_of()
        if "words" in await off_products():
            return html(shell("Warning words", "words", csrf,
                              _off_notice("Warning words"), message))  # fmt: skip
        view = None
        if store is not None:
            try:
                view = await asyncio.to_thread(store.overview)
            except ValueError:
                LOGGER.error("Dashboard: the warning words store cannot be read")
        return html_sg(render_words(csrf, view, message), code if view is not None else 503)

    @app.get(PATH + "/words", include_in_schema=False)
    async def words_page(request: Request, done: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        return await words_reply(csrf, DONE.get(done))

    @app.post(PATH + "/words/add", include_in_schema=False)
    async def words_add(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        store = words_of()
        if store is None:
            return go(PATH + "/words", "gone")
        try:  # stricter: works at once
            await asyncio.to_thread(store.add, form.get("word", ""))
        except WordError as exc:
            return await words_reply(form["csrf"], ("bad", str(exc)), 400)
        except ValueError:
            return await words_reply(form["csrf"], None)
        return go(PATH + "/words", "word_added")

    @app.post(PATH + "/words/off", include_in_schema=False)
    async def words_off(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        store = words_of()
        try:
            view = await asyncio.to_thread(store.overview) if store is not None else None
        except ValueError:
            view = None
        word = form.get("word")
        found = [i for i in (view or {"words": []})["words"] if i["word"] == word]
        if not found or not found[0]["on"] or found[0]["seconds_left"] is not None:
            return go(PATH + "/words", "word_nothing")
        token = accounts.ask(sid, "word_remove", found[0]["word"])
        items = [
            f"Word: {found[0]['word']}.",
            "It keeps warning for 24 hours. After that a message with it no longer waits for "
            "your Yes. You can cancel until then.",
        ]
        return html(
            render_confirm(
                form["csrf"],
                token,
                f'Switch off the warning word "{found[0]["word"]}"?',
                items,
                "Yes, switch it off",
                "no",
                back=PATH + "/words",
                **ask_kwargs("pin_code"),
            )  # fmt: skip
        )

    async def words_simple(request: Request, what: str) -> Response:
        """Switch a word on / delete a word that is off: both at once, no confirm page (the
        store refuses a delete of a word that is On)."""
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        store = words_of()
        try:
            if store is None:
                raise WordError("none")
            await asyncio.to_thread(
                getattr(store, "turn_on" if what == "on" else "delete"), form.get("word")
            )
        except (WordError, ValueError):
            return go(PATH + "/words", "word_nothing")
        return go(PATH + "/words", "word_on" if what == "on" else "word_deleted")

    @app.post(PATH + "/words/on", include_in_schema=False)
    async def words_on(request: Request):
        return await words_simple(request, "on")

    @app.post(PATH + "/words/delete", include_in_schema=False)
    async def words_delete(request: Request):
        return await words_simple(request, "delete")

    @app.post(PATH + "/words/cancel", include_in_schema=False)
    async def words_cancel(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        store = words_of()
        try:
            if store is None:
                raise WordError("none")
            await asyncio.to_thread(store.cancel, form.get("word"))
        except (WordError, ValueError):
            return go(PATH + "/words", "word_nothing")
        return go(PATH + "/words", "word_cancelled")

    # ---- the products: On/Off (dashboard only, no JSON route, no admin key) ----

    def switches_of() -> Any:
        return getattr(app.state, "check_switches", None)

    async def products_view() -> list[dict[str, Any]] | None:
        """The Products page's data; None = the settings cannot be read (all stay on)."""
        store = switches_of()
        if store is None:
            return None
        try:
            return await asyncio.to_thread(store.overview)
        except ValueError:
            LOGGER.error("Dashboard: the check switches store cannot be read")
            return None

    @app.get(PATH + "/products", include_in_schema=False)
    async def products_page(request: Request, done: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        damaged = False
        store = recipients_of()
        if store is not None:
            try:
                await asyncio.to_thread(store.overview)
            except ValueError:
                damaged = True
        return html(render_products(csrf, await products_view(), DONE.get(done), damaged))

    async def check_change(request: Request, what: str) -> Response:
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        back = PATH + "/products"
        store = switches_of()
        name = form.get("check")
        try:
            if store is None:
                raise CheckSwitchError("none")
            if what == "off":  # looser: the "Are you sure?" page, then 24 hours
                found = [i for i in await asyncio.to_thread(store.overview) if i["name"] == name]
                if not found or found[0]["off"] or found[0]["seconds_left"] is not None:
                    raise CheckSwitchError("none")
                token = accounts.ask(sid, "check_off", name)
                if found[0]["immediate"]:  # stricter: PIN + code, then at once
                    items = [
                        f"Product: {found[0]['title']}.",
                        "Orto becomes stricter: a message to any address other than the "
                        "customer's own waits for your Yes, as if the list were empty. This "
                        "works at once. You can switch it on again at any time.",
                    ]
                else:
                    items = [
                        f"Product: {found[0]['title']}.",
                        "It keeps running for 24 hours. After that it stops until you switch "
                        "it on again. You can cancel until then.",
                    ]
                return html(
                    render_confirm(
                        form["csrf"],
                        token,
                        f"Switch off {found[0]['title']}?",
                        items,
                        "Yes, switch it off",
                        "no",
                        back=back,
                        **ask_kwargs("pin_code"),
                    )  # fmt: skip
                )
            if what == "on":  # stricter: at once
                await asyncio.to_thread(store.turn_on, name)
                return go(back, "check_on")
            await asyncio.to_thread(store.cancel, name)
            return go(back, "check_cancelled")
        except (CheckSwitchError, ValueError):
            return go(back, "check_nothing")

    @app.post(PATH + "/products/on", include_in_schema=False)
    async def products_on(request: Request):
        return await check_change(request, "on")

    @app.post(PATH + "/products/off", include_in_schema=False)
    async def products_off(request: Request):
        return await check_change(request, "off")

    @app.post(PATH + "/products/cancel", include_in_schema=False)
    async def products_cancel(request: Request):
        return await check_change(request, "cancel")

    @app.post(PATH + "/waiting/recipient", include_in_schema=False)
    async def waiting_recipient(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        aid = form.get("approval_id")
        items = await asyncio.to_thread(approvals.pending) if approvals else []
        found = [i for i in items if i["approval_id"] == aid]
        held = (await asyncio.to_thread(recipients_by_id, found)).get(aid) if found else None
        if held is None:
            return go(PATH + "/waiting", "gone")
        shown = ", ".join(held["addresses"])
        items_shown = [
            f"Address: {shown}.",
            "It is trusted after 24 hours. You can cancel until then on the Trusted "
            "recipients page.",
            "A message with a card number, ID number, bank account number or warning word still waits for your Yes.",
            "This message itself still waits for your Yes or No.",
        ]
        token = accounts.ask(sid, "recipient_trust", aid)
        return html(
            render_confirm(
                form["csrf"],
                token,
                f"Always trust the address {shown}?",
                items_shown,
                "Yes, always trust it",
                "yes",
                back=PATH + "/waiting",
                **ask_kwargs("pin_code"),
            )  # fmt: skip
        )

    @app.get(PATH + "/reports", include_in_schema=False)
    async def reports_page(request: Request, done: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        last_monthly = None
        if audit is not None:
            last_monthly = await asyncio.to_thread(proof.previous_monthly, audit)
        first_of_month = date.today().replace(day=1)
        last_day = first_of_month - timedelta(days=1)
        response = html(
            render_reports(
                csrf,
                report_warning(),
                last_monthly,
                last_day.replace(day=1).isoformat(),
                last_day.isoformat(),
                DONE.get(done),
            )  # fmt: skip
        )
        response.background = BackgroundTask(run_monthly)
        return response

    @app.post(PATH + "/reports/make", include_in_schema=False)
    async def reports_make(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        if audit is None:
            return go(PATH + "/reports", "nolog")
        first, last = form.get("first", ""), form.get("last", "")
        try:
            proof.check_period(first, last)
        except proof.ProofError as exc:
            return html(
                render_reports(
                    form["csrf"], report_warning(), None, first[:10], last[:10], ("bad", str(exc))
                ),
                400,
            )  # fmt: skip
        token = accounts.ask(sid, "report", json.dumps({"first": first, "last": last}))
        return html(
            render_confirm(
                form["csrf"],
                token,
                f"Make a sealed proof report for {first} to {last} (UTC)?",
                [
                    "Counts per assistant: allowed, blocked, needed you",
                    "The most common block reasons",
                    "Whether the logbook chain checks out",
                    "No message or customer text is in it",
                    "Making it is written in the logbook",
                ],
                "Yes, make the report",
                back=PATH + "/reports",
            )  # fmt: skip
        )

    @app.post(PATH + "/receipt", include_in_schema=False)
    async def receipt_ask(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        if audit is None:
            return go(PATH + "/logbook", "nolog")
        seq = form.get("seq", "")
        ok_seq = seq.isascii() and seq.isdigit() and len(seq) <= 15
        rec = await asyncio.to_thread(audit.record, int(seq)) if ok_seq else None
        if rec is None:
            return go(PATH + "/logbook", "gone")
        word, _colour = status_word(rec)
        token = accounts.ask(sid, "receipt", str(rec["seq"]))
        return html(
            render_confirm(
                form["csrf"],
                token,
                f"Make a sealed receipt for logbook decision number {rec['seq']} "
                f"({when(rec['ts'])}, {word})?",
                [
                    "It shows when, which check, the verdict, the rule and Orto's reason",
                    "No message or customer text is in it",
                    "Making it is written in the logbook",
                ],
                "Yes, make the receipt",
                back=PATH + "/logbook",
            )  # fmt: skip
        )

    @app.post(PATH + "/reports/download", include_in_schema=False)
    async def reports_download(request: Request):
        sid, form = await post_ok(request, big=True)
        if sid is None:
            return again(request)
        fmt = form.get("format")
        try:
            doc = json.loads(form.get("sealed", ""))
        except ValueError:
            doc = None
        if (
            audit is None
            or fmt not in ("html", "json")
            or not proof.seal_ok(audit.proof_key(), doc)
        ):
            LOGGER.warning("Dashboard: a download of a report that Orto did not seal was refused")
            return html(login_html(("bad", DONE["badreport"][1])), 400)
        name = "receipt" if doc.get("kind") == proof.KIND_RECEIPT else "proof-report"
        body = proof.render_html(doc) if fmt == "html" else proof.to_json(doc)
        headers = dict(HEADERS)
        headers["Content-Disposition"] = (
            f'attachment; filename="orto-{name}-{doc["seal"][:12]}.{fmt}"'
        )
        media = "text/html; charset=utf-8" if fmt == "html" else "application/json"
        return Response(body.encode("utf-8"), media_type=media, headers=headers)

    @app.get(PATH + "/settings", include_in_schema=False)
    async def settings_page(request: Request, done: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        return html(
            render_settings(
                csrf,
                accounts.email() or "",
                accounts.backup_codes_left(),
                DONE.get(done),
                await asyncio.to_thread(alerts.store.devices) if alerts is not None else None,
                await who_of(),
            )  # fmt: skip
        )

    @app.get(PATH + "/settings/pin", include_in_schema=False)
    async def pin_page(request: Request, done: str = ""):
        sid, csrf = await full(request)
        if sid is None:
            return go(PATH)
        devices = await asyncio.to_thread(accounts.remembered_devices, remember_of(request))
        return html(render_pin(csrf, accounts.has_pin(), devices, DONE.get(done)))

    @app.post(PATH + "/settings/devices/remove", include_in_schema=False)
    async def device_remove(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        pub = form.get("device", "")
        found = [d for d in await asyncio.to_thread(accounts.remembered_devices) if d["pub"] == pub]
        if not found:
            return go(PATH + "/settings/pin", "gone")
        token = accounts.ask(sid, "device_remove", pub)
        question = f"Stop remembering this device: {found[0]['label']}?"
        return html(
            render_confirm(
                form["csrf"],
                token,
                question,
                ["It needs your password and a code to log in again."],
                "Yes, forget it",
                "no",
                back=PATH + "/settings/pin",
            )  # fmt: skip
        )

    SETTINGS = {
        "pin": (
            "Save a new Orto PIN? Every remembered device must log in with the password and a "
            "code again.", "Yes, save my PIN", False,
        ),
        "password": ("Change your dashboard password?", "Yes, change my password", True),
        "backup-codes": (
            "Make 10 new backup codes? The old ones stop working.", "Yes, make new codes", False,
        ),
        "authenticator": (
            "Move your login codes to a new authenticator app?", "Yes, set up a new app", False,
        ),
        "logout-others": ("Log out every other login to this dashboard?", "Yes, log them out",
                          False),
        "alerts": (
            "Turn on alerts on this device? Orto sends short alerts with no customer data, links "
            "or amounts.", "Yes, continue", False,
        ),
    }  # fmt: skip

    @app.post(PATH + "/settings/{choice}", include_in_schema=False)
    async def settings_choice(choice: str, request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        if choice not in SETTINGS or (choice == "alerts" and alerts is None):
            return go(PATH + "/settings")
        question, button, new_pw = SETTINGS[choice]
        token = accounts.ask(sid, "settings", choice)
        if choice == "alerts":  # PIN + code when a PIN is set, else password + code
            asks = ask_kwargs("pin_code")
        else:
            asks = {"ask_password": choice != "logout-others"}
        return html(
            render_confirm(
                form["csrf"],
                token,
                question,
                [],
                button,
                **asks,
                new_password=new_pw,
                back=PATH + ("/settings/pin" if choice == "pin" else "/settings"),
                new_pin=choice == "pin",
            )  # fmt: skip
        )

    @app.post(PATH + "/alerts/remove", include_in_schema=False)
    async def alerts_remove(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        device = form.get("device", "")
        found = (
            [d for d in await asyncio.to_thread(alerts.store.devices) if d["id"] == device]
            if alerts is not None
            else []
        )
        if not found:
            return go(PATH + "/settings", "gone")
        token = accounts.ask(sid, "alerts_remove", device)
        question = f"Stop alerts on this device: {found[0]['label'] or 'Device'}?"
        return html(
            render_confirm(
                form["csrf"], token, question, [], "Yes, stop alerts", "no", back=PATH + "/settings"
            )  # fmt: skip
        )

    @app.post(PATH + "/alerts/add", include_in_schema=False)
    async def alerts_add(request: Request):
        """Called by alerts-worker.js on the "Alerts on this device" page (one-time token
        from password + code + "Are you sure?"). Plain text answers, shown on that page."""

        def text(words: str, code: int = 200) -> Response:
            return Response(words, status_code=code, media_type="text/plain", headers=HEADERS)

        sid, form = await post_ok(request)
        if sid is None or alerts is None:
            return text("Please log in again and start from Settings.", 403)
        found = await asyncio.to_thread(accounts.take, sid, form.get("confirm"))
        if found != ("alerts_add", ""):
            return text(
                "This page has expired. Start again from Settings. Nothing was changed.", 400
            )
        label = web_app.device_label(request.headers.get("user-agent"))
        try:
            device = await asyncio.to_thread(
                alerts.store.add, form.get("endpoint"), form.get("p256dh"), form.get("auth"), label
            )
        except AlertError as exc:
            return text(f"{exc} Nothing was changed.", 400)
        alerts.notify("test", device=device)
        return text("Alerts are on for this device. A test alert is on its way.")

    @app.post(PATH + "/settings/authenticator/finish", include_in_schema=False)
    async def authenticator_finish(request: Request):
        sid, form = await post_ok(request)
        if sid is None:
            return again(request)
        back = PATH + "/settings"
        found = await asyncio.to_thread(accounts.peek, sid, form.get("confirm"))
        if found is None or found[0] != "authenticator_finish":
            return go(back, "gone")
        bucket = accounts.login_bucket(sid)
        if not await asyncio.to_thread(accounts.try_start, bucket):
            return go(back, "wait")  # the token is left alone
        if await asyncio.to_thread(accounts.take, sid, form.get("confirm")) is None:
            return go(back, "gone")
        if await asyncio.to_thread(accounts.finish_new_authenticator, sid, form.get("code")):
            accounts.succeeded(bucket)
            return go(back, "authenticator")
        token = accounts.ask(sid, "authenticator_finish", "")
        text = "That code did not work. Check the time on your phone and try again."
        return html(render_new_app_again(form["csrf"], token, ("bad", text)), 400)

    # ---- every choice ends here: "Are you sure?" -> Yes ----

    @app.post(PATH + "/confirm", include_in_schema=False)
    async def confirm(request: Request):
        sid, form = await post_ok(request, big=True)
        if sid is None:
            return again(request)
        found = await asyncio.to_thread(accounts.peek, sid, form.get("confirm"))
        if found is None:  # used, expired, another login's, or made up
            return go(PATH, "gone")
        action, target = found
        bucket = accounts.login_bucket(sid)  # only this login's own wrong tries count
        asks_password = (
            action
            in (
                "link_trust",
                "site_trust",
                "site_unblock",
                "payee_add",
                "payee_trust",
                "recipient_add",
                "recipient_trust",
                "check_off",
                "word_remove",
            )
            + SUPPLIER_ACTIONS
        )
        if action in ("switch_on", "switch_token"):
            if not await asyncio.to_thread(accounts.try_start, bucket):
                return go(PATH + "/assistants", "wait")
        elif action == "card_setting":
            if not await asyncio.to_thread(accounts.try_start, bucket):
                helper = json.loads(target)["helper"]
                return go(f"{PATH}/assistants/{quote(helper, safe='')}/settings", "wait")
        elif (
            action == "limits"
            or asks_password
            or action in ("approve", "link_once")
            or (action == "settings" and target != "logout-others")
        ):
            if not await asyncio.to_thread(accounts.try_start, bucket):
                # "please wait", and the "Are you sure?" token stays usable
                if asks_password or action in ("approve", "link_once"):
                    back = "/websites" if action.startswith("site_") else "/waiting"
                    back = (
                        ("/suppliers" if live() else "/payees") if action == "payee_add" else back
                    )
                    back = "/suppliers" if action in SUPPLIER_ACTIONS else back
                    back = "/recipients" if action == "recipient_add" else back
                    back = "/products" if action == "check_off" else back
                    back = "/words" if action == "word_remove" else back
                    return go(PATH + back, "wait")
                if action == "limits":
                    helper = json.loads(target)["helper"]
                    return go(f"{PATH}/assistants/{quote(helper, safe='')}/money", "wait")
                return go(PATH + "/settings", "wait")
        taken = await asyncio.to_thread(accounts.take, sid, form.get("confirm"))
        if taken is None:
            return go(PATH, "gone")
        action, target = taken

        async def credentials_ok() -> bool:
            """Password + current code (the try was counted above)."""
            ok = await asyncio.to_thread(
                accounts.verify_again, form.get("password"), form.get("code")
            )
            if ok:
                accounts.succeeded(bucket)
            return ok

        def again_page(back: str, text: str, key: str = "badpin") -> Response:
            """A wrong PIN, password or code: the SAME "Are you sure?" page again, with a fresh
            single-use token (made the same way as the first), and the reason. Without the
            saved page (e.g. a new password is being typed): back to the page with the text."""
            try:
                view = json.loads(_take_view(form.get("confirm")) or "")
                asks = {k: bool(view["a"].get(k)) for k in (
                    "ask_password", "ask_password_only", "ask_pin", "ask_code", "pin_hint"
                )}  # fmt: skip
                back_url = str(view["back"])
                if not (back_url == PATH or back_url.startswith(PATH + "/")):
                    back_url = PATH
                items = [str(i) for i in view["i"]]
                warns = [str(w) for w in view["w"]]
                question, button = str(view["q"]), str(view["b"])
                kind = "no" if view["k"] == "no" else "main"
            except (ValueError, KeyError, TypeError, AttributeError):
                return go(back, key)
            token = accounts.ask(sid, action, target)
            return html(
                render_confirm(
                    form["csrf"],
                    token,
                    question,
                    items,
                    button,
                    kind,
                    back=back_url,
                    warnings=warns,
                    message=("bad", text),
                    **asks,
                ),  # fmt: skip
                400,
            )

        async def checked(kind: str, back: str) -> Response | None:
            """None when the asked credentials are right, else the answer to send. kind
            "pin": the PIN; "pin_code": the PIN and a current code (a backup code may stand
            in for the code, never for the PIN). No PIN set: the password and a code. A wrong
            one shows the same "Are you sure?" page again (never fewer tries than before)."""
            if not await asyncio.to_thread(accounts.has_pin):
                if kind == "lower":  # review finding 18: the password alone (no code)
                    if await asyncio.to_thread(accounts.verify_password, form.get("password")):
                        accounts.succeeded(bucket)
                        return None
                    return again_page(
                        back, "That password was not right. Nothing was changed.", "badcode"
                    )
                return (
                    None if await credentials_ok() else again_page(back, WRONG_PW_CODE, "badcode")
                )
            result, left = await asyncio.to_thread(
                accounts.check_pin, sid, remember_of(request), form.get("pin")
            )
            if result == "locked":  # this login ends; the device (if remembered) is forgotten
                text = "Too many wrong PINs. Please log in with your password and a code."
                return clear_remember(clear_login(html(login_html(("bad", text)), 401)), request)
            if result != "ok":
                tries = f" {left} tries left." if result == "wrong" and left else ""
                return again_page(back, "That PIN was not right. Nothing was changed." + tries)
            if kind == "pin_code" and not await asyncio.to_thread(
                accounts.verify_code, form.get("code")
            ):
                return again_page(back, WRONG_CODE)
            accounts.succeeded(bucket)
            return None

        if action == "device_remove":
            removed = await asyncio.to_thread(accounts.forget_device, target)
            return go(PATH + "/settings/pin", "device_off" if removed else "gone")

        if action == "feedback_delete":
            store = profile_of()
            gone = store is not None and await asyncio.to_thread(store.delete_note, target)
            return go(PATH + "/feedback", "fb_deleted" if gone else "fb_gone")

        if action == "alerts_remove":
            removed = alerts is not None and await asyncio.to_thread(alerts.store.remove, target)
            return go(PATH + "/settings", "alerts_off" if removed else "gone")

        if action in ("approve", "deny"):
            if action == "approve":  # "No, block" is stricter: no PIN
                refused_answer = await checked("pin", PATH + "/waiting")
                if refused_answer is not None:
                    return refused_answer
            try:
                await asyncio.to_thread(approvals.answer, target, action == "approve")
            except ApprovalError as exc:
                if action == "approve":
                    return late_yes(target, exc)
                return go(PATH + "/waiting", "gone")
            return go(PATH + "/waiting", "yes" if action == "approve" else "no")

        if action == "link_once":
            items = await asyncio.to_thread(approvals.pending) if approvals else []
            found = [i for i in items if i["approval_id"] == target]
            if not found or target not in await asyncio.to_thread(held_by_id, found):
                return go(PATH + "/waiting", "gone")
            refused_answer = await checked("pin", PATH + "/waiting")
            if refused_answer is not None:
                return refused_answer
            try:
                await asyncio.to_thread(approvals.answer, target, True)
            except ApprovalError as exc:
                return late_yes(
                    target,
                    exc,
                    f"{readable_summary(found[0]['summary'])} ({found[0]['helper_id']})",
                )
            return go(PATH + "/waiting", "link_once")

        if action == "link_trust":
            data = json.loads(target)
            refused_answer = await checked("pin_code", PATH + "/waiting")
            if refused_answer is not None:
                return refused_answer
            items = await asyncio.to_thread(approvals.pending) if approvals else []
            found = [i for i in items if i["approval_id"] == data["id"]]
            held = (await asyncio.to_thread(held_by_id, found)).get(data["id"]) if found else None
            if held is None:
                return go(PATH + "/waiting", "gone")
            hosts = list(dict.fromkeys(held["on_blocked_list"] + held["hosts"]))
            if hosts != data["hosts"] or held["on_blocked_list"] != data["moves"]:
                return go(PATH + "/waiting", "link_changed")  # not what was shown
            store = sites_of()

            def trust_all() -> int:
                made = 0
                for host in hosts:
                    try:
                        store.trust(host, host in held["on_blocked_list"])
                    except SiteError:
                        continue
                    made += 1
                return made

            made = await asyncio.to_thread(trust_all)
            return go(PATH + "/waiting", "link_trust" if made else "link_nothing")

        if action in ("supplier_limits", "supplier_details", "supplier_cancel"):
            back = PATH + "/suppliers"
            if not live():
                return go(PATH, "gone")
            limits_store = suppliers_of()
            data = json.loads(target) if action != "supplier_cancel" else {}
            if action == "supplier_limits":
                if limits_store is None:
                    return go(back, "gone")
                refused_answer = await checked("lower" if data.get("lower") else "pin_code", back)
                if refused_answer is not None:
                    return refused_answer
                try:
                    result = await asyncio.to_thread(
                        limits_store.set_limits, data["id"], data["cur"], data["each"],
                        data["day"], data["month"], not data.get("lower"),
                    )  # fmt: skip
                except SupplierLimitError as exc:
                    return go(back, "supplier_changed" if str(exc) == "changed" else "supplier_bad")
                except ValueError:
                    return go(back, "gone")
                return go(
                    back,
                    {
                        "same": "nothing",
                        "now": "supplier_lowered",
                        "waits": "supplier_raise",
                        "mixed": "supplier_mixed",
                    }[result["status"]],
                )
            if action == "supplier_details":
                store = payees_of()
                if store is None:
                    return go(back, "gone")
                refused_answer = await checked("lower", back)
                if refused_answer is not None:
                    return refused_answer
                try:
                    await asyncio.to_thread(
                        store.set_details, data["id"], data["name"], data["note"]
                    )
                except PayeeError as exc:
                    return await suppliers_reply(form["csrf"], ("bad", str(exc)), 409)
                except ValueError:
                    return go(back, "gone")
                return go(back, "supplier_saved")
            try:  # supplier_cancel: stricter, no PIN
                await asyncio.to_thread(limits_store.cancel, target)
            except (SupplierLimitError, ValueError, AttributeError):
                return go(back, "gone")
            return go(back, "supplier_cancelled")

        if action in ("payee_add", "payee_trust", "payee_remove", "payee_cancel"):
            back = PATH + "/waiting" if action == "payee_trust" else sup_back()
            store = payees_of()
            if store is None:
                return go(back, "gone")
            if action in ("payee_add", "payee_trust"):
                refused_answer = await checked("pin_code", back)
                if refused_answer is not None:
                    return refused_answer
            try:
                if action == "payee_add":
                    await asyncio.to_thread(store.trust_sealed, target)
                elif action == "payee_trust":
                    items = await asyncio.to_thread(approvals.pending) if approvals else []
                    if target not in {i["approval_id"] for i in items}:
                        return go(back, "gone")
                    await asyncio.to_thread(store.trust_held, target)
                elif action == "payee_remove":
                    await asyncio.to_thread(store.remove, target)
                    limits_store = suppliers_of()
                    if limits_store is not None:  # its own limits go with it (best effort)
                        try:
                            await asyncio.to_thread(limits_store.forget, target)
                        except Exception as exc:  # noqa: BLE001 (ids are never reused)
                            LOGGER.error(
                                "Dashboard: supplier limits not removed",
                                error_type=type(exc).__name__,
                            )
                else:
                    await asyncio.to_thread(store.cancel, target)
            except PayeeError as exc:
                if action == "payee_trust":
                    return go(back, "payee_nothing")
                return await payees_reply(form["csrf"], ("bad", str(exc)), 409)
            except ValueError:
                return go(back, "gone")
            done = {
                "payee_add": "payee_wait",
                "payee_trust": "payee_wait",
                "payee_remove": "payee_removed",
                "payee_cancel": "payee_cancelled",
            }
            return go(back, done[action])  # fmt: skip

        if action == "word_remove":
            back = PATH + "/words"
            store = words_of()
            if store is None:
                return go(back, "gone")
            refused_answer = await checked("pin_code", back)
            if refused_answer is not None:
                return refused_answer
            try:
                await asyncio.to_thread(store.request_off, target)
            except (WordError, ValueError):
                return go(back, "word_nothing")
            return go(back, "word_wait")

        if action == "check_off":
            back = PATH + "/products"
            store = switches_of()
            if store is None:
                return go(back, "gone")
            refused_answer = await checked("pin_code", back)
            if refused_answer is not None:
                return refused_answer
            try:
                if target in IMMEDIATE_OFF:  # stricter: PIN + code done, works at once
                    await asyncio.to_thread(store.switch_off_now, target)
                    return go(back, "check_off_now")
                await asyncio.to_thread(store.request_off, target)
            except (CheckSwitchError, ValueError):
                return go(back, "check_nothing")
            return go(back, "check_wait")

        if action in ("recipient_add", "recipient_trust", "recipient_remove", "recipient_cancel"):
            back = PATH + ("/waiting" if action == "recipient_trust" else "/recipients")
            store = recipients_of()
            if store is None:
                return go(back, "gone")
            if action in ("recipient_add", "recipient_trust"):
                refused_answer = await checked("pin_code", back)
                if refused_answer is not None:
                    return refused_answer
            try:
                if action == "recipient_add":
                    await asyncio.to_thread(store.trust_sealed, target)
                elif action == "recipient_trust":
                    items = await asyncio.to_thread(approvals.pending) if approvals else []
                    if target not in {i["approval_id"] for i in items}:
                        return go(back, "gone")
                    await asyncio.to_thread(store.trust_held, target)
                elif action == "recipient_remove":
                    await asyncio.to_thread(store.remove, target)
                else:
                    await asyncio.to_thread(store.cancel, target)
            except RecipientError as exc:
                if action == "recipient_trust":
                    return go(back, "recipient_nothing")
                return await recipients_reply(form["csrf"], ("bad", str(exc)), 409)
            except ValueError:
                return go(back, "gone")
            done = {"recipient_add": "recipient_wait", "recipient_trust": "recipient_wait",
                    "recipient_remove": "recipient_removed",
                    "recipient_cancel": "recipient_cancelled"}  # fmt: skip
            return go(back, done[action])

        if action in ("site_trust", "site_unblock", "site_untrust", "site_block", "site_cancel"):
            back = PATH + "/websites"
            store = sites_of()
            if store is None:
                return go(back, "gone")
            if action in ("site_trust", "site_unblock"):
                refused_answer = await checked("pin_code", back)
                if refused_answer is not None:
                    return refused_answer
            data = json.loads(target) if action != "site_cancel" else {}
            try:
                if action == "site_trust":
                    await asyncio.to_thread(store.trust, data["host"], bool(data.get("move")))
                elif action == "site_unblock":
                    await asyncio.to_thread(store.unblock, data["host"])
                elif action == "site_untrust":
                    await asyncio.to_thread(store.untrust, data["host"])
                elif action == "site_block":
                    await asyncio.to_thread(store.block, data["host"])
                else:
                    await asyncio.to_thread(store.cancel, target)
            except SiteError as exc:
                return await websites_reply(form["csrf"], ("bad", str(exc)), 409)
            if action == "site_cancel":
                return go(back, "site_cancelled")
            return go(back, "site_wait" if action in ("site_trust", "site_unblock") else "site_now")

        if action in ("switch_on", "switch_token", "switch_cancel", "switch_pause", "switch_off"):
            back = PATH + "/assistants"
            if switched is None:
                return go(back, "gone")
            store = switched.store
            if action in ("switch_on", "switch_token"):
                refused_answer = await checked("pin_code" if action == "switch_on" else "pin", back)
                if refused_answer is not None:
                    return refused_answer
            try:
                if action == "switch_on":
                    data = json.loads(target)
                    if data["helper"] in helper_guards:
                        return go(back, "gone")
                    await asyncio.to_thread(
                        store.switch_on, data["helper"], data["mac"], set(helper_guards),
                        switched.card_check,
                    )  # fmt: skip
                    return go(back, "switch_wait")
                if action == "switch_token":
                    made = await asyncio.to_thread(store.make_token, target)
                    try:
                        info = await asyncio.to_thread(connect_info, target)
                    except ValueError:
                        info = None
                    return html(render_token_once(
                        form["csrf"], target, made, orto_address(request), info
                    ))  # fmt: skip
                if action == "switch_cancel":
                    await asyncio.to_thread(store.cancel, target)
                    return go(back, "switch_cancelled")
                if action == "switch_pause":
                    await asyncio.to_thread(store.pause, target)
                    return go(back, "switch_paused")
                await asyncio.to_thread(store.switch_off, target)
                return go(back, "switch_off")
            except SwitchError:
                return go(back, "switch_changed" if action == "switch_on" else "gone")
            except ValueError:  # the store was changed outside Orto
                return go(back, "gone")

        if action == "cancel_limit":
            data = json.loads(target)
            back_key = data.get("back", "waiting")
            back = (
                f"{PATH}/assistants/{quote(back_key[6:], safe='')}/money"
                if back_key.startswith("money:")
                else f"{PATH}/assistants/{quote(back_key[8:], safe='')}/changes"
                if back_key.startswith("changes:")
                else PATH + "/waiting"
            )
            stores = limit_stores()
            if card_changes() is not None and str(data["id"]).startswith("cc_"):
                stores = [card_changes()]
            for store in stores:
                try:  # noqa: PERF203 (normally one store)
                    await asyncio.to_thread(store.cancel, data["id"])
                except LimitError:
                    continue
                return go(back, "cancelled")
            return go(back, "gone")

        if action == "limits":
            data = json.loads(target)
            helper = data["helper"]
            back = f"{PATH}/assistants/{quote(helper, safe='')}/money"
            lower = bool(data.get("lower"))
            refused_answer = await checked("lower" if lower else "pin_code", back)
            if refused_answer is not None:
                return refused_answer
            guard, store, in_force, _cur = await asyncio.to_thread(money_state, helper)
            if guard is None:
                return go(PATH + "/assistants", "gone")
            held = await asyncio.to_thread(money_hold.is_held, audit, guard.job_card.helper_id)
            if lower and (held or any_raise(in_force, data["values"], data["currency"])):
                return go(back, "changed")  # it became a raise meanwhile: PIN + code needed
            try:
                if data["values"]:
                    changed = await asyncio.to_thread(
                        store.set_by_person, guard.job_card.helper_id, data["values"],
                        data["currency"], card_limits(guard.job_card),
                    )  # fmt: skip
                    now_n = sum(1 for c in changed if c["status"] == "now")
                    wait_n = sum(1 for c in changed if c["status"] == "waits")
                    saved_kind[helper] = (
                        "mixed"
                        if now_n and wait_n
                        else "raise"
                        if wait_n
                        else "lower"
                        if now_n
                        else ""
                    )
                if held:
                    await asyncio.to_thread(
                        money_hold.mark_checked, audit, guard.job_card.helper_id,
                        guard.job_card.job_id,
                    )  # fmt: skip
            except OverCardError:
                return go(back, "overcard")
            except LimitError:
                return go(back, "gone")
            except Exception as exc:  # noqa: BLE001 (the logbook could not be written)
                LOGGER.error("Dashboard: limits check not saved", error_type=type(exc).__name__)
                return go(back, "gone")
            return go(back, "checked" if held and not data["values"] else "saved")

        if action == "card_setting":
            data = json.loads(target)
            helper = data["helper"]
            back = f"{PATH}/assistants/{quote(helper, safe='')}/settings"
            if not data["on"]:  # looser: the PIN and a code (no PIN: password + code)
                refused_answer = await checked("pin_code", back)
                if refused_answer is not None:
                    return refused_answer
            view = await asyncio.to_thread(settings_view, helper)
            if (
                view is None
                or not view["editable"]
                or not hmac.compare_digest(view["sha"], data["sha"])
            ):
                return go(back, "changed")
            file_card = view["file_card"]
            replies, refunds = file_card.only_customer, file_card.refunds_wait
            if data["setting"] == "replies":
                replies = bool(data["on"])
            else:
                refunds = bool(data["on"])
            text = templates.with_settings(view["text"], replies, refunds)
            try:
                JobCard.parse(text, source=f"the rules of '{helper}'")
                if view["status"] in ("active", "paused"):
                    # the record of the applied rules starts from the card switched on
                    # before the file changes (so the edit is compared with it)
                    await asyncio.to_thread(money_guard, helper)
                await asyncio.to_thread(templates.rewrite, cards_dir, helper, text)
            except JobCardError:
                return go(back, "setting_bad")
            await asyncio.to_thread(
                record_decision, audit, check="assistant", allowed=True,
                reason=ASSISTANT_SETTING, rule="assistant_setting",
                subject=data["setting"], helper_id=helper,
            )  # fmt: skip
            return go(back, "setting_now" if data["on"] else "setting_wait")

        if action == "add_assistant":
            data = json.loads(target)
            text = _lines(form.get("card", ""))
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            if cards_dir is None or not hmac.compare_digest(digest, data["sha"]):
                return go(PATH + "/assistants", "gone")
            try:
                card = await asyncio.to_thread(
                    templates.check, data["template"], text, set(helper_guards), None,
                    bool(data.get("any_reply")),
                )  # fmt: skip
                saved = await asyncio.to_thread(templates.save, cards_dir, card, text)
            except JobCardError as exc:
                return html(
                    render_add_edit(form["csrf"], data["template"], text, ("bad", str(exc))), 400
                )
            await asyncio.to_thread(
                record_decision, audit, check="assistant", allowed=True,
                reason=ASSISTANT_ADDED, rule="assistant_added", subject=card.helper_id,
                helper_id=card.helper_id,
            )  # fmt: skip
            return html(render_add_saved(form["csrf"], card.helper_id, saved))

        if action in ("report", "receipt"):
            back = PATH + ("/reports" if action == "report" else "/logbook")
            if audit is None:
                return go(back, "nolog")
            try:
                if action == "report":
                    data = json.loads(target)
                    doc = await asyncio.to_thread(
                        proof.period_report, audit, data["first"], data["last"]
                    )
                else:
                    doc = await asyncio.to_thread(proof.receipt, audit, int(target))
            except proof.ProofError:
                return go(back, "badreport")
            if doc is None:
                return go(back, "gone")
            rule = "proof_report_made" if action == "report" else "receipt_made"
            await asyncio.to_thread(
                record_decision, audit, check="proof", allowed=True, reason=proof.REASONS[rule],
                rule=rule, request_id="report:" + doc["seal"],
                subject="proof report" if action == "report" else "receipt",
            )  # fmt: skip
            return html(render_proof_result(form["csrf"], doc, await who_of()))

        if action == "settings":
            back = PATH + "/settings"
            if target == "logout-others":  # remembered devices are forgotten too
                new = await asyncio.to_thread(accounts.logout_others, sid)
                return clear_remember(set_login(go(back, "others"), new, request), request)
            if target == "pin":
                back = PATH + "/settings/pin"
                if form.get("new_pin") != form.get("new_pin2"):
                    return go(back, "pin_nomatch")
                if pin_problem(form.get("new_pin")):
                    return go(back, "pin_weak")
            if target == "password":
                new_pw = form.get("new_password")
                if new_pw != form.get("new_password2"):
                    return go(back, "nomatch")
                if two_step.password_problem(new_pw, accounts.email() or ""):
                    return go(back, "weak")
            if target == "alerts" and await asyncio.to_thread(accounts.has_pin):
                # a PIN is set: the PIN and a code, the same check as raising a money limit
                refused_answer = await checked("pin_code", back)
                if refused_answer is not None:
                    return refused_answer
            elif not await credentials_ok():
                return go(back, "badcode")
            if target == "password":
                try:
                    new = await asyncio.to_thread(
                        accounts.change_password, form.get("new_password")
                    )
                except AccountError:
                    return go(back, "weak")
                return clear_remember(set_login(go(back, "password"), new, request), request)
            if target == "pin":
                try:
                    await asyncio.to_thread(accounts.set_pin, form.get("new_pin"))
                except AccountError:
                    return go(back, "pin_weak")
                if form.get("remember") == "1":  # password + code were just typed here
                    return await remember_now(go(back, "pin"), request, sid)
                return clear_remember(go(back, "pin"), request)
            if target == "backup-codes":
                codes = await asyncio.to_thread(accounts.new_backup_codes)
                pending_codes[sid or ""] = (time.time() + 1800, codes, back)
                return go(PATH + "/backup-codes")
            if target == "alerts" and alerts is not None:
                token = accounts.ask(sid, "alerts_add", "")
                response = html(render_alerts_on(form["csrf"], token, alerts.store.public_key()))
                response.headers["Content-Security-Policy"] = ALERTS_CSP
                return response
            if target == "authenticator":
                secret = await asyncio.to_thread(accounts.start_new_authenticator, sid)
                finish = accounts.ask(sid, "authenticator_finish", "")
                return html(
                    render_enroll(
                        secret, accounts.email() or "", form["csrf"], None, "change", finish
                    )  # fmt: skip
                )
        return go(PATH, "gone")


def print_setup_code(code: str | None, stream: Any = None) -> None:
    """The one-time setup code, on the server console only (never in the log files). An
    empty code: another worker made it moments ago and showed it already."""
    import sys

    out = stream or sys.stderr
    line = "=" * 64
    if code is None:
        return
    if not code:
        out.write(
            f"\n{line}\nOrto dashboard, first start: the one-time setup code was already shown "
            f"above (by another worker).\n{line}\n\n"
        )
        out.flush()
        return
    out.write(
        f"\n{line}\nOrto dashboard, first start: no account yet.\n"
        f"Open /dashboard/setup and type this one-time setup code:\n\n    {code}\n\n"
        f"It works once, for 24 hours (a restart makes a new one).\n{line}\n\n"
    )
    out.flush()
