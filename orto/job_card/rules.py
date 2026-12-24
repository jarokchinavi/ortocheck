"""Checks an action against assistant rules, after (never instead of) the base policy.

The card can only narrow: the base policy decides first and its BLOCK always stands (so
critical dangers such as deleting files, secret files, secrets in arguments, internal
addresses and `curl | sh` are always blocked). An old "mode: trial" card applies exactly the same rules as
"enforce" and is no longer marked. The card's email and
website lists are intersected with the base lists, and a card line that asks for more than
the base policy allows is refused when the guard is built.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import math
import os
import re
import threading
import unicodedata
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

from orto.agent_guard.guard import (
    CARD_RUN,
    SENSITIVE_RULES,
    AgentGuard,
    Decision,
    _host_matches,
    _norm_key,
    _views as _hidden_views,
    contains_card,
)
from orto.agent_guard.links import LINK_REASONS, LinkChecker
from orto.agent_guard.policy import PRIVATE_DATA_PATTERNS
from orto.audit import register_reasons
from orto.disguise import clean
from orto.own_secrets import REGISTRY as OWN_SECRETS
from orto.patterns import SECRET_PATTERNS, find_ibans, find_loose_secret, mask_iban, mask_ibans
from orto.phone import normalize_phone
from orto.util import get_logger

from . import money_hold, supplier_limits as _suppliers
from .approvals import DEFAULT_FILE as APPROVALS_FILE, ApprovalsBusy, ApprovalStore
from .card import MONEY_KINDS, MONEY_NAMES, JobCard, JobCardError, looks_like_money
from .customer import (
    _REPLY_CONTENT,
    _TEXT_TARGET_EXACT,
    _TEXT_TARGET_PARTS,
    DEFAULT_FILE as SESSIONS_FILE,
    CustomerBlock,
    CustomerData,
    all_addresses,
    arg_views,
    email_addresses,
    normalize_contact,
)
from .limits import DEFAULT_FILE as LIMITS_FILE, KIND_PREFIX, LimitStore
from .money import DEFAULT_FILE, MoneyStore
from .supplier_limits import DamagedSupplierLimits, SupplierLimits
from .trusted_payees import (
    DEFAULT_FILE as PAYEES_FILE,
    FoundPayee,
    TrustedPayees,
    find_payee,
    mask as mask_account,
)
from .trusted_recipients import (
    DEFAULT_FILE as RECIPIENTS_FILE,
    DamagedRecipients,
    TrustedRecipients,
)
from .trusted_sites import DEFAULT_FILE as SITES_FILE, TrustedSites

LOGGER = get_logger()
# review finding 19: said plainly at start-up
SITES_MEMORY_ONLY = (
    "Trusted and blocked website lists are kept in memory only (no logbook): after a restart "
    "only the assistant rules' websites are trusted, and the BLOCKED list is forgotten too, so a "
    "website you blocked then counts as merely 'not trusted' and 'Allow this once' is offered "
    "without the blocked-list warning. Turn on the logbook to keep both lists."
)

# Reason texts (without the "Blocked: " / "Needs a person: " prefix). An old "mode: trial" card applies the
# very same rules as "enforce" (Owner, Dec 7) and is no longer marked. Old logbook rows from
# before Dec 7 may still read "Would block in trial mode: ..." (rule "would_block:..."); the
# dashboard and the proof report keep showing those as before.
REASONS = {
    "not_on_job_card": "not part of this assistant's job.",
    "job_card_email": "not part of this assistant's job (the email address is not on its assistant rules).",
    "job_card_website": "not part of this assistant's job (the website is not on its assistant rules).",
    "job_card_other": "not part of this assistant's job (its assistant rules do not allow these arguments).",
    "job_card_ended": "this assistant's rules have ended (past its end date).",
    "money_unclear": "the amount or currency is unclear (use e.g. amount 12.50 and currency EUR).",
    "money_currency": "the currency is not the one this assistant's money limits are in.",
    "money_per_action_limit": "the amount is over this assistant's limit for one payment or refund.",
    "money_daily_limit": "this would push the assistant's money total for today over its daily limit.",
    "money_store_error": "the day's money total could not be checked.",
    "money_no_rule": "this action looks like it moves money but has no money rule on the assistant rules.",
    "unknown_helper": "there are no assistant rules for this assistant.",
    "money_no_job_card": (
        "this action moves money, and money only moves for an AI assistant with its own job "
        "rules and money limits (use the assistant's own token and helper_id, never the "
        "admin key)."
    ),
    "customer_data_outbound": "customer data may only go back to that customer.",
    "customer_data_no_session": "this assistant reads customer data, so every action needs a session_id.",
    "customer_data_no_customer": "reading customer data needs exactly one valid customer_id.",
    "customer_data_bad_contact": (
        "the customer_contact is not a plain email address or a full phone number "
        "(with + and the country code)."
    ),
    "customer_data_contact_conflict": "this customer already has a different contact in this session.",
    "customer_data_busy": "too many open sessions with customer data; try again later.",
    "needs_person_tool": "this action needs a person's YES first.",
    "money_no_free_limit": (
        "money moves only after a person's YES (this assistant may not move money without asking)."
    ),
    "money_over_free_each": "the amount is over what this assistant may move without asking.",
    "money_over_free_day": "this would go over what this assistant may move without asking today.",
    "approval_still_waiting": "a person has not answered yet.",
    "denied_by_person": "a person said no to this action.",
    "approval_expired": "nobody answered in time, so this counts as no.",
    "approval_used": "this YES was already used (one YES is good for one action).",
    "approval_mismatch": "this approval is for a different action, assistant, session or arguments.",
    "approval_unknown": "there is no such approval.",
    "approvals_busy": "Too many items are waiting for the owner. Try again later.",
    **LINK_REASONS,
    "link_unsure_no_person": (
        "a link needs a person's check, and this assistant has nobody to ask (add the assistant rules "
        "line 'needs a person for unsure links')."
    ),
    "link_store_error": "the business's trusted website list could not be checked.",
    "payee_not_trusted": "the payee (bank account) is not on your trusted payee list.",
    "payee_new_account": "new bank account for this supplier.",
    "payee_missing": "no payee (bank account or payee id) was found in this payment.",
    "payee_bad_iban": "the bank account (IBAN) is not valid: its check digits are wrong.",
    "payee_store_error": "the business's trusted payee list could not be checked.",
    "supplier_over_limit": "above this supplier's limit.",
    "supplier_limits_unreadable": (
        "this supplier's limits cannot be read, so a person checks every payment to it."
    ),
    "reply_not_customer": (
        "this message goes to an address or number that is not the customer of this "
        "conversation (nor one of your own), so a person must say Yes first."
    ),
    "email_own_address": "Email to the customer's own address: check it is right.",
    "refund_needs_yes": "every refund of this assistant waits for a person's Yes.",
    "sensitive_card_number": (
        "this contains a card number. Send it? Only the owner can say Yes, on the dashboard."
    ),
    "sensitive_id_number": (
        "this contains an ID number (like a social security number). Send it? Only the "
        "owner can say Yes, on the dashboard."
    ),
    "sensitive_iban": (
        "this contains a bank account number (IBAN). Send it? Only the owner can say Yes, on "
        "the dashboard."
    ),
    "sensitive_word": (
        "this contains one of your warning words. Send it? Only the owner can say Yes, on "
        "the dashboard."
    ),
    "money_after_reset": (
        "a money or trust store of Orto was reset, so every money action waits for a "
        "person's Yes until the money limits are checked and saved again on the dashboard."
    ),
}
# "replies only to the customer": the approval of such a reply is marked in its summary,
# so it is answered only on the dashboard (PIN), never with the admin key. The mark holds
# parentheses and an apostrophe, which a shown argument value can never hold.
REPLY_HELD_MARK = " (it goes to an address or number that is not this customer's)"
# Sensitive data (a card number, an ID number) in an action: the approval's summary carries
# one of these marks, so the Yes is given only on the dashboard (password + second step +
# PIN), never with the admin key or by the assistant. Like REPLY_HELD_MARK, the marks hold
# parentheses, which a shown argument value can never hold. SENSITIVE_MARK_START (from
# orto.job_card.approvals) finds every one of them.
SENSITIVE_MARKS = {
    ("sensitive_card_number", True): " (warning: this message contains a card number. Send it?)",
    ("sensitive_card_number", False): " (warning: this action contains a card number. Allow it?)",
    ("sensitive_id_number", True): " (warning: this message contains an ID number. Send it?)",
    ("sensitive_id_number", False): " (warning: this action contains an ID number. Allow it?)",
    (
        "sensitive_iban",
        True,
    ): " (warning: this message contains a bank account number (IBAN). Send it?)",
    (
        "sensitive_iban",
        False,
    ): " (warning: this action contains a bank account number (IBAN). Allow it?)",
}
# the warning word: the mark names the word (letters, digits, spaces and hyphens only)
WORD_MARKS = {
    True: ' (warning: this message contains the word "{}". Send it?)',
    False: ' (warning: this action contains the word "{}". Allow it?)',
}
SENSITIVE_NOTE = {  # for the logbook row (data origin): what kind, never the number
    "sensitive_card_number": "sensitive: card number",
    "sensitive_id_number": "sensitive: ID number",
    "sensitive_iban": "sensitive: bank account number",
    "sensitive_word": "sensitive: warning word",
}
_SSN_LIKE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
# names of actions that send something to someone (with "replies only to the customer")
SEND_WORDS = (
    "send", "reply", "respond", "answer", "email", "mail", "sms", "text", "message", "msg",
    "notify", "whatsapp", "forward", "chat", "contact", "invite", "share",
)  # fmt: skip
_REPLY_WAIT_PARTS = _TEXT_TARGET_PARTS + (
    "email", "mail", "address", "replyto", "sendto", "dest", "forward",
)  # fmt: skip
# "only my payees": these waits remember the payee (masked) for the "Waiting for you" page
PAYEE_RULES = ("payee_not_trusted", "payee_new_account", "payee_missing")
SUPPLIER_RULES = ("supplier_over_limit", "supplier_limits_unreadable")
SUPPLIER_KEY = "payee:"  # the money totals of one supplier are kept under this key + its id
# "only my links": these link blocks may be allowed once or trusted by a person; every other
# link block (code links, look-alikes, bad domains, ...) never gets a choice
HELD_LINK_RULES = ("link_not_trusted", "link_site_blocked")
BLOCKED, NEEDS_PERSON, WAITING = "Blocked: ", "Needs a person: ", "Waiting for a person: "
APPROVED = "Allowed: a person said yes to this action."
# old (before Dec 7) trial texts: still registered so old logbook rows read the same
_OLD_TRIAL = ("Would block in trial mode: ", "Would wait for a person in trial mode: ")
_PREFIXES = (BLOCKED, NEEDS_PERSON, WAITING) + _OLD_TRIAL
register_reasons([p + r for r in REASONS.values() for p in _PREFIXES] + [APPROVED])
_OUTCOME_RULES = {
    "denied": "denied_by_person",
    "expired": "approval_expired",
    "used": "approval_used",
    "mismatch": "approval_mismatch",
    "unknown": "approval_unknown",
}

_AMOUNT_TEXT = re.compile(r"([0-9]{1,12})(?:\.([0-9]{1,2}))?(?: ([A-Z]{3}))?")
_SHOWN_VALUE = re.compile(r"[A-Za-z0-9 _.,:#/+-]{1,40}")
_MONEY_WORDS = (
    "amount", "total", "price", "cents", "fee", "quantity", "qty", "sum", "value", "cost",
)  # fmt: skip


_PAYEE_FIELD_NAMES = frozenset({
    "account", "accountnumber", "payee", "beneficiary", "beneficiaryaccount", "payeeaccount",
    "creditoraccount", "destinationaccount",
})  # fmt: skip


def _iban_only_in_payee_field(args: Any) -> bool:
    """True when the argument has a payee/iban field with an IBAN in it and no other valid
    IBAN anywhere else (in a note, memo or any other text, also split over two fields)."""
    if type(args) is not dict:
        return False
    rest: list[str] = []
    own: set[str] = set()  # the IBANs in the payee/iban fields

    def walk(value: Any, depth: int) -> None:
        if depth > 8:
            rest.append("x" * 1)  # too deep to tell: the plain text below decides
            return
        if type(value) is dict:
            for key, item in value.items():
                rest.append(str(key))
                norm = re.sub(r"[^a-z0-9]", "", str(key).lower())
                if (
                    ("iban" in norm or norm in _PAYEE_FIELD_NAMES)
                    and type(item) in (str, int)
                    and type(item) is not bool
                ):
                    if find_ibans(str(item)):
                        own.update(find_ibans(str(item)))
                        continue
                walk(item, depth + 1)
        elif type(value) in (list, tuple):
            for item in value:
                walk(item, depth + 1)
        elif type(value) is str:
            rest.append(value)
        elif value is not None:
            rest.append(str(value))

    walk(args, 0)
    if not own:
        return False
    others = {i for t in rest for i in find_ibans(t)} | set(find_ibans("".join(rest)))
    return others <= own  # the same account repeated in the text is still its own


_RECIPIENT_FIELDS = frozenset({
    "to", "cc", "bcc", "recipient", "recipients", "email", "toemail", "address", "replyto",
    "sendto", "toaddress", "emailaddress",
})  # fmt: skip
_EMAIL_IN_TEXT = re.compile(
    r"[A-Za-z0-9._%+\-]{1,64}@([A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){1,5})"
)


def _masked_recipients(args: Any) -> str:
    """The email addresses in the recipient fields of a message, masked like
    'a***@d***.com' (first letter of each part, the last part of the domain), at most 3.
    "" when there is none. Never the whole address, never any message text."""
    if type(args) is not dict:
        return ""
    found: list[str] = []
    for key, value in args.items():
        if re.sub(r"[^a-z0-9]", "", str(key).lower()) not in _RECIPIENT_FIELDS:
            continue
        for text in value if type(value) in (list, tuple) else [value]:
            if type(text) is not str:
                continue
            for m in _EMAIL_IN_TEXT.finditer(text[:500]):
                local = m.group(0).split("@", 1)[0]
                domain = m.group(1)
                masked = f"{local[0]}***@{domain[0]}***.{domain.rsplit('.', 1)[1]}"
                if masked not in found:
                    found.append(masked)
    if not found:
        return ""
    more = f" and {len(found) - 3} more" if len(found) > 3 else ""
    return ", ".join(found[:3]) + more


def _mask_numbers(text: str) -> str:
    """A shown value without a card number or ID-number-like value: every digit of such a
    run but the last 4 becomes '*' (like the masked payee accounts)."""

    def hide(match: re.Match) -> str:
        run = match.group()
        digits = sum(c.isdigit() for c in run)
        out, seen = [], 0
        for c in run:
            if c.isdigit():
                seen += 1
                out.append(c if seen > digits - 4 else "*")
            else:
                out.append(c)
        return "".join(out)

    text = CARD_RUN.sub(lambda m: hide(m) if contains_card(m.group()) else m.group(), text)
    return mask_ibans(_SSN_LIKE.sub(hide, text))  # an IBAN: first 4 and last 4 only


# ---- money details for the owner's Waiting / Home card (Dec 12) -----------------------------
# Appended at the very end of a money action's summary, after DETAILS_MARK, as
# "key=value | key=value". The values never hold [ ] ( ) | = or an apostrophe (see
# _plain_field), so they can never fake this mark or any other mark of the summary.
DETAILS_MARK = " [details] "
PRIVATE_INSIDE = "private data inside"
_PERSON_KEYS = (
    "customer", "customeremail", "customerid", "customername", "customercontact", "client",
    "clientemail", "clientname", "email", "payee", "payeename", "payeeemail", "recipient",
    "recipientemail", "recipientname", "beneficiary", "beneficiaryname", "name", "to",
    "contact",
)  # fmt: skip
_REF_KEYS = (
    "order", "orderid", "ordernumber", "orderno", "orderref", "orderreference", "invoice",
    "invoiceid", "invoicenumber", "invoiceno", "invoiceref", "reference", "ref", "booking",
    "bookingid", "bookingref", "bookingreference",
)  # fmt: skip
_MEMO_KEYS = ("reason", "memo", "note")
_REF_VALUE = re.compile(r"[A-Za-z0-9 #._/:-]{1,40}")
_FIELD_DROP = re.compile(r"[^\w .,:;!?#/&+%@*€$£\u2019-]+")
_PRIVATE_RX = [re.compile(rx) for _r, rx, _w in PRIVATE_DATA_PATTERNS]


def _plain_field(text: str, size: int) -> str:
    """A short, plain, one-line piece of text: other characters become spaces."""
    text = unicodedata.normalize("NFKC", text).replace("'", "\u2019")
    text = " ".join(_FIELD_DROP.sub(" ", text).replace("_", " ").split())
    return text if len(text) <= size else text[: size - 3].rstrip() + "..."


def _holds_private(text: str) -> bool:
    """A card number, IBAN, ID number, key or password (also hidden: spaced, zero-width,
    encoded), or one of Orto's own keys. Anything odd counts as private too."""
    try:
        views = _hidden_views([text], [text], 64 * 1024)
    except Exception:  # noqa: BLE001 (too large or odd: never shown)
        return True
    if OWN_SECRETS.found_in(views):
        return True
    for view in views:
        if any(contains_card(m.group()) for m in CARD_RUN.finditer(view)):
            return True
        if find_ibans(view) or _SSN_LIKE.search(view) or any(rx.search(view) for rx in _PRIVATE_RX):
            return True
        if find_loose_secret(view) or any(rx.search(view) for rx in SECRET_PATTERNS):
            return True
    return False


def _mask_person(value: Any) -> str | None:
    """'j***@example.com' for an email, '****1234' for an id or number, 'A***' for a name."""
    if type(value) is int and not isinstance(value, bool):
        value = str(value)
    if type(value) is not str or not value.strip() or len(value) > 200:
        return None
    m = _EMAIL_IN_TEXT.search(value)
    if m:
        return _plain_field(f"{m.group(0)[0]}***@{m.group(1)}", 60)
    if find_ibans(value):
        return None  # a bank account: shown masked as the destination
    alnum = [c for c in value if c.isalnum()]
    if sum(c.isdigit() for c in alnum) >= 4:
        return "****" + "".join(alnum[-4:])
    first = next((c for c in value if c.isalpha()), "")
    return f"{first.upper()}***" if first else None


def money_details(args: Any, payees: Any = None) -> dict[str, str]:
    """What the owner needs to judge a money action, never a full number or message:
    who (masked), the order / invoice reference, the reason (first 60 characters, or
    PRIVATE_INSIDE), and a bank account that is not a trusted payee (masked, first 4 and
    last 4) with untrusted='yes'."""
    if type(args) is not dict:
        return {}
    out: dict[str, str] = {}
    norm = {re.sub(r"[^a-z0-9]", "", str(k).lower()): v for k, v in args.items()}
    for key in _PERSON_KEYS:
        who = _mask_person(norm.get(key))
        if who:
            out["who"] = who
            break
    for key in _REF_KEYS:
        value = norm.get(key)
        if type(value) is int and not isinstance(value, bool):
            value = str(value)
        if type(value) is str and _REF_VALUE.fullmatch(value.strip() or "-"):
            out["ref"] = (
                PRIVATE_INSIDE if _holds_private(value) else _plain_field(_mask_numbers(value), 24)
            )
            break
    for key in _MEMO_KEYS:
        value = norm.get(key)
        if type(value) is str and value.strip():
            out["reason"] = PRIVATE_INSIDE if _holds_private(value) else _plain_field(value, 60)
            break
    found = find_payee(args)
    elsewhere = bool(found.ids or found.names or found.parties or found.dest or found.unclear)
    if found.banks or elsewhere:
        trusted = False
        if payees is not None and not found.unclear:
            try:
                trusted = payees.verdict(found) == "trusted"
            except Exception:  # noqa: BLE001 (cannot tell: not trusted)
                trusted = False
        if not trusted and not found.banks:  # PayPal, email, wallet, a name...: not shown
            out["untrusted"] = "other"
        elif not trusted:
            shown = [
                mask_iban(k[5:]) if k.startswith("iban:") else mask_account(k)
                for k in found.banks[:2]
            ]
            more = f" and {len(found.banks) - 2} more" if len(found.banks) > 2 else ""
            out["account"] = _plain_field(", ".join(shown) + more, 80)
            out["untrusted"] = "yes"
    return out


def details_text(details: dict[str, str]) -> str:
    if not details:
        return ""
    return DETAILS_MARK + " | ".join(f"{k}={v}" for k, v in details.items())


def split_details(summary: str) -> tuple[str, dict[str, str]]:
    """(the summary without the money details, the details)."""
    head, mark, tail = summary.rpartition(DETAILS_MARK)
    if not mark:
        return summary, {}
    details: dict[str, str] = {}
    for part in tail.split(" | "):
        key, eq, value = part.partition("=")
        if eq and key in ("who", "ref", "reason", "account", "untrusted", "supplier"):
            details[key] = value
    return head, details


def readable_summary(summary: str) -> str:
    """The summary as one plain line (for "Are you sure?" questions and the admin page)."""
    head, details = split_details(summary)
    names = (("who", "customer or payee"), ("ref", "order or invoice"), ("reason", "reason"),
             ("account", "goes to account"))  # fmt: skip
    parts = [f"{label}: {details[key]}" for key, label in names if key in details]
    if details.get("untrusted") == "other":
        parts.append("NOT a trusted destination")
    elif details.get("untrusted"):
        parts.append("NOT a trusted bank account")
    return "; ".join([head] + parts)


class _CardBlock(Exception):
    def __init__(self, rule: str, risk: float = 0.8, needs_person: bool = False) -> None:
        super().__init__(rule)
        self.rule, self.risk, self.needs_person = rule, risk, needs_person


def _covered(entry: str, allowed: list[str]) -> bool:
    """Is a card entry (host or '*.host') inside the base allow-list?"""
    if entry.startswith("*."):
        suffix = entry[2:]
        return any(
            a.startswith("*.") and (suffix == a[2:].lower() or suffix.endswith(a[1:].lower()))
            for a in allowed
        )
    return _host_matches(entry, allowed)


def narrowed_policy(base: dict[str, Any], card: JobCard) -> dict[str, Any]:
    """The base policy cut down to the card. Raises JobCardError if the card asks for
    anything the base policy does not allow (a card can never widen the base policy)."""
    where = card.source
    base_tools = base["tools"]
    for tool in card.tools:
        if tool not in base_tools:
            raise JobCardError(
                f"{where}: the action '{tool}' is not allowed by the base policy; "
                "assistant rules can only narrow the base policy, never widen it."
            )
    email_tools = [t for t in card.tools if base_tools[t]["kind"] == "email"]
    for domain in card.email_domains:
        if not any(_covered(domain, base_tools[t].get("email_domains", [])) for t in email_tools):
            raise JobCardError(
                f"{where}: 'may send email to {domain}' is not allowed by the base policy "
                "for any email action in these rules; assistant rules can only narrow it."
            )
    for host in card.websites:
        lists = [base["url_hosts"]] + [base_tools[t].get("url_hosts", []) for t in card.tools]
        if not any(_covered(host, hosts) for hosts in lists):
            raise JobCardError(
                f"{where}: 'may open website {host}' is not allowed by the base policy; "
                "assistant rules can only narrow it."
            )
    policy = copy.deepcopy(base)
    tools = {}
    for tool in card.tools:
        rule = copy.deepcopy(base_tools[tool])
        if rule["kind"] == "email":
            base_domains = rule.get("email_domains", [])
            # exact internal addresses: their domain is opened here only for the narrow
            # check; CardRules then allows exactly those addresses on it, nothing else
            exact = [a.rsplit("@", 1)[1] for a in card.internal_addresses]
            rule["email_domains"] = [
                d for d in dict.fromkeys(card.email_domains + exact) if _covered(d, base_domains)
            ]
        rule["url_hosts"] = [h for h in card.websites if _covered(h, rule.get("url_hosts", []))]
        tools[tool] = rule
    policy["tools"] = tools
    policy["url_hosts"] = [h for h in card.websites if _covered(h, base["url_hosts"])]
    # The base guard already ran these (slower) checks on the same arguments.
    policy.update(block_secrets=False, block_private_data=False, resolve_dns=False)
    return policy


def parse_amount(args: dict[str, Any], currency: str | None) -> int:
    """Amount in cents from `amount` (+ `currency`). Anything unclear raises _CardBlock."""
    unclear = _CardBlock("money_unclear")
    for key in _all_keys(args, top=True):  # a second amount-like argument: which one counts?
        norm, _words, plain = _key_words(key)
        if not plain or any(w in norm for w in _MONEY_WORDS + _AMOUNT_ANYWHERE):
            raise unclear
    if _extra_number(args, top=True):  # any other number could be the real amount
        raise unclear
    amount, cur = args.get("amount"), args.get("currency")
    if cur is not None and (type(cur) is not str or not re.fullmatch(r"[A-Z]{3}", cur)):
        raise unclear
    kind = type(amount)
    if kind is int:
        value = Decimal(amount)  # pyright: ignore
    elif kind is float:
        if not math.isfinite(amount):  # pyright: ignore
            raise unclear
        value = Decimal(repr(amount))
    elif kind is str:
        m = _AMOUNT_TEXT.fullmatch(amount)  # pyright: ignore
        if not m:
            raise unclear
        if m.group(3):
            if cur is not None and cur != m.group(3):
                raise unclear
            cur = m.group(3)
        value = Decimal(amount.split(" ")[0])  # pyright: ignore
    else:
        raise unclear  # missing, bool, list, ...
    try:
        cents = value * 100
        if cents != cents.to_integral_value() or value <= 0 or value >= Decimal(10) ** 12:
            raise unclear
    except InvalidOperation:
        raise unclear
    if cur is None:
        raise unclear
    if cur != currency:
        raise _CardBlock("money_currency")
    if _extra_money_text(args, _same_amount(value, cur), top=True):  # "400 EUR" as a tip
        raise unclear
    return int(cents)


def _extra_number(value: Any, top: bool = False) -> bool:
    """A number (int or float, not True/False) anywhere but the top-level `amount`."""
    if type(value) in (int, float):
        return True
    if type(value) is dict:
        return any(
            _extra_number(item) for key, item in value.items() if not (top and key == "amount")
        )
    if type(value) in (list, tuple):
        return any(_extra_number(item) for item in value)
    return False


_SIGNS = {"EUR": "€", "USD": "$", "GBP": "£"}


def _same_amount(value: Decimal, cur: str) -> frozenset[str]:
    """Ways to write the amount itself once more ("20 EUR", "€20.00"): not extra money."""
    numbers = {f"{value:f}", f"{value:.2f}"} | ({str(int(value))} if value == int(value) else set())
    signs = [cur] + ([_SIGNS[cur]] if cur in _SIGNS else [])
    return frozenset(t for n in numbers for c in signs for t in (c + n, n + c))


def _extra_money_text(value: Any, same: frozenset[str], top: bool = False, name: str = "") -> bool:
    """A text that IS another amount, anywhere but the top-level `amount`: any number with
    a currency ("400 EUR", "€400"), or a bare number under a name like tip or bonus."""
    if type(value) is str:
        text = clean(value).strip()
        words = _key_words(name)[1]
        if len(text) <= 60 and _ODD_NUMBER.fullmatch(re.sub(r"\s", "", text)):
            if any(w in _EXTRA_WORDS for w in words):  # "40000/100", "9.9e3", "0x3e8"
                return True
            if any(w in _TIMES_WORDS for w in words) and text not in ("0", "1"):
                return True
        if len(text) > 60 or not (m := _NUMBER_TEXT.fullmatch(text)):
            return False
        if any(w in _EXTRA_WORDS for w in words):
            return True
        sign = (m["pre"] or "") + (m["post"] or "")
        return bool(_CURRENCY_WORDS.search(sign)) and "".join(text.split()).upper() not in same
    if type(value) is dict:
        return any(
            _extra_money_text(item, same, name=str(key))
            for key, item in value.items()
            if not (top and key in ("amount", "currency"))
        )
    if type(value) in (list, tuple):
        return any(_extra_money_text(item, same, name=name) for item in value)
    return False


def _all_keys(value: Any, top: bool = False):
    """Every argument name at any depth (the top-level 'amount'/'currency' excepted)."""
    if type(value) is dict:
        for key, item in value.items():
            if not (top and key in ("amount", "currency")):
                yield str(key)
            yield from _all_keys(item)
    elif type(value) in (list, tuple):
        for item in value:
            yield from _all_keys(item)


# Money is found by WHAT an action carries, not by the action's name: an amount (a number,
# or a text that is or holds a number) under an amount-like argument name together with a
# currency, anywhere in the arguments (also nested, also inside JSON texts). Names are
# compared after NFKC, folding look-alike letters (Cyrillic/Greek) to Latin and removing
# _ - . and spaces. A name that still is not plain ASCII and holds a number is unclear.
# Distinctive amount words count anywhere in a name; short, common ones ("sum", "fee",
# "value") count anywhere in a name only together with a currency, otherwise only as a
# whole word ("service_fee", "value").
_AMOUNT_ANYWHERE = (
    "amount", "amt", "price", "total", "cost", "cents", "payout", "refund", "charge",
    "balance", "payment", "subtotal", "deposit", "withdraw", "salary", "wage",
    "bedrag", "betrag", "montant", "importe", "prijs", "preis",
)  # fmt: skip
_AMOUNT_WORDS = ("sum", "fee", "fees", "value", "cash", "money", "pay", "tip", "due")
# extra money on top of the amount, under a name of its own (also Dutch, German, French)
_EXTRA_WORDS = frozenset({
    "tip", "tips", "bonus", "gratuity", "surcharge", "extra", "topup", "fooi", "toeslag",
    "trinkgeld", "zuschlag", "pourboire", "propina", "due", "pay", "cash", "money", "fees",
    "shipping", "postage", "versand", "versandkosten", "verzendkosten", "verzending",
    "livraison", "envio", "discount", "discounts", "korting", "rabatt", "remise", "descuento",
    "rebate",
})  # fmt: skip
# how often the amount is paid: any other number than 1 makes it a different amount
_TIMES_WORDS = frozenset({
    "times", "repeat", "repeats", "multiplier", "multiply", "factor", "installments",
    "instalments", "count", "copies", "occurrences", "recurrence", "recurring",
})  # fmt: skip
_ODD_NUMBER = re.compile(r"\+?(?:0x[0-9a-f]+|[0-9][0-9.,']*(?:e\+?[0-9]+|[/*x][0-9.]+|k|m)?)", re.I)
_CURRENCY_NAMES = ("currenc",)  # currency, currencies, currency_code, ...
_CURRENCY_EXACT = (
    "ccy", "cur", "curr", "iso4217", "unit", "units", "unitcode", "denomination", "denom",
)  # fmt: skip
# "12.50", "1,250.00", "12.50 EUR", "EUR 12.50", "€12" (a sign or code before or after)
_NUMBER_TEXT = re.compile(
    r"(?P<pre>[A-Za-z]{3}\s*|[^0-9A-Za-z\s]{1,3}\s*)?[-+]?[0-9][0-9.,' _]{0,30}"
    r"(?P<post>\s*[A-Za-z]{3}|\s*[^0-9A-Za-z\s.,'_+-]{1,3})?"
)
_E_NOTATION = re.compile(r"[-+]?[0-9.,]+\s*[eE]\s*[-+]?[0-9]+")
_CURRENCY_WORDS = re.compile(
    r"(?<![a-z])(eur|euro|euros|usd|dollars?|gbp|pounds?|yen|jpy|chf|francs?|cents?|sek|"
    r"nok|dkk|pln|inr|rupees?|cad|aud|cny|yuan|rmb|btc|bitcoin|krona|kronor|zloty)(?![a-z])"
    r"|[$€£¥₹₽₩₺₿¢]",
    re.IGNORECASE,
)
_LOOKALIKE = str.maketrans(
    "аеорсухіјѕԁһӏԛԝɑαοριϲνκυεтмнвkАВЕКМНОРСТХУІЈЅΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyxijsdhlqwaaopicvkuetmhbkabekmhopctxyijsabezhikmnoptyx",
)
_WORD_SPLIT = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")
MAX_MONEY_DEPTH = 32
MAX_JSON_TEXT = 64 * 1024  # a JSON-looking text longer than this counts as money (unclear)
MAX_JSON_TOTAL = 256 * 1024
MAX_JSON_TEXTS = 64


def _fold(text: str) -> str:
    """NFKC, look-alike letters folded to Latin, accents removed."""
    text = unicodedata.normalize("NFKC", text).translate(_LOOKALIKE)
    text = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    return text


def _key_words(key: Any) -> tuple[str, list[str], bool]:
    """(normalized key, its words, plain ASCII?)"""
    folded = _fold(str(key))
    words = [w.lower() for w in _WORD_SPLIT.split(folded) if w]
    norm = _norm_key(folded)
    return norm, words, norm.isascii()


def _ascii_digits(text: str) -> tuple[str, bool]:
    """Every Unicode decimal digit as 0-9; second item: were there any non-ASCII ones?"""
    out, other = [], False
    for c in text:
        if not c.isascii() and unicodedata.category(c) == "Nd":
            out.append(str(unicodedata.decimal(c)))
            other = True
        else:
            out.append(c)
    return "".join(out), other


def _text_amount(text: str) -> tuple[bool, bool, bool]:
    """(an amount?, names a currency?, unclear?) for a text under an amount name."""
    plain, other = _ascii_digits(unicodedata.normalize("NFKC", text))
    plain = plain.strip()
    if not any(c.isdigit() for c in plain):
        return False, False, False
    m = _NUMBER_TEXT.fullmatch(plain)
    if m:
        return True, bool(m.group("pre") or m.group("post")), other
    if _E_NOTATION.fullmatch(plain):
        return True, False, True
    if _CURRENCY_WORDS.search(plain):  # "300 euros", "USD 3e2", "$ 300.-"
        return True, True, True
    return False, False, other


def _number(value: Any) -> bool:
    return type(value) in (int, float, Decimal)


def _filled(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, (str, list, tuple, dict)):
        return bool(value.strip() if isinstance(value, str) else value)
    return True


def money_in_args(args: Any, strict: bool = False) -> bool:
    """Does this call carry money? True when an amount-like name holds an amount (a
    number, a list of numbers, or a text that is a number, also in other digits, e
    notation or with a currency word) AND a currency is given (any non-empty value under
    a currency-like name, or the amount text names one, like "12.50 EUR" or "300 euros").
    strict=True (a card with money rules): an amount under a clear amount name counts
    even without a currency. Looks at every level, also inside texts that hold JSON.
    Unclear (very deep, a too-large JSON text, an amount-like value under a name that is
    not plain letters) counts as money: fail closed."""
    found = {"strong": False, "weak": False, "currency": False, "unclear": False}
    budget = {"bytes": MAX_JSON_TOTAL, "texts": MAX_JSON_TEXTS}

    def amount_value(value: Any, depth: int) -> tuple[bool, bool]:
        """(an amount?, names a currency?) for a value under an amount name."""
        if depth > MAX_MONEY_DEPTH:
            found["unclear"] = True
            return True, False
        if _number(value):
            return True, False
        if type(value) is str:
            amount, cur, unclear = _text_amount(value)
            found["unclear"] |= unclear
            return amount, cur
        if isinstance(value, (list, tuple)):
            hits = [amount_value(v, depth + 1) for v in value]
            return any(a for a, _ in hits), any(c for _, c in hits)
        return False, False

    def json_text(value: str, depth: int) -> bool:
        text = value.strip()
        if len(text) < 2 or (text[0], text[-1]) not in (("{", "}"), ("[", "]")):
            return False
        if len(text) > MAX_JSON_TEXT or budget["texts"] <= 0 or budget["bytes"] < len(text):
            return True  # too much to look into: unclear
        budget["texts"] -= 1
        budget["bytes"] -= len(text)
        try:
            inner = json.loads(text)
        except RecursionError:
            return True
        except ValueError:
            return False  # not JSON: plain text
        return walk(inner, depth + 1)

    def walk(value: Any, depth: int) -> bool:
        if depth > MAX_MONEY_DEPTH:
            return True
        if isinstance(value, dict):
            for key, item in value.items():
                norm, words, plain = _key_words(key)
                strong = any(w in norm for w in _AMOUNT_ANYWHERE) or any(
                    w in _AMOUNT_WORDS for w in words
                )
                weak = any(w in norm for w in _AMOUNT_WORDS)
                if strong or weak or not plain:
                    amount, cur = amount_value(item, depth + 1)
                    if amount:
                        if not plain:
                            found["unclear"] = True
                        found["strong" if strong else "weak"] = True
                        found["currency"] |= cur or any(  # "price_eur", "amountUsd"
                            _CURRENCY_WORDS.fullmatch(w) for w in words
                        )
                currency_name = any(n in norm for n in _CURRENCY_NAMES) or norm in _CURRENCY_EXACT
                if currency_name and _filled(item):
                    found["currency"] = True
                if not plain and type(item) is str and 0 < len(item.strip()) <= 8:
                    found["currency"] = True  # an odd name: its short text may be a currency
                if walk(item, depth + 1):
                    return True
        elif isinstance(value, (list, tuple)):
            for item in value:
                if walk(item, depth + 1):
                    return True
        elif type(value) is str and json_text(value, depth):
            return True
        return False

    if walk(args, 0) or found["unclear"]:
        return True
    if (found["strong"] or found["weak"]) and found["currency"]:
        return True
    return strict and found["strong"]


def _has_money_args(args: Any) -> bool:
    keys = _all_keys(args)
    return any(any(w in _norm_key(k) for w in _MONEY_WORDS + ("currency",)) for k in keys)


class CardRules:
    def __init__(
        self,
        base_policy: dict[str, Any],
        card: JobCard,
        money_store: str | None,
        audit_path: str | None,
        label: Any = None,
        session_store: str | None = None,
        approval_store: Any = None,
        audit: Any = None,
        limit_store: Any = None,
        site_store: Any = None,
        payee_store: Any = None,
        recipient_store: Any = None,
        supplier_store: Any = None,
    ) -> None:
        self.card = card
        self._audit = audit
        # the limits of each trusted supplier (None: no supplier has limits of its own)
        self.supplier_limits: Any = (
            supplier_store
            if isinstance(supplier_store, (SupplierLimits, DamagedSupplierLimits))
            else None
        )
        self.switches: Any = None  # set by the guard: On/Off of the optional checks
        self._local = threading.local()
        for clash in card.money_contradictions():
            LOGGER.warning("Assistant rules money lines contradict each other", card=card.source,
                           problem=clash)  # fmt: skip
        self._narrow = AgentGuard(narrowed_policy(base_policy, card))
        self._narrow._amount_exempt = self.amount_exempt
        self._narrow._own_domains = list(card.internal_domains)
        # "only my links" (see _check_links)
        self._narrow._url_extra = self._url_extra_ok  # pyright: ignore
        self._narrow._links = None  # links are checked below, with the card's own names
        allowed = (
            card.websites
            + card.email_domains
            + card.internal_domains
            + [a.rsplit("@", 1)[1] for a in card.internal_addresses]
        )
        self.links = LinkChecker(allowed, base_policy.get("bad_domain_files", []))
        # trusted by the link check too (an entry covers its sub-domains)
        self._card_names = tuple(h.lower().removeprefix("*.").strip(".") for h in allowed)
        self.store = None
        self.limits = None
        place = None
        if money_store is not None:
            place = os.path.dirname(os.path.abspath(money_store))
        elif audit_path is not None:
            place = os.path.dirname(os.path.abspath(audit_path))
        limit_path = limit_store
        if limit_path is None and place is not None:
            limit_path = os.path.join(place, LIMITS_FILE)
        # a card without money tools still honours limits applied earlier for this helper
        # (a tool that was "may refund with" and became "may use": 24 hours, like a raise)
        remembered = type(limit_path) is str and os.path.lexists(limit_path)
        if card.moves_money or isinstance(limit_store, LimitStore) or remembered:
            day_lines = [n for n in card.money if "day" in n]
            if place is None and day_lines:
                raise JobCardError(
                    f"{card.source}: a daily money limit needs a place to keep day totals "
                    "(turn on the logbook or give money_store=<file>)."
                )
            if place is not None:
                self.store = MoneyStore(
                    money_store or os.path.join(place, DEFAULT_FILE), audit=audit
                )
            if isinstance(limit_store, LimitStore):
                self.limits = limit_store  # memory_only=True only on purpose (tests)
            elif limit_path is not None:
                self.limits = LimitStore(limit_path, audit=audit)
            elif card.money:
                raise JobCardError(
                    f"{card.source}: a money limit needs a place to remember the limits in "
                    "force (turn on the logbook or give limit_store=<file>); in memory only, "
                    "a restart would apply a raised limit at once."
                )
            else:  # no money lines: every money action waits; nothing to remember
                self.limits = LimitStore(None, audit=audit, memory_only=True)
            # damaged store -> refuse to start; a raised limit is logged as pending now
            self._sync()
        self.sites = None
        if card.only_my_links:  # the business's trusted and blocked website lists
            if isinstance(site_store, TrustedSites):
                self.sites = site_store
            else:
                site_path = site_store
                if site_path is None and place is not None:
                    site_path = os.path.join(place, SITES_FILE)
                if site_path is None:
                    LOGGER.warning(SITES_MEMORY_ONLY)
                    self.sites = TrustedSites(None, audit=audit, memory_only=True)
                else:
                    self.sites = TrustedSites(site_path, audit=audit)
            self.sites.lists()  # damaged store -> refuse to start
        self.payees = None
        # "only my payees": every payment needs a trusted payee. Any money card also keeps the
        # list, because a refund or payment that names a destination (IBAN, account, PayPal...)
        # waits unless that destination is trusted, whatever the amount
        if card.only_my_payees or card.moves_money:  # the business's trusted payee list
            if isinstance(payee_store, TrustedPayees):
                self.payees = payee_store
            else:
                payee_path = payee_store
                if payee_path is None and place is not None:
                    payee_path = os.path.join(place, PAYEES_FILE)
                if payee_path is None:
                    LOGGER.warning(
                        "Trusted payee list is kept in memory only: after a restart every "
                        "payment waits for a person until payees are added again"
                    )
                    self.payees = TrustedPayees(None, audit=audit, memory_only=True)
                else:
                    self.payees = TrustedPayees(payee_path, audit=audit)
            self.payees.overview()  # damaged store -> refuse to start
        self.customers = None
        if card.customer_reads:
            kinds = {t: base_policy["tools"][t]["kind"] for t in card.tools}
            if session_store is None and audit_path is not None:
                session_store = os.path.join(
                    os.path.dirname(os.path.abspath(audit_path)), SESSIONS_FILE
                )
            self.customers = CustomerData(card, kinds, label, session_store, audit=audit)
        self.approvals = None
        if card.asks_person:  # trial mode waits too (the same rules as "enforce")
            if isinstance(approval_store, ApprovalStore):
                self.approvals = approval_store
            else:
                if approval_store is None and audit_path is not None:
                    approval_store = os.path.join(
                        os.path.dirname(os.path.abspath(audit_path)), APPROVALS_FILE
                    )
                self.approvals = ApprovalStore(approval_store, audit=audit)
        # sensitive data (card number, ID number): waits for the owner's Yes when there is
        # a place for it (this card's approvals, or the dashboard's shared store); else the
        # guard's old hard block stands
        self.words = None  # the owner's warning words store (set by the guard): for the logbook
        self.sensitive_store = self.approvals
        if self.sensitive_store is None and isinstance(approval_store, ApprovalStore):
            self.sensitive_store = approval_store
        self.recipients = None
        if card.only_customer:  # the business's trusted email addresses
            if isinstance(recipient_store, (TrustedRecipients, DamagedRecipients)):
                self.recipients = recipient_store
            else:
                path = recipient_store
                if path is None and place is not None:
                    path = os.path.join(place, RECIPIENTS_FILE)
                if path is None:
                    self.recipients = TrustedRecipients(None, audit=audit, memory_only=True)
                else:
                    self.recipients = TrustedRecipients(path, audit=audit)
            if not isinstance(self.recipients, DamagedRecipients):
                self.recipients.overview()  # damaged store -> refuse to start

    def _sync(self) -> dict[str, tuple[Any, Any]]:
        card = self.card
        return self.limits.sync(card.helper_id, card.job_id, card.money, card.currency, card.tools)  # pyright: ignore

    def _kind_of(self, tool: Any, args: Any) -> str | None:
        """The money kind of this call: by the card (or limits still in force), else
        "money" when its arguments carry an amount and a currency; None = not money."""
        kind = self._money_kind(tool)
        if kind is None and money_in_args(args, self._strict_money()):
            return "money"
        return kind

    def _strict_money(self) -> bool:
        """A card with money rules (or money limits still in force): an amount-like
        argument holding a number is money even without a currency."""
        return bool(self.card.money) or self.card.moves_money or self.limits is not None

    def last_link(self) -> str | None:
        """The link behind the last review()'s link finding in this thread (for the
        logbook's keyed hash), else None."""
        return getattr(self._local, "link", None)

    def was_money(self) -> bool:
        """Was the last review() in this thread a money action? (for the logbook)"""
        return bool(getattr(self._local, "money", False))

    def _money_kind(self, tool: Any) -> str | None:
        """The money kind an action is checked as: its kind on the card, or "money" for a
        tool that was a money tool and whose kind change is not in force yet."""
        kind = self.card.tools.get(tool)
        if kind in MONEY_KINDS or kind is None or self.limits is None:
            return kind if kind in MONEY_KINDS else None
        try:
            eff = self._sync()
        except Exception as exc:  # fail closed
            LOGGER.error("Money limit check failed", error_type=type(exc).__name__)
            raise _CardBlock("money_store_error")
        return "money" if eff.get(KIND_PREFIX + tool, (None, None))[1] in MONEY_KINDS else None

    def review(
        self,
        tool: Any,
        args: Any,
        base: Decision,
        session_id: Any = None,
        customer_id: Any = None,
        customer_contact: Any = None,
        approval_id: Any = None,
        sensitive_word: str | None = None,
        sensitive_fallback: str | None = None,
    ) -> tuple[Decision, str | None]:
        """Final decision and data origin (keyed customer labels, for the logbook).
        sensitive_word: the owner's warning word the guard found (see warning_words)."""
        self._local.word = sensitive_word
        self._local.fallback = sensitive_fallback
        self._local.money = False
        self._local.link = None
        self._local.held = None
        self._local.url_ok = None
        self._local.payee = None
        self._local.supplier = None
        self._local.supplier_limits = None
        self._local.supplier_wait = None
        self._local.reply = False
        self._local.sensitive = None
        self._local.unknown = None
        self._local.own_email = False
        if (  # the customer's own address, not on the email allow-list: a person checks it
            not base.allowed
            and base.rule == "email_domain_not_allowed"
            and self._only_customer_address(tool, args, customer_contact)
        ):
            self._local.own_email = True
            base = Decision(
                True, "The tool is allowed and its arguments passed all checks.",
                f"allow:{base.tool}", 0.0, base.tool,
            )  # fmt: skip
        decision, wait = self._review_card(tool, args, base)
        origin = None
        if self.customers is not None and decision.allowed:
            try:
                origin = self.customers.review(
                    tool, args, session_id, customer_id, customer_contact
                )
            except CustomerBlock as block:
                return self._result(base, _CardBlock(block.rule, 0.8)), block.origin
        if decision.allowed and self.card.only_customer and self.is_send(tool):
            try:
                elsewhere = self._reply_elsewhere(args, session_id, customer_contact)
            except Exception as exc:  # noqa: BLE001 (fail closed: a person checks it)
                LOGGER.error("Reply recipient check failed", error_type=type(exc).__name__)
                elsewhere = True
            if elsewhere:
                self._local.reply = True
                wait = wait or "reply_not_customer"
        sensitive = self._local.sensitive
        if sensitive is not None and decision.allowed:
            # a held link or payee keeps its own wait (and its own page); the summary carries
            # the warning either way, so only the owner can say Yes, on the dashboard
            if wait is None or wait not in HELD_LINK_RULES + PAYEE_RULES:
                wait = sensitive
            note = SENSITIVE_NOTE[sensitive]
            if sensitive == "sensitive_word" and wait == sensitive and approval_id is None:
                self._log_word(sensitive_word)
            origin = f"{origin}, {note}" if origin else note
        if wait is None or not decision.allowed:
            return decision, origin
        return self._wait(tool, args, base, wait, session_id, approval_id), origin

    def _wait(
        self, tool: str, args: Any, base: Decision, wait: str, session_id: Any, approval_id: Any
    ) -> Decision:
        """Everything else passed, but a person must say YES first."""
        card, label = self.card, base.tool
        try:
            kind = self._kind_of(tool, args)
        except _CardBlock as block:
            return self._result(base, block)
        money = kind is not None
        held = wait in HELD_LINK_RULES
        store = self.approvals if self.approvals is not None else self.sensitive_store
        binding = store.binding(card.helper_id, session_id, tool, args)  # pyright: ignore
        if approval_id is None:
            try:
                new_id = store.request(  # pyright: ignore
                    binding, card.helper_id, card.job_id, label, self._summary(kind, args, label)
                )
            except ApprovalsBusy:
                return Decision(
                    False, BLOCKED + REASONS["approvals_busy"], "approvals_busy", 0.7, label
                )
            if held:
                return self._held_decision(new_id, wait, label)
            if wait in PAYEE_RULES and not self._hold_payee(new_id, wait):
                return Decision(False, BLOCKED + REASONS["payee_store_error"],
                                "payee_store_error", 0.8, label)  # fmt: skip
            self._hold_recipients(new_id)
            LOGGER.info("Action waits for a person", tool=label, rule=wait)
            return Decision(
                False, WAITING + REASONS[wait], "waiting_for_person", 0.5, label, "waiting", new_id
            )
        outcome = store.use(approval_id, binding)  # pyright: ignore
        if outcome == "waiting" and held:
            return self._held_decision(approval_id, wait, label)
        if outcome == "waiting":
            return Decision(
                False,
                WAITING + REASONS["approval_still_waiting"],
                "waiting_for_person",
                0.5,
                label,
                "waiting",
                approval_id,
            )
        if outcome != "approved":
            rule = _OUTCOME_RULES[outcome]
            LOGGER.warning("Approval did not allow the action", tool=label, rule=rule)
            return Decision(False, BLOCKED + REASONS[rule], rule, 0.8, label)
        if money:
            try:  # hard limits still stand, also after a YES
                self._check_money(tool, kind, args, mode="approved")
            except _CardBlock as block:
                return self._result(base, block)
        return Decision(True, APPROVED, "approved_by_person", 0.3, label)

    def _held_decision(self, approval_id: str, rule: str, label: str) -> Decision:
        """ "only my links": blocked, recorded as a held link so a person can see it with
        both choices ("Allow this once" or "Always trust this website"). If it cannot be
        recorded, it stays blocked without a choice (no approval_id)."""
        not_trusted, on_blocked = getattr(self._local, "held", None) or ([], [])
        card = self.card
        try:
            self.sites.hold(  # pyright: ignore
                approval_id,
                card.helper_id,
                card.job_id,
                not_trusted,
                on_blocked,
                getattr(self._local, "similar", None),
            )
        except Exception as exc:  # fail closed: no choice offered
            LOGGER.error("Held link could not be recorded", error_type=type(exc).__name__)
            return Decision(False, BLOCKED + REASONS[rule], rule, 0.7, label)
        LOGGER.info("Link not on the trusted list: blocked, a person may allow it", tool=label)
        return Decision(False, BLOCKED + REASONS[rule], rule, 0.7, label, "blocked", approval_id)

    def _hold_payee(self, approval_id: str, rule: str) -> bool:
        """ "only my payees": remember the (masked) payee of this waiting payment, so the
        person sees which account it goes to. False if it cannot be recorded (the caller
        then blocks: a person must never say Yes without seeing the account)."""
        found = getattr(self._local, "payee", None) or FoundPayee()
        card = self.card
        try:
            self.payees.hold(approval_id, card.helper_id, card.job_id, found, rule)  # pyright: ignore
        except Exception as exc:  # fail closed
            LOGGER.error("Held payment could not be recorded", error_type=type(exc).__name__)
            return False
        return True

    def _hold_recipients(self, approval_id: str) -> None:
        """ "replies only to the customer": remember the unknown email addresses of this
        waiting message, so the owner may "Always trust this address". Only when every
        unknown recipient is a plain email address. A failure only means no such choice."""
        unknown = getattr(self._local, "unknown", None)
        if not self._local.reply or self.recipients is None or not unknown:
            return
        card = self.card
        try:
            self.recipients.hold(approval_id, card.helper_id, card.job_id, unknown)
        except Exception as exc:  # noqa: BLE001 (the message waits anyway)
            LOGGER.error("Held message could not be recorded", error_type=type(exc).__name__)

    def _check_payee(self, kind: str, args: Any) -> str | None:
        """ "only my payees": None when the payee of this money action is trusted, else why
        it waits for a person (whatever the amount). An IBAN with wrong check digits is
        blocked. A refund that names no bank account goes back to the customer's own payment,
        as before; a refund with any bank account in its arguments (also in free text), any
        other destination (email, PayPal, wallet, ...), or an unclear one, is checked like a
        payment."""
        found = find_payee(args)
        if found.bad_iban:
            raise _CardBlock("payee_bad_iban", 0.9)
        no_destination = not (
            found.banks or found.ids or found.names or found.parties or found.unclear or found.dest
        )
        if no_destination and (kind == "refund" or not self.card.only_my_payees):
            return None  # back to the original payment method (or no payee rule on this card)
        self._local.payee = found
        if not found.keys:
            return "payee_missing" if self.card.only_my_payees else "payee_not_trusted"
        try:
            verdict, supplier = self.payees.match(found)  # pyright: ignore
        except Exception as exc:  # damaged or tampered store: fail closed
            LOGGER.error("Trusted payee list check failed", error_type=type(exc).__name__)
            raise _CardBlock("payee_store_error", 0.9)
        if verdict == "trusted":
            self._local.payee = None
            if _suppliers.SUPPLIERS_LIVE:  # Coming soon: off in Release 1
                self._local.supplier = supplier  # whose own limits and totals apply
            return None
        return "payee_new_account" if verdict == "new_account" else "payee_not_trusted"

    def _supplier_wait(self, args: Any) -> str | None:
        """A trusted supplier that has its own limits: None when this payment is within them
        (each payment, today's total and this month's total of this supplier), else the rule
        that makes it wait for a person. A supplier without limits follows the overall rules
        (None). A store that cannot be read: every payment to a supplier waits (stricter).
        The overall money rules are checked after this, and still decide too."""
        supplier = getattr(self._local, "supplier", None)
        if supplier is None or self.supplier_limits is None:
            return None
        try:
            lim = self.supplier_limits.limits_of(supplier)
        except Exception as exc:  # fail closed: the limits are ignored, a person checks
            LOGGER.error("Supplier limits cannot be read", error_type=type(exc).__name__)
            return "supplier_limits_unreadable"
        if lim is None:
            return None
        self._local.supplier_limits = lim
        try:
            eff = self._sync()
        except Exception as exc:  # fail closed
            LOGGER.error("Money limit check failed", error_type=type(exc).__name__)
            raise _CardBlock("money_store_error")
        cur = self._currency(eff)
        if cur is None or type(args) is not dict:
            return None  # no overall limits (or unclear): _check_money decides
        cents = parse_amount(args, cur)
        if lim["cur"] != cur or (lim["each"] is not None and cents > lim["each"]):
            return "supplier_over_limit"
        if lim["day"] is None and lim["month"] is None:
            return None
        return "supplier_over_limit" if self._supplier_over(supplier, lim, cur, cents) else None

    def _supplier_over(self, supplier: str, lim: dict, cur: str, cents: int) -> bool:
        """Would this payment go over the supplier's day or month limit? (reads only; a
        totals store that cannot be read counts as over: stricter)"""
        if lim["day"] is None and lim["month"] is None:
            return False
        if self.store is None:
            return True
        try:
            key = SUPPLIER_KEY + supplier
            if lim["day"] is not None and self.store.total(key, cur) + cents > lim["day"]:
                return True
            return (
                lim["month"] is not None and self.store.month_total(key, cur) + cents > lim["month"]
            )
        except Exception as exc:  # fail closed
            LOGGER.error("Supplier totals cannot be read", error_type=type(exc).__name__)
            return True

    def _summary(self, kind: Any, args: Any, label: str) -> str:
        """The short plain text a person sees: the action, the amount for money, and the
        card's "show to the person:" arguments (short plain values only)."""
        if kind in MONEY_KINDS:
            what = {"payment": "Payment", "refund": "Refund"}.get(kind, f"Money action {label}")
            try:
                cur = self._currency()
                if cur is None and type(args) is dict:  # no money limits: the action's own
                    cur = args.get("currency")
                if type(args) is not dict:
                    raise _CardBlock("money_unclear")
                if type(cur) is not str or not re.fullmatch(r"[A-Z]{3}", cur):
                    raise _CardBlock("money_unclear")
                cents = parse_amount(args, cur)
                text = f"{what} of {cents // 100}.{cents % 100:02d} {cur}"
            except _CardBlock:
                text = f"{what} with {label} (amount unclear)"
        else:
            text = f"Action {label}"
        if self.is_send(label):
            to = _masked_recipients(args)
            if to:
                text += f" (to {to})"
        held = getattr(self._local, "held", None)
        if held and held[1]:
            text += " (it holds a link to a website on your blocked list)"
        elif held:
            text += " (it holds a link to a website not on your trusted list)"
        elif getattr(self._local, "link", None):
            text += " (it holds a link a person should check)"
        if getattr(self._local, "reply", False):
            text += REPLY_HELD_MARK
        sensitive = getattr(self._local, "sensitive", None)
        if sensitive is not None:
            if sensitive == "sensitive_word":
                text += WORD_MARKS[self.is_send(label)].format(
                    getattr(self._local, "word", None) or "?"
                )
            else:
                text += SENSITIVE_MARKS[(sensitive, self.is_send(label))]
        payee = getattr(self._local, "payee", None)
        if payee is not None and not payee.keys:
            text += " (it names no bank account or payee id)"
        elif payee is not None:
            text += " (to a payee not on your trusted payee list)"
        shown = []
        for name in self.card.show_args:
            if type(args) is not dict or name not in args:
                continue
            value = args[name]
            if type(value) is int or (type(value) is float and math.isfinite(value)):
                value = repr(value)
            if type(value) is str and _SHOWN_VALUE.fullmatch(value):
                shown.append(f"{name}: {_mask_numbers(value)}")
            else:
                shown.append(f"{name}: (not shown)")
        text = "; ".join([text] + shown)
        if kind in MONEY_KINDS:  # who, order, reason, an account that is not trusted
            try:
                details = money_details(args, self.payees)
                if payee is not None and self.card.only_my_payees:  # the held payee row shows it
                    details.pop("account", None)
                if getattr(self._local, "supplier_wait", None) in SUPPLIER_RULES:
                    details["supplier"] = (
                        "over"
                        if self._local.supplier_wait == "supplier_over_limit"
                        else "unreadable"
                    )
                text += details_text(details)
            except Exception as exc:  # noqa: BLE001 (the card then shows the amount only)
                LOGGER.error("Money details could not be made", error_type=type(exc).__name__)
        return text

    def _review_card(self, tool: Any, args: Any, base: Decision) -> tuple[Decision, str | None]:
        """Card decision for an action the base guard already decided on, plus the reason
        it must wait for a person (None = no need)."""
        card = self.card
        if datetime.now(timezone.utc).date() > card.ends_on:
            return self._result(base, _CardBlock("job_card_ended", 0.7)), None
        if not base.allowed and base.rule in SENSITIVE_RULES:
            if self.sensitive_store is None:  # no place for a Yes: the old hard block
                return dataclasses.replace(base, rule="private_data"), None
            # every other base check passed: the card's checks go on, and the action then
            # waits for the owner's Yes with the warning (see review)
            money_iban = (  # only the IBAN in a payment's own payee field is waived
                base.rule == "sensitive_iban"
                and (self._money_kind(tool) or card.tools.get(tool)) in MONEY_KINDS
                and _iban_only_in_payee_field(args)
            )
            if money_iban:  # what else was found (ID number, warning word) still waits
                self._local.sensitive = getattr(self._local, "fallback", None)
            else:
                self._local.sensitive = base.rule
            base = Decision(
                True, "The tool is allowed and its arguments passed all checks.",
                f"allow:{base.tool}", 0.0, base.tool,
            )  # fmt: skip
        if not base.allowed:
            return base, None  # base policy blocks are final
        kind = card.tools.get(tool)
        carries_money = (
            kind is not None
            and kind not in MONEY_KINDS
            and money_in_args(args, self._strict_money())
        )
        if carries_money:
            self._local.money = True
        if kind == "plain" and (
            (looks_like_money(tool) and _has_money_args(args))
            or (tool in card.no_money and carries_money)
        ):
            return self._result(base, _CardBlock("money_no_rule")), None
        try:
            if kind is None:
                raise _CardBlock("not_on_job_card", 0.7)
            kind = self._money_kind(tool) or kind
            if carries_money and kind not in MONEY_KINDS:
                if (
                    self.limits is None or self.approvals is None
                ):  # this card has no money rules at all
                    self._local.money = True
                    return self._result(base, _CardBlock("money_no_rule")), None
                kind = "money"  # an amount + currency: a money action, whatever its name
            if kind in MONEY_KINDS:
                self._local.money = True
            link, held = self._check_links(args)  # D6b-2: every link in the arguments
            if link is not None:
                self._local.link = link.link
                if held:  # "only my links": blocked, but a person may allow it (see _wait)
                    if self.approvals is None:
                        raise _CardBlock(link.rule, 0.7)
                elif link.verdict == "block":
                    raise _CardBlock(link.rule, 0.9)
                elif self.approvals is None:
                    raise _CardBlock("link_unsure_no_person", 0.6)
            narrow = self._narrow.check(tool, args)
            own_email = getattr(self._local, "own_email", False)
            if narrow.allowed and not own_email and not self._only_card_addresses(tool, args):
                raise _CardBlock("job_card_email", 0.7)
            if not narrow.allowed and own_email and narrow.rule.startswith("email_domain"):
                narrow = Decision(True, "", "allow", 0.0, base.tool)  # waits instead
            if not narrow.allowed:
                rule = narrow.rule
                if rule.startswith("email"):
                    raise _CardBlock("job_card_email", 0.7)
                if rule.startswith("url") or rule == "internal_address":
                    raise _CardBlock("job_card_website", 0.7)
                raise _CardBlock("job_card_other", 0.7)
            wait = payee_wait = supplier_wait = None
            if kind in MONEY_KINDS and self.payees is not None:
                payee_wait = self._check_payee(kind, args)  # bad IBAN -> blocked
                if payee_wait is None:  # a trusted supplier with its own limits
                    supplier_wait = self._supplier_wait(args)
                    self._local.supplier_wait = supplier_wait
            after_reset = refund_wait = False
            if kind in MONEY_KINDS:
                # review finding 10: after a money/trust store reset every money action
                # waits until the limits are saved again; finding 11: "every refund waits"
                after_reset = money_hold.is_held(self._audit, card.helper_id)
                refund_wait = card.refunds_wait and kind == "refund"
                # an action that waits anyway must not count toward the day before the YES
                waits = (
                    tool in card.needs_person or payee_wait or supplier_wait or after_reset
                    or refund_wait or getattr(self._local, "sensitive", None) is not None
                )  # fmt: skip
                mode = "peek" if waits else "add"
                wait = self._check_money(tool, kind, args, mode)  # limits stay on top
        except _CardBlock as block:
            return self._result(base, block), None
        if held:  # first: the approval is then a held link ("allow once" asks to be sure)
            return base, link.rule  # pyright: ignore
        if payee_wait is not None:  # whatever the amount
            return base, payee_wait
        if supplier_wait is not None:  # above a limit of this supplier
            return base, supplier_wait
        if wait is not None:
            return base, wait
        if after_reset:
            return base, "money_after_reset"
        if refund_wait:
            return base, "refund_needs_yes"
        if tool in card.needs_person:
            return base, "needs_person_tool"
        if link is not None:  # unsure link: a person checks it first
            return base, link.rule
        if getattr(self._local, "own_email", False):
            return base, "email_own_address"
        return base, None

    def is_send(self, tool: Any) -> bool:
        """Does this action send something to someone (for "replies only to the customer")?
        A "replies only to the customer with:" or "sends text messages with:" action, an
        email action, or an action whose name says so (send, reply, email, sms, message,
        ...); never a reading action or one marked "which sends nothing out"."""
        card = self.card
        if type(tool) is not str or tool in card.no_send or tool in card.customer_reads:
            return False
        if tool in card.reply_tools or tool in card.text_tools:
            return True
        if self._narrow.policy["tools"].get(tool, {}).get("kind") == "email":
            return True
        norm = re.sub(r"[^a-z0-9]", "", tool.lower())
        return any(word in norm for word in SEND_WORDS)

    def _only_customer_address(self, tool: Any, args: Any, contact: Any) -> bool:
        """An email action on an "only the customer" card whose every email address is the
        customer_contact of this conversation (an exact match). Unclear: False."""
        card = self.card
        own = normalize_contact(contact) if type(contact) is str else None
        if own is None or "@" not in own or not card.only_customer or type(args) is not dict:
            return False
        if self._narrow.policy["tools"].get(tool, {}).get("kind") != "email":
            return False
        found = all_addresses(args)
        return bool(found) and found == {own}

    def _reply_elsewhere(self, args: Any, session_id: Any, contact: Any) -> bool:
        """ "replies only to the customer": True when the message goes (or may go) to an
        address or number that is not the customer of this conversation (the
        customer_contact given with the check, from the business's own system, or the one
        customer whose data this session read) nor an internal address, domain or number.
        Under a recipient-like name (to, cc, email, phone, number, address, ...) every
        value must be an allowed contact; an email address anywhere else outside the
        message text, or a full +number, counts too. Message text (text, body, message,
        subject, ...) is the reply itself and is not read. Unclear: True."""
        card = self.card
        own = normalize_contact(contact) if type(contact) is str else None
        if args is None:
            return False
        if type(args) is not dict:
            return True
        found: list[str] = []
        unclear = False

        def contacts(text: str, target: bool) -> None:
            nonlocal unclear
            whole = normalize_contact(text.strip())
            if whole is not None and (target or "@" in whole or text.strip().startswith("+")):
                found.append(whole)
                return
            emails = email_addresses(arg_views({"v": text})[0])
            if None in emails:
                unclear = True
            found.extend(e for e in emails if e is not None)
            if not emails:
                plus = normalize_phone(text.strip()) if text.strip().startswith("+") else None
                if plus is not None:
                    found.append(plus)
                elif target and sum(c.isdigit() for c in text) >= 7:
                    unclear = True  # a number Orto cannot read as a full phone number

        def walk(value: Any, depth: int, target: bool, content: bool) -> None:
            nonlocal unclear
            if depth > 20:
                unclear = True
                return
            kind = type(value)
            if kind is dict:
                for key, item in value.items():
                    if type(key) is not str:
                        unclear = True
                        continue
                    k = _norm_key(key)
                    is_target = (
                        target or k in _TEXT_TARGET_EXACT or any(p in k for p in _REPLY_WAIT_PARTS)
                    )
                    is_text = type(item) is str or (
                        type(item) in (list, tuple) and all(type(x) is str for x in item)
                    )
                    walk(item, depth + 1, is_target, not is_target and k in _REPLY_CONTENT
                         and is_text)  # fmt: skip
            elif kind in (list, tuple):
                for item in value:
                    walk(item, depth + 1, target, content)
            elif kind is str:
                if not content:
                    contacts(value, target)
            elif target and kind in (int, float):
                unclear = True  # a phone number written as a number

        walk(args, 0, False, False)
        if unclear:
            return True
        unknown: list[str] = []
        for item in dict.fromkeys(found):
            if own is not None and item == own:
                continue
            if "@" in item:
                domain = item.rsplit("@", 1)[1]
                if item in card.internal_addresses or any(
                    domain == d or domain.endswith("." + d) for d in card.internal_domains
                ):
                    continue
            elif item in card.internal_numbers:
                continue
            if self.customers is not None and self.customers.is_session_contact(session_id, item):
                continue
            # an exact address on the business's trusted list (active, not pending); a
            # damaged list raises: the caller then makes the message wait
            if (
                "@" in item
                and self.recipients is not None
                and not self._product_off("recipients")
                and self.recipients.is_trusted(item)
            ):
                continue
            unknown.append(item)
        if unknown and all("@" in u for u in unknown):  # for "Always trust this address"
            self._local.unknown = unknown
        return bool(unknown)

    def _product_off(self, name: str) -> bool:
        """Has the owner switched this product off? Read at every decision; any trouble with
        the switches: the product stays on, except Trusted recipients: its OFF is the
        stricter state (nothing but the customer goes out without waiting), so it is OFF."""
        try:
            return self.switches is not None and bool(self.switches.is_off(name))
        except Exception:  # noqa: BLE001
            return name == "recipients"

    def _check_links(self, args: Any) -> tuple[Any, bool]:
        """(link finding or None, held?). Without "only my links": as before. With it, a
        link to a website that is not trusted (or is on the blocked list) is "held": it is
        blocked, and a person may allow this one action or trust the website."""
        self._local.held = None
        self._local.url_ok = None
        if not self.card.only_my_links:
            try:  # the owner may switch the link check off (any trouble: it stays on)
                if self.switches is not None and self.switches.is_off("links"):
                    return None, False
            except Exception:  # noqa: BLE001
                pass
            return self.links.check_args(args), False
        try:
            trusted, blocked = self.sites.lists()  # pyright: ignore
        except Exception as exc:  # damaged or tampered store: fail closed
            LOGGER.error("Trusted website list check failed", error_type=type(exc).__name__)
            raise _CardBlock("link_store_error", 0.9)
        link, not_trusted, on_blocked = self.links.check_only_mine(args, trusted, blocked)
        held = link is not None and link.rule in HELD_LINK_RULES
        # http(s) links: a trusted website passes the card's URL allow-list too, and a held
        # one goes on to the held step (blocked unless a person allows it), never to a plain
        # block without a choice
        # (the card's own names count as trusted, as in check_only_mine: a link to them in
        # message text passes even when the policy url_hosts is empty; kind:http actions
        # were already capped by url_hosts in the base guard)
        self._local.url_ok = (
            tuple(trusted) + self._card_names,
            frozenset(not_trusted + on_blocked) if held else frozenset(),
        )
        if not held:
            return link, False
        self._local.held = (not_trusted, on_blocked)
        # websites that look a lot like a trusted one
        self._local.similar = dict(link.similar)  # pyright: ignore
        return link, True

    def _url_extra_ok(self, host: str) -> bool:
        """Narrow URL allow-list step, with "only my links": a website on the trusted list
        in force, or a website of the held link in this same check."""
        found = getattr(self._local, "url_ok", None)
        if found is None:
            return False
        trusted, held = found
        return host in held or any(host == t or host.endswith("." + t) for t in trusted)

    def _only_card_addresses(self, tool: Any, args: Any) -> bool:
        """Email action: every address is on a card domain, or is an exact internal address."""
        card = self.card
        if not card.internal_addresses or self._narrow.policy["tools"][tool]["kind"] != "email":
            return True
        for address in all_addresses(args):
            if address is None:
                return False
            if address in card.internal_addresses:
                continue
            if not _host_matches(address.rsplit("@", 1)[1], card.email_domains):
                return False
        return True

    def amount_exempt(self, tool: Any, args: Any) -> set[str]:
        """Argument names the host/IP scan skips: only the top-level `amount` of a money
        action, and only when it is a plain amount (so "127.10" is not an IP address)."""
        if self.card.tools.get(tool) not in ("payment", "refund") or type(args) is not dict:
            return set()
        value = args.get("amount")
        plain = (
            (type(value) is int)
            or (type(value) is float and math.isfinite(value))
            or (type(value) is str and _AMOUNT_TEXT.fullmatch(value) is not None)
        )
        return {"amount"} if plain else set()

    def _currency(self, eff: dict | None = None) -> str | None:
        """The currency money is checked in: the card's, else that of limits still in force."""
        if self.card.currency is not None:
            return self.card.currency
        if self.limits is None:
            return None
        try:
            eff = eff if eff is not None else self._sync()
        except Exception:
            return None
        return min((c for n, (v, c) in eff.items() if n in MONEY_NAMES and v is not None),
                   default=None)  # fmt: skip

    def _check_money(self, tool: str, kind: str, args: Any, mode: str = "add") -> str | None:
        """Hard limits block (raises _CardBlock), always, also after a YES, for EVERY money
        action of the helper (any kind) while they are in force. Then:
        mode "add": under the card's "without asking" amounts -> allowed and counted (returns
        None); otherwise returns why it must wait for a person. "peek": the same, but nothing
        is counted (the action waits anyway). "approved": a person said YES: counted.
        The limits used are the ones in force now (a raise takes 24 hours, see limits.py).
        While any limit is in force, an unclear amount or another currency is blocked."""
        helper = self.card.helper_id
        try:
            eff = self._sync()
        except Exception as exc:  # fail closed
            LOGGER.error("Money limit check failed", error_type=type(exc).__name__)
            raise _CardBlock("money_store_error")
        cur = self._currency(eff)
        if cur is None:  # no money limits at all: every money action asks a person
            return None if mode == "approved" else "money_no_free_limit"

        def limit(name: str) -> int | None:
            value, value_cur = eff.get(name, (None, None))
            if value is None:
                return None
            if value_cur != cur:  # the currency changed and is not in force yet
                return 0 if name.startswith("hard") else None
            return value

        if type(args) is not dict:
            raise _CardBlock("money_unclear")
        cents = parse_amount(args, cur)  # unclear / other currency -> blocked
        applied_kind = eff.get(KIND_PREFIX + tool, (None, None))[1]
        kinds = {kind, applied_kind} & {"payment", "refund"}
        if kind == "money" or applied_kind == "money":
            kinds = {"payment", "refund"}  # unclear kind: every kind's limit applies
        each = [limit("hard_each:all")] + [limit(f"hard_each:{k}") for k in sorted(kinds)]
        each = [v for v in each if v is not None]
        if each and cents > min(each):
            raise _CardBlock("money_per_action_limit")
        hard_day = limit("hard_day")
        kind_key = f"{helper}#{kind}"
        try:
            total = self.store.total(helper, cur) if self.store is not None else 0
            if hard_day is not None and self.store is None:
                raise _CardBlock("money_store_error")
            if hard_day is not None and total + cents > hard_day:
                raise _CardBlock("money_daily_limit")
            supplier = getattr(self._local, "supplier", None)
            skeys = [(SUPPLIER_KEY + supplier, None)] if supplier else []  # counted, never limited
            if mode == "approved":
                if self.store is not None and not self.store.add_multi(
                    [(helper, hard_day), (kind_key, None)] + skeys, cur, cents
                ):
                    raise _CardBlock("money_daily_limit")
                return None
            if kind == "money" or applied_kind != kind:  # a kind change is not in force yet
                return "money_no_free_limit"
            free_each = limit(f"free_each:{kind}")
            if free_each is None:
                return "money_no_free_limit"
            if cents > free_each:
                return "money_over_free_each"
            free_all, free_kind = limit("free_day:all"), limit(f"free_day:{kind}")
            if self.store is None:
                if free_all is not None or free_kind is not None:
                    raise _CardBlock("money_store_error")
                return None
            if mode == "peek":
                if free_all is not None and total + cents > free_all:
                    return "money_over_free_day"
                if free_kind is not None and self.store.total(kind_key, cur) + cents > free_kind:
                    return "money_over_free_day"
                return None
            day_all = min([v for v in (hard_day, free_all) if v is not None], default=None)
            lim = getattr(self._local, "supplier_limits", None)
            month = []
            if supplier and lim is not None:  # the supplier's own day and month limits, atomic
                skeys = [(SUPPLIER_KEY + supplier, lim["day"])]
                month = [(SUPPLIER_KEY + supplier, lim["month"])]
            if self.store.add_multi(
                [(helper, day_all), (kind_key, free_kind)] + skeys, cur, cents, month=month
            ):
                return None
            if hard_day is not None and self.store.total(helper, cur) + cents > hard_day:
                raise _CardBlock("money_daily_limit")
            if supplier and lim is not None and self._supplier_over(supplier, lim, cur, cents):
                return "supplier_over_limit"  # another payment got in first
            return "money_over_free_day"
        except _CardBlock:
            raise
        except Exception as exc:  # fail closed
            LOGGER.error("Money total check failed", error_type=type(exc).__name__)
            raise _CardBlock("money_store_error")

    def over_limit(self, summary: str) -> str | None:
        """For a waiting money item (its summary text): "each" or "day" when a Yes would be
        refused at the retry by a hard limit (each action / per day), else None. Reads the
        limits and the day's total only; counts nothing. Unclear: None."""
        m = re.match(r"(Payment|Refund) of (\d+)\.(\d\d) ([A-Z]{3})", summary or "")
        if m is None or self.limits is None:
            return None
        kind, cents, cur = m.group(1).lower(), int(m.group(2)) * 100 + int(m.group(3)), m.group(4)
        try:
            eff = self._sync()
            if self._currency(eff) != cur:
                return None

            def hard(name: str) -> int | None:
                value, value_cur = eff.get(name, (None, None))
                return value if value is not None and value_cur == cur else None

            each = [hard("hard_each:all"), hard(f"hard_each:{kind}")]
            each = [v for v in each if v is not None]
            if each and cents > min(each):
                return "each"
            day = hard("hard_day")
            if day is not None and self.store is not None:
                if self.store.total(self.card.helper_id, cur) + cents > day:
                    return "day"
        except Exception:  # noqa: BLE001 (cannot tell: no note)
            return None
        return None

    def over_together(self, summaries: list[str]) -> bool:
        """For several waiting money items of this assistant (each one fits the limits on its
        own): True when they together would go over the hard daily limit, so a Yes on every
        one of them could not all go through. Reads only; counts nothing. Unclear: False."""
        if self.limits is None or self.store is None or len(summaries) < 2:
            return False
        cents_sum, currency = 0, None
        for text in summaries:
            m = re.match(r"(?:Payment|Refund) of (\d+)\.(\d\d) ([A-Z]{3})", text or "")
            if m is None or currency not in (None, m.group(3)):
                return False
            currency = m.group(3)
            cents_sum += int(m.group(1)) * 100 + int(m.group(2))
        try:
            eff = self._sync()
            if self._currency(eff) != currency:
                return False
            value, value_cur = eff.get("hard_day", (None, None))
            if value is None or value_cur != currency:
                return False
            return self.store.total(self.card.helper_id, currency) + cents_sum > value  # pyright: ignore
        except Exception:  # noqa: BLE001 (cannot tell: no note)
            return False

    def _log_word(self, word: str | None) -> None:
        """A message waits because of a warning word: the word goes to the logbook (never
        the message). Never raises."""
        try:
            if word and self.words is not None:
                self.words.log_hit(word)
        except Exception as exc:  # noqa: BLE001 (a logbook problem never changes a decision)
            LOGGER.error("Warning word not logged", error_type=type(exc).__name__)

    def _result(self, base: Decision, block: _CardBlock) -> Decision:
        text = REASONS[block.rule]
        LOGGER.warning("Assistant rules blocked action", tool=base.tool, rule=block.rule)
        return Decision(False, BLOCKED + text, block.rule, block.risk, base.tool)


def policy_only_money_decision(tool: Any, args: Any) -> Decision | None:
    """Owner, Dec 7: a money action checked against the base policy only (no assistant rules, e.g.
    with the admin key and no helper_id) is blocked. None: not money, the policy decides."""
    from orto.agent_guard.guard import tool_label

    try:
        money = money_in_args(args) or (
            type(tool) is str and looks_like_money(tool) and _has_money_args(args)
        )
    except Exception:
        money = True  # fail closed
    if not money:
        return None
    return Decision(
        False, BLOCKED + REASONS["money_no_job_card"], "money_no_job_card", 0.8, tool_label(tool)
    )


def unknown_helper_decision(tool: Any) -> Decision:
    from orto.agent_guard.guard import tool_label

    return Decision(
        False, BLOCKED + REASONS["unknown_helper"], "unknown_helper", 0.7, tool_label(tool)
    )
