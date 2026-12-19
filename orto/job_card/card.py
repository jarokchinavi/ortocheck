"""Assistant rules: a small plain-words file that keeps one AI helper to the job it was hired for.

Every line is one fixed sentence pattern (see PATTERNS_HELP). A line that does not match
exactly one pattern is refused with a message showing the line; nothing is ever guessed.

    helper: support-bot
    job id: support-desk-2026
    job: Answers customer questions about orders and sends short replies.
    mode: enforce
    ends on: 2027-03-31
    may use search_docs
    may use send_email
    may send email to example.com
    may refund with issue_refund
    refunds up to 100 EUR
    no more than 500 EUR per day
    reads customer data with: get_order, get_customer
    internal domain: example.com
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal

from orto.agent_guard.guard import _ADDR

from .customer import normalize_phone

MAX_CARD_BYTES = 16_000
MAX_CARD_LINES = 200

_ID = r"[A-Za-z0-9_.-]{1,64}"
_DOMAIN = r"(?:\*\.)?[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,10}"
_NUM = r"[0-9]{1,9}(?:\.[0-9]{1,2})?"
_CUR = r"[A-Za-z]{3}"

# (name, regex). Keywords are case-insensitive; ids and domains are checked separately.
_PATTERNS = [
    ("helper", rf"helper: (?P<v>{_ID})"),
    ("job_id", rf"job id: (?P<v>{_ID})"),
    ("job", r"job: (?P<v>.{1,500})"),
    ("mode", r"mode: (?P<v>trial|enforce)"),
    ("ends", r"ends on: (?P<v>[0-9]{4}-[0-9]{2}-[0-9]{2})"),
    ("use", rf"may use (?P<v>{_ID})"),
    ("use_no_money", rf"may use (?P<v>{_ID}) which moves no money"),
    ("use_no_send", rf"may use (?P<v>{_ID}) which sends nothing out"),
    ("customer_read", rf"reads customer data with: (?P<v>{_ID}(?:, ?{_ID}){{0,19}})"),
    ("internal", rf"internal domain: (?P<v>{_DOMAIN})"),
    ("internal_address", r"internal address: (?P<v>[^\s,]{3,254}(?:, ?[^\s,]{3,254}){0,19})"),
    ("payment_tool", rf"may pay with (?P<v>{_ID})"),
    ("refund_tool", rf"may refund with (?P<v>{_ID})"),
    ("email", rf"may send email to (?P<v>{_DOMAIN})"),
    ("website", rf"may open website (?P<v>{_DOMAIN})"),
    ("limit", rf"(?P<kind>payments|refunds) up to (?P<n>{_NUM}) (?P<cur>{_CUR})"),
    (
        "limit_ok",
        rf"(?P<kind>payments|refunds) over (?P<n>{_NUM}) (?P<cur>{_CUR})"
        rf"(?:, (?P<n2>{_NUM}) (?P<cur2>{_CUR}) per day)? need my ok",
    ),
    ("daily", rf"no more than (?P<n>{_NUM}) (?P<cur>{_CUR}) per day"),
    ("daily_ok", rf"over (?P<n>{_NUM}) (?P<cur>{_CUR}) per day need my ok"),
    (
        "free",
        rf"may (?P<kind>refund|pay) without asking up to (?P<n>{_NUM}) (?P<cur>{_CUR}) each"
        rf"(?:, (?P<n2>{_NUM}) (?P<cur2>{_CUR}) per day)?",
    ),
    ("never_each", rf"never more than (?P<n>{_NUM}) (?P<cur>{_CUR}) each"),
    ("never_day", rf"never more than (?P<n>{_NUM}) (?P<cur>{_CUR}) per day"),
    (
        "limit_person",
        rf"needs a person for (?P<kind>payments|refunds) over (?P<n>{_NUM}) (?P<cur>{_CUR})"
        rf"(?:, (?P<n2>{_NUM}) (?P<cur2>{_CUR}) per day)?",
    ),
    ("needs_person", rf"needs a person for: (?P<v>{_ID}(?:, ?{_ID}){{0,19}})"),
    ("links_person", r"needs a person for unsure links"),
    ("only_my_links", r"only my links"),
    ("only_my_payees", r"only my payees"),
    ("only_customer", r"replies only to the customer"),
    ("refunds_wait", r"every refund waits for my yes"),
    ("show", rf"show to the person: (?P<v>{_ID}(?:, ?{_ID}){{0,2}})"),
    ("text_tools", rf"sends text messages with: (?P<v>{_ID}(?:, ?{_ID}){{0,19}})"),
    ("reply_tools", rf"replies only to the customer with: (?P<v>{_ID}(?:, ?{_ID}){{0,19}})"),
    ("internal_number", r"internal number: (?P<v>[+0-9 ().-]{8,32}(?:, ?[+0-9 ().-]{8,32}){0,19})"),
]
# re.ASCII: look-alike letters (U+017F, U+0131, U+212A, ...) never match a-z.
_COMPILED = [(name, re.compile(rx, re.IGNORECASE | re.ASCII)) for name, rx in _PATTERNS]

# An action whose name looks like money is a money action (it waits for a person's YES
# unless a "without asking" line covers it), unless it is marked "which moves no money".
MONEY_TOOL_WORDS = (
    "pay", "refund", "transfer", "charge", "invoice", "wire", "withdraw", "money",
    "credit", "debit", "purchase", "order", "deposit", "reimburs", "settle", "rebate",
    "remit", "cash", "payout", "voucher", "compensat", "creditaccount", "topup",
)  # fmt: skip


# "show to the person:" may never name an argument that holds free text or contact details
SHOW_REFUSED_WORDS = (
    "body", "message", "text", "content", "msg", "caption", "note", "comment",
    "description", "subject", "html", "reply", "prompt", "email", "phone", "address",
)  # fmt: skip


def looks_like_money(tool: str) -> bool:
    norm = re.sub(r"[^a-z0-9]", "", str(tool).lower())
    return any(word in norm for word in MONEY_TOOL_WORDS)


# "internal domain:" must be your own company, never a public suffix or a shared/free-mail
# domain (small offline list).
SHARED_DOMAINS = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz",
    "co.jp", "co.za", "co.in", "com.br", "com.cn", "com.mx", "com.tr", "com.sg", "co.kr",
    "github.io", "gitlab.io", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev",
    "workers.dev", "blogspot.com", "azurewebsites.net", "cloudfront.net", "appspot.com",
    "amazonaws.com", "firebaseapp.com", "web.app", "onrender.com", "fly.dev", "ngrok.io",
    "ngrok-free.app", "trycloudflare.com", "glitch.me", "repl.co", "duckdns.org",
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
    "yahoo.com", "ymail.com", "icloud.com", "me.com", "mac.com", "aol.com", "proton.me",
    "protonmail.com", "pm.me", "gmx.de", "gmx.net", "gmx.com", "web.de", "mail.com",
    "yandex.ru", "yandex.com", "mail.ru", "zoho.com", "qq.com", "163.com", "126.com",
    "tutanota.com", "tuta.io", "fastmail.com", "hey.com", "mailinator.com", "t-online.de",
})  # fmt: skip
_SUFFIX_FIRST = frozenset({"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go"})


def is_shared_domain(domain: str) -> bool:
    """A public suffix (com, co.uk, com.xx), a hosting suffix (github.io) or a free-mail
    domain: many unrelated people get addresses there."""
    labels = domain.lower().strip(".").split(".")
    if len(labels) < 2 or ".".join(labels) in SHARED_DOMAINS:
        return True
    return len(labels) == 2 and labels[0] in _SUFFIX_FIRST and len(labels[1]) == 2


# internal address: no leading/trailing/double dots, real domain labels, letters-only TLD
_PLAIN_ADDR = re.compile(
    r"[a-z0-9_+-]{1,64}(?:\.[a-z0-9_+-]{1,64}){0,10}"
    r"@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,10}[a-z]{2,63}",
    re.IGNORECASE | re.ASCII,
)

_SINGLE = {
    "helper": "helper:",
    "job_id": "job id:",
    "job": "job:",
    "mode": "mode:",
    "ends": "ends on:",
}

PATTERNS_HELP = """Lines Orto understands (one per line; lines starting with # are notes):
  helper: <name>                     job id: <name>
  job: <what this helper is for, in your own words>
  mode: enforce   ends on: YYYY-MM-DD
  may use <action>                   may send email to <domain>   may open website <host>
  may use <action> which moves no money   (for an action whose name sounds like money)
  Money waits for your OK unless a line below lets it go alone:
  may refund without asking up to <amount> <CUR> each, <amount> <CUR> per day
  may pay without asking up to <amount> <CUR> each, <amount> <CUR> per day
                   (the assistant alone may move up to these amounts; more waits for your OK)
  never more than <amount> <CUR> each       never more than <amount> <CUR> per day
                   (more is ALWAYS blocked, even with your OK)
  may pay with <action>              may refund with <action>
  reads customer data with: <action>, <action>    internal domain: <domain>
  internal address: <one address on shared mail, e.g. owner.shop@gmail.com>
  may use <action> which sends nothing out   (in a session with customer data)
  payments up to <amount> <CUR>      refunds up to <amount> <CUR>
                   (a HARD limit: more is always blocked, even with your OK)
  payments over <amount> <CUR>, <amount> <CUR> per day need my OK
  refunds over <amount> <CUR>, <amount> <CUR> per day need my OK
                   (the assistant alone may move up to these amounts; more waits for your OK)
  no more than <amount> <CUR> per day   (a HARD day limit: more is always blocked)
  over <amount> <CUR> per day need my OK   (the assistant alone up to this per day; more waits)
  needs a person for refunds over <amount> <CUR>, <amount> <CUR> per day
                   (the same as "refunds over ... need my OK": the assistant alone may refund
                   up to these amounts; more waits for your OK)
  every refund waits for my Yes   (no refund goes alone, whatever the amount; the
                   money limits still apply on top)
  needs a person for: <action>, <action>     (waits for a person's YES each time)
  needs a person for unsure links   (only needed on a card that never asks a person:
                   an unsure link then waits for a person instead of being blocked)
  only my links   (a link to a website not on your trusted list is blocked; a person may
                   allow it once or trust the website)
  only my payees  (a payment to a bank account or payee not on your trusted payee list
                   waits for your Yes, whatever the amount; money limits still apply)
  show to the person: <argument>, <argument>  (up to 3 short values on the approvals page)
  sends text messages with: <action>, <action>   internal number: <+country number>
  replies only to the customer   (a reply, email or text message goes only to the
                   customer of this conversation (customer_contact) and to your internal
                   addresses and numbers; any other address waits for your Yes)
  replies only to the customer with: <action>   (in a session with customer data: a reply
                   goes only to that customer's own email address or phone number)"""


class JobCardError(ValueError):
    """The card file cannot be used. The message says which line and why."""


# Money limits by name (amounts in cents). "hard_*" lines always block above them (also
# after a person's YES); "free_*" lines say how much may move WITHOUT asking (above them,
# or with no such line, a money action waits for a person's YES).
MONEY_NAMES = (
    "hard_each:payment", "hard_each:refund", "hard_each:all", "hard_day",
    "free_each:payment", "free_each:refund", "free_day:payment", "free_day:refund",
    "free_day:all",
)  # fmt: skip
MONEY_KINDS = ("payment", "refund", "money")
_MONEY_LINE = {
    "hard_each:payment": "payments up to ... / never more than ... each",
    "hard_each:refund": "refunds up to ...",
    "hard_each:all": "never more than ... each",
    "hard_day": "no more than / never more than ... per day",
    "free_each:payment": "may pay without asking up to ... each",
    "free_each:refund": "may refund without asking up to ... each",
    "free_day:payment": "may pay without asking ..., ... per day",
    "free_day:refund": "may refund without asking ..., ... per day",
    "free_day:all": "over ... per day need my OK",
}


@dataclass
class JobCard:
    helper_id: str
    job_id: str
    description: str
    mode: str  # "trial" or "enforce"
    ends_on: date
    tools: dict[str, str] = field(default_factory=dict)  # action -> plain|payment|refund|money
    no_money: set[str] = field(default_factory=set)  # "may use X which moves no money"
    email_domains: list[str] = field(default_factory=list)
    websites: list[str] = field(default_factory=list)
    currency: str | None = None
    money: dict[str, int] = field(default_factory=dict)  # MONEY_NAMES -> cents
    customer_reads: list[str] = field(default_factory=list)  # tools that read customer data
    internal_domains: list[str] = field(default_factory=list)
    internal_addresses: list[str] = field(default_factory=list)  # exact addresses only
    no_send: set[str] = field(default_factory=set)  # "may use X which sends nothing out"
    needs_person: set[str] = field(default_factory=set)  # "needs a person for: X"
    text_tools: set[str] = field(default_factory=set)  # "sends text messages with: X"
    reply_tools: set[str] = field(default_factory=set)  # "replies only to the customer with: X"
    internal_numbers: list[str] = field(default_factory=list)  # +digits, exact numbers only
    show_args: list[str] = field(default_factory=list)  # "show to the person: a, b"
    links_person: bool = False  # "needs a person for unsure links"
    only_my_links: bool = False  # "only my links"
    only_my_payees: bool = False  # "only my payees"
    only_customer: bool = False  # "replies only to the customer" (review finding 7)
    refunds_wait: bool = False  # "every refund waits for my Yes" (review finding 11)
    source: str = "assistant rules"

    @property
    def trial(self) -> bool:
        return self.mode == "trial"

    @property
    def asks_person(self) -> bool:
        """Some action on this card can wait for a person's YES."""
        return (
            bool(self.needs_person)
            or self.moves_money
            or self.links_person
            or self.only_my_links
            or self.only_customer
        )

    def money_contradictions(self) -> list[str]:
        """Review finding 12: a "without asking" amount above a "never more than" amount for
        the same money (the lower one wins, so nothing unsafe passes, but the lines say two
        things). Not refused by the parser: an emergency lowering of a hard limit on the
        server must always work at once; the dashboard editor refuses it, and the guard
        warns at start-up."""
        found = []
        for free, hards in (
            ("free_each:payment", ("hard_each:payment", "hard_each:all")),
            ("free_each:refund", ("hard_each:refund", "hard_each:all")),
            ("free_day:payment", ("hard_day",)),
            ("free_day:refund", ("hard_day",)),
            ("free_day:all", ("hard_day",)),
        ):
            for hard in hards:
                if (
                    free in self.money
                    and hard in self.money
                    and self.money[free] > self.money[hard]
                ):
                    found.append(  # noqa: PERF401
                        f"'{_MONEY_LINE[free]}' is above '{_MONEY_LINE[hard]}' (the lower "
                        "amount wins)"
                    )
        return found

    @property
    def moves_money(self) -> bool:
        return any(kind in MONEY_KINDS for kind in self.tools.values())

    @classmethod
    def load(cls, path: str) -> "JobCard":
        """Read and check a card file. Raises JobCardError with a plain message."""
        try:
            with open(path, "rb") as f:
                raw = f.read(MAX_CARD_BYTES + 1)
        except OSError as exc:
            raise JobCardError(f"{path}: the assistant rules file cannot be read ({exc.strerror}).")
        if len(raw) > MAX_CARD_BYTES:
            raise JobCardError(f"{path}: the assistant rules are too long (max {MAX_CARD_BYTES} bytes).")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise JobCardError(f"{path}: the assistant rules are not plain text (UTF-8).")
        return cls.parse(text, source=str(path))

    @classmethod
    def parse(cls, text: str, source: str = "assistant rules") -> "JobCard":
        lines = text.lstrip("﻿").splitlines()
        if len(lines) > MAX_CARD_LINES:
            raise JobCardError(f"{source}: the assistant rules have too many lines (max {MAX_CARD_LINES}).")
        single: dict[str, tuple[int, str]] = {}
        tools: dict[str, str] = {}
        no_money: dict[str, int] = {}
        emails: list[str] = []
        websites: list[str] = []
        currencies: dict[str, int] = {}
        money: dict[str, tuple[int, int]] = {}  # name -> (line, cents)
        reads: dict[str, int] = {}
        internal: list[str] = []
        internal_addresses: list[str] = []
        no_send: set[str] = set()
        needs_person: dict[str, int] = {}
        text_tools: dict[str, int] = {}
        reply_tools: dict[str, int] = {}
        internal_numbers: list[str] = []
        show: tuple[int, list[str]] | None = None
        links_person = False
        only_my_links = False
        only_my_payees = False
        only_customer = False
        refunds_wait = 0

        for number, original in enumerate(lines, 1):
            line = " ".join(original.split())
            if not line or line.startswith("#"):
                continue

            def fail(why: str, more: str = "") -> JobCardError:
                return JobCardError(f'{source} line {number}: {why}: "{_shown(original)}"{more}')

            if any(not c.isprintable() for c in line):
                raise fail("this line has hidden or control characters")
            is_job_line = line[:4].isascii() and line[:4].lower() == "job:"
            if not line.isascii() and not is_job_line:
                raise fail("use plain letters A-Z only (look-alike letters are not allowed)")
            if line.endswith(".") and not is_job_line:
                line = line[:-1]
            matches = [(n, m) for n, rx in _COMPILED if (m := rx.fullmatch(line))]
            if len(matches) != 1:
                hint = ""
                if re.fullmatch(rf"(payments|refunds) up to {_NUM} {_CUR} need my ok", line, re.I):
                    hint = ' (did you mean "... over <amount> <CUR> need my OK"?)'
                raise fail(
                    "Orto does not understand this line, so nothing was guessed" + hint,
                    "\nFix or remove the line.\n" + PATTERNS_HELP,
                )
            name, m = matches[0]
            if name in _SINGLE:
                if name in single:
                    raise fail(
                        f"'{_SINGLE[name]}' is given twice (first on line {single[name][0]})"
                    )
                value = m.group("v")
                single[name] = (number, value if name == "job" else value.lower())
            elif name == "links_person":
                links_person = True
            elif name == "only_my_links":
                only_my_links = True
            elif name == "only_my_payees":
                only_my_payees = number
            elif name == "only_customer":
                only_customer = True
            elif name == "refunds_wait":
                refunds_wait = number
            elif name == "use":
                tools.setdefault(m.group("v"), "plain")
            elif name == "use_no_money":
                tools.setdefault(m.group("v"), "plain")
                no_money.setdefault(m.group("v"), number)
            elif name == "use_no_send":
                tools.setdefault(m.group("v"), "plain")
                no_send.add(m.group("v"))
            elif name == "customer_read":
                for tool in m.group("v").replace(" ", "").split(","):
                    reads.setdefault(tool, number)
            elif name == "show":
                if show is not None:
                    raise fail(f"'show to the person:' is given twice (first on line {show[0]})")
                names = m.group("v").replace(" ", "").split(",")
                for arg in names:
                    norm = re.sub(r"[^a-z0-9]", "", arg.lower())
                    if any(word in norm for word in SHOW_REFUSED_WORDS):
                        raise fail(
                            f"'{arg}' may hold message text or contact details, so it is "
                            "never shown to the person"
                        )
                show = (number, list(dict.fromkeys(names)))
            elif name in ("needs_person", "text_tools", "reply_tools"):
                found = {"needs_person": needs_person, "text_tools": text_tools,
                         "reply_tools": reply_tools}[name]  # fmt: skip
                for tool in m.group("v").replace(" ", "").split(","):
                    found.setdefault(tool, number)
            elif name == "internal_number":
                for raw in m.group("v").split(","):
                    phone = normalize_phone(raw.strip())
                    if phone is None:
                        raise fail(
                            f"'{_shown(raw.strip())}' is not a full phone number (write it "
                            "with + and the country code, e.g. +31 20 123 4567)"
                        )
                    internal_numbers.append(phone)
            elif name == "internal_address":
                for address in m.group("v").replace(" ", "").split(","):
                    if (
                        len(address) > 254
                        or not _ADDR.fullmatch(address)
                        or not _PLAIN_ADDR.fullmatch(address)
                    ):
                        raise fail(f"'{_shown(address)}' is not a plain email address")
                    internal_addresses.append(address.lower())
            elif name == "internal":
                domain = m.group("v").lower().rstrip(".").removeprefix("*.")
                if is_shared_domain(domain):
                    raise fail(
                        "an internal domain must be your own company's domain, not a public "
                        "or shared one (like co.uk, github.io or gmail.com)"
                    )
                internal.append(domain)
            elif name in ("payment_tool", "refund_tool"):
                kind = name.split("_")[0]
                tool = m.group("v")
                if tools.get(tool, "plain") not in ("plain", kind):
                    raise fail(f"'{tool}' cannot be both a payment and a refund action")
                tools[tool] = kind
            elif name in ("email", "website"):
                value = m.group("v").lower().rstrip(".")
                (emails if name == "email" else websites).append(value)
            else:
                found = [(m.group("cur"), m.group("n"))]
                free_lines = ("free", "limit_ok", "limit_person")
                if name in free_lines and not m.group("n2"):
                    raise fail(
                        "a line that lets money move without asking needs a per-day amount too, "
                        "e.g. 'may refund without asking up to 50 EUR each, 150 EUR per day', "
                        "'refunds over 50 EUR, 150 EUR per day need my ok' or 'needs a person "
                        "for refunds over 50 EUR, 150 EUR per day'"
                    )
                if name in free_lines and m.group("n2"):
                    found.append((m.group("cur2"), m.group("n2")))
                for cur, _n in found:
                    if cur != cur.upper():
                        raise fail("write the currency as a 3-letter code in capitals, e.g. EUR")
                    currencies.setdefault(cur, number)
                kind = None
                if "kind" in m.re.groupindex:
                    kind = {"pay": "payment", "payments": "payment", "refund": "refund",
                            "refunds": "refund"}[m.group("kind").lower()]  # fmt: skip
                names = {
                    "limit": [f"hard_each:{kind}"],
                    "limit_ok": [f"free_each:{kind}", f"free_day:{kind}"],
                    "limit_person": [f"free_each:{kind}", f"free_day:{kind}"],
                    "daily": ["hard_day"],
                    "daily_ok": ["free_day:all"],
                    "never_each": ["hard_each:all"],
                    "never_day": ["hard_day"],
                    "free": [f"free_each:{kind}", f"free_day:{kind}"],
                }[name]
                for money_name, (_cur, amount) in zip(names, found):
                    if money_name in money:
                        what = "daily" if money_name == "hard_day" else _MONEY_LINE[money_name]
                        if money_name == f"hard_each:{kind}":
                            what = kind
                        raise fail(
                            f"there is already a {what} limit on line {money[money_name][0]}"
                        )
                    money[money_name] = (number, int(Decimal(amount) * 100))

        for key, label in _SINGLE.items():
            if key not in single:
                raise JobCardError(f"{source}: the line '{label} ...' is missing.")
        ends_line, ends_text = single["ends"]
        try:
            ends_on = date.fromisoformat(ends_text)
        except ValueError:
            raise JobCardError(f"{source} line {ends_line}: '{ends_text}' is not a real date.")
        for tool, line_no in no_money.items():
            if tools[tool] != "plain":
                raise JobCardError(
                    f"{source} line {line_no}: '{tool}' is a money action on this card, "
                    "so it cannot also be marked 'which moves no money'."
                )
        for tool, kind in list(tools.items()):
            if kind == "plain" and tool not in no_money and looks_like_money(tool):
                tools[tool] = "money"  # sounds like money: it waits for a person's YES
        for tool, line_no in reads.items():
            if tool not in tools:
                raise JobCardError(
                    f"{source} line {line_no}: '{tool}' reads customer data but is not allowed "
                    f"on this card (add 'may use {tool}')."
                )
        if (no_send or text_tools or reply_tools) and not reads:
            raise JobCardError(
                f"{source}: 'sends text messages with:', 'replies only to the customer with:' "
                "and '... which sends nothing out' lines only work together with a 'reads "
                "customer data with: <action>' line."
            )
        if (internal or internal_addresses or internal_numbers) and not (reads or only_customer):
            raise JobCardError(
                f"{source}: 'internal domain:', 'internal address:' and 'internal number:' "
                "lines only work together with a 'reads customer data with: <action>' line "
                "or the line 'replies only to the customer'."
            )
        if show is not None and not (
            needs_person
            or links_person
            or only_my_links
            or any(kind in MONEY_KINDS for kind in tools.values())
        ):
            raise JobCardError(
                f"{source} line {show[0]}: 'show to the person:' only works together with a "
                "'needs a person' line."
            )
        for found, what in (
            (needs_person, "needs a person"),
            (text_tools, "sends text messages"),
            (reply_tools, "replies only to the customer"),
        ):
            for tool, line_no in found.items():
                if tool not in tools:
                    raise JobCardError(
                        f"{source} line {line_no}: '{tool}' is named in a '{what}' line but "
                        f"is not allowed on this card (add 'may use {tool}')."
                    )
        if not tools:
            raise JobCardError(f"{source}: the rules allow no actions (add 'may use <action>').")
        if len(currencies) > 1:
            raise JobCardError(
                f"{source}: all money limits must use one currency (found {sorted(currencies)})."
            )
        moves_money = any(kind in MONEY_KINDS for kind in tools.values())
        if only_my_payees and not moves_money:
            raise JobCardError(
                f"{source} line {only_my_payees}: 'only my payees' needs a money action "
                "('may pay with <action>' or 'may refund with <action>')."
            )
        if refunds_wait and "refund" not in tools.values():
            raise JobCardError(
                f"{source} line {refunds_wait}: 'every refund waits for my Yes' needs a refund "
                "action ('may refund with <action>')."
            )
        for money_name, (line_no, _c) in money.items():
            kind = money_name.split(":")[1] if ":" in money_name else "all"
            if kind in ("payment", "refund") and kind not in tools.values():
                raise JobCardError(
                    f"{source} line {line_no}: a {kind} limit is given but no "
                    f"'may {'pay' if kind == 'payment' else 'refund'} with <action>' line."
                )
            if not moves_money:
                raise JobCardError(
                    f"{source} line {line_no}: a money limit needs a money action "
                    "('may pay with <action>' or 'may refund with <action>')."
                )
        return cls(
            helper_id=single["helper"][1],
            job_id=single["job_id"][1],
            description=single["job"][1],
            mode=single["mode"][1],
            ends_on=ends_on,
            tools=tools,
            no_money=set(no_money),
            email_domains=list(dict.fromkeys(emails)),
            websites=list(dict.fromkeys(websites)),
            currency=next(iter(currencies), None),
            money={k: cents for k, (_, cents) in money.items()},
            customer_reads=list(reads),
            internal_domains=list(dict.fromkeys(internal)),
            internal_addresses=list(dict.fromkeys(internal_addresses)),
            no_send=no_send,
            needs_person=set(needs_person),
            text_tools=set(text_tools),
            reply_tools=set(reply_tools),
            internal_numbers=list(dict.fromkeys(internal_numbers)),
            show_args=show[1] if show else [],
            links_person=links_person,
            only_my_links=only_my_links,
            only_my_payees=bool(only_my_payees),
            only_customer=only_customer,
            refunds_wait=bool(refunds_wait),
            source=source,
        )


def _shown(line: str) -> str:
    text = "".join(c if c.isprintable() else "?" for c in line.strip())
    text = text.replace("\\", "\\\\").replace('"', '\\"')
    return text if len(text) <= 120 else text[:117] + "..."
