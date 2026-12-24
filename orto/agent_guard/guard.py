"""AgentGuard: check an AI agent's planned tool call BEFORE it runs.

    guard = AgentGuard({"tools": {"send_email": {"kind": "email", "email_domains": ["example.com"]}}})
    decision = guard.check("send_email", {"to": "bob@example.com", "body": "hi"})
    decision.allowed  # True
    decision.to_dict()  # {"allowed": True, "reason": ..., "rule": ..., "risk": 0.0, "tool": ...}

The guard only looks at the tool name and arguments. It never runs the action,
never opens files and never sends network requests (it may do a DNS lookup of a
URL's host name when `resolve_dns` is on). Anything it is unsure about is blocked.

Reasons, Decision.tool and log lines never contain argument values, and contain the
tool name only when it is a short plain identifier (otherwise a short hash).
All scanning is linear in the input size (no backtracking-prone regexes).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import ipaddress
import json
import os
import posixpath
import re
import threading
import unicodedata
from dataclasses import asdict, dataclass
from email.utils import parseaddr
from typing import Any
from urllib.parse import unquote, urlsplit

from orto.audit import open_audit, record_decision, register_reasons
from orto.disguise import (
    CUT,
    WHOLE,
    clean,
    glued,
    joined_pieces,
    plain_copies,
    run_copies,
    tight_copies,
)
from orto.iban import IBAN_LENGTHS, drop_invisible, iban_spans_loose, iban_valid
from orto.net_safety import is_internal_hostname, is_printable_ascii, is_safe_public_url
from orto.own_secrets import RECENT as RECENT_TEXT, REGISTRY as OWN_SECRETS
from orto.patterns import (  # noqa: F401  (old names stay importable from here)
    _DOMAIN_CHARS,
    _LOCAL_CHARS,
    HIDDEN_KEY_PATTERNS,
    PASSWORD_NEXT,
    SPLIT_KEY_PATTERNS,
    _looks_like_card,
    _luhn_ok,
    card_in_pieces,
    contains_card,
    disguised_views,
    email_spans,
    find_ibans,
    find_loose_secret,
    hidden_card,
    password_put_together,
    squeezed_ibans,
    squeezed_id,
    squeezed_key,
    usual_iban,
)
from orto.phone import phone_spans
from orto.util import get_logger

from .links import LINK_REASONS, LinkChecker
from .policy import (
    AUTH_HEADER_VALUE,
    CARD_RUN,
    DANGEROUS_SHELL_PATTERNS,
    GIT_DANGEROUS_LONG,
    GIT_DANGEROUS_SHORT,
    INTERNAL_ADDRESS_PATTERNS,
    PRIVATE_DATA_PATTERNS,
    SAFE_NAME_EXACT,
    SECRET_FILE_PATTERNS,
    SECRET_NAME_PARTS,
    SECRET_PATTERNS,
    SHELL_ALWAYS_BLOCKED,
    load_policy,
)

LOGGER = get_logger()

_SAFE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_URL_STOP = frozenset(" \t\r\n\f\v<>\"'`")
_READ_WORDS = frozenset(
    "search find get read lookup look list fetch query view show check count".split()
)
_HOST_TOKEN = re.compile(r"[A-Za-z0-9.:\[\]%-]{1,300}")
_IBAN_LIKE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{2}[ -]?[0-9]{2}(?:[ -]?[A-Za-z0-9]{2,8}){2,8}")
_DIGITS_ONLY = re.compile(r"[0-9]+(?:-[0-9]+)*")
_HOST = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*")
_NUMERIC_LABEL = re.compile(r"0x[0-9a-f]*|[0-9]+")
_B64_TOKENS = (re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}"), re.compile(r"[A-Za-z0-9+_-]{16,}={0,2}"))
# Shell: strict allow-list of characters. No quotes, $, `, globs, ~, redirects, pipes,
# &, ;, newlines, backslashes, braces or parentheses can get through.
_SHELL_SAFE = re.compile(r"[A-Za-z0-9 _./:=,@%+-]+")
_TEXT_KINDS = ("plain", "email")  # actions whose links are message text, not fetched
_RECIPIENT_PARTS = ("to", "cc", "bcc", "recipient", "email", "mail", "address")
_PATH_PARTS = ("path", "file", "dest", "target", "output", "folder", "directory", "source")
# a value that is a path, whatever its name is
_PATH_LIKE = re.compile(
    r"\s*(?:(?:[~$%/\\]|\.{1,2}[/\\]|[A-Za-z]:[/\\]|file:)[^\s]{1,400}"
    r"|(?:~|[A-Za-z]:|\\)?[/\\][^\s/\\]{1,100}[/\\][^\n]{1,400}"  # may hold spaces
    r"|[^\s]{0,200}[/\\]\.\.[/\\][^\n]{0,200})\s*"
)
_HOST_NAMES = ("host", "proxy", "webhook", "callback", "redirect", "endpoint", "server")
_URL_PARTS = ("url", "uri", "link")
_ADDR = re.compile(r"[A-Za-z0-9._+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_DISPLAY_NAME = re.compile(r"[A-Za-z0-9 ._-]*")
_MAX_DEPTH = 20
_DECODE_LAYERS = 3


@dataclass(frozen=True)
class Decision:
    """Result of one check. Plain record: `to_dict()` is safe to store in an audit log
    (it never holds argument values)."""

    allowed: bool
    reason: str
    rule: str
    risk: float
    tool: str
    # "allowed", "blocked" or "waiting" (for a person's YES: allowed is False and
    # approval_id is set; ask again with it once a person said yes).
    state: str = ""
    approval_id: str | None = None

    def __post_init__(self) -> None:
        if not self.state:
            object.__setattr__(self, "state", "allowed" if self.allowed else "blocked")
        if self.state not in ("allowed", "blocked", "waiting"):
            raise ValueError("Decision.state must be allowed, blocked or waiting")
        if self.allowed != (self.state == "allowed"):
            raise ValueError("Decision.state does not match Decision.allowed")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def tool_label(tool: Any) -> str:
    """Tool name if it is a short plain identifier, else 'tool#<hash>'."""
    if type(tool) is not str:
        return "tool#invalid"
    if _SAFE_NAME.fullmatch(tool):
        return tool
    return "tool#" + hashlib.sha256(tool.encode("utf-8", "replace")).hexdigest()[:12]


def _args_text(args: Any) -> str | None:
    """Canonical JSON of the arguments, only for the logbook's length + keyed hash."""
    try:
        return json.dumps(args, sort_keys=True, ensure_ascii=False)
    except Exception:  # odd input: record length 0 and no hash
        return None


# A card number or ID number in an action of assistant rules that has a place for the owner's
# Yes: the guard blocks with one of these rules (only once every other check passed), and
# the card turns it into a wait for the owner (see orto.job_card.rules). Without such a
# card the old "private_data" block stands.
SENSITIVE_RULES = {
    "sensitive_card_number": "Blocked: an argument contains a payment card number.",
    "sensitive_id_number": "Blocked: an argument contains a social-security-like number.",
    "sensitive_iban": "Blocked: an argument contains a bank account number (IBAN).",
    "sensitive_word": "Blocked: an argument contains a warning word.",
}


class _Block(Exception):
    def __init__(self, rule: str, reason: str, risk: float = 1.0, link: str | None = None) -> None:
        super().__init__(reason)
        self.rule, self.reason, self.risk, self.link = rule, reason, risk, link


# ---- helpers ----------------------------------------------------------------------------


def _norm_key(key: str) -> str:
    return re.sub(r"[\s_.\-]", "", unicodedata.normalize("NFKC", _strip_invisible(key))).lower()


def _host_matches(host: str, allowed: list[str]) -> bool:
    """Exact match, or '*.example.com' to also allow sub-domains."""
    host = host.lower()
    for entry in allowed:
        entry = entry.lower()
        if entry.startswith("*."):
            if host == entry[2:] or host.endswith(entry[1:]):
                return True
        elif host == entry:
            return True
    return False


def _flatten(value: Any, out: list[str], keys: list[tuple[str, Any]], depth: int = 0) -> None:
    """Collect every string (and key) inside nested dicts/lists. Only exact plain JSON
    types are accepted (no subclasses with a fake __str__)."""
    if depth > _MAX_DEPTH:
        raise _Block("bad_arguments", "Arguments are nested too deeply.", 0.5)
    kind = type(value)
    if kind is dict:
        for k, v in value.items():
            if type(k) is not str:
                raise _Block("bad_arguments", "Argument names must be plain text.", 0.5)
            out.append(k)
            keys.append((k, v))
            _flatten(v, out, keys, depth + 1)
    elif kind is list or kind is tuple:
        for v in value:
            _flatten(v, out, keys, depth + 1)
    elif kind is str:
        out.append(value)
    elif kind in (int, float, bool) or value is None:
        if value is not None:
            out.append(repr(value))
    else:
        raise _Block("bad_arguments", "Arguments must be plain JSON values.", 0.5)


def _only_values(texts: list[str], keys: list[tuple[str, Any]]) -> list[str]:
    """The texts of _flatten() without the argument names. Each name is left out once: a
    value that reads like a name (a piece "to" of something cut up) stays in."""
    out, at = [], 0
    for text in texts:
        if at < len(keys) and text == keys[at][0]:
            at += 1
        else:
            out.append(text)
    return out


def _str_values(value: Any) -> list[str]:
    """A str or list of str (exact types), else block."""
    items = value if type(value) in (list, tuple) else [value]
    if not all(type(v) is str for v in items):
        raise _Block("bad_arguments", "This argument must be plain text.", 0.8)
    return list(items)


def _strip_invisible(text: str) -> str:
    """Remove zero-width and other format characters (Unicode category Cf)."""
    return drop_invisible(text)


_GIT_START = re.compile(
    r"(?:^|/)\.git[ .]*/(?:config|hooks|modules/.*(?:config|hooks))", re.IGNORECASE
)


def _really_inside(path: str, roots: list[str]) -> bool:
    """Is the path still in an allowed folder after following the links on this computer?
    (A folder that is not on this computer has no links to follow: True.)"""
    try:
        real = os.path.normcase(os.path.realpath(path))
        for root in roots:
            home = os.path.normcase(os.path.realpath(root))
            if real == home or real.startswith(home.rstrip(os.sep) + os.sep):
                return True
    except (OSError, ValueError):
        pass
    return False


def _key_in_pieces(values: list[str]) -> bool:
    """A well-known key cut over arguments that follow each other (either way round)."""
    parts = [_strip_invisible(v).strip() for v in values if v][:200]
    for order in (parts, parts[::-1]):
        for i in range(len(order) - 1):
            whole = "".join(order[i : i + 6])
            if any(rx.search(whole) for rx in SPLIT_KEY_PATTERNS):
                return True
    return False


def _password_next(values: list[str]) -> bool:
    """ "my password is " at the end of one value, the password at the start of the next."""
    parts = [clean(v) for v in values if v][:200]
    for one, two in zip(parts, parts[1:]):
        m = PASSWORD_NEXT.search(one[-200:])
        if m is None:
            continue
        start, rest = m.group("start"), two.split()
        if start and not (any(c.isdigit() for c in start) or any(map(str.isupper, start[1:]))):
            continue
        if rest and find_loose_secret(f"password: {start}{rest[0]}"):
            return True
    return False


def _normalize(text: str) -> str:
    return unicodedata.normalize("NFKC", _strip_invisible(text))


def _unquote_all(text: str, rounds: int = 10) -> str:
    for _ in range(rounds):
        decoded = unquote(text.replace("+", " ")) if "%" in text else text
        if decoded == text:
            return text
        text = decoded
    return text


def _decode_once(text: str) -> list[str]:
    """One layer of percent and base64 decoding (base64 also inside path segments)."""
    out = []
    if "%" in text:
        decoded = unquote(text.replace("+", " "))
        if decoded != text:
            out.append(decoded)
    for token_re in _B64_TOKENS:
        for token in token_re.findall(text):
            for decode in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    decoded = decode(token + "=" * (-len(token) % 4)).decode("utf-8")
                except (binascii.Error, ValueError, UnicodeDecodeError):
                    continue
                if decoded and all(c.isprintable() or c in "\n\r\t" for c in decoded):
                    out.append(decoded)
    return out


def _views(texts: list[str], values: list[str], limit: int) -> list[str]:
    """The texts plus normalized/decoded copies, so hidden forms are scanned too:
    joined text, zero-width chars removed, NFKC, and up to 3 layers of percent/base64."""
    seen: dict[str, None] = {}
    frontier = texts + ["\n".join(texts), "\n".join(values)]
    for layer in range(_DECODE_LAYERS + 1):
        nxt = []
        for text in frontier:
            for variant in (text, _normalize(text)):
                if variant not in seen:
                    seen[variant] = None
                    if layer < _DECODE_LAYERS:
                        nxt.extend(_decode_once(variant))
        frontier = nxt
        if sum(len(v) for v in seen) > limit:
            raise _Block("arguments_too_large", "Arguments are too complex to check.", 0.5)
    return list(seen)


def _find_urls(text: str) -> list[str]:
    """Every 'scheme://...' in the text, in linear time (also URLs nested in URLs)."""
    starts = []
    idx = text.find("://")
    while idx != -1:
        start = idx
        while start > 0 and idx - start < 32 and text[start - 1] in _SCHEME_CHARS:
            start -= 1
        starts.append((start, idx))
        idx = text.find("://", idx + 3)
    urls = []
    for n, (start, sep) in enumerate(starts):
        limit = starts[n + 1][0] if n + 1 < len(starts) else len(text)
        limit = max(limit, sep + 3)
        end = sep + 3
        while end < limit and text[end] not in _URL_STOP:
            end += 1
        urls.append(text[start:end].rstrip(".,;:!?)]}"))
    return urls


def _parse_inet_aton(host: str) -> tuple[ipaddress.IPv4Address, bool] | None:
    """Parse the loose IPv4 forms many tools accept (127.1, 2130706433, 0x7f.1, 0177.0.0.1).
    Returns (address, uses_hex_or_octal) or None if `host` is not such a form."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values, odd = [], False
    for part in parts:
        if part[:2] in ("0x", "0X"):
            digits = part[2:]
            if digits and not all(c in "0123456789abcdefABCDEF" for c in digits):
                return None
            values.append(int(digits or "0", 16))
            odd = True
        elif len(part) > 1 and part[0] == "0":
            if not all(c in "01234567" for c in part):
                return None
            values.append(int(part, 8))
            odd = odd or any(c != "0" for c in part)  # "00" (a price cent part) is just zero
        elif part and all(c in "0123456789" for c in part):
            values.append(int(part))
        else:
            return None
    last_max = 256 ** (5 - len(values)) - 1
    if any(v > 255 for v in values[:-1]) or values[-1] > last_max:
        return None
    number = 0
    for v in values[:-1]:
        number = number * 256 + v
    number = number * 256 ** (5 - len(values)) + values[-1]
    return ipaddress.IPv4Address(number), odd


def _iban_like_spans(view: str) -> list[tuple[int, int]]:
    """Spans of text shaped like an IBAN (a known country and 2 digits, then groups), even when
    its check digits are wrong."""
    from orto.iban import IBAN_LENGTHS

    return [m.span() for m in _IBAN_LIKE.finditer(view) if m.group()[:2].upper() in IBAN_LENGTHS]


def _token_is_internal(token: str) -> bool:
    """A host-like token without a scheme that points to an internal address."""
    tok = token.lower().rstrip(".")
    if tok.startswith("[") and "]" in tok:
        tok = tok[1 : tok.index("]")]
    tok = tok.strip("[]")
    if tok.count(":") >= 2:
        try:
            return not ipaddress.IPv6Address(tok.split("%")[0]).is_global
        except ValueError:
            return False
    host, _, port = tok.partition(":")
    host = host.rstrip(".")
    if is_internal_hostname(host):
        return True
    parsed = _parse_inet_aton(host)
    if parsed is None:
        return False
    ip, odd = parsed
    if ip.is_global:
        return False
    n_parts = host.count(".") + 1
    if n_parts == 4 and not odd:
        return True  # plain dotted address such as 10.0.0.1 (also "10.0.0.1.")
    if n_parts == 1:
        # 2130706433, 0x7f000001; a leading-zero number alone (030, 07700: phone parts) is not
        return "x" in host or int(ip) >= 2**24 or (len(host) >= 3 and set(host) == {"0"})
    # short forms (127.1): only when clearly meant as a host, to spare numbers like 0.5
    return odd or bool(port) or host.split(".")[0] == "127"


def _blank_ibans(text: str) -> str:
    """The text with every valid IBAN in it replaced by a space."""
    out, pos = [], 0
    for start, end in iban_spans_loose(text):
        out.append(text[pos:start])
        pos = end
    out.append(text[pos:])
    return " ".join(out)


def _inside_phone(match: re.Match, spans: list[tuple[int, int]]) -> bool:
    """A flagged token that is only digits (and dashes) inside a whitespace-bounded run that
    is a full phone number (+44 20 7946 0000) or a valid IBAN (NL91 ABNA 0417 1643 00): the
    "0000" / "0417" group is not a host."""
    if not _DIGITS_ONLY.fullmatch(match.group()):
        return False
    start, end = match.span()
    return any(a <= start and end <= b for a, b in spans)


def _email_addresses_in(text: str) -> list[str]:
    """Every 'local@domain' in the text, lowercased."""
    return [text[a:b].lower() for a, b in email_spans(text)]


def _email_domains_in(text: str) -> list[str]:
    """Domains of every 'local@domain' in the text."""
    return [a.rsplit("@", 1)[1] for a in _email_addresses_in(text)]


# ---- the guard ----------------------------------------------------------------------------


def _open_changes(change_store: Any, money_store: Any, audit_path: Any, audit: Any) -> Any:
    """The record of the card last applied (see orto.job_card.card_changes), or None when
    there is no place for it (no logbook, no money totals file, no store given)."""
    from orto.job_card.card_changes import DEFAULT_FILE, CardChanges

    if isinstance(change_store, CardChanges):
        return change_store
    path = change_store
    if path is None:
        base = money_store or audit_path
        if base is None:
            return None
        path = os.path.join(os.path.dirname(os.path.abspath(base)), DEFAULT_FILE)
    return CardChanges(path, audit=audit)


class AgentGuard:
    def __init__(
        self,
        policy: dict[str, Any] | str | None = None,
        audit: Any = None,
        job_card: Any = None,
        money_store: str | None = None,
        session_store: str | None = None,
        approval_store: Any = None,
        limit_store: Any = None,
        site_store: Any = None,
        payee_store: Any = None,
        change_store: Any = None,
        recipient_store: Any = None,
        switch_store: Any = None,
        word_store: Any = None,
        supplier_store: Any = None,
    ) -> None:
        """
        Parameters:
            policy: dict, path to a YAML file, or None (blocks every action).
                    See `orto.agent_guard.policy` for the format.
            audit: logbook for every decision: an `orto.audit.AuditLog`, a dict
                   {path, retention_days}, or None (off).
            job_card: an `orto.job_card.JobCard` or the path of a card file (None = off).
                      Actions must pass BOTH the policy and the card.
            money_store: file for the card's daily money totals (default: next to the logbook).
            session_store: file for customer-data sessions (default: next to the logbook;
                           without a logbook, memory only).
            approval_store: file (or an `orto.job_card.approvals.ApprovalStore`) for
                            actions waiting for a person (default: next to the logbook;
                            without a logbook, memory only). Only used by a card that
                            needs a person.
            limit_store: file (or an `orto.job_card.limits.LimitStore`) that remembers the
                         money limits in force (a raise takes 24 hours; default: next to
                         the money totals or the logbook; else memory only).
            site_store: file (or an `orto.job_card.trusted_sites.TrustedSites`) with the
                        business's trusted and blocked website lists, used by a card with
                        "only my links" (a looser change takes 24 hours; default: next to
                        the money totals or the logbook; else memory only).
            payee_store: file (or an `orto.job_card.trusted_payees.TrustedPayees`) with the
                         business's trusted payee list, used by a card with "only my
                         payees" (adding a payee takes 24 hours; default: next to the
                         money totals or the logbook; else memory only).
            change_store: file (or an `orto.job_card.card_changes.CardChanges`) with the
                          card as last applied: a looser card change waits 24 hours, a
                          stricter one applies at once (default: next to the money totals
                          or the logbook; with neither, the card applies as it is).
            recipient_store: file (or an `orto.job_card.trusted_recipients.TrustedRecipients`)
                             with the business's trusted email addresses, used by a card with
                             "replies only to the customer" (adding one takes 24 hours).
            word_store: an `orto.job_card.warning_words.WarningWords` with the owner's warning
                        words (None, or a store that cannot be read: the starter list).
            supplier_store: an `orto.job_card.supplier_limits.SupplierLimits` with the limits of
                            each trusted supplier (None: no supplier has limits of its own; a
                            `DamagedSupplierLimits`: every payment to a supplier waits).
            switch_store: an `orto.job_card.check_switches.CheckSwitches` with the On/Off of
                          the optional checks, read at every decision. None, or a store that
                          cannot be read: every check stays on.
        """
        self.policy = load_policy(policy)
        self.audit = open_audit(audit)
        self._local = threading.local()
        self._switches = switch_store
        self._words = word_store
        # set by assistant rules with a place for the owner's Yes (see _check_private_data)
        self._soft_private = False
        # Link check (D6b-2). Without assistant rules a dangerous or unsure link is blocked here;
        # with a card, the card's rules check links (trial mode: the very same rules).
        self._links: LinkChecker | None = LinkChecker(
            self._link_allowed(), self.policy["bad_domain_files"]
        )
        self.job_card = None
        self._card_rules = None
        self._amount_exempt = None  # set by assistant rules: money amounts skip the host/IP scan
        # set by assistant rules with "only my links": a URL host the business trusts (or a held
        # link a person may allow) passes the allow-list step; every other URL check stays
        self._url_extra = None
        self._own_domains: list[str] = []
        # set by assistant rules with "only my links": a link in the TEXT of a plain or email
        # action (a message, not a web request the tool makes) skips the policy url_hosts
        # step here; the card's only-my-links check decides it (trusted -> passes, else held
        # with both choices, danger -> blocked). http/shell/file actions keep url_hosts as
        # the hard ceiling.
        self._defer_text_urls = False
        self.requested_card = None  # the card as written (the one in force: job_card)
        self._changes = None
        self._changes_due: float | None = None
        self._card_lock = threading.Lock()
        if job_card is not None:
            from orto.job_card.card import JobCard

            card = job_card if isinstance(job_card, JobCard) else JobCard.load(job_card)
            audit_path = self.audit.path if self.audit is not None else None
            label = None
            if self.audit is not None:
                label = lambda cid: self.audit.keyed_label("customer", cid)  # noqa: E731  # pyright: ignore
            self._card_args = (money_store, audit_path, label, session_store, approval_store,
                               limit_store, site_store, payee_store,
                               recipient_store, supplier_store)  # fmt: skip
            self._changes = _open_changes(change_store, money_store, audit_path, self.audit)
            self.requested_card = card
            if self._changes is not None:  # looser parts wait 24 hours (damaged: refuse)
                card, self._changes_due = self._changes.apply(card)
            self._set_card(card)
        self._patterns = [
            (rule, re.compile(rx, re.IGNORECASE), why)
            for rule, rx, why in SECRET_FILE_PATTERNS
            + DANGEROUS_SHELL_PATTERNS
            + INTERNAL_ADDRESS_PATTERNS
        ]
        self._patterns += [
            ("deny_pattern", re.compile(rx), "matches a deny pattern from the policy")
            for rx in self.policy["deny_patterns"]
        ]
        self._private = [(r, re.compile(rx), w) for r, rx, w in PRIVATE_DATA_PATTERNS]
        self._secrets_scanner = None

    def _switched_off(self, name: str) -> bool:
        """Has the owner switched this optional check off (and 24 hours passed)? Read at
        every decision. Anything wrong with the store: the check stays ON."""
        if self._switches is None:
            return False
        try:
            return bool(self._switches.is_off(name))
        except Exception as exc:  # noqa: BLE001 (fail safe: the check stays on)
            LOGGER.error(
                "Check switches cannot be read, checks stay on", error_type=type(exc).__name__
            )
            return False

    def _set_card(self, card: Any) -> None:
        from orto.job_card.rules import CardRules

        (money_store, audit_path, label, session_store, approval_store, limit_store,
         site_store, payee_store, recipient_store, supplier_store) = self._card_args  # fmt: skip
        rules = CardRules(
            self.policy,
            card,
            money_store,
            audit_path,
            label,
            session_store,
            approval_store=approval_store,
            audit=self.audit,
            limit_store=limit_store,
            site_store=site_store,
            payee_store=payee_store,
            recipient_store=recipient_store,
            supplier_store=supplier_store,
        )
        rules.switches = self._switches
        rules.words = self._words
        self._card_rules = rules
        self._soft_private = rules.sensitive_store is not None
        self._amount_exempt = rules.amount_exempt
        self.job_card = card
        self._links = None  # the card checks links (see CardRules)
        self._defer_text_urls = bool(card.only_my_links)

    def _refresh_card(self) -> None:
        """A waiting looser card change whose 24 hours are over: build the rules again
        with the card now in force. Raises if the record is damaged (fail closed)."""
        due = self._changes_due
        if self._changes is None or due is None or self._changes.clock() < due:
            return
        with self._card_lock:
            if self._changes_due != due:
                return  # another thread did it
            card, new_due = self._changes.apply(self.requested_card)
            if card != self.job_card:
                self._set_card(card)
            self._changes_due = new_due

    # ---- public API ---------------------------------------------------------------

    def check(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        request_id: str = "",
        session_id: str | None = None,
        customer_id: str | None = None,
        customer_contact: str | None = None,
        approval_id: str | None = None,
    ) -> Decision:
        """Decide whether `tool(**args)` may run. Never raises, never runs the action.
        With a logbook, the decision is recorded (a failed write never changes it).
        session_id / customer_id / customer_contact are used by assistant rules that reads
        customer data (see orto.job_card.customer). approval_id: ask again for an action
        that was "waiting", after a person said yes (see orto.job_card.approvals)."""
        self._local.link = None
        self._local.session = session_id if type(session_id) is str else ""
        if session_id is not None and type(session_id) is not str:
            decision = Decision(
                False,
                "Blocked: the session_id must be plain text (or left out).",
                "bad_session_id",
                0.5,
                tool_label(tool),
            )
        else:
            decision = self._decide(tool, args)
        if self._changes_due is not None:
            try:
                self._refresh_card()
            except Exception as exc:  # fail closed: the record cannot be read
                LOGGER.error("Rules file record check failed", error_type=type(exc).__name__)
                decision = Decision(
                    False,
                    "The check itself failed, so the action is blocked.",
                    "check_error",
                    1.0,
                    tool_label(tool),
                )
        card = self.job_card
        origin = None
        reviewed = False
        if self._card_rules is not None and decision.rule != "bad_session_id":
            reviewed = True
            try:
                decision, origin = self._card_rules.review(
                    tool,
                    args,
                    decision,
                    session_id,
                    customer_id,
                    customer_contact,
                    approval_id,
                    self._local.word,
                    getattr(self._local, "fallback", None),
                )
            except Exception as exc:  # fail closed
                LOGGER.error("Assistant rules check failed", error_type=type(exc).__name__)
                decision = Decision(
                    False,
                    "The check itself failed, so the action is blocked.",
                    "check_error",
                    1.0,
                    decision.tool,
                )
        if self.audit is not None:
            link = self._local.link or (reviewed and self._card_rules.last_link()) or None  # pyright: ignore
            if link:  # a keyed hash of the link, never the link itself
                label = self.audit.keyed_label("link", link)
                origin = f"{origin}, {label}" if origin else label
            if link and decision.approval_id and decision.state == "blocked":
                # a held link: the logbook row can point at its waiting choice (id only)
                note = f"held {decision.approval_id}"
                origin = f"{origin}, {note}" if origin else note
            if decision.state == "waiting" and decision.approval_id:
                # which waiting item this row is for (id only): an identical repeat ask
                # reaches the same item and counts once on the dashboard home
                note = f"wait {decision.approval_id}"
                origin = f"{origin}, {note}" if origin else note
            money = reviewed and self._card_rules.was_money()  # pyright: ignore
            record_decision(
                self.audit,
                content=_args_text(args),
                check="money_action" if money else "agent_action",
                allowed=decision.allowed,
                reason=decision.reason,
                rule=decision.rule,
                risk=decision.risk,
                request_id=request_id,
                subject=self._audit_subject(tool),
                helper_id=card.helper_id if card else None,
                job_id=card.job_id if card else None,
                data_origin=origin,
            )
        return decision

    def _link_allowed(self) -> list[str]:
        """Website names the policy allows (links to them skip the look-alike checks)."""
        names = list(self.policy["url_hosts"])
        for rule in self.policy["tools"].values():
            names += rule.get("url_hosts", []) + rule.get("email_domains", [])
        return names

    def _audit_subject(self, tool: Any) -> str:
        """Plain name only for tools on the allow-list; anything else a keyed hash."""
        if type(tool) is str and tool in self.policy["tools"] and _SAFE_NAME.fullmatch(tool):
            return tool
        return self.audit.keyed_label(  # pyright: ignore
            "unknown tool", tool if type(tool) is str else repr(type(tool))
        )

    def _decide(self, tool: Any, args: Any) -> Decision:
        label = tool_label(tool)
        self._local.sensitive = None
        self._local.word = None
        self._local.fallback = None
        try:
            rule = self._check(tool, args if args is not None else {})
            if self._local.sensitive is not None:  # every other check passed (see above)
                raise _Block(self._local.sensitive, SENSITIVE_RULES[self._local.sensitive], 0.9)
        except _Block as block:
            LOGGER.warning("Agent action blocked", tool=label, rule=block.rule)
            self._local.link = block.link
            return Decision(False, block.reason, block.rule, block.risk, label)
        except Exception as exc:  # fail closed on any bug or odd input
            LOGGER.error("Agent guard check failed", tool=label, error_type=type(exc).__name__)
            return Decision(
                False,
                "The check itself failed, so the action is blocked.",
                "check_error",
                1.0,
                label,
            )
        return Decision(
            True, "The tool is allowed and its arguments passed all checks.", rule, 0.0, label
        )

    # ---- checks -------------------------------------------------------------------

    def _check(self, tool: Any, args: Any) -> str:
        tools = self.policy["tools"]
        if type(tool) is not str or tool not in tools:
            raise _Block(
                "tool_not_allowed", "This tool is not on the allow-list (deny by default).", 0.7
            )
        if type(args) is not dict:
            raise _Block("bad_arguments", "Arguments must be a mapping of name -> value.", 0.5)
        rule = tools[tool]
        limit = self.policy["max_arg_chars"]

        texts: list[str] = []
        keys: list[tuple[str, Any]] = []
        _flatten(args, texts, keys)
        if sum(len(t) for t in texts) > limit:
            raise _Block(
                "arguments_too_large",
                "Arguments are too large to check, so the action is blocked.",
                0.5,
            )

        key_names = {k for k, _ in keys}
        views = _views(texts, _only_values(texts, keys), limit * 16)
        for view in views:
            for name, rx, why in self._patterns:
                if rx.search(view):
                    raise _Block(name, f"Blocked: an argument {why}.")

        values = _only_values(texts, keys)
        self._local.value_copies = plain_copies(
            ["\n".join(values)],
            [
                "".join(values),  # a value cut over arguments that follow each other
                "".join(values[::-1]),
                *glued(values),
            ],
        )
        # the names on their own: a warning word in a name ("invoice_number") is no message
        names = plain_copies(["\n".join(k for k in key_names if len(k) > 10)])
        self._local.copies = [*self._local.value_copies, *names]
        if self._local.value_copies.too_much or names.too_much:
            raise _Block("arguments_too_large", "Arguments are too complex to check.", 0.5)
        goes_out = self._goes_out(tool)
        self._check_private_data(views, values, goes_out)
        self._check_secrets(views, keys, values, goes_out)
        self._check_hidden_private(views, values)

        url_hosts = rule.get("url_hosts", []) + self.policy["url_hosts"]
        defer = self._defer_text_urls and rule["kind"] in _TEXT_KINDS
        for view in views:
            for url in _find_urls(view):
                self._check_url(url, url_hosts, defer)
        host_views = views
        exempt = self._amount_exempt(tool, args) if self._amount_exempt else set()
        if exempt:  # a money amount such as "127.10" is checked as an amount, not as a host
            rest = {k: v for k, v in args.items() if k not in exempt}
            texts2: list[str] = []
            keys2: list[tuple[str, Any]] = []
            _flatten(rest, texts2, keys2)
            host_views = _views(texts2, _only_values(texts2, keys2), limit * 16)
        phones_ok = rule["kind"] != "shell"  # a command line is never read as a phone number
        for view in host_views:
            spans = phone_spans(view) if phones_ok and "+" in view else []
            spans += iban_spans_loose(view) if phones_ok else []  # "NL91 ABNA 0417 ...": no host
            if phones_ok:  # a card number (5500 0000 0000 0004): its groups are not hosts
                spans += [m.span() for m in CARD_RUN.finditer(view) if contains_card(m.group())]
            ibanish = _iban_like_spans(view) if phones_ok else []
            for match in _HOST_TOKEN.finditer(view):
                if _token_is_internal(match.group()) and not _inside_phone(match, spans):
                    if any(a <= match.start() and match.end() <= b for a, b in ibanish):
                        raise _Block(  # account-number text (wrong check digits): say so
                            "private_data",
                            "Blocked: an argument contains a bank account number (IBAN).",
                            0.9,
                        )
                    raise _Block(
                        "internal_address", "Blocked: an argument names an internal address."
                    )
        for key, value in keys:  # every URL-named argument must be a valid allowed URL
            if any(p in _norm_key(key) for p in _URL_PARTS) and value not in (None, ""):
                for url in _str_values(value):
                    self._check_url(url, url_hosts, defer)
        if self._links is not None and not self._switched_off("links"):
            # no assistant rules: a dangerous or unsure link is blocked
            found = self._links.worst(texts)
            if found is not None:
                raise _Block(
                    found.rule,
                    "Blocked: " + found.reason,
                    0.9 if found.verdict == "block" else 0.6,
                    link=found.link,
                )

        kind = rule["kind"]
        if kind == "email":
            self._check_email(keys, views, rule)
        elif kind == "http":
            self._check_http(args, keys, rule)
        elif kind == "shell":
            self._check_shell(args, rule)
        elif kind == "file":
            self._check_files(args, keys, rule)
        return f"allow:{tool_label(tool)}"

    def _check_private_data(
        self, views: list[str], values: list[str] | None = None, outgoing: bool = True
    ) -> None:
        """Card numbers and ID-number-like values. Blocked at once, unless assistant rules with
        a place for the owner's Yes is in use (self._soft_private): then the finding is only
        remembered (self._local.sensitive) and, if every other check passes, the action is
        blocked with a SENSITIVE_RULES rule that the card turns into a wait for the owner's
        Yes on the dashboard. Secrets are checked after this and are never softened."""
        if not self.policy["block_private_data"] or self._switched_off("sensitive"):
            return
        self._check_plain_private(views, values, outgoing)

    def _check_hidden_private(self, views: list[str], values: list[str]) -> None:
        """The same data in disguise (orto.disguise). After the check for keys: a hidden key
        is a hard block, this may only be a wait."""
        if not self.policy["block_private_data"] or self._switched_off("sensitive"):
            return
        local = self._local
        if local.sensitive not in (None, "sensitive_iban") or local.fallback:
            return
        found = self._hidden_private(views, values)
        if found is None:
            return
        if not self._soft_private:
            raise _Block("private_data", SENSITIVE_RULES[found], 0.9)
        if local.sensitive is None:
            local.sensitive = found
        # a payment's own account may be waived by the card: a hidden one never is
        local.fallback = found

    def _hidden_private(self, views: list[str], values: list[str]) -> str | None:
        """The SENSITIVE_RULES name of a card number, ID number or bank account that only
        shows with the disguise taken off, or cut over values that follow each other."""
        known = {iban for value in values for iban in find_ibans(value)}  # there for all to see
        for copy, kind in self._local.copies:
            if hidden_card(copy):
                return "sensitive_card_number"
            if self._holds_id(copy) or squeezed_id(copy):
                return "sensitive_id_number"
            ibans = [i for i in find_ibans(copy) if kind == WHOLE or usual_iban(i)]
            if any(iban not in known for iban in ibans + squeezed_ibans(copy)):
                return "sensitive_iban"
        for parts in joined_pieces(values):
            if card_in_pieces(parts):
                return "sensitive_card_number"
            whole = "".join(parts)
            if len(whole) == 11 and self._holds_id(whole):
                return "sensitive_id_number"
            if 15 <= len(whole) <= 60:
                compact = re.sub(r"[^A-Za-z0-9]", "", whole).upper()
                if iban_valid(compact) and compact[:2] in IBAN_LENGTHS and compact not in known:
                    return "sensitive_iban"
        return None

    def _check_plain_private(
        self,
        views: list[str],
        values: list[str] | None = None,
        outgoing: bool = True,
    ) -> None:
        for view in views:
            for name, rx, why in self._private:
                if rx.search(view):
                    if self._soft_private:
                        self._local.sensitive = self._local.sensitive or "sensitive_id_number"
                        continue
                    raise _Block(name, f"Blocked: an argument {why}.", 0.9)
            for match in CARD_RUN.finditer(view):
                if contains_card(match.group()):
                    if self._soft_private:
                        self._local.sensitive = "sensitive_card_number"
                        return
                    raise _Block(
                        "private_data", "Blocked: an argument contains a payment card number.", 0.9
                    )
        if any(find_ibans(view) for view in views):  # a valid IBAN (country length + mod 97)
            if self._soft_private:
                self._local.sensitive = "sensitive_iban"
                # what else is there besides the IBAN(s): the card (see the review) may waive
                # a payment's own IBAN and must then still hold the ID number or word
                blank = [_blank_ibans(view) for view in views]
                if any(self._holds_id(view) for view in blank):
                    self._local.fallback = "sensitive_id_number"
                elif outgoing and not self._switched_off("words"):
                    word = self._find_warning_word([_blank_ibans(v) for v in values or []])
                    if word is not None:
                        self._local.fallback = "sensitive_word"
                        self._local.word = word
                return
            raise _Block(
                "private_data", "Blocked: an argument contains a bank account number (IBAN).", 0.9
            )
        if (
            self._soft_private
            and self._local.sensitive is None
            and outgoing
            and not self._switched_off("words")
        ):
            self._check_warning_words(values or [])

    def _holds_id(self, view: str) -> bool:
        return any(rx.search(view) for _r, rx, _w in self._private)

    def _goes_out(self, tool: Any) -> bool:
        """False only for a read-only action: one marked "which sends nothing out", or one
        that is not a send / money action and is named like a read (search_docs, get_order).
        Warning words wait only where something goes out. Unsure: True (stricter)."""
        rules = self._card_rules
        if rules is None or type(tool) is not str:
            return True
        try:
            card = rules.card
            if card.tools.get(tool) in ("payment", "refund", "money"):
                return True
            if rules.is_send(tool):
                return True
            if tool in card.no_send or tool in card.customer_reads:
                return False
            norm = re.sub(r"[^a-z0-9]", " ", tool.lower().replace("_", " ")).split()
            return not (norm and norm[0] in _READ_WORDS)
        except Exception:  # noqa: BLE001 (unsure: stricter)
            return True

    def _find_warning_word(self, values: list[str]) -> str | None:
        """The first of the owner's warning words (a starter list until the owner changes
        it) found in the argument VALUES (not their names), also in disguise: decoded, turned
        round, cut up, or cut over values that follow each other."""
        from orto.job_card.warning_words import STARTER, HiddenWords, find_word

        words = list(STARTER)
        if self._words is not None:
            try:
                words = self._words.active_words()
            except Exception as exc:  # noqa: BLE001 (fail safe: the starter list)
                LOGGER.error("Warning words cannot be read", error_type=type(exc).__name__)
        views = _views(values, values, self.policy["max_arg_chars"] * 16)
        views += [clean(html.unescape(v)) for v in views]  # look-alike letters, web codes
        for view in views:
            word = find_word(view, words)
            if word is not None:
                return word
        hidden = HiddenWords(words)
        # (also cut, or coded and then cut, over values that follow each other)
        for copy, kind in [*self._local.value_copies, *run_copies(values)]:
            word = hidden.find(copy, kind)
            if word is not None:
                return word
        for short, copy in tight_copies(values):
            word = hidden.decoded(short, copy)
            if word is not None:
                return word
        word = hidden.deep(values)
        if word is not None:
            return word
        for parts in joined_pieces(values):
            whole = "".join(parts)
            word = hidden.find(whole) if len(whole) <= 2000 else None
            if word is not None:
                return word
        return None

    def _check_warning_words(self, values: list[str]) -> None:
        """Only where a message can wait for the owner's Yes; a hit is remembered like a
        card number."""
        word = self._find_warning_word(values)
        if word is not None:
            self._local.sensitive = "sensitive_word"
            self._local.word = word

    def _check_secrets(
        self,
        views: list[str],
        keys: list[tuple[str, Any]],
        values: list[str] | None = None,
        goes_out: bool = True,
    ) -> None:
        """Keys, tokens and passwords: always a hard block (no Yes possible). Orto's own
        tokens (orto.own_secrets) are looked for even with block_secrets off, also in
        disguised copies (reversed, ROT13, base32, entities, escapes: patterns.disguised_views)
        and put together from pieces, also over the last messages the same helper sent in
        the same session (own_secrets.RECENT, memory only)."""
        extra = disguised_views(views)
        if OWN_SECRETS.found_in(
            views + [view for view, _ in extra] + [copy for copy, _ in self._local.copies]
        ):
            raise _Block(
                "secret_in_arguments",
                "Blocked: an argument holds one of Orto's own keys. It must never be sent.",
            )
        new = "\n".join(values if values is not None else views)
        card = self.job_card
        where = (card.helper_id if card else "", getattr(self._local, "session", "") or "")
        before = RECENT_TEXT.get(*where) if goes_out else ""
        if OWN_SECRETS.pieces_found(before, new):
            raise _Block(
                "secret_in_arguments",
                "Blocked: a secret is being sent in pieces (one of Orto's own keys). "
                "It must never be sent.",
            )
        if goes_out:
            RECENT_TEXT.add(*where, new)
        if not self.policy["block_secrets"]:
            return
        for key, value in keys:
            norm = _norm_key(key)
            if (
                norm not in SAFE_NAME_EXACT
                and any(p in norm for p in SECRET_NAME_PARTS)
                and value not in (None, "", [], {})
            ):
                if type(value) is not bool:
                    raise _Block(
                        "secret_in_arguments",
                        "Blocked: an argument is named like a password or key.",
                    )
        whole = set(views)  # checked above
        for view, bare in [(view, True) for view in views] + extra:
            if any(rx.search(view) for rx in SECRET_PATTERNS) or find_loose_secret(view, bare):
                raise _Block(
                    "secret_in_arguments", "Blocked: an argument contains a password or key."
                )
            for match in AUTH_HEADER_VALUE.finditer(view):
                token = match.group(1)
                if len(token) >= 20 or "=" in token or any(c.isdigit() for c in token):
                    raise _Block(
                        "secret_in_arguments", "Blocked: an argument contains a Bearer/Basic token."
                    )
        for copy, kind in self._local.copies:
            loose = (
                password_put_together(copy)
                if kind == CUT
                else copy not in whole and find_loose_secret(copy, kind == WHOLE)
            )
            if any(rx.search(copy) for rx in HIDDEN_KEY_PATTERNS) or squeezed_key(copy) or loose:
                raise _Block(
                    "secret_in_arguments", "Blocked: an argument contains a password or key."
                )
        if _key_in_pieces(values or []) or _password_next(values or []):
            raise _Block("secret_in_arguments", "Blocked: an argument contains a password or key.")
        if self._secrets_scanner is None:
            from orto.input_scanners.secrets import Secrets  # reuse the Secrets scanner

            self._secrets_scanner = Secrets()
        _, is_valid, _ = self._secrets_scanner.scan("\n".join(views))
        if not is_valid:
            raise _Block(
                "secret_in_arguments",
                "Blocked: an argument contains a secret (key, token or password).",
            )

    def _check_url(self, url: str, allowed_hosts: list[str], defer: bool = False) -> None:
        """defer: a link in the text of a plain/email action of a card with "only my links":
        every check below stands except the allow-list step (and its DNS lookup), which the
        card's only-my-links check decides instead."""
        if not url or not is_printable_ascii(url, allow_space=False) or "\\" in url:
            raise _Block("url_invalid", "Blocked: a URL contains unusual characters.")
        scheme = url.split(":", 1)[0]
        if scheme not in ("http", "https") or not url.startswith(scheme + "://"):
            raise _Block(
                "url_scheme", "Blocked: a URL is not a plain lowercase http/https address."
            )
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            raise _Block("url_port", "Blocked: a URL has an invalid port.")
        netloc = parts.netloc
        if not netloc:
            raise _Block("url_invalid", "Blocked: a URL has no host.")
        if "@" in netloc:
            raise _Block(
                "url_userinfo", "Blocked: a URL contains a user name or password (user@host)."
            )
        if "@" in parts.fragment:
            raise _Block("url_invalid", "Blocked: a URL fragment contains '@'.")
        if netloc.endswith(":") or port == 0:
            raise _Block("url_port", "Blocked: a URL has an invalid port.")

        if netloc.startswith("["):
            raw_host = netloc[1 : netloc.find("]")] if "]" in netloc else ""
            try:
                ip6 = ipaddress.IPv6Address(raw_host)
            except ValueError:
                raise _Block("url_invalid", "Blocked: a URL has an invalid IPv6 host.")
            if not ip6.is_global or ip6.ipv4_mapped or ip6.sixtofour or ip6.teredo:
                raise _Block("internal_address", "Blocked: a URL points to an internal address.")
            host = str(ip6)
        else:
            raw_host = netloc.rsplit(":", 1)[0] if ":" in netloc else netloc
            raw_host = raw_host.lower()  # host names are not case sensitive
            if "%" in raw_host or not _HOST.fullmatch(raw_host):
                raise _Block(
                    "url_host_odd", "Blocked: a URL host is encoded, mixed-case or malformed."
                )
            host = raw_host
            labels = host.split(".")
            if _NUMERIC_LABEL.fullmatch(labels[-1]):  # browsers treat this host as an IPv4 address
                canonical = len(labels) == 4 and all(
                    lbl.isdigit() and str(int(lbl)) == lbl and int(lbl) <= 255 for lbl in labels
                )
                if not canonical:
                    raise _Block(
                        "url_ip_encoded", "Blocked: a URL uses a decimal, hex or octal IP address."
                    )
                if not ipaddress.IPv4Address(host).is_global:
                    raise _Block(
                        "internal_address", "Blocked: a URL points to an internal address."
                    )
            if is_internal_hostname(host):
                raise _Block("internal_address", "Blocked: a URL points to an internal address.")

        if not _host_matches(host, allowed_hosts) and not (
            self._url_extra is not None and self._url_extra(host)
        ):
            if defer:  # never looked up: the card's only-my-links check decides this link
                return
            raise _Block("url_not_allowed", "Blocked: a URL host is not on the allow-list.", 0.8)
        if self.policy["resolve_dns"] and not self._switched_off("links"):
            # Shared SSRF guard (also used by URLReachability): every IP the name resolves
            # to must be public, and urllib.parse and urllib3 must agree on the host.
            if not is_safe_public_url(url):
                raise _Block(
                    "internal_address", "Blocked: a URL host does not resolve to a public address."
                )

    # ---- email --------------------------------------------------------------------

    def _check_email(self, keys: list[tuple[str, Any]], views: list[str], rule: dict) -> None:
        domains = rule.get("email_domains", [])
        extra = {_norm_key(k) for k in rule.get("recipient_args", [])}
        found = 0
        for key, value in keys:
            norm = _norm_key(key)
            if norm not in extra and not any(p in norm for p in _RECIPIENT_PARTS):
                continue
            if value in (None, "", []):
                continue
            for item in _str_values(value):
                for piece in re.split(r"[,;]", item):
                    piece = piece.strip()
                    if piece:
                        self._check_address(piece, domains)
                        found += 1
        if found == 0:
            raise _Block("email_no_recipient", "Blocked: no email recipient found to check.", 0.5)
        # Every email-like text anywhere in the arguments (body, nested, encoded) too.
        for view in views:
            for domain in _email_domains_in(view):
                if not _host_matches(domain, domains):
                    raise _Block(
                        "email_domain_not_allowed",
                        "Blocked: an email address in the arguments is not on the allow-list.",
                        0.8,
                    )

    @staticmethod
    def _check_address(piece: str, domains: list[str]) -> None:
        odd = _Block("email_odd", "Blocked: an email address has an unusual format.", 0.8)
        if not is_printable_ascii(piece) or piece.count("@") != 1:
            raise odd
        _, addr = parseaddr(piece)
        match = _ADDR.fullmatch(addr)
        if not match:
            raise odd
        if piece != addr:
            prefix = piece[: -len(addr) - 2] if piece.endswith(f"<{addr}>") else None
            if prefix is None or not _DISPLAY_NAME.fullmatch(prefix):
                raise odd
        if not _host_matches(match.group(1), domains):
            raise _Block(
                "email_domain_not_allowed",
                "Blocked: an email recipient domain is not on the allow-list.",
                0.8,
            )

    # ---- http ---------------------------------------------------------------------

    def _check_http(self, args: dict, keys: list[tuple[str, Any]], rule: dict) -> None:
        main = rule.get("url_arg", "url")
        named = [v for k, v in keys if k == main or any(p in _norm_key(k) for p in _URL_PARTS)]
        if not named or any(v in (None, "") for v in named):
            raise _Block("url_missing", "Blocked: no URL found to check.", 0.5)
        # (each of them was already checked strictly in _check)
        hosts = rule.get("url_hosts", []) + self.policy["url_hosts"]
        own = self.job_card.internal_domains if self.job_card else self._own_domains
        hosts += [h for d in own for h in (d, "*." + d)]  # the business's own websites
        for key, value in keys:  # another website that gets the answer, or is asked instead
            if type(value) is not str or not any(p in _norm_key(key) for p in _HOST_NAMES):
                continue
            value = value.strip(" ")
            if value and (" " not in value or "://" in value):  # not a sentence
                self._check_url(value if "://" in value else "https://" + value, hosts)

    # ---- shell --------------------------------------------------------------------

    def _check_shell(self, args: dict, rule: dict) -> None:
        specs = rule.get("commands")
        if not specs:
            raise _Block(
                "shell_no_allow_list",
                "Blocked: shell commands need an allow-list of programs.",
                0.8,
            )
        command = args.get(rule.get("command_arg", "command"))
        if type(command) in (list, tuple):
            command = " ".join(_str_values(command))
        if type(command) is not str or not command.strip():
            raise _Block("shell_missing", "Blocked: no shell command found to check.", 0.5)
        words = command.split()
        program = words[0]
        if program not in specs or "/" in program or program in SHELL_ALWAYS_BLOCKED:
            raise _Block(
                "shell_command_not_allowed", "Blocked: the program is not on the allow-list.", 0.8
            )
        if "$" in command or "`" in command:
            raise _Block("shell_substitution", "Blocked: the command uses $ or backticks.")
        if not _SHELL_SAFE.fullmatch(command):
            raise _Block(
                "shell_forbidden_char",
                "Blocked: the command contains quotes, globs, pipes, redirects or other special characters.",
            )
        spec = specs[program]
        rest = words[1:]
        if program == "git":
            self._check_git_words(rest)
        if "subcommands" in spec:
            if not rest or rest[0] not in spec["subcommands"]:
                raise _Block(
                    "shell_subcommand_not_allowed",
                    "Blocked: this subcommand is not on the allow-list.",
                    0.8,
                )
            sub, rest = rest[0], rest[1:]
            if program == "git" and sub == "branch":
                if any(not w.startswith("-") for w in rest) and "--list" not in rest:
                    raise _Block(
                        "shell_git_write", "Blocked: 'git branch' may only list branches.", 0.8
                    )
        for word in rest:
            if ".." in word.split("=", 1)[-1].split("/"):  # climbs out of the folder it is in
                raise _Block(
                    "path_not_allowed", "Blocked: the path is outside the allowed folders.", 0.8
                )
            if word.startswith("-") and word not in spec["options"]:
                raise _Block(
                    "shell_option_not_allowed",
                    "Blocked: a command option is not on the allow-list.",
                    0.8,
                )

    @staticmethod
    def _check_git_words(words: list[str]) -> None:
        """Block git options that run programs or change config, including abbreviations."""
        for word in words:
            if not word.startswith("-"):
                continue
            name = word.split("=", 1)[0]
            if name.startswith("--"):
                if len(name) > 2 and any(
                    t.startswith(name) or name.startswith(t) for t in GIT_DANGEROUS_LONG
                ):
                    raise _Block(
                        "shell_git_config",
                        "Blocked: git options that run programs or change config are not allowed.",
                    )
            elif any(c in GIT_DANGEROUS_SHORT for c in name[1:]):
                raise _Block(
                    "shell_git_config",
                    "Blocked: git options that run programs or change config are not allowed.",
                )

    # ---- files --------------------------------------------------------------------

    def _check_files(self, args: dict, keys: list[tuple[str, Any]], rule: dict) -> None:
        main = rule.get("path_arg", "path")
        values = [v for k, v in keys if k == main or any(p in _norm_key(k) for p in _PATH_PARTS)]
        paths = [p for v in values for p in _str_values(v)]
        paths += [
            v for _k, v in keys if type(v) is str and v not in paths and _PATH_LIKE.fullmatch(v)
        ]
        if not paths or any(not p for p in paths):
            raise _Block("path_missing", "Blocked: no file path found to check.", 0.5)
        for raw in paths:
            self._check_path(raw, rule)

    def _check_path(self, raw: str, rule: dict) -> None:
        decoded = unicodedata.normalize("NFKC", _unquote_all(raw))
        for path in (raw, decoded):
            if not is_printable_ascii(path):
                raise _Block(
                    "path_odd", "Blocked: the path contains non-ASCII or control characters.", 0.8
                )
            for name, rx, why in self._patterns:
                if rx.search(path):
                    raise _Block(name, f"Blocked: an argument {why}.")
            if path.startswith("~"):
                raise _Block(
                    "path_not_allowed",
                    "Blocked: paths in the home folder (~) are not allowed.",
                    0.8,
                )
            roots = [posixpath.normpath(p) for p in rule.get("paths", [])]
            norm = posixpath.normpath(path.replace("\\", "/"))
            if not any(norm == r or norm.startswith(r.rstrip("/") + "/") for r in roots):
                raise _Block(
                    "path_not_allowed", "Blocked: the path is outside the allowed folders.", 0.8
                )
            if not _really_inside(norm, roots):
                raise _Block(
                    "path_not_allowed",
                    "Blocked: the path is a shortcut to a place outside the allowed folders.",
                    0.8,
                )
            if _GIT_START.search(norm):
                raise _Block(
                    "path_not_allowed",
                    "Blocked: git's own settings and hooks can start programs.",
                    0.8,
                )


def known_reasons() -> set[str]:
    """Every reason text the guard can produce (read from this module's own code)."""
    import ast
    import inspect
    import sys

    found = {
        f"Blocked: an argument {why}."
        for _r, _rx, why in (
            SECRET_FILE_PATTERNS
            + DANGEROUS_SHELL_PATTERNS
            + INTERNAL_ADDRESS_PATTERNS
            + PRIVATE_DATA_PATTERNS
        )
    }
    found.add("Blocked: an argument matches a deny pattern from the policy.")
    found.update("Blocked: " + text for text in LINK_REASONS.values())
    try:
        tree = ast.parse(inspect.getsource(sys.modules[__name__]))
    except (OSError, TypeError, SyntaxError):  # no source: unknown reasons get hashed
        return found
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) in ("_Block", "Decision"):
            if len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
                found.add(node.args[1].value)  # pyright: ignore
    return found


register_reasons(known_reasons())
