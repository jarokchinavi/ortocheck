"""Only my payees (E-PAYEES): the business's trusted payee list.

assistant rules line "only my payees" makes every money action whose payee (a bank account:
IBAN or account number; else a payee id) is not on this TRUSTED list wait for a person's
Yes, whatever the amount. The money limits still apply on top. The list is kept in a small
sealed SQLite file like the trusted website store (key file 0600, a keyed tag that ties the
file to its key, a write counter the logbook checks; never resets by itself; `python -m
orto reset-store payees --yes-i-am-sure` resets it on purpose).

A payee is never kept plain: each account number or payee id is stored as a keyed hash
(HMAC-SHA256 under the store key), the supplier name too; what a person sees (the masked
account, like "NL** **** **** 1234", and the supplier name) is kept encrypted (AES-GCM
under a key derived from the store key, the row id bound in).

Looser takes 24 hours, stricter works at once (like raising a money limit):
- adding a payee: "pending" for 24 hours, then active; a person can cancel it before;
- removing a payee: at once.

A money action that waits because of its payee is remembered here too ("held", encrypted,
bound to its approval id), so the "Waiting for you" page can show the masked account and
the supplier name, and offer "Always trust this payee" (which adds it, after 24 hours).

Damage: the whole state (every payee row, pending or not, and every held payment) is
covered by one keyed digest with a version counter, changed in the same transaction. A
deleted, changed or older copied-back row is refused: payments wait or are blocked instead
of guessed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from orto.agent_guard.guard import _norm_key
from orto.audit import record_decision, register_reasons
from orto.iban import IBAN_LENGTHS, IBAN_SHAPE, iban_valid, normalize_text, scan_text
from orto.util import get_logger

from .alerts import call_hook, finished
from .customer import SealedStore, open_memory, open_sealed
from .suggest import USED

LOGGER = get_logger()
DEFAULT_FILE = "orto_trusted_payees.db"
STORE_TAG = b"orto-trusted-payees-store-v1"
WAIT_SECONDS = 24 * 3600
MAX_PAYEES = 1000
MAX_HELD = 1000
MAX_IDS = 10  # identifiers of one payee
HELD_KEEP_SECONDS = 2 * 24 * 3600  # longer than any approval lives (at most 24 hours)
HISTORY_SECONDS = 365 * 24 * 3600  # removed / cancelled payees are kept a year
MAX_ACCOUNT_CHARS = 64
MAX_NAME_CHARS = 120
MAX_NOTE_CHARS = 200
_SCHEMA = """
CREATE TABLE IF NOT EXISTS payees (
    id TEXT PRIMARY KEY, ids TEXT NOT NULL, name TEXT NOT NULL, label TEXT NOT NULL,
    added REAL NOT NULL, active_at REAL NOT NULL, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS held (
    approval_id TEXT PRIMARY KEY, helper TEXT NOT NULL, job TEXT NOT NULL,
    body TEXT NOT NULL, created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
PAYEE_ID = re.compile(r"py_[A-Za-z0-9_-]{16,40}")
APPROVAL_ID = re.compile(r"ap_[A-Za-z0-9_-]{16,64}")

ADD_PENDING = "A person asked to trust a payee (bank account); it is trusted after 24 hours."
ADD_ACTIVE = "A trusted payee is now active (24 hours have passed)."
ADD_CANCELLED = "A person cancelled a waiting trusted payee."
DETAILS = "A person changed the name or the note of a trusted payee."
REMOVED = "A person took a payee off the trusted list; this applies at once."
CHANGES_HELD = (
    "The dashboard password was reset: every waiting trusted payee waits at least 24 hours "
    "from the reset."
)
register_reasons([ADD_PENDING, ADD_ACTIVE, ADD_CANCELLED, DETAILS, REMOVED, CHANGES_HELD])
_DAMAGED = (
    "trusted payee store: a row was changed, deleted or copied back outside Orto (damaged or "
    "tampered); Orto will not guess which payees are trusted. To reset on purpose, stop Orto "
    "and run: python -m orto reset-store payees --yes-i-am-sure (this is written to the "
    "logbook)."
)


class PayeeError(ValueError):
    """A plain-words reason a change cannot be made."""


# ---- finding the payee in an action's arguments ------------------------------------------

# argument names (compared after removing _ - . and spaces, lower case)
_BANK_PARTS = ("iban", "accountnumber", "accountno", "acctno", "acctnum", "bankaccount")
_BANK_EXACT = (
    "account", "acct", "payeeaccount", "beneficiaryaccount", "creditoraccount",
    "recipientaccount", "destinationaccount", "toaccount", "counterpartyaccount",
    "targetaccount", "supplieraccount", "vendoraccount",
)  # fmt: skip
_ID_PARTS = (
    "payeeid", "beneficiaryid", "creditorid", "supplierid", "vendorid", "recipientid",
    "counterpartyid",
)  # fmt: skip
_PARTY_WORDS = (
    "payee", "beneficiary", "creditor", "supplier", "vendor", "recipient", "counterparty",
    "destination", "account",
)  # fmt: skip
_PARTY_EXACT = ("to", "payto", "receiver", "dest", "target", "counterparty")
_NAME_EXACT = ("supplier", "vendor")
# a plain value under these names says who gets the money: it must be a trusted payee
_PARTY_ID_EXACT = (
    "payee", "beneficiary", "creditor", "recipient", "destination", "counterparty", "to",
    "payto", "receiver", "bank", "bankdetails", "bankinfo", "dest", "target", "transferto",
)  # fmt: skip
_PARTY_ID_PARTS = ("bankdetail", "destination", "beneficiary", "creditor")
# other names that say where money goes (an email, PayPal, a wallet, a UK sort code, a card,
# ...): such a value must belong to the trusted payee too, else the payment waits (review
# finding 4: a trusted payee id plus one of these must never pass on its own)
_DEST_PARTS = (
    "email", "mail", "paypal", "wallet", "sortcode", "routing", "swift", "card", "address",
    "payto", "remitto", "venmo", "cashapp", "revtag", "phone", "mobile",
)  # fmt: skip
# under a payee / supplier object, plain values under these names say nothing about who
# gets the money; any other plain value there counts as part of the payee
_PARTY_SAFE = (
    "amount", "currency", "value", "cents", "reference", "memo", "note", "description",
    "invoice", "country", "type", "kind", "label", "comment",
)  # fmt: skip
# a token in free text that may be an IBAN (upper case; single spaces allowed between)
MAX_DEPTH = 32
MAX_JSON_TEXT = 64 * 1024
MAX_FOUND = 50


@dataclass
class FoundPayee:
    """What an action's arguments say about who gets the money."""

    banks: list[str] = field(default_factory=list)  # "iban:NL91..." / "acct:12345"
    ids: list[str] = field(default_factory=list)  # "acct:S-77" (payee / supplier ids)
    names: list[str] = field(default_factory=list)  # normalized supplier names
    # plain values under party names (recipient, destination, ...): (id key, name)
    parties: list[tuple[str, str]] = field(default_factory=list)
    dest: bool = False  # a value under another destination name (email, paypal, wallet, ...)
    bad_iban: bool = False  # an IBAN with wrong check digits (or the wrong length)
    unclear: bool = False  # too deep / too many to look at

    @property
    def keys(self) -> list[str]:
        """The identifiers that decide: the bank accounts if any, else the payee ids."""
        return list(dict.fromkeys(self.banks or self.ids or [k for k, _n in self.parties]))


def normalize_name(text: Any) -> str:
    """A supplier name as compared: NFKC, case folded, single spaces."""
    if type(text) is not str:
        return ""
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())[:MAX_NAME_CHARS]


_SEPARATORS = re.compile(r"[\s\-./_\\]+")


def compact(text: str) -> str:
    """An account number as compared: NFKC, no invisible characters, no white space or
    separators (- . / _ \\), upper case."""
    return _SEPARATORS.sub("", normalize_text(text))


def classify(text: Any) -> str:
    """'iban:<IBAN>' or 'acct:<number or id>'. Raises PayeeError for an IBAN with wrong
    check digits, or a value that is empty, too long or not plain text."""
    if type(text) is int and not isinstance(text, bool):
        text = str(text)
    if type(text) is not str:
        raise PayeeError("Give a bank account (IBAN), account number or payee id.")
    value = compact(text)
    if not value:
        raise PayeeError("Give a bank account (IBAN), account number or payee id.")
    if len(value) > MAX_ACCOUNT_CHARS or not value.isascii() or not value.isprintable():
        raise PayeeError("That is not an account number (plain letters and digits, at most 64).")
    if IBAN_SHAPE.fullmatch(value):
        if not iban_valid(value):
            raise PayeeError(
                "That IBAN is not valid: its check digits (or its length) are wrong. Check "
                "every letter and digit."
            )
        return "iban:" + value
    return "acct:" + value


def mask(key: str) -> str:
    """What a person sees: 'NL** **** **** 1234' for an IBAN, '**** 1234' for others."""
    kind, value = key.split(":", 1)
    last = value[-4:] if len(value) > 4 else ""
    if kind == "iban":
        return f"{value[:2]}** **** **** {last}"
    return f"**** {last}".rstrip() if last else "****"


def wide_mask(key: str) -> str:
    """What the Suppliers page shows: 'NL91 **** **** 8812' (the first 4 and the last 4
    characters). A short account number or payee id shows as in mask()."""
    _kind, value = key.split(":", 1)
    if len(value) < 10:
        return mask(key)
    return f"{value[:4]} **** **** {value[-4:]}"


_TAG = re.compile(r"<[^<>]{0,40}>")
_NOT_PLAIN = re.compile(r"[^0-9A-Za-z]+")
MAX_PIECES = 8  # an account cut into more arguments than this is not put together


def _iban_key(text: str) -> str | None:
    """Only a known country with its own length (so never "RF18 ...", a payment reference)."""
    text = text.upper()
    return "iban:" + text if text[:2] in IBAN_LENGTHS and iban_valid(text) else None


def _pieces(values: list[str]):
    """Each text without tags, spaces and signs, alone and joined with the next ones, when
    it is as long as a bank account (15 to 34 characters)."""
    parts = [
        _NOT_PLAIN.sub("", _TAG.sub("", normalize_text(v))) if len(v) <= 400 else ""
        for v in values[:500]
    ]
    for i, part in enumerate(parts):
        if not part:
            continue
        whole = ""
        for more in parts[i : i + MAX_PIECES]:
            whole += more
            if len(whole) > 34:
                break
            if len(whole) >= 15:
                yield whole
    parts = [p for p in parts if 2 <= len(p) <= 60][:30]
    for i, one in enumerate(parts):  # two halves with something in between, or turned round
        for j, two in enumerate(parts):
            if i != j and 15 <= len(one) + len(two) <= 34:
                yield one + two


def find_payee(args: Any) -> FoundPayee:
    """The payee of a money action: IBANs (also in free text, when the check digits are
    right), account numbers and payee ids under payee-like argument names (also nested,
    also in texts that hold JSON), and supplier names. An IBAN under an IBAN or account
    name with wrong check digits sets bad_iban."""
    found = FoundPayee()

    def add(where: list[str], key: str) -> None:
        if len(found.banks) + len(found.ids) + len(found.names) >= MAX_FOUND:
            found.unclear = True
        elif key not in where:
            where.append(key)

    def account(value: Any, as_bank: bool) -> None:
        if type(value) is float:
            value = repr(value)
        if type(value) not in (str, int) or isinstance(value, bool):
            return
        if type(value) is str and not value.strip():
            return
        try:
            key = classify(value)
        except PayeeError:
            text = compact(value) if type(value) is str else ""
            if IBAN_SHAPE.fullmatch(text) or as_bank == "iban":
                found.bad_iban = True
            else:
                found.unclear = True  # too long or odd characters: who is this?
            return
        if as_bank == "iban" and not key.startswith("iban:"):
            found.bad_iban = True  # under an IBAN name, but not an IBAN
            return
        add(found.banks if (as_bank or key.startswith("iban:")) else found.ids, key)

    def every_string(value: Any, depth: int, out: list[str]) -> None:
        if depth > MAX_DEPTH or len(out) > 10 * MAX_FOUND * 100:
            found.unclear = True
            return
        if type(value) is str:
            out.append(value)
        elif type(value) is dict:
            for key, item in value.items():
                out.append(str(key))
                every_string(item, depth + 1, out)
        elif type(value) in (list, tuple):
            for item in value:
                every_string(item, depth + 1, out)

    def every_value(value: Any, out: list[str]) -> None:
        """The texts without the argument names (every_string looked at the depth)."""
        if type(value) is str:
            out.append(value)
        elif type(value) in (dict, list, tuple) and not found.unclear:
            for item in value.values() if type(value) is dict else value:
                every_value(item, out)

    def scan_all(value: Any) -> None:
        """Every valid IBAN in any text (any case, with separators or invisible characters)
        is a payee; an IBAN-like piece that is not a whole valid IBAN makes it unclear, and
        so does an IBAN that only shows up when the texts are put together (split over
        two arguments)."""
        texts: list[str] = []
        every_string(value, 0, texts)
        for text in texts:
            ibans, fragment = scan_text(text)
            for iban in ibans:
                add(found.banks, "iban:" + iban)
            found.unclear |= fragment
        joined, _fragment = scan_text("".join(texts))
        if any("iban:" + iban not in found.banks for iban in joined):
            found.unclear = True
        values: list[str] = []
        every_value(value, values)
        for whole in _pieces(values):  # broken up by spaces, dots, lines or arguments
            key = _iban_key(whole)
            if key is not None and key not in found.banks:
                found.unclear = True

    def json_text(text: str, depth: int) -> None:
        stripped = text.strip()
        if len(stripped) < 2 or (stripped[0], stripped[-1]) not in (("{", "}"), ("[", "]")):
            return
        if len(stripped) > MAX_JSON_TEXT:
            found.unclear = True
            return
        try:
            inner = json.loads(stripped)
        except RecursionError:
            found.unclear = True
            return
        except ValueError:
            return
        walk(inner, depth + 1, False)

    def named(norm: str, value: Any, depth: int, party: bool) -> None:
        """A value under an argument name."""
        is_name = ("name" in norm or "holder" in norm) and (
            party or any(w in norm for w in _PARTY_WORDS) or "holder" in norm
        )
        if is_name or norm in _NAME_EXACT:
            if type(value) is str:
                if IBAN_SHAPE.fullmatch(compact(value)):
                    account(value, True)
                elif normalize_name(value):
                    add(found.names, normalize_name(value))
                return
        elif "iban" in norm:
            if type(value) in (str, int):
                account(value, "iban")  # pyright: ignore
                return
        elif (
            any(p in norm for p in _BANK_PARTS)
            or norm in _BANK_EXACT
            or (party and norm in ("number", "accountnumber", "no"))
        ):
            if type(value) in (str, int, float):
                account(value, True)
                return
        elif norm in _PARTY_ID_EXACT or any(p in norm for p in _PARTY_ID_PARTS):
            if type(value) in (str, int, float):
                if type(value) is str and scan_text(value)[0]:
                    return  # (an IBAN in it was found by scan_all)
                try:
                    key = classify(value)
                except PayeeError:
                    found.unclear = True
                    return
                name = normalize_name(value) if type(value) is str else ""
                if (key, name) not in found.parties:
                    found.parties.append((key, name))
                return
        elif any(p in norm for p in _ID_PARTS) or (party and norm == "id"):
            if type(value) in (str, int, float):
                account(value, False)
                return
        elif (
            any(p in norm for p in _DEST_PARTS)
            or norm.startswith("bic")
            or norm.endswith("bic")
            or (party and not any(w in norm for w in _PARTY_SAFE))
        ):
            if type(value) in (str, int, float) and not isinstance(value, bool):
                if type(value) is str and not value.strip():
                    return
                found.dest = True
                try:
                    key = classify(value)
                except PayeeError:
                    found.unclear = True
                    return
                if (key, "") not in found.parties:
                    found.parties.append((key, ""))
                return
        is_party = any(w in norm for w in _PARTY_WORDS) or norm in _PARTY_EXACT
        if type(value) in (list, tuple):
            for item in value:  # pyright: ignore
                if type(item) in (dict, list, tuple):
                    walk(item, depth + 1, party or is_party)
                else:
                    named(norm, item, depth + 1, party)
            return
        walk(value, depth + 1, party or is_party)

    def walk(value: Any, depth: int, party: bool) -> None:
        if depth > MAX_DEPTH:
            found.unclear = True
            return
        if type(value) is dict:
            for key, item in value.items():
                norm = _norm_key(str(key))
                if not norm.isascii():  # look-alike letters in a name: who gets the money?
                    found.unclear = True
                named(norm, item, depth, party)
        elif type(value) in (list, tuple):
            for item in value:
                walk(item, depth + 1, party)
        elif type(value) is str:
            json_text(value, depth)

    scan_all(args)
    walk(args, 0, False)
    return found


# ---- the store ---------------------------------------------------------------------------


class TrustedPayees(SealedStore):
    def __init__(
        self, path: str | None = None, audit: Any = None, memory_only: bool = False
    ) -> None:
        """path: SQLite file. memory_only=True: no file (a restart forgets the list)."""
        if path is None:
            if not memory_only:
                raise ValueError(
                    "trusted payee store: give a file (memory_only=True keeps nothing)"
                )
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
            created = True
        else:
            self._key, self._conn, created, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "trusted payee store", audit, "payees"
            )
        self.path = path
        self.audit = audit
        self.wait_seconds = WAIT_SECONDS
        self.clock = time.time
        self._lock = threading.Lock()
        self.notify: Any = None  # phone alerts (orto.job_card.alerts)
        self._open_state(created, _DAMAGED, lambda db: self._save(db, 0))

    # ---- keyed digest, hashes and sealed labels ------------------------------------------

    def _hash(self, key: str) -> str:
        """The keyed hash an account number or payee id ('iban:...' / 'acct:...') is kept as."""
        return self._mac("payee-id", key)

    def _name_hash(self, name: str) -> str:
        return self._mac("payee-name", name) if name else ""

    def _sub(self, what: bytes) -> bytes:
        return hmac.new(self._key, what, hashlib.sha256).digest()

    def _seal_box(self, what: bytes, bound: str, data: dict) -> str:
        nonce = os.urandom(12)
        plain = json.dumps(data, ensure_ascii=True).encode("ascii")
        box = AESGCM(self._sub(what)).encrypt(nonce, plain, bound.encode("ascii"))
        return base64.b64encode(nonce + box).decode("ascii")

    def _open_box(self, what: bytes, bound: str, body: str) -> dict:
        try:
            raw = base64.b64decode(body, validate=True)
            plain = AESGCM(self._sub(what)).decrypt(raw[:12], raw[12:], bound.encode("ascii"))
            data = json.loads(plain)
        except Exception as exc:  # covered by the digest too: refuse
            raise ValueError(_DAMAGED) from exc
        if type(data) is not dict:
            raise ValueError(_DAMAGED)
        return data

    @staticmethod
    def _rows(db) -> tuple[list, list]:
        payees = [
            list(r)
            for r in db.execute(
                "SELECT id, ids, name, label, added, active_at, status FROM payees ORDER BY id"
            )
        ]
        held = [
            list(r)
            for r in db.execute(
                "SELECT approval_id, helper, job, body, created FROM held ORDER BY approval_id"
            )
        ]
        return payees, held

    def _digest(self, version: int, payees, held) -> str:
        return self._mac("trusted-payees", version, payees, held)

    def _load(self, db) -> tuple[int, list, list]:
        """(version, payees, held), checked against the keyed digest."""
        row = db.execute("SELECT v FROM meta WHERE k = 'state'").fetchone()
        if row is None or ":" not in str(row[0]):
            raise ValueError(_DAMAGED)
        version_text, digest = str(row[0]).split(":", 1)
        if not version_text.isdigit():
            raise ValueError(_DAMAGED)
        version = int(version_text)
        payees, held = self._rows(db)
        if not hmac.compare_digest(digest, self._digest(version, payees, held)):
            raise ValueError(_DAMAGED)
        return version, payees, held

    def _save(self, db, version: int) -> None:
        payees, held = self._rows(db)
        digest = self._digest(version + 1, payees, held)
        db.execute(
            "INSERT INTO meta VALUES ('state', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (f"{version + 1}:{digest}",),
        )

    # ---- inside one transaction -------------------------------------------------------

    def _activate(self, db, payees: list, now: float, events: list) -> bool:
        done = False
        for row in payees:
            if row[6] == "pending" and row[5] <= now:
                db.execute("UPDATE payees SET status = 'active' WHERE id = ?", (row[0],))
                row[6] = "active"
                events.append(("payee_add_active", ADD_ACTIVE, False))
                done = True
        return done

    def _cleanup(self, db, now: float) -> None:
        db.execute(
            "DELETE FROM payees WHERE status NOT IN ('pending', 'active') AND added < ?",
            (now - HISTORY_SECONDS,),
        )
        db.execute("DELETE FROM held WHERE created < ?", (now - HELD_KEEP_SECONDS,))

    def _log(self, events: list) -> None:
        for rule, reason, allowed in events:
            record_decision(
                self.audit, content=None, check="trusted_payees", allowed=allowed,
                reason=reason, rule=rule, risk=0.3, subject="payee",
            )  # fmt: skip

    def _current(self) -> list:
        """Every payee row, after making due ones active (raises ValueError if damaged)."""
        now = self.clock()
        events: list = []
        with self._tx() as db:
            version, payees, _held = self._load(db)
            if self._activate(db, payees, now, events):
                self._save(db, version)
        self._log(events)
        return payees  # pyright: ignore

    # ---- the guard's side ---------------------------------------------------------------

    def verdict(self, found: FoundPayee) -> str:
        """'trusted' (every deciding identifier belongs to one active payee), 'new_account'
        (a supplier name of an active payee, with other account details) or 'unknown'.
        Raises ValueError if the store was changed outside Orto (the caller then blocks)."""
        return self.match(found)[0]

    def match(self, found: FoundPayee) -> tuple[str, str | None]:
        """(verdict, payee id): the id of the trusted payee when the verdict is 'trusted'."""
        keys = {self._hash(k) for k in (found.banks or found.ids)}
        parties = [(self._hash(k), self._name_hash(n)) for k, n in found.parties]
        active = [r for r in self._current() if r[6] == "active"]
        if found.keys and not found.unclear:
            for row in active:
                ids = set(json.loads(row[1]))
                # every party value (recipient, destination, ...) must be this payee too:
                # one of its ids, or its supplier name
                if keys <= ids and all(k in ids or (row[2] and n == row[2]) for k, n in parties):
                    return "trusted", row[0]
        names = {self._name_hash(n) for n in found.names + [n for _k, n in found.parties] if n}
        if any(row[2] and row[2] in names for row in active):
            return "new_account", None
        return "unknown", None

    def hold(self, approval_id: str, helper: str, job: str, found: FoundPayee, reason: str) -> None:
        """Remember that this approval is a payment to a payee that is not trusted (so the
        masked account can be shown, and "Always trust this payee" offered). Raises on any
        failure: the caller then blocks."""
        if type(approval_id) is not str or not APPROVAL_ID.fullmatch(approval_id):
            raise PayeeError("bad approval id")
        keys = found.keys[:MAX_IDS]
        party_keys = [k for k, _n in found.parties]
        trust_keys = list(dict.fromkeys(found.banks + found.ids + party_keys))[:MAX_IDS]
        data = {
            "shown": [mask(k) for k in keys],
            "wide": [wide_mask(k) for k in keys],
            "name": found.names[0] if found.names else "",
            "ids": [self._hash(k) for k in trust_keys],
            "name_hash": self._name_hash(found.names[0]) if found.names else "",
            "reason": reason,
        }
        now = self.clock()
        with self._tx() as db:
            version, _p, held = self._load(db)
            if any(r[0] == approval_id for r in held):
                return
            self._cleanup(db, now)
            if db.execute("SELECT COUNT(*) FROM held").fetchone()[0] >= MAX_HELD:
                raise PayeeError("too many held payments")
            body = self._seal_box(b"held-payee", approval_id, data)
            db.execute(
                "INSERT INTO held VALUES (?, ?, ?, ?, ?)", (approval_id, helper, job, body, now)
            )
            self._save(db, version)

    # ---- the person's side --------------------------------------------------------------

    def _label(self, row: list) -> dict:
        return self._open_box(b"payee-label", row[0], row[3])

    def overview(self) -> dict[str, Any]:
        """Trusted payees and waiting adds (masked accounts only; for the dashboard / API)."""
        payees = self._current()
        now = self.clock()
        out: dict[str, Any] = {"trusted": [], "pending": []}
        for row in sorted(payees, key=lambda r: r[4]):
            if row[6] not in ("active", "pending"):
                continue
            label = self._label(row)
            shown = label.get("shown", "")
            item = {"payee_id": row[0], "account": shown, "name": label.get("name", ""),
                    "wide": label.get("wide") or shown, "note": label.get("note", "")}  # fmt: skip
            if row[6] == "active":
                out["trusted"].append({**item, "since": row[5]})
            else:
                out["pending"].append({**item, "seconds_left": max(0, int(row[5] - now))})
        return out

    def seal_request(self, account: Any, name: Any = "") -> tuple[str, dict[str, str]]:
        """For a dashboard "Are you sure?" step: (sealed request, what to show). The account
        is checked now (PayeeError with a plain reason) and never kept plain anywhere."""
        key = classify(account)
        clean = normalize_name(name) if type(name) is str else ""
        shown_name = " ".join(str(name).split())[:MAX_NAME_CHARS] if clean else ""
        nonce = secrets.token_urlsafe(12)
        sealed = (
            nonce + "." + self._seal_box(b"payee-request", nonce, {"key": key, "name": shown_name})
        )
        return sealed, {"account": mask(key), "name": shown_name}

    def trust_sealed(self, sealed: Any) -> dict[str, Any]:
        """Add the payee of a sealed request (see seal_request)."""
        if type(sealed) is not str or "." not in sealed:
            raise PayeeError("There is no such request.")
        nonce, body = sealed.split(".", 1)
        try:
            data = self._open_box(b"payee-request", nonce, body)
        except ValueError:
            raise PayeeError("There is no such request.") from None
        return self.trust(data["key"].split(":", 1)[1], data.get("name", ""))

    def trust(self, account: Any, name: Any = "") -> dict[str, Any]:
        """Start trusting a payee (an IBAN, account number or payee id, with an optional
        supplier name): pending for 24 hours (cancellable)."""
        key = classify(account)
        shown_name = " ".join(name.split())[:MAX_NAME_CHARS] if type(name) is str else ""
        return self._add([self._hash(key)], normalize_name(shown_name),
                         {"shown": [mask(key)], "wide": [wide_mask(key)], "name": shown_name,
                          "note": ""})  # fmt: skip

    def trust_held(self, approval_id: Any) -> dict[str, Any]:
        """ "Always trust this payee" from a waiting payment: its account details (and
        supplier name) are trusted after 24 hours (cancellable)."""
        item = self.held_item(approval_id, inner=True)
        if item is None:
            raise PayeeError("There is no such waiting payment.")
        data = item["_data"]
        if not data["ids"]:
            raise PayeeError(
                "This payment names no bank account or payee id, so there is nothing to trust."
            )
        return self._add(list(data["ids"]), "",
                         {"shown": data["shown"], "wide": data.get("wide") or data["shown"],
                          "name": data["name"], "note": ""},
                         name_hash=data["name_hash"])  # fmt: skip

    def _add(self, ids: list[str], name: str, label: dict, name_hash: str | None = None):
        ids = sorted(set(ids))[:MAX_IDS]
        name_hash = self._name_hash(name) if name_hash is None else name_hash
        now = self.clock()
        events: list = []
        new = False
        with self._tx() as db:
            version, payees, _held = self._load(db)
            changed = self._activate(db, payees, now, events)
            live = [r for r in payees if r[6] in ("active", "pending")]
            same = [r for r in live if json.loads(r[1]) == ids]
            if any(r[6] == "active" for r in same):
                if changed:
                    self._save(db, version)
                self._log(events)
                raise PayeeError(USED)
            if same:
                row = same[0]
                if changed:
                    self._save(db, version)
                result = {"payee_id": row[0], "status": "waits", "account": label["shown"],
                          "seconds_left": max(0, int(row[5] - now))}  # fmt: skip
            else:
                if len(live) >= MAX_PAYEES:
                    raise PayeeError(f"The trusted payee list is full ({MAX_PAYEES} payees).")
                if len(payees) >= 10 * MAX_PAYEES:
                    self._cleanup(db, now)
                pid = "py_" + secrets.token_urlsafe(15)
                body = self._seal_box(b"payee-label", pid, label)
                db.execute(
                    "INSERT INTO payees VALUES (?, ?, ?, ?, ?, ?, 'pending')",
                    (pid, json.dumps(ids), name_hash, body, now, now + self.wait_seconds),
                )
                self._save(db, version)
                events.append(("payee_add_pending", ADD_PENDING, False))
                new = True
                result = {"payee_id": pid, "status": "waits", "account": label["shown"],
                          "seconds_left": int(self.wait_seconds)}  # fmt: skip
        self._log(events)
        if new:
            call_hook(self.notify, "payee_trust")
        return result  # pyright: ignore

    def _change(self, payee_id: Any, status: str, wanted: tuple[str, ...]) -> list:
        if type(payee_id) is not str or not PAYEE_ID.fullmatch(payee_id):
            raise PayeeError("There is no such payee.")
        with self._tx() as db:
            version, payees, _h = self._load(db)
            row = next((r for r in payees if r[0] == payee_id), None)
            if row is None or row[6] not in wanted:
                raise PayeeError("There is no such payee (or it was already changed).")
            db.execute("UPDATE payees SET status = ? WHERE id = ?", (status, payee_id))
            self._save(db, version)
        return row  # pyright: ignore

    def set_details(self, payee_id: Any, name: Any, note: Any) -> dict[str, Any]:
        """Change the supplier name and the owner's note of an active or waiting payee (plain
        text: the name up to 120 characters, the note up to 200; nothing else changes)."""
        if type(payee_id) is not str or not PAYEE_ID.fullmatch(payee_id):
            raise PayeeError("There is no such payee.")
        if type(name) is not str or type(note) is not str:
            raise PayeeError("Write the name and the note as plain text.")
        shown_name = " ".join(name.split())
        shown_note = " ".join(note.split())
        if len(shown_name) > MAX_NAME_CHARS:
            raise PayeeError(f"The name can have at most {MAX_NAME_CHARS} characters.")
        if len(shown_note) > MAX_NOTE_CHARS:
            raise PayeeError(f"The note can have at most {MAX_NOTE_CHARS} characters.")
        if not (shown_name + shown_note).isprintable():
            raise PayeeError("Write the name and the note as plain text.")
        self._current()
        with self._tx() as db:
            version, payees, _h = self._load(db)
            row = next(
                (r for r in payees if r[0] == payee_id and r[6] in ("active", "pending")), None
            )
            if row is None:
                raise PayeeError("There is no such payee (or it was already changed).")
            label = self._label(row)
            label["name"], label["note"] = shown_name, shown_note
            body = self._seal_box(b"payee-label", payee_id, label)
            db.execute(
                "UPDATE payees SET name = ?, label = ? WHERE id = ?",
                (self._name_hash(normalize_name(shown_name)), body, payee_id),
            )
            self._save(db, version)
        self._log([("payee_details_changed", DETAILS, True)])
        return {"payee_id": payee_id, "name": shown_name, "note": shown_note}

    def find_account(self, text: Any) -> dict[str, Any] | None:
        """The active or waiting payee that holds this whole account (spaces, dashes and case
        do not matter), or None (also for a text that is no account). Never a part."""
        try:
            key = classify(text)
        except PayeeError:
            return None
        wanted = self._hash(key)
        for row in self._current():
            if row[6] in ("active", "pending") and wanted in json.loads(row[1]):
                label = self._label(row)
                return {"payee_id": row[0], "name": label.get("name", ""),
                        "wide": label.get("wide") or label.get("shown", [])}  # fmt: skip
        return None

    def suggest(self, q: Any, names: bool = False) -> list[dict[str, Any]]:
        """For the suggestion list. names=False (the account box): only when the WHOLE
        account was typed and an existing payee holds it: that payee, masked, with its name.
        Never a part of an account. names=True (the supplier name box): supplier names that
        start with or hold what was typed. Raises ValueError if damaged."""
        from .suggest import pick

        if names:
            rows = [r for r in self._current() if r[6] in ("active", "pending")]
            labels = [self._label(r) for r in sorted(rows, key=lambda r: r[4])]
            return pick(
                q, ((n, n, False) for n in dict.fromkeys(lb.get("name", "") for lb in labels) if n)
            )
        found = self.find_account(q)
        if found is None:
            return []
        text = ", ".join(found["wide"]) or "****"
        if found["name"]:
            text += " · " + found["name"]
        return [{"text": text, "exact": True}]

    def remove(self, payee_id: Any) -> dict[str, Any]:
        """Take a payee off the trusted list (also a waiting one): stricter, so at once."""
        self._current()  # a due add becomes active first, then it is removed
        self._change(payee_id, "removed", ("active", "pending"))
        self._log([("payee_removed", REMOVED, True)])
        finished(self.notify, "payee_trust", payee_id, "cancelled")
        return {"payee_id": payee_id, "status": "now"}

    def cancel(self, payee_id: Any) -> dict[str, Any]:
        """Cancel a waiting add (before its 24 hours have passed)."""
        self._current()
        self._change(payee_id, "cancelled", ("pending",))
        self._log([("payee_add_cancelled", ADD_CANCELLED, False)])
        finished(self.notify, "payee_trust", payee_id, "cancelled")
        return {"payee_id": payee_id, "cancelled": True}

    def held_item(self, approval_id: Any, inner: bool = False) -> dict[str, Any] | None:
        """The held payment behind an approval, or None."""
        if type(approval_id) is not str or not APPROVAL_ID.fullmatch(approval_id):
            return None
        with self._tx() as db:
            _v, _p, held = self._load(db)
        row = next((r for r in held if r[0] == approval_id), None)  # pyright: ignore
        return None if row is None else self._held_dict(row, inner)

    def is_held(self, approval_id: Any) -> bool:
        return self.held_item(approval_id) is not None

    def held(self) -> list[dict[str, Any]]:
        """Every held payment Orto remembers (the caller keeps those still waiting)."""
        with self._tx() as db:
            _v, _p, held = self._load(db)
        return [self._held_dict(r) for r in sorted(held, key=lambda r: r[4])]  # pyright: ignore

    def _held_dict(self, row: list, inner: bool = False) -> dict[str, Any]:
        data = self._open_box(b"held-payee", row[0], row[3])
        item = {
            "approval_id": row[0],
            "helper_id": row[1],
            "job_id": row[2],
            "accounts": list(data["shown"]),
            "name": data["name"],
            "reason": data["reason"],
            "can_trust": bool(data["ids"]),
            "created": row[4],
        }
        if inner:  # keyed hashes for "Always trust this payee": never shown
            item["_data"] = data
        return item

    def hold_until(self, until: float) -> int:
        """After a password reset: no waiting payee becomes active before `until`."""
        with self._tx() as db:
            version, payees, _h = self._load(db)
            late = [r for r in payees if r[6] == "pending" and r[5] < until]
            if late:
                db.execute(
                    "UPDATE payees SET active_at = ? WHERE status = 'pending' AND active_at < ?",
                    (until, until),
                )
                self._save(db, version)
        if late:  # pyright: ignore
            self._log([("payee_change_held", CHANGES_HELD, False)])
        return len(late)  # pyright: ignore

    def close(self) -> None:
        with self._lock:
            self._conn.close()
