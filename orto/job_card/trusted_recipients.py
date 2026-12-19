"""Trusted recipients: exact email addresses the business trusts for "replies only to
the customer".

assistant rules line "replies only to the customer" makes a message to any other address wait
for a person's Yes. An address on this TRUSTED list (and active) counts like an internal
address: a message to it goes out without waiting. Only exact addresses are kept, never a
whole domain. A message that holds sensitive data (a card number, an ID number) still waits
with the warning, also for a trusted address (see orto.job_card.rules).

The list is kept in a small sealed SQLite file like the trusted payee store (key file 0600,
a keyed tag that ties the file to its key, a write counter the logbook checks; never resets
by itself; `python -m orto reset-store recipients --yes-i-am-sure` resets it on purpose).
An address is never kept plain: it is stored as a keyed hash (HMAC-SHA256 under the store
key); what a person sees (the masked address, like "bo***@example.com") is kept encrypted
(AES-GCM under a key derived from the store key, the row id bound in).

Looser takes 24 hours, stricter works at once:
- adding an address: "pending" for 24 hours, then active; a person can cancel it before;
- removing an address: at once.

A message that waits because of its recipient is remembered here too ("held", encrypted,
bound to its approval id), so the "Waiting for you" page can offer "Always trust this
address" (which adds it, after 24 hours).

Damage: the whole state (every row and every held message) is covered by one keyed digest
with a version counter, changed in the same transaction. A deleted, changed or older
copied-back row is refused: messages wait instead of guessed.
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
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from orto.audit import record_decision, register_reasons
from orto.util import get_logger

from .alerts import call_hook, finished
from .customer import SealedStore, normalize_contact, open_memory, open_sealed
from .suggest import USED

LOGGER = get_logger()
DEFAULT_FILE = "orto_trusted_recipients.db"
STORE_TAG = b"orto-trusted-recipients-store-v1"
WAIT_SECONDS = 24 * 3600
MAX_RECIPIENTS = 1000
MAX_HELD = 1000
MAX_HELD_ADDRESSES = 10
HELD_KEEP_SECONDS = 2 * 24 * 3600  # longer than any approval lives (at most 24 hours)
HISTORY_SECONDS = 365 * 24 * 3600  # removed / cancelled addresses are kept a year
_SCHEMA = """
CREATE TABLE IF NOT EXISTS recipients (
    id TEXT PRIMARY KEY, hash TEXT NOT NULL, label TEXT NOT NULL,
    added REAL NOT NULL, active_at REAL NOT NULL, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS held (
    approval_id TEXT PRIMARY KEY, helper TEXT NOT NULL, job TEXT NOT NULL,
    body TEXT NOT NULL, created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
RECIPIENT_ID = re.compile(r"rc_[A-Za-z0-9_-]{16,40}")
APPROVAL_ID = re.compile(r"ap_[A-Za-z0-9_-]{16,64}")

ADD_PENDING = "A person asked to trust an email address; it is trusted after 24 hours."
ADD_ACTIVE = "A trusted email address is now active (24 hours have passed)."
ADD_CANCELLED = "A person cancelled a waiting trusted email address."
REMOVED = "A person took an email address off the trusted list; this applies at once."
CHANGES_HELD = (
    "The dashboard password was reset: every waiting trusted email address waits at least "
    "24 hours from the reset."
)
register_reasons([ADD_PENDING, ADD_ACTIVE, ADD_CANCELLED, REMOVED, CHANGES_HELD])
_DAMAGED = (
    "trusted recipient store: a row was changed, deleted or copied back outside Orto (damaged "
    "or tampered); Orto will not guess which addresses are trusted. To reset on purpose, stop "
    "Orto and run: python -m orto reset-store recipients --yes-i-am-sure (this is written to "
    "the logbook)."
)


class RecipientError(ValueError):
    """A plain-words reason a change cannot be made."""


def clean_address(text: Any) -> str:
    """One exact email address, lower case. Raises RecipientError for anything else (a
    domain alone, a list, a phone number, odd characters)."""
    if type(text) is not str:
        raise RecipientError("Give one email address, like name@example.com.")
    value = text.strip()
    if value.startswith("@") or "@" not in value:
        raise RecipientError(
            "Give one full email address, like name@example.com (a whole domain cannot be trusted)."
        )
    found = normalize_contact(value)
    if found is None or "@" not in found or "*" in value:
        raise RecipientError("That is not one plain email address, like name@example.com.")
    return found


def mask(address: str) -> str:
    """What a person sees: 'bo***@example.com' (the first two letters, the domain)."""
    local, domain = address.rsplit("@", 1)
    return f"{local[:2] if len(local) > 2 else local[:1]}***@{domain}"


class TrustedRecipients(SealedStore):
    def __init__(
        self, path: str | None = None, audit: Any = None, memory_only: bool = False
    ) -> None:
        """path: SQLite file. memory_only=True: no file (a restart forgets the list)."""
        if path is None:
            if not memory_only:
                raise ValueError(
                    "trusted recipient store: give a file (memory_only=True keeps nothing)"
                )
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
            created = True
        else:
            self._key, self._conn, created, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "trusted recipient store", audit, "recipients"
            )
        self.path = path
        self.audit = audit
        self.wait_seconds = WAIT_SECONDS
        self.clock = time.time
        self._lock = threading.Lock()
        self.notify: Any = None  # phone alerts (orto.job_card.alerts)
        self._open_state(created, _DAMAGED, lambda db: self._save(db, 0))

    # ---- keyed digest, hashes and sealed labels ------------------------------------------

    def _hash(self, address: str) -> str:
        return self._mac("recipient", address)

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
        rows = [
            list(r)
            for r in db.execute(
                "SELECT id, hash, label, added, active_at, status FROM recipients ORDER BY id"
            )
        ]
        held = [
            list(r)
            for r in db.execute(
                "SELECT approval_id, helper, job, body, created FROM held ORDER BY approval_id"
            )
        ]
        return rows, held

    def _load(self, db) -> tuple[int, list, list]:
        """(version, recipients, held), checked against the keyed digest."""
        row = db.execute("SELECT v FROM meta WHERE k = 'state'").fetchone()
        if row is None or ":" not in str(row[0]):
            raise ValueError(_DAMAGED)
        version_text, digest = str(row[0]).split(":", 1)
        if not version_text.isdigit():
            raise ValueError(_DAMAGED)
        version = int(version_text)
        rows, held = self._rows(db)
        if not hmac.compare_digest(digest, self._mac("trusted-recipients", version, rows, held)):
            raise ValueError(_DAMAGED)
        return version, rows, held

    def _save(self, db, version: int) -> None:
        rows, held = self._rows(db)
        digest = self._mac("trusted-recipients", version + 1, rows, held)
        db.execute(
            "INSERT INTO meta VALUES ('state', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (f"{version + 1}:{digest}",),
        )

    # ---- inside one transaction -------------------------------------------------------

    def _activate(self, db, rows: list, now: float, events: list) -> bool:
        done = False
        for row in rows:
            if row[5] == "pending" and row[4] <= now:
                db.execute("UPDATE recipients SET status = 'active' WHERE id = ?", (row[0],))
                row[5] = "active"
                events.append(("recipient_add_active", ADD_ACTIVE, False))
                done = True
        return done

    def _cleanup(self, db, now: float) -> None:
        db.execute(
            "DELETE FROM recipients WHERE status NOT IN ('pending', 'active') AND added < ?",
            (now - HISTORY_SECONDS,),
        )
        db.execute("DELETE FROM held WHERE created < ?", (now - HELD_KEEP_SECONDS,))

    def _log(self, events: list) -> None:
        for rule, reason, allowed in events:
            record_decision(
                self.audit, content=None, check="trusted_recipients", allowed=allowed,
                reason=reason, rule=rule, risk=0.3, subject="recipient",
            )  # fmt: skip

    def _current(self) -> list:
        """Every row, after making due ones active (raises ValueError if damaged)."""
        now = self.clock()
        events: list = []
        with self._tx() as db:
            version, rows, _held = self._load(db)
            if self._activate(db, rows, now, events):
                self._save(db, version)
        self._log(events)
        return rows

    # ---- the guard's side ---------------------------------------------------------------

    def is_trusted(self, address: Any) -> bool:
        """Is this exact address on the list and active? Raises ValueError if the store was
        changed outside Orto (the caller then makes the message wait)."""
        try:
            found = clean_address(address)
        except RecipientError:
            return False
        wanted = self._hash(found)
        return any(r[5] == "active" and hmac.compare_digest(r[1], wanted) for r in self._current())

    def hold(self, approval_id: str, helper: str, job: str, addresses: list[str]) -> None:
        """Remember the unknown addresses of a waiting message (so "Always trust this
        address" can be offered). Raises on any failure (then no such choice is offered)."""
        if type(approval_id) is not str or not APPROVAL_ID.fullmatch(approval_id):
            raise RecipientError("bad approval id")
        clean = list(dict.fromkeys(clean_address(a) for a in addresses))[:MAX_HELD_ADDRESSES]
        if not clean:
            raise RecipientError("no address")
        data = {"shown": [mask(a) for a in clean], "ids": [self._hash(a) for a in clean]}
        now = self.clock()
        with self._tx() as db:
            version, _r, held = self._load(db)
            if any(r[0] == approval_id for r in held):
                return
            self._cleanup(db, now)
            if db.execute("SELECT COUNT(*) FROM held").fetchone()[0] >= MAX_HELD:
                raise RecipientError("too many held messages")
            body = self._seal_box(b"held-recipient", approval_id, data)
            db.execute(
                "INSERT INTO held VALUES (?, ?, ?, ?, ?)", (approval_id, helper, job, body, now)
            )
            self._save(db, version)

    # ---- the person's side --------------------------------------------------------------

    def overview(self) -> dict[str, Any]:
        """Trusted addresses and waiting adds (masked only; for the dashboard)."""
        rows = self._current()
        now = self.clock()
        out: dict[str, Any] = {"trusted": [], "pending": []}
        for row in sorted(rows, key=lambda r: r[3]):
            if row[5] not in ("active", "pending"):
                continue
            label = self._open_box(b"recipient-label", row[0], row[2])
            item = {"recipient_id": row[0], "address": str(label.get("shown", ""))}
            if row[5] == "active":
                out["trusted"].append({**item, "since": row[4]})
            else:
                out["pending"].append({**item, "seconds_left": max(0, int(row[4] - now))})
        return out

    def is_used(self, address: Any) -> bool:
        """Is this whole address already trusted or waiting to be? (Raises RecipientError
        for a text that is no address, ValueError if damaged.)"""
        wanted = self._hash(clean_address(address))
        return any(r[1] == wanted and r[5] in ("active", "pending") for r in self._current())

    def suggest(self, q: Any) -> list[dict[str, Any]]:
        """Trusted addresses (and waiting ones), as shown (masked: the first letters and the
        domain), that fit what was typed. The typed text fits when its first letters agree
        with the shown ones and its domain part starts or holds the shown domain. "exact": the
        whole typed address is that entry. Raises ValueError if damaged."""
        from .suggest import MAX_SHOWN, norm

        typed = norm(q).replace(" ", "")
        try:
            exact_hash = self._hash(clean_address(q))
        except RecipientError:
            exact_hash = None
        out = []
        for row in sorted(self._current(), key=lambda r: r[3]):
            if row[5] not in ("active", "pending"):
                continue
            shown = str(self._open_box(b"recipient-label", row[0], row[2]).get("shown", ""))
            local, _at, domain = shown.lower().partition("@")
            visible = local.rstrip("*")
            t_local, t_at, t_domain = typed.partition("@")
            same = t_local[: len(visible)] == visible[: len(t_local)]  # the first letters agree
            if exact_hash is not None and row[1] == exact_hash:
                out.append({"text": shown, "exact": True})
            elif t_at and same and (not t_domain or t_domain in domain):
                out.append({"text": shown, "exact": False})
            elif not t_at and t_local and (same or t_local in domain):
                out.append({"text": shown, "exact": False})
        out.sort(key=lambda e: not e["exact"])
        return out[:MAX_SHOWN]

    def seal_request(self, address: Any) -> tuple[str, str]:
        """For a dashboard "Are you sure?" step: (sealed request, masked address). The
        address is checked now (RecipientError with a plain reason), never kept plain."""
        found = clean_address(address)
        nonce = secrets.token_urlsafe(12)
        sealed = nonce + "." + self._seal_box(b"recipient-request", nonce, {"a": found})
        return sealed, mask(found)

    def trust_sealed(self, sealed: Any) -> dict[str, Any]:
        """Add the address of a sealed request (see seal_request)."""
        if type(sealed) is not str or "." not in sealed:
            raise RecipientError("There is no such request.")
        nonce, body = sealed.split(".", 1)
        try:
            data = self._open_box(b"recipient-request", nonce, body)
        except ValueError:
            raise RecipientError("There is no such request.") from None
        return self.trust(data.get("a"))

    def trust(self, address: Any) -> dict[str, Any]:
        """Start trusting one exact address: pending for 24 hours (cancellable)."""
        found = clean_address(address)
        return self._add(self._hash(found), mask(found))

    def trust_held(self, approval_id: Any) -> list[dict[str, Any]]:
        """ "Always trust this address" from a waiting message: its unknown addresses are
        trusted after 24 hours (cancellable). The message itself still waits."""
        item = self.held_item(approval_id, inner=True)
        if item is None:
            raise RecipientError("There is no such waiting message.")
        data = item["_data"]
        made = []
        for hashed, shown in zip(data["ids"], data["shown"]):
            try:
                made.append(self._add(hashed, shown))
            except RecipientError:  # noqa: PERF203 (at most 10 addresses)
                continue
        if not made:
            raise RecipientError(USED)
        return made

    def _add(self, hashed: str, shown: str) -> dict[str, Any]:
        now = self.clock()
        events: list = []
        new = False
        with self._tx() as db:
            version, rows, _held = self._load(db)
            changed = self._activate(db, rows, now, events)
            live = [r for r in rows if r[5] in ("active", "pending") and r[1] == hashed]
            if any(r[5] == "active" for r in live):
                if changed:
                    self._save(db, version)
                self._log(events)
                raise RecipientError(USED)
            if live:
                row = live[0]
                if changed:
                    self._save(db, version)
                result = {"recipient_id": row[0], "status": "waits", "address": shown,
                          "seconds_left": max(0, int(row[4] - now))}  # fmt: skip
            else:
                if sum(r[5] in ("active", "pending") for r in rows) >= MAX_RECIPIENTS:
                    raise RecipientError(
                        f"The trusted recipient list is full ({MAX_RECIPIENTS} addresses)."
                    )
                if len(rows) >= 10 * MAX_RECIPIENTS:
                    self._cleanup(db, now)
                rid = "rc_" + secrets.token_urlsafe(15)
                body = self._seal_box(b"recipient-label", rid, {"shown": shown})
                db.execute(
                    "INSERT INTO recipients VALUES (?, ?, ?, ?, ?, 'pending')",
                    (rid, hashed, body, now, now + self.wait_seconds),
                )
                self._save(db, version)
                events.append(("recipient_add_pending", ADD_PENDING, False))
                new = True
                result = {"recipient_id": rid, "status": "waits", "address": shown,
                          "seconds_left": int(self.wait_seconds)}  # fmt: skip
        self._log(events)
        if new:
            call_hook(self.notify, "recipient_trust")
        return result

    def _change(self, recipient_id: Any, status: str, wanted: tuple[str, ...]) -> None:
        if type(recipient_id) is not str or not RECIPIENT_ID.fullmatch(recipient_id):
            raise RecipientError("There is no such address.")
        with self._tx() as db:
            version, rows, _h = self._load(db)
            row = next((r for r in rows if r[0] == recipient_id), None)
            if row is None or row[5] not in wanted:
                raise RecipientError("There is no such address (or it was already changed).")
            db.execute("UPDATE recipients SET status = ? WHERE id = ?", (status, recipient_id))
            self._save(db, version)

    def remove(self, recipient_id: Any) -> dict[str, Any]:
        """Take an address off the list (also a waiting one): stricter, so at once."""
        self._current()  # a due add becomes active first, then it is removed
        self._change(recipient_id, "removed", ("active", "pending"))
        self._log([("recipient_removed", REMOVED, True)])
        finished(self.notify, "recipient_trust", recipient_id, "cancelled")
        return {"recipient_id": recipient_id, "status": "now"}

    def cancel(self, recipient_id: Any) -> dict[str, Any]:
        """Cancel a waiting add (before its 24 hours have passed)."""
        self._current()
        self._change(recipient_id, "cancelled", ("pending",))
        self._log([("recipient_add_cancelled", ADD_CANCELLED, False)])
        finished(self.notify, "recipient_trust", recipient_id, "cancelled")
        return {"recipient_id": recipient_id, "cancelled": True}

    def held_item(self, approval_id: Any, inner: bool = False) -> dict[str, Any] | None:
        """The held message behind an approval, or None."""
        if type(approval_id) is not str or not APPROVAL_ID.fullmatch(approval_id):
            return None
        with self._tx() as db:
            _v, _r, held = self._load(db)
        row = next((r for r in held if r[0] == approval_id), None)
        return None if row is None else self._held_dict(row, inner)

    def _held_dict(self, row: list, inner: bool = False) -> dict[str, Any]:
        data = self._open_box(b"held-recipient", row[0], row[3])
        item = {"approval_id": row[0], "helper_id": row[1], "addresses": list(data["shown"])}
        if inner:  # keyed hashes for "Always trust this address": never shown
            item["_data"] = data
        return item

    def held(self) -> list[dict[str, Any]]:
        """Every held message Orto remembers (the caller keeps those still waiting)."""
        with self._tx() as db:
            _v, _r, held = self._load(db)
        return [self._held_dict(r) for r in sorted(held, key=lambda r: r[4])]

    def hold_until(self, until: float) -> int:
        """After a password reset: no waiting address becomes active before `until`."""
        with self._tx() as db:
            version, rows, _h = self._load(db)
            late = [r for r in rows if r[5] == "pending" and r[4] < until]
            if late:
                db.execute(
                    "UPDATE recipients SET active_at = ? "
                    "WHERE status = 'pending' AND active_at < ?",
                    (until, until),
                )
                self._save(db, version)
        if late:
            self._log([("recipient_change_held", CHANGES_HELD, False)])
        return len(late)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class DamagedRecipients:
    """Stands in for a trusted-recipient file that cannot be read (changed, deleted rows or
    copied back outside Orto). Fail safe: nothing is trusted, so every message to someone
    other than the customer waits for the owner's Yes. The dashboard says so plainly."""

    damaged = True

    def __init__(self, reason: str = _DAMAGED) -> None:
        self.reason = reason
        self.notify: Any = None
        self.path = None

    def is_trusted(self, address: Any) -> bool:
        return False

    def overview(self) -> dict[str, Any]:
        raise ValueError(self.reason)

    def hold(self, *_args: Any, **_kwargs: Any) -> None:
        raise ValueError(self.reason)

    def held(self) -> list[dict[str, Any]]:
        return []

    def held_item(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def hold_until(self, until: float) -> int:
        return 0

    def close(self) -> None:
        return None
