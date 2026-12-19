"""Changes to an assistant's rules file: looser waits 24 hours, stricter works at once.

Owner, Dec 7: every LOOSER change to an assistant's rules file (its assistant rules) waits 24
hours, sends an alert and can be cancelled; a stricter change works at once.

Orto remembers, per assistant (helper id), the card it last APPLIED: the parsed lines, never
the raw text (a sealed SQLite file like the money limit store: key file 0600, one keyed
digest with a version counter over every row, changed in the same transaction; a changed,
deleted or copied-back row is refused and the assistant does not start; `python -m orto
reset-store card_changes --yes-i-am-sure` resets it on purpose).

When a card is loaded (the config's `job_cards` at start, a card switched on from the
dashboard when it is used, and again when its file changes) each part is compared with
the applied record:

- stricter parts apply at once: removing an action, an email domain, a website, an
  internal domain/address/number or a "which sends nothing out" line; an earlier "ends
  on"; adding "only my links", "only my payees", "needs a person for:", "replies only to
  the customer", "every refund waits for my Yes" or a "reads customer data" action;
- looser parts keep the old value and are "pending" for 24 hours (alert + logbook; a person
  can cancel them on the dashboard "Waiting for you", with the admin API or on /approvals,
  like a money limit raise; a password reset pushes them back to 24 hours from the reset):
  adding an action, email domain, website, internal domain/address/number, a "which sends
  nothing out" line or "needs a person for unsure links"; removing "only my links", "only
  my payees", "needs a person for:", "replies only to the customer" (replies to any
  address), "every refund waits for my Yes" (small refunds go alone again) or a "reads
  customer data" action; a later "ends on";
  ANY change to "sends text messages with:" or "replies only to the customer with:" (who
  a reply may go to);
- money amounts, "which moves no money" and a changed action kind follow the money limit
  rule (orto.job_card.limits: a raise waits 24 hours there); they are written in the
  history here;
- "mode", "job", "job id" and "show to the person" apply at once (trial applies the same
  rules as "enforce" since Dec 7, so the mode is not a loosening).

A cancelled change stays cancelled for that exact value (change the card to try again).
A part changed back to the value in force replaces its pending change.

A helper id Orto has never seen starts from its card (as before). But a helper that
disappears while a new one appears with the same card file or the same helper token in
the same start counts as a RENAME: the new name starts from the old name's applied record
(and its money limits), the rename itself waits 24 hours, and every looser part waits too.
Cancelling the rename cancels the changes that came with it.

First run after the update (no record yet for a helper): its current card is taken as
applied. Every change (which part, old -> new, stricter/looser, requested/active/cancelled,
when) is kept in a history table: `history(helper)` and `change_counts(helper)`.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from datetime import date
from typing import Any

from orto.audit import record_decision, register_reasons
from orto.util import get_logger

from .alerts import call_hook, finished
from .card import JobCard
from .customer import SealedStore, open_memory, open_sealed
from .limits import KIND_PREFIX, PLAIN_NAMES, LimitError, is_raise, money_text

LOGGER = get_logger()
DEFAULT_FILE = "orto_card_changes.db"
STORE_TAG = b"orto-card-changes-store-v1"
WAIT_SECONDS = 24 * 3600
ID_PREFIX = "cc_"
_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS applied (
    helper TEXT NOT NULL, part TEXT NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (helper, part)
);
CREATE TABLE IF NOT EXISTS helpers (
    helper TEXT PRIMARY KEY, job TEXT NOT NULL, source_mac TEXT NOT NULL,
    token_mac TEXT NOT NULL, status TEXT NOT NULL, since REAL NOT NULL, approved TEXT
);
CREATE TABLE IF NOT EXISTS changes (
    id TEXT PRIMARY KEY, helper TEXT NOT NULL, part TEXT NOT NULL, old TEXT, new TEXT,
    direction TEXT NOT NULL, status TEXT NOT NULL, requested REAL NOT NULL,
    active_at REAL NOT NULL, changed REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS changes_helper ON changes (helper, part, status);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
_COLS = "id, helper, part, old, new, direction, status, requested, active_at, changed"
# change status: requested (waits 24 h) | active | cancelled | replaced | money (follows
# the money limit rule) ; direction: stricter | looser | neutral | new
RENAME_PART = "helper"
START_PART = "card"

CHANGE_PENDING = (
    "A looser rule was found in an assistant's rules file; the old rule stays for 24 hours."
)
CHANGE_ACTIVE = "A looser rule from an assistant's rules file is now active (24 hours have passed)."
CHANGE_CANCELLED = (
    "A person cancelled a looser rule from an assistant's rules file; the old rule stays."
)
CHANGE_STRICTER = "A stricter rule from an assistant's rules file applies at once."
RENAME_PENDING = (
    "An assistant was renamed in the rules files: the new name keeps the old rules, and "
    "every looser part waits 24 hours."
)
NEW_HELPER = "An assistant id Orto has not seen before starts from its rules file."
CHANGES_HELD = (
    "The dashboard password was reset: every waiting looser rule from a rules file waits at "
    "least 24 hours from the reset."
)
register_reasons(
    [CHANGE_PENDING, CHANGE_ACTIVE, CHANGE_CANCELLED, CHANGE_STRICTER, RENAME_PENDING,
     NEW_HELPER, CHANGES_HELD]
)  # fmt: skip
_DAMAGED = (
    "rules file record: a row was changed, deleted or copied back outside Orto (damaged or "
    "tampered); Orto will not guess which rules were in force. To reset on purpose, stop "
    "Orto and run: python -m orto reset-store card_changes --yes-i-am-sure (this is written "
    "to the logbook; every assistant then starts from its current rules file)."
)

# part families: "<family>:<item>" (or the family alone)
_ADD_LOOSER = {
    "use", "email", "website", "internal", "internal_address", "internal_number",
    "no_send", "links_person",
}  # fmt: skip
_ADD_STRICTER = {
    "reads", "needs_person", "only_my_links", "only_my_payees", "only_customer", "refunds_wait",
}  # fmt: skip
_BOTH_LOOSER = {"text", "reply"}  # who a reply may go to: any change waits
_NEUTRAL = {"mode", "job", "job_id", "show"}
_LIMITS = {"money", "no_money"}  # follow orto.job_card.limits
# lines about one action: removed together with the action itself = stricter
_TOOL_BOUND = {"reads", "needs_person", "text", "reply", "no_send", "no_money"}

_LABELS = {
    "mode": "mode",
    "ends": "ends on",
    "job": "what it does",
    "job_id": "name of the job",
    "show": "show to the person",
    "use": "may use",
    "no_money": "which moves no money",
    "email": "may send email to",
    "website": "may open website",
    "internal": "internal domain",
    "internal_address": "internal address",
    "internal_number": "internal number",
    "no_send": "which sends nothing out",
    "reads": "reads customer data with",
    "needs_person": "needs a person for",
    "text": "sends text messages with",
    "reply": "replies only to the customer with",
    "links_person": "needs a person for unsure links",
    "only_my_links": "only my links",
    "only_my_payees": "only my payees",
    "only_customer": "replies only to the customer",
    "refunds_wait": "every refund waits for my Yes",
    RENAME_PART: "assistant name",
    START_PART: "started from its rules file",
}


class CardChangeError(LimitError):
    """A waiting change that cannot be cancelled (unknown, already active or cancelled)."""


def card_parts(card: JobCard) -> dict[str, Any]:
    """The card as parsed parts (part -> JSON value), the unit compared line by line."""
    parts: dict[str, Any] = {
        "mode": card.mode,
        "ends": card.ends_on.isoformat(),
        "job": card.description,
        "job_id": card.job_id,
    }
    if card.show_args:
        parts["show"] = list(card.show_args)
    for tool, kind in card.tools.items():
        parts["use:" + tool] = kind
    for family, items in (
        ("no_money", card.no_money),
        ("email", card.email_domains),
        ("website", card.websites),
        ("internal", card.internal_domains),
        ("internal_address", card.internal_addresses),
        ("internal_number", card.internal_numbers),
        ("no_send", card.no_send),
        ("reads", card.customer_reads),
        ("needs_person", card.needs_person),
        ("text", card.text_tools),
        ("reply", card.reply_tools),
    ):
        for item in items:
            parts[f"{family}:{item}"] = True
    for flag in ("links_person", "only_my_links", "only_my_payees", "only_customer",
                 "refunds_wait"):  # fmt: skip
        if getattr(card, flag):
            parts[flag] = True
    for name, cents in card.money.items():
        parts["money:" + name] = [cents, card.currency]
    return parts


def _family(part: str) -> tuple[str, str]:
    family, _, item = part.partition(":")
    return family, item


def follows_limits(part: str, old: Any, new: Any) -> bool:
    """Handled by the money limit store (its own 24-hour rule)."""
    family, _ = _family(part)
    return family in _LIMITS or (family == "use" and old is not None and new is not None)


def direction(part: str, old: Any, new: Any) -> str:
    """stricter | looser | neutral, for a part going from old to new (None = not there)."""
    family, item = _family(part)
    if family in _NEUTRAL:
        return "neutral"
    if family == "ends":
        return "looser" if old is None or (new is not None and new > old) else "stricter"
    if family == "money":
        ov, oc = old if old is not None else (None, None)
        nv, nc = new if new is not None else (None, None)
        return "looser" if is_raise(item, ov, oc, nv, nc) else "stricter"
    if family == "use" and old is not None and new is not None:  # a changed kind
        return "looser" if is_raise(KIND_PREFIX + item, None, old, None, new) else "stricter"
    if family in _BOTH_LOOSER:
        return "looser"
    if family in _ADD_LOOSER or family == "no_money":
        return "looser" if old is None else "stricter"
    if family in _ADD_STRICTER:
        return "stricter" if old is None else "looser"
    return "looser"  # an unknown part: never loosened at once


def count_changes(history: list[dict[str, Any]]) -> dict[str, int]:
    """part -> how many times it was changed (asked for) in `history`, without the start row."""
    counts: dict[str, int] = {}
    for item in history:
        if item["part"] != START_PART:
            counts[item["part"]] = counts.get(item["part"], 0) + 1
    return counts


def part_label(part: str) -> str:
    family, item = _family(part)
    if family == "money":
        return PLAIN_NAMES.get(item, item)
    label = _LABELS.get(family, family)
    return f"{label} {item}" if item else label


def _value_text(part: str, value: Any) -> str:
    family, _ = _family(part)
    if value is None:
        return "not there" if family not in ("ends", "mode") else "none"
    if family == "money":
        return money_text(value[0], value[1])
    if value is True:
        return "there"
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value)


def _dump(value: Any) -> str | None:
    return None if value is None else json.dumps(value, sort_keys=True, separators=(",", ":"))


def _load_value(text: Any) -> Any:
    return None if text is None else json.loads(text)


class CardChanges(SealedStore):
    def __init__(
        self, path: str | None = None, audit: Any = None, memory_only: bool = False
    ) -> None:
        """path: SQLite file. memory_only=True (checks only): a restart forgets the record,
        so the next start takes every card as applied."""
        if path is None:
            if not memory_only:
                raise ValueError("rules file record: give a file (memory_only=True is for tests)")
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
            created = True
        else:
            self._key, self._conn, created, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "rules file record", audit, "card_changes"
            )
        self.path = path
        self.audit = audit
        self.wait_seconds = WAIT_SECONDS
        self.clock = time.time
        self.notify: Any = None  # phone alerts (orto.job_card.alerts)
        self._lock = threading.Lock()
        self._renamed: dict[str, str] = {}  # new helper -> old helper (this start)
        self._ident: dict[str, tuple[str, str]] = {}  # helper -> (source_mac, token_mac)
        self._open_state(created, _DAMAGED, lambda db: self._save(db, 0))

    # ---- keyed digest -----------------------------------------------------------------

    @staticmethod
    def _rows(db) -> list:
        return [
            [list(r) for r in db.execute("SELECT * FROM applied ORDER BY helper, part")],
            [list(r) for r in db.execute("SELECT * FROM helpers ORDER BY helper")],
            [list(r) for r in db.execute(f"SELECT {_COLS} FROM changes ORDER BY id")],
        ]

    def _load(self, db) -> int:
        version, digest = self._read_state(db, _DAMAGED)
        if not hmac.compare_digest(digest, self._mac("card-changes", version, self._rows(db))):
            raise ValueError(_DAMAGED)
        return version

    def _save(self, db, version: int) -> None:
        digest = self._mac("card-changes", version + 1, self._rows(db))
        db.execute(
            "INSERT INTO meta VALUES ('state', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (f"{version + 1}:{digest}",),
        )

    def _log(self, events: list) -> None:
        for rule, reason, helper, job, part, allowed in events:
            record_decision(
                self.audit, content=None, check="card_change", allowed=allowed, reason=reason,
                rule=rule, risk=0.3, subject=part, helper_id=helper, job_id=job,
            )  # fmt: skip

    # ---- renames ----------------------------------------------------------------------

    def source_mac(self, source: Any) -> str:
        return self._mac("source", os.path.abspath(str(source))) if source else ""

    def token_mac(self, token: Any) -> str:
        if not token:
            return ""
        return self._mac("token", hashlib.sha256(str(token).encode("utf-8")).hexdigest())

    def note_start(
        self, cards: list[tuple[str, Any, Any]], others: Any = ()
    ) -> dict[str, str]:
        """At start: (helper, card file, helper token) of every card loaded now. A helper
        Orto has never seen whose card file or token belonged to a helper that is gone now
        (not loaded, not in `others`, e.g. the dashboard's assistants) is a RENAME. Returns
        new -> old. Raises ValueError if the record was changed outside Orto."""
        loaded = {h for h, _s, _t in cards} | set(others)
        found: dict[str, str] = {}
        with self._tx() as db:
            self._load(db)
            known = {
                h: (s, t, since)
                for h, s, t, st, since in db.execute(
                    "SELECT helper, source_mac, token_mac, status, since FROM helpers"
                )
                if st == "on"
            }
        taken: set[str] = set()
        for helper, source, token in cards:
            smac, tmac = self.source_mac(source), self.token_mac(token)
            self._ident[helper] = (smac, tmac)
            if helper in known:
                continue
            matches = sorted(
                (since, old)
                for old, (s, t, since) in known.items()
                if old not in loaded
                and old not in taken
                and (
                    (smac and hmac.compare_digest(s, smac))
                    or (tmac and hmac.compare_digest(t, tmac))
                )
            )
            if matches:
                old = matches[-1][1]
                taken.add(old)
                found[helper] = old
        self._renamed.update(found)
        return found

    # ---- a card a person approved (switched on from the dashboard) --------------------

    def approved_key(self, helper: Any) -> str | None:
        """The key of the switch-on the record of this assistant started from, else None."""
        with self._tx() as db:
            self._load(db)
            row = db.execute(
                "SELECT approved FROM helpers WHERE helper = ?", (str(helper),)
            ).fetchone()
        return row[0] if row else None

    def approve(self, card: JobCard, key: str) -> bool:
        """A card a person switched on from the dashboard (PIN + code + 24 hours): when
        `key` (that switch-on's keyed text hash) is new for this assistant, the record
        starts again from this exact card (a waiting change of an older card is replaced).
        Returns True if the record was started again."""
        helper, now = card.helper_id, self.clock()
        with self._tx() as db:
            version = self._load(db)
            row = db.execute(
                "SELECT approved FROM helpers WHERE helper = ?", (helper,)
            ).fetchone()
            if row is not None and row[0] is not None and hmac.compare_digest(row[0], key):
                return False
            smac = self.source_mac(card.source)
            db.execute(
                "INSERT INTO helpers VALUES (?, ?, ?, '', 'on', ?, ?) ON CONFLICT (helper) DO "
                "UPDATE SET job = excluded.job, status = 'on', approved = excluded.approved",
                (helper, card.job_id, smac, now, key),
            )
            db.execute("DELETE FROM applied WHERE helper = ?", (helper,))
            for part, value in card_parts(card).items():
                db.execute("INSERT INTO applied VALUES (?, ?, ?)", (helper, part, _dump(value)))
            db.execute(
                "UPDATE changes SET status = 'replaced', changed = ? WHERE helper = ? AND "
                "status = 'requested'",
                (now, helper),
            )
            self._add(db, helper, START_PART, None, "switched on", "new", "active", now, now)
            self._save(db, version)
        return True

    # ---- the guard's side -------------------------------------------------------------

    def apply(self, card: JobCard) -> tuple[JobCard, float | None]:
        """(the card in force, when the next waiting change is due or None). Stricter
        parts apply at once, looser ones wait 24 hours. Raises ValueError if the record
        was changed outside Orto."""
        helper, job = card.helper_id, card.job_id
        now = self.clock()
        wanted = card_parts(card)
        events: list = []
        pending_new = new_helper = False
        with self._tx() as db:
            version = self._load(db)
            before = db.total_changes
            row = db.execute(
                "SELECT status FROM helpers WHERE helper = ?", (helper,)
            ).fetchone()
            smac, tmac = self._ident.get(helper, (self.source_mac(card.source), ""))
            if row is None:
                old = self._renamed.get(helper)
                old_ok = old is not None and db.execute(
                    "SELECT 1 FROM helpers WHERE helper = ? AND status = 'on'", (old,)
                ).fetchone()
                db.execute(
                    "INSERT INTO helpers VALUES (?, ?, ?, ?, 'on', ?, NULL)",
                    (helper, job, smac, tmac, now),
                )
                if old_ok:  # a rename: the new name starts from the old name's record
                    db.execute(
                        "INSERT INTO applied SELECT ?, part, value FROM applied WHERE helper = ?",
                        (helper, old),
                    )
                    db.execute("UPDATE helpers SET status = 'renamed' WHERE helper = ?", (old,))
                    self._add(db, helper, RENAME_PART, old, helper, "looser", "requested", now,
                              now + self.wait_seconds)  # fmt: skip
                    events.append(("card_rename_pending", RENAME_PENDING, helper, job,
                                   RENAME_PART, False))  # fmt: skip
                    pending_new = True
                else:  # new helper (or first run after the update): the card is the start
                    for part, value in wanted.items():
                        db.execute(
                            "INSERT INTO applied VALUES (?, ?, ?)", (helper, part, _dump(value))
                        )
                    self._add(db, helper, START_PART, None, None, "new", "active", now, now)
                    new_helper = True  # in the history only (the logbook stays as before)
            else:
                db.execute(
                    "UPDATE helpers SET status = 'on', job = ?, source_mac = CASE WHEN ? = '' "
                    "THEN source_mac ELSE ? END, token_mac = CASE WHEN ? = '' THEN token_mac "
                    "ELSE ? END "
                    "WHERE helper = ?",
                    (job, smac, smac, tmac, tmac, helper),
                )
            if not new_helper:
                pending_new |= self._compare(db, helper, job, wanted, now, events)
            self._activate_rename(db, helper, job, now, events)
            applied = {
                p: _load_value(v)
                for p, v in db.execute(
                    "SELECT part, value FROM applied WHERE helper = ?", (helper,)
                )
            }
            due = db.execute(
                "SELECT MIN(active_at) FROM changes WHERE helper = ? AND status = 'requested'",
                (helper,),
            ).fetchone()[0]
            if db.total_changes != before:
                self._save(db, version)
        self._log(events)
        if pending_new:
            call_hook(self.notify, "card_loosening")
        return effective_card(card, applied), due

    def _add(self, db, helper, part, old, new, way, status, requested, active_at) -> str:
        cid = ID_PREFIX + secrets.token_urlsafe(12)
        db.execute(
            f"INSERT INTO changes ({_COLS}) VALUES ({', '.join('?' * 10)})",
            (cid, helper, part, _dump(old), _dump(new), way, status, requested, active_at,
             requested),
        )  # fmt: skip
        return cid

    @staticmethod
    def _set_status(db, cid: str, status: str, now: float) -> None:
        db.execute("UPDATE changes SET status = ?, changed = ? WHERE id = ?", (status, now, cid))

    @staticmethod
    def _set_applied(db, helper: str, part: str, value: Any) -> None:
        if value is None:
            db.execute("DELETE FROM applied WHERE helper = ? AND part = ?", (helper, part))
        else:
            db.execute(
                "INSERT INTO applied VALUES (?, ?, ?) ON CONFLICT (helper, part) DO UPDATE "
                "SET value = excluded.value",
                (helper, part, _dump(value)),
            )

    def _compare(self, db, helper, job, wanted, now, events) -> bool:
        applied = {
            p: _load_value(v)
            for p, v in db.execute("SELECT part, value FROM applied WHERE helper = ?", (helper,))
        }
        rows = [
            list(r)
            for r in db.execute(
                f"SELECT {_COLS} FROM changes WHERE helper = ? AND status IN "
                "('requested', 'cancelled') AND part != ? ORDER BY requested, rowid",
                (helper, RENAME_PART),
            )
        ]
        pending_new = False
        for part in sorted(set(applied) | set(wanted) | {r[2] for r in rows}):
            old, new = applied.get(part), wanted.get(part)
            mine = [r for r in rows if r[2] == part]
            if new == old:
                for r in mine:
                    if r[6] == "requested":  # changed back: the waiting change goes
                        self._set_status(db, r[0], "replaced", now)
                continue
            way = direction(part, old, new)
            family, item = _family(part)
            if new is None and family in _TOOL_BOUND and "use:" + item not in wanted:
                way = "stricter"  # its action is gone from the card: nothing gets looser
            if way != "looser" or follows_limits(part, old, new):
                self._set_applied(db, helper, part, new)
                for r in mine:
                    if r[6] == "requested":
                        self._set_status(db, r[0], "replaced", now)
                status = "money" if follows_limits(part, old, new) and way == "looser" else "active"
                self._add(db, helper, part, old, new, way, status, now, now)
                if way == "stricter":
                    events.append(("card_change_stricter", CHANGE_STRICTER, helper, job, part,
                                   True))  # fmt: skip
                continue
            dumped = _dump(new)
            same = [r for r in mine if r[4] == dumped]
            for r in mine:
                if r[6] == "requested" and r not in same:
                    self._set_status(db, r[0], "replaced", now)
            if not same:
                self._add(db, helper, part, old, new, way, "requested", now,
                          now + self.wait_seconds)  # fmt: skip
                events.append(("card_change_pending", CHANGE_PENDING, helper, job, part, False))
                LOGGER.warning("Looser rules file change is pending for 24 hours", part=part)
                pending_new = True
                continue
            r = same[-1]
            if r[6] == "requested" and r[8] <= now:
                self._set_applied(db, helper, part, new)
                self._set_status(db, r[0], "active", now)
                events.append(("card_change_active", CHANGE_ACTIVE, helper, job, part, True))
        return pending_new

    def _activate_rename(self, db, helper, job, now, events) -> None:
        for (cid,) in db.execute(
            "SELECT id FROM changes WHERE helper = ? AND part = ? AND status = 'requested' "
            "AND active_at <= ?",
            (helper, RENAME_PART, now),
        ).fetchall():
            self._set_status(db, cid, "active", now)
            events.append(("card_change_active", CHANGE_ACTIVE, helper, job, RENAME_PART, True))

    # ---- the person's side ------------------------------------------------------------

    def pending(self) -> list[dict[str, Any]]:
        """Waiting looser changes, in the same shape as waiting money limit raises."""
        now = self.clock()
        with self._tx() as db:
            self._load(db)
            rows = db.execute(
                f"SELECT {_COLS} FROM changes WHERE status = 'requested' ORDER BY requested, id"
            ).fetchall()
            jobs = dict(db.execute("SELECT helper, job FROM helpers").fetchall())
        return [
            {
                "raise_id": r[0],
                "kind": "card",
                "helper_id": r[1],
                "job_id": jobs.get(r[1], ""),
                "limit": r[2],
                "what": "rules file: " + part_label(r[2]),
                "old": _value_text(r[2], _load_value(r[3])),
                "new": _value_text(r[2], _load_value(r[4])),
                "seconds_left": max(0, int(r[8] - now)),
            }
            for r in rows
        ]

    def cancel(self, change_id: Any) -> dict[str, Any]:
        if (
            type(change_id) is not str
            or not change_id.startswith(ID_PREFIX)
            or not (set(change_id[3:]) <= _ID_CHARS and 8 <= len(change_id) <= 40)
        ):
            raise CardChangeError("There is no such pending limit change.")
        now = self.clock()
        with self._tx() as db:
            version = self._load(db)
            r = db.execute(f"SELECT {_COLS} FROM changes WHERE id = ?", (change_id,)).fetchone()
            if r is not None and r[6] == "requested":
                self._set_status(db, r[0], "cancelled", now)
                if r[2] == RENAME_PART:  # the changes that came with the rename go too
                    db.execute(
                        "UPDATE changes SET status = 'cancelled', changed = ? WHERE helper = ? "
                        "AND status = 'requested' AND requested = ?",
                        (now, r[1], r[7]),
                    )
                self._save(db, version)
            job = None
            if r is not None:
                found = db.execute("SELECT job FROM helpers WHERE helper = ?", (r[1],)).fetchone()
                job = found[0] if found else None
        if r is None:
            raise CardChangeError("There is no such pending limit change.")
        if r[6] != "requested":
            raise CardChangeError("This limit change is no longer pending.")
        self._log([("card_change_cancelled", CHANGE_CANCELLED, r[1], job, r[2], False)])
        finished(self.notify, "card_loosening", change_id, "cancelled")
        return {"raise_id": change_id, "helper_id": r[1], "limit": r[2], "cancelled": True}

    def hold_until(self, until: float) -> int:
        """After a password reset: no waiting change becomes active before `until`."""
        with self._tx() as db:
            version = self._load(db)
            count = db.execute(
                "UPDATE changes SET active_at = ? WHERE status = 'requested' AND active_at < ?",
                (until, until),
            ).rowcount
            if count:
                self._save(db, version)
        if count:
            record_decision(
                self.audit, content=None, check="card_change", allowed=False,
                reason=CHANGES_HELD, rule="card_change_held", risk=0.3, subject="all",
            )  # fmt: skip
        return count

    hold_raises_until = hold_until  # the same name as the money limit store

    # ---- history (the Changes map) ----------------------------------------------------

    def history(self, helper: Any) -> list[dict[str, Any]]:
        """Every change of one assistant's rules, oldest first: part, label, old, new,
        direction (stricter/looser/neutral/new), status (requested/active/cancelled/
        replaced/money), requested, active_at, changed (Unix times)."""
        with self._tx() as db:
            self._load(db)
            rows = db.execute(
                f"SELECT {_COLS} FROM changes WHERE helper = ? ORDER BY requested, rowid",
                (str(helper),),
            ).fetchall()
        return [
            {
                "id": r[0],
                "part": r[2],
                "label": part_label(r[2]),
                "old": _load_value(r[3]),
                "new": _load_value(r[4]),
                "old_text": _value_text(r[2], _load_value(r[3])),
                "new_text": _value_text(r[2], _load_value(r[4])),
                "direction": r[5],
                "status": r[6],
                "requested": r[7],
                "active_at": r[8],
                "changed": r[9],
            }
            for r in rows
        ]

    def change_counts(self, helper: Any) -> dict[str, int]:
        """part -> how many times it was changed (asked for), without the start row."""
        return count_changes(self.history(helper))

    def in_force(self, helper: Any) -> dict[str, Any]:
        """The applied record of one assistant (part -> value); empty if never seen."""
        with self._tx() as db:
            self._load(db)
            return {
                p: _load_value(v)
                for p, v in db.execute(
                    "SELECT part, value FROM applied WHERE helper = ?", (str(helper),)
                )
            }

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def effective_card(card: JobCard, applied: dict[str, Any]) -> JobCard:
    """The card in force: the requested card with every part that is not applied yet
    kept at its applied value. Money amounts, "which moves no money" and action kinds come
    from the requested card (the money limit store holds those back itself)."""
    have = set(applied)
    tools: dict[str, str] = {}
    for part, value in applied.items():
        family, item = _family(part)
        if family == "use":
            tools[item] = card.tools.get(item, value)

    def items(family: str, current: Any) -> list[str]:
        out = [x for x in current if f"{family}:{x}" in have]
        out += sorted(
            i for p in have for f, i in [_family(p)] if f == family and i not in out
        )
        return out

    def tool_items(family: str, current: Any) -> list[str]:
        return [t for t in items(family, current) if t in tools]

    ends = applied.get("ends")
    return dataclasses.replace(
        card,
        ends_on=date.fromisoformat(ends) if ends else card.ends_on,
        tools=tools,
        no_money={t for t in card.no_money if t in tools},
        email_domains=items("email", card.email_domains),
        websites=items("website", card.websites),
        internal_domains=items("internal", card.internal_domains),
        internal_addresses=items("internal_address", card.internal_addresses),
        internal_numbers=items("internal_number", card.internal_numbers),
        no_send=set(tool_items("no_send", card.no_send)),
        customer_reads=tool_items("reads", card.customer_reads),
        needs_person=set(tool_items("needs_person", card.needs_person)),
        text_tools=set(tool_items("text", card.text_tools)),
        reply_tools=set(tool_items("reply", card.reply_tools)),
        links_person="links_person" in have,
        only_my_links="only_my_links" in have,
        only_my_payees="only_my_payees" in have,
        only_customer="only_customer" in have,
        refunds_wait="refunds_wait" in have,
    )


class Waiting:
    """Waiting money limit raises and waiting looser rules file changes as one list (the
    admin API and the /approvals page): pending() and cancel(id), like LimitStore."""

    def __init__(self, limits: Any, changes: CardChanges | None) -> None:
        self.limits, self.changes = limits, changes

    def pending(self) -> list[dict[str, Any]]:
        out = list(self.limits.pending())
        if self.changes is not None:
            out += self.changes.pending()
        return out

    def cancel(self, change_id: Any) -> dict[str, Any]:
        if self.changes is not None and type(change_id) is str and change_id.startswith(ID_PREFIX):
            return self.changes.cancel(change_id)
        return self.limits.cancel(change_id)
