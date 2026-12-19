"""Raising a money limit takes 24 hours.

Orto remembers the money limits it last APPLIED for each helper (in a small SQLite file,
like the session and approval stores: key file 0600, a keyed tag that ties the file to its
key; never resets by itself). The limits belong to the HELPER: the job id is only a label,
so a new job id does not start over. A helper id Orto has never seen starts from its card
(and this is written to the logbook): a new helper id is a new helper.

When a newly loaded assistant rules makes a money limit LOOSER (a higher amount, a "without asking"
amount that was not there, a hard limit that was removed, or a tool whose kind changed, e.g.
"may refund with" -> "may pay with" or "may use"), the old value stays active and the new
one is "pending" until 24 hours after Orto first saw it. A person can cancel a pending raise
at any time (admin API or the /approvals page); a cancelled raise stays cancelled for that
exact value (change the card to try again). Making a limit STRICTER (lower, a new hard
limit, or a removed "without asking" amount) applies at once. A changed currency counts as
a raise. Every raise, activation and cancel is written to the logbook.

Damage: every helper's whole state (its applied limits and raises) is covered by one keyed
digest with a version counter, kept in its 'seen' row and changed in the same transaction;
one more keyed digest covers every helper's (version, digest). A deleted, changed or older
copied-back row is refused: Orto blocks money actions instead of guessing.
"""

from __future__ import annotations

import hmac
import secrets
import sqlite3
import threading
import time
from typing import Any

from orto.audit import record_decision, register_reasons
from orto.util import get_logger

from .alerts import call_hook, finished
from .card import MONEY_KINDS, MONEY_NAMES
from .customer import SealedStore, open_sealed

LOGGER = get_logger()
DEFAULT_FILE = "orto_money_limits.db"
RAISE_SECONDS = 24 * 3600
HISTORY_SECONDS = 365 * 24 * 3600  # finished raises (active, cancelled, replaced) are kept 1 year
CLEANUP_EVERY = 24 * 3600
STORE_TAG = b"orto-money-limit-store-v2"
KIND_PREFIX = "kind:"  # "kind:<tool>": the kind of action a tool was applied as
_SCHEMA = """
CREATE TABLE IF NOT EXISTS applied (
    helper TEXT NOT NULL, name TEXT NOT NULL, value INTEGER, currency TEXT,
    PRIMARY KEY (helper, name)
);
CREATE TABLE IF NOT EXISTS seen (
    helper TEXT PRIMARY KEY, job TEXT NOT NULL, version INTEGER NOT NULL, digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS raises (
    id TEXT PRIMARY KEY, helper TEXT NOT NULL, job TEXT NOT NULL, name TEXT NOT NULL,
    old_value INTEGER, old_currency TEXT, new_value INTEGER, new_currency TEXT,
    first_seen REAL NOT NULL, active_at REAL NOT NULL, status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS raises_helper ON raises (helper, name, status);
CREATE TABLE IF NOT EXISTS chosen (
    helper TEXT NOT NULL, name TEXT NOT NULL, value INTEGER, currency TEXT,
    PRIMARY KEY (helper, name)
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
RAISE_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")

PLAIN_NAMES = {
    "hard_each:payment": "never more than, each payment",
    "hard_each:refund": "never more than, each refund",
    "hard_each:all": "never more than, each money action",
    "hard_day": "never more than, per day",
    "free_each:payment": "payments without asking, each",
    "free_each:refund": "refunds without asking, each",
    "free_day:payment": "payments without asking, per day",
    "free_day:refund": "refunds without asking, per day",
    "free_day:all": "money without asking, per day",
}
RAISE_PENDING = "A money limit was raised on the assistant rules; the old limit stays for 24 hours."
RAISE_ACTIVE = "A raised money limit is now active (24 hours have passed)."
RAISE_CANCELLED = "A person cancelled a raised money limit; the old limit stays."
NEW_HELPER = "An assistant id Orto has not seen before starts from its assistant rules' money limits."
PERSON_RAISE = "A person raised a money limit on the dashboard; the old limit stays for 24 hours."
PERSON_LOWER = "A person lowered a money limit on the dashboard; it applies at once."
RENAMED = (
    "An assistant was renamed in the rules files: the new name keeps the old name's money "
    "limits (a raise still waits 24 hours)."
)
RAISES_HELD = (
    "The dashboard password was reset: every waiting money limit raise waits at least 24 "
    "hours from the reset."
)
register_reasons(
    [RAISE_PENDING, RAISE_ACTIVE, RAISE_CANCELLED, NEW_HELPER, PERSON_RAISE, PERSON_LOWER,
     RAISES_HELD, RENAMED]
)  # fmt: skip

_RAISE_COLS = (
    "id, helper, job, name, old_value, old_currency, new_value, new_currency, first_seen, "
    "active_at, status"
)
_DAMAGED = (
    "money limit store: a row was changed, deleted or copied back outside Orto (damaged or "
    "tampered); Orto will not guess the limits. To reset on purpose, stop Orto and run: "
    "python -m orto reset-store limits --yes-i-am-sure (this is written to the logbook)."
)


# raises cleanup never removes: the newest finished raise of each helper + limit, and the
# newest cancelled raise of each helper + limit + value ("stays cancelled for that value")
_NEWER = "(r2.first_seen > r.first_seen OR (r2.first_seen = r.first_seen AND r2.id > r.id))"
_KEEP_SQL = (
    "SELECT r.id FROM raises r WHERE r.status != 'pending' AND NOT EXISTS (SELECT 1 FROM "
    "raises r2 WHERE r2.helper = r.helper AND r2.name = r.name AND r2.status != 'pending' "
    f"AND {_NEWER}) "
    "UNION SELECT r.id FROM raises r WHERE r.status = 'cancelled' AND NOT EXISTS (SELECT 1 "
    "FROM raises r2 WHERE r2.helper = r.helper AND r2.name = r.name AND r2.status = "
    "'cancelled' AND r2.new_value IS r.new_value AND r2.new_currency IS r.new_currency "
    f"AND {_NEWER})"
)


class LimitError(ValueError):
    """A pending raise that cannot be cancelled (unknown, already active or cancelled)."""


class OverCardError(LimitError):
    """A person asked for a limit looser than the assistant rules allows (the card is the ceiling)."""


def stricter(name: str, card: tuple, chosen: tuple) -> tuple:
    """The stricter of the assistant rules' limit and a person's choice: a person's choice can
    make a limit stricter (or hold back a card raise), never looser than the card."""
    if is_raise(name, card[0], card[1], chosen[0], chosen[1]):
        return card
    return chosen


def is_raise(name: str, old: Any, old_cur: Any, new: Any, new_cur: Any) -> bool:
    """Does going from old to new make Orto LESS strict? (hard: None = no limit = endless;
    free: None = nothing without asking; kind: a money tool that becomes anything else.)"""
    if name.startswith(KIND_PREFIX):  # value is None; the kind is kept in the currency slot
        return old_cur in MONEY_KINDS and new_cur is not None and new_cur != old_cur
    if name.startswith("hard"):
        if new is None:
            return old is not None
        if old is None:
            return False
    else:
        if new is None:
            return False
        if old is None:
            return True
    if old_cur != new_cur:
        return True
    return new > old


def money_text(value: Any, currency: Any) -> str:
    if value is None:
        return "none"
    return f"{value // 100}.{value % 100:02d} {currency}"


def _value_text(name: str, value: Any, currency: Any) -> str:
    if name.startswith(KIND_PREFIX):
        return {"payment": "payment", "refund": "refund", "money": "money action"}.get(
            currency, "not a money action" if currency else "none"
        )
    return money_text(value, currency)


def _plain_name(name: str) -> str:
    if name.startswith(KIND_PREFIX):
        return f"kind of action for {name[len(KIND_PREFIX) :]}"
    return PLAIN_NAMES.get(name, name)


class LimitStore(SealedStore):
    def __init__(
        self, path: str | None = None, audit: Any = None, memory_only: bool = False
    ) -> None:
        """path: SQLite file. memory_only=True (tests only): no file, so a restart forgets
        the applied limits; assistant rules with money lines refuses to start on such a store
        unless it is passed in on purpose."""
        if path is None:
            if not memory_only:
                raise ValueError(
                    "money limit store: give a file (memory_only=True is for tests only)"
                )
            self._key = secrets.token_bytes(32)
            self._conn = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
            self._conn.executescript(_SCHEMA)
            created = True
            self._seal = None
        else:
            self._key, self._conn, created, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "money limit store", audit, "limits"
            )
        self.path = path
        self.audit = audit
        self.raise_seconds = RAISE_SECONDS
        self.history_seconds = HISTORY_SECONDS
        self.clock = time.time
        self._lock = threading.Lock()
        self.notify: Any = None  # phone alerts (orto.job_card.alerts): a raise started
        self._last_cleanup = 0.0
        # a brand-new store starts with an empty, keyed state
        self._open_state(created, _DAMAGED, lambda db: self._write_global(db, 0, {}))
        self.cleanup()

    # ---- keyed digests --------------------------------------------------------------

    def _helper_digest(self, helper, job, version, applied, raises, chosen=None) -> str:
        parts = [
            "helper",
            helper,
            job,
            version,
            sorted([n, v, c] for n, (v, c) in applied.items()),
            sorted(list(r) for r in raises),
        ]
        if chosen:  # limits a person set on the dashboard (none: the digest as before)
            parts.append(sorted([n, v, c] for n, (v, c) in chosen.items()))
        return self._mac(*parts)

    @staticmethod
    def _chosen(db, helper: str) -> dict[str, tuple]:
        return {
            n: (v, c)
            for n, v, c in db.execute(
                "SELECT name, value, currency FROM chosen WHERE helper = ?", (helper,)
            )
        }

    def _write_global(self, db, count: int, seen: dict[str, tuple]) -> None:
        digest = self._mac("global", count, sorted([h, s[1], s[2]] for h, s in seen.items()))
        db.execute(
            "INSERT INTO meta VALUES ('state', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (f"{count}:{digest}",),
        )

    def _load_all(self, db) -> tuple[int, dict[str, tuple]]:
        """Every helper's seen row (job, version, digest), checked against the store digest."""
        row = db.execute("SELECT v FROM meta WHERE k = 'state'").fetchone()
        if row is None or ":" not in row[0]:
            raise ValueError(_DAMAGED)
        count_text, digest = row[0].split(":", 1)
        seen = {h: (j, v, d) for h, j, v, d in db.execute("SELECT * FROM seen")}
        if not count_text.isdigit():
            raise ValueError(_DAMAGED)
        count = int(count_text)
        want = self._mac("global", count, sorted([h, s[1], s[2]] for h, s in seen.items()))
        if not hmac.compare_digest(digest, want):
            raise ValueError(_DAMAGED)
        return count, seen

    def _load(self, db, helper: str, seen_row: tuple | None):
        """One helper's applied limits and raises, checked against its digest."""
        applied = {
            n: (v, c)
            for n, v, c in db.execute(
                "SELECT name, value, currency FROM applied WHERE helper = ?", (helper,)
            )
        }
        raises = [
            tuple(r)
            for r in db.execute(
                f"SELECT {_RAISE_COLS} FROM raises WHERE helper = ? ORDER BY first_seen, id",
                (helper,),
            )
        ]
        chosen = self._chosen(db, helper)
        if seen_row is None:
            if applied or raises or chosen:
                raise ValueError(_DAMAGED)
            return applied, raises
        job, version, digest = seen_row
        want = self._helper_digest(helper, job, version, applied, raises, chosen)
        if not hmac.compare_digest(str(digest), want):
            raise ValueError(_DAMAGED)
        return applied, raises

    def _save(self, db, count, seen, helper, job) -> None:
        """Re-key one helper's state after a change (same transaction)."""
        applied, raises = {}, []
        for n, v, c in db.execute(
            "SELECT name, value, currency FROM applied WHERE helper = ?", (helper,)
        ):
            applied[n] = (v, c)
        raises = [
            tuple(r)
            for r in db.execute(
                f"SELECT {_RAISE_COLS} FROM raises WHERE helper = ? ORDER BY first_seen, id",
                (helper,),
            )
        ]
        version = seen[helper][1] + 1 if helper in seen else 1
        digest = self._helper_digest(
            helper, job, version, applied, raises, self._chosen(db, helper)
        )
        db.execute(
            "INSERT INTO seen VALUES (?, ?, ?, ?) ON CONFLICT (helper) DO UPDATE SET "
            "job = excluded.job, version = excluded.version, digest = excluded.digest",
            (helper, job, version, digest),
        )
        seen = dict(seen)
        seen[helper] = (job, version, digest)
        self._write_global(db, count + 1, seen)

    @staticmethod
    def _set_applied(db, helper, name, value, cur) -> None:
        db.execute(
            "INSERT INTO applied VALUES (?, ?, ?, ?) ON CONFLICT (helper, name) "
            "DO UPDATE SET value = excluded.value, currency = excluded.currency",
            (helper, name, value, cur),
        )

    @staticmethod
    def _set_status(db, row: tuple, status: str) -> None:
        db.execute("UPDATE raises SET status = ? WHERE id = ?", (status, row[0]))

    # ---- cleanup -----------------------------------------------------------------------

    def cleanup(self) -> int:
        """Remove finished raises (active, cancelled or replaced) first seen more than a
        year ago. Never the limits in force (`applied`), never a pending raise, never the
        newest finished raise of a limit, and never the newest cancelled raise to a value
        (so a raise a person cancelled does not come back after a year). Every
        helper touched is re-keyed in the same transaction, so the store stays valid.
        Returns the number of rows removed."""
        now = self.clock()
        self._last_cleanup = now
        cutoff = now - self.history_seconds
        with self._tx() as db:
            helpers = [
                h
                for (h,) in db.execute(
                    f"SELECT DISTINCT helper FROM raises WHERE status != 'pending' "
                    f"AND first_seen < ? AND active_at < ? AND id NOT IN ({_KEEP_SQL})",
                    (cutoff, cutoff),
                )
            ]
            if not helpers:
                return 0
            count, seen = self._load_all(db)
            for helper in helpers:  # damaged rows are refused, never cleaned away
                self._load(db, helper, seen.get(helper))
            removed = 0
            for helper in helpers:
                removed += db.execute(
                    f"DELETE FROM raises WHERE helper = ? AND status != 'pending' "
                    f"AND first_seen < ? AND active_at < ? AND id NOT IN ({_KEEP_SQL})",
                    (helper, cutoff, cutoff),
                ).rowcount
                if helper in seen:
                    self._save(db, count, seen, helper, seen[helper][0])
                    count, seen = self._load_all(db)
        return removed

    def _maybe_cleanup(self) -> None:
        if self.clock() - self._last_cleanup > CLEANUP_EVERY:
            try:
                self.cleanup()
            except ValueError:
                raise
            except Exception as exc:  # cleanup never blocks the check itself
                LOGGER.error("Money limit history cleanup failed", error_type=type(exc).__name__)

    # ---- the guard's side -----------------------------------------------------------

    def sync(
        self,
        helper: str,
        job: str,
        money: dict[str, int],
        currency: str | None,
        kinds: dict[str, str] | None = None,
    ) -> dict[str, tuple[int | None, str | None]]:
        """The money limits that apply now (name -> (cents or None, currency)), after
        applying what the card says under the 24-hour rule. `kinds` (tool -> kind) are the
        card's tools: a money tool whose kind changes is a raise too ("kind:<tool>" ->
        (None, kind) in the result). The job id is only a label. Raises ValueError if the
        store was changed outside Orto."""
        self._maybe_cleanup()
        now = self.clock()
        kinds = kinds or {}
        events: list[tuple[str, str, str]] = []
        with self._tx() as db:
            count, seen = self._load_all(db)
            applied, rows = self._load(db, helper, seen.get(helper))
            wanted = {n: (money.get(n), currency if money.get(n) is not None else None)
                      for n in MONEY_NAMES}  # fmt: skip
            for tool, kind in kinds.items():
                wanted[KIND_PREFIX + tool] = (None, kind)
            for n, v in self._chosen(db, helper).items():
                if n in MONEY_NAMES:  # the stricter of the card and the person's choice
                    wanted[n] = stricter(n, wanted[n], v)
            if helper not in seen:  # first time: the card is the starting point
                for name, (value, cur) in wanted.items():
                    self._set_applied(db, helper, name, value, cur)
                self._save(db, count, seen, helper, job)
                events.append(("limit_new_helper", NEW_HELPER, "all"))
                LOGGER.warning("Money limits: a helper id Orto has not seen before", helper=helper)
                effective = dict(wanted)
            else:
                changed = seen[helper][0] != job
                for name in list(MONEY_NAMES) + sorted(
                    n for n in set(wanted) | set(applied) if n.startswith(KIND_PREFIX)
                ):
                    if name.startswith(KIND_PREFIX) and name not in wanted:
                        continue  # a tool left the card: its kind is remembered
                    new, new_cur = wanted[name]
                    old, old_cur = applied.get(name, (None, None))
                    mine = [r for r in rows if r[3] == name and r[10] in ("pending", "cancelled")]
                    if (new, new_cur) == (old, old_cur) or not is_raise(
                        name, old, old_cur, new, new_cur
                    ):
                        if (new, new_cur) != (old, old_cur) or name not in applied:
                            self._set_applied(db, helper, name, new, new_cur)  # stricter: now
                            changed = True
                        for r in mine:
                            if r[10] == "pending":
                                self._set_status(db, r, "replaced")
                                changed = True
                        continue
                    same = [r for r in mine if (r[6], r[7]) == (new, new_cur)]
                    for r in mine:  # a pending raise to another value is replaced by this one
                        if r[10] == "pending" and r not in same:
                            self._set_status(db, r, "replaced")
                            changed = True
                    if not same:
                        raise_id = "lr_" + secrets.token_urlsafe(12)
                        row = (raise_id, helper, job, name, old, old_cur, new, new_cur, now,
                               now + self.raise_seconds, "pending")  # fmt: skip
                        db.execute(
                            f"INSERT INTO raises ({_RAISE_COLS}) VALUES ({', '.join('?' * 11)})",
                            row,
                        )
                        changed = True
                        events.append(("limit_raise_pending", RAISE_PENDING, name))
                        LOGGER.warning("Money limit raise is pending for 24 hours", limit=name)
                        continue
                    r = same[-1]
                    if r[10] == "pending" and r[9] <= now:
                        self._set_applied(db, helper, name, new, new_cur)
                        self._set_status(db, r, "active")
                        changed = True
                        events.append(("limit_raise_active", RAISE_ACTIVE, name))
                if changed:
                    self._save(db, count, seen, helper, job)
                effective = {
                    n: (v, c)
                    for n, v, c in db.execute(
                        "SELECT name, value, currency FROM applied WHERE helper = ?", (helper,)
                    )
                }
        for rule, reason, name in events:
            self._log(helper, job, name, rule, reason, rule != "limit_raise_pending")
        if any(e[0] == "limit_raise_pending" for e in events):
            call_hook(self.notify, "limit_raise")
        out = {n: effective.get(n, (None, None)) for n in MONEY_NAMES}
        out.update({n: v for n, v in effective.items() if n.startswith(KIND_PREFIX)})
        return out

    def _log(self, helper, job, name, rule, reason, allowed) -> None:
        record_decision(
            self.audit,
            content=None,
            check="money_limit",
            allowed=allowed,
            reason=reason,
            rule=rule,
            risk=0.3,
            subject=name,
            helper_id=helper,
            job_id=job,
        )

    # ---- the person's side ----------------------------------------------------------

    def pending(self) -> list[dict[str, Any]]:
        now = self.clock()
        with self._tx() as db:
            _count, seen = self._load_all(db)
            rows = []
            for helper in sorted(set(seen) | {
                h for (h,) in db.execute("SELECT DISTINCT helper FROM raises")
            }):  # fmt: skip
                _applied, raises = self._load(db, helper, seen.get(helper))
                rows += [r for r in raises if r[10] == "pending"]
        rows.sort(key=lambda r: r[8])
        return [
            {
                "raise_id": r[0],
                "helper_id": r[1],
                "job_id": r[2],
                "limit": r[3],
                "what": _plain_name(r[3]),
                "old": _value_text(r[3], r[4], r[5]),
                "new": _value_text(r[3], r[6], r[7]),
                "seconds_left": max(0, int(r[9] - now)),
            }
            for r in rows
        ]

    def cancel(self, raise_id: Any) -> dict[str, Any]:
        if (
            type(raise_id) is not str
            or not raise_id.startswith("lr_")
            or not (set(raise_id[3:]) <= RAISE_ID_CHARS and 8 <= len(raise_id) <= 40)
        ):
            raise LimitError("There is no such pending limit change.")
        with self._tx() as db:
            r = db.execute(f"SELECT {_RAISE_COLS} FROM raises WHERE id = ?", (raise_id,)).fetchone()
            if r is not None:
                count, seen = self._load_all(db)
                self._load(db, r[1], seen.get(r[1]))
                if r[10] == "pending":
                    self._set_status(db, r, "cancelled")
                    # a person's own raise that is cancelled: their choice goes back to the
                    # old value (so the card cannot bring the raise back by itself)
                    db.execute(
                        "UPDATE chosen SET value = ?, currency = ? WHERE helper = ? AND "
                        "name = ? AND value IS ? AND currency IS ?",
                        (r[4], r[5], r[1], r[3], r[6], r[7]),
                    )
                    self._save(db, count, seen, r[1], seen[r[1]][0])
        if r is None:
            raise LimitError("There is no such pending limit change.")
        if r[10] != "pending":
            raise LimitError("This limit change is no longer pending.")
        self._log(r[1], r[2], r[3], "limit_raise_cancelled", RAISE_CANCELLED, False)
        finished(self.notify, "limit_raise", raise_id, "cancelled")
        return {"raise_id": raise_id, "helper_id": r[1], "limit": r[3], "cancelled": True}

    # ---- the dashboard's money screen ----------------------------------------------------

    def in_force(self, helper: str) -> dict[str, tuple[Any, Any]]:
        """The limits in force now for one helper (name -> (cents or None, currency)),
        checked against the store digest. Empty for a helper Orto has not seen."""
        with self._tx() as db:
            _count, seen = self._load_all(db)
            applied, _raises = self._load(db, helper, seen.get(helper))
        return {n: applied.get(n, (None, None)) for n in MONEY_NAMES} if applied else {}

    def set_by_person(
        self,
        helper: str,
        values: dict[str, int | None],
        currency: str,
        card: dict[str, tuple[Any, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """A person's choice on the dashboard: name -> cents (None = empty box). Only names
        whose value differs from the one in force change anything. Lower (stricter) applies
        at once; higher (looser) waits 24 hours as a pending raise that can be cancelled.
        The choice is remembered, so a looser assistant rules cannot undo it; a stricter assistant rules
        always wins (see `stricter`). `card` (name -> (cents, currency)): the assistant rules'
        limits; a value looser than the card raises OverCardError (nothing changes). Every
        change is written to the logbook. Returns one dict per changed name: name, what,
        old, new, status ("now" or "waits")."""
        if type(currency) is not str or len(currency) != 3 or not currency.isupper():
            raise LimitError("Choose a currency like EUR.")
        for name, value in values.items():
            if name not in MONEY_NAMES or not (
                value is None or (type(value) is int and 0 <= value <= 10**11)
            ):
                raise LimitError("That money limit cannot be set.")
            if card is not None:
                cv, cc = card.get(name, (None, None))
                new_cur = currency if value is not None else None
                if is_raise(name, cv, cc, value, new_cur):
                    most = "none" if cv is None else _value_text(name, cv, cc)
                    raise OverCardError(
                        f"The assistant rules allows at most {most} for {_plain_name(name)}; only "
                        "the person who runs Orto can change the assistant rules."
                    )
        now = self.clock()
        out: list[dict[str, Any]] = []
        events: list[tuple[str, str, str, bool]] = []
        with self._tx() as db:
            count, seen = self._load_all(db)
            if helper not in seen:
                raise LimitError("Orto has not started this assistant's money rules yet.")
            job = seen[helper][0]
            applied, rows = self._load(db, helper, seen[helper])
            for name in MONEY_NAMES:
                if name not in values:
                    continue
                new = values[name]
                new_cur = currency if new is not None else None
                old, old_cur = applied.get(name, (None, None))
                if (new, new_cur) == (old, old_cur):
                    continue  # unchanged: a raise waiting for this limit stays as it is
                db.execute(
                    "INSERT INTO chosen VALUES (?, ?, ?, ?) ON CONFLICT (helper, name) DO "
                    "UPDATE SET value = excluded.value, currency = excluded.currency",
                    (helper, name, new, new_cur),
                )
                mine = [r for r in rows if r[3] == name and r[10] == "pending"]
                item = {"name": name, "what": _plain_name(name),
                        "old": money_text(old, old_cur), "new": money_text(new, new_cur)}  # fmt: skip
                if not is_raise(name, old, old_cur, new, new_cur):
                    self._set_applied(db, helper, name, new, new_cur)
                    for r in mine:
                        self._set_status(db, r, "replaced")
                    out.append({**item, "status": "now"})
                    events.append(("limit_lowered_by_person", PERSON_LOWER, name, True))
                    continue
                same = [r for r in mine if (r[6], r[7]) == (new, new_cur)]
                for r in mine:
                    if r not in same:
                        self._set_status(db, r, "replaced")
                if not same:
                    row = ("lr_" + secrets.token_urlsafe(12), helper, job, name, old, old_cur,
                           new, new_cur, now, now + self.raise_seconds, "pending")  # fmt: skip
                    db.execute(
                        f"INSERT INTO raises ({_RAISE_COLS}) VALUES ({', '.join('?' * 11)})", row
                    )
                    events.append(("limit_raise_pending", PERSON_RAISE, name, False))
                out.append({**item, "status": "waits"})
            if out:
                self._save(db, count, seen, helper, job)
        for rule, reason, name, allowed in events:
            self._log(helper, job, name, rule, reason, allowed)
        if any(e[0] == "limit_raise_pending" for e in events):
            call_hook(self.notify, "limit_raise")
        return out

    def inherit(self, old: str, new: str) -> bool:
        """A helper renamed in the rules files (see orto.job_card.card_changes): the new
        name starts from the money limits (and a person's choices) of the old name, so a
        rename never applies a raise at once. Nothing happens if the new name is known
        or the old one is not. Returns True if copied. Raises ValueError if damaged."""
        with self._tx() as db:
            count, seen = self._load_all(db)
            if new in seen or old not in seen:
                return False
            self._load(db, old, seen[old])
            self._load(db, new, None)  # no stray rows for the new name
            db.execute(
                "INSERT INTO applied SELECT ?, name, value, currency FROM applied WHERE helper = ?",
                (new, old),
            )
            db.execute(
                "INSERT INTO chosen SELECT ?, name, value, currency FROM chosen WHERE helper = ?",
                (new, old),
            )
            self._save(db, count, seen, new, seen[old][0])
        self._log(new, seen[old][0], "all", "limit_helper_renamed", RENAMED, False)
        return True

    def hold_raises_until(self, until: float) -> int:
        """After a password reset: no waiting raise becomes active before `until` (the
        reset + 24 hours). Returns how many raises were held longer; logged once."""
        held: list[str] = []
        with self._tx() as db:
            count, seen = self._load_all(db)
            rows = db.execute(
                f"SELECT {_RAISE_COLS} FROM raises WHERE status = 'pending' AND active_at < ?",
                (until,),
            ).fetchall()
            helpers = sorted({r[1] for r in rows})
            for helper in helpers:
                self._load(db, helper, seen.get(helper))  # damaged rows are refused
            for helper in helpers:
                db.execute(
                    "UPDATE raises SET active_at = ? WHERE helper = ? AND status = 'pending' "
                    "AND active_at < ?",
                    (until, helper, until),
                )
                self._save(db, count, seen, helper, seen[helper][0])
                count, seen = self._load_all(db)
                held.append(helper)
        if held:
            record_decision(
                self.audit, content=None, check="money_limit", allowed=False,
                reason=RAISES_HELD, rule="limit_raise_held", risk=0.3, subject="all",
            )  # fmt: skip
        return len(rows)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
