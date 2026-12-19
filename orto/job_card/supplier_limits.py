"""(Coming soon: not live in Release 1, see SUPPLIERS_LIVE below.)

Limits for each supplier (a trusted payee): how much one payment, one day and one month
may be, for a payment that goes without asking.

A trusted supplier that has its own limits passes without asking only when the amount is
within what it may be each time, today's total to that supplier plus the amount is within its
day limit, and this month's total plus the amount is within its month limit (and the overall
money rules allow it too: see orto.job_card.rules). Above a limit of the supplier the payment
WAITS for the owner. A supplier with no limits of its own follows the overall rules. The
overall hard limits still block, whatever a supplier's limits say.

Changing the limits works like the other loosening/stricter changes:
- LOWER (a limit lowered, a limit added next to others, or nothing changed): at once. The
  dashboard asks for the PIN.
- RAISE (a limit raised or removed, or limits given to a supplier that had none, or a new
  currency): the PIN and a code, and it starts after 24 hours. Until then the old limits apply.
  The owner can cancel it before.

Kept in a small sealed SQLite file like the other stores (key file 0600, a keyed tag that ties
the file to its key, a write counter the logbook checks, one keyed digest with a version over
every row; `python -m orto reset-store supplier_limits --yes-i-am-sure` resets it on purpose).
A damaged store means the supplier limits cannot be read: every money action to a trusted
supplier then WAITS for the owner (stricter, never looser). The totals (today, this month,
last used) are not kept here: they are the money totals Orto already keeps, under the
supplier's id.
"""

from __future__ import annotations

import hmac
import re
import secrets
import threading
import time
from typing import Any

from orto.audit import record_decision, register_reasons
from orto.util import get_logger

from .alerts import call_hook, finished
from .customer import SealedStore, open_memory, open_sealed

LOGGER = get_logger()
# Owner decision (Dec 13): the Suppliers tab and the per-supplier limits are built but NOT live in
# Release 1. With False: the dashboard shows "Suppliers" as Coming soon (no page, no routes),
# the money rules ignore supplier limits, and the supplier store is not even opened. Code and
# tests stay; tests switch it on with monkeypatch. Always read it as `supplier_limits.SUPPLIERS_LIVE`.
SUPPLIERS_LIVE = False
DEFAULT_FILE = "orto_supplier_limits.db"
STORE_TAG = b"orto-supplier-limits-store-v1"
WAIT_SECONDS = 24 * 3600
FIELDS = ("each", "day", "month")
MAX_CENTS = 10**11
HISTORY_SECONDS = 365 * 24 * 3600
PAYEE_ID = re.compile(r"py_[A-Za-z0-9_-]{16,40}")
RAISE_ID = re.compile(r"sr_[A-Za-z0-9_-]{8,40}")

LOWERED = "A person lowered the limits of a supplier; this applies at once."
RAISE_PENDING = "A person raised the limits of a supplier; the old limits stay for 24 hours."
RAISE_ACTIVE = "A raised limit of a supplier is now active (24 hours have passed)."
RAISE_CANCELLED = "A person cancelled a raise of a supplier's limits; the old limits stay."
CHANGES_HELD = (
    "The dashboard password was reset: every waiting raise of a supplier's limits waits at "
    "least 24 hours from the reset."
)
FORGOTTEN = "A supplier was removed, so its own limits were removed too."
register_reasons([LOWERED, RAISE_PENDING, RAISE_ACTIVE, RAISE_CANCELLED, CHANGES_HELD, FORGOTTEN])

_SCHEMA = """
CREATE TABLE IF NOT EXISTS limits (
    payee_id TEXT PRIMARY KEY, cur TEXT NOT NULL, each INTEGER, day INTEGER, month INTEGER
);
CREATE TABLE IF NOT EXISTS raises (
    id TEXT PRIMARY KEY, payee_id TEXT NOT NULL, cur TEXT NOT NULL, each INTEGER, day INTEGER,
    month INTEGER, fields TEXT NOT NULL, created REAL NOT NULL, active_at REAL NOT NULL,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
_DAMAGED = (
    "supplier limits store: a row was changed, deleted or copied back outside Orto (damaged "
    "or tampered); the limits of the suppliers are ignored and every payment to a trusted "
    "supplier waits for a person. To reset on purpose, stop Orto and run: python -m orto "
    "reset-store supplier_limits --yes-i-am-sure (this is written to the logbook)."
)


class SupplierLimitError(ValueError):
    """A plain-words reason the limits cannot be changed."""


def _cents(value: Any) -> int | None:
    if value is None:
        return None
    if type(value) is not int or not 0 <= value <= MAX_CENTS:
        raise SupplierLimitError("Write amounts like 100 or 99.50.")
    return value


def money_text(cents: int | None, cur: str) -> str:
    if cents is None:
        return "no limit"
    return f"{cents // 100:,}.{cents % 100:02d} {cur}".replace(".00 ", " ")


def compare(old: dict | None, new: dict) -> tuple[list[str], list[str]]:
    """(fields raised, fields lowered) when the in-force limits `old` (None = no limits)
    become `new` ({"cur", "each", "day", "month"}). Raised: a limit raised or removed, a new
    currency, or limits given to a supplier that has none. Lowered: a limit lowered, or added
    next to others."""
    wanted = [f for f in FIELDS if new.get(f) is not None]
    if old is None:
        return (list(FIELDS), []) if wanted else ([], [])
    if new["cur"] != old["cur"]:
        return (list(FIELDS), []) if wanted or any(old[f] is not None for f in FIELDS) else ([], [])
    raised, lowered = [], []
    for f in FIELDS:
        o, n = old[f], new.get(f)
        if o == n:
            continue
        if n is None or (o is not None and n > o):
            raised.append(f)
        else:
            lowered.append(f)
    return raised, lowered


class SupplierLimits(SealedStore):
    def __init__(
        self, path: str | None = None, audit: Any = None, memory_only: bool = False
    ) -> None:
        """path: SQLite file. memory_only=True: no file (a restart forgets every limit)."""
        if path is None:
            if not memory_only:
                raise ValueError("supplier limits store: give a file (memory_only=True keeps nothing)")
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
            created = True
        else:
            self._key, self._conn, created, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "supplier limits store", audit, "supplier_limits"
            )
        self.path = path
        self.audit = audit
        self.wait_seconds = WAIT_SECONDS
        self.clock = time.time
        self._lock = threading.Lock()
        self.notify: Any = None  # phone alerts (orto.job_card.alerts)
        self.damaged = False
        self._open_state(created, _DAMAGED, lambda db: self._save(db, 0))

    # ---- keyed digest ---------------------------------------------------------------------

    @staticmethod
    def _rows(db) -> tuple[list, list]:
        limits = [
            list(r)
            for r in db.execute("SELECT payee_id, cur, each, day, month FROM limits ORDER BY payee_id")
        ]
        raises = [
            list(r)
            for r in db.execute(
                "SELECT id, payee_id, cur, each, day, month, fields, created, active_at, status "
                "FROM raises ORDER BY id"
            )
        ]
        return limits, raises

    def _load(self, db) -> tuple[int, list, list]:
        row = db.execute("SELECT v FROM meta WHERE k = 'state'").fetchone()
        if row is None or ":" not in str(row[0]):
            raise ValueError(_DAMAGED)
        version_text, digest = str(row[0]).split(":", 1)
        if not version_text.isdigit():
            raise ValueError(_DAMAGED)
        version = int(version_text)
        limits, raises = self._rows(db)
        if not hmac.compare_digest(digest, self._mac("supplier-limits", version, limits, raises)):
            raise ValueError(_DAMAGED)
        return version, limits, raises

    def _save(self, db, version: int) -> None:
        limits, raises = self._rows(db)
        digest = self._mac("supplier-limits", version + 1, limits, raises)
        db.execute(
            "INSERT INTO meta VALUES ('state', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (f"{version + 1}:{digest}",),
        )

    def _log(self, events: list) -> None:
        for rule, reason, allowed in events:
            record_decision(
                self.audit, content=None, check="supplier_limits", allowed=allowed,
                reason=reason, rule=rule, risk=0.3, subject="supplier",
            )  # fmt: skip

    # ---- inside one transaction -----------------------------------------------------------

    @staticmethod
    def _set_fields(db, payee_id: str, cur: str, values: dict) -> None:
        """Write the in-force limits of a supplier (all three fields, one currency)."""
        if all(values.get(f) is None for f in FIELDS):
            db.execute("DELETE FROM limits WHERE payee_id = ?", (payee_id,))
            return
        db.execute(
            "INSERT INTO limits VALUES (?, ?, ?, ?, ?) ON CONFLICT (payee_id) DO UPDATE SET "
            "cur = excluded.cur, each = excluded.each, day = excluded.day, month = excluded.month",
            (payee_id, cur, values.get("each"), values.get("day"), values.get("month")),
        )

    def _activate(self, db, limits: list, raises: list, now: float, events: list) -> bool:
        done = False
        for row in raises:
            if row[9] != "pending" or row[8] > now:
                continue
            _id, pid, cur, each, day, month, fields, _c, _a, _s = row
            mine = next((r for r in limits if r[0] == pid), None)
            values = {f: (mine[2 + i] if mine and mine[1] == cur else None)
                      for i, f in enumerate(FIELDS)}  # fmt: skip
            new = {"each": each, "day": day, "month": month}
            for f in fields.split(","):
                if f:
                    values[f] = new[f]
            self._set_fields(db, pid, cur, values)
            db.execute("UPDATE raises SET status = 'active' WHERE id = ?", (row[0],))
            row[9] = "active"
            limits[:] = [r for r in limits if r[0] != pid]
            if any(values.get(f) is not None for f in FIELDS):
                limits.append([pid, cur, values["each"], values["day"], values["month"]])
            events.append(("supplier_raise_active", RAISE_ACTIVE, False))
            done = True
        return done

    def _current(self) -> tuple[list, list]:
        """(limits, raises) after due raises became active. Raises ValueError if damaged."""
        now = self.clock()
        events: list = []
        with self._tx() as db:
            version, limits, raises = self._load(db)
            changed = self._activate(db, limits, raises, now, events)
            old = [r for r in raises if r[9] != "pending" and r[7] < now - HISTORY_SECONDS]
            if old:  # finished raises are kept a year
                db.execute(
                    "DELETE FROM raises WHERE status != 'pending' AND created < ?",
                    (now - HISTORY_SECONDS,),
                )
                raises[:] = [r for r in raises if r not in old]
                changed = True
            if changed:
                self._save(db, version)
        self._log(events)
        for _event in events:
            finished(self.notify, "supplier_limit", "raise", "in_force")
        return limits, raises

    # ---- the guard's side -----------------------------------------------------------------

    def limits_of(self, payee_id: str) -> dict[str, Any] | None:
        """The limits in force for a supplier: {"cur", "each", "day", "month"} (None = that one
        has no limit), or None when it has no limits of its own. Raises ValueError when the
        store is damaged (the caller then makes every payment to the supplier wait)."""
        limits, _raises = self._current()
        row = next((r for r in limits if r[0] == payee_id), None)
        if row is None:
            return None
        return {"cur": row[1], "each": row[2], "day": row[3], "month": row[4]}

    # ---- the person's side ----------------------------------------------------------------

    def overview(self) -> dict[str, dict[str, Any]]:
        """payee_id -> {"limits": in force or None, "pending": the waiting raise or None}."""
        limits, raises = self._current()
        now = self.clock()
        out: dict[str, dict[str, Any]] = {}
        for r in limits:
            out.setdefault(r[0], {"limits": None, "pending": None})["limits"] = {
                "cur": r[1], "each": r[2], "day": r[3], "month": r[4]
            }
        for r in raises:
            if r[9] != "pending":
                continue
            item = out.setdefault(r[1], {"limits": None, "pending": None})
            item["pending"] = {
                "raise_id": r[0], "cur": r[2], "each": r[3], "day": r[4], "month": r[5],
                "fields": [f for f in r[6].split(",") if f],
                "seconds_left": max(0, int(r[8] - now)),
            }
        return out

    def classify(self, payee_id: Any, cur: Any, each: Any, day: Any, month: Any) -> str:
        """What saving these limits would be: "same", "lower" or "raise" (read only)."""
        new = self._new(cur, each, day, month)
        old = self.limits_of(self._pid(payee_id))
        raised, lowered = compare(old, new)
        return "raise" if raised else "lower" if lowered else "same"

    @staticmethod
    def _pid(payee_id: Any) -> str:
        if type(payee_id) is not str or not PAYEE_ID.fullmatch(payee_id):
            raise SupplierLimitError("There is no such supplier.")
        return payee_id

    @staticmethod
    def _new(cur: Any, each: Any, day: Any, month: Any) -> dict[str, Any]:
        if type(cur) is not str or not re.fullmatch(r"[A-Z]{3}", cur):
            raise SupplierLimitError("Choose a currency like EUR.")
        return {"cur": cur, "each": _cents(each), "day": _cents(day), "month": _cents(month)}

    def set_limits(
        self, payee_id: Any, cur: Any, each: Any, day: Any, month: Any, allow_raise: bool = True
    ) -> dict[str, Any]:
        """A person's choice (the dashboard has asked for the PIN, and for a code too when
        it is a raise). Lower: at once. Raise: pending for 24 hours (cancellable), the old
        limits stay until then. allow_raise=False: a raise (it became one while the person
        looked) raises SupplierLimitError and changes nothing. Returns {"status": "same" |
        "now" | "waits" | "mixed", "seconds_left"}."""
        pid = self._pid(payee_id)
        new = self._new(cur, each, day, month)
        now = self.clock()
        events: list = []
        with self._tx() as db:
            version, limits, raises = self._load(db)
            changed = self._activate(db, limits, raises, now, events)
            mine = next((r for r in limits if r[0] == pid), None)
            old = None if mine is None else {
                "cur": mine[1], "each": mine[2], "day": mine[3], "month": mine[4]
            }
            raised, lowered = compare(old, new)
            if raised and not allow_raise:
                raise SupplierLimitError("changed")
            pending = [r for r in raises if r[1] == pid and r[9] == "pending"]
            if not raised and not lowered:
                if changed:
                    self._save(db, version)
                self._log(events)
                return {"status": "same"}
            if lowered:  # applies at once
                values = {f: (old[f] if old else None) for f in FIELDS}
                for f in lowered:
                    values[f] = new[f]
                self._set_fields(db, pid, old["cur"] if old else new["cur"], values)
                for r in pending:  # a waiting raise of a field that is now lower is void
                    keep = [f for f in r[6].split(",") if f and f not in lowered]
                    if keep:
                        db.execute("UPDATE raises SET fields = ? WHERE id = ?", (",".join(keep), r[0]))
                    else:
                        db.execute("UPDATE raises SET status = 'replaced' WHERE id = ?", (r[0],))
                events.append(("supplier_limit_lowered", LOWERED, True))
            seconds = None
            if raised:
                for r in pending:
                    db.execute("UPDATE raises SET status = 'replaced' WHERE id = ?", (r[0],))
                rid = "sr_" + secrets.token_urlsafe(12)
                db.execute(
                    "INSERT INTO raises VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')",
                    (rid, pid, new["cur"], new["each"], new["day"], new["month"],
                     ",".join(raised), now, now + self.wait_seconds),
                )  # fmt: skip
                events.append(("supplier_raise_pending", RAISE_PENDING, False))
                seconds = int(self.wait_seconds)
            self._save(db, version)
        self._log(events)
        if raised:
            call_hook(self.notify, "supplier_limit")
        status = "mixed" if raised and lowered else "waits" if raised else "now"
        return {"status": status, "seconds_left": seconds}

    def cancel(self, raise_id: Any) -> dict[str, Any]:
        """Cancel a waiting raise (before its 24 hours have passed)."""
        if type(raise_id) is not str or not RAISE_ID.fullmatch(raise_id):
            raise SupplierLimitError("There is no such waiting change.")
        self._current()
        with self._tx() as db:
            version, _limits, raises = self._load(db)
            row = next((r for r in raises if r[0] == raise_id and r[9] == "pending"), None)
            if row is None:
                raise SupplierLimitError("There is no such waiting change (or it already started).")
            db.execute("UPDATE raises SET status = 'cancelled' WHERE id = ?", (raise_id,))
            self._save(db, version)
        self._log([("supplier_raise_cancelled", RAISE_CANCELLED, True)])
        finished(self.notify, "supplier_limit", "raise", "cancelled")
        return {"raise_id": raise_id, "cancelled": True}

    def forget(self, payee_id: Any) -> None:
        """A supplier was removed: its limits and waiting raise go too (at once)."""
        pid = self._pid(payee_id)
        self._current()
        with self._tx() as db:
            version, limits, raises = self._load(db)
            if not any(r[0] == pid for r in limits) and not any(
                r[1] == pid and r[9] == "pending" for r in raises
            ):
                return
            db.execute("DELETE FROM limits WHERE payee_id = ?", (pid,))
            db.execute(
                "UPDATE raises SET status = 'cancelled' WHERE payee_id = ? AND status = 'pending'",
                (pid,),
            )
            self._save(db, version)
        self._log([("supplier_limits_forgotten", FORGOTTEN, True)])
        finished(self.notify, "supplier_limit", "raise", "cancelled")

    def waiting(self) -> list[str]:
        _limits, raises = self._current()
        return [r[0] for r in raises if r[9] == "pending"]

    def hold_until(self, until: float) -> int:
        """After a password reset: no waiting raise starts before `until`."""
        with self._tx() as db:
            version, _limits, raises = self._load(db)
            late = [r for r in raises if r[9] == "pending" and r[8] < until]
            for r in late:
                db.execute("UPDATE raises SET active_at = ? WHERE id = ?", (until, r[0]))
            if late:
                self._save(db, version)
        if late:
            self._log([("supplier_raise_held", CHANGES_HELD, False)])
        return len(late)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class DamagedSupplierLimits:
    """Stands in for a store that cannot be read: the supplier limits are ignored, so every
    money action to a trusted supplier waits for the owner (stricter), and the dashboard says
    so. Nothing can be changed."""

    damaged = True

    def __init__(self, reason: str = _DAMAGED) -> None:
        self.reason = reason

    def limits_of(self, _payee_id: Any) -> Any:
        raise ValueError(self.reason)

    def overview(self) -> dict[str, Any]:
        raise ValueError(self.reason)

    def hold_until(self, until: float) -> int:
        return 0

    def forget(self, _payee_id: Any) -> None:
        return None

    def waiting(self) -> list[str]:
        return []

    def close(self) -> None:
        return None
