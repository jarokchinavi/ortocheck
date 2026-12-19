"""On/Off switches for the OPTIONAL products of the Guard (the Products tab).

Only a few products may be switched off (OPTIONAL below). The checks Orto needs to stay
safe (ALWAYS_ON below: the allowed-actions list, the secrets block, the money limits, the job
card rules, the logbook) have no switch at all: nothing in this file, and no page, route or
key can turn them off.

- ON works at once (it is the safe direction).
- OFF is the looser direction: the owner asks for it on the dashboard with the PIN and a
  code from the authenticator app (the password when no PIN is set), then it WAITS 24 hours.
  Until then it can be cancelled, and the check keeps running.
- Exception (IMMEDIATE_OFF): Trusted recipients. Switching it OFF makes Orto STRICTER (mail
  to any address other than the customer's own waits for the owner's Yes, as if the list were
  empty), so OFF still needs the PIN and a code but works AT ONCE (`switch_off_now`). Switching
  it back ON works at once; the addresses on the list keep their own 24-hour rules.
- Only the dashboard changes a switch. The admin key and the assistants have no way to.
- The guard reads the switch at every decision (`is_off`), so a change works without a
  restart. Damaged, changed, deleted or copied-back data means every check stays ON.

The switches are kept in a small sealed SQLite file like the other stores (key file 0600, a
keyed tag that ties the file to its key, a write counter the logbook checks, one keyed digest
with a version over every row; `python -m orto reset-store check_switches --yes-i-am-sure`
resets it on purpose, and then every check is on). Every request, cancel, change and the
moment an OFF starts is written to the logbook.
"""

from __future__ import annotations

import hmac
import threading
import time
from typing import Any

from orto.audit import record_decision, register_reasons
from orto.util import get_logger

from .alerts import call_hook, finished
from .customer import SealedStore, open_memory, open_sealed

LOGGER = get_logger()
DEFAULT_FILE = "orto_check_switches.db"
STORE_TAG = b"orto-check-switches-store-v1"
WAIT_SECONDS = 24 * 3600

# name -> (title, plain-words text). The ONLY checks that may be switched off.
OPTIONAL: dict[str, tuple[str, str]] = {
    "links": (
        "Link check",
        "Looks at every link in an action: look-alike and known-bad websites, and websites "
        "that lead into your own network. The websites you trust are always checked.",
    ),
    "sensitive": (
        "Sensitive-data warning",
        "Holds an action that carries a card number, a bank account number (IBAN) or an ID "
        "number for your Yes. Switched off, the Warning words go off with it, and an "
        "assistant that has no rules from you no longer has these numbers blocked.",
    ),
    "words": (
        "Warning words",
        "A message with one of your warning words waits for your Yes. Needs the Sensitive-data warning to be on.",
    ),
    "recipients": (
        "Trusted recipients",
        "A message to an address on your trusted list goes out without waiting. Switched off, "
        "every address except the customer's own waits for your Yes.",
    ),
}
# Switching these OFF makes Orto stricter: PIN + code, but at once (no 24 hours).
IMMEDIATE_OFF = frozenset({"recipients"})
# Always on: no button, no way to switch off.
ALWAYS_ON: tuple[tuple[str, str], ...] = (
    ("Allowed actions list", "An action that is not on the list is blocked."),
    ("Secrets block", "Passwords, keys and tokens never leave."),
    ("Money limits", "Refunds and payments stay inside your limits."),
    ("Assistant rules", "Each assistant only does what its rules say."),
    ("Logbook", "Every decision is written down."),
)

REQUESTED = "A person asked to switch a product off; it is switched off after 24 hours."
CANCELLED = "A person cancelled a waiting switch-off of a product; the product stays on."
APPLIED = "A product was switched off (24 hours had passed)."
SWITCHED_ON = "A person switched a product on; this works at once."
CHANGES_HELD = (
    "The dashboard password was reset: every waiting switch-off of a product waits at least "
    "24 hours from the reset."
)
SWITCHED_OFF_NOW = (
    "A person switched a product off that makes Orto stricter (trusted recipients); this "
    "works at once."
)
register_reasons([REQUESTED, CANCELLED, APPLIED, SWITCHED_ON, CHANGES_HELD, SWITCHED_OFF_NOW])
_SCHEMA = """
CREATE TABLE IF NOT EXISTS switches (
    name TEXT PRIMARY KEY, state TEXT NOT NULL, off_at REAL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
_DAMAGED = (
    "check switches store: a row was changed, deleted or copied back outside Orto (damaged "
    "or tampered); every check stays on. To reset on purpose, stop Orto and run: python -m "
    "orto reset-store check_switches --yes-i-am-sure (this is written to the logbook)."
)


class SwitchError(ValueError):
    """A plain-words reason a switch cannot be changed."""


def _known(name: Any) -> str:
    if type(name) is not str or name not in OPTIONAL:
        raise SwitchError("There is no such product, or it cannot be switched.")
    return name


class CheckSwitches(SealedStore):
    def __init__(
        self, path: str | None = None, audit: Any = None, memory_only: bool = False
    ) -> None:
        """path: SQLite file. memory_only=True: no file (a restart switches everything on)."""
        if path is None:
            if not memory_only:
                raise ValueError("check switches store: give a file (memory_only=True keeps nothing)")
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
            created = True
        else:
            self._key, self._conn, created, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "check switches store", audit, "check_switches"
            )
        self.path = path
        self.audit = audit
        self.wait_seconds = WAIT_SECONDS
        self.clock = time.time
        self._lock = threading.Lock()
        self.notify: Any = None  # phone alerts (orto.job_card.alerts)
        self._open_state(created, _DAMAGED, lambda db: self._save(db, 0))

    # ---- keyed digest ---------------------------------------------------------------------

    @staticmethod
    def _rows(db) -> list:
        return [list(r) for r in db.execute("SELECT name, state, off_at FROM switches ORDER BY name")]

    def _load(self, db) -> tuple[int, list]:
        version, digest = self._read_state(db, _DAMAGED)
        rows = self._rows(db)
        if not hmac.compare_digest(digest, self._mac("check-switches", version, rows)):
            raise ValueError(_DAMAGED)
        if any(r[0] not in OPTIONAL or r[1] not in ("on", "off") for r in rows):
            raise ValueError(_DAMAGED)
        return version, rows

    def _save(self, db, version: int) -> None:
        digest = self._mac("check-switches", version + 1, self._rows(db))
        db.execute(
            "INSERT INTO meta VALUES ('state', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (f"{version + 1}:{digest}",),
        )

    def _log(self, events: list) -> None:
        for name, rule, reason, allowed in events:
            record_decision(
                self.audit, content=None, check="check_switches", allowed=allowed,
                reason=reason, rule=rule, risk=0.3, subject=name,
            )  # fmt: skip

    def _current(self) -> dict[str, list]:
        """name -> [name, state, off_at], after a waiting OFF whose 24 hours are over starts.
        Raises ValueError when the store is damaged."""
        now = self.clock()
        events: list = []
        with self._tx() as db:
            version, rows = self._load(db)
            changed = False
            for row in rows:
                if row[1] == "on" and row[2] is not None and row[2] <= now:
                    db.execute(
                        "UPDATE switches SET state = 'off', off_at = NULL WHERE name = ?",
                        (row[0],),
                    )
                    row[1], row[2] = "off", None
                    events.append((row[0], "check_off_applied", APPLIED, False))
                    changed = True
            if changed:
                self._save(db, version)
        self._log(events)
        return {r[0]: r for r in rows}

    # ---- the guard's side -------------------------------------------------------------------

    def is_off(self, name: str) -> bool:
        """Is this optional check switched off right now? Raises ValueError if the store is
        damaged (the caller then keeps the check ON)."""
        if name not in OPTIONAL:
            return False
        row = self._current().get(name)
        return row is not None and row[1] == "off"

    # ---- the person's side ------------------------------------------------------------------

    def overview(self) -> list[dict[str, Any]]:
        """Every optional check: name, title, text, off?, seconds until a waiting OFF."""
        rows = self._current()
        now = self.clock()
        out = []
        for name, (title, text) in OPTIONAL.items():
            row = rows.get(name)
            waiting = row is not None and row[1] == "on" and row[2] is not None
            out.append({
                "name": name, "title": title, "text": text,
                "off": row is not None and row[1] == "off",
                "immediate": name in IMMEDIATE_OFF,
                "seconds_left": max(0, int(row[2] - now)) if waiting else None,
            })  # fmt: skip
        return out

    def _set(self, name: str, state: str, off_at: float | None) -> None:
        with self._tx() as db:
            version, _rows = self._load(db)
            db.execute(
                "INSERT INTO switches VALUES (?, ?, ?) ON CONFLICT (name) DO UPDATE SET "
                "state = excluded.state, off_at = excluded.off_at",
                (name, state, off_at),
            )
            self._save(db, version)

    def request_off(self, name: Any) -> dict[str, Any]:
        """Ask to switch a product off: it keeps running for 24 hours (cancellable). The
        checks are made inside the transaction: a second request cannot move the first start."""
        name = _known(name)
        if name in IMMEDIATE_OFF:
            raise SwitchError("This product switches off at once, not after 24 hours.")
        self._current()  # a switch-off whose 24 hours are over is carried out first
        with self._tx() as db:
            version, rows = self._load(db)
            row = next((r for r in rows if r[0] == name), None)
            if row is not None and row[1] == "off":
                raise SwitchError("This product is already off.")
            if row is not None and row[2] is not None:
                raise SwitchError("A switch-off is already waiting for this product.")
            db.execute(
                "INSERT INTO switches VALUES (?, ?, ?) ON CONFLICT (name) DO UPDATE SET "
                "state = excluded.state, off_at = excluded.off_at",
                (name, "on", self.clock() + self.wait_seconds),
            )
            self._save(db, version)
        self._log([(name, "check_off_requested", REQUESTED, False)])
        call_hook(self.notify, "check_off")
        return {"name": name, "seconds_left": int(self.wait_seconds)}

    def switch_off_now(self, name: Any) -> dict[str, Any]:
        """Switch off a product whose OFF makes Orto stricter (IMMEDIATE_OFF): at once."""
        name = _known(name)
        if name not in IMMEDIATE_OFF:
            raise SwitchError("This product switches off after 24 hours.")
        row = self._current().get(name)
        if row is not None and row[1] == "off":
            raise SwitchError("This product is already off.")
        self._set(name, "off", None)
        self._log([(name, "check_off_now", SWITCHED_OFF_NOW, True)])
        return {"name": name, "off": True}

    def off_names(self) -> frozenset[str]:
        """The products that are switched off right now. Raises ValueError if damaged."""
        return frozenset(n for n, r in self._current().items() if r[1] == "off")

    def cancel(self, name: Any) -> dict[str, Any]:
        """Cancel a waiting OFF."""
        name = _known(name)
        row = self._current().get(name)
        if row is None or row[1] != "on" or row[2] is None:
            raise SwitchError("No switch-off is waiting for this product.")
        self._set(name, "on", None)
        self._log([(name, "check_off_cancelled", CANCELLED, True)])
        finished(self.notify, "check_off", name, "cancelled")
        return {"name": name, "cancelled": True}

    def turn_on(self, name: Any) -> dict[str, Any]:
        """Switch a check on: at once (also drops a waiting OFF)."""
        name = _known(name)
        row = self._current().get(name)
        if row is None or (row[1] == "on" and row[2] is None):
            raise SwitchError("This product is already on.")
        self._set(name, "on", None)
        self._log([(name, "check_switched_on", SWITCHED_ON, True)])
        finished(self.notify, "check_off", name, "cancelled")
        return {"name": name, "off": False}

    def waiting(self) -> list[str]:
        return [n for n, r in self._current().items() if r[1] == "on" and r[2] is not None]

    def hold_until(self, until: float) -> int:
        """After a password reset: no waiting OFF starts before `until`."""
        with self._tx() as db:
            version, rows = self._load(db)
            late = [r for r in rows if r[1] == "on" and r[2] is not None and r[2] < until]
            for r in late:
                db.execute("UPDATE switches SET off_at = ? WHERE name = ?", (until, r[0]))
            if late:
                self._save(db, version)
        if late:
            self._log([(r[0], "check_off_held", CHANGES_HELD, False) for r in late])
        return len(late)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
