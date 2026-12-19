"""Switch on an assistant from the dashboard (E-EASY-SETUP part 1).

A card made with "Add assistant" is saved in `orto_new_cards` (orto.job_card.templates).
The business owner switches it on from the dashboard, with no config edit and no restart:

- switching on is LOOSER (an AI gets new permissions): the PIN and an authenticator code
  (no PIN set: the password and a code), then it waits 24 hours ("pending"); a person can
  cancel it before. A dashboard password reset pushes every waiting switch-on back to at
  least 24 hours from the reset. Alert + logbook.
- the card file is read and parsed (JobCard.parse) when it is switched on, and a keyed
  hash of its text is kept; when the 24 hours are over it is read and parsed again: a file
  changed (or gone) in between is refused, the assistant stays off. Once it is on, the
  card file may be edited in place (rules review finding 6): each time the file changes,
  the guard is built again and the card is compared with the rules last applied
  (orto.job_card.card_changes): stricter lines work at once, looser lines wait 24 hours
  (alert, cancellable), and the token stays the same. A file that is gone or does not
  parse any more stops the assistant (logged). Without a logbook (no record of the
  applied rules) an edited card never runs, as before.
- once active, Orto makes the assistant's helper token itself (secrets.token_urlsafe) and
  shows it ONCE on the dashboard; only a keyed hash of it is kept. A new token replaces the
  old one at once (the old one stops working).
- pause / switch off is STRICTER: at once, a plain "Are you sure?". Switch off also forgets
  the token.

The config stays the ceiling: its `job_cards` work as before and win on a name clash, and
`dashboard.switch_on: false` turns all of this off (dashboard-switched assistants then do
not work at all).

The store is a small sealed SQLite file like the trusted website store (key file 0600, a
keyed digest with a version counter over every row, changed in the same transaction; a
changed, deleted or copied-back row is refused and every dashboard-switched assistant is
then blocked; `python -m orto reset-store assistants --yes-i-am-sure` resets it on purpose).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from typing import Any, Callable

from orto.audit import record_decision, register_reasons
from orto.own_secrets import remember as remember_own_secret
from orto.util import get_logger

from .alerts import call_hook
from .card import JobCard, JobCardError
from .customer import SealedStore, open_memory, open_sealed
from .templates import read_card

LOGGER = get_logger()
DEFAULT_FILE = "orto_switched_on.db"
STORE_TAG = b"orto-switched-on-store-v1"
WAIT_SECONDS = 24 * 3600
MAX_ASSISTANTS = 200
TOKEN_PREFIX = "orto_h_"
NAME = re.compile(r"[a-z0-9_-][a-z0-9_.-]{0,63}")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS assistants (
    helper TEXT PRIMARY KEY, status TEXT NOT NULL, text_mac TEXT NOT NULL,
    requested REAL NOT NULL, active_at REAL NOT NULL, token_mac TEXT NOT NULL,
    changed REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
# status: pending (waits 24 h) | active | paused | off | cancelled | refused (card changed)

SWITCH_ON_PENDING = (
    "A person asked to switch on a new assistant from the dashboard; it starts after 24 hours."
)
SWITCHED_ON = "An assistant switched on from the dashboard is now on (24 hours have passed)."
SWITCH_ON_CANCELLED = "A person cancelled a waiting switch-on of an assistant."
CARD_CHANGED = (
    "An assistant switched on from the dashboard was refused: its card file was changed or "
    "removed after it was switched on."
)
PAUSED = "A person paused an assistant switched on from the dashboard; this applies at once."
SWITCHED_OFF = (
    "A person switched off an assistant switched on from the dashboard; this applies at once "
    "and its token no longer works."
)
TOKEN_MADE = (
    "Orto made a new assistant token for an assistant switched on from the dashboard (shown "
    "once; an older token no longer works)."
)
SWITCH_ON_HELD = (
    "The dashboard password was reset: every waiting switch-on of an assistant waits at least "
    "24 hours from the reset."
)
STORE_DAMAGED = (
    "Blocked: the store of assistants switched on from the dashboard was changed outside "
    "Orto, so Orto will not guess which of them are on."
)
register_reasons(
    [SWITCH_ON_PENDING, SWITCHED_ON, SWITCH_ON_CANCELLED, CARD_CHANGED, PAUSED, SWITCHED_OFF,
     TOKEN_MADE, SWITCH_ON_HELD, STORE_DAMAGED]
)  # fmt: skip
_DAMAGED = (
    "switched-on assistant store: a row was changed, deleted or copied back outside Orto "
    "(damaged or tampered); Orto will not guess which assistants are on. To reset on purpose, "
    "stop Orto and run: python -m orto reset-store assistants --yes-i-am-sure (this is "
    "written to the logbook)."
)


class SwitchError(ValueError):
    """A plain-words reason a switch-on, pause or switch-off cannot be made."""


class SwitchOnStore(SealedStore):
    def __init__(
        self,
        path: str | None = None,
        cards_dir: str | None = None,
        audit: Any = None,
        memory_only: bool = False,
    ) -> None:
        """path: SQLite file. cards_dir: the folder of new cards (orto_new_cards).
        memory_only=True: no file (a restart forgets everything; for checks)."""
        if path is None:
            if not memory_only:
                raise ValueError(
                    "switched-on assistant store: give a file (memory_only=True keeps nothing)"
                )
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
            created = True
        else:
            self._key, self._conn, created, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "switched-on assistant store", audit, "assistants"
            )
        self.path = path
        self.cards_dir = cards_dir
        self.audit = audit
        self.wait_seconds = WAIT_SECONDS
        self.clock = time.time
        self._lock = threading.Lock()
        self.notify: Any = None  # phone alerts (orto.job_card.alerts)
        self._open_state(created, _DAMAGED, lambda db: self._save(db, 0))

    # ---- keyed digest -----------------------------------------------------------------

    def text_mac(self, helper: str, text: str) -> str:
        """Keyed hash of a card's text (bound to the assistant's name)."""
        return self._mac("card-text", helper, hashlib.sha256(text.encode("utf-8")).hexdigest())

    def _token_mac(self, token: str) -> str:
        return self._mac("helper-token", hashlib.sha256(token.encode("utf-8")).hexdigest())

    @staticmethod
    def _rows(db) -> list[list]:
        return [
            list(r)
            for r in db.execute(
                "SELECT helper, status, text_mac, requested, active_at, token_mac, changed "
                "FROM assistants ORDER BY helper"
            )
        ]

    def _load(self, db) -> tuple[int, list]:
        version, digest = self._read_state(db, _DAMAGED)
        rows = self._rows(db)
        if not hmac.compare_digest(digest, self._mac("switched-on", version, rows)):
            raise ValueError(_DAMAGED)
        return version, rows

    def _save(self, db, version: int) -> None:
        digest = self._mac("switched-on", version + 1, self._rows(db))
        db.execute(
            "INSERT INTO meta VALUES ('state', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (f"{version + 1}:{digest}",),
        )

    def _log(self, events: list) -> None:
        for rule, reason, helper, allowed in events:
            record_decision(
                self.audit, content=None, check="assistant", allowed=allowed, reason=reason,
                rule=rule, risk=0.3, subject=helper, helper_id=helper,
            )  # fmt: skip

    # ---- the card file ------------------------------------------------------------------

    def read(self, helper: Any) -> tuple[str, JobCard]:
        """(text, card) of a saved new card, parsed by the normal parser. Raises
        SwitchError with a plain reason."""
        if type(helper) is not str or not NAME.fullmatch(helper):
            raise SwitchError("There is no such new card.")
        if self.cards_dir is None:
            raise SwitchError("Switching on needs the logbook on (the cards are kept next to it).")
        try:
            text = read_card(self.cards_dir, helper)
            card = JobCard.parse(text, source=f"the rules of '{helper}'")
        except JobCardError as exc:
            raise SwitchError(str(exc)) from None
        if card.helper_id != helper:
            raise SwitchError(
                f"The card file '{helper}' names another assistant ('{card.helper_id}')."
            )
        return text, card

    def verified_card(self, helper: str, text_mac: str) -> JobCard:
        """The card, read and parsed again, only if its text is still the one that was
        switched on. Raises SwitchError otherwise."""
        text, card = self.read(helper)
        if not hmac.compare_digest(self.text_mac(helper, text), text_mac):
            raise SwitchError(f"The card file of '{helper}' was changed after it was switched on.")
        return card

    # ---- inside one transaction -------------------------------------------------------

    def _activate(self, db, rows: list, now: float, events: list) -> bool:
        """Waiting switch-ons whose 24 hours are over become active, if the card file is
        still exactly the one that was switched on (else refused). True if any changed."""
        done = False
        for helper, status, text_mac, _req, active_at, _tok, _ch in rows:
            if status != "pending" or active_at > now:
                continue
            try:
                self.verified_card(helper, text_mac)
                new, event = "active", ("assistant_switched_on", SWITCHED_ON, helper, True)
            except SwitchError:
                new, event = "refused", ("assistant_card_changed", CARD_CHANGED, helper, False)
            db.execute(
                "UPDATE assistants SET status = ?, changed = ? WHERE helper = ?",
                (new, now, helper),
            )
            events.append(event)
            done = True
        return done

    def _current(self, db, now: float, events: list) -> tuple[int, list]:
        version, rows = self._load(db)
        if self._activate(db, rows, now, events):
            self._save(db, version)
            version += 1
            rows = self._rows(db)
        return version, rows

    def _after(self, events: list) -> None:
        self._log(events)
        if any(e[0] == "assistant_switched_on" for e in events):
            call_hook(self.notify, "assistant_on")

    # ---- the guard's side ---------------------------------------------------------------

    def lookup(self, token: Any) -> tuple[str, str] | None:
        """(helper, text_mac) of the ACTIVE assistant this helper token belongs to, else
        None. Raises ValueError if the store was changed outside Orto."""
        if type(token) is not str or not token.startswith(TOKEN_PREFIX) or len(token) > 200:
            return None
        wanted = self._token_mac(token)
        now = self.clock()
        events: list = []
        with self._tx() as db:
            _v, rows = self._current(db, now, events)
        self._after(events)
        found = None
        for helper, status, text_mac, _req, _act, token_mac, _ch in rows:
            if token_mac and hmac.compare_digest(token_mac, wanted) and status == "active":
                found = (helper, text_mac)
        return found

    def switched_card(
        self, helper: Any, statuses: tuple = ("active", "paused")
    ) -> tuple[str, str] | None:
        """(helper, text_mac) of an assistant switched on from the dashboard whose status is
        one of `statuses` (default: active or paused), else None. Raises ValueError if the
        store was changed outside Orto."""
        if type(helper) is not str:
            return None
        now = self.clock()
        events: list = []
        with self._tx() as db:
            _v, rows = self._current(db, now, events)
        self._after(events)
        for name, status, text_mac, _req, _act, _tok, _ch in rows:
            if name == helper and status in statuses:
                return name, text_mac
        return None

    # ---- the person's side --------------------------------------------------------------

    def overview(self) -> dict[str, dict[str, Any]]:
        """helper -> {status, seconds_left, has_token} (a due switch-on is activated here)."""
        now = self.clock()
        events: list = []
        with self._tx() as db:
            _v, rows = self._current(db, now, events)
        self._after(events)
        return {
            r[0]: {
                "status": r[1],
                "seconds_left": max(0, int(r[4] - now)) if r[1] == "pending" else 0,
                "has_token": bool(r[5]),
            }
            for r in rows
        }

    def switch_on(
        self, helper: Any, shown_mac: str, taken: Any = (), card_check: Callable | None = None
    ) -> dict[str, Any]:
        """Start switching on a saved card: pending for 24 hours (cancellable). shown_mac:
        the keyed hash of the text the person saw on the "Are you sure?" page; a file
        changed since is refused. taken: names the config already uses (they win)."""
        text, card = self.read(helper)
        if helper in taken:
            raise SwitchError(
                f"'{helper}' is already an assistant in the server's config; the config wins."
            )
        if type(shown_mac) is not str or not hmac.compare_digest(
            self.text_mac(helper, text), shown_mac
        ):
            raise SwitchError(
                f"The card file of '{helper}' changed while you looked. Nothing was switched "
                "on. Please look again."
            )
        if card_check is not None:
            card_check(card)
        now = self.clock()
        events: list = []
        problem = None
        result: dict[str, Any] = {}
        with self._tx() as db:
            version, rows = self._current(db, now, events)
            row = next((r for r in rows if r[0] == helper), None)
            if row is not None and row[1] == "active":
                problem = SwitchError(f"'{helper}' is already on.")
            elif row is not None and row[1] == "pending":
                result = {"helper": helper, "status": "waits",
                          "seconds_left": max(0, int(row[4] - now))}  # fmt: skip
            elif row is None and len(rows) >= MAX_ASSISTANTS:
                problem = SwitchError(f"At most {MAX_ASSISTANTS} assistants can be switched on.")
            else:
                token_mac = row[5] if row is not None else ""
                db.execute(
                    "INSERT INTO assistants VALUES (?, 'pending', ?, ?, ?, ?, ?) "
                    "ON CONFLICT (helper) DO UPDATE SET status = 'pending', "
                    "text_mac = excluded.text_mac, requested = excluded.requested, "
                    "active_at = excluded.active_at, changed = excluded.changed",
                    (helper, self.text_mac(helper, text), now, now + self.wait_seconds,
                     token_mac, now),
                )  # fmt: skip
                self._save(db, version)
                events.append(("assistant_switch_on_pending", SWITCH_ON_PENDING, helper, False))
                result = {"helper": helper, "status": "waits",
                          "seconds_left": int(self.wait_seconds), "new": True}  # fmt: skip
        self._after(events)
        if problem is not None:
            raise problem
        if result.get("new"):
            call_hook(self.notify, "assistant_switch_on")
        return result

    def _set_status(self, helper: Any, allowed_from: tuple, new: str, event: tuple,
                    forget_token: bool = False) -> dict[str, Any]:  # fmt: skip
        if type(helper) is not str or not NAME.fullmatch(helper):
            raise SwitchError("There is no such assistant.")
        now = self.clock()
        events: list = []
        with self._tx() as db:
            version, rows = self._current(db, now, events)
            row = next((r for r in rows if r[0] == helper), None)
            if row is None or row[1] not in allowed_from:
                problem = SwitchError("That assistant is not in a state where this can be done.")
            else:
                problem = None
                db.execute(
                    "UPDATE assistants SET status = ?, changed = ?"
                    + (", token_mac = ''" if forget_token else "")
                    + " WHERE helper = ?",
                    (new, now, helper),
                )
                self._save(db, version)
                events.append((event[0], event[1], helper, event[2]))
        self._after(events)
        if problem is not None:
            raise problem
        return {"helper": helper, "status": new}

    def cancel(self, helper: Any) -> dict[str, Any]:
        """Cancel a waiting switch-on (stricter: at once)."""
        return self._set_status(
            helper, ("pending",), "cancelled",
            ("assistant_switch_on_cancelled", SWITCH_ON_CANCELLED, False),
        )  # fmt: skip

    def pause(self, helper: Any) -> dict[str, Any]:
        """Pause an assistant that is on (stricter: at once; its token is kept, switching
        it on again waits 24 hours)."""
        return self._set_status(helper, ("active",), "paused", ("assistant_paused", PAUSED, False))

    def switch_off(self, helper: Any) -> dict[str, Any]:
        """Switch an assistant off (stricter: at once); its token is forgotten."""
        return self._set_status(
            helper, ("active", "paused", "pending", "refused", "cancelled"), "off",
            ("assistant_switched_off", SWITCHED_OFF, False), forget_token=True,
        )  # fmt: skip

    def make_token(self, helper: Any) -> str:
        """A new helper token for an ACTIVE assistant: returned once, only its keyed hash
        is kept; an older token stops working at once."""
        if type(helper) is not str or not NAME.fullmatch(helper):
            raise SwitchError("There is no such assistant.")
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        remember_own_secret(token)  # an action that would send it out is blocked
        now = self.clock()
        events: list = []
        with self._tx() as db:
            version, rows = self._current(db, now, events)
            row = next((r for r in rows if r[0] == helper), None)
            if row is None or row[1] != "active":
                ok = False
            else:
                db.execute(
                    "UPDATE assistants SET token_mac = ?, changed = ? WHERE helper = ?",
                    (self._token_mac(token), now, helper),
                )
                self._save(db, version)
                events.append(("assistant_token_made", TOKEN_MADE, helper, True))
                ok = True
        self._after(events)
        if not ok:
            raise SwitchError("A token is only made for an assistant that is on.")
        return token

    def hold_until(self, until: float) -> int:
        """After a password reset: no waiting switch-on becomes active before `until`."""
        with self._tx() as db:
            version, rows = self._load(db)
            late = [r for r in rows if r[1] == "pending" and r[4] < until]
            if late:
                db.execute(
                    "UPDATE assistants SET active_at = ? WHERE status = 'pending' "
                    "AND active_at < ?",
                    (until, until),
                )
                self._save(db, version)
        if late:
            self._log([("assistant_switch_on_held", SWITCH_ON_HELD, "all", False)])
        return len(late)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class SwitchedOn:
    """The guard's side in the API: the helper token of a request -> the guard of that
    dashboard-switched assistant. Every request asks the store (so a pause in one worker
    applies at once in every worker); a guard is built the first time an active card is
    used, after its file was read and checked again (an edited file is refused)."""

    def __init__(self, store: SwitchOnStore, make_guard: Callable[[JobCard], Any],
                 config_names: Any = (), card_check: Callable | None = None,
                 changes: Any = None) -> None:  # fmt: skip
        """changes: the record of the rules last applied (orto.job_card.card_changes.
        CardChanges). With it, a card edited AFTER it was switched on and used is used:
        stricter lines at once, looser lines after 24 hours. Without it (or for a card
        edited before its first use) an edited card is refused."""
        self.store = store
        self.changes = changes
        self.card_check = card_check  # raises SwitchError for a card that may not start
        self.make_guard = make_guard
        self.config_names = frozenset(config_names)
        self._guards: dict[str, tuple[str, Any]] = {}
        self._lock = threading.Lock()
        self._refused: set[tuple[str, str]] = set()

    def guard_for_token(self, token: Any) -> tuple[str, Any] | None:
        """(helper, guard) for an active assistant's token, else None. Raises ValueError
        if the store is damaged."""
        return self._guard_of(self.store.lookup(token))

    def guard_for_helper(self, helper: Any) -> Any:
        """The guard of an active or paused dashboard assistant (for its money-limits page:
        the same guard, so the same shared limit store and assistant rules ceiling), else None.
        Raises ValueError if the store is damaged."""
        found = self._guard_of(self.store.switched_card(helper))
        return found[1] if found is not None else None

    def guards(self) -> list[Any]:
        """The guards built so far (their stores, e.g. waiting money raises)."""
        with self._lock:
            return [g for _mac, g in self._guards.values()]

    def _refuse(self, helper: str, mac: str) -> None:
        if (helper, mac) not in self._refused:
            self._refused.add((helper, mac))
            self.store._log([("assistant_card_changed", CARD_CHANGED, helper, False)])

    def _edited_card(self, helper: str, text_mac: str) -> tuple[str, JobCard | None]:
        """(keyed hash of the file now, its card or None if it may not run). The exact
        text that was switched on starts the record of applied rules (once per
        switch-on); an edited text runs only once that record started from this switch-on
        (an edit made before the first use is refused, as before)."""
        try:
            text, card = self.store.read(helper)
        except SwitchError:
            return "gone", None
        mac = self.store.text_mac(helper, text)
        with self._lock:
            cached = self._guards.get(helper)
            if cached is not None and cached[0] == mac:
                return mac, card
        try:
            if hmac.compare_digest(mac, text_mac):
                self.changes.approve(card, text_mac)
            else:
                key = self.changes.approved_key(helper)
                if key is None or not hmac.compare_digest(key, text_mac):
                    return mac, None
        except Exception as exc:  # noqa: BLE001 (damaged record: the assistant stays off)
            LOGGER.error("Rules file record check failed", error_type=type(exc).__name__)
            return mac, None
        return mac, card

    def _guard_of(self, found: tuple[str, str] | None) -> tuple[str, Any] | None:
        if found is None:
            return None
        helper, text_mac = found
        if helper in self.config_names:  # the config wins on a name clash
            return None
        mac = text_mac
        card = None
        if self.changes is not None:
            mac, card = self._edited_card(helper, text_mac)
        with self._lock:
            cached = self._guards.get(helper)
            if cached is not None and cached[0] == mac:
                return helper, cached[1]
        if self.changes is not None:
            if card is None:
                self._refuse(helper, mac)
                return None
        else:
            try:
                card = self.store.verified_card(helper, text_mac)
            except SwitchError:
                self._refuse(helper, mac)
                return None
        try:
            guard = self.make_guard(card)
        except Exception as exc:  # noqa: BLE001 (a card that cannot start is refused)
            LOGGER.error("Switched-on assistant cannot start", error_type=type(exc).__name__)
            guard = None
        if guard is None:
            return None
        with self._lock:
            self._guards[helper] = (mac, guard)
        return helper, guard
