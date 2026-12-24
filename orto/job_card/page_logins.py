"""Logins and "Are you sure?" steps of the /approvals page, kept in a small SQLite file so a
restart neither logs everyone out nor forgets the growing wait after wrong logins.

Only keyed hashes are stored: the login cookie, the confirm tokens and the client
addresses never appear in the file as they are (the key is in `<file>.key`, mode 0600).
The CSRF token of a login is not stored at all: it is derived from the login cookie with
the key. The file is opened like the other stores (O_NOFOLLOW, 0600, a keyed tag that ties
it to its key, never reset by itself; `python -m orto reset-store logins --yes-i-am-sure`
resets it on purpose and writes that to the logbook). Without a file everything lives in
memory and a restart forgets it (a WARNING says so).

A keyed fingerprint of the admin token is kept too: when the token changes (for example
after a leak), the next start logs everyone out and wipes open confirm steps (written to
the logbook). Expiry is enforced on every read; a confirm token is taken (checked and deleted) inside one
`BEGIN IMMEDIATE` transaction, so it works once only, also across processes.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from typing import Any

from orto.audit import record_decision, register_reasons
from orto.own_secrets import remember as remember_own_secret
from orto.util import get_logger

from .customer import TxStore, open_memory, open_sealed

LOGGER = get_logger()
DEFAULT_FILE = "orto_page_logins.db"
STORE_TAG = b"orto-page-login-store-v1"

SESSION_SECONDS = 12 * 3600
MAX_SESSIONS = 200
FREE_TRIES = 5  # wrong logins per client address before it must wait
MAX_WAIT = 900  # the wait doubles with each further wrong login, up to this many seconds
FORGET_AFTER = 3600  # an address without wrong logins for this long starts fresh
MAX_TRACKED = 10_000  # addresses remembered at most (oldest forgotten first)
CONFIRM_SECONDS = 300
MAX_CONFIRMS = 500
LOGINS_WIPED = "The admin token changed, so every approvals page login was logged out."
register_reasons([LOGINS_WIPED])

_SCHEMA = """
CREATE TABLE IF NOT EXISTS logins (sid TEXT PRIMARY KEY, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS confirms (
    token TEXT PRIMARY KEY, sid TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
    expires REAL NOT NULL, made REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS failed (
    addr TEXT PRIMARY KEY, count INTEGER NOT NULL, last REAL NOT NULL, wait_until REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS failed_last ON failed (last);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


class PageLoginStore(TxStore):
    """Page logins, CSRF tokens, confirm tokens and the per-address login wait."""

    def __init__(self, path: str | None = None, audit: Any = None) -> None:
        if path is None:
            LOGGER.warning(
                "Approvals page logins are kept in memory only: a restart logs everyone out "
                "(turn on the logbook to keep them in a file)"
            )
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
        else:
            self._key, self._conn, _new, self._seal = open_sealed(
                path,
                _SCHEMA,
                STORE_TAG,
                "page login store",
                audit,
                "logins",
                sealed_tables=("logins", "confirms", "failed"),
            )
        self.path = path
        self._lock = threading.Lock()
        self.clock = time.time
        self.max_tracked = MAX_TRACKED

    def _hash(self, kind: str, value: str) -> str:
        data = f"{kind}:{value}".encode("utf-8", "replace")
        return hmac.new(self._key, data, hashlib.sha256).hexdigest()

    # ---- the admin credential the logins were made with --------------------------------

    def bind_admin(self, credential: str | None, audit: Any = None) -> bool:
        """Call at start with the admin credential. The store keeps only a keyed
        fingerprint of it; when it differs from the one of the last start (the token was
        changed, e.g. after a leak), every login and open "Are you sure?" step is wiped,
        and that is logged and written to the logbook. Returns True if wiped."""
        mark = self._hash("admin", credential or "")
        with self._tx() as db:
            row = db.execute("SELECT v FROM meta WHERE k = 'admin'").fetchone()
            changed = row is None or not hmac.compare_digest(str(row[0]), mark)
            wiped = 0
            if changed:
                wiped = db.execute("DELETE FROM logins").rowcount
                wiped += db.execute("DELETE FROM confirms").rowcount
                db.execute(
                    "INSERT INTO meta VALUES ('admin', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
                    (mark,),
                )
        if changed and (row is not None or wiped):  # pyright: ignore
            LOGGER.warning("The admin token changed: every approvals page login was logged out")
            record_decision(
                audit,
                content=None,
                check="store",
                allowed=True,
                reason=LOGINS_WIPED,
                rule="logins_wiped",
                risk=0.0,
                subject="logins",
            )
            return True
        return False

    # ---- logins ---------------------------------------------------------------------

    def new(self) -> str:
        """A new login: returns the cookie value (only its keyed hash is stored)."""
        now = self.clock()
        sid = secrets.token_urlsafe(32)
        remember_own_secret(sid, 24 * 3600)  # an action that would send it out is blocked
        with self._tx() as db:
            db.execute("DELETE FROM logins WHERE expires <= ?", (now,))
            extra = db.execute("SELECT COUNT(*) FROM logins").fetchone()[0] - MAX_SESSIONS + 1
            if extra > 0:  # oldest login goes first
                db.execute(
                    "DELETE FROM logins WHERE sid IN "
                    "(SELECT sid FROM logins ORDER BY expires LIMIT ?)",
                    (extra,),
                )
            db.execute(
                "INSERT INTO logins VALUES (?, ?)", (self._hash("sid", sid), now + SESSION_SECONDS)
            )
        return sid

    def _valid(self, sid: str | None) -> bool:
        if not sid or type(sid) is not str or len(sid) > 200:
            return False
        key = self._hash("sid", sid)
        with self._tx() as db:
            row = db.execute("SELECT expires FROM logins WHERE sid = ?", (key,)).fetchone()
            if row is not None and row[0] <= self.clock():
                db.execute("DELETE FROM logins WHERE sid = ?", (key,))
                row = None
        return row is not None  # pyright: ignore

    def csrf(self, sid: str | None) -> str | None:
        """The CSRF token of a valid login (derived from it with the key), else None."""
        if not self._valid(sid):
            return None
        return self._hash("csrf", sid)[:43]  # pyright: ignore

    def csrf_ok(self, sid: str | None, given: str | None) -> bool:
        expected = self.csrf(sid)
        return expected is not None and hmac.compare_digest(
            (given or "").encode("utf-8"), expected.encode("utf-8")
        )

    def drop(self, sid: str | None) -> None:
        """Log out: the login and its open confirm steps are gone."""
        if not sid or type(sid) is not str:
            return
        key = self._hash("sid", sid)
        with self._tx() as db:
            db.execute("DELETE FROM logins WHERE sid = ?", (key,))
            db.execute("DELETE FROM confirms WHERE sid = ?", (key,))

    def count_logins(self) -> int:  # pyright: ignore
        with self._tx() as db:
            return db.execute("SELECT COUNT(*) FROM logins").fetchone()[0]

    # ---- the growing wait after wrong logins (per client address) ----------------------

    def too_many_failures(self, address: str) -> bool:
        """This address must wait (wrong logins from other addresses never count here)."""
        now = self.clock()
        key = self._hash("addr", address)
        with self._tx() as db:
            row = db.execute(
                "SELECT last, wait_until FROM failed WHERE addr = ?", (key,)
            ).fetchone()
            if row is not None and row[0] < now - FORGET_AFTER:
                db.execute("DELETE FROM failed WHERE addr = ?", (key,))
                return False
        return row is not None and row[1] > now  # pyright: ignore

    def failed(self, address: str) -> None:
        now = self.clock()
        key = self._hash("addr", address)
        with self._tx() as db:
            row = db.execute("SELECT count, last FROM failed WHERE addr = ?", (key,)).fetchone()
            count = 1 if row is None or row[1] < now - FORGET_AFTER else row[0] + 1
            wait = now + min(2 ** (count - FREE_TRIES), MAX_WAIT) if count >= FREE_TRIES else 0.0
            db.execute(
                "INSERT INTO failed VALUES (?, ?, ?, ?) ON CONFLICT (addr) DO UPDATE SET "
                "count = excluded.count, last = excluded.last, wait_until = excluded.wait_until",
                (key, count, now, wait),
            )
            extra = db.execute("SELECT COUNT(*) FROM failed").fetchone()[0] - self.max_tracked
            if extra > 0:  # oldest forgotten first
                db.execute(
                    "DELETE FROM failed WHERE addr IN "
                    "(SELECT addr FROM failed ORDER BY last LIMIT ?)",
                    (extra,),
                )

    def succeeded(self, address: str) -> None:
        with self._tx() as db:
            db.execute("DELETE FROM failed WHERE addr = ?", (self._hash("addr", address),))

    def count_tracked(self) -> int:  # pyright: ignore
        with self._tx() as db:
            return db.execute("SELECT COUNT(*) FROM failed").fetchone()[0]

    # ---- "Are you sure?" ----------------------------------------------------------------

    def ask(self, sid: str, action: str, target: str) -> str:
        """A new single-use confirm token for this login, action and target (5 minutes)."""
        now = self.clock()
        token = secrets.token_urlsafe(32)
        remember_own_secret(token, 600)
        with self._tx() as db:
            db.execute("DELETE FROM confirms WHERE expires <= ?", (now,))
            extra = db.execute("SELECT COUNT(*) FROM confirms").fetchone()[0] - MAX_CONFIRMS + 1
            if extra > 0:  # oldest first
                db.execute(
                    "DELETE FROM confirms WHERE token IN "
                    "(SELECT token FROM confirms ORDER BY made LIMIT ?)",
                    (extra,),
                )
            db.execute(
                "INSERT INTO confirms VALUES (?, ?, ?, ?, ?, ?)",
                (
                    self._hash("confirm", token),
                    self._hash("sid", sid),
                    action,
                    target,
                    now + CONFIRM_SECONDS,
                    now,
                ),
            )
        return token

    def take(self, sid: str | None, token: str | None) -> tuple[str, str] | None:
        """(action, target) for a valid token of this login; the token is used up (an
        expired one too). Another login's token is refused and left alone."""
        if not sid or not token or type(sid) is not str or type(token) is not str:
            return None
        if len(token) > 200:
            return None
        key = self._hash("confirm", token)
        with self._tx() as db:
            row = db.execute(
                "SELECT sid, action, target, expires FROM confirms WHERE token = ?", (key,)
            ).fetchone()
            if row is None or not hmac.compare_digest(row[0], self._hash("sid", sid)):
                return None
            db.execute("DELETE FROM confirms WHERE token = ?", (key,))
        if row[3] <= self.clock():  # pyright: ignore
            return None
        return row[1], row[2]  # pyright: ignore

    def close(self) -> None:
        with self._lock:
            self._conn.close()
