"""The business's own dashboard login (one account per Orto install), kept in a small
sealed SQLite file like the other stores (key file 0600, O_NOFOLLOW, a keyed tag, a write
counter the logbook checks; never reset by itself: `python -m orto reset-store accounts
--yes-i-am-sure` resets it on purpose and writes that to the logbook).

What is kept, and how:
- email, password hash (scrypt, see orto.two_step), the authenticator secret (wrapped with
  a key derived from the store key, so the file alone does not give the codes), the last
  authenticator step used (no replay), the keyed hashes of the unused backup codes, when
  the password was changed / reset. One keyed MAC covers the whole account row (with a
  version counter): a row changed outside Orto (e.g. another password hash put in, or a
  used backup code put back) is refused, fail closed.
- logins: keyed hashes of the login cookies only, with a stage: "enroll" (account made,
  authenticator not set up yet), "second" (password right, second step still needed),
  "full". Every stage change gives a NEW cookie (no session fixation).
- "Are you sure?" tokens, email codes, forgot-password links and the one-time setup code:
  keyed hashes only, short expiry, single use (taken inside one BEGIN IMMEDIATE transaction).
- the growing wait after wrong tries: per client address (or per known device: a signed,
  keyed device cookie from an earlier full login), per login for choices made while logged
  in, and for the account as a whole. The account-wide wait never blocks anyone: while it
  is on, a wrong password from an unknown device is not revealed (it gets a "second step"
  page that can never succeed), so a stranger cannot lock the owner out. Each try is
  recorded BEFORE the password is checked (one transaction), and at most a few scrypt
  checks run at once (others get "please wait"), so parallel requests skip nothing.
- login and "Are you sure?" rows carry a keyed tag (a row changed outside Orto is refused).
- phone login (E-PHONE-LOGIN): an optional 6-digit PIN, kept in the MAC-covered account row as
  scrypt over a keyed hash of the PIN (so the file alone cannot be tried against all 10^6
  PINs). "Remember this device": a row per device with the keyed hash of a random cookie
  token only (never the token), a keyed tag, an absolute end after 30 days and a count of
  wrong PINs (5 wrong -> the row is dropped and the password + code are needed). Logging out
  everywhere, a password change or reset and a PIN change drop every remembered device.
  While logged in, "Yes, allow" asks the PIN and loosening asks the PIN + a code
  (check_pin, verify_code); wrong PINs there count on the login and on the remembered device
  (the same 5 tries), and the 5th ends the login and forgets the device.
  Account files from before the PIN have no PIN fields: they load as they are (no PIN = no
  unlock, everything as before); the new table is made on open.

Every choice a person makes and every login event is written to the logbook (check
"account"), never with the password, codes or email address in it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator

from orto import two_step
from orto.audit import record_decision, register_reasons
from orto.own_secrets import remember as remember_own_secret, remember_code
from orto.util import get_logger

from .customer import TxStore, open_memory, open_sealed

LOGGER = get_logger()
DEFAULT_FILE = "orto_accounts.db"
STORE_TAG = b"orto-account-store-v1"

SETUP_SECONDS = 24 * 3600  # the one-time setup code printed at start
SETUP_SHARE_SECONDS = 120  # workers starting together share one setup code
TOTP_NEW_SECONDS = 600  # a new authenticator app must be confirmed within 10 minutes
STEP_SECONDS = 600  # "enroll" and "second" logins: 10 minutes to finish
FULL_SECONDS = 8 * 3600  # a full login ends after 8 hours ...
IDLE_SECONDS = 30 * 60  # ... or after 30 minutes without use
MAX_SESSIONS = 50
SECOND_TRIES = 5  # wrong second-step codes on one login before it is dropped
# wrong app codes in total, over all logins: someone who knows the password gets no more
# than this many quick guesses; after that one guess per wait (it doubles, up to MAX_WAIT)
FREE_APP_CODES = 10
EMAIL_CODE_SECONDS = 600
EMAIL_CODE_GAP = 60  # at most one email code a minute
RESET_SECONDS = 30 * 60
RESET_GAP = 300  # at most one forgot-password email every 5 minutes
RESET_TRIES = 5
RESET_KEEP = 3  # the newest 3 unexpired links all work (a stranger cannot kill yours)
RESET_PER_HOUR = 3  # at most 3 forgot-password emails an hour
CONFIRM_SECONDS = 300
TICKET_SECONDS = 10 * 60  # desktop forgot password: step 1 -> step 2
TICKET_TRIES = 5  # weak or different new passwords on one ticket before it ends
TICKET_KEEP = 5  # open tickets kept at once (memory only)
MAX_CONFIRMS = 200
FREE_TRIES_ADDRESS = 5  # wrong tries per client address before it must wait
FREE_TRIES_ACCOUNT = 10  # wrong tries in total (any address) before everyone must wait
MAX_WAIT = 900  # the wait doubles with each further wrong try, up to 15 minutes
FORGET_AFTER = 3600
MAX_TRACKED = 10_000
ACCOUNT_BUCKET = "*account*"
PIN_DIGITS = 6
PIN_TRIES = 5  # wrong PINs on one remembered device before it is forgotten
REMEMBER_SECONDS = 30 * 24 * 3600  # a remembered device ends after 30 days (not extended)
MAX_REMEMBERED = 20
# easy-to-guess PINs that the simple rules below do not catch (keypad shapes, mirrors)
_COMMON_PINS = frozenset({
    "112233", "123321", "147258", "159753", "258369", "369258", "789456", "456123", "123654",
    "147852", "963852", "102030", "121314", "654987", "987654", "135790", "246810", "142536",
    "111222", "778899", "001122", "998877", "314159", "159357", "753951", "852456", "741852",
})  # fmt: skip
SCRYPT_PARALLEL = 4  # scrypt checks at once (each takes ~32 MB); more wait in line ...
SCRYPT_QUEUE_SECONDS = 5.0  # ... for up to 5 seconds, then "please wait"
_SCRYPT_GATE = threading.BoundedSemaphore(SCRYPT_PARALLEL)
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS account (
    id INTEGER PRIMARY KEY CHECK (id = 1), body TEXT NOT NULL, mac TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY, stage TEXT NOT NULL, made REAL NOT NULL, seen REAL NOT NULL,
    expires REAL NOT NULL, tries INTEGER NOT NULL, tag TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS confirms (
    token TEXT PRIMARY KEY, sid TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
    expires REAL NOT NULL, made REAL NOT NULL, tag TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS email_codes (
    sid TEXT PRIMARY KEY, code TEXT NOT NULL, expires REAL NOT NULL, tries INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS resets (
    token TEXT PRIMARY KEY, expires REAL NOT NULL, tries INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS failed (
    k TEXT PRIMARY KEY, count INTEGER NOT NULL, last REAL NOT NULL, wait_until REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS remembered (
    k TEXT PRIMARY KEY, pub TEXT NOT NULL, label TEXT NOT NULL, made REAL NOT NULL,
    expires REAL NOT NULL, tries INTEGER NOT NULL, last REAL NOT NULL, tag TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""

# logbook reasons (fixed texts, stored as they are)
REASONS = {
    "account_created": "The business made its own Orto dashboard account (first start).",
    "two_step_on": "The authenticator app was set up for the dashboard login.",
    "login": "A person logged in to the dashboard (password and second step).",
    "login_failed": "A dashboard login or second step was wrong.",
    "admin_key_trust": (
        "A looser trust change (trust a website, unblock a website or trust a payee) was "
        "started via admin key + owner password; it waits 24 hours and can be cancelled."
    ),
    "logout": "A person logged out of the dashboard.",
    "logout_others": "A person logged out every other dashboard login.",
    "logins_ended_reset": (
        "A money or trust store was reset: every dashboard login ended and every remembered "
        "device was forgotten (the next login needs the password and a code)."
    ),
    "password_changed": "A person changed the dashboard password; other logins were logged out.",
    "password_reset": (
        "The dashboard password was reset with an email link and a second step; every login "
        "was logged out and raised money limits wait 24 hours."
    ),
    "password_reset_here": (
        "The dashboard password was reset on this computer with the account email and a "
        "second step; every login was logged out and raised money limits wait 24 hours."
    ),
    "reset_here_failed": (
        "A wrong email or code was typed to reset the dashboard password on this computer."
    ),
    "reset_link_sent": "A forgot-password email link was sent to the account's address.",
    "email_code_sent": "A dashboard login code was sent by email.",
    "backup_codes_new": "A person made 10 new backup codes; the old ones stop working.",
    "authenticator_changed": "A person moved the dashboard login to a new authenticator app.",
    "backup_code_used": "A backup code was used (each works once).",
    "setup_code_new": "A one-time setup code for the first dashboard account was made.",
    "pin_set": (
        "A person set a new dashboard PIN (password and code checked); every remembered "
        "device must log in with the password again."
    ),
    "device_remembered": "A device was remembered for 30 days after a full dashboard login.",
    "pin_unlock": "A remembered device opened the dashboard with the PIN.",
    "pin_failed": "A wrong dashboard PIN was typed on a remembered device.",
    "pin_check_failed": "A wrong dashboard PIN was typed for a choice made while logged in.",
    "pin_locked": (
        "Too many wrong dashboard PINs: the login ended and the device was forgotten; the "
        "password and code are needed."
    ),
    "device_forgotten": (
        "A remembered device was forgotten (removed, or too many wrong PINs); it needs the "
        "password and code again."
    ),
}
register_reasons(REASONS.values())

_DAMAGED = (
    "dashboard account store: the account was changed outside Orto (damaged or tampered); "
    "Orto will not guess. To reset on purpose, stop Orto and run: python -m orto reset-store "
    "accounts --yes-i-am-sure (this is written to the logbook)."
)


class AccountError(ValueError):
    """A plain-words reason a step did not work (shown to the person)."""


class AccountBusy(RuntimeError):
    """Too many password checks at once: the person is asked to wait a few seconds."""


@contextmanager
def _scrypt_slot() -> Iterator[None]:
    """At most SCRYPT_PARALLEL password hashes/checks at once in this process."""
    if not _SCRYPT_GATE.acquire(timeout=SCRYPT_QUEUE_SECONDS):
        raise AccountBusy("Orto is busy checking other logins. Please wait a few seconds.")
    try:
        yield
    finally:
        _SCRYPT_GATE.release()


def _add_column(conn: sqlite3.Connection, table: str, column: str, decl: str) -> None:
    """Upgrade a file from before a column existed (old rows then fail their tag)."""
    names = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
    if column not in names:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def pin_problem(pin: Any) -> str | None:
    """None for an acceptable PIN, else a plain reason (never shows the PIN)."""
    if type(pin) is not str or len(pin) != PIN_DIGITS or not (pin.isascii() and pin.isdigit()):
        return f"The PIN must be exactly {PIN_DIGITS} digits."
    steps = {(int(b) - int(a)) % 10 for a, b in zip(pin, pin[1:])}
    if (
        len(set(pin)) < 3  # 000000, 111222, 121212, 101010 ...
        or steps in ({1}, {9})  # 123456, 890123, 654321 ...
        or pin[:3] == pin[3:]  # 123123, 520520 ...
        or pin == pin[::-1]  # 123321, 147741 ...
        or pin in _COMMON_PINS
    ):
        return "That PIN is too easy to guess. Please choose 6 digits that are not a pattern."
    return None


def pin_format_ok(pin: Any) -> bool:
    return type(pin) is str and len(pin) == PIN_DIGITS and pin.isascii() and pin.isdigit()


def valid_email(email: Any) -> bool:
    return type(email) is str and len(email) <= 254 and _EMAIL.fullmatch(email) is not None


class AccountStore(TxStore):
    def __init__(self, path: str | None = None, audit: Any = None) -> None:
        if path is None:
            LOGGER.warning(
                "Dashboard account is kept in memory only: a restart forgets it (turn on the "
                "logbook to keep it in a file)"
            )
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
        else:
            self._key, self._conn, _new, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "dashboard account store", audit, "accounts",
                sealed_tables=("account",),
            )  # fmt: skip
        self.path = path
        self.audit = audit
        self.clock = time.time
        self._lock = threading.Lock()
        self.scrypt_n: int | None = None  # None = orto.two_step.SCRYPT_N (checks lower it)
        self._dummy: str | None = None
        self._me = secrets.token_hex(8)  # this store object (one per worker process)
        # desktop forgot-password tickets (step 1 -> step 2): memory only, a restart ends them
        self._tickets: dict[str, dict] = {}
        self._tickets_lock = threading.Lock()
        with self._tx() as db:
            _add_column(db, "sessions", "tag", "TEXT NOT NULL DEFAULT ''")
            _add_column(db, "confirms", "tag", "TEXT NOT NULL DEFAULT ''")
            # (account files from before the PIN: the "remembered" table comes from the
            # schema on open; an account row without "pin" means no PIN is set)
            acc = self._read_account(db)  # a damaged account refuses to start
        self._remember_authenticator(acc)  # pyright: ignore

    def _remember_authenticator(self, acc: dict | None) -> None:
        """The authenticator setup key (kept wrapped in the file) is one of Orto's own keys:
        an action that would send it out is blocked (orto.own_secrets, memory only)."""
        if not acc:
            return
        try:
            for field in ("totp", "totp_new"):
                if acc.get(field):
                    remember_own_secret(self._unwrap(acc[field]))
        except Exception:  # noqa: BLE001 (a key that cannot be read is not known)
            pass

    # ---- keys, hashes, wrapping -----------------------------------------------------

    def _hash(self, kind: str, value: str) -> str:
        data = f"{kind}:{value}".encode("utf-8", "replace")
        return hmac.new(self._key, data, hashlib.sha256).hexdigest()

    def _sub(self, label: str) -> bytes:
        return hmac.new(self._key, label.encode("ascii"), hashlib.sha256).digest()

    def _wrap(self, secret: str) -> str:
        """Encrypt-then-MAC with an HMAC-SHA256 keystream (keys derived from the store key)."""
        nonce = secrets.token_bytes(16)
        data = secret.encode("ascii")
        stream = b""
        counter = 0
        while len(stream) < len(data):
            block = nonce + counter.to_bytes(4, "big")
            stream += hmac.new(self._sub("wrap-enc"), block, hashlib.sha256).digest()
            counter += 1
        ct = bytes(a ^ b for a, b in zip(data, stream))
        mac = hmac.new(self._sub("wrap-mac"), nonce + ct, hashlib.sha256).hexdigest()
        b64 = base64.b64encode
        return f"{b64(nonce).decode()}:{b64(ct).decode()}:{mac}"

    def _unwrap(self, wrapped: str | None) -> str | None:
        if not wrapped:
            return None
        try:
            n64, c64, mac = wrapped.split(":")
            nonce, ct = base64.b64decode(n64), base64.b64decode(c64)
        except ValueError:
            raise ValueError(_DAMAGED)
        want = hmac.new(self._sub("wrap-mac"), nonce + ct, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, want):
            raise ValueError(_DAMAGED)
        stream = b""
        counter = 0
        while len(stream) < len(ct):
            block = nonce + counter.to_bytes(4, "big")
            stream += hmac.new(self._sub("wrap-enc"), block, hashlib.sha256).digest()
            counter += 1
        return bytes(a ^ b for a, b in zip(ct, stream)).decode("ascii")

    # ---- the account row --------------------------------------------------------------

    def _row_mac(self, body: str) -> str:
        return hmac.new(self._sub("account-row"), body.encode("utf-8"), hashlib.sha256).hexdigest()

    def _read_account(self, db) -> dict[str, Any] | None:
        row = db.execute("SELECT body, mac FROM account WHERE id = 1").fetchone()
        if row is None:
            if db.execute("SELECT v FROM meta WHERE k = 'had_account'").fetchone() is not None:
                raise ValueError(_DAMAGED)  # the account row was deleted outside Orto
            return None
        if not hmac.compare_digest(str(row[1]), self._row_mac(str(row[0]))):
            raise ValueError(_DAMAGED)
        try:
            return json.loads(row[0])
        except ValueError:
            raise ValueError(_DAMAGED)

    def _write_account(self, db, acc: dict[str, Any]) -> None:
        acc = dict(acc)
        acc["version"] = int(acc.get("version", 0)) + 1
        body = json.dumps(acc, sort_keys=True, separators=(",", ":"))
        db.execute(
            "INSERT INTO account VALUES (1, ?, ?) ON CONFLICT (id) DO UPDATE SET "
            "body = excluded.body, mac = excluded.mac",
            (body, self._row_mac(body)),
        )
        db.execute("INSERT OR IGNORE INTO meta VALUES ('had_account', '1')")

    def account(self) -> dict[str, Any] | None:
        with self._tx() as db:  # the seal check refuses an older copy put back
            return self._read_account(db)

    def exists(self) -> bool:
        return self.account() is not None

    def email(self) -> str | None:
        acc = self.account()
        return acc["email"] if acc else None

    def _log(self, rule: str, allowed: bool = True) -> None:
        record_decision(
            self.audit,
            content=None,
            check="account",
            allowed=allowed,
            reason=REASONS[rule],
            rule=rule,
            risk=0.0 if allowed else 0.5,
            subject="dashboard",
        )

    def note_admin_key_trust(self) -> None:
        """Logbook line: a looser trust change was started with the admin key + the owner's
        password (the password itself is never written)."""
        self._log("admin_key_trust")

    # ---- first start: the one-time setup code ------------------------------------------

    def new_setup_code(self) -> str | None:
        """A new one-time setup code (only while no account exists); the old one stops.
        None: the account exists. "" (empty): another worker (another store object) made
        one less than 2 minutes ago and showed it on the console; only one code exists at
        a time (one transaction)."""
        code = "-".join(secrets.token_hex(3) for _ in range(4))
        now = self.clock()
        with self._tx() as db:
            if self._read_account(db) is not None:
                return None
            row = db.execute("SELECT v FROM meta WHERE k = 'setup'").fetchone()
            if row is not None:
                parts = str(row[0]).split(":")
                made = float(parts[2]) if len(parts) > 3 else 0.0
                maker = parts[3] if len(parts) > 3 else ""
                if maker != self._me and float(parts[1]) > now and now - made < SETUP_SHARE_SECONDS:
                    return ""  # another worker (another store object) made it just now
            value = f"{self._hash('setup', code)}:{now + SETUP_SECONDS}:{now}:{self._me}"
            db.execute(
                "INSERT INTO meta VALUES ('setup', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
                (value,),
            )
        self._log("setup_code_new")
        remember_own_secret(code, SETUP_SECONDS)  # an action that would send it out is blocked
        return code

    def create(self, setup_code: Any, email: Any, password: Any) -> str:
        """Make the one account. Returns a login cookie in the "enroll" stage (the
        authenticator app is set up next). Raises AccountError with a plain reason."""
        if not valid_email(email):
            raise AccountError("Please type a valid email address.")
        email = email.strip().lower()
        problem = two_step.password_problem(password, email)
        if problem:
            raise AccountError(problem)
        with _scrypt_slot():
            pw = two_step.hash_password(password, self.scrypt_n)
        secret = two_step.new_totp_secret()
        remember_own_secret(secret)  # the authenticator setup key
        now = self.clock()
        with self._tx() as db:
            if self._read_account(db) is not None:
                raise AccountError("The account already exists. Please log in.")
            row = db.execute("SELECT v FROM meta WHERE k = 'setup'").fetchone()
            code_ok = False
            if row is not None and type(setup_code) is str and len(setup_code) < 100:
                mark, expires = str(row[0]).split(":")[:2]
                code_ok = (
                    hmac.compare_digest(mark, self._hash("setup", setup_code.strip().lower()))
                    and float(expires) > now
                )
            if not code_ok:
                raise AccountError("That setup code is not right (see the server console).")
            db.execute("DELETE FROM meta WHERE k = 'setup'")  # single use
            self._write_account(
                db,
                {
                    "email": email, "pw": pw, "totp": self._wrap(secret), "totp_on": False,
                    "totp_last": None, "totp_new": None, "codes": [], "changed": now,
                    "reset_at": None, "version": 0,
                },
            )  # fmt: skip
            sid = self._new_session(db, "enroll")
        self._log("account_created")
        return sid  # pyright: ignore

    # ---- logins ------------------------------------------------------------------------

    def _session_tag(self, key: str, stage: str, seen: float, expires: float, tries: int) -> str:
        data = json.dumps(
            [key, stage, float(seen), float(expires), int(tries)], separators=(",", ":")
        )
        return hmac.new(self._sub("session-row"), data.encode(), hashlib.sha256).hexdigest()

    def _session_row(self, db, key: str) -> tuple | None:
        """(stage, seen, expires, tries) of a login whose keyed tag is right, else None (a
        row changed outside Orto is removed and refused)."""
        row = db.execute(
            "SELECT stage, seen, expires, tries, tag FROM sessions WHERE sid = ?", (key,)
        ).fetchone()
        if row is None:
            return None
        stage, seen, expires, tries, tag = row
        if not hmac.compare_digest(str(tag), self._session_tag(key, stage, seen, expires, tries)):
            LOGGER.warning("Dashboard: a login row was changed outside Orto; refused")
            self._drop_sid(db, key)
            return None
        return stage, seen, expires, tries

    def _set_tries(self, db, key: str, stage: str, expires: float, tries: int) -> None:
        seen = db.execute("SELECT seen FROM sessions WHERE sid = ?", (key,)).fetchone()[0]
        db.execute(
            "UPDATE sessions SET tries = ?, tag = ? WHERE sid = ?",
            (tries, self._session_tag(key, stage, seen, expires, tries), key),
        )

    def _new_session(self, db, stage: str) -> str:
        now = self.clock()
        sid = secrets.token_urlsafe(32)
        db.execute("DELETE FROM sessions WHERE expires <= ?", (now,))
        extra = db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] - MAX_SESSIONS + 1
        if extra > 0:
            db.execute(
                "DELETE FROM sessions WHERE sid IN (SELECT sid FROM sessions ORDER BY seen LIMIT ?)",
                (extra,),
            )
        life = FULL_SECONDS if stage == "full" else STEP_SECONDS
        remember_own_secret(sid, life)  # an action that would send it out is blocked
        key, expires = self._hash("sid", sid), now + life
        db.execute(
            "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, 0, ?)",
            (key, stage, now, now, expires, self._session_tag(key, stage, now, expires, 0)),
        )
        return sid

    def _drop_sid(self, db, key: str) -> None:
        db.execute("DELETE FROM sessions WHERE sid = ?", (key,))
        db.execute("DELETE FROM confirms WHERE sid = ?", (key,))
        db.execute("DELETE FROM email_codes WHERE sid = ?", (key,))

    def stage(self, sid: Any, touch: bool = True) -> str | None:
        """The stage of a valid login ("enroll", "second", "full"), else None. A full
        login ends after 8 hours, or 30 minutes without use."""
        if not sid or type(sid) is not str or len(sid) > 200:
            return None
        key = self._hash("sid", sid)
        now = self.clock()
        with self._tx() as db:
            row = self._session_row(db, key)
            if row is None:
                return None
            stage, seen, expires, tries = row
            if expires <= now or (stage == "full" and seen + IDLE_SECONDS <= now):
                db.execute("DELETE FROM sessions WHERE sid = ?", (key,))
                return None
            if touch and stage == "full":
                db.execute(
                    "UPDATE sessions SET seen = ?, tag = ? WHERE sid = ?",
                    (now, self._session_tag(key, stage, now, expires, tries), key),
                )
        return "second" if stage == "decoy" else stage  # pyright: ignore

    def csrf(self, sid: Any) -> str | None:
        if self.stage(sid, touch=False) is None:
            return None
        return self._hash("csrf", sid)[:43]

    def csrf_ok(self, sid: Any, given: Any) -> bool:
        expected = self.csrf(sid)
        return (
            expected is not None
            and type(given) is str
            and hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8"))
        )

    def logout(self, sid: Any) -> None:
        if not sid or type(sid) is not str:
            return
        with self._tx() as db:
            found = db.execute(
                "SELECT stage FROM sessions WHERE sid = ?", (self._hash("sid", sid),)
            ).fetchone()
            self._drop_sid(db, self._hash("sid", sid))
        if found is not None and found[0] == "full":  # pyright: ignore
            self._log("logout")

    def logout_others(self, sid: str) -> str:
        """Every other login ends; this one gets a new cookie. Returns it."""
        with self._tx() as db:
            self._drop_all(db)
            new = self._new_session(db, "full")
        self._log("logout_others")
        return new  # pyright: ignore

    def end_all_after_reset(self) -> None:
        """After a reset of a money or trust store (orto.job_card.money_hold): every login
        ends and every remembered device is forgotten, so the next login needs the password
        and a code (a PIN unlock is not enough)."""
        with self._tx() as db:
            self._read_account(db)  # a damaged account refuses
            self._drop_all(db)
        self._log("logins_ended_reset")

    def verify_password(self, password: Any) -> bool:
        """The password alone (no code): only for a stricter choice on an account without
        a PIN (lowering money limits, review finding 18)."""
        acc = self.account()
        if acc is None:
            self._dummy_check(password)
            self._log("login_failed", allowed=False)
            return False
        if not self._password_ok(password, acc["pw"]):
            self._log("login_failed", allowed=False)
            return False
        return True

    def _drop_all(self, db) -> None:
        """Every login ends and every remembered device is forgotten (log out everywhere,
        password change, password reset)."""
        db.execute("DELETE FROM sessions")
        db.execute("DELETE FROM confirms")
        db.execute("DELETE FROM email_codes")
        db.execute("DELETE FROM remembered")

    def count_logins(self) -> int:  # pyright: ignore
        with self._tx() as db:
            return db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]

    def _dummy_check(self, password: Any) -> None:
        """Spend the same time on an unknown email as on a known one."""
        with _scrypt_slot():
            if self._dummy is None:
                self._dummy = two_step.hash_password(secrets.token_hex(16), self.scrypt_n)
            two_step.check_password(password if type(password) is str else "", self._dummy)

    def _password_ok(self, password: Any, stored: str) -> bool:
        with _scrypt_slot():
            return two_step.check_password(password, stored)

    def decoy_login(self) -> str:  # pyright: ignore
        """While the account-wide wait is on, a wrong password from an unknown device gets
        this instead of an error: it looks like a "second step" login but can never become
        a full login, so a password guess is not revealed (and the owner is not locked out)."""
        with self._tx() as db:
            return self._new_session(db, "decoy")

    # ---- known devices (a signed, keyed cookie after a full login) ----------------------

    def _device_mac(self, device: str, acc: dict[str, Any]) -> str:
        data = f"{device}:{acc.get('changed')}".encode()
        return hmac.new(self._sub("device"), data, hashlib.sha256).hexdigest()[:43]

    def device_token(self) -> str | None:
        """A new device cookie value (after a full login). A password change or reset makes
        every older one stop counting."""
        acc = self.account()
        if acc is None:
            return None
        device = secrets.token_urlsafe(16)
        return f"{device}.{self._device_mac(device, acc)}"

    def device_id(self, token: Any) -> str | None:
        """The id of a device that completed a login before, else None."""
        if type(token) is not str or len(token) > 120 or "." not in token:
            return None
        device, _, mac = token.partition(".")
        acc = self.account()
        if acc is None or not device:
            return None
        if not hmac.compare_digest(mac.encode(), self._device_mac(device, acc).encode()):
            return None
        return device

    def login(self, email: Any, password: Any) -> str | None:
        """Step one. Right email and password -> a new cookie in the "second" stage (or
        "enroll" if the authenticator was never set up). Wrong -> None (and logged)."""
        acc = self.account()
        email_ok = (
            acc is not None
            and type(email) is str
            and hmac.compare_digest(email.strip().lower().encode(), acc["email"].encode())
        )
        if not email_ok:
            self._dummy_check(password)
            self._log("login_failed", allowed=False)
            return None
        if not self._password_ok(password, acc["pw"]):  # pyright: ignore
            self._log("login_failed", allowed=False)
            return None
        with self._tx() as db:
            return self._new_session(db, "second" if acc["totp_on"] else "enroll")  # pyright: ignore

    def _code_kind(self, code: Any) -> str | None:
        if type(code) is not str or len(code) > 40:
            return None
        bare = code.replace(" ", "").replace("-", "")
        if bare.isascii() and bare.isdigit():
            return {6: "app", 8: "email"}.get(len(bare))
        return "backup" if two_step.normal_backup_code(code) else None

    def _second_ok(self, db, acc: dict, code: Any, sid_key: str | None, email_ok: bool) -> bool:
        """Check a second-step code inside a transaction; uses it up (app step, backup
        code, email code). Writes the account when something was used."""
        kind = self._code_kind(code)
        now = self.clock()
        if kind == "app" and acc["totp_on"]:
            step = two_step.totp_match(self._unwrap(acc["totp"]), code, now, acc["totp_last"])  # pyright: ignore
            if step is None:
                return False
            acc["totp_last"] = step
            self._write_account(db, acc)
            return True
        if kind == "backup":
            mark = self._hash("backup", two_step.normal_backup_code(code))  # pyright: ignore
            found = [c for c in acc["codes"] if hmac.compare_digest(c, mark)]
            if not found:
                return False
            acc["codes"] = [c for c in acc["codes"] if c != found[0]]
            self._write_account(db, acc)
            return True
        if kind == "email" and email_ok and sid_key is not None:
            row = db.execute(
                "SELECT code, expires, tries FROM email_codes WHERE sid = ?", (sid_key,)
            ).fetchone()
            if row is None:
                return False
            bare = code.replace(" ", "").replace("-", "")
            if row[1] > now and hmac.compare_digest(row[0], self._hash("email", bare)):
                db.execute("DELETE FROM email_codes WHERE sid = ?", (sid_key,))
                return True
            if row[2] + 1 >= SECOND_TRIES or row[1] <= now:
                db.execute("DELETE FROM email_codes WHERE sid = ?", (sid_key,))
            else:
                db.execute("UPDATE email_codes SET tries = tries + 1 WHERE sid = ?", (sid_key,))
            return False
        return False

    def _app_code_allowed(self, db, now: float) -> bool:
        """May an authenticator code be tried now? Every try counts before it is checked; a
        full login sets the count back (see FREE_APP_CODES)."""
        row = db.execute("SELECT v FROM meta WHERE k = 'app_codes'").fetchone()
        count, last = 0, 0.0
        if row is not None:
            first, _, second = row[0].partition(":")
            count, last = int(first), float(second)
        if count >= FREE_APP_CODES:
            wait = min(MAX_WAIT, 30 * 2 ** min(count - FREE_APP_CODES, 10))
            if 0 <= now - last < wait:
                return False
        db.execute(
            "INSERT INTO meta VALUES ('app_codes', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (f"{count + 1}:{now}",),
        )
        return True

    def second_step(self, sid: Any, code: Any, known_device: bool = False) -> str | None:
        """Step two: an authenticator code, a backup code or the emailed code. Right ->
        the "second" login ends and a NEW full login cookie is returned. Wrong -> None;
        after 5 wrong codes the half-done login ends."""
        if self.stage(sid) != "second":
            return None
        key = self._hash("sid", sid)
        used_backup = self._code_kind(code) == "backup"
        now = self.clock()
        with self._tx() as db:
            # checked again inside the transaction: the half-done login still exists, is
            # not expired and has tries left; the try is counted before the code is checked
            row = self._session_row(db, key)
            if row is None or row[0] not in ("second", "decoy") or row[2] <= now:
                return None
            stage, _seen, expires, tries = row
            if tries >= SECOND_TRIES:
                self._drop_sid(db, key)
                return None
            self._set_tries(db, key, stage, expires, tries + 1)
            acc = self._read_account(db)
            if acc is None:
                return None
            allowed = (
                stage == "decoy"
                or known_device
                or self._code_kind(code) != "app"
                or self._app_code_allowed(db, now)
            )
            if allowed and stage == "second" and self._second_ok(db, acc, code, key, email_ok=True):
                db.execute("DELETE FROM meta WHERE k = 'app_codes'")
                self._drop_sid(db, key)
                new = self._new_session(db, "full")
            else:
                new = None
                if tries + 1 >= SECOND_TRIES:
                    self._drop_sid(db, key)
        if new is None:  # pyright: ignore
            self._log("login_failed", allowed=False)
            return None
        if used_backup:
            self._log("backup_code_used")
        self._log("login")
        return new  # pyright: ignore

    def email_code(self, sid: Any) -> tuple[str, str] | None:
        """A new 8-digit code for a "second"-stage login, to send by email: (address,
        code). None if not allowed now (wrong stage, or one was sent less than a minute ago)."""
        if self.stage(sid) != "second":
            return None
        key = self._hash("sid", sid)
        now = self.clock()
        code = two_step.new_email_code()
        with self._tx() as db:
            acc = self._read_account(db)
            row = self._session_row(db, key)
            last = db.execute("SELECT v FROM meta WHERE k = 'email_sent'").fetchone()
            if (
                acc is None
                or row is None
                or (last is not None and float(last[0]) + EMAIL_CODE_GAP > now)
            ):
                return None
            if row[0] == "decoy":  # looks the same, but nothing is sent
                db.execute(
                    "INSERT INTO meta VALUES ('email_sent', ?) ON CONFLICT (k) DO UPDATE SET "
                    "v = excluded.v",
                    (str(now),),
                )
                return "", code
            db.execute(
                "INSERT INTO email_codes VALUES (?, ?, ?, 0) ON CONFLICT (sid) DO UPDATE SET "
                "code = excluded.code, expires = excluded.expires, tries = 0",
                (key, self._hash("email", code), now + EMAIL_CODE_SECONDS),
            )
            db.execute(
                "INSERT INTO meta VALUES ('email_sent', ?) ON CONFLICT (k) DO UPDATE SET "
                "v = excluded.v",
                (str(now),),
            )
        self._log("email_code_sent")
        return acc["email"], code  # pyright: ignore

    # ---- authenticator set-up -------------------------------------------------------------

    def enroll_secret(self, sid: Any) -> str | None:
        """The secret to show while setting up the app the first time ("enroll" login). A
        new app's secret (start_new_authenticator) is shown once only, never again."""
        stage = self.stage(sid)
        acc = self.account()
        if acc is None:
            return None
        if stage == "enroll" and not acc["totp_on"]:
            secret = self._unwrap(acc["totp"])
            remember_own_secret(secret)
            return secret
        return None

    def finish_enroll(self, sid: Any, code: Any) -> tuple[str, list[str]] | None:
        """First set-up: a right code from the app turns the second step on and makes 10
        backup codes. Returns (new full login cookie, the backup codes to show once)."""
        if self.stage(sid) != "enroll":
            return None
        key = self._hash("sid", sid)
        codes = two_step.new_backup_codes()
        with self._tx() as db:
            acc = self._read_account(db)
            if acc is None or acc["totp_on"]:
                return None
            secret = self._unwrap(acc["totp"])
            step = two_step.totp_match(secret, code, self.clock(), None)  # pyright: ignore
            if step is None:
                return None
            acc.update(totp_on=True, totp_last=step,
                       codes=[self._hash("backup", c) for c in codes])  # fmt: skip
            self._write_account(db, acc)
            self._drop_sid(db, key)
            new = self._new_session(db, "full")
        for c in codes:
            remember_code(c)
        self._log("two_step_on")
        self._log("login")
        return new, codes  # pyright: ignore

    def start_new_authenticator(self, sid: str) -> str:
        """After a confirmed choice (password + code): a new secret waits to be confirmed
        with a code from the new app, by THIS login only, within 10 minutes; the old app
        keeps working until then."""
        secret = two_step.new_totp_secret()
        remember_own_secret(secret)
        with self._tx() as db:
            acc = self._read_account(db)
            acc.update(  # pyright: ignore
                totp_new=self._wrap(secret),
                totp_new_sid=self._hash("sid", sid),
                totp_new_until=self.clock() + TOTP_NEW_SECONDS,
            )
            self._write_account(db, acc)  # pyright: ignore
        return secret

    def finish_new_authenticator(self, sid: Any, code: Any) -> bool:
        """A right code from the new app, from the login that started the move, within 10
        minutes: the new app is used from now on. An expired move is dropped."""
        if type(sid) is not str:
            return False
        now = self.clock()
        with self._tx() as db:
            acc = self._read_account(db)
            if acc is None or not acc.get("totp_new"):
                return False
            if float(acc.get("totp_new_until") or 0) <= now:
                acc.update(totp_new=None, totp_new_sid=None, totp_new_until=None)
                self._write_account(db, acc)
                return False
            if not hmac.compare_digest(str(acc.get("totp_new_sid")), self._hash("sid", sid)):
                return False
            secret = self._unwrap(acc.get("totp_new"))
            step = two_step.totp_match(secret, code, now, None)  # pyright: ignore
            if step is None:
                return False
            acc.update(totp=acc["totp_new"], totp_new=None, totp_new_sid=None,
                       totp_new_until=None, totp_last=step)  # fmt: skip
            self._write_account(db, acc)
        self._log("authenticator_changed")
        return True

    # ---- phone login: PIN and remembered devices ------------------------------------------

    def _pin_input(self, pin: str) -> str:
        """What scrypt gets: a keyed hash of the PIN (the store key is a separate 0600 file,
        so a copied account file alone cannot be tried against every 6-digit PIN)."""
        return self._hash("pin", pin)

    def has_pin(self) -> bool:
        acc = self.account()
        return bool(acc and acc.get("pin"))

    def set_pin(self, pin: Any) -> None:
        """After verify_again: set (or change) the PIN. Every remembered device is forgotten
        (each needs the password and code again). Raises AccountError for an easy PIN."""
        problem = pin_problem(pin)
        if problem:
            raise AccountError(problem)
        with _scrypt_slot():
            hashed = two_step.hash_password(self._pin_input(pin), self.scrypt_n)
        with self._tx() as db:
            acc = self._read_account(db)
            if acc is None:
                raise AccountError("There is no account yet.")
            acc.update(pin=hashed, pin_changed=self.clock())
            self._write_account(db, acc)
            db.execute("DELETE FROM remembered")
        remember_code(pin)  # an action that would send the PIN out is blocked
        self._log("pin_set")

    def _remember_tag(self, k: str, pub: str, label: str, made, expires, tries: int) -> str:
        data = json.dumps(
            [k, pub, label, float(made), float(expires), int(tries)], separators=(",", ":")
        )
        return hmac.new(self._sub("remember-row"), data.encode(), hashlib.sha256).hexdigest()

    def _remember_row(self, db, k: str) -> tuple | None:
        """(pub, label, made, expires, tries) of a remembered device whose keyed tag is
        right, else None (a row changed outside Orto is removed and refused)."""
        row = db.execute(
            "SELECT pub, label, made, expires, tries, tag FROM remembered WHERE k = ?", (k,)
        ).fetchone()
        if row is None:
            return None
        pub, label, made, expires, tries, tag = row
        if not hmac.compare_digest(
            str(tag), self._remember_tag(k, pub, label, made, expires, tries)
        ):
            LOGGER.warning("Dashboard: a remembered-device row was changed outside Orto; refused")
            db.execute("DELETE FROM remembered WHERE k = ?", (k,))
            return None
        return pub, label, made, expires, tries

    def _set_remember_tries(self, db, k: str, row: tuple, tries: int, now: float) -> None:
        pub, label, made, expires, _old = row
        db.execute(
            "UPDATE remembered SET tries = ?, last = ?, tag = ? WHERE k = ?",
            (tries, now, self._remember_tag(k, pub, label, made, expires, tries), k),
        )

    @staticmethod
    def _token_ok(token: Any) -> bool:
        return type(token) is str and 20 <= len(token) <= 100

    def remember_device(self, sid: Any, label: str) -> str | None:
        """After a full login (password and code, just now): remember this device for 30
        days. Returns the cookie token (only its keyed hash is kept), or None when this is
        not a full login or no PIN is set (then there is nothing to unlock with)."""
        if self.stage(sid, touch=False) != "full":
            return None
        token = secrets.token_urlsafe(32)
        remember_own_secret(token, 31 * 24 * 3600)
        k, pub, now = self._hash("remember", token), secrets.token_hex(8), self.clock()
        label = str(label or "Device")[:60]
        with self._tx() as db:
            acc = self._read_account(db)
            if acc is None or not acc.get("pin"):
                return None
            db.execute("DELETE FROM remembered WHERE expires <= ?", (now,))
            extra = db.execute("SELECT COUNT(*) FROM remembered").fetchone()[0] - MAX_REMEMBERED + 1
            if extra > 0:
                db.execute(
                    "DELETE FROM remembered WHERE k IN "
                    "(SELECT k FROM remembered ORDER BY last LIMIT ?)",
                    (extra,),
                )
            expires = now + REMEMBER_SECONDS
            db.execute(
                "INSERT INTO remembered VALUES (?, ?, ?, ?, ?, 0, ?, ?)",
                (k, pub, label, now, expires, now,
                 self._remember_tag(k, pub, label, now, expires, 0)),
            )  # fmt: skip
        self._log("device_remembered")
        return token

    def remembered(self, token: Any) -> bool:  # pyright: ignore
        """This cookie belongs to a remembered device that may unlock with the PIN now
        (not expired, not forgotten, a PIN is set). Nothing is counted."""
        if not self._token_ok(token):
            return False
        k, now = self._hash("remember", token), self.clock()
        with self._tx() as db:
            row = self._remember_row(db, k)
            if row is None:
                return False
            if row[3] <= now:
                db.execute("DELETE FROM remembered WHERE k = ?", (k,))
                return False
            acc = self._read_account(db)
            return bool(acc and acc.get("pin")) and row[4] < PIN_TRIES

    def unlock(self, token: Any, pin: Any) -> tuple[str | None, str, int]:
        """A remembered device and its PIN: (new full login cookie, "ok", tries left) when
        right. Else (None, why, tries left): "wrong", "dropped" (the 5th wrong PIN: the
        device is forgotten, the password and code are needed) or "gone" (not remembered,
        expired after 30 days, or no PIN). The try is counted before the PIN is checked."""
        if not self._token_ok(token):
            return None, "gone", 0
        k, now = self._hash("remember", token), self.clock()
        with self._tx() as db:
            row = self._remember_row(db, k)
            acc = self._read_account(db)
            if row is None or acc is None or not acc.get("pin"):
                return None, "gone", 0
            if row[3] <= now:
                db.execute("DELETE FROM remembered WHERE k = ?", (k,))
                return None, "gone", 0
            if row[4] >= PIN_TRIES:
                db.execute("DELETE FROM remembered WHERE k = ?", (k,))
                dropped = True
            else:
                dropped = False
                self._set_remember_tries(db, k, row, row[4] + 1, now)
            stored = acc["pin"]
        if dropped:  # pyright: ignore
            self._log("device_forgotten")
            return None, "dropped", 0
        ok = pin_format_ok(pin) and self._password_ok(self._pin_input(pin), stored)  # pyright: ignore
        with self._tx() as db:
            row = self._remember_row(db, k)
            acc = self._read_account(db)
            if row is None or acc is None or acc.get("pin") != stored:  # pyright: ignore
                ok, result, left = False, "gone", 0  # forgotten or PIN changed meanwhile
            elif ok:
                self._set_remember_tries(db, k, row, 0, now)
                result, left = self._new_session(db, "full"), PIN_TRIES
            elif row[4] >= PIN_TRIES:
                db.execute("DELETE FROM remembered WHERE k = ?", (k,))
                result, left = "dropped", 0
            else:
                result, left = "wrong", PIN_TRIES - row[4]
        if ok:
            remember_code(pin)  # known again after a restart, once typed right
            self._log("pin_unlock")
            return result, "ok", left  # pyright: ignore
        if result != "gone":  # pyright: ignore
            self._log("pin_failed", allowed=False)
        if result == "dropped":  # pyright: ignore
            self._log("device_forgotten")
        return None, result, left  # pyright: ignore

    def remembered_devices(self, token: Any = None) -> list[dict[str, Any]]:
        """The remembered devices (newest first): pub (for Remove), label, made, expires,
        last, and whether it is this device (the given cookie)."""
        mine = self._hash("remember", token) if self._token_ok(token) else ""
        now = self.clock()
        out = []
        with self._tx() as db:
            db.execute("DELETE FROM remembered WHERE expires <= ?", (now,))
            keys = [r[0] for r in db.execute("SELECT k FROM remembered ORDER BY made DESC")]
            for k in keys:
                row = self._remember_row(db, k)
                if row is None:
                    continue
                pub, label, made, expires, _tries = row
                last = db.execute("SELECT last FROM remembered WHERE k = ?", (k,)).fetchone()[0]
                this = bool(mine) and hmac.compare_digest(k, mine)
                out.append({"pub": pub, "label": label, "made": made, "expires": expires,
                            "last": last, "this": this})  # fmt: skip
        return out

    def forget_device(self, pub: Any) -> bool:
        """Remove one remembered device (from Settings). True if it was there."""
        if type(pub) is not str or not pub or len(pub) > 40:
            return False
        with self._tx() as db:
            gone = db.execute("DELETE FROM remembered WHERE pub = ?", (pub,)).rowcount > 0
        if gone:  # pyright: ignore
            self._log("device_forgotten")
        return gone  # pyright: ignore

    def forget_this_device(self, token: Any) -> None:
        """The unlock page's "Forget this device" (the cookie proves which one)."""
        if not self._token_ok(token):
            return
        with self._tx() as db:
            gone = (
                db.execute(
                    "DELETE FROM remembered WHERE k = ?", (self._hash("remember", token),)
                ).rowcount
                > 0
            )
        if gone:  # pyright: ignore
            self._log("device_forgotten")

    def check_pin(self, sid: Any, token: Any, pin: Any) -> tuple[str, int]:
        """The PIN for a choice made while logged in (Yes, allow; loosening). Returns (result,
        tries left): "ok", "wrong", "locked" (the 5th wrong PIN: this login ends and this
        device, if remembered, is forgotten), "nopin" or "gone". Wrong PINs count on this
        login AND on this remembered device (the same 5 tries as the unlock page); the try
        is counted before the PIN is checked."""
        if not sid or type(sid) is not str or len(sid) > 200:
            return "gone", 0
        key, now = self._hash("sid", sid), self.clock()
        dk = self._hash("remember", token) if self._token_ok(token) else None

        def lock(db) -> None:
            self._drop_sid(db, key)
            if dk is not None:
                db.execute("DELETE FROM remembered WHERE k = ?", (dk,))

        with self._tx() as db:
            row = self._session_row(db, key)
            acc = self._read_account(db)
            if row is None or row[0] != "full" or row[2] <= now:
                return "gone", 0
            if acc is None or not acc.get("pin"):
                return "nopin", 0
            stage, _seen, expires, tries = row
            drow = self._remember_row(db, dk) if dk is not None else None
            if tries >= PIN_TRIES or (drow is not None and drow[4] >= PIN_TRIES):
                lock(db)
                locked = True
            else:
                locked = False
                self._set_tries(db, key, stage, expires, tries + 1)
                if drow is not None:
                    self._set_remember_tries(db, dk, drow, drow[4] + 1, now)  # pyright: ignore
            stored = acc["pin"]
        if locked:  # pyright: ignore
            self._log("pin_locked", allowed=False)
            return "locked", 0
        ok = pin_format_ok(pin) and self._password_ok(self._pin_input(pin), stored)  # pyright: ignore
        with self._tx() as db:
            row = self._session_row(db, key)
            acc = self._read_account(db)
            if row is None or acc is None or acc.get("pin") != stored:  # pyright: ignore
                return "gone", 0  # logged out, or the PIN changed meanwhile
            stage, _seen, expires, tries = row
            drow = self._remember_row(db, dk) if dk is not None else None
            if ok:
                self._set_tries(db, key, stage, expires, 0)
                if drow is not None:
                    self._set_remember_tries(db, dk, drow, 0, now)  # pyright: ignore
                remember_code(pin)  # known again after a restart, once typed right
                return "ok", PIN_TRIES
            used = max(tries, drow[4] if drow is not None else 0)
            if used >= PIN_TRIES:
                lock(db)
                result = "locked"
            else:
                result = "wrong"
        self._log("pin_check_failed", allowed=False)
        if result == "locked":  # pyright: ignore
            self._log("pin_locked", allowed=False)
            return "locked", 0
        return "wrong", PIN_TRIES - used  # pyright: ignore

    def verify_code(self, code: Any) -> bool:
        """A current authenticator code or a backup code (no password; used after a right
        PIN for loosening). The code is used up."""
        used_backup = self._code_kind(code) == "backup"
        with self._tx() as db:
            acc = self._read_account(db)
            ok = (
                acc is not None
                and acc["totp_on"]
                and self._code_kind(code) in ("app", "backup")
                and self._second_ok(db, acc, code, None, email_ok=False)
            )
        if not ok:  # pyright: ignore
            self._log("login_failed", allowed=False)
        elif used_backup:
            self._log("backup_code_used")
        return ok  # pyright: ignore

    def count_remembered(self) -> int:  # pyright: ignore
        with self._tx() as db:
            return db.execute("SELECT COUNT(*) FROM remembered").fetchone()[0]

    # ---- asking again before an important choice ---------------------------------------

    def verify_again(self, password: Any, code: Any) -> bool:
        """Password AND a current second-step code (authenticator or backup code), for
        saving money limits and password/two-step changes. The code is used up."""
        acc = self.account()
        if acc is None or not acc["totp_on"]:
            self._dummy_check(password)
            self._log("login_failed", allowed=False)
            return False
        if not self._password_ok(password, acc["pw"]):
            self._log("login_failed", allowed=False)
            return False
        used_backup = self._code_kind(code) == "backup"
        with self._tx() as db:
            acc = self._read_account(db)
            ok = self._code_kind(code) in ("app", "backup") and self._second_ok(
                db,
                acc,  # pyright: ignore
                code,
                None,
                email_ok=False,  # pyright: ignore
            )
        if not ok:  # pyright: ignore
            self._log("login_failed", allowed=False)
        elif used_backup:
            self._log("backup_code_used")
        return ok  # pyright: ignore

    def change_password(self, new_password: Any) -> str:
        """After verify_again: set a new password; every login ends; returns a new full
        login cookie for the person who changed it. Raises AccountError if too weak."""
        acc = self.account()
        problem = two_step.password_problem(new_password, acc["email"])  # pyright: ignore
        if problem:
            raise AccountError(problem)
        with _scrypt_slot():
            pw = two_step.hash_password(new_password, self.scrypt_n)
        with self._tx() as db:
            acc = self._read_account(db)
            acc.update(pw=pw, changed=self.clock())  # pyright: ignore
            self._write_account(db, acc)  # pyright: ignore
            self._drop_all(db)
            sid = self._new_session(db, "full")
        self._log("password_changed")
        return sid  # pyright: ignore

    def new_backup_codes(self) -> list[str]:
        """After verify_again: 10 new backup codes (shown once); the old ones stop."""
        codes = two_step.new_backup_codes()
        with self._tx() as db:
            acc = self._read_account(db)
            acc["codes"] = [self._hash("backup", c) for c in codes]  # pyright: ignore
            self._write_account(db, acc)  # pyright: ignore
        for c in codes:
            remember_code(c)
        self._log("backup_codes_new")
        return codes

    def backup_codes_left(self) -> int:
        acc = self.account()
        return len(acc["codes"]) if acc else 0

    # ---- forgot password ----------------------------------------------------------------

    def start_reset(self, email: Any) -> tuple[str, str] | None:
        """(address, link token) when the email is the account's, no link was sent in the
        last 5 minutes and fewer than 3 in the last hour; else None. The newest 3 unexpired
        links all work, so a stranger asking again does not kill the owner's link. The
        caller always shows the same answer (and sends the email after answering)."""
        acc = self.account()
        if acc is None or type(email) is not str:
            return None
        if not hmac.compare_digest(email.strip().lower().encode(), acc["email"].encode()):
            return None
        now = self.clock()
        token = secrets.token_urlsafe(32)
        remember_own_secret(token, 24 * 3600)
        with self._tx() as db:
            last = db.execute("SELECT v FROM meta WHERE k = 'reset_sent'").fetchone()
            try:
                sent = [float(t) for t in json.loads(last[0])] if last is not None else []
            except (ValueError, TypeError):
                sent = []
            sent = [t for t in sent if now - 3600 < t <= now]
            if (sent and max(sent) + RESET_GAP > now) or len(sent) >= RESET_PER_HOUR:
                return None
            db.execute("DELETE FROM resets WHERE expires <= ?", (now,))
            db.execute(
                "INSERT INTO resets VALUES (?, ?, 0)",
                (self._hash("reset", token), now + RESET_SECONDS),
            )
            db.execute(  # only the newest few work
                "DELETE FROM resets WHERE token NOT IN "
                "(SELECT token FROM resets ORDER BY expires DESC LIMIT ?)",
                (RESET_KEEP,),
            )
            db.execute(
                "INSERT INTO meta VALUES ('reset_sent', ?) ON CONFLICT (k) DO UPDATE SET "
                "v = excluded.v",
                (json.dumps(sent + [now]),),
            )
        self._log("reset_link_sent")
        return acc["email"], token

    def reset_link_ok(self, token: Any) -> bool:
        if type(token) is not str or not token or len(token) > 200:
            return False
        with self._tx() as db:
            row = db.execute(
                "SELECT expires FROM resets WHERE token = ?", (self._hash("reset", token),)
            ).fetchone()
        return row is not None and row[0] > self.clock()  # pyright: ignore

    def reset_password(self, token: Any, new_password: Any, code: Any) -> str:
        """Forgot password, last step: the email link AND an authenticator or backup code.
        Returns "ok", "bad_link" (unknown, used or expired) or "bad_code". Raises
        AccountError for a weak password (the link stays usable). On "ok" every login
        ends and the link is used up."""
        if not self.reset_link_ok(token):
            return "bad_link"
        acc = self.account()
        problem = two_step.password_problem(new_password, acc["email"])  # pyright: ignore
        if problem:
            raise AccountError(problem)
        with _scrypt_slot():
            pw = two_step.hash_password(new_password, self.scrypt_n)
        key = self._hash("reset", token)
        now = self.clock()
        used_backup = self._code_kind(code) == "backup"
        with self._tx() as db:
            row = db.execute("SELECT expires, tries FROM resets WHERE token = ?", (key,)).fetchone()
            if row is None or row[0] <= now:
                db.execute("DELETE FROM resets WHERE token = ?", (key,))
                result = "bad_link"
            else:
                acc = self._read_account(db)
                ok = self._code_kind(code) in ("app", "backup") and self._second_ok(
                    db,
                    acc,  # pyright: ignore
                    code,
                    None,
                    email_ok=False,  # pyright: ignore
                )
                if not ok:
                    if row[1] + 1 >= RESET_TRIES:
                        db.execute("DELETE FROM resets WHERE token = ?", (key,))
                    else:
                        db.execute("UPDATE resets SET tries = tries + 1 WHERE token = ?", (key,))
                    result = "bad_code"
                else:
                    self._finish_reset(db, pw, now)
                    result = "ok"
        if result == "bad_code":  # pyright: ignore
            self._log("login_failed", allowed=False)
        elif result == "ok":  # pyright: ignore
            if used_backup:
                self._log("backup_code_used")
            self._log("password_reset")
        return result  # pyright: ignore

    def _finish_reset(self, db, pw: str, now: float) -> None:
        """Inside a transaction, after the person was proven: the new password hash goes
        in, every forgot-password link stops and every login ends."""
        acc = self._read_account(db)
        acc.update(pw=pw, changed=now, reset_at=now)  # pyright: ignore
        self._write_account(db, acc)  # pyright: ignore
        db.execute("DELETE FROM resets")
        self._drop_all(db)

    def check_reset_proof(self, email: Any, code: Any, bind: str) -> str | None:
        """Forgot password in the desktop app (no email set up), step 1: the account email
        AND an authenticator or backup code (used up NOW, no replay) replace the emailed
        link; the caller only allows it on the computer itself (see dashboard
        local_reset_ok) and counts the try first. Right -> a random single-use ticket for
        step 2 (memory only: a restart ends it; 10 minutes; tied to `bind`, the client
        address and device cookie; an own secret the AI can never send). Wrong email or
        wrong code -> None (the same answer, no ticket; a right code typed with a wrong
        email is NOT used up)."""
        acc = self.account()
        if acc is None:
            return None
        typed = email.strip().lower() if type(email) is str else ""
        email_ok = bool(typed) and hmac.compare_digest(typed.encode(), acc["email"].encode())
        kind = self._code_kind(code)
        with self._tx() as db:
            acc = self._read_account(db)
            # the code is only checked (and used up) with the right email
            ok = (
                email_ok
                and kind in ("app", "backup")
                and self._second_ok(db, acc, code, None, email_ok=False)  # pyright: ignore
            )
        if not ok:  # pyright: ignore
            self._log("reset_here_failed", allowed=False)
            return None
        if kind == "backup":
            self._log("backup_code_used")
        ticket = secrets.token_urlsafe(32)  # 256 bits
        remember_own_secret(ticket, TICKET_SECONDS)
        now = self.clock()
        with self._tickets_lock:
            self._tickets = {k: t for k, t in self._tickets.items() if t["expires"] > now}
            self._tickets[self._hash("ticket", ticket)] = {
                "expires": now + TICKET_SECONDS, "bind": self._hash("bind", bind), "tries": 0,
            }  # fmt: skip
            while len(self._tickets) > TICKET_KEEP:  # oldest first
                self._tickets.pop(next(iter(self._tickets)))
        return ticket

    def reset_with_ticket(
        self, ticket: Any, bind: str, new_password: Any, again: Any
    ) -> tuple[str, str]:
        """Step 2: the new password twice with the step-1 ticket. Returns ("ok", ""),
        ("again", why) for a weak or different password (the ticket stays, at most
        TICKET_TRIES wrong tries), ("over", why) after the last wrong try, or ("gone", "")
        for an unknown, expired, used or other-client ticket (an other-client ticket
        also dies). On "ok" the ticket is used up and every login ends."""
        if type(ticket) is not str or not ticket or len(ticket) > 200:
            return "gone", ""
        key = self._hash("ticket", ticket)
        now = self.clock()
        acc = self.account()
        with self._tickets_lock:
            held = self._tickets.get(key)
            if held is None or acc is None:
                return "gone", ""
            if held["expires"] <= now or not hmac.compare_digest(
                held["bind"], self._hash("bind", bind)
            ):
                del self._tickets[key]
                return "gone", ""
            problem = (
                "The two passwords are not the same."
                if new_password != again
                else two_step.password_problem(new_password, acc["email"])
            )
            if problem:
                held["tries"] += 1
                if held["tries"] >= TICKET_TRIES:
                    del self._tickets[key]
                    return "over", problem
                return "again", problem
            del self._tickets[key]  # single use, before anything is written
        with _scrypt_slot():
            pw = two_step.hash_password(new_password, self.scrypt_n)
        with self._tx() as db:
            self._finish_reset(db, pw, self.clock())
        with self._tickets_lock:
            self._tickets.clear()  # the password changed: no other ticket counts
        self._log("password_reset_here")
        return "ok", ""

    # ---- the growing wait after wrong tries ----------------------------------------------
    # A "bucket" is a client address, "dev:<id>" (a known device), "sid:<hash>" (one full
    # login, for choices made while logged in) or the account as a whole.

    def login_bucket(self, sid: str) -> str:
        return "sid:" + self._hash("sid", sid)[:32]

    def _bucket_row(self, db, bucket: str, now: float) -> tuple[str, tuple | None]:
        k = self._hash("addr", bucket)
        row = db.execute("SELECT count, last, wait_until FROM failed WHERE k = ?", (k,)).fetchone()
        if row is not None and row[1] < now - FORGET_AFTER:
            db.execute("DELETE FROM failed WHERE k = ?", (k,))
            row = None
        return k, row

    def _count(self, db, bucket: str, free: int, now: float) -> None:
        k, row = self._bucket_row(db, bucket, now)
        count = 1 if row is None else row[0] + 1
        wait = now + min(2 ** (count - free), MAX_WAIT) if count >= free else 0.0
        db.execute(
            "INSERT INTO failed VALUES (?, ?, ?, ?) ON CONFLICT (k) DO UPDATE SET "
            "count = excluded.count, last = excluded.last, wait_until = excluded.wait_until",
            (k, count, now, wait),
        )
        extra = db.execute("SELECT COUNT(*) FROM failed").fetchone()[0] - MAX_TRACKED
        if extra > 0:
            db.execute(
                "DELETE FROM failed WHERE k IN (SELECT k FROM failed ORDER BY last LIMIT ?)",
                (extra,),
            )

    def waiting(self, bucket: str) -> bool:
        """This bucket must wait before its next try (nothing is counted)."""
        now = self.clock()
        with self._tx() as db:
            _k, row = self._bucket_row(db, bucket, now)
        return row is not None and row[2] > now  # pyright: ignore

    def wait_left(self, bucket: str) -> int:
        """Seconds this bucket still has to wait (0: it may try now). Nothing is counted."""
        now = self.clock()
        with self._tx() as db:
            _k, row = self._bucket_row(db, bucket, now)
        return int(row[2] - now) + 1 if row is not None and row[2] > now else 0  # pyright: ignore

    def try_start(self, bucket: str, free: int = FREE_TRIES_ADDRESS) -> bool:
        """Before a password or code is checked: False when the bucket must wait; else the
        try is counted now (in the same transaction, so parallel requests cannot all slip
        through) and True. A right answer clears it again (succeeded)."""
        now = self.clock()
        with self._tx() as db:
            _k, row = self._bucket_row(db, bucket, now)
            if row is not None and row[2] > now:
                return False
            self._count(db, bucket, free, now)
        return True

    def failed(self, address: str) -> None:
        """Count a wrong try for an address and for the account as a whole."""
        now = self.clock()
        with self._tx() as db:
            self._count(db, address, FREE_TRIES_ADDRESS, now)
            self._count(db, ACCOUNT_BUCKET, FREE_TRIES_ACCOUNT, now)

    def account_failed(self) -> None:
        now = self.clock()
        with self._tx() as db:
            self._count(db, ACCOUNT_BUCKET, FREE_TRIES_ACCOUNT, now)

    def account_busy(self) -> bool:
        """Many wrong tries in total (any address): wrong passwords from unknown devices
        are hidden for now (decoy_login). Never blocks a right password and code."""
        return self.waiting(ACCOUNT_BUCKET)

    def succeeded(self, bucket: str, account: bool = True) -> None:
        """A right answer: the bucket starts again (account=True, after a full login or a
        right password + code: the account-wide count too)."""
        with self._tx() as db:
            db.execute("DELETE FROM failed WHERE k = ?", (self._hash("addr", bucket),))
            if account:
                db.execute("DELETE FROM failed WHERE k = ?", (self._hash("addr", ACCOUNT_BUCKET),))

    # ---- "Are you sure?" --------------------------------------------------------------------

    def _confirm_tag(self, key: str, sid_key: str, action: str, target: str, expires) -> str:
        data = json.dumps([key, sid_key, action, target, float(expires)], separators=(",", ":"))
        return hmac.new(self._sub("confirm-row"), data.encode(), hashlib.sha256).hexdigest()

    def ask(self, sid: str, action: str, target: str) -> str:
        now = self.clock()
        token = secrets.token_urlsafe(32)
        remember_own_secret(token, CONFIRM_SECONDS)
        key, sid_key, expires = (
            self._hash("confirm", token),
            self._hash("sid", sid),
            now + CONFIRM_SECONDS,
        )
        with self._tx() as db:
            db.execute("DELETE FROM confirms WHERE expires <= ?", (now,))
            extra = db.execute("SELECT COUNT(*) FROM confirms").fetchone()[0] - MAX_CONFIRMS + 1
            if extra > 0:
                db.execute(
                    "DELETE FROM confirms WHERE token IN "
                    "(SELECT token FROM confirms ORDER BY made LIMIT ?)",
                    (extra,),
                )
            db.execute(
                "INSERT INTO confirms VALUES (?, ?, ?, ?, ?, ?, ?)",
                (key, sid_key, action, target, expires, now,
                 self._confirm_tag(key, sid_key, action, target, expires)),
            )  # fmt: skip
        return token

    def _confirm_row(self, db, sid: Any, token: Any) -> tuple[str, tuple] | None:
        if not sid or not token or type(sid) is not str or type(token) is not str:
            return None
        if len(token) > 200:
            return None
        key = self._hash("confirm", token)
        row = db.execute(
            "SELECT sid, action, target, expires, tag FROM confirms WHERE token = ?", (key,)
        ).fetchone()
        if row is None or not hmac.compare_digest(row[0], self._hash("sid", sid)):
            return None
        if not hmac.compare_digest(str(row[4]), self._confirm_tag(key, *row[:4])):
            LOGGER.warning("Dashboard: a confirm row was changed outside Orto; refused")
            db.execute("DELETE FROM confirms WHERE token = ?", (key,))
            return None
        return key, row

    def peek(self, sid: Any, token: Any) -> tuple[str, str] | None:
        """(action, target) of a valid token of this login, NOT used up."""
        with self._tx() as db:
            found = self._confirm_row(db, sid, token)
        if found is None or found[1][3] <= self.clock():  # pyright: ignore
            return None
        return found[1][1], found[1][2]  # pyright: ignore

    def take(self, sid: Any, token: Any) -> tuple[str, str] | None:
        """(action, target) of a valid token of this login; used up (an expired one too).
        Another login's token, or a row changed outside Orto, is refused."""
        with self._tx() as db:
            found = self._confirm_row(db, sid, token)
            if found is None:
                return None
            key, row = found
            db.execute("DELETE FROM confirms WHERE token = ?", (key,))
        if row[3] <= self.clock():  # pyright: ignore
            return None
        return row[1], row[2]  # pyright: ignore

    def close(self) -> None:
        with self._lock:
            self._conn.close()
