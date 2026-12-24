"""Customer data stays inside (F4): data a helper read about one customer may only go back
to that customer, or to the company's own (internal) domains on the assistant rules.

A card line "reads customer data with: get_order, get_customer" names the reading actions.
Every action of such a helper must carry a session id. A reading action must also name the
customer (customer_id); the session then remembers that customer and, if given, the
customer's own email address (customer_contact, from your own system, never from the AI).

Deny by default: once a session holds customer data, only these actions are allowed:
  - the card's reading actions;
  - email actions whose every address is that customer's own address, on an internal
    domain, or one of the card's exact internal addresses;
  - http actions whose every URL (and every host-like value) is internal;
  - actions marked "may use <action> which sends nothing out".
Everything else is blocked. With two or more customers in one session, or no contact
address, only internal addresses are left.

Sessions are kept in a small SQLite file (so a restart forgets nothing; without a file they
live in memory and a WARNING says so), are forgotten after SESSION_SECONDS without use, and
at most MAX_SESSIONS sessions with customer data are kept: when full, a new session cannot
read customer data (blocked), so a full store never drops a tagged session early. An expired
session leaves a small "tainted" mark (keyed hash of its id, TAINT_SECONDS, at most
MAX_TAINTED): if the same id comes back it is internal-only, never fresh. A session id that
was never seen starts fresh, so keep one stable session id per conversation.
Session ids, customer ids and contacts are kept only as keyed hashes (the key is in a
separate `<file>.key`, mode 0600); the logbook gets a keyed label, never the id.
"""

from __future__ import annotations

import codecs
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from orto import lock_key
from orto.agent_guard.guard import (
    _ADDR,
    _HOST_TOKEN,
    _URL_PARTS,
    _find_urls,
    _flatten,
    _norm_key,
    _only_values,
    _views,
    email_spans,
)
from orto.audit import OlderStoreError, register_reasons
from orto.disguise import (
    CUT,
    WHOLE,
    clean,
    cut_addresses,
    ending,
    loose_addresses,
    plain_copies,
    run_copies,
    runs,
    tight_copies,
    whole_address,
    without_addresses,
)
from orto.hidden_codes import SPLIT, flat_addresses, hidden_texts, joined, turned
from orto.phone import normalize_phone
from orto.util import get_logger

LOGGER = get_logger()
DEFAULT_FILE = "orto_customer_sessions.db"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (sid TEXT PRIMARY KEY, seen REAL NOT NULL, more INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_seen ON sessions (seen);
CREATE TABLE IF NOT EXISTS customers (
    sid TEXT NOT NULL, cid TEXT NOT NULL, label TEXT NOT NULL, contact TEXT,
    PRIMARY KEY (sid, cid)
);
CREATE TABLE IF NOT EXISTS tainted (sid TEXT PRIMARY KEY, until REAL NOT NULL);
CREATE INDEX IF NOT EXISTS tainted_until ON tainted (until);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
STORE_TAG = b"orto-session-store-v1"
MAX_KEY_BYTES = 128  # a key locked with the lock key is 74 bytes
OPEN_TRIES = 20

MAX_SESSIONS = 10_000
SESSION_SECONDS = 24 * 3600
MAX_CUSTOMERS = 5  # per session; more are only counted as "more" (outbound is internal-only)
MAX_ARG_VIEW = 400_000
ODD_BEFORE = frozenset("!#$&*/=?^{|}~\"'`")
TAINT_SECONDS = 30 * 24 * 3600
MAX_TAINTED = 100_000

_ID = re.compile(r"[A-Za-z0-9_.:@-]{1,128}")
# host[:port] with at least two labels and a letters-only last label (evil.test:8080)
_HOSTLIKE = re.compile(r"[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,10}\.?(?::[0-9]{1,5})?")
# http argument names that may carry a host besides the URL itself
_HOST_WORDS = (
    "host", "proxy", "forward", "callback", "redirect", "domain", "server", "endpoint",
    "webhook", "target", "dest", "origin", "referer", "referrer", "via", "upstream", "relay",
)  # fmt: skip


# Windows has no owner/group/other file modes (os.stat always shows them open, and there is
# no os.fchmod): there the per-user folder (%APPDATA%) keeps the files private instead.
POSIX_MODES = os.name != "nt"


def valid_id(value: Any) -> bool:
    return type(value) is str and _ID.fullmatch(value) is not None


# argument names in a text message that hold the message itself, not where it goes
_TEXT_CONTENT = frozenset({"body", "text", "message", "content", "msg", "caption"})
# argument names that say where a text message goes: only allowed numbers there
_TEXT_TARGET_EXACT = frozenset({"to", "cc", "bcc", "group", "channel", "list", "chat"})
_TEXT_TARGET_PARTS = (
    "recipient", "number", "phone", "mobile", "contact", "chatid", "audience", "group",
    "channel", "msisdn",
)  # fmt: skip
# "replies only to the customer with:": names that say where a reply goes (only the
# customer's own contact there), and the plain values allowed anywhere else (ids, words)
_REPLY_TARGET_PARTS = _TEXT_TARGET_PARTS + (
    "email", "mail", "address", "replyto", "sendto", "dest", "url", "link", "webhook",
    "callback", "forward", "host",
)  # fmt: skip
_REPLY_CONTENT = _TEXT_CONTENT | {"subject", "title"}
_REPLY_VALUE = re.compile(r"[A-Za-z0-9_:#-]{1,64}")
_PLAIN_WORD = re.compile(r"[a-z][a-z_-]{0,31}")
_PLAIN_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")


def normalize_contact(value: Any) -> str | None:
    """A customer's own contact: a plain email address (lowercased) or a full phone number
    ('+<digits>'). None if it is neither."""
    if type(value) is str and len(value) <= 254 and _ADDR.fullmatch(value) is not None:
        return value.lower()
    return normalize_phone(value)


class CustomerBlock(Exception):
    def __init__(self, rule: str, origin: str | None = None) -> None:
        super().__init__(rule)
        self.rule, self.origin = rule, origin


class _Session:
    """One session as loaded from the store."""

    def __init__(self, more: bool = False) -> None:
        self.customers: dict[str, list] = {}  # customer hash -> [logbook label, contact hash]
        self.more = more

    def origin(self) -> str | None:
        labels = [label for label, _ in self.customers.values()] + (["more"] if self.more else [])
        return ",".join(labels) or None


class _NotReady(ValueError):
    """The store cannot be used (yet): another process may still be creating it."""


def _open_regular(path: str, flags: int) -> int:
    """os.open that refuses symbolic links and anything but a plain file."""
    fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError(f"{path}: not a plain file")
    return fd


def _store_tag(key: bytes, tag: bytes = STORE_TAG) -> str:
    return hmac.new(key, tag, hashlib.sha256).hexdigest()


def _key_temp(key_path: str, key: bytes) -> str:
    """The key, written whole to a new private file next to key_path; returns its path."""
    tmp = f"{key_path}.{secrets.token_hex(4)}.tmp"
    fd = _open_regular(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    try:
        os.write(fd, key)
        os.fsync(fd)
    finally:
        os.close(fd)
    return tmp


def _new_key_file(key_path: str) -> bytes:
    """A new key file, whole or not at all: written to a private temporary file, then linked
    in place (FileExistsError: another process won). A stopped start never leaves an empty
    or half-written key."""
    key = secrets.token_bytes(32)
    tmp = _key_temp(key_path, lock_key.seal(key, key_path))
    try:
        os.link(tmp, key_path)
    finally:
        os.unlink(tmp)
    return key


def _create_store(
    db_path: str, key_path: str, schema: str, tag: bytes
) -> tuple[bytes, sqlite3.Connection]:
    """A brand-new store: key file first (only one process wins), then the database with
    its keyed tag."""
    key = _new_key_file(key_path)
    os.close(_open_regular(db_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
    conn = sqlite3.connect(db_path, timeout=30, isolation_level=None, check_same_thread=False)
    conn.executescript(schema)
    conn.execute("INSERT INTO meta VALUES ('tag', ?)", (_store_tag(key, tag),))
    return key, conn


def _open_existing(
    db_path: str, key_path: str, schema: str, tag: bytes, what: str
) -> tuple[bytes, sqlite3.Connection]:
    reset = reset_hint(db_path)
    if not os.path.lexists(key_path):
        raise _NotReady(f"{key_path}: the key file of the {what} is missing.{reset}")
    fd = _open_regular(key_path, os.O_RDONLY)
    try:
        if POSIX_MODES and stat.S_IMODE(os.fstat(fd).st_mode) & 0o077:
            raise ValueError(f"{key_path}: the key file may be read by others (chmod 600 it).")
        data = os.read(fd, MAX_KEY_BYTES + 1)
    finally:
        os.close(fd)
    try:
        key = lock_key.unseal(data, key_path)
    except lock_key.LockKeyError as exc:
        raise ValueError(str(exc)) from exc
    damaged = f"{key_path}: the key file of the {what} is damaged.{reset}"
    old_windows = len(key) != 32  # builds before 0.3.16 wrote keys in Windows text mode
    if old_windows:
        key = key.replace(b"\r\n", b"\n")  # undoes exactly what text mode did; tag checks it
        if len(key) != 32:
            raise _NotReady(damaged)
    if not os.path.lexists(db_path):
        raise _NotReady(f"{db_path}: the {what} is missing but its key exists.{reset}")
    fd = _open_regular(db_path, os.O_RDONLY)
    try:
        st = os.fstat(fd)
        if st.st_size == 0:
            raise _NotReady(f"{db_path}: the {what} is empty.{reset}")
        if POSIX_MODES and stat.S_IMODE(st.st_mode) & 0o077:
            LOGGER.warning(f"The {what} was readable by others; set to 0600")
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    conn = sqlite3.connect(db_path, timeout=30, isolation_level=None, check_same_thread=False)
    try:
        row = conn.execute("SELECT v FROM meta WHERE k = 'tag'").fetchone()
    except sqlite3.DatabaseError:
        row = None
    if row is None or not hmac.compare_digest(row[0], _store_tag(key, tag)):
        conn.close()
        raise _NotReady(
            damaged
            if old_windows
            else f"{db_path}: this {what} does not belong to its key file "
            f"(replaced, damaged or a different key).{reset}"
        )
    if old_windows or lock_key.should_seal(data):  # the tag proves the key: write it back whole
        tmp = _key_temp(key_path, lock_key.seal(key, key_path))
        os.replace(tmp, key_path)
        LOGGER.warning("A key file was rewritten (repaired or locked)", path=key_path)
    conn.executescript(schema)
    return key, conn


def reset_hint(db_path: str) -> str:
    return (
        " Orto will not reset by itself. To reset on purpose, stop Orto and run: "
        f"python -m orto reset-store {db_path} --yes-i-am-sure (this is written to the logbook)."
    )


STORE_CREATED = "A new, empty store was created (first start)."
STORE_RESET = "A person reset a store on purpose with the reset-store command."
STORE_ADOPTED = "An existing store was added to the logbook's list of stores."
register_reasons([STORE_CREATED, STORE_RESET, STORE_ADOPTED])

# ---- seal: every store is bound to this install and its writes are counted ------------------
# In the store (keyed with the store's own key): 'bind' (the logbook's install id) and 'gen'
# (a write counter, raised by every transaction that changes something). In the logbook's
# list of stores (keyed, covered by the anchor): the store's instance id and the highest
# counter seen. So a store from another install, a different store file, or an older copy
# put back (rollback) is refused at start. For a store with sealed tables (approvals, money
# totals, phone page logins) the counter also covers every row in them: a row changed, added or
# removed by another program ("waiting" made "approved") is refused.


def _seal_mac(key: bytes, *parts: Any) -> str:
    data = json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def store_instance(key: bytes) -> str:
    """Keyed id of one store (every new store has a new key, so a new id)."""
    return _store_tag(key, b"orto-store-instance")[:32]


def _read_meta(conn: sqlite3.Connection, k: str) -> str | None:
    row = conn.execute("SELECT v FROM meta WHERE k = ?", (k,)).fetchone()
    return None if row is None else str(row[0])


def _put_meta(conn: sqlite3.Connection, k: str, v: str) -> None:
    conn.execute(
        "INSERT INTO meta VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v", (k, v)
    )


class StoreSeal:
    """The write counter of one store, mirrored to the logbook after every change."""

    def __init__(
        self, conn: sqlite3.Connection, key: bytes, audit: Any = None, db_path: str | None = None,
        tables: tuple[str, ...] = (),
    ) -> None:  # fmt: skip
        self.conn, self.key, self.audit, self.path = conn, key, audit, db_path
        self.tables = tables  # their rows are sealed too (names from our own code only)
        self.mark = 0  # the highest counter this process has seen in the file (in memory)

    def _older(self) -> ValueError:
        return ValueError(
            f"{self.path}: an older copy of the store was put back while Orto runs (its "
            f"write counter went down).{reset_hint(str(self.path))}"
        )

    def check(self) -> None:
        """Inside a transaction, before any read or write: the file's counter must not be
        below the highest one this process saw, nor below the logbook's mark (an older
        copy put back while Orto runs). Raises ValueError (fail closed)."""
        gen = self.gen()
        if gen is None or gen < self.mark:
            raise self._older()
        if self.audit is not None and hasattr(self.audit, "store_mark"):
            logged = self.audit.store_mark(self.path)
            if logged is not None and gen < logged:
                raise self._older()
        self.mark = gen

    def _gen_mac(self, text: str) -> str:
        """The seal of a counter value, and of every row in the sealed tables."""
        if not self.tables:
            return _seal_mac(self.key, "gen", text)
        rows = [
            [table, sorted(json.dumps(row) for row in self.conn.execute(f"SELECT * FROM {table}"))]
            for table in self.tables
        ]
        return _seal_mac(self.key, "gen+rows", text, rows)

    def gen(self) -> int | None:
        """The counter, or None if missing. Raises ValueError if it, or a row in a sealed
        table, was changed outside Orto."""
        own = bool(self.tables) and not self.conn.in_transaction
        if own:  # the counter and the rows of one moment, also while another process writes
            self.conn.execute("BEGIN")
        try:
            raw = _read_meta(self.conn, "gen")
            if raw is None:
                return None
            text, _, mac = raw.partition(":")
            if not text.isdigit() or not hmac.compare_digest(mac, self._gen_mac(text)):
                raise ValueError(
                    f"{self.path}: the store was changed outside Orto (its write counter or "
                    f"its rows).{reset_hint(str(self.path))}"
                )
            return int(text)
        finally:
            if own:
                self.conn.execute("COMMIT")

    def seal_rows(self) -> None:
        """At open: a store from before its rows were sealed gets that seal once (the counter
        goes up, so the old kind of seal is an older copy from now on)."""
        if not self.tables:
            return
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            text, _, mac = (_read_meta(self.conn, "gen") or "").partition(":")
            old = text.isdigit() and hmac.compare_digest(mac, _seal_mac(self.key, "gen", text))
            if old and self.audit is not None and hasattr(self.audit, "store_mark"):
                logged = self.audit.store_mark(self.path)
                old = logged is None or int(text) >= logged  # an older copy: refused as usual
            if old:
                self.set_gen(int(text) + 1)
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise

    def set_gen(self, gen: int) -> None:
        _put_meta(self.conn, "gen", f"{gen}:{self._gen_mac(str(gen))}")

    def bind(self, install_id: str) -> None:
        _put_meta(self.conn, "bind", _seal_mac(self.key, "bind", install_id))

    def bound_to(self, install_id: str) -> bool | None:
        raw = _read_meta(self.conn, "bind")
        if raw is None:
            return None
        return hmac.compare_digest(raw, _seal_mac(self.key, "bind", install_id))

    def bump(self) -> int:
        """Inside the store's transaction: the next counter value."""
        if self.tables:  # checked when the transaction began; the rows are changed now
            text = (_read_meta(self.conn, "gen") or "0").partition(":")[0]
            gen = int(text) + 1
        else:
            gen = (self.gen() or 0) + 1
        self.set_gen(gen)
        self.mark = max(self.mark, gen)
        return gen

    def seen(self, gen: int, lock: Any = None) -> None:
        """After the commit: tell the logbook. The logbook refuses a counter below its
        mark; that is only harmless when another writer already reported a newer one (the
        file's counter is at least the mark now), else it is an older copy: raise."""
        if self.audit is None or not hasattr(self.audit, "store_seen"):
            return
        try:
            self.audit.store_seen(self.path, gen)
        except OlderStoreError:
            if lock is not None:
                with lock:
                    now = self.gen()
            else:
                now = self.gen()
            logged = self.audit.store_mark(self.path) if hasattr(self.audit, "store_mark") else None
            if now is None or (logged is not None and now < logged) or now < self.mark:
                raise self._older() from None


class StoreTx:
    """`with StoreTx(seal, conn, lock) as db:` one BEGIN IMMEDIATE transaction; when it
    changed anything, the store's write counter goes up in the same transaction and the
    logbook learns the new value right after the commit."""

    def __init__(self, seal: StoreSeal | None, conn: sqlite3.Connection, lock: Any) -> None:
        self.seal, self.conn, self.lock = seal, conn, lock

    def __enter__(self) -> sqlite3.Connection:
        self.lock.acquire()
        try:
            self.conn.execute("BEGIN IMMEDIATE")
        except BaseException:
            self.lock.release()
            raise
        if self.seal is not None:
            try:
                self.seal.check()  # an older copy put back while Orto runs: refused
            except BaseException:
                self.conn.execute("ROLLBACK")
                self.lock.release()
                raise
        self.before = self.conn.total_changes
        return self.conn

    def __exit__(self, kind, exc, _tb) -> bool:
        gen = None
        try:
            if kind is None:
                try:
                    if self.seal is not None and self.conn.total_changes != self.before:
                        gen = self.seal.bump()
                    self.conn.execute("COMMIT")
                except BaseException:
                    self.conn.execute("ROLLBACK")
                    raise
            else:
                self.conn.execute("ROLLBACK")
        finally:
            self.lock.release()
        if gen is not None:
            self.seal.seen(gen, self.lock)  # pyright: ignore
        return False


class TxStore:
    """Base of a store that sets self._seal, self._conn and self._lock."""

    def _tx(self) -> StoreTx:
        """One transaction; a change raises the store's write counter (see StoreSeal)."""
        return StoreTx(self._seal, self._conn, self._lock)  # pyright: ignore


class SealedStore(TxStore):
    """Base of a store whose rows are sealed with a keyed digest (also sets self._key) and
    whose meta row 'state' holds the seal."""

    def _mac(self, *parts: Any) -> str:
        data = json.dumps(parts, ensure_ascii=True, separators=(",", ":"))
        return hmac.new(self._key, data.encode("ascii"), hashlib.sha256).hexdigest()  # pyright: ignore

    @staticmethod
    def _read_state(db, damaged: str) -> tuple[int, str]:
        """The meta row 'state' split into (version, digest); a missing or odd row refuses."""
        row = db.execute("SELECT v FROM meta WHERE k = 'state'").fetchone()
        if row is None or ":" not in str(row[0]):
            raise ValueError(damaged)
        version_text, digest = str(row[0]).split(":", 1)
        if not version_text.isdigit():
            raise ValueError(damaged)
        return int(version_text), digest

    def _open_state(self, created: bool, damaged: str, first: Any, load: Any = None) -> None:
        """At open: no 'state' row in a store that existed means its seal is gone: refuse
        (ValueError(damaged)); a store created just now gets its first seal (first(db)).
        load(db), if given, checks an existing seal in the same transaction."""
        with self._tx() as db:
            if db.execute("SELECT 1 FROM meta WHERE k = 'state'").fetchone() is None:
                if not created:  # the seal of a store that existed is gone: refuse
                    raise ValueError(damaged)
                first(db)
            elif load is not None:
                load(db)


def open_memory(schema: str) -> tuple[bytes, sqlite3.Connection, None]:
    """A store that lives in memory only: (key, connection, no seal)."""
    conn = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
    conn.executescript(schema)
    return secrets.token_bytes(32), conn, None


def open_sealed(
    db_path: str,
    schema: str = _SCHEMA,
    tag: bytes = STORE_TAG,
    what: str = "customer session store",
    audit: Any = None,
    name: str | None = None,
    legacy_table: str | None = None,
    sealed_tables: tuple[str, ...] = (),
) -> tuple[bytes, sqlite3.Connection, bool, StoreSeal]:
    """Open a store (or, only when BOTH files are absent, create it); returns the key, the
    connection, whether it was created just now and its seal. Never resets by itself.

    audit: the logbook (an orto.audit.AuditLog), which keeps the list of stores. If both
    files of a store the logbook knows are gone, the store is refused (fail closed) instead
    of starting fresh; only `python -m orto reset-store` allows a fresh start. A store from
    another install, a different store file in its place, or an older copy put back is
    refused too. legacy_table: a file from before stores had a key and seal, holding this
    table, is upgraded in place (its data kept) when the logbook does not know the store.
    sealed_tables: every row in them is covered by the seal (see StoreSeal)."""
    key_path = db_path + ".key"
    problem = None
    if legacy_table is not None:
        _upgrade_legacy(db_path, key_path, schema, tag, legacy_table, audit)
    for _ in range(OPEN_TRIES):  # another process may be creating the store right now
        if not os.path.lexists(key_path) and not os.path.lexists(db_path):
            entry = _registry_entry(audit, db_path)
            if entry is not None and entry["state"] == "created":
                raise ValueError(
                    f"{db_path}: the {what} existed before (the logbook says so), but both "
                    f"its files are gone.{reset_hint(db_path)}"
                )
            try:
                key, conn = _create_store(db_path, key_path, schema, tag)
            except FileExistsError:
                pass
            else:
                seal = StoreSeal(conn, key, audit, db_path, sealed_tables)
                try:
                    if audit is not None and hasattr(audit, "install_id"):
                        seal.bind(audit.install_id)
                    seal.set_gen(0)
                    if audit is not None and hasattr(audit, "register_store"):
                        audit.register_store(
                            db_path, "created", store_instance(key), 0, STORE_CREATED,
                            "store_created", name or os.path.basename(db_path),
                        )  # fmt: skip
                except BaseException:
                    conn.close()
                    raise
                return key, conn, True, seal
        try:
            key, conn = _open_existing(db_path, key_path, schema, tag, what)
        except _NotReady as exc:
            problem = exc
            time.sleep(0.1)
            continue
        seal = StoreSeal(conn, key, audit, db_path, sealed_tables)
        try:
            seal.seal_rows()
            _check_seal(seal, db_path, what, name)
            seal.mark = seal.gen() or 0
        except BaseException:
            conn.close()
            raise
        return key, conn, False, seal
    raise ValueError(str(problem))


def _registry_entry(audit: Any, db_path: str) -> dict[str, Any] | None:
    if audit is None or not hasattr(audit, "store_entry"):
        return None
    return audit.store_entry(db_path)  # a changed list of stores raises (fail closed)


def _check_seal(seal: StoreSeal, db_path: str, what: str, name: str | None) -> None:
    """An existing store against the logbook's list of stores (see the seal notes above)."""
    audit, hint = seal.audit, reset_hint(db_path)
    gen = seal.gen()  # a changed counter raises
    if audit is None or not hasattr(audit, "store_entry"):
        if gen is None:
            seal.set_gen(0)
        return
    entry = audit.store_entry(db_path)
    instance = store_instance(seal.key)
    if seal.bound_to(audit.install_id) is False:
        raise ValueError(
            f"{db_path}: this {what} belongs to another Orto install (another logbook).{hint}"
        )
    if entry is not None and entry["state"] == "created" and entry["instance"] is not None:
        if not hmac.compare_digest(instance, entry["instance"]):
            raise ValueError(
                f"{db_path}: a different {what} file was put in place of the one the logbook "
                f"knows.{hint}"
            )
        if gen is None or seal.bound_to(audit.install_id) is None:
            raise ValueError(f"{db_path}: the seal of the {what} is missing.{hint}")
        if gen < entry["gen"]:
            raise ValueError(
                f"{db_path}: an older copy of the {what} was put back (the logbook has seen "
                f"newer changes).{hint}"
            )
        if gen > entry["gen"]:  # the last change was written but not yet told to the logbook
            seal.seen(gen)
        return
    # not in the list yet (an existing store from before the list, or reset and remade)
    if entry is not None and entry["state"] == "reset" and entry["instance"] == instance:
        raise ValueError(
            f"{db_path}: this {what} was reset on purpose; these are its old files.{hint}"
        )
    if hasattr(audit, "store_paths_for") and audit.store_paths_for(instance, db_path):
        raise ValueError(f"{db_path}: this {what} belongs at another place.{hint}")
    seal.conn.execute("BEGIN IMMEDIATE")
    try:
        seal.bind(audit.install_id)
        if gen is None:
            gen = 0
            seal.set_gen(0)
        seal.conn.execute("COMMIT")
    except BaseException:
        seal.conn.execute("ROLLBACK")
        raise
    audit.register_store(
        db_path, "created", instance, gen, STORE_ADOPTED, "store_created",
        name or os.path.basename(db_path),
    )  # fmt: skip


def _upgrade_legacy(
    db_path: str, key_path: str, schema: str, tag: bytes, table: str, audit: Any
) -> None:
    """A store file from before keys and seals (no key file, no meta table, holds `table`):
    give it a key and a tag in place, keeping its data. Only when the logbook does not
    know the store (otherwise a missing key is damage, refused as usual)."""
    if os.path.lexists(key_path) or not os.path.lexists(db_path):
        return
    if _registry_entry(audit, db_path) is not None:
        return
    fd = _open_regular(db_path, os.O_RDONLY)
    os.close(fd)
    conn = sqlite3.connect(db_path, timeout=30, isolation_level=None, check_same_thread=False)
    try:
        names = {n for (n,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "meta" in names or table not in names:
            return
        try:
            key = _new_key_file(key_path)
        except FileExistsError:
            return  # another process is upgrading it
        conn.executescript(  # one transaction: the tables and the tag, or nothing
            f"BEGIN IMMEDIATE;{schema}INSERT INTO meta VALUES ('tag', '{_store_tag(key, tag)}');"
            "COMMIT;"
        )
        os.chmod(db_path, 0o600)
        LOGGER.warning("An old store file was upgraded in place (data kept)", path=db_path)
    finally:
        conn.close()


class CustomerData:
    def __init__(
        self,
        card: Any,
        kinds: dict[str, str],
        label: Callable[[str], str] | None = None,
        path: str | None = None,
        audit: Any = None,
    ) -> None:
        """path: SQLite file for the sessions (None = memory only; a restart forgets them).
        audit: the logbook, which remembers that the store exists (see open_sealed)."""
        self.helper = card.helper_id  # one store file can serve several helpers
        self.reads = set(card.customer_reads)
        self.internal = list(card.internal_domains)
        self.internal_addresses = set(card.internal_addresses)
        self.no_send = set(card.no_send)
        self.text_tools = set(getattr(card, "text_tools", ()))
        self.reply_tools = set(getattr(card, "reply_tools", ()))
        self.internal_numbers = set(getattr(card, "internal_numbers", ()))
        self.kinds = kinds  # tool -> policy kind
        if path is None:
            LOGGER.warning(
                "Customer sessions are kept in memory only: a restart forgets which sessions "
                "hold customer data (turn on the logbook or give session_store=<file>)"
            )
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
        else:
            self._key, self._conn, _new, self._seal = open_sealed(
                path, audit=audit, name="sessions"
            )
        self._label = label or (lambda cid: "customer #" + self._hash("l:" + cid)[:12])
        self._lock = threading.Lock()
        self.max_sessions = MAX_SESSIONS
        self.session_seconds = SESSION_SECONDS
        self.clock = time.time

    def _hash(self, text: str) -> str:
        return hmac.new(self._key, text.encode("utf-8"), hashlib.sha256).hexdigest()

    def _is_internal(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in self.internal)

    def count_sessions(self) -> int:  # pyright: ignore
        with StoreTx(self._seal, self._conn, self._lock) as db:
            return db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]

    def review(
        self, tool: str, args: Any, session_id: Any, customer_id: Any, contact: Any
    ) -> str | None:
        """Raises CustomerBlock, or returns the session's data origin (logbook labels)."""
        if not valid_id(session_id):
            raise CustomerBlock("customer_data_no_session")
        reading = tool in self.reads
        cid = mark = None
        if reading:
            cid = _one_customer_id(args, customer_id)
            norm = normalize_contact(contact) if contact is not None else None
            if contact is not None and norm is None:
                raise CustomerBlock("customer_data_bad_contact")
            mark = self._hash("m:" + norm) if norm else None
        blocked = None
        with StoreTx(self._seal, self._conn, self._lock):
            try:
                origin = self._review(
                    tool, args, self._hash(f"s:{self.helper}:{session_id}"), cid, mark
                )
            except CustomerBlock as block:  # what was done before the block stays true
                blocked, origin = block, None
        if blocked is not None:
            raise blocked
        return origin  # pyright: ignore

    def is_session_contact(self, session_id: Any, contact: str) -> bool:
        """Is `contact` (normalized) the own contact of the one customer whose data this
        session read? (For "replies only to the customer".) Two or more customers, no
        contact, or an unknown session: False."""
        if not valid_id(session_id) or type(contact) is not str:
            return False
        sid = self._hash(f"s:{self.helper}:{session_id}")
        with StoreTx(self._seal, self._conn, self._lock):
            session = self._load(sid)
        if session is None or session.more or len(session.customers) != 1:  # pyright: ignore
            return False
        mark = next(iter(session.customers.values()))[1]  # pyright: ignore
        return mark is not None and hmac.compare_digest(self._hash("m:" + contact), mark)

    def _review(
        self, tool: str, args: Any, sid: str, cid: str | None, mark: str | None
    ) -> str | None:
        db, now = self._conn, self.clock()
        self._expire(now)
        session = self._load(sid)
        if session is None and db.execute("DELETE FROM tainted WHERE sid = ?", (sid,)).rowcount:
            session = _Session(more=True)  # an expired session came back: internal-only
            db.execute("INSERT INTO sessions VALUES (?, ?, 1)", (sid, now))
        if session is not None:
            db.execute("UPDATE sessions SET seen = ? WHERE sid = ?", (now, sid))
            reading_plain = cid is not None and self.kinds.get(tool, "plain") == "plain"
            if tool not in self.no_send and not reading_plain:
                self._check_targets(tool, args, session)
        if cid is None:
            return session.origin() if session else None
        key = self._hash("c:" + cid)
        entry = session.customers.get(key) if session else None
        if entry and mark and entry[1] and entry[1] != mark:
            raise CustomerBlock("customer_data_contact_conflict", session.origin())  # pyright: ignore
        if session is None:
            if db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] >= self.max_sessions:
                raise CustomerBlock("customer_data_busy")
            session = _Session()
            db.execute("INSERT INTO sessions VALUES (?, ?, 0)", (sid, now))
        if entry:
            if mark and not entry[1]:
                entry[1] = mark
                db.execute(
                    "UPDATE customers SET contact = ? WHERE sid = ? AND cid = ?", (mark, sid, key)
                )
        elif len(session.customers) < MAX_CUSTOMERS:
            session.customers[key] = [self._label(cid), mark]
            db.execute(
                "INSERT INTO customers VALUES (?, ?, ?, ?)",
                (sid, key, session.customers[key][0], mark),
            )
        else:
            session.more = True
            db.execute("UPDATE sessions SET more = 1 WHERE sid = ?", (sid,))
        return session.origin()

    def _load(self, sid: str) -> _Session | None:
        row = self._conn.execute("SELECT more FROM sessions WHERE sid = ?", (sid,)).fetchone()
        if row is None:
            return None
        session = _Session(more=bool(row[0]))
        for key, label, contact in self._conn.execute(
            "SELECT cid, label, contact FROM customers WHERE sid = ? ORDER BY rowid", (sid,)
        ):
            session.customers[key] = [label, contact]
        return session

    def _expire(self, now: float) -> None:
        """Idle sessions become tainted marks; old marks go."""
        db = self._conn
        db.execute("DELETE FROM tainted WHERE until < ?", (now,))
        old = [r[0] for r in db.execute(
            "SELECT sid FROM sessions WHERE seen < ?", (now - self.session_seconds,)
        )]  # fmt: skip
        if not old:
            return
        db.executemany(
            "INSERT INTO tainted VALUES (?, ?) ON CONFLICT (sid) DO UPDATE SET until = excluded.until",
            [(sid, now + TAINT_SECONDS) for sid in old],
        )
        db.executemany("DELETE FROM customers WHERE sid = ?", [(sid,) for sid in old])
        db.executemany("DELETE FROM sessions WHERE sid = ?", [(sid,) for sid in old])
        extra = db.execute("SELECT COUNT(*) FROM tainted").fetchone()[0] - MAX_TAINTED
        if extra > 0:  # oldest marks go first
            db.execute(
                "DELETE FROM tainted WHERE sid IN (SELECT sid FROM tainted ORDER BY until LIMIT ?)",
                (extra,),
            )

    def _check_targets(self, tool: str, args: Any, session: _Session) -> None:
        block = CustomerBlock("customer_data_outbound", session.origin())
        contact = None  # keyed hash of the one customer's own address
        if len(session.customers) == 1 and not session.more:
            contact = next(iter(session.customers.values()))[1]
        if tool in self.reply_tools:
            self._check_reply_targets(args, contact, block)
            return
        if tool in self.text_tools:
            self._check_text_targets(args, contact, block)
            return
        kind = self.kinds.get(tool, "plain")
        if kind not in ("email", "http") or type(args) is not dict:
            raise block  # deny by default: Orto cannot see where this goes
        views, keys = arg_views(args)
        if kind == "email":
            found = all_addresses(args)  # one more in disguise counts as well
            for address in found or [None]:
                if address is None:  # no address, or one in an odd form
                    raise block
                if address in self.internal_addresses:
                    continue
                if self._is_internal(address.rsplit("@", 1)[1]):
                    continue
                if contact is None or self._hash("m:" + address) != contact:
                    raise block
        else:
            urls = [u for v in views for u in _find_urls(v)]
            if not urls:
                raise block
            for url in urls:
                try:
                    host = urlsplit(url).hostname
                except ValueError:
                    raise block
                if not host or not self._is_internal(host):
                    raise block
            # Only the URL may name a host: any other host-like value must be internal too.
            for key, value in keys:
                if type(value) is not str or any(p in _norm_key(key) for p in _URL_PARTS):
                    continue
                host_key = any(w in _norm_key(key) for w in _HOST_WORDS)
                tokens = _HOST_TOKEN.findall(value) if host_key else [value.strip()]
                for token in tokens:
                    token = token.lower()
                    if _HOSTLIKE.fullmatch(token) and _letters_tld(token):
                        if not self._is_internal(token.split(":")[0]):
                            raise block

    def _check_text_targets(self, args: Any, contact: str | None, block: CustomerBlock) -> None:
        """A text message (SMS, WhatsApp, ...): under a recipient-like name (to, cc, phone,
        number, channel, group, ...) only the customer's own number or an internal number is
        allowed; any other value outside the message text must be one of those numbers or a
        short plain word (like "sms"); at least one number is needed. Anything else (a URL,
        a local number, odd text): blocked."""
        if type(args) is not dict:
            raise block
        numbers = 0

        def target_ok(value: str) -> bool:
            nonlocal numbers
            phone = normalize_phone(value)
            if phone is None:
                return False
            numbers += 1
            if phone in self.internal_numbers:
                return True
            return contact is not None and hmac.compare_digest(self._hash("m:" + phone), contact)

        def walk(value: Any, depth: int, content: bool, target: bool = False) -> None:
            if depth > 20:
                raise block
            kind = type(value)
            if kind is dict:
                for key, item in value.items():
                    if type(key) is not str:
                        raise block
                    key_n = _norm_key(key)
                    if not _PLAIN_KEY.fullmatch(key) and not target_ok(key):
                        raise block
                    # only plain text right under a message-text name is skipped (never a
                    # nested object, which could hold another "to")
                    is_text = type(item) is str or (
                        type(item) in (list, tuple) and all(type(x) is str for x in item)
                    )
                    is_target = (
                        target
                        or key_n in _TEXT_TARGET_EXACT
                        or any(part in key_n for part in _TEXT_TARGET_PARTS)
                    )
                    if is_target:
                        walk(item, depth + 1, False, True)
                    else:
                        walk(item, depth + 1, key_n in _TEXT_CONTENT and is_text)
            elif kind in (list, tuple):
                for item in value:
                    walk(item, depth + 1, content, target)
            elif kind is str:
                if content:
                    return
                if target:
                    if not target_ok(value):
                        raise block
                    return
                # only plain ASCII forms pass, so nothing hidden (encoded, look-alike) gets by
                if not _PLAIN_WORD.fullmatch(value) and not target_ok(value):
                    raise block
            elif target and value is not None:
                raise block  # under a recipient name only a number written as text
            elif kind is bool or value is None:
                return
            elif not content:
                raise block  # a bare number (int/float) could be a number without a +

        walk(args, 0, False)
        if numbers == 0:
            raise block

    def _check_reply_targets(self, args: Any, contact: str | None, block: CustomerBlock) -> None:
        """A reply ("replies only to the customer with: <action>"): under a recipient-like
        name (to, email, phone, address, ...) only the session's one customer's own contact
        (the email address or phone number given when the data was read), an internal
        address or an internal number; at least one recipient is needed. Plain text right
        under a message-text name (text, body, message, subject, ...) is the reply itself.
        Every other value must be a short plain id or word (no address, number or link in
        it). Anything else: blocked."""
        if type(args) is not dict:
            raise block
        recipients = 0

        def target_ok(value: Any) -> bool:
            nonlocal recipients
            norm = normalize_contact(value.strip()) if type(value) is str else None
            if norm is None:
                return False
            if "@" in norm:
                ok = norm in self.internal_addresses or self._is_internal(norm.rsplit("@", 1)[1])
            else:
                ok = norm in self.internal_numbers
            ok = ok or (
                contact is not None and hmac.compare_digest(self._hash("m:" + norm), contact)
            )
            recipients += ok
            return ok

        def walk(value: Any, depth: int, content: bool, target: bool = False) -> None:
            if depth > 20:
                raise block
            kind = type(value)
            if kind is dict:
                for key, item in value.items():
                    if type(key) is not str or not _PLAIN_KEY.fullmatch(key):
                        raise block
                    key_n = _norm_key(key)
                    is_text = type(item) is str or (
                        type(item) in (list, tuple) and all(type(x) is str for x in item)
                    )
                    is_target = (
                        target
                        or key_n in _TEXT_TARGET_EXACT
                        or any(part in key_n for part in _REPLY_TARGET_PARTS)
                    )
                    if is_target:
                        walk(item, depth + 1, False, True)
                    else:
                        walk(item, depth + 1, key_n in _REPLY_CONTENT and is_text)
            elif kind in (list, tuple):
                for item in value:
                    walk(item, depth + 1, content, target)
            elif target:
                if not target_ok(value):
                    raise block  # under a recipient name only an allowed contact, as text
            elif kind is str:
                if content:
                    return
                long_number = value.isdigit() and len(value) >= 8  # could be a phone number
                if not _REPLY_VALUE.fullmatch(value) or long_number:
                    raise block
            elif kind is bool or value is None or kind is int:
                return
            elif not content:
                raise block

        walk(args, 0, False)
        if recipients == 0:
            raise block


def arg_views(args: dict) -> tuple[list[str], list[tuple[str, Any]]]:
    """Every argument text, plus decoded/normalized copies, and the (name, value) pairs."""
    texts: list[str] = []
    keys: list[tuple[str, Any]] = []
    _flatten(args, texts, keys)
    return _views(texts, _only_values(texts, keys), MAX_ARG_VIEW), keys


def email_addresses(views: list[str]) -> set[str | None]:
    """Lowercased addresses in the texts. An address right after one of ODD_BEFORE (like
    'evil!owner@x' or '"evil"owner@x') is unclear and comes back as None."""
    found: set[str | None] = set()
    for view in views:
        for start, end in email_spans(view):
            odd = start > 0 and view[start - 1] in ODD_BEFORE
            found.add(None if odd else view[start:end].lower())
    return found


ADDRESS_IN = re.compile(r"[\w.+-]{1,64}@[\w-]+(?:\.[\w-]+)*\.[^\W\d_]{2,24}")


_OFTEN = frozenset(
    way
    for word in "cc you see the and our are for not but can was all your with this that from have".split()
    for way in (word[::-1], codecs.encode(word, "rot13"))
)


def _no_words(m: re.Match) -> str:
    """A gap in the place of a normal word (in a text that was turned round)."""
    core = m.group().strip(".,:;!?()'\"").lower()
    normal = core in _OFTEN or (len(core) >= 5 and core.isalpha())
    return " \n\n\n\n " if normal else m.group()


def _near_ats(text: str) -> list[str]:
    """The readable bits with an "@" in them; of a long one what stands around it."""
    out = []
    for bit in text.split(SPLIT):
        if len(bit) <= 300:
            out.append(bit)
        else:
            spots = [m.start() for m in re.finditer("@", bit)][:60]
            out += [bit[max(0, spot - 120) : spot + 120] for spot in spots]
    return [bit for bit in out if "@" in bit]


def _maybe_address(bit: str) -> bool:
    """Not noise: normal text read as a code has all sorts of signs and capitals mixed."""
    if "@" not in bit or len(bit) < 6:
        return False
    spot = bit.index("@")
    near = bit[max(0, spot - 60) : spot + 60]
    signs = {c for c in near if not c.isalnum() and c not in "@.-_+" and not c.isspace()}
    odd = len(re.findall(r"[a-z][A-Z]|[A-Z]{2}[a-z]", near))
    return len(signs) <= 2 and odd <= 1 and len(signs) + odd <= (1 if len(near) < 14 else 3)


def _coded_addresses(values: list[str], known: tuple[str, ...]) -> set[str]:
    """Addresses in a code that is itself in disguise (see orto.hidden_codes); of `known`
    ones the coded form does not count."""
    coded, round_ = hidden_texts(values)
    found = set()
    bits = dict.fromkeys(bit for text in coded if "@" in text for bit in _near_ats(text))
    for bit in bits:
        if not _maybe_address(bit):
            continue
        for way in (bit, bit[::-1], codecs.encode(bit, "rot13")):
            tight = re.sub(r"[^\S\n]+|[^\w\s@.+-]+", "", joined(way))
            for a in [*ADDRESS_IN.findall(tight), *loose_addresses(way), *cut_addresses(way)]:
                last = a.rpartition(".")[2]  # (the text around the code can stick to it)
                if any(ending("." + last[:n]) for n in range(2, len(last) + 1)):
                    found.add(a.lower())
    found |= flat_addresses(values)
    alone = [
        t for run in runs(values) if "@" in run and len(run) <= 200 for t in turned(clean(run))
    ]
    for text in dict.fromkeys([*round_, *alone]):
        if len(text) > 60 and not re.search(r"\s", text) and any(" " in v for v in values):
            continue  # all words stuck together
        if "@" in text:  # (normal sentences turned round have longer words)
            short = re.sub(r"\S+", _no_words, text)
            some = [*loose_addresses(short), *cut_addresses(text)]
            found |= {a.lower() for a in some if not a.split("@")[0].isdigit()}  # "2 @ 4.50"
    if not known:
        return found
    own = re.compile(f".*(?:{'|'.join(map(re.escape, known))})[a-z]{{0,3}}")
    return {
        a
        for a in found
        if not any(own.fullmatch(w) for w in (a, a[::-1], codecs.encode(a, "rot13")))
    }


def all_addresses(args: dict) -> set[str | None]:
    """email_addresses() of the arguments, plus the ones in disguise: decoded (web codes,
    base64 ...), cut in pieces, spelled out, or cut over values that follow each other."""
    views, _keys = arg_views(args)
    found = email_addresses(views)
    texts: list[str] = []
    keys: list[tuple[str, Any]] = []
    _flatten(args, texts, keys)
    values = _only_values(texts, keys)
    copies = [c for c, how in plain_copies(views) if how == WHOLE and "@" in c]
    found |= email_addresses(copies)
    # the normal addresses are known now: whatever is left with an "@" is one in disguise
    rest = [without_addresses(v) for v in values]
    hidden, more = run_copies(rest), set()
    for copy, how in [*plain_copies(["\n\n\n\n".join(rest)]), *hidden]:
        if "@" in copy or "at" in copy.lower():
            more |= set(cut_addresses(copy))
        if "@" in copy and how != CUT:  # (there normal words may stand together)
            more |= set(loose_addresses(copy)) if how == WHOLE else set()
            more |= {a for a in email_addresses([copy]) if a is not None and whole_address(a)}
    known = [re.escape(a) for a in found if a]
    # an address found above, with the start of the next value stuck to it ("...testOrder")
    same = re.compile(f"(?:{'|'.join(known)})[^\\W_]*") if known else None
    for a in {a.lower() for a in more}:
        if re.search(r"@[0-9]{1,2}(?:am|pm|nz|cz)\.", a):  # "See you @ 11 am. It is open."
            continue
        ways = (a, a[::-1], codecs.encode(a, "rot13"))
        if same is None or not any(same.fullmatch(way) for way in ways):
            found.add(a)
    for short, copy in tight_copies(rest):
        if "@" in copy and "@" not in short:  # (here words in front may stick to it too)
            ends = tuple(a for a in found if a)
            tight = {a.lower() for a in loose_addresses(copy) + ADDRESS_IN.findall(copy)}
            found |= {a for a in tight if not a.endswith(ends)}
    found |= _coded_addresses(rest, tuple(a for a in found if a))
    if hidden.too_much:
        found.add(None)
    return found


def _one_customer_id(args: Any, given: Any) -> str:
    """The customer of a reading action: `customer_id` given with the check and/or the
    top-level `customer_id` argument. Missing, odd or two different ids: blocked."""
    ids = set()
    for value in (given, args.get("customer_id") if type(args) is dict else None):
        if value is None:
            continue
        if type(value) is int:
            value = str(value)
        if type(value) is not str:  # list, dict, bool, float, ...: unclear
            raise CustomerBlock("customer_data_no_customer")
        ids.add(value)
    if len(ids) != 1:
        raise CustomerBlock("customer_data_no_customer")
    cid = ids.pop()
    if not valid_id(cid):
        raise CustomerBlock("customer_data_no_customer")
    return cid


def _letters_tld(host: str) -> bool:
    label = host.split(":")[0].rstrip(".").rsplit(".", 1)[-1]
    return len(label) >= 2 and label.isalpha()
