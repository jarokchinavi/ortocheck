"""Logbook (audit log): one record per decision, chained by keyed hashes, stored in SQLite.

Privacy: a record never holds prompt, answer or argument text, only its length and a keyed
(salted) hash. Tamper evidence: each record's hash covers its fields and the previous
record's hash (HMAC-SHA256 with a secret key kept in a separate file), so changing,
inserting or removing a record breaks the chain and `verify()` reports the first broken one.
A keyed anchor file next to the database (`<path>.anchor`) holds the newest record's number
and hash, so removing the newest records (or restoring an older copy) is found too. The
anchor (and the head marker) also hold a keyed digest of the list of stores and of the newest
monthly summary, so deleting or rolling those back is found as well.
Cleanup checks every record it removes (its hash and its links) first; if anything does not
fit, it removes nothing and keeps the evidence.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timedelta, timezone
from typing import Any

from orto import lock_key
from orto.util import get_logger

LOGGER = get_logger(__name__)

GENESIS = "0" * 64
MAX_LIMIT = 1000
_LABEL = re.compile(r"[A-Za-z0-9_.:,#@ -]{0,200}")
_TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_CLEANUP_EVERY_SECONDS = 24 * 3600

# Reasons stored as plain text: only the fixed texts Orto itself produces (producers call
# register_reasons). Any other reason is stored as "custom reason #<keyed hash>".
KNOWN_REASONS: set[str] = set()
TRIAL_MARK = (
    "Trial: "  # old rows only: new decisions are no longer marked; still accepted when stored
)


def register_reasons(reasons: Any) -> None:
    KNOWN_REASONS.update(r for r in reasons if isinstance(r, str) and len(r) <= 500)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    seq INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    check_name TEXT NOT NULL,
    allowed INTEGER NOT NULL,
    reason TEXT NOT NULL,
    rule TEXT NOT NULL,
    risk REAL NOT NULL,
    request_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    content_len INTEGER NOT NULL,
    content_hash TEXT NOT NULL,
    helper_id TEXT,
    job_id TEXT,
    data_origin TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS records_ts ON records (ts);
CREATE INDEX IF NOT EXISTS records_request ON records (request_id);
CREATE INDEX IF NOT EXISTS records_rule ON records (rule);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS gaps (
    start_seq INTEGER PRIMARY KEY, end_seq INTEGER NOT NULL, before_hash TEXT NOT NULL,
    last_hash TEXT NOT NULL, mac TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS summaries (
    n INTEGER PRIMARY KEY, month TEXT NOT NULL UNIQUE, body TEXT NOT NULL,
    prev_mac TEXT NOT NULL, mac TEXT NOT NULL
);
"""

IMPORTANT_DAYS = 365  # blocked, waiting, a person's answers, money, limits, stores
# Rules (reason codes) whose rows are kept IMPORTANT_DAYS even when allowed.
IMPORTANT_RULES = (
    "waiting_for_person", "approved_by_person", "denied_by_person", "approval_expired",
    "approval_used", "store_reset", "store_created", "would_wait", "logins_wiped",
)  # fmt: skip
IMPORTANT_CHECKS = ("money_action", "money_limit", "approval", "store", "account")
KEEP_CHECKS = ("store", "report")  # never removed: which stores exist, monthly reports sent
# Records that are no decision about a message or an action (not counted as allowed/blocked).
NOT_DECISIONS = ("account", "money_limit", "store", "approval", "report", "proof", "assistant")
# system rows of the Products tab and of the person's own lists: not an assistant's ask
COUNT_SKIP = ("check_switches", "warning_words", "trusted_recipients", "trusted_sites",
              "trusted_payees", "supplier_limits")  # fmt: skip
_ITEM_NOTE = re.compile(r"(?:wait|held) ap_[A-Za-z0-9_-]+")
CLOCK_MARGIN = timedelta(days=1)  # cleanup's "now" is at most the newest record + this


def is_important(record: dict[str, Any]) -> bool:
    """Is this row kept IMPORTANT_DAYS (1 year) rather than the normal retention?"""
    rule = str(record.get("rule", ""))
    return (
        not record.get("allowed")
        or rule in IMPORTANT_RULES
        or rule.startswith(("limit_", "would_"))
        or record.get("check") in IMPORTANT_CHECKS
    )


class OlderStoreError(ValueError):
    """A store reported a write counter below the logbook's mark (an older copy put back)."""


@dataclass
class AuditRecord:
    """One decision. Holds no user text: `content_len`/`content_hash` describe the checked
    text. `helper_id`, `job_id` and `data_origin` are reserved for later use."""

    check: str  # e.g. agent_action, scan_prompt, analyze_output
    allowed: bool
    reason: str  # plain reason, written by Orto (never user text)
    rule: str = ""
    risk: float = 0.0
    request_id: str = ""
    subject: str = ""  # tool label or similar short name
    content_len: int = 0
    content_hash: str = ""
    helper_id: str | None = None
    job_id: str | None = None
    data_origin: str | None = None
    ts: str = ""
    seq: int = 0
    prev_hash: str = ""
    hash: str = ""


_FIELDS = [f.name for f in fields(AuditRecord)]
_COLUMNS = [("check_name" if n == "check" else n) for n in _FIELDS]


def _now() -> str:
    return datetime.now(timezone.utc).strftime(_TS_FORMAT)


def to_timestamp(value: datetime | str) -> str:
    """ISO time (naive = UTC) -> the stored, sortable UTC format. Raises ValueError only."""
    try:
        if isinstance(value, str):
            value = datetime.fromisoformat(value.strip())
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).strftime(_TS_FORMAT)
    except (OverflowError, ValueError, TypeError, AttributeError) as exc:
        raise ValueError("time must be an ISO time, e.g. 2026-12-01T00:00:00Z") from exc


def _label(value: Any) -> str:
    """Short plain text kept as is; anything else becomes 'invalid#<hash>'."""
    text = value if isinstance(value, str) else str(value)
    if _LABEL.fullmatch(text):
        return text
    return "invalid#" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]


def _optional(value: Any) -> str | None:
    return None if value is None else _label(value)


def _yes_no(value: Any) -> Any:
    """0 or 1 from the file as False or True; any other value stays as it is, so that its
    record no longer fits its hash (a 2 would pass as True but is not found by a filter)."""
    return bool(value) if value in (0, 1) else value


class AuditLog:
    """SQLite logbook. Interface: write(record), query(**filters), verify(), cleanup().

    Parameters:
        path: database file (created if missing, unless create=False).
        retention_days: records older than this are removed by cleanup() (None = keep all).
        key_path: secret key file for the hashes (default: `<path>.key`, created with 0600).
            A key is only ever created together with a new, empty logbook.
    """

    def __init__(
        self,
        path: str,
        retention_days: int | None = 90,
        key_path: str | None = None,
        create: bool = True,
        important_days: int | None = IMPORTANT_DAYS,
    ) -> None:
        if retention_days is not None and (type(retention_days) is not int or retention_days < 1):
            raise ValueError("audit: retention_days must be a positive whole number")
        if important_days is not None and (type(important_days) is not int or important_days < 1):
            raise ValueError("audit: important_days must be a positive whole number")
        if not create and not os.path.exists(path):
            raise FileNotFoundError(f"audit: no logbook at {path}")
        self.path = path
        self.retention_days = retention_days
        self.important_days = important_days
        self.anchor_path = path + ".anchor"
        self.warnings: list[str] = []
        self._lock = threading.Lock()
        self._last_cleanup = 0.0
        is_new = not os.path.exists(path)
        if is_new and os.path.exists(self.anchor_path):
            raise ValueError(f"audit: logbook {path} is missing but its anchor file exists")
        if is_new:
            os.close(os.open(path, os.O_CREAT | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600))
        self._conn = sqlite3.connect(
            path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self._conn.executescript(_SCHEMA)
        self._key = self._load_key(key_path or path + ".key", is_new)
        if is_new:  # start the chain: head marker and anchor for "nothing written yet"
            self._set_head(0, GENESIS, self._extras_digest())
        else:
            self._upgrade_head()
            self._migrate_store_names()
        for missing in self.missing_stores():
            self.warnings.append(f"a store the logbook knows is missing: {missing}")
            LOGGER.error("A store the logbook knows is missing", path=missing)
        if retention_days is not None:
            self.cleanup()

    # ---- key and hashing ------------------------------------------------------------

    def _load_key(self, key_path: str, is_new: bool) -> bytes:
        if not os.path.exists(key_path):
            # Never make a new key for an existing logbook: that would hide tampering.
            if not is_new or os.path.exists(self.anchor_path):
                raise ValueError(f"audit: key missing ({key_path}) for an existing logbook")
            fd = os.open(
                key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600
            )
            with os.fdopen(fd, "wb") as f:
                f.write(lock_key.seal(secrets.token_hex(32).encode("ascii"), key_path))
        if os.name != "nt" and os.stat(key_path).st_mode & 0o077:  # Windows: no such modes
            self.warnings.append(f"key file {key_path} can be read by other users (use chmod 600)")
            LOGGER.warning("Audit key file is readable by other users", path=key_path)
        try:
            with open(key_path, "rb") as f:
                data = f.read(4096)
            text = lock_key.unseal(data, key_path)
            key = bytes.fromhex(text.decode("ascii").strip())
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError(f"audit: key file {key_path} is unreadable") from exc
        except lock_key.LockKeyError as exc:
            raise ValueError(f"audit: {exc}") from exc
        if len(key) < 16:
            raise ValueError(f"audit: key file {key_path} is too short")
        check = hmac.new(key, b"orto-audit-key-check", hashlib.sha256).hexdigest()
        stored = self._meta("key_check")
        if stored is None:
            if not is_new:
                raise ValueError("audit: key check is missing from the logbook")
            self._conn.execute("INSERT INTO meta VALUES ('key_check', ?)", (check,))
        elif not hmac.compare_digest(stored, check):
            raise ValueError(f"audit: key file {key_path} does not belong to this logbook")
        if lock_key.should_seal(data):  # the check above proves the key: lock it now
            lock_key.write_file(key_path, lock_key.seal(text, key_path))
        return key

    def _mac(self, *parts: Any) -> str:
        data = json.dumps(parts, separators=(",", ":"), ensure_ascii=True)
        return hmac.new(self._key, data.encode("ascii"), hashlib.sha256).hexdigest()

    def fingerprint(self, text: str | None) -> tuple[int, str]:
        """(length, keyed hash) of a text; the text itself is never stored."""
        if text is None:
            return 0, ""
        return len(text), self._mac("content", text)[:32]

    def _record_hash(self, rec: AuditRecord) -> str:
        values = asdict(rec)
        values.pop("hash")
        return self._mac("record", [values[n] for n in _FIELDS if n != "hash"])

    def _meta(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def _set_meta(self, key: str, value: str) -> None:
        self._conn.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))

    def _set_head(self, seq: int, last_hash: str, digest: str) -> None:
        """Head marker in the database plus the keyed anchor file outside it (atomic
        replace). Called inside the write transaction: if the commit then fails, the anchor
        is ahead and verify fails (fail closed). `digest` covers the list of stores and the
        newest monthly summary (see _extras_digest)."""
        value = json.dumps([seq, last_hash, digest, self._mac("head2", seq, last_hash, digest)])
        self._set_meta("head", value)
        tmp = f"{self.anchor_path}.{os.getpid()}.{threading.get_ident()}.tmp"
        fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(value)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.anchor_path)

    def _read_head(self, raw: str | None) -> tuple[int, str, str] | None:
        """(seq, hash, extras digest) of a head marker or anchor; None if changed. A marker
        from before the digest existed reads as the digest of an empty list."""
        try:
            items = json.loads(raw)  # pyright: ignore
            if len(items) == 4:
                seq, last_hash, digest, mac = items
                if hmac.compare_digest(str(mac), self._mac("head2", seq, last_hash, digest)):
                    return int(seq), str(last_hash), str(digest)
            elif len(items) == 3:
                seq, last_hash, mac = items
                if hmac.compare_digest(str(mac), self._mac("head", seq, last_hash)):
                    return int(seq), str(last_hash), self._mac("extras", [])
        except (ValueError, TypeError):
            pass
        return None

    def _read_anchor(self) -> str | None:
        try:
            with open(self.anchor_path, "r", encoding="ascii") as f:
                return f.read()
        except (OSError, UnicodeDecodeError):
            return None

    def _extras_digest(self) -> str:
        """Keyed digest of the list of stores and the monthly summary marker."""
        rows = self._conn.execute(
            "SELECT key, value FROM meta WHERE key LIKE 'store:%' OR key = 'summary_head' "
            "ORDER BY key"
        ).fetchall()
        return self._mac("extras", [list(r) for r in rows])

    def _head_state(self) -> tuple[int, str, str, bool]:
        """Where the next record goes: (seq, hash, extras digest, trusted). The newest of
        the anchor file and the head marker (never the newest row: removing the newest
        rows must not let new records hide that). trusted=False: neither marker is valid,
        or rows exist beyond them."""
        tail = self._tail()
        heads = [
            h
            for h in (self._read_head(self._read_anchor()), self._read_head(self._meta("head")))
            if h
        ]
        if not heads:
            return tail[0], tail[1], self._extras_digest(), False
        best = max(heads, key=lambda h: h[0])  # anchor first on a tie
        if tail[0] > best[0]:
            return tail[0], tail[1], best[2], False
        return best[0], best[1], best[2], True

    def _extras_problem(self) -> str | None:
        """None if the list of stores and the summary marker match the head and anchor."""
        seq, _hash, digest, trusted = self._head_state()
        if not trusted:
            return "the logbook's last-record marker and anchor file cannot be trusted"
        if not hmac.compare_digest(digest, self._extras_digest()):
            return "the logbook's list of stores or its monthly summary marker was changed"
        return None

    def _rehead(self) -> None:
        """After a change to the list of stores or the summary marker: same head, new digest
        (callers check _extras_problem() first, so tampering is never sealed)."""
        seq, last_hash, _digest, _trusted = self._head_state()
        self._set_head(seq, last_hash, self._extras_digest())

    def _upgrade_head(self) -> None:
        """A head marker from before the digest existed: rewrite it once with the digest,
        but only when marker and anchor agree."""
        raw = self._meta("head")
        try:
            legacy = len(json.loads(raw)) == 3  # pyright: ignore
        except (ValueError, TypeError):
            return
        head, anchor = self._read_head(raw), self._read_head(self._read_anchor())
        if not legacy or head is None or head != anchor:
            return
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._set_head(head[0], head[1], self._extras_digest())
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def _checkpoint(self) -> tuple[int, str, str | None]:
        """(seq, hash) of the last removed record, or (0, GENESIS); third item = problem."""
        raw = self._meta("checkpoint")
        if raw is None:
            return 0, GENESIS, None
        try:
            seq, last_hash, mac = json.loads(raw)
        except (ValueError, TypeError):
            return 0, GENESIS, "checkpoint is unreadable"
        if not hmac.compare_digest(str(mac), self._mac("checkpoint", seq, last_hash)):
            return 0, GENESIS, "checkpoint was changed"
        return int(seq), str(last_hash), None

    def _tail(self) -> tuple[int, str]:
        """(seq, hash) of the newest record ever written: the newest row, or the end of
        the removed records (checkpoint or a gap) if the newest rows were removed."""
        found = [self._checkpoint()[:2]]
        row = self._conn.execute(
            "SELECT seq, hash FROM records ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row is not None:
            found.append((row[0], row[1]))
        row = self._conn.execute(
            "SELECT end_seq, last_hash FROM gaps ORDER BY end_seq DESC LIMIT 1"
        ).fetchone()
        if row is not None:
            found.append((row[0], row[1]))
        return max(found, key=lambda item: item[0])

    def _gaps(self) -> tuple[dict[int, tuple[int, str, str]], int | None]:
        """Removed runs of records in the middle of the chain: start -> (end, hash before
        the run, hash of the run's last record). Second item: first changed gap."""
        gaps, bad = {}, None
        for start, end, before, last, mac in self._conn.execute(
            "SELECT start_seq, end_seq, before_hash, last_hash, mac FROM gaps ORDER BY start_seq"
        ):
            if not hmac.compare_digest(str(mac), self._mac("gap", start, end, before, last)):
                bad = start if bad is None else bad
            gaps[start] = (end, before, last)
        return gaps, bad

    # ---- store list (which stores exist; see orto.job_card.customer.open_sealed) -----------
    # Each entry: state ('created' or 'reset'), the store's instance id (keyed, from the
    # store's own key), and its write counter (generation). The list is covered by the
    # digest in the head marker and anchor; every creation and reset is also a chained
    # record (check "store", request_id "store:<id>"), and those records are never removed.

    @property
    def install_id(self) -> str:
        """Keyed id of this install (this logbook): stores are bound to it."""
        return self._mac("install-id")[:32]

    def _store_name(self, db_path: str) -> str:
        """How the logbook names a store: '@<file name>' for a store in the logbook's own
        folder (so the whole data folder can move to another place or computer, e.g. a
        restored backup), else its full path. A name that already starts with '@' stays."""
        if db_path.startswith("@"):
            return db_path
        real = os.path.realpath(db_path)
        if os.path.dirname(real) == os.path.dirname(os.path.realpath(self.path)):
            return "@" + os.path.basename(real)
        return real

    def _store_file(self, name: str) -> str:
        """The file a store name stands for, on this computer."""
        if name.startswith("@"):
            return os.path.join(os.path.dirname(os.path.realpath(self.path)), name[1:])
        return name

    def _store_meta_key(self, db_path: str) -> str:
        return "store:" + self._store_name(db_path)

    def store_id(self, db_path: str) -> str:
        return self._mac("store-id", self._store_name(db_path))[:24]

    def _store_keys(self) -> list[str]:
        """The meta keys of all stores the logbook knows ('store:<name>')."""
        rows = self._conn.execute("SELECT key FROM meta WHERE key LIKE 'store:%'").fetchall()
        return [k for (k,) in rows]

    def _migrate_store_names(self) -> None:
        """Logbooks from before Dec 14, 2026 named every store by its full path, so a data
        folder could not move. Rename the stores in the logbook's own folder to '@<file>'
        once (same state, instance and counter, newly keyed), in one transaction. A list of
        stores that was changed outside Orto is left alone: verify() reports it."""
        with self._lock:
            moved = {}  # old key -> new key, for the stores in the logbook's own folder
            for k in self._store_keys():
                if not k.startswith("store:@"):
                    name = self._store_name(k[6:])
                    if name.startswith("@"):
                        moved[k] = "store:" + name
            if not moved or self._extras_problem():
                return
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for key, new in moved.items():
                    entry = self._entry_locked(key)
                    if entry is None or self._meta(new) is not None:
                        continue
                    state, inst, gen = entry["state"], entry["instance"], entry["gen"]
                    self._set_meta(
                        new,
                        json.dumps([state, inst, gen, self._mac("store2", new, state, inst, gen)]),
                    )
                    self._conn.execute("DELETE FROM meta WHERE key = ?", (key,))
                self._rehead()
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def _entry_locked(self, name: str) -> dict[str, Any] | None:
        raw = self._meta(name)
        if raw is None:
            return None
        try:
            items = json.loads(raw)
            if len(items) == 4:
                state, instance, gen, mac = items
                good = hmac.compare_digest(
                    str(mac), self._mac("store2", name, state, instance, gen)
                )
            else:
                (state, mac), instance, gen = items, None, 0
                good = hmac.compare_digest(str(mac), self._mac("store", name, state))
        except (ValueError, TypeError):
            good = False
        if not good or state not in ("created", "reset") or type(gen) is not int:  # pyright: ignore
            raise ValueError(f"audit: the logbook's entry for the store {name[6:]} was changed")
        return {"state": state, "instance": instance, "gen": gen}  # pyright: ignore

    def store_entry(self, db_path: str) -> dict[str, Any] | None:
        """{state, instance, gen} for a store file, or None (never seen). Raises
        ValueError if the entry or the list of stores was changed outside Orto."""
        with self._lock:
            problem = self._extras_problem()
            if problem:
                raise ValueError(f"audit: {problem}")
            return self._entry_locked(self._store_meta_key(db_path))

    def register_store(
        self,
        db_path: str,
        state: str,
        instance: str | None,
        gen: int,
        reason: str | None = None,
        rule: str | None = None,
        subject: str | None = None,
    ) -> None:
        """Set a store's entry; with a reason, also write the chained store record (same
        transaction). Raises ValueError if the list of stores was changed outside Orto."""
        name = self._store_meta_key(db_path)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                problem = self._extras_problem()
                if problem:
                    raise ValueError(f"audit: {problem}")
                self._entry_locked(name)  # a changed entry raises
                self._set_meta(
                    name,
                    json.dumps(
                        [state, instance, gen, self._mac("store2", name, state, instance, gen)]
                    ),
                )
                if reason is not None:
                    rec = self._clean(
                        AuditRecord(
                            check="store", allowed=True, reason=reason, rule=rule or "",
                            subject=subject or os.path.basename(db_path),
                            request_id="store:" + self.store_id(db_path),
                        )
                    )  # fmt: skip
                    self._append_locked(rec, self._extras_digest())
                else:
                    self._rehead()
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def store_mark(self, db_path: str) -> int | None:
        """The highest write counter the logbook saw for a store (None: not in the list)."""
        with self._lock:
            entry = self._entry_locked(self._store_meta_key(db_path))
        if entry is None or entry["state"] != "created":
            return None
        return entry["gen"]

    def store_seen(self, db_path: str, gen: int) -> None:
        """A store wrote generation `gen`: raise its high-water mark (never lowers it).
        A counter below the mark raises OlderStoreError (an older copy was put back, or
        another writer already reported a newer one: the caller tells them apart)."""
        name = self._store_meta_key(db_path)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                entry = self._entry_locked(name)
                if entry is not None and entry["state"] == "created" and gen < entry["gen"]:
                    raise OlderStoreError(
                        f"audit: the store {db_path} reported write {gen}, but the logbook "
                        f"has seen write {entry['gen']} (an older copy was put back?)"
                    )
                if entry is not None and entry["state"] == "created" and gen > entry["gen"]:
                    problem = self._extras_problem()
                    if problem:
                        raise ValueError(f"audit: {problem}")
                    inst = entry["instance"]
                    self._set_meta(
                        name,
                        json.dumps(
                            ["created", inst, gen, self._mac("store2", name, "created", inst, gen)]
                        ),
                    )
                    self._rehead()
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def store_paths_for(self, instance: str, db_path: str) -> list[str]:
        """Other places the logbook knows this store instance at (state 'created')."""
        here = self._store_meta_key(db_path)
        out = []
        with self._lock:
            for name in self._store_keys():
                entry = self._entry_locked(name)
                if name != here and entry and entry["state"] == "created":
                    if entry["instance"] == instance:
                        out.append(self._store_file(name[6:]))
        return out

    def missing_stores(self) -> list[str]:
        """Store files the logbook knows exist (state 'created') but that are gone."""
        with self._lock:
            out = []
            for name in self._store_keys():
                try:
                    entry = self._entry_locked(name)
                except ValueError:
                    continue  # verify reports it
                where = self._store_file(name[6:])
                if entry and entry["state"] == "created" and not os.path.lexists(where):
                    out.append(where)
        return out

    def has_request(self, rule: str, request_id: str) -> bool:
        """Is there a record with this rule and request id (e.g. an approval already used)?"""
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM records WHERE request_id = ? AND rule = ? LIMIT 1",
                (request_id, rule),
            ).fetchone()
        return row is not None

    # ---- write / query --------------------------------------------------------------

    def _clean(self, record: AuditRecord) -> AuditRecord:
        return AuditRecord(
            check=_label(record.check),
            allowed=bool(record.allowed),
            reason=self._reason(record.reason),
            rule=_label(record.rule),
            risk=round(float(record.risk), 4),
            request_id=_label(record.request_id),
            subject=self._subject(record.subject),
            content_len=int(record.content_len),
            content_hash=_label(record.content_hash),
            helper_id=_optional(record.helper_id),
            job_id=_optional(record.job_id),
            data_origin=_optional(record.data_origin),
            ts=_now(),
        )

    def _append_locked(self, rec: AuditRecord, digest: str | None = None) -> None:
        """Insert rec after the head (inside a transaction). The head comes from the
        anchor/head marker, never from the newest row, so removed newest rows stay a
        visible hole. digest None keeps the head's digest (never seals a changed list)."""
        seq, last_hash, head_digest, _trusted = self._head_state()
        rec.seq, rec.prev_hash = seq + 1, last_hash
        rec.hash = self._record_hash(rec)
        row = [getattr(rec, n) for n in _FIELDS]
        row[_FIELDS.index("allowed")] = int(rec.allowed)
        self._conn.execute(
            f"INSERT INTO records ({', '.join(_COLUMNS)}) "
            f"VALUES ({', '.join('?' * len(_COLUMNS))})",
            row,
        )
        self._set_head(rec.seq, rec.hash, head_digest if digest is None else digest)

    def write(self, record: AuditRecord) -> AuditRecord:
        """Append one record (fills ts, seq, prev_hash, hash). Raises on failure."""
        rec = self._clean(record)
        with self._lock:
            rec.ts = _now()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._append_locked(rec)
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            if self.retention_days and time.time() - self._last_cleanup > _CLEANUP_EVERY_SECONDS:
                try:  # after the new record, so cleanup's "now" is current
                    self._cleanup_locked()
                except Exception as exc:
                    LOGGER.error("Logbook cleanup failed", error_type=type(exc).__name__)
        return rec

    def _reason(self, reason: Any) -> str:
        if isinstance(reason, str) and reason in KNOWN_REASONS:
            return reason
        # a trial-mode assistant's decision: the same known reason, marked "Trial: "
        if isinstance(reason, str) and reason.startswith(TRIAL_MARK):
            if reason[len(TRIAL_MARK) :] in KNOWN_REASONS:
                return reason
        return "custom reason #" + self._mac("reason", str(reason))[:12]

    def _subject(self, subject: Any) -> str:
        text = subject if isinstance(subject, str) else str(subject)
        if _LABEL.fullmatch(text) and len(text) <= 80:
            return text
        return "subject #" + self._mac("subject", text)[:12]

    def keyed_label(self, prefix: str, text: str) -> str:
        """'<prefix> #<short keyed hash>' for a name that must not be stored as is."""
        return f"{prefix} #" + self._mac("label", text)[:12]

    def query(
        self,
        allowed: bool | None = None,
        check: str | None = None,
        since: datetime | str | None = None,
        until: datetime | str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Newest records first, filtered by allowed/blocked, check name and time range."""
        where, params = [], []
        if allowed is not None:
            where.append("allowed = ?")
            params.append(int(bool(allowed)))
        if check:
            where.append("check_name = ?")
            params.append(check)
        if since is not None:
            where.append("ts >= ?")
            params.append(to_timestamp(since))
        if until is not None:
            where.append("ts <= ?")
            params.append(to_timestamp(until))
        limit = max(1, min(int(limit), MAX_LIMIT))
        sql = f"SELECT {', '.join(_COLUMNS)} FROM records"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY seq DESC LIMIT ?"
        with self._lock:
            rows = self._conn.execute(sql, [*params, limit]).fetchall()
        out = []
        for row in rows:
            item = dict(zip(_FIELDS, row))
            item["allowed"] = bool(item["allowed"])
            out.append(item)
        return out

    def counts(self, since: datetime | str) -> dict[str, int]:
        """Decisions since a time: allowed / blocked / waiting (for a person). Only checks
        of messages and actions count (not logins, limit changes, store records or the
        system rows of products and warning words). A repeat of the same waiting item (or
        the same held link) counts once, as it is one decision for the person."""
        skip = NOT_DECISIONS + COUNT_SKIP
        sql = (
            "SELECT allowed, rule = 'waiting_for_person', data_origin FROM records WHERE ts >= ? "
            f"AND check_name NOT IN ({', '.join('?' * len(skip))})"
        )
        out = {"allowed": 0, "blocked": 0, "waiting": 0}
        seen: set[str] = set()
        with self._lock:
            rows = self._conn.execute(sql, (to_timestamp(since), *skip)).fetchall()
        for allowed, waiting, origin in rows:
            kind = "waiting" if waiting else "allowed" if allowed else "blocked"
            match = _ITEM_NOTE.search(origin or "") if kind != "allowed" else None
            if match:  # the same waiting item or held link: one decision
                if match.group(0) in seen:
                    continue
                seen.add(match.group(0))
            out[kind] += 1
        return out

    def decision_rows(self, since: str, until: str) -> list[tuple[str, str, str, bool, str, int]]:
        """Decisions with since <= ts < until (stored timestamps), grouped:
        (helper_id or '', check, rule, allowed, reason, count). Only checks of messages and
        actions (no logins, limit changes, store, report or assistant records)."""
        sql = (
            "SELECT coalesce(helper_id, ''), check_name, rule, allowed, reason, COUNT(*) "
            "FROM records WHERE ts >= ? AND ts < ? "
            f"AND check_name NOT IN ({', '.join('?' * len(NOT_DECISIONS))}) "
            "GROUP BY 1, 2, 3, 4, 5 ORDER BY 1, 2, 3, 4, 5"
        )
        with self._lock:
            rows = self._conn.execute(sql, (since, until, *NOT_DECISIONS)).fetchall()
        return [(h, c, r, bool(a), reason, n) for h, c, r, a, reason, n in rows]

    def record(self, seq: int) -> dict[str, Any] | None:
        """One record by its number (None if there is no such record, e.g. removed)."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT {', '.join(_COLUMNS)} FROM records WHERE seq = ?", (int(seq),)
            ).fetchone()
        if row is None:
            return None
        item = dict(zip(_FIELDS, row))
        item["allowed"] = bool(item["allowed"])
        return item

    def with_rule(self, rule: str, limit: int = 10) -> list[dict[str, Any]]:
        """The newest records with this rule (newest first)."""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {', '.join(_COLUMNS)} FROM records WHERE rule = ? "
                "ORDER BY seq DESC LIMIT ?",
                (rule, max(1, min(int(limit), MAX_LIMIT))),
            ).fetchall()
        out = []
        for row in rows:
            item = dict(zip(_FIELDS, row))
            item["allowed"] = bool(item["allowed"])
            out.append(item)
        return out

    def newest_seq(
        self, rule: str, subjects: Any = None, helper_id: str | None = None
    ) -> int | None:
        """seq of the newest record with this rule (and one of `subjects`, and this
        helper_id, when given), else None."""
        sql, params = "SELECT MAX(seq) FROM records WHERE rule = ?", [rule]
        if subjects is not None:
            subjects = list(subjects)
            if not subjects:
                return None
            sql += f" AND subject IN ({', '.join('?' * len(subjects))})"
            params += subjects
        if helper_id is not None:
            sql += " AND helper_id = ?"
            params.append(helper_id)
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
        return row[0] if row and row[0] is not None else None

    def last_seen(self, helper_id: str) -> str | None:
        """Time (ISO) of the newest check this assistant asked for, else None."""
        with self._lock:
            row = self._conn.execute(
                "SELECT MAX(ts) FROM records WHERE helper_id = ? AND check_name IN "
                "('agent_action', 'money_action')",
                (helper_id,),
            ).fetchone()
        return row[0] if row else None

    def first_ts(self) -> str | None:
        """Time of the oldest record still kept (store records are never removed, so this
        is about when this install started)."""
        with self._lock:
            row = self._conn.execute("SELECT MIN(ts) FROM records").fetchone()
        return row[0] if row else None

    def summary_seal(self, month: str) -> str | None:
        """The seal (keyed MAC) of a month's sealed summary, or None if there is none."""
        with self._lock:
            row = self._conn.execute(
                "SELECT mac FROM summaries WHERE month = ?", (month,)
            ).fetchone()
        return row[0] if row else None

    def proof_key(self) -> bytes:
        """The key that seals proof reports and receipts (made from the logbook key, so the
        logbook key itself never has to be handed out). See orto.audit.proof."""
        return proof_key_from(self._key)

    # ---- verify / cleanup -----------------------------------------------------------

    def verify(self, expect_head: str | None = None) -> dict[str, Any]:
        """Check the whole chain, the head marker and the anchor file.

        expect_head: a record hash copied earlier (e.g. from a past verify); it must still
        be the head or a record in the chain. Returns {ok, checked, first_broken_seq,
        problem, head, warnings}; head is "<seq>:<hash>" of the newest record."""
        result: dict[str, Any] = {
            "ok": False,
            "checked": 0,
            "first_broken_seq": None,
            "problem": "",
            "head": "",
            "warnings": list(self.warnings),
        }

        def broken(seq: int | None, problem: str) -> dict[str, Any]:
            result.update(first_broken_seq=seq, problem=problem)
            return result

        with self._lock:
            seq, prev, problem = self._checkpoint()
            if problem:
                return broken(None, problem)
            gaps, bad_gap = self._gaps()
            if bad_gap is not None:
                return broken(bad_gap, "a marker of removed records was changed")
            seen = {prev}
            store_ids: set[str] = set()

            def skip_gaps(seq: int, prev: str) -> tuple[int, str, str | None]:
                while seq + 1 in gaps:
                    end, before, last = gaps.pop(seq + 1)
                    if before != prev:
                        return seq, prev, "a marker of removed records does not fit the chain"
                    seq, prev = end, last
                    seen.add(prev)
                return seq, prev, None

            for row in self._conn.execute(
                f"SELECT {', '.join(_COLUMNS)} FROM records ORDER BY seq ASC"
            ):
                rec = AuditRecord(**dict(zip(_FIELDS, row)))
                rec.allowed = _yes_no(rec.allowed)
                if rec.seq != seq + 1:
                    seq, prev, problem = skip_gaps(seq, prev)
                    if problem:
                        return broken(seq + 1, problem)
                if rec.seq != seq + 1:
                    return broken(seq + 1, "record is missing")
                if rec.prev_hash != prev:
                    return broken(rec.seq, "link to the previous record does not match")
                if not hmac.compare_digest(rec.hash, self._record_hash(rec)):
                    return broken(rec.seq, "record was changed")
                if rec.check in KEEP_CHECKS and rec.request_id.startswith("store:"):
                    store_ids.add(rec.request_id[6:])
                seq, prev = rec.seq, rec.hash
                seen.add(prev)
                result["checked"] += 1
            seq, prev, problem = skip_gaps(seq, prev)  # the newest rows may be removed too
            if problem:
                return broken(seq + 1, problem)
            if gaps:
                return broken(min(gaps), "a marker of removed records does not fit the chain")
            summary_problem = self._verify_summaries_locked()["problem"]
            head_raw = self._meta("head")
            anchor_raw = self._read_anchor()
            digest_now = self._extras_digest()
            listed = set()
            for name in self._store_keys():
                listed.add(self.store_id(name[6:]))
                # records written before the '@' names (same folder): their id is the full path
                listed.add(self._mac("store-id", self._store_file(name[6:]))[:24])
                try:
                    self._entry_locked(name)
                except ValueError as exc:
                    store_problem: str | None = str(exc).removeprefix("audit: ")
                    break
            else:
                store_problem = None
                if store_ids - listed:
                    store_problem = (
                        "a store the logbook recorded is missing from its list of stores"
                    )
        result["head"] = f"{seq}:{prev}"
        if head_raw is None:
            return broken(None, "last-record marker is missing")
        head = self._read_head(head_raw)
        if head is None:
            return broken(None, "last-record marker was changed")
        if anchor_raw is None:
            return broken(None, "anchor file is missing")
        anchor = self._read_head(anchor_raw)
        if anchor is None:
            return broken(None, "anchor file was changed")
        if anchor != head:
            return broken(
                min(anchor[0], head[0]) + 1 if anchor[:2] != head[:2] else None,
                "logbook does not match its anchor file "
                "(records removed or an older copy restored)",
            )
        if head[:2] != (seq, prev):
            return broken(seq + 1, "newest records were removed")
        if not hmac.compare_digest(head[2], digest_now):
            return broken(
                None, "the logbook's list of stores or its monthly summary marker was changed"
            )
        if store_problem:
            return broken(None, store_problem)
        if expect_head:
            wanted = expect_head.split(":")[-1].strip().lower()
            if wanted not in seen:
                return broken(None, "expected head is not in the logbook")
        if summary_problem:
            return broken(None, summary_problem)
        result["ok"] = True
        return result

    def cleanup(self, retention_days: int | None = None, important_days: int | None = None) -> int:
        """Remove ordinary "allowed" records older than retention_days (default 90) and
        important ones (blocked, waiting, a person's answers, money, limit changes) older
        than important_days (default 365, never less than retention_days). Store records
        are never removed. First writes the sealed monthly summary of every finished month
        (and the counts of removed records of the current month). Every record to be
        removed, and the links around it, is checked first: if any was changed, inserted or
        removed outside Orto, NOTHING is removed (the evidence stays; verify reports it).
        Keeps signed markers (checkpoint and gaps) so the remaining chain still verifies.
        Returns the number removed."""
        with self._lock:
            return self._cleanup_locked(retention_days, important_days)

    def _cleanup_now(self) -> datetime:
        """'Now' for cleanup: the clock, but never more than CLOCK_MARGIN after the newest
        record (a clock that jumps ahead must not remove records early)."""
        now = datetime.now(timezone.utc)
        row = self._conn.execute("SELECT ts FROM records ORDER BY seq DESC LIMIT 1").fetchone()
        if row is not None:
            try:
                newest = datetime.fromisoformat(str(row[0]).replace("Z", "+00:00"))
                now = min(now, newest + CLOCK_MARGIN)
            except (TypeError, ValueError):
                pass
        return now

    def _cleanup_locked(
        self, retention_days: int | None = None, important_days: int | None = None
    ) -> int:
        days = retention_days or self.retention_days
        self._last_cleanup = time.time()
        if not days:
            return 0
        important = max(important_days or self.important_days or days, days)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            now = self._cleanup_now()
            cutoff = to_timestamp(now - timedelta(days=days))
            cutoff_important = to_timestamp(now - timedelta(days=important))
            cp_seq, cp_hash, problem = self._checkpoint()
            gaps, bad_gap = self._gaps()
            plan = None
            if not problem and bad_gap is None:
                problem = self._extras_problem()
                if not problem:
                    plan = self._plan_removal(cp_seq, cp_hash, gaps, cutoff, cutoff_important)
            if plan is None:  # keep the evidence; verify reports it
                self._conn.execute("COMMIT")
                LOGGER.error("Logbook cleanup skipped: the logbook was changed outside Orto")
                if "cleanup skipped" not in " ".join(self.warnings):
                    self.warnings.append(
                        "cleanup skipped: the logbook was changed outside Orto (nothing removed)"
                    )
                return 0
            new_cp, new_gaps, doomed = plan
            self._summarize_locked(now, doomed)  # before anything is removed
            if doomed:
                if new_cp != (cp_seq, cp_hash):
                    seq, last_hash = new_cp
                    self._set_meta(
                        "checkpoint",
                        json.dumps([seq, last_hash, self._mac("checkpoint", seq, last_hash)]),
                    )
                self._conn.execute("DELETE FROM gaps")
                self._conn.executemany(
                    "INSERT INTO gaps VALUES (?, ?, ?, ?, ?)",
                    [(a, b, c, d, self._mac("gap", a, b, c, d)) for a, b, c, d in new_gaps],
                )
                self._conn.executemany(
                    "DELETE FROM records WHERE seq = ?", [(r.seq,) for r in doomed]
                )
            self._conn.execute("COMMIT")
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        return len(doomed)

    def _hash_ok(self, rec: AuditRecord) -> bool:
        return hmac.compare_digest(str(rec.hash), self._record_hash(rec))

    def _plan_removal(self, cp_seq, cp_hash, gaps, cutoff, cutoff_important):
        """(checkpoint, gaps, removed records) after removing the old records, or None if
        the chain around them does not check out. One pass in seq order: every link (seq
        and prev_hash) is checked, and the hash of every record to be removed and of its
        kept neighbours. A removed run before the first kept record becomes the checkpoint;
        any other removed run (merged with old gaps next to it) becomes one gap."""
        new_cp = (cp_seq, cp_hash)
        new_gaps: list[tuple[int, int, str, str]] = []
        doomed_rows: list[AuditRecord] = []
        pending = dict(gaps)
        kept_prev: str | None = None
        run: list | None = None  # [start, end, hash before, last hash]
        last_kept: AuditRecord | None = None
        last_kept_checked = False
        prev_doomed = False
        seq, prev = cp_seq, cp_hash

        def removed(start: int, end: int, last: str) -> None:
            nonlocal run
            if run is None:
                run = [start, end, kept_prev, last]
            else:
                run[1], run[3] = end, last

        def close_run() -> None:
            nonlocal run, new_cp
            if run is not None:
                if run[2] is None:
                    new_cp = (run[1], run[3])
                else:
                    new_gaps.append((run[0], run[1], run[2], run[3]))
            run = None

        def skip_gaps() -> bool:
            nonlocal seq, prev
            while seq + 1 in pending:
                end, before, last = pending.pop(seq + 1)
                if before != prev:
                    return False
                removed(seq + 1, end, last)
                seq, prev = end, last
            return True

        for row in self._conn.execute(
            f"SELECT {', '.join(_COLUMNS)} FROM records ORDER BY seq ASC"
        ):
            rec = AuditRecord(**dict(zip(_FIELDS, row)))
            rec.allowed = _yes_no(rec.allowed)
            if not skip_gaps() or rec.seq != seq + 1 or rec.prev_hash != prev:
                return None
            ts = str(rec.ts)
            doomed = (
                ts < cutoff
                and rec.check not in KEEP_CHECKS
                and (ts < cutoff_important or not is_important(asdict(rec)))
            )
            if doomed or prev_doomed:
                if not self._hash_ok(rec):
                    return None
            if doomed and last_kept is not None and not last_kept_checked:
                if not self._hash_ok(last_kept):
                    return None
                last_kept_checked = True
            if doomed:
                removed(rec.seq, rec.seq, rec.hash)
                doomed_rows.append(rec)
            else:
                close_run()
                kept_prev, last_kept, last_kept_checked = rec.hash, rec, prev_doomed
            prev_doomed = doomed
            seq, prev = rec.seq, rec.hash
        if not skip_gaps() or pending:
            return None
        close_run()
        return new_cp, new_gaps, doomed_rows

    # ---- monthly summary (sealed, kept, never removed by cleanup) -------------------------
    # The summaries form their own keyed chain; its newest entry is covered by the digest in
    # the head marker and anchor. When cleanup removes records of a month that is not over
    # yet (retention shorter than a month), their counts are first sealed as a "part"
    # (month "YYYY-MM#<first seq>"); the month's summary adds its parts.

    def summarize(self) -> int:
        """Write the sealed summary of every finished month that has none yet. Returns
        how many were written. (cleanup() does this too, before it removes anything.)"""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                problem = self._extras_problem()
                if problem:
                    raise ValueError(f"audit: {problem}")
                made = self._summarize_locked(datetime.now(timezone.utc))
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        return made

    def _add_summary(self, month: str, body: dict[str, Any]) -> None:
        text = json.dumps(body, separators=(",", ":"), ensure_ascii=True)
        row = self._conn.execute("SELECT n, mac FROM summaries ORDER BY n DESC LIMIT 1").fetchone()
        n, prev = (row[0] + 1, row[1]) if row else (1, GENESIS)
        mac = self._mac("summary", n, month, text, prev)
        self._conn.execute(
            "INSERT INTO summaries VALUES (?, ?, ?, ?, ?)", (n, month, text, prev, mac)
        )
        self._set_meta("summary_head", json.dumps([n, mac, self._mac("summary_head", n, mac)]))

    @staticmethod
    def _count(recs: list[AuditRecord]) -> list[list]:
        counts: dict[tuple, int] = {}
        for r in recs:
            k = (r.helper_id or "", r.check, r.rule, int(bool(r.allowed)))
            counts[k] = counts.get(k, 0) + 1
        return [[*k, v] for k, v in sorted(counts.items())]

    def _summarize_locked(self, now: datetime, doomed: list[AuditRecord] | None = None) -> int:
        this_month = now.strftime("%Y-%m")
        done, parts = set(), {}
        for m, body in self._conn.execute("SELECT month, body FROM summaries ORDER BY n"):
            if "#" in m:
                parts.setdefault(m.split("#", 1)[0], []).append(json.loads(body))
            else:
                done.add(m)
        months = sorted(
            {
                m
                for (m,) in self._conn.execute(
                    "SELECT DISTINCT substr(ts, 1, 7) FROM records WHERE ts < ?",
                    (this_month + "-01T00:00:00.000000Z",),
                )
            }
            | {m for m in parts if m < this_month}
        )
        months = [m for m in months if m not in done]
        for month in months:
            year, mon = int(month[:4]), int(month[5:7])
            nxt = f"{year + mon // 12:04d}-{mon % 12 + 1:02d}"
            low, high = month + "-01T00:00:00.000000Z", nxt + "-01T00:00:00.000000Z"
            merged: dict[tuple, int] = {}
            for r in self._conn.execute(
                "SELECT coalesce(helper_id, ''), check_name, rule, allowed, COUNT(*) "
                "FROM records WHERE ts >= ? AND ts < ? GROUP BY 1, 2, 3, 4",
                (low, high),
            ):
                merged[tuple(r[:4])] = merged.get(tuple(r[:4]), 0) + r[4]
            first, last = self._conn.execute(
                "SELECT MIN(seq), MAX(seq) FROM records WHERE ts >= ? AND ts < ?", (low, high)
            ).fetchone()
            for part in parts.get(month, []):
                for h, c, r, a, k in part["counts"]:
                    merged[(h, c, r, a)] = merged.get((h, c, r, a), 0) + k
                first = part["first_seq"] if first is None else min(first, part["first_seq"])
                last = part["last_seq"] if last is None else max(last, part["last_seq"])
            counts = [[*k, v] for k, v in sorted(merged.items())]
            self._add_summary(
                month,
                {
                    "month": month,
                    "total": sum(c[4] for c in counts),
                    "first_seq": first,
                    "last_seq": last,
                    "counts": counts,
                    "made": _now(),
                },
            )
        # records about to be removed from a month that has no summary yet: seal their counts
        open_months: dict[str, list[AuditRecord]] = {}
        for rec in doomed or []:
            month = str(rec.ts)[:7]
            if month not in done and month not in months:
                open_months.setdefault(month, []).append(rec)
        for month, recs in sorted(open_months.items()):
            counts = self._count(recs)
            self._add_summary(
                f"{month}#{recs[0].seq}",
                {
                    "month": month,
                    "part": True,
                    "total": len(recs),
                    "first_seq": recs[0].seq,
                    "last_seq": recs[-1].seq,
                    "counts": counts,
                    "made": _now(),
                },
            )
        if months or open_months:
            self._rehead()
        return len(months)

    def summaries(self, month: str | None = None) -> list[dict[str, Any]]:
        """The monthly summaries (oldest first), each {month, total, first_seq, last_seq,
        made, counts: [{helper_id, check, rule, allowed, count}]}. Check them with
        verify_summaries() (verify() checks them too)."""
        with self._lock:
            rows = self._conn.execute("SELECT month, body FROM summaries ORDER BY n").fetchall()
        out = []
        for m, body in rows:
            if "#" in m or (month is not None and m != month):
                continue  # parts are added into their month's summary
            item = json.loads(body)
            item["counts"] = [
                {"helper_id": h or None, "check": c, "rule": r, "allowed": bool(a), "count": k}
                for h, c, r, a, k in item["counts"]
            ]
            out.append(item)
        return out

    def verify_summaries(self) -> dict[str, Any]:
        """{ok, checked, problem}: every monthly summary is unchanged and none is missing."""
        with self._lock:
            return self._verify_summaries_locked()

    def _verify_summaries_locked(self) -> dict[str, Any]:
        result: dict[str, Any] = {"ok": False, "checked": 0, "problem": ""}
        problem = self._extras_problem()
        if problem:
            result["problem"] = problem
            return result
        prev, expect = GENESIS, 1
        for n, month, body, prev_mac, mac in self._conn.execute(
            "SELECT n, month, body, prev_mac, mac FROM summaries ORDER BY n"
        ):
            if n != expect:
                result["problem"] = f"monthly summary {expect} is missing"
                return result
            if prev_mac != prev or not hmac.compare_digest(
                str(mac), self._mac("summary", n, month, body, prev_mac)
            ):
                result["problem"] = f"monthly summary for {month} was changed"
                return result
            prev, expect = mac, expect + 1
            result["checked"] += 1
        raw = self._meta("summary_head")
        if raw is None:
            if result["checked"]:
                result["problem"] = "the monthly summary marker is missing"
                return result
        else:
            try:
                n, mac, head_mac = json.loads(raw)
                good = hmac.compare_digest(str(head_mac), self._mac("summary_head", n, mac))
            except (ValueError, TypeError):
                good = False
            if not good:
                result["problem"] = "the monthly summary marker was changed"
                return result
            if (n, mac) != (expect - 1, prev):  # pyright: ignore
                result["problem"] = "the newest monthly summaries were removed"
                return result
        result["ok"] = True
        return result

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def proof_key_from(logbook_key: bytes) -> bytes:
    return hmac.new(logbook_key, b"orto-proof-report-key-v1", hashlib.sha256).digest()


def read_key_file(key_path: str) -> bytes:
    """The logbook key from its file (a link is refused). Raises ValueError/OSError."""
    fd = os.open(key_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    try:
        raw = os.read(fd, 4096)
    finally:
        os.close(fd)
    try:
        key = bytes.fromhex(lock_key.unseal(raw, key_path).decode("ascii").strip())
    except lock_key.LockKeyError as exc:
        raise ValueError(str(exc)) from exc
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"key file {key_path} is unreadable") from exc
    if len(key) < 16:
        raise ValueError(f"key file {key_path} is too short")
    return key


def open_audit(config: AuditLog | dict[str, Any] | None) -> AuditLog | None:
    """None -> logbook off; an AuditLog is used as is; a dict {path, retention_days,
    key_path} opens one."""
    if config is None or isinstance(config, AuditLog):
        return config
    if not isinstance(config, dict):
        raise ValueError("audit must be a mapping {path, retention_days}")
    unknown = set(config) - {"path", "retention_days", "key_path", "important_days"}
    if unknown:
        raise ValueError(f"audit: unknown keys {sorted(unknown)}")
    if not config.get("path"):
        raise ValueError("audit: 'path' is required")
    return AuditLog(
        config["path"],
        config.get("retention_days", 90),
        config.get("key_path"),
        important_days=config.get("important_days", IMPORTANT_DAYS),
    )


def record_decision(
    audit: AuditLog | None, content: str | None = None, **fields: Any
) -> AuditRecord | None:
    """Write one decision; NEVER raises (a failed write is logged as an error and the
    caller's decision stays as it was). `content` is reduced to length + keyed hash."""
    if audit is None:
        return None
    try:
        length, digest = audit.fingerprint(content)
        return audit.write(AuditRecord(content_len=length, content_hash=digest, **fields))
    except Exception as exc:
        LOGGER.error("Audit log write failed", error_type=type(exc).__name__)
        return None
