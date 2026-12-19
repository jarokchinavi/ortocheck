"""The owner's own profile and "Something does not work" notes.

A small sealed SQLite file like the other stores (key file 0600, a write counter the
logbook checks, one keyed digest with a version counter over every row; `python -m orto
reset-store profile --yes-i-am-sure` resets it on purpose). It keeps:
- the owner's optional name (at most 80 characters) and company (at most 120),
- whether the first-run tutorial was seen (for a later step),
- short problem notes the owner writes for themselves (at most 200; at most 20 new ones
  per day): title, what I did, what I expected, what happened, open or done.
Nothing here is sent anywhere by Orto. Note texts are encrypted (AES-GCM under a key
derived from the store key, the note id bound in), so the file alone does not show them.
The logbook gets a fixed line for each change (never the text, only its length). A changed,
deleted or copied-back row is refused at open and at every use.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from orto.audit import record_decision, register_reasons

from .customer import SealedStore, open_memory, open_sealed

DEFAULT_FILE = "orto_profile.db"
STORE_TAG = b"orto-profile-store-v1"
MAX_NAME = 80
MAX_COMPANY = 120
MAX_TITLE = 100
MAX_BODY = 1000
MAX_NOTES = 200
MAX_NEW_PER_DAY = 20
DAY_SECONDS = 24 * 3600
ID_PREFIX = "fb_"
_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notes (
    id TEXT PRIMARY KEY, made REAL NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
PROFILE_SAVED = "The owner saved or changed their name or company on the dashboard."
NOTE_ADDED = "The owner saved a problem note on their own server (nothing was sent)."
NOTE_DONE = "The owner marked a problem note as done."
NOTE_DELETED = "The owner deleted a problem note."
register_reasons([PROFILE_SAVED, NOTE_ADDED, NOTE_DONE, NOTE_DELETED])
_DAMAGED = (
    "profile store: a row was changed, deleted or copied back outside Orto (damaged or "
    "tampered). To reset on purpose, stop Orto and run: python -m orto reset-store profile "
    "--yes-i-am-sure (this is written to the logbook; the name and notes are gone)."
)


class ProfileError(ValueError):
    """A plain-words reason something was not saved."""


def _clean(text: Any, limit: int, what: str, lines: bool = False, required: bool = False) -> str:
    """Trimmed plain text: no control characters (line breaks kept, at most 20, when lines)."""
    if text is None:
        text = ""
    if type(text) is not str:
        raise ProfileError(f"Please check the {what}.")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if not lines:
        text = text.replace("\n", " ")
    text = "".join(c for c in text if c.isprintable() or (lines and c == "\n"))
    text = text.strip() if lines else " ".join(text.split())
    if required and not text:
        raise ProfileError(f"Please fill in the {what}.")
    if len(text) > limit:
        raise ProfileError(f"The {what} can have at most {limit} characters.")
    if text.count("\n") > 19:
        raise ProfileError(f"The {what} can have at most 20 lines.")
    return text


class Profile(SealedStore):
    def __init__(
        self, path: str | None = None, audit: Any = None, memory_only: bool = False
    ) -> None:
        if path is None:
            if not memory_only:
                raise ValueError("profile store: give a file (memory_only=True is for tests)")
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
            created = True
        else:
            self._key, self._conn, created, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "profile store", audit, "profile"
            )
        self.path = path
        self.audit = audit
        self.clock = time.time
        self._lock = threading.Lock()
        self._open_state(created, _DAMAGED, lambda db: self._save(db, 0), self._load)

    # ---- sealing ------------------------------------------------------------------------

    def _sub(self) -> bytes:
        return hmac.new(self._key, b"profile-note-text", hashlib.sha256).digest()[:16]

    def _seal_text(self, note_id: str, fields: list[str]) -> str:
        nonce = os.urandom(12)
        box = AESGCM(self._sub()).encrypt(
            nonce, json.dumps(fields).encode("utf-8"), note_id.encode("ascii")
        )
        return base64.b64encode(nonce + box).decode()

    def _open_text(self, note_id: str, body: str) -> list[str]:
        try:
            raw = base64.b64decode(body, validate=True)
            plain = AESGCM(self._sub()).decrypt(raw[:12], raw[12:], note_id.encode("ascii"))
            fields = json.loads(plain.decode("utf-8"))
        except (ValueError, InvalidTag):
            raise ValueError(_DAMAGED) from None
        if type(fields) is not list or len(fields) != 4:
            raise ValueError(_DAMAGED)
        return [str(f) for f in fields]

    @staticmethod
    def _rows(db) -> tuple[list, list]:
        kv = [list(r) for r in db.execute("SELECT k, v FROM kv ORDER BY k")]
        notes = [list(r) for r in db.execute("SELECT id, made, body, status FROM notes ORDER BY id")]
        return kv, notes

    def _load(self, db) -> int:
        version, digest = self._read_state(db, _DAMAGED)
        if not hmac.compare_digest(digest, self._mac("profile", version, *self._rows(db))):
            raise ValueError(_DAMAGED)
        return version

    def _save(self, db, version: int) -> None:
        digest = self._mac("profile", version + 1, *self._rows(db))
        db.execute(
            "INSERT INTO meta VALUES ('state', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (f"{version + 1}:{digest}",),
        )

    def _log(self, rule: str, reason: str, subject: str) -> None:
        record_decision(
            self.audit, content=None, check="store", allowed=True, reason=reason, rule=rule,
            risk=0.0, subject=subject,
        )  # fmt: skip

    @staticmethod
    def _get(db, key: str) -> str:
        row = db.execute("SELECT v FROM kv WHERE k = ?", (key,)).fetchone()
        return "" if row is None else str(row[0])

    @staticmethod
    def _put(db, key: str, value: str) -> None:
        db.execute(
            "INSERT INTO kv VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (key, value),
        )

    @staticmethod
    def _valid_id(note_id: Any) -> bool:
        return (
            type(note_id) is str
            and note_id.startswith(ID_PREFIX)
            and set(note_id[3:]) <= _ID_CHARS
            and 8 <= len(note_id) <= 40
        )

    # ---- name and company ---------------------------------------------------------------

    def who(self) -> dict[str, str]:
        """{"name": ..., "company": ...} (empty text when not given)."""
        with self._tx() as db:
            self._load(db)
            return {"name": self._get(db, "name"), "company": self._get(db, "company")}

    def set_who(self, name: Any, company: Any) -> bool:
        """Keep the name and company (both optional). False when nothing changed."""
        name = _clean(name, MAX_NAME, "name")
        company = _clean(company, MAX_COMPANY, "company")
        with self._tx() as db:
            version = self._load(db)
            if (self._get(db, "name"), self._get(db, "company")) == (name, company):
                return False
            self._put(db, "name", name)
            self._put(db, "company", company)
            self._save(db, version)
        self._log("profile_saved", PROFILE_SAVED, f"name {len(name)} chars, company {len(company)} chars")
        return True

    def tutorial_seen(self) -> bool:
        with self._tx() as db:
            self._load(db)
            return self._get(db, "tutorial_seen") == "1"

    def set_tutorial_seen(self, seen: bool = True) -> None:
        with self._tx() as db:
            version = self._load(db)
            value = "1" if seen else "0"
            if self._get(db, "tutorial_seen") != value:
                self._put(db, "tutorial_seen", value)
                self._save(db, version)

    # ---- problem notes ------------------------------------------------------------------

    def add_note(self, title: Any, did: Any, expected: Any, happened: Any) -> str:
        """Keep one note; returns its id. Raises ProfileError."""
        title = _clean(title, MAX_TITLE, "short title", required=True)
        fields = [
            _clean(did, MAX_BODY, "text of what you did", lines=True),
            _clean(expected, MAX_BODY, "text of what you expected", lines=True),
            _clean(happened, MAX_BODY, "text of what happened", lines=True),
        ]
        now = self.clock()
        with self._tx() as db:
            version = self._load(db)
            if db.execute("SELECT COUNT(*) FROM notes").fetchone()[0] >= MAX_NOTES:
                raise ProfileError(f"At most {MAX_NOTES} notes can be kept. Delete one first.")
            try:
                recent = [float(t) for t in json.loads(self._get(db, "recent") or "[]")]
            except (ValueError, TypeError):
                raise ValueError(_DAMAGED) from None
            recent = [t for t in recent if now - DAY_SECONDS < t <= now + 60]
            if len(recent) >= MAX_NEW_PER_DAY:
                raise ProfileError(
                    f"At most {MAX_NEW_PER_DAY} new notes per day. Try again tomorrow."
                )
            nid = ID_PREFIX + secrets.token_urlsafe(12)
            db.execute(
                "INSERT INTO notes VALUES (?, ?, ?, 'open')",
                (nid, now, self._seal_text(nid, [title, *fields])),
            )
            self._put(db, "recent", json.dumps(recent + [now]))
            self._save(db, version)
        total = len(title) + sum(len(f) for f in fields)
        self._log("feedback_note_added", NOTE_ADDED, f"{total} chars")
        return nid

    def notes(self) -> list[dict[str, Any]]:
        """Every note, newest first: id, made, title, did, expected, happened, status."""
        with self._tx() as db:
            self._load(db)
            rows = db.execute(
                "SELECT id, made, body, status FROM notes ORDER BY made DESC, id"
            ).fetchall()
        out = []
        for nid, made, body, status in rows:
            title, did, expected, happened = self._open_text(nid, body)
            out.append({"id": nid, "made": made, "title": title, "did": did,
                        "expected": expected, "happened": happened, "status": status})  # fmt: skip
        return out

    def mark_done(self, note_id: Any) -> bool:
        if not self._valid_id(note_id):
            return False
        with self._tx() as db:
            version = self._load(db)
            changed = db.execute(
                "UPDATE notes SET status = 'done' WHERE id = ? AND status = 'open'", (note_id,)
            ).rowcount
            if changed:
                self._save(db, version)
        if changed:
            self._log("feedback_note_done", NOTE_DONE, "one note")
        return bool(changed)

    def delete_note(self, note_id: Any) -> bool:
        if not self._valid_id(note_id):
            return False
        with self._tx() as db:
            version = self._load(db)
            gone = db.execute("DELETE FROM notes WHERE id = ?", (note_id,)).rowcount
            if gone:
                self._save(db, version)
        if gone:
            self._log("feedback_note_deleted", NOTE_DELETED, "one note")
        return bool(gone)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
