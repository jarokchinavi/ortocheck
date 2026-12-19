"""The owner's short notes on the Changes map ("memory").

An owner can write a short plain-text note on any node of an assistant's Changes map (the
assistant, a part of its rules, or one line). The notes are the owner's own words and never
change what an assistant may do. They live in a small sealed SQLite file like the other
stores (key file 0600, a write counter the logbook checks, one keyed digest with a version
counter over every row; `python -m orto reset-store owner_notes --yes-i-am-sure` resets it
on purpose). Each note text is encrypted (AES-GCM under a key derived from the store key,
the row id, assistant and node bound in), so the database file alone does not show it.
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

from .customer import SealedStore, open_memory, open_sealed

DEFAULT_FILE = "orto_owner_notes.db"
STORE_TAG = b"orto-owner-notes-store-v1"
MAX_LENGTH = 500
MAX_NOTES = 200  # per assistant
ID_PREFIX = "nt_"
_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS notes (
    id TEXT PRIMARY KEY, helper TEXT NOT NULL, node TEXT NOT NULL, body TEXT NOT NULL,
    made REAL NOT NULL, changed REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS notes_helper ON notes (helper);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
_DAMAGED = (
    "owner notes: a row was changed, deleted or copied back outside Orto (damaged or "
    "tampered). To reset on purpose, stop Orto and run: python -m orto reset-store "
    "owner_notes --yes-i-am-sure (this is written to the logbook; the notes are gone)."
)


class NoteError(ValueError):
    """A plain-words reason a note was not saved."""


def clean_text(text: Any) -> str:
    """The note as saved: trimmed, line breaks kept (at most 5), no other control characters.
    Raises NoteError when empty or longer than MAX_LENGTH."""
    if type(text) is not str:
        raise NoteError("Please write a note.")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(c for c in text if c == "\n" or (c.isprintable() and c != " "))
    text = text.strip()
    if not text:
        raise NoteError("Please write a note.")
    if len(text) > MAX_LENGTH:
        raise NoteError(f"A note can have at most {MAX_LENGTH} characters.")
    if text.count("\n") > 4:
        raise NoteError("A note can have at most 5 lines.")
    return text


class OwnerNotes(SealedStore):
    def __init__(
        self, path: str | None = None, audit: Any = None, memory_only: bool = False
    ) -> None:
        if path is None:
            if not memory_only:
                raise ValueError("owner notes: give a file (memory_only=True is for tests)")
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
            created = True
        else:
            self._key, self._conn, created, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "owner notes", audit, "owner_notes"
            )
        self.path = path
        self.clock = time.time
        self._lock = threading.Lock()
        self._open_state(created, _DAMAGED, lambda db: self._save(db, 0), self._load)

    def _sub(self) -> bytes:
        return hmac.new(self._key, b"owner-note-text", hashlib.sha256).digest()[:16]

    @staticmethod
    def _aad(note_id: str, helper: str, node: str) -> bytes:
        return json.dumps([note_id, helper, node], ensure_ascii=True).encode("ascii")

    def _seal_text(self, note_id: str, helper: str, node: str, text: str) -> str:
        nonce = os.urandom(12)
        box = AESGCM(self._sub()).encrypt(
            nonce, text.encode("utf-8"), self._aad(note_id, helper, node)
        )
        return base64.b64encode(nonce + box).decode()

    def _open_text(self, note_id: str, helper: str, node: str, body: str) -> str:
        try:
            raw = base64.b64decode(body, validate=True)
            plain = AESGCM(self._sub()).decrypt(
                raw[:12], raw[12:], self._aad(note_id, helper, node)
            )
            return plain.decode("utf-8")
        except (ValueError, InvalidTag):
            raise ValueError(_DAMAGED) from None

    @staticmethod
    def _rows(db) -> list:
        return [list(r) for r in db.execute("SELECT * FROM notes ORDER BY id")]

    def _load(self, db) -> int:
        version, digest = self._read_state(db, _DAMAGED)
        if not hmac.compare_digest(digest, self._mac("owner-notes", version, self._rows(db))):
            raise ValueError(_DAMAGED)
        return version

    def _save(self, db, version: int) -> None:
        digest = self._mac("owner-notes", version + 1, self._rows(db))
        db.execute(
            "INSERT INTO meta VALUES ('state', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (f"{version + 1}:{digest}",),
        )

    @staticmethod
    def _valid_id(note_id: Any) -> bool:
        return (
            type(note_id) is str
            and note_id.startswith(ID_PREFIX)
            and set(note_id[3:]) <= _ID_CHARS
            and 8 <= len(note_id) <= 40
        )

    def add(self, helper: str, node: str, text: Any) -> str:
        """Keep one note. Returns its id; raises NoteError."""
        text = clean_text(text)
        helper, node = str(helper), str(node)
        now = self.clock()
        with self._tx() as db:
            version = self._load(db)
            count = db.execute("SELECT COUNT(*) FROM notes WHERE helper = ?", (helper,)).fetchone()
            if count[0] >= MAX_NOTES:
                raise NoteError(f"At most {MAX_NOTES} notes per assistant. Delete one first.")
            nid = ID_PREFIX + secrets.token_urlsafe(12)
            db.execute(
                "INSERT INTO notes VALUES (?, ?, ?, ?, ?, ?)",
                (nid, helper, node, self._seal_text(nid, helper, node, text), now, now),
            )
            self._save(db, version)
        return nid

    def edit(self, helper: str, note_id: Any, text: Any) -> bool:
        """Change the text of one note of this assistant. False if there is no such note."""
        text = clean_text(text)
        if not self._valid_id(note_id):
            return False
        with self._tx() as db:
            version = self._load(db)
            row = db.execute(
                "SELECT node FROM notes WHERE id = ? AND helper = ?", (note_id, str(helper))
            ).fetchone()
            if row is None:
                return False
            db.execute(
                "UPDATE notes SET body = ?, changed = ? WHERE id = ?",
                (self._seal_text(note_id, str(helper), row[0], text), self.clock(), note_id),
            )
            self._save(db, version)
        return True

    def delete(self, helper: str, note_id: Any) -> bool:
        if not self._valid_id(note_id):
            return False
        with self._tx() as db:
            version = self._load(db)
            gone = db.execute(
                "DELETE FROM notes WHERE id = ? AND helper = ?", (note_id, str(helper))
            ).rowcount
            if gone:
                self._save(db, version)
        return bool(gone)

    def notes(self, helper: str) -> list[dict[str, Any]]:
        """Every note of one assistant, newest first: id, node, text, made, changed."""
        with self._tx() as db:
            self._load(db)
            rows = db.execute(
                "SELECT id, node, body, made, changed FROM notes WHERE helper = ? "
                "ORDER BY made DESC, id",
                (str(helper),),
            ).fetchall()
        return [
            {"id": r[0], "node": r[1], "text": self._open_text(r[0], str(helper), r[1], r[2]),
             "made": r[3], "changed": r[4]}
            for r in rows
        ]  # fmt: skip

    def close(self) -> None:
        with self._lock:
            self._conn.close()
