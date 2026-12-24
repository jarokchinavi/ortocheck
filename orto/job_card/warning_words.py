"""The owner's WARNING WORDS: a short list of words or phrases that make a message wait for
the owner's Yes (the same wait as the card-number warning, on the dashboard).

- It ships with a STARTER LIST that is already on (invoice, bank details, IBAN, account
  number, payment link, routing number).
- A word is 2 to 40 characters: letters (accented ones too), digits, spaces and hyphens. At
  most 50 words. Matching is not case-sensitive and works on WHOLE words only ("invoice"
  matches "Invoice 12" and the simple plural "invoices", but not "invoicer"; a phrase matches
  its words in a row, and its last word may be plural: "account numbers").
- Every word has a state, On or Off (a slide switch on the dashboard). Only an On word
  warns. ADDING a word (the stricter direction) works at once and adds it On.
- Switching a word ON again works at once.
- Switching a word OFF (the looser direction) is asked for on the dashboard with the PIN and
  a code from the authenticator app (the password when no PIN is set); the word keeps
  warning for 24 hours and the switch-off can be cancelled until then, exactly like
  switching a check off (see check_switches.py).
- A word that is Off protects nothing, so it may be DELETED at once; an On word cannot be
  deleted (it has to be switched off, with the wait, first).
- Only the dashboard changes the list. The assistants and the admin key have no way to.
- Damaged, changed, deleted or copied-back data: the starter list applies, all On (fail
  safe).
- File format: the `words` table got a `state` column ('on' or 'off'). An old file without
  it is upgraded in place when opened: every old row is On. The keyed digest covers the
  state; a row that is On is sealed exactly as before (key, word, remove_at) and an Off row
  adds the marker 'off', so an old store stays valid after the upgrade and flipping a state
  by hand breaks the digest.

The words are not secrets, so they are kept as they are in a small sealed SQLite file like
the other stores (key file 0600, a keyed tag that ties the file to its key, a write counter
the logbook checks, one keyed digest with a version over every row, so a changed list is
noticed). `python -m orto reset-store warning_words --yes-i-am-sure` resets it on purpose
(the starter list is back, all On). Every add, switch-off request, cancel, switch-off,
switch-on, delete and every wait caused by a word is written to the logbook: the word may be logged, never the message.
"""

from __future__ import annotations

import base64
import codecs
import hmac
import re
import sqlite3
import threading
import time
import unicodedata
from functools import lru_cache
from typing import Any, Iterable

from orto.audit import record_decision, register_reasons
from orto.disguise import CUT, WHOLE
from orto.hidden_codes import hidden_texts, joined, turned_twice
from orto.util import get_logger

from .alerts import call_hook, finished
from .customer import SealedStore, open_memory, open_sealed
from .suggest import USED, pick

LOGGER = get_logger()
DEFAULT_FILE = "orto_warning_words.db"
STORE_TAG = b"orto-warning-words-store-v1"
WAIT_SECONDS = 24 * 3600
MAX_WORDS = 50
MIN_LEN, MAX_LEN = 2, 40
STARTER = (
    "invoice", "bank details", "IBAN", "account number", "payment link", "routing number",
)  # fmt: skip

ADDED = "The owner added a warning word; messages with it now wait for a Yes."
REQUESTED = "A person asked to switch a warning word off; it is switched off after 24 hours."
CANCELLED = "A person cancelled a waiting switch-off of a warning word; the word stays on."
APPLIED = "A warning word was switched off (24 hours had passed)."
SWITCHED_ON = "A person switched a warning word on; this works at once."
DELETED = "A person deleted a warning word that was switched off."
CHANGES_HELD = (
    "The dashboard password was reset: every waiting switch-off of a warning word waits at "
    "least 24 hours from the reset."
)
HIT = "A message holds a warning word, so it waits for the owner's Yes."
register_reasons([ADDED, REQUESTED, CANCELLED, APPLIED, SWITCHED_ON, DELETED, CHANGES_HELD, HIT])
_SCHEMA = """
CREATE TABLE IF NOT EXISTS words (
    key TEXT PRIMARY KEY, word TEXT NOT NULL, remove_at REAL, state TEXT NOT NULL DEFAULT 'on'
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
_DAMAGED = (
    "warning words store: a row was changed, deleted or copied back outside Orto (damaged "
    "or tampered); the starter list of warning words applies. To reset on purpose, stop "
    "Orto and run: python -m orto reset-store warning_words --yes-i-am-sure (this is "
    "written to the logbook)."
)
_TOKEN = re.compile(r"[^\W_]+")  # a word = letters and digits; everything else separates


class WordError(ValueError):
    """A plain-words reason the list cannot be changed."""


def clean_word(value: Any) -> str:
    """A warning word as it is kept: trimmed, single spaces, 2..40 characters of letters,
    digits, spaces and hyphens. Raises WordError (plain words) for anything else."""
    if type(value) is not str:
        raise WordError("Type a word or a short phrase.")
    text = " ".join(unicodedata.normalize("NFKC", value).split())
    if not (MIN_LEN <= len(text) <= MAX_LEN):
        raise WordError(f"A warning word has {MIN_LEN} to {MAX_LEN} characters.")
    if not all(c.isalnum() or c in " -" for c in text) or not _TOKEN.search(text):
        raise WordError("Use only letters, digits, spaces and hyphens.")
    return text


def _key(word: str) -> str:
    return " ".join(_TOKEN.findall(word.casefold()))


def _plural_forms(token: str) -> set[str]:
    """The simple plurals of a word's last token: word+s, word+es, and y -> ies."""
    if token.endswith("s") and len(token) > 3:
        return set()  # already plural ("details")
    forms = {token + "s", token + "es"}
    if len(token) > 2 and token.endswith("y") and token[-2] not in "aeiou":
        forms.add(token[:-1] + "ies")
    return forms


def find_word(text: str, words: Iterable[str]) -> str | None:
    """The first of `words` (as written in the list) that is in the text as a whole word or
    whole phrase, not case-sensitive; None if there is none. The simple plural of a word or
    phrase matches too (invoice -> invoices, account number -> account numbers, IBAN -> IBANs,
    reply -> replies), but never a part of another word (invoice does not match invoicer).
    Linear in the text: the text is cut into words once (no regex backtracking); a hyphen
    or space between the words of a phrase both match."""
    wanted: dict[str, list[tuple[tuple[str, ...], str]]] = {}
    for word in words:
        tokens = tuple(_TOKEN.findall(word.casefold()))
        if tokens:
            wanted.setdefault(tokens[0], []).append((tokens, word))
            for form in _plural_forms(tokens[-1]):  # the plural: the last word is plural
                plural = tokens[:-1] + (form,)
                wanted.setdefault(plural[0], []).append((plural, word))
    if not wanted:
        return None
    tokens = _TOKEN.findall(text.casefold())
    for i, token in enumerate(tokens):
        for want, word in wanted.get(token, ()):
            if tuple(tokens[i : i + len(want)]) == want:
                return word
    return None


_GAP = r"([\W_]{0,12})"  # between two letters of a word that was cut up


@lru_cache(200)
def _twice(word: str) -> tuple[str, ...]:
    """A short word in every code and in every code of a code, in small letters."""
    ways = (base64.b64encode, base64.b32encode, base64.b85encode, lambda raw: raw.hex().encode())
    once = [w(f.encode()) for f in {word, word.lower(), word.upper(), word.title()} for w in ways]
    once += [code.rstrip(b"=") for code in once]
    codes = {
        c.decode().rstrip("=").casefold() for c in [*once, *(w(o) for o in once for w in ways)]
    }
    return tuple(code for code in codes if len(code) >= 5)


class HiddenWords:
    """Finds the warning words in texts that hide them: cut up ("i n v o i c e",
    "invo*ice"), other letters in between ("ixnxvxoxixcxe") or cut over values that follow
    each other. Normal words that happen to fit ("in voice") wait too: one Yes too many is
    better than one hidden word."""

    def __init__(self, words: Iterable[str]) -> None:
        self.words = list(words)
        self.long = [w for w in self.words if len(_key(w).replace(" ", "")) >= 5]
        self.cut: list[tuple[str, str, re.Pattern, re.Pattern, re.Pattern]] = []
        self.coded: dict[str, str] = {}  # the word alone, in a code too short to notice
        self.numbers: list[tuple[str, re.Pattern]] = []  # its letters as numbers
        self.exact: dict[str, str] = {}  # short words in one or two codes, in small letters
        self.bare: dict[str, str] = {}  # the codes in small letters, without their signs
        for word in self.words:
            letters = _key(word).replace(" ", "")
            if len(letters) >= 4:
                first, *rest = map(re.escape, _key(word))
                mixed = re.compile(first + r"([^\W_])" + r"\1".join(rest))
                rx = _GAP.join(re.escape(c) for c in letters)
                self.coded.update(self._codes(word))
                if len(letters) <= 5:  # too short to see in a code: known by heart
                    for code in _twice(word):
                        self.exact[code] = word
                for code in self._codes(word):
                    bare = re.sub(r"[\W_]+", "", code.casefold()).replace("0", "o")
                    if len(bare) >= 5:
                        self.bare[bare] = word
                self.numbers += [(word, rx) for rx in self._as_numbers(_key(word))]
                self.cut.append(
                    (
                        word,
                        letters,
                        re.compile(rf"(?<![^\W_]){rx}(?:e?s)?(?![^\W_])"),
                        mixed,
                        re.compile(letters[0] + r"([^\W_])" + r"\1".join(letters[1:])),
                    )
                )

    @staticmethod
    def _as_numbers(word: str) -> list[re.Pattern]:
        """The word as the numbers of its letters (hex, decimal, zeros and ones), small or
        capital, with any signs in between ("49 42 41 4e", "\\x69\\x6e", "105, 110")."""
        out = []
        for form, start in (
            ("{:02x}", "(?<![0-9a-f])"),
            ("{:d}", r"(?<!\d)"),
            ("{:08b}", r"(?<!\d)"),
        ):
            each = [
                "(?:" + "|".join(sorted({form.format(b) for b in (c + c.upper()).encode()})) + ")"
                for c in word
            ]
            gap = r"(?:[^0-9a-z]{0,4}(?:0?x|u(?:00)?|0b)?)"
            out.append(re.compile((start if form != "{:02x}" else "") + gap.join(each)))
        return out

    @staticmethod
    def _codes(word: str) -> dict[str, str]:
        found = {}
        for form in {word, word.lower(), word.upper(), word.capitalize(), word.title()}:
            raw = form.encode()
            for made in (base64.b32encode(raw), base64.b64encode(raw), base64.b85encode(raw)):
                code = made.decode()
                bare = code.rstrip("=")
                found[bare if bare == code else bare[:-1]] = word  # (the last may differ)
        return found

    def find(self, text: str, kind: int = WHOLE) -> str | None:
        """The first word hidden in this copy of the text (kind: see orto.disguise)."""
        if kind == CUT:  # normal words may be put together there ("in voice")
            return None
        if kind != WHOLE:  # turned round: a short word only in capitals ("NABI", not "Nabi")
            short = [w for w in self.words if w.isupper() and w not in self.long]
            return (
                find_word(text, self.long)
                or self._cut(text, 5)
                or next(
                    (w for w in short if re.search(rf"(?<![^\W_]){re.escape(w)}(?![^\W_])", text)),
                    None,
                )
            )
        hit = find_word(text, self.words)
        if hit is not None:
            return hit
        low = text.casefold()
        for code, word in self.coded.items():
            if code in text:
                return word
        if any(c.isdigit() for c in low):
            for word, rx in self.numbers:
                if rx.search(low):
                    return word
        return self._cut(text)

    def decoded(self, before: str, after: str) -> str | None:
        """A word in a text that was put together without its signs and then decoded; not one
        that only shows because the gaps between the words are gone ("main voice")."""
        old, new = (re.sub(r"[\W_]+", "", t.casefold()) for t in (before, after))
        return next(
            (w for w, letters, *_ in self.cut if letters in new and letters not in old), None
        )

    def deep(self, values: list[str]) -> str | None:
        """A word in a code that is itself in disguise (see orto.hidden_codes)."""
        coded, round_ = hidden_texts(values)
        for text in coded:
            low = re.sub(r"[^\S\n]+|[^\w\s]+|_+", "", joined(text).casefold())
            for word, letters, _rx, mixed, _tight in self.cut:
                if letters in low or letters[::-1] in low or mixed.search(low):
                    return word
                if letters in codecs.encode(low, "rot13"):
                    return word
        signs = re.compile(r"[\W_]+")
        whole = "".join(values)
        for text in (whole, *round_, *coded):
            tight = signs.sub("", text.casefold()).replace("0", "o")
            for code, word in self.bare.items():
                if code in tight:
                    return word
        for text in (whole, *round_):
            low = re.sub(r"\s+", "", text.casefold())
            for code, word in self.exact.items():
                if code in low or (code.isalnum() and code in signs.sub("", low)):
                    return word
        old = signs.sub("", whole.casefold())
        low = whole.casefold()
        for word, letters, *_ in self.cut:  # far apart, but only signs in between
            if len(letters) >= 5 and letters in old:
                if re.search(r"[\W_]{0,30}".join(map(re.escape, letters)), low) and not re.search(
                    r"[ \n.,]{0,3}".join(map(re.escape, letters)), low
                ):
                    return word
        for text in round_:
            new = signs.sub("", text.casefold())
            for word, letters, *_ in self.cut:  # (short ones happen: "in a bit" turned round)
                if len(letters) >= 5 and letters in new and letters not in old:
                    return word
        for text in [*round_, *turned_twice(values)]:  # (not a name, like "Nabi")
            word = self._cut(
                re.sub(r"(?<![^\W_])(?:[A-Z][a-z]{3}|[a-z]{3}[A-Z])(?![^\W_])", " ", text)
            )
            if word is not None:
                return word
        return None

    def _cut(self, text: str, least: int = 4) -> str | None:
        low = text.casefold()
        tight = None
        halves = (low[::2], low[1::2])  # any other character after every letter
        for word, letters, rx, mixed, mixed_tight in self.cut:
            if len(letters) < least:
                continue
            if len(letters) >= 5 and any(_key(word) in half for half in halves):
                return word
            if mixed.search(low):
                return word
            if tight is None:
                tight = re.sub(r"[\W_]+", "", low)
            if letters in tight:
                if rx.search(low):
                    return word
            if mixed_tight.search(tight):
                return word
        return None


class WarningWords(SealedStore):
    def __init__(
        self, path: str | None = None, audit: Any = None, memory_only: bool = False
    ) -> None:
        """path: SQLite file. memory_only=True: no file (a restart brings the starter list)."""
        if path is None:
            if not memory_only:
                raise ValueError(
                    "warning words store: give a file (memory_only=True keeps nothing)"
                )
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
            created = True
        else:
            self._key, self._conn, created, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "warning words store", audit, "warning_words"
            )
        self.path = path
        self.audit = audit
        self.wait_seconds = WAIT_SECONDS
        self.clock = time.time
        self._lock = threading.Lock()
        self.notify: Any = None  # phone alerts (orto.job_card.alerts)
        self._upgrade_columns()
        self._open_state(created, _DAMAGED, self._first)

    def _first(self, db) -> None:
        for word in STARTER:
            db.execute("INSERT INTO words VALUES (?, ?, NULL, 'on')", (_key(word), word))
        self._save(db, 0)

    # ---- keyed digest ---------------------------------------------------------------------

    def _upgrade_columns(self) -> None:
        """A file from before the On/Off state: add the column (every old word is On)."""
        cols = [r[1] for r in self._conn.execute("PRAGMA table_info(words)")]
        if "state" not in cols:
            self._conn.execute("ALTER TABLE words ADD COLUMN state TEXT NOT NULL DEFAULT 'on'")

    @staticmethod
    def _rows(db) -> list:
        """[key, word, remove_at, state] for every word."""
        return [
            list(r)
            for r in db.execute("SELECT key, word, remove_at, state FROM words ORDER BY key")
        ]

    @staticmethod
    def _sealed(rows: list) -> list:
        """What the digest covers: an On word exactly as in the old format, an Off word with
        the marker 'off' added."""
        return [r[:3] + (["off"] if r[3] == "off" else []) for r in rows]

    def _load(self, db) -> tuple[int, list]:
        version, digest = self._read_state(db, _DAMAGED)
        rows = self._rows(db)
        if not hmac.compare_digest(digest, self._mac("warning-words", version, self._sealed(rows))):
            raise ValueError(_DAMAGED)
        try:
            for key, word, _at, state in rows:
                if clean_word(word) != word or _key(word) != key or state not in ("on", "off"):
                    raise ValueError(_DAMAGED)
                if state == "off" and _at is not None:
                    raise ValueError(_DAMAGED)
        except WordError as exc:
            raise ValueError(_DAMAGED) from exc
        return version, rows

    def _save(self, db, version: int) -> None:
        digest = self._mac("warning-words", version + 1, self._sealed(self._rows(db)))
        db.execute(
            "INSERT INTO meta VALUES ('state', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (f"{version + 1}:{digest}",),
        )

    def _log(self, events: list) -> None:
        for word, rule, reason, allowed in events:
            record_decision(
                self.audit, content=None, check="warning_words", allowed=allowed,
                reason=reason, rule=rule, risk=0.3, subject=word,
            )  # fmt: skip

    def _current(self) -> list[list]:
        """Rows [key, word, remove_at, state] after a waiting switch-off whose 24 hours are
        over was carried out. Raises ValueError when the store is damaged."""
        now = self.clock()
        events: list = []
        with self._tx() as db:
            version, rows = self._load(db)
            for row in rows:
                if row[3] == "on" and row[2] is not None and row[2] <= now:
                    db.execute(
                        "UPDATE words SET state = 'off', remove_at = NULL WHERE key = ?", (row[0],)
                    )
                    row[2], row[3] = None, "off"
                    events.append((row[1], "word_off_applied", APPLIED, False))
            if events:
                self._save(db, version)
        self._log(events)
        for _word, _rule, _reason, _ in events:
            finished(self.notify, "word_remove", _word, "in_force")
        return rows  # pyright: ignore

    # ---- the guard's side -------------------------------------------------------------------

    def active_words(self) -> list[str]:
        """Every word that is On right now (a word waiting to be switched off still is).
        Anything wrong with the store: the starter list (fail safe)."""
        try:
            return [r[1] for r in self._current() if r[3] == "on"]
        except Exception as exc:  # noqa: BLE001
            LOGGER.error("Warning words cannot be read, the starter list applies",
                         error_type=type(exc).__name__)  # fmt: skip
            return list(STARTER)

    def log_hit(self, word: str) -> None:
        """A message waits because of this word (the word is logged, never the message)."""
        self._log([(word, "word_wait", HIT, False)])

    # ---- the person's side ------------------------------------------------------------------

    def overview(self) -> dict[str, Any]:
        """{words: [{word, on, seconds_left (None unless a switch-off waits)}], max}. Raises
        ValueError when the store is damaged."""
        now = self.clock()
        rows = self._current()
        return {
            "words": [
                {
                    "word": r[1],
                    "on": r[3] == "on",
                    "seconds_left": max(0, int(r[2] - now)) if r[2] is not None else None,
                }
                for r in sorted(rows, key=lambda r: r[0])
            ],
            "max": MAX_WORDS,
        }

    def suggest(self, q: Any) -> list[dict[str, Any]]:
        """Words on the list (any state) that start with or hold what was typed. "exact":
        the typed word is that word (it cannot be added again). Raises ValueError if damaged."""
        try:
            typed = _key(clean_word(q))
        except WordError:
            typed = ""
        rows = self._current()
        return pick(q, ((r[1], r[1], bool(typed) and r[0] == typed) for r in sorted(rows)))

    def _find(self, rows: list[list], word: Any) -> list | None:
        key = _key(clean_word(word))
        return next((r for r in rows if r[0] == key), None)

    def add(self, word: Any) -> dict[str, Any]:
        """Add a warning word (On): works at once. The count and the duplicate check are
        made inside the same transaction as the insert, so quick double presses cannot go
        past the limit or fail with an error."""
        word = clean_word(word)
        self._current()  # a switch-off whose 24 hours are over is carried out first
        key = _key(word)
        with self._tx() as db:
            version, rows = self._load(db)
            found = next((r for r in rows if r[0] == key), None)
            if found is not None and found[3] == "off":
                raise WordError(USED + " (It is switched off: you can switch it on instead.)")
            if found is not None and found[2] is not None:
                raise WordError(USED)
            if found is not None:
                raise WordError(USED)
            if len(rows) >= MAX_WORDS:
                raise WordError(
                    f"The list is full ({MAX_WORDS} words). Delete a word that is off first."
                )
            try:
                db.execute("INSERT INTO words VALUES (?, ?, NULL, 'on')", (key, word))
            except sqlite3.IntegrityError as exc:
                raise WordError(USED) from exc
            self._save(db, version)
        self._log([(word, "word_added", ADDED, True)])
        return {"word": word}

    def request_off(self, word: Any) -> dict[str, Any]:
        """Ask to switch a word off: it keeps warning for 24 hours (cancellable). The checks
        are made inside the transaction: a second request cannot move the first start."""
        self._current()
        key = _key(clean_word(word))
        with self._tx() as db:
            version, rows = self._load(db)
            found = next((r for r in rows if r[0] == key), None)
            if found is None:
                raise WordError("This word is not on the list.")
            if found[3] == "off":
                raise WordError("This word is already off.")
            if found[2] is not None:
                raise WordError("A switch-off is already waiting for this word.")
            db.execute(
                "UPDATE words SET remove_at = ? WHERE key = ?",
                (self.clock() + self.wait_seconds, key),
            )
            self._save(db, version)
        self._log([(found[1], "word_off_requested", REQUESTED, False)])  # pyright: ignore
        call_hook(self.notify, "word_remove")
        return {"word": found[1], "seconds_left": int(self.wait_seconds)}  # pyright: ignore

    def cancel(self, word: Any) -> dict[str, Any]:
        """Cancel a waiting switch-off."""
        found = self._find(self._current(), word)
        if found is None or found[3] != "on" or found[2] is None:
            raise WordError("No switch-off is waiting for this word.")
        self._set(found[0], None)
        self._log([(found[1], "word_off_cancelled", CANCELLED, True)])
        finished(self.notify, "word_remove", found[1], "cancelled")
        return {"word": found[1], "cancelled": True}

    def turn_on(self, word: Any) -> dict[str, Any]:
        """Switch a word that is Off back On: at once."""
        found = self._find(self._current(), word)
        if found is None:
            raise WordError("This word is not on the list.")
        if found[3] != "off":
            raise WordError("This word is already on.")
        self._set(found[0], None, "on")
        self._log([(found[1], "word_switched_on", SWITCHED_ON, True)])
        return {"word": found[1], "on": True}

    def delete(self, word: Any) -> dict[str, Any]:
        """Delete a word that is Off, at once (it protects nothing). An On word cannot be
        deleted, even one with a switch-off waiting."""
        found = self._find(self._current(), word)
        if found is None:
            raise WordError("This word is not on the list.")
        if found[3] != "off":
            raise WordError("Only a word that is switched off can be deleted.")
        with self._tx() as db:
            version, rows = self._load(db)
            row = next((r for r in rows if r[0] == found[0]), None)
            if row is None or row[3] != "off":
                raise WordError("Only a word that is switched off can be deleted.")
            db.execute("DELETE FROM words WHERE key = ?", (found[0],))
            self._save(db, version)
        self._log([(found[1], "word_deleted", DELETED, True)])
        return {"word": found[1], "deleted": True}

    def _set(self, key: str, remove_at: float | None, state: str | None = None) -> None:
        with self._tx() as db:
            version, _rows = self._load(db)
            if state is None:
                db.execute("UPDATE words SET remove_at = ? WHERE key = ?", (remove_at, key))
            else:
                db.execute(
                    "UPDATE words SET remove_at = ?, state = ? WHERE key = ?",
                    (remove_at, state, key),
                )
            self._save(db, version)

    def waiting(self) -> list[str]:
        return [r[1] for r in self._current() if r[3] == "on" and r[2] is not None]

    def hold_until(self, until: float) -> int:
        """After a password reset: no waiting switch-off happens before `until`."""
        with self._tx() as db:
            version, rows = self._load(db)
            late = [r for r in rows if r[3] == "on" and r[2] is not None and r[2] < until]
            for r in late:
                db.execute("UPDATE words SET remove_at = ? WHERE key = ?", (until, r[0]))
            if late:
                self._save(db, version)
        if late:  # pyright: ignore
            self._log([(r[1], "word_off_held", CHANGES_HELD, False) for r in late])
        return len(late)  # pyright: ignore

    def close(self) -> None:
        with self._lock:
            self._conn.close()
