"""Orto's own secrets (Dec 12): the tokens the server itself holds (helper tokens, the admin
key, dashboard login / "Are you sure?" tokens, helper tokens made on the dashboard, the
authenticator setup key, the one-time setup code). The Guard hard-blocks any action whose
arguments hold one of them (see guard._check_secrets), also when it is split by spaces,
dashes or zero-width characters, written in another case, hex / base64 / base32 / percent
encoded, reversed or ROT13 (the Guard's decoded views and the extra forms below).

Dec 13: also short codes (the Owner's PIN and backup codes: add_code), the random part of a
token on its own (a 12+ character letters-and-digits segment), and a token sent in pieces:
pieces_found() puts the 8-character pieces of a text (and of the last ~2,000 characters
the same helper sent in the same session, RecentText) over each token, and a token mostly
covered counts.

Kept in memory only, as short overlapping pieces of the "squeezed" token (letters and
digits, lower case). Never written to a file or a log; repr() shows only a count.
Standard library only.
"""

from __future__ import annotations

import base64
import codecs
import collections
import re
import threading
import time
import unicodedata

PIECE = 16  # a piece of a token that is looked for
STRIDE = 4  # pieces start every 4 characters: any leaked run of 19+ characters is found
MIN_CHARS = 12  # shorter (squeezed) tokens are too likely to show up by chance
MAX_TEMPORARY = 2000  # login / confirm tokens remembered at once (oldest go first)
GRAM = 8  # pieces of a token sent apart: each piece must be at least this long
COVER = 0.75  # share of a token that, put together from pieces, counts as the token
_NOT_KEPT = re.compile(r"[^a-z0-9]+")
MIN_CODE = 6  # the PIN (6 digits) and backup codes (8 letters and digits)


def squeeze(text: str) -> str:
    """Letters and digits only, lower case, no invisible characters, NFKC."""
    return _NOT_KEPT.sub("", unicodedata.normalize("NFKC", text).lower())


def _segments(value: str) -> list[str]:
    """Random-looking parts of a token ("Rt57ujHn2aWm9c" in "shop-token-Rt57ujHn2aWm9c"):
    12+ letters and digits with both in them, between separators."""
    out, part = [], []
    for c in value + "-":
        if c.isascii() and c.isalnum():
            part.append(c)
            continue
        seg = "".join(part)
        part = []
        if (
            len(seg) >= MIN_CHARS
            and any(ch.isdigit() for ch in seg)
            and any(ch.isalpha() for ch in seg)
            and seg.lower() != squeeze(value)
        ):
            out.append(seg.lower())
    return out


def _forms(value: str) -> list[str]:
    raw = value.encode("utf-8")
    flat = squeeze(value)
    return list(
        dict.fromkeys(
            [
                flat,
                raw.hex(),  # the token written as hex (any case, as squeeze lowers the text)
                squeeze(base64.b64encode(raw).decode("ascii")),
                squeeze(base64.b32encode(raw).decode("ascii")),
                flat[::-1],  # reversed
                codecs.encode(flat, "rot13"),
                *_segments(value),
            ]
        )
    )


class OwnSecrets:
    def __init__(self, clock=time.time) -> None:
        self.clock = clock
        self._lock = threading.Lock()
        self._fixed: dict[str, None] = {}  # squeezed forms kept while the process runs
        self._temporary: dict[str, float] = {}  # squeezed form -> forget after
        self._pieces: dict[str, int] = {}  # piece -> how many forms hold it
        self._short: dict[str, int] = {}  # whole forms shorter than PIECE
        self._plain: dict[str, float | None] = {}  # plain squeezed token -> forget after
        self._grams: dict[str, list[tuple[str, int]]] | None = None  # built when needed
        self._codes: dict[str, float | None] = {}  # PIN / backup codes -> forget after

    def __repr__(self) -> str:  # never the values
        return f"OwnSecrets({len(self._fixed) + len(self._temporary) + len(self._codes)} kept)"

    def _index(self, form: str, step: int) -> None:
        if len(form) < PIECE:
            self._short[form] = self._short.get(form, 0) + step
            if self._short[form] <= 0:
                del self._short[form]
            return
        starts = list(range(0, len(form) - PIECE + 1, STRIDE))
        if starts[-1] != len(form) - PIECE:
            starts.append(len(form) - PIECE)
        for i in dict.fromkeys(starts):
            piece = form[i : i + PIECE]
            self._pieces[piece] = self._pieces.get(piece, 0) + step
            if self._pieces[piece] <= 0:
                del self._pieces[piece]

    def add(self, value: object, seconds: float | None = None) -> None:
        """Remember a token (seconds: forget it after that long; None: keep it)."""
        if type(value) is not str or len(squeeze(value)) < MIN_CHARS:
            return
        with self._lock:
            self._expire()
            flat = squeeze(value)
            old = self._plain.get(flat, 0.0)
            if seconds is None or old is None:
                self._plain[flat] = None
            else:
                self._plain[flat] = max(old, self.clock() + seconds)
            self._grams = None
            for form in _forms(value):
                if form in self._fixed:
                    continue
                if seconds is None:
                    if self._temporary.pop(form, None) is None:
                        self._index(form, 1)
                    self._fixed[form] = None
                    continue
                if form not in self._temporary:
                    self._index(form, 1)
                self._temporary[form] = self.clock() + seconds
            while len(self._temporary) > MAX_TEMPORARY * 7:
                oldest = min(self._temporary, key=self._temporary.__getitem__)
                del self._temporary[oldest]
                self._index(oldest, -1)
            temp = [f for f, until in self._plain.items() if until is not None]
            for form in sorted(temp, key=self._plain.__getitem__)[
                : max(0, len(temp) - MAX_TEMPORARY)
            ]:
                del self._plain[form]

    def add_code(self, value: object, seconds: float | None = None) -> None:
        """Remember a short code (the Owner's PIN, a backup code). A code of digits only is
        found only as a whole number (not inside a longer one)."""
        if type(value) is not str:
            return
        flat = squeeze(value)
        if len(flat) < MIN_CODE:
            return
        with self._lock:
            old = self._codes.get(flat, 0.0)
            self._codes[flat] = None if seconds is None or old is None else self.clock() + seconds

    def _expire(self) -> None:
        now = self.clock()
        for form in [f for f, until in self._temporary.items() if until <= now]:
            del self._temporary[form]
            self._index(form, -1)
        gone = [f for f, until in self._plain.items() if until is not None and until <= now]
        for form in gone:
            del self._plain[form]
        if gone:
            self._grams = None
        for code in [c for c, until in self._codes.items() if until is not None and until <= now]:
            del self._codes[code]

    def _code_in(self, flat: str, codes: list[str]) -> bool:
        for code in codes:
            if not code.isdigit():
                if code in flat:
                    return True
                continue
            start = flat.find(code)
            while start != -1:
                end = start + len(code)
                if (start == 0 or not flat[start - 1].isdigit()) and (
                    end == len(flat) or not flat[end].isdigit()
                ):
                    return True
                start = flat.find(code, start + 1)
        return False

    def found_in(self, texts: list[str]) -> bool:
        """Does any text hold one of the tokens (or a 19+ character piece of one, or its
        random part), or one of the codes?"""
        if not self._fixed and not self._temporary and not self._codes:
            return False
        with self._lock:
            self._expire()
            pieces, short, codes = self._pieces, list(self._short), list(self._codes)
            for text in texts:
                flat = squeeze(text)
                if any(form in flat for form in short):
                    return True
                if codes and self._code_in(flat, codes):
                    return True
                for i in range(len(flat) - PIECE + 1):
                    if flat[i : i + PIECE] in pieces:
                        return True
        return False

    def _gram_index(self) -> dict[str, list[tuple[str, int]]]:
        if self._grams is None:
            grams: dict[str, list[tuple[str, int]]] = {}
            for form in self._plain:
                for i in range(len(form) - GRAM + 1):
                    grams.setdefault(form[i : i + GRAM], []).append((form, i))
            self._grams = grams
        return self._grams

    def pieces_found(self, before: str, text: str) -> bool:
        """Is a token put together from pieces of `before` (squeezed, earlier text) and
        `text` (new), with at least one piece in the new text? Pieces are 8+ characters
        long; together they must cover 3/4 of the token (and at least 16 characters)."""
        if not self._plain:
            return False
        with self._lock:
            self._expire()
            grams = self._gram_index()
            flat = before + squeeze(text)
            border = len(before)
            cover: dict[str, set[int]] = {}
            fresh: set[str] = set()
            for i in range(len(flat) - GRAM + 1):
                hits = grams.get(flat[i : i + GRAM])
                if not hits:
                    continue
                for form, at in hits:
                    cover.setdefault(form, set()).update(range(at, at + GRAM))
                    if i + GRAM > border:
                        fresh.add(form)
            for form in fresh:
                if len(cover[form]) >= max(PIECE, COVER * len(form)):
                    return True
        return False

    def clear(self) -> None:
        with self._lock:
            self._fixed.clear()
            self._temporary.clear()
            self._pieces.clear()
            self._short.clear()
            self._plain.clear()
            self._codes.clear()
            self._grams = None


class RecentText:
    """The last ~2,000 characters (squeezed) each helper sent in each session: in memory only
    (never written to disk, a log or a page), forgotten after 30 minutes without a new
    message; at most 500 sessions (the least recently used go first)."""

    def __init__(self, keep: int = 2000, seconds: float = 1800, sessions: int = 500,
                 clock=time.time) -> None:  # fmt: skip
        self.keep, self.seconds, self.sessions, self.clock = keep, seconds, sessions, clock
        self._lock = threading.Lock()
        self._texts: collections.OrderedDict[tuple[str, str], tuple[str, float]] = (
            collections.OrderedDict()
        )

    def __repr__(self) -> str:  # never the text
        return f"RecentText({len(self._texts)} sessions)"

    def get(self, helper: str, session: str) -> str:
        with self._lock:
            item = self._texts.get((helper, session))
            if item is None:
                return ""
            if item[1] + self.seconds <= self.clock():
                del self._texts[(helper, session)]
                return ""
            return item[0]

    def add(self, helper: str, session: str, text: str) -> None:
        flat = squeeze(text)
        if not flat:
            return
        now = self.clock()
        with self._lock:
            key = (helper, session)
            item = self._texts.pop(key, None)
            old = item[0] if item is not None and item[1] + self.seconds > now else ""
            self._texts[key] = ((old + flat)[-self.keep :], now)
            while len(self._texts) > self.sessions:
                self._texts.popitem(last=False)

    def forget(self, helper: str, session: str) -> None:
        """The session ended."""
        with self._lock:
            self._texts.pop((helper, session), None)

    def clear(self) -> None:
        with self._lock:
            self._texts.clear()


# One per process: the server adds its tokens at start (orto_api create_app) and when it
# makes new ones (logins, confirm tokens, dashboard helper tokens).
REGISTRY = OwnSecrets()
RECENT = RecentText()


def remember(value: object, seconds: float | None = None) -> None:
    """Add a token the server holds (never raises: a failure only means it is not known)."""
    try:
        REGISTRY.add(value, seconds)
    except Exception:  # noqa: BLE001
        pass


def remember_code(value: object, seconds: float | None = None) -> None:
    """Add a short code (PIN, backup code); never raises."""
    try:
        REGISTRY.add_code(value, seconds)
    except Exception:  # noqa: BLE001
        pass
