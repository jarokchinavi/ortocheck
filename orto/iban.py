"""IBAN helpers shared by the private-data blanking (output scanners) and "only my
payees" (assistant rules): the per-country length table and the ISO 13616 mod-97 check."""

from __future__ import annotations

import re
import unicodedata

# IBAN length per country (ISO 13616 registry); other countries: any length 15..34.
IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22,
    "BI": 27, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DJ": 27,
    "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FK": 18, "FO": 18, "FR": 27,
    "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HN": 28, "HR": 21, "HU": 28,
    "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28,
    "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22,
    "MK": 19, "MN": 20, "MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18, "NO": 15, "OM": 23,
    "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33, "SA": 24,
    "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "SO": 23, "ST": 25, "SV": 28,
    "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20, "YE": 30,
}  # fmt: skip
# the shape of an IBAN (upper case, no separators): country, check digits, 11..30 more
IBAN_SHAPE = re.compile(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}")


def mod97_ok(compact: str) -> bool:
    """The ISO 13616 check: the first 4 characters moved to the end, letters as 10..35,
    the number mod 97 is 1."""
    moved = compact[4:] + compact[:4]
    value = 0
    for char in moved:
        value = (value * (100 if char.isalpha() else 10) + int(char, 36)) % 97
    return value == 1


def iban_valid(compact: str) -> bool:
    """A full IBAN (upper case, no separators): shape, the country's length (when known)
    and the mod-97 check digits."""
    if not compact.isascii() or not IBAN_SHAPE.fullmatch(compact):
        return False
    want = IBAN_LENGTHS.get(compact[:2])
    if want is not None and len(compact) != want:
        return False
    return mod97_ok(compact)


# ---- finding IBANs in text (also written with spaces, dashes, dots or slashes) -----------

# separators people (or a trick) put between the characters of an IBAN
_SEP = r"[\s\-./_\\\u2010-\u2015\u2212\u00b7\u2022,:;|]{0,3}"
# a possible IBAN start: 2 letters, 2 check digits, then up to 34 letters/digits, each after
# a few separators. Bounded, so each start costs at most ~150 steps.
_RUN = re.compile(r"[A-Z]{2}" + _SEP + r"[0-9]{2}(?:" + _SEP + r"[A-Z0-9]){0,34}")
_RUN_ANY_CASE = re.compile(_RUN.pattern, re.IGNORECASE)


class _Visible(dict):
    """Per character: itself, or nothing for an invisible one (worked out once)."""

    def __missing__(self, code: int) -> str:
        if len(self) > 20_000:
            self.clear()  # never more memory than this
        c = chr(code)
        self[code] = made = "" if unicodedata.category(c) == "Cf" else c
        return made


_VISIBLE = _Visible()


def drop_invisible(text: str) -> str:
    """The text without zero-width and other format characters (Unicode category Cf)."""
    return text if text.isascii() else text.translate(_VISIBLE)


def normalize_text(text: str) -> str:
    """NFKC, invisible format characters (zero-width space, soft hyphen, ...) dropped,
    upper case: the copy IBANs are looked for in."""
    if text.isascii():
        return text.upper()
    return drop_invisible(unicodedata.normalize("NFKC", text)).upper()


def _first_iban(run: str) -> int | None:
    """Length (in characters of `run`) of the valid IBAN at the start of `run`, or None.
    Only countries with a known IBAN length count."""
    want = IBAN_LENGTHS.get(run[:2].upper())
    if want is None:
        return None
    chars, ends = [], []
    for i, c in enumerate(run):
        if c.isalnum():
            chars.append(c.upper())
            ends.append(i + 1)
            if len(chars) == want:
                break
    if len(chars) < want or not iban_valid("".join(chars)):
        return None
    return ends[want - 1]


def iban_spans(text: str) -> list[tuple[int, int]]:
    """Spans (in `text` itself) of valid IBANs, also in lower case and with separators.
    After a hit the search goes on from its end; after a miss, from the next character."""
    spans, pos = [], 0
    while (m := _RUN_ANY_CASE.search(text, pos)) is not None:
        length = _first_iban(m.group())
        if length is None:
            pos = m.start() + 1
            continue
        spans.append((m.start(), m.start() + length))
        pos = m.start() + length
    return spans


def iban_spans_loose(text: str) -> list[tuple[int, int]]:
    """Like iban_spans, but also for an IBAN with invisible characters or look-alike
    (full-width) forms inside: the spans are still positions in `text` itself."""
    chars, index = [], []
    for i, c in enumerate(text):
        if unicodedata.category(c) == "Cf":
            continue
        for d in unicodedata.normalize("NFKC", c):
            chars.append(d)
            index.append(i)
    spans = []
    for start, end in iban_spans("".join(chars)):
        spans.append((index[start], index[end - 1] + 1))
    return spans


def scan_text(text: str) -> tuple[list[str], bool]:
    """(every valid IBAN in the text, compact; is there an IBAN-like fragment that is not a
    complete valid IBAN?). The text is normalized first (see normalize_text). A fragment is
    a known country code and 2 check digits at the start of a word, not part of a valid
    IBAN (for example half an IBAN, or one with a wrong check digit)."""
    norm = normalize_text(text)
    found, fragment, pos = [], False, 0
    while (m := _RUN.search(norm, pos)) is not None:
        length = _first_iban(m.group())
        if length is not None:
            found.append(re.sub(r"[^A-Z0-9]", "", m.group()[:length]))
            pos = m.start() + length
            continue
        start = m.start()
        if (
            m.group()[:2] in IBAN_LENGTHS
            and (start == 0 or not norm[start - 1].isalnum())
            and not (len(norm) > start + 4 and norm[start + 4].isdigit())
        ):
            fragment = True
        pos = start + 1
    return list(dict.fromkeys(found)), fragment
