"""Undoes disguises, so a hidden key, card number, bank account or ID number is seen.

plain_copies() gives copies of a text with the disguise taken off: invisible characters and
marks, look-alike letters, other digit shapes, tags, escapes, percent / base64 / base32 /
base85 / hex / binary / character codes, reversed, ROT13, number words, and a value cut up by
the same separator again and again. Copies are looked at again, so a disguise on top of
another one is found too. too_much says that the text was too tangled to look at fully: the
Guard then blocks. joined_pieces() puts values that follow each other together.

Standard library only (see orto.patterns).
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from collections import Counter
from collections.abc import Callable
from urllib.parse import unquote

LAYERS = 3  # disguises on top of each other
MAX_COPIES = 1000
MAX_CHARS = 4_000_000  # all copies together
PIECES = 6  # values that follow each other, put together

# ---- characters ----------------------------------------------------------------------------
# shown as nothing (or as an empty space), but not in the Unicode category Cf / Mn / Me
_EMPTY = set("\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0")
_LOOKALIKE = str.maketrans(
    "аеорсхіјѕԁһуυԛԝӏАЕОРСХІЈЅКМТВНУԌԚԜҮүΑΒΕΖΗΙΚΜΝΟΡΤΥΧαορνικτıɡɑօѡктмвн",
    "aeopcxijsdhyuqwlAEOPCXIJSKMTBHYGQWYyABEZHIKMNOPTYXaopviktigaowktmbh",
)


class _Plain(dict):
    """Per character what is left of it, worked out once and then remembered."""

    def __missing__(self, code: int) -> str:
        c = chr(code)
        if c in _EMPTY or unicodedata.category(c) in ("Cf", "Mn", "Me", "Cc", "Co", "Cn"):
            made = c if c in "\t\n\r" else ""
        else:
            number = unicodedata.digit(c, None)
            made = (c if number is None else str(number)).translate(_LOOKALIKE)
        if len(self) > 20_000:
            self.clear()  # never more memory than this
        self[code] = made
        return made


_PLAIN = _Plain()


def clean(text: str) -> str:
    """Marks and invisible characters gone, look-alike letters and digits made plain."""
    if text.isascii():
        return "".join(c for c in text if c >= " " or c in "\t\n\r") if "\x00" in text else text
    return unicodedata.normalize("NFKD", text).translate(_PLAIN)


# ---- codes ---------------------------------------------------------------------------------


def _readable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 4 or not all(
        c.isprintable() or c in "\n\r\t" or unicodedata.category(c) in ("Cf", "Mn", "Me")
        for c in text
    ):
        return None
    return text


def _with(decode: Callable[[str], bytes]) -> Callable[[re.Match], str]:
    def one(m: re.Match) -> str:
        try:
            text = _readable(decode(m.group()))
        except (binascii.Error, ValueError, OverflowError):
            text = None
        return m.group() if text is None else f" {text} "

    return one


_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{12,}={0,2}")
_B32 = re.compile(r"(?<![A-Za-z0-9])[A-Za-z2-7]{16,}={0,6}(?![A-Za-z0-9])")
_B85 = re.compile(r"[0-9A-Za-z!#$%&()*+;<=>?@^_`{|}~-]{12,}")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:(?:0x|\\x)?[0-9A-Fa-f]{2}[ :,\-]{0,2}){7,}[0-9A-Fa-f]{2}")
_BIN = re.compile(r"(?<![0-9])(?:(?:[01]{9,16} |[01]{8}[ ,]?)){7,}(?![0-9])")
_CODES = re.compile(r"(?<![0-9])(?:[0-9]{2,3}[ ,]{1,2}){7,}[0-9]{2,3}(?![0-9])")
_ESCAPE = re.compile(
    r"\\+(?:u\{([0-9A-Fa-f]{1,6})\}|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|x([0-9A-Fa-f]{2}))"
)
_PAIR = re.compile(r"\\u([dD][89abAB][0-9A-Fa-f]{2})\\u([dD][c-fC-F][0-9A-Fa-f]{2})")


def _b64(run: str) -> bytes:
    core = run.rstrip("=").replace("-", "+").replace("_", "/")
    return base64.b64decode(core + "=" * (-len(core) % 4))


def _b32(run: str) -> bytes:
    core = run.rstrip("=").upper()
    return base64.b32decode(core + "=" * (-len(core) % 8))


def _bits(run: str) -> bytes:
    """Eight bits for a letter; a longer group is one (invisible) special character."""
    groups = re.findall("[01]{9,16}(?= )|[01]{8}", run)
    return "".join(chr(int(g, 2)) for g in groups).encode("utf-8", "replace")


def _hex(run: str) -> bytes:
    return bytes.fromhex(re.sub(r"0x|\\x|[ :,\-]", "", run))


def _escapes(text: str) -> str:
    def one(m: re.Match) -> str:
        number = int(next(g for g in m.groups() if g is not None), 16)
        return m.group() if number > 0x10FFFF or 0xD800 <= number <= 0xDFFF else chr(number)

    def pair(m: re.Match) -> str:  # one character written as two \u codes
        high, low = int(m.group(1), 16), int(m.group(2), 16)
        return chr(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))

    if "\\" not in text:
        return text
    text = _ESCAPE.sub(one, _PAIR.sub(pair, text))
    return text.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r").replace('\\"', '"')


# ---- number words --------------------------------------------------------------------------
_WORDS = {
    word: str(number)
    for words in (
        "zero one two three four five six seven eight nine",
        "nul een twee drie vier vijf zes zeven acht negen",
        "null eins zwei drei vier fünf sechs sieben acht neun",
        "zéro un deux trois quatre cinq six sept huit neuf",
        "cero uno dos tres cuatro cinco seis siete ocho nueve",
    )
    for number, spelled in enumerate(words.split())
    for word in (spelled, clean(spelled))
}
_WORD = re.compile(
    r"(?<![^\W\d_])(?:" + "|".join(sorted(_WORDS, key=len, reverse=True)) + r")(?![^\W\d_])",
    re.IGNORECASE,
)


_WORD_STARTS = tuple({word[:3] for word in _WORDS})


def _number_words(text: str) -> str:
    low = text.lower()
    if not any(start in low for start in _WORD_STARTS) or len(_WORD.findall(text)) < 2:
        return text
    return _WORD.sub(lambda m: _WORDS[m.group().lower()], text)


# ---- cut up by a separator -----------------------------------------------------------------
_SEPARATOR = re.compile(r"[^\w]{1,12}|_{1,3}")
_NOT_CODE = re.compile(r"[^\w+/=.\\&#;%-]")
_LAST = re.compile(r"[^\s\"'<)\]]*")
_BETWEEN = re.compile(r"[^\n]([^\W_])(?:[^\n]\1){7,}[^\n]?")


def _longest(text: str, places: set[int], first: int, wide: int) -> tuple[int, int]:
    """(size of the pieces, number of separators) from the separator at `first` on."""
    best = (0, 0)
    for size in range(1, min(12, first) + 1):
        if best[0] and (size + wide) % (best[0] + wide) == 0:
            continue  # two or more pieces with their separators still between them
        count = 1
        while first + count * (size + wide) in places:
            count += 1
        if count >= (2 if size > 2 else 3) and count * size > best[0] * best[1]:
            best = (size, count)
    return best


def _put_together(text: str) -> list[str]:
    """'4111*1111*1111*1111' -> '4111111111111111': pieces of the same size with the same
    separator between them. The rest of the text stays as it is. One copy per separator."""
    copies = []
    counts = Counter(_SEPARATOR.findall(text))
    for run in list(counts):
        for c in set(run) - {run}:
            counts[c] += text.count(c)
    for sep, count in counts.most_common(12):
        if count < 2:
            break
        wide, spots = len(sep), [m.start() for m in re.finditer(re.escape(sep), text)]
        places, runs, chain = set(spots), [], 0
        for spot in spots:
            if spot < chain:
                continue
            size, seps = _longest(text, places, spot, wide)
            begin = spot - size
            if not size or (sep.isspace() and begin and text[begin - 1].isalnum()):
                continue  # nothing, or a word before the first piece
            runs.append((size * seps, begin, size, seps))
            if seps > 5:  # a real chain, not normal words that happen to fit
                chain = begin + seps * (size + wide)
        taken: list[tuple[int, int, str]] = []  # the longest first, not over each other
        for _length, begin, size, seps in sorted(runs, key=lambda run: (-run[0], run[1])):
            end = begin + seps * (size + wide)
            if any(begin < stop and start < end for start, stop, _whole in taken[:200]):
                continue
            pieces = [
                text[begin + n * (size + wide) : begin + n * (size + wide) + size]
                for n in range(seps)
            ]
            last = _LAST.match(
                text, end
            ).group()  # the last piece is often shorter  # pyright: ignore
            if len(last) <= size or not sep.isspace():
                pieces.append(last[:size])
                end += len(last[:size])
            taken.append((begin, end, "".join(pieces)))
            if len(taken) == 200:
                break
        out, pos, joined = [], 0, 0
        for begin, end, whole in sorted(taken):
            if begin < pos:
                continue
            wrong = len(_NOT_CODE.findall(whole))  # part of the separator still in it
            joined = max(joined, len(whole) - 2 * wrong)
            out += [text[pos:begin], " ", whole, " "]
            pos = end
        if joined >= 14:  # shorter ones: normal words of the same length
            copies.append((joined + wide / 100, "".join(out) + text[pos:]))
    copies.sort(key=lambda found: -found[0])
    return [copy for _joined, copy in copies[:2]]


def _between(text: str) -> str:
    """'4x1x1x1x...' -> '4111...': the same letter between all characters."""
    return _BETWEEN.sub(lambda m: f" {m.group()[::2]} ", text)


_DIGITISH = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{0,2}[0-9OoIl](?:[ \-]?[0-9OoIlA-Z]){8,40}(?![A-Za-z0-9])"
)


def _letters_for_digits(text: str) -> str:
    """The letters O, I and l in a long number are 0 and 1."""

    def one(m: re.Match) -> str:
        run = m.group()
        if sum(c.isdigit() for c in run) < 6:
            return run
        keep = 2 if run[:2].isalpha() and run[:2].isupper() else 0  # "NL...", a country
        return run[:keep] + run[keep:].translate(str.maketrans("OoIl", "0011"))

    return _DIGITISH.sub(one, text)


_TAG = re.compile(r"<!--.{0,300}?-->|</?[A-Za-z][^<>]{0,300}>|<>", re.DOTALL)
# a tag that ends a line of text (</p>, <br>) is a gap; others may sit inside a number
_TAG_GAP = re.compile(r"</?(?:p|br|div|td|tr|li|ul|ol|table|h[1-6])(?:\s[^<>]{0,300})?/?>", re.I)

_STEPS: list[Callable[[str], str | list[str]]] = [
    lambda t: html.unescape(t) if "&" in t else t,
    lambda t: _TAG.sub("", _TAG_GAP.sub(" ", t)) if "<" in t else t,
    lambda t: re.sub(r"[*~`|]+", "", t),
    _escapes,
    lambda t: unquote(t.replace("+", " ")) if "%" in t else t,
    lambda t: _B64.sub(_with(_b64), t),
    lambda t: _B32.sub(_with(_b32), t),
    lambda t: _B85.sub(_with(base64.b85decode), t),
    lambda t: _HEX.sub(_with(_hex), t),
    lambda t: _BIN.sub(_with(_bits), t),
    lambda t: _CODES.sub(_with(lambda r: bytes(int(n) for n in re.findall("[0-9]+", r))), t),
    _number_words,
    _put_together,
    _between,
    _letters_for_digits,
]
_TURNS: list[Callable[[str], str]] = [  # these change every text: one of them at most
    lambda t: t[::-1],
    lambda t: codecs.encode(t, "rot13"),
    str.swapcase,
]


# These put parts of the text together, so words and links are no longer whole.
_CUTS = (_number_words, _put_together, _between, _letters_for_digits, str.swapcase)

_TURNED_ROUND = frozenset(_TURNS)

WHOLE, TURNED, CUT = 0, 1, 2  # how far a copy is from a normal text


class Copies(list):
    """[(copy, kind)], first the texts themselves. kind WHOLE: only decoded; TURNED: also
    reversed or ROT13; CUT: also put together from parts (stricter rules for
    those two, as links and words are broken up in them)."""

    too_much = False


def plain_copies(texts: list[str], glued_texts: list[str] | None = None) -> Copies:
    out, used = Copies(), 0
    frontier = [(t, WHOLE) for t in texts if t] + [(t, CUT) for t in glued_texts or [] if t]
    frontier = list({t: (t, kind) for t, kind in reversed(frontier)}.values())[::-1]
    seen = {t for t, _ in frontier}
    out += frontier
    done: dict[str, frozenset] = dict.fromkeys(seen, frozenset())  # steps done only once
    for layer in range(LAYERS + 1):
        found: list[tuple[str, int]] = []
        for text, kind in frontier:
            steps = [clean] if layer == LAYERS else [clean, *_STEPS]
            if layer < LAYERS and not done[text]:
                steps += _TURNS
            elif len(text) > 8000 and done[text] & _TURNED_ROUND:
                steps = [clean, *_STEPS[:-4]]  # long text: only decode it further
            for step in steps:
                if step in done[text]:
                    continue
                made = step(text)
                for one in [made] if isinstance(made, str) else made:
                    copy = clean(one)
                    if copy in seen:
                        continue
                    used += len(copy)
                    if used > MAX_CHARS or len(out) >= MAX_COPIES:
                        out.too_much = True
                        return out
                    seen.add(copy)
                    once = step in _CUTS or step in _TURNS
                    done[copy] = done[text] | {step} if once else done[text]
                    new = CUT if step in _CUTS else TURNED if step in _TURNS else WHOLE
                    found.append((copy, max(kind, new)))
                    out.append(found[-1])
        frontier = found
    return out


def glued(values: list[str], most: int = 40) -> list[str]:
    """Values without a space that follow each other, put together: a coded value (base64,
    percent codes ...) cut in pieces can only be decoded as a whole."""
    out = []
    for parts in joined_pieces(values):
        if len(out) >= most:
            break
        whole = "".join(parts)
        if 12 <= len(whole) <= 600 and not any(c.isspace() for c in whole):
            out.append(whole)
    return out


def joined_pieces(values: list[str]):
    """(text, places where one value ends and the next one starts) of values that follow
    each other, put together without a gap: in their order and the other way round."""
    parts = [p for p in (clean(v).strip() for v in values[:300]) if p]
    for order in (parts, parts[::-1]):
        for i in range(len(order) - 1):
            for count in range(2, PIECES + 1):
                some = order[i : i + count]
                if len(some) < count:
                    break
                yield some
