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
        c.isprintable() or c in "\n\r\t" or unicodedata.category(c) in ("Cf", "Mn", "Me", "Zs")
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


_AROUND = 90  # characters looked at on each side of an "@"
_SPOKEN = re.compile(
    r"([\w.+-]{1,64})\s{0,3}([(\[{<]\s?(?:at|@)\s?[)\]}>]|\bat\b)\s{0,3}((?:[\w-]{1,63}\s{0,3}"
    r"(?:[(\[{<]\s?(?:dot|\.)\s?[)\]}>]|\bdot\b|\.)\s{0,3}){1,4}[A-Za-z]{2,24})\b",
    re.IGNORECASE,
)


_WHOLE_ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[^\W\d_]{2,24}")
_NORMAL = re.compile(
    r"[\w+-]+(?:\.[\w+-]+)*@(?:[^\W_]+(?:-+[^\W_]+)*\.)+[^\W\d_]{2,24}(?![\w-])\.?"
)
_PIECE = re.compile(r"[\w.+@-]+")


def _chain(text: str, spot: int, sep: str, size: int) -> list[str]:
    """The longest row of pieces of `size` characters with `sep` between them that holds
    text[spot]; the last piece may be shorter."""
    step, best = size + len(sep), []
    for first in range(spot, max(-1, spot - size), -1):
        starts = [first]
        while (
            first >= step
            and text[first - len(sep) : first] == sep
            and _PIECE.fullmatch(text, first - step, first - len(sep))
        ):
            first -= step
            starts.append(first)
        starts = [s for s in starts if not s or not text[s - 1].isalnum()]
        if not starts:
            continue  # only the middle of a word
        at, pieces = starts[-1], []
        while text[at + size : at + step] == sep and _PIECE.fullmatch(text, at, at + size):
            pieces.append(text[at : at + size])
            at += step
        last = _PIECE.match(text, at)
        if last is not None and len(last.group()) <= size:
            pieces.append(last.group())
            at = last.end()
        if at > spot and len(pieces) > len(best):
            best = pieces
    return best


def whole_address(text: str) -> bool:
    return _WHOLE_ADDRESS.fullmatch(text) is not None


def cut_addresses(text: str) -> list[str]:
    """Email addresses a person can still read but a program does not see: cut in pieces of
    the same size ("eve@ evil .tes t", "e,v,e,@,...") or spelled out ("eve at evil dot
    test"). Only what looks like a whole address (a dot and letters after the "@")."""
    found = []
    spot, seen = text.find("@"), 0
    while spot != -1 and seen < 60:
        seen += 1
        begin = max(0, spot - _AROUND)
        part = text[begin : spot + _AROUND]
        plain = re.sub(r"[@.+]", "a", part)
        for sep in {m.group() for m in _SEPARATOR.finditer(plain)} | {".", "-", "_"}:
            for size in range(1, 13):
                pieces = _chain(part, spot - begin, sep, size)
                if sep.isspace() and len(pieces) < 5 and any(p.endswith(".") for p in pieces):
                    continue  # "@Ann. It is ..." (loose_addresses looks at those)
                # (not a normal address whose dots happen to stand at the same distance)
                if len(pieces) >= (3 if size > 2 else 5) and not _NORMAL.fullmatch(
                    sep.join(pieces)
                ):
                    found.append("".join(pieces))
        spot = text.find("@", spot + 1)
    for m in _SPOKEN.finditer(text[:200_000]):
        rest = re.sub(r"[(\[{<]\s?(?:dot|\.)\s?[)\]}>]|\bdot\b", ".", m[3], flags=re.IGNORECASE)
        if rest != m[3] or not m[2][0].isalpha():  # "at noon. Then" is a normal sentence
            found.append(f"{m[1]}@" + re.sub(r"\s", "", rest))
    return [a for a in dict.fromkeys(found) if _WHOLE_ADDRESS.fullmatch(a)]


# website endings an address cut in odd places is looked for with (others need the same size)
_ENDINGS = frozenset(
    """
com net org info biz io co app dev ai me us uk de nl fr es it eu ca au nz ie be at ch se no dk fi
pt ru cn jp kr in br mx ar za tv xyz top online site shop store blog tech cloud page link click
live news email support gov edu mil int ly gl gd cc ws su ua cz hu ro gr tr il sg hk tw my id ph
th vn pro mobi lu li is ee lv lt sk si hr bg rs lol fun icu vip club space world life today one
asia agency group ltd inc nu im am fm to gg la sh so tk ml ga cf gq pw test example""".split()
)
_ENGLISH = frozenset(
    "it is in at be me no to am so us my id one today life live work la group help".split()
)
_NO_WORDS = frozenset({"com", "net", "org", "biz"})  # no sentence starts with these
_CODE_END = re.compile(r"#x?[0-9a-fA-F]{2,5};?\s?$")
_BIT = re.compile(r"[^\W_]+|[@.-]|[^\w@.-]+|_+")


def ending(address: str) -> bool:
    """Ends like a website that exists."""
    return address.rpartition(".")[2].lower() in _ENDINGS


def loose_addresses(text: str) -> list[str]:
    """Email addresses cut in pieces of any size ("ev e@e vil.co m"): what follows an "@"
    that is not in a normal address, put together until it ends like a website."""
    found = []
    normal = [m.span() for m in _NORMAL.finditer(text)] if "@" in text else []
    spot, seen = text.find("@"), 0
    while spot != -1 and seen < 60:
        seen += 1
        at, spot = spot, text.find("@", spot + 1)
        if any(a <= at < b for a, b in normal):
            continue
        before = re.search(r"([\w+-]+)([\W_]{0,12})$", text[max(0, at - 40) : at])
        if before is None or _CODE_END.search(text[max(0, at - 9) : at]):
            continue  # (web codes: there is a decoded copy as well)
        host, sizes, gap, space, inside = "", [], False, False, False
        words = True  # only normal spaces between its parts
        before_dot, line, ends = False, False, 0  # a sign before the dot; dots that end a sentence
        for m in _BIT.finditer(text, at + 1, at + 1 + _AROUND):
            bit = m.group()
            if bit == "@" or "://" in bit or bit.count("\n") > 3:
                break
            if bit == ".":
                if host and host[-1] != ".":
                    host += "."
                    before_dot = gap
                gap = space = False
            elif not bit[0].isalnum():
                gap, space = True, bit.isspace()
                line = "\n" in bit
                if not host:
                    words = bit.isspace()
                elif host[-1] != ".":
                    after = text[m.end() : m.end() + 1]
                    words &= bit == " " or after == "."
            else:
                if gap and host and host[-1] != ".":
                    inside = True  # a cut in the middle of a name
                sentence = space and host.endswith(".") and not before_dot
                if len(bit) == 1 and max(sizes, default=0) == 1:
                    sentence = False  # "b . r . u"
                ends += sentence
                big = bit[0].isupper() and max(sizes, default=0) > (4 if before_dot else 1)
                if len(bit) <= 4 and bit.isupper() and before[1].isupper():
                    big = False  # all in capitals
                if (
                    before[2]
                    and space
                    and host.endswith(".")
                    and (
                        ends > 1
                        or big
                        or line
                        and inside
                        and words
                        and before[2][-1].isspace()
                        and bit not in _NO_WORDS
                    )
                ):
                    break  # normal sentences, not an address in pieces
                if before[2] and re.fullmatch(r"[0-9]+\.[0-9]+", host):
                    break  # "2 mugs @ 4.50 each"
                host += bit.lower()
                sizes.append(len(bit))
                gap = space = False
                name, _, ending = host.rpartition(".")
                if not sentence:  # "evil.c.om": the ending itself is cut by dots
                    parts = host.split(".")
                    while len(parts) > 2 and len(parts[-1]) < 6 and len(parts[-2]) < 6:
                        parts[-2:] = [parts[-2] + parts[-1]]
                        if parts[-1] in _ENDINGS:
                            name, ending = ".".join(parts[:-1]), parts[-1]
                            break
                if ending in _ENDINGS and any(c.isalpha() for c in name):
                    # "@Ann, it is on its way. It ..." is a normal sentence
                    detached = bool(before[2]) or inside
                    if sentence and detached and (max(sizes) > 4 or ending in _ENGLISH):
                        continue
                    found.append(f"{before[1].lower()}@{host}")
                    break
    return found


def blank_addresses(text: str) -> str:
    """The text with a gap in the place of every normal address."""
    return _NORMAL.sub(" \n\n\n\n ", text) if "@" in text else text


def without_addresses(text: str) -> str:
    """blank_addresses(), also for normal addresses in web codes, base64 and so on: the text
    comes back decoded as far as was needed to see them."""
    text = blank_addresses(text)
    for _ in range(3):
        for copy, how in plain_copies([text]):
            if how == WHOLE and "@" in copy and _NORMAL.search(copy):
                text = blank_addresses(copy)
                break
        else:
            break
    return text


def runs(values: list[str], most: int = 60) -> list[str]:
    """Values that follow each other put together exactly as they are, in their order and
    the other way round; of a long value only its begin and its end (where a cut can be)."""
    some = [v if len(v) <= 700 else v[:300] + "\n\n\n\n" + v[-300:] for v in values[:300]]
    some = [v for v in some if v]
    if len(some) < 2:
        return []
    out = some[:40]  # each on its own too: another value cannot get in the way
    for order in (some, some[::-1]):
        out.append("".join(order)[:20_000])
        for count in range(2, PIECES + 1):
            out += ["".join(order[i : i + count]) for i in range(len(order) - count + 1)][
                : most // 6
            ]
    return list(dict.fromkeys(out))


def run_copies(values: list[str]) -> Copies:
    """plain_copies() of the runs(), a few at a time."""
    out, texts = Copies(), runs(values)
    for i in range(0, len(texts), 6):
        some = plain_copies(texts[i : i + 6])
        out += some
        out.too_much |= some.too_much
    return out


def tight_copies(values: list[str]) -> list[tuple[str, str]]:
    """[(text, decoded copy)] of the values without the signs a code can be cut up with
    ("%69%6*e", "aW52 b2lj ZQ")."""
    out = []
    whole = "".join(v[:2000] for v in values[:40])[:8000]
    for text in dict.fromkeys([*(v[:4000] for v in values[:20]), whole]):
        short = re.sub(r"[\s*|,.()'\"~:<>\[\]{}_-]+", "", clean(text))
        if short != text and len(short) >= 8:
            out += [(short, c) for c, how in plain_copies([short]) if how == WHOLE and c != short]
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
