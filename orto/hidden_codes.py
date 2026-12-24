"""Finds text written in a code (base64, base32, base85, hex, zeros and ones, character
numbers), also when the code itself is disguised: cut up by any signs, turned round, other
letters in between, other capitals, number words, or a second code.

orto.disguise takes disguises off one by one and needs to see where a code begins and ends.
Here all signs are thrown away first and the rest is read from every possible starting point,
so it does not matter how a code was cut. Reading normal text this way gives noise; only the
readable bits of it come back, for a caller that looks for something exact in them.

Standard library only (see orto.patterns).
"""

from __future__ import annotations

import base64
import codecs
import html
import itertools
import re
from collections import Counter
from functools import lru_cache

from orto.disguise import _ENDINGS, _TAG, _WORDS, _escapes, clean, runs

MOST = 60_000  # characters looked at
SPLIT = "\n\n\n\n"  # between readable bits
_BITS = re.compile(
    rb"(?:[\t\n\r\x20-\x7e]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|\xf0[\x90-\xbf][\x80-\xbf]{2}){4,}"
)
_SIGNS = re.compile(r"[\W_]+")
_NUMBER = re.compile(
    "|".join(sorted({w for w in _WORDS if w.isascii()}, key=len, reverse=True)), re.I
)
_ZERO_ONE = str.maketrans("OoIl", "0011")
_85 = {
    c: n
    for n, c in enumerate(
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"
    )
}
_BARE = re.compile(r"[0-9A-Za-z!#$%&()*+;<=>?@^_`{|}~=-]{5,12}")  # looks like base85
_NOT_85 = re.compile(r"[^0-9A-Za-z!#$%&()*+;<=>?@^_`{|}~-]+")
_HEX_RUN = re.compile(r"[0-9a-f]{8,}")
_BIN_RUN = re.compile(r"[01]{24,}")
_DEC_RUN = re.compile(r"[0-9]{8,}")
_DEC = re.compile(r"1[0-9]{2}|[2-9][0-9]")


def _bits(raw: bytes) -> str:
    return SPLIT.join(clean(m.decode("utf-8", "ignore")) for m in _BITS.findall(raw))


def _base85(text: str, start: int) -> bytes:
    out = bytearray()
    text += "~" * (4 if (len(text) - start) % 5 else 0)  # the last group may be shorter
    values = [_85[c] for c in text[start:]]
    for a, b, c, d, e in zip(*[iter(values)] * 5, strict=False):
        number = (((a * 85 + b) * 85 + c) * 85 + d) * 85 + e
        out += number.to_bytes(4, "big") if number < 1 << 32 else b"\0\0\0\0"
    return bytes(out)


def _uncut_85(text: str, short: int = 400) -> list[str]:
    """The text without the signs it is cut up with. Base85 uses most signs itself, so: only
    signs that come back again and again, one sort at a time."""
    ways = [text]
    again = Counter(re.findall(r"\s*[^\w\s]{1,3}\s*|_", text)).most_common(5)
    ways += [text.replace(sign, "") for sign, count in again if count > 1 or len(sign) > 2]
    ways += [text.replace(")(", ""), re.sub(r"[\"']\s*\+\s*[\"']", "", text)]
    signs = [s for s, _ in Counter(re.findall(r"[^\w\s]|_", text)).most_common(8)]
    ways += [text.replace(sign, "") for sign in signs[:4]]
    if len(text) <= short:  # short: any two signs
        pairs = [*signs, *map("".join, itertools.combinations(signs, 2))]
        ways += [text.translate(dict.fromkeys(map(ord, some))) for some in pairs]
    return list(dict.fromkeys(_NOT_85.sub("", way) for way in ways))


def _decoded(text: str, short: int = 400) -> list[str]:
    """The readable bits of the text in every code, from every starting point."""
    out = []
    tight = _SIGNS.sub("", text)
    if len(tight) >= 5:
        plus = re.sub(r"[^A-Za-z0-9+/]+", "", text.replace("-", "+").replace("_", "/"))
        for run in {tight, plus}:
            run = "".join(c for c in run if c.isascii())
            for way in {run, run.swapcase(), run.replace("O", "0")}:
                for start in range(4):
                    part = way[start:]
                    out.append(base64.b64decode(part + "A" * (-len(part) % 4)))
        run = re.sub(r"[^A-Z2-7]+", "", tight.upper())
        for start in range(8):
            part = run[start:]
            out.append(base64.b32decode(part + "A" * (-len(part) % 8)))
    if len(text) >= 5:
        for way in _uncut_85(text, short):
            for case in (way, way.swapcase()):
                out += [_base85(case, start) for start in range(5)]
    numbers = _numbers(text, tight)
    return [bits for bits in map(_bits, dict.fromkeys(out)) if bits] + numbers


def _alone(values: list[str]) -> list[str]:
    """Code words on their own: what is stuck to the end of a code changes its end."""
    out = []
    for value in values[:300]:
        for word in re.split(r"[\s\"',.\[\]/:\\]+", value)[:400]:
            if 5 <= len(word) <= 200 and not word.isalpha():
                plain = _SIGNS.sub("", word)
                if plain.isascii():
                    for way in {plain, plain.swapcase()}:
                        raw = base64.b64decode(way + "A" * (-len(way) % 4))
                        out.append(_bits(raw[: len(way) * 3 // 4]))
                    if re.fullmatch("[A-Za-z2-7]{8,}", plain):
                        raw = base64.b32decode(plain.upper() + "A" * (-len(plain) % 8))
                        out.append(_bits(raw[: len(plain) * 5 // 8]))
                ways = _uncut_85(word, 0)[:4]
                for size in range(2, 7):  # cut by a sign that the code has as well
                    signs = set(word[size :: size + 1])
                    if len(signs) == 1 and not signs.pop().isalnum():
                        ways.append(
                            "".join(c for i, c in enumerate(word) if i % (size + 1) != size)
                        )
                for way in ways:
                    code = _NOT_85.sub("", way)
                    out.append(_bits(_base85(code, 0)[: len(code) * 4 // 5]))
    return [bits for bits in dict.fromkeys(out) if bits]


def _numbers(text: str, tight: str) -> list[str]:
    """The readable bits of the text in the codes that have only numbers."""
    out = []
    low = tight.translate(_ZERO_ONE).lower()
    if sum(c.isdigit() for c in low) >= 6:
        # (the "x" of \x69 and the "u00" of \u0069 are signs too)
        for way in {low, low.replace("x", ""), low.replace("u00", "")}:
            for run in _HEX_RUN.findall(way):
                out += [bytes.fromhex(run[s : s + (len(run) - s) // 2 * 2]) for s in (0, 1)]
                for start in range(4) if len(run) >= 16 else ():  # four digits a character
                    wide = bytes.fromhex(run[start : start + (len(run) - start) // 4 * 4])
                    out.append(clean(wide.decode("utf-16-be", "ignore")).encode("utf-8", "ignore"))
            for run in _DEC_RUN.findall(way):
                for start in range(3):
                    letters = "".join(chr(int(n)) for n in _DEC.findall(run[start:]))
                    out.append(clean(letters).encode())
        for run in _BIN_RUN.findall(low):
            for start in range(8):
                part = run[start:]
                part = part[: len(part) // 8 * 8]
                if part:
                    out.append(int(part, 2).to_bytes(len(part) // 8, "big"))
        groups = re.findall(r"(?<![01])[01]{8,16}(?![01])", text.translate(_ZERO_ONE))
        # (special characters have more than eight)
        for numbers, base in (
            (groups, 2),
            (re.findall(r"(?<!\d)[0-9]{1,6}(?!\d)", text), 10),
            (re.findall(r"(?:%|\\+[xuU]|0x|&#x|[Uu]\+)([0-9A-Fa-f]{2,6})", text), 16),
            (re.findall(r"%([0-9A-Fa-f]{2,5})", re.sub(r"[^\w%]+|_", "", text)), 16),
        ):
            if len(numbers) >= 4:
                letters = "".join(chr(n) for n in (int(n, base) for n in numbers) if n < 0x110000)
                out.append(clean(letters).encode("utf-8", "ignore"))
    return [bits for bits in map(_bits, dict.fromkeys(out)) if bits]


def joined(text: str) -> str:
    """Without the line ends in a readable bit (the bits themselves stay apart)."""
    return re.sub(r"(?<!\n)\n{1,2}(?!\n)", "", text)


def turned(text: str) -> list[str]:
    """The text the other way round, in ROT13, with number words as digits, and without a
    letter that stands between all others."""
    out = [text[::-1], codecs.encode(text, "rot13")]
    if "\\" in text:
        out.append(clean(_escapes(text)))
    if "&" in text:
        out.append(clean(html.unescape(text)))
    if "<" in text:
        out.append(_TAG.sub("", text))
        out.append(re.sub(r"<[\W_]*b[\W_]*>|<[\W_]*![\W_]*>", "", text, flags=re.I))
    tight = _SIGNS.sub("", text)
    if len(_NUMBER.findall(tight)) >= (1 if len(tight) <= 300 else 2):
        ways = (tight, re.sub(r"\s+", "", text))
        out += [_NUMBER.sub(lambda m: _WORDS[m.group().lower()], way) for way in ways]
    between = {m[1] for m in re.finditer(r"([^\W_])(?:[^\W_]\1){3}", tight)}
    for letter, count in Counter(tight).most_common(60):
        if letter not in between and count * 8 < len(tight):
            continue
        row = rf"(?:[^{letter}]{{1,3}}{letter}{{1,2}}){{{3 if len(tight) < 40 else 5}}}"
        if count >= 3 and (re.search(row, text) or re.search(row, tight)):
            out.append(text.replace(letter, ""))
            out.append(re.sub(rf"([^\W_]){letter}", r"\1", tight))  # (it can be in the code too)
    return [t for t in dict.fromkeys(out) if t != text]


_ADDRESS = re.compile(r"[a-z0-9_.+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.([a-z]{2,24})")
_ADDRESS_LETTERS = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789@._+-")


@lru_cache(20_000)
def _any_case(group: str) -> tuple[str, ...]:
    """What a group of a base64 (4) or base85 (5) code can say when its capitals are lost;
    only what fits in an email address."""
    out = set()
    short = len(group.rstrip("\0"))
    ways = [{c, c.upper()} for c in group.rstrip("\0")]
    for way in itertools.product(*ways):
        code = "".join(way)
        if len(group) == 4:
            raw = base64.b64decode(code + "A" * (4 - short))[: max(1, short - 1)]
        else:
            raw = _base85(code + "~" * (5 - short), 0)[: max(1, short - 1)]
        if all(b in _ADDRESS_LETTERS for b in raw):
            out.add(raw.decode())
    return tuple(out)


def _flat_addresses(text: str) -> set[str]:
    found = set()
    plain = re.sub(r"[^A-Za-z0-9+/]+", "", text)
    codes = [(4, "".join(c for c in plain if c.isascii()).lower())]
    codes += [(5, way.lower()) for way in _uncut_85(text)]
    for size, code in codes:
        for start in range(size):
            row: list[tuple[str, ...]] = []
            for i in range(start, len(code) + size, size):
                can = _any_case(code[i : i + size].ljust(size, "\0")) if len(code) > i + 1 else ()
                if can:
                    row.append(can)
                    continue
                if len(row) > 1 and any("@" in c for some in row for c in some):
                    for j, some in enumerate(row):
                        for at in (c for c in some if c.count("@") == 1):
                            left = "".join(
                                min(c.replace("@", "") for c in g) for g in row[max(0, j - 5) : j]
                            )
                            right = [
                                [c for c in g if "@" not in c] or [""] for g in row[j + 1 : j + 8]
                            ]
                            for parts in itertools.islice(itertools.product(*right), 5000):
                                for m in _ADDRESS.finditer(left + at + "".join(parts)):
                                    if m[1] in _ENDINGS:
                                        found.add(m.group())
                row = []
    return found


def flat_addresses(values: list[str]) -> set[str]:
    """Email addresses in a base64 or base85 code whose capitals were all made small: such a
    code can be read in more ways than one, so what comes back is one of the ways."""
    values = [clean(v) for v in values]
    found = _flat_addresses("".join(values)[:MOST])
    for word in {w for v in values for w in re.split(r"[\s\"',.]+", v) if 8 <= len(w) <= 200}:
        if not word.isalpha() or word.islower() and len(word) > 14:
            found |= _flat_addresses(word)
    return found


def turned_twice(values: list[str]) -> list[str]:
    """Every short row of values that follow each other, turned() once and twice."""
    out: list[str] = []
    for run in [*(v for v in values if len(v) <= 200), *runs(values)]:
        if len(run) <= 200:
            once = turned(clean(run))
            out += once
            for one in once:
                out += turned(one)
    return list(dict.fromkeys(out))


def _like_code(bit: str) -> bool:
    """Could be a code itself: normal text read as a code gives shorter bits full of signs."""
    signs = len(re.findall(r"[^A-Za-z0-9+/=\s]", bit))
    return len(bit) >= (6 if not signs else 10) or bool(re.search("[A-Za-z0-9]{8}", bit))


def hidden_texts(values: list[str]) -> tuple[list[str], list[str]]:
    """(texts that were in a code, texts that were only turned round and so on)."""
    raw = codecs.encode("".join(values)[:MOST], "rot13")  # (look-alike letters stay as they are)
    values = [v for v in (clean(v) for v in values) if v]
    whole = "".join(values)
    if len(whole) > MOST:
        whole = whole[: MOST // 2] + SPLIT + whole[-MOST // 2 :]
    bases = [whole]
    if 1 < len(values) <= 12:
        bases.append("".join(values[::-1]))
    round_1 = list(dict.fromkeys(t for base in bases for t in turned(base)))
    if not raw.isascii():
        round_1.append(clean(raw))
    round_2 = list(dict.fromkeys(t for one in round_1 for t in turned(one)))
    rows = [row for row in runs(values) if len(row) <= 120 and not re.search(r"\s", row)]
    coded, sure = _alone([*values, *rows]), []
    for text in [*bases, *round_1]:
        coded += _decoded(text)
        sure += _numbers(text, _SIGNS.sub("", text))  # (normal text is never read as numbers)
    sure += [bits for bits in coded[:400] if SPLIT not in bits and _BARE.fullmatch(bits)]
    short = {bit for text in sure for bit in text.split(SPLIT) if len(bit) >= 5}
    coded = list(dict.fromkeys(coded))
    look, seen = coded, set()
    for _ in range(2):  # a code in a code (in a code)
        inner = [
            b
            for b in dict.fromkeys(b for c in look for b in c.split(SPLIT))
            if b in short or _like_code(b)
        ]
        inner = [b for b in inner if b not in seen]
        seen.update(inner)
        if len(inner) > 150:  # the rest at once
            inner = [*inner[:150], SPLIT.join(inner[150:])]
        look = []
        for bit in inner:
            for way in [bit, *turned(bit)]:
                look += [way, *_decoded(way, 100)]
        look = list(dict.fromkeys(look))
        coded += look
    return coded, [*round_1, *round_2]
