"""Phone numbers: one strict parser, shared by the agent guard and the assistant rules."""

from __future__ import annotations

import re
from typing import Any

_PHONE_CHARS = frozenset("+0123456789 -.()")
_E164 = re.compile(r"\+[1-9][0-9]{7,14}")
# A whitespace-bounded run that may be a phone number written with + and spaces/dashes.
_PHONE_SPAN = re.compile(r"(?<!\S)\+[1-9][0-9]{0,3}(?:[ -][0-9]{1,6}){1,6}(?!\S)")


def normalize_phone(value: Any) -> str | None:
    """A full phone number as '+<digits>' (E.164-like: + or 00, country code, 8 to 15
    digits), or None. Strict: only digits, one leading + , single spaces, dots or dashes
    between digits, and one (digits) group. A number written with 00 must have no
    separators at all (like 0031612345678): "0031 6 ..." is refused, because its first
    group reads like an octal internet address. Numbers without a country code: None."""
    if type(value) is not str or not 8 <= len(value) <= 32:
        return None
    text = value.strip()
    if text.startswith("00"):
        if not text.isascii() or not text.isdigit():
            return None
        text = "+" + text[2:]
    if not text.startswith("+") or "+" in text[1:] or any(c not in _PHONE_CHARS for c in text):
        return None
    if text.count("(") != text.count(")") or text.count("(") > 1:
        return None
    if "(" in text:
        a, b = text.index("("), text.index(")")
        if b < a + 2 or not text[a + 1 : b].isdigit():
            return None
        text = text[:a] + text[a + 1 : b] + text[b + 1 :]
    body = text[1:]
    if not body or body[0] not in "0123456789" or body[-1] not in "0123456789":
        return None
    if any(body[i] in " .-" and body[i + 1] in " .-" for i in range(len(body) - 1)):
        return None
    digits = "+" + "".join(c for c in body if c.isdigit())
    return digits if _E164.fullmatch(digits) else None


def phone_spans(text: str) -> list[tuple[int, int]]:
    """(start, end) of every whitespace-bounded run that is a full phone number written
    with + and only spaces or dashes (+44 20 7946 0000), checked by normalize_phone."""
    return [m.span() for m in _PHONE_SPAN.finditer(text) if normalize_phone(m.group()) is not None]
