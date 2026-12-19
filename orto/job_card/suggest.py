"""Matching for the suggestion list under the Add boxes (see the dashboard's /suggest).

What is typed is matched without capital letters and without extra spaces: an entry that
starts with it comes first, then an entry that holds it. At most MAX_SHOWN entries come back.
Bank accounts are never matched by their first letters (see TrustedPayees.suggest).
"""

from __future__ import annotations

import unicodedata
from typing import Any, Iterable

MAX_SHOWN = 5
MAX_Q = 60
USED = "Already in the system. Remove it first to add it again."


def norm(text: Any) -> str:
    """Typed or stored text as compared: NFKC, case folded, single spaces."""
    if type(text) is not str:
        return ""
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def pick(q: Any, entries: Iterable[tuple[str, str, bool]]) -> list[dict[str, Any]]:
    """The entries (shown text, text to compare, exact?) that start with or hold what was
    typed: prefix matches first, at most MAX_SHOWN, as [{"text", "exact"}]."""
    wanted = norm(q)
    if not wanted:
        return []
    first, rest = [], []
    for shown, compared, exact in entries:
        found = norm(compared)
        if found.startswith(wanted):
            first.append({"text": shown, "exact": exact})
        elif wanted in found:
            rest.append({"text": shown, "exact": exact})
    return (first + rest)[:MAX_SHOWN]
