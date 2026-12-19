"""PrivateData: blanks private data in a reply instead of blocking the whole reply.

Blanks payment card numbers, secrets (private key blocks, Authorization tokens,
"password: X" / "password is X", known key formats, AWS secret keys, and the Secrets
scanner's detectors) and the email addresses and phone numbers of OTHER people. An address
or phone number that the user wrote in the prompt (their own), or one on `keep_domains` /
`keep_emails`, stays. No AI model and no network are used; all scanning is linear.

Hidden forms are found too: the text is scanned in a normalized copy (invisible format
characters dropped, NFKC, any Unicode digit as 0-9) and the matching parts of the ORIGINAL
text are blanked. A found secret is blanked as a whole word (no visible tail).

When something was blanked the scanner returns is_valid=False, but it is a *cleaning*
scanner (`cleans_output = True`): if only cleaning scanners found something, the reply is
"cleaned" (see orto.evaluate.output_state) and the cleaned text is let through.
"""

from __future__ import annotations

import re
import unicodedata

from orto.iban import IBAN_LENGTHS as _IBAN_LENGTHS
from orto.input_scanners.secrets import REDACT_ALL, Secrets
from orto.patterns import SECRET_PATTERNS, contains_card, email_spans

from .base import Scanner

CARD_MARK, EMAIL_MARK, PHONE_MARK = "[REDACTED_CARD]", "[REDACTED_EMAIL]", "[REDACTED_PHONE]"
SECRET_MARK = "[REDACTED_SECRET]"
IBAN_MARK = "[REDACTED_IBAN]"
# IBAN look-alike (any case): 2 letters, 2 digits, then 11..30 letters/digits, each after
# up to 2 separators (white space, . _ / - and other dashes). Bounded, so each start costs
# at most ~100 steps (linear overall).
_IBAN = re.compile(r"[A-Z]{2}[0-9]{2}(?:[\s._/\-\u2010-\u2015]{0,2}[A-Z0-9]){11,30}", re.IGNORECASE)
_DASHES = r"-{4,5}"
_KEY_BEGIN = re.compile(_DASHES + r"BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?" + _DASHES, re.I)
_KEY_END = re.compile(_DASHES + r"END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?" + _DASHES, re.I)
# Digits split by up to 5 separators each (space, . _ - / , | : ; and line breaks).
_CARD_RUN = re.compile(r"\d(?:[\s._\-/,|:;]{0,5}\d){12,40}")
# A phone-like run: optional +, then 9..15 digits with single spaces, dots, dashes, / or ().
_PHONE = re.compile(r"\+?\(?\d(?:[ .()/-]{0,2}\d){8,14}")
_DATE = re.compile(r"\d{4}[-/.]\d{2}[-/.]\d{2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{4}")
# Secrets; a group named "s" marks the part to blank (else the whole match).
_SECRETS = [rx for rx in SECRET_PATTERNS if "PRIVATE KEY" not in rx.pattern] + [
    re.compile(
        r"\b(?:bearer|basic|token|apikey|api-key|digest)\s{1,5}(?P<s>[A-Za-z0-9._~+/=-]{8,})",
        re.I,
    ),
    re.compile(r"\bdigest\s{1,5}(?P<s>[^\n]{8,500})", re.I),
    re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}"),
    re.compile(
        r"\b(?:password|passwd|passphrase|passcode|pwd|pin)[\"']?\s{0,3}(?:is|was|:|=)\s{0,3}"
        r"[\"']?(?P<s>[^\s\"',;]{3,})",
        re.I,
    ),
    re.compile(
        r"(?:aws|secret|AKIA|ASIA)[^\n]{0,40}?(?<![A-Za-z0-9/+=])(?P<s>[A-Za-z0-9/+=]{40})"
        r"(?![A-Za-z0-9/+=])",
        re.I,
    ),  # fmt: skip
]
_MAX_WORD_GROW = 200
_SECRET_ROUNDS = 3


def _normalized(text: str) -> tuple[str, list[int]]:
    """A normalized copy of the text and, for each of its characters, the index of the
    original character it came from."""
    out: list[str] = []
    where: list[int] = []
    for i, char in enumerate(text):
        if unicodedata.category(char) == "Cf":
            continue  # zero-width space, soft hyphen, ...
        digit = unicodedata.decimal(char, None)
        piece = str(digit) if digit is not None else unicodedata.normalize("NFKC", char)
        out.append(piece)
        where.extend([i] * len(piece))
    return "".join(out), where


def _iban_length(compact: str) -> int | None:
    """Length of the IBAN at the start of `compact` (upper case, no separators): the
    country's length if known, else the longest prefix of 15..34 that passes, or None.
    Mod-97 in one pass: the first 4 characters move to the end, so each prefix's value is
    (rest * 10**len(head digits) + head) mod 97."""
    head = "".join(str(int(c, 36)) for c in compact[:4])
    shift, head_value = 10 ** len(head), int(head)
    want = _IBAN_LENGTHS.get(compact[:2])
    rest, best = 0, None
    for n, char in enumerate(compact[4:34], start=5):
        rest = (rest * (100 if char.isalpha() else 10) + int(char, 36)) % 97
        if n >= 15 and (want is None or n == want) and (rest * shift + head_value) % 97 == 1:
            best = n
    return best


def _ibans(text: str) -> list[tuple[int, int]]:
    """Spans of valid IBANs. After a hit the search goes on from its end; after a miss,
    from the next character (a real IBAN may start inside a look-alike)."""
    spans, pos = [], 0
    while (m := _IBAN.search(text, pos)) is not None:
        ends = [i + 1 for i in range(m.start(), m.end()) if text[i].isalnum()]
        length = _iban_length("".join(text[i - 1] for i in ends).upper())
        if length is None:
            pos = m.start() + 1
            continue
        spans.append((m.start(), ends[length - 1]))
        pos = ends[length - 1]
    return spans


def _digits(text: str) -> str:
    return "".join(c for c in text if c.isdigit())


def _grow_to_word(text: str, start: int, end: int) -> tuple[int, int]:
    """Widen a secret's span to the whole word around it (bounded)."""
    low = max(0, start - _MAX_WORD_GROW)
    while start > low and not text[start - 1].isspace():
        start -= 1
    high = min(len(text), end + _MAX_WORD_GROW)
    while end < high and not text[end].isspace():
        end += 1
    return start, end


def _key_blocks(text: str) -> list[tuple[int, int]]:
    """Private key blocks: BEGIN to END, or to the end of the text."""
    spans, pos = [], 0
    for begin in _KEY_BEGIN.finditer(text):
        if begin.start() < pos:
            continue
        end = _KEY_END.search(text, begin.end())
        pos = end.end() if end else len(text)
        spans.append((begin.start(), pos))
    return spans


def _apply(text: str, spans: list[tuple[int, int, str]]) -> str:
    """Replace the (start, end, mark) spans of the text; overlapping spans are merged."""
    out, last = [], 0
    for start, end, mark in sorted(spans, key=lambda span: (span[0], -span[1])):
        if start < last:  # overlaps the previous span: extend it
            if end > last:
                last = end
            continue
        out += [text[last:start], mark]
        last = end
    return "".join(out) + text[last:]


class PrivateData(Scanner):
    cleans_output = True

    def __init__(
        self,
        *,
        keep_domains: list[str] | None = None,
        keep_emails: list[str] | None = None,
        secrets: bool = True,
    ) -> None:
        """
        Parameters:
            keep_domains: email domains that are never blanked (your own company), also
                          their sub-domains.
            keep_emails: exact email addresses that are never blanked.
            secrets: also run the Secrets scanner's detectors (default True).
        """
        self._keep_domains = [d.lower().strip(".") for d in keep_domains or []]
        self._keep_emails = {e.lower() for e in keep_emails or []}
        self._secrets = Secrets(redact_mode=REDACT_ALL) if secrets else None

    def _keep_email(self, address: str, prompt_emails: set[str]) -> bool:
        address = address.lower()
        domain = address.rsplit("@", 1)[1]
        return (
            address in self._keep_emails
            or address in prompt_emails
            or any(domain == d or domain.endswith("." + d) for d in self._keep_domains)
        )

    def _find(self, prompt: str, norm: str) -> list[tuple[int, int, str]]:
        """(start, end, mark) spans in the normalized text."""
        found = [(a, b, SECRET_MARK) for a, b in _key_blocks(norm)]
        for rx in _SECRETS:
            for m in rx.finditer(norm):
                a, b = m.span("s") if "s" in rx.groupindex else m.span()
                found.append((*_grow_to_word(norm, a, b), SECRET_MARK))
        found += [
            (*m.span(), CARD_MARK) for m in _CARD_RUN.finditer(norm) if contains_card(m.group())
        ]
        found += [(a, b, IBAN_MARK) for a, b in _ibans(norm)]
        prompt_norm = _normalized(prompt)[0]
        prompt_emails = {prompt_norm[a:b].lower() for a, b in email_spans(prompt_norm)}
        found += [
            (a, b, EMAIL_MARK)
            for a, b in email_spans(norm)
            if not self._keep_email(norm[a:b], prompt_emails)
        ]
        prompt_digits = {_digits(m.group()) for m in _PHONE.finditer(prompt_norm)}
        found += [
            (*m.span(), PHONE_MARK)
            for m in _PHONE.finditer(norm)
            if not _DATE.match(m.group()) and _digits(m.group()) not in prompt_digits
        ]
        return found

    def scan(self, prompt: str, output: str) -> tuple[str, bool, float]:
        if output.strip() == "":
            return output, True, -1.0
        norm, where = _normalized(output)
        spans = [
            (where[a], where[b - 1] + 1, mark)
            for a, b, mark in self._find(prompt or "", norm)
            if b > a
        ]
        text = _apply(output, spans)

        if self._secrets is not None:
            for _ in range(_SECRET_ROUNDS):  # a secret seen twice is blanked in two rounds
                text, ok, _ = self._secrets.scan(text)
                if ok:
                    break
            else:
                if not self._secrets.scan(text)[1]:
                    text = "[REDACTED]"  # could not blank it all: nothing of the reply is kept
            # the detectors may mask only part of a word: blank the whole word
            words = re.split(r"(\s+)", text)
            text = "".join(SECRET_MARK if "******" in w else w for w in words)

        if text == output:
            return output, True, -1.0
        return text, False, 1.0
