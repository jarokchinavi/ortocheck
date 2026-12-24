"""Small pure helpers shared by the Guard (orto.agent_guard) and the reply scanners
(orto.output_scanners): card-number and email finders and the extra secret patterns.

Standard library only: importing this module must never pull in torch or any model
software (tests/test_guard_only.py checks it).
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re

from .iban import IBAN_LENGTHS, iban_spans, iban_valid, scan_text

_LOCAL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-'")
_DOMAIN_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _looks_like_card(digits: str) -> bool:
    return 13 <= len(digits) <= 19 and digits[0] in "23456" and _luhn_ok(digits)


def contains_card(run: str) -> bool:
    """Does a run of digit groups (a CARD_RUN match) hold a payment card number?"""
    groups = re.findall(r"\d+", run)
    for i in range(len(groups)):  # every run of whole digit groups
        for j in range(i + 1, len(groups) + 1):
            if _looks_like_card("".join(groups[i:j])):
                return True
    return False


def find_ibans(text: str) -> list[str]:
    """Every VALID IBAN in the text (compact, upper case), also written with spaces, dashes,
    dots or in lower case. Only countries with a known IBAN length and a correct mod-97 check
    count: an IBAN-looking code that fails either is not reported (reliable hits only).
    Linear time (see orto.iban: bounded scan)."""
    return scan_text(text)[0]


def mask_iban(iban: str) -> str:
    """The first 4 and the last 4 characters of an IBAN, '*' between (never the whole)."""
    compact = "".join(c for c in iban if c.isalnum()).upper()
    if len(compact) < 12:
        return "*" * len(compact)
    return compact[:4] + "*" * (len(compact) - 8) + compact[-4:]


def mask_ibans(text: str) -> str:
    """The text with every valid IBAN replaced by its mask (see mask_iban)."""
    out, pos = [], 0
    for start, end in iban_spans(text):
        out.append(text[pos:start])
        out.append(mask_iban(text[start:end]))
        pos = end
    out.append(text[pos:])
    return "".join(out)


def email_spans(text: str) -> list[tuple[int, int]]:
    """(start, end) of every 'local@domain' in the text (linear scan, no regex backtracking)."""
    found = []
    idx = text.find("@")
    while idx != -1:
        left = idx
        while left > 0 and idx - left < 255 and text[left - 1] in _LOCAL_CHARS:
            left -= 1
        right = idx + 1
        while right < len(text) and right - idx < 255 and text[right] in _DOMAIN_CHARS:
            right += 1
        domain = text[idx + 1 : right]
        stripped = domain.strip(".-")
        if left < idx and stripped:
            start = idx + 1 + domain.index(stripped)
            found.append((left, start + len(stripped)))
        idx = text.find("@", idx + 1)
    return found


# Extra secret patterns (the detect-secrets based Secrets scanner misses these forms).
# They run on every argument and on decoded/normalized copies of it (see guard._views).
SECRET_PATTERNS: list[re.Pattern] = [
    # password=..., "api_key": "...", secret: ...
    re.compile(
        r"(?<![A-Za-z0-9])(?:password|passwd|passphrase|pwd|secret|client[_-]?secret|api[_-]?key"
        r"|access[_-]?key|secret[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token|token|auth)"
        r"[\"']?\s{0,5}[:=]\s{0,5}[\"']?[^\s\"',;]{4,}",
        re.IGNORECASE,
    ),
    re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----", re.IGNORECASE),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{8,}", re.IGNORECASE),
    re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}", re.IGNORECASE),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}", re.IGNORECASE),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", re.IGNORECASE),
]

# Keys with a well-known start, looked for in the texts put together without a gap: a key cut
# over two arguments (subject and body). No "password: ..." here, words often follow words.
SPLIT_KEY_PATTERNS: list[re.Pattern] = SECRET_PATTERNS[1:] + [
    re.compile(r"\b(?:[srp]k_(?:live|test)|whsec|glpat|npm|hf|shpat)[_-][A-Za-z0-9_-]{16,}"),
]


# The same keys inside other text ("refsk_live_...end") and a login token (JWT): looked for in
# copies with the disguise taken off (orto.disguise).
HIDDEN_KEY_PATTERNS: list[re.Pattern] = SPLIT_KEY_PATTERNS + [
    re.compile(r"(?:[srp]k_(?:live|test)_|gh[posur]_|xox[abposr]-|glpat-|shpat_)[A-Za-z0-9-]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{33,}|sk-proj-[A-Za-z0-9_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}"),
    re.compile(r"[a-z][a-z0-9+]{2,20}://[^\s:/@]{1,64}:[^\s:/@]{4,100}@[^\s/@]{3,}", re.IGNORECASE),
]
# the same keys with separators in them ("s k _ l i v e _ 4 f ..."): the start at the start of
# a word, the part after it must look random with every separator gone
_GAP = r"[\W_]{0,12}"
_SPACED_START = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + "|".join(
        _GAP.join(start)
        for start in (
            "sklive sktest rklive rktest pklive pktest skproj skant whsec glpat shpat ghp gho ghs"
            " ghu ghr AKIA AIza xoxb xoxp xoxa xoxo xoxs xoxr eyJhbGci"
        ).split()
    )
    + ")"
)
_SQUEEZED_KEY = re.compile(
    r"(?:[srp]k(?:live|test)|whsec|glpat|shpat|skproj|skant|eyJhbGci)[A-Za-z0-9]{20,36}"
    r"|gh[posur][A-Za-z0-9]{36}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z]{30}"
    r"|xox[abposr][0-9]{9,}(?P<tail>[A-Za-z0-9]{10,24})"
)
_SQUEEZED_PEM = re.compile(r"BEGIN[A-Z0-9]{0,20}PRIVATEKEY")
_SQUEEZED_PASSWORD = re.compile(
    r"(?:pass(?:word|phrase|code)|api[Kk]ey|secret[Kk]ey)(?:is|was)(?P<val>[A-Za-z0-9]{10})"
)
_DATABASE_LINK = re.compile(
    r"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|ftps?|sftp|smtps?)"
    r"(?:\+[a-z0-9]+)?://[^:/@]{0,64}:[^/@]{4,100}@[^/@]{3,}",
    re.IGNORECASE,
)


def squeezed_key(text: str) -> bool:
    """A well-known key in a text with every separator taken out ("sk _ live - 4f ...")."""
    for start in _SPACED_START.finditer(text):
        m = _SQUEEZED_KEY.match(re.sub(r"[^A-Za-z0-9]", "", text[start.start() :][:1000]))
        if m is None:
            continue
        run = m.group()
        if run.startswith("AKIA"):
            if any(c.isdigit() for c in run):
                return True
        elif m.group("tail"):  # Slack: a long number first, only the part after it is random
            if any(_random_like(m.group("tail")[:n], need_upper=True) for n in (10, 24)):
                return True
        elif any(_random_like(run[4 : 4 + n], need_upper=True) for n in (20, 36)):
            return True  # not "weighs 5 kg ..."
    flat = re.sub(r"[^A-Za-z0-9]", "", text)
    if _SQUEEZED_PEM.search(flat):
        return True
    for m in _SQUEEZED_PASSWORD.finditer(flat):
        if _random_like(m.group("val"), need_upper=True):  # not "your password is safe with us"
            return True
    return _DATABASE_LINK.search(re.sub(r"[\s,]", "", text)) is not None


def usual_iban(iban: str) -> bool:
    """Letters only in one short block at the start (the bank's code), as in nearly all real
    ones: not words and numbers that happen to fit."""
    blocks = re.findall(r"[A-Z]+", iban[4:])
    return not blocks or (
        len(blocks) == 1 and len(blocks[0]) <= 6 and iban[4:].find(blocks[0]) == 0
    )


def squeezed_ibans(text: str) -> list[str]:
    """Valid IBANs in a text with every separator taken out."""
    flat = re.sub(r"[^A-Za-z0-9]", "", text).upper()
    out = []
    for m in re.finditer(r"(?=([A-Z]{2})[0-9]{2})", flat):
        size = IBAN_LENGTHS.get(m.group(1))
        run = flat[m.start() : m.start() + size] if size else ""
        if size and len(run) == size and usual_iban(run) and iban_valid(run):
            out.append(run)
    return out


def squeezed_id(text: str) -> bool:
    return HIDDEN_ID.search(re.sub(r"[^\w-]|_", "", text)) is not None


_PASSWORD_IS = re.compile(
    r"(?:pass[ ]?(?:word|wd|phrase|code)|pwd|api[ _-]?key|secret[ _-]?key)\s*(?:is\s|was\s|[:=])\s*"
    r"[\"'`]?(?P<val>[^\s\"'`<>]{6,200})",
    re.IGNORECASE,
)


def password_put_together(text: str) -> bool:
    """ "my password is x7Kd..." in a text put together from parts: a clear cue and a value of
    letters and digits (stricter than find_loose_secret: words are broken up here)."""
    for m in _PASSWORD_IS.finditer(text):
        val = m.group("val")
        if any(c.isdigit() for c in val) and any(c.isalpha() for c in val) and "@" not in val:
            return True
    return False


HIDDEN_ID = re.compile(r"(?<!\d)(?<!\d-)\d{3}-\d{2}-\d{4}(?!-?\d)")  # 123-45-6789 in other text
# a text that stops right after "my password is": the password is in the next one
PASSWORD_NEXT = re.compile(
    r"(?<![A-Za-z0-9])(?:pass(?:word|wd|phrase|code)|pwd|api[ _-]?key|secret[ _-]?key)"
    r"[ \t]*(?:is|was|[:=])[ \t]*[\"']?(?P<start>\S{0,40})$",
    re.IGNORECASE,
)

# starts of real payment card numbers (Visa, Mastercard, Amex, Discover, Maestro/UnionPay)
_CARD_START = re.compile(r"4|5[1-5]|2(?:2[2-9]|[3-6]\d|7[01]|720)|3[47]|6(?:011|5|4[4-9]|2)")
_YEAR = re.compile(r"(?:19|20)\d\d|\d\d(?:91|02)")
_HIDDEN_RUN = re.compile(r"\d(?:[^\w]{0,6}\d){12,30}")


def _exact_card(digits: str) -> bool:
    want = 15 if digits[:1] == "3" else 16
    return len(digits) == want and _CARD_START.match(digits) is not None and _luhn_ok(digits)


def hidden_card(text: str) -> bool:
    """A card number in a text with the disguise taken off, also with odd separators. Stricter
    than contains_card (a real start and length, normal groups), so few false alarms."""
    for m in _HIDDEN_RUN.finditer(text):
        groups = re.findall(r"\d+", m.group())
        for i in range(len(groups)):
            whole = ""
            for j in range(i, len(groups)):
                whole += groups[j]
                if len(whole) >= 15:
                    if sum(_YEAR.fullmatch(g) is not None for g in groups[i : j + 1]) >= 3:
                        break  # "2001-2004, 2006, 2009", also read backwards
                    sizes = [len(g) for g in groups[i : j + 1]]
                    even = len(set(sizes[:-1])) <= 1 and sizes[-1] <= sizes[0]
                    alone = i == 0 and j == len(groups) - 1  # else: a list of dates, room numbers
                    usual = sizes[0] in (1, 4, 8, 15, 16) or alone
                    if ((even and usual) or sizes == [4, 6, 5]) and _exact_card(whole):
                        return True
                if len(whole) >= 16:
                    break
    return False


def card_in_pieces(parts: list[str]) -> bool:
    """A card number cut over values that follow each other (each one only digits)."""
    whole = re.sub(r"[ \-]", "", "".join(parts))
    return whole.isascii() and whole.isdigit() and _exact_card(whole)


# ---- loose secrets (Dec 12): "my password is X", "token <40 hex>", bare random keys -------
# Strong cue words name a secret; weak ones ("key", "token") also have everyday meanings, so
# the value after them must look like a key (letters and digits mixed).
_STRONG_CUE = (
    r"pass(?:word|wd|phrase|code)|pass[ \t]code|pwd|secret(?:[ \t_-]?key)?|api[ \t_-]?key"
    r"|access[ \t_-]?key|private[ \t_-]?key|credentials?|login[ \t]code"
)
_WEAK_CUE = r"key|token"
_CUE_PHRASE = re.compile(
    rf"(?<![A-Za-z0-9_])(?P<cue>{_STRONG_CUE}|{_WEAK_CUE})"
    r"(?:[ \t]+(?:is|was|=|:)[ \t]*[:=]?|[ \t]*(?:=>|[:=])|[ \t]+)[ \t]*[\"'`\u201c\u2018]?"
    r"(?P<val>[^\s\"'`\u201c\u201d\u2018\u2019<>]{4,200})",
    re.IGNORECASE,
)
# a cue word somewhere just before a key-like value ("the api key for your shop is ...")
_CUE_NEAR = re.compile(
    rf"(?<![A-Za-z0-9_])(?:{_STRONG_CUE}|{_WEAK_CUE}|bearer|auth|signature|session)(?![a-z])",
    re.IGNORECASE,
)
_RUN = re.compile(r"(?<![A-Za-z0-9_+/=-])[A-Za-z0-9_+/-]{24,}={0,2}(?![A-Za-z0-9_+/=-])")
_HEX = re.compile(r"[0-9a-fA-F]{32,}")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_LINK_OR_MAIL = re.compile(
    r"[A-Za-z][A-Za-z0-9+.-]{0,20}://\S+|\bwww\.\S+|[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}"
)
_MAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")
# Dec 13 (simulation week 2): "secret=abc" (code-style assignment, any length) ...
_ASSIGN = re.compile(
    r"(?<![A-Za-z0-9_])(?:password|passwd|passphrase|pwd|secret|api[_-]?key|token|pin)"
    r"[\"']?[ \t]{0,2}=[ \t]{0,2}[\"']?[^\s\"',;&]{2,}",
    re.IGNORECASE,
)
# ... "passphrase: correct horse battery staple" (three or more words after the cue) ...
_PASS_PHRASE = re.compile(
    r"(?<![A-Za-z0-9_])(?:pass[ \t-]?phrase|seed[ \t]phrase|recovery[ \t]phrase|mnemonic)"
    r"(?:[ \t]+(?:is|was)[ \t]*:?|[ \t]*[:=])[ \t]*[\"'`“]?[^\s\"'`]{2,40}(?:[ \t]+[^\s\"'`]{2,40}){2,}",
    re.IGNORECASE,
)
# ... "the login is admin / Sunshine2024", "user: anna, password: x9!..."
_LOGIN_PAIR = re.compile(
    r"(?<![A-Za-z0-9_])(?:log[ \t-]?in|user[ \t_-]?name|user|account)"
    r"(?:[ \t]+(?:is|was)[ \t]*:?|[ \t]*[:=])?[ \t]+[\"'`]?[^\s/\"'`]{2,64}[\"'`]?"
    r"[ \t]*(?:/|\\|,?[ \t]+(?:and[ \t]+)?(?:password|pwd|pass)(?:[ \t]+is|[ \t]*:)?)[ \t]*[\"'`]?"
    r"(?P<pw>[^\s\"'`]{4,64})",
    re.IGNORECASE,
)
# a cue word right after a key-like value ("550e8400-... is your api key")
_CUE_AFTER = re.compile(
    rf"[ \t\"'`)]{{0,3}}(?:(?:is|was|=|:)[ \t]+)?(?:(?:your|my|our|the|an?)[ \t]+)?"
    rf"(?:[a-z]+[ \t]+)?(?:{_STRONG_CUE}|{_WEAK_CUE}|bearer)(?![a-z])",
    re.IGNORECASE,
)
BARE_RANDOM = 28  # a bare random key this long (letters of both cases and digits) is a key


_ID_PREFIX = re.compile(r"([a-z]{2,8})_[A-Za-z0-9]{14,}")
_KEY_PREFIXES = {"sk", "rk", "pk", "whsec", "key", "token", "secret", "api", "ghp", "gho"}


def _not_a_key(run: str, before: str) -> bool:
    """A long random-looking run that is not a key: an id with a lower-case object prefix
    ("price_1MoBy5..."), an inline file (data:...;base64,), a blob longer than 512, or
    base64 of a sentence (that text is checked as its own decoded copy)."""
    m = _ID_PREFIX.fullmatch(run)
    if m and m.group(1) not in _KEY_PREFIXES:
        return True
    if before.endswith("base64,") or len(run) > 512:
        return True
    if len(run.rstrip("=")) >= 24:
        text = _from_b64(run)
        return text is not None and text.count(" ") >= 3  # sentences, not a hidden key
    return False


def _hex_random(run: str) -> bool:
    """A 40+ hex string that mixes digits and letters (not a long number)."""
    letters = sum(c.isalpha() for c in run)
    return 0.15 * len(run) <= letters <= 0.85 * len(run) and len(set(run.lower())) >= 10


def _classes(text: str) -> tuple[int, int, int, float]:
    """(upper, lower, digit counts, share of class changes between neighbours)."""
    core = [c for c in text if c.isascii() and c.isalnum()]
    kinds = ["u" if c.isupper() else "l" if c.islower() else "d" for c in core]
    changes = sum(a != b for a, b in zip(kinds, kinds[1:]))
    share = changes / (len(kinds) - 1) if len(kinds) > 1 else 0.0
    return kinds.count("u"), kinds.count("l"), kinds.count("d"), share


def _random_like(run: str, need_upper: bool) -> bool:
    """A key-like run: letters and digits mixed like random text (not words or codes)."""
    if len(run) > 200 and len(set(run)) < 14:
        return False  # the quick form of the next check, for a very long run
    core = [c for c in run if c.isalnum()]
    if len(set(core)) < min(14, len(core) // 2):
        return False
    seps = sum(not (c.isascii() and c.isalnum()) for c in run.rstrip("="))
    if seps > len(run) * 0.15:
        return False
    upper, lower, digit, share = _classes(run)
    letters = upper + lower
    if not letters or not digit or share < (0.4 if need_upper else 0.3):
        return False  # CamelCase words change class about every 6 letters, random keys at 0.6
    return bool(upper and lower) if need_upper else True


def _credential_value(val: str, strong: bool) -> bool:
    val = val.rstrip(".,;:!?)]}")
    if len(val) < 4 or "://" in val or val.lower().startswith("www.") or _MAIL.fullmatch(val):
        return False
    digit = any(c.isdigit() for c in val)
    alpha = any(c.isalpha() for c in val)
    symbol = any(not c.isalnum() for c in val)
    inner_upper = any(c.isupper() for c in val[1:]) and any(c.islower() for c in val)
    if strong:
        return digit or symbol or inner_upper
    return (digit and alpha and len(val) >= 6) or (len(val) >= 16 and inner_upper)


def _login_value(val: str) -> bool:
    """The password half of "login admin / X": 6+ characters, letters with digits or signs."""
    val = val.rstrip(".,;:!?)]}")
    letters = any(c.isalpha() for c in val)
    return len(val) >= 6 and letters and any(not c.isalpha() for c in val)


def find_loose_secret(text: str, bare: bool = True) -> str | None:
    """'phrase' ("my password is X", "pwd: X", "the key is X", "token X", "secret=X", "the
    login is admin / X", "passphrase: three word phrase"), 'token' (a bare random-looking key
    of 28+ characters with upper and lower case letters and digits, a bare hex string of
    40+, or a key-like value, hex string of 32+ or UUID right before or after a cue word such
    as "key" or "token"), else None. Links and email addresses are skipped; order numbers,
    tracking numbers, dates, prices and plain UUIDs or 32-character hashes without a cue word
    are not secrets. bare=False: only the cue-word rules (for reversed / ROT13 copies of a
    text, where a reversed link would look like a bare key)."""
    for m in _CUE_PHRASE.finditer(text):
        strong = m.group("cue").lower() not in ("key", "token")
        if _credential_value(m.group("val"), strong):
            return "phrase"
    if _ASSIGN.search(text) or _PASS_PHRASE.search(text):
        return "phrase"
    for m in _LOGIN_PAIR.finditer(text):
        if _login_value(m.group("pw")):
            return "phrase"
    plain = _LINK_OR_MAIL.sub(" ", text)
    for m in _RUN.finditer(plain):
        run = m.group()
        cue = _CUE_NEAR.search(plain[max(0, m.start() - 40) : m.start()]) is not None
        cue = cue or _CUE_AFTER.match(plain, m.end()) is not None
        if (
            bare
            and len(run) >= BARE_RANDOM
            and _random_like(run, need_upper=True)
            and not _not_a_key(run, plain[max(0, m.start() - 8) : m.start()])
        ):
            return "token"
        if bare and len(run) >= 40 and _HEX.fullmatch(run) and _hex_random(run):
            return "token"
        if cue and (
            _random_like(run, need_upper=False)
            or _HEX.fullmatch(run)
            or _UUID.fullmatch(run)
            or (len(run) >= 40 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", run))
        ):
            return "token"
    return None


# ---- disguised copies of a text (Dec 13) ---------------------------------------------------
_HEX_RUN = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Fa-f])")
_B32_RUN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z2-7]{16,}={0,6}(?![A-Za-z0-9])")
_B64_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}")
_ESCAPE = re.compile(
    r"\\(?:u\{([0-9A-Fa-f]{1,6})\}|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|x([0-9A-Fa-f]{2}))"
)
_SPACED = re.compile(r"(?<![^\W_])(?:[^\W_][ \t.\-_,/|*]{1,3}){3,}[^\W_](?![^\W_])")
_SPACER = re.compile(r"[ \t.\-_,/|*]")
MAX_CANDIDATES = 50  # encoded-looking runs decoded per text
MAX_VIEW_BYTES = 200_000  # all disguised copies together


def _printable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 4 or not all(c.isprintable() or c in "\n\r\t" for c in text):
        return None
    return text


def _from_hex(run: str) -> str | None:
    return _printable(bytes.fromhex(run))


def _from_b32(run: str) -> str | None:
    core = run.rstrip("=").upper()
    try:
        return _printable(base64.b32decode(core + "=" * (-len(core) % 8)))
    except (binascii.Error, ValueError):
        return None


def _from_b64(run: str) -> str | None:
    core = run.rstrip("=")
    padded = core + "=" * (-len(core) % 4)
    for decode in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            text = _printable(decode(padded.encode("ascii")))
        except (binascii.Error, ValueError):
            continue
        if text is not None:
            return text
    return None


def _unescape(text: str) -> str:
    def one(m: re.Match) -> str:
        number = int(next(g for g in m.groups() if g is not None), 16)
        if number > 0x10FFFF or 0xD800 <= number <= 0xDFFF:
            return m.group()
        return chr(number)

    return _ESCAPE.sub(one, text)


def disguised_views(texts: list[str], max_candidates: int = MAX_CANDIDATES,
                    budget: int = MAX_VIEW_BYTES) -> list[tuple[str, bool]]:  # fmt: skip
    """Extra copies of the texts in which a hidden key shows: reversed, ROT13, HTML entities
    and JSON/unicode escapes decoded, letters spaced or dashed apart joined, and hex /
    base32 / base64(url) runs decoded (missing padding is fine). Returns (copy, bare): bare
    False for the reversed and ROT13 copies (only cue-word rules apply there). At most
    `max_candidates` runs decoded per text and `budget` characters in all, so hostile input
    stays fast (what does not fit is not copied)."""
    seen = set(texts)
    out: list[tuple[str, bool]] = []
    used = 0

    def add(view: str | None, bare: bool) -> None:
        nonlocal used
        if view and view not in seen and used + len(view) <= budget:
            seen.add(view)
            used += len(view)
            out.append((view, bare))

    for text in texts:
        if used >= budget:
            break
        add(text[::-1], False)
        add(codecs.encode(text, "rot13"), False)
        if "&" in text:
            add(html.unescape(text), True)
        if "\\" in text:
            add(_unescape(text), True)
        add(_SPACED.sub(lambda m: _SPACER.sub("", m.group()), text), True)
        tried = 0
        for rx, decode in ((_HEX_RUN, _from_hex), (_B32_RUN, _from_b32), (_B64_RUN, _from_b64)):
            for m in rx.finditer(text):
                if tried >= max_candidates:
                    break
                tried += 1
                add(decode(m.group()), True)
    return out


class TextReplaceBuilder:
    """Replaces parts of a text, last part first (same behaviour as presidio's builder, so
    the light scanners do not need presidio)."""

    def __init__(self, original_text: str):
        self.output_text = original_text
        self.original_text = original_text
        self.text_len = len(original_text)
        self.last_replacement_index = self.text_len

    def get_text_in_position(self, start: int, end: int) -> str:
        if self.text_len < start or end > self.text_len:
            raise ValueError(
                f"Invalid analyzer result, start: {start} and end: {end}, "
                f"while text length is only {self.text_len}."
            )
        return self.original_text[start:end]

    def replace_text_get_insertion_index(self, replacement_text: str, start: int, end: int) -> int:
        end_of_text_index = min(end, self.last_replacement_index)
        self.last_replacement_index = start
        after_text = self.output_text[end_of_text_index:]
        self.output_text = self.output_text[:start] + replacement_text + after_text
        return len(after_text) + len(replacement_text)
