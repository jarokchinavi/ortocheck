"""Link check (D6b-2): every link in an action's arguments is checked before it goes out.

Finds links anywhere in the argument texts (email bodies, http URLs, chat or text messages,
nested JSON), also when written without http://, with odd Unicode (full-width letters,
hidden zero-width characters, ideographic dots), percent-encoding, HTML entities, JSON
escapes, punycode (xn--), user@host tricks, backslashes, and every IP form (dotted,
decimal, hex, octal, IPv6), plus javascript:, vbscript:, data: and file: addresses.

Each link gets one verdict:
  "block"  clear danger (a plain reason says which), e.g. a look-alike of a well-known or
           allowed website name, a link shortener, a website on the bad-domain list;
  "wait"   unsure: a person should check it (e.g. a website name one letter away from a
           known one, a punycode name, an odd port).
A link with nothing odd about it gets no verdict.

No outside service and no network: the bad-domain list is a local text file shipped with
Orto (`bad_domains.txt`, made-up example entries) plus your own files (policy key
`bad_domain_files`). Look-alikes are checked against the allowed domains (assistant rules or
policy) and a small built-in list of well-known brands. All scanning is linear in the input
size (bounded regexes only). Findings hold the link text only in memory: the logbook gets a
keyed hash of it, never the link itself.
"""

from __future__ import annotations

import html
import ipaddress
import json
import os
import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Iterable
from urllib.parse import unquote

from orto.disguise import clean
from orto.iban import drop_invisible

SHIPPED_BAD_DOMAINS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bad_domains.txt")
MAX_BAD_DOMAINS = 1_000_000
MAX_TEXT = 512 * 1024  # more text than this is not scanned: blocked as too large (fail closed)
_MAX_JSON_DEPTH = 10
_MAX_JSON_TEXTS = 64

# ---- plain reasons (without "Blocked: " / "Waiting for a person: " / trial prefixes) ----------
LINK_REASONS: dict[str, str] = {
    "link_script": "a link runs code when clicked (javascript: or vbscript:).",
    "link_data": "a link holds a hidden page (data:) instead of a website address.",
    "link_file": "a link points to a file on a computer (file:), not to a website.",
    "link_userinfo": "a link hides its real website behind a name and @ (like good.com@bad.com).",
    "link_ip": "a link uses a bare number address (IP) instead of a website name.",
    "link_lookalike": "a link uses a look-alike of a well-known or trusted website name (it looks like a real site but is not).",
    "link_mixed_script": "a link mixes letters from different alphabets, a look-alike trick.",
    "link_pretends": "a link puts a well-known or allowed website name in front of a different website.",
    "link_shortener": "a link uses a link shortener, which hides where it really goes.",
    "link_bad_domain": "a link goes to a website on the bad-domain list.",
    "link_disguised": "a link is written with hidden or disguised characters.",
    "link_odd": "a link is written in an unusual way (backslashes, an encoded or broken website name).",
    "link_text_mismatch": "a link shows one website but goes to another.",
    "link_too_large": "the text is too large to check its links.",
    # "only my links" (assistant rules line): a person may allow it once or trust the website
    "link_not_trusted": "a link goes to a website that is not on this business's trusted list.",
    "link_site_blocked": "a link goes to a website on this business's blocked list.",
    # unsure: a person should check
    "link_unsure_similar": "a link looks similar to a well-known or allowed website name, so a person must check it.",
    "link_unsure_close": "a link looks similar to a well-known or allowed website name, so a person must check it.",
    "link_unsure_idn": "a link uses an international (punycode) website name, so a person must check it.",
    "link_unsure_ip": "a text holds a bare number address (IP), so a person must check it.",
    "link_unsure_odd": "a link has an unusual port, website ending or length, so a person must check it.",
}  # fmt: skip

# ---- small built-in lists -------------------------------------------------------------------
# Well-known brands often copied by phishing: label -> its real registrable domains.
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me"),
    "apple": ("apple.com",),
    "icloud": ("icloud.com",),
    "google": ("google.com",),
    "gmail": ("gmail.com",),
    "youtube": ("youtube.com", "youtu.be"),
    "microsoft": ("microsoft.com",),
    "outlook": ("outlook.com",),
    "office": ("office.com",),
    "amazon": ("amazon.com",),
    "facebook": ("facebook.com",),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "netflix": ("netflix.com",),
    "linkedin": ("linkedin.com",),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "github": ("github.com",),
    "stripe": ("stripe.com",),
    "ebay": ("ebay.com",),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "bankofamerica": ("bankofamerica.com",),
    "fedex": ("fedex.com",),
    "booking": ("booking.com",),
    "airbnb": ("airbnb.com",),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "revolut": ("revolut.com",),
    "adobe": ("adobe.com",),
    "twitter": ("twitter.com",),
    "telegram": ("telegram.org",),
    "spotify": ("spotify.com",),
    "walmart": ("walmart.com",),
}
SHORTENERS = frozenset({
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "bl.ink", "s.id", "t.ly",
    "v.gd", "lnkd.in", "adf.ly", "bit.do", "cutt.us", "soo.gd", "clck.ru", "shorte.st",
    "tiny.one", "short.io", "rotf.lol", "qrco.de", "urlz.fr", "2.gy",
})  # fmt: skip
# Website endings that count as a link even without http:// or www. (common ones only, so
# file names such as "notes.md", "run.sh" or "app.py" are not read as links)
STRONG_TLDS = frozenset(
    """
com net org info biz io co app dev ai me us uk de nl fr es it eu ca au nz ie be at ch se no
dk fi pt ru cn jp kr in br mx ar za tv xyz top online site shop store blog tech cloud page
link click live news email support login help gov edu mil int ly gl gd cc ws su ua cz hu ro
gr tr il sg hk tw my id ph th vn pro mobi lu li is ee lv lt sk si hr bg rs""".split()
)
# "only my links": these "wait" findings are look-alike tricks, so they block, no choice
ONLY_MINE_DANGER = frozenset({"link_unsure_similar", "link_unsure_idn"})
# Endings that look like file types: a link with one of them waits for a person.
RISKY_TLDS = frozenset({"zip", "mov"})
# Page and file names in a link's path ("/en/tracking.html?AWB=1"): not website names.
FILE_ENDINGS = frozenset(
    "html htm shtml php asp aspx jsp cgi pdf xml json txt css js png jpg jpeg gif svg doc docx "
    "xls xlsx csv".split()
)
_COMMON_GTLDS = frozenset({"com", "net", "org", "edu", "gov"})
_SECOND_LEVEL = frozenset({"co", "com", "net", "org", "gov", "ac", "or", "ne", "go", "edu"})
PHISHING_WORDS = (
    "login", "logon", "signin", "sign-in", "secure", "verify", "verification", "account",
    "update", "support", "billing", "wallet", "password", "auth", "confirm", "unlock",
    "recovery", "suspend", "alert", "service", "helpdesk", "invoice", "refund", "bonus",
)  # fmt: skip

# Look-alike letters folded to the Latin letter they copy (skeleton), then digits/pairs.
_CONFUSABLE = str.maketrans({
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "к": "k", "м": "m", "н": "h",
    "в": "b", "т": "t", "г": "r", "п": "n", "ь": "b", "ꙇ": "i",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "ι": "i", "ϲ": "c", "ν": "v", "κ": "k", "υ": "u", "ε": "e",
    "τ": "t", "χ": "x", "β": "b", "γ": "y", "ω": "w",
    # Latin look-alikes
    "ı": "i", "ɩ": "i", "ɑ": "a", "ɡ": "g", "ʟ": "l", "ǀ": "l", "ⅼ": "l", "ℓ": "l",
})  # fmt: skip
_DIGIT_LIKE = str.maketrans("01345", "oleas")
_CONFUSABLE_SCRIPTS = frozenset({"LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"})
_CJK_SCRIPTS = frozenset({"CJK", "HIRAGANA", "KATAKANA", "HANGUL"})
_ODD_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})

# ---- regexes (all bounded) -------------------------------------------------------------------
_SCRIPT = re.compile(
    r"(?i)(?:(?<![a-z0-9+.\-])(?:java|vb|live)script:(?=[^\s])"
    r"|[=\"'(]\s{0,5}(?:java|vb|live)script:)"
)
_DATA = re.compile(
    r"(?i)(?<![a-z0-9+.\-])data:\s{0,5}(?:[a-z0-9.+\-]{1,40}/[a-z0-9.+*\-]{1,80}\s{0,3}[;,]|[;,])"
)
_FILE = re.compile(r"(?i)(?<![a-z0-9+.\-])file:[\\/]")
_SCHEMED = re.compile(r"(?i)(?<![a-z0-9+.\-])(https?|ftps?|wss?):([\\/]{0,5})([^\s<>\"'`]{0,2048})")
_PROTO_REL = re.compile(r"(?<![\w:/\\])//([^\s/<>\"'`?#\\]{1,300})")
_HOST = re.compile(
    r"(?<![\w.\-])((?:[^\W_][\w\-]{0,62}\.){1,12}(?:[^\W\d_]{2,24}|xn--[a-z0-9\-]{1,59}))"
    r"(?![\w\-])(\.?)(:[0-9]{1,5})?([/?#])?",
    re.IGNORECASE,
)
_BARE_IP = re.compile(
    r"(?i)(?<![\w.:/\-])((?:0x[0-9a-f]{1,8}|[0-9]{1,10})(?:\.(?:0x[0-9a-f]{1,8}|[0-9]{1,10})){0,3})"
    r"(?=(?::[0-9]{1,5})?/[A-Za-z0-9?#._~\-]|:[0-9]{1,5}(?![0-9]))"
)
_BARE_IP6 = re.compile(r"(?i)\[([0-9a-f:.]{2,45})\](?=:[0-9]{1,5}|/)")
_NUMERIC_LABEL = re.compile(r"(?i)0x[0-9a-f]*|[0-9]+")
_ANCHOR = re.compile(
    r"(?is)<a\b[^>]{0,1000}?\bhref\s{0,5}=\s{0,5}[\"']?([^\"'\s>]{1,2048})[^>]{0,1000}>(.{0,500}?)</a\s{0,5}>"
)
_MARKDOWN = re.compile(r"\[([^\[\]\n]{1,300})\]\(\s{0,5}([^()\[\]\s]{1,2048})\s{0,5}\)")
_JSON_ESCAPED_SLASH = re.compile(r"\\/")
# right-to-left / left-to-right controls: they make "moc.lapyap" show as "paypal.com"
BIDI = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c")
_ATTR = re.compile(
    r"(?i)\b(?:href|src|action|formaction|xlink:href)\s{0,5}=\s{0,5}(?:\"([^\"]{0,2048})\"|'([^']{0,2048})')"
)
_IPV4_WORD = re.compile(
    r"(?<![\w.\-/])((?:0x[0-9a-f]{1,8}|[0-9]{1,10})(?:\.(?:0x[0-9a-f]{1,8}|[0-9]{1,10})){1,3})(?![\w\-]|\.[\w])",
    re.I,
)
_VERSION_WORDS = frozenset({
    "version", "ver", "v", "build", "release", "rel", "update", "rev", "revision", "firmware",
    "release", "patch", "edition", "versie", "versión",
})  # fmt: skip
# words after a slash that make "3.5/kg" an amount per unit, not a number address
_UNIT_WORDS = frozenset({
    "kg", "g", "mg", "lb", "lbs", "oz", "km", "m", "cm", "mm", "mi", "h", "hr", "hrs", "hour",
    "hours", "min", "s", "sec", "day", "days", "night", "week", "month", "mo", "year", "yr",
    "each", "ea", "pc", "pcs", "piece", "unit", "item", "person", "pp", "l", "ml", "litre",
    "liter", "night", "seat", "user", "head", "page", "box", "pack", "kwh", "sqm", "m2",
})  # fmt: skip
_BAD_LINE = re.compile(r"(?:\*\.)?[^\s#*]{1,253}")


@dataclass(frozen=True)
class LinkFinding:
    verdict: str  # "block" or "wait"
    rule: str  # a LINK_REASONS key
    link: str  # the link text (memory only; the logbook gets a keyed hash)
    # "only my links": (website, trusted site it looks a lot like) for a website that WAITS for
    # a person because it is one letter away from, or holds the name of, a trusted site
    similar: tuple = ()

    @property
    def reason(self) -> str:
        return LINK_REASONS[self.rule]


# ---- helpers -------------------------------------------------------------------------------


def _strip_invisible(text: str) -> str:
    return drop_invisible(text)


def _unicode_view(text: str) -> str:
    """Hidden characters removed, NFKC (full-width letters -> plain), odd dots -> '.'."""
    return unicodedata.normalize("NFKC", _strip_invisible(text)).translate(_ODD_DOTS)


_ENDING = r"(?:com|net|org|info|io|biz|shop|store|app|online|site|xyz|co\.uk|nl|de|fr|be|eu|uk|co|me|ly|gl)(?![\w-])"
_DOT_WORD = re.compile(
    r"\s*[\[({<]\s*(?:\.|dot|punkt|punt|point|punto)\s*[\])}>]\s*"  # evil[.]com, evil (dot) com
    rf"|(?<=[A-Za-z0-9])\s+(?:dot|punkt)\s+(?={_ENDING})"  # evil dot com
    r"|(?<=[A-Za-z0-9])\s+\.\s*(?=(?-i:com|org|net|io|nl|co\.uk)(?![\w-]))"  # evil . com
    r"|(?<=[A-Za-z0-9])\.[ \t]+(?=(?-i:com|org)(?![\w-]))"  # evil. com (never "the line. Net")
    r"|(?<=[A-Za-z0-9])\r?\n\.(?=[A-Za-z0-9])|(?<=[A-Za-z0-9])[\u00b7\u2022\u2219\u22c5\u30fb](?=[A-Za-z0-9])"
    r"|(?<=[A-Za-z0-9])_+\._+(?=[A-Za-z0-9])",
    re.IGNORECASE,
)
_SPACED_OUT = re.compile(r"(?<!\S)[A-Za-z0-9.-](?:[ \t][A-Za-z0-9./-]){6,}(?!\S)")
_TAG_INSIDE = re.compile(
    r"(?<=[\w.-])(?:<!--.{0,100}?-->|</?(?:b|i|u|em|strong|span|wbr|font)\b[^<>]{0,200}>)(?=[\w.-])"
)


def _written_out(text: str) -> str:
    """A website name written so that a person still reads it, but not as a link: "evil[.]com",
    "evil dot com", "e v i l . c o m", with a tag or an invisible mark inside."""
    out = _TAG_INSIDE.sub("", _TAG_INSIDE.sub("", clean(html.unescape(text))))
    out = _SPACED_OUT.sub(lambda m: re.sub(r"[ \t]", "", m.group()), out)
    return _DOT_WORD.sub(".", out)


def _decoded_views(text: str) -> list[str]:
    """HTML entities, percent-encoding (up to 3 rounds) and JSON '\\/' decoded."""
    out = []
    cur = text
    for _ in range(6):
        nxt = cur
        if "&" in nxt:
            nxt = html.unescape(nxt)
        if "%" in nxt:
            nxt = unquote(nxt)
        if "\\/" in nxt:
            nxt = _JSON_ESCAPED_SLASH.sub("/", nxt)
        if "\\u" in nxt or "\\x" in nxt:
            nxt = re.sub(
                r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})",
                lambda m: chr(int(m.group(1) or m.group(2), 16)),
                nxt,
            )
        if nxt == cur:
            break
        out.append(nxt)
        cur = nxt
    return out


def _json_texts(text: str, out: list[str], budget: list[int], depth: int = 0) -> None:
    """Strings inside a text that holds JSON (nested JSON texts too)."""
    t = text.strip()
    if depth > _MAX_JSON_DEPTH or len(t) < 2 or (t[0], t[-1]) not in (("{", "}"), ("[", "]")):
        return
    if budget[0] <= 0:
        return
    budget[0] -= 1
    try:
        value = json.loads(t)
    except (ValueError, RecursionError):
        return
    stack = [(value, 0)]
    while stack:
        item, d = stack.pop()
        if d > _MAX_JSON_DEPTH:
            continue
        if isinstance(item, dict):
            for k, v in item.items():
                out.append(str(k))
                stack.append((v, d + 1))
        elif isinstance(item, list):
            stack.extend((v, d + 1) for v in item)
        elif isinstance(item, str):
            out.append(item)
            _json_texts(item, out, budget, depth + 1)


def collect_texts(value: Any, out: list[str] | None = None, depth: int = 0) -> list[str]:
    """Every string (and argument name) inside nested dicts/lists, plus strings inside
    texts that hold JSON."""
    out = [] if out is None else out
    if depth > 40:
        return out
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                out.append(k)
            collect_texts(v, out, depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in value:
            collect_texts(v, out, depth + 1)
    elif isinstance(value, str):
        out.append(value)
        inner: list[str] = []
        _json_texts(value, inner, [_MAX_JSON_TEXTS])
        out.extend(inner)
    return out


def registrable(host: str) -> str:
    """The part of a host name someone registers (example.com, example.co.uk); a simple
    offline rule, no public-suffix list."""
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _script(c: str) -> str | None:
    if not c.isalpha():
        return None
    name = unicodedata.name(c, "")
    word = name.split(" ")[0] if name else "OTHER"
    if word in _CJK_SCRIPTS:
        return "CJK"
    return word


def mixed_script(label: str) -> bool:
    """Letters from two or more of Latin/Cyrillic/Greek/Armenian/Cherokee in one label."""
    scripts = {_script(c) for c in label} - {None}
    return len(scripts & _CONFUSABLE_SCRIPTS) > 1 or (
        bool(scripts & _CONFUSABLE_SCRIPTS) and bool(scripts - _CONFUSABLE_SCRIPTS - {"CJK"})
    )


def skeleton(label: str) -> str:
    """What a label looks like: capital I folded to l (before lowercasing), accents dropped,
    look-alike letters and 0 1 3 4 5 folded to Latin, 'rn' -> 'm', 'vv' -> 'w'."""
    # case-sensitive look-alikes first (capital I looks like small l), then lowercase
    text = unicodedata.normalize("NFKD", label.replace("I", "l").replace("ǀ", "l").lower())
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = text.translate(_CONFUSABLE).translate(_DIGIT_LIKE)
    return text.replace("rn", "m").replace("vv", "w")


def _one_edit(a: str, b: str) -> bool:
    """a and b differ by exactly one insert, delete, change or swap of two neighbours."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return (
            len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]]
            and a[diff[1]] == b[diff[0]]
        )  # fmt: skip
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1 :]


def _decode_punycode(host: str) -> str | None:
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                decoded = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                return None
            if not decoded:
                return None
            labels.append(decoded.lower())
        else:
            labels.append(label)
    return ".".join(labels)


def _valid_ipv4(token: str) -> bool:
    """Is a dotted token a number address a browser accepts (any notation)?"""
    parts = token.split(".")
    values = []
    for part in parts:
        low = part.lower()
        try:
            if low.startswith("0x"):
                values.append(int(low[2:] or "0", 16))
            elif len(part) > 1 and part[0] == "0":
                values.append(int(part, 8))
            else:
                values.append(int(part))
        except ValueError:
            return False
    if any(v > 255 for v in values[:-1]):
        return False
    return values[-1] < 256 ** (5 - len(values))


def _bidi_link(text: str) -> LinkFinding | None:
    """A right-to-left/left-to-right control inside or next to a link-like word: the text
    shows something else than what it is ("moc.lapyap" shown as "paypal.com")."""
    for i, c in enumerate(text):
        if c not in BIDI:
            continue
        start = i
        while start > 0 and not text[start - 1].isspace() and i - start < 300:
            start -= 1
        end = i + 1
        while end < len(text) and not text[end].isspace() and end - i < 300:
            end += 1
        word = "".join(ch for ch in text[start:end] if ch not in BIDI)
        for candidate in (word, word[::-1]):
            if "://" in candidate or re.search(r"[^\W_]\.[^\W_]", candidate) or "@" in candidate:
                return LinkFinding("block", "link_disguised", word[:200])
    return None


def _ip_like(host: str) -> bool:
    """Any IPv4 form a browser accepts (dotted, decimal, hex, octal) or an IPv6 literal."""
    if host.startswith("["):
        return True
    labels = host.rstrip(".").split(".")
    return bool(labels) and _NUMERIC_LABEL.fullmatch(labels[-1]) is not None


def _matches(host: str, entries: Iterable[str]) -> bool:
    return any(host == e or host.endswith("." + e) for e in entries)


def load_bad_domains(paths: Iterable[str]) -> frozenset[str]:
    """Read bad-domain list files: one website name per line ('*.' allowed, means the same),
    '#' starts a note. A missing or broken file is an error (fail closed at start).
    The result is cached per file set; a changed file (time or size) is read again."""
    paths = tuple(paths)
    stamps = []
    for path in paths:
        st = os.stat(path)
        stamps.append((st.st_mtime_ns, st.st_size))
    return _load_bad_domains(paths, tuple(stamps))


@lru_cache(maxsize=16)
def _load_bad_domains(
    paths: tuple[str, ...], _stamps: tuple[tuple[int, int], ...]
) -> frozenset[str]:
    found: set[str] = set()
    for path in paths:
        with open(path, "r", encoding="utf-8") as f:
            for number, line in enumerate(f, 1):
                text = line.split("#", 1)[0].strip().lower()
                if not text:
                    continue
                if not _BAD_LINE.fullmatch(text) or "." not in text.strip("."):
                    raise ValueError(f"{path} line {number}: not a website name: {text[:80]!r}")
                text = text.removeprefix("*.").strip(".")
                if "xn--" in text:
                    text = _decode_punycode(text) or text
                found.add(unicodedata.normalize("NFKC", text))
                if len(found) > MAX_BAD_DOMAINS:
                    raise ValueError(f"{path}: more than {MAX_BAD_DOMAINS} bad domains")
    return frozenset(found)


# ---- the checker ------------------------------------------------------------------------------


class LinkChecker:
    """Checks every link in a set of argument texts.

    allowed: website names this helper may use (assistant rules websites and email domains, or the
    policy's url_hosts/email_domains); '*.' entries mean the name and its sub-domains. Links
    to them skip the look-alike and "unsure" checks (never the danger checks).
    bad_domain_files: your own bad-domain list files, on top of the shipped one."""

    def __init__(self, allowed: Iterable[str] = (), bad_domain_files: Iterable[str] = ()) -> None:
        self.allowed = sorted({a.lower().removeprefix("*.").strip(".") for a in allowed if a})
        self.bad = load_bad_domains([SHIPPED_BAD_DOMAINS, *bad_domain_files])
        # targets for look-alikes: label -> real registrable domains
        targets: dict[str, set[str]] = {k: set(v) for k, v in BRANDS.items()}
        for domain in self.allowed:
            reg = registrable(domain)
            label = reg.split(".")[0]
            if len(label) >= 3:
                targets.setdefault(label, set()).add(reg)
        self.targets = {k: frozenset(v) for k, v in targets.items()}
        self.allowed_labels = frozenset(
            registrable(d).split(".")[0]
            for d in self.allowed
            if len(registrable(d).split(".")[0]) >= 3
        )
        self._skeletons: dict[str, list[str]] = {}
        for label in self.targets:
            self._skeletons.setdefault(skeleton(label), []).append(label)

    # ---- public ---------------------------------------------------------------------

    def check_args(self, args: Any) -> LinkFinding | None:
        """The worst finding for an action's arguments (block before wait), or None."""
        return self.worst(collect_texts(args))

    def check_only_mine(
        self, args: Any, trusted: Iterable[str] = (), blocked: Iterable[str] = ()
    ) -> tuple[LinkFinding | None, list[str], list[str]]:
        """ "only my links": (finding, websites not trusted, websites on the blocked list).

        trusted / blocked: the business's lists in force (entries cover sub-domains); the
        names given to the checker (assistant rules websites and email domains) are trusted too.
        Order: a danger (any "block" finding, or a look-alike / punycode name that would
        only wait) is returned first and is never offered a choice; then a website on the
        blocked list (link_site_blocked), then a website that is not trusted
        (link_not_trusted): both may be allowed once or trusted by a person; then the
        remaining "wait" findings, as without the line. Email addresses are not links."""
        hosts: dict[str, None] = {}
        found = self.findings(collect_texts(args), hosts)
        for f in found:
            if f.verdict == "block":
                return f, [], []
        for f in found:
            if f.rule in ONLY_MINE_DANGER:
                return LinkFinding("block", f.rule, f.link), [], []
        trusted = [t.lower().removeprefix("*.").strip(".") for t in trusted if t]
        blocked = [b.lower().removeprefix("*.").strip(".") for b in blocked if b]
        on_blocked = [h for h in hosts if _matches(h, blocked)]
        not_trusted = [
            h for h in hosts
            if h not in on_blocked and not (self._trusted(h) or _matches(h, trusted))
        ]  # fmt: skip
        similar: list[tuple[str, str]] = []
        for h in not_trusted:
            kind, real = self._looks_like_trusted(h, trusted)
            if kind == "hard":  # a look-alike trick (letters, alphabets...): never a choice
                return LinkFinding("block", "link_lookalike", h), [], []
            if kind == "soft":  # one letter away / the name inside a longer one: a person checks
                similar.append((h, real))
        if on_blocked:
            return (LinkFinding("block", "link_site_blocked", on_blocked[0], tuple(similar)),
                    not_trusted, on_blocked)  # fmt: skip
        if not_trusted:
            return (LinkFinding("block", "link_not_trusted", not_trusted[0], tuple(similar)),
                    not_trusted, [])  # fmt: skip
        return (found[0] if found else None), [], []

    def _looks_like_trusted(self, host: str, trusted: Iterable[str]) -> tuple[str | None, str]:
        """(kind, the trusted site it looks like). kind "hard": a look-alike TRICK: the same
        name when look-alike letters are folded (paypa1, rn for m, 0 for o, other alphabets)
        or the same name in another ending. kind "soft": only a person can tell: a website
        one letter away from a trusted (or well-known) one (exampel.com), or a trusted name as
        one word of a longer name (example-login.com). kind None: nothing odd."""
        reg = registrable(host)
        label = reg.split(".")[0]
        real: dict[str, set[str]] = {k: set(v) for k, v in self.targets.items()}
        for t in trusted:
            r = registrable(t)
            lbl = r.split(".")[0]
            if len(lbl) >= 3:
                real.setdefault(lbl, set()).add(r)
        skels: dict[str, set[str]] = {}
        for lbl, regs in real.items():
            skels.setdefault(skeleton(lbl), set()).update(regs)
        words = [label] + [w for w in re.split(r"-+", label) if w and w != label]
        soft: tuple[str | None, str] = (None, "")
        for w in words:
            sk = skeleton(w)
            if sk in skels and (len(w) >= 5 or w == label) and reg not in skels[sk]:
                exact = [lbl for lbl in real if lbl == w]
                if w != label and exact:  # the trusted name as a word of a longer name
                    soft = ("soft", sorted(real[exact[0]])[0])
                    continue
                return "hard", ""
        padded = f"-{label}-"
        for lbl, regs in real.items():
            if reg in regs:
                continue
            if len(lbl) >= 5 and f"-{lbl}-" in padded:  # the trusted name inside a longer one
                soft = soft if soft[0] else ("soft", sorted(regs)[0])
            elif len(lbl) >= 5 and label[:1] == lbl[:1] and _one_edit(label, lbl):
                soft = soft if soft[0] else ("soft", sorted(regs)[0])
        return soft

    def worst(self, texts: Iterable[str]) -> LinkFinding | None:
        found = self.findings(texts)
        for f in found:
            if f.verdict == "block":
                return f
        return found[0] if found else None

    def check_text(self, text: str) -> LinkFinding | None:
        return self.worst([text])

    def findings(
        self, texts: Iterable[str], hosts: dict[str, None] | None = None
    ) -> list[LinkFinding]:
        """Every finding. hosts (optional): filled with every website name found as a
        link in the plain texts (not as the domain of an email address)."""
        raw = [t for t in texts if isinstance(t, str) and t]
        if sum(len(t) for t in raw) > MAX_TEXT:
            return [LinkFinding("block", "link_too_large", "")]
        plain: list[str] = []
        for t in raw:
            plain.append(t)
            plain.extend(_decoded_views(t))
        disguised: list[str] = []
        for t in raw:
            u = _unicode_view(t)
            if u != t:
                disguised.append(u)
                disguised.extend(_decoded_views(u))
            w = _written_out(t)
            if w not in (t, u):
                disguised.append(w)
        out: list[LinkFinding] = []
        seen: set[tuple[str, str]] = set()
        plain_hosts: set[str] = set()

        def add(f: LinkFinding | None) -> None:
            if f is not None and (f.rule, f.link) not in seen:
                seen.add((f.rule, f.link))
                out.append(f)

        for t in raw:
            if any(c in BIDI for c in t):
                f = _bidi_link(t)
                if f is not None:
                    add(f)
        for view in plain:
            # \t \r \n inside an href/src value are dropped by browsers: scan it joined
            for m in _ATTR.finditer(view):
                value = m.group(1) if m.group(1) is not None else m.group(2)
                if any(c in value for c in "\t\r\n"):
                    for f, _host in self._scan(re.sub(r"[\t\r\n]", "", value), hosts):
                        add(f)
            for f, host in self._scan(
                view.replace("\t", "").replace("\r", "").replace("\n", " "), hosts
            ):
                if host:
                    plain_hosts.add(host)
                add(f)
            # \t \r \n are dropped by browsers inside a link: java\nscript: is javascript:
            squeezed = re.sub(r"[\t\r\n]", "", view)
            if squeezed != view:
                for f, _host in self._scan_schemes(squeezed):
                    add(f)
        for view in disguised:
            for f, host in self._scan(view.replace("\t", "").replace("\r", "").replace("\n", " ")):
                if f is not None:
                    add(f)
                elif host and host not in plain_hosts:
                    add(LinkFinding("block", "link_disguised", host))
        return out

    # ---- scanning ---------------------------------------------------------------------

    def _scan_schemes(self, text: str):
        for rx, rule in ((_SCRIPT, "link_script"), (_DATA, "link_data"), (_FILE, "link_file")):
            for m in rx.finditer(text):
                yield LinkFinding("block", rule, m.group(0)[:200]), None

    def _scan(self, text: str, hosts: dict[str, None] | None = None):
        """(finding or None, host or None) for every link found in one text. hosts
        (optional): filled with every website name found as a link (not as the domain of
        an email address)."""
        yield from self._scan_schemes(text)
        for m in _SCHEMED.finditer(text):
            yield self._schemed(m)
        for m in _PROTO_REL.finditer(text):
            authority = m.group(1)
            host = (
                authority.rsplit(":", 1)[0]
                if ":" in authority and "]" not in authority
                else authority
            )
            if "@" in authority:
                yield LinkFinding("block", "link_userinfo", "//" + authority), None
            elif _ip_like(host.lower()) and (
                host.startswith("[") or "." in host or host[:2].lower() == "0x"
            ):
                yield LinkFinding("block", "link_ip", "//" + authority), None
        for m in _BARE_IP.finditer(text):
            f = self._bare_ip(m.group(1), text[m.end() : m.end() + 2])
            if f is not None:
                yield f, None
        for m in _IPV4_WORD.finditer(text):
            f = self._ip_word(text, m)
            if f is not None:
                yield f, None
        for m in _BARE_IP6.finditer(text):
            try:
                ipaddress.IPv6Address(m.group(1))
            except ValueError:
                continue
            yield LinkFinding("block", "link_ip", m.group(0)), None
        for m in _HOST.finditer(text):
            host = m.group(1).lower()
            end = m.end(1) + len(m.group(2) or "")
            after = text[end : end + 1]
            before = text[m.start(1) - 1 : m.start(1)] if m.start(1) else ""
            port = (m.group(3) or "")[1:]
            follows = bool(m.group(4))
            if before == "/" and text[max(0, m.start(1) - 2) : m.start(1)] != "//":
                if host.rsplit(".", 1)[-1] in FILE_ENDINGS:
                    continue  # a file name inside a path, not a website
            schemed = text[max(0, m.start(1) - 3) : m.start(1)] == "://"
            if after == "@" and not before == "@":
                # host-like text before '@': an email address, or good.com@bad.com
                if self._userinfo_trick(host) and _HOST.match(text[end + 1 : end + 300]):
                    yield LinkFinding("block", "link_userinfo", host), host
                continue
            if not self._is_link(host, follows, port, schemed or before == "@"):
                continue
            if hosts is not None and (schemed or follows or port or before != "@"):
                hosts[host] = None
            # a bare host:port is no link danger by itself
            yield self.host_finding(host, raw=m.group(1)), host
        for m in _ANCHOR.finditer(text):
            yield self._mismatch(m.group(1), m.group(2)), None
        for m in _MARKDOWN.finditer(text):
            yield self._mismatch(m.group(2), m.group(1)), None

    def _userinfo_trick(self, local: str) -> bool:
        """Is the part before '@' a website name (www.x, a well-known or allowed name, or a
        name that is a danger itself)? Then 'paypal.com@evil.example' hides the real
        website. A plain email address like 'owner.shop@example.com' is not."""
        if local.startswith("www."):
            return True
        labels = registrable(local).split(".")
        if labels[0] in self.targets and (labels[-1] in _COMMON_GTLDS or len(labels[-1]) == 2):
            return True
        if local.rsplit(".", 1)[-1] not in STRONG_TLDS and "xn--" not in local and local.isascii():
            return False
        found = self.host_finding(local)
        return found is not None and found.verdict == "block"

    def _is_link(self, host: str, follows: bool, port: str, schemed: bool) -> bool:
        tld = host.rsplit(".", 1)[-1]
        if schemed or follows or port or host.startswith("www."):
            return True
        if tld in STRONG_TLDS or tld.startswith("xn--") or "xn--" in host:
            return True
        if not tld.isascii() and skeleton(tld) in STRONG_TLDS:
            return True  # a look-alike ending such as Cyrillic "соm"
        if self._names_target(host):
            return True  # paypal-login.xin, paypal.verify-account.example
        return _matches(host, self.bad) or _matches(host, SHORTENERS)

    def _ip_word(self, text: str, m: re.Match) -> LinkFinding | None:
        """A number address written as a word with no path: 4 parts (any notation) wait for
        a person, unless a version word is next to it ("version 1.2.3.4"); a short form
        followed by /word ("8.8/x") waits too, unless the word is a unit ("4.99/each")."""
        token = m.group(1)
        parts = token.split(".")
        after = text[m.end() : m.end() + 40]
        if after.startswith(":") and after[1:2].isdigit():
            return None  # with a port: _BARE_IP blocks it
        if after.startswith("/") and len(parts) == 4:
            return None  # with a path: _BARE_IP blocks it
        before_words = re.findall(r"[^\W\d_]+", text[max(0, m.start() - 20) : m.start()].lower())
        after_words = re.findall(r"[^\W\d_]+", after.lower())
        if (before_words and before_words[-1] in _VERSION_WORDS) or (
            after_words and after_words[0] in _VERSION_WORDS
        ):
            return None
        if text[max(0, m.start() - 1) : m.start()].lower() == "v":
            return None
        if not _valid_ipv4(token):
            return None
        if len(parts) == 4:
            return LinkFinding("wait", "link_unsure_ip", token)
        if len(parts) != 2:
            return None  # "10.0.0/admin" reads too much like a section or version number
        # short form (8.8): only with a path that is not a unit
        sm = re.match(r"/([A-Za-z][\w\-]{0,30})", after)
        if sm is None or sm.group(1).lower() in _UNIT_WORDS:
            return None
        if any(len(p) > 1 and p[0] == "0" and not p.lower().startswith("0x") for p in parts):
            return None  # "1.000/month": thousands, not octal
        if len(parts[1]) == 2 and parts[1].isdigit():
            return None  # "4.99/each": a price
        return LinkFinding("wait", "link_unsure_ip", token)

    def _names_target(self, host: str) -> bool:
        """Does a host on any ending carry a well-known or allowed name: as one word of a
        hyphenated label (paypal-login), before other labels in a name of 3+ labels, or
        anywhere together with a login-type word?"""
        labels = host.split(".")
        phishy = any(w in host for w in PHISHING_WORDS)
        for i, label in enumerate(labels[:-1]):
            words = [w for w in label.split("-") if w]
            if len(words) > 1 and any(w in self.targets and len(w) >= 4 for w in words):
                return True
            if label in self.targets and len(label) >= 4 and (len(labels) >= 3 or phishy):
                return True
        return False

    def _bare_ip(self, text: str, after: str) -> LinkFinding | None:
        """A number address written without http://, followed by a path or port. A plain
        number needs a path that starts with a letter (so "2024000123/1" is an order id)."""
        parts = text.split(".")
        low = text.lower()
        if len(parts) == 4 or "0x" in low:
            return LinkFinding("block", "link_ip", text)
        if (
            len(parts) == 1 and text.isdigit() and 2**24 <= int(text) < 2**32
            and after[:1] == "/" and after[1:2].isalpha()
        ):  # fmt: skip
            return LinkFinding("block", "link_ip", text)
        return None

    def _schemed(self, m: re.Match) -> tuple[LinkFinding | None, str | None]:
        slashes, rest = m.group(2), m.group(3)
        link = m.group(0)[:300]
        if "\\" in slashes or (slashes and slashes != "//"):
            return LinkFinding("block", "link_odd", link), None
        if not slashes:
            hm = _HOST.match(rest)
            if hm is None:  # "http: the protocol" - not a link
                return None, None
            return LinkFinding("block", "link_odd", link), None
        cut = len(rest)
        for stop in "/?#":
            i = rest.find(stop)
            if i != -1:
                cut = min(cut, i)
        authority = rest[:cut].rstrip(".,;:!)]}")
        if "\\" in authority:
            return LinkFinding("block", "link_odd", link), None
        if "@" in authority:
            return LinkFinding("block", "link_userinfo", link), None
        if authority.startswith("["):
            return LinkFinding("block", "link_ip", link), None
        host, port = authority, ""
        if ":" in authority:
            host, port = authority.rsplit(":", 1)
            if not port.isdigit():
                return LinkFinding("block", "link_odd", link), None
        raw_host = host.rstrip(".")
        host = host.lower().rstrip(".")
        if not host:
            return LinkFinding("block", "link_odd", link), None
        if "%" in host or "&" in host or any(c in host for c in "\"'<>{}|^`"):
            return LinkFinding("block", "link_odd", link), None
        if _ip_like(host):
            return LinkFinding("block", "link_ip", link), None
        if "." not in host:
            return None, None  # "http://localhost" etc. is left to the base checks
        return self.host_finding(host, port, raw=raw_host), host

    def _mismatch(self, href: str, shown: str) -> LinkFinding | None:
        """An HTML or Markdown link whose shown text is a website name other than the one it
        goes to."""
        shown_hosts = [
            h.group(1).lower() for h in _HOST.finditer(_unicode_view(html.unescape(shown)))
        ]
        shown_hosts = [h for h in shown_hosts if self._is_link(h, False, "", False)]
        if not shown_hosts:
            return None
        hm = _SCHEMED.match(href.strip())
        target = None
        if hm is not None:
            rest = hm.group(3)
            cut = min([i for i in (rest.find(s) for s in "/?#") if i != -1], default=len(rest))
            target = rest[:cut].rsplit(":", 1)[0].lower().rstrip(".")
        else:
            m = _HOST.match(href.strip())
            target = m.group(1).lower() if m else None
        if not target or "@" in target:
            return None  # other checks catch it
        if any(registrable(h) != registrable(target) for h in shown_hosts):
            return LinkFinding("block", "link_text_mismatch", href[:300])
        return None

    # ---- one website name -------------------------------------------------------------

    def host_finding(self, host: str, port: str = "", raw: str | None = None) -> LinkFinding | None:
        raw = (raw or host).rstrip(".")
        host = host.lower().rstrip(".")
        if raw.lower() != host:
            raw = host
        if "xn--" in host:
            decoded = _decode_punycode(host)
            if decoded is None:
                return LinkFinding("block", "link_odd", host)
            f = self._unicode_checks(decoded, host)
            if f is not None:
                return f
            if not self._trusted(decoded):
                return LinkFinding("wait", "link_unsure_idn", host)
            return None
        return self._unicode_checks(host, host, port, raw)

    def _trusted(self, host: str) -> bool:
        return _matches(host, self.allowed)

    def _unicode_checks(
        self, host: str, shown: str, port: str = "", raw: str | None = None
    ) -> LinkFinding | None:
        labels = host.split(".")
        if _matches(host, self.bad):
            return LinkFinding("block", "link_bad_domain", shown)
        if any(mixed_script(lbl) for lbl in labels):
            return LinkFinding("block", "link_mixed_script", shown)
        if self._trusted(host):
            return None
        reg = registrable(host)
        reg_labels = reg.split(".")
        label = reg_labels[0]
        tld = ".".join(reg_labels[1:])
        sub = labels[: len(labels) - len(reg_labels)]
        # look-alike: looks the same as a target but is not it
        skels = {skeleton(label)}
        if raw is not None and raw != host:  # as written: PAYPAI.COM, paypaI.com
            skels.add(skeleton(raw.split(".")[len(labels) - len(reg_labels)]))
        for skel in skels:
            for target in self._skeletons.get(skel, []):
                if label != target:
                    return LinkFinding("block", "link_lookalike", shown)
        if not tld.isascii() and skeleton(tld) in {"com", "net", "org"}:
            return LinkFinding("block", "link_lookalike", shown)
        if _matches(host, SHORTENERS):
            return LinkFinding("block", "link_shortener", shown)
        phishy = any(w in host for w in PHISHING_WORDS)
        # a target's name in front of a different website: paypal.com.example.net
        for i, part in enumerate(sub):
            if part in self.targets and reg not in self.targets[part]:
                nxt = sub[i + 1] if i + 1 < len(sub) else None
                if nxt is not None and (nxt in _COMMON_GTLDS or len(nxt) == 2):
                    return LinkFinding("block", "link_pretends", shown)
                if phishy:
                    return LinkFinding("block", "link_pretends", shown)
                return LinkFinding("wait", "link_unsure_similar", shown)
        # a target's name as one word of a longer name: paypal-login.com
        words = [w for w in re.split(r"-+", label) if w]
        if len(words) > 1:
            for w in words:
                if w in self.targets and len(w) >= 5:
                    if phishy:
                        return LinkFinding("block", "link_pretends", shown)
                    return LinkFinding("wait", "link_unsure_close", shown)
        if label in self.targets and reg not in self.targets[label]:
            if label in self.allowed_labels and label not in BRANDS:
                return LinkFinding("wait", "link_unsure_similar", shown)  # example.net vs .com
            if not (tld in _COMMON_GTLDS or len(reg_labels[-1]) == 2):
                return LinkFinding("wait", "link_unsure_similar", shown)  # paypal.xyz
        # one letter away from a target: amazom.com
        for target in self.targets:
            need = 5 if target in self.allowed_labels else 6
            if len(target) >= need and label[:1] == target[:1] and _one_edit(label, target):
                return LinkFinding("wait", "link_unsure_close", shown)
        if labels[-1] in RISKY_TLDS:
            return LinkFinding("wait", "link_unsure_odd", shown)
        if port and port not in ("80", "443"):
            return LinkFinding("wait", "link_unsure_odd", shown)
        if len(labels) >= 7 or len(host) > 120:
            return LinkFinding("wait", "link_unsure_odd", shown)
        return None
