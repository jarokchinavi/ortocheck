"""Small building blocks for the dashboard login, standard library only.

- Passwords: hashlib.scrypt (a slow key derivation function) with a random salt; the
  stored text carries its own cost settings, so they can be raised later.
- The strong-password rule (plain-words messages).
- Authenticator codes: TOTP (RFC 6238, the same codes as Google Authenticator and similar
  apps): HMAC-SHA1, 30-second steps, 6 digits. The caller remembers the last step used, so
  a code works only once (no replay inside the same 30 seconds).
- Backup codes and email codes: random, shown once; only keyed hashes are kept.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

# scrypt cost: n=2**15, r=8, p=1 uses 32 MB and takes a noticeable fraction of a second.
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
_MAXMEM = 128 * 1024 * 1024

MIN_PASSWORD = 12
MAX_PASSWORD = 256
# A few passwords people use a lot (lower case); the rule refuses them and simple repeats.
COMMON = frozenset(
    {
        "password1234", "passwordpassword", "123456789012", "1234567890123",
        "qwertyuiopas", "qwerty123456", "letmein12345", "iloveyou1234", "adminadmin12",
        "welcome12345", "changeme1234", "orto12345678", "abcdefghijkl", "aaaaaaaaaaaa",
    }
)  # fmt: skip

TOTP_STEP = 30
TOTP_DIGITS = 6
BACKUP_CODES = 10
_BACKUP_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i


# ---- passwords ---------------------------------------------------------------------------


def hash_password(password: str, n: int | None = None) -> str:
    """'scrypt$n$r$p$salt$hash' (salt and hash in base64)."""
    n = n or SCRYPT_N
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=SCRYPT_R, p=SCRYPT_P, maxmem=_MAXMEM, dklen=32
    )
    b64 = base64.b64encode
    return f"scrypt${n}${SCRYPT_R}${SCRYPT_P}${b64(salt).decode()}${b64(digest).decode()}"


def check_password(password: str | None, stored: str | None) -> bool:
    """Constant-time check of a password against hash_password's text."""
    if type(password) is not str or not stored or len(password) > MAX_PASSWORD:
        return False
    try:
        kind, n, r, p, salt, digest = stored.split("$")
        if kind != "scrypt":
            return False
        n, r, p = int(n), int(r), int(p)
        if not (2**10 <= n <= 2**20 and 1 <= r <= 32 and 1 <= p <= 16):
            return False
        want = base64.b64decode(digest, validate=True)
        got = hashlib.scrypt(
            password.encode("utf-8"),
            salt=base64.b64decode(salt, validate=True),
            n=n,
            r=r,
            p=p,
            maxmem=_MAXMEM,
            dklen=len(want),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, want)


def password_problem(password: str | None, email: str = "") -> str | None:
    """None if the password is strong enough, else the reason in plain words."""
    if type(password) is not str or not password:
        return "Please type a password."
    if len(password) < MIN_PASSWORD:
        return f"Use at least {MIN_PASSWORD} characters (a short sentence works well)."
    if len(password) > MAX_PASSWORD:
        return f"Use at most {MAX_PASSWORD} characters."
    low = password.lower()
    if low in COMMON or len(set(low)) < 6:
        return "This password is too easy to guess. Use more different characters or words."
    email = (email or "").lower()
    local = email.split("@", 1)[0]
    if email and (email in low or (len(local) >= 4 and local in low)):
        return "Do not use your email address in the password."
    if "orto" in low and len(set(low.replace("orto", ""))) < 6:
        return "This password is too easy to guess. Use more different characters or words."
    return None


# ---- authenticator app (TOTP, RFC 6238) -----------------------------------------------------


def new_totp_secret() -> str:
    """A new secret for the authenticator app (base32, 160 bits, no padding)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _secret_bytes(secret: str) -> bytes:
    padded = secret.upper() + "=" * (-len(secret) % 8)
    return base64.b32decode(padded, casefold=True)


def totp_at(secret: str, step: int, digits: int = TOTP_DIGITS) -> str:
    """The code for one 30-second step (RFC 4226 dynamic truncation, HMAC-SHA1)."""
    mac = hmac.new(_secret_bytes(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % (10**digits)).zfill(digits)


def totp_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // TOTP_STEP)


def totp_match(secret: str, code: str | None, now: float, last_step: int | None) -> int | None:
    """The step a code belongs to (this step, or one before/after for clock drift), or None.
    A step at or before `last_step` (already used) never matches: no replay."""
    if type(code) is not str:
        return None
    code = code.replace(" ", "").replace("-", "")
    if len(code) != TOTP_DIGITS or not code.isascii() or not code.isdigit():
        return None
    found = None
    here = totp_step(now)
    for step in (here - 1, here, here + 1):  # check all three (no early exit)
        if hmac.compare_digest(totp_at(secret, step), code) and found is None:
            found = step
    if found is None or (last_step is not None and found <= last_step):
        return None
    return found


def otpauth_uri(secret: str, account: str, issuer: str = "Orto") -> str:
    """The text an authenticator app reads (usually from a QR code)."""
    label = quote(f"{issuer}:{account}", safe="")
    query = urlencode(
        {
            "secret": secret,
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": TOTP_DIGITS,
            "period": TOTP_STEP,
        }  # fmt: skip
    )
    return f"otpauth://totp/{label}?{query}"


def group(secret: str) -> str:
    """The secret in groups of 4 (easier to type into an app by hand)."""
    return " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))


# ---- backup codes and email codes ----------------------------------------------------------


def new_backup_codes(count: int = BACKUP_CODES) -> list[str]:
    """Codes like 'k7wq-3xnp' (40 bits each); shown once, kept only as keyed hashes."""
    out = []
    while len(out) < count:
        raw = "".join(secrets.choice(_BACKUP_ALPHABET) for _ in range(8))
        code = f"{raw[:4]}-{raw[4:]}"
        if code not in out:
            out.append(code)
    return out


def normal_backup_code(code: str | None) -> str | None:
    """'K7WQ 3XNP' -> 'k7wq-3xnp'; None if it cannot be a backup code."""
    if type(code) is not str or len(code) > 40:
        return None
    raw = "".join(c for c in code.lower() if c not in " -")
    if len(raw) != 8 or any(c not in _BACKUP_ALPHABET for c in raw):
        return None
    return f"{raw[:4]}-{raw[4:]}"


def new_email_code() -> str:
    return str(secrets.randbelow(10**8)).zfill(8)
