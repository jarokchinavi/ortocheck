"""Orto's lock key in the computer's password store (Owner, Dec 15 2026).

The desktop app sets ORTO_LOCK_KEY=os. Then one random 256-bit lock key lives in the
Windows Credential Manager or the Mac Keychain (through `keyring`), and every `.key` file
in the data folder is sealed with it (AES-256-GCM). A copied or synced data folder alone
no longer holds readable keys. The backup file still does (backup.py writes them unsealed),
so a backup moves Orto to a new PC; there the keys are sealed again at the first start.

No password store (or it does not answer in 10 seconds): the key files stay as they were,
with a warning in the log. A sealed key file is never written without the lock key."""

from __future__ import annotations

import os
import secrets
import threading

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from orto.util import get_logger

LOGGER = get_logger(__name__)
MAGIC = b"ORTO-LOCKED-1\n"
SERVICE = "Orto"
_cache: dict[str, bytes | None] = {}
_lock = threading.Lock()


class LockKeyError(Exception):
    """A sealed key file and no lock key to open it (the message is for the owner)."""


def wanted() -> bool:
    return os.environ.get("ORTO_LOCK_KEY") == "os"


def _store_call(fn, *args):  # noqa: ANN001, ANN202
    """A password-store call that may not hang Orto's start (a Mac prompt left open)."""
    out: dict = {}

    def run() -> None:
        try:
            out["v"] = fn(*args)
        except Exception as exc:  # noqa: BLE001 - any store failure means "not available"
            out["e"] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(10)
    if "e" in out or t.is_alive():
        raise LockKeyError(f"the password store did not answer ({out.get('e', 'timeout')})")
    return out["v"]


def lock_key(create: bool = True) -> bytes | None:
    """The lock key from the password store (made once if `create`), or None."""
    if not wanted():
        return None
    name = os.environ.get("ORTO_LOCK_KEY_NAME", "Orto data")
    with _lock:
        if _cache.get(name):
            return _cache[name]
        try:
            import keyring

            found = _store_call(keyring.get_password, SERVICE, name)
            if found is None and create:
                _store_call(keyring.set_password, SERVICE, name, secrets.token_hex(32))
                found = _store_call(keyring.get_password, SERVICE, name)  # read back: really kept?
            key = bytes.fromhex(found) if found else None
            if key is not None and len(key) != 32:
                raise LockKeyError("the lock key in the password store is damaged")
        except (ImportError, LockKeyError, ValueError) as exc:
            LOGGER.warning("No password store: key files stay unsealed", reason=str(exc))
            return None
        _cache[name] = key
        return key


def forget() -> None:
    """Remove Orto's lock key from the password store (Start over). Any failure is ignored."""
    if not wanted():
        return
    name = os.environ.get("ORTO_LOCK_KEY_NAME", "Orto data")
    with _lock:
        _cache.pop(name, None)
        try:
            import keyring

            _store_call(keyring.delete_password, SERVICE, name)
        except Exception:  # noqa: BLE001 - no store, no key, or a broken store
            pass


def is_sealed(data: bytes) -> bool:
    return data.startswith(MAGIC)


def seal(raw: bytes, path: str) -> bytes:
    """`raw` sealed with the lock key, or `raw` itself when there is none."""
    key = lock_key()
    if key is None:
        return raw
    nonce = secrets.token_bytes(12)
    return MAGIC + nonce + AESGCM(key).encrypt(nonce, raw, os.path.basename(path).encode())


def unseal(data: bytes, path: str) -> bytes:
    """The key in a key file's content (sealed or not)."""
    if not is_sealed(data):
        return data
    key = lock_key(create=False)
    if key is None:
        raise LockKeyError(
            f"{path} is locked with Orto's lock key, and the computer's password store "
            "does not give it. Restart the computer and Orto. If it stays, restore your "
            "Orto backup (Back up my data)."
        )
    body = data[len(MAGIC) :]
    try:
        return AESGCM(key).decrypt(body[:12], body[12:], os.path.basename(path).encode())
    except Exception as exc:  # noqa: BLE001 - cryptography's InvalidTag
        raise LockKeyError(f"{path} does not open with Orto's lock key (damaged).") from exc


def should_seal(data: bytes) -> bool:
    """A plain key file that can be sealed now (old start, restored backup)."""
    return not is_sealed(data) and lock_key() is not None


def write_file(path: str, content: bytes) -> None:
    """Replace a key file whole with `content` (private temp file, then rename)."""
    tmp = f"{path}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, content)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
