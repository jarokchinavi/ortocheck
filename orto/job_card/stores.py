"""Deliberate reset of a store (`python -m orto reset-store <name> --yes-i-am-sure`).

Orto never starts a store fresh by itself once the logbook knows it existed (see
orto.job_card.customer.open_sealed). This is the one way to start one fresh on purpose: it
writes a logbook record (rule store_reset) FIRST, marks the store as reset in the
logbook's store list, then removes the store's files. It refuses the logbook's own files
and anything that is not a store (unknown to the logbook and without a store's tag). The next start creates a new, empty
store and writes store_created. Stop Orto before running it.
"""

from __future__ import annotations

import hmac
import os
import sqlite3
from typing import Any

from orto import lock_key

from .accounts import DEFAULT_FILE as ACCOUNTS_FILE
from .alerts import DEFAULT_FILE as ALERTS_FILE
from .card_changes import DEFAULT_FILE as CHANGES_FILE
from .check_switches import DEFAULT_FILE as CHECK_SWITCHES_FILE
from .approvals import DEFAULT_FILE as APPROVALS_FILE
from .customer import DEFAULT_FILE as SESSIONS_FILE, STORE_RESET, _store_tag
from .limits import DEFAULT_FILE as LIMITS_FILE
from .owner_notes import DEFAULT_FILE as NOTES_FILE
from .profile import DEFAULT_FILE as PROFILE_FILE
from .money import DEFAULT_FILE as MONEY_FILE
from .page_logins import DEFAULT_FILE as LOGINS_FILE
from .supplier_limits import DEFAULT_FILE as SUPPLIER_LIMITS_FILE
from .switch_on import DEFAULT_FILE as ASSISTANTS_FILE
from .trusted_payees import DEFAULT_FILE as PAYEES_FILE
from .trusted_recipients import DEFAULT_FILE as RECIPIENTS_FILE
from .trusted_sites import DEFAULT_FILE as SITES_FILE
from .warning_words import DEFAULT_FILE as WARNING_WORDS_FILE

STORES = {
    "accounts": ACCOUNTS_FILE,  # the business's own dashboard login
    "alerts": ALERTS_FILE,  # phone/PC alerts: Orto's VAPID key and the devices
    "approvals": APPROVALS_FILE,  # actions waiting for a person's YES
    "limits": LIMITS_FILE,  # money limits in force and pending raises
    "money": MONEY_FILE,  # money day totals
    "sessions": SESSIONS_FILE,  # customer data sessions
    "logins": LOGINS_FILE,  # /approvals page logins and "Are you sure?" steps
    "sites": SITES_FILE,  # "only my links": trusted and blocked websites, waiting changes
    "payees": PAYEES_FILE,  # "only my payees": trusted payees (keyed hashes), waiting adds
    "supplier_limits": SUPPLIER_LIMITS_FILE,  # limits of each trusted supplier, waiting raises
    "recipients": RECIPIENTS_FILE,  # trusted email addresses (keyed hashes), waiting adds
    "assistants": ASSISTANTS_FILE,  # assistants switched on from the dashboard
    "card_changes": CHANGES_FILE,  # each assistant's rules as last applied, waiting changes
    "owner_notes": NOTES_FILE,  # the owner's short notes on the Changes map
    "check_switches": CHECK_SWITCHES_FILE,  # on/off of the optional checks, waiting switch-offs
    "warning_words": WARNING_WORDS_FILE,  # the owner's warning words, waiting removals
    "profile": PROFILE_FILE,  # the owner's optional name/company and problem notes
}
_SUFFIXES = ("", ".key", "-wal", "-shm", "-journal")


def resolve(name_or_path: str, directory: str = ".") -> tuple[str, str]:
    """(store name, database file) for a known name (in `directory`) or a file path."""
    if name_or_path in STORES:
        return name_or_path, os.path.join(directory, STORES[name_or_path])
    base = os.path.basename(name_or_path)
    for name, file_name in STORES.items():
        if base == file_name:
            return name, name_or_path
    if name_or_path.endswith(".db"):
        return base, name_or_path
    raise ValueError(
        f"unknown store '{name_or_path}': use one of {', '.join(sorted(STORES))}, or the "
        "path of a store's .db file"
    )


def store_files(db_path: str) -> list[str]:
    return [db_path + s for s in _SUFFIXES if os.path.lexists(db_path + s)]


def _tags() -> list[bytes]:
    from .accounts import STORE_TAG as accounts_tag
    from .alerts import STORE_TAG as alerts_tag
    from .approvals import STORE_TAG as approvals_tag
    from .card_changes import STORE_TAG as changes_tag
    from .check_switches import STORE_TAG as check_switches_tag
    from .customer import STORE_TAG as sessions_tag
    from .limits import STORE_TAG as limits_tag
    from .money import STORE_TAG as money_tag
    from .page_logins import STORE_TAG as logins_tag
    from .supplier_limits import STORE_TAG as supplier_limits_tag
    from .switch_on import STORE_TAG as assistants_tag
    from .trusted_payees import STORE_TAG as payees_tag
    from .trusted_recipients import STORE_TAG as recipients_tag
    from .trusted_sites import STORE_TAG as sites_tag
    from .warning_words import STORE_TAG as warning_words_tag

    return [
        accounts_tag,
        alerts_tag,
        approvals_tag,
        sessions_tag,
        limits_tag,
        money_tag,
        logins_tag,
        sites_tag,
        payees_tag,
        supplier_limits_tag,
        recipients_tag,
        assistants_tag,
        changes_tag,
        check_switches_tag,
        warning_words_tag,
    ]


def is_store_file(db_path: str) -> bool:
    """Is this a store of Orto (its database carries the keyed tag of a known store)?"""
    try:
        fd = os.open(db_path + ".key", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        try:
            key = lock_key.unseal(os.read(fd, 129), db_path + ".key")
        finally:
            os.close(fd)
        if len(key) != 32 or os.path.islink(db_path) or not os.path.isfile(db_path):
            return False
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            row = conn.execute("SELECT v FROM meta WHERE k = 'tag'").fetchone()
        finally:
            conn.close()
    except (OSError, sqlite3.Error, lock_key.LockKeyError):
        return False
    return row is not None and any(
        hmac.compare_digest(str(row[0]), _store_tag(key, tag)) for tag in _tags()
    )


def check_target(db_path: str, audit: Any, audit_path: str | None) -> None:
    """Raises ValueError unless db_path is a store Orto may reset: never the logbook's own
    files, and only a store the logbook knows or a file that carries a store's tag."""
    real = os.path.realpath(db_path)
    if audit_path is not None:
        book = os.path.realpath(audit_path)
        if real == book or real.startswith(book + ".") or real.startswith(book + "-"):
            raise ValueError("that is the logbook itself, not a store: it is never reset")
    if audit is not None and audit.store_entry(db_path) is not None:
        return
    if is_store_file(db_path):
        return
    raise ValueError(
        f"{db_path} is not a store Orto knows (the logbook has no record of it and it does "
        "not carry a store's tag); nothing was removed"
    )


def reset_store(db_path: str, audit: Any, name: str) -> list[str]:
    """Write the logbook record, mark the store as reset, remove its files. Returns the
    removed files. audit=None (no logbook) only removes the files."""
    if audit is not None:
        entry = audit.store_entry(db_path)  # raises if the list of stores was changed
        audit.register_store(  # raises on failure: then nothing is removed
            db_path,
            "reset",
            entry["instance"] if entry else None,
            entry["gen"] if entry else 0,
            STORE_RESET,
            "store_reset",
            name,
        )
    removed = []
    for path in store_files(db_path):
        os.remove(path)  # a symbolic link is removed itself, never what it points to
        removed.append(path)
    return removed
