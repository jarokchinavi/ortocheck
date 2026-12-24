"""Ask a person (F5): some actions wait for a person's YES before they may run.

A card line "needs a person for: <action>" (or a money limit "... need my OK" /
"needs a person for refunds over 100 EUR") makes such an action come back as
state "waiting" with an approval_id. A person answers YES or NO (admin token only: API or
the /approvals page). The helper then asks again with the same action, the same arguments,
the same session and the approval_id: only then, and only once, is it allowed.

An approval is bound to: helper + session + action + a keyed hash of the exact arguments
(canonical JSON). It is good for one action, and it expires (default 30 minutes; nobody
answering counts as NO). Approvals are kept in a small SQLite file like the customer
session store: keyed hashes only (never the arguments), key file 0600, refused when
missing, damaged or replaced (never resets by itself; `python -m orto reset-store
approvals --yes-i-am-sure` resets it on purpose and writes that to the logbook).
Only a short plain summary (action name, and the amount for money) is stored for the person.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from typing import Any

from orto.audit import AuditRecord, record_decision, register_reasons
from orto.util import get_logger

from .alerts import call_hook, finished
from .customer import TxStore, open_memory, open_sealed

LOGGER = get_logger()
DEFAULT_FILE = "orto_approvals.db"
DEFAULT_SECONDS = 30 * 60
MAX_WAITING = 1000  # more waiting approvals at once: new ones are refused (blocked)
MAX_WAITING_PER_HELPER = 10  # the same, per assistant (one busy assistant cannot bury the owner)
KEEP_SECONDS = 30 * 24 * 3600  # answered/used/expired rows are kept this long, then removed
STORE_TAG = b"orto-approval-store-v1"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY, binding TEXT NOT NULL, helper TEXT NOT NULL, job TEXT NOT NULL,
    tool TEXT NOT NULL, summary TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL,
    status TEXT NOT NULL, answered REAL
);
CREATE INDEX IF NOT EXISTS approvals_binding ON approvals (binding, status);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
APPROVAL_ID = re.compile(r"ap_[A-Za-z0-9_-]{16,64}")

SAID_YES = "A person said yes to this action."
SAID_NO = "A person said no to this action."
EXPIRED = "Blocked: nobody answered in time, so this counts as no."
USED = "A person's yes was used for this action (it works once)."
# the summary of an action that holds a card number or ID number starts its warning with
# this (see orto.job_card.rules SENSITIVE_MARKS): the Yes/No rows say so in the logbook
SENSITIVE_MARK_START = " (warning: this "
SAID_YES_SENSITIVE = "The owner said yes to an action with sensitive data (a card number, ID number, bank account number or warning word), once."
SAID_NO_SENSITIVE = (
    "The owner said no to an action with sensitive data (a card number, ID number, bank "
    "account number or warning word)."
)
register_reasons([SAID_YES, SAID_NO, EXPIRED, USED, SAID_YES_SENSITIVE, SAID_NO_SENSITIVE])


class ApprovalError(ValueError):
    """An answer that cannot be given (unknown id, already answered or expired)."""


class ApprovalsBusy(Exception):
    pass


class ApprovalStore(TxStore):
    def __init__(
        self, path: str | None = None, seconds: int = DEFAULT_SECONDS, audit: Any = None
    ) -> None:
        """path: SQLite file (None = memory only, a restart forgets every approval).
        seconds: how long a person has to answer (and the helper to use the YES)."""
        if type(seconds) is not int or not 60 <= seconds <= 24 * 3600:
            raise ValueError("approvals: the answer time must be 1 to 1440 minutes")
        if path is None:
            LOGGER.warning(
                "Approvals are kept in memory only: a restart forgets them (turn on the "
                "logbook or give approval_store=<file>)"
            )
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
        else:
            self._key, self._conn, _new, self._seal = open_sealed(
                path,
                _SCHEMA,
                STORE_TAG,
                "approval store",
                audit,
                "approvals",
                sealed_tables=("approvals",),
            )
        self.path = path
        self.seconds = seconds
        self.audit = audit
        self.max_waiting = MAX_WAITING
        self.max_waiting_per_helper = MAX_WAITING_PER_HELPER
        self.clock = time.time
        self._lock = threading.Lock()
        self.notify: Any = None  # phone alerts (orto.job_card.alerts): told when one waits

    # ---- helpers ------------------------------------------------------------------

    def binding(self, helper: str, session: Any, tool: str, args: Any) -> str:
        """Keyed hash of helper + session + action + the exact arguments (canonical JSON).
        Raises ValueError for arguments that are not plain JSON."""
        try:
            text = json.dumps(
                args, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("arguments are not plain JSON") from exc
        session = session if type(session) is str else ""
        data = json.dumps(["bind", helper, session, tool, text], ensure_ascii=True)
        return hmac.new(self._key, data.encode("ascii"), hashlib.sha256).hexdigest()

    def _sweep(self, db: sqlite3.Connection, now: float) -> list[tuple]:
        """Waiting or approved-but-unused approvals past their time become expired."""
        rows = db.execute(
            "SELECT helper, job, tool FROM approvals "
            "WHERE status IN ('waiting', 'approved') AND expires < ?",
            (now,),
        ).fetchall()
        if rows:
            db.execute(
                "UPDATE approvals SET status = 'expired' "
                "WHERE status IN ('waiting', 'approved') AND expires < ?",
                (now,),
            )
        db.execute(
            "DELETE FROM approvals WHERE status IN ('used', 'denied', 'expired') AND created < ?",
            (now - KEEP_SECONDS,),
        )
        return rows

    def _log(self, rows: list[tuple], allowed: bool, reason: str, rule: str) -> None:
        for helper, job, tool in rows:
            record_decision(
                self.audit,
                content=None,
                check="approval",
                allowed=allowed,
                reason=reason,
                rule=rule,
                risk=0.0 if allowed else 0.5,
                subject=tool,
                helper_id=helper,
                job_id=job,
            )

    # ---- the helper's side ----------------------------------------------------------

    def request(self, binding: str, helper: str, job: str, tool: str, summary: str) -> str:
        """A new waiting approval (or the one already waiting for exactly this action)."""
        now = self.clock()
        with self._tx() as db:
            expired = self._sweep(db, now)
            row = db.execute(
                "SELECT id FROM approvals WHERE binding = ? AND status = 'waiting'", (binding,)
            ).fetchone()
            new_count = 0
            if row is not None:
                approval_id = row[0]
            else:
                waiting = db.execute(
                    "SELECT COUNT(*) FROM approvals WHERE status = 'waiting'"
                ).fetchone()[0]
                mine = db.execute(
                    "SELECT COUNT(*) FROM approvals WHERE status = 'waiting' AND helper = ?",
                    (helper,),
                ).fetchone()[0]
                if waiting >= self.max_waiting or mine >= self.max_waiting_per_helper:
                    approval_id = None
                else:
                    approval_id = "ap_" + secrets.token_urlsafe(18)
                    db.execute(
                        "INSERT INTO approvals VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'waiting', NULL)",
                        (approval_id, binding, helper, job, tool, summary, now, now + self.seconds),
                    )
                    new_count = waiting + 1
        self._log(expired, False, EXPIRED, "approval_expired")  # pyright: ignore
        if approval_id is None:  # pyright: ignore
            raise ApprovalsBusy()
        if new_count:  # only the count goes out: never what the action is  # pyright: ignore
            call_hook(self.notify, "waiting", new_count)
        return approval_id  # pyright: ignore

    def use(self, approval_id: Any, binding: str) -> str:
        """The helper asks again with its approval_id. Returns one of: approved (now used
        up), waiting, denied, expired, used, mismatch, unknown."""
        if type(approval_id) is not str or not APPROVAL_ID.fullmatch(approval_id):
            return "unknown"
        now = self.clock()
        try:
            with self._tx() as db:
                expired = self._sweep(db, now)
                row = db.execute(
                    "SELECT binding, status, helper, job, tool FROM approvals WHERE id = ?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    outcome = "unknown"
                elif not hmac.compare_digest(row[0], binding):
                    outcome = "mismatch"
                elif row[1] == "approved":
                    db.execute("UPDATE approvals SET status = 'used' WHERE id = ?", (approval_id,))
                    outcome = "used" if self._used_before(approval_id, row[2:]) else "approved"
                else:
                    outcome = row[1]  # waiting, denied, expired, used
        except Exception as exc:  # the logbook could not record the use: fail closed
            LOGGER.error("Approval use could not be recorded", error_type=type(exc).__name__)
            return "unknown"
        self._log(expired, False, EXPIRED, "approval_expired")  # pyright: ignore
        return outcome  # pyright: ignore

    def _used_before(self, approval_id: str, row: tuple) -> bool:
        """Inside use(): the logbook remembers every used YES as a chained record (rule
        approval_used), so a YES works once even if an older copy of this store is put
        back. True if it was used before; otherwise records the use now (raises if the
        record cannot be written: the caller then refuses)."""
        audit = self.audit
        if audit is None or not hasattr(audit, "has_request"):
            return False
        tag = audit.keyed_label("approval", approval_id).replace(" ", "")
        if audit.has_request("approval_used", tag):
            LOGGER.error("A used approval was offered again (an older store copy?)")
            return True
        helper, job, tool = row
        audit.write(
            AuditRecord(
                check="approval", allowed=True, reason=USED, rule="approval_used",
                risk=0.0, subject=tool, helper_id=helper, job_id=job, request_id=tag,
            )
        )  # fmt: skip
        return False

    # ---- the person's side ----------------------------------------------------------

    def pending(self) -> list[dict[str, Any]]:
        """Approvals waiting for an answer, oldest first (no arguments, only the summary)."""
        now = self.clock()
        with self._tx() as db:
            expired = self._sweep(db, now)
            rows = db.execute(
                "SELECT id, helper, tool, summary, created, expires FROM approvals "
                "WHERE status = 'waiting' ORDER BY created, id"
            ).fetchall()
        self._log(expired, False, EXPIRED, "approval_expired")  # pyright: ignore
        return [
            {
                "approval_id": r[0],
                "helper_id": r[1],
                "tool": r[2],
                "summary": r[3],
                "seconds_left": max(0, int(r[5] - now)),
            }
            for r in rows  # pyright: ignore
        ]

    def answer(self, approval_id: Any, yes: bool) -> dict[str, Any]:
        """A person's YES or NO. Raises ApprovalError if it cannot be answered."""
        if type(approval_id) is not str or not APPROVAL_ID.fullmatch(approval_id):
            raise ApprovalError("There is no such approval.")
        if type(yes) is not bool:
            raise ApprovalError("The answer must be yes or no.")
        now = self.clock()
        with self._tx() as db:
            expired = self._sweep(db, now)
            row = db.execute(
                "SELECT helper, job, tool, summary, status FROM approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
            if row is not None and row[4] == "waiting":
                db.execute(
                    "UPDATE approvals SET status = ?, answered = ? WHERE id = ?",
                    ("approved" if yes else "denied", now, approval_id),
                )
        self._log(expired, False, EXPIRED, "approval_expired")  # pyright: ignore
        if row is None:  # pyright: ignore
            raise ApprovalError("There is no such approval.")
        if row[4] == "expired":  # pyright: ignore
            raise ApprovalError("This approval has expired (nobody answered in time).")
        if row[4] != "waiting":  # pyright: ignore
            raise ApprovalError("This approval was already answered.")
        finished(self.notify, "waiting", approval_id, "answered")
        sensitive = SENSITIVE_MARK_START in row[3]  # pyright: ignore
        if yes:
            self._log([row[:3]], True, SAID_YES_SENSITIVE if sensitive else SAID_YES,  # pyright: ignore
                      "approved_by_person")  # fmt: skip
        else:
            self._log([row[:3]], False, SAID_NO_SENSITIVE if sensitive else SAID_NO,  # pyright: ignore
                      "denied_by_person")  # fmt: skip
        return {
            "approval_id": approval_id,
            "helper_id": row[0],  # pyright: ignore
            "tool": row[2],  # pyright: ignore
            "summary": row[3],  # pyright: ignore
            "answer": "yes" if yes else "no",
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
