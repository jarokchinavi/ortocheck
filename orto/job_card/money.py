"""Day totals for job-card money limits, kept in a small SQLite file (standard library only).

Safe with concurrent use: each add runs inside one `BEGIN IMMEDIATE` transaction, so two
payments at the same moment (threads or processes) can never both slip under the limit.
The file is opened like the other stores (key file 0600, keyed tag, bound to this install,
write counter mirrored in the logbook; a missing or swapped half, or an older copy put back,
is refused, never reset by itself). A day-totals file from before stores had a key is
upgraded in place, so today's totals are kept. Day totals older than KEEP_DAYS are removed.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from .customer import StoreTx, open_sealed

DEFAULT_FILE = "orto_money_totals.db"
STORE_TAG = b"orto-money-totals-store-v1"
KEEP_DAYS = 90  # day totals older than this are removed
CLEANUP_EVERY = 24 * 3600

_SCHEMA = """
CREATE TABLE IF NOT EXISTS day_totals (
    helper_id TEXT NOT NULL,
    day TEXT NOT NULL,
    currency TEXT NOT NULL,
    cents INTEGER NOT NULL,
    PRIMARY KEY (helper_id, day, currency)
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


def today_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def month_start_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-01")


class MoneyStore:
    def __init__(self, path: str, audit: Any = None) -> None:
        self.path = path
        self._lock = threading.Lock()
        # a day-totals file from before stores had a key is upgraded in place (totals kept)
        self._key, self._conn, _new, self._seal = open_sealed(
            path,
            _SCHEMA,
            STORE_TAG,
            "money totals store",
            audit,
            "money",
            "day_totals",
            sealed_tables=("day_totals",),
        )
        self.keep_days = KEEP_DAYS
        self.clock = time.time
        self._last_cleanup = 0.0
        self.cleanup()

    def cleanup(self) -> int:  # pyright: ignore
        """Remove day totals older than keep_days (today's and recent ones stay)."""
        now = self.clock()
        cutoff = datetime.fromtimestamp(now, timezone.utc) - timedelta(days=self.keep_days)
        self._last_cleanup = now
        with StoreTx(self._seal, self._conn, self._lock) as db:
            return db.execute(
                "DELETE FROM day_totals WHERE day < ?", (cutoff.strftime("%Y-%m-%d"),)
            ).rowcount

    def _maybe_cleanup(self) -> None:
        if self.clock() - self._last_cleanup > CLEANUP_EVERY:
            self.cleanup()

    def add(
        self, helper_id: str, currency: str, cents: int, limit: int | None, force: bool = False
    ) -> bool:  # pyright: ignore
        """Add `cents` to today's total unless that would go over `limit` (None = no limit).
        force=True always adds. Returns True if added."""
        self._maybe_cleanup()
        day = today_utc()
        with StoreTx(self._seal, self._conn, self._lock) as db:
            row = db.execute(
                "SELECT cents FROM day_totals WHERE helper_id = ? AND day = ? AND currency = ?",
                (helper_id, day, currency),
            ).fetchone()
            total = row[0] if row else 0
            if not force and limit is not None and total + cents > limit:
                return False  # nothing changed
            db.execute(
                "INSERT INTO day_totals VALUES (?, ?, ?, ?) ON CONFLICT "
                "(helper_id, day, currency) DO UPDATE SET cents = cents + excluded.cents",
                (helper_id, day, currency, cents),
            )
            return True

    def add_multi(
        self,
        keys: list[tuple[str, int | None]],
        currency: str,
        cents: int,
        force: bool = False,
        month: list[tuple[str, int | None]] | None = None,
    ) -> bool:  # pyright: ignore
        """Add `cents` to today's total of every key, but only if no key would go over its
        limit (None = no limit); all or nothing, in one transaction. `month`: (key, limit)
        pairs whose total for this calendar month (UTC) plus `cents` must stay within the
        limit too. Returns True if added."""
        self._maybe_cleanup()
        day = today_utc()
        with StoreTx(self._seal, self._conn, self._lock) as db:
            if not force:
                for key, limit in month or ():
                    if limit is not None and self._month(db, key, currency) + cents > limit:
                        return False  # nothing changed
                for key, limit in keys:
                    row = db.execute(
                        "SELECT cents FROM day_totals "
                        "WHERE helper_id = ? AND day = ? AND currency = ?",
                        (key, day, currency),
                    ).fetchone()
                    if limit is not None and (row[0] if row else 0) + cents > limit:
                        return False  # nothing changed
            for key, _limit in keys:
                db.execute(
                    "INSERT INTO day_totals VALUES (?, ?, ?, ?) ON CONFLICT "
                    "(helper_id, day, currency) DO UPDATE SET cents = cents + excluded.cents",
                    (key, day, currency, cents),
                )
            return True

    @staticmethod
    def _month(db, key: str, currency: str) -> int:
        row = db.execute(
            "SELECT COALESCE(SUM(cents), 0) FROM day_totals "
            "WHERE helper_id = ? AND day >= ? AND currency = ?",
            (key, month_start_utc(), currency),
        ).fetchone()
        return int(row[0] or 0)

    def month_total(self, helper_id: str, currency: str) -> int:  # pyright: ignore
        """This calendar month's total (UTC) in cents."""
        with StoreTx(self._seal, self._conn, self._lock) as db:
            return self._month(db, helper_id, currency)

    def key_totals(self, key: str) -> dict[str, tuple[int, int]]:
        """currency -> (today's total, this calendar month's total) in cents for one key."""
        out: dict[str, tuple[int, int]] = {}
        with StoreTx(self._seal, self._conn, self._lock) as db:
            rows = db.execute(
                "SELECT currency, SUM(CASE WHEN day = ? THEN cents ELSE 0 END), SUM(cents) "
                "FROM day_totals WHERE helper_id = ? AND day >= ? GROUP BY currency",
                (today_utc(), key, month_start_utc()),
            ).fetchall()
        for cur, today, month in rows:  # pyright: ignore
            out[str(cur)] = (int(today or 0), int(month or 0))
        return out

    def last_day(self, helper_id: str) -> str | None:
        """The last day (YYYY-MM-DD) something was counted for this key (kept 90 days)."""
        with StoreTx(self._seal, self._conn, self._lock) as db:
            row = db.execute(
                "SELECT MAX(day) FROM day_totals WHERE helper_id = ?", (helper_id,)
            ).fetchone()
        return row[0] if row and row[0] else None  # pyright: ignore

    def total(self, helper_id: str, currency: str) -> int:
        """Today's total in cents."""
        with StoreTx(self._seal, self._conn, self._lock) as db:
            row = db.execute(
                "SELECT cents FROM day_totals WHERE helper_id = ? AND day = ? AND currency = ?",
                (helper_id, today_utc(), currency),
            ).fetchone()
        return row[0] if row else 0  # pyright: ignore

    def close(self) -> None:
        with self._lock:
            self._conn.close()
