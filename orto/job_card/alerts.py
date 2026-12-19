"""Phone/PC alerts for the dashboard owner (Web Push, D6c).

The alert store is a small sealed SQLite file like the other stores (key file 0600,
O_NOFOLLOW, a keyed tag, a write counter the logbook checks; `python -m orto reset-store
alerts --yes-i-am-sure` resets it on purpose). It keeps:
- Orto's own VAPID key pair, made here on first use (no account anywhere). The private key
  is encrypted with a key derived from the store key, so the database alone does not give it.
- one row per device that turned alerts on: the row id is a keyed hash of the push address;
  the push address, the device's keys and a plain label are encrypted (AES-GCM, the row id
  bound in), so a row changed or moved outside Orto is not used.

Alerts never carry customer data, links or amounts: only one of the fixed texts below.
Tapping one opens /dashboard (the login when logged out; "Waiting for you" for a waiting
thing); an alert never approves anything.

Alerts pile up (Owner, Dec 7): every waiting thing (an approval, a held link or payee, a
24 h loosening) gets its own alert with an OPAQUE tag (a keyed hash of its id; the id, IBAN,
host and amount never leave Orto). Every push also lists the tags still waiting ("open"); the
service worker closes any shown alert that is no longer in it, so finished things (answered,
expired, cancelled, in force) disappear by themselves. Alert limit (Dec 7): only
MAX_SHOWN item alerts are shown; the rest are counted in ONE summary alert (fixed tag, "N more
actions wait for your Yes or No."). One-off alerts (switched on, store reset, test, ...) each
stay as their own alert, outside the cap. Sending happens on a background thread from a small
queue: notify() never waits and never raises, so an alert that cannot be sent never blocks
or allows an action.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import queue
import threading
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from orto import webpush
from orto.audit import record_decision, register_reasons
from orto.util import get_logger

from .customer import TxStore, open_memory, open_sealed

LOGGER = get_logger()
DEFAULT_FILE = "orto_alerts.db"
STORE_TAG = b"orto-alert-store-v1"
MAX_DEVICES = 10
GAP_SECONDS = 60  # the same kind of alert at most once a minute
QUEUE_SIZE = 50
TTL_SECONDS = 3600
MAX_OPEN = 50  # tags of waiting things sent with every push (more than this are not tracked)
POLL_SECONDS = 30.0  # how often finished things (expired, in force) are noticed
MAX_SHOWN = 5  # item alerts shown one by one; every waiting thing beyond is only counted
SUMMARY_TAG = "wmore"  # fixed tag of the ONE summary alert (starts with "w": the service worker
# manages it like an item alert, so it must be in "open" while it applies)
ITEM_PAGE = "waiting"  # tapping an item alert opens "Waiting for you"

TITLE = "Orto"
TEXTS = {
    "limit_raise": "You saved a higher money limit. It starts in 24 hours; you can cancel it.",
    "site_trust": (
        "You saved a looser website rule (trusted list). It starts in 24 hours; you can cancel it."
    ),
    "payee_trust": (
        "You saved a new trusted payee (bank account). It starts in 24 hours; you can cancel it."
    ),
    "supplier_limit": (
        "You saved higher limits for a supplier. They start in 24 hours; you can cancel it."
    ),
    "recipient_trust": (
        "You saved a new trusted email address. It starts in 24 hours; you can cancel it."
    ),
    "check_off": (
        "You asked to switch a product off. It is switched off in 24 hours; you can cancel it."
    ),
    "word_remove": (
        "You asked to switch a warning word off. It is switched off in 24 hours; you can cancel it."
    ),
    "assistant_switch_on": (
        "You asked to switch on a new assistant. It starts in 24 hours; you can cancel it."
    ),
    "card_loosening": (
        "An assistant's rules file has a looser rule. It starts in 24 hours; you can cancel it."
    ),
    "store_reset": (
        "A money or trust store of Orto was reset. Every payment waits for your Yes until you "
        "log in again and save your money limits."
    ),
    "assistant_on": "A new assistant is now on. Open the dashboard to see its token once.",
    "new_device": "A new device logged in to your Orto dashboard. Not you? Change your password.",
    "report_failed": "The monthly Orto report could not be emailed.",
    "test": "Alerts are on for this device.",
}


OUTCOMES = {
    "answered": "Done: answered.",
    "cancelled": "Cancelled.",
    "expired": "Expired.",
    "in_force": "Now in force.",
    "finished": "No longer waiting.",  # cause not known for sure: never guess one
}


def waiting_text(count: int) -> str:
    count = max(1, min(int(count), 999))
    if count == 1:
        return "1 action waits for your Yes or No."
    return f"{count} actions wait for your Yes or No."


def more_text(count: int) -> str:
    count = max(1, min(int(count), 999))
    if count == 1:
        return "1 more action waits for your Yes or No."
    return f"{count} more actions wait for your Yes or No."


def alert_text(kind: str, count: int = 1) -> str:
    if kind == "more":
        return more_text(count)
    return waiting_text(count) if kind == "waiting" else TEXTS[kind]


REASONS = {
    "alerts_device_added": "You turned on phone/PC alerts on a device.",
    "alerts_device_removed": "You removed a device from phone/PC alerts.",
    "alerts_device_gone": "A device's alerts were switched off in its browser; Orto forgot it.",
}
register_reasons(REASONS.values())

_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""

_DAMAGED = (
    "alert store: it was changed outside Orto (damaged or tampered); Orto will not guess. To "
    "reset on purpose, stop Orto and run: python -m orto reset-store alerts --yes-i-am-sure "
    "(this is written to the logbook; every device must turn alerts on again)."
)


def finished(hook: Any, kind: str, item: Any, how: str) -> None:
    """Tell the alerts (if any) that one waiting thing is finished. Never raises."""
    try:
        if hook is not None and hasattr(hook, "finished"):
            hook.finished(kind, item, how)
    except Exception as exc:  # noqa: BLE001
        LOGGER.error("Phone alert hook failed", error_type=type(exc).__name__)


class AlertError(ValueError):
    """A plain-words reason a device could not be added."""


def call_hook(hook: Any, kind: str, count: int = 1) -> None:
    """Tell the alerts (if any) that something happened. Never raises."""
    if hook is None:
        return
    try:
        hook(kind, count)
    except Exception as exc:  # noqa: BLE001 (an alert must never change a decision)
        LOGGER.error("Phone alert hook failed", error_type=type(exc).__name__)


class AlertStore(TxStore):
    def __init__(self, path: str | None = None, audit: Any = None) -> None:
        if path is None:
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
        else:
            self._key, self._conn, _new, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "alert store", audit, "alerts"
            )
        self.path = path
        self.audit = audit
        self._lock = threading.Lock()
        with self._tx() as db:  # a damaged store refuses to start
            self._private = self._load_vapid(db)
            for row in db.execute("SELECT id, body FROM devices").fetchall():
                self._open_row(row[0], row[1])

    def _sub(self, label: str) -> bytes:
        return hmac.new(self._key, label.encode("ascii"), hashlib.sha256).digest()[:16]

    def _seal_bytes(self, label: str, data: bytes, aad: bytes) -> str:
        nonce = os.urandom(12)
        return base64.b64encode(nonce + AESGCM(self._sub(label)).encrypt(nonce, data, aad)).decode()

    def _open_bytes(self, label: str, text: str, aad: bytes) -> bytes:
        try:
            raw = base64.b64decode(text, validate=True)
            return AESGCM(self._sub(label)).decrypt(raw[:12], raw[12:], aad)
        except (ValueError, InvalidTag):
            raise ValueError(_DAMAGED)

    # ---- Orto's own VAPID key -----------------------------------------------------------

    def _load_vapid(self, db):
        row = db.execute("SELECT v FROM meta WHERE k = 'vapid'").fetchone()
        if row is None:
            had = db.execute("SELECT 1 FROM meta WHERE k = 'had_vapid'").fetchone()
            if had is not None or db.execute("SELECT 1 FROM devices").fetchone() is not None:
                raise ValueError(_DAMAGED)  # the key was deleted outside Orto
            key = webpush.new_private_key()
            sealed = self._seal_bytes("vapid", webpush.private_bytes(key), b"vapid")
            db.execute("INSERT INTO meta VALUES ('vapid', ?)", (sealed,))
            db.execute("INSERT INTO meta VALUES ('had_vapid', '1')")
            return key
        return webpush.private_from_bytes(self._open_bytes("vapid", str(row[0]), b"vapid"))

    @property
    def private_key(self):
        return self._private

    def public_key(self) -> str:
        """Orto's VAPID public key (base64url), for the browser's subscribe call."""
        return webpush.b64u(webpush.public_bytes(self._private))

    # ---- devices -------------------------------------------------------------------------

    def item_tag(self, kind: str, item: str) -> str:
        """The opaque tag of one waiting thing: a keyed hash, never the id itself. Starts with
        "w" (item alerts); one-off alerts get a random tag starting with "o"."""
        data = f"item:{kind}:{item}".encode()
        return "w" + hmac.new(self._key, data, hashlib.sha256).hexdigest()[:24]

    def _device_id(self, endpoint: str) -> str:
        data = ("device:" + endpoint).encode("ascii")
        return hmac.new(self._key, data, hashlib.sha256).hexdigest()[:32]

    def _open_row(self, device_id: str, body: str) -> dict[str, Any]:
        data = self._open_bytes("device", body, ("device:" + device_id).encode())
        try:
            return json.loads(data)
        except ValueError:
            raise ValueError(_DAMAGED)

    def add(
        self, endpoint: Any, p256dh: Any, auth: Any, label: str, now: float | None = None
    ) -> str:
        """Keep one device's subscription. Returns its id; raises AlertError."""
        problem = webpush.endpoint_problem(endpoint)
        if problem:
            raise AlertError(problem)
        try:
            ua_public = webpush.unb64u(p256dh)
            webpush.public_from_bytes(ua_public)
            secret = webpush.unb64u(auth)
        except (ValueError, TypeError):
            raise AlertError("The browser sent keys Orto cannot use.")
        if len(secret) != 16:
            raise AlertError("The browser sent keys Orto cannot use.")
        device_id = self._device_id(endpoint)
        made = time.time() if now is None else now
        body = json.dumps(
            {"endpoint": endpoint, "p256dh": webpush.b64u(ua_public), "auth": webpush.b64u(secret),
             "label": label[:80], "made": made},
            separators=(",", ":"),
        )  # fmt: skip
        sealed = self._seal_bytes("device", body.encode(), ("device:" + device_id).encode())
        with self._tx() as db:
            known = db.execute("SELECT 1 FROM devices WHERE id = ?", (device_id,)).fetchone()
            count = db.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            if known is None and count >= MAX_DEVICES:
                raise AlertError(f"At most {MAX_DEVICES} devices can get alerts. Remove one first.")
            db.execute(
                "INSERT INTO devices VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET body = excluded.body",
                (device_id, sealed),
            )
        self._log("alerts_device_added")
        return device_id

    def _rows(self) -> list[tuple[str, dict[str, Any]]]:
        with self._tx() as db:
            rows = db.execute("SELECT id, body FROM devices ORDER BY id").fetchall()
        out = []
        for device_id, body in rows:
            try:
                out.append((device_id, self._open_row(device_id, body)))
            except ValueError:  # noqa: PERF203
                LOGGER.error("Alert store: a device row was changed outside Orto; not used")
        return out

    def devices(self) -> list[dict[str, Any]]:
        """id, label and when, newest first (never the push address)."""
        items = [
            {"id": i, "label": d.get("label", ""), "made": d.get("made", 0)}
            for i, d in self._rows()
        ]
        return sorted(items, key=lambda d: -float(d["made"] or 0))

    def subscriptions(self) -> list[tuple[str, str, bytes, bytes]]:
        """(id, endpoint, p256dh, auth) of every device, for sending."""
        out = []
        for device_id, d in self._rows():
            try:
                out.append(
                    (
                        device_id,
                        d["endpoint"],
                        webpush.unb64u(d["p256dh"]),
                        webpush.unb64u(d["auth"]),
                    )
                )
            except (KeyError, ValueError):  # noqa: PERF203
                LOGGER.error("Alert store: a device row cannot be read; not used")
        return out

    def remove(self, device_id: Any, rule: str = "alerts_device_removed") -> bool:
        if type(device_id) is not str or len(device_id) != 32:
            return False
        with self._tx() as db:
            gone = db.execute("DELETE FROM devices WHERE id = ?", (device_id,)).rowcount
        if gone:
            self._log(rule)
        return bool(gone)

    def _log(self, rule: str) -> None:
        record_decision(
            self.audit, content=None, check="alerts", allowed=True, reason=REASONS[rule],
            rule=rule, risk=0.0, subject="dashboard",
        )  # fmt: skip

    def close(self) -> None:
        self._conn.close()


class Alerts:
    """Sends the fixed alert texts to every device, on a background thread.

    Waiting things come from `watch(kind, source)`: source() returns the ids of the things of
    that kind that wait right now. A hook call for such a kind (or "sync") only says "look
    again": the worker then alerts every thing not alerted yet (once per thing, never twice)
    and, when something it alerted has finished, replaces its alert by a quiet outcome note. A kind with no watcher
    (or a one-off kind) works as before: one alert, at most once a minute per kind."""

    def __init__(self, store: AlertStore, sender: Any, contact: str) -> None:
        self.store, self.sender, self.contact = store, sender, contact
        self.clock = time.monotonic
        self.gap = GAP_SECONDS
        self.poll = POLL_SECONDS
        self._last: dict[str, float] = {}
        self._sources: dict[str, Any] = {}
        self._sent: dict[str, tuple[str, str]] = {}  # tag -> (kind, id): alerted, not finished
        self._extra: set[str] = set()  # tags of waiting things beyond the cap (counted, not alerted)
        self._more_n = 0  # the number the summary alert shows now (0: no summary)
        self._how: dict[tuple[str, str], str] = {}  # (kind, id) -> how it finished (a hint)
        self._queue: queue.Queue = queue.Queue(maxsize=QUEUE_SIZE)
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None
        self._poller: threading.Thread | None = None
        self._ids: dict[str, str] = {}
        self.failures = 0

    def __call__(self, kind: str, count: int = 1) -> None:
        self.notify(kind, count)

    def watch(self, kind: str, source: Any) -> None:
        """source() -> ids of the things of this kind that wait now."""
        self._sources[kind] = source

    def notify(self, kind: str, count: int = 1, device: str | None = None) -> None:
        """Queue one alert; returns at once and never raises. `device`: only that one."""
        try:
            watched = kind in self._sources
            if kind not in ("waiting", "sync") and kind not in TEXTS:
                return
            if kind == "sync" and not self._sent and not self._more_n:
                return  # nothing was alerted: nothing to close
            now = self.clock()
            with self._lock:
                if kind != "test" and not watched and kind != "sync":
                    last = self._last.get(kind)
                    if last is not None and now - last < self.gap:
                        return  # the same alert went out less than a minute ago
                    self._last[kind] = now
                self._start_threads()
            self._queue.put_nowait((kind, int(count), device))
        except queue.Full:
            LOGGER.warning("Phone alerts: too many at once; one was skipped")
        except Exception as exc:  # noqa: BLE001 (an alert must never change a decision)
            LOGGER.error("Phone alert not queued", error_type=type(exc).__name__)

    def _start_threads(self) -> None:
        if self._worker is None or not self._worker.is_alive():
            self._worker = threading.Thread(target=self._run, name="orto-alerts", daemon=True)
            self._worker.start()
        if self._sources and (self._poller is None or not self._poller.is_alive()):
            self._poller = threading.Thread(target=self._tick, name="orto-alerts-sync", daemon=True)
            self._poller.start()

    def _tick(self) -> None:
        while True:
            time.sleep(self.poll)
            if self._sent or self._more_n:
                try:
                    self._queue.put_nowait(("sync", 1, None))
                except queue.Full:
                    pass

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until every queued alert was tried (for checks)."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self._queue.unfinished_tasks == 0:
                return True
            time.sleep(0.01)
        return False

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            try:
                kind = item[0]
                if kind == "sync":
                    self.sync_now()
                elif kind in self._sources:
                    self.scan_now(kind, item[2])
                else:
                    self.send_now(*item)
            except Exception as exc:  # noqa: BLE001
                LOGGER.error("Phone alert failed", error_type=type(exc).__name__)
            finally:
                self._queue.task_done()

    # ---- waiting things ---------------------------------------------------------------

    def _open_tags(self) -> dict[str, str] | None:
        """tag -> kind of everything that waits now; None if any source cannot be read (then
        nothing is closed: a failure must not hide a waiting thing)."""
        out: dict[str, str] = {}
        self._ids = ids = {}
        for kind, source in self._sources.items():
            try:
                for item in source():
                    tag = self.store.item_tag(kind, str(item))
                    out[tag] = kind
                    ids[tag] = str(item)
            except Exception as exc:  # noqa: BLE001
                LOGGER.error("Phone alerts: waiting list unreadable", error_type=type(exc).__name__)
                return None
        return out

    def scan_now(self, kind: str, device: str | None = None) -> int:
        """Alert every waiting thing of this kind that was not alerted yet. Returns sends."""
        waiting = self._open_tags()
        if waiting is None:
            return 0
        ids = dict(self._ids)
        sent = 0
        for tag, k in waiting.items():
            if k != kind or tag in self._sent or tag in self._extra:
                continue
            # Alert limit (Owner, Dec 7): at most MAX_SHOWN item alerts. Once any thing is
            # counted in the summary, newcomers are counted too. A shown thing that finishes
            # NEVER promotes a hidden one into its own alert (calm and simple): the summary
            # number covers the hidden ones until they are finished.
            if len(self._sent) >= MAX_SHOWN or self._extra:
                self._extra.add(tag)
                continue
            self._sent[tag] = (kind, ids[tag])
            sent += self._push(
                self.payload(kind, 1, tag=tag, opened=self._opened(waiting)), device
            )
        return sent + self._summary(waiting)

    def _opened(self, waiting: dict[str, str]) -> list[str]:
        """Tags still waiting, for the service worker; the summary (if any) first so the
        worker never closes it."""
        head = [SUMMARY_TAG] if self._more_n or self._extra else []
        return head + list(waiting)[:MAX_OPEN]

    def _summary(self, waiting: dict[str, str]) -> int:
        """Keep the ONE summary alert in step with the hidden things still waiting: a normal
        alert when the number goes up (or first appears), a quiet update when it goes down,
        a quiet "No longer waiting." note when none are left."""
        self._extra &= set(waiting)
        live = len(self._extra)
        if live == self._more_n:
            return 0
        before, self._more_n = self._more_n, live
        opened = self._opened(waiting)
        if live == 0:
            data = self.payload("done", 1, tag=SUMMARY_TAG, opened=opened, how="finished")
        else:
            data = self.payload("more", live, tag=SUMMARY_TAG, opened=opened, quiet=live < before)
        return self._push(data, None)

    def finished(self, kind: str, item: Any, how: str) -> None:
        """A watched thing was answered / cancelled (a hint for the quiet note); then sync."""
        try:
            if how in OUTCOMES and kind in self._sources:
                if len(self._how) > 200:
                    self._how.clear()
                self._how[(kind, str(item))] = how
            self.notify("sync")
        except Exception as exc:  # noqa: BLE001 (an alert must never change a decision)
            LOGGER.error("Phone alert not queued", error_type=type(exc).__name__)

    def sync_now(self) -> int:
        """Things finished: each one's alert is REPLACED (same tag) by a short quiet outcome
        note, and the push lists what still waits. A note is a visible notification, so
        browsers that need one per push (iPhone, Chrome) are content; the service worker
        closes notes at the next push or when tapped."""
        waiting = self._open_tags()
        if waiting is None:
            return 0
        sent = 0
        for tag in [t for t in self._sent if t not in waiting]:
            kind, item = self._sent.pop(tag)
            how = self._how.pop((kind, item), None) or "finished"
            data = self.payload("done", 1, tag=tag, opened=self._opened(waiting), how=how)
            sent += self._push(data, None)
        return sent + self._summary(waiting)

    # ---- sending ----------------------------------------------------------------------

    def payload(
        self, kind: str, count: int = 1, tag: str | None = None,
        opened: list[str] | None = None, how: str | None = None, quiet: bool = False,
    ) -> bytes:  # fmt: skip
        data: dict[str, Any] = {"title": TITLE, "kind": kind}
        if kind == "done":
            data["body"] = OUTCOMES[how or "finished"]
            data["silent"] = True  # quiet: replaces the alert, no sound, no renotify
        else:
            data["body"] = alert_text(kind, count)
            if quiet:
                data["silent"] = True  # the summary number went down: no sound
        if kind == "done" or kind == "more" or kind in self._sources:
            data["tag"] = tag or ""
        else:
            data["tag"] = "o" + os.urandom(8).hex()  # a one-off: always its own alert
        if kind in self._sources or kind == "more":
            data["page"] = ITEM_PAGE
        if opened is None:
            current = self._open_tags()
            opened = list(current)[:MAX_OPEN] if current is not None else None
        if opened is not None:
            data["open"] = opened
        return json.dumps(data, separators=(",", ":")).encode("utf-8")

    def send_now(self, kind: str, count: int = 1, device: str | None = None) -> int:
        """Send a one-off alert to every device (or one); returns how many took it."""
        return self._push(self.payload(kind, count), device)

    def _push(self, data: bytes, device: str | None) -> int:
        """Never raises for a single device: its failure is logged and the next is tried."""
        sent = 0
        for device_id, endpoint, ua_public, auth in self.store.subscriptions():
            if device is not None and device_id != device:
                continue
            try:
                headers, body = webpush.build_request(
                    endpoint, ua_public, auth, data, self.store.private_key, self.contact,
                    TTL_SECONDS,
                )  # fmt: skip
                self.sender.send(endpoint, headers, body)
                sent += 1
            except webpush.SubscriptionGone:
                self.store.remove(device_id, "alerts_device_gone")
            except Exception as exc:  # noqa: BLE001 (network, refused endpoint, anything)
                self.failures += 1
                LOGGER.warning("Phone alert not sent", error_type=type(exc).__name__)
        return sent
