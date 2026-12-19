"""Only my links (E-LINKS): the business's trusted and blocked website lists.

assistant rules line "only my links" blocks any link whose website is not trusted: the card's
own websites and email domains, plus the websites on this TRUSTED list. Websites on the
BLOCKED list are blocked too (also when the card names them). The lists are kept in a
small sealed SQLite file like the money limit store (key file 0600, a keyed tag that ties
the file to its key, a write counter the logbook checks; never resets by itself; `python
-m orto reset-store sites --yes-i-am-sure` resets it on purpose).

Looser takes 24 hours, stricter works at once (like raising a money limit):
- trusting a website: "pending" for 24 hours, then active; a person can cancel it before;
- moving a website from the blocked list to the trusted list (one step): pending 24
  hours; the website stays BLOCKED until the move is active;
- taking a website off the blocked list: pending 24 hours, cancellable;
- taking a website off the trusted list, or adding one to the blocked list: at once (a
  pending trust of that website is replaced).

A link that is blocked only because its website is not trusted (or is on the blocked
list) is "held": the action waits as an approval (orto.job_card.approvals) bound to that
exact action, and the held row says (encrypted) which websites it is about, so a person can choose
"Allow this once" (Are you sure?) or "Always trust this website". Danger links (code
links, look-alikes, bad domains, ...) are never held: they stay blocked, no choice.

Damage: the whole state (both lists, every change, every held link) is covered by one
keyed digest with a version counter, changed in the same transaction. A deleted, changed
or older copied-back row is refused: links are blocked instead of guessed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from orto.agent_guard.links import SHORTENERS
from orto.audit import record_decision, register_reasons
from orto.util import get_logger

from .alerts import call_hook, finished
from .card import SHARED_DOMAINS, is_shared_domain
from .customer import SealedStore, open_memory, open_sealed
from .suggest import USED

LOGGER = get_logger()
DEFAULT_FILE = "orto_trusted_sites.db"
STORE_TAG = b"orto-trusted-sites-store-v1"
WAIT_SECONDS = 24 * 3600
MAX_SITES = 1000  # per list
MAX_HELD = 1000  # held links at once; more: the link is blocked without a choice
MAX_HOSTS_PER_HOLD = 10
HELD_KEEP_SECONDS = 2 * 24 * 3600  # longer than any approval lives (at most 24 hours)
HISTORY_SECONDS = 365 * 24 * 3600  # finished changes are kept a year
_SCHEMA = """
CREATE TABLE IF NOT EXISTS sites (
    host TEXT NOT NULL, list TEXT NOT NULL, added REAL NOT NULL, PRIMARY KEY (host, list)
);
CREATE TABLE IF NOT EXISTS changes (
    id TEXT PRIMARY KEY, host TEXT NOT NULL, kind TEXT NOT NULL, first_seen REAL NOT NULL,
    active_at REAL NOT NULL, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS held (
    approval_id TEXT PRIMARY KEY, helper TEXT NOT NULL, job TEXT NOT NULL,
    body TEXT NOT NULL, created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
CHANGE_ID = re.compile(r"sc_[A-Za-z0-9_-]{16,40}")
APPROVAL_ID = re.compile(r"ap_[A-Za-z0-9_-]{16,64}")
_HOST_RX = re.compile(r"(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
# review finding 16: hosting hosts where anyone can put a page (trusting one would trust
# every page on it); with SHARED_DOMAINS and public suffixes (co.nl, com.de), and any parent
# of these (amazonaws.com, google.com), they cannot be trusted as a whole
HOSTING_HOSTS = frozenset({
    "s3.amazonaws.com", "r2.dev", "wixsite.com", "sites.google.com", "storage.googleapis.com",
    "googleusercontent.com", "blob.core.windows.net", "web.core.windows.net",
    "dropboxusercontent.com", "githubusercontent.com", "myshopify.com", "wordpress.com",
    "weebly.com", "squarespace.com", "webflow.io", "framer.app", "surge.sh", "carrd.co",
    "notion.site", "jimdosite.com", "godaddysites.com", "square.site", "translate.goog",
    "docs.google.com", "forms.gle", "page.link",
})  # fmt: skip
_URL_RX = re.compile(r"https?://([^/?#\s]{1,300})(?:[/?#][^\s]*)?", re.IGNORECASE)

KINDS = {
    "trust": "trust this website",
    "move": "move this website from the blocked list to the trusted list",
    "unblock": "take this website off the blocked list",
}
TRUST_PENDING = "A person asked to trust a website; it is trusted after 24 hours."
MOVE_PENDING = (
    "A person asked to move a website from the blocked list to the trusted list; it stays "
    "blocked for 24 hours."
)
UNBLOCK_PENDING = (
    "A person asked to take a website off the blocked list; it stays blocked for 24 hours."
)
CHANGE_ACTIVE = "A trusted-website change is now active (24 hours have passed)."
CHANGE_CANCELLED = "A person cancelled a waiting trusted-website change."
UNTRUSTED = "A person took a website off the trusted list; this applies at once."
BLOCKED = "A person added a website to the blocked list; this applies at once."
CHANGES_HELD = (
    "The dashboard password was reset: every waiting trusted-website change waits at least "
    "24 hours from the reset."
)
register_reasons(
    [TRUST_PENDING, MOVE_PENDING, UNBLOCK_PENDING, CHANGE_ACTIVE, CHANGE_CANCELLED, UNTRUSTED,
     BLOCKED, CHANGES_HELD]
)  # fmt: skip
_PENDING_TEXT = {"trust": TRUST_PENDING, "move": MOVE_PENDING, "unblock": UNBLOCK_PENDING}
_PENDING_RULE = {
    "trust": "site_trust_pending",
    "move": "site_move_pending",
    "unblock": "site_unblock_pending",
}
_DAMAGED = (
    "trusted website store: a row was changed, deleted or copied back outside Orto (damaged "
    "or tampered); Orto will not guess which websites are trusted. To reset on purpose, stop "
    "Orto and run: python -m orto reset-store sites --yes-i-am-sure (this is written to the "
    "logbook)."
)


class SiteError(ValueError):
    """A plain-words reason a change cannot be made."""


class SiteBlockedError(SiteError):
    """The website is on the blocked list: trusting it must move it (say so first)."""


def normalize_host(text: Any, for_trust: bool = False) -> str:
    """A website name as kept on the lists (lowercase ASCII, no scheme, path, port or
    trailing dot; '*.' is dropped: an entry always covers its sub-domains). Raises
    SiteError. for_trust: also refuse names that are shared by many people (free mail,
    hosting platforms), link shorteners and punycode names."""
    if type(text) is not str:
        raise SiteError("Give a website name like shop.example.")
    host = text.strip()
    m = _URL_RX.fullmatch(host)
    if m is not None:
        host = m.group(1)
    host = host.lower().rstrip(".").removeprefix("*.")
    if "@" in host or ":" in host:
        raise SiteError("Give only the website name (no name@ part and no port).")
    if not host.isascii() or not _HOST_RX.fullmatch(host):
        raise SiteError("That is not a website name (use plain letters, like shop.example).")
    if for_trust:
        everyone = SHARED_DOMAINS | HOSTING_HOSTS
        if (
            host in everyone
            or is_shared_domain(host)
            or any(name.endswith("." + host) for name in everyone)
        ):
            raise SiteError(
                f"{host} is shared by many people (free mail or a hosting platform), so it "
                "cannot be trusted as a whole. Trust your own name on it instead."
            )
        if host in SHORTENERS:
            raise SiteError(f"{host} is a link shortener; it hides where a link goes.")
        if "xn--" in host:
            raise SiteError(
                "International (punycode) website names cannot be trusted here, because they "
                "are often look-alikes."
            )
    return host


def covers(host: str, entries: Any) -> bool:
    return any(host == e or host.endswith("." + e) for e in entries)


class TrustedSites(SealedStore):
    def __init__(
        self, path: str | None = None, audit: Any = None, memory_only: bool = False
    ) -> None:
        """path: SQLite file. memory_only=True: no file (a restart forgets both lists)."""
        if path is None:
            if not memory_only:
                raise ValueError(
                    "trusted website store: give a file (memory_only=True keeps nothing)"
                )
            self._key, self._conn, self._seal = open_memory(_SCHEMA)
            created = True
        else:
            self._key, self._conn, created, self._seal = open_sealed(
                path, _SCHEMA, STORE_TAG, "trusted website store", audit, "sites"
            )
        self.path = path
        self.audit = audit
        self.wait_seconds = WAIT_SECONDS
        self.clock = time.time
        self._lock = threading.Lock()
        self.notify: Any = None  # phone alerts (orto.job_card.alerts)
        self._open_state(created, _DAMAGED, lambda db: self._save(db, 0))

    # ---- keyed digest -----------------------------------------------------------------

    @staticmethod
    def _rows(db) -> tuple[list, list, list]:
        sites = [
            list(r) for r in db.execute("SELECT host, list, added FROM sites ORDER BY list, host")
        ]
        changes = [
            list(r)
            for r in db.execute(
                "SELECT id, host, kind, first_seen, active_at, status FROM changes ORDER BY id"
            )
        ]
        held = [
            list(r)
            for r in db.execute(
                "SELECT approval_id, helper, job, body, created FROM held ORDER BY approval_id"
            )
        ]
        return sites, changes, held

    def _digest(self, version: int, sites, changes, held) -> str:
        return self._mac("trusted-sites", version, sites, changes, held)

    def _load(self, db) -> tuple[int, list, list, list]:
        """(version, sites, changes, held), checked against the keyed digest."""
        row = db.execute("SELECT v FROM meta WHERE k = 'state'").fetchone()
        if row is None or ":" not in str(row[0]):
            raise ValueError(_DAMAGED)
        version_text, digest = str(row[0]).split(":", 1)
        if not version_text.isdigit():
            raise ValueError(_DAMAGED)
        version = int(version_text)
        sites, changes, held = self._rows(db)
        if not hmac.compare_digest(digest, self._digest(version, sites, changes, held)):
            raise ValueError(_DAMAGED)
        return version, sites, changes, held

    def _save(self, db, version: int) -> None:
        sites, changes, held = self._rows(db)
        digest = self._digest(version + 1, sites, changes, held)
        db.execute(
            "INSERT INTO meta VALUES ('state', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
            (f"{version + 1}:{digest}",),
        )

    # ---- inside one transaction -------------------------------------------------------

    def _activate(self, db, changes: list, now: float, events: list) -> bool:
        """Pending changes whose 24 hours have passed become active. True if any did."""
        done = False
        for cid, host, kind, _first, active_at, status in changes:
            if status != "pending" or active_at > now:
                continue
            if kind in ("move", "unblock"):
                db.execute("DELETE FROM sites WHERE host = ? AND list = 'blocked'", (host,))
            if kind in ("trust", "move"):
                db.execute(
                    "INSERT INTO sites VALUES (?, 'trusted', ?) ON CONFLICT DO NOTHING",
                    (host, now),
                )
            db.execute("UPDATE changes SET status = 'active' WHERE id = ?", (cid,))
            events.append(("site_change_active", CHANGE_ACTIVE, host, True))
            done = True
        return done

    def _cleanup(self, db, now: float) -> None:
        db.execute(
            "DELETE FROM changes WHERE status != 'pending' AND first_seen < ?",
            (now - HISTORY_SECONDS,),
        )
        db.execute("DELETE FROM held WHERE created < ?", (now - HELD_KEEP_SECONDS,))

    @staticmethod
    def _on(sites: list, which: str) -> list[str]:
        return [h for h, lst, _a in sites if lst == which]

    def _replace_pending(self, db, changes: list, host: str, kinds: tuple) -> None:
        for cid, h, kind, _f, _a, status in changes:
            if h == host and status == "pending" and kind in kinds:
                db.execute("UPDATE changes SET status = 'replaced' WHERE id = ?", (cid,))

    def _log(self, events: list) -> None:
        for rule, reason, host, allowed in events:
            record_decision(
                self.audit, content=None, check="trusted_sites", allowed=allowed,
                reason=reason, rule=rule, risk=0.3, subject=host,
            )  # fmt: skip

    # ---- the guard's side ---------------------------------------------------------------

    def lists(self) -> tuple[frozenset[str], frozenset[str]]:
        """(trusted, blocked) website names in force now (a change whose 24 hours have
        passed is made active here). Raises ValueError if the store was changed outside
        Orto (the caller then blocks)."""
        now = self.clock()
        events: list = []
        with self._tx() as db:
            version, sites, changes, _held = self._load(db)
            if self._activate(db, changes, now, events):
                self._save(db, version)
                sites, _c, _h = self._rows(db)
        self._log(events)
        return frozenset(self._on(sites, "trusted")), frozenset(self._on(sites, "blocked"))

    def hold(
        self, approval_id: str, helper: str, job: str, hosts: list[str], blocked: list[str],
        similar: dict[str, str] | None = None,
    ) -> None:
        """Remember that this approval is a held link (so it can be shown with both
        choices, and "allow once" asks "Are you sure?"). Raises on any failure: the caller
        then blocks without a choice."""
        if type(approval_id) is not str or not APPROVAL_ID.fullmatch(approval_id):
            raise SiteError("bad approval id")
        hosts = [h for h in dict.fromkeys(hosts) if type(h) is str][:MAX_HOSTS_PER_HOLD]
        blocked = [h for h in dict.fromkeys(blocked) if type(h) is str][:MAX_HOSTS_PER_HOLD]
        now = self.clock()
        with self._tx() as db:
            version, _s, _c, held = self._load(db)
            if any(r[0] == approval_id for r in held):
                return
            self._cleanup(db, now)
            count = db.execute("SELECT COUNT(*) FROM held").fetchone()[0]
            if count >= MAX_HELD:
                raise SiteError("too many held links")
            near = {str(h): str(r)[:120] for h, r in (similar or {}).items() if h in hosts}
            body = self._seal_held(
                approval_id, {"hosts": hosts, "blocked": blocked, "similar": near}
            )
            db.execute(
                "INSERT INTO held VALUES (?, ?, ?, ?, ?)", (approval_id, helper, job, body, now)
            )
            self._save(db, version)

    # ---- the person's side --------------------------------------------------------------

    def overview(self) -> dict[str, Any]:
        """Both lists in force and every waiting change (for the dashboard / admin API)."""
        trusted_now, blocked_now = self.lists()
        now = self.clock()
        with self._tx() as db:
            _v, sites, changes, _held = self._load(db)
        added = {(h, lst): a for h, lst, a in sites}
        pending = sorted((c for c in changes if c[5] == "pending"), key=lambda c: c[3])
        return {
            "trusted": [{"host": h, "since": added[(h, "trusted")]} for h in sorted(trusted_now)],
            "blocked": [{"host": h, "since": added[(h, "blocked")]} for h in sorted(blocked_now)],
            "pending": [
                {
                    "change_id": c[0],
                    "host": c[1],
                    "kind": c[2],
                    "what": KINDS[c[2]],
                    "seconds_left": max(0, int(c[4] - now)),
                }
                for c in pending
            ],
        }

    def suggest(self, q: Any) -> list[dict[str, Any]]:
        """Trusted websites (and waiting ones) that start with or hold what was typed.
        "exact": the typed website is that entry. Raises ValueError if damaged."""
        from .suggest import pick

        try:
            typed = normalize_host(q)
        except SiteError:
            typed = ""
        view = self.overview()
        hosts = [i["host"] for i in view["trusted"]]
        hosts += [c["host"] for c in view["pending"] if c["kind"] in ("trust", "move")]
        return pick(q, ((h, h, h == typed) for h in sorted(set(hosts))))

    def trust(self, host: Any, move_from_blocked: bool = False) -> dict[str, Any]:
        """Start trusting a website: pending for 24 hours (cancellable). If it is on the
        blocked list, SiteBlockedError unless move_from_blocked=True: then it is moved
        blocked -> trusted in one step, and stays blocked until the move is active."""
        host = normalize_host(host, for_trust=True)
        now = self.clock()
        events: list = []
        new = False
        with self._tx() as db:
            version, sites, changes, _held = self._load(db)
            changed = self._activate(db, changes, now, events)
            if changed:
                sites, changes, _h = self._rows(db)
            trusted, blocked = self._on(sites, "trusted"), self._on(sites, "blocked")
            exact_blocked = host in blocked
            if not exact_blocked and covers(host, blocked):
                wide = next(b for b in blocked if host.endswith("." + b))
                raise SiteError(
                    f"{host} is covered by the blocked entry {wide}. Take {wide} off the "
                    "blocked list first (that also waits 24 hours)."
                )
            if host in trusted and not exact_blocked:
                raise SiteError(USED)
            if exact_blocked and not move_from_blocked:
                raise SiteBlockedError(
                    f"{host} is on your blocked list. Trusting it moves it from the blocked "
                    "list to the trusted list in one step; it stays blocked for 24 hours."
                )
            kind = "move" if exact_blocked else "trust"
            same = [c for c in changes if c[1] == host and c[5] == "pending"]
            for c in same:
                if c[2] == kind:
                    if changed:
                        self._save(db, version)
                    result = {"change_id": c[0], "host": host, "kind": kind, "status": "waits",
                              "seconds_left": max(0, int(c[4] - now))}  # fmt: skip
                    break
            else:
                if len(trusted) >= MAX_SITES:
                    raise SiteError(f"The trusted list is full ({MAX_SITES} websites).")
                if len(changes) >= 10 * MAX_SITES:
                    self._cleanup(db, now)
                self._replace_pending(db, changes, host, ("trust", "move", "unblock"))
                cid = "sc_" + secrets.token_urlsafe(15)
                db.execute(
                    "INSERT INTO changes VALUES (?, ?, ?, ?, ?, 'pending')",
                    (cid, host, kind, now, now + self.wait_seconds),
                )
                self._save(db, version)
                events.append((_PENDING_RULE[kind], _PENDING_TEXT[kind], host, False))
                new = True
                result = {"change_id": cid, "host": host, "kind": kind, "status": "waits",
                          "seconds_left": int(self.wait_seconds)}  # fmt: skip
        self._log(events)
        if new:
            call_hook(self.notify, "site_trust")
        return result

    def unblock(self, host: Any) -> dict[str, Any]:
        """Take a website off the blocked list: looser, so it waits 24 hours (cancellable)."""
        host = normalize_host(host)
        now = self.clock()
        events: list = []
        with self._tx() as db:
            version, sites, changes, _held = self._load(db)
            if host not in self._on(sites, "blocked"):
                raise SiteError(f"{host} is not on the blocked list.")
            same = [c for c in changes if c[1] == host and c[5] == "pending" and c[2] == "unblock"]
            if same:
                c = same[0]
                return {"change_id": c[0], "host": host, "kind": "unblock", "status": "waits",
                        "seconds_left": max(0, int(c[4] - now))}  # fmt: skip
            self._replace_pending(db, changes, host, ("unblock",))
            cid = "sc_" + secrets.token_urlsafe(15)
            db.execute(
                "INSERT INTO changes VALUES (?, ?, 'unblock', ?, ?, 'pending')",
                (cid, host, now, now + self.wait_seconds),
            )
            self._save(db, version)
            events.append((_PENDING_RULE["unblock"], UNBLOCK_PENDING, host, False))
        self._log(events)
        call_hook(self.notify, "site_trust")
        return {"change_id": cid, "host": host, "kind": "unblock", "status": "waits",
                "seconds_left": int(self.wait_seconds)}  # fmt: skip

    def untrust(self, host: Any) -> dict[str, Any]:
        """Take a website off the trusted list: stricter, so at once (a waiting trust of
        it is replaced too)."""
        host = normalize_host(host)
        with self._tx() as db:
            version, sites, changes, _held = self._load(db)
            pending = [
                c for c in changes if c[1] == host and c[5] == "pending" and c[2] != "unblock"
            ]
            if host not in self._on(sites, "trusted") and not pending:
                raise SiteError(f"{host} is not on the trusted list.")
            db.execute("DELETE FROM sites WHERE host = ? AND list = 'trusted'", (host,))
            self._replace_pending(db, changes, host, ("trust", "move"))
            self._save(db, version)
        self._log([("site_untrusted", UNTRUSTED, host, True)])
        return {"host": host, "status": "now"}

    def block(self, host: Any) -> dict[str, Any]:
        """Add a website to the blocked list: stricter, so at once. It leaves the trusted
        list, and any waiting change that would loosen it is replaced."""
        host = normalize_host(host)
        now = self.clock()
        with self._tx() as db:
            version, sites, changes, _held = self._load(db)
            blocked = self._on(sites, "blocked")
            if host not in blocked and len(blocked) >= MAX_SITES:
                raise SiteError(f"The blocked list is full ({MAX_SITES} websites).")
            db.execute(
                "INSERT INTO sites VALUES (?, 'blocked', ?) ON CONFLICT DO NOTHING", (host, now)
            )
            db.execute("DELETE FROM sites WHERE host = ? AND list = 'trusted'", (host,))
            self._replace_pending(db, changes, host, ("trust", "move", "unblock"))
            self._save(db, version)
        self._log([("site_blocked", BLOCKED, host, True)])
        return {"host": host, "status": "now"}

    def cancel(self, change_id: Any) -> dict[str, Any]:
        if type(change_id) is not str or not CHANGE_ID.fullmatch(change_id):
            raise SiteError("There is no such waiting change.")
        with self._tx() as db:
            version, _s, changes, _h = self._load(db)
            row = next((c for c in changes if c[0] == change_id), None)
            if row is not None and row[5] == "pending":
                db.execute("UPDATE changes SET status = 'cancelled' WHERE id = ?", (change_id,))
                self._save(db, version)
        if row is None:
            raise SiteError("There is no such waiting change.")
        if row[5] != "pending":
            raise SiteError("This change is no longer waiting.")
        self._log([("site_change_cancelled", CHANGE_CANCELLED, row[1], False)])
        finished(self.notify, "site_trust", change_id, "cancelled")
        return {"change_id": change_id, "host": row[1], "kind": row[2], "cancelled": True}

    def held_item(self, approval_id: Any) -> dict[str, Any] | None:
        """The held link behind an approval, or None (not a held link)."""
        if type(approval_id) is not str or not APPROVAL_ID.fullmatch(approval_id):
            return None
        with self._tx() as db:
            _v, _s, _c, held = self._load(db)
        row = next((r for r in held if r[0] == approval_id), None)
        return None if row is None else self._held_dict(row)

    def is_held(self, approval_id: Any) -> bool:
        return self.held_item(approval_id) is not None

    def held(self) -> list[dict[str, Any]]:
        """Every held link Orto remembers (the caller keeps those still waiting)."""
        with self._tx() as db:
            _v, _s, _c, held = self._load(db)
        return [self._held_dict(r) for r in sorted(held, key=lambda r: r[4])]

    def _held_key(self) -> bytes:
        return hmac.new(self._key, b"held-link-websites", hashlib.sha256).digest()

    def _seal_held(self, approval_id: str, data: dict) -> str:
        """The websites of a held link come from a message: kept encrypted (AES-GCM under
        a key derived from the store key, the approval id bound in), never plain."""
        nonce = os.urandom(12)
        plain = json.dumps(data, ensure_ascii=True).encode("ascii")
        box = AESGCM(self._held_key()).encrypt(nonce, plain, approval_id.encode("ascii"))
        return base64.b64encode(nonce + box).decode("ascii")

    def _open_held(self, approval_id: str, body: str) -> dict:
        try:
            raw = base64.b64decode(body, validate=True)
            plain = AESGCM(self._held_key()).decrypt(
                raw[:12], raw[12:], approval_id.encode("ascii")
            )
            data = json.loads(plain)
        except Exception as exc:  # covered by the digest too: refuse
            raise ValueError(_DAMAGED) from exc
        return data

    def _held_dict(self, row: list) -> dict[str, Any]:
        data = self._open_held(row[0], row[3])
        hosts, blocked = data["hosts"], data["blocked"]
        return {
            "approval_id": row[0],
            "helper_id": row[1],
            "job_id": row[2],
            "hosts": hosts,
            "on_blocked_list": blocked,
            "similar": data.get("similar") or {},
            "choices": ["allow_once", "always_trust"],
            "created": row[4],
        }

    def hold_until(self, until: float) -> int:
        """After a password reset: no waiting change becomes active before `until`."""
        with self._tx() as db:
            version, _s, changes, _h = self._load(db)
            late = [c for c in changes if c[5] == "pending" and c[4] < until]
            if late:
                db.execute(
                    "UPDATE changes SET active_at = ? WHERE status = 'pending' AND active_at < ?",
                    (until, until),
                )
                self._save(db, version)
        if late:
            self._log([("site_change_held", CHANGES_HELD, "all", False)])
        return len(late)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
