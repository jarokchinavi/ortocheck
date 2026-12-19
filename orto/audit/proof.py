"""Proof reports and receipts (D6b-1): sealed, shareable, checkable offline.

- A PROOF REPORT for a period: per assistant how many decisions were allowed, blocked,
  needed you, cleaned (private data blanked) and would have been blocked (trial
  mode); the most common block reasons; and whether the logbook chain checks out (with its
  head). A MONTHLY report is the same for one finished month, plus the seal of the previous
  monthly report and the install's chain head; it is emailed (orto.mailer).
- A RECEIPT for one logbook decision: when, which check, the verdict, the rule and Orto's
  own reason, the record's place and hash in the chain, and whether the chain checks out.

Never in a report or a receipt: message, answer or argument text, customer data, the
subject of a decision or its content hash. Reasons are Orto's own fixed texts (the logbook
stores any other reason only as "custom reason #<keyed hash>").

Seal: HMAC-SHA256 over the canonical JSON of the document, with a key made from the
logbook key (AuditLog.proof_key). A file is checked with
`python -m orto.audit verify-report FILE` (needs this Orto's logbook key file, nothing
else, no network). The JSON file, the HTML file and the sealed block in the email must be
EXACTLY what Orto wrote: any edit (a number, a word, a space) makes the check fail.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
import time
from datetime import date, datetime, timedelta, timezone
from html import escape, unescape
from typing import Any

from orto.util import get_logger

from .log import AuditLog, proof_key_from, read_key_file, record_decision, register_reasons

LOGGER = get_logger(__name__)

VERSION = 1
KIND_REPORT = "orto-proof-report"
KIND_RECEIPT = "orto-receipt"
MAX_DAYS = 400
TOP_REASONS = 5
NO_ASSISTANT = "(no assistant: message checks)"
BEGIN = "-----BEGIN ORTO SEALED REPORT-----"
END = "-----END ORTO SEALED REPORT-----"
_TS = "%Y-%m-%dT%H:%M:%S.%fZ"

REASONS = {
    "proof_report_made": "A person made a sealed proof report on the dashboard.",
    "receipt_made": "A person made a sealed receipt for one logbook decision on the dashboard.",
    "monthly_report_sent": "The sealed monthly report was emailed.",
}
register_reasons(REASONS.values())

VERDICTS = ("allowed", "blocked", "waiting", "cleaned", "would_block")
RECEIPT_ABOUT = (
    "A receipt is a sealed proof of one decision in your Logbook: what was decided and why. "
    "It holds no message or customer text."
)
PLAIN = {
    "allowed": "Allowed",
    "blocked": "Blocked",
    "waiting": "Needed you",
    "cleaned": "Allowed, but cleaned",
    "would_block": "Would block (trial mode)",
}


class ProofError(ValueError):
    """A report or receipt cannot be made or checked; the text says why in plain words."""


# ---- sealing -------------------------------------------------------------------------------


def _canonical(body: dict[str, Any]) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def seal_with(key: bytes, body: dict[str, Any]) -> dict[str, Any]:
    """body + its seal (body must not hold a 'seal' already)."""
    body = {k: v for k, v in body.items() if k != "seal"}
    return {**body, "seal": hmac.new(key, _canonical(body), hashlib.sha256).hexdigest()}


_SEAL = re.compile(r"[0-9a-f]{64}")


def seal_ok(key: bytes, doc: Any) -> bool:
    """Is doc's seal right? Anything odd (no dict, a seal that is not 64 hex digits, a body
    that cannot be written as JSON) is simply False, never an error."""
    if not isinstance(doc, dict) or not isinstance(doc.get("seal"), str):
        return False
    if not _SEAL.fullmatch(doc["seal"]):
        return False
    body = {k: v for k, v in doc.items() if k != "seal"}
    try:
        want = hmac.new(key, _canonical(body), hashlib.sha256).hexdigest()
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(doc["seal"].encode("ascii"), want.encode("ascii"))


def to_json(doc: dict[str, Any]) -> str:
    """The JSON file exactly as Orto writes it (verify-report wants these very bytes)."""
    return json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def compact(doc: dict[str, Any]) -> str:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


# ---- what goes in ---------------------------------------------------------------------------


def verdict(rec: dict[str, Any]) -> str:
    """allowed / blocked / waiting / cleaned / would_block for one decision."""
    rule = str(rec.get("rule") or "")
    if rule == "waiting_for_person":
        return "waiting"
    if rule.startswith("would_"):
        return "would_block"
    if rec.get("allowed"):
        return "cleaned" if rule.startswith("allowed_cleaned") else "allowed"
    return "blocked"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(_TS)


def _chain(audit: AuditLog) -> dict[str, Any]:
    result = audit.verify()
    return {
        "verified": bool(result["ok"]),
        "head": result["head"],
        "records_checked": result["checked"],
        "problem": "" if result["ok"] else str(result["problem"]),
    }


def _counts(rows: list[tuple]) -> tuple[list[dict[str, Any]], list[list], dict[str, int]]:
    per: dict[str, dict[str, int]] = {}
    reasons: dict[str, int] = {}
    total = dict.fromkeys(VERDICTS, 0)
    for helper, _check, rule, allowed, reason, n in rows:
        word = verdict({"rule": rule, "allowed": allowed})
        row = per.setdefault(helper or NO_ASSISTANT, dict.fromkeys(VERDICTS, 0))
        row[word] += n
        total[word] += n
        if word == "blocked":
            reasons[reason] = reasons.get(reason, 0) + n
    assistants = [{"assistant": name, **per[name]} for name in sorted(per)]
    top = sorted(reasons.items(), key=lambda item: (-item[1], item[0]))[:TOP_REASONS]
    return assistants, [[r, n] for r, n in top], total


def _day(value: date | str) -> date:
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value).strip())
    except ValueError as exc:
        raise ProofError("Write dates like 2026-11-30.") from exc


def _period_body(
    audit: AuditLog, first: date, last: date, now: datetime, kind: str
) -> dict[str, Any]:
    low = f"{first.isoformat()}T00:00:00.000000Z"
    high = f"{(last + timedelta(days=1)).isoformat()}T00:00:00.000000Z"
    made = _stamp(now)
    complete = made >= high  # the period is over: nothing can be added to it any more
    if not complete:
        high = made  # count only up to now, and say so inside the sealed data
    assistants, top, total = _counts(audit.decision_rows(low, high))
    oldest = audit.first_ts()
    body: dict[str, Any] = {
        "kind": KIND_REPORT,
        "version": VERSION,
        "report": kind,
        "install": audit.install_id,
        "made": made,
        "period": {
            "from": first.isoformat(),
            "to": last.isoformat(),
            "timezone": "UTC",
            "complete": complete,
            "counted_until": high,
        },
        "totals": total,
        "assistants": assistants,
        "top_block_reasons": top,
        "chain": _chain(audit),
        "note": "",
    }
    if oldest is not None and oldest[:10] > first.isoformat():
        body["note"] = (
            f"The logbook has no records before {oldest[:10]} (Orto was not running yet, or "
            "older records were removed by cleanup)."
        )
    if not complete:
        partial = f"PARTIAL: this period is not over yet; it counts only up to {made} (UTC)."
        body["note"] = (partial + " " + body["note"]).strip()
    return body


def check_period(
    first: date | str, last: date | str, now: datetime | None = None
) -> tuple[date, date]:
    """The two days of a period, or ProofError with a plain reason."""
    now = now or _now()
    first, last = _day(first), _day(last)
    if first > last:
        raise ProofError("The first day must not be after the last day.")
    if (last - first).days >= MAX_DAYS:
        raise ProofError(f"A report covers at most {MAX_DAYS} days.")
    if first > now.date():
        raise ProofError("That period has not started yet.")
    return first, last


def period_report(
    audit: AuditLog, first: date | str, last: date | str, now: datetime | None = None
) -> dict[str, Any]:
    """The sealed proof report for the days first..last (UTC, both included)."""
    now = now or _now()
    first, last = check_period(first, last, now)
    return seal_with(audit.proof_key(), _period_body(audit, first, last, now, "period"))


def receipt(audit: AuditLog, seq: int, now: datetime | None = None) -> dict[str, Any] | None:
    """The sealed receipt for logbook record `seq` (None: no such record)."""
    rec = audit.record(seq)
    if rec is None:
        return None
    word = verdict(rec)
    if rec.get("check") in ("account", "money_limit", "store", "approval", "report", "proof",
                            "assistant"):  # fmt: skip
        word = "recorded"
    body = {
        "kind": KIND_RECEIPT,
        "version": VERSION,
        "install": audit.install_id,
        "made": _stamp(now or _now()),
        "decision": {
            "number": rec["seq"],
            "time": rec["ts"],
            "check": rec["check"],
            "assistant": rec.get("helper_id") or "",
            "verdict": word,
            "rule": rec["rule"],
            "reason": rec["reason"],
            "risk": rec["risk"],
            "record_hash": rec["hash"],
            "previous_hash": rec["prev_hash"],
        },
        "chain": _chain(audit),
    }
    return seal_with(audit.proof_key(), body)


# ---- monthly --------------------------------------------------------------------------------


def last_finished_month(now: datetime) -> str:
    first_of_this = now.date().replace(day=1)
    return (first_of_this - timedelta(days=1)).strftime("%Y-%m")


def month_days(month: str) -> tuple[date, date]:
    first = date.fromisoformat(month + "-01")
    nxt = (first + timedelta(days=32)).replace(day=1)
    return first, nxt - timedelta(days=1)


def previous_monthly(audit: AuditLog) -> dict[str, str] | None:
    """{month, seal} of the newest monthly report this logbook sent, or None."""
    for rec in audit.with_rule("monthly_report_sent", 1):
        rid = str(rec.get("request_id") or "")
        subject = str(rec.get("subject") or "")
        if rid.startswith("report:") and subject.startswith("monthly report "):
            return {"month": subject.removeprefix("monthly report "), "seal": rid[7:]}
    return None


def monthly_report(audit: AuditLog, month: str, now: datetime | None = None) -> dict[str, Any]:
    """The sealed report for one month. It names the previous monthly report's seal (or
    says it is missing) and this install's chain head."""
    now = now or _now()
    first, last = month_days(month)
    body = _period_body(audit, first, last, now, "monthly")
    previous = previous_monthly(audit)
    body["previous_report"] = (
        {"missing": False, **previous} if previous else {"missing": True, "month": "", "seal": ""}
    )
    summary = audit.summary_seal(month)
    body["logbook_summary_seal"] = summary or ""
    return seal_with(audit.proof_key(), body)


class MonthlyReports:
    """Emails the sealed report of the last finished month once (at most one try an hour;
    run_due is called from requests). `recipient` returns the address or None."""

    EVERY_SECONDS = 3600

    def __init__(self, audit: AuditLog | None, mailer: Any, recipient: Any) -> None:
        self.audit, self.mailer, self.recipient = audit, mailer, recipient
        self.last_try = 0.0
        self.last_error = ""
        self._lock = threading.Lock()
        self.notify: Any = None  # phone alerts: told when the email could not be sent

    def wants_try(self) -> bool:
        return not self.last_try or time.monotonic() - self.last_try >= self.EVERY_SECONDS

    def maybe_run(self) -> None:
        """run_due at most once an hour (called after dashboard pages and API requests);
        never raises."""
        now = time.monotonic()
        with self._lock:
            if self.last_try and now - self.last_try < self.EVERY_SECONDS:
                return
            self.last_try = now
        try:
            self.run_due()
        except Exception as exc:  # noqa: BLE001 (a report must never break a request)
            LOGGER.error("Monthly report failed", error_type=type(exc).__name__)

    def problem(self) -> str:
        """Why monthly reports are not emailed, in plain words ('' = they are)."""
        if self.audit is None:
            return "The logbook is off, so Orto makes no reports."
        if not getattr(self.mailer, "configured", False):
            return (
                "Monthly reports are not emailed, because email is not set up in Orto. "
                "Make a proof report on this page instead."
            )
        if not self._to():
            return "Monthly reports are not emailed, because there is no email address to send them to."
        return self.last_error

    def _to(self) -> str | None:
        try:
            return self.recipient() if callable(self.recipient) else self.recipient
        except Exception:  # noqa: BLE001 (the account store is unreadable: no address)
            return None

    def due(self, now: datetime | None = None) -> str | None:
        """The month to send now, or None (already sent, or the install did not exist yet)."""
        if self.audit is None:
            return None
        now = now or _now()
        month = last_finished_month(now)
        previous = previous_monthly(self.audit)
        if previous and previous["month"] >= month:
            return None
        first = self.audit.first_ts()
        _first_day, last_day = month_days(month)
        if first is None or first[:10] > last_day.isoformat():
            return None  # this install did not exist during that month
        return month

    def run_due(self, now: datetime | None = None) -> dict[str, Any] | None:
        """Send the due monthly report. Returns the sent report, or None."""
        now = now or _now()
        month = self.due(now)
        to = self._to()
        if month is None or not getattr(self.mailer, "configured", False) or not to:
            return None
        doc = monthly_report(self.audit, month, now)
        try:
            self.mailer.send(to, f"Orto monthly proof report {month}", email_text(doc))
        except Exception as exc:  # noqa: BLE001 (MailError or anything the server says)
            self.last_error = (
                "The last monthly report could not be emailed. Orto tries again later."
            )
            LOGGER.error("Monthly report email failed", error_type=type(exc).__name__)
            if self.notify is not None:
                try:
                    self.notify("report_failed", 1)
                except Exception as hook_exc:  # noqa: BLE001 (an alert changes nothing)
                    LOGGER.error("Phone alert hook failed", error_type=type(hook_exc).__name__)
            return None
        self.last_error = ""
        record_decision(
            self.audit, check="report", allowed=True, reason=REASONS["monthly_report_sent"],
            rule="monthly_report_sent", request_id="report:" + doc["seal"],
            subject="monthly report " + month,
        )  # fmt: skip
        return doc


# ---- how it looks ---------------------------------------------------------------------------

_STYLE = (
    "body{font:15px/1.5 system-ui,sans-serif;max-width:860px;margin:24px auto;padding:0 16px;"
    "color:#0f1816;background:#fff}table{border-collapse:collapse;width:100%}"
    "th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #d5e0dc}"
    "code,pre{font-family:ui-monospace,Menlo,Consolas,monospace;word-break:break-all;"
    "white-space:pre-wrap}.ok{color:#17834a}.bad{color:#c0392b}"
)


def _chain_words(chain: dict[str, Any]) -> str:
    if chain["verified"]:
        return f"YES, the logbook chain checks out ({chain['records_checked']} records)."
    return f"NO, the logbook chain does not check out: {chain['problem']}"


def _previous_words(doc: dict[str, Any]) -> str:
    prev = doc.get("previous_report")
    if prev is None:
        return ""
    if prev["missing"]:
        return (
            "Previous report missing. If this is the first monthly report from this Orto, "
            "that is expected. If you had monthly reports from it before, this Orto was "
            "wiped or reset since the last one."
        )
    return f"Previous report: {prev['month']}, seal {prev['seal']}"


def summary_lines(doc: dict[str, Any]) -> list[str]:
    """Plain-words lines (the same in the email, the HTML file and the dashboard)."""
    if doc.get("kind") == KIND_RECEIPT:
        d = doc["decision"]
        return [
            f"Receipt for logbook decision number {d['number']}",
            f"When: {d['time']} (UTC)",
            f"Check: {d['check']}   Assistant: {d['assistant'] or '-'}",
            f"Verdict: {PLAIN.get(d['verdict'], d['verdict'])}   Rule: {d['rule'] or '-'}",
            f"Reason: {d['reason']}",
            f"Record hash: {d['record_hash']}",
            f"Logbook chain: {_chain_words(doc['chain'])}",
            f"Chain head: {doc['chain']['head']}",
        ]
    period = doc["period"]
    lines = [
        f"Proof report for {period['from']} to {period['to']} (UTC), install {doc['install']}",
        "Totals: " + ", ".join(f"{PLAIN[v]} {doc['totals'][v]}" for v in VERDICTS),
    ]
    lines += [
        f"  {row['assistant']}: " + ", ".join(f"{PLAIN[v]} {row[v]}" for v in VERDICTS)
        for row in doc["assistants"]
    ]
    if doc["top_block_reasons"]:
        lines.append("Most common block reasons:")
        lines += [f"  {n} x {reason}" for reason, n in doc["top_block_reasons"]]
    lines.append(f"Logbook chain: {_chain_words(doc['chain'])}")
    lines.append(f"Chain head: {doc['chain']['head']}")
    if doc.get("previous_report") is not None:
        lines.append(_previous_words(doc))
    if doc.get("note"):
        lines.append(doc["note"])
    return lines


def render_html(doc: dict[str, Any]) -> str:
    """The HTML file exactly as Orto writes it (verify-report rebuilds it and compares)."""
    receipt_doc = doc.get("kind") == KIND_RECEIPT
    title = "Orto receipt" if receipt_doc else "Orto proof report"
    chain = doc["chain"]
    parts = [f"<h1>{escape(title)}</h1>"]
    if receipt_doc:
        parts.append(f"<p>{escape(RECEIPT_ABOUT)}</p>")
        d = doc["decision"]
        rows = [
            ("Decision number", d["number"]), ("When (UTC)", d["time"]), ("Check", d["check"]),
            ("Assistant", d["assistant"] or "-"), ("Verdict", PLAIN.get(d["verdict"], d["verdict"])),
            ("Rule", d["rule"] or "-"), ("Reason", d["reason"]), ("Record hash", d["record_hash"]),
            ("Previous record hash", d["previous_hash"]),
        ]  # fmt: skip
        parts.append(
            "<table>"
            + "".join(f"<tr><th>{escape(k)}</th><td>{escape(str(v))}</td></tr>" for k, v in rows)
            + "</table>"
        )
    else:
        period = doc["period"]
        parts.append(
            f"<p>Period: {escape(period['from'])} to {escape(period['to'])} (UTC, both days "
            f"included). Install: <code>{escape(doc['install'])}</code>. Made: "
            f"{escape(doc['made'])}.</p>"
        )
        head = "".join(f"<th>{escape(PLAIN[v])}</th>" for v in VERDICTS)
        body = "".join(
            f"<tr><td>{escape(r['assistant'])}</td>"
            + "".join(f"<td>{int(r[v])}</td>" for v in VERDICTS)
            + "</tr>"
            for r in doc["assistants"]
        )
        body += (
            "<tr><th>All</th>"
            + "".join(f"<th>{int(doc['totals'][v])}</th>" for v in VERDICTS)
            + "</tr>"
        )
        parts.append(f"<table><tr><th>Assistant</th>{head}</tr>{body}</table>")
        if doc["top_block_reasons"]:
            parts.append(
                "<h2>Most common block reasons</h2><table>"
                + "".join(
                    f"<tr><td>{int(n)}</td><td>{escape(reason)}</td></tr>"
                    for reason, n in doc["top_block_reasons"]
                )
                + "</table>"
            )
        if doc.get("previous_report") is not None:
            cls = "bad" if doc["previous_report"]["missing"] else "ok"
            parts.append(f'<p class="{cls}">{escape(_previous_words(doc))}</p>')
        if doc.get("note"):
            parts.append(f"<p>{escape(doc['note'])}</p>")
    cls = "ok" if chain["verified"] else "bad"
    parts.append(
        f'<p class="{cls}"><b>Logbook chain verified:</b> {escape(_chain_words(chain))}</p>'
        f"<p>Chain head: <code>{escape(chain['head'])}</code></p>"
        f"<p>Seal: <code>{escape(doc['seal'])}</code></p>"
        "<p>No message, answer or customer text is in this file. To check that it was not "
        "changed, run on the Orto server: <code>python -m orto.audit verify-report "
        "THIS-FILE</code>. Any change to this file makes that check fail.</p>"
        f'<h2>Sealed data</h2><pre id="orto-sealed">{escape(to_json(doc))}</pre>'
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{escape(title)}</title><style>{_STYLE}</style></head><body>"
        + "".join(parts)
        + "</body></html>\n"
    )


def email_text(doc: dict[str, Any]) -> str:
    """The monthly email: plain words, then the sealed JSON between two marker lines."""
    return (
        "Your Orto monthly proof report.\n\n"
        + "\n".join(summary_lines(doc))
        + "\n\nNo message, answer or customer text is in this email.\n"
        "To check this report, save everything between the two marker lines below (the "
        "lines included) in a file and run on the Orto server:\n"
        "    python -m orto.audit verify-report THAT-FILE\n\n"
        + BEGIN
        + "\n"
        + to_json(doc)
        + END
        + "\n"
    )


# ---- checking a file (python -m orto.audit verify-report) ---------------------------------

_PRE_OPEN = '<pre id="orto-sealed">'
_PRE = re.compile(r'<pre id="orto-sealed">(.*?)</pre>', re.S)


def _one_block(text: str) -> tuple[str, str]:
    """(form, sealed text) of the ONE sealed block in a file: 'json' (the whole file),
    'html' (the <pre id="orto-sealed"> block) or 'email' (between the marker lines). More
    than one block, or none, raises ProofError."""
    blocks = text.count(BEGIN) + text.count(_PRE_OPEN)
    if blocks > 1 or text.count(END) > 1:
        raise ProofError("The file holds more than one sealed block: Orto never writes that.")
    if text.count(_PRE_OPEN) == 1:
        found = _PRE.search(text)
        if not found:
            raise ProofError("The sealed data in this HTML file is cut off.")
        return "html", unescape(found.group(1))
    if text.count(BEGIN) == 1:
        if text.count(END) != 1 or text.index(END) < text.index(BEGIN):
            raise ProofError("The end marker of the sealed report is missing.")
        inner = text.split(BEGIN, 1)[1].split(END, 1)[0]
        return "email", inner.removeprefix("\n")
    return "json", text


def _exact(doc: dict[str, Any], form: str, text: str) -> bool:
    """Is the WHOLE file exactly what Orto writes for this (sealed) document? Everything a
    reader sees is made from the sealed data only, so this seals the whole file."""
    if form == "json":
        return text == to_json(doc)
    if form == "html":
        return text == render_html(doc)
    block = BEGIN + "\n" + to_json(doc) + END + "\n"
    return text in (email_text(doc), block)  # the whole email, or only the block


def read_document(text: str) -> tuple[dict[str, Any], str]:
    """(document, form) from the text of a JSON file, an HTML file, a whole monthly email or
    only its sealed block. Raises ProofError if it is not readable as one of these."""
    form, inner = _one_block(text)
    return _load(inner), form


def _load(text: str) -> dict[str, Any]:
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise ProofError("This is not a report or receipt from Orto (not readable).") from exc
    if not isinstance(doc, dict) or doc.get("kind") not in (KIND_REPORT, KIND_RECEIPT):
        raise ProofError("This is not a report or receipt from Orto.")
    return doc


def verify_text(text: str, logbook_key: bytes) -> dict[str, Any]:
    """{ok, problem, doc, form} for a file's text, checked with this Orto's logbook key:
    exactly one sealed block, a right seal, and the WHOLE file byte for byte as Orto writes
    it for that sealed data (so nothing a reader sees can be changed)."""
    if BEGIN in text:  # an email: mail programs may change line ends, nothing else
        text = text.replace("\r\n", "\n")
    try:
        doc, form = read_document(text)
    except ProofError as exc:
        return {"ok": False, "problem": str(exc), "doc": None, "form": ""}
    if not seal_ok(proof_key_from(logbook_key), doc):
        return {
            "ok": False,
            "problem": "The seal does not match: the report was changed, or it was not made "
            "by this Orto.",
            "doc": None,
            "form": form,
        }
    try:
        exact = _exact(doc, form, text)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        exact = False
    if not exact:
        return {
            "ok": False,
            "problem": f"The {form} file was changed: it is not exactly what Orto wrote.",
            "doc": None,
            "form": form,
        }
    return {"ok": True, "problem": "", "doc": doc, "form": form}


def verify_file(path: str, key_path: str) -> dict[str, Any]:
    key = read_key_file(key_path)
    with open(path, "rb") as f:
        raw = f.read(4_000_001)
    if len(raw) > 4_000_000:
        return {
            "ok": False,
            "problem": "The file is too big for a report.",
            "doc": None,
            "form": "",
        }
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {
            "ok": False,
            "problem": "The file was changed (it is not plain text as Orto wrote it).",
            "doc": None,
            "form": "",
        }
    return verify_text(text, key)
