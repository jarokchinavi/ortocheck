"""D5b fix round: logins and confirm steps survive a restart, a store is only reset by a
deliberate logged command, money is found by amount + currency (not name words), old
money totals and limit history are cleaned up, and the logbook keeps important records a
year plus a sealed monthly summary. Made-up data only."""

import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from orto.__main__ import main as orto_cli
from orto.agent_guard import AgentGuard
from orto.audit import AuditLog, AuditRecord, log as audit_log
from orto.audit.__main__ import main as audit_cli
from orto.job_card import JobCard
from orto.job_card.approvals import ApprovalStore
from orto.job_card.customer import StoreTx
from orto.job_card.limits import LimitStore
from orto.job_card.money import MoneyStore
from orto.job_card.page_logins import FREE_TRIES, PageLoginStore
from orto.job_card.rules import money_in_args
from tests.test_approvals import _csrf, _field, _login, ask, form, make_app

BASE = {
    "tools": {"search_docs": {}, "issue_refund": {}, "update_ticket": {}, "lookup_order": {}},
    "resolve_dns": False,
}
HEAD = """\
helper: shop-bot
job id: shop-2026
job: Gives refunds.
mode: {mode}
ends on: 2099-12-31
may use search_docs
may use update_ticket
"""
MONEY = (
    "may refund with issue_refund\n"
    "may refund without asking up to 50 EUR each, 120 EUR per day\n"
    "never more than 200 EUR each\nnever more than 500 EUR per day\n"
)


def _file_bytes(tmp_path):
    return b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file())


def _store_records(audit):
    return [r for r in audit.query(limit=100) if r["check"] == "store"]


# ---- 1: logins and "Are you sure?" steps survive a restart --------------------------------


def test_page_logins_and_csrf_survive_a_restart_as_keyed_hashes(tmp_path):
    path = str(tmp_path / "logins.db")
    store = PageLoginStore(path)
    sid = store.new()
    csrf = store.csrf(sid)
    assert csrf and store.csrf_ok(sid, csrf) and not store.csrf_ok(sid, "made-up")
    store.close()
    again = PageLoginStore(path)  # a restart
    assert again.csrf(sid) == csrf
    raw = _file_bytes(tmp_path)
    assert sid.encode() not in raw and csrf.encode() not in raw
    assert oct(os.stat(path + ".key").st_mode & 0o777) == "0o600"
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    again.clock = lambda: time.time() + 12 * 3600 + 5  # logins last 12 hours
    assert again.csrf(sid) is None and again.count_logins() == 0
    assert again.csrf("made-up-cookie") is None


def test_confirm_tokens_survive_a_restart_and_work_once(tmp_path):
    path = str(tmp_path / "logins.db")
    store = PageLoginStore(path)
    sid, other = store.new(), store.new()
    token = store.ask(sid, "approve", "ap_made_up_0000000001")
    store.close()
    again = PageLoginStore(path)
    assert token.encode() not in _file_bytes(tmp_path)
    assert again.take(other, token) is None  # another login's token: refused, left alone
    assert again.take(sid, token) == ("approve", "ap_made_up_0000000001")
    assert again.take(sid, token) is None  # single use
    late = again.ask(sid, "deny", "ap_made_up_0000000002")
    again.clock = lambda: time.time() + 301  # 5 minutes
    assert again.take(sid, late) is None
    again.clock = time.time
    assert again.take(sid, late) is None  # an expired token is used up too


def test_a_confirm_token_works_once_across_processes(tmp_path):
    path = str(tmp_path / "logins.db")
    first = PageLoginStore(path)
    sid = first.new()
    token = first.ask(sid, "approve", "ap_made_up_0000000003")
    stores = [first] + [PageLoginStore(path) for _ in range(3)]  # like other processes
    wins, start = [], threading.Barrier(12)

    def take(store):
        start.wait()
        if store.take(sid, token) is not None:
            wins.append(1)

    threads = [threading.Thread(target=take, args=(stores[i % 4],)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 1


def test_the_login_wait_survives_a_restart(tmp_path):
    path = str(tmp_path / "logins.db")
    store = PageLoginStore(path)
    for _ in range(FREE_TRIES + 2):
        store.failed("10.9.8.7")
    store.close()
    again = PageLoginStore(path)
    assert again.too_many_failures("10.9.8.7")
    assert not again.too_many_failures("10.9.8.6")
    assert b"10.9.8.7" not in _file_bytes(tmp_path)  # addresses only as keyed hashes
    again.succeeded("10.9.8.7")
    assert not again.too_many_failures("10.9.8.7")


def test_page_login_and_confirm_step_survive_an_app_restart(tmp_path):
    client = make_app(tmp_path)
    aid = ask(client)["approval_id"]
    cookie = _login(client).cookies["orto_approvals"]  # the client keeps it too
    html = client.get("/approvals").text
    r = form(client, "/approvals/answer", csrf=_csrf(html), approval_id=aid, answer="yes")
    confirm = _field(r.text, "confirm")
    restarted = make_app(tmp_path)  # same files: a new process
    restarted.cookies.set("orto_approvals", cookie)
    html = restarted.get("/approvals").text
    assert "Log out" in html  # still logged in
    r = form(restarted, "/approvals/confirm", csrf=_csrf(html), confirm=confirm)
    assert r.status_code == 303 and r.headers["location"].endswith("done=yes")
    r = form(restarted, "/approvals/confirm", csrf=_csrf(html), confirm=confirm)
    assert r.headers["location"].endswith("done=gone")  # used up
    assert (tmp_path / "orto_page_logins.db").exists()


def test_wrong_logins_still_wait_after_an_app_restart(tmp_path):
    client = make_app(tmp_path)
    for _ in range(FREE_TRIES):
        assert form(client, "/approvals/login", token="wrong").status_code == 401
    restarted = make_app(tmp_path)
    assert form(restarted, "/approvals/login", token="wrong").status_code == 429


# ---- 2: a store is only reset on purpose, by a logged command -----------------------------


def test_first_start_creates_and_logs_but_deleting_both_files_is_refused(tmp_path):
    audit = AuditLog(str(tmp_path / "orto_audit.db"))
    path = str(tmp_path / "orto_approvals.db")
    ApprovalStore(path, audit=audit).close()
    assert [r["rule"] for r in _store_records(audit)] == ["store_created"]
    ApprovalStore(path, audit=audit).close()  # opening again logs nothing new
    assert len(_store_records(audit)) == 1
    os.remove(path)
    os.remove(path + ".key")
    with pytest.raises(ValueError, match="existed before.*reset-store .* --yes-i-am-sure"):
        ApprovalStore(path, audit=audit)
    assert not os.path.exists(path)  # nothing was made


@pytest.mark.parametrize("missing", ["db", "key"])
def test_one_half_missing_is_refused_with_the_reset_command(tmp_path, missing):
    audit = AuditLog(str(tmp_path / "orto_audit.db"))
    path = str(tmp_path / "orto_money_totals.db")
    MoneyStore(path, audit=audit).close()
    os.remove(path if missing == "db" else path + ".key")
    with pytest.raises(ValueError, match="reset-store"):
        MoneyStore(path, audit=audit)


def test_a_missing_seal_on_an_existing_store_is_refused(tmp_path):
    path = str(tmp_path / "orto_money_limits.db")
    LimitStore(path).close()
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM meta WHERE k = 'state'")
    with pytest.raises(ValueError, match="outside Orto"):
        LimitStore(path)
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM meta WHERE k = 'tag'")
    with pytest.raises(ValueError, match="does not belong to its key"):
        LimitStore(path)


def test_reset_store_command_is_deliberate_and_logged(tmp_path, capsys):
    audit_path = str(tmp_path / "orto_audit.db")
    audit = AuditLog(audit_path)
    path = str(tmp_path / "orto_approvals.db")
    ApprovalStore(path, audit=audit).close()
    os.remove(path + ".key")  # damaged: refused
    with pytest.raises(ValueError, match="reset-store"):
        ApprovalStore(path, audit=audit)
    assert orto_cli(["reset-store", "approvals", "--audit", audit_path]) == 2  # not sure yet
    assert os.path.exists(path) and "--yes-i-am-sure" in capsys.readouterr().out
    assert orto_cli(["reset-store", "nonsense", "--audit", audit_path, "--yes-i-am-sure"]) == 2
    code = orto_cli(["reset-store", "approvals", "--audit", audit_path, "--yes-i-am-sure"])
    assert code == 0 and not os.path.exists(path)
    assert "written to the logbook" in capsys.readouterr().out
    audit = AuditLog(audit_path)
    ApprovalStore(path, audit=audit).close()  # the next start makes a fresh one
    rules = [r["rule"] for r in reversed(_store_records(audit))]
    assert rules == ["store_created", "store_reset", "store_created"]
    assert audit.verify()["ok"]


def test_reset_store_needs_the_logbook_unless_told_there_is_none(tmp_path):
    path = str(tmp_path / "orto_money_totals.db")
    MoneyStore(path).close()
    args = ["reset-store", path, "--audit", str(tmp_path / "missing.db"), "--yes-i-am-sure"]
    assert orto_cli(args) == 2 and os.path.exists(path)
    assert orto_cli(args + ["--no-logbook"]) == 0 and not os.path.exists(path)


def test_without_a_logbook_a_first_start_still_works(tmp_path):
    path = str(tmp_path / "s.db")
    MoneyStore(path).close()
    os.remove(path)
    os.remove(path + ".key")
    MoneyStore(path).close()  # nothing remembers the store: a first start


def test_a_changed_store_list_entry_in_the_logbook_is_refused(tmp_path):
    audit = AuditLog(str(tmp_path / "orto_audit.db"))
    path = str(tmp_path / "orto_approvals.db")
    ApprovalStore(path, audit=audit).close()
    audit._conn.execute(
        "UPDATE meta SET value = '[\"reset\", \"made-up\"]' WHERE key LIKE 'store:%'"
    )
    os.remove(path)
    os.remove(path + ".key")
    with pytest.raises(ValueError, match="was changed"):
        ApprovalStore(path, audit=audit)


# ---- 3: money by amount + currency, not by name words -------------------------------------


@pytest.mark.parametrize(
    "args, money",
    [
        ({"amount": 5, "currency": "EUR"}, True),
        ({"amount": "12.50 EUR"}, True),
        ({"price": "EUR 3"}, True),
        ({"total": "€12"}, True),
        ({"order": {"total_amount": "1,250.00", "currency_code": "GBP"}}, True),
        ({"lines": [{"unit_price": 3.5}], "meta": {"currency": "USD"}}, True),
        ({"value": 10, "ccy": "CHF"}, True),
        ({"amount": "5"}, False),  # no currency
        ({"currency": "EUR"}, False),  # no amount
        ({"value": True, "currency": "EUR"}, False),
        ({"value": "hello", "currency": "EUR"}, False),
        ({"query": "refund 12 EUR"}, False),  # free text is not an amount argument
    ],
)
def test_money_is_found_by_amount_and_currency(args, money):
    assert money_in_args(args) is money


def test_very_deep_arguments_count_as_money():
    deep: dict = {"x": 1}
    for _ in range(40):
        deep = {"a": deep}
    assert money_in_args(deep)


def _guard(tmp_path, lines="", mode="enforce", audit=None):
    return AgentGuard(
        BASE,
        audit=audit,
        job_card=JobCard.parse(HEAD.format(mode=mode) + lines),
        money_store=str(tmp_path / "money.db"),
        approval_store=str(tmp_path / "approvals.db"),
        limit_store=str(tmp_path / "limits.db"),
    )


def test_a_plain_named_action_with_an_amount_is_money(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    g = _guard(tmp_path, MONEY, audit=audit)
    assert g.check("update_ticket", {"ticket": "T-1", "status": "done"}).allowed
    d = g.check("update_ticket", {"ticket": "T-1", "amount": "30", "currency": "EUR"})
    assert d.state == "waiting" and d.rule == "waiting_for_person"  # never "without asking"
    assert (
        "Money action update_ticket of 30.00 EUR" in g._card_rules.approvals.pending()[0]["summary"]  # pyright: ignore
    )
    d = g.check("update_ticket", {"ticket": "T-1", "amount": "300", "currency": "EUR"})
    assert d.state == "blocked" and d.rule == "money_per_action_limit"  # hard limits too
    d = g.check("update_ticket", {"ticket": "T-1", "order": {"total": 30, "currency": "EUR"}})
    assert d.state == "blocked" and d.rule == "money_unclear"  # unclear stays blocked
    checks = {r["subject"]: set() for r in audit.query(limit=50)}
    for r in audit.query(limit=50):
        checks[r["subject"]].add(r["check"])
    assert checks["update_ticket"] == {"agent_action", "money_action"}


def test_a_yes_for_an_amount_found_by_value_still_counts_for_the_day(tmp_path):
    g = _guard(tmp_path, MONEY)
    args = {"ticket": "T-2", "amount": "30", "currency": "EUR"}
    aid = g.check("update_ticket", args).approval_id
    g._card_rules.approvals.answer(aid, True)  # pyright: ignore
    assert g.check("update_ticket", args, approval_id=aid).allowed
    assert g._card_rules.store.total("shop-bot", "EUR") == 3000  # pyright: ignore


@pytest.mark.parametrize("mode", ["enforce", "trial"])
def test_an_amount_on_a_card_without_money_rules_is_blocked(tmp_path, mode):
    g = _guard(tmp_path, "", mode=mode)
    d = g.check("update_ticket", {"ticket": "T-1", "price": 9.99, "currency": "EUR"})
    assert not d.allowed and d.rule == "money_no_rule"
    assert g.check("update_ticket", {"ticket": "T-1"}).allowed


def test_moves_no_money_with_an_amount_is_blocked(tmp_path):
    g = _guard(tmp_path, MONEY + "may use lookup_order which moves no money\n")
    assert g.check("lookup_order", {"order_id": "A-1"}).allowed
    d = g.check("lookup_order", {"order_id": "A-1", "amount": "5", "currency": "EUR"})
    assert not d.allowed and d.rule == "money_no_rule"


def test_the_name_word_safety_net_stays(tmp_path):
    base = {**BASE, "tools": {**BASE["tools"], "transfer_funds": {}}}
    card = JobCard.parse(HEAD.format(mode="enforce") + MONEY + "may use transfer_funds\n")
    assert card.tools["transfer_funds"] == "money"  # sounds like money: waits
    g = AgentGuard(
        base, job_card=card, money_store=str(tmp_path / "m.db"),
        approval_store=str(tmp_path / "a.db"), limit_store=str(tmp_path / "l.db"),
    )  # fmt: skip
    assert g.check("transfer_funds", {"to": "X-1"}).rule == "money_unclear"


# ---- 4: old money totals and old limit history are cleaned up -------------------------------


def test_day_totals_older_than_90_days_are_removed(tmp_path):
    path = str(tmp_path / "money.db")
    store = MoneyStore(path)
    store.add("shop-bot", "EUR", 500, None)
    today = datetime.now(timezone.utc)
    for days in (91, 120, 89, 10):
        day = (today - timedelta(days=days)).strftime("%Y-%m-%d")
        with StoreTx(store._seal, store._conn, store._lock) as db:
            db.execute("INSERT INTO day_totals VALUES ('shop-bot', ?, 'EUR', 100)", (day,))
    store.close()
    again = MoneyStore(path)  # cleaned at start (and once a day after)
    days = sorted(d for (d,) in again._conn.execute("SELECT day FROM day_totals"))
    assert len(days) == 3 and again.total("shop-bot", "EUR") == 500
    old = (today - timedelta(days=95)).strftime("%Y-%m-%d")
    with StoreTx(again._seal, again._conn, again._lock) as db:
        db.execute("INSERT INTO day_totals VALUES ('x#refund', ?, 'EUR', 1)", (old,))
    again.clock = lambda: time.time() + 25 * 3600
    again.add("shop-bot", "EUR", 1, None)
    assert (
        again._conn.execute("SELECT COUNT(*) FROM day_totals WHERE day = ?", (old,)).fetchone()[0]
        == 0
    )


def test_limit_history_older_than_a_year_is_removed_but_not_limits_or_pending(tmp_path):
    path = str(tmp_path / "limits.db")
    limits = LimitStore(path)
    _guard_with = lambda lines: AgentGuard(  # noqa: E731
        BASE, job_card=JobCard.parse(HEAD.format(mode="enforce") + lines),
        money_store=str(tmp_path / "money.db"), approval_store=str(tmp_path / "a.db"),
        limit_store=limits,
    )  # fmt: skip
    _guard_with(MONEY)
    _guard_with(MONEY.replace("50 EUR each", "60 EUR each"))
    old = limits.pending()[0]["raise_id"]
    _guard_with(MONEY)  # back to 50: the pending raise is replaced
    _guard_with(MONEY.replace("50 EUR each", "60 EUR each"))
    cancelled = limits.pending()[0]["raise_id"]
    limits.cancel(cancelled)
    year = 366 * 24 * 3600
    limits.clock = lambda: time.time() + year  # a year later: a new raise is pending
    applied = list(limits._conn.execute("SELECT * FROM applied ORDER BY name"))
    limits._last_cleanup = limits.clock()  # first by hand; then once a day by itself
    assert limits.cleanup() == 1  # the replaced one; the cancelled one stays
    assert list(limits._conn.execute("SELECT * FROM applied ORDER BY name")) == applied
    _guard_with(MONEY.replace("50 EUR each", "70 EUR each"))
    new = limits.pending()[0]["raise_id"]
    ids = [r for (r,) in limits._conn.execute("SELECT id FROM raises ORDER BY first_seen")]
    assert ids == [cancelled, new] and old not in ids
    limits.close()
    again = LimitStore(path)  # digest and version still valid
    again.clock = limits.clock
    assert [p["raise_id"] for p in again.pending()] == [new]


# ---- 5: logbook keeps important rows a year, ordinary ones 90 days, + monthly summary ---------


def _write_at(log, monkeypatch, when, **fields):
    stamp = when.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    monkeypatch.setattr(audit_log, "_now", lambda: stamp)
    fields.setdefault("reason", "made-up")
    return log.write(AuditRecord(**fields))


def test_important_rows_are_kept_a_year_ordinary_ones_90_days(tmp_path, monkeypatch):
    log = AuditLog(str(tmp_path / "audit.db"), retention_days=None)
    now = datetime.now(timezone.utc)
    old, older = now - timedelta(days=100), now - timedelta(days=400)
    rows = [
        (old, dict(check="agent_action", allowed=True), False),  # ordinary: removed
        (old, dict(check="agent_action", allowed=False), True),  # blocked
        (old, dict(check="agent_action", allowed=True), False),
        (old, dict(check="approval", allowed=True, rule="approved_by_person"), True),
        (old, dict(check="agent_action", allowed=False, rule="waiting_for_person"), True),
        (old, dict(check="money_action", allowed=True), True),
        (old, dict(check="money_limit", allowed=True, rule="limit_raise_active"), True),
        (old, dict(check="store", allowed=True, rule="store_reset"), True),
        (old, dict(check="agent_action", allowed=True, rule="would_block:x"), True),
        (older, dict(check="agent_action", allowed=False), False),  # older than a year
        (old, dict(check="agent_action", allowed=True), False),
    ]
    rows.sort(key=lambda r: r[0])
    for when, fields, _keep in rows:
        _write_at(log, monkeypatch, when, **fields)
    monkeypatch.undo()
    log.write(AuditRecord(check="agent_action", allowed=False, reason="made-up"))  # today
    assert log.cleanup(90, 365) == sum(not keep for *_, keep in rows)
    kept = log.query(limit=50)
    assert len(kept) == sum(keep for *_, keep in rows) + 1
    assert all(audit_log.is_important(r) for r in kept)
    result = log.verify()
    assert result["ok"], result
    log.write(AuditRecord(check="agent_action", allowed=True, reason="made-up"))
    assert log.verify()["ok"]
    assert log.cleanup(90, 365) == 0 and log.verify()["ok"]  # a second run changes nothing


def test_removed_records_markers_are_sealed(tmp_path, monkeypatch):
    log = AuditLog(str(tmp_path / "audit.db"), retention_days=None)
    old = datetime.now(timezone.utc) - timedelta(days=100)
    for allowed in (False, True, True, False, True):
        _write_at(log, monkeypatch, old, check="agent_action", allowed=allowed)
    monkeypatch.undo()
    log.write(AuditRecord(check="agent_action", allowed=True, reason="made-up"))
    assert log.cleanup(90) == 3 and log.verify()["ok"]
    log._conn.execute("UPDATE gaps SET last_hash = 'f' || substr(last_hash, 2)")
    assert "changed" in log.verify()["problem"]
    log._conn.execute("DELETE FROM gaps")
    assert not log.verify()["ok"]


def test_retention_follows_the_config(tmp_path):
    from orto.audit import open_audit

    log = open_audit({"path": str(tmp_path / "a.db"), "retention_days": 30, "important_days": 200})
    assert (log.retention_days, log.important_days) == (30, 200)  # pyright: ignore


def test_monthly_summary_is_sealed_kept_and_readable(tmp_path, monkeypatch, capsys):
    path = str(tmp_path / "audit.db")
    log = AuditLog(path, retention_days=None)
    now = datetime.now(timezone.utc)
    two_months = (now.replace(day=1) - timedelta(days=40)).replace(day=3)
    one_month = (now.replace(day=1) - timedelta(days=5)).replace(day=2)
    for when, allowed, helper in [
        (two_months, True, "shop-bot"),
        (two_months, True, "shop-bot"),
        (two_months, False, "shop-bot"),
        (one_month, False, None),
    ]:
        _write_at(log, monkeypatch, when, check="agent_action", allowed=allowed, helper_id=helper)
    monkeypatch.undo()
    log.write(AuditRecord(check="agent_action", allowed=True, reason="made-up"))  # this month
    assert log.summarize() == 2 and log.summarize() == 0
    first = log.summaries(two_months.strftime("%Y-%m"))[0]
    assert first["total"] == 3
    counts = {(c["helper_id"], c["allowed"]): c["count"] for c in first["counts"]}
    assert counts == {("shop-bot", True): 2, ("shop-bot", False): 1}
    assert [s["month"] for s in log.summaries()] == [
        two_months.strftime("%Y-%m"),
        one_month.strftime("%Y-%m"),
    ]
    assert log.verify_summaries() == {"ok": True, "checked": 2, "problem": ""}
    log.cleanup(1, 1)  # summaries are never removed
    assert len(log.summaries()) == 2 and log.verify()["ok"]
    assert audit_cli(["--path", path, "summary"]) == 0
    assert "OK: 2 monthly summaries" in capsys.readouterr().out
    # a changed or removed summary is found
    log._conn.execute("UPDATE summaries SET body = replace(body, '\"total\":3', '\"total\":1')")
    assert "was changed" in log.verify_summaries()["problem"]
    assert not log.verify()["ok"]
    assert audit_cli(["--path", path, "summary"]) == 1
    log._conn.execute("DELETE FROM summaries WHERE n = 1")
    assert "missing" in log.verify_summaries()["problem"]


def test_removing_the_newest_summary_is_found(tmp_path, monkeypatch):
    log = AuditLog(str(tmp_path / "audit.db"), retention_days=None)
    last_month = datetime.now(timezone.utc).replace(day=1) - timedelta(days=3)
    _write_at(log, monkeypatch, last_month, check="agent_action", allowed=True)
    monkeypatch.undo()
    log.summarize()
    log._conn.execute("DELETE FROM summaries")
    assert "removed" in log.verify_summaries()["problem"]
