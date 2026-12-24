"""D5b repair round: every attack the tester found is a permanent check here. Cleanup never
launders a changed or deleted logbook row; summaries and the list of stores are anchored;
stores are bound to this install and an older copy put back is refused; a used YES works
once; reset-store refuses the logbook and unknown files; a changed admin token logs
everyone out; a cancelled raise stays cancelled; an old
money file keeps today's totals. Made-up data only."""

import os
import pathlib
import shutil
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

from orto.__main__ import main as orto_cli
from orto.agent_guard import AgentGuard
from orto.audit import AuditLog, AuditRecord, log as audit_log
from orto.job_card import JobCard
from orto.job_card.approvals import ApprovalStore
from orto.job_card.limits import LimitStore
from orto.job_card.money import MoneyStore, today_utc
from tests.test_restart_and_retention import BASE, HEAD, MONEY


def _write_at(log, when, **fields):
    fields.setdefault("reason", "made-up")
    with mock.patch.object(audit_log, "_now", lambda: when.strftime(audit_log._TS_FORMAT)):
        return log.write(AuditRecord(**fields))


def _old_logbook(tmp_path, rows):
    log = AuditLog(str(tmp_path / "a.db"), retention_days=None)
    old = datetime.now(timezone.utc) - timedelta(days=100)
    for fields in rows:
        _write_at(log, old, **fields)
    log.write(AuditRecord(check="agent_action", allowed=True, reason="made-up"))
    return log


# ---- 1: cleanup never launders tampering ----------------------------------------------------


def test_cleanup_never_removes_a_changed_row(tmp_path):
    log = _old_logbook(
        tmp_path,
        [
            dict(check="agent_action", allowed=False, rule="kept-1"),
            dict(check="money_action", allowed=True, rule="pay-300-EUR"),
            dict(check="agent_action", allowed=False, rule="kept-2"),
        ],
    )
    with sqlite3.connect(log.path) as db:  # make the money row look ordinary (no key)
        db.execute("UPDATE records SET check_name='agent_action', rule='' WHERE seq = 2")
    assert log.cleanup(90, 365) == 0
    assert log.query(limit=10)[-2]["seq"] == 2  # the evidence stays
    result = log.verify()
    assert not result["ok"] and result["problem"] == "record was changed"
    assert any("cleanup skipped" in w for w in result["warnings"])


def test_cleanup_never_seals_a_deleted_row(tmp_path):
    log = _old_logbook(
        tmp_path,
        [
            dict(check="agent_action", allowed=False),
            dict(check="agent_action", allowed=True),
            dict(check="money_action", allowed=True, rule="pay-300-EUR"),
            dict(check="agent_action", allowed=True),
            dict(check="agent_action", allowed=False),
        ],
    )
    with sqlite3.connect(log.path) as db:
        db.execute("DELETE FROM records WHERE seq = 3")
    assert log.cleanup(90, 365) == 0
    assert log.verify()["problem"] == "record is missing"


def test_a_backdated_recent_row_is_not_erased_at_restart(tmp_path):
    path = str(tmp_path / "orto_audit.db")
    log = AuditLog(path)
    for check, allowed, rule in [
        ("agent_action", True, "a"),
        ("money_action", False, "money_daily_limit"),
        ("approval", True, "approved_by_person"),
        ("agent_action", True, "b"),
    ]:
        log.write(AuditRecord(check=check, allowed=allowed, reason="made-up", rule=rule))
    log.close()
    with sqlite3.connect(path) as db:
        db.execute("UPDATE records SET ts='2000-01-01T00:00:00.000000Z' WHERE seq IN (2, 3)")
    log = AuditLog(path)  # a restart runs cleanup
    assert len(log.query()) == 4
    assert not log.verify()["ok"]


def test_a_clock_jump_does_not_remove_rows_early(tmp_path):
    log = AuditLog(str(tmp_path / "a.db"), retention_days=None)
    log.write(AuditRecord(check="agent_action", allowed=False, reason="made-up"))
    log.write(AuditRecord(check="agent_action", allowed=True, reason="made-up"))
    real = datetime.now(timezone.utc)
    with mock.patch.object(audit_log, "datetime") as fake:
        fake.now.return_value = real + timedelta(days=400)
        fake.fromisoformat = datetime.fromisoformat
        assert log.cleanup(90, 365) == 0
    assert len(log.query()) == 2 and log.verify()["ok"]


def test_a_store_record_is_never_removed(tmp_path):
    log = _old_logbook(tmp_path, [dict(check="store", allowed=True, rule="store_created")])
    assert log.cleanup(1, 1) == 0
    assert log.query(check="store")


# ---- 5 and (b): monthly summaries are anchored and count every record ---------------------


def test_wiping_the_summaries_and_their_marker_is_found(tmp_path):
    log = AuditLog(str(tmp_path / "a.db"), retention_days=None)
    _write_at(log, datetime.now(timezone.utc).replace(day=1) - timedelta(days=3),
              check="agent_action", allowed=False)  # fmt: skip
    log.write(AuditRecord(check="agent_action", allowed=True, reason="made-up"))
    assert log.summarize() == 1 and log.verify()["ok"]
    with sqlite3.connect(log.path) as db:
        db.execute("DELETE FROM summaries")
        db.execute("DELETE FROM meta WHERE key='summary_head'")
    assert not log.verify()["ok"]
    assert not log.verify_summaries()["ok"]


def test_an_older_summary_marker_put_back_is_found(tmp_path):
    log = AuditLog(str(tmp_path / "a.db"), retention_days=None)
    now = datetime.now(timezone.utc)
    _write_at(log, (now.replace(day=1) - timedelta(days=40)).replace(day=3),
              check="agent_action", allowed=False)  # fmt: skip
    with mock.patch.object(audit_log, "datetime") as fake:
        fake.now.return_value = now.replace(day=1) - timedelta(days=2)
        log.summarize()
    old_marker = log._meta("summary_head")
    _write_at(log, now.replace(day=1) - timedelta(days=3), check="money_action", allowed=True)
    log.write(AuditRecord(check="agent_action", allowed=True, reason="made-up"))
    log.summarize()
    with sqlite3.connect(log.path) as db:
        db.execute("DELETE FROM summaries WHERE n = 2")
        db.execute("UPDATE meta SET value=? WHERE key='summary_head'", (old_marker,))
    assert not log.verify_summaries()["ok"] and not log.verify()["ok"]


def test_a_short_retention_still_counts_every_record_in_the_summary(tmp_path):
    log = AuditLog(str(tmp_path / "a.db"), retention_days=None)
    month = (datetime.now(timezone.utc).replace(day=1) - timedelta(days=40)).replace(day=1)
    for day in (2, 2, 3):
        _write_at(log, month.replace(day=day), check="agent_action", allowed=True)
    _write_at(log, month.replace(day=20), check="agent_action", allowed=False)
    with mock.patch.object(audit_log, "datetime") as fake:  # cleanup in the middle of the month
        fake.now.return_value = month.replace(day=25)
        fake.fromisoformat = datetime.fromisoformat
        assert log.cleanup(10, 10) == 3
    assert log.summaries() == []  # the month is not over yet: only a sealed part
    log.write(AuditRecord(check="agent_action", allowed=True, reason="made-up"))
    log.summarize()
    (summary,) = log.summaries(month.strftime("%Y-%m"))
    assert summary["total"] == 4 and summary["first_seq"] == 1 and summary["last_seq"] == 4
    assert log.verify()["ok"]


# ---- 4 and 7: stores bound to this install, rollback found, reset only of real stores -----


def _logbook(tmp_path):
    return AuditLog(str(tmp_path / "orto_audit.db"))


def test_deleting_the_list_of_stores_does_not_allow_a_fresh_start(tmp_path):
    audit = _logbook(tmp_path)
    path = str(tmp_path / "orto_money_totals.db")
    store = MoneyStore(path, audit=audit)
    store.add("bot", "EUR", 40000, None)
    store.close()
    with sqlite3.connect(audit.path) as db:
        db.execute("DELETE FROM meta WHERE key LIKE 'store:%'")
    os.remove(path)
    os.remove(path + ".key")
    audit = AuditLog(audit.path)
    with pytest.raises(ValueError, match="list of stores"):
        MoneyStore(path, audit=audit)
    assert not audit.verify()["ok"]


def test_an_older_copy_of_a_store_put_back_is_refused(tmp_path):
    audit = _logbook(tmp_path)
    path = str(tmp_path / "orto_money_totals.db")
    MoneyStore(path, audit=audit).close()
    shutil.copy(path, tmp_path / "old.db")
    shutil.copy(path + ".key", tmp_path / "old.key")
    store = MoneyStore(path, audit=audit)
    store.add("bot", "EUR", 45000, None)
    store.close()
    shutil.copy(tmp_path / "old.db", path)
    shutil.copy(tmp_path / "old.key", path + ".key")
    with pytest.raises(ValueError, match="older copy"):
        MoneyStore(path, audit=audit)


def test_a_store_from_another_install_is_refused(tmp_path):
    (tmp_path / "one").mkdir()
    (tmp_path / "two").mkdir()
    audit = _logbook(tmp_path / "one")
    path = str(tmp_path / "one" / "orto_money_totals.db")
    MoneyStore(path, audit=audit).close()
    MoneyStore(str(tmp_path / "two" / "m.db"), audit=_logbook(tmp_path / "two")).close()
    for suffix in ("", ".key"):
        shutil.copy(tmp_path / "two" / ("m.db" + suffix), path + suffix)
    with pytest.raises(ValueError, match="another Orto install"):
        MoneyStore(path, audit=audit)


def test_old_files_put_back_after_a_reset_are_refused(tmp_path):
    audit = _logbook(tmp_path)
    path = str(tmp_path / "orto_approvals.db")
    ApprovalStore(path, audit=audit).close()
    shutil.copy(path, tmp_path / "old.db")
    shutil.copy(path + ".key", tmp_path / "old.key")
    audit.close()
    assert orto_cli(["reset-store", "approvals", "--audit", str(tmp_path / "orto_audit.db"),
                     "--yes-i-am-sure"]) == 0  # fmt: skip
    shutil.copy(tmp_path / "old.db", path)
    shutil.copy(tmp_path / "old.key", path + ".key")
    with pytest.raises(ValueError, match="reset on purpose"):
        ApprovalStore(path, audit=AuditLog(str(tmp_path / "orto_audit.db")))


def test_a_used_yes_does_not_work_again_after_a_rollback(tmp_path):
    audit = _logbook(tmp_path)
    path = str(tmp_path / "orto_approvals.db")
    store = ApprovalStore(path, audit=audit)
    binding = store.binding("bot", "sess-1", "issue_refund", {"amount": 30, "currency": "EUR"})
    aid = store.request(binding, "bot", "job", "issue_refund", "Refund of 30.00 EUR")
    store.answer(aid, True)
    store.close()
    shutil.copy(path, tmp_path / "snap.db")
    shutil.copy(path + ".key", tmp_path / "snap.key")
    store = ApprovalStore(path, audit=audit)
    assert store.use(aid, binding) == "approved" and store.use(aid, binding) == "used"
    assert [r["rule"] for r in audit.query(check="approval")][0] == "approval_used"
    # the store row rolled back while running: the logbook still knows the YES was used
    with store._tx() as db:
        db.execute("UPDATE approvals SET status = 'approved' WHERE id = ?", (aid,))
    assert store.use(aid, binding) == "used"
    store.close()
    shutil.copy(tmp_path / "snap.db", path)  # and an older copy at a restart is refused
    shutil.copy(tmp_path / "snap.key", path + ".key")
    for suffix in ("-wal", "-shm"):
        if os.path.exists(path + suffix):
            os.remove(path + suffix)
    with pytest.raises(ValueError, match="older copy"):
        ApprovalStore(path, audit=audit)


def test_reset_store_refuses_the_logbook_and_unknown_files(tmp_path, capsys):
    audit_path = str(tmp_path / "orto_audit.db")
    audit = AuditLog(audit_path)
    MoneyStore(str(tmp_path / "orto_money_totals.db"), audit=audit).close()
    audit.close()
    for target in (audit_path, audit_path + ".key", audit_path + ".anchor"):
        assert orto_cli(["reset-store", target, "--audit", audit_path, "--yes-i-am-sure"]) == 2
    assert "the logbook itself" in capsys.readouterr().err
    other = tmp_path / "notes.db"
    sqlite3.connect(other).close()
    assert orto_cli(["reset-store", str(other), "--audit", audit_path, "--yes-i-am-sure"]) == 2
    assert "not a store" in capsys.readouterr().err
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "notes.db", "orto_audit.db", "orto_audit.db.anchor", "orto_audit.db.key",
        "orto_money_totals.db", "orto_money_totals.db.key",
    ]  # fmt: skip
    assert AuditLog(audit_path).verify()["ok"]


def test_an_old_money_file_is_upgraded_and_keeps_todays_total(tmp_path):
    path = str(tmp_path / "orto_money_totals.db")
    with sqlite3.connect(path) as db:  # a money totals file from before stores had a key
        db.execute(
            "CREATE TABLE day_totals (helper_id TEXT NOT NULL, day TEXT NOT NULL, currency "
            "TEXT NOT NULL, cents INTEGER NOT NULL, PRIMARY KEY (helper_id, day, currency))"
        )
        db.execute("INSERT INTO day_totals VALUES ('bot', ?, 'EUR', 45000)", (today_utc(),))
    audit = _logbook(tmp_path)
    store = MoneyStore(path, audit=audit)
    assert store.total("bot", "EUR") == 45000
    assert oct(os.stat(path + ".key").st_mode & 0o777) == "0o600"
    store.close()
    assert MoneyStore(path, audit=audit).total("bot", "EUR") == 45000  # and after a restart
    assert [r["rule"] for r in audit.query(check="store")] == ["store_created"]
    assert audit.verify()["ok"]


# ---- 3: a changed admin token logs everyone out ----------------------------------------


def test_logins_do_not_survive_a_changed_admin_token(tmp_path):
    from fastapi import FastAPI  # pyright: ignore[reportMissingImports]
    from fastapi.testclient import TestClient  # pyright: ignore[reportMissingImports]
    from orto_api.app.app import register_routes
    from orto_api.app.config import AuditConfig, AuthConfig, Config

    from tests.test_approvals import BASE as API_BASE, CARD, HELPER_TOKEN, form

    tmp = pathlib.Path(tmp_path)
    (tmp / "support.card").write_text(CARD.format(mode="enforce", helper="support-bot"))

    def client(token):
        cfg = Config(
            input_scanners=[], output_scanners=[],
            auth=AuthConfig(type="http_bearer", token=token), agent_guard=API_BASE,
            job_cards=[str(tmp / "support.card")],
            helper_tokens=[{"token": HELPER_TOKEN, "helpers": ["support-bot"]}],  # pyright: ignore
            audit=AuditConfig(path=str(tmp / "audit.db")),
        )  # fmt: skip
        app = FastAPI()
        register_routes(app, cfg, lambda: [], lambda: [])
        return TestClient(app, base_url="http://testserver", client=("testclient", 50000))

    old, new = "made-up-old-admin-token-000000000000", "made-up-new-admin-token-111111111111"
    first = client(old)
    cookie = form(first, "/approvals/login", token=old).cookies["orto_approvals"]
    first.cookies.set("orto_approvals", cookie)
    assert "Log out" in first.get("/approvals").text
    again = client(old)  # a restart with the same token keeps the login
    again.cookies.set("orto_approvals", cookie)
    assert "Log out" in again.get("/approvals").text
    rotated = client(new)  # the token was changed: everyone is logged out
    rotated.cookies.set("orto_approvals", cookie)
    assert "Log out" not in rotated.get("/approvals").text
    audit = AuditLog(str(tmp / "audit.db"))
    assert "logins_wiped" in [r["rule"] for r in audit.query(check="store")]
    assert form(rotated, "/approvals/login", token=new).status_code == 303


# ---- 6: a cancelled raise stays cancelled after the 1-year history cleanup ----------------


def test_a_cancelled_raise_does_not_come_back_after_a_year(tmp_path):
    limits = LimitStore(str(tmp_path / "limits.db"))

    def guard(lines):
        return AgentGuard(
            BASE, job_card=JobCard.parse(HEAD.format(mode="enforce") + lines),
            money_store=str(tmp_path / "m.db"), approval_store=str(tmp_path / "a.db"),
            limit_store=limits,
        )  # fmt: skip

    guard(MONEY)
    raised = MONEY.replace("50 EUR each", "60 EUR each")
    guard(raised)
    limits.cancel(limits.pending()[0]["raise_id"])
    day = 24 * 3600
    limits.clock = lambda: time.time() + 366 * day
    limits._last_cleanup = 0
    g = guard(raised)  # cleanup runs inside the sync
    assert limits.pending() == []
    limits.clock = lambda: time.time() + 368 * day
    assert g._card_rules._sync()["free_each:refund"] == (5000, "EUR")  # pyright: ignore
