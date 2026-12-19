"""Logbook (audit log) tests. Made-up data only."""

import io
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import structlog

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog, AuditRecord
from orto.audit.__main__ import main as audit_cli
from orto.util import configure_logger
from tests.conftest import API_TOKEN

SECRET = "made-up-planted-secret-7f3a9c"  # must never reach the database file
AUTH = {"Authorization": f"Bearer {API_TOKEN}"}
POLICY = {
    "tools": {"search_docs": {}, "send_email": {"kind": "email", "email_domains": ["example.com"]}}
}


class FakeScanner:
    """Made-up input/output scanner: blocks text that contains the word 'bad'."""

    def scan(self, *texts):
        text = texts[-1]
        return text, "bad" not in text, 0.9 if "bad" in text else 0.0


@pytest.fixture
def log(tmp_path):
    return AuditLog(str(tmp_path / "audit.db"))


def _db_bytes(path):
    files = [str(path) + suffix for suffix in ("", "-wal", "-journal")]
    return b"".join(Path(f).read_bytes() for f in files if os.path.exists(f))


def test_one_record_per_agent_decision(log):
    guard = AgentGuard(POLICY, audit=log)
    allowed = guard.check("search_docs", {"query": "weather"}, request_id="req-1")
    blocked = guard.check("send_email", {"to": "eve@evil.test"}, request_id="req-2")
    unknown = guard.check("delete_database", {})
    assert allowed.allowed and not blocked.allowed and not unknown.allowed
    rows = log.query()
    assert [r["request_id"] for r in rows] == ["", "req-2", "req-1"]  # newest first
    newest_blocked = rows[1]
    assert newest_blocked["check"] == "agent_action"
    assert newest_blocked["allowed"] is False
    assert newest_blocked["reason"] == blocked.reason
    assert newest_blocked["rule"] == blocked.rule and newest_blocked["risk"] == blocked.risk
    assert newest_blocked["subject"] == "send_email" and newest_blocked["ts"].endswith("Z")
    assert newest_blocked["content_len"] > 0 and len(newest_blocked["content_hash"]) == 32
    assert {"helper_id", "job_id", "data_origin"} <= set(newest_blocked)
    assert log.verify()["ok"]


def test_guard_without_audit_writes_nothing(tmp_path):
    AgentGuard(POLICY).check("search_docs", {})
    assert list(tmp_path.iterdir()) == []


def test_no_raw_text_in_database(tmp_path):
    path = tmp_path / "audit.db"
    log = AuditLog(str(path))
    guard = AgentGuard(POLICY, audit=log)
    guard.check("search_docs", {"query": SECRET})
    guard.check("send_email", {"to": "bob@example.com", "body": SECRET})
    guard.check(f"odd tool! {SECRET}", {"x": 1})  # odd tool name becomes a hash label
    guard.check("SECRETxyzzy-sk-live-PROMPTTEXT", {})  # plain but unknown tool name
    log.close()
    data = _db_bytes(path)
    assert SECRET.encode() not in data
    assert b"bob@example.com" not in data
    assert b"SECRETxyzzy" not in data
    # same text, same keyed hash: records can still be compared without the text
    rows = AuditLog(str(path)).query(check="agent_action")
    assert rows[-1]["content_hash"] != ""


def test_api_records_scans_without_text(api_client):
    client = api_client
    client.app.state.scanners["input"].append(FakeScanner())
    client.app.state.scanners["output"].append(FakeScanner())
    assert (
        client.post("/scan/prompt", json={"prompt": f"bad {SECRET}"}, headers=AUTH).json()[
            "is_valid"
        ]
        is False
    )
    assert client.post("/analyze/prompt", json={"prompt": "hello"}, headers=AUTH).status_code == 200
    out = client.post("/scan/output", json={"prompt": "hi", "output": SECRET}, headers=AUTH)
    assert out.json()["is_valid"] is True
    client.post("/analyze/output", json={"prompt": "hi", "output": "bad"}, headers=AUTH)
    action = client.post(
        "/check/action", json={"tool": "search_docs", "args": {"q": SECRET}}, headers=AUTH
    )
    assert action.json()["allowed"] is True

    records = client.get("/audit", headers=AUTH).json()["records"]
    # store_created and the dashboard setup code at the start
    records = [r for r in records if r["check"] not in ("store", "account")]
    assert [r["check"] for r in records] == [
        "agent_action",
        "analyze_output",
        "scan_output",
        "analyze_prompt",
        "scan_prompt",
    ]
    assert records[0]["request_id"] == action.headers["X-Request-ID"]
    scan = records[-1]
    assert scan["allowed"] is False and scan["rule"] == "FakeScanner" and scan["risk"] == 0.9
    assert scan["reason"] == "Blocked by one or more scanners (names in rule)."
    assert SECRET.encode() not in _db_bytes(client.app.state.audit_path)


def test_tamper_is_found(log, tmp_path):
    guard = AgentGuard(POLICY, audit=log)
    for i in range(5):
        guard.check("search_docs", {"n": i})
    result = log.verify()
    assert result["ok"] and result["checked"] == 5 and result["head"].startswith("5:")

    conn = sqlite3.connect(log.path)
    conn.execute("UPDATE records SET allowed = 0, reason = 'edited' WHERE seq = 3")
    conn.commit()
    result = log.verify()
    assert not result["ok"] and result["first_broken_seq"] == 3 and result["checked"] == 2
    assert audit_cli(["--path", log.path, "verify"]) == 1


@pytest.mark.parametrize(
    "sql, seq",
    [
        ("DELETE FROM records WHERE seq = 2", 2),  # removed from the middle
        ("DELETE FROM records WHERE seq = 5", 5),  # newest removed
        ("UPDATE meta SET value = '[9, \"x\", \"y\"]' WHERE key = 'head'", None),
    ],
)
def test_removed_records_are_found(log, sql, seq):
    guard = AgentGuard(POLICY, audit=log)
    for i in range(5):
        guard.check("search_docs", {"n": i})
    conn = sqlite3.connect(log.path)
    conn.execute(sql)
    conn.commit()
    result = log.verify()
    assert not result["ok"] and result["first_broken_seq"] == seq


def test_wrong_key_is_refused(log, tmp_path):
    log.write(AuditRecord(check="agent_action", allowed=True, reason="ok"))
    (tmp_path / "other.key").write_text("00" * 32)
    with pytest.raises(ValueError):
        AuditLog(log.path, key_path=str(tmp_path / "other.key"))


def test_filters(log):
    for allowed, check in [(True, "agent_action"), (False, "agent_action"), (False, "scan_prompt")]:
        log.write(AuditRecord(check=check, allowed=allowed, reason="made-up"))
    assert len(log.query()) == 3
    assert [r["check"] for r in log.query(allowed=False)] == ["scan_prompt", "agent_action"]
    assert len(log.query(allowed=True)) == 1
    assert len(log.query(check="scan_prompt")) == 1
    assert len(log.query(limit=2)) == 2
    now = datetime.now(timezone.utc)
    assert len(log.query(since=now - timedelta(minutes=5), until=now + timedelta(minutes=5))) == 3
    assert log.query(since=(now + timedelta(hours=1)).isoformat()) == []
    assert log.query(until="2000-01-01T00:00:00Z") == []
    with pytest.raises(ValueError):
        log.query(since="not a time")


def test_cleanup_keeps_chain_verifiable(log, monkeypatch):
    from orto.audit import log as audit_log

    old = (datetime.now(timezone.utc) - timedelta(days=100)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    monkeypatch.setattr(audit_log, "_now", lambda: old)  # the first two are old
    for i in range(2):
        log.write(AuditRecord(check="agent_action", allowed=True, reason="made-up"))
    monkeypatch.undo()
    for i in range(2):
        log.write(AuditRecord(check="agent_action", allowed=True, reason="made-up"))
    assert log.cleanup(90) == 2
    assert [r["seq"] for r in log.query()] == [4, 3]
    assert log.verify()["ok"]
    log.write(AuditRecord(check="agent_action", allowed=False, reason="made-up"))
    result = log.verify()
    assert result["ok"] and result["checked"] == 3
    # a forged checkpoint (no key) is detected
    log._conn.execute("UPDATE meta SET value = '[3, \"x\", \"y\"]' WHERE key = 'checkpoint'")
    assert log.verify()["problem"] == "checkpoint was changed"


def test_write_failure_does_not_change_decision(log, monkeypatch):
    def broken_write(record):
        raise sqlite3.OperationalError("disk is full (made-up)")

    monkeypatch.setattr(log, "write", broken_write)
    guard = AgentGuard(POLICY, audit=log)
    stream = io.StringIO()
    configure_logger("DEBUG", True, stream)
    try:
        assert guard.check("send_email", {"to": "eve@evil.test"}).allowed is False
        assert guard.check("search_docs", {}).allowed is True
        assert guard.check("delete_database", {}).allowed is False
    finally:
        structlog.reset_defaults()
    lines = [json.loads(line) for line in stream.getvalue().splitlines() if line.startswith("{")]
    errors = [x for x in lines if x.get("event") == "Audit log write failed"]
    assert len(errors) == 3 and errors[0]["level"] == "error"


def test_audit_endpoint_needs_token(api_client):
    assert api_client.get("/audit").status_code in (401, 403)
    assert api_client.get("/audit", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert api_client.get("/audit", headers=AUTH).status_code == 200


def test_audit_endpoint_filters(api_client):
    client = api_client
    client.post("/check/action", json={"tool": "search_docs"}, headers=AUTH)
    client.post("/check/action", json={"tool": "delete_database"}, headers=AUTH)
    client.post("/scan/prompt", json={"prompt": "hello"}, headers=AUTH)
    get = lambda **p: client.get("/audit", params=p, headers=AUTH)  # noqa: E731
    assert len(get(allowed="false").json()["records"]) == 1
    assert len(get(check="agent_action").json()["records"]) == 2
    assert len(get(limit=1).json()["records"]) == 1
    assert get(since="2000-01-01T00:00:00Z").status_code == 200
    assert get(since="yesterday").status_code == 400
    too_far = get(since="9999-12-31T23:59:59-05:00")
    assert too_far.status_code == 400 and "ISO" in too_far.json()["message"]
    assert get(limit=5000).status_code == 422


def test_cli_list_and_verify(log, capsys):
    log.write(AuditRecord(check="agent_action", allowed=False, reason="made-up reason", rule="r1"))
    log.write(AuditRecord(check="scan_prompt", allowed=True, reason="made-up ok"))
    assert audit_cli(["--path", log.path, "verify"]) == 0
    assert "OK: 2 records" in capsys.readouterr().out
    assert audit_cli(["--path", log.path, "list", "--blocked"]) == 0
    out = capsys.readouterr().out
    assert "BLOCKED" in out and "ALLOWED" not in out
    assert audit_cli(["--path", log.path, "list", "--check", "scan_prompt", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["check"] == "scan_prompt"
    assert audit_cli(["--path", log.path + ".missing", "verify"]) == 2


def _five(log):
    guard = AgentGuard(POLICY, audit=log)
    for i in range(5):
        guard.check("search_docs", {"n": i})


def _sql(log, *statements):
    conn = sqlite3.connect(log.path)
    for sql in statements:
        conn.execute(sql)
    conn.commit()
    conn.close()


@pytest.mark.parametrize(
    "statements",
    [
        ["DELETE FROM records WHERE seq >= 4", "DELETE FROM meta WHERE key = 'head'"],
        ["DELETE FROM records", "DELETE FROM meta WHERE key = 'head'"],
        ["DELETE FROM records WHERE seq = 5"],
    ],
)
def test_removing_newest_records_and_head_is_found(log, statements):
    _five(log)
    _sql(log, *statements)
    assert not log.verify()["ok"]
    assert audit_cli(["--path", log.path, "verify"]) == 1


def test_missing_or_forged_anchor_is_found(log):
    _five(log)
    anchor = Path(log.anchor_path)
    good = anchor.read_text()
    anchor.write_text('[5, "x", "y"]')
    assert log.verify()["problem"] == "anchor file was changed"
    anchor.unlink()
    assert log.verify()["problem"] == "anchor file is missing"
    anchor.write_text(good)
    assert log.verify()["ok"]


def test_older_copy_of_the_database_is_found(log, tmp_path):
    guard = AgentGuard(POLICY, audit=log)
    guard.check("search_docs", {"n": 1})
    old_copy = Path(log.path).read_bytes()
    guard.check("send_email", {"to": "eve@evil.test"})  # the record someone wants gone
    log.close()
    Path(log.path).write_bytes(old_copy)
    result = AuditLog(log.path, retention_days=None).verify()
    assert not result["ok"] and "anchor" in result["problem"]


def test_deleted_database_with_anchor_is_refused(log):
    _five(log)
    log.close()
    os.unlink(log.path)
    with pytest.raises(ValueError, match="anchor"):
        AuditLog(log.path)


def test_expect_head(log, capsys):
    _five(log)
    head = log.verify()["head"]
    log.write(AuditRecord(check="agent_action", allowed=True, reason="made-up"))
    assert log.verify(expect_head=head)["ok"]  # an older head is still in the chain
    assert audit_cli(["--path", log.path, "verify", "--expect-head", head]) == 0
    assert "Head: 6:" in capsys.readouterr().out
    assert not log.verify(expect_head="5:" + "ab" * 32)["ok"]
    assert audit_cli(["--path", log.path, "verify", "--expect-head", "ab" * 32]) == 1


def test_missing_key_is_never_recreated(log, capsys):
    _five(log)
    log.close()
    os.unlink(log.path + ".key")
    _sql(log, "DELETE FROM meta WHERE key = 'key_check'")
    with pytest.raises(ValueError, match="key missing"):
        AuditLog(log.path)
    for command in (["verify"], ["list"]):
        assert audit_cli(["--path", log.path, *command]) == 2
        assert "key missing" in capsys.readouterr().err
    assert not os.path.exists(log.path + ".key")


def test_key_file_permissions(tmp_path, capsys):
    path = str(tmp_path / "audit.db")
    AuditLog(path).close()
    assert os.stat(path + ".key").st_mode & 0o777 == 0o600
    os.chmod(path + ".key", 0o644)
    log = AuditLog(path)
    assert any("other users" in w for w in log.verify()["warnings"])
    assert audit_cli(["--path", path, "verify"]) == 0
    assert "WARNING" in capsys.readouterr().out


def test_only_orto_reasons_are_stored_as_text(log):
    guard = AgentGuard(POLICY, audit=log)
    decisions = [
        guard.check("search_docs", {}),
        guard.check("send_email", {"to": "eve@evil.test"}),
        guard.check("search_docs", {"path": "/home/x/.ssh/id_rsa"}),
    ]
    log.write(AuditRecord(check="agent_action", allowed=False, reason=f"user said {SECRET}"))
    rows = log.query()
    assert [r["reason"] for r in rows[1:]] == [d.reason for d in reversed(decisions)]
    assert rows[0]["reason"].startswith("custom reason #") and SECRET not in rows[0]["reason"]


def test_bad_time_in_cli(log, capsys):
    assert audit_cli(["--path", log.path, "list", "--since", "9999-12-31T23:59:59-05:00"]) == 2
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "ISO" in err
