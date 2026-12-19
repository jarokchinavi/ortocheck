"""Ask a person (F5): actions that wait for a person's YES. Made-up data only."""

import os

import pytest
from orto_api.app import approvals_page as page

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog
from orto.job_card import JobCard, JobCardError
from orto.job_card.approvals import ApprovalError, ApprovalStore
from tests.conftest import API_TOKEN
from tests.dashboard_kit import csrf as _csrf
from tests.dashboard_kit import field as _field

BASE = {
    "tools": {
        "search_docs": {},
        "send_email": {"kind": "email", "email_domains": ["*.test"]},
        "issue_refund": {},
        "close_account": {},
        "run_shell": {"kind": "shell", "commands": ["ls"]},
    },
    "resolve_dns": False,
}

CARD = """\
helper: {helper}
job id: support-2026
job: Answers customer questions and gives refunds.
mode: {mode}
ends on: 2099-12-31
may use search_docs
may use send_email
may send email to shop.test
may use close_account
may use run_shell
may refund with issue_refund
needs a person for refunds over 100 EUR, 1000 EUR per day
no more than 1000 EUR per day
needs a person for: close_account
"""
HELPER_TOKEN = "made-up-helper-token-0001"


def card(mode="enforce", helper="support-bot"):
    return JobCard.parse(CARD.format(mode=mode, helper=helper))


def make_guard(tmp_path, mode="enforce", helper="support-bot", audit=None, store=None):
    return AgentGuard(
        BASE,
        audit=audit,
        job_card=card(mode, helper),
        money_store=str(tmp_path / "money.db"),
        approval_store=store if store is not None else str(tmp_path / "approvals.db"),
    )


def close(guard, account="acc-1", session="s1", approval_id=None):
    return guard.check(
        "close_account", {"account": account}, session_id=session, approval_id=approval_id
    )


def store_of(guard):
    return guard._card_rules.approvals


# ---- the guard ----------------------------------------------------------------------


def test_waits_then_yes_allows_exactly_once(tmp_path):
    g = make_guard(tmp_path)
    assert g.check("search_docs", {"q": "hours"}).allowed  # other actions do not wait
    d = close(g)
    assert (d.allowed, d.state, d.rule) == (False, "waiting", "waiting_for_person")
    assert d.approval_id.startswith("ap_") and d.reason.startswith("Waiting for a person: ")
    assert d.to_dict()["state"] == "waiting" and d.to_dict()["approval_id"] == d.approval_id
    assert close(g).approval_id == d.approval_id  # asking again: the same waiting approval
    again = close(g, approval_id=d.approval_id)  # nobody answered yet
    assert again.state == "waiting" and not again.allowed
    store_of(g).answer(d.approval_id, True)
    ok = close(g, approval_id=d.approval_id)
    assert ok.allowed and ok.state == "allowed" and ok.rule == "approved_by_person"
    used = close(g, approval_id=d.approval_id)
    assert not used.allowed and used.state == "blocked" and used.rule == "approval_used"


def test_yes_is_bound_to_args_session_tool_and_helper(tmp_path):
    shared = ApprovalStore(str(tmp_path / "approvals.db"))
    g = make_guard(tmp_path, store=shared)
    other = make_guard(tmp_path, helper="other-bot", store=shared)
    aid = close(g).approval_id
    shared.answer(aid, True)
    assert close(g, account="acc-2", approval_id=aid).rule == "approval_mismatch"
    assert close(g, session="s2", approval_id=aid).rule == "approval_mismatch"
    assert close(other, approval_id=aid).rule == "approval_mismatch"
    d = g.check("send_email", {"to": "a@shop.test"}, session_id="s1", approval_id=aid)
    assert d.allowed and d.rule != "approved_by_person"  # no wait needed: id is ignored
    assert close(g, approval_id="ap_" + "x" * 24).rule == "approval_unknown"
    assert close(g, approval_id=aid).rule == "approved_by_person"  # still unused


def test_no_and_expired_block_the_retry(tmp_path):
    g = make_guard(tmp_path)
    store = store_of(g)
    aid = close(g).approval_id
    store.answer(aid, False)
    d = close(g, approval_id=aid)
    assert not d.allowed and d.rule == "denied_by_person"
    with pytest.raises(ApprovalError, match="already answered"):
        store.answer(aid, True)  # a NO cannot be turned into a YES
    aid = close(g, account="acc-9").approval_id
    store.clock = lambda: __import__("time").time() + 31 * 60  # 30 minutes by default
    assert store.pending() == []
    d = close(g, account="acc-9", approval_id=aid)
    assert not d.allowed and d.rule == "approval_expired"
    with pytest.raises(ApprovalError, match="expired"):
        store.answer(aid, True)


def test_approved_but_not_used_in_time_expires(tmp_path):
    g = make_guard(tmp_path)
    store = store_of(g)
    aid = close(g).approval_id
    store.answer(aid, True)
    store.clock = lambda: __import__("time").time() + 31 * 60
    assert close(g, approval_id=aid).rule == "approval_expired"


def test_money_over_the_limit_waits_and_counts_only_after_yes(tmp_path):
    g = make_guard(tmp_path)
    assert g.check("issue_refund", {"amount": "100", "currency": "EUR"}).allowed
    args = {"order": "A-1", "amount": "120.00", "currency": "EUR"}
    d = g.check("issue_refund", args)
    assert d.state == "waiting"
    money = g._card_rules.store
    assert money.total("support-bot", "EUR") == 10000  # the waiting refund is not counted
    pending = store_of(g).pending()
    # the plain summary; since Dec 12 a money action also names its order (short plain
    # field) for the owner, but never the other arguments
    assert [p["summary"] for p in pending] == ["Refund of 120.00 EUR [details] ref=A-1"]
    assert "120.00\"" not in str(pending) and "'amount'" not in str(pending)
    store_of(g).answer(d.approval_id, True)
    assert g.check("issue_refund", args, approval_id=d.approval_id).allowed
    assert money.total("support-bot", "EUR") == 22000
    # the hard daily limit still stands, even with a YES
    mid = {"amount": "700", "currency": "EUR"}  # 220 + 700 fits the day: it waits
    aid = g.check("issue_refund", mid).approval_id
    store_of(g).answer(aid, True)
    assert g.check("issue_refund", {"amount": "90", "currency": "EUR"}).allowed  # now 310
    d = g.check("issue_refund", mid, approval_id=aid)  # 310 + 700 > 1000
    assert not d.allowed and d.rule == "money_daily_limit"


def test_base_blocks_never_wait(tmp_path):
    g = make_guard(tmp_path)
    d = g.check("close_account", {"account": "acc-1", "note": "token AKIAABCDEFGHIJKLMNOP"})
    assert d.state == "blocked" and d.approval_id is None


def test_trial_mode_really_waits(tmp_path):
    """Owner, Dec 7: trial mode applies the real rules (it waits like "on"), marked "Trial: "."""
    audit = AuditLog(str(tmp_path / "audit.db"))
    g = make_guard(tmp_path, mode="trial", audit=audit)
    d = close(g)
    assert not d.allowed and d.state == "waiting" and d.rule == "waiting_for_person"
    assert d.reason.startswith("Waiting for a person: ") and d.approval_id
    assert g._card_rules.approvals is not None
    d = g.check("run_shell", {"command": "rm -rf /"})
    assert not d.allowed  # critical blocks stay, also in trial mode
    rows = audit.query()
    assert "waiting_for_person" in [r["rule"] for r in rows]
    assert not any(r["reason"].startswith("Trial: ") for r in rows if r["check"] == "agent_action")


def test_logbook_has_waiting_yes_no_expired(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    g = make_guard(tmp_path, audit=audit)
    store = store_of(g)
    a = close(g).approval_id
    store.answer(a, True)
    close(g, approval_id=a)
    b = close(g, account="acc-2").approval_id
    store.answer(b, False)
    close(g, account="acc-3")
    store.clock = lambda: __import__("time").time() + 31 * 60
    store.pending()
    records = [r for r in audit.query(limit=50) if r["check"] != "store"]  # store_created
    rules = {r["rule"] for r in records}
    assert {"waiting_for_person", "approved_by_person", "denied_by_person"} <= rules
    assert "approval_expired" in rules
    assert all(not r["reason"].startswith("custom reason") for r in records)
    assert audit.verify()["ok"]
    assert all(r["helper_id"] == "support-bot" for r in records)


def test_approvals_survive_a_restart(tmp_path):
    g = make_guard(tmp_path)
    aid = close(g).approval_id
    store_of(g).close()
    g2 = make_guard(tmp_path)  # same files: a new process
    assert [p["approval_id"] for p in store_of(g2).pending()] == [aid]
    store_of(g2).answer(aid, True)
    assert close(g2, approval_id=aid).allowed
    assert oct(os.stat(tmp_path / "approvals.db.key").st_mode & 0o777) == "0o600"


@pytest.mark.parametrize("damage", ["key_missing", "db_missing", "db_replaced", "key_short"])
def test_damaged_store_is_refused_never_reset(tmp_path, damage):
    path = tmp_path / "approvals.db"
    ApprovalStore(str(path)).close()
    if damage == "key_missing":
        os.remove(str(path) + ".key")
    elif damage == "db_missing":
        os.remove(path)
    elif damage == "db_replaced":
        os.remove(path)
        other = tmp_path / "other.db"
        ApprovalStore(str(other)).close()
        os.rename(other, path)
    else:
        with open(str(path) + ".key", "wb") as f:
            f.write(b"short")
    with pytest.raises(ValueError, match="approval store"):
        ApprovalStore(str(path))


def test_card_lines():
    c = card()
    assert c.needs_person == {"close_account"} and c.asks_person
    assert c.money["free_each:refund"] == 10000 and c.money["hard_day"] == 100000
    with pytest.raises(JobCardError, match="not allowed on this card"):
        JobCard.parse(CARD.format(mode="enforce", helper="x") + "needs a person for: wipe_disk\n")
    with pytest.raises(JobCardError, match="already a"):
        JobCard.parse(
            CARD.format(mode="enforce", helper="x")
            + "refunds over 50 EUR, 99 EUR per day need my OK\n"
        )


def test_canonical_args_order_does_not_matter(tmp_path):
    g = make_guard(tmp_path)
    aid = g.check("close_account", {"a": 1, "b": 2}).approval_id
    store_of(g).answer(aid, True)
    assert g.check("close_account", {"b": 2, "a": 1}, approval_id=aid).allowed


# ---- the API and the page -----------------------------------------------------------


def make_app(tmp_path, https=False, ip="testclient", insecure=False, card_text=None):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from orto_api.app.app import register_routes
    from orto_api.app.config import AuditConfig, AuthConfig, Config

    path = tmp_path / "support.card"
    path.write_text(card_text or CARD.format(mode="enforce", helper="support-bot"))
    auth = (
        AuthConfig(insecure_disable=True)
        if insecure
        else AuthConfig(type="http_bearer", token=API_TOKEN)
    )
    config = Config(
        input_scanners=[],
        output_scanners=[],
        auth=auth,
        agent_guard=BASE,
        job_cards=[str(path)],
        helper_tokens=[{"token": HELPER_TOKEN, "helpers": ["support-bot"]}],
        audit=AuditConfig(path=str(tmp_path / "audit.db")),
    )
    app = FastAPI()
    register_routes(app, config, lambda: [], lambda: [])
    base = "https://testserver" if https else "http://testserver"
    return TestClient(app, base_url=base, client=(ip, 50000))


ME = {"Authorization": "Bearer " + HELPER_TOKEN}
ADMIN = {"Authorization": "Bearer " + API_TOKEN}


def ask(client, approval_id=None, account="acc-1"):
    body = {"helper_id": "support-bot", "tool": "close_account", "args": {"account": account}}
    if approval_id:
        body["approval_id"] = approval_id
    return client.post("/check/action", json=body, headers=ME).json()


def test_api_answer_is_admin_only(tmp_path):
    client = make_app(tmp_path)
    d = ask(client)
    assert d["state"] == "waiting" and d["allowed"] is False and d["approval_id"]
    aid = d["approval_id"]
    assert client.get("/approvals/pending", headers=ME).status_code == 403
    assert (
        client.post(f"/approvals/{aid}/answer", json={"answer": "yes"}, headers=ME).status_code
        == 403
    )
    assert client.get("/approvals/pending").status_code in (401, 403)
    pending = client.get("/approvals/pending", headers=ADMIN).json()["approvals"]
    assert [p["approval_id"] for p in pending] == [aid]
    r = client.post(f"/approvals/{aid}/answer", json={"answer": "maybe"}, headers=ADMIN)
    assert r.status_code == 422
    # Dec 13: the admin key never says Yes (any kind of approval); the dashboard does
    r = client.post(f"/approvals/{aid}/answer", json={"answer": "yes"}, headers=ADMIN)
    assert r.status_code == 409 and "dashboard" in r.json()["message"]
    assert ask(client, aid)["state"] == "waiting"  # still waiting
    client.app.state.approvals.answer(aid, True)  # what the dashboard does after PIN + confirm
    r = client.post(f"/approvals/{aid}/answer", json={"answer": "no"}, headers=ADMIN)
    assert r.status_code == 409
    assert ask(client, aid, account="acc-2")["rule"] == "approval_mismatch"
    ok = ask(client, aid)
    assert ok["allowed"] is True and ok["rule"] == "approved_by_person"
    assert ask(client, aid)["rule"] == "approval_used"
    body = {"helper_id": "support-bot", "tool": "close_account", "args": {}, "approval_id": "x"}
    assert client.post("/check/action", json=body, headers=ME).status_code == 422


def _login(client):
    r = client.post(
        "/approvals/login",
        content=f"token={API_TOKEN}",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    return r


def form(client, url, **fields):
    from urllib.parse import urlencode

    return client.post(
        url,
        content=urlencode(fields),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        follow_redirects=False,
    )


def test_page_login_cookie_and_csrf(tmp_path):
    client = make_app(tmp_path)
    secret_body = "made-up private note 4111"
    d = client.post(
        "/check/action",
        json={
            "helper_id": "support-bot",
            "tool": "close_account",
            "args": {"account": "acc-1", "note": secret_body},
        },
        headers=ME,
    ).json()
    r = client.get("/approvals")
    assert r.status_code == 200 and "Admin token" in r.text and "close_account" not in r.text
    assert "script" not in r.text.lower() and r.headers["Cache-Control"] == "no-store"
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]
    assert form(client, "/approvals/login", token="wrong").status_code == 401
    assert form(client, "/approvals/login", token=HELPER_TOKEN).status_code == 401
    cookie = _login(client).headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie.replace("Strict", "strict")
    assert "Secure" not in cookie  # plain http in this check; see the https check below
    html = client.get("/approvals").text
    assert "close_account" in html and "support-bot" in html and "minutes left" in html
    assert secret_body not in html and "acc-1" not in html  # no raw arguments
    # no CSRF token, or a wrong one: refused
    assert (
        form(client, "/approvals/answer", approval_id=d["approval_id"], answer="yes").status_code
        == 403
    )
    r = form(client, "/approvals/answer", approval_id=d["approval_id"], answer="yes", csrf="bad")
    assert r.status_code == 403
    r = form(
        client, "/approvals/answer", approval_id=d["approval_id"], answer="yes", csrf=_csrf(html)
    )
    assert r.status_code == 200 and "Are you sure?" in r.text  # nothing changed yet
    r = form(client, "/approvals/confirm", csrf=_csrf(html), confirm=_field(r.text, "confirm"))
    assert r.status_code == 303 and r.headers["location"] == "/approvals?done=yes"
    assert "Nothing is waiting" in client.get("/approvals").text
    # logout ends the session
    form(client, "/approvals/logout", csrf=_csrf(html))
    assert "Admin token" in client.get("/approvals").text


def test_page_cookie_is_secure_over_https(tmp_path):
    client = make_app(tmp_path, https=True)
    assert "Secure" in _login(client).headers["set-cookie"]


def test_page_answer_needs_a_login(tmp_path):
    other = make_app(tmp_path)
    aid = ask(other)["approval_id"]
    r = form(other, "/approvals/answer", approval_id=aid, answer="yes", csrf="anything")
    assert r.status_code == 403
    assert ask(other, aid)["state"] == "waiting"


def test_page_escapes_everything():
    evil = '<script>alert("x")</script>'
    html = page.render_list(
        [
            {
                "approval_id": evil,
                "helper_id": evil,
                "tool": evil,
                "summary": evil,
                "seconds_left": 5,
            }
        ],
        csrf='"><img src=x>',
    )
    assert "<script>" not in html and "<img" not in html
    assert "&lt;script&gt;" in html and "less than a minute left" in html
    html = page.render_login(("bad", evil))
    assert "<script>" not in html


def test_wrong_logins_wait_per_address_only(tmp_path):
    client = make_app(tmp_path)
    for _ in range(page.FREE_TRIES):
        assert form(client, "/approvals/login", token="wrong").status_code == 401
    assert form(client, "/approvals/login", token=API_TOKEN).status_code == 429
    sessions = page.PageLoginStore()
    now = [1000.0]
    sessions.clock = lambda: now[0]
    for _ in range(page.FREE_TRIES + 3):
        sessions.failed("10.0.0.9")
    assert sessions.too_many_failures("10.0.0.9")
    assert not sessions.too_many_failures("10.0.0.2")  # others are never locked out
    now[0] += 2**3 + 1  # the wait grows: 1, 2, 4, 8 seconds ... (at most 15 minutes)
    assert not sessions.too_many_failures("10.0.0.9")
    sessions.failed("10.0.0.9")
    assert sessions.too_many_failures("10.0.0.9")
    now[0] += 15
    assert sessions.too_many_failures("10.0.0.9")  # 16 s now
    sessions.succeeded("10.0.0.9")
    assert not sessions.too_many_failures("10.0.0.9")
    for i in range(page.MAX_TRACKED + 5):  # the map stays bounded
        sessions.failed(f"ip{i}")
    assert sessions.count_tracked() <= page.MAX_TRACKED


def test_page_posts_from_other_sites_are_refused(tmp_path):
    client = make_app(tmp_path)
    aid = ask(client)["approval_id"]
    _login(client)
    csrf = _csrf(client.get("/approvals").text)
    for headers in (
        {"Origin": "https://evil.test"},
        {"Origin": "null"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
    ):
        r = client.post(
            "/approvals/answer",
            content=f"csrf={csrf}&approval_id={aid}&answer=yes",
            headers={"Content-Type": "application/x-www-form-urlencoded", **headers},
            follow_redirects=False,
        )
        assert r.status_code == 403, headers
        r = client.post(
            "/approvals/login",
            content=f"token={API_TOKEN}",
            headers={"Content-Type": "application/x-www-form-urlencoded", **headers},
            follow_redirects=False,
        )
        assert r.status_code == 403, headers
    assert ask(client, aid)["state"] == "waiting"  # nothing was answered
    r = client.post(
        "/approvals/answer",
        content=f"csrf={csrf}&approval_id={aid}&answer=yes",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "http://testserver",
            "Sec-Fetch-Site": "same-origin",
        },
        follow_redirects=False,
    )
    assert r.status_code == 200 and "Are you sure?" in r.text


def test_no_credentialed_cors_and_none_for_the_page(tmp_path):
    client = make_app(tmp_path)
    evil = {"Origin": "https://evil.test"}
    r = client.get("/healthz", headers=evil)
    assert r.headers.get("access-control-allow-credentials") is None
    pre = {**evil, "Access-Control-Request-Method": "POST"}
    for path in ("/approvals", "/approvals/answer", "/approvals/pending"):
        r = client.options(path, headers=pre)
        assert "access-control-allow-origin" not in r.headers, path
        r = client.get(path, headers=evil)
        assert "access-control-allow-origin" not in r.headers, path


def test_no_auth_mode_refuses_a_card_that_needs_a_person(tmp_path):
    with pytest.raises(ValueError, match="needs a person's YES, but authentication is turned off"):
        make_app(tmp_path, insecure=True)


def test_per_helper_waiting_cap(tmp_path):
    shared = ApprovalStore(str(tmp_path / "approvals.db"))
    shared.max_waiting_per_helper = 3
    g = make_guard(tmp_path, store=shared)
    other = make_guard(tmp_path, helper="other-bot", store=shared)
    for i in range(3):
        assert close(g, account=f"a{i}").state == "waiting"
    d = close(g, account="a9")
    assert d.state == "blocked" and d.rule == "approvals_busy"
    assert close(other).state == "waiting"  # another helper is not stopped by this one


def test_money_that_would_break_a_hard_limit_never_waits(tmp_path):
    g = make_guard(tmp_path)
    for i in range(10):  # 1000 EUR today: the hard day limit is reached
        assert g.check("issue_refund", {"amount": "100", "currency": "EUR", "n": str(i)}).allowed
    d = g.check("issue_refund", {"amount": "150", "currency": "EUR"})
    assert d.state == "blocked" and d.rule == "money_daily_limit"
    assert store_of(g).pending() == []  # the person is not asked for nothing


def test_odd_session_id_is_refused(tmp_path):
    g = make_guard(tmp_path)
    for value in (123, 4.5, ["s1"], {"s": 1}, True):
        d = g.check("close_account", {"account": "acc-1"}, session_id=value)
        assert d.state == "blocked" and d.rule == "bad_session_id", value


SHOW_CARD = CARD + "show to the person: account, reason_code\n"


def test_show_to_the_person(tmp_path):
    g = AgentGuard(
        BASE,
        job_card=JobCard.parse(SHOW_CARD.format(mode="enforce", helper="support-bot")),
        money_store=str(tmp_path / "money.db"),
        approval_store=str(tmp_path / "approvals.db"),
    )
    close(g, account="acc-77")
    g.check("close_account", {"account": "<b>" + "x" * 50, "reason_code": 7}, session_id="s1")
    summaries = [p["summary"] for p in store_of(g).pending()]
    assert summaries == [
        "Action close_account; account: acc-77",
        "Action close_account; account: (not shown); reason_code: 7",
    ]
    (tmp_path / "app").mkdir()
    client = make_app(
        tmp_path / "app", card_text=SHOW_CARD.format(mode="enforce", helper="support-bot")
    )
    ask(client, account="acc-<i>")
    _login(client)
    html = client.get("/approvals").text
    assert "account: (not shown)" in html and "<i>" not in html


@pytest.mark.parametrize("name", ["body", "message_text", "customer_email", "Note", "phone"])
def test_show_to_the_person_refuses_text_and_contact_fields(name):
    with pytest.raises(JobCardError, match="never shown"):
        JobCard.parse(CARD.format(mode="enforce", helper="x") + f"show to the person: {name}\n")


def test_show_to_the_person_limits():
    with pytest.raises(JobCardError, match="does not understand"):
        JobCard.parse(CARD.format(mode="enforce", helper="x") + "show to the person: a, b, c, d\n")
    plain = CARD.format(mode="enforce", helper="x").replace(
        "needs a person for: close_account\n", ""
    )
    for line in (
        "needs a person for refunds over 100 EUR, 1000 EUR per day\n",
        "no more than 1000 EUR per day\n",
        "may refund with issue_refund\n",
    ):
        plain = plain.replace(line, "")
    with pytest.raises(JobCardError, match="only works together"):
        JobCard.parse(plain + "show to the person: account\n")


def test_example_card_in_the_docs_is_valid():
    import re
    from pathlib import Path

    doc = Path(__file__).parent.parent / "docs" / "get_started" / "ask_a_person.md"
    c = JobCard.parse(re.findall(r"```text\n(.*?)```", doc.read_text(), re.S)[0])
    assert c.needs_person == {"close_account"} and c.money["free_each:refund"] == 10000
