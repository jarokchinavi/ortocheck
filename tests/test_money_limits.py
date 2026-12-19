"""Money waits by default; raising a money limit takes 24 hours; every page choice asks
"Are you sure?" (Owner decision, D5). Made-up data only."""

import os
import sqlite3
import time

import pytest
from orto_api.app import approvals_page as page

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog
from orto.job_card import JobCard, JobCardError
from orto.job_card.limits import LimitError, LimitStore, is_raise
from tests.conftest import API_TOKEN

BASE = {
    "tools": {"search_docs": {}, "issue_refund": {}, "pay_invoice": {}, "transfer_funds": {}},
    "resolve_dns": False,
}
HEAD = """\
helper: shop-bot
job id: shop-2026
job: Gives refunds.
mode: {mode}
ends on: 2099-12-31
may use search_docs
may refund with issue_refund
"""
FREE = "may refund without asking up to 50 EUR each, 120 EUR per day\n"
HARD = "never more than 200 EUR each\nnever more than 500 EUR per day\n"
HELPER_TOKEN = "made-up-helper-token-0009"


def guard(tmp_path, lines=FREE + HARD, mode="enforce", audit=None, limits=None):
    return AgentGuard(
        BASE,
        audit=audit,
        job_card=JobCard.parse(HEAD.format(mode=mode) + lines),
        money_store=str(tmp_path / "money.db"),
        approval_store=str(tmp_path / "approvals.db"),
        limit_store=limits if limits is not None else str(tmp_path / "limits.db"),
    )


def refund(amount, **more):  # extra numbers would make the amount unclear: text only
    return {"amount": amount, "currency": "EUR", **{k: str(v) for k, v in more.items()}}


def later(store, hours):
    store.clock = lambda: time.time() + hours * 3600


# ---- A: money waits by default ------------------------------------------------------


def test_money_waits_unless_a_without_asking_line_covers_it(tmp_path):
    g = guard(tmp_path)
    assert g.check("issue_refund", refund("50")).allowed  # under: allowed and counted
    d = g.check("issue_refund", refund("50.01"))
    assert d.state == "waiting" and "without asking" in d.reason
    assert g.check("issue_refund", refund("50", n=2)).allowed  # 100 today
    d = g.check("issue_refund", refund("30"))  # 130 > 120 without asking today
    assert d.state == "waiting" and "today" in d.reason
    assert g._card_rules.store.total("shop-bot", "EUR") == 10000  # waiting is not counted


def test_hard_limits_block_always_even_after_a_yes(tmp_path):
    g = guard(tmp_path)
    d = g.check("issue_refund", refund("200.01"))
    assert d.state == "blocked" and d.rule == "money_per_action_limit"  # never asked
    aid = g.check("issue_refund", refund("200")).approval_id
    g._card_rules.approvals.answer(aid, True)
    assert g.check("issue_refund", refund("200"), approval_id=aid).allowed  # 200 today
    # two of 150 both fit 500 now, so both wait
    ids = [g.check("issue_refund", refund("150", n=n)).approval_id for n in range(2)]
    for aid in ids:
        g._card_rules.approvals.answer(aid, True)
    assert g.check("issue_refund", refund("150", n=0), approval_id=ids[0]).allowed  # 350
    d = g.check("issue_refund", refund("150", n=1), approval_id=ids[1])  # 500 ok
    assert d.allowed
    d = g.check("issue_refund", refund("1"))  # 501 > 500: blocked, never asked
    assert d.state == "blocked" and d.rule == "money_daily_limit"


def test_no_money_line_means_every_money_action_waits(tmp_path):
    g = guard(tmp_path, lines="may use transfer_funds\n")
    assert g.job_card.tools["transfer_funds"] == "money"
    for tool, args in (
        ("issue_refund", refund("0.01")),
        ("transfer_funds", {"to": "X-1", "amount": "5", "currency": "EUR"}),
        ("transfer_funds", {"to": "X-1"}),  # no amount at all: still waits
    ):
        d = g.check(tool, args)
        assert d.state == "waiting" and d.rule == "waiting_for_person", tool
    assert g.check("search_docs", {"q": "x"}).allowed


def test_trial_mode_waits_and_blocks_for_real(tmp_path):
    g = guard(tmp_path, mode="trial")
    d = g.check("issue_refund", refund("80"))
    assert d.state == "waiting" and d.rule == "waiting_for_person"
    assert d.reason.startswith("Waiting for a person: ")
    assert g._card_rules.store.total("shop-bot", "EUR") == 0  # waits: not counted yet
    d = g.check("issue_refund", refund("201"))
    assert not d.allowed and d.rule == "money_per_action_limit"


def test_old_need_my_ok_lines_still_work(tmp_path):
    g = guard(tmp_path, lines="refunds over 100 EUR, 300 EUR per day need my OK\n")
    assert g.check("issue_refund", refund("100")).allowed
    assert g.check("issue_refund", refund("100.01")).state == "waiting"


def test_new_card_lines():
    c = JobCard.parse(HEAD.format(mode="enforce") + FREE + HARD)
    assert c.money == {
        "free_each:refund": 5000,
        "free_day:refund": 12000,
        "hard_each:all": 20000,
        "hard_day": 50000,
    }
    with pytest.raises(JobCardError, match="no 'may pay with"):
        JobCard.parse(
            HEAD.format(mode="enforce") + "may pay without asking up to 5 EUR each, 9 EUR per day\n"
        )
    with pytest.raises(JobCardError, match="already a daily limit"):
        JobCard.parse(HEAD.format(mode="enforce") + HARD + "no more than 9 EUR per day\n")
    with pytest.raises(JobCardError, match="one currency"):
        JobCard.parse(HEAD.format(mode="enforce") + FREE + "never more than 9 USD each\n")


# ---- B: raising a limit takes 24 hours ----------------------------------------------


def test_raise_waits_24_hours_lower_applies_at_once(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    limits = LimitStore(str(tmp_path / "limits.db"), audit=audit)
    guard(tmp_path, audit=audit, limits=limits)  # first time: the card is the start
    raised = FREE.replace("50 EUR each", "150 EUR each")
    g = guard(tmp_path, lines=raised + HARD, audit=audit, limits=limits)
    pending = limits.pending()
    assert [(p["limit"], p["old"], p["new"]) for p in pending] == [
        ("free_each:refund", "50.00 EUR", "150.00 EUR")
    ]
    assert 23 * 3600 < pending[0]["seconds_left"] <= 24 * 3600
    assert g.check("issue_refund", refund("100")).state == "waiting"  # old 50 still applies
    later(limits, 23.9)
    assert g.check("issue_refund", refund("100", n=1)).state == "waiting"
    later(limits, 24.1)
    assert g.check("issue_refund", refund("100", n=2)).allowed  # now active
    assert limits.pending() == []
    # lowering applies at once
    g2 = guard(tmp_path, lines=FREE.replace("50 EUR each", "10 EUR each") + HARD, audit=audit,
               limits=limits)  # fmt: skip
    assert g2.check("issue_refund", refund("20")).state == "waiting"
    rules = [r["rule"] for r in audit.query(limit=200)]
    assert "limit_raise_pending" in rules and "limit_raise_active" in rules
    assert audit.verify()["ok"]


@pytest.mark.parametrize(
    "new_lines, raised",
    [
        (FREE + "never more than 200 EUR each\n", True),  # hard day limit removed
        (FREE + "never more than 900 EUR each\nnever more than 500 EUR per day\n", True),
        (HARD, False),  # "without asking" removed: stricter
        (FREE + HARD + "refunds up to 100 EUR\n", False),  # a new hard limit: stricter
        (FREE.replace("120 EUR per day", "90 EUR per day") + HARD, False),  # day amount lower
        (FREE.replace("120 EUR per day", "300 EUR per day") + HARD, True),
    ],
)
def test_what_counts_as_a_raise(tmp_path, new_lines, raised):
    limits = LimitStore(str(tmp_path / "limits.db"))
    guard(tmp_path, limits=limits)
    guard(tmp_path, lines=new_lines, limits=limits)
    assert bool(limits.pending()) == raised, new_lines


def test_is_raise_rules():
    assert is_raise("hard_day", 100, "EUR", None, None)  # removed hard limit
    assert not is_raise("hard_day", None, None, 100, "EUR")  # added hard limit
    assert is_raise("free_each:refund", None, None, 100, "EUR")  # new "without asking"
    assert not is_raise("free_each:refund", 100, "EUR", None, None)
    assert is_raise("hard_each:all", 100, "EUR", 100, "USD")  # changed currency
    assert not is_raise("hard_each:all", 100, "EUR", 90, "EUR")


def test_cancel_keeps_the_old_limit_and_stays_cancelled(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    limits = LimitStore(str(tmp_path / "limits.db"), audit=audit)
    guard(tmp_path, limits=limits)
    raised = FREE.replace("50 EUR each", "150 EUR each") + HARD
    g = guard(tmp_path, lines=raised, limits=limits)
    rid = limits.pending()[0]["raise_id"]
    limits.cancel(rid)
    with pytest.raises(LimitError):
        limits.cancel(rid)
    later(limits, 30)
    assert g.check("issue_refund", refund("100")).state == "waiting"  # still the old 50
    guard(tmp_path, lines=raised, limits=limits)  # loading the same card again: no new raise
    assert limits.pending() == []
    assert "limit_raise_cancelled" in [r["rule"] for r in audit.query(limit=50)]


def test_currency_change_waits_and_blocks_meanwhile(tmp_path):
    limits = LimitStore(str(tmp_path / "limits.db"))
    guard(tmp_path, limits=limits)
    g = guard(tmp_path, lines=(FREE + HARD).replace("EUR", "USD"), limits=limits)
    assert len(limits.pending()) == 4
    d = g.check("issue_refund", {"amount": "1", "currency": "USD"})
    assert d.state == "blocked" and d.rule == "money_per_action_limit"  # old EUR hard = 0 USD


def test_limit_store_survives_restart_and_refuses_damage(tmp_path):
    path = tmp_path / "limits.db"
    limits = LimitStore(str(path))
    guard(tmp_path, limits=limits)
    guard(tmp_path, lines=FREE.replace("50 EUR each", "150 EUR each") + HARD, limits=limits)
    limits.close()
    again = LimitStore(str(path))
    assert len(again.pending()) == 1
    assert oct(os.stat(str(path) + ".key").st_mode & 0o777) == "0o600"
    again.close()
    with sqlite3.connect(path) as db:  # someone raises the applied limit by hand
        db.execute("UPDATE applied SET value = 999999 WHERE name = 'free_each:refund'")
    with pytest.raises(ValueError, match="outside Orto"):
        guard(tmp_path, limits=LimitStore(str(path)))
    os.remove(str(path) + ".key")
    with pytest.raises(ValueError, match="money limit store"):
        LimitStore(str(path))


def test_limit_store_damage_at_check_time_blocks(tmp_path):
    path = tmp_path / "limits.db"
    g = guard(tmp_path, limits=LimitStore(str(path)))
    with sqlite3.connect(path) as db:
        db.execute("UPDATE applied SET value = NULL WHERE name = 'hard_day'")
    d = g.check("issue_refund", refund("5"))
    assert d.state == "blocked" and d.rule == "money_store_error"


# ---- API + page (B and C) -----------------------------------------------------------


def make_app(tmp_path, lines=FREE + HARD):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from orto_api.app.app import register_routes
    from orto_api.app.config import AuditConfig, AuthConfig, Config

    path = tmp_path / "shop.card"
    path.write_text(HEAD.format(mode="enforce") + lines)
    config = Config(
        input_scanners=[],
        output_scanners=[],
        auth=AuthConfig(type="http_bearer", token=API_TOKEN),
        agent_guard=BASE,
        job_cards=[str(path)],
        helper_tokens=[{"token": HELPER_TOKEN, "helpers": ["shop-bot"]}],
        audit=AuditConfig(path=str(tmp_path / "audit.db")),
    )
    app = FastAPI()
    register_routes(app, config, lambda: [], lambda: [])
    return TestClient(app)


ME = {"Authorization": "Bearer " + HELPER_TOKEN}
ADMIN = {"Authorization": "Bearer " + API_TOKEN}
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def post_form(client, url, **fields):
    from urllib.parse import urlencode

    return client.post(url, content=urlencode(fields), headers=FORM, follow_redirects=False)


def field(html, name):
    marker = f'name="{name}" value="'
    start = html.index(marker) + len(marker)
    return html[start : html.index('"', start)]


def logged_in(client):
    assert post_form(client, "/approvals/login", token=API_TOKEN).status_code == 303
    html = client.get("/approvals").text
    return html, field(html, "csrf")


def test_limits_api_is_admin_only(tmp_path):
    make_app(tmp_path)  # first start: the card is the start
    client = make_app(tmp_path, FREE.replace("50 EUR each", "150 EUR each") + HARD)
    assert client.get("/limits/pending", headers=ME).status_code == 403
    pending = client.get("/limits/pending", headers=ADMIN).json()["pending"]
    rid = pending[0]["raise_id"]
    assert client.post(f"/limits/pending/{rid}/cancel", headers=ME).status_code == 403
    assert client.post(f"/limits/pending/{rid}/cancel").status_code in (401, 403)
    assert client.post(f"/limits/pending/{rid}/cancel", headers=ADMIN).json()["cancelled"]
    assert client.post(f"/limits/pending/{rid}/cancel", headers=ADMIN).status_code == 409
    assert client.get("/limits/pending", headers=ADMIN).json()["pending"] == []


def test_every_page_choice_asks_are_you_sure_first(tmp_path):
    make_app(tmp_path)
    client = make_app(tmp_path, FREE.replace("50 EUR each", "150 EUR each") + HARD)
    a = client.post(
        "/check/action",
        json={"helper_id": "shop-bot", "tool": "issue_refund", "args": refund("80")},
        headers=ME,
    ).json()
    html, csrf = logged_in(client)
    assert "Pending limit changes" in html and "150.00 EUR" in html
    rid = client.get("/limits/pending", headers=ADMIN).json()["pending"][0]["raise_id"]

    # 1. Yes on a waiting action: the first POST changes nothing
    r = post_form(
        client, "/approvals/answer", csrf=csrf, approval_id=a["approval_id"], answer="yes"
    )
    assert r.status_code == 200 and "Are you sure?" in r.text
    assert "Yes, allow Refund of 80.00 EUR" in r.text and "Go back" in r.text
    yes_token = field(r.text, "confirm")
    assert client.get("/approvals/pending", headers=ADMIN).json()["approvals"]  # still waiting
    # 2. Cancel on a pending raise: the first POST changes nothing
    r = post_form(client, "/approvals/limits/cancel", csrf=csrf, raise_id=rid)
    assert r.status_code == 200 and "Are you sure?" in r.text
    cancel_token = field(r.text, "confirm")
    assert client.get("/limits/pending", headers=ADMIN).json()["pending"]
    # a confirm token needs the session's CSRF token too, and only works once
    assert post_form(client, "/approvals/confirm", confirm=yes_token).status_code == 403
    r = post_form(client, "/approvals/confirm", csrf=csrf, confirm=yes_token)
    assert r.headers["location"] == "/approvals?done=yes"
    r = post_form(client, "/approvals/confirm", csrf=csrf, confirm=yes_token)
    assert r.headers["location"] == "/approvals?done=gone"
    r = post_form(client, "/approvals/confirm", csrf=csrf, confirm=cancel_token)
    assert r.headers["location"] == "/approvals?done=cancelled"
    assert client.get("/limits/pending", headers=ADMIN).json()["pending"] == []
    ok = client.post(
        "/check/action",
        json={"helper_id": "shop-bot", "tool": "issue_refund", "args": refund("80"),
              "approval_id": a["approval_id"]},
        headers=ME,
    ).json()  # fmt: skip
    assert ok["allowed"] is True


def test_no_then_go_back_changes_nothing_and_tokens_are_bound(tmp_path):
    client = make_app(tmp_path)
    ids = [
        client.post(
            "/check/action",
            json={"helper_id": "shop-bot", "tool": "issue_refund", "args": refund(str(60 + i))},
            headers=ME,
        ).json()["approval_id"]
        for i in range(2)
    ]
    _html, csrf = logged_in(client)
    r = post_form(client, "/approvals/answer", csrf=csrf, approval_id=ids[0], answer="no")
    assert "No, block Refund of 60.00 EUR" in r.text
    no_token = field(r.text, "confirm")
    client.get("/approvals")  # "Go back": a plain page load
    assert len(client.get("/approvals/pending", headers=ADMIN).json()["approvals"]) == 2
    # another login session cannot use this token
    client2 = client.__class__(client.app)
    _h2, csrf2 = logged_in(client2)
    r = post_form(client2, "/approvals/confirm", csrf=csrf2, confirm=no_token)
    assert r.headers["location"] == "/approvals?done=gone"
    assert len(client.get("/approvals/pending", headers=ADMIN).json()["approvals"]) == 2
    # the token acts only on its own approval and its own choice
    r = post_form(client, "/approvals/confirm", csrf=csrf, confirm=no_token)
    assert r.headers["location"] == "/approvals?done=no"
    left = client.get("/approvals/pending", headers=ADMIN).json()["approvals"]
    assert [x["approval_id"] for x in left] == [ids[1]]


def test_confirm_helper():
    c = page.PageLoginStore()
    now = [1000.0]
    c.clock = lambda: now[0]
    t = c.ask("sid-1", "approve", "ap_x")
    assert c.take("sid-2", t) is None  # another session: not taken, still there
    assert c.take("sid-1", t) == ("approve", "ap_x")
    assert c.take("sid-1", t) is None  # single use
    t = c.ask("sid-1", "deny", "ap_y")
    now[0] += page.CONFIRM_SECONDS + 1
    assert c.take("sid-1", t) is None  # expired
    assert c.take("sid-1", None) is None and c.take(None, "x") is None
    html = page.render_confirm('<b>"x"</b>', "<i>go</i>", "yes", '"><x', 'c"<')
    assert '<b>"x' not in html and "<i>" not in html and "Are you sure?" in html
    assert 'action="/approvals/confirm"' in html and "Go back" in html


# ---- D5 money-rules repair (N1-N7) --------------------------------------------------


def yes(g, tool, args):
    """Ask, let a person say YES, then try again with the approval."""
    d = g.check(tool, args)
    if d.state != "waiting":
        return d
    g._card_rules.approvals.answer(d.approval_id, True)
    return g.check(tool, args, approval_id=d.approval_id)


def test_n1_removing_every_money_line_keeps_the_hard_limits_for_24_hours(tmp_path):
    limits = LimitStore(str(tmp_path / "limits.db"))
    guard(tmp_path, limits=limits)
    g = guard(tmp_path, lines="", limits=limits)  # no money lines, no currency
    d = yes(g, "issue_refund", refund("300"))
    assert d.state == "blocked" and d.rule == "money_per_action_limit"  # old 200 EUR each
    d = yes(g, "issue_refund", {"amount": "300", "currency": "USD"})
    assert d.state == "blocked" and d.rule == "money_currency"  # other currency: blocked
    d = yes(g, "issue_refund", {"amount": "lots", "currency": "EUR"})
    assert d.state == "blocked" and d.rule == "money_unclear"
    assert yes(g, "issue_refund", refund("150")).allowed  # under the old limits, after a YES
    later(limits, 24.1)
    assert yes(g, "issue_refund", refund("300", n=1)).allowed  # the removal is in force


@pytest.mark.parametrize(
    "new_tool",
    [
        "may pay with issue_refund\npayments up to 5000 EUR\n",
        "may use issue_refund\nnever more than 9000 EUR per day\n",
    ],
)
def test_n1_changing_a_tools_kind_is_a_raise(tmp_path, new_tool):
    head = HEAD.format(mode="enforce").replace("may refund with issue_refund\n", "")
    limits = LimitStore(str(tmp_path / "limits.db"))

    def g_for(lines):
        return AgentGuard(BASE, job_card=JobCard.parse(head + lines),
                          money_store=str(tmp_path / "money.db"),
                          approval_store=str(tmp_path / "approvals.db"), limit_store=limits)  # fmt: skip

    g_for("may refund with issue_refund\nrefunds up to 50 EUR\n")
    g = g_for(new_tool)
    assert "kind:issue_refund" in [p["limit"] for p in limits.pending()]
    d = yes(g, "issue_refund", refund("4000"))
    assert d.state == "blocked" and d.rule == "money_per_action_limit"  # old 50 EUR refunds
    later(limits, 24.1)
    assert yes(g, "issue_refund", refund("4000", n=1)).allowed


def test_n1_a_money_tool_that_becomes_plain_stays_money_for_24_hours(tmp_path):
    limits = LimitStore(str(tmp_path / "limits.db"))
    base = {**BASE, "tools": {**BASE["tools"], "give_back": {}}}
    head = HEAD.format(mode="enforce")

    def g_for(line):
        return AgentGuard(base, job_card=JobCard.parse(head + line),
                          money_store=str(tmp_path / "money.db"),
                          approval_store=str(tmp_path / "approvals.db"), limit_store=limits)  # fmt: skip

    g_for("may refund with give_back\nnever more than 50 EUR each\n")
    g = g_for("may use give_back\n")
    d = yes(g, "give_back", refund("4000"))
    assert d.state == "blocked" and d.rule == "money_per_action_limit"
    later(limits, 24.1)
    assert g.check("give_back", {"order_id": "A-1"}).allowed  # now a plain tool
    # ... but a call that carries an amount and a currency is still money: it waits
    assert g.check("give_back", refund("4000")).state == "waiting"


def test_n2_a_new_job_id_does_not_start_over_but_a_new_helper_does(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    limits = LimitStore(str(tmp_path / "limits.db"), audit=audit)
    guard(tmp_path, limits=limits)
    raised = (FREE + HARD).replace("200 EUR each", "9000 EUR each")
    card = JobCard.parse(HEAD.format(mode="enforce").replace("shop-2026", "shop-2027") + raised)
    g = AgentGuard(BASE, job_card=card, money_store=str(tmp_path / "money.db"),
                   approval_store=str(tmp_path / "approvals.db"), limit_store=limits)  # fmt: skip
    d = yes(g, "issue_refund", refund("400"))
    assert d.state == "blocked" and d.rule == "money_per_action_limit"  # still 200 EUR
    assert [p["job_id"] for p in limits.pending()] == ["shop-2027"]  # the job id: a label
    new_card = JobCard.parse(HEAD.format(mode="enforce").replace("shop-bot", "shop-bot2") + raised)
    AgentGuard(BASE, job_card=new_card, money_store=str(tmp_path / "money.db"),
               approval_store=str(tmp_path / "approvals.db"), limit_store=limits)  # fmt: skip
    new = [r for r in audit.query(limit=50) if r["rule"] == "limit_new_helper"]
    assert {r["helper_id"] for r in new} == {"shop-bot", "shop-bot2"}


def test_n3_money_kind_with_limits_blocks_unclear_amounts_even_after_a_yes(tmp_path):
    lines = "may use transfer_funds\n" + HARD
    g = guard(tmp_path, lines=lines)
    assert g.job_card.tools["transfer_funds"] == "money"
    for args in ({"amount": "lots", "currency": "EUR"}, {"amount": "10", "currency": "USD"},
                 {"payment": {"amount": 9999, "currency": "EUR"}}, {}):  # fmt: skip
        d = yes(g, "transfer_funds", args)
        assert d.state == "blocked" and d.rule in ("money_unclear", "money_currency"), args
    d = yes(g, "transfer_funds", refund("300"))
    assert d.state == "blocked" and d.rule == "money_per_action_limit"
    assert yes(g, "transfer_funds", refund("150")).allowed


def test_n3_no_limit_lines_unclear_amount_waits_and_says_so(tmp_path):
    g = guard(tmp_path, lines="may use transfer_funds\n")
    d = g.check("transfer_funds", {"amount": "lots", "currency": "EUR"})
    assert d.state == "waiting"
    summary = g._card_rules.approvals.pending()[0]["summary"]
    assert "amount unclear" in summary


def test_n4_money_lines_need_a_place_for_the_limit_store(tmp_path):
    card = JobCard.parse(HEAD.format(mode="enforce") + "never more than 50 EUR each\n")
    with pytest.raises(JobCardError, match="place to remember the limits"):
        AgentGuard(BASE, job_card=card)
    with pytest.raises(ValueError, match="tests only"):
        LimitStore(None)
    g = AgentGuard(BASE, job_card=card, limit_store=LimitStore(None, memory_only=True))
    assert g.check("issue_refund", refund("60")).rule == "money_per_action_limit"
    # no money lines and no place: money only ever waits, so nothing needs remembering
    plain = JobCard.parse(HEAD.format(mode="enforce"))
    assert AgentGuard(BASE, job_card=plain).check("issue_refund", refund("1")).state == "waiting"


def test_n5_without_asking_needs_a_per_day_amount():
    line = "may refund without asking up to 50 EUR each"
    with pytest.raises(
        JobCardError, match="line 8: a line that lets money move without asking needs a per-day"
    ) as e:
        JobCard.parse(HEAD.format(mode="enforce") + line + "\n")
    assert line in str(e.value)  # the line is shown


@pytest.mark.parametrize("how", ["applied", "raises", "everything", "copied back"])
def test_n6_deleted_or_old_rows_are_refused(tmp_path, how):
    path = str(tmp_path / "limits.db")
    limits = LimitStore(path)
    guard(tmp_path, limits=limits)
    old = {}
    with sqlite3.connect(path) as db:
        old = {t: db.execute(f"SELECT * FROM {t}").fetchall() for t in ("seen", "applied")}
    guard(tmp_path, lines=FREE.replace("50 EUR each", "10 EUR each") + HARD.replace(
        "200", "900"), limits=limits)  # one stricter (now) and one raise (pending)  # fmt: skip
    limits.close()
    with sqlite3.connect(path) as db:
        if how in ("applied", "everything"):
            db.execute("DELETE FROM applied")
        if how in ("raises", "everything"):
            db.execute("DELETE FROM raises")
        if how == "everything":
            db.execute("DELETE FROM seen")
        if how == "copied back":
            for t, rows in old.items():
                db.execute(f"DELETE FROM {t}")
                db.executemany(f"INSERT INTO {t} VALUES ({', '.join('?' * len(rows[0]))})", rows)
    with pytest.raises(ValueError, match="outside Orto"):
        guard(tmp_path, limits=LimitStore(path))


def test_n7_more_money_words_and_extra_numbers_are_unclear(tmp_path):
    from orto.job_card.card import looks_like_money

    for tool in ("reimburse_customer", "settle_claim", "give_rebate", "remit", "cashback",
                 "payout", "send_voucher", "compensate_user", "credit_account", "top_up"):  # fmt: skip
        assert looks_like_money(tool), tool
    g = guard(tmp_path)
    for extra in ({"value": "9999"}, {"n": 3}, {"details": {"x": 9999}}, {"refund_value": "1"}):
        d = g.check("issue_refund", {**refund("10"), **extra})
        assert d.state == "blocked" and d.rule == "money_unclear", extra
    assert g.check("issue_refund", refund("10", order="A-17")).allowed  # text is fine


@pytest.mark.parametrize(
    "line",
    [
        "refunds over 50 EUR need my OK",
        "payments over 50 EUR need my OK",
        "needs a person for refunds over 50 EUR",
        "needs a person for payments over 50 EUR",
    ],
)
def test_n5_need_my_ok_and_needs_a_person_lines_need_a_per_day_amount(line):
    head = HEAD.format(mode="enforce") + "may pay with pay_invoice\n"
    with pytest.raises(JobCardError, match="line 9: a line that lets money move") as e:
        JobCard.parse(head + line + "\n")
    assert line in str(e.value)
    with_day = line.replace("50 EUR", "50 EUR, 120 EUR per day")
    kind = "payment" if "payments" in line else "refund"
    money = JobCard.parse(head + with_day + "\n").money
    assert money[f"free_each:{kind}"] == 5000 and money[f"free_day:{kind}"] == 12000
