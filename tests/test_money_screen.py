"""D6a: the 3-box money screen. Lowering applies at once, raising waits 24 hours and can
be cancelled, hard limits block even after a Yes, saving asks for the password and a code,
and a password reset never makes a raise come early. Made-up data only."""

import re

from orto.mailer import MemoryMailer
from tests.dashboard_kit import (
    EMAIL,
    ME,
    PASSWORD,
    code_now,
    field,
    form,
    login,
    make_app,
    page_csrf,
    setup,
    wrong,
)

MONEY = "/dashboard/assistants/shop-bot/money"
DAY = 24 * 3600


def refund(client, amount):
    return client.post(
        "/check/action",
        headers=ME,
        json={"helper_id": "shop-bot", "tool": "issue_refund",
              "args": {"amount": amount, "currency": "EUR"}},
    ).json()  # fmt: skip


def save(client, secret, password=PASSWORD, code=None, **boxes):
    """Fill boxes on the money screen -> "Are you sure?" -> Yes with password + code."""
    token = page_csrf(client, MONEY)
    r = form(client, MONEY, csrf=token, currency="EUR", **boxes)
    if r.status_code != 200:
        return r
    assert "Are you sure?" in r.text
    client.clock.tick()
    return form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"),
                password=password, code=code or code_now(client, secret))  # fmt: skip


def boxes_of(html):
    return dict(
        re.findall(r'name="([a-z_:]+)" type="text" autocomplete="off"(?: value="([^"]*)")?', html)
    )


def test_money_screen_shows_three_boxes_with_the_limits_in_force(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    html = client.get(MONEY).text
    for label in ("Pays by itself up to: each time", "Pays by itself up to: per day", "Never, even with your Yes"):
        assert label in html
    boxes = boxes_of(html)
    assert boxes["free_each:refund"] == "50.00" and boxes["free_day:refund"] == "120.00"
    assert boxes["hard_each:all"] == "200.00" and boxes["hard_each:refund"] == ""
    assert "Money limits" in client.get("/dashboard/assistants").text


def test_lowering_applies_at_once_after_password_and_code(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    assert refund(client, "40")["allowed"] is True
    r = save(client, secret, **{"free_each:refund": "20"})
    assert r.headers["location"] == MONEY + "?done=saved"
    assert boxes_of(client.get(MONEY).text)["free_each:refund"] == "20.00"
    assert refund(client, "30")["state"] == "waiting"  # over the new 20: waits for a Yes
    assert refund(client, "10")["allowed"] is True


def test_raising_waits_24_hours_and_can_be_cancelled(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    save(client, secret, **{"free_each:refund": "20"})  # lowered first (applies at once)
    r = save(client, secret, **{"free_each:refund": "45"})  # back up, under the card's 50
    assert r.headers["location"] == MONEY + "?done=saved"
    html = client.get(MONEY).text
    assert "Raise waiting" in html and "active in 24 hours" in html
    assert boxes_of(html)["free_each:refund"] == "20.00"  # the old limit stays for now
    assert refund(client, "40")["state"] == "waiting"
    client.clock.tick(DAY - 120)
    assert refund(client, "40")["state"] == "waiting"  # 2 minutes early: still the old limit
    client.clock.tick(240)
    assert refund(client, "40")["allowed"] is True  # 24 hours passed
    # a second raise, cancelled before it is active (a day later: log in again)
    assert login(client, secret).status_code == 303
    save(client, secret, **{"free_each:refund": "10"})
    r = save(client, secret, **{"free_each:refund": "30"})
    html = client.get(MONEY).text
    token = page_csrf(client, MONEY)
    rid = field(html, "raise_id")
    r = form(client, "/dashboard/waiting/cancel-raise", csrf=token, raise_id=rid,
             back="money:shop-bot")  # fmt: skip
    assert "Are you sure?" in r.text
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"))
    assert r.headers["location"] == MONEY + "?done=cancelled"
    client.clock.tick(2 * DAY)
    assert refund(client, "25")["state"] == "waiting"  # the cancelled raise never came
    assert login(client, secret).status_code == 303
    assert boxes_of(client.get(MONEY).text)["free_each:refund"] == "10.00"
    recent = client.get(MONEY).text.split("Recent money decisions", 1)[1]
    assert "Money limit" in recent and "refunds without asking, each" in recent


def test_the_job_card_is_the_ceiling(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    token = page_csrf(client, MONEY)
    r = form(client, MONEY, csrf=token, currency="EUR", **{"free_each:refund": "80"})
    assert r.headers["location"] == MONEY + "?done=overcard"
    r = form(client, MONEY, csrf=token, currency="EUR", **{"hard_each:all": ""})
    assert r.headers["location"] == MONEY + "?done=overcard"
    assert "more than the rules maximum" in client.get(MONEY + "?done=overcard").text
    assert boxes_of(client.get(MONEY).text)["free_each:refund"] == "50.00"


def test_the_job_card_cannot_undo_a_persons_lower_limit(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    save(client, secret, **{"free_each:refund": "20"})
    again = make_app(tmp_path, clock=client.clock)  # restart with the same card (50 EUR)
    assert refund(again, "30")["state"] == "waiting"
    again.clock.tick(3 * DAY)
    assert refund(again, "30")["state"] == "waiting"
    assert not any(
        p["limit"] == "free_each:refund" for p in again.app.state.limit_stores()[0].pending()
    )


def test_hard_limit_blocks_even_after_a_yes(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    save(client, secret, **{"hard_each:refund": "100"})
    d = refund(client, "150")
    assert d["allowed"] is False and d["state"] == "blocked"
    d = refund(client, "90")
    assert d["state"] == "waiting"
    token = page_csrf(client, "/dashboard/waiting")
    r = form(client, "/dashboard/waiting/answer", csrf=token, approval_id=d["approval_id"],
             answer="yes")  # fmt: skip
    client.clock.tick()
    form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"),
         password=PASSWORD, code=code_now(client, secret))  # no PIN set: password + code
    ok = client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                     "tool": "issue_refund", "args": {"amount": "90", "currency": "EUR"},
                     "approval_id": d["approval_id"]}).json()  # fmt: skip
    assert ok["allowed"] is True


def test_saving_needs_the_password_and_a_current_code(tmp_path):
    """A raise: the password and a current code. (Lowering asks the password alone, with
    no code: review finding 18, see tests/test_owner_points.py.)"""
    client = make_app(tmp_path)
    secret, codes = setup(client)
    r = save(client, secret, password="not my password at all", **{"free_each:refund": "10"})
    assert wrong(r, "badcode")
    r = save(client, secret, **{"free_each:refund": "10"})  # lowering: the password
    assert r.headers["location"] == MONEY + "?done=saved"
    r = save(client, secret, code="000000", **{"free_each:refund": "20"})
    assert wrong(r, "badcode")
    r = save(client, secret, code="12345678", **{"free_each:refund": "20"})  # email code: no
    assert wrong(r, "badcode")
    assert boxes_of(client.get(MONEY).text)["free_each:refund"] == "10.00"
    r = save(client, secret, code=codes[2], **{"free_each:refund": "20"})  # backup code: yes
    assert r.headers["location"] == MONEY + "?done=saved"


def test_a_confirm_token_for_limits_works_once(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    token = page_csrf(client, MONEY)
    r = form(client, MONEY, csrf=token, currency="EUR", **{"free_each:refund": "30"})
    confirm = field(r.text, "confirm")
    r = form(client, "/dashboard/confirm", csrf=token, confirm=confirm, password=PASSWORD,
             code=code_now(client, secret))  # fmt: skip
    assert r.headers["location"] == MONEY + "?done=saved"
    client.clock.tick()
    r = form(client, "/dashboard/confirm", csrf=token, confirm=confirm, password=PASSWORD,
             code=code_now(client, secret))  # fmt: skip
    assert r.headers["location"] == "/dashboard?done=gone"
    # a wrong password uses the token up too: start again
    r = form(client, MONEY, csrf=token, currency="EUR", **{"free_each:refund": "25"})
    confirm = field(r.text, "confirm")
    form(client, "/dashboard/confirm", csrf=token, confirm=confirm, password="nope nope nope",
         code=code_now(client, secret))  # fmt: skip
    r = form(client, "/dashboard/confirm", csrf=token, confirm=confirm, password=PASSWORD,
             code=code_now(client, secret))  # fmt: skip
    assert r.headers["location"] == "/dashboard?done=gone"


def test_odd_amounts_and_unchanged_boxes(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    token = page_csrf(client, MONEY)
    for bad in ("1,000", "-5", "12.345", "1e3", "５０"):
        r = form(client, MONEY, csrf=token, currency="EUR", **{"free_each:refund": bad})
        assert wrong(r, "badamount"), bad
    r = form(client, MONEY, csrf=token, currency="EUR", **{"free_each:refund": "50.00"})
    assert r.headers["location"] == MONEY + "?done=nothing"
    r = form(client, MONEY, csrf="made-up", currency="EUR", **{"free_each:refund": "10"})
    assert r.status_code == 403


def test_raise_right_after_a_password_reset_does_not_come_early(tmp_path):
    mailer = MemoryMailer()
    client = make_app(tmp_path, mailer=mailer)
    secret, codes = setup(client)
    save(client, secret, **{"free_each:refund": "10", "hard_each:all": "100"})  # lowered
    save(client, secret, **{"free_each:refund": "50"})  # a raise, pending since t0
    client.clock.tick(20 * 3600)
    # 20 hours later the password is reset (maybe someone took over the email)
    form(client, "/dashboard/forgot", email=EMAIL)
    token = re.search(r"token=(\S+)", mailer.sent[-1][2]).group(1)
    new = "seven quiet lamps on a long road"
    r = form(client, "/dashboard/reset", token=token, password=new, password2=new,
             code=codes[0])  # fmt: skip
    assert r.status_code == 200
    # right after the reset: a new raise also waits the full 24 hours
    assert login(client, secret, password=new).status_code == 303
    save(client, secret, password=new, **{"hard_each:all": "200"})
    client.clock.tick(5 * 3600)  # 25 h after the first raise, 5 h after the reset
    assert refund(client, "45")["state"] == "waiting"  # held until reset + 24 h
    d = refund(client, "150")
    assert d["state"] == "blocked"  # the hard limit raise is not active either
    client.clock.tick(19 * 3600 + 120)  # reset + 24 h
    assert refund(client, "45")["allowed"] is True
    from orto.audit import AuditLog

    audit = AuditLog(str(tmp_path / "audit.db"), retention_days=None, create=False)
    rules = [r["rule"] for r in audit.query(limit=500)]
    assert "password_reset" in rules and "limit_raise_held" in rules
    assert "limit_raise_pending" in rules and "limit_raise_active" in rules
