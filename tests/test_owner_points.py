"""The Owner's answers to the open review points (Dec 7): replies only to the customer
(finding 7), money after a store reset (finding 10), small refunds (finding 11), lowering a
money limit (finding 18), plain help texts (finding 13) and no trusting with the admin key
(finding 5c). One check per clause. Made-up data only, a fake clock; no email is sent."""

from __future__ import annotations

from html import unescape
from unittest.mock import MagicMock

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog
from orto.job_card import money_hold, templates
from orto.job_card.approvals import ApprovalStore
from orto.job_card.card import PATTERNS_HELP, JobCard
from orto.job_card.card_changes import CardChanges, direction
from orto.job_card.limits import LimitStore
from orto.job_card.stores import STORES, reset_store
from tests.dashboard_kit import ADMIN, ME, PASSWORD, field, form, login, make_app, page_csrf, setup
from tests.test_phone_login import set_pin
from tests.test_switch_on import BOT, active, add_card, ready, wait, yes

DAY = 24 * 3600
POLICY = {
    "tools": {
        "search_products": {},
        "send_reply": {},
        "book_sales_call": {},
        "read_ticket": {},
        "issue_refund": {},
        "send_email": {"kind": "email", "email_domains": ["customer.test", "evil.test"]},
    },
    "resolve_dns": False,
}
SALES = """\
helper: sales-bot
job id: sales
job: Answers questions about products.
mode: enforce
ends on: 2099-12-31
may use search_products
may use send_reply
may use send_email
may send email to customer.test
may send email to evil.test
internal domain: shop.test
internal number: +31 20 123 4567
replies only to the customer
"""
REFUNDS = """\
helper: refund-bot
job id: refunds
job: Gives small refunds.
mode: enforce
ends on: 2099-12-31
may refund with issue_refund
may refund without asking up to 50 EUR each, 120 EUR per day
never more than 200 EUR each
"""
CUSTOMER = "ann@customer.test"


def guard(tmp_path, text, audit=None):
    audit = audit or AuditLog(str(tmp_path / "orto_audit.db"))
    return AgentGuard(
        POLICY,
        audit=audit,
        job_card=JobCard.parse(text),
        approval_store=ApprovalStore(None),
        limit_store=LimitStore(None, memory_only=True),
        change_store=CardChanges(None, memory_only=True),
    )


def reply(g, to, contact=CUSTOMER, tool="send_reply", session="s1", **more):
    return g.check(tool, {"to": to, "text": "Thanks for asking!", **more}, session_id=session,
                   customer_contact=contact)  # fmt: skip


def refund(g, amount=10):
    return g.check("issue_refund", {"amount": amount, "currency": "EUR", "order_id": "A-1"})


# ---- 1. replies only to the customer (finding 7) ------------------------------------------


def test_replies_setting_is_on_in_all_three_ready_made_sets():
    for key in templates.TEMPLATES:
        assert templates.template_card(key).only_customer, key


def test_a_reply_to_the_customer_or_an_own_address_goes_ahead(tmp_path):
    g = guard(tmp_path, SALES)
    assert reply(g, CUSTOMER).allowed
    assert reply(g, "sales@shop.test").allowed  # internal domain
    assert reply(g, "+31 20 123 4567").allowed  # internal number
    assert g.check("send_reply", {"text": "Hello"}, customer_contact=CUSTOMER).allowed


def test_a_reply_to_any_other_address_or_number_waits_for_yes(tmp_path):
    g = guard(tmp_path, SALES)
    for to in ("boss@competitor.test", "+15551234567"):
        d = reply(g, to)
        assert not d.allowed and d.state == "waiting" and "not the customer" in d.reason, to
    d = g.check("send_email", {"to": CUSTOMER, "cc": "x@evil.test", "body": "hi"},
                customer_contact=CUSTOMER)  # fmt: skip
    assert d.state == "waiting"
    d = g.check("send_reply", {"text": "hi", "meta": {"forward": "x@evil.test"}},
                customer_contact=CUSTOMER)  # fmt: skip
    assert d.state == "waiting"
    assert reply(g, CUSTOMER, contact=None).state == "waiting"  # no customer named


def test_in_a_customer_data_session_the_customer_s_reply_works_and_others_stay_blocked(tmp_path):
    policy = {**POLICY, "tools": {**POLICY["tools"], "search_help_pages": {}}}
    audit = AuditLog(str(tmp_path / "orto_audit.db"))
    g = AgentGuard(policy, audit=audit, job_card=templates.template_card("support"),
                   approval_store=ApprovalStore(None))  # fmt: skip
    d = g.check("read_ticket", {"ticket": "T-1"}, session_id="c1", customer_id="cust-1",
                customer_contact=CUSTOMER)  # fmt: skip
    assert d.allowed
    assert reply(g, CUSTOMER, contact=None, session="c1").allowed  # the session's customer
    d = reply(g, "boss@competitor.test", contact=None, session="c1")
    assert d.rule == "customer_data_outbound"  # customer data stays inside: still blocked


def test_a_waiting_reply_is_marked_for_the_dashboard_only(tmp_path):
    from orto_api.app.app import REPLY_HELD_MARK

    g = guard(tmp_path, SALES)
    d = reply(g, "boss@competitor.test")
    item = [i for i in g._card_rules.approvals.pending() if i["approval_id"] == d.approval_id]
    assert REPLY_HELD_MARK in item[0]["summary"]


def test_add_assistant_offers_the_replies_choice(tmp_path):
    client, _secret, _ = ready(tmp_path)
    page = client.get("/dashboard/assistants/add?template=sales").text
    assert 'name="replies" value="customer" checked' in page and 'value="any"' in page
    text = templates.template_text("sales").replace("helper: sales-assistant", "helper: s2")
    r = form(client, "/dashboard/assistants/add", csrf=page_csrf(client, "/dashboard/assistants"),
             template="sales", card=text, replies="any")  # fmt: skip
    assert "Are you sure?" in r.text and "to any address" in r.text
    saved = unescape(field(r.text, "card"))
    assert "replies only to the customer\n" not in saved
    r = form(client, "/dashboard/confirm", csrf=field(r.text, "csrf"),
             confirm=field(r.text, "confirm"), card=saved)  # fmt: skip
    assert "Assistant saved" in r.text
    assert not JobCard.parse(templates.read_card(str(tmp_path / templates.FOLDER), "s2")).only_customer


def _setting(client, helper, setting, on):
    url = f"/dashboard/assistants/{helper}/settings"
    return form(client, url, csrf=page_csrf(client, url), setting=setting, on=on)


def test_turning_replies_off_asks_pin_and_code_and_waits_24_hours(tmp_path):
    client, secret, _ = active(tmp_path)
    assert client.app.state.switched_on.guard_for_helper(BOT).job_card.only_customer
    page = _setting(client, BOT, "replies", "0")
    assert 'name="pin"' in page.text and 'name="code"' in page.text
    assert yes(client, page, secret).headers["location"].endswith("setting_wait")
    g = client.app.state.switched_on.guard_for_helper(BOT)
    assert g.job_card.only_customer  # still on: the looser setting waits
    pending = client.app.state.card_changes.pending()
    assert [p["limit"] for p in pending] == ["only_customer"]
    wait(client, DAY + 60)
    g = client.app.state.switched_on.guard_for_helper(BOT)
    g.check("search_products", {"q": "prices"})  # the next check brings it into force
    assert not g.job_card.only_customer


def test_turning_replies_on_again_works_at_once(tmp_path):
    client, secret, _ = active(tmp_path)
    page = _setting(client, BOT, "replies", "0")
    yes(client, page, secret)
    wait(client, DAY + 60)
    client.app.state.switched_on.guard_for_helper(BOT)
    page = _setting(client, BOT, "replies", "1")
    assert 'name="pin"' not in page.text and 'name="code"' not in page.text
    assert yes(client, page, secret).headers["location"].endswith("setting_now")
    assert client.app.state.switched_on.guard_for_helper(BOT).job_card.only_customer


def test_replies_off_is_looser_on_in_the_rules_file_record():
    assert direction("only_customer", True, None) == "looser"
    assert direction("only_customer", None, True) == "stricter"


# ---- 2. after a store reset (finding 10) --------------------------------------------------


def _reset(audit, tmp_path, name="limits"):
    reset_store(str(tmp_path / STORES[name]), audit, name)


def test_after_a_limits_reset_every_money_action_waits(tmp_path):
    audit = AuditLog(str(tmp_path / "orto_audit.db"))
    g = guard(tmp_path, REFUNDS, audit)
    assert refund(g).allowed
    _reset(audit, tmp_path)
    d = refund(g)
    assert d.state == "waiting" and "reset" in d.reason
    assert refund(g, 500).rule == "money_per_action_limit"  # hard limits still block


def test_a_reset_of_another_money_or_trust_store_holds_too_but_not_approvals(tmp_path):
    for name, held in (("payees", True), ("sites", True), ("approvals", False)):
        place = tmp_path / name
        place.mkdir()
        audit = AuditLog(str(place / "orto_audit.db"))
        g = guard(place, REFUNDS, audit)
        _reset(audit, place, name)
        assert (refund(g).state == "waiting") is held, name


def _with_device(tmp_path):
    client = make_app(tmp_path)
    secret, _codes = setup(client)
    assert set_pin(client, secret).status_code == 303  # remembers this device
    accounts = client.app.state.accounts
    assert accounts.count_logins() >= 1 and accounts.count_remembered() == 1
    return client, secret


def test_next_start_ends_every_login_and_forgets_devices(tmp_path):
    client, _secret = _with_device(tmp_path)
    _reset(client.app.state.audit, tmp_path)
    again = make_app(tmp_path)
    accounts = again.app.state.accounts
    assert accounts.count_logins() == 0 and accounts.count_remembered() == 0
    assert again.get("/dashboard", follow_redirects=False).headers["location"].endswith("/login")


def test_next_start_writes_the_logbook_and_sends_an_alert(tmp_path):
    client, _secret = _with_device(tmp_path)
    audit = client.app.state.audit
    _reset(audit, tmp_path)
    alerts = MagicMock()
    assert money_hold.start_hold(audit, client.app.state.accounts, alerts)
    alerts.assert_called_once_with("store_reset", 1)
    assert audit.newest_seq(money_hold.HOLD_RULE) is not None
    assert not money_hold.start_hold(audit, client.app.state.accounts, alerts)  # once a reset


def test_dashboard_shows_check_and_save_your_money_limits(tmp_path):
    client, secret = _with_device(tmp_path)
    _reset(client.app.state.audit, tmp_path)
    again = make_app(tmp_path, clock=client.clock)
    again.secret = secret
    assert login(again, secret).status_code == 303
    assert "Check and save your money limits" in again.get("/dashboard").text


def test_saving_the_limits_again_ends_the_wait(tmp_path):
    client, secret = _with_device(tmp_path)
    _reset(client.app.state.audit, tmp_path)
    again = make_app(tmp_path, clock=client.clock)
    assert login(again, secret).status_code == 303
    refund_args = {"helper_id": "shop-bot", "tool": "issue_refund",
                   "args": {"amount": 10, "currency": "EUR"}}  # fmt: skip
    assert again.post("/check/action", headers=ME, json=refund_args).json()["state"] == "waiting"
    money = "/dashboard/assistants/shop-bot/money"
    page = form(again, money, csrf=page_csrf(again, money), currency="EUR")
    assert 'name="pin"' in page.text and 'name="code"' in page.text  # ending the wait: + code
    assert yes(again, page, secret).headers["location"].endswith("checked")
    assert "Check and save your money limits" not in again.get("/dashboard").text
    assert again.post("/check/action", headers=ME, json=refund_args).json()["allowed"]


# ---- 3. small refunds (finding 11) ---------------------------------------------------------


def test_every_refund_waits_with_the_setting_and_goes_alone_without(tmp_path):
    assert refund(guard(tmp_path, REFUNDS)).allowed
    text = REFUNDS.replace("refund-bot", "refund-bot2") + "every refund waits for my Yes\n"
    d = refund(guard(tmp_path, text))
    assert d.state == "waiting" and "every refund" in d.reason


def test_add_assistant_offers_the_refunds_choice(tmp_path):
    client, _secret, _ = ready(tmp_path)
    page = client.get("/dashboard/assistants/add?template=support").text
    assert 'name="refunds" value="auto" checked' in page and 'value="wait"' in page
    text = templates.template_text("support")
    r = form(client, "/dashboard/assistants/add", csrf=page_csrf(client, "/dashboard/assistants"),
             template="support", card=text, refunds="wait")  # fmt: skip
    assert "every refund waits for my Yes" in unescape(field(r.text, "card"))
    assert "Refunds: every refund waits for your Yes" in r.text


def test_switching_refunds_to_automatic_is_looser(tmp_path):
    client, secret, _ = ready(tmp_path)
    add_card(client, "support")
    helper = "support-assistant"
    page = _setting(client, helper, "refunds", "1")  # stricter: at once, no PIN
    assert 'name="pin"' not in page.text
    assert yes(client, page, secret).headers["location"].endswith("setting_now")
    page = _setting(client, helper, "refunds", "0")  # looser: PIN + code
    assert 'name="pin"' in page.text and 'name="code"' in page.text
    assert yes(client, page, secret).headers["location"].endswith("setting_wait")
    assert direction("refunds_wait", True, None) == "looser"
    assert direction("refunds_wait", None, True) == "stricter"


# ---- 4. lowering a money limit (finding 18) ------------------------------------------------

MONEY = "/dashboard/assistants/shop-bot/money"


def test_lowering_asks_pin_and_are_you_sure_only(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    client.secret = secret
    assert set_pin(client, secret, remember=False).status_code == 303
    page = form(client, MONEY, csrf=page_csrf(client, MONEY), currency="EUR",
                **{"free_each:refund": "10"})  # fmt: skip
    assert "Are you sure?" in page.text
    assert 'name="pin"' in page.text and 'name="code"' not in page.text
    assert yes(client, page, secret).headers["location"].endswith("saved")


def test_lowering_without_a_pin_asks_the_password_only(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    page = form(client, MONEY, csrf=page_csrf(client, MONEY), currency="EUR",
                **{"free_each:refund": "10"})  # fmt: skip
    assert 'name="password"' in page.text and 'name="code"' not in page.text
    r = form(client, "/dashboard/confirm", csrf=field(page.text, "csrf"),
             confirm=field(page.text, "confirm"), password=PASSWORD)  # fmt: skip
    assert r.headers["location"].endswith("saved")


def test_raising_still_asks_pin_and_code(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    assert set_pin(client, secret, remember=False).status_code == 303
    page = form(client, MONEY, csrf=page_csrf(client, MONEY), currency="EUR",
                **{"free_each:refund": "10"})  # fmt: skip
    yes(client, page, secret)
    page = form(client, MONEY, csrf=page_csrf(client, MONEY), currency="EUR",
                **{"free_each:refund": "20"})  # fmt: skip
    assert 'name="pin"' in page.text and 'name="code"' in page.text and "waits 24 hours" in page.text


def test_a_lowering_that_became_a_raise_is_refused(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    assert set_pin(client, secret, remember=False).status_code == 303
    first = form(client, MONEY, csrf=page_csrf(client, MONEY), currency="EUR",
                 **{"free_each:refund": "30"})  # fmt: skip
    second = form(client, MONEY, csrf=page_csrf(client, MONEY), currency="EUR",
                  **{"free_each:refund": "10"})  # fmt: skip
    yes(client, second, secret)  # now 10: the first (30) would be a raise
    assert yes(client, first, secret).headers["location"].endswith("changed")


# ---- 5. help texts (finding 13) and no trusting with the admin key (finding 5c) -----------


def test_help_says_what_the_confusing_money_lines_do():
    lines = PATTERNS_HELP.splitlines()
    up_to = next(i for i, line in enumerate(lines) if "payments up to <amount>" in line)
    assert "HARD limit" in lines[up_to + 1] and "even with your OK" in lines[up_to + 1]
    person = next(i for i, line in enumerate(lines) if "needs a person for refunds over" in line)
    assert "the assistant alone may" in " ".join(lines[person + 1 : person + 3])


TRUST_CALLS = (
    ("/payees/trusted", {"account": "NL91ABNA0417164300", "name": "Supplier"}),
    ("/links/trusted", {"host": "shop.test"}),
)


def test_admin_key_needs_the_owner_password_to_start_a_trust(tmp_path):
    """Owner, Dec 7 (admin key + trusts): key + password starts the 24 h change; no account,
    no password or a wrong one is refused; blocked sites are unblocked the same way."""
    client = make_app(tmp_path)
    for url, body in TRUST_CALLS + (("/links/blocked/remove", {"host": "shop.test"}),):
        r = client.post(url, headers=ADMIN, json=body)  # no dashboard account yet
        assert r.status_code == 409 and "no dashboard account" in r.json()["message"], url
    setup(client)
    for url, body in TRUST_CALLS + (("/links/blocked/remove", {"host": "shop.test"}),):
        r = client.post(url, headers=ADMIN, json=body)  # missing password
        assert r.status_code == 401 and "owner's password" in r.json()["message"], url
        r = client.post(url, headers=ADMIN, json={**body, "owner_password": "wrong password!"})
        assert r.status_code == 401 and "not right" in r.json()["message"], url
        assert "wrong password" not in r.text
        r = client.post(url, headers=ME, json={**body, "owner_password": PASSWORD})
        assert r.status_code == 403, url  # a helper token is never enough
    ok = {"owner_password": PASSWORD}
    r = client.post("/links/trusted", headers=ADMIN, json={"host": "shop.test", **ok})
    assert r.status_code == 200 and r.json()["status"] == "waits" and PASSWORD not in r.text
    cid = r.json()["change_id"]
    assert client.post(f"/links/pending/{cid}/cancel", headers=ADMIN).json()["cancelled"]
    r = client.post("/payees/trusted", headers=ADMIN, json={**TRUST_CALLS[0][1], **ok})
    assert r.status_code == 200 and r.json()["status"] == "waits"
    assert client.post(f"/payees/pending/{r.json()['payee_id']}/cancel",
                       headers=ADMIN).json()["cancelled"]  # fmt: skip
    client.post("/links/blocked", headers=ADMIN, json={"host": "old.test"})
    r = client.post("/links/blocked/remove", headers=ADMIN, json={"host": "old.test", **ok})
    assert r.status_code == 200 and r.json()["kind"] == "unblock" and r.json()["status"] == "waits"
    # the logbook says how it was started, and never holds the password
    records = client.app.state.audit.query(limit=200)
    assert "started via admin key + owner password" in " ".join(r["reason"] for r in records)
    assert PASSWORD not in str(records)
    # stricter choices still work with the admin key alone
    assert client.post("/links/blocked", headers=ADMIN, json={"host": "evil.test"}).status_code == 200


def test_wrong_owner_passwords_count_toward_the_lockout(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    body = {"host": "shop.test", "owner_password": "not the password"}
    codes = [client.post("/links/trusted", headers=ADMIN, json=body).status_code for _ in range(12)]
    assert codes[0] == 401 and 429 in codes  # then it must wait
    r = client.post("/links/trusted", headers=ADMIN, json={"host": "shop.test",
                                                           "owner_password": PASSWORD})
    assert r.status_code == 429  # even the right password waits while locked (no bypass)


def test_held_approvals_stay_dashboard_only_with_the_password(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    ok = {"owner_password": PASSWORD}
    aid = "ap_aaaaaaaaaaaaaaaaaaaa"
    r = client.post(f"/links/held/{aid}/trust", headers=ADMIN, json=ok)
    assert r.status_code == 409 and "no such held link" in r.json()["message"]
    r = client.post(f"/payees/held/{aid}/trust", headers=ADMIN, json=ok)
    assert r.status_code == 409 and "no such waiting payment" in r.json()["message"]
    r = client.post(f"/payees/held/{aid}/trust", headers=ADMIN)  # no body: no password
    assert r.status_code == 401
    r = client.post(f"/links/held/{aid}/allow-once", headers=ADMIN, json={"are_you_sure": True, **ok})
    assert r.status_code == 409 and "dashboard (PIN)" in r.json()["message"]


def test_admin_key_cannot_say_yes_to_a_reply_to_another_address(tmp_path):
    from orto_api.app.app import DASHBOARD_ONLY, REPLY_HELD_MARK

    client = make_app(tmp_path)
    shared = client.app.state.approvals
    binding = shared.binding("shop-bot", "s1", "send_reply", {"to": "x@evil.test"})
    aid = shared.request(binding, "shop-bot", "shop", "send_reply",
                         "Action send_reply" + REPLY_HELD_MARK)  # fmt: skip
    r = client.post(f"/approvals/{aid}/answer", headers=ADMIN, json={"answer": "yes"})
    assert r.status_code == 409 and r.json()["message"] == DASHBOARD_ONLY
    r = client.post(f"/approvals/{aid}/answer", headers=ADMIN, json={"answer": "no"})
    assert r.status_code == 200  # No (block) still works
