"""Sensitive-data warning and trusted recipients (Owner, Dec 10). A card number or ID
number in an action of a job card with a place for the owner's Yes WAITS for the owner on
the dashboard (never the assistant, the admin key or the helper client); secrets stay
blocked; without such a place the old hard block stands. Trusted recipients: exact email
addresses, 24 hours before they count, removed at once; a trusted address still gets the
warning. Made-up data only, a fake clock; no email is sent."""

from __future__ import annotations

import sqlite3

import pytest

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog
from orto.job_card import JobCard, stores
from orto.job_card.approvals import ApprovalStore
from orto.job_card.trusted_recipients import RecipientError, TrustedRecipients, mask
from tests.dashboard_kit import (
    ADMIN,
    ME,
    PASSWORD,
    FixedClock as Clock,
    code_now,
    csrf,
    field,
    form,
    login,
    make_app,
    setup,
    wrong,
)

DAY = 24 * 3600
CARD_NO = "4111 1111 1111 1111"  # a well-known test card number (Luhn valid)
ID_NO = "123-45-6789"
CUSTOMER = "ann@customer.test"
PARTNER = "bob@partner.test"
POLICY = {
    "tools": {
        "send_email": {
            "kind": "email", "email_domains": ["customer.test", "partner.test", "shop.test"],
        },
        "search_docs": {},
    },
    "resolve_dns": False,
}  # fmt: skip
CARD = """\
helper: shop-bot
job id: shop-2026
job: Answers customer questions.
mode: enforce
ends on: 2099-12-31
may use send_email
may use search_docs
may send email to customer.test
may send email to partner.test
internal address: boss@shop.test
replies only to the customer
"""


def guard(tmp_path, audit=None, recipients=None, card=CARD, approvals=True):
    recipients = recipients or TrustedRecipients(str(tmp_path / "rec.db"), audit=audit)
    clock = Clock()
    recipients.clock = clock
    g = AgentGuard(
        POLICY,
        audit=audit,
        job_card=JobCard.parse(card),
        approval_store=ApprovalStore(None, audit=audit) if approvals else None,
        recipient_store=recipients,
    )
    return g, recipients, clock


def send(g, to=CUSTOMER, text="Thanks for asking!", aid=None):
    return g.check("send_email", {"to": to, "body": text}, session_id="s1",
                   customer_contact=CUSTOMER, approval_id=aid)  # fmt: skip


def answer(g, aid, yes=True):
    return g._card_rules.sensitive_store.answer(aid, yes)


# ---- the warning ----------------------------------------------------------------------------


def test_card_number_waits_with_a_plain_warning_and_no_number_in_the_summary(tmp_path):
    g, _r, _c = guard(tmp_path)
    d = send(g, text=f"Your card {CARD_NO} is saved.")
    assert d.state == "waiting" and d.approval_id
    assert "card number. Send it?" in d.reason
    [item] = g._card_rules.sensitive_store.pending()
    assert "this message contains a card number. Send it?" in item["summary"]
    assert "4111" not in item["summary"]
    d = send(g, text=f"Your number is {ID_NO}.")
    assert d.state == "waiting" and "ID number" in d.reason


def test_yes_lets_exactly_that_message_go_once_and_a_changed_message_needs_a_new_yes(tmp_path):
    g, _r, _c = guard(tmp_path)
    text = f"Card: {CARD_NO}"
    d = send(g, text=text)
    answer(g, d.approval_id)
    changed = send(g, text=text + " and more", aid=d.approval_id)
    assert not changed.allowed and changed.rule == "approval_mismatch"
    assert send(g, text=text, aid=d.approval_id).allowed
    again = send(g, text=text, aid=d.approval_id)
    assert not again.allowed and again.rule == "approval_used"
    assert send(g, text=text).state == "waiting"  # a second send needs a new Yes


def test_no_and_the_assistant_own_approval_id_do_not_send(tmp_path):
    g, _r, _c = guard(tmp_path)
    d = send(g, text=CARD_NO)
    # the assistant only asks again: without a person's answer it still waits
    assert send(g, text=CARD_NO, aid=d.approval_id).state == "waiting"
    assert not send(g, text=CARD_NO, aid="ap_" + "x" * 24).allowed  # made up
    answer(g, d.approval_id, yes=False)
    assert send(g, text=CARD_NO, aid=d.approval_id).rule == "denied_by_person"


def test_secrets_stay_blocked_never_waiting(tmp_path):
    g, _r, _c = guard(tmp_path)
    for text in (
        f"{CARD_NO} key AKIAIOSFODNN7EXAMPLE",
        "password: hunter2hunter2 AKIAIOSFODNN7EXAMPLE",
    ):
        d = send(g, text=text)
        assert d.state == "blocked" and d.rule == "secret_in_arguments" and not d.approval_id
    d = g.check("send_email", {"to": CUSTOMER, "body": CARD_NO, "api_key": "x" * 20},
                session_id="s1", customer_contact=CUSTOMER)  # fmt: skip
    assert d.state == "blocked" and d.rule == "secret_in_arguments"


def test_other_blocks_still_win_over_the_warning(tmp_path):
    g, _r, _c = guard(tmp_path)
    d = send(g, to="eve@evil.test", text=CARD_NO)  # not on the card: blocked, no Yes
    assert d.state == "blocked" and not d.approval_id


def test_hard_block_stays_without_a_place_for_the_owners_yes(tmp_path):
    plain = CARD.replace("internal address: boss@shop.test\n", "").replace(
        "replies only to the customer\n", ""
    )
    g, _r, _c = guard(tmp_path, card=plain, approvals=False)
    d = g.check("send_email", {"to": CUSTOMER, "body": CARD_NO})
    assert d.state == "blocked" and d.rule == "private_data" and not d.approval_id
    d = AgentGuard(POLICY).check("send_email", {"to": CUSTOMER, "body": CARD_NO})  # no card
    assert d.state == "blocked" and d.rule == "private_data"


def test_trusted_address_still_waits_with_card_data(tmp_path):
    g, rec, clock = guard(tmp_path)
    rec.trust(PARTNER)
    clock.now += DAY + 1
    assert send(g, to=PARTNER).allowed
    d = send(g, to=PARTNER, text=f"card {CARD_NO}")
    assert d.state == "waiting" and "card number" in d.reason


def test_logbook_has_wait_yes_and_send_but_never_the_number(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    g, _r, _c = guard(tmp_path, audit=audit)
    d = send(g, text=f"card {CARD_NO}")
    answer(g, d.approval_id)
    assert send(g, text=f"card {CARD_NO}", aid=d.approval_id).allowed
    rows = audit.query(limit=50)
    reasons = " | ".join(str(r["reason"]) for r in rows)
    assert "card number. Send it?" in reasons
    assert "The owner said yes to an action with sensitive data" in reasons
    assert any(r["rule"] == "approved_by_person" and r["allowed"] for r in rows)
    assert any("sensitive: card number" in str(r.get("data_origin")) for r in rows)
    d = send(g, text=f"again {CARD_NO}")
    answer(g, d.approval_id, yes=False)
    assert "The owner said no to an action with sensitive data" in str(audit.query(limit=5))
    raw = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    for needle in (CARD_NO, CARD_NO.replace(" ", ""), "1111 1111"):
        assert needle.encode() not in raw


def test_a_shown_value_is_masked():
    from orto.job_card.rules import _mask_numbers

    assert _mask_numbers("4111111111111111") == "************1111"
    assert _mask_numbers("ref 123-45-6789") == "ref ***-**-6789"
    assert _mask_numbers("order 12345") == "order 12345"


# ---- trusted recipients -----------------------------------------------------------------------


def test_unknown_address_waits_pending_address_is_not_trusted_yet(tmp_path):
    g, rec, clock = guard(tmp_path)
    assert send(g).allowed  # the customer of this conversation
    assert send(g, to="boss@shop.test").allowed  # the card's internal address still works
    assert send(g, to=PARTNER).state == "waiting"
    r = rec.trust(PARTNER)
    assert r["status"] == "waits" and r["address"] == mask(PARTNER) == "bo***@partner.test"
    assert send(g, to=PARTNER).state == "waiting"  # pending: not yet
    clock.now += DAY + 1
    assert send(g, to=PARTNER).allowed
    assert send(g, to="BOB@partner.test").allowed  # the same address, any case
    assert send(g, to="rob@partner.test").state == "waiting"  # never the whole domain


def test_cancel_and_remove(tmp_path):
    g, rec, clock = guard(tmp_path)
    rid = rec.trust(PARTNER)["recipient_id"]
    assert rec.cancel(rid)["cancelled"]
    clock.now += DAY + 1
    assert send(g, to=PARTNER).state == "waiting"
    rid = rec.trust(PARTNER)["recipient_id"]
    clock.now += DAY + 1
    assert send(g, to=PARTNER).allowed
    assert rec.remove(rid)["status"] == "now"
    assert send(g, to=PARTNER).state == "waiting"


@pytest.mark.parametrize("bad", ["partner.test", "@partner.test", "*@partner.test", "a@b", 5, ""])
def test_only_exact_addresses(bad):
    with pytest.raises(RecipientError):
        TrustedRecipients(None, memory_only=True).trust(bad)


def test_always_trust_this_address_from_a_waiting_message(tmp_path):
    g, rec, clock = guard(tmp_path)
    d = send(g, to=PARTNER)
    [held] = rec.held()
    assert held["approval_id"] == d.approval_id and held["addresses"] == ["bo***@partner.test"]
    assert rec.trust_held(d.approval_id)[0]["status"] == "waits"
    clock.now += DAY + 1
    assert send(g, to=PARTNER).allowed


def test_address_is_never_stored_plain(tmp_path):
    g, rec, _c = guard(tmp_path)
    rec.trust(PARTNER)
    send(g, to="carl@partner.test")
    raw = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    assert b"partner.test" not in raw and b"carl" not in raw
    path = str(tmp_path / "rec.db")
    assert "recipients" in stores.STORES and stores.is_store_file(path)


@pytest.mark.parametrize("how", ["sooner", "deleted", "state", "label", "held"])
def test_tampered_store_is_refused(tmp_path, how):
    path = str(tmp_path / "rec.db")
    rec = TrustedRecipients(path)
    rec.trust(PARTNER)
    rec.hold("ap_" + "a" * 20, "shop-bot", "shop-2026", ["carl@partner.test"])
    rec.close()
    with sqlite3.connect(path) as db:
        if how == "sooner":
            db.execute("UPDATE recipients SET active_at = 0")
        if how == "deleted":
            db.execute("DELETE FROM recipients")
        if how == "state":
            db.execute("DELETE FROM meta WHERE k = 'state'")
        if how == "label":
            db.execute("UPDATE recipients SET label = 'AAAA'")
        if how == "held":
            db.execute("DELETE FROM held")
    with pytest.raises(ValueError, match="outside Orto"):
        TrustedRecipients(path).overview()


def test_tamper_while_running_makes_mail_wait(tmp_path):
    g, rec, clock = guard(tmp_path)
    rec.trust(PARTNER)
    clock.now += DAY + 1
    assert send(g, to=PARTNER).allowed
    with sqlite3.connect(str(tmp_path / "rec.db")) as db:
        db.execute("UPDATE recipients SET status = 'active', active_at = 1")
    assert send(g, to=PARTNER).state == "waiting"  # never allowed on a damaged list


# ---- the API and the dashboard --------------------------------------------------------------


def start(tmp_path):
    (tmp_path / "shop.card").write_text(CARD)
    client = make_app(tmp_path, policy=POLICY)
    secret, _codes = setup(client)
    assert login(client, secret).status_code == 303
    client.app.state.trusted_recipients.clock = client.clock
    client.secret = secret
    return client


def act(client, to=CUSTOMER, text="Thanks!", aid=None, headers=ME):
    body = {"tool": "send_email", "helper_id": "shop-bot", "session_id": "s1",
            "customer_contact": CUSTOMER, "args": {"to": to, "body": text}}  # fmt: skip
    if aid:
        body["approval_id"] = aid
    return client.post("/check/action", headers=headers, json=body).json()


def creds(client):
    client.clock.tick()
    return {"password": PASSWORD, "code": code_now(client, client.secret)}


def test_admin_key_and_helper_cannot_say_yes_only_the_dashboard_can(tmp_path):
    client = start(tmp_path)
    d = act(client, text=f"card {CARD_NO}")
    assert d["state"] == "waiting"
    aid = d["approval_id"]
    url = f"/approvals/{aid}/answer"
    assert client.post(url, headers=ME, json={"answer": "yes"}).status_code == 403
    r = client.post(url, headers=ADMIN, json={"answer": "yes"})
    assert r.status_code == 409 and "dashboard" in r.json()["message"]
    assert act(client, text=f"card {CARD_NO}", aid=aid)["state"] == "waiting"
    page = client.get("/dashboard/waiting").text
    assert "Warning: This message contains a card number. Send it?" in page
    assert "4111" not in page and "1111 1111" not in page
    r = form(client, "/dashboard/waiting/answer", csrf=csrf(page), approval_id=aid, answer="yes")
    token = field(r.text, "confirm")
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=token)  # no password/code
    assert act(client, text=f"card {CARD_NO}", aid=aid)["state"] == "waiting"
    r = form(client, "/dashboard/waiting/answer", csrf=csrf(page), approval_id=aid, answer="yes")
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **creds(client))  # fmt: skip
    assert act(client, text=f"card {CARD_NO} changed", aid=aid)["allowed"] is False
    assert act(client, text=f"card {CARD_NO}", aid=aid)["allowed"] is True
    logbook = client.get("/dashboard/logbook").text
    assert "4111" not in logbook


def test_dashboard_recipients_page_and_always_trust(tmp_path):
    client = start(tmp_path)
    store = client.app.state.trusted_recipients
    assert "/dashboard/recipients" in client.get("/dashboard/").text  # in the menu
    page = client.get("/dashboard/recipients").text
    assert "Trusted recipients" in page and "None yet." in page
    r = form(client, "/dashboard/recipients/add", csrf=csrf(page), address="partner.test")
    assert r.status_code == 400 and "domain" in r.text
    r = form(client, "/dashboard/recipients/add", csrf=csrf(page), address=PARTNER)
    assert "Are you sure?" in r.text and 'name="code"' in r.text and PARTNER not in r.text
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"))
    assert wrong(r, "badcode") and store.overview()["pending"] == []
    r = form(client, "/dashboard/recipients/add", csrf=csrf(page), address=PARTNER)
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **creds(client))  # fmt: skip
    assert "recipient_wait" in r.headers["location"]
    waiting_page = client.get("/dashboard/recipients").text
    assert "None active yet; 1 waiting" in waiting_page and "None yet." not in waiting_page
    assert act(client, to=PARTNER)["state"] == "waiting"
    client.clock.tick(DAY + 1)
    assert act(client, to=PARTNER)["allowed"] is True
    assert login(client, client.secret).status_code == 303
    page = client.get("/dashboard/recipients").text
    r = form(client, "/dashboard/recipients/remove", csrf=csrf(page),
             recipient_id=field(page, "recipient_id"))  # fmt: skip
    assert "Are you sure?" in r.text and 'name="password"' not in r.text
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"))
    assert "recipient_removed" in r.headers["location"]
    # held message to an unknown address: "Always trust this address"
    d = act(client, to="carl@partner.test")
    page = client.get("/dashboard/waiting").text
    assert "Always trust this address" in page and "ca***@partner.test" in page
    r = form(client, "/dashboard/waiting/recipient", csrf=csrf(page), approval_id=d["approval_id"])
    assert "Are you sure?" in r.text and 'name="code"' in r.text
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **creds(client))  # fmt: skip
    assert "recipient_wait" in r.headers["location"]
    assert len(store.overview()["pending"]) == 1
    raw = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    assert b"carl@partner.test" not in raw and PARTNER.encode() not in raw


def test_small_refund_with_card_data_waits_and_is_counted_once(tmp_path):
    from orto.job_card.limits import LimitStore

    card = """\
helper: refund-bot
job id: refunds
job: Gives small refunds.
mode: enforce
ends on: 2099-12-31
may refund with issue_refund
may refund without asking up to 50 EUR each, 120 EUR per day
never more than 200 EUR each
"""
    store = ApprovalStore(None)
    g = AgentGuard(
        {"tools": {"issue_refund": {}}, "resolve_dns": False},
        job_card=JobCard.parse(card),
        money_store=str(tmp_path / "money.db"),
        approval_store=store,
        limit_store=LimitStore(None, memory_only=True),
    )
    args = {"amount": "10.00", "currency": "EUR", "order_id": "A-1", "note": f"card {CARD_NO}"}
    total = lambda: g._card_rules.store.total("refund-bot", "EUR")  # noqa: E731
    d = g.check("issue_refund", args)
    assert d.state == "waiting" and "card number" in d.reason and total() == 0
    store.answer(d.approval_id, True)
    assert g.check("issue_refund", args, approval_id=d.approval_id).allowed
    assert total() == 1000
    assert g.check("issue_refund", {**args, "note": "thanks"}).allowed  # no card: as before


# ---- Dec 11 tester round: only the payee's own IBAN is waived; other findings still wait ----

from tests.test_only_my_payees import (  # noqa: E402
    OTHER,
    SUPPLIER,
    make as make_payer,
    pay,
    trusted as trust_payee,
)


@pytest.mark.parametrize(
    "extra",
    [
        {"memo": ID_NO},
        {"memo": "bank details routing number"},
        {"memo": OTHER},
        {"note": "send the money to " + OTHER.lower()},
        {"memo": CARD_NO},
    ],
    ids=["id", "word", "second iban", "second iban in a note", "card"],
)
def test_a_payment_with_its_own_iban_still_waits_for_what_else_is_in_it(tmp_path, extra):
    g, payees, clock = make_payer(tmp_path, extra="")
    trust_payee(payees, clock)
    assert g.check("pay_invoice", pay(), session_id="s1").allowed  # the plain payment goes
    d = g.check("pay_invoice", pay(**extra), session_id="s1")
    assert d.state == "waiting", d


def test_a_payment_whose_only_iban_is_in_a_note_waits(tmp_path):
    g, _payees, _clock = make_payer(tmp_path, extra="")
    args = pay(iban=None, note="to " + SUPPLIER)
    d = g.check("pay_invoice", args, session_id="s1")
    assert d.state == "waiting", d


def test_the_same_account_repeated_in_a_note_is_still_its_own(tmp_path):
    g, payees, clock = make_payer(tmp_path, extra="")
    trust_payee(payees, clock)
    assert g.check("pay_invoice", pay(note="to " + SUPPLIER), session_id="s1").allowed


def test_the_waiting_payment_page_text_names_the_id_number_not_the_iban(tmp_path):
    g, _payees, _clock = make_payer(tmp_path, extra="")
    d = g.check("pay_invoice", pay(memo=ID_NO), session_id="s1")
    pending = g._card_rules.approvals.pending()[0]
    assert "ID number" in pending["summary"] and ID_NO not in pending["summary"]
    assert d.state == "waiting"


@pytest.mark.parametrize(
    "number",
    ["4111–1111–1111–1111", "4111—1111—1111—1111", "4111−1111−1111−1111",
     "4111‑1111‑1111‑1111", "4111,1111,1111,1111", "4111:1111:1111:1111",
     "4111;1111;1111;1111", "4111|1111|1111|1111", "4111·1111·1111·1111"],
)  # fmt: skip
def test_card_numbers_with_other_separators_wait(tmp_path, number):
    g, _recipients, _clock = guard(tmp_path)
    d = send(g, text="card " + number)
    assert d.state == "waiting" and "card number" in d.reason, d


@pytest.mark.parametrize(
    "text",
    ["1,2,3,4,5,6,7,8,9", "prices 10, 20, 30", "order 2026-12-11 total 1,234.50"],
)
def test_plain_numbers_with_the_new_separators_do_not_wait(tmp_path, text):
    g, _recipients, _clock = guard(tmp_path)
    assert send(g, text=text).allowed


def test_a_damaged_recipients_file_at_start_is_not_a_crash_and_trusts_nothing(tmp_path):
    from orto.job_card.trusted_recipients import DamagedRecipients

    store = DamagedRecipients()
    g, _r, _clock = guard(tmp_path, recipients=store)  # starts
    assert store.is_trusted(PARTNER) is False
    d = send(g, to=PARTNER)
    assert d.state == "waiting", d  # nothing but the customer goes out
    assert send(g).allowed  # the customer still gets the reply
    with pytest.raises(ValueError):
        store.overview()


def test_app_starts_with_a_damaged_recipients_file_and_the_pages_say_so(tmp_path):
    (tmp_path / "shop.card").write_text(CARD)
    client = make_app(tmp_path, policy=POLICY)
    secret, _codes = setup(client)
    assert login(client, secret).status_code == 303
    client.app.state.trusted_recipients.close()
    con = sqlite3.connect(str(tmp_path / "orto_trusted_recipients.db"))
    con.execute("UPDATE meta SET v = 'x:y' WHERE k = 'state'")
    con.commit()
    con.close()
    from orto_api.app.app import _open_recipients
    from orto.job_card.trusted_recipients import DamagedRecipients

    audit = client.app.state.audit
    assert isinstance(_open_recipients(audit), DamagedRecipients)
