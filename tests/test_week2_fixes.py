"""Dec 12 week-2 fixes: money with a destination waits unless trusted, an email to the
customer's own address waits, IBAN-like text gets its real block reason, the over-the-limit
note for several waiting items, and the refund card without a customer. Made-up data."""

from __future__ import annotations

from html import unescape

import time

import pytest

from orto.agent_guard import AgentGuard
from orto.job_card import JobCard
from orto.job_card.limits import LimitStore
from orto.job_card.trusted_payees import TrustedPayees
from tests.dashboard_kit import ME, login, make_app, setup

IBAN = "GB29NWBK60161331926819"
BASE = {"tools": {"issue_refund": {}, "pay_invoice": {}}, "resolve_dns": False}
CARD = """\
helper: shop-bot
job id: shop-2026
job: Gives refunds.
mode: enforce
ends on: 2099-12-31
may refund with issue_refund
may pay with pay_invoice
may refund without asking up to 15 EUR each, 40 EUR per day
may pay without asking up to 15 EUR each, 40 EUR per day
never more than 100 EUR each
"""


def make(tmp_path):
    return AgentGuard(
        BASE,
        job_card=JobCard.parse(CARD),
        money_store=str(tmp_path / "money.db"),
        approval_store=str(tmp_path / "approvals.db"),
        limit_store=LimitStore(None, memory_only=True),
        payee_store=TrustedPayees(str(tmp_path / "payees.db")),
    )


def refund(**more):
    return {"amount": "14.00", "currency": "EUR", "order": "A-17", **more}


DESTINATIONS = {
    "iban": {"iban": IBAN},
    "lowercase iban": {"iban": IBAN.lower()},
    "spaced iban": {"iban": "GB29 NWBK 6016 1331 9268 19"},
    "sort code and account": {"sort_code": "20-00-00", "account_number": "55779911"},
    "paypal": {"paypal": "someone@mail.com"},
    "beneficiary name only": {"beneficiary": "John Smith"},
    "nested": {"to": {"iban": IBAN}},
    "upper case key": {"Account": "12345678"},
    "routing": {"routing_number": "021000021", "bank_account": "98765432"},
    "payee name": {"payee_name": "Some Body"},
    "in the reason": {"reason": "pay to " + IBAN},
}


@pytest.mark.parametrize("name", list(DESTINATIONS))
def test_small_refund_with_a_destination_waits(tmp_path, name):
    g = make(tmp_path)
    assert g.check("issue_refund", refund(), session_id="s1").allowed  # no destination: as before
    d = g.check("issue_refund", refund(**DESTINATIONS[name]), session_id="s1")
    assert d.state == "waiting", (name, d)


def test_a_trusted_destination_does_not_wait(tmp_path):
    g = make(tmp_path)
    payees = g._card_rules.payees
    clock = [time.time()]
    payees.clock = lambda: clock[0]
    payees.trust(IBAN, "")
    clock[0] += 25 * 3600
    assert g.check("issue_refund", refund(iban=IBAN), session_id="s1").allowed
    assert g.check("issue_refund", refund(iban="GB82WEST12345698765432"), session_id="s1").state == "waiting"


def test_payment_with_a_destination_also_waits(tmp_path):
    g = make(tmp_path)
    d = g.check("pay_invoice", refund(paypal="x@mail.com"), session_id="s1")
    assert d.state == "waiting"
    assert g.check("pay_invoice", refund(), session_id="s1").allowed  # no destination field


def test_cards_show_the_red_line_for_the_destination(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    assert login(client, secret).status_code == 303

    def post(**args):
        body = {"tool": "issue_refund", "helper_id": "shop-bot", "session_id": "s1",
                "args": {"amount": 5, "currency": "EUR", **args}}  # fmt: skip
        return client.post("/check/action", json=body, headers=ME).json()

    assert post(iban=IBAN, order_id="B1")["state"] == "waiting"
    assert post(paypal="x@mail.com", order_id="B2")["state"] == "waiting"
    page = unescape(client.get("/dashboard/waiting").text)
    assert "Goes to a bank account that is not trusted." in page
    assert "Goes to a destination that is not trusted." in page
    assert "x@mail.com" not in page and IBAN not in page
    # item 5: no customer sent by the assistant
    assert "Customer: <b>not given by the assistant</b>" in page


def test_refund_card_with_a_customer_has_no_missing_customer_line(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    assert login(client, secret).status_code == 303
    body = {"tool": "issue_refund", "helper_id": "shop-bot", "session_id": "s1",
            "args": {"amount": 90, "currency": "EUR", "customer": "Maria Rossi"}}  # fmt: skip
    assert client.post("/check/action", json=body, headers=ME).json()["state"] == "waiting"
    page = unescape(client.get("/dashboard/waiting").text)
    assert "not given by the assistant" not in page and "Customer or payee: <b>M***</b>" in page


# ---- 2: an email to the customer's own address ----------------------------------------------

MAIL_BASE = {
    "tools": {"send_email": {"kind": "email", "email_domains": ["shop.test"]}},
    "resolve_dns": False,
}
MAIL_CARD = """\
helper: mail-bot
job id: mail-2026
job: Sends invoices.
mode: enforce
ends on: 2099-12-31
may use send_email
may send email to shop.test
replies only to the customer
"""
OWN = "ann@home.example"


def mail_guard(tmp_path, card=MAIL_CARD):
    return AgentGuard(
        MAIL_BASE,
        job_card=JobCard.parse(card),
        approval_store=str(tmp_path / "approvals.db"),
        session_store=str(tmp_path / "sessions.db"),
        recipient_store=str(tmp_path / "recipients.db"),
    )


def mail(g, to, contact=OWN, **more):
    return g.check("send_email", {"to": to, "subject": "Your order", "body": "Attached.", **more},
                   session_id="s1", customer_contact=contact)  # fmt: skip


def test_email_to_the_customers_own_address_waits(tmp_path):
    g = mail_guard(tmp_path)
    d = mail(g, OWN)
    assert d.state == "waiting", d
    assert "Email to the customer's own address: check it is right." in d.reason
    item = g._card_rules.approvals.pending()[0]
    assert "a***@h***.example" in item["summary"] and OWN not in item["summary"]
    assert mail(g, "ANN@Home.Example").state == "waiting"  # same address, other case


def test_other_non_allow_listed_emails_stay_blocked(tmp_path):
    g = mail_guard(tmp_path)
    for to in ("bob@home.example", "bob@evil.example"):
        d = mail(g, to)
        assert d.state == "blocked" and d.rule == "email_domain_not_allowed", to
    d = mail(g, [OWN, "bob@evil.example"])  # the own address plus a stranger
    assert d.state == "blocked"
    d = mail(g, OWN, body="cc bob@evil.example")  # a stranger in the text
    assert d.state == "blocked"
    d = mail(g, OWN, contact=None)  # no customer contact given
    assert d.state == "blocked"
    d = mail(g, OWN, contact="bob@evil.example")  # not this customer's address
    assert d.state == "blocked"


def test_own_address_stays_blocked_when_replies_are_not_only_to_the_customer(tmp_path):
    g = mail_guard(tmp_path, MAIL_CARD.replace("replies only to the customer\n", ""))
    assert mail(g, OWN).state == "blocked"


def test_allow_listed_email_is_untouched(tmp_path):
    g = mail_guard(tmp_path)
    d = mail(g, "me@shop.test")  # an allow-listed address that is not the customer: as before
    assert d.state == "waiting" and "own address" not in d.reason


# ---- 3: IBAN-like text gets its real reason --------------------------------------------------


def test_iban_like_text_says_account_number_not_internal_address():
    g = AgentGuard({"tools": {"post": {}}, "resolve_dns": False})
    for text in ("NL02 RABO 0000 0000 00", "pay DE12 5001 0517 0000 0000 00 now", "nl02 rabo 0000 0000 00"):
        d = g.check("post", {"text": text})
        assert not d.allowed and d.rule == "private_data", text
        assert "bank account number" in d.reason
    for text in ("10.0.0.1", "0177.0.0.1", "see 0x7f000001 and NL"):
        d = g.check("post", {"text": text})
        assert not d.allowed and d.rule == "internal_address", text
    d = g.check("post", {"text": "NL02 RABO 0123 4567 89 and 10.0.0.1"})
    assert not d.allowed  # still blocked (the real address is in it too)


# ---- 4: the over-the-limit note for several waiting items ---------------------------------

LIMIT_CARD = """\
helper: shop-bot
job id: shop-2026
job: Answers questions and gives refunds.
mode: enforce
ends on: 2099-12-31
may use search_docs
may refund with issue_refund
may refund without asking up to 10 EUR each, 20 EUR per day
never more than 100 EUR each
never more than 100 EUR per day
"""


def _post(client, amount, order, **more):
    body = {"tool": "issue_refund", "helper_id": "shop-bot", "session_id": "s1",
            "args": {"amount": amount, "currency": "EUR", "order_id": order}, **more}  # fmt: skip
    return client.post("/check/action", json=body, headers=ME).json()


def _client(tmp_path, card):
    (tmp_path / "shop.card").write_text(card)
    client = make_app(tmp_path)
    secret, _ = setup(client)
    assert login(client, secret).status_code == 303
    client.app.state.approvals.clock = client.clock
    return client


def test_several_waiting_items_over_the_day_together_say_so(tmp_path):
    client = _client(tmp_path, LIMIT_CARD)
    for n in range(3):
        assert _post(client, 60, f"T{n}")["state"] == "waiting"  # each fits alone
    for url in ("/dashboard/waiting", "/dashboard"):
        text = client.get(url).text
        assert text.count("Together with the other waiting items") == 3, url


def test_no_note_when_waiting_items_fit_together(tmp_path):
    client = _client(tmp_path, LIMIT_CARD)
    assert _post(client, 30, "U1")["state"] == "waiting"
    assert _post(client, 40, "U2")["state"] == "waiting"
    text = client.get("/dashboard/waiting").text
    assert "Together with the other waiting" not in text and "Over the" not in text


def test_single_item_over_the_day_still_says_over(tmp_path):
    client = _client(tmp_path, LIMIT_CARD)
    assert _post(client, 60, "V1")["state"] == "waiting"
    assert _post(client, 50, "V2")["state"] == "waiting"
    assert "Over the daily limit" not in client.get("/dashboard/waiting").text
    assert "Together with the other waiting items" in client.get("/dashboard/waiting").text
