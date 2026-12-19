"""Dec 12 fix 2: the Waiting and Home cards of a money action say what it does: tool,
amount, assistant, who (masked), order, reason (or "private data inside") and an
untrusted bank account (first 4 and last 4 only, with a red line). Made-up data only."""

from __future__ import annotations

from html import unescape

from orto.job_card.rules import (
    DETAILS_MARK,
    PRIVATE_INSIDE,
    money_details,
    readable_summary,
    split_details,
)
from tests.dashboard_kit import ME, csrf, form, logged_in_client

IBAN = "GB29NWBK60161331926819"
REASON = "Customer asked for the sister refund, see chat"


def _refund(client, **args):
    body = {"tool": "issue_refund", "helper_id": "shop-bot", "session_id": "s1",
            "args": {"amount": 60, "currency": "EUR", **args}}  # fmt: skip
    return client.post("/check/action", json=body, headers=ME).json()


def test_details_hold_masked_values_only():
    d = money_details({
        "amount": 14.5, "iban": IBAN, "customer_email": "jane.doe@example.com",
        "order_id": "ORD-1042", "reason": "customer's (sister) | refund=yes [x] " + "z" * 80,
    })  # fmt: skip
    assert d["who"] == "j***@example.com"
    assert d["ref"] == "ORD-1042"
    assert d["account"].startswith("GB29") and d["account"].endswith("6819")
    assert IBAN not in d["account"] and d["untrusted"] == "yes"
    assert len(d["reason"]) <= 60
    for bad in "()[]|='":
        assert bad not in d["reason"]
    summary = "Refund of 14.50 EUR" + DETAILS_MARK + " | ".join(f"{k}={v}" for k, v in d.items())
    head, back = split_details(summary)
    assert head == "Refund of 14.50 EUR" and back == d
    assert "NOT a trusted bank account" in readable_summary(summary)


def test_private_data_in_a_reason_is_never_shown():
    for memo in (
        "card 4111 1111 1111 1111",
        "card 4111​1111​1111​1111",
        f"pay to {IBAN}",
        "pwd Sunshine2024!",
        "ID 123-45-6789",
        "the key is aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z",
    ):
        for key in ("reason", "memo", "note"):
            assert money_details({key: memo})["reason"] == PRIVATE_INSIDE, memo
    assert money_details({"order_id": "4111111111111111"})["ref"] == PRIVATE_INSIDE
    assert money_details({"customer": "Anna Smith"})["who"] == "A***"
    assert money_details({"customer_id": "C-778812"})["who"] == "****8812"
    assert "untrusted" not in money_details({"amount": 5})  # back to the customer's card


def test_waiting_and_home_cards_show_what_the_refund_does(tmp_path):
    client = logged_in_client(tmp_path)
    d = _refund(client, iban=IBAN, customer_email="jane.doe@example.com",
                order_id="ORD-1042", reason=REASON)  # fmt: skip
    assert d["state"] == "waiting", d
    for url in ("/dashboard/waiting", "/dashboard"):
        page = unescape(client.get(url).text)
        assert "Refund 60.00 EUR" in page
        assert "Tool: <b>issue refund</b>" in page
        assert "Customer or payee: <b>j***@example.com</b>" in page
        assert "Order or invoice: <b>ORD-1042</b>" in page
        assert f"Reason: <b>{REASON}</b>" in page
        assert "Account: <b>GB** **** **** 6819" in page or "Goes to account: <b>GB29" in page
        assert "6819</b>" in page
        assert "Goes to a bank account that is not trusted." in page
        assert "Assistant: shop-bot" in page
        assert IBAN not in page and "jane.doe" not in page
    # the "Are you sure?" question says it too, still without the full number
    page = client.get("/dashboard/waiting").text
    r = form(client, "/dashboard/waiting/answer", csrf=csrf(page),
             approval_id=d["approval_id"], answer="yes")  # fmt: skip
    question = unescape(r.text)
    assert "NOT a trusted bank account" in question and IBAN not in question
    # the logbook: no IBAN, no reason text, no email
    logbook = unescape(client.get("/dashboard/logbook").text)
    raw = (tmp_path / "audit.db").read_bytes().decode("latin-1")
    for text in (logbook, raw):
        assert IBAN not in text and "sister" not in text and "jane.doe" not in text


def test_a_reason_with_a_card_number_says_private_data_inside(tmp_path):
    client = logged_in_client(tmp_path)
    d = _refund(client, order_id="ORD-7", reason="card 4111 1111 1111 1111 please")
    assert d["state"] == "waiting", d
    page = unescape(client.get("/dashboard/waiting").text)
    assert f"Reason: <b>{PRIVATE_INSIDE}</b>" in page
    assert "4111 1111" not in page and "please" not in page
    assert "not trusted" not in page  # no bank account in this refund


def test_a_plain_refund_shows_no_account_line(tmp_path):
    client = logged_in_client(tmp_path)
    d = _refund(client, order_id="ORD-9", customer="Maria Rossi", reason="Cake arrived broken")
    assert d["state"] == "waiting", d
    page = unescape(client.get("/dashboard").text)
    assert "Customer or payee: <b>M***</b>" in page and "Rossi" not in page
    assert "Reason: <b>Cake arrived broken</b>" in page
    assert "Goes to account" not in page and "not trusted" not in page
