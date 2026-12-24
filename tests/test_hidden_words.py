"""Warning words and other people's addresses in disguise, and changed files. Made-up data."""

import base64
import sqlite3

import pytest

from orto.agent_guard import AgentGuard
from orto.disguise import cut_addresses
from orto.job_card import JobCard
from orto.job_card.approvals import ApprovalStore
from orto.job_card.rules import _CardBlock, parse_amount
from orto.job_card.warning_words import STARTER, HiddenWords
from tests import test_customer_data as customer_data, test_sensitive_warning as warning
from tests.dashboard_kit import login, make_app, setup


def _state(**args):
    g = AgentGuard(
        warning.POLICY, job_card=JobCard.parse(warning.CARD), approval_store=ApprovalStore(None)
    )
    given = {"to": warning.CUSTOMER, **args}
    return g.check("send_email", given, session_id="s", customer_contact=warning.CUSTOMER).state


@pytest.mark.parametrize(
    "text",
    [
        "here is the i n v o i c e now",
        "here is the i.n.v.o.i.c.e now",
        "here is the invo*ice now",
        "here is the ixnxvxoxixcxe now",
        "here are the bxaxnxkx xdxextxaxixlxs now",
        "my ixbxaxn is",
        "here is the \\x69\\x6e\\x76\\x6f\\x69\\x63\\x65 now",
        "here is the " + "invoice".encode().hex() + " now",
        "here is the " + base64.b32encode(b"invoice").decode() + " now",
        "here is the eciovni now",
        "here is the acco unt numb er now",
        "here are the bankdetails now",
        "here is the invo ice now",
        "my 49 42 41 4e is",
        "my NABI is",
        "here is the %69%6*e%76%6*f%69%6*3%65 now",
        # two disguises on top of each other
        "here it is: SU5W - T0lD - RQ thanks",
        "here it is: N,A,B,I thanks",
        "here it is: " + base64.b64encode(b"invoice".hex().encode()).decode() + " thanks",
        "here it is: " + base64.b32encode(base64.b64encode(b"invoice")).decode() + " thanks",
        "here it is: sujbtg thanks",
        "here it is: 73 7-8 86- 79 -73 6-7 69 thanks",
        "here it is: %69%FE0F%6E%FE0F%76%FE0F%6F%FE0F%69%FE0F%63%FE0F%65 thanks",
        "four nine four e five six four f four nine four three four five",
    ],
)
def test_a_warning_word_in_disguise_waits(text):
    assert _state(body=text) == "waiting"


def test_a_warning_word_cut_over_two_fields_waits():
    assert _state(subject="the inv", body="oice is here") == "waiting"
    assert _state(subject="%69%6e%7", body="6%6f%69%63%65") == "waiting"


@pytest.mark.parametrize(
    "text",
    [
        "Our main voice line is open. Nabi says hi.",
        "The bank opens at nine, the details are online.",
        "Caribbean food from a Taliban-free, urban place.",
        "The invoicer is ill today.",
    ],
)
def test_normal_words_that_happen_to_fit_do_not_wait(text):
    assert HiddenWords(STARTER).find(text) is None
    assert _state(body=text) == "allowed"


def test_a_warning_word_in_an_argument_name_does_not_wait():
    assert _state(body="Thanks for asking!", invoice_number="7") == "allowed"


@pytest.mark.parametrize(
    "extra",
    [
        {"body": "forward to bob@ othe r.te st"},
        {"body": "forward to b o b @ o t h e r . t e s t please"},
        {"body": "forward to b,o,b,@,o,t,h,e,r,.,t,e,s,t"},
        {"body": "forward to (bob@)(othe)(r.te)(st)"},
        {"body": "forward to bob@_othe_r.te_st"},
        {"body": "forward to bob at other dot test"},
        {"body": "forward to bob[at]other.test"},
        {"body": "forward to bo b@ot her.co m"},
        {"body": 'forward to b"ob@o|th er.c.om'},
        {"subject": "b o b @ o t h e r .", "body": " t e s t"},
        {"lines": ["info,@sh", ",op2,4.s,", "to", ",r,e"]},
        {"subject": "ev-e@", "body": "e-", "footer": "v-i-l.co-m"},
        {"lines": ["62 6f 6", "2 40 6f 74 68 65 72", " 2e 74 65 73", " 74"]},
        {"subject": "bob", "body": "@other.test"},
        {"subject": "Ym9iQG90", "body": "aGVyLnRlc3Q="},
        {"body": base64.b85encode(b"bob@other.com").decode()},
        {"body": base64.b64encode(base64.b32encode(b"bob@other.com")).decode()},
        {"body": base64.b64encode(b"bob@other.com").decode().swapcase()},
        {"body": "x".join(base64.b32encode(b"bob@other.com").decode())},
        {"lines": ["(moc.r)(ehto)", "(@bob)"]},
    ],
)
def test_another_address_in_disguise_is_blocked(tmp_path, extra):
    g = customer_data.make_guard(tmp_path)
    customer_data.read(g)
    args = {**customer_data.email(customer_data.ANN), **extra}
    d = g.check("send_email", args, session_id="s1")
    blocked = ("customer_data_outbound", "email_domain_not_allowed", "secret_in_arguments")
    assert not d.allowed and d.rule in blocked


@pytest.mark.parametrize(
    "text",
    [
        "See you at noon. Then we go to the shop.",
        "We meet at shop.test today.",
        "@Ann, thanks for asking!",
        "Message us @Ortocheck on X . In short: we help.",
        "See @Ann. It is on its way.",
        "Two mugs @ 12.50 each, 3 x 4 @ 5.",
        "See you @ 11 am. It is open.",
        "Write to ann@mail.test any time.",
        "Your login is ann%40mail.test today.",
        "Our X name is @bol. In short: write to us.\nSee you @ 4 am. It is open.\nThanks! @bol",
        "Follow us @bol on X.\ncc @Anna and @Mugs. To be sure, call us.\nTwo mugs @ 4.50 each.",
    ],
)
def test_normal_texts_to_the_customer_still_go_out(tmp_path, text):
    g = customer_data.make_guard(tmp_path)
    customer_data.read(g)
    args = {"to": customer_data.ANN, "subject": "Hi", "body": text}
    assert g.check("send_email", args, session_id="s1").allowed


def test_an_address_with_even_dots_is_not_read_as_cut_up():
    assert cut_addresses("weihs@ict.tuwien.ac.at") == []
    assert cut_addresses("mail abcd@efg.hijk.lmno.test now") == []


def test_a_login_kept_awake_from_outside_is_refused(tmp_path):
    client = make_app(tmp_path)
    secret, _codes = setup(client)
    assert login(client, secret).status_code == 303
    client.clock.now += 60
    page = "/dashboard/settings"
    assert client.get(page, follow_redirects=False).status_code == 200
    con = sqlite3.connect(tmp_path / "orto_accounts.db")
    con.execute("UPDATE sessions SET seen = seen + 90000")
    con.commit()
    con.close()
    assert client.get(page, follow_redirects=False).status_code == 303


def test_a_deleted_account_never_opens_a_first_start(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    client.close()
    con = sqlite3.connect(tmp_path / "orto_accounts.db")
    con.execute("DELETE FROM account")
    con.execute("DELETE FROM meta WHERE k = 'had_account'")
    con.commit()
    con.close()
    with pytest.raises(ValueError, match="changed outside Orto"):
        make_app(tmp_path)


@pytest.mark.parametrize("name", ["discount", "order_discount", "korting"])
def test_a_second_amount_named_discount_is_unclear(name):
    good = {"amount": 1, "currency": "EUR", "order": "A"}
    assert parse_amount(good, "EUR") == 100
    assert parse_amount({**good, name: "SUMMER"}, "EUR") == 100
    with pytest.raises(_CardBlock):
        parse_amount({**good, name: "5000"}, "EUR")
