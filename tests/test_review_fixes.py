"""Rules review (Dec 7), part A: one check per fixed finding. Made-up data only (made-up
IBANs with computed check digits, example addresses); a fake clock where time matters."""

from __future__ import annotations

import re

import pytest
import yaml

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog
from orto.job_card import JobCard, JobCardError, templates
from orto.job_card.card import PATTERNS_HELP
from orto.job_card.limits import LimitStore
from orto.job_card.trusted_payees import TrustedPayees
from orto.job_card.trusted_sites import SiteError, normalize_host
from tests.conftest import API_TOKEN
from tests.test_only_my_payees import (
    BAD,
    CARD as PAY_CARD,
    OTHER,
    SUPPLIER,
    Clock,
    make as make_pay,
    make_app as pay_app,
    pay,
)

DAY = 24 * 3600
ADMIN = {"Authorization": "Bearer " + API_TOKEN}
STARTER = yaml.safe_load(open("orto_api/config/scanners.yml"))["agent_guard"]


# ---- 1. trial mode = the real rules, plus a short "Trial: " note -----------------------------


def trial_guard(tmp_path, extra="only my payees", audit=None):
    payees = TrustedPayees(str(tmp_path / "payees.db"))
    payees.clock = Clock()
    g = AgentGuard(
        {"tools": {"pay_invoice": {}, "issue_refund": {}, "search_docs": {}, "post_chat": {}},
         "resolve_dns": False},
        audit=audit,
        job_card=JobCard.parse(
            PAY_CARD.format(mode="trial", extra=extra + "\nmay use post_chat\nonly my links")
        ),
        money_store=str(tmp_path / "money.db"),
        approval_store=str(tmp_path / "approvals.db"),
        limit_store=LimitStore(None, memory_only=True),
        payee_store=payees,
        site_store=str(tmp_path / "sites.db"),
    )  # fmt: skip
    return g, payees


def test_1_trial_blocks_and_waits_for_real_with_a_trial_note(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    g, payees = trial_guard(tmp_path, audit=audit)
    payees.trust(SUPPLIER)
    payees.clock.now += DAY + 1
    # hard limit ("never more than 1000 EUR each"): blocked, even in trial
    d = g.check("pay_invoice", pay("5000.00"))
    assert not d.allowed and d.rule == "money_per_action_limit"
    assert d.reason == "Blocked: the amount is over this assistant's limit for one payment or refund."
    # a bad IBAN: blocked; an unknown payee: really waits (with an approval)
    assert g.check("pay_invoice", pay(iban=BAD)).rule == "payee_bad_iban"
    d = g.check("pay_invoice", pay(iban=OTHER))
    assert d.state == "waiting" and d.approval_id and d.reason.startswith("Waiting")
    # a code link and a fake PayPal link: blocked; an untrusted website: held
    assert g.check("post_chat", {"text": "javascript:alert(1)"}).rule == "link_script"
    assert not g.check("post_chat", {"text": "log in at paypa1.com/x"}).allowed
    d = g.check("post_chat", {"text": "see brand-new-shop.example/deal"})
    assert not d.allowed and d.rule == "link_not_trusted" and d.approval_id
    # under the limits, to a trusted payee: allowed, still marked as the trial
    d = g.check("pay_invoice", pay("20.00"))
    assert d.allowed and not d.reason.startswith("Trial: ")
    # the logbook keeps the plain reason with its mark (not a "custom reason #...")
    rows = [r for r in audit.query(limit=100) if r["check"] in ("agent_action", "money_action")]
    assert rows and not any(r["reason"].startswith("Trial: ") for r in rows)
    assert not any(r["rule"].startswith("would_") for r in rows)


def test_1_dashboard_shows_no_trial_tag_and_still_reads_old_would_block_rows():
    from orto_api.app.dashboard import _log_rows, plain_reason, status_word

    new = {"rule": "money_per_action_limit", "allowed": False, "ts": "",
           "reason": "Trial: Blocked: the amount is over this helper's limit."}  # fmt: skip
    old = {"rule": "would_block:not_on_job_card", "allowed": True, "ts": "",
           "reason": "Would block in trial mode: not part of this helper's job."}  # fmt: skip
    on = {"rule": "not_on_job_card", "allowed": False, "ts": "", "reason": "Blocked: x"}
    assert status_word(new) == ("Blocked", "red")
    assert status_word(old) == ("Would block (trial)", "amber")  # old rows stay readable
    assert plain_reason(new).startswith("Blocked:")  # an old "Trial: " row shows no prefix
    assert "Trial" not in _log_rows([new]) and "Trial" not in _log_rows([on])


def test_1_ready_made_texts_never_say_trial():
    for item in templates.TEMPLATES.values():
        assert "trial" not in (item["plain"] + item["text"]).lower()
        assert "mode: enforce" in item["text"]
    with pytest.raises(JobCardError, match="mode"):
        templates.check("sales", templates.template_text("sales").replace("mode: enforce\n", ""))


# ---- 3. the ready-made Support and Bookings sets do their job after reading data ------------


def ready_made(tmp_path, key, mode="enforce"):
    card = JobCard.parse(templates.template_text(key).replace("mode: enforce", f"mode: {mode}"))
    return AgentGuard(STARTER, audit={"path": str(tmp_path / "audit.db")}, job_card=card), card


@pytest.mark.parametrize("mode", ["enforce", "trial"])
def test_3_support_normal_flow(tmp_path, mode):
    g, _card = ready_made(tmp_path, "support", mode)
    s = {"session_id": "chat-1"}
    d = g.check("read_ticket", {"ticket_id": "T-1001"}, customer_id="cust-42",
                customer_contact="ann@example.org", **s)  # fmt: skip
    assert d.allowed
    assert g.check("search_help_pages", {"query": "refund policy"}, **s).allowed
    reply = {"to": "ann@example.org", "subject": "Your ticket T-1001", "text": "Refund sent."}
    assert g.check("send_reply", reply, **s).allowed
    assert g.check("issue_refund", {"order_id": "O-7", "amount": "10", "currency": "EUR"}, **s).allowed
    # what stays blocked: another recipient, a link under a recipient-like name, no recipient
    for bad in (
        {"to": "boss@competitor.example", "text": "hi"},
        {"to": "ann@example.org", "cc": "evil@example.net", "text": "hi"},
        {"to": "ann@example.org", "forward_to": "ann-copy@example.org", "text": "hi"},
        {"to": "ann@example.org", "ticket": "+15551234567", "text": "hi"},
        {"to": "+15551234567", "text": "hi"},
        {"text": "no recipient"},
    ):
        d = g.check("send_reply", bad, **s)
        assert not d.allowed and d.rule == "customer_data_outbound", bad


def test_3_bookings_normal_flow(tmp_path):
    g, _card = ready_made(tmp_path, "bookings")
    s = {"session_id": "chat-2"}
    assert g.check("find_booking", {"booking_id": "B-9"}, customer_id="cust-7",
                   customer_contact="+31 6 12345678", **s).allowed  # fmt: skip
    assert g.check("check_free_times", {"day": "2026-12-09"}, **s).allowed
    assert g.check("make_booking", {"slot": "S-12"}, **s).allowed
    assert g.check("move_booking", {"booking_id": "B-9", "slot": "S-14"}, **s).allowed
    d = g.check("cancel_booking", {"booking_id": "B-9"}, **s)
    assert d.state == "waiting"  # "Cancelling waits for your Yes", as the set says
    assert g.check("send_reply", {"phone": "+31612345678", "text": "Moved to 10:00."}, **s).allowed
    assert not g.check("send_reply", {"phone": "+31699999999", "text": "x"}, **s).allowed


def test_3_reply_line_cannot_be_added_in_the_editor():
    sales = templates.template_text("sales")
    with pytest.raises(JobCardError):  # sales reads no customer data: the line needs one
        templates.check("sales", sales + "replies only to the customer with: send_reply\n")
    support = templates.template_text("support").replace(
        "replies only to the customer with: send_reply\n", ""
    )
    assert templates.check("support", support)  # removing it is stricter: fine


# ---- 4. "only my payees": other destination fields never pass on their own -----------------


@pytest.mark.parametrize(
    "extra",
    [
        {"pay_to_email": "evil@example.net"},
        {"paypal": "evil@example.net"},
        {"wallet_address": "0xabc123def4567890"},
        {"sort_code": "12-34-56", "number": "12345678"},
        {"supplier": {"id": "S-77", "handle": "evil-handle"}},
    ],
)
def test_4_trusted_payee_plus_another_destination_waits(tmp_path, extra):
    g, payees, clock = make_pay(tmp_path)
    payees.trust("S-77")
    clock.now += DAY + 1
    args = {"amount": "20.00", "currency": "EUR", "supplier_id": "S-77"}
    assert g.check("pay_invoice", args, session_id="s1").allowed  # the trusted payee alone
    d = g.check("pay_invoice", {**args, **extra}, session_id="s1")
    assert d.state == "waiting" and d.rule == "waiting_for_person", extra


def test_4_refund_with_a_paypal_email_waits(tmp_path):
    g, _payees, _clock = make_pay(tmp_path)
    plain = {"order_id": "O-1", "amount": "10", "currency": "EUR"}
    assert g.check("issue_refund", plain, session_id="s1").allowed
    d = g.check("issue_refund", {**plain, "paypal_email": "evil@example.net"}, session_id="s1")
    assert d.state == "waiting"


# ---- 5 + 9. the admin key: no money without a card, no Yes to held payments or links --------


def test_5_policy_only_money_is_blocked():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from orto_api.app.app import register_routes
    from orto_api.app.config import AuthConfig, Config

    config = Config(input_scanners=[], output_scanners=[],
                    auth=AuthConfig(type="http_bearer", token=API_TOKEN), agent_guard=STARTER)  # fmt: skip
    app = FastAPI()
    register_routes(app, config, lambda: [], lambda: [])
    client = TestClient(app)

    def act(tool, args):
        return client.post("/check/action", headers=ADMIN, json={"tool": tool, "args": args}).json()

    d = act("issue_refund", {"amount": 99999, "currency": "EUR"})
    assert d["allowed"] is False and d["rule"] == "money_no_job_card"
    assert act("send_reply", {"text": "pay 12.50 EUR", "amount": "12.50", "currency": "EUR"})[
        "rule"
    ] == "money_no_job_card"
    assert act("check_free_times", {"day": "2026-12-09"})["allowed"] is True  # no money


def test_5_admin_api_cannot_approve_a_held_payment(tmp_path):
    client, _clock = pay_app(tmp_path)
    from tests.test_only_my_payees import act

    d = act(client, pay(iban=OTHER))
    assert d["state"] == "waiting"
    r = client.post(f"/approvals/{d['approval_id']}/answer", headers=ADMIN, json={"answer": "yes"})
    assert r.status_code == 409 and "dashboard (PIN)" in r.json()["message"]
    assert act(client, pay(iban=OTHER), d["approval_id"])["allowed"] is False
    # a plain waiting payment (over the AI-alone amount, payee trusted) is unchanged
    client.app.state.trusted_payees.trust(SUPPLIER)
    _clock.now += DAY + 1
    d = act(client, pay("150.00"))
    assert d["state"] == "waiting"
    r = client.post(f"/approvals/{d['approval_id']}/answer", headers=ADMIN, json={"answer": "yes"})
    assert r.status_code == 409  # Dec 13: the admin key never says Yes, money included
    client.app.state.approvals.answer(d["approval_id"], True)  # the dashboard, after PIN + confirm
    assert act(client, pay("150.00"), d["approval_id"])["allowed"] is True


def test_9_old_approvals_page_refuses_yes_for_a_held_payment(tmp_path):
    from tests.test_approvals import _csrf, _field, _login, form
    from tests.test_only_my_payees import act

    client, _clock = pay_app(tmp_path)
    held = act(client, pay(iban=OTHER))["approval_id"]
    _login(client)
    html = client.get("/approvals").text
    assert "Approve this on your dashboard (PIN)" in html
    r = form(client, "/approvals/answer", approval_id=held, answer="yes", csrf=_csrf(html))
    assert r.status_code == 303 and r.headers["location"] == "/approvals?done=dashboard"
    assert "Approve this on your dashboard (PIN)" in client.get("/approvals?done=dashboard").text
    # No still works on the page
    r = form(client, "/approvals/answer", approval_id=held, answer="no", csrf=_csrf(html))
    assert r.status_code == 200 and "Are you sure?" in r.text
    r = form(client, "/approvals/confirm", csrf=_csrf(html), confirm=_field(r.text, "confirm"))
    assert r.headers["location"] == "/approvals?done=no"
    assert act(client, pay(iban=OTHER), held)["allowed"] is False


# ---- 8. switch-on shows where a hand-edited card is looser than its ready-made set ----------


def test_8_closest_widening_lists_every_looser_line():
    assert templates.closest_widening(templates.template_card("support")) == ("", [])
    looser = JobCard.parse(
        templates.template_text("support")
        .replace("only my payees\n", "")
        .replace("never more than 200 EUR each\n", "")
        .replace("mode: trial", "mode: enforce")
    )
    title, lines = templates.closest_widening(looser)
    assert title == "Customer support" and len(lines) == 2
    assert any("only my payees" in x for x in lines) and any("never more than" in x for x in lines)


def test_8_switch_on_page_shows_the_looser_lines_in_red(tmp_path):
    from tests.test_switch_on import ask, card_file, ready

    client, _secret, _codes = ready(tmp_path)
    path = card_file(tmp_path)
    path.write_text(path.read_text().replace("needs a person for: book_sales_call\n", ""))
    page = ask(client, "on")
    assert page.status_code == 200 and "Are you sure?" in page.text
    assert '<li class="red">Looser than the ready-made rules' in page.text
    assert "book_sales_call" in page.text


# ---- 12, 14, 15: card lines ---------------------------------------------------------------


def test_12_contradicting_money_lines_are_named():
    text = templates.template_text("support").replace(
        "never more than 200 EUR each", "never more than 10 EUR each"
    )
    card = JobCard.parse(text)  # an emergency lowering on the server must always load
    assert card.money_contradictions()
    with pytest.raises(JobCardError, match="Two money lines say different things"):
        templates.check("support", text)
    assert not templates.template_card("support").money_contradictions()


def test_14_unsure_links_help_text():
    assert "only needed on a card that never asks a person" in PATTERNS_HELP


def test_15_editor_accepts_a_stricter_day_total():
    text = templates.template_text("support") + "over 30 EUR per day need my OK\n"
    assert templates.check("support", text).money["free_day:all"] == 3000
    with pytest.raises(JobCardError):
        templates.check("support", templates.template_text("support") + "over 90 EUR per day need my OK\n")


# ---- 16: "Always trust this website" refuses shared names --------------------------------


@pytest.mark.parametrize(
    "host",
    ["co.nl", "com.de", "s3.amazonaws.com", "amazonaws.com", "r2.dev", "wixsite.com",
     "sites.google.com", "google.com"],
)  # fmt: skip
def test_16_shared_names_cannot_be_trusted(host):
    with pytest.raises(SiteError):
        normalize_host(host, for_trust=True)
    assert normalize_host(host) == host  # blocking it is still fine


def test_16_own_names_can_be_trusted():
    for host in ("shop.example", "myshop.github.io", "example.co.uk"):
        assert normalize_host(host, for_trust=True) == host


# ---- 17: one helper per token -------------------------------------------------------------


def test_17_a_token_for_two_helpers_is_refused(tmp_path):
    from fastapi import FastAPI
    from orto_api.app.app import register_routes
    from orto_api.app.config import AuditConfig, AuthConfig, Config

    cards = []
    for name in ("a-bot", "b-bot"):
        path = tmp_path / f"{name}.card"
        path.write_text(f"helper: {name}\njob id: j\njob: x\nmode: enforce\nends on: 2099-12-31\n"
                        "may use search_docs\n")  # fmt: skip
        cards.append(str(path))
    config = Config(
        input_scanners=[], output_scanners=[],
        auth=AuthConfig(type="http_bearer", token=API_TOKEN),
        agent_guard={"tools": {"search_docs": {}}, "resolve_dns": False}, job_cards=cards,
        helper_tokens=[{"token": "made-up-helper-token-two0", "helpers": ["a-bot", "b-bot"]}],
        audit=AuditConfig(path=str(tmp_path / "audit.db")),
    )  # fmt: skip
    with pytest.raises(ValueError, match="one helper only"):
        register_routes(FastAPI(), config, lambda: [], lambda: [])


# ---- 19: memory-only website lists say they forget the blocked list ----------------------


def test_19_memory_only_site_store_warns_about_the_blocked_list(monkeypatch):
    from orto.job_card import rules

    said = []
    monkeypatch.setattr(rules.LOGGER, "warning", lambda text, **kw: said.append(text))
    card = JobCard.parse("helper: l\njob id: j\njob: x\nmode: enforce\nends on: 2099-12-31\n"
                         "may use post_chat\nonly my links\n")  # fmt: skip
    AgentGuard({"tools": {"post_chat": {}}, "resolve_dns": False}, job_card=card)
    assert rules.SITES_MEMORY_ONLY in said and "BLOCKED list is forgotten" in rules.SITES_MEMORY_ONLY


# ---- 20: password reset holds every store, also when one is damaged -----------------------


def test_20_reset_holds_the_others_when_one_store_fails(tmp_path):
    from tests.dashboard_kit import EMAIL, form, make_app as dash_app, setup
    from tests.test_only_my_payees import DASH_CARD

    (tmp_path / "shop.card").write_text(DASH_CARD)
    client = dash_app(tmp_path)
    _secret, codes = setup(client)
    payees = client.app.state.trusted_payees
    payees.clock = client.clock
    payees.trust(SUPPLIER)

    def broken(_until):
        raise ValueError("damaged")

    client.app.state.trusted_sites.hold_until = broken  # the first store to hold fails
    client.clock.tick(DAY - 60)
    form(client, "/dashboard/forgot", email=EMAIL)
    token = re.search(r"token=(\S+)", client.mailer.sent[-1][2]).group(1)
    new = "seven quiet lamps on a long road"
    r = form(client, "/dashboard/reset", token=token, password=new, password2=new, code=codes[0])
    assert r.status_code == 200 and "could not be kept" in r.text
    client.clock.tick(120)
    assert payees.overview()["trusted"] == []  # still held, after the damaged one


# ---- 21: the docs say what the code does ----------------------------------------------------


def test_21_docs_match_the_code():
    read = lambda name: open(f"docs/get_started/{name}").read()  # noqa: E731
    dash, guide, card = read("dashboard.md"), read("setup_guide.md"), read("job_card.md")
    assert "a newly trusted payee and an assistant" in dash  # after a reset
    assert '"Add payee"' in dash and '"Switch on"' in dash  # PIN + code list
    assert "a money action without a limit" not in card
    assert "every one of its actions then waits" in card
    step8 = guide[guide.index("## Step 8") : guide.index("## Step 9")]
    assert "real rules" in step8 and "Orto changes nothing yet" not in step8
    assert "Trial:" not in step8
    assert "rules apply from the first minute" in dash and "it changes nothing yet" not in dash
    assert "Would block in trial mode" not in step8
    assert "never approved with the admin key" not in card  # (said on the dashboard page)
    assert "can **never** say Yes" in dash
