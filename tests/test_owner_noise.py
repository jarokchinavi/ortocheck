"""Dec 12 noise and owner flow: warning words only for outgoing actions, a repeated ask
reuses one item, "over the limit" note before a Yes, No on held links, websites from the
rules file, Home labels, duplicate id, quiet console log, retry line. Made-up data only."""

import re
from pathlib import Path

from tests.dashboard_kit import ME, csrf, form, login, make_app, setup
from tests.test_links_dashboard import act, sites, start, waiting
from tests.test_sensitive_warning import CUSTOMER, guard, send

ROOT = Path(__file__).resolve().parent.parent


# ---- 3: warning words only where something goes out -----------------------------------------


def test_invoice_in_a_docs_search_does_not_wait(tmp_path):
    g, _r, _c = guard(tmp_path)
    d = g.check("search_docs", {"query": "VAT number company invoice"}, session_id="s1")
    assert d.allowed and d.state != "waiting"


def test_invoice_in_an_email_to_the_customer_waits_for_the_owner(tmp_path):
    g, _r, _c = guard(tmp_path)
    d = send(g, text="Your invoice 123 is attached")
    assert d.state == "waiting" and d.rule == "waiting_for_person"
    assert send(g, text="Thanks for asking").allowed  # no invoice word: goes out


def test_email_outside_the_allow_list_stays_a_hard_block(tmp_path):
    # the server's email allow-list is a hard rule; the warning word is not what blocks it
    g, _r, _c = guard(tmp_path)
    d = g.check("send_email", {"to": "x@elsewhere.test", "body": "hi"}, session_id="s1",
                customer_contact=CUSTOMER)  # fmt: skip
    assert d.state == "blocked" and d.rule == "email_domain_not_allowed"


# ---- 4: the same ask repeated reuses the one waiting item ------------------------------------


def test_identical_refund_ask_reuses_the_waiting_item(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    ids = set()
    for _ in range(3):
        body = {"tool": "issue_refund", "helper_id": "shop-bot", "session_id": "s1",
                "args": {"amount": 60, "currency": "EUR", "order_id": "A1"}}  # fmt: skip
        d = client.post("/check/action", json=body, headers=ME).json()
        ids.add(d["approval_id"])
    assert d["state"] == "waiting" and len(ids) == 1
    assert len(client.app.state.approvals.pending()) == 1


# ---- 5: the card says a Yes will not let it through -----------------------------------------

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


def _refund(client, amount, order):
    body = {"tool": "issue_refund", "helper_id": "shop-bot", "session_id": "s1",
            "args": {"amount": amount, "currency": "EUR", "order_id": order}}  # fmt: skip
    return client.post("/check/action", json=body, headers=ME).json()


def test_over_the_daily_limit_is_said_before_the_yes(tmp_path):
    (tmp_path / "shop.card").write_text(LIMIT_CARD)
    client = make_app(tmp_path)
    secret, _ = setup(client)
    assert login(client, secret).status_code == 303
    client.app.state.approvals.clock = client.clock
    first = _refund(client, 60, "A1")  # waits (over the 10 EUR free amount)
    second = _refund(client, 50, "A2")  # also waits: each alone fits under 100 per day
    assert first["state"] == second["state"] == "waiting"
    page = client.get("/dashboard/waiting").text
    assert "Over the daily limit" not in page  # a Yes would still work
    client.app.state.approvals.answer(first["approval_id"], True)
    body = {"tool": "issue_refund", "helper_id": "shop-bot", "session_id": "s1",
            "approval_id": first["approval_id"],
            "args": {"amount": 60, "currency": "EUR", "order_id": "A1"}}  # fmt: skip
    assert client.post("/check/action", json=body, headers=ME).json()["allowed"] is True
    # the day total is now 60: the second item (50) cannot be let through any more
    for url in ("/dashboard/waiting", "/dashboard"):
        text = client.get(url).text
        assert "Over the daily limit: a Yes will not let this through" in text
    assert client.get("/dashboard/waiting").text.count("Over the daily limit") == 1
    # and it is true: a Yes then does not let it through
    aid = second["approval_id"]
    client.app.state.approvals.answer(aid, True)
    body["approval_id"], body["args"] = aid, {"amount": 50, "currency": "EUR", "order_id": "A2"}
    assert client.post("/check/action", json=body, headers=ME).json()["allowed"] is False


# ---- 6: a held link has a No button ------------------------------------------------------------


def test_held_link_card_has_a_no_button_that_blocks(tmp_path):
    client = start(tmp_path)
    aid = act(client, "See brand-new-shop.com/sale")["approval_id"]
    page = waiting(client)
    assert "No, block" in page and "Allow this once" in page
    r = form(client, "/dashboard/waiting/answer", csrf=csrf(page), approval_id=aid, answer="no")
    assert r.status_code == 200 and "No, block" in r.text  # "Are you sure?"
    assert client.app.state.approvals.pending()[0]["approval_id"] == aid


# ---- 7: websites from the rules file --------------------------------------------------------

FILE_CARD = """\
helper: shop-bot
job id: shop-2026
job: Answers questions.
mode: enforce
ends on: 2099-12-31
may use search_docs
only my links
may open website dhl.com
"""


def test_websites_page_lists_rules_file_sites(tmp_path):
    (tmp_path / "shop.card").write_text(FILE_CARD)
    policy = {"tools": {"search_docs": {}}, "url_hosts": ["dhl.com"], "resolve_dns": False}
    client = make_app(tmp_path, policy=policy)
    secret, _ = setup(client)
    assert login(client, secret).status_code == 303
    page = client.get("/dashboard/websites").text
    assert "dhl.com" in page and "From the rules file" in page
    first = page.split("Add a trusted website")[0]
    assert "None." not in first


def test_websites_page_without_any_says_none(tmp_path):
    client = start(tmp_path)
    page = client.get("/dashboard/websites").text
    assert "None." in page.split("Add a trusted website")[0]
    assert "From the rules file" not in page


# ---- 8: Home label and website-trust requests -----------------------------------------------


def test_home_says_waiting_now_and_site_requests_are_not_blocked(tmp_path):
    client = start(tmp_path)
    sites(client).trust("one-more.example")  # a request: logbook row "Blocked: asked to trust"
    rows = client.app.state.audit.query(False, None, None, None, 50)
    assert any(r.get("check") == "trusted_sites" for r in rows), rows  # the row exists
    home = client.get("/dashboard").text
    assert "Waiting now: 0" in home and "needed you" not in home
    assert "0 blocked" in home


# ---- 9: no duplicate ids ---------------------------------------------------------------------


def test_websites_page_has_no_duplicate_ids(tmp_path):
    client = start(tmp_path)
    page = client.get("/dashboard/websites").text
    ids = re.findall(r'\bid="([^"]+)"', page)
    assert len(ids) == len(set(ids)), [i for i in ids if ids.count(i) > 1]
    assert "f_host" not in ids


# ---- 10: console tracing is off by default ---------------------------------------------------


def test_tracing_is_off_by_default():
    from orto_api.app.config import TracingConfig
    from orto_api.app import otel

    assert TracingConfig().exporter == "none"
    before = otel.trace.get_tracer_provider()
    otel._configure_tracing(TracingConfig(), otel.Resource(attributes={}))
    assert otel.trace.get_tracer_provider() is before
    text = (ROOT / "orto_api/config/scanners.yml").read_text()
    assert "${TRACING_EXPORTER:none}" in text and "TRACING_EXPORTER:console" not in text


# ---- 11: the retry line --------------------------------------------------------------------


def test_retry_line_in_help_and_guides(tmp_path):
    client = start(tmp_path)
    assert "approval id" in client.get("/dashboard/help").text
    for name in ("docs/get_started/link_check.md", "docs/get_started/ask_a_person.md",
                 "_swarm/beta-guide.md"):  # fmt: skip
        assert "approval" in (ROOT / name).read_text()
