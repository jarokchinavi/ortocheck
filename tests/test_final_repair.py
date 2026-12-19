"""Final repair round: (1) "only my links" decides links in message text even when the
policy url_hosts is empty (kind:http stays capped by url_hosts), (2) the money-limits page
works for assistants switched on from the dashboard, (3) trial-mode money and the day
total, (4) waiting times on the dashboard are rounded up. Made-up data, a fake clock; no
network, no email is sent."""

from orto_api.app.dashboard import _hours_left

from orto.agent_guard import AgentGuard
from orto.job_card import JobCard
from orto.job_card.limits import LimitStore
from orto.job_card.money import MoneyStore
from orto.job_card.trusted_sites import TrustedSites
from tests.dashboard_kit import FixedClock as Clock, form, login, page_csrf
from tests.test_switch_on import WAIT_SECONDS, add_card, ask, make, state, wait, yes

DAY = 24 * 3600

# ---- 1. links in message text: "only my links" decides, url_hosts caps web requests -------

LINK_BASE = {
    "tools": {
        "send_reply": {},  # plain: a link is only text in a message
        "send_email": {"kind": "email", "email_domains": ["example.com"]},
        "fetch_page": {"kind": "http", "url_hosts": ["shop.example.com"]},
    },
    "url_hosts": [],  # as in the starter config
    "resolve_dns": False,
}
LINK_CARD = """\
helper: reply-bot
job id: reply-2026
job: Sends short replies.
mode: enforce
ends on: 2099-12-31
may use send_reply
may use send_email
may send email to example.com
may use fetch_page
may open website shop.example.com
{extra}
"""


def link_guard(tmp_path, extra="only my links"):
    sites = TrustedSites(str(tmp_path / "sites.db"))
    clock = Clock()
    sites.clock = clock
    guard = AgentGuard(
        LINK_BASE,
        job_card=JobCard.parse(LINK_CARD.format(extra=extra)),
        approval_store=str(tmp_path / "approvals.db"),
        site_store=sites,
    )
    return guard, sites, clock


def reply(text):
    return {"message": text}


def test_only_my_links_decides_links_in_message_text_with_empty_url_hosts(tmp_path):
    g, sites, clock = link_guard(tmp_path)
    # not trusted: held, with both choices (not a plain url_not_allowed block)
    d = g.check("send_reply", reply("Our new page: https://partner.example/offer"), session_id="s")
    assert not d.allowed and d.rule == "link_not_trusted" and d.approval_id, d
    [item] = sites.held()
    assert item["choices"] == ["allow_once", "always_trust"]
    # the card's own website is trusted: passes
    assert g.check("send_reply", reply("See https://shop.example.com/orders/1")).allowed
    # trusted after the 24-hour wait: passes
    sites.trust("partner.example")
    clock.now += DAY + 60
    assert g.check("send_reply", reply("See https://partner.example/offer")).allowed
    # the same in an email body
    args = {"to": "ann@example.com", "body": "See https://partner.example/offer"}
    assert g.check("send_email", args).allowed
    # danger still wins, no choice
    for text in ("https://paypa1.com/reset", "https://bit.ly/abc",
                 "https://paypal.com@evil.example/login", "https://127.0.0.1/admin"):  # fmt: skip
        d = g.check("send_reply", reply(text), session_id="s")
        assert not d.allowed and d.approval_id is None, (text, d)


def test_url_hosts_stays_the_ceiling_for_web_requests_the_tool_makes(tmp_path):
    g, sites, clock = link_guard(tmp_path)
    sites.trust("partner.example")
    clock.now += DAY + 60
    d = g.check("fetch_page", {"url": "https://partner.example/offer"})  # trusted, not allowed
    assert not d.allowed and d.rule == "url_not_allowed" and d.approval_id is None
    assert g.check("fetch_page", {"url": "https://shop.example.com/a"}).allowed


def test_without_the_line_or_without_a_card_url_hosts_applies_to_every_link(tmp_path):
    g, _sites, _clock = link_guard(tmp_path, extra="")
    d = g.check("send_reply", reply("https://partner.example/offer"))
    assert not d.allowed and d.rule == "url_not_allowed" and d.approval_id is None
    d = AgentGuard(LINK_BASE).check("send_reply", reply("https://partner.example/offer"))
    assert not d.allowed and d.rule == "url_not_allowed"


def test_starter_config_explains_url_hosts():
    import os

    path = os.path.join(os.path.dirname(__file__), "..", "orto_api", "config", "scanners.yml")
    text = open(path, encoding="utf-8").read()
    assert "hard ceiling" in text and "only my links" in text


# ---- 2. money page for assistants switched on from the dashboard ---------------------------

SUPPORT = "support-assistant"
MONEY = f"/dashboard/assistants/{SUPPORT}/money"
SUPPORT_POLICY = {
    "tools": {
        "search_docs": {},
        "issue_refund": {},
        "close_account": {},
        "search_help_pages": {},
        "read_ticket": {},
        "send_reply": {},
    },
    "resolve_dns": False,
}


def support_active(tmp_path, monkeypatch):
    import tests.test_switch_on as kit
    from tests.test_phone_login import set_pin

    monkeypatch.setattr(kit, "POLICY", SUPPORT_POLICY)
    client = make(tmp_path)
    from tests.dashboard_kit import setup

    secret, _codes = setup(client)
    client.secret = secret
    assert set_pin(client, secret, remember=False).status_code == 303
    add_card(client, "support")
    r = yes(client, ask(client, "on", SUPPORT), secret)
    assert r.headers["location"].endswith("done=switch_wait")
    wait(client)
    assert state(client, SUPPORT) == "active"
    return client, secret


def save(client, secret, **boxes):
    page = form(client, MONEY, csrf=page_csrf(client, MONEY), currency="EUR", **boxes)
    if page.status_code != 200:
        return page
    # review finding 18 (Owner, Dec 7): lowering = PIN + "Are you sure?"; raising = PIN + code
    assert 'name="pin"' in page.text
    assert ('name="code"' in page.text) == ("waits 24 hours" in page.text)
    return yes(client, page, secret)


def free_each(client):
    html = client.get(MONEY).text
    marker = 'name="free_each:refund" type="text" autocomplete="off" value="'
    return html[html.index(marker) + len(marker) :].split('"', 1)[0]


def test_money_page_works_for_a_dashboard_assistant(tmp_path, monkeypatch):
    client, secret = support_active(tmp_path, monkeypatch)
    page = client.get("/dashboard/assistants").text
    assert MONEY in page and "Money limits" in page
    assert client.get(MONEY, follow_redirects=False).status_code == 200
    assert free_each(client) == "20.00"  # the job card's limit
    # lower: applies at once
    assert save(client, secret, **{"free_each:refund": "10"}).headers["location"].endswith("saved")
    assert free_each(client) == "10.00"
    # raise: waits 24 hours (rounded up on the page)
    assert save(client, secret, **{"free_each:refund": "15"}).headers["location"].endswith("saved")
    html = client.get(MONEY).text
    assert "active in 24 hours" in html and free_each(client) == "10.00"
    # the job card is the ceiling
    r = save(client, secret, **{"free_each:refund": "25"})
    assert r.headers["location"].endswith("overcard")
    # one shared limit store, the same one the config's cards use
    guard = client.app.state.switched_on.guard_for_helper(SUPPORT)
    stores = client.app.state.limit_stores()
    assert len(stores) == 1 and guard._card_rules.limits is stores[0]
    assert any(p["helper_id"] == SUPPORT for p in stores[0].pending())
    wait(client, DAY + 60)
    assert free_each(client) == "15.00"


def test_money_page_works_while_paused_and_not_when_off(tmp_path, monkeypatch):
    client, secret = support_active(tmp_path, monkeypatch)
    assert yes(client, ask(client, "pause", SUPPORT), secret).status_code == 303
    assert state(client, SUPPORT) == "paused"
    assert client.get(MONEY, follow_redirects=False).status_code == 200
    assert MONEY in client.get("/dashboard/assistants").text
    assert yes(client, ask(client, "off", SUPPORT), secret).status_code == 303
    r = client.get(MONEY, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/dashboard/assistants")
    assert MONEY not in client.get("/dashboard/assistants").text


def test_no_money_page_for_a_card_without_money(tmp_path):
    from tests.dashboard_kit import setup
    from tests.test_phone_login import set_pin

    client = make(tmp_path)
    secret, _ = setup(client)
    client.secret = secret
    assert set_pin(client, secret, remember=False).status_code == 303
    add_card(client)  # the sales card: moves no money
    yes(client, ask(client, "on"), secret)
    wait(client)
    assert "/sales-assistant/money" not in client.get("/dashboard/assistants").text


# ---- 3. trial-mode money and the day total ----------------------------------------------------

MONEY_CARD = """\
helper: refund-bot
job id: refund-2026
job: Gives refunds.
mode: {mode}
ends on: 2099-12-31
may refund with issue_refund
may refund without asking up to 200 EUR each, 100 EUR per day
never more than 500 EUR each
"""


def test_trial_money_counts_toward_the_day_because_the_action_ran(tmp_path):
    """Trial mode applies the real rules (Owner, Dec 7): money it lets go counts toward the
    day, so switching to enforce the same day cannot double the daily cap."""
    money = MoneyStore(str(tmp_path / "money.db"))
    limits = LimitStore(str(tmp_path / "limits.db"))
    policy = {"tools": {"issue_refund": {}}, "resolve_dns": False}
    trial = AgentGuard(
        policy, job_card=JobCard.parse(MONEY_CARD.format(mode="trial")),
        money_store=money.path, limit_store=limits,
    )  # fmt: skip
    d = trial.check("issue_refund", {"amount": "90", "currency": "EUR"})
    assert d.allowed and not d.reason.startswith("Trial: ")  # under the AI-alone amounts: it ran
    assert MoneyStore(money.path).total("refund-bot", "EUR") == 9000
    d = trial.check("issue_refund", {"amount": "150", "currency": "EUR"})
    assert not d.allowed  # over the AI-alone amount: waits (or blocked), never "would"
    enforce = AgentGuard(
        policy, job_card=JobCard.parse(MONEY_CARD.format(mode="enforce")),
        money_store=money.path, limit_store=limits, approval_store=str(tmp_path / "a.db"),
    )  # fmt: skip
    d = enforce.check("issue_refund", {"amount": "20", "currency": "EUR"})
    assert not d.allowed and d.state == "waiting"  # 90 already went out today


# ---- 4. waiting times are rounded up ----------------------------------------------------------


def test_hours_left_rounds_up():
    assert _hours_left(DAY) == "active in 24 hours"
    assert _hours_left(DAY - 1) == "active in 24 hours"
    assert _hours_left(DAY - 3599) == "active in 24 hours"
    assert _hours_left(DAY - 3600) == "active in 23 hours"
    assert _hours_left(3600) == "active in 1 hour"
    assert _hours_left(3599) == "active in 1 hour"
    assert _hours_left(61) == "active in 2 minutes"
    assert _hours_left(5) == "active in 1 minute"
    assert _hours_left(0) == "active in 1 minute"


def test_switch_on_wait_shows_24_hours_right_after(tmp_path):
    from tests.dashboard_kit import setup
    from tests.test_phone_login import set_pin

    client = make(tmp_path)
    secret, _ = setup(client)
    assert set_pin(client, secret, remember=False).status_code == 303
    add_card(client)
    yes(client, ask(client, "on"), secret)
    client.clock.tick(90)  # a little time passes before the page is seen
    assert "Waiting: active in 24 hours" in client.get("/dashboard/assistants").text
    client.clock.tick(WAIT_SECONDS - 3600 - 90)
    assert login(client, secret).status_code == 303  # a login lasts 8 hours
    client.clock.now -= 31  # (login moved the clock one code window)
    assert "Waiting: active in 1 hour" in client.get("/dashboard/assistants").text
