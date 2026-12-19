"""The Products tab: one place to switch each product on or off (Owner, Dec 11). Made-up data
only, a fake clock. ON works at once; OFF needs PIN/password + code and waits 24 hours, except
Trusted recipients (OFF makes Orto stricter: PIN + code, then at once)."""

from __future__ import annotations

import sqlite3

import pytest

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog
from orto.job_card import JobCard
from orto.job_card.approvals import ApprovalStore
from orto.job_card.check_switches import IMMEDIATE_OFF, OPTIONAL, CheckSwitches, SwitchError
from orto.job_card.trusted_recipients import TrustedRecipients
from orto_api.app import dashboard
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
)

DAY = 24 * 3600
CARD_NO = "4111 1111 1111 1111"
CUSTOMER = "ann@customer.test"
PARTNER = "bob@partner.test"
POLICY = {
    "tools": {
        "send_email": {"kind": "email", "email_domains": ["customer.test", "partner.test"]},
        "search_docs": {},
    },
    "resolve_dns": False,
}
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
replies only to the customer
"""


# ---- the guard reads the switches at decision time ---------------------------------------------


def guard(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    clock = Clock()
    sw = CheckSwitches(str(tmp_path / "sw.db"), audit=audit)
    sw.clock = clock
    rec = TrustedRecipients(str(tmp_path / "rec.db"), audit=audit)
    rec.clock = clock
    g = AgentGuard(
        POLICY, audit=audit, job_card=JobCard.parse(CARD),
        approval_store=ApprovalStore(None, audit=audit), recipient_store=rec, switch_store=sw,
    )  # fmt: skip
    return g, sw, rec, clock


def send(g, to=CUSTOMER, text="Thanks!"):
    return g.check("send_email", {"to": to, "body": text}, session_id="s1",
                   customer_contact=CUSTOMER)  # fmt: skip


def test_four_products_can_be_switched_and_recipients_is_the_only_immediate_one():
    assert list(OPTIONAL) == ["links", "sensitive", "words", "recipients"]
    assert IMMEDIATE_OFF == {"recipients"}


def test_warning_words_off_after_24_hours_the_words_do_not_warn(tmp_path):
    g, sw, _rec, clock = guard(tmp_path)
    assert send(g, text="Please pay the invoice").state == "waiting"
    sw.request_off("words")
    assert send(g, text="Please pay the invoice").state == "waiting"  # still waiting out 24 h
    clock.now += DAY + 1
    assert send(g, text="Please pay the invoice").allowed  # no warning, no restart
    assert send(g, text=f"card {CARD_NO}").state == "waiting"  # card numbers still warn
    sw.turn_on("words")  # ON at once
    assert send(g, text="Please pay the invoice").state == "waiting"


def test_sensitive_off_still_follows_the_existing_switch(tmp_path):
    g, sw, _rec, clock = guard(tmp_path)
    sw.request_off("sensitive")
    clock.now += DAY + 1
    assert send(g, text=f"card {CARD_NO}").allowed
    assert send(g, text="the invoice").allowed  # the words are not checked either


def test_trusted_recipients_off_at_once_ignores_the_list(tmp_path):
    g, sw, rec, clock = guard(tmp_path)
    rec.trust(PARTNER)
    clock.now += DAY + 1
    assert send(g, to=PARTNER).allowed
    sw.switch_off_now("recipients")
    assert send(g, to=PARTNER).state == "waiting"  # as if the list were empty
    assert send(g).allowed  # the customer's own address still goes out
    sw.turn_on("recipients")
    assert send(g, to=PARTNER).allowed  # the list is back, nothing was lost


def test_recipients_cannot_wait_and_the_others_cannot_switch_off_at_once(tmp_path):
    _g, sw, _rec, _clock = guard(tmp_path)
    with pytest.raises(SwitchError):
        sw.request_off("recipients")
    for name in ("links", "sensitive", "words", "secrets", "", None):
        with pytest.raises(SwitchError):
            sw.switch_off_now(name)
    sw.switch_off_now("recipients")
    with pytest.raises(SwitchError):
        sw.switch_off_now("recipients")


@pytest.mark.parametrize("how", ["state", "deleted", "changed"])
def test_damaged_store_keeps_every_product_on(tmp_path, how):
    g, sw, rec, clock = guard(tmp_path)
    rec.trust(PARTNER)
    sw.request_off("words")
    sw.switch_off_now("recipients")
    clock.now += DAY + 1
    assert send(g, text="the invoice").allowed and send(g, to=PARTNER).state == "waiting"
    with sqlite3.connect(str(tmp_path / "sw.db")) as db:
        if how == "state":
            db.execute("DELETE FROM meta WHERE k = 'state'")
        elif how == "deleted":
            db.execute("DELETE FROM switches")
        else:
            db.execute("UPDATE switches SET state = 'off', off_at = 5")
    with pytest.raises(ValueError):
        sw.is_off("words")
    assert send(g, text="the invoice").state == "waiting"  # Warning words stay ON
    assert send(g, to=PARTNER).state == "waiting"  # Trusted recipients count as OFF (stricter)


def test_logbook_lines_for_every_step(tmp_path):
    _g, sw, _rec, clock = guard(tmp_path)
    sw.request_off("words")
    sw.cancel("words")
    sw.request_off("words")
    clock.now += DAY + 1
    sw.is_off("words")
    sw.turn_on("words")
    sw.switch_off_now("recipients")
    sw.turn_on("recipients")
    rules = [r["rule"] for r in sw.audit.query(limit=50)]
    for rule in ("check_off_requested", "check_off_cancelled", "check_off_applied",
                 "check_switched_on", "check_off_now"):
        assert rule in rules, rule


# ---- the dashboard -------------------------------------------------------------------------------


def start(tmp_path):
    (tmp_path / "shop.card").write_text(CARD)
    client = make_app(tmp_path, policy=POLICY)
    secret, _codes = setup(client)
    assert login(client, secret).status_code == 303
    client.app.state.check_switches.clock = client.clock
    client.app.state.trusted_recipients.clock = client.clock
    client.secret = secret
    return client


def creds(client):
    client.clock.tick()
    return {"password": PASSWORD, "code": code_now(client, client.secret)}


def products(client):
    return client.get("/dashboard/products")


def ask(client, path, name):
    return form(client, f"/dashboard/products/{path}", csrf=csrf(products(client).text), check=name)


def confirm(client, r, with_creds=True):
    extra = creds(client) if with_creds else {}
    return form(client, "/dashboard/confirm", csrf=csrf(products(client).text),
                confirm=field(r.text, "confirm"), **extra)  # fmt: skip


def act(client, to=CUSTOMER, text="Thanks!"):
    body = {"tool": "send_email", "helper_id": "shop-bot", "session_id": "s1",
            "customer_contact": CUSTOMER, "args": {"to": to, "body": text}}  # fmt: skip
    return client.post("/check/action", headers=ME, json=body).json()


def test_page_sections_menu_and_old_card_is_gone(tmp_path):
    client = start(tmp_path)
    keys = [k for k, _t, _h in dashboard.MENU]
    assert keys.index("products") == keys.index("assistants") + 1
    page = products(client).text
    assert "/dashboard/products" in client.get("/dashboard/").text
    always, can, soon = (page.index(x) for x in
                         ("<h3>Always on</h3>", "<h3>Products you can switch</h3>", "<h3>Coming soon</h3>"))
    assert always < can < soon
    for name in ("Allowed actions list", "Secrets block", "Money limits", "Assistant rules", "Logbook"):
        assert name in page[always:can]
    for title in ("Link check", "Sensitive-data warning", "Warning words", "Trusted recipients"):
        assert title in page[can:soon]
    assert "card number, a bank account number (IBAN) or an ID number" in page
    assert page.count('action="/dashboard/products/off"') == 4
    assert "<script" not in page and "style=" not in page
    old = client.get("/dashboard/assistants").text
    assert "<h2>Checks</h2>" not in old and "Message checks" not in old and old.count("Coming soon</span>") == 1  # only the menu
    assert "Choose which products are on" in old and 'href="/dashboard/products"' in old


def test_coming_soon_rows_are_name_and_tag_only(tmp_path):
    client = start(tmp_path)
    assert dashboard.COMING_SOON_CHECKS == ("Message checks",)
    assert "Orto MCP plug" in dashboard.COMING_SOON_LATER
    page = products(client).text
    soon = page[page.index("<h3>Coming soon</h3>"):]
    assert "Message checks" in soon and "Suppliers" in soon and soon.count("Coming soon</span>") == 2
    for hidden in ("Orto MCP plug", "Prompt injection", "Toxicity", "Release"):
        assert hidden not in page
    assert "<button" not in soon and "<form" not in soon and "muted" not in soon
    assert "<p" not in soon.split("</section>")[0].replace("<p class", "<x")


@pytest.mark.parametrize("name", ["websites", "payees", "Trusted websites", "Trusted payees",
                                  "secrets", "Orto MCP plug", "PromptInjection", "", "all"])
def test_crafted_posts_for_other_names_are_refused(tmp_path, name):
    client = start(tmp_path)
    store = client.app.state.check_switches
    for path in ("off", "on", "cancel"):
        r = ask(client, path, name)
        assert "check_nothing" in r.headers["location"] and "Are you sure?" not in r.text
    assert not any(i["off"] or i["seconds_left"] for i in store.overview())


def test_trusted_websites_and_payees_stay_normal_menu_pages(tmp_path):
    client = start(tmp_path)
    home = client.get("/dashboard/").text
    assert "/dashboard/websites" in home and "/dashboard/payees" in home
    assert "websites" not in dashboard.MENU_PRODUCTS and "payees" not in dashboard.MENU_PRODUCTS


@pytest.mark.parametrize("name", ["links", "sensitive", "words"])
def test_off_needs_confirmation_then_waits_24_hours(tmp_path, name):
    client = start(tmp_path)
    store = client.app.state.check_switches
    r = ask(client, "off", name)
    assert "Are you sure?" in r.text and 'name="code"' in r.text and 'name="password"' in r.text
    assert store.waiting() == []
    r2 = confirm(client, r, with_creds=False)  # nothing typed: refused
    assert store.waiting() == [] and "check_wait" not in r2.headers.get("location", "")
    r = ask(client, "off", name)
    r = confirm(client, r)
    assert "check_wait" in r.headers["location"]
    assert store.waiting() == [name] and not store.is_off(name)
    page = products(client).text
    assert "Off in 24 hours" in page and "/dashboard/products/cancel" in page
    client.clock.tick(DAY + 1)
    assert store.is_off(name)
    login(client, client.secret)
    r = ask(client, "on", name)  # ON at once, nothing typed
    assert "check_on" in r.headers["location"] and not store.is_off(name)


def test_recipients_off_needs_pin_and_code_but_works_at_once(tmp_path):
    client = start(tmp_path)
    store = client.app.state.check_switches
    rec = client.app.state.trusted_recipients
    rec.trust(PARTNER)
    client.clock.tick(DAY + 1)
    login(client, client.secret)
    assert act(client, to=PARTNER)["allowed"] is True
    r = ask(client, "off", "recipients")
    assert "Are you sure?" in r.text and 'name="code"' in r.text
    assert "at once" in r.text
    r2 = confirm(client, r, with_creds=False)
    assert not store.is_off("recipients")  # no code, no change
    r = ask(client, "off", "recipients")
    r = confirm(client, r)
    assert "check_off_now" in r.headers["location"]
    assert store.is_off("recipients") and store.waiting() == []
    assert act(client, to=PARTNER)["state"] == "waiting"  # the list is ignored at once
    r = ask(client, "on", "recipients")  # back ON at once, no code
    assert "check_on" in r.headers["location"] and not store.is_off("recipients")
    assert act(client, to=PARTNER)["allowed"] is True
    assert r2 is not None


def test_cancel_a_waiting_switch_off(tmp_path):
    client = start(tmp_path)
    store = client.app.state.check_switches
    store.request_off("words")
    r = ask(client, "cancel", "words")
    assert "check_cancelled" in r.headers["location"] and store.waiting() == []


def test_off_product_leaves_the_menu_and_its_page_says_so(tmp_path):
    client = start(tmp_path)
    store = client.app.state.check_switches
    home = client.get("/dashboard/").text
    assert "/dashboard/words" in home and "/dashboard/recipients" in home
    store.request_off("words")  # waiting: still in the menu
    assert "/dashboard/words" in client.get("/dashboard/").text
    client.clock.tick(DAY + 1)
    login(client, client.secret)
    store.switch_off_now("recipients")
    for url in ("/dashboard/", "/dashboard/products", "/dashboard/logbook"):
        page = client.get(url).text
        assert 'href="/dashboard/words"' not in page and 'href="/dashboard/recipients"' not in page
        assert 'href="/dashboard/websites"' in page and 'href="/dashboard/payees"' in page
    for url in ("/dashboard/words", "/dashboard/recipients"):
        page = client.get(url).text
        assert "This product is switched off. Switch it on in" in page
        assert 'href="/dashboard/products"' in page
        assert "Add this word" not in page and "Trust this address" not in page
    store.turn_on("words")
    assert 'href="/dashboard/words"' in client.get("/dashboard/").text


def test_waiting_page_hides_always_trust_while_recipients_is_off(tmp_path):
    client = start(tmp_path)
    store = client.app.state.check_switches
    d = act(client, to="carl@partner.test")
    assert d["state"] == "waiting"
    page = client.get("/dashboard/waiting").text
    assert "Always trust this address" in page
    store.switch_off_now("recipients")
    page = client.get("/dashboard/waiting").text
    assert "Always trust this address" not in page
    r = form(client, "/dashboard/waiting/recipient", csrf=csrf(page), approval_id=d["approval_id"])
    assert "Are you sure?" not in r.text
    # a waiting (not yet applied) switch-off keeps it visible
    store.turn_on("recipients")
    assert "Always trust this address" in client.get("/dashboard/waiting").text


def test_damaged_store_page_notice_and_everything_stays_on(tmp_path):
    client = start(tmp_path)
    store = client.app.state.check_switches
    store.request_off("words")
    with sqlite3.connect(str(tmp_path / "orto_check_switches.db")) as db:
        db.execute("UPDATE switches SET off_at = 0")
    page = products(client).text
    assert "Trusted recipients counts as off" in page and 'action="/dashboard/products/off"' not in page
    assert 'href="/dashboard/words"' in client.get("/dashboard/").text
    assert "check_nothing" in ask(client, "off", "words").headers["location"]


def test_assistant_and_admin_key_cannot_change_a_switch(tmp_path):
    client = start(tmp_path)
    store = client.app.state.check_switches
    from fastapi.testclient import TestClient

    other = TestClient(client.app, base_url="http://testserver", client=("10.0.0.9", 50000))
    for headers in (ADMIN, ME, {}):
        for path in ("on", "off", "cancel"):
            for name in ("words", "recipients"):
                r = other.post(
                    f"/dashboard/products/{path}", content=f"check={name}",
                    headers={**headers, "Content-Type": "application/x-www-form-urlencoded",
                             "Sec-Fetch-Site": "same-origin"},
                    follow_redirects=False,
                )
                assert "check_" not in r.headers.get("location", "")
    for url in ("/products", "/switches", "/api/products", "/check_switches", "/checks/off"):
        for headers in (ADMIN, ME):
            assert client.post(url, headers=headers, json={"check": "words"}).status_code in (404, 405)
    assert not any(i["off"] or i["seconds_left"] for i in store.overview())
    paths = {getattr(r, "path", "") for r in client.app.routes}
    assert all(p.startswith("/dashboard") for p in paths if "/products" in p)


def test_logbook_page_has_the_lines_without_a_secret(tmp_path):
    client = start(tmp_path)
    r = confirm(client, ask(client, "off", "words"))
    assert "check_wait" in r.headers["location"]
    r = confirm(client, ask(client, "off", "recipients"))
    text = client.get("/dashboard/logbook").text
    assert "switch a product off" in text and "stricter" in text
    assert PASSWORD not in text


# ---- Dec 11 tester round ---------------------------------------------------------------------


def test_damaged_products_file_makes_recipients_stricter_not_looser(tmp_path):
    g, sw, rec, clock = guard(tmp_path)
    rec.add_pending = None
    sw.switch_off_now("recipients")
    with sqlite3.connect(str(tmp_path / "sw.db")) as db:
        db.execute("UPDATE switches SET state = 'on'")  # the owner's OFF is flipped by hand
    assert send(g, to=PARTNER).state == "waiting"  # recipients behave as OFF: nothing trusted
    assert send(g).allowed  # the customer still gets the reply
    assert send(g, text="the invoice").state == "waiting"  # Warning words stay ON


def test_damaged_recipients_file_the_pages_say_so_and_nothing_is_trusted(tmp_path):
    client = start(tmp_path)
    with sqlite3.connect(str(tmp_path / "orto_trusted_recipients.db")) as db:
        db.execute("UPDATE meta SET v = 'x:y' WHERE k = 'state'")
    for url in ("/dashboard/recipients", "/dashboard/products"):
        page = client.get(url).text
        assert "damaged" in page and "reset-store recipients" in page, url
        assert "waits for your Yes" in page
    assert act(client, to=PARTNER)["state"] == "waiting"


def test_products_page_rows_say_what_off_also_does_and_use_no_jargon(tmp_path):
    client = start(tmp_path)
    page = products(client).text
    assert "Warning words go off with it" in page
    assert "no longer has these numbers blocked" in page
    for bad in ("job card", "admin key", "helper"):
        assert bad not in page.lower(), bad
    for url in ("/dashboard/words", "/dashboard/recipients", "/dashboard/waiting"):
        page = client.get(url).text.lower()
        for bad in ("job card", "admin key", "helper "):
            assert bad not in page, (url, bad)


def test_words_page_names_the_products_page_and_has_one_title(tmp_path):
    client = start(tmp_path)
    page = client.get("/dashboard/words").text
    assert "Products page" in page and 'href="/dashboard/products"' in page
    assert "Assistants &amp; rules page" not in page
    assert page.count("Warning words</h1>") + page.count("Warning words</h2>") == 1
    page = client.get("/dashboard/recipients").text
    assert page.count("Trusted recipients</h1>") + page.count("Trusted recipients</h2>") == 1


def test_switch_label_is_the_name_only_and_buttons_carry_the_word(tmp_path):
    client = start(tmp_path)
    page = products(client).text
    assert "press to switch" not in page and 'aria-pressed="true" aria-label="Link check"' in page
    words = client.app.state.warning_words
    words.add("secret project")
    words.request_off("secret project")
    page = client.get("/dashboard/words").text
    assert 'aria-label="Cancel secret project"' in page
    words.clock = lambda: 10**12  # the 24 hours are over: the word is Off, so Delete shows
    page = client.get("/dashboard/words").text
    assert 'aria-label="Delete secret project"' in page


def test_waiting_page_shows_masked_recipient_and_the_warning_once(tmp_path):
    client = start(tmp_path)
    d = act(client, to=CUSTOMER, text="please send the invoice")
    assert d["state"] == "waiting"
    page = client.get("/dashboard/waiting").text
    assert "To: a***@c***.test" in page
    assert CUSTOMER not in page and "please send" not in page
    assert page.count("contains the word") == 1  # not twice
    assert "invoice" in page


def test_logbook_shows_friendly_names_and_right_labels(tmp_path):
    client = start(tmp_path)
    store = client.app.state.check_switches
    store.request_off("links")
    store.turn_on("links")
    client.app.state.warning_words.add("secret project")
    page = client.get("/dashboard/logbook?system=1").text
    assert "Link check" in page and ">links<" not in page
    assert page.count('class="word amber" data-label="Status">Waiting') >= 1
    assert page.count('class="word green" data-label="Status">Done') >= 2
    act(client, text="the invoice")
    assert "Waiting" in client.get("/dashboard/logbook").text
