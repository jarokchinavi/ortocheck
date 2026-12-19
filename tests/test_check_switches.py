"""On/Off of the optional checks and "Coming soon" for the message checks (Owner, Dec 10).
Made-up data only."""

from __future__ import annotations

import pathlib
import sqlite3

import pytest

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog
from orto.job_card import stores
from orto.job_card.check_switches import (
    ALWAYS_ON,
    OPTIONAL,
    CheckSwitches,
    SwitchError,
)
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
    wrong,
)

DAY = 24 * 3600
CARD_NO = "4111 1111 1111 1111"  # a well-known test card number (Luhn valid)
BAD_HOST = "evil.example"  # on the shipped (made-up) bad-domain list
POLICY = {
    "tools": {"search_docs": {}},
    "url_hosts": [BAD_HOST],
    "resolve_dns": False,
}
ROOT = pathlib.Path(__file__).resolve().parent.parent


def store_and_guard(tmp_path):
    clock = Clock()
    audit = AuditLog(str(tmp_path / "audit.db"))
    store = CheckSwitches(str(tmp_path / "sw.db"), audit=audit)
    store.clock = clock
    return store, AgentGuard(POLICY, audit=audit, switch_store=store), clock


def blocked_card(g):
    return not g.check("search_docs", {"q": f"card {CARD_NO}"}).allowed


def blocked_link(g):
    return not g.check("search_docs", {"q": f"see https://{BAD_HOST}/login"}).allowed


# ---- the store and the guard ------------------------------------------------------------------


def test_everything_is_on_at_first(tmp_path):
    store, g, _clock = store_and_guard(tmp_path)
    assert not any(store.is_off(n) for n in OPTIONAL)
    assert blocked_card(g) and blocked_link(g)


def test_off_waits_24_hours_and_works_without_a_restart(tmp_path):
    store, g, clock = store_and_guard(tmp_path)
    store.request_off("sensitive")
    store.request_off("links")
    assert blocked_card(g) and blocked_link(g)  # still on while it waits
    clock.now += DAY - 5
    assert blocked_card(g)
    clock.now += 10
    assert not blocked_card(g) and not blocked_link(g)  # the same guard, no restart
    assert g.check("search_docs", {"q": "key AKIAIOSFODNN7EXAMPLE"}).allowed is False  # secrets stay


def test_cancel_and_on_at_once(tmp_path):
    store, g, clock = store_and_guard(tmp_path)
    store.request_off("sensitive")
    with pytest.raises(SwitchError):
        store.request_off("sensitive")  # already waiting
    store.cancel("sensitive")
    clock.now += 2 * DAY
    assert blocked_card(g)  # the cancel held
    with pytest.raises(SwitchError):
        store.cancel("sensitive")
    store.request_off("sensitive")
    clock.now += DAY + 1
    assert not blocked_card(g)
    store.turn_on("sensitive")  # ON works at once
    assert blocked_card(g)
    with pytest.raises(SwitchError):
        store.turn_on("sensitive")


def test_must_stay_on_checks_have_no_way_to_be_switched_off(tmp_path):
    store, g, _clock = store_and_guard(tmp_path)
    assert {n for n, _t in ALWAYS_ON} == {
        "Allowed actions list", "Secrets block", "Money limits", "Assistant rules", "Logbook"
    }
    for name in ("secrets", "block_secrets", "tools", "money", "job_card", "logbook",
                 "Secrets block", "", None, 5):
        with pytest.raises(SwitchError):
            store.request_off(name)
        with pytest.raises(SwitchError):
            store.turn_on(name)
        assert store.is_off(name) is False if isinstance(name, str) else True
    assert not g.check("not_listed", {}).allowed  # the allow-list still stands


@pytest.mark.parametrize("how", ["state", "deleted", "changed", "unknown"])
def test_damaged_store_keeps_every_check_on(tmp_path, how):
    store, g, clock = store_and_guard(tmp_path)
    store.request_off("sensitive")
    store.request_off("links")
    clock.now += DAY + 1
    assert not blocked_card(g)
    with sqlite3.connect(str(tmp_path / "sw.db")) as db:
        if how == "state":
            db.execute("DELETE FROM meta WHERE k = 'state'")
        if how == "deleted":
            db.execute("DELETE FROM switches")
        if how == "changed":
            db.execute("UPDATE switches SET off_at = 5")
        if how == "unknown":
            db.execute("INSERT INTO switches VALUES ('everything', 'off', NULL)")
    with pytest.raises(ValueError, match="outside Orto"):
        store.is_off("sensitive")
    assert blocked_card(g) and blocked_link(g)  # fail safe: on


def test_logbook_gets_every_request_cancel_apply_and_change(tmp_path):
    store, _g, clock = store_and_guard(tmp_path)
    store.request_off("links")
    store.cancel("links")
    store.request_off("links")
    clock.now += DAY + 1
    store.is_off("links")
    store.turn_on("links")
    rules = [r["rule"] for r in store.audit.query(limit=50)] if hasattr(store.audit, "query") else None
    if rules is None:  # read the file directly
        with sqlite3.connect(str(tmp_path / "audit.db")) as db:
            rules = [r[0] for r in db.execute("SELECT rule FROM decisions")]
    for rule in ("check_off_requested", "check_off_cancelled", "check_off_applied",
                 "check_switched_on"):
        assert rule in rules, rule


def test_store_is_known_to_reset_store_and_sealed(tmp_path):
    assert "check_switches" in stores.STORES
    path = str(tmp_path / "sw.db")
    CheckSwitches(path).close()
    assert stores.is_store_file(path)
    assert (tmp_path / "sw.db.key").stat().st_mode & 0o777 == 0o600


def test_off_holds_after_a_password_reset(tmp_path):
    store, g, clock = store_and_guard(tmp_path)
    store.request_off("sensitive")
    assert store.hold_until(clock.now + 3 * DAY) == 1
    clock.now += DAY + 1
    assert blocked_card(g)


# ---- the dashboard ------------------------------------------------------------------------------


def start(tmp_path):
    client = make_app(tmp_path)
    secret, _codes = setup(client)
    assert login(client, secret).status_code == 303
    client.secret = secret
    client.app.state.check_switches.clock = client.clock
    return client


def creds(client):
    client.clock.tick()
    return {"password": PASSWORD, "code": code_now(client, client.secret)}


def ask_off(client, name):
    page = client.get("/dashboard/products").text
    return form(client, "/dashboard/products/off", csrf=csrf(page), check=name)


def test_page_shows_three_parts_and_the_right_buttons(tmp_path):
    client = start(tmp_path)
    page = client.get("/dashboard/products").text
    for name, _text in ALWAYS_ON:
        assert name in page
    assert page.count("Always on</span>") >= len(ALWAYS_ON)
    for item in OPTIONAL.values():
        assert item[0] in page
    assert page.count('action="/dashboard/products/off"') == len(OPTIONAL)  # only these two
    assert "/dashboard/products/on" not in page  # nothing is off yet
    assert page.count('aria-pressed="true"') == len(OPTIONAL) and "Switch off" not in page
    assert 'aria-pressed="true" aria-label="Link check"' in page and "press to switch" not in page
    assert "<script" not in page and "style=" not in page
    assert "Message checks" in page and page.count("Coming soon</span>") == 3  # the menu, Message checks, Suppliers
    assert "Prompt injection" not in page and "Orto MCP plug" not in page


def test_off_needs_the_full_confirmation_then_waits_24_hours(tmp_path):
    client = start(tmp_path)
    store = client.app.state.check_switches
    r = ask_off(client, "sensitive")
    assert "Are you sure?" in r.text and 'name="password"' in r.text and 'name="code"' in r.text
    page = client.get("/dashboard/products").text
    token = field(r.text, "confirm")
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=token)  # nothing typed
    assert wrong(r, "badcode") and store.waiting() == []
    r = ask_off(client, "sensitive")
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             password="wrong password here", code=code_now(client, client.secret))  # fmt: skip
    assert wrong(r, "badcode") and store.waiting() == []
    r = ask_off(client, "sensitive")
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **creds(client))  # fmt: skip
    assert "check_wait" in r.headers["location"]
    assert store.waiting() == ["sensitive"] and store.is_off("sensitive") is False
    page = client.get("/dashboard/products").text
    assert "Off in 24 hours" in page and "disabled" in page and "/dashboard/products/cancel" in page
    client.clock.tick(DAY + 1)
    assert store.is_off("sensitive") is True
    assert login(client, client.secret).status_code == 303  # the login ended meanwhile
    page = client.get("/dashboard/products").text
    assert "/dashboard/products/on" in page and 'aria-pressed="false"' in page


def test_on_works_at_once_and_cancel_works(tmp_path):
    client = start(tmp_path)
    store = client.app.state.check_switches
    store.request_off("links")
    page = client.get("/dashboard/products").text
    r = form(client, "/dashboard/products/cancel", csrf=csrf(page), check="links")
    assert "check_cancelled" in r.headers["location"] and store.waiting() == []
    store.request_off("links")
    client.clock.tick(DAY + 1)
    assert store.is_off("links")
    assert login(client, client.secret).status_code == 303
    page = client.get("/dashboard/products").text
    r = form(client, "/dashboard/products/on", csrf=csrf(page), check="links")  # no password
    assert "check_on" in r.headers["location"] and not store.is_off("links")


@pytest.mark.parametrize("name", ["secrets", "Secrets block", "money", "logbook", "tools", "",
                                  "Allowed actions list", "Assistant rules", "Money limits"])
def test_crafted_post_cannot_switch_a_must_stay_on_check(tmp_path, name):
    client = start(tmp_path)
    store = client.app.state.check_switches
    page = client.get("/dashboard/products").text
    for path in ("off", "on", "cancel"):
        r = form(client, f"/dashboard/products/{path}", csrf=csrf(page), check=name)
        assert r.status_code == 303 and "check_nothing" in r.headers["location"]
        assert "Are you sure?" not in r.text
    assert store.overview() and all(not i["off"] and i["seconds_left"] is None
                                    for i in store.overview())


@pytest.mark.parametrize("name", list(dashboard.COMING_SOON_CHECKS + dashboard.COMING_SOON_LATER))
def test_coming_soon_names_have_no_button_even_by_crafted_post(tmp_path, name):
    client = start(tmp_path)
    page = client.get("/dashboard/products").text
    for path in ("off", "on", "cancel"):
        r = form(client, f"/dashboard/products/{path}", csrf=csrf(page), check=name)
        assert "check_nothing" in r.headers["location"]
    if name in dashboard.COMING_SOON_CHECKS:
        assert name in page
    assert f'value="{name}"' not in page  # no form field carries a coming-soon name


def test_coming_soon_is_one_table_without_secrets_or_the_guards_own_checks():
    assert dashboard.COMING_SOON_CHECKS == ("Message checks",)
    later = dashboard.COMING_SOON_LATER
    assert len(set(later)) == len(later)
    assert "Secrets" not in later and "PrivateData" not in later


def test_the_admin_key_and_the_assistant_cannot_change_a_switch(tmp_path):
    client = start(tmp_path)
    store = client.app.state.check_switches
    from fastapi.testclient import TestClient

    other = TestClient(client.app, base_url="http://testserver", client=("10.0.0.9", 50000))
    for headers in (ADMIN, ME, {}):
        for path in ("on", "off", "cancel"):
            r = other.post(
                f"/dashboard/products/{path}", content="check=links",
                headers={**headers, "Content-Type": "application/x-www-form-urlencoded",
                         "Sec-Fetch-Site": "same-origin"},
                follow_redirects=False,
            )
            assert r.status_code in (303, 400, 401, 403), (headers, path, r.status_code)
            assert "check_" not in r.headers.get("location", "")
    for path in ("/check_switches", "/checks", "/checks/off", "/api/checks/off"):
        for headers in (ADMIN, ME):
            r = other.post(path, headers=headers, json={"check": "links"})
            assert r.status_code in (404, 405)
    assert not any(store.is_off(n) or store.waiting() for n in OPTIONAL)
    routes = [getattr(r, "path", "") for r in client.app.routes]
    assert not [p for p in routes if "check" in p and "switch" in p and "dashboard" not in p]
    assert all(p.startswith("/dashboard") for p in routes if "/checks/" in p)


def test_damaged_store_shows_a_notice_and_no_buttons(tmp_path):
    client = start(tmp_path)
    store = client.app.state.check_switches
    store.request_off("sensitive")
    with sqlite3.connect(str(tmp_path / "orto_check_switches.db")) as db:
        db.execute("UPDATE switches SET off_at = 0")
    page = client.get("/dashboard/products").text
    assert "Trusted recipients counts as off" in page
    assert 'action="/dashboard/products/' not in page
    r = ask_off(client, "links")
    assert "check_nothing" in r.headers["location"]


def test_a_damaged_file_at_start_keeps_the_app_working_and_checks_on(tmp_path):
    client = start(tmp_path)
    client.app.state.check_switches.request_off("links")
    client.app.state.check_switches.close()
    path = tmp_path / "orto_check_switches.db"
    with sqlite3.connect(str(path)) as db:
        db.execute("DELETE FROM meta WHERE k = 'state'")
    again = make_app(tmp_path)
    assert again.app.state.check_switches is None
    assert again.get("/dashboard/login").status_code == 200


def test_logbook_page_shows_the_request_without_a_secret(tmp_path):
    client = start(tmp_path)
    r = ask_off(client, "links")
    page = client.get("/dashboard/products").text
    form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
         **creds(client))  # fmt: skip
    text = client.get("/dashboard/logbook").text
    assert "switch a product off" in text


# ---- no explanation of the coming-soon checks anywhere an owner reads -------------------------

FORBIDDEN = (
    "Add the message checks",
    "message checks",
    "orto[checks]",
    "with-checks",
    "rude or hateful",
    "take over the assistant",
    "Available (off)",
)


def test_no_explanation_of_message_checks_in_the_app(tmp_path):
    client = start(tmp_path)
    pages = ["/dashboard/", "/dashboard/assistants", "/dashboard/help", "/dashboard/settings",
             "/dashboard/feedback", "/dashboard/about"]
    pages += [f"/dashboard/?tour={n}" for n in range(1, dashboard.TOUR_K + 1)]
    for url in pages:
        text = client.get(url).text
        for word in FORBIDDEN:
            assert word not in text, (url, word)
    for step in dashboard.TOUR_STEPS:
        assert not any(w in step.text + step.hint + step.missing for w in FORBIDDEN)


def test_no_explanation_of_message_checks_in_owner_docs_and_config():
    texts = {}
    for name in ("dashboard.md", "setup_guide.md", "installation.md"):
        texts[name] = (ROOT / "docs" / "get_started" / name).read_text()
    texts["scanners.yml"] = (ROOT / "orto_api" / "config" / "scanners.yml").read_text()
    for name, text in texts.items():
        for word in FORBIDDEN + ("Prompt injection", "Toxicity:"):
            assert word not in text, (name, word)
        assert "install.sh --with-checks" not in text


def test_create_app_leaves_a_listed_message_check_out_without_the_software(monkeypatch):
    from orto_api.app import app as app_module
    from orto_api.app.config import Config

    monkeypatch.setattr(app_module, "message_checks_installed", lambda: False)
    config = Config(
        input_scanners=[{"type": "PromptInjection"}, {"type": "Secrets"}],
        output_scanners=[{"type": "Toxicity"}],
    )
    app_module._drop_checks_without_software(config)
    assert [s.type for s in config.input_scanners] == ["Secrets"]
    assert config.output_scanners == []



# ---- Dec 11 tester round ---------------------------------------------------------------------


def test_a_second_request_does_not_move_the_first_start(tmp_path):
    store, _g, clock = store_and_guard(tmp_path)
    store.request_off("links")
    first = next(i["seconds_left"] for i in store.overview() if i["name"] == "links")
    clock.now += 3600
    with pytest.raises(SwitchError, match="already waiting"):
        store.request_off("links")
    left = next(i["seconds_left"] for i in store.overview() if i["name"] == "links")
    assert left == first - 3600


def test_quick_double_requests_keep_one_start(tmp_path):
    import threading

    store, _g, _clock = store_and_guard(tmp_path)
    results = []

    def go():
        try:
            store.request_off("sensitive")
            results.append("ok")
        except SwitchError:
            results.append("no")

    threads = [threading.Thread(target=go) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 1


def test_owner_texts_say_product_not_check(tmp_path):
    from orto.job_card import check_switches as cs

    assert "of a product" in cs.CHANGES_HELD and "of a check" not in cs.CHANGES_HELD
    for name, text in cs.ALWAYS_ON:
        assert "job card" not in (name + text).lower()
    for title, text in cs.OPTIONAL.values():
        for bad in ("job card", "admin key", "helper"):
            assert bad not in (title + text).lower()
    start(tmp_path)
    assert cs.OPTIONAL["sensitive"][1].count("Warning words go off with it") == 1


def test_light_theme_on_colour_reaches_4_5_to_1():
    def lum(hex_):
        rgb = [int(hex_[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        rgb = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
        return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]

    light = dashboard.PALETTE_LIGHT
    green = light.split("--green:")[1].split(";")[0]
    bg = light.split("--bg:")[1].split(";")[0]
    hi, lo = sorted((lum(green), lum(bg)), reverse=True)
    assert (hi + 0.05) / (lo + 0.05) >= 4.5, green
