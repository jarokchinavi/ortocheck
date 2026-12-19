"""E-EASY-SETUP part 1: switch on an assistant from the dashboard. A card made with "Add
assistant" is switched on with the PIN + an authenticator code (no PIN: password + code),
waits 24 hours (cancellable), then Orto makes its helper token and shows it once (only a
keyed hash is kept). Pause / switch off work at once. An edited card file, a changed store
or the config switch turned off are refused. Made-up data only, a fake clock; no email is
sent (MemoryMailer)."""

import re
import sqlite3
from html import unescape

from orto.job_card import templates
from orto.job_card.switch_on import WAIT_SECONDS, SwitchError
from tests.conftest import API_TOKEN
from tests.dashboard_kit import (
    CARD,
    EMAIL,
    HELPER_TOKEN,
    code_now,
    field,
    form,
    login,
    make_app,
    page_csrf,
    setup,
    wrong,
)
from tests.test_phone_login import PIN, set_pin

BOT = "sales-assistant"
POLICY = {
    "tools": {
        "search_docs": {},
        "issue_refund": {},
        "close_account": {},
        "search_products": {},
        "send_reply": {},
        "book_sales_call": {},
    },
    "resolve_dns": False,
}
PAGE = "/dashboard/assistants"


def make(tmp_path, switch_on=True, clock=None):
    """Like tests.dashboard_kit.make_app, with the dashboard switch-on setting."""
    return make_app(tmp_path, https=True, clock=clock, policy=POLICY, switch_on=switch_on)


def ready(tmp_path, pin=True, **kw):
    """An account (with a PIN), and the ready-made sales card saved with "Add assistant"."""
    client = make(tmp_path, **kw)
    secret, codes = setup(client)
    client.secret = secret
    if pin:
        assert set_pin(client, secret, remember=False).status_code == 303
    add_card(client)
    return client, secret, codes


def add_card(client, key="sales"):
    text = templates.template_text(key)
    token = page_csrf(client, "/dashboard/assistants/add?template=" + key)
    page = form(client, "/dashboard/assistants/add", csrf=token, template=key, card=text)
    r = form(client, "/dashboard/confirm", csrf=field(page.text, "csrf"),
             confirm=field(page.text, "confirm"), card=unescape(field(page.text, "card")))  # fmt: skip
    assert r.status_code == 200 and "Assistant saved" in r.text, r.text[:400]


def card_file(tmp_path, name=BOT):
    return tmp_path / templates.FOLDER / (name + ".card")


def ask(client, what, helper=BOT):
    return form(client, PAGE + "/switch", csrf=page_csrf(client, PAGE), helper=helper, what=what)


def yes(client, page, secret=None, pin=PIN, code=None, password=None):
    """Answer an "Are you sure?" page; fills the PIN / code / password fields it shows."""
    assert "Are you sure?" in page.text, page.text[:400]
    fields = {"csrf": field(page.text, "csrf"), "confirm": field(page.text, "confirm")}
    client.clock.tick()  # a fresh 30-second window (a code works once)
    if 'name="pin"' in page.text:
        fields["pin"] = pin
    if 'name="code"' in page.text:
        fields["code"] = code if code is not None else code_now(client, secret)
    if 'name="password"' in page.text:
        fields["password"] = password
    return form(client, "/dashboard/confirm", **fields)


def switch_on(client, secret, **kw):
    r = yes(client, ask(client, "on"), secret, **kw)
    return r.headers.get("location", "")


def show_token(client, secret, **kw):
    r = yes(client, ask(client, "token"), secret, **kw)
    assert r.status_code == 200 and "shown only now" in r.text, r.text[:400]
    return re.search(r"(orto_h_[A-Za-z0-9_-]{40,})", r.text).group(1)


def check(client, token, helper=BOT, tool="search_products"):
    return client.post(
        "/check/action",
        headers={"Authorization": "Bearer " + token},
        json={"helper_id": helper, "tool": tool, "args": {"q": "prices"}},
    )


def store(client):
    return client.app.state.switched_on.store


def state(client, helper=BOT):
    return store(client).overview().get(helper, {}).get("status")


def rules(client):
    return [r["rule"] for r in client.app.state.audit.query(limit=200)]


def wait(client, seconds=WAIT_SECONDS + 60, relogin=True):
    """Time passes; a dashboard login lasts 8 hours, so log in again after it."""
    client.clock.tick(seconds)
    if relogin:
        assert login(client, client.secret).status_code == 303


def active(tmp_path, **kw):
    client, secret, codes = ready(tmp_path, **kw)
    assert switch_on(client, secret).endswith("done=switch_wait")
    wait(client)
    assert state(client) == "active"
    return client, secret, codes


# ---- switching on: PIN + code, 24 hours, cancellable -------------------------------------------


def test_switch_on_asks_pin_and_code_and_waits_24_hours(tmp_path):
    client, secret, _ = ready(tmp_path)
    alerts = []
    store(client).notify = lambda kind, count=1: alerts.append(kind)
    html = client.get(PAGE).text
    assert BOT in html and "Switch on" in html
    page = ask(client, "on")
    assert 'name="pin"' in page.text and 'name="code"' in page.text
    assert 'name="password"' not in page.text
    assert "search_products" in page.text and "24 hours" in page.text
    # a wrong PIN or a wrong code: nothing starts
    assert wrong(yes(client, page, secret, pin="907153"), "badpin")
    assert (
        wrong(yes(client, ask(client, "on"), secret, code="000000"), "badpin")
    )
    assert state(client) is None
    assert switch_on(client, secret).endswith("done=switch_wait")
    assert state(client) == "pending" and alerts == ["assistant_switch_on"]
    assert rules(client).count("assistant_switch_on_pending") == 1  # written once
    assert "Waiting: active in 24 hours" in client.get(PAGE).text
    # no token can be made while it waits, and nothing is on yet
    assert "Show its key" not in client.get(PAGE).text
    try:
        store(client).make_token(BOT)
        raise AssertionError("a token was made before the 24 hours")
    except SwitchError:
        pass
    wait(client, WAIT_SECONDS - 120)
    assert state(client) == "pending"
    wait(client, 180)
    html = client.get(PAGE).text  # activated by the next request, no restart
    assert "Show its key (once)" in html and state(client) == "active"
    assert "assistant_switched_on" in rules(client) and alerts[-1] == "assistant_on"


def test_without_a_pin_switch_on_asks_password_and_code(tmp_path):
    from tests.dashboard_kit import PASSWORD

    client, secret, _ = ready(tmp_path, pin=False)
    page = ask(client, "on")
    assert 'name="password"' in page.text and 'name="code"' in page.text
    assert 'name="pin"' not in page.text
    r = yes(client, page, secret, password="not my password at all")
    assert wrong(r, "badcode") and state(client) is None
    assert switch_on(client, secret, password=PASSWORD).endswith("done=switch_wait")


def test_a_waiting_switch_on_can_be_cancelled_with_a_plain_are_you_sure(tmp_path):
    client, secret, _ = ready(tmp_path)
    switch_on(client, secret)
    page = ask(client, "cancel")
    assert 'name="pin"' not in page.text and 'name="code"' not in page.text
    assert yes(client, page).headers["location"].endswith("done=switch_cancelled")
    wait(client)
    assert state(client) == "cancelled"
    assert "assistant_switch_on_cancelled" in rules(client)
    assert "Switch on" in client.get(PAGE).text


def test_password_reset_pushes_a_waiting_switch_on_back_24_hours(tmp_path):
    client, secret, codes = ready(tmp_path)
    switch_on(client, secret)
    wait(client, WAIT_SECONDS - 3600, relogin=False)  # one hour left
    form(client, "/dashboard/forgot", email=EMAIL)
    token = re.search(r"token=(\S+)", client.mailer.sent[-1][2]).group(1)
    new = "seven quiet lamps on a long road"
    r = form(client, "/dashboard/reset", token=token, password=new, password2=new, code=codes[0])
    assert r.status_code == 200
    wait(client, 2 * 3600, relogin=False)
    assert state(client) == "pending"  # not after the hour that was left
    assert "assistant_switch_on_held" in rules(client)
    wait(client, WAIT_SECONDS, relogin=False)
    assert state(client) == "active"


# ---- the token: made by Orto, shown once, only a keyed hash kept ---------------------------------


def test_token_is_shown_once_works_and_only_a_hash_is_kept(tmp_path):
    client, secret, _ = active(tmp_path)
    page = ask(client, "token")
    assert 'name="pin"' in page.text and 'name="code"' not in page.text
    assert wrong(yes(client, page, pin="907153"), "badpin")
    token = show_token(client, secret)
    assert "assistant_token_made" in rules(client)
    r = check(client, token)
    assert r.status_code == 200 and r.json()["rule"] != "unknown_helper", r.text
    # never shown again; the page offers a NEW token instead
    html = client.get(PAGE).text
    assert token not in html and "Make a new key" in html and "Show its key" not in html
    # not kept in plain anywhere in the store files
    for f in tmp_path.iterdir():
        if f.name.startswith("orto_switched_on"):
            assert token.encode() not in f.read_bytes()
    # bound to its own assistant only; the admin token cannot act for it
    assert check(client, token, helper="shop-bot").status_code == 403
    assert check(client, API_TOKEN).json()["rule"] == "unknown_helper"
    # a made-up token is refused
    assert check(client, "orto_h_" + "A" * 43).status_code == 401
    # a new token replaces the old one at once
    new = show_token(client, secret)
    assert new != token
    assert check(client, token).status_code == 401
    assert check(client, new).status_code == 200


def test_the_token_works_only_after_the_24_hours(tmp_path):
    client, secret, _ = active(tmp_path)
    token = show_token(client, secret)
    assert yes(client, ask(client, "pause")).headers["location"].endswith("done=switch_paused")
    assert check(client, token).status_code == 401
    assert switch_on(client, secret).endswith("done=switch_wait")
    wait(client, WAIT_SECONDS - 600)
    assert check(client, token).status_code == 401  # still waiting
    wait(client, 700)
    assert check(client, token).status_code == 200


# ---- pause / switch off: at once ---------------------------------------------------------------


def test_pause_and_switch_off_work_at_once_without_a_pin(tmp_path):
    client, secret, _ = active(tmp_path)
    token = show_token(client, secret)
    assert check(client, token).status_code == 200
    page = ask(client, "pause")
    assert 'name="pin"' not in page.text and 'name="password"' not in page.text
    assert yes(client, page).headers["location"].endswith("done=switch_paused")
    assert check(client, token).status_code == 401  # the very next request
    assert "assistant_paused" in rules(client)
    assert "Paused" in client.get(PAGE).text
    assert yes(client, ask(client, "off")).headers["location"].endswith("done=switch_off")
    assert "assistant_switched_off" in rules(client)
    # switched on again later: the old token is gone for good, a new one is needed
    switch_on(client, secret)
    wait(client)
    assert check(client, token).status_code == 401
    assert check(client, show_token(client, secret)).status_code == 200


# ---- the card file: parsed again, an edited file is refused ----------------------------------


def test_a_card_file_changed_during_the_24_hours_is_refused(tmp_path):
    client, secret, _ = ready(tmp_path)
    switch_on(client, secret)
    path = card_file(tmp_path)
    path.write_text(path.read_text().replace("needs a person for: book_sales_call\n", ""))
    wait(client)
    assert state(client) == "refused"
    assert "assistant_card_changed" in rules(client)
    assert "rules file was changed" in client.get(PAGE).text
    try:
        store(client).make_token(BOT)
        raise AssertionError("a token for a refused card")
    except SwitchError:
        pass


def test_a_card_file_changed_while_the_person_looks_is_refused(tmp_path):
    client, secret, _ = ready(tmp_path)
    page = ask(client, "on")
    path = card_file(tmp_path)
    path.write_text(path.read_text().replace("may use book_sales_call\n", ""))
    r = yes(client, page, secret)
    assert r.headers["location"].endswith("done=switch_changed")
    assert state(client) is None


def test_a_card_file_that_does_not_parse_cannot_be_switched_on(tmp_path):
    client, secret, _ = ready(tmp_path)
    card_file(tmp_path).write_text("helper: sales-assistant\nmay do anything at all\n")
    r = ask(client, "on")
    assert r.status_code == 409 and "Cannot switch on" in r.text
    assert state(client) is None


def test_an_edited_card_follows_the_24_hour_rule_after_a_restart(tmp_path):
    """Rules review finding 6: a card edited after it is on keeps its token; stricter
    lines work at once, looser lines wait 24 hours (see tests/test_card_changes.py)."""
    client, secret, _ = active(tmp_path)
    token = show_token(client, secret)
    assert check(client, token).status_code == 200
    path = card_file(tmp_path)
    text = path.read_text().replace("needs a person for: book_sales_call\n", "")  # looser
    path.write_text(text.replace("may use send_reply\n", "").replace("mode: trial", "mode: enforce"))
    again = make(tmp_path, clock=client.clock)  # a restart: the card is read again
    assert check(again, token).json()["allowed"] is True
    assert check(again, token, tool="send_reply").json()["rule"] == "not_on_job_card"  # at once
    held = check(again, token, tool="book_sales_call").json()
    assert held["allowed"] is False and held["rule"] == "waiting_for_person"  # still waits
    assert "card_change_pending" in rules(again) and "card_change_stricter" in rules(again)
    again.clock.tick(WAIT_SECONDS + 60)
    assert check(again, token, tool="book_sales_call").json()["allowed"] is True


def test_a_card_edited_before_its_first_use_never_runs(tmp_path):
    client, secret, _ = active(tmp_path)
    path = card_file(tmp_path)  # edited after the 24 hours, before anything used it
    path.write_text(path.read_text().replace("needs a person for: book_sales_call\n", ""))
    token = show_token(client, secret)
    assert check(client, token).status_code == 401
    assert "assistant_card_changed" in rules(client)


# ---- the store: sealed ---------------------------------------------------------------------------


def test_a_tampered_store_is_refused(tmp_path):
    client, secret, _ = active(tmp_path)
    token = show_token(client, secret)
    yes(client, ask(client, "pause"))
    db = sqlite3.connect(str(tmp_path / "orto_switched_on.db"))
    db.execute("UPDATE assistants SET status = 'active'")  # "un-pause" it outside Orto
    db.commit()
    db.close()
    r = check(client, token)
    assert r.status_code == 200
    assert r.json()["allowed"] is False and r.json()["rule"] == "assistant_store_damaged"
    assert "changed outside Orto" in client.get(PAGE).text
    # the config's own assistant is not affected
    shop = client.post("/check/action", headers={"Authorization": "Bearer " + HELPER_TOKEN},
                       json={"helper_id": "shop-bot", "tool": "search_docs", "args": {}})  # fmt: skip
    assert shop.status_code == 200 and shop.json()["allowed"] is True


def test_the_store_file_and_key_are_private(tmp_path):
    active(tmp_path)
    key = tmp_path / "orto_switched_on.db.key"
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    from orto.job_card import stores

    assert "assistants" in stores.STORES
    assert stores.is_store_file(str(tmp_path / "orto_switched_on.db"))


# ---- the config stays the ceiling ------------------------------------------------------------


def test_config_can_turn_dashboard_switch_on_off(tmp_path):
    client, secret, _ = ready(tmp_path, switch_on=False)
    assert client.app.state.switched_on is None
    html = client.get(PAGE).text
    assert "turned off in the Orto settings" in html and ">Switch on<" not in html
    assert ask(client, "on").headers["location"].endswith("done=gone")


def test_config_off_stops_assistants_switched_on_before(tmp_path):
    client, secret, _ = active(tmp_path)
    token = show_token(client, secret)
    assert check(client, token).status_code == 200
    off = make(tmp_path, switch_on=False, clock=client.clock)
    assert check(off, token).status_code == 401


def test_config_job_cards_win_on_a_name_clash(tmp_path):
    client, secret, _ = ready(tmp_path)
    clash = card_file(tmp_path, "shop-bot")
    clash.write_text(CARD.replace("mode: enforce", "mode: trial"))
    assert "shop-bot" not in client.get(PAGE).text.split("New assistants")[1]
    assert ask(client, "on", helper="shop-bot").headers["location"].endswith("done=gone")
    text = clash.read_text()
    mac = store(client).text_mac("shop-bot", text)
    try:
        store(client).switch_on("shop-bot", mac, {"shop-bot"})
        raise AssertionError("a config name was switched on from the dashboard")
    except SwitchError as exc:
        assert "config wins" in str(exc)
    # the config's own token keeps working as before
    shop = client.post("/check/action", headers={"Authorization": "Bearer " + HELPER_TOKEN},
                       json={"helper_id": "shop-bot", "tool": "search_docs", "args": {}})  # fmt: skip
    assert shop.json()["allowed"] is True
