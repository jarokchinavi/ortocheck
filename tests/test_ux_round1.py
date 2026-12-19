"""UX fixes, round 1 (Owner, Dec 7): the Changes map shows the money limits in force and
the waiting raises, a wrong PIN shows the same "Are you sure?" page again with the tries
left, the PIN nudge on the Overview, the login "Remember this device" until a PIN exists.
Made-up data only."""

import re

from tests.dashboard_kit import field, make_app, setup
from tests.test_phone_login import OTHER_PIN, PIN
from tests.test_pin_choices import (
    MONEY,
    code,
    confirm,
    lower_first,
    money_page,
    start,
    wait_for_close,
    yes_page,
)


def sub(tmp_path):
    (tmp_path / "with_pin").mkdir()
    return tmp_path / "with_pin"


MAP = "/dashboard/assistants/shop-bot/changes"


def test_changes_map_money_part_shows_limits_in_force_and_waiting_raise(tmp_path):
    client = start(tmp_path)
    lower_first(client)  # 50 -> 20 EUR now
    token, page = money_page(client, **{"free_each:refund": "40"})  # a raise: waits
    r = confirm(client, token, page, pin=PIN, code=code(client))
    assert r.headers["location"] == MONEY + "?done=saved"
    html = client.get(MAP).text
    assert "20.00" in html  # the limit in force, not the job card's 50.00
    m = re.search(r'<details class="(cm-part[^"]*)"[^>]*><summary><span class="cm-name">Money limits', html)
    assert m and "lit" in m.group(1).split() and "wait" in m.group(1).split()
    assert "Looser: waits 24 hours" in html and "Cancel this change" in html
    assert "40.00" in html and "You lowered it: works at once." in html
    assert "refunds each: 50.00" not in html


def test_wrong_pin_shows_the_same_page_with_tries_left_and_a_fresh_token(tmp_path):
    client = start(tmp_path)
    aid = wait_for_close(client)
    token, page = yes_page(client, aid)
    r = confirm(client, token, page, pin=OTHER_PIN)
    assert r.status_code == 400 and "Are you sure?" in r.text
    assert "That PIN was not right" in r.text and "4 tries left" in r.text
    assert 'name="pin"' in r.text and field(r.text, "confirm") != field(page, "confirm")
    r2 = confirm(client, token, r.text, pin=OTHER_PIN)
    assert "3 tries left" in r2.text  # the count is never weakened
    r3 = confirm(client, token, r2.text, pin=PIN)
    assert r3.headers["location"] == "/dashboard/waiting?done=yes"


def test_wrong_code_says_each_code_works_once(tmp_path):
    client = start(tmp_path)
    lower_first(client)
    token, page = money_page(client, **{"free_each:refund": "40"})
    r = confirm(client, token, page, pin=PIN, code="000000")
    assert r.status_code == 400 and "That code was not right" in r.text
    assert "Each code works once" in r.text and "up to 30 s" in r.text
    assert "That PIN was not right" not in r.text


def test_a_forged_view_is_ignored(tmp_path):
    client = start(tmp_path)
    aid = wait_for_close(client)
    token, page = yes_page(client, aid)
    assert 'name="view"' not in page  # the page text is kept on the server, never in the form
    forged = '{"q":"Pay 1 EUR?","i":[],"b":"Yes","k":"main","back":"https://evil.example/","w":[],"a":{}}'
    r = confirm(client, token, page, pin=OTHER_PIN, view=forged)
    assert "evil.example" not in r.text and "Pay 1 EUR?" not in r.text
    assert "Are you sure?" in r.text and "That PIN was not right" in r.text


def test_overview_asks_for_a_pin_until_one_exists(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    html = client.get("/dashboard").text
    assert "Set a 6-digit PIN so Orto can remember this device" in html
    assert 'href="/dashboard/settings/pin"' in html
    client = start(sub(tmp_path))
    assert "Set a 6-digit PIN so Orto" not in client.get("/dashboard").text


def test_login_remember_box_works_before_a_pin_exists(tmp_path):
    """Owner, Dec 18: the switched-off box looked broken. It can always be ticked now; with
    no PIN yet the code page asks for one (tests/test_remember_desktop.py)."""
    client = make_app(tmp_path)
    setup(client)
    client.cookies.clear()
    html = client.get("/dashboard/login").text
    assert "You have no PIN yet" in html and 'name="remember"' in html and "disabled" not in html
    client = start(sub(tmp_path))
    client.cookies.clear()
    assert 'name="remember"' in client.get("/dashboard/login").text


def test_pin_page_and_site_pages_use_one_wording(tmp_path):
    client = start(tmp_path)
    assert "also replaces your password when you say Yes or change a limit" in (
        client.get("/dashboard/settings/pin").text
    )
    html = client.get("/dashboard/websites").text
    assert "your PIN and a code (no PIN yet: your password and a code)" in html
