"""Remember this device in the desktop app (plain http://127.0.0.1): the remembered cookie is
not Secure ONLY when ORTO_DESKTOP=1, the request is http AND it comes from this computer.
Everywhere else it stays Secure. A remembered device still needs the PIN; 5 wrong PINs
still forget it. Made-up data only, a fake clock."""

import re

import pytest
from orto_api.app.dashboard import STYLE, remember_secure

from orto.job_card.accounts import PIN_TRIES, REMEMBER_SECONDS
from tests.dashboard_kit import EMAIL, PASSWORD, code_now, csrf, form, make_app, page_csrf, setup
from tests.test_phone_login import (
    OTHER_PIN,
    PIN,
    REMEMBER,
    app as phone_app,
    expire_login,
    login_remember,
    logout,
    set_pin,
    unlock,
)

HERE = "127.0.0.1"


def remember_header(response) -> str:
    found = [h for h in response.headers.get_list("set-cookie") if h.startswith(REMEMBER + "=")]
    assert found, "no remembered-device cookie was set"
    return found[0]


def remembered(tmp_path, ip, https):
    client = make_app(tmp_path, ip=ip, https=https)
    secret, _ = setup(client)
    assert set_pin(client, secret, remember=False).headers["location"].endswith("done=pin")
    logout(client)
    r = login_remember(client, secret)
    assert r.status_code == 303
    return client, remember_header(r)


@pytest.mark.parametrize(
    ("flag", "ip", "https"),
    [
        ("1", HERE, True),  # desktop, but https: Secure
        ("1", "10.0.0.1", False),  # desktop flag, http, another computer: Secure
        ("1", "192.168.1.20", False),
        (None, HERE, False),  # no desktop flag (a server behind a proxy): Secure
        ("0", HERE, False),
    ],
)
def test_remembered_cookie_stays_secure_outside_the_desktop_app(
    tmp_path, monkeypatch, flag, ip, https
):
    if flag is None:
        monkeypatch.delenv("ORTO_DESKTOP", raising=False)
    else:
        monkeypatch.setenv("ORTO_DESKTOP", flag)
    _client, header = remembered(tmp_path, ip, https)
    assert "Secure" in header and "HttpOnly" in header and "samesite=strict" in header.lower()
    assert f"Max-Age={REMEMBER_SECONDS}" in header


def test_remember_secure_rule():
    import os

    old = os.environ.get("ORTO_DESKTOP")
    try:
        os.environ["ORTO_DESKTOP"] = "1"
        assert remember_secure("http", HERE) is False
        assert remember_secure("http", "::1") is False
        assert remember_secure("https", HERE) is True
        for host in ("10.0.0.1", "8.8.8.8", "testclient", "", None, "127.0.0.1.evil", "0.0.0.0"):
            assert remember_secure("http", host) is True, host
        os.environ["ORTO_DESKTOP"] = "yes"
        assert remember_secure("http", HERE) is True
        del os.environ["ORTO_DESKTOP"]
        assert remember_secure("http", HERE) is True
    finally:
        if old is None:
            os.environ.pop("ORTO_DESKTOP", None)
        else:
            os.environ["ORTO_DESKTOP"] = old


def test_desktop_app_remembers_the_device_and_still_needs_the_pin(tmp_path, monkeypatch):
    monkeypatch.setenv("ORTO_DESKTOP", "1")
    client, header = remembered(tmp_path, HERE, https=False)
    # stored by the browser over plain http: not Secure, everything else unchanged
    assert "Secure" not in header
    assert "HttpOnly" in header and "samesite=strict" in header.lower()
    assert f"Max-Age={REMEMBER_SECONDS}" in header and "Path=/dashboard" in header
    assert client.cookies.get(REMEMBER)
    # after the 8-hour login: the PIN page, never straight in
    expire_login(client)
    r = client.get("/dashboard", follow_redirects=False)
    assert r.headers["location"] == "/dashboard/unlock"
    assert client.get("/dashboard", follow_redirects=False).status_code == 303
    assert unlock(client).headers["location"] == "/dashboard"
    assert client.get("/dashboard").status_code == 200


def test_desktop_app_five_wrong_pins_forget_the_device(tmp_path, monkeypatch):
    monkeypatch.setenv("ORTO_DESKTOP", "1")
    client, _ = remembered(tmp_path, HERE, https=False)
    accounts = client.app.state.accounts
    expire_login(client)
    for _ in range(PIN_TRIES - 1):
        assert unlock(client, OTHER_PIN).status_code == 401
    r = unlock(client, OTHER_PIN)
    assert r.status_code == 401 and "Too many wrong PINs" in r.text
    # the clearing cookie matches the stored one (not Secure), so the browser drops it
    cleared = remember_header(r)
    assert "Max-Age=0" in cleared and "Secure" not in cleared
    assert accounts.count_remembered() == 0
    assert not client.cookies.get(REMEMBER)
    assert client.get("/dashboard", follow_redirects=False).headers["location"] == (
        "/dashboard/login"
    )


def test_home_asks_for_a_pin_to_remember_the_device(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    page = client.get("/dashboard").text
    assert "Set a 6-digit PIN so Orto can remember this device" in page
    assert 'href="/dashboard/settings/pin"' in page
    # the welcome card itself does not repeat it
    start = page.find('class="welcome"')
    if start != -1:
        assert "remember this device" not in page[start:]
    assert set_pin(client, secret, remember=False).headers["location"].endswith("done=pin")
    assert "Set a 6-digit PIN so Orto" not in client.get("/dashboard").text


def test_login_box_can_be_ticked_before_a_pin_is_set(tmp_path):
    """Owner, Dec 18 (video): the box was switched off without a PIN and looked broken."""
    client = make_app(tmp_path)
    setup(client)
    client.cookies.clear()
    page = client.get("/dashboard/login").text
    assert 'name="remember"' in page and "disabled" not in page
    assert "you choose a 6-digit PIN on the next page" in page


def no_pin_login(tmp_path):
    client = phone_app(tmp_path)
    secret, _ = setup(client)
    logout(client)
    client.clock.tick()
    r = form(client, "/dashboard/login", email=EMAIL, password=PASSWORD, remember="1")
    assert r.headers["location"] == "/dashboard/login/second?remember=1"
    return client, secret, client.get(r.headers["location"]).text


def test_ticked_without_a_pin_the_code_page_sets_the_pin_and_remembers(tmp_path):
    client, secret, page = no_pin_login(tmp_path)
    assert 'name="new_pin"' in page and 'name="new_pin2"' in page
    assert not client.app.state.accounts.has_pin()
    r = form(client, "/dashboard/login/second", csrf=csrf(page), code=code_now(client, secret),
             remember="1", new_pin=PIN, new_pin2=PIN)  # fmt: skip
    assert r.status_code == 303 and r.headers["location"] == "/dashboard"
    assert client.app.state.accounts.has_pin()
    assert client.cookies.get(REMEMBER)
    expire_login(client)
    assert client.get("/dashboard").url.path == "/dashboard/unlock"
    assert unlock(client).headers["location"] == "/dashboard"


@pytest.mark.parametrize(
    ("pin", "pin2", "text"),
    [(PIN, OTHER_PIN, "The two PINs are not the same"), ("123456", "123456", "not a pattern")],
)
def test_a_wrong_new_pin_on_the_code_page_keeps_the_code(tmp_path, pin, pin2, text):
    client, secret, page = no_pin_login(tmp_path)
    code = code_now(client, secret)
    r = form(client, "/dashboard/login/second", csrf=csrf(page), code=code, remember="1",
             new_pin=pin, new_pin2=pin2)  # fmt: skip
    assert r.status_code == 400 and text in r.text and 'name="new_pin"' in r.text
    assert not client.app.state.accounts.has_pin() and not client.cookies.get(REMEMBER)
    # the code was not used up by the typo
    r = form(client, "/dashboard/login/second", csrf=csrf(r.text), code=code, remember="1",
             new_pin=PIN, new_pin2=PIN)  # fmt: skip
    assert r.status_code == 303 and client.app.state.accounts.has_pin()


def test_not_ticked_the_code_page_asks_no_pin(tmp_path):
    client = phone_app(tmp_path)
    setup(client)
    logout(client)
    client.clock.tick()
    r = form(client, "/dashboard/login", email=EMAIL, password=PASSWORD)
    assert 'name="new_pin"' not in client.get(r.headers["location"]).text


def test_with_a_pin_the_code_page_asks_no_new_pin(tmp_path):
    client = phone_app(tmp_path)
    secret, _ = setup(client)
    assert set_pin(client, secret, remember=False).status_code == 303
    logout(client)
    client.clock.tick()
    r = form(client, "/dashboard/login", email=EMAIL, password=PASSWORD, remember="1")
    assert 'name="new_pin"' not in client.get(r.headers["location"]).text


def test_every_pin_box_takes_at_most_6_numbers(tmp_path):
    """Owner, Dec 18: "make sure I can't type more than 6 numbers"."""
    client, secret, page = no_pin_login(tmp_path)
    pages = [page]
    form(client, "/dashboard/login/second", csrf=csrf(page), code=code_now(client, secret),
         remember="1", new_pin=PIN, new_pin2=PIN)  # fmt: skip
    pages.append(form(client, "/dashboard/settings/pin", csrf=page_csrf(client)).text)
    expire_login(client)
    pages.append(client.get("/dashboard/unlock").text)
    for html in pages:
        boxes = re.findall(r'<input[^>]*name="(?:pin|new_pin|new_pin2)"[^>]*>', html)
        assert boxes
        for box in boxes:
            assert 'maxlength="6"' in box and 'inputmode="numeric"' in box
            assert 'pattern="[0-9]{6}"' in box


def test_plain_text_shows_no_typing_cursor():
    """Owner, Dec 18: clicking text put a blinking typing line there. Only boxes you type in
    show it now; labels and buttons cannot be selected by a click."""
    assert "body{cursor:default;caret-color:transparent}" in STYLE
    assert "input,textarea,select,[contenteditable]{caret-color:auto}" in STYLE
    assert "label,button,.button" in STYLE and "user-select:none" in STYLE


def test_the_desktop_start_page_goes_home_not_to_the_password(tmp_path, monkeypatch):
    """The desktop app opens /dashboard/setup at every start. Once the account exists it goes
    to the home page, which decides: still logged in -> home, remembered device -> PIN,
    else -> login. Before, it always showed the password page (Owner, Dec 18)."""
    monkeypatch.setenv("ORTO_DESKTOP", "1")
    client, _ = remembered(tmp_path, HERE, https=False)
    start = client.get("/dashboard/setup", follow_redirects=False)
    assert start.status_code == 303 and start.headers["location"] == "/dashboard"
    assert client.get("/dashboard/setup").url.path == "/dashboard"  # still logged in: home
    expire_login(client)
    assert client.get("/dashboard/setup").url.path == "/dashboard/unlock"  # remembered: PIN
    (tmp_path / "other").mkdir()
    not_remembered = make_app(tmp_path / "other", ip=HERE, https=False)
    setup(not_remembered)
    logout(not_remembered)
    assert not_remembered.get("/dashboard/setup").url.path == "/dashboard/login"
