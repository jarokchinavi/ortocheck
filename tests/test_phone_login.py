"""E-PHONE-LOGIN part 1: a 6-digit PIN, "Remember this device" (30 days) and unlock with the
PIN. Made-up data only, a fake clock; no email is sent (MemoryMailer)."""

import json
import logging
import sqlite3

import pytest

import re
from orto.job_card.accounts import PIN_TRIES, REMEMBER_SECONDS, AccountStore, pin_problem
from tests.dashboard_kit import (
    EMAIL,
    PASSWORD,
    code_now,
    csrf,
    field,
    form,
    login,
    make_app,
    page_csrf,
    setup,
)

PIN = "482916"
OTHER_PIN = "907153"
REMEMBER = "orto_remember"


def app(tmp_path, **kw):
    return make_app(tmp_path, https=True, **kw)  # the remembered cookie is always Secure


def set_pin(client, secret, pin=PIN, pin2=None, password=PASSWORD, code=None, remember=True):
    token = page_csrf(client, "/dashboard/settings/pin")
    r = form(client, "/dashboard/settings/pin", csrf=token)
    assert r.status_code == 200 and "Are you sure?" in r.text and 'name="new_pin"' in r.text
    client.clock.tick()  # a fresh 30-second window (a code works once)
    fields = dict(csrf=token, confirm=field(r.text, "confirm"), new_pin=pin,
                  new_pin2=pin if pin2 is None else pin2, password=password,
                  code=code if code is not None else code_now(client, secret))  # fmt: skip
    if remember:
        fields["remember"] = "1"
    return form(client, "/dashboard/confirm", **fields)


def logout(client):
    form(client, "/dashboard/logout", csrf=page_csrf(client))


def login_remember(client, secret):
    """Both login steps with "Remember this device" ticked; returns the last response."""
    client.clock.tick()
    r = form(client, "/dashboard/login", email=EMAIL, password=PASSWORD, remember="1")
    assert r.headers["location"] == "/dashboard/login/second?remember=1"
    page = client.get(r.headers["location"]).text
    assert field(page, "remember") == "1"
    r = form(client, "/dashboard/login/second", csrf=csrf(page), code=code_now(client, secret),
             remember="1")  # fmt: skip
    client.clock.tick()
    return r


def unlock(client, pin=PIN):
    return form(client, "/dashboard/unlock", pin=pin)


def ready(tmp_path, **kw):
    """Account, a PIN, logged out, then a full login that remembers this device."""
    client = app(tmp_path, **kw)
    secret, codes = setup(client)
    assert set_pin(client, secret, remember=False).headers["location"].endswith("done=pin")
    logout(client)
    r = login_remember(client, secret)
    assert r.status_code == 303 and client.cookies.get(REMEMBER)
    return client, secret, codes


def expire_login(client):
    client.clock.tick(8 * 3600 + 1)  # the full login ends after 8 hours



def no_inline_script(text: str) -> bool:
    """Pages run no inline script. Only Orto's own same-origin script files may be loaded."""
    return not re.search(r"<script(?![^>]*\bsrc=\"/dashboard/(assets/|alerts-worker\.js))", text.lower())

def test_easy_pins_are_refused():
    for bad in ("000000", "111111", "123456", "654321", "012345", "890123", "121212", "101010",
                "123123", "520520", "123321", "112233", "147258", "111222"):  # fmt: skip
        assert pin_problem(bad), bad
    for bad in ("12345", "1234567", "abcdef", "48291a", " 48291", "４８２９１６", None, 482916):
        assert pin_problem(bad), bad
    for good in (PIN, OTHER_PIN, "305718", "861042"):
        assert pin_problem(good) is None, good


def test_setting_a_pin_needs_password_and_current_code(tmp_path):
    client = app(tmp_path)
    secret, _ = setup(client)
    accounts = client.app.state.accounts
    page = client.get("/dashboard/settings").text
    assert "/dashboard/settings/pin" in page
    assert "No PIN is set" in client.get("/dashboard/settings/pin").text
    loc = lambda r: r.headers["location"]  # noqa: E731
    assert loc(set_pin(client, secret, password="not my password at all")).endswith("badcode")
    assert loc(set_pin(client, secret, code="000000")).endswith("badcode")
    assert loc(set_pin(client, secret, pin="123456")).endswith("pin_weak")
    assert loc(set_pin(client, secret, pin="000000")).endswith("pin_weak")
    assert loc(set_pin(client, secret, pin2=OTHER_PIN)).endswith("pin_nomatch")
    assert not accounts.has_pin()
    r = set_pin(client, secret)
    assert loc(r) == "/dashboard/settings/pin?done=pin" and accounts.has_pin()
    assert "Your PIN is set" in client.get("/dashboard/settings/pin").text
    # the PIN is scrypt over a keyed hash, inside the MAC-covered account row
    body = json.loads(sqlite3.connect(tmp_path / "orto_accounts.db")
                      .execute("SELECT body FROM account").fetchone()[0])  # fmt: skip
    assert body["pin"].startswith("scrypt$") and PIN not in body["pin"]
    # a person who is not fully logged in cannot reach the PIN page
    logout(client)
    r = client.get("/dashboard/settings/pin", follow_redirects=False)
    assert r.status_code == 303


def test_remember_this_device_then_unlock_with_the_pin_only(tmp_path):
    client, secret, _ = ready(tmp_path)
    cookie = [c for c in client.cookies.jar if c.name == REMEMBER][0]
    assert cookie.secure and cookie.path == "/dashboard"
    assert cookie.expires - client.clock() <= REMEMBER_SECONDS + 60
    # the Set-Cookie header itself: HttpOnly, Secure, SameSite=Strict, at most 30 days
    logout(client)
    r = login_remember(client, secret)
    header = [h for h in r.headers.get_list("set-cookie") if h.startswith(REMEMBER + "=")][0]
    assert "HttpOnly" in header and "Secure" in header and "samesite=strict" in header.lower()
    assert f"Max-Age={REMEMBER_SECONDS}" in header and REMEMBER_SECONDS == 30 * 24 * 3600
    # after the 8 hours: the PIN only
    expire_login(client)
    r = client.get("/dashboard", follow_redirects=False)
    assert r.headers["location"] == "/dashboard/unlock"
    page = client.get("/dashboard/unlock").text
    assert "Use my password instead" in page and 'href="/dashboard/login"' in page
    r = unlock(client)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard"
    assert client.get("/dashboard").status_code == 200
    # after 30 minutes without use: the PIN again
    client.clock.tick(31 * 60)
    assert client.get("/dashboard", follow_redirects=False).headers["location"] == (
        "/dashboard/unlock"
    )
    assert unlock(client).headers["location"] == "/dashboard"
    # the password is always offered too: the login page works and links back to the PIN
    logout(client)
    page = client.get("/dashboard/login").text
    assert 'href="/dashboard/unlock"' in page and "Remember this device" in page
    assert login(client, secret).status_code == 303


def test_unlock_makes_a_new_login_cookie(tmp_path):
    client, _secret, _ = ready(tmp_path)
    expire_login(client)
    client.cookies.set("orto_dashboard", "made-up-cookie-from-an-attacker",
                       domain="testserver.local", path="/dashboard")  # fmt: skip
    assert unlock(client).status_code == 303
    assert client.cookies.get("orto_dashboard") != "made-up-cookie-from-an-attacker"
    accounts = client.app.state.accounts
    assert accounts.stage(client.cookies.get("orto_dashboard")) == "full"


def test_five_wrong_pins_forget_the_device(tmp_path):
    client, secret, _ = ready(tmp_path)
    accounts = client.app.state.accounts
    token = client.cookies.get(REMEMBER)
    expire_login(client)
    # a right PIN starts the count again
    for n in range(PIN_TRIES - 1):
        r = unlock(client, OTHER_PIN)
        assert r.status_code == 401 and f"{PIN_TRIES - 1 - n} tr" in r.text
    assert unlock(client).status_code == 303
    expire_login(client)
    for _ in range(PIN_TRIES - 2):
        assert unlock(client, OTHER_PIN).status_code == 401
    assert unlock(client, "1234").status_code == 401  # a badly formed PIN counts too
    assert accounts.count_remembered() == 1
    # the 5th wrong PIN: forgotten, the cookie is cleared
    r = unlock(client, OTHER_PIN)
    assert r.status_code == 401 and "Too many wrong PINs" in r.text
    assert any(h.startswith(REMEMBER + "=") and "Max-Age=0" in h
               for h in r.headers.get_list("set-cookie"))  # fmt: skip
    assert accounts.count_remembered() == 0 and accounts.remembered_devices() == []
    # even with the old cookie value put back, the right PIN does nothing now
    client.cookies.set(REMEMBER, token, domain="testserver.local", path="/dashboard")
    r = unlock(client)
    assert r.status_code == 401 and "orto_dashboard" not in r.headers.get("set-cookie", "")
    assert client.get("/dashboard", follow_redirects=False).headers["location"] == (
        "/dashboard/login"
    )
    # the full login (password + code) still works
    assert login(client, secret).status_code == 303


def test_wrong_pins_count_before_the_check(tmp_path):
    client, _secret, _ = ready(tmp_path)
    accounts = client.app.state.accounts
    token = client.cookies.get(REMEMBER)
    expire_login(client)
    # the 6th try on a device already at 5 is refused before any check, right PIN or not
    k = accounts._hash("remember", token)
    with accounts._tx() as db:
        row = accounts._remember_row(db, k)
        accounts._set_remember_tries(db, k, row, PIN_TRIES, client.clock())
    new, result, _left = accounts.unlock(token, PIN)
    assert new is None and result == "dropped" and accounts.count_remembered() == 0


def test_a_remembered_device_ends_after_30_days(tmp_path):
    client, secret, _ = ready(tmp_path)
    accounts = client.app.state.accounts
    client.clock.tick(29 * 24 * 3600)
    assert unlock(client).headers["location"] == "/dashboard"  # still remembered on day 29
    client.clock.tick(REMEMBER_SECONDS - 29 * 24 * 3600 + 1)  # 30 days since the full login
    r = client.get("/dashboard", follow_redirects=False)
    assert r.headers["location"] == "/dashboard/login"
    r = unlock(client)
    assert r.status_code == 401 and "not remembered" in r.text
    assert accounts.count_remembered() == 0
    # using it did not extend it: only a new full login remembers it again (30 days)
    assert login_remember(client, secret).status_code == 303
    assert accounts.count_remembered() == 1


def test_only_a_keyed_hash_of_the_cookie_is_stored(tmp_path):
    client, _secret, _ = ready(tmp_path)
    accounts = client.app.state.accounts
    token = client.cookies.get(REMEMBER)
    expire_login(client)
    unlock(client)
    unlock(client, OTHER_PIN)
    raw = (tmp_path / "orto_accounts.db").read_bytes()
    wal = tmp_path / "orto_accounts.db-wal"
    raw += wal.read_bytes() if wal.exists() else b""
    assert len(token) >= 40 and token.encode() not in raw
    rows = (
        sqlite3.connect(tmp_path / "orto_accounts.db")
        .execute("SELECT k, pub, label FROM remembered")
        .fetchall()
    )
    assert rows == [(accounts._hash("remember", token), rows[0][1], rows[0][2])]
    assert token not in repr(rows) and PIN.encode() not in raw and OTHER_PIN.encode() not in raw


def test_a_changed_remembered_row_is_refused(tmp_path):
    client, _secret, _ = ready(tmp_path)
    expire_login(client)
    for _ in range(3):
        unlock(client, OTHER_PIN)
    conn = sqlite3.connect(tmp_path / "orto_accounts.db")
    conn.execute("UPDATE remembered SET tries = 0")  # someone tries to get more guesses
    conn.commit()
    conn.close()
    r = unlock(client)
    assert r.status_code == 401 and client.app.state.accounts.count_remembered() == 0


def _ends_every_device(client, secret, do):
    accounts = client.app.state.accounts
    token = client.cookies.get(REMEMBER)
    other = app(client.tmp, ip="10.0.0.7", clock=client.clock)
    assert login_remember(other, secret).status_code == 303
    other_token = other.cookies.get(REMEMBER)
    assert accounts.count_remembered() == 2
    r = do()
    assert accounts.count_remembered() == 0
    for t in (token, other_token):
        assert accounts.unlock(t, PIN)[0] is None and not accounts.remembered(t)
    return r


def test_log_out_everywhere_forgets_every_device(tmp_path):
    client, secret, _ = ready(tmp_path)
    client.tmp = tmp_path

    def do():
        token = page_csrf(client)
        r = form(client, "/dashboard/settings/logout-others", csrf=token)
        return form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"))

    r = _ends_every_device(client, secret, do)
    assert r.headers["location"].endswith("done=others")


def test_password_change_forgets_every_device(tmp_path):
    client, secret, _ = ready(tmp_path)
    client.tmp = tmp_path

    def do():
        token = page_csrf(client)
        r = form(client, "/dashboard/settings/password", csrf=token)
        client.clock.tick()
        new = "a brand new kettle song"
        return form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"),
                    new_password=new, new_password2=new, password=PASSWORD,
                    code=code_now(client, secret))  # fmt: skip

    r = _ends_every_device(client, secret, do)
    assert r.headers["location"].endswith("done=password")


def test_password_reset_forgets_every_device(tmp_path):
    client, secret, _ = ready(tmp_path)
    client.tmp = tmp_path
    accounts = client.app.state.accounts

    def do():
        _to, link = accounts.start_reset(EMAIL)
        client.clock.tick()
        return accounts.reset_password(link, "a brand new kettle song", code_now(client, secret))

    assert _ends_every_device(client, secret, do) == "ok"


def test_pin_change_forgets_every_device_and_can_remember_this_one(tmp_path):
    client, secret, _ = ready(tmp_path)
    client.tmp = tmp_path
    accounts = client.app.state.accounts
    r = _ends_every_device(
        client, secret, lambda: set_pin(client, secret, OTHER_PIN, remember=False)
    )
    assert r.headers["location"].endswith("done=pin")
    # ticking "Remember this device" on the PIN form (password + code were just typed there)
    r = set_pin(client, secret, PIN, remember=True)
    assert r.headers["location"].endswith("done=pin") and accounts.count_remembered() == 1
    expire_login(client)
    assert unlock(client).headers["location"] == "/dashboard"


def test_a_new_device_always_needs_the_full_login(tmp_path):
    client, secret, _ = ready(tmp_path)
    accounts = client.app.state.accounts
    # another device without the cookie: the normal login
    other = app(tmp_path, ip="10.0.0.8", clock=client.clock)
    assert other.get("/dashboard", follow_redirects=False).headers["location"] == (
        "/dashboard/login"
    )
    assert other.get("/dashboard/unlock", follow_redirects=False).headers["location"] == (
        "/dashboard/login"
    )
    assert unlock(other).status_code == 401
    # a made-up cookie is no remembered device
    other.cookies.set(REMEMBER, "made-up-remembered-device-cookie-value-0001",
                      domain="testserver.local", path="/dashboard")  # fmt: skip
    assert unlock(other).status_code == 401 and accounts.count_remembered() == 1
    # a device is remembered only after a full login (not after the password alone)
    half = accounts.login(EMAIL, PASSWORD)
    assert accounts.stage(half) == "second" and accounts.remember_device(half, "x") is None


def test_without_a_pin_remember_needs_a_new_pin_first(tmp_path):
    """No PIN set and no new PIN typed on the code page (Owner, Dec 18: the code page asks
    for one): nothing is remembered, no PIN is saved, the login does not go through."""
    plain = app(tmp_path)
    s2, _ = setup(plain)
    logout(plain)
    r = login_remember(plain, s2)
    assert r.status_code == 400 and 'name="new_pin"' in r.text
    assert not plain.cookies.get(REMEMBER) and not plain.app.state.accounts.has_pin()
    assert plain.get("/dashboard", follow_redirects=False).headers["location"] == (
        "/dashboard/login/second"  # still at the code step
    )


def test_remembered_devices_are_listed_and_removed(tmp_path):
    client, secret, _ = ready(tmp_path)
    accounts = client.app.state.accounts
    other = app(tmp_path, ip="10.0.0.9", clock=client.clock)
    phone = {"User-Agent": "Mozilla/5.0 (iPhone; made-up) Safari/604.1"}
    other.headers.update(phone)
    assert login_remember(other, secret).status_code == 303
    page = client.get("/dashboard/settings/pin").text
    assert page.count('action="/dashboard/settings/devices/remove"') == 2
    assert "(this device)" in page and "iPhone" in page
    pub = [d for d in accounts.remembered_devices() if "iPhone" in d["label"]][0]["pub"]
    token = page_csrf(client, "/dashboard/settings/pin")
    r = form(client, "/dashboard/settings/devices/remove", csrf=token, device=pub)
    assert r.status_code == 200 and "Are you sure?" in r.text
    assert accounts.count_remembered() == 2  # nothing before "Yes"
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"))
    assert r.headers["location"] == "/dashboard/settings/pin?done=device_off"
    assert accounts.count_remembered() == 1
    r = form(client, "/dashboard/settings/devices/remove", csrf=token, device="made-up")
    assert r.headers["location"].endswith("done=gone")
    expire_login(other)
    assert unlock(other).status_code == 401  # the removed phone needs the full login
    # "Forget this device" on the unlock page
    expire_login(client)
    r = form(client, "/dashboard/unlock/forget")
    assert r.status_code == 200 and accounts.count_remembered() == 0


def test_unlock_refuses_other_sites(tmp_path):
    client, _secret, _ = ready(tmp_path)
    expire_login(client)
    evil = {"Origin": "https://evil.test", "Sec-Fetch-Site": "cross-site"}
    assert form(client, "/dashboard/unlock", evil, pin=PIN).status_code == 403
    assert form(client, "/dashboard/unlock/forget", evil).status_code == 403
    no_headers = client.post("/dashboard/unlock", content=f"pin={PIN}", follow_redirects=False,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})  # fmt: skip
    assert no_headers.status_code == 403
    assert client.app.state.accounts.count_remembered() == 1


def test_new_pages_are_strict_no_script_escaped(tmp_path):
    client, _secret, _ = ready(tmp_path)
    for url in ("/dashboard/settings/pin", "/dashboard/settings", "/dashboard/login"):
        r = client.get(url)
        assert r.status_code == 200, url
        assert "default-src 'none'" in r.headers["Content-Security-Policy"]
        assert no_inline_script(r.text) and "style=" not in r.text
    expire_login(client)
    r = client.get("/dashboard/unlock")
    assert r.status_code == 200 and no_inline_script(r.text) and "style=" not in r.text
    assert r.headers["Cache-Control"] == "no-store"
    # a device label is escaped
    accounts = client.app.state.accounts
    unlock(client)
    sid = client.cookies.get("orto_dashboard")
    accounts.remember_device(sid, "<b>evil</b>")
    page = client.get("/dashboard/settings/pin").text
    assert "<b>evil</b>" not in page and "&lt;b&gt;evil&lt;/b&gt;" in page


def test_the_pin_is_never_logged_or_stored_plain(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    client, secret, _ = ready(tmp_path)
    expire_login(client)
    unlock(client, OTHER_PIN)
    unlock(client)
    from orto.audit import AuditLog

    audit = AuditLog(str(tmp_path / "audit.db"), retention_days=None, create=False)
    rules = [r["rule"] for r in audit.query(check="account", limit=200)]
    for rule in ("pin_set", "device_remembered", "pin_failed", "pin_unlock"):
        assert rule in rules, rule
    everything = repr(audit.query(limit=500)) + caplog.text
    assert PIN not in everything and OTHER_PIN not in everything
    assert client.cookies.get(REMEMBER) not in everything
    assert audit.verify()["ok"]
    for name in ("orto_accounts.db", "audit.db"):
        for path in tmp_path.glob(name + "*"):
            data = path.read_bytes()
            assert PIN.encode() not in data and OTHER_PIN.encode() not in data, path


def test_an_old_account_file_without_pin_fields_still_works(tmp_path):
    """Migration: a file from before the PIN (no "remembered" table, no PIN fields in the
    account row) loads as it is, no reset needed; no PIN = everything as before."""
    path = str(tmp_path / "old_accounts.db")
    store = AccountStore(path, audit=None)
    store.scrypt_n = 2**10
    store.create(store.new_setup_code(), EMAIL, PASSWORD)
    store.close()
    conn = sqlite3.connect(path)
    conn.execute("DROP TABLE remembered")
    body = json.loads(conn.execute("SELECT body FROM account").fetchone()[0])
    conn.commit()
    conn.close()
    assert not any(k.startswith("pin") for k in body)  # the old row shape
    store = AccountStore(path, audit=None)
    store.scrypt_n = 2**10
    assert store.email() == EMAIL and not store.has_pin()
    assert store.count_remembered() == 0  # the table is made on open
    assert store.unlock("made-up-remembered-device-cookie-value-0001", PIN) == (None, "gone", 0)
    assert store.login(EMAIL, PASSWORD) is not None  # the password login as before
    store.close()


def test_an_old_dashboard_store_upgrades_without_reset(tmp_path):
    client = app(tmp_path)
    secret, _ = setup(client)
    client.app.state.accounts.close()
    conn = sqlite3.connect(tmp_path / "orto_accounts.db")
    conn.execute("DROP TABLE remembered")
    conn.commit()
    conn.close()
    again = app(tmp_path, clock=client.clock)  # opens the old file (logbook seal and all)
    accounts = again.app.state.accounts
    assert not accounts.has_pin()
    logout_free = again.get("/dashboard", follow_redirects=False)
    assert logout_free.headers["location"] == "/dashboard/login"
    assert login(again, secret).status_code == 303
    assert set_pin(again, secret).headers["location"].endswith("done=pin")
    assert accounts.has_pin() and accounts.count_remembered() == 1


def test_damaged_account_row_with_a_pin_is_refused(tmp_path):
    client, _secret, _ = ready(tmp_path)
    client.app.state.accounts.close()
    conn = sqlite3.connect(tmp_path / "orto_accounts.db")
    body = json.loads(conn.execute("SELECT body FROM account").fetchone()[0])
    body["pin"] = None  # someone removes the PIN outside Orto
    conn.execute("UPDATE account SET body = ?", (json.dumps(body),))
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="changed outside Orto"):
        AccountStore(str(tmp_path / "orto_accounts.db"), audit=None)
