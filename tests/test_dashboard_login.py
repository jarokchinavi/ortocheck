"""D6a: the business's own dashboard login, the dashboard shell and its attacks.
Made-up data only; no email is sent (MemoryMailer)."""

import re

from orto.job_card.accounts import AccountStore
from tests.conftest import API_TOKEN
from tests.dashboard_kit import (
    ADMIN,
    EMAIL,
    ME,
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



def no_inline_script(text: str) -> bool:
    """Pages run no inline script. Only Orto's own same-origin script files may be loaded."""
    return not re.search(r"<script(?![^>]*\bsrc=\"/dashboard/(assets/|alerts-worker\.js))", text.lower())

def test_first_start_prints_a_one_time_setup_code(tmp_path, capsys):
    client = make_app(tmp_path)
    printed = capsys.readouterr().err
    assert "Orto dashboard, first start" in printed and "/dashboard/setup" in printed
    code = [line.strip() for line in printed.splitlines() if line.startswith("    ")][0]
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard/setup"
    # wrong code, weak password, mismatch: refused, nothing made
    r = form(client, "/dashboard/setup", setup_code="0-0-0-0", email=EMAIL, password=PASSWORD,
             password2=PASSWORD)  # fmt: skip
    assert r.status_code == 400 and "setup code" in r.text
    for weak in ("short", "aaaaaaaaaaaaaaaa", "password1234", "owner@shop.test-and-more"):
        r = form(client, "/dashboard/setup", setup_code=code, email=EMAIL, password=weak,
                 password2=weak)  # fmt: skip
        assert r.status_code == 400, weak
    assert not client.app.state.accounts.exists()
    # the printed code works, once
    r = form(client, "/dashboard/setup", setup_code=code, email=EMAIL, password=PASSWORD,
             password2=PASSWORD)  # fmt: skip
    assert r.status_code == 303 and client.app.state.accounts.exists()
    r = form(client, "/dashboard/setup", setup_code=code, email="b@shop.test", password=PASSWORD,
             password2=PASSWORD)  # fmt: skip
    assert r.status_code == 303 and r.headers["location"] == "/dashboard/login"
    assert client.app.state.accounts.email() == EMAIL
    assert client.app.state.accounts.new_setup_code() is None  # no new code once made


def test_password_is_hashed_with_scrypt_and_secrets_are_not_in_the_file(tmp_path):
    client = make_app(tmp_path)
    secret, codes = setup(client)
    raw = (tmp_path / "orto_accounts.db").read_bytes()
    assert PASSWORD.encode() not in raw and secret.encode() not in raw
    assert not any(c.encode() in raw for c in codes)
    assert b"scrypt$" in raw
    assert oct((tmp_path / "orto_accounts.db.key").stat().st_mode & 0o777) == "0o600"


def test_full_login_and_cookie_flags(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    r = form(client, "/dashboard/login", email=EMAIL, password=PASSWORD)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard/login/second"
    cookie = r.headers["set-cookie"]
    assert "HttpOnly" in cookie and "samesite=strict" in cookie.lower()
    assert "Path=/dashboard" in cookie and "Secure" not in cookie
    # half logged in: no dashboard yet
    assert client.get("/dashboard", follow_redirects=False).headers["location"] == (
        "/dashboard/login/second"
    )
    assert client.get("/dashboard/logbook", follow_redirects=False).status_code == 303
    page = client.get("/dashboard/login/second").text
    from tests.dashboard_kit import code_now

    r = form(client, "/dashboard/login/second", csrf=csrf(page), code=code_now(client, secret))
    assert r.status_code == 303 and r.headers["location"] == "/dashboard"
    html = client.get("/dashboard").text
    for item in ("Changes map", "Assistants &amp; rules", "Logbook", "Reports"):
        assert item in html


def test_cookie_is_secure_over_https(tmp_path):
    client = make_app(tmp_path, https=True)
    secret, _ = setup(client)
    r = form(client, "/dashboard/login", email=EMAIL, password=PASSWORD)
    assert "Secure" in r.headers["set-cookie"]


def test_admin_token_is_not_a_dashboard_login(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    r = form(client, "/dashboard/login", email=EMAIL, password=API_TOKEN)
    assert r.status_code == 401
    r = client.get("/dashboard", headers=ADMIN, follow_redirects=False)
    assert r.headers["location"] == "/dashboard/login"
    # the old /approvals page no longer takes the admin token once the account exists
    r = form(client, "/approvals/login", token=API_TOKEN)
    assert r.status_code == 403 and "moved" in r.text
    assert client.get("/approvals").status_code == 403
    # the JSON API keeps working with the admin token (automation)
    assert client.get("/approvals/pending", headers=ADMIN).status_code == 200
    assert client.get("/approvals/pending", headers=ME).status_code == 403


def test_brute_force_gets_a_growing_wait(tmp_path):
    client = make_app(tmp_path, ip="10.0.0.9")
    secret, _ = setup(client)
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    for _ in range(5):
        assert (
            form(client, "/dashboard/login", email=EMAIL, password="wrong-" * 3).status_code == 401
        )
    # now even the right password must wait
    assert form(client, "/dashboard/login", email=EMAIL, password=PASSWORD).status_code == 429
    client.clock.tick(1.5)  # the first wait is 1 second
    assert form(client, "/dashboard/login", email=EMAIL, password="wrong-" * 3).status_code == 401
    # the wait doubles with each wrong try: now 2 seconds
    client.clock.tick(1.5)
    assert form(client, "/dashboard/login", email=EMAIL, password=PASSWORD).status_code == 429
    client.clock.tick(1)
    assert form(client, "/dashboard/login", email=EMAIL, password="wrong-" * 3).status_code == 401
    client.clock.tick(3)  # 4 seconds now
    assert form(client, "/dashboard/login", email=EMAIL, password=PASSWORD).status_code == 429
    # another address is not blocked by this one (yet)
    other = make_app(tmp_path, ip="10.0.0.10", clock=client.clock)
    assert login(other, secret).status_code == 303


def test_many_wrong_tries_in_total_hide_wrong_passwords_but_never_lock_out(tmp_path):
    client = make_app(tmp_path, ip="10.1.0.1")
    secret, _ = setup(client)
    for n in range(10):
        c = make_app(tmp_path, ip=f"10.2.0.{n}", clock=client.clock)
        r = form(c, "/dashboard/login", email=EMAIL, password="nope" * 4)
        assert r.status_code == (401 if n < 9 else 303)  # the 10th is already hidden
    # a wrong password from an unknown device now looks like a right one (a second step
    # that never works), so a guess is not revealed
    other = make_app(tmp_path, ip="10.3.0.2", clock=client.clock)
    r = form(other, "/dashboard/login", email=EMAIL, password="nope" * 4)
    assert r.headers["location"] == "/dashboard/login/second"
    page = other.get("/dashboard/login/second").text
    other.clock.tick()
    r = form(other, "/dashboard/login/second", csrf=csrf(page), code=code_now(other, secret))
    assert r.status_code == 401
    # the right password and a right code still work, from a new address and device
    fresh = make_app(tmp_path, ip="10.3.0.1", clock=client.clock)
    assert login(fresh, secret).status_code == 303


def test_unknown_email_and_wrong_password_look_the_same(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    a = form(client, "/dashboard/login", email="nobody@shop.test", password=PASSWORD)
    b = form(client, "/dashboard/login", email=EMAIL, password="not the password at all")
    # the page shows back the email that was typed (nothing else may differ)
    blank = lambda text: re.sub(r'(name="email"[^>]*?) value="[^"]*"', r"\1", text)  # noqa: E731
    assert a.status_code == b.status_code == 401 and blank(a.text) == blank(b.text)


def test_wrong_password_keeps_the_email_but_never_sends_a_password_back(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    r = form(client, "/dashboard/login", email=EMAIL, password="not-the-password-xyz-123")
    assert r.status_code == 401
    assert f'value="{EMAIL}"' in r.text  # no retyping of the email
    assert "not-the-password-xyz-123" not in r.text  # a password is never echoed


def test_setup_mistake_keeps_the_boxes_that_are_not_passwords(tmp_path):
    client = make_app(tmp_path)
    r = form(client, "/dashboard/setup", setup_code="abc", email="me@shop.test",
             password="a-long-password-1", password2="a-different-one-2",
             name="Sam", company="Sam's Shop")  # fmt: skip
    assert r.status_code == 400 and "not the same" in r.text
    for kept in ('value="abc"', 'value="me@shop.test"', 'value="Sam"', "Sam&#x27;s Shop"):
        assert kept in r.text
    assert "a-long-password-1" not in r.text and "a-different-one-2" not in r.text


def test_every_password_page_gets_the_show_button_script(tmp_path):
    client = make_app(tmp_path)
    page = client.get("/dashboard/setup")
    assert 'src="/dashboard/assets/showpw.js"' in page.text
    assert "script-src 'self'" in page.headers["Content-Security-Policy"]
    script = client.get("/dashboard/assets/showpw.js")
    assert script.status_code == 200 and "Show" in script.text
    assert script.headers["Content-Security-Policy"] == "default-src 'none'"


def test_session_fixation_a_cookie_from_before_never_becomes_a_login(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    client.cookies.set("orto_dashboard", "made-up-cookie-from-an-attacker",
                       domain="testserver.local", path="/dashboard")  # fmt: skip
    assert login(client, secret).status_code == 303
    assert client.cookies.get("orto_dashboard") != "made-up-cookie-from-an-attacker"
    # the half-done ("second step") cookie stops working once the second step is done
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    r = form(client, "/dashboard/login", email=EMAIL, password=PASSWORD)
    half = client.cookies.get("orto_dashboard")
    page = client.get("/dashboard/login/second").text
    from tests.dashboard_kit import code_now

    form(client, "/dashboard/login/second", csrf=csrf(page), code=code_now(client, secret))
    full = client.cookies.get("orto_dashboard")
    assert r.status_code == 303 and half != full
    accounts = client.app.state.accounts
    assert accounts.stage(half) is None and accounts.stage(full) == "full"


def test_cookies_after_logout_are_dead(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    old = client.cookies.get("orto_dashboard")
    token = page_csrf(client)
    r = form(client, "/dashboard/logout", csrf=token)
    assert r.status_code == 303 and "orto_dashboard=" in r.headers["set-cookie"]
    client.cookies.set("orto_dashboard", old, domain="testserver.local", path="/dashboard")
    assert (
        client.get("/dashboard", follow_redirects=False).headers["location"] == "/dashboard/login"
    )
    r = form(client, "/dashboard/settings/logout-others", csrf=token)
    assert r.status_code == 403
    assert client.app.state.accounts.count_logins() == 0


def test_idle_and_old_logins_end(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    client.clock.tick(31 * 60)  # 31 minutes without use
    assert (
        client.get("/dashboard", follow_redirects=False).headers["location"] == "/dashboard/login"
    )


def test_csrf_and_other_sites_are_refused(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    token = page_csrf(client)
    assert form(client, "/dashboard/settings/logout-others").status_code == 403
    assert form(client, "/dashboard/settings/logout-others", csrf="made-up").status_code == 403
    evil = {"Origin": "https://evil.test"}
    assert form(client, "/dashboard/settings/logout-others", evil, csrf=token).status_code == 403
    cross = {"Sec-Fetch-Site": "cross-site"}
    assert form(client, "/dashboard/settings/logout-others", cross, csrf=token).status_code == 403
    assert form(client, "/dashboard/login", evil, email=EMAIL, password=PASSWORD).status_code == 403
    same = {"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"}
    r = form(client, "/dashboard/settings/logout-others", same, csrf=token)
    assert r.status_code == 200 and "Are you sure?" in r.text
    # no CORS on the dashboard
    r = client.options("/dashboard/login", headers={"Origin": "https://evil.test",
                       "Access-Control-Request-Method": "POST"})  # fmt: skip
    assert "access-control-allow-origin" not in r.headers


def test_pages_are_strict_no_script_escaped(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    for url in ("/dashboard", "/dashboard/logbook", "/dashboard/waiting", "/dashboard/settings",
                "/dashboard/assistants", "/dashboard/reports", "/dashboard/login"):  # fmt: skip
        r = client.get(url)
        assert r.status_code == 200, url
        csp = r.headers["Content-Security-Policy"]
        assert "default-src 'none'" in csp and "unsafe-inline" not in csp
        assert no_inline_script(r.text) and "style=" not in r.text
        assert r.headers["Cache-Control"] == "no-store" and r.headers["X-Frame-Options"] == "DENY"
    css = client.get("/dashboard/style.css")
    assert (
        css.status_code == 200
        and "#040706" in css.text
        and "text/css" in css.headers["content-type"]
    )


def test_confirm_tokens_work_once_and_only_for_their_login(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    d = client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                    "tool": "close_account", "args": {"account": "acc-7"}}).json()  # fmt: skip
    assert d["state"] == "waiting"
    token = page_csrf(client, "/dashboard/waiting")
    r = form(client, "/dashboard/waiting/answer", csrf=token, approval_id=d["approval_id"],
             answer="yes")  # fmt: skip
    assert r.status_code == 200 and "Are you sure?" in r.text
    confirm = field(r.text, "confirm")
    # nothing changed before "Yes"
    assert len(client.get("/approvals/pending", headers=ADMIN).json()["approvals"]) == 1
    # another login cannot use this confirm token
    other = make_app(tmp_path, ip="10.0.0.2", clock=client.clock)
    assert login(other, secret).status_code == 303
    r = form(other, "/dashboard/confirm", csrf=page_csrf(other), confirm=confirm)
    assert r.headers["location"] == "/dashboard?done=gone"
    client.clock.tick()  # no PIN set: "Yes, allow" asks the password and a code
    r = form(client, "/dashboard/confirm", csrf=token, confirm=confirm, password=PASSWORD,
             code=code_now(client, secret))  # fmt: skip
    assert r.headers["location"] == "/dashboard/waiting?done=yes"
    r = form(client, "/dashboard/confirm", csrf=token, confirm=confirm)  # reuse
    assert r.headers["location"] == "/dashboard?done=gone"
    ok = client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                     "tool": "close_account", "args": {"account": "acc-7"},
                     "approval_id": d["approval_id"]}).json()  # fmt: skip
    assert ok["allowed"] is True


def test_confirm_tokens_expire(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    token = page_csrf(client)
    r = form(client, "/dashboard/settings/logout-others", csrf=token)
    client.clock.tick(301)
    token = page_csrf(client)  # (the page use keeps the login alive)
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"))
    assert r.headers["location"] == "/dashboard?done=gone"


def test_no_on_a_waiting_action_and_status_words(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    d = client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                    "tool": "close_account", "args": {"account": "acc-8"}}).json()  # fmt: skip
    client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                "tool": "delete_everything", "args": {}})  # fmt: skip
    client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                "tool": "search_docs", "args": {"q": "hours"}})  # fmt: skip
    html = client.get("/dashboard").text
    assert "Waiting for you (1)" in html
    assert "Today: 1 allowed, 1 blocked. Waiting now: 1" in html
    token = page_csrf(client, "/dashboard/waiting")
    r = form(client, "/dashboard/waiting/answer", csrf=token, approval_id=d["approval_id"],
             answer="no")  # fmt: skip
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"))
    assert r.headers["location"] == "/dashboard/waiting?done=no"
    log = client.get("/dashboard/logbook").text
    for word in ("Blocked", "Allowed", "Waiting for you", "You said no", "Account"):
        assert f">{word}</td>" in log, word
    assert "not_on_job_card" not in log  # status words and plain reasons, never codes
    assert log.index(">You said no</td>") < log.index(">Waiting for you</td>")  # newest first
    blocked = client.get("/dashboard/logbook?show=blocked").text
    assert ">Allowed</td>" not in blocked


def test_every_account_event_is_logged_without_secrets(tmp_path):
    client = make_app(tmp_path)
    secret, codes = setup(client)
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    form(client, "/dashboard/login", email=EMAIL, password="wrong wrong wrong")
    login(client, secret)
    from orto.audit import AuditLog

    audit = AuditLog(str(tmp_path / "audit.db"), retention_days=None, create=False)
    rows = [r for r in audit.query(check="account", limit=50)]
    rules = [r["rule"] for r in rows]
    for rule in ("setup_code_new", "account_created", "two_step_on", "login", "logout",
                 "login_failed"):  # fmt: skip
        assert rule in rules, rule
    text = repr(audit.query(limit=200))
    assert EMAIL not in text and PASSWORD not in text and secret not in text
    assert audit.verify()["ok"]


def test_a_changed_account_row_is_refused(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    accounts = client.app.state.accounts
    accounts.close()
    import json
    import sqlite3

    conn = sqlite3.connect(tmp_path / "orto_accounts.db")
    body = json.loads(conn.execute("SELECT body FROM account").fetchone()[0])
    body["pw"] = "scrypt$1024$8$1$AAAA$AAAA"  # someone puts their own hash in
    conn.execute("UPDATE account SET body = ?", (json.dumps(body),))
    conn.commit()
    conn.close()
    import pytest

    with pytest.raises(ValueError, match="changed outside Orto"):
        AccountStore(str(tmp_path / "orto_accounts.db"), audit=None)


def test_referrer_policy_keeps_origin_for_own_forms():
    """Referrer-Policy no-referrer makes Chrome send `Origin: null` on the dashboard's own form
    posts, which same_site() refuses (nobody could log in). same-origin keeps the real Origin
    for our own posts and still sends nothing to other sites."""
    from orto_api.app import approvals_page, dashboard

    assert dashboard.HEADERS["Referrer-Policy"] == "same-origin"
    assert approvals_page.HEADERS["Referrer-Policy"] == "same-origin"


def test_home_counts_a_repeated_ask_once_and_the_wait_timer_is_not_reset(tmp_path):
    import re

    client = make_app(tmp_path)
    setup(client)
    client.app.state.approvals.clock = client.clock  # the test's own clock

    def ask():
        return client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                           "tool": "close_account", "args": {"account": "acc-9"}}).json()  # fmt: skip

    first = ask()
    client.clock.tick(8 * 60)
    second = ask()  # the same action again: the same waiting item, the same timer
    assert second["approval_id"] == first["approval_id"]
    html = client.get("/dashboard").text
    assert "Waiting for you (1)" in html
    assert "22 minutes left" in html  # 30 minutes from the first ask, not from the second
    # the same ask twice is one waiting item and one decision on the home line
    assert re.search(r"Waiting now: 1 \(the same ask repeated counts once", html)
