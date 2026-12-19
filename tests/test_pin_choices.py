"""E-PHONE-LOGIN part 2: the PIN on choices made while logged in. "Yes, allow" (and "Allow
this once" for a held link) = the PIN; loosening (money-limit raise, always trust a website,
off the blocked list) = the PIN and a current code, no password; no PIN set = the password
and a code as before. Made-up data only, a fake clock."""

from tests.dashboard_kit import ADMIN, ME, PASSWORD, code_now, csrf, field, form, page_csrf, wrong
from tests.test_phone_login import OTHER_PIN, PIN, REMEMBER, expire_login, ready, unlock

LINKS_CARD = """\
helper: shop-bot
job id: shop-2026
job: Answers questions.
mode: enforce
ends on: 2099-12-31
may use search_docs
only my links
"""
MONEY = "/dashboard/assistants/shop-bot/money"
DAY = 24 * 3600


def start(tmp_path, links=False):
    if links:
        (tmp_path / "shop.card").write_text(LINKS_CARD)
    client, secret, codes = ready(tmp_path)  # a PIN, and this device remembered
    client.secret, client.codes = secret, codes
    if links:
        client.app.state.trusted_sites.clock = client.clock
    return client


def code(client):
    client.clock.tick()  # a fresh 30-second window (a code works once)
    return code_now(client, client.secret)


def wait_for_close(client):
    d = client.post("/check/action", headers=ME, json={"helper_id": "shop-bot",
                    "tool": "close_account", "args": {"account": "acc-9"}}).json()  # fmt: skip
    assert d["state"] == "waiting"
    return d["approval_id"]


def pending(client):
    r = client.get("/approvals/pending", headers=ADMIN)
    return [a["approval_id"] for a in r.json()["approvals"]]


def yes_page(client, aid, answer="yes"):
    token = page_csrf(client, "/dashboard/waiting")
    r = form(client, "/dashboard/waiting/answer", csrf=token, approval_id=aid, answer=answer)
    assert r.status_code == 200 and "Are you sure?" in r.text
    return token, r.text


def money_page(client, **boxes):
    token = page_csrf(client, MONEY)
    r = form(client, MONEY, csrf=token, currency="EUR", **boxes)
    assert r.status_code == 200 and "Are you sure?" in r.text
    return token, r.text


def confirm(client, token, page, **fields):
    return form(client, "/dashboard/confirm", csrf=token, confirm=field(page, "confirm"), **fields)


def act_link(client, text="Deals at brand-new-shop.com/sale"):
    body = {"tool": "search_docs", "args": {"text": text}, "helper_id": "shop-bot",
            "session_id": "s1"}  # fmt: skip
    return client.post("/check/action", headers=ME, json=body).json()


def link_page(client, aid, choice):
    token = page_csrf(client, "/dashboard/waiting")
    r = form(client, "/dashboard/waiting/link", csrf=token, approval_id=aid, choice=choice)
    assert r.status_code == 200 and "Are you sure?" in r.text
    return token, r.text


def site_page(client, url, host):
    token = page_csrf(client, "/dashboard/websites")
    r = form(client, url, csrf=token, host=host)
    assert r.status_code == 200 and "Are you sure?" in r.text
    return token, r.text


def lower_first(client):
    """The card allows 50 EUR each: lower to 20 first, so 40 is a raise the card allows
    (with a PIN: PIN + code; without: password + code)."""
    token, page = money_page(client, **{"free_each:refund": "20"})
    creds = {"pin": PIN} if 'name="pin"' in page else {"password": PASSWORD}
    r = confirm(client, token, page, code=code(client), **creds)
    assert r.headers["location"] == MONEY + "?done=saved"


def raises(client):
    return [r for s in client.app.state.limit_stores() for r in s.pending()]


def test_yes_allow_asks_the_pin_and_no_block_does_not(tmp_path):
    client = start(tmp_path)
    aid = wait_for_close(client)
    token, page = yes_page(client, aid)
    assert 'name="pin"' in page and 'name="password"' not in page and 'name="code"' not in page
    r = confirm(client, token, page, pin=OTHER_PIN)
    assert wrong(r, "badpin") and pending(client) == [aid]
    r = confirm(client, token, page, pin=PIN)  # the token was used by the wrong try
    assert r.headers["location"] == "/dashboard?done=gone" and pending(client) == [aid]
    token, page = yes_page(client, aid)
    r = confirm(client, token, page, pin=PIN)
    assert r.headers["location"] == "/dashboard/waiting?done=yes" and pending(client) == []
    r = confirm(client, token, page, pin=PIN)  # reuse
    assert r.headers["location"] == "/dashboard?done=gone"
    # "No, block" is stricter: no PIN
    aid = wait_for_close(client)
    token, page = yes_page(client, aid, "no")
    assert 'name="pin"' not in page and 'name="password"' not in page
    assert confirm(client, token, page).headers["location"] == "/dashboard/waiting?done=no"


def test_without_a_pin_yes_asks_password_and_code_with_a_tip(tmp_path):
    from tests.dashboard_kit import make_app, setup

    client = make_app(tmp_path)
    secret, _ = setup(client)
    client.secret = secret
    aid = wait_for_close(client)
    token, page = yes_page(client, aid)
    assert 'name="password"' in page and 'name="code"' in page and 'name="pin"' not in page
    assert "set a 6-digit PIN" in page and 'href="/dashboard/settings/pin"' in page
    r = confirm(client, token, page, pin=PIN)  # no PIN exists: a PIN alone does nothing
    assert wrong(r, "badcode") and pending(client) == [aid]
    token, page = yes_page(client, aid)
    r = confirm(client, token, page, password=PASSWORD, code=code(client))
    assert r.headers["location"].endswith("done=yes")
    # a money raise without a PIN: password + code, as before
    lower_first(client)
    token, page = money_page(client, **{"free_each:refund": "40"})
    assert 'name="password"' in page and 'name="pin"' not in page
    r = confirm(client, token, page, password=PASSWORD, code=code(client))
    assert r.headers["location"].endswith("done=saved") and len(raises(client)) == 1


def test_money_raise_needs_pin_and_code_no_password(tmp_path):
    client = start(tmp_path)
    lower_first(client)
    token, page = money_page(client, **{"free_each:refund": "40"})  # 50 -> 60: a raise
    assert 'name="pin"' in page and 'name="code"' in page and 'name="password"' not in page
    for fields in (
        {"pin": PIN},  # PIN only
        {"code": "x"},  # placeholder, replaced below: code only
        {"password": PASSWORD, "code": "x"},  # the old way: no longer for loosening
        {"pin": OTHER_PIN, "code": "x"},  # wrong PIN, right code
        {"pin": client.codes[0], "code": "x"},  # a backup code never stands in for the PIN
    ):
        if "code" in fields:
            fields["code"] = code(client)
        token, page = money_page(client, **{"free_each:refund": "40"})
        r = confirm(client, token, page, **fields)
        assert wrong(r, "badpin"), fields
        assert raises(client) == []
    # 4 wrong PINs above (a right one starts the count again); this login's own growing
    # wait after wrong tries applies as before
    client.clock.tick(60)
    token, page = money_page(client, **{"free_each:refund": "40"})
    r = confirm(client, token, page, pin=PIN, code=client.codes[1])  # a backup code: fine
    assert r.headers["location"] == MONEY + "?done=saved"
    [waiting] = raises(client)  # the 24-hour wait stays, and it can be cancelled (no PIN)
    assert waiting["seconds_left"] > DAY - 120
    token = page_csrf(client, MONEY)
    r = form(client, "/dashboard/waiting/cancel-raise", csrf=token,
             raise_id=waiting["raise_id"], back="money:shop-bot")  # fmt: skip
    assert 'name="pin"' not in r.text and 'name="password"' not in r.text
    r = confirm(client, token, r.text)
    assert r.headers["location"] == MONEY + "?done=cancelled" and raises(client) == []


def test_lowering_money_limits_takes_the_pin_only(tmp_path):
    """Review finding 18 (Owner, Dec 7): lowering = the PIN + "Are you sure?" (no code)."""
    client = start(tmp_path)
    token, page = money_page(client, **{"free_each:refund": "20"})  # 50 -> 20: stricter
    assert 'name="pin"' in page and 'name="code"' not in page and 'name="password"' not in page
    r = confirm(client, token, page, pin=OTHER_PIN)
    assert wrong(r, "badpin")
    token, page = money_page(client, **{"free_each:refund": "20"})
    r = confirm(client, token, page, pin=PIN)  # no code needed
    assert r.headers["location"] == MONEY + "?done=saved" and raises(client) == []


def test_held_link_allow_once_asks_the_pin(tmp_path):
    client = start(tmp_path, links=True)
    aid = act_link(client)["approval_id"]
    token, page = link_page(client, aid, "once")
    assert 'name="pin"' in page and 'name="password"' not in page
    assert wrong(confirm(client, token, page, pin=OTHER_PIN), "badpin")
    token, page = link_page(client, aid, "once")
    assert confirm(client, token, page, pin=PIN).headers["location"].endswith("link_once")
    assert act_link(client) != {} and client.app.state.trusted_sites.overview()["trusted"] == []


def test_always_trust_and_unblock_need_pin_and_code(tmp_path):
    client = start(tmp_path, links=True)
    sites = client.app.state.trusted_sites
    aid = act_link(client)["approval_id"]
    token, page = link_page(client, aid, "trust")
    assert 'name="pin"' in page and 'name="code"' in page and 'name="password"' not in page
    r = confirm(client, token, page, pin=PIN)  # no code
    assert wrong(r, "badpin") and sites.overview()["pending"] == []
    token, page = link_page(client, aid, "trust")
    r = confirm(client, token, page, pin=PIN, code=code(client))
    assert r.headers["location"].endswith("link_trust")
    [change] = sites.overview()["pending"]
    assert change["host"] == "brand-new-shop.com"  # waits 24 hours as before
    # the Websites page: trust and take off the blocked list = PIN + code
    sites.block("old-partner.example")
    token, page = site_page(client, "/dashboard/websites/remove-blocked", "old-partner.example")
    assert 'name="pin"' in page and 'name="password"' not in page
    r = confirm(client, token, page, password=PASSWORD, code=code(client))
    assert wrong(r, "badpin")
    token, page = site_page(client, "/dashboard/websites/remove-blocked", "old-partner.example")
    r = confirm(client, token, page, pin=PIN, code=code(client))
    assert r.headers["location"].endswith("site_wait")
    token, page = site_page(client, "/dashboard/websites/add-trusted", "new-supplier.example")
    assert 'name="pin"' in page and 'name="code"' in page
    r = confirm(client, token, page, pin=PIN, code=code(client))
    assert r.headers["location"].endswith("site_wait")
    # stricter: at once, nothing asked
    token, page = site_page(client, "/dashboard/websites/add-blocked", "bad-shop.example")
    assert 'name="pin"' not in page and 'name="password"' not in page
    assert confirm(client, token, page).headers["location"].endswith("site_now")


def test_five_wrong_pins_on_these_pages_end_the_login_and_forget_the_device(tmp_path):
    client = start(tmp_path)
    lower_first(client)
    accounts = client.app.state.accounts
    aid = wait_for_close(client)
    for n in range(4):  # across pages: Yes, allow and a money raise
        if n % 2:
            token, page = yes_page(client, aid)
            r = confirm(client, token, page, pin=OTHER_PIN)
        else:
            token, page = money_page(client, **{"free_each:refund": "40"})
            r = confirm(client, token, page, pin=OTHER_PIN, code=code(client))
        assert wrong(r, "badpin")
    sid = client.cookies.get("orto_dashboard")
    token, page = yes_page(client, aid)
    r = confirm(client, token, page, pin=OTHER_PIN)
    assert r.status_code == 401 and "Too many wrong PINs" in r.text
    assert accounts.stage(sid) is None and accounts.count_remembered() == 0
    assert any(h.startswith(REMEMBER + "=") and "Max-Age=0" in h
               for h in r.headers.get_list("set-cookie"))  # fmt: skip
    assert pending(client) == [aid]
    assert client.get("/dashboard", follow_redirects=False).headers["location"] == (
        "/dashboard/login"
    )


def test_wrong_pins_share_one_count_with_the_unlock_page(tmp_path):
    client = start(tmp_path)
    accounts = client.app.state.accounts
    aid = wait_for_close(client)
    for _ in range(3):
        token, page = yes_page(client, aid)
        confirm(client, token, page, pin=OTHER_PIN)
    expire_login(client)
    assert unlock(client, OTHER_PIN).status_code == 401  # the 4th
    r = unlock(client, OTHER_PIN)  # the 5th: forgotten
    assert "Too many wrong PINs" in r.text and accounts.count_remembered() == 0


def test_csrf_and_other_logins_tokens_are_refused(tmp_path):
    client = start(tmp_path)
    aid = wait_for_close(client)
    token, page = yes_page(client, aid)
    assert form(client, "/dashboard/confirm", csrf="x" * 43, confirm=field(page, "confirm"),
                pin=PIN).status_code == 403  # fmt: skip
    from tests.dashboard_kit import login, make_app

    second = make_app(tmp_path, https=True, ip="10.0.0.5", clock=client.clock)
    assert login(second, client.secret).status_code == 303
    r = form(second, "/dashboard/confirm", csrf=page_csrf(second), confirm=field(page, "confirm"),
             pin=PIN)  # fmt: skip
    assert r.headers["location"] == "/dashboard?done=gone" and pending(client) == [aid]
    assert confirm(client, token, page, pin=PIN).headers["location"].endswith("done=yes")


def test_other_settings_still_ask_the_password(tmp_path):
    client = start(tmp_path)
    token = page_csrf(client)
    for choice in ("password", "pin", "backup-codes", "authenticator"):
        r = form(client, f"/dashboard/settings/{choice}", csrf=token)
        assert 'name="password"' in r.text and 'name="pin"' not in r.text, choice
    r = form(client, "/dashboard/settings/logout-others", csrf=token)
    assert 'name="password"' not in r.text and 'name="pin"' not in r.text
    # the PIN never replaces the password there
    r = form(client, "/dashboard/settings/backup-codes", csrf=token)
    r = confirm(client, token, r.text, pin=PIN, code=code(client))
    assert wrong(r, "badcode")
    assert csrf(client.get("/dashboard/settings").text)
