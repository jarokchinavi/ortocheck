"""Only my links (E-LINKS), part B: the dashboard screens "Waiting for you" (held links)
and "Websites". Made-up websites only; nothing is opened."""

from tests.dashboard_kit import (
    ME,
    PASSWORD,
    code_now,
    csrf,
    field,
    form,
    login,
    make_app,
    setup,
    wrong,
)

CARD = """\
helper: shop-bot
job id: shop-2026
job: Answers questions.
mode: enforce
ends on: 2099-12-31
may use search_docs
only my links
"""
DAY = 24 * 3600


def start(tmp_path):
    (tmp_path / "shop.card").write_text(CARD)
    client = make_app(tmp_path)
    secret, _codes = setup(client)
    assert login(client, secret).status_code == 303
    client.app.state.trusted_sites.clock = client.clock
    client.secret = secret
    return client


def act(client, text, approval_id=None):
    body = {"tool": "search_docs", "args": {"text": text}, "helper_id": "shop-bot",
            "session_id": "s1"}  # fmt: skip
    if approval_id:
        body["approval_id"] = approval_id
    return client.post("/check/action", headers=ME, json=body).json()


def sites(client):
    return client.app.state.trusted_sites


def waiting(client):
    return client.get("/dashboard/waiting").text


def password_and_code(client):
    client.clock.tick()
    return {"password": PASSWORD, "code": code_now(client, client.secret)}


def confirm_page(client, url, **fields):
    page = client.get("/dashboard/websites" if "websites" in url else "/dashboard/waiting").text
    r = form(client, url, csrf=csrf(page), **fields)
    assert r.status_code == 200, r.text
    return r.text


def test_buttons_only_for_not_trusted_and_danger_has_none(tmp_path):
    client = start(tmp_path)
    d = act(client, "See brand-new-shop.com/sale")
    assert d["rule"] == "link_not_trusted"
    text = waiting(client)
    assert "brand-new-shop.com" in text and "not on your trusted list" in text
    assert "Allow this once" in text and "Always trust this website" in text
    assert "Yes, allow<" not in text  # no plain Yes for a held link
    # a danger link: reason shown, no new buttons
    d = act(client, "Reset at paypa1.com/reset")
    assert d["rule"] == "link_lookalike" and d["approval_id"] is None
    text = waiting(client)
    assert "Links blocked with no choice" in text and "look-alike" in text
    assert text.count(">Allow this once<") == 1 and text.count(">Always trust this website<") == 1
    assert "paypa1" not in text  # the link itself is never shown


def test_allow_once_asks_are_you_sure_and_frees_one_message(tmp_path):
    client = start(tmp_path)
    text = "Deals at brand-new-shop.com/sale"
    aid = act(client, text)["approval_id"]
    page = waiting(client)
    r = form(client, "/dashboard/waiting/link", csrf=csrf(page), approval_id=aid, choice="once")
    assert "Are you sure?" in r.text and "Yes, allow this once" in r.text
    # no PIN set yet: the password and a code, with a tip to set a PIN
    assert 'name="password"' in r.text and "set a 6-digit PIN" in r.text
    token = field(r.text, "confirm")
    # a wrong csrf and a made-up token do nothing
    assert form(client, "/dashboard/confirm", csrf="x" * 20, confirm=token).status_code == 403
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm="made-up")
    assert r.status_code == 303 and "gone" in r.headers["location"]
    assert act(client, text, aid)["allowed"] is False
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=token, **password_and_code(client))
    assert r.status_code == 303 and "link_once" in r.headers["location"]
    assert act(client, text, aid)["allowed"] is True
    assert act(client, text, aid)["allowed"] is False  # once
    assert sites(client).overview()["trusted"] == []  # still not trusted


def test_plain_yes_is_refused_for_a_held_link(tmp_path):
    client = start(tmp_path)
    aid = act(client, "brand-new-shop.com/sale")["approval_id"]
    page = waiting(client)
    r = form(client, "/dashboard/waiting/answer", csrf=csrf(page), approval_id=aid, answer="yes")
    assert r.status_code == 303 and "gone" in r.headers["location"]


def test_always_trust_needs_password_and_code_and_waits_24_hours(tmp_path):
    client = start(tmp_path)
    text = "Deals at brand-new-shop.com/sale"
    aid = act(client, text)["approval_id"]
    page = waiting(client)
    r = form(client, "/dashboard/waiting/link", csrf=csrf(page), approval_id=aid, choice="trust")
    assert 'name="password"' in r.text and 'name="code"' in r.text
    assert "WARNING" not in r.text
    token = field(r.text, "confirm")
    # no password / wrong code: nothing changes, the token still works afterwards
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=token)
    assert wrong(r, "badcode")
    assert sites(client).overview()["pending"] == []
    r = form(client, "/dashboard/waiting/link", csrf=csrf(page), approval_id=aid, choice="trust")
    token = field(r.text, "confirm")
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=token,
             **password_and_code(client))  # fmt: skip
    assert "link_trust" in r.headers["location"]
    [change] = sites(client).overview()["pending"]
    assert change["host"] == "brand-new-shop.com" and change["kind"] == "trust"
    assert act(client, text)["allowed"] is False  # not yet
    # the token is used up
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=token,
             **password_and_code(client))  # fmt: skip
    assert "gone" in r.headers["location"]
    client.clock.tick(DAY)
    assert act(client, text)["allowed"] is True


def test_blocked_site_warning_comes_before_accepting_and_moves_in_one_step(tmp_path):
    client = start(tmp_path)
    sites(client).block("old-partner.example")
    d = act(client, "old-partner.example/deal")
    assert d["rule"] == "link_site_blocked"
    aid = d["approval_id"]
    page = waiting(client)
    assert "blocked list" in page and "old-partner.example" in page
    r = form(client, "/dashboard/waiting/link", csrf=csrf(page), approval_id=aid, choice="trust")
    assert "WARNING" in r.text and "moves it from the blocked list" in r.text
    assert sites(client).overview()["pending"] == []  # nothing happened yet
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **password_and_code(client))  # fmt: skip
    assert "link_trust" in r.headers["location"]
    [change] = sites(client).overview()["pending"]
    assert change["kind"] == "move"
    assert act(client, "old-partner.example/deal")["allowed"] is False  # blocked for 24 h
    client.clock.tick(DAY)
    view = sites(client).overview()
    assert [t["host"] for t in view["trusted"]] == ["old-partner.example"]
    assert view["blocked"] == []


def test_blocked_list_changed_after_the_page_refuses(tmp_path):
    client = start(tmp_path)
    aid = act(client, "shop-two.example/x")["approval_id"]
    page = waiting(client)
    r = form(client, "/dashboard/waiting/link", csrf=csrf(page), approval_id=aid, choice="trust")
    token = field(r.text, "confirm")
    sites(client).block("shop-two.example")  # changed behind the page
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=token,
             **password_and_code(client))  # fmt: skip
    assert r.status_code == 303
    assert sites(client).overview()["pending"] == []


def test_websites_page_loosening_needs_password_and_code(tmp_path):
    client = start(tmp_path)
    assert "/dashboard/websites" in client.get("/dashboard/assistants").text
    page = client.get("/dashboard/websites").text
    assert "Trusted websites" in page and "Blocked websites" in page
    r = form(client, "/dashboard/websites/add-trusted", csrf=csrf(page), host="Partner.Example")
    assert 'name="password"' in r.text and "partner.example" in r.text
    token = field(r.text, "confirm")
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=token, password=PASSWORD,
             code="000000")  # fmt: skip
    assert wrong(r, "badcode")
    assert sites(client).overview()["pending"] == []
    r = form(client, "/dashboard/websites/add-trusted", csrf=csrf(page), host="partner.example")
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **password_and_code(client))  # fmt: skip
    assert "site_wait" in r.headers["location"]
    page = client.get("/dashboard/websites").text
    assert "partner.example" in page and "Cancel this change" in page
    # cancel it: plain Are you sure, no password
    cid = field(page, "change_id")
    r = form(client, "/dashboard/websites/cancel", csrf=csrf(page), change_id=cid)
    assert 'name="password"' not in r.text
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"))
    assert "site_cancelled" in r.headers["location"]
    assert sites(client).overview()["pending"] == []
    # a bad name is explained, nothing is asked
    r = form(client, "/dashboard/websites/add-trusted", csrf=csrf(page), host="bit.ly")
    assert r.status_code == 400 and "shortener" in r.text


def test_websites_page_stricter_works_at_once(tmp_path):
    client = start(tmp_path)
    store = sites(client)
    store.trust("partner.example")
    client.clock.tick(DAY)
    assert login(client, client.secret).status_code == 303  # a day later: log in again
    page = client.get("/dashboard/websites").text
    assert "partner.example" in page
    # remove trusted: plain are-you-sure, no password, at once
    r = form(client, "/dashboard/websites/remove-trusted", csrf=csrf(page), host="partner.example")
    assert 'name="password"' not in r.text
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"))
    assert "site_now" in r.headers["location"]
    assert store.overview()["trusted"] == []
    # add blocked: same
    r = form(client, "/dashboard/websites/add-blocked", csrf=csrf(page), host="bad.example")
    assert 'name="password"' not in r.text
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"))
    assert "site_now" in r.headers["location"]
    assert [b["host"] for b in store.overview()["blocked"]] == ["bad.example"]
    assert act(client, "bad.example/x")["rule"] == "link_site_blocked"
    # remove blocked is looser: password + code, waits
    page = client.get("/dashboard/websites").text
    r = form(client, "/dashboard/websites/remove-blocked", csrf=csrf(page), host="bad.example")
    assert 'name="password"' in r.text
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **password_and_code(client))  # fmt: skip
    assert "site_wait" in r.headers["location"]
    assert [b["host"] for b in store.overview()["blocked"]] == ["bad.example"]
    assert store.overview()["pending"][0]["kind"] == "unblock"


def test_csrf_login_and_token_checks(tmp_path):
    client = start(tmp_path)
    aid = act(client, "brand-new-shop.com/sale")["approval_id"]
    page = client.get("/dashboard/websites").text
    for url, extra in (
        ("/dashboard/websites/add-trusted", {"host": "partner.example"}),
        ("/dashboard/websites/add-blocked", {"host": "bad.example"}),
        ("/dashboard/websites/remove-trusted", {"host": "partner.example"}),
        ("/dashboard/websites/remove-blocked", {"host": "bad.example"}),
        ("/dashboard/websites/cancel", {"change_id": "sc_0123456789abcdef0123"}),
        ("/dashboard/waiting/link", {"approval_id": aid, "choice": "once"}),
    ):
        assert form(client, url, csrf="wrong" * 8, **extra).status_code == 403, url
        assert form(client, url, headers={"Sec-Fetch-Site": "cross-site"},
                    csrf=csrf(page), **extra).status_code == 403, url  # fmt: skip
    assert sites(client).overview() == {"trusted": [], "blocked": [], "pending": []}
    # another login cannot use this login's token
    r = form(client, "/dashboard/websites/add-blocked", csrf=csrf(page), host="bad.example")
    token = field(r.text, "confirm")
    client.cookies.clear()
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=token)
    assert r.status_code == 403
    assert client.get("/dashboard/websites", follow_redirects=False).status_code == 303
    assert sites(client).overview()["blocked"] == []


def test_client_keeps_the_id_of_a_held_link_through_allow_once(tmp_path):
    """The shipped helper reads the real API answer: the id survives, one use only."""
    import json

    from orto.client import OrtoClient

    c = start(tmp_path)
    text = "Deals at brand-new-shop.com/sale"
    helper = OrtoClient("https://orto.example.test", "t" * 20, helper_id="shop-bot")

    def asked(approval_id=None):
        body = {"tool": "search_docs", "args": {"text": text}, "helper_id": "shop-bot",
                "session_id": "s1"}  # fmt: skip
        if approval_id:
            body["approval_id"] = approval_id
        r = c.post("/check/action", headers=ME, json=body)
        return helper._read("search_docs", json.dumps(r.json()).encode())

    d = asked()
    assert d.state == "blocked" and not d.allowed and d.approval_id
    page = waiting(c)
    r = form(c, "/dashboard/waiting/link", csrf=csrf(page), approval_id=d.approval_id, choice="once")
    token = field(r.text, "confirm")
    form(c, "/dashboard/confirm", csrf=csrf(page), confirm=token, **password_and_code(c))
    assert asked(d.approval_id).allowed is True
    assert asked(d.approval_id).allowed is False
