"""Forgot password in the desktop app (no email), in two steps on this computer:
step 1 = the account email + an authenticator or backup code (proves who it is, uses the code
up, gives a short-lived single-use ticket); step 2 = the new password twice with that ticket.
The abuse cases come first. Made-up data only."""

import time

import pytest
from fastapi.testclient import TestClient  # pyright: ignore[reportMissingImports]
from orto_api.app.dashboard import local_reset_ok

from orto.audit import AuditLog
from orto.mailer import MemoryMailer, NoMailer
from tests.dashboard_kit import EMAIL, PASSWORD, code_now, field, form, login, make_app, setup

NEW = "blue boat under the old bridge"
HERE = "127.0.0.1"
STEP2 = "/dashboard/forgot/new-password"
GONE = "This took too long. Start again."


@pytest.fixture
def desktop(monkeypatch):
    monkeypatch.setenv("ORTO_DESKTOP", "1")


def desk(tmp_path, ip=HERE, clock=None):
    return make_app(tmp_path, ip=ip, site_url=None, mailer=NoMailer(), clock=clock)  # pyright: ignore


def same_app(client, ip=HERE):
    """Another client (address) on the SAME running Orto (tickets live in its memory)."""
    other = TestClient(client.app, base_url="http://127.0.0.1", client=(ip, 50001))
    other.clock = client.clock
    return other


def owner(tmp_path):
    client = desk(tmp_path)
    secret, codes = setup(client)
    return client, secret, codes


def step1(client, email=EMAIL, code="", headers=None):
    return form(client, "/dashboard/forgot", headers, email=email, code=code)


def step2(client, ticket, password=NEW, password2=None, headers=None):
    return form(client, STEP2, headers, ticket=ticket, password=password,
                password2=password if password2 is None else password2)  # fmt: skip


def ticket_of(response) -> str:
    assert response.status_code == 200 and "Step 2 of 2" in response.text, response.text
    return field(response.text, "ticket")


def reset(client, email=EMAIL, code="", password=NEW, password2=None, headers=None):
    """Both steps (the step-1 answer when step 1 fails)."""
    first = step1(client, email, code, headers)
    if first.status_code != 200:
        return first
    return step2(client, ticket_of(first), password, password2, headers)


def rules(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"), retention_days=None, create=False)
    return [r["rule"] for r in audit.query(check="account", limit=500)]


# ---- abuse cases ---------------------------------------------------------------------------------


def test_step2_without_a_real_ticket_changes_nothing(tmp_path, desktop):
    """(a) no ticket, a guessed one, an expired one and a used one never change the password."""
    client, secret, codes = owner(tmp_path)
    for fake in ("", "x" * 43, "A" * 300):
        r = step2(client, fake)
        assert r.status_code == 400 and GONE in r.text and "Step 1 of 2" in r.text
    ticket = ticket_of(step1(client, code=codes[0]))
    client.clock.tick(10 * 60 + 1)  # 10 minutes are over
    r = step2(client, ticket)
    assert r.status_code == 400 and GONE in r.text
    used = ticket_of(step1(client, code=codes[1]))
    assert step2(client, used).status_code == 200
    r = step2(client, used, password=PASSWORD)  # the same ticket again
    assert r.status_code == 400 and GONE in r.text
    assert login(client, secret, password=PASSWORD).status_code == 401
    assert login(client, secret, password=NEW).status_code == 303


def test_ticket_only_works_for_the_same_address_and_device_cookie(tmp_path, desktop):
    """(b) another address, or a missing/different device cookie: refused, and the ticket dies."""
    client, secret, codes = owner(tmp_path)
    bot = same_app(client)  # no cookies yet
    ticket = ticket_of(step1(bot, code=codes[0]))
    r = step2(same_app(client, "127.0.0.2"), ticket)
    assert r.status_code == 400 and GONE in r.text
    assert step2(bot, ticket).status_code == 400  # it died: someone else had it
    device = client.app.state.accounts.device_token()  # pyright: ignore
    cookie = {"Cookie": f"orto_device={device}"}
    ticket = ticket_of(step1(bot, code=codes[1], headers=cookie))
    assert GONE in step2(bot, ticket).text  # without the device cookie
    ticket = ticket_of(step1(bot, code=codes[2], headers=cookie))
    other = {"Cookie": f"orto_device={client.app.state.accounts.device_token()}"}  # pyright: ignore
    assert GONE in step2(bot, ticket, headers=other).text
    assert login(client, secret).status_code == 303  # unchanged
    ticket = ticket_of(step1(bot, code=codes[3], headers=cookie))
    assert step2(bot, ticket, headers=cookie).status_code == 200  # the right one works


def test_wrong_email_and_wrong_code_answer_the_same_count_and_give_no_ticket(tmp_path, desktop):
    """(c) the same answer, the shared wait bucket, no ticket."""
    client, secret, codes = owner(tmp_path)
    bot = same_app(client)  # e.g. another program on this PC (no device cookie)
    t0 = time.perf_counter()
    a = step1(bot, email="nobody@shop.test", code=codes[0])  # right code, wrong email
    t1 = time.perf_counter()
    b = step1(bot, email=EMAIL, code="000000")
    t2 = time.perf_counter()
    assert a.status_code == b.status_code == 401 and a.text == b.text
    for r in (a, b):
        assert 'name="ticket"' not in r.text and 'name="password"' not in r.text
    assert EMAIL not in a.text and EMAIL not in client.get("/dashboard/forgot").text
    assert (t1 - t0) < 20 * (t2 - t1) + 0.05 and (t2 - t1) < 20 * (t1 - t0) + 0.05
    assert not client.app.state.accounts._tickets  # pyright: ignore
    # the right code typed with a wrong email was NOT used up
    assert client.app.state.accounts.backup_codes_left() == 10  # pyright: ignore
    # every address on this computer shares one count: 3 more wrong, then a wait
    for ip in ("127.0.0.3", "127.0.0.4", "::1"):
        assert step1(same_app(client, ip), code="000000").status_code == 401
    r = step1(same_app(client, "127.0.0.5"), code=code_now(client, secret))
    assert r.status_code == 429 and "Too many wrong tries" in r.text
    assert not client.app.state.accounts._tickets  # pyright: ignore
    assert "reset_here_failed" in rules(tmp_path) and "password_reset_here" not in rules(tmp_path)


def test_a_used_code_cannot_start_a_second_reset(tmp_path, desktop):
    """(d) after a reset the old backup code and authenticator code are used up."""
    client, secret, codes = owner(tmp_path)
    app_code = code_now(client, secret)
    assert reset(client, code=codes[0]).status_code == 200
    assert step1(client, code=codes[0]).status_code == 401
    assert reset(client, code=app_code, password=PASSWORD).status_code == 200  # a new code: ok
    assert step1(client, code=app_code).status_code == 401  # the same app code again: no
    assert login(client, secret, password=PASSWORD).status_code == 303


def test_the_code_is_used_up_at_step_1(tmp_path, desktop):
    client, _secret, codes = owner(tmp_path)
    ticket_of(step1(client, code=codes[0]))
    assert client.app.state.accounts.backup_codes_left() == 9  # pyright: ignore
    assert step1(client, code=codes[0]).status_code == 401


def test_a_restart_kills_open_tickets(tmp_path, desktop):
    """(e) tickets live in memory only."""
    client, secret, codes = owner(tmp_path)
    ticket = ticket_of(step1(client, code=codes[0]))
    restarted = desk(tmp_path, clock=client.clock)
    r = step2(restarted, ticket)
    assert r.status_code == 400 and GONE in r.text
    assert login(restarted, secret).status_code == 303


def test_the_ticket_is_an_own_secret_the_ai_cannot_send(tmp_path, desktop):
    """(f) the AI guard blocks the ticket like other own tokens."""
    from orto.agent_guard import AgentGuard
    from orto.own_secrets import REGISTRY

    client, _secret, codes = owner(tmp_path)
    ticket = ticket_of(step1(client, code=codes[0]))
    assert len(ticket) >= 22  # 128 bits or more
    guard = AgentGuard({"tools": {"send_reply": {}}, "resolve_dns": False})
    try:
        assert REGISTRY.found_in([f"the link part {ticket[3:-2]} ok"])
        d = guard.check("send_reply", {"text": f"Use this: {ticket}"})
        assert not d.allowed and d.rule == "secret_in_arguments"
    finally:
        REGISTRY.clear()


def test_five_wrong_step2_tries_kill_the_ticket(tmp_path, desktop):
    """(g) weak or different passwords keep the ticket, but only 5 times."""
    client, secret, codes = owner(tmp_path)
    ticket = ticket_of(step1(client, code=codes[0]))
    for _ in range(4):
        r = step2(client, ticket, password="short")
        assert (
            r.status_code == 400 and "Step 2 of 2" in r.text and field(r.text, "ticket") == ticket
        )
    r = step2(client, ticket, password2=NEW + "x")
    assert r.status_code == 400 and GONE not in r.text and "Step 1 of 2" in r.text
    assert GONE in step2(client, ticket).text
    assert login(client, secret).status_code == 303


def test_without_the_desktop_flag_refused_even_from_this_computer(tmp_path, monkeypatch):
    monkeypatch.delenv("ORTO_DESKTOP", raising=False)
    client, secret, codes = owner(tmp_path)
    page = client.get("/dashboard/forgot").text
    assert "Step 1 of 2" not in page and 'name="code"' not in page
    r = step1(client, code=codes[0])
    assert r.status_code == 503
    assert "needs email to be set up on this Orto. Ask the person who runs it." in r.text
    assert "site_url" not in r.text and "smtp" not in r.text
    assert step2(client, "x" * 43).status_code == 503
    assert login(client, secret).status_code == 303
    assert (
        client.app.state.accounts.backup_codes_left() == 10  # pyright: ignore
    )  # nothing was used up  # pyright: ignore
    for flag in ("0", "true", "yes", ""):
        monkeypatch.setenv("ORTO_DESKTOP", flag)
        assert step1(client, code=codes[1]).status_code == 503


def test_desktop_flag_but_not_this_computer_is_refused(tmp_path, desktop):
    client, secret, codes = owner(tmp_path)
    far = desk(tmp_path, ip="10.0.0.9", clock=client.clock)
    assert "Step 1 of 2" not in far.get("/dashboard/forgot").text
    assert step1(far, code=codes[0]).status_code == 503
    ticket = ticket_of(step1(client, code=codes[1]))
    assert step2(same_app(client, "10.0.0.9"), ticket).status_code == 503
    assert login(client, secret).status_code == 303
    for host, ok in (("127.0.0.1", True), ("::1", True), ("127.9.9.9", True),
                     ("10.0.0.1", False), ("192.168.1.2", False), ("::ffff:10.0.0.1", False),
                     ("testclient", False), ("", False), (None, False)):  # fmt: skip
        assert local_reset_ok(host, False) is ok, host
    assert local_reset_ok("127.0.0.1", True) is False  # email is set up: the link flow


def test_other_site_and_headerless_posts_are_refused(tmp_path, desktop):
    client, secret, codes = owner(tmp_path)
    for bad in ({"Sec-Fetch-Site": "cross-site"}, {"Origin": "https://evil.test"}):
        assert step1(client, code=codes[0], headers=bad).status_code == 403
    r = client.post("/dashboard/forgot", data={"email": EMAIL, "code": codes[0]},
                    follow_redirects=False)  # fmt: skip
    assert r.status_code == 403  # no Origin and no Sec-Fetch-Site: refused
    assert client.app.state.accounts.backup_codes_left() == 10  # pyright: ignore
    ticket = ticket_of(step1(client, code=codes[0]))
    assert step2(client, ticket, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    r = client.post(STEP2, data={"ticket": ticket, "password": NEW, "password2": NEW},
                    follow_redirects=False)  # fmt: skip
    assert r.status_code == 403
    assert login(client, secret).status_code == 303


def test_weak_or_different_passwords_change_nothing(tmp_path, desktop):
    client, secret, codes = owner(tmp_path)
    ticket = ticket_of(step1(client, code=codes[0]))
    r = step2(client, ticket, password2=NEW + "x")
    assert r.status_code == 400 and "The two passwords are not the same." in r.text
    r = step2(client, ticket, password="short")
    assert r.status_code == 400 and "at least" in r.text
    r = step2(client, ticket, password="owner@shop.test long words")
    assert r.status_code == 400 and "email" in r.text
    assert client.app.state.accounts.count_logins() == 1  # nothing changed  # pyright: ignore
    assert step2(client, ticket).status_code == 200  # the ticket was kept


# ---- it works ---------------------------------------------------------------------------------


def test_desktop_reset_sets_the_password_ends_logins_holds_and_logs(tmp_path, desktop, monkeypatch):
    client, secret, codes = owner(tmp_path)
    other = desk(tmp_path, ip="10.0.0.5", clock=client.clock)
    assert login(other, secret).status_code == 303
    page = client.get("/dashboard/forgot").text
    assert (
        "Forgot your password? Step 1 of 2: show it is you. Type your email address and a code "
        "from your authenticator app, or one of your backup codes." in page
    )
    assert 'name="code"' in page and 'name="password"' not in page and ">Continue<" in page
    assert "site_url" not in page and "smtp" not in page
    first = step1(client, email=" Owner@Shop.test ", code=codes[2])
    assert "Step 2 of 2: choose a new password." in first.text
    assert 'name="password2"' in first.text and ">Save new password<" in first.text
    assert client.app.state.accounts.count_logins() == 2  # nothing changed yet  # pyright: ignore
    held = []
    store = client.app.state.limit_stores()[0]  # pyright: ignore
    monkeypatch.setattr(type(store), "hold_raises_until", lambda self, until: held.append(until))
    r = step2(client, ticket_of(first))
    assert r.status_code == 200 and "every login was logged out" in r.text
    assert held and held[0] >= client.clock.now + 24 * 3600 - 1
    assert other.get("/dashboard", follow_redirects=False).headers["location"] == "/dashboard/login"
    assert client.app.state.accounts.count_logins() == 0  # pyright: ignore
    assert login(client, secret, password=PASSWORD).status_code == 401
    assert login(client, secret, password=NEW).status_code == 303
    said = rules(tmp_path)
    assert "password_reset_here" in said and "backup_code_used" in said


def test_email_flow_unchanged_when_email_is_set_up(tmp_path, desktop):
    mailer = MemoryMailer()
    client = make_app(tmp_path, ip=HERE, mailer=mailer)
    secret, codes = setup(client)
    page = client.get("/dashboard/forgot").text
    assert "Email me a link" in page and "Step 1 of 2" not in page
    r = step1(client, code=codes[0])  # the local form's fields: only the email is used
    assert r.status_code == 200 and "If that is the address" in r.text and mailer.sent
    assert step2(client, "x" * 43).status_code == 503
    assert login(client, secret).status_code == 303  # nothing changed without the link
    assert client.app.state.accounts.backup_codes_left() == 10  # pyright: ignore


def test_launcher_sets_the_desktop_flag():
    from pathlib import Path

    text = (Path(__file__).parent.parent / "desktop" / "launcher.py").read_text(encoding="utf-8")
    assert 'os.environ["ORTO_DESKTOP"] = "1"' in text
