"""D6a repair round: every attack the tester found is a permanent check here. An older copy
of a store put back while Orto runs is refused; a stricter job card limit always wins; a
stranger cannot lock the owner out; the "new authenticator app" flow works and cannot be
taken over; parallel requests do not skip the wait; login and confirm rows carry a keyed
tag; one setup code at a time; login posts need Origin or Sec-Fetch-Site; reset links are
not killed by strangers. Made-up data only (MemoryMailer, nothing is sent)."""

import re
import sqlite3
from unittest import mock

import pytest

from orto import two_step
from orto.audit import AuditLog, OlderStoreError
from orto.job_card.accounts import AccountStore
from orto.job_card.limits import LimitStore
from tests.dashboard_kit import (
    EMAIL,
    PASSWORD,
    code_now,
    field,
    form,
    login,
    make_app,
    page_csrf,
    secret_of,
    setup,
)


def _snapshot(path, to):
    src, dst = sqlite3.connect(path), sqlite3.connect(to)
    src.backup(dst)
    src.close()
    dst.close()


# ---- 5: an older copy put back while Orto runs ------------------------------------------------


def test_an_older_account_file_put_back_at_runtime_is_refused(tmp_path):
    client = make_app(tmp_path)
    secret, codes = setup(client)
    acc = client.app.state.accounts
    snap = str(tmp_path / "snap.db")
    _snapshot(acc.path, snap)
    assert login(client, secret, code=codes[0]).status_code == 303  # backup code used
    _snapshot(snap, acc.path)  # the older copy goes back in place, Orto keeps running
    with pytest.raises(ValueError, match="older copy"):
        acc.login(EMAIL, PASSWORD)
    with pytest.raises(ValueError, match="older copy"):
        acc.account()
    # wrong tries cannot raise the counter past the logbook's mark: a restart refuses too
    for _ in range(12):
        with pytest.raises(ValueError):
            acc.failed("203.0.113.9")
    with pytest.raises(ValueError):
        AccountStore(acc.path, audit=acc.audit)


def test_an_older_limit_file_put_back_at_runtime_is_refused(tmp_path):
    audit = AuditLog(str(tmp_path / "a.db"), retention_days=None)
    store = LimitStore(str(tmp_path / "l.db"), audit=audit)
    store.sync("bot", "job", {"hard_day": 50000}, "EUR")
    snap = str(tmp_path / "snap.db")
    _snapshot(store.path, snap)
    store.sync("bot", "job", {"hard_day": 100}, "EUR")  # lowered: applies at once
    _snapshot(snap, store.path)
    with pytest.raises(ValueError, match="older copy"):
        store.sync("bot", "job", {"hard_day": 100}, "EUR")


def test_the_logbook_refuses_an_older_counter(tmp_path):
    audit = AuditLog(str(tmp_path / "a.db"), retention_days=None)
    store = LimitStore(str(tmp_path / "l.db"), audit=audit)
    store.sync("bot", "job", {"hard_day": 500}, "EUR")
    mark = audit.store_mark(store.path)
    assert mark >= 1
    with pytest.raises(OlderStoreError):
        audit.store_seen(store.path, mark - 1)
    assert audit.store_mark(store.path) == mark


def test_two_writers_on_one_file_are_not_a_false_alarm(tmp_path):
    audit = AuditLog(str(tmp_path / "a.db"), retention_days=None)
    one = LimitStore(str(tmp_path / "l.db"), audit=audit)
    two = LimitStore(str(tmp_path / "l.db"), audit=audit)
    for i in range(6):
        (one if i % 2 else two).sync(f"bot{i}", "job", {"hard_day": 500 + i}, "EUR")
    # a late report of an older counter by a writer that is behind is harmless
    one._seal.seen(1)
    assert one.in_force("bot0") and two.in_force("bot1")


# ---- 1: the stricter of the job card and the person's choice --------------------------------


def test_a_stricter_job_card_wins_over_a_persons_choice(tmp_path):
    from tests.dashboard_kit import CARD
    from tests.test_money_screen import refund, save

    client = make_app(tmp_path)
    secret, _ = setup(client)
    save(client, secret, **{"hard_each:all": "150"})  # the person lowers 200 -> 150
    assert refund(client, "120")["state"] == "waiting"
    # the admin pulls the emergency brake on the card (never more than 20) and restarts
    (tmp_path / "shop.card").write_text(CARD.replace("200 EUR each", "20 EUR each"))
    again = make_app(tmp_path, clock=client.clock)
    d = refund(again, "120")
    assert d["allowed"] is False and d["state"] == "blocked"  # hard: blocked even with a Yes
    assert refund(again, "30")["state"] == "blocked"


def test_a_persons_lower_choice_holds_back_a_card_raise(tmp_path):
    audit = AuditLog(str(tmp_path / "a.db"), retention_days=None)
    store = LimitStore(str(tmp_path / "l.db"), audit=audit)
    store.sync("bot", "job", {"hard_each:all": 20000}, "EUR")
    store.set_by_person("bot", {"hard_each:all": 5000}, "EUR")
    assert store.sync("bot", "job", {"hard_each:all": 90000}, "EUR")["hard_each:all"][0] == 5000
    store.clock = lambda: 10**10  # long after: the person's choice still holds
    assert store.sync("bot", "job", {"hard_each:all": 90000}, "EUR")["hard_each:all"][0] == 5000
    # the card goes below the person's choice: the card wins at once
    assert store.sync("bot", "job", {"hard_each:all": 1000}, "EUR")["hard_each:all"][0] == 1000


def test_a_person_cannot_go_above_the_job_card(tmp_path):
    from orto.job_card.limits import OverCardError

    audit = AuditLog(str(tmp_path / "a.db"), retention_days=None)
    store = LimitStore(str(tmp_path / "l.db"), audit=audit)
    card = {"free_each:refund": (5000, "EUR"), "hard_each:all": (20000, "EUR")}
    store.sync("bot", "job", {"free_each:refund": 5000, "hard_each:all": 20000}, "EUR")
    for values in ({"free_each:refund": 8000}, {"hard_each:all": None}, {"free_day:all": 1}):
        with pytest.raises(OverCardError):
            store.set_by_person("bot", values, "EUR", card)
    assert store.set_by_person("bot", {"free_each:refund": 1000}, "EUR", card)[0]["status"] == "now"
    assert (
        store.set_by_person("bot", {"free_each:refund": 5000}, "EUR", card)[0]["status"] == "waits"
    )


# ---- 2: a stranger cannot lock the owner out -------------------------------------------------


def _strangers(client, n=16, password="nope nope nope"):
    from fastapi.testclient import TestClient

    for i in range(n):
        stranger = TestClient(client.app, client=(f"203.0.113.{i}", 5))
        form(stranger, "/dashboard/login", email="x@y.test", password=password)


def test_strangers_cannot_lock_the_owner_out(tmp_path):
    client = make_app(tmp_path)  # finished setup: this device is known
    secret, _ = setup(client)
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    _strangers(client)
    assert client.app.state.accounts.account_busy()
    assert login(client, secret).status_code == 303  # known device
    other = make_app(tmp_path, ip="10.9.9.9", clock=client.clock)  # a new device
    assert login(other, secret).status_code == 303  # right password + right code


def test_a_known_device_cookie_cannot_be_made_up(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    accounts = client.app.state.accounts
    good = client.cookies.get("orto_device")
    assert accounts.device_id(good)
    assert accounts.device_id("madeup." + "0" * 43) is None
    assert accounts.device_id(good.split(".")[0] + ".x") is None


def test_forgot_password_works_while_strangers_keep_the_wait_going(tmp_path):
    client = make_app(tmp_path)
    secret, codes = setup(client)
    form(client, "/dashboard/forgot", email=EMAIL)
    token = re.search(r"token=(\S+)", client.mailer.sent[-1][2]).group(1)
    _strangers(client)
    new = "seven quiet lamps on a long road"
    r = form(client, "/dashboard/reset", token=token, password=new, password2=new, code=codes[0])
    assert r.status_code == 200 and "every login was logged out" in r.text


def test_an_emergency_lowering_saves_while_strangers_keep_the_wait_going(tmp_path):
    from tests.test_money_screen import MONEY, boxes_of, save

    client = make_app(tmp_path)
    secret, _ = setup(client)
    _strangers(client)
    r = save(client, secret, **{"free_each:refund": "1"})
    assert r.headers["location"] == MONEY + "?done=saved"
    assert boxes_of(client.get(MONEY).text)["free_each:refund"] == "1.00"


def test_please_wait_never_says_badcode_and_keeps_the_confirm_token(tmp_path):
    from tests.test_money_screen import MONEY

    client = make_app(tmp_path)
    secret, _ = setup(client)
    token = page_csrf(client, MONEY)
    for _ in range(5):  # this login's own wrong tries
        r = form(client, MONEY, csrf=token, currency="EUR", **{"free_each:refund": "5"})
        form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"),
             password="not my password at all", code="000000")  # fmt: skip
    r = form(client, MONEY, csrf=token, currency="EUR", **{"free_each:refund": "5"})
    confirm = field(r.text, "confirm")
    r = form(client, "/dashboard/confirm", csrf=token, confirm=confirm, password=PASSWORD,
             code=code_now(client, secret))  # fmt: skip
    assert r.headers["location"] == MONEY + "?done=wait"
    assert "Please wait" in client.get(MONEY + "?done=wait").text
    client.clock.tick(2)  # the wait is over: the same token still works
    r = form(client, "/dashboard/confirm", csrf=token, confirm=confirm, password=PASSWORD,
             code=code_now(client, secret))  # fmt: skip
    assert r.headers["location"] == MONEY + "?done=saved"


# ---- 3: moving to a new authenticator app -----------------------------------------------------


def _start_new_app(client, secret):
    token = page_csrf(client)
    r = form(client, "/dashboard/settings/authenticator", csrf=token)
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"),
             password=PASSWORD, code=code_now(client, secret))  # fmt: skip
    return token, r


def test_the_new_app_form_finishes_the_move(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    token, r = _start_new_app(client, secret)
    new = secret_of(r.text)
    action = re.search(r'<form class="card" method="post" action="([^"]+)"', r.text).group(1)
    assert action == "/dashboard/settings/authenticator/finish"
    client.clock.tick()
    r = form(client, action, csrf=token, confirm=field(r.text, "confirm"),
             code=two_step.totp_at(new, two_step.totp_step(client.clock())))  # fmt: skip
    assert r.headers["location"] == "/dashboard/settings?done=authenticator"
    assert client.app.state.accounts.account()["totp_new"] is None


def test_a_waiting_new_app_cannot_be_read_or_taken_over(tmp_path):
    from fastapi.testclient import TestClient

    client = make_app(tmp_path)
    secret, _ = setup(client)
    _token, started = _start_new_app(client, secret)
    new = secret_of(started.text)
    thief = TestClient(client.app, client=("203.0.113.50", 1))
    thief.clock = client.clock
    assert login(thief, secret).status_code == 303  # stands in for a stolen login cookie
    t = page_csrf(thief)
    r = form(thief, "/dashboard/settings/authenticator/finish", csrf=t, code="000000")
    assert r.headers["location"] == "/dashboard/settings?done=gone"
    assert new not in r.text and "code big" not in r.text
    # the thief's own token for another choice does not finish it either
    accounts = client.app.state.accounts
    thief_sid = thief.cookies.get("orto_dashboard")
    fake = accounts.ask(thief_sid, "authenticator_finish", "")
    code = two_step.totp_at(new, two_step.totp_step(client.clock()))
    r = form(thief, "/dashboard/settings/authenticator/finish", csrf=t, confirm=fake, code=code)
    assert r.status_code == 400 and new not in r.text.replace(" ", "")
    assert accounts.account()["totp_new"] is not None  # not switched
    # after 10 minutes the waiting move is gone, also for the login that started it
    client.clock.tick(601)
    assert not accounts.finish_new_authenticator(client.cookies.get("orto_dashboard"), code)
    assert accounts.account()["totp_new"] is None


def test_a_wrong_new_app_code_never_shows_the_key_again(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    token, r = _start_new_app(client, secret)
    new = secret_of(r.text)
    bad = form(client, "/dashboard/settings/authenticator/finish", csrf=token,
               confirm=field(r.text, "confirm"), code="000000")  # fmt: skip
    assert bad.status_code == 400 and new not in bad.text.replace(" ", "")
    # without the page's single-use token: refused
    client.clock.tick()
    code = two_step.totp_at(new, two_step.totp_step(client.clock()))
    r = form(client, "/dashboard/settings/authenticator/finish", csrf=token, code=code)
    assert r.headers["location"] == "/dashboard/settings?done=gone"
    r = form(client, "/dashboard/settings/authenticator/finish", csrf=token,
             confirm=field(bad.text, "confirm"), code=code)  # fmt: skip
    assert r.headers["location"] == "/dashboard/settings?done=authenticator"


# ---- 4: parallel requests skip nothing --------------------------------------------------------


def test_parallel_wrong_passwords_get_five_checks_then_wait(tmp_path):
    import asyncio
    from collections import Counter
    from urllib.parse import urlencode

    import httpx

    client = make_app(tmp_path)
    setup(client)
    checks = {"n": 0}
    real = two_step.check_password

    def counting(*args, **kwargs):
        checks["n"] += 1
        return real(*args, **kwargs)

    async def burst():
        transport = httpx.ASGITransport(app=client.app, client=("10.6.6.6", 1))
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            headers = {"Content-Type": "application/x-www-form-urlencoded",
                       "Sec-Fetch-Site": "same-origin"}  # fmt: skip
            body = urlencode({"email": EMAIL, "password": "wrong guess number one"})
            return await asyncio.gather(
                *(ac.post("/dashboard/login", headers=headers, content=body) for _ in range(30))
            )

    with mock.patch.object(two_step, "check_password", counting):
        res = asyncio.run(burst())
    statuses = Counter(r.status_code for r in res)
    assert statuses[401] == 5 and statuses[429] == 25
    assert checks["n"] == 5


def test_parallel_second_step_codes_stop_at_five(tmp_path):
    import threading

    client = make_app(tmp_path)
    setup(client)
    accounts = client.app.state.accounts
    client.clock.tick()
    sid = accounts.login(EMAIL, PASSWORD)
    checked = {"n": 0}
    lock = threading.Lock()
    real = accounts._second_ok

    def counting(*args, **kwargs):
        with lock:
            checked["n"] += 1
        return real(*args, **kwargs)

    accounts._second_ok = counting
    threads = [
        threading.Thread(target=accounts.second_step, args=(sid, f"{i:06d}")) for i in range(30)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert checked["n"] <= 5
    assert accounts.stage(sid) is None


def test_too_many_password_checks_at_once_say_please_wait(tmp_path, monkeypatch):
    from orto.job_card import accounts as accounts_mod

    client = make_app(tmp_path)
    setup(client)
    monkeypatch.setattr(accounts_mod, "SCRYPT_QUEUE_SECONDS", 0.05)
    taken = 0
    while accounts_mod._SCRYPT_GATE.acquire(blocking=False):
        taken += 1
    try:
        with pytest.raises(accounts_mod.AccountBusy):
            client.app.state.accounts.login(EMAIL, PASSWORD)
        r = form(client, "/dashboard/login", email=EMAIL, password=PASSWORD)
        assert r.status_code == 429 and "busy" in r.text
    finally:
        for _ in range(taken):
            accounts_mod._SCRYPT_GATE.release()
    assert taken == accounts_mod.SCRYPT_PARALLEL


# ---- 6: keyed tags on login and confirm rows --------------------------------------------------


def test_a_changed_login_row_is_refused(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    client.cookies.clear()
    client.clock.tick()
    r = form(client, "/dashboard/login", email=EMAIL, password=PASSWORD)
    assert r.headers["location"] == "/dashboard/login/second"
    before = client.app.state.accounts.count_logins()
    with sqlite3.connect(client.app.state.accounts.path) as db:
        db.execute("UPDATE sessions SET stage='full', expires=expires+28000 WHERE stage='second'")
    r = client.get("/dashboard/settings", follow_redirects=False)
    assert r.headers["location"] == "/dashboard"
    assert client.app.state.accounts.count_logins() == before - 1  # the changed row is gone


def test_a_changed_confirm_row_is_refused(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    token = page_csrf(client, "/dashboard/settings")
    r = form(client, "/dashboard/settings/logout-others", csrf=token)
    with sqlite3.connect(client.app.state.accounts.path) as db:
        db.execute("UPDATE confirms SET target='password'")
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"))
    assert r.headers["location"] == "/dashboard?done=gone"


# ---- 7: small ones -------------------------------------------------------------------------------


def test_two_workers_show_one_setup_code(tmp_path):
    import contextlib
    import io

    outs = []
    for _ in range(2):
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            client = make_app(tmp_path)
        outs.append(buf.getvalue())
    code = [line.strip() for line in outs[0].splitlines() if line.startswith("    ")][0]
    assert "already shown" in outs[1] and code not in outs[1]
    r = form(client, "/dashboard/setup", setup_code=code, email=EMAIL, password=PASSWORD,
             password2=PASSWORD)  # fmt: skip
    assert r.status_code == 303


def test_login_posts_need_origin_or_sec_fetch_site(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    plain = {"Content-Type": "application/x-www-form-urlencoded"}
    body = f"email={EMAIL}&password=x"
    for url in ("/dashboard/login", "/dashboard/forgot", "/dashboard/reset", "/dashboard/setup"):
        r = client.post(url, content=body, headers=plain, follow_redirects=False)
        assert r.status_code == 403, url
    r = client.post("/dashboard/login", content=body, follow_redirects=False,
                    headers={**plain, "Origin": "http://testserver"})  # fmt: skip
    assert r.status_code == 401


def test_the_reset_token_leaves_the_address_bar(tmp_path):
    client = make_app(tmp_path)
    secret, codes = setup(client)
    form(client, "/dashboard/forgot", email=EMAIL)
    token = re.search(r"token=(\S+)", client.mailer.sent[-1][2]).group(1)
    r = client.get(f"/dashboard/reset?token={token}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard/reset"
    page = client.get("/dashboard/reset")
    assert page.status_code == 200 and token not in page.text
    new = "seven quiet lamps on a long road"
    r = form(client, "/dashboard/reset", password=new, password2=new, code=codes[1])
    assert r.status_code == 200 and "every login was logged out" in r.text


def test_a_stranger_cannot_kill_the_owners_reset_link(tmp_path):
    client = make_app(tmp_path)
    secret, codes = setup(client)
    form(client, "/dashboard/forgot", email=EMAIL)  # the owner asks
    token = re.search(r"token=(\S+)", client.mailer.sent[-1][2]).group(1)
    for _ in range(4):  # a stranger keeps asking for the owner's address
        client.clock.tick(6 * 60)
        form(client, "/dashboard/forgot", email=EMAIL)
    assert len(client.mailer.sent) == 3  # at most 3 an hour
    assert client.app.state.accounts.reset_link_ok(token)


def test_forgot_password_answers_the_same_and_mails_afterwards(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    a = form(client, "/dashboard/forgot", email="nobody@shop.test")
    b = form(client, "/dashboard/forgot", email=EMAIL)
    assert a.status_code == b.status_code == 200 and a.text == b.text
    assert len(client.mailer.sent) == 1
