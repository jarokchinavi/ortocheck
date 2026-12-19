"""D6a: two-step login (authenticator app, backup codes, email code), forgot password and
the password/two-step settings. Made-up data only; email goes to a MemoryMailer."""

import re

import pytest

from orto import two_step
from orto.mailer import MailError, MemoryMailer, NoMailer, SmtpMailer
from tests.dashboard_kit import (
    EMAIL,
    PASSWORD,
    SITE,
    code_now,
    csrf,
    field,
    form,
    login,
    make_app,
    page_csrf,
    secret_of,
    setup,
)

NEW_PASSWORD = "blue boat under the old bridge"


# ---- the building blocks ------------------------------------------------------------------


def test_totp_matches_rfc_6238_test_vectors():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # base32 of "12345678901234567890"
    for t, want in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"),
                    (2000000000, "69279037")):  # fmt: skip
        assert two_step.totp_at(secret, t // 30, digits=8) == want
    assert two_step.totp_at(secret, 59 // 30) == "287082"


def test_totp_window_and_no_replay():
    secret = two_step.new_totp_secret()
    now = 1_800_000_000.0
    code = two_step.totp_at(secret, two_step.totp_step(now))
    step = two_step.totp_match(secret, code, now, None)
    assert step == two_step.totp_step(now)
    assert two_step.totp_match(secret, code, now, step) is None  # same window: replay refused
    old = two_step.totp_at(secret, two_step.totp_step(now) - 1)
    assert two_step.totp_match(secret, old, now, step) is None  # older than the last one used
    assert two_step.totp_match(secret, old, now, None) is not None  # 30 s clock drift is fine
    far = two_step.totp_at(secret, two_step.totp_step(now) - 3)
    assert two_step.totp_match(secret, far, now, None) is None
    for bad in ("", "12345", "1234567", "abcdef", None, "１２３４５６"):
        assert two_step.totp_match(secret, bad, now, None) is None


def test_otpauth_uri_and_backup_codes():
    uri = two_step.otpauth_uri("ABCDEF234567", "owner@shop.test")
    assert uri.startswith("otpauth://totp/Orto%3Aowner%40shop.test?secret=ABCDEF234567")
    assert "issuer=Orto" in uri and "period=30" in uri and "digits=6" in uri
    codes = two_step.new_backup_codes()
    assert len(codes) == len(set(codes)) == 10
    assert two_step.normal_backup_code(codes[0].upper().replace("-", " ")) == codes[0]
    assert two_step.normal_backup_code("0000-0000") is None


def test_scrypt_password_hash():
    stored = two_step.hash_password(PASSWORD, n=2**10)
    assert stored.startswith("scrypt$1024$8$1$") and PASSWORD not in stored
    assert two_step.check_password(PASSWORD, stored)
    assert not two_step.check_password(PASSWORD + "x", stored)
    assert not two_step.check_password(PASSWORD, "scrypt$2$8$1$AA$AA")  # odd cost refused
    assert two_step.hash_password(PASSWORD, n=2**10) != stored  # random salt
    assert two_step.SCRYPT_N >= 2**15


# ---- second step in the dashboard -----------------------------------------------------------


def test_authenticator_code_replay_in_the_same_window_is_refused(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    code = code_now(client, secret)
    assert login(client, secret, code=code).status_code == 303
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    client.clock.tick(-31)  # back inside the same 30 seconds
    r = login(client, secret, code=code)
    assert r.status_code == 401 and "did not work" in r.text


def test_wrong_second_step_codes_end_the_half_login(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    form(client, "/dashboard/login", email=EMAIL, password=PASSWORD)
    page = client.get("/dashboard/login/second").text
    token = csrf(page)
    for _ in range(4):
        assert form(client, "/dashboard/login/second", csrf=token, code="000000").status_code == 401
    r = form(client, "/dashboard/login/second", csrf=token, code="000000")
    # 5 wrong codes: the half-done login is gone (also the address must now wait)
    assert r.status_code in (401, 429)
    assert client.app.state.accounts.count_logins() == 0
    r = form(client, "/dashboard/login/second", csrf=token, code=code_now(client, secret))
    assert r.status_code == 403


def test_backup_code_works_once(tmp_path):
    client = make_app(tmp_path)
    secret, codes = setup(client)
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    assert login(client, secret, code=codes[0].upper()).status_code == 303
    assert client.app.state.accounts.backup_codes_left() == 9
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    assert login(client, secret, code=codes[0]).status_code == 401  # used: refused
    assert login(client, secret, code=codes[1]).status_code == 303


def test_email_code_is_a_backup_second_step(tmp_path):
    mailer = MemoryMailer()
    client = make_app(tmp_path, mailer=mailer)
    secret, _ = setup(client)
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    form(client, "/dashboard/login", email=EMAIL, password=PASSWORD)
    page = client.get("/dashboard/login/second").text
    assert "Email me a code" in page and "SMS" not in page and "text message" not in page
    r = form(client, "/dashboard/login/email-code", csrf=csrf(page))
    assert r.status_code == 200 and len(mailer.sent) == 1
    to, subject, body = mailer.sent[0]
    assert to == EMAIL
    code = re.search(r"\b(\d{8})\b", body).group(1)
    # a second email within a minute is refused (no mail flooding)
    assert form(client, "/dashboard/login/email-code", csrf=csrf(page)).status_code == 429
    r = form(client, "/dashboard/login/second", csrf=csrf(page), code=code)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard"
    # the emailed code works once
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    form(client, "/dashboard/login", email=EMAIL, password=PASSWORD)
    page = client.get("/dashboard/login/second").text
    assert form(client, "/dashboard/login/second", csrf=csrf(page), code=code).status_code == 401


def test_email_code_without_mail_set_up(tmp_path):
    client = make_app(tmp_path, mailer=NoMailer())
    secret, _ = setup(client)
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    form(client, "/dashboard/login", email=EMAIL, password=PASSWORD)
    assert "Email me a code" not in client.get("/dashboard/login/second").text


def test_smtp_mailer_always_uses_tls():
    calls = []

    class FakeSmtp:
        def __init__(self, *a):
            calls.append(("open", a[0], a[1]))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context=None):
            calls.append(("starttls", context is not None))

        def login(self, user, password):
            calls.append(("login", user))

        def send_message(self, msg):
            calls.append(("send", msg["To"]))

    mailer = SmtpMailer("mail.shop.test", 587, "orto", "made-up", "orto@shop.test",
                        smtp_factory=FakeSmtp)  # fmt: skip
    mailer.send(EMAIL, "Hi", "made-up body")
    assert [c[0] for c in calls] == ["open", "starttls", "login", "send"]
    with pytest.raises(MailError):
        NoMailer().send(EMAIL, "x", "y")
    with pytest.raises(ValueError):
        SmtpMailer("mail.shop.test", security="none", from_address="a@shop.test")


# ---- forgot password ---------------------------------------------------------------------------


def _reset_link(client, mailer, host_header=None):
    headers = {"Host": host_header} if host_header else None
    r = form(client, "/dashboard/forgot", headers, email=EMAIL)
    assert r.status_code == 200 and "If that is the address" in r.text
    body = mailer.sent[-1][2]
    link = re.search(r"(https?://\S+)", body).group(1)
    return link


def test_forgot_password_needs_the_link_and_a_second_step(tmp_path):
    mailer = MemoryMailer()
    client = make_app(tmp_path, mailer=mailer)
    secret, codes = setup(client)
    other = make_app(tmp_path, ip="10.0.0.5", clock=client.clock, mailer=mailer)
    assert login(other, secret).status_code == 303  # a second login, somewhere else
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    link = _reset_link(client, mailer, host_header="evil.test")
    assert link.startswith(SITE + "/dashboard/reset?token=")  # never the request's Host
    token = link.split("token=", 1)[1]
    assert client.get(f"/dashboard/reset?token={token}").status_code == 200
    # without a second step: refused, password unchanged
    r = form(client, "/dashboard/reset", token=token, password=NEW_PASSWORD,
             password2=NEW_PASSWORD, code="")  # fmt: skip
    assert r.status_code == 401
    # the emailed login code is not a second step here (the email is already step one)
    r = form(client, "/dashboard/reset", token=token, password=NEW_PASSWORD,
             password2=NEW_PASSWORD, code="12345678")  # fmt: skip
    assert r.status_code == 401
    assert login(client, secret, password=NEW_PASSWORD).status_code == 401
    r = form(client, "/dashboard/reset", token=token, password=NEW_PASSWORD,
             password2=NEW_PASSWORD, code=codes[3])  # fmt: skip
    assert r.status_code == 200 and "every login was logged out" in r.text
    # every other login is logged out
    assert other.get("/dashboard", follow_redirects=False).headers["location"] == "/dashboard/login"
    # the link works once
    r = form(client, "/dashboard/reset", token=token, password=PASSWORD, password2=PASSWORD,
             code=codes[4])  # fmt: skip
    assert r.status_code == 400 and "already used" in r.text
    assert client.get(f"/dashboard/reset?token={token}").status_code == 400
    assert login(client, secret, password=PASSWORD).status_code == 401
    assert login(client, secret, password=NEW_PASSWORD).status_code == 303
    from orto.audit import AuditLog

    audit = AuditLog(str(tmp_path / "audit.db"), retention_days=None, create=False)
    rules = [r["rule"] for r in audit.query(check="account", limit=100)]
    assert "password_reset" in rules and "reset_link_sent" in rules


def test_reset_link_expires_and_only_the_newest_works(tmp_path):
    mailer = MemoryMailer()
    client = make_app(tmp_path, mailer=mailer)
    secret, codes = setup(client)
    first = _reset_link(client, mailer).split("token=", 1)[1]
    assert len(mailer.sent) == 1
    _ = form(client, "/dashboard/forgot", email=EMAIL)  # within 5 minutes: no second email
    assert len(mailer.sent) == 1
    client.clock.tick(31 * 60)
    assert client.get(f"/dashboard/reset?token={first}").status_code == 400  # expired
    r = form(client, "/dashboard/reset", token=first, password=NEW_PASSWORD,
             password2=NEW_PASSWORD, code=code_now(client, secret))  # fmt: skip
    assert r.status_code == 400
    second = _reset_link(client, mailer).split("token=", 1)[1]
    client.clock.tick(6 * 60)
    third = _reset_link(client, mailer).split("token=", 1)[1]
    client.clock.tick(6 * 60)
    form(client, "/dashboard/forgot", email=EMAIL)  # a 4th ask within the hour: nothing
    assert len(mailer.sent) == 3
    # a newer link does not kill an older one that is still valid
    assert client.get(f"/dashboard/reset?token={second}").status_code == 200
    assert client.get(f"/dashboard/reset?token={third}").status_code == 200


def test_forgot_password_for_an_unknown_address_says_the_same(tmp_path):
    mailer = MemoryMailer()
    client = make_app(tmp_path, mailer=mailer)
    setup(client)
    a = form(client, "/dashboard/forgot", email="nobody@shop.test")
    assert a.status_code == 200 and "If that is the address" in a.text and not mailer.sent


def test_forgot_password_needs_site_url(tmp_path):
    client = make_app(tmp_path, site_url=None)
    setup(client)
    r = form(client, "/dashboard/forgot", email=EMAIL)
    assert r.status_code == 503 and not client.mailer.sent


def test_reset_brute_force_of_the_code_ends_the_link(tmp_path):
    mailer = MemoryMailer()
    client = make_app(tmp_path, mailer=mailer)
    secret, _ = setup(client)
    token = _reset_link(client, mailer).split("token=", 1)[1]
    accounts = client.app.state.accounts
    for _ in range(5):
        assert accounts.reset_password(token, NEW_PASSWORD, "000000") == "bad_code"
    assert accounts.reset_password(token, NEW_PASSWORD, code_now(client, secret)) == "bad_link"


# ---- settings: password and two-step changes -------------------------------------------------


def _choose(client, choice, **fields):
    token = page_csrf(client)
    r = form(client, f"/dashboard/settings/{choice}", csrf=token)
    assert r.status_code == 200 and "Are you sure?" in r.text
    return form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"),
                **fields)  # fmt: skip


def test_change_password_asks_again_and_logs_out_others(tmp_path):
    client = make_app(tmp_path)
    secret, codes = setup(client)
    other = make_app(tmp_path, ip="10.0.0.6", clock=client.clock)
    assert login(other, secret).status_code == 303
    r = _choose(client, "password", new_password=NEW_PASSWORD, new_password2=NEW_PASSWORD,
                password="wrong password here", code=code_now(client, secret))  # fmt: skip
    assert r.headers["location"] == "/dashboard/settings?done=badcode"
    r = _choose(client, "password", new_password="short", new_password2="short",
                password=PASSWORD, code=code_now(client, secret))  # fmt: skip
    assert r.headers["location"] == "/dashboard/settings?done=weak"
    client.clock.tick()
    r = _choose(client, "password", new_password=NEW_PASSWORD, new_password2=NEW_PASSWORD,
                password=PASSWORD, code=code_now(client, secret))  # fmt: skip
    assert r.headers["location"] == "/dashboard/settings?done=password"
    assert client.get("/dashboard/settings").status_code == 200  # this login goes on
    assert other.get("/dashboard", follow_redirects=False).headers["location"] == "/dashboard/login"
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    assert login(client, secret, password=NEW_PASSWORD).status_code == 303


def test_new_backup_codes_replace_the_old_ones(tmp_path):
    client = make_app(tmp_path)
    secret, old = setup(client)
    r = _choose(client, "backup-codes", password=PASSWORD, code=old[0])
    assert r.status_code == 303 and r.headers["location"] == "/dashboard/backup-codes"
    r = client.get("/dashboard/backup-codes")
    assert r.status_code == 200 and "Your backup codes" in r.text
    from tests.dashboard_kit import backup_codes_of

    new = backup_codes_of(r.text)
    assert len(new) == 10 and not set(new) & set(old)
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    assert login(client, secret, code=old[1]).status_code == 401
    assert login(client, secret, code=new[0]).status_code == 303


def test_move_to_a_new_authenticator_app(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    r = _choose(client, "authenticator", password=PASSWORD, code=code_now(client, secret))
    assert r.status_code == 200
    new_secret = secret_of(r.text)
    assert new_secret != secret
    token = csrf(r.text)
    bad = form(client, "/dashboard/settings/authenticator/finish", csrf=token,
               confirm=field(r.text, "confirm"), code="000000")  # fmt: skip
    assert bad.status_code == 400 and new_secret not in bad.text.replace(" ", "")
    client.clock.tick()
    ok = form(client, "/dashboard/settings/authenticator/finish", csrf=token,
              confirm=field(bad.text, "confirm"), code=code_now(client, new_secret))  # fmt: skip
    assert ok.headers["location"] == "/dashboard/settings?done=authenticator"
    form(client, "/dashboard/logout", csrf=page_csrf(client))
    client.clock.tick()
    assert login(client, new_secret, code=code_now(client, secret)).status_code == 401
    assert login(client, new_secret).status_code == 303


def test_logout_everywhere_else(tmp_path):
    client = make_app(tmp_path)
    secret, _ = setup(client)
    other = make_app(tmp_path, ip="10.0.0.7", clock=client.clock)
    assert login(other, secret).status_code == 303
    r = _choose(client, "logout-others")
    assert r.headers["location"] == "/dashboard/settings?done=others"
    assert client.get("/dashboard/settings").status_code == 200
    assert other.get("/dashboard", follow_redirects=False).headers["location"] == "/dashboard/login"
