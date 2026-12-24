"""Someone who already knows the password must not be able to guess the 6-number app code by
starting a new login again and again. The owner always has a way in. Made-up data only."""

from tests.dashboard_kit import EMAIL, PASSWORD, code_now, csrf, form, login, make_app, setup


def _other(client, ip):
    from fastapi.testclient import TestClient  # pyright: ignore[reportMissingImports]

    other = TestClient(client.app, base_url="http://testserver", client=(ip, 50000))
    other.clock = client.clock
    return other


def _second(client, code):
    assert form(client, "/dashboard/login", email=EMAIL, password=PASSWORD).status_code == 303
    page = client.get("/dashboard/login/second").text
    return form(client, "/dashboard/login/second", csrf=csrf(page), code=code)


def _guess(client, times):
    for i in range(times):
        assert _second(_other(client, f"10.3.{i}.1"), f"{i:06d}").status_code == 401


def test_app_codes_are_paused_after_many_wrong_ones_over_all_logins(tmp_path):
    client = make_app(tmp_path)
    secret, codes = setup(client)
    _guess(client, 12)
    # even a right guess does not work during the pause, from any address
    r = _second(_other(client, "10.8.0.1"), code_now(client, secret))
    assert r.status_code == 401 and "backup code" in r.text
    # a backup code works at once, and sets the count back
    assert _second(_other(client, "10.8.0.2"), codes[0]).status_code == 303
    client.clock.tick()
    assert _second(_other(client, "10.8.0.3"), code_now(client, secret)).status_code == 303


def test_the_pause_ends_by_itself(tmp_path):
    client = make_app(tmp_path)
    secret, _codes = setup(client)
    _guess(client, 40)
    client.clock.tick(901)
    assert _second(_other(client, "10.8.0.1"), code_now(client, secret)).status_code == 303


def test_a_device_that_logged_in_before_is_not_paused(tmp_path):
    client = make_app(tmp_path)
    secret, _codes = setup(client)
    assert login(client, secret).status_code == 303
    _guess(client, 12)
    assert login(client, secret).status_code == 303


def test_very_few_guesses_are_really_checked_in_a_day(tmp_path, monkeypatch):
    client = make_app(tmp_path)
    setup(client)
    accounts, checked = client.app.state.accounts, []  # pyright: ignore
    real = accounts._second_ok
    monkeypatch.setattr(accounts, "_second_ok", lambda *a, **k: checked.append(1) or real(*a, **k))
    for _ in range(24 * 60):  # one guess a minute for a day
        accounts.second_step(accounts.login(EMAIL, PASSWORD), "000000")
        client.clock.tick(60)
    assert len(checked) < 125  # the chance to be right stays under 1 in 2,000
