"""Optional name + company, and the "Something does not work" page. Made-up data only."""

import re
import sqlite3

import pytest

from orto.job_card.profile import Profile
from orto_api.app import dashboard
from tests.dashboard_kit import EMAIL, PASSWORD, field, form, login, make_app, page_csrf, setup

FB = "/dashboard/feedback"
NOTE = dict(title="Refund page is slow", did="I opened refunds", expected="A list",
            happened="A blank page")  # fmt: skip


def app_in(tmp_path):
    client = make_app(tmp_path)
    client.secret, _codes = setup(client)
    return client


def add(client, **over):
    token = page_csrf(client, FB)
    return form(client, FB, csrf=token, **{**NOTE, **over})


def test_optional_fields_empty_changes_nothing(tmp_path):
    client = app_in(tmp_path)
    assert client.app.state.profile.who() == {"name": "", "company": ""}
    page = client.get("/dashboard/settings").text
    assert "About you" in page and "Your name (optional)" in page


def test_setup_page_has_the_optional_fields_and_saves_them(tmp_path):
    client = make_app(tmp_path)
    assert "Your name (optional)" in client.get("/dashboard/setup").text
    assert "Company (optional)" in client.get("/dashboard/setup").text
    code = client.app.state.accounts.new_setup_code()
    r = form(client, "/dashboard/setup", setup_code=code, email=EMAIL, password=PASSWORD,
             password2=PASSWORD, name="Mia Test", company="Made-up Shop BV")  # fmt: skip
    assert r.status_code == 303
    assert client.app.state.profile.who() == {"name": "Mia Test", "company": "Made-up Shop BV"}


def test_setup_refuses_a_too_long_name(tmp_path):
    client = make_app(tmp_path)
    code = client.app.state.accounts.new_setup_code()
    r = form(client, "/dashboard/setup", setup_code=code, email=EMAIL, password=PASSWORD,
             password2=PASSWORD, name="x" * 81)  # fmt: skip
    assert r.status_code == 400 and "at most 80" in r.text
    assert not client.app.state.accounts.exists()


def test_name_is_saved_shown_in_settings_and_on_a_report(tmp_path):
    client = app_in(tmp_path)
    token = page_csrf(client)
    r = form(client, "/dashboard/about", csrf=token, name="Mia Test", company="Made-up Shop BV")
    assert r.status_code == 303 and r.headers["location"].endswith("about_saved")
    page = client.get("/dashboard/settings").text
    assert 'value="Mia Test"' in page and 'value="Made-up Shop BV"' in page
    reports = client.get("/dashboard/reports").text
    token = field(reports, "csrf")
    r = form(client, "/dashboard/reports/make", csrf=token, first="2020-01-01", last="2020-01-02")
    assert r.status_code == 200
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"))
    assert r.status_code == 200 and "Made for: Mia Test, Made-up Shop BV" in r.text


def test_about_too_long_is_refused(tmp_path):
    client = app_in(tmp_path)
    r = form(client, "/dashboard/about", csrf=page_csrf(client), name="x" * 81, company="")
    assert r.headers["location"].endswith("about_bad")
    assert client.app.state.profile.who()["name"] == ""


def test_menu_item_on_every_page_and_the_phone_menu(tmp_path):
    client = app_in(tmp_path)
    page = client.get("/dashboard/settings").text
    assert page.count('href="/dashboard/feedback"') == 2  # top bar and phone menu
    assert "Something does not work" in page


def test_note_saved_listed_done_and_deleted_with_are_you_sure(tmp_path):
    client = app_in(tmp_path)
    r = add(client)
    assert r.status_code == 303 and r.headers["location"].endswith("fb_saved")
    page = client.get(FB).text
    assert "Refund page is slow" in page and "A blank page" in page
    assert "Saved only on this computer. Nothing is sent by itself." in page
    assert "Do not type passwords or customer details." in page
    nid = field(page, "note_id")
    token = field(page, "csrf")
    r = form(client, FB + "/done", csrf=token, note_id=nid)
    assert r.headers["location"].endswith("fb_done")
    assert client.app.state.profile.notes()[0]["status"] == "done"
    assert "Mark done" not in client.get(FB).text
    r = form(client, FB + "/delete", csrf=token, note_id=nid)
    assert r.status_code == 200 and "Are you sure?" in r.text
    assert len(client.app.state.profile.notes()) == 1  # not yet
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"))
    assert r.status_code == 303 and r.headers["location"].endswith("fb_deleted")
    assert client.app.state.profile.notes() == []


def test_newest_note_is_first(tmp_path):
    client = app_in(tmp_path)
    add(client, title="First one")
    client.clock.tick(60)
    client.app.state.profile.clock = client.clock
    add(client, title="Second one")
    titles = [n["title"] for n in client.app.state.profile.notes()]
    assert titles == ["Second one", "First one"]


def test_too_long_and_empty_are_refused(tmp_path):
    client = app_in(tmp_path)
    for over, word in (
        (dict(title="t" * 101), "at most 100"),
        (dict(did="d" * 1001), "at most 1000"),
        (dict(expected="e" * 1001), "at most 1000"),
        (dict(happened="h" * 1001), "at most 1000"),
        (dict(title=""), "Please fill in"),
    ):
        r = add(client, **over)
        assert r.status_code == 400 and word in r.text
    assert client.app.state.profile.notes() == []


def test_the_21st_note_in_a_day_is_refused(tmp_path):
    client = app_in(tmp_path)
    store = client.app.state.profile
    store.clock = client.clock
    for i in range(20):
        assert add(client, title=f"n{i}").status_code == 303
    r = add(client, title="one too many")
    assert r.status_code == 400 and "At most 20 new notes per day" in r.text
    client.clock.tick(25 * 3600)
    assert login(client, client.secret).status_code == 303
    assert add(client, title="next day").status_code == 303


def test_html_is_escaped(tmp_path):
    client = app_in(tmp_path)
    add(client, title="<script>alert(1)</script>", happened="<b>bold</b>")
    page = client.get(FB).text
    assert "<script>alert(1)</script>" not in page and "<b>bold</b>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_copy_box_without_an_address_and_mailto_with_one(tmp_path, monkeypatch):
    monkeypatch.setattr(dashboard, "FEEDBACK_EMAIL", "")
    client = app_in(tmp_path)
    add(client)
    page = client.get(FB).text
    assert "mailto:" not in page and "Copy this and send it to the person who set up Orto" in page
    assert "<textarea" in page and "readonly" in page
    monkeypatch.setattr(dashboard, "FEEDBACK_EMAIL", "team@orto.test")
    page = client.get(FB).text
    link = re.search(r'href="(mailto:[^"]+)"', page).group(1)
    assert link.startswith("mailto:team@orto.test?subject=") and "Send to the Orto team" in page
    assert "Name" not in link  # no name or company when the owner filled none
    form(client, "/dashboard/about", csrf=field(page, "csrf"), name="Mia Test", company="Shop BV")
    page = client.get(FB).text
    link = re.search(r'href="(mailto:[^"]+)"', page).group(1)
    assert "Name%3A%20Mia%20Test" in link and "Company%3A%20Shop%20BV" in link


def test_csrf_missing_is_403_and_nothing_changes(tmp_path):
    client = app_in(tmp_path)
    for url, fields in ((FB, NOTE), (FB + "/done", {"note_id": "fb_x"}),
                        (FB + "/delete", {"note_id": "fb_x"}),
                        ("/dashboard/about", {"name": "Mia"})):  # fmt: skip
        r = form(client, url, **fields)
        assert r.status_code == 403
    r = form(client, FB, csrf="wrong", **NOTE)
    assert r.status_code == 403
    assert client.app.state.profile.notes() == [] and client.app.state.profile.who()["name"] == ""


def test_not_logged_in_goes_to_login(tmp_path):
    client = make_app(tmp_path)
    client.secret, _codes = setup(client)
    client.cookies.clear()
    r = client.get(FB, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard"
    r = form(client, FB, csrf="x", **NOTE)
    assert r.status_code == 403 and "Log in" in r.text
    assert login(client, client.secret).status_code == 303


def test_tutorial_flag_and_logbook_lines_have_no_text(tmp_path):
    client = app_in(tmp_path)
    store = client.app.state.profile
    assert store.tutorial_seen() is False
    store.set_tutorial_seen()
    assert store.tutorial_seen() is True
    add(client, title="Secret-ish title words")
    form(client, "/dashboard/about", csrf=page_csrf(client), name="Mia Test", company="")
    audit = client.app.state.audit
    rows = [str(audit.record(i)) for i in range(1, 40) if audit.record(i)]
    mine = [r for r in rows if "profile" in r]
    assert len(mine) >= 2
    assert not any("Secret-ish" in r or "Mia Test" in r for r in rows)


def test_a_tampered_row_is_refused_at_open(tmp_path):
    path = str(tmp_path / "orto_profile.db")
    store = Profile(path)
    store.add_note("Title", "a", "b", "c")
    store.set_who("Mia", "Shop")
    store.close()
    db = sqlite3.connect(path)
    db.execute("UPDATE notes SET status = 'done'")
    db.commit()
    db.close()
    with pytest.raises(ValueError, match="tampered"):
        Profile(path)


def test_a_deleted_row_and_a_changed_name_are_refused(tmp_path):
    path = str(tmp_path / "orto_profile.db")
    store = Profile(path)
    store.add_note("Title", "a", "b", "c")
    store.set_who("Mia", "Shop")
    store.close()
    db = sqlite3.connect(path)
    db.execute("DELETE FROM notes")
    db.commit()
    db.close()
    with pytest.raises(ValueError, match="tampered"):
        Profile(path)
    path2 = str(tmp_path / "second.db")
    other = Profile(path2)
    other.set_who("Mia", "Shop")
    other.close()
    db = sqlite3.connect(path2)
    db.execute("UPDATE kv SET v = 'Eve' WHERE k = 'name'")
    db.commit()
    db.close()
    with pytest.raises(ValueError, match="tampered"):
        Profile(path2)


@pytest.mark.skipif(not dashboard.FEEDBACK_EMAIL, reason="the team address is set in the official installers only")
def test_team_address_is_never_shown_as_text(tmp_path):
    """Owner Dec 16: notes go to the Orto team's address by the tester's own mail program;
    the address is only inside the Send link, never as text on the page."""
    client = app_in(tmp_path)
    add(client)
    page = client.get(FB).text
    assert f"mailto:{dashboard.FEEDBACK_EMAIL}?" in page
    visible = re.sub(r'href="[^"]*"', "", page)
    assert dashboard.FEEDBACK_EMAIL not in visible
