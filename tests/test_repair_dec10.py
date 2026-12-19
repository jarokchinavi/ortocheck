"""Repair pass Dec 10: big notes, damaged profile, system notes, wording, schema. Made-up data."""

import sqlite3

import pytest

from orto_api.app import dashboard
from tests.dashboard_kit import form, make_app, page_csrf, setup

FB = "/dashboard/feedback"


def app_in(tmp_path):
    client = make_app(tmp_path)
    client.secret, _codes = setup(client)
    return client


def test_long_accented_note_saves_and_a_huge_body_says_too_big(tmp_path):
    client = app_in(tmp_path)
    token = page_csrf(client, FB)
    r = form(client, FB, csrf=token, title="t", did="ü" * 1000, expected="ü" * 1000, happened="")
    assert r.status_code == 303
    r = form(client, "/dashboard/about", csrf=token, name="x", company="y" * 30000)
    assert r.status_code == 413 and "That text is too big" in r.text
    assert "Your login ended" not in r.text


def test_damaged_profile_while_running_is_a_plain_message(tmp_path):
    client = app_in(tmp_path)
    token = page_csrf(client)
    db = sqlite3.connect(str(tmp_path / "orto_profile.db"))
    db.execute("UPDATE kv SET v = 'x' WHERE k = 'name'")
    db.execute("INSERT OR REPLACE INTO kv VALUES ('name', 'x')")
    db.commit()
    db.close()
    r = client.get(FB)
    assert r.status_code == 500 and "changed outside Orto" in r.text
    r = form(client, "/dashboard/about", csrf=token, name="a", company="b")
    assert r.status_code == 500 and "changed outside Orto" in r.text


def test_profile_saves_are_system_notes_not_allowed_decisions(tmp_path):
    client = app_in(tmp_path)
    token = page_csrf(client)
    form(client, "/dashboard/about", csrf=token, name="Mia Test", company="Shop")
    form(client, FB, csrf=token, title="t", did="a", expected="b", happened="c")
    audit = client.app.state.audit
    assert audit.counts("1970-01-01")["allowed"] == 0
    home = client.get("/dashboard/").text
    assert "Today: 0 allowed" in home
    seen = client.get("/dashboard/logbook").text
    assert "name 4 chars" not in seen
    shown = client.get("/dashboard/logbook?system=1").text
    assert "name 8 chars" in shown or "System" in shown


def test_help_and_about_name_one_audience(tmp_path):
    client = app_in(tmp_path)
    # Owner Dec 16: notes go to the Orto team (one audience everywhere)
    assert "Orto team" in client.get("/dashboard/help").text
    page = client.get("/dashboard/settings").text
    assert "Orto team" in page and "set up Orto for you" not in page


def test_add_assistant_cards_show_the_description_once(tmp_path):
    client = app_in(tmp_path)
    page = client.get("/dashboard/assistants/add").text
    first = dashboard.templates.TEMPLATES["support"]["plain"].split(". ")[0]
    assert page.count(dashboard.escape(first)) == 1


def test_pin_confirm_text_has_no_set_a_pin_hint():
    assert "set a PIN in Settings" not in dashboard._remember_box()


def test_tour_step_seven_text_covers_an_assistant_that_is_already_on():
    step = [s for s in dashboard.TOUR_STEPS if s.target == "switchon"][0]
    assert "already" in step.missing


def test_check_action_rejects_unknown_fields():
    from pydantic import ValidationError

    from orto_api.app.schemas import CheckActionRequest

    assert CheckActionRequest(tool="x", args={}).tool == "x"
    with pytest.raises(ValidationError):
        CheckActionRequest(tool="x", arguments={"a": 1})
