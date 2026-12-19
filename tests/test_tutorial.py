"""The Help page, the guided tour and the one-time welcome (Step C). Made-up data only."""

from __future__ import annotations

import re

import pytest

from orto_api.app import dashboard
from tests.dashboard_kit import login, make_app, setup

K = dashboard.TOUR_K
SUGGEST_TAG = '<script src="/dashboard/assets/suggest.js" defer></script>'


@pytest.fixture()
def owner(tmp_path):
    c = make_app(tmp_path)
    secret, _ = setup(c)
    r = login(c, secret)
    assert r.status_code == 303
    return c


def seen_home(c):
    """Load home once (this uses up the one-time welcome)."""
    c.get("/dashboard/")


def test_help_page_lists_every_topic(owner):
    seen_home(owner)
    page = owner.get("/dashboard/help")
    assert page.status_code == 200
    for name, _text, n in dashboard.TOUR_TOPICS:
        assert dashboard.escape(name) in page.text
        assert f"tour={n}#tourhere" in page.text
    assert "Start the tour" in page.text and "/dashboard/?tour=1" in page.text
    for word in ("Allowed", "Waiting for you", "Blocked", "stricter works at once"):
        assert word in page.text
    assert len(dashboard.TOUR_TOPICS) == 16


def test_help_needs_login(tmp_path):
    c = make_app(tmp_path)
    setup(c)
    from fastapi.testclient import TestClient

    other = TestClient(c.app, base_url="http://testserver", client=("10.0.0.2", 50000))
    r = other.get("/dashboard/help", follow_redirects=False)
    assert r.status_code == 303 and "Start the tour" not in r.text


def test_every_step_renders_with_callout(owner):
    seen_home(owner)
    for n in range(1, K + 1):
        url = dashboard._tour_url(n).split("#")[0]
        page = owner.get(url)
        assert page.status_code == 200, url
        t = page.text
        assert f"Step {n} of {K}" in t
        assert '<script' not in t.replace(SUGGEST_TAG, '') and ' style=' not in t
        assert "Skip tour" in t
        if n == 1:
            assert ">Back<" not in t
        else:
            assert f'href="{dashboard._tour_url(n - 1)}">Back' in t
        want = dashboard._tour_url(n + 1) if n < K else "/dashboard/help"
        assert f'href="{want}">' in t and ("Finish" if n == K else "Next") in t
        skip = "/dashboard" + dashboard.TOUR_STEPS[n - 1].page
        assert f'href="{skip}">Skip tour' in t


def test_targets_and_body_markers(owner):
    seen_home(owner)
    for n in (1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14, 15, 16):
        step = dashboard.TOUR_STEPS[n - 1]
        t = owner.get(dashboard._tour_url(n).split("#")[0]).text
        assert f'data-tour-on="{step.target}"' in t, n
        assert f'data-tour="{step.target}"' in t, n
        assert "tour-note" not in t, n


def test_click_targets_carry_the_next_step(owner):
    seen_home(owner)
    for n in (3, 4, 5):
        step = dashboard.TOUR_STEPS[n - 1]
        assert step.click
        t = owner.get(dashboard._tour_url(n).split("#")[0]).text
        link = re.search(r'<a [^>]*data-tour="%s"[^>]*>' % re.escape(step.target), t).group(0)
        assert f'href="{dashboard._tour_url(n + 1)}"' in link
    # the same link is a plain link without the tour
    t = owner.get("/dashboard/assistants").text
    link = re.search(r'<a [^>]*data-tour="addbtn"[^>]*>', t).group(0)
    assert 'href="/dashboard/assistants/add"' in link and "?tour=" not in link
    assert "data-tour-on" not in t and "Step " not in t


def test_menu_open_for_menu_steps(owner):
    seen_home(owner)
    for n, step in enumerate(dashboard.TOUR_STEPS, 1):
        t = owner.get(dashboard._tour_url(n).split("#")[0]).text
        opened = 'aria-label="Menu" checked>' in t
        assert opened == (step.target.startswith("menu-") or step.target in ("settings", "feedback")), n
    assert 'aria-label="Menu" checked>' not in owner.get("/dashboard/websites").text


def test_missing_target_still_works(owner):
    seen_home(owner)
    # the switch-on part needs a saved new assistant; the money button needs a running one
    t = owner.get("/dashboard/assistants?tour=7").text
    assert "Step 7 of" in t and "tour-note" in t
    assert "add an assistant first" in t and "already waiting or on" in t
    assert owner.get("/dashboard/assistants?tour=8").status_code == 200


@pytest.mark.parametrize("bad", ["0", "99", "abc", "<script>", "-1", "", "1.5", "3x", "%00", "٣"])
def test_odd_tour_values_give_the_normal_page(owner, bad):
    seen_home(owner)
    r = owner.get("/dashboard/", params={"tour": bad})
    assert r.status_code == 200
    assert "data-tour-on" not in r.text and "Step " not in r.text and "<script" not in r.text
    assert 'class="tour-card"' not in r.text


def test_tour_step_on_another_page_is_ignored(owner):
    seen_home(owner)
    t = owner.get("/dashboard/websites?tour=3").text
    assert "data-tour-on" not in t and "tour-card" not in t


def test_tour_never_acts_and_adds_no_post(owner):
    seen_home(owner)
    for n in range(1, K + 1):
        t = owner.get(dashboard._tour_url(n).split("#")[0]).text
        forms = re.findall(r'<form[^>]*action="([^"]*)"', t)
        assert all("tour" not in f for f in forms)


def test_welcome_once_after_login(tmp_path):
    c = make_app(tmp_path)
    secret, _ = setup(c)
    assert c.app.state.profile.tutorial_seen() is False
    assert login(c, secret).status_code == 303
    first = c.get("/dashboard/").text
    assert "Welcome to Orto" in first and "Take a 2-minute tour?" in first
    assert 'href="/dashboard/?tour=1">Start the tour' in first and 'href="/dashboard/">Not now' in first
    assert '<script' not in first and ' style=' not in first
    assert c.app.state.profile.tutorial_seen() is True
    second = c.get("/dashboard/").text
    assert "Welcome to Orto" not in second
    # the tour still starts from Help
    assert "Step 1 of" in c.get("/dashboard/?tour=1").text


def test_welcome_not_for_a_client_not_logged_in(tmp_path):
    c = make_app(tmp_path)
    setup(c)
    from fastapi.testclient import TestClient

    other = TestClient(c.app, base_url="http://testserver", client=("10.0.0.2", 50000))
    r = other.get("/dashboard/", follow_redirects=False)
    assert r.status_code == 303 and "Welcome" not in r.text
    assert "Welcome to Orto" not in other.get("/dashboard/login").text
    assert c.app.state.profile.tutorial_seen() is False  # a stranger does not use it up


def test_tour_start_uses_up_the_welcome(tmp_path):
    c = make_app(tmp_path)
    secret, _ = setup(c)
    login(c, secret)
    t = c.get("/dashboard/?tour=1").text
    assert "Welcome to Orto" not in t and "Step 1 of" in t
    assert "Welcome to Orto" not in c.get("/dashboard/").text


def test_phone_menu_has_help_and_header_link(owner):
    seen_home(owner)
    t = owner.get("/dashboard/").text
    assert re.search(r'<nav[^>]*>.*href="/dashboard/help"[^>]*>Help</a>', t, re.S)
    assert '<a class="muted" href="/dashboard/help">Help</a>' in t


def test_css_has_arrow_and_motion_rule(owner):
    css = owner.get("/dashboard/style.css").text
    assert '[data-tour="addbtn"]::before' in css and '"Click here"' in css
    assert "prefers-reduced-motion" in css and ".tour-card" in css and ".welcome" in css
