"""Fixes from the practice pilot (11 Dec): look-alike links get no choice, Home counts and
the Home waiting card, the owner-page words, the guide and the website. Made-up data."""

import re
from pathlib import Path

import pytest

from tests.dashboard_kit import ME, login, make_app, setup
from tests.test_links_dashboard import act, sites, start, waiting
from tests.test_sensitive_warning import CARD_NO, guard, send

ROOT = Path(__file__).resolve().parent.parent


# ---- F4: look-alike links -------------------------------------------------------------------


def test_a_lookalike_of_a_trusted_site_is_blocked_with_no_choice(tmp_path):
    client = start(tmp_path)
    sites(client).trust("my-shop.example")
    client.clock.tick(24 * 3600)
    client.clock.tick()
    assert login(client, client.secret).status_code == 303
    for link in ("my-sh0p.example/login", "my-shop.net"):  # the longer-name case now waits (Fix A)
        d = act(client, f"Open {link}")
        assert d["allowed"] is False and d["rule"] == "link_lookalike", link
        assert d["approval_id"] is None  # no waiting item, so no button at all
    text = waiting(client)
    assert "Link held" not in text and "Always trust this website" not in text
    assert "look-alike" in text
    # a plain unknown site still gets both choices
    d = act(client, "Open totally-new-place.org")
    assert d["rule"] == "link_not_trusted" and d["approval_id"]
    text = waiting(client)
    assert "Always trust this website" in text and "told Blocked" in text


def test_guide_says_what_the_assistant_gets_for_an_untrusted_link():
    guide = (ROOT / "docs/get_started/setup_guide.md").read_text()
    assert "is **blocked** for the assistant" in guide and "Allow this once" in guide
    assert "is blocked and waits for you" not in guide
    assert "look-alike" in guide


# ---- F11: payment actions in the guide ------------------------------------------------------


def test_guide_says_the_dashboard_cannot_add_payment_actions():
    guide = (ROOT / "docs/get_started/setup_guide.md").read_text()
    assert "cannot add a payment action yet" in guide
    assert "pay_vendor:" in guide and "may pay with pay_vendor" in guide


# ---- F5, F7, F8: Home counts and the Home waiting card -----------------------------------


def _home_client(tmp_path):
    client = make_app(tmp_path)
    setup(client)
    client.app.state.approvals.clock = client.clock
    return client


def test_home_counts_match_the_logbook_and_ignore_system_rows(tmp_path):
    client = _home_client(tmp_path)
    ask = lambda tool, args: client.post(  # noqa: E731
        "/check/action",
        headers=ME,
        json={"helper_id": "shop-bot", "tool": tool, "args": args, "session_id": "s"},
    ).json()
    d = {}
    for _ in range(3):  # the same ask three times: one waiting item, one decision
        d = ask("close_account", {"account": "acc-9"})
    assert d["state"] == "waiting"
    ask("close_account", {"account": "acc-10"})  # a different ask
    # system rows with no assistant (a product switch) must not count
    client.app.state.audit.write(
        __import__("orto.audit", fromlist=["AuditRecord"]).AuditRecord(
            check="warning_words", allowed=False, reason="Waiting", rule="word_wait"
        )
    )
    counts = client.app.state.audit.counts("2000-01-01T00:00:00.000000Z")
    assert counts == {"allowed": 0, "blocked": 0, "waiting": 2}
    home = client.get("/dashboard").text
    assert "Waiting for you (2)" in home
    assert re.search(r"0 blocked\. Waiting now: 2", home)


def test_repeated_identical_ask_reuses_one_waiting_item(tmp_path):
    g, _r, _c = guard(tmp_path)
    first = send(g, text=f"Card {CARD_NO}")
    again = send(g, text=f"Card {CARD_NO}")
    assert first.approval_id and first.approval_id == again.approval_id
    assert len(g._card_rules.sensitive_store.pending()) == 1  # pyright: ignore


def test_home_waiting_card_shows_the_one_line_warning_and_no_text(tmp_path):
    client = start(tmp_path)
    r = client.post(
        "/check/action",
        headers=ME,
        json={"helper_id": "shop-bot", "tool": "search_docs", "session_id": "s",
              "args": {"text": f"My card is {CARD_NO} thanks"}},
    )  # fmt: skip
    assert r.json()["state"] == "waiting"
    home = client.get("/dashboard").text
    assert "Card number inside" in home
    assert "4111" not in home and "thanks" not in home


# ---- F9: backup codes and the setup key -----------------------------------------------------


def test_backup_code_page_does_not_say_only_once():
    from orto_api.app import dashboard

    page = dashboard.render_backup_codes(["aaaa-bbbb"] * 10)
    assert "Save these now. They stay on this page until you press Continue." in page
    assert "shown only now" not in page
    secret = "JBSWY3DPEHPK3PXP"
    page = dashboard.render_enroll(secret, "me@example.test", "tok")
    assert "Save this key now. It stays on this page" in page and "only once" not in page


# ---- F3: owner words ------------------------------------------------------------------------


def test_owner_pages_do_not_talk_about_the_card(tmp_path):
    client = start(tmp_path)
    page = client.get("/dashboard/assistants/add?template=support").text
    for old in ("ready-made card", "in the card", "the job id", "job text"):
        assert old not in page, old
    assert "ready-made rules" in page and "what it does" in page
    from orto.job_card import JobCardError, templates

    try:
        templates.check(
            "support", templates.template_text("support") + "may use pay_vendor\n", set()
        )
        raise AssertionError("a new action must be refused")
    except JobCardError as exc:
        msg = str(exc)
    assert "pay_vendor" in msg and "card" not in msg


# ---- F1, F2: the website --------------------------------------------------------------------


@pytest.mark.skipif(
    not (Path(__file__).resolve().parents[1] / "website").is_dir(),
    reason="the website pages are not in this folder",
)
def test_website_trial_text_is_true_and_release_one_is_not_available_yet():
    site = {p.name: p.read_text() for p in (ROOT / "website").glob("*.html")}
    demos = (ROOT / "website/assets/demos.js").read_text()
    for name, text in site.items():
        assert "Would block" not in text and "would block" not in text.replace(
            "would block in", ""
        ), name
        assert "Available now" not in text and "only shows what it would block" not in text, name
    assert "Would block" not in demos
    assert all("trial" not in t.lower() for t in site.values())
    assert "Release 1" in site["roadmap.html"] and "roadmap.html" in site["index.html"]
