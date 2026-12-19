"""Only my links (E-LINKS, Owner Dec 6), part A: card line, trusted/blocked store, rules,
admin API. Made-up websites only; nothing is ever opened (no network)."""

import os
import shutil
import sqlite3
import time

import pytest

from orto.agent_guard import AgentGuard
from orto.agent_guard.links import LINK_REASONS, LinkChecker
from orto.audit import AuditLog
from orto.job_card import JobCard, JobCardError, stores, templates
from orto.job_card.trusted_sites import SiteBlockedError, SiteError, TrustedSites, normalize_host
from tests.conftest import API_TOKEN
from tests.dashboard_kit import FixedClock as Clock

BASE = {
    "tools": {
        "send_email": {"kind": "email", "email_domains": ["example.com", "gmail.com"]},
        "send_sms": {},
        "fetch_page": {"kind": "http", "url_hosts": ["shop.example.com"]},
        "post_chat": {},
        "issue_refund": {},
    },
    "resolve_dns": False,
}
CARD = """\
helper: link-bot
job id: links-2026
job: Answers customers and sends short messages.
mode: {mode}
ends on: 2099-12-31
may use send_email
may send email to example.com
may send email to gmail.com
may use send_sms
may use post_chat
may use fetch_page
may open website shop.example.com
{extra}
"""
ONLY = "only my links"
HELPER_TOKEN = "made-up-helper-token-0042"
DAY = 24 * 3600


def make(tmp_path, mode="enforce", extra=ONLY, audit=None, sites=None, base=None):
    sites = sites if sites is not None else TrustedSites(str(tmp_path / "sites.db"), audit=audit)
    clock = Clock()
    sites.clock = clock
    g = AgentGuard(
        base or BASE,
        audit=audit,
        job_card=JobCard.parse(CARD.format(mode=mode, extra=extra)),
        approval_store=str(tmp_path / "approvals.db"),
        site_store=sites,
    )
    return g, sites, clock


def chat(text):
    return {"text": text}


def held_ids(sites):
    return [h["approval_id"] for h in sites.held()]


# ---- the card line ----------------------------------------------------------------------


def test_card_line_and_the_three_ready_made_sets():
    card = JobCard.parse(CARD.format(mode="enforce", extra=ONLY))
    assert card.only_my_links and card.asks_person
    assert not JobCard.parse(CARD.format(mode="enforce", extra="")).only_my_links
    with pytest.raises(JobCardError):
        JobCard.parse(CARD.format(mode="enforce", extra="only my links please"))
    for name in templates.TEMPLATES:
        base = templates.template_card(name)
        assert base.only_my_links, name
        text = templates.template_text(name).replace("only my links\n", "")
        with pytest.raises(JobCardError, match="only my links"):
            templates.check(name, text)


# ---- works when: an untrusted link is BLOCKED, with two choices ----------------------------


def test_untrusted_link_is_blocked_and_held_with_both_choices(tmp_path):
    g, sites, _clock = make(tmp_path)
    alerts = []
    g._card_rules.approvals.notify = lambda kind, count=1: alerts.append(kind)
    d = g.check("post_chat", chat("New deals at brand-new-shop.com/sale"), session_id="s1")
    assert not d.allowed and d.state == "blocked" and d.rule == "link_not_trusted"
    assert d.reason == "Blocked: " + LINK_REASONS["link_not_trusted"]
    assert d.approval_id  # recorded: a person can choose
    [item] = sites.held()
    assert item["approval_id"] == d.approval_id
    assert item["hosts"] == ["brand-new-shop.com"] and item["on_blocked_list"] == []
    assert item["choices"] == ["allow_once", "always_trust"]
    [waiting] = g._card_rules.approvals.pending()
    assert "not on your trusted list" in waiting["summary"]
    assert "brand-new-shop" not in waiting["summary"]  # the website is shown from the held row
    assert alerts == ["waiting"]  # the phone alert (a count only)
    # the website name from the message is not kept plain in any file
    raw = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    assert b"brand-new-shop" not in raw


def test_card_websites_and_email_domains_are_trusted(tmp_path):
    g, sites, _clock = make(tmp_path)
    for text in (
        "Your order: shop.example.com/orders/1",
        "See www.example.com/help and docs.example.com/faq",
        "Write to help@example.com",
    ):
        assert g.check("post_chat", chat(text), session_id="s1").allowed, text
    # an email address is not a link: a reply to a customer's free-mail address works
    reply = {"to": "a.customer@gmail.com", "subject": "Hi", "body": "Thanks for your order!"}
    assert g.check("send_email", reply, session_id="s1").allowed
    assert sites.held() == []


def test_allow_this_once_frees_that_one_message_only(tmp_path):
    g, sites, _clock = make(tmp_path)
    args = chat("Track it at parcel-tracker-now.com/t/9")
    d = g.check("post_chat", args, session_id="s1")
    store = g._card_rules.approvals
    store.answer(d.approval_id, True)  # the person's "Allow this once" (API asks to be sure)
    d2 = g.check("post_chat", args, session_id="s1", approval_id=d.approval_id)
    assert d2.allowed and d2.rule == "approved_by_person"
    d3 = g.check("post_chat", args, session_id="s1", approval_id=d.approval_id)
    assert not d3.allowed and d3.rule == "approval_used"
    other = g.check("post_chat", chat("parcel-tracker-now.com/t/10"), session_id="s1",
                    approval_id=d.approval_id)  # fmt: skip
    assert not other.allowed
    # the website is still not trusted: the next message is blocked again
    d4 = g.check("post_chat", args, session_id="s1")
    assert d4.rule == "link_not_trusted" and d4.approval_id != d.approval_id


def test_asking_again_before_an_answer_stays_blocked(tmp_path):
    g, _sites, _clock = make(tmp_path)
    args = chat("parcel-tracker-now.com/t/9")
    d = g.check("post_chat", args, session_id="s1")
    again = g.check("post_chat", args, session_id="s1", approval_id=d.approval_id)
    assert again.state == "blocked" and again.rule == "link_not_trusted"
    assert again.approval_id == d.approval_id
    g._card_rules.approvals.answer(d.approval_id, False)
    no = g.check("post_chat", args, session_id="s1", approval_id=d.approval_id)
    assert not no.allowed and no.rule == "denied_by_person"


def test_always_trust_starts_after_24_hours_and_can_be_cancelled(tmp_path):
    g, sites, clock = make(tmp_path)
    alerts = []
    sites.notify = lambda kind, count=1: alerts.append(kind)
    args = chat("Book at partner-hotel.example/rooms")
    assert g.check("post_chat", args, session_id="s1").rule == "link_not_trusted"
    change = sites.trust("partner-hotel.example")
    assert change["status"] == "waits" and change["seconds_left"] == DAY
    assert alerts == ["site_trust"]
    assert sites.trust("partner-hotel.example")["change_id"] == change["change_id"]  # no twice
    assert alerts == ["site_trust"]
    clock.now += DAY - 60
    assert g.check("post_chat", args, session_id="s1").rule == "link_not_trusted"
    clock.now += 60
    assert g.check("post_chat", args, session_id="s1").allowed
    assert g.check("post_chat", chat("www.partner-hotel.example/x"), session_id="s1").allowed
    assert [s["host"] for s in sites.overview()["trusted"]] == ["partner-hotel.example"]
    # a cancelled trust never starts
    c2 = sites.trust("other-partner.example")
    sites.cancel(c2["change_id"])
    with pytest.raises(SiteError):
        sites.cancel(c2["change_id"])
    clock.now += 2 * DAY
    assert g.check("post_chat", chat("other-partner.example/x"), session_id="s1").rule == (
        "link_not_trusted"
    )


def test_stricter_works_at_once(tmp_path):
    g, sites, clock = make(tmp_path)
    sites.trust("partner-hotel.example")
    clock.now += DAY
    args = chat("partner-hotel.example/rooms")
    assert g.check("post_chat", args, session_id="s1").allowed
    sites.untrust("partner-hotel.example")  # at once
    assert g.check("post_chat", args, session_id="s1").rule == "link_not_trusted"
    # blocking replaces a waiting trust (it never starts)
    sites.trust("fresh-site.com")
    sites.block("fresh-site.com")
    clock.now += 2 * DAY
    d = g.check("post_chat", chat("fresh-site.com/new"), session_id="s1")
    assert d.rule == "link_site_blocked"
    assert sites.overview()["pending"] == []


def test_blocked_list_blocks_also_card_websites(tmp_path):
    g, sites, _clock = make(tmp_path)
    sites.block("shop.example.com")
    d = g.check("post_chat", chat("shop.example.com/orders/1"), session_id="s1")
    assert not d.allowed and d.rule == "link_site_blocked" and d.approval_id
    assert d.reason == "Blocked: " + LINK_REASONS["link_site_blocked"]
    [item] = sites.held()
    assert item["on_blocked_list"] == ["shop.example.com"]
    [waiting] = g._card_rules.approvals.pending()
    assert "blocked list" in waiting["summary"]


def test_blocked_site_is_shown_before_trusting_and_moved_in_one_step(tmp_path):
    g, sites, clock = make(tmp_path)
    sites.block("old-partner.example")
    with pytest.raises(SiteBlockedError, match="blocked list"):  # shown BEFORE accepting
        sites.trust("old-partner.example")
    assert sites.overview()["pending"] == []
    change = sites.trust("old-partner.example", move_from_blocked=True)
    assert change["kind"] == "move"
    args = chat("old-partner.example/deal")
    clock.now += DAY - 1  # never accept-then-still-blocked, never trusted early
    assert g.check("post_chat", args, session_id="s1").rule == "link_site_blocked"
    assert [b["host"] for b in sites.overview()["blocked"]] == ["old-partner.example"]
    clock.now += 1
    assert g.check("post_chat", args, session_id="s1").allowed
    view = sites.overview()
    assert view["blocked"] == [] and [t["host"] for t in view["trusted"]] == ["old-partner.example"]


def test_a_wider_blocked_entry_is_never_bypassed(tmp_path):
    _g, sites, _clock = make(tmp_path)
    sites.block("example.net")
    with pytest.raises(SiteError, match="covered by the blocked entry"):
        sites.trust("shop.example.net", move_from_blocked=True)


def test_taking_a_site_off_the_blocked_list_waits_24_hours(tmp_path):
    g, sites, clock = make(tmp_path)
    sites.block("shop.example.com")
    args = chat("shop.example.com/orders")
    sites.unblock("shop.example.com")
    clock.now += DAY - 1
    assert g.check("post_chat", args, session_id="s1").rule == "link_site_blocked"
    clock.now += 1
    assert g.check("post_chat", args, session_id="s1").allowed
    with pytest.raises(SiteError):
        sites.unblock("never-blocked.example")


# ---- danger links never get a choice ---------------------------------------------------------


@pytest.mark.parametrize(
    "text, rule",
    [
        ("Click javascript:alert(1)", "link_script"),
        ("data:text/html;base64,PHNjcmlwdD4=", "link_data"),
        ("Reset at paypa1.com/reset", "link_lookalike"),
        ("Pay here bit.ly/abc", "link_shortener"),
        ("paypal.com@evil.example/secure", "link_userinfo"),
        ("paypal.com.example.net/login", "link_pretends"),  # the trusted name as a sub-domain
        ("see xn--bcher-kva.com/x", "link_unsure_idn"),
    ],
)
def test_danger_links_stay_blocked_with_no_choice(tmp_path, text, rule):
    g, sites, _clock = make(tmp_path)
    d = g.check("post_chat", chat(text), session_id="s1")
    assert not d.allowed and d.rule == rule and d.approval_id is None, d
    assert d.reason == "Blocked: " + LINK_REASONS[rule]
    assert sites.held() == [] and g._card_rules.approvals.pending() == []


def test_danger_wins_over_the_trusted_list(tmp_path):
    g, sites, clock = make(tmp_path)
    sites.trust("paypa1.com")  # a person may trust it, but a look-alike stays blocked
    clock.now += DAY
    d = g.check("post_chat", chat("paypa1.com/deal"), session_id="s1")
    assert d.rule == "link_lookalike" and d.approval_id is None
    # a danger link next to an untrusted one: the danger decides, no choice
    d = g.check("post_chat", chat("new-shop.example and javascript:x()"), session_id="s1")
    assert d.rule == "link_script" and d.approval_id is None


def test_names_that_can_never_be_trusted():
    for bad in ("bit.ly", "gmail.com", "github.io", "xn--80ak6aa92e.com", "1.2.3.4", "shop",
                "a@shop.example", "shop.example:8080", "pаypal.com"):  # fmt: skip
        with pytest.raises(SiteError):
            normalize_host(bad, for_trust=True)
    assert normalize_host("https://Shop.Example.com/path?x=1") == "shop.example.com"
    assert normalize_host("*.shop.example.") == "shop.example"
    assert normalize_host("me.github.io", for_trust=True) == "me.github.io"


# ---- trial mode and no change without the line -----------------------------------------------


def test_trial_mode_holds_the_link_for_real(tmp_path):
    g, sites, _clock = make(tmp_path, mode="trial")
    d = g.check("post_chat", chat("brand-new-shop.com"), session_id="s1")
    assert not d.allowed and d.rule == "link_not_trusted" and d.approval_id
    assert d.reason.startswith("Blocked: a link goes to a website")
    assert [h["approval_id"] for h in sites.held()] == [d.approval_id]


def test_without_the_line_nothing_changes(tmp_path, monkeypatch):
    def never(*_a, **_k):
        raise AssertionError("only-my-links check used without the line")

    monkeypatch.setattr(LinkChecker, "check_only_mine", never)
    card = JobCard.parse(CARD.format(mode="enforce", extra=""))
    g = AgentGuard(BASE, job_card=card, approval_store=None, site_store=str(tmp_path / "s.db"))
    assert g._card_rules.sites is None and not (tmp_path / "s.db").exists()
    assert g.check("post_chat", chat("Thanks! www.wikipedia.org/wiki/Tea")).allowed
    assert g.check("post_chat", chat("New deals at brand-new-shop.com/sale")).allowed
    assert g.check("post_chat", chat("javascript:alert(1)")).rule == "link_script"
    assert g.check("post_chat", chat("deal at amazom.com/deal")).rule == "link_unsure_no_person"
    d = g.check("post_chat", chat("Reset at paypa1.com/reset"))
    assert d.rule == "link_lookalike" and d.approval_id is None


# ---- tamper-proof store ------------------------------------------------------------------------


def test_store_survives_restart_and_key_file_is_private(tmp_path):
    path = str(tmp_path / "sites.db")
    sites = TrustedSites(path)
    sites.block("bad-partner.example")
    sites.trust("good-partner.example")
    sites.close()
    again = TrustedSites(path)
    view = again.overview()
    assert [b["host"] for b in view["blocked"]] == ["bad-partner.example"]
    assert [p["host"] for p in view["pending"]] == ["good-partner.example"]
    assert oct(os.stat(path + ".key").st_mode & 0o777) == "0o600"
    assert "sites" in stores.STORES and stores.is_store_file(path)


@pytest.mark.parametrize("how", ["trusted row", "pending sooner", "blocked row deleted", "state"])
def test_tampered_store_is_refused(tmp_path, how):
    path = str(tmp_path / "sites.db")
    sites = TrustedSites(path)
    sites.block("bad-partner.example")
    sites.trust("good-partner.example")
    sites.close()
    with sqlite3.connect(path) as db:
        if how == "trusted row":
            db.execute("INSERT INTO sites VALUES ('evil-shop.example', 'trusted', 1.0)")
        if how == "pending sooner":
            db.execute("UPDATE changes SET active_at = 0")
        if how == "blocked row deleted":
            db.execute("DELETE FROM sites WHERE list = 'blocked'")
        if how == "state":
            db.execute("DELETE FROM meta WHERE k = 'state'")
    with pytest.raises(ValueError, match="outside Orto"):
        TrustedSites(path).lists()


def test_tamper_while_running_blocks_links(tmp_path):
    g, sites, _clock = make(tmp_path)
    with sqlite3.connect(str(tmp_path / "sites.db")) as db:
        db.execute("INSERT INTO sites VALUES ('evil-shop.example', 'trusted', 1.0)")
    d = g.check("post_chat", chat("evil-shop.example/pay"), session_id="s1")
    assert not d.allowed and d.rule == "link_store_error" and d.approval_id is None
    # a card with the line refuses to start on a damaged store
    with pytest.raises(ValueError, match="outside Orto"):
        AgentGuard(BASE, job_card=JobCard.parse(CARD.format(mode="enforce", extra=ONLY)),
                   approval_store=str(tmp_path / "a2.db"),
                   site_store=str(tmp_path / "sites.db"))  # fmt: skip


def test_older_copy_and_missing_key_are_refused(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    path = str(tmp_path / "sites.db")
    sites = TrustedSites(path, audit=audit)
    sites.block("bad-partner.example")
    sites.close()
    shutil.copy(path, str(tmp_path / "old.db"))
    sites = TrustedSites(path, audit=audit)
    sites.block("another-bad.example")
    sites.close()
    shutil.copy(str(tmp_path / "old.db"), path)  # the older copy (bad-partner only) put back
    with pytest.raises(ValueError):
        TrustedSites(path, audit=audit).lists()
    os.remove(path + ".key")
    with pytest.raises(ValueError):
        TrustedSites(path, audit=audit)


def test_logbook_records_every_change_and_password_reset_holds(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    sites = TrustedSites(str(tmp_path / "sites.db"), audit=audit)
    clock = Clock()
    sites.clock = clock
    c = sites.trust("partner.example")
    sites.block("bad.example")
    sites.untrust("partner.example")
    sites.trust("partner.example")
    clock.now += DAY - 10
    assert sites.hold_until(clock.now + DAY) == 1  # after a password reset: 24 hours again
    clock.now += 20
    assert sites.lists()[0] == frozenset()
    clock.now += DAY
    assert sites.lists()[0] == frozenset({"partner.example"})
    rules = [r["rule"] for r in audit.query(limit=50) if r["check"] == "trusted_sites"]
    for rule in ("site_trust_pending", "site_blocked", "site_untrusted", "site_change_held",
                 "site_change_active"):  # fmt: skip
        assert rule in rules, rule
    assert c["change_id"].startswith("sc_")
    assert audit.verify()["ok"]


# ---- admin API ---------------------------------------------------------------------------------


def make_app(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from orto_api.app.app import register_routes
    from orto_api.app.config import AuditConfig, AuthConfig, Config

    path = tmp_path / "links.card"
    path.write_text(CARD.format(mode="enforce", extra=ONLY))
    config = Config(
        input_scanners=[],
        output_scanners=[],
        auth=AuthConfig(type="http_bearer", token=API_TOKEN),
        agent_guard=BASE,
        job_cards=[str(path)],
        helper_tokens=[{"token": HELPER_TOKEN, "helpers": ["link-bot"]}],
        audit=AuditConfig(path=str(tmp_path / "audit.db")),
    )
    app = FastAPI()
    register_routes(app, config, lambda: [], lambda: [])
    clock = Clock()
    app.state.trusted_sites.clock = clock
    return TestClient(app), clock


ME = {"Authorization": "Bearer " + HELPER_TOKEN}
ADMIN = {"Authorization": "Bearer " + API_TOKEN}


def act(client, text, approval_id=None):
    body = {"tool": "post_chat", "args": {"text": text}, "helper_id": "link-bot",
            "session_id": "s1"}  # fmt: skip
    if approval_id:
        body["approval_id"] = approval_id
    return client.post("/check/action", headers=ME, json=body).json()


def test_api_lists_and_changes_are_admin_only(tmp_path):
    client, clock = make_app(tmp_path)
    for method, url, body in (
        ("get", "/links/sites", None),
        ("get", "/links/held", None),
        ("post", "/links/trusted", {"host": "partner.example"}),
        ("post", "/links/blocked", {"host": "bad.example"}),
    ):
        call = getattr(client, method)
        kwargs = {"json": body} if body else {}
        assert call(url, headers=ME, **kwargs).status_code == 403
        assert call(url, **kwargs).status_code in (401, 403)
    # Owner, Dec 7: trusting and unblocking need the owner password (here: no account yet)
    for url, host in (("/links/trusted", "partner.example"), ("/links/blocked/remove", "x.example")):
        r = client.post(url, headers=ADMIN, json={"host": host})
        assert r.status_code == 409 and "dashboard" in r.json()["message"], url
    sites = client.app.state.trusted_sites  # what the dashboard does (PIN + code)
    r = sites.trust("partner.example")
    assert r["status"] == "waits"
    cid = r["change_id"]
    view = client.get("/links/sites", headers=ADMIN).json()
    assert view["trusted"] == [] and view["pending"][0]["change_id"] == cid
    assert client.post(f"/links/pending/{cid}/cancel", headers=ADMIN).json()["cancelled"]
    assert client.post(f"/links/pending/{cid}/cancel", headers=ADMIN).status_code == 409
    assert client.post("/links/blocked", headers=ADMIN, json={"host": "bad.example"}).status_code == 200
    blocked = client.get("/links/sites", headers=ADMIN).json()["blocked"]
    assert [b["host"] for b in blocked] == ["bad.example"]
    sites.trust("partner.example")
    clock.now += DAY
    assert client.post(
        "/links/trusted/remove", headers=ADMIN, json={"host": "partner.example"}
    ).json()["status"] == "now"


def test_api_held_link_is_never_allowed_with_the_admin_key(tmp_path):
    """Owner, Dec 7: a held link is allowed once only on the dashboard (PIN)."""
    client, _clock = make_app(tmp_path)
    text = "Deals at brand-new-shop.com/sale"
    d = act(client, text)
    assert d["state"] == "blocked" and d["rule"] == "link_not_trusted" and d["approval_id"]
    aid = d["approval_id"]
    [held] = client.get("/links/held", headers=ADMIN).json()["held"]
    assert held["approval_id"] == aid and held["hosts"] == ["brand-new-shop.com"]
    assert held["choices"] == ["allow_once", "always_trust"]
    r = client.post(f"/approvals/{aid}/answer", headers=ADMIN, json={"answer": "yes"})
    assert r.status_code == 409 and "dashboard (PIN)" in r.json()["message"]
    assert client.post(f"/links/held/{aid}/allow-once", headers=ME,
                       json={"are_you_sure": True}).status_code == 403  # fmt: skip
    r = client.post(f"/links/held/{aid}/allow-once", headers=ADMIN, json={"are_you_sure": "yes"})
    assert r.status_code == 422  # only a real true
    r = client.post(f"/links/held/{aid}/allow-once", headers=ADMIN, json={"are_you_sure": True})
    assert r.status_code == 409 and "dashboard (PIN)" in r.json()["message"]
    assert act(client, text, aid)["allowed"] is False  # still held
    assert [h["approval_id"] for h in client.get("/links/held", headers=ADMIN).json()["held"]] == [
        aid
    ]
    # No still works with the admin key (stricter)
    r = client.post(f"/approvals/{aid}/answer", headers=ADMIN, json={"answer": "no"})
    assert r.status_code == 200
    assert act(client, text, aid)["allowed"] is False


def test_api_trust_from_a_held_link_is_dashboard_only(tmp_path):
    """Owner, Dec 7 (review finding 5c): "Always trust this website" is never started
    with the admin key; the held link still shows the blocked list first."""
    client, clock = make_app(tmp_path)
    client.post("/links/blocked", headers=ADMIN, json={"host": "old-partner.example"})
    d = act(client, "old-partner.example/deal")
    assert d["rule"] == "link_site_blocked"
    aid = d["approval_id"]
    [held] = client.get("/links/held", headers=ADMIN).json()["held"]
    assert held["on_blocked_list"] == ["old-partner.example"]
    for body in ({}, {"move_from_blocked": True}):
        r = client.post(f"/links/held/{aid}/trust", headers=ADMIN, json=body)
        assert r.status_code == 409 and "dashboard" in r.json()["message"]
    r = client.app.state.trusted_sites.trust("old-partner.example", True)  # the dashboard
    assert r["kind"] == "move"
    assert act(client, "old-partner.example/deal")["rule"] == "link_site_blocked"
    clock.now += DAY
    assert act(client, "old-partner.example/deal")["allowed"] is True


def test_api_danger_link_is_never_held(tmp_path):
    client, _clock = make_app(tmp_path)
    d = act(client, "Reset at paypa1.com/reset")
    assert d["rule"] == "link_lookalike" and d["approval_id"] is None
    assert client.get("/links/held", headers=ADMIN).json()["held"] == []
    t0 = time.time()
    assert act(client, "javascript:alert(1)")["approval_id"] is None
    assert time.time() - t0 < 5


# ---- repair: links WITH a scheme (https://...) ----------------------------------------------

WIDE = {  # the base policy allows these websites; the card only names shop.example.com
    **BASE,
    "url_hosts": ["shop.example.com", "partner.example", "brand-new.example", "evil.example"],
}


def test_https_link_to_an_untrusted_site_is_held_with_both_choices(tmp_path):
    g, sites, _clock = make(tmp_path, base=WIDE)
    args = chat("Book at https://partner.example/rooms?x=1")
    d = g.check("post_chat", args, session_id="s1")
    assert not d.allowed and d.rule == "link_not_trusted" and d.approval_id, d
    [item] = sites.held()
    assert item["hosts"] == ["partner.example"]
    assert item["choices"] == ["allow_once", "always_trust"]
    # allow once frees that exact https message, once
    g._card_rules.approvals.answer(d.approval_id, True)
    d2 = g.check("post_chat", args, session_id="s1", approval_id=d.approval_id)
    assert d2.allowed and d2.rule == "approved_by_person"
    assert not g.check("post_chat", args, session_id="s1", approval_id=d.approval_id).allowed
    other = g.check("post_chat", chat("https://partner.example/other"), session_id="s1",
                    approval_id=d.approval_id)  # fmt: skip
    assert not other.allowed


def test_trusted_site_passes_for_https_links_and_url_arguments(tmp_path):
    g, sites, clock = make(tmp_path, base=WIDE)
    sites.trust("partner.example")
    args = chat("https://partner.example/x")
    assert g.check("post_chat", args, session_id="s1").rule == "link_not_trusted"
    clock.now += DAY
    assert g.check("post_chat", args, session_id="s1").allowed
    assert g.check("post_chat", chat("partner.example/x"), session_id="s1").allowed
    # the card's own website allow-list for a URL argument (fetch_page) too
    assert g.check("fetch_page", {"url": "https://partner.example/page"}, session_id="s1").allowed
    sites.untrust("partner.example")  # stricter: at once, for https too
    assert g.check("post_chat", args, session_id="s1").rule == "link_not_trusted"
    # the blocked list: https link held as blocked, never allowed by the trusted step
    sites.block("partner.example")
    d = g.check("post_chat", args, session_id="s1")
    assert d.rule == "link_site_blocked" and d.approval_id


def test_https_danger_links_still_win_with_no_choice(tmp_path):
    g, sites, clock = make(tmp_path, base=WIDE)
    sites.trust("brand-new.example")
    clock.now += DAY
    for text in ("https://paypal.com@evil.example/login", "https://paypa1.com/reset",
                 "https://brand-new.example:99999/x", "https://bit.ly/abc"):  # fmt: skip
        d = g.check("post_chat", chat(text), session_id="s1")
        assert not d.allowed and d.approval_id is None, (text, d)
    assert sites.held() == []
    # an https link in a message to a host the policy url_hosts does not list: "only my
    # links" decides it (held, both choices); url_hosts is the ceiling for kind:http only
    d = g.check("post_chat", chat("https://not-in-policy.example/x"), session_id="s1")
    assert not d.allowed and d.rule == "link_not_trusted" and d.approval_id


def test_https_without_the_line_is_unchanged(tmp_path):
    card = JobCard.parse(CARD.format(mode="enforce", extra=""))
    g = AgentGuard(WIDE, job_card=card, approval_store=None)
    d = g.check("post_chat", chat("https://partner.example/x"))
    assert not d.allowed and d.rule == "job_card_website" and d.approval_id is None
    assert g.check("post_chat", chat("https://shop.example.com/orders/1")).allowed


def test_copied_back_store_without_a_logbook_is_like_the_limit_store(tmp_path):
    """Without a logbook nothing outside the store remembers its write counter: an older
    copy put back across a restart cannot be told apart (the money limit store behaves the
    same way). While Orto runs, the older copy is refused."""
    path = str(tmp_path / "sites.db")
    sites = TrustedSites(path)
    shutil.copy(path, str(tmp_path / "old.db"))
    sites.block("bad.example")
    shutil.copy(str(tmp_path / "old.db"), path)
    with pytest.raises(ValueError):
        sites.lists()


# ---- look-alike Fix A (Dec 13): close names WAIT, real tricks stay blocked --------------------


def trusted_shop(tmp_path):
    g, sites, clock = make(tmp_path)
    sites.trust("bakkerflour.com")
    clock.now += DAY
    return g, sites


@pytest.mark.parametrize(
    "text",
    ["see bakkerfloor.com/x", "see bakkerflour-login.com/x", "see bakkerflou.com/x"],
)
def test_one_letter_away_or_longer_name_waits_with_a_note(tmp_path, text):
    g, sites = trusted_shop(tmp_path)
    d = g.check("post_chat", chat(text), session_id="s1")
    assert not d.allowed and d.rule == "link_not_trusted" and d.approval_id, d
    [item] = sites.held()  # held: Allow once / No / Trust are offered
    assert item["choices"] == ["allow_once", "always_trust"]
    assert list(item["similar"].values()) == ["bakkerflour.com"]


def test_the_note_shows_on_the_waiting_page(tmp_path):
    g, sites = trusted_shop(tmp_path)
    g.check("post_chat", chat("see bakkerfloor.com/x"), session_id="s1")
    from orto_api.app.dashboard import _link_card

    held = sites.held()[0]
    item = {"approval_id": held["approval_id"], "seconds_left": 600, "summary": "x",
            "helper_id": "link-bot"}  # fmt: skip
    card = _link_card("csrf", item, held)
    assert "Looks a lot like bakkerflour.com: check it is the real one." in card


@pytest.mark.parametrize(
    "text, rule",
    [
        ("see bakkerfl0ur.com/x", "link_lookalike"),  # 0 for o
        ("see bakkerf1our.com/x", "link_lookalike"),  # 1 for l
        ("see bakkerflour.net/x", "link_lookalike"),  # the same name, another ending
        ("see pаypal.com/x", None),  # a Cyrillic letter (mixed alphabets)
        ("paypal.com@other-site.net/x", "link_userinfo"),
        ("paypal.com.example.net/login", "link_pretends"),
    ],
)
def test_real_lookalike_tricks_stay_blocked_with_no_choice(tmp_path, text, rule):
    g, sites = trusted_shop(tmp_path)
    d = g.check("post_chat", chat(text), session_id="s1")
    assert not d.allowed and d.approval_id is None and sites.held() == [], d
    if rule:
        assert d.rule == rule
