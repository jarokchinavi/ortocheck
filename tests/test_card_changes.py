"""Rules review findings 2 and 6 (Owner, Dec 7): every LOOSER change to an assistant's
rules file waits 24 hours, sends an alert and can be cancelled; a stricter change works at
once. A rename in the files waits too. Made-up data only, a fake clock."""

import sqlite3

import pytest

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog
from orto.job_card import JobCard
from orto.job_card.card_changes import WAIT_SECONDS, CardChangeError, CardChanges
from orto.job_card.limits import LimitStore
from tests.dashboard_kit import (
    API_TOKEN,
    HELPER_TOKEN,
    Clock,
    field,
    form,
    make_app,
    page_csrf,
    setup,
)

DAY = WAIT_SECONDS
CARD = """\
helper: desk-bot
job id: desk-1
job: Made-up helper for checks.
mode: enforce
ends on: 2030-01-31
may use search_docs
may use send_email
may send email to example.com
may open website docs.example.com
may use send_reply
may use close_account
may pay with pay_invoice
never more than 100 EUR each
reads customer data with: search_docs
internal address: owner.shop@gmail.com
replies only to the customer with: send_reply
needs a person for: close_account
only my links
only my payees
"""


def card(text=CARD, source="desk.card"):
    return JobCard.parse(text, source=source)


class Fixture:
    def __init__(self, tmp_path):
        self.clock = Clock()
        self.audit = AuditLog(str(tmp_path / "audit.db"))
        self.path = str(tmp_path / "orto_card_changes.db")
        self.store = self.open()
        self.alerts = []

    def open(self):
        store = CardChanges(self.path, audit=self.audit)
        store.clock = self.clock
        store.notify = lambda kind, count=1: self.alerts.append(kind)
        return store

    def rules(self):
        return [r["rule"] for r in self.audit.query(limit=200)]


@pytest.fixture
def fx(tmp_path):
    return Fixture(tmp_path)


LOOSER = [
    ("add a tool", lambda t: t + "may use fetch_page\n", lambda c: "fetch_page" in c.tools),
    ("add an email domain", lambda t: t + "may send email to example.org\n",
     lambda c: "example.org" in c.email_domains),
    ("add a website", lambda t: t + "may open website shop.example.com\n",
     lambda c: "shop.example.com" in c.websites),
    ("add an internal address", lambda t: t + "internal address: boss.shop@gmail.com\n",
     lambda c: "boss.shop@gmail.com" in c.internal_addresses),
    ("later ends on", lambda t: t.replace("2030-01-31", "2031-01-31"),
     lambda c: c.ends_on.year == 2031),
    ("remove only my payees", lambda t: t.replace("only my payees\n", ""),
     lambda c: not c.only_my_payees),
    ("remove only my links", lambda t: t.replace("only my links\n", ""),
     lambda c: not c.only_my_links),
    ("remove needs a person", lambda t: t.replace("needs a person for: close_account\n", ""),
     lambda c: "close_account" not in c.needs_person),
    ("remove replies only", lambda t: t.replace("replies only to the customer with: send_reply\n",
                                                ""),
     lambda c: "send_reply" not in c.reply_tools),
]  # fmt: skip


def test_first_run_takes_the_current_card_as_applied(fx):
    in_force, due = fx.store.apply(card())
    assert in_force == card() and due is None
    assert fx.store.pending() == [] and fx.alerts == []
    [start] = fx.store.history("desk-bot")
    assert start["part"] == "card" and start["direction"] == "new"
    assert fx.store.change_counts("desk-bot") == {}
    assert fx.store.in_force("desk-bot")["only_my_payees"] is True


@pytest.mark.parametrize("name,edit,looser", LOOSER, ids=[x[0] for x in LOOSER])
def test_each_loosening_waits_24_hours_then_applies(fx, name, edit, looser):
    fx.store.apply(card())
    new = card(edit(CARD))
    assert looser(new)
    in_force, due = fx.store.apply(new)
    assert not looser(in_force), name  # the old rule stays
    assert due == pytest.approx(fx.clock() + DAY)
    assert fx.alerts == ["card_loosening"] and "card_change_pending" in fx.rules()
    [waiting] = fx.store.pending()
    assert waiting["raise_id"].startswith("cc_") and waiting["kind"] == "card"
    assert waiting["seconds_left"] > DAY - 60
    fx.clock.tick(DAY - 60)
    assert not looser(fx.store.apply(new)[0])
    assert fx.alerts == ["card_loosening"]  # the same change: no second alert
    fx.clock.tick(120)
    in_force, due = fx.store.apply(new)
    assert looser(in_force) and due is None and fx.store.pending() == []
    assert "card_change_active" in fx.rules()


@pytest.mark.parametrize("name,edit,looser", LOOSER, ids=[x[0] for x in LOOSER])
def test_each_loosening_can_be_cancelled(fx, name, edit, looser):
    fx.store.apply(card())
    new = card(edit(CARD))
    fx.store.apply(new)
    [waiting] = fx.store.pending()
    assert fx.store.cancel(waiting["raise_id"])["cancelled"] is True
    with pytest.raises(CardChangeError):
        fx.store.cancel(waiting["raise_id"])  # once only
    fx.clock.tick(3 * DAY)
    assert not looser(fx.store.apply(new)[0]), name  # stays cancelled for that value
    assert fx.store.pending() == [] and "card_change_cancelled" in fx.rules()
    history = fx.store.history("desk-bot")
    assert [h["status"] for h in history if h["direction"] == "looser"] == ["cancelled"]


def test_stricter_changes_apply_at_once(fx):
    fx.store.apply(card())
    text = (
        CARD.replace("may send email to example.com\n", "")
        .replace("may open website docs.example.com\n", "")
        .replace("2030-01-31", "2029-06-30")
        .replace("may use close_account\n", "")
        .replace("needs a person for: close_account\n", "needs a person for: send_email\n")
        .replace("internal address: owner.shop@gmail.com\n", "")
    )
    in_force, due = fx.store.apply(card(text))
    assert due is None and fx.store.pending() == [] and fx.alerts == []
    assert in_force.email_domains == [] and in_force.websites == []
    assert in_force.ends_on.isoformat() == "2029-06-30"
    assert "close_account" not in in_force.tools
    assert in_force.needs_person == {"send_email"} and in_force.internal_addresses == []
    assert "card_change_stricter" in fx.rules()
    assert {h["direction"] for h in fx.store.history("desk-bot")[1:]} == {"stricter"}


def test_mode_and_job_text_are_not_loosenings(fx):
    fx.store.apply(card())
    text = CARD.replace("mode: enforce", "mode: trial").replace("Made-up", "Changed")
    in_force, due = fx.store.apply(card(text))
    assert in_force.mode == "trial" and in_force.description.startswith("Changed")
    assert due is None and fx.store.pending() == []


def test_money_follows_the_money_limit_rule_and_is_in_the_history(fx):
    fx.store.apply(card())
    in_force, _ = fx.store.apply(card(CARD.replace("100 EUR each", "900 EUR each")))
    assert in_force.money["hard_each:all"] == 90000  # the limit store holds it back itself
    assert fx.store.pending() == []
    [item] = [h for h in fx.store.history("desk-bot") if h["part"] == "money:hard_each:all"]
    assert item["direction"] == "looser" and item["status"] == "money"


def test_a_changed_back_part_replaces_its_waiting_change(fx):
    fx.store.apply(card())
    fx.store.apply(card(CARD + "may use fetch_page\n"))
    fx.store.apply(card())
    assert fx.store.pending() == []
    assert [h["status"] for h in fx.store.history("desk-bot")][1:] == ["replaced"]


def test_the_guard_keeps_the_old_rule_and_switches_after_24_hours(tmp_path, fx):
    policy = {"tools": {"search_docs": {}, "send_email": {
        "kind": "email", "email_domains": ["example.com", "example.org"]}}, "resolve_dns": False}  # fmt: skip
    text = (
        "helper: mail-bot\njob id: mail-1\njob: Made-up.\nmode: enforce\nends on: 2099-01-01\n"
        "may use search_docs\nmay use send_email\nmay send email to example.com\n"
    )
    AgentGuard(policy, job_card=JobCard.parse(text), change_store=fx.store)
    looser = JobCard.parse(text + "may send email to example.org\n")
    guard = AgentGuard(policy, job_card=looser, change_store=fx.store)
    mail = {"to": "ann@example.org", "body": "Hello"}
    assert guard.check("send_email", mail).allowed is False
    assert guard.requested_card == looser and guard.job_card != looser
    fx.clock.tick(DAY + 1)
    assert guard.check("send_email", mail).allowed  # active in the running guard
    assert guard.job_card.email_domains == ["example.com", "example.org"]


def test_a_rename_in_the_files_waits_and_keeps_the_old_rules(tmp_path, fx):
    limits = LimitStore(str(tmp_path / "limits.db"), audit=fx.audit)
    limits.clock = fx.clock
    fx.store.note_start([("desk-bot", "desk.card", "tok-1")])
    fx.store.apply(card())
    limits.sync("desk-bot", "desk-1", {"hard_each:all": 10000}, "EUR", {"pay_invoice": "payment"})
    # next start: desk-bot is gone, pay-bot appears in the same file with a looser card
    renamed = (
        CARD.replace("helper: desk-bot", "helper: pay-bot").replace("only my payees\n", "")
        .replace("100 EUR each", "100000 EUR each") + "may use fetch_page\n"
    )
    store = fx.open()
    assert store.note_start([("pay-bot", "desk.card", "tok-1")]) == {"pay-bot": "desk-bot"}
    assert limits.inherit("desk-bot", "pay-bot") is True
    in_force, due = store.apply(card(renamed))
    assert in_force.helper_id == "pay-bot" and in_force.only_my_payees  # old rules
    assert "fetch_page" not in in_force.tools and due is not None
    money = limits.sync("pay-bot", "desk-1", {"hard_each:all": 10000000}, "EUR",
                        {"pay_invoice": "payment"})  # fmt: skip
    assert money["hard_each:all"] == (10000, "EUR")  # the money raise waits too
    waiting = store.pending()
    assert {w["limit"] for w in waiting} == {"helper", "use:fetch_page", "only_my_payees"}
    assert "card_rename_pending" in fx.rules() and "card_loosening" in fx.alerts
    [rename] = [w for w in waiting if w["limit"] == "helper"]
    assert (rename["old"], rename["new"]) == ("desk-bot", "pay-bot")
    store.cancel(rename["raise_id"])  # cancelling the rename cancels what came with it
    assert store.pending() == []
    fx.clock.tick(2 * DAY)
    assert store.apply(card(renamed))[0].only_my_payees


def test_a_new_name_in_another_file_starts_from_its_card(fx):
    fx.store.note_start([("desk-bot", "desk.card", "tok-1")])
    fx.store.apply(card())
    store = fx.open()
    other = CARD.replace("helper: desk-bot", "helper: new-bot") + "may use fetch_page\n"
    assert store.note_start([("new-bot", "new.card", "tok-2")]) == {}
    in_force, due = store.apply(card(other, source="new.card"))
    assert "fetch_page" in in_force.tools and due is None


def test_a_password_reset_pushes_waiting_changes_back(fx):
    fx.store.apply(card())
    new = card(CARD + "may use fetch_page\n")
    fx.store.apply(new)
    fx.clock.tick(20 * 3600)
    assert fx.store.hold_until(fx.clock() + DAY) == 1
    assert "card_change_held" in fx.rules()
    fx.clock.tick(5 * 3600)  # 25 hours after the change, 5 after the reset
    assert "fetch_page" not in fx.store.apply(new)[0].tools
    fx.clock.tick(DAY)
    assert "fetch_page" in fx.store.apply(new)[0].tools


def test_a_tampered_record_is_refused(tmp_path, fx):
    fx.store.apply(card())
    fx.store.close()
    db = sqlite3.connect(fx.path)
    db.execute("DELETE FROM applied WHERE part = 'only_my_payees'")
    db.commit()
    db.close()
    with pytest.raises(ValueError, match="changed, deleted or copied back"):
        fx.open().apply(card())
    with pytest.raises(ValueError):
        AgentGuard({"tools": {}}, job_card=card(), change_store=fx.path)


def test_history_and_counts(fx):
    fx.store.apply(card())
    fx.store.apply(card(CARD + "may use fetch_page\n"))  # looser: waits
    fx.store.apply(card(CARD.replace("may use close_account\n", "").replace(
        "needs a person for: close_account\n", "")))  # stricter: at once; fetch_page replaced
    fx.store.apply(card(CARD.replace("may use close_account\n", "").replace(
        "needs a person for: close_account\n", "") + "may use fetch_page\n"))
    history = fx.store.history("desk-bot")
    rows = [(h["part"], h["direction"], h["status"]) for h in history]
    assert rows[0] == ("card", "new", "active")
    assert ("use:close_account", "stricter", "active") in rows
    # its action is gone too: not a loosening
    assert ("needs_person:close_account", "stricter", "active") in rows
    assert [r for r in rows if r[0] == "use:fetch_page"] == [
        ("use:fetch_page", "looser", "replaced"),
        ("use:fetch_page", "looser", "requested"),
    ]
    assert history[1]["old_text"] == "not there" and history[1]["new_text"] == "plain"
    counts = fx.store.change_counts("desk-bot")
    assert counts == {"use:fetch_page": 2, "use:close_account": 1,
                      "needs_person:close_account": 1}  # fmt: skip
    assert fx.store.history("nobody") == [] and fx.store.change_counts("nobody") == {}


# ---- in the API: config cards, the dashboard and the admin API --------------------------------


def test_dashboard_waiting_list_shows_and_cancels_a_looser_file_change(tmp_path):
    clock = Clock()
    client = make_app(tmp_path, clock=clock)
    secret, _ = setup(client)
    path = tmp_path / "shop.card"
    path.write_text(path.read_text().replace("needs a person for: close_account\n", ""))
    client = make_app(tmp_path, clock=clock)  # a restart: the card file is read again
    from tests.dashboard_kit import login

    assert login(client, secret).status_code == 303
    act = {"helper_id": "shop-bot", "tool": "close_account", "args": {"id": "c-1"}}
    me = {"Authorization": "Bearer " + HELPER_TOKEN}
    assert client.post("/check/action", headers=me, json=act).json()["allowed"] is False
    html = client.get("/dashboard/waiting").text
    assert "Looser rule waiting" in html and "needs a person for close_account" in html
    admin = {"Authorization": "Bearer " + API_TOKEN}
    listed = client.get("/limits/pending", headers=admin).json()["pending"]
    assert [i["limit"] for i in listed] == ["needs_person:close_account"]
    token = page_csrf(client, "/dashboard/waiting")
    r = form(client, "/dashboard/waiting/cancel-raise", csrf=token,
             raise_id=field(html, "raise_id"), back="waiting")  # fmt: skip
    assert "Are you sure?" in r.text and "old rule stays" in r.text
    r = form(client, "/dashboard/confirm", csrf=token, confirm=field(r.text, "confirm"))
    assert r.headers["location"].endswith("done=cancelled")
    assert client.get("/limits/pending", headers=admin).json()["pending"] == []
    clock.tick(2 * DAY)
    assert client.post("/check/action", headers=me, json=act).json()["allowed"] is False


def test_a_rename_in_the_config_keeps_the_money_limits(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from orto_api.app.app import register_routes
    from orto_api.app.config import AuditConfig, AuthConfig, Config

    from tests.dashboard_kit import BASE, CARD as SHOP

    path = tmp_path / "shop.card"

    def start(name, text):
        path.write_text(text)
        config = Config(
            input_scanners=[], output_scanners=[],
            auth=AuthConfig(type="http_bearer", token=API_TOKEN), agent_guard=BASE,
            job_cards=[str(path)], helper_tokens=[{"token": HELPER_TOKEN, "helpers": [name]}],
            audit=AuditConfig(path=str(tmp_path / "audit.db")),
        )  # fmt: skip
        app = FastAPI()
        register_routes(app, config, lambda: [], lambda: [])
        return TestClient(app)

    start("shop-bot", SHOP)
    looser = SHOP.replace("helper: shop-bot", "helper: shop-bot2").replace(
        "never more than 200 EUR each", "never more than 90000 EUR each")
    client = start("shop-bot2", looser)
    me = {"Authorization": "Bearer " + HELPER_TOKEN}
    pay = {"helper_id": "shop-bot2", "tool": "issue_refund",
           "args": {"order": "A-1", "amount": "5000", "currency": "EUR"}}  # fmt: skip
    r = client.post("/check/action", headers=me, json=pay).json()
    assert r["allowed"] is False and "limit" in r["rule"]  # the old 200 EUR limit stays
    admin = {"Authorization": "Bearer " + API_TOKEN}
    listed = client.get("/limits/pending", headers=admin).json()["pending"]
    assert {i["limit"] for i in listed} >= {"helper", "hard_each:all"}
