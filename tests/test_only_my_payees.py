"""Only my payees (E-PAYEES, Owner Dec 7): card line, sealed payee store, rules, admin API
and dashboard. Made-up IBANs only (their check digits are computed here); a fake clock."""

import os
import shutil
import sqlite3

import pytest

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog
from orto.iban import iban_valid
from orto.job_card import JobCard, JobCardError, stores, templates
from orto.job_card.limits import LimitStore
from orto.job_card.trusted_payees import PayeeError, TrustedPayees, find_payee, mask
from tests.conftest import API_TOKEN
from tests.dashboard_kit import CARD as SHOP_CARD, FixedClock as Clock, wrong

DAY = 24 * 3600


def make_iban(country: str, bban: str) -> str:
    """A made-up IBAN with the right check digits (ISO 13616 mod 97)."""
    moved = bban + country + "00"
    number = int("".join(str(int(c, 36)) for c in moved))
    return f"{country}{98 - number % 97:02d}{bban}"


# made-up Dutch-style accounts (bank code letters + 10 digits)
SUPPLIER = make_iban("NL", "ORTO5551234077")
OTHER = make_iban("NL", "FAKE9876543210")
THIRD = make_iban("NL", "TEST1122334455")
BAD = SUPPLIER[:-1] + ("0" if SUPPLIER[-1] != "0" else "1")  # one digit off
assert iban_valid(SUPPLIER) and iban_valid(OTHER) and iban_valid(THIRD) and not iban_valid(BAD)


def spaced(iban: str) -> str:
    return " ".join(iban[i : i + 4] for i in range(0, len(iban), 4))


BASE = {"tools": {"pay_invoice": {}, "issue_refund": {}, "search_docs": {}}, "resolve_dns": False}
CARD = """\
helper: pay-bot
job id: pay-2026
job: Pays supplier invoices and gives refunds.
mode: {mode}
ends on: 2099-12-31
may use search_docs
may pay with pay_invoice
may refund with issue_refund
may pay without asking up to 100 EUR each, 300 EUR per day
may refund without asking up to 50 EUR each, 100 EUR per day
never more than 1000 EUR each
{extra}
"""
ONLY = "only my payees"
HELPER_TOKEN = "made-up-helper-token-0e9a"


def make(tmp_path, mode="enforce", extra=ONLY, audit=None, payees=None):
    payees = payees if payees is not None else TrustedPayees(str(tmp_path / "payees.db"),
                                                             audit=audit)  # fmt: skip
    clock = Clock()
    payees.clock = clock
    g = AgentGuard(
        BASE,
        audit=audit,
        job_card=JobCard.parse(CARD.format(mode=mode, extra=extra)),
        money_store=str(tmp_path / "money.db"),
        approval_store=str(tmp_path / "approvals.db"),
        limit_store=LimitStore(None, memory_only=True),
        payee_store=payees,
    )
    return g, payees, clock


def pay(amount="20.00", iban=SUPPLIER, name=None, **more):
    args = {"amount": amount, "currency": "EUR", "invoice": "INV-17"}
    if iban is not None:
        args["iban"] = iban
    if name is not None:
        args["supplier_name"] = name
    args.update(more)
    return args


def trusted(payees, clock, account=SUPPLIER, name=""):
    payees.trust(account, name)
    clock.now += DAY + 1


def day_total(g):
    rules = g._card_rules
    return rules.store.total("pay-bot", "EUR")


# ---- the card line ----------------------------------------------------------------------


def test_card_line_and_the_ready_made_money_set():
    card = JobCard.parse(CARD.format(mode="enforce", extra=ONLY))
    assert card.only_my_payees and card.asks_person
    assert not JobCard.parse(CARD.format(mode="enforce", extra="")).only_my_payees
    with pytest.raises(JobCardError):
        JobCard.parse(CARD.format(mode="enforce", extra="only my payees please"))
    no_money = "helper: a\njob id: b\njob: c\nmode: enforce\nends on: 2099-12-31\nmay use x\n"
    with pytest.raises(JobCardError, match="needs a money action"):
        JobCard.parse(no_money + ONLY)
    # the ready-made set that moves money has the line, and it must stay
    for name in templates.TEMPLATES:
        base = templates.template_card(name)
        assert base.only_my_payees == base.moves_money, name
    support = templates.template_text("support")
    assert "only my payees" in support
    with pytest.raises(JobCardError, match="only my payees"):
        templates.check("support", support.replace("only my payees\n", ""))
    templates.check("support", support)  # unchanged: fine


# ---- an untrusted payee waits, whatever the amount -----------------------------------------


def test_untrusted_iban_waits_even_when_small_and_shows_the_masked_account(tmp_path):
    g, payees, _clock = make(tmp_path)
    d = g.check("pay_invoice", pay("1.00", name="Acme Supplies"), session_id="s1")
    assert not d.allowed and d.state == "waiting" and d.rule == "waiting_for_person"
    assert d.reason == "Waiting for a person: the payee (bank account) is not on your trusted payee list."
    assert d.approval_id
    [item] = payees.held()
    assert item["approval_id"] == d.approval_id
    assert item["accounts"] == ["NL** **** **** " + SUPPLIER[-4:]]
    assert item["name"] == "acme supplies" and item["reason"] == "payee_not_trusted"
    assert item["can_trust"] and "_data" not in item
    [waiting] = g._card_rules.approvals.pending()
    assert "not on your trusted payee list" in waiting["summary"]
    assert SUPPLIER[-4:] not in waiting["summary"]  # the account is shown from the held row
    assert day_total(g) == 0  # nothing counted before the Yes


def test_yes_lets_that_one_payment_go_and_counts_it(tmp_path):
    g, _payees, _clock = make(tmp_path)
    args = pay("20.00")
    d = g.check("pay_invoice", args, session_id="s1")
    g._card_rules.approvals.answer(d.approval_id, True)
    d2 = g.check("pay_invoice", args, session_id="s1", approval_id=d.approval_id)
    assert d2.allowed and d2.rule == "approved_by_person"
    assert day_total(g) == 2000
    assert not g.check("pay_invoice", args, session_id="s1", approval_id=d.approval_id).allowed


def test_trusted_payee_passes_after_24_hours_and_spaces_and_case_do_not_matter(tmp_path):
    g, payees, clock = make(tmp_path)
    r = payees.trust(spaced(SUPPLIER).lower(), "Acme Supplies")
    assert r["status"] == "waits" and r["seconds_left"] == DAY
    clock.now += DAY - 60
    assert g.check("pay_invoice", pay(), session_id="s1").state == "waiting"
    clock.now += 61
    for iban in (SUPPLIER, spaced(SUPPLIER), SUPPLIER.lower()):
        assert g.check("pay_invoice", pay(iban=iban), session_id="s1").allowed, iban
    view = payees.overview()
    assert view["trusted"][0]["account"] == ["NL** **** **** " + SUPPLIER[-4:]]
    assert view["trusted"][0]["name"] == "Acme Supplies" and view["pending"] == []


def test_waiting_add_can_be_cancelled(tmp_path):
    _g, payees, clock = make(tmp_path)
    r = payees.trust(SUPPLIER)
    assert payees.cancel(r["payee_id"])["cancelled"]
    with pytest.raises(PayeeError):
        payees.cancel(r["payee_id"])
    clock.now += 2 * DAY
    assert payees.overview()["trusted"] == []


def test_money_limits_stay_on_top_of_a_trusted_payee(tmp_path):
    g, payees, clock = make(tmp_path)
    trusted(payees, clock)
    d = g.check("pay_invoice", pay("150.00"), session_id="s1")  # over "without asking"
    assert d.state == "waiting" and "without asking" in d.reason
    d = g.check("pay_invoice", pay("1500.00"), session_id="s1")  # over "never more than"
    assert not d.allowed and d.state == "blocked" and d.rule == "money_per_action_limit"
    for _ in range(3):  # 300 EUR per day without asking
        assert g.check("pay_invoice", pay("100.00"), session_id="s1").allowed
    assert g.check("pay_invoice", pay("1.00"), session_id="s1").state == "waiting"
    # an untrusted payee over the hard limit is blocked, not asked
    d = g.check("pay_invoice", pay("1500.00", iban=OTHER), session_id="s1")
    assert d.state == "blocked" and d.rule == "money_per_action_limit"


def test_known_supplier_with_a_new_bank_account_counts_as_unknown(tmp_path):
    g, payees, clock = make(tmp_path)
    trusted(payees, clock, SUPPLIER, "Acme Supplies")
    assert g.check("pay_invoice", pay(name="ACME  supplies"), session_id="s1").allowed
    d = g.check("pay_invoice", pay(iban=OTHER, name="Acme Supplies"), session_id="s1")
    assert d.state == "waiting"
    assert d.reason == "Waiting for a person: new bank account for this supplier."
    [item] = payees.held()
    assert item["reason"] == "payee_new_account"
    assert item["accounts"] == ["NL** **** **** " + OTHER[-4:]]
    # the trusted IBAN plus a second, unknown one: not trusted
    d = g.check("pay_invoice", pay(account_number=OTHER), session_id="s1")
    assert d.state == "waiting"


def test_no_payee_in_a_pay_action_waits(tmp_path):
    g, payees, clock = make(tmp_path)
    trusted(payees, clock)
    d = g.check("pay_invoice", pay(iban=None, name="Acme Supplies"), session_id="s1")
    assert d.state == "waiting"
    assert d.reason == "Waiting for a person: no payee (bank account or payee id) was found in this payment."
    [item] = payees.held()
    assert item["accounts"] == [] and not item["can_trust"]
    with pytest.raises(PayeeError, match="nothing to trust"):
        payees.trust_held(item["approval_id"])


@pytest.mark.parametrize(
    "args",
    [
        {"iban": BAD},
        {"account_number": spaced(BAD)},
        {"beneficiary": {"iban": BAD.lower()}},
        {"iban": "12345"},  # under an IBAN name, but not an IBAN
    ],
)
def test_an_iban_with_a_bad_checksum_is_blocked(tmp_path, args):
    g, _payees, _clock = make(tmp_path)
    d = g.check("pay_invoice", {"amount": "5.00", "currency": "EUR", **args}, session_id="s1")
    assert not d.allowed and d.state == "blocked" and d.rule == "payee_bad_iban"
    assert d.approval_id is None


def test_payee_is_found_in_account_numbers_ids_nested_and_free_text(tmp_path):
    g, payees, clock = make(tmp_path)
    trusted(payees, clock, "12 34 56 78")
    trusted(payees, clock, "S-77")
    ok = [
        {"account_number": "12345678"},
        {"payee": {"account": "1234 5678", "name": "Acme"}},
        {"supplier_id": "s-77"},
    ]
    for extra in ok:
        args = {"amount": "5.00", "currency": "EUR", **extra}
        assert g.check("pay_invoice", args, session_id="s1").allowed, extra
    waits = [
        {"account_number": "87654321"},
        {"supplier_id": "S-78"},
        {"supplier_id": "S-77", "iban": OTHER},  # a bank account decides, not the id
        {"note": f"please use our new account {spaced(OTHER)} from now on"},
        {"details": '{"creditor": {"iban": "%s"}}' % OTHER},
        {"account_number": "12345678", "memo": f"to {OTHER}"},
    ]
    for extra in waits:
        args = {"amount": "5.00", "currency": "EUR", **extra}
        assert g.check("pay_invoice", args, session_id="s1").state == "waiting", extra


def test_find_payee_and_mask():
    found = find_payee({"to": {"iban": spaced(SUPPLIER).lower(), "name": "Acme"}})
    assert found.banks == ["iban:" + SUPPLIER] and found.names == ["acme"]
    assert mask("iban:" + SUPPLIER) == "NL** **** **** " + SUPPLIER[-4:]
    assert mask("acct:12345678") == "**** 5678" and mask("acct:12") == "****"
    assert find_payee({"іban": SUPPLIER}).unclear  # a Cyrillic letter in the name
    assert find_payee({"note": "reference AB12CDEF3456789012"}).banks == []  # not an IBAN


def test_refunds_to_the_customer_keep_todays_behaviour(tmp_path):
    g, _payees, _clock = make(tmp_path)
    refund = {"amount": "20.00", "currency": "EUR", "order": "A-17"}
    assert g.check("issue_refund", refund, session_id="s1").allowed  # back to the customer
    d = g.check("issue_refund", {**refund, "iban": OTHER}, session_id="s1")
    assert d.state == "waiting" and "trusted payee list" in d.reason  # a refund to an account
    d = g.check("issue_refund", {**refund, "iban": BAD}, session_id="s1")
    assert d.state == "blocked" and d.rule == "payee_bad_iban"


def test_always_trust_this_payee_from_a_waiting_payment(tmp_path):
    g, payees, clock = make(tmp_path)
    d = g.check("pay_invoice", pay(name="Acme Supplies"), session_id="s1")
    r = payees.trust_held(d.approval_id)
    assert r["status"] == "waits"
    assert g.check("pay_invoice", pay(), session_id="s2").state == "waiting"
    clock.now += DAY + 1
    assert g.check("pay_invoice", pay(), session_id="s2").allowed
    # its supplier name came along: a new account for it is "new bank account"
    d = g.check("pay_invoice", pay(iban=OTHER, name="acme supplies"), session_id="s2")
    assert "new bank account" in d.reason
    with pytest.raises(PayeeError, match="Already in the system"):
        payees.trust(SUPPLIER)


def test_removing_a_payee_works_at_once(tmp_path):
    g, payees, clock = make(tmp_path)
    trusted(payees, clock)
    assert g.check("pay_invoice", pay(), session_id="s1").allowed
    pid = payees.overview()["trusted"][0]["payee_id"]
    assert payees.remove(pid)["status"] == "now"
    assert g.check("pay_invoice", pay(), session_id="s1").state == "waiting"
    with pytest.raises(PayeeError):
        payees.remove(pid)
    pending = payees.trust(OTHER)  # a waiting one can be removed too
    payees.remove(pending["payee_id"])
    clock.now += 2 * DAY
    assert payees.overview()["trusted"] == []


def test_trial_mode_really_waits(tmp_path):
    g, payees, _clock = make(tmp_path, mode="trial")
    d = g.check("pay_invoice", pay(), session_id="s1")
    assert d.state == "waiting" and d.rule == "waiting_for_person"
    assert d.reason.startswith("Waiting for a person: ")
    d2 = g.check("pay_invoice", pay(iban=BAD), session_id="s1")
    assert not d2.allowed and d2.rule == "payee_bad_iban"
    assert [h["approval_id"] for h in payees.held()] == [d.approval_id]


def test_without_the_line_nothing_changes(tmp_path):
    g = AgentGuard(
        BASE,
        job_card=JobCard.parse(CARD.format(mode="enforce", extra="")),
        money_store=str(tmp_path / "money.db"),
        approval_store=str(tmp_path / "approvals.db"),
        limit_store=LimitStore(None, memory_only=True),
    )
    # Dec 12: without the line a payment with no destination is as before; one that names a
    # destination (an IBAN) waits unless it is trusted; a wrong IBAN is blocked
    for args in (pay(iban=None),):
        assert g.check("pay_invoice", args, session_id="s1").allowed
    for args in (pay(), pay(iban=OTHER)):
        assert g.check("pay_invoice", args, session_id="s1").state == "waiting"
    assert g.check("pay_invoice", pay(iban=BAD), session_id="s1").rule == "payee_bad_iban"
    assert g.check("pay_invoice", pay("150.00", iban=None), session_id="s1").state == "waiting"


# ---- the sealed store -----------------------------------------------------------------


def test_payee_is_never_stored_plain(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    g, payees, clock = make(tmp_path, audit=audit)
    payees.trust(spaced(THIRD), "Zebra Paper Company")
    g.check("pay_invoice", pay(iban=OTHER, name="Unicorn Ink Ltd"), session_id="s1")
    payees.trust_held(payees.held()[0]["approval_id"])
    clock.now += DAY + 1
    payees.overview()
    payees.close()
    raw = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    for iban in (THIRD, OTHER):
        for text in (iban, spaced(iban), iban.lower(), iban[4:], iban[-8:], "**** " + iban[-4:]):
            assert text.encode() not in raw, text
    for name in (b"Zebra Paper", b"zebra paper", b"Unicorn Ink", b"unicorn ink"):
        assert name not in raw


def test_store_survives_restart_and_key_file_is_private(tmp_path):
    path = str(tmp_path / "payees.db")
    payees = TrustedPayees(path)
    payees.trust(SUPPLIER, "Acme")
    payees.close()
    again = TrustedPayees(path)
    [item] = again.overview()["pending"]
    assert item["name"] == "Acme" and item["account"] == ["NL** **** **** " + SUPPLIER[-4:]]
    assert oct(os.stat(path + ".key").st_mode & 0o777) == "0o600"
    assert "payees" in stores.STORES and stores.is_store_file(path)


@pytest.mark.parametrize("how", ["new row", "sooner", "deleted", "state", "label", "held"])
def test_tampered_store_is_refused(tmp_path, how):
    path = str(tmp_path / "payees.db")
    payees = TrustedPayees(path)
    payees.trust(SUPPLIER, "Acme")
    other = TrustedPayees(None, memory_only=True)  # rows made under another key
    other.trust(OTHER)
    payees.hold("ap_" + "a" * 20, "pay-bot", "pay-2026", find_payee({"iban": OTHER}), "x")
    payees.close()
    with sqlite3.connect(path) as db:
        if how == "new row":
            row = other._conn.execute("SELECT * FROM payees").fetchone()
            db.execute("INSERT INTO payees VALUES (?, ?, ?, ?, ?, ?, 'active')", row[:6])
        if how == "sooner":
            db.execute("UPDATE payees SET active_at = 0")
        if how == "deleted":
            db.execute("DELETE FROM payees")
        if how == "state":
            db.execute("DELETE FROM meta WHERE k = 'state'")
        if how == "label":
            db.execute("UPDATE payees SET label = 'AAAA'")
        if how == "held":
            db.execute("DELETE FROM held")
    with pytest.raises(ValueError, match="outside Orto"):
        TrustedPayees(path).overview()


def test_tamper_while_running_blocks_payments(tmp_path):
    g, payees, clock = make(tmp_path)
    trusted(payees, clock)
    with sqlite3.connect(str(tmp_path / "payees.db")) as db:
        db.execute("UPDATE payees SET status = 'removed'")
    d = g.check("pay_invoice", pay(), session_id="s1")
    assert not d.allowed and d.state == "blocked" and d.rule == "payee_store_error"
    with pytest.raises(ValueError, match="outside Orto"):
        make(tmp_path, payees=TrustedPayees(str(tmp_path / "payees.db")))


def test_older_copy_and_missing_key_are_refused(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    path = str(tmp_path / "payees.db")
    payees = TrustedPayees(path, audit=audit)
    payees.trust(SUPPLIER)
    payees.close()
    shutil.copy(path, str(tmp_path / "old.db"))
    payees = TrustedPayees(path, audit=audit)
    payees.remove(payees.overview()["pending"][0]["payee_id"])
    payees.close()
    shutil.copy(str(tmp_path / "old.db"), path)  # the older copy (with the payee) put back
    with pytest.raises(ValueError):
        TrustedPayees(path, audit=audit).overview()
    os.remove(path + ".key")
    with pytest.raises(ValueError):
        TrustedPayees(path, audit=audit)


def test_logbook_records_every_change_and_password_reset_holds(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    payees = TrustedPayees(str(tmp_path / "payees.db"), audit=audit)
    clock = Clock()
    payees.clock = clock
    alerts = []
    payees.notify = lambda kind, count=1: alerts.append(kind)
    first = payees.trust(SUPPLIER)
    payees.cancel(first["payee_id"])
    payees.trust(OTHER)
    clock.now += DAY - 10
    assert payees.hold_until(clock.now + DAY) == 1  # after a password reset: 24 hours again
    clock.now += 20
    assert payees.overview()["trusted"] == []
    clock.now += DAY
    [item] = payees.overview()["trusted"]
    payees.remove(item["payee_id"])
    rules = [r["rule"] for r in audit.query(limit=50) if r["check"] == "trusted_payees"]
    for rule in ("payee_add_pending", "payee_add_cancelled", "payee_change_held",
                 "payee_add_active", "payee_removed"):  # fmt: skip
        assert rule in rules, rule
    assert alerts == ["payee_trust", "payee_trust"]
    assert audit.verify()["ok"]


def test_bad_accounts_are_explained():
    payees = TrustedPayees(None, memory_only=True)
    for bad in (BAD, "", "   ", "x" * 80):
        with pytest.raises(PayeeError):
            payees.trust(bad)


# ---- admin API ---------------------------------------------------------------------------------


def make_app(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from orto_api.app.app import register_routes
    from orto_api.app.config import AuditConfig, AuthConfig, Config

    path = tmp_path / "pay.card"
    path.write_text(CARD.format(mode="enforce", extra=ONLY))
    config = Config(
        input_scanners=[],
        output_scanners=[],
        auth=AuthConfig(type="http_bearer", token=API_TOKEN),
        agent_guard=BASE,
        job_cards=[str(path)],
        helper_tokens=[{"token": HELPER_TOKEN, "helpers": ["pay-bot"]}],
        audit=AuditConfig(path=str(tmp_path / "audit.db")),
    )
    app = FastAPI()
    register_routes(app, config, lambda: [], lambda: [])
    clock = Clock()
    app.state.trusted_payees.clock = clock
    return TestClient(app), clock


ME = {"Authorization": "Bearer " + HELPER_TOKEN}
ADMIN = {"Authorization": "Bearer " + API_TOKEN}


def act(client, args, approval_id=None):
    body = {"tool": "pay_invoice", "args": args, "helper_id": "pay-bot", "session_id": "s1"}
    if approval_id:
        body["approval_id"] = approval_id
    return client.post("/check/action", headers=ME, json=body).json()


def test_api_payees_are_admin_only_and_work_like_the_links_routes(tmp_path):
    client, clock = make_app(tmp_path)
    for method, url, body in (
        ("get", "/payees", None),
        ("get", "/payees/held", None),
        ("post", "/payees/trusted", {"account": SUPPLIER}),
    ):
        call = getattr(client, method)
        kwargs = {"json": body} if body else {}
        assert call(url, headers=ME, **kwargs).status_code == 403
        assert call(url, **kwargs).status_code in (401, 403)
    # Owner, Dec 7: adding a payee needs the owner password (here: no account yet)
    r = client.post("/payees/trusted", headers=ADMIN, json={"account": SUPPLIER, "name": "Acme"})
    assert r.status_code == 409 and "dashboard" in r.json()["message"]
    payees = client.app.state.trusted_payees  # what the dashboard does
    r = payees.trust(SUPPLIER, "Acme")
    assert r["status"] == "waits"
    pid = r["payee_id"]
    view = client.get("/payees", headers=ADMIN).json()
    assert view["trusted"] == [] and view["pending"][0]["payee_id"] == pid
    assert SUPPLIER not in str(view)
    assert client.post(f"/payees/pending/{pid}/cancel", headers=ADMIN).json()["cancelled"]
    assert client.post(f"/payees/pending/{pid}/cancel", headers=ADMIN).status_code == 409
    pid = payees.trust(SUPPLIER)["payee_id"]
    assert act(client, pay())["state"] == "waiting"
    clock.now += DAY + 1
    assert act(client, pay())["allowed"] is True
    r = client.post("/payees/trusted/remove", headers=ADMIN, json={"payee_id": pid})
    assert r.json()["status"] == "now"
    assert act(client, pay())["state"] == "waiting"


def test_api_held_payment_and_always_trust(tmp_path):
    client, clock = make_app(tmp_path)
    d = act(client, pay(iban=OTHER, name="Acme"))
    assert d["state"] == "waiting" and d["approval_id"]
    [held] = client.get("/payees/held", headers=ADMIN).json()["held"]
    assert held["accounts"] == ["NL** **** **** " + OTHER[-4:]] and "_data" not in held
    assert held["summary"].startswith("Payment of 20.00 EUR")
    # Owner, Dec 7: "Always trust this payee" needs the owner password (no account yet here)
    r = client.post(f"/payees/held/{d['approval_id']}/trust", headers=ADMIN)
    assert r.status_code == 409 and "dashboard" in r.json()["message"]
    r = client.app.state.trusted_payees.trust_held(d["approval_id"])  # what the dashboard does
    assert r["status"] == "waits"
    # the payment itself still waits; the admin key cannot say Yes (Owner, Dec 7: only on
    # the dashboard, with the PIN and the account shown)
    r = client.post(f"/approvals/{d['approval_id']}/answer", headers=ADMIN, json={"answer": "yes"})
    assert r.status_code == 409 and "dashboard (PIN)" in r.json()["message"]
    assert act(client, pay(iban=OTHER, name="Acme"), d["approval_id"])["allowed"] is False
    clock.now += DAY + 1
    assert act(client, pay(iban=OTHER))["allowed"] is True


# ---- dashboard ------------------------------------------------------------------------------

DASH_CARD = SHOP_CARD + "only my payees\n"


def start(tmp_path):
    from tests.dashboard_kit import login, make_app as dash_app, setup

    (tmp_path / "shop.card").write_text(DASH_CARD)
    client = dash_app(tmp_path)
    secret, _codes = setup(client)
    assert login(client, secret).status_code == 303
    client.app.state.trusted_payees.clock = client.clock
    client.secret = secret
    return client


def refund_to(client, iban, approval_id=None):
    from tests.dashboard_kit import ME as SHOP

    body = {"tool": "issue_refund", "helper_id": "shop-bot", "session_id": "s1",
            "args": {"amount": "10.00", "currency": "EUR", "iban": iban}}  # fmt: skip
    if approval_id:
        body["approval_id"] = approval_id
    return client.post("/check/action", headers=SHOP, json=body).json()


def creds(client):
    from tests.dashboard_kit import PASSWORD, code_now

    client.clock.tick()
    return {"password": PASSWORD, "code": code_now(client, client.secret)}


def test_dashboard_payees_page_add_needs_code_and_24_hours_remove_at_once(tmp_path):
    from tests.dashboard_kit import csrf, field, form, login

    client = start(tmp_path)
    store = client.app.state.trusted_payees
    assert "/dashboard/payees" in client.get("/dashboard/assistants").text
    page = client.get("/dashboard/payees").text
    assert "Trusted payees" in page and "only my payees" not in page
    r = form(client, "/dashboard/payees/add", csrf=csrf(page), account=BAD, name="Acme")
    assert r.status_code == 400 and "not valid" in r.text
    r = form(client, "/dashboard/payees/add", csrf=csrf(page), account=spaced(SUPPLIER), name="Acme")
    assert "Are you sure?" in r.text and 'name="code"' in r.text
    assert "NL** **** **** " + SUPPLIER[-4:] in r.text and SUPPLIER not in r.text
    token = field(r.text, "confirm")
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=token)  # no password/code
    assert wrong(r, "badcode") and store.overview()["pending"] == []
    r = form(client, "/dashboard/payees/add", csrf=csrf(page), account=SUPPLIER, name="Acme")
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **creds(client))  # fmt: skip
    assert "payee_wait" in r.headers["location"]
    page = client.get("/dashboard/payees").text
    assert "Cancel this change" in page and "Acme" in page
    assert refund_to(client, SUPPLIER)["state"] == "waiting"
    client.clock.tick(DAY + 1)
    assert refund_to(client, SUPPLIER)["allowed"] is True
    assert login(client, client.secret).status_code == 303  # a login lasts 8 hours
    page = client.get("/dashboard/payees").text
    pid = field(page, "payee_id")
    r = form(client, "/dashboard/payees/remove", csrf=csrf(page), payee_id=pid)
    assert "Are you sure?" in r.text and 'name="password"' not in r.text
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"))
    assert "payee_removed" in r.headers["location"]
    assert refund_to(client, SUPPLIER)["state"] == "waiting"
    # the account is never in the account store's "Are you sure?" rows either
    raw = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    assert SUPPLIER.encode() not in raw and spaced(SUPPLIER).encode() not in raw


def test_dashboard_waiting_payment_shows_account_and_always_trust(tmp_path):
    from tests.dashboard_kit import csrf, field, form

    client = start(tmp_path)
    store = client.app.state.trusted_payees
    d = refund_to(client, OTHER)
    aid = d["approval_id"]
    text = client.get("/dashboard/waiting").text
    assert "NL** **** **** " + OTHER[-4:] in text and "may only pay people you trust" in text
    assert "Yes, allow<" in text and "No, block<" in text and "Always trust this payee" in text
    assert OTHER not in text
    page = text
    r = form(client, "/dashboard/waiting/payee", csrf=csrf(page), approval_id=aid)
    assert "Are you sure?" in r.text and 'name="code"' in r.text
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **creds(client))  # fmt: skip
    assert "payee_wait" in r.headers["location"]
    assert len(store.overview()["pending"]) == 1
    # "Yes, allow" asks the PIN (here: password + code, no PIN set) as before
    r = form(client, "/dashboard/waiting/answer", csrf=csrf(page), approval_id=aid, answer="yes")
    assert 'name="password"' in r.text
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **creds(client))  # fmt: skip
    assert refund_to(client, OTHER, aid)["allowed"] is True


def test_password_reset_pushes_waiting_payees_back(tmp_path):
    import re

    from tests.dashboard_kit import EMAIL, form, login, make_app as dash_app, setup

    (tmp_path / "shop.card").write_text(DASH_CARD)
    client = dash_app(tmp_path)
    secret, codes = setup(client)
    store = client.app.state.trusted_payees
    store.clock = client.clock
    store.trust(SUPPLIER)
    client.clock.tick(DAY - 60)
    form(client, "/dashboard/forgot", email=EMAIL)
    token = re.search(r"token=(\S+)", client.mailer.sent[-1][2]).group(1)
    new = "seven quiet lamps on a long road"
    r = form(client, "/dashboard/reset", token=token, password=new, password2=new, code=codes[0])
    assert r.status_code == 200
    client.clock.tick(120)  # the first 24 hours are over, but the reset holds it
    assert store.overview()["trusted"] == []
    client.clock.tick(DAY)
    assert len(store.overview()["trusted"]) == 1
    assert login is not None and secret


# ---- repair round: hidden IBANs next to a trusted one (Tester, Dec 7) ----------------------


def dashed(iban: str) -> str:
    return "-".join(iban[i : i + 4] for i in range(0, len(iban), 4))


def split_parts(iban: str) -> dict:
    return {"part1": spaced(iban)[:9], "part2": spaced(iban)[9:]}


HIDDEN = [
    {"description": OTHER.lower()},
    {"note": dashed(OTHER)},
    {"note": "  ".join(spaced(OTHER).split(" "))},  # double spaces
    {"note": OTHER[:8] + "​" + OTHER[8:]},  # a zero-width space inside
    {"note": spaced(OTHER).replace(" ", ".")},
    {"note": spaced(OTHER).replace(" ", "/")},
    split_parts(OTHER),
    {"part1": OTHER[:4], "part2": OTHER[4:]},
    {"destination": OTHER.lower()},
    {"recipient": "Unicorn Ink"},  # a party name that is not a trusted payee
    {"bank_details": "x " + OTHER.lower()},
    {"note": "new account " + BAD},  # an IBAN-like piece that is not a valid IBAN
]


@pytest.mark.parametrize("extra", HIDDEN, ids=range(len(HIDDEN)))
def test_an_untrusted_account_hidden_next_to_a_trusted_iban_waits(tmp_path, extra):
    g, payees, clock = make(tmp_path)
    trusted(payees, clock)
    assert g.check("pay_invoice", pay(), session_id="s1").allowed
    d = g.check("pay_invoice", pay(**extra), session_id="s1")
    assert not d.allowed and d.state == "waiting", d


def test_a_trusted_iban_written_with_separators_or_any_case_still_passes(tmp_path):
    g, payees, clock = make(tmp_path)
    trusted(payees, clock)
    for iban in (dashed(SUPPLIER), "  ".join(spaced(SUPPLIER).split(" ")), SUPPLIER.lower(),
                 SUPPLIER[:8] + "​" + SUPPLIER[8:]):  # fmt: skip
        assert g.check("pay_invoice", pay(iban=iban), session_id="s1").allowed, iban
    d = g.check("pay_invoice", pay(note="for " + spaced(SUPPLIER).lower()), session_id="s1")
    assert d.allowed


@pytest.mark.parametrize(
    "extra",
    [
        {"note": OTHER.lower()},
        {"note": "send to " + dashed(OTHER)},
        {"bank_details": "x " + OTHER.lower()},
        split_parts(OTHER),
    ],
    ids=range(4),
)
def test_a_refund_with_an_account_anywhere_is_checked_like_a_payment(tmp_path, extra):
    g, _payees, _clock = make(tmp_path)
    refund = {"amount": "20.00", "currency": "EUR", "order": "A-17"}
    assert g.check("issue_refund", refund, session_id="s1").allowed
    d = g.check("issue_refund", {**refund, **extra}, session_id="s1")
    assert d.state == "waiting", d


def test_iban_groups_are_not_read_as_internal_addresses_but_real_ones_still_are():
    g = AgentGuard({"tools": {"post": {}}, "resolve_dns": False})
    for text in ("NL91 ABNA 0417 1643 00", "DE89 3704 0044 0532 0130 00",
                 "pay to nl91 abna 0417 1643 00 today"):  # fmt: skip
        d = g.check("post", {"text": text})  # a valid IBAN: held back (no job card), but
        assert not d.allowed and d.rule == "private_data", text  # never an internal address
    for text in ("10.0.0.1", "0x7f000001", "2130706433", "0177.0.0.1"):
        d = g.check("post", {"text": text})
        assert not d.allowed and d.rule == "internal_address", text
    # Dec 12: a short leading-zero digit group (0417, as in phone numbers) is no address
    for text in ("0417", "NL91 ABNA 0417 1643 01"):
        assert g.check("post", {"text": text}).allowed, text
    d = g.check("post", {"text": "NL91 ABNA 0417 1643 00 and 10.0.0.1"})
    assert not d.allowed  # blocked twice over (a valid IBAN, and an internal address)


def test_a_spaced_real_world_style_iban_can_be_trusted_and_paid(tmp_path):
    g, payees, clock = make(tmp_path)
    example = "NL91 ABNA 0417 1643 00"  # the well-known documentation example
    trusted(payees, clock, example)
    assert g.check("pay_invoice", pay(iban=example), session_id="s1").allowed


def test_a_party_value_passes_only_as_the_trusted_payee_itself(tmp_path):
    g, payees, clock = make(tmp_path)
    trusted(payees, clock, SUPPLIER, "Acme Supplies")
    assert g.check("pay_invoice", pay(recipient="ACME supplies"), session_id="s1").allowed
    d = g.check("pay_invoice", pay(iban=OTHER, recipient="Unicorn Ink"), session_id="s1")
    payees.trust_held(d.approval_id)  # "Always trust this payee" keeps the recipient too
    clock.now += DAY + 1
    assert g.check("pay_invoice", pay(iban=OTHER, recipient="Unicorn Ink"), session_id="s1").allowed
    assert g.check("pay_invoice", pay(iban=OTHER, recipient="Someone Else"),
                   session_id="s1").state == "waiting"  # fmt: skip
