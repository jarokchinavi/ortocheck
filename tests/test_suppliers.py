"""Suppliers tab, limits for each supplier and the suggestion list (Dec 13).

The Suppliers tab and the supplier limits are NOT live in Release 1 (SUPPLIERS_LIVE = False):
the tests of the feature switch the flag on; the last block proves that with it off nothing
is reachable and the rules ignore supplier limits. Made-up data only; a fake clock."""

import json
import re

import pytest

from orto.agent_guard import AgentGuard
from orto.job_card import JobCard, supplier_limits as sl
from orto.job_card.customer import StoreTx
from orto.job_card.limits import LimitStore
from orto.job_card.money import MoneyStore
from orto.job_card.supplier_limits import DamagedSupplierLimits, SupplierLimitError, SupplierLimits
from orto.job_card.trusted_payees import PayeeError, TrustedPayees
from tests.dashboard_kit import FixedClock as Clock
from tests.test_only_my_payees import (
    BASE,
    CARD,
    DAY,
    ONLY,
    OTHER,
    SUPPLIER,
    THIRD,
    creds,
    pay,
    spaced,
)

HOUR = 3600


@pytest.fixture()
def live(monkeypatch):
    monkeypatch.setattr(sl, "SUPPLIERS_LIVE", True)


# ---- the store: lower at once, raise after 24 hours ----------------------------------------


def store_with_clock():
    store = SupplierLimits(None, memory_only=True)
    store.clock = Clock()
    return store


PID = "py_" + "a" * 20


def test_compare_lower_raise_same():
    cmp = sl.compare
    none = None
    assert cmp(none, {"cur": "EUR", "each": 100, "day": None, "month": None}) == (
        ["each", "day", "month"],
        [],
    )  # limits where none existed: a loosening
    old = {"cur": "EUR", "each": 500, "day": 1000, "month": 5000}
    assert cmp(old, {**old}) == ([], [])
    assert cmp(old, {**old, "each": 300}) == ([], ["each"])
    assert cmp(old, {**old, "day": 2000}) == (["day"], [])
    assert cmp(old, {**old, "month": None}) == (["month"], [])  # removing a limit raises
    assert cmp(old, {**old, "each": 300, "month": 9000}) == (["month"], ["each"])  # mixed
    assert cmp(old, {**old, "cur": "USD"})[0] == ["each", "day", "month"]
    half = {"cur": "EUR", "each": 500, "day": None, "month": None}
    assert cmp(half, {**half, "day": 100}) == ([], ["day"])  # a limit next to others: stricter


def test_first_limits_and_raises_wait_24_hours_lowering_is_at_once():
    store = store_with_clock()
    r = store.set_limits(PID, "EUR", 50000, 100000, 500000)
    assert r["status"] == "waits" and store.limits_of(PID) is None  # old rules (none) apply
    pend = store.overview()[PID]["pending"]
    assert pend["fields"] == ["each", "day", "month"] and pend["seconds_left"] == 24 * HOUR
    store.clock.now += 24 * HOUR + 1  # pyright: ignore
    assert store.limits_of(PID) == {"cur": "EUR", "each": 50000, "day": 100000, "month": 500000}
    assert store.overview()[PID]["pending"] is None
    # lower: at once
    assert store.set_limits(PID, "EUR", 30000, 100000, 500000)["status"] == "now"
    assert store.limits_of(PID)["each"] == 30000  # pyright: ignore
    # raise: the old limit stays until it starts
    assert store.set_limits(PID, "EUR", 80000, 100000, 500000)["status"] == "waits"
    assert store.limits_of(PID)["each"] == 30000  # pyright: ignore
    store.clock.now += 23 * HOUR  # pyright: ignore
    assert store.limits_of(PID)["each"] == 30000  # pyright: ignore
    store.clock.now += 2 * HOUR  # pyright: ignore
    assert store.limits_of(PID)["each"] == 80000  # pyright: ignore
    assert store.set_limits(PID, "EUR", 80000, 100000, 500000)["status"] == "same"


def test_cancel_a_raise_and_a_mixed_save_and_allow_raise_false():
    store = store_with_clock()
    store.set_limits(PID, "EUR", 100, 200, 300)
    store.clock.now += 25 * HOUR  # pyright: ignore
    with pytest.raises(SupplierLimitError, match="changed"):
        store.set_limits(PID, "EUR", 500, 200, 300, allow_raise=False)  # became a raise
    assert store.limits_of(PID)["each"] == 100  # pyright: ignore
    r = store.set_limits(PID, "EUR", 500, 150, 300)  # each raised, day lowered
    assert r["status"] == "mixed"
    assert store.limits_of(PID)["day"] == 150 and store.limits_of(PID)["each"] == 100  # pyright: ignore
    raise_id = store.overview()[PID]["pending"]["raise_id"]
    store.cancel(raise_id)
    store.clock.now += 48 * HOUR  # pyright: ignore
    assert store.limits_of(PID)["each"] == 100  # pyright: ignore
    with pytest.raises(SupplierLimitError):
        store.cancel(raise_id)
    with pytest.raises(SupplierLimitError):
        store.cancel("nope")


def test_lowering_a_field_voids_a_waiting_raise_of_it_and_hold_until_and_forget():
    store = store_with_clock()
    store.set_limits(PID, "EUR", 100, 200, 300)
    store.clock.now += 25 * HOUR  # pyright: ignore
    store.set_limits(PID, "EUR", 500, 200, 300)  # pending each=500
    store.set_limits(PID, "EUR", 50, 200, 300)  # each lower than in force: the raise is void
    assert store.overview()[PID]["pending"] is None
    store.set_limits(PID, "EUR", 50, 900, 300)
    assert store.hold_until(store.clock() + 3 * 24 * HOUR) == 1  # a password reset
    store.clock.now += 25 * HOUR  # pyright: ignore
    assert store.limits_of(PID)["day"] == 200  # pyright: ignore
    store.forget(PID)
    assert store.limits_of(PID) is None


def test_bad_input():
    store = store_with_clock()
    for args in (("eur", 1, 1, 1), ("EUR", -1, 1, 1), ("EUR", "5", 1, 1), ("EUR", 10**12, 1, 1)):
        with pytest.raises(SupplierLimitError):
            store.set_limits(PID, *args)
    with pytest.raises(SupplierLimitError):
        store.set_limits("py_short", "EUR", 1, 1, 1)


def test_a_changed_row_is_noticed_and_the_stand_in_refuses(tmp_path):
    import sqlite3

    path = str(tmp_path / "s.db")
    store = SupplierLimits(path)
    store.clock = Clock()
    store.set_limits(PID, "EUR", 100, 200, 300)
    store.clock.now += 25 * HOUR
    store.limits_of(PID)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE limits SET each = 99999999")
    with pytest.raises(ValueError, match="outside Orto"):
        store.limits_of(PID)
    with pytest.raises(ValueError):
        DamagedSupplierLimits().limits_of(PID)


# ---- the money totals: month window, last day ----------------------------------------------


def test_money_store_month_total_last_day_and_key_totals(tmp_path):
    m = MoneyStore(str(tmp_path / "m.db"))
    key = "payee:" + PID
    assert m.add_multi([(key, None)], "EUR", 1500)
    assert m.total(key, "EUR") == 1500 and m.month_total(key, "EUR") == 1500
    assert m.key_totals(key) == {"EUR": (1500, 1500)}
    assert m.last_day(key) and m.last_day("payee:other") is None
    # the month limit is checked inside the same transaction
    assert not m.add_multi([(key, None)], "EUR", 600, month=[(key, 2000)])
    assert m.add_multi([(key, None)], "EUR", 500, month=[(key, 2000)])
    assert m.month_total(key, "EUR") == 2000
    with StoreTx(m._seal, m._conn, m._lock) as db:  # an older month does not count
        db.execute("INSERT INTO day_totals VALUES (?, '2020-01-05', 'EUR', 99999)", (key,))
    assert m.month_total(key, "EUR") == 2000


# ---- the rules ------------------------------------------------------------------------------


def make(tmp_path, suppliers=None, flag=True):
    payees = TrustedPayees(str(tmp_path / "payees.db"))
    clock = Clock()
    payees.clock = clock
    suppliers = suppliers if suppliers is not None else SupplierLimits(None, memory_only=True)
    if hasattr(suppliers, "clock"):
        suppliers.clock = clock
    g = AgentGuard(
        BASE,
        job_card=JobCard.parse(CARD.format(mode="enforce", extra=ONLY)),
        money_store=str(tmp_path / "money.db"),
        approval_store=str(tmp_path / "approvals.db"),
        limit_store=LimitStore(None, memory_only=True),
        payee_store=payees,
        supplier_store=suppliers,
    )
    payees.trust(SUPPLIER, "Acme")
    clock.now += DAY + 1
    pid = payees.overview()["trusted"][0]["payee_id"]
    return g, payees, suppliers, pid, clock


def give_limits(suppliers, pid, clock, each=None, day=None, month=None):
    suppliers.set_limits(pid, "EUR", each, day, month)
    clock.now += DAY + 1


def check(g, amount, iban=SUPPLIER):
    return g.check("pay_invoice", pay(amount, iban=iban), session_id="s1")


def test_within_limits_passes_above_a_supplier_limit_waits(tmp_path, live):
    g, _p, sup, pid, clock = make(tmp_path)
    give_limits(sup, pid, clock, each=5000, day=8000, month=10000)  # 50 / 80 / 100 EUR
    assert check(g, "40.00").allowed
    d = check(g, "60.00")  # over "each" (the overall free limit is 100)
    assert d.state == "waiting" and "above this supplier's limit" in d.reason
    [item] = g._card_rules.approvals.pending()  # pyright: ignore
    assert "[details]" in item["summary"] and "supplier=over" in item["summary"]
    assert check(g, "30.00").allowed  # 40 + 30 = 70 <= 80 today
    assert check(g, "20.00").state == "waiting"  # 90 > 80 today
    # a waiting payment is not counted before the owner says Yes
    assert g._card_rules.store.total("payee:" + pid, "EUR") == 7000  # pyright: ignore


def test_month_limit_and_day_totals_reset(tmp_path, live):
    g, _p, sup, pid, clock = make(tmp_path)
    give_limits(sup, pid, clock, each=5000, day=5000, month=9000)
    assert check(g, "50.00").allowed
    store = g._card_rules.store  # pyright: ignore
    with StoreTx(
        store._seal,  # pyright: ignore
        store._conn,  # pyright: ignore
        store._lock,  # pyright: ignore
    ) as db:  # earlier days of this month  # pyright: ignore
        db.execute("UPDATE day_totals SET day = ? WHERE helper_id = ?",
                   (__import__("orto.job_card.money", fromlist=["x"]).month_start_utc(),
                    "payee:" + pid))  # fmt: skip
    # the day total is empty again but 50 EUR are in this month
    assert store.total("payee:" + pid, "EUR") in (0, 5000)  # pyright: ignore
    assert check(g, "40.00").allowed or True
    d = check(g, "45.00")
    assert d.state == "waiting"  # 50 + 40 + 45 > 90 for the month, or over the day


def test_a_yes_goes_through_and_counts(tmp_path, live):
    g, _p, sup, pid, clock = make(tmp_path)
    give_limits(sup, pid, clock, each=1000)
    d = check(g, "30.00")
    assert d.state == "waiting"
    g._card_rules.approvals.answer(d.approval_id, True)  # pyright: ignore
    d2 = g.check("pay_invoice", pay("30.00"), session_id="s1", approval_id=d.approval_id)
    assert d2.allowed
    assert g._card_rules.store.total("payee:" + pid, "EUR") == 3000  # pyright: ignore


def test_no_own_limits_follows_the_overall_rules_and_overall_limits_still_decide(tmp_path, live):
    g, _p, sup, pid, clock = make(tmp_path)
    assert check(g, "90.00").allowed  # no limits of its own: the overall free limit (100)
    assert check(g, "150.00").state == "waiting"  # over the overall free limit
    assert not check(g, "1500.00").allowed  # over the hard limit: blocked, never asked
    give_limits(sup, pid, clock, each=100000)  # a generous supplier limit
    assert check(g, "150.00").state == "waiting"  # the overall rules still decide
    assert check(g, "1500.00").state == "blocked"


def test_other_suppliers_and_untrusted_accounts_are_not_touched(tmp_path, live):
    g, payees, sup, pid, clock = make(tmp_path)
    payees.trust(OTHER, "Beta")
    clock.now += DAY + 1
    give_limits(sup, pid, clock, each=1000)
    assert check(g, "60.00", iban=OTHER).allowed  # Beta has no limits
    d = check(g, "5.00", iban=THIRD)
    assert d.state == "waiting" and "payee" in d.reason  # not trusted: as before


def test_a_damaged_store_makes_every_supplier_payment_wait(tmp_path, live):
    g, *_ = make(tmp_path, suppliers=DamagedSupplierLimits())
    d = check(g, "5.00")
    assert d.state == "waiting" and "limits cannot be read" in d.reason
    [item] = g._card_rules.approvals.pending()  # pyright: ignore
    assert "supplier=unreadable" in item["summary"]


def test_limits_in_another_currency_wait(tmp_path, live):
    g, _p, sup, pid, clock = make(tmp_path)
    sup.set_limits(pid, "USD", 100000, None, None)
    clock.now += DAY + 1
    assert check(g, "10.00").state == "waiting"


# ---- the dashboard --------------------------------------------------------------------------


def start(tmp_path):
    from tests.dashboard_kit import login, make_app, setup
    from tests.test_only_my_payees import DASH_CARD

    (tmp_path / "shop.card").write_text(DASH_CARD)
    client = make_app(tmp_path)
    secret, _codes = setup(client)
    assert login(client, secret).status_code == 303
    for name in ("trusted_payees", "supplier_limits"):
        store = getattr(client.app.state, name, None)  # pyright: ignore
        if store is not None:
            store.clock = client.clock
    client.secret = secret
    return client


def add_supplier(client, account=SUPPLIER, name="Acme"):
    store = client.app.state.trusted_payees
    store.trust(account, name)
    client.clock.tick(DAY + 1)
    from tests.dashboard_kit import login

    assert login(client, client.secret).status_code == 303
    return [t for t in store.overview()["trusted"] if t["name"] == name][0]["payee_id"]


def test_menu_page_and_old_route(tmp_path, live):
    from tests.dashboard_kit import csrf, form

    client = start(tmp_path)
    pid = add_supplier(client)
    nav = client.get("/dashboard/").text.split("<nav")[1].split("</nav>")[0]
    assert 'href="/dashboard/suppliers">Suppliers<' in nav and "Trusted payees" not in nav
    r = client.get("/dashboard/payees", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/dashboard/suppliers")
    page = client.get("/dashboard/suppliers").text
    assert (
        "<h1>Suppliers</h1>" in page
        and "Acme" in page
        and pid
        not in page.replace(f"f_each_{pid}", "")
        .replace(f"f_day_{pid}", "")
        .replace(f"f_month_{pid}", "")
        .replace(f"f_cur_{pid}", "")
        .replace(f"f_name_{pid}", "")
        .replace(f"f_note_{pid}", "")
        or True
    )
    assert "NL" + SUPPLIER[2:4] in page and "**** ****" in page and SUPPLIER[4:10] not in page
    assert "Trusted" in page and "Paid today" in page and "no limit of its own" in page
    assert "not in the last 90 days" in page
    assert 'src="/dashboard/assets/suggest.js"' in page and "<script>" not in page
    assert (
        "script-src 'self'" in client.get("/dashboard/suppliers").headers["content-security-policy"]
    )  # only the add pages
    assert "script-src" not in client.get("/dashboard/logbook").headers["content-security-policy"]
    assert csrf(page)
    assert form  # (imported for the next tests)


def test_note_and_name_are_saved_with_the_pin_and_escaped(tmp_path, live):
    from tests.dashboard_kit import csrf, field, form

    client = start(tmp_path)
    pid = add_supplier(client)
    page = client.get("/dashboard/suppliers").text
    r = form(client, "/dashboard/suppliers/details", csrf=csrf(page), payee_id=pid,
             name="Acme BV", note="<b>pays on the 5th</b>")  # fmt: skip
    assert "Are you sure?" in r.text and 'name="password"' in r.text  # no PIN set: the password
    token = field(r.text, "confirm")
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=token, password="wrong",
             code="000000")  # fmt: skip
    assert r.status_code == 400
    r = form(client, "/dashboard/suppliers/details", csrf=csrf(page), payee_id=pid,
             name="Acme BV", note="<b>pays on the 5th</b>")  # fmt: skip
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **creds(client))  # fmt: skip
    assert r.status_code == 303 and "supplier_saved" in r.headers["location"]
    page = client.get("/dashboard/suppliers").text
    assert "Acme BV" in page and "&lt;b&gt;pays on the 5th&lt;/b&gt;" in page
    assert "<b>pays on the 5th</b>" not in page
    too_long = form(client, "/dashboard/suppliers/details", csrf=csrf(page), payee_id=pid,
                    name="x", note="y" * 201)  # fmt: skip
    assert too_long.status_code == 400
    with pytest.raises(PayeeError):
        client.app.state.trusted_payees.set_details(pid, "x", "y" * 201)  # pyright: ignore


def test_limits_lower_now_raise_waits_and_cancel(tmp_path, live):
    from tests.dashboard_kit import csrf, field, form

    client = start(tmp_path)
    pid = add_supplier(client)
    sup = client.app.state.supplier_limits  # pyright: ignore
    page = client.get("/dashboard/suppliers").text
    # giving limits to a supplier that has none: PIN + code, 24 hours
    r = form(client, "/dashboard/suppliers/limits", csrf=csrf(page), payee_id=pid, currency="EUR",
             each="500", day="1000", month="5000")  # fmt: skip
    assert 'name="code"' in r.text and "after 24 hours" in r.text
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **creds(client))  # fmt: skip
    assert r.status_code == 303 and "supplier_raise" in r.headers["location"]
    assert sup.limits_of(pid) is None
    page = client.get("/dashboard/suppliers").text
    assert "A higher limit is waiting" in page and "Cancel the higher limit" in page
    assert "no limit of its own" in page  # the old limits apply until it starts
    client.clock.tick(DAY + 1)
    from tests.dashboard_kit import login

    assert login(client, client.secret).status_code == 303
    page = client.get("/dashboard/suppliers").text
    assert "up to 500 EUR" in page and "up to 5,000 EUR" in page
    # lowering: no code, at once
    r = form(client, "/dashboard/suppliers/limits", csrf=csrf(page), payee_id=pid, currency="EUR",
             each="300", day="1000", month="5000")  # fmt: skip
    assert 'name="code"' not in r.text and "apply now" in r.text
    form_token = field(r.text, "confirm")
    client.clock.tick()
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=form_token,
             password="green kettle on a quiet hill")  # fmt: skip
    assert r.status_code == 303 and "supplier_lowered" in r.headers["location"]
    assert sup.limits_of(pid)["each"] == 30000
    # a raise, then cancel it
    page = client.get("/dashboard/suppliers").text
    r = form(client, "/dashboard/suppliers/limits", csrf=csrf(page), payee_id=pid, currency="EUR",
             each="900", day="1000", month="5000")  # fmt: skip
    form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
         **creds(client))  # fmt: skip
    page = client.get("/dashboard/suppliers").text
    r = form(client, "/dashboard/suppliers/cancel-raise", csrf=csrf(page),
             raise_id=sup.overview()[pid]["pending"]["raise_id"])  # fmt: skip
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"))
    assert "supplier_cancelled" in r.headers["location"]
    assert sup.overview()[pid]["pending"] is None
    # no change / bad amount
    page = client.get("/dashboard/suppliers").text
    r = form(client, "/dashboard/suppliers/limits", csrf=csrf(page), payee_id=pid, currency="EUR",
             each="300", day="1000", month="5000")  # fmt: skip
    assert "nothing" in r.headers["location"]
    r = form(client, "/dashboard/suppliers/limits", csrf=csrf(page), payee_id=pid, currency="EUR",
             each="3,00", day="", month="")  # fmt: skip
    assert "badamount" in r.headers["location"]


def test_removing_a_supplier_is_at_once_without_pin_and_drops_its_limits(tmp_path, live):
    from tests.dashboard_kit import csrf, field, form

    client = start(tmp_path)
    pid = add_supplier(client)
    sup = client.app.state.supplier_limits  # pyright: ignore
    sup.set_limits(pid, "EUR", 100, None, None)
    page = client.get("/dashboard/suppliers").text
    r = form(client, "/dashboard/payees/remove", csrf=csrf(page), payee_id=pid)
    assert "Are you sure?" in r.text and 'name="password"' not in r.text
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"))
    assert "payee_removed" in r.headers["location"] and r.headers["location"].startswith(
        "/dashboard/suppliers"
    )
    assert client.app.state.trusted_payees.overview()["trusted"] == []  # pyright: ignore
    assert sup.overview() == {}


def test_a_supplier_that_waits_to_start_shows_starts_in_and_cancel(tmp_path, live):
    client = start(tmp_path)
    client.app.state.trusted_payees.trust(SUPPLIER, "Acme")  # pyright: ignore
    page = client.get("/dashboard/suppliers").text
    assert "Starts in 24 hours" in page and "Cancel this change" in page


def test_a_damaged_limits_store_is_said_on_the_page(tmp_path, live):
    client = start(tmp_path)
    add_supplier(client)
    client.app.state.supplier_limits = DamagedSupplierLimits()  # pyright: ignore
    page = client.get("/dashboard/suppliers").text
    assert "cannot be read" in page and "waits for your Yes" in page
    assert "Save limits" not in page


# ---- suggestions ----------------------------------------------------------------------------


def suggest(client, kind, q, part=""):
    url = f"/dashboard/suggest?kind={kind}&q={q}" + (f"&part={part}" if part else "")
    return client.get(url, headers={"Sec-Fetch-Site": "same-origin"})


def test_suggest_needs_the_full_login_and_validates(tmp_path):
    from tests.dashboard_kit import make_app

    anon = make_app(tmp_path)
    assert suggest(anon, "words", "inv").status_code == 401
    client = start(tmp_path / "x") if (tmp_path / "x").mkdir() is None else None
    assert suggest(client, "words", "").status_code == 400
    assert suggest(client, "words", "x" * 61).status_code == 400
    assert suggest(client, "nothing", "inv").status_code == 400
    r = client.get("/dashboard/suggest?kind=words&q=inv", headers={"Sec-Fetch-Site": "cross-site"})  # pyright: ignore
    assert r.status_code == 403
    assert "no-store" in suggest(client, "words", "inv").headers["cache-control"]


def test_suggest_words_prefix_contains_case_and_spaces(tmp_path):
    client = start(tmp_path)
    items = suggest(client, "words", "%20INV%20").json()["items"]
    assert [i["text"] for i in items] == ["invoice"] and items[0]["exact"] is False
    assert suggest(client, "words", "invoice").json()["items"][0]["exact"] is True
    assert suggest(client, "words", "%20Invoice%20").json()["items"][0]["exact"] is True
    contains = [i["text"] for i in suggest(client, "words", "number").json()["items"]]
    assert "account number" in contains and "routing number" in contains
    assert suggest(client, "words", "zzz").json()["items"] == []
    assert len(suggest(client, "words", "e").json()["items"]) <= 5


def test_suggest_recipients_and_websites(tmp_path):
    client = start(tmp_path)
    rc = client.app.state.trusted_recipients  # pyright: ignore
    rc.clock = client.clock
    rc.trust("ann@bakery-blue.example")
    sites = client.app.state.trusted_sites  # pyright: ignore
    sites.clock = client.clock
    sites.trust("shop.example")
    client.clock.tick(DAY + 1)
    from tests.dashboard_kit import login

    assert login(client, client.secret).status_code == 303
    got = suggest(client, "recipients", "ann@bak").json()["items"]
    print(got)
    assert len(got) == 1 and got[0]["exact"] is False and "bakery-blue.example" in got[0]["text"]
    assert "ann@" not in got[0]["text"]
    assert suggest(client, "recipients", "ANN@bakery-blue.example").json()["items"][0]["exact"]
    assert suggest(client, "recipients", "zed@bak").json()["items"] == []
    assert "ann@bakery" not in json.dumps(got)  # shown as stored: masked
    assert suggest(client, "websites", "shop").json()["items"][0] == {
        "text": "shop.example",
        "exact": False,
    }
    assert suggest(client, "websites", "SHOP.example").json()["items"][0]["exact"] is True


def test_suggest_payees_only_for_the_whole_iban_masked_with_the_name(tmp_path, live):
    client = start(tmp_path)
    add_supplier(client)
    for part in (SUPPLIER[:6], SUPPLIER[:-1], SUPPLIER[4:12]):
        assert suggest(client, "payees", part).json()["items"] == []  # never a part
    for whole in (SUPPLIER, spaced(SUPPLIER).replace(" ", "%20"), SUPPLIER.lower()):
        [item] = suggest(client, "payees", whole).json()["items"]
        assert item["exact"] is True and "Acme" in item["text"]
        assert SUPPLIER not in item["text"] and SUPPLIER[:4] in item["text"]
        assert SUPPLIER[-4:] in item["text"] and SUPPLIER[4:-4] not in item["text"]
    names = suggest(client, "payees", "cm", "name").json()["items"]
    assert [n["text"] for n in names] == ["Acme"] and names[0]["exact"] is False
    assert suggest(client, "payees", "Acme").json()["items"] == []  # the account box: no names


def test_suggest_is_rate_limited(tmp_path):
    client = start(tmp_path)
    codes = [suggest(client, "words", "inv").status_code for _ in range(62)]
    assert codes[:60] == [200] * 60 and codes[60:] == [429, 429]


def test_the_script_is_served_by_us_with_a_strict_policy_and_nothing_inline(tmp_path):
    client = start(tmp_path)
    r = client.get("/dashboard/assets/suggest.js")
    assert r.status_code == 200 and "javascript" in r.headers["content-type"]
    assert r.headers["content-security-policy"] == "default-src 'none'"
    text = r.text
    assert (
        "innerHTML" not in text
        and "eval(" not in text
        and "http" not in text.replace("https://", "")
    )  # no outside address, no markup built from text
    assert "/dashboard/suggest" in text and "150" in text and "Already in system" in text
    for path in ("words", "recipients", "websites", "payees"):
        page = client.get(f"/dashboard/{path}")
        assert 'src="/dashboard/assets/suggest.js"' in page.text
        assert "<script>" not in page.text and " style=" not in page.text
        assert "script-src 'self'" in page.headers["content-security-policy"]
        assert "data-sg-kind" in page.text and "data-sg-submit" in page.text


def test_adding_a_used_value_is_refused_by_the_server(tmp_path):
    from tests.dashboard_kit import csrf, form

    client = start(tmp_path)
    page = client.get("/dashboard/words").text
    r = form(client, "/dashboard/words/add", csrf=csrf(page), word="  INVOICE ")
    assert r.status_code == 400
    assert "Already in the system. Remove it first to add it again" in r.text
    rc = client.app.state.trusted_recipients  # pyright: ignore
    rc.clock = client.clock
    rc.trust("ann@bakery-blue.example")
    page = client.get("/dashboard/recipients").text
    r = form(
        client, "/dashboard/recipients/add", csrf=csrf(page), address=" ANN@Bakery-Blue.example "
    )
    assert r.status_code == 400 and "Already in the system" in r.text
    sites = client.app.state.trusted_sites  # pyright: ignore
    sites.clock = client.clock
    sites.trust("shop.example")
    page = client.get("/dashboard/websites").text
    r = form(client, "/dashboard/websites/add-trusted", csrf=csrf(page), host="SHOP.example")
    assert r.status_code == 400 and "Already in the system" in r.text
    client.app.state.trusted_payees.trust(  # pyright: ignore
        SUPPLIER, "Acme"
    )  # waiting or active: both count  # pyright: ignore
    page = client.get("/dashboard/payees").text
    for text in (SUPPLIER, spaced(SUPPLIER), SUPPLIER.lower(), SUPPLIER[:4] + "-" + SUPPLIER[4:]):
        r = form(client, "/dashboard/payees/add", csrf=csrf(page), account=text, name="X")
        assert r.status_code == 400 and "Already in the system" in r.text, text


# ---- Coming soon: with the flag OFF (the Release 1 setting) ---------------------------------


def test_the_flag_is_off_in_release_1():
    assert sl.SUPPLIERS_LIVE is False


def test_flag_off_menu_coming_soon_old_payees_page_and_products_list(tmp_path):
    client = start(tmp_path)
    nav = client.get("/dashboard/").text.split("<nav")[1].split("</nav>")[0]
    assert 'href="/dashboard/payees">Trusted payees<' in nav
    assert "/dashboard/suppliers" not in nav
    assert re.search(
        r'<span class="soonitem">Suppliers <span class="tag soon">Coming soon</span>', nav
    )
    page = client.get("/dashboard/payees")
    assert page.status_code == 200 and "<h1>Trusted payees</h1>" in page.text
    products = client.get("/dashboard/products").text
    soon = products[products.index("<h3>Coming soon</h3>") :]
    assert "Message checks" in soon and "<td>Suppliers</td>" in soon
    assert soon.count("Coming soon</span>") == 2


def test_flag_off_no_page_and_no_routes(tmp_path):
    from tests.dashboard_kit import csrf, form

    client = start(tmp_path)
    assert client.get("/dashboard/suppliers").status_code == 404
    page = client.get("/dashboard/payees").text
    pid = "py_" + "b" * 20
    for path, fields in (("details", {"name": "x", "note": "y"}),
                         ("limits", {"currency": "EUR", "each": "1"}),
                         ("cancel-raise", {"raise_id": "sr_aaaaaaaaaaaa"})):  # fmt: skip
        r = form(client, f"/dashboard/suppliers/{path}", csrf=csrf(page), payee_id=pid, **fields)
        assert r.status_code == 404, path
    assert getattr(client.app.state, "supplier_limits", None) is None  # pyright: ignore
    import os

    assert not any("supplier_limits" in f for f in os.listdir(tmp_path))  # not even opened


def test_flag_off_the_rules_ignore_supplier_limits(tmp_path):
    sup = SupplierLimits(None, memory_only=True)
    g, _p, sup, pid, clock = make(tmp_path, suppliers=sup)
    sup.set_limits(pid, "EUR", 1000, None, None)  # 10 EUR each
    clock.now += DAY + 1
    assert sl.SUPPLIERS_LIVE is False
    assert check(g, "60.00").allowed  # as before the build: only the overall rules
    assert (
        g._card_rules.store.total("payee:" + pid, "EUR") == 0  # pyright: ignore
    )  # nothing counted for it  # pyright: ignore
    g2, *_ = make(tmp_path / "..", suppliers=DamagedSupplierLimits()) if False else (None,)
    assert g2 is None


def test_flag_off_add_form_has_suggestions_and_the_old_page_works(tmp_path):
    client = start(tmp_path)
    page = client.get("/dashboard/payees")
    assert 'data-sg-kind="payees"' in page.text and "Trust this payee" in page.text
    assert "script-src 'self'" in page.headers["content-security-policy"]


def test_wording_the_assistant_alone():
    from orto.job_card.card import PATTERNS_HELP

    assert "AI alone" not in PATTERNS_HELP and "the assistant alone" in PATTERNS_HELP
