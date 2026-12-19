"""IBAN detector and the owner's warning words (Owner, Dec 11). A valid IBAN or a warning word
in an action of a job card with a place for the owner's Yes WAITS for the owner on the
dashboard, like a card number. Words: a sealed list, starter list on, adding works at once,
every word has a slide switch: off needs PIN + code and waits 24 hours, on is at once, an off word may be deleted. Made-up data only, a fake clock."""

from __future__ import annotations

import sqlite3
import time

import pytest

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog
from orto.job_card import JobCard, stores
from orto.job_card.approvals import ApprovalStore
from orto.job_card.rules import _mask_numbers
from orto.job_card.warning_words import (
    MAX_WORDS,
    STARTER,
    WarningWords,
    WordError,
    clean_word,
    find_word,
)
from orto.patterns import find_ibans, mask_iban, mask_ibans
from tests.dashboard_kit import (
    ADMIN,
    ME,
    PASSWORD,
    FixedClock as Clock,
    code_now,
    csrf,
    field,
    form,
    login,
    make_app,
    setup,
    wrong,
)

DAY = 24 * 3600
IBAN = "DE89370400440532013000"
IBAN_SPACED = "DE89 3704 0044 0532 0130 00"
CUSTOMER = "ann@customer.test"
POLICY = {
    "tools": {
        "send_email": {"kind": "email", "email_domains": ["customer.test"]},
        "search_docs": {},
    },
    "resolve_dns": False,
}
CARD = """\
helper: shop-bot
job id: shop-2026
job: Answers customer questions.
mode: enforce
ends on: 2099-12-31
may use send_email
may use search_docs
may send email to customer.test
replies only to the customer
"""


# ---- the IBAN detector ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        IBAN,
        IBAN_SPACED,
        IBAN.lower(),
        IBAN_SPACED.lower(),
        "DE89-3704-0044-0532-0130-00",
        "pay to " + IBAN_SPACED + ", thanks",
        "GB82 WEST 1234 5698 7654 32",
        "NL91ABNA0417164300",
        "FR14 2004 1010 0505 0001 3M02 606",
        "NO93 8601 1117 947",
    ],
)
def test_valid_ibans_are_found(text):
    assert len(find_ibans(text)) == 1


def test_found_iban_is_compact_and_upper_case():
    assert find_ibans(f"x {IBAN_SPACED.lower()} y") == [IBAN]


@pytest.mark.parametrize(
    "text",
    [
        "DE89 3704 0044 0532 0130 01",  # wrong check digits
        "DE89 3704 0044 0532 0130",  # too short for Germany
        "NL91 ABNA 0417 1643 0",  # too short for the Netherlands
        "XX00 1234 5678 9012 3456",  # no such country
        "AB12 CDEF GHIJ KLMN",  # looks like one, is not
        "order 4711 reference 123456",
        "",
    ],
)
def test_invalid_ibans_are_not_reported(text):
    assert find_ibans(text) == []


def test_each_countrys_own_length_counts():
    assert find_ibans("NO9386011117947") and find_ibans("NL91ABNA0417164300")
    # a Norwegian-looking code that is 2 short is not an IBAN (Norway has 15)
    assert find_ibans("NO93860111179") == []
    # the right check digits but the wrong length for the country: not an IBAN
    assert find_ibans("NL91ABNA04171643") == []


def test_mask_is_first_4_and_last_4():
    assert mask_iban(IBAN) == "DE89" + "*" * 14 + "3000"
    assert mask_iban(IBAN_SPACED.lower()) == mask_iban(IBAN)
    assert mask_ibans(f"pay {IBAN_SPACED} now") == f"pay {mask_iban(IBAN)} now"
    assert IBAN[4:-4] not in mask_ibans(IBAN)


@pytest.mark.parametrize(
    "text",
    ["AA00 " * 20000, "AA00-" * 20000, "DE89" + "1 " * 50000, "AA00" + "A" * 100000,
     "DE89 " * 40000, ("DE89" + "3" * 18) * 4000],
)
def test_iban_scan_stays_linear(text):
    start = time.time()
    find_ibans(text)
    mask_ibans(text)
    assert time.time() - start < 2, text[:10]


def test_a_shown_value_masks_an_iban():
    assert _mask_numbers("to " + IBAN_SPACED) == "to " + mask_iban(IBAN)


# ---- the IBAN in an action --------------------------------------------------------------------


def guard(tmp_path, audit=None, approvals=True, card=CARD, words=None):
    g = AgentGuard(
        POLICY,
        audit=audit,
        job_card=JobCard.parse(card) if card else None,
        approval_store=ApprovalStore(None, audit=audit) if approvals else None,
        word_store=words,
    )
    return g


def send(g, text="Thanks for asking!", aid=None):
    return g.check("send_email", {"to": CUSTOMER, "body": text}, session_id="s1",
                   customer_contact=CUSTOMER, approval_id=aid)  # fmt: skip


def test_iban_waits_with_a_plain_warning_and_the_summary_has_no_iban(tmp_path):
    g = guard(tmp_path)
    d = send(g, text=f"Please pay {IBAN_SPACED} today")
    assert d.state == "waiting" and d.approval_id
    assert "bank account number (IBAN). Send it?" in d.reason
    [item] = g._card_rules.sensitive_store.pending()
    assert "This message contains a bank account number (IBAN). Send it?".lower() in (
        item["summary"].lower()
    )
    assert "3704" not in item["summary"] and IBAN[4:-4] not in item["summary"]
    assert send(g, text="Thanks for asking!").allowed


def test_a_wrong_iban_does_not_wait(tmp_path):
    g = guard(tmp_path)
    assert send(g, text="Please pay NL91ABNA0417164301").allowed


def test_yes_lets_exactly_that_message_go_once(tmp_path):
    g = guard(tmp_path)
    text = f"Pay {IBAN}"
    d = send(g, text=text)
    g._card_rules.sensitive_store.answer(d.approval_id, True)
    changed = send(g, text=text + " now", aid=d.approval_id)
    assert not changed.allowed and changed.rule == "approval_mismatch"
    assert send(g, text=text, aid=d.approval_id).allowed
    assert send(g, text=text, aid=d.approval_id).rule == "approval_used"
    assert send(g, text=text).state == "waiting"


def test_no_job_card_or_no_approvals_store_is_a_hard_block(tmp_path):
    g = guard(tmp_path, card=None)
    d = g.check("send_email", {"to": CUSTOMER, "body": IBAN})
    assert d.state == "blocked" and d.rule == "private_data" and not d.approval_id
    plain = CARD.replace("replies only to the customer\n", "")
    g = guard(tmp_path, card=plain, approvals=False)
    d = g.check("send_email", {"to": CUSTOMER, "body": IBAN_SPACED})
    assert d.state == "blocked" and d.rule == "private_data" and not d.approval_id


def test_secrets_stay_blocked_and_other_blocks_win(tmp_path):
    g = guard(tmp_path)
    d = send(g, text=f"{IBAN} key AKIAIOSFODNN7EXAMPLE")
    assert d.state == "blocked" and d.rule == "secret_in_arguments"
    d = g.check("send_email", {"to": "eve@evil.test", "body": IBAN}, session_id="s1",
                customer_contact=CUSTOMER)  # fmt: skip
    assert d.state == "blocked" and not d.approval_id


def test_the_check_switch_covers_the_iban_and_the_words(tmp_path):
    from orto.job_card.check_switches import CheckSwitches

    switches = CheckSwitches(None, memory_only=True)
    switches.clock = Clock()
    g = AgentGuard(POLICY, job_card=JobCard.parse(CARD), approval_store=ApprovalStore(None),
                   switch_store=switches)  # fmt: skip
    assert send(g, text=IBAN).state == "waiting"
    assert send(g, text="your invoice").state == "waiting"
    switches.request_off("sensitive")
    switches.clock.now += DAY + 1
    assert send(g, text=IBAN).allowed and send(g, text="your invoice").allowed


def test_logbook_never_has_the_iban(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    g = guard(tmp_path, audit=audit)
    d = send(g, text=f"Pay {IBAN_SPACED}")
    g._card_rules.sensitive_store.answer(d.approval_id, True)
    assert send(g, text=f"Pay {IBAN_SPACED}", aid=d.approval_id).allowed
    rows = audit.query(limit=50)
    assert any("bank account number (IBAN)" in str(r["reason"]) for r in rows)
    assert any("sensitive: bank account number" in str(r.get("data_origin")) for r in rows)
    raw = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    for needle in (IBAN, IBAN_SPACED, "3704 0044", "37040044"):
        assert needle.encode() not in raw


# ---- warning words: matching ------------------------------------------------------------------


def test_starter_list_is_on_at_creation(tmp_path):
    store = WarningWords(str(tmp_path / "w.db"))
    assert store.active_words() == sorted(STARTER, key=str.casefold) or set(
        store.active_words()
    ) == set(STARTER)
    assert set(STARTER) == {
        "invoice", "bank details", "IBAN", "account number", "payment link", "routing number"
    }
    assert stores.is_store_file(str(tmp_path / "w.db")) and "warning_words" in stores.STORES


@pytest.mark.parametrize(
    "text, hit",
    [
        ("Here is your Invoice 12", "invoice"),
        ("INVOICE", "invoice"),
        ("our bank   details are", "bank details"),
        ("send the bank-details now", "bank details"),
        ("My iban follows", "IBAN"),
        ("the account\nnumber", "account number"),
        ("see (payment link)", "payment link"),
    ],
)
def test_words_match_whole_words_any_case(text, hit):
    assert find_word(text, STARTER) == hit


@pytest.mark.parametrize(
    "text",
    ["invoicer is a name", "uninvoiced", "reinvoice", "bank and details",
     "a number for the account", "invoicess", "ibanx", "bank detailss"],
)
def test_words_do_not_match_parts_of_words(text):
    assert find_word(text, STARTER) is None


@pytest.mark.parametrize(
    "text, hit",
    [
        ("two invoices are fine", "invoice"),
        ("INVOICES", "invoice"),
        ("my IBANs are", "IBAN"),
        ("the account numbers", "account number"),
        ("these payment links", "payment link"),
        ("routing numbers", "routing number"),
        ("send bank-details", "bank details"),
    ],
)
def test_simple_plurals_match_the_starter_words(text, hit):
    assert find_word(text, STARTER) == hit


@pytest.mark.parametrize(
    "word, text",
    [
        ("reply", "two replies"),  # y -> ies
        ("box", "three boxes"),  # +es
        ("secret", "secrets"),
        ("order id", "order ids here"),
    ],
)
def test_plurals_of_the_owners_own_words(word, text):
    assert find_word(text, [word]) == word


def test_a_plural_never_matches_inside_other_words():
    assert find_word("invoicer and invoicing", ["invoice"]) is None
    assert find_word("a boy", ["bo"]) is None  # "bo" + "y" is no plural
    assert find_word("toys", ["toy"]) == "toy"
    assert find_word("the invoice", ["invoice"]) == "invoice"  # the exact form still works


def test_word_matching_stays_linear():
    words = [f"word{i}" for i in range(50)]
    for text in ("invoice " * 30000, "a" * 200000, "bank " * 40000, " " * 200000 + "bank"):
        start = time.time()
        find_word(text, words + list(STARTER))
        assert time.time() - start < 2


@pytest.mark.parametrize(
    "bad",
    ["a", "x" * 41, "", "  ", "bad!", "a\\b", "semi;colon", "---", 5, None, "<script>", "(x)"],
)
def test_word_rules(bad):
    with pytest.raises(WordError):
        clean_word(bad)


def test_word_rules_accept_accents_digits_hyphens():
    assert clean_word("  Rechnung   über ") == "Rechnung über"
    assert clean_word("Überweisung") == "Überweisung"
    assert clean_word("pre-paid 2024") == "pre-paid 2024"
    assert find_word("Die RECHNUNG über 5", ["Rechnung über"]) == "Rechnung über"


# ---- warning words: the store -----------------------------------------------------------------


def store_at(tmp_path, audit=None):
    store = WarningWords(str(tmp_path / "w.db"), audit=audit)
    store.clock = Clock()
    return store


def test_add_works_at_once_and_is_not_case_sensitive(tmp_path):
    store = store_at(tmp_path)
    g = guard(tmp_path, words=store)
    assert send(g, text="the secret sauce").allowed
    store.add("Secret Sauce")
    assert send(g, text="the SECRET sauce").state == "waiting"
    with pytest.raises(WordError):
        store.add("secret sauce")  # already there
    with pytest.raises(WordError):
        store.add("bad!")


def test_at_most_50_words(tmp_path):
    store = store_at(tmp_path)
    for i in range(MAX_WORDS - len(STARTER)):
        store.add(f"word {i:02d}")
    with pytest.raises(WordError, match="full"):
        store.add("one more")


def test_remove_waits_24_hours_and_can_be_cancelled(tmp_path):
    store = store_at(tmp_path)
    g = guard(tmp_path, words=store)
    assert send(g, text="your invoice").state == "waiting"
    store.request_off("INVOICE")
    with pytest.raises(WordError):
        store.request_off("invoice")  # already waiting
    assert store.waiting() == ["invoice"]
    assert send(g, text="your invoice").state == "waiting"  # still on
    store.clock.now += DAY - 5
    assert send(g, text="your invoice").state == "waiting"
    store.cancel("invoice")
    store.clock.now += 2 * DAY
    assert send(g, text="your invoice").state == "waiting"  # the cancel held
    with pytest.raises(WordError):
        store.cancel("invoice")
    store.request_off("invoice")
    store.clock.now += DAY + 1
    assert send(g, text="your invoice").allowed  # same guard, no restart
    assert "invoice" not in store.active_words()
    assert send(g, text="your IBAN").state == "waiting"  # the others stay


def test_removal_holds_after_a_password_reset(tmp_path):
    store = store_at(tmp_path)
    store.request_off("invoice")
    assert store.hold_until(store.clock.now + 3 * DAY) == 1
    store.clock.now += DAY + 1
    assert "invoice" in store.active_words()


@pytest.mark.parametrize("how", ["state", "deleted", "changed", "added"])
def test_damaged_store_keeps_the_starter_list(tmp_path, how):
    store = store_at(tmp_path)
    store.add("secret sauce")
    store.request_off("invoice")
    g = guard(tmp_path, words=store)
    store.clock.now += DAY + 1
    assert send(g, text="your invoice").allowed  # removed for real
    with sqlite3.connect(str(tmp_path / "w.db")) as db:
        if how == "state":
            db.execute("DELETE FROM meta WHERE k = 'state'")
        if how == "deleted":
            db.execute("DELETE FROM words")
        if how == "changed":
            db.execute("UPDATE words SET word = 'nothing'")
        if how == "added":
            db.execute("INSERT INTO words (key, word, remove_at) VALUES ('x y', 'x y', NULL)")
    with pytest.raises(ValueError, match="outside Orto"):
        store.overview()
    assert set(store.active_words()) == set(STARTER)  # all On
    assert send(g, text="your invoice").state == "waiting"  # fail safe: starter list


def test_a_store_that_was_deleted_at_start_is_refused(tmp_path):
    store = store_at(tmp_path)
    store.close()
    with sqlite3.connect(str(tmp_path / "w.db")) as db:
        db.execute("DELETE FROM meta WHERE k = 'state'")
    with pytest.raises(ValueError, match="outside Orto"):
        WarningWords(str(tmp_path / "w.db"))


def test_a_word_wait_needs_a_place_for_the_yes_and_never_beats_a_hard_block(tmp_path):
    store = store_at(tmp_path)
    g = guard(tmp_path, words=store, approvals=False, card=CARD.replace(
        "replies only to the customer\n", ""))  # fmt: skip
    assert send(g, text="your invoice").allowed  # a word never blocks without a place for a Yes
    g = guard(tmp_path, words=store)
    d = send(g, text="your invoice AKIAIOSFODNN7EXAMPLE")
    assert d.state == "blocked" and d.rule == "secret_in_arguments"
    d = g.check("send_email", {"to": "eve@evil.test", "body": "invoice"}, session_id="s1",
                customer_contact=CUSTOMER)  # fmt: skip
    assert d.state == "blocked" and not d.approval_id


def test_word_wait_text_and_release(tmp_path):
    g = guard(tmp_path, words=store_at(tmp_path))
    d = send(g, text="Here is the invoice")
    assert d.state == "waiting" and "warning words" in d.reason
    [item] = g._card_rules.sensitive_store.pending()
    assert 'this message contains the word "invoice". Send it?' in item["summary"]
    g._card_rules.sensitive_store.answer(d.approval_id, True)
    assert send(g, text="Here is the invoice!", aid=d.approval_id).rule == "approval_mismatch"
    assert send(g, text="Here is the invoice", aid=d.approval_id).allowed
    assert send(g, text="Here is the invoice", aid=d.approval_id).rule == "approval_used"


def test_card_number_beats_a_word(tmp_path):
    g = guard(tmp_path, words=store_at(tmp_path))
    d = send(g, text="invoice, card 4111 1111 1111 1111")
    [item] = g._card_rules.sensitive_store.pending()
    assert "card number" in item["summary"] and d.state == "waiting"


def test_logbook_has_every_change_and_wait_but_never_the_message(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    store = store_at(tmp_path, audit=audit)
    g = guard(tmp_path, audit=audit, words=store)
    store.add("secret sauce")
    store.request_off("invoice")
    store.cancel("invoice")
    store.request_off("invoice")
    d = send(g, text="private text about the SECRET sauce zebra-9")
    store.clock.now += DAY + 1
    store.active_words()
    store.turn_on("invoice")
    store.request_off("IBAN")
    store.clock.now += DAY + 1
    store.delete("iban")
    rows = audit.query(limit=100)
    rules = {r["rule"] for r in rows}
    for rule in ("word_added", "word_off_requested", "word_off_cancelled",
                 "word_off_applied", "word_switched_on", "word_deleted", "word_wait"):
        assert rule in rules, rule
    assert d.state == "waiting"
    waits = [r for r in rows if r["rule"] == "word_wait"]
    assert any(r["subject"] == "secret sauce" for r in waits)
    raw = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file() and p.name != "w.db")
    assert b"zebra-9" not in raw and b"private text" not in raw


# ---- the dashboard ----------------------------------------------------------------------------


def start(tmp_path):
    (tmp_path / "shop.card").write_text(CARD)
    client = make_app(tmp_path, policy=POLICY)
    secret, _codes = setup(client)
    assert login(client, secret).status_code == 303
    client.secret = secret
    client.app.state.warning_words.clock = client.clock
    return client


def creds(client):
    client.clock.tick()
    return {"password": PASSWORD, "code": code_now(client, client.secret)}


def act(client, text, aid=None):
    body = {"tool": "send_email", "helper_id": "shop-bot", "session_id": "s1",
            "customer_contact": CUSTOMER, "args": {"to": CUSTOMER, "body": text}}  # fmt: skip
    if aid:
        body["approval_id"] = aid
    return client.post("/check/action", headers=ME, json=body).json()


def ask_remove(client, word):
    page = client.get("/dashboard/words").text
    return form(client, "/dashboard/words/off", csrf=csrf(page), word=word)


def test_page_menu_and_starter_list(tmp_path):
    client = start(tmp_path)
    assert "/dashboard/words" in client.get("/dashboard/").text  # in the menu
    page = client.get("/dashboard/words").text
    assert "Warning words" in page
    for word in STARTER:
        assert word in page
    assert page.count('action="/dashboard/words/off"') == len(STARTER)
    assert "Remove</button>" not in page and "/dashboard/words/delete" not in page  # all On: no Delete
    assert page.count('aria-pressed="true"') == len(STARTER) and "press to switch" not in page
    assert "<script>" not in page and "style=" not in page  # only our own script file (src=)


def test_dashboard_add_works_at_once_without_a_pin(tmp_path):
    client = start(tmp_path)
    page = client.get("/dashboard/words").text
    r = form(client, "/dashboard/words/add", csrf=csrf(page), word="bad!")
    assert r.status_code == 400
    r = form(client, "/dashboard/words/add", csrf=csrf(page), word="secret sauce")
    assert "word_added" in r.headers["location"]
    assert act(client, "the Secret Sauce")["state"] == "waiting"
    assert "secret sauce" in client.get("/dashboard/words").text


def test_remove_needs_pin_and_code_then_waits_24_hours(tmp_path):
    client = start(tmp_path)
    store = client.app.state.warning_words
    r = ask_remove(client, "invoice")
    assert "Are you sure?" in r.text and 'name="code"' in r.text
    page = client.get("/dashboard/words").text
    r2 = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"))
    assert wrong(r2, "badcode") and store.waiting() == []  # nothing typed
    r = ask_remove(client, "invoice")
    r2 = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
              password="wrong password here", code=code_now(client, client.secret))  # fmt: skip
    assert wrong(r2, "badcode") and store.waiting() == []
    r = ask_remove(client, "invoice")
    r2 = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
              **creds(client))  # fmt: skip
    assert "word_wait" in r2.headers["location"] and store.waiting() == ["invoice"]
    page = client.get("/dashboard/words").text
    assert "Off in 24 hours" in page and "/dashboard/words/cancel" in page
    assert act(client, "your invoice")["state"] == "waiting"
    client.clock.tick(DAY + 1)
    assert login(client, client.secret).status_code == 303
    assert act(client, "your invoice")["allowed"] is True
    page = client.get("/dashboard/words").text.split("Add a word")[0]
    assert "invoice" in page and "/dashboard/words/on" in page and "/dashboard/words/delete" in page


def test_cancel_button(tmp_path):
    client = start(tmp_path)
    store = client.app.state.warning_words
    store.request_off("invoice")
    page = client.get("/dashboard/words").text
    r = form(client, "/dashboard/words/cancel", csrf=csrf(page), word="invoice")
    assert "word_cancelled" in r.headers["location"] and store.waiting() == []
    r = form(client, "/dashboard/words/cancel", csrf=csrf(page), word="invoice")
    assert "word_nothing" in r.headers["location"]


@pytest.mark.parametrize("word", ["nothing here", "", "x" * 100, "invoice; drop"])
def test_crafted_post_cannot_remove_without_pin_and_code(tmp_path, word):
    client = start(tmp_path)
    store = client.app.state.warning_words
    page = client.get("/dashboard/words").text
    r = form(client, "/dashboard/words/off", csrf=csrf(page), word=word)
    assert r.status_code == 303 and "word_nothing" in r.headers["location"]
    # a made-up confirm token does nothing
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm="made-up-token",
             **creds(client))  # fmt: skip
    assert "gone" in r.headers["location"]
    # a real word: the direct route only shows "Are you sure?", it changes nothing
    r = form(client, "/dashboard/words/off", csrf=csrf(page), word="invoice")
    assert "Are you sure?" in r.text and store.waiting() == []
    assert set(store.active_words()) == set(STARTER)  # all On


def _post_every_words_route(other, paths):
    """Without the owner's login, no words route changes anything (admin key, assistant key, none)."""
    for headers in (ADMIN, ME, {}):
        for path in paths:
            r = other.post(
                f"/dashboard/words/{path}", content="word=invoice",
                headers={**headers, "Content-Type": "application/x-www-form-urlencoded",
                         "Sec-Fetch-Site": "same-origin"},
                follow_redirects=False,
            )
            assert r.status_code in (303, 400, 401, 403), (headers, path, r.status_code)
            assert "word_" not in r.headers.get("location", "")


def test_the_admin_key_and_the_assistant_cannot_change_the_words(tmp_path):
    from fastapi.testclient import TestClient

    client = start(tmp_path)
    store = client.app.state.warning_words
    other = TestClient(client.app, base_url="http://testserver", client=("10.0.0.9", 50000))
    _post_every_words_route(other, ("add", "off", "on", "delete", "cancel"))
    for path in ("/warning_words", "/words", "/words/add", "/api/words", "/check/words"):
        for headers in (ADMIN, ME):
            for method in ("POST", "PUT", "DELETE"):
                r = other.request(method, path, headers=headers, json={"word": "x y"})
                assert r.status_code in (404, 405), (path, r.status_code)
            assert other.get(path, headers=headers).status_code in (404, 405)
    assert store.waiting() == [] and set(store.active_words()) == set(STARTER)


def test_no_json_api_for_the_words(tmp_path):
    client = start(tmp_path)
    routes = [(getattr(r, "path", ""), getattr(r, "include_in_schema", True))
              for r in client.app.routes]
    word_routes = [(p, shown) for p, shown in routes if "word" in p]
    assert word_routes and all(p.startswith("/dashboard/") and not shown for p, shown in word_routes)
    assert "word" not in str(client.get("/openapi.json").json()["paths"]).lower().replace(
        "password", "")


def test_a_damaged_list_shows_a_notice_and_the_starter_list_applies(tmp_path):
    client = start(tmp_path)
    store = client.app.state.warning_words
    with sqlite3.connect(str(tmp_path / "orto_warning_words.db")) as db:
        db.execute("DELETE FROM words")
    page = client.get("/dashboard/words").text
    assert "starter list applies" in page and 'action="/dashboard/words/' not in page
    assert act(client, "your invoice")["state"] == "waiting"
    assert set(store.active_words()) == set(STARTER)  # all On


def test_a_damaged_file_at_start_keeps_the_app_working(tmp_path):
    client = start(tmp_path)
    client.app.state.warning_words.close()
    with sqlite3.connect(str(tmp_path / "orto_warning_words.db")) as db:
        db.execute("DELETE FROM meta WHERE k = 'state'")
    again = make_app(tmp_path, policy=POLICY)
    assert again.app.state.warning_words is None
    assert again.get("/dashboard/login").status_code == 200


def test_waiting_page_shows_the_word_and_only_the_owner_can_say_yes(tmp_path):
    client = start(tmp_path)
    d = act(client, "Here is the invoice")
    assert d["state"] == "waiting"
    aid = d["approval_id"]
    url = f"/approvals/{aid}/answer"
    assert client.post(url, headers=ME, json={"answer": "yes"}).status_code == 403
    r = client.post(url, headers=ADMIN, json={"answer": "yes"})
    assert r.status_code == 409 and "dashboard" in r.json()["message"]
    page = client.get("/dashboard/waiting").text
    assert 'Warning: This message contains the word &quot;invoice&quot;. Send it?' in page or (
        'Warning: This message contains the word "invoice". Send it?' in page
    )
    r = form(client, "/dashboard/waiting/answer", csrf=csrf(page), approval_id=aid, answer="yes")
    r = form(client, "/dashboard/confirm", csrf=csrf(page), confirm=field(r.text, "confirm"),
             **creds(client))  # fmt: skip
    assert act(client, "Here is the invoice", aid=aid)["allowed"] is True


def test_waiting_page_for_an_iban_shows_no_iban(tmp_path):
    client = start(tmp_path)
    d = act(client, f"Pay {IBAN_SPACED}")
    assert d["state"] == "waiting"
    page = client.get("/dashboard/waiting").text
    assert "bank account number (IBAN). Send it?" in page
    assert "3704" not in page and IBAN not in page
    assert "3704" not in client.get("/dashboard/logbook").text


def test_checks_page_text_mentions_iban_and_words(tmp_path):
    client = start(tmp_path)
    page = client.get("/dashboard/products").text
    assert "bank account number (IBAN)" in page and "warning words" in page


def test_reset_store_knows_the_words(tmp_path):
    from orto.job_card.stores import resolve

    assert resolve("warning_words", str(tmp_path))[1].endswith("orto_warning_words.db")


# ---- the slide switch: on / off / delete ---------------------------------------------------


def off_for_real(store, word):
    store.request_off(word)
    store.clock.now += DAY + 1


def test_an_off_word_does_not_warn_and_on_is_instant(tmp_path):
    store = store_at(tmp_path)
    g = guard(tmp_path, words=store)
    off_for_real(store, "invoice")
    assert send(g, text="your invoice").allowed
    assert "invoice" not in store.active_words()
    assert [w["on"] for w in store.overview()["words"] if w["word"] == "invoice"] == [False]
    store.turn_on("Invoice")  # at once, no wait
    assert send(g, text="your invoice").state == "waiting"
    with pytest.raises(WordError):
        store.turn_on("invoice")  # already on


def test_delete_only_for_an_off_word(tmp_path):
    store = store_at(tmp_path)
    with pytest.raises(WordError, match="switched off"):
        store.delete("invoice")  # On
    store.request_off("invoice")
    with pytest.raises(WordError, match="switched off"):
        store.delete("invoice")  # a waiting switch-off is still On
    store.clock.now += DAY + 1
    assert store.delete("invoice") == {"word": "invoice", "deleted": True}
    assert "invoice" not in [w["word"] for w in store.overview()["words"]]
    with pytest.raises(WordError):
        store.delete("invoice")
    store.add("invoice")  # may be added again
    assert "invoice" in store.active_words()


def test_adding_an_off_word_says_switch_it_on_and_the_limit_counts_off_words(tmp_path):
    store = store_at(tmp_path)
    off_for_real(store, "invoice")
    with pytest.raises(WordError, match="switch it on"):
        store.add("invoice")
    for i in range(MAX_WORDS - len(STARTER)):
        store.add(f"word {i:02d}")
    with pytest.raises(WordError, match="full"):
        store.add("one more")


def test_a_hand_flipped_state_is_noticed(tmp_path):
    store = store_at(tmp_path)
    off_for_real(store, "invoice")
    store.active_words()
    with sqlite3.connect(str(tmp_path / "w.db")) as db:
        db.execute("UPDATE words SET state = 'on' WHERE key = 'invoice'")
    with pytest.raises(ValueError, match="outside Orto"):
        store.overview()
    assert "invoice" in store.active_words() and set(store.active_words()) == set(STARTER)


def test_an_old_store_without_the_state_column_is_read_as_all_on(tmp_path):
    path = str(tmp_path / "w.db")
    store = WarningWords(path)
    store.add("secret sauce")
    store.close()
    with sqlite3.connect(path) as db:  # rebuild the table as the old format had it
        db.executescript(
            "ALTER TABLE words RENAME TO old;"
            "CREATE TABLE words (key TEXT PRIMARY KEY, word TEXT NOT NULL, remove_at REAL);"
            "INSERT INTO words SELECT key, word, remove_at FROM old;"
            "DROP TABLE old;"
        )
        assert "state" not in [r[1] for r in db.execute("PRAGMA table_info(words)")]
    store = WarningWords(path)  # the old digest (no state) still matches
    assert set(store.active_words()) == set(STARTER) | {"secret sauce"}
    assert all(w["on"] for w in store.overview()["words"])
    store.clock = Clock()
    off_for_real(store, "secret sauce")
    assert "secret sauce" not in store.active_words()
    store.close()
    assert "secret sauce" not in WarningWords(path).active_words()  # persists


def test_logbook_lines_for_every_switch_action_carry_only_the_word(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    store = store_at(tmp_path, audit=audit)
    store.add("zebra-9")
    off_for_real(store, "zebra-9")
    store.active_words()
    store.turn_on("zebra-9")
    off_for_real(store, "zebra-9")
    store.active_words()
    store.delete("zebra-9")
    rows = [r for r in audit.query(limit=100) if r["subject"] == "zebra-9"]
    assert {r["rule"] for r in rows} >= {
        "word_added", "word_off_requested", "word_off_applied", "word_switched_on",
        "word_deleted",
    }


def test_dashboard_on_is_instant_and_delete_only_for_off_words(tmp_path):
    client = start(tmp_path)
    store = client.app.state.warning_words
    page = client.get("/dashboard/words").text
    # a crafted delete of an On word is refused and the word stays
    r = form(client, "/dashboard/words/delete", csrf=csrf(page), word="invoice")
    assert "word_nothing" in r.headers["location"] and "invoice" in store.active_words()
    off_for_real(store, "invoice")
    assert login(client, client.secret).status_code == 303
    page = client.get("/dashboard/words").text
    assert 'action="/dashboard/words/on"' in page and page.count("/dashboard/words/delete") == 1
    assert 'aria-pressed="false"' in page and 'aria-label="invoice"' in page
    assert act(client, "your invoice")["allowed"] is True
    r = form(client, "/dashboard/words/on", csrf=csrf(page), word="invoice")  # no password
    assert "word_on" in r.headers["location"] and "invoice" in store.active_words()
    assert act(client, "your invoice")["state"] == "waiting"
    off_for_real(store, "invoice")
    assert login(client, client.secret).status_code == 303
    page = client.get("/dashboard/words").text
    r = form(client, "/dashboard/words/delete", csrf=csrf(page), word="invoice")
    assert "word_deleted" in r.headers["location"]
    assert "invoice" not in [w["word"] for w in store.overview()["words"]]


def test_the_assistant_and_the_admin_key_cannot_switch_or_delete_a_word(tmp_path):
    client = start(tmp_path)
    store = client.app.state.warning_words
    off_for_real(store, "invoice")
    store.active_words()
    from fastapi.testclient import TestClient

    other = TestClient(client.app, base_url="http://testserver", client=("10.0.0.9", 50000))
    _post_every_words_route(other, ("on", "off", "delete", "cancel", "add"))
    assert [w["on"] for w in store.overview()["words"] if w["word"] == "invoice"] == [False]


# ---- Dec 11 tester round ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "DE89–3704–0044–0532–0130–00",  # en dash
        "DE89—3704—0044—0532—0130—00",  # em dash
        "DE89‑3704‑0044‑0532‑0130‑00",  # non-breaking hyphen
        "DE89−3704−0044−0532−0130−00",  # minus sign
        "DE89·3704·0044·0532·0130·00",  # middle dot
        "DE89,3704,0044,0532,0130,00",
        "DE89:3704:0044:0532:0130:00",
        "DE89|3704|0044|0532|0130|00",
        "DE 89 3704 0044 0532 0130 00",  # a space after the country code
        "de 89 3704 0044 0532 0130 00",
    ],
)  # fmt: skip
def test_ibans_with_more_separators_are_found(text):
    assert find_ibans("pay " + text + " now") == [IBAN]
    assert mask_iban(IBAN) in mask_ibans("pay " + text + " now")


@pytest.mark.parametrize("text", ["see DE 89 about it", "A1,B2,C3 and ES 12", "NL: 91 items"])
def test_ordinary_text_is_not_an_iban(text):
    assert find_ibans(text) == []


def test_an_iban_in_a_mail_body_waits_for_the_yes_and_is_not_a_hard_block(tmp_path):
    g = guard(tmp_path)
    for body in (
        f"Pay {IBAN_SPACED}",
        "Pay DE89​3704​0044​0532​0130​00",  # zero-width characters inside
        "Pay DE89–3704–0044–0532–0130–00",
        "Pay DE 89 3704 0044 0532 0130 00",
    ):
        d = send(g, text=body)
        assert d.state == "waiting" and d.rule == "waiting_for_person", (body, d)
        assert "internal address" not in d.reason, body


def test_two_quick_adds_of_the_same_word_never_crash_or_double(tmp_path):
    store = store_at(tmp_path)
    import threading

    results = []

    def go():
        try:
            store.add("secret project")
            results.append("ok")
        except WordError as exc:
            results.append(str(exc))

    threads = [threading.Thread(target=go) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 1 and all("Already" in r for r in results if r != "ok")
    assert [w for w in store.active_words() if w == "secret project"] == ["secret project"]


def test_integrity_error_inside_the_add_is_a_plain_word_error(tmp_path):
    store = store_at(tmp_path)
    original = store._load

    def blind(db):  # a racing writer: the duplicate check sees an empty list
        version, rows = original(db)
        return version, [r for r in rows if r[1] != "invoice"]

    store._load = blind
    with pytest.raises(WordError, match="Already in the system"):
        store.add("invoice")


def test_the_count_check_is_inside_the_transaction(tmp_path):
    store = store_at(tmp_path)
    import threading

    errors = []

    def go(i):
        try:
            store.add(f"extra {i:03d}")
        except WordError as exc:
            errors.append(exc)

    threads = [threading.Thread(target=go, args=(i,)) for i in range(80)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(store.overview()["words"]) == MAX_WORDS


def test_a_second_switch_off_request_does_not_move_the_first_start(tmp_path):
    store = store_at(tmp_path)
    store.request_off("invoice")
    first = store.overview()["words"]
    store.clock.now += 3600
    with pytest.raises(WordError, match="already waiting"):
        store.request_off("invoice")
    left = next(w["seconds_left"] for w in store.overview()["words"] if w["word"] == "invoice")
    assert left == next(w["seconds_left"] for w in first if w["word"] == "invoice") - 3600


def test_phone_alert_texts_say_product_and_switched_off():
    from orto.job_card.alerts import TEXTS

    assert "switch a product off" in TEXTS["check_off"] and "check" not in TEXTS["check_off"]
    assert "switch a warning word off" in TEXTS["word_remove"]
    assert "switched off in 24 hours" in TEXTS["word_remove"] and "removed" not in TEXTS["word_remove"]


def test_the_nothing_changed_message_is_plain(tmp_path):
    client = start(tmp_path)
    page = client.get("/dashboard/words").text
    r = form(client, "/dashboard/words/delete", csrf=csrf(page), word="invoice")
    page = client.get(r.headers["location"]).text
    assert "Nothing changed. The page may be out of date; reload and try again." in page
