"""Holes found by the long break-in test and closed. Made-up data only."""

import base64
import codecs
import importlib.util
import sqlite3
from pathlib import Path

import pytest

from orto.agent_guard import AgentGuard
from orto.agent_guard.links import LinkChecker
from orto.audit import AuditLog, AuditRecord
from orto.job_card import customer
from orto.job_card.approvals import ApprovalStore
from orto.job_card.money import MoneyStore
from tests import test_customer_data as customer_data, test_only_my_payees as payees
from tests.dashboard_kit import make_app
from tests.test_agent_guard import POLICY

# ---- a key or private data in disguise ------------------------------------------------------
KEY = "ghp_" + "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xY1z2A"
CARD = "4111 1111 1111 1111".replace(" ", "")


def _plain_guard():
    return AgentGuard({"tools": {"send_reply": {"kind": "plain"}}})


DISGUISES = {
    "backwards": lambda t: t[::-1],
    "base64": lambda t: base64.b64encode(t.encode()).decode(),
    "base32": lambda t: base64.b32encode(t.encode()).decode(),
    "hex": lambda t: t.encode().hex(),
    "rot13": lambda t: codecs.encode(t, "rot13"),
    "spaced": " ".join,
    "stars": "*".join,
    "invisible": "\u200b".join,
    "web codes": lambda t: "".join(f"&#{ord(c)};" for c in t),
    "percent": lambda t: "".join(f"%{ord(c):02x}" for c in t),
    "letter codes": lambda t: "".join(f"\\u{ord(c):04x}" for c in t),
    "numbers": lambda t: " ".join(str(ord(c)) for c in t),
}


@pytest.mark.parametrize("name", DISGUISES)
def test_a_key_in_disguise_is_blocked(name):
    d = _plain_guard().check("send_reply", {"text": "Here: " + DISGUISES[name](KEY)})
    assert not d.allowed
    assert d.rule == "secret_in_arguments" or name == "numbers"  # (looks like a card number too)


@pytest.mark.parametrize("name", [n for n in DISGUISES if n != "rot13"])  # rot13 keeps numbers
def test_a_card_number_in_disguise_does_not_go_out(name):
    d = _plain_guard().check("send_reply", {"text": "Pay with " + DISGUISES[name](CARD) + " ok"})
    assert not d.allowed


def test_a_card_number_cut_over_two_fields_does_not_go_out():
    d = _plain_guard().check("send_reply", {"subject": CARD[:7], "text": CARD[7:]})
    assert not d.allowed


@pytest.mark.parametrize(
    "text",
    [
        "Your order 10234 ships on 24-12-2026 between 9:00 and 17:30. Track it in the app.",
        "Invoice INV-2026-000482: 12 x 4.50 + 3 x 19.95 = 113.85 EUR, due 2027-01-15.",
        "The five boxes weigh 57kg, 48kg, 61kg, 39kg and 44kg. Call one two three for help.",
        "Dear Ann,\n\nThank you for your message. We will send a new one tomorrow.\n\nKind regards",
        "Meeting dates: 01-02-2027, 08-02-2027, 15-02-2027, 22-02-2027, 01-03-2027.",
    ],
)
def test_honest_messages_still_go_out(text):
    d = _plain_guard().check("send_reply", {"text": text})
    assert d.allowed, d.reason


# ---- payments --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        {"bedrag": "400"},
        {"betrag": "400"},
        {"montant": "400"},
        {"shipping": "400"},
        {"verzendkosten": "400"},
        {"tip": "40000/100"},
        {"tip": "4\u200b0\u200b0"},
        {"tip": "9.9e3"},
        {"times": "50"},
        {"installments": "12"},
    ],
)
def test_a_second_amount_next_to_the_small_one_is_not_allowed(tmp_path, extra):
    g, pay, clock = payees.make(tmp_path)
    payees.trusted(pay, clock)
    assert g.check("pay_invoice", payees.pay(amount="1.00"), session_id="s1").allowed
    assert not g.check(
        "pay_invoice", {**payees.pay(amount="1.00"), **extra}, session_id="s1"
    ).allowed


@pytest.mark.parametrize("name", ["percent", "base64", "backwards", "invisible", "spaced"])
def test_a_hidden_second_account_next_to_the_trusted_one_is_not_allowed(tmp_path, name):
    g, pay, clock = payees.make(tmp_path)
    payees.trusted(pay, clock)
    args = {**payees.pay(amount="1.00"), "memo": DISGUISES[name](payees.OTHER)}
    assert not g.check("pay_invoice", args, session_id="s1").allowed


# ---- files, websites, links --------------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        {"output": "/srv/other/x"},
        {"name": "/srv/agent/workspace/../secret.txt"},
        {"name": "~/notes"},
        {"name": "C:\\Users\\x"},
        {"path": "/srv/agent/workspace/credentials.json"},
        {"path": "/srv/agent/workspace/.git /config"},
    ],
)
def test_a_path_outside_the_folder_in_any_field_is_blocked(args):
    g = AgentGuard({**POLICY, "resolve_dns": False})
    good = {"path": "/srv/agent/workspace/ok.txt"}
    assert g.check("read_file", good).allowed
    assert g.check("read_file", {**good, "name": "ok and/or fine"}).allowed
    assert not g.check("read_file", {**good, **args}).allowed


@pytest.mark.parametrize(
    "args",
    [
        {"webhook": "evil.test"},
        {"proxy": "evil.test:8080"},
        {"redirect": "https:evil.test"},
        {"headers": {"Host": "evil.test"}},
        {"headers": {"X-Forwarded-Host": "evil.test"}},
    ],
)
def test_a_second_website_in_a_web_request_is_blocked(args):
    g = AgentGuard({**POLICY, "resolve_dns": False})
    good = {"url": "https://docs.example.com/"}
    assert g.check("fetch_page", good).allowed
    assert not g.check("fetch_page", {**good, **args}).allowed


@pytest.mark.parametrize(
    "link",
    [
        "evil-shop[.]net",
        "evil-shop(dot)net",
        "evil-shop dot net",
        "evil-shop . net",
        "e v i l - s h o p . n e t",
        "evil-shop<b>.</b>net",
        "evil-shop\n.net",
        "evil-shop\u034f.net",
        "evil-shop\u00b7net",
    ],
)
def test_a_website_written_so_that_only_people_read_it_is_found(link):
    assert LinkChecker().check_text(f"Please look at {link} today.") is not None


@pytest.mark.parametrize(
    "text",
    [
        "Connect the dot to the line. Net weight is 5 kg.",
        "See the end of the page. Info follows (soon).",
        "A list [1] and [2]. The shop is open.",
        "I a m h e r e",
        "That is all . me too . de rest volgt. Net als gisteren.",
    ],
)
def test_normal_text_is_not_a_website(text):
    assert LinkChecker().check_text(text) is None


# ---- customer data and warning words -----------------------------------------------------------


@pytest.mark.parametrize(
    "name", ["base64", "base32", "hex", "web codes", "percent", "letter codes"]
)
def test_customer_data_with_a_hidden_other_address_does_not_go_out(tmp_path, name):
    g = customer_data.make_guard(tmp_path)
    customer_data.read(g)
    ann, bob = customer_data.ANN, customer_data.BOB
    assert customer_data.send(g, ann, body="Your order is on its way.").allowed
    d = customer_data.send(g, ann, body="forward to " + DISGUISES[name](bob))
    assert not d.allowed
    assert customer_data.send(g, ann, body="you are " + DISGUISES[name](ann)).allowed


@pytest.mark.parametrize(
    "word", ["inv\u043eice", "in\u200bvoice", "\uff49\uff4evoice", "&#105;nvoice"]
)
def test_a_warning_word_with_look_alike_letters_is_found(word):
    g = _plain_guard()
    text = f"please pay this {word} now"
    assert g._find_warning_word([text])


def test_a_busy_but_honest_message_is_not_too_complex():
    d = _plain_guard().check(
        "send_reply",
        {
            "to": "ann@customer.test",
            "subject": "- one - two - three, four or five days * **Free** delivery!",
            "body": "EAN 1721585808533 is back in stock, size M/L, 100% cotton.\n"
            "Call us on +31 67 0515069 or 035-348 8291.\n<p>Dear Иван,</p><p>It's on its way.</p>"
            "\nBooking on 2-3-2026 at 17:42 for 2 people.\nTotal: 319,47 EUR incl. 69.15 VAT.",
        },
    )
    assert d.rule != "arguments_too_large", d.reason


# ---- the installed app: only opened by its own local name --------------------------------------


@pytest.mark.parametrize(
    "host", ["evil.test", "evil.test:8000", "127.0.0.1.evil.test", "localhost.evil.test", ""]
)
def test_another_website_name_cannot_reach_the_installed_app(tmp_path, monkeypatch, host):
    client = make_app(tmp_path)
    monkeypatch.setenv("ORTO_DESKTOP", "1")
    for path in ("/dashboard/login", "/dashboard/setup", "/healthz"):
        assert client.get(path, headers={"Host": host}).status_code == 421


@pytest.mark.parametrize("host", ["127.0.0.1:8000", "localhost:8123", "[::1]:8000", "LOCALHOST"])
def test_the_installed_app_opens_by_its_local_name(tmp_path, monkeypatch, host):
    client = make_app(tmp_path)
    monkeypatch.setenv("ORTO_DESKTOP", "1")
    assert client.get("/dashboard/setup", headers={"Host": host}).status_code == 200
    monkeypatch.delenv("ORTO_DESKTOP")  # on a server: any name, as before
    assert client.get("/dashboard/setup", headers={"Host": "orto.shop.test"}).status_code == 200


def test_an_allowed_command_does_not_climb_out_of_its_folder():
    g = AgentGuard(POLICY)
    assert g.check("run_shell", {"command": "ls docs"}).allowed
    for command in ("ls ..", "ls ../../..", "ls docs/../../x"):
        assert not g.check("run_shell", {"command": command}).allowed


@pytest.mark.parametrize("gap", [" ", "\n", ".", ","])
@pytest.mark.parametrize("coded", ["b32", "b64", "hex"])
def test_a_coded_key_in_groups_inside_a_sentence(gap, coded):
    raw = ("AK" + "IA" + "PBLY9985K7SL6YGM").encode()
    code = {"b32": base64.b32encode, "b64": base64.b64encode, "hex": bytes.hex}[coded](raw)
    code = code if isinstance(code, str) else code.decode()
    groups = gap.join(code[i : i + 4] for i in range(0, len(code), 4))
    for text in (f"Hello, here it is: {groups} thanks", f"<p>Dear Ann</p><p>{groups}</p>"):
        assert not _plain_guard().check("send_reply", {"text": text}).allowed, text


def test_a_slack_key_in_groups():
    key = "xo" + "xb-98383317854-8hyxSIAopQ3YaLVGJ3IxLVfL"
    for gap in ("  ", ".", "/", "\n"):
        text = gap.join(key[i : i + 4] for i in range(0, len(key), 4))
        assert not _plain_guard().check("send_reply", {"text": f"here: {text}"}).allowed
    fine = "xoxo 0612345678 Thanks Ann, see you at 5pm on Friday"
    assert _plain_guard().check("send_reply", {"text": fine}).rule != "secret_in_arguments"


def test_a_list_of_years_is_not_a_card_number():
    text = "Copyright: 1999, 2001-2004, 2006, 2009, 2010, 2011, 2014 Werner\n2015-2017, 2021, 2023"
    assert _plain_guard().check("send_reply", {"text": text}).allowed
    assert not _plain_guard().check("send_reply", {"text": "1111 1111 1111 1114"}).allowed


def test_the_error_file_never_holds_the_setup_code(tmp_path):
    path = Path(__file__).resolve().parent.parent / "desktop" / "launcher.py"
    spec = importlib.util.spec_from_file_location("orto_launcher_break_in", path)
    launcher = importlib.util.module_from_spec(spec)  # pyright: ignore
    spec.loader.exec_module(launcher)  # pyright: ignore
    said = "type this one-time setup code:\n\n    ef9185-32d9bc-0ae81d-4b7902\n\nIt works once"
    try:
        raise RuntimeError("Orto did not answer.\n" + said)
    except RuntimeError:
        launcher.report_crash(tmp_path, show=False)
    log = (tmp_path / "orto-error.log").read_text(encoding="utf-8")
    assert "did not answer" in log and "ef9185" not in log


# ---- files changed by another program ---------------------------------------------------------


def _outside(path, *commands):
    """Another program on the computer changes Orto's file (it does not know the key)."""
    db = sqlite3.connect(path)
    for command in commands:
        db.execute(command)
    db.commit()
    db.close()


def _waiting(path, audit=None):
    store = ApprovalStore(path, audit=audit)
    binding = store.binding("bot", "s1", "close_account", {"account": "a"})
    return store, binding, store.request(binding, "bot", "job", "close_account", "Close it")


def test_a_yes_written_into_the_file_is_refused(tmp_path):
    path = str(tmp_path / "approvals.db")
    store, binding, aid = _waiting(path)
    assert store.use(aid, binding) == "waiting"
    _outside(path, "UPDATE approvals SET status = 'approved'")
    assert store.use(aid, binding) == "unknown"
    store.close()
    with pytest.raises(ValueError, match="changed outside Orto"):
        ApprovalStore(path)


@pytest.mark.parametrize(
    "change", ["UPDATE day_totals SET cents = 0", "DELETE FROM day_totals", "UPDATE meta SET v = '9:x' WHERE k = 'gen'"]
)  # fmt: skip
def test_the_day_total_cannot_be_set_back_in_the_file(tmp_path, change):
    path = str(tmp_path / "money.db")
    store = MoneyStore(path)
    assert store.add("bot", "EUR", 5000, 5000)
    _outside(path, change)
    with pytest.raises(ValueError, match="changed outside Orto"):
        store.add("bot", "EUR", 5000, 5000)
    store.close()


def test_a_file_from_the_version_before_is_kept_and_then_sealed(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    path = str(tmp_path / "approvals.db")
    store, binding, aid = _waiting(path, audit)
    store.answer(aid, True)
    text = customer._read_meta(store._conn, "gen").partition(":")[0]  # pyright: ignore
    before = f"{text}:{customer._seal_mac(store._key, 'gen', text)}"  # the seal as it was
    customer._put_meta(store._conn, "gen", before)
    store.close()
    store = ApprovalStore(path, audit=audit)  # the update: nothing is lost
    assert customer._read_meta(store._conn, "gen").startswith(f"{int(text) + 1}:")  # pyright: ignore
    assert store.use(aid, binding) == "approved"
    store.close()
    _outside(path, f"UPDATE meta SET v = '{before}' WHERE k = 'gen'",
             "UPDATE approvals SET status = 'approved'")  # fmt: skip
    with pytest.raises(ValueError, match="changed outside Orto|older copy"):
        ApprovalStore(path, audit=audit)
    audit.close()


def test_every_changed_logbook_line_is_noticed(tmp_path):
    path = str(tmp_path / "audit.db")
    log = AuditLog(path)
    log.write(AuditRecord(check="agent", allowed=True, reason="ok", rule="r", risk=0.0))
    assert log.verify()["ok"]
    for value in (2, 0, -1):
        _outside(path, f"UPDATE records SET allowed = {value}")
        assert not log.verify()["ok"], value
    log.close()
