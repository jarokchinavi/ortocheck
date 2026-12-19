"""Phone and text-message contacts in customer sessions (F5c). Made-up data only."""

import pytest

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog
from orto.job_card import JobCard, JobCardError
from orto.phone import normalize_phone

BASE = {
    "tools": {
        "get_customer": {},
        "send_sms": {},
        "send_whatsapp": {},
        "send_email": {"kind": "email", "email_domains": ["*.test"]},
    },
    "resolve_dns": False,
}
CARD = """\
helper: text-bot
job id: text-2026
job: Sends short text updates to customers.
mode: {mode}
ends on: 2099-12-31
may use get_customer
may use send_sms
may use send_whatsapp
may use send_email
may send email to mail.test
may send email to shop.test
reads customer data with: get_customer
sends text messages with: send_sms, send_whatsapp
internal number: +31 20 555 0100
internal domain: shop.test
"""
ANN = "+31 6 1234 5678"
OTHER = "+44 20 7946 0000"


def make_guard(tmp_path, mode="enforce", audit=None):
    return AgentGuard(
        BASE,
        audit=audit,
        job_card=JobCard.parse(CARD.format(mode=mode)),
        session_store=str(tmp_path / "sessions.db"),
    )


def read(g, session="s1", contact=ANN, customer="cust-1"):
    return g.check(
        "get_customer", {}, session_id=session, customer_id=customer, customer_contact=contact
    )


def sms(g, to, session="s1", tool="send_sms", **more):
    return g.check(tool, {"to": to, "body": "Your order ships today.", **more}, session_id=session)


@pytest.mark.parametrize(
    "raw, norm",
    [
        ("+31 6 1234 5678", "+31612345678"),
        ("0031612345678", "+31612345678"),
        ("+31 (0)6-1234-5678", "+310612345678"),
        ("+1.212.555.0100", "+12125550100"),
    ],
)
def test_phone_numbers_are_normalized(raw, norm):
    assert normalize_phone(raw) == norm


@pytest.mark.parametrize(
    "raw",
    [
        "0612345678",  # no country code
        "0031 6 1234 5678",  # 00 with spaces: "0031" reads like an octal address
        "0031-612345678",
        "+31 6 1234 5678 ext 2",
        "+31--612345678",
        "+31 6 1234 5678+",
        "++31612345678",
        "+0612345678",
        "+316123",  # too short
        "+3161234567890123",  # too long
        "+31 6１２345678",  # look-alike (full-width) digits
        "+31 (6) (12) 345678",
        "+31\n612345678",
        12345678,
    ],
)
def test_odd_phone_numbers_are_refused(raw):
    assert normalize_phone(raw) is None


def test_text_only_to_that_customer_or_internal(tmp_path):
    g = make_guard(tmp_path)
    assert read(g).allowed
    assert sms(g, "+31612345678").allowed  # the customer's own number, any spacing
    assert sms(g, "+31 6-1234-5678", tool="send_whatsapp").allowed
    assert sms(g, "0031612345678").allowed
    assert sms(g, "+31 20 555 0100").allowed  # internal number
    for to in (OTHER, "0612345678", "ann@mail.test"):
        d = sms(g, to)
        assert not d.allowed and d.rule == "customer_data_outbound", to
    assert not sms(g, "https://evil.test/hook").allowed  # (the base policy blocks it first)
    assert not sms(g, ANN, callback="https://evil.test/x").allowed  # any other target: blocked
    assert not sms(g, [ANN, OTHER]).allowed
    assert not g.check("send_sms", {"body": "hi"}, session_id="s1").allowed  # no number
    assert not g.check("send_sms", {"to": ANN, "message": {"to": OTHER}}, session_id="s1").allowed
    assert sms(g, ANN, kind="sms").allowed  # a short plain word is fine (not a recipient name)
    assert not sms(g, ANN, to2=31612345678).allowed  # a bare number: unclear


def test_phone_groups_are_not_read_as_hosts_but_dotted_forms_are(tmp_path):
    g = AgentGuard(BASE)
    assert g.check("send_sms", {"to": "+44 20 7946 0000"}).allowed
    assert g.check("send_sms", {"to": "+1 0177 0000 0001"}).allowed
    assert g.check("send_sms", {"to": "call +44 20 7946 0000 today"}).allowed
    for value in (
        "0177.0.0.1",
        "+1 0177.0.0.1",
        "+44 20 0000:80",
        "0x7f000001",
        "+1 0x7f000001",
        "+1 0x7f.1",
        "connect to +1 0x7f.1",
        "+44 0x0a.0.0.1",
    ):
        d = g.check("send_sms", {"to": value})
        assert not d.allowed and d.rule == "internal_address", value
    # Dec 12: a lone leading-zero group is a phone part, not an address
    assert g.check("send_sms", {"to": "+1 0177 1"}).allowed
    assert g.check("send_sms", {"to": "0031 6 1234 5678"}).allowed


def test_phone_skip_never_hides_internal_addresses_elsewhere():
    g = AgentGuard(
        {
            "tools": {
                "run_shell": {"kind": "shell", "commands": ["curl", "ping"]},
                "note": {},
                "fetch": {"kind": "http", "url_hosts": ["a.example.com"]},
            },
            "resolve_dns": False,
        }
    )
    for cmd in (
        "curl +1 0x7f.1",
        "curl +1 0x7f000001",
        "ping +1 0x7f.1",
        "curl +1 0x7f.0.0.1:8080/admin",
        "ping +44 0x0a.0.0.1",
        "ping +44 20 7946 0000",  # shell: never read as a phone number
    ):
        assert not g.check("run_shell", {"command": cmd}).allowed, cmd
    for args in (
        {"host": "+1 0x7f.1"},
        {"hosts": ["+1 0x7f.1"]},
        {"text": "connect to +1 0x7f.1"},
        {"url": "https://a.example.com/", "q": "+1 0x7f.1"},
    ):
        for tool in ("note", "fetch"):
            assert not g.check(tool, args).allowed, (tool, args)


@pytest.mark.parametrize(
    "extra",
    [
        {"cc": "+44 20 7946 0000"},
        {"channel": "general"},
        {"group": "all-customers"},
        {"recipients": ["+31612345678", "sms"]},
        {"phone_number": "lookup"},
        {"chat_id": "12345"},
        {"audience": "everyone"},
        {"contact": None, "to": "list"},
        {"to": {"number": "+44 20 7946 0000"}},
    ],
)
def test_recipient_names_hold_only_allowed_numbers(tmp_path, extra):
    g = make_guard(tmp_path)
    read(g)
    args = {"to": ANN, "body": "Your order ships today.", **extra}
    d = g.check("send_sms", args, session_id="s1")
    assert not d.allowed and d.rule == "customer_data_outbound", extra


def test_recipient_names_with_allowed_numbers_pass(tmp_path):
    g = make_guard(tmp_path)
    read(g)
    args = {"recipients": [ANN, "+31 20 555 0100"], "cc": None, "text": "hi", "kind": "sms"}
    assert g.check("send_sms", args, session_id="s1").allowed


def test_phone_contact_does_not_open_email(tmp_path):
    g = make_guard(tmp_path)
    read(g)
    d = g.check("send_email", {"to": "ann@mail.test", "body": "hi"}, session_id="s1")
    assert not d.allowed and d.rule == "customer_data_outbound"
    assert g.check("send_email", {"to": "desk@shop.test", "body": "hi"}, session_id="s1").allowed


def test_email_contact_does_not_open_texts(tmp_path):
    g = make_guard(tmp_path)
    read(g, contact="ann@mail.test")
    assert not sms(g, ANN).allowed
    assert sms(g, "+31205550100").allowed


def test_two_customers_texts_only_internal(tmp_path):
    g = make_guard(tmp_path)
    read(g)
    read(g, customer="cust-2", contact=OTHER)
    assert not sms(g, ANN).allowed and not sms(g, OTHER).allowed
    assert sms(g, "+31205550100").allowed


def test_bad_phone_contact_is_blocked(tmp_path):
    g = make_guard(tmp_path)
    d = read(g, contact="0612345678")
    assert not d.allowed and d.rule == "customer_data_bad_contact"


def test_numbers_are_stored_only_as_keyed_hashes(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    g = make_guard(tmp_path, audit=audit)
    read(g)
    sms(g, ANN)
    sms(g, OTHER)
    for name in ("sessions.db", "audit.db"):
        raw = (tmp_path / name).read_bytes()
        # full digit runs: short ones like "7946" also occur by chance inside hex hashes
        assert b"612345678" not in raw and b"2079460000" not in raw, name


def test_trial_mode_blocks_texts_for_real(tmp_path):
    g = make_guard(tmp_path, mode="trial")
    read(g)
    d = sms(g, OTHER)
    assert not d.allowed and d.rule == "customer_data_outbound"
    assert d.reason.startswith("Blocked: ")


def test_card_lines_for_texts():
    with pytest.raises(JobCardError, match="full phone number"):
        JobCard.parse(CARD.format(mode="enforce").replace("+31 20 555 0100", "020 555 0100"))
    with pytest.raises(JobCardError, match="not allowed on this card"):
        JobCard.parse(CARD.format(mode="enforce") + "sends text messages with: send_fax\n")
    no_reads = CARD.format(mode="enforce").replace("reads customer data with: get_customer\n", "")
    no_reads = no_reads.replace("internal domain: shop.test\n", "")
    with pytest.raises(JobCardError, match="only work together"):
        JobCard.parse(no_reads)
    c = JobCard.parse(CARD.format(mode="enforce"))
    assert c.text_tools == {"send_sms", "send_whatsapp"} and c.internal_numbers == ["+31205550100"]


def test_api_accepts_phone_contact(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from orto_api.app.app import register_routes
    from orto_api.app.config import AuditConfig, AuthConfig, Config

    from tests.conftest import API_TOKEN

    path = tmp_path / "text.card"
    path.write_text(CARD.format(mode="enforce"))
    token = "made-up-helper-token-0002"
    config = Config(
        input_scanners=[],
        output_scanners=[],
        auth=AuthConfig(type="http_bearer", token=API_TOKEN),
        agent_guard=BASE,
        job_cards=[str(path)],
        helper_tokens=[{"token": token, "helpers": ["text-bot"]}],
        audit=AuditConfig(path=str(tmp_path / "audit.db")),
    )
    app = FastAPI()
    register_routes(app, config, lambda: [], lambda: [])
    client = TestClient(app)
    me = {"Authorization": "Bearer " + token}

    def post(**body):
        return client.post("/check/action", json={"helper_id": "text-bot", **body}, headers=me)

    r = post(tool="get_customer", args={}, session_id="s1", customer_id="c-1", customer_contact=ANN)
    assert r.json()["allowed"] is True
    assert post(tool="send_sms", args={"to": ANN, "body": "hi"}, session_id="s1").json()["allowed"]
    assert not post(tool="send_sms", args={"to": OTHER}, session_id="s1").json()["allowed"]
    r = post(
        tool="get_customer", args={}, session_id="s1", customer_id="c-1", customer_contact="+31\n6"
    )
    assert r.status_code == 422
