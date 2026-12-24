"""Customer data stays inside (F4). Made-up data only."""

import threading

import pytest

from orto.agent_guard import AgentGuard
from orto.audit import AuditLog
from orto.job_card import JobCard, JobCardError
from tests.conftest import API_TOKEN

BASE = {
    "tools": {
        "get_order": {},
        "get_customer": {},
        "search_docs": {},
        "send_email": {"kind": "email", "email_domains": ["*.test"]},
        "fetch_page": {"kind": "http", "url_hosts": ["crm.shop.test", "paste.evil.test"]},
        "post_message": {},
        "dispatch": {},
        "create_ticket": {},
        "fax": {},
        "read_file": {"kind": "file", "paths": ["/srv/agent"]},
    },
    "resolve_dns": False,
}

CARD = """\
helper: support-bot
job id: support-2026
job: Answers customer questions about their orders.
mode: {mode}
ends on: 2099-12-31
may use get_order which moves no money
may use get_customer
may use search_docs
may use send_email
may send email to mail.test
may send email to other.test
may send email to shop.test
may send email to *.shop.test
may send email to shop.test.evil.test
may use fetch_page
may open website crm.shop.test
may open website paste.evil.test
may use post_message
may use dispatch
may use create_ticket
may use fax
may use read_file which sends nothing out
reads customer data with: get_order, get_customer
internal domain: shop.test
"""

ANN, BOB = "ann@mail.test", "bob@other.test"


def make_guard(tmp_path, mode="enforce", audit=None):
    card = JobCard.parse(CARD.format(mode=mode))
    return AgentGuard(BASE, audit=audit, job_card=card)


def email(to, body="Your order is on its way."):
    return {"to": to, "subject": "Order", "body": body}


def read(guard, session="s1", customer="cust-1", contact=ANN):
    return guard.check(
        "get_order",
        {"order_id": "o-1"},
        session_id=session,
        customer_id=customer,
        customer_contact=contact,
    )


def send(guard, to, session="s1", **kw):
    return guard.check("send_email", email(to, **kw), session_id=session)


OUT = "customer_data_outbound"


def test_same_customer_ok_other_address_blocked(tmp_path):
    g = make_guard(tmp_path)
    assert send(g, BOB).allowed  # nothing read yet: card rules only
    assert read(g).allowed
    assert send(g, ANN).allowed
    assert send(g, "Ann <ANN@mail.test>").allowed
    d = send(g, BOB)
    assert not d.allowed and d.rule == OUT
    assert d.reason == "Blocked: customer data may only go back to that customer."
    # another person's address hidden in the body, or a second recipient: blocked
    assert send(g, ANN, body="cc bob@other.test").rule == OUT
    assert send(g, f"{ANN}, {BOB}").rule == OUT
    # other sessions are not affected
    assert send(g, BOB, session="s2").allowed


def test_internal_addresses_ok_and_other_outbound_kinds(tmp_path):
    g = make_guard(tmp_path)
    read(g)
    assert send(g, "team@shop.test").allowed
    assert send(g, "desk@eu.shop.test").allowed
    assert send(g, "team@shop.test.evil.test").rule == OUT
    url = {"url": "https://crm.shop.test/notes"}
    assert g.check("fetch_page", url, session_id="s1").allowed
    bad = g.check("fetch_page", {"url": "https://paste.evil.test/x"}, session_id="s1")
    assert bad.rule == OUT
    # deny by default: any other action, whatever its name (Orto cannot see where it goes)
    assert g.check("post_message", {"text": "hi"}, session_id="s1").rule == OUT
    assert g.check("search_docs", {"q": "returns"}, session_id="s1").rule == OUT
    # reading actions and actions marked "which sends nothing out": allowed
    assert g.check("read_file", {"path": "/srv/agent/a.txt"}, session_id="s1").allowed
    assert read(g, customer="cust-1").allowed


def test_customer_without_contact_gets_only_internal(tmp_path):
    g = make_guard(tmp_path)
    assert read(g, contact=None).allowed  # pyright: ignore
    assert send(g, ANN).rule == OUT
    assert read(g, contact=ANN).allowed  # contact added later from your own records
    assert send(g, ANN).allowed
    d = read(g, contact="ann2@mail.test")  # a different contact for the same customer
    assert d.rule == "customer_data_contact_conflict"
    assert send(g, "ann2@mail.test").rule == OUT


def test_two_customers_only_internal(tmp_path):
    g = make_guard(tmp_path)
    read(g, customer="cust-1", contact=ANN)
    assert read(g, customer="cust-2", contact=BOB).allowed
    assert send(g, ANN).rule == OUT
    assert send(g, BOB).rule == OUT
    assert send(g, "team@shop.test").allowed
    # many customers: still internal only
    for n in range(3, 10):
        read(g, customer=f"cust-{n}", contact=None)  # pyright: ignore
    assert send(g, ANN).rule == OUT and send(g, "team@shop.test").allowed


def test_missing_session_or_customer_is_blocked(tmp_path):
    g = make_guard(tmp_path)
    for sid in (None, "", "bad id", "x" * 129, "sé"):
        d = g.check("search_docs", {"q": "x"}, session_id=sid)
        assert not d.allowed and d.rule == "customer_data_no_session", sid
    d = g.check("get_order", {"order_id": "o-1"}, session_id="s1")
    assert d.rule == "customer_data_no_customer"
    # customer_id in the arguments works; two different ids do not
    assert g.check("get_customer", {"customer_id": "cust-1"}, session_id="s1").allowed
    assert g.check("get_customer", {"customer_id": 42}, session_id="s1").allowed
    d = g.check("get_customer", {"customer_id": "cust-1"}, session_id="s1", customer_id="cust-2")
    assert d.rule == "customer_data_no_customer"
    d = read(g, contact="not an address")
    assert d.rule == "customer_data_bad_contact"


def test_trial_mode_blocks_for_real_and_critical_still_blocks(tmp_path):
    g = make_guard(tmp_path, mode="trial")
    read(g)
    d = send(g, BOB)
    assert not d.allowed and d.rule == OUT
    assert d.reason.startswith("Blocked: customer data")
    d = g.check("search_docs", {"q": "x"})
    assert not d.allowed and d.rule == "customer_data_no_session"
    d = g.check("read_file", {"path": "/srv/agent/../../etc/passwd"}, session_id="s1")
    assert not d.allowed  # base policy blocks stay


def test_session_cap_and_timeout(tmp_path):
    g = make_guard(tmp_path)
    store = g._card_rules.customers  # pyright: ignore
    now = [1000.0]
    store.clock = lambda: now[0]  # pyright: ignore
    store.max_sessions = 2  # pyright: ignore
    assert read(g, session="a").allowed and read(g, session="b").allowed
    d = read(g, session="c")  # full: a new session cannot read; a/b are never dropped early
    assert d.rule == "customer_data_busy"
    assert send(g, BOB, session="a").rule == OUT
    now[0] += store.session_seconds - 1  # pyright: ignore
    assert read(g, session="a").allowed  # use keeps "a" alive
    now[0] += 2  # "b" is now past its time-out, "a" is not
    assert read(g, session="c").allowed
    assert send(g, BOB, session="a").rule == OUT
    # after the time-out "b" is tainted: internal-only, never fresh again
    assert send(g, BOB, session="b").rule == OUT
    assert send(g, "team@shop.test", session="b").allowed
    assert read(g, session="b", contact=ANN).allowed and send(g, ANN, session="b").rule == OUT
    assert send(g, BOB, session="never-seen").allowed  # an unknown id starts fresh
    store.max_sessions = 10  # pyright: ignore
    read(g, session="z")
    now[0] += store.session_seconds + 1  # pyright: ignore
    send(g, BOB, session="other")  # any check forgets expired sessions, leaving the mark
    now[0] += 31 * 24 * 3600  # tainted marks end after 30 days
    assert send(g, BOB, session="z").allowed


def test_threads_share_one_store_safely(tmp_path):
    g = make_guard(tmp_path)
    errors = []

    def work(n):
        try:
            for i in range(20):
                assert read(g, session=f"t{n}-{i}", customer=f"c{n}").allowed
                assert send(g, BOB, session=f"t{n}-{i}").rule == OUT
        except AssertionError as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors and g._card_rules.customers.count_sessions() == 160  # pyright: ignore


def test_logbook_keeps_customer_hash_not_raw(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    g = make_guard(tmp_path, audit=audit)
    read(g, customer="cust-secret-77")
    send(g, ANN)
    send(g, BOB)
    records = [r for r in audit.query(limit=10) if r["check"] != "store"]  # store_created
    origins = [r["data_origin"] for r in records]
    assert all(o and o.startswith("customer #") for o in origins)
    assert len(set(origins)) == 1
    raw = (tmp_path / "audit.db").read_bytes()
    assert b"cust-secret-77" not in raw and ANN.encode() not in raw
    assert records[0]["reason"] == "Blocked: customer data may only go back to that customer."
    assert audit.verify()["ok"]


def test_card_lines_are_checked():
    card = JobCard.parse(CARD.format(mode="enforce"))
    assert card.customer_reads == ["get_order", "get_customer"]
    assert card.internal_domains == ["shop.test"] and card.no_send == {"read_file"}
    with pytest.raises(JobCardError, match="not allowed on this card"):
        JobCard.parse(CARD.format(mode="enforce") + "reads customer data with: get_invoice\n")
    no_reads = CARD.format(mode="enforce").replace(
        "reads customer data with: get_order, get_customer\n", ""
    )
    with pytest.raises(JobCardError, match="only work together"):
        JobCard.parse(no_reads)


# ---- API --------------------------------------------------------------------------------

HELPER_TOKEN = "made-up-support-helper-token"


def make_app(tmp_path):
    from fastapi import FastAPI  # pyright: ignore[reportMissingImports]
    from fastapi.testclient import TestClient  # pyright: ignore[reportMissingImports]
    from orto_api.app.app import register_routes
    from orto_api.app.config import AuditConfig, AuthConfig, Config

    path = tmp_path / "support.card"
    path.write_text(CARD.format(mode="enforce"))
    config = Config(
        input_scanners=[],
        output_scanners=[],
        auth=AuthConfig(type="http_bearer", token=API_TOKEN),
        agent_guard=BASE,
        job_cards=[str(path)],
        helper_tokens=[{"token": HELPER_TOKEN, "helpers": ["support-bot"]}],  # pyright: ignore
        audit=AuditConfig(path=str(tmp_path / "audit.db")),
    )
    app = FastAPI()
    register_routes(app, config, lambda: [], lambda: [])
    return TestClient(app)


def test_api_fields(tmp_path):
    client = make_app(tmp_path)
    me = {"Authorization": "Bearer " + HELPER_TOKEN}

    def post(**body):
        return client.post("/check/action", json={"helper_id": "support-bot", **body}, headers=me)

    r = post(tool="get_order", args={}, session_id="s1", customer_id="c-1", customer_contact=ANN)
    assert r.json()["allowed"] is True
    assert post(tool="send_email", args=email(ANN), session_id="s1").json()["allowed"] is True
    d = post(tool="send_email", args=email(BOB), session_id="s1").json()
    assert d["allowed"] is False and d["rule"] == OUT
    d = post(tool="send_email", args=email(BOB)).json()
    assert d["rule"] == "customer_data_no_session"
    for bad in (
        {"session_id": "has space"},
        {"session_id": "x" * 129},
        {"session_id": "sé"},
        {"customer_id": "c 1"},
        {"customer_contact": "ann at mail"},
        {"customer_contact": "ann@mail.test\nbcc: bob@other.test"},
    ):
        r = post(tool="get_order", args={}, **{"session_id": "s1", **bad})
        assert r.status_code == 422, bad


def test_example_card_in_the_docs_is_valid():
    import re
    from pathlib import Path

    page = Path(__file__).parent.parent / "docs" / "get_started" / "customer_data.md"
    block = re.findall(r"```text\n(.*?)```", page.read_text(), re.S)[0]
    card = JobCard.parse(block)
    assert card.customer_reads == ["get_order", "get_customer"]
    assert card.internal_domains == ["example.com"]


@pytest.mark.parametrize("tool", ["dispatch", "create_ticket", "fax", "post_message"])
def test_any_other_action_is_blocked_by_default(tmp_path, tool):
    g = make_guard(tmp_path)
    args = {"to": "x@evil.test", "body": "order data"}
    assert g.check(tool, args, session_id="s1").allowed  # no customer data yet
    read(g)
    assert g.check(tool, args, session_id="s1").rule == OUT


@pytest.mark.parametrize("value", [["c9"], {"id": "c9"}, True, 1.5])
def test_odd_customer_ids_are_blocked_not_crashing(tmp_path, value):
    g = make_guard(tmp_path)
    d = g.check("get_customer", {"customer_id": value}, session_id="s1")
    assert d.rule == "customer_data_no_customer"
    d = g.check("get_customer", {}, session_id="s1", customer_id=value)
    assert d.rule == "customer_data_no_customer"


@pytest.mark.parametrize(
    "domain", ["co.uk", "*.co.uk", "com.au", "github.io", "gmail.com", "outlook.com", "proton.me"]
)
def test_internal_domain_must_be_your_own(domain):
    text = CARD.format(mode="enforce").replace(
        "internal domain: shop.test", f"internal domain: {domain}"
    )
    with pytest.raises(JobCardError, match="own company's domain") as err:
        JobCard.parse(text)
    assert f'"internal domain: {domain}"' in str(err.value)
    JobCard.parse(text.replace(f"internal domain: {domain}", "internal domain: shop.co.uk"))


def test_http_only_the_url_may_name_a_host(tmp_path):
    g = make_guard(tmp_path)
    read(g)
    url = "https://crm.shop.test/x"
    for extra in (
        {"proxy": "evil.test:8080"},
        {"callback": "please use paste.evil.test now"},
        {"note": "paste.evil.test"},
    ):
        d = g.check("fetch_page", {"url": url, **extra}, session_id="s1")
        # a proxy on another website is refused before the customer check is even needed
        assert d.rule == ("url_not_allowed" if "proxy" in extra else OUT), extra
    for extra in ({"proxy": "relay.shop.test:3128"}, {"note": "version 1.2"}, {"q": "hello"}):
        assert g.check("fetch_page", {"url": url, **extra}, session_id="s1").allowed, extra


def test_internal_addresses_are_exact_never_the_domain(tmp_path):
    text = CARD.format(mode="enforce").replace(
        "internal domain: shop.test\n",
        "internal domain: shop.test\ninternal address: Owner.Shop@gmail.com, desk@mail.test\n",
    )
    base = {**BASE, "tools": {**BASE["tools"]}}
    base["tools"]["send_email"] = {"kind": "email", "email_domains": ["*.test", "gmail.com"]}
    # no "may send email to gmail.com": the exact address is enough (the base must allow it)
    card = JobCard.parse(text)
    assert card.internal_addresses == ["owner.shop@gmail.com", "desk@mail.test"]
    g = AgentGuard(base, job_card=card)
    read(g, customer="a", contact=ANN)
    read(g, customer="b", contact=None)  # two customers: internal only  # pyright: ignore
    assert send(g, "owner.shop@gmail.com").allowed
    assert send(g, "OWNER.SHOP@gmail.com").allowed
    assert send(g, "desk@mail.test").allowed
    assert not send(g, "other.person@gmail.com").allowed  # never the whole domain
    assert send(g, ANN).rule == OUT
    # in a session without customer data the card still allows only that exact address
    assert send(g, "owner.shop@gmail.com", session="fresh").allowed
    assert send(g, "other.person@gmail.com", session="fresh").rule == "job_card_email"
    assert send(g, ANN, session="fresh").allowed  # mail.test is on the card
    # odd forms around an allowed address are unclear: blocked
    for odd in (
        "evil!owner.shop@gmail.com",
        '"evil"owner.shop@gmail.com',
        "a/owner.shop@gmail.com",
    ):
        assert not send(g, "owner.shop@gmail.com", body=odd).allowed, odd
        assert not send(g, "owner.shop@gmail.com", body=odd, session="fresh").allowed, odd
    # the base policy must still allow the domain
    narrow_base = {
        **BASE,
        "tools": {**BASE["tools"], "send_email": {"kind": "email", "email_domains": ["*.test"]}},
    }
    g2 = AgentGuard(narrow_base, job_card=card)
    assert not send(g2, "owner.shop@gmail.com", session="fresh").allowed


def test_odd_text_before_the_customer_address_is_blocked(tmp_path):
    g = make_guard(tmp_path)
    read(g)
    assert send(g, ANN).allowed
    for odd in (
        "x!ann@mail.test",
        "x=ann@mail.test",
        "{ann@mail.test",
        "|ann@mail.test",
        '"x"ann@mail.test',
    ):
        assert send(g, ANN, body=f"cc {odd}").rule == OUT, odd


@pytest.mark.parametrize(
    "line",
    [
        "internal address: gmail.com",
        "internal address: a@@b.com",
        "internal address: <a@b.com>",
        "internal address: a@b",
        "internal address: ä@b.com",
        "internal address: -@-.-",
        "internal address: .@b.com",
        "internal address: a..b@c.com",
        "internal address: a@-b.com",
        "internal address: a@b.c0m",
    ],
)
def test_bad_internal_address_lines_are_refused(line):
    with pytest.raises(JobCardError) as err:
        JobCard.parse(CARD.format(mode="enforce") + line + "\n")
    assert "line" in str(err.value)


def test_sessions_survive_a_restart(tmp_path):
    db = str(tmp_path / "sessions.db")
    card = JobCard.parse(CARD.format(mode="enforce"))
    g1 = AgentGuard(BASE, job_card=card, session_store=db)
    assert read(g1, session="chat-raw-77", customer="cust-raw-42", contact=ANN).allowed
    read(g1, session="mixed-raw", customer="c1")
    read(g1, session="mixed-raw", customer="c2")
    # a new guard (a restart) on the same file still knows both sessions
    g2 = AgentGuard(BASE, job_card=card, session_store=db)
    assert send(g2, BOB, session="chat-raw-77").rule == OUT
    assert send(g2, ANN, session="chat-raw-77").allowed  # contact matched by keyed hash
    assert send(g2, ANN, session="mixed-raw").rule == OUT
    # expired before the restart: still tainted after it
    store = g2._card_rules.customers  # pyright: ignore
    store.clock = lambda: 4_000_000_000.0  # pyright: ignore
    send(g2, "team@shop.test", session="other")
    g3 = AgentGuard(BASE, job_card=card, session_store=db)
    g3._card_rules.customers.clock = lambda: 4_000_000_001.0  # pyright: ignore
    assert send(g3, BOB, session="chat-raw-77").rule == OUT
    raw = b"".join(p.read_bytes() for p in tmp_path.iterdir())
    for value in (b"chat-raw-77", b"cust-raw-42", ANN.encode(), b"mixed-raw", b"support-bot"):
        assert value not in raw, value
    import os
    import stat

    for name in ("sessions.db", "sessions.db.key"):
        assert stat.S_IMODE(os.stat(tmp_path / name).st_mode) == 0o600
    # the key file must not be silently replaced
    os.remove(tmp_path / "sessions.db.key")
    with pytest.raises(ValueError, match="key file of the customer session store is missing"):
        AgentGuard(BASE, job_card=card, session_store=db)


def test_memory_only_store_warns_once(tmp_path):
    import io

    import structlog

    from orto.util import configure_logger

    stream = io.StringIO()
    configure_logger("WARNING", True, stream)
    try:
        make_guard(tmp_path)
    finally:
        structlog.reset_defaults()
    assert stream.getvalue().count("restart forgets") == 1


def test_sessions_live_next_to_the_logbook_by_default(tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    g = make_guard(tmp_path, audit=audit)
    read(g)
    assert (tmp_path / "orto_customer_sessions.db").exists()


def _store_guard(db, card=None):
    return AgentGuard(
        BASE, job_card=card or JobCard.parse(CARD.format(mode="enforce")), session_store=db
    )


@pytest.mark.parametrize(
    "damage", ["delete db", "empty db", "other sqlite", "garbage", "new key", "short key"]
)
def test_session_store_never_resets_by_itself(tmp_path, monkeypatch, damage):
    import os
    import sqlite3

    from orto.job_card import customer

    monkeypatch.setattr(customer, "OPEN_TRIES", 1)
    db = str(tmp_path / "s.db")
    g = _store_guard(db)
    read(g, session="chat1")
    g._card_rules.customers._conn.close()  # pyright: ignore
    if damage == "delete db":
        os.remove(db)
    elif damage == "empty db":
        open(db, "w").close()
    elif damage == "other sqlite":
        os.remove(db)
        sqlite3.connect(db).execute("create table x(a)").connection.commit()
    elif damage == "garbage":
        with open(db, "r+b") as f:
            f.write(b"garbage" * 20)
    elif damage == "new key":
        with open(db + ".key", "wb") as f:
            f.write(os.urandom(32))
    elif damage == "short key":
        with open(db + ".key", "wb") as f:
            f.write(b"x" * 31)
    with pytest.raises(ValueError, match="reset-store .* --yes-i-am-sure"):
        _store_guard(db)
    for path in (db, db + ".key"):  # without a logbook, nothing remembers the store
        if os.path.exists(path):
            os.remove(path)
    assert send(_store_guard(db), BOB, session="chat1").allowed


def test_session_store_files_are_hardened(tmp_path, monkeypatch):
    import os

    from orto.job_card import customer

    monkeypatch.setattr(customer, "OPEN_TRIES", 1)
    db = str(tmp_path / "s.db")
    os.symlink(str(tmp_path / "elsewhere"), db + ".key")
    with pytest.raises(OSError):
        _store_guard(db)
    os.remove(db + ".key")
    os.mkdir(db + ".key")
    with pytest.raises(ValueError, match="not a plain file"):
        _store_guard(db)
    os.rmdir(db + ".key")
    _store_guard(db)
    os.chmod(db + ".key", 0o644)
    with pytest.raises(ValueError, match="read by others"):
        _store_guard(db)
    os.chmod(db + ".key", 0o600)
    with open(db + ".key", "ab") as f:
        f.write(b"x" * 100)  # oversized key: refused, read with a size limit
    with pytest.raises(ValueError, match="damaged"):
        _store_guard(db)


def test_loose_store_file_is_set_to_0600(tmp_path):
    import os
    import stat

    db = str(tmp_path / "s.db")
    _store_guard(db)
    os.chmod(db, 0o666)
    _store_guard(db)
    assert stat.S_IMODE(os.stat(db).st_mode) == 0o600


def test_many_processes_can_create_the_store_at_once(tmp_path):
    import multiprocessing as mp

    ctx = mp.get_context("fork")
    db = str(tmp_path / "s.db")
    queue = ctx.Queue()

    def start(q):
        try:
            _store_guard(db)
            q.put("ok")
        except Exception as exc:  # reported below
            q.put(repr(exc))

    procs = [ctx.Process(target=start, args=(queue,)) for _ in range(6)]
    for p in procs:
        p.start()
    for p in procs:
        p.join()
    assert [queue.get() for _ in procs] == ["ok"] * 6
