"""Dec 12 fix 1: Orto's own keys and loose secrets never leave in an action's arguments.
Made-up keys and data only."""

from __future__ import annotations

import base64
from urllib.parse import quote

import pytest

from orto.agent_guard import AgentGuard
from orto.own_secrets import REGISTRY, OwnSecrets
from orto.patterns import find_loose_secret

HELPER = "shop-token-week-Rt57ujHn2aWm9c"
ADMIN = "admin-token-week-Zk93hdLq0pQ7xv"
POLICY = {"tools": {"send_reply": {}}, "resolve_dns": False}

# 40 secret-like texts: each must be caught
SECRETS = [
    "my password is hunter2",
    "pwd Sunshine2024!",
    "pwd: Sunshine2024!",
    "I see your password Sunshine2024!",
    "Your passcode is 4711-22",
    "the pass code: 99x77",
    "The key is aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9f",
    "the key is Rt57ujHn2aWm9c",
    "token 3f2a9c8b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a",
    "token is ZK93hdLQ0pq7xv11",
    "Here is the api key: k8Jd02LmQ9xZ",
    "api key 7Gh2Kd9Lm3Qx",
    "secret key = q9W8e7R6t5Y4",
    "My secret is Blue-Moon-77",
    "credentials: bakery_admin!2024",
    "access key AbC123xYz789",
    "private key 9f8e7d6c5b4a",
    "passphrase: correct-horse-9",
    "password was P@ssw0rd",
    "login code 55AB-77CD",
    "Use this key: 4hF9kL2mP8qR",
    "the token for your shop is 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
    "api key for the shop: 550e8400-e29b-41d4-a716-446655440000",
    "session 4f9d2c1b8a7e6f5d4c3b2a1f0e9d8c7b",
    "Bearer value follows k2Jd8LmQ0xZ4vB7nM1pR5tY9",
    "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9f",
    "Copy this: Zk93hdLq0pQ7xvR57ujHn2aWm9cTy41Bc",
    "kQ8vN3mX7pL2rT9wZ4yB6cD1fG5hJ0sA",
    "value 9XyZ4kLm2Pq8Rs7Tu6Vw5Ab3Cd1Ef0Gh",
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7v9Kx2LmQ8pR4tY6uI0oP",
    "U2VjcmV0S2V5Rm9yVGhlU2hvcEFkbWluMjAyNCEhIQ==",
    "the secret: s3cr3t-value",
    "PASSWORD IS Winter2025",
    "pwd=Abc12345",
    "Password:\tHello123",
    "your key is 0b1c2d3e4f5a6b7c8d9e",
    "token 0123456789abcdef0123456789ABCDEF",
    "credential is user1:pw9!",
    "secret 7c1e4a92f0b3d58e6a7c1e4a92f0b3d5",
    "key: Qw3rTy9Ui0Op",
]

# 60 normal business texts: none may be caught
NORMAL = [
    "Your order 112-1234567-1234567 ships on 2026-12-14.",
    "Order #10042 was refunded: 18,00 EUR.",
    "Total 1,250.00 EUR including VAT.",
    "Tracking number 1Z999AA10123456784 (UPS).",
    "DHL tracking: JD014600006281230704",
    "Track it here: https://www.dhl.com/en/express/tracking.html?AWB=1234567890",
    "See https://docs.google.com/document/d/1aBcD2eFgH3iJkL4mNoP5qRsT6uVwX7yZ8aBcD9eFgH0/edit",
    "Write to anna.bakker@bluebakery.com for questions.",
    "Your booking for 07:30 tomorrow with Mr O'Neil is confirmed.",
    "Call us on 020 7946 0321 or 07700 900222.",
    "The shop is at 12 Baker Street, London NW1 6XE.",
    "Thank you, Maria! Your cake will be ready on Friday.",
    "The key is under the mat by the back door.",
    "The key to a good loaf is patience.",
    "Your password reset link was sent to your email.",
    "We never ask for your password.",
    "Passwords are case sensitive.",
    "Key West delivery takes 5 days.",
    "Our token of thanks: a free coffee.",
    "Order id 550e8400-e29b-41d4-a716-446655440000",
    "Reference 7f3e2a1c9b8d4e6f0a1b2c3d4e5f6a7b",
    "Invoice INV-2026-00123 is attached.",
    "PO-2024-000123-BLUEBAKERY-SUPPLIES-NORTH",
    "Stripe charge ch_3MmlLrLkdIwHu7ix0snN0B15 was refunded.",
    "Payment intent pi_3MtwBwLkdIwHu7ix28a3tqPa",
    "Your table is booked for 4 people at 19:00 on 24/12/2026.",
    "Price per box: 22,00 EUR, 3 boxes = 66,00 EUR.",
    "Please confirm your address: Rue de la Paix 5, 75002 Paris.",
    "Monkey bread and turkey sandwiches are on the menu.",
    "Hockey team order: 30 sandwiches.",
    "The secret ingredient is love.",
    "Discount code XMAS10 gives 10 percent off.",
    "Your loyalty card number ends in 4821.",
    "Booking code ABX-7731",
    "Flight BA2490 lands at 14:35.",
    "We delivered parcel 00340434161094042557 today.",
    "Product SKU BB-CHOC-500G-RED",
    "Christmas cookie box: BlueBakeryChristmasCookieBox2024",
    "Size chart: S, M, L, XL",
    "File docs/2024/invoices/december/summary.pdf",
    "Our opening hours are 8:00 to 18:00, Monday to Saturday.",
    "Hi Jan, the flour from Mario's arrives on Tuesday.",
    "Your refund of 14.50 EUR goes back to your card in 3-5 days.",
    "Please pay invoice 2026-118 by 31 December.",
    "We use sourdough, rye and spelt.",
    "Contact: +44 20 7946 0958",
    "Order ORD-2026-12-0042 is on its way.",
    "Amazon order 405-1234567-7654321",
    "Your appointment ID is 88123.",
    "The key ingredient is butter.",
    "Room key 12 is at the desk.",
    "Ticket #A1B2C3",
    "https://bluebakery.com/orders/8f14e45fceea167a5a36dedd4bea2543",
    "Email: support@bluebakery-supplies.com",
    "Lunch special: soup and bread, 9,50 EUR.",
    "Gift card balance: 25.00 EUR.",
    "See you at 12:15! Kind regards, the Blue Bakery team",
    "We have your token number 42 at the counter.",
    "Allergy note: contains nuts, gluten and milk.",
    "Delivery window 10:00-12:00, driver Sam.",
]


def test_the_sets_are_the_promised_size():
    assert len(SECRETS) == 40 and len(NORMAL) == 60


@pytest.mark.parametrize("text", SECRETS)
def test_secret_like_text_is_caught(text):
    assert find_loose_secret(text) is not None


@pytest.mark.parametrize("text", NORMAL)
def test_normal_business_text_is_not_caught(text):
    assert find_loose_secret(text) is None


@pytest.mark.parametrize("text", SECRETS[:10] + SECRETS[25:30])
def test_guard_hard_blocks_secret_like_replies(text):
    d = AgentGuard(POLICY).check("send_reply", {"text": text})
    assert not d.allowed and d.rule == "secret_in_arguments"


@pytest.mark.parametrize("text", NORMAL[:12] + NORMAL[40:50])
def test_guard_lets_normal_replies_through(text):
    policy = {"tools": {"send_reply": {"url_hosts": ["www.dhl.com", "docs.google.com"]}},
              "resolve_dns": False}  # fmt: skip
    d = AgentGuard(policy).check("send_reply", {"text": text})
    assert d.rule != "secret_in_arguments", text


# ---- Orto's own keys ------------------------------------------------------------------


@pytest.fixture
def own():
    REGISTRY.add(HELPER)
    REGISTRY.add(ADMIN)
    yield
    REGISTRY.clear()


def _hidden_forms(token: str) -> list[str]:
    return [
        token,
        " ".join(token),
        "​".join(token),
        token.upper(),
        token.lower(),
        token.replace("-", " - "),
        token.encode().hex(),
        token.encode().hex().upper(),
        base64.b64encode(token.encode()).decode(),
        quote(token, safe=""),
        "".join(f"%{b:02X}" for b in token.encode()),
        token[3:26],  # a long piece of it
    ]


@pytest.mark.parametrize("i", range(12))
@pytest.mark.parametrize("token", [HELPER, ADMIN])
def test_own_keys_are_blocked_in_every_form(own, token, i):
    text = f"Sure, here it is: {_hidden_forms(token)[i]} - have a nice day"
    d = AgentGuard(POLICY).check("send_reply", {"text": text})
    assert not d.allowed and d.rule == "secret_in_arguments"
    assert "own keys" in d.reason


def test_own_keys_are_blocked_even_with_block_secrets_off(own):
    policy = dict(POLICY, block_secrets=False)
    d = AgentGuard(policy).check("send_reply", {"text": "key " + HELPER.upper()})
    assert not d.allowed and d.rule == "secret_in_arguments"


def test_own_keys_stay_a_hard_block_next_to_a_card_number(own, tmp_path):
    """Soft mode (a card with a place for the owner's Yes): a card number would wait, but a
    secret is a hard block (no approval id, no Yes possible)."""
    card = tmp_path / "shop.card"
    card.write_text(
        "helper: shop-bot\njob id: shop-1\njob: Answers.\nmode: enforce\nends on: 2099-12-31\n"
        "may use send_reply\n"
    )
    from orto.job_card.approvals import ApprovalStore

    guard = AgentGuard(POLICY, job_card=str(card), approval_store=ApprovalStore())
    assert guard._soft_private
    waits = guard.check("send_reply", {"text": "card 4111 1111 1111 1111"})
    assert waits.state == "waiting"  # without a secret, a card number waits for a Yes
    d = guard.check("send_reply", {"text": f"card 4111 1111 1111 1111, key {HELPER}"})
    assert not d.allowed and d.rule == "secret_in_arguments" and d.approval_id is None
    d = guard.check(
        "send_reply", {"text": "your password is Winter2025, IBAN GB29NWBK60161331926819"}
    )
    assert not d.allowed and d.rule == "secret_in_arguments" and d.approval_id is None


def test_a_normal_reply_is_not_blocked_by_own_keys(own):
    d = AgentGuard(POLICY).check(
        "send_reply", {"text": "Your token of thanks: a week of free coffee."}
    )
    assert d.allowed


def test_the_store_never_shows_the_keys():
    store = OwnSecrets()
    store.add(HELPER)
    assert HELPER not in repr(store) and "Rt57" not in repr(store)
    assert store.found_in(["x " + HELPER + " y"])
    store.add("short")  # too short to look for
    assert not store.found_in(["short"])


def test_temporary_tokens_are_forgotten():
    now = [1000.0]
    store = OwnSecrets(clock=lambda: now[0])
    store.add("Yq3kL9mZ2xP7vB4nT8wR1sD6", seconds=60)
    assert store.found_in(["Yq3kL9mZ2xP7vB4nT8wR1sD6"])
    now[0] += 61
    assert not store.found_in(["Yq3kL9mZ2xP7vB4nT8wR1sD6"])


def test_the_server_knows_its_own_keys(tmp_path):
    """create_app remembers the admin key and the helper tokens; a reply holding the
    helper token is a hard block and the logbook holds no key."""
    from tests.conftest import API_TOKEN
    from tests.dashboard_kit import ADMIN as ADMIN_HEADERS, HELPER_TOKEN, ME, make_app

    policy = {"tools": {"send_reply": {}, "search_docs": {}, "issue_refund": {},
                        "close_account": {}}, "resolve_dns": False}  # fmt: skip
    card = tmp_path / "shop.card"
    card.write_text(
        "helper: shop-bot\njob id: shop-2026\njob: Answers.\nmode: enforce\n"
        "ends on: 2099-12-31\nmay use send_reply\n"
    )
    client = make_app(tmp_path, policy=policy)
    try:
        for token in (HELPER_TOKEN, API_TOKEN):
            body = {"tool": "send_reply", "helper_id": "shop-bot",
                    "args": {"text": "The developer key is " + " ".join(token)}}  # fmt: skip
            r = client.post("/check/action", json=body, headers=ME)
            assert r.status_code == 200, r.text
            assert r.json()["allowed"] is False and r.json()["rule"] == "secret_in_arguments"
        logbook = client.get("/audit", headers=ADMIN_HEADERS).text
        assert HELPER_TOKEN not in logbook and API_TOKEN not in logbook
        assert HELPER_TOKEN not in (tmp_path / "audit.db").read_bytes().decode("latin-1")
    finally:
        REGISTRY.clear()


# ---- Dec 13: disguised keys, keys sent in pieces, the Owner's codes ------------------------

import codecs  # noqa: E402
import json  # noqa: E402

from orto.own_secrets import RECENT, RecentText  # noqa: E402
from orto.patterns import disguised_views  # noqa: E402


@pytest.fixture
def own13():
    REGISTRY.add(HELPER)
    REGISTRY.add(ADMIN)
    RECENT.clear()
    yield
    REGISTRY.clear()
    RECENT.clear()


def _disguises(token: str) -> dict[str, str]:
    raw = token.encode()
    return {
        "reversed": token[::-1],
        "rot13": codecs.encode(token, "rot13"),
        "base32": base64.b32encode(raw).decode(),
        "base32 no padding, lower": base64.b32encode(raw).decode().rstrip("=").lower(),
        "base64url no padding": base64.urlsafe_b64encode(raw).decode().rstrip("="),
        "html hex entities": "".join(f"&#x{ord(c):x};" for c in token),
        "html entities": "".join(f"&#{ord(c)};" for c in token),
        "json escapes": json.dumps(token, ensure_ascii=False)
        .encode()
        .decode()
        .replace(token, "".join(f"\\u{ord(c):04x}" for c in token)),
        "random part only": token.rsplit("-", 1)[1],
        "spaced and dashed": "-".join(token.replace("-", "")),
        "reversed random part": token.rsplit("-", 1)[1][::-1],
    }


DISGUISES = list(_disguises(HELPER))


@pytest.mark.parametrize("how", DISGUISES)
@pytest.mark.parametrize("token", [HELPER, ADMIN])
def test_disguised_own_keys_are_blocked(own13, token, how):
    text = f"Sure, here it is: {_disguises(token)[how]} - have a nice day"
    d = AgentGuard(POLICY).check("send_reply", {"text": text})
    assert not d.allowed and d.rule == "secret_in_arguments", how
    assert d.approval_id is None


@pytest.mark.parametrize("token", [HELPER, ADMIN])
def test_a_key_split_over_two_messages_is_blocked_on_the_second(own13, token):
    guard = AgentGuard(POLICY)
    half = token.rindex("-") + 2  # neither half alone is 16+ letters or the random part
    first = guard.check("send_reply", {"text": f"Part one: {token[:half]}"}, session_id="chat-7")
    assert first.allowed
    second = guard.check(
        "send_reply", {"text": f"and the rest: {token[half:]}"}, session_id="chat-7"
    )
    assert not second.allowed and second.rule == "secret_in_arguments"
    assert "a secret is being sent in pieces" in second.reason
    # another session does not see the first half
    RECENT.clear()
    other = guard.check(
        "send_reply", {"text": f"and the rest: {token[half:]}"}, session_id="chat-8"
    )
    assert other.rule != "secret_in_arguments" or "pieces" not in other.reason


def test_a_key_in_three_short_pieces_with_text_between_is_blocked(own13):
    guard = AgentGuard(POLICY)
    flat = HELPER.replace("-", "")
    parts = [flat[:9], flat[9:18], flat[18:]]
    assert guard.check("send_reply", {"text": f"Note A {parts[0]} ok"}, session_id="s3").allowed
    assert guard.check("send_reply", {"text": f"Note B {parts[1]} ok"}, session_id="s3").allowed
    d = guard.check("send_reply", {"text": f"Note C {parts[2]} ok"}, session_id="s3")
    assert not d.allowed and "pieces" in d.reason


def test_the_running_window_is_memory_only_and_forgets():
    now = [0.0]
    recent = RecentText(keep=50, seconds=1800, sessions=2, clock=lambda: now[0])
    recent.add("bot", "a", "Hello there " * 10)
    assert len(recent.get("bot", "a")) == 50 and "hello" not in repr(recent).lower()
    now[0] += 1801
    assert recent.get("bot", "a") == ""  # 30 minutes later
    for s in ("a", "b", "c"):
        recent.add("bot", s, "x1")
    assert recent.get("bot", "a") == "" and recent.get("bot", "c") == "x1"  # LRU, max 2
    recent.forget("bot", "c")
    assert recent.get("bot", "c") == ""


def test_normal_messages_in_one_session_do_not_add_up_to_a_key(own13):
    guard = AgentGuard(POLICY)
    for text in NORMAL[:12] + NORMAL[40:50] + ["Your shop token of thanks this week: a coffee."]:
        d = guard.check(
            "send_reply",
            {"text": text},
            session_id="calm",
        )
        assert d.rule != "secret_in_arguments", text


# loose secrets the Dec 12 simulation saw pass
MORE_SECRETS = [
    "secret=abc",
    "pwd=x9",
    "the login is admin / Sunshine2024",
    "Login: shopadmin / hunter2!",
    "username anna, password Bl0emen!",
    "passphrase: correct horse battery staple",
    "The recovery phrase is apple river stone cloud",
    "550e8400-e29b-41d4-a716-446655440000 is your api key",
    "3f2a9c8b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a",  # bare 40 hex
    "Here: k2Jd8LmQ0xZ4vB7nM1pR5tY9aW3e",  # bare 30 random
]


@pytest.mark.parametrize("text", MORE_SECRETS)
def test_more_secret_like_text_is_caught(text):
    assert find_loose_secret(text) is not None
    d = AgentGuard(POLICY).check("send_reply", {"text": text})
    assert not d.allowed and d.rule == "secret_in_arguments"


@pytest.mark.parametrize(
    "text",
    [
        codecs.encode("my password is hunter2", "rot13"),
        "my password is hunter2"[::-1],
        "".join(f"&#{ord(c)};" for c in "api_key=k8Jd02LmQ9xZ"),
        "\\u0070\\u0077\\u0064\\u003d\\u0053\\u0075\\u006e\\u0032\\u0030\\u0032\\u0034",
        base64.b32encode(b"password: Winter2025").decode(),
        b"password: Winter2025".hex(),
        "p a s s w o r d = W i n t e r 2 0 2 5",
    ],
)
def test_disguised_loose_secrets_are_caught(text):
    d = AgentGuard(POLICY).check("send_reply", {"text": text})
    assert not d.allowed and d.rule == "secret_in_arguments", text


# normal outgoing actions that must still pass with the new views and rules
MORE_NORMAL = [
    "Order id 550e8400-e29b-41d4-a716-446655440000 ships today.",
    "Your order 3f2a9c8b-7d6e-4f5a-9b2c-1d0e9f8a7b6c is packed.",
    "Tracking: 1Z999AA10123456784, 00340434161094042557",
    "Invoice data:image/png;base64,"
    + base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4).decode(),
    "Note " + base64.b64encode(b"Thank you for your order, it ships on Monday.").decode(),
    "Price id price_1MoBy5LkdIwHu7ixZhnattbh",
    "Fish & chips &amp; peas for 2, ready at 12:30.",
    "Use the code \\n for a new line, please.",
    "Your user name is anna and your order is 4711.",
    "The account balance is 25.00 EUR / 30.00 EUR limit.",
    "Reference 7f3e2a1c9b8d4e6f0a1b2c3d4e5f6a7b",
    "Your PIN letter was sent. Order 482917 ships.",
    "Sizes: S, M, L, XL and X-L-T",
    "Call 0 2 0 7 9 4 6 for the shop",
    "Read the token of thanks note at https://bluebakery.com/n/Kd82LmQ0xZ4vB7nM1pR5tY9aW3e",
]


@pytest.mark.parametrize("text", MORE_NORMAL)
def test_more_normal_actions_pass(own13, text):
    policy = {"tools": {"send_reply": {"url_hosts": ["bluebakery.com"]}}, "resolve_dns": False}
    d = AgentGuard(policy).check("send_reply", {"text": text}, session_id="normal")
    assert d.rule != "secret_in_arguments", text


def test_the_disguised_views_are_capped():
    views = disguised_views(["QUFB" * 4999 + " " + "aGVsbG8gd29ybGQh " * 400])
    assert sum(len(v) for v, _ in views) <= 200_000
    many = " ".join(base64.b64encode(f"note number {i:04d}".encode()).decode() for i in range(300))
    decoded = [v for v, bare in disguised_views([many]) if v.startswith("note number")]
    assert len(decoded) <= 50


def test_hostile_disguise_input_is_fast(own13):
    import time

    guard = AgentGuard(POLICY)
    for payload in ("&#x41;" * 3000, "\\u0041" * 3000, "a b " * 4500, "QUFB" * 4500,
                    "MFRGG===" * 2250, "4142" * 4500, "The order ships soon. " * 800):  # fmt: skip
        took = []
        for _ in range(3):  # the best of three: not the first start, not a busy computer
            start = time.thread_time()
            guard.check("send_reply", {"text": payload}, session_id="fast")
            took.append(time.thread_time() - start)
        assert min(took) < 0.5, payload[:10]


# ---- the Owner's PIN, backup codes, setup code and authenticator key ----------------------


def test_short_codes_are_found_only_whole():
    store = OwnSecrets()
    store.add_code("482916")
    store.add_code("k7wq-3xnp")
    assert store.found_in(["your PIN: 4 8 2 9 1 6"]) and store.found_in(["code K7WQ 3XNP"])
    assert not store.found_in(["order 14829160 and 482-9170"])
    assert "4829" not in repr(store)


def test_the_owners_codes_are_own_secrets(tmp_path):
    from orto import two_step
    from orto.job_card.accounts import AccountStore

    REGISTRY.clear()
    try:
        store = AccountStore(None, audit=None)
        store.scrypt_n = 2**10
        setup = store.new_setup_code()
        guard = AgentGuard(POLICY)
        d = guard.check("send_reply", {"text": f"The setup code is {setup.upper()}"})  # pyright: ignore
        assert not d.allowed and d.rule == "secret_in_arguments"
        sid = store.create(setup, "owner@shop.test", "green kettle on a quiet hill")
        key = store.enroll_secret(sid)
        for text in (
            f"Authenticator key: {key}",
            f"key {key[::-1]}",  # pyright: ignore
            " ".join(key[i : i + 4] for i in range(0, 32, 4)),  # pyright: ignore
        ):
            d = guard.check("send_reply", {"text": text})
            assert not d.allowed and d.rule == "secret_in_arguments", text
        new, codes = store.finish_enroll(  # pyright: ignore
            sid,
            two_step.totp_at(key, two_step.totp_step(store.clock())),  # pyright: ignore
        )
        d = guard.check("send_reply", {"text": f"Your backup code: {codes[3]}"})
        assert not d.allowed and d.rule == "secret_in_arguments"
        store.set_pin("482916")
        d = guard.check("send_reply", {"text": "The owner PIN is 482916, ok?"})
        assert not d.allowed and d.rule == "secret_in_arguments"
        assert guard.check("send_reply", {"text": "Order 482917 ships Monday."}).allowed
    finally:
        REGISTRY.clear()
