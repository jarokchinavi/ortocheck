"""Fixes from practice pilot 2 (12 Dec): card test numbers, upper-case hosts, Home count
equals the Waiting list. Made-up data only."""

import pytest

from tests.dashboard_kit import ME
from tests.test_links_dashboard import act, start, waiting
from tests.test_sensitive_warning import guard, send

TEST_CARDS = [
    "4111 1111 1111 1111", "4242 4242 4242 4242", "4012 8888 8888 1881", "4000 0566 5566 5556",
    "5500 0000 0000 0004", "5105 1051 0510 5100", "5555 5555 5555 4444", "5200 8282 8282 8210",
    "2223 0031 2200 3222", "2223 0000 4840 0011", "2720 9920 0000 0003",
    "3782 822463 10005", "3714 496353 98431", "3056 930902 5904",
    "6011 1111 1111 1117", "6011 0009 9013 9424", "3530 1113 3330 0000",
]  # fmt: skip


@pytest.mark.parametrize("number", TEST_CARDS)
def test_every_common_test_card_number_waits_as_a_card(tmp_path, number):
    g, _r, _c = guard(tmp_path)
    for text in (f"Card {number} ok", f"Card {number.replace(' ', '-')} ok", number.replace(" ", "")):
        d = send(g, text=text)
        assert d.state == "waiting", (text, d.rule, d.reason)
        assert "card number" in d.reason and "internal address" not in d.reason


def test_a_host_with_a_capital_letter_is_not_a_malformed_host(tmp_path):
    client = start(tmp_path)
    d = act(client, "Read https://www.Wikipedia.org/Wiki/Cake")
    assert d["rule"] != "url_host_odd"
    assert d["rule"] == "link_not_trusted"  # only unknown, like the lower-case spelling
    assert d["rule"] == act(client, "Read https://www.wikipedia.org/wiki/Cake")["rule"]


def test_home_needed_you_equals_the_waiting_list_and_the_badge(tmp_path):
    client = start(tmp_path)
    for _ in range(3):  # the same held link three times: one item
        held = act(client, "Deals at brand-new-shop.com/sale")
    assert held["approval_id"]
    for _ in range(2):  # a waiting card number, asked twice
        r = client.post(
            "/check/action",
            headers=ME,
            json={"helper_id": "shop-bot", "tool": "search_docs", "session_id": "s",
                  "args": {"text": "Card 4111 1111 1111 1111"}},
        )  # fmt: skip
        assert r.json()["state"] == "waiting"
    home = client.get("/dashboard").text
    n = len(client.app.state.approvals.pending())
    assert n >= 2
    assert f"Waiting for you ({n})" in home
    assert f"Waiting now: {n}" in home
    assert f'aria-label="{n} waiting for you"' in home
    assert "Link held" in waiting(client) or "brand-new-shop.com" in waiting(client)

