"""D5b repair round, money: an amount hidden in odd shapes on a plain action is found and
never goes through without a person (fail closed). Made-up data only."""

import json

import pytest

from orto.agent_guard import AgentGuard
from orto.job_card import JobCard
from orto.job_card.rules import money_in_args
from tests.test_restart_and_retention import BASE, HEAD, MONEY

SMUGGLED = [
    {"amount_due": 300, "currency": "EUR"},
    {"amount_minor": 30000, "currency": "EUR"},
    {"unit_amount_decimal": "300", "currency": "EUR"},
    {"unitAmountDecimal": "300", "currency": "EUR"},
    {"amt": 300, "currency": "EUR"},
    {"balance": 300, "currency": "EUR"},
    {"price_eur": 300},
    {"amount": 300, "currency": ["EUR"]},
    {"amount": 300, "currency": {"code": "EUR"}},
    {"amount": 300, "unit": "EUR"},
    {"amount": [300], "currency": "EUR"},
    {"amount": "３００", "currency": "EUR"},
    {"amount": "٣٠٠", "currency": "EUR"},
    {"amount": "3e2", "currency": "EUR"},
    {"amount": "300 euros"},
    {"body": json.dumps({"amount": 300, "currency": "EUR"})},
    {"body": json.dumps({"x": json.dumps({"amount": 300, "currency": "EUR"})})},
    {"аmount": 300, "currency": "EUR"},  # Cyrillic a
    {"amount": 300, "сurrency": "EUR"},  # Cyrillic c
    {"service_fee": 300, "currency": "EUR"},
]


@pytest.mark.parametrize("args", SMUGGLED)
def test_smuggled_money_is_found(args):
    assert money_in_args({"ticket": "T-1", **args})


@pytest.mark.parametrize("args", SMUGGLED + [{"amount": 300}, {"total": "300"}])
def test_smuggled_money_on_a_plain_action_never_goes_through(tmp_path, args):
    g = AgentGuard(
        BASE,
        job_card=JobCard.parse(HEAD.format(mode="enforce") + MONEY),
        money_store=str(tmp_path / "m.db"),
        approval_store=str(tmp_path / "a.db"),
        limit_store=str(tmp_path / "l.db"),
    )
    d = g.check("update_ticket", {"ticket": "T-1", **args})
    assert not d.allowed


@pytest.mark.parametrize(
    "args, strict, money",
    [
        ({"amount": 300}, False, False),  # no currency, card without money rules
        ({"amount": 300}, True, True),  # a card with money rules: money (it waits)
        ({"ticket": "T-1", "status": "done"}, True, False),
        ({"summary": "hello", "currency": "EUR"}, False, False),
        ({"query": "refund 12 EUR"}, True, False),  # free text is not an amount argument
        ({"note": "{not json"}, True, False),
        ({"body": "x" * 10}, True, False),
        ({"body": "{" + "x" * (70 * 1024) + "}"}, False, True),  # too big to look into
        ({"größe": "L"}, False, False),
        ({"größe": 3}, False, True),  # a number under a name that is not plain letters
    ],
)
def test_money_detection_edges(args, strict, money):
    assert money_in_args(args, strict) is money
