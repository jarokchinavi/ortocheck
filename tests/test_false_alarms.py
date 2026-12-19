"""Dec 12 false alarms: phone numbers without '+', decimal-comma prices, page names in links.
Made-up data only."""

import pytest

from orto.agent_guard import AgentGuard
from orto.agent_guard.links import LinkChecker

POLICY = {"tools": {"send_reply": {"kind": "plain"}, "search_docs": {}}}

NORMAL = [
    "Call us on 030 12345678",
    "Phone 06-12345678 please",
    "Ring (555) 123-4567 today",
    "020 7946 0321",
    "0207 946 0321",
    "07700 900222",
    "06 12 34 56 78",
    "(020) 7946-0111",
    "0044 20 7946 0321",
    "0201234567",
    "Total 18,00 EUR",
    "Total 22,00 EUR",
    "Total 55,00 EUR",
    "Price 1.234,56 EUR",
    "Price 1,250.00 EUR",
    "Price 250.00 EUR",
    "Price 99,00",
    "Booking at 07:30 for O'Neil",
    "Booking at 10:30 for Smith",
    "Open 09:00-17:00",
    "Order 12345678 shipped",
    "Version 2.4.1 is out",
    "Pay 3,50 EUR and 0,00 EUR",
    "Room 0123 on floor 04",
    "Call +44 20 7946 0000",
    "Call +31 6 12345678",
    "Weight 12,5 kg",
    "Tel. 0800 123 4567",
    "Tel. 089/123456",
    "Discount 15,00 and 00,50",
]

INTERNAL = [
    "192.168.1.1",
    "10.0.0.5",
    "127.0.0.1",
    "http://192.168.1.1/admin",
    "http://10.0.0.5:8080/",
    "http://127.0.0.1/",
    "localhost:8080",
    "169.254.169.254",
    "172.16.0.1",
    "2130706433",
    "0x7f000001",
    "0177.0.0.1",
    "127.1",
    "0x7f.1",
    "http://[::1]/",
    "internal.local",
    "10.0.0.1.",
    "192.168.0.10:3000",
    "see 10.1.2.3 now",
    "connect to 172.31.255.254",
]


@pytest.fixture
def guard():
    return AgentGuard(POLICY)


@pytest.mark.parametrize("text", NORMAL)
def test_normal_texts_pass(guard, text):
    d = guard.check("send_reply", {"text": text})
    assert d.allowed, (text, d.reason)


@pytest.mark.parametrize("text", INTERNAL)
def test_internal_addresses_still_blocked(guard, text):
    d = guard.check("send_reply", {"text": text})
    assert not d.allowed, text


def test_real_public_ip_in_link_position_blocked_by_link_check():
    c = LinkChecker(allowed=["dhl.com"])
    found, _, _ = c.check_only_mine("go to http://1.2.3.4/login now", ["dhl.com"])
    assert found is not None and found.verdict == "block"


@pytest.mark.parametrize(
    "text",
    [
        "https://www.dhl.com/en/express/tracking.html?AWB=123",
        "https://www.dhl.com/track/status.php?id=1",
        "https://dhl.com/a/b/invoice.pdf",
        "https://dhl.com/x/page.aspx?a=1",
        "https://dhl.com/x/page.htm",
    ],
)
def test_page_name_in_path_is_not_a_website(text):
    c = LinkChecker(allowed=["dhl.com"])
    found, not_trusted, _ = c.check_only_mine("see " + text, ["dhl.com"])
    assert found is None and not_trusted == []


def test_other_host_in_path_still_found():
    c = LinkChecker(allowed=["dhl.com"])
    found, not_trusted, _ = c.check_only_mine("http://dhl.com/a/evil.com", ["dhl.com"])
    assert not_trusted == ["evil.com"]
