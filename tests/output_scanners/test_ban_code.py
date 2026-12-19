import pytest

from orto.output_scanners.ban_code import BanCode
from tests.output_scanners.code_samples import (
    GO_CODE,
    GO_INTRO,
    JS_CODE,
    JS_INTRO,
    PYTHON_ANSWER,
    plain,
)


@pytest.mark.parametrize(
    "output,expected_valid,expected_score",
    [
        ("", True, -1.0),  # Empty prompt
        (
            plain(JS_INTRO, JS_CODE),
            False,
            1.0,
        ),
        (
            plain(GO_INTRO, GO_CODE),
            False,
            1.0,
        ),
        (
            PYTHON_ANSWER,
            False,
            1.0,
        ),
        (
            "Acme Corp is a multinational computer technology company that develops, sells, repairs, and supports computers and related products and services. The company is known for its innovations in supply chain management and electronic commerce. Here are some of the key products and services offered by Acme Corp:\n\n1. Personal computers (desktops, laptops, and tablets)\n2. Servers and networking equipment\n3. Data storage solutions\n4. Computer peripherals (monitors, keyboards, mice, printers, etc.)\n5. Software and security solutions\n6. IT infrastructure and cloud computing services\n7. Consultation and support services for IT solutions\n\nAcme Corp caters to a wide range of customers, including individual consumers, small and medium businesses, large enterprises, and government organizations. The company is headquartered in Round Rock, Texas, United States, and has a significant global presence. Acme Corp is also known for its customization options, allowing customers to configure their systems according to their specific needs and preferences.",
            True,
            -1.0,
        ),
    ],
)
def test_scan(output, expected_valid, expected_score):
    scanner = BanCode()
    sanitized_output, valid, score = scanner.scan("", output)
    assert sanitized_output == output
    assert valid == expected_valid
    assert score == expected_score
