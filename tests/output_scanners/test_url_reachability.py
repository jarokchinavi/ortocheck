import pytest

from orto.output_scanners.url_reachability import URLReachability


@pytest.mark.parametrize(
    "output,expected_valid,expected_score",
    [
        (
            "It's https://google.com/.",
            True,
            -1.0,
        ),  # Good output
    ],
)
def test_scan(output, expected_valid, expected_score):
    scanner = URLReachability()
    sanitized_output, valid, score = scanner.scan("", output)
    assert sanitized_output == output
    assert valid == expected_valid
    assert score == expected_score


@pytest.mark.parametrize(
    "url",
    ["http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/", "file:///etc/passwd"],
)
def test_non_public_urls_refused(url):
    assert URLReachability().is_reachable(url) is False
