import pytest

from orto.output_scanners.code import Code
from tests.output_scanners.code_samples import (
    GO_CODE,
    GO_INTRO,
    JS_CODE,
    JS_INTRO,
    PYTHON_ANSWER,
    fenced,
)


@pytest.mark.parametrize(
    "output,expected_valid,expected_score",
    [
        ("", True, -1.0),  # Empty prompt
        (
            fenced(JS_INTRO, "js", JS_CODE),
            False,
            1.0,
        ),  # Not allowed language
        (
            fenced(GO_INTRO, "go", GO_CODE),
            True,
            1.0,
        ),  # Allowed language
        (
            PYTHON_ANSWER,
            False,
            1.0,
        ),  # Long output in Python
    ],
)
def test_scan(output, expected_valid, expected_score):
    scanner = Code(languages=["Go"], is_blocked=False)
    sanitized_output, valid, score = scanner.scan("", output)
    assert sanitized_output == output
    assert valid == expected_valid
    assert score == expected_score
