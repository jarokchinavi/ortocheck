from __future__ import annotations

from orto.util import scanner_by_name

from .base import Scanner

_SCANNER_NAMES = frozenset(
    {
        "Anonymize",
        "BanCode",
        "BanCompetitors",
        "BanSubstrings",
        "BanTopics",
        "Code",
        "Gibberish",
        "InvisibleText",
        "Language",
        "PromptInjection",
        "Regex",
        "Secrets",
        "Sentiment",
        "TokenLimit",
        "Toxicity",
    }
)


def get_scanner_by_name(scanner_name: str, scanner_config: dict | None = None) -> Scanner:
    """
    Returns a scanner by name.

    Parameters:
        scanner_name (str): The name of the scanner.
        scanner_config (Optional[Dict], optional): The configuration for the scanner. Defaults to None.

    Raises:
        ValueError: If the scanner name is unknown.
    """
    return scanner_by_name(
        __package__, _SCANNER_NAMES, "InvisibleText", scanner_name, scanner_config
    )
