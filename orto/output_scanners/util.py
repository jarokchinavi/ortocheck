from __future__ import annotations

from typing import Dict, Optional

from orto.util import scanner_by_name

from .base import Scanner

_SCANNER_NAMES = frozenset(
    {
        "BanCode",
        "BanCompetitors",
        "BanSubstrings",
        "BanTopics",
        "Bias",
        "Deanonymize",
        "FactualConsistency",
        "Gibberish",
        "JSON",
        "Language",
        "LanguageSame",
        "Code",
        "MaliciousURLs",
        "NoRefusal",
        "NoRefusalLight",
        "PrivateData",
        "ReadingTime",
        "Regex",
        "Relevance",
        "Sensitive",
        "Sentiment",
        "Toxicity",
        "URLReachability",
    }
)


def get_scanner_by_name(scanner_name: str, scanner_config: Optional[Dict] = None) -> Scanner:
    """
    Get scanner by name.

    Parameters:
        scanner_name (str): Name of scanner.
        scanner_config (Optional[Dict], optional): Scanner configuration. Defaults to None.

    Raises:
        ValueError: If scanner name is unknown.
    """
    return scanner_by_name(
        __package__, _SCANNER_NAMES, "NoRefusalLight", scanner_name, scanner_config, "!"
    )
