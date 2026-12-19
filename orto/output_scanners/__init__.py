"""LLM output scanners init"""

# The scanners are loaded when first asked for (`from orto.output_scanners import X`), so the
# light parts (base classes, Secrets, Regex) work without the AI model software.
from ..util import lazy_getattr
from .util import get_scanner_by_name

_LAZY = {
    "BanCode": ".ban_code",
    "BanCompetitors": ".ban_competitors",
    "BanSubstrings": ".ban_substrings",
    "BanTopics": ".ban_topics",
    "Bias": ".bias",
    "Code": ".code",
    "Deanonymize": ".deanonymize",
    "EmotionDetection": ".emotion_detection",
    "FactualConsistency": ".factual_consistency",
    "Gibberish": ".gibberish",
    "JSON": ".json",
    "Language": ".language",
    "LanguageSame": ".language_same",
    "MaliciousURLs": ".malicious_urls",
    "NoRefusal": ".no_refusal",
    "NoRefusalLight": ".no_refusal",
    "PrivateData": ".private_data",
    "ReadingTime": ".reading_time",
    "Regex": ".regex",
    "Relevance": ".relevance",
    "Sensitive": ".sensitive",
    "Sentiment": ".sentiment",
    "Toxicity": ".toxicity",
    "URLReachability": ".url_reachability",
}


__getattr__ = lazy_getattr(__name__, _LAZY, globals())


__all__ = [
    "BanCode",
    "BanCompetitors",
    "BanSubstrings",
    "BanTopics",
    "Bias",
    "Code",
    "Deanonymize",
    "EmotionDetection",
    "JSON",
    "Language",
    "LanguageSame",
    "MaliciousURLs",
    "NoRefusal",
    "PrivateData",
    "NoRefusalLight",
    "ReadingTime",
    "FactualConsistency",
    "Gibberish",
    "Regex",
    "Relevance",
    "Sensitive",
    "Sentiment",
    "Toxicity",
    "URLReachability",
    "get_scanner_by_name",
]
