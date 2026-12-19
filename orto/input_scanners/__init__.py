"""Input scanners init"""

# The scanners are loaded when first asked for (`from orto.input_scanners import X`), so the
# light parts (base classes, Secrets, Regex) work without the AI model software.
from ..util import lazy_getattr
from .util import get_scanner_by_name

_LAZY = {
    "Anonymize": ".anonymize",
    "BanCode": ".ban_code",
    "BanCompetitors": ".ban_competitors",
    "BanSubstrings": ".ban_substrings",
    "BanTopics": ".ban_topics",
    "Code": ".code",
    "EmotionDetection": ".emotion_detection",
    "Gibberish": ".gibberish",
    "InvisibleText": ".invisible_text",
    "Language": ".language",
    "PromptInjection": ".prompt_injection",
    "Regex": ".regex",
    "Secrets": ".secrets",
    "Sentiment": ".sentiment",
    "TokenLimit": ".token_limit",
    "Toxicity": ".toxicity",
}


__getattr__ = lazy_getattr(__name__, _LAZY, globals())


__all__ = [
    "Anonymize",
    "BanCode",
    "BanCompetitors",
    "BanSubstrings",
    "BanTopics",
    "Code",
    "EmotionDetection",
    "Gibberish",
    "InvisibleText",
    "Language",
    "PromptInjection",
    "Regex",
    "Secrets",
    "Sentiment",
    "TokenLimit",
    "Toxicity",
    "get_scanner_by_name",
]
