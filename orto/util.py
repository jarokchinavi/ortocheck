from __future__ import annotations

import hashlib
import importlib
import logging
import os
import re
import sys
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, TextIO, cast

import structlog

LOGGER = structlog.getLogger(__name__)

if TYPE_CHECKING:
    import torch

"""
This file contains utility functions.
This is meant for internal use and not part of the public API.
"""

LOG_LEVELS = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
EXTERNAL_LOGGERS = {
    "transformers",
    "presidio-analyzer",
}
CHUNK = NamedTuple("CHUNKS", [("start", int), ("end", int)])


# Allow-list of log fields that never carry user text. Every OTHER field (prompts,
# outputs, matches, URLs, errors, ...) is replaced by length + short hash unless
# ORTO_LOG_CONTENT=1 is set explicitly. New fields are therefore redacted by default.
SAFE_LOG_KEYS = frozenset(
    {
        "event", "level", "log_level", "timestamp", "logger", "exc_info", "stack_info",
        "scanner", "scanners", "rule", "tool", "is_valid", "risk_score", "score", "scores",
        "threshold", "highest_score", "injection_score", "sentiment_score", "similarity_score",
        "score_reduction", "elapsed_time_seconds", "len", "length", "num_found",
        "num_required_elements", "num_tokens", "num_total", "num_valid", "device", "model",
        "model_max_length", "file_name", "group_name", "label", "language_name", "languages",
        "common_languages", "default_entities", "default_entity_types", "emotions",
        "secret_types", "reading_time_minutes", "max_reading_time_minutes",
        "exception_status_code", "error_type",
    }
)  # fmt: skip


def redact_content(_logger: Any, _method: str, event_dict: dict) -> dict:
    """structlog processor: hide every non-allow-listed field unless ORTO_LOG_CONTENT=1."""
    if os.environ.get("ORTO_LOG_CONTENT") == "1":
        return event_dict
    for key in [k for k in event_dict if k not in SAFE_LOG_KEYS]:
        raw = str(event_dict[key])
        digest = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:8]
        event_dict[key] = f"<redacted len={len(raw)} sha256={digest}>"
    return event_dict


def configure_logger(
    log_level: LOG_LEVELS = "INFO",
    render_json: bool = False,
    stream: TextIO = sys.stdout,
):
    """
    Configures the logger for the package.

    Args:
        log_level: The log level to use for the logger. It should be one of the following strings:
            "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL".
        render_json: Whether to render log messages in JSON format. Default is False.
        stream: The stream to write log messages to. Default is sys.stdout.
    """
    logging.basicConfig(
        format="%(message)s",
        level=log_level,
        stream=stream,
    )

    log_level_to_int = {
        "CRITICAL": logging.CRITICAL,
        "FATAL": logging.FATAL,
        "ERROR": logging.ERROR,
        "WARN": logging.WARNING,
        "WARNING": logging.WARNING,
        "INFO": logging.INFO,
        "DEBUG": logging.DEBUG,
        "NOTSET": logging.NOTSET,
    }

    render_processors = [structlog.dev.ConsoleRenderer()]
    if render_json:
        render_processors = [structlog.processors.JSONRenderer()]

    structlog.configure(
        context_class=dict,
        wrapper_class=structlog.make_filtering_bound_logger(log_level_to_int[log_level]),
        logger_factory=structlog.PrintLoggerFactory(stream),
        cache_logger_on_first_use=False,
        processors=[
            structlog.contextvars.merge_contextvars,
            redact_content,
            structlog.processors.add_log_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.processors.StackInfoRenderer(),
            structlog.dev.set_exc_info,
            structlog.processors.format_exc_info,
            structlog.processors.UnicodeDecoder(),
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.dict_tracebacks,
        ]
        + render_processors,
    )
    for log_name in EXTERNAL_LOGGERS:
        logging.getLogger(log_name).setLevel(logging.WARNING)


def _get_library_name() -> str:
    return __name__.split(".")[0]


def get_logger(name: str | None = None) -> Any:
    """
    Return a logger with the specified name.
    """

    if name is None:
        name = _get_library_name()

    return structlog.getLogger(name)


# Detect pytorch device
@lru_cache(maxsize=None)  # Unbounded cache
def device():
    torch = cast("torch", lazy_load_dep("torch"))
    if torch.cuda.is_available():
        return torch.device("cuda:0")
    elif torch.backends.mps.is_available():
        return torch.device("mps")

    return torch.device("cpu")


def lazy_load_dep(import_name: str, package_name: str | None = None):
    """Helper function to lazily load optional dependencies. If the dependency is not
    present, the function will raise an error _when used_.

    NOTE: This wrapper adds a warning message at import time.
    """

    if package_name is None:
        package_name = import_name

    spec = importlib.util.find_spec(import_name)  # type: ignore
    if spec is None:
        LOGGER.warning(
            f"Optional feature dependent on missing package: {import_name} was initialized.\n"
            f"Use `pip install {package_name}` to install the package if running locally."
        )

    return importlib.import_module(import_name)


def calculate_risk_score(score: float, threshold: float) -> float:
    """
    Calculate the risk score based on the threshold. The risk score is a value between -1 and 1.
    Before the threshold, the risk score is negative and after the threshold, the risk score is positive.
    """
    if score > threshold:
        risk_score = round((score - threshold) / (1 - threshold), 1)
    else:
        risk_score = round((score - threshold) / threshold, 1)

    return min(max(risk_score, -1), 1)


def chunk_text(text: str, chunk_size: int) -> list[str]:
    text = text.strip()
    return [text[i : i + chunk_size] for i in range(0, len(text), chunk_size)]


_SENTENCE_ENDS = frozenset(".!?\"')]}\u201d\u2019")
_ABBREVIATIONS = frozenset({"mr", "mrs", "ms", "dr", "prof", "sr", "jr", "st", "vs", "etc", "e.g", "i.e", "fig", "no"})  # fmt: skip


def _is_abbreviation(text: str, dot: int) -> bool:
    """Is the word just before text[dot] == "." a short form such as "Dr" or "e.g"?"""
    start = dot
    while start > 0 and dot - start < 6 and (text[start - 1].isalpha() or text[start - 1] == "."):
        start -= 1
    word = text[start:dot].lower()
    return len(word) == 1 or word in _ABBREVIATIONS


def _simple_sentences(text: str) -> list[str]:
    """Built-in sentence splitter (one linear pass): ends at . ! ? followed by a space, and
    at blank lines."""
    parts, start, i, n = [], 0, 0, len(text)
    while i < n:
        char = text[i]
        if char in ".!?":
            end = i + 1
            while end < n and text[end] in _SENTENCE_ENDS:
                end += 1
            short_form = char == "." and end == i + 1 and _is_abbreviation(text, i)
            if (end == n or text[end].isspace()) and not short_form:
                parts.append(text[start:end])
                start = end
            i = end
        elif char == "\n" and text.startswith("\n", i + 1):
            parts.append(text[start:i])
            start = i = i + 2
        else:
            i += 1
    parts.append(text[start:])
    return [part.strip() for part in parts if part.strip()]


def split_text_by_sentences(text: str) -> list[str]:
    """Sentences of the text. Uses NLTK's punkt data when it is already installed. Orto never
    downloads it at run time (that would fetch files from outside PyPI and Hugging Face, and
    fails offline); without it a simple built-in splitter is used."""
    try:
        nltk = lazy_load_dep("nltk")
        nltk.data.find("tokenizers/punkt_tab")
    except (ImportError, LookupError):
        return _simple_sentences(text)
    return nltk.sent_tokenize(text.strip())


def split_text_to_word_chunks(
    input_length: int, chunk_length: int, overlap_length: int
) -> list[CHUNK]:
    """The function calculates chunks of text with size chunk_length. Each chunk has overlap_length number of
    words to create context and continuity for the model

    :param input_length: Length of input_ids for a given text
    :type input_length: int
    :param chunk_length: Length of each chunk of input_ids.
    Should match the max input length of the transformer model
    :type chunk_length: int
    :param overlap_length: Number of overlapping words in each chunk
    :type overlap_length: int
    :return: List of start and end positions for individual text chunks
    :rtype: list[List]
    """
    if input_length < chunk_length:
        return [CHUNK(0, input_length)]
    if chunk_length <= overlap_length:
        LOGGER.warning(
            "overlap_length should be shorter than chunk_length, setting overlap_length to by half of chunk_length"
        )
        overlap_length = chunk_length // 2
    return [
        CHUNK(i, min([i + chunk_length, input_length]))
        for i in range(0, input_length - overlap_length, chunk_length - overlap_length)
    ]


def truncate_tokens_head_tail(tokens, max_length=512, head_length=128, tail_length=382):
    if len(tokens) > max_length:
        head_tokens = tokens[:head_length]
        tail_tokens = tokens[-tail_length:]
        tokens = head_tokens + tail_tokens
    return tokens


url_pattern = re.compile(
    r"http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+"
)


def extract_urls(text: str) -> list[str]:
    """
    Extracts URLs from the given text.
    """
    return url_pattern.findall(text)


def remove_markdown(text):
    # Patterns to remove Markdown elements but keep text inside ** and *
    patterns = [
        r"\*\*([^\*]+)\*\*",  # Bold, preserves text inside
        r"\*([^\*]+)\*",  # Italic, preserves text inside
        r"\!\[[^\]]+\]\([^\)]+\)",  # Images
        r"\[[^\]]+\]\([^\)]+\)",  # Links
        r"\#{1,6}\s",  # Headers
        r"\>+",  # Blockquotes
        r"`{1,3}[^`]+`{1,3}",  # Inline code and code blocks
        r"\n{2,}",  # Multiple newlines
    ]

    clean_text = text
    for pattern in patterns:
        # Use substitution to preserve the text inside ** and *
        if r"([^\*]+)" in pattern:
            clean_text = re.sub(pattern, r"\1", clean_text)
        else:
            clean_text = re.sub(pattern, "", clean_text)

    # Extra cleanup for simpler elements
    clean_text = re.sub(r"\*|\_|\`", "", clean_text)

    return clean_text.strip()


def scanner_by_name(
    package: str,
    names: frozenset[str],
    no_config: str,
    scanner_name: str,
    scanner_config: dict | None,
    error_end: str = "",
) -> Any:
    """A scanner built from its name (one of `names`, taken from `package`).

    no_config: the one scanner that takes no configuration. ValueError if the name is unknown.
    """
    if scanner_name not in names:
        raise ValueError(f"Unknown scanner name: {scanner_name}{error_end}")
    scanner_class = getattr(importlib.import_module(package), scanner_name)
    if scanner_name == no_config:
        return scanner_class()
    return scanner_class(**(scanner_config or {}))


def lazy_getattr(package: str, modules: dict[str, str], globals_: dict) -> Any:
    """A module-level __getattr__ (PEP 562): `name` is imported from its module in `modules` the
    first time it is asked for, then kept in the package's globals."""

    def __getattr__(name: str) -> Any:
        if name in modules:
            value = getattr(importlib.import_module(modules[name], package), name)
            globals_[name] = value
            return value
        raise AttributeError(f"module {package!r} has no attribute {name!r}")

    return __getattr__


# ---- the message checks (heavy AI software) are optional --------------------------------------
# Checks that need no AI model: they work in a Guard-only install (pip install orto).
LIGHT_CHECKS = {
    "input": frozenset({"Secrets", "Regex", "BanSubstrings", "InvisibleText"}),
    "output": frozenset(
        {"PrivateData", "Regex", "BanSubstrings", "JSON", "ReadingTime", "URLReachability"}
    ),
}


def message_checks_installed() -> bool:
    """Is the software the model-based message checks need (torch, transformers) installed?
    It comes with `pip install "orto[checks]"` (or install.sh --with-checks)."""
    import importlib.util

    return all(importlib.util.find_spec(m) is not None for m in ("torch", "transformers"))


def needs_message_checks(side: str, scanner_type: str) -> bool:
    """True when this check needs the message-check software (side: "input" or "output")."""
    return scanner_type not in LIGHT_CHECKS[side]
