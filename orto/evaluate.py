from __future__ import annotations

import time

from .input_scanners.base import Scanner as InputScanner
from .output_scanners.base import Scanner as OutputScanner
from .util import get_logger

"""
This file contains main functionality for scanning both prompts and outputs of Large Language Models (LLMs).
There are two primary functions: 'scan_prompt' and 'scan_output'.
Each function takes a list of scanner objects and applies each scanner to the input string(s).

An Scanner in this context is an object of a class that inherits from either `input_scanners.Scanner` or `output_scanners.Scanner` base classes.
These base classes define an `scan` method that takes in a string and returns a processed string and a boolean value indicating the validity of the input string.

These functions return the processed string after all scanners have been applied, along with a dictionary mapping the name of each scanner to its validity result.
"""

LOGGER = get_logger()


def _record(scanner, is_valid, risk_score, elapsed_time_scanner, results_valid, results_score):
    """Debug-log one scanner's run and store its result under the scanner's name."""
    name = type(scanner).__name__
    LOGGER.debug(
        "Scanner completed",
        scanner=name,
        is_valid=is_valid,
        elapsed_time_seconds=round(elapsed_time_scanner, 6),
    )
    results_valid[name] = is_valid
    results_score[name] = risk_score


def scan_prompt(
    scanners: list[InputScanner], prompt: str, fail_fast: bool = False
) -> tuple[str, dict[str, bool], dict[str, float]]:
    """
    Scans a given prompt using the provided scanners.

    Args:
        scanners: A list of scanner objects. Each scanner should be an instance of a class that inherits from `Scanner`.
        prompt: The input prompt string to be scanned.
        fail_fast: A boolean value indicating whether to stop scanning after the first scanner fails.

    Returns:
        A tuple containing:
            - The processed prompt string after applying all scanners.
            - A dictionary mapping scanner names to boolean values indicating whether the input prompt is valid according to each scanner.
            - A dictionary mapping scanner names to float values of risk scores, where 0 is no risk, and 1 is high risk.
    """

    sanitized_prompt = prompt
    results_valid = {}
    results_score = {}

    if len(scanners) == 0 or prompt.strip() == "":
        return sanitized_prompt, results_valid, results_score

    start_time = time.time()
    for scanner in scanners:
        start_time_scanner = time.time()
        sanitized_prompt, is_valid, risk_score = scanner.scan(sanitized_prompt)
        elapsed_time_scanner = time.time() - start_time_scanner

        _record(scanner, is_valid, risk_score, elapsed_time_scanner, results_valid, results_score)
        if fail_fast and not is_valid:
            break

    elapsed_time = time.time() - start_time
    LOGGER.info(
        "Scanned prompt",
        scores=results_score,
        elapsed_time_seconds=round(elapsed_time, 6),
    )

    return sanitized_prompt, results_valid, results_score


def scan_output(
    scanners: list[OutputScanner], prompt: str, output: str, fail_fast: bool = False
) -> tuple[str, dict[str, bool], dict[str, float]]:
    """
    Scans a given output of a large language model using the provided scanners.

    Args:
        scanners: A list of scanner objects. Each scanner should be an instance of a class that inherits from `Scanner`.
        prompt: The input prompt string that produced the output.
        output: The output string to be scanned.
        fail_fast: A boolean value indicating whether to stop scanning after the first scanner fails.

    Returns:
        A tuple containing:
            - The processed output string after applying all scanners.
            - A dictionary mapping scanner names to boolean values indicating whether the output is valid according to each scanner.
            - A dictionary mapping scanner names to float values of risk scores, where 0 is no risk, and 1 is high risk.
    """

    sanitized_output = output
    results_valid = {}
    results_score = {}

    if len(scanners) == 0 or output is None or output.strip() == "":
        return sanitized_output, results_valid, results_score

    # Checking scanners run first, in order, and never see what cleaning scanners blanked
    # (blanking must not hide anything from a check). Cleaning scanners then run, one after
    # another, on that text; only their result goes into the returned text.
    checks = [s for s in scanners if not cleans_output(s)]
    cleaners = [s for s in scanners if cleans_output(s)]
    start_time = time.time()
    for scanner in checks + cleaners:
        start_time_scanner = time.time()
        sanitized_output, is_valid, risk_score = scanner.scan(prompt, sanitized_output)
        elapsed_time_scanner = time.time() - start_time_scanner

        _record(scanner, is_valid, risk_score, elapsed_time_scanner, results_valid, results_score)
        if fail_fast and not is_valid and not cleans_output(scanner):
            break  # only a checking scanner stops early

    order = [type(s).__name__ for s in scanners]
    results_valid = {n: results_valid[n] for n in dict.fromkeys(order) if n in results_valid}
    results_score = {n: results_score[n] for n in results_valid}
    elapsed_time = time.time() - start_time
    LOGGER.info(
        "Scanned output",
        scores=results_score,
        elapsed_time_seconds=round(elapsed_time, 6),
    )

    return sanitized_output, results_valid, results_score


def cleans_output(scanner: OutputScanner) -> bool:
    """True for an output scanner that blanks what it finds (PrivateData, Sensitive with
    redact=True): its finding alone does not need a whole block."""
    return getattr(scanner, "cleans_output", False) is True


def output_state(
    scanners: list[OutputScanner],
    results_valid: dict[str, bool],
    output: str,
    sanitized_output: str,
) -> str:
    """'allowed'; 'cleaned' (only cleaning scanners found something and the text was
    changed: show sanitized_output); or 'blocked' (any other scanner failed)."""
    failed = [name for name, valid in results_valid.items() if not valid]
    if not failed:
        return "allowed"
    if only_cleaners_failed(scanners, failed) and sanitized_output != output:
        return "cleaned"
    return "blocked"


def only_cleaners_failed(scanners: list[OutputScanner], failed: list[str]) -> bool:
    """Is every failed scanner name (all scanners with that name) a cleaning scanner?"""
    for name in failed:
        same = [s for s in scanners if type(s).__name__ == name]
        if not same or not all(cleans_output(s) for s in same):
            return False
    return True
