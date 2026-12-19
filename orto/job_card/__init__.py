"""Assistant rules: keeps one AI assistant to the job it was hired for (narrows the base policy)."""

from .card import MONEY_NAMES, PATTERNS_HELP, JobCard, JobCardError

__all__ = ["JobCard", "JobCardError", "MONEY_NAMES", "PATTERNS_HELP"]
