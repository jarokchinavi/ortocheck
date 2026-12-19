"""After a store reset, money waits (rules review finding 10, Owner Dec 7).

`python -m orto reset-store <name> --yes-i-am-sure` starts one store fresh on purpose. For
a money or trust store (MONEY_TRUST_STORES: money limits, money day totals, trusted payees,
trusted websites, the record of the rules files) the protections it held are gone: a
person's lowered limits, waiting raises, the payee and website lists. So, until the owner
has looked at the money limits again:

- every money action of every assistant waits for a person's Yes (PIN on the dashboard),
  also within the AI-alone limits; the hard limits still block on top;
- at the next start Orto ends every dashboard login and forgets every remembered device,
  so the next login needs the password + an authenticator code (a PIN unlock is not
  enough); an alert goes out and the logbook gets a record (rule money_hold_started);
- the dashboard shows "Check and save your money limits" until the limits of every
  assistant that moves money were saved (rule money_limits_checked, per assistant).

Everything is read from the logbook: the reset record (rule store_reset, check "store")
and the records written here (check "store") are never removed by the logbook cleanup, so
the hold survives restarts and works the same in every worker. Without a logbook Orto
cannot tell a reset from a first start (and `reset-store --no-logbook` writes nothing).
"""

from __future__ import annotations

from typing import Any

from orto.audit import AuditRecord, register_reasons
from orto.util import get_logger

from .alerts import call_hook

LOGGER = get_logger()

MONEY_TRUST_STORES = ("limits", "money", "payees", "supplier_limits", "sites", "card_changes")
HOLD_RULE = "money_hold_started"
CHECKED_RULE = "money_limits_checked"
HOLD_STARTED = (
    "A money or trust store was reset: every money action waits for a person's Yes until "
    "the money limits are saved again; every dashboard login ended and remembered devices "
    "were forgotten."
)
LIMITS_CHECKED = (
    "A person checked and saved an assistant's money limits after a store reset; its money "
    "actions follow the limits again."
)
BANNER = (
    "Check and save your money limits: a money or trust store was reset, so every payment "
    "and refund waits for your Yes until you save the limits of each assistant again."
)
register_reasons([HOLD_STARTED, LIMITS_CHECKED])


def _usable(audit: Any) -> bool:
    return audit is not None and hasattr(audit, "newest_seq")


def reset_seq(audit: Any) -> int | None:
    """seq of the newest reset of a money or trust store in the logbook, else None."""
    if not _usable(audit):
        return None
    return audit.newest_seq("store_reset", MONEY_TRUST_STORES)


def is_held(audit: Any, helper: str) -> bool:
    """Do this assistant's money actions wait for a person (reset newer than its last
    check of the limits)? A logbook that cannot be read: True (fail closed)."""
    if not _usable(audit):
        return False
    try:
        reset = reset_seq(audit)
        if reset is None:
            return False
        checked = audit.newest_seq(CHECKED_RULE, helper_id=str(helper))
        return checked is None or checked < reset
    except Exception as exc:  # noqa: BLE001 (fail closed)
        LOGGER.error("Store reset check failed", error_type=type(exc).__name__)
        return True


def held(audit: Any, helpers: Any) -> list[str]:
    """The assistants (of `helpers`) whose money still waits after a reset."""
    return [h for h in helpers if is_held(audit, h)]


def mark_checked(audit: Any, helper: str, job: str | None = None) -> None:
    """The owner saved this assistant's money limits after a reset. Raises if the logbook
    cannot be written (the hold then stays: fail closed)."""
    if not _usable(audit):
        return
    audit.write(
        AuditRecord(
            check="store", allowed=True, reason=LIMITS_CHECKED, rule=CHECKED_RULE,
            subject=str(helper), helper_id=str(helper), job_id=job,
        )
    )  # fmt: skip


def start_hold(audit: Any, accounts: Any = None, alerts: Any = None) -> bool:
    """At start: once per reset, end every dashboard login, forget every remembered device,
    write the logbook record and send an alert. True when it was done now."""
    if not _usable(audit):
        return False
    reset = reset_seq(audit)
    if reset is None:
        return False
    started = audit.newest_seq(HOLD_RULE)
    if started is not None and started > reset:
        return False
    if accounts is not None:
        accounts.end_all_after_reset()  # raises if the account store is damaged
    audit.write(
        AuditRecord(
            check="store", allowed=False, reason=HOLD_STARTED, rule=HOLD_RULE, subject="all"
        )
    )
    LOGGER.warning(
        "A money or trust store was reset: every money action waits for a person until the "
        "money limits are saved again on the dashboard"
    )
    call_hook(alerts, "store_reset")
    return True
