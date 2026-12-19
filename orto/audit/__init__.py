"""Logbook (audit log): one tamper-evident record per decision, without user text."""

from .log import (
    AuditLog,
    AuditRecord,
    OlderStoreError,
    open_audit,
    record_decision,
    register_reasons,
)

__all__ = [
    "AuditLog",
    "AuditRecord",
    "OlderStoreError",
    "open_audit",
    "record_decision",
    "register_reasons",
]
