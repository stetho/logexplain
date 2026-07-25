"""
PostgreSQL crash signature.

Rather than one generic AND-of-two-terms check (like ssl.py), this rule
matches against a short list of specific, multi-word phrases lifted
directly from PostgreSQL's own log output for genuine crash/interruption
conditions. Each phrase is already distinctive enough on its own - "was
terminated by signal", "database system was interrupted" - that a
loose-keyword AND-group isn't needed here the way it was for
cert+expiry. The one exception is the "connection refused" case, which
*is* generic across many services (redis, mysql, anything on a socket),
so that one specifically requires a nearby postgres-context signal
(the default port 5432, or the word postgres/psql) before it fires.
"""

from __future__ import annotations

import re

from ..models import Finding
from .base import rule

_PANIC = re.compile(r"\bPANIC:", re.IGNORECASE)
_TERMINATED_BY_SIGNAL = re.compile(r"\bwas terminated by signal\b", re.IGNORECASE)
_SYSTEM_INTERRUPTED = re.compile(r"\bdatabase system was interrupted\b", re.IGNORECASE)
_CRASH_OF_ANOTHER = re.compile(r"\bcrash of another server process\b", re.IGNORECASE)
_RECOVERY_MODE = re.compile(r"\bthe database system is in recovery mode\b", re.IGNORECASE)

_CONNECTION_REFUSED = re.compile(
    r"\bcould not connect to server:\s*Connection refused\b", re.IGNORECASE
)
_POSTGRES_CONTEXT = re.compile(r"\b(postgres|postgresql|psql|5432)\b", re.IGNORECASE)

_DIRECT_MATCH_PATTERNS = [
    ("postgres_panic", _PANIC),
    ("postgres_terminated_by_signal", _TERMINATED_BY_SIGNAL),
    ("postgres_system_interrupted", _SYSTEM_INTERRUPTED),
    ("postgres_crash_of_another_process", _CRASH_OF_ANOTHER),
    ("postgres_recovery_mode", _RECOVERY_MODE),
]


@rule("postgres_crash")
def check_postgres_crash(entry: dict) -> Finding | None:
    text = "\n".join(entry.get("lines", []))

    for _name, pattern in _DIRECT_MATCH_PATTERNS:
        if pattern.search(text):
            return Finding(
                summary="This looks like PostgreSQL crashed or was interrupted.",
                detail=(
                    "The log entry matches wording PostgreSQL uses when a "
                    "backend process is terminated, the server crashes, or "
                    "the database restarts in recovery mode - not routine "
                    "output."
                ),
                source="rule:postgres_crash",
            )

    if _CONNECTION_REFUSED.search(text) and _POSTGRES_CONTEXT.search(text):
        return Finding(
            summary="This looks like PostgreSQL was unreachable (connection refused).",
            detail=(
                "A 'connection refused' error alongside a Postgres-specific "
                "context (port 5432 or a postgres/psql mention) usually "
                "means the database process wasn't running or wasn't "
                "listening when something tried to connect."
            ),
            source="rule:postgres_crash",
        )

    return None
