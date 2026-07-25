"""
Registry and engine for the local rule-based signature library.

A "rule" is a plain Python function: (entry: dict) -> Finding | None. Rules
are registered via the @rule decorator and tried in registration order;
the first one that returns a non-None Finding wins.

Rule functions receive the entry dict exactly as logtimeline's
`--format json` emits it:
    {
        "timestamp": "2026-07-19T00:05:01+00:00" | None,
        "source": "swag",
        "lines": ["first line", "continuation line", ...],
        "borrowed": bool,
        "untimestamped_source": bool,
    }

Design note (carried over from parser.py's approach, and directly informed
by lnav's open false-positive issue on naive keyword matching): a rule
should require multiple, specific signals to co-occur rather than firing
on a single loose keyword. "certificate" appearing somewhere in a log
line is not evidence of an expiry problem; "certificate" AND an
expiry-related term appearing together in the same entry is much
stronger evidence. Individual rule files are expected to follow this
pattern - see ssl.py for a worked example.
"""

from __future__ import annotations

from typing import Callable, Optional

from ..models import Finding

RuleFunc = Callable[[dict], Optional[Finding]]

_REGISTRY: list[tuple[str, RuleFunc]] = []


def rule(name: str):
    """Decorator that registers a rule function under `name`.

    Usage:
        @rule("ssl_cert_expired")
        def check(entry: dict) -> Finding | None:
            ...
    """

    def decorator(fn: RuleFunc) -> RuleFunc:
        _REGISTRY.append((name, fn))
        return fn

    return decorator


def registered_rules() -> list[tuple[str, RuleFunc]]:
    return list(_REGISTRY)


def clear_registry() -> None:
    """Only intended for test isolation between test modules."""
    _REGISTRY.clear()


def run_rules(entry: dict) -> Optional[Finding]:
    """Tries each registered rule in order; returns the first Finding
    produced, or None if no rule matched.

    A rule that raises an exception is treated as "no match" rather than
    crashing the whole engine - one badly-written contributed rule
    shouldn't take down explanation for every other entry.
    """
    for _name, fn in _REGISTRY:
        try:
            result = fn(entry)
        except Exception:
            continue
        if result is not None:
            return result
    return None
