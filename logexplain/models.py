"""Shared result type for both the local rule engine and LLM providers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass
class Finding:
    """The result of explaining a log entry.

    source distinguishes where the explanation came from: "rule:<name>"
    for the local signature library, or a provider name ("claude",
    "openai", "gemini") when it fell through to an LLM. This matters
    because rule-based findings are free, instant, and deterministic;
    LLM findings cost money and can vary run to run - callers (e.g. the
    CLI) should be able to show the difference to the user.
    """

    summary: str
    source: str
    detail: Optional[str] = None
