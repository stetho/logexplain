"""
SSL/TLS certificate expiry signature.

Deliberately requires two independent signals to co-occur in the same
entry - a certificate/TLS-related term AND an expiry-related term -
rather than firing on either alone. "certificate" or "expired" appearing
in isolation is common in totally unrelated log noise (e.g. "certificate
successfully renewed" contains both words but describes success, not
failure - handled below by also excluding clearly positive phrasing).
"""

from __future__ import annotations

import re

from ..models import Finding
from .base import rule

_CERT_TERMS = re.compile(r"\b(certificate|cert|x509|ssl|tls)\b", re.IGNORECASE)
_EXPIRY_TERMS = re.compile(
    r"\b(expired|expiring|expir\w*|not\s+yet\s+valid|notafter)\b", re.IGNORECASE
)
# Catches "does not expire", "won't expire within", "never expires", etc.
# - a negated expiry claim is a health-check PASS, not a failure, and this
# needs to be checked *before* treating co-occurrence as a match. This was
# added after a real false positive: SWAG's own startup log prints "The
# cert does not expire within the next day" as a routine healthy status
# line, which naive cert+expiry co-occurrence matching flagged as a
# failure. Exactly the kind of mistake this project set out to avoid.
_NEGATED_EXPIRY = re.compile(
    r"\b(not|n't|won't|never)\b(?:\s+\w+){0,3}\s+expir\w*", re.IGNORECASE
)
_SUCCESS_TERMS = re.compile(
    r"\b(renewed|successfully|valid|ok|issued)\b", re.IGNORECASE
)


@rule("ssl_cert_expired")
def check_cert_expiry(entry: dict) -> Finding | None:
    text = "\n".join(entry.get("lines", []))

    if not _CERT_TERMS.search(text):
        return None
    if not _EXPIRY_TERMS.search(text):
        return None
    if _NEGATED_EXPIRY.search(text):
        return None
    if _SUCCESS_TERMS.search(text) and "expir" not in text.lower():
        # e.g. "certificate successfully renewed, was not yet valid until
        # today" - both term groups present but this is a success message,
        # not a failure. Cheap guard against the most obvious false
        # positive shape; not exhaustive.
        return None

    return Finding(
        summary="This looks like an SSL/TLS certificate expiry issue.",
        detail=(
            "The log entry mentions a certificate/TLS term together with "
            "expiry-related wording, which usually indicates an expired "
            "or not-yet-valid certificate rather than a routine renewal."
        ),
        source="rule:ssl_cert_expired",
    )
