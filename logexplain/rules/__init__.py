"""
Importing this package registers all built-in rules. Each rule lives in
its own file for approachability - contributing a new signature means
adding one small file here, not editing a shared monolith.

Explicit imports rather than auto-discovery: easier to read, easier to
reason about registration order, and avoids surprises from files being
silently picked up (or not) based on directory scanning.
"""

from . import ssl  # noqa: F401
from . import postgres  # noqa: F401

from .base import rule, run_rules, registered_rules, clear_registry

__all__ = ["rule", "run_rules", "registered_rules", "clear_registry"]
