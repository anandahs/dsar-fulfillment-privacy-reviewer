"""Leak check for docstore: does a value contain a full SSN or a Luhn-valid card number?

docstore uses it to refuse writing these into the audit log (immutable, so a leaked value could never be
removed) and into a finding's masked_value (which is supposed to be masked). It reports kinds only, never values.
The patterns live in common/pii_patterns.py. Account numbers are not part of this check.
"""
from __future__ import annotations

from common.pii_patterns import LEAK_KINDS, find_pii, luhn_ok  # luhn_ok is re-exported for callers and tests

__all__ = ["find_leaks", "luhn_ok"]


def find_leaks(text: str) -> list[str]:
    """Return the kinds of sensitive values found: 'ssn' and/or 'card'. Never the values."""
    found = {span.kind for span in find_pii(text, LEAK_KINDS)}
    return [kind for kind in LEAK_KINDS if kind in found]
