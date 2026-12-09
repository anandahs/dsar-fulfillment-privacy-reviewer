"""Deterministic detector for full SSNs and card numbers.

docstore uses it to refuse writing these into the audit log (immutable, so a leaked value could never be
removed) and into a finding's masked_value (which is supposed to be masked). It reports kinds only, never values.
"""
from __future__ import annotations

import re

SSN_RE = re.compile(r"(?<!\d)\d{3}[- .]\d{2}[- .]\d{4}(?!\d)")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")        # 13 to 19 digits, optional separators


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def find_leaks(text: str) -> list[str]:
    """Return the kinds of sensitive values found: 'ssn' and/or 'card'. Never the values."""
    kinds = []
    if SSN_RE.search(text):
        kinds.append("ssn")
    for m in CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            kinds.append("card")
            break
    return kinds
