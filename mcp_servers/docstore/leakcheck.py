"""Deterministic detector for full SSNs and card numbers.

docstore uses it to refuse writing these into the audit log (immutable, so a leaked value could never be
removed) and into a finding's masked_value (which is supposed to be masked). It reports kinds only, never values.
"""
from __future__ import annotations

import re

SSN_RE = re.compile(r"(?<!\d)\d{3}[- .]\d{2}[- .]\d{4}(?!\d)")
_RUN_RE = re.compile(r"(?<!\d)\d+(?:[ -]\d+)*(?!\d)")        # digit groups separated by single spaces or dashes
_GROUP_RE = re.compile(r"\d+")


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


def iter_card_spans(text: str) -> list[tuple[int, int]]:
    """Spans of Luhn-valid 13-19 digit card numbers, tried on digit-group boundaries.

    Group-aligned windows matter: a card directly after another number ("1234567890 4111 1111 1111 1111") must still
    be found, which a single greedy regex over the whole run misses.
    """
    spans: list[tuple[int, int]] = []
    for run in _RUN_RE.finditer(text):
        groups = [(run.start() + m.start(), run.start() + m.end(), m.group()) for m in _GROUP_RE.finditer(run.group())]
        i = 0
        while i < len(groups):
            total, best = 0, None
            for j in range(i, len(groups)):
                total += len(groups[j][2])
                if total > 19:
                    break
                if total >= 13 and luhn_ok("".join(g[2] for g in groups[i:j + 1])):
                    best = j
            if best is None:
                i += 1
            else:
                spans.append((groups[i][0], groups[best][1]))
                i = best + 1
    return spans


def find_leaks(text: str) -> list[str]:
    """Return the kinds of sensitive values found: 'ssn' and/or 'card'. Never the values."""
    kinds = []
    if SSN_RE.search(text):
        kinds.append("ssn")
    if iter_card_spans(text):
        kinds.append("card")
    return kinds
