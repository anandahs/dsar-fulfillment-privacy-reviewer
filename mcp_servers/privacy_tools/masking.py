"""Deterministic masking of SSNs, card numbers and account numbers (rules R-PII-01, R-PCI-01 and R-PII-02).

Same input, same output. No model is involved. After masking, the result is checked again: if anything that looks
like a full SSN, card or account number is left, masking fails instead of returning it.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from dataclasses import dataclass

from common.pii_patterns import ACCOUNT, ALL_KINDS, CARD, SSN, Span, find_pii

RULES = {SSN: "R-PII-01", CARD: "R-PCI-01", ACCOUNT: "R-PII-02"}

# The hash lets a caller compare two numbers without seeing either. It is keyed, so a short hash of a 9 to 12 digit
# number cannot be reversed by trying every number. Without PRIVACY_HASH_KEY the key is random per server process.
_KEY = os.environ.get("PRIVACY_HASH_KEY", "").encode() or secrets.token_bytes(32)


class MaskingFailed(Exception):
    """A full SSN, card or account number would have been left in the output."""


@dataclass(frozen=True)
class Detection:
    kind: str
    rule_id: str
    start: int
    end: int
    masked: str
    last4: str
    hash: str


def short_hash(digits: str) -> str:
    return hmac.new(_KEY, digits.encode(), hashlib.sha256).hexdigest()[:12]


def mask_digits(kind: str, digits: str) -> str:
    last4 = digits[-4:]
    if kind == SSN:
        return f"XXX-XX-{last4}"
    if kind == CARD:
        return f"XXXX XXXX XXXX {last4}"
    return "X" * (len(digits) - 4) + last4


def detect(text: str, span: Span) -> Detection:
    digits = re.sub(r"\D", "", text[span.start:span.end])
    return Detection(span.kind, RULES[span.kind], span.start, span.end, mask_digits(span.kind, digits),
                     digits[-4:], short_hash(digits))


def mask_pii(text: str) -> tuple[str, list[Detection]]:
    """Return the masked text and what was found (kinds, positions, masked forms, last four, hash; never the value)."""
    detections = [detect(text, span) for span in find_pii(text, ALL_KINDS)]
    pieces, pos = [], 0
    for found in detections:
        pieces.append(text[pos:found.start])
        pieces.append(found.masked)
        pos = found.end
    pieces.append(text[pos:])
    masked_text = "".join(pieces)
    if find_pii(masked_text, ALL_KINDS):
        raise MaskingFailed
    return masked_text, detections
