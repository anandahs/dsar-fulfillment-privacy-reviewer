"""Deterministic checks for the agents: SSN and card masking, and which findings need the reviewer's attention.

Three jobs:
  * mask_for_llm(): replace SSNs and Luhn-valid card numbers in a note with placeholders ([SSN_1], [CARD_1])
    BEFORE the text is sent to a model. The regex also reports those entities itself, so the model never has to.
  * mask(): redact SSNs and cards anywhere in a value, for tracing. It is the last-resort backstop for LangSmith
    payloads, behind spans that already carry only IDs and counts.

  * needs_attention(): a finding still pending that is not a plain disclosure (the human must look at it).

The patterns come from common/pii_patterns.py, shared with the leak check and the privacy-tools server.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from common.pii_patterns import CARD, LEAK_KINDS, SSN, Span, find_pii
from mcp_servers.docstore.leakcheck import find_leaks

REDACTED_SSN = "[REDACTED-SSN]"
REDACTED_CARD = "[REDACTED-CARD]"
PLACEHOLDER_RE = re.compile(r"\[(?:SSN|CARD)_\d+\]")


class MaskingError(RuntimeError):
    """Masking could not guarantee that no full SSN or card remains. Callers must fail closed."""


@dataclass(frozen=True)
class RegexEntity:
    type: str          # "ssn" | "card_number"
    text: str          # the original matched text (raw PII: working store only)


@dataclass(frozen=True)
class MaskedNote:
    text: str
    entities: tuple[RegexEntity, ...]


TAGS = {SSN: "SSN", CARD: "CARD"}
ENTITY_TYPES = {SSN: "ssn", CARD: "card_number"}


def _replace_spans(text: str, spans: list[Span], replacement) -> str:
    """Rebuild the text with each span replaced by replacement(kind, original_text)."""
    out, pos = [], 0
    for span in spans:
        out.append(text[pos:span.start])
        out.append(replacement(span.kind, text[span.start:span.end]))
        pos = span.end
    out.append(text[pos:])
    return "".join(out)


def mask_for_llm(text: str) -> MaskedNote:
    """Replace SSNs and Luhn-valid cards with placeholders and report what was replaced.

    The same value gets the same placeholder. SSNs are numbered first, then cards, each in order of appearance.
    """
    spans = find_pii(text, LEAK_KINDS)
    names: dict[str, str] = {}
    entities: list[RegexEntity] = []
    for kind in (SSN, CARD):
        for span in (s for s in spans if s.kind == kind):
            raw = text[span.start:span.end]
            if raw not in names:
                names[raw] = f"[{TAGS[kind]}_{sum(1 for e in entities if e.type == ENTITY_TYPES[kind]) + 1}]"
                entities.append(RegexEntity(ENTITY_TYPES[kind], raw))
    out = _replace_spans(text, spans, lambda kind, raw: names[raw])
    if find_leaks(out):                                            # belt and braces: fail closed
        raise MaskingError("masked text still contains a full SSN or card number")
    return MaskedNote(out, tuple(entities))


def mask_text(text: str) -> str:
    redacted = {SSN: REDACTED_SSN, CARD: REDACTED_CARD}
    return _replace_spans(text, find_pii(text, LEAK_KINDS), lambda kind, raw: redacted[kind])


def mask(value: Any) -> Any:
    """Redact SSNs and Luhn-valid cards anywhere in a value (strings, dict keys and values, lists, objects).

    Used as LangSmith's hide_inputs and hide_outputs, so a dict in gives a dict out.
    """
    if isinstance(value, str):
        return mask_text(value)
    try:
        return json.loads(mask_text(json.dumps(value, default=str)))
    except (TypeError, ValueError):
        return {"masked": "<unserializable>"}


# ---------------------------------------------------------------- findings the reviewer must look at
GENERAL_RULE = "R-GEN-01"          # "disclose the subject's own personal data": a plain disclosure


def is_plain_disclosure(row: dict) -> bool:
    return row["disposition"] == "disclose" and row["rule_id"] == GENERAL_RULE


def needs_attention(row: dict) -> bool:
    """A finding the human must look at: still pending (below the pass mark, or never judged) and not a plain disclosure."""
    return row["status"] == "pending" and not is_plain_disclosure(row)
