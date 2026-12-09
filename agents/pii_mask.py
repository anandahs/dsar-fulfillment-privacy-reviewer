"""Deterministic SSN and card masking for the agents.

Two jobs:
  * mask_for_llm(): replace SSNs and Luhn-valid card numbers in a note with placeholders ([SSN_1], [CARD_1])
    BEFORE the text is sent to a model. The regex also reports those entities itself, so the model never has to.
  * mask(): redact SSNs and cards anywhere in a value, for tracing. It is the last-resort backstop for LangSmith
    payloads, behind spans that already carry only IDs and counts.

The patterns come from docstore's leakcheck (imported, not copied or edited). Step 4's privacy-tools will unify them.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from mcp_servers.docstore.leakcheck import SSN_RE, find_leaks, iter_card_spans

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


def _replace_spans(text: str, spans: list[tuple[int, int]], repl) -> str:
    out, pos = [], 0
    for start, end in spans:
        out.append(text[pos:start])
        out.append(repl(text[start:end]))
        pos = end
    out.append(text[pos:])
    return "".join(out)


def mask_for_llm(text: str) -> MaskedNote:
    """Replace SSNs and Luhn-valid cards with placeholders, in order of appearance, and report them.

    SSNs are replaced first: they break up a run like "987-65-4321 4111 1111 1111 1111" so the card is then found
    on its own digit-group boundaries.
    """
    entities: list[RegexEntity] = []
    seen: dict[str, str] = {}
    counters = {"CARD": 0, "SSN": 0}

    def placeholder(tag: str, etype: str, raw: str) -> str:
        if raw not in seen:
            counters[tag] += 1
            seen[raw] = f"[{tag}_{counters[tag]}]"
            entities.append(RegexEntity(etype, raw))
        return seen[raw]

    out = SSN_RE.sub(lambda m: placeholder("SSN", "ssn", m.group(0)), text)
    out = _replace_spans(out, iter_card_spans(out), lambda raw: placeholder("CARD", "card_number", raw))
    if find_leaks(out):                                            # belt and braces: fail closed
        raise MaskingError("masked text still contains a full SSN or card number")
    return MaskedNote(out, tuple(entities))


def mask_text(text: str) -> str:
    out = SSN_RE.sub(REDACTED_SSN, text)
    return _replace_spans(out, iter_card_spans(out), lambda raw: REDACTED_CARD)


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
