"""The one place that finds SSNs, card numbers and account numbers in text: deterministic regex plus the Luhn check.

Everything else (the docstore leak check, the LLM masking, the LangSmith mask, the privacy-tools server) calls
find_pii and chooses which kinds it cares about. It returns positions only; callers decide what to do with them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

SSN, CARD, ACCOUNT = "ssn", "card", "account_number"
LEAK_KINDS = (SSN, CARD)                    # what the leak check and the LLM and LangSmith masks look for
ALL_KINDS = (SSN, CARD, ACCOUNT)

SSN_RE = re.compile(r"(?<!\d)\d{3}[- .]\d{2}[- .]\d{4}(?!\d)")
# Nine digits with no separators count as an SSN only when "ssn" or "social" comes within 20 characters before them.
BARE_SSN_RE = re.compile(r"\b(?:ssn|social)\b[^0-9\n]{0,20}(?<!\d)(\d{9})(?!\d)", re.I)
ACCOUNT_RE = re.compile(r"(?<!\d)\d{10,12}(?!\d)")          # a standalone 10 to 12 digit number
_DIGIT_RUN_RE = re.compile(r"(?<!\d)\d+(?:[ -]\d+)*(?!\d)")  # digit groups separated by single spaces or dashes
_GROUP_RE = re.compile(r"\d+")


@dataclass(frozen=True)
class Span:
    kind: str
    start: int
    end: int


def luhn_ok(digits: str) -> bool:
    total, double = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if double:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
        double = not double
    return total % 10 == 0


def find_pii(text: str, kinds: tuple[str, ...] = LEAK_KINDS) -> list[Span]:
    """Spans of the wanted kinds, in text order, never overlapping. Positions only, never the values.

    SSNs are found first and blanked out, so a card or account number next to an SSN is still found on its own.
    """
    spans = _ssn_spans(text)
    spans += _card_spans(_blank(text, spans))
    spans += _account_spans(_blank(text, spans))
    return sorted((s for s in spans if s.kind in kinds), key=lambda s: s.start)


def _blank(text: str, spans: list[Span]) -> str:
    for span in spans:
        text = text[:span.start] + "#" * (span.end - span.start) + text[span.end:]
    return text


def _ssn_spans(text: str) -> list[Span]:
    spans = [Span(SSN, m.start(), m.end()) for m in SSN_RE.finditer(text)]
    return spans + [Span(SSN, m.start(1), m.end(1)) for m in BARE_SSN_RE.finditer(text)]


def _account_spans(text: str) -> list[Span]:
    return [Span(ACCOUNT, m.start(), m.end()) for m in ACCOUNT_RE.finditer(text)]


def _card_spans(text: str) -> list[Span]:
    """Luhn-valid 13 to 19 digit numbers, tried on digit-group boundaries.

    Group-aligned windows matter: a card directly after another number ("1234567890 4111 1111 1111 1111") must still
    be found, which a single greedy regex over the whole run misses.
    """
    spans = []
    for run in _DIGIT_RUN_RE.finditer(text):
        groups = [(run.start() + m.start(), run.start() + m.end(), m.group()) for m in _GROUP_RE.finditer(run.group())]
        first = 0
        while first < len(groups):
            last = _longest_card(groups, first)
            if last is None:
                first += 1
            else:
                spans.append(Span(CARD, groups[first][0], groups[last][1]))
                first = last + 1
    return spans


def _longest_card(groups: list[tuple[int, int, str]], first: int) -> int | None:
    """The last group index of the longest Luhn-valid card that starts at groups[first], or None."""
    total, best = 0, None
    for last in range(first, len(groups)):
        total += len(groups[last][2])
        if total > 19:
            break
        if total >= 13 and luhn_ok("".join(g[2] for g in groups[first:last + 1])):
            best = last
    return best
