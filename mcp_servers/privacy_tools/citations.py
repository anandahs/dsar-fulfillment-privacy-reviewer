"""Checks that a cited rule exists in the policy files, and that a quote really comes from it."""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

POLICY_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "policies"
HEADING = re.compile(r"^## (R-[A-Z0-9]+-\d{2}): (.+)$", re.M)


@lru_cache(maxsize=1)
def load_rules() -> dict[str, dict]:
    """rule_id -> {title, file, text}, read from the '## R-XXX-NN: Title' sections of data/policies/*.md."""
    rules = {}
    for path in sorted(POLICY_DIR.glob("*.md")):
        content = path.read_text()
        headings = list(HEADING.finditer(content))
        for i, heading in enumerate(headings):
            end = headings[i + 1].start() if i + 1 < len(headings) else len(content)
            rules[heading.group(1)] = {"title": heading.group(2), "file": path.name,
                                       "text": normalize(heading.group(2) + " " + content[heading.end():end])}
    return rules


def normalize(text: str) -> str:
    return " ".join(text.split())


def verify(rule_id: str, quote: str | None) -> dict:
    rule = load_rules().get(rule_id)
    if rule is None:
        return {"valid": False, "rule_id": rule_id, "reason": "UNKNOWN_RULE"}
    result = {"valid": True, "rule_id": rule_id, "title": rule["title"], "source_file": rule["file"]}
    if quote is not None:
        result["quote_found"] = normalize(quote) in rule["text"]
        result["valid"] = result["quote_found"]
        if not result["quote_found"]:
            result["reason"] = "QUOTE_NOT_IN_RULE"
    return result
