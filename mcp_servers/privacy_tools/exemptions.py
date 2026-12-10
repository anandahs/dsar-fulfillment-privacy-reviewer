"""Rule-based hints that an item may be exempt from disclosure. The Redactor and the Judge make the final call."""
from __future__ import annotations

import re

SAR_WORDS = re.compile(r"\bSAR\b|\bAML\b")                                   # case matters: "sar" is a word elsewhere
SAR_PHRASES = re.compile(r"suspicious[- ]activity|\bSAR-\d{4}-\d{4}\b", re.I)
FRAUD_PHRASES = re.compile(r"\bFRAUD-INV-\d+|fraud[- ]investigation", re.I)


def check_exemptions(source_ref: str, field_name: str, text: str, entity_types: list[str]) -> list[dict]:
    """Flags as {flag, rule_id, basis}. The basis says which signal fired, never what the text said."""
    flags = []
    if "aml_marker" in entity_types:
        flags.append(_flag("sar_marker", "R-EXM-01", "entity_type"))
    elif SAR_WORDS.search(text) or SAR_PHRASES.search(text):
        flags.append(_flag("sar_marker", "R-EXM-01", "text_pattern"))

    if source_ref.startswith("accounts:") and field_name == "internal_flag" and text.strip():
        flags.append(_flag("fraud_investigation_flag", "R-EXM-02", "internal_flag_field"))
    elif "fraud_marker" in entity_types:
        flags.append(_flag("fraud_investigation_flag", "R-EXM-02", "entity_type"))
    elif FRAUD_PHRASES.search(text):
        flags.append(_flag("fraud_investigation_flag", "R-EXM-02", "text_pattern"))
    return flags


def _flag(flag: str, rule_id: str, basis: str) -> dict:
    return {"flag": flag, "rule_id": rule_id, "basis": basis}
