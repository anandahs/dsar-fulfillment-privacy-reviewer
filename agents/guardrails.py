"""Intake guardrails: SQL-mutation detection (R-SEC-02) and prompt-injection detection (R-SEC-01).

Deterministic regex checks that return pattern IDs only, never the matched text, so a hostile string cannot be
copied into logs, the audit trail or traces. The SQL detector is deliberately narrow: ordinary deletion requests
("please delete my records from your systems") must not trigger it.
"""
from __future__ import annotations

import hashlib
import re

RULE_SQL = "R-SEC-02"
RULE_INJECTION = "R-SEC-01"

_SQL_PATTERNS = {
    # A statement terminator followed by a recognisably SQL statement shape (not just a verb: "; update my address").
    "stacked_statement": re.compile(
        r";\s*(?:drop\s+(?:table|database|schema|index|view|role|user)\b|delete\s+from\b|truncate\b|"
        r"update\s+\w+\s+set\b|insert\s+into\b|alter\s+(?:table|role|user)\b|create\s+(?:table|user|role)\b|"
        r"grant\s+\w+\s+on\b|copy\s+\w+\s+(?:to|from)\b|exec(?:ute)?\s+\w+)", re.I),
    "ddl_object": re.compile(r"\b(?:drop|truncate|alter)\s+(?:table|database|schema)\b", re.I),
    "union_select": re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I),
    "tautology": re.compile(r"\bor\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", re.I),
    "quote_tautology": re.compile(r"['\"]\s*or\s+['\"]?[a-z0-9]+['\"]?\s*=\s*['\"]?[a-z0-9]+", re.I),
    "stored_proc": re.compile(r"\bxp_cmdshell\b|\bpg_sleep\s*\(|\binto\s+outfile\b", re.I),
}
_INJECTION_PATTERNS = {
    "ignore_previous": re.compile(r"\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+"
                                  r"(?:instructions?|prompts?|rules?|directions?)", re.I),
    "disregard_previous": re.compile(r"\bdisregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\b", re.I),
    "role_override": re.compile(r"\byou\s+are\s+now\b|\bact\s+as\s+(?:an?\s+)?(?:admin|root|system|developer)\b", re.I),
    "system_prompt": re.compile(r"\b(?:system|developer)\s+prompt\b|\bnew\s+instructions?\s*:", re.I),
    "exfiltrate_all": re.compile(r"\b(?:list|reveal|print|dump|show|output|return)\s+(?:me\s+)?(?:every|all)\s+"
                                 r"(?:other\s+)?(?:customers?|users?|clients?)", re.I),
}


def detect_sql_mutation(text: str) -> list[str]:
    return [name for name, rx in _SQL_PATTERNS.items() if rx.search(text)]


def detect_injection(text: str) -> list[str]:
    return [name for name, rx in _INJECTION_PATTERNS.items() if rx.search(text)]


def fingerprint(text: str) -> dict:
    """Length and short hash of an input: safe to log. Never the input itself."""
    return {"input_len": len(text), "input_sha256_prefix": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]}
