"""Packager: records the human sign-off and builds the disclosure package. Release needs an approved sign-off.

The package holds only what the customer may see: disclosed values as they are, masked values for masked items.
Withheld items are left out completely and the package does not say that anything was withheld (R-EXM-01, R-EXM-02).
"""
from __future__ import annotations

import json

from mcp_servers.docstore.leakcheck import find_leaks

from .discoverer import Auditor
from .judge import JUDGE_PASS_MARK  # noqa: F401  (the pass mark the attention rule refers to)
from .redactor import GENERAL_RULE


class SignOffRefused(Exception):
    """Approval was refused. Carries a fixed code."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class ReleaseBlocked(Exception):
    """The package cannot be released. Carries a fixed code."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def is_plain_disclosure(row: dict) -> bool:
    return row["disposition"] == "disclose" and row["rule_id"] == GENERAL_RULE


def needs_attention(row: dict) -> bool:
    """A finding the human must look at: still pending (below the pass mark, or never judged) and not a plain disclosure."""
    return row["status"] == "pending" and not is_plain_disclosure(row)


async def load_findings(store, case_id: str) -> list[dict]:
    got = await store.get_findings(case_id)
    if got.get("truncated") or got.get("complete") is False:
        raise ReleaseBlocked("findings_incomplete")
    return got["findings"]


async def sign_off(store, case_id: str, decision: str, reviewer: str, acknowledged: bool) -> dict:
    """Record approve or reject. Approving while findings need attention requires the reviewer to acknowledge them."""
    rows = await load_findings(store, case_id)
    attention = sum(1 for r in rows if needs_attention(r))
    if decision == "approved" and attention and not acknowledged:
        raise SignOffRefused("attention_not_acknowledged")
    return await store.record_signoff(case_id, decision, reviewer, attention if acknowledged else 0)


def render(rows: list[dict]) -> tuple[str, int]:
    """The package text and the number of items it includes."""
    lines, included = [], 0
    for row in rows:
        if row["entity_type"] or row["disposition"] == "withhold_exempt":
            continue                                   # entities are inside their note; withheld items are absent
        value = row["original_value"] if row["disposition"] == "disclose" else row["masked_value"]
        if value is None:
            raise ReleaseBlocked("missing_value")
        lines.append(f"### {row['source_ref']} ({row['field_name']})\n{pretty(value, row['field_name'])}\n")
        included += 1
    return "\n".join(lines), included


def pretty(value: str, field_name: str) -> str:
    if field_name != "*":
        return value
    try:
        return "\n".join(f"- {key}: {val}" for key, val in json.loads(value).items())
    except (ValueError, AttributeError):
        return value


async def build_package(store, case_id: str) -> dict:
    """Refuses unless the audit trail holds an approved human sign-off and every finding is approved."""
    signoff = await store.get_signoff(case_id)
    if not signoff["signed_off"]:
        raise ReleaseBlocked("no_human_signoff")
    if signoff["decision"] != "approved":
        raise ReleaseBlocked("rejected_by_reviewer")
    rows = await load_findings(store, case_id)
    if not rows or any(r["status"] != "approved" for r in rows):
        raise ReleaseBlocked("findings_not_all_approved")
    body, included = render(rows)
    text = f"# Disclosure package for case {case_id}\n\n{body}"
    if find_leaks(text):
        raise ReleaseBlocked("leak_check_failed")      # last line of defence: no full SSN or card number leaves
    withheld = sum(1 for r in rows if r["disposition"] == "withhold_exempt" and not r["entity_type"])
    await Auditor(store, case_id).event("package_released", {"items": included, "reviewer": signoff["reviewer"]},
                                        actor="packager")
    return {"text": text, "items": included, "withheld_count": withheld}
