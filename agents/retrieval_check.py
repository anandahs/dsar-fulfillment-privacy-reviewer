"""Retrieval visibility: for items the Redactor decided by plain rules, also ask the policy search the same question.

The query is built only from the entity type and the disposition (a fixed vocabulary), never from note text. The top 3
rules are written to the audit trail as a `retrieval` event together with whether each rule the Redactor chose is among
them. This is for the reviewer to see. A mismatch changes nothing: not a status, not a score, not "Check these first".
"""
from __future__ import annotations

from .mcp_clients import ToolCallError
from .redactor import GENERAL_RULE, Decision, Tools

VERBS = {"mask_and_disclose": "mask", "withhold_exempt": "withhold", "disclose": "disclose"}
THINGS = {"ssn": "a social security number", "card_number": "a payment card number",
          "aml_marker": "a suspicious activity report marker", "fraud_marker": "a fraud investigation marker",
          "account_number": "an account number", "person_name": "a person's name",
          "other_customer_reference": "a reference to another customer"}
NOTE_THING = "a customer support note"
FLAGGED_NOTE_THING = "a customer support note that contains instructions to the system"


def in_a_note(d: Decision) -> bool:
    return d.source_ref.startswith(("support_notes:", "data/notes:"))


def wanted(d: Decision) -> bool:
    """Note-level items decided by rules: the entities in notes and the notes themselves (not their other columns).

    Plain disclosures under R-GEN-01 are left out: there is nothing for the policy search to confirm."""
    plain_disclosure = d.disposition == "disclose" and d.rule_id == GENERAL_RULE
    return in_a_note(d) and d.decided_by == "rule" and d.field_name == "body" and not plain_disclosure


def query_for(d: Decision, flagged: bool) -> str:
    thing = THINGS[d.entity_type] if d.entity_type else (FLAGGED_NOTE_THING if flagged else NOTE_THING)
    return f"{VERBS[d.disposition]} {thing}"


async def check_retrieval(tools: Tools, decisions: list[Decision], flagged_notes: set[str]) -> list[dict]:
    """One search per distinct query. Returns the checks and writes one audit event for each."""
    groups: dict[str, list[Decision]] = {}
    for d in decisions:
        if wanted(d):
            groups.setdefault(query_for(d, d.source_ref in flagged_notes), []).append(d)
    checks = []
    for query, members in groups.items():
        try:
            top = [r["rule_id"] for r in (await tools.policy.search(query))["results"]]
        except ToolCallError:
            continue                                   # visibility only: a failed search never stops the review
        chosen = {rule: rule in top for rule in sorted({d.rule_id for d in members})}
        check = {"query": query, "top_rules": top, "chosen_in_top3": chosen, "items": len(members),
                 "purpose": "visibility"}
        await tools.auditor.event("retrieval", check, actor="redactor")
        checks.append(check)
    return checks
