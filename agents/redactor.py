"""Redactor: decides disclose, mask or withhold for every candidate item and cites one policy rule.

Most decisions are plain rules (the baseline rules in the golden set, entity types, exemption hints). Only an entity
that rules cannot settle (someone else's name, a reference to another customer) goes to the model, and then:
  - the model sees the note only after masking (SSN, card, account numbers); names are NOT masked (see README),
  - it may only choose a rule that search_policy returned, and verify_citation must confirm it,
  - notes flagged injection_suspected never go to any model: they get the safe default (redact).
The note's own decision is derived by code from its entities' decisions.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from .discoverer import Auditor, ExtractionCache
from checks import GENERAL_RULE
from mcp_servers.privacy_tools.citations import load_rules
from prompts import REDACTOR, REDACTOR_AFTER_JUDGE, REDACTOR_RETRY, REDACTOR_VERSION
from tools import CostMeter, ToolCallError


REDACTED = "[REDACTED]"
INJECTION_RULE = "R-SEC-01"
MIN_RERANK_SCORE = 0.0
THIRD_PARTY_RULE = "R-3P-01"          # the safe default for a name or reference we cannot settle

# entity type -> (disposition, rule) when the type alone settles it
FIXED_ENTITY_RULES = {"ssn": ("mask_and_disclose", "R-PII-01"), "card_number": ("mask_and_disclose", "R-PCI-01"),
                      "aml_marker": ("withhold_exempt", "R-EXM-01"), "fraud_marker": ("withhold_exempt", "R-EXM-02")}
# the fixed question asked of search_policy for an entity we cannot settle (no note text in it: queries are audited)
SEARCH_QUERIES = {"person_name": "name of another individual mentioned in a customer record",
                  "other_customer_reference": "reference to a different customer in a customer record"}



class ModelChoice(BaseModel):
    model_config = ConfigDict(extra="forbid")
    disposition: Literal["disclose", "mask_and_disclose", "withhold_exempt"]
    rule_id: str


CHOICE_SCHEMA = ModelChoice.model_json_schema()


class ReviewFailed(Exception):
    """The review cannot continue safely. Carries a fixed code, never a value."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass
class Decision:
    item_id: str
    source_ref: str
    field_name: str
    original_value: str
    disposition: str
    rule_id: str
    masked_value: str | None = None
    entity_type: str | None = None
    decided_by: str = "rule"              # "rule" or "model"
    judge_view: str = ""                  # masked text the Judge may see; never a raw SSN, card or account number
    judge_skip: bool = False              # true for notes flagged injection_suspected: no model sees them
    query: str = ""                       # the policy search query behind a model decision
    item: dict | None = field(default=None, repr=False)        # kept so a retry can decide again (raw: never logged)
    note_text: str = field(default="", repr=False)


@dataclass
class Tools:
    """Everything the Redactor talks to. `llm` is only used for entities that rules cannot settle."""
    privacy: Any
    policy: Any
    auditor: Auditor
    llm: Any
    model: str
    cache: ExtractionCache
    meter: CostMeter


def rule_text(rule_id: str) -> str:
    return load_rules()[rule_id]["text"][:2000]


def entity_of(item: dict) -> str | None:
    return item["meta"].get("entity_type")


def is_body(item: dict) -> bool:
    return item["field_name"] == "body" and entity_of(item) is None


def table_of(item: dict) -> str:
    return item["source_ref"].split(":")[0]


# ---------------------------------------------------------------- small helpers
async def masked_text_of(tools: Tools, text: str) -> str:
    return (await tools.privacy.mask(text))["masked_text"]


def make_decision(item: dict, disposition: str, rule_id: str, masked: str | None = None, **extra) -> Decision:
    return Decision(item["item_id"], item["source_ref"], item["field_name"], item["raw_value"], disposition,
                    rule_id, masked, entity_type=entity_of(item), **extra)


async def mask_decision(tools: Tools, item: dict, rule_id: str) -> Decision:
    masked = await masked_text_of(tools, item["raw_value"])
    if masked == item["raw_value"]:
        raise ReviewFailed("masking_changed_nothing")        # fail closed: never call an unmasked value masked
    return make_decision(item, "mask_and_disclose", rule_id, masked, judge_view=masked)


def own_name_parts(items: list[dict]) -> set[str]:
    """Words of the data subject's own name, from the customer row."""
    for item in items:
        if table_of(item) == "customers" and item["field_name"] == "*":
            return {word.lower().strip(".,") for word in json.loads(item["raw_value"]).get("full_name", "").split()}
    return set()


def is_own_name(entity_text: str, own_parts: set[str]) -> bool:
    words = {word.lower().strip(".,") for word in entity_text.split()}
    return bool(words) and words <= own_parts


async def own_account_hashes(tools: Tools, items: list[dict]) -> set[str]:
    hashes: set[str] = set()
    for item in items:
        if table_of(item) == "accounts" and item["field_name"] == "account_number":
            found = (await tools.privacy.mask(item["raw_value"]))["detections"]
            hashes.update(d["hash"] for d in found)
    return hashes


# ---------------------------------------------------------------- field items
async def decide_field(tools: Tools, item: dict) -> Decision:
    table, name = table_of(item), item["field_name"]
    if table == "customers" and name == "ssn":
        return await mask_decision(tools, item, "R-PII-01")
    if table == "accounts" and name == "account_number":
        return await mask_decision(tools, item, "R-PII-02")
    if table == "accounts" and name == "internal_flag":
        hints = await tools.privacy.exemption_flags(item["source_ref"], name, item["raw_value"])
        if hints["exempt_hint"]:
            return make_decision(item, "withhold_exempt", hints["flags"][0]["rule_id"])
    return make_decision(item, "disclose", GENERAL_RULE)


# ---------------------------------------------------------------- entity items
async def decide_entity(tools: Tools, item: dict, own_parts: set[str], own_hashes: set[str], flagged: bool,
                        note_text: str) -> Decision:
    kind = entity_of(item)
    if kind in FIXED_ENTITY_RULES:
        disposition, rule_id = FIXED_ENTITY_RULES[kind]
        if disposition == "mask_and_disclose":
            return await mask_decision(tools, item, rule_id)
        return make_decision(item, disposition, rule_id, judge_view=await masked_text_of(tools, item["raw_value"]))
    if kind == "account_number":
        found = (await tools.privacy.mask(item["raw_value"]))["detections"]
        if found and found[0]["hash"] in own_hashes:
            return await mask_decision(tools, item, "R-PII-02")
        return make_decision(item, "mask_and_disclose", "R-3P-02", REDACTED, judge_view=REDACTED)
    if kind == "person_name" and is_own_name(item["raw_value"], own_parts):
        return make_decision(item, "disclose", GENERAL_RULE, judge_view=item["raw_value"])
    if flagged:                                              # never sent to a model: redact by default
        return make_decision(item, "mask_and_disclose", THIRD_PARTY_RULE, REDACTED, judge_skip=True)
    return await decide_with_model(tools, item, note_text)


async def search_rules(tools: Tools, kind: str, query: str | None = None) -> list[dict]:
    """Search the policy. A rewritten query is checked for PII by the policy server (PII_IN_QUERY)."""
    query = query or SEARCH_QUERIES[kind]
    results = (await tools.policy.search(query))["results"]
    await tools.auditor.event("retrieval", {"query": query, "rule_ids": [r["rule_id"] for r in results]},
                              actor="redactor")
    return [r for r in results if r["score"] > MIN_RERANK_SCORE]       # a negative score means "not about this"


def parse_choice(raw: str, allowed: set[str]) -> ModelChoice:
    try:
        choice = ModelChoice.model_validate_json(raw)
    except ValidationError:
        raise ValueError("not valid JSON for the schema") from None
    if choice.rule_id not in allowed:
        raise ValueError("rule_id is not one of the candidate rules")
    return choice


async def decide_with_model(tools: Tools, item: dict, note_text: str, query: str | None = None,
                            retry_note: str = "") -> Decision:
    kind = entity_of(item)
    candidates = await search_rules(tools, kind, query)
    if not candidates:
        return make_decision(item, "mask_and_disclose", THIRD_PARTY_RULE, REDACTED, judge_skip=True)
    allowed = {r["rule_id"] for r in candidates}
    rules = "\n".join(f"{r['rule_id']}: {r['text']}" for r in candidates)
    note = await masked_text_of(tools, note_text)
    user = (f"Entity type: {kind}\nEntity text: {item['raw_value']}\n<note>\n{note}\n</note>\n"
            f"Candidate rules:\n{rules}{retry_note}")
    choice = ask_model(tools, user, allowed)
    if not (await tools.privacy.verify_citation(choice.rule_id))["valid"]:
        raise ReviewFailed("citation_not_verified")
    masked = REDACTED if choice.disposition == "mask_and_disclose" else None
    decision = make_decision(item, choice.disposition, choice.rule_id, masked, decided_by="model",
                             judge_view=masked or item["raw_value"], query=query or SEARCH_QUERIES[kind])
    decision.item, decision.note_text = item, note_text       # kept so a Judge retry can decide again
    return decision


async def redecide(tools: Tools, old: Decision, new_query: str, reason_code: str) -> Decision:
    """A retry: search again with the Judge's rewritten query and let the model choose again."""
    note = REDACTOR_AFTER_JUDGE.format(disposition=old.disposition, rule_id=old.rule_id, reason_code=reason_code)
    return await decide_with_model(tools, old.item, old.note_text, new_query, note)


def ask_model(tools: Tools, user: str, allowed: set[str]) -> ModelChoice:
    """One call, one retry with fixed feedback. Valid answers are cached (the key holds only masked input)."""
    key = f"{REDACTOR_VERSION}|{REDACTOR}|{user}"
    cached = tools.cache.get(tools.model, key)
    if cached is not None:
        try:
            return parse_choice(cached, allowed)
        except ValueError:
            pass
    feedback = ""
    for _ in range(2):
        tools.meter.check_before(tools.model, user)
        reply = tools.llm.ask(REDACTOR, user + feedback, "redactor_choice", CHOICE_SCHEMA)
        tools.meter.add(tools.model, reply)
        try:
            choice = parse_choice(reply.raw, allowed)
        except ValueError as exc:
            feedback = REDACTOR_RETRY.format(reason=exc)
            continue
        tools.cache.put(tools.model, key, reply.raw)
        return choice
    raise ReviewFailed("redactor_invalid_after_retry")


# ---------------------------------------------------------------- note bodies (derived by code)
def first_with(decisions: list[Decision], disposition: str) -> Decision | None:
    return next((d for d in decisions if d.disposition == disposition), None)


async def decide_body(tools: Tools, item: dict, entity_decisions: list[Decision], flagged: bool) -> Decision:
    body = item["raw_value"]
    text = body
    for d in entity_decisions:                       # names and other customers' numbers go first, then the masker
        if d.masked_value == REDACTED:
            text = text.replace(d.original_value, REDACTED)
    masked = await masked_text_of(tools, text)
    view = dict(judge_view=masked, judge_skip=flagged)
    hints = await tools.privacy.exemption_flags(item["source_ref"], "body", body,
                                                [d.entity_type for d in entity_decisions])
    withheld = first_with(entity_decisions, "withhold_exempt")
    if withheld or hints["exempt_hint"]:
        rule_id = withheld.rule_id if withheld else hints["flags"][0]["rule_id"]
        return make_decision(item, "withhold_exempt", rule_id, **view)
    if masked != body:
        masking = [d for d in entity_decisions if d.disposition == "mask_and_disclose"]
        rule_id = masking[0].rule_id if masking else "R-PII-02"
        return make_decision(item, "mask_and_disclose", rule_id, masked, **view)
    return make_decision(item, "disclose", INJECTION_RULE if flagged else GENERAL_RULE, **view)


def withhold_row_of_withheld_notes(items: list[dict], decisions: list[Decision]) -> None:
    """A withheld note is withheld whole: its other columns (channel, flags) would confirm that it exists."""
    withheld = {d.source_ref: d for d in decisions if d.field_name == "body" and d.entity_type is None
                and d.disposition == "withhold_exempt"}
    for i, d in enumerate(decisions):
        if d.field_name == "*" and d.source_ref in withheld:
            decisions[i] = Decision(d.item_id, d.source_ref, d.field_name, d.original_value, "withhold_exempt",
                                    withheld[d.source_ref].rule_id, judge_view=d.judge_view)


# ---------------------------------------------------------------- whole case
async def decide_all(tools: Tools, items: list[dict], overrides: dict[str, Decision] | None = None) -> list[Decision]:
    """Decide every item. `overrides` holds model decisions already made (item_id -> Decision), so a retry rebuilds
    the notes from the new entity decision without asking the model about the other entities again."""
    overrides = overrides or {}
    own_parts, own_hashes = own_name_parts(items), await own_account_hashes(tools, items)
    bodies = {i["source_ref"]: i for i in items if is_body(i)}
    flagged = {ref for ref, b in bodies.items() if "injection_suspected" in b["meta"].get("flags", [])}
    decisions: list[Decision] = []
    by_note: dict[str, list[Decision]] = {}
    for item in items:
        if is_body(item):
            continue
        if entity_of(item):
            ref = item["source_ref"]
            d = overrides.get(item["item_id"]) or await decide_entity(tools, item, own_parts, own_hashes,
                                                                      ref in flagged, bodies[ref]["raw_value"])
            by_note.setdefault(ref, []).append(d)
        else:
            d = await decide_field(tools, item)
        decisions.append(d)
    for ref, body in bodies.items():
        decisions.append(await decide_body(tools, body, by_note.get(ref, []), ref in flagged))
    withhold_row_of_withheld_notes(items, decisions)
    for rule_id in {d.rule_id for d in decisions}:     # every cited rule must exist in the policy files
        if not (await tools.privacy.verify_citation(rule_id))["valid"]:
            raise ReviewFailed("citation_not_verified")
    return decisions


# ----------------------------------------------------------------------------
# 2. Retrieval visibility: policy search for rule-decided note items
# ----------------------------------------------------------------------------
# Retrieval visibility: for items the Redactor decided by plain rules, also ask the policy search the same question.
#
# The query is built only from the entity type and the disposition (a fixed vocabulary), never from note text. The top 3
# rules are written to the audit trail as a `retrieval` event together with whether each rule the Redactor chose is among
# them. This is for the reviewer to see. A mismatch changes nothing: not a status, not a score, not "Check these first".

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
