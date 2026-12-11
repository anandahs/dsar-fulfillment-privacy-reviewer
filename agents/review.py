"""Runs the review of one discovered case: Redactor, then (optionally) the Judge with up to two retries, then saves.

Judge retry: a finding the model decided that scores below the pass mark gets up to MAX_RETRIES more tries. The Judge
returns a reason code and a rewritten (generic, no note text) search query; the Redactor searches the policy again
(the policy server rejects a query that contains PII) and chooses again; the Judge scores again. Every retry is a
`judge_retry` audit event with the old and new query, the reason code and the scores. Findings decided by plain rules
are not retried: asking again would give the same answer.

Status of a saved finding: "passed" if the Judge scored it at or above the pass mark, otherwise "pending".
A person still has to approve the case before anything is released (Packager).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .discoverer import Auditor
from .judge import JUDGE_PASS_MARK, Verdict, judge_decisions
from .mcp_clients import ToolCallError
from .note_extractor import ExtractionCache
from .redactor import Decision, ReviewFailed, Tools, decide_all, redecide, rule_text
from .retrieval_check import check_retrieval
from .review_llm import CostMeter

MAX_RETRIES = 2


@dataclass
class ReviewResult:
    decisions: list[Decision]
    scores: dict[str, float] = field(default_factory=dict)       # item_id -> Judge score
    retries: dict[str, int] = field(default_factory=dict)        # item_id -> number of retries used
    judge_used: bool = False
    cost_usd: float = 0.0
    retrieval_checks: list[dict] = field(default_factory=list)   # for display only: never changes a status

    def failed_ids(self) -> list[str]:
        return [item_id for item_id, score in self.scores.items() if score < JUDGE_PASS_MARK]

    def model_item_ids(self) -> list[str]:
        return [d.item_id for d in self.decisions if d.decided_by == "model"]

    def summary(self) -> dict:
        dispositions: dict[str, int] = {}
        for d in self.decisions:
            dispositions[d.disposition] = dispositions.get(d.disposition, 0) + 1
        return {"findings": len(self.decisions), "dispositions": dispositions,
                "by_model": len(self.model_item_ids()), "model_item_ids": self.model_item_ids()[:50],
                "judged": len(self.scores), "judge_below_pass_mark": len(self.failed_ids()),
                "retries": sum(self.retries.values()), "judge_used": self.judge_used,
                "cost_usd": round(self.cost_usd, 4)}


def status_of(item_id: str, scores: dict[str, float]) -> str:
    return "passed" if scores.get(item_id, -1) >= JUDGE_PASS_MARK else "pending"


async def save_finding(store, case_id: str, d: Decision, scores: dict[str, float], retries: dict[str, int]) -> None:
    await store.save_finding(
        case_id=case_id, item_id=d.item_id, source_ref=d.source_ref, disposition=d.disposition,
        original_value=d.original_value, masked_value=d.masked_value, rule_id=d.rule_id,
        rule_text=rule_text(d.rule_id), judge_score=scores.get(d.item_id), retries=retries.get(d.item_id, 0),
        status=status_of(d.item_id, scores))


def scores_of(verdicts: dict[str, Verdict]) -> dict[str, float]:
    return {item_id: v.score for item_id, v in verdicts.items()}


def retryable(decisions: list[Decision], verdicts: dict[str, Verdict], tried: dict[str, int]) -> list[Decision]:
    """Model decisions below the pass mark that still have a retry left."""
    return [d for d in decisions if d.decided_by == "model" and d.item is not None and d.item_id in verdicts
            and verdicts[d.item_id].score < JUDGE_PASS_MARK and tried.get(d.item_id, 0) < MAX_RETRIES]


async def retry_one(tools: Tools, auditor: Auditor, old: Decision, verdict: Verdict, attempt: int) -> Decision | None:
    """Search again with the Judge's query and decide again. None if the retry could not be made (logged)."""
    event = {"item_id": old.item_id, "attempt": attempt, "reason_code": verdict.reason_code,
             "old_query": old.query, "old_rule": old.rule_id, "old_score": verdict.score}
    if not verdict.better_query or verdict.better_query == old.query:
        await auditor.event("judge_retry", {**event, "outcome": "no_new_query"}, actor="judge")
        return None
    try:
        new = await redecide(tools, old, verdict.better_query, verdict.reason_code)
    except ToolCallError as error:
        # the rejected query is not logged: it may be the very PII the check caught
        await auditor.event("judge_retry", {**event, "outcome": error.code.lower()}, actor="judge")
        return None
    return new


async def judge_with_retries(items: list[dict], decisions: list[Decision], redactor_tools: Tools, judge_tools: Tools,
                             auditor: Auditor) -> tuple[list[Decision], dict[str, Verdict], dict[str, int]]:
    verdicts = judge_decisions(judge_tools, decisions)
    tried: dict[str, int] = {}                       # item_id -> attempts used up (a failed retry uses up all of them)
    retries: dict[str, int] = {}                     # item_id -> retries really made
    overrides = {d.item_id: d for d in decisions if d.decided_by == "model"}
    for attempt in range(1, MAX_RETRIES + 1):
        events, changed = [], False
        for old in retryable(decisions, verdicts, tried):
            tried[old.item_id] = attempt
            new = await retry_one(redactor_tools, auditor, old, verdicts[old.item_id], attempt)
            if new:
                overrides[old.item_id], changed = new, True
                retries[old.item_id] = retries.get(old.item_id, 0) + 1
                events.append((old, new, verdicts[old.item_id]))
            else:
                tried[old.item_id] = MAX_RETRIES
        if not changed:
            break
        decisions = await decide_all(redactor_tools, items, overrides)
        verdicts = judge_decisions(judge_tools, decisions)
        for old, new, before in events:
            after = verdicts.get(old.item_id)
            await auditor.event("judge_retry", {
                "item_id": old.item_id, "attempt": attempt, "reason_code": before.reason_code,
                "old_query": old.query, "new_query": new.query, "old_rule": old.rule_id, "new_rule": new.rule_id,
                "old_score": before.score, "new_score": after.score if after else None, "outcome": "retried"},
                actor="judge")
    return decisions, verdicts, retries


async def run_review(case_id: str, *, store, privacy, policy, redactor_llm, redactor_model: str,
                     judge_llm=None, judge_model: str = "", use_judge: bool = True,
                     cache: ExtractionCache | None = None, meter: CostMeter) -> ReviewResult:
    """Decide, judge (with retries), save. `cache=None` bypasses the model-call cache."""
    cache = cache or ExtractionCache(None)
    auditor = Auditor(store, case_id)
    got = await store.get_candidates(case_id)
    if got.get("truncated") or not got["items"]:
        raise ReviewFailed("candidates_incomplete")
    items = got["items"]

    tools = Tools(privacy, policy, auditor, redactor_llm, redactor_model, cache, meter)
    decisions = await decide_all(tools, items)
    result = ReviewResult(decisions)
    if use_judge:
        judge_tools = Tools(privacy, policy, auditor, judge_llm, judge_model, cache, meter)
        decisions, verdicts, result.retries = await judge_with_retries(items, decisions, tools, judge_tools, auditor)
        result.decisions, result.scores, result.judge_used = decisions, scores_of(verdicts), True
    flagged = {d.source_ref for d in result.decisions if d.judge_skip}
    result.retrieval_checks = await check_retrieval(tools, result.decisions, flagged)
    for d in result.decisions:
        await save_finding(store, case_id, d, result.scores, result.retries)
    result.cost_usd = meter.spent
    await auditor.event("redaction", result.summary(), actor="redactor")
    return result
