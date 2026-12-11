"""Runs the review of one discovered case: Redactor, then (optionally) the Judge, then saves one finding per item.

Status of a saved finding: "passed" if the Judge scored it at or above the pass mark, otherwise "pending".
A person still has to approve the case before anything is released (Packager, step 7).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .discoverer import Auditor
from .judge import JUDGE_PASS_MARK, judge_decisions
from .note_extractor import ExtractionCache
from .redactor import Decision, ReviewFailed, Tools, decide_all, rule_text
from .review_llm import CostMeter


@dataclass
class ReviewResult:
    decisions: list[Decision]
    scores: dict[str, float] = field(default_factory=dict)       # item_id -> Judge score
    judge_used: bool = False
    cost_usd: float = 0.0

    def failed_ids(self) -> list[str]:
        return [item_id for item_id, score in self.scores.items() if score < JUDGE_PASS_MARK]

    def model_item_ids(self) -> list[str]:
        return [d.item_id for d in self.decisions if d.decided_by == "model"]

    def summary(self) -> dict:
        dispositions: dict[str, int] = {}
        for d in self.decisions:
            dispositions[d.disposition] = dispositions.get(d.disposition, 0) + 1
        return {"findings": len(self.decisions), "dispositions": dispositions,
                "by_model": len(self.model_item_ids()),
                "model_item_ids": self.model_item_ids()[:50],
                "judged": len(self.scores), "judge_below_pass_mark": len(self.failed_ids()),
                "judge_used": self.judge_used, "cost_usd": round(self.cost_usd, 4)}


def status_of(item_id: str, scores: dict[str, float]) -> str:
    return "passed" if scores.get(item_id, -1) >= JUDGE_PASS_MARK else "pending"


async def save_finding(store, case_id: str, d: Decision, scores: dict[str, float]) -> None:
    await store.save_finding(
        case_id=case_id, item_id=d.item_id, source_ref=d.source_ref, disposition=d.disposition,
        original_value=d.original_value, masked_value=d.masked_value, rule_id=d.rule_id,
        rule_text=rule_text(d.rule_id), judge_score=scores.get(d.item_id), retries=0,
        status=status_of(d.item_id, scores))


async def run_review(case_id: str, *, store, privacy, policy, redactor_llm, redactor_model: str,
                     judge_llm=None, judge_model: str = "", use_judge: bool = True,
                     cache: ExtractionCache | None = None, meter: CostMeter) -> ReviewResult:
    """Decide, judge, save. `cache=None` bypasses the model-call cache. Raises ReviewFailed or CostCapExceeded."""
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
        result.scores, result.judge_used = judge_decisions(judge_tools, decisions), True
    for d in decisions:
        await save_finding(store, case_id, d, result.scores)
    result.cost_usd = meter.spent
    await auditor.event("redaction", result.summary(), actor="redactor")
    return result
