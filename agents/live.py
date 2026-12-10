"""Runs one golden case through the real Discoverer. Shared by scripts/discover.py and app.py (one code path)."""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import openai

from .discoverer import DiscoveryResult, run_discovery
from .mcp_clients import open_review_servers, open_servers
from .note_extractor import ExtractionCache, OpenAIEntityLLM
from .tracing import Tracer
from .golden import load_case
from .review import ReviewResult, run_review
from .review_llm import CostMeter, OpenAIJson, cost_cap_usd, judge_model, redactor_model

ROOT = Path(__file__).resolve().parent.parent


def new_case_id(case_key: str, tag: str = "ui") -> str:
    """A unique case id per run. The audit trail is append-only, so ids must never repeat."""
    return f"{case_key}-{tag}-{datetime.now(timezone.utc):%Y%m%d%H%M%S%f}"


def model_name() -> str:
    return os.environ.get("OPENAI_MODEL_EXTRACT", "gpt-4o-mini")


def make_llm(tracer: Tracer) -> OpenAIEntityLLM:
    """The real model client. Raises if OPENAI_API_KEY is missing."""
    return OpenAIEntityLLM(tracer.wrap_openai(openai.OpenAI()), model_name())


def make_cache() -> ExtractionCache:
    return ExtractionCache(ROOT / ".cache" / "extractions")


async def run_golden_case(case_key: str, case_id: str, llm: Any = None, errlog: Any = None,
                          use_cache: bool = True) -> tuple[DiscoveryResult, list[dict]]:
    """Run intake and discovery for a golden case. Returns the result and the saved candidate items.

    use_cache=False forces a live model call: nothing is read from or written to the extraction cache.
    """
    case = load_case(case_key)
    tracer = Tracer.from_env()
    llm = llm or make_llm(tracer)
    request = {"case_id": case_id, "subject_id": case["subject_id"], "request_type": case["request_type"],
               "free_text": case.get("intake_text")}
    try:
        async with open_servers(errlog=errlog) as (db, store):
            result = await run_discovery(request, db=db, store=store, llm=llm, model=model_name(),
                                         cache=make_cache() if use_cache else None, tracer=tracer)
            items = (await store.get_candidates(case_id))["items"] if result.status == "discovered" else []
    except BaseExceptionGroup as group:        # the server tasks wrap the real error; callers want the real one
        raise _first_error(group) from None
    return result, items


def _first_error(group: BaseExceptionGroup) -> BaseException:
    error = group.exceptions[0]
    return _first_error(error) if isinstance(error, BaseExceptionGroup) else error


async def run_review_case(case_id: str, use_cache: bool = True, use_judge: bool = True, redactor_llm: Any = None,
                          judge_llm: Any = None, errlog: Any = None) -> ReviewResult:
    """Redactor and (optionally) Judge for a case that was already discovered. The same path the tests use."""
    client = None
    if redactor_llm is None or (use_judge and judge_llm is None):
        client = openai.OpenAI()                  # raises if OPENAI_API_KEY is missing; not wrapped for tracing
    redactor_llm = redactor_llm or OpenAIJson(client, redactor_model())
    judge_llm = judge_llm or (OpenAIJson(client, judge_model(), reasoning_effort="low") if use_judge else None)
    try:
        async with open_review_servers(errlog=errlog) as (store, privacy, policy):
            return await run_review(case_id, store=store, privacy=privacy, policy=policy, redactor_llm=redactor_llm,
                                    redactor_model=redactor_model(), judge_llm=judge_llm, judge_model=judge_model(),
                                    use_judge=use_judge, cache=make_cache() if use_cache else None,
                                    meter=CostMeter(cost_cap_usd()))
    except BaseExceptionGroup as group:
        raise _first_error(group) from None
