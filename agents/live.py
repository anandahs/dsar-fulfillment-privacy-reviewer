"""Helpers for the graph and scripts: run the real Discoverer and review servers. One code path for app, tests and CLI."""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import openai

from .discoverer import DiscoveryResult, run_discovery
from tools import open_review_servers, open_servers
from .discoverer import ExtractionCache, OpenAIEntityLLM
from tools import Tracer
from golden_dataset import load_case
from .packager import build_package, sign_off
from .judge import ReviewResult, run_review
from tools import CostMeter, OpenAIJson, cost_cap_usd, judge_model, redactor_model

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


def make_review_llms(use_judge: bool) -> tuple[Any, Any]:
    """The real Redactor and Judge model clients (not wrapped for tracing). Raises if OPENAI_API_KEY is missing."""
    client = openai.OpenAI()
    judge = OpenAIJson(client, judge_model(), reasoning_effort="low") if use_judge else None
    return OpenAIJson(client, redactor_model()), judge


async def run_review_case(case_id: str, use_cache: bool = True, use_judge: bool = True, redactor_llm: Any = None,
                          judge_llm: Any = None, errlog: Any = None) -> ReviewResult:
    """Redactor and (optionally) Judge for a case that was already discovered. The same path the tests use."""
    if redactor_llm is None or (use_judge and judge_llm is None):
        redactor_llm, judge_llm = make_review_llms(use_judge)
    try:
        async with open_review_servers(errlog=errlog) as (store, privacy, policy):
            return await run_review(case_id, store=store, privacy=privacy, policy=policy, redactor_llm=redactor_llm,
                                    redactor_model=redactor_model(), judge_llm=judge_llm, judge_model=judge_model(),
                                    use_judge=use_judge, cache=make_cache() if use_cache else None,
                                    meter=CostMeter(cost_cap_usd()))
    except BaseExceptionGroup as group:
        raise _first_error(group) from None


async def with_review_servers(work):
    """Run `work(store, privacy, policy)` against the docstore, privacy and policy servers (real error unwrapped)."""
    try:
        async with open_review_servers() as (store, privacy, policy):
            return await work(store, privacy, policy)
    except BaseExceptionGroup as group:
        raise _first_error(group) from None


async def _with_store(work):
    """Run `work(store)` against docstore. The real error is unwrapped from the server task group."""
    try:
        async with open_review_servers() as (store, _privacy, _policy):
            return await work(store)
    except BaseExceptionGroup as group:
        raise _first_error(group) from None


async def run_signoff(case_id: str, decision: str, reviewer: str, acknowledged: bool) -> dict:
    return await _with_store(lambda store: sign_off(store, case_id, decision, reviewer, acknowledged))


async def run_release(case_id: str) -> dict:
    return await _with_store(lambda store: build_package(store, case_id))
