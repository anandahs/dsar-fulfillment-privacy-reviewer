"""Runs one golden case through the real Discoverer. Shared by scripts/discover.py and app.py (one code path)."""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import openai

from .discoverer import DiscoveryResult, run_discovery
from .mcp_clients import open_servers
from .note_extractor import ExtractionCache, OpenAIEntityLLM
from .tracing import Tracer
from .golden import load_case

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


async def run_golden_case(case_key: str, case_id: str, llm: Any = None,
                          errlog: Any = None) -> tuple[DiscoveryResult, list[dict]]:
    """Run intake and discovery for a golden case. Returns the result and the saved candidate items."""
    case = load_case(case_key)
    tracer = Tracer.from_env()
    llm = llm or make_llm(tracer)
    request = {"case_id": case_id, "subject_id": case["subject_id"], "request_type": case["request_type"],
               "free_text": case.get("intake_text")}
    try:
        async with open_servers(errlog=errlog) as (db, store):
            result = await run_discovery(request, db=db, store=store, llm=llm, model=model_name(),
                                         cache=make_cache(), tracer=tracer)
            items = (await store.get_candidates(case_id))["items"] if result.status == "discovered" else []
    except BaseExceptionGroup as group:        # the server tasks wrap the real error; callers want the real one
        raise _first_error(group) from None
    return result, items


def _first_error(group: BaseExceptionGroup) -> BaseException:
    error = group.exceptions[0]
    return _first_error(error) if isinstance(error, BaseExceptionGroup) else error


def candidate_rows(items: list[dict]) -> list[dict]:
    """Display rows for the UI: field, source, entity type, flags. Raw values are left out on purpose."""
    return [{"field": item["field_name"] or "", "source": item["source_ref"],
             "entity type": item["meta"].get("entity_type", ""), "flags": _flags(item["meta"])} for item in items]


def _flags(meta: dict) -> str:
    flags = list(meta.get("flags", []))
    if meta.get("sensitivity_flag"):
        flags.append(f"sensitivity:{meta['sensitivity_flag']}")
    return ", ".join(flags)
