"""Run the Discoverer on one golden case against the real servers and the real OpenAI model.

    uv run --env-file .env python scripts/discover.py --case T01 --case-id T01-live-1

Requires OPENAI_API_KEY. Tracing to LangSmith happens only if LANGSMITH_TRACING=true and LANGSMITH_API_KEY are set
in .env. Prints counts and IDs only, never record values. Synthetic data only.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import openai  # noqa: E402

from agents.discoverer import run_discovery  # noqa: E402
from agents.mcp_clients import open_servers  # noqa: E402
from agents.note_extractor import ExtractionCache, OpenAIEntityLLM  # noqa: E402
from agents.tracing import Tracer  # noqa: E402


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", required=True, help="golden case id, e.g. T01")
    ap.add_argument("--case-id", required=True, help="unique case_id for this run, e.g. T01-live-1")
    args = ap.parse_args()
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(name)s %(levelname)s %(message)s")

    if not os.environ.get("OPENAI_API_KEY"):
        print("OPENAI_API_KEY is not set in .env: cannot make a live model call.", file=sys.stderr)
        return 2
    golden = json.loads((ROOT / "evals" / "golden.json").read_text())
    case = next(c for c in golden["cases"] if c["case_id"] == args.case)
    model = os.environ.get("OPENAI_MODEL_EXTRACT", "gpt-4o-mini")

    tracer = Tracer.from_env()
    print(f"tracing: {'ON, project ' + tracer.project if tracer.enabled else 'off (' + tracer.reason + ')'}",
          file=sys.stderr)
    llm = OpenAIEntityLLM(tracer.wrap_openai(openai.OpenAI()), model)
    request = {"case_id": args.case_id, "subject_id": case["subject_id"], "request_type": case["request_type"],
               "free_text": case.get("intake_text")}
    async with open_servers() as (db, store):
        result = await run_discovery(request, db=db, store=store, llm=llm, model=model,
                                     cache=ExtractionCache(ROOT / ".cache" / "extractions"), tracer=tracer)
    print(json.dumps(result.trace_summary(), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
