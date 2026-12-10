"""Run Discoverer, Redactor and Judge on one golden case with the real servers and real OpenAI models.

    uv run --env-file .env python scripts/review.py --case T01 [--no-judge] [--no-cache]

Prints the findings (no raw values), whether the golden findings were found, and the model cost. Synthetic data only.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents import live  # noqa: E402
from agents.findings_reader import read_findings  # noqa: E402
from agents.golden import load_case  # noqa: E402


def golden_misses(case_key: str, rows: list[dict]) -> list[str]:
    """Expected findings that are not among the saved ones (matched on source, field, disposition and rule)."""
    have = {(r["source"], r["field"], r["disposition"], r["rule"]) for r in rows}
    return [f"{e['source_ref']} {e['field']} {e['disposition']} {e['rule_id']}"
            for e in load_case(case_key)["expected_findings"]
            if (e["source_ref"], e["field"], e["disposition"], e["rule_id"]) not in have]


def print_table(rows: list[dict]) -> None:
    for r in rows:
        if r["rule"] == "R-GEN-01" and r["disposition"] == "disclose":
            continue                                            # plain disclosures are counted, not listed
        print(f"  {r['source']:28} {r['field']:15} {r['entity']:12} {r['disposition']:18} {r['rule']:9} "
              f"score={r['judge score']} {r['status']}")


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", required=True)
    ap.add_argument("--no-judge", action="store_true")
    ap.add_argument("--no-cache", action="store_true")
    args = ap.parse_args()
    case_id = live.new_case_id(args.case, "rev")
    result, _ = await live.run_golden_case(args.case, case_id, use_cache=not args.no_cache)
    if result.status != "discovered":
        print(f"{args.case}: {result.status} {result.reason_code}")
        return 1
    review = await live.run_review_case(case_id, use_cache=not args.no_cache, use_judge=not args.no_judge)
    rows = read_findings(case_id)
    print(f"{args.case} {case_id}: {review.summary()}")
    print_table(rows)
    misses = golden_misses(args.case, rows)
    print("golden findings:", "all found" if not misses else f"MISSING {misses}")
    return 0 if not misses else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
