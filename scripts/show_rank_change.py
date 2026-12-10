"""Prints where the expected rule ranks for each trap query: after the merge (RRF) and after the rerank.

    uv run python scripts/show_rank_change.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp_servers.policy import retrieval  # noqa: E402


# 1-based position of the rule in a list of rule dicts, or None if it is not there
def rank_of(rule_id, rules):
    for position, rule in enumerate(rules, start=1):
        if rule["rule_id"] == rule_id:
            return position
    return None


# One row per query: the expected rule, its rank before and after reranking, and the rule that ended up first
def rank_rows(queries):
    rows = []
    for name, case in queries.items():
        steps = retrieval.search_steps(case["query"])
        after = [rule for _, rule in steps["reranked"]]
        rows.append({"case": name, "expected": case["expected"],
                     "before": rank_of(case["expected"], steps["merged"]),
                     "after": rank_of(case["expected"], after), "top1": after[0]["rule_id"]})
    return rows


def format_table(rows):
    lines = ["case      expected   rank before  rank after  top-1 after rerank", "-" * 62]
    for r in rows:
        lines.append(f"{r['case']:<9} {r['expected']:<10} {str(r['before'] or '-'):>11}  {str(r['after'] or '-'):>10}  {r['top1']}")
    return "\n".join(lines)


if __name__ == "__main__":
    data = json.loads((ROOT / "evals" / "policy_queries.json").read_text())
    print(format_table(rank_rows(data["traps"])))
    print()
    print(format_table(rank_rows(data["pairs"])))
