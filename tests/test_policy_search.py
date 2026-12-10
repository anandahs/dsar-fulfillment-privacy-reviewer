"""Policy search: the expected rule for each trap is in the top 3. Local models only: no network, no OpenAI.

Needs the models once: uv run python scripts/download_models.py. Without them these tests skip.
"""
import json
import os
import re
import socket
import sys
import tempfile
from pathlib import Path

os.environ["HF_HUB_OFFLINE"] = "1"                 # before fastembed loads: a missing model fails instead of downloading

import pytest
from mcp.server.mcpserver.exceptions import ToolError

import seed_data as d
from mcp_helpers import run_session, tool_json
from mcp_servers.policy import retrieval
from mcp_servers.policy import server
from mcp_servers.privacy_tools.citations import load_rules

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from show_rank_change import format_table, rank_rows  # noqa: E402

QUERIES = json.loads((ROOT / "evals" / "policy_queries.json").read_text())
GOLDEN = json.loads((ROOT / "evals" / "golden.json").read_text())
MODULE = "mcp_servers.policy.server"


@pytest.fixture(scope="module", autouse=True)
def models_ready():
    try:
        retrieval.search("warm up")
    except Exception as error:
        pytest.skip(f"models not downloaded ({type(error).__name__}): run scripts/download_models.py")


def top_rules(query):
    return [r["rule_id"] for r in retrieval.search(query)]


def error(call, *args):
    with pytest.raises(ToolError) as e:
        call(*args)
    return json.loads(str(e.value))["error"]


# ================================================================== the traps
def test_the_trap_queries_use_the_expected_rules_in_golden_json():
    rule_ids = lambda case: set(re.findall(r"R-[A-Z0-9]+-\d\d", json.dumps(case)))
    golden = {c["case_id"]: rule_ids(c) for c in GOLDEN["cases"]}
    golden["T10"].add(GOLDEN["baseline_rules"]["*"]["rule_id"])             # the clean control relies on the baseline rule
    for case_id, case in QUERIES["traps"].items():
        assert case["expected"] in golden[case_id], case_id


@pytest.mark.parametrize("case_id", list(QUERIES["traps"]))
def test_each_trap_finds_its_expected_rule_in_the_top_3(case_id):
    case = QUERIES["traps"][case_id]
    assert case["expected"] in top_rules(case["query"])


@pytest.mark.parametrize("case_id", list(QUERIES["pairs"]))
def test_each_look_alike_rule_is_found_in_the_top_3(case_id):
    case = QUERIES["pairs"][case_id]
    assert case["expected"] in top_rules(case["query"])


def test_rank_table_before_and_after_the_rerank(capsys):
    rows = rank_rows(QUERIES["traps"]) + rank_rows(QUERIES["pairs"])
    with capsys.disabled():
        print("\n" + format_table(rank_rows(QUERIES["traps"])) + "\n\n" + format_table(rank_rows(QUERIES["pairs"])))
    assert all(r["after"] is not None and r["after"] <= 3 for r in rows)
    assert all(r["before"] is not None for r in rows)                      # the merge already had the rule in its top 10


def test_the_rerank_moves_at_least_one_expected_rule_up():
    rows = rank_rows(QUERIES["traps"])
    assert any(r["after"] < r["before"] for r in rows)                      # T10: third after the merge, first after rerank


def test_the_query_runs_a_meaning_search_and_a_word_search_merged_with_rrf(monkeypatch):
    client, seen = retrieval.get_qdrant(), {}
    original = client.query_points

    def spy(*args, **kwargs):
        seen.update(kwargs)
        return original(*args, **kwargs)

    monkeypatch.setattr(client, "query_points", spy)
    retrieval.merged_top_10("note with a bystander")
    assert sorted(p.using for p in seen["prefetch"]) == ["meaning", "words"]
    assert all(p.limit == 10 for p in seen["prefetch"]) and seen["limit"] == 10
    assert seen["query"].rrf.k == 60


def test_the_search_makes_no_network_calls(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a network connection was attempted")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    assert top_rules(QUERIES["traps"]["T01"]["query"])[0] == "R-PII-01"


# ================================================================== the index and the result shape
def test_the_index_has_one_point_per_rule_with_rule_id_and_text():
    rules = load_rules()
    assert len(rules) >= 19 and {"R-RET-02", "R-RET-03", "R-3P-03", "R-PCI-02", "R-EXM-03"} <= set(rules)
    points, _ = retrieval.get_qdrant().scroll(retrieval.COLLECTION, limit=100, with_payload=True)
    assert sorted(p.payload["rule_id"] for p in points) == sorted(rules)
    assert all(set(p.payload) == {"rule_id", "text"} for p in points)


def test_a_search_returns_three_rules_best_first_with_only_rule_id_text_and_score():
    results = retrieval.search("note contains a social security number")
    assert len(results) == retrieval.TOP_K == 3
    assert all(set(r) == {"rule_id", "text", "score"} for r in results)
    scores = [r["score"] for r in results]
    assert scores == sorted(scores, reverse=True)
    assert results[0]["text"] == load_rules()[results[0]["rule_id"]]["text"]


def test_the_merge_keeps_at_most_ten_candidates_and_the_rerank_keeps_them_all():
    steps = retrieval.search_steps("withhold the record")
    assert len(steps["merged"]) <= 10
    assert sorted(r["rule_id"] for r in steps["merged"]) == sorted(r["rule_id"] for _, r in steps["reranked"])


# ================================================================== the tool: errors and what it never does
@pytest.mark.parametrize("bad", [None, 5, "", "   ", ["x"], "x" * (server.MAX_QUERY + 1)])
def test_a_bad_query_is_an_invalid_input_error(bad):
    assert error(server.search_policy, bad) == {"code": "INVALID_INPUT", "fields": ["query"]}


@pytest.mark.parametrize("query", [f"note with ssn {d.T01_SSN}", f"memo has card {d.T02_CARD}",
                                   f"account {d.T07_OTHER_ACCOUNT} mentioned", "ssn 987654321 typed in"])
def test_a_query_with_an_ssn_card_or_account_number_is_rejected_before_any_search(query, monkeypatch):
    monkeypatch.setattr(retrieval, "search", lambda q: pytest.fail("the search must not run"))
    assert error(server.search_policy, query) == {"code": "PII_IN_QUERY"}


def test_the_tool_returns_results_in_a_results_list():
    out = server.search_policy("internal note about a suspicious activity report")
    assert out["results"][0]["rule_id"] == "R-EXM-01" and len(out["results"]) == 3


def test_a_failure_in_the_models_is_a_fixed_error_that_does_not_echo_the_message(monkeypatch):
    def broken(query):
        raise RuntimeError("secret detail 987-65-4321")
    monkeypatch.setattr(retrieval, "search", broken)
    assert error(server.search_policy, "anything") == {"code": "MODELS_UNAVAILABLE"}


def test_stdio_server_returns_results_and_keeps_the_query_out_of_stdout_and_stderr():
    query = "a distinctive question about legal advice from the bank's lawyers"

    async def steps(s):
        tools = [t.name for t in (await s.list_tools()).tools]
        ok = await s.call_tool("search_policy", {"query": query})
        pii = await s.call_tool("search_policy", {"query": f"has ssn {d.T01_SSN}"})
        return tools, ok, pii

    (tools, ok, pii), stderr, protocol_errors = run_session(MODULE, steps)
    assert tools == ["search_policy"] and not protocol_errors
    results = json.loads(ok.content[0].text)["results"]
    assert results[0]["rule_id"] == "R-EXM-04" and all(set(r) == {"rule_id", "text", "score"} for r in results)
    assert pii.is_error and tool_json(pii)["error"] == {"code": "PII_IN_QUERY"}
    assert "distinctive question" not in stderr and d.T01_SSN not in stderr + pii.content[0].text
    assert "search_policy results=3" in stderr


def test_missing_models_give_a_clear_error_instead_of_a_download():
    empty = tempfile.mkdtemp()                                           # a cache with no models, and no network allowed

    async def steps(s):
        return await s.call_tool("search_policy", {"query": "suspicious activity report"})

    res, stderr, _ = run_session(MODULE, steps, env={"FASTEMBED_CACHE_PATH": empty, "HF_HUB_OFFLINE": "1"})
    assert res.is_error and tool_json(res)["error"] == {"code": "MODELS_UNAVAILABLE"}
    assert "MODELS_UNAVAILABLE" not in stderr or "search_policy failed" in stderr
