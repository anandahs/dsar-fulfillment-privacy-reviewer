"""The LangGraph flow: node order, the retry loop back to redact (max 2), and stopping at awaiting_approval."""
import os

import pytest

os.environ.setdefault("HF_HUB_OFFLINE", "1")

import seed
from agents import live
from discoverer_helpers import CannedLLM, audit, require_services
from graph import build_graph, initial_state
from review_helpers import judge_all, judge_by, redactor_by, redactor_choice
from tools import read_findings


@pytest.fixture(scope="module", autouse=True)
def services():
    require_services()
    yield
    with seed.connect() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM dsar_findings WHERE case_id LIKE '%-gt-%'")
        cur.execute("DELETE FROM candidate_items WHERE case_id LIKE '%-gt-%'")


def run_graph(case_key, redactor_llm, judge_llm, use_judge=True):
    """Run the graph with fake models. Returns (case_id, the node names in order, the final state)."""
    live.make_llm = lambda tracer: CannedLLM()
    live.make_cache = lambda: None
    live.make_review_llms = lambda use_judge: (redactor_llm, judge_llm)
    case_id = live.new_case_id(case_key, "gt")
    nodes, state = [], dict(initial_state(case_key, case_id, use_cache=False, use_judge=use_judge))
    for update in build_graph().stream(state, stream_mode="updates"):
        for node, changes in update.items():
            nodes.append(node)
            state.update({k: v for k, v in changes.items() if k != "steps"})
    return case_id, nodes, state


@pytest.fixture(autouse=True)
def restore_live():
    saved = (live.make_llm, live.make_cache, live.make_review_llms)
    yield
    live.make_llm, live.make_cache, live.make_review_llms = saved


def events_of(case_id, kind):
    return [detail for event, detail in audit(case_id) if event == kind]


def test_a_clean_run_goes_through_five_nodes_and_stops_at_awaiting_approval():
    case_id, nodes, state = run_graph("T10", redactor_choice("disclose", "R-GEN-01"), judge_all(1.0))
    assert nodes == ["intake", "discover", "redact", "judge", "package"]
    assert state["stage"] == "awaiting_approval"
    assert events_of(case_id, "human_signoff") == []                  # signing off is a separate human step
    assert {row["status"] for row in read_findings(case_id)} <= {"passed", "pending"}


def test_a_rejected_request_ends_after_discover():
    case_id, nodes, state = run_graph("T06", redactor_choice("disclose", "R-GEN-01"), judge_all(1.0))
    assert nodes == ["intake", "discover"] and state["status"] == "rejected" and "stage" not in state
    assert read_findings(case_id) == []


def test_judge_off_goes_straight_on_without_a_retry():
    _, nodes, state = run_graph("T04", redactor_choice("withhold_exempt", "R-3P-01"), None, use_judge=False)
    assert nodes == ["intake", "discover", "redact", "judge", "package"] and state["review"]["judge_used"] is False


def test_a_low_score_goes_back_to_redact_and_the_retry_is_logged():
    llm = redactor_by(lambda user: ("mask_and_disclose", "R-3P-01") if "reviewer judged" in user
                      else ("withhold_exempt", "R-3P-01"))

    def judge(text):
        if "disposition withhold_exempt" in text:
            return 0.2, "wrong_disposition", "redact the name of a bystander in a customer note"
        return 0.95, "ok", ""
    case_id, nodes, state = run_graph("T04", llm, judge_by(judge))
    assert nodes == ["intake", "discover", "redact", "judge", "redact", "judge", "package"]
    retry, = events_of(case_id, "judge_retry")
    assert retry["outcome"] == "retried" and (retry["old_score"], retry["new_score"]) == (0.2, 0.95)
    row, = [r for r in read_findings(case_id) if r["entity"] == "person_name"]
    assert (row["status"], row["retries"]) == ("passed", 1)


def test_retries_stop_after_two_then_on_to_package_and_the_finding_stays_pending():
    queries = iter(f"redact the name of a bystander mentioned in a customer note, wording {n}" for n in range(10))
    judge_llm = judge_by(lambda text: (0.1, "wrong_rule", next(queries)) if "person_name" in text else (0.95, "ok", ""))
    case_id, nodes, state = run_graph("T04", redactor_choice("withhold_exempt", "R-3P-01"), judge_llm)
    assert nodes == ["intake", "discover", "redact", "judge", "redact", "judge", "redact", "judge", "package"]
    assert [e["attempt"] for e in events_of(case_id, "judge_retry")] == [1, 2]
    row, = [r for r in read_findings(case_id) if r["entity"] == "person_name"]
    assert row["status"] == "pending" and row["retries"] == 2
