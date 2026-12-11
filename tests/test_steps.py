"""The steps shown in the "Workflow steps" expander: states and plain lines, from a run's results only."""
import item_view
from graph import NOT_RUN, RAN, STOPPED, build_steps

REVIEW = {"findings": 27, "dispositions": {"disclose": 23, "mask_and_disclose": 4}, "by_model": 0, "judged": 4,
          "judge_below_pass_mark": 0, "retries": 0, "judge_used": True, "cost_usd": 0.0055}


def make_run(**changes):
    run = {"case_key": "T01", "case_id": "T01-x", "status": "discovered", "message": "",
           "view": item_view.build_view([]), "findings": [{"status": "pending"}], "review": REVIEW,
           "retrieval": [{"query": "q"}], "package": None}
    run.update(changes)
    return run


def states(run):
    return {step["name"]: step["state"] for step in build_steps(run)}


def test_a_finished_run_waiting_for_a_reviewer():
    got = states(make_run())
    assert [got[n] for n in ("intake", "discover", "redact", "judge", "policy check")] == [RAN] * 5
    assert got["human sign-off"] == got["release"] == NOT_RUN
    assert "waiting for a reviewer" in next(s for s in build_steps(make_run()) if s["name"] == "human sign-off")["lines"]


def test_a_rejected_request_stops_at_intake_and_nothing_else_ran():
    got = states(make_run(status="rejected", message="INTAKE_SQL_MUTATION", findings=[], review={}, retrieval=[]))
    assert got["intake"] == STOPPED and set(v for k, v in got.items() if k != "intake") == {NOT_RUN}


def test_judge_off_is_not_run_and_says_so():
    steps = build_steps(make_run(review={**REVIEW, "judge_used": False, "judged": 0}))
    judge = next(s for s in steps if s["name"] == "judge")
    assert judge["state"] == NOT_RUN and judge["lines"] == ["Judge off"]


def test_a_failure_in_the_review_stops_at_redact_and_discover_ran():
    got = states(make_run(status="failed", message="judge_invalid_after_retry at review", findings=[], review={},
                          retrieval=[]))
    assert got["discover"] == RAN and got["redact"] == STOPPED and got["judge"] == NOT_RUN


def test_a_failure_before_any_item_stops_at_discover():
    got = states(make_run(status="failed", message="llm_call_failed at extract_entities", findings=[], review={},
                          retrieval=[]))
    assert got["intake"] == RAN and got["discover"] == STOPPED and got["redact"] == NOT_RUN


def test_signed_off_and_released_run_everything():
    run = make_run(findings=[{"status": "approved"}], package={"items": 26})
    assert set(states(run).values()) == {RAN}


def test_the_lines_hold_counts_and_codes_only():
    text = " ".join(line for step in build_steps(make_run()) for line in step["lines"])
    assert "27 findings" in text and "4 judged" in text.replace("judged", "judged") and "$0.0055" in text


def test_summary_wording_for_waiting_stopped_approved_and_released_runs():
    from graph import steps_summary

    def title(**changes):
        run = make_run(**changes)
        return steps_summary(build_steps(run), run)
    assert title() == "5 of 7 done, waiting for sign-off"
    assert title(status="rejected", message="X", findings=[], review={}, retrieval=[]) == "0 of 7 done, stopped at intake"
    assert title(findings=[{"status": "approved"}]) == "6 of 7 done, approved, ready to release"
    assert title(findings=[{"status": "rejected"}]) == "6 of 7 done, rejected"
    assert title(findings=[{"status": "approved"}], package={"items": 3}) == "7 of 7 done, released"
