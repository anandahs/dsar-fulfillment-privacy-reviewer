"""The DSAR flow as a LangGraph graph: intake -> discover -> redact -> judge -> package, stopping at awaiting_approval.

The case is the graph's State (short-term memory). Each node is a small function that only CALLS the existing, tested
functions. A low Judge score sends the case back to redact (max 2 retries), then on to package. Human sign-off and
release are NOT in the graph: they stay a separate human step (agents/packager.py), blocked without a sign-off.
Run it with `graph.stream(initial_state(...), stream_mode="updates")`: one update per node, in order.
"""
from __future__ import annotations

import asyncio
import operator
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph

import item_view
from agents import live
from agents.discoverer import Auditor, ExtractionCache
from agents.judge import JUDGE_PASS_MARK, MAX_RETRIES, ReviewResult, save_finding, scores_of
from agents.judge import judge_decisions, retry_one, retryable
from agents.redactor import ReviewFailed, Tools, check_retrieval, decide_all
from golden_dataset import load_case
from tools import CostMeter, cost_cap_usd, judge_model, read_findings, redactor_model


class State(TypedDict, total=False):
    """One case. Every node reads what it needs from here and returns only what it changed."""
    # inputs
    case_key: str
    case_id: str
    use_cache: bool
    use_judge: bool
    # 1. intake
    request: dict
    # 2. discover
    status: str                    # discovered | rejected | failed
    message: str                   # reason code when not discovered
    items: list[dict]              # candidate items (masked)
    # 3. redact and 4. judge
    review_items: list[dict]       # the candidates the Redactor decides on (read back from the docstore)
    decisions: list                # Decision objects
    verdicts: dict                 # item_id -> Verdict
    overrides: dict                # item_id -> the Decision made again after a Judge retry
    tried: dict                    # item_id -> retry attempts used up
    retries: dict                  # item_id -> retries really made
    retry_events: list             # judge_retry audit events waiting for the new score
    round: int                     # how many retry rounds have run
    changed: bool                  # did the last redact change a decision?
    # shared helpers (made once)
    meter: Any
    cache: Any
    redactor_llm: Any
    judge_llm: Any
    # 5. package
    review: dict                   # summary shown in the UI
    retrieval: list[dict]
    findings: list[dict]
    stage: str                     # awaiting_approval when the graph is done
    # progress: one entry per node run, in order
    steps: Annotated[list[dict], operator.add]


def step(name: str, *lines: str) -> list[dict]:
    return [{"name": name, "lines": list(lines)}]


def initial_state(case_key: str, case_id: str, use_cache: bool = True, use_judge: bool = True) -> State:
    return {"case_key": case_key, "case_id": case_id, "use_cache": use_cache, "use_judge": use_judge,
            "status": "", "message": "", "round": 0, "tried": {}, "retries": {}, "overrides": {},
            "retry_events": [], "changed": True, "steps": []}


# ----------------------------------------------------------------------------
# Nodes
# ----------------------------------------------------------------------------

def intake(state: State) -> dict:
    # 1. intake: load the request. The checks (SQL, injection, case id) run inside discover and reject the case there.
    case = load_case(state["case_key"])
    request = {"case_id": state["case_id"], "subject_id": case["subject_id"], "request_type": case["request_type"],
               "free_text": case.get("intake_text")}
    return {"request": request, "steps": step("intake", f"{case['request_type']} request loaded")}


def discover(state: State) -> dict:
    # 2. discover: find the customer's data and the sensitive items in it
    result, items = asyncio.run(live.run_golden_case(
        case_id=state["case_id"], case_key=state["case_key"], use_cache=state["use_cache"]))
    lines = [f"{len(items)} candidate items"] if result.status == "discovered" else [f"{result.status}: {result.reason_code}"]
    return {"status": result.status, "message": result.reason_code or "", "items": items,
            "steps": step("discover", *lines)}


def make_helpers(state: State) -> dict:
    """The meter, the cache and the two model clients: made once, on the first redact."""
    if state.get("meter"):
        return {}
    redactor_llm, judge_llm = live.make_review_llms(state["use_judge"])
    return {"meter": CostMeter(cost_cap_usd()), "cache": (live.make_cache() if state["use_cache"] else None) or ExtractionCache(None),
            "redactor_llm": redactor_llm, "judge_llm": judge_llm}


def redact(state: State) -> dict:
    # 3. redact: decide each finding (rules first, the model only for ambiguous ones); after a low Judge score,
    #    search again with the Judge's better query and decide again
    got = {**state, **make_helpers(state)}
    first_pass = not got.get("decisions")
    changes = {k: got[k] for k in ("meter", "cache", "redactor_llm", "judge_llm")}

    async def work(store, privacy, policy):
        auditor = Auditor(store, state["case_id"])
        tools = Tools(privacy, policy, auditor, got["redactor_llm"], redactor_model(), got["cache"], got["meter"])
        if first_pass:
            found = await store.get_candidates(state["case_id"])
            if found.get("truncated") or not found["items"]:
                raise ReviewFailed("candidates_incomplete")
            return found["items"], await decide_all(tools, found["items"]), {}, {}, [], False
        return await retry_round(tools, auditor, got)

    items, decisions, overrides, tried, events, changed = asyncio.run(live.with_review_servers(work))
    if first_pass:
        overrides = {d.item_id: d for d in decisions if d.decided_by == "model"}
        return {**changes, "review_items": items, "decisions": decisions, "overrides": overrides, "changed": True,
                "steps": step("redact", f"{len(decisions)} findings", f"{len(overrides)} decided by the model")}
    return {**changes, "decisions": decisions, "overrides": overrides, "tried": tried, "retry_events": events,
            "retries": got["retries"], "round": got["round"] + 1, "changed": changed,
            "steps": step("redact", f"retry round {got['round'] + 1}", f"{len(events)} findings decided again")}


async def retry_round(tools: Tools, auditor: Auditor, got: dict):
    """One retry round for the model-decided findings the Judge scored below the pass mark."""
    attempt = got["round"] + 1
    tried, overrides, events = dict(got["tried"]), dict(got["overrides"]), []
    for old in retryable(got["decisions"], got["verdicts"], tried):
        tried[old.item_id] = attempt
        new = await retry_one(tools, auditor, old, got["verdicts"][old.item_id], attempt)
        if new:
            overrides[old.item_id] = new
            got["retries"][old.item_id] = got["retries"].get(old.item_id, 0) + 1
            events.append({"old": old, "new": new, "before": got["verdicts"][old.item_id], "attempt": attempt})
        else:
            tried[old.item_id] = MAX_RETRIES
    decisions = await decide_all(tools, got["review_items"], overrides) if events else got["decisions"]
    return got["review_items"], decisions, overrides, tried, events, bool(events)


def judge(state: State) -> dict:
    # 4. judge: a stronger model scores each non-trivial decision against the rule it cites
    if not state["use_judge"]:
        return {"verdicts": {}, "steps": step("judge", "Judge off")}
    if not state["changed"]:                                     # nothing was decided again: the scores stand
        return {"steps": step("judge", "no change, scores kept")}
    tools = Tools(None, None, None, state["judge_llm"], judge_model(), state["cache"], state["meter"])
    verdicts = judge_decisions(tools, state["decisions"])
    if state["retry_events"]:
        asyncio.run(live.with_review_servers(lambda store, *_: log_retries(store, state, verdicts)))
    below = sum(1 for v in verdicts.values() if v.score < JUDGE_PASS_MARK)
    return {"verdicts": verdicts, "retry_events": [],
            "steps": step("judge", f"{len(verdicts)} judged", f"{below} below the pass mark")}


async def log_retries(store, state: State, verdicts: dict) -> None:
    auditor = Auditor(store, state["case_id"])
    for e in state["retry_events"]:
        old, new, before, after = e["old"], e["new"], e["before"], verdicts.get(e["old"].item_id)
        await auditor.event("judge_retry", {
            "item_id": old.item_id, "attempt": e["attempt"], "reason_code": before.reason_code,
            "old_query": old.query, "new_query": new.query, "old_rule": old.rule_id, "new_rule": new.rule_id,
            "old_score": before.score, "new_score": after.score if after else None, "outcome": "retried"},
            actor="judge")


def package(state: State) -> dict:
    # 5. package: check the policy search, save the findings (status passed/pending), stop at awaiting_approval
    result = ReviewResult(state["decisions"], scores_of(state["verdicts"]), state["retries"], state["use_judge"])

    async def work(store, privacy, policy):
        auditor = Auditor(store, state["case_id"])
        tools = Tools(privacy, policy, auditor, state["redactor_llm"], redactor_model(), state["cache"], state["meter"])
        flagged = {d.source_ref for d in result.decisions if d.judge_skip}
        result.retrieval_checks = await check_retrieval(tools, result.decisions, flagged)
        for d in result.decisions:
            await save_finding(store, state["case_id"], d, result.scores, result.retries)
        result.cost_usd = state["meter"].spent
        await auditor.event("redaction", result.summary(), actor="redactor")

    asyncio.run(live.with_review_servers(work))
    return {"review": result.summary(), "retrieval": result.retrieval_checks,
            "findings": read_findings(state["case_id"]), "stage": "awaiting_approval",
            "steps": step("package", f"{len(result.decisions)} findings saved", "awaiting approval")}


# ----------------------------------------------------------------------------
# Edges and the graph
# ----------------------------------------------------------------------------

def after_discover(state: State) -> str:
    return "redact" if state["status"] == "discovered" else END


def after_judge(state: State) -> str:
    """A low score on a model-decided finding goes back to redact (max 2 rounds); otherwise on to package."""
    again = retryable(state["decisions"], state["verdicts"], state["tried"])
    return "redact" if state["use_judge"] and again and state["round"] < MAX_RETRIES else "package"


def build_graph():
    graph = StateGraph(State)
    for name, node in [("intake", intake), ("discover", discover), ("redact", redact), ("judge", judge),
                       ("package", package)]:
        graph.add_node(name, node)
    graph.add_edge(START, "intake")
    graph.add_edge("intake", "discover")
    graph.add_conditional_edges("discover", after_discover, ["redact", END])
    graph.add_edge("redact", "judge")
    graph.add_conditional_edges("judge", after_judge, ["redact", "package"])
    graph.add_edge("package", END)
    return graph.compile()


# ----------------------------------------------------------------------------
# The steps expander: states and plain lines for a whole run (the human steps too). Counts and codes only, no values.
# ----------------------------------------------------------------------------
RAN, STOPPED, NOT_RUN = "ran", "stopped", "not run"

# name, what kind of step it is
STEPS = [("intake", "code"), ("discover", "code + LLM"), ("redact", "rules + LLM"), ("judge", "LLM"),
         ("policy check", "code"), ("human sign-off", "human"), ("release", "code")]


def stopped_step(run: dict) -> str | None:
    """The step that stopped the run, or None."""
    if run["status"] == "rejected":
        return "intake"
    if run["status"] in ("failed", "error"):
        if run["message"].endswith(" at review") or run["view"].total > 0:
            return "redact"
        return "discover"
    return None


def signoff_of(run: dict) -> str:
    return run.get("signoff") or next((f["status"] for f in run["findings"] if f["status"] in ("approved", "rejected")), "")


def build_steps(run: dict) -> list[dict]:
    """One dict per step: name, kind, state (ran / stopped / not run) and a few plain lines."""
    stopped, review, view = stopped_step(run), run["review"], run["view"]
    reached = {"intake": True, "discover": True, "redact": bool(review),
               "judge": bool(review.get("judge_used")), "policy check": bool(review),
               "human sign-off": bool(signoff_of(run)), "release": bool(run.get("package"))}
    lines = {
        "intake": [f"rejected: {run['message']}"] if run["status"] == "rejected" else ["request accepted"],
        "discover": [f"{view.total} candidate items", f"{view.sensitive_count} sensitive", f"{view.flagged_count} flagged"],
        "redact": ([f"{review['findings']} findings", f"{review['by_model']} decided by the model",
                    ", ".join(f"{n} {name}" for name, n in sorted(review["dispositions"].items()))] if review else []),
        "judge": ([f"{review['judged']} judged", f"{review['judge_below_pass_mark']} below the pass mark",
                   f"{review['retries']} retries", f"model cost ${review['cost_usd']:.4f}"]
                  if review.get("judge_used") else (["Judge off"] if review else [])),
        "policy check": [f"{len(run['retrieval'])} searches for rule-decided note items"] if review else [],
        "human sign-off": [signoff_of(run)] if signoff_of(run) else (["waiting for a reviewer"] if review else []),
        "release": [f"{run['package']['items']} items released"] if run.get("package") else [],
    }
    names = [name for name, _ in STEPS]
    steps = []
    for i, (name, kind) in enumerate(STEPS):
        if stopped:                                     # everything before the stop ran, the rest did not
            state = RAN if i < names.index(stopped) else STOPPED if name == stopped else NOT_RUN
        else:
            state = RAN if reached[name] else NOT_RUN
        shown = [run["message"]] if state == STOPPED and run["status"] != "rejected" else lines[name]
        steps.append({"name": name, "kind": kind, "state": state, "lines": shown})
    return steps


def steps_summary(steps: list[dict], run: dict) -> str:
    """The expander title: how many steps are done and what the run is waiting for."""
    done = sum(1 for s in steps if s["state"] == RAN)
    total = len(steps)
    stopped = next((s["name"] for s in steps if s["state"] == STOPPED), None)
    if stopped:
        return f"{done} of {total} done, stopped at {stopped}"
    if run.get("package"):
        return f"{done} of {total} done, released"
    decision = signoff_of(run)
    if decision:
        return f"{done} of {total} done, {decision}" + (", ready to release" if decision == "approved" else "")
    return f"{done} of {total} done, waiting for sign-off"
