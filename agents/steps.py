"""The steps of one run, for the "Workflow steps" expander (and later the diagram). Counts and codes only, no values."""
from __future__ import annotations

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
