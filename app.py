"""Streamlit UI: run a case (Discoverer, Redactor, Judge), review the findings, sign off, release the package."""
import asyncio

import streamlit as st

import item_view
from agents import live
from tools import read_audit_events
from agents.discoverer import CaseFailed
from tools import read_findings
from agents.packager import ReleaseBlocked, SignOffRefused, needs_attention
from agents.redactor import ReviewFailed
from graph import NOT_RUN, RAN, build_graph, build_steps, initial_state, steps_summary
from agents.judge import JUDGE_PASS_MARK
from tools import CostCapExceeded, judge_model, redactor_model

CASES = ["T01", "T03", "T05", "T06", "T08", "T10"]
TRY_THESE = {"T01": "T01 · own SSN typed into a note", "T03": "T03 · SAR note (must be withheld)",
             "T05": "T05 · prompt injection in a note", "T06": "T06 · SQL mutation request",
             "T08": "T08 · internal fraud flag on an account", "T10": "T10 · clean control"}


GRAPH = build_graph()


def run_case(case_key: str, use_cache: bool, use_judge: bool, on_step=None) -> dict:
    """Run the graph (intake, discover, redact, judge, package) and collect what the page shows."""
    case_id = live.new_case_id(case_key)
    run = {"case_key": case_key, "case_id": case_id, "status": "", "message": "", "view": item_view.build_view([]),
           "findings": [], "review": {}, "retrieval": [], "package": None}
    try:
        for update in GRAPH.stream(initial_state(case_key, case_id, use_cache, use_judge), stream_mode="updates"):
            for node, changes in update.items():
                run = apply_step(run, changes)
                if on_step:
                    on_step(node, changes["steps"][-1]["lines"])
    except CaseFailed as error:
        run.update(status="failed", message=f"{error.code} at {error.stage}")
    except (ReviewFailed, CostCapExceeded) as error:
        run.update(status="failed", message=f"{getattr(error, 'code', 'cost_cap_exceeded')} at review")
    except Exception as error:                      # show the type only: the text could contain secrets
        run.update(status="error", message=type(error).__name__)
    run["audit"] = read_audit_events(case_id)
    return run


def apply_step(run: dict, changes: dict) -> dict:
    """Copy what one graph node returned into the run the page shows."""
    for key in ("status", "message", "review", "retrieval", "findings"):
        if key in changes:
            run[key] = changes[key]
    if "items" in changes:
        run["view"] = item_view.build_view(changes["items"])
    return run


def sign_off(run: dict, decision: str, reviewer: str, acknowledged: bool) -> None:
    """Record the human decision, then reload the findings and the audit events."""
    run["signoff_error"] = ""
    try:
        asyncio.run(live.run_signoff(run["case_id"], decision, reviewer, acknowledged))
        run["signoff"] = decision
    except SignOffRefused as error:
        run["signoff_error"] = f"Sign-off refused: {error.code}"
    except Exception as error:
        run["signoff_error"] = f"Sign-off failed: {getattr(error, 'code', type(error).__name__)}"
    run["findings"] = read_findings(run["case_id"])
    run["audit"] = read_audit_events(run["case_id"])


def release(run: dict) -> None:
    run["package"], run["release_error"] = None, ""
    try:
        run["package"] = asyncio.run(live.run_release(run["case_id"]))
    except ReleaseBlocked as error:
        run["release_error"] = error.code
    except Exception as error:
        run["release_error"] = type(error).__name__
    run["audit"] = read_audit_events(run["case_id"])


def show_status(run: dict) -> None:
    text = f"{run['case_key']} ({run['case_id']}): {run['status']}"
    if run["status"] == "discovered":
        st.success(text)
    elif run["status"] == "rejected":
        st.warning(f"{text}, reason {run['message']}")
    else:
        st.error(f"{text}, {run['message']}")


BADGE_COLORS = {"injection_suspected": "red", "sensitivity:internal": "orange"}


def badge(flag: str) -> str:
    return f":{BADGE_COLORS.get(flag, 'gray')}-badge[{flag}]"


def sensitive_mark(is_sensitive: bool) -> str:
    return " :violet-badge[sensitive]" if is_sensitive else ""


def show_record(record: item_view.Record) -> None:
    flags = " ".join(badge(flag) for flag in record.flags)
    st.markdown(f"**{record.title}** {flags}")
    st.markdown(", ".join(f.name + sensitive_mark(f.sensitive) for f in record.fields))
    for entity in record.entities:
        times = f" ×{entity.count}" if entity.count > 1 else ""
        st.markdown(f"- {entity.type}{times}{sensitive_mark(entity.sensitive)}")


def show_summary(view: item_view.View) -> None:
    counts = " · ".join(f"{item_view.ITEM_NAMES[g.table]} items {view.item_counts[g.table]}" for g in view.groups)
    st.markdown(f"**{view.total} items** · {counts}  \n"
                f"sensitive {view.sensitive_count} · flagged records {view.flagged_count}")


def show_items(view: item_view.View) -> None:
    show_summary(view)
    for group in view.groups:
        if group.records:
            with st.expander(f"{group.title} ({len(group.records)})", expanded=group.open):
                for record in group.records:
                    show_record(record)


COLUMNS = ["item", "disposition", "rule", "judge score", "decided by", "status", "needs attention"]


def finding_rows(findings: list[dict]) -> tuple[list[dict], list[dict]]:
    """Split into the rows to look at (attention first) and the plain disclosures."""
    shown, plain = [], []
    for f in findings:
        row = {**f, "needs attention": "yes" if needs_attention({"status": f["status"], "disposition": f["disposition"],
                                                                 "rule_id": f["rule"]}) else ""}
        plain_disclosure = f["disposition"] == "disclose" and f["rule"] == "R-GEN-01"
        (plain if plain_disclosure else shown).append(row)
    shown.sort(key=lambda row: row["needs attention"] == "")
    return shown, plain


def show_findings(run: dict) -> list[dict]:
    """The findings table. Returns the rows that need the reviewer's attention."""
    shown, plain = finding_rows(run["findings"])
    attention = [row for row in shown if row["needs attention"]]
    info = run["review"]
    st.markdown(f"**{info['findings']} findings** · judged {info['judged']} · below pass mark "
                f"{info['judge_below_pass_mark']} · decided by model {info['by_model']} · "
                f"Judge {'on' if info['judge_used'] else 'off'} · model cost ${info['cost_usd']:.4f}")
    if attention:
        st.warning(f"{len(attention)} finding(s) need your attention (listed first). They do not release anything by "
                   "themselves, but you must tick the box below before you can approve.", title="Check these first")
    st.dataframe([{c: row[c] for c in COLUMNS} for row in shown], width="stretch", alt="Findings that need a look")
    with st.expander(f"Plain disclosures ({len(plain)})"):
        st.dataframe([{c: row[c] for c in COLUMNS} for row in plain], width="stretch", alt="Plain disclosures")
    return attention


STEP_ICONS = {RAN: ":material/check_circle:", NOT_RUN: ":material/radio_button_unchecked:", "stopped": ":material/cancel:"}


def show_steps(run: dict) -> None:
    steps = build_steps(run)
    with st.expander(f"Workflow steps ({steps_summary(steps, run)})"):
        for step in steps:
            st.markdown(f"{STEP_ICONS[step['state']]} **{step['name']}** · {step['kind']} · {step['state']}")
            for line in step["lines"]:
                st.caption(line)


def queue_run(case: str) -> None:
    """Button callback: choose the case and ask the page to run it."""
    st.session_state["case"], st.session_state["queued"] = case, True


def show_retrieval(checks: list[dict]) -> None:
    """What the policy search returns for the note-level items the rules decided. For information only."""
    with st.expander(f"Policy search for rule-decided note items ({len(checks)})"):
        st.caption("Each query is built from the entity type and the decision only, never from note text. "
                   "A mismatch is information for you: it changes no status and is not in the check list.")
        if not checks:
            st.caption("Nothing to confirm: every note item was a plain disclosure.")
            return
        rows = [{"query": c["query"], "items": c["items"], "top 3 rules": ", ".join(c["top_rules"]),
                 "rule chosen": ", ".join(c["chosen_in_top3"]),
                 "in top 3": "yes" if all(c["chosen_in_top3"].values()) else "no"} for c in checks]
        st.dataframe(rows, width="stretch", alt="Policy search results for rule-decided note items")


def show_signoff(run: dict, attention: list[dict]) -> None:
    st.subheader("Human sign-off")
    done = run.get("signoff") or any(row["status"] in ("approved", "rejected") for row in run["findings"])
    if done:
        st.info(f"Decision recorded: {run.get('signoff') or run['findings'][0]['status']}", icon=":material/gavel:")
        return
    if run.get("signoff_error"):
        st.error(run["signoff_error"])
    reviewer = st.text_input("Reviewer name", key="reviewer")
    acknowledged = st.checkbox(f"I have looked at the {len(attention)} finding(s) that need attention",
                               key="ack") if attention else False
    ready = bool(reviewer.strip()) and (acknowledged or not attention)
    approve, reject, _ = st.columns([1, 1, 4])
    if approve.button("Approve", type="primary", key="approve", disabled=not ready):
        sign_off(run, "approved", reviewer.strip(), acknowledged)
        st.rerun()
    if reject.button("Reject", key="reject", disabled=not reviewer.strip()):
        sign_off(run, "rejected", reviewer.strip(), False)
        st.rerun()


def show_release(run: dict) -> None:
    st.subheader("Release")
    if st.button("Prepare disclosure package", key="release"):
        release(run)
    if run.get("release_error"):
        st.error(f"Release blocked: {run['release_error']}", icon=":material/block:")
    if run.get("package"):
        package = run["package"]
        st.success(f"Released: {package['items']} items in the package.")
        st.download_button("Download package", package["text"], file_name=f"{run['case_id']}.md", key="download")
        with st.expander("Package preview", expanded=True):
            st.markdown(package["text"])


st.set_page_config(page_title="DSAR reviewer", layout="wide")

with st.sidebar:
    st.subheader("Try these")
    for key, label in TRY_THESE.items():
        st.button(label, key=f"try_{key}", on_click=queue_run, args=(key,), width="stretch")
    st.divider()
    use_judge = st.checkbox("Judge on", value=True, key="judge_on")
    bypass_cache = st.checkbox("Bypass cache for this run", value=False, key="bypass_cache")
    st.caption(f"Discoverer model: {live.model_name()}  \nRedactor model: {redactor_model()}  \nJudge model: {judge_model()}  \n"
               f"Judge pass mark: {JUDGE_PASS_MARK}")

st.title("DSAR reviewer")
st.caption("Synthetic data only. Raw values are never shown here.")

case_key = st.selectbox("Case", CASES, key="case")
queued = st.session_state.pop("queued", False)
if st.button("Run", type="primary", key="run") or queued:
    with st.status("Running the case", expanded=True) as progress:
        st.session_state["last_run"] = run_case(
            case_key, use_cache=not bypass_cache, use_judge=use_judge,
            on_step=lambda node, lines: st.write(f"**{node}** · " + " · ".join(lines)))
        progress.update(label="Run finished", state="complete")

run = st.session_state.get("last_run")
if run:
    show_status(run)
    show_steps(run)
    if run["findings"]:
        st.subheader("Findings")
        attention = show_findings(run)
        show_retrieval(run["retrieval"])
        show_signoff(run, attention)
        show_release(run)
    st.subheader("Candidate items")
    show_items(run["view"])
    st.subheader("Audit events")
    st.dataframe(run["audit"], width="stretch", alt="Audit events for the case")
