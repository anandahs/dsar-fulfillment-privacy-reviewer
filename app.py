"""Streamlit UI for the Discoverer: pick a case, run it, see the candidate items and the audit events."""
import asyncio

import streamlit as st

from agents import item_view, live
from agents.audit_reader import read_audit_events
from agents.discoverer import CaseFailed

CASES = ["T01", "T03", "T05", "T06", "T08", "T10"]


def run_case(case_key: str, use_cache: bool) -> dict:
    """Run one case with the real Discoverer and collect what the page shows."""
    case_id = live.new_case_id(case_key)
    run = {"case_key": case_key, "case_id": case_id, "status": "", "message": "", "view": item_view.build_view([])}
    try:
        result, items = asyncio.run(live.run_golden_case(case_id=case_id, case_key=case_key, use_cache=use_cache))
        run.update(status=result.status, message=result.reason_code or "", view=item_view.build_view(items))
    except CaseFailed as error:
        run.update(status="failed", message=f"{error.code} at {error.stage}")
    except Exception as error:                      # show the type only: the text could contain secrets
        run.update(status="error", message=type(error).__name__)
    run["audit"] = read_audit_events(case_id)
    return run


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


st.set_page_config(page_title="DSAR reviewer", layout="wide")
st.title("DSAR reviewer")
st.caption("Synthetic data only. Raw values are never shown here.")

case_key = st.selectbox("Case", CASES, key="case")
bypass_cache = st.checkbox("Bypass cache for this run", value=False, key="bypass_cache")
if st.button("Run", type="primary", key="run"):
    with st.spinner("Running the Discoverer"):
        st.session_state["last_run"] = run_case(case_key, use_cache=not bypass_cache)

run = st.session_state.get("last_run")
if run:
    show_status(run)
    st.subheader("Candidate items")
    show_items(run["view"])
    st.subheader("Audit events")
    st.dataframe(run["audit"], width="stretch", alt="Audit events for the case")
