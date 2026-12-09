"""Streamlit UI for the Discoverer: pick a case, run it, see the candidate items and the audit events."""
import asyncio

import streamlit as st

from agents import live
from agents.audit_reader import read_audit_events
from agents.discoverer import CaseFailed

CASES = ["T01", "T03", "T05", "T06", "T08", "T10"]


def run_case(case_key: str) -> dict:
    """Run one case with the real Discoverer and collect what the page shows."""
    case_id = live.new_case_id(case_key)
    run = {"case_key": case_key, "case_id": case_id, "status": "", "message": "", "items": []}
    try:
        result, items = asyncio.run(live.run_golden_case(case_id=case_id, case_key=case_key))
        run.update(status=result.status, message=result.reason_code or "", items=live.candidate_rows(items))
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


st.set_page_config(page_title="DSAR reviewer", layout="wide")
st.title("DSAR reviewer")
st.caption("Synthetic data only. Raw values are never shown here.")

case_key = st.selectbox("Case", CASES, key="case")
if st.button("Run", type="primary", key="run"):
    with st.spinner("Running the Discoverer"):
        st.session_state["last_run"] = run_case(case_key)

run = st.session_state.get("last_run")
if run:
    show_status(run)
    st.subheader("Candidate items")
    st.dataframe(run["items"], width="stretch", alt="Candidate items")
    st.subheader("Audit events")
    st.dataframe(run["audit"], width="stretch", alt="Audit events for the case")
