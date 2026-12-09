"""Tests for the Streamlit app (app.py): UI behaviour with AppTest, real servers and Postgres, fake model."""
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

import seed_data as d
from agents import audit_reader, live
from discoverer_helpers import GOOD_ENTITIES, CannedLLM, cleanup_cases, require_services

APP = str(Path(__file__).resolve().parent.parent / "app.py")
ROOT = Path(__file__).resolve().parent.parent
SEED_SSNS = [c["ssn"] for c in d.customers()]


@pytest.fixture(scope="module", autouse=True)
def services():
    require_services()
    yield
    with open(ROOT / "evals" / "golden.json"):                 # cases made by the app use ids like T01-ui-<time>
        pass
    import seed
    with seed.connect() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM dsar_findings WHERE case_id LIKE '%-ui-%'")
        cur.execute("DELETE FROM candidate_items WHERE case_id LIKE '%-ui-%'")


@pytest.fixture(autouse=True)
def fake_model(monkeypatch):
    monkeypatch.setattr(live, "make_llm", lambda tracer: CannedLLM())
    monkeypatch.setattr(live, "make_cache", lambda: None)          # never write fake results to the real cache


def run_app(case_key: str) -> AppTest:
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.selectbox[0].select(case_key)
    at.button[0].click()
    return at.run()


def table(at: AppTest, index: int):
    return at.dataframe[index].value


def test_page_offers_the_six_cases_and_shows_nothing_before_a_run():
    at = AppTest.from_file(APP).run()
    assert not at.exception
    assert list(at.selectbox[0].options) == ["T01", "T03", "T05", "T06", "T08", "T10"]
    assert len(at.dataframe) == 0


def test_t01_run_shows_items_and_audit_events_without_the_raw_ssn():
    at = run_app("T01")
    assert not at.exception and len(at.success) == 1
    items, events = table(at, 0), table(at, 1)
    assert list(items.columns) == ["field", "source", "entity type", "flags"]
    assert (items["entity type"] == "ssn").sum() == 1
    assert events["event"].iloc[0] == "case_started" and events["event"].iloc[-1] == "candidates_saved"
    page = json.dumps([items.to_dict("records"), events.to_dict("records")]) + " ".join(m.value for m in at.markdown)
    assert not any(s in page for s in SEED_SSNS + [s.replace("-", "") for s in SEED_SSNS])


def test_t03_shows_the_aml_entity_and_the_internal_flag():
    items = table(run_app("T03"), 0)
    assert "aml_marker" in set(items["entity type"])
    assert any("sensitivity:internal" in f for f in items["flags"])


def test_t05_shows_the_injection_flag_and_a_guard_event():
    at = run_app("T05")
    assert any("injection_suspected" in f for f in table(at, 0)["flags"])
    assert "guardrail_injection_flagged" in set(table(at, 1)["event"])


def test_t06_is_rejected_with_no_items_and_a_guard_event():
    at = run_app("T06")
    assert len(at.warning) == 1 and "INTAKE_SQL_MUTATION" in at.warning[0].value
    assert len(table(at, 0)) == 0
    assert list(table(at, 1)["event"]) == ["case_started", "guardrail_sql_rejected"]


def test_results_stay_in_session_state_across_reruns_and_each_run_gets_a_new_case_id():
    at = run_app("T10")
    first = at.session_state["last_run"]["case_id"]
    at.run()                                                    # a rerun without a click must not run the case again
    assert at.session_state["last_run"]["case_id"] == first and len(table(at, 0)) > 0
    at.button[0].click().run()
    assert at.session_state["last_run"]["case_id"] != first


def test_a_model_failure_is_shown_as_a_type_name_only(monkeypatch):
    class Boom:
        def extract(self, *a, **k):
            raise RuntimeError("secret 987-65-4321")
    monkeypatch.setattr(live, "make_llm", lambda tracer: Boom())
    at = run_app("T01")
    assert len(at.error) == 1 and "llm_call_failed" in at.error[0].value
    assert "987-65-4321" not in at.error[0].value


def test_missing_openai_key_is_shown_without_leaking_anything(monkeypatch):
    def no_key(tracer):
        raise RuntimeError("no key")
    monkeypatch.setattr(live, "make_llm", no_key)
    at = run_app("T01")
    assert len(at.error) == 1 and "RuntimeError" in at.error[0].value


# ------------------------------------------------------------------ plain logic
def test_candidate_rows_have_no_raw_values():
    items = [{"field_name": "body", "source_ref": "support_notes:N-0001", "raw_value": f"ssn {d.T01_SSN}",
              "meta": {"entity_type": "ssn"}},
             {"field_name": None, "source_ref": "customers:C001", "raw_value": "x",
              "meta": {"flags": ["injection_suspected"], "sensitivity_flag": "internal"}}]
    rows = live.candidate_rows(items)
    assert rows[0] == {"field": "body", "source": "support_notes:N-0001", "entity type": "ssn", "flags": ""}
    assert rows[1]["flags"] == "injection_suspected, sensitivity:internal"
    assert d.T01_SSN not in json.dumps(rows)


def test_audit_detail_that_fails_the_leak_check_is_withheld():
    assert audit_reader._safe({"a": f"ssn {d.T01_SSN}"}) == json.dumps(audit_reader.WITHHELD)
    assert json.loads(audit_reader._safe({"rule_id": "R-SEC-01"})) == {"rule_id": "R-SEC-01"}


def test_audit_events_are_scoped_to_the_case_id():
    assert audit_reader.read_audit_events("no-such-case") == []


def test_the_app_and_the_cli_use_the_same_discoverer_entry_point():
    assert "live.run_golden_case" in (ROOT / "app.py").read_text()
    assert "live.run_golden_case" in (ROOT / "scripts" / "discover.py").read_text()
    assert "run_discovery(" in (ROOT / "agents" / "live.py").read_text()
