"""Tests for the Streamlit app (app.py): UI behaviour with AppTest, real servers and Postgres, fake model."""
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

import seed_data as d
from agents import audit_reader, live
from discoverer_helpers import GOOD_ENTITIES, CannedLLM, cleanup_cases, entities_json, require_services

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


def table(at: AppTest):
    """The audit events table (the only dataframe on the page)."""
    return at.dataframe[0].value


def page_text(at: AppTest) -> str:
    return " ".join(m.value for m in at.markdown)


def expanders(at: AppTest) -> dict:
    return {e.label: e.proto.expanded for e in at.expander}


def test_page_offers_the_six_cases_and_shows_nothing_before_a_run():
    at = AppTest.from_file(APP).run()
    assert not at.exception
    assert list(at.selectbox[0].options) == ["T01", "T03", "T05", "T06", "T08", "T10"]
    assert len(at.dataframe) == 0


def test_t01_run_shows_a_summary_groups_and_audit_events_without_the_raw_ssn():
    at = run_app("T01")
    assert not at.exception and len(at.success) == 1
    text = page_text(at)
    assert "**27 items**" in text and "sensitive 3" in text and "flagged records 0" in text
    assert "customer items 2 · account items 2 · support-note items 3 · note-file items 0 · transaction items 20" in text
    assert "- ssn :violet-badge[sensitive]" in text                      # the SSN entity under its note, no value
    assert list(expanders(at)) == ["Customer (1)", "Accounts (1)", "Support notes (1)", "Transactions (10)"]
    events = table(at)
    assert events["event"].iloc[0] == "case_started" and events["event"].iloc[-1] == "candidates_saved"
    page = text + json.dumps(events.to_dict("records"))
    assert not any(s in page for s in SEED_SSNS + [s.replace("-", "") for s in SEED_SSNS])


def test_only_transactions_are_collapsed_by_default():
    open_state = expanders(run_app("T03"))
    assert open_state["Transactions (10)"] is False
    assert all(is_open for label, is_open in open_state.items() if not label.startswith("Transactions"))


def test_t03_shows_the_aml_bullet_and_an_orange_internal_label_but_no_sar_text():
    text = page_text(run_app("T03"))
    assert "- aml_marker :violet-badge[sensitive]" in text
    assert ":orange-badge[sensitivity:internal]" in text and "sensitivity:standard" not in text
    assert d.T03_SAR_TEXT not in text and "SAR" not in text.replace("sensitivity", "")


def test_two_entities_of_one_type_in_a_note_show_as_one_bullet_with_a_count(monkeypatch):
    two = entities_json([("aml_marker", d.T03_SAR_TEXT), ("aml_marker", d.T03_SAR_REF)])
    monkeypatch.setattr(live, "make_llm", lambda tracer: CannedLLM({"support_notes:N-0003": [two]}))
    text = page_text(run_app("T03"))
    assert "- aml_marker ×2 :violet-badge[sensitive]" in text and text.count("- aml_marker") == 1


def test_t05_shows_a_red_injection_label_and_a_guard_event():
    at = run_app("T05")
    assert ":red-badge[injection_suspected]" in page_text(at) and "flagged records 1" in page_text(at)
    assert "guardrail_injection_flagged" in set(table(at)["event"])


def test_t10_note_files_get_their_own_expander():
    at = run_app("T10")
    assert "Note files (2)" in expanders(at)                                     # L-0001 and L-0002


def test_t06_is_rejected_with_no_items_and_a_guard_event():
    at = run_app("T06")
    assert len(at.warning) == 1 and "INTAKE_SQL_MUTATION" in at.warning[0].value
    assert len(at.expander) == 0 and "**0 items**" in page_text(at)
    assert list(table(at)["event"]) == ["case_started", "guardrail_sql_rejected"]


def test_results_stay_in_session_state_across_reruns_and_each_run_gets_a_new_case_id():
    at = run_app("T10")
    first = at.session_state["last_run"]["case_id"]
    at.run()                                                    # a rerun without a click must not run the case again
    assert at.session_state["last_run"]["case_id"] == first and len(at.expander) > 0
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
def test_audit_detail_that_fails_the_leak_check_is_withheld():
    assert audit_reader._safe({"a": f"ssn {d.T01_SSN}"}) == json.dumps(audit_reader.WITHHELD)
    assert json.loads(audit_reader._safe({"rule_id": "R-SEC-01"})) == {"rule_id": "R-SEC-01"}


def test_audit_events_are_scoped_to_the_case_id():
    assert audit_reader.read_audit_events("no-such-case") == []


def test_the_app_and_the_cli_use_the_same_discoverer_entry_point():
    assert "live.run_golden_case" in (ROOT / "app.py").read_text()
    assert "live.run_golden_case" in (ROOT / "scripts" / "discover.py").read_text()
    assert "run_discovery(" in (ROOT / "agents" / "live.py").read_text()


# ------------------------------------------------------------------ the cache bypass
def test_bypass_checkbox_is_off_by_default_and_turns_the_cache_off_for_that_run(monkeypatch):
    seen = []
    real = live.make_cache
    monkeypatch.setattr(live, "make_cache", lambda: seen.append("cache used") or real())
    at = AppTest.from_file(APP, default_timeout=90).run()
    assert at.checkbox[0].label == "Bypass cache for this run" and at.checkbox[0].value is False
    at.button[0].click().run()
    assert seen == ["cache used"]                                    # default: the cache is in play
    seen.clear()
    at.checkbox[0].check()
    at.button[0].click().run()
    assert seen == [] and at.session_state["last_run"]["status"] == "discovered"


def test_no_cache_calls_the_model_again_and_writes_nothing(tmp_path, monkeypatch):
    import asyncio
    from agents.note_extractor import ExtractionCache
    monkeypatch.setattr(live, "make_cache", lambda: ExtractionCache(tmp_path))
    llm = CannedLLM()

    def run(use_cache):
        asyncio.run(live.run_golden_case("T03", live.new_case_id("T03", "cachetest"), llm=llm, use_cache=use_cache))

    run(use_cache=True)
    first = len(llm.calls)
    cached_files = len(list(tmp_path.glob("*.json")))
    assert first > 0 and cached_files > 0                            # the first run called the model and cached
    run(use_cache=True)
    assert len(llm.calls) == first                                   # warm cache: no new model calls
    run(use_cache=False)
    assert len(llm.calls) == 2 * first                               # bypass: every note went to the model again
    assert len(list(tmp_path.glob("*.json"))) == cached_files        # and nothing was written


def test_cli_has_a_no_cache_option():
    assert "--no-cache" in (ROOT / "scripts" / "discover.py").read_text()
