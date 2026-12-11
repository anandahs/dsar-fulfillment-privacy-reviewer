"""Tests for the Streamlit app (app.py): UI behaviour with AppTest, real servers and Postgres, fake model."""
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

import seed_data as d
import tools as audit_reader
from agents import live
from discoverer_helpers import GOOD_ENTITIES, CannedLLM, cleanup_cases, entities_json, require_services
from review_helpers import judge_all, redactor_choice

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
    monkeypatch.setattr(live, "make_review_llms", lambda use_judge: (
        redactor_choice("mask_and_disclose", "R-3P-01"), judge_all(1.0) if use_judge else None))


def run_app(case_key: str) -> AppTest:
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.selectbox[0].select(case_key)
    at.button(key="run").click()
    return at.run()


def table(at: AppTest):
    """The audit events table (the last dataframe on the page)."""
    return at.dataframe[-1].value


def page_text(at: AppTest) -> str:
    return " ".join(m.value for m in at.markdown)


def expanders(at: AppTest) -> dict:
    return {e.label: e.proto.expanded for e in at.expander if not e.label.startswith(("Plain disclosures", "Policy search", "Workflow steps"))}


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
    assert events["event"].iloc[0] == "case_started" and events["event"].iloc[-1] == "redaction"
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
    assert [e.label for e in at.expander] == ["Workflow steps (0 of 7 done, stopped at intake)"] and "**0 items**" in page_text(at)
    assert list(table(at)["event"]) == ["case_started", "guardrail_sql_rejected"]


def test_results_stay_in_session_state_across_reruns_and_each_run_gets_a_new_case_id():
    at = run_app("T10")
    first = at.session_state["last_run"]["case_id"]
    at.run()                                                    # a rerun without a click must not run the case again
    assert at.session_state["last_run"]["case_id"] == first and len(at.expander) > 0
    at.button(key="run").click().run()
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
    assert "live.run_golden_case" in (ROOT / "graph.py").read_text()
    assert "live.run_golden_case" in (ROOT / "scripts" / "discover.py").read_text()
    assert "run_discovery(" in (ROOT / "agents" / "live.py").read_text()


# ------------------------------------------------------------------ the cache bypass
def test_bypass_checkbox_is_off_by_default_and_turns_the_cache_off_for_that_run(monkeypatch):
    seen = []
    real = live.make_cache
    monkeypatch.setattr(live, "make_cache", lambda: seen.append("cache used") or real())
    at = AppTest.from_file(APP, default_timeout=90).run()
    bypass = at.checkbox(key="bypass_cache")
    assert bypass.label == "Bypass cache for this run" and bypass.value is False
    at.button(key="run").click().run()
    assert seen and set(seen) == {"cache used"}                      # default: the cache is in play
    seen.clear()
    at.checkbox(key="bypass_cache").check()
    at.button(key="run").click().run()
    assert seen == [] and at.session_state["last_run"]["status"] == "discovered"


def test_no_cache_calls_the_model_again_and_writes_nothing(tmp_path, monkeypatch):
    import asyncio
    from agents.discoverer import ExtractionCache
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


# ------------------------------------------------------------------ findings, sign-off and release (step 7)
def sign(at, decision, reviewer="Rita Reviewer", acknowledge=True):
    at.text_input(key="reviewer").set_value(reviewer).run()
    if acknowledge and "ack" in [c.key for c in at.checkbox]:
        at.checkbox(key="ack").check().run()
    at.button(key=decision).click().run()
    return at


def release(at):
    at.button(key="release").click().run()
    return at


def test_findings_table_has_the_columns_and_the_judge_summary():
    at = run_app("T01")
    findings = at.dataframe[0].value
    assert list(findings.columns) == ["item", "disposition", "rule", "judge score", "decided by", "status",
                                      "needs attention"]
    assert {"mask_and_disclose"} == set(findings["disposition"]) and set(findings["decided by"]) == {"rule"}
    assert "Judge on" in page_text(at) and "findings" in page_text(at)


def test_judge_off_leaves_findings_needing_attention_and_approve_waits_for_the_tick():
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.selectbox[0].select("T01")
    at.checkbox(key="judge_on").uncheck()
    at.button(key="run").click().run()
    at.text_input(key="reviewer").set_value("Rita").run()
    assert at.button(key="approve").disabled                       # findings need attention and are not acknowledged
    at.checkbox(key="ack").check().run()
    assert not at.button(key="approve").disabled


def test_release_is_blocked_before_any_sign_off_and_no_package_is_shown():
    at = release(run_app("T01"))
    assert any("no_human_signoff" in e.value for e in at.error)
    assert at.session_state["last_run"]["package"] is None
    assert "package_released" not in set(table(at)["event"])


def test_approve_records_a_signoff_and_releases_a_package_without_raw_ssn():
    at = sign(run_app("T01"), "approve")
    events = table(at)
    assert "human_signoff" in set(events["event"])
    at = release(at)
    package = at.session_state["last_run"]["package"]["text"]
    assert "XXX-XX-4321" in package and not any(s in package for s in SEED_SSNS)
    assert "package_released" in set(table(at)["event"])


def test_package_leaves_out_withheld_items_without_mentioning_them():
    at = release(sign(run_app("T03"), "approve"))
    package = at.session_state["last_run"]["package"]["text"]
    assert d.T03_SAR_TEXT not in package and d.T03_SAR_REF not in package and "SAR" not in package
    assert "withheld" not in package.lower() and "support_notes:N-0003" not in package


def test_reject_blocks_the_release():
    at = release(sign(run_app("T01"), "reject"))
    assert any("rejected_by_reviewer" in e.value for e in at.error)
    assert at.session_state["last_run"]["package"] is None


def test_a_case_can_only_be_signed_off_once():
    at = sign(run_app("T10"), "approve")
    from agents import live as live_module
    import asyncio
    with pytest.raises(Exception):
        asyncio.run(live_module.run_signoff(at.session_state["last_run"]["case_id"], "rejected", "Other", True))


def test_policy_search_expander_lists_the_rule_decided_items_and_skips_plain_disclosures():
    at = run_app("T01")
    assert any(e.label.startswith("Policy search for rule-decided note items (2)") for e in at.expander)
    table_ = next(df.value for df in at.dataframe if "top 3 rules" in df.value.columns)
    assert set(table_["in top 3"]) == {"yes"} and "mask a social security number" in set(table_["query"])
    assert not any("Check these first" in w.proto.title for w in at.warning)


def test_policy_search_expander_says_so_when_there_is_nothing_to_confirm():
    at = run_app("T10")                                        # only plain disclosures
    assert any(e.label == "Policy search for rule-decided note items (0)" for e in at.expander)
    assert "Nothing to confirm" in " ".join(c.value for c in at.caption)


# ------------------------------------------------------------------ try-these buttons, sidebar controls, steps (step 8)
TRY_KEYS = ["try_T01", "try_T03", "try_T05", "try_T06", "try_T08", "try_T10"]


def test_the_sidebar_has_six_try_buttons_and_the_controls():
    at = AppTest.from_file(APP).run()
    assert [b.key for b in at.sidebar.button] == TRY_KEYS
    assert [c.key for c in at.sidebar.checkbox] == ["judge_on", "bypass_cache"]
    assert at.sidebar.checkbox(key="judge_on").value is True and at.sidebar.checkbox(key="bypass_cache").value is False


def test_a_try_button_runs_that_case_straight_away():
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.sidebar.button(key="try_T03").click().run()
    assert at.session_state["last_run"]["case_key"] == "T03" and at.selectbox[0].value == "T03"
    assert at.session_state["last_run"]["status"] == "discovered"


def test_the_t06_try_button_shows_a_stopped_intake_step():
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.sidebar.button(key="try_T06").click().run()
    text = page_text(at)
    assert ":material/cancel: **intake**" in text and "rejected: INTAKE_SQL_MUTATION" in " ".join(c.value for c in at.caption)


def test_workflow_steps_expander_lists_what_ran():
    at = run_app("T01")
    assert any(e.label == "Workflow steps (5 of 7 done, waiting for sign-off)" for e in at.expander)
    text = page_text(at)
    assert ":material/check_circle: **judge** · LLM · ran" in text
    assert ":material/radio_button_unchecked: **human sign-off** · human · not run" in text


def test_judge_off_in_the_sidebar_skips_the_judge_step():
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.sidebar.checkbox(key="judge_on").uncheck()
    at.button(key="run").click().run()
    assert ":material/radio_button_unchecked: **judge** · LLM · not run" in page_text(at)
    assert "Judge off" in " ".join(c.value for c in at.caption)
    assert at.session_state["last_run"]["review"]["judge_used"] is False


def test_sidebar_caption_shows_the_three_models_in_order_and_the_pass_mark(monkeypatch):
    monkeypatch.setenv("OPENAI_MODEL_EXTRACT", "extract-x")
    monkeypatch.setenv("OPENAI_MODEL_JUDGE", "judge-x")
    at = AppTest.from_file(APP).run()
    text = " ".join(c.value for c in at.sidebar.caption)
    assert text.index("Discoverer model: extract-x") < text.index("Redactor model:") < text.index("Judge model: judge-x")
    assert "Judge pass mark: 0.8" in text
