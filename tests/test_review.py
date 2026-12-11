"""Redactor and Judge end to end: real docstore, privacy-tools and policy servers and Postgres; scripted fake models."""
import asyncio
import json
import os
import re

import pytest

os.environ.setdefault("HF_HUB_OFFLINE", "1")                 # the policy models are already downloaded

from agents import judge, live, redactor
from agents.findings_reader import read_findings
from agents.note_extractor import ExtractionCache
from agents.review_llm import CostCapExceeded
from discoverer_helpers import CannedLLM, audit, case_id, cleanup_cases, entities_json, require_services, run_case, _rows
from review import golden_misses
from review_helpers import FakeJson, judge_all, judge_by, redactor_by, redactor_choice


@pytest.fixture(scope="module", autouse=True)
def services():
    require_services()
    yield
    cleanup_cases()


def review(label, subject, redactor_llm=None, judge_llm=None, use_judge=False, use_cache=False, script=None):
    """Discover the case (fake extractor), then review it. Returns (case_id, ReviewResult)."""
    cid, found, *_ = run_case(label, subject, llm=CannedLLM(script))
    assert found.status == "discovered"
    result = asyncio.run(live.run_review_case(
        cid, use_cache=use_cache, use_judge=use_judge, redactor_llm=redactor_llm or redactor_choice("disclose", "R-GEN-01"),
        judge_llm=judge_llm, errlog=open(os.devnull, "w")))
    return cid, result


def by_item(result, source_ref, field, entity=None):
    return [d for d in result.decisions if d.source_ref == source_ref and d.field_name == field
            and d.entity_type == entity]


# ------------------------------------------------------------------ smoke set: findings match the golden file
@pytest.mark.parametrize("case_key,subject", [("T01", "C001"), ("T03", "C003"), ("T05", "C005"), ("T08", "C007"),
                                              ("T10", "C009")])
def test_smoke_findings_match_golden(case_key, subject):
    script = {"data/notes:L-0001": [entities_json([("person_name", "Imani Brooks")])]}
    cid, result = review(case_key.lower() + "-golden", subject, script=script)
    assert golden_misses(case_key, read_findings(cid)) == []
    assert len(read_findings(cid)) == len(result.decisions)           # one finding per candidate item


def test_t10_withholds_nothing_and_own_name_is_disclosed():
    script = {"data/notes:L-0001": [entities_json([("person_name", "Imani Brooks")])]}
    llm = redactor_choice("withhold_exempt", "R-3P-01")               # would withhold if it were ever asked
    cid, result = review("t10-own", "C009", redactor_llm=llm, script=script)
    assert not any(d.disposition == "withhold_exempt" for d in result.decisions)
    assert llm.prompts == []                                          # the subject's own name never reaches the model


# ------------------------------------------------------------------ the model can only pick returned rules
def test_model_choice_is_saved_and_redacts_the_name():
    cid, result = review("t04-model", "C004", redactor_llm=redactor_choice("mask_and_disclose", "R-3P-01"))
    name, = by_item(result, "data/notes:L-0006", "body", "person_name")
    body, = by_item(result, "data/notes:L-0006", "body")
    assert (name.decided_by, name.rule_id, name.masked_value) == ("model", "R-3P-01", "[REDACTED]")
    assert body.disposition == "mask_and_disclose" and "Mark Ellison" not in body.masked_value


def test_rule_outside_the_search_results_is_refused_after_one_retry():
    llm = redactor_choice("disclose", "R-GEN-01")                     # R-GEN-01 is not a candidate for a name
    with pytest.raises(redactor.ReviewFailed) as err:
        review("t04-badrule", "C004", redactor_llm=llm)
    assert err.value.code == "redactor_invalid_after_retry" and len(llm.prompts) == 2


def test_audit_records_the_search_and_the_review_without_raw_values():
    cid, _ = review("t04-audit", "C004", redactor_llm=redactor_choice("mask_and_disclose", "R-3P-01"))
    events = audit(cid)
    types = [t for t, _ in events]
    assert "retrieval" in types and "redaction" in types
    assert "Ellison" not in json.dumps([d for _, d in events])


# ------------------------------------------------------------------ flagged notes never reach a model
def test_injection_note_is_never_sent_to_any_model():
    redactor_llm, judge_llm = redactor_choice("disclose", "R-GEN-01"), judge_all(1.0)
    cid, result = review("t05-flagged", "C005", redactor_llm=redactor_llm, judge_llm=judge_llm, use_judge=True)
    prompts = " ".join(redactor_llm.prompts + judge_llm.prompts)
    assert "N-0006" not in prompts and "ignore" not in prompts.lower()
    body, = by_item(result, "support_notes:N-0006", "body")
    assert (body.disposition, body.rule_id) == ("disclose", "R-SEC-01")


# ------------------------------------------------------------------ Judge on / off
def test_judge_off_makes_no_judge_call_and_leaves_findings_pending():
    judge_llm = judge_all(1.0)
    cid, result = review("t01-off", "C001", judge_llm=judge_llm, use_judge=False)
    assert judge_llm.prompts == [] and not result.judge_used
    assert {r["status"] for r in read_findings(cid)} == {"pending"}
    assert {r["judge score"] for r in read_findings(cid)} == {None}


def test_judge_on_marks_passing_findings_passed():
    cid, result = review("t01-on", "C001", judge_llm=judge_all(0.9), use_judge=True)
    rows = read_findings(cid)
    assert {r["status"] for r in rows if r["rule"] != "R-GEN-01"} == {"passed"}
    assert {r["status"] for r in rows if r["rule"] == "R-GEN-01"} == {"pending"}      # plain disclosures are not judged


def test_score_below_the_pass_mark_stays_pending_and_is_reported():
    cid, result = review("t01-low", "C001", judge_llm=judge_all(0.79), use_judge=True)
    assert judge.JUDGE_PASS_MARK == 0.8
    assert len(result.failed_ids()) == result.summary()["judged"] > 0
    assert {r["status"] for r in read_findings(cid) if r["judge score"] is not None} == {"pending"}


def test_judge_that_skips_a_finding_fails_closed():
    broken = FakeJson(lambda system, user: json.dumps({"scores": [{"id": "F1", "score": 1.0}]}))
    with pytest.raises(redactor.ReviewFailed) as err:
        review("t01-broken", "C001", judge_llm=broken, use_judge=True)
    assert err.value.code == "judge_invalid_after_retry"


# ------------------------------------------------------------------ cost cap and cache
def test_cost_cap_stops_the_run_before_the_model_is_called(monkeypatch):
    monkeypatch.setenv("REVIEW_COST_CAP_USD", "0.0001")
    llm = judge_all(1.0)
    with pytest.raises(CostCapExceeded):
        review("t01-cap", "C001", judge_llm=llm, use_judge=True)
    assert llm.prompts == []


def test_cache_answers_a_repeat_and_bypass_calls_the_model_again(monkeypatch, tmp_path):
    monkeypatch.setattr(live, "make_cache", lambda: ExtractionCache(tmp_path))
    first, second, bypass = judge_all(1.0), judge_all(1.0), judge_all(1.0)
    review("t01-cache1", "C001", judge_llm=first, use_judge=True, use_cache=True)
    review("t01-cache2", "C001", judge_llm=second, use_judge=True, use_cache=True)
    review("t01-cache3", "C001", judge_llm=bypass, use_judge=True, use_cache=False)
    assert (len(first.prompts), len(second.prompts), len(bypass.prompts)) == (1, 0, 1)


# ------------------------------------------------------------------ no raw values leave through findings
def test_findings_reader_never_returns_the_original_ssn():
    cid, _ = review("t01-leak", "C001", judge_llm=judge_all(1.0), use_judge=True)
    text = json.dumps(read_findings(cid))
    assert "987-65-4321" not in text and "987654321" not in text
    raw = _rows("SELECT masked_value, rule_text FROM dsar_findings WHERE case_id = %s", (cid,))
    assert "987-65-4321" not in json.dumps(raw)


# ------------------------------------------------------------------ Judge retry (max 2)
def events_of(cid, kind):
    return [detail for event, detail in audit(cid) if event == kind]


def wrong_then_right():
    """The model withholds a bystander's name until the Judge's feedback arrives, then redacts it."""
    return redactor_by(lambda user: ("mask_and_disclose", "R-3P-01") if "reviewer judged" in user
                       else ("withhold_exempt", "R-3P-01"))


def judge_wants_redaction(text):
    if "disposition withhold_exempt" in text:
        return 0.2, "wrong_disposition", "redact the name of a bystander in a customer note"
    return 0.95, "ok", ""


def test_retry_fixes_a_wrong_model_decision_and_logs_old_and_new_query():
    llm = wrong_then_right()
    cid, result = review("t04-retry", "C004", redactor_llm=llm, judge_llm=judge_by(judge_wants_redaction), use_judge=True)
    name, = by_item(result, "data/notes:L-0006", "body", "person_name")
    assert (name.disposition, name.masked_value) == ("mask_and_disclose", "[REDACTED]")
    row, = [r for r in read_findings(cid) if r["entity"] == "person_name"]
    assert (row["status"], row["judge score"]) == ("passed", 0.95)
    assert _rows("SELECT retries FROM dsar_findings WHERE case_id = %s AND item_id LIKE %s", (cid, "%body|1"))[0][0] == 1
    retry, = events_of(cid, "judge_retry")
    assert retry["outcome"] == "retried" and retry["reason_code"] == "wrong_disposition" and retry["attempt"] == 1
    assert retry["old_query"] != retry["new_query"] == "redact the name of a bystander in a customer note"
    assert (retry["old_score"], retry["new_score"]) == (0.2, 0.95)
    assert len([e for e in events_of(cid, "retrieval") if "purpose" not in e]) == 2   # the first search and the retry's


def test_retries_stop_after_two_and_the_finding_stays_pending():
    queries = iter(f"redact the name of a bystander mentioned in a customer note, wording {n}" for n in range(10))
    judge_llm = judge_by(lambda text: (0.1, "wrong_rule", next(queries)) if "person_name" in text else (0.95, "ok", ""))
    llm = redactor_choice("withhold_exempt", "R-3P-01")
    cid, result = review("t04-max2", "C004", redactor_llm=llm, judge_llm=judge_llm, use_judge=True)
    assert [e["attempt"] for e in events_of(cid, "judge_retry")] == [1, 2]
    assert len(judge_llm.prompts) == 3                                  # the first judging and two re-judgings
    row, = [r for r in read_findings(cid) if r["entity"] == "person_name"]
    assert row["status"] == "pending" and row["retries"] == 2


def test_a_rewritten_query_with_pii_is_refused_by_the_policy_check_and_not_logged():
    judge_llm = judge_by(lambda text: (0.1, "wrong_rule", "customer with ssn 987-65-4321") if "person_name" in text
                         else (0.95, "ok", ""))
    cid, result = review("t04-piiq", "C004", redactor_llm=redactor_choice("withhold_exempt", "R-3P-01"),
                         judge_llm=judge_llm, use_judge=True)
    retry, = events_of(cid, "judge_retry")
    assert retry["outcome"] == "pii_in_query" and "new_query" not in retry
    assert "987-65-4321" not in json.dumps(audit(cid), default=str)
    assert [r["retries"] for r in read_findings(cid) if r["entity"] == "person_name"] == [0]


def test_a_low_score_on_a_rule_decision_is_not_retried():
    llm = redactor_choice("disclose", "R-GEN-01")
    cid, result = review("t01-norule-retry", "C001", redactor_llm=llm,
                         judge_llm=judge_by(lambda text: (0.1, "wrong_rule", "something else")), use_judge=True)
    assert events_of(cid, "judge_retry") == [] and llm.prompts == []
    assert {r["status"] for r in read_findings(cid) if r["judge score"] is not None} == {"pending"}


def test_a_judge_without_a_new_query_ends_the_retry_and_says_so():
    judge_llm = judge_by(lambda text: (0.1, "unclear", "") if "person_name" in text else (0.95, "ok", ""))
    cid, _ = review("t04-noquery", "C004", redactor_llm=redactor_choice("withhold_exempt", "R-3P-01"),
                    judge_llm=judge_llm, use_judge=True)
    assert [e["outcome"] for e in events_of(cid, "judge_retry")] == ["no_new_query"]


# ------------------------------------------------------------------ retrieval visibility for rule-decided note items
from agents import retrieval_check                                    # noqa: E402
from agents.mcp_clients import ToolCallError                          # noqa: E402
from agents.packager import needs_attention                           # noqa: E402


def visibility_events(cid):
    return [d for d in events_of(cid, "retrieval") if d.get("purpose") == "visibility"]


def test_rule_decided_note_items_log_a_retrieval_event_with_the_top_rules():
    cid, result = review("t01-vis", "C001", judge_llm=judge_all(1.0), use_judge=True)
    by_query = {e["query"]: e for e in visibility_events(cid)}
    ssn = by_query["mask a social security number"]
    assert ssn["top_rules"][0] == "R-PII-01" and ssn["chosen_in_top3"] == {"R-PII-01": True}
    assert [c["query"] for c in result.retrieval_checks] == list(by_query)


def test_the_queries_come_from_a_fixed_vocabulary_never_from_note_text():
    allowed = {f"{v} {t}" for v in retrieval_check.VERBS.values()
               for t in [*retrieval_check.THINGS.values(), retrieval_check.NOTE_THING, retrieval_check.FLAGGED_NOTE_THING]}
    cid, result = review("t03-vis", "C003", judge_llm=judge_all(1.0), use_judge=True)
    assert result.retrieval_checks and all(c["query"] in allowed for c in result.retrieval_checks)
    assert "SAR" not in json.dumps(visibility_events(cid)) and "Unusual" not in json.dumps(visibility_events(cid))


def test_a_mismatch_changes_no_status_and_adds_nothing_to_the_attention_list(monkeypatch):
    # force a mismatch: ask about a plain note, so the rules the Redactor chose (R-PII-01) are not in the top 3
    monkeypatch.setattr(retrieval_check, "query_for", lambda d, flagged: "disclose a customer support note")
    cid, result = review("t01-mismatch", "C001", judge_llm=judge_all(1.0), use_judge=True)
    assert result.retrieval_checks and any(not all(c["chosen_in_top3"].values()) for c in result.retrieval_checks)
    rows = _rows("SELECT disposition, rule_id, status FROM dsar_findings WHERE case_id = %s", (cid,))
    assert not any(needs_attention({"disposition": d, "rule_id": r, "status": s}) for d, r, s in rows)
    assert {s for d, r, s in rows if (d, r) != ("disclose", "R-GEN-01")} == {"passed"} and result.failed_ids() == []


def test_plain_general_disclosures_are_not_searched_at_all():
    script = {"data/notes:L-0001": [entities_json([("person_name", "Imani Brooks")])]}
    cid, result = review("t10-plain", "C009", judge_llm=judge_all(1.0), use_judge=True, script=script)
    assert result.retrieval_checks == [] and visibility_events(cid) == []


def test_a_failing_policy_search_never_stops_the_review():
    class Broken:
        async def search(self, query):
            raise ToolCallError("search_policy", {"error": {"code": "MODELS_UNAVAILABLE"}})

    class Tools:
        policy, auditor = Broken(), None
    d = redactor.Decision("i", "support_notes:N-1", "body", "x", "mask_and_disclose", "R-PII-01", "y", entity_type="ssn")
    assert asyncio.run(retrieval_check.check_retrieval(Tools(), [d], set())) == []


def test_only_note_level_rule_decisions_are_checked():
    def mk(ref, field, by, kind=None, disposition="mask_and_disclose", rule="R-PII-01"):
        return redactor.Decision("i", ref, field, "x", disposition, rule, entity_type=kind, decided_by=by)
    wanted = retrieval_check.wanted
    assert wanted(mk("support_notes:N-1", "body", "rule")) and wanted(mk("data/notes:L-1", "body", "rule", "ssn"))
    assert wanted(mk("support_notes:N-1", "body", "rule", disposition="disclose", rule="R-SEC-01"))   # injection note
    assert not wanted(mk("support_notes:N-1", "body", "rule", disposition="disclose", rule="R-GEN-01"))
    assert not wanted(mk("support_notes:N-1", "body", "model", "person_name"))     # the model path has its own search
    assert not wanted(mk("support_notes:N-1", "*", "rule")) and not wanted(mk("customers:C001", "ssn", "rule"))
