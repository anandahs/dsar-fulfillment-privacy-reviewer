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
from agents.review_llm import CostCapExceeded, Reply
from discoverer_helpers import CannedLLM, audit, case_id, cleanup_cases, entities_json, require_services, run_case, _rows
from review import golden_misses


@pytest.fixture(scope="module", autouse=True)
def services():
    require_services()
    yield
    cleanup_cases()


class FakeJson:
    """Stands in for OpenAIJson. `answer(system, user)` returns the raw JSON text. Every prompt is recorded."""

    def __init__(self, answer):
        self.answer, self.prompts = answer, []

    def ask(self, system, user, schema_name, schema):
        self.prompts.append(user)
        return Reply(self.answer(system, user), 100, 50)


def judge_all(score):
    def answer(system, user):
        return json.dumps({"scores": [{"id": i, "score": score} for i in dict.fromkeys(re.findall(r"^F\d+", user, re.M))]})
    return FakeJson(answer)


def redactor_choice(disposition, rule_id):
    return FakeJson(lambda system, user: json.dumps({"disposition": disposition, "rule_id": rule_id}))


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
