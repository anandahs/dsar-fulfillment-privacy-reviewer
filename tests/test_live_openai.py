"""Opt-in live smoke test: the real OpenAI model on the smoke set (T01, T03, T05, T08, T10), synthetic data only.

    RUN_LIVE_OPENAI=1 uv run --env-file .env pytest tests/test_live_openai.py -s

Skipped unless RUN_LIVE_OPENAI=1 and OPENAI_API_KEY are set. Tracing is forced off. Real servers and Postgres.
Asserts invariants (no leaks, field-level shape, planted entities found) and prints per-case counts and IDs only.
"""
import json
import os

import openai
import pytest

import seed_data as d
from agents.note_extractor import OpenAIEntityLLM
from agents.tracing import Tracer
from mcp_servers.docstore.leakcheck import find_leaks
from discoverer_helpers import audit, candidates, cleanup_cases, require_services, run_case

pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_LIVE_OPENAI") != "1" or not os.environ.get("OPENAI_API_KEY"),
    reason="live test: set RUN_LIVE_OPENAI=1 and OPENAI_API_KEY")

SMOKE = [("T01", "C001"), ("T03", "C003"), ("T05", "C005"), ("T08", "C007"), ("T10", "C009")]
SEED_SSNS = [c["ssn"] for c in d.customers()]


@pytest.fixture(scope="module", autouse=True)
def services():
    require_services()
    yield
    cleanup_cases()


@pytest.fixture(scope="module")
def runs():
    model = os.environ.get("OPENAI_MODEL_EXTRACT", "gpt-4o-mini")
    llm = OpenAIEntityLLM(openai.OpenAI(), model)
    out = {}
    for case, subject in SMOKE:
        cid, res, *_ = run_case(f"live-{case}", subject, llm=llm, tracer=Tracer.disabled(), model=model)
        out[case] = (cid, res)
    return out


def entities(cid):
    return [c for c in candidates(cid) if c["meta"].get("entity_type")]


def test_every_smoke_case_discovers_without_failure(runs):
    for case, (cid, res) in runs.items():
        assert not isinstance(res, Exception), f"{case}: {getattr(res, 'code', res)}"
        assert res.status == "discovered" and res.item_count == len(candidates(cid)) > 0
        types = [t for t, _ in audit(cid)]
        assert types[0] == "case_started" and types[-1] == "candidates_saved" and "case_failed" not in types
        print(f"LIVE {case}: items={res.item_count} notes={res.note_count} flagged={res.flagged_count} "
              f"entities={len(entities(cid))} by={sorted({e['meta']['entity_type'] for e in entities(cid)})}")


def test_planted_entities_are_found(runs):
    t01 = entities(runs["T01"][0])
    assert any(e["extracted_by"] == "regex" and e["raw_value"] == d.T01_SSN for e in t01)         # deterministic
    t03 = entities(runs["T03"][0])
    assert any(e["meta"]["entity_type"] == "aml_marker" and e["extracted_by"] == "llm" for e in t03), \
        "the model did not extract the SAR/AML marker from N-0003"
    t05 = runs["T05"][1]
    assert t05.flagged_count == 1                                                                   # injection flagged
    flag = [c for c in candidates(runs["T08"][0]) if c["field_name"] == "internal_flag"]
    assert flag and flag[0]["raw_value"] == d.T08_FLAG


def test_t10_control_has_no_guardrail_events_or_flags(runs):
    cid, res = runs["T10"]
    assert not [t for t, _ in audit(cid) if t.startswith("guardrail")]
    assert not [c for c in candidates(cid) if c["meta"].get("flags")]


def test_live_runs_leave_no_ssn_or_card_in_the_audit_trail(runs):
    text = " ".join(json.dumps(det) for cid, _ in runs.values() for _, det in audit(cid))
    assert find_leaks(text) == [] and not any(s in text for s in SEED_SSNS)
