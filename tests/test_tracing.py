"""LangSmith tracing: nothing sensitive leaves the process, tracing never changes a result, Postgres stays the record.

A recording requests.Session stands in for LangSmith, and an httpx2 mock stands in for OpenAI. Postgres and the MCP
servers are real. The first model reply deliberately echoes an SSN, so only the client-side `mask` protects that span.
"""
import json
import re

import httpx2
import openai
import pytest
import requests
from langsmith import Client

import seed_data as d
from agents.note_extractor import OpenAIEntityLLM
from agents.pii_mask import mask
from agents.tracing import OMITTED, SAFE_KEYS, Tracer
from discoverer_helpers import (GOOD_ENTITIES, audit, candidates, cleanup_cases, entities_json, require_services,
                                run_case)

SSNS = [c["ssn"] for c in d.customers()]
SECRETS = SSNS + [s.replace("-", "") for s in SSNS] + [d.T02_CARD, d.T02_CARD.replace(" ", "")]
NOTE_ID = re.compile(r'<note id="([^"]+)">')
CASES = [("T01", "C001"), ("T02", "C002"), ("T04", "C004")]


@pytest.fixture(scope="module", autouse=True)
def services():
    require_services()
    yield
    cleanup_cases()


# ------------------------------------------------------------------ fakes
class Recorder(requests.Session):
    """Captures everything the LangSmith client would send. fail=True simulates an outage."""

    def __init__(self, fail=False):
        super().__init__()
        self.sent, self.fail = [], fail

    def request(self, method, url, **kw):
        if self.fail:
            raise requests.ConnectionError("langsmith is down")
        body = kw.get("data")
        if body is None and kw.get("json") is not None:
            body = json.dumps(kw["json"])
        if isinstance(body, bytes):
            body = body.decode("utf-8", "replace")
        self.sent.append({"method": method, "url": url, "body": body or ""})
        resp = requests.Response()
        resp.status_code, resp._content = 200, b"{}"
        return resp

    @property
    def text(self) -> str:
        return " ".join(s["body"] for s in self.sent)

    def runs(self) -> list[dict]:
        out = []
        for s in self.sent:
            if s["method"] in ("POST", "PATCH") and "/runs" in s["url"] and s["body"].startswith("{"):
                out.append(json.loads(s["body"]))
        return out


def traced(rec: Recorder) -> Tracer:
    client = Client(api_key="test-key", api_url="http://langsmith.invalid", session=rec, auto_batch_tracing=False,
                    info={}, hide_inputs=mask, hide_outputs=mask)
    return Tracer.with_client(client)


def mock_openai(tracer: Tracer, echo_ssn_first=True) -> tuple[OpenAIEntityLLM, list]:
    calls = []

    def handler(request):
        body = json.loads(request.content)
        calls.append(body)
        note = NOTE_ID.search(" ".join(m["content"] for m in body["messages"])).group(1)
        if echo_ssn_first and len(calls) == 1:                        # invalid reply that repeats an SSN
            content = entities_json([("person_name", d.T01_SSN)])
        else:
            content = entities_json(GOOD_ENTITIES.get(note, []))
        return httpx2.Response(200, json={
            "id": "c", "object": "chat.completion", "created": 1, "model": "m",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})

    client = openai.OpenAI(api_key="k", max_retries=0, http_client=httpx2.Client(transport=httpx2.MockTransport(handler)))
    return OpenAIEntityLLM(tracer.wrap_openai(client), "m"), calls


def run_traced(label, subject, tracer, **kw):
    llm, calls = mock_openai(tracer, **kw)
    cid, res, *_ = run_case(label, subject, llm=llm, tracer=tracer)
    return cid, res, calls


def comparable(cid):
    return [(c["item_id"].replace(cid, "CASE"), c["raw_value"], c["extracted_by"],
             json.dumps(c["meta"], sort_keys=True)) for c in candidates(cid)]


# ------------------------------------------------------------------ nothing sensitive is sent
@pytest.mark.parametrize("case,subject", CASES)
def test_no_ssn_or_card_in_any_payload_sent_to_langsmith(case, subject):
    rec = Recorder()
    cid, res, calls = run_traced(f"trace-{case}", subject, traced(rec))
    assert res.status == "discovered"
    assert rec.runs(), "tracing was on but nothing was recorded"
    for secret in SECRETS:
        assert secret not in rec.text
    assert any(r.get("run_type") == "llm" for r in rec.runs())          # LLM spans exist, with masked note text
    if case == "T01":
        assert "[SSN_1]" in rec.text and OMITTED in rec.text


def test_mask_alone_protects_model_output_that_echoes_an_ssn():
    rec = Recorder()
    _, res, calls = run_traced("trace-echo", "C001", traced(rec))
    assert len(calls) >= 2                                              # the SSN echo was rejected and retried
    assert d.T01_SSN not in rec.text and "[REDACTED-SSN]" in rec.text   # it reached the span only in masked form


def test_non_llm_spans_carry_only_allowlisted_keys_with_safe_values():
    rec = Recorder()
    run_traced("trace-allow", "C001", traced(rec))
    spans = [r for r in rec.runs() if r.get("run_type") != "llm" and (r.get("inputs") or r.get("outputs"))]
    names = {r["name"] for r in rec.runs() if "name" in r}
    assert {"dsar_case", "intake", "read_sources"} <= names
    assert spans
    safe = re.compile(r"^[A-Za-z0-9_.:\-| ]{0,64}$")
    for r in spans:
        for part in (r.get("inputs") or {}, r.get("outputs") or {}):
            for k, v in part.items():
                if k not in SAFE_KEYS:
                    assert v == OMITTED, (r["name"], k)
                else:
                    flat = list(v.values()) if isinstance(v, dict) else [v]
                    assert all(x is None or isinstance(x, (bool, int, float)) or safe.match(x) for x in flat)


def test_one_trace_per_case_with_a_span_per_agent_step():
    rec = Recorder()
    run_traced("trace-shape", "C001", traced(rec))
    runs = [r for r in rec.runs() if r.get("name") and r.get("trace_id")]
    assert len({r["trace_id"] for r in runs}) == 1
    assert {"dsar_case", "intake", "read_sources", "extract_entities"} <= {r["name"] for r in runs}


def test_trace_id_in_case_started_audit_matches_the_root_run():
    rec = Recorder()
    cid, _, _ = run_traced("trace-id", "C001", traced(rec))
    started = [det for t, det in audit(cid) if t == "case_started"][0]
    roots = [r for r in rec.runs() if r.get("name") == "dsar_case" and r.get("trace_id")]
    assert roots and started["trace_id"] == str(roots[0]["trace_id"])


# ------------------------------------------------------------------ tracing never changes the result
def test_tracing_off_sends_nothing_anywhere(monkeypatch):
    def boom(self, *a, **k):
        raise AssertionError("an HTTP request was attempted while tracing is off")
    monkeypatch.setattr(requests.Session, "request", boom)
    tracer = Tracer.disabled()
    llm, _ = mock_openai(tracer)
    _, res, *_ = run_case("trace-off", "C001", llm=llm, tracer=tracer)
    assert res.status == "discovered"


def test_results_are_identical_with_tracing_on_and_off():
    on, off = [], []
    for label, tracer in (("same-on", traced(Recorder())), ("same-off", Tracer.disabled())):
        llm, _ = mock_openai(tracer, echo_ssn_first=False)
        cid, res, *_ = run_case(label, "C004", llm=llm, tracer=tracer)
        (on if label == "same-on" else off).append((res.trace_summary(), comparable(cid)))
    on_s, off_s = on[0], off[0]
    assert {k: v for k, v in on_s[0].items() if k != "case_id"} == {k: v for k, v in off_s[0].items() if k != "case_id"}
    assert on_s[1] == off_s[1]


def test_a_langsmith_outage_does_not_change_the_result(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *_: None)                  # skip the client's retry backoff
    base_llm, _ = mock_openai(Tracer.disabled(), echo_ssn_first=False)
    base_cid, base, *_ = run_case("outage-base", "C004", llm=base_llm, tracer=Tracer.disabled())
    tracer = traced(Recorder(fail=True))
    llm, _ = mock_openai(tracer, echo_ssn_first=False)
    cid, res, *_ = run_case("outage-on", "C004", llm=llm, tracer=tracer)
    assert not isinstance(res, Exception)
    assert res.status == "discovered" and res.item_count == base.item_count
    assert comparable(cid) == comparable(base_cid)
    assert [t for t, _ in audit(cid)][-1] == "candidates_saved"         # the compliance record is still written


# ------------------------------------------------------------------ configuration
def test_tracer_from_env_is_off_unless_flag_and_key_are_both_set():
    assert not Tracer.from_env({}).enabled
    assert not Tracer.from_env({"LANGSMITH_TRACING": "false", "LANGSMITH_API_KEY": "k"}).enabled
    t = Tracer.from_env({"LANGSMITH_TRACING": "true"})
    assert not t.enabled and "API_KEY" in t.reason
    t = Tracer.from_env({"LANGSMITH_TRACING": "true", "LANGSMITH_API_KEY": "k", "LANGSMITH_PROJECT": "p"})
    assert t.enabled and t.project == "p" and t.client is not None
