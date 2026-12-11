"""docstore against the real database, in-process and as a real stdio subprocess."""
import json
import logging
import os
import subprocess
import sys
import uuid

import psycopg
import pytest
from mcp.server.mcpserver.exceptions import ToolError

import seed
import seed_data as d
from mcp_servers.docstore import db as ds_db
from mcp_servers.docstore import server
from mcp_servers.docstore.leakcheck import find_leaks
from mcp_servers.docstore.models import EVENT_TYPES
from mcp_helpers import ROOT, run_session, tool_json

MODULE = "mcp_servers.docstore.server"
RUN = uuid.uuid4().hex[:10]
CASE = f"TEST-{RUN}"
SSN, CARD = d.T01_SSN, d.T02_CARD
SECRETS = [c["ssn"] for c in d.customers()] + [c["ssn"].replace("-", "") for c in d.customers()] + [
    CARD, CARD.replace(" ", ""), CARD.replace(" ", "-")]


@pytest.fixture(scope="module", autouse=True)
def store():
    if not all(os.environ.get(k) for k in ("DSAR_APP_PASSWORD", "POSTGRES_PASSWORD")):
        pytest.skip("DB passwords not in environment (use uv run --env-file .env)")
    try:
        server.db.verify()
    except psycopg.OperationalError as e:
        pytest.skip(f"Postgres not reachable: {e}")
    yield
    with seed.connect() as conn, conn.cursor() as cur:            # audit rows are immutable and stay
        cur.execute("DELETE FROM dsar_findings WHERE case_id LIKE %s", (f"TEST-{RUN}%",))
        cur.execute("DELETE FROM candidate_items WHERE case_id LIKE %s", (f"TEST-{RUN}%",))


def item(case, n, **kw):
    base = dict(item_id=f"{case}|support_notes:N-0001|body|{n}", source_type="note",
                source_ref="support_notes:N-0001", field_name="body", raw_value="note text", extracted_by="llm")
    base.update(kw)
    return base


def call(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except ToolError as e:
        return {"__error__": json.loads(str(e))["error"]}


def code(result):
    return result["__error__"]["code"]


def admin_rows(sql, params=()):
    with seed.connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def case_id(label):
    return f"TEST-{RUN}-{label}"


# ------------------------------------------------------------------ role and surface
def test_connecting_as_anything_but_dsar_app_is_refused():
    with pytest.raises(ds_db.RoleError):
        ds_db._connect("dsar_admin", os.environ["POSTGRES_PASSWORD"])
    if os.environ.get("DSAR_RO_PASSWORD"):
        with pytest.raises(ds_db.RoleError):
            ds_db._connect("dsar_ro", os.environ["DSAR_RO_PASSWORD"])
    assert ds_db.ROLE == "dsar_app"
    with ds_db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT current_user")
        assert cur.fetchone()[0] == "dsar_app"


def test_server_has_exactly_these_tools_and_no_audit_update_or_delete():
    async def steps(s):
        return sorted(t.name for t in (await s.list_tools()).tools)
    names, _, protocol_errors = run_session(MODULE, steps)
    assert names == ["append_audit_log", "get_candidates", "get_findings", "get_signoff", "record_signoff",
                     "save_candidates", "save_finding"]
    assert not protocol_errors


def test_server_without_traffic_writes_nothing_to_stdout():
    proc = subprocess.run([sys.executable, "-m", MODULE], input=b"", capture_output=True, cwd=ROOT,
                          env={**os.environ}, timeout=30)
    assert proc.stdout == b"" and proc.stderr


def test_server_refuses_to_start_when_it_cannot_connect_as_dsar_app():
    env = {**os.environ, "DSAR_APP_PASSWORD": "definitely-wrong-password"}
    proc = subprocess.run([sys.executable, "-m", MODULE], input=b"", capture_output=True, cwd=ROOT, env=env, timeout=30)
    assert proc.returncode == 1 and proc.stdout == b""
    assert b"startup failed" in proc.stderr and b"definitely-wrong-password" not in proc.stderr


# ------------------------------------------------------------------ save_candidates / get_candidates
def test_candidates_round_trip_and_idempotency():
    c = case_id("rt")
    items = [item(c, 1, meta={"entity_type": "ssn", "entity_text": SSN, "flags": ["injection_suspected"],
                              "sensitivity_flag": "internal"}),
             item(c, 2, source_type="table_field", source_ref="customers:C001", field_name="ssn",
                  raw_value=SSN, extracted_by="sql")]
    first = server.save_candidates(c, "C001", items)
    assert (first["inserted"], first["skipped"]) == (2, 0)
    again = server.save_candidates(c, "C001", items)
    assert (again["inserted"], again["skipped"]) == (0, 2)
    got = server.get_candidates(c)
    assert got["count"] == 2 and got["complete"] is True and got["truncated"] is False
    by_id = {i["item_id"]: i for i in got["items"]}
    assert by_id[items[0]["item_id"]]["meta"]["entity_text"] == SSN          # working store holds raw PII, by design
    assert by_id[items[1]["item_id"]]["raw_value"] == SSN
    assert by_id[items[0]["item_id"]]["meta"]["flags"] == ["injection_suspected"]


def test_reusing_an_item_id_with_different_content_is_a_conflict_and_rolls_back():
    c = case_id("conf")
    server.save_candidates(c, "C001", [item(c, 1)])
    r = call(server.save_candidates, c, "C001", [item(c, 2), item(c, 1, raw_value="different")])
    assert code(r) == "ITEM_CONFLICT"
    assert server.get_candidates(c)["count"] == 1            # the new item 2 was rolled back too
    other = call(server.save_candidates, c, "C002", [item(c, 1)])
    assert code(other) == "ITEM_CONFLICT"                    # same id, other subject


def test_get_candidates_truncation_is_flagged_as_incomplete():
    c = case_id("trunc")
    server.save_candidates(c, "C001", [item(c, n) for n in range(5)])
    out = server.get_candidates(c, limit=3)
    assert out["truncated"] is True and out["complete"] is False and out["count"] == 3
    assert "INCOMPLETE" in out["warning"]
    assert "truncated" in (server.get_candidates.__doc__ or "")
    exact = server.get_candidates(c, limit=5)
    assert exact["truncated"] is False and "warning" not in exact


def test_unknown_case_returns_an_empty_complete_list():
    out = server.get_candidates(case_id("nothing"))
    assert out["count"] == 0 and out["complete"] is True


@pytest.mark.parametrize("kwargs,field", [
    (dict(case_id="bad id!", subject_id="C001"), "case_id"),
    (dict(case_id="OK", subject_id="C5"), "subject_id"),
    (dict(case_id="OK", subject_id="C00５"), "subject_id"),
])
def test_save_candidates_rejects_bad_ids(kwargs, field):
    r = call(server.save_candidates, items=[item("OK", 1)], **kwargs)
    assert code(r) == "INVALID_INPUT" and field in r["__error__"]["fields"]


def test_save_candidates_rejects_bad_items_with_field_paths_only():
    c = case_id("bad")
    marker = "VALUE-MARKER-XYZ"
    bad_items = [
        [],                                                              # empty
        [item(c, n) for n in range(501)],                                # too many
        [item(c, 1, source_type="spreadsheet")],
        [item(c, 1, source_ref="no colon")],
        [item(c, 1, extracted_by="human")],
        [item(c, 1, raw_value="x" * 20_001)],
        [item(c, 1, meta={"entity_type": "ssn", "surprise": marker})],   # unknown meta key
        [item(c, 1, meta={"entity_type": marker})],
        [item(c, 1, unknown_field=marker)],
        [item(c, 1), item(c, 1)],                                        # duplicate ids
        [item("OTHER-CASE", 1)],                                         # id not prefixed with this case
        ["not a dict"],
    ]
    for items in bad_items:
        r = call(server.save_candidates, c, "C001", items)
        assert code(r) == "INVALID_INPUT", items[:1]
        assert marker not in json.dumps(r)
    assert server.get_candidates(c)["count"] == 0


# ------------------------------------------------------------------ save_finding
def _finding(c, **kw):
    base = dict(case_id=c, item_id=f"{c}|support_notes:N-0001|body|1", source_ref="support_notes:N-0001",
                disposition="mask_and_disclose", original_value=f"SSN {SSN}", masked_value="SSN XXX-XX-4321",
                rule_id="R-PII-01", rule_text="Mask SSNs to the last four digits.", judge_score=0.9, retries=0)
    base.update(kw)
    return base


def test_finding_round_trip_and_upsert_on_retry():
    c = case_id("find")
    server.save_candidates(c, "C001", [item(c, 1)])
    a = server.save_finding(**_finding(c))
    b = server.save_finding(**_finding(c, retries=1, judge_score=0.95, status="passed"))
    assert a["finding_id"] == b["finding_id"]                           # one current finding per item
    rows = admin_rows("SELECT disposition, masked_value, rule_id, retries, judge_score, status "
                      "FROM dsar_findings WHERE case_id = %s", (c,))
    assert len(rows) == 1
    disposition, masked, rule, retries, score, status = rows[0]               # numeric comes back as Decimal
    assert (disposition, masked, rule, retries, float(score), status) == (
        "mask_and_disclose", "SSN XXX-XX-4321", "R-PII-01", 1, 0.95, "passed")


def test_finding_validation_rules():
    c = case_id("fv")
    server.save_candidates(c, "C001", [item(c, 1)])
    cases = [
        (dict(disposition="obliterate"), "INVALID_INPUT"),
        (dict(rule_id="PII-1"), "INVALID_INPUT"),
        (dict(rule_id=""), "INVALID_INPUT"),
        (dict(source_ref=""), "INVALID_INPUT"),
        (dict(rule_text=""), "INVALID_INPUT"),
        (dict(retries=3), "INVALID_INPUT"),
        (dict(retries=-1), "INVALID_INPUT"),
        (dict(judge_score=1.5), "INVALID_INPUT"),
        (dict(status="shipped"), "INVALID_INPUT"),
        (dict(masked_value=None), "INVALID_FINDING"),                      # mask needs a masked value
        (dict(original_value="hello", masked_value="hello"), "INVALID_FINDING"),   # ... that differs from the original
        (dict(masked_value=f"SSN {SSN}"), "LEAK_BLOCKED"),                 # an "unmasked mask" is reported as a leak
        (dict(disposition="withhold_exempt"), "INVALID_FINDING"),          # withhold must not carry one
        (dict(disposition="disclose"), "INVALID_FINDING"),
        (dict(item_id=f"{c}|missing|x|1"), "ITEM_NOT_FOUND"),
        (dict(source_ref="support_notes:N-9999"), "CITATION_MISMATCH"),    # must cite the item's own source
    ]
    for kw, expected in cases:
        assert code(call(server.save_finding, **_finding(c, **kw))) == expected, kw
    ok = [dict(disposition="withhold_exempt", masked_value=None, rule_id="R-EXM-01"),
          dict(disposition="disclose", masked_value=None, rule_id="R-GEN-01", original_value="hello")]
    for kw in ok:
        server.save_finding(**_finding(c, **kw))
    assert admin_rows("SELECT count(*) FROM dsar_findings WHERE case_id = %s", (c,))[0][0] == 1


def test_finding_from_another_case_cannot_attach_to_an_item():
    c, other = case_id("own"), case_id("other")
    server.save_candidates(c, "C001", [item(c, 1)])
    r = call(server.save_finding, **_finding(other, item_id=f"{c}|support_notes:N-0001|body|1"))
    assert code(r) == "ITEM_NOT_FOUND"


@pytest.mark.parametrize("masked", [f"SSN {SSN}", f"card {CARD}", "ssn 987 65 4321", "card 4111-1111-1111-1111"])
def test_finding_masked_value_must_actually_be_masked(masked):
    c = case_id("leakf")
    server.save_candidates(c, "C001", [item(c, 1)])
    r = call(server.save_finding, **_finding(c, original_value="raw original", masked_value=masked))
    assert code(r) == "LEAK_BLOCKED" and SSN not in json.dumps(r) and CARD not in json.dumps(r)
    assert admin_rows("SELECT count(*) FROM dsar_findings WHERE case_id = %s", (c,))[0][0] == 0


# ------------------------------------------------------------------ append_audit_log
def test_audit_append_is_visible_and_ordered():
    c = case_id("aud")
    a = server.append_audit_log(c, "case_started", "discoverer", {"request_type": "Access"})
    b = server.append_audit_log(c, "sql_query", "discoverer", {"table": "customers", "row_count": 1})
    assert b["audit_id"] > a["audit_id"]
    rows = admin_rows("SELECT event_type, actor, detail FROM audit_trail WHERE case_id = %s ORDER BY audit_id", (c,))
    assert [r[0] for r in rows] == ["case_started", "sql_query"] and rows[1][2]["row_count"] == 1


def test_every_allowed_event_type_works_and_others_are_refused():
    c = case_id("evt")
    for ev in EVENT_TYPES:
        server.append_audit_log(c, ev, "tester", {})
    for bad in ("delete_everything", "", "CASE_STARTED", "case_started; DROP TABLE audit_trail"):
        assert code(call(server.append_audit_log, c, bad, "tester", {})) == "INVALID_INPUT"
    assert admin_rows("SELECT count(*) FROM audit_trail WHERE case_id = %s", (c,))[0][0] == len(EVENT_TYPES)


@pytest.mark.parametrize("detail", [
    {"note": f"ssn {SSN}"}, {"ssn": "987 65 4321"}, {"ssn": "987.65.4321"},
    {"nested": {"deep": [f"card {CARD}"]}}, {"card": "4111-1111-1111-1111"}, {"card": "4111111111111111"},
    {f"key {SSN}": "value"},
])
def test_audit_detail_with_a_full_ssn_or_card_is_refused(detail):
    c = case_id("leaka")
    r = call(server.append_audit_log, c, "case_failed", "tester", detail)
    assert code(r) == "LEAK_BLOCKED"
    assert SSN not in json.dumps(r) and CARD not in json.dumps(r)
    assert admin_rows("SELECT count(*) FROM audit_trail WHERE case_id = %s", (c,))[0][0] == 0


def test_audit_detail_allows_masked_values_hashes_and_timestamp_like_numbers():
    c = case_id("audok")
    server.append_audit_log(c, "case_started", "tester", {
        "masked": "XXX-XX-4321", "card": "XXXX XXXX XXXX 1111", "sha": "0d236fcbc916", "ms": 1700000000000,
        "source_ref": "support_notes:N-0001", "rule_id": "R-PII-01"})


def test_audit_detail_limits():
    c = case_id("audlim")
    assert code(call(server.append_audit_log, c, "case_failed", "t", {"blob": "x" * 9000})) == "INVALID_INPUT"
    assert code(call(server.append_audit_log, c, "case_failed", "t", {"bad": {1, 2}})) in {"INVALID_INPUT", "INTERNAL_ERROR"}
    assert code(call(server.append_audit_log, "bad id!", "case_failed", "t", {})) == "INVALID_INPUT"
    assert code(call(server.append_audit_log, c, "case_failed", "bad actor!", {})) == "INVALID_INPUT"


def test_audit_trail_is_immutable_even_through_the_database():
    c = case_id("imm")
    server.append_audit_log(c, "case_started", "tester", {})
    with ds_db.connect() as conn, conn.cursor() as cur:
        for stmt in ("UPDATE audit_trail SET actor = 'x'", "DELETE FROM audit_trail", "TRUNCATE audit_trail"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute(stmt)
            conn.rollback()
    assert admin_rows("SELECT count(*) FROM audit_trail WHERE case_id = %s", (c,))[0][0] == 1


def test_docstore_cannot_read_source_tables():
    with ds_db.connect() as conn, conn.cursor() as cur:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            cur.execute("SELECT * FROM customers")


# ------------------------------------------------------------------ logging and leak tests
def test_internal_errors_do_not_leak_details(monkeypatch, caplog):
    def boom(*a, **kw):
        raise RuntimeError(f"secret {SSN} Mark Ellison")
    monkeypatch.setattr(server.db, "tx", boom)
    with caplog.at_level(logging.DEBUG, logger="docstore"):
        r = call(server.append_audit_log, case_id("boom"), "case_started", "tester", {})
    assert code(r) == "INTERNAL_ERROR"
    assert SSN not in json.dumps(r) and SSN not in caplog.text and "Mark Ellison" not in caplog.text


def test_in_process_logs_never_contain_ssns_or_cards(caplog):
    c = case_id("logs")
    with caplog.at_level(logging.DEBUG):
        server.save_candidates(c, "C001", [item(c, 1, raw_value=f"ssn {SSN} card {CARD}",
                                                meta={"entity_type": "ssn", "entity_text": SSN})])
        server.get_candidates(c)
        call(server.save_finding, **_finding(c, masked_value=f"SSN {SSN}"))
        call(server.append_audit_log, c, "case_failed", "tester", {"oops": f"{SSN} {CARD}"})
        server.append_audit_log(c, "case_started", "tester", {})
    assert "audit appended" in caplog.text
    for secret in SECRETS:
        assert secret not in caplog.text, secret


def test_no_ssn_or_card_reaches_audit_rows_stdout_or_stderr():
    """Raw PII may sit in the working store, but never in the audit rows, the protocol stream or the logs."""
    c = case_id("noleak")
    blocked_details = [{"a": f"ssn {SSN}"}, {"b": "987 65 4321"}, {"c": f"card {CARD}"}, {"d": "4111-1111-1111-1111"},
                       {"e": "4111111111111111"}, {"f": {"g": [f"x {SSN} y"]}}]

    async def steps(s):
        out = {"blocked": [], "ok": []}
        await s.call_tool("save_candidates", {"case_id": c, "subject_id": "C001", "items": [
            item(c, 1, raw_value=f"ssn {SSN} card {CARD}", meta={"entity_type": "ssn", "entity_text": SSN})]})
        for detail in blocked_details:
            out["blocked"].append(await s.call_tool(
                "append_audit_log", {"case_id": c, "event_type": "case_failed", "actor": "tester", "detail": detail}))
        out["blocked"].append(await s.call_tool("save_finding", _finding(c, masked_value=f"SSN {SSN}")))
        for detail in ({"source_ref": "support_notes:N-0001", "rule_id": "R-PII-01"}, {"masked": "XXX-XX-4321"}):
            out["ok"].append(await s.call_tool(
                "append_audit_log", {"case_id": c, "event_type": "redaction", "actor": "tester", "detail": detail}))
        out["ok"].append(await s.call_tool("save_finding", _finding(c)))
        out["cands"] = await s.call_tool("get_candidates", {"case_id": c})
        return out

    out, stderr, protocol_errors = run_session(MODULE, steps)
    assert not protocol_errors                                            # stdout carried only protocol messages
    assert all(r.is_error and tool_json(r)["error"]["code"] == "LEAK_BLOCKED" for r in out["blocked"])
    assert not any(r.is_error for r in out["ok"])

    # 1. audit rows: only the legitimate events were written, and none contains a secret
    rows = admin_rows("SELECT event_type, detail::text FROM audit_trail WHERE case_id = %s", (c,))
    assert len(rows) == 2
    audit_text = " ".join(r[1] for r in rows)
    assert find_leaks(audit_text) == []
    for secret in SECRETS:
        assert secret not in audit_text

    # 2. blocked responses (what a client would see) never echo the secret
    blob = " ".join(r.content[0].text for r in out["blocked"])
    for secret in SECRETS:
        assert secret not in blob

    # 3. stderr has logs but no secrets
    assert "audit write blocked" in stderr
    for secret in SECRETS:
        assert secret not in stderr, secret

    # 4. by design, the working store does keep the raw value
    items = tool_json(out["cands"])["items"]
    assert items[0]["raw_value"] == f"ssn {SSN} card {CARD}" and items[0]["meta"]["entity_text"] == SSN
