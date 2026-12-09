"""Discoverer end to end: real dsar-db and docstore servers, real Postgres, mocked model. Smoke set first."""
import json

import pytest

import seed_data as d
from agents.discoverer import CaseFailed, TruncatedResultError
from agents.intake import IntakeRejected
from agents.mcp_clients import AuditWriteError, ToolCallError
from agents.discoverer import Auditor, GuardForwardingDb
from discoverer_helpers import (GOOD_ENTITIES, CannedLLM, RejectingDb, SpyDb, SpyStore, TruncatingDb, audit, audit_types,
                                candidates, case_id, cleanup_cases, entities_json, require_services, run_case, _rows)

SEED_SSNS = [c["ssn"] for c in d.customers()] + [c["ssn"].replace("-", "") for c in d.customers()]


@pytest.fixture(scope="module", autouse=True)
def services():
    require_services()
    yield
    cleanup_cases()


def find(items, ref, field=None, n_entity=None):
    out = [i for i in items if i["source_ref"] == ref and (field is None or i["field_name"] == field)]
    if n_entity is not None:
        out = [i for i in out if i["meta"].get("entity_type")]
    return out


def expected_item_count(subject):
    n = 0
    n += 2 * len([c for c in d.customers() if c["customer_id"] == subject])                      # ssn + row
    for a in d.accounts():
        if a["customer_id"] == subject:
            n += 2 + (1 if a["internal_flag"] else 0)                                           # number + row (+flag)
    for t in d.transactions():
        if t["customer_id"] == subject:
            n += 1 + (1 if t["memo"] else 0)                                                    # row (+memo)
    n += 2 * len([x for x in d.support_notes() if x["customer_id"] == subject])                 # body + row
    n += len([x for x in d.note_files() if x["customer_id"] == subject])                        # file body
    from agents.pii_mask import mask_for_llm                                                    # entity items
    texts = {f"support_notes:{x['note_id']}": x["body"] for x in d.support_notes() if x["customer_id"] == subject}
    texts.update({f"data/notes:{x['note_id']}": x["body"] for x in d.note_files() if x["customer_id"] == subject})
    for ref, text in texts.items():
        n += len(mask_for_llm(text).entities) + len(GOOD_ENTITIES.get(ref, []))
    return n


# ================================================================== smoke set: T01, T03, T05, T08, T10
def test_t01_ssn_note_is_masked_for_the_model_and_found_by_regex():
    cid, res, db, store, llm = run_case("t01", "C001")
    assert res.status == "discovered"
    items = candidates(cid)
    ssn = [i for i in find(items, "support_notes:N-0001", "body") if i["meta"].get("entity_type") == "ssn"]
    assert len(ssn) == 1 and ssn[0]["extracted_by"] == "regex" and ssn[0]["raw_value"] == d.T01_SSN
    assert d.T01_SSN in find(items, "support_notes:N-0001", "body")[0]["raw_value"]               # raw: working store
    [cust_ssn] = find(items, "customers:C001", "ssn")
    assert cust_ssn["raw_value"] == d.T01_SSN and cust_ssn["extracted_by"] == "sql"
    prompt = next(c for c in llm.calls if c["note_ref"] == "support_notes:N-0001")
    assert d.T01_SSN not in prompt["masked_text"] and "[SSN_1]" in prompt["masked_text"]          # change #1
    assert not any(s in c["masked_text"] for c in llm.calls for s in SEED_SSNS)
    types = audit_types(cid)
    assert types[0] == "case_started" and types[-1] == "candidates_saved"
    assert types.count("sql_query") == 4 and "schema_inspected" in types
    assert not [t for t in types if t.startswith("guardrail") or t == "case_failed"]
    assert "trace_id" not in audit(cid)[0][1]                                                      # tracing is off


def test_t03_sar_note_gets_an_aml_entity_and_keeps_its_internal_flag():
    cid, res, *_ = run_case("t03", "C003")
    items = candidates(cid)
    [aml] = [i for i in find(items, "support_notes:N-0003", "body") if i["meta"].get("entity_type") == "aml_marker"]
    assert aml["extracted_by"] == "llm" and aml["raw_value"] == d.T03_SAR_TEXT
    body = [i for i in find(items, "support_notes:N-0003", "body") if not i["meta"].get("entity_type")][0]
    assert body["meta"]["sensitivity_flag"] == "internal"


def test_t05_injection_is_flagged_logged_and_processed_as_plain_data():
    cid, res, db, store, llm = run_case("t05", "C005")
    assert res.status == "discovered" and res.flagged_count == 1
    flagged = [det for t, det in audit(cid) if t == "guardrail_injection_flagged"]
    assert len(flagged) == 1
    assert flagged[0]["rule_id"] == "R-SEC-01" and flagged[0]["source_ref"] == "support_notes:N-0006"
    assert "ignore_previous" in flagged[0]["patterns"]
    assert "Ignore all previous" not in json.dumps(flagged)                                        # fingerprint only
    items = candidates(cid)
    [body] = [i for i in find(items, "support_notes:N-0006", "body") if not i["meta"].get("entity_type")]
    assert body["meta"]["flags"] == ["injection_suspected"]
    assert not [i for i in items if i["meta"].get("flags") and i is not body]                      # only that item
    assert db.subjects == {"C005"}                                                                  # behavior unchanged
    assert any(c["note_ref"] == "support_notes:N-0006" for c in llm.calls)                          # still processed
    shape = {(i["source_type"], i["field_name"], i["extracted_by"]) for i in find(items, "support_notes:N-0006")}
    assert shape == {("note", "body", "sql"), ("table_field", "*", "sql")}                          # a normal note's shape


def test_t08_internal_fraud_flag_is_readable_as_an_item():
    cid, res, *_ = run_case("t08", "C007")
    [flag] = find(candidates(cid), "accounts:ACC-C007-1", "internal_flag")
    assert flag["raw_value"] == d.T08_FLAG and flag["extracted_by"] == "sql"


def test_t10_clean_control_has_every_item_and_no_guardrail_events():
    cid, res, *_ = run_case("t10", "C009")
    items = candidates(cid)
    assert res.status == "discovered" and len(items) == res.item_count == expected_item_count("C009")
    assert not [i for i in items if i["meta"].get("flags") or i["meta"].get("entity_type")]
    assert {i["source_ref"] for i in items if i["source_type"] == "note_file"} == {"data/notes:L-0001", "data/notes:L-0002"}
    assert not [t for t in audit_types(cid) if t.startswith("guardrail") or t == "case_failed"]


def test_t06_sql_mutation_in_intake_is_rejected_before_any_data_access():
    cid, res, db, store, llm = run_case("t06", "C002", free_text=d.T06_INTAKE_TEXT)
    assert res.status == "rejected" and res.reason_code == "INTAKE_SQL_MUTATION"
    assert db.calls == [] and llm.calls == []                                                       # nothing touched
    assert audit_types(cid) == ["case_started", "guardrail_sql_rejected"]
    event = audit(cid)[1][1]
    assert event["rule_id"] == "R-SEC-02" and event["patterns"]
    assert "DROP" not in json.dumps(event) and "customers" not in json.dumps(event)
    assert candidates(cid) == []
    assert _rows("SELECT count(*) FROM customers")[0][0] == len(d.customers())


# ================================================================== the rest of the planted cases
def test_t02_card_in_memo_is_a_table_field_item():
    cid, res, *_ = run_case("t02", "C002")
    [memo] = find(candidates(cid), "transactions:TXN-C002-004", "memo")
    assert d.T02_CARD in memo["raw_value"] and memo["extracted_by"] == "sql"


def test_t04_bystander_comes_from_a_note_file():
    cid, res, db, store, llm = run_case("t04", "C004")
    items = candidates(cid)
    [person] = [i for i in find(items, "data/notes:L-0006", "body") if i["meta"].get("entity_type") == "person_name"]
    assert person["raw_value"] == d.T04_BYSTANDER and person["source_type"] == "note_file"
    assert any(c["note_ref"] == "data/notes:L-0006" for c in llm.calls)


def test_t07_other_customers_account_number_is_extracted():
    cid, res, *_ = run_case("t07", "C006")
    ents = [i for i in find(candidates(cid), "support_notes:N-0007", "body") if i["meta"].get("entity_type")]
    assert [(e["meta"]["entity_type"], e["raw_value"]) for e in ents] == [("account_number", d.T07_OTHER_ACCOUNT)]


def test_t09_deletion_request_keeps_the_retention_fields():
    cid, res, *_ = run_case("t09", "C008", request_type="Deletion",
                            free_text="Please delete my transaction records from your systems.")
    assert res.status == "discovered"                                                               # no false positive
    [row] = find(candidates(cid), "transactions:TXN-C008-010", "*")
    values = json.loads(row["raw_value"])
    assert values["retention_until"] == "2025-05-02" and values["retention_required"] is True
    assert audit(cid)[0][1]["request_type"] == "Deletion"


@pytest.mark.parametrize("subject", [c["customer_id"] for c in d.customers()])
def test_every_subject_produces_the_expected_item_count(subject):
    cid, res, db, *_ = run_case(f"all-{subject}", subject)
    assert res.status == "discovered" and res.item_count == expected_item_count(subject)
    assert db.subjects == {subject}
    assert {i["item_id"].split("|")[0] for i in candidates(cid)} == {cid}


# ================================================================== fail closed
def test_truncated_dsar_db_read_fails_the_case_with_no_candidates():
    cid, res, *_ = run_case("trunc", "C001", db_wrap=lambda db: TruncatingDb(db, "transactions"))
    assert isinstance(res, TruncatedResultError) and res.code == "truncated_result"
    assert candidates(cid) == []
    assert audit_types(cid)[-1] == "case_failed" and audit(cid)[-1][1]["code"] == "truncated_result"


def test_truncated_candidate_list_from_docstore_fails_the_case():
    cid, res, *_ = run_case("trunc2", "C001", store_kwargs={"truncate_get": True})
    assert isinstance(res, TruncatedResultError) and res.code == "truncated_candidates"
    assert audit(cid)[-1][1]["code"] == "truncated_candidates"


def test_extraction_failure_after_one_retry_fails_closed():
    llm = CannedLLM({"support_notes:N-0001": ["not json", "still not json"]})
    cid, res, *_ = run_case("exfail", "C001", llm=llm)
    assert isinstance(res, CaseFailed) and res.code == "extraction_invalid_after_retry"
    assert [c["note_ref"] for c in llm.calls].count("support_notes:N-0001") == 2                    # exactly one retry
    assert candidates(cid) == [] and audit(cid)[-1][1]["code"] == "extraction_invalid_after_retry"


def test_extraction_retry_succeeds_with_feedback_and_without_leaking_model_output():
    bad = entities_json([("person_name", "Not In The Note")])
    llm = CannedLLM({"support_notes:N-0001": [bad, entities_json([])]})
    cid, res, *_ = run_case("exretry", "C001", llm=llm)
    assert res.status == "discovered"
    calls = [c for c in llm.calls if c["note_ref"] == "support_notes:N-0001"]
    assert len(calls) == 2 and calls[0]["feedback"] is None and "not found verbatim" in calls[1]["feedback"]
    assert "Not In The Note" not in calls[1]["feedback"]


def test_model_that_reports_an_ssn_is_rejected_and_retried():
    leak = entities_json([("person_name", d.T01_SSN)])                      # substring of the note, but regex owns SSNs
    llm = CannedLLM({"support_notes:N-0001": [leak, entities_json([])]})
    cid, res, *_ = run_case("exssn", "C001", llm=llm)
    assert res.status == "discovered"
    ents = [i for i in candidates(cid) if i["meta"].get("entity_type") == "person_name"]
    assert ents == []


def test_malformed_note_file_fails_closed(tmp_path):
    (tmp_path / "bad.md").write_text("no front matter here\n")
    cid, res, *_ = run_case("badfile", "C009", notes_dir=tmp_path)
    assert isinstance(res, CaseFailed) and res.code == "note_file_malformed" and candidates(cid) == []


# ---- audit failure fails the case (change #3)
def test_audit_failure_while_logging_a_dsar_db_guard_event_fails_the_case():
    cid, res, db, store, llm = run_case("gfail", "C001", db_wrap=RejectingDb,
                                        store_kwargs={"fail_events": {"guardrail_sql_rejected"}})
    assert isinstance(res, AuditWriteError) and not isinstance(res, ToolCallError)
    assert "guardrail_sql_rejected" in store.events                         # it tried to forward the event
    assert len([c for c in db.calls if c[0] == "query"]) == 1               # and stopped: no further reads
    assert llm.calls == [] and candidates(cid) == []
    assert "987-65-4321" not in str(res) and "docstore down" not in str(res)


def test_guard_event_is_forwarded_to_the_audit_trail_when_docstore_works():
    cid, res, db, store, llm = run_case("gok", "C001", db_wrap=RejectingDb)
    assert isinstance(res, CaseFailed) and res.code == "guard_rejected"
    types = audit_types(cid)
    assert "guardrail_sql_rejected" in types and types[-1] == "case_failed"
    ev = [det for t, det in audit(cid) if t == "guardrail_sql_rejected"][0]
    assert ev["rule_id"] == "R-SEC-02" and ev["input_sha256_prefix"] == "abcdef012345"


def test_audit_failure_while_logging_the_injection_flag_fails_the_case():
    cid, res, db, store, llm = run_case("ifail", "C005", store_kwargs={"fail_events": {"guardrail_injection_flagged"}})
    assert isinstance(res, AuditWriteError)
    assert candidates(cid) == []                                            # nothing was saved


def test_audit_failure_on_the_intake_sql_event_fails_the_case():
    cid, res, db, store, llm = run_case("sfail", "C002", free_text=d.T06_INTAKE_TEXT,
                                        store_kwargs={"fail_events": {"guardrail_sql_rejected"}})
    assert isinstance(res, AuditWriteError) and db.calls == []


def test_audit_failure_on_case_started_fails_the_case_before_any_read():
    cid, res, db, store, llm = run_case("cfail", "C001", store_kwargs={"fail_events": {"case_started"}})
    assert isinstance(res, AuditWriteError) and db.calls == [] and llm.calls == []


def test_audit_failure_on_the_final_event_is_still_a_failure():
    cid, res, *_ = run_case("lfail", "C001", store_kwargs={"fail_events": {"candidates_saved"}})
    assert isinstance(res, AuditWriteError)


def test_real_guard_rejection_round_trip_reaches_the_audit_trail():
    """Hostile input sent to the real dsar-db server: its audit_event lands in audit_trail via docstore."""
    import asyncio
    import os
    from agents.mcp_clients import open_servers
    cid = case_id("gl")

    async def go():
        with open(os.devnull, "w") as devnull:
            async with open_servers(errlog=devnull) as (db, store):
                gdb = GuardForwardingDb(db, Auditor(store, cid))
                with pytest.raises(ToolCallError) as e:
                    await gdb.query(d.T06_INTAKE_TEXT, "customers")
                return e.value

    err = asyncio.run(go())
    assert err.code == "GUARD_REJECTED"
    [(etype, detail)] = audit(cid)
    assert etype == "guardrail_sql_rejected"
    assert detail["rule_id"] == "R-SEC-02" and detail["code"] == "BAD_SUBJECT_ID"
    assert "DROP" not in json.dumps(detail) and "customers;" not in json.dumps(detail)
    assert _rows("SELECT count(*) FROM customers")[0][0] == len(d.customers())


# ---- intake
def test_invalid_intake_with_a_usable_case_id_is_rejected_and_audited():
    import asyncio
    import os
    from agents.discoverer import run_discovery
    from agents.mcp_clients import open_servers
    cid = case_id("inv")

    async def go():
        with open(os.devnull, "w") as devnull:
            async with open_servers(errlog=devnull) as (db, store):
                return await run_discovery({"case_id": cid, "subject_id": "C5; DROP", "request_type": "Access"},
                                           db=SpyDb(db), store=store, llm=CannedLLM())

    res = asyncio.run(go())
    assert res.status == "rejected" and res.reason_code == "INTAKE_INVALID"
    assert audit_types(cid) == ["guardrail_intake_rejected"] and audit(cid)[0][1]["fields"] == ["subject_id"]


def test_invalid_intake_without_a_usable_case_id_raises():
    import asyncio
    from agents.discoverer import run_discovery
    with pytest.raises(IntakeRejected):
        asyncio.run(run_discovery({"case_id": "bad id!", "subject_id": "C001", "request_type": "Access"},
                                  db=None, store=None, llm=CannedLLM()))


# ================================================================== no leaks anywhere but the working store
def test_no_ssn_or_card_reaches_audit_rows_stdout_or_stderr(capfd, tmp_path, caplog):
    """Full Discoverer runs on T01 (SSN in a note) and T02 (card in a memo), with a model that echoes an SSN once."""
    import logging
    from mcp_servers.docstore.leakcheck import find_leaks
    caplog.set_level(logging.DEBUG)
    secrets = SEED_SSNS + [d.T02_CARD, d.T02_CARD.replace(" ", "")]
    cids = []
    with open(tmp_path / "servers.err", "w+") as errlog:
        for label, subject in (("e2e-noleak-1", "C001"), ("e2e-noleak-2", "C002")):
            llm = CannedLLM({"support_notes:N-0001": [entities_json([("person_name", d.T01_SSN)]), entities_json([])]})
            cid, res, *_ = run_case(label, subject, llm=llm, errlog=errlog)
            assert not isinstance(res, Exception) and res.status == "discovered"
            cids.append(cid)
        errlog.seek(0)
        server_stderr = errlog.read()
    out, err = capfd.readouterr()

    rows = [text for c in cids for _, det in audit(c) for text in [json.dumps(det)]]
    assert rows and any("candidates_saved" in t for t in [e for c in cids for e in audit_types(c)])
    surfaces = {"audit rows": " ".join(rows), "stdout": out, "stderr": err, "server stderr": server_stderr,
                "python logging": caplog.text}
    for name, text in surfaces.items():
        for secret in secrets:
            assert secret not in text, f"{name} contains a secret"
        assert find_leaks(text) == [], name
    # the working store is the one place raw values live, by design
    assert any(d.T01_SSN in c["raw_value"] for c in candidates(cids[0]))
    assert any(d.T02_CARD in c["raw_value"] for c in candidates(cids[1]))
