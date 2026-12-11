"""Sign-off and release: real docstore and Postgres. The human_signoff event in the audit trail is what lets a case out."""
import asyncio
import os

import pytest

from agents import live, packager
from discoverer_helpers import CannedLLM, audit, cleanup_cases, require_services, run_case, _rows
from review_helpers import judge_all, redactor_choice

os.environ.setdefault("HF_HUB_OFFLINE", "1")


@pytest.fixture(scope="module", autouse=True)
def services():
    require_services()
    yield
    cleanup_cases()


def reviewed(label, subject="C001", use_judge=True):
    cid, found, *_ = run_case(label, subject, llm=CannedLLM())
    assert found.status == "discovered"
    asyncio.run(live.run_review_case(cid, use_cache=False, use_judge=use_judge,
                                     redactor_llm=redactor_choice("mask_and_disclose", "R-3P-01"),
                                     judge_llm=judge_all(1.0) if use_judge else None, errlog=open(os.devnull, "w")))
    return cid


def with_store(work):
    return asyncio.run(live._with_store(work))


def error_code(work):
    with pytest.raises(Exception) as err:
        with_store(work)
    return err.value.code


def test_release_is_blocked_without_a_signoff_event():
    cid = reviewed("pk-none")
    assert error_code(lambda s: packager.build_package(s, cid)) == "no_human_signoff"


def test_release_works_after_approval_and_is_audited():
    cid = reviewed("pk-ok")
    with_store(lambda s: packager.sign_off(s, cid, "approved", "Rita Reviewer", False))
    package = with_store(lambda s: packager.build_package(s, cid))
    assert package["items"] > 0 and "XXX-XX-4321" in package["text"] and "987-65-4321" not in package["text"]
    events = dict(audit(cid))
    assert events["human_signoff"]["decision"] == "approved" and events["human_signoff"]["reviewer"] == "Rita Reviewer"
    assert "package_released" in events


def test_rejected_case_cannot_be_released():
    cid = reviewed("pk-rej")
    with_store(lambda s: packager.sign_off(s, cid, "rejected", "Rita", False))
    assert error_code(lambda s: packager.build_package(s, cid)) == "rejected_by_reviewer"


def test_a_finding_changed_after_approval_blocks_the_release():
    cid = reviewed("pk-changed")
    with_store(lambda s: packager.sign_off(s, cid, "approved", "Rita", False))
    import seed
    with seed.connect() as conn, conn.cursor() as cur:
        cur.execute("UPDATE dsar_findings SET status = 'pending' WHERE case_id = %s AND item_id LIKE '%%ssn%%'", (cid,))
    assert error_code(lambda s: packager.build_package(s, cid)) == "findings_not_all_approved"


def test_a_case_is_signed_off_only_once():
    cid = reviewed("pk-twice")
    with_store(lambda s: packager.sign_off(s, cid, "approved", "Rita", False))
    assert error_code(lambda s: packager.sign_off(s, cid, "rejected", "Rita", False)) == "ALREADY_SIGNED_OFF"
    assert [t for t, _ in audit(cid)].count("human_signoff") == 1


def test_signoff_needs_findings_a_valid_decision_and_a_valid_reviewer():
    cid = reviewed("pk-valid")
    assert error_code(lambda s: s.record_signoff("TEST-nothing-here", "approved", "Rita")) == "NO_FINDINGS"
    assert error_code(lambda s: s.record_signoff(cid, "maybe", "Rita")) == "INVALID_INPUT"
    assert error_code(lambda s: s.record_signoff(cid, "approved", "Rita; DROP TABLE x")) == "INVALID_INPUT"


def test_findings_that_need_attention_must_be_acknowledged_to_approve():
    cid = reviewed("pk-ack", use_judge=False)                       # Judge off: the masked findings are still pending
    assert error_code(lambda s: packager.sign_off(s, cid, "approved", "Rita", False)) == "attention_not_acknowledged"
    with_store(lambda s: packager.sign_off(s, cid, "approved", "Rita", True))
    assert dict(audit(cid))["human_signoff"]["acknowledged_attention"] > 0


def test_get_findings_sends_an_original_value_only_for_disclosures():
    cid = reviewed("pk-orig")
    rows = with_store(lambda s: packager.load_findings(s, cid))
    assert {r["disposition"] for r in rows} >= {"disclose", "mask_and_disclose"}
    assert all((r["original_value"] is not None) == (r["disposition"] == "disclose") for r in rows)
    assert "987-65-4321" not in str(rows)


def test_a_withheld_note_is_withheld_whole_including_its_other_columns():
    cid = reviewed("pk-sar", subject="C003")
    rows = with_store(lambda s: packager.load_findings(s, cid))
    note = [r for r in rows if r["source_ref"] == "support_notes:N-0003" and not r["entity_type"]]
    assert {r["field_name"] for r in note} == {"body", "*"} and {r["disposition"] for r in note} == {"withhold_exempt"}


class FakeStore:
    """A store that holds one approved disclosure whose value wrongly contains a full SSN."""

    def __init__(self):
        self.events = []

    async def get_signoff(self, case_id):
        return {"signed_off": True, "decision": "approved", "reviewer": "Rita"}

    async def get_findings(self, case_id, limit=500):
        row = {"item_id": "x", "source_ref": "customers:C001", "field_name": "*", "entity_type": None,
               "disposition": "disclose", "rule_id": "R-GEN-01", "masked_value": None, "judge_score": None,
               "status": "approved", "retries": 0, "original_value": "note: SSN 987-65-4321"}
        return {"findings": [row], "truncated": False, "complete": True}

    async def append_audit_log(self, case_id, event_type, actor, detail):
        self.events.append(event_type)


def test_package_with_a_full_ssn_is_never_released():
    store = FakeStore()
    with pytest.raises(packager.ReleaseBlocked) as err:
        asyncio.run(packager.build_package(store, "TEST-fake"))
    assert err.value.code == "leak_check_failed" and store.events == []
