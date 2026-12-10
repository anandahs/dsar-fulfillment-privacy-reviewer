"""privacy-tools: masking, exemption hints and citation checks. No database is needed. Smoke set first."""
import hashlib
import json
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

import seed_data as d
from common.pii_patterns import ALL_KINDS, find_pii
from mcp_helpers import run_session, tool_json
from mcp_servers.privacy_tools import masking, server

MODULE = "mcp_servers.privacy_tools.server"
GOLDEN = json.loads((Path(__file__).resolve().parent.parent / "evals" / "golden.json").read_text())
SSNS = [c["ssn"] for c in d.customers()]
ACCOUNT_NUMBERS = [a["account_number"] for a in d.accounts()]
SECRETS = SSNS + [s.replace("-", "") for s in SSNS] + ACCOUNT_NUMBERS + [
    d.T02_CARD, d.T02_CARD.replace(" ", ""), d.T02_CARD.replace(" ", "-")]


def note_text(note_id):
    return next(n["body"] for n in d.support_notes() + d.note_files() if n["note_id"] == note_id)


def mask(text):
    return server.detect_and_mask_pii(text)


def error(call, *args, **kwargs):
    with pytest.raises(ToolError) as e:
        call(*args, **kwargs)
    return json.loads(str(e.value))["error"]


# ================================================================== smoke set: T01, T03, T05, T08, T10
def test_t01_the_ssn_in_the_note_is_masked_to_the_last_four():
    out = mask(note_text("N-0001"))
    assert d.T01_SSN not in out["masked_text"] and "XXX-XX-4321" in out["masked_text"]
    [found] = [x for x in out["detections"] if x["kind"] == "ssn"]
    assert found["rule_id"] == "R-PII-01" and found["last4"] == "4321" and found["masked"] == "XXX-XX-4321"
    assert out["counts"] == {"ssn": 1, "card": 0, "account_number": 0}


def test_t03_the_sar_note_gets_the_r_exm_01_hint_from_its_text_and_from_the_entity():
    by_text = server.check_exemption_flags("support_notes:N-0003", "body", note_text("N-0003"))
    assert by_text["flags"] == [{"flag": "sar_marker", "rule_id": "R-EXM-01", "basis": "text_pattern"}]
    by_entity = server.check_exemption_flags("support_notes:N-0003", "body", "", ["aml_marker"])
    assert by_entity["flags"][0]["basis"] == "entity_type" and by_entity["exempt_hint"] is True


def test_t05_the_injection_note_has_no_exemption_flags():
    assert server.check_exemption_flags("support_notes:N-0006", "body", note_text("N-0006"))["flags"] == []


def test_t08_the_internal_fraud_flag_gets_the_r_exm_02_hint():
    out = server.check_exemption_flags("accounts:ACC-C007-1", "internal_flag", d.T08_FLAG)
    assert out["flags"] == [{"flag": "fraud_investigation_flag", "rule_id": "R-EXM-02", "basis": "internal_flag_field"}]
    assert server.check_exemption_flags("accounts:ACC-C007-1", "internal_flag", "  ")["flags"] == []


def test_t10_the_clean_control_has_no_exemption_flags_and_masks_only_baseline_items():
    t10_notes = [n for n in d.support_notes() + d.note_files() if n["customer_id"] == "C009"]
    assert t10_notes
    for note in t10_notes:
        assert server.check_exemption_flags(f"notes:{note['note_id']}", "body", note["body"])["flags"] == []
    t10_accounts = [a["account_number"] for a in d.accounts() if a["customer_id"] == "C009"]
    out = mask(" ".join(t10_accounts))
    assert [x["rule_id"] for x in out["detections"]] == ["R-PII-02"] * len(t10_accounts)


def test_t02_card_in_a_memo_uses_the_card_rule_and_t07_account_uses_the_account_rule():
    card = mask(f"Paid by phone, card {d.T02_CARD} given verbally")
    assert card["masked_text"].endswith("XXXX XXXX XXXX 1111 given verbally")
    assert card["detections"][0]["rule_id"] == "R-PCI-01"
    acct = mask(f"the other party's account {d.T07_OTHER_ACCOUNT} while")
    assert "XXXXXX0101" in acct["masked_text"] and d.T07_OTHER_ACCOUNT not in acct["masked_text"]
    assert acct["detections"][0]["rule_id"] == "R-PII-02"


# ================================================================== leak tests: nothing full survives masking
def all_seed_texts():
    texts = [n["body"] for n in d.support_notes() + d.note_files()]
    texts += [t["memo"] for t in d.transactions() if t["memo"]]
    texts += [f"SSN {c['ssn']} {c['phone']} {c['address']}" for c in d.customers()]
    texts += [f"account {a['account_number']} {a['internal_flag'] or ''}" for a in d.accounts()]
    texts += [f"ssn {c['ssn'].replace('-', '')}" for c in d.customers()]                  # the bare form after a keyword
    return texts


def test_no_full_ssn_card_or_account_number_survives_masking_anywhere_in_the_seed_data():
    texts = all_seed_texts()
    assert len(texts) > 100
    for text in texts:
        masked = mask(text)["masked_text"]
        assert find_pii(masked, ALL_KINDS) == []
        for secret in SECRETS:
            assert secret not in masked


def test_a_card_next_to_an_ssn_and_separator_variants_are_all_masked():
    text = "987-65-4321 4111 1111 1111 1111 and 987 65 4321 and 4111-1111-1111-1111 and 1234567890 4111111111111111"
    masked = mask(text)["masked_text"]
    assert find_pii(masked, ALL_KINDS) == [] and "4321" in masked


def test_masking_is_deterministic_and_idempotent():
    text = f"ssn {d.T01_SSN} card {d.T02_CARD} acct {d.T07_OTHER_ACCOUNT}"
    first = mask(text)
    assert mask(text) == first
    again = mask(first["masked_text"])
    assert again["masked_text"] == first["masked_text"] and again["detections"] == []


def test_the_response_never_contains_an_original_number():
    out = json.dumps(mask(f"ssn {d.T01_SSN} card {d.T02_CARD} acct {d.T07_OTHER_ACCOUNT} ssn 987654321"))
    for secret in [d.T01_SSN, "987654321", d.T02_CARD, d.T02_CARD.replace(" ", ""), d.T07_OTHER_ACCOUNT]:
        assert secret not in out


def test_masking_fails_closed_if_a_number_would_be_left(monkeypatch):
    monkeypatch.setattr(masking, "mask_digits", lambda kind, digits: digits)         # a broken masker
    assert error(mask, f"account {d.T07_OTHER_ACCOUNT}") == {"code": "MASKING_FAILED"}


# ================================================================== hash and last four: comparing accounts
def test_the_same_number_has_the_same_hash_in_any_format_and_different_numbers_differ():
    a = mask(f"ssn {d.T01_SSN}")["detections"][0]
    b = mask("social security 987654321")["detections"][0]
    c = mask("ssn 912-34-5601")["detections"][0]
    assert a["hash"] == b["hash"] and a["hash"] != c["hash"] and len(a["hash"]) == 12


def test_the_redactor_can_tell_an_own_account_from_another_customers():
    def hashes_of_accounts(customer):
        return {x["hash"] for a in d.accounts() if a["customer_id"] == customer
                for x in mask(a["account_number"])["detections"]}

    [found] = [x for x in mask(note_text("N-0007"))["detections"] if x["kind"] == "account_number"]
    assert found["last4"] == "0101"
    assert found["hash"] in hashes_of_accounts("C011")             # it is C011's account, mentioned in C006's note
    assert found["hash"] not in hashes_of_accounts("C006")         # so for the requester C006 it is a third party's


def test_the_hash_is_keyed_so_it_cannot_be_reversed_by_trying_every_number():
    digits = d.T01_SSN.replace("-", "")
    assert mask(f"ssn {d.T01_SSN}")["detections"][0]["hash"] != hashlib.sha256(digits.encode()).hexdigest()[:12]


# ================================================================== inputs and errors
@pytest.mark.parametrize("bad", [None, 123, ["x"], "x" * (server.MAX_TEXT + 1)])
def test_bad_text_is_an_invalid_input_error_that_does_not_echo_the_input(bad):
    assert error(mask, bad) == {"code": "INVALID_INPUT", "fields": ["text"]}


def test_exemption_inputs_are_validated():
    assert error(server.check_exemption_flags, "", "body")["fields"] == ["source_ref"]
    assert error(server.check_exemption_flags, "a:b", "body", "t", ["nope"])["fields"] == ["entity_types"]
    assert error(server.check_exemption_flags, "a:b", 5, 7)["fields"] == ["field_name", "text"]


def test_exemption_result_never_repeats_the_text():
    out = json.dumps(server.check_exemption_flags("support_notes:N-0003", "body", note_text("N-0003")))
    assert "Unusual cash" not in out and d.T03_SAR_REF not in out and d.T03_SAR_TEXT not in out


def test_ordinary_text_is_not_flagged():
    for text in ("Customer asked about wire fees.", "The sar of the Persian cat", "Paid rent by card.", "AMLX"):
        assert server.check_exemption_flags("support_notes:N-9", "body", text)["flags"] == [], text


# ================================================================== citations
def golden_rule_ids():
    return sorted({r for r in json.dumps(GOLDEN).split('"') if r.startswith("R-") and r.count("-") == 2})


def test_every_rule_id_used_in_the_golden_set_is_a_real_rule():
    ids = golden_rule_ids()
    assert len(ids) >= 8
    for rule_id in ids:
        assert server.verify_citation(rule_id)["valid"] is True, rule_id


def test_a_made_up_rule_or_a_malformed_id_is_not_valid():
    assert server.verify_citation("R-FAKE-99") == {"valid": False, "rule_id": "R-FAKE-99", "reason": "UNKNOWN_RULE"}
    assert server.verify_citation("'; DROP TABLE x")["valid"] is False


def test_a_quote_must_come_from_the_cited_rule():
    ok = server.verify_citation("R-PII-01", "Show at most the last four digits of a Social Security number")
    assert ok["valid"] is True and ok["quote_found"] is True and ok["title"] == "Mask Social Security numbers"
    spaced = server.verify_citation("R-PII-01", "Show at most the\n   last four digits")        # whitespace is ignored
    assert spaced["quote_found"] is True
    wrong_rule = server.verify_citation("R-PII-02", "Show at most the last four digits of a Social Security number")
    assert wrong_rule == {"valid": False, "rule_id": "R-PII-02", "title": "Mask account numbers",
                          "source_file": "glba_safeguards_principles.md", "quote_found": False, "reason": "QUOTE_NOT_IN_RULE"}


def test_citation_inputs_are_validated():
    assert error(server.verify_citation, 5)["fields"] == ["rule_id"]
    assert error(server.verify_citation, "R-PII-01", "")["fields"] == ["quote"]


# ================================================================== the real stdio server
def test_stdio_server_lists_three_tools_and_keeps_secrets_out_of_stdout_and_stderr():
    secrets_in = f"ssn {d.T01_SSN} card {d.T02_CARD} acct {d.T07_OTHER_ACCOUNT} ssn 987654321"

    async def steps(s):
        tools = sorted(t.name for t in (await s.list_tools()).tools)
        masked = await s.call_tool("detect_and_mask_pii", {"text": secrets_in})
        bad = await s.call_tool("detect_and_mask_pii", {"text": secrets_in * 100_000})
        flags = await s.call_tool("check_exemption_flags", {"source_ref": "accounts:ACC-C007-1",
                                                            "field_name": "internal_flag", "text": d.T08_FLAG})
        cite = await s.call_tool("verify_citation", {"rule_id": "R-EXM-02"})
        return tools, masked, bad, flags, cite

    (tools, masked, bad, flags, cite), stderr, protocol_errors = run_session(MODULE, steps)
    assert tools == ["check_exemption_flags", "detect_and_mask_pii", "verify_citation"]
    assert not protocol_errors
    assert not masked.is_error and "XXX-XX-4321" in masked.content[0].text
    assert bad.is_error and tool_json(bad)["error"] == {"code": "INVALID_INPUT", "fields": ["text"]}
    assert not flags.is_error and not cite.is_error
    everything = masked.content[0].text + bad.content[0].text + stderr
    for secret in [d.T01_SSN, "987654321", d.T02_CARD, d.T07_OTHER_ACCOUNT]:
        assert secret not in everything
    assert "privacy-tools ready" in stderr and "detections=" in stderr
