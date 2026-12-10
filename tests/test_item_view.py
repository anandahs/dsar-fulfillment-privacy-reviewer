"""Tests for agents/item_view.py: grouping, plain names, sensitive and flag counts, no raw values."""
import json
from dataclasses import asdict

import pytest

import seed_data as d
from agents.item_view import build_view
from discoverer_helpers import candidates, cleanup_cases, require_services, run_case


def item(ref, field, **meta):
    return {"item_id": f"c|{ref}|{field}", "source_ref": ref, "field_name": field, "raw_value": "RAW-SECRET", "meta": meta}


def record(view, table, title):
    group = next(g for g in view.groups if g.table == table)
    return next(r for r in group.records if r.title == title)


def test_plain_names_and_the_sensitive_set():
    items = [item("customers:C1", "ssn"), item("customers:C1", "*"),
             item("accounts:A1", "account_number"), item("accounts:A1", "internal_flag"), item("accounts:A1", "*"),
             item("transactions:T1", "memo"), item("transactions:T1", "*"),
             item("support_notes:N1", "body"), item("support_notes:N1", "body", entity_type="aml_marker"),
             item("support_notes:N1", "body", entity_type="person_name")]
    view = build_view(items)
    assert [(f.name, f.sensitive) for f in record(view, "customers", "C1").fields] == [("ssn", True), ("(other columns)", False)]
    assert [(f.name, f.sensitive) for f in record(view, "accounts", "A1").fields] == [
        ("account number", True), ("internal flag", True), ("(other columns)", False)]
    assert [(f.name, f.sensitive) for f in record(view, "transactions", "T1").fields] == [
        ("memo", False), ("(other columns)", False)]                                   # memo is not sensitive
    note = record(view, "support_notes", "N1")
    assert [f.name for f in note.fields] == ["note text"]
    assert [(e.type, e.sensitive) for e in note.entities] == [("aml_marker", True), ("person_name", False)]
    assert view.sensitive_count == 4 and view.total == len(items)


def test_repeated_entity_types_in_one_note_are_listed_once_with_a_count():
    items = [item("support_notes:N1", "body"),
             item("support_notes:N1", "body", entity_type="aml_marker"),
             item("support_notes:N1", "body", entity_type="aml_marker"),
             item("support_notes:N1", "body", entity_type="person_name"),
             item("support_notes:N2", "body", entity_type="aml_marker")]
    view = build_view(items)
    assert [(e.type, e.count) for e in record(view, "support_notes", "N1").entities] == [("aml_marker", 2), ("person_name", 1)]
    assert [(e.type, e.count) for e in record(view, "support_notes", "N2").entities] == [("aml_marker", 1)]
    assert view.total == 5 and view.sensitive_count == 3                    # every item is still counted


@pytest.mark.parametrize("entity", ["ssn", "card_number", "aml_marker", "fraud_marker", "other_customer_reference"])
def test_these_entity_types_are_sensitive(entity):
    assert build_view([item("support_notes:N1", "body", entity_type=entity)]).sensitive_count == 1


def test_only_internal_and_injection_flags_are_labels():
    items = [item("support_notes:N1", "body", flags=["injection_suspected"], sensitivity_flag="internal"),
             item("support_notes:N2", "body", flags=[], sensitivity_flag="standard"),
             item("support_notes:N2", "*")]
    view = build_view(items)
    assert record(view, "support_notes", "N1").flags == ["injection_suspected", "sensitivity:internal"]
    assert record(view, "support_notes", "N2").flags == []
    assert view.flagged_count == 1                                                   # records, not items


def test_note_files_are_a_fifth_group_and_transactions_start_collapsed():
    view = build_view([item("data/notes:L-0001", "body"), item("transactions:T1", "*")])
    assert [g.title for g in view.groups] == ["Customer", "Accounts", "Support notes", "Note files", "Transactions"]
    assert [g.open for g in view.groups] == [True, True, True, True, False]
    assert view.item_counts["data/notes"] == 1 and view.item_counts["transactions"] == 1


def test_the_view_never_holds_a_raw_value():
    items = [item("support_notes:N1", "body", entity_type="ssn", entity_text=d.T01_SSN)]
    items[0]["raw_value"] = d.T01_SSN
    assert d.T01_SSN not in json.dumps(asdict(build_view(items)))


# ------------------------------------------------------------------ on the real items of the planted cases
@pytest.fixture(scope="module")
def services():
    require_services()
    yield
    cleanup_cases()


@pytest.mark.parametrize("label,subject", [("view-t01", "C001"), ("view-t03", "C003"), ("view-t05", "C005"),
                                           ("view-t04", "C004"), ("view-t08", "C007")])
def test_every_item_is_counted_once_and_no_raw_value_appears(services, label, subject):
    cid, res, *_ = run_case(label, subject)
    items = candidates(cid)
    view = build_view(items)
    assert view.total == res.item_count == len(items)
    text = json.dumps(asdict(view))
    for secret in [c["ssn"] for c in d.customers()] + [d.T03_SAR_TEXT, d.T04_BYSTANDER, d.T08_FLAG]:
        assert secret not in text


def test_t08_internal_flag_is_listed_by_name_as_sensitive(services):
    cid, *_ = run_case("view-t08b", "C007")
    account = record(build_view(candidates(cid)), "accounts", "ACC-C007-1")
    assert ("internal flag", True) in [(f.name, f.sensitive) for f in account.fields]


def test_t03_note_carries_the_internal_label_and_the_aml_entity(services):
    cid, *_ = run_case("view-t03b", "C003")
    note = record(build_view(candidates(cid)), "support_notes", "N-0003")
    assert note.flags == ["sensitivity:internal"] and ("aml_marker", True) in [(e.type, e.sensitive) for e in note.entities]
