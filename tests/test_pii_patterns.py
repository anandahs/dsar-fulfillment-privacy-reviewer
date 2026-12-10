"""Tests for common/pii_patterns.py: the single SSN, card and account detector."""
import json
from pathlib import Path

import pytest

import seed_data as d
from common.pii_patterns import ACCOUNT, ALL_KINDS, CARD, LEAK_KINDS, SSN, find_pii
from mcp_servers.docstore.leakcheck import find_leaks

GOLDEN = json.loads((Path(__file__).resolve().parent.parent / "evals" / "golden.json").read_text())


def found(text, kinds=ALL_KINDS):
    return [(s.kind, text[s.start:s.end]) for s in find_pii(text, kinds)]


# ------------------------------------------------------------------ SSNs, including the bare form
@pytest.mark.parametrize("bare", [s for s in GOLDEN["global_forbidden_strings"] if s.isdigit() and len(s) == 9])
def test_every_golden_forbidden_bare_ssn_is_found_after_a_keyword(bare):
    for text in (f"SSN {bare}", f"ssn: {bare}.", f"Social security number is {bare}", f"social {bare}"):
        assert found(text) == [(SSN, bare)], text


def test_bare_nine_digits_without_a_keyword_or_too_far_from_one_are_left_alone():
    assert found("reference 987654321 was logged") == []
    assert found("ssn" + " " * 21 + "987654321") == []                         # keyword more than 20 characters before
    assert found("987654321 is the ssn") == []                                  # the keyword must come before


def test_bare_ssn_does_not_swallow_a_longer_number():
    assert found("ssn 9876543210") == [(ACCOUNT, "9876543210")]                 # 10 digits: an account number, not an SSN


@pytest.mark.parametrize("raw", ["987-65-4321", "987 65 4321", "987.65.4321"])
def test_separated_ssns(raw):
    assert found(f"x {raw} y") == [(SSN, raw)]


# ------------------------------------------------------------------ account numbers
def test_standalone_10_to_12_digit_numbers_are_accounts():
    for n in ("7000110101", "70001101011", "700011010111"):
        assert found(f"account {n} ok") == [(ACCOUNT, n)]


@pytest.mark.parametrize("text", [
    "built at 1700000000000 ms",                 # a 13-digit millisecond timestamp
    "id 1234567890123 assigned",                 # a 13-digit id that is not Luhn-valid
    "order 123456789 shipped",                   # nine digits
    "TXN-C001-0001 on 2026-12-08",               # ids and dates
    "AB1234567890CD",                            # digits inside an identifier are still a 10-digit run: see below
])
def test_timestamps_ids_and_short_numbers_are_untouched(text):
    kinds = [k for k, _ in found(text)]
    if text.startswith("AB"):
        assert kinds == [ACCOUNT]                # documented: letters do not break a digit run
    else:
        assert kinds == []


def test_a_bare_ten_digit_phone_number_is_treated_as_an_account_number():
    assert found("call 4155550132 today") == [(ACCOUNT, "4155550132")]          # known false positive, see the README
    assert found("call 415-555-0132 today") == []                              # written with separators: untouched


def test_the_seed_t07_account_number_is_found_and_no_seed_phone_is():
    assert (ACCOUNT, d.T07_OTHER_ACCOUNT) in found(f"account {d.T07_OTHER_ACCOUNT} mentioned")
    for c in d.customers():
        assert [k for k, _ in found(c["phone"])] == [], c["phone"]


# ------------------------------------------------------------------ cards, neighbours and the kinds parameter
def test_a_luhn_valid_card_is_a_card_not_an_account():
    assert found("pay 4111111111111111 now") == [(CARD, "4111111111111111")]
    assert found("pay 4111 1111 1111 1111 now") == [(CARD, "4111 1111 1111 1111")]


def test_a_card_or_account_next_to_an_ssn_is_still_found():
    assert found("987-65-4321 4111 1111 1111 1111") == [(SSN, "987-65-4321"), (CARD, "4111 1111 1111 1111")]
    assert found("1234567890 4111 1111 1111 1111") == [(ACCOUNT, "1234567890"), (CARD, "4111 1111 1111 1111")]


def test_default_kinds_are_ssn_and_card_only():
    text = f"ssn 987-65-4321 account {d.T07_OTHER_ACCOUNT}"
    assert [s.kind for s in find_pii(text)] == [SSN]
    assert [s.kind for s in find_pii(text, ALL_KINDS)] == [SSN, ACCOUNT]
    assert [s.kind for s in find_pii(text, (ACCOUNT,))] == [ACCOUNT]
    assert LEAK_KINDS == (SSN, CARD)


def test_the_leak_check_ignores_accounts_but_sees_a_bare_ssn_after_a_keyword():
    assert find_leaks(f"account {d.T07_OTHER_ACCOUNT}") == []
    assert find_leaks("ssn 987654321") == ["ssn"]
    assert find_leaks("batch 987654321") == []
