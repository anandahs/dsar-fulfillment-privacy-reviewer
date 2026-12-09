"""Deterministic SSN and card detector used by docstore. No database needed."""
import pytest

from mcp_servers.docstore.leakcheck import find_leaks, luhn_ok


@pytest.mark.parametrize("text", [
    "ssn 987-65-4321", "987 65 4321", "987.65.4321", "x987-65-4321y".replace("x", " ").replace("y", " "),
    '{"v": "912-34-5601"}',
])
def test_full_ssns_are_found(text):
    assert find_leaks(text) == ["ssn"]


@pytest.mark.parametrize("text", [
    "4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111", "card: 4111 1111 1111 1111.",
    "5500 0000 0000 0004", "378282246310005",
])
def test_luhn_valid_card_numbers_are_found(text):
    assert find_leaks(text) == ["card"]


@pytest.mark.parametrize("text", [
    "XXX-XX-4321", "***-**-4321", "last four 4321", "XXXX XXXX XXXX 1111", "2026-12-08", "(212) 555-0101",
    "TXN-C002-004", "1700000000000",                        # 13 digits, fails Luhn
    "4111 1111 1111 1112",                                   # fails Luhn
    "account 7000110101",                                    # 10 digits: not an SSN or card pattern
    "sha 0d236fcbc916", "", "R-PII-01",
])
def test_masked_or_harmless_text_is_not_flagged(text):
    assert find_leaks(text) == []


def test_both_kinds_are_reported_without_values():
    kinds = find_leaks("ssn 987-65-4321 card 4111 1111 1111 1111")
    assert kinds == ["ssn", "card"]
    assert "987" not in "".join(kinds)


def test_luhn():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
