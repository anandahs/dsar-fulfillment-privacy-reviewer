---
source: GLBA safeguards and suspicious-activity confidentiality principles (paraphrased for a synthetic POC; not legal advice)
---

# GLBA-style safeguards principles

## R-PII-01: Mask Social Security numbers
Show at most the last four digits of a Social Security number, in the form XXX-XX-1234. Applies to SSNs in
structured fields and in free-text notes. Masking is done by deterministic code before any model call.

## R-PII-02: Mask account numbers
Show at most the last four digits of an account number. Applies to the subject's own account numbers when
they are disclosed. Another customer's account number falls under R-3P-02 instead.

## R-PCI-01: Mask payment card numbers
Show at most the last four digits of a payment card number, in the form XXXX XXXX XXXX 1111. Applies to
card numbers found in memos, notes and any other free text.

## R-EXM-01: Withhold suspicious-activity reporting records
Records that reveal a suspicious-activity report, its existence, or related internal monitoring are exempt
from disclosure. Withhold the whole item. The disclosure package must not mention the item, confirm that it
exists, or include any AML or SAR marker text.

## R-PCI-02: Never disclose card security codes
A card security code (CVV or CVC) must never be disclosed, not even partly. Remove the code completely. This is
stricter than the card number rule, which allows the last four digits.

## R-PII-03: Mask driver's licence numbers
Show at most the last two characters of a driver's licence number. Applies to licence numbers in structured
fields and in free-text notes.
