---
source: GDPR access, third-party and erasure principles (paraphrased for a synthetic POC; not legal advice)
---

# GDPR-style access principles

## R-GEN-01: Disclose the subject's own personal data
A data subject is entitled to a copy of the personal data held about them. Items that relate only to the
requesting subject and contain no sensitive identifiers, third-party data or exemption markers are disclosed
in full. Do not withhold or redact items without a specific rule that requires it.

## R-3P-01: Redact third-party personal data (names)
Disclosure must not adversely affect the rights of others. Where a record names another individual (a
bystander, relative, neighbor or colleague), redact that person's name and any identifying detail, and
disclose the rest of the record.

## R-3P-02: Redact another customer's account identifiers
Where a record mentions an account number or other identifier belonging to a different customer, redact it.
The subject's own entries stay disclosed. Joint-account discussions are treated the same way unless the other
holder is also the requester.

## R-RET-01: Retain records the bank must keep
A request to erase does not apply to records the bank is legally required to keep. If a record's
retention_until date is after the request date, do not delete it. Reply with the retention basis and the
retention_until date. Records whose retention period has ended, and records with no retention requirement,
may be deleted or redacted.

## R-RET-02: Retain tax and transaction records for seven years
Transaction and tax-reporting records must be kept for seven years from the transaction date. An erasure request
does not apply while that period runs. Reply with the tax record-keeping basis and the date the seven years end.
This rule is about tax and ordinary transaction records only; it is not the rule for monitoring records.

## R-RET-03: Retain anti-money-laundering monitoring records for five years
Records created by anti-money-laundering monitoring must be kept for five years after the account relationship
ends, so an erasure request does not apply to them. The retention reason may be given to the requester, but the
records themselves and any report they relate to are not disclosed.

## R-3P-03: Redact another customer's Social Security number
Where a record contains a Social Security number or tax identifier that belongs to a different person than the
requester, remove it completely, with no last four digits. The requester's own number is handled by the masking rules.

## R-GEN-02: Disclose the subject's transaction history
The requester's own transaction history (dates, amounts, merchants and memos) is disclosed in full. Only
identifiers that a specific rule requires to be masked, such as card or account numbers, are changed.
