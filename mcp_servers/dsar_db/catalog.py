"""The only tables dsar-db can read, with their scope column and columns.

Runtime tables (candidate_items, dsar_findings, audit_trail) are deliberately
absent: dsar_ro has no privileges on them either.

Every column is readable, including customers.ssn (masking happens later, in
privacy-tools) and accounts.internal_flag (the Redactor needs it to apply the
fraud-investigation exemption, rule R-EXM-02).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TableSpec:
    name: str
    scope_column: str       # column compared with the subject_id
    pk: str                 # used for ORDER BY and for source_ref
    columns: tuple[str, ...]


CATALOG: dict[str, TableSpec] = {
    t.name: t
    for t in (
        TableSpec("customers", "customer_id", "customer_id",
                  ("customer_id", "full_name", "ssn", "dob", "address", "email", "phone", "customer_since")),
        TableSpec("accounts", "customer_id", "account_id",
                  ("account_id", "customer_id", "account_number", "account_type", "opened_on", "status",
                   "internal_flag")),
        TableSpec("transactions", "customer_id", "txn_id",
                  ("txn_id", "account_id", "customer_id", "txn_date", "amount", "currency", "direction",
                   "merchant", "memo", "retention_required", "retention_basis", "retention_until")),
        TableSpec("support_notes", "customer_id", "note_id",
                  ("note_id", "customer_id", "account_id", "noted_on", "channel", "body", "sensitivity_flag",
                   "retention_required", "retention_basis", "retention_until")),
    )
}

DEFAULT_LIMIT = 200
MAX_ROWS = 500
