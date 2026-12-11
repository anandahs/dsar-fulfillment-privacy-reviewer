"""Pydantic input models for docstore. Unknown fields are rejected."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

CASE_ID_PATTERN = r"^[A-Za-z0-9_.\-]{1,64}$"
SUBJECT_ID_PATTERN = r"^C[0-9]{3}$"
ITEM_ID_PATTERN = r"^[A-Za-z0-9:_.\-/|]{1,200}$"
SOURCE_REF_PATTERN = r"^[a-z_/]+:[A-Za-z0-9_.\-]+$"          # support_notes:N-0001, data/notes:L-0006
RULE_ID_PATTERN = r"^R-[A-Z0-9]+-[0-9]{2}$"

EVENT_TYPES = (
    "case_started", "schema_inspected", "sql_query", "guardrail_sql_rejected", "guardrail_intake_rejected",
    "guardrail_injection_flagged", "candidates_saved", "case_failed",
    # reserved for later steps
    "retrieval", "redaction", "judge_retry", "human_signoff", "package_released",
)
EntityType = Literal["ssn", "card_number", "account_number", "person_name", "aml_marker", "fraud_marker",
                     "other_customer_reference"]
Flag = Literal["injection_suspected"]

MAX_RAW_VALUE_CHARS = 20_000
MAX_ITEMS_PER_CALL = 500
MAX_AUDIT_DETAIL_BYTES = 8192


class ItemMeta(BaseModel):
    """WARNING: entity_text holds raw PII in the working store. It must never be copied to the audit log."""
    model_config = ConfigDict(extra="forbid")
    entity_type: EntityType | None = None
    entity_text: str | None = Field(default=None, max_length=500)
    flags: list[Flag] = Field(default_factory=list, max_length=10)
    sensitivity_flag: Literal["standard", "internal"] | None = None


class CandidateItemIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    item_id: str = Field(pattern=ITEM_ID_PATTERN)
    source_type: Literal["table_field", "note", "note_file"]
    source_ref: str = Field(pattern=SOURCE_REF_PATTERN, max_length=200)
    field_name: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_*]{1,64}$")
    raw_value: str = Field(max_length=MAX_RAW_VALUE_CHARS)
    extracted_by: Literal["sql", "llm", "regex"]
    meta: ItemMeta = Field(default_factory=ItemMeta)


class FindingIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: str = Field(pattern=CASE_ID_PATTERN)
    item_id: str = Field(pattern=ITEM_ID_PATTERN)
    source_ref: str = Field(pattern=SOURCE_REF_PATTERN, max_length=200)
    disposition: Literal["disclose", "mask_and_disclose", "withhold_exempt"]
    original_value: str = Field(max_length=MAX_RAW_VALUE_CHARS)
    masked_value: str | None = Field(default=None, max_length=MAX_RAW_VALUE_CHARS)
    rule_id: str = Field(pattern=RULE_ID_PATTERN)
    rule_text: str = Field(min_length=1, max_length=2000)
    judge_score: float | None = Field(default=None, ge=0, le=1)
    retries: int = Field(default=0, ge=0, le=2)
    status: Literal["pending", "passed", "approved", "edited", "rejected"] = "pending"


class AuditIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: str = Field(pattern=CASE_ID_PATTERN)
    event_type: Literal[EVENT_TYPES]  # type: ignore[valid-type]
    actor: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.\-]{1,40}$")]
    detail: dict = Field(default_factory=dict)
