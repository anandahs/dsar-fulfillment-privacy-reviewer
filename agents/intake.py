"""Pydantic intake model for one DSAR case."""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

CASE_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


class IntakeRejected(Exception):
    """The request could not even be identified well enough to audit it."""


class IntakeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: str = Field(pattern=r"^[A-Za-z0-9_.\-]{1,64}$")
    subject_id: str = Field(pattern=r"^C[0-9]{3}$")
    request_type: Literal["Access", "Deletion"]
    free_text: str | None = Field(default=None, max_length=2000)

    @field_validator("free_text")
    @classmethod
    def _no_control_chars(cls, v: str | None) -> str | None:
        if v is not None and any(ord(c) < 32 and c not in "\n\r\t" for c in v):
            raise ValueError("control characters are not allowed")
        return v
