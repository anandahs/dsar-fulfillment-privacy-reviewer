"""LangSmith tracing for the agents (never for the MCP servers).

Off by default. It turns on only when LANGSMITH_TRACING is true AND a LANGSMITH_API_KEY is set (keys live in .env
only). Controls, from strongest to weakest:
  1. Agent spans carry only IDs and counts: a default-deny allowlist drops every other argument and result.
  2. Notes reach the model with SSNs and cards already replaced by placeholders (see pii_mask.mask_for_llm).
  3. The LangSmith client masks SSNs and Luhn-valid cards in every input and output it would send.
Tracing is observability only. Postgres audit_trail is the compliance record: nothing here feeds it or reads from it.
If the masking client cannot be built, tracing stays off. It never falls back to an unmasked client.
"""
from __future__ import annotations

import logging
import os
import re
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from typing import Any, Mapping

from langsmith import Client, traceable, tracing_context
from langsmith.run_helpers import get_current_run_tree
from langsmith.wrappers import wrap_openai

from .pii_mask import mask

logger = logging.getLogger("agents.tracing")

OMITTED = "<omitted>"
SAFE_KEYS = frozenset({
    "case_id", "subject_id", "request_type", "table", "status", "reason_code", "model",
    "item_count", "note_count", "table_count", "row_count", "flagged_count", "entity_count", "counts", "truncated",
})
_SAFE_STR = re.compile(r"^[A-Za-z0-9_.:\-| ]{0,64}$")


def _safe_scalar(v: Any) -> bool:
    return v is None or isinstance(v, (bool, int, float)) or (isinstance(v, str) and bool(_SAFE_STR.match(v)))


def _safe_value(v: Any) -> bool:
    if _safe_scalar(v):
        return True
    if isinstance(v, Mapping):                                  # counts by name, e.g. {"transactions": 10}
        return len(v) <= 50 and all(isinstance(k, str) and _SAFE_STR.match(k) and _safe_scalar(x) for k, x in v.items())
    return False


def allow(data: Any) -> dict:
    """Default-deny: keep only allowlisted keys with safe scalar values. Everything else becomes '<omitted>'."""
    if not isinstance(data, Mapping):
        return {"value": OMITTED}
    return {str(k): (v if k in SAFE_KEYS and _safe_value(v) else OMITTED) for k, v in data.items()}


def _allow_inputs(inputs: Any) -> dict:
    return allow(inputs)


def _allow_outputs(outputs: Any) -> dict:
    obj = outputs.get("output") if isinstance(outputs, Mapping) and set(outputs) == {"output"} else outputs
    summary = getattr(obj, "trace_summary", None)
    return allow(summary()) if callable(summary) else {"value": OMITTED}


def agent_span(name: str, run_type: str = "chain"):
    """Decorator for one agent step. Inputs and outputs go through the allowlist."""
    return traceable(name=name, run_type=run_type, process_inputs=_allow_inputs, process_outputs=_allow_outputs)


def current_trace_id() -> str | None:
    rt = get_current_run_tree()
    return str(rt.trace_id) if rt is not None else None


@dataclass
class Tracer:
    enabled: bool = False
    project: str = "dsar-reviewer"
    client: Client | None = None
    reason: str = "tracing is off"

    @classmethod
    def disabled(cls, reason: str = "tracing is off") -> "Tracer":
        return cls(enabled=False, reason=reason)

    @classmethod
    def with_client(cls, client: Client, project: str = "dsar-reviewer") -> "Tracer":
        return cls(enabled=True, project=project, client=client, reason="explicit client")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Tracer":
        env = os.environ if env is None else env
        if env.get("LANGSMITH_TRACING", "false").strip().lower() not in ("true", "1", "yes"):
            return cls.disabled("LANGSMITH_TRACING is not true")
        key = env.get("LANGSMITH_API_KEY", "").strip()
        if not key:
            return cls.disabled("LANGSMITH_API_KEY is not set")
        try:
            client = Client(api_key=key, api_url=env.get("LANGSMITH_ENDPOINT") or None,
                            hide_inputs=mask, hide_outputs=mask)
        except Exception as exc:                                # fail closed: never trace without the masking client
            return cls.disabled(f"could not build the masking client ({type(exc).__name__})")
        return cls(enabled=True, project=env.get("LANGSMITH_PROJECT") or "dsar-reviewer", client=client,
                   reason="enabled")

    def context(self, metadata: Mapping[str, str] | None = None) -> AbstractContextManager:
        if not self.enabled:
            return tracing_context(enabled=False)
        return tracing_context(enabled=True, client=self.client, project_name=self.project,
                               metadata=dict(metadata or {}))

    def wrap_openai(self, openai_client):
        if not self.enabled:
            return openai_client
        return wrap_openai(openai_client, tracing_extra={"client": self.client})

    def flush(self) -> None:
        if self.enabled and self.client is not None:
            try:
                self.client.flush()
            except Exception:
                logger.warning("tracing flush failed; the case result is unaffected")
