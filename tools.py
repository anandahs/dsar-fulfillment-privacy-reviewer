"""Tools the agents use that are not agents: MCP clients, the model-call wrapper, tracing, and the DB readers.

Five sections, in this order: MCP clients, model calls and the cost cap, LangSmith tracing, audit-event reader,
findings reader. Nothing here calls an agent, so every agent module can import from it.
"""
from __future__ import annotations

import json
import logging
import os
import re
import sys
from contextlib import AbstractContextManager, AsyncExitStack, asynccontextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator, Mapping, Protocol

from langsmith import Client, traceable, tracing_context
from langsmith.run_helpers import get_current_run_tree
from langsmith.wrappers import wrap_openai
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from checks import mask
from mcp_servers.docstore import db as store_db
from mcp_servers.docstore.leakcheck import find_leaks

# ----------------------------------------------------------------------------
# 1. Talking to the MCP servers (dsar-db, docstore, privacy-tools, policy)
# ----------------------------------------------------------------------------
# Async MCP client wrappers for dsar-db and docstore.

ROOT = Path(__file__).resolve().parent


class ToolCallError(Exception):
    """A tool returned is_error. `body` is the parsed JSON error body when one could be found."""

    def __init__(self, tool: str, body: dict | None):
        code = (body or {}).get("error", {}).get("code", "UNPARSEABLE_ERROR")
        super().__init__(f"{tool}: {code}")          # never the raw text
        self.tool, self.body, self.code = tool, body, code


class AuditWriteError(Exception):
    """An audit event could not be written. The case must fail: the audit trail is the compliance record."""


def parse_tool_error(text: str) -> dict | None:
    """Extract the JSON error body from tool error text.

    The MCP SDK prefixes failures with 'Error executing tool <name>: '. This finds the first '{' that starts a
    JSON object containing an 'error' key, so a prefix with its own braces, or no prefix at all, still parses.
    """
    decoder = json.JSONDecoder()
    start = text.find("{")
    while start != -1:
        try:
            obj, _ = decoder.raw_decode(text[start:])
            if isinstance(obj, dict) and "error" in obj:
                return obj
        except ValueError:
            pass
        start = text.find("{", start + 1)
    return None


class DsarDb(Protocol):
    async def list_tables(self) -> dict: ...
    async def describe_schema(self, table: str | None = None) -> dict: ...
    async def query(self, subject_id: str, table: str, limit: int = 500) -> dict: ...


class DocStore(Protocol):
    async def save_candidates(self, case_id: str, subject_id: str, items: list[dict]) -> dict: ...
    async def get_candidates(self, case_id: str, limit: int = 500) -> dict: ...
    async def append_audit_log(self, case_id: str, event_type: str, actor: str, detail: dict) -> dict: ...
    async def save_finding(self, **kwargs: Any) -> dict: ...


class _Tools:
    def __init__(self, session: ClientSession):
        self._s = session

    async def call(self, name: str, args: dict) -> dict:
        res = await self._s.call_tool(name, args)
        text = res.content[0].text if res.content else ""
        if res.is_error:
            raise ToolCallError(name, parse_tool_error(text))
        return json.loads(text)


class McpDsarDb(_Tools):
    async def list_tables(self) -> dict:
        return await self.call("list_tables", {})

    async def describe_schema(self, table: str | None = None) -> dict:
        return await self.call("describe_schema", {} if table is None else {"table": table})

    async def query(self, subject_id: str, table: str, limit: int = 500) -> dict:
        return await self.call("query_subject_records", {"subject_id": subject_id, "table": table, "limit": limit})


class McpDocStore(_Tools):
    async def save_candidates(self, case_id: str, subject_id: str, items: list[dict]) -> dict:
        return await self.call("save_candidates", {"case_id": case_id, "subject_id": subject_id, "items": items})

    async def get_candidates(self, case_id: str, limit: int = 500) -> dict:
        return await self.call("get_candidates", {"case_id": case_id, "limit": limit})

    async def append_audit_log(self, case_id: str, event_type: str, actor: str, detail: dict) -> dict:
        return await self.call("append_audit_log", {"case_id": case_id, "event_type": event_type, "actor": actor,
                                                    "detail": detail})

    async def save_finding(self, **kwargs: Any) -> dict:
        return await self.call("save_finding", kwargs)

    async def get_findings(self, case_id: str, limit: int = 500) -> dict:
        return await self.call("get_findings", {"case_id": case_id, "limit": limit})

    async def record_signoff(self, case_id: str, decision: str, reviewer: str, acknowledged_attention: int = 0) -> dict:
        return await self.call("record_signoff", {"case_id": case_id, "decision": decision, "reviewer": reviewer,
                                                  "acknowledged_attention": acknowledged_attention})

    async def get_signoff(self, case_id: str) -> dict:
        return await self.call("get_signoff", {"case_id": case_id})


class McpPrivacy(_Tools):
    async def mask(self, text: str) -> dict:
        return await self.call("detect_and_mask_pii", {"text": text})

    async def exemption_flags(self, source_ref: str, field_name: str, text: str = "",
                              entity_types: list[str] | None = None) -> dict:
        return await self.call("check_exemption_flags", {"source_ref": source_ref, "field_name": field_name,
                                                         "text": text, "entity_types": entity_types or []})

    async def verify_citation(self, rule_id: str) -> dict:
        return await self.call("verify_citation", {"rule_id": rule_id})


class McpPolicy(_Tools):
    async def search(self, query: str) -> dict:
        return await self.call("search_policy", {"query": query})


def _params(module: str, env: dict | None) -> StdioServerParameters:
    return StdioServerParameters(command=sys.executable, args=["-m", module], env={**os.environ, **(env or {})},
                                 cwd=str(ROOT))


@asynccontextmanager
async def open_servers(errlog: Any = None, env: dict | None = None) -> AsyncIterator[tuple[McpDsarDb, McpDocStore]]:
    """Start dsar-db and docstore as stdio subprocesses and yield their clients."""
    errlog = errlog if errlog is not None else sys.stderr
    async with AsyncExitStack() as stack:
        sessions = []
        for module in ("mcp_servers.dsar_db.server", "mcp_servers.docstore.server"):
            r, w = await stack.enter_async_context(stdio_client(_params(module, env), errlog=errlog))
            s = await stack.enter_async_context(ClientSession(r, w))
            await s.initialize()
            sessions.append(s)
        yield McpDsarDb(sessions[0]), McpDocStore(sessions[1])


@asynccontextmanager
async def open_review_servers(errlog: Any = None, env: dict | None = None
                              ) -> AsyncIterator[tuple[McpDocStore, McpPrivacy, McpPolicy]]:
    """Start docstore, privacy-tools and policy as stdio subprocesses for the Redactor and the Judge."""
    errlog = errlog if errlog is not None else sys.stderr
    async with AsyncExitStack() as stack:
        sessions = []
        for module in ("mcp_servers.docstore.server", "mcp_servers.privacy_tools.server", "mcp_servers.policy.server"):
            r, w = await stack.enter_async_context(stdio_client(_params(module, env), errlog=errlog))
            s = await stack.enter_async_context(ClientSession(r, w))
            await s.initialize()
            sessions.append(s)
        yield McpDocStore(sessions[0]), McpPrivacy(sessions[1]), McpPolicy(sessions[2])


# ----------------------------------------------------------------------------
# 2. The model call for the Redactor and the Judge, and the cost cap
# ----------------------------------------------------------------------------
# One small wrapper for the Redactor and Judge model calls: strict JSON in, token counts out, and a cost cap.

# US dollars per million tokens (input, output). Checked December 2026; sources disagree on the newest models, so
# the cost shown is an estimate. A model that is not listed is priced at the most expensive entry.
PRICES_PER_MILLION = {"gpt-4o-mini": (0.15, 0.60), "gpt-4.1": (2.00, 8.00), "gpt-5": (1.25, 10.00),
                      "gpt-5.4": (2.50, 15.00), "gpt-5.5": (5.00, 30.00)}
MOST_EXPENSIVE = (5.00, 30.00)
MAX_OUTPUT_TOKENS = 3000
CHARS_PER_TOKEN = 3                      # rough, on the safe side


def redactor_model() -> str:
    return os.environ.get("OPENAI_MODEL_EXTRACT", "gpt-4o-mini")


def judge_model() -> str:
    return os.environ.get("OPENAI_MODEL_JUDGE", "gpt-5.4")


def cost_cap_usd() -> float:
    return float(os.environ.get("REVIEW_COST_CAP_USD", "0.10"))


def cost_usd(model: str, tokens_in: int, tokens_out: int) -> float:
    price_in, price_out = PRICES_PER_MILLION.get(model, MOST_EXPENSIVE)
    return (tokens_in * price_in + tokens_out * price_out) / 1_000_000


class CostCapExceeded(Exception):
    pass


class CostMeter:
    """Adds up what one run has spent and refuses a call that could go over the cap."""

    def __init__(self, cap_usd: float):
        self.cap, self.spent = cap_usd, 0.0

    def check_before(self, model: str, prompt: str) -> None:
        worst_case = cost_usd(model, len(prompt) // CHARS_PER_TOKEN, MAX_OUTPUT_TOKENS)
        if self.spent + worst_case > self.cap:
            raise CostCapExceeded()

    def add(self, model: str, reply: "Reply") -> None:
        self.spent += cost_usd(model, reply.tokens_in, reply.tokens_out)


@dataclass
class Reply:
    raw: str
    tokens_in: int = 0
    tokens_out: int = 0


class OpenAIJson:
    """Asks the model for JSON that matches a strict schema. Pass a client from openai.OpenAI()."""

    def __init__(self, client, model: str, reasoning_effort: str | None = None):
        self.client, self.model, self.reasoning_effort = client, model, reasoning_effort

    def ask(self, system: str, user: str, schema_name: str, schema: dict) -> Reply:
        options = {"reasoning_effort": self.reasoning_effort} if self.reasoning_effort else {}
        completion = self.client.chat.completions.create(
            model=self.model, max_completion_tokens=MAX_OUTPUT_TOKENS, **options,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            response_format={"type": "json_schema", "json_schema": {"name": schema_name, "strict": True,
                                                                    "schema": schema}})
        usage = completion.usage
        return Reply(completion.choices[0].message.content or "", usage.prompt_tokens, usage.completion_tokens)


# ----------------------------------------------------------------------------
# 3. LangSmith tracing (off by default)
# ----------------------------------------------------------------------------
# LangSmith tracing for the agents (never for the MCP servers).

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


# ----------------------------------------------------------------------------
# 4. Reading the audit events of a case, for display
# ----------------------------------------------------------------------------
# Reads one case's audit events as dsar_app (SELECT only). Details are leak-checked again before display.

WITHHELD = {"withheld": "detail failed the leak check"}


def read_audit_events(case_id: str) -> list[dict]:
    with store_db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT recorded_at, event_type, actor, detail FROM audit_trail "
                    "WHERE case_id = %s ORDER BY audit_id", (case_id,))
        rows = cur.fetchall()
    return [{"time": when.strftime("%H:%M:%S"), "event": event, "actor": actor, "detail": _safe(detail)}
            for when, event, actor, detail in rows]


def _safe(detail: dict) -> str:
    text = json.dumps(detail, sort_keys=True)
    return json.dumps(WITHHELD) if find_leaks(text) else text


# ----------------------------------------------------------------------------
# 5. Reading the findings of a case, for display
# ----------------------------------------------------------------------------
# Reads one case's findings as dsar_app (SELECT only) for display. It never returns original values.

QUERY = ("SELECT f.source_ref, c.field_name, c.meta->>'entity_type', f.disposition, f.rule_id, f.masked_value, "
         "f.judge_score, f.status, f.retries, f.item_id FROM dsar_findings f "
         "JOIN candidate_items c ON c.item_id = f.item_id AND c.case_id = f.case_id "
         "WHERE f.case_id = %s ORDER BY f.item_id")


MODEL_IDS = ("SELECT detail->'model_item_ids' FROM audit_trail WHERE case_id = %s AND event_type = 'redaction' "
             "AND actor = 'redactor' ORDER BY audit_id DESC LIMIT 1")


def read_findings(case_id: str) -> list[dict]:
    with store_db.connect() as conn, conn.cursor() as cur:
        cur.execute(QUERY, (case_id,))
        rows = cur.fetchall()
        cur.execute(MODEL_IDS, (case_id,))
        found = cur.fetchone()
    model_ids = set(found[0] or []) if found else set()
    return [to_row(*row, decided_by="model" if row[-1] in model_ids else "rule") for row in rows]


def to_row(source_ref, field_name, entity, disposition, rule_id, masked, score, status, retries, item_id,
           decided_by="rule") -> dict:
    # a masked note body can still hold names, so only short masked fields are shown; the leak check runs again
    show = masked if masked and field_name != "body" and not find_leaks(masked) else ""
    label = f"{source_ref} · {field_name}" + (f" · {entity}" if entity else "")
    return {"item": label, "source": source_ref, "field": field_name, "entity": entity or "",
            "disposition": disposition, "rule": rule_id, "masked value": show,
            "judge score": None if score is None else float(score), "decided by": decided_by, "status": status,
            "retries": retries, "item_id": item_id}
