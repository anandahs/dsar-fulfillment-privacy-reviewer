"""Async MCP client wrappers for dsar-db and docstore.

The Discoverer reads source data only through the dsar-db server and persists only through docstore. Neither server
calls the other: guard-rejection events returned by dsar-db are forwarded to docstore here, by the caller.
"""
from __future__ import annotations

import json
import os
import sys
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Protocol

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent.parent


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
