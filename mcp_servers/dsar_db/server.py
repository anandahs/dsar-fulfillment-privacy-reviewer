"""dsar-db: read-only stdio MCP server over the synthetic source tables.

Run:  uv run --env-file .env python -m mcp_servers.dsar_db.server

stdout carries only MCP protocol messages. All logging goes to stderr, and logs
never contain row values or caller input: only table names, counts, fixed
rejection codes, and the length and short hash of rejected input.
"""
from __future__ import annotations

import json
import logging
import sys
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from . import sql_guard as guard
from .catalog import CATALOG, DEFAULT_LIMIT, MAX_ROWS
from .db import ROLE, Database

logger = logging.getLogger("dsar_db")
db = Database()

mcp = MCPServer(
    "dsar-db",
    instructions=(
        "Read-only access to the synthetic banking source tables, one subject at a time. "
        "Use query_subject_records. If a result has truncated=true it is NOT complete: treat it as an error, "
        "never as the full record set."
    ),
)


def _fail(code: str, message: str, **extra: Any) -> ToolError:
    return ToolError(json.dumps({"error": {"code": code, "message": message, **extra}}))


def _reject(rej: guard.GuardRejection, raw: Any, tool: str) -> ToolError:
    event = guard.audit_event(rej, raw, tool)
    # Log fixed fields only: never the input.
    logger.warning("guard rejection rule=%s code=%s tool=%s len=%d sha=%s", guard.RULE_ID, rej.code, tool,
                   event["detail"]["input_len"], event["detail"]["input_sha256_prefix"])
    return ToolError(json.dumps({
        "error": {"code": "GUARD_REJECTED", "rule_id": guard.RULE_ID, "guard_code": rej.code, "reason": rej.reason},
        "audit_event": event,
    }))


@mcp.tool()
def list_tables() -> dict[str, Any]:
    """List the source tables this server can read, with the column that scopes each to one subject."""
    return {"tables": [{"name": s.name, "scope_column": s.scope_column, "primary_key": s.pk,
                        "column_count": len(s.columns)} for s in CATALOG.values()]}


@mcp.tool()
def describe_schema(table: str | None = None) -> dict[str, Any]:
    """Describe columns and types for one table, or for all source tables when table is omitted."""
    try:
        if table is not None and table not in CATALOG:
            raise guard.GuardRejection("BAD_TABLE")
        names = [table] if table else list(CATALOG)
        out = []
        for name in names:
            spec = CATALOG[name]
            rows = db.run(
                "SELECT column_name, data_type, is_nullable FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = %s ORDER BY ordinal_position", (name,))
            types = {r["column_name"]: r for r in rows}
            out.append({
                "table": name, "scope_column": spec.scope_column, "primary_key": spec.pk,
                "columns": [{"name": c, "type": types[c]["data_type"], "nullable": types[c]["is_nullable"] == "YES"}
                            for c in spec.columns if c in types],
            })
        return {"tables": out}
    except guard.GuardRejection as rej:
        raise _reject(rej, {"table": table}, "describe_schema") from None
    except ToolError:
        raise
    except Exception as exc:
        logger.error("describe_schema failed: %s", type(exc).__name__)
        raise _fail("INTERNAL_ERROR", "the database request failed") from None


@mcp.tool()
def query_subject_records(subject_id: str, table: str, columns: list[str] | None = None,
                          limit: int = DEFAULT_LIMIT) -> dict[str, Any]:
    """Return one subject's rows from one source table (parameterized, read-only, scoped to subject_id).

    IMPORTANT: if the result has truncated=true (or complete=false) it is NOT the full record set. Callers must
    treat that as an error and retry with a higher limit (max 500) or fewer columns, never as a complete result.
    The primary key column is always included. Each row carries a source_ref for citations.
    """
    raw = {"subject_id": subject_id, "table": table, "columns": columns, "limit": limit}
    try:
        spec, cols, limit = guard.validate_request(subject_id, table, columns, limit)
        sql = guard.build_select(spec, cols, limit + 1)           # fetch one extra row to detect truncation
        guard.check_scoped_select(sql, (subject_id,), subject_id)  # defense in depth on our own statement

        exists_sql = guard.build_select(CATALOG["customers"], ["customer_id"], 1)
        guard.check_scoped_select(exists_sql, (subject_id,), subject_id)
        if not db.run(exists_sql, (subject_id,), subject_id):
            raise _fail("SUBJECT_NOT_FOUND", "no customer exists for that subject_id")

        rows = db.run(sql, (subject_id,), subject_id)
        truncated = len(rows) > limit
        rows = rows[:limit]
        logger.info("query ok table=%s rows=%d truncated=%s", spec.name, len(rows), truncated)
        result: dict[str, Any] = {
            "subject_id": subject_id, "table": spec.name, "scope_column": spec.scope_column,
            "row_count": len(rows), "limit": limit, "truncated": truncated, "complete": not truncated,
            "rows": [{"source_ref": f"{spec.name}:{r[spec.pk]}", "values": r} for r in rows],
        }
        if truncated:
            result["warning"] = "INCOMPLETE: more rows exist than the limit. Treat as an error, not a full result."
        return result
    except guard.GuardRejection as rej:
        raise _reject(rej, raw, "query_subject_records") from None
    except ToolError:
        raise
    except Exception as exc:
        logger.error("query_subject_records failed: %s", type(exc).__name__)   # type only, never the message
        raise _fail("INTERNAL_ERROR", "the database request failed") from None


def main() -> None:
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    try:
        db.verify()                         # fail fast: must connect, and must be dsar_ro
    except Exception as exc:
        logger.error("startup failed: %s", type(exc).__name__)
        sys.exit(1)
    logger.info("dsar-db ready: stdio transport, connected as %s", ROLE)
    mcp.run("stdio")


if __name__ == "__main__":
    main()
