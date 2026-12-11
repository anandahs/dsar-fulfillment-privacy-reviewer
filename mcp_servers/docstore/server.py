"""docstore: stdio MCP server for candidate items, findings and the append-only audit log.

Run:  uv run --env-file .env python -m mcp_servers.docstore.server

Connects as dsar_app only. stdout carries only MCP protocol messages; all logging goes to stderr, and logs never
contain stored values or caller input: only tool names, counts, event types and fixed error codes.

The audit log is insert-only: there is no update or delete tool, dsar_app has no UPDATE/DELETE/TRUNCATE privilege,
and database triggers block them for everyone else. append_audit_log also refuses details that contain a full SSN or
card number, because an immutable log can never be cleaned afterwards.

NOTE: candidate_items.raw_value and candidate_items.meta.entity_text hold raw PII by design (working store).
"""
from __future__ import annotations

import json
import logging
import re
import sys
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from psycopg.types.json import Jsonb
from pydantic import TypeAdapter, ValidationError

from .db import ROLE, Database
from .leakcheck import find_leaks
from .models import (CASE_ID_PATTERN, MAX_AUDIT_DETAIL_BYTES, MAX_ITEMS_PER_CALL, SUBJECT_ID_PATTERN, AuditIn,
                     CandidateItemIn, FindingIn)

logger = logging.getLogger("docstore")
db = Database()

mcp = MCPServer(
    "docstore",
    instructions=(
        "Working store for one DSAR case: candidate items, findings, and an insert-only audit log. "
        "get_candidates with truncated=true is incomplete: treat it as an error."
    ),
)

_CASE_RE = re.compile(CASE_ID_PATTERN)
_SUBJECT_RE = re.compile(SUBJECT_ID_PATTERN)
_ITEMS = TypeAdapter(list[CandidateItemIn])
DEFAULT_GET_LIMIT = 500


def _fail(code: str, message: str, **extra: Any) -> ToolError:
    return ToolError(json.dumps({"error": {"code": code, "message": message, **extra}}))


def _invalid(e: ValidationError) -> ToolError:
    # Field paths only: never the rejected values.
    fields = sorted({".".join(str(p) for p in err["loc"]) for err in e.errors()})
    return _fail("INVALID_INPUT", "input failed validation", fields=fields)


def _check_ids(case_id: Any, subject_id: Any = "C000") -> None:
    bad = []
    if not isinstance(case_id, str) or not _CASE_RE.fullmatch(case_id):
        bad.append("case_id")
    if not isinstance(subject_id, str) or not _SUBJECT_RE.fullmatch(subject_id):
        bad.append("subject_id")
    if bad:
        raise _fail("INVALID_INPUT", "input failed validation", fields=bad)


def _internal(tool: str, exc: Exception) -> ToolError:
    logger.error("%s failed: %s", tool, type(exc).__name__)      # type only, never the message
    return _fail("INTERNAL_ERROR", "the database request failed")


@mcp.tool()
def save_candidates(case_id: str, subject_id: str, items: list[dict[str, Any]]) -> dict[str, Any]:
    """Save a case's Candidate Items List. Idempotent: re-saving identical items inserts nothing.

    item_id must start with '<case_id>|'. Re-using an item_id with different content is an ITEM_CONFLICT error.
    raw_value and meta.entity_text hold raw PII: this is the working store, not the audit log.
    """
    try:
        _check_ids(case_id, subject_id)
        if not isinstance(items, list) or not 0 < len(items) <= MAX_ITEMS_PER_CALL:
            raise _fail("INVALID_INPUT", "items must be a list of 1 to 500", fields=["items"])
        try:
            parsed = _ITEMS.validate_python(items)
        except ValidationError as e:
            raise _invalid(e) from None
        ids = [i.item_id for i in parsed]
        if len(set(ids)) != len(ids) or any(not i.startswith(f"{case_id}|") for i in ids):
            raise _fail("INVALID_INPUT", "item_id must be unique and start with '<case_id>|'", fields=["items.item_id"])

        inserted = 0
        with db.tx() as cur:
            for it in parsed:
                cur.execute(
                    "INSERT INTO candidate_items (item_id, case_id, subject_id, source_type, source_ref, field_name, "
                    "raw_value, extracted_by, meta) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT (item_id) DO NOTHING RETURNING item_id",
                    (it.item_id, case_id, subject_id, it.source_type, it.source_ref, it.field_name, it.raw_value,
                     it.extracted_by, Jsonb(it.meta.model_dump(mode="json"))))
                inserted += 1 if cur.fetchone() else 0
            cur.execute("SELECT item_id, case_id, subject_id, source_ref, raw_value FROM candidate_items "
                        "WHERE item_id = ANY(%s)", (ids,))
            stored = {r["item_id"]: r for r in cur.fetchall()}
            for it in parsed:
                r = stored[it.item_id]
                if (r["case_id"], r["subject_id"], r["source_ref"], r["raw_value"]) != (
                        case_id, subject_id, it.source_ref, it.raw_value):
                    raise _fail("ITEM_CONFLICT", "an item_id already exists with different content")   # rolls back
        logger.info("save_candidates inserted=%d skipped=%d", inserted, len(parsed) - inserted)
        return {"case_id": case_id, "inserted": inserted, "skipped": len(parsed) - inserted, "total": len(parsed)}
    except ToolError:
        raise
    except Exception as exc:
        raise _internal("save_candidates", exc) from None


@mcp.tool()
def get_candidates(case_id: str, limit: int = DEFAULT_GET_LIMIT) -> dict[str, Any]:
    """Return a case's candidate items (max 500). If truncated=true the result is NOT complete: treat it as an error."""
    try:
        _check_ids(case_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= DEFAULT_GET_LIMIT:
            raise _fail("INVALID_INPUT", "limit must be 1 to 500", fields=["limit"])
        with db.tx() as cur:
            cur.execute("SELECT item_id, subject_id, source_type, source_ref, field_name, raw_value, extracted_by, meta "
                        "FROM candidate_items WHERE case_id = %s ORDER BY item_id LIMIT %s", (case_id, limit + 1))
            rows = cur.fetchall()
        truncated = len(rows) > limit
        rows = rows[:limit]
        logger.info("get_candidates rows=%d truncated=%s", len(rows), truncated)
        result: dict[str, Any] = {"case_id": case_id, "count": len(rows), "limit": limit, "truncated": truncated,
                                  "complete": not truncated, "items": rows}
        if truncated:
            result["warning"] = "INCOMPLETE: more items exist than the limit. Treat as an error, not a full list."
        return result
    except ToolError:
        raise
    except Exception as exc:
        raise _internal("get_candidates", exc) from None


@mcp.tool()
def save_finding(case_id: str, item_id: str, source_ref: str, disposition: str, original_value: str, rule_id: str,
                 rule_text: str, masked_value: str | None = None, judge_score: float | None = None, retries: int = 0,
                 status: str = "pending") -> dict[str, Any]:
    """Save or update the one finding for an item (a Judge retry updates it; history belongs in the audit log).

    Every finding must cite its source (source_ref must equal the candidate item's) and a rule_id.
    mask_and_disclose needs a masked_value that differs from the original; the other dispositions must not have one.
    A masked_value or rule_text containing a full SSN or card number is refused.
    """
    try:
        try:
            f = FindingIn.model_validate(dict(
                case_id=case_id, item_id=item_id, source_ref=source_ref, disposition=disposition,
                original_value=original_value, masked_value=masked_value, rule_id=rule_id, rule_text=rule_text,
                judge_score=judge_score, retries=retries, status=status))
        except ValidationError as e:
            raise _invalid(e) from None
        if find_leaks(f"{f.masked_value or ''}\n{f.rule_text}"):       # first: the most serious failure
            logger.warning("save_finding blocked: unmasked sensitive value in masked_value or rule_text")
            raise _fail("LEAK_BLOCKED", "masked_value or rule_text contains an unmasked SSN or card number")
        if f.disposition == "mask_and_disclose":
            if not f.masked_value or f.masked_value == f.original_value:
                raise _fail("INVALID_FINDING", "mask_and_disclose needs a masked_value different from the original")
        elif f.masked_value is not None:
            raise _fail("INVALID_FINDING", "only mask_and_disclose may carry a masked_value")
        with db.tx() as cur:
            cur.execute("SELECT source_ref FROM candidate_items WHERE item_id = %s AND case_id = %s",
                        (f.item_id, f.case_id))
            row = cur.fetchone()
            if row is None:
                raise _fail("ITEM_NOT_FOUND", "no such candidate item in this case")
            if row["source_ref"] != f.source_ref:
                raise _fail("CITATION_MISMATCH", "source_ref does not match the candidate item")
            cur.execute(
                "INSERT INTO dsar_findings (case_id, item_id, source_ref, disposition, original_value, masked_value, "
                "rule_id, rule_text, judge_score, retries, status) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (case_id, item_id) DO UPDATE SET source_ref = EXCLUDED.source_ref, "
                "disposition = EXCLUDED.disposition, original_value = EXCLUDED.original_value, "
                "masked_value = EXCLUDED.masked_value, rule_id = EXCLUDED.rule_id, rule_text = EXCLUDED.rule_text, "
                "judge_score = EXCLUDED.judge_score, retries = EXCLUDED.retries, status = EXCLUDED.status "
                "RETURNING finding_id",
                (f.case_id, f.item_id, f.source_ref, f.disposition, f.original_value, f.masked_value, f.rule_id,
                 f.rule_text, f.judge_score, f.retries, f.status))
            finding_id = cur.fetchone()["finding_id"]
        logger.info("save_finding disposition=%s retries=%d", f.disposition, f.retries)
        return {"finding_id": finding_id, "case_id": f.case_id, "item_id": f.item_id}
    except ToolError:
        raise
    except Exception as exc:
        raise _internal("save_finding", exc) from None


@mcp.tool()
def get_findings(case_id: str, limit: int = DEFAULT_GET_LIMIT) -> dict[str, Any]:
    """Return a case's findings (max 500). original_value is returned ONLY for 'disclose' findings: masked and
    withheld findings never send their original value out of the store. truncated=true means incomplete: an error."""
    try:
        _check_ids(case_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= DEFAULT_GET_LIMIT:
            raise _fail("INVALID_INPUT", "limit must be 1 to 500", fields=["limit"])
        with db.tx() as cur:
            cur.execute(
                "SELECT f.item_id, f.source_ref, c.field_name, c.meta->>'entity_type' AS entity_type, "
                "f.disposition, f.rule_id, f.masked_value, "
                "CASE WHEN f.disposition = 'disclose' THEN f.original_value END AS original_value, "
                "f.judge_score, f.status, f.retries FROM dsar_findings f "
                "JOIN candidate_items c ON c.item_id = f.item_id AND c.case_id = f.case_id "
                "WHERE f.case_id = %s ORDER BY f.item_id LIMIT %s", (case_id, limit + 1))
            rows = cur.fetchall()
        truncated = len(rows) > limit
        rows = rows[:limit]
        for row in rows:
            row["judge_score"] = None if row["judge_score"] is None else float(row["judge_score"])
        logger.info("get_findings rows=%d truncated=%s", len(rows), truncated)
        return {"case_id": case_id, "count": len(rows), "truncated": truncated, "complete": not truncated,
                "findings": rows}
    except ToolError:
        raise
    except Exception as exc:
        raise _internal("get_findings", exc) from None


@mcp.tool()
def record_signoff(case_id: str, decision: str, reviewer: str, acknowledged_attention: int = 0) -> dict[str, Any]:
    """Record the human decision for a case, once: sets every finding to approved or rejected and appends a
    human_signoff event to the audit trail, in one transaction. decision is 'approved' or 'rejected'."""
    try:
        _check_ids(case_id)
        if decision not in ("approved", "rejected"):
            raise _fail("INVALID_INPUT", "decision must be approved or rejected", fields=["decision"])
        if not isinstance(reviewer, str) or not re.fullmatch(r"[A-Za-z0-9_.\- ]{1,40}", reviewer):
            raise _fail("INVALID_INPUT", "reviewer must be 1 to 40 letters, digits, spaces or . _ -", fields=["reviewer"])
        if isinstance(acknowledged_attention, bool) or not isinstance(acknowledged_attention, int) \
                or not 0 <= acknowledged_attention <= 500:
            raise _fail("INVALID_INPUT", "acknowledged_attention must be 0 to 500", fields=["acknowledged_attention"])
        with db.tx() as cur:
            cur.execute("SELECT 1 FROM audit_trail WHERE case_id = %s AND event_type = 'human_signoff'", (case_id,))
            if cur.fetchone():
                raise _fail("ALREADY_SIGNED_OFF", "this case already has a human decision")
            cur.execute("UPDATE dsar_findings SET status = %s WHERE case_id = %s",
                        ("approved" if decision == "approved" else "rejected", case_id))
            count = cur.rowcount
            if count == 0:
                raise _fail("NO_FINDINGS", "the case has no findings to sign off")
            detail = {"decision": decision, "reviewer": reviewer, "finding_count": count,
                      "acknowledged_attention": acknowledged_attention}
            cur.execute("INSERT INTO audit_trail (case_id, event_type, actor, detail) VALUES (%s, 'human_signoff', "
                        "'reviewer', %s)", (case_id, Jsonb(detail)))
        logger.info("record_signoff decision=%s findings=%d", decision, count)
        return {"case_id": case_id, "decision": decision, "finding_count": count}
    except ToolError:
        raise
    except Exception as exc:
        raise _internal("record_signoff", exc) from None


@mcp.tool()
def get_signoff(case_id: str) -> dict[str, Any]:
    """The human decision recorded in the audit trail for a case. signed_off=false if there is none."""
    try:
        _check_ids(case_id)
        with db.tx() as cur:
            cur.execute("SELECT detail FROM audit_trail WHERE case_id = %s AND event_type = 'human_signoff' "
                        "ORDER BY audit_id DESC LIMIT 1", (case_id,))
            row = cur.fetchone()
        if row is None:
            return {"case_id": case_id, "signed_off": False}
        return {"case_id": case_id, "signed_off": True, "decision": row["detail"].get("decision"),
                "reviewer": row["detail"].get("reviewer")}
    except ToolError:
        raise
    except Exception as exc:
        raise _internal("get_signoff", exc) from None


@mcp.tool()
def append_audit_log(case_id: str, event_type: str, actor: str, detail: dict[str, Any] | None = None) -> dict[str, Any]:
    """Append one event to the immutable audit trail. Insert-only: there is no update or delete.

    event_type must be on the allowlist. detail is capped at 8 KB and is refused if it contains a full SSN or card
    number: log source_refs, rule IDs, counts or hashes, never raw values.
    """
    try:
        try:
            a = AuditIn.model_validate(dict(case_id=case_id, event_type=event_type, actor=actor, detail=detail or {}))
        except ValidationError as e:
            raise _invalid(e) from None
        try:
            text = json.dumps(a.detail, ensure_ascii=False, sort_keys=True)
        except (TypeError, ValueError):
            raise _fail("INVALID_INPUT", "detail must be JSON-serializable", fields=["detail"]) from None
        if len(text.encode("utf-8")) > MAX_AUDIT_DETAIL_BYTES:
            raise _fail("INVALID_INPUT", "detail exceeds 8 KB", fields=["detail"])
        kinds = find_leaks(text)
        if kinds:
            logger.warning("audit write blocked: detail contains unmasked %s", "+".join(kinds))
            raise _fail("LEAK_BLOCKED", "detail contains an unmasked SSN or card number; nothing was written",
                        kinds=kinds)
        with db.tx() as cur:
            cur.execute("INSERT INTO audit_trail (case_id, event_type, actor, detail) VALUES (%s, %s, %s, %s) "
                        "RETURNING audit_id", (a.case_id, a.event_type, a.actor, Jsonb(a.detail)))
            audit_id = cur.fetchone()["audit_id"]
        logger.info("audit appended event_type=%s", a.event_type)
        return {"audit_id": audit_id}
    except ToolError:
        raise
    except Exception as exc:
        raise _internal("append_audit_log", exc) from None


def main() -> None:
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    try:
        db.verify()                         # fail fast: must connect, and must be dsar_app
    except Exception as exc:
        logger.error("startup failed: %s", type(exc).__name__)
        sys.exit(1)
    logger.info("docstore ready: stdio transport, connected as %s", ROLE)
    mcp.run("stdio")


if __name__ == "__main__":
    main()
