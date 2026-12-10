"""Reads one case's findings as dsar_app (SELECT only) for display. It never returns original values."""
from __future__ import annotations

from mcp_servers.docstore import db
from mcp_servers.docstore.leakcheck import find_leaks

QUERY = ("SELECT f.source_ref, c.field_name, c.meta->>'entity_type', f.disposition, f.rule_id, f.masked_value, "
         "f.judge_score, f.status, f.retries, f.item_id FROM dsar_findings f "
         "JOIN candidate_items c ON c.item_id = f.item_id AND c.case_id = f.case_id "
         "WHERE f.case_id = %s ORDER BY f.item_id")


def read_findings(case_id: str) -> list[dict]:
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute(QUERY, (case_id,))
        rows = cur.fetchall()
    return [to_row(*row) for row in rows]


def to_row(source_ref, field_name, entity, disposition, rule_id, masked, score, status, retries, item_id) -> dict:
    # a masked note body can still hold names, so only short masked fields are shown; the leak check runs again
    show = masked if masked and field_name != "body" and not find_leaks(masked) else ""
    return {"source": source_ref, "field": field_name, "entity": entity or "", "disposition": disposition,
            "rule": rule_id, "masked value": show, "judge score": None if score is None else float(score), "status": status, "retries": retries,
            "item_id": item_id}
