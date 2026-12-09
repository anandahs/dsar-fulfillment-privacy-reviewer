"""Reads one case's audit events as dsar_app (SELECT only). Details are leak-checked again before display."""
from __future__ import annotations

import json

from mcp_servers.docstore import db
from mcp_servers.docstore.leakcheck import find_leaks

WITHHELD = {"withheld": "detail failed the leak check"}


def read_audit_events(case_id: str) -> list[dict]:
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT recorded_at, event_type, actor, detail FROM audit_trail "
                    "WHERE case_id = %s ORDER BY audit_id", (case_id,))
        rows = cur.fetchall()
    return [{"time": when.strftime("%H:%M:%S"), "event": event, "actor": actor, "detail": _safe(detail)}
            for when, event, actor, detail in rows]


def _safe(detail: dict) -> str:
    text = json.dumps(detail, sort_keys=True)
    return json.dumps(WITHHELD) if find_leaks(text) else text
