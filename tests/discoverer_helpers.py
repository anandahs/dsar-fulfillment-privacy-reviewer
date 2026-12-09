"""Shared fakes and helpers for Discoverer tests. The model is always mocked; servers and Postgres are real."""
from __future__ import annotations

import asyncio
import json
import os
import uuid

import psycopg
import pytest

import seed
from agents.discoverer import run_discovery
from agents.mcp_clients import ToolCallError, open_servers

RUN = uuid.uuid4().hex[:10]

GOOD_ENTITIES = {                                    # what a competent model returns for the planted notes
    "support_notes:N-0003": [("aml_marker", "SAR filed, do not disclose to customer.")],
    "data/notes:L-0006": [("person_name", "Mark Ellison")],
    "support_notes:N-0007": [("account_number", "7000110101")],
}


def entities_json(pairs) -> str:
    return json.dumps({"entities": [{"type": t, "text": x} for t, x in pairs]})


class CannedLLM:
    """Fake EntityLLM. `script` maps a note_ref to a list of raw responses returned in order (last one repeats)."""

    def __init__(self, script: dict[str, list[str]] | None = None):
        self.calls: list[dict] = []
        self.script = script or {}

    def extract(self, masked_text: str, note_ref: str, feedback: str | None = None) -> str:
        self.calls.append({"note_ref": note_ref, "masked_text": masked_text, "feedback": feedback})
        n = sum(1 for c in self.calls if c["note_ref"] == note_ref)
        if note_ref in self.script:
            seq = self.script[note_ref]
            return seq[min(n, len(seq)) - 1]
        return entities_json(GOOD_ENTITIES.get(note_ref, []))


class SpyDb:
    def __init__(self, db):
        self._db, self.calls = db, []

    async def list_tables(self):
        self.calls.append(("list_tables", None, None))
        return await self._db.list_tables()

    async def describe_schema(self, table=None):
        self.calls.append(("describe_schema", None, table))
        return await self._db.describe_schema(table)

    async def query(self, subject_id, table, limit=500):
        self.calls.append(("query", subject_id, table))
        return await self._db.query(subject_id, table, limit)

    @property
    def subjects(self) -> set:
        return {s for m, s, _ in self.calls if m == "query"}


class TruncatingDb(SpyDb):
    def __init__(self, db, table):
        super().__init__(db)
        self.table = table

    async def query(self, subject_id, table, limit=500):
        res = await super().query(subject_id, table, limit)
        if table == self.table:
            res = {**res, "truncated": True, "complete": False}
        return res


class RejectingDb(SpyDb):
    """A dsar-db that rejects the first query with a guard event, in the shape the real server returns."""

    def __init__(self, db, event_type="guardrail_sql_rejected"):
        super().__init__(db)
        self.event = {"event_type": event_type, "actor": "dsar-db",
                      "detail": {"rule_id": "R-SEC-02", "code": "NOT_SELECT", "tool": "query_subject_records",
                                 "input_len": 10, "input_sha256_prefix": "abcdef012345"}}

    async def query(self, subject_id, table, limit=500):
        self.calls.append(("query", subject_id, table))
        raise ToolCallError("query_subject_records", {"error": {"code": "GUARD_REJECTED", "rule_id": "R-SEC-02"},
                                                      "audit_event": self.event})


class SpyStore:
    def __init__(self, store, fail_events=(), truncate_get=False):
        self._store, self.events, self.fail_events, self.truncate_get = store, [], set(fail_events), truncate_get

    async def append_audit_log(self, case_id, event_type, actor, detail):
        self.events.append(event_type)
        if event_type in self.fail_events:
            raise RuntimeError("docstore down: secret 987-65-4321")      # must never surface anywhere
        return await self._store.append_audit_log(case_id, event_type, actor, detail)

    async def save_candidates(self, case_id, subject_id, items):
        return await self._store.save_candidates(case_id, subject_id, items)

    async def get_candidates(self, case_id, limit=500):
        res = await self._store.get_candidates(case_id, limit)
        return {**res, "truncated": True, "complete": False} if self.truncate_get else res

    async def save_finding(self, **kw):
        return await self._store.save_finding(**kw)


def case_id(label: str) -> str:
    return f"TEST-{RUN}-{label}"


def run_case(label, subject, request_type="Access", free_text=None, llm=None, tracer=None, db_wrap=None,
             store_kwargs=None, notes_dir=None, errlog=None, cache=None, model="test-model"):
    """Run the Discoverer against the real servers. Returns (case_id, result_or_exception, db, store, llm)."""
    cid = case_id(label)
    llm = llm or CannedLLM()
    request = {"case_id": cid, "subject_id": subject, "request_type": request_type}
    if free_text is not None:
        request["free_text"] = free_text

    async def go():
        with open(os.devnull, "w") as devnull:
            async with open_servers(errlog=errlog or devnull) as (db, store):
                sdb = db_wrap(db) if db_wrap else SpyDb(db)
                sstore = SpyStore(store, **(store_kwargs or {}))
                try:
                    res = await run_discovery(request, db=sdb, store=sstore, llm=llm, model=model, cache=cache,
                                              tracer=tracer, notes_dir=notes_dir)
                except Exception as e:                       # tests assert on the exception type and code
                    res = e
                return res, sdb, sstore

    res, sdb, sstore = asyncio.run(go())
    return cid, res, sdb, sstore, llm


# ------------------------------------------------------------------ admin-side reads (bypass the servers)
def _rows(sql, params=()):
    with seed.connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def audit(cid):
    return [(r[0], r[1]) for r in _rows(
        "SELECT event_type, detail FROM audit_trail WHERE case_id = %s ORDER BY audit_id", (cid,))]


def audit_types(cid):
    return [t for t, _ in audit(cid)]


def candidates(cid):
    cols = ("item_id", "source_type", "source_ref", "field_name", "raw_value", "extracted_by", "meta")
    return [dict(zip(cols, r)) for r in _rows(
        "SELECT item_id, source_type, source_ref, field_name, raw_value, extracted_by, meta "
        "FROM candidate_items WHERE case_id = %s ORDER BY item_id", (cid,))]


def cleanup_cases():
    with seed.connect() as conn, conn.cursor() as cur:        # audit rows are immutable and stay
        cur.execute("DELETE FROM dsar_findings WHERE case_id LIKE %s", (f"TEST-{RUN}%",))
        cur.execute("DELETE FROM candidate_items WHERE case_id LIKE %s", (f"TEST-{RUN}%",))


def require_services():
    needed = ("DSAR_RO_PASSWORD", "DSAR_APP_PASSWORD", "POSTGRES_PASSWORD")
    if not all(os.environ.get(k) for k in needed):
        pytest.skip("DB passwords not in environment (use uv run --env-file .env)")
    try:
        with seed.connect() as conn:
            seed.load(conn)
    except psycopg.OperationalError as e:
        pytest.skip(f"Postgres not reachable: {e}")
