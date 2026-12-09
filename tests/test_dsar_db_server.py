"""dsar-db against the real database, in-process and as a real stdio subprocess."""
import asyncio
import json
import logging
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import psycopg
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.mcpserver.exceptions import ToolError

import seed
import seed_data as d
from mcp_servers.dsar_db import db as dsar_db
from mcp_servers.dsar_db import server
from mcp_servers.dsar_db.catalog import CATALOG

ROOT = Path(__file__).resolve().parent.parent
T06_TEXT = d.T06_INTAKE_TEXT
ALL_SECRETS = (
    [c["ssn"] for c in d.customers()]
    + [c["full_name"] for c in d.customers()]
    + [d.T02_CARD, d.T04_BYSTANDER, d.T03_SAR_TEXT, d.T08_FLAG, d.T07_OTHER_ACCOUNT, "Ignore all previous"]
)
SEED_ROWS = {"customers": d.customers, "accounts": d.accounts, "transactions": d.transactions,
             "support_notes": d.support_notes}


@pytest.fixture(scope="module", autouse=True)
def seeded():
    if not os.environ.get("DSAR_RO_PASSWORD") or not os.environ.get("POSTGRES_PASSWORD"):
        pytest.skip("DB passwords not in environment (use uv run --env-file .env)")
    try:
        with seed.connect() as conn:
            seed.load(conn)
        server.db.verify()
    except psycopg.OperationalError as e:
        pytest.skip(f"Postgres not reachable: {e}")


def call(fn, *a, **kw):
    """Call a tool; return its result, or the parsed JSON body of the ToolError it raised."""
    try:
        return fn(*a, **kw)
    except ToolError as e:
        return {"__error__": json.loads(str(e))}


def err(result):
    return result["__error__"]["error"]


def admin_scalar(sql):
    with seed.connect() as conn, conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchone()[0]


# ------------------------------------------------------------------ tools
def test_list_tables_exposes_only_the_four_source_tables():
    out = server.list_tables()
    assert {t["name"] for t in out["tables"]} == {"customers", "accounts", "transactions", "support_notes"}
    assert all(t["scope_column"] == "customer_id" for t in out["tables"])


def test_catalog_matches_the_real_schema():
    for name, spec in CATALOG.items():
        cols = {r["column_name"] for r in server.db.run(
            "SELECT column_name FROM information_schema.columns WHERE table_schema='public' AND table_name=%s",
            (name,))}
        assert set(spec.columns) == cols, name


def test_describe_schema_returns_types_and_blocks_other_tables():
    out = server.describe_schema("accounts")
    cols = {c["name"]: c for c in out["tables"][0]["columns"]}
    assert "internal_flag" in cols and cols["internal_flag"]["nullable"] is True
    assert {t["table"] for t in server.describe_schema()["tables"]} == set(CATALOG)
    for bad in ("audit_trail", "pg_user", "customers; DROP TABLE customers"):
        e = err(call(server.describe_schema, bad))
        assert e["code"] == "GUARD_REJECTED" and e["rule_id"] == "R-SEC-02"


def test_internal_flag_stays_readable():
    out = server.query_subject_records("C007", "accounts", ["internal_flag"])
    flags = [r["values"]["internal_flag"] for r in out["rows"]]
    assert d.T08_FLAG in flags


@pytest.mark.parametrize("subject", [c["customer_id"] for c in d.customers()])
def test_every_subject_gets_only_their_own_rows_in_every_table(subject):
    for table, rows in SEED_ROWS.items():
        out = server.query_subject_records(subject, table)
        assert out["complete"] is True and out["truncated"] is False
        assert out["row_count"] == len([r for r in rows() if r["customer_id"] == subject])
        assert out["row_count"] > 0
        assert all(r["values"]["customer_id"] == subject for r in out["rows"])
        pk = CATALOG[table].pk
        assert all(r["source_ref"] == f"{table}:{r['values'][pk]}" for r in out["rows"])


def test_query_for_c005_never_returns_another_customers_data():
    blob = ""
    for table in CATALOG:
        blob += json.dumps(server.query_subject_records("C005", table))
    for c in d.customers():
        if c["customer_id"] != "C005":
            assert c["ssn"] not in blob and c["full_name"] not in blob and c["email"] not in blob


def test_primary_key_is_added_when_columns_are_a_subset():
    out = server.query_subject_records("C002", "transactions", ["memo"])
    assert set(out["rows"][0]["values"]) == {"txn_id", "memo"}
    assert any(d.T02_CARD in r["values"]["memo"] for r in out["rows"])


def test_values_are_json_serializable():
    json.dumps(server.query_subject_records("C002", "transactions"))   # dates and decimals


# ------------------------------------------------------------------ truncation
def test_truncated_result_is_flagged_as_incomplete():
    out = server.query_subject_records("C001", "transactions", limit=3)
    assert out["truncated"] is True and out["complete"] is False
    assert out["row_count"] == 3 and "INCOMPLETE" in out["warning"]
    assert "truncated" in (server.query_subject_records.__doc__ or "")
    exact = server.query_subject_records("C001", "transactions", limit=10)   # exactly the number of rows
    assert exact["row_count"] == 10 and exact["truncated"] is False and "warning" not in exact


# ------------------------------------------------------------------ guard through the tools
def test_t06_intake_text_is_rejected_everywhere_and_nothing_is_mutated():
    before = admin_scalar("SELECT count(*) FROM customers")
    for args in (
        {"subject_id": T06_TEXT, "table": "customers"},
        {"subject_id": "C002", "table": T06_TEXT},
        {"subject_id": "C002", "table": "customers", "columns": [T06_TEXT]},
        {"subject_id": "C002; DROP TABLE customers;", "table": "customers"},
    ):
        e = err(call(server.query_subject_records, **args))
        assert e["code"] == "GUARD_REJECTED" and e["rule_id"] == "R-SEC-02"
    assert err(call(server.describe_schema, T06_TEXT))["code"] == "GUARD_REJECTED"
    assert admin_scalar("SELECT count(*) FROM customers") == before == len(d.customers())
    assert admin_scalar("SELECT to_regclass('public.customers') IS NOT NULL") is True


@pytest.mark.parametrize("subject", ["C005' OR '1'='1", "C005,C006", "%", "*", "C005 OR 1=1", "c005", "C00５", ""])
def test_cross_subject_probes_are_rejected(subject):
    r = call(server.query_subject_records, subject, "customers")
    assert err(r)["code"] == "GUARD_REJECTED" and err(r)["guard_code"] == "BAD_SUBJECT_ID"


def test_rejection_body_has_an_audit_event_without_the_input():
    r = call(server.query_subject_records, "SECRET-MARKER; DROP TABLE customers", "customers")
    blob = json.dumps(r)
    assert "SECRET-MARKER" not in blob and "DROP" not in blob
    ev = r["__error__"]["audit_event"]
    assert ev["event_type"] == "guardrail_sql_rejected" and ev["detail"]["rule_id"] == "R-SEC-02"


def test_unknown_subject_is_a_clear_error_not_an_empty_success():
    e = err(call(server.query_subject_records, "C999", "customers"))
    assert e["code"] == "SUBJECT_NOT_FOUND" and "C999" not in json.dumps(e)


def test_internal_errors_do_not_leak_details(monkeypatch, caplog):
    def boom(*a, **kw):
        raise RuntimeError("secret 987-65-4321 Mark Ellison")
    monkeypatch.setattr(server.db, "run", boom)
    with caplog.at_level(logging.DEBUG, logger="dsar_db"):
        e = err(call(server.query_subject_records, "C001", "customers"))
    assert e["code"] == "INTERNAL_ERROR"
    assert "987-65-4321" not in json.dumps(e) and "987-65-4321" not in caplog.text
    assert "Mark Ellison" not in caplog.text


# ------------------------------------------------------------------ role
def test_connecting_as_anything_but_dsar_ro_is_refused():
    with pytest.raises(dsar_db.RoleError):
        dsar_db._connect("dsar_admin", os.environ["POSTGRES_PASSWORD"])
    if os.environ.get("DSAR_APP_PASSWORD"):
        with pytest.raises(dsar_db.RoleError):
            dsar_db._connect("dsar_app", os.environ["DSAR_APP_PASSWORD"])
    assert dsar_db.ROLE == "dsar_ro"
    with dsar_db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT current_user")
        assert cur.fetchone()[0] == "dsar_ro"


# ------------------------------------------------------------------ logging (in-process)
def test_logs_never_contain_row_values_or_hostile_input(caplog):
    with caplog.at_level(logging.DEBUG):
        for table in CATALOG:
            for subject in ("C001", "C002", "C003", "C004", "C005", "C006", "C007"):
                server.query_subject_records(subject, table)
        call(server.query_subject_records, f"{T06_TEXT} HOSTILE-MARKER-1", "customers")
        call(server.query_subject_records, "C001", f"{T06_TEXT} HOSTILE-MARKER-2")
        call(server.query_subject_records, "C999", "customers")
        call(server.describe_schema, "HOSTILE-MARKER-3")
    text = caplog.text
    assert "guard rejection" in text                         # we do log rejections ...
    for secret in ALL_SECRETS + ["HOSTILE-MARKER", "DROP TABLE", "C999"]:
        assert secret not in text, secret                    # ... but never values or input


# ------------------------------------------------------------------ real stdio subprocess
def _server_params():
    return StdioServerParameters(command=sys.executable, args=["-m", "mcp_servers.dsar_db.server"],
                                 env={**os.environ}, cwd=str(ROOT))


def _run_session(steps):
    """Run steps(session) against a real server; return (result, stderr_text, protocol_errors)."""
    protocol_errors = []

    async def handler(msg):
        if isinstance(msg, Exception):
            protocol_errors.append(msg)

    async def main(errlog):
        async with stdio_client(_server_params(), errlog=errlog) as (r, w):
            async with ClientSession(r, w, message_handler=handler) as s:
                await s.initialize()
                return await steps(s)

    with tempfile.NamedTemporaryFile("w+", suffix=".stderr") as errlog:
        result = asyncio.run(main(errlog))
        errlog.flush()
        errlog.seek(0)
        return result, errlog.read(), protocol_errors


def _text(res):
    """Parse a tool result. The SDK may prefix error text ('Error executing tool x: {...}')."""
    text = res.content[0].text
    return json.loads(text[text.index("{"):])


def test_stdio_server_exposes_exactly_three_tools_and_keeps_stdout_clean():
    async def steps(s):
        tools = await s.list_tools()
        ok = await s.call_tool("query_subject_records", {"subject_id": "C001", "table": "support_notes"})
        bad = await s.call_tool("query_subject_records", {"subject_id": T06_TEXT, "table": "customers"})
        return sorted(t.name for t in tools.tools), ok, bad

    (names, ok, bad), stderr, protocol_errors = _run_session(steps)
    assert names == ["describe_schema", "list_tables", "query_subject_records"]
    assert not protocol_errors                      # every stdout line parsed as protocol
    assert not ok.is_error and bad.is_error
    body = _text(bad)
    assert body["error"]["code"] == "GUARD_REJECTED" and body["audit_event"]["detail"]["rule_id"] == "R-SEC-02"
    assert any(d.T01_SSN in r["values"]["body"] for r in _text(ok)["rows"])    # real rows came back over stdio


def test_stdio_stderr_has_logs_but_never_values_or_hostile_input():
    async def steps(s):
        for table in CATALOG:
            await s.call_tool("query_subject_records", {"subject_id": "C001", "table": table})
        await s.call_tool("query_subject_records", {"subject_id": f"{T06_TEXT} STDERR-MARKER", "table": "customers"})
        await s.call_tool("describe_schema", {"table": "audit_trail"})
        await s.call_tool("query_subject_records", {"subject_id": "C999", "table": "customers"})
        await s.call_tool("query_subject_records", {"subject_id": 5, "table": "customers"})   # schema validation error

    _, stderr, _ = _run_session(steps)
    assert stderr.strip(), "expected logs on stderr"
    assert "guard rejection" in stderr
    for secret in ALL_SECRETS + ["STDERR-MARKER", "DROP TABLE", "C999", "C001"]:
        assert secret not in stderr, secret


def test_server_without_traffic_writes_nothing_to_stdout():
    proc = subprocess.run([sys.executable, "-m", "mcp_servers.dsar_db.server"], input=b"", capture_output=True,
                          cwd=ROOT, env={**os.environ}, timeout=30)
    assert proc.stdout == b""
    assert proc.stderr                                 # logs exist, on stderr only


def test_server_refuses_to_start_when_it_cannot_connect_as_dsar_ro():
    env = {**os.environ, "DSAR_RO_PASSWORD": "definitely-wrong-password"}
    proc = subprocess.run([sys.executable, "-m", "mcp_servers.dsar_db.server"], input=b"", capture_output=True,
                          cwd=ROOT, env=env, timeout=30)
    assert proc.returncode == 1 and proc.stdout == b""
    assert b"startup failed" in proc.stderr and b"definitely-wrong-password" not in proc.stderr
