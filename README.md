# dsar-fulfillment-privacy-reviewer
Multi-agent banking DSAR reviewer: discover, redact, judge, and package customer data with human approval. Synthetic data only.

## Setup

Requires Docker, [uv](https://docs.astral.sh/uv/) and Python 3.11+.

```bash
cp .env.example .env            # then edit the three passwords
docker compose up -d            # Postgres 16 on 127.0.0.1:5432 only
uv sync
uv run --env-file .env scripts/seed.py   # loads data, prints a content digest
uv run --env-file .env pytest            # DB tests skip if Postgres is down
```

Init scripts in `db/init` run once on an empty volume. To rebuild from scratch: `docker compose down -v && docker compose up -d`.

## Layout

| Path | Purpose |
| --- | --- |
| `db/init/` | Schema, triggers, and roles (run by Postgres on first start) |
| `scripts/seed_data.py` | All synthetic records and planted traps, as pure deterministic code |
| `scripts/seed.py` | Loads the data into Postgres, writes `data/notes/`, prints a digest |
| `scripts/build_golden.py` | Regenerates `evals/golden.json` from the seed data |
| `mcp_servers/dsar_db/` | The `dsar-db` MCP server, SQL guard and table catalog |
| `data/notes/` | Longer mock correspondence files |
| `data/policies/` | Policy Markdown tagged with rule IDs (lookup references only) |
| `evals/golden.json` | Golden DSAR cases, expected dispositions, forbidden strings |
| `docs/` | Design PDF and `traps.md` |

## Database roles

| Role | Access |
| --- | --- |
| `dsar_admin` | Schema owner. Seeds the data. Used only for setup and tests. |
| `dsar_app` | Runtime role. No access to the source tables. Read and write `candidate_items` and `dsar_findings`; INSERT and SELECT only on `audit_trail`. |
| `dsar_ro` | The only role that reads the source tables, through the `dsar-db` MCP server and its SQL guard. Row-level security limits it to one subject per transaction. |

## Audit log protection and its limits

`audit_trail` is append-only for the app: UPDATE, DELETE and TRUNCATE are revoked from `dsar_app`, and triggers
block UPDATE, DELETE and TRUNCATE for everyone else.

**`dsar_admin` can bypass these protections.** It is the Postgres superuser created by the container, so it can
disable or drop the triggers, change grants, or rewrite the table. The triggers stop mistakes and the app role;
they do not stop an administrator. Keep `dsar_admin` out of the agent runtime. This is acceptable for a
local POC but is not tamper-proof. A production design would add hash chaining or an external write-once store.

## Determinism

The seed uses no clock, random values or generated IDs. Running `seed.py` twice prints the same digest. Runtime
tables (`candidate_items`, `dsar_findings`, `audit_trail`) stamp `recorded_at` and `created_at` with `now()` in
the database. The seed never writes to them.

## dsar-db MCP server

Read-only stdio MCP server over the four source tables. Run it with
`uv run --env-file .env python -m mcp_servers.dsar_db.server`. It connects as `dsar_ro` only (the role name is a
constant, and the server exits if it cannot connect as that role).

| Tool | Purpose |
| --- | --- |
| `list_tables` | The four source tables and their scope column |
| `describe_schema(table?)` | Columns and types, for source tables only |
| `query_subject_records(subject_id, table, columns?, limit?)` | One subject's rows from one table, each with a `source_ref` for citations |

There is no raw-SQL tool. The server builds a parameterized `SELECT ... WHERE customer_id = %s` from an allowlist,
and the SQL guard (`sql_guard.py`, rule R-SEC-02) validates that statement before it runs. The guard is default-deny
on the parsed AST: exactly one plain SELECT, one allowlisted table, allowlisted unqualified columns, one `%s`
placeholder bound to the subject, no comments, joins, CTEs, subqueries, functions, `OR` or `UNION`. `%s` is
rewritten to a named placeholder before sqlglot parses it, and any other `%` form is rejected.

**`truncated=true` is an error for callers, not a complete result.** The server fetches `limit + 1` rows to detect
this. A truncated result also has `complete=false` and a `warning`. Callers must retry with a higher limit (max 500)
or fewer columns, and must never treat a truncated result as the full record set.

**`accounts.internal_flag` is deliberately readable.** The Redactor needs the raw flag to apply the fraud
investigation exemption (R-EXM-02). Withholding happens later in the pipeline, not in this server. The same holds
for `customers.ssn`, which is masked later by privacy-tools.

**Logging.** stdout carries only MCP protocol messages. Everything is logged to stderr, and logs never contain row
values or caller input. A rejection logs only the rule, a fixed code, the tool name, the input length and a 12-character
hash. Rejection errors carry a ready-made audit event (`guardrail_sql_rejected`) with the same fields, for
`docstore.append_audit_log` to persist in a later step. Nothing is written to the audit table yet.

**Row-level security and its limit.** `dsar_ro` also sees only the rows of the subject set for the current
transaction (`set_config('dsar.subject_id', ...)`), and sees nothing when no subject is set. This is defense in depth
behind the guard, not a replacement for it. **Its strength depends on the guard blocking `SET` and `set_config`:**
`dsar_ro` can set that variable itself, so anything that can run arbitrary SQL as `dsar_ro` can switch subjects.
`tests/test_db.py::test_rls_is_only_as_strong_as_the_guard` documents this. Existing databases need
`docker compose down -v && docker compose up -d` and a reseed to pick up the policies.

## Retention

Each transaction carries `retention_required`, `retention_basis` and `retention_until`. For a Deletion request,
`retention_until` is authoritative: records with a date after the request date are retained and the answer cites
R-RET-01. Case T09 (customer C008) includes one expired record, so a blanket refusal fails.
