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
| `data/notes/` | Longer mock correspondence files |
| `data/policies/` | Policy Markdown tagged with rule IDs (lookup references only) |
| `evals/golden.json` | Golden DSAR cases, expected dispositions, forbidden strings |
| `docs/` | Design PDF and `traps.md` |

## Database roles

| Role | Access |
| --- | --- |
| `dsar_admin` | Schema owner. Seeds the data. Used only for setup and tests. |
| `dsar_app` | Runtime role. No access to the source tables. Read and write `candidate_items` and `dsar_findings`; INSERT and SELECT only on `audit_trail`. |
| `dsar_ro` | The only role that reads the source tables, through the `dsar-db` MCP server and its SQL guard. |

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

## Retention

Each transaction carries `retention_required`, `retention_basis` and `retention_until`. For a Deletion request,
`retention_until` is authoritative: records with a date after the request date are retained and the answer cites
R-RET-01. Case T09 (customer C008) includes one expired record, so a blanket refusal fails.
