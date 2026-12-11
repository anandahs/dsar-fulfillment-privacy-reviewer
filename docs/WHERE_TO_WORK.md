# Where to work

Synthetic data only. No secrets in this file: real keys and passwords live in `.env`, which is never committed.

## The flow in 5 lines

1. **Intake**: a request comes in; SQL-mutation and injection checks reject bad ones.
2. **Discover**: find the customer's records and notes, mark sensitive items, flag injection in notes.
3. **Redact**: rules decide most findings; a model decides only the ambiguous ones, choosing from policy search results.
4. **Judge**: a stronger model scores each decision; a low score sends it back to Redact (max 2 retries).
5. **Package**: findings are saved and the graph stops at `awaiting_approval`. A human signs off in the app, and only then can the package be released.

## What each file does

| File | What it does |
| --- | --- |
| `app.py` | Streamlit UI. Runs the graph with `graph.stream`, shows each step, findings, sign-off and release. |
| `graph.py` | The LangGraph flow: `State`, five numbered nodes, `build_graph()`, and the step summary shown in the UI. |
| `prompts.py` | Every model prompt and its version. Change the text and the version, or the cache goes stale. |
| `guardrails.py` | Intake checks: SQL mutation and injection detectors, `IntakeRequest`. |
| `checks.py` | Masking before model calls, `needs_attention` rule. |
| `tools.py` | MCP clients, model client with cost cap, tracing, audit and findings readers. |
| `item_view.py` | Candidate items turned into a plain structure for the UI. No raw values. |
| `golden_dataset.py` | Loads one golden case from `evals/golden.json`. |
| `evals.py` | CLI: run a golden case and compare the findings to the expected ones. |
| `agents/discoverer.py` | Intake, discovery, entity extraction from notes (with cache). |
| `agents/redactor.py` | Rule decisions, model decisions, policy-search visibility check. |
| `agents/judge.py` | Judge scoring, the retry steps, and the one-case review that saves findings. |
| `agents/packager.py` | Sign-off and the release package (blocked without sign-off). |
| `agents/live.py` | Helpers that start the real servers and models. Tests patch this. |
| `mcp_servers/{dsar_db,docstore,privacy_tools,policy}/server.py` | The four stdio MCP servers. |
| `data/` | Mock notes and policy Markdown. `evals/golden.json` holds the golden cases. |
| `tests/` | Tests. `tests/conftest.py` marks the slow ones. |

## Lanes for the next 3 weeks

1. **UI and case queue**: a list of open cases, status per case, reopen a past case, better findings view.
2. **Long-term memory from analyst corrections**: store what a reviewer changes or rejects, feed it back to Redact as examples. Needs a new table and a rule for what is safe to store (no raw values).
3. **Evals with and without memory**: extend `evals.py` and the golden set; run the same cases with memory off and on, compare misses and cost.
4. **More rules and traps**: add policy Markdown under `data/policies/`, plant new traps in `scripts/seed_data.py`, regenerate the golden file with `scripts/build_golden.py`.
5. **LangSmith tracing for Redactor and Judge**: only IDs and counts in spans (see the allowlist in `tools.py`). Off by default; turn on only with explicit approval.

## Test commands

```bash
uv run --env-file .env pytest                # quick check: fast tests only, about 2 seconds
uv run --env-file .env pytest -m ""          # full run: also the slow tests (servers, Postgres, models), about 5 minutes
```

Start Postgres first for the full run: `docker compose up -d`.
