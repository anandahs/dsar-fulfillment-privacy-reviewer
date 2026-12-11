# dsar-fulfillment-privacy-reviewer
Multi-agent banking DSAR reviewer: discover, redact, judge, and package customer data with human approval. Synthetic data only.

## Setup

Requires Docker, [uv](https://docs.astral.sh/uv/) and Python 3.11 or newer.

**1. Install uv** (once per computer)

- macOS or Linux: `curl -LsSf https://astral.sh/uv/install.sh | sh`, or `brew install uv`
- Windows (PowerShell): `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`
- Check it works: `uv --version`

**2. Set up the project**

```bash
cp .env.example .env            # then edit the three passwords and add your OpenAI key
docker compose up -d            # Postgres 16 on 127.0.0.1:5432 only
uv sync                         # creates .venv and installs the exact versions in uv.lock
uv run python scripts/download_models.py          # one time, about 150 MB, for policy search
uv run --env-file .env scripts/seed.py            # loads data, prints a content digest
uv run --env-file .env pytest                     # fast tests; DB tests skip if Postgres is down
uv run --env-file .env streamlit run app.py --server.address 127.0.0.1
```

Notes:
- You do not activate the virtual environment. Put `uv run` in front of every command, and add `--env-file .env` when the command needs the passwords or keys.
- `uv sync` can download a suitable Python 3.11+ by itself if you do not have one. `.venv` is not in git: each person runs `uv sync` once.
- If uv says the `.venv` points to an interpreter that does not exist (for example after copying the folder to another computer), delete `.venv` and run `uv sync` again.
- Full test suite, including the slow tests that start servers and models: `uv run --env-file .env pytest -m ""`
- Rebuild the database from scratch: `docker compose down -v && docker compose up -d`, then run the seed script again.

Init scripts in `db/init` run once on an empty volume. To rebuild from scratch: `docker compose down -v && docker compose up -d`.

## Docs

- [T01 case walkthrough](docs/T01_case_walkthrough.md): one request followed step by step, with every input and output. Read this first.
- [Pipeline walkthrough](docs/pipeline_walkthrough.html): an animated tour of the pipeline. GitHub shows HTML as source, so download the file (Raw, then Save as) and open it in your browser.
- [Where to work](docs/WHERE_TO_WORK.md): the lanes the squad can pick up.
- [Squad plan for the next 3 weeks](docs/SQUAD_PLAN_3_WEEKS.md): the lanes, the three new agents and the rules every task follows.

## Layout

| Path | Purpose |
| --- | --- |
| `app.py` | Streamlit UI: runs the graph with `graph.stream`, shows each step, human sign-off and release |
| `graph.py` | The LangGraph flow: `State`, five numbered nodes (intake, discover, redact, judge, package), `build_graph()` |
| `prompts.py` | Every model prompt and its version (text unchanged keeps the cache valid) |
| `guardrails.py` | Intake checks: SQL mutation and injection detectors, `IntakeRequest` |
| `checks.py` | Masking before model calls, and the "needs attention" rule |
| `tools.py` | MCP clients, model client with cost cap, tracing, audit and findings readers |
| `agents/` | `discoverer.py`, `redactor.py`, `judge.py` (review and retry loop), `packager.py`, `live.py` |
| `item_view.py` | Candidate items turned into a plain structure for the UI |
| `golden_dataset.py`, `evals.py` | Load a golden case; CLI that checks findings against it |
| `db/init/` | Schema, triggers, and roles (run by Postgres on first start) |
| `scripts/seed_data.py` | All synthetic records and planted traps, as pure deterministic code |
| `scripts/seed.py` | Loads the data into Postgres, writes `data/notes/`, prints a digest |
| `scripts/build_golden.py` | Regenerates `evals/golden.json` from the seed data |
| `mcp_servers/dsar_db/` | The `dsar-db` MCP server, SQL guard and table catalog |
| `mcp_servers/docstore/` | The `docstore` MCP server: candidates, findings, append-only audit log |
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

## docstore MCP server

Stdio MCP server for the per-case working store and the audit log. Run it with
`uv run --env-file .env python -m mcp_servers.docstore.server`. It connects as `dsar_app` only (a constant, checked at
startup; the server exits otherwise). `dsar_app` cannot read the source tables.

| Tool | Purpose |
| --- | --- |
| `save_candidates(case_id, subject_id, items)` | Save the Candidate Items List. Idempotent. `item_id` must start with `<case_id>\|`. Reusing an `item_id` with different content is an `ITEM_CONFLICT` error. |
| `get_candidates(case_id, limit?)` | Return a case's items (max 500). `truncated=true` is an error for callers, as with dsar-db. |
| `save_finding(...)` | One current finding per item (a Judge retry updates it). Must cite the item's own `source_ref` and a `rule_id`. `mask_and_disclose` needs a masked value. |
| `append_audit_log(case_id, event_type, actor, detail)` | Insert-only. `event_type` is an allowlist. There is no update or delete tool. |

**The working store holds raw PII, on purpose.** `candidate_items.raw_value` and **`candidate_items.meta.entity_text`
contain raw SSNs, card numbers, names and account numbers**, because the Redactor needs the originals to mask them,
and `dsar_findings.original_value` does too. The working store is not safe to share, export or log. The audit log is
the opposite: it must never contain these values.

**Audit log rules.** `append_audit_log` refuses (`LEAK_BLOCKED`, nothing written) any `detail` containing a full SSN or
a Luhn-valid card number, and caps `detail` at 8 KB, because an immutable log can never be cleaned afterwards. Log
`source_ref`, rule IDs, counts or hashes instead of values. `save_finding` applies the same check to `masked_value`,
so an "unmasked mask" is rejected. Logs and error bodies carry only fixed codes and field paths, never values or input.
`tests/test_docstore_server.py::test_no_ssn_or_card_reaches_audit_rows_stdout_or_stderr` checks the audit rows, the
protocol stream and stderr together.

**Guard events.** dsar-db returns a `guardrail_sql_rejected` audit event in its rejection error. It does not write
the audit log itself: the caller (the Discoverer's MCP client wrapper) forwards it to `append_audit_log`.

**Tests and the audit table.** `audit_trail` is immutable, so test rows stay. Every test uses a unique `TEST-<run>`
`case_id`. Candidates and findings from tests are removed through the admin connection.

## privacy-tools MCP server

Stdio server for deterministic privacy checks: `uv run python -m mcp_servers.privacy_tools.server`. It has no database,
no network and no model, and its logs name only the tool and fixed codes, never the input.

| Tool | Purpose |
| --- | --- |
| `detect_and_mask_pii(text)` | Masks SSNs as `XXX-XX-1234` (R-PII-01), cards as `XXXX XXXX XXXX 1111` (R-PCI-01) and account numbers to the last four (R-PII-02). Returns `masked_text` and one detection per number: kind, rule ID, position, masked form, `last4` and a short keyed `hash`. It never returns an original number, and it fails closed (`MASKING_FAILED`) if one would remain. |
| `check_exemption_flags(source_ref, field_name, text?, entity_types?)` | Hints, not decisions: a SAR or AML marker gives R-EXM-01, a non-empty `accounts.internal_flag` or a fraud-investigation marker gives R-EXM-02. It returns the rule ID and which signal fired, never the text. |
| `verify_citation(rule_id, quote?)` | Checks that the rule exists in `data/policies` and that an optional quote is verbatim text of that rule (whitespace ignored). |

Masking runs before any model sees a note. The patterns live in one place, `common/pii_patterns.py`: the docstore leak
check, the LLM placeholders, the LangSmith mask and this server all call `find_pii` and choose their kinds. The leak
check, LLM mask and LangSmith mask look for SSN and card only. This server also looks for account numbers.

**What counts as a number.** An SSN has separators (`987-65-4321`, spaces or dots), or is nine bare digits with `ssn` or
`social` within 20 characters before it. A card is a Luhn-valid 13 to 19 digit number. An account number is any
standalone 10 to 12 digit number. 13-digit timestamps and IDs, dates and `TXN-` IDs are untouched.
**Known false positive: a bare 10-digit phone number is masked as an account number.** Phone numbers written with
separators are not.

**Comparing accounts.** Each detection carries `last4` and a 12-character `hash` (HMAC-SHA256 of the digits). The same
number gives the same hash in any format, so the Redactor can compare a number in a note with the requester's own
accounts (own: disclose masked; another customer's: R-3P-02, redact) without seeing either. The hash is keyed with
`PRIVACY_HASH_KEY`, or a random key per server process if unset, because a short unkeyed hash of a 9 to 12 digit number
can be reversed by trying every number. Compare hashes within one server process, or set the key. Never log or store
hashes of SSNs outside the working store.

## policy MCP server (RAG over the policy rules)

Stdio server with one tool, `search_policy(query)`: `uv run python -m mcp_servers.policy.server`. It returns the 3 best
rules as `{rule_id, text, score}` (the score is the rerank score) and nothing else. The design follows
`returns_agent_with_evals/retrieval.py` and everything runs on this machine, with no OpenAI call.

1. **Index** (on the first search, in memory): each `## R-XXX-NN:` section in `data/policies` is stored in Qdrant twice,
   as a meaning vector (`BAAI/bge-small-en-v1.5`) and a word vector (`Qdrant/bm25`), with `rule_id` and text as payload.
2. **Search:** meaning search (10) + word search (10) -> merged with RRF (k=60) in one Qdrant call -> reranked by
   `Xenova/ms-marco-MiniLM-L-6-v2` -> best 3.

Qdrant runs in memory, so there is nothing to start and the index always matches the policy files. The three models
(about 150 MB) download once with `uv run python scripts/download_models.py` into `.cache/fastembed`; after that
everything works offline. The first search in a process takes a few seconds while the models load.

**Queries must be masked descriptions.** A query containing an SSN, card or account number is rejected with
`PII_IN_QUERY` before anything runs, because queries are saved in the audit trail and a Judge retry may send rewritten
queries to a model. The server never logs a query. `MODELS_UNAVAILABLE` means the models could not load.

`uv run python scripts/show_rank_change.py` prints, for each trap query in `evals/policy_queries.json`, where the
expected rule ranks after the merge and after the rerank. `tests/test_policy_search.py` checks the expected rule is in the
top 3 for every trap and for the look-alike rules (RET-02 vs RET-03, 3P-03, PCI-02, EXM-03 and others).

## Discoverer

`agents/discoverer.py`, run with `uv run --env-file .env python scripts/discover.py --case T01 --case-id <unique id>`.
It validates the intake request, reads the subject's rows through the dsar-db MCP server and the subject's note files
from `data/notes`, extracts entities from notes, and saves a Candidate Items List through docstore.

- **Items are field-level.** Review fields (`customers.ssn`, `accounts.account_number`, `accounts.internal_flag` when
  set, `transactions.memo`, `support_notes.body`, each note file) get their own item. Every other column of a row goes
  into one row-level item (`field_name="*"`, `row` in the `item_id`). Entities found in notes are items with
  `meta.entity_type` and `meta.entity_text`.
- **The model never sees an SSN or card number.** Before the extraction call, SSNs and Luhn-valid cards in a note are
  replaced by `[SSN_n]` and `[CARD_n]`. Those two entity types are found by regex (`extracted_by="regex"`). The model
  (`OPENAI_MODEL_EXTRACT`, default `gpt-4o-mini`, structured JSON, Pydantic-validated) extracts the rest. Its answer is
  rejected unless every entity text is a verbatim substring of the **original** note, is not a placeholder and is not an
  SSN or card. One retry with fixed feedback, then the case fails closed.
- **Guardrails.** SQL-mutation text in the request (T06) rejects the case before any data access. Injection patterns in
  free text or notes (T05) are flagged and logged. Both go to the audit trail as pattern IDs and a hash, never the text.
  Guard events from dsar-db are forwarded to `append_audit_log`. **If the audit write fails, the case fails.**
- **Failure is closed.** A `truncated=true` result, an extraction that stays invalid, a count mismatch after saving, or
  an audit failure fails the case, with a fixed code in `case_failed`.
- **The working store holds raw PII.** `candidate_items.raw_value` and `meta.entity_text` contain raw SSNs, cards,
  names and account numbers (see "docstore MCP server"). Only the audit log is kept free of them.
- A response cache in `.cache/` (gitignored) is keyed by the model and the **masked** note text, so it holds no SSN or
  card either, but it does hold extracted names. Delete it when you are done.

`tests/test_discoverer.py` runs the Discoverer against the real servers with a mocked model, smoke set first.
`test_no_ssn_or_card_reaches_audit_rows_stdout_or_stderr` checks audit rows, stdout, stderr, server stderr and logging.

## Tracing

LangSmith tracing covers the agents only, never the MCP servers. It is **off by default** and turns on only when
`LANGSMITH_TRACING=true` **and** `LANGSMITH_API_KEY` are set in `.env`. One trace per case, one span per agent step,
and the OpenAI client is wrapped so model calls appear as child spans. The `case_started` audit event stores the
`trace_id`, which links the compliance record to the trace.

Controls, strongest first:

1. **Allowlist.** Agent spans take and return only IDs and counts (`tools.py: SAFE_KEYS`). Any other key, or a
   value that is not a short safe scalar, is sent as `<omitted>`.
2. **Pre-masked model input.** Notes reach the model, and so the LLM spans, with SSNs and cards already replaced.
3. **Masking client.** The LangSmith client runs `checks.mask` as `hide_inputs` and `hide_outputs`, redacting
   SSNs and Luhn-valid cards in everything it would send. If that client cannot be built, tracing stays off.

What tracing does **not** protect: LLM spans keep the masked note text, so they can contain **names, account numbers,
SAR wording and other free text**. LangSmith is an external service, and **retention there is not controlled by this
project**. Use synthetic data only. Postgres `audit_trail` remains the compliance record. Tracing feeds nothing into it,
and a LangSmith outage does not change a case result (tested).

`tests/test_tracing.py` uses a recording fake in place of LangSmith and checks that no SSN or card appears in any
payload, even when the model reply echoes an SSN, that non-LLM spans carry only allowlisted keys, that tracing off
sends no request, and that results match with tracing on and off.

## UI

`app.py` is a one-file Streamlit page: pick a case (T01, T03, T05, T06, T08, T10), press Run, and see the candidate
items grouped by source record and that case's audit events. Run it locally with
`uv run --env-file .env streamlit run app.py --server.address 127.0.0.1`.

- **Same code path.** It calls `agents/live.py: run_golden_case`, which calls the same `run_discovery` as the tests and
  `scripts/discover.py`. It uses the real OpenAI model, so `OPENAI_API_KEY` must be set. T06 is rejected before any
  model call. Tracing stays off unless `LANGSMITH_TRACING=true`.
- **Grouped view** (`item_view.py`). A summary line (items per table, sensitive count, flagged records), then
  one expander each for Customer, Accounts, Support notes, Note files and Transactions (collapsed by default). Fields use
  plain names (`(other columns)`, `note text`). Note entities such as `aml_marker` are bullets under their note, by type
  only. `sensitivity:internal` is an orange label and `injection_suspected` a red one. Sensitive means `customers.ssn`,
  `accounts.account_number`, `accounts.internal_flag`, and entities of type ssn, card_number, aml_marker, fraud_marker or
  other_customer_reference. Names and memos are not counted as sensitive.
- **Bypass cache.** The "Bypass cache for this run" checkbox (off by default) forces a live model call for that run.
- **No raw values on screen.** The grouped view holds no values at all. Audit events are read as `dsar_app` (SELECT only,
  scoped to the case id), and any detail that fails the leak check is replaced by a "withheld" marker.
- **Every click is a new case.** Case ids look like `T01-ui-<timestamp>`. Audit rows are immutable, so each run adds
  rows that stay. Errors are shown as a code or an exception type name, never the exception text.
- Results live in `st.session_state`, so reruns of the page do not run the case again.
- **Try these.** The sidebar has one button per case (T01, T03, T05, T06, T08, T10) that picks the case and runs it at
  once, plus the "Judge on" and "Bypass cache for this run" controls and a caption with the models and the Judge pass mark.
- **Workflow steps.** An expander lists the seven steps of the run (intake, discover, redact, judge, policy check, human
  sign-off, release) as ran, stopped or not run, with counts and codes only (`graph.py: build_steps`).

## Redactor and Judge

`evals.py --case T01 [--no-judge] [--no-cache]` runs the Discoverer, the Redactor and the Judge on a golden case
with the real servers and OpenAI models, prints the findings (no raw values) and checks them against `evals/golden.json`.
Code: `agents/redactor.py`, `agents/judge.py` (review and retry loop), `tools.py` (model client, cost cap).

- **Redactor.** One finding per candidate item. Most decisions are plain rules: the baseline rules in the golden file
  (SSN R-PII-01, account number R-PII-02, everything else R-GEN-01), entity types (SSN, card, AML and fraud markers),
  the exemption hints from privacy-tools, and "this is the data subject's own name". Only an entity that rules cannot
  settle (someone else's name, a reference to another customer) goes to the model. The model may only choose a rule that
  `search_policy` returned with a rerank score above 0, and `verify_citation` must confirm it. If nothing relevant comes
  back, the entity is redacted under R-3P-01. A note's own finding is derived by code from its entities.
- **Notes flagged `injection_suspected` are never sent to any model** (Redactor or Judge). Their entities get the safe
  default and the note itself is disclosed under R-SEC-01 unless masking or an exemption applies.
- **Names in notes are not masked before model calls.** SSNs, cards and account numbers are masked first, but a person's
  name is sent as written when the model is asked about it or when the Judge reviews a note. Synthetic data only.
- **Judge.** One call per case scores every non-trivial finding from 0 to 1 against the rule it cites (plain
  `disclose` under R-GEN-01 is not judged). **Pass mark: `JUDGE_PASS_MARK = 0.8`** in `agents/judge.py`. A finding at or above
  it is saved as `passed`; below it stays `pending` with its score recorded. Judge on or off:
  `run_review_case(..., use_judge=False)` or `--no-judge`.
- **Judge retry (max 2).** For a finding the *model* decided and the Judge scored below the pass mark, the Judge also returns
  a reason code (`wrong_rule`, `wrong_disposition`, `rule_not_relevant`, `unclear`) and a rewritten search query (generic, no
  note text, under 200 characters). The Redactor searches the policy again with it (the policy server rejects a query with
  PII, `PII_IN_QUERY`, and then the retry stops and that query is not logged) and chooses again; the Judge scores again.
  Each retry is a `judge_retry` audit event with the old and new query, reason code, old and new rule and score, and
  outcome (`retried`, `no_new_query`, `pii_in_query`). Findings decided by plain rules are not retried: asking again gives the
  same answer. If a rewritten query finds no relevant rule, the entity is redacted under R-3P-01 and not judged again.
  A finding still below the pass mark after two retries stays `pending` and needs the reviewer's attention.
- **Models and cost.** Redactor: `OPENAI_MODEL_EXTRACT` (default `gpt-4o-mini`). Judge: `OPENAI_MODEL_JUDGE` (default
  `gpt-5.4`, reasoning effort low). Cost is computed from the token counts the API returns, using the price table in
  `tools.py`. `REVIEW_COST_CAP_USD` (default 0.10) is a per-run cap: a call is refused before it is made if its
  worst case would pass the cap. The price table is an estimate, not a bill.
- **Retrieval visibility** (`agents/redactor.py`). For note-level items the rules decided (entities in notes and the
  notes themselves), the Redactor also runs `search_policy` with a fixed query built only from the entity type and the
  disposition ("mask a social security number"), never from note text. One `retrieval` audit event per distinct query holds
  the top 3 rules and whether each rule it chose is among them. The app shows these in an expander. A mismatch is
  information only: it changes no status or score and is not added to "Check these first". No model call is added; the
  extra cost is about 0.03 s per search. Plain disclosures under R-GEN-01 are left out (nothing to confirm).
- **Cache.** Redactor and Judge answers are cached like the Discoverer's, keyed by model, prompt version and the masked
  input. "Bypass cache" skips the read and the write. Tracing is not wired into these two calls.
- **Audit.** `retrieval` (the fixed query and the returned rule ids) and `redaction` (counts, cost) events. No values.

## Sign-off and release (Packager)

In `app.py`, Run now does Discoverer, Redactor and Judge ("Judge on" checkbox). The page shows a findings table (item,
disposition, rule, judge score, decided by rule/model, status, needs attention), a "Human sign-off" block and a Release block.
Code: `agents/packager.py`; docstore tools `get_findings`, `record_signoff`, `get_signoff`.

- **What needs attention.** A finding that is still `pending` (Judge score below `JUDGE_PASS_MARK`, or the Judge was off, or
  the note was flagged and never judged) and is not a plain `disclose` under R-GEN-01. They are listed first with a warning.
  They do **not** block release by themselves, but Approve stays disabled until the reviewer ticks "I have looked at the N
  finding(s)". The Packager enforces the same rule, and the number acknowledged is written into the sign-off event.
  Reject needs only a reviewer name.
- **Sign-off.** `record_signoff` sets every finding to `approved` or `rejected` and appends a `human_signoff` audit event
  (decision, reviewer, counts) in one transaction. A case can be signed off once. There is no "edit redaction" yet.
- **Release is blocked** unless the audit trail holds a `human_signoff` event with decision `approved` and every finding is
  `approved`. A rejected case, a case with no sign-off, or a finding changed after approval raises `ReleaseBlocked`.
- **Package.** Disclosed values as they are, masked values for masked items, withheld items left out with no mention
  (R-EXM-01, R-EXM-02). A withheld note is withheld whole, including its other columns (channel, flags). A last leak check
  refuses any package that contains a full SSN or card number. `package_released` is written to the audit trail.
- The package preview shows the customer's own disclosed data (synthetic here); the candidate-items view still shows no values.
  `get_findings` returns an original value only for `disclose` findings.

## Retention

Each transaction carries `retention_required`, `retention_basis` and `retention_until`. For a Deletion request,
`retention_until` is authoritative: records with a date after the request date are retained and the answer cites
R-RET-01. Case T09 (customer C008) includes one expired record, so a blanket refusal fails.
