As of 2026-12-11, commit ee93805. Synthetic data only.

# DSAR reviewer: what the squad can build in the next 3 weeks


## Where we are today

The proof of concept (the "DSAR Fulfillment & Privacy Reviewer", an idea from Namratha) works end to end for the demo cases. A customer asks the bank for all their data; the system finds it, hides what must be hidden, has a second model check the work, and a person signs before anything is released.

**Built and working**

- A LangGraph flow with five steps: intake, discover, redact, judge, package. It stops at "awaiting approval".
- Three agents: the Discoverer (finds data and reads notes), the Redactor (decides disclose, mask or withhold) and the Judge (scores each decision, retries up to 2 times).
- Four small local tools (MCP servers): dsar-db, docstore, policy search (19 rules) and privacy-tools.
- A Streamlit app with six "Try these" buttons, a findings table, an audit trail and a human approval step.
- 10 planted traps (T01 to T10) with a golden answer file, and about 600 tests.
- Code, prompts and tests in separate, small files in the style of Sumit sir's projects.

**Not built yet**

- The evals that measure quality (with and without the Judge).
- Memory: short term (across the steps of a case) and long term (learning from reviewer corrections).
- A2A (agents calling other agents as separate services).
- A customer-facing chat front door and a proper case queue.
- LangSmith tracing for the Redactor and the Judge (today only part of the flow is traced, to be checked).

**How to describe it honestly:** it is a fixed workflow with a few AI steps (reading notes, choosing between rules when unclear, scoring and rewriting a search), plus agent patterns around it (tools through MCP, a Judge loop, a human in the loop). It is not a free-roaming agent, and that is on purpose for a bank.

## The 3-week plan

The goal after the demo is a full-fledged version: a person submits a request, it lands in a queue, the agents work on it, a reviewer corrects it, and the system learns from corrections. Each task below says what it is and how we know it is done.

| Week | Task | What it means | Done when |
| --- | --- | --- | --- |
| 1 | Short-term memory | Use a LangGraph checkpointer with `thread_id` = case id, so a case can pause at human approval and resume later, instead of the sign-off living outside the graph | A case can be stopped after "awaiting approval", the app restarted, and the case resumed from the same point |
| 1 | Submit form and case queue | A simple form creates a request; a list shows each case, its state and its "Check these first" findings | Three requests can be submitted and opened from the list in any order |
| 1 | Live diagram | Draw the flow from `graph.stream` updates instead of a fixed picture | The diagram highlights the real node as the case runs |
| 2 | Long-term memory | Save reviewer corrections: the masked item description, entity type, correct rule and disposition, reviewer name. The Redactor reads similar past corrections as hints | A correction made on one case changes the hint shown on a similar item in a later case |
| 2 | Safety rule for memory | Memory can never override the safety floors: an SSN, card or account number is never disclosed, and an exemption flag forces withhold | A test where memory says "disclose an SSN" still produces a masked SSN |
| 2 | Evals with and without memory | Measure the same cases with memory off and on | A table of results for both runs, written by the people who wrote the checks |
| 3 | A2A | Make one part its own service that another agent calls over A2A. Option A: the Judge as a separate agent (the checker is independent of the maker). Option B: a retention or legal agent for T09 (deletion versus retention) | Redactor calls the other agent over A2A and the audit trail records the call |
| 3 | Customer chat front door | A chat (Streamlit `st.chat_input`) that collects a request and reports its status. It never shows data, and its text goes through the same intake guardrails | A chat message creates a case; a hostile message is refused like T06 |
| Always | Evals | Write the checks listed in the next section | Each check runs in the test suite and in the app |
| Always | LangSmith | Trace the Redactor and the Judge, with masking, and confirm no raw value appears | One traced case shows both agents with no SSN visible |
| Always | More traps | Add T11 and above: a seed row, a golden entry and a line in `docs/traps.md` | The new trap fails before the fix and passes after |

**Gap to state out loud:** the chat front door cannot verify who the person is. Identity verification is outside this proof of concept and must be named as a gap, not hidden.

**Known speed issue:** the graph is about 4 seconds slower than before on cached runs because every step opens the tool servers again. Opening them once per run is a good first task after the demo.

## Lanes: who can take what

Seven lanes, so that people can work in parallel without editing the same files. Fill in the owner column when the squad agrees.

| Lane | What to build | Where to work | Start with | Owner |
| --- | --- | --- | --- | --- |
| 1. Evals | Checks that measure the system: `judge_retries_bounded` (retries never above 2) first, then `release_blocked_without_signoff`, `no_over_redaction` on T10 (the clean control), and a comparison of Judge off versus Judge on | `checks.py`, `evals.py`, `golden_dataset.py` | `judge_retries_bounded`, the simplest one |  |
| 2. Judge tests | Give the Judge a deliberately wrong decision and expect a score below 0.8; give it a correct one and expect a pass | `agents/judge.py`, `tests/` | Read `describe()` and `ask_judge()` |  |
| 3. More traps | New cases T11 and above: a seed row, a `golden.json` entry and a line in `docs/traps.md` | `scripts/seed_data.py`, `evals/golden.json`, `docs/traps.md` | Copy how T02 was added |  |
| 4. UI and case queue | Submit form, case list, and the Judge score and reason code next to each flagged finding | `app.py`, `item_view.py` | Make the form create a case |  |
| 5. LangSmith | Wrap the Redactor and the Judge with `agent_span` and `wrap_openai`, run one traced case and check that no raw value leaks | `tools.py`, `agents/` | Check what is already wrapped |  |
| 6. Memory | Short term (checkpointer) and long term (reviewer corrections) | `graph.py`, a new `memory` module | Checkpointer with `thread_id` = case id |  |
| 7. A2A and chat front door | One agent called over A2A; a chat that collects a request and reports status only | new files, `guardrails.py` for the chat text | Draw the message flow on paper first |  |

### Study order for everyone

1. Run the app and click T01, T03 and T05. Open **Audit events** and the **Findings** table after each.
2. Read the case walkthrough doc ("T01 under the microscope") from top to bottom.
3. Read `graph.py` (about 290 lines): five nodes and one loop.
4. Read `prompts.py` (36 lines): everything the models are told.
5. Read `agents/judge.py`, starting with `judge_with_retries()` and the T03 numbers: score 0.06 with reason `wrong_rule`, a retry, then a pass.

### Rule for lane 1

The evals are written by people, not generated by Claude Code, so the people who own the system understand what it measures. Claude Code can help review them.

## Three new agents: customer chat, deletion and retention

These three agents extend the system from "find and release data" to the full customer journey, including deletion requests. They are proposals for weeks 2 and 3. Each one has a narrow job and a list of things it must never do.

| Agent | Job | Tools it may use | Must never |
| --- | --- | --- | --- |
| **Customer chat agent** | The front door. Takes a customer's message, starts a request, and reports the status of an existing one | `create_request`, `get_status` only. No access to customer data | Show any data; promise an outcome or a date; act as if a request exists before the system has created one |
| **Deletion agent** | Handles Deletion requests: lists the customer's records, asks the retention agent about each, and prepares a deletion plan | The Discoverer's read tools, and the retention agent | Delete anything itself; skip the human sign-off; delete a record the retention agent said to keep |
| **Retention agent** | Answers for one record: delete, keep, or legal hold, with the rule and the dates | Retention fields (`retention_required`, basis, `retention_until`, legal hold), the fixed "today" date, the policy search | Delete anything; guess a date that is missing; overrule a legal hold |

### Customer chat agent: the rule that matters most

**It never promises anything unless a review has actually been started.** Concretely:

1. **Before a case exists**, it may only say what it *can* do: "I can start a request for you. I need to know whether you want a copy of your data or a deletion." It may not say "we will send you your data" or "we will delete everything".
2. **A request exists only when the system returns a case id.** After that, and only then, it may say: "Your request R-123 has been created and is now under review." The case id and the status come from the system, not from the model's own words.
3. **Status answers are read from the case record.** For example: "received", "under review", "waiting for a reviewer", "approved". It never guesses a status.
4. **No promises about time or result**, even after the case exists. No "within 30 days", no "you will receive everything", no "we will delete it all". It may say "a reviewer will decide".
5. **It declines everything else**, politely and briefly, and points to the right channel: fraud, loans, card disputes, legal advice, questions about someone else's account, anything about how to get around the checks.
6. **It refuses hostile messages** the same way T06 does: the chat text passes through the same intake checks (SQL commands, orders aimed at the AI). A refused message creates no case and gets no promise.
7. **It never confirms or denies what is in a customer's file**, not even "you have a note". A withheld item must stay invisible here as everywhere.
8. **Identity is a known gap.** It cannot verify who is typing. It must say so in its own words to the squad, and the demo must say so out loud.

**How to build it safely:** use fixed reply templates for every sentence that could be read as a promise, and let the model only choose which template to use and fill in the case id. A test should try messages such as "promise me you will delete everything" and "will I get it in a week?" and check that no promise comes back.

### Deletion agent and retention agent: how they work together

1. The customer chat agent creates a Deletion case and hands it on (this can be the A2A call).
2. The deletion agent uses the same discovery step to list every record about the customer.
3. For each record, it asks the retention agent: delete, keep, or legal hold?
4. The retention agent answers from the record's own retention dates and the bank's rule, for example "kept six years from transaction date", compared with the fixed "today".
5. The deletion agent assembles a **plan** (delete these, keep these and why) and the Judge scores each answer.
6. A human reviewer signs. Only then can a deletion be carried out, and in the proof of concept it is recorded as "would delete" rather than removing rows.
7. The customer chat agent can then report the status of the case, with no details and no promises beyond "a reviewer decided".

**Example (T09):** one old transaction is past its retention date and can be deleted. Newer ones still have to be kept, so a request to "delete everything" is answered partly, with a reason for each kept record.

**New work these agents need:** retention rules in `data/policies/` (so the policy search can cite them), a Deletion path in the graph, and traps that test "must keep" against "can delete". Add the first of these to the squad's lane 3 (more traps) and the agents themselves to lane 7.

## Rules every task follows

These keep the project safe and the demo repeatable.

1. **Synthetic data only.** Never put real customer data in the database, in notes, or in a test. LangSmith keeps the masked note text it receives (names and wording), so a real note would be stored there.
2. **Keys stay in `.env`.** `.env` is never committed or pasted. Do not commit `CLAUDE.md` or `REVIEW.md` either.
3. **No raw SSN, card or account number outside the Redactor's code and the docstore.** Not in logs, not in the audit trail, not in traces, not in a model prompt. The Judge sees masked text only.
4. **Memory never overrides the safety floors.** An SSN, card or account number is never disclosed, and an exemption flag forces withhold, whatever memory says.
5. **Change a prompt only together with its version** in `prompts.py`. The version is part of the saved-answer cache key, so a changed prompt with the same version would silently reuse old answers.
6. **Tests before you push.** Run the fast tests while you work (plain `pytest`). Run the full suite (`pytest -m ""`) before you ask for a review.
7. **Do not use** `git reset --hard`, `git clean`, a force push, or a rebase on a shared branch. Undo with `git revert`.
8. **Live model calls cost money.** Use the saved answers while you work. Use "Bypass cache" only for a deliberate live run, and tell the team lead.
9. **One lane, one set of files**, as in the table above, so that two people do not edit the same file. If you must touch another lane's file, say so first.
10. **Do not change the demo path** (cases T06, T01, T03, approve and release) without telling the lead, because the saved answers are tuned to it.

## Ideas beyond week 3, and open questions

**More ideas, in no fixed order**

- Open the tool servers once per run to remove the 4-second slowdown.
- Let the Judge look at the Redactor's missed items, not only its decisions (today it does not catch something the Redactor never found).
- Add a second reviewer role, so that high-risk cases need two signatures.
- Add Deletion requests as a full flow, not only an Access flow.

**Open questions for the squad to decide together**

- Which A2A option first: the Judge as its own agent, or the retention agent?
- Should the chat front door verify identity in some simple way, or stay a stated gap for this project?
- Which model should the Judge use if cost matters more than accuracy: a smaller one, or the same gpt-5.4?
- How many traps are enough to trust the evals: 10, 20, more?
- Who reviews the pull requests for each lane?
