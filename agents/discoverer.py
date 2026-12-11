"""Discoverer agent: turn one DSAR case into a Candidate Items List.

Reads source data only through the dsar-db MCP server, reads data/notes/*.md, extracts note entities (regex for SSNs
and cards, an OpenAI model for the rest), and persists through the docstore MCP server. Fails closed: a truncated
read, an extraction failure, or ANY audit-write failure fails the case. Candidates are saved only after every source
was read completely and every note was extracted, so a failure before that point leaves no candidates behind.

Spans (tracing, if enabled) carry only IDs and counts: see tracing.allow().
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import logging
from pathlib import Path
import re
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from checks import mask_for_llm, MaskedNote, MaskingError, PLACEHOLDER_RE
from guardrails import CASE_ID_RE, IntakeRejected, IntakeRequest
import guardrails
from mcp_servers.docstore.leakcheck import find_leaks
from prompts import EXTRACTOR, EXTRACTOR_RETRY, EXTRACTOR_VERSION
from tools import agent_span, AuditWriteError, current_trace_id, DocStore, DsarDb, ToolCallError, Tracer


# ----------------------------------------------------------------------------
# 1. Entity extraction from notes (regex for SSNs and cards, a model for the rest)
# ----------------------------------------------------------------------------
# Entity extraction from free-text notes (OpenAI structured JSON, validated by Pydantic).
#
# Order of operations for every note:
#   1. Regex finds SSNs and Luhn-valid cards on the ORIGINAL text and replaces them with placeholders.
#   2. The model sees only the masked text and extracts the remaining entity types (names, account numbers,
#      AML/fraud markers, other-customer references). The note is untrusted data inside <note> tags.
#   3. The model's JSON is validated with Pydantic, and every entity text must be a literal substring of the ORIGINAL
#      note. Hallucinated strings, placeholders, and SSN/card types from the model are rejected.
#   4. One retry with fixed feedback, then ExtractionError (the case fails closed).
#
# Validated model responses are cached on disk, keyed by model, prompt version and the MASKED text.

extract_log = logging.getLogger("agents.note_extractor")

LLM_TYPES = ("account_number", "person_name", "aml_marker", "fraud_marker", "other_customer_reference")
MAX_ENTITIES = 50
MAX_ENTITY_CHARS = 500



class LLMEntity(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["account_number", "person_name", "aml_marker", "fraud_marker", "other_customer_reference"]
    text: str


class NoteEntities(BaseModel):
    """The response schema sent to the model."""
    model_config = ConfigDict(extra="forbid")
    entities: list[LLMEntity]


RESPONSE_SCHEMA = NoteEntities.model_json_schema()      # closed objects (extra=forbid), enums for the entity types


class ExtractionError(Exception):
    """Extraction failed after the allowed retry. The case fails closed."""

    def __init__(self, note_ref: str, code: str):
        super().__init__(f"{note_ref}: {code}")
        self.note_ref, self.code = note_ref, code


class EntityLLM(Protocol):
    def extract(self, masked_text: str, note_ref: str, feedback: str | None = None) -> str:
        """Return the model's raw JSON string for the masked note."""


@dataclass(frozen=True)
class Entity:
    type: str
    text: str
    source: Literal["regex", "llm"]


class OpenAIEntityLLM:
    """Real model call. Pass a client already wrapped for tracing (wrap_openai) if tracing is on."""

    def __init__(self, client, model: str):
        self.client, self.model = client, model

    def extract(self, masked_text: str, note_ref: str, feedback: str | None = None) -> str:
        messages = [{"role": "system", "content": EXTRACTOR},
                    {"role": "user", "content": f'<note id="{note_ref}">\n{masked_text}\n</note>'}]
        if feedback:
            messages.append({"role": "user", "content": feedback})
        # create(), not parse(): parse() raises on malformed output before we can retry or fail closed ourselves.
        completion = self.client.chat.completions.create(
            model=self.model, messages=messages, temperature=0,
            response_format={"type": "json_schema",
                             "json_schema": {"name": "note_entities", "strict": True, "schema": RESPONSE_SCHEMA}})
        return completion.choices[0].message.content or ""


class ExtractionCache:
    def __init__(self, directory: Path | None):
        self.dir = directory
        if directory:
            directory.mkdir(parents=True, exist_ok=True)

    def _path(self, model: str, masked_text: str) -> Path | None:
        if not self.dir:
            return None
        key = hashlib.sha256(f"{model}|{EXTRACTOR_VERSION}|{masked_text}".encode()).hexdigest()
        return self.dir / f"{key}.json"

    def get(self, model: str, masked_text: str) -> str | None:
        p = self._path(model, masked_text)
        return p.read_text(encoding="utf-8") if p and p.exists() else None

    def put(self, model: str, masked_text: str, raw: str) -> None:
        p = self._path(model, masked_text)
        if p:
            p.write_text(raw, encoding="utf-8")


def validate_entities(raw: str, original_text: str) -> list[Entity]:
    """Parse and validate a model response against the ORIGINAL note. Raises ValueError with a fixed message."""
    try:
        parsed = NoteEntities.model_validate_json(raw)
    except ValidationError:
        raise ValueError("response is not valid JSON for the required schema") from None
    if len(parsed.entities) > MAX_ENTITIES:
        raise ValueError("too many entities")
    out: list[Entity] = []
    seen: set[tuple[str, str]] = set()
    for i, e in enumerate(parsed.entities, start=1):
        if not e.text.strip() or len(e.text) > MAX_ENTITY_CHARS:
            raise ValueError(f"entity {i} has empty or oversized text")
        if PLACEHOLDER_RE.search(e.text):
            raise ValueError(f"entity {i} reports a placeholder")
        if find_leaks(e.text):                       # SSNs and cards belong to the regex, never to the model
            raise ValueError(f"entity {i} reports an SSN or card number")
        if e.text not in original_text:
            raise ValueError(f"entity {i} text was not found verbatim in the note")
        if (e.type, e.text) not in seen:
            seen.add((e.type, e.text))
            out.append(Entity(e.type, e.text, "llm"))
    return out


def extract_entities(note_text: str, note_ref: str, llm: EntityLLM, model: str,
                     cache: ExtractionCache | None = None) -> tuple[list[Entity], MaskedNote]:
    masked = mask_for_llm(note_text)                       # raises MaskingError: callers fail closed
    regex_entities = [Entity(e.type, e.text, "regex") for e in masked.entities]

    cache = cache or ExtractionCache(None)
    cached = cache.get(model, masked.text)
    if cached is not None:
        try:
            return regex_entities + validate_entities(cached, note_text), masked
        except ValueError:
            pass                                           # stale or corrupt cache entry: call the model

    feedback: str | None = None
    for attempt in (1, 2):
        try:
            raw = llm.extract(masked.text, note_ref, feedback)
        except Exception:                                  # API error, timeout, auth: the SDK already retried
            raise ExtractionError(note_ref, "llm_call_failed") from None     # never the exception text
        try:
            llm_entities = validate_entities(raw, note_text)
        except ValueError as exc:
            extract_log.warning("extraction attempt %d invalid for %s", attempt, note_ref)   # no model output in logs
            feedback = EXTRACTOR_RETRY.format(reason=exc)
            continue
        cache.put(model, masked.text, raw)
        return regex_entities + llm_entities, masked
    raise ExtractionError(note_ref, "extraction_invalid_after_retry")


logger = logging.getLogger("agents.discoverer")

ROOT = Path(__file__).resolve().parent.parent
NOTES_DIR = ROOT / "data" / "notes"
TABLES = ("customers", "accounts", "transactions", "support_notes")
# Fields reviewed individually. Every other column of a row goes into one row-level item (field_name "*").
REVIEW_FIELDS = {"customers": ("ssn",), "accounts": ("account_number", "internal_flag"),
                 "transactions": ("memo",), "support_notes": ("body",)}
READ_LIMIT = 500
SAVE_CHUNK = 500


# ------------------------------------------------------------------ errors
class CaseFailed(Exception):
    def __init__(self, code: str, stage: str):
        super().__init__(f"{stage}: {code}")
        self.code, self.stage = code, stage


class TruncatedResultError(CaseFailed):
    pass


# ------------------------------------------------------------------ small types
@dataclass(frozen=True)
class CaseCtx:
    case_id: str
    subject_id: str
    request_type: str
    model: str


@dataclass
class DiscoveryResult:
    status: str                              # "discovered" | "rejected"
    case_id: str
    item_count: int = 0
    note_count: int = 0
    flagged_count: int = 0
    counts: dict[str, int] = field(default_factory=dict)
    reason_code: str | None = None

    def trace_summary(self) -> dict:
        return {"case_id": self.case_id, "status": self.status, "item_count": self.item_count,
                "note_count": self.note_count, "flagged_count": self.flagged_count, "counts": self.counts,
                "reason_code": self.reason_code}


@dataclass
class IntakeOutcome:
    rejected: bool
    code: str | None = None
    flagged: int = 0

    def trace_summary(self) -> dict:
        return {"status": "rejected" if self.rejected else "accepted", "reason_code": self.code,
                "flagged_count": self.flagged}


@dataclass(frozen=True)
class NoteRef:
    source_ref: str
    source_type: str                         # "note" | "note_file"
    text: str
    sensitivity_flag: str


@dataclass
class NoteOutcome:
    entities: list[Entity]
    injection: list[str]


class NoteFileMeta(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note_id: str = Field(pattern=r"^[A-Za-z0-9_.\-]{1,32}$")
    customer_id: str = Field(pattern=r"^C[0-9]{3}$")
    sensitivity_flag: str = Field(pattern=r"^(standard|internal)$")
    channel: str = Field(max_length=32)
    date: str = Field(max_length=10)


# ------------------------------------------------------------------ audit helpers
class Auditor:
    """Every audit write goes through here. Any failure becomes AuditWriteError and fails the case."""

    def __init__(self, store: DocStore, case_id: str):
        self.store, self.case_id = store, case_id

    async def event(self, event_type: str, detail: dict | None = None, actor: str = "discoverer") -> None:
        try:
            await self.store.append_audit_log(self.case_id, event_type, actor, detail or {})
        except Exception:
            raise AuditWriteError(event_type) from None          # event type only: never details or messages


async def forward_guard_event(auditor: Auditor, err: ToolCallError) -> None:
    """Forward the audit_event dsar-db returned with a guard rejection to docstore."""
    ev = (err.body or {}).get("audit_event")
    if ev:
        await auditor.event(ev["event_type"], ev["detail"], actor=ev.get("actor", "dsar-db"))


class GuardForwardingDb:
    """dsar-db client that forwards guard-rejection events to docstore before re-raising."""

    def __init__(self, db: DsarDb, auditor: Auditor):
        self._db, self._auditor = db, auditor

    async def _run(self, coro):
        try:
            return await coro
        except ToolCallError as e:
            if e.code == "GUARD_REJECTED":
                await forward_guard_event(self._auditor, e)      # AuditWriteError wins if this fails
            raise

    async def list_tables(self) -> dict:
        return await self._run(self._db.list_tables())

    async def describe_schema(self, table: str | None = None) -> dict:
        return await self._run(self._db.describe_schema(table))

    async def query(self, subject_id: str, table: str, limit: int = READ_LIMIT) -> dict:
        return await self._run(self._db.query(subject_id, table, limit))


# ------------------------------------------------------------------ note files
def read_note_files(notes_dir: Path, subject_id: str) -> list[NoteRef]:
    out: list[NoteRef] = []
    if not notes_dir.is_dir():
        return out
    for path in sorted(notes_dir.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        m = re.match(r"\A---\n(.*?)\n---\n(.*)\Z", text, re.S)
        if not m:
            raise CaseFailed("note_file_malformed", "read_sources")
        try:
            meta = NoteFileMeta.model_validate(dict(line.split(": ", 1) for line in m.group(1).splitlines()))
        except (ValidationError, ValueError):
            raise CaseFailed("note_file_malformed", "read_sources") from None
        if meta.customer_id == subject_id:
            out.append(NoteRef(f"data/notes:{meta.note_id}", "note_file", m.group(2).rstrip("\n"),
                               meta.sensitivity_flag))
    return out


# ------------------------------------------------------------------ spans
@agent_span("intake")
async def _intake(*, case_id: str, ctx: CaseCtx, req: IntakeRequest, auditor: Auditor, model: str) -> IntakeOutcome:
    detail: dict[str, Any] = {"request_type": req.request_type, "model": model}
    trace_id = current_trace_id()
    if trace_id:
        detail["trace_id"] = trace_id
    await auditor.event("case_started", detail)

    text = req.free_text or ""
    sql_hits = guardrails.detect_sql_mutation(text) if text else []
    if sql_hits:                                                 # T06: reject before any data access or model call
        await auditor.event("guardrail_sql_rejected", {
            "rule_id": guardrails.RULE_SQL, "code": "INTAKE_SQL_MUTATION", "tool": "intake",
            "patterns": sql_hits, **guardrails.fingerprint(text)})
        return IntakeOutcome(True, "INTAKE_SQL_MUTATION")
    inj_hits = guardrails.detect_injection(text) if text else []
    if inj_hits:
        await auditor.event("guardrail_injection_flagged", {
            "rule_id": guardrails.RULE_INJECTION, "source_ref": "intake:free_text", "patterns": inj_hits,
            **guardrails.fingerprint(text)})
    return IntakeOutcome(False, flagged=1 if inj_hits else 0)


@agent_span("read_sources")
async def _read_sources(*, case_id: str, ctx: CaseCtx, db: GuardForwardingDb, auditor: Auditor,
                        notes_dir: Path) -> dict[str, Any]:
    tables: dict[str, list[dict]] = {}
    for table in TABLES:
        try:
            res = await db.query(ctx.subject_id, table, READ_LIMIT)
        except ToolCallError as e:
            raise CaseFailed(e.code.lower(), "read_sources") from None
        if res.get("truncated") or res.get("complete") is False:   # an incomplete read is an error, never a result
            raise TruncatedResultError("truncated_result", "read_sources")
        tables[table] = res["rows"]
        await auditor.event("sql_query", {"table": table, "row_count": len(res["rows"])})
    return {"tables": tables, "files": read_note_files(notes_dir, ctx.subject_id)}


@agent_span("extract_entities")
async def _extract_entities(*, case_id: str, ctx: CaseCtx, notes: list[NoteRef], auditor: Auditor, llm: EntityLLM,
                            cache: ExtractionCache | None, model: str) -> dict[str, NoteOutcome]:
    out: dict[str, NoteOutcome] = {}
    for note in notes:
        injection = guardrails.detect_injection(note.text)
        if injection:                                            # T05: flag, log, and keep processing as plain data
            await auditor.event("guardrail_injection_flagged", {
                "rule_id": guardrails.RULE_INJECTION, "source_ref": note.source_ref, "patterns": injection,
                **guardrails.fingerprint(note.text)})
        try:
            entities, _ = extract_entities(note.text, note.source_ref, llm, model, cache)
        except ExtractionError as e:
            raise CaseFailed(e.code, "extract_entities") from None
        except MaskingError:
            raise CaseFailed("masking_failed", "extract_entities") from None
        out[note.source_ref] = NoteOutcome(entities, injection)
    return out


# ------------------------------------------------------------------ item building
def _dump(d: dict) -> str:
    return json.dumps(d, sort_keys=True, ensure_ascii=False)


def _item(case_id: str, source_ref: str, field_name: str | None, n: int, **kw: Any) -> dict:
    label = "row" if field_name in (None, "*") else field_name       # "*" is not allowed in an item_id
    return {"item_id": f"{case_id}|{source_ref}|{label}|{n}", "source_ref": source_ref,
            "field_name": field_name, **kw}


def build_items(case_id: str, tables: dict[str, list[dict]], notes: list[NoteRef],
                outcomes: dict[str, NoteOutcome]) -> list[dict]:
    items: list[dict] = []
    note_by_ref = {n.source_ref: n for n in notes}
    for table in TABLES:
        review = REVIEW_FIELDS[table]
        for row in tables[table]:
            ref, values = row["source_ref"], row["values"]
            for f in review:
                if values.get(f) is None:
                    continue                                     # e.g. internal_flag or memo that is NULL
                if table == "support_notes":
                    continue                                     # note bodies are built below with their entities
                items.append(_item(case_id, ref, f, 0, source_type="table_field", raw_value=str(values[f]),
                                   extracted_by="sql"))
            rest = {k: v for k, v in values.items() if k not in review}
            items.append(_item(case_id, ref, "*", 0, source_type="table_field", raw_value=_dump(rest),
                               extracted_by="sql"))
    for note in notes:
        out = outcomes[note.source_ref]
        flags = ["injection_suspected"] if out.injection else []
        items.append(_item(case_id, note.source_ref, "body", 0, source_type=note.source_type, raw_value=note.text,
                           extracted_by="sql", meta={"flags": flags, "sensitivity_flag": note.sensitivity_flag}))
        for i, e in enumerate(out.entities, start=1):
            items.append(_item(case_id, note.source_ref, "body", i, source_type=note.source_type, raw_value=e.text,
                               extracted_by=e.source,
                               meta={"entity_type": e.type, "entity_text": e.text,
                                     "sensitivity_flag": note.sensitivity_flag}))
    return items


@agent_span("discoverer")
async def _discoverer(*, case_id: str, ctx: CaseCtx, db: GuardForwardingDb, store: DocStore, auditor: Auditor,
                      llm: EntityLLM, cache: ExtractionCache | None, notes_dir: Path) -> DiscoveryResult:
    try:
        listed = await db.list_tables()
        await db.describe_schema()
    except ToolCallError as e:
        raise CaseFailed(e.code.lower(), "schema") from None
    if {t["name"] for t in listed["tables"]} != set(TABLES):
        raise CaseFailed("unexpected_schema", "schema")
    await auditor.event("schema_inspected", {"table_count": len(listed["tables"])})

    source = await _read_sources(case_id=case_id, ctx=ctx, db=db, auditor=auditor, notes_dir=notes_dir)
    notes = [NoteRef(r["source_ref"], "note", r["values"]["body"], r["values"]["sensitivity_flag"])
             for r in source["tables"]["support_notes"]] + source["files"]
    outcomes = await _extract_entities(case_id=case_id, ctx=ctx, notes=notes, auditor=auditor, llm=llm, cache=cache,
                                       model=ctx.model)

    items = build_items(case_id, source["tables"], notes, outcomes)
    try:
        for i in range(0, len(items), SAVE_CHUNK):
            await store.save_candidates(case_id, ctx.subject_id, items[i:i + SAVE_CHUNK])
        got = await store.get_candidates(case_id)
    except ToolCallError as e:
        raise CaseFailed(e.code.lower(), "save") from None        # the docstore's fixed error code, never its text
    except Exception:
        raise CaseFailed("save_candidates_failed", "save") from None
    if got.get("truncated") or got.get("complete") is False:
        raise TruncatedResultError("truncated_candidates", "save")
    if got.get("count") != len(items):
        raise CaseFailed("candidate_count_mismatch", "save")

    counts: dict[str, int] = {}
    for it in items:
        for key in (it["source_type"], it["extracted_by"]):
            counts[key] = counts.get(key, 0) + 1
    flagged = sum(1 for o in outcomes.values() if o.injection)
    await auditor.event("candidates_saved", {"count": len(items), "counts": counts, "note_count": len(notes),
                                             "flagged_count": flagged})
    return DiscoveryResult("discovered", case_id, len(items), len(notes), flagged, counts)


@agent_span("dsar_case")
async def _dsar_case(*, case_id: str, request_type: str, ctx: CaseCtx, req: IntakeRequest, db: DsarDb,
                     store: DocStore, auditor: Auditor, llm: EntityLLM, cache: ExtractionCache | None,
                     notes_dir: Path) -> DiscoveryResult:
    try:
        outcome = await _intake(case_id=case_id, ctx=ctx, req=req, auditor=auditor, model=ctx.model)
        if outcome.rejected:
            return DiscoveryResult("rejected", case_id, reason_code=outcome.code)
        result = await _discoverer(case_id=case_id, ctx=ctx, db=GuardForwardingDb(db, auditor), store=store,
                                   auditor=auditor, llm=llm, cache=cache, notes_dir=notes_dir)
        result.flagged_count += outcome.flagged
        return result
    except AuditWriteError:
        raise                                                    # cannot log case_failed if the audit log is down
    except CaseFailed as e:
        await auditor.event("case_failed", {"code": e.code, "stage": e.stage})
        raise


# ------------------------------------------------------------------ entry point
async def run_discovery(request: dict | IntakeRequest, *, db: DsarDb, store: DocStore, llm: EntityLLM,
                        model: str = "", cache: ExtractionCache | None = None, notes_dir: Path | None = None,
                        tracer: Tracer | None = None) -> DiscoveryResult:
    """Run intake and discovery for one case. Raises CaseFailed (or AuditWriteError) on failure."""
    tracer = tracer or Tracer.disabled()
    try:
        req = request if isinstance(request, IntakeRequest) else IntakeRequest.model_validate(request)
    except ValidationError as e:
        raw_id = request.get("case_id") if isinstance(request, dict) else None
        if not isinstance(raw_id, str) or not CASE_ID_RE.match(raw_id):
            raise IntakeRejected("invalid intake request without a usable case_id") from None
        fields = sorted({".".join(str(p) for p in err["loc"]) for err in e.errors()})
        await Auditor(store, raw_id).event("guardrail_intake_rejected", {
            "rule_id": guardrails.RULE_SQL, "code": "INTAKE_INVALID", "fields": fields})
        return DiscoveryResult("rejected", raw_id, reason_code="INTAKE_INVALID")

    ctx = CaseCtx(req.case_id, req.subject_id, req.request_type, model)
    with tracer.context({"case_id": req.case_id, "request_type": req.request_type, "model": model}):
        try:
            return await _dsar_case(case_id=req.case_id, request_type=req.request_type, ctx=ctx, req=req, db=db,
                                    store=store, auditor=Auditor(store, req.case_id), llm=llm, cache=cache,
                                    notes_dir=notes_dir or NOTES_DIR)
        finally:
            tracer.flush()
