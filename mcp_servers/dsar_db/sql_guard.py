"""SQL guard for dsar-db (rule R-SEC-02).

Allows exactly one statement of the form

    SELECT <columns> FROM <allowlisted table>
    WHERE <scope_column> = %s [ORDER BY <columns>] [LIMIT <int>]

with one bound parameter equal to the subject_id. Everything else is rejected.
The check is default-deny on the parsed AST: any node type not on the allowlist
is refused, so new SQL syntax cannot slip through.

Rejections carry a fixed code and reason. They never contain the rejected
input, only its length and a short hash, so logs and audit events cannot be
used to smuggle hostile text or data around.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from typing import Any

import sqlglot
from sqlglot import exp

from .catalog import CATALOG, DEFAULT_LIMIT, MAX_ROWS, TableSpec

RULE_ID = "R-SEC-02"
SUBJECT_RE = re.compile(r"C[0-9]{3}")   # ASCII digits only: \d would also match Unicode digits
MAX_SQL_CHARS = 2000
_PARAM_NAME = "dsar_p"          # %s -> :dsar_p0, :dsar_p1, ...

_REASONS = {
    "INPUT_TOO_LONG": "input exceeds the maximum length",
    "UNPARSEABLE": "input is not a parseable SQL statement",
    "MULTI_STATEMENT": "exactly one statement is allowed",
    "NOT_SELECT": "only a plain SELECT is allowed",
    "FORBIDDEN_SYNTAX": "syntax outside the allowed SELECT shape",
    "COMMENT_OR_TERMINATOR": "comments and statement terminators are not allowed",
    "TABLE_NOT_ALLOWED": "table is not on the allowlist",
    "COLUMN_NOT_ALLOWED": "column is not on the allowlist for this table",
    "MISSING_SCOPE": "query must filter by the subject scope column with one bound parameter",
    "BAD_PLACEHOLDER": "only %s placeholders are allowed",
    "PARAM_MISMATCH": "bound parameters do not match the subject_id",
    "BAD_SUBJECT_ID": "subject_id must look like C123",
    "BAD_TABLE": "unknown table",
    "BAD_COLUMN": "unknown column",
    "BAD_LIMIT": "limit must be an integer from 1 to 500",
}

_ALLOWED_NODES = (
    exp.Select, exp.From, exp.Table, exp.Identifier, exp.Column, exp.Where, exp.EQ,
    exp.Placeholder, exp.Order, exp.Ordered, exp.Limit, exp.Literal,
)
_ALLOWED_TYPES = {t for t in _ALLOWED_NODES}


class GuardRejection(Exception):
    """A request was refused. `code` and `reason` are fixed strings, never input."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code
        self.reason = _REASONS[code]


def fingerprint(raw: Any) -> dict[str, Any]:
    """Length and short hash of an input, safe to log. Never the input itself."""
    text = raw if isinstance(raw, str) else json.dumps(raw, default=str, sort_keys=True)
    return {"input_len": len(text), "input_sha256_prefix": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]}


def audit_event(rej: GuardRejection, raw: Any, tool: str) -> dict[str, Any]:
    """Ready for docstore.append_audit_log in a later step. Contains no input text."""
    return {
        "event_type": "guardrail_sql_rejected",
        "actor": "dsar-db",
        "detail": {"rule_id": RULE_ID, "code": rej.code, "reason": rej.reason, "tool": tool, **fingerprint(raw)},
    }


# ----------------------------------------------------------------- request validation
def validate_subject_id(subject_id: Any) -> str:
    if not isinstance(subject_id, str) or not SUBJECT_RE.fullmatch(subject_id):
        raise GuardRejection("BAD_SUBJECT_ID")
    return subject_id


def validate_request(subject_id: Any, table: Any, columns: Any, limit: Any) -> tuple[TableSpec, list[str], int]:
    validate_subject_id(subject_id)
    if not isinstance(table, str) or table not in CATALOG:
        raise GuardRejection("BAD_TABLE")
    spec = CATALOG[table]
    if columns is None:
        cols = list(spec.columns)
    else:
        if not isinstance(columns, (list, tuple)) or not columns or not all(isinstance(c, str) for c in columns):
            raise GuardRejection("BAD_COLUMN")
        if any(c not in spec.columns for c in columns):
            raise GuardRejection("BAD_COLUMN")
        cols = list(dict.fromkeys(columns))
        if spec.pk not in cols:
            cols.insert(0, spec.pk)          # always present: needed for source_ref
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_ROWS:
        raise GuardRejection("BAD_LIMIT")
    return spec, cols, limit


def build_select(spec: TableSpec, columns: Sequence[str], fetch_limit: int) -> str:
    """Server-built statement. Identifiers come from the catalog, never from callers."""
    return (f"SELECT {', '.join(columns)} FROM {spec.name} "
            f"WHERE {spec.scope_column} = %s ORDER BY {spec.pk} LIMIT {int(fetch_limit)}")


# ----------------------------------------------------------------- the guard
def _normalize_placeholders(sql: str) -> tuple[str, int]:
    """Turn psycopg %s into :dsar_pN before parsing. Any other % use is rejected."""
    count = 0

    def repl(m: re.Match) -> str:
        nonlocal count
        if m.group(1) != "s":
            raise GuardRejection("BAD_PLACEHOLDER")
        name = f"{_PARAM_NAME}{count}"
        count += 1
        return f":{name}"

    return re.sub(r"%(.?)", repl, sql, flags=re.S), count


def check_scoped_select(sql: Any, params: Sequence[Any], subject_id: Any) -> TableSpec:
    """Validate a statement. Returns the table spec, or raises GuardRejection."""
    if not isinstance(sql, str) or not sql.strip():
        raise GuardRejection("UNPARSEABLE")
    if len(sql) > MAX_SQL_CHARS:
        raise GuardRejection("INPUT_TOO_LONG")
    if "\x00" in sql:
        raise GuardRejection("UNPARSEABLE")

    normalized, n_placeholders = _normalize_placeholders(sql)

    try:
        parsed = sqlglot.parse(normalized, read="postgres")
    except Exception:                       # parse and tokenizer errors, odd inputs
        raise GuardRejection("UNPARSEABLE") from None
    statements = [s for s in parsed if s is not None]
    if len(statements) != 1:
        raise GuardRejection("MULTI_STATEMENT" if len(statements) > 1 else "UNPARSEABLE")
    stmt = statements[0]

    if type(stmt) is not exp.Select:
        raise GuardRejection("NOT_SELECT")
    if any(type(n) not in _ALLOWED_TYPES for n in stmt.find_all(exp.Expression)):
        raise GuardRejection("FORBIDDEN_SYNTAX")
    if ";" in sql or "--" in sql or "/*" in sql:
        raise GuardRejection("COMMENT_OR_TERMINATOR")
    if any(i.args.get("quoted") for i in stmt.find_all(exp.Identifier)):
        raise GuardRejection("FORBIDDEN_SYNTAX")

    tables = list(stmt.find_all(exp.Table))
    if len(tables) != 1:
        raise GuardRejection("TABLE_NOT_ALLOWED")
    table = tables[0]
    if table.args.get("db") or table.args.get("catalog"):
        raise GuardRejection("TABLE_NOT_ALLOWED")
    spec = CATALOG.get(table.name.lower())
    if spec is None:
        raise GuardRejection("TABLE_NOT_ALLOWED")

    if not stmt.expressions or not all(type(e) is exp.Column for e in stmt.expressions):
        raise GuardRejection("FORBIDDEN_SYNTAX")
    for col in stmt.find_all(exp.Column):
        if col.table or col.name.lower() not in spec.columns:
            raise GuardRejection("COLUMN_NOT_ALLOWED")

    # Scope: WHERE <scope_column> = %s, and nothing else in the WHERE clause.
    where = stmt.args.get("where")
    eq = where.this if where is not None else None
    if type(eq) is not exp.EQ or type(eq.this) is not exp.Column or eq.this.name.lower() != spec.scope_column:
        raise GuardRejection("MISSING_SCOPE")
    placeholders = list(stmt.find_all(exp.Placeholder))
    if (n_placeholders != 1 or len(placeholders) != 1 or eq.expression is not placeholders[0]
            or placeholders[0].name != f"{_PARAM_NAME}0"):
        raise GuardRejection("MISSING_SCOPE" if not placeholders else "BAD_PLACEHOLDER")

    # LIMIT is the only place an integer literal may appear.
    limit = stmt.args.get("limit")
    literals = list(stmt.find_all(exp.Literal))
    if literals:
        lit = limit.expression if limit is not None else None
        if len(literals) != 1 or literals[0] is not lit or not lit.is_int or not 1 <= int(lit.name) <= MAX_ROWS + 1:
            raise GuardRejection("BAD_LIMIT" if limit is not None else "FORBIDDEN_SYNTAX")

    if len(params) != 1 or params[0] != subject_id or not isinstance(subject_id, str) \
            or not SUBJECT_RE.fullmatch(subject_id):
        raise GuardRejection("PARAM_MISMATCH")
    return spec
