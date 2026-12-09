"""Load the deterministic synthetic dataset into local Postgres.

    uv run --env-file .env scripts/seed.py              # write data/notes files + load DB
    uv run --env-file .env scripts/seed.py --files-only # write data/notes files only (no DB)

Connects as dsar_admin. Re-running replaces the source tables with identical
content; runtime tables (candidate_items, dsar_findings, audit_trail) are untouched.
Prints a SHA-256 digest of the source tables so determinism is easy to check.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

import psycopg
from psycopg import sql

import seed_data as d

ROOT = Path(__file__).resolve().parent.parent
NOTES_DIR = ROOT / "data" / "notes"

SOURCE_TABLES = ["customers", "accounts", "transactions", "support_notes"]  # FK-safe insert order

COLUMNS = {
    "customers": ["customer_id", "full_name", "ssn", "dob", "address", "email", "phone", "customer_since"],
    "accounts": ["account_id", "customer_id", "account_number", "account_type", "opened_on", "status", "internal_flag"],
    "transactions": ["txn_id", "account_id", "customer_id", "txn_date", "amount", "currency", "direction",
                     "merchant", "memo", "retention_required", "retention_basis", "retention_until"],
    "support_notes": ["note_id", "customer_id", "account_id", "noted_on", "channel", "body", "sensitivity_flag",
                      "retention_required", "retention_basis", "retention_until"],
}
ROWS = {
    "customers": d.customers, "accounts": d.accounts,
    "transactions": d.transactions, "support_notes": d.support_notes,
}


def connect() -> psycopg.Connection:
    return psycopg.connect(
        host=os.environ.get("POSTGRES_HOST", "127.0.0.1"),
        port=int(os.environ.get("POSTGRES_PORT", "5432")),
        dbname=os.environ.get("POSTGRES_DB", "bank_dsar"),
        user=os.environ.get("POSTGRES_USER", "dsar_admin"),
        password=os.environ["POSTGRES_PASSWORD"],
    )


def write_note_files() -> int:
    NOTES_DIR.mkdir(parents=True, exist_ok=True)
    notes = d.note_files()
    for n in notes:
        (NOTES_DIR / f"{n['note_id']}.md").write_text(d.render_note_file(n), encoding="utf-8")
    return len(notes)


def load(conn: psycopg.Connection) -> None:
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(sql.SQL("TRUNCATE {}").format(sql.SQL(", ").join(sql.Identifier(t) for t in SOURCE_TABLES)))
        for table in SOURCE_TABLES:
            cols = COLUMNS[table]
            stmt = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                sql.Identifier(table),
                sql.SQL(", ").join(sql.Identifier(c) for c in cols),
                sql.SQL(", ").join(sql.Placeholder() for _ in cols),
            )
            cur.executemany(stmt, [[row[c] for c in cols] for row in ROWS[table]()])


def digest(conn: psycopg.Connection) -> str:
    h = hashlib.sha256()
    with conn.cursor() as cur:
        for table in SOURCE_TABLES:
            cur.execute(sql.SQL("SELECT * FROM {} ORDER BY 1").format(sql.Identifier(table)))
            for row in cur:
                h.update(json.dumps(row, default=str).encode())
    return h.hexdigest()


def main(argv: list[str]) -> int:
    n_files = write_note_files()
    print(f"wrote {n_files} note files to {NOTES_DIR}", file=sys.stderr)
    if "--files-only" in argv:
        return 0
    with connect() as conn:
        load(conn)
        counts = {}
        with conn.cursor() as cur:
            for t in SOURCE_TABLES:
                cur.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(t)))
                counts[t] = cur.fetchone()[0]
        print(f"loaded {counts}", file=sys.stderr)
        print(digest(conn))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
