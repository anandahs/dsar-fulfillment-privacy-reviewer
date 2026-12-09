"""dsar_ro connection and read-only query execution for dsar-db.

The role name is a constant, not configuration: this server must never run as
dsar_admin or dsar_app. Every query runs in a READ ONLY transaction with a
statement timeout, after setting the Postgres row-level-security scope
(`dsar.subject_id`) with a transaction-local set_config.
"""
from __future__ import annotations

import os
import threading
from datetime import date, datetime
from decimal import Decimal
from typing import Any

import psycopg
from psycopg.rows import dict_row

ROLE = "dsar_ro"
STATEMENT_TIMEOUT_MS = 5000


class RoleError(RuntimeError):
    """Connected as something other than dsar_ro."""


def _connect(user: str, password: str) -> psycopg.Connection:
    conn = psycopg.connect(
        host=os.environ.get("POSTGRES_HOST", "127.0.0.1"),
        port=int(os.environ.get("POSTGRES_PORT", "5432")),
        dbname=os.environ.get("POSTGRES_DB", "bank_dsar"),
        user=user,
        password=password,
        connect_timeout=5,
    )
    with conn.cursor() as cur:
        cur.execute("SELECT current_user")
        actual = cur.fetchone()[0]
    conn.rollback()
    if actual != ROLE:
        conn.close()
        raise RoleError(f"dsar-db must connect as {ROLE}, not {actual}")
    conn.read_only = True
    return conn


def connect() -> psycopg.Connection:
    return _connect(ROLE, os.environ["DSAR_RO_PASSWORD"])


class Database:
    """One lazily re-opened dsar_ro connection, used under a lock."""

    def __init__(self) -> None:
        self._conn: psycopg.Connection | None = None
        self._lock = threading.Lock()

    def _get(self) -> psycopg.Connection:
        if self._conn is None or self._conn.closed:
            self._conn = connect()
        return self._conn

    def verify(self) -> None:
        with self._lock:
            self._get()

    def run(self, sql: str, params: tuple, subject_id: str | None = None) -> list[dict[str, Any]]:
        """Execute one already-guarded statement under the subject's RLS scope."""
        with self._lock:
            conn = self._get()
            try:
                with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
                    cur.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                    if subject_id is not None:
                        cur.execute("SELECT set_config('dsar.subject_id', %s, true)", (subject_id,))
                    cur.execute(sql, params)
                    return [{k: _jsonable(v) for k, v in row.items()} for row in cur.fetchall()]
            except psycopg.OperationalError:
                self._conn = None
                raise


def _jsonable(v: Any) -> Any:
    if isinstance(v, (date, datetime)):
        return v.isoformat()
    if isinstance(v, Decimal):
        return str(v)
    return v
