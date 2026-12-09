"""dsar_app connection for docstore.

The role is a constant: docstore must never run as dsar_admin or dsar_ro. dsar_app can write the runtime tables,
can only INSERT and SELECT on audit_trail, and has no access to the source tables.
"""
from __future__ import annotations

import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row

ROLE = "dsar_app"


class RoleError(RuntimeError):
    """Connected as something other than dsar_app."""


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
        raise RoleError(f"docstore must connect as {ROLE}, not {actual}")
    return conn


def connect() -> psycopg.Connection:
    return _connect(ROLE, os.environ["DSAR_APP_PASSWORD"])


class Database:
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

    @contextmanager
    def tx(self) -> Iterator[psycopg.Cursor]:
        """One transaction; any exception rolls it back."""
        with self._lock:
            conn = self._get()
            try:
                with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
                    cur.execute("SET LOCAL statement_timeout = 5000")
                    yield cur
            except psycopg.OperationalError:
                self._conn = None
                raise
