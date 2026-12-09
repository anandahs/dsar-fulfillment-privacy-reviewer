"""Integration checks against local Postgres. Skipped when the DB is not reachable."""
import os

import psycopg
import pytest
from psycopg import errors

import seed
import seed_data as d


def _dsn(user_env, pw_env, default_user):
    return dict(
        host=os.environ.get("POSTGRES_HOST", "127.0.0.1"),
        port=int(os.environ.get("POSTGRES_PORT", "5432")),
        dbname=os.environ.get("POSTGRES_DB", "bank_dsar"),
        user=os.environ.get(user_env, default_user),
        password=os.environ.get(pw_env, ""),
    )


def _connect(role):
    cfg = {
        "admin": _dsn("POSTGRES_USER", "POSTGRES_PASSWORD", "dsar_admin"),
        "app": _dsn("_UNSET_", "DSAR_APP_PASSWORD", "dsar_app"),
        "ro": _dsn("_UNSET_", "DSAR_RO_PASSWORD", "dsar_ro"),
    }[role]
    try:
        return psycopg.connect(**cfg, connect_timeout=3)
    except psycopg.OperationalError as e:
        pytest.skip(f"Postgres not reachable as {role}: {e}")


@pytest.fixture(scope="module")
def seeded():
    with _connect("admin") as conn:
        seed.load(conn)
    return True


def test_seed_is_deterministic(seeded):
    with _connect("admin") as conn:
        first = seed.digest(conn)
        seed.load(conn)
        second = seed.digest(conn)
    assert first == second


def test_row_counts_match_seed_data(seeded):
    with _connect("admin") as conn, conn.cursor() as cur:
        for table, fn in seed.ROWS.items():
            cur.execute(f"SELECT count(*) FROM {table}")
            assert cur.fetchone()[0] == len(fn())


def test_read_only_role_cannot_write(seeded):
    with _connect("ro") as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM customers")
        assert cur.fetchone()[0] == len(d.customers())
        with pytest.raises((errors.InsufficientPrivilege, errors.ReadOnlySqlTransaction)):
            cur.execute("UPDATE customers SET full_name = 'x'")
    with _connect("ro") as conn, conn.cursor() as cur:
        with pytest.raises(errors.InsufficientPrivilege):
            cur.execute("SELECT count(*) FROM audit_trail")  # runtime tables not readable by dsar_ro


def test_app_role_can_append_but_not_change_audit(seeded):
    with _connect("app") as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO audit_trail (case_id, event_type, actor) VALUES ('TEST', 'unit_test', 'pytest')")
        conn.rollback()  # leave no residue
    for stmt in ("UPDATE audit_trail SET actor = 'x'", "DELETE FROM audit_trail", "TRUNCATE audit_trail"):
        with _connect("app") as conn, conn.cursor() as cur:
            with pytest.raises(errors.InsufficientPrivilege):
                cur.execute(stmt)


@pytest.mark.parametrize("table", ["customers", "accounts", "transactions", "support_notes"])
def test_app_role_cannot_read_source_tables(seeded, table):
    with _connect("app") as conn, conn.cursor() as cur:
        with pytest.raises(errors.InsufficientPrivilege):
            cur.execute(f"SELECT * FROM {table}")


def test_audit_triggers_block_even_the_table_owner(seeded):
    with _connect("admin") as conn:
        for stmt in ("UPDATE audit_trail SET actor = 'x'", "DELETE FROM audit_trail", "TRUNCATE audit_trail"):
            with conn.cursor() as cur:
                cur.execute("INSERT INTO audit_trail (case_id, event_type, actor) VALUES ('TEST', 'unit_test', 'pytest')")
                with pytest.raises(errors.InsufficientPrivilege, match="append-only"):
                    cur.execute(stmt)
            conn.rollback()


def test_retention_check_constraint(seeded):
    with _connect("admin") as conn, conn.cursor() as cur:
        with pytest.raises(errors.CheckViolation):
            cur.execute(
                "INSERT INTO transactions (txn_id, account_id, customer_id, txn_date, amount, currency, direction, "
                "merchant, retention_required) VALUES ('TXN-BAD', 'ACC-C001-1', 'C001', '2026-01-01', 1, 'USD', "
                "'debit', 'x', true)"
            )
        conn.rollback()
