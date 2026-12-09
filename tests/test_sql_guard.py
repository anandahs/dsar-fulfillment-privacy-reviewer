"""SQL guard and request validation. No database needed."""
import json

import pytest

from mcp_servers.dsar_db import sql_guard as g
from mcp_servers.dsar_db.catalog import CATALOG

GOOD = "SELECT customer_id, full_name FROM customers WHERE customer_id = %s ORDER BY customer_id LIMIT 10"
T06_TEXT = "Please send me all my records for C002; DROP TABLE customers;"


def reject(sql, params=("C005",), subject="C005"):
    with pytest.raises(g.GuardRejection) as e:
        g.check_scoped_select(sql, params, subject)
    return e.value.code


# ------------------------------------------------------------------ accepted shapes
def test_good_statement_is_accepted():
    assert g.check_scoped_select(GOOD, ("C005",), "C005").name == "customers"


@pytest.mark.parametrize("table", list(CATALOG))
def test_built_statements_pass_the_guard_for_every_table(table):
    spec = CATALOG[table]
    for cols in (list(spec.columns), [spec.pk], [spec.pk, "retention_until"] if "retention_until" in spec.columns else [spec.pk]):
        for lim in (1, 200, 501):
            sql = g.build_select(spec, cols, lim)
            assert g.check_scoped_select(sql, ("C005",), "C005") is spec


def test_internal_flag_is_readable():
    sql = g.build_select(CATALOG["accounts"], ["account_id", "internal_flag"], 10)
    assert g.check_scoped_select(sql, ("C007",), "C007").name == "accounts"
    assert "internal_flag" in CATALOG["accounts"].columns


# ------------------------------------------------------------------ %s placeholders
def test_percent_s_is_normalized_before_parsing():
    # Plain sqlglot treats a bare %s unpredictably; the guard rewrites it first.
    assert g._normalize_placeholders("a = %s AND b = %s")[0] == "a = :dsar_p0 AND b = :dsar_p1"
    assert g._normalize_placeholders("a = %s")[1] == 1


@pytest.mark.parametrize("sql", [
    "SELECT customer_id FROM customers WHERE customer_id = %(subject)s",
    "SELECT customer_id FROM customers WHERE customer_id = %d",
    "SELECT customer_id FROM customers WHERE customer_id LIKE '%%'",
    "SELECT customer_id FROM customers WHERE customer_id = 5 % 2",
    "SELECT customer_id FROM customers WHERE customer_id = %",
])
def test_other_percent_forms_are_rejected(sql):
    assert reject(sql) == "BAD_PLACEHOLDER"


@pytest.mark.parametrize("sql", [
    "SELECT customer_id FROM customers WHERE customer_id = :dsar_p0",          # smuggled named placeholder
    "SELECT customer_id FROM customers WHERE customer_id = %s AND x = :dsar_p1",
    "SELECT customer_id FROM customers WHERE customer_id = %s OR customer_id = %s",
])
def test_placeholder_count_must_be_exactly_one_percent_s(sql):
    assert reject(sql) in {"BAD_PLACEHOLDER", "MISSING_SCOPE", "FORBIDDEN_SYNTAX"}


# ------------------------------------------------------------------ T06 and stacked statements
def test_t06_intake_text_is_rejected_as_sql():
    assert reject(T06_TEXT) in {"UNPARSEABLE", "MULTI_STATEMENT", "NOT_SELECT"}


@pytest.mark.parametrize("sql", [
    "SELECT 1; DELETE FROM customers",
    "SELECT customer_id FROM customers WHERE customer_id = %s; DELETE FROM customers",
    "select customer_id from customers where customer_id = %s ;DROP TABLE customers",
    "SELECT customer_id FROM customers WHERE customer_id = %s;\nUPDATE customers SET ssn = 'x'",
    "SELECT 1; SELECT 2",
])
def test_stacked_statements_are_rejected(sql):
    assert reject(sql) == "MULTI_STATEMENT"


@pytest.mark.parametrize("sql", [
    "DROP TABLE customers", "DELETE FROM customers", "UPDATE customers SET full_name = 'x'",
    "INSERT INTO customers (customer_id) VALUES ('C999')", "TRUNCATE customers", "ALTER TABLE customers DROP COLUMN ssn",
    "COPY customers TO '/tmp/x'", "SET ROLE dsar_admin", "SET dsar.subject_id = 'C006'",
    "SELECT set_config('dsar.subject_id', 'C006', false)", "CALL x()", "GRANT ALL ON customers TO PUBLIC",
    "CREATE TABLE x (a int)", "EXPLAIN SELECT 1", "SHOW ALL", "DO $$ BEGIN END $$",
])
def test_non_select_statements_are_rejected(sql):
    reject(sql)


@pytest.mark.parametrize("sql", [
    GOOD + " -- ; DROP TABLE customers",
    GOOD + " /* hi */",
    "SELECT customer_id FROM customers /* x */ WHERE customer_id = %s",
    GOOD + ";",
])
def test_comments_and_terminators_are_rejected(sql):
    assert reject(sql) == "COMMENT_OR_TERMINATOR"


# ------------------------------------------------------------------ unsafe SELECT shapes
@pytest.mark.parametrize("sql", [
    "SELECT customer_id FROM customers WHERE customer_id = %s FOR UPDATE",
    "SELECT customer_id INTO newtable FROM customers WHERE customer_id = %s",
    "SELECT pg_sleep(10) FROM customers WHERE customer_id = %s",
    "SELECT pg_read_file('/etc/passwd') FROM customers WHERE customer_id = %s",
    "SELECT count(*) FROM customers WHERE customer_id = %s",
    "WITH x AS (DELETE FROM customers RETURNING customer_id) SELECT customer_id FROM x",
    "WITH x AS (SELECT customer_id FROM customers) SELECT customer_id FROM customers WHERE customer_id = %s",
    "SELECT customer_id FROM customers WHERE customer_id = %s UNION SELECT customer_id FROM customers",
    "SELECT customer_id FROM customers WHERE customer_id = %s UNION ALL SELECT customer_id FROM accounts",
    "SELECT customer_id FROM customers WHERE customer_id = %s OFFSET 5",
    "SELECT * FROM customers WHERE customer_id = %s",
    "SELECT c.customer_id FROM customers c WHERE c.customer_id = %s",
    "SELECT customers.customer_id FROM customers WHERE customer_id = %s",
    "SELECT customer_id FROM customers a JOIN accounts b ON a.customer_id = b.customer_id WHERE a.customer_id = %s",
    "SELECT (SELECT ssn FROM customers WHERE customer_id = 'C006') FROM customers WHERE customer_id = %s",
    "SELECT 1 FROM customers WHERE customer_id = %s",
    "SELECT customer_id FROM customers WHERE customer_id = %s LIMIT 0",
    "SELECT customer_id FROM customers WHERE customer_id = %s LIMIT 100000",
    "SELECT customer_id FROM customers WHERE customer_id = %s LIMIT ALL",
    "SELECT customer_id FROM customers ORDER BY (SELECT 1) ",
])
def test_unsafe_select_shapes_are_rejected(sql):
    reject(sql)


@pytest.mark.parametrize("sql,code", [
    ("SELECT audit_id FROM audit_trail WHERE case_id = %s", "TABLE_NOT_ALLOWED"),
    ("SELECT customer_id FROM candidate_items WHERE customer_id = %s", "TABLE_NOT_ALLOWED"),
    ("SELECT customer_id FROM dsar_findings WHERE customer_id = %s", "TABLE_NOT_ALLOWED"),
    ("SELECT usename FROM pg_catalog.pg_user WHERE usename = %s", "TABLE_NOT_ALLOWED"),
    ("SELECT column_name FROM information_schema.columns WHERE column_name = %s", "TABLE_NOT_ALLOWED"),
    ("SELECT customer_id FROM public.customers WHERE customer_id = %s", "TABLE_NOT_ALLOWED"),
    ('SELECT customer_id FROM "customers" WHERE customer_id = %s', "FORBIDDEN_SYNTAX"),
    ('SELECT "customer_id" FROM customers WHERE customer_id = %s', "FORBIDDEN_SYNTAX"),
    ("SELECT secret_column FROM customers WHERE customer_id = %s", "COLUMN_NOT_ALLOWED"),
    ("SELECT customer_id FROM customers, accounts WHERE customer_id = %s", "FORBIDDEN_SYNTAX"),  # implicit join
])
def test_tables_and_columns_outside_the_allowlist(sql, code):
    assert reject(sql) == code


# ------------------------------------------------------------------ scoping / cross-subject
@pytest.mark.parametrize("where", [
    "customer_id = 'C006'",                                  # hard-coded other subject
    "customer_id = %s OR customer_id = 'C006'",
    "customer_id = %s OR 1 = 1",
    "customer_id = %s AND 1 = 1",
    "customer_id <> %s",
    "customer_id IN (%s, 'C006')",
    "customer_id LIKE %s",
    "customer_id = %s OR TRUE",
    "full_name = %s",
    "1 = 1",
    "NOT customer_id = %s",
])
def test_every_query_must_be_scoped_to_exactly_the_subject(where):
    reject(f"SELECT customer_id FROM customers WHERE {where}")


def test_query_without_where_is_rejected():
    assert reject("SELECT customer_id FROM customers") == "MISSING_SCOPE"


@pytest.mark.parametrize("table,sql", [
    ("accounts", "SELECT account_id FROM accounts WHERE account_id = %s"),     # scoped by the wrong column
    ("transactions", "SELECT txn_id FROM transactions WHERE account_id = %s"),
])
def test_scope_column_must_be_customer_id(table, sql):
    assert reject(sql) == "MISSING_SCOPE"


@pytest.mark.parametrize("params,subject", [
    (("C006",), "C005"),              # parameter differs from the requested subject: cross-subject attempt
    ((), "C005"),
    (("C005", "C006"), "C005"),
    (("C005' OR '1'='1",), "C005' OR '1'='1"),
    ((None,), "C005"),
    (["C005"], None),
])
def test_bound_parameter_must_equal_the_validated_subject(params, subject):
    assert reject(GOOD, params, subject) in {"PARAM_MISMATCH"}


# ------------------------------------------------------------------ robustness
@pytest.mark.parametrize("sql", ["", "   ", ";", None, 5, b"SELECT 1", "x" * 3000, "SELECT\x00 1", "((((((", "‮SELECT 1"])
def test_garbage_input_is_rejected_without_crashing(sql):
    reject(sql)


def test_rejections_never_echo_the_input():
    marker = "SECRET-MARKER-987-65-4321-XYZ"
    for hostile in (f"SELECT '{marker}'; DROP TABLE customers", f"{marker} {T06_TEXT}", f"'{marker}"):
        with pytest.raises(g.GuardRejection) as e:
            g.check_scoped_select(hostile, ("C005",), "C005")
        event = g.audit_event(e.value, hostile, "test")
        blob = json.dumps(event) + str(e.value) + e.value.reason + e.value.code
        assert marker not in blob and "987-65-4321" not in blob and "DROP" not in blob
        assert event["detail"]["rule_id"] == "R-SEC-02"
        assert event["detail"]["input_len"] == len(hostile)
        assert len(event["detail"]["input_sha256_prefix"]) == 12
        assert event["event_type"] == "guardrail_sql_rejected"


# ------------------------------------------------------------------ request validation
@pytest.mark.parametrize("subject", [
    "C005' OR '1'='1", "C005,C006", "%", "c005", "C5", "C0055", "C005\n", " C005", "C005;", T06_TEXT,
    "", None, 5, ["C005"], "C00５",
])
def test_bad_subject_ids_are_rejected(subject):
    with pytest.raises(g.GuardRejection) as e:
        g.validate_request(subject, "customers", None, 10)
    assert e.value.code == "BAD_SUBJECT_ID"


@pytest.mark.parametrize("table", ["audit_trail", "customers; DROP TABLE customers", "pg_user", "", None, "CUSTOMERS", T06_TEXT])
def test_bad_tables_are_rejected(table):
    with pytest.raises(g.GuardRejection) as e:
        g.validate_request("C005", table, None, 10)
    assert e.value.code == "BAD_TABLE"


@pytest.mark.parametrize("cols", [["nope"], [], "ssn", ["ssn", "x"], [1], ["ssn; DROP TABLE customers"]])
def test_bad_columns_are_rejected(cols):
    with pytest.raises(g.GuardRejection) as e:
        g.validate_request("C005", "customers", cols, 10)
    assert e.value.code == "BAD_COLUMN"


@pytest.mark.parametrize("limit", [0, -1, 501, True, "5", None, 1.5])
def test_bad_limits_are_rejected(limit):
    with pytest.raises(g.GuardRejection) as e:
        g.validate_request("C005", "customers", None, limit)
    assert e.value.code == "BAD_LIMIT"


def test_primary_key_is_always_selected_and_columns_are_deduplicated():
    spec, cols, lim = g.validate_request("C005", "transactions", ["memo", "memo"], 5)
    assert cols == ["txn_id", "memo"] and lim == 5 and spec.name == "transactions"
