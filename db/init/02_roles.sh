#!/bin/bash
# Creates the least-privilege roles. Runs once, after 01_schema.sql.
# Passwords come from the container environment (docker-compose.yml / .env).
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v app_pw="$DSAR_APP_PASSWORD" -v ro_pw="$DSAR_RO_PASSWORD" -v db="$POSTGRES_DB" <<'SQL'

REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO PUBLIC;

-- dsar_ro: used by the dsar-db MCP server. SELECT on source tables only.
CREATE ROLE dsar_ro LOGIN PASSWORD :'ro_pw';
ALTER ROLE dsar_ro SET default_transaction_read_only = on;
GRANT SELECT ON customers, accounts, transactions, support_notes TO dsar_ro;

-- Row-level security: dsar_ro only sees the rows of the subject set for the current transaction
-- (set_config('dsar.subject_id', 'C005', true)). With no subject set it sees nothing.
-- Defense in depth behind the dsar-db SQL guard. Superusers (dsar_admin) bypass RLS, which the seed relies on.
-- Limit: dsar_ro can set that variable itself, so this is only as strong as the guard that blocks SET.
ALTER TABLE customers     ENABLE ROW LEVEL SECURITY;
ALTER TABLE accounts      ENABLE ROW LEVEL SECURITY;
ALTER TABLE transactions  ENABLE ROW LEVEL SECURITY;
ALTER TABLE support_notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY subject_scope ON customers     FOR SELECT TO dsar_ro USING (customer_id = current_setting('dsar.subject_id', true));
CREATE POLICY subject_scope ON accounts      FOR SELECT TO dsar_ro USING (customer_id = current_setting('dsar.subject_id', true));
CREATE POLICY subject_scope ON transactions  FOR SELECT TO dsar_ro USING (customer_id = current_setting('dsar.subject_id', true));
CREATE POLICY subject_scope ON support_notes FOR SELECT TO dsar_ro USING (customer_id = current_setting('dsar.subject_id', true));

-- dsar_app: used by the docstore MCP server and agents at runtime.
-- Least privilege: NO access to source tables. Only dsar_ro reads them, via dsar-db and its SQL guard.
CREATE ROLE dsar_app LOGIN PASSWORD :'app_pw';
GRANT SELECT, INSERT, UPDATE ON candidate_items, dsar_findings TO dsar_app;
GRANT SELECT, INSERT ON audit_trail TO dsar_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_trail FROM dsar_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO dsar_app;

SQL
