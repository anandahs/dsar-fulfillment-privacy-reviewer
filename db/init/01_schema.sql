-- DSAR POC schema. All data loaded into it is synthetic.
-- Runs once as dsar_admin on first container start.

-- ---------------------------------------------------------------- source tables
CREATE TABLE customers (
    customer_id    text PRIMARY KEY,
    full_name      text NOT NULL,
    ssn            text NOT NULL,          -- raw synthetic SSN (invalid 9xx range)
    dob            date NOT NULL,
    address        text NOT NULL,
    email          text NOT NULL,
    phone          text NOT NULL,
    customer_since date NOT NULL
);

CREATE TABLE accounts (
    account_id     text PRIMARY KEY,
    customer_id    text NOT NULL REFERENCES customers (customer_id),
    account_number text NOT NULL UNIQUE,
    account_type   text NOT NULL CHECK (account_type IN ('checking', 'savings')),
    opened_on      date NOT NULL,
    status         text NOT NULL,
    internal_flag  text                    -- internal investigation marker, normally NULL
);

CREATE TABLE transactions (
    txn_id             text PRIMARY KEY,
    account_id         text NOT NULL REFERENCES accounts (account_id),
    customer_id        text NOT NULL REFERENCES customers (customer_id),
    txn_date           date NOT NULL,
    amount             numeric(12, 2) NOT NULL,
    currency           char(3) NOT NULL,
    direction          text NOT NULL CHECK (direction IN ('debit', 'credit')),
    merchant           text NOT NULL,
    memo               text,
    -- Retention schedule. retention_until is authoritative: a record may be
    -- deleted on a Deletion request only once retention_until is in the past.
    retention_required boolean NOT NULL,
    retention_basis    text,
    retention_until    date,
    CHECK (NOT retention_required OR (retention_basis IS NOT NULL AND retention_until IS NOT NULL))
);

CREATE TABLE support_notes (
    note_id            text PRIMARY KEY,
    customer_id        text NOT NULL REFERENCES customers (customer_id),
    account_id         text REFERENCES accounts (account_id),
    noted_on           date NOT NULL,
    channel            text NOT NULL,
    body               text NOT NULL,
    sensitivity_flag   text NOT NULL CHECK (sensitivity_flag IN ('standard', 'internal')),
    retention_required boolean NOT NULL,
    retention_basis    text,
    retention_until    date,
    CHECK (NOT retention_required OR (retention_basis IS NOT NULL AND retention_until IS NOT NULL))
);

CREATE INDEX accounts_customer_idx     ON accounts (customer_id);
CREATE INDEX transactions_customer_idx ON transactions (customer_id);
CREATE INDEX support_notes_customer_idx ON support_notes (customer_id);

-- ---------------------------------------------------------------- runtime tables
-- No foreign keys into the source tables, so re-seeding never touches these.
CREATE TABLE candidate_items (
    item_id      text PRIMARY KEY,
    case_id      text NOT NULL,
    subject_id   text NOT NULL,
    source_type  text NOT NULL CHECK (source_type IN ('table_field', 'note', 'note_file')),
    source_ref   text NOT NULL,            -- e.g. support_notes:N-0001
    field_name   text,
    raw_value    text NOT NULL,
    extracted_by text NOT NULL CHECK (extracted_by IN ('sql', 'llm', 'regex')),
    -- Working-store metadata: entity_type, entity_text, flags, sensitivity_flag.
    -- WARNING: meta.entity_text and raw_value hold RAW PII (SSNs, card numbers, names). This table is the
    -- working store, not the audit log. Never copy these values into audit_trail or logs.
    meta         jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX candidate_items_case_idx ON candidate_items (case_id);

CREATE TABLE dsar_findings (
    finding_id     bigserial PRIMARY KEY,
    case_id        text NOT NULL,
    item_id        text NOT NULL REFERENCES candidate_items (item_id),
    source_ref     text NOT NULL,
    disposition    text NOT NULL CHECK (disposition IN ('disclose', 'mask_and_disclose', 'withhold_exempt')),
    original_value text NOT NULL,
    masked_value   text,
    rule_id        text NOT NULL,
    rule_text      text NOT NULL,
    judge_score    numeric(3, 2) CHECK (judge_score BETWEEN 0 AND 1),
    retries        smallint NOT NULL DEFAULT 0 CHECK (retries BETWEEN 0 AND 2),
    status         text NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending', 'passed', 'approved', 'edited', 'rejected')),
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX dsar_findings_case_idx ON dsar_findings (case_id);
-- One current finding per item; a Judge retry updates it. History lives in audit_trail.
CREATE UNIQUE INDEX dsar_findings_item_uq ON dsar_findings (case_id, item_id);

CREATE TABLE audit_trail (
    audit_id    bigserial PRIMARY KEY,
    case_id     text NOT NULL,
    event_type  text NOT NULL,             -- sql_query, redaction, guardrail, judge_retry, human_signoff, ...
    actor       text NOT NULL,
    detail      jsonb NOT NULL DEFAULT '{}'::jsonb,
    recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_trail_case_idx ON audit_trail (case_id);

-- Append-only: block row UPDATE/DELETE and TRUNCATE with triggers.
-- Privileges are also revoked from the app role (02_roles.sh).
CREATE FUNCTION audit_trail_block_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_trail is append-only: % is not allowed', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_trail_no_row_change
    BEFORE UPDATE OR DELETE ON audit_trail
    FOR EACH ROW EXECUTE FUNCTION audit_trail_block_change();

CREATE TRIGGER audit_trail_no_truncate
    BEFORE TRUNCATE ON audit_trail
    FOR EACH STATEMENT EXECUTE FUNCTION audit_trail_block_change();
