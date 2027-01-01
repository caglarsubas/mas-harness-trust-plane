-- TRUST-OBS-001 additive PostgreSQL contract. No destructive rollback exists.
BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'planeon_usage_owner') THEN
        CREATE ROLE planeon_usage_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'planeon_usage_migrator') THEN
        CREATE ROLE planeon_usage_migrator NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'planeon_usage_runtime') THEN
        CREATE ROLE planeon_usage_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'planeon_usage_audit_reader') THEN
        CREATE ROLE planeon_usage_audit_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolname IN ('planeon_usage_owner', 'planeon_usage_migrator', 'planeon_usage_runtime', 'planeon_usage_audit_reader')
        AND (r.rolcanlogin OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolinherit OR r.rolreplication OR r.rolbypassrls
          OR EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid))) THEN
      RAISE EXCEPTION 'a role of this schema exists with more rights than it may have';
    END IF;
END
$$;

CREATE SCHEMA usage AUTHORIZATION planeon_usage_owner;
GRANT USAGE ON SCHEMA usage TO planeon_usage_migrator, planeon_usage_runtime, planeon_usage_audit_reader;

CREATE TABLE usage.budget_definition (
    organization_id text NOT NULL,
    budget_id text NOT NULL,
    budget_digest text NOT NULL CHECK (budget_digest ~ '^sha256:[0-9a-f]{64}$'),
    scope_type text NOT NULL CHECK (scope_type IN ('TENANT', 'PROFILE', 'ROUTE', 'WORKFLOW')),
    scope_id text NOT NULL,
    enforcement text NOT NULL CHECK (enforcement IN ('HARD', 'ADVISORY')),
    limits_json jsonb NOT NULL CONSTRAINT budget_definition_limits_json
        CHECK (jsonb_typeof(limits_json) = 'object' AND limits_json <> '{}' AND NOT jsonb_path_exists(limits_json, 'strict $.* ? (@.type() <> "number" || @ < 0)')),
    window_epoch timestamptz NOT NULL,
    window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 60 AND 31536000),
    warning_threshold_basis_points integer NOT NULL CHECK (warning_threshold_basis_points BETWEEN 1 AND 9999),
    reservation_ttl_seconds integer NOT NULL CHECK (reservation_ttl_seconds BETWEEN 1 AND 3600),
    retention_windows integer NOT NULL CHECK (retention_windows BETWEEN 1 AND 366),
    enabled boolean NOT NULL,
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, budget_id),
    UNIQUE (organization_id, budget_digest),
    UNIQUE (organization_id, budget_id, budget_digest, scope_type, scope_id)
);

CREATE TABLE usage.reservation (
    organization_id text NOT NULL,
    reservation_id text NOT NULL,
    budget_id text NOT NULL,
    budget_digest text NOT NULL CHECK (budget_digest ~ '^sha256:[0-9a-f]{64}$'),
    subject_digest text NOT NULL CHECK (subject_digest ~ '^sha256:[0-9a-f]{64}$'),
    operation_id text NOT NULL,
    scope_type text NOT NULL CHECK (scope_type IN ('TENANT', 'PROFILE', 'ROUTE', 'WORKFLOW')),
    scope_id text NOT NULL,
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    idempotency_key_digest text NOT NULL CHECK (idempotency_key_digest ~ '^sha256:[0-9a-f]{64}$'),
    requested_json jsonb NOT NULL CONSTRAINT reservation_requested_json
        CHECK (jsonb_typeof(requested_json) = 'object' AND requested_json <> '{}' AND NOT jsonb_path_exists(requested_json, 'strict $.* ? (@.type() <> "number" || @ < 0)')),
    window_index bigint NOT NULL CHECK (window_index >= 0),
    window_start timestamptz NOT NULL,
    window_end timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, reservation_id),
    UNIQUE (organization_id, idempotency_key_digest),
    UNIQUE (organization_id, reservation_id, budget_id, budget_digest, scope_type, scope_id, operation_id, window_index),
    CONSTRAINT reservation_times CHECK (window_start <= created_at AND created_at < expires_at AND expires_at <= window_end AND window_end < 'infinity'),
    CONSTRAINT reservation_budget FOREIGN KEY (organization_id, budget_id, budget_digest, scope_type, scope_id)
        REFERENCES usage.budget_definition (organization_id, budget_id, budget_digest, scope_type, scope_id)
);

CREATE TABLE usage.reservation_transition (
    organization_id text NOT NULL,
    transition_id text NOT NULL,
    reservation_id text NOT NULL,
    state text NOT NULL CHECK (state IN ('COMMITTED', 'RELEASED', 'EXPIRED')),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    idempotency_key_digest text NOT NULL CHECK (idempotency_key_digest ~ '^sha256:[0-9a-f]{64}$'),
    observed_json jsonb NOT NULL CONSTRAINT reservation_transition_observed_json
        CHECK (jsonb_typeof(observed_json) = 'object' AND observed_json <> '{}' AND NOT jsonb_path_exists(observed_json, 'strict $.* ? (@.type() <> "number" || @ < 0)')),
    reason_code text NOT NULL,
    occurred_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, transition_id),
    -- Only a commit uses something.
    CONSTRAINT reservation_transition_unused CHECK (state = 'COMMITTED' OR NOT jsonb_path_exists(observed_json, 'strict $.* ? (@ > 0)')),
    UNIQUE (organization_id, reservation_id),
    UNIQUE (organization_id, state, idempotency_key_digest),
    UNIQUE (organization_id, reservation_id, state, observed_json),
    FOREIGN KEY (organization_id, reservation_id) REFERENCES usage.reservation (organization_id, reservation_id)
);

CREATE TABLE usage.usage_entry (
    organization_id text NOT NULL,
    usage_entry_id text NOT NULL,
    reservation_id text NOT NULL,
    budget_id text NOT NULL,
    budget_digest text NOT NULL CHECK (budget_digest ~ '^sha256:[0-9a-f]{64}$'),
    scope_type text NOT NULL CHECK (scope_type IN ('TENANT', 'PROFILE', 'ROUTE', 'WORKFLOW')),
    scope_id text NOT NULL,
    operation_id text NOT NULL,
    dimensions_json jsonb NOT NULL CONSTRAINT usage_entry_dimensions_json
        CHECK (jsonb_typeof(dimensions_json) = 'object' AND dimensions_json <> '{}' AND NOT jsonb_path_exists(dimensions_json, 'strict $.* ? (@.type() <> "number" || @ < 0)')),
    window_index bigint NOT NULL CHECK (window_index >= 0),
    recorded_at timestamptz NOT NULL,
    reservation_state text NOT NULL GENERATED ALWAYS AS ('COMMITTED') STORED,
    PRIMARY KEY (organization_id, usage_entry_id),
    UNIQUE (organization_id, reservation_id),
    CONSTRAINT usage_entry_reservation FOREIGN KEY (organization_id, reservation_id, budget_id, budget_digest, scope_type, scope_id, operation_id, window_index)
        REFERENCES usage.reservation (organization_id, reservation_id, budget_id, budget_digest, scope_type, scope_id, operation_id, window_index),
    -- An entry exists only for a committed reservation, with the amounts of that commit.
    CONSTRAINT usage_entry_commit FOREIGN KEY (organization_id, reservation_id, reservation_state, dimensions_json)
        REFERENCES usage.reservation_transition (organization_id, reservation_id, state, observed_json)
);

CREATE TABLE usage.aggregate_snapshot (
    organization_id text NOT NULL,
    aggregate_id text NOT NULL,
    budget_id text NOT NULL,
    window_index bigint NOT NULL CHECK (window_index >= 0),
    revision bigint NOT NULL CHECK (revision >= 1),
    committed_json jsonb NOT NULL CONSTRAINT aggregate_snapshot_committed_json
        CHECK (jsonb_typeof(committed_json) = 'object' AND committed_json <> '{}' AND NOT jsonb_path_exists(committed_json, 'strict $.* ? (@.type() <> "number" || @ < 0)')),
    reserved_json jsonb NOT NULL CONSTRAINT aggregate_snapshot_reserved_json
        CHECK (jsonb_typeof(reserved_json) = 'object' AND reserved_json <> '{}' AND NOT jsonb_path_exists(reserved_json, 'strict $.* ? (@.type() <> "number" || @ < 0)')),
    aggregate_digest text NOT NULL CHECK (aggregate_digest ~ '^sha256:[0-9a-f]{64}$'),
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, aggregate_id),
    UNIQUE (organization_id, budget_id, window_index, revision),
    CONSTRAINT aggregate_snapshot_budget FOREIGN KEY (organization_id, budget_id) REFERENCES usage.budget_definition (organization_id, budget_id)
);

CREATE TABLE usage.reconciliation_finding (
    organization_id text NOT NULL,
    finding_id text NOT NULL,
    budget_id text NOT NULL,
    window_index bigint NOT NULL CHECK (window_index >= 0),
    expected_digest text NOT NULL CHECK (expected_digest ~ '^sha256:[0-9a-f]{64}$'),
    observed_digest text NOT NULL CHECK (observed_digest ~ '^sha256:[0-9a-f]{64}$'),
    status text NOT NULL CHECK (status IN ('MATCH', 'MISMATCH')),
    recorded_at timestamptz NOT NULL,
    -- The id is made from the result, so the same result at another time has the same id.
    PRIMARY KEY (organization_id, finding_id, recorded_at),
    CONSTRAINT reconciliation_finding_status_fits CHECK ((status = 'MATCH') = (expected_digest = observed_digest)),
    CONSTRAINT reconciliation_finding_budget FOREIGN KEY (organization_id, budget_id) REFERENCES usage.budget_definition (organization_id, budget_id)
);

CREATE TABLE usage.retention_finding (
    organization_id text NOT NULL,
    finding_id text NOT NULL,
    budget_id text NOT NULL,
    cutoff_window_index bigint NOT NULL,
    history_digest text NOT NULL CHECK (history_digest ~ '^sha256:[0-9a-f]{64}$'),
    status text NOT NULL CHECK (status IN ('RETENTION_DUE', 'NOT_DUE')),
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, finding_id, recorded_at),
    -- In a budget's first windows the cutoff lies before window 0, where nothing can be due.
    CONSTRAINT retention_finding_status_fits CHECK (cutoff_window_index >= 0 OR status = 'NOT_DUE'),
    CONSTRAINT retention_finding_budget FOREIGN KEY (organization_id, budget_id) REFERENCES usage.budget_definition (organization_id, budget_id)
);

CREATE TABLE usage.audit_record (
    organization_id text NOT NULL,
    audit_id text NOT NULL,
    subject_digest text NOT NULL CHECK (subject_digest ~ '^sha256:[0-9a-f]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    reason_code text,
    event_type text,
    aggregate_id text,
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, audit_id),
    -- A refusal has its reason; a success has its event and the record that it is about.
    CONSTRAINT audit_record_one_form CHECK (
        (reason_code IS NOT NULL AND event_type IS NULL AND aggregate_id IS NULL) OR (reason_code IS NULL AND event_type IS NOT NULL AND aggregate_id IS NOT NULL))
);

CREATE TABLE usage.outbox_event (
    organization_id text NOT NULL,
    event_id text NOT NULL,
    event_type text NOT NULL,
    aggregate_id text NOT NULL,
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, event_id)
);

ALTER TABLE usage.budget_definition OWNER TO planeon_usage_owner;
ALTER TABLE usage.reservation OWNER TO planeon_usage_owner;
ALTER TABLE usage.reservation_transition OWNER TO planeon_usage_owner;
ALTER TABLE usage.usage_entry OWNER TO planeon_usage_owner;
ALTER TABLE usage.aggregate_snapshot OWNER TO planeon_usage_owner;
ALTER TABLE usage.reconciliation_finding OWNER TO planeon_usage_owner;
ALTER TABLE usage.retention_finding OWNER TO planeon_usage_owner;
ALTER TABLE usage.audit_record OWNER TO planeon_usage_owner;
ALTER TABLE usage.outbox_event OWNER TO planeon_usage_owner;

CREATE FUNCTION usage.reject_authoritative_mutation() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'usage authoritative records are append-only';
END;
$$;

ALTER FUNCTION usage.reject_authoritative_mutation() OWNER TO planeon_usage_owner;

CREATE TRIGGER budget_definition_append_only BEFORE UPDATE OR DELETE ON usage.budget_definition FOR EACH ROW EXECUTE FUNCTION usage.reject_authoritative_mutation();
CREATE TRIGGER reservation_append_only BEFORE UPDATE OR DELETE ON usage.reservation FOR EACH ROW EXECUTE FUNCTION usage.reject_authoritative_mutation();
CREATE TRIGGER reservation_transition_append_only BEFORE UPDATE OR DELETE ON usage.reservation_transition FOR EACH ROW EXECUTE FUNCTION usage.reject_authoritative_mutation();
CREATE TRIGGER usage_entry_append_only BEFORE UPDATE OR DELETE ON usage.usage_entry FOR EACH ROW EXECUTE FUNCTION usage.reject_authoritative_mutation();
CREATE TRIGGER aggregate_snapshot_append_only BEFORE UPDATE OR DELETE ON usage.aggregate_snapshot FOR EACH ROW EXECUTE FUNCTION usage.reject_authoritative_mutation();
CREATE TRIGGER reconciliation_finding_append_only BEFORE UPDATE OR DELETE ON usage.reconciliation_finding FOR EACH ROW EXECUTE FUNCTION usage.reject_authoritative_mutation();
CREATE TRIGGER retention_finding_append_only BEFORE UPDATE OR DELETE ON usage.retention_finding FOR EACH ROW EXECUTE FUNCTION usage.reject_authoritative_mutation();
CREATE TRIGGER audit_record_append_only BEFORE UPDATE OR DELETE ON usage.audit_record FOR EACH ROW EXECUTE FUNCTION usage.reject_authoritative_mutation();
CREATE TRIGGER outbox_event_append_only BEFORE UPDATE OR DELETE ON usage.outbox_event FOR EACH ROW EXECUTE FUNCTION usage.reject_authoritative_mutation();

ALTER TABLE usage.budget_definition ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage.budget_definition FORCE ROW LEVEL SECURITY;
ALTER TABLE usage.reservation ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage.reservation FORCE ROW LEVEL SECURITY;
ALTER TABLE usage.reservation_transition ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage.reservation_transition FORCE ROW LEVEL SECURITY;
ALTER TABLE usage.usage_entry ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage.usage_entry FORCE ROW LEVEL SECURITY;
ALTER TABLE usage.aggregate_snapshot ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage.aggregate_snapshot FORCE ROW LEVEL SECURITY;
ALTER TABLE usage.reconciliation_finding ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage.reconciliation_finding FORCE ROW LEVEL SECURITY;
ALTER TABLE usage.retention_finding ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage.retention_finding FORCE ROW LEVEL SECURITY;
ALTER TABLE usage.audit_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage.audit_record FORCE ROW LEVEL SECURITY;
ALTER TABLE usage.outbox_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage.outbox_event FORCE ROW LEVEL SECURITY;

CREATE POLICY budget_tenant ON usage.budget_definition USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), '')) WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));
CREATE POLICY reservation_tenant ON usage.reservation USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), '')) WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));
CREATE POLICY transition_tenant ON usage.reservation_transition USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), '')) WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));
CREATE POLICY usage_entry_tenant ON usage.usage_entry USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), '')) WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));
CREATE POLICY aggregate_tenant ON usage.aggregate_snapshot USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), '')) WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));
CREATE POLICY reconciliation_tenant ON usage.reconciliation_finding USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), '')) WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));
CREATE POLICY retention_tenant ON usage.retention_finding USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), '')) WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));
CREATE POLICY audit_tenant ON usage.audit_record USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), '')) WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));
CREATE POLICY outbox_tenant ON usage.outbox_event USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), '')) WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));

REVOKE ALL ON SCHEMA usage FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA usage FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA usage FROM PUBLIC;

-- The application begins every transaction with:
-- SELECT set_config('planeon.organization_id', validated_organization_id, true);
GRANT SELECT, INSERT ON usage.budget_definition, usage.reservation, usage.reservation_transition, usage.usage_entry, usage.aggregate_snapshot, usage.reconciliation_finding, usage.retention_finding, usage.audit_record, usage.outbox_event TO planeon_usage_runtime;
GRANT SELECT ON usage.audit_record, usage.outbox_event, usage.reconciliation_finding, usage.retention_finding TO planeon_usage_audit_reader;

COMMIT;
