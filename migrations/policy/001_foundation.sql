-- TRUST-001 additive PostgreSQL authority. No destructive/down migration exists.
BEGIN;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'planeon_trust_owner') THEN
    CREATE ROLE planeon_trust_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'planeon_trust_migrator') THEN
    CREATE ROLE planeon_trust_migrator NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'planeon_trust_runtime') THEN
    CREATE ROLE planeon_trust_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'planeon_trust_audit_writer') THEN
    CREATE ROLE planeon_trust_audit_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolname IN ('planeon_trust_owner', 'planeon_trust_migrator', 'planeon_trust_runtime', 'planeon_trust_audit_writer')
      AND (r.rolcanlogin OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolinherit OR r.rolreplication OR r.rolbypassrls
        OR EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid))) THEN
    RAISE EXCEPTION 'a role of this schema exists with more rights than it may have';
  END IF;
END
$$;

CREATE SCHEMA policy AUTHORIZATION planeon_trust_owner;
GRANT USAGE ON SCHEMA policy TO planeon_trust_migrator, planeon_trust_runtime, planeon_trust_audit_writer;

CREATE TABLE policy.policy_bundle (
  organization_id text NOT NULL,
  policy_digest text NOT NULL CONSTRAINT policy_bundle_digest CHECK (policy_digest ~ '^sha256:[0-9a-f]{64}$'),
  policy_id text NOT NULL,
  bundle_version bigint NOT NULL CHECK (bundle_version > 0),
  state text NOT NULL CHECK (state IN ('ACTIVE', 'RETIRED', 'REVOKED')),
  signer_key_id text NOT NULL,
  effective_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  supersedes_policy_digest text CONSTRAINT policy_bundle_supersedes_digest
    CHECK (supersedes_policy_digest IS NULL OR supersedes_policy_digest ~ '^sha256:[0-9a-f]{64}$'),
  recorded_at timestamptz NOT NULL,
  PRIMARY KEY (organization_id, policy_digest),
  CHECK (effective_at < expires_at),
  CONSTRAINT policy_bundle_ends CHECK (expires_at < 'infinity')
);
-- An organization has one active policy at most, also when two are made active at the same time.
CREATE UNIQUE INDEX policy_bundle_one_active ON policy.policy_bundle (organization_id) WHERE state = 'ACTIVE';

CREATE TABLE policy.policy_decision (
  organization_id text NOT NULL,
  decision_id text NOT NULL,
  subject_digest text NOT NULL CONSTRAINT policy_decision_subject_digest CHECK (subject_digest ~ '^sha256:[0-9a-f]{64}$'),
  request_digest text NOT NULL CONSTRAINT policy_decision_request_digest CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
  policy_digest text NOT NULL,
  allowed boolean NOT NULL,
  reason_code text NOT NULL,
  obligation_ids jsonb NOT NULL CONSTRAINT policy_decision_obligations
    CHECK (jsonb_typeof(obligation_ids) = 'array' AND NOT jsonb_path_exists(obligation_ids, 'strict $[*] ? (@.type() <> "string")')),
  evaluated_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  outcome text NOT NULL GENERATED ALWAYS AS (CASE WHEN allowed THEN 'ALLOW' ELSE 'DENY' END) STORED,
  PRIMARY KEY (organization_id, decision_id),
  UNIQUE (organization_id, decision_id, subject_digest, request_digest, policy_digest, outcome, reason_code),
  FOREIGN KEY (organization_id, policy_digest) REFERENCES policy.policy_bundle (organization_id, policy_digest),
  CHECK (evaluated_at < expires_at),
  CONSTRAINT policy_decision_ends CHECK (expires_at < 'infinity')
);

CREATE TABLE policy.audit_record (
  organization_id text NOT NULL,
  audit_id text NOT NULL,
  decision_id text NOT NULL,
  subject_digest text NOT NULL,
  request_digest text NOT NULL,
  policy_digest text NOT NULL,
  outcome text NOT NULL CHECK (outcome IN ('ALLOW', 'DENY')),
  reason_code text NOT NULL,
  obligation_ids jsonb NOT NULL CONSTRAINT audit_record_obligations
    CHECK (jsonb_typeof(obligation_ids) = 'array' AND NOT jsonb_path_exists(obligation_ids, 'strict $[*] ? (@.type() <> "string")')),
  cache_hit boolean NOT NULL,
  recorded_at timestamptz NOT NULL,
  PRIMARY KEY (organization_id, audit_id),
  -- The record says what its decision says.
  CONSTRAINT audit_record_decision FOREIGN KEY (organization_id, decision_id, subject_digest, request_digest, policy_digest, outcome, reason_code)
    REFERENCES policy.policy_decision (organization_id, decision_id, subject_digest, request_digest, policy_digest, outcome, reason_code)
);

CREATE TABLE policy.outbox_event (
  organization_id text NOT NULL,
  event_id text NOT NULL,
  event_type text NOT NULL,
  classification text NOT NULL,
  aggregate_id text NOT NULL,
  aggregate_digest text NOT NULL CONSTRAINT outbox_event_aggregate_digest CHECK (aggregate_digest ~ '^sha256:[0-9a-f]{64}$'),
  recorded_at timestamptz NOT NULL,
  PRIMARY KEY (organization_id, event_id)
);

ALTER TABLE policy.policy_bundle OWNER TO planeon_trust_owner;
ALTER TABLE policy.policy_decision OWNER TO planeon_trust_owner;
ALTER TABLE policy.audit_record OWNER TO planeon_trust_owner;
ALTER TABLE policy.outbox_event OWNER TO planeon_trust_owner;

ALTER TABLE policy.policy_bundle ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy.policy_bundle FORCE ROW LEVEL SECURITY;
ALTER TABLE policy.policy_decision ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy.policy_decision FORCE ROW LEVEL SECURITY;
ALTER TABLE policy.audit_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy.audit_record FORCE ROW LEVEL SECURITY;
ALTER TABLE policy.outbox_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy.outbox_event FORCE ROW LEVEL SECURITY;

CREATE POLICY policy_bundle_tenant ON policy.policy_bundle
  USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''))
  WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));
CREATE POLICY policy_decision_tenant ON policy.policy_decision
  USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''))
  WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));
CREATE POLICY audit_record_tenant ON policy.audit_record
  USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''))
  WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));
CREATE POLICY outbox_event_tenant ON policy.outbox_event
  USING (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''))
  WITH CHECK (organization_id = NULLIF(current_setting('planeon.organization_id', true), ''));

CREATE FUNCTION policy.reject_append_only_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'append-only relation cannot be changed';
END
$$;

ALTER FUNCTION policy.reject_append_only_change() OWNER TO planeon_trust_owner;

CREATE FUNCTION policy.guard_policy_change() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'a policy is never deleted';
  END IF;
  IF OLD.state = 'REVOKED' AND NEW.state IS DISTINCT FROM 'REVOKED' THEN
    RAISE EXCEPTION 'a revoked policy stays revoked';
  END IF;
  -- The same rules signed again for a later end are the next version of the same digest: the row takes the new version.
  -- Six columns may change; every other one, also one that a later file adds, stays.
  IF OLD.state = 'ACTIVE' AND NEW.bundle_version = OLD.bundle_version + 1 AND NEW.supersedes_policy_digest = OLD.policy_digest
    AND NEW.expires_at > OLD.expires_at AND NEW.recorded_at >= OLD.recorded_at
    AND to_jsonb(NEW) - ARRAY['bundle_version', 'supersedes_policy_digest', 'signer_key_id', 'effective_at', 'expires_at', 'recorded_at']
      IS NOT DISTINCT FROM to_jsonb(OLD) - ARRAY['bundle_version', 'supersedes_policy_digest', 'signer_key_id', 'effective_at', 'expires_at', 'recorded_at'] THEN
    RETURN NEW;
  END IF;
  IF to_jsonb(NEW) - 'state' IS DISTINCT FROM to_jsonb(OLD) - 'state' THEN
    RAISE EXCEPTION 'only the state of a policy can change';
  END IF;
  RETURN NEW;
END
$$;

ALTER FUNCTION policy.guard_policy_change() OWNER TO planeon_trust_owner;

CREATE TRIGGER policy_bundle_guarded BEFORE UPDATE OR DELETE ON policy.policy_bundle
  FOR EACH ROW EXECUTE FUNCTION policy.guard_policy_change();
CREATE TRIGGER policy_decision_append_only BEFORE UPDATE OR DELETE ON policy.policy_decision
  FOR EACH ROW EXECUTE FUNCTION policy.reject_append_only_change();
CREATE TRIGGER audit_record_append_only BEFORE UPDATE OR DELETE ON policy.audit_record
  FOR EACH ROW EXECUTE FUNCTION policy.reject_append_only_change();
CREATE TRIGGER outbox_event_append_only BEFORE UPDATE OR DELETE ON policy.outbox_event
  FOR EACH ROW EXECUTE FUNCTION policy.reject_append_only_change();

REVOKE ALL ON SCHEMA policy FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA policy FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA policy FROM PUBLIC;

GRANT SELECT ON policy.policy_bundle TO planeon_trust_runtime;
GRANT SELECT, INSERT ON policy.policy_decision TO planeon_trust_runtime;
GRANT SELECT, INSERT ON policy.audit_record, policy.outbox_event TO planeon_trust_audit_writer;
GRANT SELECT, INSERT, UPDATE ON policy.policy_bundle TO planeon_trust_migrator;

-- After validating an admitted organization id, each application transaction
-- must execute: SELECT set_config('planeon.organization_id', $1, true);

COMMIT;
