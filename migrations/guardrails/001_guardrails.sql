BEGIN;

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'planeon_guardrail_owner') THEN
    CREATE ROLE planeon_guardrail_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'planeon_guardrail_migrator') THEN
    CREATE ROLE planeon_guardrail_migrator NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'planeon_guardrail_runtime') THEN
    CREATE ROLE planeon_guardrail_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'planeon_guardrail_evidence_writer') THEN
    CREATE ROLE planeon_guardrail_evidence_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolname IN ('planeon_guardrail_owner', 'planeon_guardrail_migrator', 'planeon_guardrail_runtime', 'planeon_guardrail_evidence_writer')
      AND (r.rolcanlogin OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolinherit OR r.rolreplication OR r.rolbypassrls
        OR EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid))) THEN
    RAISE EXCEPTION 'a role of this schema exists with more rights than it may have';
  END IF;
END
$roles$;

CREATE SCHEMA guardrails AUTHORIZATION planeon_guardrail_owner;
REVOKE ALL ON SCHEMA guardrails FROM PUBLIC;
GRANT USAGE ON SCHEMA guardrails TO planeon_guardrail_migrator, planeon_guardrail_runtime, planeon_guardrail_evidence_writer;

CREATE FUNCTION guardrails.current_organization_id()
RETURNS text
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $$
  SELECT NULLIF(current_setting('planeon.organization_id', true), '')
$$;
ALTER FUNCTION guardrails.current_organization_id() OWNER TO planeon_guardrail_owner;
REVOKE ALL ON FUNCTION guardrails.current_organization_id() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION guardrails.current_organization_id() TO planeon_guardrail_migrator, planeon_guardrail_runtime, planeon_guardrail_evidence_writer;

CREATE TABLE guardrails.profile_versions (
  organization_id text NOT NULL,
  profile_id text NOT NULL,
  profile_version text NOT NULL,
  profile_digest text NOT NULL CHECK (profile_digest ~ '^sha256:[0-9a-f]{64}$'),
  signer_key_id text NOT NULL,
  stage text NOT NULL CHECK (stage IN ('INPUT', 'OUTPUT', 'RUNTIME', 'STREAMING')),
  fail_mode text NOT NULL CHECK (fail_mode IN ('FAIL_CLOSED', 'FAIL_OPEN')),
  effective_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  supersedes_profile_digest text CHECK (supersedes_profile_digest IS NULL OR supersedes_profile_digest ~ '^sha256:[0-9a-f]{64}$'),
  recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
  PRIMARY KEY (organization_id, profile_id, profile_digest),
  UNIQUE (organization_id, profile_id, profile_version, profile_digest, stage),
  CHECK (effective_at < expires_at),
  CONSTRAINT profile_versions_ends CHECK (expires_at < 'infinity'),
  CHECK (fail_mode = 'FAIL_CLOSED' OR stage IN ('OUTPUT', 'STREAMING'))
);
ALTER TABLE guardrails.profile_versions OWNER TO planeon_guardrail_owner;

CREATE TABLE guardrails.profile_state_events (
  event_id text NOT NULL,
  organization_id text NOT NULL,
  profile_id text NOT NULL,
  profile_digest text NOT NULL CHECK (profile_digest ~ '^sha256:[0-9a-f]{64}$'),
  state text NOT NULL CHECK (state IN ('ACTIVE', 'SUPERSEDED', 'REVOKED', 'ROLLED_BACK')),
  reason_code text NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
  -- A profile can be revoked before it is stored; every other state names a stored one.
  stored_digest text GENERATED ALWAYS AS (CASE WHEN state <> 'REVOKED' THEN profile_digest END) STORED,
  PRIMARY KEY (organization_id, event_id),
  CONSTRAINT profile_state_events_profile FOREIGN KEY (organization_id, profile_id, stored_digest)
    REFERENCES guardrails.profile_versions (organization_id, profile_id, profile_digest)
);
ALTER TABLE guardrails.profile_state_events OWNER TO planeon_guardrail_owner;

CREATE TABLE guardrails.decisions (
  decision_id text NOT NULL,
  organization_id text NOT NULL,
  profile_id text NOT NULL,
  profile_version text NOT NULL,
  profile_digest text NOT NULL CHECK (profile_digest ~ '^sha256:[0-9a-f]{64}$'),
  stage text NOT NULL CHECK (stage IN ('INPUT', 'OUTPUT', 'RUNTIME', 'STREAMING')),
  content_digest text NOT NULL CHECK (content_digest ~ '^sha256:[0-9a-f]{64}$'),
  content_bytes bigint NOT NULL CHECK (content_bytes BETWEEN 0 AND 1048576),
  outcome text NOT NULL CHECK (outcome IN ('ALLOW', 'DENY', 'REDACT', 'QUARANTINE', 'ERROR_FAIL_CLOSED', 'ERROR_FAIL_OPEN')),
  reason_code text NOT NULL,
  degraded boolean NOT NULL,
  released boolean NOT NULL,
  evidence_id text NOT NULL,
  evaluated_at timestamptz NOT NULL,
  evidence_result text NOT NULL GENERATED ALWAYS AS (CASE outcome WHEN 'ALLOW' THEN 'PASS' WHEN 'REDACT' THEN 'WARN' ELSE 'FAIL' END) STORED,
  PRIMARY KEY (organization_id, decision_id),
  UNIQUE (organization_id, evidence_id),
  UNIQUE (organization_id, decision_id, evidence_id, profile_digest, evidence_result),
  CHECK (released = (outcome IN ('ALLOW', 'REDACT'))),
  CONSTRAINT decisions_profile FOREIGN KEY (organization_id, profile_id, profile_version, profile_digest, stage)
    REFERENCES guardrails.profile_versions (organization_id, profile_id, profile_version, profile_digest, stage)
);
ALTER TABLE guardrails.decisions OWNER TO planeon_guardrail_owner;

CREATE TABLE guardrails.evidence_outbox (
  evidence_id text NOT NULL,
  organization_id text NOT NULL,
  decision_id text NOT NULL,
  record_state text NOT NULL CHECK (record_state = 'RECEIVED'),
  axis text NOT NULL CHECK (axis = 'SECURITY'),
  result text NOT NULL CHECK (result IN ('PASS', 'WARN', 'FAIL')),
  evidence_digest text NOT NULL CHECK (evidence_digest ~ '^sha256:[0-9a-f]{64}$'),
  provenance_digest text NOT NULL CHECK (provenance_digest ~ '^sha256:[0-9a-f]{64}$'),
  campaign_generated boolean NOT NULL CHECK (campaign_generated = false),
  collected_at timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  dispatched_at timestamptz, -- stays empty: the rows are append-only
  PRIMARY KEY (organization_id, evidence_id),
  UNIQUE (organization_id, decision_id),
  CONSTRAINT evidence_outbox_ends CHECK (collected_at < valid_until AND valid_until < 'infinity'),
  -- The evidence names its own decision, that decision's profile and its result.
  CONSTRAINT evidence_outbox_decision FOREIGN KEY (organization_id, decision_id, evidence_id, provenance_digest, result)
    REFERENCES guardrails.decisions (organization_id, decision_id, evidence_id, profile_digest, evidence_result)
);
ALTER TABLE guardrails.evidence_outbox OWNER TO planeon_guardrail_owner;

CREATE FUNCTION guardrails.reject_append_only_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'append-only relation cannot be changed';
END
$$;
ALTER FUNCTION guardrails.reject_append_only_change() OWNER TO planeon_guardrail_owner;

CREATE FUNCTION guardrails.guard_profile_state() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  -- Two writers of one profile wait for each other, and the second one sees what the first one wrote.
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN RAISE EXCEPTION 'a profile state is written under read committed alone'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array('guardrails.profile_state', NEW.organization_id, NEW.profile_id)::text, 0));
  IF NEW.state IS DISTINCT FROM 'REVOKED' AND EXISTS (SELECT 1 FROM guardrails.profile_state_events e
      WHERE (e.organization_id, e.profile_id, e.profile_digest, e.state) = (NEW.organization_id, NEW.profile_id, NEW.profile_digest, 'REVOKED')) THEN
    RAISE EXCEPTION 'a revoked profile stays revoked';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION guardrails.guard_profile_state() OWNER TO planeon_guardrail_owner;
REVOKE ALL ON FUNCTION guardrails.guard_profile_state() FROM PUBLIC;
CREATE TRIGGER profile_state_events_guarded BEFORE INSERT ON guardrails.profile_state_events
  FOR EACH ROW EXECUTE FUNCTION guardrails.guard_profile_state();

CREATE TRIGGER profile_versions_append_only BEFORE UPDATE OR DELETE ON guardrails.profile_versions
  FOR EACH ROW EXECUTE FUNCTION guardrails.reject_append_only_change();
CREATE TRIGGER profile_state_events_append_only BEFORE UPDATE OR DELETE ON guardrails.profile_state_events
  FOR EACH ROW EXECUTE FUNCTION guardrails.reject_append_only_change();
CREATE TRIGGER decisions_append_only BEFORE UPDATE OR DELETE ON guardrails.decisions
  FOR EACH ROW EXECUTE FUNCTION guardrails.reject_append_only_change();
CREATE TRIGGER evidence_outbox_append_only BEFORE UPDATE OR DELETE ON guardrails.evidence_outbox
  FOR EACH ROW EXECUTE FUNCTION guardrails.reject_append_only_change();
REVOKE ALL ON FUNCTION guardrails.reject_append_only_change() FROM PUBLIC;

ALTER TABLE guardrails.profile_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE guardrails.profile_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE guardrails.profile_state_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE guardrails.profile_state_events FORCE ROW LEVEL SECURITY;
ALTER TABLE guardrails.decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE guardrails.decisions FORCE ROW LEVEL SECURITY;
ALTER TABLE guardrails.evidence_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE guardrails.evidence_outbox FORCE ROW LEVEL SECURITY;

CREATE POLICY profile_versions_tenant ON guardrails.profile_versions
  USING (organization_id = guardrails.current_organization_id())
  WITH CHECK (organization_id = guardrails.current_organization_id());
CREATE POLICY profile_state_events_tenant ON guardrails.profile_state_events
  USING (organization_id = guardrails.current_organization_id())
  WITH CHECK (organization_id = guardrails.current_organization_id());
CREATE POLICY decisions_tenant ON guardrails.decisions
  USING (organization_id = guardrails.current_organization_id())
  WITH CHECK (organization_id = guardrails.current_organization_id());
CREATE POLICY evidence_outbox_tenant ON guardrails.evidence_outbox
  USING (organization_id = guardrails.current_organization_id())
  WITH CHECK (organization_id = guardrails.current_organization_id());

REVOKE ALL ON ALL TABLES IN SCHEMA guardrails FROM PUBLIC;
GRANT SELECT, INSERT ON guardrails.profile_versions, guardrails.profile_state_events TO planeon_guardrail_migrator;
GRANT SELECT, INSERT ON guardrails.decisions TO planeon_guardrail_runtime;
GRANT SELECT, INSERT ON guardrails.evidence_outbox TO planeon_guardrail_evidence_writer;
REVOKE UPDATE, DELETE, TRUNCATE ON guardrails.profile_versions, guardrails.profile_state_events, guardrails.decisions, guardrails.evidence_outbox FROM planeon_guardrail_migrator, planeon_guardrail_runtime, planeon_guardrail_evidence_writer;

COMMIT;
