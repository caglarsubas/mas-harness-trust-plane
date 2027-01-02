-- Calls that the three migrations must refuse, and the right calls beside them.
-- Only for a throw-away database, after all migrations. Every call is undone; the file ends in an error if one is not answered as wanted.
CREATE SCHEMA calls;
CREATE TABLE calls.outcome (label text PRIMARY KEY, wanted text NOT NULL, got text NOT NULL);
GRANT USAGE ON SCHEMA calls TO PUBLIC;
-- A second schema, for calls under other settings.
CREATE SCHEMA other;
GRANT USAGE ON SCHEMA other TO PUBLIC;
CREATE FUNCTION other.never(text, text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$ SELECT false $$;
CREATE OPERATOR other.= (LEFTARG = text, RIGHTARG = text, FUNCTION = other.never);

CREATE FUNCTION calls.d(value text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT 'sha256:' || encode(sha256(value::bytea), 'hex') $$;
CREATE FUNCTION calls.role(short text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
SELECT CASE split_part(short, '-', 1) WHEN 'policy' THEN 'planeon_trust_' WHEN 'guard' THEN 'planeon_guardrail_' WHEN 'usage' THEN 'planeon_usage_' END || split_part(short, '-', 2)
$$;
-- A right row of each table, without its organization. "d:x" stands for the digest of x.
CREATE FUNCTION calls.base(of_table text) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
SELECT CASE of_table
WHEN 'policy.policy_bundle' THEN '{"policy_digest": "d:p1", "policy_id": "policy.x", "bundle_version": 1, "state": "ACTIVE", "signer_key_id": "key.1", "effective_at": "2026-01-01T00:00:00Z", "expires_at": "2027-01-01T00:00:00Z", "recorded_at": "2026-01-01T00:00:00Z"}'
WHEN 'policy.policy_decision' THEN '{"decision_id": "decision.2", "subject_digest": "d:s", "request_digest": "d:r", "policy_digest": "d:p1", "allowed": true, "reason_code": "ALLOW", "obligation_ids": ["obligation.log"], "evaluated_at": "2026-01-02T00:00:00Z", "expires_at": "2026-01-02T00:00:30Z"}'
WHEN 'policy.audit_record' THEN '{"audit_id": "audit.2", "decision_id": "decision.1", "subject_digest": "d:s", "request_digest": "d:r", "policy_digest": "d:p1", "outcome": "ALLOW", "reason_code": "ALLOW", "obligation_ids": ["obligation.log"], "cache_hit": false, "recorded_at": "2026-01-02T00:00:00Z"}'
WHEN 'policy.outbox_event' THEN '{"event_id": "outbox.2", "event_type": "planeon.trust.policy-decision.recorded.v1alpha1", "classification": "INTERNAL", "aggregate_id": "decision.1", "aggregate_digest": "d:x", "recorded_at": "2026-01-02T00:00:00Z"}'
WHEN 'guardrails.profile_versions' THEN '{"profile_id": "profile.x", "profile_version": "1.0.0", "profile_digest": "d:g1", "signer_key_id": "key.1", "stage": "INPUT", "fail_mode": "FAIL_CLOSED", "effective_at": "2026-01-01T00:00:00Z", "expires_at": "2027-01-01T00:00:00Z"}'
WHEN 'guardrails.profile_state_events' THEN '{"event_id": "event.2", "profile_id": "profile.x", "profile_digest": "d:g1", "state": "ACTIVE", "reason_code": "TEST"}'
WHEN 'guardrails.decisions' THEN '{"decision_id": "decision.guardrail.3", "profile_id": "profile.x", "profile_version": "1.0.0", "profile_digest": "d:g1", "stage": "INPUT", "content_digest": "d:c", "content_bytes": 10, "outcome": "ALLOW", "reason_code": "TEST", "degraded": false, "released": true, "evidence_id": "evidence.guardrail.3", "evaluated_at": "2026-01-02T00:00:00Z"}'
WHEN 'guardrails.evidence_outbox' THEN '{"evidence_id": "evidence.guardrail.2", "decision_id": "decision.guardrail.2", "record_state": "RECEIVED", "axis": "SECURITY", "result": "PASS", "evidence_digest": "d:e", "provenance_digest": "d:g1", "campaign_generated": false, "collected_at": "2026-01-02T00:00:00Z", "valid_until": "2027-01-01T00:00:00Z"}'
WHEN 'usage.budget_definition' THEN '{"budget_id": "budget.2", "budget_digest": "d:b2", "scope_type": "TENANT", "scope_id": "org", "enforcement": "HARD", "limits_json": {"modelTokens": 100}, "window_epoch": "2026-01-01T00:00:00Z", "window_seconds": 3600, "warning_threshold_basis_points": 8000, "reservation_ttl_seconds": 300, "retention_windows": 12, "enabled": true, "recorded_at": "2026-01-01T00:00:00Z"}'
WHEN 'usage.reservation' THEN '{"reservation_id": "res.9", "budget_id": "budget.1", "budget_digest": "d:b1", "subject_digest": "d:s", "operation_id": "operation.1", "scope_type": "TENANT", "scope_id": "org", "request_digest": "d:q9", "idempotency_key_digest": "d:k9", "requested_json": {"modelTokens": 10}, "window_index": 0, "window_start": "2026-01-01T00:00:00Z", "window_end": "2026-01-01T01:00:00Z", "expires_at": "2026-01-01T00:05:00Z", "created_at": "2026-01-01T00:00:00Z"}'
WHEN 'usage.reservation_transition' THEN '{"transition_id": "transition.9", "reservation_id": "res.4", "state": "COMMITTED", "request_digest": "d:t9", "idempotency_key_digest": "d:tk9", "observed_json": {"modelTokens": 5}, "reason_code": "TEST", "occurred_at": "2026-01-01T00:01:00Z"}'
WHEN 'usage.usage_entry' THEN '{"usage_entry_id": "usage.2", "reservation_id": "res.2", "budget_id": "budget.1", "budget_digest": "d:b1", "scope_type": "TENANT", "scope_id": "org", "operation_id": "operation.1", "dimensions_json": {"modelTokens": 5}, "window_index": 0, "recorded_at": "2026-01-01T00:01:00Z"}'
WHEN 'usage.aggregate_snapshot' THEN '{"aggregate_id": "aggregate.2", "budget_id": "budget.1", "window_index": 0, "revision": 2, "committed_json": {"modelTokens": 5}, "reserved_json": {"modelTokens": 0}, "aggregate_digest": "d:a", "recorded_at": "2026-01-01T00:01:00Z"}'
WHEN 'usage.reconciliation_finding' THEN '{"finding_id": "recon.1", "budget_id": "budget.1", "window_index": 0, "expected_digest": "d:m", "observed_digest": "d:m", "status": "MATCH", "recorded_at": "2026-01-01T00:03:00Z"}'
WHEN 'usage.retention_finding' THEN '{"finding_id": "retain.1", "budget_id": "budget.1", "cutoff_window_index": 3, "history_digest": "d:h", "status": "NOT_DUE", "recorded_at": "2026-01-01T00:03:00Z"}'
WHEN 'usage.audit_record' THEN '{"audit_id": "audit.2", "subject_digest": "d:s", "request_digest": "d:q", "reason_code": "BUDGET_EXCEEDED", "recorded_at": "2026-01-01T00:01:00Z"}'
WHEN 'usage.outbox_event' THEN '{"event_id": "outbox.2", "event_type": "usage.committed.v1", "aggregate_id": "usage.1", "request_digest": "d:q", "recorded_at": "2026-01-01T00:01:00Z"}'
END::jsonb
$$;
-- One row: the right one with a change. Null is an empty value; the text "JSON NULL" is a JSON value that is null.
CREATE FUNCTION calls.put(into_table text, change jsonb) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    v jsonb := jsonb_build_object('organization_id', current_setting('planeon.organization_id')) || calls.base(into_table) || change;
    names text; vals text;
BEGIN
    SELECT string_agg(format('%I', key), ', '), string_agg(CASE WHEN value = '"JSON NULL"' THEN '''null''::jsonb' ELSE format('%I', key) END, ', '),
        jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'string' AND value #>> '{}' LIKE 'd:%' THEN to_jsonb(calls.d(value #>> '{}')) WHEN value = '"JSON NULL"' THEN 'null' ELSE value END)
        INTO names, vals, v FROM jsonb_each(v);
    EXECUTE format('INSERT INTO %s (%s) SELECT %s FROM jsonb_populate_record(NULL::%s, $1)', into_table, names, vals, into_table) USING v;
END
$$;
CREATE FUNCTION calls.counted(query text, wanted bigint) RETURNS void LANGUAGE plpgsql AS $$
DECLARE n bigint;
BEGIN
    EXECUTE query INTO n;
    IF n IS DISTINCT FROM wanted THEN RAISE EXCEPTION 'counted % in place of %', n, wanted; END IF;
END
$$;
-- Steps: "ROLE ORGANIZATION TABLE {change}" writes a row; "ROLE ORGANIZATION = SQL" runs it. Wanted: ok, the name of the refusing rule, or the message.
CREATE FUNCTION calls.try(label text, wanted text, VARIADIC steps text[]) RETURNS void LANGUAGE plpgsql AS $$
DECLARE step text; part text[]; said text; rule text;
BEGIN
    BEGIN
        FOREACH step IN ARRAY steps LOOP
            part := regexp_match(step, '^(\S+) (\S+) (\S+) (.*)$');
            EXECUTE format('SET LOCAL ROLE %I', calls.role(part[1]));
            PERFORM set_config('planeon.organization_id', 'org.' || part[2], true);
            IF part[3] = '=' THEN EXECUTE part[4]; ELSE PERFORM calls.put(part[3], part[4]::jsonb); END IF;
        END LOOP;
        RAISE EXCEPTION 'ok';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS said = MESSAGE_TEXT, rule = CONSTRAINT_NAME;
    END;
    INSERT INTO calls.outcome VALUES (label, wanted, COALESCE(NULLIF(rule, ''), said));
END
$$;

-- The rows that the calls stand on, written by the all-powerful user: two organizations with the same ids.
DO $$
DECLARE org text; n int;
BEGIN
    FOREACH org IN ARRAY ARRAY['org.a', 'org.b'] LOOP
        PERFORM set_config('planeon.organization_id', org, true);
        PERFORM calls.put('policy.policy_bundle', '{}');
        PERFORM calls.put('guardrails.profile_versions', '{}');
        PERFORM calls.put('usage.budget_definition', '{"budget_id": "budget.1", "budget_digest": "d:b1"}');
    END LOOP;
    -- another organization has revoked a profile with the same id and digest
    PERFORM set_config('planeon.organization_id', 'org.d', true);
    PERFORM calls.put('guardrails.profile_versions', '{}');
    PERFORM calls.put('guardrails.profile_state_events', '{"state": "REVOKED"}');
    PERFORM set_config('planeon.organization_id', 'org.a', true);
    PERFORM calls.put('policy.policy_decision', '{"decision_id": "decision.1"}');
    PERFORM calls.put('policy.audit_record', '{"audit_id": "audit.1"}');
    PERFORM calls.put('policy.outbox_event', '{"event_id": "outbox.1"}');
    PERFORM calls.put('guardrails.profile_state_events', '{"event_id": "event.1"}');
    PERFORM calls.put('guardrails.decisions', '{"decision_id": "decision.guardrail.1", "evidence_id": "evidence.guardrail.1"}');
    PERFORM calls.put('guardrails.decisions', '{"decision_id": "decision.guardrail.2", "evidence_id": "evidence.guardrail.2"}');
    PERFORM calls.put('guardrails.evidence_outbox', '{"decision_id": "decision.guardrail.1", "evidence_id": "evidence.guardrail.1"}');
    FOR n IN 1..4 LOOP
        PERFORM calls.put('usage.reservation', jsonb_build_object('reservation_id', 'res.' || n, 'request_digest', 'd:q' || n, 'idempotency_key_digest', 'd:k' || n));
    END LOOP;
    -- 1 and 2 are committed, 3 is released, 4 is open; only 1 has its entry
    FOR n IN 1..3 LOOP
        PERFORM calls.put('usage.reservation_transition', jsonb_build_object('transition_id', 'transition.' || n, 'reservation_id', 'res.' || n,
            'state', CASE n WHEN 3 THEN 'RELEASED' ELSE 'COMMITTED' END, 'request_digest', 'd:t' || n, 'idempotency_key_digest', 'd:tk' || n,
            'observed_json', jsonb_build_object('modelTokens', CASE n WHEN 3 THEN 0 ELSE 5 END)));
    END LOOP;
    PERFORM calls.put('usage.usage_entry', '{"usage_entry_id": "usage.1", "reservation_id": "res.1"}');
    PERFORM calls.put('usage.aggregate_snapshot', '{"aggregate_id": "aggregate.1", "revision": 1}');
    PERFORM calls.put('usage.reconciliation_finding', '{"recorded_at": "2026-01-01T00:02:00Z"}');
    PERFORM calls.put('usage.retention_finding', '{"recorded_at": "2026-01-01T00:02:00Z"}');
    PERFORM calls.put('usage.audit_record', '{"audit_id": "audit.1"}');
    PERFORM calls.put('usage.outbox_event', '{"event_id": "outbox.1"}');
END
$$;

-- A refused call must not end the run; an answer that is not the wanted one must.
SET exit_on_error = off;

-- POLICY
SELECT calls.try('policy: decision, audit record and event', 'ok', 'policy-runtime a policy.policy_decision {}', 'policy-audit_writer a policy.audit_record {"decision_id": "decision.2"}', 'policy-audit_writer a policy.outbox_event {"aggregate_id": "decision.2"}');
SELECT calls.try('policy: a refusal and its audit record', 'ok', 'policy-runtime a policy.policy_decision {"allowed": false, "reason_code": "NO", "obligation_ids": []}', 'policy-audit_writer a policy.audit_record {"decision_id": "decision.2", "outcome": "DENY", "reason_code": "NO", "obligation_ids": []}');
SELECT calls.try('policy: the next policy, then back to the one before', 'ok', 'policy-migrator a = UPDATE policy.policy_bundle SET state = ''RETIRED''',
    'policy-migrator a policy.policy_bundle {"policy_digest": "d:p2", "bundle_version": 2, "supersedes_policy_digest": "d:p1"}',
    'policy-migrator a = UPDATE policy.policy_bundle SET state = ''RETIRED'' WHERE bundle_version = 2', 'policy-migrator a = UPDATE policy.policy_bundle SET state = ''ACTIVE'' WHERE bundle_version = 1');
SELECT calls.try('policy: an active and a retired policy are revoked', 'ok', 'policy-migrator a policy.policy_bundle {"policy_digest": "d:p2", "state": "RETIRED"}', 'policy-migrator a = UPDATE policy.policy_bundle SET state = ''REVOKED''');
SELECT calls.try('policy: a second active one', 'policy_bundle_one_active', 'policy-migrator a policy.policy_bundle {"policy_digest": "d:p2"}');
SELECT calls.try('policy: a second active one with another id', 'policy_bundle_one_active', 'policy-migrator a policy.policy_bundle {"policy_digest": "d:p2", "policy_id": "policy.y"}');
SELECT calls.try('policy: revoked, then ' || x, 'a revoked policy stays revoked', 'policy-migrator a = UPDATE policy.policy_bundle SET state = ''REVOKED''', format('policy-migrator a = UPDATE policy.policy_bundle SET state = %L', x)) FROM unnest(ARRAY['ACTIVE', 'RETIRED']) x;
SELECT calls.try('policy: changed ' || x, 'only the state of a policy can change', 'policy-migrator a = UPDATE policy.policy_bundle SET ' || x)
    FROM unnest(ARRAY['expires_at = ''2030-01-01T00:00:00Z''', 'policy_id = ''policy.y''', 'supersedes_policy_digest = calls.d(''p0'')', 'signer_key_id = ''key.2''']) x;
SELECT calls.try('policy: deleted by its owner', 'a policy is never deleted', 'policy-owner b = DELETE FROM policy.policy_bundle');
SELECT calls.try('policy: the same rules signed again for a later end, twice', 'ok', 'policy-migrator a = UPDATE policy.policy_bundle SET bundle_version = 2, supersedes_policy_digest = policy_digest, expires_at = ''2028-01-01T00:00:00Z''',
    'policy-migrator a = UPDATE policy.policy_bundle SET bundle_version = 3, supersedes_policy_digest = policy_digest, expires_at = ''2029-01-01T00:00:00Z'', effective_at = ''2027-06-01T00:00:00Z'', signer_key_id = ''key.2'', recorded_at = ''2027-05-01T00:00:00Z''');
SELECT calls.try('policy: signed again, but ' || k, 'only the state of a policy can change', 'policy-migrator a = UPDATE policy.policy_bundle SET bundle_version = ' || v || ', supersedes_policy_digest = ' || s || ', expires_at = ''' || e || '-01-01T00:00:00Z''' || x)
    FROM (VALUES ('two versions on', 3, 'policy_digest', 2028, ''), ('in the same version', 1, 'policy_digest', 2028, ''), ('without naming the one before', 2, 'NULL', 2028, ''), ('naming another one', 2, 'calls.d(''p0'')', 2028, ''),
    ('with the same end', 2, 'policy_digest', 2027, ''), ('retired', 2, 'policy_digest', 2028, ', state = ''RETIRED'''), ('with another digest', 2, 'policy_digest', 2028, ', policy_digest = calls.d(''p9'')'),
    ('with another id', 2, 'policy_digest', 2028, ', policy_id = ''policy.y'''), ('for another organization', 2, 'policy_digest', 2028, ', organization_id = ''org.c''')) AS y(k, v, s, e, x);
SELECT calls.try('policy: signed again, and written down ' || k, w, 'policy-migrator a = UPDATE policy.policy_bundle SET bundle_version = 2, supersedes_policy_digest = policy_digest, expires_at = ''2028-01-01T00:00:00Z'', recorded_at = ''' || x || '''')
    FROM (VALUES ('before the first time', 'only the state of a policy can change', '2025-12-31T23:59:59Z'), ('at the same time', 'ok', '2026-01-01T00:00:00Z')) AS y(k, w, x);
SELECT calls.try('policy: signed again, with another value in a column that a later file adds', 'only the state of a policy can change', 'policy-owner a = ALTER TABLE policy.policy_bundle ADD COLUMN added_later text',
    'policy-migrator a = UPDATE policy.policy_bundle SET bundle_version = 2, supersedes_policy_digest = policy_digest, expires_at = ''2028-01-01T00:00:00Z'', added_later = ''x''');
SELECT calls.try('policy: signed again, with the added column as it was', 'ok', 'policy-owner a = ALTER TABLE policy.policy_bundle ADD COLUMN added_later text',
    'policy-migrator a = UPDATE policy.policy_bundle SET bundle_version = 2, supersedes_policy_digest = policy_digest, expires_at = ''2028-01-01T00:00:00Z''');
SELECT calls.try('policy: signed again for an earlier end', 'only the state of a policy can change', 'policy-migrator a = UPDATE policy.policy_bundle SET bundle_version = 2, supersedes_policy_digest = policy_digest, expires_at = ''2026-06-01T00:00:00Z''');
SELECT calls.try('policy: ' || o || ', then signed again ' || n, w, format('policy-migrator a = UPDATE policy.policy_bundle SET state = %L', o), format('policy-migrator a = UPDATE policy.policy_bundle SET state = %L, bundle_version = 2, supersedes_policy_digest = policy_digest, expires_at = ''2028-01-01T00:00:00Z''', n))
    FROM (VALUES ('RETIRED', 'ACTIVE', 'only the state of a policy can change'), ('REVOKED', 'ACTIVE', 'a revoked policy stays revoked'), ('REVOKED', 'REVOKED', 'only the state of a policy can change')) AS y(o, n, w);
SELECT calls.try('policy: the runtime ' || k, 'permission denied for table policy_bundle', 'policy-runtime a ' || x) FROM (VALUES ('changes a policy', '= UPDATE policy.policy_bundle SET state = ''RETIRED'''), ('writes a policy', 'policy.policy_bundle {"policy_digest": "d:p2", "state": "RETIRED"}')) AS y(k, x);
SELECT calls.try('policy: digest ' || x, 'policy_bundle_digest', format('policy-migrator a policy.policy_bundle {"state": "RETIRED", "policy_digest": "%s"}', x)) FROM unnest(ARRAY['', 'p2', 'sha256:ABC']) x;
SELECT calls.try('policy: digest of the one before', 'policy_bundle_supersedes_digest', 'policy-migrator a policy.policy_bundle {"state": "RETIRED", "policy_digest": "d:p2", "supersedes_policy_digest": ""}');
SELECT calls.try('policy: decision with a wrong ' || x, 'policy_decision_' || x, format('policy-runtime a policy.policy_decision {"%s": ""}', x)) FROM unnest(ARRAY['subject_digest', 'request_digest']) x;
SELECT calls.try('policy: event with a wrong digest', 'outbox_event_aggregate_digest', 'policy-audit_writer a policy.outbox_event {"aggregate_digest": "x"}');
SELECT calls.try('policy: obligations of ' || t || ' ' || x, t || '_obligations', format('policy-%s a policy.%s {"obligation_ids": %s}', r, t, x))
    FROM (VALUES ('policy_decision', 'runtime'), ('audit_record', 'audit_writer')) AS y(t, r), unnest(ARRAY['"JSON NULL"', '"text"', '{}', '[null]', '["obligation.log", 1]']) x;
SELECT calls.try('policy: obligations of a decision, empty value', 'null value in column "obligation_ids" of relation "policy_decision" violates not-null constraint', 'policy-runtime a policy.policy_decision {"obligation_ids": null}');
SELECT calls.try('policy: one without end', 'policy_bundle_ends', 'policy-migrator a policy.policy_bundle {"state": "RETIRED", "policy_digest": "d:p2", "expires_at": "infinity"}');
SELECT calls.try('policy: a decision without end', 'policy_decision_ends', 'policy-runtime a policy.policy_decision {"expires_at": "infinity"}');
SELECT calls.try('policy: audit record with another ' || k, 'audit_record_decision', format('policy-audit_writer a policy.audit_record {"%s": "%s"}', k, x))
    FROM (VALUES ('decision_id', 'decision.0'), ('subject_digest', 'd:s0'), ('request_digest', 'd:r0'), ('policy_digest', 'd:p0'), ('outcome', 'DENY'), ('reason_code', 'NO')) AS y(k, x);
SELECT calls.try('policy: ' || t || ' changed by its owner', 'append-only relation cannot be changed', format('policy-owner a = UPDATE policy.%s SET organization_id = ''org.a''', t)) FROM unnest(ARRAY['policy_decision', 'audit_record', 'outbox_event']) t;
SELECT calls.try('policy: ' || t || ' deleted by its owner', 'append-only relation cannot be changed', 'policy-owner a = DELETE FROM policy.' || t) FROM unnest(ARRAY['policy_decision', 'audit_record', 'outbox_event']) t;
SELECT calls.try('policy: B uses the ids of A', 'ok', 'policy-runtime b policy.policy_decision {"decision_id": "decision.1"}', 'policy-audit_writer b policy.audit_record {"audit_id": "audit.1"}', 'policy-audit_writer b policy.outbox_event {"event_id": "outbox.1"}');
SELECT calls.try('policy: B records for the decision of A', 'audit_record_decision', 'policy-audit_writer b policy.audit_record {}');

-- GUARDRAILS
SELECT calls.try('guardrails: a profile and its state', 'ok', 'guard-migrator a guardrails.profile_versions {"profile_version": "1.1.0", "profile_digest": "d:g2", "supersedes_profile_digest": "d:g1"}', 'guard-migrator a guardrails.profile_state_events {"profile_digest": "d:g2"}');
SELECT calls.try('guardrails: decision ' || o || ' and its evidence ' || r, 'ok', format('guard-runtime a guardrails.decisions {"outcome": "%s", "released": %s}', o, (o IN ('ALLOW', 'REDACT'))::text),
    format('guard-evidence_writer a guardrails.evidence_outbox {"decision_id": "decision.guardrail.3", "evidence_id": "evidence.guardrail.3", "result": "%s"}', r))
    FROM (VALUES ('ALLOW', 'PASS'), ('REDACT', 'WARN'), ('DENY', 'FAIL'), ('QUARANTINE', 'FAIL'), ('ERROR_FAIL_CLOSED', 'FAIL'), ('ERROR_FAIL_OPEN', 'FAIL')) AS y(o, r);
SELECT calls.try('guardrails: B uses the ids of A', 'ok', 'guard-migrator b guardrails.profile_state_events {"event_id": "event.1"}', 'guard-runtime b guardrails.decisions {"decision_id": "decision.guardrail.1", "evidence_id": "evidence.guardrail.1"}',
    'guard-evidence_writer b guardrails.evidence_outbox {"decision_id": "decision.guardrail.1", "evidence_id": "evidence.guardrail.1"}');
SELECT calls.try('guardrails: B gives evidence for the decision of A', 'evidence_outbox_decision', 'guard-evidence_writer b guardrails.evidence_outbox {}');
SELECT calls.try('guardrails: B sees nothing of A', 'ok', 'guard-runtime b = SELECT calls.counted(''SELECT count(*) FROM guardrails.decisions'', 0)', 'guard-migrator b = SELECT calls.counted(''SELECT count(*) FROM guardrails.profile_state_events'', 0)');
SELECT calls.try('guardrails: twice the same ' || x, y, format('guard-runtime a guardrails.decisions {"%s": "%s.guardrail.1"}', x, split_part(x, '_', 1))) FROM (VALUES ('decision_id', 'decisions_pkey'), ('evidence_id', 'decisions_organization_id_evidence_id_key')) AS z(x, y);
SELECT calls.try('guardrails: decision with another ' || k, 'decisions_profile', format('guard-runtime a guardrails.decisions {"%s": "%s"}', k, x))
    FROM (VALUES ('profile_id', 'profile.y'), ('profile_version', '1.0.1'), ('profile_digest', 'd:g0'), ('stage', 'OUTPUT')) AS y(k, x);
SELECT calls.try('guardrails: state of a profile with another ' || k, 'profile_state_events_profile', format('guard-migrator a guardrails.profile_state_events {"%s": "%s"}', k, x)) FROM (VALUES ('profile_id', 'profile.y'), ('profile_digest', 'd:g0')) AS y(k, x);
SELECT calls.try('guardrails: state ' || s || ' of a profile that is not stored', w, format('guard-migrator a guardrails.profile_state_events {"state": "%s", "profile_digest": "d:never"}', s))
    FROM (VALUES ('SUPERSEDED', 'profile_state_events_profile'), ('ROLLED_BACK', 'profile_state_events_profile'), ('REVOKED', 'ok')) AS y(s, w);
SELECT calls.try('guardrails: a profile revoked, then ' || s, w, 'guard-migrator a guardrails.profile_state_events {"state": "REVOKED"}', format('guard-migrator a guardrails.profile_state_events {"event_id": "event.3", "state": "%s"}', s))
    FROM (VALUES ('ACTIVE', 'a revoked profile stays revoked'), ('SUPERSEDED', 'a revoked profile stays revoked'), ('ROLLED_BACK', 'a revoked profile stays revoked'), ('REVOKED', 'ok')) AS y(s, w);
SELECT calls.try('policy: revoked, then active under other settings', 'a revoked policy stays revoked', 'policy-migrator a = UPDATE policy.policy_bundle SET state = ''REVOKED''',
    'policy-migrator a = SET LOCAL search_path = other, pg_catalog; UPDATE policy.policy_bundle SET state = ''ACTIVE''');
SELECT calls.try('guardrails: a profile revoked, then active under other settings', 'a revoked profile stays revoked', 'guard-migrator a guardrails.profile_state_events {"state": "REVOKED"}',
    'guard-migrator a = SET LOCAL search_path = other, pg_catalog; INSERT INTO guardrails.profile_state_events (event_id, organization_id, profile_id, profile_digest, state, reason_code) VALUES (''event.3'', ''org.a'', ''profile.x'', calls.d(''d:g1''), ''ACTIVE'', ''TEST'')');
SELECT calls.try('guardrails: a profile revoked, then stored and active', 'a revoked profile stays revoked', 'guard-migrator a guardrails.profile_state_events {"state": "REVOKED", "profile_digest": "d:g2"}',
    'guard-migrator a guardrails.profile_versions {"profile_version": "1.1.0", "profile_digest": "d:g2"}', 'guard-migrator a guardrails.profile_state_events {"event_id": "event.3", "profile_digest": "d:g2"}');
SELECT calls.try('guardrails: another ' || k || ' revoked', 'ok', format('guard-migrator a guardrails.profile_state_events {"state": "REVOKED", "%s": "%s"}', k, x), 'guard-migrator a guardrails.profile_state_events {"event_id": "event.3"}') FROM (VALUES ('profile_id', 'profile.y'), ('profile_digest', 'd:g2')) AS y(k, x);
SELECT calls.try('guardrails: revoked and active in one command', 'a revoked profile stays revoked', 'guard-migrator a = INSERT INTO guardrails.profile_state_events (event_id, organization_id, profile_id, profile_digest, state, reason_code)
    SELECT ''event.'' || s, ''org.a'', ''profile.x'', calls.d(''d:g1''), s, ''TEST'' FROM unnest(ARRAY[''REVOKED'', ''ACTIVE'']) s');
-- The empty lines end a transaction also where no server runs.
SET default_transaction_isolation = 'repeatable read';

SELECT calls.try('guardrails: a state written on an old view of the data', 'a profile state is written under read committed alone', 'guard-migrator a guardrails.profile_state_events {}');

SET default_transaction_isolation = 'read committed';

SELECT calls.try('guardrails: evidence with another ' || k, 'evidence_outbox_decision', format('guard-evidence_writer a guardrails.evidence_outbox {"%s": "%s"}', k, x))
    FROM (VALUES ('decision_id', 'decision.guardrail.0'), ('evidence_id', 'evidence.guardrail.0'), ('provenance_digest', 'd:g0'), ('result', 'WARN')) AS y(k, x);
SELECT calls.try('guardrails: evidence that ends ' || x, 'evidence_outbox_ends', format('guard-evidence_writer a guardrails.evidence_outbox {"valid_until": "%s"}', x)) FROM unnest(ARRAY['2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'infinity']) x;
SELECT calls.try('guardrails: a profile without end', 'profile_versions_ends', 'guard-migrator a guardrails.profile_versions {"profile_digest": "d:g2", "expires_at": "infinity"}');
SELECT calls.try('guardrails: ' || t || ' changed by its owner', 'append-only relation cannot be changed', format('guard-owner a = UPDATE guardrails.%s SET organization_id = ''org.a''', t)) FROM unnest(ARRAY['profile_versions', 'profile_state_events', 'decisions', 'evidence_outbox']) t;
SELECT calls.try('guardrails: ' || t || ' deleted by its owner', 'append-only relation cannot be changed', 'guard-owner a = DELETE FROM guardrails.' || t) FROM unnest(ARRAY['profile_versions', 'profile_state_events', 'decisions', 'evidence_outbox']) t;

-- USAGE
SELECT calls.try('usage: from the budget to the entry', 'ok', 'usage-runtime a usage.budget_definition {}', 'usage-runtime a usage.reservation {"budget_id": "budget.2", "budget_digest": "d:b2"}', 'usage-runtime a usage.reservation_transition {"reservation_id": "res.9"}',
    'usage-runtime a usage.usage_entry {"reservation_id": "res.9", "budget_id": "budget.2", "budget_digest": "d:b2"}', 'usage-runtime a usage.aggregate_snapshot {"budget_id": "budget.2"}', 'usage-runtime a usage.outbox_event {}');
SELECT calls.try('usage: audit record of ' || k, w, 'usage-runtime a usage.audit_record ' || x) FROM (VALUES
    ('a refusal', 'ok', '{}'), ('a success', 'ok', '{"reason_code": null, "event_type": "usage.committed.v1", "aggregate_id": "usage.1"}'),
    ('nothing', 'audit_record_one_form', '{"reason_code": null}'), ('both', 'audit_record_one_form', '{"event_type": "usage.committed.v1", "aggregate_id": "usage.1"}'),
    ('a success without its event', 'audit_record_one_form', '{"reason_code": null, "aggregate_id": "usage.1"}'), ('a success without its record', 'audit_record_one_form', '{"reason_code": null, "event_type": "usage.committed.v1"}'),
    ('a refusal with an event', 'audit_record_one_form', '{"event_type": "usage.committed.v1"}'), ('a refusal with a record', 'audit_record_one_form', '{"aggregate_id": "usage.1"}')) AS y(k, w, x);
SELECT calls.try('usage: the same ' || t || ' again, later', 'ok', format('usage-runtime a usage.%s {}', t)) FROM unnest(ARRAY['reconciliation_finding', 'retention_finding']) t;
SELECT calls.try('usage: the same ' || t || ' again, same time', t || '_pkey', format('usage-runtime a usage.%s {"recorded_at": "2026-01-01T00:02:00Z"}', t)) FROM unnest(ARRAY['reconciliation_finding', 'retention_finding']) t;
SELECT calls.try('usage: ' || c || ' ' || x, t || '_' || c, format('usage-runtime a usage.%s {"%s": %s}', t, c, x))
    FROM (VALUES ('budget_definition', 'limits_json'), ('reservation', 'requested_json'), ('reservation_transition', 'observed_json'), ('usage_entry', 'dimensions_json'), ('aggregate_snapshot', 'committed_json'), ('aggregate_snapshot', 'reserved_json')) AS y(t, c),
    unnest(ARRAY['"JSON NULL"', '[]', '5', '{}', '{"modelTokens": null}', '{"modelTokens": "5"}', '{"modelTokens": -1}']) x;
SELECT calls.try('usage: limits, empty value', 'null value in column "limits_json" of relation "budget_definition" violates not-null constraint', 'usage-runtime a usage.budget_definition {"limits_json": null}');
SELECT calls.try('usage: ' || s || ' with used amounts', 'reservation_transition_unused', format('usage-runtime a usage.reservation_transition {"state": "%s"}', s)) FROM unnest(ARRAY['RELEASED', 'EXPIRED']) s;
SELECT calls.try('usage: ' || s || ' without used amounts', 'ok', format('usage-runtime a usage.reservation_transition {"state": "%s", "observed_json": {"modelTokens": 0}}', s)) FROM unnest(ARRAY['RELEASED', 'EXPIRED', 'COMMITTED']) s;
SELECT calls.try('usage: a second ' || k, w, 'usage-runtime a usage.' || x) FROM (VALUES ('end of one reservation', 'reservation_transition_organization_id_reservation_id_key', 'reservation_transition {"reservation_id": "res.1", "state": "RELEASED", "observed_json": {"modelTokens": 0}}'),
    ('entry of one reservation', 'usage_entry_organization_id_reservation_id_key', 'usage_entry {"reservation_id": "res.1"}'), ('reservation of one command', 'reservation_organization_id_idempotency_key_digest_key', 'reservation {"idempotency_key_digest": "d:k1"}')) AS y(k, w, x);
SELECT calls.try('usage: reservation with another ' || k, 'reservation_budget', format('usage-runtime a usage.reservation {"%s": "%s"}', k, x)) FROM (VALUES ('budget_id', 'budget.0'), ('budget_digest', 'd:b0'), ('scope_type', 'ROUTE'), ('scope_id', 'other')) AS y(k, x);
SELECT calls.try('usage: reservation with ' || x, 'reservation_times', 'usage-runtime a usage.reservation ' || x) FROM unnest(ARRAY['{"created_at": "2025-12-31T23:59:59Z"}', '{"expires_at": "2026-01-01T00:00:00Z"}', '{"expires_at": "2026-01-01T01:00:01Z"}', '{"window_end": "infinity"}']) x;
SELECT calls.try('usage: reservation up to the end of its window', 'ok', 'usage-runtime a usage.reservation {"created_at": "2026-01-01T00:59:00Z", "expires_at": "2026-01-01T01:00:00Z"}');
SELECT calls.try('usage: the entry of a committed reservation', 'ok', 'usage-runtime a usage.usage_entry {}');
SELECT calls.try('usage: entry with another ' || k, 'usage_entry_reservation', format('usage-runtime a usage.usage_entry {"%s": %s}', k, x))
    FROM (VALUES ('budget_id', '"budget.0"'), ('budget_digest', '"d:b0"'), ('scope_type', '"ROUTE"'), ('scope_id', '"other"'), ('operation_id', '"operation.0"'), ('window_index', '1')) AS y(k, x);
SELECT calls.try('usage: entry for ' || k, 'usage_entry_commit', 'usage-runtime a usage.usage_entry ' || x) FROM (VALUES ('a released reservation', '{"reservation_id": "res.3", "dimensions_json": {"modelTokens": 0}}'), ('an open reservation', '{"reservation_id": "res.4"}'), ('other amounts than committed', '{"dimensions_json": {"modelTokens": 6}}')) AS y(k, x);
SELECT calls.try('usage: ' || t || ' of an unknown budget', t || '_budget', format('usage-runtime a usage.%s {"budget_id": "budget.0"}', t)) FROM unnest(ARRAY['aggregate_snapshot', 'reconciliation_finding', 'retention_finding']) t;
SELECT calls.try('usage: ' || k, 'reconciliation_finding_status_fits', 'usage-runtime a usage.reconciliation_finding ' || x) FROM (VALUES ('a match of two digests', '{"observed_digest": "d:other"}'), ('no match of one digest', '{"status": "MISMATCH"}')) AS y(k, x);
SELECT calls.try('usage: a mismatch of two digests', 'ok', 'usage-runtime a usage.reconciliation_finding {"observed_digest": "d:other", "status": "MISMATCH"}');
SELECT calls.try('usage: retention before the first window, ' || s, w, format('usage-runtime a usage.retention_finding {"cutoff_window_index": -12, "status": "%s"}', s)) FROM (VALUES ('NOT_DUE', 'ok'), ('RETENTION_DUE', 'retention_finding_status_fits')) AS y(s, w);
SELECT calls.try('usage: retention from the first window on', 'ok', 'usage-runtime a usage.retention_finding {"cutoff_window_index": 0, "status": "RETENTION_DUE"}');
SELECT calls.try('usage: the owner reads ' || t || ' of its organization alone', 'ok', format('usage-owner a = SELECT calls.counted(''SELECT count(*) - count(*) FILTER (WHERE organization_id = ''''org.a'''') FROM usage.%s'', 0)', t),
    format('usage-owner c = SELECT calls.counted(''SELECT count(*) FROM usage.%s'', 0)', t)) FROM unnest(ARRAY['budget_definition', 'reservation', 'reservation_transition', 'usage_entry', 'aggregate_snapshot', 'reconciliation_finding', 'retention_finding', 'audit_record', 'outbox_event']) t;
SELECT calls.try('usage: ' || t || ' changed by its owner', 'usage authoritative records are append-only', format('usage-owner a = UPDATE usage.%s SET organization_id = ''org.a''', t)) FROM unnest(ARRAY['budget_definition', 'reservation', 'reservation_transition', 'usage_entry', 'aggregate_snapshot', 'reconciliation_finding', 'retention_finding', 'audit_record', 'outbox_event']) t;
SELECT calls.try('usage: ' || t || ' deleted by its owner', 'usage authoritative records are append-only', 'usage-owner a = DELETE FROM usage.' || t) FROM unnest(ARRAY['budget_definition', 'reservation', 'reservation_transition', 'usage_entry', 'aggregate_snapshot', 'reconciliation_finding', 'retention_finding', 'audit_record', 'outbox_event']) t;

-- ALL THREE
SELECT calls.try('the owner reads ' || t || ' of its organization alone', 'ok', format('%s-owner a = SELECT calls.counted(''SELECT count(*) - count(*) FILTER (WHERE organization_id = ''''org.a'''') FROM %s'', 0)', r, t), format('%s-owner c = SELECT calls.counted(''SELECT count(*) FROM %s'', 0)', r, t))
    FROM (VALUES ('policy', 'policy.policy_bundle'), ('policy', 'policy.policy_decision'), ('policy', 'policy.audit_record'), ('policy', 'policy.outbox_event'), ('guard', 'guardrails.profile_versions'), ('guard', 'guardrails.profile_state_events'), ('guard', 'guardrails.decisions'), ('guard', 'guardrails.evidence_outbox')) AS y(r, t);
SELECT calls.try('B writes for A: ' || t, format('new row violates row-level security policy for table "%s"', split_part(t, '.', 2)), format('%s b %s {"organization_id": "org.a"}', r, t))
    FROM (VALUES ('policy-migrator', 'policy.policy_bundle'), ('policy-runtime', 'policy.policy_decision'), ('policy-audit_writer', 'policy.audit_record'), ('policy-audit_writer', 'policy.outbox_event'), ('guard-migrator', 'guardrails.profile_versions'), ('guard-migrator', 'guardrails.profile_state_events'),
    ('guard-runtime', 'guardrails.decisions'), ('guard-evidence_writer', 'guardrails.evidence_outbox'), ('usage-runtime', 'usage.budget_definition'), ('usage-runtime', 'usage.reservation'), ('usage-runtime', 'usage.reservation_transition'), ('usage-runtime', 'usage.usage_entry'), ('usage-runtime', 'usage.aggregate_snapshot'),
    ('usage-runtime', 'usage.reconciliation_finding'), ('usage-runtime', 'usage.retention_finding'), ('usage-runtime', 'usage.audit_record'), ('usage-runtime', 'usage.outbox_event')) AS y(r, t);
SELECT calls.try('no function is open to everybody', 'ok', 'usage-runtime a = SELECT calls.counted(''SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname IN (''''policy'''', ''''guardrails'''', ''''usage'''') AND has_function_privilege(''''public'''', p.oid, ''''EXECUTE'''')'', 0)');
SELECT calls.try('every table and function belongs to the owner of its schema', 'ok', 'usage-runtime a = SELECT calls.counted(''SELECT count(*) FROM (SELECT relnamespace AS s, relowner AS o FROM pg_class WHERE relkind = ''''r'''' UNION ALL SELECT pronamespace, proowner FROM pg_proc) x JOIN pg_namespace n ON n.oid = x.s WHERE n.nspname IN (''''policy'''', ''''guardrails'''', ''''usage'''') AND x.o <> n.nspowner'', 0)');

SET exit_on_error = on;

DO $$
DECLARE wrong text; n bigint;
BEGIN
    SELECT count(*), string_agg(format('[%s] wanted %s, got %s', label, wanted, got), '; ' ORDER BY label) INTO n, wrong FROM calls.outcome WHERE got IS DISTINCT FROM wanted;
    IF n > 0 THEN RAISE EXCEPTION '% of % calls are not answered as wanted: %', n, (SELECT count(*) FROM calls.outcome), wrong; END IF;
END
$$;
