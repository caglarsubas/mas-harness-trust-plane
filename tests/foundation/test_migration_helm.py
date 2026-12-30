from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from tests.foundation.support import ROOT


ENGINE_CONTAINER = '''          image: {{ include "policy-decision.opaImage" . | quote }}
          args: ["run", "--server", "--addr=127.0.0.1:8181", "--skip-version-check", "--bundle", "/var/run/planeon/engine/bundle.tar.gz"]
          resources:
            requests: {cpu: 50m, memory: 64Mi}
            limits: {cpu: 250m, memory: 256Mi}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: ["ALL"]}
          volumeMounts:
            - {name: engine-bundle, mountPath: /var/run/planeon/engine, readOnly: true}
            - {name: opa-tmp, mountPath: /tmp}
'''
POD_SETTINGS = '''      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile: {type: RuntimeDefault}
'''


class MigrationHelmTests(unittest.TestCase):
    def test_postgres_roles_rls_least_privilege_and_append_only(self):
        sql = (ROOT / "migrations/policy/001_foundation.sql").read_text(encoding="utf-8")
        for role in ("owner", "migrator", "runtime", "audit_writer"):
            self.assertRegex(sql, rf"CREATE ROLE planeon_trust_{role} NOLOGIN .*NOBYPASSRLS")
        for table in ("policy_bundle", "policy_decision", "audit_record", "outbox_event"):
            self.assertIn(f"ALTER TABLE policy.{table} ENABLE ROW LEVEL SECURITY", sql)
            self.assertIn(f"ALTER TABLE policy.{table} FORCE ROW LEVEL SECURITY", sql)
            self.assertIn(f"CREATE POLICY {table}_tenant ON policy.{table}", sql)
            self.assertIn(f"ALTER TABLE policy.{table} OWNER TO planeon_trust_owner", sql)
        self.assertEqual(sql.count("NULLIF(current_setting('planeon.organization_id', true), '')"), 8)
        self.assertIn("set_config('planeon.organization_id', $1, true)", sql)
        self.assertNotRegex(sql, r"GRANT .*\b(?:DELETE|TRUNCATE|CREATE|DROP)\b.*planeon_trust_runtime")
        self.assertNotRegex(sql, r"(?im)^\s*(?:DROP|TRUNCATE|DELETE FROM)\b")
        self.assertIn("audit_record_append_only BEFORE UPDATE OR DELETE", sql)
        self.assertIn("outbox_event_append_only BEFORE UPDATE OR DELETE", sql)
        self.assertIn("ALTER FUNCTION policy.reject_append_only_change() OWNER TO planeon_trust_owner", sql)

    def test_chart_is_digest_only_inert_and_secret_referencing(self):
        chart = ROOT / "deploy/helm/policy-decision"
        values = (chart / "values.yaml").read_text(encoding="utf-8")
        schema = json.loads((chart / "values.schema.json").read_text(encoding="utf-8"))
        deployment = (chart / "templates/deployment.yaml").read_text(encoding="utf-8")
        helpers = (chart / "templates/_helpers.tpl").read_text(encoding="utf-8")
        network = (chart / "templates/networkpolicy.yaml").read_text(encoding="utf-8")
        self.assertGreaterEqual(values.count('repository: ""'), 2)
        self.assertGreaterEqual(values.count('digest: ""'), 2)
        self.assertIn("enabled: false", values)
        self.assertEqual(schema["$defs"]["digest"]["pattern"], "^sha256:[a-f0-9]{64}$")
        self.assertIn('printf "%s@%s"', helpers)
        self.assertNotRegex(deployment, r"image:\s*[^\n]+:[a-zA-Z]")
        for marker in ("runAsNonRoot: true", "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false", 'drop: ["ALL"]', "seccompProfile", "automountServiceAccountToken: false", "resources:", "livenessProbe", "readinessProbe"):
            self.assertIn(marker, deployment)
        self.assertIn("secretName:", deployment)
        self.assertNotIn("kind: Secret", deployment)
        self.assertIn("policyTypes: [Ingress, Egress]", network)
        self.assertIn("ingress: []", network)
        self.assertIn("egress: []", network)
        self.assertIn("if and .Values.networkPolicy.databaseNamespaceLabels .Values.networkPolicy.databasePodLabels", network)
        self.assertNotIn("port: 53", network)
        for path in chart.rglob("*.yaml"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"\bkind:\s*(?:Namespace|PersistentVolume|PersistentVolumeClaim|Secret)\b")

    def test_engine_gets_one_bundle_and_no_trust_material(self):
        chart = ROOT / "deploy/helm/policy-decision"
        deployment = (chart / "templates/deployment.yaml").read_text(encoding="utf-8")
        service, engine = deployment.split("- name: opa\n", 1)
        engine, volumes = engine.split("      volumes:\n", 1)
        self.assertNotIn("trust-material", engine)
        self.assertNotIn("/var/run/planeon/trust", engine)
        self.assertIn("- {name: engine-bundle, mountPath: /var/run/planeon/engine, readOnly: true}", engine)
        self.assertNotIn("engine-bundle", service)
        self.assertRegex(volumes, r"(?s)if \.Values\.opa\.enabled.*- name: engine-bundle\n.*items: \[\{key: bundle\.tar\.gz, path: bundle\.tar\.gz\}\]")
        self.assertIn('required "existingSecrets.engineBundle is required when OPA is enabled"', volumes)

    def test_engine_start_line_is_fixed_and_calls_nobody(self):
        deployment = (ROOT / "deploy/helm/policy-decision/templates/deployment.yaml").read_text(encoding="utf-8")
        engine = deployment.split("- name: opa\n", 1)[1]
        self.assertEqual(
            re.findall(r"^\s+args: (\[.*\])$", engine, re.MULTILINE),
            ['["run", "--server", "--addr=127.0.0.1:8181", "--skip-version-check", "--bundle", "/var/run/planeon/engine/bundle.tar.gz"]'],
        )
        self.assertEqual(engine.split("{{- end }}", 1)[0], ENGINE_CONTAINER)

    def test_nothing_opens_the_pod(self):
        deployment = (ROOT / "deploy/helm/policy-decision/templates/deployment.yaml").read_text(encoding="utf-8")
        pod = deployment.split("    spec:\n", 1)[1].split("      containers:\n", 1)[0]
        self.assertEqual(pod, POD_SETTINGS)
        for word in ("hostNetwork", "hostPID", "hostIPC", "hostPath", "hostPort", "hostAliases", "shareProcessNamespace", "privileged", "envFrom", "initContainers"):
            self.assertNotIn(word, deployment)

    def test_engine_needs_the_network_rule(self):
        deployment = (ROOT / "deploy/helm/policy-decision/templates/deployment.yaml").read_text(encoding="utf-8")
        engine = deployment.split("{{- if .Values.opa.enabled }}\n", 1)[1]
        self.assertTrue(engine.startswith('{{- if not .Values.networkPolicy.enabled }}{{ fail "networkPolicy.enabled must be true when OPA is enabled" }}{{ end }}\n        - name: opa\n'))

    def test_engine_bundle_reference_is_optional_until_the_engine_is_enabled(self):
        chart = ROOT / "deploy/helm/policy-decision"
        secrets = json.loads((chart / "values.schema.json").read_text(encoding="utf-8"))["properties"]["existingSecrets"]
        self.assertEqual(secrets["required"], ["trustMaterial", "database", "engineBundle"])
        pattern = json.loads((chart / "values.schema.json").read_text(encoding="utf-8"))["$defs"]["optionalName"]["pattern"]
        self.assertEqual(secrets["properties"]["engineBundle"], {"$ref": "#/$defs/optionalName"})
        for value, accepted in (("", True), ("policy-engine-bundle", True), ("Policy", False), ("-x", False), ("x-", False)):
            with self.subTest(value=value):
                self.assertEqual(re.search(pattern, value) is not None, accepted)
        self.assertIn('  engineBundle: ""\n', (chart / "values.yaml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
