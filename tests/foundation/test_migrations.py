"""What holds for every migration file. What the rules do is shown by migration_calls.sql on a throw-away PostgreSQL."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
FILES = {path.relative_to(MIGRATIONS).as_posix(): path.read_text(encoding="utf-8") for path in sorted(MIGRATIONS.rglob("*.sql"))}
CODE = {name: re.sub(r"--[^\n]*", "", text) for name, text in FILES.items()}
ALL = "\n".join(CODE.values())
CALLS = (ROOT / "tests/foundation/migration_calls.sql").read_text(encoding="utf-8")


class MigrationFilesTests(unittest.TestCase):
    def test_the_order_names_every_file_once(self) -> None:
        order = json.loads((MIGRATIONS / "order.json").read_text(encoding="utf-8"))
        self.assertEqual(sorted(order), sorted(FILES))
        self.assertEqual(len(order), len(set(order)))

    def test_a_file_runs_whole_or_not_at_all(self) -> None:
        for name, text in CODE.items():
            with self.subTest(file=name):
                self.assertEqual(text.split()[0], "BEGIN;")
                self.assertEqual(text.split()[-1], "COMMIT;")
                self.assertEqual((len(re.findall(r"(?m)^BEGIN;$", text)), text.count("COMMIT;")), (1, 1))

    def test_a_table_or_schema_that_is_there_already_is_refused(self) -> None:
        self.assertNotRegex(ALL, r"CREATE (?:TABLE|SCHEMA) IF NOT EXISTS")

    def test_every_key_begins_with_the_organization(self) -> None:
        keys = re.findall(r"(PRIMARY KEY|UNIQUE|FOREIGN KEY|REFERENCES [\w.]+|UNIQUE INDEX \w+ ON [\w.]+)[ ]*(\(?)[ ]*(\w*)", ALL)
        self.assertGreaterEqual([kind for kind, _, _ in keys].count("PRIMARY KEY"), 17)
        for kind, bracket, first in keys:
            if kind == "UNIQUE" and first == "INDEX":
                continue
            with self.subTest(key=f"{kind} {first}"):
                self.assertEqual((bracket, first), ("(", "organization_id"))

    def test_every_json_column_names_its_kind(self) -> None:
        columns = re.findall(r"(?m)^\s+(\w+) jsonb\b", ALL)
        self.assertEqual(len(columns), 8)
        self.assertEqual(sorted(columns), sorted(re.findall(r"CHECK \(jsonb_typeof\((\w+)\) = '(?:array|object)'", ALL)))

    def test_no_function_lends_its_rights_or_skips_an_empty_value(self) -> None:
        functions = re.findall(r"CREATE (?:OR REPLACE )?FUNCTION .*?AS \$", ALL, re.DOTALL)
        self.assertEqual(len(functions), ALL.count("CREATE FUNCTION") + ALL.count("CREATE OR REPLACE FUNCTION"))
        for head in functions:
            with self.subTest(function=head.split("(")[0]):
                self.assertNotRegex(head, r"\bSTRICT\b|RETURNS NULL ON NULL INPUT")
                if "SECURITY DEFINER" in head:
                    self.assertRegex(head, r"SET search_path = pg_catalog, (?:\w+, )*pg_temp\s")

    def test_every_rule_brings_its_own_settings(self) -> None:
        rules = re.findall(r"CREATE FUNCTION ([\w.]+)\(\) RETURNS trigger\s+(.*?)AS \$\$(.*?)\$\$;", ALL, re.DOTALL)
        rules = [(name, head) for name, head, body in rules if not re.fullmatch(r"\s*BEGIN\s+RAISE EXCEPTION '[^']*';\s+END;?\s*", body)]
        self.assertEqual({name for name, _ in rules}, {"policy.guard_policy_change", "guardrails.guard_profile_state"})
        for name, head in rules:
            with self.subTest(rule=name):
                self.assertRegex(head, r"SET search_path = pg_catalog, pg_temp\s")

    def test_the_calls_reach_every_table(self) -> None:
        tables = re.findall(r"CREATE TABLE ([\w.]+)", ALL)
        self.assertEqual(len(tables), 17)
        for table in tables:
            with self.subTest(table=table):
                self.assertIn(f"WHEN '{table}' THEN", CALLS)


if __name__ == "__main__":
    unittest.main()
