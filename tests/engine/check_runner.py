"""Tests of the runner against the stand-in program. They need loopback, so no offline target runs them.

macOS:  sandbox-exec -f tests/engine/loopback-only.sb python3 -B tests/engine/check_runner.py
Linux:  unshare -rn sh -c 'ip link set lo up && exec python3 -B tests/engine/check_runner.py'
"""

from __future__ import annotations

import ast
import base64
import json
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from planeon_trust.common.opa import OpaClient, OpaDenied
from tests.engine import run_opa_engine as runner


DENY = {"allowed": False, "reasonCode": "DEFAULT_DENY", "obligations": [], "ttlSeconds": 0}
ALLOW = {"allowed": True, "reasonCode": "ALLOW", "obligations": [], "ttlSeconds": 5}
STUB = [sys.executable, "-B", str(Path(__file__).resolve().parent / "stub_engine.py")]
MODULE = (("policy.rego", b"package planeon.authz\n"),)


def policy(**answers: object) -> runner.TestPolicy:
    return runner.TestPolicy(json.dumps({"stub": {"default": DENY, **answers}}).encode(), MODULE)


def question(action: str) -> dict[str, object]:
    return {"organizationId": "acme.one", "subjectId": "user-1", "action": action, "resource": {"kind": "harness", "id": "one"}, "attributes": {}, "mutation": False, "policyDigest": "set by the runner"}


class RunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        runner.require_isolated()
        self.folder = runner.new_folder()
        self.addCleanup(self.folder.cleanup)
        self.engine = runner.Engine(STUB, Path(self.folder.name))
        self.addCleanup(self.engine.stop)
        self.session = runner.Session(timeout_seconds=0.5)

    def test_only_a_pinned_file_is_an_engine(self) -> None:
        with self.assertRaisesRegex(runner.RunRefused, "not a pinned one"):
            runner.require_known_engine(Path(STUB[-1]))

    def test_answer_outage_and_change_of_policy(self) -> None:
        first, second = policy(view=ALLOW), policy(view=ALLOW, edit=ALLOW)
        self.engine.start(first)
        self.assertTrue(self.session.ready("acme.one", first.digest))
        self.assertTrue(self.session.ask(question("view"), first.digest)["allowed"])
        self.assertEqual(self.session.ask(question("edit"), first.digest)["reasonCode"], "DEFAULT_DENY")
        self.assertEqual(self.session.ask(question("view"), second.digest), {"allowed": False, "refused": "OPA_POLICY_MISMATCH"})
        self.engine.pause()
        began = time.monotonic()
        self.assertEqual(self.session.ask(question("view"), first.digest)["refused"], "OPA_UNAVAILABLE")
        self.assertLess(time.monotonic() - began, 1.0)
        self.engine.resume()
        self.assertTrue(self.session.ask(question("view"), first.digest)["allowed"])
        self.engine.kill()
        self.assertEqual(self.session.ask(question("view"), first.digest)["refused"], "OPA_UNAVAILABLE")
        self.assertFalse(self.session.ready("acme.one", first.digest))
        self.engine.start(second)
        self.assertTrue(self.session.ask(question("edit"), second.digest)["allowed"])

    def test_slow_answer_ends_at_the_deadline_and_the_next_one_is_normal(self) -> None:
        slow = policy(wait="slow", view=ALLOW)
        self.engine.start(slow)
        self.assertEqual(self.session.ask(question("wait"), slow.digest)["refused"], "OPA_UNAVAILABLE")
        self.assertTrue(self.session.ask(question("view"), slow.digest)["allowed"])

    def test_calls_to_the_outside_are_counted_with_a_control(self) -> None:
        counter = runner.CallCounter()
        self.addCleanup(counter.close)
        self.engine.start(policy(), without=("--skip-version-check",), environment=counter.environment())
        self.engine.stop()
        self.assertEqual(counter.targets, ["http://version.example.test/"])
        self.engine.start(policy(), environment=counter.environment())
        self.engine.stop()
        self.assertEqual(len(counter.targets), 1)

    def test_engine_gets_the_chart_start_line_and_a_bare_environment(self) -> None:
        self.engine.start(policy())
        self.assertEqual(self.engine.start_line[:5], ["run", "--server", "--addr=127.0.0.1:8181", "--skip-version-check", "--bundle"])
        self.assertEqual(len(self.engine.start_line), 6)
        self.engine.stop()
        log = (Path(self.folder.name) / "engine-1.log").read_text(encoding="utf-8")
        names = set(ast.literal_eval(log.split("environment ", 1)[1]))
        # the last two are added by Python and by macOS, not by the runner
        self.assertEqual(names - {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"}, {"HOME", "PATH"})

    def test_foreign_program_on_the_port_stops_the_run(self) -> None:
        self.engine.start(policy())
        other = runner.Engine(STUB, Path(self.folder.name))
        with self.assertRaisesRegex(runner.RunRefused, "already listens"):
            other.start(policy())

    def test_closed_doors_report_a_status(self) -> None:
        self.engine.start(policy())
        self.assertEqual(runner.raw_request("PUT", "/v1/data/planeon", b"{}"), 400)
        self.engine.stop()
        self.assertEqual(runner.raw_request("PUT", "/v1/data/planeon", b"{}"), 0)

    def test_record_replays_without_an_engine(self) -> None:
        only = policy(view=ALLOW)
        self.engine.start(only)
        expected = self.session.ask(question("view"), only.digest)
        self.engine.kill()
        self.session.ask(question("view"), only.digest)
        answered, failed = self.session.record
        self.assertEqual(json.loads(base64.b64decode(answered["request"]))["input"]["action"], "view")
        again = OpaClient(transport=lambda body, _: runner.replay(answered, body)).evaluate(question("view"), policy_digest=only.digest)
        self.assertEqual((again.allowed, again.reason_code), (expected["allowed"], expected["reasonCode"]))
        with self.assertRaisesRegex(OpaDenied, "OPA_UNAVAILABLE"):
            OpaClient(transport=lambda body, _: runner.replay(failed, body)).evaluate(question("view"), policy_digest=only.digest)
        with self.assertRaises(runner.RunRefused):
            OpaClient(transport=lambda body, _: runner.replay(answered, body)).evaluate(question("edit"), policy_digest=only.digest)


if __name__ == "__main__":
    unittest.main()
