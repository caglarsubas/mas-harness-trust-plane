"""Tests of the runner against the stand-in program. They need loopback, so no offline target runs them.

macOS:  sandbox-exec -f tests/engine/loopback-only.sb python3 -B tests/engine/check_runner.py
Linux:  unshare -rn sh -c 'ip link set lo up && exec python3 -B tests/engine/check_runner.py'
"""

from __future__ import annotations

import ast
import base64
import contextlib
import dataclasses
import hashlib
import io
import json
import platform
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from planeon_trust.common import opa
from planeon_trust.common.opa import OpaClient, OpaDenied
from tests.engine import made_up_set, run_opa_engine as runner, vectors
from tests.engine.case_run import run_set


DENY = {"allowed": False, "reasonCode": "DEFAULT_DENY", "obligations": [], "ttlSeconds": 0}
ALLOW = {"allowed": True, "reasonCode": "ALLOW", "obligations": [], "ttlSeconds": 5}
STUB = [sys.executable, "-B", str(Path(__file__).resolve().parent / "stub_engine.py")]
MODULE = (("policy.rego", b"package planeon.authz\n"),)


def policy(**answers: object) -> vectors.Policy:
    return vectors.Policy(MODULE, json.dumps({"stub": {"default": DENY, **answers}}).encode())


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
        counter = runner.LeaveCounter()
        self.addCleanup(counter.close)
        self.engine.start(policy(), without=("--skip-version-check",), environment=counter.environment())
        self.engine.stop()
        self.assertEqual(counter.proxy.targets, ["http://version.example.test/"])
        self.assertEqual(counter.count(), 1)
        self.engine.start(policy(), environment=counter.environment())
        self.engine.stop()
        self.assertEqual(counter.count(), 1)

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
        self.assertEqual(runner.raw_request("PUT", "/v1/data/planeon", b"{}")[0], 400)
        self.engine.stop()
        self.assertEqual(runner.raw_request("PUT", "/v1/data/planeon", b"{}"), (0, b""))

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


class MadeUpSetTests(unittest.TestCase):
    """The whole path from a sealed set to its verdicts, with a set and a program that are both made up."""

    def play(self, only=None, change=None):
        runner.require_isolated()
        with tempfile.TemporaryDirectory() as folder:
            seal = made_up_set.write_set(Path(folder), change)
            found = vectors.load_set(Path(folder), seal, runner.chart_start_line("<bundle>"))
        if only is not None:
            found = dataclasses.replace(found, cases=tuple(case for case in found.cases if case.id in only))
        return {entry["id"]: entry for entry in run_set(found, STUB, window=1.5)}

    def test_every_case_passes(self) -> None:
        results = self.play()
        self.assertEqual(len(results), 40)
        self.assertEqual({name: entry for name, entry in results.items() if entry["verdict"] != "PASSED" or entry["finerFailed"]}, {})
        json.dumps(list(results.values()))

    def test_the_record_names_the_start_of_step_1(self) -> None:
        results = self.play({"BND-08", "OUT-06"})
        self.assertEqual(results["BND-08"]["started"], "step 1 decides: answers-v2; the case says policy answers-v1, activePolicy answers-v1")
        self.assertNotIn("started", results["OUT-06"])

    def test_the_digests_come_before_the_first_start(self) -> None:
        seen: list[str] = []
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as out:
            seal, program = made_up_set.write_set(Path(folder)), Path(STUB[-1])
            digest = hashlib.sha256(program.read_bytes()).hexdigest()
            here = f"{platform.system().lower()}/{ {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine(), platform.machine()) }"
            with tempfile.TemporaryDirectory() as other, mock.patch.dict(runner.ENGINES, {digest: (here, "test")}), \
                    mock.patch("tests.engine.case_run.run_set", side_effect=lambda *_: seen.append(out.getvalue()) or []):
                self.assertEqual(runner.main(["run", folder, "--seal", seal, "--engine", str(program), "--out", str(Path(other) / "record.json")]), 0)
        shown = json.loads(seen[0])
        self.assertEqual((shown["set"], shown["engine"]), (seal, digest))
        self.assertEqual(len(shown["adapter"]), 4)

    def test_wrong_expectations_are_found(self) -> None:
        def spoil(files, cases):
            named = {case["id"]: case["expect"] for case in cases}
            named["ANS-01"][3]["value"] = 2
            named["ANS-04"][0]["value"] = {"decision": {**DENY, "reasonCode": "OTHER"}}
            named["BND-01"][1]["value"] = "OPA_UNAVAILABLE"
            named["BND-04"][0]["value"] = {"bundles": 1}
            named["DOR-01"][0]["value"]["status"] = 200
            named["NET-05"][0]["value"] = 0

        results = self.play({"ANS-01", "ANS-04", "BND-01", "BND-04", "DOR-01", "NET-04", "NET-05"}, spoil)
        self.assertEqual({name: entry["verdict"] for name, entry in results.items()}, {
            "ANS-01": "FAILED", "ANS-04": "FAILED", "BND-01": "PASSED", "BND-04": "VOID", "DOR-01": "VOID", "NET-04": "VOID", "NET-05": "FAILED",
        })
        self.assertEqual(results["BND-01"]["finerFailed"], ["outcome, name"])

    def test_a_faulty_adapter_is_found(self) -> None:
        with mock.patch.object(opa, "_require_active_policy", lambda *_: None):
            results = self.play({"ANS-01", "BND-01", "BND-02", "BND-04", "BND-06"})
        self.assertEqual({name for name, entry in results.items() if entry["verdict"] == "FAILED"}, {"BND-01", "BND-02", "BND-04", "BND-06"})
        with mock.patch.object(OpaClient, "ready", lambda *_, **__: True):
            results = self.play({"RDY-01", "RDY-02", "RDY-03"})
        self.assertEqual({name for name, entry in results.items() if entry["verdict"] == "FAILED"}, {"RDY-02", "RDY-03"})

    def test_a_refusal_that_never_reached_the_engine_is_void(self) -> None:
        def refuse(*_args, **_kwargs):
            raise ConnectionRefusedError()

        with mock.patch.object(runner._CountedSockets, "create_connection", refuse):
            results = self.play({"BND-01", "OUT-05"})
        self.assertEqual({name: entry["verdict"] for name, entry in results.items()}, {"BND-01": "VOID", "OUT-05": "PASSED"})

    def test_only_the_question_that_is_counted_may_stay_away(self) -> None:
        def spoil(files, cases):
            expect = next(case for case in cases if case["id"] == "OUT-01")["expect"]
            next(line for line in expect if line["at"].startswith("connections"))["value"] = 0

        shipped, calls = runner._CountedSockets.create_connection, []

        def second_fails(self, *args, **kwargs):
            calls.append(args)
            if len(calls) == 2:
                raise ConnectionRefusedError()
            return shipped(self, *args, **kwargs)

        with mock.patch.object(runner._CountedSockets, "create_connection", second_fails):
            results = self.play({"OUT-01"}, spoil)
        self.assertIn("a refusal whose question did not reach the engine", results["OUT-01"]["void"])

    def test_an_engine_that_does_not_start_is_void(self) -> None:
        results = self.play({"ANS-01", "DOR-11"}, lambda files, cases: files.update({"policies/answers-v1/data.json": b"{}\n"}) or files.pop("policy-digests.json") and files.update({"policy-digests.json": b"{}"}))
        self.assertEqual(results["ANS-01"]["verdict"], "VOID")
        self.assertIn("KeyError", results["ANS-01"]["log"])


if __name__ == "__main__":
    unittest.main()
