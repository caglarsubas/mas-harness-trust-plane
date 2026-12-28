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
import os
import platform
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from planeon_trust.common import opa
from planeon_trust.common.opa import OpaClient, OpaDenied
from tests.engine import author_probes, made_up_set, run_opa_engine as runner, vectors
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


    def test_a_refusal_at_the_wire_replays_under_its_own_name(self) -> None:
        large = policy(view={**ALLOW, "obligations": ["x" * 100] * 1000})
        self.engine.start(large)
        self.assertEqual(self.session.ask(question("view"), large.digest)["refused"], "OPA_RESPONSE_INVALID")
        entry = self.session.record[-1]
        self.assertNotIn("response", entry)
        with self.assertRaisesRegex(OpaDenied, "OPA_RESPONSE_INVALID"):
            OpaClient(transport=lambda body, _: runner.replay(entry, body)).evaluate(question("view"), policy_digest=large.digest)


class AuthorProbeTests(unittest.TestCase):
    """The stand-in plays the engine that the probes want; so these tests are about the probes, not about an engine."""

    def play(self, program=STUB):
        runner.require_isolated()
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "author-probes.json"
            author_probes.write(out, program, "0" * 64)
            return json.loads(out.read_text(encoding="utf-8"))

    def test_every_probe_is_played_past_the_maker_and_counted(self) -> None:
        document = self.play()
        self.assertEqual({name: entry for name, entry in document["probes"].items() if not entry["asWanted"]}, {})
        self.assertEqual(list(document["probes"]), sorted(author_probes.WANTED))
        self.assertEqual(len(author_probes.WANTED), 25)
        counted = {name: entry["shown"]["count"] for name, entry in document["probes"].items()}
        self.assertEqual({name for name, count in counted.items() if count}, {name for name, wanted in author_probes.WANTED.items() if wanted["attempts"] == "some"})
        self.assertEqual({count for count in counted.values() if count}, {2})  # one for each of the two questions
        self.assertIn("made-up parse error", document["probes"]["a comment between http and .send"]["shown"]["log"])
        made = {name for name, entry in document["probes"].items() if entry["shown"]["maker"] == "made"}
        self.assertEqual(made, {"package data.system", "package data.system.bundles", "a path outside ASCII", "an import that is a call", "a byte order mark in a comment"})
        self.assertEqual(document["builtIns"], {"names": ["http.send", "plus", "rand.intn"], "changing": ["http.send", "rand.intn"], "changingAndNotRefused": ["rand.intn"]})

    def test_what_the_maker_takes_is_played_as_the_maker_packs_it(self) -> None:
        with mock.patch.object(runner, "bundle_of", return_value=b"no bundle"):
            document = self.play()
        self.assertFalse(any(entry["shown"]["starts"] for entry in document["probes"].values()))
        for place in ("data.system", "data.system.bundles"):
            (_, other), (_, asked) = author_probes.content(f"package {place}", "", "")[1]
            self.assertTrue(other.startswith(f"package {place}\n"))
            self.assertIn(f'\n\tdata.{place}.probe.manifest.revision == "{author_probes.OTHER}"\n\tnot {place}.probe\n', asked)
        (path, _), = author_probes.content("a path outside ASCII", "", "")[1]
        self.assertEqual({len(sign.encode()) for sign in path}, {1, 2, 3, 4})

    def test_another_end_and_a_probe_that_could_not_be_played_are_shown(self) -> None:
        document = self.play(["/usr/bin/false"])
        for name, wanted in author_probes.WANTED.items():
            self.assertEqual(document["probes"][name]["asWanted"], wanted["starts"] is False, name)
        self.assertIn("end code 1", document["builtIns"]["void"])
        with mock.patch.object(runner, "port_open", return_value=True):
            document = self.play()
        self.assertFalse(any(entry["asWanted"] for entry in document["probes"].values()))
        self.assertIn("already listens", document["probes"]["a comment between http and .send"]["shown"]["void"])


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


class CutRunTests(unittest.TestCase):
    """A run that is cut off keeps the verdicts it had; a window ends early only when nothing can change any more."""

    def setUp(self) -> None:
        runner.require_isolated()
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.folder = Path(holder.name)
        self.running = self.folder / "verdicts-running.txt"
        self.program = self.folder / "stand-in"
        self.program.write_text("#!/bin/sh\nexec " + " ".join(f'"{part}"' for part in STUB) + ' "$@"\n', encoding="utf-8")
        self.program.chmod(0o700)
        self.digest = hashlib.sha256(self.program.read_bytes()).hexdigest()
        self.here = f"{platform.system().lower()}/{ {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine(), platform.machine()) }"

    def arguments(self, *only: str) -> list[str]:
        def keep(files, cases):
            cases[:] = [case for case in cases if not only or case["id"] in only]

        (self.folder / "set").mkdir()
        seal = made_up_set.write_set(self.folder / "set", keep)
        return ["run", str(self.folder / "set"), "--seal", seal, "--engine", str(self.program), "--out", str(self.folder / "record.json")]

    def run_here(self, run_set_instead, *only: str) -> int:
        with mock.patch.dict(runner.ENGINES, {self.digest: (self.here, "test")}), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch("tests.engine.case_run.run_set", side_effect=run_set_instead):
            return runner.main(self.arguments(*only))

    def test_a_run_cut_in_the_middle_keeps_its_verdicts_and_says_that_it_did_not_end(self) -> None:
        driver = self.folder / "driver.py"
        driver.write_text(
            f"import sys\nsys.path[:0] = {sys.path!r}\nfrom tests.engine import run_opa_engine as runner\n"
            f"runner.ENGINES[{self.digest!r}] = ({self.here!r}, 'test')\nraise SystemExit(runner.main(sys.argv[1:]))\n", encoding="utf-8")
        run = subprocess.Popen([sys.executable, "-B", str(driver), *self.arguments()], stdout=subprocess.DEVNULL, start_new_session=True)
        try:
            limit = time.monotonic() + 30
            while time.monotonic() < limit and run.poll() is None and not (self.running.exists() and self.running.read_bytes().count(b"\n") > 5):
                time.sleep(0.02)
            self.assertIsNone(run.poll(), "the run ended before it could be cut")
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(run.pid, signal.SIGKILL)  # the runner and its engine at once, as at a time limit
            run.wait(10)
        first, *lines = self.running.read_text(encoding="ascii").splitlines()
        self.assertEqual(first, "RUN NOT ENDED. 40 cases are planned; a case without a line below has no verdict, neither passed nor failed.")
        self.assertTrue(4 < len(lines) < 40, len(lines))
        self.assertEqual(lines[:5], ["ANS-01 PASSED", "ANS-02 PASSED", "ANS-03 PASSED", "ANS-04 PASSED", "ANS-05 PASSED"])
        self.assertFalse((self.folder / "record.json").exists())

    def test_a_run_that_ends_says_so_after_its_record_is_written(self) -> None:
        seen = []

        def watched(found, program, done):
            def also(entry):
                done(entry)
                seen.append(self.running.read_text(encoding="ascii"))  # on the disk before the next case begins

            return run_set(found, program, also, window=1.5)

        self.assertEqual(self.run_here(watched, "ANS-01", "NET-04", "NET-05"), 0)
        first = ". 3 cases are planned; a case without a line below has no verdict, neither passed nor failed.\n"
        lines = ["ANS-01 PASSED\n", "NET-04 PASSED, counts only if NET-05 passed\n", "NET-05 PASSED\n"]
        self.assertEqual(seen, ["RUN NOT ENDED" + first + "".join(lines[:number]) for number in (1, 2, 3)])
        self.assertEqual(self.running.read_text(encoding="ascii"), "RUN HAS ENDED" + first + "".join(lines))
        self.assertEqual([entry["verdict"] for entry in json.loads((self.folder / "record.json").read_text())["cases"]], ["PASSED"] * 3)
        probes = json.loads((self.folder / "author-probes.json").read_text())
        self.assertEqual((probes["engine"], {entry["asWanted"] for entry in probes["probes"].values()}), (self.digest, {True}))

    def test_an_error_in_the_middle_or_at_the_record_is_no_end(self) -> None:
        def breaks(found, program, done):
            done({"id": "ANS-01", "verdict": "FAILED"})
            raise RuntimeError("made up")

        with self.assertRaisesRegex(RuntimeError, "made up"):
            self.run_here(breaks)
        self.assertRegex(self.running.read_text(encoding="ascii"), r"\ARUN NOT ENDED\. 40 [^\n]+\nANS-01 FAILED\n\Z")

    def test_a_record_that_cannot_be_written_is_no_end(self) -> None:
        with self.assertRaises(TypeError):
            self.run_here(lambda found, program, done: [{"id": "ANS-01", "verdict": "PASSED", "finerFailed": [], "odd": {1}}])
        self.assertTrue(self.running.read_text(encoding="ascii").startswith("RUN NOT ENDED"))

    def test_an_older_file_is_not_written_over(self) -> None:
        self.running.write_text("older", encoding="ascii")
        with contextlib.redirect_stderr(io.StringIO()) as said:
            self.assertEqual(self.run_here(lambda *_: self.fail("the run began")), 2)
        self.assertIn("exists already", said.getvalue())
        self.assertEqual(self.running.read_text(encoding="ascii"), "older")

    def window(self, name: str, change=None, window: float = 4.0):
        with tempfile.TemporaryDirectory() as folder:
            seal = made_up_set.write_set(Path(folder), change)
            found = vectors.load_set(Path(folder), seal, runner.chart_start_line("<bundle>"))
        found = dataclasses.replace(found, cases=tuple(case for case in found.cases if case.id == name))
        began = time.monotonic()
        entry = run_set(found, STUB, window=window)[0]
        return entry, time.monotonic() - began

    def test_the_window_ends_when_the_wanted_attempts_were_seen(self) -> None:
        entry, seconds = self.window("NET-05")
        self.assertEqual((entry["verdict"], entry["measured"]["leaving"]), ("PASSED", 1))
        self.assertLess(seconds, 3.0)
        self.assertLess(entry["measured"]["seconds watched"], 3.0)

    def test_the_window_stays_whole_where_a_later_attempt_would_count(self) -> None:
        entry, seconds = self.window("NET-04")
        self.assertEqual(entry["measured"]["leaving"], 0)
        self.assertGreaterEqual(entry["measured"]["seconds watched"], 4.0)

        def more(files, cases):
            next(case for case in cases if case["id"] == "NET-05")["expect"][0]["value"] = {"atLeast": 2}

        entry, seconds = self.window("NET-05", more, 2.0)
        self.assertEqual((entry["verdict"], entry["measured"]["leaving"]), ("FAILED", 1))
        self.assertGreaterEqual(seconds, 2.0)

    def test_the_window_ends_with_the_engine(self) -> None:
        shipped = runner.Engine.start_with

        def dies(engine, *args, **kwargs):
            shipped(engine, *args, **kwargs)
            threading.Timer(0.3, engine.process.kill).start()

        with mock.patch.object(runner.Engine, "start_with", dies):
            entry, seconds = self.window("NET-04")
        self.assertIn("the engine ended by itself", entry["void"])
        self.assertLess(seconds, 3.0)


if __name__ == "__main__":
    unittest.main()
