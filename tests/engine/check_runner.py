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
import shutil
import signal
import socket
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
from tests.engine import author_probes, case_run, made_up_set, run_opa_engine as runner, vectors
from tests.engine.case_run import run_set


DENY = {"allowed": False, "reasonCode": "DEFAULT_DENY", "obligations": [], "ttlSeconds": 0}
ALLOW = {"allowed": True, "reasonCode": "ALLOW", "obligations": [], "ttlSeconds": 5}
STUB = [sys.executable, "-B", str(Path(__file__).resolve().parent / "stub_engine.py")]
MODULE = (("policy.rego", b"package planeon.authz\n"),)
HERE = f"{platform.system().lower()}/{ {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine(), platform.machine()) }"


# What the cloud kit looks for in a file on its way home, written here a second time: a match of the first two holds the file
# back, a match of the last is written over.
HELD_BACK = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z.]+|://|/[h]ome/[^ :\"]+"
MAIL, HOUSE = "made-up" + "@" + "version.example.test", "/".join(("", "home", "made-up", "a"))


def apart(*texts: str) -> dict[str, str]:
    """What texts-apart.json holds for these texts."""
    return {hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest(): text for text in texts}


def setUpModule() -> None:
    """A folder of the tests' own: a test that is cut off must not stop a later run, and no test may touch a run's folder."""
    holder = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(holder.cleanup)
    runner.FOLDER = Path(holder.name) / "run"


def raw(text: object) -> bytes:
    return base64.b64decode(str(text))


def answering(**changes: object):
    """Every engine of the made-up set answers so."""
    shipped = made_up_set._stub
    return mock.patch.object(made_up_set, "_stub", lambda **answers: shipped(**{**answers, **changes}))


def ends(when: str):
    """Every engine of the made-up set ends by itself then."""
    return answering(ends=when)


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

    def test_a_closed_listener_gives_its_port_back(self) -> None:
        before = threading.enumerate()
        for asked in (False, True, False):
            listener = runner.Listener(18098)
            if asked:  # one that connects and says nothing: the thread is reading then, for two seconds
                self.addCleanup(socket.create_connection(("127.0.0.1", 18098)).close)
                limit = time.monotonic() + 5
                while not listener.connections and time.monotonic() < limit:
                    time.sleep(0.01)
                self.assertEqual(listener.connections, 1)
            listener.close()
            self.assertEqual(threading.enumerate(), before)
            with self.assertRaises(ConnectionRefusedError):
                socket.create_connection(("127.0.0.1", 18098), timeout=1)

    def test_a_listener_is_woken_and_not_only_closed(self) -> None:
        """As on Linux, where a close wakes nobody who waits in accept(); on another system no real socket shows that."""
        class LikeLinux:
            def __init__(self, *_) -> None:
                self.woken = threading.Event()

            def getsockname(self):
                return ("127.0.0.1", 1)

            def accept(self):
                self.woken.wait(8)
                raise OSError("no longer listening")

            def shutdown(self, how) -> None:
                self.woken.set() if how == socket.SHUT_RDWR else None
                raise OSError("as macOS may say")

            def close(self) -> None:
                return None

        before = threading.enumerate()
        with mock.patch.object(runner.socket, "create_server", LikeLinux):
            runner.Listener().close()
        self.assertEqual(threading.enumerate(), before)

    def test_calls_to_the_outside_are_counted_with_a_control(self) -> None:
        counter = runner.LeaveCounter()
        self.addCleanup(counter.close)
        self.engine.start(policy(), without=("--skip-version-check",), environment=counter.environment())
        self.engine.stop()
        self.assertEqual(counter.proxy.targets, ["http://version.example.test/"])
        self.assertEqual(counter.count(), 1)
        self.assertEqual(counter.parts(), {"listener": 1, "system": 0, "targets": ["http://version.example.test/"]})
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

    def test_the_record_holds_what_passed_through_the_socket(self) -> None:
        only = policy(view=ALLOW, big={**ALLOW, "obligations": ["x" * 100] * 1000})
        self.engine.start(only)
        self.session.context = {"step": 3}
        for action in ("view", "big"):  # the second reply is refused on its way, so only the wire has it
            said = self.session.ask(question(action), only.digest)
            entry = self.session.record[-1]
            wire, = entry["wire"]
            self.assertEqual((entry["step"], entry["outcome"]), (3, said))
            self.assertTrue(raw(wire["sent"]).startswith(b"POST /v1/data/planeon/authz/decision?provenance=true HTTP/1.1\r\n"))
            self.assertTrue(raw(wire["sent"]).endswith(b"\r\n\r\n" + raw(entry["request"])))
            self.assertIs(wire["sentWhole"], True)
            self.assertIn(b" 200 ", raw(wire["received"]).split(b"\r\n", 1)[0])
        self.assertGreater(len(raw(wire["received"])), 65536)
        answered = self.session.record[0]
        self.assertTrue(raw(answered["wire"][0]["received"]).endswith(raw(answered["response"])))
        self.engine.pause()
        self.session.ask(question("view"), only.digest)
        self.engine.resume()
        self.assertEqual([(copy["sentWhole"], copy["received"]) for copy in self.session.record[-1]["wire"]], [(True, "")])
        self.engine.kill()
        self.session.ask(question("view"), only.digest)
        self.assertEqual((self.session.record[-1]["wire"], self.session.record[-1]["failure"]), ([], "ConnectionRefusedError"))
        began = [entry["atSecond"] for entry in self.session.record]
        self.assertEqual(began, sorted(began))
        self.assertTrue(all(0 < entry["seconds"] < 2 for entry in self.session.record))

    def test_a_question_that_the_adapter_cannot_write_is_in_the_record(self) -> None:
        said = self.session.ask({**question("view"), "attributes": {"part": 0.5}}, policy().digest)
        entry, = self.session.record
        self.assertIs(said["allowed"], False)
        self.assertEqual((entry["failure"], entry["outcome"]), ("NOT_SENT", said))
        with self.assertRaisesRegex(runner.RunRefused, "differs"):
            runner.replay(entry, b"{}")

    def test_each_start_and_end_of_an_engine_is_kept(self) -> None:
        self.engine.start(policy())
        self.engine.kill()
        self.engine.start(policy())
        self.engine.stop()
        self.engine.start(policy(ends="at a question"))
        self.session.ask(question("view"), policy().digest)
        self.engine.process.wait(5)
        self.assertEqual((self.engine.alive, self.engine.end_code), (False, 7))
        self.engine.stop()
        history = self.engine.history
        self.assertEqual([entry["start"] for entry in history], [1, 2, 3])
        self.assertEqual([entry["ended"] for entry in history], ["killed by a step", "stopped by the runner", "by itself"])
        self.assertEqual([entry["endCode"] for entry in history], [-signal.SIGKILL, -signal.SIGTERM, 7])
        times = [entry[name] for entry in history for name in ("atSecond", "endedAtSecond")]
        self.assertEqual(times, sorted(times))
        self.assertEqual([entry["arguments"][:2] for entry in history], [["run", "--server"]] * 3)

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
        return json.loads(json.dumps(author_probes.play_all(program, "0" * 64), sort_keys=True))

    def test_every_probe_is_played_past_the_maker_and_counted(self) -> None:
        document = self.play()
        self.assertEqual({name: entry for name, entry in document["probes"].items() if not entry["asWanted"]}, {})
        self.assertEqual(list(document["probes"]), sorted(author_probes.WANTED))
        self.assertEqual(len(author_probes.WANTED), 25)
        counted = {name: entry["shown"]["count"] for name, entry in document["probes"].items()}
        self.assertEqual({name for name, count in counted.items() if count}, {name for name, wanted in author_probes.WANTED.items() if wanted["attempts"] == "some"})
        self.assertEqual({count for count in counted.values() if count}, {2})  # one for each of the two questions
        self.assertEqual({name: entry["shown"]["counted"]["listener"] for name, entry in document["probes"].items()}, counted)
        self.assertEqual({len(entry["shown"]["engine"]) for entry in document["probes"].values()}, {1})
        self.assertIn("rego_parse_error", document["probes"]["a comment between http and .send"]["shown"]["log"])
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
        document = self.play(["/usr/bin/false"])  # it never starts, but it does not say why
        unread = {name for name, wanted in author_probes.WANTED.items() if wanted["starts"] is False}
        self.assertEqual(len(unread), 6)
        self.assertEqual({name for name in unread if document["probes"][name]["shown"]["parse error"]}, set())
        self.assertFalse(any(entry["asWanted"] for entry in document["probes"].values()))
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
        self.assertEqual(len(results), 42)
        self.assertEqual({name: entry for name, entry in results.items() if entry["verdict"] != "PASSED" or entry["finerFailed"]}, {})
        json.dumps(list(results.values()))
        self.assertEqual({name for name, entry in results.items() if entry["unseen"] or "log" in entry}, set())
        for name, entry in results.items():
            for item in entry["exchanges"]:
                self.assertTrue({"step", "askedOf", "atSecond", "seconds", "outcome"} <= set(item), name)
                self.assertTrue(entry["atSecond"] <= item["atSecond"] <= entry["atSecond"] + entry["seconds"], name)
            self.assertFalse(any(item["ended"] == "by itself" for item in entry["starts"]), name)

    def test_an_engine_that_ends_by_itself_is_void_whatever_was_refused_then(self) -> None:
        refusals = {"ANS-02", "ANS-03", "BND-01", "BND-02", "BND-03", "BND-04", "OUT-03", "RDY-02"}
        for when in ("at a question", "after its first healthy answer"):
            with self.subTest(when=when), ends(when):
                results = self.play(refusals)
                self.assertEqual({name: entry["verdict"] for name, entry in results.items()}, dict.fromkeys(refusals, "VOID"))
                for name, entry in results.items():
                    self.assertTrue(any("ended by itself, end code 7" in said for said in entry["void"]), (name, entry["void"]))
                    self.assertIn("environment", entry["log"][0])

    def test_an_engine_that_is_about_to_end_is_noticed(self) -> None:
        """Its connection is closed 0.4 s before the process is gone. No refusal of that time counts, also not if a step takes
        the engine away before."""
        wanted = {"BND-01": "after the last step", "BND-05": "in step 2, before: replace", "RDY-02": "after the last step"}
        with ends("a while after a question"):
            results = self.play(set(wanted))
        for name, when in wanted.items():
            self.assertEqual(results[name]["verdict"], "VOID", name)
            self.assertIn(f"the engine ended by itself, end code 7, seen {when}", results[name]["void"])

    def test_a_question_that_was_over_before_the_kill_is_void(self) -> None:
        """OUT-02 kills the engine 0.2 s after the question. Whatever was over by then does not come from the kill."""
        def bare(files, cases):  # without what hides the verdict: the engine's own answer and the name
            case = next(case for case in cases if case["id"] == "OUT-02")
            case["expect"] = [line for line in case["expect"] if line["at"] != "engine" and not line.get("finer")]

        def no_kill(files, cases):
            bare(files, cases)
            del next(case for case in cases if case["id"] == "OUT-02")["steps"]

        shipped = runner.raw_request

        def by_hand(method, path, *args, **more):
            return (200, b"{}") if method == "POST" else shipped(method, path, *args, **more)

        over, before, late = "the question ended before the kill", "before the kill during the question", "a while after a question"
        for name, answers, change, verdict, void, failed in (
            ("1 it is cut by the kill", {}, bare, "PASSED", [], []),
            ("2 the engine ends by itself, its process goes 0.4 s later", {"ends": late}, bare, "VOID", [before, over], []),
            ("3 the engine ends by itself at once", {"ends": "at a question"}, bare, "VOID", ["", over], []),
            ("4 the engine lives and answers 500 at once", {"wait": "error"}, bare, "VOID", [over], []),
            ("5 the engine lives and cuts the connection at once", {"wait": "cut"}, bare, "VOID", [over], []),
            ("6 as 5, with every line of the case", {"wait": "cut"}, None, "VOID", [over], []),
            ("7 as 2, without the kill", {"wait": "slow", "ends": late}, no_kill, "VOID", ["after the last step"], []),
            ("8 the engine lives and allows at once", {"wait": made_up_set.ALLOW}, bare, "VOID", [over], ["outcome"]),
        ):
            with self.subTest(name=name), answering(**answers), mock.patch.object(runner, "raw_request", by_hand):
                entry = self.play({"OUT-02"}, change)["OUT-02"]
                self.assertEqual(entry["verdict"], verdict)
                self.assertEqual(len(entry["void"]), len(void), entry["void"])
                for said, words in zip(entry["void"], void):
                    self.assertTrue(said == over if words == over else said.startswith("the engine ended by itself, end code 7, seen ") and said.endswith(words), said)
                self.assertEqual([line for line in entry["failed"] if line not in entry["unseen"]], failed)
                self.assertEqual(vectors.remarks(entry), " (failed lines inside)" if failed else "")

    def test_not_ready_is_an_answer_only_if_it_can_be_shown(self) -> None:
        def refuse(*_args, **_kwargs):
            raise ConnectionRefusedError()

        shipped = made_up_set._stub
        late = mock.patch.object(made_up_set, "_stub", lambda **answers: shipped(**{**answers, "default": "slow"}))
        for name, change in (("deadline", late), ("connection", mock.patch.object(runner._CountedSockets, "create_connection", refuse))):
            with self.subTest(name=name), change:
                entry = self.play({"RDY-02"})["RDY-02"]
                self.assertEqual(entry["verdict"], "VOID")
                self.assertIn("not ready in step 0, but no whole answer of the engine says so", entry["void"])

    def test_the_question_by_hand_needs_its_answer(self) -> None:
        shipped = runner.raw_request
        for status in (0, 500):
            def answers(method, path, *args, **more):
                if method != "POST":
                    return shipped(method, path, *args, **more)
                time.sleep(1.1)  # long enough for the line that wants more than a second
                return status, b""

            with self.subTest(status=status), mock.patch.object(runner, "raw_request", answers):
                entry = self.play({"OUT-01"})["OUT-01"]
                self.assertEqual((entry["verdict"], entry["void"]), ("VOID", [f"the engine gave no answer by hand, status {status}"]))
                self.assertNotIn("by hand", entry["measured"])

    def test_an_error_in_one_case_is_void_and_the_others_go_on(self) -> None:
        def fails(method, name):
            shipped = getattr(case_run.CaseRun, method)

            def instead(run, *args, **more):
                if run.case.id == name:
                    raise KeyError("CANARY")
                return shipped(run, *args, **more)

            return mock.patch.object(case_run.CaseRun, method, instead)

        for method, name in (("prepare", "ANS-01"), ("ask", "OUT-02"), ("sums", "ANS-02")):
            with self.subTest(method=method), fails(method, name):
                results = self.play({"ANS-01", "ANS-02", "ANS-03", "OUT-02"})
                self.assertEqual({entry["id"] for entry in results.values() if entry["verdict"] == "VOID"}, {name})
                self.assertEqual({entry["verdict"] for entry in results.values()}, {"VOID", "PASSED"})
                void = results[name]["void"]
                if method == "ask":  # this question breaks at once in its thread, so it is over before the kill too
                    self.assertEqual(void.pop(0), "the question ended before the kill")
                self.assertRegex(void[0], r"\Aan unforeseen error: KeyError at check_runner\.py:\d+\Z")
                self.assertNotIn("CANARY", json.dumps(results))
                self.assertEqual(len(results[name]["exchanges"]), method == "sums")  # what was recorded before the error stays

    def test_an_older_folder_stops_every_case(self) -> None:
        runner.FOLDER.mkdir()
        self.addCleanup(runner.FOLDER.rmdir)
        results = self.play({"ANS-01", "DOR-11"})
        self.assertEqual({entry["verdict"] for entry in results.values()}, {"VOID"})
        self.assertIn("exists already", results["ANS-01"]["void"][0])

    def test_a_folder_that_stays_does_not_lose_the_case(self) -> None:
        """The case was played and its folder cannot be removed: the entry stays, made void. The next case finds the folder."""
        with mock.patch.object(runner.new_folder, "cleanup", side_effect=PermissionError("made up")):
            results = self.play({"ANS-01", "ANS-02"})
        shutil.rmtree(runner.FOLDER)
        first, second = results["ANS-01"], results["ANS-02"]
        self.assertEqual((first["verdict"], len(first["void"]), first["failed"]), ("VOID", 1, []))
        self.assertIn("an unforeseen error: PermissionError at ", first["void"][0])
        self.assertEqual([item["status"] for item in first["exchanges"]], [200])
        self.assertEqual(first["measured"]["starts"], 1)
        self.assertEqual((second["verdict"], second["exchanges"]), ("VOID", []))
        self.assertIn("exists already", second["void"][0])

    def test_a_question_that_starts_after_the_kill_proves_nothing(self) -> None:
        """The engine is killed 0.2 s after the question. A thread that comes later meets nobody, and that is no refusal of
        an engine that died during the question, also where no line counts the connections."""
        def no_line_counts(files, cases):
            case = next(case for case in cases if case["id"] == "OUT-02")
            case["expect"] = [line for line in case["expect"] if not line["at"].startswith("connections")]

        class Late(threading.Thread):
            def run(self) -> None:
                time.sleep(0.5)
                super().run()

        self.assertEqual(self.play({"OUT-02"}, no_line_counts)["OUT-02"]["verdict"], "PASSED")
        with mock.patch.object(case_run.threading, "Thread", Late):
            entry = self.play({"OUT-02"}, no_line_counts)["OUT-02"]
        self.assertEqual((entry["verdict"], entry["void"]), ("VOID", ["a refusal whose question did not reach the engine"]))
        self.assertEqual((entry["measured"]["outcome"]["refused"], entry["measured"]["outcome"]["connections"]), (True, 0))

    def test_the_record_says_who_was_asked_and_how_it_went(self) -> None:
        results = self.play({"ANS-01", "ANS-06", "BND-07", "DOR-03", "NET-01", "NET-05", "OUT-06", "RDY-03", "RDY-04"})
        self.assertEqual({entry["verdict"] for entry in results.values()}, {"PASSED"})
        asked = lambda name: [(item["step"], item["askedOf"]) for item in results[name]["exchanges"]]
        self.assertEqual(asked("ANS-01"), [(0, "engine start 1")])
        self.assertEqual(asked("ANS-06"), [])  # another organization than the policy's: the service asks nobody
        self.assertEqual(asked("BND-07"), [(1, "engine start 1"), (3, "engine start 2")])
        self.assertEqual(asked("NET-01"), [(0, "our own listener")])
        self.assertEqual(asked("OUT-06"), [(1, "engine start 1"), (3, "nobody: no engine runs")])
        self.assertEqual(asked("RDY-03"), [(1, "engine start 1"), (2, "engine start 1"), (3, "engine start 2")])
        self.assertEqual(asked("RDY-04")[0], (1, "nobody: no engine runs"))
        self.assertEqual({organization for item in results["RDY-03"]["exchanges"] for organization in [json.loads(raw(item["request"]))["input"]["organizationId"]]}, {"org-a"})
        by_hand = {name: [(item["why"], item["askedOf"], item["status"]) for item in results[name]["byTheRunner"]] for name in results}
        self.assertEqual(by_hand["ANS-01"], [("engine", "engine start 1", 200)])
        self.assertEqual(by_hand["BND-07"], [("engine", "engine start 3", 200)])
        self.assertEqual(by_hand["DOR-03"], [("the policy to write to", "engine start 1", 200), ("engine, the write", "engine start 1", 400)])
        self.assertEqual(by_hand["RDY-03"], [("health", "engine start 1", 200)])
        self.assertEqual([results[name]["byTheRunner"][-1]["freshForThisQuestion"] for name in ("ANS-01", "BND-07")], [False, True])
        answer = results["ANS-01"]["byTheRunner"][0]
        self.assertEqual(answer["sent"], results["ANS-01"]["exchanges"][0]["request"])
        self.assertIn(str(runner.FOLDER / "start-1/bundle.tar.gz"), raw(answer["response"]).decode())
        self.assertEqual([(item["port"], item["connections"]) for item in results["NET-01"]["listeners"]], [(18098, 0), (18099, 0), (8181, 1)])
        self.assertIn(b"307 Temporary Redirect", raw(results["NET-01"]["exchanges"][0]["wire"][0]["received"]))
        self.assertEqual([item["ended"] for item in results["OUT-06"]["starts"]], ["killed by a step"])
        self.assertEqual(results["NET-05"]["measured"]["leaving, its parts"], {"listener": 1, "system": 0, "targets": ["http://version.example.test/"]})
        exact = [results["ANS-01"]["seconds"], results["OUT-06"]["measured"]["step seconds 1"], answer["seconds"]]
        self.assertEqual([value for value in exact if value == round(value, 6)], [])

    def test_the_digest_is_the_one_in_the_bundle(self) -> None:
        shipped, other = runner.pack_engine_bundle, "sha256:" + "0" * 64
        for name, instead in (("revision", lambda digest, data, modules: shipped(other, data, modules)), ("content", lambda digest, data, modules: shipped(digest, b"{}", modules))):
            with self.subTest(name=name), mock.patch.object(runner, "pack_engine_bundle", instead):
                entry = self.play({"DOR-11"})["DOR-11"]
                self.assertEqual((entry["verdict"], entry["failed"]), ("FAILED", ["policy digest"]))
                self.assertIn("the files in it have sha256:", entry["measured"]["digest"])

    def test_a_question_that_comes_too_late_is_void(self) -> None:
        def spoil(files, cases):
            steps = next(case for case in cases if case["id"] == "OUT-06")["steps"]
            steps[2] = "Ask the same again, within 0 s of step 1."

        self.assertEqual(self.play({"OUT-06"}, spoil)["OUT-06"]["void"], ["the question came too late after step 1"])

    def test_the_record_names_the_start_of_step_1(self) -> None:
        results = self.play({"BND-08", "OUT-06"})
        self.assertEqual(results["BND-08"]["started"], "step 1 decides: answers-v2; the case says policy answers-v1, activePolicy answers-v1")
        self.assertNotIn("started", results["OUT-06"])

    def test_the_digests_come_before_the_first_start(self) -> None:
        seen: list[str] = []
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as out:
            seal, program = made_up_set.write_set(Path(folder)), Path(STUB[-1])
            digest = hashlib.sha256(program.read_bytes()).hexdigest()
            with tempfile.TemporaryDirectory() as other, mock.patch.dict(runner.ENGINES, {digest: (HERE, "test")}), \
                    mock.patch("tests.engine.case_run.run_set", side_effect=lambda *_: seen.append(out.getvalue()) or []):
                self.assertEqual(runner.main(["run", folder, "--seal", seal, "--engine", str(program), "--out", str(Path(other) / "record.json")]), 0)
        shown = json.loads(seen[0])
        self.assertEqual((shown["set"], shown["engine"]), (seal, digest))
        self.assertEqual(len(shown["adapter"]), 4)
        self.assertEqual(shown["code"], runner.code_digest(None))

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
        self.assertIn("KeyError", results["ANS-01"]["log"][-1])
        self.assertEqual([item["ended"] for item in results["ANS-01"]["starts"]], ["by itself"])


NO_PROBES = mock.patch.object(author_probes, "play_all", return_value={"probes": {}})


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

    def arguments(self, *only: str, change=None) -> list[str]:
        def keep(files, cases):
            if change is not None:
                change(files, cases)
            cases[:] = [case for case in cases if not only or case["id"] in only]

        (self.folder / "set").mkdir()
        self.seal = made_up_set.write_set(self.folder / "set", keep)
        return ["run", str(self.folder / "set"), "--seal", self.seal, "--engine", str(self.program), "--out", str(self.folder / "record.json")]

    def run_here(self, run_set_instead, *only: str, change=None, more=()) -> int:
        with mock.patch.dict(runner.ENGINES, {self.digest: (HERE, "test")}), contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()) as said, mock.patch("tests.engine.case_run.run_set", side_effect=run_set_instead):
            try:
                return runner.main([*self.arguments(*only, change=change), *more])
            finally:
                self.shown, self.said = out.getvalue(), said.getvalue()

    def test_the_end_code_and_the_texts_say_what_did_not_pass(self) -> None:
        def value(case_id, index, wanted):
            return lambda files, cases: next(case for case in cases if case["id"] == case_id)["expect"][index].update(value=wanted)

        both = lambda files, cases: [value("BND-04", 0, {"bundles": 1})(files, cases), value("BND-04", 1, {"allowed": True, "refused": False})(files, cases)]
        play = lambda found, program, done: run_set(found, program, done, window=1.5)
        for name, change, code, lines, printed in (
            ("all", None, 0, ["ANS-01 PASSED", "BND-04 PASSED"], {"passed": 2, "failed": [], "void": [], "finerFailed": [], "remarks": []}),
            ("finer", value("BND-04", 2, "OTHER"), 4, ["ANS-01 PASSED", "BND-04 PASSED (finer failed)"],
             {"passed": 2, "failed": [], "void": [], "finerFailed": ["BND-04"], "remarks": ["BND-04 PASSED (finer failed)"]}),
            ("failed", value("ANS-01", 2, 7), 1, ["ANS-01 FAILED", "BND-04 PASSED"], {"passed": 1, "failed": ["ANS-01"], "void": [], "finerFailed": [], "remarks": []}),
            ("void", value("BND-04", 0, {"bundles": 1}), 1, ["ANS-01 PASSED", "BND-04 VOID"], {"passed": 1, "failed": [], "void": ["BND-04"], "finerFailed": [], "remarks": []}),
            ("void over a failed line", both, 1, ["ANS-01 PASSED", "BND-04 VOID (failed lines inside)"],
             {"passed": 1, "failed": [], "void": ["BND-04"], "finerFailed": [], "remarks": ["BND-04 VOID (failed lines inside)"]}),
        ):
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.folder) as inner, NO_PROBES, \
                    mock.patch.object(self, "folder", Path(inner)):
                self.assertEqual(self.run_here(play, "ANS-01", "BND-04", change=change), code)
                self.assertEqual((Path(inner) / "verdicts-running.txt").read_text(encoding="ascii").splitlines()[1:], lines)
                shown = json.loads(self.shown.split("\n", 1)[1])
                self.assertEqual({name: shown[name] for name in printed}, printed)
                self.assertEqual(shown["failureWords"], {})

    def test_the_verdicts_are_shown_before_the_probes(self) -> None:
        with mock.patch.object(author_probes, "play_all", side_effect=RuntimeError("made up")), self.assertRaisesRegex(RuntimeError, "made up"):
            self.run_here(lambda found, program, done: run_set(found, program, done, window=1.5), "OUT-05")
        shown = json.loads(self.shown.split("\n", 1)[1])
        self.assertEqual((shown["passed"], shown["failureWords"]), (1, {"OUT-05": ["ConnectionRefusedError"]}))

    def test_a_run_needs_the_approved_line_and_the_record_names_the_source(self) -> None:
        source, found = {"commit": "a" * 40, "tree": "b" * 40}, self.folder / "approved.json"
        starter = self.folder / "starter.py"
        starter.write_text("made up\n", encoding="ascii")
        more = ("--approved", str(found), "--started-by", str(starter))
        with contextlib.redirect_stdout(io.StringIO()) as out, mock.patch.dict(runner.ENGINES, {self.digest: (HERE, "test")}):
            made_up_set.write_set(self.folder / "same", lambda files, cases: cases.__setitem__(slice(None), [case for case in cases if case["id"] == "ANS-01"]))
            seal = hashlib.sha256((self.folder / "same/SHA256SUMS").read_bytes()).hexdigest()
            self.assertEqual(runner.main(["digests", str(self.folder / "same"), "--seal", seal, "--engine", str(self.program), "--started-by", str(starter)]), 0)
        line = json.loads(out.getvalue())
        for name, wrong in (
            ("code", {**line, **source, "code": {**line["code"], "sha256": "0" * 64}}), ("commit", {**line, "tree": source["tree"]}),
            ("tree", {**line, **source, "tree": "b" * 39}), ("set", {**line, **source, "set": "0" * 64}), ("more", {**line, **source, "more": 1}),
        ):
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.folder) as inner, mock.patch.object(self, "folder", Path(inner)):
                found.write_text(json.dumps(wrong), encoding="ascii")
                self.assertEqual(self.run_here(lambda *_: self.fail("the run began"), "ANS-01", more=more), 2)
                self.assertEqual(self.said, f"run refused: differs from what was approved: {name}\n")
                self.assertEqual([path.name for path in Path(inner).iterdir()], ["set"])
        found.write_text(json.dumps({**line, **source}), encoding="ascii")
        with NO_PROBES:
            self.assertEqual(self.run_here(lambda found, program, done: run_set(found, program, done, window=1.5), "ANS-01", more=more), 0)
        self.assertEqual(json.loads(self.shown.split("\n", 1)[0]), line)
        record = json.loads((self.folder / "record.json").read_text(encoding="utf-8"))
        self.assertEqual({name: record[name] for name in ("commit", "tree", "code", "adapter")}, {**source, "code": line["code"], "adapter": line["adapter"]})
        self.assertEqual(record["software"]["python"], f"{platform.python_implementation()} {platform.python_version()}")
        self.assertEqual(record["software"], runner.software())
        self.assertEqual(record["readings"], list(runner.READINGS))
        self.assertGreater(record["time"]["writtenAtSecond"], record["cases"][0]["atSecond"])

    def test_a_folder_that_stands_already_refuses_the_run(self) -> None:
        for make in (runner.FOLDER.mkdir, lambda: runner.FOLDER.symlink_to(self.folder / "nowhere")):
            make()
            with tempfile.TemporaryDirectory(dir=self.folder) as inner, mock.patch.object(self, "folder", Path(inner)):
                self.assertEqual(self.run_here(lambda *_: self.fail("the run began"), "ANS-01"), 2)
            self.assertIn("exists already", self.said)
            runner.FOLDER.unlink() if runner.FOLDER.is_symlink() else runner.FOLDER.rmdir()

    def test_a_run_cut_in_the_middle_keeps_its_verdicts_and_says_that_it_did_not_end(self) -> None:
        driver = self.folder / "driver.py"
        driver.write_text(
            f"import pathlib\nimport sys\nsys.path[:0] = {sys.path!r}\nfrom tests.engine import run_opa_engine as runner\n"
            f"runner.FOLDER = pathlib.Path({str(self.folder / 'cut')!r})\n"
            f"runner.ENGINES[{self.digest!r}] = ({HERE!r}, 'test')\nraise SystemExit(runner.main(sys.argv[1:]))\n", encoding="utf-8")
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
        self.assertEqual(first, "RUN NOT ENDED. 42 cases are planned; a case without a line below has no verdict, neither passed nor failed.")
        self.assertTrue(4 < len(lines) < 42, len(lines))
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
        texts = json.loads((self.folder / "texts-apart.json").read_text())
        (digest, _), = apart("http://version.example.test/").items()
        self.assertEqual(json.loads((self.folder / "record.json").read_text())["cases"][2]["measured"]["leaving, its parts"]["targets"], [{"textApart": digest}])
        self.assertIn(digest, texts)
        for name in ("record.json", "author-probes.json"):
            self.assertNotRegex((self.folder / name).read_text(encoding="utf-8"), HELD_BACK)
        for name, entry in probes["probes"].items():
            targets = entry["shown"]["counted"]["targets"]
            self.assertEqual(len(targets), entry["shown"]["count"], name)
            self.assertTrue(all(texts[target["textApart"]].startswith("http://127.0.0.1:") for target in targets), name)

    def test_no_text_of_the_set_holds_the_record_back(self) -> None:
        """The policy answers with texts of that kind and the set wants them. The verdict is reached on them as they are."""
        texts = sorted([HOUSE, "https://version.example.test/a", MAIL])
        answer = {**ALLOW, "obligations": sorted([*texts, "plain"])}

        def change(files, cases):
            files["policies/answers-v1/data.json"] = data = json.dumps({"stub": {"default": DENY, "view": answer}}).encode()
            digest = vectors.Policy((("policy.rego", files["policies/answers-v1/policy.rego"]),), data).digest
            files["policy-digests.json"] = json.dumps({**json.loads(files["policy-digests.json"]), "answers-v1": digest}).encode()
            case = next(case for case in cases if case["id"] == "ANS-01")
            case["expect"] = [{**line, "value": {"decision": answer}} for line in case["expect"] if line["at"] == "outcome"]

        with NO_PROBES:
            self.assertEqual(self.run_here(lambda found, program, done: run_set(found, program, done, window=1.5), "ANS-01", change=change), 0)
        written = (self.folder / "record.json").read_text(encoding="utf-8")
        self.assertNotRegex(written, HELD_BACK)
        kept = {text: digest for digest, text in apart(*texts).items()}
        wanted = [{"textApart": kept[text]} if text in kept else text for text in answer["obligations"]]
        self.assertEqual(json.loads(written)["cases"][0]["measured"]["outcome"]["decision"]["obligations"], wanted)
        self.assertEqual(json.loads((self.folder / "texts-apart.json").read_text(encoding="utf-8")), apart(*texts))

    def test_one_address_in_the_log_does_not_take_the_reason_away(self) -> None:
        """The engine's log is the only reason of an engine that did not start. Each of its lines is a text of its own."""
        address = "it read https://version.example.test/a"
        self.program.write_text(f'#!/bin/sh\necho "the first line"\necho "{address}"\necho "the reason" >&2\nexit 1\n', encoding="utf-8")
        self.digest = hashlib.sha256(self.program.read_bytes()).hexdigest()
        with NO_PROBES:
            self.assertEqual(self.run_here(lambda found, program, done: run_set(found, program, done, window=1.5), "ANS-01"), 1)
        entry, = json.loads((self.folder / "record.json").read_text(encoding="utf-8"))["cases"]
        self.assertEqual((entry["verdict"], entry["void"][0]), ("VOID", "the engine did not start; see engine-1.log"))
        digest, = apart(address)
        self.assertEqual(entry["log"], ["the first line", {"textApart": digest}, "the reason"])
        self.assertEqual(json.loads((self.folder / "texts-apart.json").read_text(encoding="utf-8")), apart(address))

    def test_every_text_is_looked_at_as_its_file_shows_it(self) -> None:
        mail, half = "\u00e9" + "@" + "x.y", "\ud800://"  # the file has \u00e9, so letters stand before the sign
        document = {"a": [1, None, True, 0.5, ("see http://x",)], MAIL: {"b": mail}, "c": half, "d": "x: / y/z @ w", "e": HOUSE}
        texts = runner.TextsApart(self.folder / "texts-apart.json")
        texts.write(self.folder / "one.json", document)
        digest = {text: digest for digest, text in apart("see http://x", MAIL, mail, half, HOUSE).items()}
        self.assertEqual(json.loads((self.folder / "one.json").read_text()), {
            "a": [1, None, True, 0.5, [{"textApart": digest["see http://x"]}]], f"textApart {digest[MAIL]}": {"b": {"textApart": digest[mail]}},
            "c": {"textApart": digest[half]}, "d": "x: / y/z @ w", "e": {"textApart": digest[HOUSE]}})
        texts.write(self.folder / "two.json", {"f": "ftp://y"})
        self.assertEqual(json.loads((self.folder / "texts-apart.json").read_text()), apart("see http://x", MAIL, mail, half, HOUSE, "ftp://y"))
        for name in ("one.json", "two.json"):
            self.assertNotRegex((self.folder / name).read_text(), HELD_BACK)
        self.assertEqual(sorted(path.name for path in self.folder.glob("*.*")), ["one.json", "texts-apart.json", "two.json"])
        with self.assertRaises(IsADirectoryError):
            texts.write(self.folder, {"g": "x://z"})
        self.assertIn("x://z", json.loads((self.folder / "texts-apart.json").read_text()).values())  # the text comes first

    def test_an_error_in_the_middle_or_at_the_record_is_no_end(self) -> None:
        def breaks(found, program, done):
            done({"id": "ANS-01", "verdict": "FAILED"})
            raise RuntimeError("made up")

        with self.assertRaisesRegex(RuntimeError, "made up"):
            self.run_here(breaks)
        self.assertRegex(self.running.read_text(encoding="ascii"), r"\ARUN NOT ENDED\. 42 [^\n]+\nANS-01 FAILED\n\Z")

    def test_a_record_that_cannot_be_written_is_no_end(self) -> None:
        with self.assertRaises(TypeError):
            self.run_here(lambda found, program, done: [{"id": "ANS-01", "verdict": "PASSED", "finerFailed": [], "odd": {1}}])
        self.assertTrue(self.running.read_text(encoding="ascii").startswith("RUN NOT ENDED"))

    def test_an_older_file_is_not_written_over(self) -> None:
        for name in ("verdicts-running.txt", "record.json", "author-probes.json", "texts-apart.json"):
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.folder) as inner, mock.patch.object(self, "folder", Path(inner)):
                (Path(inner) / name).write_text("older", encoding="ascii")
                self.assertEqual(self.run_here(lambda *_: self.fail("the run began")), 2)
                self.assertIn("a record exists already", self.said)
                self.assertEqual((Path(inner) / name).read_text(encoding="ascii"), "older")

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
        self.assertEqual(entry["void"], [f"the engine ended by itself, end code {-signal.SIGKILL}", "its control NET-05 did not pass"])
        self.assertLess(seconds, 3.0)


if __name__ == "__main__":
    unittest.main()
