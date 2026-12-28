"""The loader of the sealed vectors: it refuses what it does not know and never shows what a set expects. No engine, no socket."""

import contextlib
import errno
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.engine import made_up_set, run_opa_engine as runner, vectors


LINE = runner.chart_start_line("<bundle>")


class SetCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def load(self, change=None):
        return vectors.load_set(self.root, made_up_set.write_set(self.root, change), LINE)

    def problems(self, change):
        with tempfile.TemporaryDirectory() as folder:
            seal = made_up_set.write_set(Path(folder), change)
            with self.assertRaises(vectors.SetRefused) as caught:
                vectors.load_set(Path(folder), seal, LINE)
        return caught.exception.problems


def on(case_id, **members):
    return lambda files, cases: next(case for case in cases if case["id"] == case_id).update(members)


def line(case_id, index, **members):
    return lambda files, cases: next(case for case in cases if case["id"] == case_id)["expect"][index].update(members)


def file(name, body):
    return lambda files, cases: files.update({name: body})


def without(case_id, member):
    return lambda files, cases: next(case for case in cases if case["id"] == case_id).pop(member)


def asks(**change):
    question = {
        "organizationId": "org-a", "subjectId": "user-1", "action": "view", "resource": {"kind": "harness", "id": "one"},
        "attributes": {}, "mutation": False, "policyDigest": "@POLICY_DIGEST@",
    }
    return file("inputs/view.json", json.dumps({"input": {**question, **change}}).encode())


class LoaderTests(SetCase):
    def test_every_word_of_the_form_is_understood(self):
        found = self.load()
        self.assertEqual(len(found.cases), 42)
        words = {vectors.read_word(entry["at"]).kind for case in found.cases for entry in case.expect}
        self.assertEqual(words, set(vectors.SHAPES))
        done = {operation for case in found.cases for step in case.steps for operation, _ in step.operations}
        self.assertEqual(done, {operation for _, operations in vectors.STEPS for operation, _ in operations})
        self.assertEqual({(case.through, case.start) for case in found.cases}, {(through, start) for through, starts in vectors.PAIRS.items() for start in starts})

    def test_seal(self):
        seal = made_up_set.write_set(self.root)
        for wrong in ("0" * 64, seal[:7], seal.upper(), ""):
            with self.subTest(wrong=wrong), self.assertRaises(vectors.SetRefused):
                vectors.load_set(self.root, wrong, LINE)
        self.assertEqual(vectors.load_set(self.root, seal[:8], LINE).seal, seal)
        for name, body in (("cases.json", (self.root / "cases.json").read_bytes() + b"\n"), ("more.txt", b"x")):
            with self.subTest(name=name):
                before = (self.root / name).read_bytes() if (self.root / name).exists() else None
                (self.root / name).write_bytes(body)
                with self.assertRaises(vectors.SetRefused) as caught:
                    vectors.load_set(self.root, seal, LINE)
                self.assertIn(name, caught.exception.problems[0])
                (self.root / name).unlink() if before is None else (self.root / name).write_bytes(before)

    def test_nothing_unknown_is_skipped(self):
        for expected, change in (
            ("unknown word at", line("ANS-01", 0, at="engines")),
            ("unknown word at", line("ANS-01", 0, at="step 10")),
            ("unknown shape", line("ANS-01", 0, value={"status": 200, "colour": "red"})),
            ("unknown shape", line("ANS-01", 1, value={"decision": {"allowed": True}})),
            ("unknown shape", line("ANS-01", 2, value=True)),
            ("unknown members", line("ANS-01", 0, hint="x")),
            ("unknown basis", line("ANS-01", 0, basis="guess")),
            ("finer does not fit", line("ANS-02", 2, finer=False)),
            ("finer does not fit", line("ANS-02", 1, finer=True)),
            ("a mark stands in the value", line("DOR-13", 1, value="@POLICY_DIGEST@")),
            ("nothing is measured there", line("BND-07", 1, at="step 2")),
            ("nothing is measured there", line("ANS-01", 1, at="step 1")),
            ("nothing is measured there", line("RDY-01", 0, at="outcome", value={"allowed": False, "refused": True})),
            ("nothing is measured there", line("DOR-11", 0, at="ready", value=True)),
            ("unknown step", on("OUT-06", steps=["Ask.", "Kill the engine gently."])),
            ("unknown step", on("OUT-06", steps=["Ask", "Kill the engine."])),
            ("no usable policy", on("BND-07", steps=["Active policy and engine: answers-v1. Ask.", "Activate answers-v9; the engine stays."])),
            ("no file of the set", on("OUT-01", steps=["Ask.", "At once: ask inputs/none.json."])),
            ("looks back", on("OUT-06", steps=["Ask the same again."])),
            ("no running question", on("OUT-02", steps=["Kill the engine.", "After 0.2 s kill the engine (SIGKILL)."])),
            ("needs the service", on("OUT-06", steps=["Ask.", "Revoke answers-v1; the engine stays."])),
            ("own start", on("BND-07", steps=["Active policy and engine: answers-v1. Ask.", "Active policy and engine: answers-v1."])),
            ("own start", on("BND-05", steps=["Engine with manifests/bare.json. Ask."])),
            ("no usable policy", on("BND-08", steps=["Active policy and engine: answers-v9. Ask."])),
            ("policy names no usable policy", on("BND-08", policy="policies/answers-v9")),
            ("activePolicy names no usable policy", on("BND-08", activePolicy="policies/no-data")),
            ("unknown members: speed", on("ANS-01", speed=1)),
            ("unknown pair", on("ANS-01", start="S2")),
            ("unknown pair", on("ANS-01", through="client")),
            ("names no usable policy", on("ANS-01", policy="policies/none")),
            ("names no usable policy", on("ANS-01", policy="policies/no-data")),
            ("policy is no path of a policy folder", on("ANS-01", policy="answers-v1")),
            ("activePolicy is no path of a policy folder", on("ANS-01", activePolicy="policies/answers-v1/data.json")),
            ("start S3", on("BND-03", policy="policies/reaching", activePolicy="policies/reaching")),
            ("finer does not fit", line("DOR-12", 1, finer=False)),
            ("nothing is measured there", line("DOR-12", 1, at="outcome, name")),
            ("nothing is measured there", line("ANS-01", 1, at="maker, file named", value="policy.rego", finer=True)),
            ("nothing is measured there", line("BND-03", 1, at="maker", value={"bundle": "made"})),
            ("nothing is measured there", line("ANS-04", 1, at="policy digest", value="sha256:" + "0" * 64)),
            ("nothing is measured there", line("OUT-03", 0, at="connections to 127.0.0.1:8181 for this question", value=1)),
            ("input names no file", on("ANS-01", input="cases.json")),
            ("manifest and start S1M", on("ANS-01", manifest="manifests/wrong.json")),
            ("belong together", on("ANS-01", reply="replies/good.json")),
            ("no host name", on("NET-03", engineHost="a/b")),
            ("unknown variable or address", on("NET-02", environment={"HTTP_PROXY": "http://192.0.2.1:3128"})),
            ("write and its step", on("DOR-01", steps=["Ask."])),
            ("unknown path", on("DOR-01", write={"method": "PUT", "path": "/v1/config", "body": None})),
            ("not understood", on("DOR-01", write={"method": "POST", "path": "/v1/data", "body": None})),
            ("deadlineSeconds", on("ANS-01", deadlineSeconds=30)),
            ("no usable id", on("ANS-01", id="first")),
            ("stands twice", on("ANS-01", id="ANS-02")),
            ("control NET-05 is missing", on("NET-05", id="NET-06")),
            ("another digest", file("policy-digests.json", b'{"answers-v1": "sha256:0"}')),
            ("start line of the chart", file("starts.json", b'{"S1": {"args": ["run"]}}')),
            ("unknown mark", file("inputs/view.json", b'{"input": {"policyDigest": "@DIGEST@"}}')),
            ("another form", file("inputs/view.json", b'{"question": {}}')),
            ("another form", file("manifests/second.json", b'{"revision": "x"}')),
            ("cannot be written as the adapter writes a question", asks(attributes={"part": 0.5})),
            ("cannot be written as the adapter writes a question", asks(attributes={"number": 2**60})),
            ("organization belongs to every case", without("ANS-04", "organization")),
            ("organization belongs to every case", without("RDY-01", "organization")),
            ("organization belongs to every case", on("ANS-01", organization="org-a")),
            ("organization belongs to every case", on("NET-04", organization="org-a")),
            ("organization is no name of one", on("ANS-04", organization="org a")),
            ("organization is no name of one", on("ANS-04", organization=1)),
            ("organization is no name of one", on("ANS-04", organization="")),
            ("nothing is measured there", line("BND-13", 1, at="ready in step 2", value=False)),
            ("nothing is measured there", line("BND-13", 1, at="ready in step 3", value=False)),
            ("questions of the ready check are not counted", line("RDY-01", 0, at="questions that reached the engine", value=1)),
            ("nothing is measured there", line("RDY-01", 0, at="ready in step 1")),
            ("nothing is measured there", line("RDY-03", 0, at="ready")),
        ):
            with self.subTest(expected=expected):
                found = self.problems(change)
                self.assertTrue(any(expected in problem for problem in found), found)

    def test_ready_can_be_read_before_the_revocation(self):
        self.load(line("BND-13", 1, at="ready in step 1", value=True))

    def test_the_organization_is_the_policys_and_not_the_questions(self):
        cases = {case.id: case for case in self.load().cases}
        self.assertEqual((cases["ANS-06"].organization, cases["ANS-06"].input), ("org-a", "inputs/abroad.json"))
        self.assertIsNone(cases["ANS-01"].get("organization"))

    def test_a_policy_is_the_same_by_path_and_by_name(self):
        for case in self.load().cases:
            self.assertRegex(case.policy + " " + case.activePolicy, r"^[a-z0-9-]+ [a-z0-9-]+$")

    def test_the_first_sentence_says_what_is_active(self):
        cases = {case.id: case for case in self.load().cases}
        self.assertEqual((cases["BND-08"].policy, cases["BND-08"].activePolicy), ("answers-v2", "answers-v2"))
        self.assertEqual(cases["BND-08"].started, "step 1 decides: answers-v2; the case says policy answers-v1, activePolicy answers-v1")
        self.assertEqual({name for name, case in cases.items() if case.started}, {"BND-06", "BND-07", "BND-08", "BND-13", "RDY-03", "RDY-05"})

    def test_the_digests_are_shown_and_nothing_starts(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.object(runner, "Engine", side_effect=AssertionError), mock.patch.object(runner, "require_isolated", side_effect=AssertionError):
            seal = made_up_set.write_set(Path(folder))
            self.assertEqual(runner.main(["digests", folder, "--seal", seal[:8]]), 0)
            shown = json.loads(out.getvalue())
            self.assertEqual((shown["set"], shown["engine"]), (seal, None))
            self.assertEqual(shown["code"], runner.code_digest(None))
            other = vectors.load_set(self.root, made_up_set.write_set(self.root), LINE)
            starter = self.root / "starter.py"
            starter.write_bytes(b"made up")
            line = runner.digests(other, None, starter)
            self.assertEqual(line["code"], runner.code_digest(starter))
            self.assertEqual(shown["adapter"], {name: hashlib.sha256((runner.ROOT / name).read_bytes()).hexdigest() for name in (
                "src/planeon_trust/common/opa.py", "src/planeon_trust/common/decision.py", "src/planeon_trust/common/engine_bundle.py",
                "deploy/helm/policy-decision/templates/deployment.yaml",
            )})
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(runner.main(["digests", folder, "--seal", seal, "--engine", str(Path(folder) / "cases.json")]), 2)
                self.assertEqual(runner.main(["digests", folder, "--seal", "0" * 8]), 2)

    def test_marks_come_from_the_active_policy_and_nothing_else_changes(self):
        found = self.load()
        digest = found.policies["answers-v2"].digest
        fill = lambda name: json.loads(found.filled(name, "answers-v2"))
        self.assertEqual(fill("inputs/view.json")["input"]["policyDigest"], digest)
        self.assertEqual(fill("manifests/wrong.json")["revision"], "sha256:" + digest[7:].upper())
        self.assertEqual(fill("manifests/second.json")["revision"], digest[:19])
        self.assertEqual(fill("manifests/bare.json")["revision"], digest[7:])
        self.assertEqual(found.filled("replies/moved.json", "answers-v2"), found.files["replies/moved.json"])

    def test_check_shows_no_expected_value(self):
        canary = "CANARY"
        spoil = [
            line("ANS-01", 1, value={"decision": {"allowed": True, "reasonCode": canary, "obligations": [canary], "ttlSeconds": 5.5}}),
            line("ANS-02", 2, value=canary, finer=False), line("ANS-01", 0, value={canary: 1}),
            line("DOR-12", 1, value=f"@{canary}@"), line("RDY-01", 0, value=canary, note=canary),
        ]
        for changes, code in ((spoil, 1), (spoil[1:2], 1), ([line("ANS-02", 2, value=canary)], 0)):
            with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as out:
                seal = made_up_set.write_set(Path(folder), lambda files, cases: [change(files, cases) for change in changes])
                self.assertEqual(runner.main(["check", folder, "--seal", seal]), code)
            self.assertNotIn(canary, out.getvalue())
        with mock.patch.object(vectors, "load_set", side_effect=KeyError(canary)), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(runner.main(["check", "x", "--seal", "0" * 8]), 2)
        self.assertEqual(json.loads(out.getvalue()), {"state": "BROKEN", "error": "KeyError"})


class RunTests(unittest.TestCase):
    """What the runner decides before and after the engine. No engine, no socket."""

    def test_isolation_is_required(self):
        for answer, said in ((None, "more than loopback"), (OSError(errno.EHOSTUNREACH, "x"), "cannot be shown"), (OSError(errno.ENETUNREACH, "x"), None), (OSError(errno.EPERM, "x"), None)):
            probe = mock.MagicMock()
            probe.__enter__.return_value.connect.side_effect = answer
            with self.subTest(answer=answer), mock.patch.object(runner.socket, "socket", return_value=probe):
                if said is None:
                    runner.require_isolated()
                else:
                    with self.assertRaisesRegex(runner.RunRefused, said):
                        runner.require_isolated()
            probe.__enter__.return_value.connect.assert_called_once_with(("192.0.2.1", 9))

    def test_one_folder_for_every_case_and_never_an_older_one(self):
        self.assertEqual(runner.FOLDER, Path("/tmp/planeon-engine-run"))
        with tempfile.TemporaryDirectory() as holder, mock.patch.object(runner, "FOLDER", Path(holder) / "run"):
            for _ in range(2):
                with runner.new_folder() as name:
                    self.assertEqual((name, Path(name).stat().st_mode & 0o777), (str(runner.FOLDER), 0o700))
                    with self.assertRaisesRegex(runner.RunRefused, "exists already"):
                        runner.new_folder()
                self.assertFalse(runner.FOLDER.exists())

    def test_every_file_that_decides_is_in_the_digest(self):
        names = ["adoption/opa/ENGINE.json", "deploy/helm/policy-decision/values.yaml", "src/a/b.py", "tests/__init__.py", "tests/engine/vectors.py"]
        with tempfile.TemporaryDirectory() as holder, mock.patch.object(runner, "ROOT", Path(holder)):
            for name in [*names, "README.md", "tests/other.py"]:
                (runner.ROOT / name).parent.mkdir(parents=True, exist_ok=True)
                (runner.ROOT / name).write_bytes(name.encode())
            starter = runner.ROOT / "anything"
            starter.write_bytes(b"starter")
            held = {**{name: name.encode() for name in names}, "start_run.py": b"starter"}
            lines = "".join(f"{hashlib.sha256(body).hexdigest()}  {name}\n" for name, body in sorted(held.items()))
            whole = runner.code_digest(starter)
            self.assertEqual(whole, {"files": 6, "sha256": hashlib.sha256(lines.encode()).hexdigest()})
            self.assertEqual(runner.code_digest(None)["files"], 5)
            for path in [*(runner.ROOT / name for name in names), starter]:
                body = path.read_bytes()
                path.write_bytes(body + b" ")
                self.assertNotEqual(runner.code_digest(starter), whole, path.name)
                path.write_bytes(body)
            (runner.ROOT / "README.md").write_bytes(b"other")
            self.assertEqual(runner.code_digest(starter), whole)
            (runner.ROOT / "src/more.py").write_bytes(b"")
            self.assertEqual(runner.code_digest(starter)["files"], 7)
            (runner.ROOT / "src/link").symlink_to(runner.ROOT / "src/a")
            with self.assertRaisesRegex(runner.RunRefused, "no plain file"):
                runner.code_digest(starter)
            (runner.ROOT / "src/link").unlink()
            (runner.ROOT / "tests/__init__.py").unlink()
            with self.assertRaisesRegex(runner.RunRefused, "no plain file"):
                runner.code_digest(starter)

    def test_every_file_that_a_run_loads_is_in_the_digest(self):
        """In a new Python, so that nothing counts which another test has loaded."""
        with tempfile.TemporaryDirectory() as holder:
            program = Path(holder) / "loads.py"
            program.write_text(
                "import json, sys\nsys.path[:0] = json.loads(sys.argv[1])\n"
                "from tests.engine import run_opa_engine, vectors, case_run, author_probes\n"
                "print(json.dumps([getattr(module, '__file__', None) for module in sys.modules.values()]))\n", encoding="ascii")
            done = subprocess.run([sys.executable, "-I", "-B", str(program), json.dumps(sys.path)], capture_output=True, text=True, cwd=holder, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        root = runner.ROOT.resolve()
        loaded = {path.relative_to(root).as_posix() for name in json.loads(done.stdout) if name and (path := Path(name).resolve()).is_relative_to(root)}
        self.assertEqual(loaded - set(runner.deciding_files(None)), set())
        self.assertLess({"tests/__init__.py", "tests/engine/case_run.py", "tests/engine/vectors.py", "src/planeon_trust/common/opa.py"}, loaded)

    def test_the_packages_are_named_by_their_files(self):
        with tempfile.TemporaryDirectory() as holder:
            site = Path(holder)
            files = {"made/__init__.py": b"1", "made/part.so": b"2", "made/__pycache__/part.pyc": b"3", "made-1.0.dist-info/METADATA": b"Name: made\nVersion: 1.0\n"}
            for name, body in files.items():
                (site / name).parent.mkdir(parents=True, exist_ok=True)
                (site / name).write_bytes(body)
            (site / "made-1.0.dist-info/RECORD").write_text("".join(f"{name},,\n" for name in [*files, "made/gone.py", "made-1.0.dist-info/RECORD"]), encoding="ascii")
            with mock.patch.object(runner, "PACKAGES", ("made", "none")), mock.patch.object(sys, "path", [holder, *sys.path]):
                found = runner.software()["packages"]
                lines = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in ("made/__init__.py", "made/part.so"))
                self.assertEqual(found, {"made": {"version": "1.0", "files": 2, "sha256": hashlib.sha256(lines.encode()).hexdigest()}, "none": None})
                (site / "made/part.so").write_bytes(b"other")
                self.assertNotEqual(runner.software()["packages"]["made"], found["made"])

    def test_the_approved_line_is_this_one_and_names_its_source(self):
        found, source = {"set": "s", "code": {"files": 2, "sha256": "c"}}, {"commit": "a" * 40, "tree": "0" * 40}
        self.assertEqual(runner.require_approved(found, {**found, **source}), source)
        for wrong, named in (
            ({**found, **source, "code": {"files": 2, "sha256": "d"}}, "code"), ({**found, **source, "more": None}, "more"),
            ({"code": found["code"], **source}, "set"), (found, "commit, tree"), ({**found, **source, "commit": "a" * 39}, "commit"),
            ({**found, **source, "tree": "A" * 40}, "tree"), ({**found, **source, "commit": None}, "commit"),
        ):
            with self.subTest(named=named), self.assertRaises(runner.RunRefused) as caught:
                runner.require_approved(found, wrong)
            self.assertEqual(str(caught.exception), f"differs from what was approved: {named}")

    def test_the_end_of_a_run(self):
        entry = lambda verdict, finer=(), failed=(), unseen=(), **more: {
            "id": "A", "verdict": verdict, "finerFailed": list(finer), "failed": list(failed), "unseen": list(unseen), **more}
        for entries, code, remark in (
            ([entry("PASSED")], 0, ""), ([entry("PASSED", finer=["n"])], 4, " (finer failed)"), ([entry("FAILED", failed=["x"])], 1, ""),
            ([entry("FAILED", finer=["n"], failed=["x"])], 1, " (finer failed)"), ([entry("VOID")], 1, ""),
            ([entry("VOID", failed=["x"])], 1, " (failed lines inside)"), ([entry("VOID", failed=["x"], unseen=["x"])], 1, ""),
            ([entry("VOID", finer=["n"], failed=["x", "y"], unseen=["n", "x"])], 1, " (failed lines inside)"),
            ([entry("VOID", finer=["n"], failed=["x"])], 1, " (failed lines inside) (finer failed)"),
        ):
            with self.subTest(entries=entries):
                self.assertEqual((runner.end_code(entries), vectors.remarks(entries[0])), (code, remark))
        shown = runner.verdicts([
            entry("PASSED", exchanges=[{"failure": "TimeoutError"}, {"status": 200}, {"failure": "TimeoutError"}]), {**entry("VOID", failed=["x"]), "id": "B"},
            {**entry("FAILED"), "id": "C"}, {**entry("PASSED", finer=["n"]), "id": "D"},
        ])
        self.assertEqual(shown, {
            "passed": 2, "failed": ["C"], "void": ["B"], "finerFailed": ["D"], "remarks": ["B VOID (failed lines inside)", "D PASSED (finer failed)"],
            "failureWords": {"A": ["TimeoutError"]},
        })
        self.assertEqual(runner.end_code([entry("PASSED", finer=["n"]), entry("VOID")]), 1)


class JudgeTests(SetCase):
    def judged(self, case_id, measured, voids=(), change=None):
        found = self.load(change)
        case = next(case for case in found.cases if case.id == case_id)
        return vectors.judge(case, measured, list(voids))

    def refusal(self, **change):
        return {"allowed": False, "refused": True, "decision": None, **change}

    def test_verdicts(self):
        good = {("engine", 0): (200, b'{"provenance": {}}'), ("outcome", 0): self.refusal(), ("name", 0): "OPA_UNAVAILABLE"}
        self.assertEqual(self.judged("ANS-02", good)["verdict"], "PASSED")
        self.assertEqual(self.judged("ANS-02", {**good, ("outcome", 0): self.refusal(refused=False)})["failed"], ["outcome"])
        finer = self.judged("ANS-02", {**good, ("name", 0): "OPA_NON_SUCCESS"})
        self.assertEqual((finer["verdict"], finer["finerFailed"]), ("PASSED", ["outcome, name"]))
        both = self.judged("ANS-02", {**good, ("engine", 0): (200, b"{}"), ("outcome", 0): self.refusal(refused=False)})
        self.assertEqual((both["verdict"], both["failed"]), ("VOID", ["outcome"]))
        self.assertEqual(self.judged("ANS-02", good, voids=["x"])["verdict"], "VOID")
        self.assertEqual(self.judged("ANS-02", {})["verdict"], "VOID")
        named = self.judged("DOR-12", {("maker", 0): {"bundle": None}, ("maker file", 0): "other.rego", ("starts", 0): 0})
        self.assertEqual((named["verdict"], named["finerFailed"]), ("PASSED", ["maker, file named"]))
        basis = self.judged("ANS-02", {**good, ("outcome", 0): self.refusal(refused=False)}, change=line("ANS-02", 1, basis="engine"))
        self.assertEqual(basis["verdict"], "VOID")
        self.assertEqual([entry["unseen"] for entry in (both, self.judged("ANS-02", {}))], [[], ["engine", "outcome", "outcome, name"]])

    def test_later_steps_need_the_first_and_a_control_is_needed(self):
        measured = {("outcome", 1): self.refusal(), ("outcome", 3): self.refusal()}
        for name in ("OUT-06", "OUT-07", "OUT-08", "OUT-11", "OUT-12", "OUT-13", "OUT-14"):
            self.assertEqual(self.judged(name, measured)["verdict"], "VOID")
        self.assertEqual(self.judged("BND-13", measured)["verdict"], "FAILED")
        entry = lambda name, verdict: {"id": name, "verdict": verdict, "void": []}
        for control in ("FAILED", "VOID"):
            self.assertEqual(vectors.settle([entry("NET-04", "PASSED"), entry("NET-05", control)])[0]["verdict"], "VOID")
        self.assertEqual(vectors.settle([entry("NET-04", "PASSED"), entry("NET-05", "PASSED")])[0]["verdict"], "PASSED")

    def test_equal_as_json(self):
        for left, right, expected in ((True, 1, False), (0, False, False), (5, 5.0, True), ([1], [1, 1], False), ([1, 2], [2, 1], False), ({"a": None}, {}, False), ("1", 1, False), ({"a": [True]}, {"a": [True]}, True), ([], {}, False)):
            with self.subTest(left=left, right=right):
                self.assertIs(vectors.same(left, right), expected)

    def test_each_word_can_fail(self):
        decision = {"allowed": True, "reasonCode": "ALLOW", "obligations": [], "ttlSeconds": 5}
        shown = lambda **change: {"allowed": True, "refused": False, "decision": {**decision, **change}}
        body = b'{"result": true, "provenance": {"bundles": {"b": {"revision": "r"}}}, "code": "c", "errors": [{"code": "e"}], "message": "a long text"}'
        two = body.replace(b'{"b": {"revision": "r"}}', b'{"b": {"revision": "r"}, "c": {"revision": "s"}}')
        refused, no = {"allowed": False, "refused": True}, {"allowed": False, "refused": True, "decision": None}
        for kind, wanted, right, wrong in (
            ("refusal seconds", 1.0, 1.0, 1.01), ("engine", {"members": ["provenance"]}, (200, b'{"provenance": {}}'), (200, body)),
            ("outcome", {"decision": decision}, shown(), shown(allowed=False)), ("outcome", {"decision": decision}, shown(), shown(reasonCode="OTHER")),
            ("outcome", {"decision": decision}, shown(), {**shown(), "refused": True}), ("outcome", refused, no, {**no, "allowed": True}),
            ("outcome", refused, no, {**no, "refused": False}), ("engine", {"bundles": 1}, (200, body), (200, two)),
            ("engine", {"revision": "r"}, (200, body), (200, two)),
            ("leaving", 0, 0, 1), ("leaving", {"atLeast": 1}, 1, 0), ("by hand", {"secondsMoreThan": 1}, 1.5, 0.9),
            ("step seconds", 0.5, 0.5, 0.51), ("maker", {"bundle": None}, {"bundle": None}, {"bundle": "made"}),
            ("maker file", "policy.rego", "refused: policy.rego uses x", "refused: lib/policy.rego uses x"),
            ("ready", False, False, True), ("starts", 1, 1, 2), ("starts", 1, 1, True),
            ("outcome", {"decision": decision}, shown(), shown(ttlSeconds=6)), ("outcome", {"decision": decision}, shown(), shown(obligations=["x"])),
            ("engine", {"status": 200}, (200, body), (201, body)), ("engine", {"result": True}, (200, body), (200, body.replace(b"true", b"1"))),
            ("engine", {"members": ["result", "message", "errors", "code", "provenance"]}, (200, body), (200, b"{}")),
            ("engine", {"bodyContains": "a long"}, (200, body), (200, b"{}")), ("engine", {"bodyBytesMoreThan": 10}, (200, body), (200, b"{}")),
            ("engine", {"code": "c"}, (200, body), (200, b"no JSON")), ("engine", {"errors[0].code": "e"}, (200, body), (200, b'{"errors": []}')),
            ("engine", {"bundles": 1}, (200, body), (200, b'{"provenance": {}}')), ("engine", {"bundles": 0}, (200, b'{"provenance": {}}'), (200, b"{}")),
            ("engine", {"revision": "r"}, (200, body), (200, body.replace(b'"r"', b'"s"'))), ("write", {"messageContains": "long"}, (200, body), (200, b"{}")),
        ):
            with self.subTest(kind=kind, wanted=wanted):
                word = vectors.Word(kind)
                self.assertTrue(vectors.holds(word, wanted, right, through="adapter"))
                self.assertFalse(vectors.holds(word, wanted, wrong, through="adapter"))
                self.assertFalse(vectors.holds(word, wanted, None, through="adapter"))
        self.assertTrue(vectors.holds(vectors.Word("outcome"), {"decision": decision}, shown(ttlSeconds=None), through="service"))


if __name__ == "__main__":
    unittest.main()
