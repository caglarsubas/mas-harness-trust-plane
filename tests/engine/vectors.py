"""Reads a sealed vector set and judges measured values. It starts nothing and opens no socket.

Every word of the set must be known here. One unknown word refuses the whole set before the first start;
none is skipped. What the loader reports names cases, words and files, never an expected value.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from planeon_trust.common.canonical import CanonicalError, canonical_json, digest_bytes, digest_json
from planeon_trust.common.policy import ENTRYPOINT


CASE_MEMBERS = {"id", "title", "through", "policy", "activePolicy", "input", "start", "deadlineSeconds", "proves", "expect", "ifItFails"}
CASE_OPTIONS = {"manifest", "steps", "write", "environment", "reply", "redirectTarget", "engineHost", "organization"}
PROXY_VARIABLES = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"}
PAIRS = {
    "adapter": {"NONE", "PEER", "S1", "S1M", "S3", "S4"},
    "service": {"S1", "S1M"},
    "ready": {"S1"},
    "maker": {"MAKER"},
    "start": {"S1", "S2"},
}
ENGINE_STARTS = {"S1", "S1M", "S2", "S3", "S4"}
FIRST_BUNDLE, SECOND_BUNDLE, SECOND_CONTENT = "manifests/right-narrow.json", "manifests/second.json", "second-bundle/second.rego"
WRITE_ID = "<id from GET /v1/policies, every byte outside A-Z a-z 0-9 - . _ percent-encoded>"
MARK = re.compile(r"@[A-Za-z0-9_:]+@")
NAME = r"[a-z0-9][a-z0-9.-]*[a-z0-9]"
PROXY_ADDRESS = "http://127.0.0.1:18099"
# README of the set, rules 3 to 5: these cases are named there.
NEEDS_FIRST_STEP = {f"OUT-{number:02d}" for number in range(6, 15)}
NOT_ASKED_ON_PURPOSE = {"BND-13"}
NEEDS_CONTROL = {"NET-04": "NET-05"}

STEPS = tuple((re.compile(pattern), operations) for pattern, operations in (
    (r"Ask\.", (("ask", "own"),)),
    (r"(?:Ask|At once: ask) (?P<file>inputs/[A-Za-z0-9._-]+\.json)(?:\.|: [^\n]+\.)", (("ask", "file"),)),
    (r"Ask the same (?:again|at once)\.", (("ask", "same"),)),
    (r"Ask the same again, within (?P<within>\d+) s of step 1\.", (("ask", "same"),)),
    (r"After (?P<after>\d+\.\d+) s kill the engine \(SIGKILL\)\.", (("kill during", None),)),
    (r"Kill the engine\.", (("kill", None),)),
    (r"Kill the engine\. Wait until (?P<until>\d+) s after step 1\.", (("kill", None), ("wait", None))),
    (r"Kill the engine; read ready\.", (("kill", None),)),
    (r"Start it again with the same bundle; wait for ready\.", (("start again", None), ("wait for ready", None))),
    (r"Pause the engine \(SIGSTOP\)\.", (("pause", None),)),
    (r"Let the engine go on \(SIGCONT\)\.", (("resume", None),)),
    (r"Send the write straight to the engine\.", (("write", None),)),
    (rf"Active policy and engine: (?P<policy>{NAME})\.", (("first", None),)),
    (rf"Active policy and engine: (?P<policy>{NAME})\. Ask\.", (("first", None), ("ask", "own"))),
    (rf"Activate (?P<policy>{NAME}); the engine stays\.", (("activate", None),)),
    (rf"Activate (?P<policy>{NAME}); the engine is replaced by one with (?P<engine>{NAME})\.", (("activate", None), ("replace", None))),
    (rf"Replace the engine by one with (?P<engine>{NAME})\.", (("replace", None),)),
    (r"Replace the engine by start S1 with the right bundle\.", (("replace", None),)),
    (rf"Revoke (?P<policy>{NAME}); the engine stays\.", (("revoke", None),)),
    (rf"Roll back to (?P<policy>{NAME}); the engine is replaced by one with (?P<engine>{NAME})\.", (("roll back", None), ("replace", None))),
    (rf"Engine with (?P<manifest>manifests/{NAME}\.json)\. Ask\.", (("first", None), ("ask", "own"))),
))


@dataclass(frozen=True)
class Step:
    operations: tuple[tuple[str, str | None], ...]
    words: Mapping[str, str]

    def does(self, operation: str) -> bool:
        return any(name == operation for name, _ in self.operations)


@dataclass(frozen=True)
class Word:
    kind: str
    step: int = 0


def read_step(sentence: object) -> Step | None:
    for pattern, operations in STEPS:
        found = pattern.fullmatch(sentence) if isinstance(sentence, str) else None
        if found is not None:
            return Step(operations, {key: value for key, value in found.groupdict().items() if value is not None})
    return None


FIXED_WORDS = {
    "attempts to leave (name lookups and connections) in the first 60 s": "leaving",
    "connections at 127.0.0.1:18098": "at 18098",
    "connections at 127.0.0.1:18099": "at 18099",
    "connections to 127.0.0.1:8181 for this question": "connections",
    "engine": "engine",
    "engine asked by hand, without a deadline": "by hand",
    "engine, the write": "write",
    "engines started": "starts",
    "maker": "maker",
    "maker, file named": "maker file",
    "outcome": "outcome",
    "outcome, name": "name",
    "policy digest": "digest",
    "questions that reached the engine": "questions",
    "ready": "ready",
    "seconds until the refusal, at most": "refusal seconds",
}
STEP_WORDS = (
    (re.compile(r"step ([1-9])"), "outcome"),
    (re.compile(r"step ([1-9]), name"), "name"),
    (re.compile(r"ready (?:in|after) step ([1-9])"), "ready"),
    (re.compile(r"engine /health in step ([1-9])"), "health"),
    (re.compile(r"seconds of step ([1-9]), at most"), "step seconds"),
)


def read_word(at: object) -> Word | None:
    if not isinstance(at, str):
        return None
    if at in FIXED_WORDS:
        return Word(FIXED_WORDS[at])
    for pattern, kind in STEP_WORDS:
        found = pattern.fullmatch(at)
        if found is not None:
            return Word(kind, int(found.group(1)))
    return None


def _whole(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _only(value: object, forms: Mapping[str, Any], *, every: bool = True) -> bool:
    if not isinstance(value, dict) or not value or not set(value) <= set(forms) or (every and set(value) != set(forms)):
        return False
    return all(forms[name](item) for name, item in value.items())


def _text(value: object) -> bool:
    return isinstance(value, str) and value != ""


def _texts(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _truth(value: object) -> bool:
    return isinstance(value, bool)


ENGINE_FORMS = {
    "status": _whole, "result": lambda _: True, "members": _texts, "bodyContains": _text, "bodyBytesMoreThan": _whole,
    "code": _text, "errors[0].code": _text, "bundles": _whole, "revision": _text,
}
DECISION_FORMS = {"allowed": _truth, "reasonCode": _text, "obligations": _texts, "ttlSeconds": _whole}


def _outcome(value: object) -> bool:
    return _only(value, {"decision": lambda item: _only(item, DECISION_FORMS)}) or _only(value, {"allowed": _truth, "refused": _truth})


SHAPES = {
    "leaving": lambda value: _whole(value) or _only(value, {"atLeast": _whole}),
    "at 18098": _whole, "at 18099": _whole, "connections": _whole, "questions": _whole, "starts": _whole, "health": _whole,
    "engine": lambda value: _only(value, ENGINE_FORMS, every=False),
    "by hand": lambda value: _only(value, {"secondsMoreThan": _whole}),
    "write": lambda value: _only(value, {"status": _whole, "code": _text, "messageContains": _text}),
    "maker": lambda value: _only(value, {"bundle": lambda item: item is None or item == "made"}),
    "maker file": _text, "name": _text,
    "digest": lambda value: isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None,
    "outcome": _outcome, "ready": _truth,
    "refusal seconds": lambda value: isinstance(value, (int, float)) and not isinstance(value, bool),
    "step seconds": lambda value: isinstance(value, (int, float)) and not isinstance(value, bool),
}


@dataclass(frozen=True)
class Policy:
    modules: tuple[tuple[str, bytes], ...]
    data: bytes | None

    @property
    def digest(self) -> str:
        if self.data is None:
            raise ValueError("a policy without data.json has no digest")
        modules = [{"path": path, "sha256": digest_bytes(body)} for path, body in self.modules]
        return digest_json({"entrypoint": ENTRYPOINT, "modules": modules, "dataDigest": digest_bytes(self.data)})


@dataclass(frozen=True)
class Case:
    raw: Mapping[str, Any]
    steps: tuple[Step, ...]
    started: str | None = None

    def __getattr__(self, name: str) -> Any:
        return self.raw[name]

    def get(self, name: str) -> Any:
        return self.raw.get(name)

    def kinds(self) -> set[str]:
        return {word.kind for word in (read_word(line["at"]) for line in self.raw["expect"]) if word is not None}


class SetRefused(ValueError):
    def __init__(self, problems: list[str]) -> None:
        super().__init__(f"the set is refused: {len(problems)} problems")
        self.problems = tuple(problems)


@dataclass(frozen=True)
class VectorSet:
    seal: str
    files: Mapping[str, bytes]
    cases: tuple[Case, ...]
    starts: Mapping[str, tuple[str, ...]]
    policies: Mapping[str, Policy]

    def filled(self, name: str, policy: str) -> bytes:
        """One file of the set with its marks filled in from the active policy's digest; nothing else changes."""
        digest = self.policies[policy].digest
        marks = {
            "@POLICY_DIGEST@": digest,
            "@FIRST_19_CHARACTERS@": digest[:19],
            "@UPPER_CASE_HEX@": "sha256:" + digest.removeprefix("sha256:").upper(),
            "@WITHOUT_sha256:@": digest.removeprefix("sha256:"),
        }
        text = self.files[name].decode("utf-8")
        for mark, value in marks.items():
            text = text.replace(mark, value)
        if MARK.search(text):
            raise SetRefused([f"{name}: unknown mark"])
        return text.encode("utf-8")

    def question(self, name: str, policy: str) -> dict[str, Any]:
        return json.loads(self.filled(name, policy))["input"]


def _sealed_files(root: Path, seal: str) -> tuple[str, dict[str, bytes]]:
    sums = (root / "SHA256SUMS").read_bytes()
    found = hashlib.sha256(sums).hexdigest()
    if not re.fullmatch(r"[0-9a-f]{8,64}", seal) or not found.startswith(seal):
        raise SetRefused(["SHA256SUMS: not the named seal"])
    files: dict[str, bytes] = {}
    problems: list[str] = []
    for number, line in enumerate(sums.decode("utf-8").splitlines(), 1):
        entry = re.fullmatch(r"([0-9a-f]{64}) [ *](?:\./)?([A-Za-z0-9._/-]+)", line)
        if entry is None or ".." in entry.group(2).split("/") or entry.group(2).startswith("/"):
            problems.append(f"SHA256SUMS line {number}: not understood")
            continue
        path = root / entry.group(2)
        if path.is_symlink() or not path.is_file():
            problems.append(f"{entry.group(2)}: missing")
            continue
        files[entry.group(2)] = path.read_bytes()
        if hashlib.sha256(files[entry.group(2)]).hexdigest() != entry.group(1):
            problems.append(f"{entry.group(2)}: changed after the seal")
    present = {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file() or path.is_symlink()}
    problems += [f"{name}: not under the seal" for name in sorted(present - set(files) - {"SHA256SUMS"})]
    if problems:
        raise SetRefused(problems)
    return found, files


def _policies(files: Mapping[str, bytes]) -> dict[str, Policy]:
    folders = sorted({name.split("/")[1] for name in files if name.startswith("policies/")})
    result = {}
    for folder in folders:
        inside = {name.split("/", 2)[2]: body for name, body in files.items() if name.startswith(f"policies/{folder}/")}
        modules = tuple(sorted((path, body) for path, body in inside.items() if path != "data.json"))
        result[folder] = Policy(modules, inside.get("data.json"))
    return result


class _Reader:
    def __init__(self, files: Mapping[str, bytes], policies: Mapping[str, Policy]) -> None:
        self.files, self.policies, self.problems = files, policies, []

    def file(self, case: str, member: str, value: object, folder: str) -> None:
        if not isinstance(value, str) or not value.startswith(folder) or value not in self.files:
            self.problems.append(f"{case}: {member} names no file of {folder}")

    def case(self, raw: object, number: int) -> Case | None:
        name = raw.get("id") if isinstance(raw, dict) else None
        if not isinstance(name, str) or not re.fullmatch(r"[A-Z]{3}-[0-9]{2}[a-z]?", name):
            self.problems.append(f"case number {number}: no usable id")
            return None
        note = lambda text: self.problems.append(f"{name}: {text}")
        if not CASE_MEMBERS <= set(raw):
            note(f"members missing: {', '.join(sorted(CASE_MEMBERS - set(raw)))}")
            return None
        if not set(raw) <= CASE_MEMBERS | CASE_OPTIONS:
            note(f"unknown members: {', '.join(sorted(set(raw) - CASE_MEMBERS - CASE_OPTIONS))}")
        raw = dict(raw)
        for member in ("policy", "activePolicy"):
            path = re.fullmatch(rf"policies/({NAME})", str(raw[member]))
            if path is None:
                note(f"{member} is no path of a policy folder")
                return None
            raw[member] = path.group(1)
        if raw["start"] not in PAIRS.get(str(raw["through"]), set()):
            note(f"unknown pair: {raw['through']} with {raw['start']}")
            return None
        if not isinstance(raw["deadlineSeconds"], (int, float)) or not 0.05 <= raw["deadlineSeconds"] <= 5:
            note("deadlineSeconds is out of its bound")
        for member, used in (("policy", raw["start"] in ENGINE_STARTS | {"MAKER"}), ("activePolicy", raw["through"] in {"adapter", "service", "ready"})):
            known = self.policies.get(str(raw[member]))
            if used and (known is None or (known.data is None and raw["start"] != "MAKER")):
                note(f"{member} names no usable policy")
        started = None
        first = read_step(raw["steps"][0]) if isinstance(raw.get("steps"), list) and raw["steps"] else None
        if first is not None and first.does("first") and "policy" in first.words:  # that sentence decides, not the two members
            started = f"step 1 decides: {first.words['policy']}; the case says policy {raw['policy']}, activePolicy {raw['activePolicy']}"
            if getattr(self.policies.get(first.words["policy"]), "data", None) is not None:
                raw["policy"] = raw["activePolicy"] = first.words["policy"]
        if raw["start"] == "S3" and [path for path, _ in getattr(self.policies.get(raw["policy"]), "modules", ())] != ["policy.rego"]:
            note("start S3 takes a policy of one file")
        if ("organization" in raw) != (raw["through"] in {"service", "ready"}):
            note("organization belongs to every case through service or ready, and to no other")
        elif "organization" in raw and (not isinstance(raw["organization"], str) or not re.fullmatch(r"\S{1,200}", raw["organization"])):
            note("organization is no name of one")
        asks = raw["through"] in {"adapter", "service"}
        if asks:
            self.file(name, "input", raw["input"], "inputs/")
        elif raw["input"] is not None:
            note("input without a question")
        if (raw.get("manifest") is not None) != (raw["start"] == "S1M"):
            note("manifest and start S1M belong together")
        if raw.get("manifest") is not None:
            self.file(name, "manifest", raw["manifest"], "manifests/")
        if ("reply" in raw) != (raw["start"] == "PEER") or ("redirectTarget" in raw) != ("reply" in raw):
            note("reply, redirectTarget and start PEER belong together")
        for member in ("reply", "redirectTarget"):
            if member in raw:
                self.file(name, member, raw[member], "replies/")
        host = raw.get("engineHost")
        if host is not None and (not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,100}", host)):
            note("engineHost is no host name")
        environment = raw.get("environment")
        if environment is not None and (not isinstance(environment, dict) or not set(environment) <= PROXY_VARIABLES or not set(environment.values()) <= {"", PROXY_ADDRESS}):
            note("environment has an unknown variable or address")
        steps = self.steps(name, raw)
        self.write(name, raw, steps)
        self.lines(name, raw, steps)
        return Case(raw, steps, started)

    def steps(self, name: str, raw: Mapping[str, Any]) -> tuple[Step, ...]:
        steps: list[Step] = []
        asked = False
        for number, sentence in enumerate(raw.get("steps", []), 1):
            step = read_step(sentence)
            if step is None:
                self.problems.append(f"{name}: unknown step: {str(sentence)[:120]}")
                return ()
            for member in ("policy", "engine"):
                if member in step.words and (step.words[member] not in self.policies or self.policies[step.words[member]].data is None):
                    self.problems.append(f"{name}: step {number} names no usable policy")
            for member in ("file", "manifest"):
                if member in step.words and step.words[member] not in self.files:
                    self.problems.append(f"{name}: step {number} names no file of the set")
            if step.does("first") and (number != 1 or step.words.get("policy", raw["policy"]) not in {raw["policy"]} or step.words.get("manifest", raw.get("manifest")) != raw.get("manifest")):
                self.problems.append(f"{name}: step {number} does not agree with the case's own start")
            if step.does("kill during") and not (steps and steps[-1].does("ask")):
                self.problems.append(f"{name}: step {number} has no running question")
            if (("ask", "same") in step.operations or step.does("wait")) and not asked:
                self.problems.append(f"{name}: step {number} looks back to a question that is not there")
            if raw["through"] != "service" and raw["through"] != "ready" and any(step.does(word) for word in ("activate", "revoke", "roll back")):
                self.problems.append(f"{name}: step {number} needs the service")
            asked = asked or step.does("ask")
            steps.append(step)
        if "steps" in raw and (not steps or raw["start"] not in {"S1", "S1M"}):
            self.problems.append(f"{name}: steps need start S1 or S1M")
        return tuple(steps)

    def write(self, name: str, raw: Mapping[str, Any], steps: tuple[Step, ...]) -> None:
        write = raw.get("write")
        if (write is not None) != any(step.does("write") for step in steps):
            self.problems.append(f"{name}: write and its step belong together")
        if write is None:
            return
        if not isinstance(write, dict) or set(write) != {"method", "path", "body"} or write["method"] not in {"PUT", "PATCH", "DELETE"}:
            self.problems.append(f"{name}: write is not understood")
            return
        path = str(write["path"]).replace(WRITE_ID, "id")
        if not re.fullmatch(r"/v1/(?:policies/|data)[A-Za-z0-9._/%-]*", path):
            self.problems.append(f"{name}: write has an unknown path")
        if write["body"] is not None:
            self.file(name, "write.body", write["body"], "writes/")

    def lines(self, name: str, raw: Mapping[str, Any], steps: tuple[Step, ...]) -> None:
        if not isinstance(raw["expect"], list) or not raw["expect"]:
            self.problems.append(f"{name}: nothing is expected")
            return
        asking = [index for index, step in enumerate(steps, 1) if step.does("ask")]
        for line in raw["expect"]:
            if not isinstance(line, dict) or not {"at", "value", "basis"} <= set(line) <= {"at", "value", "basis", "note", "finer"}:
                self.problems.append(f"{name}: an expected line has unknown members")
                continue
            word = read_word(line["at"])
            if word is None:
                self.problems.append(f"{name}: unknown word at: {str(line['at'])[:120]}")
                continue
            if not SHAPES[word.kind](line["value"]):
                self.problems.append(f"{name}: unknown shape of the value at: {line['at']}")
            if MARK.search(json.dumps(line["value"])):
                self.problems.append(f"{name}: a mark stands in the value at: {line['at']}")
            if line["basis"] not in {"contract", "engine", "reading"}:
                self.problems.append(f"{name}: unknown basis")
            if not isinstance(line.get("finer", False), bool) or (word.kind in {"name", "maker file"}) != (line.get("finer") is True):
                self.problems.append(f"{name}: finer does not fit at: {line['at']}")
            if not self.placed(raw, steps, asking, word):
                self.problems.append(f"{name}: nothing is measured there: {line['at']}")
            if word.kind == "questions" and raw["through"] == "ready" and line["value"] != 0:  # form addendum 4, point 4
                self.problems.append(f"{name}: the questions of the ready check are not counted: {line['at']}")

    @staticmethod
    def placed(raw: Mapping[str, Any], steps: tuple[Step, ...], asking: list[int], word: Word) -> bool:
        through, asks = raw["through"], raw["through"] in {"adapter", "service"}
        if word.step > len(steps):
            return False
        if word.kind in {"outcome", "name", "step seconds"}:
            return asks and (word.step in asking if word.step else len(steps) == 0 or len(asking) == 1)
        if word.kind == "ready":  # after a revocation the service says no without asking, so nothing would be recorded
            revoked = any(step.does("revoke") for step in steps[:word.step])
            return (word.step > 0) == bool(steps) and (through == "ready" or (word.step > 0 and asks)) and not revoked
        return {
            "leaving": through == "start", "maker file": through == "maker",
            "maker": through == "maker" or (through, raw["start"]) == ("adapter", "S1"), "digest": through == "maker" or (through, raw["start"]) == ("adapter", "S1"),
            "engine": asks and raw["start"] in ENGINE_STARTS, "by hand": asks and raw["start"] in ENGINE_STARTS,
            "write": "write" in raw, "health": raw["start"] in ENGINE_STARTS, "starts": True,
            "refusal seconds": asks, "connections": asks and (not steps or len(asking) == 1 or 1 in asking),
            "questions": asks or through == "ready",
            "at 18098": asks, "at 18099": asks,
        }[word.kind]


def load_set(root: Path, seal: str, start_line: list[str]) -> VectorSet:
    """start_line is the chart's, with <bundle> in the place of the bundle's path; the set must start the same engine."""
    found, files = _sealed_files(root, seal)
    for name in ("cases.json", "starts.json", "policy-digests.json"):
        if name not in files:
            raise SetRefused([f"{name}: missing"])
    try:
        document, starts, digests = (json.loads(files[name]) for name in ("cases.json", "starts.json", "policy-digests.json"))
        groups = document["groups"]
        raw_cases = [case for group in groups for case in group["cases"]]
        lines = {name: tuple(value["args"]) for name, value in starts.items()}
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise SetRefused([f"cases.json or starts.json is not understood: {type(exc).__name__}"]) from None
    policies = _policies(files)
    reader = _Reader(files, policies)
    problems = reader.problems
    if set(document) != {"set", "engine", "sources", "groups"} or any(set(group) != {"group", "cases"} for group in groups):
        problems.append("cases.json: unknown members")
    plain = start_line[:-2]
    wanted = {
        "S1": start_line, "S1M": start_line, "S2": [part for part in start_line if part != "--skip-version-check"],
        "S3": [*plain, "<policy.rego>", "<data.json>"], "S4": [*plain, "--bundle", "<bundle 1>", "--bundle", "<bundle 2>"],
        "MAKER": [], "NONE": [], "PEER": [],
    }
    problems += [f"starts.json: {name} is not the start line of the chart" for name in wanted if lines.get(name) != tuple(wanted[name])]
    problems += [f"starts.json: unknown start {name}" for name in sorted(set(lines) - set(wanted))]
    for name, value in sorted(digests.items()):
        if name not in policies or policies[name].data is None or policies[name].digest != value:
            problems.append(f"policy-digests.json: {name} has another digest")
    cases = [reader.case(raw, number) for number, raw in enumerate(raw_cases, 1)]
    names = [case.id for case in cases if case is not None]
    problems += [f"{name}: the id stands twice" for name in sorted({name for name in names if names.count(name) > 1})]
    problems += [f"{case}: its control {control} is missing" for case, control in NEEDS_CONTROL.items() if case in names and control not in names]
    if any(case is not None and case.start == "S4" for case in cases):
        problems += [f"{name}: missing" for name in (FIRST_BUNDLE, SECOND_BUNDLE, SECOND_CONTENT) if name not in files]
    result = VectorSet(found, files, tuple(case for case in cases if case is not None), lines, policies)
    if not problems:
        problems += _unfilled(result)
    if problems:
        raise SetRefused(problems)
    return result


def _unfilled(vectors: VectorSet) -> list[str]:
    """Every file that a case fills in must come out as JSON of its form, without a mark left over."""
    problems = []
    for case in vectors.cases:
        if case.through in {"maker", "start"}:
            continue
        named = [case.input, case.get("manifest"), case.get("reply"), case.get("redirectTarget"), *(step.words.get("file") for step in case.steps)]
        if case.start == "S4":
            named += [FIRST_BUNDLE, SECOND_BUNDLE]
        for name in filter(None, named):
            try:
                document = json.loads(vectors.filled(name, case.activePolicy))
            except (SetRefused, ValueError):
                problems.append(f"{case.id}: {name} holds an unknown mark or is no JSON")
                continue
            fields = {"inputs": {"input"}, "manifests": {"revision", "roots", "rego_version"}, "replies": {"status", "reason", "headers", "body"}}[name.split("/")[0]]
            if not isinstance(document, dict) or set(document) != fields or (fields == {"input"} and not isinstance(document["input"], dict)):
                problems.append(f"{case.id}: {name} has another form")
            elif fields == {"input"}:
                try:
                    canonical_json(document)
                except CanonicalError:
                    problems.append(f"{case.id}: {name} cannot be written as the adapter writes a question")
    return problems


def same(left: object, right: object) -> bool:
    """Equal as JSON: numbers by value, but true is not 1."""
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right
    if isinstance(left, dict) and isinstance(right, dict):
        return set(left) == set(right) and all(same(left[key], right[key]) for key in left)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(same(a, b) for a, b in zip(left, right))
    if isinstance(left, (dict, list)) or isinstance(right, (dict, list)):
        return False
    return left == right


def _engine_holds(wanted: Mapping[str, Any], status: int, body: bytes) -> bool:
    try:
        document = json.loads(body)
    except ValueError:
        document = None
    fields = document if isinstance(document, dict) else {}
    provenance = fields.get("provenance")
    bundles = provenance.get("bundles", {}) if isinstance(provenance, dict) else None
    errors = fields.get("errors")
    first = errors[0] if isinstance(errors, list) and errors and isinstance(errors[0], dict) else {}
    checks = {
        "status": lambda value: status == value,
        "result": lambda value: "result" in fields and same(fields["result"], value),
        "members": lambda value: sorted(fields) == sorted(value),
        "bodyContains": lambda value: value.encode("utf-8") in body,
        "bodyBytesMoreThan": lambda value: len(body) > value,
        "code": lambda value: fields.get("code") == value,
        "errors[0].code": lambda value: first.get("code") == value,
        "messageContains": lambda value: value in str(fields.get("message", "")),
        "bundles": lambda value: isinstance(bundles, dict) and len(bundles) == value,
        "revision": lambda value: isinstance(bundles, dict) and [entry.get("revision") for entry in bundles.values() if isinstance(entry, dict)] == [value],
    }
    return all(checks[name](value) for name, value in wanted.items())


def holds(word: Word, wanted: Any, measured: Any, *, through: str) -> bool:
    """measured is None where nothing could be seen; then no line holds."""
    if measured is None:
        return False
    if word.kind in {"engine", "write"}:
        return _engine_holds(wanted, *measured)
    if word.kind == "leaving":
        return measured >= wanted["atLeast"] if isinstance(wanted, dict) else measured == wanted
    if word.kind == "by hand":
        return measured > wanted["secondsMoreThan"]
    if word.kind in {"refusal seconds", "step seconds"}:
        return measured <= wanted
    if word.kind == "maker file":
        return re.search(rf"(?<![\w./-]){re.escape(wanted)}(?![\w/-])", measured) is not None
    if word.kind == "outcome":
        if "decision" not in wanted:
            return same({"allowed": measured["allowed"], "refused": measured["refused"]}, wanted)
        compared = ("allowed", "reasonCode", "obligations") + (("ttlSeconds",) if through == "adapter" else ())
        shown = measured["decision"]
        return not measured["refused"] and shown is not None and all(same(shown.get(name), wanted["decision"][name]) for name in compared)
    return same(measured, wanted)


def judge(case: Case, measured: Mapping[tuple[str, int], Any], voids: list[str]) -> dict[str, Any]:
    """PASSED, FAILED or VOID. A finer line is counted apart. The record names lines, not what they expected."""
    failed, finer, void, unseen = [], [], list(voids), []
    first_step_failed = False
    for line in case.expect:
        word = read_word(line["at"])
        if word is None or holds(word, line["value"], measured.get((word.kind, word.step)), through=case.through):
            continue
        if measured.get((word.kind, word.step)) is None:
            unseen.append(line["at"])
        if line.get("finer") is True:
            finer.append(line["at"])
            continue
        first_step_failed = first_step_failed or (word.kind == "outcome" and word.step == 1)
        if word.kind == "engine" or line["basis"] == "engine":
            void.append(f"the engine answered otherwise at: {line['at']}")
        else:
            failed.append(line["at"])
    if first_step_failed and case.id[:6] in NEEDS_FIRST_STEP:
        void.append("step 1 did not give its answer")
    verdict = "VOID" if void else "FAILED" if failed else "PASSED"
    return {"id": case.id, "verdict": verdict, "failed": failed, "void": void, "finerFailed": finer, "unseen": unseen}


def remarks(entry: Mapping[str, Any]) -> str:
    """What the verdict's one word hides. In a VOID, a line that nothing was measured for says nothing more."""
    void = entry["verdict"] == "VOID"
    inside, finer = (set(entry.get(name, ())) - set(entry.get("unseen", ()) if void else ()) for name in ("failed", "finerFailed"))
    return (" (failed lines inside)" if void and inside else "") + (" (finer failed)" if finer else "")


def settle(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A case that counts only with its control is void without it."""
    verdicts = {entry["id"]: entry["verdict"] for entry in results}
    for entry in results:
        control = NEEDS_CONTROL.get(entry["id"])
        if control is not None and verdicts.get(control) != "PASSED":
            entry["void"] = [*entry["void"], f"its control {control} did not pass"]
            entry["verdict"] = "VOID"
    return results


def summary(vectors: VectorSet) -> dict[str, Any]:
    through: dict[str, int] = {}
    for case in vectors.cases:
        through[case.through] = through.get(case.through, 0) + 1
    return {
        "seal": vectors.seal, "files": len(vectors.files), "policies": len(vectors.policies), "cases": len(vectors.cases),
        "lines": sum(len(case.expect) for case in vectors.cases), "withSteps": sum(1 for case in vectors.cases if case.steps),
        "through": dict(sorted(through.items())),
    }
