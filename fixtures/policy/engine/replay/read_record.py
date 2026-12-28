"""Reads the record of one run again, without an engine. It starts nothing, opens no socket and changes no file.

  python3.12 -I -B read_record.py --tree TREE --site SITE --set SET --seal SEAL --approved EXPECT --started-by START_RUN
      --results RESULTS --out NEW_FILE --counts NEW_COUNTS

TREE       a checkout of the commit that the run used       SITE     the libraries of the tests, for this machine
SET, SEAL  the sealed set of the run                        EXPECT   expect-run.json, the approved line
START_RUN  the program that started the run                 RESULTS  the folder that came home
NEW_FILE   gets everything that is found, as JSON        NEW_COUNTS  the same without any name of a case or of a line

What it does:
  1 chain     every file against RESULTS.sha256; the approved line against the record, against this tree and against the set
  2 replay    every exchange through the adapter's own code, its reading of the socket too: only the socket is replaced
  3 values    what the runner measured is worked out again from the bytes; what cannot be is named with its source
  3b seven    a a write that was sent is the set's, path included; b so is a question that was sent by hand; c the watched time
              is the wanted one; d so is the time before a question is asked again; e the engine that the steps want answers,
              with the policy that they gave it; f an answer names the pinned version and commit; g the measured times fit the
              instants of the exchanges, and these fit each other, the starts and the case
  4 verdicts  judged again from these values by the tree's vectors.judge, and compared with record and verdict files
  5 numbers   for the sentences: counts, VOID with reasons, finer lines, failure words, the author's probes

What it cannot do: a record whose maker changed every place alike, instants and bytes too, looks whole to it. These stand in
the record once only and are taken as they are: when a kill came after a question began, an engine's end code, what a
listener was asked for and on which port, which part of the attempts to leave was counted where, the time limit of a
question by hand, the date of second zero. The deadline that a case ran with does not stand in the record at all: the
runner's code takes it from the set, and it shows only in the times of the cases that reached it.
It uses the judge of the tree. A fault in vectors.judge shows only in a judge that somebody else writes.
It prints names of cases and of lines, digests, counts, and the words of VOID; never a question, an answer or what was
expected.
End codes: 0 nothing differs, 1 something differs, 2 it could not read the record to its end.
"""

import argparse
import base64
import builtins
import hashlib
import json
import logging
import re
import sys
import traceback
import urllib.parse
from pathlib import Path
from types import SimpleNamespace

SOURCES = {
    "bytes": "worked out again from the bytes of the exchanges",
    "again": "played again here: the maker needs no engine",
    "counted": "counted or read by the runner, no bytes behind it",
    "clock": "the runner's clock",
    "service": "the service's word; the bytes of its question to the engine do not contradict it",
    "unseen": "nothing was measured",
}
FROM_THE_JUDGE = ("the engine answered otherwise at: ", "step 1 did not give its answer", "its control ")
PROBE = "planeon.readiness.probe"
KEY = re.compile(r"(.+?)(?: ([1-9][0-9]?))?")
FOUND = {"differs": [], "look": []}
COMPARED = dict.fromkeys("abcdefg", 0)
NEAR = 0.05  # seconds that the runner may need beside a question; seen: under 0.001


def say(kind, text):
    """kind: ok, differs or look. `look` is no fault, but somebody has to read it."""
    if kind in FOUND:
        FOUND[kind].append(text)
    print(f"{kind.upper():8}{text}".encode("ascii", "backslashreplace").decode("ascii"), flush=True)


def equal(what, left, right):
    say("ok" if left == right else "differs", what)
    return left == right


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def raw(text):
    return base64.b64decode(text, validate=True)


# 1 chain


def files_as_listed(folder):
    listed = dict(reversed(line.split("  ", 1)) for line in (folder / "RESULTS.sha256").read_text(encoding="ascii").splitlines())
    here = {path.name for path in folder.iterdir()} - {"RESULTS.sha256"}
    for name, digest in sorted(listed.items()):
        if name in here:
            equal(f"{name} is the file that RESULTS.sha256 names", sha256((folder / name).read_bytes()), digest)
        else:
            say("look", f"{name} stands in RESULTS.sha256 and did not come home")
    for name in sorted(here - set(listed)):
        whose = "of the setup, not of the run" if name.startswith("checks-") else "not of start_run; whose is it?"
        say("look", f"{name} is not in RESULTS.sha256: {whose}")
    return here


def texts_put_back(value, texts, missing):
    if isinstance(value, dict):
        if set(value) == {"textApart"}:
            digest = value["textApart"]
            if digest not in texts:
                missing.add(digest)
                return value
            return texts[digest]
        whole = {}
        for name, item in value.items():
            apart = name.removeprefix("textApart ")
            if apart != name and apart in texts:
                name = texts[apart]
            elif apart != name:
                missing.add(apart)
            whole[name] = texts_put_back(item, texts, missing)
        return whole
    return [texts_put_back(item, texts, missing) for item in value] if isinstance(value, list) else value


def chain(runner, vectors, found, record, options, here):
    engine = record["engine"]["sha256"]
    line = {"set": record["vectors"]["seal"], "adapter": record["adapter"], "engine": engine, "code": record["code"]}
    approved = json.loads(options.approved.read_text(encoding="ascii"))
    try:
        names = runner.require_approved(line, approved)
        say("ok", "the record is of what was approved: set, engine, adapter files, code")
        equal("commit and tree of the record are the approved ones", names, {name: record[name] for name in ("commit", "tree")})
    except runner.RunRefused as exc:
        say("differs", f"record and approved line: {exc}")
    equal("this tree and START_RUN are the code of the record", runner.digests(found, engine, options.started_by), line)
    say("look", f"whether commit {record['commit'][:12]} has the tree {record['tree'][:12]}, and this tree is it: git says that, by hand")
    equal("the engine file is pinned for this platform and use", runner.ENGINES.get(engine), (record["engine"]["platform"], record["engine"]["use"]))
    equal("the set's numbers", record["vectors"], vectors.summary(found))
    equal("the start line is the chart's", record["startLine"], runner.chart_start_line("<bundle>"))
    equal("the readings are this tree's", tuple(record["readings"]), runner.READINGS)
    equal("every case of the set once, in its order", [entry["id"] for entry in record["cases"]], [case.id for case in found.cases])
    if "machine.json" in here:
        machine = json.loads((options.results / "machine.json").read_text(encoding="utf-8"))
        equal("machine.json names the software of the record", machine.get("software"), record["software"])
        steps = [step["step"] for step in machine["steps"]]
        equal("start_run came through its checks to the run", steps[-1:], ["run"])
        return {name: machine.get(name) for name in ("state", "endCode", "seconds", "machine", "leavingCounted", "nameServersPassedOver")}
    return None


# 2 replay


class Wire:
    """Stands in for the socket module inside the adapter: hands out what was recorded, takes what is sent."""

    def __init__(self, entry):
        self.copies, self.failure = entry.get("wire", []), entry.get("failure")
        self.copy = self.copies[0] if self.copies else None
        self.left = raw(self.copy["received"]) if self.copy else b""
        self.sent, self.told = b"", False

    def broken(self):
        """The kind of the failure cannot be seen in the bytes. It is taken from the record, and that is noted."""
        self.told = True
        kind = getattr(builtins, str(self.failure), None)
        return kind("as recorded") if isinstance(kind, type) and issubclass(kind, Exception) else OSError("as recorded")

    def create_connection(self, address, timeout):
        if self.copy is None:
            raise self.broken()
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def settimeout(self, seconds):
        return None

    def sendall(self, data):
        self.sent += data
        if not self.copy["sentWhole"]:
            raise self.broken()

    def recv(self, size):
        if self.left:
            piece, self.left = self.left[:size], self.left[size:]
            return piece
        if self.copy["closedByTheOtherSide"]:
            return b""
        raise self.broken()


def replay(opa, entry, digest):
    """The recorded bytes through the shipped adapter. Gives back its outcome, what differs, and if the failure was only told."""
    wire, got, differs = Wire(entry), {}, []
    client = opa.OpaClient(timeout_seconds=5.0)
    direct = client._transport

    def noting(body, timeout):
        got["request"] = body
        got["status"], got["response"] = direct(body, timeout)
        return got["status"], got["response"]

    client._transport = noting
    question = json.loads(raw(entry["request"]))["input"]
    shipped, opa.socket = opa.socket, wire
    try:
        said = client.evaluate(question, policy_digest=digest)
        outcome = {"allowed": said.allowed, "reasonCode": said.reason_code, "obligations": list(said.obligations), "ttlSeconds": said.ttl_seconds}
    except opa.OpaDenied as exc:
        outcome = {"allowed": False, "refused": exc.reason_code}
    finally:
        opa.socket = shipped
    if len(wire.copies) > 1:
        differs.append("more than one connection for one question")
    if got.get("request") != raw(entry["request"]):
        differs.append("the adapter writes this question otherwise")
    if wire.copy is not None and wire.copy["sentWhole"] and wire.sent != raw(wire.copy["sent"]):
        differs.append("other bytes would be sent")
    if ("status" in got) != ("status" in entry) or (got.get("status") is not None and (got["status"], got["response"]) != (entry["status"], raw(entry["response"]))):
        differs.append("the reply is read otherwise")
    if outcome != entry.get("outcome"):
        differs.append("the outcome is another one")
    return outcome, differs, wire.told


def files_asked(case):
    """Step to the file of the set that it asks with; 0 for a case without steps."""
    if not case.steps:
        return {} if case.through == "ready" else {0: case.input}
    files, last = {}, case.input
    for number, step in enumerate(case.steps, 1):
        which = dict(step.operations).get("ask")
        if which is not None:
            last = {"own": case.input, "file": step.words.get("file"), "same": last}[which]
            files[number] = last
    return files


def is_probe(question):
    return question.get("action") == PROBE


def replay_case(opa, vectors, found, case, entry, tally):
    """Every exchange once. Gives back (step, is a ready check, entry, outcome) and says what differs."""
    files, rows = files_asked(case), []
    for place, item in enumerate(entry.get("exchanges", []), 1):
        name = f"{case.id} exchange {place} of step {item.get('step')}"
        if "request" not in item:
            say("look", f"{name}: the adapter could not write the question ({item.get('failure')})")
            rows.append((item.get("step"), False, item, item.get("outcome", {})))
            tally["notSent"] += 1
            continue
        question = json.loads(raw(item["request"]))["input"]
        digest = found.policies[case.activePolicy].digest if case.through == "adapter" else question["policyDigest"]
        outcome, differs, told = replay(opa, item, digest)
        tally["played"] += 1
        tally["failureTakenFromTheRecord"] += told
        for text in differs:
            say("differs", f"{name}: {text}")
        if not is_probe(question):
            wanted = found.question(files[item["step"]], case.activePolicy) if item["step"] in files else {}
            compared = set(wanted) - {"policyDigest"} if case.through == "service" else set(wanted) | set(question)
            if not wanted or any(name_ not in question or not vectors.same(question[name_], wanted.get(name_)) for name_ in compared):
                say("differs", f"{name}: this is not the question that the set has for this step")
        elif item["step"] in files and entry["verdict"] != "VOID" and ("ready" not in case.kinds()):
            say("look", f"{name}: a ready check in a case that has no line for it")
        rows.append((item["step"], is_probe(question), item, outcome))
    return rows


# 3 values


def as_measured(shown):
    values = {}
    for key, value in shown.items():
        kind, step = KEY.fullmatch(key).groups()
        if kind in {"engine", "write"}:
            value = (value["status"], raw(value["body"]))
        values[(kind, int(step or 0))] = value
    return values


def maker_again(runner, found, case):
    from planeon_trust.common.engine_bundle import EngineBundleError

    policy, values = found.policies[case.policy], {}
    if policy.data is not None:
        values[("digest", 0)] = policy.digest
    try:
        packed = runner.pack_engine_bundle(policy.digest if policy.data is not None else "sha256:" + "0" * 64, policy.data or b"", list(policy.modules))
        values[("maker", 0)] = {"bundle": "made"}
        revision, inside = runner.read_bundle(packed)
        true = inside.digest if inside.data is not None else "no digest"
        values[("digest", 0)] = revision if revision == true else f"the bundle says {revision}, the files in it have {true}"
    except EngineBundleError as exc:
        values[("maker", 0)] = {"bundle": None}
        values[("maker file", 0)] = str(exc)
    return values


def outcome_as_the_runner_shows_it(outcome, connections):
    refused = "refused" in outcome
    return {"allowed": outcome["allowed"], "refused": refused, "decision": None if refused else outcome, "connections": connections}


def values_again(runner, found, case, entry, rows):
    """For every value of the record: (the value to judge with, its source). What contradicts the bytes is said at once."""
    recorded, again = as_measured(entry["measured"]), {}
    asked = {number: [row for row in rows if row[0] == number and not row[1]] for number in files_asked(case)}
    counted = sorted(asked)[0] if len(asked) == 1 else 1 if asked else 0
    opened = {number: sum(len(row[2].get("wire", [])) for row in items) for number, items in asked.items()}
    of_the_runner = {item["why"]: item for item in entry.get("byTheRunner", [])}
    by_hand = of_the_runner.get("engine", {})
    if case.through == "maker" or (case.through != "start" and case.kinds() & {"maker", "digest"}):
        again.update({key: (value, "again") for key, value in maker_again(runner, found, case).items()})
    for number, items in asked.items():
        places = [number] + ([0] if len(asked) == 1 else [])
        if case.through == "adapter" and items and "allowed" in items[-1][3]:
            shown = outcome_as_the_runner_shows_it(items[-1][3], opened[number])
            for place in places:
                again[("outcome", place)] = (shown, "bytes")
                again[("name", place)] = (items[-1][3].get("refused"), "bytes")
        elif case.through == "service" and ("outcome", number) in recorded:
            said, engine = recorded[("outcome", number)], items[-1][3] if items else None
            allowed = engine is not None and engine["allowed"]
            denied = engine is not None and not engine["allowed"] and "refused" not in engine
            wrong = (said["allowed"] and items and not allowed) or (not said["refused"] and not said["allowed"] and not denied)
            if wrong or (engine is not None and "refused" in engine and not said["refused"]) or said["connections"] != opened[number]:
                say("differs", f"{case.id} step {number}: the service's outcome does not follow from the engine's answer")
            if said["allowed"] and not items:
                say("look", f"{case.id} step {number}: allowed without a question to the engine, so from memory")
    if ("connections", 0) in recorded and counted in opened:
        again[("connections", 0)] = (opened[counted], "bytes")
    if ("questions", 0) in recorded:
        again[("questions", 0)] = (sum(opened.values()), "bytes")
    for (kind, number), value in recorded.items():
        checks = [row for row in rows if row[0] == number and row[1]]
        if kind == "ready" and case.through == "adapter" and checks:
            again[(kind, number)] = (checks[-1][3] and "refused" not in checks[-1][3] and checks[-1][3]["allowed"] is False, "bytes")
        elif kind == "ready" and value and not (checks and "refused" not in checks[-1][3] and checks[-1][3]["allowed"] is False):
            say("differs", f"{case.id} step {number}: ready, but the engine's answer does not say so")
        elif kind == "health":
            status = [item["status"] for item in entry["byTheRunner"] if item["why"] == "health" and item["step"] == number]
            again[(kind, number)] = (status[-1] if status else None, "bytes")
    if ("engine", 0) in recorded and by_hand:
        again[("engine", 0)] = ((by_hand["status"], raw(by_hand["response"])), "bytes")
        if ("by hand", 0) in recorded:
            again[("by hand", 0)] = (by_hand["seconds"], "clock")
    if ("write", 0) in recorded and "engine, the write" in of_the_runner:
        item = of_the_runner["engine, the write"]
        again[("write", 0)] = ((item["status"], raw(item["response"])), "bytes")
    if ("starts", 0) in recorded:
        again[("starts", 0)] = (len(entry["starts"]) - bool(by_hand.get("freshForThisQuestion")), "counted")
    for port in (18098, 18099):
        seen = [item["connections"] for item in entry.get("listeners", []) if item["port"] == port]
        if (f"at {port}", 0) in recorded and seen:
            again[(f"at {port}", 0)] = (seen[0], "counted")
    if ("leaving", 0) in recorded:
        parts = recorded[("leaving, its parts", 0)]
        if parts["listener"] + parts["system"] < recorded[("leaving", 0)]:
            say("differs", f"{case.id}: more attempts to leave than its parts have")
    values = {}
    for key, value in recorded.items():
        kind = key[0]
        source = "clock" if kind in {"refusal seconds", "step seconds", "by hand", "seconds watched"} else "counted"
        if case.through != "adapter" and kind in {"outcome", "name", "ready"}:
            source = "service"
        values[key] = again.get(key, (value, source))
        if key in again and again[key][0] != value:
            say("differs", f"{case.id}: {' '.join(str(part) for part in key if part)} is recorded otherwise than the bytes say")
    if entry["verdict"] != "VOID":
        for key in sorted(set(again) - set(recorded)):
            say("differs", f"{case.id}: {' '.join(str(part) for part in key if part)} can be worked out and is not in the record")
    return values


def start_lines(runner, found, case, entry):
    """Each start of the record against the set's start lines. The bundle's own path is put back to its mark."""
    marks = {"bundle.tar.gz": "<bundle>", "bundle-1.tar.gz": "<bundle 1>", "bundle-2.tar.gz": "<bundle 2>", "policy.rego": "<policy.rego>", "data.json": "<data.json>"}
    used = set()
    for start in entry.get("starts", []):
        plain = tuple(marks.get(part.rsplit("/", 1)[-1], part) if part.startswith(f"{runner.FOLDER}/") else part for part in start["arguments"])
        name = next((name for name in (case.start, "S1") if tuple(found.starts.get(name, ())) == plain), None)
        if name is None:
            say("differs", f"{case.id}: start {start['start']} has a start line that this case does not have")
        used.add(name)
        if start.get("ended") == "by itself":
            say("look", f"{case.id}: engine start {start['start']} ended by itself, end code {start.get('endCode')}")
    return used - {None}


# 3b seven comparisons, a to g. Each is counted: none may have had nothing to compare.


def held(letter, true, text):
    COMPARED[letter] += 1
    if not true:
        say("differs", f"{letter}: {text}")


def end_of(item):
    return item["atSecond"] + item.get("seconds", 0.0)


def questions_by_hand(case_run, vectors, opa, found, case, entry):
    """a and b: what the runner itself sent to the engine, path included, is what the set wants."""
    seen = {}
    for item in entry.get("byTheRunner", []):
        why, sent = item["why"], raw(item["sent"])
        seen[why] = item
        shown = (item["method"], item["path"], sent)
        if why == "engine, the write":
            write, path = case.write, case.write["path"]
            if vectors.WRITE_ID in path:
                listed = seen.get("the policy to write to")
                name = json.loads(raw(listed["response"]))["result"][0]["id"] if listed else ""
                path = path.replace(vectors.WRITE_ID, urllib.parse.quote(name, safe="-._").replace("~", "%7E"))
            kind = f"{write['method']}.{str(write['body']).rsplit('.', 1)[-1]}"
            held("a", shown == (write["method"], path, found.files[write["body"]] if write["body"] else b""), f"{case.id}: a write that was sent is not the set's")
            held("a", item["content_type"] == case_run.CONTENT_TYPES.get(kind, "application/json"), f"{case.id}: a write was sent as another kind of content")
        elif why == "engine":
            question = opa.canonical_json({"input": found.question(case.input, case.activePolicy)})
            held("b", shown == ("POST", f"{opa.OPA_PATH}?provenance=true", question), f"{case.id}: the question sent by hand is not the set's")
        elif why in {"health", "the policy to write to"}:
            held("b", shown == ("GET", {"health": "/health"}.get(why, "/v1/policies"), b""), f"{case.id}: '{why}' was asked otherwise")
        else:
            held("b", False, f"{case.id}: the runner sent something that nobody foresaw")
    for value, why, letter in (("engine", "engine", "b"), ("write", "engine, the write", "a")):
        if value in entry["measured"]:
            held(letter, why in seen, f"{case.id}: the record has the engine's answer to '{why}', but not what was sent")


def times_wanted(case_run, vectors, case, entry):
    """c and d: watched for as long as wanted, and asked again when it was wanted."""
    shown = entry["measured"]
    if case.through == "start" and "seconds watched" in shown:
        wanted = [line["value"] for line in case.expect if vectors.read_word(line["at"]).kind == "leaving"]
        enough = bool(wanted) and all(isinstance(value, dict) and shown["leaving"] >= value["atLeast"] for value in wanted)
        held("c", enough or shown["seconds watched"] >= case_run.WINDOW_SECONDS, f"{case.id}: watched for less than {case_run.WINDOW_SECONDS:g} s")
        there = entry["starts"][-1]["endedAtSecond"] - entry["atSecond"]
        held("c", shown["seconds watched"] <= there + NEAR, f"{case.id}: the engine was not there for as long as it is said to have been watched")
    asked = {}
    for item in entry.get("exchanges", []):
        if "request" in item and not is_probe(json.loads(raw(item["request"]))["input"]):
            asked.setdefault(item["step"], item)
    until = None
    for number, step in enumerate(case.steps, 1):
        if "until" in step.words:
            until = float(step.words["until"])
        if not step.does("ask") or 1 not in asked or number == 1:
            continue
        passed = asked[number]["atSecond"] - end_of(asked[1]) if number in asked else None
        if until is not None:
            if passed is None:
                say("look", f"{case.id} step {number}: that it waited cannot be seen, for no question went to the engine")
            else:
                held("d", passed >= until - 0.001, f"{case.id} step {number}: asked again too early")
        if "within" in step.words:
            if passed is None:  # from memory, or refused before the engine: the case's own end is later than the question
                passed = entry["atSecond"] + entry["seconds"] - end_of(asked[1])
                if passed >= float(step.words["within"]):
                    say("look", f"{case.id} step {number}: that it came in time cannot be seen, for no question went to the engine")
                    continue
            held("d", passed < float(step.words["within"]), f"{case.id} step {number}: asked again too late")
        until = None


def who_answers(runner, vectors, found, case, entry):
    """e: the steps say which engine is there, and with which policy; every question of the record was put to that one."""
    own = [text for text in entry["void"] if not text.startswith(FROM_THE_JUDGE)]
    if own or case.through in {"maker", "start"} or "starts" not in entry:
        return
    nobody = "our own listener" if case.start == "PEER" else "nobody: no engine runs"
    placed, there, answers, killed = [], False, {}, set()
    if case.start in vectors.ENGINE_STARTS:
        placed, there = [(case.start, case.policy)], True
    answers[0] = f"engine start {len(placed)}" if there else nobody
    for number, step in enumerate(case.steps, 1):
        for operation, _ in step.operations:
            if operation in {"kill", "kill during"}:
                there = False
                killed.add(len(placed))
            elif operation in {"replace", "start again"}:
                placed.append(placed[-1] if operation == "start again" else ("S1", step.words.get("engine", case.activePolicy)))
                there = True
        answers[number] = f"engine start {len(placed)}" if there else nobody
    by_hand = [item for item in entry.get("byTheRunner", []) if item["why"] == "engine"]
    fresh = any(step.does(word) for step in case.steps for word in ("kill", "kill during", "replace", "start again"))
    if by_hand:
        held("e", by_hand[0].get("freshForThisQuestion") is fresh, f"{case.id}: a fresh engine or not, for the question by hand")
        if fresh:
            placed.append((case.start, case.policy))
            answers[0] = f"engine start {len(placed)}"
    held("e", len(entry["starts"]) == len(placed), f"{case.id}: another number of engine starts than the steps want")
    for number, start in enumerate(entry["starts"], 1):
        wanted = "killed by a step" if number in killed else "stopped by the runner"
        held("e", (start["start"], start.get("ended")) == (number, wanted), f"{case.id}: engine start {number} did not end as the steps want")
    for item in [*entry["exchanges"], *entry.get("byTheRunner", [])]:
        held("e", item["askedOf"] == answers.get(item["step"]), f"{case.id} step {item['step']}: another one answers than the steps want")
        if item.get("status") != 200 or not item["askedOf"].startswith("engine start ") or item.get("why", "engine") != "engine":
            continue
        number = int(item["askedOf"].rsplit(" ", 1)[1])
        if not 1 <= number <= min(len(placed), len(entry["starts"])):
            continue  # said above
        kind, policy = placed[number - 1]
        bundles = json.loads(raw(item["response"])).get("provenance", {}).get("bundles") or {}
        given = {part for part in entry["starts"][number - 1]["arguments"] if part.endswith(".tar.gz")}
        held("e", set(bundles) == given, f"{case.id} step {item['step']}: the answer names other bundles than this start had")
        if kind in {"S1", "S2"}:
            named = [shown.get("revision") for shown in bundles.values()]
            held("e", named == [found.policies[policy].digest], f"{case.id} step {item['step']}: the answer names another policy than this start had")


def pinned_names(options, record):
    """f: every answer of an engine names the release that the tree has pinned."""
    provider = json.loads((options.tree / "adoption/opa/PROVIDER.json").read_text(encoding="utf-8"))
    pinned, others, count = (provider["version"], provider["source"]["commit"]), set(), 0
    for entry in record["cases"]:
        for item in [*entry.get("exchanges", []), *(item for item in entry.get("byTheRunner", []) if item["why"] == "engine")]:
            if item.get("status") == 200 and item["askedOf"].startswith("engine start "):
                said = json.loads(raw(item["response"])).get("provenance", {})
                count += 1
                if (said.get("version"), said.get("build_commit")) != pinned:
                    others.add(str(said.get("version"))[:40])
    COMPARED["f"] += count
    equal(f"f: every answer of an engine names the pinned version and commit, {pinned[0]} and {pinned[1][:12]}", sorted(others), [])


def times_measured(case, entry, greatest):
    """g: what the runner measured fits the instants of the exchanges, and these fit each other, the engine's starts and the case."""
    shown, last = entry["measured"], {}
    for item in entry.get("exchanges", []):
        if "request" not in item or not is_probe(json.loads(raw(item["request"]))["input"]):
            last[item["step"]] = item
    steps = {int((KEY.fullmatch(key).groups()[1]) or 0): value for key, value in shown.items() if KEY.fullmatch(key).groups()[0] == "step seconds"}
    for number, seconds in steps.items():
        alone = last[number]["seconds"] if number in last else 0.0
        greatest.append(seconds - alone)
        held("g", -0.001 <= seconds - alone <= NEAR, f"{case.id} step {number}: the measured time does not fit the question's own")
    refused = [seconds for number, seconds in sorted(steps.items()) if shown[f"outcome {number}" if number else "outcome"]["refused"]]
    if refused or "refusal seconds" in shown:
        held("g", shown.get("refusal seconds") == (refused or [None])[0], f"{case.id}: the time until the refusal is not that of the refused question")
    if "atSecond" not in entry:
        return
    begin, end = entry["atSecond"], entry["atSecond"] + entry["seconds"]
    for items in (entry.get("exchanges", []), entry.get("byTheRunner", []), entry.get("starts", [])):
        before = begin
        for item in items:
            finished = item.get("endedAtSecond", end_of(item))
            held("g", before - 0.001 <= item["atSecond"] <= finished <= end + 0.001, f"{case.id}: the instants of the record do not follow each other")
            before = finished
    for item in [*entry.get("exchanges", []), *entry.get("byTheRunner", [])]:
        if item["askedOf"].startswith("engine start "):
            number = int(item["askedOf"].rsplit(" ", 1)[1])
            start = entry["starts"][number - 1] if 1 <= number <= len(entry["starts"]) else {"atSecond": end, "endedAtSecond": begin}
            held("g", start["atSecond"] <= item["atSecond"] <= start.get("endedAtSecond", end), f"{case.id} step {item['step']}: this engine was not there at that instant")


def seven_more(runner, vectors, found, record, options):
    from planeon_trust.common import opa
    from tests.engine import case_run

    greatest, ends = [], [0.0]
    for case, entry in zip(found.cases, record["cases"]):
        if "atSecond" in entry:
            held("g", entry["atSecond"] >= ends[-1] - 0.001, f"{case.id}: it began before the case above it had ended")
            ends.append(entry["atSecond"] + entry["seconds"])
        questions_by_hand(case_run, vectors, opa, found, case, entry)
        times_wanted(case_run, vectors, case, entry)
        who_answers(runner, vectors, found, case, entry)
        times_measured(case, entry, greatest)
    held("g", record["time"]["writtenAtSecond"] >= ends[-1], "the record was written before its last case had ended")
    pinned_names(options, record)
    say("ok", "compared: " + ", ".join(f"{letter} {number}" for letter, number in COMPARED.items()) + f"; greatest time beside a question {max(greatest, default=0.0):.4f} s")
    for letter, number in COMPARED.items():
        if not number:
            say("look", f"{letter}: there was nothing to compare")


# 4 verdicts, 5 numbers


def judge_all(runner, vectors, found, record, all_values):
    results, sources = [], {name: {"lines": 0, "cases": set()} for name in SOURCES}
    for case, entry in zip(found.cases, record["cases"]):
        values = all_values[case.id]
        voids = [text for text in entry["void"] if not text.startswith(FROM_THE_JUDGE)]
        if "starts" in entry:
            results.append(vectors.judge(case, {key: value for key, (value, _) in values.items()}, voids))
        else:  # the runner could not even begin or end this case; its entry has nothing to judge
            say("look", f"{case.id}: nothing was recorded but the reason of its VOID")
            results.append({**{name: entry[name] for name in ("id", "failed", "finerFailed", "unseen")}, "verdict": "VOID", "void": voids})
        for line in case.expect:
            word = vectors.read_word(line["at"])
            source = values.get((word.kind, word.step), (None, "unseen"))[1]
            sources[source]["lines"] += 1
            sources[source]["cases"].add(case.id)
    return results, {name: {"lines": item["lines"], "cases": sorted(item["cases"])} for name, item in sources.items()}


def running_line(vectors, entry):
    control = vectors.NEEDS_CONTROL.get(entry["id"])
    return f"{entry['id']} {entry['verdict']}{vectors.remarks(entry)}{f', counts only if {control} passed' if control else ''}"


def compare_verdicts(runner, vectors, record, results, options, here):
    if "verdicts-running.txt" in here:
        first, *lines = (options.results / "verdicts-running.txt").read_text(encoding="utf-8").splitlines()
        equal("verdicts-running.txt says that the run has ended", first.startswith("RUN HAS ENDED"), True)
        equal("verdicts-running.txt has the verdicts as judged again", lines, [running_line(vectors, entry) for entry in results])
    vectors.settle(results)
    for old, new in zip(record["cases"], results):
        other = [name for name in ("verdict", "failed", "finerFailed", "unseen", "void") if sorted(old[name]) != sorted(new[name])]
        if other:
            say("differs", f"{old['id']}: judged again it differs in {', '.join(other)}; the record says {old['verdict']}, this says {new['verdict']}")
    say("ok", f"{len(results)} cases judged again; those that differ stand above")
    if "verdicts.txt" in here:
        first, rest = (options.results / "verdicts.txt").read_text(encoding="utf-8").split("\n", 1)
        line = json.loads(options.approved.read_text(encoding="ascii"))
        equal("verdicts.txt begins with the approved line", json.loads(first), {name: line[name] for name in ("set", "adapter", "engine", "code")})
        equal("verdicts.txt has the record's verdicts", json.loads(rest), runner.verdicts(record["cases"]))


def numbers(runner, vectors, found, record, rows, lines):
    """What the sentences need. All from the record."""
    arrived, listener, none = [], [], []
    for case, entry in zip(found.cases, record["cases"]):
        asked = [row for row in rows[case.id] if not row[1] and row[2].get("wire")]
        if any(row[2]["askedOf"].startswith("engine start") for row in asked):
            arrived.append(case.id)
        if any(row[2]["askedOf"] == "our own listener" for row in asked):
            listener.append(case.id)
        if not entry.get("starts") and case.id not in listener and any(key.split(" ")[0] == "outcome" for key in entry["measured"]):
            none.append(case.id)
    verdict = {entry["id"]: entry["verdict"] for entry in record["cases"]}
    watched = {
        entry["id"]: {"attempts": entry["measured"].get("leaving"), "seconds": entry["measured"].get("seconds watched"),
                      "byListener": entry["measured"].get("leaving, its parts", {}).get("listener"), "bySystem": entry["measured"].get("leaving, its parts", {}).get("system")}
        for case, entry in zip(found.cases, record["cases"]) if case.through == "start"
    }
    return {
        "cases": len(record["cases"]), **runner.verdicts(record["cases"]),
        "S1": {"N": len(arrived), "NNotPassed": [name for name in arrived if verdict[name] != "PASSED"], "ourOwnListener": listener, "noEngineAtAll": none,
               "theRest": len(record["cases"]) - len(set(arrived) | set(listener) | set(none))},
        "S2startLines": {name: sorted(id_ for id_, used in lines.items() if name in used) for name in sorted({name for used in lines.values() for name in used})},
        "S3watched": watched,
        "voidReasons": {entry["id"]: entry["void"] for entry in record["cases"] if entry["void"]},
        "failedLines": {entry["id"]: entry["failed"] for entry in record["cases"] if entry["failed"]},
        "finerLines": {entry["id"]: entry["finerFailed"] for entry in record["cases"] if entry["finerFailed"]},
        "failureWordsOutsideTheOutageCases": {name: words for name, words in runner.verdicts(record["cases"])["failureWords"].items() if not name.startswith("OUT-")},
    }


def wrong_yes(vectors, found, record):
    """Lines that want no yes and got one, whatever the verdict says. The number has to be 0 for S11 and S14."""
    count = 0
    for case, entry in zip(found.cases, record["cases"]):
        measured = as_measured(entry["measured"])
        for line in case.expect:
            word = vectors.read_word(line["at"])
            if word.kind == "outcome":
                wanted, got = line["value"].get("decision", line["value"]), measured.get(("outcome", word.step))
                count += wanted["allowed"] is False and got is not None and got["allowed"] is not False
    return count


def without_names(vectors, found, record, report):
    """The report for somebody who may not know the cases: numbers, and those findings that name no case."""
    entries, numbers_ = {entry["id"]: entry for entry in record["cases"]}, report["numbers"]
    names = list(entries)

    def some(wanted):
        chosen = [entries[case.id] for case in found.cases if wanted(case)]
        finer = sum(1 for entry in chosen if entry["finerFailed"])
        return {"cases": len(chosen), "passed": sum(1 for entry in chosen if entry["verdict"] == "PASSED"), "finerFailed": finer}

    inside = [entry for entry in record["cases"] if entry["verdict"] == "VOID" and "failed lines inside" in vectors.remarks(entry)]
    first = numbers_["S1"]
    return {
        **{name: report[name] for name in ("judge", "machine", "software", "time", "exchanges", "compared", "probes")},
        "found": {kind: {"number": len(texts), "thatNameNoCase": [text for text in texts if not any(name in text for name in names)]} for kind, texts in FOUND.items()},
        "sources": {name: {"what": item["what"], "lines": item["lines"], "cases": len(item["cases"])} for name, item in report["sources"].items()},
        "cases": numbers_["cases"], "passed": numbers_["passed"], "failed": len(numbers_["failed"]), "void": len(numbers_["void"]),
        "voidWithFailedLinesInside": len(inside), "finerFailed": len(numbers_["finerFailed"]),
        "failureWordsOutsideTheOutageCases": len(numbers_["failureWordsOutsideTheOutageCases"]), "wrongYes": wrong_yes(vectors, found, record),
        "S1": {"N": first["N"], "NNotPassed": len(first["NNotPassed"]), "ourOwnListener": len(first["ourOwnListener"]),
               "noEngineAtAll": len(first["noEngineAtAll"]), "theRest": first["theRest"]},
        "S2startLines": {name: len(cases) for name, cases in numbers_["S2startLines"].items()},
        "S3watched": {case.start: {**numbers_["S3watched"][case.id], "verdict": entries[case.id]["verdict"]} for case in found.cases if case.through == "start"},
        "S4proxy": some(lambda case: bool(case.get("environment"))), "S4redirect": some(lambda case: bool(case.get("redirectTarget"))),
        "S5writes": some(lambda case: bool(case.get("write"))),
        "S6noBundle": some(lambda case: entries[case.id]["measured"].get("maker") == {"bundle": None}),
    }


def probes(options, here, record):
    if "author-probes.json" not in here:
        say("look", "author-probes.json did not come home: S7 cannot be used")
        return None
    document = json.loads((options.results / "author-probes.json").read_text(encoding="utf-8"))
    equal("the probes asked the engine of the record", document["engine"], record["engine"]["sha256"])
    equal("the probes are this tree's", document["wantedIn"], sha256((options.tree / "tests/engine/author_probes.py").read_bytes()))
    surprises = sorted(name for name, entry in document["probes"].items() if not entry["asWanted"])
    if surprises:
        say("look", f"{len(surprises)} of the author's probes went otherwise: read these before a sentence is used")
    return {"played": len(document["probes"]), "otherwise": surprises, "builtInsChangingAndNotRefused": document["builtIns"].get("changingAndNotRefused", document["builtIns"])}


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("tree", "site", "set", "approved", "started-by", "results", "out", "counts"):
        parser.add_argument("--" + name, type=lambda text: Path(text).resolve(), required=True)
    parser.add_argument("--seal", required=True)
    options = parser.parse_args()
    if options.out.exists() or options.counts.exists() or options.out == options.counts:
        print("NOT READ: a file for the findings exists already, or both are one")
        return 2
    sys.path[:0] = [str(options.tree), str(options.tree / "src"), str(options.site)]
    logging.disable(logging.CRITICAL)
    from planeon_trust.common import opa
    from tests.engine import run_opa_engine as runner, vectors

    here = files_as_listed(options.results)
    record = json.loads((options.results / "record.json").read_text(encoding="utf-8"))
    texts, missing = {}, set()
    if "texts-apart.json" in here:
        texts = json.loads((options.results / "texts-apart.json").read_text(encoding="utf-8"))
        equal("every text apart stands under its own digest", [name for name, text in texts.items() if sha256(text.encode("utf-8", "surrogatepass")) != name], [])
    record = texts_put_back(record, texts, missing)
    if missing:
        say("look", f"{len(missing)} texts are not here; a line that needs one of them cannot be judged again")
    found = vectors.load_set(options.set, options.seal, runner.chart_start_line("<bundle>"))
    machine = chain(runner, vectors, found, record, options, here)
    if [entry["id"] for entry in record["cases"]] != [case.id for case in found.cases]:
        print("NOT READ FURTHER: the record has not the cases of the set")
        return 1
    tally, rows, values, lines = {"played": 0, "notSent": 0, "failureTakenFromTheRecord": 0}, {}, {}, {}
    for case, entry in zip(found.cases, record["cases"]):
        rows[case.id] = replay_case(opa, vectors, found, case, entry, tally)
        values[case.id] = values_again(runner, found, case, entry, rows[case.id])
        lines[case.id] = start_lines(runner, found, case, entry)
    say("ok", f"{tally['played']} exchanges replayed; those that differ stand above")
    seven_more(runner, vectors, found, record, options)
    results, sources = judge_all(runner, vectors, found, record, values)
    compare_verdicts(runner, vectors, record, results, options, here)
    if machine is not None and machine["endCode"] != runner.end_code(record["cases"]):
        say("look", f"start_run ended with {machine['endCode']}, the cases alone would give {runner.end_code(record['cases'])}: did the probes break?")
    report = {
        "judge": "vectors.judge of the tree", "machine": machine, "software": record["software"], "time": record["time"], "exchanges": tally,
        "compared": COMPARED, "sources": {name: {"what": SOURCES[name], **item} for name, item in sources.items()},
        "numbers": numbers(runner, vectors, found, record, rows, lines), "probes": probes(options, here, record), "found": FOUND,
    }
    for path, document in ((options.out, report), (options.counts, without_names(vectors, found, record, report))):
        with open(path, "x", encoding="ascii") as out:
            out.write(json.dumps(document, indent=1) + "\n")
    print(json.dumps({"differs": len(FOUND["differs"]), "look": len(FOUND["look"]), "lines": {name: item["lines"] for name, item in sources.items()}}))
    return 1 if FOUND["differs"] else 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception as exc:  # type and place only: a text could hold a value of the set
        place = traceback.extract_tb(exc.__traceback__)[-1]
        print(f"NOT READ TO ITS END: {type(exc).__name__} at {Path(place.filename).name}:{place.lineno}", flush=True)
        code = 2
    raise SystemExit(code)
