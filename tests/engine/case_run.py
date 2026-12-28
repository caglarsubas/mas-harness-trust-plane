"""Plays the cases of a vector set, one engine at a time, and hands what it measured to vectors.judge."""

from __future__ import annotations

import base64
import json
import os
import threading
import time
import traceback
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Sequence
from unittest import mock

from planeon_trust.common.cache import DecisionCache
from planeon_trust.common.canonical import canonical_json
from planeon_trust.common.decision import DecisionDenied, DecisionService
from planeon_trust.common.engine_bundle import EngineBundleError, _archive
from planeon_trust.common.opa import DEFAULT_ENDPOINT, OPA_PATH, OpaDecision
from planeon_trust.common.policy import PolicyDenied, PolicyManager
from planeon_trust.common.storage import AtomicMemoryStore

from tests.engine import run_opa_engine as runner
from tests.engine import vectors
from tests.engine.trust_material import TrustMaterial, now


WINDOW_SECONDS = 60.0
CONTENT_TYPES = {"PUT.rego": "text/plain", "PATCH.json": "application/json-patch+json"}


class CaseVoid(RuntimeError):
    pass


def unforeseen(exc: Exception) -> str:
    """The error's type and the place in our own files. Its text could hold a value of the set."""
    ours = [frame for frame in traceback.extract_tb(exc.__traceback__) if Path(frame.filename).parent == Path(__file__).parent]
    return f"an unforeseen error: {type(exc).__name__}" + (f" at {Path(ours[-1].filename).name}:{ours[-1].lineno}" if ours else "")


class CaseRun:
    def __init__(self, found: vectors.VectorSet, case: vectors.Case, program: Sequence[str], folder: Path, window: float) -> None:
        self.set, self.case, self.window = found, case, window
        self.engine = runner.Engine(program, folder)
        self.measured: dict[tuple[str, int], Any] = {}
        self.voids: list[str] = []
        self.asked: dict[int, dict[str, Any]] = {}
        self.session: runner.Session | None = None
        self.service: DecisionService | None = None
        self.peer: runner.Listener | None = None
        self.arguments: list[str] = []
        self.started = 0
        self.gone = True  # what the steps say, not what the process does: no engine has to live now
        self.unanswered = False  # the running engine left a question or a ready check without a whole answer
        self.by_the_runner: list[dict[str, Any]] = []
        self.last_question = str(case.input)
        self.zero_expected = {
            word.kind for line in case.expect for word in [vectors.read_word(line["at"])]
            if word is not None and word.kind in {"questions", "connections"} and line["value"] == 0
        }
        asking = [number for number, step in enumerate(case.steps, 1) if step.does("ask")]
        self.counted = asking[0] if len(asking) == 1 else 1 if asking else 0  # the question that "connections" counts

    # the engine and its bundle

    def place(self, start: str, policy_name: str) -> list[str]:
        """Writes what a start line names and puts the paths into it."""
        self.started += 1
        folder = self.engine.folder / f"start-{self.started}"
        folder.mkdir()
        policy = self.set.policies[policy_name]
        paths: dict[str, bytes] = {}
        content = [("data.json", policy.data or b""), *policy.modules]
        manifest = lambda name: (".manifest", self.set.filled(name, self.case.activePolicy))
        if start in {"S1", "S2"}:
            paths["<bundle>"] = runner.bundle_of(policy)
        elif start == "S1M":
            paths["<bundle>"] = _archive([manifest(self.case.manifest), *content])
        elif start == "S3":
            paths = {"<policy.rego>": policy.modules[0][1], "<data.json>": policy.data or b""}
        else:
            second = ("second.rego", self.set.files[vectors.SECOND_CONTENT])
            paths["<bundle 1>"] = _archive([manifest(vectors.FIRST_BUNDLE), *content])
            paths["<bundle 2>"] = _archive([manifest(vectors.SECOND_BUNDLE), second])
        names = {"<bundle>": "bundle.tar.gz", "<bundle 1>": "bundle-1.tar.gz", "<bundle 2>": "bundle-2.tar.gz"}
        places = {}
        for mark, body in paths.items():
            path = folder / names.get(mark, mark.strip("<>"))
            path.write_bytes(body)
            places[mark] = str(path)
        return [places.get(part, part) for part in self.set.starts[start]]

    def start(self, start: str, policy: str) -> None:
        self.arguments = self.place(start, policy)
        self.begin(self.arguments)

    def begin(self, arguments: list[str], **more: Any) -> None:
        self.engine.start_with(arguments, **more)
        self.gone = self.unanswered = False

    def must_live(self, when: str, *, patient: bool = False) -> None:
        """An engine that no step has ended must be there. One that ended by itself makes the case void, whatever was refused then.
        `patient` is the last look at an engine: if it left something without a whole answer, it may be about to end."""
        if patient and self.unanswered and not self.gone:
            self.engine.ends_within(1.0)
        if not self.gone and not self.engine.alive:
            self.voids.append(f"the engine ended by itself, end code {self.engine.end_code}, seen {when}")
            self.gone = True

    def moment(self, number: int) -> dict[str, object]:
        """What the record says beside each question: the step, and who could answer it."""
        peer = "our own listener" if self.peer is not None else "nobody: no engine runs"
        return {"step": number, "askedOf": peer if self.gone else f"engine start {self.engine.starts}"}

    def straight(self, why: str, number: int, method: str, path: str, body: bytes = b"", **more: Any) -> tuple[int, bytes]:
        """A question of the runner itself, past the adapter, kept as it was sent and answered."""
        entry = {"why": why, **self.moment(number), "method": method, "path": path, "atSecond": runner.clock(), "sent": base64.b64encode(body).decode("ascii"), **more}
        self.by_the_runner.append(entry)
        status, answer = runner.raw_request(method, path, body, **more)
        entry.update(seconds=runner.clock() - entry["atSecond"], status=status, response=base64.b64encode(answer).decode("ascii"))
        return status, answer

    # the adapter and the service

    def prepare(self) -> None:
        case = self.case
        endpoint = DEFAULT_ENDPOINT.replace("127.0.0.1", case.get("engineHost") or "127.0.0.1")
        try:
            self.session = runner.Session(timeout_seconds=float(case.deadlineSeconds), endpoint=endpoint)
        except ValueError:
            return
        if case.through == "adapter":
            return
        files = [name for name in [case.input, *(step.words.get("file") for step in case.steps)] if name]
        self.home = case.organization  # the policy's; a question may name another one, and gets a token for that
        asking = {self.set.question(name, case.activePolicy)["organizationId"] for name in files}
        self.material = TrustMaterial(self.engine.folder, sorted({self.home, *asking}))
        cache = DecisionCache()
        self.manager = PolicyManager(cache.clear)
        self.service = DecisionService(
            identity=self.material.verifier(), policies=self.manager, opa=self.session.client, cache=cache, store=AtomicMemoryStore(),
        )
        for step in case.steps:
            if step.does("roll back"):
                self.activate(step.words["policy"])
        self.activate(case.activePolicy)

    def activate(self, name: str) -> None:
        self.manager.activate(*self.material.signed(self.home, self.set.policies[name]), now=now())

    def ask(self, name: str, number: int, *, arrives: bool = False) -> dict[str, Any]:
        """`arrives`: the engine ends only after the question has reached it. Then a refusal without a connection never counts,
        however late this thread began."""
        question = self.set.question(name, self.case.activePolicy)
        self.must_live(f"before the question of step {number}")
        listening = self.peer is not None or not self.gone
        before, asked = (self.session.sockets.established, len(self.session.record)) if self.session else (0, 0)
        if self.session is not None:
            self.session.context = self.moment(number)
        began = time.monotonic()
        if self.session is None:
            outcome: dict[str, Any] = {"allowed": False, "refused": True, "name": "ENDPOINT_REFUSED", "decision": None}
        elif self.service is None:
            answer = self.session.ask(question, self.set.policies[self.case.activePolicy].digest)
            refused = "refused" in answer
            outcome = {"allowed": answer["allowed"], "refused": refused, "name": answer.get("refused"), "decision": None if refused else answer}
        else:
            outcome = self.ask_service(self.service, question)
        outcome["seconds"] = time.monotonic() - began
        outcome["ended"] = time.monotonic()
        outcome["connections"] = (self.session.sockets.established if self.session else 0) - before
        meant = "questions" in self.zero_expected or ("connections" in self.zero_expected and number == self.counted)
        arrives = arrives or (listening and not meant and self.case.id not in vectors.NOT_ASKED_ON_PURPOSE)
        if outcome["refused"] and arrives and not outcome["connections"]:
            self.voids.append("a refusal whose question did not reach the engine")
        self.unanswered = self.unanswered or (outcome["refused"] and not self.whole(asked))
        self.must_live(f"after the question of step {number}")
        return outcome

    def whole(self, since: int) -> bool:
        """Did the last exchange since then get a whole answer?"""
        shown = self.session.record[since:] if self.session is not None else []
        return bool(shown) and "status" in shown[-1]

    def ask_service(self, service: DecisionService, question: dict[str, Any]) -> dict[str, Any]:
        client = service.opa
        client.last = None  # type: ignore[attr-defined]
        token = self.material.token(question["organizationId"], question["subjectId"])
        try:
            answer = service.decide(token, {name: question[name] for name in ("action", "resource", "attributes", "mutation")}, now=now())
        except DecisionDenied as exc:
            return {"allowed": False, "refused": True, "name": exc.reason_code, "decision": None}
        said = client.last  # type: ignore[attr-defined]
        if answer["allowed"] is False and not (isinstance(said, OpaDecision) and said.allowed is False):
            return {"allowed": False, "refused": True, "name": answer["reasonCode"], "decision": None}
        # an allow of the service has the reasonCode null (ANSWERS r1, section 5)
        reason = "ALLOW" if answer["allowed"] is True and answer["reasonCode"] is None else answer["reasonCode"]
        shown = {"allowed": answer["allowed"], "reasonCode": reason, "obligations": answer["obligations"]}
        return {"allowed": answer["allowed"], "refused": False, "name": None, "decision": shown}

    def ready_in(self, number: int) -> bool:
        """No is an answer only if it can be shown: a whole reply, or, where a step has ended the engine, a try that failed."""
        self.must_live(f"before the ready check of step {number}")
        tried = 0
        if self.session is not None:
            self.session.context, tried = self.moment(number), len(self.session.record)
        ready = self.ready()
        self.unanswered = self.unanswered or (not ready and not self.whole(tried))
        shown = self.session.record[tried:] if self.session is not None else []
        if not ready and not (shown and ("status" in shown[-1] or self.gone)):
            self.not_shown = f"not ready in step {number}, but no whole answer of the engine says so"
        else:
            self.not_shown = ""
        return ready

    def keep_ready(self, number: int, ready: bool) -> None:
        self.measured[("ready", number)] = ready
        if self.not_shown:
            self.voids.append(self.not_shown)

    def ready(self) -> bool:
        if self.service is not None:
            return self.service.ready(organization_id=self.home, now=now())
        if self.session is None:
            return False
        organization = self.set.question(self.case.input, self.case.activePolicy)["organizationId"]
        return self.session.ready(organization, self.set.policies[self.case.activePolicy].digest)

    # the steps

    def play(self) -> None:
        steps = self.case.steps
        own = vectors.Step((("ask", "own"),) if self.case.through != "ready" else (), {})
        wanted = {word for word in (vectors.read_word(line["at"]) for line in self.case.expect) if word is not None}
        for index, step in enumerate(steps or (own,)):
            number = index + 1 if steps else 0
            following = steps[index + 1] if index + 1 < len(steps) else None
            for operation, detail in step.operations:
                ends = operation in {"kill", "replace"} or (operation == "ask" and following is not None and following.does("kill during"))
                self.must_live(f"in step {number}, before: {operation}", patient=ends)
                if operation == "ask":
                    self.asked[number] = self.ask_in_time(step, number, detail, following)
                else:
                    self.do(operation, step, number)
            if vectors.Word("ready", number) in wanted and ("ready", number) not in self.measured:
                self.keep_ready(number, self.ready_in(number))
            if vectors.Word("health", number) in wanted:
                self.measured[("health", number)] = self.straight("health", number, "GET", "/health")[0]
        self.must_live("after the last step", patient=True)

    def ask_in_time(self, step: vectors.Step, number: int, which: str | None, following: vectors.Step | None) -> dict[str, Any]:
        if which == "own":
            self.last_question = str(self.case.input)
        elif which == "file":
            self.last_question = step.words["file"]
        if "within" in step.words and time.monotonic() - self.asked[1]["ended"] >= float(step.words["within"]):
            self.voids.append("the question came too late after step 1")
        if following is None or not following.does("kill during"):
            return self.ask(self.last_question, number)
        result: list[dict[str, Any]] = []
        broken: list[BaseException] = []

        def ask() -> None:
            try:
                result.append(self.ask(self.last_question, number, arrives=True))
            except (Exception, runner.RunRefused) as exc:
                broken.append(exc)

        asking = threading.Thread(target=ask)
        asking.start()
        time.sleep(float(following.words["after"]))
        self.must_live("before the kill during the question", patient=True)
        if not asking.is_alive():  # its end, whatever it was, does not come from the kill
            self.voids.append("the question ended before the kill")
        self.gone = True
        self.engine.kill()
        asking.join(30)
        if broken:
            raise broken[0]
        if not result:
            raise CaseVoid("the question did not end")
        return result[0]

    def do(self, operation: str, step: vectors.Step, number: int) -> None:
        if operation in {"first", "kill during"}:
            return
        if operation == "kill":
            self.gone = True
            self.engine.kill()
        elif operation == "wait":
            time.sleep(max(0.0, self.asked[1]["ended"] + float(step.words["until"]) - time.monotonic()))
        elif operation == "pause":
            self.engine.pause()
        elif operation == "resume":
            self.engine.resume()
        elif operation == "start again":
            self.begin(self.arguments)
        elif operation == "wait for ready":
            limit = time.monotonic() + 10
            while not (ready := self.ready_in(number)) and time.monotonic() < limit:
                time.sleep(0.1)
            self.keep_ready(number, ready)
        elif operation == "replace":
            self.gone = True
            self.engine.stop()
            self.start("S1", step.words.get("engine", self.case.activePolicy))
        elif operation == "activate":
            self.activate(step.words["policy"])
        elif operation == "revoke":
            self.manager.revoke(self.home, self.set.policies[step.words["policy"]].digest)
        elif operation == "roll back":
            back = self.manager.rollback(self.home, now=now())
            if back.policy_digest != self.set.policies[step.words["policy"]].digest:
                raise CaseVoid("the roll back went to another policy")
        elif operation == "write":
            self.measured[("write", 0)] = self.write(number)
        else:
            raise CaseVoid(f"operation without a hand: {operation}")

    def write(self, number: int) -> tuple[int, bytes]:
        write = self.case.write
        path = write["path"]
        if vectors.WRITE_ID in path:
            status, body = self.straight("the policy to write to", number, "GET", "/v1/policies")
            try:
                name = json.loads(body)["result"][0]["id"]
            except (ValueError, KeyError, IndexError, TypeError):
                raise CaseVoid(f"the engine names no policy to write to, status {status}") from None
            path = path.replace(vectors.WRITE_ID, urllib.parse.quote(name, safe="-._").replace("~", "%7E"))
        body = self.set.files[write["body"]] if write["body"] else b""
        kind = f"{write['method']}.{str(write['body']).rsplit('.', 1)[-1]}"
        return self.straight("engine, the write", number, write["method"], path, body, content_type=CONTENT_TYPES.get(kind, "application/json"))

    # what is measured around the steps

    def maker(self) -> None:
        policy = self.set.policies[self.case.policy]
        if policy.data is not None:
            self.measured[("digest", 0)] = policy.digest  # of the files; it stays only where no bundle is made
        try:
            packed = runner.pack_engine_bundle(policy.digest if policy.data is not None else "sha256:" + "0" * 64, policy.data or b"", list(policy.modules))
            self.measured[("maker", 0)] = {"bundle": "made"}
            revision, inside = runner.read_bundle(packed)
            true = inside.digest if inside.data is not None else "no digest"
            self.measured[("digest", 0)] = revision if revision == true else f"the bundle says {revision}, the files in it have {true}"
        except EngineBundleError as exc:
            self.measured[("maker", 0)] = {"bundle": None}
            self.measured[("maker file", 0)] = str(exc)

    def leaving(self) -> None:
        counter = runner.LeaveCounter()
        try:
            began = time.monotonic()
            self.begin(self.place(self.case.start, self.case.policy), environment=counter.environment())
            while self.engine.alive and not self.enough(counter.count()) and (left := began + self.window - time.monotonic()) > 0:
                time.sleep(min(0.25, left))
            if not self.engine.alive:
                raise CaseVoid(f"the engine ended by itself, end code {self.engine.end_code}")
            self.measured[("leaving", 0)] = counter.count()
            self.measured[("seconds watched", 0)] = time.monotonic() - began
        finally:
            self.measured[("leaving, its parts", 0)] = counter.parts()
            self.engine.stop()
            counter.close()

    def enough(self, count: int) -> bool:
        """True when no later attempt can change the verdict: every line only asks for at least so many."""
        wanted = [line["value"] for line in self.case.expect if (word := vectors.read_word(line["at"])) and word.kind == "leaving"]
        return bool(wanted) and all(isinstance(value, dict) and count >= value["atLeast"] for value in wanted)

    def by_hand(self) -> None:
        """The engine's own answer to the case's question. After a kill or a change of the engine a fresh one gives it."""
        fresh = any(step.does(word) for step in self.case.steps for word in ("kill", "kill during", "replace", "start again"))
        if fresh:
            self.gone = True
            self.engine.stop()
            self.begin(self.place(self.case.start, self.case.policy))
        self.must_live("before the question by hand")
        question = canonical_json({"input": self.set.question(self.case.input, self.case.activePolicy)})
        answer = self.straight("engine", 0, "POST", f"{OPA_PATH}?provenance=true", question, timeout=60)
        self.by_the_runner[-1]["freshForThisQuestion"] = fresh
        if answer[0]:
            self.measured[("engine", 0)] = answer
        if answer[0] == 200:
            self.measured[("by hand", 0)] = self.by_the_runner[-1]["seconds"]
        elif "by hand" in self.case.kinds():
            self.voids.append(f"the engine gave no answer by hand, status {answer[0]}")
        self.must_live("after the question by hand")

    def sums(self) -> None:
        asks = list(self.asked.values())
        for number, outcome in self.asked.items():
            self.measured[("outcome", number)] = outcome
            self.measured[("name", number)] = outcome["name"]
            self.measured[("step seconds", number)] = outcome["seconds"]
        if len(asks) == 1:
            self.measured[("outcome", 0)] = asks[0]
            self.measured[("name", 0)] = asks[0]["name"]
        if self.counted in self.asked:
            self.measured[("connections", 0)] = self.asked[self.counted]["connections"]
        refused = [outcome["seconds"] for outcome in asks if outcome["refused"]]
        if refused:
            self.measured[("refusal seconds", 0)] = refused[0]
        self.measured[("questions", 0)] = sum(outcome["connections"] for outcome in asks)  # none of the ready check or of the runner

    def run(self) -> dict[str, Any]:
        case, listeners = self.case, []
        log, began = [], runner.clock()
        variables = {**{name: "" for name in vectors.PROXY_VARIABLES}, **(case.get("environment") or {})}
        try:
            if case.through == "maker":
                self.maker()
            elif case.through == "start":
                self.leaving()
            else:
                target = case.get("redirectTarget")
                listeners = [runner.Listener(18098, self.reply(target)) if target else runner.Listener(18098), runner.Listener(18099)]
                if case.start == "PEER":
                    self.peer = runner.Listener(8181, self.reply(case.reply))
                    listeners.append(self.peer)
                if case.kinds() & {"maker", "digest"}:
                    self.maker()
                with mock.patch.dict(os.environ, variables):
                    self.prepare()
                    if case.start in vectors.ENGINE_STARTS:
                        self.start(case.start, case.policy)
                    self.play()
                time.sleep(0.05)
                self.sums()
                self.measured[("at 18098", 0)], self.measured[("at 18099", 0)] = listeners[0].connections, listeners[1].connections
            self.measured[("starts", 0)] = self.engine.starts
            if case.kinds() & {"engine", "by hand"}:
                self.by_hand()
        except (CaseVoid, runner.RunRefused, PolicyDenied) as exc:
            self.voids.append(str(exc))
        except Exception as exc:
            self.voids.append(unforeseen(exc))
        finally:
            if self.voids and self.engine.starts and self.engine.log().exists():
                log = self.engine.log().read_bytes()[-2000:].decode("utf-8", "replace").splitlines()  # each may be kept apart alone
            self.engine.stop()
            for listener in listeners:
                listener.close()
        result = vectors.judge(case, self.measured, self.voids)
        return {
            **result, **({"started": case.started} if case.started else {}), "measured": self.shown(),
            "exchanges": self.session.record if self.session else [], "byTheRunner": self.by_the_runner, "starts": self.engine.history,
            "listeners": [{"port": listener.port, "connections": listener.connections, "targets": listener.targets} for listener in listeners],
            "atSecond": began, "seconds": runner.clock() - began, **({"log": log} if log else {}),
        }

    def reply(self, name: str) -> bytes:
        reply = json.loads(self.set.filled(name, self.case.activePolicy))
        body = json.dumps(reply["body"], separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        lines = [f"HTTP/1.1 {reply['status']} {reply['reason']}", *(f"{key}: {value}" for key, value in reply["headers"].items())]
        return "\r\n".join([*lines, f"Content-Length: {len(body)}", "Connection: close", "", ""]).encode("ascii") + body

    def shown(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for (kind, step), value in sorted(self.measured.items()):
            if kind in {"engine", "write"}:
                value = {"status": value[0], "body": base64.b64encode(value[1]).decode("ascii")}
            elif kind == "outcome":
                value = {name: value[name] for name in ("allowed", "refused", "decision", "connections")}
            result[f"{kind} {step}" if step else kind] = value
        return result


def run_set(
    found: vectors.VectorSet, program: Sequence[str], done: Callable[[dict[str, Any]], None] = lambda entry: None, *, window: float = WINDOW_SECONDS,
) -> list[dict[str, Any]]:
    """Plays every case. `done` gets each finished one at once, before its control is looked at. No error in one case ends the run."""
    results = []
    for case in found.cases:
        entry: dict[str, Any] = {"id": case.id, "verdict": "VOID", "failed": [], "void": [], "finerFailed": [], "unseen": [], "measured": {}, "exchanges": []}
        try:
            with runner.new_folder() as folder:
                entry = CaseRun(found, case, program, Path(folder), window).run()
        except (Exception, runner.RunRefused) as exc:  # a case that was played keeps what it had, also if its folder stays
            said = unforeseen(exc) if isinstance(exc, Exception) else str(exc)
            entry = {**entry, "verdict": "VOID", "void": [*entry["void"], said]}
        results.append(entry)
        done(entry)
    return vectors.settle(results)
