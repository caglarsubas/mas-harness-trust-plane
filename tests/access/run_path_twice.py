"""The trial program is started again and again in one folder, also after kills, with the real policy engine. Some twenty seconds.

    PYTHON -I -B tests/access/run_path_twice.py ENGINE

ENGINE is the pinned program for this machine, port 8181 must be free, and the machine is a Mac, for path_program.py runs the engine
under sandbox-exec. It is not part of the packet's tests: the offline
checker has no engine.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from tests.access.path_program import answers, left_engines  # noqa: E402
from tests.access.working_path import CALLER, CALLER_KEY, QUESTION, READERS, RIGHTS, SignIn, free_port  # noqa: E402


def children(number: int) -> list[int]:
    return [int(word) for word in subprocess.run(["/usr/bin/pgrep", "-P", str(number)], capture_output=True, text=True).stdout.split()]


class Trial:
    def __init__(self, folder: Path, engine: Path) -> None:
        self.folder, self.sign_in, self.wrong, self.lines = folder, SignIn(), 0, 0
        self.run = folder / "run"
        self.run.mkdir()
        entry = self.sign_in.entry()
        self.jwks, key = folder / "jwks.json", folder / "caller-key"
        self.jwks.write_text(json.dumps(entry["jwks"]), encoding="utf-8")
        key.write_text(CALLER_KEY, encoding="ascii")
        key.chmod(0o600)
        self.ports = {"callPort": free_port(), "healthPort": free_port()}
        self.given = {
            **self.ports, "engine": str(engine), "engineSha256": hashlib.sha256(engine.read_bytes()).hexdigest(), "jwks": str(self.jwks),
            **{name: entry[name] for name in ("issuer", "audiences", "clientIds", "organizationId", "tenantClaim", "tenantValue")}, "algorithm": "EdDSA",
            "rights": RIGHTS, "readers": READERS, "callerId": CALLER, "callerKeyFile": str(key),
        }

    def say(self, what: str, came: object, wanted: object) -> None:
        self.lines, self.wrong = self.lines + 1, self.wrong + (came != wanted)
        print("ok   " if came == wanted else "WRONG", what, came, "" if came == wanted else f"wanted {wanted}", flush=True)

    def begin(self, **changed: object) -> subprocess.Popen[str]:
        place = self.folder / "settings.json"
        place.write_text(json.dumps({**self.given, **changed}), encoding="utf-8")
        return subprocess.Popen([sys.executable, "-B", str(ROOT / "tests" / "access" / "path_program.py"), str(place), str(self.run)], stderr=subprocess.PIPE, text=True)

    def ask(self, method: str, port: str, path: str, body: str | None = None, **headers: str) -> tuple[int, dict[str, object]]:
        connection = http.client.HTTPConnection("127.0.0.1", self.ports[port], timeout=5)
        try:
            connection.request(method, path, body, headers)
            reply = connection.getresponse()
            return reply.status, json.loads(reply.read())
        finally:
            connection.close()

    def judged(self) -> list[object]:
        found: list[object] = []
        for person in ("person.one", "person.two"):
            head = {"Authorization": f"Bearer {self.sign_in.token(person)}", "Content-Type": "application/json"}
            status, reply = self.ask("POST", "callPort", "/trust/v1/policy:decide", json.dumps(QUESTION), **head)
            found += [status, reply["allowed"]]
        return found

    def ready(self, what: str, process: subprocess.Popen[str]) -> None:
        limit = time.monotonic() + 40
        while process.poll() is None and time.monotonic() < limit:
            try:  # only with both leashes of its own: right after a kill the last start's program may still answer
                if len(children(process.pid)) == 2 and self.ask("GET", "healthPort", "/health/ready")[0] == 200:
                    self.say(f"{what}: yes for one person, no for another", self.judged(), [200, True, 200, False])
                    return
            except OSError:
                pass
            time.sleep(0.1)
        ended = process.poll() is not None
        self.say(f"{what}: ready", (process.stderr.read().strip().splitlines()[-1:] if ended else "no answer"), "ready")
        process.kill()

    def refused(self, what: str, words: str, **changed: object) -> None:
        process = self.begin(**changed)
        try:
            said = process.communicate(timeout=30)[1].strip()
        except subprocess.TimeoutExpired:
            process.kill()
            said = "it went on"
        self.say(what, (process.returncode, said), (1, words))

    def files(self) -> dict[str, bytes]:
        trust = self.run / "trust"
        return {str(path.relative_to(trust)): path.read_bytes() for path in sorted(trust.rglob("*")) if path.is_file()}

    def play(self) -> None:
        for name in ("trust/other", "engine", "policy-decision/settings.json", "engine-1.log"):  # somebody else's, in a folder that was named by mistake
            other = self.run / name
            other.parent.mkdir(exist_ok=True)
            other.write_text("mine", encoding="utf-8")
            first_name = name.split("/")[0] if name != "engine-1.log" else "engine-*.log"
            self.refused(f"a folder with {name}", f"FOLDER has {first_name} without a whole first start; nothing was changed, take a new folder")
            left = [str(path.relative_to(self.run)) for path in self.run.rglob("*") if path.is_file()]
            self.say("it stays, and nothing comes beside it", (left, other.is_file() and other.read_text("utf-8")), ([name], "mine"))
            shutil.rmtree(self.run)
            self.run.mkdir()
        half = self.run / "making-half"  # what a first start leaves that was killed while it made its files
        half.mkdir()
        (half / "bundle.tar.gz").write_text("{", encoding="utf-8")
        process = self.begin()
        self.ready("the first start, beside files that are not whole", process)
        first = self.files()
        names = {Path(name).name for name in first}
        self.say("its files", {"oidc-registry.json", "artifact.json", "keyset.json", "bundle.tar.gz"} <= names, True)
        self.refused("a start beside one that runs", "another start is running in this folder")
        self.say("the first one still answers", self.judged(), [200, True, 200, False])

        process.terminate()
        self.say("end code after SIGTERM", process.wait(30), 0)
        self.refused("other settings", "SETTINGS.json is not the one of the first start in this folder", rights={})
        process = self.begin()
        self.ready("again after SIGTERM", process)
        self.jwks.unlink()  # no later start needs it

        process.kill()
        process.wait()
        process = self.begin()
        self.ready("again at once after kill -9 of the trial program", process)

        service = next(number for leash in children(process.pid) for number in children(leash) if number not in left_engines(self.run / "engine"))
        os.kill(service, signal.SIGKILL)
        self.say("kill -9 of policy-decision ends the trial program too", process.wait(30), 1)
        process = self.begin()
        self.ready("again after that", process)

        engine = left_engines(self.run / "engine")
        leash = next(number for number in children(process.pid) if set(children(number)) & set(engine))
        process.send_signal(signal.SIGSTOP)  # so that it cannot stop the engine itself
        os.kill(leash, signal.SIGKILL)
        process.kill()
        process.wait()
        time.sleep(1)
        self.say("an engine is left behind", (len(engine), left_engines(self.run / "engine") == engine, answers(8181)), (1, True, True))
        process = self.begin()
        self.ready("again with the engine left behind", process)
        now = left_engines(self.run / "engine")
        self.say("one engine runs, and it is a new one", (len(now), now != engine), (1, True))

        process.terminate()
        self.say("end code at the end", process.wait(30), 0)
        self.say("the files are those of the first start", self.files() == first, True)
        self.say("the half files stay", [path.name for path in self.run.glob("making-*")], ["making-half"])
        engine_file = self.run / "engine"
        engine_file.chmod(0o600)
        engine_file.write_text("mine", encoding="utf-8")
        self.refused("another engine file", "FOLDER/engine is not the pinned file; nothing was changed, take a new folder")
        self.say("it stays", engine_file.read_text("utf-8"), "mine")
        self.say("nothing is left", (left_engines(self.run / "engine"), [port for port in (8181, *self.ports.values()) if answers(port)]), ([], []))


def main() -> int:
    with tempfile.TemporaryDirectory() as name:
        trial = Trial(Path(name).resolve(), Path(sys.argv[1]))
        try:
            trial.play()
        finally:
            for number in left_engines(trial.run / "engine"):
                os.kill(number, signal.SIGKILL)
    print(f"{trial.lines} lines, {trial.wrong} wrong")
    return 1 if trial.wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
