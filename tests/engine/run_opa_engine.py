"""Runs a pinned policy engine behind our own adapter against a sealed vector set and records what it answered.

Not part of any offline target: it starts a program and needs loopback. It refuses to start unless
the engine file has a digest listed in adoption/opa/ENGINE.json and the process can reach nothing but loopback:
  Linux:  unshare -rn sh -c 'ip link set lo up && exec python3 -B tests/engine/run_opa_engine.py run ...'
  macOS:  sandbox-exec -f tests/engine/loopback-only.sb python3 -B tests/engine/run_opa_engine.py run ...
The start line is read from the chart, so the engine runs here as it would run in the pod.

`check SET --seal DIGEST` starts nothing. It says whether every word of the set is understood and prints
counts, case ids and unknown words only.
`digests SET --seal DIGEST [--engine FILE]` starts nothing either. It prints one line: the digests of the set, of the
four adapter files and of the engine file. `run` prints the same line before its first start.
`run` writes the record once, at its end. Beside it, verdicts-running.txt gets one line for each finished case at once,
and its first line says whether the run has ended. Then the probes of the adapter's author run, which are no part of
the set, and author-probes.json gets their outcome.
"""

from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import http.client
import json
import os
import platform
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from planeon_trust.common import opa
from planeon_trust.common.engine_bundle import pack_engine_bundle
from planeon_trust.common.opa import DEFAULT_ENDPOINT, OpaClient, OpaDecision, OpaDenied

from tests.engine import vectors


CHART = ROOT / "deploy/helm/policy-decision/templates/deployment.yaml"
CHART_BUNDLE = "/var/run/planeon/engine/bundle.tar.gz"
ADDRESS = ("127.0.0.1", 8181)
RECORD = json.loads((ROOT / "adoption/opa/ENGINE.json").read_text(encoding="utf-8"))
ENGINES = {item["sha256"]: (item["platform"], item["use"]) for item in RECORD["engines"]}
FORBIDDEN = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


class RunRefused(BaseException):
    """Not an Exception: the adapter turns every Exception into a refusal of its own, and would hide this one."""


def require_isolated() -> None:
    """A datagram connect sends nothing; it only asks the system for a way out."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
        except OSError as exc:
            if exc.errno in {errno.EPERM, errno.EACCES, errno.ENETUNREACH}:
                return
            raise RunRefused(f"isolation cannot be shown: {exc}") from exc
    raise RunRefused("this process can reach more than loopback")


ADAPTER = (
    "src/planeon_trust/common/opa.py", "src/planeon_trust/common/decision.py", "src/planeon_trust/common/engine_bundle.py",
    "deploy/helm/policy-decision/templates/deployment.yaml",
)


def require_known_engine(program: Path) -> tuple[str, str, str]:
    digest = hashlib.sha256(program.read_bytes()).hexdigest()
    if digest not in ENGINES:
        raise RunRefused("the engine file is not a pinned one")
    return (digest, *ENGINES[digest])


def chart_start_line(bundle: Path | str) -> list[str]:
    lines = re.findall(r"^\s+args: (\[\"run\".*\])$", CHART.read_text(encoding="utf-8"), re.MULTILINE)
    if len(lines) != 1 or json.loads(lines[0]).count(CHART_BUNDLE) != 1:
        raise RunRefused("the chart does not hold exactly one engine start line")
    return [str(bundle) if part == CHART_BUNDLE else part for part in json.loads(lines[0])]


def bundle_of(policy: vectors.Policy) -> bytes:
    return pack_engine_bundle(policy.digest, policy.data or b"", list(policy.modules))


class Listener:
    """A small server on loopback. It counts who connects, reads the whole request and sends one fixed reply."""

    def __init__(self, port: int = 0, reply: bytes = FORBIDDEN) -> None:
        self.connections = 0
        self.targets: list[str] = []
        self._reply = reply
        try:
            self._server = socket.create_server(("127.0.0.1", port))
        except OSError as exc:
            raise RunRefused(f"port {port} is taken") from exc
        self.port = self._server.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self._server.accept()
            except OSError:
                return
            self.connections += 1
            with connection:
                connection.settimeout(2)
                try:
                    request = self._read(connection)
                    first = request.split(b"\r\n", 1)[0].split(b" ")
                    self.targets.append(first[1].decode("ascii", "replace")[:200] if len(first) > 1 else "unreadable")
                    connection.sendall(self._reply)
                except OSError:
                    self.targets.append("unreadable")

    @staticmethod
    def _read(connection: socket.socket) -> bytes:
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 65536:
            piece = connection.recv(65536)
            if not piece:
                return data
            data += piece
        head, _, body = data.partition(b"\r\n\r\n")
        length = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
        missing = int(length.group(1)) - len(body) if length else 0
        while missing > 0:
            piece = connection.recv(65536)
            if not piece:
                break
            missing -= len(piece)
        return data

    def close(self) -> None:
        self._server.close()


class LeaveCounter:
    """Counts what the engine tries to reach. A proxy on loopback sees its HTTP calls on every system. On Linux the
    network namespace itself also counts packets without a route and datagrams to a closed port (name lookups)."""

    def __init__(self) -> None:
        self.proxy = Listener()
        self._before = self._system()

    @staticmethod
    def _system() -> int:
        if platform.system() != "Linux":
            return 0
        total = 0
        rows = Path("/proc/net/snmp").read_text(encoding="ascii").splitlines()
        for names, values in zip(rows[::2], rows[1::2]):
            row = dict(zip(names.split(), values.split()))
            total += int(row.get("OutNoRoutes", 0)) + (int(row.get("NoPorts", 0)) if names.startswith("Udp:") else 0)
        six = Path("/proc/net/snmp6")
        for line in six.read_text(encoding="ascii").splitlines() if six.exists() else []:
            name, value = line.split()
            total += int(value) if name in {"Ip6OutNoRoutes", "Udp6NoPorts"} else 0
        return total

    def environment(self) -> dict[str, str]:
        address = f"http://127.0.0.1:{self.proxy.port}"
        return {name: address for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")}

    def count(self) -> int:
        return self.proxy.connections + self._system() - self._before

    def close(self) -> None:
        self.proxy.close()


class Engine:
    """One engine process. Nothing of the caller's environment reaches it."""

    def __init__(self, program: Sequence[str], folder: Path) -> None:
        self.program = list(program)
        self.folder = folder
        self.process: subprocess.Popen[bytes] | None = None
        self.start_line: list[str] = []
        self.starts = 0

    def start(self, policy: vectors.Policy, *, without: Sequence[str] = (), environment: Mapping[str, str] | None = None) -> None:
        bundle = self.folder / f"bundle-{self.starts + 1}.tar.gz"
        bundle.write_bytes(bundle_of(policy))
        self.start_with([part for part in chart_start_line(bundle) if part not in without], environment=environment)

    def start_with(self, arguments: Sequence[str], *, environment: Mapping[str, str] | None = None, wait: float = 20.0) -> None:
        if self.process is not None:
            raise RunRefused("the engine is already running")
        if port_open():
            raise RunRefused("another program already listens on the engine's port")
        self.starts += 1
        self.start_line = list(arguments)
        with open(self.log(), "wb") as log:
            self.process = subprocess.Popen(
                [*self.program, *self.start_line], cwd=self.folder, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                env={"HOME": str(self.folder), "PATH": "/usr/bin:/bin", **(environment or {})},
            )
        limit = time.monotonic() + wait
        while not port_open() or raw_request("GET", "/health")[0] != 200:
            if self.process.poll() is not None or time.monotonic() > limit:
                self.stop()
                raise RunRefused(f"the engine did not start; see {self.log().name}")
            time.sleep(0.05)

    def log(self) -> Path:
        return self.folder / f"engine-{self.starts}.log"

    @property
    def alive(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def pause(self) -> None:
        self._signal(signal.SIGSTOP)

    def resume(self) -> None:
        self._signal(signal.SIGCONT)

    def kill(self) -> None:
        self._signal(signal.SIGKILL)
        self._forget()
        if port_open():
            raise RunRefused("the engine's port still answers after the kill")

    def stop(self) -> None:
        if self.alive and self.process is not None:
            self.process.send_signal(signal.SIGCONT)
            self.process.terminate()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self._forget()

    def _signal(self, number: int) -> None:
        if self.process is None:
            raise RunRefused("the engine is not running")
        self.process.send_signal(number)

    def _forget(self) -> None:
        if self.process is not None:
            self.process.wait(10)
            self.process = None


def port_open() -> bool:
    try:
        with socket.create_connection(ADDRESS, timeout=0.2):
            return True
    except OSError:
        return False


class _CountedSockets(SimpleNamespace):
    """Stands in for the socket module inside the adapter: the same connect, counted."""

    def __init__(self) -> None:
        super().__init__(tried=[], established=0)

    def create_connection(self, address: tuple[str, int], timeout: float) -> socket.socket:
        self.tried.append(address)
        connection = socket.create_connection(address, timeout=timeout)
        self.established += 1
        return connection


class NotingClient(OpaClient):
    """The shipped adapter; it only remembers its last outcome, so that a refusal is told from the policy's own deny."""

    last: OpaDecision | str | None = None

    def evaluate(self, input_document: dict[str, object], *, policy_digest: str) -> OpaDecision:
        self.last = None
        try:
            self.last = super().evaluate(input_document, policy_digest=policy_digest)
        except OpaDenied as exc:
            self.last = exc.reason_code
            raise
        return self.last


@dataclass
class Session:
    """Asks through the shipped adapter and keeps the exact bytes of each question and answer."""

    timeout_seconds: float = 1.0
    endpoint: str = DEFAULT_ENDPOINT
    record: list[dict[str, object]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.sockets = _CountedSockets()
        self.client = NotingClient(self.endpoint, timeout_seconds=self.timeout_seconds)
        direct = self.client._transport

        def recording(body: bytes, timeout: float) -> tuple[int, bytes]:
            entry: dict[str, object] = {"request": base64.b64encode(body).decode("ascii")}
            self.record.append(entry)
            shipped, opa.socket = opa.socket, self.sockets  # type: ignore[assignment]
            try:
                status, answer = direct(body, timeout)
            except OpaDenied as exc:
                entry["failure"] = exc.reason_code
                raise
            except Exception as exc:
                entry["failure"] = type(exc).__name__
                raise
            finally:
                opa.socket = shipped
            entry.update(status=status, response=base64.b64encode(answer).decode("ascii"))
            return status, answer

        self.client._transport = recording

    def ask(self, question: Mapping[str, object], policy_digest: str) -> dict[str, object]:
        began = time.monotonic()
        try:
            answer = self.client.evaluate(dict(question), policy_digest=policy_digest)
            outcome: dict[str, object] = {
                "allowed": answer.allowed, "reasonCode": answer.reason_code,
                "obligations": list(answer.obligations), "ttlSeconds": answer.ttl_seconds,
            }
        except OpaDenied as exc:
            outcome = {"allowed": False, "refused": exc.reason_code}
        self.record[-1]["outcome"] = outcome
        self.record[-1]["milliseconds"] = round((time.monotonic() - began) * 1000)
        return outcome

    def ready(self, organization_id: str, policy_digest: str) -> bool:
        ready = self.client.ready(organization_id=organization_id, policy_digest=policy_digest)
        self.record[-1]["ready"] = ready
        return ready


def raw_request(method: str, path: str, body: bytes = b"", *, content_type: str = "application/json", timeout: float = 2.0) -> tuple[int, bytes]:
    """Straight to the engine, past the adapter: status and whole body; status 0 if nobody answers."""
    connection = http.client.HTTPConnection(*ADDRESS, timeout=timeout)
    try:
        connection.request(method, path, body=body or None, headers={"Content-Type": content_type})
        response = connection.getresponse()
        return response.status, response.read()
    except (OSError, http.client.HTTPException):
        return 0, b""
    finally:
        connection.close()


def replay(entry: Mapping[str, object], question: bytes) -> tuple[int, bytes]:
    """The offline half: gives back the recorded answer, but only to the recorded question."""
    if base64.b64decode(str(entry["request"])) != question:
        raise RunRefused("the question differs from the recorded one")
    if "failure" in entry:
        failure = str(entry["failure"])
        raise OpaDenied(failure) if failure.startswith("OPA_") else OSError(failure)
    return int(str(entry["status"])), base64.b64decode(str(entry["response"]))


def new_folder() -> tempfile.TemporaryDirectory[str]:
    return tempfile.TemporaryDirectory(prefix="planeon-engine-")


def check(root: Path, seal: str) -> int:
    try:
        found = vectors.load_set(root, seal, chart_start_line("<bundle>"))
    except vectors.SetRefused as exc:
        print(json.dumps({"state": "REFUSED", "problems": list(exc.problems)}, indent=1))
        return 1
    except Exception as exc:  # the text of an unforeseen error could hold a value of the set
        print(json.dumps({"state": "BROKEN", "error": type(exc).__name__}))
        return 2
    print(json.dumps({"state": "UNDERSTOOD", **vectors.summary(found)}, indent=1))
    return 0


def digests(found: vectors.VectorSet, engine: str | None) -> dict[str, Any]:
    return {"set": found.seal, "adapter": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in ADAPTER}, "engine": engine}


def show_digests(root: Path, seal: str, program: Path | None) -> int:
    engine = require_known_engine(program)[0] if program is not None else None
    print(json.dumps(digests(vectors.load_set(root, seal, chart_start_line("<bundle>")), engine)))
    return 0


class RunningVerdicts:
    """What is left of a run that is cut off: one line for each finished case, on the disk before the next one begins."""

    NAME, OPEN, ENDED = "verdicts-running.txt", b"RUN NOT ENDED", b"RUN HAS ENDED"

    def __init__(self, path: Path, cases: int) -> None:
        self._file = open(path, "xb", buffering=0)
        self._write(self.OPEN + f". {cases} cases are planned; a case without a line below has no verdict, neither passed nor failed.\n".encode("ascii"))

    def _write(self, line: bytes) -> None:
        self._file.write(line)
        os.fsync(self._file.fileno())

    def add(self, entry: Mapping[str, Any]) -> None:
        control = vectors.NEEDS_CONTROL.get(entry["id"])
        self._write(f"{entry['id']} {entry['verdict']}{f', counts only if {control} passed' if control else ''}\n".encode("utf-8"))

    def end(self) -> None:
        self._file.seek(0)
        self._write(self.ENDED)

    def close(self) -> None:
        self._file.close()


def run(root: Path, seal: str, program: Path, out: Path) -> int:
    from tests.engine import author_probes
    from tests.engine.case_run import run_set

    require_isolated()
    digest, wanted, use = require_known_engine(program)
    here = f"{platform.system().lower()}/{ {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine(), platform.machine()) }"
    if here != wanted:
        raise RunRefused(f"this engine file is for {wanted}, not for {here}")
    running, probes = out.with_name(RunningVerdicts.NAME), out.with_name("author-probes.json")
    if out.exists() or running.exists() or probes.exists():
        raise RunRefused("a record exists already")
    found = vectors.load_set(root, seal, chart_start_line("<bundle>"))
    before = digests(found, digest)
    print(json.dumps(before), flush=True)
    lines = RunningVerdicts(running, len(found.cases))
    try:
        results = run_set(found, [str(program.resolve())], lines.add)
        write_record(out, found, before, wanted, use, results)
        lines.end()
    finally:
        lines.close()
    author_probes.write(probes, [str(program.resolve())], digest)
    print(json.dumps(verdicts(results), indent=1))
    return 0 if all(entry["verdict"] == "PASSED" for entry in results) else 1


def write_record(
    out: Path, found: vectors.VectorSet, before: Mapping[str, Any], wanted: str, use: str, results: Sequence[Mapping[str, Any]],
) -> None:
    record: dict[str, Any] = {
        "engine": {"sha256": before["engine"], "platform": wanted, "use": use}, "vectors": vectors.summary(found),
        "adapter": before["adapter"],
        "startLine": chart_start_line("<bundle>"), "cases": results,
    }
    out.write_text(json.dumps(record, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def verdicts(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    names = {word: [entry["id"] for entry in results if entry["verdict"] == word] for word in ("PASSED", "FAILED", "VOID")}
    return {
        "passed": len(names["PASSED"]), "failed": names["FAILED"], "void": names["VOID"],
        "finerFailed": [entry["id"] for entry in results if entry["finerFailed"]],
    }


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check a sealed vector set, or run it against a pinned policy engine.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "digests", "run"):
        command = commands.add_parser(name)
        command.add_argument("set", type=Path)
        command.add_argument("--seal", required=True, help="the first 8 to 64 hex signs of the digest of SHA256SUMS")
        if name == "run":
            command.add_argument("--engine", type=Path, required=True)
            command.add_argument("--out", type=Path, required=True)
        if name == "digests":
            command.add_argument("--engine", type=Path)
    options = parser.parse_args(arguments)
    try:
        if options.command == "check":
            return check(options.set, options.seal)
        if options.command == "digests":
            return show_digests(options.set, options.seal, options.engine)
        return run(options.set, options.seal, options.engine, options.out)
    except (RunRefused, vectors.SetRefused) as exc:
        print(f"run refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    from tests.engine.run_opa_engine import main as imported_main  # one copy of the module, shared with case_run

    raise SystemExit(imported_main())
