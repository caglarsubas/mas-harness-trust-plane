"""Runs a pinned policy engine behind our own adapter against a sealed vector set and records what it answered.

Not part of any offline target: it starts a program and needs loopback. It refuses to start unless
the engine file has a digest listed in adoption/opa/ENGINE.json and the process can reach nothing but loopback:
  Linux:  unshare -rn sh -c 'ip link set lo up && exec python3 -B tests/engine/run_opa_engine.py run ...'
  macOS:  sandbox-exec -f tests/engine/loopback-only.sb python3 -B tests/engine/run_opa_engine.py run ...
The start line is read from the chart, so the engine runs here as it would run in the pod.

`check SET --seal DIGEST` starts nothing. It says whether every word of the set is understood and prints
counts, case ids and unknown words only.
`digests SET --seal DIGEST [--engine FILE] [--started-by FILE]` starts nothing either. It prints one line: the digests of
the set, of the four adapter files, of the engine file, and one over every file here that decides a verdict, with the
program that starts the run. `run` prints the same line before its first start.
`run` writes the record once, at its end. Beside it, verdicts-running.txt gets one line for each finished case at once,
and its first line says whether the run has ended. Then the probes of the adapter's author run, which are no part of
the set, and author-probes.json gets their outcome. texts-apart.json holds each text of those two that would keep a file
from coming home from a rented machine. With `--approved FILE` the line must be the one in that file, which
also names the commit and the tree for the record.
End codes of `run`: 0 every case passed, with every finer line; 4 every case passed, but not every finer line; 1 some
case did not pass; 2 refused.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import errno
import hashlib
import http.client
import importlib.metadata
import io
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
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
# The engine names a bundle by its path in every answer. So the path is the same everywhere and tells nothing of a machine.
FOLDER = Path("/tmp/planeon-engine-run")
PACKAGES = ("cffi", "cryptography", "planeon-harness-sdk", "pycparser")
READINGS = (
    "A question that reached the engine is a completed connection to the engine's (or the peer's) address opened by the adapter for "
    "this question, without those of the ready check or of the runner itself. It shows arrival, not that the engine read the question: "
    "a paused engine counts as reached. The engine's own view is not measured.",
    "A line about the engine's own answer is judged on a second question that the runner asks by hand; askedOf names the process "
    "that answered it. After a kill, a replacement or a new start, that is a fresh one with the case's first policy.",
    "Attempts to leave are the connections to a listener that stands in the engine's environment as its proxy and, on Linux, the "
    "packets without a route and the datagrams to a closed port of the whole network. A connection to another loopback port is not counted.",
    "Where textApart stands, there was a text with an address, an e-mail address or a home folder in it. Behind it is the text's sha256 "
    "(of its UTF-8), and texts-apart.json holds the text under that digest. Every verdict was reached on the whole texts.",
)
# The two patterns of the cloud kit's collect.sh, which brings a rented machine's files home: a file with a match of the first
# one stays behind, a match of the second one is written over. The packing script compares both with the kit's own file. A text
# is looked at as JSON writes it, for that is what the kit sees; no match reaches over a text's end, for none holds a quote.
CARRIER = (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z.]+|://", r'/[h]ome/[^ :"]+')
HELD_BACK = re.compile("|".join(CARRIER))
_BEGAN = time.monotonic()


def clock() -> float:
    """Seconds since this module was loaded: one axis for every time in a record."""
    return time.monotonic() - _BEGAN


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
# tests/__init__.py runs before anything out of tests/engine does.
DECIDING = ("adoption/opa", "deploy/helm/policy-decision", "src", "tests/__init__.py", "tests/engine")


def deciding_files(started_by: Path | None) -> dict[str, Path]:
    """Every file here that decides a verdict, and the program that starts the run."""
    found = {} if started_by is None else {"start_run.py": started_by}
    for path in (item for name in DECIDING for item in (ROOT / name, *(ROOT / name).rglob("*"))):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise RunRefused("the code holds something that is no plain file")
        if path.is_file():
            found[path.relative_to(ROOT).as_posix()] = path
    return found


def digest_of(files: Mapping[str, Path]) -> dict[str, Any]:
    """One digest over the files: the lines `sha256  name`, sorted by name, as sha256sum writes them."""
    lines = "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n" for name, path in sorted(files.items()))
    return {"files": len(files), "sha256": hashlib.sha256(lines.encode("utf-8")).hexdigest()}


def code_digest(started_by: Path | None) -> dict[str, Any]:
    return digest_of(deciding_files(started_by))


def software() -> dict[str, Any]:
    """Python and the packages: each one's version, and one digest over its files as they are installed. Left out is what the
    installer writes: compiled copies and the package's .dist-info folder. So the wheel's own files give the same digest. A listed
    file that is gone is missing in the digest too; Python 3.12 itself leaves it out."""
    found: dict[str, Any] = {}
    for name in PACKAGES:
        try:
            package = importlib.metadata.distribution(name)
        except importlib.metadata.PackageNotFoundError:
            found[name] = None
            continue
        own = {item.as_posix(): Path(str(package.locate_file(item))) for item in package.files or ()
               if item.suffix != ".pyc" and not item.parts[0].endswith(".dist-info")}
        found[name] = {"version": package.version, **digest_of(own)}
    return {"python": f"{platform.python_implementation()} {platform.python_version()}", "packages": found}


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


def read_bundle(packed: bytes) -> tuple[str, vectors.Policy]:
    """The revision in the bundle's manifest, and the policy that really lies in it."""
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as archive:
        files = {item.name.lstrip("/"): archive.extractfile(item).read() for item in archive.getmembers()}  # type: ignore[union-attr]
    manifest, data = json.loads(files.pop(".manifest")), files.pop("data.json", None)
    return manifest["revision"], vectors.Policy(tuple(sorted(files.items())), data)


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
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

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
        """The port is free afterwards. On Linux a thread that waits in accept() keeps a closed socket listening; the shutdown
        wakes it. macOS may refuse that shutdown, but there the close wakes the thread."""
        with contextlib.suppress(OSError):
            self._server.shutdown(socket.SHUT_RDWR)
        self._server.close()
        self._thread.join(5)  # it may still read a request, for two seconds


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

    def parts(self) -> dict[str, Any]:
        return {"listener": self.proxy.connections, "system": self._system() - self._before, "targets": list(self.proxy.targets)}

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
        self.history: list[dict[str, Any]] = []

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
        self.history.append({"start": self.starts, "arguments": self.start_line, "atSecond": clock()})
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

    @property
    def end_code(self) -> int | None:
        """Of a process that ended and that nobody has taken away yet."""
        return None if self.process is None else self.process.poll()

    def ends_within(self, seconds: float) -> None:
        """Waits for the process's end, but no longer. A process that ends has closed its sockets some time before."""
        if self.process is not None:
            with contextlib.suppress(subprocess.TimeoutExpired):
                self.process.wait(seconds)

    def pause(self) -> None:
        self._signal(signal.SIGSTOP)

    def resume(self) -> None:
        self._signal(signal.SIGCONT)

    def kill(self) -> None:
        how = "killed by a step" if self.alive else "by itself"
        self._signal(signal.SIGKILL)
        self._forget(how)
        if port_open():
            raise RunRefused("the engine's port still answers after the kill")

    def stop(self) -> None:
        how = "stopped by the runner" if self.alive else "by itself"
        if self.alive and self.process is not None:
            self.process.send_signal(signal.SIGCONT)
            self.process.terminate()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self._forget(how)

    def _signal(self, number: int) -> None:
        if self.process is None:
            raise RunRefused("the engine is not running")
        self.process.send_signal(number)

    def _forget(self, how: str) -> None:
        if self.process is not None:
            self.history[-1].update(ended=how, endCode=self.process.wait(10), endedAtSecond=clock())
            self.process = None


def port_open() -> bool:
    try:
        with socket.create_connection(ADDRESS, timeout=0.2):
            return True
    except OSError:
        return False


class _CopiedSocket:
    """The adapter's own connection. What passes through it is copied and not changed; everything else is the socket's own."""

    def __init__(self, connection: socket.socket, copy: dict[str, Any]) -> None:
        self._connection, self._copy = connection, copy

    def __getattr__(self, name: str) -> Any:
        return getattr(self._connection, name)

    def __enter__(self) -> _CopiedSocket:
        self._connection.__enter__()
        return self

    def __exit__(self, *error: Any) -> None:
        self._connection.__exit__(*error)

    def sendall(self, data: bytes) -> None:
        self._copy["sent"] += data
        self._connection.sendall(data)
        self._copy["sentWhole"] = True

    def recv(self, size: int) -> bytes:
        piece = self._connection.recv(size)
        self._copy["received"] += piece
        self._copy["closedByTheOtherSide"] = not piece
        return piece


class _CountedSockets(SimpleNamespace):
    """Stands in for the socket module inside the adapter: the same connect, counted, and a copy of what passes."""

    def __init__(self) -> None:
        super().__init__(tried=[], established=0, copies=[])

    def create_connection(self, address: tuple[str, int], timeout: float) -> _CopiedSocket:
        self.tried.append(address)
        connection = socket.create_connection(address, timeout=timeout)
        self.established += 1
        self.copies.append({"sent": b"", "sentWhole": False, "received": b"", "closedByTheOtherSide": False})
        return _CopiedSocket(connection, self.copies[-1])


class NotingClient(OpaClient):
    """The shipped adapter; it only remembers its last outcome, so that a refusal is told from the policy's own deny."""

    last: OpaDecision | str | None = None
    note: Any = None

    def evaluate(self, input_document: dict[str, object], *, policy_digest: str) -> OpaDecision:
        self.last = None
        done = self.note() if self.note is not None else lambda outcome: None
        try:
            self.last = super().evaluate(input_document, policy_digest=policy_digest)
        except OpaDenied as exc:
            self.last = exc.reason_code
            done({"allowed": False, "refused": exc.reason_code})
            raise
        said = self.last
        done({"allowed": said.allowed, "reasonCode": said.reason_code, "obligations": list(said.obligations), "ttlSeconds": said.ttl_seconds})
        return said


@dataclass
class Session:
    """Asks through the shipped adapter and keeps the exact bytes of each question and answer.

    An entry of the record: what the adapter gave to its transport and got back (request, status and response, or the kind of
    the failure), what passed through the socket (wire), the adapter's outcome, and what `context` says of the moment."""

    timeout_seconds: float = 1.0
    endpoint: str = DEFAULT_ENDPOINT
    record: list[dict[str, object]] = field(default_factory=list)
    context: dict[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.sockets = _CountedSockets()
        self.client = NotingClient(self.endpoint, timeout_seconds=self.timeout_seconds)
        self.client.note = self._note
        direct = self.client._transport

        def recording(body: bytes, timeout: float) -> tuple[int, bytes]:
            entry: dict[str, object] = {"request": base64.b64encode(body).decode("ascii"), "atSecond": clock(), **self.context}
            self.record.append(entry)
            copies = len(self.sockets.copies)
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
                entry["wire"] = [
                    {name: base64.b64encode(value).decode("ascii") if isinstance(value, bytes) else value for name, value in copy.items()}
                    for copy in self.sockets.copies[copies:]
                ]
            entry.update(status=status, response=base64.b64encode(answer).decode("ascii"))
            return status, answer

        self.client._transport = recording

    def _note(self) -> Any:
        before, began = len(self.record), clock()

        def done(outcome: dict[str, object]) -> None:
            if len(self.record) == before:  # the adapter could not even write the question
                self.record.append({"failure": "NOT_SENT", "atSecond": began, **self.context})
            self.record[-1].update(outcome=outcome, seconds=clock() - began)

        return done

    def ask(self, question: Mapping[str, object], policy_digest: str) -> dict[str, object]:
        with contextlib.suppress(OpaDenied):
            self.client.evaluate(dict(question), policy_digest=policy_digest)
        return dict(self.record[-1]["outcome"])  # type: ignore[call-overload]

    def ready(self, organization_id: str, policy_digest: str) -> bool:
        return self.client.ready(organization_id=organization_id, policy_digest=policy_digest)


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
    if base64.b64decode(str(entry.get("request", ""))) != question:
        raise RunRefused("the question differs from the recorded one")
    if "failure" in entry:
        failure = str(entry["failure"])
        raise OpaDenied(failure) if failure.startswith("OPA_") else OSError(failure)
    return int(str(entry["status"])), base64.b64decode(str(entry["response"]))


class new_folder:
    """The one folder of the case that is played now, for nobody else. An older one is never taken over."""

    def __init__(self) -> None:
        try:
            FOLDER.mkdir(0o700)
        except FileExistsError:
            raise RunRefused(f"{FOLDER} exists already; another run has it, or one that was cut off left it") from None
        self.name = str(FOLDER)

    def cleanup(self) -> None:
        shutil.rmtree(self.name)

    def __enter__(self) -> str:
        return self.name

    def __exit__(self, *_: object) -> None:
        self.cleanup()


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


def digests(found: vectors.VectorSet, engine: str | None, started_by: Path | None = None) -> dict[str, Any]:
    return {
        "set": found.seal, "adapter": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in ADAPTER},
        "engine": engine, "code": code_digest(started_by),
    }


def require_approved(line: Mapping[str, Any], approved: Mapping[str, Any]) -> dict[str, str]:
    """The approved line is this one and names a commit and its tree, which nothing here can look up. Gives back those two."""
    names = {name: approved.get(name) for name in ("commit", "tree")}
    differ = sorted(name for name in set(line) | set(approved) - set(names) if name not in line or name not in approved or line[name] != approved[name])
    differ += [name for name, value in names.items() if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value)]
    if differ:
        raise RunRefused("differs from what was approved: " + ", ".join(differ))
    return {name: str(value) for name, value in names.items()}


def show_digests(root: Path, seal: str, program: Path | None, started_by: Path | None) -> int:
    engine = require_known_engine(program)[0] if program is not None else None
    print(json.dumps(digests(vectors.load_set(root, seal, chart_start_line("<bundle>")), engine, started_by)))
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
        self._write(f"{entry['id']} {entry['verdict']}{vectors.remarks(entry)}{f', counts only if {control} passed' if control else ''}\n".encode("utf-8"))

    def end(self) -> None:
        self._file.seek(0)
        self._write(self.ENDED)

    def close(self) -> None:
        self._file.close()


class TextsApart:
    """Writes the record and the probes so that no text in them, whoever wrote it, keeps the file from coming home as it is."""

    NAME = "texts-apart.json"

    def __init__(self, path: Path) -> None:
        self._path = path
        self._texts: dict[str, str] = {}

    def _digest(self, text: object) -> str | None:
        """None for a text that may stay. Any other is kept apart under its digest."""
        if not isinstance(text, str) or not HELD_BACK.search(json.dumps(text)):
            return None
        digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        self._texts[digest] = text
        return digest

    def _kept(self, value: Any) -> Any:
        if isinstance(value, Mapping):
            return {f"textApart {digest}" if (digest := self._digest(name)) else name: self._kept(item) for name, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._kept(item) for item in value]
        return {"textApart": digest} if (digest := self._digest(value)) else value

    def write(self, out: Path, document: Mapping[str, Any]) -> None:
        """The texts first, with those of an earlier document, so that no digest stands without its text. Their file is whole
        at every moment."""
        body = json.dumps(self._kept(document), indent=1, sort_keys=True) + "\n"
        new = self._path.with_name(f"{self._path.name}.new")
        new.write_text(json.dumps(self._texts, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        new.replace(self._path)
        out.write_text(body, encoding="utf-8")


def run(root: Path, seal: str, program: Path, out: Path, approved: Path | None = None, started_by: Path | None = None) -> int:
    from tests.engine import author_probes
    from tests.engine.case_run import run_set

    require_isolated()
    digest, wanted, use = require_known_engine(program)
    here = f"{platform.system().lower()}/{ {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine(), platform.machine()) }"
    if here != wanted:
        raise RunRefused(f"this engine file is for {wanted}, not for {here}")
    running, probes, texts = (out.with_name(name) for name in (RunningVerdicts.NAME, "author-probes.json", TextsApart.NAME))
    if any(path.exists() for path in (out, running, probes, texts)):
        raise RunRefused("a record exists already")
    if FOLDER.is_symlink() or FOLDER.exists():
        raise RunRefused(f"{FOLDER} exists already")
    found = vectors.load_set(root, seal, chart_start_line("<bundle>"))
    before = digests(found, digest, started_by)
    source = {"commit": None, "tree": None} if approved is None else require_approved(before, json.loads(approved.read_text(encoding="ascii")))
    print(json.dumps(before), flush=True)
    lines, apart = RunningVerdicts(running, len(found.cases)), TextsApart(texts)
    try:
        results = run_set(found, [str(program.resolve())], lines.add)
        apart.write(out, record_of(found, {**before, **source}, wanted, use, results))
        lines.end()
    finally:
        lines.close()
    print(json.dumps(verdicts(results), indent=1), flush=True)
    apart.write(probes, author_probes.play_all([str(program.resolve())], digest))
    return end_code(results)


def end_code(results: Sequence[Mapping[str, Any]]) -> int:
    if any(entry["verdict"] != "PASSED" for entry in results):
        return 1
    return 4 if any(entry["finerFailed"] for entry in results) else 0


def record_of(found: vectors.VectorSet, before: Mapping[str, Any], wanted: str, use: str, results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    seconds = clock()
    return {
        "engine": {"sha256": before["engine"], "platform": wanted, "use": use}, "vectors": vectors.summary(found),
        "adapter": before["adapter"], "code": before["code"], "commit": before["commit"], "tree": before["tree"], "software": software(),
        "time": {"secondZero": (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(), "writtenAtSecond": seconds},
        "readings": READINGS, "startLine": chart_start_line("<bundle>"), "cases": results,
    }


def verdicts(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The counts, and what has to be read by eye: every remark, and every exchange that ended with a word instead of an answer."""
    names = {word: [entry["id"] for entry in results if entry["verdict"] == word] for word in ("PASSED", "FAILED", "VOID")}
    words = {entry["id"]: sorted({item["failure"] for item in entry.get("exchanges", ()) if "failure" in item}) for entry in results}
    return {
        "passed": len(names["PASSED"]), "failed": names["FAILED"], "void": names["VOID"],
        "finerFailed": [entry["id"] for entry in results if entry["finerFailed"]],
        "remarks": [f"{entry['id']} {entry['verdict']}{vectors.remarks(entry)}" for entry in results if vectors.remarks(entry)],
        "failureWords": {name: found for name, found in words.items() if found},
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
            command.add_argument("--approved", type=Path, help="the approved digest line, with commit and tree")
        if name == "digests":
            command.add_argument("--engine", type=Path)
        if name != "check":
            command.add_argument("--started-by", type=Path, help="the program that starts the run; its digest joins the one over the code")
    options = parser.parse_args(arguments)
    try:
        if options.command == "check":
            return check(options.set, options.seal)
        if options.command == "digests":
            return show_digests(options.set, options.seal, options.engine, options.started_by)
        return run(options.set, options.seal, options.engine, options.out, options.approved, options.started_by)
    except (RunRefused, vectors.SetRefused) as exc:
        print(f"run refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    from tests.engine.run_opa_engine import main as imported_main  # one copy of the module, shared with case_run

    raise SystemExit(imported_main())
