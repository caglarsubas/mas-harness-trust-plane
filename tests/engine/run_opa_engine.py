"""Runs a pinned policy engine behind our own adapter and records what it answered.

Not part of any offline target: it starts a program and needs loopback. It refuses to start unless
the engine file has a digest listed here and the process can reach nothing but loopback:
  Linux:  unshare -rn sh -c 'ip link set lo up && exec python3 -B tests/engine/run_opa_engine.py ...'
  macOS:  sandbox-exec -f tests/engine/loopback-only.sb python3 -B tests/engine/run_opa_engine.py ...
The start line is read from the chart, so the engine runs here as it would run in the pod.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import http.client
import json
import os
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Sequence

from planeon_trust.common.canonical import digest_bytes, digest_json
from planeon_trust.common.engine_bundle import pack_engine_bundle
from planeon_trust.common.opa import OpaClient, OpaDenied, _loopback_transport
from planeon_trust.common.policy import ENTRYPOINT


ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy/helm/policy-decision/templates/deployment.yaml"
CHART_BUNDLE = "/var/run/planeon/engine/bundle.tar.gz"
ADDRESS = ("127.0.0.1", 8181)
ENGINES = {
    "eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c": ("linux/amd64", "PINNED_ENGINE"),
    "25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1": ("darwin/arm64", "DEVELOPMENT_ONLY"),
}


class RunRefused(RuntimeError):
    pass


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


def require_known_engine(program: Path) -> tuple[str, str, str]:
    digest = hashlib.sha256(program.read_bytes()).hexdigest()
    if digest not in ENGINES:
        raise RunRefused("the engine file is not a pinned one")
    return (digest, *ENGINES[digest])


def chart_start_line(bundle: Path) -> list[str]:
    lines = re.findall(r"^\s+args: (\[\"run\".*\])$", CHART.read_text(encoding="utf-8"), re.MULTILINE)
    if len(lines) != 1 or json.loads(lines[0]).count(CHART_BUNDLE) != 1:
        raise RunRefused("the chart does not hold exactly one engine start line")
    return [str(bundle) if part == CHART_BUNDLE else part for part in json.loads(lines[0])]


@dataclass(frozen=True)
class TestPolicy:
    """A policy as files. Its digest is made as for a signed artifact; it carries no signature."""

    data: bytes
    modules: tuple[tuple[str, bytes], ...]

    @property
    def digest(self) -> str:
        modules = [{"path": path, "sha256": digest_bytes(body)} for path, body in self.modules]
        return digest_json({"entrypoint": ENTRYPOINT, "modules": modules, "dataDigest": digest_bytes(self.data)})

    def bundle(self) -> bytes:
        return pack_engine_bundle(self.digest, self.data, list(self.modules))


class CallCounter:
    """A proxy on loopback that connects nobody and counts who asked. It names hosts, not contents."""

    def __init__(self) -> None:
        self.targets: list[str] = []
        self._server = socket.create_server(("127.0.0.1", 0))
        self.port = self._server.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self._server.accept()
            except OSError:
                return
            with connection:
                connection.settimeout(2)
                try:
                    first = connection.recv(4096).split(b"\r\n", 1)[0].split(b" ")
                    self.targets.append(first[1].decode("ascii", "replace")[:200] if len(first) > 1 else "unreadable")
                    connection.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    self.targets.append("unreadable")

    def environment(self) -> dict[str, str]:
        address = f"http://127.0.0.1:{self.port}"
        return {name: address for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")}

    def close(self) -> None:
        self._server.close()


class Engine:
    """One engine process with one bundle. Nothing of the caller's environment reaches it."""

    def __init__(self, program: Sequence[str], folder: Path) -> None:
        self.program = list(program)
        self.folder = folder
        self.process: subprocess.Popen[bytes] | None = None
        self.start_line: list[str] = []
        self.starts = 0

    def start(self, policy: TestPolicy, *, without: Sequence[str] = (), environment: Mapping[str, str] | None = None, wait: float = 20.0) -> None:
        if self.process is not None:
            raise RunRefused("the engine is already running")
        if _port_open():
            raise RunRefused("another program already listens on the engine's port")
        self.starts += 1
        bundle = self.folder / f"bundle-{self.starts}.tar.gz"
        bundle.write_bytes(policy.bundle())
        self.start_line = [part for part in chart_start_line(bundle) if part not in without]
        with open(self.folder / f"engine-{self.starts}.log", "wb") as log:
            self.process = subprocess.Popen(
                [*self.program, *self.start_line], cwd=self.folder, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                env={"HOME": str(self.folder), "PATH": "/usr/bin:/bin", **(environment or {})},
            )
        limit = time.monotonic() + wait
        while not _port_open():
            if self.process.poll() is not None or time.monotonic() > limit:
                self.stop()
                raise RunRefused(f"the engine did not start; see engine-{self.starts}.log")
            time.sleep(0.05)

    def pause(self) -> None:
        self._signal(signal.SIGSTOP)

    def resume(self) -> None:
        self._signal(signal.SIGCONT)

    def kill(self) -> None:
        self._signal(signal.SIGKILL)
        self._forget()

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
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


def _port_open() -> bool:
    try:
        with socket.create_connection(ADDRESS, timeout=0.2):
            return True
    except OSError:
        return False


@dataclass
class Session:
    """Asks through the shipped adapter and keeps the exact bytes of each question and answer."""

    timeout_seconds: float = 1.0
    record: list[dict[str, object]] = field(default_factory=list)

    def __post_init__(self) -> None:
        direct = _loopback_transport(OpaClient().endpoint)

        def recording(body: bytes, timeout: float) -> tuple[int, bytes]:
            entry: dict[str, object] = {"request": base64.b64encode(body).decode("ascii")}
            self.record.append(entry)
            try:
                status, answer = direct(body, timeout)
            except Exception as exc:
                entry["failure"] = type(exc).__name__
                raise
            entry.update(status=status, response=base64.b64encode(answer).decode("ascii"))
            return status, answer

        self.client = OpaClient(timeout_seconds=self.timeout_seconds, transport=recording)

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


def raw_request(method: str, path: str, body: bytes = b"") -> int:
    """For doors that must be closed: policy and data writes. Returns the status, 0 if nobody answers."""
    connection = http.client.HTTPConnection(*ADDRESS, timeout=2)
    try:
        connection.request(method, path, body=body, headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        response.read(65536)
        return response.status
    except (OSError, http.client.HTTPException):
        return 0
    finally:
        connection.close()


def replay(entry: Mapping[str, object], question: bytes) -> tuple[int, bytes]:
    """The offline half: gives back the recorded answer, but only to the recorded question."""
    if base64.b64decode(str(entry["request"])) != question:
        raise RunRefused("the question differs from the recorded one")
    if "failure" in entry:
        raise OSError(str(entry["failure"]))
    return int(str(entry["status"])), base64.b64decode(str(entry["response"]))


def new_folder() -> tempfile.TemporaryDirectory[str]:
    return tempfile.TemporaryDirectory(prefix="planeon-engine-")


if __name__ == "__main__":
    raise SystemExit("no vectors are bound yet: the sealed set comes from the conformance repository")
