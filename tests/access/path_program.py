"""policy-decision and its engine as one program, for the working path on one machine. For trying out, never for an installation.

It takes the sign-in service's public keys, makes the trial files (material.py; the policy ends after six hours), starts the
engine without any network but this machine's own, and then policy-decision. SIGTERM stops both; if one ends, so does the other;
and if this program is killed, leash.py ends both.

    python3 -B tests/access/path_program.py SETTINGS.json FOLDER

FOLDER is there and new for each run. A second start in it, also after a kill, keeps the first one's files: the policy with its keys
and its end, and the registry with the sign-in service's keys, trust/oidc-registry.json. It takes no other SETTINGS.json than the
first, and it ends an engine of this folder that was left behind. It deletes nothing that an earlier start or anybody else put
there: a folder that has one of its names without a whole first start is refused, and what a kill leaves half made (making-*) stays.

SETTINGS.json has exactly the members of NAMES, and both of TLS or none; jwks is a file or an address on 127.0.0.1. Calls and
health are on two ports of 127.0.0.1.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from types import FrameType
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from planeon_trust.common.json_io import load_json_bytes, load_regular_json, require_object  # noqa: E402

from tests.access import material  # noqa: E402
from tests.access.working_path import write_settings  # noqa: E402
from tests.engine.run_opa_engine import ADDRESS, Engine, chart_start_line  # noqa: E402

# The service may need 5 seconds for a question that is still arriving and 4 for its answer. Its leash waits longer than that,
# and this program longer than the leash: a leash that is killed ends nothing. Engine.stop waits 10 seconds for the engine's.
REQUEST_SECONDS, SERVICE_LEASH, SERVICE_WAIT, ENGINE_LEASH = 5, 11, 14, 8
NAMES = {
    "callPort", "healthPort", "engine", "engineSha256", "jwks", "issuer", "audiences", "clientIds", "algorithm", "organizationId", "tenantClaim", "tenantValue", "rights", "readers",
    "callerId", "callerKeyFile",
}
TLS = {"tlsCertificateFile", "tlsKeyFile"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: object) -> None:
        return None


def public_keys(place: str) -> object:
    if not place.startswith("http"):
        return load_regular_json(Path(place))
    if not place.startswith("http://127.0.0.1:"):
        raise SystemExit("jwks must be a file or an address on 127.0.0.1")
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect()).open(place, timeout=5) as reply:
            return load_json_bytes(reply.read(65537))
    except OSError as exc:
        raise SystemExit("the sign-in service's public keys could not be read") from exc


def trial_files(folder: Path, given: dict[str, Any]) -> tuple[dict[str, str], bool]:
    """The files of the first start in this folder, or new ones; and whether they were there. They are made beside it and get the name trust when they are whole."""
    made = folder / "trust" / "made.json"
    if made.exists():
        kept = load_regular_json(made)
        if kept["given"] != given:
            raise SystemExit("SETTINGS.json is not the one of the first start in this folder")
        return kept["files"], True
    entry = material.issuer_entry(
        issuer=given["issuer"], audiences=given["audiences"], client_ids=given["clientIds"], organization=given["organizationId"], tenant_claim=given["tenantClaim"],
        tenant_value=given["tenantValue"], algorithm=given["algorithm"], jwks=public_keys(given["jwks"]),
    )
    making = Path(tempfile.mkdtemp(prefix="making-", dir=folder))
    files = material.write(making, organization=given["organizationId"], issuers=[entry], rights=given["rights"], readers=given["readers"])
    files = {name: str(made.parent / Path(file).relative_to(making)) for name, file in files.items()}
    (making / made.name).write_text(json.dumps({"given": given, "files": files}), encoding="utf-8")
    making.rename(made.parent)
    return files, False


def refuse_a_folder_of_others(folder: Path) -> None:
    if not (folder / "trust" / "made.json").is_file():
        for name in ("trust", "engine", "policy-decision", "engine-*.log"):
            if any(folder.glob(name)):
                raise SystemExit(f"FOLDER has {name} without a whole first start; nothing was changed, take a new folder")


def engine_copy(source: str, digest: str, program: Path) -> None:
    """The engine under a name of this folder's own; a copy that is there is used as it is or refused."""
    if program.exists():
        if hashlib.sha256(program.read_bytes()).hexdigest() != digest:
            raise SystemExit("FOLDER/engine is not the pinned file; nothing was changed, take a new folder")
        return
    content = Path(source).read_bytes()
    if hashlib.sha256(content).hexdigest() != digest:
        raise SystemExit("the engine is not the pinned file")
    number, making = tempfile.mkstemp(prefix="making-", dir=program.parent)
    with os.fdopen(number, "wb") as copy:
        copy.write(content)
        os.fchmod(number, 0o500)
    os.rename(making, program)


def left_engines(program: Path) -> list[int]:
    """Processes whose command line begins with the engine's copy in this folder. No other program has that path."""
    listed = subprocess.run(["/bin/ps", "-axww", "-o", "pid=", "-o", "command="], check=True, capture_output=True, encoding="utf-8", errors="replace").stdout
    rows = [line.split(None, 1) for line in listed.splitlines()]
    return [int(row[0]) for row in rows if len(row) == 2 and row[1].startswith(f"{program} ")]


def answers(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            return True
    except OSError:
        return False


def wait_for_the_last_start(program: Path, ports: list[int]) -> None:
    """After a kill the leashes need some seconds. An engine whose leash was killed too is ended here; of other programs nothing is touched."""
    began = time.monotonic()
    while (left := left_engines(program)) or any(map(answers, ports)):
        waited = time.monotonic() - began
        if waited > SERVICE_WAIT:
            raise SystemExit(f"still in use after {SERVICE_WAIT} seconds: {[port for port in ports if answers(port)]}")
        for number in left:
            with contextlib.suppress(ProcessLookupError):
                os.kill(number, signal.SIGKILL if waited > ENGINE_LEASH else signal.SIGTERM)
        time.sleep(0.2)


def main() -> int:
    given = load_regular_json(Path(sys.argv[1]))
    with_tls = isinstance(given, dict) and bool(TLS & set(given))
    given = require_object(given, fields=NAMES | TLS if with_tls else NAMES, label="settings")
    folder = Path(sys.argv[2]).resolve()
    refuse_a_folder_of_others(folder)
    held = open(folder / "in-use", "a")  # until this process ends, however it ends
    try:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("another start is running in this folder") from None
    stopped: list[int] = []

    def stop(number: int, _frame: FrameType | None) -> None:
        stopped.append(number)

    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, stop)
    settings, again = trial_files(folder, given)
    program = folder / "engine"
    if again:
        wait_for_the_last_start(program, [ADDRESS[1], given["callPort"], given["healthPort"]])
    engine_copy(given["engine"], given["engineSha256"], program)
    leash = [sys.executable, "-B", "-P", "-s", str(ROOT / "tests" / "access" / "leash.py"), str(os.getpid())]
    engine = Engine([*leash, str(ENGINE_LEASH), "/usr/bin/sandbox-exec", "-f", str(ROOT / "tests" / "engine" / "loopback-only.sb"), str(program)], folder)
    engine.starts = len(list(folder.glob("engine-*.log")))  # the log of an earlier start stays
    engine.start_with(chart_start_line(settings["ENGINE_BUNDLE"]))
    own = folder / "policy-decision"
    own.mkdir(exist_ok=True)
    taken = ("callPort", "healthPort", "callerId", "callerKeyFile", *(sorted(TLS) if with_tls else ()))
    write_settings({**settings, **{name: given[name] for name in taken}, "requestSeconds": REQUEST_SECONDS}, own)
    service: subprocess.Popen[bytes] | None = None
    try:
        service = subprocess.Popen(
            [*leash, str(SERVICE_LEASH), sys.executable, "-B", "-P", "-s", str(ROOT / "services" / "policy-decision" / "app.py")], stdin=subprocess.DEVNULL, cwd="/",
            env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT / "src"), "PLANEON_SETTINGS_DIR": str(own)},
        )
        while not stopped and service.poll() is None and engine.alive:
            time.sleep(0.1)
        if not stopped:
            print("policy-decision" if engine.alive else "the engine", "ended by itself", file=sys.stderr)
        return 0 if stopped else 1
    finally:
        if service is not None and service.poll() is None:
            service.terminate()
            try:
                service.wait(SERVICE_WAIT)
            except subprocess.TimeoutExpired:
                service.kill()
        engine.stop()


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
