"""policy-decision and its engine as one program, for the working path on one machine. For trying out, never for an installation.

It takes the sign-in service's public keys, makes the trial files (material.py; the policy ends after six hours), starts the
engine without any network but this machine's own, and then policy-decision. SIGTERM stops both; if one ends, so does the other;
and if this program is killed, leash.py ends both.

    python3 -B tests/access/path_program.py SETTINGS.json FOLDER

FOLDER is new for each run. SETTINGS.json has exactly the members of NAMES, and both of TLS or none; jwks is a file or an
address on 127.0.0.1. Calls and health are on two ports of 127.0.0.1.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from types import FrameType

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from planeon_trust.common.json_io import load_json_bytes, load_regular_json, require_object  # noqa: E402

from tests.access import material  # noqa: E402
from tests.access.working_path import write_settings  # noqa: E402
from tests.engine.run_opa_engine import Engine, chart_start_line  # noqa: E402

# The service may need 5 seconds for a question that is still arriving and 4 for its answer. Its leash waits longer than that,
# and this program longer than the leash: a leash that is killed ends nothing. Engine.stop waits 10 seconds for the engine's.
REQUEST_SECONDS, SERVICE_LEASH, SERVICE_WAIT, ENGINE_LEASH = 5, 11, 14, 8
NAMES = {
    "callPort", "healthPort", "engine", "engineSha256", "jwks", "issuer", "audience", "algorithm", "organizationId", "tenantClaim", "tenantValue", "rights", "readers",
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


def main() -> int:
    given = load_regular_json(Path(sys.argv[1]))
    with_tls = isinstance(given, dict) and bool(TLS & set(given))
    given = require_object(given, fields=NAMES | TLS if with_tls else NAMES, label="settings")
    folder = Path(sys.argv[2]).resolve()
    stopped: list[int] = []

    def stop(number: int, _frame: FrameType | None) -> None:
        stopped.append(number)

    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, stop)
    entry = material.issuer_entry(
        issuer=given["issuer"], audience=given["audience"], organization=given["organizationId"], tenant_claim=given["tenantClaim"],
        tenant_value=given["tenantValue"], algorithm=given["algorithm"], jwks=public_keys(given["jwks"]),
    )
    settings = material.write(folder / "trust", organization=given["organizationId"], issuers=[entry], rights=given["rights"], readers=given["readers"])
    program = folder / "engine"
    shutil.copyfile(given["engine"], program)
    if hashlib.sha256(program.read_bytes()).hexdigest() != given["engineSha256"]:
        raise SystemExit("the engine is not the pinned file")
    program.chmod(0o500)
    leash = [sys.executable, "-B", "-P", "-s", str(ROOT / "tests" / "access" / "leash.py"), str(os.getpid())]
    engine = Engine([*leash, str(ENGINE_LEASH), "/usr/bin/sandbox-exec", "-f", str(ROOT / "tests" / "engine" / "loopback-only.sb"), str(program)], folder)
    engine.start_with(chart_start_line(settings["ENGINE_BUNDLE"]))
    own = folder / "policy-decision"
    own.mkdir()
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
