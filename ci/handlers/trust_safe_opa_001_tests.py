#!/usr/bin/env python3
"""Runs the packet's test files with src on the import path, which the packet runner does not set.

The tests need the four libraries of ci/toolchains/trust-002.lock.json. Where the Python that runs this file does not
have them, TRUST-002's locked folder is used, but only after TRUST-002's own prefetch step has held it against that lock
file: the wheels' digests, the installed versions and the SDK's guardrail files. Without the libraries the target fails;
it never leaves a test out.
"""

import importlib
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCKED = Path("/opt/planeon/toolchains/trust-002/.venv")
LIBRARIES = ("cryptography", "cffi", "pycparser", "planeon_harness")
MODULES = (
    "tests.foundation.test_opa_engine",
    "tests.foundation.test_opa_contract_rows",
    "tests.foundation.test_engine_vectors",
    "tests.foundation.test_engine_bundle",
    "tests.foundation.test_engine_record",
    "tests.foundation.test_identity",
    "tests.foundation.test_policy",
    "tests.foundation.test_decision",
    "tests.foundation.test_client_asgi",
    "tests.foundation.test_migration_helm",
    "tests.foundation.test_dispatch_porting",
)


def lacking() -> list[str]:
    names = []
    for name in LIBRARIES:
        try:
            importlib.import_module(name)
        except ImportError:
            names.append(name)
    return names


def go_on_with_the_locked_folder(names: list[str]) -> None:
    """Starts this file again with the locked folder's Python, or ends with one sentence."""
    failed = f"trust-safe-opa-engine: no test ran, for this Python lacks {', '.join(names)} and"
    if Path(sys.prefix) == LOCKED:
        raise SystemExit(f"{failed} it is the one of the locked folder {LOCKED}.")
    python = str(LOCKED / "bin" / "python3")
    try:
        step = subprocess.run(
            [python, "-I", "-B", "ci/handlers/trust_002_prefetch.py"], cwd=ROOT, capture_output=True, text=True, check=False
        )
    except OSError as exc:
        raise SystemExit(f"{failed} the locked folder {LOCKED} cannot be used: {exc.strerror}.") from None
    if step.returncode != 0:
        said = (step.stderr.strip() or "nothing").splitlines()[-1]
        raise SystemExit(f"{failed} TRUST-002's prefetch step refuses the locked folder {LOCKED}: {said}")
    print(step.stdout.strip(), flush=True)
    os.execv(python, [python, "-I", "-B", str(Path(__file__).resolve())])


if __name__ == "__main__":
    if names := lacking():
        go_on_with_the_locked_folder(names)
    sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
    unittest.main(module=None, argv=["trust-safe-opa-engine", *MODULES])
