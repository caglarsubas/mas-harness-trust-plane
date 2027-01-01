"""The working path's questions, asked at policy-decision in front of the real policy engine. One start, a few seconds.

    sandbox-exec -f tests/engine/loopback-only.sb PYTHON -I -B tests/access/run_real_engine.py ENGINE

ENGINE is the pinned program for this machine. It is not part of the packet's tests: the offline checker has no engine.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from tests.access import material  # noqa: E402
from tests.access.working_path import ORGANIZATION, QUESTION, READERS, RIGHTS, ROWS, Program, SignIn, list_questions, questions, with_caller  # noqa: E402
from tests.engine.run_opa_engine import Engine, chart_start_line  # noqa: E402


def main() -> int:
    given = Path(sys.argv[1])
    print("engine", hashlib.sha256(given.read_bytes()).hexdigest())
    wrong = 0
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name).resolve()
        program = folder / "engine"
        shutil.copyfile(given, program)
        program.chmod(0o500)
        sign_in = SignIn()
        settings = material.write(folder / "files", organization=ORGANIZATION, issuers=[sign_in.entry()], rights=RIGHTS, readers=READERS)
        settings = with_caller(settings, folder)
        engine = Engine([str(program)], folder)
        table: list[tuple[str, object, object]] = []
        with Program(settings) as service:
            table.append(("ready before the engine is there", service.get("/health/ready")[0], 503))
            engine.start_with(chart_start_line(settings["ENGINE_BUNDLE"]))
            try:
                table.append(("ready with the engine", service.get("/health/ready")[0], 200))
                for what, token, question, wanted in questions(sign_in):
                    status, reply = service.ask(token, question)
                    table.append((what, (status, reply["allowed"], reply["reasonCode"]), wanted))
                for what, person, rows, wanted_rows in list_questions(sign_in):
                    status, reply = service.ask_list(person, rows)
                    table.append((f"list, {what}", [status, *([row["allowed"], row["reasonCode"]] for row in reply.get("rows", []))], [200, *map(list, wanted_rows)]))
                reader = list_questions(sign_in)[0][1]
                for number in (1, 33, 129):
                    rows = [ROWS[0], *({**ROWS[3], "id": f"document-{at}"} for at in range(number - 1))]
                    before = time.monotonic()
                    status, reply = service.ask_list(reader, rows)
                    took = time.monotonic() - before
                    table.append((f"list of {number} rows, {took * 1000:.0f} ms", [status, sum(row["allowed"] for row in reply.get("rows", []))], [200, number]))
            finally:
                engine.stop()
            status, reply = service.ask(sign_in.token("person.one"), QUESTION)
            table.append(("the person with the right, engine gone", (status, reply["allowed"], reply["reasonCode"]), (200, False, "OPA_UNAVAILABLE")))
            table.append(("end code after SIGTERM", service.stop()[0], 0))
    for what, came, wanted in table:
        wrong += came != wanted
        print("ok   " if came == wanted else "WRONG", what, json.dumps(came), "" if came == wanted else f"wanted {json.dumps(wanted)}")
    print(f"{len(table)} lines, {wrong} wrong")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
