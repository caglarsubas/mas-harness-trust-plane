"""Starts one program and ends it when the process that asked for it is gone, even if that one was killed and could say nothing.

    python3 -B tests/access/leash.py PARENT SECONDS PROGRAM ARGUMENT...

PARENT is the number of the process that starts this one. SIGTERM and SIGINT are passed on, and a program that has not ended
SECONDS later is killed. The end code is the program's own. If this process itself is killed, its program stays.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys

LOOK_EVERY = 0.2


def main() -> int:
    parent, patience = int(sys.argv[1]), float(sys.argv[2])
    asked: list[int] = []
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda got, _frame: asked.append(got))
    if os.getppid() != parent:
        return 1
    program = subprocess.Popen(sys.argv[3:], stdin=subprocess.DEVNULL)
    while not asked and os.getppid() == parent:
        try:
            return program.wait(LOOK_EVERY)
        except subprocess.TimeoutExpired:
            continue
    program.terminate()
    try:
        return program.wait(patience)
    except subprocess.TimeoutExpired:
        program.kill()
        return program.wait()


if __name__ == "__main__":
    code = main()
    raise SystemExit(code if code >= 0 else 128 - code)
