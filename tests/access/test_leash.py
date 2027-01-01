"""The trial program's promise that nothing stays behind when it is killed."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

LEASH = Path(__file__).with_name("leash.py")
WORKER = "import os, signal, sys, time\n{more}\nopen(sys.argv[1], 'w').write(str(os.getpid()))\ntime.sleep(60)\n"
ASKER = "import os, subprocess, sys\nraise SystemExit(subprocess.call([sys.executable, '-B', sys.argv[1], str(os.getpid()), '5', sys.executable, '-B', *sys.argv[2:]]))\n"


def lives(number: int) -> bool:
    try:
        os.kill(number, 0)
        return True
    except ProcessLookupError:
        return False


class LeashTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def worker(self, more: str = "") -> tuple[Path, Path]:
        program, number = self.folder / "worker.py", self.folder / "number"
        program.write_text(WORKER.format(more=more), encoding="utf-8")
        return program, number

    def begun(self, number: Path) -> int:
        limit = time.monotonic() + 10
        while time.monotonic() < limit:
            if number.exists() and (text := number.read_text(encoding="utf-8")):
                self.addCleanup(lambda: lives(int(text)) and os.kill(int(text), signal.SIGKILL))
                return int(text)
            time.sleep(0.02)
        raise AssertionError("the worker did not start")

    def gone(self, number: int) -> bool:
        limit = time.monotonic() + 5
        while lives(number) and time.monotonic() < limit:
            time.sleep(0.05)
        return not lives(number)

    def test_the_program_ends_when_the_one_that_asked_for_it_is_killed(self):
        program, number = self.worker()
        asker = self.folder / "asker.py"
        asker.write_text(ASKER, encoding="utf-8")
        process = subprocess.Popen([sys.executable, "-B", str(asker), str(LEASH), str(program), str(number)])
        worker = self.begun(number)
        process.kill()
        process.wait(10)
        self.assertTrue(self.gone(worker))

    def test_a_stop_is_passed_on_and_the_end_code_is_the_programs_own(self):
        program, number = self.worker("signal.signal(signal.SIGTERM, lambda *_: sys.exit(7))")
        process = subprocess.Popen([sys.executable, "-B", str(LEASH), str(os.getpid()), "5", sys.executable, "-B", str(program), str(number)])
        worker = self.begun(number)
        process.terminate()
        self.assertEqual(process.wait(10), 7)
        self.assertFalse(lives(worker))

    def test_a_program_that_does_not_listen_is_killed(self):
        program, number = self.worker("signal.signal(signal.SIGTERM, signal.SIG_IGN)")
        process = subprocess.Popen([sys.executable, "-B", str(LEASH), str(os.getpid()), "0.5", sys.executable, "-B", str(program), str(number)])
        self.addCleanup(process.kill)
        worker = self.begun(number)
        process.terminate()
        self.assertEqual(process.wait(10), 128 + signal.SIGKILL)
        self.assertFalse(lives(worker))

    def test_nothing_starts_for_somebody_else(self):
        program, number = self.worker()
        self.assertEqual(subprocess.call([sys.executable, "-B", str(LEASH), "1", "5", sys.executable, "-B", str(program), str(number)]), 1)
        self.assertFalse(number.exists())

if __name__ == "__main__":
    unittest.main()
