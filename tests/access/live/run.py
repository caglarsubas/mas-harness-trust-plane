"""Runs the tests that need 127.0.0.1, with the locked folder's Python. Port 8181 must be free. The packet's check does not run them.

    /opt/planeon/toolchains/trust-002/.venv/bin/python3 -I -B tests/access/live/run.py
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

if __name__ == "__main__":
    sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
    unittest.main(module=None, argv=["live", "tests.access.live.test_start", "tests.access.live.test_listen", "tests.access.live.test_keys"])
