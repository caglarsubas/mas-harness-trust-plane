#!/usr/bin/env python3
"""Runs the packet's test files with src on the import path, which the packet runner does not set."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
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

if __name__ == "__main__":
    sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
    unittest.main(module=None, argv=["trust-safe-opa-engine", *MODULES])
