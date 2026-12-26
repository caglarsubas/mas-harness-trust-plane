from __future__ import annotations

import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SDK_COMMIT = "a083d0462012160a8ce5a4cc5b7b0fe077840200"


class PhaseZeroCorrectionContract(unittest.TestCase):
    def test_sdk_commit_is_consistent_and_real_sha_shaped(self) -> None:
        lock = json.loads(
            (ROOT / "services/policy-decision/contracts/upstream.lock.json").read_text(
                encoding="utf-8"
            )
        )
        handler = (ROOT / "ci/handlers/prefetch.py").read_text(encoding="utf-8")
        self.assertRegex(SDK_COMMIT, r"^[0-9a-f]{40}$")
        self.assertEqual(lock["sdk"]["commit"], SDK_COMMIT)
        self.assertEqual(handler.count(SDK_COMMIT), 1)
        self.assertNotIn("a083d04fb2c0f32a1ce8373a6251e703226380c8", handler)

    def test_no_hosted_workflow_is_present(self) -> None:
        workflows = ROOT / ".github" / "workflows"
        self.assertFalse(workflows.is_symlink())
        self.assertFalse(workflows.exists())


if __name__ == "__main__":
    unittest.main()
