from __future__ import annotations

import enum
import json
import shutil
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from planeon_harness.runtime.canonical import canonical_json as sdk_canonical_json

from planeon_trust.common.canonical import CanonicalError, canonical_json
from planeon_trust.common.policy import PolicyDenied, PolicyManager, verify_policy_artifact

from tests.foundation.support import FIXTURES, NOW, document


class PolicyTests(unittest.TestCase):
    def test_signed_activation_rotation_and_atomic_state(self):
        changes: list[str] = []
        manager = PolicyManager(lambda: changes.append("changed"))
        first = manager.activate(FIXTURES / "v1" / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)
        second = manager.activate(FIXTURES / "v2" / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)
        state = manager.state("acme.one")
        self.assertEqual(state.active, second)
        self.assertEqual(state.last_known_good, first)
        self.assertEqual(changes, ["changed", "changed"])

    def test_tampered_module_rejected_without_pointer_change(self):
        manager = PolicyManager()
        first = manager.activate(FIXTURES / "v1" / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "v2"
            shutil.copytree(FIXTURES / "v2", root)
            (root / "policy.rego").write_text("tampered\n", encoding="utf-8")
            with self.assertRaisesRegex(PolicyDenied, "MODULE_DIGEST_MISMATCH"):
                manager.activate(root / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)
        self.assertEqual(manager.state("acme.one").active, first)

    def test_key_state_purpose_and_signature_fail_closed(self):
        for field, value, reason in [("state", "REVOKED", "SIGNER_REVOKED"), ("state", "PENDING", "SIGNER_NOT_ACTIVE"), ("purposes", ["RUNTIME_ADMISSION"], "KEY_PURPOSE_MISMATCH")]:
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "keyset.json"
                keyset = document(FIXTURES / "policy-keyset.json")
                keyset["keys"][0][field] = value
                path.write_text(json.dumps(keyset), encoding="utf-8")
                with self.subTest(reason=reason), self.assertRaisesRegex(PolicyDenied, reason):
                    verify_policy_artifact(FIXTURES / "v1" / "policy-artifact.json", path, now=NOW)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "v1"
            shutil.copytree(FIXTURES / "v1", root)
            artifact = document(root / "policy-artifact.json")
            original = artifact["signature"]["value"]
            artifact["signature"]["value"] = ("A" if original[0] != "A" else "B") + original[1:]
            (root / "policy-artifact.json").write_text(json.dumps(artifact), encoding="utf-8")
            with self.assertRaisesRegex(PolicyDenied, "SIGNATURE_INVALID"):
                verify_policy_artifact(root / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)

    def test_version_predecessor_expiry_revocation_and_rollback(self):
        with self.assertRaisesRegex(PolicyDenied, "VERSION_INVALID"):
            PolicyManager().activate(FIXTURES / "v2" / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)
        manager = PolicyManager()
        first = manager.activate(FIXTURES / "v1" / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)
        second = manager.activate(FIXTURES / "v2" / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)
        manager.revoke("acme.one", second.policy_digest)
        with self.assertRaisesRegex(PolicyDenied, "POLICY_UNAVAILABLE"):
            manager.active("acme.one", now=NOW)
        self.assertEqual(manager.rollback("acme.one", now=NOW), first)
        manager.revoke("acme.one", first.policy_digest)
        with self.assertRaisesRegex(PolicyDenied, "LAST_KNOWN_GOOD_UNAVAILABLE"):
            manager.rollback("acme.one", now=NOW)
        with self.assertRaisesRegex(PolicyDenied, "POLICY_EXPIRED"):
            verify_policy_artifact(FIXTURES / "v1" / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW + timedelta(days=600))

    def test_revocation_takes_one_spelling_and_says_what_it_met(self):
        manager = PolicyManager()
        first = manager.activate(FIXTURES / "v1" / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)
        second = manager.activate(FIXTURES / "v2" / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)
        letters = second.policy_digest[7:]
        for value in ("sha256:" + letters.upper(), "SHA256:" + letters, letters, f"sha256:{letters[:62]} ", f"sha256:{letters}\n", f"sha256: {letters[1:]}", None):
            with self.subTest(value=value), self.assertRaises(CanonicalError):
                manager.revoke("acme.one", value)
        self.assertEqual(manager.active("acme.one", now=NOW), second)
        self.assertIs(manager.revoke("acme.one", "sha256:" + "0" * 64), False)
        self.assertIs(manager.revoke("acme.two", second.policy_digest), False)
        self.assertIs(manager.revoke("acme.one", first.policy_digest), True)
        self.assertIs(manager.revoke("acme.one", second.policy_digest), True)
        self.assertIs(manager.revoke("acme.one", second.policy_digest), False)

    def test_active_policy_expiry_clears_cache_hook(self):
        changes: list[str] = []
        manager = PolicyManager(lambda: changes.append("changed"))
        manager.activate(FIXTURES / "v1" / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)
        with self.assertRaisesRegex(PolicyDenied, "POLICY_EXPIRED"):
            manager.active("acme.one", now=NOW + timedelta(days=600))
        self.assertEqual(changes, ["changed", "changed"])

    def test_path_and_data_tampering_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "v1"
            shutil.copytree(FIXTURES / "v1", root)
            (root / "data.json").write_text('{"version":9}\n', encoding="utf-8")
            with self.assertRaisesRegex(PolicyDenied, "DATA_DIGEST_MISMATCH"):
                verify_policy_artifact(root / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)


class CanonicalFormTests(unittest.TestCase):
    def test_ascii_has_the_bytes_of_the_sdk(self):
        every = "".join(map(chr, range(128)))
        for value in (
            None, True, 0, -(2**53) + 1, 2**53 - 1, "", every, [], {}, {every: [every, {"b": 1, "a": [None, False]}]}, {sign: sign for sign in every}, (1, ["x"]), {"a": enum.IntEnum("N", "ONE").ONE},
        ):
            with self.subTest(value=str(value)[:40]):
                self.assertEqual(canonical_json(value), sdk_canonical_json(value))

    def test_what_the_sdk_refuses_for_another_reason_stays_refused(self):
        for value in (2**53, -(2**53), 1.0, float("nan"), float("inf"), b"x", bytearray(b"x"), {1: "a"}, {None: 1}, {"a": {"b": [1.5]}}, {1}, object(), {"\u00e9": 0.5}):
            with self.subTest(value=str(value)), self.assertRaises(CanonicalError):
                canonical_json(value)

    def test_every_other_character_has_its_escape_and_its_place_by_number(self):
        value = {"\u00e9": "\u0131", "z": "\U0001f600", "\U0001f600": 1, "\uff5e": 2, "~": "\u2028\x7f"}
        coded = b'{"z":"\\ud83d\\ude00","~":"\\u2028\x7f","\\u00e9":"\\u0131","\\uff5e":2,"\\ud83d\\ude00":1}'
        self.assertEqual(canonical_json(value), coded)
        self.assertEqual(json.loads(coded), value)
        self.assertNotEqual(canonical_json("\u00e9"), canonical_json("e\u0301"))

    def test_half_of_a_pair_is_refused(self):
        for value in ("\ud800", "a\udfff", "\ud83d \ude00", {"\ud800": 1}, {"a": ["\u00e9", {"b": "\udc00"}]}):
            with self.subTest(value=ascii(value)), self.assertRaises(CanonicalError):
                canonical_json(value)


if __name__ == "__main__":
    unittest.main()
