"""What can be shown without any network: the same questions as in live/, over a pair of connected sockets, with a scripted engine."""

from __future__ import annotations

import hashlib
import io
import json
import socket
import tarfile
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from planeon_trust.common.listener import _Calls
from planeon_trust.common.opa import OpaClient
from planeon_trust.common.settings import StartRefused, check_settings
from planeon_trust.common.start import main, make_app

from tests.access import material
from tests.access.working_path import (
    BROKEN, CALLER, CALLER_KEY, ORGANIZATION, OTHER, QUESTION, READERS, RIGHTS, Program, SignIn, judged, list_questions, questions, with_caller,
    write_settings,
)

# The engine here is a stand-in that reads no Rego. So a change of the policy needs run_real_engine.py with "0 wrong" first, then this line.
JUDGED_BY_A_REAL_ENGINE = "c67d1ec5950838e2aef2af9c883ea86d2f92857dbecd631c1e174a6a12d9b802"



def request(path: str, body: bytes, headers: dict[str, str]) -> bytes:
    lines = "".join(f"{name}: {value}\r\n" for name, value in {"Content-Type": "application/json", "Content-Length": str(len(body)), **headers}.items())
    return f"POST {path} HTTP/1.1\r\n{lines}\r\n".encode() + body


class WithoutNetworkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name)
        cls.sign_in = SignIn()
        cls.settings = material.write(cls.folder / "good", organization=ORGANIZATION, issuers=[cls.sign_in.entry()], rights=RIGHTS, readers=READERS)
        with tarfile.open(cls.settings["ENGINE_BUNDLE"], mode="r:gz") as archive:
            cls.revision = json.load(archive.extractfile(".manifest"))["revision"]
            cls.data = json.load(archive.extractfile("data.json"))

    def setUp(self) -> None:
        given = {name: value for name, value in with_caller(self.settings, self.folder).items() if name != "ENGINE_BUNDLE"}
        self.app = make_app(check_settings(given, self.folder), now=datetime.now(timezone.utc).replace(microsecond=0))
        self.app.service.opa = OpaClient(transport=self.engine)
        self.app.decide_list._engine = lambda seconds: OpaClient(timeout_seconds=seconds, transport=self.engine)

    def engine(self, body: bytes, _seconds: float) -> tuple[int, bytes]:
        result = judged(json.loads(body)["input"], self.data["access"], self.data["readers"])
        return 200, json.dumps({"result": result, "provenance": {"bundles": {"b": {"revision": self.revision}}}}).encode()

    def send(self, data: bytes) -> tuple[int, dict[str, Any], bytes]:
        """The listener's own handler, given one end of a pair of sockets in place of a connection."""
        ours, theirs = socket.socketpair()
        with ours, theirs:
            ours.sendall(data)
            ours.shutdown(socket.SHUT_WR)
            _Calls(theirs, ("", 0), SimpleNamespace(app=self.app, request_seconds=5, tls=None))
            theirs.shutdown(socket.SHUT_WR)
            got = b"".join(iter(lambda: ours.recv(65536), b""))
        head, _, body = got.partition(b"\r\n\r\n")
        return int(head.split(b" ")[1]), json.loads(body), got

    def decide(self, token: str | None, question: object) -> tuple[int, dict[str, Any], bytes]:
        return self.send(request("/trust/v1/policy:decide", json.dumps(question).encode(), {"Authorization": f"Bearer {token}"} if token else {}))

    def test_yes_for_one_person_one_tenant_and_one_action_and_no_for_all_else(self):
        for name, token, question, wanted in questions(self.sign_in):
            with self.subTest(name):
                status, reply, _ = self.decide(token, question)
                self.assertEqual((status, reply["allowed"], reply["reasonCode"]), wanted)

    def test_many_rows_for_the_known_caller_alone(self):
        for name, person, rows, wanted in list_questions(self.sign_in):
            body = json.dumps({"action": "knowledge.retrieval.search", "rows": rows}).encode()
            with self.subTest(name):
                status, reply, _ = self.send(request("/trust/v1/policy:decideList", body, {"Planeon-Workload-Token": CALLER_KEY, "Planeon-Asked-By": person}))
                self.assertEqual((status, [(row["allowed"], row["reasonCode"]) for row in reply["rows"]]), (200, wanted))
                self.assertEqual(self.send(request("/trust/v1/policy:decideList", body, {"Planeon-Workload-Token": "x" * 40, "Planeon-Asked-By": person}))[0], 401)

    def test_broken_requests_get_a_plain_no(self):
        for name, data, wanted in BROKEN:
            with self.subTest(name):
                status, reply, got = self.send(data)
                self.assertEqual((status, reply["allowed"]), (int(wanted), False))
                self.assertNotIn(b"script", got)
                self.assertNotIn(b"Python", got)

    def test_a_request_that_ends_early_is_not_judged(self):
        whole = request("/trust/v1/policy:decide", json.dumps(QUESTION).encode(), {"Authorization": f"Bearer {self.sign_in.token('person.one')}"})
        self.assertIs(self.send(whole)[1]["allowed"], True)
        longer = whole.replace(b"Content-Length: ", b"Content-Length: 1")
        for name, data in {"a body cut short": longer, "a head cut short": b"GET /health/live HTTP/1.1\r\nHost: a\r\n"}.items():
            with self.subTest(name):
                self.assertEqual(self.send(data)[0], 400)

    def test_the_policy_is_the_one_that_a_real_engine_has_judged(self):
        self.assertEqual(hashlib.sha256(material.POLICY.read_bytes()).hexdigest(), JUDGED_BY_A_REAL_ENGINE)

    def test_the_callers_key_may_come_through_the_group_as_a_cluster_gives_it(self):
        given = {name: value for name, value in with_caller(self.settings, self.folder).items() if name != "ENGINE_BUNDLE"}
        self.addCleanup(Path(given["callerKeyFile"]).chmod, 0o600)
        for mode in (0o400, 0o440, 0o600, 0o640):
            Path(given["callerKeyFile"]).chmod(mode)
            with self.subTest(f"{mode:o}"):
                self.assertIsNotNone(make_app(check_settings(given, self.folder), now=datetime.now(timezone.utc).replace(microsecond=0)).decide_list)

    def test_a_port_that_is_taken_ends_with_a_number_of_its_own(self):
        given = {name: value for name, value in self.settings.items() if name != "ENGINE_BUNDLE"}
        folder = self.folder / "taken"
        folder.mkdir()
        write_settings(given, folder)
        with mock.patch("planeon_trust.common.start.serve", side_effect=OSError(48, "Address already in use")), mock.patch("sys.stderr", io.StringIO()) as said:
            self.assertEqual(main({"PLANEON_SETTINGS_DIR": str(folder)}), 65)
        self.assertEqual(said.getvalue(), "policy-decision cannot listen: Address already in use\n")

    def test_the_callers_key_has_32_to_512_visible_signs(self):
        for key, good in {"k" * 31: False, "k" * 32: True, "!,~" * 11: True, "k" * 512: True, "k" * 513: False, "k" * 31 + " ": False, "k" * 32 + "\n\n": False}.items():
            place = self.folder / "key-of-a-length"
            place.write_text(key, encoding="ascii")
            place.chmod(0o600)
            given = check_settings({**{name: value for name, value in self.settings.items() if name != "ENGINE_BUNDLE"}, "callerId": CALLER, "callerKeyFile": str(place)}, self.folder)
            with self.subTest(len(key)):
                if good:
                    self.assertIsNotNone(make_app(given, now=datetime.now(timezone.utc).replace(microsecond=0)).decide_list)
                else:
                    with self.assertRaisesRegex(StartRefused, "not usable"):
                        make_app(given, now=datetime.now(timezone.utc).replace(microsecond=0))

    def test_wrong_settings_end_the_start_with_one_sentence(self):
        two = material.write(self.folder / "two", organization=ORGANIZATION, issuers=[self.sign_in.entry(), SignIn(OTHER).entry()], rights=RIGHTS)
        foreign = material.write(self.folder / "foreign", organization=OTHER, issuers=[SignIn(OTHER).entry()], rights=RIGHTS)
        registry = json.loads(Path(self.settings["oidcRegistryFile"]).read_text(encoding="utf-8"))
        twice = self.folder / "twice.json"
        twice.write_text(json.dumps({**registry, "issuers": [*registry["issuers"], {**self.sign_in.entry(), "issuer": "https://other.example.invalid"}]}), encoding="utf-8")
        before = self.folder / "before.json"
        before.write_text(json.dumps({**registry, "schemaVersion": "harness.planeon.ai/oidc-tenant-registry/v1alpha1"}), encoding="utf-8")
        registry["issuers"][0]["jwks"]["keys"][0]["alg"] = []
        odd = self.folder / "odd.json"
        odd.write_text(json.dumps(registry), encoding="utf-8")
        shared = {mode: self.folder / f"shared-key-{mode:o}" for mode in (0o604, 0o644, 0o620, 0o610)}
        for mode, place in shared.items():
            place.write_text(CALLER_KEY, encoding="ascii")
            place.chmod(mode)
        broken = self.folder / "broken.json"
        broken.write_text('{"person": "secret-text"', encoding="utf-8")
        short = self.folder / "short-key"
        short.write_text("secret-text", encoding="utf-8")
        short.chmod(0o600)
        good = self.settings
        for name, settings, words in [
            ("a setting is missing", {key: value for key, value in good.items() if key != "policyKeysetFile"}, "policyKeysetFile"),
            ("a file is missing", {**good, "oidcRegistryFile": str(self.folder / "nowhere")}, "oidcRegistryFile"),
            ("a file is broken", {**good, "oidcRegistryFile": str(broken)}, "oidcRegistryFile"),
            ("another key set", {**good, "policyKeysetFile": foreign["policyKeysetFile"]}, "TENANT_MISMATCH"),
            ("two organizations", two, "one sign-in service"),
            ("one organization twice", {**good, "oidcRegistryFile": str(twice)}, "an organization stands twice"),
            ("a registry in the form of before", {**good, "oidcRegistryFile": str(before)}, "no usable registry of sign-in services"),
            ("a key whose algorithm is a list", {**good, "oidcRegistryFile": str(odd)}, "oidcRegistryFile"),
            ("the policy of another organization", {**good, "oidcRegistryFile": foreign["oidcRegistryFile"]}, "one organization"),
            ("a caller without a key", {**good, "callerId": "workload." + "c" * 64}, "together"),
            ("a key that is too short", {**good, "callerId": "workload." + "c" * 64, "callerKeyFile": str(short)}, "not usable"),
            *((f"a key with the mode {mode:o}", {**good, "callerId": CALLER, "callerKeyFile": str(place)}, "callerKeyFile must be closed to others") for mode, place in shared.items()),
            ("a port that is none", {**good, "callPort": "80a"}, "callPort"),
            ("another address without a certificate", {**good, "listenAddress": "0.0.0.0"}, "listenAddress needs tlsCertificateFile"),
        ]:
            with self.subTest(name):
                program = Program(settings, ports=(65000, 65001))  # it ends before it listens; to look for a free port needs a network
                process = program.process
                self.addCleanup(process.kill)
                out, err = process.communicate(timeout=15)
                self.assertEqual((process.returncode, out), (64, ""))
                *more, _ = err.splitlines()  # the check of the registry says in a line of its own what is wrong with it
                self.assertTrue(all(line.startswith("ERROR planeon_trust.common.access_token the registry of issuers is refused: ") for line in more) and len(more) < 2, err)
                self.assertIn(words, err)
                self.assertNotIn("secret-text", err)


if __name__ == "__main__":
    unittest.main()
