"""policy:decideList: one decision about one person for many rows. The engine is scripted; run_real_engine.py has the real one."""

from __future__ import annotations

import asyncio
import hashlib
import json
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from planeon_trust.common.asgi import PolicyAsgiApp
from planeon_trust.common.access_token import AccessTokenVerifier, load_registry_file
from planeon_trust.common.cache import DecisionCache
from planeon_trust.common.decide_list import DecideListService, KnownCaller, short_person_id
from planeon_trust.common.decision import DecisionService
from planeon_trust.common.opa import OpaClient
from planeon_trust.common.policy import PolicyManager
from planeon_trust.common.storage import AtomicMemoryStore

from tests.access import material
from tests.access.working_path import CALLER, CALLER_KEY, ORGANIZATION, RIGHTS, SignIn

ROUTE = "/trust/v1/policy:decideList"
SEARCH = {"kind": "knowledge.search"}
STAFF = {"classification": "INTERNAL", "residency": ["eu"], "connectorKind": "FILE", "readerGroups": ["staff"]}
BOARD = {**STAFF, "classification": "RESTRICTED", "readerGroups": ["board"]}
CLASS = {"kind": "knowledge.source-class", "attributes": STAFF}
SECRET = {"kind": "knowledge.source-class", "attributes": BOARD}
DOCUMENT = {"kind": "knowledge.document", "id": "handbook", "attributes": STAFF}
ACTION = "knowledge.retrieval.search"


def sha(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


class DecideListTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.sign_in = SignIn()
        self.settings = material.write(Path(folder.name), organization=ORGANIZATION, issuers=[self.sign_in.entry()], rights=RIGHTS, readers={"person.one": ["staff"]})
        self.now = datetime.now(timezone.utc)
        self.policies = PolicyManager()
        self.policy = self.policies.activate(
            Path(self.settings["policyArtifactFile"]), Path(self.settings["policyKeysetFile"]), now=self.now.replace(microsecond=0)
        )
        self.person = short_person_id(ORGANIZATION, self.sign_in.issuer, "person.one")
        self.asked: list[dict[str, object]] = []
        self.limits: list[float] = []
        self.answer = self.staff_may
        self.revision = self.policy.policy_digest
        self.store = AtomicMemoryStore()
        self.steady = 100.0
        self.service = DecideListService(
            policies=self.policies, store=self.store, organization_id=ORGANIZATION, caller=KnownCaller(CALLER, CALLER_KEY),
            engine=self.engine, clock=lambda: self.now, steady=lambda: self.steady,
        )
        core = DecisionService(
            identity=AccessTokenVerifier(load_registry_file(self.settings["oidcRegistryFile"]), service="policy-decision"), policies=self.policies,
            opa=OpaClient(transport=self.transport), cache=DecisionCache(), store=self.store,
        )
        self.app = PolicyAsgiApp(core, readiness_organization_id=ORGANIZATION, decide_list=self.service)

    def engine(self, seconds: float) -> OpaClient:
        self.limits.append(seconds)
        return OpaClient(timeout_seconds=seconds, transport=self.transport)

    def transport(self, body: bytes, _timeout: float) -> tuple[int, bytes]:
        asked = json.loads(body)["input"]
        self.asked.append(asked)
        result = self.answer(asked)
        return 200, json.dumps({"result": result, "provenance": {"bundles": {"b": {"revision": self.revision}}}}).encode()

    def staff_may(self, asked) -> dict[str, object]:
        yes = asked["subjectId"] == self.person and (asked["resource"]["kind"] == "knowledge.search" or "staff" in asked["attributes"]["readerGroups"])
        return {"allowed": yes, "reasonCode": "ALLOW" if yes else "DEFAULT_DENY", "obligations": [], "ttlSeconds": 30 if yes else 0}

    def call(self, rows=None, *, raw: bytes | None = None, action: str = ACTION, headers=None, arrived: float | None = None):
        body = raw if raw is not None else json.dumps({"action": action, "rows": [SEARCH, CLASS] if rows is None else rows}).encode()
        given = self.headers() if headers is None else headers
        events, sent = [{"type": "http.request", "body": body, "more_body": False}], []

        async def receive():
            return events.pop(0)

        async def send(event):
            sent.append(event)

        scope = {"type": "http", "method": "POST", "path": ROUTE, "headers": given, "planeon.arrived": self.steady if arrived is None else arrived}
        asyncio.run(self.app(scope, receive, send))
        return sent[0]["status"], json.loads(sent[1]["body"])

    def headers(self, *more: tuple[bytes, bytes], key: str = CALLER_KEY, person: str | None = None) -> list[tuple[bytes, bytes]]:
        return [
            (b"content-type", b"application/json"), (b"planeon-workload-token", key.encode()), (b"planeon-asked-by", (person or self.person).encode()), *more,
        ]

    def test_one_reply_for_all_rows_in_their_order(self):
        rows = [CLASS, SEARCH, SECRET, DOCUMENT]
        body = json.dumps({"action": ACTION, "rows": rows}).encode()
        status, reply = self.call(raw=body)
        self.assertEqual(status, 200)
        self.assertEqual(set(reply), {"decisionId", "organizationId", "personId", "statedBy", "policyDigest", "requestDigest", "evaluatedAt", "expiresAt", "rows"})
        self.assertEqual((reply["organizationId"], reply["personId"], reply["statedBy"]), (ORGANIZATION, self.person, CALLER))
        self.assertEqual((reply["policyDigest"], reply["requestDigest"]), (self.policy.policy_digest, sha(body)))
        self.assertEqual([(row["allowed"], row["reasonCode"]) for row in reply["rows"]], [(True, "ALLOW"), (True, "ALLOW"), (False, "DEFAULT_DENY"), (True, "ALLOW")])
        self.assertEqual([row["questionDigest"] for row in reply["rows"]], [sha(json.dumps(row, sort_keys=True, separators=(",", ":")).encode()) for row in rows])
        life = datetime.fromisoformat(reply["expiresAt"]) - datetime.fromisoformat(reply["evaluatedAt"])
        self.assertTrue(timedelta(seconds=29) < life <= timedelta(seconds=30))

    def test_what_the_engine_is_asked(self):
        self.call([SEARCH, CLASS, DOCUMENT])
        search, group, document = self.asked
        for asked in self.asked:
            self.assertEqual((asked["organizationId"], asked["subjectId"], asked["action"], asked["mutation"]), (ORGANIZATION, self.person, ACTION, False))
        self.assertEqual((search["resource"], search["attributes"]), ({"kind": "knowledge.search", "id": sha(b"{}")}, {}))
        self.assertEqual(group["resource"], {"kind": "knowledge.source-class", "id": sha(json.dumps(STAFF, sort_keys=True, separators=(",", ":")).encode())})
        self.assertEqual((document["resource"], document["attributes"]), ({"kind": "knowledge.document", "id": "handbook"}, STAFF))

    def test_who_may_not_search_gets_nothing(self):
        self.answer = lambda asked: {**self.staff_may(asked), **({"allowed": False, "reasonCode": "DEFAULT_DENY", "ttlSeconds": 0} if asked["resource"]["kind"] == "knowledge.search" else {})}
        status, reply = self.call([CLASS, SEARCH, DOCUMENT])
        self.assertEqual((status, [(row["allowed"], row["reasonCode"]) for row in reply["rows"]]), (200, [(False, "SEARCH_NOT_ALLOWED"), (False, "DEFAULT_DENY"), (False, "SEARCH_NOT_ALLOWED")]))
        self.assertEqual(len(self.asked), 3)
        self.assertIs(self.store.snapshot().decisions[0]["allowed"], False)

    def test_another_person_gets_a_no(self):
        _, reply = self.call(headers=self.headers(person=short_person_id(ORGANIZATION, self.sign_in.issuer, "person.two")))
        self.assertEqual([row["allowed"] for row in reply["rows"]], [False, False])

    def test_one_refusal_for_every_caller_that_is_not_known(self):
        good = self.headers()
        cases = {
            "no key": [good[0], good[2]], "another key": self.headers(key="another-" + "x" * 40), "the key without its end": self.headers(key=CALLER_KEY[:-1]),
            "the key and more": self.headers(key=CALLER_KEY + "x"), "the key with another beginning": self.headers(key="C" + CALLER_KEY[1:]), "the key twice": [*good, good[1]],
            "no person": good[:2], "the person twice": [*good, good[2]], "a sub as person": self.headers(person="person.one"),
            "a program as person": self.headers(person="workload." + "a" * 64), "a person's token beside it": self.headers((b"authorization", b"Bearer x")),
        }
        for name, headers in cases.items():
            with self.subTest(name):
                self.assertEqual(self.call(headers=headers), (401, {"error": "UNAUTHENTICATED"}))
                self.assertEqual(self.app.maximum_body(ROUTE, headers), 65536)
        self.assertEqual(self.asked, [])
        self.assertEqual(self.app.maximum_body(ROUTE, good), 1048576)
        self.assertEqual(self.app.maximum_body("/trust/v1/policy:decide", good), 65536)

    def test_without_a_caller_the_route_is_not_there(self):
        self.app = PolicyAsgiApp(self.app.service, readiness_organization_id=ORGANIZATION)
        self.assertEqual(self.call()[0], 404)

    def test_rows_that_break_the_form_refuse_the_whole_call(self):
        def without(name):
            return {key: value for key, value in STAFF.items() if key != name}

        def group(**changed):
            return {"kind": "knowledge.source-class", "attributes": {**STAFF, **changed}}

        broken = {
            "no row": [], "130 rows": [SEARCH, *({**DOCUMENT, "id": f"d{number}"} for number in range(129))], "no search": [CLASS], "search twice": [SEARCH, SEARCH],
            "search with an id": [{**SEARCH, "id": "x"}], "search with attributes": [{**SEARCH, "attributes": {}}], "a row twice": [SEARCH, CLASS, CLASS],
            "a class with an id": [SEARCH, {**CLASS, "id": "x"}], "a document without one": [SEARCH, {"kind": "knowledge.document", "attributes": STAFF}],
            "an empty id": [SEARCH, {**DOCUMENT, "id": ""}], "an unknown kind": [SEARCH, {"kind": "knowledge.other", "attributes": STAFF}], "no object": [SEARCH, "x"],
            "an attribute more": [SEARCH, group(owner="x")], "a class word": [SEARCH, group(classification="SECRET")], "a connector": [SEARCH, group(connectorKind="MAIL")],
            "no group": [SEARCH, group(readerGroups=[])], "17 groups": [SEARCH, group(readerGroups=[f"g{number:02}" for number in range(17)])],
            "a group twice": [SEARCH, group(readerGroups=["a", "a"])], "groups in the wrong order": [SEARCH, group(readerGroups=["a", "B"])],
            "groups as a text": [SEARCH, group(readerGroups="staff")], "a letter outside": [SEARCH, group(readerGroups=["stäff"])], "no region": [SEARCH, group(residency=[])],
            **{f"without {name}": [SEARCH, {"kind": kind, **extra, "attributes": without(name)}] for name in STAFF for kind, extra in (("knowledge.source-class", {}), ("knowledge.document", {"id": "d"}))},
        }
        for name, rows in broken.items():
            with self.subTest(name):
                self.assertEqual(self.call(rows)[0], 400)
        for name, raw in {"no JSON": b"{", "a member more": json.dumps({"action": ACTION, "rows": [SEARCH], "x": 1}).encode(), "a list": b"[]"}.items():
            with self.subTest(name):
                self.assertEqual(self.call(raw=raw)[0], 400)
        self.assertEqual(self.call(action="knowledge.delete")[0], 400)
        self.assertEqual((self.asked, self.store.snapshot().decisions), ([], ()))
        self.assertEqual(self.call([SEARCH, *({**DOCUMENT, "id": f"d{number}"} for number in range(128))])[0], 200)

    def test_one_missing_answer_refuses_the_whole_call(self):
        self.answer = lambda asked: self.staff_may(asked) if len(self.asked) < 3 else {}
        self.assertEqual(self.call([SEARCH, CLASS, DOCUMENT]), (503, {"error": "DEPENDENCY_UNAVAILABLE"}))
        self.assertEqual(self.store.snapshot().decisions, ())

    def test_a_policy_that_changes_meanwhile_refuses_the_whole_call(self):
        def answer(asked):
            if len(self.asked) == 2:
                self.policies.revoke(ORGANIZATION, self.policy.policy_digest)
            return self.staff_may(asked)

        self.answer = answer
        self.assertEqual(self.call([SEARCH, CLASS])[0], 503)
        self.assertEqual(self.call([SEARCH, CLASS])[0], 503)

    def test_a_policy_replaced_after_the_last_row_refuses_the_whole_call(self):
        real, calls = self.policies.active, []

        def active(organization_id, *, now):
            calls.append(now)
            policy = real(organization_id, now=now)
            return policy if len(calls) == 1 else replace(policy, policy_digest="sha256:" + "0" * 64)

        with mock.patch.object(self.policies, "active", active):
            self.assertEqual(self.call()[0], 503)
        self.assertEqual((len(calls), self.store.snapshot().decisions), (2, ()))

    def test_a_question_is_never_judged_before_it_arrived(self):
        self.now = self.now.replace(microsecond=900_100)
        self.assertRegex(self.call()[1]["evaluatedAt"], r"\.901Z$")

    def test_a_yes_with_a_condition_or_without_time_is_a_no(self):
        for changed, reason in (({"obligations": ["log"]}, "OBLIGATIONS_NOT_SUPPORTED"), ({"ttlSeconds": 0}, "NO_TIME_ALLOWED")):
            self.answer = lambda asked: {**self.staff_may(asked), **(changed if asked["resource"]["kind"] == "knowledge.source-class" else {})}
            with self.subTest(reason):
                _, reply = self.call()
                self.assertEqual([(row["allowed"], row["reasonCode"]) for row in reply["rows"]], [(True, "ALLOW"), (False, reason)])

    def test_the_shortest_yes_ends_the_reply_and_a_no_does_not(self):
        times = {"knowledge.search": 30, "knowledge.document": 4}
        self.answer = lambda asked: {**self.staff_may(asked), "ttlSeconds": times.get(asked["resource"]["kind"], 0)}
        _, reply = self.call([SEARCH, SECRET, DOCUMENT])
        life = datetime.fromisoformat(reply["expiresAt"]) - datetime.fromisoformat(reply["evaluatedAt"])
        self.assertTrue(timedelta(seconds=3.9) < life <= timedelta(seconds=4))

    def test_the_time_of_a_call(self):
        def slow(asked):
            self.steady += 1.5
            return self.staff_may(asked)

        self.answer = slow
        self.assertEqual(self.call([SEARCH, CLASS])[0], 200)
        kept = len(self.store.snapshot().decisions)
        self.assertEqual(self.limits, [1.0, 1.0])
        for name, arguments in {"its own 4 seconds": {"rows": [SEARCH, CLASS, DOCUMENT]}, "a longer one from the caller": {"rows": [SEARCH, CLASS, DOCUMENT], "headers": self.headers((b"planeon-time-left-ms", b"600000"))}, "the body took them": {},
                                "a shorter one from the caller": {"headers": self.headers((b"planeon-time-left-ms", b"1500"))}}.items():
            with self.subTest(name):
                if name == "the body took them":
                    arguments = {"arrived": self.steady - 3.96}
                self.assertEqual(self.call(**arguments)[0], 503)
        self.assertEqual(len(self.store.snapshot().decisions), kept)  # no record says yes for an answer that nobody got
        before = len(self.asked)
        for value in (b"0", b"600001", b"-1", b"+5", b"05", b"5.0", b"5 ms", b""):
            with self.subTest(value):
                self.assertEqual(self.call(headers=self.headers((b"planeon-time-left-ms", value)))[0], 400)
        self.assertEqual(self.call(headers=self.headers((b"planeon-time-left-ms", b"5000"), (b"planeon-time-left-ms", b"5000")))[0], 400)
        self.assertEqual(len(self.asked), before)

    def test_a_clock_that_goes_back_refuses_the_call(self):
        def back(asked):
            self.now -= timedelta(seconds=5)
            return self.staff_may(asked)

        self.answer = back
        self.assertEqual(self.call()[0], 503)

    def test_one_record_for_the_call_without_names_and_no_reply_without_it(self):
        self.call([SEARCH, SECRET, DOCUMENT])
        snapshot = self.store.snapshot()
        self.assertEqual((len(snapshot.decisions), len(snapshot.audits)), (1, 1))
        record = snapshot.decisions[0]
        self.assertEqual((record["allowed"], record["personId"], record["callerId"], record["action"]), (True, self.person, CALLER, ACTION))
        self.assertEqual(([record["reasons"][number] for number in record["rowReasons"]], len(record["questionDigests"])), (["ALLOW", "DEFAULT_DENY", "ALLOW"], 3))
        written = repr(snapshot)
        for name in ("handbook", "board", "staff", CALLER_KEY):
            self.assertNotIn(name, written)
        self.store.fail_next_commit = True
        self.assertEqual(self.call()[0], 503)

    def test_the_short_id_is_the_published_recipe(self):
        text = '["tenant.1","https://a.example","J\u00f6rg"]'
        self.assertEqual(short_person_id("tenant.1", "https://a.example", "J\u00f6rg"), "person." + hashlib.sha256(text.encode("utf-8")).hexdigest())


if __name__ == "__main__":
    unittest.main()
