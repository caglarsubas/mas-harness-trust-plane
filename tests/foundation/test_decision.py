from __future__ import annotations

import io
import json
import tarfile
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

from planeon_trust.common.cache import CacheKey, DecisionCache
from planeon_trust.common.client import PolicyClient
from planeon_trust.common.decision import DecisionDenied, DecisionService
from planeon_trust.common.engine_bundle import build_engine_bundle
from planeon_trust.common.opa import OpaClient
from planeon_trust.common.policy import PolicyManager
from planeon_trust.common.storage import AtomicMemoryStore
from planeon_trust.common.time import render_timestamp

from tests.engine.trust_material import TrustMaterial, now
from tests.engine.vectors import Policy
from tests.foundation.engine_double import ALLOW, DENY, ScriptedEngine, provenance
from tests.foundation.support import FIXTURES, NOW, REQUEST, FakeOpa, document, service, tokens


class BrokenCache(DecisionCache):
    def get(self, key, *, now):
        raise RuntimeError("cache failed")


class DecisionTests(unittest.TestCase):
    def test_allow_is_tenant_derived_atomic_and_redacted(self):
        core, _, _, store, fake = service()
        result = core.decide(tokens()["RS256"], REQUEST, now=NOW)
        self.assertTrue(result["allowed"])
        self.assertEqual(result["organizationId"], "acme.one")
        self.assertEqual(result["reasonCode"], None)
        snapshot = store.snapshot()
        self.assertEqual((len(snapshot.decisions), len(snapshot.audits), len(snapshot.outbox)), (1, 1, 1))
        with self.assertRaises(TypeError):
            snapshot.decisions[0]["allowed"] = False
        self.assertIsInstance(snapshot.decisions[0]["obligationIds"], tuple)
        serialized = json.dumps([dict(item) for group in (snapshot.decisions, snapshot.audits, snapshot.outbox) for item in group])
        for secret_marker in (tokens()["RS256"], "attributes", "authorization", "businessPayload", "policySource"):
            self.assertNotIn(secret_marker, serialized)
        opa_input = json.loads(fake.inputs[0])["input"]
        self.assertEqual(opa_input["organizationId"], "acme.one")
        self.assertNotIn("token", opa_input)

    def test_caller_tenant_and_unknown_fields_are_denied(self):
        core, *_ = service()
        for request, reason in [({**REQUEST, "organizationId": "acme.two"}, "CALLER_TENANT_FORBIDDEN"), ({**REQUEST, "attributes": {"tenantId": "acme.two"}}, "CALLER_TENANT_FORBIDDEN"), ({**REQUEST, "extra": 1}, "REQUEST_MALFORMED")]:
            with self.subTest(reason=reason), self.assertRaisesRegex(DecisionDenied, reason):
                core.decide(tokens()["RS256"], request, now=NOW)

    def test_cache_is_allow_only_nonmutation_bounded_and_tenant_keyed(self):
        core, _, cache, store, fake = service()
        core.decide(tokens()["RS256"], REQUEST, now=NOW)
        core.decide(tokens()["RS256"], REQUEST, now=NOW + timedelta(seconds=1))
        self.assertEqual(fake.calls, 1)
        self.assertEqual(len(store.snapshot().decisions), 2)
        mutation = {**REQUEST, "mutation": True}
        core.decide(tokens()["RS256"], mutation, now=NOW)
        core.decide(tokens()["RS256"], mutation, now=NOW)
        self.assertEqual(fake.calls, 3)
        small = DecisionCache(maximum_entries=1, maximum_ttl_seconds=2)
        one = CacheKey("acme.one", "s1", "r1", "p1")
        two = CacheKey("acme.two", "s1", "r1", "p1")
        small.put(one, reason_code="ALLOW", obligations=(), now=NOW, ttl_seconds=2)
        small.put(two, reason_code="ALLOW", obligations=(), now=NOW, ttl_seconds=2)
        self.assertIsNone(small.get(one, now=NOW))
        self.assertIsNone(small.get(two, now=NOW + timedelta(seconds=2)))
        self.assertLessEqual(len(cache.snapshot()), 1024)

    def test_text_that_is_no_text_and_the_reserved_action_are_malformed(self):
        core, *_, fake = service()
        half = "\ud800"
        for name, change in {
            "action": {"action": half}, "resource kind": {"resource": {"kind": half, "id": "one"}}, "resource id": {"resource": {"kind": "dataset", "id": half}},
            "attribute name": {"attributes": {half: 1}}, "attribute value": {"attributes": {"a": [half]}}, "ready check": {"action": "planeon.readiness.probe"},
        }.items():
            with self.subTest(name=name), self.assertRaisesRegex(DecisionDenied, "REQUEST_MALFORMED"):
                core.decide(tokens()["RS256"], {**REQUEST, **change}, now=NOW)
        self.assertEqual(fake.calls, 0)

    def test_what_is_kept_for_whom_and_until_when(self):
        core, _, cache, _, fake = service()
        ask = lambda seconds=0, **change: core.decide(tokens()["RS256"], {**REQUEST, **change}, now=NOW + timedelta(seconds=seconds))
        ask(mutation=True)
        self.assertEqual(cache.snapshot(), ())
        first = ask()
        self.assertEqual([ask(second)["expiresAt"] for second in (1, 3)], [first["expiresAt"]] * 2)
        self.assertEqual(fake.calls, 2)
        for count, change in enumerate(({"attributes": {"purpose": "other"}}, {"attributes": {}}, {"action": "source.list"}, {"resource": {"kind": "dataset", "id": "other"}}), 3):
            with self.subTest(change=change):
                ask(**change)
                self.assertEqual(fake.calls, count)
        allow = document(FIXTURES / "opa-results.json")["allow"]
        core, _, cache, _, fake = service(FakeOpa(body={"result": {**allow["result"], "ttlSeconds": 0}}))
        self.assertTrue(core.decide(tokens()["RS256"], REQUEST, now=NOW)["allowed"])
        self.assertEqual(cache.snapshot(), ())

    def test_explicit_deny_and_opa_failures_never_allow(self):
        denial = document(FIXTURES / "opa-results.json")["deny"]
        cases = [
            (FakeOpa(body=denial), "ACTION_DENIED"),
            (FakeOpa(status=500), "OPA_NON_SUCCESS"),
            (FakeOpa(body=b"{"), "OPA_UNAVAILABLE"),
            (FakeOpa(body=b"x" * 65537), "OPA_RESPONSE_INVALID"),
            (FakeOpa(failure=TimeoutError()), "OPA_UNAVAILABLE"),
            (FakeOpa(body={"result": {"allowed": True}}), "OPA_UNAVAILABLE"),
        ]
        for fake, reason in cases:
            core, *_ = service(fake)
            with self.subTest(reason=reason):
                result = core.decide(tokens()["RS256"], REQUEST, now=NOW)
                self.assertFalse(result["allowed"])
                self.assertEqual(result["reasonCode"], reason)

    def test_cache_and_atomic_store_failures_fail_closed(self):
        core, policies, _, store, fake = service()
        core.cache = BrokenCache()
        denied = core.decide(tokens()["RS256"], REQUEST, now=NOW)
        self.assertFalse(denied["allowed"])
        self.assertEqual(denied["reasonCode"], "CACHE_FAILURE")
        store.fail_next_commit = True
        with self.assertRaisesRegex(DecisionDenied, "AUDIT_COMMIT_FAILED"):
            core.decide(tokens()["RS256"], {**REQUEST, "mutation": True}, now=NOW)
        snapshot = store.snapshot()
        self.assertEqual((len(snapshot.decisions), len(snapshot.audits), len(snapshot.outbox)), (1, 1, 1))

    def test_policy_rotation_clears_cache_and_revocation_denies(self):
        core, policies, cache, _, _ = service()
        core.decide(tokens()["RS256"], REQUEST, now=NOW)
        self.assertTrue(cache.snapshot())
        second = policies.activate(FIXTURES / "v2" / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)
        self.assertFalse(cache.snapshot())
        policies.revoke("acme.one", second.policy_digest)
        with self.assertRaisesRegex(DecisionDenied, "POLICY_UNAVAILABLE"):
            core.decide(tokens()["RS256"], REQUEST, now=NOW)


class World:
    """A service with tokens and policies made here: any user, organization and path. The engine is a script."""

    def __init__(self, test: unittest.TestCase, policy: Policy, *organizations: str) -> None:
        folder = tempfile.TemporaryDirectory()
        test.addCleanup(folder.cleanup)
        self.material, self.now, self.policy = TrustMaterial(Path(folder.name), list(organizations)), now(), policy
        self.signed = {name: self.material.signed(name, policy) for name in organizations}
        self.engine, cache = ScriptedEngine({"result": ALLOW, "provenance": provenance(policy.digest)}), DecisionCache()
        self.policies = PolicyManager(cache.clear)
        for artifact, keyset in self.signed.values():
            self.policies.activate(artifact, keyset, now=self.now)
        self.service = DecisionService(identity=self.material.verifier(), policies=self.policies, opa=OpaClient(), cache=cache, store=AtomicMemoryStore())
        installed = self.engine.installed()
        installed.start()
        test.addCleanup(installed.stop)

    def ask(self, *, organization: str = "acme.one", subject: str = "user-1", at=None, life: int = 300, **change):
        return self.service.decide(self.material.token(organization, subject, life), {**REQUEST, **change}, now=at or self.now)

    def questions(self) -> list[object]:
        return [json.loads(request.split(b"\r\n\r\n", 1)[1]) for request in self.engine.requests]


PLAIN = Policy((("policy.rego", b"package planeon.authz\n"),), b"{}")


class WholeQuestionTests(unittest.TestCase):
    def test_every_member_reaches_the_engine_as_it_was_asked(self):
        for mutation in (False, True):
            world = World(self, PLAIN, "acme.one")
            request = {"action": "source.list", "resource": {"kind": "dataset", "id": "dataset.7"}, "attributes": {"purpose": "support", "list": [1, None, True, {"a": -1}]}, "mutation": mutation}
            with self.subTest(mutation=mutation):
                self.assertTrue(world.ask(subject="user-7", **request)["allowed"])
                self.assertEqual(world.questions(), [{"input": {"organizationId": "acme.one", "subjectId": "user-7", "policyDigest": PLAIN.digest, **request}}])

    def test_a_kept_answer_belongs_to_one_user_of_one_organization(self):
        """Both organizations have the same policy files, so also the same digest."""
        world = World(self, PLAIN, "acme.one", "acme.two")
        people = [("acme.one", "user-1"), ("acme.one", "user-2"), ("acme.two", "user-1"), ("acme.two", "user-2")]
        for round_ in range(2):
            for count, (organization, subject) in enumerate(people, 1):
                with self.subTest(round=round_, organization=organization, subject=subject):
                    answer = world.ask(organization=organization, subject=subject)
                    self.assertEqual((answer["allowed"], answer["organizationId"], answer["subjectId"]), (True, organization, subject))
                    self.assertEqual(len(world.engine.requests), 4 if round_ else count)

    def test_an_answer_never_ends_after_its_policy(self):
        world = World(self, PLAIN, "acme.one")
        end = world.policies.active("acme.one", now=world.now).expires_at
        for result in (ALLOW, DENY):
            world.engine.body = {"result": result, "provenance": provenance(PLAIN.digest)}
            for left in (4, 3, 1):
                at = end - timedelta(seconds=left)
                with self.subTest(allowed=result["allowed"], left=left), mock.patch("time.time", return_value=at.timestamp()):
                    answer = world.ask(at=at, action="source.read" if result is ALLOW else "source.write")
                    self.assertEqual(answer["allowed"], result["allowed"])
                    self.assertEqual(answer["expiresAt"], render_timestamp(end if result is ALLOW else at + timedelta(seconds=1)))
        self.assertEqual(len(world.engine.requests), 4)
        with mock.patch("time.time", return_value=end.timestamp()), self.assertRaises(DecisionDenied):
            world.ask(at=end)

    def test_an_answer_never_ends_after_the_token_that_asks(self):
        world = World(self, PLAIN, "acme.one")
        with mock.patch("time.time", return_value=world.now.timestamp()):
            answers = [world.ask(), world.ask(life=2), world.ask(), world.ask(life=1, mutation=True)]
            self.assertEqual(len(world.engine.requests), 2)  # the second and the third are the kept answer
            world.engine.body = {"result": DENY, "provenance": provenance(PLAIN.digest)}
            answers.append(world.ask(life=1, action="source.write"))
        self.assertEqual([answer["allowed"] for answer in answers], [True] * 4 + [False])
        ends = [answer["expiresAt"] for answer in answers]
        self.assertEqual(ends[1:], [render_timestamp(world.now + timedelta(seconds=seconds)) for seconds in (2, ALLOW["ttlSeconds"], 1, 1)])
        self.assertEqual(ends[0], ends[2])
        self.assertGreater(ALLOW["ttlSeconds"], 2)
        self.assertEqual([record["expiresAt"] for record in world.service.store.snapshot().decisions], ends)

    def test_text_outside_ascii_works_in_every_place(self):
        policy = Policy((("lib/\u0131-\U0001f600.rego", b"package lib\n"), ("\u00e9.rego", "package planeon.authz\n# \u00e9\n".encode())), '{"\u00e9":"\u0131"}'.encode())
        world = World(self, policy, "acme.one")
        found, bundle = build_engine_bundle(*world.signed["acme.one"], now=world.now)
        self.assertEqual(found.policy_digest, policy.digest)
        with tarfile.open(fileobj=io.BytesIO(bundle), mode="r:gz") as archive:
            self.assertEqual(archive.getnames(), [".manifest", "data.json", *(path for path, _ in policy.modules)])
        request = {"action": "\u00e9.read", "resource": {"kind": "\u0131", "id": "\U0001f600"}, "attributes": {"\u00e9\U0001f600": ["\u0131", {"\uff5e": "\U0001f600"}]}, "mutation": False}
        subject = "\u00e9\u0131\U0001f600"
        duties = ["\u00e9", "\u0131", "\U0001f600"]
        world.engine.body = {"result": {**ALLOW, "obligations": duties}, "provenance": provenance(policy.digest)}
        for count in (1, 1):
            answer = world.ask(subject=subject, **request)
            self.assertEqual((answer["allowed"], answer["subjectId"], answer["obligations"]), (True, subject, duties))
            self.assertEqual(len(world.engine.requests), count)
        self.assertEqual(world.questions(), [{"input": {"organizationId": "acme.one", "subjectId": subject, "policyDigest": policy.digest, **request}}])
        for change in ({"subject": subject + "x"}, {"action": "e\u0301.read"}, {"resource": {"kind": "i", "id": "\U0001f600"}}, {"attributes": {}}):
            before = len(world.engine.requests)
            with self.subTest(change=ascii(change)):
                world.ask(**{"subject": subject, **request, **change})
                self.assertEqual(len(world.engine.requests), before + 1)
        client = PolicyClient(transport=lambda token, asked, _: (200, json.dumps(world.service.decide(token, asked, now=world.now)).encode()), organization_id="acme.one")
        self.assertTrue(client.authorize(world.material.token("acme.one", subject), request, now=world.now)["allowed"])
        world.engine.body = {"result": {**DENY, "reasonCode": "\u0131\U0001f600"}, "provenance": provenance(policy.digest)}
        answer = world.ask(subject=subject, **{**request, "mutation": True})
        self.assertEqual((answer["allowed"], answer["reasonCode"]), (False, "\u0131\U0001f600"))
        self.assertEqual(world.service.store.snapshot().decisions[-1]["reasonCode"], "\u0131\U0001f600")


if __name__ == "__main__":
    unittest.main()
