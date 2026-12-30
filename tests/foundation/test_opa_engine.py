from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from planeon_trust.common.cache import DecisionCache
from planeon_trust.common.decision import DecisionService
from planeon_trust.common.identity import IdentityVerifier
from planeon_trust.common.opa import OpaClient, validate_endpoint
from planeon_trust.common.policy import PolicyManager
from planeon_trust.common.storage import AtomicMemoryStore

from tests.foundation.engine_double import ALLOW, DENY, ScriptedEngine, provenance
from tests.foundation.support import FIXTURES, NOW, REQUEST, document, registry, tokens


KEYSET = FIXTURES / "policy-keyset.json"
V1 = document(FIXTURES / "v1" / "policy-artifact.json")["payload"]["policyDigest"]
V2 = document(FIXTURES / "v2" / "policy-artifact.json")["payload"]["policyDigest"]
PROXIES = {name: "http://192.0.2.1:3128" for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY")}


def core(*, timeout_seconds: float = 1.0):
    cache = DecisionCache()
    policies = PolicyManager(cache.clear)
    policies.activate(FIXTURES / "v1" / "policy-artifact.json", KEYSET, now=NOW)
    service = DecisionService(
        identity=IdentityVerifier(registry()),
        policies=policies,
        opa=OpaClient(timeout_seconds=timeout_seconds),
        cache=cache,
        store=AtomicMemoryStore(),
    )
    return service, policies, cache


def decide(service):
    return service.decide(tokens()["RS256"], REQUEST, now=NOW)


def is_ready(service):
    return service.ready(organization_id="acme.one", now=NOW)


class EngineTransportTests(unittest.TestCase):
    """F1: the question goes to the loopback engine and nowhere else."""

    def test_proxy_variables_never_move_the_request(self):
        engine = ScriptedEngine({"result": ALLOW, "provenance": provenance(V1)})
        service, _, _ = core()
        # urllib keeps the opener of its first call, proxies included; a fresh one shows a return to urllib
        with mock.patch.dict(os.environ, PROXIES), mock.patch("urllib.request._opener", None), engine.installed():
            os.environ.pop("no_proxy", None)
            os.environ.pop("NO_PROXY", None)
            decide(service)
            is_ready(service)
        self.assertTrue(engine.addresses)
        self.assertEqual(set(engine.addresses), {("127.0.0.1", 8181)})

    def test_only_status_200_counts_and_a_redirect_is_not_followed(self):
        for status in ("201 Created", "204 No Content", "301 Moved Permanently", "302 Found", "307 Temporary Redirect", "308 Permanent Redirect"):
            engine = ScriptedEngine(b"{}", status=status, headers=("Location: http://192.0.2.9:8181/v1/data/planeon/authz/decision",))
            service, _, _ = core()
            with self.subTest(status=status), engine.installed():
                outcome = decide(service)
                self.assertFalse(outcome["allowed"])
                self.assertEqual(outcome["reasonCode"], "OPA_NON_SUCCESS")
                self.assertEqual(engine.addresses, [("127.0.0.1", 8181)])

    def test_one_deadline_covers_an_answer_that_drips(self):
        engine = ScriptedEngine({"result": ALLOW, "provenance": provenance(V1)}, piece=1)
        clock = {"now": 100.0}

        def step():
            clock["now"] += 0.2

        engine.on_receive = step
        service, _, _ = core(timeout_seconds=1.0)
        with mock.patch("time.monotonic", lambda: clock["now"]), engine.installed():
            outcome = decide(service)
        self.assertFalse(outcome["allowed"])
        self.assertEqual(outcome["reasonCode"], "OPA_UNAVAILABLE")
        self.assertLessEqual(clock["now"], 101.3)
        self.assertEqual(engine.connect_timeouts, [1.0])

    def test_reading_stops_at_the_size_limit(self):
        engine = ScriptedEngine(b"x" * 1_000_000)
        reads = []
        engine.on_receive = lambda: reads.append(1)
        service, _, _ = core()
        with engine.installed():
            outcome = decide(service)
        self.assertEqual((outcome["allowed"], outcome["reasonCode"]), (False, "OPA_RESPONSE_INVALID"))
        self.assertLessEqual(len(reads), 2)

    def test_broken_answers_are_an_outage(self):
        head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        for name, raw in {
            "nothing": b"",
            "no HTTP": b"hello\r\n\r\n",
            "cut short": head + b"Content-Length: 500\r\n\r\n{}",
            "broken chunk": head + b"Transfer-Encoding: chunked\r\n\r\nzz\r\n",
        }.items():
            engine = ScriptedEngine()
            engine.raw = raw
            service, _, _ = core()
            with self.subTest(name=name), engine.installed():
                outcome = decide(service)
                self.assertEqual((outcome["allowed"], outcome["reasonCode"]), (False, "OPA_UNAVAILABLE"))

    def test_failure_is_tried_once(self):
        calls = []

        def refuse(address, *_args, **_kwargs):
            calls.append(address)
            raise ConnectionRefusedError()

        service, _, _ = core()
        with mock.patch("socket.create_connection", refuse):
            outcome = decide(service)
        self.assertEqual(outcome["reasonCode"], "OPA_UNAVAILABLE")
        self.assertEqual(len(calls), 1)

    def test_only_the_engines_own_address_is_an_endpoint(self):
        path = "/v1/data/planeon/authz/decision"
        self.assertTrue(validate_endpoint("http://127.0.0.1:8181" + path))
        for place in (
            "localhost:8181", "opa:8181", "192.0.2.1:8181", "0.0.0.0:8181", "127.0.0.2:8181", "127.255.255.254:8181", "[::1]:8181",
            "[::1%eth0]:8181", "[::ffff:127.0.0.1]:8181", "127.0.0.1:8282", "127.0.0.1", "127.0.0.1:08181", "user\x40127.0.0.1:8181",
        ):
            with self.subTest(place=place), self.assertRaises(ValueError):
                validate_endpoint(f"http://{place}{path}")
        for value in ("HTTP://127.0.0.1:8181" + path, f"http://127.0.0.1:8181{path}?", f"http://127.0.0.1:8181{path}#", f" http://127.0.0.1:8181{path}", None, 1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_endpoint(value)


class EngineBindingTests(unittest.TestCase):
    """F2: an answer counts only if the engine names the active policy."""

    def refused(self, body, *, reason=None):
        engine = ScriptedEngine(body)
        service, _, cache = core()
        with engine.installed():
            outcome = decide(service)
        self.assertFalse(outcome["allowed"], body)
        self.assertFalse(cache.snapshot())
        if reason is not None:
            self.assertEqual(outcome["reasonCode"], reason)

    def test_answer_that_names_the_active_policy_is_taken(self):
        engine = ScriptedEngine({"result": ALLOW, "provenance": provenance(V1)})
        service, _, _ = core()
        with engine.installed():
            outcome = decide(service)
        self.assertTrue(outcome["allowed"], outcome["reasonCode"])
        self.assertEqual(outcome["policyDigest"], V1)
        self.assertIn(b"provenance=true", engine.requests[0].split(b"\r\n", 1)[0])

    def test_answer_that_names_no_policy_is_refused(self):
        self.refused({"result": ALLOW})

    def test_answer_from_another_policy_is_refused(self):
        self.refused({"result": ALLOW, "provenance": provenance(V2)}, reason="OPA_POLICY_MISMATCH")

    def test_unclear_provenance_is_refused(self):
        legacy = {**provenance(V1), "revision": V2}
        for name, value in {
            "none": provenance(),
            "two": provenance(V1, V2),
            "twice the same": provenance(V1, V1),
            "no bundles": {"version": "1.23.3"},
            "empty revision": provenance(""),
            "other single revision": legacy,
            "revision is no text": {"bundles": {"bundle-0": {"revision": 1}}},
            "extra bundle field": {"bundles": {"bundle-0": {"revision": V1, "more": True}}},
        }.items():
            with self.subTest(name=name):
                self.refused({"result": ALLOW, "provenance": value}, reason="OPA_POLICY_MISMATCH")

    def test_other_envelope_fields_and_undefined_results_are_refused(self):
        good = provenance(V1)
        for body in ({"provenance": good}, {"result": ALLOW, "provenance": good, "decision_id": "x"}, {"result": ALLOW, "provenance": good, "warning": {}}, {}):
            with self.subTest(body=sorted(body)):
                self.refused(body)

    def test_engine_left_on_the_old_policy_denies_after_a_change(self):
        engine = ScriptedEngine({"result": ALLOW, "provenance": provenance(V1)})
        service, policies, _ = core()
        with engine.installed():
            self.assertTrue(decide(service)["allowed"])
            policies.activate(FIXTURES / "v2" / "policy-artifact.json", KEYSET, now=NOW)
            stale = decide(service)
            self.assertEqual((stale["allowed"], stale["reasonCode"]), (False, "OPA_POLICY_MISMATCH"))
            self.assertFalse(is_ready(service))
            engine.body = {"result": ALLOW, "provenance": provenance(V2)}
            self.assertTrue(decide(service)["allowed"])
            engine.body = {"result": DENY, "provenance": provenance(V2)}
            self.assertTrue(is_ready(service))


class PolicyChangeTests(unittest.TestCase):
    """The active policy may change while the engine works on a question."""

    def ask_while(self, change):
        engine = ScriptedEngine({"result": ALLOW, "provenance": provenance(V1)})
        service, policies, cache = core()

        def once():
            engine.on_receive = lambda: None
            change(policies)

        engine.on_receive = once
        with engine.installed():
            return decide(service), cache, service

    @staticmethod
    def replace(policies):
        policies.activate(FIXTURES / "v2" / "policy-artifact.json", KEYSET, now=NOW)

    def test_allow_of_a_policy_revoked_meanwhile_is_refused_and_not_kept(self):
        outcome, cache, service = self.ask_while(lambda policies: policies.revoke("acme.one", V1))
        self.assertEqual((outcome["allowed"], outcome["reasonCode"], outcome["policyDigest"]), (False, "OPA_POLICY_MISMATCH", V1))
        self.assertFalse(cache.snapshot())
        self.assertEqual([item["allowed"] for item in service.store.snapshot().decisions], [False])

    def test_allow_of_a_policy_replaced_meanwhile_is_refused_and_not_kept(self):
        outcome, cache, _ = self.ask_while(self.replace)
        self.assertEqual((outcome["allowed"], outcome["reasonCode"]), (False, "OPA_POLICY_MISMATCH"))
        self.assertFalse(cache.snapshot())

    def test_allow_counts_if_the_same_policy_is_active_again(self):
        def there_and_back(policies):
            self.replace(policies)
            policies.rollback("acme.one", now=NOW)

        outcome, cache, _ = self.ask_while(there_and_back)
        self.assertTrue(outcome["allowed"], outcome["reasonCode"])
        self.assertEqual([key.policy_digest for key, _ in cache.snapshot()], [V1])


class EngineReadinessTests(unittest.TestCase):
    """F5: ready means that the engine answers with our policy, not that it is up."""

    def ready_with(self, body, **engine_options):
        engine = ScriptedEngine(body, **engine_options)
        service, _, _ = core()
        with engine.installed():
            return is_ready(service), engine

    def test_ready_when_the_active_policy_denies_the_probe(self):
        ready, engine = self.ready_with({"result": DENY, "provenance": provenance(V1)})
        self.assertTrue(ready)
        self.assertEqual(len(engine.requests), 1)
        head, body = engine.requests[0].split(b"\r\n\r\n", 1)
        self.assertTrue(head.startswith(b"POST /v1/data/planeon/authz/decision?provenance=true HTTP/1.1\r\n"))
        sent = json.loads(body)["input"]
        self.assertEqual((sent["organizationId"], sent["policyDigest"], sent["mutation"]), ("acme.one", V1, False))

    def test_a_policy_revoked_or_replaced_during_the_check_is_not_ready(self):
        for name, change in {
            "revoked": lambda policies: policies.revoke("acme.one", V1),
            "replaced": lambda policies: policies.activate(FIXTURES / "v2" / "policy-artifact.json", KEYSET, now=NOW),
        }.items():
            engine = ScriptedEngine({"result": DENY, "provenance": provenance(V1)})
            service, policies, _ = core()

            def once():
                engine.on_receive = lambda: None
                change(policies)

            engine.on_receive = once
            with self.subTest(name=name), engine.installed():
                self.assertFalse(is_ready(service))
                self.assertEqual(len(engine.requests), 1)

    def test_engine_that_is_up_without_our_policy_is_not_ready(self):
        for name, body in {
            "empty engine": {},
            "undefined decision": {"provenance": provenance(V1)},
            "no revision": {"result": DENY},
            "other policy": {"result": DENY, "provenance": provenance(V2)},
            "malformed deny": {"result": {**DENY, "ttlSeconds": 5.0}, "provenance": provenance(V1)},
        }.items():
            with self.subTest(name=name):
                self.assertFalse(self.ready_with(body)[0])

    def test_policy_that_allows_the_probe_is_not_ready(self):
        self.assertFalse(self.ready_with({"result": ALLOW, "provenance": provenance(V1)})[0])


if __name__ == "__main__":
    unittest.main()
