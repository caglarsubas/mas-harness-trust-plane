from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from planeon_trust.common import access_token
from planeon_trust.common.cache import DecisionCache
from planeon_trust.common.decision import DecisionService
from planeon_trust.common.identity import load_registry
from planeon_trust.common.opa import READINESS_ACTION, OpaClient
from planeon_trust.common.policy import PolicyManager
from planeon_trust.common.storage import AtomicMemoryStore


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures" / "policy"
NOW = datetime(2026, 9, 1, 12, 5, 0, tzinfo=timezone.utc)
REQUEST = {"action": "source.read", "resource": {"kind": "dataset", "id": "dataset.orders"}, "attributes": {"purpose": "support"}, "mutation": False}


def document(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def registry():
    return load_registry(document(FIXTURES / "oidc-registry.json"))


def verifier() -> access_token.AccessTokenVerifier:
    """policy-decision's check of a person's token: the issuers of the same file, in the registry form that this check reads."""
    more = {"audiences": {"policy-decision": "planeon-trust"}, "clientIds": ["console"], "audiencesForPersonsOnly": True, "tokenType": "JWT"}
    issuers = [{**issuer, **more} for issuer in document(FIXTURES / "oidc-registry.json")["issuers"]]
    return access_token.AccessTokenVerifier(access_token.load_registry({"schemaVersion": access_token.REGISTRY_SCHEMA, "issuers": issuers}), service="policy-decision")


def tokens():
    return document(FIXTURES / "tokens.json")


V1_DIGEST = document(FIXTURES / "v1" / "policy-artifact.json")["payload"]["policyDigest"]


class FakeOpa:
    """An engine that holds policy v1 and says so; a readiness probe gets the policy's default deny."""

    def __init__(self, body: dict | bytes | None = None, status: int = 200, failure: Exception | None = None):
        self.body = body if body is not None else document(FIXTURES / "opa-results.json")["allow"]
        self.status = status
        self.failure = failure
        self.calls = 0
        self.inputs: list[bytes] = []

    def __call__(self, body: bytes, timeout: float):
        self.calls += 1
        self.inputs.append(body)
        if self.failure:
            raise self.failure
        if isinstance(self.body, bytes):
            return self.status, self.body
        probe = json.loads(body)["input"]["action"] == READINESS_ACTION
        answer = document(FIXTURES / "opa-results.json")["deny"] if probe else self.body
        named = {**answer, "provenance": {"version": "1.23.3", "bundles": {"bundle.tar.gz": {"revision": V1_DIGEST}}}}
        return self.status, json.dumps(named, sort_keys=True, separators=(",", ":")).encode()


def service(fake: FakeOpa | None = None, *, ready: bool = True):
    cache = DecisionCache()
    policies = PolicyManager(cache.clear)
    policies.activate(FIXTURES / "v1" / "policy-artifact.json", FIXTURES / "policy-keyset.json", now=NOW)
    transport = fake or FakeOpa(failure=None if ready else ConnectionRefusedError())
    store = AtomicMemoryStore()
    result = DecisionService(
        identity=verifier(),
        policies=policies,
        opa=OpaClient(transport=transport),
        cache=cache,
        store=store,
    )
    return result, policies, cache, store, transport
