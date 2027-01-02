"""Keys, tokens and signed policies that live for one run only. Nothing here is stored or used elsewhere."""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from planeon_trust.common.access_token import REGISTRY_SCHEMA, AccessTokenVerifier, load_registry
from planeon_trust.common.canonical import b64url_encode, canonical_json, digest_bytes
from planeon_trust.common.policy import ARTIFACT_SCHEMA, ENTRYPOINT, KEYSET_SCHEMA
from planeon_trust.common.time import render_timestamp

from tests.engine.vectors import Policy


def now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


class TrustMaterial:
    def __init__(self, folder: Path, organizations: list[str]) -> None:
        self.folder = folder
        self._key = Ed25519PrivateKey.generate()
        self._public = b64url_encode(self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        self._issuers = {name: f"https://issuer-{number}.example.invalid" for number, name in enumerate(organizations)}
        self._versions: dict[str, tuple[int, str]] = {}

    def verifier(self) -> AccessTokenVerifier:
        key = {"kty": "OKP", "kid": "run", "use": "sig", "alg": "EdDSA", "crv": "Ed25519", "x": self._public}
        return AccessTokenVerifier(load_registry({"schemaVersion": REGISTRY_SCHEMA, "issuers": [
            {
                "issuer": issuer, "audiences": {"policy-decision": "planeon-trust"}, "clientIds": ["console"], "audiencesForPersonsOnly": True, "tokenType": "JWT", "organizationId": name, "allowedAlgorithms": ["EdDSA"],
                "tenantClaim": "planeon_org", "tenantValue": f"tenant-{issuer[15:]}", "clockSkewSeconds": 30,
                "maximumTokenLifetimeSeconds": 600, "jwks": {"keys": [key]},
            } for name, issuer in self._issuers.items()
        ]}), service="policy-decision")

    def token(self, organization: str, subject: str, life: int = 300) -> str:
        issuer, at = self._issuers[organization], int(time.time())
        header = {"alg": "EdDSA", "kid": "run", "typ": "JWT"}
        claims = {
            "iss": issuer, "aud": "planeon-trust", "sub": subject, "iat": at, "nbf": at, "exp": at + life,
            "jti": uuid.uuid4().hex, "planeon_org": f"tenant-{issuer[15:]}",
        }
        message = ".".join(b64url_encode(json.dumps(part).encode()) for part in (header, claims))
        return f"{message}.{b64url_encode(self._key.sign(message.encode('ascii')))}"

    def signed(self, organization: str, policy: Policy) -> tuple[Path, Path]:
        """The policy as the next version for this organization: the artifact's path and the key set's."""
        version, before = self._versions.get(organization, (0, None))
        self._versions[organization] = (version + 1, policy.digest)
        root = self.folder / f"signed-{uuid.uuid4().hex}"
        for path, body in (*policy.modules, ("data.json", policy.data or b"")):
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_bytes(body)
        payload = {
            "organizationId": organization, "policyId": "vectors", "policyDigest": policy.digest, "bundleVersion": version + 1,
            "entrypoint": ENTRYPOINT, "modules": [{"path": path, "sha256": digest_bytes(body)} for path, body in policy.modules],
            "dataDigest": digest_bytes(policy.data or b""), "effectiveAt": render_timestamp(now() - timedelta(hours=1)),
            "expiresAt": render_timestamp(now() + timedelta(hours=6)), "supersedesPolicyDigest": before,
        }
        message = canonical_json(payload)
        signature = {
            "algorithm": "ED25519", "keyId": "run", "purpose": "POLICY_BUNDLE",
            "signedMessageDigest": digest_bytes(message), "value": b64url_encode(self._key.sign(message)),
        }
        key = {
            "keyId": "run", "algorithm": "ED25519", "state": "ACTIVE", "purposes": ["POLICY_BUNDLE"], "publicKey": self._public,
            "notBefore": render_timestamp(now() - timedelta(days=1)), "notAfter": render_timestamp(now() + timedelta(days=1)),
        }
        (root / "artifact.json").write_bytes(canonical_json({"schemaVersion": ARTIFACT_SCHEMA, "payload": payload, "signature": signature}))
        (root / "keyset.json").write_bytes(canonical_json({"schemaVersion": KEYSET_SCHEMA, "organizationId": organization, "keys": [key]}))
        return root / "artifact.json", root / "keyset.json"
