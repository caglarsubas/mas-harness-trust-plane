"""Makes the files that policy-decision and its engine start with, for trying things out on one machine.

The policy is signed with a key that lives in this process alone, and it ends after six hours. Not for an installation.

    python3 -I -B tests/access/material.py --out FOLDER --organization ID --issuer URL --audience SERVICE=NAME ... --client-id NAME ...
        --tenant-claim NAME --tenant-value VALUE --algorithm EdDSA --jwks FILE --rights FILE --readers FILE

--audience names each of our services that the sign-in service makes tokens for, --client-id each client with which a person can sign in.
--jwks is the sign-in service's public key set. --rights is {"<sub>": [{"action": ..., "kind": ..., "id": ...}]}, with "mutation": true in a right to change something.
--readers is {"<sub>": ["<group>", ...]}: who may search, and the groups whose sources that person may read.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from planeon_trust.common.access_token import REGISTRY_SCHEMA, load_registry  # noqa: E402
from planeon_trust.common.decide_list import short_person_id  # noqa: E402
from planeon_trust.common.engine_bundle import write_engine_bundle  # noqa: E402
from planeon_trust.common.json_io import load_regular_json  # noqa: E402

from tests.engine.trust_material import TrustMaterial, now  # noqa: E402
from tests.engine.vectors import Policy  # noqa: E402

POLICY = ROOT / "fixtures" / "policy" / "access" / "policy.rego"


def issuer_entry(
    *, issuer: str, audiences: dict[str, str], client_ids: list[str], organization: str, tenant_claim: str, tenant_value: str, algorithm: str, jwks: object,
) -> dict[str, object]:
    return {
        "issuer": issuer, "audiences": audiences, "clientIds": client_ids, "audiencesForPersonsOnly": True, "tokenType": "JWT", "organizationId": organization, "allowedAlgorithms": [algorithm],
        "tenantClaim": tenant_claim, "tenantValue": tenant_value, "clockSkewSeconds": 30, "maximumTokenLifetimeSeconds": 3600,
        "jwks": jwks,
    }


def write(folder: Path, *, organization: str, issuers: list[dict[str, object]], rights: object, readers: dict[str, list[str]] | None = None) -> dict[str, str]:
    """Members of the program's settings.json, and under ENGINE_BUNDLE the engine's file, which is no setting of the program."""
    registry = {"schemaVersion": REGISTRY_SCHEMA, "issuers": issuers}
    load_registry(registry)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "oidc-registry.json").write_text(json.dumps(registry), encoding="utf-8")
    by_short_id = {short_person_id(organization, str(entry["issuer"]), person): groups for entry in issuers for person, groups in (readers or {}).items()}
    data = json.dumps({"access": {organization: rights}, "readers": {organization: by_short_id}}, sort_keys=True).encode("utf-8")
    artifact, keyset = TrustMaterial(folder, [organization]).signed(organization, Policy((("policy.rego", POLICY.read_bytes()),), data))
    write_engine_bundle(artifact, keyset, folder / "bundle.tar.gz", now=now())
    return {
        "oidcRegistryFile": str(folder / "oidc-registry.json"),
        "policyArtifactFile": str(artifact),
        "policyKeysetFile": str(keyset),
        "ENGINE_BUNDLE": str(folder / "bundle.tar.gz"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Make trial files for policy-decision and its engine.")
    for name in ("organization", "issuer", "tenant-claim", "tenant-value", "algorithm"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("out", "jwks", "rights", "readers"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("audience", "client-id"):
        parser.add_argument(f"--{name}", nargs="+", required=True)
    given = parser.parse_args()
    entry = issuer_entry(
        issuer=given.issuer, audiences=dict(pair.split("=", 1) for pair in given.audience), client_ids=given.client_id, organization=given.organization, tenant_claim=given.tenant_claim,
        tenant_value=given.tenant_value, algorithm=given.algorithm, jwks=load_regular_json(given.jwks),
    )
    print(json.dumps(write(given.out, organization=given.organization, issuers=[entry], rights=load_regular_json(given.rights), readers=load_regular_json(given.readers)), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
