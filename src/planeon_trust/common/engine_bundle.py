"""Turns one verified policy into the one bundle file that the policy engine loads.

The engine gets the policy's modules and data and nothing else from the trust folder. The bundle's
revision is the policy digest, which the engine then names in every answer. The bundle carries no
signature of its own: checking one before load is TRUST-IDENTITY-001.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import struct
import sys
import tarfile
import tempfile
import zlib
from datetime import datetime, timezone
from pathlib import Path

from .canonical import canonical_json, digest_bytes
from .json_io import JsonContractError, load_json_bytes
from .policy import PolicyDenied, VerifiedPolicy, _path, _regular_bytes, verify_policy_artifact


MAXIMUM_MEMBER_BYTES = 262144
STORED_BLOCK = 65535
# What a policy may not have: names that leave the engine, print (it writes the question into the engine's log), schemas
# from an address, and the package where the engine keeps the names of its bundles. The search is by text, comments
# included: a harmless use is refused too. GAP is what may stand between two parts of a name: blanks and comments.
GAP = r"(?:\s|#[^\n]*\n)"
FORBIDDEN = re.compile(
    rf"(?<![A-Za-z0-9_])(?:(?:http|net|opa){GAP}*[.\[]|print{GAP}*\(|(?:(?:match|verify)_schema|(?i:schemas)|package{GAP}+system)(?![A-Za-z0-9_]))"
)


class EngineBundleError(ValueError):
    pass


def _stored_gzip(data: bytes) -> bytes:
    """gzip without compression: the bytes then do not depend on the zlib version in use."""
    blocks = [data[start:start + STORED_BLOCK] for start in range(0, len(data), STORED_BLOCK)] or [b""]
    out = bytearray(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff")
    for index, block in enumerate(blocks):
        out += struct.pack("<BHH", int(index == len(blocks) - 1), len(block), len(block) ^ 0xFFFF) + block
    out += struct.pack("<II", zlib.crc32(data), len(data) & 0xFFFFFFFF)
    return bytes(out)


def _checked_member(root: Path, name: str, expected: str) -> bytes:
    data = _regular_bytes(root, name, maximum=MAXIMUM_MEMBER_BYTES)
    if digest_bytes(data) != expected:
        raise EngineBundleError(f"policy file changed after verification: {name}")
    return data


def _require_module(path: str, body: bytes) -> None:
    try:
        _path(path)
        text = body.decode("utf-8")
    except (PolicyDenied, UnicodeError) as exc:
        raise EngineBundleError(f"policy file is not acceptable: {path}") from exc
    if any(part.startswith(".") for part in path.split("/")) or not 1 <= len(body) <= MAXIMUM_MEMBER_BYTES:
        raise EngineBundleError(f"policy file is not acceptable: {path}")
    found = FORBIDDEN.search(text)
    if found is not None:
        raise EngineBundleError(f"policy may not reach out of its own place: {path} uses {found.group(0)!r}")


def _require_data(data: bytes) -> None:
    try:
        document = load_json_bytes(data, maximum=MAXIMUM_MEMBER_BYTES)
    except JsonContractError as exc:
        raise EngineBundleError("data.json is not acceptable") from exc
    if not isinstance(document, dict) or not {"planeon", "system"}.isdisjoint(document):
        raise EngineBundleError("data.json must be an object without the members planeon and system")


def _archive(content: list[tuple[str, bytes]]) -> bytes:
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, body in content:
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(body), 0o444
            try:
                archive.addfile(member, io.BytesIO(body))
            except ValueError as exc:
                raise EngineBundleError(f"policy path does not fit the bundle: {name}") from exc
    return _stored_gzip(stream.getvalue())


def pack_engine_bundle(policy_digest: str, data: bytes, modules: list[tuple[str, bytes]]) -> bytes:
    """The bundle's one form, with every check but the signature: build_engine_bundle does that one."""
    paths = [path for path, _ in modules]
    if not paths or paths != sorted(set(paths)):
        raise EngineBundleError("policy files must be listed once each, in ascending order")
    for path, body in modules:
        _require_module(path, body)
    _require_data(data)
    manifest = {"revision": policy_digest, "rego_version": 1, "roots": [""]}
    return _archive([(".manifest", canonical_json(manifest)), ("data.json", data), *modules])


def build_engine_bundle(artifact_path: Path, keyset_path: Path, *, now: datetime) -> tuple[VerifiedPolicy, bytes]:
    policy = verify_policy_artifact(artifact_path, keyset_path, now=now)
    root = artifact_path.parent
    data = _checked_member(root, "data.json", policy.data_digest)
    modules = [(path, _checked_member(root, path, digest)) for path, digest in policy.module_digests]
    return policy, pack_engine_bundle(policy.policy_digest, data, modules)


def write_engine_bundle(artifact_path: Path, keyset_path: Path, target: Path, *, now: datetime) -> dict[str, object]:
    policy, data = build_engine_bundle(artifact_path, keyset_path, now=now)
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".engine-bundle-") as folder:
        whole = Path(folder) / "bundle"
        descriptor = os.open(whole, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o444)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
        os.link(whole, target)  # the whole file or none, and never over another one
    return {
        "organizationId": policy.organization_id,
        "revision": policy.policy_digest,
        "bundleDigest": digest_bytes(data),
        "bundleBytes": len(data),
    }


def main(argv: list[str] | None = None, *, now: datetime | None = None) -> int:
    parser = argparse.ArgumentParser(description="Make the policy engine's bundle from a signed policy artifact.")
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--keyset", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    options = parser.parse_args(argv)
    try:
        report = write_engine_bundle(options.artifact, options.keyset, options.out, now=now or datetime.now(timezone.utc).replace(microsecond=0))
    except (PolicyDenied, EngineBundleError, OSError) as exc:
        print(f"engine bundle refused: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
