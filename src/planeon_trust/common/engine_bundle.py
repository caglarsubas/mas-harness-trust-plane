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
from typing import NamedTuple

from .canonical import canonical_json, digest_bytes
from .json_io import load_json_bytes
from .policy import PolicyDenied, VerifiedPolicy, _path, _regular_bytes, verify_policy_artifact


MAXIMUM_MEMBER_BYTES = 262144
STORED_BLOCK = 65535
# Built-in names that leave the engine, or write the question or a part of it somewhere else. A policy may not have them
# as a word of its own, in no place: so it does not matter how the engine reads brackets, blanks or comments around one.
CLOSED_WORDS = frozenset({"http", "internal", "net", "opa", "print", "trace"})
LANGUAGE = frozenset("as contains default else every false if import in not null package some true with".split())
# Refused by the contract in every place, a comment and a text too. For http, net and opa CLOSED_WORDS does the work already;
# for json's two functions that load a schema from an address this is the rule.
_NAMED = re.compile(r"(?<![A-Za-z0-9_])(?:(?:http|net|opa)\s*+[.\[]|(?:match|verify)_schema(?![A-Za-z0-9_]))")
# The parts of a policy's text, as the engine's own reader makes them. What is none of them refuses the policy, so every
# sign belongs to exactly one part. No part is tried twice: the ++ and *+ give nothing back.
_PART = re.compile(
    r"(?P<blank>(?:[ \t\n]|\r\n)++)"
    r"|(?P<comment>#[^\n]*+)"
    r'|(?P<text>"(?:[^"\\\x00-\x1f]|\\["\\/bfnrt]|\\u[0-9A-Fa-f]{4})*+")'
    r"|(?P<raw>`[^`]*+`)"
    r"|(?P<word>[A-Za-z_][A-Za-z0-9_]*+)"
    r"|(?P<number>[0-9]++(?:\.[0-9]++)?+(?:[eE][+-]?[0-9]++)?+(?![A-Za-z0-9_.]))"
    r"|(?P<sign>[][{}(),;:.=!<>+*/%&|-])"
)
_STRAY = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\r(?!\n)")
_ANNOTATION = re.compile(r"(?i)[^a-z]*+metadata")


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


class _Part(NamedTuple):
    kind: str
    text: str
    start: int
    end: int


_EDGE = _Part("edge", "", -1, -1)


def _joined(parts: list[_Part], at: int) -> bool:
    """Nothing stands between this part and the one before it."""
    return parts[at - 1].end == parts[at].start


def _is_member(parts: list[_Part], at: int) -> bool:
    """A word directly behind a dot, and the dot directly behind a name or a closing bracket, is a part of a longer name."""
    owner = parts[at - 2]
    owned = owner.kind == "word" and owner.text not in LANGUAGE or owner.text in {")", "]", "}"}
    return owned and parts[at - 1].text == "." and _joined(parts, at) and _joined(parts, at - 1)


def _is_whole_bracket(parts: list[_Part], at: int) -> bool:
    """The part alone in square brackets, round ones around it not counted."""
    first, last = at - 1, at + 1
    while parts[first].text == "(":
        first -= 1
    while parts[last].text == ")":
        last += 1
    return parts[first].text == "[" and parts[last].text == "]"


def _is_plain_json(parts: list[_Part], at: int) -> bool:
    name = parts[at + 2]
    return (
        parts[at + 1].text == "." and _joined(parts, at + 1) and name.kind == "word" and _joined(parts, at + 2)
        and parts[at + 3].text not in {"[", ")"}
    )


def _is_plain_package(parts: list[_Part], at: int) -> bool:
    """The file begins with it: words with dots and nothing else, and not the place where the engine keeps its own names."""
    end = at + 2
    while parts[end].text == "." and _joined(parts, end) and parts[end + 1].kind == "word" and _joined(parts, end + 1):
        end += 2
    return parts[at - 1] is _EDGE and parts[at + 1].kind == "word" and parts[at + 1].text != "system" and parts[end].kind in {"word", "edge"}


def _first_refused(text: str) -> _Part | None:
    """The first part of a policy that it may not have, or None. Reads the text once."""
    parts, at = [_EDGE] * 3, 0
    for kind, pattern in (("stray", _STRAY), ("name", _NAMED)):
        found = pattern.search(text)
        if found is not None:
            return _Part(kind, found[0], found.start(), found.end())
    while at < len(text):
        found = _PART.match(text, at)
        part = _Part("unread", text[at:at + 1], at, at) if found is None else _Part(str(found.lastgroup), found[0], at, found.end())
        if found is None or part.kind == "comment" and _ANNOTATION.match(part.text):
            return part
        if part.kind not in {"blank", "comment"}:
            parts.append(part)
        at = part.end
    parts += [_EDGE] * 3
    if parts[3].text != "package":
        return parts[3]._replace(kind="no package at the beginning, but")
    for at in range(3, len(parts) - 3):
        part = parts[at]
        if part.kind == "text" and "\\" in part.text and _is_whole_bracket(parts, at):
            return part
        if part.kind != "word" or _is_member(parts, at):
            continue
        if (
            part.text in CLOSED_WORDS
            or part.text == "json" and not _is_plain_json(parts, at)
            or part.text == "rego" and (parts[at - 1].text != "import" or _is_member(parts, at - 1))
            or part.text == "package" and not _is_plain_package(parts, at)
        ):
            return part
    return None


def _require_module(path: str, body: bytes) -> None:
    try:
        _path(path)
        text = body.decode("utf-8")
    except (PolicyDenied, UnicodeError) as exc:
        raise EngineBundleError(f"policy file is not acceptable: {path}") from exc
    if any(part.startswith(".") for part in path.split("/")) or not 1 <= len(body) <= MAXIMUM_MEMBER_BYTES:
        raise EngineBundleError(f"policy file is not acceptable: {path}")
    refused = _first_refused(text)
    if refused is not None:
        line = text.count("\n", 0, max(refused.start, 0)) + 1
        raise EngineBundleError(f"policy has what it may not have: {path} line {line}, {refused.kind} {refused.text[:40]!r}")


def _require_data(data: bytes) -> None:
    try:
        document = load_json_bytes(data, maximum=MAXIMUM_MEMBER_BYTES)
        json.dumps(document, allow_nan=False, ensure_ascii=False).encode("utf-8")  # no 1e999, no half of a surrogate pair
    except ValueError as exc:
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
