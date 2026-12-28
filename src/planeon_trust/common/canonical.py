"""Canonical JSON and digests. For ASCII the bytes are those of the public SDK-003 release, whose profile has no other text."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from planeon_harness.runtime.canonical import sha256_digest as _sdk_sha256_digest


_DIGEST = re.compile("sha256:[0-9a-f]{64}")
_OUTSIDE_ASCII = re.compile(r"[^\x00-\x7f]")
_LARGEST = 2**53 - 1


class CanonicalError(ValueError):
    """A value cannot participate in a signed or digest-bound contract."""


def _require_profile(value: Any) -> None:
    """The SDK's rules, with one difference: a text may have every character. Half of a surrogate pair is none."""
    if isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, int):  # true and false too
        if not -_LARGEST <= value <= _LARGEST:
            raise ValueError("whole number outside the safe range")
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("a member's name is a text")
            _require_profile(key)
            _require_profile(item)
    elif isinstance(value, Sequence):  # json.dumps refuses bytes
        for item in value:
            _require_profile(item)
    elif value is not None:
        raise TypeError("no value of canonical JSON")


def canonical_json(value: Any) -> bytes:
    """One form for one value: members by code point, no blanks, and every character outside ASCII as its escape."""
    try:
        _require_profile(value)
        text = json.dumps(value, allow_nan=False, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise CanonicalError("value is not canonical JSON") from exc
    return _OUTSIDE_ASCII.sub(lambda found: json.dumps(found[0])[1:-1], text).encode("ascii")


def digest_bytes(value: bytes) -> str:
    if not isinstance(value, bytes):
        raise CanonicalError("digest input must be bytes")
    return _sdk_sha256_digest(value)


def digest_json(value: Any) -> str:
    return digest_bytes(canonical_json(value))


def require_digest(value: object, field: str) -> str:
    """Digests are compared letter by letter everywhere, so there is one spelling: lower case."""
    if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
        raise CanonicalError(f"{field} must be a sha256 digest")
    return value


def b64url_decode(value: object, *, field: str, size: int | None = None) -> bytes:
    if not isinstance(value, str) or not value or "=" in value:
        raise CanonicalError(f"{field} is not unpadded base64url")
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise CanonicalError(f"{field} is not unpadded base64url") from exc
    if size is not None and len(raw) != size:
        raise CanonicalError(f"{field} has the wrong size")
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        raise CanonicalError(f"{field} is not canonical base64url")
    return raw


def b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def opaque_digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()
