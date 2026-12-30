"""Loopback-only OPA decision transport with a closed, policy-bound response contract."""

from __future__ import annotations

import logging
import re
import socket
import time
from dataclasses import dataclass
from typing import Callable

from .canonical import canonical_json, require_digest
from .json_io import JsonNumberError, load_json_bytes, require_object


ENGINE_ADDRESS = ("127.0.0.1", 8181)
OPA_PATH = "/v1/data/planeon/authz/decision"
DEFAULT_ENDPOINT = f"http://127.0.0.1:8181{OPA_PATH}"
MAXIMUM_RESPONSE_BYTES = 65536
MAXIMUM_HEADER_BYTES = 16384
MAXIMUM_HEADER_LINES = 100
MAXIMUM_HEADER_LINE_BYTES = 8192
READINESS_SUBJECT = "planeon.readiness"
READINESS_ACTION = "planeon.readiness.probe"
_LOG = logging.getLogger(__name__)


class OpaDenied(PermissionError):
    def __init__(self, reason_code: str) -> None:
        super().__init__(f"OPA decision denied: {reason_code}")
        self.reason_code = reason_code


@dataclass(frozen=True, slots=True)
class OpaDecision:
    allowed: bool
    reason_code: str
    obligations: tuple[str, ...]
    ttl_seconds: int


Transport = Callable[[bytes, float], tuple[int, bytes]]


def validate_endpoint(value: str) -> str:
    """One address, letter by letter: any other one, on loopback too, is not the engine's."""
    if value != DEFAULT_ENDPOINT:
        raise ValueError("OPA endpoint must be the fixed loopback HTTP decision path")
    return value


_STATUS_LINE = re.compile(rb"HTTP/1\.([01]) ([1-9][0-9]{2})(?: [^\r\n]*)?")
_NAME_SIGNS = b"!#$%&'*+.^_`|~-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_LENGTH = re.compile(rb"0|[1-9][0-9]{0,7}")
_PIECE = re.compile(rb"([0-9A-Fa-f]{1,8})\r\n")


def _header_field(line: bytes) -> tuple[bytes, bytes]:
    """Name in small letters and value. No pattern: each step goes over the line once, whatever stands in it."""
    name, colon, value = line.partition(b":")
    if not name or not colon or name.translate(None, _NAME_SIGNS) or len(value.translate(None, b"\r\n\x00")) != len(value):
        raise ValueError("broken header line")
    return name.lower(), value.lstrip(b" \t")


def _whole_reply(received: bytes) -> tuple[int, bytes]:
    """Status and body of exactly one HTTP reply. The library's own reader forgives too much for a decision."""
    head, blank, rest = received.partition(b"\r\n\r\n")
    first, *lines = head.split(b"\r\n")
    status = _STATUS_LINE.fullmatch(first) if len(first) <= MAXIMUM_HEADER_LINE_BYTES else None
    if status is None or not blank:
        raise ValueError("no HTTP reply")
    if status[2] != b"200":
        return int(status[2]), b""
    if len(lines) > MAXIMUM_HEADER_LINES or any(len(line) > MAXIMUM_HEADER_LINE_BYTES for line in lines):
        raise ValueError("too many or too long header lines")
    named: dict[bytes, list[bytes]] = {}
    for name, value in map(_header_field, lines):
        named.setdefault(name, []).append(value)
    lengths, codings = named.get(b"content-length", []), named.get(b"transfer-encoding", [])
    if b"content-encoding" in named:
        raise ValueError("a reply that nobody asked for")
    if codings == [b"chunked"] and not lengths and status[1] == b"1":
        return 200, _joined_pieces(rest)
    if codings or len(lengths) != 1 or _LENGTH.fullmatch(lengths[0]) is None or int(lengths[0]) != len(rest):
        raise ValueError("the length of the reply is not clear")
    return 200, rest


def _joined_pieces(coded: bytes) -> bytes:
    body, at, last = bytearray(), 0, False
    while not last:
        size = _PIECE.match(coded, at)
        if size is None:
            raise ValueError("broken piece")
        start, end = size.end(), size.end() + int(size[1], 16)
        if coded[end:end + 2] != b"\r\n":
            raise ValueError("broken piece")
        body += coded[start:end]
        at, last = end + 2, end == start
    if at != len(coded):
        raise ValueError("bytes behind the reply")
    return bytes(body)


def _loopback_transport() -> Transport:
    """One direct connection, one try. No proxy, no redirect, no name lookup."""

    def send(body: bytes, timeout: float) -> tuple[int, bytes]:
        deadline = time.monotonic() + timeout

        def remaining() -> float:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("OPA deadline exceeded")
            return left

        head = (
            f"POST {OPA_PATH}?provenance=true HTTP/1.1\r\n"
            "Host: 127.0.0.1:8181\r\n"
            "Accept: application/json\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        received = bytearray()
        with socket.create_connection(ENGINE_ADDRESS, timeout=remaining()) as connection:
            connection.settimeout(remaining())
            connection.sendall(head + body)
            while True:
                connection.settimeout(remaining())
                chunk = connection.recv(65536)
                if not chunk:
                    break
                received.extend(chunk)
                if len(received) > MAXIMUM_HEADER_BYTES + MAXIMUM_RESPONSE_BYTES:
                    raise OpaDenied("OPA_RESPONSE_INVALID")
        return _whole_reply(bytes(received))

    return send


def _is_text(value: object) -> bool:
    """1 to 128 characters. Half of a surrogate pair is no character: nobody could write it into a record."""
    return isinstance(value, str) and 1 <= len(value) <= 128 and not any("\ud800" <= sign <= "\udfff" for sign in value)


def _require_active_policy(provenance: object, policy_digest: str) -> None:
    """The engine must name exactly one loaded bundle, and it must be the active policy."""
    if not isinstance(provenance, dict):
        raise OpaDenied("OPA_POLICY_MISMATCH")
    bundles = provenance.get("bundles")
    if not isinstance(bundles, dict) or list(bundles.values()) != [{"revision": policy_digest}]:
        raise OpaDenied("OPA_POLICY_MISMATCH")
    if provenance.get("revision", policy_digest) != policy_digest:
        raise OpaDenied("OPA_POLICY_MISMATCH")


class OpaClient:
    def __init__(
        self,
        endpoint: str = DEFAULT_ENDPOINT,
        *,
        timeout_seconds: float = 1.0,
        transport: Transport | None = None,
    ) -> None:
        self.endpoint = validate_endpoint(endpoint)
        if not 0.05 <= timeout_seconds <= 5.0:
            raise ValueError("OPA timeout is outside the closed bound")
        self.timeout_seconds = timeout_seconds
        self._transport = transport or _loopback_transport()

    def ready(self, *, organization_id: str, policy_digest: str) -> bool:
        """Ready means: the active policy itself answers a question that no policy may allow."""
        try:
            probe = self.evaluate(
                {
                    "organizationId": organization_id,
                    "subjectId": READINESS_SUBJECT,
                    "action": READINESS_ACTION,
                    "resource": {"kind": READINESS_SUBJECT, "id": "probe"},
                    "attributes": {},
                    "mutation": False,
                    "policyDigest": policy_digest,
                },
                policy_digest=policy_digest,
            )
        except OpaDenied:
            return False
        return probe.allowed is False

    def evaluate(self, input_document: dict[str, object], *, policy_digest: str) -> OpaDecision:
        try:
            expected = require_digest(policy_digest, "policyDigest")
            status, body = self._transport(canonical_json({"input": input_document}), self.timeout_seconds)
            if status != 200:
                raise OpaDenied("OPA_NON_SUCCESS")
            if len(body) > MAXIMUM_RESPONSE_BYTES:
                raise OpaDenied("OPA_RESPONSE_INVALID")
            document = load_json_bytes(body, maximum=MAXIMUM_RESPONSE_BYTES)
            if isinstance(document, dict) and set(document) == {"result"}:
                raise OpaDenied("OPA_POLICY_MISMATCH")
            envelope = require_object(document, fields={"result", "provenance"}, label="OPA envelope")
            _require_active_policy(envelope["provenance"], expected)
            result = require_object(envelope["result"], fields={"allowed", "reasonCode", "obligations", "ttlSeconds"}, label="OPA result")
            allowed, reason, obligations, ttl = result["allowed"], result["reasonCode"], result["obligations"], result["ttlSeconds"]
            if not isinstance(allowed, bool):
                raise OpaDenied("OPA_RESPONSE_INVALID")
            if not _is_text(reason):
                raise OpaDenied("OPA_RESPONSE_INVALID")
            if not isinstance(obligations, list) or len(obligations) > 32 or not all(_is_text(item) for item in obligations):
                raise OpaDenied("OPA_RESPONSE_INVALID")
            if len(obligations) != len(set(obligations)) or obligations != sorted(obligations):
                raise OpaDenied("OPA_RESPONSE_INVALID")
            if not isinstance(ttl, int) or isinstance(ttl, bool) or not 0 <= ttl <= 30:
                raise OpaDenied("OPA_RESPONSE_INVALID")
            if allowed and reason != "ALLOW":
                raise OpaDenied("OPA_RESPONSE_INVALID")
            if not allowed and reason == "ALLOW":
                raise OpaDenied("OPA_RESPONSE_INVALID")
            return OpaDecision(allowed, reason, tuple(obligations), ttl)
        except OpaDenied:
            raise
        except JsonNumberError as exc:  # good JSON, but no number that ttlSeconds could be
            raise OpaDenied("OPA_RESPONSE_INVALID") from exc
        except Exception as exc:  # whatever went wrong, there is no answer, and that has one name
            _LOG.warning("no answer from the policy engine: %s", type(exc).__name__)  # the type only: a message may show the question
            raise OpaDenied("OPA_UNAVAILABLE") from exc
