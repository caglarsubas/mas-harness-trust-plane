"""Loopback-only OPA decision transport with a closed, policy-bound response contract."""

from __future__ import annotations

import http.client
import io
import ipaddress
import socket
import time
import urllib.parse
from dataclasses import dataclass
from typing import Callable

from .canonical import CanonicalError, canonical_json, require_digest
from .json_io import JsonContractError, load_json_bytes, require_object


DEFAULT_ENDPOINT = "http://127.0.0.1:8181/v1/data/planeon/authz/decision"
OPA_PATH = "/v1/data/planeon/authz/decision"
MAXIMUM_RESPONSE_BYTES = 65536
MAXIMUM_HEADER_BYTES = 16384
READINESS_SUBJECT = "planeon.readiness"
READINESS_ACTION = "planeon.readiness.probe"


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
    try:
        parsed = urllib.parse.urlsplit(value)
        host, port = parsed.hostname, parsed.port
        loopback = host is not None and ipaddress.ip_address(host).is_loopback
    except (ValueError, TypeError, AttributeError):
        raise ValueError("OPA endpoint must be the fixed loopback HTTP decision path") from None
    if (
        parsed.scheme != "http"
        or not loopback
        or parsed.path != OPA_PATH
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or port != 8181
    ):
        raise ValueError("OPA endpoint must be the fixed loopback HTTP decision path")
    return value


class _ReceivedBytes:
    """Lets http.client parse an answer that was already read under one deadline."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def makefile(self, _mode: str) -> io.BytesIO:
        return io.BytesIO(self._data)


def _loopback_transport(endpoint: str) -> Transport:
    """One direct connection, one try. No proxy, no redirect, no name lookup."""
    parsed = urllib.parse.urlsplit(endpoint)
    address = (str(parsed.hostname), int(parsed.port or 0))

    def send(body: bytes, timeout: float) -> tuple[int, bytes]:
        deadline = time.monotonic() + timeout

        def remaining() -> float:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("OPA deadline exceeded")
            return left

        head = (
            f"POST {OPA_PATH}?provenance=true HTTP/1.1\r\n"
            f"Host: {parsed.netloc}\r\n"
            "Accept: application/json\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        received = bytearray()
        with socket.create_connection(address, timeout=remaining()) as connection:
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
        response = http.client.HTTPResponse(_ReceivedBytes(bytes(received)), method="POST")  # type: ignore[arg-type]
        response.begin()
        return int(response.status), response.read()

    return send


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
        self._transport = transport or _loopback_transport(self.endpoint)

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
            if not isinstance(body, bytes) or not body or len(body) > MAXIMUM_RESPONSE_BYTES:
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
            if not isinstance(reason, str) or not reason or len(reason) > 128:
                raise OpaDenied("OPA_RESPONSE_INVALID")
            if not isinstance(obligations, list) or len(obligations) > 32 or not all(isinstance(item, str) and item and len(item) <= 128 for item in obligations):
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
        except (CanonicalError, JsonContractError, OSError, TimeoutError, http.client.HTTPException, OverflowError, ValueError, TypeError) as exc:
            raise OpaDenied("OPA_UNAVAILABLE") from exc
