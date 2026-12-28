"""A scripted engine at the socket: it sees addresses and bytes, never a real network."""

from __future__ import annotations

import io
import json
from unittest import mock


ALLOW = {"allowed": True, "reasonCode": "ALLOW", "obligations": ["audit.standard"], "ttlSeconds": 10}
DENY = {"allowed": False, "reasonCode": "DEFAULT_DENY", "obligations": [], "ttlSeconds": 0}


def provenance(*revisions: str) -> dict[str, object]:
    return {
        "version": "1.23.3",
        "build_commit": "test",
        "build_timestamp": "",
        "build_hostname": "",
        "bundles": {f"bundle-{index}": {"revision": value} for index, value in enumerate(revisions)},
    }


class ScriptedConnection:
    def __init__(self, engine: "ScriptedEngine") -> None:
        self._engine = engine
        self._sent = bytearray()
        self._reply: io.BytesIO | None = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def settimeout(self, value):
        self._engine.timeouts.append(value)

    def setsockopt(self, *_):
        return None

    def sendall(self, data):
        self._sent.extend(data)

    def _stream(self) -> io.BytesIO:
        if self._reply is None:
            self._reply = io.BytesIO(self._engine.answer(bytes(self._sent)))
        return self._reply

    def recv(self, size):
        self._engine.on_receive()
        return self._stream().read(min(size, self._engine.piece))

    def makefile(self, *_args, **_kwargs):
        return io.BytesIO(self._stream().read())

    def close(self):
        return None


class ScriptedEngine:
    """Answers GET /health like an engine that is up, and a decision query with the scripted body."""

    def __init__(self, body: object = None, *, status: str = "200 OK", headers: tuple[str, ...] = (), piece: int = 65536):
        self.body = body
        self.status = status
        self.headers = headers
        self.piece = piece
        self.raw: bytes | None = None
        self.addresses: list[tuple[str, int]] = []
        self.requests: list[bytes] = []
        self.timeouts: list[float] = []
        self.connect_timeouts: list[float | None] = []
        self.on_receive = lambda: None

    def connect(self, address, timeout=None, *_args, **_kwargs):
        self.addresses.append((address[0], address[1]))
        self.connect_timeouts.append(timeout)
        return ScriptedConnection(self)

    def answer(self, request: bytes) -> bytes:
        self.requests.append(request)
        if self.raw is not None:
            return self.raw
        if request.startswith(b"GET /health"):
            status, headers, body = "200 OK", (), b"{}"
        else:
            status, headers = self.status, self.headers
            body = self.body if isinstance(self.body, bytes) else json.dumps(self.body).encode("utf-8")
        lines = [f"HTTP/1.1 {status}", "Content-Type: application/json", f"Content-Length: {len(body)}", "Connection: close", *headers]
        return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body

    def installed(self):
        return mock.patch("socket.create_connection", self.connect)
