"""A small HTTP listener with two ports: one for calls, with TLS if it is given, and one for health, always without.

One connection carries one question. What it cannot read for certain it refuses. Which addresses need TLS is for
settings.py to say.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import signal
import socket
import socketserver
import ssl
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from http.client import LineTooLong
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .asgi import PolicyAsgiApp


MAXIMUM_CONNECTIONS = 64
MAXIMUM_HEAD = 65536  # bytes of the first line, the header lines and the empty line together
WRITE_SECONDS = 5.0  # for a caller that does not take its answer
_LENGTH = re.compile(r"0|[1-9][0-9]{0,8}")
_FIRST_LINE = re.compile(rb"[A-Z]+ [!-~]+ HTTP/1\.[01]\r\n")
_HEADER_LINE = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[\t -~\x80-\xff]*\r\n")
_LOG = logging.getLogger(__name__)


class CallListener(ThreadingHTTPServer):
    daemon_threads = False  # server_close waits for the questions that have begun
    request_queue_size = 64
    handler: type["_Handler"]

    def __init__(self, app: PolicyAsgiApp, *, address: str, port: int, request_seconds: float, tls: ssl.SSLContext | None = None) -> None:
        self.app = app
        self.request_seconds = request_seconds
        self.tls = tls
        self._places = threading.BoundedSemaphore(MAXIMUM_CONNECTIONS)
        self.address_family = socket.AF_INET6 if ":" in address else socket.AF_INET
        super().__init__((address, port), self.handler)

    def server_bind(self) -> None:
        """The library's own also looks up this machine's name."""
        socketserver.TCPServer.server_bind(self)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._places.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._places.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._places.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        _LOG.info("a connection ended early")  # the library's own prints the caller's address and a trace


class HealthListener(CallListener):
    daemon_threads = True  # nobody waits for a question about health
    block_on_close = False

    def __init__(self, app: PolicyAsgiApp, *, address: str, port: int, request_seconds: float) -> None:
        self.stopping = threading.Event()
        super().__init__(app, address=address, port=port, request_seconds=request_seconds)

    def why_not(self) -> str | None:
        """None if it is ready, else one of two words."""
        if self.stopping.is_set():
            return "STOPPING"
        now = datetime.now(timezone.utc).replace(microsecond=0)
        return None if self.app.service.ready(organization_id=self.app.readiness_organization_id, now=now) else "DEPENDENCY_UNAVAILABLE"


class _Lines:
    """Hands the connection's bytes on and keeps the lines of the head as they came: the library drops what it cannot read.

    The library limits each line and their number, not the whole; here the whole has a limit, and no more than it is kept.
    """

    def __init__(self, source: Any) -> None:
        self._source = source
        self.head: list[bytes] = []
        self._left = MAXIMUM_HEAD
        self.read, self.close = source.read, source.close

    def readline(self, limit: int) -> bytes:
        line = self._source.readline(min(limit, self._left + 1))
        self._left -= len(line)
        if self._left < 0 and self.head:  # a first line that is too long on its own is refused by the library
            raise LineTooLong("the head")
        self.head.append(line)
        return line


class _Handler(BaseHTTPRequestHandler):
    """What both ports have in common."""

    server: CallListener

    def setup(self) -> None:
        """TLS begins here, in the connection's own thread, so that a slow caller holds up nobody else."""
        self._with_tls = self.server.tls is not None
        if self.server.tls is not None:
            self.request = self.server.tls.wrap_socket(self.request, server_side=True, do_handshake_on_connect=False)
        super().setup()
        self.rfile = _Lines(self.rfile)

    def finish(self) -> None:
        try:
            super().finish()
        finally:
            if self._with_tls:  # the listener closes only the socket that it handed over, and TLS has taken that one's place
                self._say_the_end()
                self._cut(socket.SHUT_WR)
                self.connection.close()

    def _say_the_end(self) -> None:
        """TLS's own last word, so that the caller knows that nothing was cut away. Nobody waits for the caller's."""
        try:
            self.connection.settimeout(0)
            self.connection.unwrap()
        except (OSError, ValueError):
            pass

    def parse_request(self) -> bool:
        """Every line of the head has the plain form and ends in CR LF, and the empty line stands at the end."""
        if not super().parse_request():
            return False
        first, *lines, last = self.rfile.head
        if _FIRST_LINE.fullmatch(first) and all(map(_HEADER_LINE.fullmatch, lines)) and last == b"\r\n":
            return True
        self.send_error(400)
        return False

    def handle(self) -> None:
        """One limit for the handshake and the whole request: a caller that sends a byte now and then would never meet a limit for each byte."""
        limit = threading.Timer(self.server.request_seconds, self._cut)
        limit.daemon = True
        limit.start()
        self._limit = limit
        try:
            if self._with_tls:
                try:
                    self.connection.do_handshake()
                except (OSError, ValueError):  # no TLS, a TLS that is too old, or nobody there any more: no answer in plain text
                    return
            super().handle()
        finally:
            limit.cancel()

    def _cut(self, how: int = socket.SHUT_RDWR) -> None:
        """Ends the connection itself. A TLS socket's own shutdown would only drop the TLS and go on in plain text."""
        try:
            socket.socket.shutdown(self.connection, how)
        except OSError:
            pass

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """The library's own page would repeat a piece of the request."""
        self._write_json(code, self._refusal(code))

    def _refusal(self, code: int) -> dict[str, object]:
        raise NotImplementedError

    def _write_json(self, code: int, content: dict[str, object], *more: tuple[bytes, bytes]) -> None:
        body = json.dumps(content, separators=(",", ":")).encode("ascii")
        self._write(code, [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode("ascii")), (b"cache-control", b"no-store"), *more], body)

    def _write(self, status: int, headers: list[tuple[bytes, bytes]], body: bytes) -> None:
        self.close_connection = True
        lines = [f"HTTP/1.1 {int(status)} {self.responses.get(status, ('',))[0]}".encode("ascii")]
        lines += [name + b": " + value for name, value in headers]
        self.connection.settimeout(WRITE_SECONDS)
        self.wfile.write(b"\r\n".join([*lines, b"connection: close", b"", b""]) + body)

    def log_message(self, *_: object) -> None:
        """No line for each request: it would hold a path that the caller wrote."""


class _Health(_Handler):
    """Two addresses, GET alone, one closed word, and one more if it is not ready. It says nothing else, for it answers without TLS and to anybody who reaches it."""

    server: HealthListener

    def do_GET(self) -> None:
        self._limit.cancel()
        if self.path == "/health/live":
            self._write_json(200, {"status": "alive"})
        elif self.path == "/health/ready":
            try:
                why = self.server.why_not()
            except Exception as exc:
                _LOG.error("the question for readiness ended in an error: %s", type(exc).__name__)
                why = "DEPENDENCY_UNAVAILABLE"
            if why is None:
                self._write_json(200, {"status": "ready"})
            else:
                self._write_json(503, {"status": "not_ready", "reasonCode": why})
        else:
            self.send_error(404)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        if code == 501:  # the library's number for a method that has no do_ here
            self._write_json(405, self._refusal(405), (b"allow", b"GET"))
        else:
            super().send_error(code)

    def _refusal(self, code: int) -> dict[str, object]:
        return {"status": "refused"}


class _Calls(_Handler):
    """The service's own routes. Health has its own port and is not here."""

    def _place(self) -> str:
        return self.path.split("?", 1)[0]

    def _lines(self) -> list[tuple[bytes, bytes]]:
        return [(name.lower().encode("latin-1"), value.encode("latin-1")) for name, value in self.headers.items()]

    def do_GET(self) -> None:
        self.send_error(404)

    def do_POST(self) -> None:
        arrived = time.monotonic()
        lengths = self.headers.get_all("Content-Length", [])
        if "Transfer-Encoding" in self.headers or len(lengths) != 1 or _LENGTH.fullmatch(lengths[0]) is None:
            self.send_error(400)
            return
        length = int(lengths[0])
        if length > self.server.app.maximum_body(self._place(), self._lines()):
            self.send_error(413)
            return
        body = self.rfile.read(length)
        if len(body) != length:
            self.send_error(400)
            return
        self._answer(body, arrived)

    def _answer(self, body: bytes, arrived: float) -> None:
        self._limit.cancel()  # the request is here; how long an answer takes is the service's matter
        events: list[dict[str, object]] = [{"type": "http.request", "body": body, "more_body": False}]
        sent: list[dict[str, Any]] = []

        async def receive() -> dict[str, object]:
            return events.pop(0) if events else {"type": "http.disconnect"}

        async def send(event: dict[str, object]) -> None:
            sent.append(event)

        scope = {"type": "http", "method": self.command, "path": self._place(), "headers": self._lines(), "planeon.arrived": arrived}
        try:
            asyncio.run(self.server.app(scope, receive, send))
            start, content = sent
        except Exception as exc:  # a fault of ours is never a yes
            _LOG.error("a question ended in an error: %s", type(exc).__name__)  # the type only: a message may show the question
            self.send_error(500)
            return
        self._write(start["status"], start["headers"], content["body"])

    def _refusal(self, code: int) -> dict[str, object]:
        return {"allowed": False, "reasonCode": {404: "ROUTE_NOT_FOUND", 500: "INTERNAL_ERROR"}.get(code, "REQUEST_MALFORMED")}


CallListener.handler, HealthListener.handler = _Calls, _Health


def serve(
    app: PolicyAsgiApp, *, address: str, call_port: int, health_port: int, request_seconds: float, tls: ssl.SSLContext | None, started: Callable[[], None],
) -> None:
    """Listens until SIGTERM or SIGINT. Takes no new question then, and ends the ones that have begun; health says so until the end."""
    with (
        HealthListener(app, address=address, port=health_port, request_seconds=request_seconds) as health,
        CallListener(app, address=address, port=call_port, request_seconds=request_seconds, tls=tls) as calls,
    ):
        def stop(*_: object) -> None:
            health.stopping.set()
            threading.Thread(target=calls.shutdown, daemon=True).start()

        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, stop)
        threading.Thread(target=health.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        started()
        try:
            calls.serve_forever(poll_interval=0.1)
            calls.server_close()
        finally:
            health.shutdown()
