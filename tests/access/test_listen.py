"""Where policy-decision listens, TLS for calls, and health. Over pairs of connected sockets, so without any network."""

from __future__ import annotations

import json
import os
import socket
import ssl
import tempfile
import threading
import time
import unittest
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from planeon_trust.common.listener import MAXIMUM_HEAD, CallListener, HealthListener, _Calls, _Health
from planeon_trust.common.settings import StartRefused, check_settings, read_settings, tls_context
from planeon_trust.common.start import make_app

from tests.access import material
from tests.access.certificates import NAME, Authority
from tests.access.working_path import ORGANIZATION, RIGHTS, SignIn, write_settings

NEEDED = {"oidcRegistryFile": "registry.json", "policyArtifactFile": "policy.json", "policyKeysetFile": "keys.json"}
OTHER_ADDRESSES = ("0.0.0.0", "127.0.0.2", "10.1.2.3", "::1", "::")


class Folder(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name).resolve()
        cls.authority = Authority(cls.folder / "authority")
        cls.given = cls.authority.give("tls")

    def refused(self, call: Callable[[], object], words: str) -> str:
        with self.assertRaises(StartRefused) as caught:
            call()
        self.assertIn(words, str(caught.exception))
        self.assertNotIn("secret-text", str(caught.exception))
        self.assertNotIn(str(self.folder), str(caught.exception))
        return str(caught.exception)


class SettingsTests(Folder):
    def check(self, **more: object) -> dict[str, Any]:
        return check_settings({**NEEDED, **more}, self.folder)

    def test_what_is_not_set_has_a_safe_value(self):
        settings = self.check()
        self.assertEqual([settings[name] for name in ("listenAddress", "callPort", "healthPort", "requestSeconds")], ["127.0.0.1", 8443, 8080, 10])
        self.assertEqual(settings["policyKeysetFile"], self.folder / "keys.json")
        self.assertIsNone(tls_context(settings))

    def test_another_address_needs_a_certificate(self):
        for address in OTHER_ADDRESSES:
            with self.subTest(address):
                self.refused(lambda: self.check(listenAddress=address), "without TLS only 127.0.0.1")
                self.assertIsNotNone(tls_context(self.check(listenAddress=address, **self.given)))
        self.assertIsNotNone(tls_context(self.check(**self.given)))  # and on this machine's own address TLS is possible

    def test_an_address_is_written_in_numbers(self):
        for address in ("localhost", "secret-text.example.invalid", "127.1", "0", "fe80::1%lo0", "::0001", " 0.0.0.0"):
            with self.subTest(address):
                self.refused(lambda: self.check(listenAddress=address, **self.given), "in numbers")

    def test_mistakes_get_one_sentence_without_the_value(self):
        for name, more, words in [
            ("one port for both", {"callPort": 9000, "healthPort": 9000}, "must differ"),
            ("a low port", {"callPort": 443}, "callPort"),
            ("a high port", {"healthPort": 65536}, "healthPort"),
            ("a port that is true", {"callPort": True}, "callPort"),
            ("a port that is a text", {"healthPort": "8080"}, "healthPort"),
            ("too much time", {"requestSeconds": 11}, "requestSeconds"),
            ("no time", {"requestSeconds": 0}, "requestSeconds"),
            ("an unknown member", {"secret-text": 1}, "number 4"),
            ("a wish for no TLS", {"listenAddress": "0.0.0.0", "allowPlainHttp": True}, "number 5"),
            ("a certificate alone", {"tlsCertificateFile": "secret-text"}, "together"),
            ("a key alone", {"tlsKeyFile": "secret-text"}, "together"),
            ("an empty text", {"tlsKeyFile": ""}, "tlsKeyFile"),
            ("nothing in place of a text", {"listenAddress": None}, "listenAddress"),
            ("a NUL", {"callerKeyFile": "secret-text\0"}, "callerKeyFile"),
        ]:
            with self.subTest(name):
                self.refused(lambda: self.check(**more), words)

    def test_a_certificate_that_cannot_be_used_ends_the_start(self):
        other = self.authority.give("other")
        locked = self.authority.give("locked", password=b"secret-text")
        for name, more, words in [
            ("another certificate's key", {**self.given, "tlsKeyFile": other["tlsKeyFile"]}, "no usable certificate"),
            ("a key with a password", locked, "no usable certificate"),
            ("no key there", {**self.given, "tlsKeyFile": "nowhere"}, "cannot be read"),
            ("no certificate there", {**self.given, "tlsCertificateFile": "nowhere"}, "no usable certificate"),
        ]:
            with self.subTest(name):
                self.refused(lambda: tls_context(self.check(**more)), words)

    def test_the_key_is_closed_to_others_and_its_group_only_reads(self):
        given = self.authority.give("modes")
        for mode, good in {0o600: True, 0o400: True, 0o440: True, 0o640: True, 0o610: False, 0o620: False, 0o604: False, 0o602: False, 0o644: False, 0o660: False, 0o601: False}.items():
            os.chmod(given["tlsKeyFile"], mode)
            with self.subTest(f"{mode:o}"):
                if good:
                    self.assertIsNotNone(tls_context(self.check(**given)))
                else:
                    self.refused(lambda: tls_context(self.check(**given)), "closed to others")

    def test_the_settings_come_from_the_named_folder(self):
        place = self.folder / "settings"
        place.mkdir()
        self.refused(lambda: read_settings({}), "PLANEON_SETTINGS_DIR is not set")
        self.refused(lambda: read_settings({"PLANEON_SETTINGS_DIR": str(place)}), "no usable settings.json")
        self.refused(lambda: read_settings({"PLANEON_SETTINGS_DIR": str(place / "nowhere")}), "no usable settings.json")
        for text in ('{"callPort": 9000, "callPort": 9001}', "{", '"secret-text"', "[]"):
            (place / "settings.json").write_text(text, encoding="utf-8")
            with self.subTest(text):
                self.refused(lambda: read_settings({"PLANEON_SETTINGS_DIR": str(place)}), "settings.json")

    def test_it_starts_with_files_that_are_links_as_a_cluster_makes_them(self):
        sign_in, place = SignIn(), self.folder / "cluster"
        written = material.write(place / "..first", organization=ORGANIZATION, issuers=[sign_in.entry()], rights=RIGHTS)
        names = {name: Path(file).name for name, file in written.items() if name != "ENGINE_BUNDLE"}
        for folder in {Path(file).parent for file in written.values()} - {place / "..first"}:  # a cluster knows no folders in a Secret
            for file in folder.iterdir():
                file.rename(place / "..first" / file.name)
        write_settings(names, place / "..first")
        (place / "..data").symlink_to("..first")
        for file in [file.name for file in (place / "..first").iterdir() if file.is_file()]:
            (place / file).symlink_to(f"..data/{file}")
        app = make_app(read_settings({"PLANEON_SETTINGS_DIR": str(place)}), now=datetime.now(timezone.utc).replace(microsecond=0))
        self.assertEqual(app.readiness_organization_id, ORGANIZATION)


class Asked:
    """Stands where the service stands, and counts the questions."""

    def __init__(self) -> None:
        self.count = 0

    def maximum_body(self, *_: object) -> int:
        return 65536

    async def __call__(self, _scope: object, receive: Callable[[], Any], send: Callable[[dict[str, object]], Any]) -> None:
        self.count += 1
        body = (await receive())["body"]
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


POST = b"POST /trust/v1/policy:decide HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\n{}"


class TlsTests(Folder):
    def setUp(self) -> None:
        self.app, self.seconds = Asked(), 5.0
        self.tls = tls_context(check_settings({**NEEDED, **self.given}, self.folder))

    def call(self, caller: Callable[[socket.socket], object]) -> object:
        """Runs the listener's own handler on one end of a pair of sockets and the caller on the other."""
        ours, theirs = socket.socketpair()
        ours.settimeout(10)

        def serve() -> None:
            try:
                _Calls(theirs, ("", 0), SimpleNamespace(app=self.app, request_seconds=self.seconds, tls=self.tls))
            except OSError:  # the caller has gone; the listener writes one line about it
                pass
            finally:
                theirs.close()

        serving = threading.Thread(target=serve, daemon=True)
        serving.start()
        try:
            with ours:
                return caller(ours)
        finally:
            serving.join(10)
            self.assertFalse(serving.is_alive())

    @staticmethod
    def ask(context: ssl.SSLContext, name: str = NAME, data: bytes = POST) -> Callable[[socket.socket], tuple[str | None, str | None, bytes]]:
        def caller(plain: socket.socket) -> tuple[str | None, str | None, bytes]:
            with context.wrap_socket(plain, server_hostname=name, suppress_ragged_eofs=False) as connection:  # an answer without TLS's own end is an error
                connection.sendall(data)
                return connection.version(), connection.selected_alpn_protocol(), b"".join(iter(lambda: connection.recv(65536), b""))

        return caller

    def test_a_question_and_its_answer_over_tls(self):
        for name in (NAME, "127.0.0.1"):
            with self.subTest(name):
                version, protocol, got = self.call(self.ask(self.authority.caller(), name))
                self.assertEqual((version, protocol), ("TLSv1.3", "http/1.1"))
                self.assertTrue(got.startswith(b"HTTP/1.1 200 ") and got.endswith(b"\r\n\r\n{}"), got)
        self.assertEqual(self.app.count, 2)

    def test_plain_http_gets_no_answer(self):
        def caller(plain: socket.socket) -> bytes:
            plain.sendall(POST)
            got = bytearray()
            try:
                while piece := plain.recv(65536):
                    got += piece
            except ConnectionError:
                pass
            return bytes(got)

        got = self.call(caller)
        self.assertNotIn(b"HTTP", got)
        self.assertLess(len(got), 16)  # at most TLS's own word that this was none
        self.assertEqual(self.app.count, 0)

    def test_callers_with_the_wrong_tls_are_not_asked_for(self):
        stranger = Authority(self.folder / "stranger")
        for name, context, asked_name, wanted in [
            ("TLS 1.2", self.authority.caller(latest=ssl.TLSVersion.TLSv1_2), NAME, ssl.SSLError),
            ("another authority", stranger.caller(), NAME, ssl.SSLCertVerificationError),
            ("another name", self.authority.caller(), "planeon-knowledge", ssl.SSLCertVerificationError),
        ]:
            with self.subTest(name):
                with self.assertRaises(wanted):
                    self.call(self.ask(context, asked_name))
                self.assertEqual(self.app.count, 0)

    def test_the_handshake_counts_into_the_time_limit(self):
        self.seconds = 0.3
        for name, sent in {"nothing sent": b"", "the beginning of a handshake": b"\x16\x03\x01\x02\x00\x01"}.items():
            with self.subTest(name):
                before = time.monotonic()
                self.call(lambda plain: (plain.sendall(sent), plain.recv(65536)))
                self.assertLess(time.monotonic() - before, 3)
        self.assertEqual(self.app.count, 0)

    def test_a_caller_that_stops_after_the_handshake_is_cut_off_and_hears_nothing_in_plain_text(self):
        self.seconds = 0.5

        def caller(plain: socket.socket) -> bytes:
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            talk = self.authority.caller().wrap_bio(incoming, outgoing, server_hostname=NAME)
            while True:
                try:
                    talk.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    plain.sendall(outgoing.read())
                    piece = plain.recv(65536)
                    self.assertTrue(piece, "the handshake was cut off")
                    incoming.write(piece)
            talk.write(POST[:30])
            plain.sendall(outgoing.read())
            rest = bytearray()
            try:
                while piece := plain.recv(65536):
                    rest += piece
            except ConnectionError:
                pass
            return bytes(rest)

        before = time.monotonic()
        self.assertNotIn(b"HTTP", self.call(caller))
        self.assertLess(time.monotonic() - before, 3)
        self.assertEqual(self.app.count, 0)


def answer(handler: Any, server: object, data: bytes) -> bytes:
    """Gives a handler one request over a pair of sockets, from a thread, for a long one does not fit into the pair at once."""
    ours, theirs = socket.socketpair()

    def give() -> None:
        try:
            ours.sendall(data)
            ours.shutdown(socket.SHUT_WR)
        except OSError:  # the listener reads no further
            pass

    giving = threading.Thread(target=give, daemon=True)
    with ours, theirs:
        giving.start()
        handler(theirs, ("", 0), server)
        theirs.shutdown(socket.SHUT_WR)
        got = b"".join(iter(lambda: ours.recv(65536), b""))
        theirs.close()
        giving.join(10)
    return got


class HeadTests(unittest.TestCase):
    """On both ports the head has one limit for all its lines together, not only one for each line."""

    PORTS = (
        ("calls", _Calls, b"POST /trust/v1/policy:decide HTTP/1.1\r\n", b"Content-Length: 2\r\n\r\n", b'{"allowed":false,"reasonCode":"REQUEST_MALFORMED"}'),
        ("health", _Health, b"GET /health/live HTTP/1.1\r\n", b"\r\n", b'{"status":"refused"}'),
    )

    def setUp(self) -> None:
        self.app = Asked()
        self.server = SimpleNamespace(app=self.app, request_seconds=5, tls=None)

    @staticmethod
    def head(first: bytes, end: bytes, size: int, line: int) -> bytes:
        """Exactly that many bytes, in lines of at most that length."""
        lines, left = [first], size - len(first) - len(end)
        while left:
            length = min(left, line)
            if 0 < left - length < 16:
                length -= 16
            lines.append(b"X-A: " + b"a" * (length - 7) + b"\r\n")
            left -= length
        return b"".join([*lines, end])

    def test_a_head_of_the_limit_is_read_and_one_byte_more_is_refused(self):
        for port, handler, first, end, refusal in self.PORTS:
            for size, line, good in [(MAXIMUM_HEAD, 8192, True), (MAXIMUM_HEAD + 1, 8192, False), (MAXIMUM_HEAD + 1, 40000, False), (90 * 60000, 60000, False)]:
                with self.subTest(port, size=size, line=line):
                    self.app.count = 0
                    data = self.head(first, end, size, line)
                    self.assertEqual(len(data), size)
                    self.assertLess(data.count(b"\r\n"), 100)  # so it is not the library's limit for the number of lines
                    got = answer(handler, self.server, data + b"{}")
                    self.assertTrue(got.startswith(b"HTTP/1.1 200 " if good else b"HTTP/1.1 431 "), got[:40])
                    self.assertEqual(got.endswith(b"\r\n\r\n" + refusal), not good)
                    self.assertEqual(self.app.count, int(good and handler is _Calls))

    def test_a_head_of_99_lines_is_read_and_one_line_more_is_refused(self):
        """The library's limit, held here because nothing else bounds the number."""
        for port, handler, first, end, refusal in self.PORTS:
            own = end.count(b"\r\n") - 1  # without the empty line
            for lines in (99, 100, 20000):
                with self.subTest(port, lines=lines):
                    self.app.count = 0
                    got = answer(handler, self.server, first + b"A:\r\n" * (lines - own) + end + b"{}")
                    self.assertTrue(got.startswith(b"HTTP/1.1 200 " if lines == 99 else b"HTTP/1.1 431 "), got[:40])
                    self.assertEqual(got.endswith(b"\r\n\r\n" + refusal), lines != 99)
                    self.assertEqual(self.app.count, int(lines == 99 and handler is _Calls))

    def test_a_first_line_that_is_too_long_is_refused(self):
        for port, handler, first, end, refusal in self.PORTS:
            with self.subTest(port):
                got = answer(handler, self.server, first.replace(b" HTTP", b"?" + b"a" * MAXIMUM_HEAD + b" HTTP") + end + b"{}")
                self.assertTrue(got.startswith(b"HTTP/1.1 414 ") and got.endswith(b"\r\n\r\n" + refusal), got[:40])
        self.assertEqual(self.app.count, 0)


class HealthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.well: object = True
        service = SimpleNamespace(ready=self.ready)
        self.server = SimpleNamespace(app=SimpleNamespace(service=service, readiness_organization_id=ORGANIZATION), request_seconds=5, tls=None, stopping=threading.Event())
        self.server.why_not = lambda: HealthListener.why_not(self.server)

    def ready(self, *, organization_id: str, now: datetime) -> bool:
        self.assertEqual((organization_id, now.microsecond), (ORGANIZATION, 0))
        if self.well is None:
            raise RuntimeError("secret-text")
        return bool(self.well)

    def send(self, data: bytes, handler: Any = _Health) -> tuple[int, dict[str, Any]]:
        head, _, body = answer(handler, self.server, data).partition(b"\r\n\r\n")
        names = {line.split(b":")[0] for line in head.split(b"\r\n")[1:]}
        self.assertEqual(names - {b"allow"}, {b"content-type", b"content-length", b"cache-control", b"connection"})
        self.assertEqual(b"\r\nallow: GET\r\n" in head + b"\r\n", b" 405 " in head.split(b"\r\n")[0])
        return int(head.split(b" ")[1]), json.loads(body)

    def get(self, path: str, handler: Any = _Health) -> tuple[int, dict[str, Any]]:
        return self.send(f"GET {path} HTTP/1.1\r\nHost: a\r\n\r\n".encode(), handler)

    def test_it_says_one_closed_word_and_why_it_is_not_ready(self):
        self.assertEqual(self.get("/health/live"), (200, {"status": "alive"}))
        self.assertEqual(self.get("/health/ready"), (200, {"status": "ready"}))
        for self.well in (False, None):
            self.assertEqual(self.get("/health/ready"), (503, {"status": "not_ready", "reasonCode": "DEPENDENCY_UNAVAILABLE"}))
        self.well = True
        self.server.stopping.set()
        self.assertEqual(self.get("/health/ready"), (503, {"status": "not_ready", "reasonCode": "STOPPING"}))
        self.assertEqual(self.get("/health/live"), (200, {"status": "alive"}))

    def test_it_has_no_other_route_and_no_other_method(self):
        for path in ("/", "/health", "/health/live/", "/health/live?a=b", "/metrics", "/trust/v1/policy:decide"):
            with self.subTest(path):
                self.assertEqual(self.get(path), (404, {"status": "refused"}))
        for method in ("POST", "PUT", "HEAD", "OPTIONS", "DELETE"):
            with self.subTest(method):
                self.assertEqual(self.send(f"{method} /health/live HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n".encode()), (405, {"status": "refused"}))
        self.assertEqual(self.send(b"GET /health/live HTTP/1.1\nHost: a\n\n"), (400, {"status": "refused"}))

    def test_the_port_for_calls_has_no_health(self):
        for path in ("/health/live", "/health/ready"):
            self.assertEqual(self.get(path, _Calls), (404, {"allowed": False, "reasonCode": "ROUTE_NOT_FOUND"}))

    def test_each_port_has_its_own_handler(self):
        self.assertEqual((CallListener.handler, HealthListener.handler), (_Calls, _Health))


if __name__ == "__main__":
    unittest.main()
