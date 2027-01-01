"""The running program with its two ports and with TLS. run.py beside this file runs these; the packet's check cannot."""

from __future__ import annotations

import socket
import ssl
import tempfile
import threading
import time
import unittest
from pathlib import Path

from tests.access import material
from tests.access.certificates import Authority
from tests.access.live.test_start import StandIn
from tests.access.working_path import ORGANIZATION, QUESTION, RIGHTS, Program, SignIn


class ListenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name).resolve()
        cls.sign_in = SignIn()
        cls.plain = material.write(cls.folder / "files", organization=ORGANIZATION, issuers=[cls.sign_in.entry()], rights=RIGHTS)
        cls.authority = Authority(cls.folder / "authority")
        cls.settings = {**cls.plain, **cls.authority.give("tls")}

    def test_questions_over_tls_and_health_beside_them(self):
        for address in ("127.0.0.1", "::1"):  # the second is another address, though of this machine alone
            with self.subTest(address), StandIn(self.settings["ENGINE_BUNDLE"]):
                with Program({**self.settings, "listenAddress": address}, trust=self.authority.caller()) as program:
                    self.assertEqual(program.get("/health/ready"), (200, {"status": "ready"}))
                    self.assertEqual(program.get("/trust/v1/policy:decide"), (404, {"status": "refused"}))
                    self.assertIs(program.ask(self.sign_in.token("person.one"), QUESTION)[1]["allowed"], True)
                    self.assertIs(program.ask(self.sign_in.token("person.two"), QUESTION)[1]["allowed"], False)
                    code, written = program.stop()
                self.assertEqual(code, 0)
                self.assertIn("TLS 1.3 alone", written)
                self.assertNotIn(str(self.folder), written)

    def test_wrong_callers_get_no_answer(self):
        with Program(self.settings, trust=self.authority.caller()) as program:
            try:
                got = program.raw(b"GET /health/live HTTP/1.1\r\nHost: a\r\n\r\n")
            except ConnectionError:
                got = b""
            self.assertNotIn(b"HTTP", got)
            for name, context, wanted in [
                ("TLS 1.2", self.authority.caller(latest=ssl.TLSVersion.TLSv1_2), ssl.SSLError),
                ("another authority", Authority(self.folder / "stranger").caller(), ssl.SSLCertVerificationError),
            ]:
                program.trust = context
                with self.subTest(name), self.assertRaises(wanted):
                    program.ask(None, QUESTION)
            named = Authority(self.folder / "named")
        with Program({**self.plain, **named.give("tls")}, trust=named.caller()) as program:
            with socket.create_connection(("127.0.0.1", program.port), timeout=5) as plain, self.assertRaises(ssl.SSLCertVerificationError):
                named.caller().wrap_socket(plain, server_hostname="planeon-knowledge")

    def test_callers_that_begin_no_handshake_hold_up_nobody(self):
        with Program({**self.settings, "requestSeconds": 2}, trust=self.authority.caller()) as program:
            idle = [socket.create_connection(("127.0.0.1", program.port)) for _ in range(20)]
            try:
                before = time.monotonic()
                self.assertEqual(program.ask(None, QUESTION)[0], 401)
                self.assertLess(time.monotonic() - before, 1)
                idle[0].settimeout(6)
                self.assertEqual(idle[0].recv(1), b"")  # and they are cut off
                self.assertLess(time.monotonic() - before, 5)
            finally:
                for connection in idle:
                    connection.close()

    def test_health_says_that_it_stops_until_the_last_answer_is_given(self):
        with StandIn(self.settings["ENGINE_BUNDLE"]) as engine, Program(self.settings, trust=self.authority.caller()) as program:
            engine.delay = 0.8
            replies: list[object] = []
            asking = threading.Thread(target=lambda: replies.append(program.ask(self.sign_in.token("person.one"), QUESTION)))
            asking.start()
            time.sleep(0.2)
            program.process.terminate()
            time.sleep(0.2)
            self.assertEqual(program.get("/health/ready"), (503, {"status": "not_ready", "reasonCode": "STOPPING"}))
            asking.join(10)
            self.assertEqual(program.stop()[0], 0)
        self.assertIs(replies[0][1]["allowed"], True)


if __name__ == "__main__":
    unittest.main()
