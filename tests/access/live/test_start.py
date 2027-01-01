"""policy-decision starts, stays, answers and stops. The engine here is a stand-in that reads no Rego: run_real_engine.py has the real one."""

from __future__ import annotations

import io
import json
import socket
import tarfile
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tests.access import material
from tests.access.working_path import BROKEN, CALLER_KEY, ORGANIZATION, QUESTION, READERS, RIGHTS, ROWS, Program, SignIn, judged, list_questions, questions, with_caller


class StandIn(ThreadingHTTPServer):
    """Takes the bundle, and answers as the access policy would, written a second time in Python."""

    allow_reuse_address = True

    def __init__(self, bundle: str) -> None:
        with tarfile.open(fileobj=io.BytesIO(Path(bundle).read_bytes()), mode="r:gz") as archive:
            self.revision = json.load(archive.extractfile(".manifest"))["revision"]
            data = json.load(archive.extractfile("data.json"))
            self.rights, self.readers = data["access"], data["readers"]
        self.delay = 0.0
        super().__init__(("127.0.0.1", 8181), _Answer)

    def __enter__(self) -> "StandIn":
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        return self

    def __exit__(self, *_: object) -> None:
        self.shutdown()
        self.server_close()


class _Answer(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["input"]
        time.sleep(self.server.delay)
        result = judged(asked, self.server.rights, self.server.readers)
        body = json.dumps({"result": result, "provenance": {"bundles": {"b": {"revision": self.server.revision}}}}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        return None


class StartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name)
        cls.sign_in = SignIn()
        cls.settings = material.write(cls.folder / "good", organization=ORGANIZATION, issuers=[cls.sign_in.entry()], rights=RIGHTS, readers=READERS)

    def test_yes_for_one_person_one_tenant_and_one_action_and_no_for_all_else(self):
        with StandIn(self.settings["ENGINE_BUNDLE"]), Program(self.settings) as program:
            self.assertEqual(program.get("/health/ready"), (200, {"status": "ready"}))
            for name, token, question, wanted in questions(self.sign_in):
                with self.subTest(name):
                    status, reply = program.ask(token, question)
                    self.assertEqual((status, reply["allowed"], reply["reasonCode"]), wanted)
            status, reply = program.ask(self.sign_in.token("person.one"), QUESTION)
            self.assertEqual((reply["organizationId"], reply["subjectId"]), (ORGANIZATION, "person.one"))
            code, written = program.stop()
        self.assertEqual(code, 0)
        for secret in ("person.one", "eyJ", "handbook", ORGANIZATION):
            self.assertNotIn(secret, written)

    def test_many_rows_for_the_known_caller_alone(self):
        settings = with_caller(self.settings, self.folder)
        with StandIn(self.settings["ENGINE_BUNDLE"]), Program(settings) as program:
            for name, person, rows, wanted in list_questions(self.sign_in):
                with self.subTest(name):
                    status, reply = program.ask_list(person, rows)
                    self.assertEqual((status, [(row["allowed"], row["reasonCode"]) for row in reply["rows"]]), (200, wanted))
            person = list_questions(self.sign_in)[0][1]
            self.assertEqual(program.ask_list(person, ROWS, key="x" * 40)[0], 401)
            big = [ROWS[0], *({**ROWS[3], "id": f"{number:0200}", "attributes": {**ROWS[3]["attributes"], "residency": [f"{at:0100}" for at in range(8)]}} for number in range(100))]
            self.assertEqual(program.ask_list(person, big)[0], 200)
            code, written = program.stop()
        self.assertEqual(code, 0)
        self.assertIn("PROVISIONAL", written)
        for secret in (CALLER_KEY, person, "handbook"):
            self.assertNotIn(secret, written)
        with Program(self.settings) as program:
            self.assertEqual(program.ask_list(person, ROWS)[0], 404)

    def test_a_large_body_from_a_stranger_is_not_read(self):
        head = b"POST /trust/v1/policy:decideList HTTP/1.1\r\nContent-Type: application/json\r\nPlaneon-Workload-Token: " + b"x" * 40
        with Program(with_caller(self.settings, self.folder)) as program:
            self.assertIn(b" 413 ", program.raw(head + b"\r\nContent-Length: 70000\r\n\r\n").split(b"\r\n")[0])

    def test_without_an_engine_it_lives_is_not_ready_and_says_no(self):
        with Program(self.settings) as program:
            self.assertEqual(program.get("/health/ready"), (503, {"status": "not_ready", "reasonCode": "DEPENDENCY_UNAVAILABLE"}))
            status, reply = program.ask(self.sign_in.token("person.one"), QUESTION)
            self.assertEqual((status, reply["allowed"], reply["reasonCode"]), (200, False, "OPA_UNAVAILABLE"))
            with StandIn(self.settings["ENGINE_BUNDLE"]):  # it comes later: no restart is needed
                self.assertEqual(program.get("/health/ready")[0], 200)
                self.assertTrue(program.ask(self.sign_in.token("person.one"), QUESTION)[1]["allowed"])

    def test_a_slow_question_stops_nobody_else(self):
        with StandIn(self.settings["ENGINE_BUNDLE"]) as engine, Program(self.settings) as program:
            engine.delay = 0.7
            replies: list[object] = []
            asking = threading.Thread(target=lambda: replies.append(program.ask(self.sign_in.token("person.one"), QUESTION)))
            asking.start()
            time.sleep(0.1)
            before = time.monotonic()
            self.assertEqual(program.ask(None, QUESTION)[0], 401)
            self.assertLess(time.monotonic() - before, 0.4)
            code, _ = program.stop()  # the question that has begun still gets its answer
            asking.join(10)
        self.assertEqual(code, 0)
        self.assertTrue(replies[0][1]["allowed"])

    def test_broken_requests_get_a_plain_no(self):
        with Program(self.settings) as program:
            for name, data, status in BROKEN:
                with self.subTest(name):
                    first, _, rest = program.raw(data).partition(b"\r\n")
                    self.assertEqual(first.split(b" ")[1], status)
                    self.assertIs(json.loads(rest.split(b"\r\n\r\n", 1)[1])["allowed"], False)
                    self.assertNotIn(b"script", rest)
                    self.assertNotIn(b"Python", rest)
            self.assertEqual(program.get("/health/live")[0], 200)

    def test_a_request_that_ends_early_is_not_judged(self):
        body = json.dumps(QUESTION).encode()
        head = f"POST /trust/v1/policy:decide HTTP/1.1\r\nContent-Type: application/json\r\nAuthorization: Bearer {self.sign_in.token('person.one')}\r\n".encode()
        with StandIn(self.settings["ENGINE_BUNDLE"]), Program(self.settings) as program:
            for name, data, status in [
                ("whole", head + b"Content-Length: %d\r\n\r\n" % len(body) + body, b"200"),
                ("a body cut short", head + b"Content-Length: %d\r\n\r\n" % (len(body) + 1) + body, b"400"),
                ("a head cut short", b"GET /health/live HTTP/1.1\r\nHost: a\r\n", b"400"),
            ]:
                with self.subTest(name):
                    self.assertEqual(program.raw(data, end=True).split(b" ", 2)[1], status)

    def test_a_caller_that_sends_nothing_is_cut_off(self):
        with Program({**self.settings, "requestSeconds": 1}) as program:
            before = time.monotonic()
            program.raw(b"POST /trust/v1/policy:decide HTTP/1.1\r\nContent-Length: 5\r\n\r\n{", wait=8)
            self.assertLess(time.monotonic() - before, 4)

    def test_the_sixty_fifth_connection_is_closed_and_a_place_comes_back(self):
        with Program({**self.settings, "requestSeconds": 2}) as program:
            idle = [socket.create_connection(("127.0.0.1", program.port)) for _ in range(64)]
            try:
                time.sleep(0.3)
                with self.assertRaises(OSError):
                    program.ask(None, QUESTION)
                self.assertEqual(program.get("/health/live")[0], 200)  # health has places of its own
            finally:
                for connection in idle:
                    connection.close()
            time.sleep(0.3)
            self.assertEqual(program.ask(None, QUESTION)[0], 401)


if __name__ == "__main__":
    unittest.main()
