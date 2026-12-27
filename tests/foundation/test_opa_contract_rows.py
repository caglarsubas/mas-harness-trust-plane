"""The rows that the sealed vectors leave to a scripted engine: exact limits, transfer coding, names of a refusal."""

import json
import unittest

from planeon_trust.common.opa import OpaClient, OpaDenied

from tests.foundation.engine_double import ALLOW, ScriptedEngine, provenance


ACTIVE = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
LIMIT = 65536


def filled(size: int) -> bytes:
    """A good reply of exactly this many bytes; blanks between members do it."""
    body = json.dumps({"provenance": provenance(ACTIVE), "result": ALLOW}).encode()
    return body[:1] + b" " * (size - len(body)) + body[1:]


def chunked(body: bytes, piece: int = 2048) -> bytes:
    pieces = [body[start:start + piece] for start in range(0, len(body), piece)]
    coded = b"".join(b"%x\r\n%s\r\n" % (len(part), part) for part in pieces) + b"0\r\n\r\n"
    return b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n" + coded


class ContractRowTests(unittest.TestCase):
    def ask(self, engine: ScriptedEngine, **options: float) -> str:
        with engine.installed():
            try:
                answer = OpaClient(**options).evaluate({"action": "view"}, policy_digest=ACTIVE)
            except OpaDenied as exc:
                return exc.reason_code
        return "ALLOWED" if answer.allowed else "DENIED"

    def test_exact_size_limit(self):
        self.assertEqual(self.ask(ScriptedEngine(filled(LIMIT))), "ALLOWED")
        self.assertEqual(self.ask(ScriptedEngine(filled(LIMIT + 1))), "OPA_RESPONSE_INVALID")

    def test_transfer_coding_does_not_count(self):
        for size, expected in ((LIMIT, "ALLOWED"), (LIMIT + 1, "OPA_RESPONSE_INVALID")):
            engine = ScriptedEngine()
            engine.raw = chunked(filled(size))
            self.assertGreater(len(engine.raw), LIMIT)
            with self.subTest(size=size):
                self.assertEqual(self.ask(engine), expected)

    def test_a_good_body_does_not_save_another_status(self):
        for status in ("201 Created", "204 No Content"):
            with self.subTest(status=status):
                self.assertEqual(self.ask(ScriptedEngine(filled(1000), status=status)), "OPA_NON_SUCCESS")

    def test_which_provenance_counts(self):
        beside = lambda value: {**provenance(ACTIVE), "revision": value}
        for expected, reply in (
            ("OPA_POLICY_MISMATCH", {"result": ALLOW, "provenance": provenance(ACTIVE, ACTIVE)}),
            ("OPA_POLICY_MISMATCH", {"result": ALLOW, "provenance": beside(OTHER)}),
            ("ALLOWED", {"result": ALLOW, "provenance": beside(ACTIVE)}),
            ("OPA_POLICY_MISMATCH", {"result": ALLOW}),
            ("OPA_UNAVAILABLE", {"result": ALLOW, "provenance": provenance(ACTIVE), "decision_id": "x"}),
        ):
            with self.subTest(expected=expected, reply=reply):
                self.assertEqual(self.ask(ScriptedEngine(reply)), expected)

    def test_broken_bodies(self):
        good = filled(1000)
        for body in (b"no JSON", good[:-1], good + b"}", b"\xff"):
            with self.subTest(body=body[-10:]):
                self.assertEqual(self.ask(ScriptedEngine(body)), "OPA_UNAVAILABLE")

    def test_a_reply_that_breaks_its_reader_is_an_outage(self):
        head = b"HTTP/1.1 200 OK\r\n"
        for name, raw in {
            "deep lists": head + b"\r\n" + b"[" * 30000 + b"]" * 30000,
            "endless chunk size": head + b"Transfer-Encoding: chunked\r\n\r\n" + b"f" * 40 + b"\r\n{}\r\n0\r\n\r\n",
            "endless length": head + b"Content-Length: " + b"9" * 40 + b"\r\n\r\n{}",
        }.items():
            engine = ScriptedEngine()
            engine.raw = raw
            with self.subTest(name=name, through="evaluate"):
                self.assertEqual(self.ask(engine), "OPA_UNAVAILABLE")
            with self.subTest(name=name, through="ready"), engine.installed():
                self.assertFalse(OpaClient().ready(organization_id="acme.one", policy_digest=ACTIVE))

    def test_result_that_is_no_object_has_none_of_its_members(self):
        for result in (True, None, "ALLOW", 1, [ALLOW]):
            with self.subTest(result=result):
                self.assertEqual(self.ask(ScriptedEngine({"result": result, "provenance": provenance(ACTIVE)})), "OPA_UNAVAILABLE")

    def test_member_out_of_its_form(self):
        for change in ({"allowed": 1}, {"reasonCode": ""}, {"obligations": ["b", "a"]}, {"ttlSeconds": 31}, {"reasonCode": "OTHER"}):
            with self.subTest(change=change):
                self.assertEqual(self.ask(ScriptedEngine({"result": {**ALLOW, **change}, "provenance": provenance(ACTIVE)})), "OPA_RESPONSE_INVALID")


if __name__ == "__main__":
    unittest.main()
