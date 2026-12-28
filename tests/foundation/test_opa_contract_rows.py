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

    def raw(self, reply: bytes) -> str:
        engine = ScriptedEngine()
        engine.raw = reply
        return self.ask(engine)

    def test_the_form_of_the_reply_is_judged_strictly(self):
        good = filled(428)
        plain = lambda status="HTTP/1.1 200 OK", *lines, body=good: "\r\n".join([status, *(lines or [f"Content-Length: {len(good)}"]), "", ""]).encode("latin-1") + body
        length = f"Content-Length: {len(good)}"
        pieces = lambda size=b"1ac", end=b"\r\n", last=b"0\r\n\r\n", version=b"1.1", more=b"": (
            b"HTTP/" + version + b" 200 OK\r\nTransfer-Encoding: chunked\r\n" + more + b"\r\n" + size + b"\r\n" + good + end + last)
        for name, reply in {
            "plain": plain(), "no reason": plain("HTTP/1.1 200"), "older version": plain("HTTP/1.0 200 OK"), "chunked": pieces(), "upper-case size": pieces(b"1AC"),
            "100 lines": plain("HTTP/1.1 200 OK", length, *["X: y"] * 99),
        }.items():
            with self.subTest(name=name):
                self.assertEqual(self.raw(reply), "ALLOWED")
        for name, reply in {
            "status with a sign": plain("HTTP/1.1 +200 OK"), "status with a line": plain("HTTP/1.1 2_00 OK"), "status of four digits": plain("HTTP/1.1 0200 OK"),
            "status 099": plain("HTTP/1.1 099 OK"), "other version": plain("HTTP/2.0 200 OK"), "lower-case name": plain("http/1.1 200 OK"),
            "bare line end": plain().replace(b"OK\r\n", b"OK\n"), "no blank line": plain(length)[:-len(good) - 2],
            "negative length": plain("HTTP/1.1 200 OK", "Content-Length: -1"), "length in words": plain("HTTP/1.1 200 OK", "Content-Length: abc"),
            "length with a sign": plain("HTTP/1.1 200 OK", f"Content-Length: +{len(good)}"), "length with a zero": plain("HTTP/1.1 200 OK", f"Content-Length: 0{len(good)}"),
            "two lengths": plain("HTTP/1.1 200 OK", length, "Content-Length: 3"), "the same length twice": plain("HTTP/1.1 200 OK", length, length),
            "no length": plain("HTTP/1.1 200 OK", "Date: today"), "length too short": plain("HTTP/1.1 200 OK", f"Content-Length: {len(good) - 1}"),
            "length too long": plain("HTTP/1.1 200 OK", f"Content-Length: {len(good) + 1}"), "bytes behind": plain(body=good + b" "), "second reply": plain() + plain(),
            "line without a colon": plain("HTTP/1.1 200 OK", length, "garbage"), "blank before the colon": plain("HTTP/1.1 200 OK", length, "Date : today"),
            "continued line": plain("HTTP/1.1 200 OK", length, "Date: today", " or not"), "100 lines and one": plain("HTTP/1.1 200 OK", length, *["X: y"] * 100),
            "coded content": plain("HTTP/1.1 200 OK", length, "Content-Encoding: gzip"),
            "size with a sign": pieces(b"+1ac"), "size with 0x": pieces(b"0x1ac"), "size with a line": pieces(b"0_1ac"), "size with a blank": pieces(b"1ac "),
            "size with more": pieces(b"1ac;a=b"), "wrong end of a piece": pieces(end=b"XY"), "no end of a piece": pieces(end=b""), "no last piece": pieces(last=b""),
            "last piece cut": pieces(last=b"0\r\n"), "wrong end of the last piece": pieces(last=b"0\r\nXY"), "lines behind the last piece": pieces(last=b"0\r\nX: y\r\n\r\n"), "bytes behind the last piece": pieces(last=b"0\r\n\r\n "),
            "length beside chunked": pieces(more=length.encode() + b"\r\n"), "chunked twice": pieces(more=b"Transfer-Encoding: chunked\r\n"), "chunked in the older version": pieces(version=b"1.0"),
            "chunked with a blank": plain("HTTP/1.1 200 OK", "Transfer-Encoding: chunked ", body=pieces().split(b"\r\n\r\n", 1)[1]),
            "length with a blank": plain("HTTP/1.1 200 OK", length + " "),
            "gzip, chunked": plain("HTTP/1.1 200 OK", "Transfer-Encoding: gzip, chunked"), "identity": plain("HTTP/1.1 200 OK", "Transfer-Encoding: identity"),
        }.items():
            with self.subTest(name=name):
                self.assertEqual(self.raw(reply), "OPA_UNAVAILABLE")
        for status in ("HTTP/1.1 100 Continue", "HTTP/1.1 206 Partial", "HTTP/1.1 304 Not Modified", "HTTP/1.1 500 X"):
            with self.subTest(status=status):
                self.assertEqual(self.raw(plain(status)), "OPA_NON_SUCCESS")
        self.assertEqual(self.raw(b"HTTP/1.1 100 Continue\r\n\r\n" + plain()), "OPA_NON_SUCCESS")

    def test_all_the_bytes_of_a_reply_have_a_limit(self):
        good = filled(428)
        for size, expected in ((81920, "ALLOWED"), (81921, "OPA_RESPONSE_INVALID")):
            head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(good)}\r\nX: ".encode()
            reply = head + b"y" * (size - len(head) - 4 - len(good)) + b"\r\n\r\n" + good
            self.assertEqual(len(reply), size)
            with self.subTest(size=size):
                self.assertEqual(self.raw(reply), expected)

    def test_json_that_python_reads_too_kindly_is_no_answer(self):
        result, good = json.dumps(ALLOW), json.dumps(provenance(ACTIVE))
        reply = lambda first, second: f'{{"result":{first},"provenance":{second}}}'.encode()
        self.assertEqual(self.ask(ScriptedEngine(reply(result, good))), "ALLOWED")
        for name, body in {
            "NaN": reply(result, good.replace('"1.23.3"', "NaN")), "Infinity": reply(result, good.replace('"1.23.3"', "Infinity")),
            "-Infinity": reply(result, good.replace('"1.23.3"', "-Infinity")), "no body": b"", "blanks": b" \n",
            "result twice": f'{{"result":{{}},"result":{result},"provenance":{good}}}'.encode(),
            "allowed twice": reply(result.replace('{"allowed"', '{"allowed":false,"allowed"'), good),
            "bundle twice": reply(result, f'{{"bundles":{{"b":{{"revision":"{OTHER}"}},"b":{{"revision":"{ACTIVE}"}}}}}}'),
            "65 levels": reply(result, good.replace('"1.23.3"', "[" * 63 + "]" * 63)),
        }.items():
            with self.subTest(name=name):
                self.assertEqual(self.ask(ScriptedEngine(body)), "OPA_UNAVAILABLE")
        self.assertEqual(self.ask(ScriptedEngine(reply(result, good.replace('"1.23.3"', "[" * 62 + "]" * 62)))), "ALLOWED")

    def test_the_digest_is_compared_letter_by_letter(self):
        for value in (ACTIVE.upper(), "sha256:" + "A" * 64, ACTIVE + " ", ACTIVE[7:], [ACTIVE]):
            with self.subTest(value=value):
                self.assertEqual(self.ask(ScriptedEngine({"result": ALLOW, "provenance": {"bundles": {"b": {"revision": value}}}})), "OPA_POLICY_MISMATCH")

    def test_any_failure_while_asking_is_an_outage(self):
        for failure in (MemoryError(), RecursionError(), KeyError("x"), AttributeError("x"), RuntimeError("x"), OSError("x")):
            def broken(*_: object, failure: Exception = failure) -> tuple[int, bytes]:
                raise failure
            client = OpaClient(transport=broken)
            with self.subTest(failure=type(failure).__name__):
                with self.assertRaisesRegex(OpaDenied, "OPA_UNAVAILABLE"):
                    client.evaluate({"action": "view"}, policy_digest=ACTIVE)
                self.assertFalse(client.ready(organization_id="acme.one", policy_digest=ACTIVE))

    def test_result_that_is_no_object_has_none_of_its_members(self):
        for result in (True, None, "ALLOW", 1, [ALLOW]):
            with self.subTest(result=result):
                self.assertEqual(self.ask(ScriptedEngine({"result": result, "provenance": provenance(ACTIVE)})), "OPA_UNAVAILABLE")

    def test_member_out_of_its_form(self):
        asked = lambda change: self.ask(ScriptedEngine({"result": {**ALLOW, **change}, "provenance": provenance(ACTIVE)}))
        many = [f"{number:02}" for number in range(33)]
        for change in (
            {"allowed": 1}, {"reasonCode": ""}, {"obligations": ["b", "a"]}, {"ttlSeconds": 31}, {"reasonCode": "OTHER"}, {"allowed": False},
            {"ttlSeconds": True}, {"obligations": ["a", "a"]}, {"obligations": many}, {"obligations": ["x" * 129]}, {"obligations": [""]},
            {"allowed": False, "reasonCode": "x" * 129}, {"allowed": False, "reasonCode": "\ud800"}, {"obligations": ["\udfff"]},
        ):
            with self.subTest(change=change):
                self.assertEqual(asked(change), "OPA_RESPONSE_INVALID")
        for expected, change in (
            ("ALLOWED", {"obligations": many[:32]}), ("ALLOWED", {"obligations": ["x" * 128]}), ("ALLOWED", {"obligations": ["\ud7ff", "\ue000", "\U0001f600"]}),
            ("DENIED", {"allowed": False, "reasonCode": "x" * 128}),
        ):
            with self.subTest(change=change):
                self.assertEqual(asked(change), expected)
        long = json.dumps({"result": ALLOW, "provenance": provenance(ACTIVE)}).replace('"ttlSeconds": 10', '"ttlSeconds": 1' + "0" * 5000).encode()
        self.assertEqual(self.ask(ScriptedEngine(long)), "OPA_RESPONSE_INVALID")


if __name__ == "__main__":
    unittest.main()
