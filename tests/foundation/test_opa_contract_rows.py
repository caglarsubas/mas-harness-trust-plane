"""The rows that the sealed vectors leave to a scripted engine: exact limits, transfer coding, names of a refusal."""

import json
import unittest
from unittest import mock

from planeon_trust.common import opa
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


class Counted:
    """A line that knows four steps and its length. Each step counts the bytes that it goes over; any other one fails."""

    steps = 0

    def __init__(self, line: bytes) -> None:
        self.line = line

    def __len__(self) -> int:
        return len(self.line)

    def _over(self, name: str, *arguments: object):
        Counted.steps += len(self)
        result = getattr(self.line, name)(*arguments)
        return tuple(map(Counted, result)) if isinstance(result, tuple) else Counted(result)

    def partition(self, *arguments: object):
        return self._over("partition", *arguments)

    def translate(self, *arguments: object):
        return self._over("translate", *arguments)

    def lstrip(self, *arguments: object):
        return self._over("lstrip", *arguments)

    def lower(self):
        return self._over("lower")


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
            "100 lines": plain("HTTP/1.1 200 OK", length, *["X: y"] * 99), "size of eight digits": pieces(b"000001ac"),
            "a line of 8192": plain("HTTP/1.1 200 OK", length, "X: " + "y" * 8189), "a first line of 8192": plain("HTTP/1.1 200 " + "x" * 8179),
            "blanks and nothing": plain("HTTP/1.1 200 OK", length, "X:", "Y: \t "), "blanks before a value": plain("HTTP/1.1 200 OK", f"Content-Length:\t  {len(good)}"),
            "every sign of a name": plain("HTTP/1.1 200 OK", length, "!#$%&'*+-.^_`|~09AZaz: y"),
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
            "a line of 8193": plain("HTTP/1.1 200 OK", length, "X: " + "y" * 8190), "a first line of 8193": plain("HTTP/1.1 200 " + "x" * 8180),
            "size of sixteen digits": pieces(b"00000000000001ac"), "size of nine digits": pieces(b"0000001ac"), "line without a name": plain("HTTP/1.1 200 OK", length, ": y"),
            "NUL in a value": plain("HTTP/1.1 200 OK", length, "X: a\x00b"), "CR in a value": plain("HTTP/1.1 200 OK", length, "X: a\rb"), "LF in a value": plain("HTTP/1.1 200 OK", length, "X: a\nY: b"),
            "NUL in a name": plain("HTTP/1.1 200 OK", length, "X\x00: a"), "name outside ASCII": plain("HTTP/1.1 200 OK", length, "\u00e9: a"),
            **{f"{sign} in a name": plain("HTTP/1.1 200 OK", length, f"X{sign}Y: a") for sign in '"(),/;<=>?@[\\]{} \t\x7f'},
            **{f"{sign!r} before a length": plain("HTTP/1.1 200 OK", f"Content-Length:{sign}{len(good)}") for sign in "\x0b\x0c\x1c\x85\xa0"},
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

    def test_a_header_line_costs_no_more_than_its_length(self):
        """Steps, not seconds: every step on a line is counted with the bytes that it goes over."""
        for length in (1000, 8000, 64000):
            for line in (b"X:" + b" " * length + b"\x00", b"X:" + b" " * length, b"x" * length, b"x" * length + b"\x00:", b"x" * length + b": y", b":" * length, b"X:" + b" \t" * length):
                Counted.steps = 0
                with self.subTest(line=line[:4], length=length):
                    try:
                        opa._header_field(Counted(line))
                    except ValueError:
                        pass
                    self.assertGreaterEqual(Counted.steps, len(line))
                    self.assertLessEqual(Counted.steps, 3 * len(line))

    def test_no_step_is_made_on_a_line_that_is_too_long(self):
        good = filled(428)
        reply = f"HTTP/1.1 200 OK\r\nContent-Length: {len(good)}\r\nX:".encode() + b" " * 8191 + b"\r\n\r\n" + good
        with mock.patch.object(opa, "_header_field", side_effect=AssertionError) as looked:
            self.assertEqual(self.raw(reply), "OPA_UNAVAILABLE")
        looked.assert_not_called()

    def test_the_question_is_sent_in_one_form(self):
        engine = ScriptedEngine({"result": ALLOW, "provenance": provenance(ACTIVE)})
        self.assertEqual(self.ask(engine), "ALLOWED")
        self.assertEqual(engine.requests, [
            b"POST /v1/data/planeon/authz/decision?provenance=true HTTP/1.1\r\nHost: 127.0.0.1:8181\r\nAccept: application/json\r\n"
            b'Content-Type: application/json\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{"input":{"action":"view"}}'
        ])

    def test_text_outside_ascii_goes_there_and_comes_back(self):
        question = {"action": "\u00e9", "resource": {"kind": "\u0131", "id": "\U0001f600"}, "attributes": {"\U0001f600": ["\u0131", {"\u00e9": "e\u0301"}]}, "subjectId": "\u0131\U0001f600"}
        reply = {"allowed": False, "reasonCode": "\u00e9\u0131\U0001f600", "obligations": ["\u00e9", "\u0131", "\uff5e", "\U0001f600"], "ttlSeconds": 0}
        for name, body in (("letters", json.dumps({"result": reply, "provenance": provenance(ACTIVE)}, ensure_ascii=False).encode()), ("escapes", {"result": reply, "provenance": provenance(ACTIVE)})):
            engine = ScriptedEngine(body)
            with self.subTest(name=name), engine.installed():
                answer = OpaClient().evaluate(question, policy_digest=ACTIVE)
                self.assertEqual((answer.reason_code, list(answer.obligations)), (reply["reasonCode"], reply["obligations"]))
                sent = engine.requests[0].split(b"\r\n\r\n", 1)[1]
                self.assertTrue(sent.isascii())
                self.assertEqual(json.loads(sent), {"input": question})

    def test_all_the_bytes_of_a_reply_have_a_limit(self):
        good = filled(428)
        for size, expected in ((81920, "ALLOWED"), (81921, "OPA_RESPONSE_INVALID")):
            head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(good)}\r\n".encode() + (b"X: " + b"y" * 7995 + b"\r\n") * 10 + b"X: "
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
        for failure in (MemoryError(), RecursionError(), KeyError("x"), AttributeError("x"), RuntimeError("the question of user-1"), OSError("x")):
            def broken(*_: object, failure: Exception = failure) -> tuple[int, bytes]:
                raise failure
            client = OpaClient(transport=broken)
            with self.subTest(failure=type(failure).__name__), self.assertLogs(opa.__name__, "WARNING") as log:
                with self.assertRaisesRegex(OpaDenied, "OPA_UNAVAILABLE"):
                    client.evaluate({"action": "view"}, policy_digest=ACTIVE)
                self.assertFalse(client.ready(organization_id="acme.one", policy_digest=ACTIVE))
            line = f"no answer from the policy engine: {type(failure).__name__}"
            self.assertEqual([(entry.getMessage(), entry.exc_info, entry.stack_info) for entry in log.records], [(line, None, None)] * 2)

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
            with self.subTest(change=change), self.assertNoLogs(opa.__name__):  # only an outage leaves a line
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
