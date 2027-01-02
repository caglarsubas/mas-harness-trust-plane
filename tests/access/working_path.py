"""policy-decision as a real process, a stand-in for the sign-in service, and the questions that both kinds of engine get."""

from __future__ import annotations

import http.client
import json
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from planeon_trust.common.canonical import b64url_encode
from planeon_trust.common.decide_list import short_person_id

from tests.access import material

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "services" / "policy-decision" / "app.py"
ORGANIZATION, OTHER = "tenant." + "0" * 31 + "1", "tenant." + "0" * 31 + "2"
CALLER, CALLER_KEY = "workload." + "c" * 64, "caller-key-" + "k" * 32
RIGHT = {"action": "knowledge.search", "kind": "knowledge.source", "id": "handbook"}
START = {"action": "task:submit", "kind": "runtime.route", "id": "answer.general", "mutation": True}
RIGHTS = {"person.one": [RIGHT, START]}
READERS = {"person.one": ["staff"], "person.three": [], "person.null": None, "person.zero": 0, "person.text": "staff"}  # the last three are mistakes
QUESTION = {"action": "knowledge.search", "resource": {"kind": "knowledge.source", "id": "handbook"}, "attributes": {}, "mutation": False}
TASK = {"action": "task:submit", "resource": {"kind": "runtime.route", "id": "answer.general"}, "attributes": {}, "mutation": True}


STAFF = {"classification": "INTERNAL", "residency": ["eu"], "connectorKind": "FILE", "readerGroups": ["staff"]}
OPEN = {"action": "knowledge.retrieval.search", "resource": {"kind": "knowledge.document", "id": "handbook"}, "attributes": STAFF, "mutation": False}


class SignIn:
    """Signs tokens as a sign-in service does, for one organization."""

    def __init__(self, organization: str = ORGANIZATION) -> None:
        self.organization = organization
        self.issuer = f"https://sign-in.{organization}.example.invalid"
        self._key = Ed25519PrivateKey.generate()

    def entry(self) -> dict[str, object]:
        public = b64url_encode(self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        key = {"kty": "OKP", "kid": "sign-in", "use": "sig", "alg": "EdDSA", "crv": "Ed25519", "x": public}
        return material.issuer_entry(
            issuer=self.issuer, audiences={"policy-decision": "planeon-trust", "orchestration-api": "orchestration"}, client_ids=["console"], organization=self.organization, tenant_claim="planeon_org",
            tenant_value=self.organization, algorithm="EdDSA", jwks={"keys": [key]},
        )

    def token(self, person: str, **changed: object) -> str:
        """A claim that is given as ... is left out."""
        at = int(time.time())
        claims = {
            "iss": self.issuer, "aud": "planeon-trust", "sub": person, "iat": at, "nbf": at, "exp": at + 300,
            "jti": uuid.uuid4().hex, "planeon_org": self.organization, **changed,
        }
        message = ".".join(b64url_encode(json.dumps(part).encode()) for part in ({"alg": "EdDSA", "kid": "sign-in", "typ": "JWT"}, {name: value for name, value in claims.items() if value is not ...}))
        return f"{message}.{b64url_encode(self._key.sign(message.encode('ascii')))}"


def questions(sign_in: SignIn) -> list[tuple[str, str | None, dict[str, object], tuple[int, bool, str | None]]]:
    """Name, token, question, and what has to come back: status, allowed, reason."""
    at = int(time.time())
    one, short = sign_in.token("person.one"), sign_in.token(short_person_id(sign_in.organization, sign_in.issuer, "person.one"))
    no, elsewhere = (200, False, "DEFAULT_DENY"), (403, False, "AUDIENCE_MISMATCH")
    # What Keycloak 26 puts beside the claims of the list, and what it leaves out.
    more = {"nbf": ..., "typ": "Bearer", "azp": "gateway", "sid": "a-session", "scope": ""}
    return [
        ("a token in Keycloak's form", sign_in.token("person.one", **more), QUESTION, (200, True, None)),
        ("the same without a jti", sign_in.token("person.one", **more, jti=...), TASK, (200, True, None)),
        ("roles, groups and a scope that promise more", sign_in.token("person.two", **{**more, "scope": "admin task:submit"}, realm_access={"roles": ["admin"]}, groups=["staff"], rights=RIGHTS), TASK, no),
        ("a stranger beside us in aud", sign_in.token("person.one", **more, aud=["planeon-trust", "account"]), QUESTION, (200, True, None)),
        ("another service of ours beside us in aud", sign_in.token("person.one", **more, aud=["planeon-trust", "orchestration"]), QUESTION, elsewhere),
        ("a client of ours beside us in aud", sign_in.token("person.one", **more, aud=["planeon-trust", "console"]), QUESTION, elsewhere),
        ("an ID token", sign_in.token("person.one", **{**more, "typ": "ID"}, aud="console", nonce="n"), QUESTION, elsewhere),
        ("a refresh token", sign_in.token("person.one", **{**more, "typ": "Refresh"}, aud=sign_in.issuer), QUESTION, elsewhere),
        ("a token that is bound to a key", sign_in.token("person.one", **more, cnf={"jkt": "x"}), QUESTION, (403, False, "TOKEN_MALFORMED")),
        ("a program's own token, without an organization", sign_in.token("service-account-gateway", **more, planeon_org=...), QUESTION, (403, False, "TOKEN_MALFORMED")),
        ("the person with the right", one, QUESTION, (200, True, None)),
        ("the person with the right to start a task", one, TASK, (200, True, None)),
        ("the start of a task that is not called a change", one, {**TASK, "mutation": False}, no),
        ("another person who starts a task", sign_in.token("person.two"), TASK, no),
        ("another person", sign_in.token("person.two"), QUESTION, no),
        ("the right used for another kind with the same id", one, {**TASK, "resource": {**TASK["resource"], "kind": "knowledge.source"}}, no),
        ("the right used for another id of the same kind", one, {**TASK, "resource": {**TASK["resource"], "id": "answer.other"}}, no),
        ("the reader without the known caller", one, OPEN, no),
        *((f"a sub that is spelled like the reader's short id: {asked['action']}", short, asked, (403, False, "SUBJECT_FORM_RESERVED"))
          for asked in (OPEN, {**OPEN, "action": "knowledge.retrieval.resolve"}, {**OPEN, "action": "knowledge.retrieval.confirm"}, QUESTION, TASK)),
        ("another action", one, {**QUESTION, "action": "knowledge.delete"}, no),
        ("another document", one, {**QUESTION, "resource": {"kind": "knowledge.source", "id": "payroll"}}, no),
        ("the same action as a change", one, {**QUESTION, "mutation": True}, no),
        ("another organization's sign-in", SignIn(OTHER).token("person.one"), QUESTION, (403, False, "ISSUER_UNKNOWN")),
        ("another organization's name in a good token", sign_in.token("person.one", planeon_org=OTHER), QUESTION, (403, False, "TENANT_MISMATCH")),
        ("an organization in the question", one, {**QUESTION, "attributes": {"organizationId": OTHER}}, (403, False, "CALLER_TENANT_FORBIDDEN")),
        ("a token that has ended", sign_in.token("person.one", iat=at - 900, nbf=at - 900, exp=at - 600), QUESTION, (403, False, "TOKEN_EXPIRED")),
        ("a token for another service", sign_in.token("person.one", aud="another-service"), QUESTION, (403, False, "AUDIENCE_MISMATCH")),
        ("a token whose signature is another's", one.rsplit(".", 1)[0] + "." + sign_in.token("person.two").rsplit(".", 1)[1], QUESTION, (403, False, "SIGNATURE_INVALID")),
        ("no token", None, QUESTION, (401, False, "TOKEN_MISSING")),
    ]


ROWS = [
    {"kind": "knowledge.search"},
    {"kind": "knowledge.source-class", "attributes": STAFF},
    {"kind": "knowledge.source-class", "attributes": {**STAFF, "readerGroups": ["board"]}},
    {"kind": "knowledge.document", "id": "handbook", "attributes": STAFF},
    {"kind": "knowledge.document", "id": "minutes", "attributes": {**STAFF, "readerGroups": ["board"]}},
]


BROKEN_HEAD = b"POST /trust/v1/policy:decide HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nAuthorization: Bearer x\r\n"
BROKEN = [
    ("no HTTP", b"<script>\r\n\r\n", b"400"),
    ("a length that stands twice", BROKEN_HEAD + b"Content-Length: 2\r\nContent-Length: 3\r\n\r\n{} ", b"400"),
    ("a length that is no number", BROKEN_HEAD + b"Content-Length: +2\r\n\r\n{}", b"400"),
    ("a body in pieces", BROKEN_HEAD + b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", b"400"),
    ("pieces and a length", BROKEN_HEAD + b"Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}", b"400"),
    ("no length", BROKEN_HEAD + b"\r\n", b"400"),
    ("a body that is too long", BROKEN_HEAD + b"Content-Length: 65537\r\n\r\n", b"413"),
    ("a token line that stands twice", BROKEN_HEAD + b"Authorization: Bearer y\r\nContent-Length: 2\r\n\r\n{}", b"415"),
    ("a line without a colon", BROKEN_HEAD + b"Content-Length: 2\r\nbroken line\r\nX-Note: a\r\n\r\n{}", b"400"),
    ("a blank before the colon", BROKEN_HEAD + b"Content-Length: 2\r\nPlaneon-Asked-By : x\r\n\r\n{}", b"400"),
    ("a line that goes on in the next", BROKEN_HEAD + b"X-Note: a\r\n b\r\nContent-Length: 2\r\n\r\n{}", b"400"),
    ("a CR alone in a value", BROKEN_HEAD + b"X-Note: a\rPlaneon-Asked-By: x\r\nContent-Length: 2\r\n\r\n{}", b"400"),
    ("a line that ends in LF alone", BROKEN_HEAD + b"X-Note: a\nContent-Length: 2\r\n\r\n{}", b"400"),
    ("a NUL in a value", BROKEN_HEAD + b"X-Note: a\0b\r\nContent-Length: 2\r\n\r\n{}", b"400"),
    ("a CR alone in the first line", b"GET /health/live\r HTTP/1.1\r\nHost: a\r\n\r\n", b"400"),
    ("another method", b"PUT /health/live HTTP/1.1\r\nHost: a\r\n\r\n", b"501"),
]


def judged(asked: dict[str, Any], rights: dict[str, Any], readers: dict[str, Any]) -> dict[str, object]:
    """What the stand-ins for the engine say. It follows the policy's words but reads no Rego; run_real_engine.py has the real one."""
    right = {"action": asked["action"], **asked["resource"], **({"mutation": True} if asked["mutation"] else {})}
    yes = right in rights.get(asked["organizationId"], {}).get(asked["subjectId"], [])
    seconds = 0
    groups = readers.get(asked["organizationId"], {}).get(asked["subjectId"])
    if asked["action"].startswith("knowledge.retrieval.") and isinstance(groups, list):
        yes = asked["resource"]["kind"] == "knowledge.search" or bool(set(groups) & set(asked["attributes"]["readerGroups"]))
        seconds = 30 if yes else 0
    return {"allowed": yes, "reasonCode": "ALLOW" if yes else "DEFAULT_DENY", "obligations": [], "ttlSeconds": seconds}


def with_caller(settings: dict[str, Any], folder: Path) -> dict[str, Any]:
    place = folder / "caller-key"
    place.write_text(CALLER_KEY + "\n", encoding="ascii")
    place.chmod(0o600)
    return {**settings, "callerId": CALLER, "callerKeyFile": str(place)}


def list_questions(sign_in: SignIn) -> list[tuple[str, str, list[object], list[tuple[bool, str]]]]:
    """Name, person by short id, rows, and what has to come back for each. person.one is among the readers, in the group staff."""
    one, two, three = (short_person_id(ORGANIZATION, sign_in.issuer, name) for name in ("person.one", "person.two", "person.three"))
    yes, no, shut = (True, "ALLOW"), (False, "DEFAULT_DENY"), (False, "SEARCH_NOT_ALLOWED")
    return [
        ("the reader", one, ROWS, [yes, yes, no, yes, no]),
        ("somebody who is no reader", two, ROWS, [no, *[shut] * 4]),
        ("somebody who may search and is in no group", three, ROWS, [yes, *[no] * 4]),
        *((f"an entry that is no list: {name}", short_person_id(ORGANIZATION, sign_in.issuer, name), ROWS, [no, *[shut] * 4]) for name in ("person.null", "person.zero", "person.text")),
        ("a short id made with another issuer", short_person_id(ORGANIZATION, "https://other.example.invalid", "person.one"), ROWS, [no, *[shut] * 4]),
    ]


def write_settings(settings: dict[str, Any], folder: Path) -> None:
    content = {name: value for name, value in settings.items() if name != "ENGINE_BUNDLE"}
    (folder / "settings.json").write_text(json.dumps(content), encoding="utf-8")


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Program:
    """services/policy-decision/app.py, started as an image would start it."""

    def __init__(self, settings: dict[str, Any], *, ports: tuple[int, int] | None = None, trust: ssl.SSLContext | None = None) -> None:
        self.port, self.health_port = ports or (free_port(), free_port())
        self.host, self.trust = settings.get("listenAddress", "127.0.0.1"), trust
        self._folder = tempfile.TemporaryDirectory()  # it goes with this object
        write_settings({"callPort": self.port, "healthPort": self.health_port, **settings}, Path(self._folder.name))
        self.process = subprocess.Popen(
            [sys.executable, "-B", "-P", "-s", str(APP)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT / "src"), "PLANEON_SETTINGS_DIR": self._folder.name}, cwd="/",
        )

    def __enter__(self) -> "Program":
        limit = time.monotonic() + 15
        while time.monotonic() < limit and self.process.poll() is None:
            try:
                if self.get("/health/live") == (200, {"status": "alive"}):
                    return self
            except OSError:
                time.sleep(0.05)
        self.process.kill()
        raise AssertionError(f"the program did not start: {self.process.communicate()}")

    def __exit__(self, *_: object) -> None:
        if self.process.poll() is None:
            self.stop()

    def stop(self) -> tuple[int, str]:
        self.process.send_signal(signal.SIGTERM)
        try:
            written = self.process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.kill()
            raise
        return self.process.returncode, "".join(written)

    def get(self, path: str) -> tuple[int, dict[str, object]]:
        """From the port for health, which never has TLS."""
        return self._send(http.client.HTTPConnection(self.host, self.health_port, timeout=15), "GET", path, b"", {})

    def ask(self, token: str | None, question: object) -> tuple[int, dict[str, object]]:
        headers = {"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})}
        return self.send("POST", "/trust/v1/policy:decide", json.dumps(question).encode(), headers)

    def ask_list(self, person: str, rows: list[object], *, key: str = CALLER_KEY, action: str = "knowledge.retrieval.search") -> tuple[int, dict[str, object]]:
        headers = {"Content-Type": "application/json", "Planeon-Workload-Token": key, "Planeon-Asked-By": person}
        return self.send("POST", "/trust/v1/policy:decideList", json.dumps({"action": action, "rows": rows}).encode(), headers)

    def send(self, method: str, path: str, body: bytes, headers: dict[str, str]) -> tuple[int, dict[str, object]]:
        if self.trust is None:
            return self._send(http.client.HTTPConnection(self.host, self.port, timeout=15), method, path, body, headers)
        return self._send(http.client.HTTPSConnection(self.host, self.port, timeout=15, context=self.trust), method, path, body, headers)

    @staticmethod
    def _send(connection: http.client.HTTPConnection, method: str, path: str, body: bytes, headers: dict[str, str]) -> tuple[int, dict[str, object]]:
        try:
            connection.request(method, path, body or None, headers)
            reply = connection.getresponse()
            return reply.status, json.loads(reply.read())
        finally:
            connection.close()

    def raw(self, data: bytes, *, wait: float = 15, end: bool = False) -> bytes:
        """What comes back for these bytes on the port for calls, without TLS."""
        with socket.create_connection((self.host, self.port), timeout=wait) as connection:
            connection.sendall(data)
            if end:
                connection.shutdown(socket.SHUT_WR)
            got = bytearray()
            while piece := connection.recv(65536):
                got += piece
            return bytes(got)
