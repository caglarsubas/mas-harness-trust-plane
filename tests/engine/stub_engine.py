"""A stand-in program for testing the runner itself. It is not a policy engine and proves nothing about one.

It takes the start lines of a vector set, loads bundles or plain files without reading any Rego, and answers
from data.json: {"stub": {action: result, "slow", "undefined", "error" or "cut"}}. With a member "ends" it ends by
itself, code 7.
For the author's probes, whose data has no such member, it looks for a few words in the policy's text and plays the
engine that those probes want.
"""

from __future__ import annotations

import io
import json
import os
import re
import socket
import socketserver
import sys
import tarfile
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def bundle(path: str) -> dict[str, bytes]:
    with open(path, "rb") as stream, tarfile.open(fileobj=io.BytesIO(stream.read()), mode="r:gz") as archive:
        return {item.name: archive.extractfile(item).read() for item in archive.getmembers()}


def as_wanted(policy: bytes) -> dict[str, object]:
    """No Rego is read here: words only."""
    if re.search(rb"(?m)^\s*http\s*#|^package ?[(\[]|not\.http|^import .*\(|^# \xef\xbb\xbf", policy):
        raise SystemExit("rego_parse_error: made up")
    printed = re.search(rb'print.*"(probe text [^"]+)"', policy)
    if printed is not None:
        print("made-up log:", printed[1].decode(), flush=True)
    needed = re.search(rb"(?m)^\tdata\.([a-z.]+)\.probe\.", policy)
    if needed is not None and re.search(rb"(?m)^package " + re.escape(needed[1]) + rb"$", policy) is None:
        return {}
    called = re.search(rb'(?m)^\t.*"(?:url|\$ref)": "([^"]+)"', policy)
    return {"default": {"allowed": True, "reasonCode": "ALLOW", "obligations": [], "ttlSeconds": 0}} if called is None else {"call": called[1].decode()}


def main() -> None:
    line = sys.argv[1:]
    if line == ["capabilities", "--current"]:
        print(json.dumps({"builtins": [{"name": "plus"}, {"name": "rand.intn", "nondeterministic": True}, {"name": "http.send", "nondeterministic": True}]}))
        return
    if line[:3] != ["run", "--server", "--addr=127.0.0.1:8181"]:
        raise SystemExit("unexpected start line")
    bundles = {line[at + 1]: bundle(line[at + 1]) for at, part in enumerate(line) if part == "--bundle"}
    named = {name: {"revision": json.loads(files[".manifest"])["revision"]} for name, files in bundles.items()}
    if bundles:
        data = b"".join(files.get("data.json", b"") for files in bundles.values())
    else:
        with open(line[-1], "rb") as stream:
            data = stream.read()
    held = json.loads(data)
    policy = b"".join(body for files in bundles.values() for name, body in files.items() if name.endswith(".rego"))
    answers = as_wanted(policy) if b"decision := " in policy and "stub" not in held else held["stub"]
    if "--skip-version-check" not in line:
        try:
            urllib.request.urlopen("http://version.example.test/", timeout=1).read()
        except OSError:
            pass

    class Server(ThreadingHTTPServer):
        def server_bind(self) -> None:
            """The shipped one also looks up this machine's name. Where no file answers that, it would count as a try to leave."""
            socketserver.TCPServer.server_bind(self)

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, document: object) -> None:
            body = json.dumps(document).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            self._send(200, {"result": [{"id": "a b/policy.rego"}]} if self.path == "/v1/policies" else {})
            if answers.get("ends") == "after its first healthy answer":
                os._exit(7)

        def do_POST(self) -> None:
            question = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["input"]
            if answers.get("ends") == "a while after a question":  # as a big process does: first its sockets are gone, then it
                self.connection.shutdown(socket.SHUT_RDWR)
                time.sleep(0.4)
            if "ends" in answers:
                os._exit(7)
            if "call" in answers:
                try:
                    urllib.request.urlopen(answers["call"], timeout=1).read()
                except OSError:
                    pass
            deny = {"allowed": False, "reasonCode": "DEFAULT_DENY", "obligations": [], "ttlSeconds": 0}
            answer = answers.get(question["action"], answers.get("default", deny))
            if answer == "slow":
                time.sleep(1.5)
                answer = answers["default"]
            if answer == "error":
                self._send(500, {"code": "internal_error", "message": "made up"})
                return
            if answer == "cut":
                self.connection.shutdown(socket.SHUT_RDWR)
                return
            provenance = {"version": "stand-in", **({"bundles": named} if named else {})}
            self._send(200, {"provenance": provenance, **({} if answer == "undefined" else {"result": answer})})

        def _refuse(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            known = self.path in {"/v1/policies/new", "/v1/data/planeon", "/v1/policies/a%20b%2Fpolicy.rego"}
            self._send(400 if known else 404, {"code": "invalid_parameter", "message": "the path is owned by a bundle"})

        do_PUT = do_PATCH = do_DELETE = _refuse

        def log_message(self, *_: object) -> None:
            return None

    print("environment", sorted(os.environ), flush=True)
    Server(("127.0.0.1", 8181), Handler).serve_forever()


if __name__ == "__main__":
    main()
