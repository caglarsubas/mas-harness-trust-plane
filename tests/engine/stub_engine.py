"""A stand-in program for testing the runner itself. It is not a policy engine and proves nothing about one.

It takes the start lines of a vector set, loads bundles or plain files without reading any Rego, and answers
from data.json: {"stub": {action: result, "slow" or "undefined"}}.
"""

from __future__ import annotations

import io
import json
import os
import sys
import tarfile
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def bundle(path: str) -> dict[str, bytes]:
    with open(path, "rb") as stream, tarfile.open(fileobj=io.BytesIO(stream.read()), mode="r:gz") as archive:
        return {item.name: archive.extractfile(item).read() for item in archive.getmembers()}


def main() -> None:
    line = sys.argv[1:]
    if line[:3] != ["run", "--server", "--addr=127.0.0.1:8181"]:
        raise SystemExit("unexpected start line")
    bundles = {line[at + 1]: bundle(line[at + 1]) for at, part in enumerate(line) if part == "--bundle"}
    named = {name: {"revision": json.loads(files[".manifest"])["revision"]} for name, files in bundles.items()}
    if bundles:
        data = b"".join(files.get("data.json", b"") for files in bundles.values())
    else:
        with open(line[-1], "rb") as stream:
            data = stream.read()
    answers = json.loads(data)["stub"]
    if "--skip-version-check" not in line:
        try:
            urllib.request.urlopen("http://version.example.test/", timeout=1).read()
        except OSError:
            pass

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, document: object) -> None:
            body = json.dumps(document).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            self._send(200, {"result": [{"id": "a b/policy.rego"}]} if self.path == "/v1/policies" else {})

        def do_POST(self) -> None:
            question = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["input"]
            answer = answers.get(question["action"], answers["default"])
            if answer == "slow":
                time.sleep(1.5)
                answer = answers["default"]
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
    ThreadingHTTPServer(("127.0.0.1", 8181), Handler).serve_forever()


if __name__ == "__main__":
    main()
