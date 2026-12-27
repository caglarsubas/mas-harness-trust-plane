"""A stand-in program for testing the runner itself. It is not a policy engine and proves nothing about one.

It takes the chart's start line, loads the bundle, and answers from data.json: {"stub": {action: result}}.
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


def main() -> None:
    line = sys.argv[1:]
    if line[:3] != ["run", "--server", "--addr=127.0.0.1:8181"] or line[-2] != "--bundle":
        raise SystemExit("unexpected start line")
    with open(line[-1], "rb") as stream, tarfile.open(fileobj=io.BytesIO(stream.read()), mode="r:gz") as archive:
        files = {item.name: archive.extractfile(item).read() for item in archive.getmembers()}
    revision = json.loads(files[".manifest"])["revision"]
    answers = json.loads(files["data.json"])["stub"]
    if "--skip-version-check" not in line:
        try:
            urllib.request.urlopen("http://version.example.test/", timeout=1).read()
        except OSError:
            pass

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            question = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["input"]
            answer = answers.get(question["action"], answers["default"])
            if answer == "slow":
                time.sleep(3)
            reply = {"provenance": {"bundles": {line[-1]: {"revision": revision}}}, "result": answer}
            self._send(200, json.dumps(reply).encode())

        def do_PUT(self) -> None:
            self._send(400, b"{}")

        def log_message(self, *_: object) -> None:
            return None

    print("environment", sorted(os.environ), flush=True)
    ThreadingHTTPServer(("127.0.0.1", 8181), Handler).serve_forever()


if __name__ == "__main__":
    main()
