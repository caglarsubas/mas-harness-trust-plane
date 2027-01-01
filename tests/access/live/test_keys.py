"""The trial program takes the sign-in service's keys from this machine alone."""

from __future__ import annotations

import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from tests.access import path_program


class KeysTests(unittest.TestCase):
    def test_the_keys_are_not_fetched_from_where_a_redirect_points(self):
        class Elsewhere(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                away = self.path == "/away"
                body = b'{"keys": []}'
                self.send_response(302 if away else 200)
                if away:
                    self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/jwks")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_: object) -> None:
                return None

        server = HTTPServer(("127.0.0.1", 0), Elsewhere)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(server.shutdown)
        place = f"http://127.0.0.1:{server.server_port}"
        self.assertEqual(path_program.public_keys(place + "/jwks"), {"keys": []})
        with self.assertRaisesRegex(SystemExit, "could not be read"):
            path_program.public_keys(place + "/away")


if __name__ == "__main__":
    unittest.main()
