#!/usr/bin/env python3
# -- coding: utf-8 --
"""Tests for the fork's request and token helpers."""

# Imports
import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import jwt_tool


class RequestFileTests(unittest.TestCase):
    def test_post_request_preserves_body_and_uses_host(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "request.txt"
            path.write_text(
                "POST /api/token HTTP/1.1\r\nHost: example.test:8443\r\n"
                "Cookie: session=a%25b\r\nX-Test: value\r\n\r\nkey=value%25\n",
                encoding="utf-8",
            )
            self.assertEqual(
                jwt_tool.parseRequestFile(path),
                (
                    "POST",
                    "https://example.test:8443/api/token",
                    ["X-Test: value"],
                    "session=a%25b",
                    "key=value%25\n",
                ),
            )

    def test_rejects_relative_target_without_host(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "request.txt"
            path.write_text("GET /api HTTP/1.1\n\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Host"):
                jwt_tool.parseRequestFile(path)

    def test_rejects_network_path_target(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "request.txt"
            path.write_text("GET //other.test/api HTTP/1.1\nHost: example.test\n\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                jwt_tool.parseRequestFile(path)


class TokenHelperTests(unittest.TestCase):
    def test_psychic_signature_keeps_original_header(self):
        header = {"alg": "HS256"}
        token = jwt_tool.checkPsySig(header, {"sub": "fixture"})
        head, payload, signature = token.split(".")
        decoded_head = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
        decoded_payload = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        self.assertEqual(decoded_head["alg"], "ES256")
        self.assertEqual(decoded_payload["sub"], "fixture")
        self.assertEqual(signature, "MAYCAQACAQA")
        self.assertEqual(header["alg"], "HS256")

    def test_jwks_accepts_base64_strings(self):
        self.assertEqual(jwt_tool.buildJWKS("abc", "AQAB", "fixture")["e"], "AQAB")

    def test_rate_limit_spaces_requests(self):
        with patch.object(jwt_tool.time, "monotonic", side_effect=[0.0, 0.1]), patch.object(
            jwt_tool.time, "sleep"
        ) as sleep:
            jwt_tool.setRateLimit(60)
            try:
                jwt_tool.waitForRateLimit()
                jwt_tool.waitForRateLimit()
            finally:
                jwt_tool.requestInterval = 0.0
                jwt_tool.nextRequestAt = 0.0
        sleep.assert_called_once_with(0.9)


class CliTests(unittest.TestCase):
    def test_request_file_sends_forged_token_to_local_server(self):
        received = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                received.append((self.headers.get("Cookie"), self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as home:
                encode = lambda value: base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")
                token = encode({"alg": "HS256"}) + "." + encode({"sub": "fixture"}) + ".sig"
                request = Path(home) / "request.txt"
                request.write_text(
                    f"POST /check HTTP/1.1\r\nHost: 127.0.0.1:{server.server_port}\r\n"
                    f"Cookie: auth={token}; pct=50%25\r\n\r\nkey=value%25",
                    encoding="utf-8",
                )
                command = [sys.executable, jwt_tool.__file__, "-r", str(request), "-i", "-np", "-X", "p", "-b"]
                environment = dict(os.environ, HOME=home, PYTHONDONTWRITEBYTECODE="1")
                first = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=20)
                second = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=20)
                self.assertEqual(first.returncode, 1, first.stderr)
                self.assertEqual(second.returncode, 0, second.stderr)
                self.assertEqual(len(received), 1)
                self.assertIn("MAYCAQACAQA", received[0][0])
                self.assertEqual(received[0][1], b"key=value%25")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
