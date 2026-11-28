"""Unit and live-socket integration tests for the HTTP webhook listener."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import http.client
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.request

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from hookstash.server import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    ENV_HOST,
    ENV_PORT,
    WebhookHTTPServer,
    create_server,
    format_startup_banner,
    resolve_listen_address,
)
from hookstash.storage import (
    SIGNATURE_INVALID,
    SIGNATURE_MISSING,
    SIGNATURE_UNVERIFIED,
    SIGNATURE_VERIFIED,
    WebhookStorage,
)
from hookstash.verifier import ENV_SECRET, compute_signature


class TestResolveListenAddress(unittest.TestCase):
    """Verify host/port resolution from arguments, env vars, and defaults."""

    def test_defaults_and_env_overrides(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(ENV_HOST, None)
            os.environ.pop(ENV_PORT, None)
            self.assertEqual(resolve_listen_address(), (DEFAULT_HOST, DEFAULT_PORT))

        with mock.patch.dict(os.environ, {ENV_HOST: "0.0.0.0", ENV_PORT: "9090"}):
            self.assertEqual(resolve_listen_address(), ("0.0.0.0", 9090))
            self.assertEqual(resolve_listen_address("127.0.0.1", 8080), ("127.0.0.1", 8080))

    def test_invalid_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            resolve_listen_address(host="   ")
        with self.assertRaises(ValueError):
            resolve_listen_address(port=-1)
        with self.assertRaises(ValueError):
            resolve_listen_address(port=70000)
        with self.assertRaises(ValueError):
            resolve_listen_address(port=True)  # type: ignore[arg-type]
        with mock.patch.dict(os.environ, {ENV_PORT: "not-a-number"}):
            with self.assertRaises(ValueError):
                resolve_listen_address()


class _ServerTestHarness(unittest.TestCase):
    """Base test fixture running a live WebhookHTTPServer on an ephemeral port."""

    server_secret: str | bytes | None = None

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "webhooks.db"
        self.storage = WebhookStorage(self.db_path)
        self.output = io.StringIO()
        self.server: WebhookHTTPServer = create_server(
            host="127.0.0.1",
            port=0,
            storage=self.storage,
            secret=self.server_secret,
            output=self.output,
        )
        self.server.write_line(format_startup_banner(self.server))
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5.0)
        self.storage.close()
        self._tmpdir.cleanup()


class TestWebhookServerCapture(_ServerTestHarness):
    """Live-socket integration tests without a configured signing secret."""

    server_secret = ""

    def test_post_json_captured_and_logged_with_200_response(self) -> None:
        payload = b'{"event":"order.created","amount":42}'
        request = urllib.request.Request(
            f"{self.base_url}/webhooks/orders",
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Custom-Header": "alpha",
            },
        )
        with urllib.request.urlopen(request, timeout=5.0) as response:
            self.assertEqual(response.status, 200)
            self.assertIn("application/json", response.headers.get("Content-Type", ""))
            body = json.loads(response.read().decode("utf-8"))

        self.assertEqual(body["status"], "captured")
        self.assertEqual(body["id"], 1)
        self.assertEqual(body["method"], "POST")
        self.assertEqual(body["path"], "/webhooks/orders")
        self.assertEqual(body["signature_status"], SIGNATURE_UNVERIFIED)
        self.assertEqual(body["bytes"], len(payload))

        stored = self.storage.get_webhook(1)
        self.assertIsNotNone(stored)
        assert stored is not None
        self.assertEqual(stored.method, "POST")
        self.assertEqual(stored.path, "/webhooks/orders")
        self.assertEqual(stored.body, payload)
        self.assertEqual(stored.source_ip, "127.0.0.1")
        self.assertEqual(stored.signature_status, SIGNATURE_UNVERIFIED)
        self.assertEqual(stored.headers.get("X-Custom-Header"), "alpha")

        log_output = self.output.getvalue()
        self.assertIn("hookstash listening on", log_output)
        self.assertIn("#1", log_output)
        self.assertIn("/webhooks/orders", log_output)
        self.assertIn(SIGNATURE_UNVERIFIED, log_output)

    def test_multiple_http_methods_query_strings_and_binary_body(self) -> None:
        # GET with query string
        with urllib.request.urlopen(f"{self.base_url}/ping?source=health", timeout=5.0) as resp:
            self.assertEqual(resp.status, 200)

        # PUT with raw non-UTF-8 bytes
        raw_bytes = b"\x00\xfe\xffwebhook-binary"
        put_req = urllib.request.Request(
            f"{self.base_url}/binary",
            data=raw_bytes,
            method="PUT",
            headers={"Content-Type": "application/octet-stream"},
        )
        with urllib.request.urlopen(put_req, timeout=5.0) as resp:
            self.assertEqual(resp.status, 200)

        # HEAD returns 200 with empty wire body
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5.0)
        try:
            conn.request("HEAD", "/head-check")
            head_resp = conn.getresponse()
            head_body = head_resp.read()
            self.assertEqual(head_resp.status, 200)
            self.assertEqual(head_body, b"")
        finally:
            conn.close()

        records = self.storage.list_webhooks()
        self.assertEqual([r.method for r in records], ["HEAD", "PUT", "GET"])
        self.assertEqual(records[2].path, "/ping?source=health")
        self.assertEqual(records[1].body, raw_bytes)

    def test_chunked_transfer_encoding_and_invalid_content_length(self) -> None:
        # Valid Transfer-Encoding: chunked request over raw socket
        with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=5.0) as sock:
            raw_http = (
                b"POST /chunked HTTP/1.0\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"\r\n"
                b"5\r\nhello\r\n"
                b"6\r\n world\r\n"
                b"0\r\n\r\n"
            )
            sock.sendall(raw_http)
            response_bytes = sock.recv(4096)
        self.assertIn(b"200 OK", response_bytes)
        stored = self.storage.get_webhook(1)
        self.assertIsNotNone(stored)
        assert stored is not None
        self.assertEqual(stored.body, b"hello world")

        # Invalid Content-Length returns 400 JSON without storing a bogus row
        with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=5.0) as sock:
            sock.sendall(
                b"POST /bad HTTP/1.0\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: nope\r\n\r\n"
            )
            bad_response = sock.recv(4096)
        self.assertIn(b"400 Bad Request", bad_response)
        self.assertEqual(self.storage.count_webhooks(), 1)

    def test_concurrent_requests_captured_cleanly(self) -> None:
        def send_one(index: int) -> int:
            req = urllib.request.Request(
                f"{self.base_url}/concurrent/{index}",
                data=f'{{"idx":{index}}}'.encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return int(data["id"])

        with ThreadPoolExecutor(max_workers=8) as pool:
            ids = list(pool.map(send_one, range(20)))

        self.assertEqual(len(set(ids)), 20)
        self.assertEqual(self.storage.count_webhooks(), 20)


class TestWebhookServerWithVerification(_ServerTestHarness):
    """Live-socket integration tests verifying signatures via HOOKSTASH_SECRET."""

    server_secret = None

    def test_verifies_prefixed_raw_invalid_and_missing_signatures(self) -> None:
        secret = "live_test_secret"
        payload = b'{"action":"opened"}'
        sig_hex = compute_signature(payload, secret)

        with mock.patch.dict(os.environ, {ENV_SECRET: secret}):
            cases = [
                ("prefixed", {"X-Hub-Signature-256": f"sha256={sig_hex}"}, SIGNATURE_VERIFIED),
                ("raw_hex", {"X-Signature": sig_hex}, SIGNATURE_VERIFIED),
                ("invalid", {"X-Hub-Signature-256": "sha256=" + ("0" * 64)}, SIGNATURE_INVALID),
                ("missing", {"Content-Type": "application/json"}, SIGNATURE_MISSING),
            ]
            for idx, (label, extra_headers, expected_status) in enumerate(cases, start=1):
                req = urllib.request.Request(
                    f"{self.base_url}/hooks/{label}",
                    data=payload,
                    method="POST",
                    headers=extra_headers,
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    self.assertEqual(resp.status, 200)
                    body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["signature_status"], expected_status)
                record = self.storage.get_webhook(idx)
                self.assertIsNotNone(record)
                assert record is not None
                self.assertEqual(record.signature_status, expected_status)


if __name__ == "__main__":
    unittest.main()
