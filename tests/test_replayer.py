"""Unit and live-socket tests for HTTP webhook replaying."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from hookstash.replayer import (
    ReplayError,
    WebhookNotFoundError,
    filter_request_headers,
    parse_header_overrides,
    replay_record,
    replay_webhook,
    validate_target_url,
    validate_timeout,
)
from hookstash.storage import SIGNATURE_VERIFIED, WebhookRecord, WebhookStorage


class _RecordedTargetRequest:
    def __init__(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> None:
        self.method = method
        self.path = path
        self.headers = headers
        self.body = body


class _TargetServerFixture(unittest.TestCase):
    """Live local HTTP target server used to assert exact replayed requests."""

    def setUp(self) -> None:
        self.received: list[_RecordedTargetRequest] = []
        self.next_status = 200
        self.next_body = b'{"received":true}'
        self.next_headers: dict[str, str] = {"X-Target-Reply": "ok"}
        self.delay_seconds = 0.0

        fixture = self

        class _TargetHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _handle(self) -> None:
                if fixture.delay_seconds > 0:
                    time.sleep(fixture.delay_seconds)
                length_raw = self.headers.get("Content-Length")
                length = int(length_raw) if length_raw else 0
                body = self.rfile.read(length) if length > 0 else b""
                fixture.received.append(
                    _RecordedTargetRequest(
                        method=self.command,
                        path=self.path,
                        headers={k: v for k, v in self.headers.items()},
                        body=body,
                    )
                )
                try:
                    self.send_response(fixture.next_status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(fixture.next_body)))
                    for key, val in fixture.next_headers.items():
                        self.send_header(key, val)
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(fixture.next_body)
                except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                    return

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

            def do_PUT(self) -> None:
                self._handle()

            def do_PATCH(self) -> None:
                self._handle()

            def do_DELETE(self) -> None:
                self._handle()

            def do_HEAD(self) -> None:
                self._handle()

        self.target_server = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        self.target_server.daemon_threads = True
        self.thread = threading.Thread(
            target=self.target_server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.thread.start()
        self.target_url = f"http://127.0.0.1:{self.target_server.server_port}/target"

    def tearDown(self) -> None:
        self.target_server.shutdown()
        self.target_server.server_close()
        self.thread.join(timeout=5.0)


class TestReplayerHelpers(unittest.TestCase):
    """Validate URL checks, timeout checks, and header filtering/overrides."""

    def test_validate_target_url(self) -> None:
        self.assertEqual(
            validate_target_url(" http://localhost:3000/webhook "),
            "http://localhost:3000/webhook",
        )
        self.assertEqual(
            validate_target_url("https://example.com/hook?a=1"),
            "https://example.com/hook?a=1",
        )
        for bad in ("", "   ", "localhost:3000/hook", "file:///etc/passwd", "ftp://host/x"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_target_url(bad)

    def test_validate_timeout(self) -> None:
        self.assertEqual(validate_timeout(5), 5.0)
        self.assertEqual(validate_timeout(0.25), 0.25)
        for bad in (0, -1, True, float("nan"), float("inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_timeout(bad)  # type: ignore[arg-type]

    def test_parse_header_overrides_and_validation(self) -> None:
        parsed = parse_header_overrides(
            [
                "X-Test: one",
                "x-test: two",
                "X-Empty:",
            ]
        )
        self.assertEqual(parsed, {"x-test": "two", "X-Empty": ""})

        for bad in ("MissingColon", ": no-name", "Bad Name: val", "X-Bad: a\r\nb"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_header_overrides([bad])

    def test_filter_request_headers_strips_hop_by_hop_and_applies_overrides(self) -> None:
        original = {
            "Host": "evil.example.com",
            "Content-Length": "999",
            "Connection": "keep-alive, X-Hop-Custom",
            "X-Hop-Custom": "drop-me",
            "Transfer-Encoding": "chunked",
            "Content-Type": "application/json",
            "X-Hub-Signature-256": "sha256=abc",
        }
        result = filter_request_headers(
            original,
            overrides={"content-type": "application/cloudevents+json", "X-Replay": "1"},
        )
        self.assertEqual(
            result,
            {
                "X-Hub-Signature-256": "sha256=abc",
                "content-type": "application/cloudevents+json",
                "X-Replay": "1",
            },
        )


class TestReplayExecution(_TargetServerFixture):
    """Live HTTP replay integration tests against a local target server."""

    def test_replay_webhook_forwards_method_body_safe_headers_and_overrides(self) -> None:
        raw_payload = b'{"event":"invoice.paid","amount":1999}'
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "webhooks.db"
            with WebhookStorage(db_path) as storage:
                saved = storage.save_webhook(
                    method="POST",
                    path="/original",
                    headers={
                        "Host": "captured.local:8787",
                        "Content-Length": "12345",
                        "Connection": "close",
                        "Content-Type": "application/json",
                        "X-Hub-Signature-256": "sha256=deadbeef",
                        "User-Agent": "HookSender/2.0",
                    },
                    body=raw_payload,
                    signature_status=SIGNATURE_VERIFIED,
                )

            result = replay_webhook(
                saved.id,
                self.target_url,
                db_path=db_path,
                headers=["X-Replayed-By: hookstash", "user-agent: CustomReplay/1.0"],
            )

        self.assertEqual(result.webhook_id, 1)
        self.assertEqual(result.target_url, self.target_url)
        self.assertEqual(result.method, "POST")
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.response_headers.get("X-Target-Reply"), "ok")
        self.assertEqual(result.response_body_preview, '{"received":true}')
        self.assertEqual(result.response_bytes, len(self.next_body))
        self.assertGreaterEqual(result.elapsed_ms, 0.0)
        self.assertEqual(result.to_dict()["status_code"], 200)

        self.assertEqual(len(self.received), 1)
        req = self.received[0]
        self.assertEqual(req.method, "POST")
        self.assertEqual(req.body, raw_payload)
        lower_headers = {k.lower(): v for k, v in req.headers.items()}
        self.assertEqual(lower_headers["host"], f"127.0.0.1:{self.target_server.server_port}")
        self.assertEqual(lower_headers["content-length"], str(len(raw_payload)))
        self.assertEqual(lower_headers["x-hub-signature-256"], "sha256=deadbeef")
        self.assertEqual(lower_headers["x-replayed-by"], "hookstash")
        self.assertEqual(lower_headers["user-agent"], "CustomReplay/1.0")

    def test_replay_handles_http_error_status_and_preview_truncation(self) -> None:
        self.next_status = 502
        self.next_body = b"Bad gateway: " + (b"x" * 200)
        record = WebhookRecord(
            id=7,
            timestamp="2026-11-28T00:00:00+00:00",
            method="PUT",
            path="/fail",
            headers={"Content-Type": "application/octet-stream"},
            body=b"\x00\xff\xfe",
            source_ip="127.0.0.1",
            signature_status="unverified",
        )
        result = replay_record(record, self.target_url, preview_limit=30)
        self.assertEqual(result.status_code, 502)
        self.assertEqual(result.response_bytes, len(self.next_body))
        self.assertEqual(len(result.response_body_preview), 30)
        self.assertTrue(result.response_body_preview.endswith("..."))
        self.assertEqual(self.received[0].body, b"\x00\xff\xfe")

    def test_replay_get_and_empty_post(self) -> None:
        get_rec = WebhookRecord(
            id=1,
            timestamp="2026-11-28T00:00:00+00:00",
            method="GET",
            path="/health",
            headers={},
            body=b"",
            source_ip="127.0.0.1",
            signature_status="unverified",
        )
        post_empty_rec = WebhookRecord(
            id=2,
            timestamp="2026-11-28T00:00:00+00:00",
            method="POST",
            path="/empty",
            headers={},
            body=b"",
            source_ip="127.0.0.1",
            signature_status="unverified",
        )
        r1 = replay_record(get_rec, self.target_url)
        r2 = replay_record(post_empty_rec, self.target_url)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(self.received[0].method, "GET")
        self.assertEqual(self.received[1].method, "POST")
        self.assertEqual(self.received[1].body, b"")

    def test_replay_errors_for_missing_id_timeout_and_unreachable_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "webhooks.db"
            with WebhookStorage(db_path) as storage:
                rec = storage.save_webhook("POST", "/timeout", body=b"{}")
                with self.assertRaises(WebhookNotFoundError):
                    replay_webhook(999, self.target_url, storage=storage)

        self.delay_seconds = 0.4
        with self.assertRaises(ReplayError):
            replay_record(rec, self.target_url, timeout=0.05)

        self.delay_seconds = 0.0
        # Shut down target server to guarantee connection refusal
        closed_url = self.target_url
        self.target_server.shutdown()
        self.target_server.server_close()
        self.thread.join(timeout=5.0)
        with self.assertRaises(ReplayError):
            replay_record(rec, closed_url, timeout=1.0)


if __name__ == "__main__":
    unittest.main()
