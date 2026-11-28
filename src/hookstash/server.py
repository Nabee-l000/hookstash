"""Lightweight multi-threaded HTTP server for capturing incoming webhooks."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.client import HTTPMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import threading
from typing import TextIO

from hookstash.storage import WebhookRecord, WebhookStorage
from hookstash.verifier import ENV_SECRET, resolve_secret, verify_signature

ENV_HOST = "HOOKSTASH_HOST"
ENV_PORT = "HOOKSTASH_PORT"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787

_TABLE_HEADER = (
    f"{'ID':<6}  {'TIME (UTC)':<19}  {'METHOD':<6}  "
    f"{'PATH':<26}  {'SOURCE IP':<15}  {'SIZE':>8}  {'SIGNATURE':<10}"
)
_TABLE_RULE = (
    f"{'-' * 6}  {'-' * 19}  {'-' * 6}  "
    f"{'-' * 26}  {'-' * 15}  {'-' * 8}  {'-' * 10}"
)


def resolve_listen_address(
    host: str | None = None,
    port: int | None = None,
) -> tuple[str, int]:
    """Resolve listener host and port from explicit arguments or environment."""
    resolved_host = (
        host.strip()
        if host is not None
        else os.environ.get(ENV_HOST, "").strip() or DEFAULT_HOST
    )
    if not resolved_host:
        raise ValueError("Host must not be empty.")

    if port is None:
        env_port = os.environ.get(ENV_PORT, "").strip()
        if env_port:
            try:
                resolved_port = int(env_port)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid {ENV_PORT} value {env_port!r}: expected an integer."
                ) from exc
        else:
            resolved_port = DEFAULT_PORT
    else:
        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError("Port must be an integer.")
        resolved_port = port

    if resolved_port < 0 or resolved_port > 65535:
        raise ValueError(f"Port must be between 0 and 65535; got {resolved_port}.")

    return resolved_host, resolved_port


def _extract_headers(headers: HTTPMessage) -> dict[str, str]:
    """Extract HTTP headers into a dict, combining duplicate header values."""
    collected: dict[str, list[str]] = {}
    canonical_names: dict[str, str] = {}
    for name, value in headers.items():
        lower = name.lower()
        if lower not in canonical_names:
            canonical_names[lower] = name
            collected[lower] = []
        collected[lower].append(value)
    return {
        canonical_names[lower]: ", ".join(values)
        for lower, values in collected.items()
    }


def _truncate(text: str, width: int) -> str:
    """Truncate text to width characters using an ellipsis when needed."""
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return f"{text[: width - 3]}..."


def _format_timestamp(iso_timestamp: str) -> str:
    """Format an ISO-8601 timestamp into a compact UTC display string."""
    try:
        parsed = datetime.fromisoformat(iso_timestamp)
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc)
        return parsed.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return _truncate(iso_timestamp, 19)


def _format_size(num_bytes: int) -> str:
    """Format byte counts concisely for terminal table output."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.1f} MB"


def format_webhook_row(record: WebhookRecord) -> str:
    """Format a captured WebhookRecord as one aligned terminal table row."""
    return (
        f"{f'#{record.id}':<6}  "
        f"{_format_timestamp(record.timestamp):<19}  "
        f"{_truncate(record.method, 6):<6}  "
        f"{_truncate(record.path, 26):<26}  "
        f"{_truncate(record.source_ip or '-', 15):<15}  "
        f"{_format_size(len(record.body)):>8}  "
        f"{record.signature_status:<10}"
    )


def format_table_header() -> str:
    """Return the aligned terminal table header and separator rule."""
    return f"{_TABLE_HEADER}\n{_TABLE_RULE}"


def format_startup_banner(server: WebhookHTTPServer) -> str:
    """Build the startup banner and table header for the listener."""
    host, port = server.server_address[:2]
    secret_configured = resolve_secret(server.secret) is not None
    sig_mode = (
        f"enabled ({ENV_SECRET})"
        if secret_configured and server.secret is None
        else "enabled (explicit secret)"
        if secret_configured
        else "disabled (set HOOKSTASH_SECRET to enable)"
    )
    lines = [
        f"hookstash listening on http://{host}:{port}",
        f"Database: {server.storage.db_path}",
        f"Signature verification: {sig_mode}",
        "",
        format_table_header(),
    ]
    return "\n".join(lines)


class _BodyReadError(Exception):
    """Raised when an incoming HTTP request body is malformed."""


def _read_chunked_body(rfile) -> bytes:
    """Decode an HTTP Transfer-Encoding: chunked request body."""
    chunks: list[bytes] = []
    while True:
        size_line = rfile.readline(65537)
        if not size_line:
            raise _BodyReadError("Unexpected EOF while reading chunk size.")
        chunk_header = size_line.split(b";", 1)[0].strip()
        try:
            chunk_size = int(chunk_header, 16)
        except ValueError as exc:
            raise _BodyReadError("Invalid chunk size in chunked body.") from exc
        if chunk_size < 0:
            raise _BodyReadError("Negative chunk size in chunked body.")
        if chunk_size == 0:
            # Consume trailing headers until blank line.
            while True:
                trailer = rfile.readline(65537)
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            break

        data = rfile.read(chunk_size)
        if len(data) != chunk_size:
            raise _BodyReadError("Unexpected EOF inside chunked body.")
        chunks.append(data)

        crlf = rfile.readline(4)
        if crlf not in (b"\r\n", b"\n"):
            raise _BodyReadError("Missing CRLF after chunk payload.")
    return b"".join(chunks)


class WebhookHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server holding shared WebhookStorage and verification config."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        storage: WebhookStorage,
        *,
        secret: str | bytes | None = None,
        output: TextIO | None = None,
        owns_storage: bool = False,
    ) -> None:
        self.storage = storage
        self.secret = secret
        self.output = output
        self._owns_storage = owns_storage
        self._print_lock = threading.Lock()
        super().__init__(server_address, WebhookRequestHandler)

    def write_line(self, text: str) -> None:
        """Write output safely across worker threads."""
        stream = self.output if self.output is not None else sys.stdout
        with self._print_lock:
            stream.write(text + "\n")
            stream.flush()

    def server_close(self) -> None:
        """Close the HTTP socket and owned storage resources."""
        try:
            super().server_close()
        finally:
            if self._owns_storage:
                self.storage.close()


class WebhookRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler that captures, verifies, stores, and logs webhooks."""

    server: WebhookHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: object) -> None:
        """Suppress default stderr request logging in favor of clean table output."""

    def _read_request_body(self) -> bytes:
        transfer_encoding = self.headers.get("Transfer-Encoding", "").lower()
        if "chunked" in transfer_encoding:
            return _read_chunked_body(self.rfile)

        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return b""

        try:
            content_length = int(raw_length.strip())
        except ValueError as exc:
            raise _BodyReadError("Invalid Content-Length header.") from exc

        if content_length < 0:
            raise _BodyReadError("Negative Content-Length header.")
        if content_length == 0:
            return b""

        body = self.rfile.read(content_length)
        if len(body) != content_length:
            raise _BodyReadError("Incomplete request body received.")
        return body

    def _send_json(
        self,
        status_code: int,
        payload: dict[str, object],
        *,
        send_body: bool = True,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        if send_body:
            self.wfile.write(encoded)

    def _handle_webhook(self, *, send_body: bool = True) -> None:
        try:
            body = self._read_request_body()
        except _BodyReadError as exc:
            self._send_json(400, {"error": str(exc)}, send_body=send_body)
            return

        headers = _extract_headers(self.headers)
        source_ip = self.client_address[0] if self.client_address else ""
        verification = verify_signature(body, headers, secret=self.server.secret)

        record = self.server.storage.save_webhook(
            method=self.command,
            path=self.path,
            headers=headers,
            body=body,
            source_ip=source_ip,
            signature_status=verification.status,
        )

        self.server.write_line(format_webhook_row(record))
        self._send_json(
            200,
            {
                "status": "captured",
                "id": record.id,
                "timestamp": record.timestamp,
                "method": record.method,
                "path": record.path,
                "signature_status": record.signature_status,
                "bytes": len(record.body),
            },
            send_body=send_body,
            extra_headers={"X-Hookstash-Id": str(record.id)},
        )

    def do_GET(self) -> None:
        self._handle_webhook(send_body=True)

    def do_POST(self) -> None:
        self._handle_webhook(send_body=True)

    def do_PUT(self) -> None:
        self._handle_webhook(send_body=True)

    def do_PATCH(self) -> None:
        self._handle_webhook(send_body=True)

    def do_DELETE(self) -> None:
        self._handle_webhook(send_body=True)

    def do_OPTIONS(self) -> None:
        self._handle_webhook(send_body=True)

    def do_HEAD(self) -> None:
        self._handle_webhook(send_body=False)


def create_server(
    host: str | None = None,
    port: int | None = None,
    *,
    db_path: str | Path | None = None,
    storage: WebhookStorage | None = None,
    secret: str | bytes | None = None,
    output: TextIO | None = None,
) -> WebhookHTTPServer:
    """Create and bind a configured WebhookHTTPServer instance."""
    resolved_host, resolved_port = resolve_listen_address(host, port)
    owns_storage = storage is None
    active_storage = storage if storage is not None else WebhookStorage(db_path)

    try:
        return WebhookHTTPServer(
            (resolved_host, resolved_port),
            active_storage,
            secret=secret,
            output=output,
            owns_storage=owns_storage,
        )
    except Exception:
        if owns_storage:
            active_storage.close()
        raise


def serve_forever(
    host: str | None = None,
    port: int | None = None,
    *,
    db_path: str | Path | None = None,
    storage: WebhookStorage | None = None,
    secret: str | bytes | None = None,
    output: TextIO | None = None,
) -> None:
    """Start the HTTP webhook listener and block until interrupted."""
    server = create_server(
        host,
        port,
        db_path=db_path,
        storage=storage,
        secret=secret,
        output=output,
    )
    try:
        server.write_line(format_startup_banner(server))
        server.serve_forever()
    except KeyboardInterrupt:
        server.write_line("\nShutting down hookstash listener.")
    finally:
        server.server_close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m hookstash.server",
        description="Start the hookstash local HTTP webhook listener.",
    )
    parser.add_argument(
        "--host",
        default=None,
        help=f"Host interface to bind (default: ${ENV_HOST} or {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help=f"Port to listen on (default: ${ENV_PORT} or {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--db",
        dest="db_path",
        default=None,
        help="Path to SQLite database file (default: $HOOKSTASH_DB_PATH or ~/.hookstash/webhooks.db)",
    )
    parser.add_argument(
        "--secret",
        default=None,
        help=f"HMAC-SHA256 shared secret (default: ${ENV_SECRET})",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for running the HTTP listener module directly."""
    args = _build_parser().parse_args(argv)
    serve_forever(
        host=args.host,
        port=args.port,
        db_path=args.db_path,
        secret=args.secret,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
