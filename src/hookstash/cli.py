"""Command-line interface for hookstash."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from hookstash import __version__
from hookstash.replayer import (
    DEFAULT_TIMEOUT,
    ReplayError,
    ReplayResult,
    replay_webhook,
)
from hookstash.server import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    ENV_HOST,
    ENV_PORT,
    format_table_header,
    format_webhook_row,
    serve_forever,
)
from hookstash.storage import WebhookRecord, WebhookStorage
from hookstash.verifier import ENV_SECRET


def _format_inspect_body(record: WebhookRecord) -> str:
    """Format a webhook payload for human inspection, pretty-printing valid JSON."""
    if not record.body:
        return "(empty)"
    try:
        text = record.body.decode("utf-8")
    except UnicodeDecodeError:
        preview = record.body[:64].hex(" ")
        suffix = " ..." if len(record.body) > 64 else ""
        return f"(binary payload, {len(record.body)} bytes)\n{preview}{suffix}"

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return text
    return json.dumps(parsed, indent=2)


def _record_to_inspect_dict(record: WebhookRecord) -> dict[str, Any]:
    """Serialize a WebhookRecord for 'inspect --json', parsing JSON bodies."""
    payload: dict[str, Any] = {
        "id": record.id,
        "timestamp": record.timestamp,
        "method": record.method,
        "path": record.path,
        "source_ip": record.source_ip,
        "signature_status": record.signature_status,
        "headers": dict(record.headers),
        "body_bytes": len(record.body),
    }
    try:
        decoded = record.body.decode("utf-8")
        try:
            payload["body"] = json.loads(decoded)
        except json.JSONDecodeError:
            payload["body"] = decoded
    except UnicodeDecodeError:
        payload["body"] = None
        payload["body_hex"] = record.body.hex()
    return payload


def _format_replay_output(result: ReplayResult) -> str:
    """Format a ReplayResult for readable terminal display."""
    status_line = (
        f"{result.status_code} {result.reason}".strip()
        if result.reason
        else str(result.status_code)
    )
    lines = [
        f"Replayed webhook #{result.webhook_id} -> {result.method} {result.target_url}",
        f"Status  : {status_line}",
        f"Latency : {result.elapsed_ms:.2f} ms",
        f"Size    : {result.response_bytes} bytes",
    ]
    if result.response_headers:
        lines.append("")
        lines.append("Response Headers:")
        lines.append(json.dumps(result.response_headers, indent=2))
    lines.append("")
    lines.append("Response Body Preview:")
    lines.append(result.response_body_preview or "(empty)")
    return "\n".join(lines)


def _cmd_listen(args: argparse.Namespace) -> int:
    serve_forever(
        host=args.host,
        port=args.port,
        db_path=args.db_path,
        secret=args.secret,
        output=sys.stdout,
    )
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    with WebhookStorage(args.db_path) as storage:
        records = storage.list_webhooks(limit=args.limit, path=args.path)

    if args.as_json:
        sys.stdout.write(json.dumps([record.to_dict() for record in records], indent=2) + "\n")
        return 0

    if not records:
        if args.path:
            sys.stdout.write(f"No captured webhooks found for path {args.path!r}.\n")
        else:
            sys.stdout.write("No captured webhooks found.\n")
        return 0

    sys.stdout.write(format_table_header() + "\n")
    for record in records:
        sys.stdout.write(format_webhook_row(record) + "\n")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    with WebhookStorage(args.db_path) as storage:
        record = storage.get_webhook(args.id)

    if record is None:
        sys.stderr.write(f"Error: Webhook #{args.id} not found.\n")
        return 1

    if args.as_json:
        sys.stdout.write(json.dumps(_record_to_inspect_dict(record), indent=2) + "\n")
        return 0

    headers_block = json.dumps(record.headers, indent=2) if record.headers else "{}"
    lines = [
        f"Webhook #{record.id}",
        f"Timestamp : {record.timestamp}",
        f"Method    : {record.method}",
        f"Path      : {record.path}",
        f"Source IP : {record.source_ip or '-'}",
        f"Signature : {record.signature_status}",
        f"Body Size : {len(record.body)} bytes",
        "",
        "Headers:",
        headers_block,
        "",
        "Body:",
        _format_inspect_body(record),
    ]
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    result = replay_webhook(
        args.id,
        args.target,
        db_path=args.db_path,
        headers=args.headers,
        timeout=args.timeout,
    )
    if args.as_json:
        sys.stdout.write(json.dumps(result.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(_format_replay_output(result) + "\n")
    return 0


def _cmd_clear(args: argparse.Namespace) -> int:
    with WebhookStorage(args.db_path) as storage:
        total = storage.count_webhooks()
        if total == 0:
            sys.stdout.write("No stored webhooks to clear.\n")
            return 0

        if not args.yes:
            sys.stdout.write(
                f"Clear all {total} captured webhook(s) from {storage.db_path}? [y/N]: "
            )
            sys.stdout.flush()
            answer = sys.stdin.readline()
            if not answer:
                sys.stderr.write(
                    "\nAborted: confirmation required (pass --yes to skip prompt).\n"
                )
                return 1
            if answer.strip().lower() not in ("y", "yes"):
                sys.stdout.write("Aborted.\n")
                return 0

        deleted = storage.clear_webhooks()

    sys.stdout.write(f"Cleared {deleted} captured webhook(s).\n")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hookstash",
        description="Capture, verify, inspect, and replay local HTTP webhooks.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # listen
    listen_parser = subparsers.add_parser(
        "listen",
        help="Start the local HTTP webhook listener.",
    )
    listen_parser.add_argument(
        "--host",
        default=None,
        help=f"Host interface to bind (default: ${ENV_HOST} or {DEFAULT_HOST})",
    )
    listen_parser.add_argument(
        "--port",
        type=int,
        default=None,
        help=f"Port to listen on (default: ${ENV_PORT} or {DEFAULT_PORT})",
    )
    listen_parser.add_argument(
        "--db",
        dest="db_path",
        default=None,
        help="Path to SQLite database file (default: $HOOKSTASH_DB_PATH or ~/.hookstash/webhooks.db)",
    )
    listen_parser.add_argument(
        "--secret",
        default=None,
        help=f"HMAC-SHA256 shared secret (default: ${ENV_SECRET})",
    )
    listen_parser.set_defaults(handler=_cmd_listen)

    # list
    list_parser = subparsers.add_parser(
        "list",
        help="List captured webhooks.",
    )
    list_parser.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Maximum number of webhooks to show (default: 50)",
    )
    list_parser.add_argument(
        "--path",
        default=None,
        help="Filter webhooks by request path (e.g. /webhooks/stripe)",
    )
    list_parser.add_argument(
        "--db",
        dest="db_path",
        default=None,
        help="Path to SQLite database file",
    )
    list_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output results as JSON",
    )
    list_parser.set_defaults(handler=_cmd_list)

    # inspect
    inspect_parser = subparsers.add_parser(
        "inspect",
        help="Inspect headers and body for a captured webhook by ID.",
    )
    inspect_parser.add_argument(
        "id",
        type=int,
        help="Webhook ID to inspect",
    )
    inspect_parser.add_argument(
        "--db",
        dest="db_path",
        default=None,
        help="Path to SQLite database file",
    )
    inspect_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output record as JSON",
    )
    inspect_parser.set_defaults(handler=_cmd_inspect)

    # replay
    replay_parser = subparsers.add_parser(
        "replay",
        help="Replay a stored webhook by ID to a target URL.",
    )
    replay_parser.add_argument(
        "id",
        type=int,
        help="Webhook ID to replay",
    )
    replay_parser.add_argument(
        "--target",
        required=True,
        help="Destination HTTP/HTTPS URL (e.g. http://localhost:3000/webhook)",
    )
    replay_parser.add_argument(
        "--header",
        action="append",
        dest="headers",
        default=None,
        help="Override or add an HTTP header ('Key: Value'), repeatable",
    )
    replay_parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Request timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    replay_parser.add_argument(
        "--db",
        dest="db_path",
        default=None,
        help="Path to SQLite database file",
    )
    replay_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output replay result as JSON",
    )
    replay_parser.set_defaults(handler=_cmd_replay)

    # clear
    clear_parser = subparsers.add_parser(
        "clear",
        help="Delete all stored webhooks from the database.",
    )
    clear_parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Skip the confirmation prompt",
    )
    clear_parser.add_argument(
        "--db",
        dest="db_path",
        default=None,
        help="Path to SQLite database file",
    )
    clear_parser.set_defaults(handler=_cmd_clear)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for hookstash."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        return int(args.handler(args))
    except (ReplayError, ValueError, OSError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
