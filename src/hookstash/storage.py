"""SQLite WAL-mode persistence layer for captured HTTP webhooks."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any

ENV_DB_PATH = "HOOKSTASH_DB_PATH"
DEFAULT_DB_PATH = Path("~/.hookstash/webhooks.db")

SIGNATURE_VERIFIED = "verified"
SIGNATURE_INVALID = "invalid"
SIGNATURE_MISSING = "missing"
SIGNATURE_UNVERIFIED = "unverified"

SIGNATURE_STATUSES = frozenset(
    {
        SIGNATURE_VERIFIED,
        SIGNATURE_INVALID,
        SIGNATURE_MISSING,
        SIGNATURE_UNVERIFIED,
    }
)

_SCHEMA_SQL = (
    """
    CREATE TABLE IF NOT EXISTS webhooks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        headers TEXT NOT NULL,
        body BLOB NOT NULL,
        source_ip TEXT NOT NULL,
        signature_status TEXT NOT NULL DEFAULT 'unverified'
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_webhooks_path ON webhooks (path)",
    "CREATE INDEX IF NOT EXISTS idx_webhooks_timestamp ON webhooks (timestamp)",
)

_SELECT_COLUMNS = (
    "id, timestamp, method, path, headers, body, source_ip, signature_status"
)


def resolve_db_path(db_path: str | Path | None = None) -> Path | str:
    """Resolve the SQLite database path from argument, environment, or default."""
    if db_path is None:
        env_value = os.environ.get(ENV_DB_PATH, "").strip()
        target: str | Path = env_value if env_value else DEFAULT_DB_PATH
    else:
        if isinstance(db_path, str) and not db_path.strip():
            raise ValueError("Database path must not be empty.")
        target = db_path

    if str(target) == ":memory:":
        return ":memory:"

    return Path(target).expanduser()


def _normalize_body(body: bytes | bytearray | memoryview | str | None) -> bytes:
    """Coerce supported raw body inputs into bytes."""
    if body is None:
        return b""
    if isinstance(body, bytes):
        return body
    if isinstance(body, (bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        return body.encode("utf-8")
    raise TypeError(
        f"body must be bytes, bytearray, memoryview, str, or None; got {type(body).__name__}"
    )


def _escape_like(value: str) -> str:
    """Escape SQLite LIKE wildcard characters using backslash."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _build_path_filter(path: str | None) -> tuple[str, tuple[str, ...]]:
    """Build a parameterized WHERE clause for filtering webhooks by request path."""
    if path is None:
        return "", ()
    if "?" in path:
        return "WHERE path = ?", (path,)
    return "WHERE (path = ? OR path LIKE ? ESCAPE '\\')", (path, f"{_escape_like(path)}?%")


def _is_valid_positive_id(value: object) -> bool:
    """Return True when value is a strictly positive int (excluding bool)."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


@dataclass(frozen=True, slots=True)
class WebhookRecord:
    """Immutable representation of a captured HTTP webhook."""

    id: int
    timestamp: str
    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    source_ip: str
    signature_status: str

    def body_text(self, encoding: str = "utf-8", errors: str = "replace") -> str:
        """Decode the raw body bytes into text."""
        return self.body.decode(encoding, errors=errors)

    def body_json(self) -> Any:
        """Parse the raw UTF-8 body as JSON."""
        return json.loads(self.body.decode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        """Convert the record into a JSON-serializable dictionary."""
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "method": self.method,
            "path": self.path,
            "headers": dict(self.headers),
            "body": self.body_text(),
            "body_bytes": len(self.body),
            "source_ip": self.source_ip,
            "signature_status": self.signature_status,
        }


def _row_to_record(row: sqlite3.Row) -> WebhookRecord:
    """Map a SQLite row onto a WebhookRecord."""
    return WebhookRecord(
        id=int(row["id"]),
        timestamp=str(row["timestamp"]),
        method=str(row["method"]),
        path=str(row["path"]),
        headers=json.loads(row["headers"]),
        body=bytes(row["body"]),
        source_ip=str(row["source_ip"]),
        signature_status=str(row["signature_status"]),
    )


class WebhookStorage:
    """Thread-safe SQLite WAL-mode persistence layer for captured webhooks."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._db_path = resolve_db_path(db_path)
        self._is_memory = self._db_path == ":memory:"
        self._lock = threading.RLock()
        self._memory_conn: sqlite3.Connection | None = None

        if not self._is_memory:
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)

        self._initialize()

    @property
    def db_path(self) -> Path | str:
        """Return the resolved SQLite database path or ':memory:'."""
        return self._db_path

    def _open_connection(self) -> sqlite3.Connection:
        """Open a configured SQLite connection."""
        conn = sqlite3.connect(
            str(self._db_path),
            timeout=5.0,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _initialize(self) -> None:
        """Enable WAL mode (when file-backed) and ensure schema objects exist."""
        with self._lock:
            if self._is_memory:
                if self._memory_conn is None:
                    self._memory_conn = self._open_connection()
                with self._memory_conn:
                    for stmt in _SCHEMA_SQL:
                        self._memory_conn.execute(stmt)
                return

            conn = self._open_connection()
            try:
                # Set journal_mode outside an explicit transaction block.
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                with conn:
                    for stmt in _SCHEMA_SQL:
                        conn.execute(stmt)
            finally:
                conn.close()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a transactional SQLite connection and close file handles cleanly."""
        with self._lock:
            if self._is_memory:
                if self._memory_conn is None:
                    self._initialize()
                assert self._memory_conn is not None
                with self._memory_conn:
                    yield self._memory_conn
                return

            conn = self._open_connection()
            try:
                with conn:
                    yield conn
            finally:
                conn.close()

    def close(self) -> None:
        """Close any persistent in-memory database connection."""
        with self._lock:
            if self._memory_conn is not None:
                self._memory_conn.close()
                self._memory_conn = None

    def __enter__(self) -> WebhookStorage:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def get_journal_mode(self) -> str:
        """Return the active SQLite journal mode (e.g. 'wal')."""
        with self._connection() as conn:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row is not None else ""

    def save_webhook(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str] | None = None,
        body: bytes | bytearray | memoryview | str | None = b"",
        source_ip: str = "127.0.0.1",
        signature_status: str = SIGNATURE_UNVERIFIED,
        timestamp: str | None = None,
    ) -> WebhookRecord:
        """Persist a captured webhook and return the stored WebhookRecord."""
        if not isinstance(method, str) or not method.strip():
            raise ValueError("HTTP method must be a non-empty string.")
        normalized_method = method.strip().upper()

        if not isinstance(path, str) or not path.strip():
            raise ValueError("Request path must be a non-empty string.")

        headers_dict = (
            {str(key): str(value) for key, value in headers.items()}
            if headers is not None
            else {}
        )
        headers_json = json.dumps(headers_dict)
        raw_body = _normalize_body(body)
        normalized_ip = "" if source_ip is None else str(source_ip).strip()

        if not isinstance(signature_status, str):
            raise ValueError("signature_status must be a string.")
        normalized_status = signature_status.strip().lower()
        if normalized_status not in SIGNATURE_STATUSES:
            valid = ", ".join(sorted(SIGNATURE_STATUSES))
            raise ValueError(
                f"Invalid signature_status {signature_status!r}; expected one of: {valid}"
            )

        if timestamp is not None:
            if not isinstance(timestamp, str) or not timestamp.strip():
                raise ValueError("timestamp must be a non-empty ISO-8601 string.")
            recorded_at = timestamp
        else:
            recorded_at = datetime.now(timezone.utc).isoformat()

        with self._connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO webhooks (
                    timestamp,
                    method,
                    path,
                    headers,
                    body,
                    source_ip,
                    signature_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    recorded_at,
                    normalized_method,
                    path,
                    headers_json,
                    sqlite3.Binary(raw_body),
                    normalized_ip,
                    normalized_status,
                ),
            )
            if cursor.lastrowid is None:
                raise sqlite3.OperationalError("Failed to obtain inserted webhook ID.")
            record_id = int(cursor.lastrowid)

        return WebhookRecord(
            id=record_id,
            timestamp=recorded_at,
            method=normalized_method,
            path=path,
            headers=headers_dict,
            body=raw_body,
            source_ip=normalized_ip,
            signature_status=normalized_status,
        )

    def get_webhook(self, webhook_id: int) -> WebhookRecord | None:
        """Fetch a single captured webhook by ID, or None if not found."""
        if not _is_valid_positive_id(webhook_id):
            return None

        with self._connection() as conn:
            row = conn.execute(
                f"SELECT {_SELECT_COLUMNS} FROM webhooks WHERE id = ?",
                (webhook_id,),
            ).fetchone()
            return _row_to_record(row) if row is not None else None

    def list_webhooks(
        self,
        limit: int | None = 50,
        path: str | None = None,
        offset: int = 0,
    ) -> list[WebhookRecord]:
        """List captured webhooks ordered newest first, with optional path and limit."""
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0):
            raise ValueError("limit must be a positive integer or None.")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")

        where_sql, params = _build_path_filter(path)
        query_parts = [f"SELECT {_SELECT_COLUMNS} FROM webhooks"]
        if where_sql:
            query_parts.append(where_sql)
        query_parts.append("ORDER BY id DESC")

        query_params: list[Any] = list(params)
        if limit is not None:
            query_parts.append("LIMIT ?")
            query_params.append(limit)
            if offset > 0:
                query_parts.append("OFFSET ?")
                query_params.append(offset)
        elif offset > 0:
            query_parts.append("LIMIT -1 OFFSET ?")
            query_params.append(offset)

        sql = " ".join(query_parts)
        with self._connection() as conn:
            rows = conn.execute(sql, tuple(query_params)).fetchall()
            return [_row_to_record(row) for row in rows]

    def count_webhooks(self, path: str | None = None) -> int:
        """Count captured webhooks, optionally filtered by request path."""
        where_sql, params = _build_path_filter(path)
        sql = f"SELECT COUNT(*) FROM webhooks {where_sql}".strip()
        with self._connection() as conn:
            row = conn.execute(sql, params).fetchone()
            return int(row[0]) if row is not None else 0

    def delete_webhook(self, webhook_id: int) -> bool:
        """Delete a single webhook by ID and return whether a row was removed."""
        if not _is_valid_positive_id(webhook_id):
            return False

        with self._connection() as conn:
            cursor = conn.execute(
                "DELETE FROM webhooks WHERE id = ?",
                (webhook_id,),
            )
            return cursor.rowcount > 0

    def clear_webhooks(self) -> int:
        """Delete all stored webhooks and reset the ID sequence, returning rows deleted."""
        with self._connection() as conn:
            cursor = conn.execute("DELETE FROM webhooks")
            deleted = int(cursor.rowcount)
            has_sequence = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'"
            ).fetchone()
            if has_sequence is not None:
                conn.execute("DELETE FROM sqlite_sequence WHERE name = 'webhooks'")
            return deleted
