"""HTTP webhook replay client built on urllib.request."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import math
from pathlib import Path
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from hookstash.storage import WebhookRecord, WebhookStorage

DEFAULT_TIMEOUT = 10.0
DEFAULT_PREVIEW_CHARS = 512

HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


class ReplayError(RuntimeError):
    """Raised when a stored webhook cannot be replayed."""


class WebhookNotFoundError(ReplayError, LookupError):
    """Raised when the requested webhook ID does not exist in storage."""


@dataclass(frozen=True, slots=True)
class ReplayResult:
    """Outcome of replaying a stored webhook against a target HTTP endpoint."""

    webhook_id: int
    target_url: str
    method: str
    status_code: int
    reason: str
    response_headers: dict[str, str]
    response_body_preview: str
    response_bytes: int
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        """Convert the replay outcome into a JSON-serializable dictionary."""
        return {
            "webhook_id": self.webhook_id,
            "target_url": self.target_url,
            "method": self.method,
            "status_code": self.status_code,
            "reason": self.reason,
            "response_headers": dict(self.response_headers),
            "response_body_preview": self.response_body_preview,
            "response_bytes": self.response_bytes,
            "elapsed_ms": self.elapsed_ms,
        }


def validate_target_url(target_url: str) -> str:
    """Validate that target_url is a well-formed http:// or https:// URL."""
    if not isinstance(target_url, str) or not target_url.strip():
        raise ValueError("Target URL must not be empty.")
    cleaned = target_url.strip()
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(
            f"Target URL {target_url!r} must include http:// or https:// and a host."
        )
    return cleaned


def validate_timeout(timeout: float) -> float:
    """Validate that timeout is a finite strictly positive number of seconds."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError(f"Timeout must be a positive finite number; got {timeout!r}.")
    return float(timeout)


def parse_header_overrides(raw_headers: Sequence[str] | None) -> dict[str, str]:
    """Parse CLI '--header \"Key: Value\"' arguments into a header dictionary."""
    if not raw_headers:
        return {}

    parsed: dict[str, str] = {}
    for entry in raw_headers:
        if ":" not in entry:
            raise ValueError(
                f"Invalid header override {entry!r}; expected 'Key: Value' format."
            )
        raw_name, raw_value = entry.split(":", 1)
        name = raw_name.strip()
        value = raw_value.strip()
        if not name or any(ch.isspace() for ch in name):
            raise ValueError(f"Invalid HTTP header name in {entry!r}.")
        if "\r" in name or "\n" in name or "\r" in value or "\n" in value:
            raise ValueError("HTTP headers must not contain CR or LF characters.")

        existing_key = next((k for k in parsed if k.lower() == name.lower()), None)
        if existing_key is not None and existing_key != name:
            del parsed[existing_key]
        parsed[name] = value

    return parsed


def filter_request_headers(
    headers: Mapping[str, str],
    overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Strip hop-by-hop headers and apply case-insensitive header overrides."""
    blocked = set(HOP_BY_HOP_HEADERS)
    for key, value in headers.items():
        if str(key).lower() == "connection":
            for token in str(value).split(","):
                cleaned = token.strip().lower()
                if cleaned:
                    blocked.add(cleaned)

    filtered: dict[str, str] = {}
    lower_to_key: dict[str, str] = {}
    for key, value in headers.items():
        name = str(key)
        lower = name.lower()
        if lower in blocked:
            continue
        if lower in lower_to_key and lower_to_key[lower] != name:
            del filtered[lower_to_key[lower]]
        lower_to_key[lower] = name
        filtered[name] = str(value)

    if overrides:
        for key, value in overrides.items():
            name = str(key)
            lower = name.lower()
            existing = lower_to_key.get(lower)
            if existing is not None and existing != name:
                del filtered[existing]
            lower_to_key[lower] = name
            filtered[name] = str(value)

    return filtered


def _format_body_preview(body: bytes, max_chars: int) -> str:
    """Create a bounded text preview of an HTTP response body."""
    if not body or max_chars <= 0:
        return ""
    decoded = body.decode("utf-8", errors="replace")
    if len(decoded) <= max_chars:
        return decoded
    if max_chars <= 3:
        return decoded[:max_chars]
    return f"{decoded[: max_chars - 3]}..."


def _normalize_overrides(
    headers: Mapping[str, str] | Sequence[str] | None,
) -> dict[str, str]:
    """Normalize header overrides from either a mapping or 'Key: Value' sequence."""
    if headers is None:
        return {}
    if isinstance(headers, Mapping):
        return {str(k): str(v) for k, v in headers.items()}
    return parse_header_overrides(headers)


def replay_record(
    record: WebhookRecord,
    target_url: str,
    *,
    headers: Mapping[str, str] | Sequence[str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    preview_limit: int = DEFAULT_PREVIEW_CHARS,
) -> ReplayResult:
    """Replay a WebhookRecord to target_url and return the ReplayResult."""
    validated_url = validate_target_url(target_url)
    validated_timeout = validate_timeout(timeout)
    overrides = _normalize_overrides(headers)
    outbound_headers = filter_request_headers(record.headers, overrides)

    method = record.method.upper()
    if record.body:
        payload: bytes | None = record.body
    elif method in ("GET", "HEAD"):
        payload = None
    else:
        payload = b""

    request = urllib.request.Request(
        validated_url,
        data=payload,
        headers=outbound_headers,
        method=method,
    )

    started = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=validated_timeout) as response:
            raw_response = response.read()
            status_code = int(response.status)
            reason = str(getattr(response, "reason", "") or "")
            response_headers = {str(k): str(v) for k, v in response.headers.items()}
    except urllib.error.HTTPError as exc:
        try:
            raw_response = exc.read()
            status_code = int(exc.code)
            reason = str(exc.reason or "")
            response_headers = (
                {str(k): str(v) for k, v in exc.headers.items()}
                if exc.headers is not None
                else {}
            )
        finally:
            exc.close()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        detail = getattr(exc, "reason", exc)
        raise ReplayError(
            f"Failed to replay webhook #{record.id} to {validated_url}: {detail}"
        ) from exc

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return ReplayResult(
        webhook_id=record.id,
        target_url=validated_url,
        method=method,
        status_code=status_code,
        reason=reason,
        response_headers=response_headers,
        response_body_preview=_format_body_preview(raw_response, preview_limit),
        response_bytes=len(raw_response),
        elapsed_ms=elapsed_ms,
    )


def replay_webhook(
    webhook_id: int,
    target_url: str,
    *,
    storage: WebhookStorage | None = None,
    db_path: str | Path | None = None,
    headers: Mapping[str, str] | Sequence[str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    preview_limit: int = DEFAULT_PREVIEW_CHARS,
) -> ReplayResult:
    """Look up a webhook by ID in storage and replay it to target_url."""
    if storage is not None:
        record = storage.get_webhook(webhook_id)
        if record is None:
            raise WebhookNotFoundError(f"Webhook #{webhook_id} not found.")
        return replay_record(
            record,
            target_url,
            headers=headers,
            timeout=timeout,
            preview_limit=preview_limit,
        )

    with WebhookStorage(db_path) as active_storage:
        record = active_storage.get_webhook(webhook_id)
        if record is None:
            raise WebhookNotFoundError(f"Webhook #{webhook_id} not found.")
        return replay_record(
            record,
            target_url,
            headers=headers,
            timeout=timeout,
            preview_limit=preview_limit,
        )
