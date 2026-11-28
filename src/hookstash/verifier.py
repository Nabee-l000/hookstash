"""Constant-time HMAC-SHA256 webhook signature verification."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import os

from hookstash.storage import (
    SIGNATURE_INVALID,
    SIGNATURE_MISSING,
    SIGNATURE_UNVERIFIED,
    SIGNATURE_VERIFIED,
)

ENV_SECRET = "HOOKSTASH_SECRET"

DEFAULT_SIGNATURE_HEADERS: tuple[str, ...] = (
    "X-Hub-Signature-256",
    "X-Signature-256",
    "X-Webhook-Signature",
    "X-Signature",
    "Webhook-Signature",
)


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Outcome of verifying a webhook request payload signature."""

    status: str
    valid: bool
    header_name: str | None
    reason: str


def _to_bytes(value: bytes | bytearray | memoryview | str, label: str) -> bytes:
    """Convert raw payload or secret values to bytes."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    raise TypeError(
        f"{label} must be bytes, bytearray, memoryview, or str; got {type(value).__name__}"
    )


def resolve_secret(secret: str | bytes | None = None) -> bytes | None:
    """Resolve the shared secret from an explicit value or HOOKSTASH_SECRET."""
    if secret is None:
        raw_secret: str | bytes = os.environ.get(ENV_SECRET, "")
    else:
        raw_secret = secret

    secret_bytes = _to_bytes(raw_secret, "secret")
    return secret_bytes if secret_bytes else None


def compute_signature(
    payload: bytes | bytearray | memoryview | str,
    secret: str | bytes,
    *,
    prefix: bool = False,
) -> str:
    """Compute an HMAC-SHA256 hex digest (optionally prefixed with 'sha256=')."""
    secret_bytes = _to_bytes(secret, "secret")
    if not secret_bytes:
        raise ValueError("Secret must not be empty when computing a signature.")
    payload_bytes = _to_bytes(payload, "payload")
    digest = hmac.new(secret_bytes, payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}" if prefix else digest


def _find_signature_header(
    headers: Mapping[str, str] | None,
    header_names: Sequence[str],
) -> tuple[str | None, str | None]:
    """Locate the first matching non-empty signature header (case-insensitive)."""
    if not headers:
        return None, None

    by_lower: dict[str, tuple[str, str]] = {}
    for key, value in headers.items():
        lower_key = str(key).lower()
        if lower_key not in by_lower:
            by_lower[lower_key] = (str(key), str(value))

    for candidate in header_names:
        match = by_lower.get(candidate.lower())
        if match is not None and match[1].strip():
            return match[0], match[1].strip()

    return None, None


def _extract_hex_digest(raw_signature: str) -> str | None:
    """Parse 'sha256=<hex>' or raw '<hex>' signature formats into lowercase hex."""
    cleaned = raw_signature.strip()
    if not cleaned:
        return None

    if "=" in cleaned:
        scheme, digest = cleaned.split("=", 1)
        if scheme.strip().lower() != "sha256":
            return None
        candidate = digest.strip().lower()
    else:
        candidate = cleaned.lower()

    if len(candidate) != 64:
        return None

    try:
        candidate.encode("ascii")
        int(candidate, 16)
    except (UnicodeEncodeError, ValueError):
        return None

    return candidate


def verify_signature(
    payload: bytes | bytearray | memoryview | str,
    headers: Mapping[str, str] | None = None,
    *,
    secret: str | bytes | None = None,
    signature: str | None = None,
    signature_headers: Sequence[str] | None = None,
) -> VerificationResult:
    """Verify an incoming webhook payload using constant-time HMAC-SHA256 comparison."""
    secret_bytes = resolve_secret(secret)
    header_candidates = signature_headers or DEFAULT_SIGNATURE_HEADERS

    if signature is not None:
        header_name: str | None = None
        raw_signature: str | None = signature.strip() or None
    else:
        header_name, raw_signature = _find_signature_header(headers, header_candidates)

    if secret_bytes is None:
        return VerificationResult(
            status=SIGNATURE_UNVERIFIED,
            valid=False,
            header_name=header_name,
            reason="No verification secret configured.",
        )

    if raw_signature is None:
        return VerificationResult(
            status=SIGNATURE_MISSING,
            valid=False,
            header_name=None,
            reason="No signature header found in request.",
        )

    payload_bytes = _to_bytes(payload, "payload")
    expected_digest = hmac.new(secret_bytes, payload_bytes, hashlib.sha256).hexdigest()
    provided_digest = _extract_hex_digest(raw_signature)

    if provided_digest is None:
        # Keep failure path consistent with constant-time digest comparison.
        hmac.compare_digest(expected_digest.encode("ascii"), b"")
        return VerificationResult(
            status=SIGNATURE_INVALID,
            valid=False,
            header_name=header_name,
            reason="Malformed or unsupported HMAC-SHA256 signature format.",
        )

    is_match = hmac.compare_digest(
        expected_digest.encode("ascii"),
        provided_digest.encode("ascii"),
    )
    if is_match:
        return VerificationResult(
            status=SIGNATURE_VERIFIED,
            valid=True,
            header_name=header_name,
            reason="HMAC-SHA256 signature verified.",
        )

    return VerificationResult(
        status=SIGNATURE_INVALID,
        valid=False,
        header_name=header_name,
        reason="HMAC-SHA256 signature mismatch.",
    )
