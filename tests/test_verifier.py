"""Unit tests for constant-time HMAC-SHA256 webhook signature verification."""

from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from hookstash.storage import (
    SIGNATURE_INVALID,
    SIGNATURE_MISSING,
    SIGNATURE_UNVERIFIED,
    SIGNATURE_VERIFIED,
)
from hookstash.verifier import (
    ENV_SECRET,
    compute_signature,
    resolve_secret,
    verify_signature,
)


class TestComputeAndResolveSecret(unittest.TestCase):
    """Verify HMAC-SHA256 digest computation and secret resolution rules."""

    def test_compute_signature_raw_and_prefixed(self) -> None:
        payload = b'{"event":"invoice.paid"}'
        secret = "super-secret"
        expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()

        self.assertEqual(compute_signature(payload, secret), expected)
        self.assertEqual(compute_signature(payload, secret, prefix=True), f"sha256={expected}")
        self.assertEqual(compute_signature(payload.decode("utf-8"), secret.encode("utf-8")), expected)

    def test_compute_signature_rejects_empty_secret(self) -> None:
        with self.assertRaises(ValueError):
            compute_signature(b"{}", "")
        with self.assertRaises(ValueError):
            compute_signature(b"{}", b"")

    def test_resolve_secret_precedence(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(ENV_SECRET, None)
            self.assertIsNone(resolve_secret())

        with mock.patch.dict(os.environ, {ENV_SECRET: ""}):
            self.assertIsNone(resolve_secret())

        with mock.patch.dict(os.environ, {ENV_SECRET: "from-env"}):
            self.assertEqual(resolve_secret(), b"from-env")
            self.assertEqual(resolve_secret("explicit"), b"explicit")
            self.assertIsNone(resolve_secret(""))


class TestVerifySignature(unittest.TestCase):
    """Verify constant-time signature validation across supported formats."""

    def setUp(self) -> None:
        self.secret = "whsec_test_123"
        self.payload = b'{"id":"evt_1","type":"push"}'
        self.raw_hex = compute_signature(self.payload, self.secret)
        self.prefixed = f"sha256={self.raw_hex}"

    def test_valid_x_hub_signature_256_prefixed(self) -> None:
        result = verify_signature(
            self.payload,
            {"X-Hub-Signature-256": self.prefixed},
            secret=self.secret,
        )
        self.assertTrue(result.valid)
        self.assertEqual(result.status, SIGNATURE_VERIFIED)
        self.assertEqual(result.header_name, "X-Hub-Signature-256")

    def test_case_insensitive_header_and_uppercase_hex(self) -> None:
        result = verify_signature(
            self.payload,
            {"x-hub-signature-256": f"SHA256={self.raw_hex.upper()}"},
            secret=self.secret,
        )
        self.assertTrue(result.valid)
        self.assertEqual(result.status, SIGNATURE_VERIFIED)
        self.assertEqual(result.header_name, "x-hub-signature-256")

    def test_generic_raw_hex_headers(self) -> None:
        for header in (
            "X-Hub-Signature-256",
            "X-Signature-256",
            "X-Webhook-Signature",
            "X-Signature",
            "Webhook-Signature",
        ):
            with self.subTest(header=header):
                result = verify_signature(
                    self.payload,
                    {header: self.raw_hex},
                    secret=self.secret,
                )
                self.assertTrue(result.valid)
                self.assertEqual(result.status, SIGNATURE_VERIFIED)
                self.assertEqual(result.header_name, header)

    def test_reads_hookstash_secret_from_environment(self) -> None:
        with mock.patch.dict(os.environ, {ENV_SECRET: self.secret}):
            result = verify_signature(
                self.payload,
                {"X-Hub-Signature-256": self.prefixed},
            )
        self.assertTrue(result.valid)
        self.assertEqual(result.status, SIGNATURE_VERIFIED)

    def test_tampered_payload_or_wrong_secret_returns_invalid(self) -> None:
        tampered = verify_signature(
            self.payload + b" ",
            {"X-Hub-Signature-256": self.prefixed},
            secret=self.secret,
        )
        self.assertFalse(tampered.valid)
        self.assertEqual(tampered.status, SIGNATURE_INVALID)

        wrong_secret = verify_signature(
            self.payload,
            {"X-Hub-Signature-256": self.prefixed},
            secret="wrong-secret",
        )
        self.assertFalse(wrong_secret.valid)
        self.assertEqual(wrong_secret.status, SIGNATURE_INVALID)

    def test_malformed_non_hex_and_non_ascii_signatures_return_invalid(self) -> None:
        for bad_sig in (
            "sha1=" + self.raw_hex,
            "sha256=not-valid-hex",
            "sha256=deadbeef",
            "sha256=" + ("g" * 64),
            "sha256=\u2603" * 32,
            "plain-invalid",
        ):
            with self.subTest(bad_sig=bad_sig):
                result = verify_signature(
                    self.payload,
                    {"X-Hub-Signature-256": bad_sig},
                    secret=self.secret,
                )
                self.assertFalse(result.valid)
                self.assertEqual(result.status, SIGNATURE_INVALID)

    def test_missing_or_blank_header_returns_missing(self) -> None:
        absent = verify_signature(
            self.payload,
            {"Content-Type": "application/json"},
            secret=self.secret,
        )
        self.assertFalse(absent.valid)
        self.assertEqual(absent.status, SIGNATURE_MISSING)
        self.assertIsNone(absent.header_name)

        blank = verify_signature(
            self.payload,
            {"X-Hub-Signature-256": "   "},
            secret=self.secret,
        )
        self.assertFalse(blank.valid)
        self.assertEqual(blank.status, SIGNATURE_MISSING)

    def test_unconfigured_secret_returns_unverified(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(ENV_SECRET, None)
            result = verify_signature(
                self.payload,
                {"X-Hub-Signature-256": self.prefixed},
            )
        self.assertFalse(result.valid)
        self.assertEqual(result.status, SIGNATURE_UNVERIFIED)

        with mock.patch.dict(os.environ, {ENV_SECRET: self.secret}):
            disabled = verify_signature(
                self.payload,
                {"X-Hub-Signature-256": self.prefixed},
                secret="",
            )
        self.assertFalse(disabled.valid)
        self.assertEqual(disabled.status, SIGNATURE_UNVERIFIED)

    def test_direct_signature_argument_and_constant_time_compare(self) -> None:
        with mock.patch("hookstash.verifier.hmac.compare_digest", wraps=hmac.compare_digest) as spy:
            result = verify_signature(
                self.payload,
                secret=self.secret,
                signature=self.raw_hex,
            )
        self.assertTrue(result.valid)
        self.assertEqual(result.status, SIGNATURE_VERIFIED)
        self.assertEqual(spy.call_count, 1)


if __name__ == "__main__":
    unittest.main()
