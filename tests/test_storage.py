"""Unit tests for hookstash package metadata and SQLite WAL storage."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import hookstash
from hookstash.storage import (
    ENV_DB_PATH,
    SIGNATURE_INVALID,
    SIGNATURE_MISSING,
    SIGNATURE_UNVERIFIED,
    SIGNATURE_VERIFIED,
    WebhookStorage,
    resolve_db_path,
)


class TestPackageMetadata(unittest.TestCase):
    """Verify package version and metadata exposed by hookstash.__init__."""

    def test_metadata_fields(self) -> None:
        self.assertEqual(hookstash.__title__, "hookstash")
        self.assertEqual(hookstash.__version__, "1.0.0")
        self.assertEqual(hookstash.__license__, "MIT")
        self.assertTrue(hookstash.__description__)


class TestResolveDbPath(unittest.TestCase):
    """Verify database path resolution precedence and edge cases."""

    def test_default_path(self) -> None:
        fake_home = str(Path.home())
        with mock.patch.dict(
            os.environ,
            {"HOME": fake_home, "USERPROFILE": fake_home},
            clear=True,
        ):
            resolved = resolve_db_path()
        self.assertEqual(resolved, Path(fake_home) / ".hookstash" / "webhooks.db")

    def test_env_var_override(self) -> None:
        fake_home = str(Path.home())
        with mock.patch.dict(
            os.environ,
            {
                "HOME": fake_home,
                "USERPROFILE": fake_home,
                ENV_DB_PATH: "~/custom/hooks.db",
            },
            clear=True,
        ):
            resolved = resolve_db_path()
        self.assertEqual(resolved, Path(fake_home) / "custom" / "hooks.db")

    def test_explicit_argument_overrides_env(self) -> None:
        with mock.patch.dict(os.environ, {ENV_DB_PATH: "/tmp/ignored.db"}, clear=True):
            resolved = resolve_db_path("/tmp/explicit.db")
        self.assertEqual(resolved, Path("/tmp/explicit.db"))

    def test_memory_database_marker(self) -> None:
        self.assertEqual(resolve_db_path(":memory:"), ":memory:")

    def test_empty_explicit_path_rejected(self) -> None:
        with self.assertRaises(ValueError):
            resolve_db_path("   ")


class TestWebhookStorage(unittest.TestCase):
    """Verify SQLite WAL-mode storage CRUD, filtering, validation, and concurrency."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "nested" / "webhooks.db"
        self.storage = WebhookStorage(self.db_path)

    def tearDown(self) -> None:
        self.storage.close()
        self._tmpdir.cleanup()

    def test_initializes_parent_dirs_and_wal_mode(self) -> None:
        self.assertTrue(self.db_path.exists())
        self.assertEqual(self.storage.get_journal_mode(), "wal")

    def test_env_path_used_when_no_argument_passed(self) -> None:
        env_db = Path(self._tmpdir.name) / "from_env" / "webhooks.db"
        with mock.patch.dict(os.environ, {ENV_DB_PATH: str(env_db)}):
            env_storage = WebhookStorage()
            try:
                self.assertEqual(env_storage.db_path, env_db)
                self.assertTrue(env_db.exists())
                saved = env_storage.save_webhook("POST", "/env-test", body=b"{}")
                self.assertEqual(saved.id, 1)
            finally:
                env_storage.close()

    def test_memory_database_context_manager(self) -> None:
        with WebhookStorage(":memory:") as mem_storage:
            self.assertEqual(mem_storage.db_path, ":memory:")
            record = mem_storage.save_webhook("POST", "/mem", body='{"ok":true}')
            fetched = mem_storage.get_webhook(record.id)
            self.assertIsNotNone(fetched)
            assert fetched is not None
            self.assertEqual(fetched.body, b'{"ok":true}')

    def test_save_and_get_roundtrip_preserves_raw_bytes_and_headers(self) -> None:
        raw_payload = b'\x80\xff{"event":"payment.succeeded"}\n'
        headers = {
            "Content-Type": "application/json",
            "X-Hub-Signature-256": "sha256=deadbeef",
        }
        saved = self.storage.save_webhook(
            method="post",
            path="/webhooks/stripe",
            headers=headers,
            body=raw_payload,
            source_ip="192.0.2.10",
            signature_status=SIGNATURE_VERIFIED,
        )

        self.assertEqual(saved.id, 1)
        self.assertEqual(saved.method, "POST")
        self.assertEqual(saved.path, "/webhooks/stripe")
        self.assertEqual(saved.headers, headers)
        self.assertEqual(saved.body, raw_payload)
        self.assertEqual(saved.source_ip, "192.0.2.10")
        self.assertEqual(saved.signature_status, SIGNATURE_VERIFIED)
        # Ensure timestamp is valid ISO-8601 UTC timestamp (Python 3.10+ compatible).
        parsed_ts = datetime.fromisoformat(saved.timestamp)
        self.assertIsNotNone(parsed_ts.tzinfo)

        fetched = self.storage.get_webhook(saved.id)
        self.assertEqual(fetched, saved)

    def test_record_body_helpers_and_to_dict(self) -> None:
        payload = {"hello": "world", "count": 3}
        saved = self.storage.save_webhook(
            method="POST",
            path="/json",
            headers={"Content-Type": "application/json"},
            body=json.dumps(payload),
            signature_status=SIGNATURE_MISSING,
        )
        self.assertEqual(saved.body_json(), payload)
        self.assertEqual(saved.body_text(), json.dumps(payload))
        as_dict = saved.to_dict()
        self.assertEqual(as_dict["id"], saved.id)
        self.assertEqual(as_dict["body_bytes"], len(saved.body))
        self.assertEqual(as_dict["signature_status"], SIGNATURE_MISSING)

    def test_save_empty_and_none_body(self) -> None:
        r1 = self.storage.save_webhook("GET", "/ping", body=None)
        r2 = self.storage.save_webhook("POST", "/empty", body=bytearray())
        self.assertEqual(r1.body, b"")
        self.assertEqual(r2.body, b"")
        self.assertEqual(r1.signature_status, SIGNATURE_UNVERIFIED)

    def test_get_webhook_returns_none_for_missing_or_invalid_ids(self) -> None:
        self.assertIsNone(self.storage.get_webhook(999))
        self.assertIsNone(self.storage.get_webhook(0))
        self.assertIsNone(self.storage.get_webhook(-5))
        self.assertIsNone(self.storage.get_webhook(True))  # type: ignore[arg-type]

    def test_list_webhooks_ordering_limit_offset_and_path_filter(self) -> None:
        r1 = self.storage.save_webhook("POST", "/hooks/github", body=b"1")
        r2 = self.storage.save_webhook("POST", "/hooks/stripe", body=b"2")
        r3 = self.storage.save_webhook("POST", "/hooks/github?delivery=abc", body=b"3")
        r4 = self.storage.save_webhook("POST", "/hooks/github_v2", body=b"4")
        r5 = self.storage.save_webhook("POST", "/hooks/my_event", body=b"5")
        r6 = self.storage.save_webhook("POST", "/hooks/myXevent", body=b"6")

        # Default listing returns newest first.
        all_records = self.storage.list_webhooks()
        self.assertEqual([r.id for r in all_records], [r6.id, r5.id, r4.id, r3.id, r2.id, r1.id])

        # Limit & offset pagination.
        page = self.storage.list_webhooks(limit=2, offset=1)
        self.assertEqual([r.id for r in page], [r5.id, r4.id])

        tail = self.storage.list_webhooks(limit=None, offset=4)
        self.assertEqual([r.id for r in tail], [r2.id, r1.id])

        # Path filter includes query-string variants but excludes sibling paths.
        github_records = self.storage.list_webhooks(path="/hooks/github")
        self.assertEqual([r.id for r in github_records], [r3.id, r1.id])
        self.assertEqual(self.storage.count_webhooks(path="/hooks/github"), 2)

        # Exact query-string path filter.
        exact_query = self.storage.list_webhooks(path="/hooks/github?delivery=abc")
        self.assertEqual([r.id for r in exact_query], [r3.id])

        # Underscore wildcard escaping check: my_event must not match myXevent.
        underscore_records = self.storage.list_webhooks(path="/hooks/my_event")
        self.assertEqual([r.id for r in underscore_records], [r5.id])
        self.assertEqual(self.storage.count_webhooks(), 6)

    def test_delete_and_clear_webhooks(self) -> None:
        self.assertEqual(self.storage.clear_webhooks(), 0)

        r1 = self.storage.save_webhook("POST", "/a", body=b"a")
        r2 = self.storage.save_webhook("POST", "/b", body=b"b")
        self.assertTrue(self.storage.delete_webhook(r1.id))
        self.assertFalse(self.storage.delete_webhook(r1.id))
        self.assertFalse(self.storage.delete_webhook(0))
        self.assertIsNone(self.storage.get_webhook(r1.id))
        self.assertEqual(self.storage.count_webhooks(), 1)
        self.assertEqual([r.id for r in self.storage.list_webhooks()], [r2.id])

        cleared = self.storage.clear_webhooks()
        self.assertEqual(cleared, 1)
        self.assertEqual(self.storage.count_webhooks(), 0)

        # Sequence resets cleanly after clear_webhooks().
        r3 = self.storage.save_webhook("POST", "/c", body=b"c")
        self.assertEqual(r3.id, 1)

    def test_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            self.storage.save_webhook("", "/hook")
        with self.assertRaises(ValueError):
            self.storage.save_webhook("POST", "")
        with self.assertRaises(ValueError):
            self.storage.save_webhook("POST", "/hook", signature_status="bogus")
        with self.assertRaises(ValueError):
            self.storage.save_webhook("POST", "/hook", timestamp="   ")
        with self.assertRaises(TypeError):
            self.storage.save_webhook("POST", "/hook", body=12345)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.storage.list_webhooks(limit=0)
        with self.assertRaises(ValueError):
            self.storage.list_webhooks(limit=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.storage.list_webhooks(offset=-1)

    def test_concurrent_writes_and_cross_instance_reads(self) -> None:
        def write_item(index: int) -> int:
            status = SIGNATURE_INVALID if index % 2 else SIGNATURE_VERIFIED
            rec = self.storage.save_webhook(
                method="POST",
                path=f"/concurrent/{index % 3}",
                body=f'{{"index":{index}}}'.encode("utf-8"),
                signature_status=status,
            )
            return rec.id

        with ThreadPoolExecutor(max_workers=8) as pool:
            ids = list(pool.map(write_item, range(40)))

        self.assertEqual(len(set(ids)), 40)

        reader = WebhookStorage(self.db_path)
        try:
            self.assertEqual(reader.count_webhooks(), 40)
            records = reader.list_webhooks(limit=50)
            self.assertEqual(len(records), 40)
        finally:
            reader.close()


if __name__ == "__main__":
    unittest.main()
