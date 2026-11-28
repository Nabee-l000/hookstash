"""End-to-end tests for the hookstash CLI subcommands."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.request

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from hookstash import __version__
from hookstash.cli import main
from hookstash.storage import ENV_DB_PATH, SIGNATURE_VERIFIED, WebhookStorage
from hookstash.verifier import compute_signature


def _run_cli(
    argv: list[str],
    *,
    stdin_text: str = "",
) -> tuple[int, str, str]:
    """Invoke cli.main in-process while capturing stdout, stderr, and stdin."""
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with (
        mock.patch.object(sys, "stdin", io.StringIO(stdin_text)),
        redirect_stdout(stdout_buf),
        redirect_stderr(stderr_buf),
    ):
        exit_code = main(argv)
    return exit_code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestCLIWorkflows(unittest.TestCase):
    """Test list, inspect, replay, clear, and error handling end-to-end."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "cli_test.db"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_version_flag(self) -> None:
        stdout_buf = io.StringIO()
        with redirect_stdout(stdout_buf):
            with self.assertRaises(SystemExit) as ctx:
                main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(__version__, stdout_buf.getvalue())

    def test_list_empty_filtered_and_json(self) -> None:
        code, out, err = _run_cli(["list", "--db", str(self.db_path)])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("No captured webhooks found.", out)

        code, out, _ = _run_cli(["list", "--db", str(self.db_path), "--path", "/missing"])
        self.assertEqual(code, 0)
        self.assertIn("/missing", out)

        with WebhookStorage(self.db_path) as storage:
            storage.save_webhook("POST", "/webhooks/github", body=b'{"n":1}')
            storage.save_webhook("POST", "/webhooks/stripe", body=b'{"n":2}')
            storage.save_webhook("POST", "/webhooks/github", body=b'{"n":3}')

        code, out, _ = _run_cli(["list", "--db", str(self.db_path), "--limit", "2"])
        self.assertEqual(code, 0)
        self.assertIn("#3", out)
        self.assertIn("#2", out)
        self.assertNotIn("#1", out)

        code, out, _ = _run_cli(
            ["list", "--db", str(self.db_path), "--path", "/webhooks/github", "--json"]
        )
        self.assertEqual(code, 0)
        items = json.loads(out)
        self.assertEqual([item["id"] for item in items], [3, 1])

        code, _, err = _run_cli(["list", "--db", str(self.db_path), "--limit", "0"])
        self.assertEqual(code, 1)
        self.assertIn("Error:", err)

    def test_inspect_json_text_binary_empty_and_missing(self) -> None:
        with WebhookStorage(self.db_path) as storage:
            r_json = storage.save_webhook(
                "POST",
                "/hooks/json",
                headers={"Content-Type": "application/json", "X-Test": "yes"},
                body=b'{"event":"deploy","ok":true}',
                signature_status=SIGNATURE_VERIFIED,
            )
            r_text = storage.save_webhook("POST", "/hooks/text", body=b"plain=payload")
            r_empty = storage.save_webhook("GET", "/hooks/empty", body=b"")
            r_bin = storage.save_webhook("POST", "/hooks/bin", body=b"\xff\x00\xab")

        # Pretty-printed human inspect
        code, out, err = _run_cli(["inspect", str(r_json.id), "--db", str(self.db_path)])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("Webhook #1", out)
        self.assertIn('"X-Test": "yes"', out)
        self.assertIn('"event": "deploy"', out)

        # JSON inspect output
        code, out, _ = _run_cli(["inspect", str(r_json.id), "--db", str(self.db_path), "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertEqual(parsed["body"], {"event": "deploy", "ok": True})

        # Plain text, empty, binary inspect outputs
        _, text_out, _ = _run_cli(["inspect", str(r_text.id), "--db", str(self.db_path)])
        self.assertIn("plain=payload", text_out)

        _, empty_out, _ = _run_cli(["inspect", str(r_empty.id), "--db", str(self.db_path)])
        self.assertIn("(empty)", empty_out)

        _, bin_out, _ = _run_cli(["inspect", str(r_bin.id), "--db", str(self.db_path)])
        self.assertIn("binary payload", bin_out)

        # Missing webhook returns non-zero
        code, _, err = _run_cli(["inspect", "999", "--db", str(self.db_path)])
        self.assertEqual(code, 1)
        self.assertIn("Webhook #999 not found", err)

    def test_replay_against_live_target_and_error_cases(self) -> None:
        received: list[tuple[str, dict[str, str], bytes]] = []

        class _TargetHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                received.append((self.command, dict(self.headers.items()), body))
                reply = b'{"accepted":true}'
                self.send_response(202)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        thread.start()
        target_url = f"http://127.0.0.1:{server.server_port}/receive"

        try:
            with WebhookStorage(self.db_path) as storage:
                rec = storage.save_webhook(
                    "POST",
                    "/source",
                    headers={"Content-Type": "application/json", "X-Origin": "github"},
                    body=b'{"delivery":1}',
                )

            code, out, err = _run_cli(
                [
                    "replay",
                    str(rec.id),
                    "--target",
                    target_url,
                    "--header",
                    "X-Replay: cli",
                    "--timeout",
                    "5",
                    "--db",
                    str(self.db_path),
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            self.assertIn("202", out)
            self.assertIn("Latency :", out)
            self.assertIn('{"accepted":true}', out)
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0][2], b'{"delivery":1}')
            lower_headers = {k.lower(): v for k, v in received[0][1].items()}
            self.assertEqual(lower_headers["x-origin"], "github")
            self.assertEqual(lower_headers["x-replay"], "cli")

            code, out, _ = _run_cli(
                [
                    "replay",
                    str(rec.id),
                    "--target",
                    target_url,
                    "--db",
                    str(self.db_path),
                    "--json",
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["status_code"], 202)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)

        # Missing webhook ID
        code, _, err = _run_cli(
            ["replay", "404", "--target", target_url, "--db", str(self.db_path)]
        )
        self.assertEqual(code, 1)
        self.assertIn("Webhook #404 not found", err)

        # Unreachable target after shutdown
        code, _, err = _run_cli(
            ["replay", "1", "--target", target_url, "--timeout", "1", "--db", str(self.db_path)]
        )
        self.assertEqual(code, 1)
        self.assertIn("Error:", err)

    def test_clear_prompt_and_yes_flag(self) -> None:
        code, out, _ = _run_cli(["clear", "--db", str(self.db_path)])
        self.assertEqual(code, 0)
        self.assertIn("No stored webhooks to clear.", out)

        with WebhookStorage(self.db_path) as storage:
            storage.save_webhook("POST", "/one", body=b"1")
            storage.save_webhook("POST", "/two", body=b"2")

        # Decline confirmation
        code, out, _ = _run_cli(["clear", "--db", str(self.db_path)], stdin_text="n\n")
        self.assertEqual(code, 0)
        self.assertIn("Aborted.", out)
        with WebhookStorage(self.db_path) as storage:
            self.assertEqual(storage.count_webhooks(), 2)

        # Non-interactive EOF without --yes aborts safely with non-zero code
        code, _, err = _run_cli(["clear", "--db", str(self.db_path)], stdin_text="")
        self.assertEqual(code, 1)
        self.assertIn("--yes", err)

        # Accept confirmation interactively
        code, out, _ = _run_cli(["clear", "--db", str(self.db_path)], stdin_text="yes\n")
        self.assertEqual(code, 0)
        self.assertIn("Cleared 2 captured webhook(s).", out)

        # --yes flag clears immediately
        with WebhookStorage(self.db_path) as storage:
            storage.save_webhook("POST", "/three", body=b"3")
        code, out, _ = _run_cli(["clear", "--yes", "--db", str(self.db_path)])
        self.assertEqual(code, 0)
        self.assertIn("Cleared 1 captured webhook(s).", out)

    def test_listen_invalid_port_returns_nonzero(self) -> None:
        code, _, err = _run_cli(["listen", "--port", "99999", "--db", str(self.db_path)])
        self.assertEqual(code, 1)
        self.assertIn("Error:", err)


class TestCLISubprocessEndToEnd(unittest.TestCase):
    """End-to-end subprocess test running 'listen' and CLI commands against real stdio."""

    def test_listen_capture_and_cli_inspect_via_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "e2e.db"
            secret = "e2e_secret"
            env = dict(os.environ)
            env["PYTHONPATH"] = str(SRC_DIR)
            env[ENV_DB_PATH] = str(db_path)
            env["PYTHONUNBUFFERED"] = "1"

            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "hookstash.cli",
                    "listen",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "0",
                    "--secret",
                    secret,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )

            try:
                assert proc.stdout is not None
                banner_line = proc.stdout.readline()
                match = re.search(r"http://127\.0\.0\.1:(\d+)", banner_line)
                self.assertIsNotNone(match, msg=f"Unexpected listen banner: {banner_line!r}")
                assert match is not None
                port = int(match.group(1))

                payload = b'{"source":"e2e","ok":true}'
                sig = compute_signature(payload, secret, prefix=True)
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/webhooks/e2e",
                    data=payload,
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "X-Hub-Signature-256": sig,
                    },
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    self.assertEqual(resp.status, 200)
                    resp_json = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp_json["id"], 1)
                self.assertEqual(resp_json["signature_status"], SIGNATURE_VERIFIED)
            finally:
                proc.terminate()
                proc.wait(timeout=5.0)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()

            # Verify CLI list & inspect using HOOKSTASH_DB_PATH in fresh subprocess
            list_proc = subprocess.run(
                [sys.executable, "-m", "hookstash.cli", "list", "--json"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(list_proc.returncode, 0, msg=list_proc.stderr)
            listed = json.loads(list_proc.stdout)
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["signature_status"], SIGNATURE_VERIFIED)

            inspect_proc = subprocess.run(
                [sys.executable, "-m", "hookstash.cli", "inspect", "1"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(inspect_proc.returncode, 0, msg=inspect_proc.stderr)
            self.assertIn('"source": "e2e"', inspect_proc.stdout)


if __name__ == "__main__":
    unittest.main()
