# hookstash

[![Tests](https://github.com/Nabee-l000/hookstash/actions/workflows/tests.yml/badge.svg)](https://github.com/Nabee-l000/hookstash/actions/workflows/tests.yml)

**Capture, verify, inspect, and replay incoming HTTP webhooks locally using SQLite — with zero external runtime dependencies.**

`hookstash` is a lightweight Python 3.10+ CLI tool built entirely on the Python standard library. It listens for incoming webhooks on localhost, verifies HMAC-SHA256 signatures, persists exact headers and raw payload bytes in SQLite (WAL mode), and lets you inspect or replay any captured delivery against your local app as many times as you need.

---

## Why `hookstash`?

Debugging webhook integrations (Stripe, GitHub, Shopify, or internal services) usually means repeating slow manual workflows every time your handler throws an error or restarts:

- **No more re-triggering live provider events:** Capture a webhook once and replay the exact raw payload bytes and headers to `http://localhost:3000/webhook` repeatedly while iterating on your handler.
- **No lost requests on server restarts:** Incoming webhooks are stored durably in a local SQLite database (`~/.hookstash/webhooks.db`) configured in Write-Ahead Logging (WAL) mode for concurrent reads and writes.
- **Instant HMAC-SHA256 verification:** Validate webhook signatures locally using `HOOKSTASH_SECRET` without writing ad-hoc verification scripts.
- **Zero dependency footprint:** Uses only Python's standard library (`http.server`, `sqlite3`, `hmac`, `hashlib`, `json`, `argparse`, `urllib.request`, `unittest`) — nothing to audit, pin, or compile.

---

## Quickstart Installation

Requires **Python 3.10 or newer**.

```bash
git clone https://github.com/Nabee-l000/hookstash.git
cd hookstash

# Optional: create and activate a virtual environment
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows (PowerShell):
# .\.venv\Scripts\Activate.ps1

# Editable install (recommended for development)
pip install -e .

# Or standard install
pip install .
```

Verify the `hookstash` console script is available:

```bash
hookstash --help
```

> **Running without installation:** From the repository root, you can also invoke the CLI directly via:
> `PYTHONPATH=src python -m hookstash.cli --help` (Linux/macOS) or `$env:PYTHONPATH="src"; python -m hookstash.cli --help` (PowerShell).

---

## CLI Usage & Terminal Output

### 1. Capture incoming webhooks (`listen`)

Start the local HTTP listener (defaults to `127.0.0.1:8787`):

```bash
HOOKSTASH_SECRET="whsec_demo_123" hookstash listen --host 127.0.0.1 --port 8787
```

Incoming requests are verified (when a secret is configured), persisted to SQLite, logged in an aligned terminal table, and answered with a `200 OK` JSON response:

```text
hookstash listening on http://127.0.0.1:8787
Database: /home/dev/.hookstash/webhooks.db
Signature verification: enabled (HOOKSTASH_SECRET)

ID      TIME (UTC)           METHOD  PATH                        SOURCE IP            SIZE  SIGNATURE
------  -------------------  ------  --------------------------  ---------------  --------  ----------
#1      2026-11-28 21:34:25  POST    /webhooks/stripe            127.0.0.1            53 B  verified
#2      2026-11-28 21:34:25  POST    /webhooks/github            127.0.0.1            31 B  invalid
```

Example JSON response returned to the webhook sender:

```json
{
  "status": "captured",
  "id": 1,
  "timestamp": "2026-11-28T21:34:25.150152+00:00",
  "method": "POST",
  "path": "/webhooks/stripe",
  "signature_status": "verified",
  "bytes": 53
}
```

### 2. List captured webhooks (`list`)

List captured webhooks (newest first) with optional `--limit`, `--path`, and `--json` filters:

```bash
hookstash list --limit 20
hookstash list --path /webhooks/stripe --limit 10
hookstash list --json
```

Example output:

```text
ID      TIME (UTC)           METHOD  PATH                        SOURCE IP            SIZE  SIGNATURE
------  -------------------  ------  --------------------------  ---------------  --------  ----------
#2      2026-11-28 21:34:25  POST    /webhooks/github            127.0.0.1            31 B  invalid
#1      2026-11-28 21:34:25  POST    /webhooks/stripe            127.0.0.1            53 B  verified
```

### 3. Inspect headers and payload (`inspect`)

Inspect all stored headers and the payload for a specific webhook ID. Valid JSON payloads are automatically pretty-printed (use `--json` for machine-readable output):

```bash
hookstash inspect 1
```

Example output:

```text
Webhook #1
Timestamp : 2026-11-28T21:34:25.150152+00:00
Method    : POST
Path      : /webhooks/stripe
Source IP : 127.0.0.1
Signature : verified
Body Size : 53 bytes

Headers:
{
  "Accept-Encoding": "identity",
  "Content-Length": "53",
  "Host": "127.0.0.1:8787",
  "User-Agent": "Python-urllib/3.13",
  "Content-Type": "application/json",
  "X-Hub-Signature-256": "sha256=df5d7e27308556fccd7f279f02dc2112a9381aded3288c7583deac02f559b330",
  "Connection": "close"
}

Body:
{
  "event": "invoice.paid",
  "id": "evt_101",
  "amount": 4900
}
```

### 4. Replay a webhook to your local server (`replay`)

Replay any captured webhook by ID to a target HTTP or HTTPS endpoint. Original method, exact raw body bytes, and safe request headers are forwarded (hop-by-hop headers such as `Host`, `Content-Length`, `Connection`, and `Transfer-Encoding` are stripped automatically). Use `--header` to override or inject headers and `--timeout` to configure request timeout:

```bash
hookstash replay 1 --target http://localhost:3000/webhook
hookstash replay 1 --target http://localhost:3000/webhook --header "X-Replay: local" --timeout 5
```

Example output:

```text
Replayed webhook #1 -> POST http://localhost:3000/webhook
Status  : 200 OK
Latency : 1.37 ms
Size    : 25 bytes

Response Headers:
{
  "Server": "BaseHTTP/0.6 Python/3.13.14",
  "Date": "Sat, 28 Nov 2026 21:34:25 GMT",
  "Content-Type": "application/json",
  "Content-Length": "25"
}

Response Body Preview:
{"ok":true,"processed":1}
```

### 5. Clear stored webhooks (`clear`)

Delete all captured webhooks from SQLite and reset the auto-increment ID sequence:

```bash
hookstash clear
# Clear all 2 captured webhook(s) from ~/.hookstash/webhooks.db? [y/N]: y
# Cleared 2 captured webhook(s).

# Or skip confirmation prompt:
hookstash clear --yes
```

---

## HMAC-SHA256 Signature Verification Guide

When `HOOKSTASH_SECRET` (or `--secret`) is set, `hookstash` validates every incoming request body using constant-time HMAC-SHA256 comparison (`hmac.compare_digest`) over the exact raw request bytes.

### Supported Signature Headers

Headers are checked case-insensitively in the following priority order:

1. `X-Hub-Signature-256`
2. `X-Signature-256`
3. `X-Webhook-Signature`
4. `X-Signature`
5. `Webhook-Signature`

### Supported Digest Formats

- **Prefixed SHA-256 digest** (e.g., GitHub-style): `sha256=<64-char-hex-digest>`
- **Raw hex digest**: `<64-char-hex-digest>`

Both lowercase and uppercase hexadecimal digits are accepted.

### Verification Status Values

| Status | Meaning |
| :--- | :--- |
| `verified` | Secret configured and computed HMAC-SHA256 digest matches the signature header. |
| `invalid` | Secret configured, signature header present, but digest mismatches or format is invalid. |
| `missing` | Secret configured, but no supported signature header was found on the request. |
| `unverified` | No signing secret configured (`HOOKSTASH_SECRET` unset or empty). |

### Sending a Signed Test Request Locally

```bash
PAYLOAD='{"event":"invoice.paid","amount":4900}'
SIG=$(python3 -c "import hmac, hashlib, sys; print('sha256=' + hmac.new(b'whsec_demo_123', sys.argv[1].encode(), hashlib.sha256).hexdigest())" "$PAYLOAD")

curl -X POST http://127.0.0.1:8787/webhooks/stripe \
  -H "Content-Type: application/json" \
  -H "X-Hub-Signature-256: $SIG" \
  -d "$PAYLOAD"
```

---

## Configuration Reference

See [`.env.example`](.env.example) for a starter template. Explicit CLI flags override environment variables.

| Environment Variable | CLI Override | Default | Description |
| :--- | :--- | :--- | :--- |
| `HOOKSTASH_HOST` | `--host` | `127.0.0.1` | Host interface bound by `hookstash listen`. |
| `HOOKSTASH_PORT` | `--port` | `8787` | TCP port bound by `hookstash listen`. |
| `HOOKSTASH_DB_PATH` | `--db` | `~/.hookstash/webhooks.db` | SQLite database file path (WAL mode enabled automatically). |
| `HOOKSTASH_SECRET` | `--secret` | *(unset)* | Optional shared secret for constant-time HMAC-SHA256 verification. |

---

## Architecture Overview

```text
hookstash/
├── pyproject.toml              # PEP 621 package metadata and console entry point
├── .env.example                # Environment variable reference template
├── LICENSE                     # MIT License
├── src/hookstash/
│   ├── __init__.py             # Package version (1.0.0) and metadata
│   ├── storage.py              # Thread-safe SQLite WAL persistence & query layer
│   ├── verifier.py             # Constant-time HMAC-SHA256 signature verification
│   ├── server.py               # Multi-threaded HTTP webhook listener & table logger
│   ├── replayer.py             # urllib.request replay client with header filtering
│   └── cli.py                  # argparse CLI entry point (listen/list/inspect/replay/clear)
└── tests/
    ├── test_storage.py         # Storage unit & concurrency tests
    ├── test_verifier.py        # Signature verification unit tests
    ├── test_server.py          # Live-socket listener integration tests
    ├── test_replayer.py        # Live-socket replay & header filtering tests
    └── test_cli.py             # In-process & subprocess CLI end-to-end tests
```

---

## Running the Test Suite

Run all unit, live-socket, and end-to-end tests using `unittest`:

```bash
python -m unittest discover -s tests -v
```

---

## License

Released under the [MIT License](LICENSE).
