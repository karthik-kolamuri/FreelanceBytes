# Zenith SaaS Startup Global — Stripe-Format Webhook Listener

Secure Python 3.9+ (standard library only) webhook listener that authenticates Stripe-format `checkout.session.completed` events, reconciles paid transactions against `checkout_transactions.csv`, enforces persistent and concurrency-safe deduplication, and forwards the five approved transaction fields to the local notification receiver.

## Security & Validation Features
- **HMAC-SHA256 Signature Verification**: Validates `Stripe-Signature` (`t=<unix>,v1=<hex>`) over `t + "." + raw_body` using `hmac.compare_digest` before JSON parsing.
- **Replay Protection**: Rejects timestamps outside a ±300-second window with HTTP `401`.
- **Payload & Type Validation**: Rejects malformed UTF-8/JSON or missing/wrong-type fields with HTTP `400`. Non-`checkout.session.completed` events return HTTP `200` (`ignored`) without forwarding.
- **CSV Reconciliation**: Requires `payment_status == "paid"` and exact match on `session_id`, `customer_email`, `amount_total`, `currency`, and `payment_status` against `checkout_transactions.csv` (returns HTTP `422` otherwise).
- **Five-Field Forwarding**: Forwards only `event_id`, `session_id`, `customer_email`, `amount_total`, and `currency` to `RECEIVER_URL` with `Authorization: Bearer <RECEIVER_TOKEN>` and a 2-second timeout (`502` on receiver error, `504` on timeout).
- **Persistent & Concurrent Deduplication**: Tracks processed `event_id`s in SQLite and serializes concurrent in-flight requests per `event_id`. Failed deliveries (`502`/`504`) are not marked processed so retries succeed safely.
- **Sanitized Logging**: Secrets, tokens, and signature headers are never written to logs or error responses.

## Configuration
Set the required environment variables in each terminal (PowerShell example):
```powershell
$env:STRIPE_WEBHOOK_SECRET = "<random-hex-secret>"
$env:RECEIVER_TOKEN = "<random-hex-token>"
$env:RECEIVER_URL = "http://127.0.0.1:8766/notify"
```

## Running Locally
1. Terminal 1: `python receiver.py` (listens on `127.0.0.1:8766/notify`)
2. Terminal 2: `python listener.py` (listens on `127.0.0.1:8765/webhook`)
3. Terminal 3: `python sign_and_send.py valid`

## Deduplication State & Resetting
- **Deduplication DB Path**: `dedup_state.sqlite3` (in `INPUT_FILES/`, excluded from git via `.gitignore`).
- **Delivery Receipts**: `receipts.jsonl` (in `INPUT_FILES/`, excluded from git via `.gitignore`).
- **Reset for Fresh Test Run**: Stop both `listener.py` and `receiver.py`, then delete `dedup_state.sqlite3`, `receipts.jsonl`, and any `*.flag` files before restarting.
