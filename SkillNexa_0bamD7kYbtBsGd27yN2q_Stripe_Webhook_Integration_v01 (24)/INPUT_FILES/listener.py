"""Secure local Stripe-format webhook listener for Zenith SaaS Startup Global.

Verifies HMAC-SHA256 Stripe-Signature headers with 300s timestamp tolerance,
validates checkout.session.completed payloads against checkout_transactions.csv,
enforces persistent and concurrency-safe deduplication via SQLite, and forwards
only the five approved transaction fields to the configured receiver endpoint.
"""

import csv
import hashlib
import hmac
import json
import logging
import os
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

BASE = Path(__file__).resolve().parent
TRANSACTIONS_CSV = BASE / "checkout_transactions.csv"
DEDUP_DB_PATH = BASE / "dedup_state.sqlite3"

TIMESTAMP_TOLERANCE_SECONDS = 300
RECEIVER_TIMEOUT_SECONDS = 2
MAX_BODY_BYTES = 65536

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
logging.Formatter.converter = time.gmtime
logger = logging.getLogger("webhook_listener")

_STATE_LOCK = threading.Lock()
_IN_FLIGHT: Dict[str, threading.Event] = {}


def _init_dedup_db() -> sqlite3.Connection:
    """Initialize and return a connection to the SQLite deduplication store."""
    conn = sqlite3.connect(DEDUP_DB_PATH, check_same_thread=False)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS processed_events (
            event_id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            processed_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


_DB_CONN: Optional[sqlite3.Connection] = None


def _get_db_conn() -> sqlite3.Connection:
    """Return a lazily initialized SQLite connection (caller must hold _STATE_LOCK)."""
    global _DB_CONN
    if _DB_CONN is None:
        _DB_CONN = _init_dedup_db()
    return _DB_CONN


def _is_event_processed(event_id: str) -> bool:
    """Check whether event_id has already been persisted as processed."""
    conn = _get_db_conn()
    cur = conn.execute(
        "SELECT 1 FROM processed_events WHERE event_id = ? LIMIT 1",
        (event_id,),
    )
    return cur.fetchone() is not None


def _mark_event_processed(event_id: str, session_id: str) -> None:
    """Persist a successfully forwarded event_id to prevent duplicate delivery."""
    conn = _get_db_conn()
    now_utc = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT OR IGNORE INTO processed_events (event_id, session_id, processed_at) VALUES (?, ?, ?)",
        (event_id, session_id, now_utc),
    )
    conn.commit()


def verify_stripe_signature(
    raw_body: bytes, sig_header: str, secret: str
) -> Tuple[bool, str]:
    """Verify Stripe-Signature header (t=<unix>,v1=<hex>) in constant time."""
    if not sig_header or not isinstance(sig_header, str):
        return False, "Missing Stripe-Signature header"

    timestamp_str: Optional[str] = None
    v1_signatures = []

    for part in sig_header.split(","):
        item = part.strip()
        if "=" not in item:
            continue
        key, value = item.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key == "t" and timestamp_str is None:
            timestamp_str = value
        elif key == "v1" and value:
            v1_signatures.append(value.lower())

    if timestamp_str is None or not v1_signatures:
        return False, "Malformed Stripe-Signature header"

    try:
        timestamp = int(timestamp_str)
    except ValueError:
        return False, "Invalid signature timestamp"

    now_ts = int(time.time())
    if abs(now_ts - timestamp) > TIMESTAMP_TOLERANCE_SECONDS:
        return False, "Signature timestamp outside 300-second tolerance"

    signed_payload = f"{timestamp}.".encode("ascii") + raw_body
    expected_sig = hmac.new(
        secret.encode("utf-8"), signed_payload, hashlib.sha256
    ).hexdigest()

    if not any(hmac.compare_digest(expected_sig, sig) for sig in v1_signatures):
        return False, "Signature verification failed"

    return True, "ok"


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_positive_int(value: Any) -> bool:
    return type(value) is int and value > 0


def _load_reference_transactions() -> Dict[str, Dict[str, Any]]:
    """Load reference checkout transactions keyed by session_id."""
    records: Dict[str, Dict[str, Any]] = {}
    with TRANSACTIONS_CSV.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            sid = (row.get("session_id") or "").strip()
            if not sid:
                continue
            records[sid] = {
                "session_id": sid,
                "customer_email": (row.get("customer_email") or "").strip(),
                "amount_total": int(row["amount_total"]),
                "currency": (row.get("currency") or "").strip(),
                "payment_status": (row.get("payment_status") or "").strip(),
            }
    return records


def _forward_notification(
    notification: Dict[str, Any], receiver_url: str, receiver_token: str
) -> Tuple[int, Dict[str, Any]]:
    """Forward the five-field JSON payload to RECEIVER_URL with Bearer auth."""
    parsed = urllib.parse.urlparse(receiver_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return 502, {"error": "receiver_config", "message": "Invalid receiver URL"}

    body_bytes = json.dumps(notification, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        receiver_url,
        data=body_bytes,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {receiver_token}",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=RECEIVER_TIMEOUT_SECONDS) as resp:
            if resp.status == 200:
                return 200, {
                    "status": "processed",
                    "event_id": notification["event_id"],
                }
            return 502, {
                "error": "receiver_error",
                "message": f"Receiver returned HTTP {resp.status}",
            }
    except urllib.error.HTTPError as err:
        return 502, {
            "error": "receiver_error",
            "message": f"Receiver returned HTTP {err.code}",
        }
    except (TimeoutError, socket.timeout):
        return 504, {
            "error": "receiver_timeout",
            "message": "Notification receiver timed out",
        }
    except urllib.error.URLError as err:
        if isinstance(err.reason, (TimeoutError, socket.timeout)):
            return 504, {
                "error": "receiver_timeout",
                "message": "Notification receiver timed out",
            }
        return 502, {
            "error": "receiver_error",
            "message": "Failed to reach notification receiver",
        }


def process_event(raw: bytes, signature: str) -> Tuple[int, Dict[str, Any]]:
    """Authenticate, validate, reconcile, deduplicate, and forward a webhook event."""
    webhook_secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
    receiver_token = os.environ.get("RECEIVER_TOKEN", "")
    receiver_url = os.environ.get("RECEIVER_URL", "")
    if not webhook_secret or not receiver_token or not receiver_url:
        return 500, {"error": "server_config", "message": "Missing server configuration"}

    # 1. Verify HMAC-SHA256 signature and timestamp tolerance before JSON parsing.
    sig_ok, sig_reason = verify_stripe_signature(raw, signature, webhook_secret)
    if not sig_ok:
        logger.warning("Rejected webhook: %s", sig_reason)
        return 401, {"error": "invalid_signature", "message": sig_reason}

    # 2. Parse JSON payload.
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        logger.warning("Rejected webhook: malformed JSON payload")
        return 400, {"error": "malformed_json", "message": "Invalid UTF-8 or JSON body"}

    if not isinstance(payload, dict):
        return 400, {"error": "invalid_payload", "message": "Payload must be a JSON object"}

    event_type = payload.get("type")
    if not _is_nonempty_str(event_type):
        return 400, {"error": "missing_field", "message": "Missing or invalid event type"}

    # 3. Ignore non-checkout.session.completed events without forwarding.
    if event_type != "checkout.session.completed":
        logger.info("Ignored event type: %s", event_type)
        return 200, {"status": "ignored", "event_type": event_type}

    # 4. Validate required checkout.session.completed fields.
    event_id = payload.get("id")
    data = payload.get("data")
    obj = data.get("object") if isinstance(data, dict) else None

    if not _is_nonempty_str(event_id) or not isinstance(obj, dict):
        return 400, {
            "error": "invalid_payload",
            "message": "Missing event id or data.object",
        }

    session_id = obj.get("id")
    customer_email = obj.get("customer_email")
    amount_total = obj.get("amount_total")
    currency = obj.get("currency")
    payment_status = obj.get("payment_status")

    if (
        not _is_nonempty_str(session_id)
        or not _is_nonempty_str(customer_email)
        or not _is_positive_int(amount_total)
        or not _is_nonempty_str(currency)
        or not _is_nonempty_str(payment_status)
    ):
        return 400, {
            "error": "missing_or_invalid_fields",
            "message": "Required checkout session fields are missing or invalid",
        }

    # 5. Reconcile paid status and exact match against reference CSV.
    if payment_status != "paid":
        logger.info("Rejected unpaid event_id=%s session_id=%s", event_id, session_id)
        return 422, {
            "error": "unpaid_session",
            "message": "Checkout session payment_status is not paid",
        }

    try:
        reference_records = _load_reference_transactions()
    except (OSError, ValueError) as exc:
        logger.error("Failed loading reference CSV: %s", exc)
        return 500, {"error": "reference_unavailable", "message": "Reference store error"}

    ref = reference_records.get(session_id)
    if ref is None or (
        ref["payment_status"] != "paid"
        or ref["customer_email"] != customer_email
        or ref["amount_total"] != amount_total
        or ref["currency"] != currency
    ):
        logger.warning(
            "Reconciliation mismatch for event_id=%s session_id=%s",
            event_id,
            session_id,
        )
        return 422, {
            "error": "reconciliation_failed",
            "message": "Transaction does not match paid reference record",
        }

    # 6. Persistent + concurrency-safe deduplication around forwarding.
    my_event: Optional[threading.Event] = None
    while True:
        wait_event: Optional[threading.Event] = None
        with _STATE_LOCK:
            if _is_event_processed(event_id):
                logger.info("Duplicate event ignored: event_id=%s", event_id)
                return 200, {"status": "duplicate", "event_id": event_id}
            if event_id in _IN_FLIGHT:
                wait_event = _IN_FLIGHT[event_id]
            else:
                my_event = threading.Event()
                _IN_FLIGHT[event_id] = my_event
                break
        if wait_event is not None:
            wait_event.wait(timeout=RECEIVER_TIMEOUT_SECONDS + 1)

    try:
        notification = {
            "event_id": event_id,
            "session_id": session_id,
            "customer_email": customer_email,
            "amount_total": amount_total,
            "currency": currency,
        }
        code, result = _forward_notification(notification, receiver_url, receiver_token)
        if code == 200:
            with _STATE_LOCK:
                _mark_event_processed(event_id, session_id)
            logger.info(
                "Forwarded notification: event_id=%s session_id=%s",
                event_id,
                session_id,
            )
        else:
            logger.warning(
                "Forwarding failed (eligible for retry): event_id=%s status=%s",
                event_id,
                code,
            )
        return code, result
    finally:
        if my_event is not None:
            with _STATE_LOCK:
                _IN_FLIGHT.pop(event_id, None)
                my_event.set()


class Handler(BaseHTTPRequestHandler):
    """HTTP request handler for /webhook."""

    def log_message(self, format: str, *args: Any) -> None:
        """Log HTTP requests via standard logger without exposing headers or secrets."""
        logger.info("%s - %s", self.address_string(), format % args)

    def do_POST(self) -> None:
        if self.path != "/webhook":
            code, result = 404, {"error": "route"}
        else:
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= MAX_BODY_BYTES:
                    raise ValueError()
                raw_body = self.rfile.read(size)
                if len(raw_body) != size:
                    raise ValueError()
                code, result = process_event(
                    raw_body, self.headers.get("Stripe-Signature", "")
                )
            except ValueError:
                code, result = 400, {"error": "body length"}
            except NotImplementedError:
                code, result = 501, {"error": "integration unfinished"}

        data = json.dumps(result).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    if not all(
        os.environ.get(k)
        for k in ("STRIPE_WEBHOOK_SECRET", "RECEIVER_TOKEN", "RECEIVER_URL")
    ):
        raise SystemExit("Configure environment first")
    with _STATE_LOCK:
        _get_db_conn()
    logger.info("Starting webhook listener on http://127.0.0.1:8765/webhook")
    ThreadingHTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
