"""Merchant payment requests and personal account QR codes (additive).

payment_request: a merchant (a USER with an ORG_USER row) asks for an amount; the QR it shows
identifies the request, never authorises a payment. The QR itself is a QR_CODE row (same
lifecycle: active -> expired / exhausted / revoked), so no QR table is duplicated:
  qr_code_id = request_id (an unpredictable reference), product_id stays NULL on the QR_CODE row
  (a product's own codes are unique per product), the product is kept on the request.
A request is used once: status 'used' + transaction_id (UNIQUE); a used request is frozen.

account_qr: an opaque token per customer to receive transfers; the QR never contains the
account number. One active token per user (partial unique index); rotating keeps history.
"""
from __future__ import annotations


def upgrade(conn):
    conn.execute("""
        CREATE TABLE payment_request (
            request_id     TEXT PRIMARY KEY CHECK (request_id GLOB 'PR-*' AND length(request_id) BETWEEN 12 AND 40),
            merchant_id    TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE RESTRICT,
            qr_code_id     TEXT NOT NULL UNIQUE REFERENCES qr_code(qr_code_id) ON DELETE RESTRICT,
            product_id     TEXT REFERENCES product_service(product_id) ON DELETE RESTRICT,
            amount         INTEGER NOT NULL CHECK (amount > 0),          -- centimes, set by the merchant
            currency       TEXT NOT NULL DEFAULT 'DZD' CHECK (currency = 'DZD'),
            description    TEXT CHECK (description IS NULL OR length(description) <= 140),
            status         TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'used', 'expired', 'cancelled')),
            created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            expires_at     TEXT NOT NULL,                                -- local time, like qr_expiration
            transaction_id TEXT UNIQUE REFERENCES "transaction"(transaction_id) ON DELETE RESTRICT,
            paid_by        TEXT REFERENCES "user"(user_id) ON DELETE RESTRICT,
            used_at        TEXT,
            replaces_request_id TEXT REFERENCES payment_request(request_id) ON DELETE RESTRICT,
            CHECK ((status = 'used') = (transaction_id IS NOT NULL)),
            CHECK (paid_by IS NULL OR paid_by <> merchant_id)
        )""")
    conn.execute("CREATE INDEX ix_payment_request_merchant ON payment_request(merchant_id, created_at)")
    conn.execute("CREATE INDEX ix_payment_request_pending ON payment_request(status, expires_at)")
    # once used, a request can never be changed again (no second payment, no amount change)
    conn.execute("""
        CREATE TRIGGER trg_payment_request_frozen BEFORE UPDATE ON payment_request
        WHEN OLD.status <> 'pending'
        BEGIN SELECT RAISE(ABORT, 'PAYMENT_REQUEST_FINAL'); END""")
    conn.execute("""
        CREATE TRIGGER trg_payment_request_amount_fixed BEFORE UPDATE OF amount, merchant_id, product_id, qr_code_id ON payment_request
        BEGIN SELECT RAISE(ABORT, 'PAYMENT_REQUEST_FIXED'); END""")
    conn.execute("""
        CREATE TABLE account_qr (
            token      TEXT PRIMARY KEY CHECK (length(token) BETWEEN 20 AND 40),
            user_id    TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE CASCADE,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            revoked_at TEXT
        )""")
    conn.execute("CREATE UNIQUE INDEX ux_account_qr_active ON account_qr(user_id) WHERE revoked_at IS NULL")
