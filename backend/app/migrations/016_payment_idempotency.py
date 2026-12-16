"""Payment idempotency: remember WHAT an Idempotency-Key was first used for (additive only).

portal_payment.request_hash   SHA-256 of the payment details the client sent with the key (purpose, method,
                              amount, payee reference, product, quantity, QR). The same key with the same
                              details replays the first result; the same key with different details is refused
                              (422), never silently answered with another payment. NULL for payments written
                              before this migration: those keep the earlier behaviour (replay).
Nothing is dropped, rebuilt or rewritten. The identity of a stored payment can no longer be edited:
the key, its owner, its transaction and its hash are frozen by a guard trigger (the table was never updated
by the application, so no existing code path is affected).
"""
from __future__ import annotations


def upgrade(conn):
    conn.execute("ALTER TABLE portal_payment ADD COLUMN request_hash TEXT CHECK (request_hash IS NULL OR length(request_hash) = 64)")
    conn.execute("""
        CREATE TRIGGER trg_portal_payment_frozen BEFORE UPDATE OF user_id, idempotency_key, transaction_id, request_hash ON portal_payment
        BEGIN SELECT RAISE(ABORT, 'PORTAL_PAYMENT_FROZEN'); END""")
