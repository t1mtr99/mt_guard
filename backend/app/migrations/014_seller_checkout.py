"""Seller ownership, per-unit checkout sessions, payment authentication, receipts, notifications (additive).

Approved by the owner before implementation (Phase 2). Nothing is dropped, rebuilt or rewritten:
only nullable columns / columns with a default, new tables, indexes and guard triggers.

product_service.seller_id   owner of the product (a business USER). NULL = legacy, platform-managed;
                            existing rows stay NULL (never assigned automatically). Once set it can
                            never change (guard trigger), so a product cannot move between sellers.
product_service.description / is_available   seller-facing fields; is_available defaults to 1
                            (= the previous behaviour for every existing product).
product_ownership_event     append-only history of how a product got its owner.
product_image               product photos (files on disk, content-checked).
payment_request.pricing     'fixed' (default: amount typed by the merchant, every existing row) or
                            'per_unit' (amount = unit price; the buyer chooses the quantity and the
                            database checks total_amount = amount x quantity when the session is used).
webauthn_credential         passkey public keys (no biometric data ever reaches the server).
auth_challenge              single-use challenges; payment challenges are bound to a hash of the
                            payment (payee, product, quantity, amount).
receipt                     immutable snapshot, written only after a confirmed execution.
notification / email_outbox in-app notices and e-mails (outbox stays 'disabled' without SMTP).
import_log.seller_id        CSV imports made by a seller from the portal.
kyc_case.decided_bank_id    bank of the reviewer who decided the case.
"""
from __future__ import annotations


def upgrade(conn):
    # ------------------------------------------------------------------ products
    conn.execute('ALTER TABLE product_service ADD COLUMN seller_id TEXT REFERENCES "user"(user_id) ON DELETE RESTRICT')
    conn.execute("ALTER TABLE product_service ADD COLUMN description TEXT CHECK (description IS NULL OR length(description) <= 1000)")
    conn.execute("ALTER TABLE product_service ADD COLUMN is_available INTEGER NOT NULL DEFAULT 1 CHECK (is_available IN (0, 1))")
    conn.execute("CREATE INDEX ix_product_seller ON product_service(seller_id)")
    for event, name in (("INSERT", "ins"), ("UPDATE OF seller_id", "upd")):
        conn.execute(f"""
            CREATE TRIGGER trg_product_seller_business_{name} BEFORE {event} ON product_service
            WHEN NEW.seller_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM org_user WHERE user_id = NEW.seller_id)
            BEGIN SELECT RAISE(ABORT, 'PRODUCT_SELLER_NOT_BUSINESS'); END""")
    conn.execute("""
        CREATE TRIGGER trg_product_owner_locked BEFORE UPDATE OF seller_id ON product_service
        WHEN OLD.seller_id IS NOT NULL AND (NEW.seller_id IS NULL OR NEW.seller_id <> OLD.seller_id)
        BEGIN SELECT RAISE(ABORT, 'PRODUCT_OWNER_LOCKED'); END""")
    conn.execute("""
        CREATE TABLE product_ownership_event (
            event_id    INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id  TEXT NOT NULL REFERENCES product_service(product_id) ON DELETE RESTRICT,
            seller_id   TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE RESTRICT,
            event       TEXT NOT NULL CHECK (event IN ('created_by_seller', 'imported_by_seller', 'assigned_by_staff')),
            actor_type  TEXT NOT NULL CHECK (actor_type IN ('staff', 'customer')),
            actor       TEXT NOT NULL,
            note        TEXT CHECK (note IS NULL OR length(note) <= 500),
            created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        )""")
    conn.execute("CREATE INDEX ix_ownership_product ON product_ownership_event(product_id)")
    for op in ("UPDATE", "DELETE"):
        conn.execute(f"""CREATE TRIGGER trg_ownership_event_{op.lower()} BEFORE {op} ON product_ownership_event
                         BEGIN SELECT RAISE(ABORT, 'OWNERSHIP_HISTORY_IMMUTABLE'); END""")
    conn.execute("""
        CREATE TABLE product_image (
            image_id     INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id   TEXT NOT NULL REFERENCES product_service(product_id) ON DELETE RESTRICT,
            storage_name TEXT NOT NULL UNIQUE,
            mime_type    TEXT NOT NULL CHECK (mime_type IN ('image/jpeg', 'image/png', 'image/webp')),
            size_bytes   INTEGER NOT NULL CHECK (size_bytes > 0),
            sha256       TEXT NOT NULL,
            uploaded_by  TEXT NOT NULL,
            uploaded_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            removed_at   TEXT
        )""")
    conn.execute("CREATE INDEX ix_product_image ON product_image(product_id, image_id)")

    # ------------------------------------------------------------------ checkout sessions
    conn.execute("ALTER TABLE payment_request ADD COLUMN pricing TEXT NOT NULL DEFAULT 'fixed' CHECK (pricing IN ('fixed', 'per_unit'))")
    conn.execute("ALTER TABLE payment_request ADD COLUMN quantity INTEGER CHECK (quantity IS NULL OR quantity BETWEEN 1 AND 10000)")
    conn.execute("ALTER TABLE payment_request ADD COLUMN total_amount INTEGER CHECK (total_amount IS NULL OR total_amount > 0)")
    conn.execute('ALTER TABLE payment_request ADD COLUMN buyer_id TEXT REFERENCES "user"(user_id) ON DELETE RESTRICT')
    conn.execute("""
        CREATE TRIGGER trg_payment_request_pricing_fixed BEFORE UPDATE OF pricing, buyer_id ON payment_request
        BEGIN SELECT RAISE(ABORT, 'PAYMENT_REQUEST_FIXED'); END""")
    # quantity and total are written once, together with the payment, and must add up
    conn.execute("""
        CREATE TRIGGER trg_payment_request_total BEFORE UPDATE OF quantity, total_amount ON payment_request
        WHEN NEW.status <> 'used'
             OR NEW.quantity IS NULL OR NEW.total_amount IS NULL
             OR (NEW.pricing = 'per_unit' AND NEW.total_amount <> NEW.amount * NEW.quantity)
             OR (NEW.pricing = 'fixed' AND (NEW.quantity <> 1 OR NEW.total_amount <> NEW.amount))
        BEGIN SELECT RAISE(ABORT, 'PAYMENT_REQUEST_TOTAL'); END""")

    # ------------------------------------------------------------------ payment authentication
    conn.execute("""
        CREATE TABLE webauthn_credential (
            credential_id  TEXT PRIMARY KEY CHECK (length(credential_id) BETWEEN 16 AND 1400),
            principal_type TEXT NOT NULL CHECK (principal_type IN ('staff', 'customer')),
            principal_id   TEXT NOT NULL,
            public_key     BLOB NOT NULL,
            sign_count     INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
            aaguid         TEXT,
            transports     TEXT,
            label          TEXT CHECK (label IS NULL OR length(label) <= 80),
            backed_up      INTEGER NOT NULL DEFAULT 0 CHECK (backed_up IN (0, 1)),
            created_at     TEXT NOT NULL,
            last_used_at   TEXT,
            revoked_at     TEXT
        )""")
    conn.execute("CREATE INDEX ix_webauthn_principal ON webauthn_credential(principal_type, principal_id)")
    conn.execute("""
        CREATE TABLE auth_challenge (
            challenge_id   TEXT PRIMARY KEY,
            principal_type TEXT NOT NULL CHECK (principal_type IN ('staff', 'customer')),
            principal_id   TEXT NOT NULL,
            purpose        TEXT NOT NULL CHECK (purpose IN ('passkey_register', 'payment')),
            challenge      TEXT NOT NULL UNIQUE,
            binding        TEXT,
            amount         INTEGER,
            created_at     TEXT NOT NULL,
            expires_at     TEXT NOT NULL,
            used_at        TEXT,
            method         TEXT CHECK (method IS NULL OR method IN ('passkey', 'totp')),
            CHECK (purpose <> 'payment' OR (binding IS NOT NULL AND amount IS NOT NULL))
        )""")
    conn.execute("CREATE INDEX ix_auth_challenge_principal ON auth_challenge(principal_type, principal_id, created_at)")
    conn.execute("""
        CREATE TRIGGER trg_auth_challenge_once BEFORE UPDATE ON auth_challenge
        WHEN OLD.used_at IS NOT NULL OR NEW.challenge <> OLD.challenge OR NEW.binding IS NOT OLD.binding
             OR NEW.amount IS NOT OLD.amount OR NEW.principal_id <> OLD.principal_id
        BEGIN SELECT RAISE(ABORT, 'CHALLENGE_USED'); END""")

    # ------------------------------------------------------------------ receipts and notices
    conn.execute("""
        CREATE TABLE receipt (
            receipt_id     TEXT PRIMARY KEY CHECK (receipt_id GLOB 'RCP-*'),
            transaction_id TEXT NOT NULL UNIQUE REFERENCES "transaction"(transaction_id) ON DELETE RESTRICT,
            buyer_id       TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE RESTRICT,
            merchant_id    TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE RESTRICT,
            total_amount   INTEGER NOT NULL CHECK (total_amount > 0),
            currency       TEXT NOT NULL DEFAULT 'DZD',
            content        TEXT NOT NULL,
            content_sha256 TEXT NOT NULL,
            created_at     TEXT NOT NULL
        )""")
    conn.execute("CREATE INDEX ix_receipt_buyer ON receipt(buyer_id, created_at)")
    conn.execute("CREATE INDEX ix_receipt_merchant ON receipt(merchant_id, created_at)")
    for op in ("UPDATE", "DELETE"):
        conn.execute(f"""CREATE TRIGGER trg_receipt_{op.lower()} BEFORE {op} ON receipt
                         BEGIN SELECT RAISE(ABORT, 'RECEIPT_IMMUTABLE'); END""")
    conn.execute("""
        CREATE TABLE notification (
            notification_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE RESTRICT,
            kind       TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 40),
            title      TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
            body       TEXT CHECK (body IS NULL OR length(body) <= 1000),
            ref_type   TEXT CHECK (ref_type IS NULL OR length(ref_type) <= 40),
            ref_id     TEXT CHECK (ref_id IS NULL OR length(ref_id) <= 64),
            created_at TEXT NOT NULL,
            read_at    TEXT
        )""")
    conn.execute("CREATE INDEX ix_notification_user ON notification(user_id, notification_id)")
    conn.execute("""
        CREATE TABLE email_outbox (
            email_id   INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    TEXT REFERENCES "user"(user_id) ON DELETE RESTRICT,
            to_address TEXT NOT NULL CHECK (length(to_address) <= 254),
            kind       TEXT NOT NULL,
            subject    TEXT NOT NULL CHECK (length(subject) <= 200),
            body       TEXT NOT NULL CHECK (length(body) <= 20000),
            status     TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed', 'disabled')),
            attempts   INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            sent_at    TEXT,
            last_error TEXT CHECK (last_error IS NULL OR length(last_error) <= 500)
        )""")
    conn.execute("CREATE INDEX ix_email_outbox_status ON email_outbox(status, email_id)")

    # ------------------------------------------------------------------ provenance
    conn.execute('ALTER TABLE import_log ADD COLUMN seller_id TEXT REFERENCES "user"(user_id) ON DELETE SET NULL')
    conn.execute("ALTER TABLE kyc_case ADD COLUMN decided_bank_id TEXT REFERENCES bank(bank_id)")
