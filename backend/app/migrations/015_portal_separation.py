"""Portal separation, account references, seller locations, risk signals, payment step-up (additive).

Nothing is dropped, rebuilt or rewritten: new tables, one nullable column, guard triggers.

account_ref                 random, opaque reference of every USER ('AC-' + 16 hex). The bank console uses it instead
                            of user_id, because an imported user_id can be a bank account number. Existing users are
                            back-filled; a trigger gives one to every new user.
seller_location             versions of a business's registered location. At most one 'verified' version (the trusted
                            reference for fraud checks) and one 'pending' version per business. The place itself can
                            never be edited: a change is a new version, reviewed by the bank.
transaction_risk_signal     what was known about the payer's location and the confirmation strength when a payment was
                            made. Written once, before the fraud engine scores the payment. Coordinates are rounded.
payment_step_up             risk decision attached to a payment challenge: allowed methods, reasons, wrong attempts.
product_service.removed_at  a product deleted by its seller after it was sold: kept for receipts and history, never
                            shown, sold or given a new QR code again.
"""
from __future__ import annotations

REQUIRE_BACKUP = True  # a verified backup of an existing database is made first (db.open_database)


def upgrade(conn):
    conn.execute("""
        CREATE TABLE account_ref (
            user_id TEXT PRIMARY KEY REFERENCES "user"(user_id) ON DELETE CASCADE,
            ref     TEXT NOT NULL UNIQUE CHECK (ref GLOB 'AC-*' AND length(ref) = 19)
        )""")
    conn.execute("""INSERT INTO account_ref(user_id, ref) SELECT user_id, 'AC-' || hex(randomblob(8)) FROM "user" """)
    conn.execute("""
        CREATE TRIGGER trg_user_account_ref AFTER INSERT ON "user"
        BEGIN INSERT INTO account_ref(user_id, ref) VALUES (NEW.user_id, 'AC-' || hex(randomblob(8))); END""")
    conn.execute("""CREATE TRIGGER trg_account_ref_fixed BEFORE UPDATE OF ref ON account_ref
                    BEGIN SELECT RAISE(ABORT, 'ACCOUNT_REF_FIXED'); END""")

    conn.execute("""
        CREATE TABLE seller_location (
            location_id   INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id       TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE RESTRICT,
            address       TEXT NOT NULL CHECK (length(address) BETWEEN 2 AND 160),
            wilaya        TEXT NOT NULL CHECK (length(wilaya) <= 60),
            latitude      REAL CHECK (latitude IS NULL OR latitude BETWEEN -90 AND 90),
            longitude     REAL CHECK (longitude IS NULL OR longitude BETWEEN -180 AND 180),
            status        TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'rejected', 'superseded')),
            requested_by  TEXT NOT NULL,
            requested_at  TEXT NOT NULL,
            reason        TEXT CHECK (reason IS NULL OR length(reason) <= 500),
            decided_by    TEXT,
            decided_at    TEXT,
            decision_note TEXT CHECK (decision_note IS NULL OR length(decision_note) <= 500),
            CHECK ((latitude IS NULL) = (longitude IS NULL))
        )""")
    conn.execute("CREATE UNIQUE INDEX ux_seller_location_verified ON seller_location(user_id) WHERE status = 'verified'")
    conn.execute("CREATE UNIQUE INDEX ux_seller_location_pending ON seller_location(user_id) WHERE status = 'pending'")
    conn.execute("""
        CREATE TRIGGER trg_seller_location_business BEFORE INSERT ON seller_location
        WHEN NOT EXISTS (SELECT 1 FROM org_user WHERE user_id = NEW.user_id)
        BEGIN SELECT RAISE(ABORT, 'LOCATION_NOT_BUSINESS'); END""")
    conn.execute("""
        CREATE TRIGGER trg_seller_location_fixed BEFORE UPDATE ON seller_location
        WHEN NEW.user_id <> OLD.user_id OR NEW.address <> OLD.address OR NEW.wilaya <> OLD.wilaya
             OR NEW.latitude IS NOT OLD.latitude OR NEW.longitude IS NOT OLD.longitude
             OR OLD.status IN ('rejected', 'superseded')
             OR (OLD.status = 'verified' AND NEW.status <> 'superseded')
        BEGIN SELECT RAISE(ABORT, 'LOCATION_VERSION_FIXED'); END""")
    conn.execute("""CREATE TRIGGER trg_seller_location_keep BEFORE DELETE ON seller_location
                    BEGIN SELECT RAISE(ABORT, 'LOCATION_HISTORY_KEPT'); END""")

    conn.execute("""
        CREATE TABLE transaction_risk_signal (
            transaction_id     TEXT PRIMARY KEY REFERENCES "transaction"(transaction_id) ON DELETE RESTRICT,
            location_status    TEXT NOT NULL CHECK (location_status IN ('ok', 'denied', 'unavailable', 'timeout', 'declared')),
            latitude           REAL,
            longitude          REAL,
            accuracy_m         INTEGER,
            seller_location_id INTEGER REFERENCES seller_location(location_id) ON DELETE RESTRICT,
            distance_km        REAL,
            speed_kmh          REAL,
            flags              TEXT NOT NULL DEFAULT '[]',
            step_up_required   INTEGER NOT NULL DEFAULT 0 CHECK (step_up_required IN (0, 1)),
            step_up_method     TEXT CHECK (step_up_method IS NULL OR step_up_method IN ('passkey', 'totp', 'email_code', 'password', 'confirm')),
            step_up_reasons    TEXT NOT NULL DEFAULT '[]',
            created_at         TEXT NOT NULL,
            CHECK (location_status = 'ok' OR (latitude IS NULL AND longitude IS NULL))
        )""")
    for op in ("UPDATE", "DELETE"):
        conn.execute(f"""CREATE TRIGGER trg_risk_signal_{op.lower()} BEFORE {op} ON transaction_risk_signal
                         BEGIN SELECT RAISE(ABORT, 'RISK_SIGNAL_IMMUTABLE'); END""")

    conn.execute("""
        CREATE TABLE payment_step_up (
            challenge_id TEXT PRIMARY KEY REFERENCES auth_challenge(challenge_id) ON DELETE CASCADE,
            required     INTEGER NOT NULL CHECK (required IN (0, 1)),
            methods      TEXT NOT NULL,
            reasons      TEXT NOT NULL DEFAULT '[]',
            code_hash    TEXT,
            attempts     INTEGER NOT NULL DEFAULT 0,
            method_used  TEXT CHECK (method_used IS NULL OR method_used IN ('passkey', 'totp', 'email_code', 'password', 'confirm')),
            created_at   TEXT NOT NULL
        )""")
    conn.execute("""
        CREATE TRIGGER trg_payment_step_up_fixed BEFORE UPDATE ON payment_step_up
        WHEN NEW.required <> OLD.required OR NEW.methods <> OLD.methods OR NEW.code_hash IS NOT OLD.code_hash
             OR NEW.attempts < OLD.attempts OR OLD.method_used IS NOT NULL
        BEGIN SELECT RAISE(ABORT, 'STEP_UP_FIXED'); END""")

    conn.execute("ALTER TABLE product_service ADD COLUMN removed_at TEXT")
