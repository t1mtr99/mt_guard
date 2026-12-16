-- 004_portal_security.sql
-- Customer portal (credentials, sessions, payment requests), transaction location,
-- and security hardening (immutable audit log, staff 2FA, machine API clients).
-- Non-destructive: new tables, ADD COLUMN and triggers only.

-- 1. TRANSACTION location (decision point 7: restored as a nullable attribute) ----------
-- Where the payer declared / the channel reported the payment was made (a wilaya / city).
ALTER TABLE "transaction" ADD COLUMN transaction_location TEXT
    CHECK (transaction_location IS NULL OR length(transaction_location) BETWEEN 1 AND 120);

-- 2. Customer portal ------------------------------------------------------------------
-- Login credentials for domain users (USER). Not a second user model: identity, account and
-- profile stay in USER / P_USER / ORG_USER; this table only holds the secret to sign in.
CREATE TABLE customer_credential (
    user_id       TEXT PRIMARY KEY REFERENCES "user"(user_id) ON DELETE CASCADE,
    login_email   TEXT NOT NULL UNIQUE COLLATE NOCASE CHECK (length(login_email) BETWEEN 3 AND 254),
    password_hash TEXT NOT NULL,
    is_active     INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until  TEXT,
    last_login_at TEXT,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- Customer sessions are kept apart from staff sessions: a customer token can never be
-- accepted where a staff session is required, and vice versa.
CREATE TABLE customer_session (
    token_hash   TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES customer_credential(user_id) ON DELETE CASCADE,
    csrf_token   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    ip           TEXT,
    user_agent   TEXT
);
CREATE INDEX ix_customer_session_user ON customer_session(user_id);

-- One-time activation codes, issued by an administrator so an existing bank customer
-- (already in USER) can open portal access without creating a duplicate USER.
CREATE TABLE customer_activation (
    user_id    TEXT PRIMARY KEY REFERENCES "user"(user_id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_by INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

-- One row per payment initiated in the portal: links the request to the TRANSACTION row,
-- carries the idempotency key (no double payment on double click) and the payment method.
CREATE TABLE portal_payment (
    payment_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 8 AND 64),
    transaction_id  TEXT NOT NULL UNIQUE REFERENCES "transaction"(transaction_id) ON DELETE CASCADE,
    payment_method  TEXT NOT NULL CHECK (payment_method IN ('account_transfer', 'qr_code')),
    simulated_result TEXT CHECK (simulated_result IS NULL OR simulated_result IN ('authorized', 'held', 'refused')),
    created_at      TEXT NOT NULL,
    UNIQUE (user_id, idempotency_key)
);

-- 3. Security hardening -----------------------------------------------------------------
-- Who performed an audited action: a staff member, a customer, a machine client or the system.
ALTER TABLE audit_log ADD COLUMN actor_type TEXT NOT NULL DEFAULT 'staff'
    CHECK (actor_type IN ('staff', 'customer', 'api_client', 'system'));

-- The audit log is append-only (finding F3).
CREATE TRIGGER trg_audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'AUDIT_LOG_IMMUTABLE');
END;

CREATE TRIGGER trg_audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'AUDIT_LOG_IMMUTABLE');
END;

-- Staff two-factor authentication (TOTP, RFC 6238) (finding F4).
ALTER TABLE staff_account ADD COLUMN totp_secret TEXT;
ALTER TABLE staff_account ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1));
ALTER TABLE staff_account ADD COLUMN totp_last_step INTEGER;

CREATE TABLE staff_recovery_code (
    account_id INTEGER NOT NULL REFERENCES staff_account(account_id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    used_at    TEXT,
    PRIMARY KEY (account_id, code_hash)
);

-- Machine clients (payment switch / core banking) calling the processing gate with a
-- bearer token instead of a staff session (finding F6). Only a hash of the token is kept.
CREATE TABLE api_client (
    client_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 3 AND 80),
    token_hash   TEXT NOT NULL UNIQUE,
    token_hint   TEXT NOT NULL,
    scopes       TEXT NOT NULL CHECK (scopes IN ('transactions:authorize')),
    is_active    INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_by   INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL,
    created_at   TEXT NOT NULL,
    last_used_at TEXT
);
