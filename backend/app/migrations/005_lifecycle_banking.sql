-- 005_lifecycle_banking.sql
-- amlg:foreign-keys-off   (table rebuilds below; foreign keys are re-checked before COMMIT)
--
-- Phase 1-4 of the hardening plan:
--   * decision status gains REJECTED; execution lifecycle kept separate (Approved != Executed)
--   * transactions are never deleted; executed ones are never edited (database guards)
--   * signed approvals, dual approval, pending admin actions (dual control)
--   * mandatory MFA for every human (staff and customers), trusted devices, step-up
--   * banks (tenants), OAuth2 machine clients, request signing, replay protection, webhooks
--   * audit hash chain, versioned detection settings, import logs
-- Existing rows are copied, never dropped. A backup is taken by manage.py before migrating.

-- =========================================================================================
-- 1. Banks (tenants)
-- =========================================================================================
CREATE TABLE bank (
    bank_id    TEXT PRIMARY KEY CHECK (length(bank_id) BETWEEN 2 AND 32),
    name       TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 2 AND 120),
    bank_code  TEXT UNIQUE CHECK (bank_code IS NULL OR length(bank_code) BETWEEN 2 AND 20),
    is_active  INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

ALTER TABLE "user" ADD COLUMN bank_id TEXT REFERENCES bank(bank_id);
CREATE INDEX ix_user_bank ON "user"(bank_id);
-- Staff with bank_id = NULL are platform staff; with a bank_id they only see that bank.
ALTER TABLE staff_account ADD COLUMN bank_id TEXT REFERENCES bank(bank_id);
ALTER TABLE staff_account ADD COLUMN preferred_language TEXT CHECK (preferred_language IS NULL OR preferred_language IN ('ar', 'fr', 'en'));
ALTER TABLE staff_account ADD COLUMN preferred_theme TEXT CHECK (preferred_theme IS NULL OR preferred_theme IN ('light', 'dark', 'system'));
ALTER TABLE customer_credential ADD COLUMN preferred_language TEXT CHECK (preferred_language IS NULL OR preferred_language IN ('ar', 'fr', 'en'));
ALTER TABLE customer_credential ADD COLUMN preferred_theme TEXT CHECK (preferred_theme IS NULL OR preferred_theme IN ('light', 'dark', 'system'));

-- =========================================================================================
-- 2. TRANSACTION rebuild: REJECTED status, lifecycle, provenance, integrity
-- =========================================================================================
CREATE TABLE transaction_new (
    transaction_id     TEXT PRIMARY KEY CHECK (length(transaction_id) BETWEEN 1 AND 64),
    transaction_type   TEXT NOT NULL REFERENCES transaction_type(code),
    transaction_date   TEXT NOT NULL CHECK (transaction_date GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]'),
    transaction_time   TEXT NOT NULL CHECK (transaction_time GLOB '[0-2][0-9]:[0-5][0-9]:[0-5][0-9]'),
    transaction_amount INTEGER NOT NULL CHECK (transaction_amount > 0),
    device_id          TEXT CHECK (device_id IS NULL OR length(device_id) <= 128),
    ip                 TEXT CHECK (ip IS NULL OR length(ip) <= 45),
    sender_id          TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE RESTRICT,
    receiver_id        TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE RESTRICT,
    product_id         TEXT REFERENCES product_service(product_id) ON DELETE RESTRICT,
    qr_code_id         TEXT REFERENCES qr_code(qr_code_id) ON DELETE RESTRICT,
    created_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    -- decision (what AML Guardian decided)
    transaction_status TEXT NOT NULL DEFAULT 'REVIEW'
        CHECK (transaction_status IN ('APPROVED', 'REVIEW', 'REJECTED', 'BLOCKED')),
    status_source      TEXT NOT NULL DEFAULT 'auto' CHECK (status_source IN ('auto', 'manual')),
    status_reason      TEXT CHECK (status_reason IS NULL OR length(status_reason) <= 1000),
    status_changed_by  INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL,
    status_changed_at  TEXT,
    status_version     INTEGER NOT NULL DEFAULT 0,
    transaction_location TEXT CHECK (transaction_location IS NULL OR length(transaction_location) BETWEEN 1 AND 120),
    -- provenance
    origin             TEXT NOT NULL DEFAULT 'staff' CHECK (origin IN ('staff', 'import', 'portal', 'bank_api')),
    created_by         INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL,
    -- execution (what the bank / simulator did). NULL = not handed over for execution.
    execution_status   TEXT CHECK (execution_status IS NULL OR execution_status IN
                           ('processing', 'executed', 'failed', 'reversal_requested', 'reversed')),
    execution_source   TEXT CHECK (execution_source IS NULL OR execution_source IN ('simulator', 'bank')),
    execution_ref      TEXT CHECK (execution_ref IS NULL OR length(execution_ref) <= 120),
    execution_updated_at TEXT,
    -- integrity: keyed fingerprint of the financial fields, and the signed approval
    integrity_fingerprint TEXT,
    approved_fingerprint  TEXT,
    approval_signature    TEXT,
    CHECK (sender_id <> receiver_id),
    CHECK (execution_status IS NULL OR transaction_status = 'APPROVED')
);

INSERT INTO transaction_new (transaction_id, transaction_type, transaction_date, transaction_time, transaction_amount,
    device_id, ip, sender_id, receiver_id, product_id, qr_code_id, created_at, transaction_status, status_source,
    status_reason, status_changed_by, status_changed_at, status_version, transaction_location, origin,
    execution_status, execution_source, execution_updated_at)
SELECT t.transaction_id, t.transaction_type, t.transaction_date, t.transaction_time, t.transaction_amount,
    t.device_id, t.ip, t.sender_id, t.receiver_id, t.product_id, t.qr_code_id, t.created_at, t.transaction_status, t.status_source,
    t.status_reason, t.status_changed_by, t.status_changed_at, t.status_version, t.transaction_location,
    CASE WHEN pp.payment_id IS NOT NULL THEN 'portal' ELSE 'staff' END,
    CASE WHEN pp.simulated_result = 'authorized' AND t.transaction_status = 'APPROVED' THEN 'executed' END,
    CASE WHEN pp.simulated_result = 'authorized' AND t.transaction_status = 'APPROVED' THEN 'simulator' END,
    CASE WHEN pp.simulated_result = 'authorized' AND t.transaction_status = 'APPROVED' THEN pp.created_at END
FROM "transaction" t LEFT JOIN portal_payment pp ON pp.transaction_id = t.transaction_id;

DROP TABLE "transaction";
ALTER TABLE transaction_new RENAME TO "transaction";

CREATE INDEX ix_tx_sender_dt   ON "transaction"(sender_id, transaction_date, transaction_time);
CREATE INDEX ix_tx_receiver_dt ON "transaction"(receiver_id, transaction_date, transaction_time);
CREATE INDEX ix_tx_dt          ON "transaction"(transaction_date, transaction_time);
CREATE INDEX ix_tx_device      ON "transaction"(device_id);
CREATE INDEX ix_tx_ip          ON "transaction"(ip);
CREATE INDEX ix_tx_qr          ON "transaction"(qr_code_id);
CREATE INDEX ix_tx_product     ON "transaction"(product_id);
CREATE INDEX ix_tx_type        ON "transaction"(transaction_type);
CREATE INDEX ix_tx_amount      ON "transaction"(transaction_amount);
CREATE INDEX ix_tx_status      ON "transaction"(transaction_status);
CREATE INDEX ix_tx_exec        ON "transaction"(execution_status);
CREATE INDEX ix_tx_origin      ON "transaction"(origin);

-- Type consistency (from 001) ---------------------------------------------------------------
CREATE TRIGGER trg_tx_type_consistency_ins
BEFORE INSERT ON "transaction"
BEGIN
    SELECT RAISE(ABORT, 'TX_SENDER_SUBTYPE_MISSING')
    WHERE (SELECT COUNT(*) FROM p_user WHERE user_id = NEW.sender_id)
        + (SELECT COUNT(*) FROM org_user WHERE user_id = NEW.sender_id) <> 1;
    SELECT RAISE(ABORT, 'TX_RECEIVER_SUBTYPE_MISSING')
    WHERE (SELECT COUNT(*) FROM p_user WHERE user_id = NEW.receiver_id)
        + (SELECT COUNT(*) FROM org_user WHERE user_id = NEW.receiver_id) <> 1;
    SELECT RAISE(ABORT, 'TX_TYPE_INCONSISTENT')
    WHERE NOT EXISTS (
        SELECT 1 FROM transaction_type tt
        WHERE tt.code = NEW.transaction_type
          AND tt.sender_kind   = (SELECT kind FROM "user" WHERE user_id = NEW.sender_id)
          AND tt.receiver_kind = (SELECT kind FROM "user" WHERE user_id = NEW.receiver_id)
    );
END;

CREATE TRIGGER trg_tx_type_consistency_upd
BEFORE UPDATE OF transaction_type, sender_id, receiver_id ON "transaction"
BEGIN
    SELECT RAISE(ABORT, 'TX_TYPE_INCONSISTENT')
    WHERE NOT EXISTS (
        SELECT 1 FROM transaction_type tt
        WHERE tt.code = NEW.transaction_type
          AND tt.sender_kind   = (SELECT kind FROM "user" WHERE user_id = NEW.sender_id)
          AND tt.receiver_kind = (SELECT kind FROM "user" WHERE user_id = NEW.receiver_id)
    );
END;

-- Transactions are never deleted (finding H3): reject, block or reverse instead.
CREATE TRIGGER trg_tx_no_delete
BEFORE DELETE ON "transaction"
BEGIN
    SELECT RAISE(ABORT, 'TX_DELETE_FORBIDDEN');
END;

-- Once handed over for execution, the financial fields are frozen.
CREATE TRIGGER trg_tx_frozen_after_execution
BEFORE UPDATE OF transaction_type, transaction_date, transaction_time, transaction_amount, sender_id, receiver_id,
                 product_id, qr_code_id ON "transaction"
WHEN OLD.execution_status IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'TX_FROZEN_AFTER_EXECUTION');
END;



-- =========================================================================================
-- 3. Status history rebuild (REJECTED allowed) + its triggers
-- =========================================================================================
CREATE TABLE status_history_new (
    history_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    transaction_id TEXT NOT NULL,
    from_status    TEXT CHECK (from_status IS NULL OR from_status IN ('APPROVED', 'REVIEW', 'REJECTED', 'BLOCKED')),
    to_status      TEXT NOT NULL CHECK (to_status IN ('APPROVED', 'REVIEW', 'REJECTED', 'BLOCKED')),
    source         TEXT NOT NULL CHECK (source IN ('auto', 'manual', 'migration', 'direct')),
    reason         TEXT,
    account_id     INTEGER,
    username       TEXT,
    created_at     TEXT NOT NULL
);
INSERT INTO status_history_new SELECT * FROM transaction_status_history;
DROP TABLE transaction_status_history;
ALTER TABLE status_history_new RENAME TO transaction_status_history;
CREATE INDEX ix_status_history_tx ON transaction_status_history(transaction_id, history_id);

CREATE TRIGGER trg_status_history_no_update
BEFORE UPDATE ON transaction_status_history
BEGIN
    SELECT RAISE(ABORT, 'STATUS_HISTORY_IMMUTABLE');
END;

CREATE TRIGGER trg_status_history_no_delete
BEFORE DELETE ON transaction_status_history
BEGIN
    SELECT RAISE(ABORT, 'STATUS_HISTORY_IMMUTABLE');
END;

CREATE TRIGGER trg_tx_status_history_insert
AFTER INSERT ON "transaction"
BEGIN
    INSERT INTO transaction_status_history(transaction_id, from_status, to_status, source, reason, account_id, username, created_at)
    VALUES (NEW.transaction_id, NULL, NEW.transaction_status, NEW.status_source, NEW.status_reason, NEW.status_changed_by,
            (SELECT username FROM staff_account WHERE account_id = NEW.status_changed_by),
            COALESCE(NEW.status_changed_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')));
END;

CREATE TRIGGER trg_tx_status_history_update
AFTER UPDATE OF transaction_status, status_version ON "transaction"
WHEN NEW.transaction_status IS NOT OLD.transaction_status OR NEW.status_version IS NOT OLD.status_version
BEGIN
    INSERT INTO transaction_status_history(transaction_id, from_status, to_status, source, reason, account_id, username, created_at)
    VALUES (NEW.transaction_id, OLD.transaction_status, NEW.transaction_status,
            CASE WHEN NEW.status_version IS OLD.status_version THEN 'direct' ELSE NEW.status_source END,
            CASE WHEN NEW.status_version IS OLD.status_version THEN NULL ELSE NEW.status_reason END,
            CASE WHEN NEW.status_version IS OLD.status_version THEN NULL ELSE NEW.status_changed_by END,
            CASE WHEN NEW.status_version IS OLD.status_version THEN NULL
                 ELSE (SELECT username FROM staff_account WHERE account_id = NEW.status_changed_by) END,
            CASE WHEN NEW.status_version IS OLD.status_version THEN strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                 ELSE NEW.status_changed_at END);
END;

-- =========================================================================================
-- 4. Approvals (dual approval, separation of duties) and dual-control admin actions
-- =========================================================================================
CREATE TABLE transaction_approval (
    approval_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    transaction_id  TEXT NOT NULL,
    account_id      INTEGER NOT NULL REFERENCES staff_account(account_id),
    username        TEXT NOT NULL,
    reason          TEXT NOT NULL CHECK (length(reason) BETWEEN 3 AND 1000),
    fingerprint     TEXT NOT NULL,
    status_version  INTEGER NOT NULL,
    signature       TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    consumed_at     TEXT,
    invalidated_at  TEXT,
    invalidated_reason TEXT
);
CREATE INDEX ix_approval_tx ON transaction_approval(transaction_id);
CREATE UNIQUE INDEX ux_approval_open_per_person ON transaction_approval(transaction_id, account_id, status_version)
    WHERE invalidated_at IS NULL;
CREATE TRIGGER trg_approval_no_delete BEFORE DELETE ON transaction_approval
BEGIN
    SELECT RAISE(ABORT, 'APPROVAL_IMMUTABLE');
END;

-- Any change of the financial fields invalidates every approval given before (finding C1).
CREATE TRIGGER trg_tx_invalidate_approvals
AFTER UPDATE OF transaction_type, transaction_date, transaction_time, transaction_amount, sender_id, receiver_id,
                product_id, qr_code_id ON "transaction"
BEGIN
    UPDATE transaction_approval SET invalidated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
           invalidated_reason = 'transaction details changed'
     WHERE transaction_id = NEW.transaction_id AND invalidated_at IS NULL;
    UPDATE "transaction" SET approved_fingerprint = NULL, approval_signature = NULL
     WHERE transaction_id = NEW.transaction_id;
END;

CREATE TABLE pending_action (
    action_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    action_type   TEXT NOT NULL,
    target        TEXT,
    payload       TEXT NOT NULL,
    payload_hash  TEXT NOT NULL,
    bank_id       TEXT REFERENCES bank(bank_id),
    requested_by  INTEGER NOT NULL REFERENCES staff_account(account_id),
    requested_at  TEXT NOT NULL,
    reason        TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'executed', 'rejected', 'expired', 'failed')),
    decided_by    INTEGER REFERENCES staff_account(account_id),
    decided_at    TEXT,
    decision_note TEXT,
    result        TEXT,
    expires_at    TEXT NOT NULL
);
CREATE INDEX ix_pending_action_status ON pending_action(status);

-- =========================================================================================
-- 5. Mandatory MFA for every human, trusted devices, session hardening
-- =========================================================================================
-- principal_type: 'staff' (staff_account.account_id) or 'customer' (customer_credential.user_id).
-- secret_enc is AES-256-GCM ciphertext; the key never lives in the database.
CREATE TABLE mfa_factor (
    principal_type TEXT NOT NULL CHECK (principal_type IN ('staff', 'customer')),
    principal_id   TEXT NOT NULL,
    secret_enc     TEXT,
    pending_secret_enc TEXT,         -- new secret awaiting confirmation (device change)
    enabled        INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    last_step      INTEGER,
    created_at     TEXT NOT NULL,
    enabled_at     TEXT,
    PRIMARY KEY (principal_type, principal_id)
);

CREATE TABLE mfa_recovery_code (
    principal_type TEXT NOT NULL CHECK (principal_type IN ('staff', 'customer')),
    principal_id   TEXT NOT NULL,
    code_hash      TEXT NOT NULL,
    used_at        TEXT,
    PRIMARY KEY (principal_type, principal_id, code_hash)
);

-- Trusted devices: a random token in an HttpOnly cookie, stored here as a keyed hash only.
-- Valid exactly 7 days from creation; never extended; revocable; never used for step-up.
CREATE TABLE trusted_device (
    device_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    principal_type TEXT NOT NULL CHECK (principal_type IN ('staff', 'customer')),
    principal_id   TEXT NOT NULL,
    token_hash     TEXT NOT NULL UNIQUE,
    label          TEXT,
    created_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    last_used_at   TEXT,
    created_ip     TEXT,
    revoked_at     TEXT,
    revoked_reason TEXT
);
CREATE INDEX ix_trusted_device_principal ON trusted_device(principal_type, principal_id);

ALTER TABLE staff_session ADD COLUMN ua_hash TEXT;
ALTER TABLE staff_session ADD COLUMN mfa_at TEXT;
ALTER TABLE staff_session ADD COLUMN stepup_at TEXT;
ALTER TABLE staff_session ADD COLUMN auth_method TEXT;
ALTER TABLE customer_session ADD COLUMN ua_hash TEXT;
ALTER TABLE customer_session ADD COLUMN mfa_at TEXT;
ALTER TABLE customer_session ADD COLUMN stepup_at TEXT;
ALTER TABLE customer_session ADD COLUMN auth_method TEXT;

-- =========================================================================================
-- 6. Machine clients: OAuth2 client credentials, signing secrets, rotation (rebuild)
-- =========================================================================================
CREATE TABLE api_client_new (
    client_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 3 AND 80),
    bank_id        TEXT REFERENCES bank(bank_id),
    auth_type      TEXT NOT NULL DEFAULT 'oauth2' CHECK (auth_type IN ('legacy_token', 'oauth2')),
    client_uid     TEXT UNIQUE,
    token_hash     TEXT UNIQUE,
    token_hint     TEXT,
    secret_hash    TEXT,
    signing_secret_enc TEXT,
    prev_secret_hash TEXT,
    prev_signing_secret_enc TEXT,
    prev_valid_until TEXT,
    scopes         TEXT NOT NULL,
    mtls_fingerprint TEXT,
    is_active      INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_by     INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL,
    created_at     TEXT NOT NULL,
    rotated_at     TEXT,
    last_used_at   TEXT
);
INSERT INTO api_client_new (client_id, name, auth_type, token_hash, token_hint, scopes, is_active, created_by, created_at, last_used_at)
SELECT client_id, name, 'legacy_token', token_hash, token_hint, scopes, is_active, created_by, created_at, last_used_at FROM api_client;
DROP TABLE api_client;
ALTER TABLE api_client_new RENAME TO api_client;

CREATE TABLE oauth_token (
    token_hash TEXT PRIMARY KEY,
    client_id  INTEGER NOT NULL REFERENCES api_client(client_id),
    scopes     TEXT NOT NULL,
    issued_at  TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX ix_oauth_token_client ON oauth_token(client_id);

-- Replay protection: a (client, nonce) pair is accepted once.
CREATE TABLE api_nonce (
    client_id INTEGER NOT NULL,
    nonce     TEXT NOT NULL,
    seen_at   TEXT NOT NULL,
    PRIMARY KEY (client_id, nonce)
);

-- Idempotent bank API calls: same key -> same stored response.
CREATE TABLE bank_request (
    client_id       INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash    TEXT NOT NULL,
    response        TEXT NOT NULL,
    status_code     INTEGER NOT NULL,
    created_at      TEXT NOT NULL,
    PRIMARY KEY (client_id, idempotency_key)
);

-- Signed outbound notifications to banks (decision changes, execution requests).
CREATE TABLE webhook_endpoint (
    bank_id    TEXT PRIMARY KEY REFERENCES bank(bank_id),
    url        TEXT NOT NULL CHECK (url LIKE 'https://%'),
    secret_enc TEXT NOT NULL,
    is_active  INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL
);
CREATE TABLE webhook_outbox (
    event_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    bank_id      TEXT NOT NULL REFERENCES bank(bank_id),
    event_type   TEXT NOT NULL,
    payload      TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    attempts     INTEGER NOT NULL DEFAULT 0,
    delivered_at TEXT,
    last_error   TEXT
);
CREATE INDEX ix_webhook_pending ON webhook_outbox(delivered_at, bank_id);

-- =========================================================================================
-- 7. Tamper evidence, configuration history, import logs
-- =========================================================================================
-- Audit chain: entry_hash = HMAC(key, prev_hash | row). Rows before this migration are not chained.
ALTER TABLE audit_log ADD COLUMN bank_id TEXT;
ALTER TABLE audit_log ADD COLUMN prev_hash TEXT;
ALTER TABLE audit_log ADD COLUMN entry_hash TEXT;

-- Every saved detection configuration is kept; each assessment records the version it used.
CREATE TABLE app_setting_version (
    version    INTEGER PRIMARY KEY AUTOINCREMENT,
    key        TEXT NOT NULL,
    value      TEXT NOT NULL,
    created_at TEXT NOT NULL,
    created_by INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL,
    approved_by INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL
);
CREATE TRIGGER trg_setting_version_no_update BEFORE UPDATE ON app_setting_version
BEGIN
    SELECT RAISE(ABORT, 'SETTING_HISTORY_IMMUTABLE');
END;
CREATE TRIGGER trg_setting_version_no_delete BEFORE DELETE ON app_setting_version
BEGIN
    SELECT RAISE(ABORT, 'SETTING_HISTORY_IMMUTABLE');
END;
ALTER TABLE risk_assessment ADD COLUMN config_version INTEGER;

CREATE TABLE import_log (
    import_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    entity        TEXT NOT NULL,
    filename      TEXT,
    file_sha256   TEXT NOT NULL,
    file_bytes    INTEGER NOT NULL,
    rows_total    INTEGER NOT NULL,
    rows_valid    INTEGER NOT NULL,
    rows_rejected INTEGER NOT NULL,
    dry_run       INTEGER NOT NULL CHECK (dry_run IN (0, 1)),
    committed     INTEGER NOT NULL CHECK (committed IN (0, 1)),
    errors        TEXT,
    analysis      TEXT,
    account_id    INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL,
    created_at    TEXT NOT NULL
);
