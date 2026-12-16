-- 003_transaction_status.sql
-- Adds the transaction decision status (APPROVED / REVIEW / BLOCKED) to TRANSACTION,
-- with an immutable history of every status decision.
-- Non-destructive: only ADD COLUMN, new tables and triggers. Existing rows are kept and
-- receive an initial status derived from their latest risk assessment.

-- 1. Status columns on TRANSACTION -------------------------------------------------
-- transaction_status : constrained to the three allowed values; new rows start in REVIEW
-- until the detection engine evaluates them.
ALTER TABLE "transaction" ADD COLUMN transaction_status TEXT NOT NULL DEFAULT 'REVIEW'
    CHECK (transaction_status IN ('APPROVED', 'REVIEW', 'BLOCKED'));
-- Who decided the current status: the detection engine ('auto') or a staff member ('manual').
-- Manual decisions are never overwritten by detection.
ALTER TABLE "transaction" ADD COLUMN status_source TEXT NOT NULL DEFAULT 'auto'
    CHECK (status_source IN ('auto', 'manual'));
ALTER TABLE "transaction" ADD COLUMN status_reason TEXT
    CHECK (status_reason IS NULL OR length(status_reason) <= 1000);
ALTER TABLE "transaction" ADD COLUMN status_changed_by INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL;
ALTER TABLE "transaction" ADD COLUMN status_changed_at TEXT;
-- Incremented by the application on every status decision; lets the trigger tell an
-- application decision from a change made directly in the database.
ALTER TABLE "transaction" ADD COLUMN status_version INTEGER NOT NULL DEFAULT 0;

CREATE INDEX ix_tx_status ON "transaction"(transaction_status);

-- 2. Initial status for existing records ----------------------------------------------
-- low -> APPROVED, medium -> REVIEW, high / critical -> BLOCKED, not scored -> REVIEW.
UPDATE "transaction" SET
    transaction_status = COALESCE((
        SELECT CASE ra.risk_level WHEN 'low' THEN 'APPROVED' WHEN 'medium' THEN 'REVIEW' ELSE 'BLOCKED' END
        FROM risk_assessment ra WHERE ra.transaction_id = "transaction".transaction_id), 'REVIEW'),
    status_source = 'auto',
    status_reason = 'Initial status set by migration 003 from the latest risk level.',
    status_changed_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
    status_version = 1;

-- 3. Immutable status history -------------------------------------------------------
-- No foreign key on transaction_id on purpose: the history outlives a deleted transaction.
-- username is a snapshot so the record stays readable if the account is renamed or removed.
CREATE TABLE transaction_status_history (
    history_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    transaction_id TEXT NOT NULL,
    from_status    TEXT CHECK (from_status IS NULL OR from_status IN ('APPROVED', 'REVIEW', 'BLOCKED')),
    to_status      TEXT NOT NULL CHECK (to_status IN ('APPROVED', 'REVIEW', 'BLOCKED')),
    source         TEXT NOT NULL CHECK (source IN ('auto', 'manual', 'migration', 'direct')),
    reason         TEXT,
    account_id     INTEGER,
    username       TEXT,
    created_at     TEXT NOT NULL
);
CREATE INDEX ix_status_history_tx ON transaction_status_history(transaction_id, history_id);

INSERT INTO transaction_status_history(transaction_id, from_status, to_status, source, reason, created_at)
SELECT transaction_id, NULL, transaction_status, 'migration', status_reason, status_changed_at FROM "transaction";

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

-- 4. Every status decision is recorded by the database itself ------------------------
-- The application sets status_source / status_reason / status_changed_by / status_changed_at
-- and increments status_version together with the status. A change made outside the
-- application (status changed, status_version untouched) is still recorded, as 'direct'.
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
