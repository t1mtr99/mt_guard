"""QR lifecycle and the inventory attributes the lifecycle depends on.

Additive only (no table rebuild, no data change):
* product_service.stock_quantity  - units available; NULL = stock not tracked (all existing products).
* product_service.expires_at      - validity end of the product/stock; NULL = does not expire.
* qr_code.product_id              - the product a QR code identifies (NULL for merchant/payment QR codes).
* qr_code.token                   - unpredictable public reference printed in signed QR payloads.
* qr_code.replaces_qr_id          - replacement chain (new code -> the code it replaces).
* qr_code.status_changed_at / status_reason
* qr_event                        - lifecycle history of every QR code (rows cannot be edited; they are
                                    removed only with a product/code that was never used in a transaction).
* stock_movement                  - stock ledger (rows cannot be edited); one movement per (transaction, reason).
* job_run                         - outcome of scheduled jobs (QR lifecycle, backups).
* mfa_failure                     - wrong two-factor codes (database-backed lockout).

Reverse (if ever needed, after a backup): the new columns are nullable and unused by older code;
the three new tables can be dropped. See docs/QR-LIFECYCLE.md.
"""


def upgrade(conn):
    conn.execute("ALTER TABLE product_service ADD COLUMN stock_quantity INTEGER CHECK (stock_quantity IS NULL OR stock_quantity >= 0)")
    conn.execute("ALTER TABLE product_service ADD COLUMN expires_at TEXT CHECK (expires_at IS NULL OR expires_at GLOB "
                 "'[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*')")
    conn.execute("ALTER TABLE qr_code ADD COLUMN product_id TEXT REFERENCES product_service(product_id) ON DELETE RESTRICT")
    conn.execute("ALTER TABLE qr_code ADD COLUMN token TEXT CHECK (token IS NULL OR length(token) BETWEEN 16 AND 64)")
    conn.execute("ALTER TABLE qr_code ADD COLUMN replaces_qr_id TEXT REFERENCES qr_code(qr_code_id) ON DELETE RESTRICT")
    conn.execute("ALTER TABLE qr_code ADD COLUMN status_changed_at TEXT")
    conn.execute("ALTER TABLE qr_code ADD COLUMN status_reason TEXT CHECK (status_reason IS NULL OR length(status_reason) <= 300)")
    conn.execute("CREATE UNIQUE INDEX ux_qr_token ON qr_code(token) WHERE token IS NOT NULL")
    conn.execute("CREATE INDEX ix_qr_product ON qr_code(product_id)")
    # A product never has two codes presented as valid at the same time.
    conn.execute("CREATE UNIQUE INDEX ux_qr_one_active_per_product ON qr_code(product_id) "
                 "WHERE product_id IS NOT NULL AND qr_status = 'active'")
    conn.execute("CREATE UNIQUE INDEX ux_qr_replaced_once ON qr_code(replaces_qr_id) WHERE replaces_qr_id IS NOT NULL")

    conn.execute("""CREATE TABLE qr_event (
        event_id    INTEGER PRIMARY KEY,
        qr_code_id  TEXT NOT NULL REFERENCES qr_code(qr_code_id) ON DELETE RESTRICT,
        event       TEXT NOT NULL CHECK (event IN ('generated', 'expired', 'exhausted', 'revoked', 'replaced', 'status_set')),
        from_status TEXT,
        to_status   TEXT NOT NULL,
        reason      TEXT CHECK (reason IS NULL OR length(reason) <= 300),
        actor_id    INTEGER REFERENCES staff_account(account_id),
        source      TEXT NOT NULL CHECK (source IN ('product', 'lifecycle', 'scan', 'staff', 'execution', 'scheduler', 'migration')),
        created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')))""")
    conn.execute("CREATE INDEX ix_qr_event_qr ON qr_event(qr_code_id, event_id)")
    conn.execute("""CREATE TRIGGER trg_qr_event_append_only_u BEFORE UPDATE ON qr_event
                    BEGIN SELECT RAISE(ABORT, 'QR_EVENT_IMMUTABLE'); END""")

    conn.execute("""CREATE TABLE stock_movement (
        movement_id    INTEGER PRIMARY KEY,
        product_id     TEXT NOT NULL REFERENCES product_service(product_id) ON DELETE RESTRICT,
        delta          INTEGER NOT NULL,
        quantity_after INTEGER,
        reason         TEXT NOT NULL CHECK (reason IN ('set', 'sale', 'reversal')),
        transaction_id TEXT REFERENCES "transaction"(transaction_id) ON DELETE RESTRICT,
        actor_id       INTEGER REFERENCES staff_account(account_id),
        note           TEXT CHECK (note IS NULL OR length(note) <= 200),
        created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')))""")
    # A sale or a reversal moves stock once per transaction, however often the event is replayed.
    conn.execute("CREATE UNIQUE INDEX ux_stock_once_per_tx ON stock_movement(transaction_id, reason) WHERE transaction_id IS NOT NULL")
    conn.execute("CREATE INDEX ix_stock_product ON stock_movement(product_id, movement_id)")
    conn.execute("""CREATE TRIGGER trg_stock_append_only_u BEFORE UPDATE ON stock_movement
                    BEGIN SELECT RAISE(ABORT, 'STOCK_LEDGER_IMMUTABLE'); END""")

    conn.execute("""CREATE TABLE job_run (
        run_id      INTEGER PRIMARY KEY,
        job         TEXT NOT NULL CHECK (length(job) BETWEEN 1 AND 40),
        started_at  TEXT NOT NULL,
        finished_at TEXT,
        ok          INTEGER CHECK (ok IN (0, 1)),
        attempts    INTEGER NOT NULL DEFAULT 1,
        details     TEXT CHECK (details IS NULL OR length(details) <= 4000))""")
    conn.execute("CREATE INDEX ix_job_run ON job_run(job, run_id)")

    # Two-factor failures, kept in the database so the lockout survives restarts and covers every worker.
    conn.execute("""CREATE TABLE mfa_failure (
        failure_id     INTEGER PRIMARY KEY,
        principal_type TEXT NOT NULL CHECK (principal_type IN ('staff', 'customer')),
        principal_id   TEXT NOT NULL,
        created_at     TEXT NOT NULL)""")
    conn.execute("CREATE INDEX ix_mfa_failure ON mfa_failure(principal_type, principal_id, created_at)")

    # Existing QR codes: history starts with their current state; nothing else changes.
    conn.execute("""INSERT INTO qr_event(qr_code_id, event, from_status, to_status, reason, source)
                    SELECT qr_code_id, 'status_set', NULL, qr_status, 'Status before lifecycle tracking', 'migration' FROM qr_code""")
