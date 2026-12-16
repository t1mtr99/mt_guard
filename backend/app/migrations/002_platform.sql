-- 002_platform.sql
-- Platform tables. These are NOT part of the conceptual financial model (MCD);
-- they support staff access, detection results, investigations and auditing.

-- Staff accounts (analysts, administrators). Distinct from domain USER.
CREATE TABLE staff_account (
    account_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE CHECK (length(username) BETWEEN 3 AND 40),
    full_name     TEXT NOT NULL CHECK (length(full_name) BETWEEN 1 AND 120),
    role          TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    password_hash TEXT NOT NULL,
    is_active     INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until  TEXT,
    last_login_at TEXT,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- Server-side sessions. Only a SHA-256 hash of the session token is stored.
CREATE TABLE staff_session (
    token_hash  TEXT PRIMARY KEY,
    account_id  INTEGER NOT NULL REFERENCES staff_account(account_id) ON DELETE CASCADE,
    csrf_token  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    ip          TEXT,
    user_agent  TEXT
);
CREATE INDEX ix_session_account ON staff_session(account_id);

-- Configurable settings (detection thresholds, preferences). JSON-encoded values.
CREATE TABLE app_setting (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_by INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL
);

-- Latest risk assessment per transaction, produced by a detector.
CREATE TABLE risk_assessment (
    transaction_id   TEXT PRIMARY KEY REFERENCES "transaction"(transaction_id) ON DELETE CASCADE,
    risk_score       INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_level       TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
    triggered_rules  TEXT NOT NULL,          -- JSON array of rule results
    indicators       TEXT NOT NULL,          -- JSON object of computed indicators
    detector         TEXT NOT NULL,          -- 'rules' (baseline) or 'model'
    detector_version TEXT NOT NULL,
    assessed_at      TEXT NOT NULL
);
CREATE INDEX ix_risk_level ON risk_assessment(risk_level);

-- Alerts: the investigation workflow, kept separate from the transaction record.
CREATE TABLE alert (
    alert_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    transaction_id   TEXT NOT NULL UNIQUE REFERENCES "transaction"(transaction_id) ON DELETE CASCADE,
    risk_score       INTEGER NOT NULL,
    risk_level       TEXT NOT NULL CHECK (risk_level IN ('medium', 'high', 'critical')),
    detection_reason TEXT NOT NULL,
    triggered_rules  TEXT NOT NULL,
    detector         TEXT NOT NULL,
    detector_version TEXT NOT NULL,
    detected_at      TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'new'
                     CHECK (status IN ('new', 'investigating', 'escalated', 'confirmed_fraud', 'false_positive', 'closed')),
    recommended_status TEXT NOT NULL CHECK (recommended_status IN ('investigating', 'escalated')),
    assigned_to      INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL,
    resolution_notes TEXT,
    updated_at       TEXT NOT NULL
);
CREATE INDEX ix_alert_status ON alert(status);
CREATE INDEX ix_alert_level  ON alert(risk_level);
CREATE INDEX ix_alert_detected ON alert(detected_at);

-- Investigation history for each alert.
CREATE TABLE alert_event (
    event_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id   INTEGER NOT NULL REFERENCES alert(alert_id) ON DELETE CASCADE,
    account_id INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('created', 'status_changed', 'assigned', 'note', 'rescored')),
    from_value TEXT,
    to_value   TEXT,
    note       TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX ix_alert_event_alert ON alert_event(alert_id);

-- Audit log for sensitive and administrative operations.
CREATE TABLE audit_log (
    audit_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id  INTEGER REFERENCES staff_account(account_id) ON DELETE SET NULL,
    username    TEXT,
    action      TEXT NOT NULL,
    entity      TEXT,
    entity_id   TEXT,
    details     TEXT,
    ip          TEXT,
    created_at  TEXT NOT NULL
);
CREATE INDEX ix_audit_created ON audit_log(created_at);
