-- 001_domain.sql
-- Conceptual reference: "Simplified MCD -- fraud detection" (Database_architecture.docx)
-- Physical model for SQLite. Every logical type in the MCD is preserved; where SQLite
-- lacks a native type the representation is documented next to the column.

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- Classes (domain types), stored as reference tables so they are typed values,
-- not free strings. The backend mirrors them as Python Enum / class objects.
-- ---------------------------------------------------------------------------

-- transaction_type : Class, values fixed by the MCD consistency rule.
CREATE TABLE transaction_type (
    code        TEXT PRIMARY KEY CHECK (code IN ('B2B', 'P2B', 'P2P')),
    sender_kind TEXT NOT NULL CHECK (sender_kind IN ('P', 'ORG')),
    receiver_kind TEXT NOT NULL CHECK (receiver_kind IN ('P', 'ORG')),
    label       TEXT NOT NULL,
    UNIQUE (sender_kind, receiver_kind)
);
INSERT INTO transaction_type (code, sender_kind, receiver_kind, label) VALUES
    ('P2P', 'P',   'P',   'Person to person'),
    ('P2B', 'P',   'ORG', 'Person to business'),
    ('B2B', 'ORG', 'ORG', 'Business to business');

-- legal_form : Class. The documents name the attribute but not its values, so the
-- table starts EMPTY and administrators maintain it (Settings > Legal forms).
CREATE TABLE legal_form (
    code        TEXT PRIMARY KEY CHECK (length(code) BETWEEN 1 AND 20),
    label       TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 120),
    description TEXT
);

-- ---------------------------------------------------------------------------
-- USER and its exclusive + total (XT) specialization into P_USER / ORG_USER.
-- Exclusivity: each subtype row carries a fixed kind and references (user_id, kind).
-- Totality: users are created with their subtype in one DB transaction (service
-- layer) and no transaction may reference a user lacking its subtype (triggers).
-- ---------------------------------------------------------------------------
CREATE TABLE "user" (
    user_id             TEXT PRIMARY KEY CHECK (length(user_id) BETWEEN 1 AND 64),
    kind                TEXT NOT NULL CHECK (kind IN ('P', 'ORG')),
    bank_account_number TEXT NOT NULL UNIQUE CHECK (length(bank_account_number) BETWEEN 4 AND 34),
    phone_number        TEXT CHECK (phone_number IS NULL OR length(phone_number) BETWEEN 6 AND 20),
    email               TEXT CHECK (email IS NULL OR (length(email) <= 254 AND email LIKE '%_@_%')),
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (user_id, kind)
);

-- usual_locations : List<String>. Normalised as one row per element (ordered).
CREATE TABLE user_usual_location (
    user_id  TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE CASCADE,
    position INTEGER NOT NULL CHECK (position >= 0),
    location TEXT NOT NULL CHECK (length(location) BETWEEN 1 AND 120),
    PRIMARY KEY (user_id, position),
    UNIQUE (user_id, location)
);

CREATE TABLE p_user (
    user_id    TEXT PRIMARY KEY,
    kind       TEXT NOT NULL DEFAULT 'P' CHECK (kind = 'P'),
    first_name TEXT NOT NULL CHECK (length(first_name) BETWEEN 1 AND 80),
    last_name  TEXT NOT NULL CHECK (length(last_name) BETWEEN 1 AND 80),
    id_number  TEXT NOT NULL UNIQUE CHECK (length(id_number) BETWEEN 4 AND 32),
    residence  TEXT CHECK (residence IS NULL OR length(residence) <= 160),
    FOREIGN KEY (user_id, kind) REFERENCES "user"(user_id, kind) ON DELETE CASCADE
);

CREATE TABLE org_user (
    user_id         TEXT PRIMARY KEY,
    kind            TEXT NOT NULL DEFAULT 'ORG' CHECK (kind = 'ORG'),
    tax_id_number   TEXT NOT NULL UNIQUE CHECK (length(tax_id_number) BETWEEN 4 AND 32), -- NIF
    commercial_name TEXT NOT NULL CHECK (length(commercial_name) BETWEEN 1 AND 160),
    legal_form      TEXT NOT NULL REFERENCES legal_form(code) ON UPDATE CASCADE,
    location        TEXT CHECK (location IS NULL OR length(location) <= 160),
    FOREIGN KEY (user_id, kind) REFERENCES "user"(user_id, kind) ON DELETE CASCADE
);

-- ---------------------------------------------------------------------------
-- PRODUCT_SERVICE. Attributes from the typed brief (decision point 3 still open);
-- all optional except name so a narrower final list stays compatible.
-- price is stored in centimes (INTEGER) to avoid floating point money.
-- ---------------------------------------------------------------------------
CREATE TABLE product_service (
    product_id      TEXT PRIMARY KEY CHECK (length(product_id) BETWEEN 1 AND 64),
    name            TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 160),
    type            TEXT CHECK (type IS NULL OR length(type) <= 80),
    category        TEXT CHECK (category IS NULL OR length(category) <= 80),
    price           INTEGER CHECK (price IS NULL OR price >= 0),
    payment_purpose TEXT CHECK (payment_purpose IS NULL OR length(payment_purpose) <= 200),
    is_recurring    INTEGER NOT NULL DEFAULT 0 CHECK (is_recurring IN (0, 1)),
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- ---------------------------------------------------------------------------
-- QR_CODE (decision point 1: separate entity, as proposed in the MCD).
-- qr_reuse_count is NOT stored; it is computed from TRANSACTION.
-- ---------------------------------------------------------------------------
CREATE TABLE qr_code (
    qr_code_id    TEXT PRIMARY KEY CHECK (length(qr_code_id) BETWEEN 1 AND 64),
    qr_status     TEXT NOT NULL CHECK (length(qr_status) BETWEEN 1 AND 40),
    qr_expiration TEXT CHECK (qr_expiration IS NULL OR qr_expiration GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*'),
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- ---------------------------------------------------------------------------
-- TRANSACTION. sender_id / receiver_id / product_id / qr_code_id are the physical
-- form of the SENDS, RECEIVES, CONCERNS and USES_QR associations.
-- device_id and IP stay attributes, exactly as in the MCD (no DEVICE entity).
-- transaction_amount stored in centimes (INTEGER).
-- ---------------------------------------------------------------------------
CREATE TABLE "transaction" (
    transaction_id     TEXT PRIMARY KEY CHECK (length(transaction_id) BETWEEN 1 AND 64),
    transaction_type   TEXT NOT NULL REFERENCES transaction_type(code),
    transaction_date   TEXT NOT NULL CHECK (transaction_date GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]'),
    transaction_time   TEXT NOT NULL CHECK (transaction_time GLOB '[0-2][0-9]:[0-5][0-9]:[0-5][0-9]'),
    transaction_amount INTEGER NOT NULL CHECK (transaction_amount > 0),
    device_id          TEXT CHECK (device_id IS NULL OR length(device_id) <= 128),
    ip                 TEXT CHECK (ip IS NULL OR length(ip) <= 45),
    sender_id          TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE RESTRICT,   -- SENDS (1,1)
    receiver_id        TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE RESTRICT,   -- RECEIVES (1,1)
    product_id         TEXT REFERENCES product_service(product_id) ON DELETE RESTRICT, -- CONCERNS (0,1)
    qr_code_id         TEXT REFERENCES qr_code(qr_code_id) ON DELETE RESTRICT,         -- USES_QR (0,1)
    created_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    CHECK (sender_id <> receiver_id)
);

CREATE INDEX ix_tx_sender_dt   ON "transaction"(sender_id, transaction_date, transaction_time);
CREATE INDEX ix_tx_receiver_dt ON "transaction"(receiver_id, transaction_date, transaction_time);
CREATE INDEX ix_tx_dt          ON "transaction"(transaction_date, transaction_time);
CREATE INDEX ix_tx_device      ON "transaction"(device_id);
CREATE INDEX ix_tx_ip          ON "transaction"(ip);
CREATE INDEX ix_tx_qr          ON "transaction"(qr_code_id);
CREATE INDEX ix_tx_product     ON "transaction"(product_id);
CREATE INDEX ix_tx_type        ON "transaction"(transaction_type);
CREATE INDEX ix_tx_amount      ON "transaction"(transaction_amount);

-- Database-level guard for specialization totality and the type consistency rule.
-- (The service layer validates first and returns readable errors; these triggers
-- make the rule hold even for writes that bypass the API.)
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

-- A user's kind cannot change once created (it would break the XT specialization).
CREATE TRIGGER trg_user_kind_immutable
BEFORE UPDATE OF kind ON "user"
WHEN OLD.kind <> NEW.kind
BEGIN
    SELECT RAISE(ABORT, 'USER_KIND_IMMUTABLE');
END;
