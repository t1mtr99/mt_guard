"""KYC / KYB, PEP & sanctions screening, AML monitoring findings, customer risk (additive only).

No existing table is changed or rebuilt; nothing is dropped. The subjects are the existing
customers: a case belongs to one USER (person -> KYC, organisation -> KYB).

kyc_case        current verification of a customer; separate dimensions:
                  status (workflow), identity_check, document_check, address_check,
                  screening_status, and the reviewer's own risk decision (human, never automated)
                declared_data: the customer's declaration, AES-GCM encrypted (identity numbers,
                birth date, address, registration number...)
kyc_document    uploaded evidence; the file itself is encrypted on disk, never served inline
kyb_party       directors, representatives, shareholders, beneficial owners of a company
kyc_event       verification history (who, what, when, from -> to)
screening_list / screening_entry   sanctions and PEP lists loaded by an administrator
screening_hit   a possible match and its human review (potential -> confirmed / false_positive)
aml_finding     account-level AML pattern with evidence (linked transactions); not a proof
customer_risk_assessment  unified, explainable customer risk (history kept, append-only)
"""
from __future__ import annotations


def upgrade(conn):
    conn.execute("""
        CREATE TABLE kyc_case (
            case_id           INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id           TEXT NOT NULL UNIQUE REFERENCES "user"(user_id) ON DELETE RESTRICT,
            case_type         TEXT NOT NULL CHECK (case_type IN ('KYC', 'KYB')),
            status            TEXT NOT NULL DEFAULT 'PENDING'
                              CHECK (status IN ('PENDING', 'IN_REVIEW', 'NEEDS_REVIEW', 'VERIFIED', 'REJECTED', 'EXPIRED')),
            identity_check    TEXT NOT NULL DEFAULT 'not_checked' CHECK (identity_check IN ('not_checked', 'match', 'mismatch')),
            document_check    TEXT NOT NULL DEFAULT 'not_checked' CHECK (document_check IN ('not_checked', 'accepted', 'rejected')),
            address_check     TEXT NOT NULL DEFAULT 'not_required'
                              CHECK (address_check IN ('not_required', 'required', 'accepted', 'rejected')),
            screening_status  TEXT NOT NULL DEFAULT 'not_screened'
                              CHECK (screening_status IN ('not_screened', 'clear', 'potential_match', 'confirmed_match')),
            screened_at       TEXT,
            pep_declared      INTEGER NOT NULL DEFAULT 0 CHECK (pep_declared IN (0, 1)),
            declared_data     TEXT,
            submitted_at      TEXT,
            decided_at        TEXT,
            decided_by        INTEGER REFERENCES staff_account(account_id),
            decision_note     TEXT,
            reviewer_risk_level TEXT CHECK (reviewer_risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
            info_request      TEXT,
            expires_at        TEXT,
            created_at        TEXT NOT NULL,
            updated_at        TEXT NOT NULL,
            version           INTEGER NOT NULL DEFAULT 1
        )""")
    conn.execute("CREATE INDEX ix_kyc_case_status ON kyc_case(status)")
    conn.execute("""
        CREATE TABLE kyc_document (
            document_id     INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id         INTEGER NOT NULL REFERENCES kyc_case(case_id) ON DELETE RESTRICT,
            doc_type        TEXT NOT NULL,
            original_name   TEXT NOT NULL,
            mime_type       TEXT NOT NULL CHECK (mime_type IN ('application/pdf', 'image/jpeg', 'image/png')),
            size_bytes      INTEGER NOT NULL CHECK (size_bytes > 0),
            sha256          TEXT NOT NULL,
            storage_name    TEXT NOT NULL UNIQUE,
            uploaded_by     TEXT NOT NULL,
            uploaded_at     TEXT NOT NULL,
            verification    TEXT NOT NULL DEFAULT 'unverified' CHECK (verification IN ('unverified', 'accepted', 'rejected')),
            verified_by     INTEGER REFERENCES staff_account(account_id),
            verified_at     TEXT,
            verification_note TEXT,
            document_expiry TEXT,
            retention_until TEXT,
            purged_at       TEXT
        )""")
    conn.execute("CREATE INDEX ix_kyc_document_case ON kyc_document(case_id)")
    conn.execute("CREATE INDEX ix_kyc_document_sha ON kyc_document(sha256)")
    conn.execute("""
        CREATE TABLE kyb_party (
            party_id        INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id         INTEGER NOT NULL REFERENCES kyc_case(case_id) ON DELETE RESTRICT,
            full_name       TEXT NOT NULL,
            roles           TEXT NOT NULL,
            ownership_pct   REAL CHECK (ownership_pct IS NULL OR (ownership_pct >= 0 AND ownership_pct <= 100)),
            control_basis   TEXT CHECK (control_basis IN ('ownership', 'voting_rights', 'other_control', 'senior_manager')),
            birth_date      TEXT,
            nationality     TEXT,
            id_data         TEXT,
            is_pep_declared INTEGER NOT NULL DEFAULT 0 CHECK (is_pep_declared IN (0, 1)),
            created_at      TEXT NOT NULL,
            removed_at      TEXT
        )""")
    conn.execute("CREATE INDEX ix_kyb_party_case ON kyb_party(case_id)")
    conn.execute("""
        CREATE TABLE kyc_event (
            event_id    INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id     INTEGER NOT NULL REFERENCES kyc_case(case_id) ON DELETE RESTRICT,
            actor_type  TEXT NOT NULL CHECK (actor_type IN ('staff', 'customer', 'system')),
            actor       TEXT,
            event       TEXT NOT NULL,
            from_value  TEXT,
            to_value    TEXT,
            note        TEXT,
            created_at  TEXT NOT NULL
        )""")
    conn.execute("CREATE INDEX ix_kyc_event_case ON kyc_event(case_id)")
    conn.execute("""
        CREATE TABLE screening_list (
            list_id       INTEGER PRIMARY KEY AUTOINCREMENT,
            name          TEXT NOT NULL,
            list_type     TEXT NOT NULL CHECK (list_type IN ('sanctions', 'pep')),
            source        TEXT NOT NULL,
            version_label TEXT,
            entry_count   INTEGER NOT NULL DEFAULT 0,
            file_sha256   TEXT NOT NULL,
            is_active     INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
            loaded_at     TEXT NOT NULL,
            loaded_by     INTEGER REFERENCES staff_account(account_id)
        )""")
    conn.execute("""
        CREATE TABLE screening_entry (
            entry_id     INTEGER PRIMARY KEY AUTOINCREMENT,
            list_id      INTEGER NOT NULL REFERENCES screening_list(list_id) ON DELETE RESTRICT,
            full_name    TEXT NOT NULL,
            name_key     TEXT NOT NULL,
            aliases      TEXT,
            birth_date   TEXT,
            nationality  TEXT,
            reference    TEXT
        )""")
    conn.execute("CREATE INDEX ix_screening_entry_list ON screening_entry(list_id)")
    conn.execute("""
        CREATE TABLE screening_hit (
            hit_id        INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id       INTEGER NOT NULL REFERENCES kyc_case(case_id) ON DELETE RESTRICT,
            party_id      INTEGER REFERENCES kyb_party(party_id),
            subject_name  TEXT NOT NULL,
            entry_id      INTEGER NOT NULL REFERENCES screening_entry(entry_id),
            list_type     TEXT NOT NULL CHECK (list_type IN ('sanctions', 'pep')),
            score         INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
            matched_on    TEXT NOT NULL,
            status        TEXT NOT NULL DEFAULT 'potential' CHECK (status IN ('potential', 'confirmed', 'false_positive')),
            screened_at   TEXT NOT NULL,
            reviewed_by   INTEGER REFERENCES staff_account(account_id),
            reviewed_at   TEXT,
            review_note   TEXT,
            UNIQUE (case_id, party_id, entry_id)
        )""")
    conn.execute("CREATE INDEX ix_screening_hit_case ON screening_hit(case_id, status)")
    conn.execute("""
        CREATE TABLE aml_finding (
            finding_id     INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id        TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE RESTRICT,
            pattern        TEXT NOT NULL,
            severity       TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
            summary        TEXT NOT NULL,
            evidence       TEXT NOT NULL,
            fingerprint    TEXT NOT NULL UNIQUE,
            status         TEXT NOT NULL DEFAULT 'open'
                           CHECK (status IN ('open', 'investigating', 'escalated', 'dismissed', 'closed')),
            engine_version TEXT NOT NULL,
            detected_at    TEXT NOT NULL,
            updated_at     TEXT NOT NULL,
            reviewed_by    INTEGER REFERENCES staff_account(account_id),
            review_note    TEXT
        )""")
    conn.execute("CREATE INDEX ix_aml_finding_user ON aml_finding(user_id, status)")
    conn.execute("CREATE INDEX ix_aml_finding_status ON aml_finding(status, detected_at)")
    conn.execute("""
        CREATE TABLE customer_risk_assessment (
            assessment_id  INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id        TEXT NOT NULL REFERENCES "user"(user_id) ON DELETE RESTRICT,
            score          INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
            level          TEXT NOT NULL CHECK (level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
            contributions  TEXT NOT NULL,
            evidence       TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            engine_version TEXT NOT NULL,
            model_version  TEXT,
            trigger        TEXT NOT NULL,
            assessed_at    TEXT NOT NULL
        )""")
    conn.execute("CREATE INDEX ix_cra_user ON customer_risk_assessment(user_id, assessment_id)")
