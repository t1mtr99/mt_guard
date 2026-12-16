"""Operations (additive): a lock per scheduled job (no duplicate execution when the scheduler,
a timer and an administrator start the same job at once) and the export position of each
external audit destination (what was delivered, what is still waiting, the last error)."""
from __future__ import annotations


def upgrade(conn):
    conn.execute("""
        CREATE TABLE job_lock (
            job         TEXT PRIMARY KEY CHECK (length(job) BETWEEN 1 AND 60),
            holder      TEXT NOT NULL,
            acquired_at TEXT NOT NULL,
            expires_at  TEXT NOT NULL
        )""")
    conn.execute("""
        CREATE TABLE audit_export_state (
            sink            TEXT PRIMARY KEY CHECK (sink IN ('file', 'syslog')),
            last_audit_id   INTEGER NOT NULL DEFAULT 0 CHECK (last_audit_id >= 0),
            last_success_at TEXT,
            last_error      TEXT CHECK (last_error IS NULL OR length(last_error) <= 500),
            last_error_at   TEXT
        )""")
