"""006: move secrets out of plain text and sign existing records.

* Staff TOTP secrets (staff_account.totp_secret, plain text since 004) are encrypted into
  mfa_factor, then the plain-text column is cleared (finding M1).
* Existing recovery codes are carried over (legacy unsalted SHA-256, still single use).
* Every transaction receives its integrity fingerprint; APPROVED ones get a signed approval
  tagged 'migration' so the processing gate keeps working for them.
* The current detection settings become configuration version 1.
"""
from datetime import datetime, timezone

from app import crypto
from app.services import integrity


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds") + "Z"


def upgrade(conn):
    now = _now()
    for r in conn.execute("SELECT account_id, totp_secret, totp_enabled, totp_last_step FROM staff_account "
                          "WHERE totp_secret IS NOT NULL").fetchall():
        pid = str(r["account_id"])
        conn.execute(
            "INSERT INTO mfa_factor(principal_type, principal_id, secret_enc, enabled, last_step, created_at, enabled_at) "
            "VALUES ('staff', ?, ?, ?, ?, ?, ?)",
            (pid, crypto.encrypt(r["totp_secret"], "totp", f"staff:{pid}"), r["totp_enabled"], r["totp_last_step"], now,
             now if r["totp_enabled"] else None))
    conn.execute("""INSERT INTO mfa_recovery_code(principal_type, principal_id, code_hash, used_at)
                    SELECT 'staff', CAST(account_id AS TEXT), 'sha256:' || code_hash, used_at FROM staff_recovery_code""")
    conn.execute("UPDATE staff_account SET totp_secret = NULL")

    for row in conn.execute('SELECT * FROM "transaction"').fetchall():
        fp = integrity.fingerprint(row)
        conn.execute('UPDATE "transaction" SET integrity_fingerprint = ? WHERE transaction_id = ?', (fp, row["transaction_id"]))
        if row["transaction_status"] == "APPROVED":
            conn.execute('UPDATE "transaction" SET approved_fingerprint = ?, approval_signature = ? WHERE transaction_id = ?',
                         (fp, integrity.sign_approval(row["transaction_id"], fp, row["status_version"], "migration"),
                          row["transaction_id"]))

    cur = conn.execute("SELECT value, updated_by FROM app_setting WHERE key = 'detection'").fetchone()
    if cur:
        conn.execute("INSERT INTO app_setting_version(key, value, created_at, created_by) VALUES ('detection', ?, ?, ?)",
                     (cur["value"], now, cur["updated_by"]))
