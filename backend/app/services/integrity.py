"""Transaction integrity: keyed fingerprints of the financial fields and signed approvals.

fingerprint = HMAC(key, id | type | date | time | amount | sender | receiver | product | qr)
approval    = HMAC(key, id | fingerprint | status_version | APPROVED | approvers)

The key is outside the database, so somebody who edits the database file directly cannot
produce a valid fingerprint or approval: the processing gate then refuses the transaction.
"""
from __future__ import annotations

import hmac

from .. import crypto

FIELDS = ("transaction_id", "transaction_type", "transaction_date", "transaction_time", "transaction_amount",
          "sender_id", "receiver_id", "product_id", "qr_code_id")


def fingerprint(row) -> str:
    parts = ["" if row[f] is None else str(row[f]) for f in FIELDS]
    return crypto.mac("tx-fingerprint", "|".join(parts))


def sign_approval(transaction_id: str, fp: str, status_version: int, approvers: str) -> str:
    msg = f"{transaction_id}|{fp}|{status_version}|APPROVED|{approvers}"
    return f"{approvers}:{crypto.mac('tx-approval', msg)}"


def approval_valid(row) -> tuple[bool, str]:
    """(valid, reason). Valid only when APPROVED, untouched since approval, and signed by us."""
    if row["transaction_status"] != "APPROVED":
        return False, "not_approved"
    current = fingerprint(row)
    if row["integrity_fingerprint"] and row["integrity_fingerprint"] != current:
        return False, "details_changed"
    if not row["approved_fingerprint"] or row["approved_fingerprint"] != current:
        return False, "approval_invalidated"
    sig = row["approval_signature"] or ""
    approvers, _, _ = sig.rpartition(":")
    if not approvers:
        return False, "signature_missing"
    expected = sign_approval(row["transaction_id"], current, row["status_version"], approvers)
    if not hmac.compare_digest(expected, sig):
        return False, "signature_invalid"
    return True, "ok"


def refresh_fingerprint(conn, transaction_id: str) -> str:
    row = conn.execute('SELECT * FROM "transaction" WHERE transaction_id = ?', (transaction_id,)).fetchone()
    fp = fingerprint(row)
    conn.execute('UPDATE "transaction" SET integrity_fingerprint = ? WHERE transaction_id = ?', (fp, transaction_id))
    return fp


def stamp_approval(conn, transaction_id: str, approvers: str) -> None:
    """Record a signed approval for the transaction's CURRENT fields and status version."""
    row = conn.execute('SELECT * FROM "transaction" WHERE transaction_id = ?', (transaction_id,)).fetchone()
    fp = fingerprint(row)
    conn.execute('UPDATE "transaction" SET integrity_fingerprint = ?, approved_fingerprint = ?, approval_signature = ? '
                 'WHERE transaction_id = ?',
                 (fp, fp, sign_approval(transaction_id, fp, row["status_version"], approvers), transaction_id))


def clear_approval(conn, transaction_id: str) -> None:
    conn.execute('UPDATE "transaction" SET approved_fingerprint = NULL, approval_signature = NULL WHERE transaction_id = ?',
                 (transaction_id,))
