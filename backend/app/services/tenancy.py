"""Multi-tenant isolation between banks.

Platform staff (staff_account.bank_id NULL) see everything. Bank staff see only:
* customers whose user.bank_id is their bank;
* transactions where the sender or the receiver belongs to their bank
  (the counterparty at another bank is shown masked);
* alerts of those transactions; their own staff, API clients and audit entries.
Platform-wide functions (thresholds, imports, detection scans, banks, analytics across the
whole platform) are refused to bank staff.
"""
from __future__ import annotations

from ..errors import ApiError, not_found

TX_CLAUSE = ('EXISTS (SELECT 1 FROM "user" bu WHERE bu.bank_id = ? AND (bu.user_id = t.sender_id OR bu.user_id = t.receiver_id))')


def tx_visible(conn, tid: str, bank: str | None) -> None:
    if not bank:
        return
    r = conn.execute(f'SELECT 1 FROM "transaction" t WHERE t.transaction_id = ? AND {TX_CLAUSE}', (tid, bank)).fetchone()  # noqa: S608
    if r is None:
        raise not_found("Transaction")  # never reveal that it exists at another bank


def user_visible(conn, user_id: str, bank: str | None) -> None:
    if not bank:
        return
    if not conn.execute('SELECT 1 FROM "user" WHERE user_id = ? AND bank_id = ?', (user_id, bank)).fetchone():
        raise not_found("User")


def alert_visible(conn, alert_id: int, bank: str | None) -> None:
    if not bank:
        return
    r = conn.execute(f'SELECT 1 FROM alert a JOIN "transaction" t ON t.transaction_id = a.transaction_id '
                     f'WHERE a.alert_id = ? AND {TX_CLAUSE}', (alert_id, bank)).fetchone()  # noqa: S608
    if r is None:
        raise not_found("Alert")


def platform_only(bank: str | None) -> None:
    if bank:
        raise ApiError(403, "platform_only", "This function is reserved to platform staff.")


def user_bank(conn, user_id: str) -> str | None:
    r = conn.execute('SELECT bank_id FROM "user" WHERE user_id = ?', (user_id,)).fetchone()
    return r["bank_id"] if r else None
