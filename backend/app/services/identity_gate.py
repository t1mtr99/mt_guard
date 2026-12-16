"""Identity and sanctions conditions of the pre-payment gate (AMLG_IDENTITY_GATE).

Applied in transaction_status.apply_auto_status, the single place where every channel's
automatic decision is made (portal QR and transfers, staff, import, bank API), and again in
authorize_processing, the only door to execution. It can only make a decision stricter
(APPROVED -> REVIEW -> BLOCKED), never looser, and it never overrides a person's decision except
to refuse execution while a confirmed sanctions match exists.

    off        no identity condition
    sanctions  (default) confirmed sanctions match on sender or receiver -> BLOCKED;
               potential sanctions match awaiting review -> REVIEW
    verified   as 'sanctions', and the sender's KYC/KYB must be VERIFIED, otherwise REVIEW
"""
from __future__ import annotations

from . import screening

ORDER = {"APPROVED": 0, "REVIEW": 1, "REJECTED": 2, "BLOCKED": 2}


def evaluate(conn, sender_id: str | None, receiver_id: str | None, mode: str) -> tuple[str | None, str | None]:
    if mode == "off":
        return None, None
    parties = [("sender", sender_id), ("receiver", receiver_id)]
    for role, uid in parties:
        if uid and screening.confirmed_sanctions(conn, uid):
            return "BLOCKED", f"Sanctions screening: confirmed match on the {role}"
    for role, uid in parties:
        if uid and screening.potential_sanctions(conn, uid):
            return "REVIEW", f"Sanctions screening: possible match on the {role} awaiting review"
    if mode == "verified" and sender_id:
        r = conn.execute("SELECT status FROM kyc_case WHERE user_id = ?", (sender_id,)).fetchone()
        if not r or r["status"] != "VERIFIED":
            return "REVIEW", "Sender identity not verified"
    return None, None


def escalate(target: str, gate: str | None) -> bool:
    return gate is not None and ORDER[gate] > ORDER[target]
