"""Does this payment need a stronger confirmation? (risk-based step-up, before the payment is written)

The existing fraud engine scores the payment in advance, on exactly the data it will score again when the
payment is written. Nothing is stored and nothing is approved here: the answer only decides how the customer
must confirm. The engine's final score, holds and refusals still apply afterwards, whatever the confirmation.

A stronger confirmation is required when any of these holds:
    high_value        amount from AMLG_PORTAL_STEPUP_AMOUNT_DZD
    unusual_activity  the engine's score reaches the 'medium' level (location, travel, frequency, amount, device ...)
    new_device        a browser never used by this customer, who already paid from another one
    failed_attempts   several wrong codes or passwords in the last hour
Reasons are neutral words for the customer; scores and rules are never shown.
"""
from __future__ import annotations

from datetime import timedelta

from .. import timeutil
from ..detection import engine
from ..security import now_utc
from .settings import get_detection

FAILED_LIMIT = 3


def failed_attempts(conn, user_id: str) -> int:
    since = (now_utc() - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S")
    a = conn.execute("""SELECT COALESCE(SUM(s.attempts), 0) FROM payment_step_up s JOIN auth_challenge c ON c.challenge_id = s.challenge_id
                        WHERE c.principal_type = 'customer' AND c.principal_id = ? AND c.created_at >= ?""", (user_id, since)).fetchone()[0]
    b = conn.execute("SELECT COUNT(*) FROM mfa_failure WHERE principal_type = 'customer' AND principal_id = ? AND created_at >= ?",
                     (user_id, since)).fetchone()[0]
    return max(a, b)  # a wrong code at payment is counted in both


def assess(conn, user_id: str, o: dict, signal: dict | None, device_ref: str | None, ip: str | None, cfg) -> dict:
    local = timeutil.now(cfg.timezone)
    device = conn.execute('SELECT device_id FROM "transaction" WHERE device_ref = ? AND device_id IS NOT NULL ORDER BY rowid DESC LIMIT 1',
                          (device_ref,)).fetchone() if device_ref else None
    tx = {"transaction_id": "", "transaction_date": local.date().isoformat(), "transaction_time": local.strftime("%H:%M:%S"),
          "transaction_amount": o["amount"], "sender_id": user_id, "receiver_id": o["receiver"], "product_id": o.get("product_id"),
          "qr_code_id": o.get("qr_code_id"), "device_id": device[0] if device else None, "device_ref": device_ref,
          "ip": ip if ip and ip != "unknown" else None, "transaction_location": o.get("location"), "_signal": signal}
    det = get_detection(conn)
    a = engine.assess_transaction(conn, tx, det)
    reasons = []
    if o["amount"] >= cfg.portal_stepup_amount:
        reasons.append("high_value")
    if a.level != "low":
        reasons.append("unusual_activity")
    if a.indicators.get("device_seen_before") is False and a.indicators.get("sender_tx_count"):
        reasons.append("new_device")
    if failed_attempts(conn, user_id) >= FAILED_LIMIT:
        reasons.append("failed_attempts")
    return {"required": bool(reasons), "reasons": reasons}
