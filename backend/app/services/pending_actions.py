"""Dual control (four-eyes) for sensitive administrative operations.

A request is stored as a pending action with a hash of its exact payload. A second,
different administrator of the same scope approves (or rejects) it within 24 hours; only
then is it executed. The payload cannot change between request and approval.

Covered: API client creation and secret rotation, detection threshold changes, staff 2FA
reset, transaction reversal. With AMLG_DUAL_CONTROL=0 (simulation only) the requester's
action is executed immediately and logged as such.
"""
from __future__ import annotations

import hashlib
import json
from datetime import timedelta

from ..db import atomic
from ..errors import ApiError, not_found
from ..security import iso, now_utc, parse_iso
from . import api_clients, mfa, settings
from . import transaction_status as status_svc

EXPIRY_HOURS = 24

LABELS = {
    "api_client.create": "Create API client",
    "api_client.rotate": "Rotate API client secret",
    "settings.detection": "Change detection thresholds",
    "staff.reset_2fa": "Reset a staff member's two-factor authentication",
    "transaction.reverse": "Reverse an executed transaction",
}
PERMISSION = {
    "api_client.create": "api_clients:manage",
    "api_client.rotate": "api_clients:manage",
    "settings.detection": "settings:manage",
    "staff.reset_2fa": "staff:manage",
    "transaction.reverse": "transactions:reverse",
}


def _hash(action_type: str, target, payload: dict) -> str:
    return hashlib.sha256(json.dumps([action_type, target, payload], sort_keys=True).encode()).hexdigest()


def _execute(conn, action_type: str, target, payload: dict, requested_by: int, approved_by: int | None) -> tuple[dict, dict]:
    """Returns (public_result_for_caller, redacted_result_to_store)."""
    if action_type == "api_client.create":
        res = api_clients.create_client(conn, payload, requested_by)
        return res, {k: v for k, v in res.items() if k not in ("client_secret", "signing_secret", "token")}
    if action_type == "api_client.rotate":
        res = api_clients.rotate_client(conn, int(target), payload.get("bank_scope"))
        return res, {k: v for k, v in res.items() if k not in ("client_secret", "signing_secret", "token")}
    if action_type == "settings.detection":
        version = settings.save_detection(conn, payload["values"], requested_by, approved_by)
        res = {"version": version, "note": "Existing scores keep their old values until you re-run detection."}
        return res, res
    if action_type == "staff.reset_2fa":
        mfa.reset(conn, "staff", int(target))
        conn.execute("DELETE FROM staff_session WHERE account_id = ?", (int(target),))
        return {"ok": True}, {"ok": True}
    if action_type == "transaction.reverse":
        status_svc.complete_reversal(conn, str(target), payload.get("reference"))
        return {"ok": True, "execution_status": "reversed"}, {"ok": True}
    raise ApiError(400, "unknown_action", "Unknown action.")


def request_action(conn, cfg, action_type: str, target, payload: dict, reason: str, actor: dict) -> dict:
    """Execute now (dual control off) or store for a second administrator."""
    target = None if target is None else str(target)
    if not reason or len(reason.strip()) < 3:
        raise ApiError(400, "validation_error", "A reason is required.", {"reason": "At least 3 characters."})
    if action_type == "transaction.reverse":
        status_svc.request_reversal(conn, str(target))  # executed -> reversal_requested (also validates state)
    if not cfg.dual_control:
        with atomic(conn):
            public, _ = _execute(conn, action_type, target, payload, actor["account_id"], None)
        return {"status": "executed", "dual_control": False, "result": public}
    now = now_utc()
    with atomic(conn):
        cur = conn.execute(
            "INSERT INTO pending_action(action_type, target, payload, payload_hash, bank_id, requested_by, requested_at, reason, expires_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (action_type, target, json.dumps(payload), _hash(action_type, target, payload),
             actor.get("bank_id"), actor["account_id"], iso(now), reason.strip()[:500], iso(now + timedelta(hours=EXPIRY_HOURS))))
    return {"status": "pending", "dual_control": True, "action_id": cur.lastrowid,
            "message": "Request recorded. A second administrator must approve it within 24 hours."}


def _visible(row, actor) -> bool:
    return actor.get("bank_id") is None or row["bank_id"] == actor.get("bank_id")


def list_actions(conn, actor: dict, status: str | None = None) -> list[dict]:
    _expire(conn)
    rows = conn.execute(
        """SELECT p.*, r.username AS requested_by_name, d.username AS decided_by_name FROM pending_action p
           JOIN staff_account r ON r.account_id = p.requested_by LEFT JOIN staff_account d ON d.account_id = p.decided_by
           ORDER BY p.action_id DESC LIMIT 200""").fetchall()
    out = []
    for r in rows:
        if not _visible(r, actor) or (status and r["status"] != status):
            continue
        payload = json.loads(r["payload"])
        out.append({k: r[k] for k in ("action_id", "action_type", "target", "bank_id", "requested_at", "reason", "status",
                                      "decided_at", "decision_note", "expires_at", "requested_by_name", "decided_by_name")}
                   | {"label": LABELS.get(r["action_type"], r["action_type"]), "payload": payload,
                      "result": json.loads(r["result"]) if r["result"] else None,
                      "mine": r["requested_by"] == actor["account_id"]})
    return out


def _expire(conn) -> None:
    conn.execute("UPDATE pending_action SET status = 'expired' WHERE status = 'pending' AND expires_at < ?", (iso(now_utc()),))


def decide(conn, action_id: int, approve: bool, note: str | None, actor: dict, can) -> dict:
    _expire(conn)
    row = conn.execute("SELECT * FROM pending_action WHERE action_id = ?", (action_id,)).fetchone()
    if row is None or not _visible(row, actor):
        raise not_found("Pending action")
    if row["status"] != "pending":
        raise ApiError(409, "not_pending", f"This request is already {row['status']}.")
    if row["requested_by"] == actor["account_id"]:
        raise ApiError(403, "separation_of_duties", "A different administrator must approve your own request.")
    if not can(PERMISSION[row["action_type"]]) or not can("actions:approve"):
        raise ApiError(403, "forbidden", "Your role does not allow approving this request.")
    payload = json.loads(row["payload"])
    if _hash(row["action_type"], row["target"], payload) != row["payload_hash"]:
        raise ApiError(409, "tampered", "The stored request does not match its fingerprint and was not executed.")
    now = iso(now_utc())
    if not approve:
        with atomic(conn):
            conn.execute("UPDATE pending_action SET status = 'rejected', decided_by = ?, decided_at = ?, decision_note = ? "
                         "WHERE action_id = ? AND status = 'pending'", (actor["account_id"], now, (note or "")[:500], action_id))
            if row["action_type"] == "transaction.reverse":
                conn.execute('UPDATE "transaction" SET execution_status = \'executed\', execution_updated_at = ? '
                             "WHERE transaction_id = ? AND execution_status = 'reversal_requested'", (now, row["target"]))
        return {"status": "rejected"}
    if parse_iso(row["expires_at"]) < now_utc():
        raise ApiError(409, "expired", "This request expired.")
    with atomic(conn):
        claimed = conn.execute("UPDATE pending_action SET status = 'executed', decided_by = ?, decided_at = ?, decision_note = ? "
                               "WHERE action_id = ? AND status = 'pending'", (actor["account_id"], now, (note or "")[:500], action_id))
        if claimed.rowcount != 1:
            raise ApiError(409, "not_pending", "This request was decided by somebody else.")
        public, stored = _execute(conn, row["action_type"], row["target"], payload, row["requested_by"], actor["account_id"])
        conn.execute("UPDATE pending_action SET result = ? WHERE action_id = ?", (json.dumps(stored), action_id))
    return {"status": "executed", "result": public}
