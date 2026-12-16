"""Transaction decisions and lifecycle.

Two separate dimensions, never mixed:

* Decision status  : APPROVED / REVIEW / REJECTED / BLOCKED  (what MTGUARD decided)
* Execution status : processing / executed / failed / reversal_requested / reversed
                     (what the payment system did; only ever set on APPROVED transactions)

APPROVED never means EXECUTED. A transaction is handed to execution only through the
processing gate (authorize_processing), which verifies the signed approval against the
current transaction fields, and only once (atomic compare-and-set).

Hybrid policy (Phase 3):
* low risk                   -> APPROVED automatically, unless the amount needs a human
* medium (status_review_level)-> REVIEW
* high                       -> REVIEW + escalated alert + dual approval required
* critical (status_block_level) -> BLOCKED
Detection never overrides a manual decision. Human approvals are recorded one by one;
dual approval needs two different people, neither of whom created the transaction.
"""
from __future__ import annotations

import sqlite3

from ..db import atomic
from ..domain.types import TransactionStatus
from ..errors import ApiError, bad_request, not_found
from ..security import iso, now_utc
from ..validation import Validator
from . import integrity

AWAITING_DETECTION = "Awaiting detection."
EDITED_AFTER_APPROVAL = "Edited after approval — new review required."
LEVEL_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
STATUSES = [s.value for s in TransactionStatus]
EXECUTION_STATES = ("processing", "executed", "failed", "reversal_requested", "reversed")


def policy():
    """Runtime policy (dual control, amounts). Works inside a request or from the CLI."""
    from flask import current_app
    try:
        return current_app.config["AMLG"]
    except RuntimeError:
        from ..config import Config
        if not hasattr(policy, "_cli"):
            policy._cli = Config.from_env()
        return policy._cli


def status_for_level(level: str, cfg: dict) -> str:
    """Mapping used by the detection engine (thresholds configurable)."""
    if LEVEL_ORDER[level] >= LEVEL_ORDER[cfg["status_block_level"]]:
        return TransactionStatus.BLOCKED.value
    if LEVEL_ORDER[level] >= LEVEL_ORDER[cfg["status_review_level"]]:
        return TransactionStatus.REVIEW.value
    return TransactionStatus.APPROVED.value


def lifecycle(row) -> str:
    """Single label for the UI: Pending, Under Review, Approved, Rejected, Blocked,
    Processing, Executed, Failed, Reversal requested, Reversed."""
    ex = row["execution_status"]
    if ex:
        return ex
    if row["status_reason"] == AWAITING_DETECTION:
        return "pending"
    return {"APPROVED": "approved", "REVIEW": "under_review", "REJECTED": "rejected", "BLOCKED": "blocked"}[row["transaction_status"]]


def _risk_level(conn, tid: str) -> str | None:
    r = conn.execute("SELECT risk_level FROM risk_assessment WHERE transaction_id = ?", (tid,)).fetchone()
    return r["risk_level"] if r else None


def needs_dual_approval(conn, row) -> bool:
    pol = policy()
    if not pol.dual_control:
        return False
    level = _risk_level(conn, row["transaction_id"])
    return (row["transaction_status"] == "BLOCKED" or level in ("high", "critical")
            or row["transaction_amount"] >= pol.dual_approval_amount)


def apply_auto_status(conn, transaction_id: str, level: str, score: int, cfg: dict, detector_version: str) -> str | None:
    """Set the automatic status after an assessment. Returns the new status, or None when
    the status is manual (left untouched), unchanged, or execution already started."""
    row = conn.execute('SELECT * FROM "transaction" WHERE transaction_id = ?', (transaction_id,)).fetchone()
    if row is None or row["status_source"] != "auto" or row["execution_status"]:
        return None
    target = status_for_level(level, cfg)
    reason = f"Detection: {level} risk (score {score}) · {detector_version}"
    if target == "APPROVED" and row["transaction_amount"] >= policy().dual_approval_amount:
        # A large amount is never approved by the detector alone.
        target, reason = "REVIEW", f"{reason} · amount requires human approval"
    from . import identity_gate
    gate, why = identity_gate.evaluate(conn, row["sender_id"], row["receiver_id"], getattr(policy(), "identity_gate", "sanctions"))
    if identity_gate.escalate(target, gate):
        target, reason = gate, f"{reason} · {why}"
    from . import geo
    if target == "APPROVED" and geo.weak_confirmation(conn, transaction_id):
        # The risk asked for more than a password and the customer had nothing stronger: a person decides.
        target, reason = "REVIEW", f"{reason} · confirmed with the password only"
    first_assessment = row["status_reason"] == AWAITING_DETECTION
    if target == row["transaction_status"] and not first_assessment:
        if target == "APPROVED" and not integrity.approval_valid(row)[0]:
            integrity.stamp_approval(conn, transaction_id, f"auto:{detector_version}")
        return None
    conn.execute(
        """UPDATE "transaction" SET transaction_status = ?, status_source = 'auto', status_reason = ?,
               status_changed_by = NULL, status_changed_at = ?, status_version = status_version + 1
               WHERE transaction_id = ?""",
        (target, reason, iso(now_utc()), transaction_id))
    _invalidate_open_approvals(conn, transaction_id, "automatic status change")
    if target == "APPROVED":
        integrity.stamp_approval(conn, transaction_id, f"auto:{detector_version}")
    else:
        integrity.clear_approval(conn, transaction_id)
    return target


def _invalidate_open_approvals(conn, tid: str, reason: str) -> None:
    conn.execute("UPDATE transaction_approval SET invalidated_at = ?, invalidated_reason = ? "
                 "WHERE transaction_id = ? AND invalidated_at IS NULL AND consumed_at IS NULL",
                 (iso(now_utc()), reason, tid))


def _get(conn, tid: str):
    row = conn.execute('SELECT * FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone()
    if row is None:
        raise not_found("Transaction")
    return row


def set_manual_status(conn, transaction_id: str, data: dict, actor: dict) -> dict:
    """Human decision. APPROVED is recorded as an approval and becomes effective once the
    required number of distinct approvers (1, or 2 under dual approval) is reached."""
    o = (Validator(data).choice("transaction_status", STATUSES, required=True)
         .text("reason", required=True, min_len=3, max_len=1000).check())
    row = _get(conn, transaction_id)
    target = o["transaction_status"]
    if row["execution_status"]:
        raise ApiError(409, "execution_started",
                       "This transaction is already in execution. Its decision can no longer change; request a reversal instead.")
    if target == row["transaction_status"] and row["status_source"] == "manual":
        raise bad_request(f"The transaction is already {target} by manual decision.", {"transaction_status": "Unchanged."})

    if target != "APPROVED":
        with atomic(conn):
            _set(conn, transaction_id, target, o["reason"], actor["account_id"])
            _invalidate_open_approvals(conn, transaction_id, f"status changed to {target}")
            integrity.clear_approval(conn, transaction_id)
        return {"from": row["transaction_status"], "to": target, "effective": True}

    # ---- approval path (separation of duties)
    if row["created_by"] is not None and row["created_by"] == actor["account_id"]:
        raise ApiError(403, "separation_of_duties", "You recorded this transaction, so you cannot approve it.")
    dual = needs_dual_approval(conn, row)
    required = 2 if dual else 1
    fp = integrity.fingerprint(row)
    now = iso(now_utc())
    with atomic(conn):
        sig = integrity.sign_approval(transaction_id, fp, row["status_version"], f"by:{actor['account_id']}")
        try:
            conn.execute(
                "INSERT INTO transaction_approval(transaction_id, account_id, username, reason, fingerprint, status_version, signature, created_at)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (transaction_id, actor["account_id"], actor["username"], o["reason"], fp, row["status_version"], sig, now))
        except sqlite3.IntegrityError:
            raise ApiError(409, "already_approved_by_you",
                           "You already approved this transaction. A second, different person must approve it.") from None
        approvals = conn.execute(
            "SELECT approval_id, account_id FROM transaction_approval WHERE transaction_id = ? AND status_version = ? "
            "AND fingerprint = ? AND invalidated_at IS NULL AND consumed_at IS NULL ORDER BY approval_id",
            (transaction_id, row["status_version"], fp)).fetchall()
        approvers = sorted({a["account_id"] for a in approvals})
        if len(approvers) < required:
            return {"from": row["transaction_status"], "to": row["transaction_status"], "effective": False,
                    "approvals": len(approvers), "required": required,
                    "message": "Approval recorded. A second authorised person must approve before it takes effect."}
        _set(conn, transaction_id, "APPROVED", o["reason"], actor["account_id"])
        conn.execute(f"UPDATE transaction_approval SET consumed_at = ? WHERE approval_id IN ({','.join('?' * len(approvals))})",  # noqa: S608
                     [now] + [a["approval_id"] for a in approvals])
        integrity.stamp_approval(conn, transaction_id, "manual:" + "+".join(str(a) for a in approvers))
    return {"from": row["transaction_status"], "to": "APPROVED", "effective": True, "approvals": len(approvers), "required": required}


def _set(conn, tid: str, status: str, reason: str, account_id: int | None) -> None:
    conn.execute(
        """UPDATE "transaction" SET transaction_status = ?, status_source = 'manual', status_reason = ?,
               status_changed_by = ?, status_changed_at = ?, status_version = status_version + 1
           WHERE transaction_id = ?""",
        (status, reason, account_id, iso(now_utc()), tid))


def force_review_after_edit(conn, tid: str, account_id: int | None) -> None:
    _set(conn, tid, "REVIEW", EDITED_AFTER_APPROVAL, account_id)
    _invalidate_open_approvals(conn, tid, "transaction edited")
    integrity.clear_approval(conn, tid)


def approvals(conn, tid: str, can_see: bool) -> list[dict]:
    out = []
    for r in conn.execute("SELECT * FROM transaction_approval WHERE transaction_id = ? ORDER BY approval_id", (tid,)):
        d = {k: r[k] for k in ("approval_id", "created_at", "status_version", "consumed_at", "invalidated_at", "invalidated_reason")}
        if can_see:
            d |= {"username": r["username"], "account_id": r["account_id"], "reason": r["reason"]}
        out.append(d)
    return out


def history(conn, transaction_id: str, can_see_details: bool) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM transaction_status_history WHERE transaction_id = ? ORDER BY history_id",
        (transaction_id,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        if not can_see_details:
            d["reason"] = None
            d["username"] = None
            d["account_id"] = None
        out.append(d)
    return out


# ------------------------------------------------------------------ processing gate & execution

def authorize_processing(conn, transaction_id: str, source: str = "bank") -> dict:
    """Gate for the payment system. Hands an APPROVED transaction to execution exactly once.

    409 codes: transaction_blocked, transaction_rejected, transaction_under_review,
    integrity_check_failed, already_in_execution.
    """
    row = _get(conn, transaction_id)
    status = row["transaction_status"]
    if status == "BLOCKED":
        raise ApiError(409, "transaction_blocked", "This transaction is BLOCKED and cannot be processed.")
    if status == "REJECTED":
        raise ApiError(409, "transaction_rejected", "This transaction was REJECTED and cannot be processed.")
    if status == "REVIEW":
        raise ApiError(409, "transaction_under_review", "This transaction is under REVIEW and cannot be processed yet.")
    if row["execution_status"]:
        raise ApiError(409, "already_in_execution", "This transaction was already handed to execution.",
                       {"execution_status": row["execution_status"]})
    from . import identity_gate
    gate, gate_why = identity_gate.evaluate(conn, row["sender_id"], row["receiver_id"], getattr(policy(), "identity_gate", "sanctions"))
    if gate == "BLOCKED":  # even a person's approval cannot send money to / from a confirmed sanctions match
        raise ApiError(409, "sanctions_hold", "Execution refused: " + gate_why + ".")
    ok, why = integrity.approval_valid(row)
    if not ok:
        raise ApiError(409, "integrity_check_failed",
                       "The approval does not match the current transaction details. A new review is required.", {"reason": why})
    now = iso(now_utc())
    cur = conn.execute(
        'UPDATE "transaction" SET execution_status = \'processing\', execution_source = ?, execution_updated_at = ? '
        "WHERE transaction_id = ? AND transaction_status = 'APPROVED' AND execution_status IS NULL AND approval_signature = ?",
        (source, now, transaction_id, row["approval_signature"]))
    if cur.rowcount != 1:  # lost a race with a concurrent call
        raise ApiError(409, "already_in_execution", "This transaction was already handed to execution.")
    return {"transaction_id": transaction_id, "transaction_status": "APPROVED", "authorized": True,
            "execution_status": "processing"}


def record_execution(conn, transaction_id: str, outcome: str, source: str, reference: str | None) -> dict:
    """Result reported by the payment system (or the demo simulator) for a processing transaction."""
    if outcome not in ("executed", "failed"):
        raise bad_request("Outcome must be executed or failed.", {"outcome": "executed | failed"})
    row = _get(conn, transaction_id)
    if row["execution_status"] != "processing":
        raise ApiError(409, "not_processing", "Only a transaction in processing can receive an execution result.",
                       {"execution_status": row["execution_status"]})
    conn.execute('UPDATE "transaction" SET execution_status = ?, execution_source = ?, execution_ref = ?, execution_updated_at = ? '
                 "WHERE transaction_id = ? AND execution_status = 'processing'",
                 (outcome, source, (reference or "")[:120] or None, iso(now_utc()), transaction_id))
    if outcome == "executed":  # a confirmed sale takes its units out of tracked stock (QR lifecycle follows)
        _stock_event(conn, transaction_id, "executed")
        from . import receipts  # a receipt exists only after a confirmed execution
        receipts.create_for(conn, transaction_id)
    return {"transaction_id": transaction_id, "execution_status": outcome}


def _stock_event(conn, transaction_id: str, outcome: str) -> None:
    from . import catalog, qr_lifecycle
    qr_lifecycle.on_execution(conn, catalog.tz(), transaction_id, outcome)


def request_reversal(conn, transaction_id: str) -> None:
    row = _get(conn, transaction_id)
    if row["execution_status"] != "executed":
        raise ApiError(409, "not_executed", "Only an executed transaction can be reversed.")
    conn.execute('UPDATE "transaction" SET execution_status = \'reversal_requested\', execution_updated_at = ? '
                 "WHERE transaction_id = ? AND execution_status = 'executed'", (iso(now_utc()), transaction_id))


def complete_reversal(conn, transaction_id: str, reference: str | None = None) -> None:
    row = _get(conn, transaction_id)
    if row["execution_status"] not in ("reversal_requested", "executed"):
        raise ApiError(409, "not_reversible", "This transaction is not awaiting a reversal.")
    conn.execute('UPDATE "transaction" SET execution_status = \'reversed\', execution_updated_at = ?, '
                 "execution_ref = COALESCE(?, execution_ref) WHERE transaction_id = ?",
                 (iso(now_utc()), reference, transaction_id))
    _stock_event(conn, transaction_id, "reversed")
