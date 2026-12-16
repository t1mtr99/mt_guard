"""Customer account status and the verified-marketplace gates.

No status column is added: the status shown to buyers, sellers and banks is DERIVED from the
existing records, so it can never disagree with them.

    kyc_case.status            customer_credential.is_active   ->  account status
    (no case) / PENDING / EXPIRED                       1      ->  PENDING_KYC (person) / PENDING_VERIFICATION (business)
    IN_REVIEW / NEEDS_REVIEW                            1      ->  UNDER_REVIEW
    VERIFIED                                            1      ->  APPROVED
    REJECTED                                            1      ->  REJECTED
    any                                                 0      ->  SUSPENDED

Gates (AMLG_PORTAL_VERIFIED_MARKETPLACE, on by default and forced on in real mode):
* a person may BUY only when APPROVED (KYC verified, access active);
* a business may SELL (products, CSV import, payment QR codes) only when APPROVED (KYB verified);
* the marketplace only lists products of APPROVED sellers, and legacy products (no seller) never.
Every gate is enforced here, on the server, for every endpoint that reaches it.
"""
from __future__ import annotations

from flask import current_app

from ..errors import ApiError
from . import users as users_svc

PENDING, UNDER_REVIEW, APPROVED, REJECTED, SUSPENDED = "PENDING", "UNDER_REVIEW", "APPROVED", "REJECTED", "SUSPENDED"

# SQL fragment: the user `alias.user_id` is a seller who may sell right now.
SELLER_ACTIVE_SQL = ("EXISTS (SELECT 1 FROM org_user so JOIN kyc_case sk ON sk.user_id = so.user_id "
                     "JOIN customer_credential sc ON sc.user_id = so.user_id "
                     "WHERE so.user_id = {col} AND sk.status = 'VERIFIED' AND sk.case_type = 'KYB' AND sc.is_active = 1)")


def _cfg():
    return current_app.config["AMLG"]


def status_of(conn, user_id: str) -> dict:
    utype = users_svc.type_of(conn, user_id)
    case = conn.execute("SELECT status, case_type, decided_at, decision_note, info_request FROM kyc_case WHERE user_id = ?",
                        (user_id,)).fetchone()
    cred = conn.execute("SELECT is_active FROM customer_credential WHERE user_id = ?", (user_id,)).fetchone()
    kyc_status = case["status"] if case else None
    if cred is not None and not cred["is_active"]:
        status = SUSPENDED
    elif kyc_status in ("IN_REVIEW", "NEEDS_REVIEW"):
        status = UNDER_REVIEW
    elif kyc_status == "VERIFIED":
        status = APPROVED
    elif kyc_status == "REJECTED":
        status = REJECTED
    else:
        status = PENDING
    label = status
    if status == PENDING:
        label = "PENDING_VERIFICATION" if utype == "ORG" else "PENDING_KYC"
    return {"status": label, "state": status, "verification": "KYB" if utype == "ORG" else "KYC",
            "kyc_status": kyc_status, "user_type": utype,
            "decided_at": case["decided_at"] if case else None,
            "rejection_reason": case["decision_note"] if case and kyc_status == "REJECTED" else None,
            "info_request": case["info_request"] if case else None,
            "can_buy": status == APPROVED and (utype == "P" or not _cfg().portal_separation),
            "can_sell": status == APPROVED and utype == "ORG",
            "gates_on": _cfg().portal_verified_marketplace}


def require_buyer(conn, user_id: str) -> None:
    if _cfg().portal_separation and users_svc.type_of(conn, user_id) != "P":
        raise ApiError(403, "buyer_only", "Business accounts cannot buy. Use a personal customer account.")
    if not _cfg().portal_verified_marketplace:
        return
    s = status_of(conn, user_id)
    if s["state"] != APPROVED:
        raise ApiError(403, "verification_required",
                       "Your identity must be verified before you can pay. Complete the verification in your account.",
                       {"account_status": s["status"]})


def require_seller(conn, user_id: str) -> None:
    """A business account that may sell (products, imports, payment QR codes)."""
    if users_svc.type_of(conn, user_id) != "ORG":
        raise ApiError(403, "merchant_only", "Only business accounts can sell products and services.")
    if not _cfg().portal_verified_marketplace:
        return
    s = status_of(conn, user_id)
    if s["state"] != APPROVED:
        raise ApiError(403, "kyb_required",
                       "Your business must be verified (KYB) and approved before you can sell.",
                       {"account_status": s["status"]})


def seller_active(conn, user_id: str | None) -> bool:
    if not user_id:
        return False
    sql = "SELECT " + SELLER_ACTIVE_SQL.format(col="?")
    return bool(conn.execute(sql, (user_id,)).fetchone()[0])  # noqa: S608 - constant fragment


def require_payee_can_sell(conn, receiver_id: str | None) -> None:
    """A purchase may only go to a seller who is approved and active."""
    if not _cfg().portal_verified_marketplace or not receiver_id:
        return
    if users_svc.type_of(conn, receiver_id) == "ORG" and not seller_active(conn, receiver_id):
        raise ApiError(409, "seller_not_active", "This shop cannot receive payments at the moment.",
                       {"merchant_id": "The business is not verified or not active."})
