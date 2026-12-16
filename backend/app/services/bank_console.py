"""Bank console: dashboard figures and customer management for one bank.

Isolation is in the SQL itself: every query is filtered on "user".bank_id = <the staff member's
bank> (from the server session, never from the request). A bank therefore never counts or lists:
* another bank's customers;
* customers of its business customers (a seller's buyers belong to their own bank, or to none) -
  in payment figures they appear only as an anonymous counterparty of the bank's own customer;
* the purchase history of anybody who is not its customer.
Platform staff (no bank) see the whole platform, or one bank with ?bank_id=.
"""
from __future__ import annotations

from datetime import timedelta

from .. import privacy
from ..errors import ApiError, bad_request, not_found
from ..security import now_utc
from ..validation import cents_to_amount, page_params
from . import accounts, customers as customers_svc, notify

PENDING_REVIEW = ("IN_REVIEW", "NEEDS_REVIEW")


def _scope(bank: str | None, alias: str = "u") -> tuple[str, list]:
    return (f"{alias}.bank_id = ?", [bank]) if bank else ("1 = 1", [])


def overview(conn, bank: str | None) -> dict:
    w, p = _scope(bank)
    cust = conn.execute(f"""SELECT SUM(pu.user_id IS NOT NULL) persons, SUM(ou.user_id IS NOT NULL) businesses, COUNT(*) total
                            FROM "user" u LEFT JOIN p_user pu ON pu.user_id = u.user_id LEFT JOIN org_user ou ON ou.user_id = u.user_id
                            WHERE {w}""", p).fetchone()  # noqa: S608 - fixed fragment
    k = {(r["case_type"], r["status"]): r["n"] for r in conn.execute(
        f"""SELECT c.case_type, c.status, COUNT(*) n FROM kyc_case c JOIN "user" u ON u.user_id = c.user_id WHERE {w}
            GROUP BY c.case_type, c.status""", p)}  # noqa: S608

    def n(t, statuses):
        return sum(k.get((t, s), 0) for s in statuses)
    since = (now_utc() - timedelta(days=30)).date().isoformat()
    tw = ('EXISTS (SELECT 1 FROM "user" bu WHERE bu.bank_id = ? AND (bu.user_id = t.sender_id OR bu.user_id = t.receiver_id))'
          if bank else "1 = 1")
    tp = [bank] if bank else []
    tx = conn.execute(f"""SELECT COUNT(*) n, SUM(transaction_status = 'APPROVED') approved, SUM(transaction_status = 'REVIEW') review,
                                 SUM(transaction_status = 'BLOCKED') blocked, SUM(transaction_status = 'REJECTED') rejected,
                                 SUM(execution_status = 'executed') executed,
                                 COALESCE(SUM(CASE WHEN execution_status = 'executed' THEN transaction_amount END), 0) volume
                          FROM "transaction" t WHERE {tw} AND t.transaction_date >= ?""", tp + [since]).fetchone()  # noqa: S608
    alerts = conn.execute(f"""SELECT COUNT(*) n, SUM(a.risk_level IN ('high', 'critical')) high FROM alert a
                              JOIN "transaction" t ON t.transaction_id = a.transaction_id
                              WHERE {tw} AND a.status IN ('new', 'investigating', 'escalated')""", tp).fetchone()  # noqa: S608
    sellers = conn.execute(f"""SELECT COUNT(*) FROM "user" u WHERE {w} AND {accounts.SELLER_ACTIVE_SQL.format(col="u.user_id")}""", p).fetchone()[0]  # noqa: S608
    suspended = conn.execute(f"""SELECT COUNT(*) FROM "user" u JOIN customer_credential cc ON cc.user_id = u.user_id
                                 WHERE {w} AND cc.is_active = 0""", p).fetchone()[0]  # noqa: S608
    locations = conn.execute(f"""SELECT COUNT(*) FROM seller_location l JOIN "user" u ON u.user_id = l.user_id
                                 WHERE {w} AND l.status = 'pending'""", p).fetchone()[0]  # noqa: S608
    return {
        "scope": bank or "platform",
        "active_sellers": sellers, "suspended_accounts": suspended, "pending_locations": locations,
        "customers": {"individuals": cust["persons"] or 0, "businesses": cust["businesses"] or 0, "total": cust["total"] or 0},
        "kyc": {"pending_review": n("KYC", PENDING_REVIEW), "not_submitted": n("KYC", ("PENDING", "EXPIRED")),
                "approved": n("KYC", ("VERIFIED",)), "rejected": n("KYC", ("REJECTED",))},
        "kyb": {"pending_review": n("KYB", PENDING_REVIEW), "not_submitted": n("KYB", ("PENDING", "EXPIRED")),
                "approved": n("KYB", ("VERIFIED",)), "rejected": n("KYB", ("REJECTED",))},
        "approved_accounts": n("KYC", ("VERIFIED",)) + n("KYB", ("VERIFIED",)),
        "rejected_applications": n("KYC", ("REJECTED",)) + n("KYB", ("REJECTED",)),
        "payments_30d": {"total": tx["n"] or 0, "approved": tx["approved"] or 0, "review": tx["review"] or 0,
                         "blocked": tx["blocked"] or 0, "rejected": tx["rejected"] or 0, "executed": tx["executed"] or 0,
                         "executed_volume": cents_to_amount(tx["volume"]), "currency": "DZD"},
        "fraud": {"open_alerts": alerts["n"] or 0, "open_high_alerts": alerts["high"] or 0},
        "recent_activity": recent_activity(conn, bank),
    }


def recent_activity(conn, bank: str | None, limit: int = 15) -> list[dict]:
    w, p = _scope(bank)
    rows = conn.execute(f"""SELECT e.created_at, e.event, e.from_value, e.to_value, e.actor_type, c.case_type, c.user_id,
                                   COALESCE(o.commercial_name, pu.first_name || ' ' || pu.last_name) AS name
                            FROM kyc_event e JOIN kyc_case c ON c.case_id = e.case_id JOIN "user" u ON u.user_id = c.user_id
                            LEFT JOIN p_user pu ON pu.user_id = c.user_id LEFT JOIN org_user o ON o.user_id = c.user_id
                            WHERE {w} AND e.event IN ('opened', 'status', 'identity_matching', 'screening', 'document_reviewed')
                            ORDER BY e.event_id DESC LIMIT ?""", p + [limit]).fetchall()  # noqa: S608
    out = [dict(r) for r in rows]
    if privacy.on():
        for d in out:
            if d["case_type"] == "KYC":
                d["name"], d["private"], d["user_id"] = None, True, privacy.ref_of(conn, d["user_id"])
    return out


STATUS_SQL = """CASE WHEN cc.is_active = 0 THEN 'SUSPENDED'
                     WHEN c.status IN ('IN_REVIEW', 'NEEDS_REVIEW') THEN 'UNDER_REVIEW'
                     WHEN c.status = 'VERIFIED' THEN 'APPROVED'
                     WHEN c.status = 'REJECTED' THEN 'REJECTED'
                     WHEN pu.user_id IS NOT NULL THEN 'PENDING_KYC' ELSE 'PENDING_VERIFICATION' END"""


def customers(conn, args, bank: str | None) -> dict:
    page, size = page_params(args, default_size=25, max_size=100)
    w, p = _scope(bank)
    where, params = [w], list(p)
    if not bank and args.get("bank_id"):
        where.append("u.bank_id = ?")
        params.append(args["bank_id"])
    if args.get("type") == "individual":
        where.append("pu.user_id IS NOT NULL")
    elif args.get("type") == "business":
        where.append("o.user_id IS NOT NULL")
    if args.get("status") in ("PENDING_KYC", "PENDING_VERIFICATION", "UNDER_REVIEW", "APPROVED", "REJECTED", "SUSPENDED"):
        where.append(f"({STATUS_SQL}) = ?")
        params.append(args["status"])
    if args.get("q"):
        q = f"%{args['q'].strip()[:60]}%"
        if privacy.on():  # a person is found by the account reference only
            where.append("((o.user_id IS NOT NULL AND u.user_id LIKE ?) OR o.commercial_name LIKE ? OR ar.ref = ?)")
            params += [q, q, args["q"].strip().upper()]
        else:
            where.append("(u.user_id LIKE ? OR pu.first_name || ' ' || pu.last_name LIKE ? OR o.commercial_name LIKE ?)")
            params += [q, q, q]
    base = f"""FROM "user" u LEFT JOIN p_user pu ON pu.user_id = u.user_id LEFT JOIN org_user o ON o.user_id = u.user_id
               LEFT JOIN kyc_case c ON c.user_id = u.user_id LEFT JOIN customer_credential cc ON cc.user_id = u.user_id
               LEFT JOIN account_ref ar ON ar.user_id = u.user_id WHERE {' AND '.join(where)}"""
    total = conn.execute(f"SELECT COUNT(*) {base}", params).fetchone()[0]  # noqa: S608
    rows = conn.execute(f"""SELECT u.user_id, ar.ref, u.bank_id, u.created_at,
                                   CASE WHEN pu.user_id IS NOT NULL THEN 'individual' WHEN o.user_id IS NOT NULL THEN 'business' END AS type,
                                   COALESCE(o.commercial_name, pu.first_name || ' ' || pu.last_name) AS name,
                                   c.case_type, c.status AS verification_status, c.submitted_at, c.decided_at,
                                   cc.user_id IS NOT NULL AS portal_access, ({STATUS_SQL}) AS account_status
                            {base} ORDER BY u.created_at DESC, u.user_id LIMIT ? OFFSET ?""",  # noqa: S608
                        params + [size, (page - 1) * size]).fetchall()
    items = [dict(r) | {"portal_access": bool(r["portal_access"])} for r in rows]
    if privacy.on():
        for it in items:
            if it["type"] != "business":
                it["name"], it["private"], it["user_id"] = None, True, it["ref"]
                it["reviewable"] = it["verification_status"] in privacy.OPEN_CASE
    return {"items": items, "total": total, "page": page, "page_size": size}


def set_account_status(conn, user_id: str, action: str, reason: str | None) -> dict:
    """Suspend or reactivate one account. Suspension closes every open session at once (customers.set_access)."""
    if action not in ("suspend", "reactivate"):
        raise bad_request("Unknown action.", {"action": "suspend or reactivate"})
    reason = (reason or "").strip()[:300]
    if len(reason) < 3:
        raise bad_request("Give a reason.", {"reason": "At least 3 characters."})
    r = conn.execute("SELECT is_active FROM customer_credential WHERE user_id = ?", (user_id,)).fetchone()
    if r is None:
        raise ApiError(409, "no_portal_access", "This account has no portal access yet. Issue an activation code first.")
    active = action == "reactivate"
    if bool(r["is_active"]) == active:
        raise ApiError(409, "unchanged", "The account already has this status.")
    customers_svc.set_access(conn, user_id, active)
    notify.notify(conn, user_id, "account_status", "Account reactivated" if active else "Account suspended",
                  "You can use your account again." if active else "Your bank suspended your account. Contact your bank for details.",
                  ref_type="account", ref_id=None)
    return {"account_status": accounts.status_of(conn, user_id)["status"]}


def pending_locations(conn, bank: str | None) -> list[dict]:
    w, p = _scope(bank)
    rows = conn.execute(f"""SELECT l.location_id, l.user_id, l.address, l.wilaya, l.latitude, l.longitude, l.reason, l.requested_at,
                                   o.commercial_name AS name, v.address AS current_address, v.wilaya AS current_wilaya
                            FROM seller_location l JOIN "user" u ON u.user_id = l.user_id JOIN org_user o ON o.user_id = l.user_id
                            LEFT JOIN seller_location v ON v.user_id = l.user_id AND v.status = 'verified'
                            WHERE {w} AND l.status = 'pending' ORDER BY l.requested_at LIMIT 200""", p).fetchall()  # noqa: S608
    return [dict(r) for r in rows]


def location_owner(conn, location_id: int) -> str:
    r = conn.execute("SELECT user_id FROM seller_location WHERE location_id = ?", (location_id,)).fetchone()
    if r is None:
        raise not_found("Location request")
    return r["user_id"]
