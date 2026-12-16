"""Users, transactions and the read-only view of products/services for the bank's staff.

Staff watch operations and decide on suspicious ones. They do not record or edit transactions, do not manage products
and never see a product's QR code: products and their codes belong to the seller (services/sellers.py, /api/seller)."""
from __future__ import annotations

from flask import Blueprint, current_app, g, jsonify, request

from .. import privacy
from ..db import atomic, get_db
from ..errors import ApiError
from ..security import audit, bank_scope, can, require, require_staff_or_scope
from ..services import catalog, pending_actions, tenancy, transactions, users
from ..services import transaction_status as status_svc
from .common import body, csv_response

bp = Blueprint("domain", __name__, url_prefix="/api")


# ------------------------------------------------------------------ users
@bp.get("/users")
@require("data:read")
def users_list():
    return jsonify(users.list_users(get_db(), request.args, can("sensitive:read"), bank_scope()))


@bp.post("/users")
@require("data:write")
def users_create():
    uid = users.create_user(get_db(), body(), bank_scope())
    audit("user.create", "user", uid)
    if privacy.on() and privacy.is_person(get_db(), uid):  # created; the person's details are not read back
        return jsonify({"user_id": privacy.ref_of(get_db(), uid), "user_type": "P", "private": True}), 201
    return jsonify(users.get_user(get_db(), uid, can("sensitive:read"))), 201


@bp.post("/users/lookup")
@require("data:read", "sensitive:read")
def users_lookup():
    """Exact lookup by account number, ID number, NIF, email or phone, sent in the body."""
    db = get_db()
    ids = [u for u in users.lookup_identifier(db, (body().get("identifier") or ""))
           if not bank_scope() or tenancy.user_bank(db, u) == bank_scope()]
    audit("user.lookup", "user", None, {"matches": len(ids)})
    return jsonify({"user_ids": [privacy.label(db, u) for u in ids]})


@bp.get("/users/<user_id>")
@require("data:read")
def users_get(user_id):
    user_id = privacy.account_path(get_db(), user_id)
    privacy.business_only(get_db(), user_id)
    tenancy.user_visible(get_db(), user_id, bank_scope())
    if can("sensitive:read"):
        audit("user.view_sensitive", "user", user_id)
    return jsonify(users.get_user(get_db(), user_id, can("sensitive:read")))


@bp.put("/users/<user_id>")
@require("data:write", "sensitive:read")
def users_update(user_id):
    privacy.business_only(get_db(), privacy.resolve(get_db(), user_id))  # a person's details are the person's own
    tenancy.user_visible(get_db(), user_id, bank_scope())
    users.update_user(get_db(), user_id, body())
    audit("user.update", "user", user_id)
    return jsonify(users.get_user(get_db(), user_id, True))


@bp.delete("/users/<user_id>")
@require("data:delete")
def users_delete(user_id):
    privacy.business_only(get_db(), privacy.resolve(get_db(), user_id))  # a person's account is suspended, never erased from here
    tenancy.user_visible(get_db(), user_id, bank_scope())
    users.delete_user(get_db(), user_id)
    audit("user.delete", "user", user_id)
    return jsonify({"ok": True})


# ------------------------------------------------------------------ transactions
def _tx_args() -> dict:
    return {k: v for k, v in request.args.items() if k != "qr_code_id"}


def _without_qr(t: dict) -> dict:
    """Staff see that a payment was made by QR code, never which code: it leads to the seller's product code."""
    t["paid_by_qr"] = bool(t.pop("qr_code_id", None))
    t.pop("qr_code", None)
    return t


@bp.get("/transactions")
@require("data:read")
def tx_list():
    out = transactions.list_transactions(get_db(), _tx_args(), bank=bank_scope())
    out["items"] = [_without_qr(t) for t in out["items"]]
    return jsonify(out)


@bp.get("/transactions/export.csv")
@require("export", stepup=True)
def tx_export():
    data = transactions.list_transactions(get_db(), _tx_args(), limit_override=100_000, bank=bank_scope())
    audit("transaction.export", "transaction", None, {"rows": len(data["items"]), "filters": dict(request.args)})
    header = ["transaction_id", "transaction_type", "transaction_date", "transaction_time", "transaction_amount_dzd",
              "sender_id", "receiver_id", "product_id", "device_id", "device_location", "ip",
              "transaction_location", "transaction_status", "status_source", "execution_status", "origin", "risk_score", "risk_level"]
    rows = ([t["transaction_id"], t["transaction_type"], t["transaction_date"], t["transaction_time"], f"{t['transaction_amount']:.2f}",
             t["sender"]["user_id"], t["receiver"]["user_id"], (t["product"] or {}).get("product_id"),
             t["device_id"], (t.get("device") or {}).get("device_location"), t["ip"], t["transaction_location"], t["transaction_status"], t["status_source"], t["execution_status"], t["origin"],
             (t["risk"] or {}).get("score"), (t["risk"] or {}).get("level")] for t in data["items"])
    return csv_response("transactions.csv", header, rows)


def _tx(tid, flagged_only=True):
    return _without_qr(transactions.get_transaction(get_db(), tid, can("sensitive:read"), can("investigation:read"), bank=bank_scope(),
                                                    flagged_only=flagged_only))


@bp.get("/transactions/<tid>")
@require("data:read")
def tx_get(tid):
    return jsonify(_tx(tid))


@bp.delete("/transactions/<tid>")
@require("data:delete")
def tx_delete(tid):
    tenancy.tx_visible(get_db(), tid, bank_scope())
    try:
        transactions.delete_transaction(get_db(), tid)
    finally:
        audit("transaction.delete_refused", "transaction", tid)
    return jsonify({"ok": False})  # pragma: no cover — delete_transaction always raises


@bp.post("/transactions/<tid>/rescore")
@require("data:write")
def tx_rescore(tid):
    tenancy.tx_visible(get_db(), tid, bank_scope())
    result = transactions.rescore(get_db(), tid)
    audit("transaction.rescore", "transaction", tid, {"level": result["level"], "score": result["score"]})
    if privacy.on():
        result["triggered_rules"] = privacy.rules(result["triggered_rules"])
    return jsonify(result)


def _stepup_if(needed: bool):
    if needed:
        require(stepup=True)(lambda: None)()


@bp.post("/transactions/<tid>/status")
@require("status:change")
def tx_status(tid):
    data = body()
    db = get_db()
    tenancy.tx_visible(db, tid, bank_scope())
    if privacy.on() and not privacy.tx_visible(db, tid):
        raise privacy.private_error()
    _stepup_if(data.get("transaction_status") == "APPROVED")  # approving money movement needs a fresh 2FA code
    change = status_svc.set_manual_status(db, tid, data, g.account)
    action = "transaction.approval_recorded" if (data.get("transaction_status") == "APPROVED" and not change["effective"]) \
        else "transaction.status_changed"
    audit(action, "transaction", tid, {**change, "reason": (data.get("reason") or "")[:300]})
    return jsonify(_tx(tid, flagged_only=False) | {"decision": change})


@bp.post("/transactions/<tid>/authorize")
@require_staff_or_scope("transactions:authorize", "transactions:authorize", stepup=True)
def tx_authorize(tid):
    """Processing gate: hands an APPROVED, integrity-checked transaction to execution once."""
    db = get_db()
    client = getattr(g, "api_client", None)
    tenancy.tx_visible(db, tid, client["bank_id"] if client else bank_scope())
    try:
        with atomic(db):
            result = status_svc.authorize_processing(db, tid, source="bank" if client else "simulator")
    except ApiError as e:
        if e.status == 409:
            audit("transaction.processing_refused", "transaction", tid, {"code": e.code})
        raise
    audit("transaction.processing_authorized", "transaction", tid)
    return jsonify(result)


@bp.post("/transactions/<tid>/simulate-execution")
@require("transactions:authorize")
def tx_simulate_execution(tid):
    """Simulation mode only: the demo simulator reports the execution result. Never moves money."""
    if current_app.config["AMLG"].real_mode:
        raise ApiError(403, "real_mode", "The execution simulator is disabled in real banking mode.")
    o = body()
    outcome = o.get("outcome", "executed")
    db = get_db()
    tenancy.tx_visible(db, tid, bank_scope())
    with atomic(db):
        result = status_svc.record_execution(db, tid, outcome, "simulator", "SIM-" + tid)
    audit("transaction.execution_simulated", "transaction", tid, {"outcome": outcome})
    return jsonify(result | {"simulated": True})


@bp.post("/transactions/<tid>/reverse")
@require("transactions:reverse", stepup=True)
def tx_reverse(tid):
    """Executed transactions are never deleted or edited: a reversal is requested and needs a
    second administrator (dual control). The original record stays unchanged."""
    db = get_db()
    tenancy.tx_visible(db, tid, bank_scope())
    reason = (body().get("reason") or "").strip()
    with atomic(db):
        res = pending_actions.request_action(db, current_app.config["AMLG"], "transaction.reverse", tid,
                                             {"reference": None}, reason, g.account)
    audit("transaction.reversal_requested", "transaction", tid, {"reason": reason[:300], "status": res["status"]})
    return jsonify(res), 202 if res["status"] == "pending" else 200


# ------------------------------------------------------------------ products / services (read only: what is sold and by whom)
@bp.get("/products")
@require("data:read")
def products_list():
    out = catalog.list_products(get_db(), request.args, bank_scope())
    out["items"] = [catalog.staff_view(p) for p in out["items"]]
    return jsonify(out)


@bp.get("/products/<pid>")
@require("data:read")
def products_get(pid):
    return jsonify(catalog.staff_view(catalog.get_product(get_db(), pid, bank_scope())))


# ------------------------------------------------------------------ reference classes
@bp.get("/reference")
@require("data:read")
def reference():
    db = get_db()
    return jsonify({
        "transaction_types": [dict(r) for r in db.execute("SELECT * FROM transaction_type ORDER BY code")],
        "legal_forms": catalog.list_legal_forms(db),
    })
