"""Bank administration portal: totals, account administration, business locations.

Bank staff (staff_account.bank_id set) are limited to their own bank by the service queries; platform
staff see the platform, or one bank with ?bank_id=. Applications are reviewed through the existing
compliance endpoints (/api/compliance/cases/...), which apply the same bank isolation. Individual buyers
appear only as account references (app/privacy.py).
"""
from __future__ import annotations

from flask import Blueprint, g, jsonify, request

from .. import privacy
from ..db import atomic, get_db
from ..security import audit, bank_scope, require
from ..services import bank_console, geo, tenancy
from .common import body

bp = Blueprint("bank_console", __name__, url_prefix="/api/bank-console")


@bp.get("/overview")
@require("data:read")
def overview():
    bank = bank_scope() or (request.args.get("bank_id") or None)
    return jsonify(bank_console.overview(get_db(), bank))


@bp.get("/customers")
@require("data:read")
def customers():
    return jsonify(bank_console.customers(get_db(), request.args, bank_scope()))


@bp.post("/accounts/<account>/status")
@require("customers:manage", stepup=True)
def account_status(account):
    """Suspend / reactivate an account, with a reason. Same scope rules as every account operation."""
    db = get_db()
    user_id = privacy.account_path(db, account)
    tenancy.user_visible(db, user_id, bank_scope())
    data = body()
    with atomic(db):
        out = bank_console.set_account_status(db, user_id, data.get("action"), data.get("reason"))
    audit("customer.suspended" if data["action"] == "suspend" else "customer.reactivated", "user", user_id,
          {"reason": str(data.get("reason"))[:300]})
    return jsonify(out)


@bp.get("/locations")
@require("investigation:read")
def locations():
    """Business locations waiting for a decision."""
    return jsonify({"items": bank_console.pending_locations(get_db(), bank_scope())})


@bp.post("/locations/<int:location_id>/decision")
@require("alerts:work")
def location_decide(location_id):
    db = get_db()
    tenancy.user_visible(db, bank_console.location_owner(db, location_id), bank_scope())
    data = body()
    accept = data.get("decision") == "accept"
    if data.get("decision") not in ("accept", "refuse"):
        from ..errors import bad_request
        raise bad_request("Unknown decision.", {"decision": "accept or refuse"})
    with atomic(db):
        out = geo.decide_location(db, location_id, accept, data.get("note"), f"staff:{g.account['username']}")
    audit("seller.location_accepted" if accept else "seller.location_refused", "seller_location", location_id, {"wilaya": out["wilaya"]})
    return jsonify(out)
