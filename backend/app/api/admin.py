"""Settings and system administration."""
from __future__ import annotations

from flask import Blueprint, current_app, g, jsonify, request

from .. import privacy
from ..db import atomic, get_db
from ..errors import ApiError
from ..security import audit, bank_scope, can, require, verify_audit_chain
from ..services import api_clients, banks, catalog, customers, pending_actions, settings, staff, tenancy
from ..validation import Validator
from .common import body

bp = Blueprint("admin", __name__, url_prefix="/api/admin")


@bp.get("/detection-settings")
@require("investigation:read")
def get_thresholds():
    return jsonify({"values": settings.get_detection(get_db()), "defaults": settings.DEFAULT_DETECTION})


@bp.put("/detection-settings")
@require("settings:manage", stepup=True)
def put_thresholds():
    data = body()
    reason = (data.pop("_reason", None) or "Threshold update").strip()
    values = settings.validate_detection(data)
    db = get_db()
    res = pending_actions.request_action(db, current_app.config["AMLG"], "settings.detection", "detection", {"values": values},
                                         reason, g.account)
    audit("settings.detection_change_requested" if res["status"] == "pending" else "settings.detection_updated",
          "app_setting", "detection", {"status": res["status"]})
    return jsonify({"values": values, **res}), 202 if res["status"] == "pending" else 200


@bp.get("/detection-settings/versions")
@require("investigation:read")
def threshold_versions():
    return jsonify(settings.versions(get_db()))


@bp.get("/staff")
@require("staff:manage")
def staff_list():
    return jsonify(staff.list_staff(get_db(), bank_scope()))


@bp.post("/staff")
@require("staff:manage", stepup=True)
def staff_create():
    aid = staff.create_staff(get_db(), body(), bank_scope())
    audit("staff.create", "staff_account", aid)
    return jsonify({"account_id": aid}), 201


@bp.put("/staff/<int:account_id>")
@require("staff:manage", stepup=True)
def staff_update(account_id):
    data = body()
    staff.update_staff(get_db(), account_id, data, g.account["account_id"], bank_scope())
    audit("staff.update", "staff_account", account_id,
          {k: data.get(k) for k in ("role", "is_active") if k in data} | ({"password_reset": True} if data.get("password") else {}))
    return jsonify({"ok": True})


@bp.get("/audit")
@require("audit:read")
def audit_list():
    return jsonify(staff.audit_log(get_db(), request.args, bank_scope()))


@bp.get("/audit/verify")
@require("audit:read")
def audit_verify():
    tenancy.platform_only(bank_scope())
    result = verify_audit_chain(get_db())
    audit("audit.verified", None, None, {"ok": result["ok"], "checked": result["checked"]})
    return jsonify(result)


@bp.get("/legal-forms")
@require("data:read")
def legal_forms():
    return jsonify(catalog.list_legal_forms(get_db()))


@bp.post("/legal-forms")
@require("settings:manage")
def legal_form_create():
    tenancy.platform_only(bank_scope())
    code = catalog.save_legal_form(get_db(), body())
    audit("legal_form.create", "legal_form", code)
    return jsonify({"code": code}), 201


@bp.put("/legal-forms/<code>")
@require("settings:manage")
def legal_form_update(code):
    tenancy.platform_only(bank_scope())
    catalog.save_legal_form(get_db(), body(), code)
    audit("legal_form.update", "legal_form", code)
    return jsonify({"code": code})


@bp.delete("/legal-forms/<code>")
@require("settings:manage")
def legal_form_delete(code):
    tenancy.platform_only(bank_scope())
    catalog.delete_legal_form(get_db(), code)
    audit("legal_form.delete", "legal_form", code)
    return jsonify({"ok": True})


# ------------------------------------------------------------------ two-factor reset (dual control)
@bp.post("/staff/<int:account_id>/reset-2fa")
@require("staff:manage", stepup=True)
def staff_reset_2fa(account_id):
    db = get_db()
    staff.get_scoped(db, account_id, bank_scope())
    if account_id == g.account["account_id"]:
        raise ApiError(403, "separation_of_duties", "Another administrator must reset your two-factor authentication.")
    reason = (body().get("reason") or "Lost authenticator").strip()
    res = pending_actions.request_action(db, current_app.config["AMLG"], "staff.reset_2fa", account_id, {}, reason, g.account)
    audit("staff.2fa_reset_requested" if res["status"] == "pending" else "staff.2fa_reset", "staff_account", account_id)
    return jsonify(res), 202 if res["status"] == "pending" else 200


# ------------------------------------------------------------------ pending actions (four-eyes)
@bp.get("/pending-actions")
@require("data:read")
def pending_list():
    if not (can("actions:approve") or can("api_clients:manage") or can("settings:manage")):
        raise ApiError(403, "forbidden", "Your role does not allow this action.")
    return jsonify(pending_actions.list_actions(get_db(), g.account, request.args.get("status")))


@bp.post("/pending-actions/<int:action_id>/<decision>")
@require("actions:approve", stepup=True)
def pending_decide(action_id, decision):
    if decision not in ("approve", "reject"):
        raise ApiError(404, "not_found", "Unknown decision")
    db = get_db()
    note = (body().get("note") or "")[:500]
    res = pending_actions.decide(db, action_id, decision == "approve", note, g.account, can)
    audit(f"pending_action.{decision}d", "pending_action", action_id, {"status": res["status"]})
    return jsonify(res)


# ------------------------------------------------------------------ machine API clients
@bp.get("/api-clients")
@require("api_clients:manage")
def api_clients_list():
    return jsonify({"clients": api_clients.list_clients(get_db(), bank_scope()), "scopes": api_clients.SCOPES})


@bp.post("/api-clients")
@require("api_clients:manage", stepup=True)
def api_clients_create():
    data = body()
    db = get_db()
    payload = api_clients.validate_request(db, data, bank_scope())
    res = pending_actions.request_action(db, current_app.config["AMLG"], "api_client.create", None, payload,
                                         data.get("reason") or f"New API client {payload['name']}", g.account)
    audit("api_client.create_requested" if res["status"] == "pending" else "api_client.create", "api_client",
          (res.get("result") or {}).get("client_id"), {"name": payload["name"], "scopes": payload["scopes"]})
    return jsonify(res), 202 if res["status"] == "pending" else 201


@bp.post("/api-clients/<int:client_id>/rotate")
@require("api_clients:manage", stepup=True)
def api_clients_rotate(client_id):
    db = get_db()
    api_clients.get_scoped(db, client_id, bank_scope())
    res = pending_actions.request_action(db, current_app.config["AMLG"], "api_client.rotate", client_id,
                                         {"bank_scope": bank_scope()}, body().get("reason") or "Secret rotation", g.account)
    audit("api_client.rotate_requested" if res["status"] == "pending" else "api_client.rotated", "api_client", client_id)
    return jsonify(res), 202 if res["status"] == "pending" else 200


@bp.post("/api-clients/<int:client_id>/revoke")
@require("api_clients:manage", stepup=True)
def api_clients_revoke(client_id):
    # Revoking only reduces access, so it is immediate (no second approval needed).
    api_clients.revoke_client(get_db(), client_id, bank_scope())
    audit("api_client.revoke", "api_client", client_id)
    return jsonify({"ok": True})


# ------------------------------------------------------------------ operations
@bp.get("/system")
@require("settings:manage")
def system():
    from ..services import ops
    tenancy.platform_only(bank_scope())
    return jsonify(ops.system_info(get_db(), current_app.config["AMLG"]))


@bp.get("/proxy-check")
@require("settings:manage")
def proxy_check():
    """What this very request looked like on arrival: helps confirm the reverse proxy setup."""
    tenancy.platform_only(bank_scope())
    info = request.environ.get("amlg.proxy", {})
    cfg = current_app.config["AMLG"]
    return jsonify({"tcp_peer": info.get("peer"), "peer_is_trusted_proxy": info.get("peer_trusted", False),
                    "x_forwarded_for": info.get("forwarded_for"), "x_forwarded_proto": info.get("forwarded_proto"),
                    "client_ip_used": request.remote_addr, "scheme_used": request.scheme,
                    "trusted_proxies": [str(n) for n in cfg.proxy_networks],
                    "advice": ("Requests arrive through a trusted proxy." if info.get("peer_trusted") else
                               "This request did not come from a trusted proxy: forwarded headers were ignored. "
                               "If a proxy is in front of the application, add its address to AMLG_TRUSTED_PROXY_IPS."
                               if info.get("forwarded_for") or info.get("forwarded_proto") else
                               "No proxy headers: the application is reached directly.")})


@bp.post("/audit-export")
@require("settings:manage", stepup=True)
def audit_export_now():
    from ..services import jobs
    tenancy.platform_only(bank_scope())
    r = jobs.audit_export(get_db(), current_app.config["AMLG"])
    audit("system.audit_export", None, None, {"ok": r["ok"]})
    return jsonify(r)


@bp.post("/backup")
@require("settings:manage", stepup=True)
def backup_now():
    from ..services import ops
    tenancy.platform_only(bank_scope())
    path = ops.backup(get_db(), current_app.config["AMLG"])
    check = ops.restore_test(str(path))
    audit("system.backup", None, None, {"file": path.name, "ok": check["ok"]})
    return jsonify({"file": path.name, "restore_test": check})


# ------------------------------------------------------------------ banks (tenants)
@bp.get("/banks")
@require("data:read")
def banks_list():
    db = get_db()
    if bank_scope():
        return jsonify([b for b in banks.list_banks(db) if b["bank_id"] == bank_scope()])
    return jsonify(banks.list_banks(db))


@bp.post("/banks")
@require("banks:manage", stepup=True)
def banks_create():
    bid = banks.create_bank(get_db(), body())
    audit("bank.create", "bank", bid)
    return jsonify({"bank_id": bid}), 201


@bp.put("/banks/<bank_id>")
@require("banks:manage", stepup=True)
def banks_update(bank_id):
    banks.update_bank(get_db(), bank_id, body())
    audit("bank.update", "bank", bank_id)
    return jsonify({"ok": True})


@bp.put("/banks/<bank_id>/webhook")
@require("api_clients:manage", stepup=True)
def banks_webhook(bank_id):
    if bank_scope() and bank_scope() != bank_id:
        raise ApiError(404, "not_found", "Bank not found")
    res = banks.set_webhook(get_db(), bank_id, (body().get("url") or "").strip())
    audit("bank.webhook_set", "bank", bank_id)
    return jsonify(res)


# ------------------------------------------------------------------ customer portal accounts
@bp.put("/customers/<user_id>")
@require("customers:manage", stepup=True)
def customer_access(user_id):
    user_id = privacy.account_path(get_db(), user_id)
    tenancy.user_visible(get_db(), user_id, bank_scope())
    o = Validator(body()).boolean("is_active", default=True).check()
    customers.set_access(get_db(), user_id, o["is_active"])
    audit("customer.access_changed", "user", user_id, {"is_active": o["is_active"]})
    return jsonify({"ok": True})


@bp.post("/customers/<user_id>/activation")
@require("customers:manage", stepup=True)
def customer_activation(user_id):
    user_id = privacy.account_path(get_db(), user_id)
    tenancy.user_visible(get_db(), user_id, bank_scope())
    result = customers.issue_activation(get_db(), user_id, g.account["account_id"])
    audit("customer.activation_issued", "user", user_id)
    result["user_id"] = privacy.label(get_db(), user_id)
    return jsonify(result), 201


@bp.post("/customers/<user_id>/reset-2fa")
@require("customers:manage", stepup=True)
def customer_reset_2fa(user_id):
    """Lost phone: after verifying identity out of band, an administrator removes the customer's
    authenticator. The customer must enrol again at next sign-in."""
    from ..services import mfa
    db = get_db()
    user_id = privacy.account_path(db, user_id)
    tenancy.user_visible(db, user_id, bank_scope())
    with atomic(db):
        mfa.reset(db, "customer", user_id)
        db.execute("DELETE FROM customer_session WHERE user_id = ?", (user_id,))
    audit("customer.2fa_reset", "user", user_id)
    return jsonify({"ok": True})
