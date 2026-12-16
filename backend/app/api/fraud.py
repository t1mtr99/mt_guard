"""Dashboard, fraud analysis, alerts, device/IP intelligence and analytics."""
from __future__ import annotations

from flask import Blueprint, current_app, g, jsonify, request

from .. import privacy
from ..db import get_db
from ..detection import engine
from ..detection.rules import RULES, UNAVAILABLE
from ..errors import ApiError, bad_request
from ..security import audit, bank_scope, can, rate_limit, require
from ..services import alerts, analytics, devices, tenancy
from ..services.settings import get_detection
from .common import body, csv_response

bp = Blueprint("fraud", __name__, url_prefix="/api")


@bp.get("/dashboard")
@require("data:read")
def dashboard():
    tenancy.platform_only(bank_scope())
    try:
        days = min(365, max(7, int(request.args.get("days", 30))))
    except ValueError:
        raise bad_request("days must be an integer.") from None
    return jsonify(analytics.dashboard(get_db(), days))


@bp.get("/analytics")
@require("data:read")
def analytics_view():
    tenancy.platform_only(bank_scope())
    return jsonify(analytics.analytics(get_db(), request.args))


@bp.get("/analytics/export.csv")
@require("export", stepup=True)
def analytics_export():
    tenancy.platform_only(bank_scope())
    data = analytics.analytics(get_db(), request.args)
    audit("analytics.export", None, None, {"filters": dict(request.args)})
    rows = [[s["period"], s["count"], f"{s['volume']:.2f}", s["suspicious"], s["approved"], s["review"], s["blocked"]]
            for s in data["volume_trend"]]
    return csv_response("activity.csv", ["period", "transactions", "volume_dzd", "suspicious", "approved", "review", "blocked"], rows)


# ------------------------------------------------------------------ detection
@bp.get("/detection/overview")
@require("investigation:read")
def detection_overview():
    tenancy.platform_only(bank_scope())
    db = get_db()
    cfg = get_detection(db)
    stats = {r["rule"]: r["c"] for r in db.execute(
        """SELECT json_extract(j.value,'$.rule') rule, COUNT(*) c FROM risk_assessment ra, json_each(ra.triggered_rules) j GROUP BY rule""")}
    det = db.execute("SELECT detector, detector_version, COUNT(*) c, MAX(assessed_at) last FROM risk_assessment GROUP BY detector, detector_version").fetchall()
    levels = {r["risk_level"]: r["c"] for r in db.execute("SELECT risk_level, COUNT(*) c FROM risk_assessment GROUP BY risk_level")}
    total_tx = db.execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0]
    return jsonify({
        "rules": [{"code": r.code, "title": r.title, "category": r.category, "description": r.description,
                   "weight": cfg["weights"].get(r.code, 0), "fired": stats.get(r.code, 0)} for r in RULES],
        "unavailable": UNAVAILABLE,
        "levels": {"medium": cfg["level_medium"], "high": cfg["level_high"], "critical": cfg["level_critical"]},
        "level_counts": {lvl: levels.get(lvl, 0) for lvl in ("low", "medium", "high", "critical")},
        "transactions": total_tx, "scored": sum(levels.values()),
        "runs": [dict(r) for r in det],
        "model": engine.model_status(),
        "active_detector": "model" if engine.model_status()["configured"] else "rules",
    })


@bp.get("/detection/quality")
@require("investigation:read")
def detection_quality():
    from ..services import ops
    tenancy.platform_only(bank_scope())
    return jsonify(ops.quality(get_db()))


@bp.post("/detection/scan")
@require("detection:run")
def detection_scan():
    only_unscored = bool(body().get("only_unscored", False))
    result = engine.scan_all(get_db(), only_unscored=only_unscored)
    audit("detection.scan", None, None, result)
    return jsonify(result)


@bp.get("/detection/user/<user_id>")
@require("investigation:read")
def detection_user(user_id):
    """Risk profile of one user: assessed transactions they sent, with fired rules."""
    db = get_db()
    user_id = privacy.account_path(db, user_id)
    privacy.business_only(db, user_id)
    tenancy.user_visible(db, user_id, bank_scope())
    rows = db.execute(
        """SELECT t.transaction_id, t.transaction_date, t.transaction_time, t.transaction_amount, ra.risk_score, ra.risk_level, ra.triggered_rules
           FROM "transaction" t JOIN risk_assessment ra ON ra.transaction_id = t.transaction_id
           WHERE t.sender_id = ? ORDER BY t.transaction_date DESC, t.transaction_time DESC LIMIT 200""", (user_id,)).fetchall()
    import json
    return jsonify({"items": [dict(r) | {"transaction_amount": r["transaction_amount"] / 100,
                                         "triggered_rules": privacy.rules(json.loads(r["triggered_rules"])) if privacy.on()
                                         else json.loads(r["triggered_rules"])} for r in rows]})


# ------------------------------------------------------------------ alerts
@bp.get("/alerts")
@require("data:read")
def alerts_list():
    args = dict(request.args)
    args["_me"] = g.account["account_id"]
    data = alerts.list_alerts(get_db(), args, bank_scope())
    if not can("investigation:read"):
        for a in data["items"]:
            a["resolution_notes"] = None
    return jsonify(data)


def _restrict_alert(a: dict) -> dict:
    """Viewers see alert facts but not analysts' notes or identities."""
    if not can("investigation:read"):
        a["resolution_notes"] = None
        for e in a["events"]:
            e["note"] = None
            e["actor"] = None
    return a


@bp.get("/alerts/export.csv")
@require("export", stepup=True)
def alerts_export():
    args = dict(request.args) | {"page_size": "200"}
    db = get_db()
    items, page = [], 1
    while True:
        args["page"] = str(page)
        chunk = alerts.list_alerts(db, args, bank_scope())
        items += chunk["items"]
        if page * 200 >= chunk["total"] or page >= 500:
            break
        page += 1
    audit("alert.export", "alert", None, {"rows": len(items)})
    rows = ([a["alert_id"], a["transaction_id"], a["risk_level"], a["risk_score"], a["status"], a["detection_reason"],
             a["detected_at"], f"{a['transaction_amount']:.2f}", a["sender_id"], a["receiver_id"], a["detector"],
             a["detector_version"]] for a in items)
    return csv_response("alerts.csv", ["alert_id", "transaction_id", "risk_level", "risk_score", "status", "detection_reason",
                                       "detected_at", "amount_dzd", "sender_id", "receiver_id", "detector", "detector_version"], rows)


@bp.get("/alerts/<int:alert_id>")
@require("data:read")
def alerts_get(alert_id):
    tenancy.alert_visible(get_db(), alert_id, bank_scope())
    return jsonify(_restrict_alert(alerts.get_alert(get_db(), alert_id)))


@bp.patch("/alerts/<int:alert_id>")
@require("alerts:work")
def alerts_update(alert_id):
    tenancy.alert_visible(get_db(), alert_id, bank_scope())
    data = body()
    result = alerts.update_alert(get_db(), alert_id, data, g.account["account_id"], bank_scope())
    audit("alert.update", "alert", alert_id, {k: data.get(k) for k in ("status", "assigned_to") if k in data})
    return jsonify(result)


@bp.get("/assignees")
@require("alerts:work")
def assignees():
    bank = bank_scope()
    return jsonify([dict(r) for r in get_db().execute(
        "SELECT account_id, full_name, role FROM staff_account WHERE is_active = 1 AND role IN ('admin','analyst') "
        "AND (? IS NULL OR bank_id = ?) ORDER BY full_name", (bank, bank))])


# ------------------------------------------------------------------ devices & IP
@bp.get("/devices")
@require("data:read")
def devices_list():
    """DEVICE registry with usage: search by id (q or device_id), IP (ip) or location."""
    tenancy.platform_only(bank_scope())  # device IPs and locations span every bank's customers
    return jsonify(devices.list_devices(get_db(), request.args))


def _device_id(value) -> int:
    did = devices.parse_device_id(value)
    if did is None:
        raise ApiError(404, "not_found", "Device not found")
    return did


@bp.get("/devices/<int:device_id>")
@require("data:read")
def devices_get(device_id):
    tenancy.platform_only(bank_scope())
    return jsonify(devices.get_device(get_db(), _device_id(device_id)))


@bp.post("/devices")
@require("data:write")
def devices_create():
    tenancy.platform_only(bank_scope())
    did = devices.create_device(get_db(), body())
    audit("device.create", "device", did)
    return jsonify(devices.get_device(get_db(), did)), 201


@bp.put("/devices/<int:device_id>")
@require("data:write")
def devices_update(device_id):
    tenancy.platform_only(bank_scope())
    did = _device_id(device_id)
    change = devices.update_device(get_db(), did, body())
    audit("device.update", "device", did, change)
    return jsonify(devices.get_device(get_db(), did))


@bp.delete("/devices/<int:device_id>")
@require("data:delete")
def devices_delete(device_id):
    tenancy.platform_only(bank_scope())
    did = _device_id(device_id)
    try:
        devices.delete_device(get_db(), did)
    except ApiError as e:
        audit("device.delete_refused", "device", did, {"code": e.code})
        raise
    audit("device.delete", "device", did)
    return jsonify({"ok": True})


@bp.get("/devices/unregistered")
@require("data:read")
def devices_unregistered():
    tenancy.platform_only(bank_scope())
    return jsonify(devices.unregistered(get_db(), request.args))


@bp.post("/devices/unregistered/register")
@require("data:write")
def devices_register_ref():
    tenancy.platform_only(bank_scope())
    data = body()
    result = devices.register_ref(get_db(), data.get("device_ref"), data)
    audit("device.register_identifier", "device", result["device_id"], {"linked_transactions": result["linked_transactions"]})
    return jsonify(result), 201


@bp.get("/ips")
@require("data:read")
def ips_list():
    tenancy.platform_only(bank_scope())
    return jsonify(analytics.ips(get_db(), request.args))


@bp.get("/devices/detail")
@require("data:read")
def device_detail():
    """Kept for existing links (?id=); same content as /devices/<id>."""
    tenancy.platform_only(bank_scope())
    return jsonify(devices.get_device(get_db(), _device_id(request.args.get("id", ""))))


@bp.get("/ips/detail")
@require("data:read")
def ip_detail():
    tenancy.platform_only(bank_scope())
    key = request.args.get("ip", "")
    return jsonify(analytics.infra_detail(get_db(), "ip", key))


@bp.get("/devices/changes")
@require("data:read")
def device_changes():
    tenancy.platform_only(bank_scope())
    cfg = get_detection(get_db())
    return jsonify(analytics.device_changes(get_db(), request.args, cfg["device_change_window_days"]))


# ------------------------------------------------------------------ MEGU assistant
@bp.post("/assistant")
@require("data:read")
def assistant_ask():
    """MEGU for staff (admin / analyst / viewer; platform or bank staff). Scope = the session's role and bank."""
    from ..services import megu, megu_tools
    rate_limit(f"assistant:{g.account['account_id']}", 30, 60, "Too many questions in a minute. Wait a moment.")
    data = request.get_json(silent=True) or {}
    out = megu.ask(get_db(), megu_tools.staff_principal(g.account), data.get("message"), data.get("history"),
                   current_app.config["AMLG"])
    _audit_megu(out)
    return jsonify(out)


def _audit_megu(out: dict) -> None:
    """Which records MEGU opened, never the question or the answer text."""
    refs = out.pop("refs", None) or ([(out["intent"], out["ref"])] if out.get("ref") else [])
    for intent, ref in refs:
        audit("assistant.lookup", intent, ref, {"mode": out.get("mode")})
    if out.get("mode") == "llm":
        audit("assistant.llm", "assistant", None, {"model": out.get("model"), "tools": out.get("tools")})
