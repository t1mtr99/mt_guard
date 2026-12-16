"""Test-only shortcuts (never part of the application).

Staff can no longer record transactions, manage products or QR codes, or import files through the API. The rules
behind those operations are still used by the seller portal, the customer portal, the bank API and the command line,
so the suites reach them through these routes under /api/_t/. test_staff_read_only.py runs without them."""
from flask import Blueprint, Response, current_app, g, jsonify, request

from app import privacy, qrgen
from app.api.common import body
from app.db import get_db
from app.errors import ApiError, bad_request
from app.security import audit, bank_scope, can, require
from app.services import catalog, importer, tenancy, transactions
from app.services import qr_lifecycle as qrl
from app.services.settings import get_detection

bp = Blueprint("fixtures", __name__, url_prefix="/api/_t")


def _tx(tid, flagged_only=True):
    return transactions.get_transaction(get_db(), tid, can("sensitive:read"), can("investigation:read"), bank=bank_scope(),
                                        flagged_only=flagged_only)


@bp.get("/transactions/<tid>")
@require("data:read")
def tx_get(tid):
    """The stored record, with the QR code that the staff API leaves out."""
    return jsonify(_tx(tid))


@bp.get("/products/<pid>")
@require("data:read")
def products_get(pid):
    return jsonify(catalog.get_product(get_db(), pid, bank_scope()))


@bp.post("/transactions")
@require("data:write")
def tx_create():
    data = body()
    if data.get("transaction_status") and not can("status:change"):
        raise ApiError(403, "forbidden", "Your role does not allow setting a transaction status.")
    db = get_db()
    if bank_scope():  # bank staff record transactions of their own customers only
        tenancy.user_visible(db, str(data.get("sender_id") or ""), bank_scope())
    tid, result = transactions.create_transaction(db, data, actor_id=g.account["account_id"])
    audit("transaction.create", "transaction", tid, result)
    return jsonify(_tx(tid, flagged_only=False)), 201



def _tx_parties_business(tid):
    """Editing needs the identity of both parties: not available for a buyer's payment."""
    if privacy.on():
        r = get_db().execute('SELECT sender_id, receiver_id FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone()
        for uid in (r or ()):
            privacy.business_only(get_db(), uid)



@bp.put("/transactions/<tid>")
@require("data:write")
def tx_update(tid):
    db = get_db()
    tenancy.tx_visible(db, tid, bank_scope())
    _tx_parties_business(tid)
    info = transactions.update_transaction(db, tid, body(), g.account["account_id"])
    audit("transaction.update", "transaction", tid, info)
    return jsonify(_tx(tid) | {"edit": info})



@bp.post("/products")
@require("data:write")
def products_create():
    tenancy.platform_only(bank_scope())  # catalog is shared; bank staff read it only
    pid = catalog.create_product(get_db(), body(), actor_id=g.account["account_id"])
    prod = catalog.get_product(get_db(), pid)
    audit("product.create", "product_service", pid, {"qr_code_id": (prod.get("active_qr") or {}).get("qr_code_id")})
    return jsonify(prod), 201



@bp.post("/products/<pid>/assign-seller")
@require("customers:manage", stepup=True)
def products_assign_seller(pid):
    """Legacy product -> an approved seller, after the ownership was verified. Administrators of the
    platform only, one product at a time, with a note; never automatic and never a re-assignment."""
    tenancy.platform_only(bank_scope())
    data = body()
    out = catalog.assign_seller(get_db(), pid, data.get("seller_id"), data.get("note"), g.account["username"])
    audit("product.seller_assigned", "product_service", pid, {"seller_id": data.get("seller_id")})
    return jsonify(out)


@bp.put("/products/<pid>")
@require("data:write")
def products_update(pid):
    tenancy.platform_only(bank_scope())  # catalog is shared; bank staff read it only
    data = body()
    catalog.update_product(get_db(), pid, data, actor_id=g.account["account_id"])
    audit("product.update", "product_service", pid,
          {k: data[k] for k in ("stock_quantity", "expires_at") if isinstance(data, dict) and k in data})
    return jsonify(catalog.get_product(get_db(), pid))


@bp.delete("/products/<pid>")
@require("data:delete")
def products_delete(pid):
    tenancy.platform_only(bank_scope())  # catalog is shared; bank staff read it only
    catalog.delete_product(get_db(), pid)
    audit("product.delete", "product_service", pid)
    return jsonify({"ok": True})



def _reuse_limit():
    return get_detection(get_db())["qr_reuse_limit"]


@bp.get("/qr-codes")
@require("data:read")
def qr_list():
    return jsonify(catalog.list_qr(get_db(), request.args, _reuse_limit()))


@bp.post("/qr-codes")
@require("data:write")
def qr_create():
    tenancy.platform_only(bank_scope())  # catalog is shared; bank staff read it only
    qid = catalog.create_qr(get_db(), body())
    audit("qr.create", "qr_code", qid)
    return jsonify(catalog.get_qr(get_db(), qid, _reuse_limit())), 201


@bp.get("/qr-codes/<qid>")
@require("data:read")
def qr_get(qid):
    return jsonify(catalog.get_qr(get_db(), qid, _reuse_limit()))


@bp.put("/qr-codes/<qid>")
@require("data:write")
def qr_update(qid):
    tenancy.platform_only(bank_scope())  # catalog is shared; bank staff read it only
    catalog.update_qr(get_db(), qid, body(), actor_id=g.account["account_id"])
    audit("qr.update", "qr_code", qid)
    return jsonify(catalog.get_qr(get_db(), qid, _reuse_limit()))


@bp.get("/qr-codes/<qid>/history")
@require("data:read")
def qr_history(qid):
    return jsonify(qrl.history(get_db(), qid))


def _image_response(data: bytes, mimetype: str, filename: str) -> Response:
    return Response(data, mimetype=mimetype, headers={"Content-Disposition": f'attachment; filename="{filename}"',
                                                      "Cache-Control": "no-store"})


@bp.get("/qr-codes/<qid>/image.png")
@require("data:read")
def qr_png(qid):
    info = qrl.printable(get_db(), qid)
    try:
        scale = max(4, min(20, int(request.args.get("scale", "10"))))
    except ValueError:
        scale = 10
    if request.args.get("download") == "1":  # inline previews are not logged; downloads are
        audit("qr.download", "qr_code", qid, {"format": "png"})
    return _image_response(qrgen.png(info["payload"], scale=scale), "image/png", f"{info['qr_code_id']}.png")


@bp.get("/qr-codes/<qid>/label.pdf")
@require("data:read")
def qr_pdf(qid):
    info = qrl.printable(get_db(), qid)
    lines = [info["product_id"] or "", f"QR {info['qr_code_id']}"]
    if info["qr_expiration"]:
        lines.append(f"Valid until {info['qr_expiration'].replace('T', ' ')[:16]}")
    audit("qr.download", "qr_code", qid, {"format": "pdf"})
    return _image_response(qrgen.label_pdf(info["payload"], [x for x in lines if x]), "application/pdf", f"{info['qr_code_id']}-label.pdf")


@bp.post("/qr-codes/<qid>/revoke")
@require("data:write")
def qr_revoke(qid):
    tenancy.platform_only(bank_scope())
    data = body()
    result = qrl.revoke(get_db(), current_app.config["AMLG"].timezone, qid, data.get("reason"), g.account["account_id"],
                        rotate=bool(data.get("replace")))
    audit("qr.replace" if data.get("replace") else "qr.revoke", "qr_code", qid,
          {"replacement": result["replacement"], "reason": str(data.get("reason"))[:200]})
    return jsonify(result)


@bp.post("/qr-codes/maintain")
@require("data:write")
def qr_maintain():
    """Run the lifecycle now (it also runs on a schedule and on every product, sale and scan event)."""
    tenancy.platform_only(bank_scope())
    out = qrl.reconcile(get_db(), current_app.config["AMLG"].timezone, source="staff", actor_id=g.account["account_id"])
    audit("qr.maintain", "qr_code", None, out)
    return jsonify(out)


@bp.delete("/qr-codes/<qid>")
@require("data:delete")
def qr_delete(qid):
    tenancy.platform_only(bank_scope())  # catalog is shared; bank staff read it only
    catalog.delete_qr(get_db(), qid)
    audit("qr.delete", "qr_code", qid)
    return jsonify({"ok": True})


@bp.get("/import/spec")
@require("data:import")
def import_spec():
    return jsonify({"order": importer.ORDER, "entities": importer.spec_public()})


@bp.get("/import/template/<entity>.csv")
@require("data:import")
def import_template(entity):
    return Response("﻿" + importer.template(entity), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{entity}_template.csv"'})


@bp.post("/import/<entity>")
@require("data:import")
def import_run(entity):
    if request.form.get("dry_run", "true") == "false":  # committing an import needs a fresh 2FA code
        require(stepup=True)(lambda: None)()
    f = request.files.get("file")
    if f is None:
        raise bad_request("Attach a CSV file.", {"file": "Required."})
    raw = f.read(current_app.config["AMLG"].max_import_bytes + 1)
    if len(raw) > current_app.config["AMLG"].max_import_bytes:
        raise bad_request("File too large.")
    dry_run = request.form.get("dry_run", "true") != "false"
    try:
        result = importer.run(get_db(), entity, raw, dry_run=dry_run, actor_id=g.account["account_id"], filename=f.filename)
    except ApiError as e:
        audit("data.import_refused", entity, None, {"code": e.code, "dry_run": dry_run})
        raise
    audit("data.import" if result["committed"] else "data.import_checked", entity, None,
          {"rows": result["rows_valid"], "rejected": len(result["errors"]), "dry_run": dry_run})
    return jsonify(result)


@bp.get("/import/log")
@require("data:import")
def import_log():
    rows = get_db().execute("""SELECT l.*, s.username FROM import_log l LEFT JOIN staff_account s ON s.account_id = l.account_id
                               ORDER BY l.import_id DESC LIMIT 100""").fetchall()
    import json
    return jsonify([dict(r) | {"errors": json.loads(r["errors"] or "[]"), "analysis": json.loads(r["analysis"]) if r["analysis"] else None,
                               "dry_run": bool(r["dry_run"]), "committed": bool(r["committed"])} for r in rows])
