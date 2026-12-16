"""Seller (business customer) workspace in the portal: own products and services, inventory,
images, CSV import, sales and dashboard.

Every function takes the signed-in customer from the server session and filters on
product_service.seller_id / transaction.receiver_id = that customer, in SQL. A product of another
seller, or a legacy product, answers 404 exactly like a product that does not exist. Writing needs an
approved, active business (KYB) - accounts.require_seller - on every call, not only in the interface.
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta
from pathlib import Path

from ..db import atomic
from ..errors import ApiError, bad_request, not_found
from ..security import iso, now_utc
from ..validation import cents_to_amount
from . import accounts, catalog, importer
from . import payment_requests as pr
from . import qr_lifecycle as qrl

LOW_STOCK = qrl.LOW_STOCK
EXPIRING_DAYS = 30
IMAGE_TYPES = {b"\xff\xd8\xff": "image/jpeg", b"\x89PNG\r\n\x1a\n": "image/png"}


def _row(conn, seller_id: str, pid: str):
    r = conn.execute("SELECT * FROM product_service WHERE product_id = ? AND seller_id = ? AND removed_at IS NULL", (pid, seller_id)).fetchone()
    if r is None:
        raise not_found("Product or service")
    return r


def _view(conn, r, tz: str) -> dict:
    d = dict(r)
    d["price"] = cents_to_amount(d["price"])
    d["is_available"] = bool(d["is_available"])
    d["availability"] = qrl.product_state(d, qrl.now_local(tz))
    d["reserved"] = pr.reserved_units(conn, d["product_id"])
    d["images"] = [x[0] for x in conn.execute("SELECT image_id FROM product_image WHERE product_id = ? AND removed_at IS NULL "
                                              "ORDER BY image_id", (d["product_id"],))]
    s = conn.execute("""SELECT COUNT(*) n, COALESCE(SUM(t.transaction_amount), 0) v FROM "transaction" t
                        WHERE t.product_id = ? AND t.receiver_id = ? AND t.execution_status = 'executed'""",
                     (d["product_id"], d["seller_id"])).fetchone()
    d["sales_count"], d["sales_amount"] = s["n"], cents_to_amount(s["v"])
    for k in ("is_recurring", "payment_purpose", "removed_at"):
        d.pop(k, None)
    return d


def _validate_seller_fields(data: dict, creating: bool) -> None:
    if not isinstance(data, dict):
        raise bad_request("Request body must be a JSON object.")
    errs = {}
    if creating or "type" in data:
        if str(data.get("type") or "").lower() not in ("product", "service"):
            errs["type"] = "product or service."
    if creating or "price" in data or "max_price" in data:
        raw = data.get("price", data.get("max_price"))
        try:
            if raw in (None, "") or float(str(raw).replace(" ", "").replace(",", ".")) <= 0:
                errs["price"] = "A unit price above 0 DZD."
        except ValueError:
            errs["price"] = "A unit price above 0 DZD."
    if "product_id" in data or "seller_id" in data:
        errs["product_id"] = "Identifiers and owner are set by the platform."
    if errs:
        raise bad_request("Some fields are invalid.", errs)


def list_products(conn, seller_id: str, args, tz: str) -> dict:
    where, params = ["seller_id = ?", "removed_at IS NULL"], [seller_id]
    if args.get("q"):
        where.append("(name LIKE ? OR category LIKE ? OR description LIKE ?)")
        params += [f"%{args['q'].strip()}%"] * 3
    if args.get("type") in ("product", "service"):
        where.append("lower(type) = ?")
        params.append(args["type"])
    rows = conn.execute(f"SELECT * FROM product_service WHERE {' AND '.join(where)} ORDER BY name LIMIT 500", params).fetchall()  # noqa: S608
    return {"items": [_view(conn, r, tz) for r in rows], "total": len(rows)}


def get_product(conn, seller_id: str, pid: str, tz: str) -> dict:
    return _view(conn, _row(conn, seller_id, pid), tz)


def create_product(conn, seller_id: str, data: dict, tz: str) -> dict:
    accounts.require_seller(conn, seller_id)
    _validate_seller_fields(data, True)
    name = str(data.get("name") or "").strip().lower()
    if name and conn.execute("SELECT 1 FROM product_service WHERE seller_id = ? AND removed_at IS NULL AND lower(trim(name)) = ?", (seller_id, name)).fetchone():
        raise ApiError(409, "duplicate_product", "You already sell a product or service with this name.", {"name": "Duplicate."})
    payload = {k: data.get(k) for k in ("name", "type", "category", "stock_quantity", "expires_at", "description", "is_available")
               if k in data}
    payload["type"] = str(data.get("type")).lower()
    payload["max_price"] = data.get("price", data.get("max_price"))
    with atomic(conn):
        pid = catalog.create_product(conn, payload, seller_id=seller_id)
        conn.execute("""INSERT INTO product_ownership_event(product_id, seller_id, event, actor_type, actor)
                        VALUES (?,?,?,?,?)""", (pid, seller_id, "created_by_seller", "customer", seller_id))
    return get_product(conn, seller_id, pid, tz)


def update_product(conn, seller_id: str, pid: str, data: dict, tz: str) -> dict:
    accounts.require_seller(conn, seller_id)
    cur = _row(conn, seller_id, pid)
    _validate_seller_fields(data, False)
    payload = {"name": cur["name"], "type": cur["type"], "category": cur["category"], "max_price": cents_to_amount(cur["price"]),
               "expires_at": cur["expires_at"]}
    for k in ("name", "category", "expires_at", "stock_quantity", "description", "is_available"):
        if k in data:
            payload[k] = data[k]
    if "type" in data:
        payload["type"] = str(data["type"]).lower()
    if "price" in data or "max_price" in data:
        payload["max_price"] = data.get("price", data.get("max_price"))
    if "name" in data:
        n = str(data.get("name") or "").strip().lower()
        if conn.execute("SELECT 1 FROM product_service WHERE seller_id = ? AND removed_at IS NULL AND lower(trim(name)) = ? AND product_id <> ?",
                        (seller_id, n, pid)).fetchone():
            raise ApiError(409, "duplicate_product", "You already sell a product or service with this name.", {"name": "Duplicate."})
    catalog.update_product(conn, pid, payload)
    return get_product(conn, seller_id, pid, tz)


def remove_product(conn, seller_id: str, pid: str, tz: str) -> None:
    """Delete = take it out of the shop for good. The row stays for receipts, sales and the ownership history;
    its QR code is withdrawn and never replaced, and open checkouts of it can no longer be paid."""
    if accounts.users_svc.type_of(conn, seller_id) != "ORG":
        raise ApiError(403, "merchant_only", "Only business accounts can sell products and services.")
    _row(conn, seller_id, pid)
    now = qrl.now_local(tz)
    with atomic(conn):
        conn.execute("UPDATE product_service SET removed_at = ?, is_available = 0 WHERE product_id = ? AND seller_id = ? AND removed_at IS NULL",
                     (iso(now_utc()), pid, seller_id))
        for r in conn.execute("SELECT qr_code_id FROM qr_code WHERE product_id = ? AND qr_status = 'active'", (pid,)).fetchall():
            qrl._set_status(conn, r[0], qrl.ACTIVE, qrl.REVOKED, "revoked", "Product removed by its seller", None, "product", now)


# ------------------------------------------------------------------ the product's printed QR code

def active_qr(conn, pid: str) -> dict:
    r = conn.execute("SELECT qr_code_id FROM qr_code WHERE product_id = ? AND qr_status = 'active'", (pid,)).fetchone()
    if r is None:
        raise ApiError(409, "qr_not_active", "This product has no valid QR code: it is out of stock, expired or removed.")
    return qrl.printable(conn, r["qr_code_id"])


def qr_view(conn, seller_id: str, pid: str) -> dict:
    _row(conn, seller_id, pid)
    codes = [dict(r) for r in conn.execute(
        """SELECT qr_code_id, qr_status, created_at, qr_expiration, status_changed_at, status_reason FROM qr_code
           WHERE product_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 30""", (pid,))]
    return {"active": next((c for c in codes if c["qr_status"] == qrl.ACTIVE), None), "codes": codes}


def replace_qr(conn, seller_id: str, pid: str, reason: str | None, tz: str) -> dict:
    """A label was copied or damaged: the old code stops working at once and a new one is made."""
    accounts.require_seller(conn, seller_id)
    _row(conn, seller_id, pid)
    cur = active_qr(conn, pid)
    qrl.revoke(conn, tz, cur["qr_code_id"], reason or "", None, rotate=True, source="product")
    return {"replaced": cur["qr_code_id"], **qr_view(conn, seller_id, pid)}


# ------------------------------------------------------------------ images

def images_dir(cfg) -> Path:
    from .kyc import documents_dir
    p = documents_dir(cfg).parent / "product-images"
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    return p


def _sniff(data: bytes) -> str | None:
    for magic, mime in IMAGE_TYPES.items():
        if data.startswith(magic):
            return mime
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def add_image(conn, seller_id: str, pid: str, data: bytes, cfg) -> dict:
    accounts.require_seller(conn, seller_id)
    _row(conn, seller_id, pid)
    if not data:
        raise bad_request("Attach an image.", {"file": "Required."})
    if len(data) > cfg.product_image_max_bytes:
        raise bad_request("Image too large.", {"file": f"{cfg.product_image_max_bytes // (1024 * 1024)} MB at most."})
    mime = _sniff(data)  # by content, never by the file name or the browser's type
    if mime is None:
        raise bad_request("Only JPEG, PNG or WebP images.", {"file": "Unsupported image."})
    if conn.execute("SELECT COUNT(*) FROM product_image WHERE product_id = ? AND removed_at IS NULL", (pid,)).fetchone()[0] >= 6:
        raise bad_request("Six images per product at most.", {"file": "Remove an image first."})
    name = secrets.token_hex(16)
    path = images_dir(cfg) / name
    path.write_bytes(data)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    cur = conn.execute("""INSERT INTO product_image(product_id, storage_name, mime_type, size_bytes, sha256, uploaded_by)
                          VALUES (?,?,?,?,?,?)""", (pid, name, mime, len(data), hashlib.sha256(data).hexdigest(), seller_id))
    return {"image_id": cur.lastrowid, "mime_type": mime}


def remove_image(conn, seller_id: str, pid: str, image_id: int) -> None:
    accounts.require_seller(conn, seller_id)
    _row(conn, seller_id, pid)
    if conn.execute("UPDATE product_image SET removed_at = ? WHERE image_id = ? AND product_id = ? AND removed_at IS NULL",
                    (iso(now_utc()), image_id, pid)).rowcount != 1:
        raise not_found("Image")


def read_image(conn, image_id: int, cfg, *, seller_id: str | None = None, visible_pid_check=None) -> tuple[bytes, str]:
    r = conn.execute("""SELECT i.*, p.seller_id FROM product_image i JOIN product_service p ON p.product_id = i.product_id
                        WHERE i.image_id = ? AND i.removed_at IS NULL""", (image_id,)).fetchone()
    if r is None:
        raise not_found("Image")
    if seller_id is not None and r["seller_id"] != seller_id:
        if visible_pid_check is None:
            raise not_found("Image")
        visible_pid_check(r["product_id"])  # raises 404 when the product is not in the marketplace
    data = (images_dir(cfg) / r["storage_name"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != r["sha256"]:
        raise ApiError(409, "image_integrity", "This image file was altered.")
    return data, r["mime_type"]


# ------------------------------------------------------------------ CSV

def import_csv(conn, seller_id: str, raw: bytes, filename: str | None, dry_run: bool) -> dict:
    accounts.require_seller(conn, seller_id)
    return importer.run(conn, importer.SELLER_ENTITY, raw, dry_run=dry_run, filename=filename, seller_id=seller_id)


def import_history(conn, seller_id: str) -> list[dict]:
    rows = conn.execute("""SELECT import_id, filename, rows_total, rows_valid, rows_rejected, dry_run, committed, created_at
                           FROM import_log WHERE seller_id = ? ORDER BY import_id DESC LIMIT 30""", (seller_id,)).fetchall()
    return [dict(r) for r in rows]


# ------------------------------------------------------------------ sales and dashboard

def _buyer_label(conn, user_id: str) -> str:
    p = conn.execute("SELECT first_name, last_name FROM p_user WHERE user_id = ?", (user_id,)).fetchone()
    if p:
        return f"{p['first_name']} {p['last_name'][:1]}."
    o = conn.execute("SELECT commercial_name FROM org_user WHERE user_id = ?", (user_id,)).fetchone()
    return o["commercial_name"] if o else "Customer"


def sales(conn, seller_id: str, limit: int = 20) -> list[dict]:
    """The seller's own incoming payments. The buyer appears as 'First-name L.' only: no account,
    identity number, contact details or the buyer's other purchases."""
    rows = conn.execute("""SELECT t.transaction_id, t.transaction_date, t.transaction_time, t.transaction_amount, t.transaction_status,
                                  t.execution_status, t.sender_id, p.name AS product_name, pq.quantity, rc.receipt_id
                           FROM "transaction" t LEFT JOIN product_service p ON p.product_id = t.product_id
                           LEFT JOIN payment_request pq ON pq.transaction_id = t.transaction_id
                           LEFT JOIN receipt rc ON rc.transaction_id = t.transaction_id
                           WHERE t.receiver_id = ? AND t.transaction_status IN ('APPROVED', 'REVIEW')
                           ORDER BY t.transaction_date DESC, t.transaction_time DESC LIMIT ?""", (seller_id, limit)).fetchall()
    out = []
    for r in rows:
        state = "paid" if r["execution_status"] == "executed" else ("under_review" if r["transaction_status"] == "REVIEW" else "processing")
        if r["execution_status"] in ("failed", "reversed", "reversal_requested"):
            state = "declined"
        out.append({"reference": r["transaction_id"], "date": r["transaction_date"], "time": r["transaction_time"],
                    "amount": cents_to_amount(r["transaction_amount"]), "product": r["product_name"], "quantity": r["quantity"] or 1,
                    "buyer": _buyer_label(conn, r["sender_id"]), "state": state, "receipt_id": r["receipt_id"]})
    return out


def dashboard(conn, seller_id: str, tz: str) -> dict:
    st = accounts.status_of(conn, seller_id)
    now = qrl.now_local(tz)
    soon = (now_utc() + timedelta(days=EXPIRING_DAYS)).strftime("%Y-%m-%dT%H:%M")
    prod = conn.execute("""SELECT COUNT(*) n, SUM(lower(type) = 'service') services, SUM(lower(COALESCE(type,'')) <> 'service') products,
                                  COALESCE(SUM(stock_quantity), 0) units, SUM(is_available = 1) available
                           FROM product_service WHERE seller_id = ? AND removed_at IS NULL""", (seller_id,)).fetchone()
    low = conn.execute("""SELECT product_id, name, stock_quantity FROM product_service WHERE seller_id = ? AND removed_at IS NULL AND stock_quantity IS NOT NULL
                          AND stock_quantity <= ? ORDER BY stock_quantity, name LIMIT 20""", (seller_id, LOW_STOCK)).fetchall()
    expiring = conn.execute("""SELECT product_id, name, expires_at FROM product_service WHERE seller_id = ? AND removed_at IS NULL AND expires_at IS NOT NULL
                               AND expires_at >= ? AND expires_at <= ? ORDER BY expires_at LIMIT 20""", (seller_id, now[:16], soon)).fetchall()
    tx = conn.execute("""SELECT SUM(execution_status = 'executed') done,
                                SUM(transaction_status = 'REVIEW' OR (transaction_status = 'APPROVED' AND (execution_status IS NULL OR execution_status = 'processing'))) pending,
                                COALESCE(SUM(CASE WHEN execution_status = 'executed' THEN transaction_amount END), 0) revenue,
                                COALESCE(SUM(CASE WHEN execution_status = 'executed' AND transaction_date >= ? THEN transaction_amount END), 0) revenue_30d
                         FROM "transaction" WHERE receiver_id = ?""",
                      ((now_utc() - timedelta(days=30)).date().isoformat(), seller_id)).fetchone()
    return {
        "account": st,
        "products": {"total": prod["n"] or 0, "products": prod["products"] or 0, "services": prod["services"] or 0,
                     "available": prod["available"] or 0, "units_in_stock": prod["units"] or 0},
        "low_stock": [dict(r) for r in low], "low_stock_threshold": LOW_STOCK,
        "expiring": [dict(r) for r in expiring], "expiring_days": EXPIRING_DAYS,
        "transactions": {"completed": tx["done"] or 0, "pending": tx["pending"] or 0,
                         "revenue": cents_to_amount(tx["revenue"]), "revenue_30d": cents_to_amount(tx["revenue_30d"]), "currency": "DZD"},
        "recent_sales": sales(conn, seller_id, 8),
        "imports": import_history(conn, seller_id)[:5],
    }
