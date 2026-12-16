"""PRODUCT_SERVICE, QR_CODE and the legal_form class."""
from __future__ import annotations

import re
import secrets
from datetime import datetime

from .. import privacy
from ..db import atomic
from ..errors import ApiError, conflict, not_found
from . import qr_lifecycle as qrl
from ..errors import bad_request
from ..validation import Validator, cents_to_amount, page_params, sort_param

_LF_CODE = re.compile(r"^[A-Za-z0-9_\-/. ]+$")

# ------------------------------------------------------------------ products

P_SORTS = {"name": "p.name COLLATE NOCASE", "price": "p.price", "created_at": "p.created_at", "tx_count": "tx_count",
           "category": "p.category"}


def tz() -> str:
    try:
        from flask import current_app
        return current_app.config["AMLG"].timezone
    except (RuntimeError, KeyError):  # CLI / tests outside a request
        return "Africa/Algiers"


def _product(r, conn=None) -> dict:
    d = dict(r)
    d["price"] = cents_to_amount(d["price"])
    d["max_price"] = d["price"]  # official name (PRODUCT.max_price); same value and unit
    d["is_recurring"] = bool(d["is_recurring"])
    if "tx_volume" in d:
        d["tx_volume"] = cents_to_amount(d["tx_volume"])
    if "stock_quantity" in d:
        d["availability"] = qrl.product_state(d, qrl.now_local(tz()))
    if conn is not None:
        q = conn.execute("SELECT qr_code_id, qr_status, qr_expiration, created_at FROM qr_code WHERE product_id = ? AND qr_status = 'active'",
                         (d["product_id"],)).fetchone()
        d["active_qr"] = dict(q) if q else None
    return d


BANK_PRODUCTS = ('(p.seller_id IS NULL OR EXISTS (SELECT 1 FROM "user" su WHERE su.user_id = p.seller_id AND su.bank_id = ?))')


def list_products(conn, args, bank: str | None = None) -> dict:
    page, size = page_params(args)
    where, params = [], []
    if bank:  # bank staff: the shared legacy catalogue and their own sellers' products, never other banks' sellers
        where.append(BANK_PRODUCTS)
        params.append(bank)
    if args.get("q"):
        where.append("(p.product_id LIKE ? OR p.name LIKE ? OR p.payment_purpose LIKE ?)")
        params += [f"%{args['q'].strip()}%"] * 3
    for key in ("type", "category"):
        if args.get(key):
            where.append(f"p.{key} = ?")
            params.append(args[key])
    if args.get("recurring") in ("true", "false"):
        where.append("p.is_recurring = ?")
        params.append(1 if args["recurring"] == "true" else 0)
    if args.get("owner") == "legacy":  # platform-managed products without a seller (before migration 014)
        where.append("p.seller_id IS NULL")
    elif args.get("owner") == "seller":
        where.append("p.seller_id IS NOT NULL")
    if args.get("seller_id"):
        where.append("p.seller_id = ?")
        params.append(args["seller_id"])
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM product_service p {clause}", params).fetchone()[0]
    rows = conn.execute(
        f"""SELECT p.*, (SELECT commercial_name FROM org_user o WHERE o.user_id = p.seller_id) seller_name,
                   (SELECT COUNT(*) FROM "transaction" t WHERE t.product_id = p.product_id) tx_count,
                   (SELECT COALESCE(SUM(transaction_amount),0) FROM "transaction" t WHERE t.product_id = p.product_id) tx_volume
            FROM product_service p {clause} ORDER BY {sort_param(args, P_SORTS, 'name')} LIMIT ? OFFSET ?""",
        params + [size, (page - 1) * size]).fetchall()
    facets = {
        "types": [r[0] for r in conn.execute("SELECT DISTINCT type FROM product_service WHERE type IS NOT NULL ORDER BY 1")],
        "categories": [r[0] for r in conn.execute("SELECT DISTINCT category FROM product_service WHERE category IS NOT NULL ORDER BY 1")],
    }
    return {"items": [_product(r, conn) for r in rows], "total": total, "page": page, "page_size": size, "facets": facets}


def get_product(conn, pid: str, bank: str | None = None) -> dict:
    if bank and not conn.execute(f"SELECT 1 FROM product_service p WHERE p.product_id = ? AND {BANK_PRODUCTS}", (pid, bank)).fetchone():  # noqa: S608
        raise not_found("Product or service")
    r = conn.execute(
        """SELECT p.*, (SELECT commercial_name FROM org_user o WHERE o.user_id = p.seller_id) seller_name,
                  (SELECT COUNT(*) FROM "transaction" t WHERE t.product_id = p.product_id) tx_count,
                  (SELECT COALESCE(SUM(transaction_amount),0) FROM "transaction" t WHERE t.product_id = p.product_id) tx_volume
           FROM product_service p WHERE p.product_id = ?""", (pid,)).fetchone()
    if r is None:
        raise not_found("Product or service")
    d = _product(r, conn)
    d["ownership_history"] = [dict(x) for x in conn.execute(
        "SELECT event, seller_id, actor_type, actor, note, created_at FROM product_ownership_event WHERE product_id = ? ORDER BY event_id",
        (pid,))]
    return d


STAFF_FIELDS = ("product_id", "name", "type", "category", "description", "max_price", "seller_id", "seller_name", "created_at")


def staff_view(p: dict) -> dict:
    """What the bank's staff see of a product: what it is and who sells it. No QR code, stock or sales."""
    return {k: p.get(k) for k in STAFF_FIELDS}


def assign_seller(conn, pid: str, seller_id: str, note: str, actor: str) -> dict:
    """Legacy product -> an approved seller, after the bank verified the ownership. One product at a time,
    never automatic, never a re-assignment (the database refuses to change an owner once set)."""
    from . import accounts
    p = conn.execute("SELECT product_id, seller_id FROM product_service WHERE product_id = ?", (pid,)).fetchone()
    if p is None:
        raise not_found("Product or service")
    if p["seller_id"]:
        raise conflict("This product already belongs to a seller; ownership cannot be changed.")
    note = (note or "").strip()
    if len(note) < 5:
        raise bad_request("Describe how the ownership was verified.", {"note": "Required (5 characters or more)."})
    if not conn.execute("SELECT 1 FROM org_user WHERE user_id = ?", (seller_id or "",)).fetchone():
        raise bad_request("Choose a business account.", {"seller_id": "Not a business account."})
    if not accounts.seller_active(conn, seller_id):
        raise bad_request("This business is not approved (KYB) or not active.", {"seller_id": "Not an approved seller."})
    with atomic(conn):
        if conn.execute("UPDATE product_service SET seller_id = ? WHERE product_id = ? AND seller_id IS NULL",
                        (seller_id, pid)).rowcount != 1:
            raise conflict("This product was assigned in the meantime.")
        conn.execute("""INSERT INTO product_ownership_event(product_id, seller_id, event, actor_type, actor, note)
                        VALUES (?,?,?,?,?,?)""", (pid, seller_id, "assigned_by_staff", "staff", actor, note[:500]))
    return get_product(conn, pid)


def _validate_product(data, creating):
    """Official PRODUCT: product_id, type, name, max_price. max_price is stored in the `price`
    column (centimes, like transaction_amount); `price` is still accepted from older clients.
    category / payment_purpose / is_recurring are no longer shown, but kept in the database."""
    if isinstance(data, dict) and "max_price" in data:
        data = {**data, "price": data["max_price"]}
    v = Validator(data)
    if creating:
        v.identifier("product_id")
    v.text("name", required=True, max_len=160).text("type", max_len=80).text("category", max_len=80)
    v.money("price", allow_zero=True).text("payment_purpose", max_len=200).boolean("is_recurring")
    v.datetime("expires_at")
    if "price" in v.errors:  # report it under the official name
        v.errors["max_price"] = v.errors.pop("price")
    o = v.check()
    raw = data.get("stock_quantity") if isinstance(data, dict) else None
    if raw in (None, ""):
        o["stock_quantity"] = None
    elif isinstance(raw, bool) or not str(raw).strip().isdigit() or int(str(raw).strip()) > 10**9:
        raise bad_request("Some fields are invalid.", {"stock_quantity": "A whole number of units (0 or more), or empty if stock is not tracked."})
    else:
        o["stock_quantity"] = int(str(raw).strip())
    return o


def _extra(data) -> dict:
    """Seller-facing fields added in migration 014 (description, is_available); absent = unchanged."""
    out = {}
    if isinstance(data, dict) and "description" in data:
        d = data.get("description")
        if d is not None and (not isinstance(d, str) or len(d.strip()) > 1000):
            raise bad_request("Some fields are invalid.", {"description": "Text, 1000 characters at most."})
        out["description"] = (d or "").strip() or None
    if isinstance(data, dict) and "is_available" in data:
        if data["is_available"] not in (True, False, 0, 1, "true", "false", "1", "0"):
            raise bad_request("Some fields are invalid.", {"is_available": "true or false."})
        out["is_available"] = 1 if data["is_available"] in (True, 1, "true", "1") else 0
    return out


def create_product(conn, data, actor_id: int | None = None, seller_id: str | None = None) -> str:
    """Creates the product and, in the same database transaction, its QR code (when the product is
    available). If generating the code fails, the product is not saved either.
    seller_id is set by the server (the signed-in seller), never taken from the request."""
    o = _validate_product(data, True)
    extra = _extra(data)
    pid = o.get("product_id") or ("P" + secrets.token_hex(4).upper())
    if seller_id:  # sellers never choose identifiers (no collision probing of other sellers' products)
        pid = "SP" + secrets.token_hex(6).upper()
    with atomic(conn):
        conn.execute("INSERT INTO product_service(product_id, name, type, category, price, payment_purpose, is_recurring, expires_at, "
                     "seller_id, description, is_available) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                     (pid, o["name"], o["type"], o["category"], o["price"], o["payment_purpose"], int(o["is_recurring"]), o["expires_at"],
                      seller_id, extra.get("description"), extra.get("is_available", 1)))
        if o["stock_quantity"] is not None:
            qrl.set_stock(conn, pid, o["stock_quantity"], actor_id, "Initial stock")
        qrl.reconcile(conn, tz(), product_id=pid, source="product", actor_id=actor_id)
    return pid


def update_product(conn, pid, data, actor_id: int | None = None) -> None:
    get_product(conn, pid)
    o = _validate_product(data, False)
    # Fields that are no longer shown keep their stored value when a client does not send them.
    cur = conn.execute("SELECT category, payment_purpose, is_recurring, expires_at FROM product_service WHERE product_id = ?", (pid,)).fetchone()
    for k in ("category", "payment_purpose", "is_recurring", "expires_at"):
        if not isinstance(data, dict) or k not in data:
            o[k] = cur[k]
    extra = _extra(data)
    with atomic(conn):
        conn.execute("UPDATE product_service SET name=?, type=?, category=?, price=?, payment_purpose=?, is_recurring=?, expires_at=? WHERE product_id=?",
                     (o["name"], o["type"], o["category"], o["price"], o["payment_purpose"], int(o["is_recurring"]), o["expires_at"], pid))
        for k, v in extra.items():  # fixed column names from _extra
            conn.execute(f"UPDATE product_service SET {k} = ? WHERE product_id = ?", (v, pid))  # noqa: S608
        if "stock_quantity" in data:  # absent = unchanged (older clients); empty = stop tracking
            qrl.set_stock(conn, pid, o["stock_quantity"], actor_id, "Stock updated")
        # The active code follows the product's validity end.
        conn.execute("UPDATE qr_code SET qr_expiration = ? WHERE product_id = ? AND qr_status = 'active'", (o["expires_at"], pid))
        qrl.reconcile(conn, tz(), product_id=pid, source="product", actor_id=actor_id)


def delete_product(conn, pid) -> None:
    p = get_product(conn, pid)
    if p["tx_count"]:
        raise conflict(f"This product is used by {p['tx_count']} transaction(s) and cannot be deleted.")
    used = conn.execute("""SELECT COUNT(*) FROM "transaction" t JOIN qr_code q ON q.qr_code_id = t.qr_code_id
                           WHERE q.product_id = ?""", (pid,)).fetchone()[0]
    if used:
        raise conflict(f"This product's QR codes are used by {used} transaction(s); the product cannot be deleted.")
    with atomic(conn):  # a never-used product goes with its codes and their history
        conn.execute("DELETE FROM qr_event WHERE qr_code_id IN (SELECT qr_code_id FROM qr_code WHERE product_id = ?)", (pid,))
        conn.execute("DELETE FROM qr_code WHERE product_id = ?", (pid,))
        conn.execute("DELETE FROM stock_movement WHERE product_id = ?", (pid,))
        conn.execute("DELETE FROM product_service WHERE product_id = ?", (pid,))


# ------------------------------------------------------------------ QR codes

Q_SORTS = {"id": "q.qr_code_id", "expiration": "q.qr_expiration", "reuse": "qr_reuse_count", "created_at": "q.created_at",
           "last_used": "last_used"}

QR_SELECT = """
SELECT q.*, (SELECT name FROM product_service p WHERE p.product_id = q.product_id) AS product_name,
       (SELECT n.qr_code_id FROM qr_code n WHERE n.replaces_qr_id = q.qr_code_id) AS replaced_by,
       COUNT(t.transaction_id) AS qr_reuse_count, COUNT(DISTINCT t.sender_id) AS distinct_payers,
       COUNT(DISTINCT t.receiver_id) AS distinct_receivers, COALESCE(SUM(t.transaction_amount),0) AS volume,
       MAX(t.transaction_date || ' ' || t.transaction_time) AS last_used,
       SUM(CASE WHEN q.qr_expiration IS NOT NULL AND (t.transaction_date || 'T' || t.transaction_time) > q.qr_expiration THEN 1 ELSE 0 END) AS uses_after_expiry
FROM qr_code q LEFT JOIN "transaction" t ON t.qr_code_id = q.qr_code_id
"""


NO_CHECKOUT_CODES = "NOT EXISTS (SELECT 1 FROM payment_request pq WHERE pq.qr_code_id = q.qr_code_id)"


def _qr(r, reuse_limit: int) -> dict:
    d = dict(r)
    d.pop("token", None)  # the public reference is printed in the code, not listed
    d["volume"] = cents_to_amount(d["volume"])
    d["is_expired"] = bool(d["qr_expiration"]) and datetime.fromisoformat(d["qr_expiration"]) < datetime.now()
    d["suspicious"] = bool(d["uses_after_expiry"]) or d["qr_reuse_count"] > reuse_limit
    return d


def list_qr(conn, args, reuse_limit: int) -> dict:
    page, size = page_params(args)
    where, params, having = [], [], []
    if args.get("q"):
        where.append("(q.qr_code_id LIKE ? OR q.product_id LIKE ?)")
        params += [f"%{args['q'].strip()}%"] * 2
    if privacy.on():  # a checkout code stands for one buyer's purchase
        where.append(NO_CHECKOUT_CODES)
    if args.get("product_id"):
        where.append("q.product_id = ?")
        params.append(args["product_id"].strip())
    if args.get("status"):
        where.append("q.qr_status = ?")
        params.append(args["status"])
    if args.get("expired") == "true":
        where.append("q.qr_expiration IS NOT NULL AND q.qr_expiration < strftime('%Y-%m-%dT%H:%M:%S','now','localtime')")
    if args.get("suspicious") == "true":
        having.append(f"(uses_after_expiry > 0 OR qr_reuse_count > {int(reuse_limit)})")
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    hclause = ("HAVING " + " AND ".join(having)) if having else ""
    base = f"{QR_SELECT} {clause} GROUP BY q.qr_code_id {hclause}"
    total = conn.execute(f"SELECT COUNT(*) FROM ({base})", params).fetchone()[0]
    rows = conn.execute(f"{base} ORDER BY {sort_param(args, Q_SORTS, '-created_at')} LIMIT ? OFFSET ?",
                        params + [size, (page - 1) * size]).fetchall()
    statuses = [r[0] for r in conn.execute("SELECT DISTINCT qr_status FROM qr_code ORDER BY 1")]
    return {"items": [_qr(r, reuse_limit) for r in rows], "total": total, "page": page, "page_size": size,
            "facets": {"statuses": statuses}, "reuse_limit": reuse_limit}


def get_qr(conn, qid: str, reuse_limit: int) -> dict:
    r = conn.execute(QR_SELECT + " WHERE q.qr_code_id = ? GROUP BY q.qr_code_id", (qid,)).fetchone()
    if r is None or (privacy.on() and conn.execute("SELECT 1 FROM payment_request WHERE qr_code_id = ?", (qid,)).fetchone()):
        raise not_found("QR code")
    return _qr(r, reuse_limit)


def _validate_qr(data, creating):
    v = Validator(data)
    if creating:
        v.identifier("qr_code_id")
    v.text("qr_status", required=True, max_len=40).datetime("qr_expiration")
    return v.check()


def create_qr(conn, data) -> str:
    o = _validate_qr(data, True)
    qid = o.get("qr_code_id") or ("Q" + secrets.token_hex(6).upper())
    with atomic(conn):
        conn.execute("INSERT INTO qr_code(qr_code_id, qr_status, qr_expiration, status_changed_at) VALUES (?,?,?,?)",
                     (qid, o["qr_status"], o["qr_expiration"], qrl.now_local(tz())))
        qrl._event(conn, qid, "status_set", None, o["qr_status"], "Created by staff", None, "staff")
    return qid


def update_qr(conn, qid, data, actor_id: int | None = None) -> None:
    row = conn.execute("SELECT qr_status, product_id FROM qr_code WHERE qr_code_id = ?", (qid,)).fetchone()
    if row is None:
        raise not_found("QR code")
    if row["product_id"]:
        raise ApiError(409, "qr_managed", "Product QR codes are managed automatically from the product's stock and expiry. "
                       "Use Revoke or Replace to withdraw one.")
    o = _validate_qr(data, False)
    if row["qr_status"].strip().lower() in qrl.FINAL and o["qr_status"].strip().lower() == qrl.ACTIVE:
        raise ApiError(409, "qr_final", "A withdrawn, expired or replaced QR code cannot be made active again. Create a new code.")
    with atomic(conn):
        conn.execute("UPDATE qr_code SET qr_status=?, qr_expiration=?, status_changed_at=COALESCE(CASE WHEN qr_status <> ? THEN ? END, status_changed_at) "
                     "WHERE qr_code_id=?", (o["qr_status"], o["qr_expiration"], o["qr_status"], qrl.now_local(tz()), qid))
        if o["qr_status"] != row["qr_status"]:
            qrl._event(conn, qid, "status_set", row["qr_status"], o["qr_status"], "Changed by staff", actor_id, "staff")


def delete_qr(conn, qid) -> None:
    row = conn.execute("SELECT product_id FROM qr_code WHERE qr_code_id = ?", (qid,)).fetchone()
    if row is None:
        raise not_found("QR code")
    if row["product_id"]:
        raise ApiError(409, "qr_managed", "Product QR codes are kept as history. Use Revoke to withdraw one.")
    n = conn.execute('SELECT COUNT(*) FROM "transaction" WHERE qr_code_id = ?', (qid,)).fetchone()[0]
    if n:
        raise conflict(f"This QR code is used by {n} transaction(s) and cannot be deleted.")
    if conn.execute("SELECT 1 FROM qr_code WHERE replaces_qr_id = ?", (qid,)).fetchone():
        raise conflict("This QR code is part of a replacement history and cannot be deleted.")
    with atomic(conn):
        conn.execute("DELETE FROM qr_event WHERE qr_code_id = ?", (qid,))
        conn.execute("DELETE FROM qr_code WHERE qr_code_id = ?", (qid,))


# ------------------------------------------------------------------ legal forms (class)

def list_legal_forms(conn) -> list[dict]:
    return [dict(r) for r in conn.execute(
        """SELECT lf.code, lf.label, lf.description, (SELECT COUNT(*) FROM org_user o WHERE o.legal_form = lf.code) AS org_count
           FROM legal_form lf ORDER BY lf.code""")]


def save_legal_form(conn, data, code: str | None = None) -> str:
    v = Validator(data)
    if code is None:
        v.text("code", required=True, max_len=20, pattern=_LF_CODE, label="code")
    v.text("label", required=True, max_len=120).text("description", max_len=300)
    o = v.check()
    with atomic(conn):
        if code is None:
            conn.execute("INSERT INTO legal_form(code, label, description) VALUES (?,?,?)", (o["code"], o["label"], o["description"]))
            return o["code"]
        cur = conn.execute("UPDATE legal_form SET label=?, description=? WHERE code=?", (o["label"], o["description"], code))
        if not cur.rowcount:
            raise not_found("Legal form")
    return code


def delete_legal_form(conn, code) -> None:
    n = conn.execute("SELECT COUNT(*) FROM org_user WHERE legal_form = ?", (code,)).fetchone()[0]
    if n:
        raise conflict(f"{n} organization(s) use this legal form.")
    with atomic(conn):
        if not conn.execute("DELETE FROM legal_form WHERE code = ?", (code,)).rowcount:
            raise not_found("Legal form")

