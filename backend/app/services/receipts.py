"""Digital receipts for customer-portal payments.

A receipt is written ONLY when the payment system (or, in simulation mode, the clearly labelled
simulator) reports the transaction as EXECUTED: never on approval, never for a held, blocked,
rejected or failed payment. It is an immutable snapshot (database triggers refuse UPDATE/DELETE)
with a SHA-256 of its content. The buyer and the payee read it; nobody else through the portal.
It never contains account numbers, identity numbers, codes or authentication data.
"""
from __future__ import annotations

import hashlib
import json
import secrets

from ..errors import not_found
from ..security import iso, now_utc
from ..validation import cents_to_amount
from . import notify


def _payee(conn, user_id: str) -> dict:
    o = conn.execute("SELECT commercial_name, location, tax_id_number FROM org_user WHERE user_id = ?", (user_id,)).fetchone()
    if o:
        return {"name": o["commercial_name"], "location": o["location"], "type": "business"}
    p = conn.execute("SELECT first_name, last_name FROM p_user WHERE user_id = ?", (user_id,)).fetchone()
    return {"name": f"{p['first_name']} {p['last_name'][:1]}." if p else "Customer", "location": None, "type": "person"}


def _buyer(conn, user_id: str) -> dict:
    p = conn.execute("SELECT first_name, last_name FROM p_user WHERE user_id = ?", (user_id,)).fetchone()
    if p:
        return {"name": f"{p['first_name']} {p['last_name'][:1]}."}
    o = conn.execute("SELECT commercial_name FROM org_user WHERE user_id = ?", (user_id,)).fetchone()
    return {"name": o["commercial_name"] if o else "Customer"}


def create_for(conn, transaction_id: str) -> str | None:
    """Called from record_execution(outcome='executed'). Portal payments only; once per transaction."""
    t = conn.execute('SELECT * FROM "transaction" WHERE transaction_id = ?', (transaction_id,)).fetchone()
    if t is None or t["origin"] != "portal" or t["execution_status"] != "executed":
        return None
    if conn.execute("SELECT 1 FROM receipt WHERE transaction_id = ?", (transaction_id,)).fetchone():
        return None
    req = conn.execute("SELECT request_id, pricing, amount, quantity FROM payment_request WHERE transaction_id = ?",
                       (transaction_id,)).fetchone()
    total = t["transaction_amount"]
    if req and req["pricing"] == "per_unit":
        unit, qty = req["amount"], req["quantity"]
    else:
        unit, qty = total, 1
    product = None
    if t["product_id"]:
        p = conn.execute("SELECT product_id, name, type, description FROM product_service WHERE product_id = ?", (t["product_id"],)).fetchone()
        product = {"product_id": p["product_id"], "name": p["name"], "type": p["type"], "description": p["description"]} if p else None
    content = {
        "transaction_reference": transaction_id,
        "date": t["transaction_date"], "time": t["transaction_time"],
        "payee": _payee(conn, t["receiver_id"]), "buyer": _buyer(conn, t["sender_id"]),
        "product": product,
        "unit_price": cents_to_amount(unit), "quantity": qty,
        "subtotal": cents_to_amount(unit * qty), "fees": cents_to_amount(0), "taxes": cents_to_amount(0),
        "total": cents_to_amount(total), "currency": "DZD",
        "payment_status": "PAID", "payment_reference": t["execution_ref"],
        "payment_request": req["request_id"] if req else None,
        "simulated": t["execution_source"] == "simulator",
    }
    body = json.dumps(content, sort_keys=True, ensure_ascii=False, default=str)
    rid = "RCP-" + secrets.token_hex(8).upper()
    conn.execute("""INSERT INTO receipt(receipt_id, transaction_id, buyer_id, merchant_id, total_amount, currency, content, content_sha256,
                    created_at) VALUES (?,?,?,?,?,?,?,?,?)""",
                 (rid, transaction_id, t["sender_id"], t["receiver_id"], total, "DZD", body,
                  hashlib.sha256(body.encode()).hexdigest(), iso(now_utc())))
    what = product["name"] if product else content["payee"]["name"]
    amount = f"{content['total']:,.2f} DZD".replace(",", " ")
    notify.notify(conn, t["sender_id"], "receipt", f"Receipt {rid}: {amount}", _email_text(rid, content),
                  ref_type="receipt", ref_id=rid)
    notify.notify(conn, t["receiver_id"], "payment_received", f"Payment received: {amount}",
                  f"Reference {transaction_id} · {what} · quantity {qty}.", ref_type="receipt", ref_id=rid)
    return rid


def _email_text(rid: str, c: dict) -> str:
    lines = [f"Receipt {rid}", "",
             f"Transaction: {c['transaction_reference']}", f"Date: {c['date']} {c['time']}",
             f"Paid to: {c['payee']['name']}" + (f" ({c['payee']['location']})" if c['payee'].get("location") else "")]
    if c["product"]:
        lines.append(f"Item: {c['product']['name']}")
    lines += [f"Unit price: {c['unit_price']:.2f} DZD", f"Quantity: {c['quantity']}", f"Subtotal: {c['subtotal']:.2f} DZD",
              f"Fees and taxes: {c['fees'] + c['taxes']:.2f} DZD", f"Total: {c['total']:.2f} DZD",
              f"Status: {c['payment_status']}", f"Payment reference: {c['payment_reference'] or '-'}"]
    if c["simulated"]:
        lines += ["", "Demonstration mode: this payment was executed by the simulator. No money was moved."]
    return "\n".join(lines)


def _view(r, user_id: str) -> dict:
    c = json.loads(r["content"])
    return {"receipt_id": r["receipt_id"], "transaction_id": r["transaction_id"], "created_at": r["created_at"],
            "role": "buyer" if r["buyer_id"] == user_id else "payee", "content_sha256": r["content_sha256"], **c}


def get_for_customer(conn, user_id: str, receipt_id: str) -> dict:
    r = conn.execute("SELECT * FROM receipt WHERE receipt_id = ? AND (buyer_id = ? OR merchant_id = ?)",
                     (receipt_id, user_id, user_id)).fetchone()
    if r is None:
        raise not_found("Receipt")  # same answer for somebody else's receipt (no IDOR, no existence leak)
    return _view(r, user_id)


def by_transaction(conn, user_id: str, transaction_id: str) -> dict | None:
    r = conn.execute("SELECT * FROM receipt WHERE transaction_id = ? AND (buyer_id = ? OR merchant_id = ?)",
                     (transaction_id, user_id, user_id)).fetchone()
    return _view(r, user_id) if r else None


def list_for_customer(conn, user_id: str, limit: int = 50) -> list[dict]:
    rows = conn.execute("""SELECT * FROM receipt WHERE buyer_id = ? OR merchant_id = ? ORDER BY created_at DESC LIMIT ?""",
                        (user_id, user_id, max(1, min(limit, 200)))).fetchall()
    return [_view(r, user_id) for r in rows]
