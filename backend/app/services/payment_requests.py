"""Merchant payment requests (QR shown by the merchant, scanned by the customer) and account QR codes.

QR payloads (versioned, no secret, no account number, no amount the server would trust):
    MTG:1:MP:<request_id>     merchant payment request   (request_id = 'PR-' + 20 random base32 chars)
    MTG:1:ACC:<token>         a customer's account, to receive a transfer
The QR identifies a request; the amount, merchant and product always come from the database,
and the payment itself still needs the payer's explicit confirmation in the portal.

Two pricings (migration 014):
    fixed     the merchant typed the total (every request created before this round)
    per_unit  a checkout session for one product: `amount` is the unit price taken from the product,
              the buyer chooses the quantity, the server computes the total and the database checks
              total_amount = amount x quantity when the session is used. Each session is single-use and
              short-lived; a session opened by a buyer (from the marketplace or a product QR) is bound to
              that buyer (`buyer_id`), nobody else can pay it.
"""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta

from ..db import atomic
from ..errors import ApiError, bad_request, conflict, not_found
from ..security import iso, now_utc
from ..validation import Validator, cents_to_amount
from . import accounts
from . import qr_lifecycle as qrl
from . import transaction_status as status_svc
from . import users as users_svc

MAX_QUANTITY = 10000

_ALPHA = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # Crockford base32: no I, L, O, U
MP_RE = re.compile(r"^MTG:1:MP:(PR-[0-9A-Z]{20})$")
ACC_RE = re.compile(r"^MTG:1:ACC:([0-9A-Z]{24})$")
REF_RE = re.compile(r"^PR-[0-9A-Z]{20}$")
DEFAULT_MINUTES, MAX_MINUTES = 15, 24 * 60

STATUS_MESSAGES = {
    "expired": "This payment request has expired. Ask the merchant for a new QR code.",
    "cancelled": "The merchant cancelled this payment request.",
    "used": "This payment request has already been used. It cannot be paid twice.",
}


def _rand(n: int) -> str:
    return "".join(secrets.choice(_ALPHA) for _ in range(n))


def payload(request_id: str) -> str:
    return f"MTG:1:MP:{request_id}"


def parse(raw: str) -> tuple[str, str] | None:
    """('MERCHANT_PAYMENT', request_id) / ('ACCOUNT', token) / None. A typed reference 'PR-…' is accepted."""
    u = (raw or "").strip().upper()
    m = MP_RE.match(u)
    if m:
        return "MERCHANT_PAYMENT", m.group(1)
    if REF_RE.match(u):
        return "MERCHANT_PAYMENT", u
    m = ACC_RE.match(u)
    if m:
        return "ACCOUNT", m.group(1)
    return None


# ------------------------------------------------------------------ status

def _tx(conn, tid):
    return conn.execute('SELECT transaction_id, transaction_status, execution_status, status_reason FROM "transaction" '
                        "WHERE transaction_id = ?", (tid,)).fetchone() if tid else None


def public_status(conn, r) -> str:
    """One status, the same for the merchant and the customer:
    pending / paid / processing / under_review / declined / expired / cancelled."""
    if r["status"] != "used":
        return r["status"]
    tx = _tx(conn, r["transaction_id"])
    lc = status_svc.lifecycle(tx)
    if lc == "executed":
        return "paid"
    if lc in ("under_review", "pending"):
        return "under_review"
    if lc in ("rejected", "blocked", "failed", "reversed", "reversal_requested"):
        return "declined"
    return "processing"  # approved, waiting for the bank's execution confirmation


def expire_due(conn, tz: str) -> int:
    """Pending requests past their expiry become 'expired' (their QR too). Idempotent."""
    now = qrl.now_local(tz)
    rows = conn.execute("SELECT request_id, qr_code_id FROM payment_request WHERE status = 'pending' AND expires_at <= ?",
                        (now,)).fetchall()
    for r in rows:
        with atomic(conn):
            if conn.execute("UPDATE payment_request SET status = 'expired' WHERE request_id = ? AND status = 'pending'",
                            (r["request_id"],)).rowcount:
                qrl._set_status(conn, r["qr_code_id"], qrl.ACTIVE, qrl.EXPIRED, "expired", "Payment request expired",
                                None, "lifecycle", now)
    return len(rows)


def _serialize(conn, r, *, for_merchant: bool) -> dict:
    p = conn.execute("SELECT product_id, name FROM product_service WHERE product_id = ?", (r["product_id"],)).fetchone() \
        if r["product_id"] else None
    m = conn.execute("SELECT user_id, commercial_name, location FROM org_user WHERE user_id = ?", (r["merchant_id"],)).fetchone()
    out = {
        "reference": r["request_id"], "type": "MERCHANT_PAYMENT", "amount": cents_to_amount(r["amount"]), "currency": r["currency"],
        "description": r["description"], "product": dict(p) if p else None, "expires_at": r["expires_at"],
        "created_at": r["created_at"], "status": public_status(conn, r),
        "merchant": {"merchant_id": m["user_id"], "name": m["commercial_name"], "location": m["location"]} if m else None,
        "pricing": r["pricing"], "unit_price": cents_to_amount(r["amount"]) if r["pricing"] == "per_unit" else None,
        "quantity": r["quantity"], "total_amount": cents_to_amount(r["total_amount"]),
        "for_buyer": bool(r["buyer_id"]),
    }
    if for_merchant:
        out["payload"] = payload(r["request_id"])
        out["transaction_id"] = r["transaction_id"]
        out["used_at"] = r["used_at"]
        out["paid_by"] = None
        if r["paid_by"]:
            from .portal import _display  # masked name of the payer, never the account
            out["paid_by"] = _display(conn, r["paid_by"], merchant_ok=True)["name"]
    return out


def _own(conn, merchant_id: str, ref: str):
    r = conn.execute("SELECT * FROM payment_request WHERE request_id = ? AND merchant_id = ?", (ref, merchant_id)).fetchone()
    if r is None:
        raise not_found("Payment request")  # also for other merchants' requests (no existence leak)
    return r


def _require_merchant(conn, me: dict) -> None:
    if users_svc.type_of(conn, me["user_id"]) != "ORG":
        raise ApiError(403, "merchant_only", "Only business accounts (organizations) can create payment requests.")


# ------------------------------------------------------------------ merchant side

def _own_product(conn, me_id: str, product_id: str, cfg):
    """A seller may only put their own products in a payment request (verified marketplace)."""
    p = conn.execute("SELECT product_id, price, stock_quantity, expires_at, seller_id, is_available FROM product_service "
                     "WHERE product_id = ?", (product_id,)).fetchone()
    if p is None or (cfg.portal_verified_marketplace and p["seller_id"] != me_id):
        raise bad_request("Unknown product or service.", {"product_id": "Not one of your products."})
    state = qrl.product_state(p, qrl.now_local(cfg.timezone))
    if state != qrl.AVAILABLE or not p["is_available"]:
        raise bad_request("This product is not available.", {"product_id": "Out of stock, expired or marked unavailable."})
    return p


def create(conn, me: dict, data: dict, cfg) -> dict:
    accounts.require_seller(conn, me["user_id"])
    if not isinstance(data, dict):
        raise bad_request("Request body must be a JSON object.")
    if data.get("pricing") == "per_unit":  # checkout session for one product: the price is the product's, never typed
        v = Validator(data).identifier("product_id", required=True).text("description", max_len=140)
        minutes = data.get("expires_minutes", cfg.checkout_minutes)
        try:
            minutes = int(minutes)
        except (TypeError, ValueError):
            minutes = -1
        if not 1 <= minutes <= MAX_MINUTES:
            v.errors["expires_minutes"] = f"Between 1 and {MAX_MINUTES} minutes."
        o = v.check()
        p = _own_product(conn, me["user_id"], o["product_id"], cfg)
        if not p["price"]:
            raise bad_request("Set a unit price on this product first.", {"product_id": "No unit price."})
        return _insert(conn, me["user_id"], p["price"], p["product_id"], o.get("description"), minutes, cfg.timezone, None,
                       pricing="per_unit")
    v = Validator(data).money("amount", required=True).identifier("product_id").text("description", max_len=140)
    minutes = data.get("expires_minutes", DEFAULT_MINUTES)
    try:
        minutes = int(minutes)
    except (TypeError, ValueError):
        minutes = -1
    if not 1 <= minutes <= MAX_MINUTES:
        v.errors["expires_minutes"] = f"Between 1 and {MAX_MINUTES} minutes."
    o = v.check()
    if o["amount"] > cfg.portal_max_amount:
        raise bad_request("Amount too large.", {"amount": f"Up to {cfg.portal_max_amount / 100:,.0f} DZD.".replace(",", " ")})
    if o.get("product_id"):
        if cfg.portal_verified_marketplace:
            _own_product(conn, me["user_id"], o["product_id"], cfg)
        else:
            p = conn.execute("SELECT stock_quantity, expires_at FROM product_service WHERE product_id = ?", (o["product_id"],)).fetchone()
            if p is None:
                raise bad_request("Unknown product or service.", {"product_id": "Unknown."})
            state = qrl.product_state(p, qrl.now_local(cfg.timezone))
            if state != qrl.AVAILABLE:
                raise bad_request("This product is not available.", {"product_id": "Out of stock or expired."})
    return _insert(conn, me["user_id"], o["amount"], o.get("product_id"), o.get("description"), minutes, cfg.timezone, None)


def reserved_units(conn, product_id: str) -> int:
    """Units of a product already promised to paid sessions that are not executed yet (approved and
    waiting for the bank, or under review). Counted against stock so the last units cannot be sold twice."""
    r = conn.execute("""SELECT COALESCE(SUM(pq.quantity), 0) FROM payment_request pq JOIN "transaction" t ON t.transaction_id = pq.transaction_id
                        WHERE pq.product_id = ? AND pq.status = 'used' AND pq.pricing = 'per_unit'
                          AND t.transaction_status IN ('APPROVED', 'REVIEW')
                          AND (t.execution_status IS NULL OR t.execution_status = 'processing')""", (product_id,)).fetchone()
    return r[0] or 0


def open_for_buyer(conn, buyer: dict, product_id: str, cfg) -> dict:
    """A buyer starts checkout for a marketplace product (or after scanning the product's QR code):
    a fresh single-use per-unit session, bound to this buyer, with the seller as payee."""
    accounts.require_buyer(conn, buyer["user_id"])
    p = conn.execute("SELECT product_id, price, stock_quantity, expires_at, seller_id, is_available FROM product_service "
                     "WHERE product_id = ?", (product_id,)).fetchone()
    if p is None or not p["seller_id"] or not accounts.seller_active(conn, p["seller_id"]):
        raise not_found("Product or service")  # legacy and unapproved sellers' products are not for sale
    if p["seller_id"] == buyer["user_id"]:
        raise bad_request("You cannot buy your own product.", {"product_id": "Your own product."})
    if qrl.product_state(p, qrl.now_local(cfg.timezone)) != qrl.AVAILABLE or not p["is_available"]:
        raise ApiError(409, "product_unavailable", "This product is not available at the moment.", {"product_id": "Unavailable."})
    if not p["price"]:
        raise ApiError(409, "product_unavailable", "This product has no price yet.", {"product_id": "No price."})
    return _insert(conn, p["seller_id"], p["price"], p["product_id"], None, cfg.checkout_minutes, cfg.timezone, None,
                   pricing="per_unit", buyer_id=buyer["user_id"], for_merchant=False)


def _insert(conn, merchant_id, amount, product_id, description, minutes, tz, replaces, *, pricing="fixed", buyer_id=None,
            for_merchant=True) -> dict:
    ref = "PR-" + _rand(20)
    now_l = datetime.fromisoformat(qrl.now_local(tz))
    expires = (now_l + timedelta(minutes=minutes)).isoformat(timespec="seconds")
    with atomic(conn):
        conn.execute("INSERT INTO qr_code(qr_code_id, qr_status, qr_expiration, status_changed_at, status_reason) VALUES (?,?,?,?,?)",
                     (ref, qrl.ACTIVE, expires, iso(now_utc()), "Merchant payment request"))
        qrl._event(conn, ref, "generated", None, qrl.ACTIVE, f"Payment request of {merchant_id}", None, "lifecycle")
        conn.execute("""INSERT INTO payment_request(request_id, merchant_id, qr_code_id, product_id, amount, description, expires_at,
                        replaces_request_id, pricing, buyer_id) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                     (ref, merchant_id, ref, product_id, amount, description, expires, replaces, pricing, buyer_id))
    out = _serialize(conn, conn.execute("SELECT * FROM payment_request WHERE request_id = ?", (ref,)).fetchone(),
                     for_merchant=for_merchant)
    if not for_merchant:
        out["payload"] = payload(ref)
    return out


def list_mine(conn, me: dict, tz: str) -> dict:
    _require_merchant(conn, me)
    expire_due(conn, tz)
    rows = conn.execute("SELECT * FROM payment_request WHERE merchant_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 30",
                        (me["user_id"],)).fetchall()
    return {"items": [_serialize(conn, r, for_merchant=True) for r in rows]}


def get_mine(conn, me: dict, ref: str, tz: str) -> dict:
    _require_merchant(conn, me)
    expire_due(conn, tz)
    return _serialize(conn, _own(conn, me["user_id"], ref), for_merchant=True)


def cancel(conn, me: dict, ref: str, tz: str) -> dict:
    _require_merchant(conn, me)
    r = _own(conn, me["user_id"], ref)
    if r["status"] != "pending":
        raise conflict("Only a pending request can be cancelled.")
    with atomic(conn):
        if conn.execute("UPDATE payment_request SET status = 'cancelled' WHERE request_id = ? AND status = 'pending'", (ref,)).rowcount:
            qrl._set_status(conn, ref, qrl.ACTIVE, qrl.REVOKED, "revoked", "Cancelled by the merchant", None, "lifecycle",
                            qrl.now_local(tz))
    return get_mine(conn, me, ref, tz)


def regenerate(conn, me: dict, ref: str, cfg) -> dict:
    """A new request with the same amount / product / description; a pending original is cancelled first.
    A paid request cannot be regenerated (that would invite a second payment for the same sale)."""
    accounts.require_seller(conn, me["user_id"])
    expire_due(conn, cfg.timezone)
    r = _own(conn, me["user_id"], ref)
    if r["buyer_id"]:
        raise conflict("This checkout was opened by a buyer; it cannot be regenerated.")
    if r["status"] == "used" and public_status(conn, r) != "declined":
        raise conflict("This request was already paid or is being processed; create a new request instead.")
    if r["status"] == "pending":
        cancel(conn, me, ref, cfg.timezone)
    if r["pricing"] == "per_unit":  # the unit price follows the product's current price
        p = _own_product(conn, me["user_id"], r["product_id"], cfg)
        return _insert(conn, me["user_id"], p["price"], r["product_id"], r["description"], cfg.checkout_minutes, cfg.timezone, ref,
                       pricing="per_unit")
    return _insert(conn, me["user_id"], r["amount"], r["product_id"], r["description"], DEFAULT_MINUTES, cfg.timezone, ref)


# ------------------------------------------------------------------ payer side

def resolve(conn, ref: str, tz: str, payer_id: str | None = None) -> dict:
    """What the customer sees after scanning. Unknown -> 404; expired / cancelled / used -> 410."""
    expire_due(conn, tz)
    r = conn.execute("SELECT * FROM payment_request WHERE request_id = ?", (ref,)).fetchone()
    if r is None:
        raise ApiError(404, "request_not_found", "This payment request is not known to the bank.", {"qr": "Unknown request."})
    if r["status"] != "pending":
        raise ApiError(410, f"request_{r['status']}", STATUS_MESSAGES[r["status"]], {"qr": r["status"]})
    if r["buyer_id"] and r["buyer_id"] != payer_id:  # a buyer's own checkout: same answer as an unknown request
        raise ApiError(404, "request_not_found", "This payment request is not known to the bank.", {"qr": "Unknown request."})
    if payer_id and payer_id == r["merchant_id"]:
        raise bad_request("You cannot pay your own payment request.", {"qr": "This is your own request."})
    if users_svc.type_of(conn, r["merchant_id"]) != "ORG":
        raise bad_request("The merchant of this request cannot receive payments.", {"qr": "Unknown merchant."})
    return _serialize(conn, r, for_merchant=False)


def mark_used(conn, ref: str, tid: str, payer_id: str, tz: str, quantity: int = 1, total: int | None = None) -> None:
    """Inside the payment's database transaction: exactly once, or the whole payment is rolled back.
    The database re-checks that the total is the unit price times the quantity (trigger)."""
    if total is None:
        total = conn.execute("SELECT amount FROM payment_request WHERE request_id = ?", (ref,)).fetchone()[0] * quantity
    cur = conn.execute("UPDATE payment_request SET status = 'used', transaction_id = ?, paid_by = ?, used_at = ?, quantity = ?, "
                       "total_amount = ? WHERE request_id = ? AND status = 'pending' AND (buyer_id IS NULL OR buyer_id = ?)",
                       (tid, payer_id, iso(now_utc()), quantity, total, ref, payer_id))
    if cur.rowcount != 1:
        raise conflict("This payment request has already been used.")
    qrl._set_status(conn, ref, qrl.ACTIVE, qrl.EXHAUSTED, "exhausted", "Paid (single-use payment request)", None,
                    "execution", qrl.now_local(tz))


def status_for_payer(conn, user_id: str, ref: str) -> dict:
    r = conn.execute("SELECT * FROM payment_request WHERE request_id = ? AND paid_by = ?", (ref, user_id)).fetchone()
    if r is None:
        raise not_found("Payment request")
    return _serialize(conn, r, for_merchant=False)


# ------------------------------------------------------------------ account QR (receive a transfer)

def account_token(conn, user_id: str, rotate: bool = False) -> str:
    with atomic(conn):
        r = conn.execute("SELECT token FROM account_qr WHERE user_id = ? AND revoked_at IS NULL", (user_id,)).fetchone()
        if r and not rotate:
            return r["token"]
        if r:
            conn.execute("UPDATE account_qr SET revoked_at = ? WHERE token = ?", (iso(now_utc()), r["token"]))
        token = _rand(24)
        conn.execute("INSERT INTO account_qr(token, user_id) VALUES (?,?)", (token, user_id))
        return token


def account_payload(token: str) -> str:
    return f"MTG:1:ACC:{token}"


def resolve_account(conn, token: str, me: str) -> str:
    r = conn.execute("SELECT user_id FROM account_qr WHERE token = ? AND revoked_at IS NULL", (token,)).fetchone()
    if r is None:
        raise ApiError(404, "recipient_not_found", "This account QR code is not valid (it may have been renewed).",
                       {"qr": "Unknown or renewed code."})
    if r["user_id"] == me:
        raise bad_request("This is your own account QR code.", {"qr": "You cannot send money to yourself."})
    return r["user_id"]
