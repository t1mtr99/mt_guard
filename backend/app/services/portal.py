"""Customer portal: catalog, payment initiation through the AML engine, own history.

Every payment the portal initiates:
1. is validated on the server (the sender is always the signed-in customer);
2. is written as a normal TRANSACTION row (no separate table) and linked in portal_payment;
3. is assessed by the detection engine in the same database transaction, which sets
   APPROVED / REVIEW / BLOCKED before anything is reported to the customer;
4. APPROVED is not EXECUTED. In simulation mode the DEMONSTRATION simulator passes the
   payment through the real processing gate and marks it executed by the simulator (no money
   is moved, no bank is contacted). In real banking mode it waits for the bank to execute it.

Customers never see risk scores, fired rules or analysts' notes.
"""
from __future__ import annotations

import hashlib
import json
import re
from .. import timeutil

from flask import current_app

from ..db import atomic
from ..domain.types import TransactionType, UserType
from ..errors import ApiError, bad_request, conflict, not_found
from ..security import iso, now_utc
from ..validation import Validator, cents_to_amount, page_params, parse_money
from . import transaction_status as status_svc
from . import devices as devices_svc
from . import qr_lifecycle as qrl
from . import users as users_svc
from . import payment_requests as pr
from . import transactions as tx_svc
from . import accounts
from . import geo as geo_svc
from . import payment_auth, payment_risk

METHODS = ("account_transfer", "qr_code")
PURPOSES = ("purchase", "transfer")
QR_PAYLOAD = re.compile(r"^AMLG-QR:([A-Za-z0-9][A-Za-z0-9_.:\-]{0,63}):([A-Za-z0-9][A-Za-z0-9_.:\-]{0,63})$")

CUSTOMER_MESSAGES = {
    "APPROVED": {"title": "Payment approved",
                 "text": "Your payment passed our security checks. This is a demonstration: no money has been moved."},
    "REVIEW": {"title": "Payment on hold for a security check",
               "text": "For your protection, our team will check this payment before it can go through. "
                       "You will see the decision in your history. You do not need to do anything."},
    "BLOCKED": {"title": "Payment declined",
                "text": "This payment was declined for security reasons and was not processed. "
                        "If you think this is a mistake, contact your bank with the payment reference."},
    "REJECTED": {"title": "Payment not accepted",
                 "text": "After review, this payment was not accepted and was not processed. "
                         "Contact your bank with the payment reference for details."},
    "executed": {"title": "Payment completed",
                 "text": "The payment was executed. In this demonstration the execution is simulated: no money has been moved."},
    "processing": {"title": "Payment being processed", "text": "The payment was approved and is being processed by the bank."},
    "failed": {"title": "Payment failed", "text": "The payment was approved but its execution failed. No money was taken."},
    "reversal_requested": {"title": "Reversal in progress", "text": "This payment is being reversed."},
    "reversed": {"title": "Payment reversed", "text": "This payment was reversed. The original record is kept in your history."},
    "approved": {"title": "Payment approved", "text": "Your payment passed our security checks and waits for execution by the bank."},
}
SIMULATION = {"APPROVED": "authorized", "REVIEW": "held", "BLOCKED": "refused", "REJECTED": "refused"}

ALGERIA_WILAYAS = [
    "Adrar", "Chlef", "Laghouat", "Oum El Bouaghi", "Batna", "Béjaïa", "Biskra", "Béchar", "Blida", "Bouira",
    "Tamanrasset", "Tébessa", "Tlemcen", "Tiaret", "Tizi Ouzou", "Alger", "Djelfa", "Jijel", "Sétif", "Saïda",
    "Skikda", "Sidi Bel Abbès", "Annaba", "Guelma", "Constantine", "Médéa", "Mostaganem", "M'Sila", "Mascara", "Ouargla",
    "Oran", "El Bayadh", "Illizi", "Bordj Bou Arréridj", "Boumerdès", "El Tarf", "Tindouf", "Tissemsilt", "El Oued", "Khenchela",
    "Souk Ahras", "Tipaza", "Mila", "Aïn Defla", "Naâma", "Aïn Témouchent", "Ghardaïa", "Relizane", "Timimoun", "Bordj Badji Mokhtar",
    "Ouled Djellal", "Béni Abbès", "In Salah", "In Guezzam", "Touggourt", "Djanet", "El M'Ghair", "El Meniaa",
]


def _mask_name(name: str | None) -> str:
    """'Amina Benali' -> 'Amina B.' : enough to confirm a recipient, not to identify a stranger."""
    if not name:
        return "—"
    parts = name.split()
    return parts[0] if len(parts) == 1 else f"{parts[0]} {parts[-1][0]}."


def _display(conn, user_id: str, *, merchant_ok: bool = True) -> dict:
    r = conn.execute(
        """SELECT CASE WHEN p.user_id IS NOT NULL THEN 'P' WHEN o.user_id IS NOT NULL THEN 'ORG' END AS user_type,
                  p.first_name, p.last_name, o.commercial_name, o.location FROM "user" u
           LEFT JOIN p_user p ON p.user_id = u.user_id LEFT JOIN org_user o ON o.user_id = u.user_id WHERE u.user_id = ?""",
        (user_id,)).fetchone()
    if r is None:
        return {"name": "—", "user_type": None}
    if r["user_type"] == "ORG" and merchant_ok:
        return {"name": r["commercial_name"], "user_type": "ORG", "location": r["location"]}
    if r["user_type"] is None:
        return {"name": "—", "user_type": None}
    return {"name": _mask_name(f"{r['first_name']} {r['last_name']}"), "user_type": "P"}


# ------------------------------------------------------------------ catalog & merchants

CATALOG_COLS = ("p.product_id, p.name, p.type, p.category, p.price, p.payment_purpose, p.is_recurring, p.stock_quantity, p.expires_at, "
                "p.description, p.is_available, p.seller_id, o.commercial_name AS seller_name, o.location AS seller_location, "
                "(SELECT MIN(i.image_id) FROM product_image i WHERE i.product_id = p.product_id AND i.removed_at IS NULL) AS image_id")


def _market_where() -> list[str]:
    """Verified marketplace: only products of approved, active sellers; legacy products (no seller) never."""
    if not current_app.config["AMLG"].portal_verified_marketplace:
        return []
    return ["p.seller_id IS NOT NULL", "p.is_available = 1", "p.removed_at IS NULL", accounts.SELLER_ACTIVE_SQL.format(col="p.seller_id")]


def catalog(conn, args) -> dict:
    page, size = page_params(args, default_size=24, max_size=60)
    where, params = _market_where(), []
    if args.get("q"):
        where.append("(p.name LIKE ? OR p.category LIKE ? OR p.payment_purpose LIKE ? OR p.description LIKE ? OR o.commercial_name LIKE ?)")
        params += [f"%{args['q'].strip()}%"] * 5
    if args.get("category"):
        where.append("p.category = ?")
        params.append(args["category"])
    if args.get("type") in ("product", "service"):
        where.append("lower(p.type) = ?")
        params.append(args["type"])
    if args.get("seller"):
        where.append("p.seller_id = ?")
        params.append(args["seller"])
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    base = "FROM product_service p LEFT JOIN org_user o ON o.user_id = p.seller_id"
    total = conn.execute(f"SELECT COUNT(*) {base} {clause}", params).fetchone()[0]  # noqa: S608 - fixed fragments
    rows = conn.execute(f"""SELECT {CATALOG_COLS} {base} {clause} ORDER BY p.category, p.name LIMIT ? OFFSET ?""",  # noqa: S608
                        params + [size, (page - 1) * size]).fetchall()
    mw = _market_where()
    cats = [r[0] for r in conn.execute(f"SELECT DISTINCT p.category {base} WHERE p.category IS NOT NULL"  # noqa: S608
                                       f"{' AND ' + ' AND '.join(mw) if mw else ''} ORDER BY 1")]
    return {"items": [_product(r) for r in rows], "total": total, "page": page, "page_size": size, "categories": cats}


def _product(r) -> dict:
    d = dict(r)
    if "seller_id" in d:
        d["seller"] = ({"merchant_id": d["seller_id"], "name": d.pop("seller_name", None), "location": d.pop("seller_location", None)}
                       if d["seller_id"] else None)
        d["is_available"] = bool(d.get("is_available", 1))
    d["price"] = cents_to_amount(d["price"])
    d["max_price"] = d["price"]  # official PRODUCT.max_price: a ceiling, never used as the payment amount
    d["is_recurring"] = bool(d["is_recurring"])
    # customers see availability, never the stock count
    state = qrl.product_state(d, qrl.now_local(current_app.config["AMLG"].timezone))
    d.pop("stock_quantity", None)
    d["available"] = state == "available" and d.get("is_available", True) is not False
    d["availability"] = state if d["available"] or state != "available" else "unavailable"
    return d


def product(conn, pid: str) -> dict:
    mw = _market_where()
    r = conn.execute(f"""SELECT {CATALOG_COLS} FROM product_service p LEFT JOIN org_user o ON o.user_id = p.seller_id
                         WHERE p.product_id = ?{' AND ' + ' AND '.join(mw) if mw else ''}""", (pid,)).fetchone()  # noqa: S608
    if r is None:
        raise not_found("Product or service")  # legacy products and unapproved sellers: not for sale
    d = _product(r)
    d["images"] = [x[0] for x in conn.execute("SELECT image_id FROM product_image WHERE product_id = ? AND removed_at IS NULL "
                                              "ORDER BY image_id", (pid,))]
    return d


def merchants(conn, args) -> list[dict]:
    """Organizations customers can pay (public business information only)."""
    q = (args.get("q") or "").strip()
    only_active = (" AND " + accounts.SELLER_ACTIVE_SQL.format(col="o.user_id")) if current_app.config["AMLG"].portal_verified_marketplace else ""
    rows = conn.execute(
        f"""SELECT o.user_id, o.commercial_name, o.location FROM org_user o
           WHERE (? = '' OR o.commercial_name LIKE ?){only_active} ORDER BY o.commercial_name LIMIT 100""",  # noqa: S608
        (q, f"%{q}%")).fetchall()
    return [{"merchant_id": r["user_id"], "name": r["commercial_name"], "location": r["location"]} for r in rows]


def lookup_recipient(conn, me: str, account: str) -> dict:
    o = Validator({"a": account}).text("a", required=True, min_len=4, max_len=34).check()
    row = conn.execute('SELECT user_id FROM "user" WHERE bank_account_number = ?', (o["a"],)).fetchone()
    if row is None or row["user_id"] == me:
        raise ApiError(404, "recipient_not_found", "No other customer holds this account number.")
    return _display(conn, row["user_id"])


def resolve_qr(conn, raw: str, me: dict | None = None) -> dict:
    """Accepts a merchant payment request 'MTG:1:MP:<ref>' (or the typed reference PR-…), an
    account code 'MTG:1:ACC:<token>', a product's live code 'AMLG-L:...' (or its printed code 'AMLG-P:<token>.<signature>'
    when printed codes are allowed), a payment code
    'AMLG-QR:<qr_code_id>:<merchant_id>' or a bare QR reference. Inactive, expired, exhausted,
    revoked, replaced, used and cancelled codes are refused; an old code never resolves to its replacement."""
    raw = (raw or "").strip()
    tz = current_app.config["AMLG"].timezone
    parsed = pr.parse(raw)
    if parsed and parsed[0] == "MERCHANT_PAYMENT":
        req = pr.resolve(conn, parsed[1], tz, me["user_id"] if me else None)
        return {"type": "MERCHANT_PAYMENT", "qr_code_id": req["reference"], "merchant": req["merchant"],
                "product": product(conn, req["product"]["product_id"]) if req["product"] else None,
                "valid_until": req["expires_at"], "request": req}
    if parsed and parsed[0] == "ACCOUNT":
        uid = pr.resolve_account(conn, parsed[1], me["user_id"] if me else "")
        return {"type": "ACCOUNT", "qr_code_id": None, "merchant": None, "product": None, "valid_until": None,
                "recipient": _display(conn, uid, merchant_ok=True)}
    printed = current_app.config["AMLG"].printed_product_qr
    if raw.startswith((qrl.PREFIX, qrl.LIVE_PREFIX)):
        hit = qrl.scan(conn, tz, raw, printed=printed)
        return {"type": "PRODUCT", "qr_code_id": hit["qr_code_id"], "merchant": _seller_of(conn, hit["product_id"]),
                "product": product(conn, hit["product_id"]), "valid_until": hit["qr_expiration"],
                "checkout_required": current_app.config["AMLG"].portal_verified_marketplace}
    m = QR_PAYLOAD.match(raw)
    qr_id, merchant_id = (m.group(1), m.group(2)) if m else (raw, None)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:\-]{0,63}", qr_id or ""):
        raise bad_request("This is not a valid payment QR code.", {"qr": "Unrecognised QR code."})
    q = conn.execute("SELECT qr_code_id, qr_status, qr_expiration, product_id FROM qr_code WHERE qr_code_id = ?", (qr_id,)).fetchone()
    if q is None:
        raise ApiError(404, "qr_not_found", "This QR code is not known to the bank.")
    if q["product_id"]:  # typed reference of a product code: same lifecycle checks as a scan
        if not printed:  # the reference never changes, so it follows the rule of the printed code
            raise qrl.printed_refused()
        qrl.reconcile(conn, tz, product_id=q["product_id"], source="scan")
        q = conn.execute("SELECT qr_code_id, qr_status, qr_expiration, product_id FROM qr_code WHERE qr_code_id = ?", (qr_id,)).fetchone()
        if q["qr_status"] != qrl.ACTIVE:
            raise ApiError(410, f"qr_{q['qr_status']}", qrl.SCAN_MESSAGES.get(q["qr_status"], "This QR code is not active."),
                           {"qr": q["qr_status"]})
    else:
        qrl.legacy_status_check(conn, tz, q["qr_code_id"])
    out = {"qr_code_id": q["qr_code_id"], "merchant": None,
           "product": product(conn, q["product_id"]) if q["product_id"] else None, "valid_until": q["qr_expiration"]}
    if q["product_id"]:
        out["type"] = "PRODUCT"
        out["merchant"] = _seller_of(conn, q["product_id"])
        out["checkout_required"] = current_app.config["AMLG"].portal_verified_marketplace
    if merchant_id:
        r = conn.execute("SELECT o.user_id, o.commercial_name, o.location FROM org_user o WHERE o.user_id = ?", (merchant_id,)).fetchone()
        if r is None:
            raise bad_request("The merchant in this QR code is unknown.", {"qr": "Unknown merchant."})
        accounts.require_payee_can_sell(conn, r["user_id"])
        out["merchant"] = {"merchant_id": r["user_id"], "name": r["commercial_name"], "location": r["location"]}
    return out


def _seller_of(conn, pid: str) -> dict | None:
    r = conn.execute("""SELECT o.user_id, o.commercial_name, o.location FROM product_service p JOIN org_user o ON o.user_id = p.seller_id
                        WHERE p.product_id = ?""", (pid,)).fetchone()
    return {"merchant_id": r["user_id"], "name": r["commercial_name"], "location": r["location"]} if r else None


# ------------------------------------------------------------------ payment initiation

def _validate(conn, me: dict, data: dict) -> dict:
    v = (Validator(data).choice("purpose", PURPOSES, required=True).choice("payment_method", METHODS, required=True)
         .money("amount").identifier("product_id").identifier("merchant_id")
         .text("recipient_account", min_len=4, max_len=34).text("qr", max_len=200)
         # The position comes from the device (geo). Without a report, the older declared wilaya is still required.
         .choice("location", ALGERIA_WILAYAS, required=not (isinstance(data, dict) and data.get("geo"))))
    raw_q = data.get("quantity", 1) if isinstance(data, dict) else 1
    if isinstance(raw_q, bool) or not str(raw_q).strip().isdigit() or not 1 <= int(str(raw_q).strip()) <= pr.MAX_QUANTITY:
        v.errors["quantity"] = f"A whole number between 1 and {pr.MAX_QUANTITY}."
    o = v.check()
    o["quantity"] = int(str(raw_q).strip())
    o["geo"] = geo_svc.parse(data.get("geo"))
    if o["geo"]:  # the place is named from the reported position, never from a typed or supplied name
        o["location"] = geo_svc.nearest_wilaya(o["geo"]["latitude"], o["geo"]["longitude"]) if o["geo"]["status"] == "ok" else None
    cfg = current_app.config["AMLG"]
    accounts.require_buyer(conn, me["user_id"])  # verified marketplace: only an approved customer pays
    errors = {}
    session_pricing = None
    receiver = None
    qr_code_id = None
    o["request_id"] = None
    parsed = pr.parse(o.get("qr") or "") if o["payment_method"] == "qr_code" else None
    if parsed and parsed[0] == "MERCHANT_PAYMENT":
        if o["purpose"] != "purchase":
            errors["qr"] = "This is a merchant's payment QR code: choose Pay a merchant."
        else:
            req = pr.resolve(conn, parsed[1], cfg.timezone, me["user_id"])
            row = conn.execute("SELECT amount, product_id, merchant_id, pricing FROM payment_request WHERE request_id = ?",
                               (parsed[1],)).fetchone()
            session_pricing = row["pricing"]
            if row["pricing"] == "per_unit":  # unit price from the database x quantity chosen by the buyer
                total = row["amount"] * o["quantity"]
                o["unit_price"] = row["amount"]
            else:
                if o["quantity"] != 1:
                    errors["quantity"] = "The merchant set the total of this payment."
                total = row["amount"]
            if o["amount"] is not None and o["amount"] != total:  # never trust an amount sent by the browser
                who = "merchant" if row["pricing"] == "fixed" else "server (unit price x quantity)"
                errors["amount"] = f"The amount is set by the {who}: {cents_to_amount(total):,.2f} DZD.".replace(",", " ")
            o["amount"], o["product_id"] = total, row["product_id"]
            receiver, qr_code_id, o["request_id"] = row["merchant_id"], req["reference"], req["reference"]
    elif parsed and parsed[0] == "ACCOUNT":
        if o["purpose"] != "transfer":
            errors["qr"] = "This QR code identifies a person's account: choose Send money."
        else:
            receiver = pr.resolve_account(conn, parsed[1], me["user_id"])
    elif o["payment_method"] == "qr_code":
        if not o.get("qr"):
            errors["qr"] = "Scan or enter the QR code."
        else:
            qr = resolve_qr(conn, o["qr"])
            if cfg.portal_verified_marketplace and qr.get("type") == "PRODUCT":
                # a product's printed code is an entry point: the payment itself needs a fresh checkout session
                raise ApiError(409, "checkout_session_required", "Open the checkout for this product to choose the quantity.",
                               {"product_id": qr["product"]["product_id"]})
            qr_code_id = qr["qr_code_id"]
            if qr["merchant"]:
                receiver = qr["merchant"]["merchant_id"]
            if qr.get("product"):  # a product code identifies what is bought
                o["product_id"] = qr["product"]["product_id"]
    if session_pricing is None and o["quantity"] != 1:
        errors["quantity"] = "A quantity can only be chosen in a product checkout."
    if cfg.portal_verified_marketplace and session_pricing is None and o.get("product_id"):
        errors["product_id"] = "Products are bought through their checkout (scan or open the product)."
    if o["amount"] is None:
        errors["amount"] = "Required."
    elif o["amount"] > cfg.portal_max_amount:
        errors["amount"] = f"The portal accepts payments up to {cfg.portal_max_amount / 100:,.0f} DZD.".replace(",", " ")
    if o["purpose"] == "purchase":
        receiver = receiver or o.get("merchant_id")
        if not receiver:
            errors["merchant_id"] = "Choose the shop or provider you are paying."
        elif not conn.execute("SELECT 1 FROM org_user WHERE user_id = ?", (receiver,)).fetchone():
            errors["merchant_id"] = "Unknown merchant."
        if o.get("product_id"):
            p = conn.execute("SELECT stock_quantity, expires_at, price, is_available, removed_at, seller_id FROM product_service "
                             "WHERE product_id = ?", (o["product_id"],)).fetchone()
            if p is None or p["removed_at"]:
                errors["product_id"] = "Unknown product or service."
            elif session_pricing == "per_unit" and not p["is_available"]:
                errors["product_id"] = "The seller no longer offers this product."
            elif session_pricing == "per_unit" and p["price"] != o["unit_price"]:
                raise ApiError(409, "price_changed", "The price of this product changed. Open it again to see the current price.",
                               {"product_id": "Price changed."})
            else:
                state = qrl.product_state(p, qrl.now_local(cfg.timezone))
                if state == qrl.EXHAUSTED:
                    errors["product_id"] = "This product is out of stock."
                elif state == qrl.EXPIRED:
                    errors["product_id"] = "This product is no longer available (expired)."
                elif p["stock_quantity"] is not None and o["quantity"] > p["stock_quantity"] - pr.reserved_units(conn, o["product_id"]):
                    left = max(0, p["stock_quantity"] - pr.reserved_units(conn, o["product_id"]))
                    errors["quantity"] = f"Only {left} available."
    else:
        if receiver:  # from an account QR code
            pass
        elif not o.get("recipient_account"):
            errors["recipient_account"] = "Enter the recipient's account number."
        else:
            r = conn.execute('SELECT user_id FROM "user" WHERE bank_account_number = ?', (o["recipient_account"],)).fetchone()
            if r is None or r["user_id"] == me["user_id"]:
                errors["recipient_account"] = "No other customer holds this account number."
            else:
                receiver = r["user_id"]
        o["product_id"] = None
    if receiver == me["user_id"]:
        errors["merchant_id"] = "You cannot pay yourself."
    if errors:
        raise bad_request("Some details need your attention.", errors)
    if o["purpose"] == "purchase":
        accounts.require_payee_can_sell(conn, receiver)  # only approved, active sellers are paid for purchases
    my_type, receiver_type = users_svc.type_of(conn, me["user_id"]), users_svc.type_of(conn, receiver)
    if my_type is None:
        raise bad_request("Your profile details are not complete yet. Please contact your bank.")
    if receiver_type is None:
        raise bad_request("This recipient cannot receive payments yet.", {"recipient_account": "The recipient's details are incomplete."})
    ttype = TransactionType.derive(UserType(my_type), UserType(receiver_type))
    if ttype is None:
        raise bad_request("Business accounts cannot send payments to individuals from the portal.",
                          {"recipient_account": "Payments from a business to a person are not supported."})
    o.update(receiver=receiver, qr_code_id=qr_code_id, transaction_type=ttype.value)
    return o


def preview(conn, me: dict, data: dict) -> dict:
    o = _validate(conn, me, data)
    prod = product(conn, o["product_id"]) if o.get("product_id") else None
    unit = o.get("unit_price") or o["amount"]
    return {"amount": cents_to_amount(o["amount"]), "payment_method": o["payment_method"], "purpose": o["purpose"],
            "quantity": o["quantity"], "unit_price": cents_to_amount(unit), "subtotal": cents_to_amount(unit * o["quantity"]),
            "fees": 0.0, "taxes": 0.0, "currency": "DZD",
            "auth_required": current_app.config["AMLG"].portal_auth_every_payment,
            "recipient": _display(conn, o["receiver"]), "product": prod, "qr_code_id": o["qr_code_id"],
            "transaction_type": o["transaction_type"], "location": o["location"],
            "request": ({"reference": o["request_id"], "type": "MERCHANT_PAYMENT", "currency": "DZD"} if o.get("request_id") else None),
            "notice": "Demonstration: confirming runs the bank's security checks; no money will be moved."}


def check_limits(conn, user_id: str, amount: int, cfg) -> None:
    """Daily customer limits (amount and count), independent of the risk score."""
    today = timeutil.now(cfg.timezone).date().isoformat()
    r = conn.execute("""SELECT COUNT(*) n, COALESCE(SUM(transaction_amount), 0) v FROM "transaction"
                        WHERE sender_id = ? AND transaction_date = ? AND transaction_status NOT IN ('BLOCKED', 'REJECTED')""",
                     (user_id, today)).fetchone()
    if r["n"] >= cfg.portal_daily_count:
        raise ApiError(429, "daily_count_limit", "You reached today's number of payments. Try again tomorrow or contact your bank.")
    if r["v"] + amount > cfg.portal_daily_amount:
        left = max(0, cfg.portal_daily_amount - r["v"])
        raise bad_request("This payment exceeds your daily limit.",
                          {"amount": f"Remaining today: {cents_to_amount(left):,.2f} DZD."})


def _context(conn, me: dict, o: dict, device_id: str | None, ip: str | None, cfg) -> tuple[dict | None, dict, str | None]:
    """Location signals and step-up decision for validated details: the same computation for the confirmation and the payment."""
    if device_id is not None and not re.fullmatch(r"[A-Za-z0-9\-]{8,64}", device_id):
        device_id = None
    device_ref = f"web-{device_id}" if device_id else None
    signal = geo_svc.evaluate(conn, me["user_id"], o["receiver"] if o["purpose"] == "purchase" else None, o["geo"],
                              declared=cfg.portal_separation)
    return signal, payment_risk.assess(conn, me["user_id"], o, signal, device_ref, ip, cfg), device_ref


def challenge(conn, me: dict, data: dict, *, device_id: str | None, ip: str) -> dict:
    """Server-computed summary and the single-use confirmation of exactly this payment."""
    summary = preview(conn, me, data)
    o = _validate(conn, me, data)
    cfg = current_app.config["AMLG"]
    check_limits(conn, me["user_id"], o["amount"], cfg)
    _, risk, _ = _context(conn, me, o, device_id, ip, cfg)
    return {"summary": summary, **payment_auth.payment_challenge(conn, me["user_id"], o, risk)}


def request_fingerprint(data) -> str:
    """Hash of what the client asked to pay, taken from the request itself (not from the validated payment: a retry
    of an already-paid request would no longer validate). Location reports and the confirmation are left out: a
    retry may legitimately carry a fresh position or a fresh confirmation, but never another amount or payee."""
    d = data if isinstance(data, dict) else {}

    def text(k):
        v = d.get(k)
        return "" if v is None or isinstance(v, (dict, list)) else str(v).strip()
    amount = text("amount")
    canon = {"purpose": text("purpose"), "method": text("payment_method"),
             "amount": parse_money(amount) if amount else None, "product": text("product_id"), "merchant": text("merchant_id"),
             "recipient": text("recipient_account"), "qr": text("qr").upper(), "quantity": text("quantity") or "1"}
    return hashlib.sha256(json.dumps(canon, sort_keys=True).encode()).hexdigest()


def _replay(conn, user_id: str, key: str, fingerprint: str) -> dict | None:
    """The stored result of a payment already made with this key; a key reused for other details is refused."""
    row = conn.execute("SELECT transaction_id, request_hash FROM portal_payment WHERE user_id = ? AND idempotency_key = ?",
                       (user_id, key)).fetchone()
    if row is None:
        return None
    if row["request_hash"] and row["request_hash"] != fingerprint:
        raise ApiError(422, "idempotency_conflict", "This Idempotency-Key was used with a different request.")
    out = result(conn, user_id, row["transaction_id"])
    out["idempotent_replay"] = True
    return out


def initiate(conn, me: dict, data: dict, *, idempotency_key: str, device_id: str | None, ip: str,
             stepup_ok: bool = True) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9\-]{8,64}", idempotency_key or ""):
        raise bad_request("Missing or invalid Idempotency-Key header.")
    fingerprint = request_fingerprint(data)
    replay = _replay(conn, me["user_id"], idempotency_key, fingerprint)
    if replay is not None:  # double click / retry: return the first result, never pay twice
        return replay
    o = _validate(conn, me, data)
    cfg = current_app.config["AMLG"]
    auth_method = None
    signal, risk, device_ref = _context(conn, me, o, device_id, ip, cfg)
    if cfg.portal_auth_every_payment:
        # confirmation of a challenge bound to exactly these details; consumed before anything is written
        try:
            auth_method = payment_auth.confirm_payment(conn, me["user_id"], data.get("auth"), o, risk)
        except ApiError as e:
            if e.code != "challenge_used":
                raise
            # The same confirmation arrived twice at once (a double tap): the first request owns the payment. Wait for
            # its write lock to be released and, when it completed under this key, answer with its result.
            with atomic(conn):
                replay = _replay(conn, me["user_id"], idempotency_key, fingerprint)
            if replay is None:
                raise
            return replay
    elif o["amount"] >= cfg.portal_stepup_amount and not stepup_ok:
        raise ApiError(403, "step_up_required", "Confirm this payment with a code from your authenticator app.",
                       {"threshold": f"{cents_to_amount(cfg.portal_stepup_amount):,.2f} DZD",
                        "method": "totp" if me.get("totp_enabled", True) else "password"})
    check_limits(conn, me["user_id"], o["amount"], cfg)
    if signal is not None:
        signal |= {"step_up_required": risk["required"] and cfg.portal_auth_every_payment, "step_up_method": auth_method,
                   "step_up_reasons": risk["reasons"]}
    local = timeutil.now(cfg.timezone)
    payload = {
        "transaction_date": local.date().isoformat(), "transaction_time": local.strftime("%H:%M:%S"),
        "transaction_amount": f"{o['amount'] / 100:.2f}", "sender_id": me["user_id"], "receiver_id": o["receiver"],
        "transaction_type": o["transaction_type"], "product_id": o.get("product_id"), "qr_code_id": o["qr_code_id"],
        "ip": ip if ip and ip != "unknown" else None,
        "transaction_location": o["location"],
    }
    with atomic(conn):
        # The same key may have been completed by a parallel request while this one was confirming: the first
        # result wins (read under the write lock, so the check and the insert below cannot interleave).
        replay = _replay(conn, me["user_id"], idempotency_key, fingerprint)
        if replay is not None:
            return replay
        # Validate again inside the write lock (BEGIN IMMEDIATE): two customers paying for the
        # last unit at the same moment both passed the first check; only one may go through.
        o2 = _validate(conn, me, data)
        if (o2["receiver"], o2["amount"], o2["qr_code_id"], o2.get("product_id"), o2["quantity"]) != \
                (o["receiver"], o["amount"], o["qr_code_id"], o.get("product_id"), o["quantity"]):
            raise conflict("The payment details changed while you were paying. Please review and try again.")
        # The browser is registered as a DEVICE at its first payment (IP of the request, payment
        # location); later payments from the same browser reuse that device.
        payload["device_id"] = devices_svc.resolve_channel_device(conn, device_ref, payload["ip"], o["location"])
        check_limits(conn, me["user_id"], o["amount"], cfg)  # two simultaneous payments cannot both use the rest of the limit
        tid, _ = tx_svc.create_transaction(conn, payload, score=True, origin="portal", device_ref=device_ref,
                                           signal=signal)  # AML detection runs here, with the location signals
        if o2.get("request_id"):  # single use: a second payment of the same request rolls everything back
            pr.mark_used(conn, o2["request_id"], tid, me["user_id"], cfg.timezone, o2["quantity"], o2["amount"])
        status = conn.execute('SELECT transaction_status FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone()[0]
        simulated = SIMULATION[status]
        if status == "APPROVED" and not cfg.real_mode:
            # Demo simulator: goes through the real processing gate (integrity check, once only),
            # then reports a simulated execution. No money moves.
            status_svc.authorize_processing(conn, tid, source="simulator")
            status_svc.record_execution(conn, tid, "executed", "simulator", "SIM-" + tid)
        conn.execute("""INSERT INTO portal_payment(user_id, idempotency_key, transaction_id, payment_method, simulated_result, created_at,
                        request_hash) VALUES (?,?,?,?,?,?,?)""",
                     (me["user_id"], idempotency_key, tid, o["payment_method"], simulated, iso(now_utc()), fingerprint))
    out = result(conn, me["user_id"], tid)
    out["confirmed_with"] = auth_method
    return out


# ------------------------------------------------------------------ the customer's own history

def _own(conn, user_id: str, tid: str):
    r = conn.execute(
        """SELECT t.*, pp.payment_method, pp.simulated_result, ps.name AS product_name, ps.category AS product_category
           FROM "transaction" t LEFT JOIN portal_payment pp ON pp.transaction_id = t.transaction_id
           LEFT JOIN product_service ps ON ps.product_id = t.product_id
           WHERE t.transaction_id = ? AND (t.sender_id = ? OR t.receiver_id = ?)""", (tid, user_id, user_id)).fetchone()
    if r is None:
        raise not_found("Payment")  # 404 also for other customers' payments (no IDOR, no existence leak)
    return r


def _customer_view(conn, user_id: str, r) -> dict:
    outgoing = r["sender_id"] == user_id
    other = r["receiver_id"] if outgoing else r["sender_id"]
    st = r["transaction_status"]
    if not outgoing and st != "APPROVED":
        st_view = None  # a payee does not learn about payments held or declined on the payer's side
    else:
        st_view = st
    ex = r["execution_status"]
    msg_key = ex if (st_view == "APPROVED" and ex) else ("approved" if st_view == "APPROVED" else st_view)
    out = {
        "reference": r["transaction_id"], "direction": "sent" if outgoing else "received",
        "date": r["transaction_date"], "time": r["transaction_time"], "amount": cents_to_amount(r["transaction_amount"]),
        "transaction_type": r["transaction_type"], "counterparty": _display(conn, other),
        "product": None if not r["product_id"] else {"product_id": r["product_id"], "name": r["product_name"], "category": r["product_category"]},
        "payment_method": r["payment_method"] or ("qr_code" if r["qr_code_id"] else "account_transfer"),
        "qr_code_id": r["qr_code_id"] if outgoing else None, "location": r["transaction_location"] if outgoing else None,
        "status": st_view, "execution_status": ex if st_view == "APPROVED" else None,
        "message": CUSTOMER_MESSAGES[msg_key] if msg_key else None,
        "simulated": r["execution_source"] == "simulator",
        "simulated_result": r["simulated_result"] if outgoing else None,
    }
    rc = conn.execute("SELECT receipt_id FROM receipt WHERE transaction_id = ?", (r["transaction_id"],)).fetchone()
    out["receipt_id"] = rc["receipt_id"] if rc and st_view == "APPROVED" else None
    q = conn.execute("SELECT quantity FROM payment_request WHERE transaction_id = ?", (r["transaction_id"],)).fetchone()
    out["quantity"] = q["quantity"] if q and q["quantity"] else 1
    return out


def result(conn, user_id: str, tid: str) -> dict:
    return _customer_view(conn, user_id, _own(conn, user_id, tid))


def history(conn, user_id: str, args) -> dict:
    page, size = page_params(args, default_size=20, max_size=100)
    where, params = ["(t.sender_id = ? OR t.receiver_id = ?)"], [user_id, user_id]
    if args.get("direction") == "sent":
        where, params = ["t.sender_id = ?"], [user_id]
    elif args.get("direction") == "received":
        where, params = ["t.receiver_id = ? AND t.transaction_status = 'APPROVED'"], [user_id]
    else:
        where = ["(t.sender_id = ? OR (t.receiver_id = ? AND t.transaction_status = 'APPROVED'))"]
    if args.get("kind") == "purchases":
        where.append("t.product_id IS NOT NULL")
    st = args.get("status")
    if st:
        if st not in status_svc.STATUSES:
            raise bad_request("Unknown status.", {"status": "Must be APPROVED, REVIEW, REJECTED or BLOCKED."})
        where.append("t.transaction_status = ? AND t.sender_id = ?")
        params += [st, user_id]
    clause = " AND ".join(where)
    total = conn.execute(f'SELECT COUNT(*) FROM "transaction" t WHERE {clause}', params).fetchone()[0]
    rows = conn.execute(
        f"""SELECT t.*, pp.payment_method, pp.simulated_result, ps.name AS product_name, ps.category AS product_category
            FROM "transaction" t LEFT JOIN portal_payment pp ON pp.transaction_id = t.transaction_id
            LEFT JOIN product_service ps ON ps.product_id = t.product_id
            WHERE {clause} ORDER BY t.transaction_date DESC, t.transaction_time DESC, t.transaction_id DESC LIMIT ? OFFSET ?""",
        params + [size, (page - 1) * size]).fetchall()
    return {"items": [_customer_view(conn, user_id, r) for r in rows], "total": total, "page": page, "page_size": size}


def summary(conn, user_id: str) -> dict:
    sent = conn.execute(
        """SELECT COUNT(*) n, COALESCE(SUM(CASE WHEN transaction_status='APPROVED' THEN transaction_amount END),0) v,
                  SUM(transaction_status='REVIEW') r, SUM(transaction_status IN ('BLOCKED', 'REJECTED')) b
           FROM "transaction" WHERE sender_id = ?""", (user_id,)).fetchone()
    received = conn.execute(
        """SELECT COUNT(*) n, COALESCE(SUM(transaction_amount),0) v FROM "transaction" WHERE receiver_id = ? AND transaction_status='APPROVED'""",
        (user_id,)).fetchone()
    return {"sent_count": sent["n"], "sent_approved_amount": cents_to_amount(sent["v"]), "on_hold": sent["r"] or 0,
            "declined": sent["b"] or 0, "received_count": received["n"], "received_amount": cents_to_amount(received["v"])}
