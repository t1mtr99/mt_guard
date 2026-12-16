"""Product QR codes: automatic generation, validity, exhaustion/expiration, replacement, scanning.

Rules (only what the data model defines; see docs/QR-LIFECYCLE.md):
* A product is AVAILABLE when its stock is not tracked or is above zero, and it has not expired.
* Every available product has exactly one ACTIVE QR code (unique partial index).
* Stock at zero -> the active code becomes EXHAUSTED. Expiry passed -> it becomes EXPIRED.
  No replacement is generated while the product is unavailable (no misleading active code).
* When the product becomes available again (stock set above zero, expiry moved forward), a NEW code
  is generated, linked to the previous one (replaces_qr_id). Old codes never become active again.
* An administrator can REVOKE a code (it is then replaced if the product is still available) or
  ROTATE it (the old one becomes REPLACED).
* Reconciliation runs on every product change, on every executed/reversed sale, on every scan,
  and on a schedule (`manage.py qr-maintain`), so it happens even when nobody uses the platform.
"""
from __future__ import annotations

import base64
import hmac
import re
import secrets
import time

from .. import crypto, timeutil
from ..db import atomic
from ..errors import ApiError, bad_request, not_found

ACTIVE, EXPIRED, EXHAUSTED, REVOKED, REPLACED = "active", "expired", "exhausted", "revoked", "replaced"
FINAL = (EXPIRED, EXHAUSTED, REVOKED, REPLACED)
AVAILABLE = "available"  # product_state() of a product that can be sold (a product state, not a QR status)
PREFIX = "AMLG-P:"
LIVE_PREFIX = "AMLG-L:"
LIVE_RE = re.compile(r"^AMLG-L:([A-Za-z0-9_-]{16,64})\.(\d{10})\.(\d{1,9})\.([A-Za-z0-9_-]{16})$")
LIVE_GRACE = 10  # seconds: a code read at the last moment still opens its checkout
LOW_STOCK = 5  # units left at which the seller is told once


def now_local(tz: str) -> str:
    """Local wall-clock time, the format used by qr_expiration / expires_at (datetime-local inputs)."""
    return timeutil.now(tz).replace(tzinfo=None).isoformat(timespec="seconds")


def _norm(ts: str | None) -> str | None:
    if not ts:
        return None
    ts = ts.replace(" ", "T")
    return ts + ":00" if len(ts) == 16 else ts  # YYYY-MM-DDTHH:MM -> seconds, comparable as text


def _sig(token: str) -> str:
    raw = bytes.fromhex(crypto.mac("qr-payload", PREFIX + token))[:12]
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def payload(token: str) -> str:
    """Text encoded in the printed QR code: an unpredictable token plus a keyed signature.
    No database identifier, price, stock or secret is exposed."""
    return f"{PREFIX}{token}.{_sig(token)}"


def parse_payload(text: str) -> str | None:
    """The token of a genuine payload, None for anything forged or malformed."""
    if not text.startswith(PREFIX):
        return None
    body = text[len(PREFIX):]
    token, _, sig = body.rpartition(".")
    if not token or not (16 <= len(token) <= 64) or not token.replace("-", "").replace("_", "").isalnum():
        return None
    return token if hmac.compare_digest(_sig(token), sig) else None


# ------------------------------------------------------------------ live code (the one on the seller's screen)
# Derived from the product's active qr_code row, nothing is stored: token + end of validity + number of sales so far,
# signed. It dies by itself after AMLG_LIVE_QR_SECONDS, and as soon as the product is bought once more. A buyer who
# scanned in time already holds a checkout of their own (payment_request) and finishes it normally.

def _live_sig(body: str) -> str:
    raw = bytes.fromhex(crypto.mac("qr-payload", LIVE_PREFIX + body))[:12]
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def sales_count(conn, product_id: str) -> int:
    """Purchases made so far: every checkout of the product that was paid, whatever the bank decides next."""
    return conn.execute("SELECT COUNT(*) FROM payment_request WHERE product_id = ? AND status = 'used'", (product_id,)).fetchone()[0]


def live_payload(conn, product_id: str, seconds: int) -> dict:
    r = conn.execute("SELECT token FROM qr_code WHERE product_id = ? AND qr_status = ? AND token IS NOT NULL", (product_id, ACTIVE)).fetchone()
    if r is None:
        raise ApiError(409, "qr_not_active", "This product has no valid QR code: it is out of stock, expired or removed.")
    sale = sales_count(conn, product_id)
    body = f"{r['token']}.{int(time.time()) + seconds}.{sale}"
    return {"payload": f"{LIVE_PREFIX}{body}.{_live_sig(body)}", "sale": sale, "seconds": seconds}


def _live_token(conn, text: str) -> str:
    """The product code's token behind a live code that is genuine, in time and not used by a purchase yet."""
    m = LIVE_RE.match(text)
    if m is None or not hmac.compare_digest(_live_sig(".".join(m.group(1, 2, 3))), m.group(4)):
        raise bad_request("This is not a valid payment QR code.", {"qr": "Unrecognised or altered QR code."})
    row = conn.execute("SELECT product_id FROM qr_code WHERE token = ?", (m.group(1),)).fetchone()
    if int(m.group(2)) + LIVE_GRACE < time.time() or (row and sales_count(conn, row["product_id"]) != int(m.group(3))):
        raise ApiError(410, "qr_changed", "This QR code has changed. Scan the new one on the seller's screen.", {"qr": "changed"})
    return m.group(1)


def _event(conn, qid, event, from_status, to_status, reason, actor_id, source):
    conn.execute("""INSERT INTO qr_event(qr_code_id, event, from_status, to_status, reason, actor_id, source)
                    VALUES (?,?,?,?,?,?,?)""", (qid, event, from_status, to_status, (reason or "")[:300] or None, actor_id, source))


def _set_status(conn, qid, from_status, to_status, event, reason, actor_id, source, now) -> bool:
    cur = conn.execute("UPDATE qr_code SET qr_status = ?, status_changed_at = ?, status_reason = ? "
                       "WHERE qr_code_id = ? AND qr_status = ?", (to_status, now, (reason or "")[:300], qid, from_status))
    if cur.rowcount:
        _event(conn, qid, event, from_status, to_status, reason, actor_id, source)
    return bool(cur.rowcount)


def tell_seller(conn, product_id: str, kind: str, units: int | None = None) -> None:
    """In-app notice to the product's owner, once per event (called on the transition, not on every check)."""
    p = conn.execute("SELECT name, seller_id, removed_at FROM product_service WHERE product_id = ?", (product_id,)).fetchone()
    if p is None or not p["seller_id"] or p["removed_at"]:
        return
    from . import notify
    title, text = {
        "low_stock": ("Low stock", f"{p['name']}: {units} left."),
        "out_of_stock": ("Out of stock", f"{p['name']} is sold out. Its QR code no longer works until you add stock."),
        "product_expired": ("Product expired", f"{p['name']} expired. Its QR code no longer works until you change the date."),
    }[kind]
    notify.notify(conn, p["seller_id"], kind, title, text, ref_type="product", ref_id=product_id, email=False)


def product_state(p, now: str) -> str:
    if p["stock_quantity"] is not None and p["stock_quantity"] <= 0:
        return EXHAUSTED
    exp = _norm(p["expires_at"])
    if exp and exp <= now:
        return EXPIRED
    return "available"


def generate(conn, product_id: str, now: str, *, replaces: str | None = None, actor_id=None, source="product") -> str:
    """New ACTIVE code for an available product. Runs inside the caller's transaction, so a product
    is never committed without its code (and a failed generation rolls the product back)."""
    p = conn.execute("SELECT product_id, stock_quantity, expires_at FROM product_service WHERE product_id = ?",
                     (product_id,)).fetchone()
    if p is None:
        raise not_found("Product or service")
    if product_state(p, now) != "available":
        raise ApiError(409, "product_unavailable", "A QR code cannot be generated for an unavailable product.")
    for _ in range(5):  # identifier collisions are astronomically unlikely; the unique indexes are the real guard
        qid = "Q" + secrets.token_hex(6).upper()
        token = secrets.token_urlsafe(18)
        if not conn.execute("SELECT 1 FROM qr_code WHERE qr_code_id = ? OR token = ?", (qid, token)).fetchone():
            break
    else:  # pragma: no cover
        raise ApiError(503, "qr_generation_failed", "Could not generate a unique QR code. Nothing was saved.")
    conn.execute("""INSERT INTO qr_code(qr_code_id, qr_status, qr_expiration, product_id, token, replaces_qr_id, status_changed_at, status_reason)
                    VALUES (?,?,?,?,?,?,?,?)""",
                 (qid, ACTIVE, p["expires_at"], product_id, token, replaces, now,
                  "Replacement code" if replaces else "Generated for the product"))
    _event(conn, qid, "generated", None, ACTIVE, f"Replaces {replaces}" if replaces else "Generated for the product", actor_id, source)
    return qid


def reconcile(conn, tz: str, *, product_id: str | None = None, source: str = "lifecycle", actor_id=None) -> dict:
    """Bring QR codes in line with stock and expiry. Idempotent; safe to run concurrently
    (BEGIN IMMEDIATE + compare-and-set + unique 'one active code per product')."""
    now = now_local(tz)
    out = {"expired": 0, "exhausted": 0, "generated": 0}
    with atomic(conn):
        # 1. Any active code past its own expiration (product codes and manual payment codes).
        q = "SELECT qr_code_id FROM qr_code WHERE qr_status = 'active' AND qr_expiration IS NOT NULL"
        args: list = []
        if product_id:
            q += " AND product_id = ?"
            args.append(product_id)
        for r in conn.execute(q, args).fetchall():
            exp, pid = conn.execute("SELECT qr_expiration, product_id FROM qr_code WHERE qr_code_id = ?", (r[0],)).fetchone()
            if _norm(exp) <= now and _set_status(conn, r[0], ACTIVE, EXPIRED, "expired", "Expiration date reached", actor_id, source, now):
                out["expired"] += 1
                if pid:
                    tell_seller(conn, pid, "product_expired")
        # 2. Product codes whose product is no longer available.
        q = """SELECT q.qr_code_id, p.product_id, p.stock_quantity, p.expires_at FROM qr_code q
               JOIN product_service p ON p.product_id = q.product_id WHERE q.qr_status = 'active'"""
        args = []
        if product_id:
            q += " AND p.product_id = ?"
            args.append(product_id)
        for r in conn.execute(q, args).fetchall():
            st = product_state(r, now)
            if st == EXHAUSTED and _set_status(conn, r["qr_code_id"], ACTIVE, EXHAUSTED, "exhausted", "Stock exhausted", actor_id, source, now):
                out["exhausted"] += 1
                tell_seller(conn, r["product_id"], "out_of_stock")
            elif st == EXPIRED and _set_status(conn, r["qr_code_id"], ACTIVE, EXPIRED, "expired", "Product expired", actor_id, source, now):
                out["expired"] += 1
                tell_seller(conn, r["product_id"], "product_expired")
        # 3. Available products without an active code get one (linked to their latest code).
        q = """SELECT p.product_id, p.stock_quantity, p.expires_at FROM product_service p
               WHERE p.removed_at IS NULL
                 AND NOT EXISTS (SELECT 1 FROM qr_code q WHERE q.product_id = p.product_id AND q.qr_status = 'active')"""
        args = []
        if product_id:
            q += " AND p.product_id = ?"
            args.append(product_id)
        for p in conn.execute(q, args).fetchall():
            if product_state(p, now) != "available":
                continue
            last = conn.execute("""SELECT qr_code_id FROM qr_code q WHERE product_id = ?
                                   AND NOT EXISTS (SELECT 1 FROM qr_code n WHERE n.replaces_qr_id = q.qr_code_id)
                                   ORDER BY created_at DESC, rowid DESC LIMIT 1""", (p["product_id"],)).fetchone()
            generate(conn, p["product_id"], now, replaces=last[0] if last else None, actor_id=actor_id, source=source)
            out["generated"] += 1
    return out


def revoke(conn, tz: str, qid: str, reason: str, actor_id: int | None, *, rotate: bool = False, source: str = "staff") -> dict:
    """Staff action. rotate=True: the code is REPLACED by a new one (e.g. a label was copied);
    otherwise REVOKED. Either way it never becomes valid again."""
    reason = (reason or "").strip()
    if len(reason) < 3:
        raise bad_request("Give a reason (at least 3 characters).", {"reason": "Required."})
    now = now_local(tz)
    with atomic(conn):
        q = conn.execute("SELECT qr_code_id, qr_status, product_id FROM qr_code WHERE qr_code_id = ?", (qid,)).fetchone()
        if q is None:
            raise not_found("QR code")
        if q["qr_status"] in FINAL:
            raise ApiError(409, "qr_not_active", "This QR code is no longer active.", {"qr_status": q["qr_status"]})
        to = REPLACED if rotate else REVOKED
        _set_status(conn, qid, q["qr_status"], to, "replaced" if rotate else "revoked", reason, actor_id, source, now)
        new = None
        if q["product_id"]:
            p = conn.execute("SELECT stock_quantity, expires_at, removed_at FROM product_service WHERE product_id = ?", (q["product_id"],)).fetchone()
            if product_state(p, now) == "available" and not p["removed_at"]:
                new = generate(conn, q["product_id"], now, replaces=qid, actor_id=actor_id, source=source)
    return {"qr_code_id": qid, "status": to, "replacement": new}


# ------------------------------------------------------------------ stock events

def set_stock(conn, product_id: str, quantity: int | None, actor_id: int | None, note: str | None = None) -> None:
    """Record a stock level set by staff (create/edit/import) in the ledger."""
    prev = conn.execute("SELECT stock_quantity FROM product_service WHERE product_id = ?", (product_id,)).fetchone()
    old = prev[0] if prev else None
    if quantity == old:
        return
    conn.execute("UPDATE product_service SET stock_quantity = ? WHERE product_id = ?", (quantity, product_id))
    conn.execute("""INSERT INTO stock_movement(product_id, delta, quantity_after, reason, actor_id, note)
                    VALUES (?,?,?,?,?,?)""", (product_id, (quantity or 0) - (old or 0), quantity, "set", actor_id, note))


def on_execution(conn, tz: str, transaction_id: str, outcome: str) -> None:
    """Executed sale -> its units leave stock; completed reversal -> they come back.
    Only for products whose stock is tracked; exactly once per transaction (unique ledger index).
    TRANSACTION has no quantity attribute: a payment of a per-unit checkout session moves the
    quantity recorded on its payment_request; every other payment represents one unit."""
    row = conn.execute('SELECT product_id FROM "transaction" WHERE transaction_id = ?', (transaction_id,)).fetchone()
    if not row or not row[0]:
        return
    pid = row[0]
    p = conn.execute("SELECT stock_quantity FROM product_service WHERE product_id = ?", (pid,)).fetchone()
    if p is None or p[0] is None:
        return
    q = conn.execute("SELECT quantity FROM payment_request WHERE transaction_id = ? AND pricing = 'per_unit'",
                     (transaction_id,)).fetchone()
    units = q[0] if q and q[0] else 1
    reason, delta = ("sale", -units) if outcome == "executed" else ("reversal", units)
    if conn.execute("SELECT 1 FROM stock_movement WHERE transaction_id = ? AND reason = ?", (transaction_id, reason)).fetchone():
        return
    if reason == "reversal" and not conn.execute(
            "SELECT 1 FROM stock_movement WHERE transaction_id = ? AND reason = 'sale'", (transaction_id,)).fetchone():
        return  # nothing was taken from stock for this payment
    # Never below zero: a bank may report an execution for the last unit twice over.
    new = max(0, p[0] + delta)
    conn.execute("UPDATE product_service SET stock_quantity = ? WHERE product_id = ?", (new, pid))
    conn.execute("""INSERT INTO stock_movement(product_id, delta, quantity_after, reason, transaction_id)
                    VALUES (?,?,?,?,?)""", (pid, new - p[0], new, reason, transaction_id))
    if p[0] > LOW_STOCK >= new > 0:
        tell_seller(conn, pid, "low_stock", new)
    reconcile(conn, tz, product_id=pid, source="execution")


# ------------------------------------------------------------------ scanning

SCAN_MESSAGES = {
    EXPIRED: "This QR code has expired and can no longer be used.",
    EXHAUSTED: "This product is out of stock. The QR code is no longer valid.",
    REVOKED: "This QR code was withdrawn by the bank.",
    REPLACED: "This QR code was replaced by a newer one. Ask the merchant for the current code.",
}


def printed_refused() -> ApiError:
    return ApiError(410, "qr_changed", "This QR code is no longer used. Scan the code on the seller's screen.", {"qr": "changed"})


def scan(conn, tz: str, text: str, *, printed: bool = True) -> dict:
    """Validate a scanned product code. Lifecycle is re-checked at scan time, so an expired product
    is refused even if the scheduler has not run yet. An old code never resolves to its replacement."""
    token = _live_token(conn, text) if text.startswith(LIVE_PREFIX) else parse_payload(text)
    if token is None:
        raise bad_request("This is not a valid payment QR code.", {"qr": "Unrecognised or altered QR code."})
    if not printed and not text.startswith(LIVE_PREFIX):
        raise printed_refused()
    row = conn.execute("SELECT qr_code_id, product_id FROM qr_code WHERE token = ?", (token,)).fetchone()
    if row is None or not row["product_id"]:
        raise ApiError(404, "qr_not_found", "This QR code is not known to the bank.")
    reconcile(conn, tz, product_id=row["product_id"], source="scan")
    q = conn.execute("SELECT qr_code_id, qr_status, qr_expiration, product_id FROM qr_code WHERE qr_code_id = ?",
                     (row["qr_code_id"],)).fetchone()
    if q["qr_status"] != ACTIVE:
        raise ApiError(410, f"qr_{q['qr_status']}" if q["qr_status"] in FINAL else "qr_inactive",
                       SCAN_MESSAGES.get(q["qr_status"], "This QR code is not active."), {"qr": q["qr_status"]})
    return {"qr_code_id": q["qr_code_id"], "product_id": q["product_id"], "qr_expiration": q["qr_expiration"]}


def legacy_status_check(conn, tz: str, qid: str) -> None:
    """Payment codes without a product (AMLG-QR:<code>:<merchant>): refuse inactive or expired ones."""
    q = conn.execute("SELECT qr_status, qr_expiration FROM qr_code WHERE qr_code_id = ?", (qid,)).fetchone()
    if q is None:
        raise ApiError(404, "qr_not_found", "This QR code is not known to the bank.")
    now = now_local(tz)
    status = (q["qr_status"] or "").strip().lower()
    if status == ACTIVE and _norm(q["qr_expiration"]) and _norm(q["qr_expiration"]) <= now:
        with atomic(conn):
            _set_status(conn, qid, q["qr_status"], EXPIRED, "expired", "Expiration date reached", None, "scan", now)
        status = EXPIRED
    if status in FINAL:
        raise ApiError(410, f"qr_{status}", SCAN_MESSAGES[status], {"qr": status})


# ------------------------------------------------------------------ reading

def history(conn, qid: str) -> dict:
    q = conn.execute("SELECT qr_code_id, product_id, replaces_qr_id FROM qr_code WHERE qr_code_id = ?", (qid,)).fetchone()
    if q is None:
        raise not_found("QR code")
    events = [dict(r) for r in conn.execute(
        """SELECT e.event, e.from_status, e.to_status, e.reason, e.source, e.created_at, s.username AS actor
           FROM qr_event e LEFT JOIN staff_account s ON s.account_id = e.actor_id WHERE e.qr_code_id = ? ORDER BY e.event_id""", (qid,))]
    chain = []
    if q["product_id"]:
        chain = [dict(r) for r in conn.execute(
            """SELECT qr_code_id, qr_status, created_at, qr_expiration, status_changed_at, status_reason, replaces_qr_id
               FROM qr_code WHERE product_id = ? ORDER BY created_at, rowid""", (q["product_id"],))]
    replaced_by = conn.execute("SELECT qr_code_id FROM qr_code WHERE replaces_qr_id = ?", (qid,)).fetchone()
    return {"events": events, "product_codes": chain, "replaces": q["replaces_qr_id"],
            "replaced_by": replaced_by[0] if replaced_by else None}


def printable(conn, qid: str) -> dict:
    """Payload and label lines for an image or a label. Only ACTIVE codes can be printed, so no one
    prints a code that would be refused at the till."""
    q = conn.execute("""SELECT q.qr_code_id, q.qr_status, q.token, q.qr_expiration, q.product_id, p.name
                        FROM qr_code q LEFT JOIN product_service p ON p.product_id = q.product_id WHERE q.qr_code_id = ?""",
                     (qid,)).fetchone()
    if q is None:
        raise not_found("QR code")
    if q["qr_status"] != ACTIVE:
        raise ApiError(409, "qr_not_active", "Only an active QR code can be downloaded or printed.", {"qr_status": q["qr_status"]})
    if not q["token"]:
        raise ApiError(409, "qr_no_token", "This QR code was created before automatic generation and has no printable payload. "
                       "Product codes are generated automatically.")
    return {"payload": payload(q["token"]), "qr_code_id": q["qr_code_id"], "product_id": q["product_id"], "name": q["name"],
            "qr_expiration": q["qr_expiration"]}
