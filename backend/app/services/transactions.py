"""TRANSACTION with SENDS / RECEIVES / CONCERNS / USES_QR associations."""
from __future__ import annotations

import json
import secrets

from .. import privacy
from ..db import atomic
from ..detection import engine
from ..domain.types import TransactionType, UserType
from ..errors import ApiError, bad_request, conflict, not_found
from ..services.settings import get_detection
from ..security import iso, now_utc
from ..validation import Validator, cents_to_amount, page_params, sort_param
from . import devices as devices_svc
from . import integrity, tenancy
from . import transaction_status as status_svc
from . import users as users_svc

LIST_SELECT = """
SELECT t.*, sa.full_name AS status_changed_by_name, pp.payment_method, ra.risk_score, ra.risk_level, al.alert_id, al.status AS alert_status,
       COALESCE(CASE WHEN sp.user_id IS NOT NULL THEN sp.first_name || ' ' || sp.last_name ELSE so.commercial_name END, su.user_id) AS sender_name,
       COALESCE(CASE WHEN rp.user_id IS NOT NULL THEN rp.first_name || ' ' || rp.last_name ELSE ro.commercial_name END, ru.user_id) AS receiver_name,
       CASE WHEN sp.user_id IS NOT NULL THEN 'P' WHEN so.user_id IS NOT NULL THEN 'ORG' END AS sender_type,
       CASE WHEN rp.user_id IS NOT NULL THEN 'P' WHEN ro.user_id IS NOT NULL THEN 'ORG' END AS receiver_type,
       ps.name AS product_name,
       dv.device_IP AS device_registered_ip, dv.device_location AS device_location
FROM "transaction" t
JOIN "user" su ON su.user_id = t.sender_id
LEFT JOIN p_user sp ON sp.user_id = su.user_id LEFT JOIN org_user so ON so.user_id = su.user_id
JOIN "user" ru ON ru.user_id = t.receiver_id
LEFT JOIN p_user rp ON rp.user_id = ru.user_id LEFT JOIN org_user ro ON ro.user_id = ru.user_id
LEFT JOIN product_service ps ON ps.product_id = t.product_id
LEFT JOIN risk_assessment ra ON ra.transaction_id = t.transaction_id
LEFT JOIN alert al ON al.transaction_id = t.transaction_id
LEFT JOIN staff_account sa ON sa.account_id = t.status_changed_by
LEFT JOIN portal_payment pp ON pp.transaction_id = t.transaction_id
LEFT JOIN device dv ON dv.device_id = t.device_id
"""

SORTS = {"datetime": "t.transaction_date || ' ' || t.transaction_time", "amount": "t.transaction_amount",
         "status": "t.transaction_status",
         "risk": "COALESCE(ra.risk_score, -1)", "type": "t.transaction_type", "id": "t.transaction_id"}


def serialize(r) -> dict:
    keys = r.keys()
    return {
        "transaction_id": r["transaction_id"],
        "transaction_type": r["transaction_type"],
        "transaction_date": r["transaction_date"],
        "transaction_time": r["transaction_time"],
        "transaction_amount": cents_to_amount(r["transaction_amount"]),
        "device_id": r["device_id"], "ip": r["ip"],
        "device": ({"device_id": r["device_id"], "device_IP": r["device_registered_ip"], "device_location": r["device_location"]}
                   if "device_location" in keys and r["device_id"] is not None else None),
        "device_ref": r["device_ref"] if "device_ref" in keys else None,
        "transaction_location": r["transaction_location"],
        "channel": "portal" if r["origin"] == "portal" else ("bank_api" if r["origin"] == "bank_api" else "staff"),
        "sender": {"user_id": r["sender_id"], "name": r["sender_name"] if "sender_name" in keys else None,
                   "user_type": r["sender_type"] if "sender_type" in keys else None},
        "receiver": {"user_id": r["receiver_id"], "name": r["receiver_name"] if "receiver_name" in keys else None,
                     "user_type": r["receiver_type"] if "receiver_type" in keys else None},
        "product": None if not r["product_id"] else {"product_id": r["product_id"],
                                                     "name": r["product_name"] if "product_name" in keys else None},
        "qr_code_id": r["qr_code_id"],
        "transaction_status": r["transaction_status"],
        "status_source": r["status_source"],
        "execution_status": r["execution_status"],
        "lifecycle": status_svc.lifecycle(r),
        "origin": r["origin"],
        "risk": None if ("risk_level" not in keys or r["risk_level"] is None) else
        {"score": r["risk_score"], "level": r["risk_level"]},
        "alert": None if ("alert_id" not in keys or r["alert_id"] is None) else
        {"alert_id": r["alert_id"], "status": r["alert_status"]},
        "created_at": r["created_at"],
    }


def build_filters(args, bank: str | None = None) -> tuple[str, list]:
    where, params = [], []
    if privacy.on():  # only what concerns security, and no filter that tells whether a buyer or a purchase appears
        where.append(privacy.FLAGGED_SQL)
        args = {k: v for k, v in args.items() if k not in privacy.PROBING_FILTERS}
    if bank:
        where.append(tenancy.TX_CLAUSE)
        params.append(bank)
    if args.get("q"):
        where.append("t.transaction_id LIKE ?")
        params.append(f"%{args['q'].strip()}%")
    if args.get("device_id"):
        did = devices_svc.parse_device_id(args["device_id"])
        if did is None:
            raise bad_request("Invalid device id.", {"device_id": "A positive whole number."})
        where.append("t.device_id = ?")
        params.append(did)
    for key, col in (("type", "t.transaction_type"), ("sender_id", "t.sender_id"), ("receiver_id", "t.receiver_id"),
                     ("ip", "t.ip"), ("qr_code_id", "t.qr_code_id"), ("product_id", "t.product_id")):
        val = args.get(key)
        if val:
            if key == "type" and val not in [x.value for x in TransactionType]:
                raise bad_request("Unknown transaction type.", {"type": "Must be B2B, P2B or P2P."})
            where.append(f"{col} = ?")
            params.append(val.strip())
    if args.get("user_id"):
        where.append("(t.sender_id = ? OR t.receiver_id = ?)")
        params += [args["user_id"]] * 2
    v = Validator(dict(args))
    v.date("date_from").date("date_to")
    if args.get("amount_min"):
        v.money("amount_min", allow_zero=True)
    if args.get("amount_max"):
        v.money("amount_max", allow_zero=True)
    out = v.check()
    if out.get("date_from"):
        where.append("t.transaction_date >= ?")
        params.append(out["date_from"])
    if out.get("date_to"):
        where.append("t.transaction_date <= ?")
        params.append(out["date_to"])
    if out.get("amount_min") is not None:
        where.append("t.transaction_amount >= ?")
        params.append(out["amount_min"])
    if out.get("amount_max") is not None:
        where.append("t.transaction_amount <= ?")
        params.append(out["amount_max"])
    channel = args.get("channel")
    if channel in ("portal", "staff", "import", "bank_api"):
        where.append("t.origin = ?")
        params.append(channel)
    elif channel:
        raise bad_request("Unknown channel.", {"channel": "Must be portal, staff, import or bank_api."})
    lifecycle = args.get("lifecycle")
    if lifecycle in status_svc.EXECUTION_STATES:
        where.append("t.execution_status = ?")
        params.append(lifecycle)
    elif lifecycle == "approved_not_executed":
        where.append("t.transaction_status = 'APPROVED' AND t.execution_status IS NULL")
    if args.get("location"):
        where.append("t.transaction_location = ? COLLATE NOCASE")
        params.append(args["location"].strip())
    status = args.get("status")
    if status:
        if status not in status_svc.STATUSES:
            raise bad_request("Unknown transaction status.", {"status": "Must be APPROVED, REVIEW, REJECTED or BLOCKED."})
        where.append("t.transaction_status = ?")
        params.append(status)
    risk = args.get("risk")
    if risk in ("low", "medium", "high", "critical"):
        where.append("ra.risk_level = ?")
        params.append(risk)
    elif risk == "suspicious":
        where.append("ra.risk_level IN ('medium','high','critical')")
    elif risk == "unscored":
        where.append("ra.risk_level IS NULL")
    return (("WHERE " + " AND ".join(where)) if where else ""), params


def list_transactions(conn, args, *, limit_override: int | None = None, bank: str | None = None) -> dict:
    page, size = page_params(args)
    if limit_override:
        page, size = 1, limit_override
    clause, params = build_filters(args, bank)
    total = conn.execute(f"SELECT COUNT(*) FROM ({LIST_SELECT} {clause})", params).fetchone()[0]
    order = sort_param(args, SORTS, "-datetime")
    rows = conn.execute(f"{LIST_SELECT} {clause} ORDER BY {order}, t.transaction_id DESC LIMIT ? OFFSET ?",
                        params + [size, (page - 1) * size]).fetchall()
    sums = conn.execute(f"SELECT COALESCE(SUM(transaction_amount),0) s FROM ({LIST_SELECT} {clause})", params).fetchone()
    items = [serialize(r) for r in rows]
    if bank:
        for it in items:
            for side in ("sender", "receiver"):
                if tenancy.user_bank(conn, it[side]["user_id"]) != bank:
                    it[side] = {"user_id": None, "name": "Customer of another bank", "user_type": it[side]["user_type"], "external": True}
            if it["sender"].get("external"):  # device and IP belong to the other bank's customer
                it["device_id"] = it["ip"] = it["device"] = it["device_ref"] = None
    if privacy.on():
        items = [privacy.redact_tx(it) for it in items]
    return {"items": items, "total": total, "page": page, "page_size": size,
            "total_amount": cents_to_amount(sums["s"])}


def get_transaction(conn, tid: str, sensitive: bool, investigation: bool = False, bank: str | None = None, *,
                    flagged_only: bool = True) -> dict:
    """The full record. For bank staff (privacy on) a buyer's payment opens only while it concerns security;
    `flagged_only=False` is for the answer to an action on a transaction the caller already named (still redacted)."""
    tenancy.tx_visible(conn, tid, bank)
    if privacy.on() and flagged_only and conn.execute('SELECT 1 FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone() \
            and not privacy.tx_visible(conn, tid):
        raise privacy.private_error()
    r = conn.execute(LIST_SELECT + " WHERE t.transaction_id = ?", (tid,)).fetchone()
    if r is None:
        raise not_found("Transaction")
    out = serialize(r)
    out["sender"]["profile"] = users_svc.serialize(users_svc.get_row(conn, r["sender_id"]),
                                                   users_svc.locations(conn, r["sender_id"]), sensitive)
    out["receiver"]["profile"] = users_svc.serialize(users_svc.get_row(conn, r["receiver_id"]), None, sensitive)
    if bank:  # the counterparty at another bank is masked
        for side, uid in (("sender", r["sender_id"]), ("receiver", r["receiver_id"])):
            if tenancy.user_bank(conn, uid) != bank:
                out[side] = {"user_id": None, "name": "Customer of another bank", "user_type": out[side]["user_type"],
                             "external": True, "profile": None}
        if out["sender"].get("external"):  # the device belongs to the other bank's customer
            out["device_id"] = out["ip"] = out["device"] = out["device_ref"] = None
    if r["product_id"]:
        p = conn.execute("SELECT * FROM product_service WHERE product_id = ?", (r["product_id"],)).fetchone()
        out["product"] = {**dict(p), "price": cents_to_amount(p["price"]), "is_recurring": bool(p["is_recurring"])}
    if r["qr_code_id"]:
        q = conn.execute(
            """SELECT q.*, (SELECT COUNT(*) FROM "transaction" x WHERE x.qr_code_id = q.qr_code_id) AS qr_reuse_count
               FROM qr_code q WHERE q.qr_code_id = ?""", (r["qr_code_id"],)).fetchone()
        out["qr_code"] = dict(q)
    ra = conn.execute("SELECT * FROM risk_assessment WHERE transaction_id = ?", (tid,)).fetchone()
    from . import geo
    sig = geo.load(conn, tid)
    out["risk_signal"] = None if sig is None else {k: sig[k] for k in (
        "location_status", "distance_km", "speed_kmh", "accuracy_m", "flags", "step_up_required", "step_up_method", "step_up_reasons")}
    pay = conn.execute("SELECT payment_method, simulated_result, idempotency_key, created_at FROM portal_payment WHERE transaction_id = ?",
                       (tid,)).fetchone()
    out["portal"] = None if pay is None else {"payment_method": pay["payment_method"], "simulated_result": pay["simulated_result"],
                                              "initiated_at": pay["created_at"]}
    recommended = status_svc.status_for_level(ra["risk_level"], get_detection(conn)) if ra else None
    out["status"] = {
        "value": r["transaction_status"], "source": r["status_source"], "changed_at": r["status_changed_at"],
        "reason": r["status_reason"] if investigation else None,
        "changed_by": r["status_changed_by_name"] if investigation else None,
        "recommended_by_detection": recommended,
        "differs_from_detection": bool(recommended and recommended != r["transaction_status"]),
        "history": status_svc.history(conn, tid, investigation),
        "approvals": status_svc.approvals(conn, tid, investigation),
        "dual_approval_required": status_svc.needs_dual_approval(conn, r),
    }
    ok, why = integrity.approval_valid(r) if r["transaction_status"] == "APPROVED" else (None, None)
    out["execution"] = {"status": r["execution_status"], "source": r["execution_source"],
                        "reference": r["execution_ref"] if investigation else None, "updated_at": r["execution_updated_at"],
                        "lifecycle": status_svc.lifecycle(r), "approval_integrity": why if ok is not None else None,
                        "can_be_authorized": bool(ok) and not r["execution_status"]}
    out["created_by"] = r["created_by"] if investigation else None
    if ra:
        out["risk"] = {"score": ra["risk_score"], "level": ra["risk_level"], "triggered_rules": json.loads(ra["triggered_rules"]),
                       "indicators": json.loads(ra["indicators"]), "detector": ra["detector"],
                       "detector_version": ra["detector_version"], "assessed_at": ra["assessed_at"]}
    return privacy.redact_tx(out) if privacy.on() else out


def _validate(conn, data: dict, creating: bool) -> dict:
    v = Validator(data)
    if creating:
        v.identifier("transaction_id")
    v.date("transaction_date", required=True).time("transaction_time", required=True)
    v.money("transaction_amount", required=True)
    v.ip("ip").text("transaction_location", max_len=120)
    v.identifier("sender_id", required=True).identifier("receiver_id", required=True)
    v.identifier("product_id").identifier("qr_code_id")
    v.choice("transaction_type", [x.value for x in TransactionType])
    if creating:
        # Never created already approved: approval is a separate act by somebody else (finding H1).
        v.choice("transaction_status", ["REVIEW", "REJECTED", "BLOCKED"]).text("status_reason", min_len=3, max_len=1000)
    elif "transaction_status" in data or "status_reason" in data:
        v.errors["transaction_status"] = "Change the status with the status action, not by editing the transaction."
    raw_device = data.get("device_id") if isinstance(data, dict) else None
    device_id = None
    if raw_device not in (None, ""):
        device_id = devices_svc.parse_device_id(raw_device)
        if device_id is None:
            v.errors["device_id"] = "A positive whole number (the device_id of a registered device)."
    out = v.check()
    out["device_id"] = device_id
    errors = {}
    if device_id is not None and not devices_svc.exists(conn, device_id):
        errors["device_id"] = "Unknown device. Register it in Devices (or import it) first."
    if out["sender_id"] == out["receiver_id"]:
        errors["receiver_id"] = "Sender and receiver must be different users."
    sk = users_svc.type_of(conn, out["sender_id"])
    rk = users_svc.type_of(conn, out["receiver_id"])
    for field, uid, t in (("sender_id", out["sender_id"], sk), ("receiver_id", out["receiver_id"], rk)):
        if t is None:
            known = conn.execute('SELECT 1 FROM "user" WHERE user_id = ?', (uid,)).fetchone()
            errors[field] = ("This user has no P_USER or ORG_USER details yet, so its type is unknown." if known
                             else "Unknown user.")
    if out.get("product_id") and not conn.execute("SELECT 1 FROM product_service WHERE product_id = ?", (out["product_id"],)).fetchone():
        errors["product_id"] = "Unknown product or service."
    if out.get("qr_code_id") and not conn.execute("SELECT 1 FROM qr_code WHERE qr_code_id = ?", (out["qr_code_id"],)).fetchone():
        errors["qr_code_id"] = "Unknown QR code."
    if errors:
        raise bad_request("Some fields are invalid.", errors)
    expected = TransactionType.derive(UserType(sk), UserType(rk))
    if expected is None:
        raise bad_request("Organization → person payments have no transaction type in the reference model.",
                          {"transaction_type": "ORG → P is not defined (B2B, P2B, P2P only)."})
    if out.get("transaction_type") and out["transaction_type"] != expected.value:
        raise bad_request("Transaction type does not match the sender and receiver types.",
                          {"transaction_type": f"Must be {expected.value} for {sk} → {rk}."})
    out["transaction_type"] = expected.value
    return out


def create_transaction(conn, data: dict, *, score: bool = True, actor_id: int | None = None,
                       origin: str = "staff", device_ref: str | None = None, signal: dict | None = None) -> tuple[str, dict | None]:
    """Create a transaction. Without transaction_status it starts in REVIEW (automatic) until
    detection evaluates it. A creator may only hold it (REVIEW/REJECTED/BLOCKED); approval is
    always a separate decision by a different person or by detection.
    `signal`: location and confirmation signals of the channel, stored before the fraud engine runs."""
    if data.get("transaction_status") == "APPROVED":
        raise bad_request("A transaction cannot be recorded as already approved. It is approved after detection or "
                          "by a different authorised person.", {"transaction_status": "APPROVED is not allowed at creation."})
    out = _validate(conn, data, creating=True)
    tid = out.get("transaction_id") or ("T" + secrets.token_hex(6).upper())
    if conn.execute('SELECT 1 FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone():
        raise conflict("A transaction with this id already exists.", {"transaction_id": "Already exists."})
    if out.get("transaction_status"):
        status, source = out["transaction_status"], "manual"
        reason = out.get("status_reason") or "Status set when the transaction was recorded."
    else:
        status, source, reason = "REVIEW", "auto", status_svc.AWAITING_DETECTION
    with atomic(conn):
        conn.execute(
            """INSERT INTO "transaction"(transaction_id, transaction_type, transaction_date, transaction_time, transaction_amount,
                                         device_id, device_ref, ip, sender_id, receiver_id, product_id, qr_code_id, transaction_location,
                                         transaction_status, status_source, status_reason, status_changed_by, status_changed_at,
                                         origin, created_by)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (tid, out["transaction_type"], out["transaction_date"], out["transaction_time"], out["transaction_amount"],
             out["device_id"], (device_ref or None) and str(device_ref)[:128], out["ip"], out["sender_id"], out["receiver_id"],
             out["product_id"], out["qr_code_id"], out["transaction_location"],
             status, source, reason, actor_id if source == "manual" else None, iso(now_utc()), origin, actor_id))
        integrity.refresh_fingerprint(conn, tid)
        if signal is not None:
            from . import geo
            geo.store(conn, tid, signal)
        result = None
        if score:
            cfg = get_detection(conn)
            row = dict(conn.execute('SELECT * FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone())
            a = engine.assess_transaction(conn, row, cfg)
            alert_id = engine.persist(conn, a, cfg)
            status_now = conn.execute('SELECT transaction_status FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone()[0]
            result = {"score": a.score, "level": a.level, "alert_id": alert_id, "transaction_status": status_now}
    return tid, result


def update_transaction(conn, tid: str, data: dict, actor_id: int | None = None) -> dict:
    """Edit financial details. Forbidden once execution started. Any approval given before is
    invalidated (database trigger) and an approved transaction goes back to REVIEW (finding C1)."""
    before = conn.execute('SELECT * FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone()
    if before is None:
        raise not_found("Transaction")
    if before["execution_status"]:
        raise ApiError(409, "execution_started", "This transaction is in execution or executed. It cannot be edited; "
                       "use a reversal or a correcting transaction instead.")
    out = _validate(conn, data, creating=False)
    with atomic(conn):
        conn.execute(
            """UPDATE "transaction" SET transaction_type=?, transaction_date=?, transaction_time=?, transaction_amount=?,
                   device_id=?, ip=?, sender_id=?, receiver_id=?, product_id=?, qr_code_id=?, transaction_location=?
               WHERE transaction_id=?""",
            (out["transaction_type"], out["transaction_date"], out["transaction_time"], out["transaction_amount"],
             out["device_id"], out["ip"], out["sender_id"], out["receiver_id"], out["product_id"], out["qr_code_id"],
             out["transaction_location"], tid))
        after = conn.execute('SELECT * FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone()
        changed = integrity.fingerprint(after) != integrity.fingerprint(before)
        integrity.refresh_fingerprint(conn, tid)
        if changed and before["transaction_status"] == "APPROVED":
            status_svc.force_review_after_edit(conn, tid, actor_id)
        cfg = get_detection(conn)
        row = dict(conn.execute('SELECT * FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone())
        engine.persist(conn, engine.assess_transaction(conn, row, cfg), cfg)
    return {"details_changed": changed, "requires_new_review": changed and before["transaction_status"] == "APPROVED"}


def delete_transaction(conn, tid: str) -> None:
    """Transactions are never deleted (finding H3): the evidence trail must stay complete."""
    if not conn.execute('SELECT 1 FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone():
        raise not_found("Transaction")
    raise ApiError(409, "delete_forbidden", "Transactions are never deleted. Reject it (before execution) or request a "
                   "reversal (after execution); the original record is kept.")


def rescore(conn, tid: str) -> dict:
    row = conn.execute('SELECT * FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone()
    if row is None:
        raise not_found("Transaction")
    cfg = get_detection(conn)
    with atomic(conn):
        a = engine.assess_transaction(conn, dict(row), cfg)
        alert_id = engine.persist(conn, a, cfg)
    return {"score": a.score, "level": a.level, "alert_id": alert_id, "triggered_rules": a.triggered}

