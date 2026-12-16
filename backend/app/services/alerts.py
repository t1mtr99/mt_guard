"""Alert center and investigation workflow."""
from __future__ import annotations

import json

from .. import privacy
from ..db import atomic
from ..domain.types import ALERT_STATUSES
from ..errors import bad_request, not_found
from ..security import iso, now_utc
from .tenancy import TX_CLAUSE
from ..validation import Validator, cents_to_amount, page_params, sort_param

OPEN = ("new", "investigating", "escalated")

# Allowed workflow transitions.
TRANSITIONS = {
    "new": {"investigating", "escalated", "false_positive", "closed"},
    "investigating": {"escalated", "confirmed_fraud", "false_positive", "closed"},
    "escalated": {"investigating", "confirmed_fraud", "false_positive", "closed"},
    "confirmed_fraud": {"closed", "investigating"},
    "false_positive": {"closed", "investigating"},
    "closed": {"investigating"},
}
NEEDS_NOTE = {"confirmed_fraud", "false_positive", "closed"}

SELECT = """
SELECT a.*, t.transaction_date, t.transaction_time, t.transaction_amount, t.transaction_type, t.sender_id, t.receiver_id,
       t.device_id, t.ip, s.full_name AS assignee_name
FROM alert a JOIN "transaction" t ON t.transaction_id = a.transaction_id
LEFT JOIN staff_account s ON s.account_id = a.assigned_to
"""
SORTS = {"detected_at": "a.detected_at", "score": "a.risk_score", "amount": "t.transaction_amount",
         "status": "a.status", "updated_at": "a.updated_at"}


def _ser(r) -> dict:
    d = dict(r)
    d["triggered_rules"] = json.loads(d["triggered_rules"])
    d["transaction_amount"] = cents_to_amount(d["transaction_amount"])
    d["allowed_transitions"] = sorted(TRANSITIONS[d["status"]])
    return d


def list_alerts(conn, args, bank: str | None = None) -> dict:
    page, size = page_params(args)
    where, params = [], []
    if bank:
        where.append(TX_CLAUSE)
        params.append(bank)
    if args.get("status") == "open":
        where.append("a.status IN ('new','investigating','escalated')")
    elif args.get("status") in ALERT_STATUSES:
        where.append("a.status = ?")
        params.append(args["status"])
    if args.get("level") in ("medium", "high", "critical"):
        where.append("a.risk_level = ?")
        params.append(args["level"])
    if args.get("rule"):
        where.append("a.triggered_rules LIKE ?")
        params.append(f'%"rule": "{args["rule"].replace(chr(34), "")}"%')
    if args.get("assigned") == "me" and args.get("_me"):
        where.append("a.assigned_to = ?")
        params.append(args["_me"])
    elif args.get("assigned") == "none":
        where.append("a.assigned_to IS NULL")
    if args.get("q"):
        if privacy.on():
            where.append("a.transaction_id LIKE ?")
            params.append(f"%{args['q'].strip()}%")
        else:
            where.append("(a.transaction_id LIKE ? OR t.sender_id LIKE ? OR t.receiver_id LIKE ?)")
            params += [f"%{args['q'].strip()}%"] * 3
    v = Validator(dict(args)).date("date_from").date("date_to").check()
    if v.get("date_from"):
        where.append("substr(a.detected_at,1,10) >= ?")
        params.append(v["date_from"])
    if v.get("date_to"):
        where.append("substr(a.detected_at,1,10) <= ?")
        params.append(v["date_to"])
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM ({SELECT} {clause})", params).fetchone()[0]
    rows = conn.execute(f"{SELECT} {clause} ORDER BY {sort_param(args, SORTS, '-detected_at')}, a.alert_id DESC LIMIT ? OFFSET ?",
                        params + [size, (page - 1) * size]).fetchall()
    if bank:
        counts = {r["status"]: r["c"] for r in conn.execute(
            f'SELECT a.status, COUNT(*) c FROM alert a JOIN "transaction" t ON t.transaction_id = a.transaction_id '
            f'WHERE {TX_CLAUSE} GROUP BY a.status', (bank,))}  # noqa: S608
    else:
        counts = {r["status"]: r["c"] for r in conn.execute("SELECT status, COUNT(*) c FROM alert GROUP BY status")}
    items = [_ser(r) for r in rows]
    if privacy.on():
        items = [privacy.redact_alert(conn, d) for d in items]
    return {"items": items, "total": total, "page": page, "page_size": size, "status_counts": counts}


def get_alert(conn, alert_id: int) -> dict:
    r = conn.execute(SELECT + " WHERE a.alert_id = ?", (alert_id,)).fetchone()
    if r is None:
        raise not_found("Alert")
    d = _ser(r)
    d["events"] = [dict(e) for e in conn.execute(
        """SELECT e.*, s.full_name AS actor FROM alert_event e LEFT JOIN staff_account s ON s.account_id = e.account_id
           WHERE e.alert_id = ? ORDER BY e.event_id""", (alert_id,))]
    return privacy.redact_alert(conn, d) if privacy.on() else d


def _assignee_allowed(conn, alert_id: int, assignee: int, caller_bank: str | None) -> bool:
    """The assignee must be an active analyst/administrator able to open this alert: platform
    staff, or staff of a bank on one side of the transaction. Bank staff assign within their bank."""
    r = conn.execute("SELECT bank_id FROM staff_account WHERE account_id = ? AND is_active = 1 AND role IN ('admin','analyst')",
                     (assignee,)).fetchone()
    if r is None:
        return False
    if caller_bank and r["bank_id"] != caller_bank:
        return False
    if r["bank_id"] is None:
        return True
    return conn.execute(
        """SELECT 1 FROM alert a JOIN "transaction" t ON t.transaction_id = a.transaction_id
           JOIN "user" u ON u.user_id IN (t.sender_id, t.receiver_id) WHERE a.alert_id = ? AND u.bank_id = ?""",
        (alert_id, r["bank_id"])).fetchone() is not None


def update_alert(conn, alert_id: int, data: dict, account_id: int, caller_bank: str | None = None) -> dict:
    cur = conn.execute("SELECT status, assigned_to, resolution_notes FROM alert WHERE alert_id = ?", (alert_id,)).fetchone()
    if cur is None:
        raise not_found("Alert")
    v = Validator(data).choice("status", ALERT_STATUSES).text("note", max_len=2000)
    if "assigned_to" in (data or {}):
        a = data.get("assigned_to")
        if a is not None and (isinstance(a, bool) or not isinstance(a, int)):
            v.errors["assigned_to"] = "Must be a staff account id or null."
    o = v.check()
    now = iso(now_utc())
    new_status = o.get("status")
    with atomic(conn):
        if new_status and new_status != cur["status"]:
            if new_status not in TRANSITIONS[cur["status"]]:
                raise bad_request(f"Cannot move an alert from {cur['status']} to {new_status}.",
                                  {"status": "Transition not allowed."})
            if new_status in NEEDS_NOTE and not o.get("note"):
                raise bad_request("A resolution note is required for this status.", {"note": "Explain the decision."})
            conn.execute("UPDATE alert SET status=?, updated_at=? WHERE alert_id=?", (new_status, now, alert_id))
            conn.execute("INSERT INTO alert_event(alert_id, account_id, event_type, from_value, to_value, note, created_at) VALUES (?,?,?,?,?,?,?)",
                         (alert_id, account_id, "status_changed", cur["status"], new_status, o.get("note"), now))
            if new_status in NEEDS_NOTE:
                conn.execute("UPDATE alert SET resolution_notes=? WHERE alert_id=?", (o["note"], alert_id))
        elif o.get("note"):
            conn.execute("INSERT INTO alert_event(alert_id, account_id, event_type, note, created_at) VALUES (?,?,?,?,?)",
                         (alert_id, account_id, "note", o["note"], now))
            conn.execute("UPDATE alert SET updated_at=? WHERE alert_id=?", (now, alert_id))
        if "assigned_to" in (data or {}):
            a = data.get("assigned_to")
            # Same answer whether the id does not exist or belongs to someone who may not see the alert.
            if a is not None and not _assignee_allowed(conn, alert_id, a, caller_bank):
                raise bad_request("Assignee must be an active analyst or administrator.", {"assigned_to": "Invalid assignee."})
            if a != cur["assigned_to"]:
                conn.execute("UPDATE alert SET assigned_to=?, updated_at=? WHERE alert_id=?", (a, now, alert_id))
                conn.execute("INSERT INTO alert_event(alert_id, account_id, event_type, from_value, to_value, created_at) VALUES (?,?,?,?,?,?)",
                             (alert_id, account_id, "assigned", None if cur["assigned_to"] is None else str(cur["assigned_to"]),
                              None if a is None else str(a), now))
    return get_alert(conn, alert_id)
