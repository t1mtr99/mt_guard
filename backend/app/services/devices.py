"""DEVICE registry (data_types.docx): device_id INT PK, device_IP (IP address), device_location.

TRANSACTION.device_id is a foreign key to it (ON DELETE RESTRICT). Transactions also keep
device_ref, the identifier as the channel recorded it (e.g. the portal's browser id).
"""
from __future__ import annotations

import ipaddress

from ..db import atomic
from ..errors import ApiError, bad_request, conflict, not_found
from ..validation import Validator, page_params, sort_param

MAX_DEVICE_ID = 2**53 - 1  # safe integer in JavaScript too

SORTS = {"id": "d.device_id", "tx": "tx_count", "senders": "distinct_senders", "last_seen": "last_seen",
         "flagged": "flagged", "location": "d.device_location"}

_STATS = """SELECT d.device_id, d.device_IP AS device_ip, d.device_location,
                   COUNT(t.transaction_id) tx_count, COUNT(DISTINCT t.sender_id) distinct_senders,
                   COUNT(DISTINCT t.receiver_id) distinct_receivers,
                   MIN(t.transaction_date || ' ' || t.transaction_time) first_seen,
                   MAX(t.transaction_date || ' ' || t.transaction_time) last_seen,
                   SUM(CASE WHEN ra.risk_level IN ('medium','high','critical') THEN 1 ELSE 0 END) flagged
            FROM device d
            LEFT JOIN "transaction" t ON t.device_id = d.device_id
            LEFT JOIN risk_assessment ra ON ra.transaction_id = t.transaction_id"""


def normalize_ip(value) -> str | None:
    """Canonical text form of an IPv4 / IPv6 address, or None when invalid."""
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def parse_device_id(value) -> int | None:
    """Positive integer, given as a number or as digits. Booleans, decimals and signs are refused."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        n = value
    elif isinstance(value, str) and value.strip().isdigit() and len(value.strip()) <= 16:
        n = int(value.strip())
    else:
        return None
    return n if 0 < n <= MAX_DEVICE_ID else None


def validate(data, *, creating: bool) -> dict:
    if not isinstance(data, dict):
        raise bad_request("Request body must be a JSON object.")
    v = Validator(data).text("device_location", required=True, min_len=1, max_len=120)
    errors = {}
    out = {}
    if creating:
        did = parse_device_id(data.get("device_id"))
        if did is None:
            errors["device_id"] = "A positive whole number is required."
        out["device_id"] = did
    raw_ip = data.get("device_IP", data.get("device_ip"))
    ip = normalize_ip(raw_ip)
    if raw_ip in (None, ""):
        errors["device_IP"] = "Required."
    elif ip is None:
        errors["device_IP"] = "Not a valid IPv4 or IPv6 address."
    try:
        o = v.check()
    except ApiError as e:
        errors.update(e.fields or {})
        o = {}
    if errors:
        raise bad_request("Some fields are invalid.", errors)
    out["device_IP"] = ip
    out["device_location"] = o["device_location"]
    return out


def exists(conn, device_id: int) -> bool:
    return conn.execute("SELECT 1 FROM device WHERE device_id = ?", (device_id,)).fetchone() is not None


def list_devices(conn, args) -> dict:
    page, size = page_params(args)
    where, params = [], []
    q = (args.get("q") or "").strip()
    if q:
        did = parse_device_id(q)
        if did is not None:  # exact id, or an IP / location containing these digits
            where.append("(d.device_id = ? OR d.device_IP LIKE ? OR d.device_location LIKE ?)")
            params += [did, f"%{q}%", f"%{q}%"]
        else:
            where.append("(d.device_IP LIKE ? OR d.device_location LIKE ?)")
            params += [f"%{q}%", f"%{q}%"]
    if args.get("device_id"):
        did = parse_device_id(args["device_id"])
        if did is None:
            raise bad_request("Invalid device id.", {"device_id": "A positive whole number."})
        where.append("d.device_id = ?")
        params.append(did)
    if args.get("ip"):
        where.append("d.device_IP LIKE ?")
        params.append(f"%{args['ip'].strip()}%")
    if args.get("location"):
        where.append("d.device_location LIKE ?")
        params.append(f"%{args['location'].strip()}%")
    having = " HAVING COUNT(DISTINCT t.sender_id) > 1" if args.get("shared") == "true" else ""
    base = f"{_STATS} {('WHERE ' + ' AND '.join(where)) if where else ''} GROUP BY d.device_id{having}"
    total = conn.execute(f"SELECT COUNT(*) FROM ({base})", params).fetchone()[0]  # noqa: S608 (fixed fragments)
    rows = conn.execute(f"{base} ORDER BY {sort_param(args, SORTS, '-last_seen')}, d.device_id LIMIT ? OFFSET ?",  # noqa: S608
                        params + [size, (page - 1) * size]).fetchall()
    unregistered = conn.execute(
        'SELECT COUNT(DISTINCT device_ref) FROM "transaction" WHERE device_id IS NULL AND device_ref IS NOT NULL').fetchone()[0]
    return {"items": [_public(r) for r in rows], "total": total, "page": page, "page_size": size,
            "unregistered_identifiers": unregistered}


def _public(r) -> dict:
    d = dict(r)
    d["key"] = d["device_id"]  # the intelligence views address devices by "key"
    d["flagged"] = d["flagged"] or 0
    return d


def get_device(conn, device_id: int) -> dict:
    r = conn.execute(f"{_STATS} WHERE d.device_id = ? GROUP BY d.device_id", (device_id,)).fetchone()  # noqa: S608
    if r is None:
        raise not_found("Device")
    out = _public(r)
    out["users"] = [dict(x) for x in conn.execute(
        """SELECT t.sender_id user_id, CASE WHEN p.user_id IS NOT NULL THEN 'P' WHEN o.user_id IS NOT NULL THEN 'ORG' END AS user_type,
                  COALESCE(CASE WHEN p.user_id IS NOT NULL THEN p.first_name || ' ' || p.last_name ELSE o.commercial_name END, u.user_id) name,
                  COUNT(*) tx_count, MIN(t.transaction_date || ' ' || t.transaction_time) first_seen,
                  MAX(t.transaction_date || ' ' || t.transaction_time) last_seen
           FROM "transaction" t JOIN "user" u ON u.user_id = t.sender_id
           LEFT JOIN p_user p ON p.user_id = u.user_id LEFT JOIN org_user o ON o.user_id = u.user_id
           WHERE t.device_id = ? GROUP BY t.sender_id ORDER BY last_seen DESC""", (device_id,))]
    out["related"] = [dict(x) for x in conn.execute(
        """SELECT ip AS key, COUNT(*) tx_count FROM "transaction" WHERE device_id = ? AND ip IS NOT NULL
           GROUP BY ip ORDER BY tx_count DESC LIMIT 50""", (device_id,))]
    out["kind"] = "device"
    return out


def create_device(conn, data) -> int:
    o = validate(data, creating=True)
    if exists(conn, o["device_id"]):
        raise conflict("A device with this id already exists.", {"device_id": "Already exists."})
    with atomic(conn):
        conn.execute("INSERT INTO device(device_id, device_IP, device_location) VALUES (?,?,?)",
                     (o["device_id"], o["device_IP"], o["device_location"]))
    return o["device_id"]


def update_device(conn, device_id: int, data) -> dict:
    if not exists(conn, device_id):
        raise not_found("Device")
    if isinstance(data, dict) and "device_id" in data and parse_device_id(data["device_id"]) != device_id:
        raise bad_request("A device id cannot change.", {"device_id": "Cannot be changed."})
    o = validate(data, creating=False)
    before = dict(conn.execute("SELECT device_IP AS device_ip, device_location FROM device WHERE device_id = ?", (device_id,)).fetchone())
    with atomic(conn):
        conn.execute("UPDATE device SET device_IP = ?, device_location = ? WHERE device_id = ?",
                     (o["device_IP"], o["device_location"], device_id))
    return {"before": before, "after": {"device_ip": o["device_IP"], "device_location": o["device_location"]}}


def delete_device(conn, device_id: int) -> None:
    if not exists(conn, device_id):
        raise not_found("Device")
    n = conn.execute('SELECT COUNT(*) FROM "transaction" WHERE device_id = ?', (device_id,)).fetchone()[0]
    if n:
        raise ApiError(409, "device_in_use",
                       f"This device is linked to {n} transaction(s) and cannot be deleted. Transactions are never deleted, "
                       "so the device stays as their evidence.", {"transactions": str(n)})
    with atomic(conn):
        conn.execute("DELETE FROM device WHERE device_id = ?", (device_id,))


# ------------------------------------------------------------------ identifiers without a device

def unregistered(conn, args) -> dict:
    """Identifiers recorded on transactions (device_ref) that are not linked to a DEVICE row,
    with the last IP and location seen, so an administrator can register them."""
    page, size = page_params(args)
    base = """SELECT t.device_ref ref, COUNT(*) tx_count, COUNT(DISTINCT t.sender_id) distinct_senders,
                     MAX(t.transaction_date || ' ' || t.transaction_time) last_seen,
                     (SELECT t2.ip FROM "transaction" t2 WHERE t2.device_ref = t.device_ref AND t2.ip IS NOT NULL
                      ORDER BY t2.transaction_date DESC, t2.transaction_time DESC LIMIT 1) last_ip,
                     (SELECT t3.transaction_location FROM "transaction" t3 WHERE t3.device_ref = t.device_ref
                      AND t3.transaction_location IS NOT NULL ORDER BY t3.transaction_date DESC LIMIT 1) last_location
              FROM "transaction" t WHERE t.device_id IS NULL AND t.device_ref IS NOT NULL GROUP BY t.device_ref"""
    total = conn.execute(f"SELECT COUNT(*) FROM ({base})").fetchone()[0]  # noqa: S608
    rows = conn.execute(f"{base} ORDER BY tx_count DESC, ref LIMIT ? OFFSET ?", (size, (page - 1) * size)).fetchall()  # noqa: S608
    return {"items": [dict(r) for r in rows], "total": total, "page": page, "page_size": size}


def register_ref(conn, ref: str, data) -> dict:
    """Create a device for an identifier recorded on transactions and link those transactions.
    Only fills empty links; an existing link is never replaced."""
    if not isinstance(ref, str) or not ref or len(ref) > 128:
        raise bad_request("Invalid identifier.")
    if not conn.execute('SELECT 1 FROM "transaction" WHERE device_ref = ? AND device_id IS NULL LIMIT 1', (ref,)).fetchone():
        raise not_found("Unregistered identifier")
    with atomic(conn):
        if isinstance(data, dict) and data.get("device_id") not in (None, ""):
            did = create_device(conn, data)
        else:
            o = validate(data, creating=False)
            did = conn.execute("INSERT INTO device(device_IP, device_location) VALUES (?,?)",
                               (o["device_IP"], o["device_location"])).lastrowid
        n = conn.execute('UPDATE "transaction" SET device_id = ? WHERE device_ref = ? AND device_id IS NULL', (did, ref)).rowcount
    return {"device_id": did, "linked_transactions": n}


def resolve_channel_device(conn, ref: str | None, ip: str | None, location: str | None) -> int | None:
    """Device for a channel identifier (portal browser): the one already linked to this identifier,
    else a new DEVICE row from the request's IP and the payment location. None when the IP is
    unknown (a device cannot exist without one)."""
    if not ref:
        return None
    row = conn.execute('SELECT device_id FROM "transaction" WHERE device_ref = ? AND device_id IS NOT NULL '
                       "ORDER BY rowid DESC LIMIT 1", (ref,)).fetchone()
    if row:
        return row[0]
    ip_n = normalize_ip(ip) if ip else None
    if not ip_n or not isinstance(location, str) or not location.strip():
        return None
    return conn.execute("INSERT INTO device(device_IP, device_location) VALUES (?,?)", (ip_n, location.strip()[:120])).lastrowid
