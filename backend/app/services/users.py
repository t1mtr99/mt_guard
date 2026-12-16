"""USER / P_USER / ORG_USER with exclusive specialization.

USER has no type column: a user is a person when it has a P_USER row and an organization when it
has an ORG_USER row (never both, enforced by triggers). Without either it is "details missing"."""
from __future__ import annotations

import re
import secrets

from .. import privacy
from ..db import atomic
from ..errors import bad_request, conflict, not_found
from ..security import mask
from ..validation import Validator, cents_to_amount, page_params, sort_param

BASE_SELECT = """
SELECT u.user_id, CASE WHEN p.user_id IS NOT NULL THEN 'P' WHEN o.user_id IS NOT NULL THEN 'ORG' END AS user_type,
       u.bank_id, u.bank_account_number, u.phone_number, u.email, u.created_at,
       u.avg_transaction_amount_ref, u.transaction_rate_per_day_ref,
       p.first_name, p.last_name, p.id_number, p.residence,
       o.tax_id_number, o.commercial_name, o.legal_form, lf.label AS legal_form_label, o.location
FROM "user" u
LEFT JOIN p_user p ON p.user_id = u.user_id
LEFT JOIN org_user o ON o.user_id = u.user_id
LEFT JOIN legal_form lf ON lf.code = o.legal_form
"""

SORTS = {"user_id": "u.user_id", "name": "display_name COLLATE NOCASE", "created_at": "u.created_at",
         "user_type": "user_type", "tx_count": "tx_count"}

TYPE_SQL = "CASE WHEN EXISTS (SELECT 1 FROM p_user WHERE user_id = {c}) THEN 'P' " \
           "WHEN EXISTS (SELECT 1 FROM org_user WHERE user_id = {c}) THEN 'ORG' END"


def type_sql(column: str) -> str:
    """SQL expression giving 'P', 'ORG' or NULL for a user_id column (from the specialisation tables)."""
    return "(" + TYPE_SQL.format(c=column) + ")"


def display_name(r) -> str:
    if r["user_type"] == "P":
        name = f"{r['first_name'] or ''} {r['last_name'] or ''}".strip()
    else:
        name = r["commercial_name"] or ""
    return name or r["user_id"]  # a USER imported before its P_USER / ORG_USER details


def locations(conn, user_id: str) -> list[str]:
    return [r["location"] for r in conn.execute(
        "SELECT location FROM user_usual_location WHERE user_id = ? ORDER BY position", (user_id,))]


def serialize(r, locs: list[str] | None, sensitive: bool) -> dict:
    m = (lambda v: v) if sensitive else mask
    out = {
        "user_id": r["user_id"], "user_type": r["user_type"], "display_name": display_name(r),
        "bank_id": r["bank_id"] if "bank_id" in r.keys() else None,
        "bank_account_number": m(r["bank_account_number"]),
        "phone_number": r["phone_number"] if sensitive else mask(r["phone_number"], 3),
        "email": r["email"] if sensitive else (None if not r["email"] else r["email"][0] + "•••@" + r["email"].split("@")[-1]),
        "created_at": r["created_at"],
    }
    if locs is not None:
        out["usual_locations"] = locs
    if r["user_type"] == "P":
        out["person"] = {"first_name": r["first_name"], "last_name": r["last_name"],
                         "id_number": m(r["id_number"]), "residence": r["residence"]}
    elif r["user_type"] == "ORG":
        out["organization"] = {"tax_id_number": m(r["tax_id_number"]), "commercial_name": r["commercial_name"],
                               "legal_form": {"code": r["legal_form"], "label": r["legal_form_label"]},
                               "location": r["location"]}
    keys = r.keys()
    out["details_complete"] = r["user_type"] is not None
    if "avg_transaction_amount_ref" in keys:  # reference values supplied with the official USER attributes
        out["reference_profile"] = {
            "avg_transaction_amount": cents_to_amount(r["avg_transaction_amount_ref"]) if r["avg_transaction_amount_ref"] is not None else None,
            "transaction_rate_per_day": r["transaction_rate_per_day_ref"]}
    if "tx_count" in keys:
        out["tx_count"] = r["tx_count"]
    return out


def list_users(conn, args, sensitive: bool, bank: str | None = None) -> dict:
    page, size = page_params(args)
    where, params = [], []
    if privacy.on():  # businesses only; persons are counted in the bank console, never listed with their details
        where.append("o.user_id IS NOT NULL")
    if bank:
        where.append("u.bank_id = ?")
        params.append(bank)
    q = (args.get("q") or "").strip()
    if q:
        like = f"%{q}%"
        # Exact account / ID / NIF lookups go through lookup_identifier (POST), so these
        # numbers never appear in URLs or access logs (finding F7).
        where.append("(u.user_id LIKE ? OR p.first_name LIKE ? OR p.last_name LIKE ? OR o.commercial_name LIKE ?"
                     " OR (p.first_name || ' ' || p.last_name) LIKE ?)")
        params += [like] * 5
    utype = args.get("user_type")
    if utype == "P":
        where.append("p.user_id IS NOT NULL")
    elif utype == "ORG":
        where.append("o.user_id IS NOT NULL")
    elif utype == "none":
        where.append("p.user_id IS NULL AND o.user_id IS NULL")
    if args.get("legal_form"):
        where.append("o.legal_form = ?")
        params.append(args["legal_form"])
    if args.get("location"):
        where.append("EXISTS (SELECT 1 FROM user_usual_location l WHERE l.user_id = u.user_id AND l.location LIKE ?)")
        params.append(f"%{args['location']}%")
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM ({BASE_SELECT} {clause})", params).fetchone()[0]
    order = sort_param(args, SORTS, "-created_at")
    rows = conn.execute(
        f"""SELECT * FROM (
              SELECT b.*, COALESCE(CASE b.user_type WHEN 'P' THEN b.first_name || ' ' || b.last_name ELSE b.commercial_name END, b.user_id) AS display_name,
                     (SELECT COUNT(*) FROM "transaction" t WHERE t.sender_id = b.user_id OR t.receiver_id = b.user_id) AS tx_count
              FROM ({BASE_SELECT} {clause}) b) u
            ORDER BY {order} LIMIT ? OFFSET ?""",
        params + [size, (page - 1) * size],
    ).fetchall()
    return {"items": [serialize(r, None, sensitive) for r in rows], "total": total, "page": page, "page_size": size}


def lookup_identifier(conn, identifier: str) -> list[str]:
    """Exact match on bank account, national ID number or NIF. Returns user ids."""
    ident = (identifier or "").strip()
    if len(ident) < 4 or len(ident) > 34:
        raise bad_request("Enter a full account number, ID number or NIF.", {"identifier": "4–34 characters."})
    return [r[0] for r in conn.execute(
        """SELECT u.user_id FROM "user" u LEFT JOIN p_user p ON p.user_id = u.user_id LEFT JOIN org_user o ON o.user_id = u.user_id
           WHERE u.bank_account_number = ? OR p.id_number = ? OR o.tax_id_number = ? OR u.email = ? COLLATE NOCASE OR u.phone_number = ?""",
        (ident, ident, ident, ident, ident))]


def portal_account(conn, user_id: str) -> dict | None:
    r = conn.execute("SELECT login_email, is_active, last_login_at, created_at FROM customer_credential WHERE user_id = ?",
                     (user_id,)).fetchone()
    if r is None:
        return None
    sessions = conn.execute("SELECT COUNT(*) FROM customer_session WHERE user_id = ?", (user_id,)).fetchone()[0]
    payments = conn.execute("SELECT COUNT(*) FROM portal_payment WHERE user_id = ?", (user_id,)).fetchone()[0]
    return {"login_email": r["login_email"], "is_active": bool(r["is_active"]), "last_login_at": r["last_login_at"],
            "registered_at": r["created_at"], "active_sessions": sessions, "portal_payments": payments}


def get_row(conn, user_id: str):
    r = conn.execute(BASE_SELECT + " WHERE u.user_id = ?", (user_id,)).fetchone()
    if r is None:
        raise not_found("User")
    return r


def indicators(conn, user_id: str) -> dict:
    """Calculated indicators of the MCD (never stored)."""
    s = conn.execute(
        """SELECT COUNT(*) n, AVG(transaction_amount) avg_a, MAX(transaction_amount) max_a, MIN(transaction_amount) min_a,
                  SUM(transaction_amount) total, COUNT(DISTINCT transaction_date) days, COUNT(DISTINCT receiver_id) recips,
                  COUNT(DISTINCT COALESCE('d' || device_id, 'r' || device_ref)) devices, COUNT(DISTINCT ip) ips
           FROM "transaction" WHERE sender_id = ?""", (user_id,)).fetchone()
    r = conn.execute("""SELECT COUNT(*) n, COALESCE(SUM(transaction_amount),0) total FROM "transaction" WHERE receiver_id = ?""",
                     (user_id,)).fetchone()
    busiest = conn.execute(
        """SELECT transaction_date d, COUNT(*) c, SUM(transaction_amount) s FROM "transaction" WHERE sender_id = ?
           GROUP BY transaction_date ORDER BY c DESC, d DESC LIMIT 1""", (user_id,)).fetchone()
    hours = conn.execute(
        """SELECT CAST(substr(transaction_time,1,2) AS INTEGER) h, COUNT(*) c FROM "transaction" WHERE sender_id = ? GROUP BY h ORDER BY h""",
        (user_id,)).fetchall()
    return {
        "sent_count": s["n"], "received_count": r["n"],
        "avg_transaction_amount": cents_to_amount(round(s["avg_a"])) if s["avg_a"] is not None else None,
        "transaction_rate_per_day": round(s["n"] / s["days"], 2) if s["days"] else None,
        "max_amount": cents_to_amount(s["max_a"]), "min_amount": cents_to_amount(s["min_a"]),
        "total_sent": cents_to_amount(s["total"] or 0), "total_received": cents_to_amount(r["total"]),
        "distinct_recipients": s["recips"], "distinct_devices": s["devices"], "distinct_ips": s["ips"],
        "busiest_day": None if not busiest else {"date": busiest["d"], "count": busiest["c"], "total": cents_to_amount(busiest["s"])},
        "hour_profile": [{"hour": h["h"], "count": h["c"]} for h in hours],
    }


def get_user(conn, user_id: str, sensitive: bool) -> dict:
    r = get_row(conn, user_id)
    out = serialize(r, locations(conn, user_id), sensitive)
    out["indicators"] = indicators(conn, user_id)
    portal = portal_account(conn, user_id)
    out["portal"] = None if portal is None else (portal if sensitive else {"is_active": portal["is_active"]})
    out["devices"] = [dict(x) for x in conn.execute(
        """SELECT t.device_id, MAX(t.device_ref) device_ref, d.device_IP AS device_ip, d.device_location, COUNT(*) tx_count,
                  MIN(t.transaction_date || ' ' || t.transaction_time) first_seen,
                  MAX(t.transaction_date || ' ' || t.transaction_time) last_seen
           FROM "transaction" t LEFT JOIN device d ON d.device_id = t.device_id
           WHERE t.sender_id = ? AND (t.device_id IS NOT NULL OR t.device_ref IS NOT NULL)
           GROUP BY COALESCE('d' || t.device_id, 'r' || t.device_ref) ORDER BY last_seen DESC""",
        (user_id,))]
    out["ips"] = [dict(x) for x in conn.execute(
        """SELECT ip, COUNT(*) tx_count, MAX(transaction_date || ' ' || transaction_time) last_seen
           FROM "transaction" WHERE sender_id = ? AND ip IS NOT NULL GROUP BY ip ORDER BY last_seen DESC""", (user_id,))]
    out["open_alerts"] = conn.execute(
        """SELECT COUNT(*) FROM alert a JOIN "transaction" t ON t.transaction_id = a.transaction_id
           WHERE (t.sender_id = ? OR t.receiver_id = ?) AND a.status IN ('new','investigating','escalated')""",
        (user_id, user_id)).fetchone()[0]
    return out


def _validate(conn, data: dict, utype: str, creating: bool) -> dict:
    v = Validator(data)
    if creating:
        v.identifier("user_id")
    v.text("bank_account_number", required=True, min_len=4, max_len=34)
    v.phone("phone_number").email("email").usual_location()
    sub = data.get("person" if utype == "P" else "organization")
    if not isinstance(sub, dict):
        raise bad_request("Profile details are required.", {"person" if utype == "P" else "organization": "Required."})
    sv = Validator(sub)
    if utype == "P":
        sv.text("first_name", required=True, max_len=80).text("last_name", required=True, max_len=80)
        sv.text("id_number", required=True, min_len=4, max_len=32).text("residence", max_len=160)
    else:
        sv.text("tax_id_number", required=True, min_len=4, max_len=32).text("commercial_name", required=True, max_len=160)
        lf = sub.get("legal_form")
        if isinstance(lf, dict):
            lf = lf.get("code")
        sub = {**sub, "legal_form": lf}
        sv.data = sub
        sv.text("legal_form", required=True, max_len=20).text("location", max_len=160)
    errors = {**v.errors, **{f"{'person' if utype == 'P' else 'organization'}.{k}": e for k, e in sv.errors.items()}}
    if errors:
        raise bad_request("Some fields are invalid.", errors)
    out = v.out
    out["sub"] = sv.out
    if utype == "ORG" and not conn.execute("SELECT 1 FROM legal_form WHERE code = ?", (sv.out["legal_form"],)).fetchone():
        raise bad_request("Unknown legal form.", {"organization.legal_form": "Choose a legal form defined in Settings."})
    return out


def _write_locations(conn, user_id: str, locs: list[str]) -> None:
    conn.execute("DELETE FROM user_usual_location WHERE user_id = ?", (user_id,))
    conn.executemany("INSERT INTO user_usual_location(user_id, position, location) VALUES (?,?,?)",
                     [(user_id, i, loc) for i, loc in enumerate(locs)])


def create_user(conn, data: dict, bank: str | None = None) -> str:
    if not isinstance(data, dict):
        raise bad_request("Request body must be a JSON object.")
    bank_id = bank or (data.get("bank_id") or None)  # bank staff always create in their own bank
    if bank_id is not None and (not isinstance(bank_id, str) or
                                not conn.execute("SELECT 1 FROM bank WHERE bank_id = ? AND is_active = 1", (bank_id,)).fetchone()):
        raise bad_request("Unknown bank.", {"bank_id": "Unknown or inactive bank."})
    if "person" in data and "organization" in data:
        raise bad_request("A user is either a person or an organization, not both.")
    if isinstance(data.get("person"), dict):
        utype = "P"
    elif isinstance(data.get("organization"), dict):
        utype = "ORG"
    else:
        raise bad_request("Person or organization details are required.", {"person": "Required (or organization)."})
    v = _validate(conn, data, utype, creating=True)
    user_id = v.get("user_id") or ("U" + secrets.token_hex(5).upper())
    s = v["sub"]
    with atomic(conn):
        conn.execute('INSERT INTO "user"(user_id, bank_account_number, phone_number, email, bank_id) VALUES (?,?,?,?,?)',
                     (user_id, v["bank_account_number"], v["phone_number"], v["email"], bank_id))
        if utype == "P":
            conn.execute("INSERT INTO p_user(user_id, first_name, last_name, id_number, residence) VALUES (?,?,?,?,?)",
                         (user_id, s["first_name"], s["last_name"], s["id_number"], s["residence"]))
        else:
            conn.execute("INSERT INTO org_user(user_id, tax_id_number, commercial_name, legal_form, location) VALUES (?,?,?,?,?)",
                         (user_id, s["tax_id_number"], s["commercial_name"], s["legal_form"], s["location"]))
        _write_locations(conn, user_id, v["usual_locations"])
    return user_id


def update_user(conn, user_id: str, data: dict) -> None:
    r = get_row(conn, user_id)
    if not isinstance(data, dict):
        raise bad_request("Request body must be a JSON object.")
    utype = r["user_type"]
    if utype is None:
        raise bad_request("This user has no person or organization details yet. Import its P_USER or ORG_USER row first.")
    if ("person" if utype == "ORG" else "organization") in data:
        raise bad_request("A user cannot change between person and organization.", {"user_type": "Cannot be changed."})
    v = _validate(conn, data, utype, creating=False)
    s = v["sub"]
    with atomic(conn):
        conn.execute('UPDATE "user" SET bank_account_number=?, phone_number=?, email=? WHERE user_id=?',
                     (v["bank_account_number"], v["phone_number"], v["email"], user_id))
        if utype == "P":
            conn.execute("UPDATE p_user SET first_name=?, last_name=?, id_number=?, residence=? WHERE user_id=?",
                         (s["first_name"], s["last_name"], s["id_number"], s["residence"], user_id))
        else:
            conn.execute("UPDATE org_user SET tax_id_number=?, commercial_name=?, legal_form=?, location=? WHERE user_id=?",
                         (s["tax_id_number"], s["commercial_name"], s["legal_form"], s["location"], user_id))
        _write_locations(conn, user_id, v["usual_locations"])


def delete_user(conn, user_id: str) -> None:
    get_row(conn, user_id)
    n = conn.execute('SELECT COUNT(*) FROM "transaction" WHERE sender_id = ? OR receiver_id = ?', (user_id, user_id)).fetchone()[0]
    if n:
        raise conflict(f"This user appears in {n} transaction(s) and cannot be deleted.")
    with atomic(conn):
        conn.execute('DELETE FROM "user" WHERE user_id = ?', (user_id,))


def type_of(conn, user_id: str) -> str | None:
    """'P' (has a P_USER row), 'ORG' (has an ORG_USER row) or None."""
    if conn.execute("SELECT 1 FROM p_user WHERE user_id = ?", (user_id,)).fetchone():
        return "P"
    if conn.execute("SELECT 1 FROM org_user WHERE user_id = ?", (user_id,)).fetchone():
        return "ORG"
    return None


# ------------------------------------------------------------------ official-schema import (USER / P_USER / ORG_USER)
# Official schema: USER(bank_acount_nuber PK, ...), P_USER(NIN PK, ..., user_id FK), ORG_USER(NIF PK, ..., user_id FK).
# The database keeps user_id as its key; an imported USER takes its bank account number as user_id,
# so references written with the account number resolve directly. NIN, NIF and the account number
# are UNIQUE in the database, which gives them the primary-key guarantee of the official schema.

def resolve_user(conn, ref) -> str | None:
    """user_id for a reference given as a user_id or as a bank account number."""
    if not isinstance(ref, str) or not ref.strip():
        return None
    ref = ref.strip()
    r = conn.execute('SELECT user_id FROM "user" WHERE user_id = ?', (ref,)).fetchone()
    if r is None:
        r = conn.execute('SELECT user_id FROM "user" WHERE bank_account_number = ?', (ref,)).fetchone()
    return r[0] if r else None


def _rate(raw):
    if raw in (None, ""):
        return None, None
    try:
        from decimal import Decimal, InvalidOperation
        d = Decimal(str(raw).strip().replace(",", "."))
    except (InvalidOperation, ValueError):
        return None, "A number of transactions per day (e.g. 2.5)."
    if not d.is_finite() or d < 0 or d > 1_000_000:
        return None, "A number of transactions per day between 0 and 1000000."
    return float(d), None


def create_user_record(conn, data: dict, bank: str | None = None) -> str:
    """USER row only (the person or organization details come from the P_USER / ORG_USER import)."""
    from ..validation import parse_money
    errors = {}
    v = Validator(data).identifier("user_id").text("bank_account_number", required=True, min_len=4, max_len=34,
                                                   pattern=re.compile(r"^[0-9A-Za-z]+$"), label="account number (letters and digits)")
    v.phone("phone_number").email("email").usual_location()
    errors.update(v.errors)
    avg = None
    if data.get("avg_transaction_amount") not in (None, ""):
        avg = parse_money(data["avg_transaction_amount"])
        if avg is None or avg < 0:
            errors["avg_transaction_amount"] = "An amount in DZD (e.g. 2500.00), 0 or more."
    rate, rate_err = _rate(data.get("transaction_rate_per_day"))
    if rate_err:
        errors["transaction_rate_per_day"] = rate_err
    if errors:
        raise bad_request("Some fields are invalid.", errors)
    o = v.out
    user_id = o.get("user_id") or o["bank_account_number"]
    if conn.execute('SELECT 1 FROM "user" WHERE user_id = ? OR bank_account_number = ?', (user_id, o["bank_account_number"])).fetchone():
        raise conflict("A user with this bank account number already exists.", {"bank_acount_nuber": "Already exists."})
    with atomic(conn):
        conn.execute('INSERT INTO "user"(user_id, bank_account_number, phone_number, email, bank_id, '
                     "avg_transaction_amount_ref, transaction_rate_per_day_ref) VALUES (?,?,?,?,?,?,?)",
                     (user_id, o["bank_account_number"], o["phone_number"], o["email"], bank, avg, rate))
        _write_locations(conn, user_id, o["usual_locations"])
    return user_id


def add_subtype(conn, utype: str, data: dict) -> str:
    """Creates the P_USER (person) or ORG_USER (organization) row of an existing USER.
    This row is what makes the user a person or an organization."""
    ref = data.get("user_id")
    uid = resolve_user(conn, ref)
    if uid is None:
        raise bad_request("Unknown user.", {"user_id": "No USER with this bank account number or user_id. Import USER first."})
    current = type_of(conn, uid)
    if current is not None and current != utype:
        raise conflict("This user is already the other type.",
                       {"user_id": f"Already {'a person (P_USER)' if current == 'P' else 'an organization (ORG_USER)'}."})
    table = "p_user" if utype == "P" else "org_user"
    if conn.execute(f"SELECT 1 FROM {table} WHERE user_id = ?", (uid,)).fetchone():  # noqa: S608 - fixed table name
        raise conflict("This user already has its details.", {"user_id": "Details already exist; edit them in Users."})
    sv = Validator(data)
    if utype == "P":
        sv.text("id_number", required=True, min_len=4, max_len=32).text("first_name", required=True, max_len=80)
        sv.text("last_name", required=True, max_len=80).text("residence", max_len=160)
    else:
        sv.text("tax_id_number", required=True, min_len=4, max_len=32).text("commercial_name", required=True, max_len=160)
        sv.text("legal_form", required=True, max_len=20).text("location", max_len=160)
    if sv.errors:
        raise bad_request("Some fields are invalid.", {("NIN" if k == "id_number" else "NIF" if k == "tax_id_number" else k): e
                                                        for k, e in sv.errors.items()})
    s = sv.out
    with atomic(conn):
        if utype == "P":
            if conn.execute("SELECT 1 FROM p_user WHERE id_number = ?", (s["id_number"],)).fetchone():
                raise conflict("This NIN already exists.", {"NIN": "Already exists."})
            conn.execute("INSERT INTO p_user(user_id, first_name, last_name, id_number, residence) VALUES (?,?,?,?,?)",
                         (uid, s["first_name"], s["last_name"], s["id_number"], s["residence"]))
        else:
            if conn.execute("SELECT 1 FROM org_user WHERE tax_id_number = ?", (s["tax_id_number"],)).fetchone():
                raise conflict("This NIF already exists.", {"NIF": "Already exists."})
            if not conn.execute("SELECT 1 FROM legal_form WHERE code = ?", (s["legal_form"],)).fetchone():
                raise bad_request("Unknown legal form.", {"legal_form": "Use a legal form code defined in Settings."})
            conn.execute("INSERT INTO org_user(user_id, tax_id_number, commercial_name, legal_form, location) VALUES (?,?,?,?,?)",
                         (uid, s["tax_id_number"], s["commercial_name"], s["legal_form"], s["location"]))
    return uid
