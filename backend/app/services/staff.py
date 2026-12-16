"""Staff accounts (platform and bank staff), their audit log and login history."""
from __future__ import annotations

import re

from .. import privacy
from ..db import atomic
from ..domain.types import ROLES
from ..errors import ApiError, bad_request, conflict, not_found
from ..security import (GENERIC_LOGIN_ERROR, burn_password_check, hash_password, iso, login_failed, login_guard,
                        login_succeeded, now_utc, password_problems, revoke_all_sessions, revoke_other_sessions,
                        verify_password)
from ..validation import Validator, page_params
from . import mfa

_USERNAME = re.compile(r"^[a-zA-Z0-9_.\-]{3,40}$")


def check_password(conn, username: str, password: str) -> dict:
    """First factor. Failures are counted per (username, IP); the response never says whether
    the account exists, is disabled or is waiting."""
    key = login_guard("staff", username)
    row = conn.execute("SELECT * FROM staff_account WHERE username = ?", (username,)).fetchone()
    generic = ApiError(401, "invalid_credentials", GENERIC_LOGIN_ERROR)
    if row is None or not row["is_active"]:
        burn_password_check(password)
        login_failed("staff", key, username)
        raise generic
    if not verify_password(row["password_hash"], password):
        conn.execute("UPDATE staff_account SET failed_logins = failed_logins + 1 WHERE account_id = ?", (row["account_id"],))
        login_failed("staff", key, username)
        raise generic
    return {"row": row, "guard_key": key}


def login_completed(conn, row, key: str) -> dict:
    login_succeeded(key)
    conn.execute("UPDATE staff_account SET failed_logins = 0, locked_until = NULL, last_login_at = ? WHERE account_id = ?",
                 (iso(now_utc()), row["account_id"]))
    return {"account_id": row["account_id"], "username": row["username"], "full_name": row["full_name"], "role": row["role"]}


def second_factor_failed(username: str, key: str) -> None:
    login_failed("staff", key, username)


def _public(conn, r) -> dict:
    return {k: r[k] for k in ("account_id", "username", "full_name", "role", "last_login_at", "created_at", "bank_id")} | {
        "is_active": bool(r["is_active"]), "two_factor": mfa.is_enabled(conn, "staff", r["account_id"])}


def list_staff(conn, bank: str | None) -> list[dict]:
    if bank:
        rows = conn.execute("SELECT * FROM staff_account WHERE bank_id = ? ORDER BY is_active DESC, username", (bank,))
    else:
        rows = conn.execute("SELECT * FROM staff_account ORDER BY bank_id IS NOT NULL, is_active DESC, username")
    return [_public(conn, r) for r in rows]


def get_scoped(conn, account_id: int, bank: str | None):
    r = conn.execute("SELECT * FROM staff_account WHERE account_id = ?", (account_id,)).fetchone()
    if r is None or (bank and r["bank_id"] != bank):
        raise not_found("Account")  # another bank's staff do not exist for a bank admin
    return r


def create_staff(conn, data, bank: str | None) -> int:
    o = (Validator(data).text("username", required=True, min_len=3, max_len=40, pattern=_USERNAME, label="username")
         .text("full_name", required=True, max_len=120).choice("role", ROLES, required=True)
         .text("password", required=True, min_len=1, max_len=200).text("bank_id", max_len=32).check())
    probs = password_problems(o["password"], o["username"])
    if probs:
        raise bad_request("Password too weak.", {"password": "Needs " + ", ".join(probs) + "."})
    target_bank = bank or o.get("bank_id")  # a bank admin can only create staff of their own bank
    if target_bank and not conn.execute("SELECT 1 FROM bank WHERE bank_id = ? AND is_active = 1", (target_bank,)).fetchone():
        raise bad_request("Unknown bank.", {"bank_id": "Unknown or inactive bank."})
    if conn.execute("SELECT 1 FROM staff_account WHERE username = ?", (o["username"],)).fetchone():
        raise conflict("Username already taken.", {"username": "Already taken."})
    with atomic(conn):
        cur = conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash, bank_id) VALUES (?,?,?,?,?)",
                           (o["username"], o["full_name"], o["role"], hash_password(o["password"]), target_bank))
    return cur.lastrowid


def update_staff(conn, account_id: int, data, actor_id: int, bank: str | None) -> None:
    r = get_scoped(conn, account_id, bank)
    v = Validator(data).text("full_name", max_len=120).choice("role", ROLES).boolean("is_active", default=bool(r["is_active"]))
    v.text("password", max_len=200)
    o = v.check()
    if account_id == actor_id and (o.get("role") not in (None, "admin") or not o["is_active"]):
        raise bad_request("You cannot remove your own administrator access.")
    role = o.get("role") or r["role"]
    if r["role"] == "admin" and r["bank_id"] is None and (role != "admin" or not o["is_active"]):
        admins = conn.execute("SELECT COUNT(*) FROM staff_account WHERE role='admin' AND is_active=1 AND bank_id IS NULL").fetchone()[0]
        if admins <= 1:
            raise bad_request("At least one active platform administrator is required.")
    with atomic(conn):
        conn.execute("UPDATE staff_account SET full_name = ?, role = ?, is_active = ? WHERE account_id = ?",
                     (o.get("full_name") or r["full_name"], role, int(o["is_active"]), account_id))
        if o.get("password"):
            probs = password_problems(o["password"], r["username"])
            if probs:
                raise bad_request("Password too weak.", {"password": "Needs " + ", ".join(probs) + "."})
            conn.execute("UPDATE staff_account SET password_hash = ?, failed_logins = 0, locked_until = NULL WHERE account_id = ?",
                         (hash_password(o["password"]), account_id))
            revoke_all_sessions("staff", account_id)
            mfa.revoke_devices(conn, "staff", account_id, "password reset by administrator")
        if not o["is_active"] or role != r["role"]:
            revoke_all_sessions("staff", account_id)


def change_own_password(conn, account_id: int, data, keep_token: str | None = None) -> None:
    o = Validator(data).text("current_password", required=True, max_len=200).text("new_password", required=True, max_len=200).check()
    r = conn.execute("SELECT * FROM staff_account WHERE account_id = ?", (account_id,)).fetchone()
    if not verify_password(r["password_hash"], o["current_password"]):
        raise bad_request("Current password is incorrect.", {"current_password": "Incorrect."})
    probs = password_problems(o["new_password"], r["username"])
    if probs:
        raise bad_request("Password too weak.", {"new_password": "Needs " + ", ".join(probs) + "."})
    with atomic(conn):
        conn.execute("UPDATE staff_account SET password_hash = ? WHERE account_id = ?", (hash_password(o["new_password"]), account_id))
    revoke_other_sessions("staff", account_id, keep_token)  # finding F9
    mfa.revoke_devices(conn, "staff", account_id, "password changed")


def audit_log(conn, args, bank: str | None) -> dict:
    page, size = page_params(args, default_size=50)
    where, params = [], []
    if bank:
        where.append("bank_id = ?")
        params.append(bank)
    if privacy.on():  # the administrative trail; customers' own activity is not browsable
        where.append("actor_type <> 'customer'")
    if args.get("action"):
        where.append("action LIKE ?")
        params.append(f"{args['action']}%")
    if args.get("username"):
        where.append("username = ?")
        params.append(args["username"])
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM audit_log {clause}", params).fetchone()[0]  # noqa: S608 (fixed fragments)
    rows = conn.execute(f"SELECT * FROM audit_log {clause} ORDER BY audit_id DESC LIMIT ? OFFSET ?",  # noqa: S608
                        params + [size, (page - 1) * size]).fetchall()
    items = [dict(r) for r in rows]
    if privacy.on():
        items = [privacy.redact_audit(conn, d) for d in items]
    return {"items": items, "total": total, "page": page, "page_size": size}


def login_history(conn, *, account_id=None, customer_id=None, limit: int = 30) -> list[dict]:
    if account_id is not None:
        rows = conn.execute(
            """SELECT action, ip, created_at, details FROM audit_log
               WHERE entity = 'staff_account' AND entity_id = ? AND action LIKE 'auth.%' ORDER BY audit_id DESC LIMIT ?""",
            (str(account_id), limit)).fetchall()
    else:
        rows = conn.execute(
            """SELECT action, ip, created_at, details FROM audit_log
               WHERE entity = 'user' AND entity_id = ? AND (action LIKE 'portal.login%' OR action LIKE 'portal.security.%'
                     OR action IN ('portal.logout', 'portal.password_changed', 'portal.registered', 'portal.activated'))
               ORDER BY audit_id DESC LIMIT ?""", (customer_id, limit)).fetchall()
    return [dict(r) for r in rows]
