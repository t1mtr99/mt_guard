"""Staff authentication, mandatory two-factor, trusted devices, step-up and the Security Center."""
from __future__ import annotations

from flask import Blueprint, current_app, g, jsonify, request

from ..db import get_db
from ..errors import ApiError
from ..security import (PERMISSIONS, SESSION_COOKIE, TRUSTED_COOKIE, audit, can, clear_session_cookie, client_ip,
                        cookie_name, create_session, destroy_session, iso, mark_stepup, now_utc, otp_guard, parse_iso,
                        require, revoke_all_sessions, revoke_other_sessions, set_session_cookie, set_trusted_cookie,
                        trusted_cookie_value)
from ..services import mfa, staff
from ..validation import Validator
from .common import body

bp = Blueprint("auth", __name__, url_prefix="/api/auth")


def _me():
    acc = g.account
    role = acc["role"]
    db = get_db()
    bank = None
    if acc.get("bank_id"):
        b = db.execute("SELECT bank_id, name FROM bank WHERE bank_id = ?", (acc["bank_id"],)).fetchone()
        bank = dict(b) if b else None
    cfg = current_app.config["AMLG"]
    return {**{k: acc[k] for k in ("account_id", "username", "full_name", "role")},
            "bank": bank, "two_factor": bool(acc.get("totp_enabled")),
            "two_factor_required": cfg.require_2fa, "mfa_enrollment_required": not acc["mfa_ok"],
            "auth_method": g.session.get("auth_method"),
            "preferences": {"language": acc.get("preferred_language"), "theme": acc.get("preferred_theme")},
            "permissions": sorted(p for p in PERMISSIONS if role in PERMISSIONS[p] and can(p)),
            "mode": cfg.mode, "bank_privacy": cfg.bank_privacy, "csrf_token": g.session["csrf"]}


def _start(acc: dict, method: str, mfa_done: bool, trust: bool = False):
    db = get_db()
    destroy_session(request.cookies.get(cookie_name(SESSION_COOKIE)))  # no session fixation
    token, csrf = create_session(acc["account_id"], method, mfa_done)
    row = db.execute("SELECT * FROM staff_account WHERE account_id = ?", (acc["account_id"],)).fetchone()
    enrolled = mfa.is_enabled(db, "staff", acc["account_id"])
    g.account = {**acc, "bank_id": row["bank_id"], "totp_enabled": enrolled,
                 "mfa_ok": enrolled or not current_app.config["AMLG"].require_2fa,
                 "preferred_language": row["preferred_language"], "preferred_theme": row["preferred_theme"]}
    g.session = {"csrf": csrf, "auth_method": method, "token": token, "stepup_at": None}
    resp = jsonify(_me())
    set_session_cookie(resp, token)
    if trust:
        raw, max_age = mfa.trust_device(db, "staff", acc["account_id"], mfa.label_from_ua(request.user_agent.string), client_ip())
        set_trusted_cookie(resp, "staff", raw, max_age)
        audit("auth.device_trusted", "staff_account", acc["account_id"], {"days": 7})
    return resp


@bp.post("/login")
def login():
    o = (Validator(body()).text("username", required=True, max_len=40).text("password", required=True, max_len=200)
         .text("otp", max_len=20).boolean("trust_device").check())
    db = get_db()
    cfg = current_app.config["AMLG"]
    try:
        res = staff.check_password(db, o["username"], o["password"])
    except ApiError:
        known = db.execute("SELECT account_id FROM staff_account WHERE username = ?", (o["username"],)).fetchone()
        g.account = None
        audit("auth.login_failed", "staff_account", known["account_id"] if known else None,
              {"username": o["username"][:40], "factor": "password"})
        raise
    row, key = res["row"], res["guard_key"]
    pid = row["account_id"]
    trust = False
    if mfa.is_enabled(db, "staff", pid):
        if not o.get("otp") and mfa.device_valid(db, "staff", pid, trusted_cookie_value("staff")):
            method = "password+trusted_device"
        elif not o.get("otp"):
            raise ApiError(401, "otp_required", "Enter the 6-digit code from your authenticator app.")
        elif mfa.verify(db, "staff", pid, o["otp"]):
            method, trust = "password+totp", bool(o["trust_device"])
        else:
            staff.second_factor_failed(o["username"], key)
            audit("auth.login_failed", "staff_account", pid, {"factor": "totp"})
            raise ApiError(401, "otp_invalid", "The verification code is not valid.")
        mfa_done = True
    else:
        method, mfa_done = ("password (two-factor enrolment pending)" if cfg.require_2fa else "password"), False
    acc = staff.login_completed(db, row, key)
    resp = _start(acc, method, mfa_done, trust)
    audit("auth.login", "staff_account", pid, {"method": method})
    return resp


@bp.post("/logout")
def logout():
    if getattr(g, "account", None):
        audit("auth.logout", "staff_account", g.account["account_id"])
    destroy_session(request.cookies.get(cookie_name(SESSION_COOKIE)))
    resp = jsonify({"ok": True})
    clear_session_cookie(resp)
    return resp


@bp.get("/me")
@require(allow_unenrolled=True)
def me():
    return jsonify(_me())


@bp.put("/preferences")
@require(allow_unenrolled=True)
def preferences():
    o = Validator(body()).choice("language", ["ar", "fr", "en"]).choice("theme", ["light", "dark", "system"]).check()
    get_db().execute("UPDATE staff_account SET preferred_language = COALESCE(?, preferred_language), "
                     "preferred_theme = COALESCE(?, preferred_theme) WHERE account_id = ?",
                     (o.get("language"), o.get("theme"), g.account["account_id"]))
    return jsonify({"ok": True})


# ------------------------------------------------------------------ step-up verification
@bp.post("/step-up")
@require()
def step_up():
    o = Validator(body()).text("code", required=True, max_len=20).check()
    otp_guard("staff", g.account["account_id"])
    db = get_db()
    if not mfa.verify(db, "staff", g.account["account_id"], o["code"]):
        audit("auth.step_up_failed", "staff_account", g.account["account_id"])
        raise ApiError(401, "otp_invalid", "The verification code is not valid.")
    mark_stepup("staff")
    audit("auth.step_up", "staff_account", g.account["account_id"])
    return jsonify({"ok": True, "valid_minutes": current_app.config["AMLG"].stepup_minutes})


@bp.post("/password")
@require(stepup=True)
def change_password():
    staff.change_own_password(get_db(), g.account["account_id"], body(), keep_token=g.session.get("token"))
    audit("auth.password_changed", "staff_account", g.account["account_id"])
    return jsonify({"ok": True, "other_sessions_revoked": True})


# ------------------------------------------------------------------ two-factor
@bp.get("/2fa")
@require(allow_unenrolled=True)
def totp_status():
    return jsonify(mfa.status(get_db(), "staff", g.account["account_id"]))


@bp.post("/2fa/setup")
@require(allow_unenrolled=True)
def totp_setup():
    db = get_db()
    enrolled = mfa.is_enabled(db, "staff", g.account["account_id"])
    if enrolled:  # replacing the authenticator needs a fresh code from the current one
        require(stepup=True)(lambda: None)()
    data = mfa.setup(db, "staff", g.account["account_id"], g.account["username"], replacing=enrolled)
    audit("auth.2fa_setup_started", "staff_account", g.account["account_id"], {"replacing": enrolled})
    return jsonify(data)


@bp.post("/2fa/enable")
@require(allow_unenrolled=True)
def totp_enable():
    o = Validator(body()).text("code", required=True, max_len=10).check()
    otp_guard("staff", g.account["account_id"])
    db = get_db()
    codes = mfa.enable(db, "staff", g.account["account_id"], o["code"])
    audit("auth.2fa_enabled", "staff_account", g.account["account_id"])
    # Rotate the session: the new one is fully authenticated; sessions opened before 2FA end (L2).
    revoke_all_sessions("staff", g.account["account_id"])
    resp = _start({k: g.account[k] for k in ("account_id", "username", "full_name", "role")}, "password+totp (enrolled)", True)
    data = resp.get_json() | {"enabled": True, "recovery_codes": codes}
    out = jsonify(data)
    for c in resp.headers.getlist("Set-Cookie"):
        out.headers.add("Set-Cookie", c)
    return out


@bp.post("/2fa/recovery-codes")
@require(stepup=True)
def totp_recovery():
    codes = mfa.regenerate_recovery(get_db(), "staff", g.account["account_id"])
    audit("auth.2fa_recovery_regenerated", "staff_account", g.account["account_id"])
    return jsonify({"recovery_codes": codes})


@bp.post("/2fa/disable")
@require(stepup=True)
def totp_disable():
    if current_app.config["AMLG"].require_2fa:
        raise ApiError(403, "mfa_mandatory", "Two-factor authentication is mandatory. Replace your authenticator instead.")
    mfa.reset(get_db(), "staff", g.account["account_id"])
    audit("auth.2fa_disabled", "staff_account", g.account["account_id"])
    return jsonify({"enabled": False})


# ------------------------------------------------------------------ Security Center
def _sessions(db, account_id: int) -> list[dict]:
    out = []
    for r in db.execute("SELECT token_hash, created_at, last_seen_at, expires_at, ip, user_agent, auth_method FROM staff_session "
                        "WHERE account_id = ? ORDER BY last_seen_at DESC", (account_id,)):
        out.append({"session_id": r["token_hash"][:16], "created_at": r["created_at"], "last_seen_at": r["last_seen_at"],
                    "expires_at": r["expires_at"], "ip": r["ip"], "device": mfa.label_from_ua(r["user_agent"]),
                    "auth_method": r["auth_method"], "current": r["token_hash"] == g.session["token_hash"]})
    return out


@bp.get("/security")
@require(allow_unenrolled=True)
def security_center():
    db = get_db()
    aid = g.account["account_id"]
    return jsonify({"two_factor": mfa.status(db, "staff", aid),
                    "sessions": _sessions(db, aid),
                    "devices": mfa.list_devices(db, "staff", aid, trusted_cookie_value("staff")),
                    "history": staff.login_history(db, account_id=aid),
                    "trusted_device_days": 7, "stepup_minutes": current_app.config["AMLG"].stepup_minutes})


@bp.post("/sessions/<session_id>/revoke")
@require()
def session_revoke(session_id):
    if len(session_id) != 16 or not session_id.isalnum():
        raise ApiError(404, "not_found", "Session not found")
    cur = get_db().execute("DELETE FROM staff_session WHERE account_id = ? AND substr(token_hash, 1, 16) = ?",
                           (g.account["account_id"], session_id))
    if not cur.rowcount:
        raise ApiError(404, "not_found", "Session not found")
    audit("auth.session_revoked", "staff_account", g.account["account_id"])
    return jsonify({"ok": True})


@bp.post("/sessions/revoke-others")
@require()
def sessions_revoke_others():
    n = revoke_other_sessions("staff", g.account["account_id"], g.session["token"])
    audit("auth.sessions_revoked", "staff_account", g.account["account_id"], {"count": n})
    return jsonify({"revoked": n})


@bp.post("/logout-all")
@require(allow_unenrolled=True)
def logout_all():
    aid = g.account["account_id"]
    n = revoke_all_sessions("staff", aid)
    mfa.revoke_devices(get_db(), "staff", aid, "signed out everywhere")
    audit("auth.logout_all", "staff_account", aid, {"sessions": n})
    resp = jsonify({"revoked": n})
    clear_session_cookie(resp)
    clear_session_cookie(resp, TRUSTED_COOKIE["staff"])
    return resp


@bp.post("/devices/<int:device_id>/revoke")
@require()
def device_revoke(device_id):
    mfa.revoke_device(get_db(), "staff", g.account["account_id"], device_id)
    audit("auth.device_revoked", "staff_account", g.account["account_id"], {"device_id": device_id})
    return jsonify({"ok": True})


@bp.post("/devices/revoke-all")
@require()
def devices_revoke_all():
    n = mfa.revoke_devices(get_db(), "staff", g.account["account_id"], "revoked by owner")
    audit("auth.devices_revoked", "staff_account", g.account["account_id"], {"count": n})
    return jsonify({"revoked": n})


_ = (iso, now_utc, parse_iso)  # re-exported helpers used by tests
