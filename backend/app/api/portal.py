"""Customer portal API. Buyers: /api/portal/*. Businesses: the same account functions and their own ones,
published one by one under /api/seller/* (api/seller.py).

Staff sessions are ignored here and customer sessions are ignored everywhere else. With AMLG_PORTAL_SEPARATION (default) a
business account is refused under /api/portal and the seller functions below answer only under /api/seller."""
from __future__ import annotations

import base64

from flask import Blueprint, Response, current_app, g, jsonify, request

from ..db import atomic, get_db
from ..errors import ApiError, bad_request, not_found
from ..security import (TRUSTED_COOKIE, audience, audit, check_portal, client_ip, clear_session_cookie, cookie_name,
                        create_customer_session, customer_cookie_base, customer_stepup_fresh, destroy_session, mark_stepup, otp_guard, rate_limit,
                        require_customer, revoke_all_sessions, revoke_other_sessions, set_customer_cookie, set_trusted_cookie,
                        step_up_error, trusted_cookie_value, trusted_kind)
from .. import qrgen
from ..services import accounts, customers, kyc, mfa, notify, payment_auth, portal, receipts, sellers
from ..services import payment_requests as pr
from ..services import qr_lifecycle as qrl
from ..services.staff import login_history
from ..validation import Validator
from .common import body

bp = Blueprint("portal", __name__, url_prefix="/api/portal")


SELLER_PREFIXES = ("seller_", "merchant_")


@bp.before_request
def _buyers_only():
    """Seller functions live in this module but belong to the business portal."""
    if current_app.config["AMLG"].portal_separation and request.endpoint \
            and request.endpoint.split(".")[-1].startswith(SELLER_PREFIXES):
        raise ApiError(403, "wrong_portal", "This function belongs to the business portal.", {"portal": "seller"})


def _me():
    return g.customer


def _session_payload(user_id: str, csrf: str) -> dict:
    db = get_db()
    p = customers.profile(db, user_id)
    cfg = current_app.config["AMLG"]
    enrolled = mfa.is_enabled(db, "customer", user_id)
    pref = db.execute("SELECT preferred_language, preferred_theme FROM customer_credential WHERE user_id = ?", (user_id,)).fetchone()
    return {"user_id": user_id, "display_name": p["display_name"], "user_type": p["user_type"], "csrf_token": csrf,
            "two_factor": enrolled, "mfa_enrollment_required": cfg.require_customer_2fa and not enrolled, "two_factor_optional": not cfg.require_customer_2fa,
            "portal": audience(), "portals_separate": cfg.portal_separation,
            "preferences": {"language": pref["preferred_language"], "theme": pref["preferred_theme"]},
            "mode": cfg.mode, "stepup_amount": cfg.portal_stepup_amount / 100,
            "account": accounts.status_of(db, user_id), "auth_every_payment": cfg.portal_auth_every_payment,
            "limits": {"daily_amount": cfg.portal_daily_amount / 100, "daily_count": cfg.portal_daily_count}}


def _start_session(user_id: str, method: str, mfa_done: bool, trust: bool = False):
    db = get_db()
    destroy_session(request.cookies.get(cookie_name(customer_cookie_base())), "customer")  # no session fixation
    token, csrf = create_customer_session(user_id, method, mfa_done)
    resp = jsonify(_session_payload(user_id, csrf))
    set_customer_cookie(resp, token)
    if trust:
        raw, max_age = mfa.trust_device(db, "customer", user_id, mfa.label_from_ua(request.user_agent.string), client_ip())
        set_trusted_cookie(resp, trusted_kind(), raw, max_age)
        audit("portal.security.device_trusted", "user", user_id, {"days": 7})
    return resp


def _first_factor() -> str:
    """Method recorded with the session of an account without 2FA."""
    return "password (two-factor enrolment pending)" if current_app.config["AMLG"].require_customer_2fa else "password"


# ------------------------------------------------------------------ authentication
@bp.post("/auth/register")
def register():
    data = body()
    if current_app.config["AMLG"].portal_separation:  # the portal decides the account type, not the form
        wrong = "organization" if audience() == "buyer" else "person"
        if data.get(wrong) is not None:
            check_portal("ORG" if wrong == "organization" else "P")
    user_id = customers.register(get_db(), data)
    g.customer = {"user_id": user_id}
    audit("portal.registered", "user", user_id)
    resp = _start_session(user_id, _first_factor(), False)
    resp.status_code = 201
    return resp


@bp.post("/auth/activate")
def activate():
    user_id = customers.activate(get_db(), body(), check_type=check_portal)
    g.customer = {"user_id": user_id}
    audit("portal.activated", "user", user_id)
    return _start_session(user_id, _first_factor(), False)


@bp.post("/auth/login")
def login():
    o = (Validator(body()).text("email", required=True, max_len=254).text("password", required=True, max_len=200)
         .text("otp", max_len=20).boolean("trust_device").check())
    db = get_db()
    try:
        user_id, key = customers.authenticate(db, o["email"], o["password"])
    except ApiError:
        audit("portal.login_failed", None, None, {"email_domain": o["email"].split("@")[-1][:60]})
        raise
    g.customer = {"user_id": user_id}
    from ..services import users as users_svc
    check_portal(users_svc.type_of(db, user_id))  # only after the password was right: says nothing to a stranger
    trust = False
    if mfa.is_enabled(db, "customer", user_id):
        if not o.get("otp") and mfa.device_valid(db, "customer", user_id, trusted_cookie_value(trusted_kind())):
            method = "password+trusted_device"
        elif not o.get("otp"):
            raise ApiError(401, "otp_required", "Enter the 6-digit code from your authenticator app.")
        elif mfa.verify(db, "customer", user_id, o["otp"]):
            method, trust = "password+totp", bool(o["trust_device"])
        else:
            from ..security import login_failed
            login_failed("customer", key, o["email"])
            audit("portal.login_failed", "user", user_id, {"factor": "totp"})
            raise ApiError(401, "otp_invalid", "The verification code is not valid.")
        mfa_done = True
    else:
        method, mfa_done = _first_factor(), False
    customers.login_completed(db, user_id, key)
    audit("portal.login", "user", user_id, {"method": method})
    return _start_session(user_id, method, mfa_done, trust)


@bp.post("/auth/logout")
def logout():
    if getattr(g, "customer", None):
        audit("portal.logout", "user", g.customer["user_id"])
    destroy_session(request.cookies.get(cookie_name(customer_cookie_base())), "customer")
    resp = jsonify({"ok": True})
    clear_session_cookie(resp, customer_cookie_base())
    return resp


@bp.get("/auth/me")
@require_customer(allow_unenrolled=True)
def me():
    return jsonify(_session_payload(g.customer["user_id"], g.customer_session["csrf"]))


@bp.put("/auth/preferences")
@require_customer(allow_unenrolled=True)
def preferences():
    o = Validator(body()).choice("language", ["ar", "fr", "en"]).choice("theme", ["light", "dark", "system"]).check()
    get_db().execute("UPDATE customer_credential SET preferred_language = COALESCE(?, preferred_language), "
                     "preferred_theme = COALESCE(?, preferred_theme) WHERE user_id = ?",
                     (o.get("language"), o.get("theme"), _me()["user_id"]))
    return jsonify({"ok": True})


# ------------------------------------------------------------------ two-factor & Security Center
@bp.get("/auth/2fa")
@require_customer(allow_unenrolled=True)
def tfa_status():
    return jsonify(mfa.status(get_db(), "customer", _me()["user_id"]))


@bp.post("/auth/2fa/setup")
@require_customer(allow_unenrolled=True)
def tfa_setup():
    db = get_db()
    uid = _me()["user_id"]
    enrolled = mfa.is_enabled(db, "customer", uid)
    optional = not current_app.config["AMLG"].require_customer_2fa
    if (enrolled or optional) and not customer_stepup_fresh():  # a stolen session alone can neither replace nor add a factor
        raise step_up_error()
    label = db.execute("SELECT login_email FROM customer_credential WHERE user_id = ?", (uid,)).fetchone()["login_email"]
    data = mfa.setup(db, "customer", uid, label, replacing=enrolled)
    audit("portal.security.2fa_setup_started", "user", uid)
    return jsonify(data)


@bp.post("/auth/2fa/enable")
@require_customer(allow_unenrolled=True)
def tfa_enable():
    o = Validator(body()).text("code", required=True, max_len=10).check()
    uid = _me()["user_id"]
    otp_guard("customer", uid)
    db = get_db()
    codes = mfa.enable(db, "customer", uid, o["code"])
    audit("portal.security.2fa_enabled", "user", uid)
    revoke_all_sessions("customer", uid)  # sessions opened before 2FA end; a fresh one starts
    resp = _start_session(uid, "password+totp (enrolled)", True)
    out = jsonify(resp.get_json() | {"enabled": True, "recovery_codes": codes})
    for c in resp.headers.getlist("Set-Cookie"):
        out.headers.add("Set-Cookie", c)
    return out


@bp.post("/auth/2fa/disable")
@require_customer(stepup=True)
def tfa_disable():
    """Optional 2FA can be turned off by its owner: a fresh code and the password, never one of them alone."""
    cfg = current_app.config["AMLG"]
    if cfg.require_customer_2fa:
        raise ApiError(403, "policy", "Two-factor authentication is mandatory and cannot be turned off.")
    db, uid = get_db(), _me()["user_id"]
    if not mfa.is_enabled(db, "customer", uid):
        raise bad_request("Two-factor authentication is not on.")
    o = Validator(body()).text("password", required=True, max_len=200).check()
    otp_guard("customer", uid)
    if not customers.password_ok(db, uid, o["password"]):
        audit("portal.security.2fa_disable_refused", "user", uid)
        raise bad_request("Current password is incorrect.", {"password": "Incorrect."})
    mfa.reset(db, "customer", uid)  # also forgets recovery codes and trusted devices
    revoke_other_sessions("customer", uid, g.customer_session["token"])
    notify.notify(db, uid, "security", "Two-factor authentication turned off",
                  "If this was not you, change your password now and contact your bank.")
    audit("portal.security.2fa_disabled", "user", uid)
    return jsonify({"enabled": False})


@bp.post("/auth/2fa/recovery-codes")
@require_customer(stepup=True)
def tfa_recovery():
    codes = mfa.regenerate_recovery(get_db(), "customer", _me()["user_id"])
    audit("portal.security.recovery_regenerated", "user", _me()["user_id"])
    return jsonify({"recovery_codes": codes})


@bp.post("/auth/step-up")
@require_customer
def step_up():
    uid = _me()["user_id"]
    by_code = mfa.is_enabled(get_db(), "customer", uid)  # with 2FA on, the password is never accepted instead of the code
    key = "code" if by_code else "password"
    o = Validator(body()).text(key, required=True, max_len=20 if by_code else 200).check()
    otp_guard("customer", uid)
    if not (mfa.verify(get_db(), "customer", uid, o["code"]) if by_code else customers.password_ok(get_db(), uid, o["password"])):
        audit("portal.security.step_up_failed", "user", uid)
        raise ApiError(401, "otp_invalid", "The verification code is not valid." if by_code else "The password is not correct.")
    mark_stepup("customer")
    audit("portal.security.step_up", "user", uid)
    return jsonify({"ok": True, "valid_minutes": current_app.config["AMLG"].stepup_minutes})


@bp.get("/security")
@require_customer(allow_unenrolled=True)
def security_center():
    db = get_db()
    uid = _me()["user_id"]
    sessions = [{"session_id": r["token_hash"][:16], "created_at": r["created_at"], "last_seen_at": r["last_seen_at"],
                 "ip": r["ip"], "device": mfa.label_from_ua(r["user_agent"]), "auth_method": r["auth_method"],
                 "current": r["token_hash"] == g.customer_session["token_hash"]}
                for r in db.execute("SELECT * FROM customer_session WHERE user_id = ? ORDER BY last_seen_at DESC", (uid,))]
    return jsonify({"two_factor": mfa.status(db, "customer", uid), "sessions": sessions,
                    "devices": mfa.list_devices(db, "customer", uid, trusted_cookie_value(trusted_kind())),
                    "history": login_history(db, customer_id=uid), "trusted_device_days": 7})


@bp.post("/security/sessions/<session_id>/revoke")
@require_customer
def session_revoke(session_id):
    if len(session_id) != 16 or not session_id.isalnum():
        raise ApiError(404, "not_found", "Session not found")
    n = get_db().execute("DELETE FROM customer_session WHERE user_id = ? AND substr(token_hash, 1, 16) = ?",
                         (_me()["user_id"], session_id)).rowcount
    if not n:
        raise ApiError(404, "not_found", "Session not found")
    audit("portal.security.session_revoked", "user", _me()["user_id"])
    return jsonify({"ok": True})


@bp.post("/security/sessions/revoke-others")
@require_customer
def sessions_revoke_others():
    n = revoke_other_sessions("customer", _me()["user_id"], g.customer_session["token"])
    audit("portal.security.sessions_revoked", "user", _me()["user_id"], {"count": n})
    return jsonify({"revoked": n})


@bp.post("/security/logout-all")
@require_customer(allow_unenrolled=True)
def logout_all():
    uid = _me()["user_id"]
    n = revoke_all_sessions("customer", uid)
    mfa.revoke_devices(get_db(), "customer", uid, "signed out everywhere")
    audit("portal.security.logout_all", "user", uid, {"sessions": n})
    resp = jsonify({"revoked": n})
    clear_session_cookie(resp, customer_cookie_base())
    clear_session_cookie(resp, TRUSTED_COOKIE[trusted_kind()])
    return resp


@bp.post("/security/devices/<int:device_id>/revoke")
@require_customer
def device_revoke(device_id):
    mfa.revoke_device(get_db(), "customer", _me()["user_id"], device_id)
    audit("portal.security.device_revoked", "user", _me()["user_id"], {"device_id": device_id})
    return jsonify({"ok": True})


@bp.post("/security/devices/revoke-all")
@require_customer
def devices_revoke_all():
    n = mfa.revoke_devices(get_db(), "customer", _me()["user_id"], "revoked by owner")
    audit("portal.security.devices_revoked", "user", _me()["user_id"], {"count": n})
    return jsonify({"revoked": n})


# ------------------------------------------------------------------ profile
@bp.get("/profile")
@require_customer
def profile():
    db = get_db()
    return jsonify(customers.profile(db, _me()["user_id"]) | {"summary": portal.summary(db, _me()["user_id"])})


@bp.put("/profile")
@require_customer
def profile_update():
    customers.update_profile(get_db(), _me()["user_id"], body())
    audit("portal.profile_updated", "user", _me()["user_id"])
    return jsonify(customers.profile(get_db(), _me()["user_id"]))


@bp.post("/profile/password")
@require_customer(stepup=True)
def password():
    customers.change_password(get_db(), _me()["user_id"], body(), g.customer_session["token"])
    audit("portal.password_changed", "user", _me()["user_id"])
    return jsonify({"ok": True})


# ------------------------------------------------------------------ registration helpers, account status
@bp.get("/banks")
@require_customer(allow_unenrolled=True)
def banks_list():
    """Active banks a customer can choose to review their application (names only), and their own."""
    db = get_db()
    rows = db.execute("SELECT bank_id, name FROM bank WHERE is_active = 1 ORDER BY name").fetchall()
    mine = db.execute('SELECT bank_id FROM "user" WHERE user_id = ?', (_me()["user_id"],)).fetchone()
    return jsonify({"items": [dict(r) for r in rows], "current": mine["bank_id"] if mine else None})


@bp.put("/account/bank")
@require_customer
def account_bank():
    db = get_db()
    customers.choose_bank(db, _me()["user_id"], body().get("bank_id"))
    audit("portal.account.bank_chosen", "user", _me()["user_id"], {"bank_id": body().get("bank_id")})
    return jsonify(accounts.status_of(db, _me()["user_id"]))


@bp.get("/account/status")
@require_customer(allow_unenrolled=True)
def account_status():
    return jsonify(accounts.status_of(get_db(), _me()["user_id"]))


# ------------------------------------------------------------------ notifications and receipts
@bp.get("/notifications")
@require_customer
def notifications():
    return jsonify(notify.list_for(get_db(), _me()["user_id"]))


@bp.post("/notifications/read")
@require_customer
def notifications_read():
    nid = body().get("notification_id")
    if nid is not None and (isinstance(nid, bool) or not isinstance(nid, int)):
        raise bad_request("notification_id must be a number.")
    return jsonify({"updated": notify.mark_read(get_db(), _me()["user_id"], nid)})


@bp.get("/receipts")
@require_customer
def receipt_list():
    return jsonify({"items": receipts.list_for_customer(get_db(), _me()["user_id"])})


@bp.get("/receipts/<rid>")
@require_customer
def receipt_get(rid):
    return jsonify(receipts.get_for_customer(get_db(), _me()["user_id"], rid))


# ------------------------------------------------------------------ passkeys (Face ID, fingerprint, device screen lock)
@bp.get("/passkeys")
@require_customer
def passkeys():
    return jsonify({"items": payment_auth.list_passkeys(get_db(), "customer", _me()["user_id"]),
                    "rp_id": payment_auth.rp_id()})


@bp.post("/passkeys/options")
@require_customer(stepup=True)
def passkey_options():
    """Adding a passkey needs a fresh 2FA code, or the password without 2FA: a stolen session alone cannot add the
    thief's device. A passkey does not turn 2FA on, and turning 2FA off does not remove passkeys."""
    db = get_db()
    p = customers.profile(db, _me()["user_id"])
    with atomic(db):
        out = payment_auth.registration_options(db, "customer", _me()["user_id"], p.get("email") or _me()["user_id"], p["display_name"])
    return jsonify(out)


@bp.post("/passkeys")
@require_customer(stepup=True)
def passkey_register():
    db = get_db()
    with atomic(db):
        out = payment_auth.register_passkey(db, "customer", _me()["user_id"], body())
    audit("portal.security.passkey_added", "user", _me()["user_id"], {"label": out["label"]})
    return jsonify(out), 201


@bp.post("/passkeys/<path:cred_id>/revoke")
@require_customer(stepup=True)
def passkey_revoke(cred_id):
    payment_auth.revoke_passkey(get_db(), "customer", _me()["user_id"], cred_id)
    audit("portal.security.passkey_removed", "user", _me()["user_id"], None)
    return jsonify({"ok": True})


# ------------------------------------------------------------------ seller workspace (approved business accounts)
def _seller():
    uid = _me()["user_id"]
    from ..services import users as users_svc
    if users_svc.type_of(get_db(), uid) != "ORG":
        raise ApiError(403, "merchant_only", "Only business accounts have a seller workspace.")
    return uid


def _tz():
    return current_app.config["AMLG"].timezone


@bp.get("/seller/dashboard")
@require_customer
def seller_dashboard():
    return jsonify(sellers.dashboard(get_db(), _seller(), _tz()))


@bp.get("/seller/products")
@require_customer
def seller_products():
    return jsonify(sellers.list_products(get_db(), _seller(), request.args, _tz()))


@bp.post("/seller/products")
@require_customer
def seller_product_create():
    out = sellers.create_product(get_db(), _seller(), body(), _tz())
    audit("portal.seller.product_created", "product_service", out["product_id"], {"type": out["type"]})
    return jsonify(out), 201


@bp.get("/seller/products/<pid>")
@require_customer
def seller_product_get(pid):
    return jsonify(sellers.get_product(get_db(), _seller(), pid, _tz()))


@bp.put("/seller/products/<pid>")
@require_customer
def seller_product_update(pid):
    data = body()
    db, uid = get_db(), _seller()
    before = sellers.get_product(db, uid, pid, _tz())
    out = sellers.update_product(db, uid, pid, data, _tz())
    audit("portal.seller.product_updated", "product_service", pid,
          {k: {"from": before[k], "to": out[k]} for k in ("name", "type", "price", "stock_quantity", "is_available", "expires_at", "category")
           if before[k] != out[k]})
    return jsonify(out)


@bp.delete("/seller/products/<pid>")
@require_customer
def seller_product_delete(pid):
    sellers.remove_product(get_db(), _seller(), pid, _tz())
    audit("portal.seller.product_removed", "product_service", pid, None)
    return jsonify({"ok": True})


@bp.get("/seller/products/<pid>/qr")
@require_customer
def seller_product_qr(pid):
    return jsonify(sellers.qr_view(get_db(), _seller(), pid) | {"printed": current_app.config["AMLG"].printed_product_qr})


def _live_qr(db, pid):
    """The changing code: image and remaining time in one answer. `?sale=N`: the screen already shows the code made
    after N sales; while that is still the number, the answer carries no new image."""
    if request.args.get("sale") == str(qrl.sales_count(db, pid)) and db.execute(
            "SELECT 1 FROM qr_code WHERE product_id = ? AND qr_status = 'active'", (pid,)).fetchone():
        return jsonify({"changed": False})
    live = qrl.live_payload(db, pid, current_app.config["AMLG"].live_qr_seconds)
    image = base64.b64encode(qrgen.png(live["payload"], scale=8)).decode()
    r = jsonify({"changed": True, "image": f"data:image/png;base64,{image}", "sale": live["sale"], "seconds": live["seconds"]})
    r.headers["Cache-Control"] = "no-store"
    return r


def _printed_only():
    if not current_app.config["AMLG"].printed_product_qr:
        raise ApiError(409, "qr_live_only", "Printed codes are off: show the code on your screen, it changes by itself.")


@bp.get("/seller/products/<pid>/qr/live")
@require_customer
def seller_product_qr_live(pid):
    db = get_db()
    sellers._row(db, _seller(), pid)
    return _live_qr(db, pid)


@bp.get("/seller/products/<pid>/qr.png")
@require_customer
def seller_product_qr_png(pid):
    _printed_only()
    db = get_db()
    sellers._row(db, _seller(), pid)
    return _png(sellers.active_qr(db, pid)["payload"])


@bp.get("/seller/products/<pid>/label.pdf")
@require_customer
def seller_product_label(pid):
    _printed_only()
    db = get_db()
    sellers._row(db, _seller(), pid)
    info = sellers.active_qr(db, pid)
    audit("portal.seller.qr_downloaded", "qr_code", info["qr_code_id"], {"format": "pdf"})
    lines = [f"QR {info['qr_code_id']}"] + ([f"Valid until {info['qr_expiration'].replace('T', ' ')[:16]}"] if info["qr_expiration"] else [])
    return Response(qrgen.label_pdf(info["payload"], lines), mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{info["qr_code_id"]}-label.pdf"', "Cache-Control": "no-store"})


@bp.post("/seller/products/<pid>/qr/replace")
@require_customer
def seller_product_qr_replace(pid):
    rate_limit(f"sqr:{_me()['user_id']}", 30, 600, "Too many QR changes in a short time. Wait a few minutes.")
    out = sellers.replace_qr(get_db(), _seller(), pid, body().get("reason"), _tz())
    audit("portal.seller.qr_replaced", "product_service", pid, {"old": out["replaced"], "new": out["active"]["qr_code_id"]})
    return jsonify(out)


@bp.get("/seller/location")
@require_customer
def seller_location():
    from ..services import geo
    return jsonify(geo.seller_view(get_db(), _seller()))


@bp.post("/seller/location")
@require_customer(stepup=True)
def seller_location_request():
    """Ask the bank to record or change the registered location. The trusted one stays in use until the bank accepts."""
    from ..services import geo
    uid = _seller()
    rate_limit(f"sloc:{uid}", 5, 3600, "Too many location requests. Try again later.")
    out = geo.request_location(get_db(), uid, body(), f"customer:{uid}")
    audit("portal.seller.location_requested", "seller_location", out["location_id"], {"wilaya": out["wilaya"]})
    return jsonify(out), 201


@bp.post("/seller/products/<pid>/images")
@require_customer
def seller_image_add(pid):
    f = request.files.get("file")
    cfg = current_app.config["AMLG"]
    db = get_db()
    with atomic(db):
        out = sellers.add_image(db, _seller(), pid, f.read(cfg.product_image_max_bytes + 1) if f else b"", cfg)
    audit("portal.seller.image_added", "product_service", pid, {"image_id": out["image_id"]})
    return jsonify(out), 201


@bp.delete("/seller/products/<pid>/images/<int:image_id>")
@require_customer
def seller_image_remove(pid, image_id):
    sellers.remove_image(get_db(), _seller(), pid, image_id)
    audit("portal.seller.image_removed", "product_service", pid, {"image_id": image_id})
    return jsonify({"ok": True})


def _image_response(data: bytes, mime: str) -> Response:
    return Response(data, mimetype=mime, headers={"Cache-Control": "private, max-age=300", "X-Content-Type-Options": "nosniff",
                                                   "Content-Security-Policy": "default-src 'none'"})


@bp.get("/seller/images/<int:image_id>")
@require_customer
def seller_image_get(image_id):
    return _image_response(*sellers.read_image(get_db(), image_id, current_app.config["AMLG"], seller_id=_seller()))


@bp.get("/catalog/images/<int:image_id>")
@require_customer
def catalog_image(image_id):
    db = get_db()
    data, mime = sellers.read_image(db, image_id, current_app.config["AMLG"], seller_id=_me()["user_id"],
                                    visible_pid_check=lambda pid: portal.product(db, pid))
    return _image_response(data, mime)


@bp.get("/seller/import/template.csv")
@require_customer
def seller_import_template():
    from ..services import importer
    _seller()
    return Response(importer.template(importer.SELLER_ENTITY), mimetype="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="products-template.csv"'})


@bp.post("/seller/import")
@require_customer
def seller_import():
    f = request.files.get("file")
    if f is None:
        raise bad_request("Attach a CSV file.", {"file": "Required."})
    cfg = current_app.config["AMLG"]
    raw = f.read(cfg.max_import_bytes + 1)
    if len(raw) > cfg.max_import_bytes:
        raise bad_request("File too large.")
    dry_run = request.form.get("dry_run", "true") != "false"
    rate_limit(f"simport:{_me()['user_id']}", 30, 600, "Too many imports in a short time. Wait a few minutes.")
    out = sellers.import_csv(get_db(), _seller(), raw, f.filename, dry_run)
    audit("portal.seller.import" if out["committed"] else "portal.seller.import_checked", "product_service", None,
          {"rows": out["rows_valid"], "rejected": len(out["errors"]), "dry_run": dry_run})
    return jsonify(out)


@bp.get("/seller/import/history")
@require_customer
def seller_import_history():
    return jsonify({"items": sellers.import_history(get_db(), _seller())})


@bp.get("/seller/sales")
@require_customer
def seller_sales():
    return jsonify({"items": sellers.sales(get_db(), _seller(), 100)})


@bp.get("/seller/sales.csv")
@require_customer
def seller_sales_csv():
    """The seller's own sales, without the buyers (cells are neutralised against spreadsheet formulas)."""
    from .common import csv_response
    rows = sellers.sales(get_db(), _seller(), 5000)
    audit("portal.seller.sales_exported", "user", _me()["user_id"], {"rows": len(rows)})
    return csv_response("sales.csv", ["reference", "date", "time", "item", "quantity", "amount_dzd", "status", "receipt"],
                        ([r["reference"], r["date"], r["time"], r["product"], r["quantity"], f"{r['amount']:.2f}", r["state"], r["receipt_id"]]
                         for r in rows))


# ------------------------------------------------------------------ catalog & payees
@bp.get("/catalog")
@require_customer
def catalog():
    return jsonify(portal.catalog(get_db(), request.args))


@bp.get("/catalog/<pid>")
@require_customer
def product(pid):
    return jsonify(portal.product(get_db(), pid))


@bp.get("/catalog/<pid>/qr/live")
@require_customer
def product_qr(pid):
    """The product's current public QR code, the same changing code as on the seller's screen."""
    db = get_db()
    portal.product(db, pid)  # 404 unless it is on sale
    return _live_qr(db, pid)


@bp.get("/merchants")
@require_customer
def merchants():
    return jsonify(portal.merchants(get_db(), request.args))


@bp.get("/locations")
@require_customer
def locations():
    return jsonify(portal.ALGERIA_WILAYAS)


@bp.post("/recipients/lookup")
@require_customer
def recipient_lookup():
    rate_limit(f"lookup:{_me()['user_id']}", 30, 600, "Too many recipient lookups. Try again in a few minutes.")
    return jsonify(portal.lookup_recipient(get_db(), _me()["user_id"], body().get("account_number") or ""))


@bp.post("/qr/resolve")
@require_customer
def qr_resolve():
    rate_limit(f"qr:{_me()['user_id']}", 30, 600, "Too many QR lookups. Try again in a few minutes.")
    return jsonify(portal.resolve_qr(get_db(), body().get("qr") or "", _me()))


# ------------------------------------------------------------------ checkout sessions (dynamic, single-use product QR)
@bp.post("/checkout/sessions")
@require_customer
def checkout_open():
    """Start buying a marketplace product, or a product whose printed QR code was scanned: a fresh,
    single-use, short-lived session bound to this buyer. Its QR / reference is resolved by the server."""
    rate_limit(f"checkout:{_me()['user_id']}", 60, 600, "Too many checkouts in a short time. Wait a few minutes.")
    data = body()
    db = get_db()
    pid = data.get("product_id")
    if not pid and data.get("qr"):
        hit = portal.resolve_qr(db, data["qr"], _me())
        if not hit.get("product"):
            raise bad_request("This QR code is not a product's code.", {"qr": "Not a product."})
        pid = hit["product"]["product_id"]
    if not isinstance(pid, str) or not pid:
        raise bad_request("Choose a product or scan its QR code.", {"product_id": "Required."})
    out = pr.open_for_buyer(db, _me(), pid, current_app.config["AMLG"])
    out["product"] = portal.product(db, pid)
    audit("portal.checkout_opened", "payment_request", out["reference"], {"product_id": pid, "from_qr": bool(data.get("qr"))})
    return jsonify(out), 201


# ------------------------------------------------------------------ payments
@bp.post("/payments/challenge")
@require_customer
def payment_challenge():
    """Server-computed summary + a single-use challenge bound to exactly this payment."""
    rate_limit(f"paych:{_me()['user_id']}", 40, 600, "Too many payment confirmations in a short time.")
    out = portal.challenge(get_db(), _me(), body(), device_id=request.headers.get("X-Device-Id"), ip=client_ip())
    if out["step_up"]["required"]:
        audit("portal.payment_step_up", "auth_challenge", out["challenge_id"], {"reasons": out["step_up"]["reasons"],
                                                                                "methods": out["methods"]})
    return jsonify(out)


@bp.post("/payments/preview")
@require_customer
def payment_preview():
    return jsonify(portal.preview(get_db(), _me(), body()))


@bp.post("/payments")
@require_customer
def payment_create():
    cfg = current_app.config["AMLG"]
    rate_limit(f"pay:{_me()['user_id']}", cfg.portal_payments_per_10min, 600,
               "Too many payments in a short time. Wait a few minutes and try again.")
    try:
        res = portal.initiate(get_db(), _me(), body(), idempotency_key=request.headers.get("Idempotency-Key", ""),
                              device_id=request.headers.get("X-Device-Id"), ip=client_ip(), stepup_ok=customer_stepup_fresh())
    except ApiError as e:  # every checkout attempt leaves a trace, also the refused ones
        audit("portal.payment_refused", "user", _me()["user_id"], {"code": e.code})
        raise
    replayed = res.pop("idempotent_replay", False)
    if replayed:  # same key, same details: the first result again, nothing was executed a second time
        audit("portal.payment_replayed", "transaction", res["reference"], None)
        resp = jsonify(res)
        resp.status_code = 201
        resp.headers["Idempotent-Replay"] = "true"
        return resp
    audit("portal.payment_initiated", "transaction", res["reference"],
          {"status": res["status"], "amount": res["amount"], "confirmed_with": res.get("confirmed_with")})
    return jsonify(res), 201


@bp.get("/transactions")
@require_customer
def history():
    return jsonify(portal.history(get_db(), _me()["user_id"], request.args))


@bp.get("/transactions/<tid>")
@require_customer
def transaction(tid):
    return jsonify(portal.result(get_db(), _me()["user_id"], tid))


@bp.get("/transactions/<tid>/receipt")
@require_customer
def transaction_receipt(tid):
    portal.result(get_db(), _me()["user_id"], tid)  # 404 unless it is the customer's own payment
    r = receipts.by_transaction(get_db(), _me()["user_id"], tid)
    if r is None:
        raise not_found("Receipt")  # no receipt until the payment is confirmed as executed
    return jsonify(r)


# ------------------------------------------------------------------ merchant payment requests (business accounts)
def _png(text: str) -> Response:
    return Response(qrgen.png(text, scale=10, border=4, ec="Q"), mimetype="image/png",
                    headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@bp.post("/merchant/requests")
@require_customer
def merchant_request_create():
    rate_limit(f"preq:{_me()['user_id']}", 60, 600, "Too many payment requests in a short time. Wait a few minutes.")
    cfg = current_app.config["AMLG"]
    r = pr.create(get_db(), _me(), body(), cfg)
    audit("portal.payment_request_created", "payment_request", r["reference"], {"amount": r["amount"]})
    return jsonify(r), 201


@bp.get("/merchant/requests")
@require_customer
def merchant_request_list():
    return jsonify(pr.list_mine(get_db(), _me(), current_app.config["AMLG"].timezone))


@bp.get("/merchant/requests/<ref>")
@require_customer
def merchant_request_get(ref):
    return jsonify(pr.get_mine(get_db(), _me(), ref, current_app.config["AMLG"].timezone))


@bp.get("/merchant/requests/<ref>/qr.png")
@require_customer
def merchant_request_png(ref):
    r = pr.get_mine(get_db(), _me(), ref, current_app.config["AMLG"].timezone)
    if r["status"] != "pending":  # a dead code (expired, cancelled, paid) is never drawn again: nobody can print or show it
        state = "used" if r["status"] in ("paid", "processing", "under_review", "declined") else r["status"]  # same codes as a scan
        raise ApiError(410, f"request_{state}", pr.STATUS_MESSAGES.get(state, "This payment request is no longer valid."))
    return _png(r["payload"])


@bp.post("/merchant/requests/<ref>/cancel")
@require_customer
def merchant_request_cancel(ref):
    r = pr.cancel(get_db(), _me(), ref, current_app.config["AMLG"].timezone)
    audit("portal.payment_request_cancelled", "payment_request", ref, None)
    return jsonify(r)


@bp.post("/merchant/requests/<ref>/regenerate")
@require_customer
def merchant_request_regenerate(ref):
    rate_limit(f"preq:{_me()['user_id']}", 60, 600, "Too many payment requests in a short time. Wait a few minutes.")
    r = pr.regenerate(get_db(), _me(), ref, current_app.config["AMLG"])
    audit("portal.payment_request_regenerated", "payment_request", r["reference"], {"replaces": ref})
    return jsonify(r), 201


@bp.get("/payment-requests/<ref>/status")
@require_customer
def payer_request_status(ref):
    """The payer's view of a request they paid: same status as the merchant sees."""
    return jsonify(pr.status_for_payer(get_db(), _me()["user_id"], ref))


# ------------------------------------------------------------------ account QR (receive a transfer)
@bp.get("/account-qr")
@require_customer
def account_qr():
    token = pr.account_token(get_db(), _me()["user_id"])
    return jsonify({"payload": pr.account_payload(token), "type": "ACCOUNT"})


@bp.get("/account-qr.png")
@require_customer
def account_qr_png():
    return _png(pr.account_payload(pr.account_token(get_db(), _me()["user_id"])))


@bp.post("/account-qr/rotate")
@require_customer
def account_qr_rotate():
    token = pr.account_token(get_db(), _me()["user_id"], rotate=True)
    audit("portal.account_qr_rotated", "user", _me()["user_id"], None)
    return jsonify({"payload": pr.account_payload(token), "type": "ACCOUNT"})


# ------------------------------------------------------------------ MEGU (customer's own account only)
@bp.post("/assistant")
@require_customer
def assistant_ask():
    """MEGU for customers (persons and companies). Scope = this customer's own records; never staff data."""
    from ..services import megu, megu_tools
    rate_limit(f"assistant:c:{_me()['user_id']}", 30, 60, "Too many questions in a minute. Wait a moment.")
    data = request.get_json(silent=True) or {}
    db = get_db()
    out = megu.ask(db, megu_tools.customer_principal(db, _me()), data.get("message"), data.get("history"),
                   current_app.config["AMLG"])
    refs = out.pop("refs", None) or ([(out["intent"], out["ref"])] if out.get("ref") else [])
    for intent, ref in refs:
        audit("portal.assistant.lookup", intent, ref, {"mode": out.get("mode")})
    if out.get("mode") == "llm":
        audit("portal.assistant.llm", "assistant", None, {"model": out.get("model"), "tools": out.get("tools")})
    return jsonify(out)


# ------------------------------------------------------------------ identity verification (KYC persons, KYB companies)
def _vactor() -> dict:
    return {"type": "customer", "name": _me()["user_id"]}


@bp.get("/verification")
@require_customer
def verification_get():
    return jsonify(kyc.customer_view(get_db(), _me()["user_id"], current_app.config["AMLG"]))


@bp.put("/verification/declaration")
@require_customer
def verification_declaration():
    db = get_db()
    with atomic(db):
        kyc.save_declaration(db, _me()["user_id"], body(), _vactor(), by_customer=True)
    audit("portal.kyc.declaration_saved", "user", _me()["user_id"], None)
    return jsonify({"saved": True})


@bp.post("/verification/documents")
@require_customer
def verification_document():
    rate_limit(f"kycdoc:c:{_me()['user_id']}", 20, 600, "Too many uploads. Wait a few minutes.")
    f = request.files.get("file")
    if f is None:
        raise bad_request("Choose a file.", {"file": "Required."})
    cfg = current_app.config["AMLG"]
    db = get_db()
    with atomic(db):
        r = kyc.add_document(db, _me()["user_id"], request.form.get("doc_type", ""), f.filename, f.read(cfg.kyc_doc_max_bytes + 1),
                             request.form.get("document_expiry") or None, _vactor(), cfg, by_customer=True)
    audit("portal.kyc.document_added", "kyc_document", r["document_id"], {"sha256": r["sha256"]})
    return jsonify({"document_id": r["document_id"]}), 201


@bp.get("/verification/documents/<int:doc_id>")
@require_customer
def verification_document_get(doc_id):
    db = get_db()
    case = kyc.get_case(db, _me()["user_id"])
    if case is None:
        raise not_found("Document")
    d, data = kyc.read_document(db, doc_id, current_app.config["AMLG"], case_id=case["case_id"])  # own documents only
    ext = {"application/pdf": "pdf", "image/jpeg": "jpg", "image/png": "png"}[d["mime_type"]]
    return Response(data, mimetype=d["mime_type"], headers={
        "Content-Disposition": f'attachment; filename="document-{doc_id}.{ext}"', "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox; default-src 'none'"})


@bp.post("/verification/parties")
@require_customer
def verification_party_add():
    db = get_db()
    with atomic(db):
        r = kyc.add_party(db, _me()["user_id"], body(), _vactor(), by_customer=True)
    audit("portal.kyb.party_added", "user", _me()["user_id"], {"party_id": r["party_id"]})
    return jsonify(r), 201


@bp.delete("/verification/parties/<int:pid>")
@require_customer
def verification_party_remove(pid):
    db = get_db()
    with atomic(db):
        kyc.remove_party(db, _me()["user_id"], pid, _vactor(), by_customer=True)
    audit("portal.kyb.party_removed", "user", _me()["user_id"], {"party_id": pid})
    return jsonify({"removed": True})


@bp.post("/verification/submit")
@require_customer
def verification_submit():
    from ..services import customer_risk
    cfg = current_app.config["AMLG"]
    db = get_db()
    with atomic(db):
        out = kyc.submit(db, _me()["user_id"], _vactor(), cfg, by_customer=True)
        customer_risk.assess(db, _me()["user_id"], cfg, "verification submitted", only_if_changed=True)
    audit("portal.kyc.submitted", "user", _me()["user_id"], {"status": out["status"]})
    # the customer sees that it was submitted, not the internal flags (screening, matching)
    return jsonify({"status": "IN_REVIEW" if out["status"] in ("IN_REVIEW", "NEEDS_REVIEW") else out["status"]})
