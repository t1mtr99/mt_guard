"""Payment confirmation: passkeys (WebAuthn / FIDO2) and two-factor codes bound to one payment.

Biometrics (Face ID, fingerprint, Windows Hello, Android screen lock) are checked BY THE DEVICE.
The server only ever receives a public key at registration and, at payment time, a signature made
by the device after the user verified themselves (the WebAuthn "user verified" flag is required).
No fingerprint, face template or biometric secret exists anywhere in this application.

Flow (every portal payment when AMLG_PORTAL_AUTH_EVERY_PAYMENT=1):
1. POST /api/portal/payments/challenge  with the payment details. The server validates them,
   computes the amount itself and stores a single-use challenge (5 min) bound to
   SHA-256(customer, payee, product, quantity, amount, QR / request, purpose, method).
2. The device signs the challenge (passkey), or the customer types a 6-digit code (2FA).
3. POST /api/portal/payments with the same details + {auth: {challenge_id, method, ...}}.
   The server recomputes the binding from the details it validates again: a different payee,
   product, quantity or amount (transaction substitution) is refused; a used, expired or
   foreign challenge is refused; the challenge is consumed before the payment is written,
   so it can never be replayed.
How a payment is confirmed depends on the account and on the risk (payment_risk.py):
* an account with a passkey or 2FA always uses it. A passkey proves possession of the device and the user's
  verification on it; it is not "the second factor of a password" and is managed separately from 2FA;
* an account without either confirms an ordinary payment explicitly ('confirm', bound to the same challenge);
* when the payment is risky, it must prove more: a one-time code sent by e-mail when e-mail is configured,
  otherwise the password again. A password alone is a weak answer to a high amount, unusual activity or repeated
  wrong attempts: such a payment is then held for review by the bank and never approved automatically.
Wrong answers are counted on the challenge; after AMLG_STEPUP_MAX_ATTEMPTS it can no longer be used.

For a 2FA code the binding comes from the server-held challenge (a TOTP code cannot carry the
amount itself); the code is single-use (replay protection of the authenticator factor).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import timedelta
from urllib.parse import urlparse

from flask import current_app, request
import webauthn
from webauthn.helpers import options_to_json
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor, ResidentKeyRequirement,
                                      UserVerificationRequirement)

from .. import crypto
from ..db import atomic
from ..errors import ApiError, bad_request, not_found
from ..security import iso, now_utc, parse_iso, rate_limit, verify_password
from . import geo, mfa


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _cfg():
    return current_app.config["AMLG"]


def rp_id() -> str:
    cfg = _cfg()
    return cfg.webauthn_rp_id or (urlparse(request.host_url).hostname or "localhost")


def origins() -> list[str]:
    cfg = _cfg()
    return list(cfg.webauthn_origins) or [request.host_url.rstrip("/")]


def _user_handle(ptype: str, pid: str) -> bytes:
    # opaque, stable, no personal data
    return hashlib.sha256(f"amlg-webauthn:{ptype}:{pid}".encode()).digest()


def _new_challenge(conn, ptype: str, pid: str, purpose: str, *, binding: str | None = None, amount: int | None = None) -> tuple[str, bytes]:
    raw = secrets.token_bytes(32)
    cid = "ch_" + secrets.token_urlsafe(18)
    now = now_utc()
    conn.execute("""INSERT INTO auth_challenge(challenge_id, principal_type, principal_id, purpose, challenge, binding, amount, created_at,
                    expires_at) VALUES (?,?,?,?,?,?,?,?,?)""",
                 (cid, ptype, pid, purpose, b64u(raw), binding, amount, iso(now),
                  iso(now + timedelta(minutes=_cfg().auth_challenge_minutes))))
    return cid, raw


def _active_credentials(conn, ptype: str, pid: str):
    return conn.execute("SELECT * FROM webauthn_credential WHERE principal_type = ? AND principal_id = ? AND revoked_at IS NULL",
                        (ptype, pid)).fetchall()


# ------------------------------------------------------------------ passkey management

def list_passkeys(conn, ptype: str, pid: str) -> list[dict]:
    return [{"credential_id": r["credential_id"][:12] + "…", "id": r["credential_id"], "label": r["label"],
             "created_at": r["created_at"], "last_used_at": r["last_used_at"], "synced": bool(r["backed_up"])}
            for r in _active_credentials(conn, ptype, pid)]


def registration_options(conn, ptype: str, pid: str, user_name: str, display_name: str) -> dict:
    cid, raw = _new_challenge(conn, ptype, pid, "passkey_register")
    opts = webauthn.generate_registration_options(
        rp_id=rp_id(), rp_name=_cfg().webauthn_rp_name, user_name=user_name[:64], user_display_name=display_name[:64],
        user_id=_user_handle(ptype, pid), challenge=raw, timeout=120000,
        authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.PREFERRED,
                                                               user_verification=UserVerificationRequirement.REQUIRED),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=unb64u(r["credential_id"])) for r in _active_credentials(conn, ptype, pid)])
    return {"challenge_id": cid, "publicKey": json.loads(options_to_json(opts))}


def _take(conn, ptype: str, pid: str, cid: str, purpose: str):
    ch = conn.execute("SELECT * FROM auth_challenge WHERE challenge_id = ? AND principal_type = ? AND principal_id = ? AND purpose = ?",
                      (cid or "", ptype, pid, purpose)).fetchone()
    if ch is None:
        raise ApiError(403, "challenge_invalid", "This confirmation is not valid. Start again.")
    if ch["used_at"]:
        raise ApiError(409, "challenge_used", "This confirmation was already used. Start again.")
    if parse_iso(ch["expires_at"]) <= now_utc():
        raise ApiError(403, "challenge_expired", "This confirmation expired. Start again.")
    return ch


def _consume(conn, cid: str, method: str | None) -> None:
    if conn.execute("UPDATE auth_challenge SET used_at = ?, method = ? WHERE challenge_id = ? AND used_at IS NULL",
                    (iso(now_utc()), method, cid)).rowcount != 1:
        raise ApiError(409, "challenge_used", "This confirmation was already used. Start again.")


def register_passkey(conn, ptype: str, pid: str, data: dict) -> dict:
    if not isinstance(data, dict) or not isinstance(data.get("credential"), dict):
        raise bad_request("Missing passkey response.")
    ch = _take(conn, ptype, pid, data.get("challenge_id"), "passkey_register")
    try:
        v = webauthn.verify_registration_response(credential=data["credential"], expected_challenge=unb64u(ch["challenge"]),
                                                  expected_rp_id=rp_id(), expected_origin=origins(), require_user_verification=True)
    except (InvalidRegistrationResponse, ValueError, KeyError, TypeError) as e:
        _consume(conn, ch["challenge_id"], "passkey")
        raise ApiError(400, "passkey_invalid", "The device's response could not be verified.", {"reason": str(e)[:200]}) from None
    _consume(conn, ch["challenge_id"], "passkey")
    cred_id = b64u(v.credential_id)
    if conn.execute("SELECT 1 FROM webauthn_credential WHERE credential_id = ?", (cred_id,)).fetchone():
        raise ApiError(409, "passkey_exists", "This passkey is already registered.")
    transports = (data["credential"].get("response") or {}).get("transports")
    label = (data.get("label") or "").strip()[:80] or "Passkey"
    conn.execute("""INSERT INTO webauthn_credential(credential_id, principal_type, principal_id, public_key, sign_count, aaguid, transports,
                    label, backed_up, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                 (cred_id, ptype, pid, v.credential_public_key, v.sign_count, str(v.aaguid) if v.aaguid else None,
                  json.dumps(transports) if isinstance(transports, list) else None, label, int(bool(v.credential_backed_up)),
                  iso(now_utc())))
    return {"id": cred_id, "label": label}


def revoke_passkey(conn, ptype: str, pid: str, cred_id: str) -> None:
    if conn.execute("UPDATE webauthn_credential SET revoked_at = ? WHERE credential_id = ? AND principal_type = ? AND principal_id = ? "
                    "AND revoked_at IS NULL", (iso(now_utc()), cred_id, ptype, pid)).rowcount != 1:
        raise not_found("Passkey")


# ------------------------------------------------------------------ payment confirmation

def binding_of(user_id: str, o: dict) -> str:
    canon = {"payer": user_id, "purpose": o["purpose"], "method": o["payment_method"], "payee": o["receiver"],
             "product": o.get("product_id"), "quantity": o.get("quantity", 1), "amount": o["amount"],
             "qr": o.get("qr_code_id"), "request": o.get("request_id")}
    return hashlib.sha256(json.dumps(canon, sort_keys=True).encode()).hexdigest()


def _code_hash(nonce: str, code: str) -> str:
    return nonce + ":" + crypto.keyed_hash("payment-code", f"{nonce}:{code}")


def payment_challenge(conn, user_id: str, o: dict, risk: dict) -> dict:
    """`risk` = {"required": bool, "reasons": [...]} from payment_risk.assess. Not called inside a transaction:
    the e-mail (when used) is sent before the database is locked."""
    cfg = _cfg()
    creds = _active_credentials(conn, "customer", user_id)
    totp = mfa.is_enabled(conn, "customer", user_id)
    code_hash, sent_to = None, None
    if creds or totp:
        methods = (["passkey"] if creds else []) + (["totp"] if totp else [])
    elif cfg.require_customer_2fa:
        raise ApiError(403, "auth_method_required",
                       "Add a passkey or set up two-factor authentication before paying.")
    elif not risk["required"]:
        methods = ["confirm"]
    else:
        methods = ["password"]
        if cfg.email_enabled:
            rate_limit(f"paycode:{user_id}", 5, 600, "Too many codes requested. Wait a few minutes.")
            code, nonce = f"{secrets.randbelow(10**6):06d}", secrets.token_hex(8)
            from . import notify
            sent_to = notify.send_now(conn, cfg, user_id, "Your payment code",
                                      f"Code: {code}\n\nIt confirms one payment and expires in {cfg.auth_challenge_minutes} minutes. "
                                      "If you are not paying anything now, change your password and contact your bank.")
            if sent_to:
                methods, code_hash = ["email_code"], _code_hash(nonce, code)
    with atomic(conn):
        cid, raw = _new_challenge(conn, "customer", user_id, "payment", binding=binding_of(user_id, o), amount=o["amount"])
        conn.execute("INSERT INTO payment_step_up(challenge_id, required, methods, reasons, code_hash, created_at) VALUES (?,?,?,?,?,?)",
                     (cid, int(risk["required"]), json.dumps(methods), json.dumps(risk["reasons"]), code_hash, iso(now_utc())))
    out = {"challenge_id": cid, "methods": methods, "step_up": {"required": risk["required"], "reasons": risk["reasons"]},
           "will_be_held": methods == ["password"] and geo.password_is_weak(risk["reasons"]), "sent_to": sent_to,
           "expires_in": cfg.auth_challenge_minutes * 60, "publicKey": None}
    if creds:
        opts = webauthn.generate_authentication_options(
            rp_id=rp_id(), challenge=raw, timeout=120000, user_verification=UserVerificationRequirement.REQUIRED,
            allow_credentials=[PublicKeyCredentialDescriptor(id=unb64u(r["credential_id"])) for r in creds])
        out["publicKey"] = json.loads(options_to_json(opts))
    return out


def _wrong(conn, cid: str) -> None:
    conn.execute("UPDATE payment_step_up SET attempts = attempts + 1 WHERE challenge_id = ?", (cid,))


def _done(conn, cid: str, method: str) -> None:
    _consume(conn, cid, method if method in ("passkey", "totp") else None)
    conn.execute("UPDATE payment_step_up SET method_used = ? WHERE challenge_id = ?", (method, cid))


def confirm_payment(conn, user_id: str, auth: dict, o: dict, risk: dict) -> str:
    """Verify and consume the challenge for exactly these payment details. Returns the method used.
    `risk` is assessed again at payment time: a payment that became risky since the challenge needs a new one."""
    if not isinstance(auth, dict) or not auth.get("challenge_id"):
        raise ApiError(403, "payment_auth_required", "Confirm this payment with your passkey or a verification code.")
    ch = _take(conn, "customer", user_id, auth["challenge_id"], "payment")
    if ch["binding"] != binding_of(user_id, o) or ch["amount"] != o["amount"]:
        raise ApiError(409, "payment_changed", "The payment details differ from what you confirmed. Review and confirm again.")
    method = auth.get("method")
    su = conn.execute("SELECT * FROM payment_step_up WHERE challenge_id = ?", (ch["challenge_id"],)).fetchone()
    if su is None:  # opened before this rule existed (challenges live a few minutes)
        raise ApiError(403, "challenge_invalid", "This confirmation is not valid. Start again.")
    if su["attempts"] >= _cfg().stepup_max_attempts:
        _consume(conn, ch["challenge_id"], None)
        raise ApiError(403, "challenge_locked", "Too many wrong attempts. Start the payment again.")
    if method not in json.loads(su["methods"]):
        raise ApiError(403, "method_not_allowed", "This payment cannot be confirmed that way.",
                       {"method": " | ".join(json.loads(su["methods"]))})
    if risk["required"] and method == "confirm":
        raise ApiError(409, "confirmation_changed", "This payment now needs a stronger confirmation. Confirm it again.")
    if method == "confirm":
        _done(conn, ch["challenge_id"], method)
        return method
    if method in ("password", "email_code"):
        from ..security import otp_guard
        otp_guard("customer", user_id)
        if method == "password":
            row = conn.execute("SELECT password_hash FROM customer_credential WHERE user_id = ?", (user_id,)).fetchone()
            ok = bool(row) and isinstance(auth.get("password"), str) and verify_password(row["password_hash"], auth["password"][:200])
        else:
            code = str(auth.get("code") or "").strip()
            ok = bool(su["code_hash"]) and hmac.compare_digest(su["code_hash"], _code_hash(su["code_hash"].split(":")[0], code))
        if not ok:
            _wrong(conn, ch["challenge_id"])
            raise ApiError(401, "otp_invalid", "The password is not correct." if method == "password" else "The verification code is not valid.")
        _done(conn, ch["challenge_id"], method)
        return method
    if method == "passkey":
        cred = auth.get("credential")
        if not isinstance(cred, dict) or not isinstance(cred.get("id"), str):
            raise bad_request("Missing passkey response.")
        row = conn.execute("SELECT * FROM webauthn_credential WHERE credential_id = ? AND principal_type = 'customer' AND principal_id = ? "
                           "AND revoked_at IS NULL", (cred["id"], user_id)).fetchone()
        if row is None:
            raise ApiError(403, "passkey_unknown", "This passkey is not registered on your account.")
        try:
            v = webauthn.verify_authentication_response(
                credential=cred, expected_challenge=unb64u(ch["challenge"]), expected_rp_id=rp_id(), expected_origin=origins(),
                credential_public_key=row["public_key"], credential_current_sign_count=row["sign_count"], require_user_verification=True)
        except (InvalidAuthenticationResponse, ValueError, KeyError, TypeError) as e:
            # not counted as a wrong attempt: a signature cannot be guessed, so counting would only let a forger block the payer
            raise ApiError(403, "passkey_invalid", "Your device's confirmation could not be verified.", {"reason": str(e)[:200]}) from None
        _done(conn, ch["challenge_id"], "passkey")
        conn.execute("UPDATE webauthn_credential SET sign_count = ?, last_used_at = ? WHERE credential_id = ?",
                     (v.new_sign_count, iso(now_utc()), row["credential_id"]))
        return "passkey"
    if method == "totp":
        code = str(auth.get("code") or "").strip()
        if not code.isdigit() or len(code) != 6:
            raise bad_request("Enter the 6-digit code from your authenticator app.", {"code": "6 digits."})
        from ..security import otp_guard
        otp_guard("customer", user_id)  # same brute-force limit as step-up (5 tries / 5 min), then the database lockout
        if not mfa.verify(conn, "customer", user_id, code, allow_recovery=False):
            _wrong(conn, ch["challenge_id"])
            raise ApiError(401, "otp_invalid", "The verification code is not valid.")
        _done(conn, ch["challenge_id"], "totp")
        return "totp"
    raise bad_request("Choose passkey or verification code.", {"method": "passkey | totp"})
