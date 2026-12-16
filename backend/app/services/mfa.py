"""Two-factor authentication (TOTP) and trusted devices for every human: staff and customers.

* Secrets are encrypted at rest (AES-256-GCM, key outside the database) and bound to their
  owner with associated data, so a ciphertext copied to another account does not decrypt.
* Recovery codes: 10, single use, stored as keyed hashes.
* Codes cannot be replayed (last accepted time step is stored).
* Trusted devices: random 256-bit token in an HttpOnly cookie, stored as a keyed hash,
  valid exactly 7 days from creation (never extended), revocable, never accepted for
  step-up verification of sensitive operations.
"""
from __future__ import annotations

import logging
from datetime import timedelta

from .. import crypto, totp
from ..db import atomic
from ..errors import ApiError, bad_request, not_found
from ..security import iso, now_utc, parse_iso

log = logging.getLogger("amlg")

TRUST_SECONDS = 7 * 24 * 3600  # exactly 7 days


def _pid(principal_id) -> str:
    return str(principal_id)


def _aad(ptype: str, pid: str) -> str:
    return f"{ptype}:{pid}"


def status(conn, ptype: str, principal_id) -> dict:
    pid = _pid(principal_id)
    f = conn.execute("SELECT enabled, enabled_at FROM mfa_factor WHERE principal_type = ? AND principal_id = ?", (ptype, pid)).fetchone()
    left = conn.execute("SELECT COUNT(*) FROM mfa_recovery_code WHERE principal_type = ? AND principal_id = ? AND used_at IS NULL",
                        (ptype, pid)).fetchone()[0]
    return {"enabled": bool(f and f["enabled"]), "enabled_at": f["enabled_at"] if f else None, "recovery_codes_left": left}


def is_enabled(conn, ptype: str, principal_id) -> bool:
    return status(conn, ptype, principal_id)["enabled"]


def setup(conn, ptype: str, principal_id, account_label: str, *, replacing: bool = False) -> dict:
    """Create a new pending secret. While 2FA is on, replacing requires a step-up (checked by the caller)."""
    pid = _pid(principal_id)
    cur = conn.execute("SELECT enabled FROM mfa_factor WHERE principal_type = ? AND principal_id = ?", (ptype, pid)).fetchone()
    if cur and cur["enabled"] and not replacing:
        raise bad_request("Two-factor authentication is already on.")
    secret = totp.new_secret()
    with atomic(conn):
        if cur:
            # the active secret keeps working until the new one is confirmed
            conn.execute("UPDATE mfa_factor SET pending_secret_enc = ? WHERE principal_type = ? AND principal_id = ?",
                         (crypto.encrypt(secret, "totp-pending", _aad(ptype, pid)), ptype, pid))
        else:
            conn.execute("INSERT INTO mfa_factor(principal_type, principal_id, secret_enc, enabled, created_at) VALUES (?,?,?,0,?)",
                         (ptype, pid, crypto.encrypt(secret, "totp", _aad(ptype, pid)), iso(now_utc())))
    return {"secret": secret, "otpauth_uri": totp.provisioning_uri(secret, account_label)}


def _pending_secret(conn, ptype: str, pid: str) -> str | None:
    r = conn.execute("SELECT pending_secret_enc FROM mfa_factor WHERE principal_type = ? AND principal_id = ?", (ptype, pid)).fetchone()
    return crypto.decrypt(r["pending_secret_enc"], "totp-pending", _aad(ptype, pid)) if r and r["pending_secret_enc"] else None


def _secret(conn, ptype: str, pid: str) -> tuple[str | None, dict | None]:
    f = conn.execute("SELECT * FROM mfa_factor WHERE principal_type = ? AND principal_id = ?", (ptype, pid)).fetchone()
    if f is None or not f["secret_enc"]:
        return None, None
    return crypto.decrypt(f["secret_enc"], "totp", _aad(ptype, pid)), dict(f)


def enable(conn, ptype: str, principal_id, code: str) -> list[str]:
    """Confirm the pending/new secret with a code; returns 10 fresh recovery codes (shown once)."""
    pid = _pid(principal_id)
    pending = _pending_secret(conn, ptype, pid)
    secret, f = _secret(conn, ptype, pid)
    candidate = pending or (secret if f and not f["enabled"] else None)
    if not candidate:
        raise bad_request("Start the setup first.")
    step = totp.verify(candidate, code, None)
    if step is None:
        raise bad_request("The code does not match. Check the time on your phone and try again.", {"code": "Invalid code."})
    codes = totp.new_recovery_codes()
    now = iso(now_utc())
    with atomic(conn):
        conn.execute("UPDATE mfa_factor SET secret_enc = ?, pending_secret_enc = NULL, enabled = 1, last_step = ?, enabled_at = ? "
                     "WHERE principal_type = ? AND principal_id = ?",
                     (crypto.encrypt(candidate, "totp", _aad(ptype, pid)), step, now, ptype, pid))
        conn.execute("DELETE FROM mfa_recovery_code WHERE principal_type = ? AND principal_id = ?", (ptype, pid))
        conn.executemany("INSERT INTO mfa_recovery_code(principal_type, principal_id, code_hash) VALUES (?,?,?)",
                         [(ptype, pid, crypto.keyed_hash("recovery", c.strip().lower())) for c in codes])
        # a new factor means previously trusted devices are no longer trusted
        revoke_devices(conn, ptype, pid, "two-factor changed")
    return codes


MFA_LOCK_FAILURES = 10          # wrong codes ...
MFA_LOCK_WINDOW_MIN = 15        # ... within this many minutes lock code verification for the account


def _locked(conn, ptype: str, pid: str) -> bool:
    since = (now_utc() - timedelta(minutes=MFA_LOCK_WINDOW_MIN)).strftime("%Y-%m-%dT%H:%M:%S")
    n = conn.execute("SELECT COUNT(*) FROM mfa_failure WHERE principal_type = ? AND principal_id = ? AND created_at >= ?",
                     (ptype, pid, since)).fetchone()[0]
    return n >= MFA_LOCK_FAILURES


def verify(conn, ptype: str, principal_id, code: str, *, allow_recovery: bool = True) -> bool:
    """Check a 6-digit code (or a recovery code). Failures are stored in the database, so the
    lockout survives restarts and applies across workers (the in-memory limiter is per process)."""
    pid = _pid(principal_id)
    secret, f = _secret(conn, ptype, pid)
    if not f or not f["enabled"]:
        return False
    if _locked(conn, ptype, pid):
        raise ApiError(429, "mfa_locked", f"Too many wrong verification codes. Try again in {MFA_LOCK_WINDOW_MIN} minutes.")
    ok = _verify(conn, ptype, pid, secret, f, (code or "").strip(), allow_recovery)
    if ok:
        conn.execute("DELETE FROM mfa_failure WHERE principal_type = ? AND principal_id = ?", (ptype, pid))
    else:
        conn.execute("DELETE FROM mfa_failure WHERE created_at < ?", ((now_utc() - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S"),))
        conn.execute("INSERT INTO mfa_failure(principal_type, principal_id, created_at) VALUES (?,?,?)",
                     (ptype, pid, now_utc().strftime("%Y-%m-%dT%H:%M:%S")))
        if _locked(conn, ptype, pid):
            log.warning("Two-factor verification locked for %s %s after repeated wrong codes", ptype, pid)
    return ok


def _verify(conn, ptype, pid, secret, f, code, allow_recovery) -> bool:
    step = totp.verify(secret, code, f["last_step"])
    if step is not None:
        conn.execute("UPDATE mfa_factor SET last_step = ? WHERE principal_type = ? AND principal_id = ?", (step, ptype, pid))
        return True
    if allow_recovery and "-" in code:
        norm = code.lower()
        for h in (crypto.keyed_hash("recovery", norm), "sha256:" + totp.hash_recovery(norm)):
            cur = conn.execute("UPDATE mfa_recovery_code SET used_at = ? WHERE principal_type = ? AND principal_id = ? "
                               "AND code_hash = ? AND used_at IS NULL", (iso(now_utc()), ptype, pid, h))
            if cur.rowcount == 1:
                return True
    return False


def regenerate_recovery(conn, ptype: str, principal_id) -> list[str]:
    pid = _pid(principal_id)
    if not is_enabled(conn, ptype, pid):
        raise bad_request("Two-factor authentication is not on.")
    codes = totp.new_recovery_codes()
    with atomic(conn):
        conn.execute("DELETE FROM mfa_recovery_code WHERE principal_type = ? AND principal_id = ?", (ptype, pid))
        conn.executemany("INSERT INTO mfa_recovery_code(principal_type, principal_id, code_hash) VALUES (?,?,?)",
                         [(ptype, pid, crypto.keyed_hash("recovery", c)) for c in codes])
    return codes


def reset(conn, ptype: str, principal_id) -> None:
    """Remove the factor (lost phone, verified identity). The owner must enrol again at next sign-in."""
    pid = _pid(principal_id)
    with atomic(conn):
        conn.execute("DELETE FROM mfa_factor WHERE principal_type = ? AND principal_id = ?", (ptype, pid))
        conn.execute("DELETE FROM mfa_recovery_code WHERE principal_type = ? AND principal_id = ?", (ptype, pid))
        revoke_devices(conn, ptype, pid, "two-factor reset")


# ---------------------------------------------------------------- trusted devices

def trust_device(conn, ptype: str, principal_id, label: str, ip: str) -> tuple[str, int]:
    """Returns (raw token for the cookie, max_age seconds). Valid exactly 7 days."""
    import secrets as _s
    raw = _s.token_urlsafe(32)
    now = now_utc()
    conn.execute("INSERT INTO trusted_device(principal_type, principal_id, token_hash, label, created_at, expires_at, created_ip) "
                 "VALUES (?,?,?,?,?,?,?)",
                 (ptype, _pid(principal_id), crypto.keyed_hash("device", raw), label[:120], iso(now),
                  iso(now + timedelta(seconds=TRUST_SECONDS)), ip))
    return raw, TRUST_SECONDS


def device_valid(conn, ptype: str, principal_id, raw: str | None) -> bool:
    if not raw:
        return False
    r = conn.execute("SELECT device_id, expires_at, revoked_at FROM trusted_device WHERE token_hash = ? AND principal_type = ? "
                     "AND principal_id = ?", (crypto.keyed_hash("device", raw), ptype, _pid(principal_id))).fetchone()
    if r is None or r["revoked_at"] or parse_iso(r["expires_at"]) <= now_utc():
        return False
    conn.execute("UPDATE trusted_device SET last_used_at = ? WHERE device_id = ?", (iso(now_utc()), r["device_id"]))
    return True


def list_devices(conn, ptype: str, principal_id, current_raw: str | None = None) -> list[dict]:
    cur_hash = crypto.keyed_hash("device", current_raw) if current_raw else None
    out = []
    for r in conn.execute("SELECT * FROM trusted_device WHERE principal_type = ? AND principal_id = ? ORDER BY created_at DESC",
                          (ptype, _pid(principal_id))):
        active = not r["revoked_at"] and parse_iso(r["expires_at"]) > now_utc()
        out.append({"device_id": r["device_id"], "label": r["label"], "created_at": r["created_at"], "expires_at": r["expires_at"],
                    "last_used_at": r["last_used_at"], "created_ip": r["created_ip"], "active": active,
                    "revoked_at": r["revoked_at"], "revoked_reason": r["revoked_reason"], "current": r["token_hash"] == cur_hash})
    return out


def revoke_device(conn, ptype: str, principal_id, device_id: int) -> None:
    cur = conn.execute("UPDATE trusted_device SET revoked_at = ?, revoked_reason = 'revoked by owner' WHERE device_id = ? "
                       "AND principal_type = ? AND principal_id = ? AND revoked_at IS NULL",
                       (iso(now_utc()), device_id, ptype, _pid(principal_id)))
    if not cur.rowcount:
        raise not_found("Trusted device")


def revoke_devices(conn, ptype: str, principal_id, reason: str) -> int:
    return conn.execute("UPDATE trusted_device SET revoked_at = ?, revoked_reason = ? WHERE principal_type = ? AND principal_id = ? "
                        "AND revoked_at IS NULL", (iso(now_utc()), reason, ptype, _pid(principal_id))).rowcount


def require_code(conn, ptype: str, principal_id, code: str | None) -> None:
    if not code or not verify(conn, ptype, principal_id, code):
        raise ApiError(401, "otp_invalid", "The verification code is not valid.")


def label_from_ua(ua: str) -> str:
    ua = ua or ""
    browser = next((b for b in ("Edg", "Firefox", "Chrome", "Safari") if b in ua), "Browser")
    os_ = next((o for o in ("Android", "iPhone", "iPad", "Windows", "Mac OS", "Linux") if o in ua), "")
    return f"{'Edge' if browser == 'Edg' else browser}{' · ' + os_ if os_ else ''}"
