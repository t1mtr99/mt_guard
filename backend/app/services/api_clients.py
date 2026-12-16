"""Machine clients (banks, payment switch, core banking).

Two kinds:

* oauth2 (recommended): OAuth 2.0 client-credentials. The client exchanges its
  client_id + client_secret for a short-lived access token (15 min), and signs every request
  with a separate HMAC signing secret (X-AMLG-Signature) plus a single-use nonce. Secrets are
  shown once; the client secret is stored as a keyed hash, the signing secret encrypted
  (AES-GCM, key outside the database). Rotation keeps the previous secrets valid for 24 h.
  Optional mTLS: the client certificate fingerprint verified by the reverse proxy.
* legacy_token: the original static bearer token with only `transactions:authorize`.
  Kept for existing integrations; new integrations should use oauth2.
"""
from __future__ import annotations

import hmac
import re
import secrets
from datetime import timedelta

from .. import crypto
from ..db import atomic
from ..errors import ApiError, bad_request, conflict, not_found
from ..security import iso, now_utc, parse_iso, token_hash
from ..validation import Validator

SCOPES = {
    "transactions:submit": "Submit transactions for analysis",
    "transactions:read": "Read decision and execution status of the bank's own transactions",
    "transactions:authorize": "Hand an APPROVED transaction to execution (processing gate)",
    "execution:report": "Report the execution result (executed / failed / reversed)",
}
LEGACY_SCOPES = ("transactions:authorize",)
ROTATION_GRACE_HOURS = 24
_FPR = re.compile(r"^[0-9A-Fa-f:]{40,128}$")


def _public(r) -> dict:
    return {"client_id": r["client_id"], "name": r["name"], "bank_id": r["bank_id"], "auth_type": r["auth_type"],
            "client_uid": r["client_uid"], "token_hint": r["token_hint"], "scopes": r["scopes"].split(),
            "mtls": bool(r["mtls_fingerprint"]), "is_active": bool(r["is_active"]), "created_at": r["created_at"],
            "rotated_at": r["rotated_at"], "last_used_at": r["last_used_at"],
            "rotation_grace_until": r["prev_valid_until"], "created_by": r["created_by_name"] if "created_by_name" in r.keys() else None}


def list_clients(conn, bank: str | None) -> list[dict]:
    sql = """SELECT c.*, s.full_name AS created_by_name FROM api_client c LEFT JOIN staff_account s ON s.account_id = c.created_by"""
    rows = conn.execute(sql + (" WHERE c.bank_id = ?" if bank else "") + " ORDER BY c.is_active DESC, c.name",
                        (bank,) if bank else ()).fetchall()
    return [_public(r) for r in rows]


def validate_request(conn, data: dict, bank: str | None) -> dict:
    o = (Validator(data).text("name", required=True, min_len=3, max_len=80)
         .choice("auth_type", ["oauth2", "legacy_token"]).text("bank_id", max_len=32).text("mtls_fingerprint", max_len=128).check())
    auth_type = o.get("auth_type") or "oauth2"
    scopes = data.get("scopes") or (list(LEGACY_SCOPES) if auth_type == "legacy_token" else ["transactions:submit", "transactions:read"])
    if not isinstance(scopes, list) or not scopes or any(s not in SCOPES for s in scopes):
        raise bad_request("Unknown scope.", {"scopes": "Allowed: " + ", ".join(SCOPES)})
    if auth_type == "legacy_token" and set(scopes) - set(LEGACY_SCOPES):
        raise bad_request("Legacy tokens only allow transactions:authorize.", {"scopes": "Use an OAuth2 client for more scopes."})
    bank_id = bank or o.get("bank_id")
    if auth_type == "oauth2" and not bank_id:
        raise bad_request("An OAuth2 client belongs to one bank.", {"bank_id": "Required."})
    if bank_id and not conn.execute("SELECT 1 FROM bank WHERE bank_id = ? AND is_active = 1", (bank_id,)).fetchone():
        raise bad_request("Unknown bank.", {"bank_id": "Unknown or inactive bank."})
    fpr = o.get("mtls_fingerprint")
    if fpr and not _FPR.match(fpr):
        raise bad_request("Invalid certificate fingerprint.", {"mtls_fingerprint": "SHA-1/SHA-256 hex, colons allowed."})
    if conn.execute("SELECT 1 FROM api_client WHERE name = ?", (o["name"],)).fetchone():
        raise conflict("A client with this name already exists.", {"name": "Already exists."})
    return {"name": o["name"], "auth_type": auth_type, "scopes": sorted(set(scopes)), "bank_id": bank_id,
            "mtls_fingerprint": fpr.replace(":", "").lower() if fpr else None}


def create_client(conn, data: dict, account_id: int) -> dict:
    """`data` must already be validated by validate_request (it is stored in the pending action)."""
    now = iso(now_utc())
    if conn.execute("SELECT 1 FROM api_client WHERE name = ?", (data["name"],)).fetchone():
        raise conflict("A client with this name already exists.", {"name": "Already exists."})
    scopes = " ".join(data["scopes"])
    with atomic(conn):
        if data["auth_type"] == "legacy_token":
            token = "amlg_" + secrets.token_urlsafe(32)
            cur = conn.execute(
                "INSERT INTO api_client(name, bank_id, auth_type, token_hash, token_hint, scopes, created_by, created_at) "
                "VALUES (?,?, 'legacy_token', ?,?,?,?,?)",
                (data["name"], data["bank_id"], token_hash(token), token[-4:], scopes, account_id, now))
            return {"client_id": cur.lastrowid, "name": data["name"], "auth_type": "legacy_token", "scopes": data["scopes"],
                    "token": token, "note": "Copy this token now. It is not stored and cannot be shown again."}
        uid = "amlgc_" + secrets.token_hex(8)
        client_secret, signing_secret = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        cur = conn.execute(
            "INSERT INTO api_client(name, bank_id, auth_type, client_uid, token_hint, secret_hash, signing_secret_enc, scopes, "
            "mtls_fingerprint, created_by, created_at) VALUES (?,?, 'oauth2', ?,?,?,?,?,?,?,?)",
            (data["name"], data["bank_id"], uid, client_secret[-4:], crypto.keyed_hash("client-secret", client_secret),
             crypto.encrypt(signing_secret, "signing-secret", uid), scopes, data["mtls_fingerprint"], account_id, now))
    return {"client_id": cur.lastrowid, "name": data["name"], "auth_type": "oauth2", "scopes": data["scopes"], "bank_id": data["bank_id"],
            "client_uid": uid, "client_secret": client_secret, "signing_secret": signing_secret,
            "note": "Copy both secrets now. They are not stored in readable form and cannot be shown again."}


def get_scoped(conn, client_id: int, bank: str | None):
    r = conn.execute("SELECT * FROM api_client WHERE client_id = ?", (client_id,)).fetchone()
    if r is None or (bank and r["bank_id"] != bank):
        raise not_found("API client")
    return r


def rotate_client(conn, client_id: int, bank: str | None) -> dict:
    r = get_scoped(conn, client_id, bank)
    if r["auth_type"] != "oauth2" or not r["is_active"]:
        raise bad_request("Only active OAuth2 clients can be rotated. Replace a legacy token by a new OAuth2 client.")
    client_secret, signing_secret = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    now = now_utc()
    with atomic(conn):
        conn.execute(
            "UPDATE api_client SET prev_secret_hash = secret_hash, prev_signing_secret_enc = signing_secret_enc, prev_valid_until = ?, "
            "secret_hash = ?, signing_secret_enc = ?, token_hint = ?, rotated_at = ? WHERE client_id = ?",
            (iso(now + timedelta(hours=ROTATION_GRACE_HOURS)), crypto.keyed_hash("client-secret", client_secret),
             crypto.encrypt(signing_secret, "signing-secret", r["client_uid"]), client_secret[-4:], iso(now), client_id))
    return {"client_id": client_id, "client_uid": r["client_uid"], "client_secret": client_secret, "signing_secret": signing_secret,
            "previous_valid_until": iso(now + timedelta(hours=ROTATION_GRACE_HOURS)),
            "note": "The previous secrets keep working for 24 hours so the bank can switch without downtime."}


def revoke_client(conn, client_id: int, bank: str | None) -> None:
    get_scoped(conn, client_id, bank)
    with atomic(conn):
        conn.execute("UPDATE api_client SET is_active = 0 WHERE client_id = ?", (client_id,))
        conn.execute("UPDATE oauth_token SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL", (iso(now_utc()), client_id))


# ------------------------------------------------------------------ OAuth2 & signatures

def _in_grace(r) -> bool:
    return bool(r["prev_valid_until"]) and parse_iso(r["prev_valid_until"]) > now_utc()


def authenticate_client(conn, client_uid: str, client_secret: str):
    r = conn.execute("SELECT * FROM api_client WHERE client_uid = ? AND auth_type = 'oauth2'", (client_uid or "",)).fetchone()
    given = crypto.keyed_hash("client-secret", client_secret or "")
    ok = r is not None and r["is_active"] and (
        hmac.compare_digest(given, r["secret_hash"] or "")
        or (_in_grace(r) and hmac.compare_digest(given, r["prev_secret_hash"] or "")))
    if not ok:
        raise ApiError(401, "invalid_client", "Client authentication failed.")
    return r


def issue_token(conn, client, requested: str | None, minutes: int) -> dict:
    allowed = set(client["scopes"].split())
    scopes = allowed if not requested else set(requested.split())
    if not scopes <= allowed:
        raise ApiError(400, "invalid_scope", "Requested scope exceeds what this client is allowed.")
    raw = secrets.token_urlsafe(32)
    now = now_utc()
    conn.execute("INSERT INTO oauth_token(token_hash, client_id, scopes, issued_at, expires_at) VALUES (?,?,?,?,?)",
                 (crypto.keyed_hash("oauth", raw), client["client_id"], " ".join(sorted(scopes)), iso(now),
                  iso(now + timedelta(minutes=minutes))))
    return {"access_token": raw, "token_type": "Bearer", "expires_in": minutes * 60, "scope": " ".join(sorted(scopes))}


def signing_secrets(conn, client_id: int) -> list[str]:
    r = conn.execute("SELECT client_uid, signing_secret_enc, prev_signing_secret_enc, prev_valid_until FROM api_client WHERE client_id = ?",
                     (client_id,)).fetchone()
    if r is None or not r["signing_secret_enc"]:
        return []
    out = [crypto.decrypt(r["signing_secret_enc"], "signing-secret", r["client_uid"])]
    if r["prev_signing_secret_enc"] and _in_grace(r):
        out.append(crypto.decrypt(r["prev_signing_secret_enc"], "signing-secret", r["client_uid"]))
    return out
