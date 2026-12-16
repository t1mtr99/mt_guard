"""Bank API — machine-to-machine, never cookies, never human OTP.

  POST /api/bank/oauth/token                          OAuth2 client credentials -> 15-minute bearer token
  POST /api/bank/v1/transactions                      submit for analysis            scope transactions:submit
  GET  /api/bank/v1/transactions/<id>                 decision + execution status    scope transactions:read
  POST /api/bank/v1/transactions/<id>/authorize       processing gate                scope transactions:authorize
  POST /api/bank/v1/transactions/<id>/execution       report executed/failed/reversed scope execution:report

Every /v1 call must be signed:
  X-AMLG-Timestamp: <unix seconds>      (±5 minutes)
  X-AMLG-Nonce:     <unique random string, 16-64 chars>   (accepted once)
  X-AMLG-Signature: v1=<hex HMAC-SHA256(signing_secret, "<ts>.<nonce>.<METHOD>.<path>.<sha256(body)>")>
POST calls also need Idempotency-Key: same key + same body -> same stored response.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import sqlite3
import time
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, request

from ..db import atomic, get_db
from ..errors import ApiError
from ..security import _check_mtls, audit, iso, now_utc, require_scope
from ..services import api_clients, banks, devices, tenancy, transactions
from ..services import transaction_status as status_svc

bp = Blueprint("bank", __name__, url_prefix="/api/bank")
_NONCE = re.compile(r"^[A-Za-z0-9_\-]{16,64}$")
_IDEM = re.compile(r"^[A-Za-z0-9_\-:.]{8,100}$")


@bp.post("/oauth/token")
def token():
    data = request.form.to_dict() if request.form else (request.get_json(silent=True) or {})
    uid, secret = data.get("client_id"), data.get("client_secret")
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Basic "):
        try:
            uid, _, secret = base64.b64decode(auth[6:]).decode().partition(":")
        except Exception:  # noqa: BLE001
            raise ApiError(401, "invalid_client", "Client authentication failed.") from None
    if data.get("grant_type") != "client_credentials":
        raise ApiError(400, "unsupported_grant_type", "Only grant_type=client_credentials is supported.")
    db = get_db()
    try:
        client = api_clients.authenticate_client(db, uid, secret)
    except ApiError:
        g.api_client = None
        audit("bank_api.token_refused", "api_client", None, {"client_uid": str(uid)[:40]})
        raise
    _check_mtls(client["mtls_fingerprint"])
    tok = api_clients.issue_token(db, client, data.get("scope"), current_app.config["AMLG"].oauth_token_minutes)
    g.api_client = {"client_id": client["client_id"], "name": client["name"], "bank_id": client["bank_id"], "scopes": set()}
    audit("bank_api.token_issued", "api_client", client["client_id"], {"scope": tok["scope"]})
    resp = jsonify(tok)
    resp.headers["Cache-Control"] = "no-store"
    return resp


def signed(fn):
    """Request signature + replay protection + (for POST) idempotency."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        client = g.api_client
        if client is None or not client.get("bank_id"):
            raise ApiError(401, "unauthenticated", "An OAuth2 access token of a bank client is required.")
        cfg = current_app.config["AMLG"]
        ts, nonce = request.headers.get("X-AMLG-Timestamp", ""), request.headers.get("X-AMLG-Nonce", "")
        sig = request.headers.get("X-AMLG-Signature", "")
        if not ts.isdigit() or abs(time.time() - int(ts)) > cfg.signature_max_skew_seconds:
            raise ApiError(401, "signature_expired", "Missing or stale X-AMLG-Timestamp.")
        if not _NONCE.match(nonce):
            raise ApiError(401, "nonce_invalid", "X-AMLG-Nonce must be 16-64 characters [A-Za-z0-9_-].")
        raw = request.get_data(cache=True)
        message = f"{ts}.{nonce}.{request.method}.{request.path}.{hashlib.sha256(raw).hexdigest()}".encode()
        given = sig[3:] if sig.startswith("v1=") else ""
        db = get_db()
        if not any(hmac.compare_digest(hmac.new(s.encode(), message, hashlib.sha256).hexdigest(), given)
                   for s in api_clients.signing_secrets(db, client["client_id"])):
            audit("bank_api.signature_invalid", "api_client", client["client_id"], {"path": request.path})
            raise ApiError(401, "signature_invalid", "Request signature is not valid.")
        try:
            db.execute("INSERT INTO api_nonce(client_id, nonce, seen_at) VALUES (?,?,?)", (client["client_id"], nonce, iso(now_utc())))
        except sqlite3.IntegrityError:
            audit("bank_api.replay_blocked", "api_client", client["client_id"], {"path": request.path})
            raise ApiError(409, "replay_detected", "This nonce was already used. Requests cannot be replayed.") from None
        if request.method != "POST":
            return fn(*args, **kwargs)
        key = request.headers.get("Idempotency-Key", "")
        if not _IDEM.match(key):
            raise ApiError(400, "idempotency_key_required", "POST requests need an Idempotency-Key header (8-100 chars).")
        rhash = hashlib.sha256(request.path.encode() + b"\n" + raw).hexdigest()
        prev = db.execute("SELECT * FROM bank_request WHERE client_id = ? AND idempotency_key = ?", (client["client_id"], key)).fetchone()
        if prev is not None:
            if prev["request_hash"] != rhash:
                raise ApiError(422, "idempotency_conflict", "This Idempotency-Key was used with a different request.")
            resp = current_app.response_class(prev["response"], status=prev["status_code"], mimetype="application/json")
            resp.headers["Idempotent-Replay"] = "true"
            return resp
        try:
            result = fn(*args, **kwargs)
            body, status = (result if isinstance(result, tuple) else (result, 200))
            payload = body.get_data(as_text=True)
        except ApiError as e:
            body = {"error": {"code": e.code, "message": e.message, **({"fields": e.fields} if e.fields else {})}}
            payload, status = json.dumps(body), e.status
            if status >= 500:
                raise
        db.execute("INSERT INTO bank_request(client_id, idempotency_key, request_hash, response, status_code, created_at) "
                   "VALUES (?,?,?,?,?,?)", (client["client_id"], key, rhash, payload, status, iso(now_utc())))
        return current_app.response_class(payload, status=status, mimetype="application/json")
    return wrapper


def _decision(db, tid: str, bank: str) -> dict:
    tx = transactions.get_transaction(db, tid, False, False, bank=bank, flagged_only=False)
    return {"transaction_id": tid, "decision": tx["transaction_status"], "lifecycle": tx["execution"]["lifecycle"],
            "execution_status": tx["execution"]["status"], "risk": tx["risk"] and {"score": tx["risk"]["score"], "level": tx["risk"]["level"]},
            "can_be_authorized": tx["execution"]["can_be_authorized"],
            "reasons": [r["title"] for r in (tx["risk"] or {}).get("triggered_rules", [])]}


@bp.post("/v1/transactions")
@require_scope("transactions:submit")
@signed
def submit():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError(400, "bad_request", "Body must be a JSON object.")
    db = get_db()
    bank = g.api_client["bank_id"]
    if tenancy.user_bank(db, str(data.get("sender_id") or "")) != bank:
        raise ApiError(403, "forbidden_sender", "The sender must be a customer of your bank.")
    data = {k: v for k, v in data.items() if k not in ("transaction_status", "status_reason")}
    # The bank's own device identifier is namespaced per bank (a bank can neither see nor reference
    # devices registered for other banks); the DEVICE row comes from the IP and location sent.
    raw_dev = data.pop("device_id", None)
    ref = f"{bank}:{str(raw_dev).strip()[:100]}" if raw_dev not in (None, "") else None
    with atomic(db):
        loc = data.get("transaction_location") if isinstance(data.get("transaction_location"), str) else None
        data["device_id"] = devices.resolve_channel_device(db, ref, data.get("ip") if isinstance(data.get("ip"), str) else None, loc)
        tid, _ = transactions.create_transaction(db, data, actor_id=None, origin="bank_api", device_ref=ref)
        out = _decision(db, tid, bank)
        banks.enqueue(db, bank, "transaction.decided", out)
    audit("bank_api.transaction_submitted", "transaction", tid, {"decision": out["decision"]})
    return jsonify(out), 201


@bp.get("/v1/transactions/<tid>")
@require_scope("transactions:read")
@signed
def get_one(tid):
    return jsonify(_decision(get_db(), tid, g.api_client["bank_id"]))


@bp.post("/v1/transactions/<tid>/authorize")
@require_scope("transactions:authorize")
@signed
def authorize(tid):
    db = get_db()
    tenancy.tx_visible(db, tid, g.api_client["bank_id"])
    try:
        with atomic(db):
            result = status_svc.authorize_processing(db, tid, source="bank")
    except ApiError as e:
        audit("transaction.processing_refused", "transaction", tid, {"code": e.code})
        raise
    audit("transaction.processing_authorized", "transaction", tid)
    return jsonify(result)


@bp.post("/v1/transactions/<tid>/execution")
@require_scope("execution:report")
@signed
def execution(tid):
    data = request.get_json(silent=True) or {}
    db = get_db()
    tenancy.tx_visible(db, tid, g.api_client["bank_id"])
    outcome, ref = data.get("outcome"), data.get("reference")
    if ref is not None and (not isinstance(ref, str) or len(ref) > 120):
        raise ApiError(400, "validation_error", "reference must be a string of at most 120 characters.")
    with atomic(db):
        if outcome == "reversed":
            status_svc.complete_reversal(db, tid, ref)
            result = {"transaction_id": tid, "execution_status": "reversed"}
        else:
            result = status_svc.record_execution(db, tid, outcome, "bank", ref)
        banks.enqueue(db, g.api_client["bank_id"], "transaction.execution_updated", result)
    audit("transaction.execution_reported", "transaction", tid, {"outcome": outcome})
    return jsonify(result)
