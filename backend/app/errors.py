"""API error type and safe error responses (no stack traces or SQL leak to clients)."""
from __future__ import annotations

import logging
import sqlite3

from flask import Flask, jsonify
from werkzeug.exceptions import HTTPException

log = logging.getLogger("amlg")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, fields: dict | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.fields = fields or {}


def bad_request(message: str, fields: dict | None = None) -> ApiError:
    return ApiError(422, "validation_error", message, fields)


def not_found(what: str) -> ApiError:
    return ApiError(404, "not_found", f"{what} not found")


def conflict(message: str, fields: dict | None = None) -> ApiError:
    return ApiError(409, "conflict", message, fields)


# Trigger / constraint messages translated to readable API errors.
_DB_MESSAGES = {
    "TX_TYPE_INCONSISTENT": ("transaction_type", "Transaction type does not match the sender and receiver types."),
    "TX_SENDER_SUBTYPE_MISSING": ("sender_id", "Sender has no person/organization profile."),
    "TX_RECEIVER_SUBTYPE_MISSING": ("receiver_id", "Receiver has no person/organization profile."),
    "USER_SUBTYPE_CONFLICT": ("user_id", "A user is either a person (P_USER) or an organization (ORG_USER), not both."),
}
# Integrity rules that are conflicts with the record's state, not input errors.
_DB_CONFLICTS = {
    "TX_DELETE_FORBIDDEN": ("delete_forbidden", "Transactions are never deleted; reject or reverse them instead."),
    "TX_FROZEN_AFTER_EXECUTION": ("execution_started", "This transaction is in execution; its details are frozen."),
    "APPROVAL_IMMUTABLE": ("immutable", "Approvals cannot be deleted."),
}


def translate_integrity(exc: sqlite3.Error) -> ApiError:
    msg = str(exc)
    for key, (code, text) in _DB_CONFLICTS.items():
        if key in msg:
            return ApiError(409, code, text)
    for key, (field, text) in _DB_MESSAGES.items():
        if key in msg:
            return bad_request(text, {field: text})
    if "UNIQUE constraint failed" in msg:
        col = msg.split(":", 1)[-1].strip().split(".")[-1]
        return conflict(f"A record with this {col} already exists.", {col: "Already exists."})
    if "FOREIGN KEY constraint failed" in msg:
        return conflict("The record is referenced by other records or refers to a missing record.")
    if "CHECK constraint failed" in msg:
        return bad_request("A value is outside the allowed range or format.")
    if "NOT NULL constraint failed" in msg:
        col = msg.split(":", 1)[-1].strip().split(".")[-1]
        return bad_request(f"{col} is required.", {col: "Required."})
    log.warning("Unmapped integrity error: %s", msg)
    return bad_request("The data violates a database constraint.")


def _ref() -> str:
    import secrets
    return secrets.token_hex(4).upper()


def register_error_handlers(app: Flask) -> None:
    @app.errorhandler(ApiError)
    def _api_error(err: ApiError):
        body = {"error": {"code": err.code, "message": err.message}}
        if err.fields:
            body["error"]["fields"] = err.fields
        return jsonify(body), err.status

    @app.errorhandler(sqlite3.IntegrityError)
    def _integrity(err):
        return _api_error(translate_integrity(err))

    @app.errorhandler(sqlite3.DatabaseError)
    def _db_error(err):
        msg = str(err)
        for key, (code, text) in _DB_CONFLICTS.items():
            if key in msg:
                return _api_error(ApiError(409, code, text))
        ref = _ref()
        log.exception("Database error [ref %s]", ref)
        return jsonify({"error": {"code": "server_error", "reference": ref,
                                  "message": f"An unexpected error occurred. Reference {ref} (see the server log)."}}), 500

    @app.errorhandler(HTTPException)
    def _http(err: HTTPException):
        return jsonify({"error": {"code": err.name.lower().replace(" ", "_"), "message": err.description}}), err.code

    @app.errorhandler(Exception)
    def _unexpected(err: Exception):
        ref = _ref()
        log.exception("Unhandled error [ref %s]", ref)
        # No internal detail is returned to the browser; the reference finds the traceback in the log.
        return jsonify({"error": {"code": "server_error", "reference": ref,
                                  "message": f"An unexpected error occurred. Reference {ref} (see the server log)."}}), 500
