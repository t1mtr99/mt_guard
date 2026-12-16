"""Regression tests for the security report findings (F1-F13)."""
import sqlite3
import time

import pytest

from app import create_app, totp
from app.config import Config
from app.security import cleanup_sessions, limiter
from conftest import PASSWORD, Api, person


# F1 -------------------------------------------------------------------------------------
def test_forwarded_for_ignored_without_trusted_proxy(app):
    c = app.test_client()
    for _ in range(25):
        c.post("/api/auth/login", json={"username": "x", "password": "y"}, headers={"X-Forwarded-For": "1.2.3.4"})
    # All counted on the real peer address: spoofing the header does not reset the limit
    r = c.post("/api/auth/login", json={"username": "x", "password": "y"}, headers={"X-Forwarded-For": "9.9.9.9"})
    assert r.status_code == 429


def test_trusted_proxy_gives_each_client_its_own_limit(tmp_path):
    limiter.reset()
    app = create_app(Config.from_env(database_path=str(tmp_path / "p.sqlite3"), cookie_secure=False, trusted_proxies=1))
    c = app.test_client()
    for _ in range(20):
        c.post("/api/auth/login", json={"username": "x", "password": "y"}, headers={"X-Forwarded-For": "1.2.3.4"})
    blocked = c.post("/api/auth/login", json={"username": "x", "password": "y"}, headers={"X-Forwarded-For": "1.2.3.4"})
    other = c.post("/api/auth/login", json={"username": "x", "password": "y"}, headers={"X-Forwarded-For": "5.6.7.8"})
    assert blocked.status_code == 429 and other.status_code == 401
    limiter.reset()


# F3 -------------------------------------------------------------------------------------
def test_audit_log_is_append_only(app, admin):
    conn = sqlite3.connect(app.config["AMLG"].database_path)
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] > 0
    with pytest.raises(sqlite3.IntegrityError, match="AUDIT_LOG_IMMUTABLE"):
        conn.execute("DELETE FROM audit_log")
    with pytest.raises(sqlite3.IntegrityError, match="AUDIT_LOG_IMMUTABLE"):
        conn.execute("UPDATE audit_log SET action = 'nothing'")


# F4 -------------------------------------------------------------------------------------
def test_two_factor_enrolment_login_and_replay(app, admin):
    setup = admin.post("/api/auth/2fa/setup").get_json()
    secret = setup["secret"]
    assert setup["otpauth_uri"].startswith("otpauth://totp/")
    assert admin.post("/api/auth/2fa/enable", json={"code": "000000"}).status_code == 422
    code = totp.code_at(secret, totp.current_step())
    r = admin.post("/api/auth/2fa/enable", json={"code": code})
    assert r.status_code == 200
    recovery = r.get_json()["recovery_codes"]
    assert len(recovery) == 10

    c = Api(app.test_client())
    assert c.login("admin1").get_json()["error"]["code"] == "otp_required"
    # the code used at enrolment cannot be replayed
    r = c.c.post("/api/auth/login", json={"username": "admin1", "password": PASSWORD, "otp": code})
    assert r.get_json()["error"]["code"] == "otp_invalid"
    # a recovery code works exactly once
    r = c.c.post("/api/auth/login", json={"username": "admin1", "password": PASSWORD, "otp": recovery[0]})
    assert r.status_code == 200 and r.get_json()["two_factor"] is True
    r = Api(app.test_client()).c.post("/api/auth/login", json={"username": "admin1", "password": PASSWORD, "otp": recovery[0]})
    assert r.status_code == 401


def test_unenrolled_staff_session_is_restricted_when_2fa_mandatory(tmp_path):
    from app import db
    from app.security import hash_password
    limiter.reset()
    cfg = Config.from_env(database_path=str(tmp_path / "e.sqlite3"), cookie_secure=False, require_2fa=True)
    app = create_app(cfg)
    conn = db.connect(cfg.database_path)
    conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash) VALUES ('boss','Boss','admin',?)", (hash_password(PASSWORD),))
    a = Api(app.test_client())
    me = a.login("boss").get_json()
    assert me["two_factor_required"] is True and me["mfa_enrollment_required"] is True
    for url in ("/api/admin/staff", "/api/transactions", "/api/dashboard"):
        r = a.get(url)
        assert r.status_code == 403 and r.get_json()["error"]["code"] == "mfa_enrollment_required"
    secret = a.post("/api/auth/2fa/setup").get_json()["secret"]
    r = a.post("/api/auth/2fa/enable", json={"code": totp.code_at(secret, totp.current_step())})
    assert r.status_code == 200 and len(r.get_json()["recovery_codes"]) == 10
    a.csrf = r.get_json()["csrf_token"]
    assert a.get("/api/admin/staff").status_code == 200
    # the secret is encrypted at rest, never stored in clear
    row = conn.execute("SELECT secret_enc FROM mfa_factor WHERE principal_type='staff'").fetchone()
    assert row[0].startswith("v1:") and secret not in row[0]
    assert conn.execute("SELECT totp_secret FROM staff_account WHERE username='boss'").fetchone()[0] is None


def test_admin_can_reset_someone_elses_2fa(app, admin, analyst):
    secret = analyst.post("/api/auth/2fa/setup").get_json()["secret"]
    analyst.post("/api/auth/2fa/enable", json={"code": totp.code_at(secret, totp.current_step())})
    aid = analyst.get("/api/auth/me").get_json()["account_id"]
    assert admin.post(f"/api/admin/staff/{aid}/reset-2fa").status_code == 200
    assert Api(app.test_client()).login("analyst1").status_code == 200


# F6 -------------------------------------------------------------------------------------
def test_machine_client_can_only_call_the_processing_gate(app, admin):
    admin.post("/api/users", json=person("P1", "0001112201", "ID0001"))
    admin.post("/api/users", json=person("P2", "0001112202", "ID0002"))
    admin.post("/api/_t/transactions", json={"transaction_id": "T1", "sender_id": "P1", "receiver_id": "P2", "transaction_amount": 100,
                                          "transaction_date": "2026-11-01", "transaction_time": "10:00:00"})
    r = admin.post("/api/admin/api-clients", json={"name": "Payment switch", "auth_type": "legacy_token"})
    assert r.status_code == 201, r.get_json()
    token = r.get_json()["result"]["token"]
    assert token not in str(admin.get("/api/admin/api-clients").get_json())
    c = app.test_client()
    h = {"Authorization": f"Bearer {token}"}
    assert c.post("/api/transactions/T1/authorize", headers=h).status_code == 200
    assert c.get("/api/transactions", headers=h).status_code == 401
    assert c.post("/api/transactions/T1/status", headers=h, json={"transaction_status": "APPROVED", "reason": "xxx"}).status_code == 401
    assert c.post("/api/transactions/T1/authorize", headers={"Authorization": "Bearer nope"}).status_code == 401
    cid = r.get_json()["result"]["client_id"]
    admin.post(f"/api/admin/api-clients/{cid}/revoke")
    assert c.post("/api/transactions/T1/authorize", headers=h).status_code == 401
    actions = [a["action"] for a in admin.get("/api/admin/audit").get_json()["items"]]
    assert "transaction.processing_authorized" in actions


# F7 -------------------------------------------------------------------------------------
def test_identifier_lookup_by_post_not_query_string(admin, viewer):
    admin.post("/api/users", json=person("P1", "0001112201", "ID0001"))
    assert admin.get("/api/users?q=0001112201").get_json()["total"] == 0  # no longer matched via URL
    assert admin.post("/api/users/lookup", json={"identifier": "0001112201"}).get_json()["user_ids"] == ["P1"]
    assert admin.post("/api/users/lookup", json={"identifier": "ID0001"}).get_json()["user_ids"] == ["P1"]
    assert viewer.post("/api/users/lookup", json={"identifier": "ID0001"}).status_code == 403


# F9 -------------------------------------------------------------------------------------
def test_staff_password_change_revokes_other_sessions(app, admin):
    other = Api(app.test_client())
    other.login("admin1")
    assert admin.post("/api/auth/password", json={"current_password": PASSWORD, "new_password": "Another-pass-2027"}).status_code == 200
    assert other.get("/api/auth/me").status_code == 401
    assert admin.get("/api/auth/me").status_code == 200


# F10 ------------------------------------------------------------------------------------
def test_expired_sessions_are_purged(app, admin):
    conn = sqlite3.connect(app.config["AMLG"].database_path)
    conn.execute("UPDATE staff_session SET expires_at = '2000-01-01T00:00:00Z'")
    conn.commit()
    with app.test_request_context():
        from flask import g  # noqa
        cleanup_sessions(force=True)
    assert conn.execute("SELECT COUNT(*) FROM staff_session").fetchone()[0] == 0


# F11 ------------------------------------------------------------------------------------
def test_viewer_cannot_read_detection_thresholds(viewer, analyst):
    assert viewer.get("/api/admin/detection-settings").status_code == 403
    assert viewer.get("/api/detection/overview").status_code == 403
    assert analyst.get("/api/admin/detection-settings").status_code == 200


# F5 -------------------------------------------------------------------------------------
def test_database_file_is_private(app):
    # Platform-aware but not weaker: POSIX checks the mode bits, Windows reads the real DACL.
    from app import fileperm
    path = app.config["AMLG"].database_path
    for p in (path, path + "-wal", path + "-shm"):
        import os
        if os.path.exists(p):
            ok, detail = fileperm.is_private(p)
            assert ok, f"{p}: {detail}"
    ok, detail = fileperm.is_private(os.path.dirname(path))
    assert ok, detail


def test_totp_matches_rfc6238_vector():
    # RFC 6238 test secret "12345678901234567890" at T=59s -> 94287082 (8 digits) -> last 6 digits 287082
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.code_at(secret, 59 // 30) == "287082"
    assert totp.verify(secret, "287082", None, now=59) == 1
    assert totp.verify(secret, "287082", 1, now=59) is None  # replay refused
    _ = time


# Authorization coverage: every API route refuses anonymous callers ---------------------
PUBLIC = {("/api/auth/login", "POST"), ("/api/auth/logout", "POST"), ("/api/portal/auth/login", "POST"),
          ("/api/portal/auth/logout", "POST"), ("/api/portal/auth/register", "POST"), ("/api/portal/auth/activate", "POST"),
          ("/api/seller/auth/login", "POST"), ("/api/seller/auth/logout", "POST"), ("/api/seller/auth/register", "POST"),
          ("/api/seller/auth/activate", "POST"), ("/api/bank/oauth/token", "POST"), ("/api/health", "GET")}


def test_every_api_route_requires_authentication(app):
    c = app.test_client()
    checked = 0
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/"):
            continue
        url = rule.rule
        for arg in rule.arguments:
            url = url.replace(f"<int:{arg}>", "1").replace(f"<{arg}>", "x")
        for method in rule.methods & {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            if (rule.rule, method) in PUBLIC:
                continue
            r = c.open(url, method=method, json={})
            assert r.status_code == 401, (method, rule.rule, r.status_code)
            checked += 1
    assert checked > 70
