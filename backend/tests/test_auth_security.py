from conftest import PASSWORD


def test_login_logout_and_me(api):
    assert api.get("/api/auth/me").status_code == 401
    r = api.login("admin1")
    assert r.status_code == 200
    body = r.get_json()
    assert body["role"] == "admin" and "csrf_token" in body and "password_hash" not in body
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert api.get("/api/auth/me").status_code == 200
    assert api.post("/api/auth/logout").status_code == 200
    assert api.get("/api/auth/me").status_code == 401


def test_wrong_password_generic_message_and_lockout_per_ip(app, api):
    from conftest import GENERIC
    for _ in range(5):
        r = api.login("admin1", "wrong-password-1")
        assert r.status_code == 401 and r.get_json()["error"]["message"] == GENERIC
    # Unknown user: same status, same message (no enumeration)
    assert api.login("nobody", "wrong").get_json()["error"]["message"] == GENERIC
    # The attacker's IP is now locked out, even with the right password, with the same message...
    r = api.login("admin1", PASSWORD)
    assert r.status_code == 401 and r.get_json()["error"]["message"] == GENERIC
    # ...but the real admin, from another IP, is NOT locked out (finding F2)
    other = app.test_client()
    r = other.post("/api/auth/login", json={"username": "admin1", "password": PASSWORD}, environ_base={"REMOTE_ADDR": "10.1.2.3"})
    assert r.status_code == 200


def test_csrf_required_for_writes(admin):
    r = admin.c.post("/api/_t/products", json={"name": "No token"})
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "csrf_failed"
    assert admin.post("/api/_t/products", json={"name": "With token"}).status_code == 201


def test_rbac_viewer_cannot_write_or_admin(viewer):
    assert viewer.get("/api/users").status_code == 200
    assert viewer.post("/api/_t/products", json={"name": "x"}).status_code == 403
    assert viewer.get("/api/admin/staff").status_code == 403
    assert viewer.post("/api/detection/scan", json={}).status_code == 403
    assert viewer.get("/api/transactions/export.csv").status_code == 403


def test_analyst_cannot_delete_or_manage(analyst):
    analyst.post("/api/_t/products", json={"product_id": "PX", "name": "x"})
    assert analyst.delete("/api/_t/products/PX").status_code == 403
    assert analyst.put("/api/admin/detection-settings", json={"min_history": 3}).status_code == 403


def test_security_headers(api):
    r = api.get("/api/auth/me")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Cache-Control"] == "no-store"


def test_errors_do_not_leak_internals(admin):
    r = admin.post("/api/users", json={"bank_account_number": "x"})
    assert r.status_code == 422
    text = r.get_data(as_text=True)
    assert "Traceback" not in text and "sqlite" not in text.lower()


def test_staff_password_policy_and_last_admin(admin):
    assert admin.post("/api/admin/staff", json={"username": "weak", "full_name": "W", "role": "viewer", "password": "short"}).status_code == 422
    r = admin.post("/api/admin/staff", json={"username": "newan", "full_name": "N", "role": "analyst", "password": "Long-enough-pass-9"})
    assert r.status_code == 201
    me = admin.get("/api/auth/me").get_json()
    assert admin.put(f"/api/admin/staff/{me['account_id']}", json={"role": "viewer"}).status_code == 422


def test_audit_log_records_sensitive_operations(admin):
    admin.post("/api/_t/products", json={"product_id": "AUD", "name": "Audited"})
    items = admin.get("/api/admin/audit").get_json()["items"]
    actions = [i["action"] for i in items]
    assert "product.create" in actions and "auth.login" in actions
