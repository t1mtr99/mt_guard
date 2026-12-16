"""Mandatory 2FA for every human, trusted devices (exactly 7 days), step-up, Security Center."""
from datetime import datetime, timedelta

import pytest

from conftest import PASSWORD, Api
from secure_helpers import Staff, install_clock, next_code, raw, secure_app
from app.security import limiter
from test_portal import CPW, Customer


@pytest.fixture()
def env(tmp_path, monkeypatch):
    install_clock(monkeypatch)
    limiter.reset()
    cfg, app = secure_app(tmp_path)
    yield cfg, app
    limiter.reset()


def test_staff_must_enrol_before_anything_else(env):
    cfg, app = env
    a = Api(app.test_client())
    me = a.login("analyst1").get_json()
    assert me["mfa_enrollment_required"] is True
    assert a.get("/api/transactions").get_json()["error"]["code"] == "mfa_enrollment_required"
    assert a.get("/api/auth/me").status_code == 200          # allowed while enrolling
    assert a.put("/api/auth/preferences", json={"language": "ar", "theme": "dark"}).status_code == 200


def test_login_requires_otp_after_enrolment_and_secret_is_encrypted(env):
    cfg, app = env
    s = Staff(app.test_client(), "analyst1").enrol()
    r = Api(app.test_client()).login("analyst1")
    assert r.status_code == 401 and r.get_json()["error"]["code"] == "otp_required"
    c = raw(cfg)
    enc = c.execute("SELECT secret_enc FROM mfa_factor WHERE principal_type='staff'").fetchone()[0]
    assert enc.startswith("v1:") and s.secret not in enc
    # recovery codes stored as keyed hashes only
    hashes = [r[0] for r in c.execute("SELECT code_hash FROM mfa_recovery_code")]
    assert hashes and not any(code in h for code in s.recovery for h in hashes)


def test_trusted_device_skips_otp_at_login_only_for_seven_days(env):
    cfg, app = env
    s = Staff(app.test_client(), "admin1").enrol()
    browser = app.test_client()
    r = browser.post("/api/auth/login", json={"username": "admin1", "password": PASSWORD, "otp": s.code(), "trust_device": True})
    assert r.status_code == 200
    cookie = next(c for c in r.headers.getlist("Set-Cookie") if c.startswith("amlg_td="))
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Max-Age=604800" in cookie  # exactly 7 days
    browser.post("/api/auth/logout", headers={"X-CSRF-Token": r.get_json()["csrf_token"]})
    # same browser, no OTP: accepted thanks to the trusted device
    r = browser.post("/api/auth/login", json={"username": "admin1", "password": PASSWORD})
    assert r.status_code == 200 and r.get_json()["auth_method"] == "password+trusted_device"
    csrf = r.get_json()["csrf_token"]
    # ...but a sensitive operation still needs a fresh code (step-up)
    r2 = browser.post("/api/admin/staff", json={"username": "newbie", "full_name": "N", "role": "viewer", "password": "Long-pass-2026x"},
                      headers={"X-CSRF-Token": csrf})
    assert r2.status_code == 403 and r2.get_json()["error"]["code"] == "step_up_required"
    # the token is stored hashed and expires exactly 7 days after creation
    c = raw(cfg)
    row = c.execute("SELECT * FROM trusted_device").fetchone()
    created, expires = (datetime.fromisoformat(row[k].rstrip("Z")) for k in ("created_at", "expires_at"))
    assert expires - created == timedelta(days=7)
    raw_cookie = cookie.split(";")[0].split("=", 1)[1]
    assert raw_cookie not in row["token_hash"]
    # after expiry the device is no longer trusted
    c.execute("UPDATE trusted_device SET expires_at = '2000-01-01T00:00:00Z'")
    r = browser.post("/api/auth/login", json={"username": "admin1", "password": PASSWORD})
    assert r.get_json()["error"]["code"] == "otp_required"


def test_trusted_device_does_not_work_for_another_account_or_after_revocation(env):
    cfg, app = env
    a = Staff(app.test_client(), "admin1").enrol()
    b = Staff(app.test_client(), "admin2").enrol()
    browser = app.test_client()
    browser.post("/api/auth/login", json={"username": "admin1", "password": PASSWORD, "otp": a.code(), "trust_device": True})
    assert browser.post("/api/auth/login", json={"username": "admin2", "password": PASSWORD}).get_json()["error"]["code"] == "otp_required"
    # owner revokes all trusted devices from the Security Center
    a.step_up()
    assert a.post("/api/auth/devices/revoke-all").get_json()["revoked"] == 1
    assert browser.post("/api/auth/login", json={"username": "admin1", "password": PASSWORD}).get_json()["error"]["code"] == "otp_required"
    del b


def test_password_change_revokes_trusted_devices(env):
    cfg, app = env
    a = Staff(app.test_client(), "admin1").enrol()
    browser = app.test_client()
    browser.post("/api/auth/login", json={"username": "admin1", "password": PASSWORD, "otp": a.code(), "trust_device": True})
    a.step_up()
    assert a.post("/api/auth/password", json={"current_password": PASSWORD, "new_password": "Brand-new-pass-2027"}).status_code == 200
    r = browser.post("/api/auth/login", json={"username": "admin1", "password": "Brand-new-pass-2027"})
    assert r.get_json()["error"]["code"] == "otp_required"


def test_otp_replay_and_bruteforce_are_blocked(env):
    cfg, app = env
    s = Staff(app.test_client(), "analyst1").enrol()
    code = s.code()
    assert s.post("/api/auth/step-up", json={"code": code}).status_code == 200
    assert s.post("/api/auth/step-up", json={"code": code}).status_code == 401  # replay
    codes = [s.post("/api/auth/step-up", json={"code": "000000"}).status_code for _ in range(6)]
    assert 429 in codes


def test_session_bound_to_browser_and_security_center(env):
    cfg, app = env
    s = Staff(app.test_client(), "analyst1").enrol()
    sc = s.get("/api/auth/security").get_json()
    assert sc["two_factor"]["enabled"] and sc["trusted_device_days"] == 7
    assert any(x["current"] for x in sc["sessions"]) and sc["history"]
    # a stolen cookie replayed from another browser (different User-Agent) is refused
    cookie = s.c.get_cookie("amlg_session").value
    thief = app.test_client()
    thief.set_cookie("amlg_session", cookie)
    assert thief.get("/api/auth/me", headers={"User-Agent": "curl/8"}).status_code == 401


def test_admin_cannot_disable_mandatory_2fa(env):
    cfg, app = env
    s = Staff(app.test_client(), "admin1").enrol()
    s.step_up()
    assert s.post("/api/auth/2fa/disable").get_json()["error"]["code"] == "mfa_mandatory"


def test_customer_two_factor_trusted_device_and_payment_step_up(env):
    cfg, app = env
    adm = Staff(app.test_client(), "admin1").enrol()
    from conftest import org
    assert adm.post("/api/users", json=org("SHOP1", "0009998887", "NIF0001")).status_code == 201
    cust = Customer(app.test_client())
    r = cust.register()
    assert r.status_code == 201 and r.get_json()["mfa_enrollment_required"] is True
    assert cust.get("/api/portal/profile").get_json()["error"]["code"] == "mfa_enrollment_required"
    secret = cust.post("/api/portal/auth/2fa/setup").get_json()["secret"]
    r = cust.post("/api/portal/auth/2fa/enable", json={"code": next_code(secret)})
    assert r.status_code == 200 and len(r.get_json()["recovery_codes"]) == 10
    cust.csrf = r.get_json()["csrf_token"]
    assert cust.get("/api/portal/profile").status_code == 200
    base = dict(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", location="Biskra")
    assert cust.pay(**base, amount="1000").status_code == 201                       # small: no step-up
    r = cust.pay(**base, amount="60000")                                             # >= 50 000 DZD
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "step_up_required"
    assert cust.post("/api/portal/auth/step-up", json={"code": next_code(secret)}).status_code == 200
    assert cust.pay(**base, amount="60000").status_code == 201
    # customer trusted device
    browser = Customer(app.test_client())
    r = browser.c.post("/api/portal/auth/login", json={"email": "amina@example.dz", "password": CPW,
                                                         "otp": next_code(secret), "trust_device": True})
    assert r.status_code == 200 and any(c.startswith("amlg_ctd=") for c in r.headers.getlist("Set-Cookie"))
    r = browser.c.post("/api/portal/auth/login", json={"email": "amina@example.dz", "password": CPW})
    assert r.status_code == 200 and r.get_json()["two_factor"] is True
    # a staff session never works on the portal and vice versa
    assert adm.get("/api/portal/profile").status_code == 401
    assert cust.get("/api/transactions").status_code == 401


def test_customer_daily_limits(tmp_path):
    limiter.reset()
    cfg, app = secure_app(tmp_path, require_2fa=False, portal_daily_count=2)
    adm = Api(app.test_client())
    adm.login("admin1")
    from conftest import org
    adm.post("/api/users", json=org("SHOP1", "0009998887", "NIF0001"))
    cust = Customer(app.test_client())
    cust.register()
    base = dict(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", location="Biskra")
    assert cust.pay(**base, amount="100").status_code == 201
    assert cust.pay(**base, amount="100").status_code == 201
    r = cust.pay(**base, amount="100")
    assert r.status_code == 429 and r.get_json()["error"]["code"] == "daily_count_limit"
    limiter.reset()
