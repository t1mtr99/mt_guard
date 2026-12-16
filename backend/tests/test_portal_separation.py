"""Three portals: addresses, registration, sessions, permissions, optional 2FA, passkeys."""
import pytest

from portal_helpers import (CPW, Portal, approve, buyer, challenge, code, details, market, pay, product, production_app, raw,
                            scan, seller, staff)
from secure_helpers import next_code
from test_payment_auth import SoftAuthenticator


@pytest.fixture()
def env(tmp_path, monkeypatch):
    return production_app(tmp_path, monkeypatch)


# ------------------------------------------------------------------ addresses

def test_public_homepage_and_three_separate_addresses(env):
    _, app = env
    c = app.test_client()
    home = c.get("/").get_data(as_text=True)
    assert "/js/home.js" in home and "/js/main.js" not in home and "/bank" not in home  # the bank is not advertised
    assert "/js/main.js" in c.get("/bank").get_data(as_text=True)
    assert 'data-portal="seller"' in c.get("/seller").get_data(as_text=True)
    assert 'data-portal="buyer"' in c.get("/portal").get_data(as_text=True)
    # the browser may use location only in the two customer portals
    assert "geolocation=(self)" in c.get("/portal").headers["Permissions-Policy"]
    assert all("geolocation=()" in c.get(p).headers["Permissions-Policy"] for p in ("/", "/bank"))


# ------------------------------------------------------------------ registration and roles

def test_registration_gives_exactly_one_account_type(env):
    _, app = env
    b, s = buyer(app), seller(app)
    assert b.get("/auth/me").get_json()["user_type"] == "P" and s.get("/auth/me").get_json()["user_type"] == "ORG"
    org = {"tax_id_number": "NIF123456", "commercial_name": "X", "legal_form": "SARL"}
    person = {"first_name": "A", "last_name": "B", "id_number": "109955550099"}
    r = Portal(app.test_client(), "buyer").register("x1@example.dz", "0999000011", organization=org)
    assert r.status_code == 403 and code(r) == "wrong_portal"
    r = Portal(app.test_client(), "seller").register("x2@example.dz", "0999000012", person=person)
    assert r.status_code == 403 and code(r) == "wrong_portal"
    # both at once, or a role smuggled in the request: refused or ignored, never a combined account
    r = Portal(app.test_client(), "buyer").register("x3@example.dz", "0999000013", person=person, organization=org)
    assert r.status_code == 403
    p = Portal(app.test_client(), "buyer")
    assert p.register("x4@example.dz", "0999000014", person=person, role="admin", user_type="ORG", bank_privacy=False).status_code == 201
    assert p.get("/auth/me").get_json()["user_type"] == "P"


def test_each_account_signs_in_only_at_its_own_portal(env):
    _, app = env
    buyer(app), seller(app)
    r = Portal(app.test_client(), "buyer").login("shop1@example.dz")
    assert r.status_code == 403 and code(r) == "wrong_portal" and "Set-Cookie" not in r.headers
    r = Portal(app.test_client(), "seller").login("buyer1@example.dz")
    assert r.status_code == 403 and code(r) == "wrong_portal"
    # with a wrong password the answer is the generic one: the portal of an address is not revealed
    assert code(Portal(app.test_client(), "buyer").login("shop1@example.dz", "Wrong-password-1")) == "invalid_credentials"
    assert Portal(app.test_client(), "seller").login("shop1@example.dz").status_code == 200


def test_sessions_never_cross_portals(env):
    _, app = env
    b, s = buyer(app), seller(app)
    a = staff(app)
    jar = {k: v for p in (b, s, a) for k, v in ((c.key, c.value) for c in p.c._cookies.values())}
    assert {"amlg_customer", "amlg_seller", "amlg_session"} <= set(jar)
    # a cookie replayed under the name of another portal is refused there
    for have, name, url in (("amlg_customer", "amlg_seller", "/api/seller/products"), ("amlg_seller", "amlg_customer", "/api/portal/catalog"),
                            ("amlg_customer", "amlg_session", "/api/users"), ("amlg_session", "amlg_customer", "/api/portal/profile"),
                            ("amlg_session", "amlg_seller", "/api/seller/dashboard")):
        c = app.test_client()
        c.set_cookie(name, jar[have])
        assert c.get(url).status_code in (401, 403), (have, name, url)
    # one browser may hold both customer sessions: signing out of one leaves the other
    both = app.test_client()
    b2, s2 = Portal(both, "buyer"), Portal(both, "seller")
    assert b2.login("buyer1@example.dz").status_code == 200 and s2.login("shop1@example.dz").status_code == 200
    assert b2.post("/auth/logout").status_code == 200
    assert b2.get("/profile").status_code == 401 and s2.get("/profile").status_code == 200
    # the CSRF token of one portal does not work in the other
    b2.login("buyer1@example.dz")
    b2.csrf, s2.csrf = s2.csrf, b2.csrf
    assert code(b2.put("/auth/preferences", {"language": "fr"})) == "csrf_failed"


def test_seller_has_no_buyer_function_and_buyer_no_seller_or_bank_function(env):
    cfg, app = env
    s, b = market(cfg, app)
    p = product(s)
    sess = scan(b, cfg, p["product_id"])
    for m, path, body in (("POST", "/checkout/sessions", {"product_id": p["product_id"]}), ("POST", "/payments", details(sess)),
                          ("POST", "/payments/preview", details(sess)), ("POST", "/payments/challenge", details(sess)),
                          ("POST", "/qr/resolve", {"qr": sess["payload"]}), ("GET", "/catalog", None), ("GET", "/merchants", None),
                          ("POST", "/recipients/lookup", {"account_number": "0123400000001"})):
        assert s.call(m, "/api/seller" + path, json=body).status_code in (404, 405), path  # does not exist in the seller portal
        assert s.call(m, "/api/portal" + path, json=body).status_code in (401, 403), path  # and its session is nothing here
    for m, path, body in (("GET", "/dashboard", None), ("GET", "/products", None), ("POST", "/products", {"name": "x", "type": "product", "price": "1"}),
                          ("PUT", f"/products/{p['product_id']}", {"price": "1"}), ("DELETE", f"/products/{p['product_id']}", None),
                          ("POST", f"/products/{p['product_id']}/qr/replace", {"reason": "mine now"}), ("GET", "/sales", None), ("POST", "/import", {})):
        assert b.call(m, "/api/seller" + path, json=body).status_code in (401, 403), path
        assert b.call(m, "/api/portal/seller" + path, json=body).status_code == 403, path
    for url in ("/api/users", "/api/bank-console/overview", "/api/admin/audit", "/api/compliance/cases", "/api/transactions", "/api/alerts"):
        assert b.get(url).status_code == 401 and s.get(url).status_code == 401, url
    assert raw(cfg).execute("SELECT price, removed_at FROM product_service").fetchone()["price"] == 120000


def test_service_layer_refuses_a_business_buyer_even_without_the_route_guard(env):
    """Defence in depth: the rule is in the purchase code, not only in the addresses."""
    cfg, app = env
    s, _ = market(cfg, app)
    other = seller(app, 2)
    approve(cfg, other.uid, "KYB")
    p = product(other, name="Huile 1L")
    from app.errors import ApiError
    from app.services import payment_requests
    with app.test_request_context("/api/portal/x"):
        from app.db import get_db
        with pytest.raises(ApiError) as e:
            payment_requests.open_for_buyer(get_db(), {"user_id": s.uid}, p["product_id"], cfg)
    assert e.value.code == "buyer_only"


def test_activation_code_opens_the_right_portal_only(env):
    cfg, app = env
    a = staff(app)
    a.post("/api/users", json={"bank_account_number": "0777000011", "organization": {"tax_id_number": "NIF555111", "commercial_name": "Atelier",
                                                                                    "legal_form": "SARL", "location": "Oran"}})
    uid = raw(cfg).execute("SELECT user_id FROM org_user WHERE commercial_name = 'Atelier'").fetchone()[0]
    act = a.post(f"/api/admin/customers/{uid}/activation").get_json()["activation_code"]
    body = {"bank_account_number": "0777000011", "activation_code": act, "email": "atelier@example.dz", "password": CPW}
    r = Portal(app.test_client(), "buyer").post("/auth/activate", body)
    assert r.status_code == 403 and code(r) == "wrong_portal"
    assert Portal(app.test_client(), "seller").post("/auth/activate", body).status_code == 200  # the code was not consumed


# ------------------------------------------------------------------ optional 2FA and passkeys

def _enable_2fa(p):
    r = p.post("/auth/2fa/setup")
    assert r.status_code == 403 and r.get_json()["error"]["fields"] == {"method": "password"}  # a stolen session cannot add a factor
    p.step_up()
    secret = p.post("/auth/2fa/setup").get_json()["secret"]
    r = p.post("/auth/2fa/enable", {"code": next_code(secret)})
    assert r.status_code == 200, r.get_json()
    p.csrf = r.get_json()["csrf_token"]
    return secret


def test_2fa_is_optional_for_customers_and_mandatory_for_bank_staff(env):
    _, app = env
    for p in (buyer(app), seller(app)):
        me = p.get("/auth/me").get_json()
        assert me["two_factor"] is False and me["mfa_enrollment_required"] is False and me["two_factor_optional"] is True
        assert p.get("/profile").status_code == 200
    from secure_helpers import Staff
    s = Staff(app.test_client(), "admin1")
    assert s.login("admin1").get_json()["mfa_enrollment_required"] is True
    assert code(s.get("/api/users")) == "mfa_enrollment_required"


def test_enabled_2fa_is_asked_and_can_be_turned_off_securely(env):
    cfg, app = env
    b = buyer(app)
    secret = _enable_2fa(b)
    again = Portal(app.test_client(), "buyer")
    assert code(again.login("buyer1@example.dz")) == "otp_required"
    assert again.login("buyer1@example.dz", otp=next_code(secret)).status_code == 200
    # once 2FA is on, the password is no longer an accepted step-up
    assert b.post("/auth/step-up", {"password": CPW}).status_code == 422
    raw(cfg).execute("UPDATE customer_session SET stepup_at = NULL")
    assert code(b.post("/auth/2fa/disable", {"password": CPW})) == "step_up_required"
    assert b.post("/auth/step-up", {"code": next_code(secret)}).status_code == 200
    assert b.post("/auth/2fa/disable", {"password": "Wrong-password-1"}).status_code == 422
    assert b.post("/auth/2fa/disable", {"password": CPW}).status_code == 200
    assert b.get("/auth/me").get_json()["two_factor"] is False
    assert again.get("/profile").status_code == 401  # other sessions end
    assert Portal(app.test_client(), "buyer").login("buyer1@example.dz").status_code == 200
    assert raw(cfg).execute("SELECT COUNT(*) FROM audit_log WHERE action = 'portal.security.2fa_disabled'").fetchone()[0] == 1
    assert "two-factor" in raw(cfg).execute("SELECT title FROM notification WHERE kind = 'security'").fetchone()[0].lower()


def test_operator_can_still_make_customer_2fa_mandatory(tmp_path, monkeypatch):
    _, app = production_app(tmp_path, monkeypatch, require_customer_2fa=True)
    b = buyer(app)
    assert b.get("/auth/me").get_json()["mfa_enrollment_required"] is True
    assert code(b.get("/profile")) == "mfa_enrollment_required"


def test_passkey_is_separate_from_password_and_2fa(env):
    cfg, app = env
    s, b = market(cfg, app)
    p = product(s)
    assert code(b.post("/passkeys/options")) == "step_up_required"
    b.step_up()
    dev = SoftAuthenticator()
    o = b.post("/passkeys/options").get_json()
    r = b.post("/passkeys", {"challenge_id": o["challenge_id"], "credential": dev.create(o), "label": "Phone"})
    assert r.status_code == 201, r.get_json()
    # a passkey does not switch 2FA on, and does not replace the password at sign-in
    me = b.get("/auth/me").get_json()
    assert me["two_factor"] is False
    assert Portal(app.test_client(), "buyer").login("buyer1@example.dz").status_code == 200
    # once registered it confirms payments, also risky ones, and nothing weaker is accepted
    sess = scan(b, cfg, p["product_id"])
    ch = challenge(b, details(sess)).get_json()
    assert ch["methods"] == ["passkey"]
    r = pay(b, details(sess), auth={"challenge_id": ch["challenge_id"], "method": "confirm"})
    assert r.status_code == 403 and code(r) == "method_not_allowed"
    r = pay(b, details(sess), auth={"challenge_id": ch["challenge_id"], "method": "passkey", "credential": dev.get(ch["publicKey"]["challenge"])})
    assert r.status_code == 201 and r.get_json()["confirmed_with"] == "passkey"


def test_real_mode_refuses_to_start_without_the_separation_and_privacy(tmp_path):
    from app.config import REAL_BANKING_ACK, Config
    base = dict(database_path=str(tmp_path / "x.sqlite3"), mode="real", real_banking_ack=REAL_BANKING_ACK, secret_key="k" * 44,
                cookie_secure=True, require_2fa=True, dual_control=True, force_https=True, webauthn_rp_id="pay.example.dz",
                webauthn_origins=("https://pay.example.dz",))
    Config.from_env(**base)  # customer 2FA stays optional in real mode too
    for k, name in (("portal_separation", "AMLG_PORTAL_SEPARATION"), ("bank_privacy", "AMLG_BANK_PRIVACY"), ("require_2fa", "AMLG_REQUIRE_2FA")):
        with pytest.raises(RuntimeError, match=name):
            Config.from_env(**(base | {k: False}))
