"""Customer portal: registration, separation from staff, payment initiation through the
AML engine, customer-safe results, and the customer -> AML -> admin workflow."""
import uuid

import pytest

from conftest import org, person

CPW = "Customer-pass-2026"


class Customer:
    def __init__(self, client):
        self.c = client
        self.csrf = None

    def _h(self, extra=None):
        h = {"X-CSRF-Token": self.csrf} if self.csrf else {}
        return h | (extra or {})

    def register(self, **over):
        body = {"email": over.pop("email", "amina@example.dz"), "password": CPW,
                "bank_account_number": over.pop("account", "0123456789012"), "phone_number": "+213555123456",
                "usual_locations": ["Biskra"],
                "person": {"first_name": "Amina", "last_name": "Benali", "id_number": over.pop("idn", "109900001234"), "residence": "Biskra"}}
        body.update(over)
        r = self.c.post("/api/portal/auth/register", json=body)
        if r.status_code == 201:
            self.csrf = r.get_json()["csrf_token"]
        return r

    def login(self, email="amina@example.dz", password=CPW):
        r = self.c.post("/api/portal/auth/login", json={"email": email, "password": password})
        if r.status_code == 200:
            self.csrf = r.get_json()["csrf_token"]
        return r

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def post(self, url, json=None, headers=None):
        return self.c.post(url, json=json, headers=self._h(headers))

    def put(self, url, json=None):
        return self.c.put(url, json=json, headers=self._h())

    def pay(self, key=None, device="device-12345678", **body):
        return self.post("/api/portal/payments", json=body,
                         headers={"Idempotency-Key": key or uuid.uuid4().hex, "X-Device-Id": device})


@pytest.fixture()
def shop(admin):
    """Reference data a bank would have: a merchant, a product, a QR code."""
    admin.post("/api/users", json=org("SHOP1", "0009998887", "NIF0001"))
    admin.post("/api/users", json=person("PX", "0001112299", "ID0099"))
    admin.post("/api/_t/products", json={"product_id": "PR1", "name": "Electricity bill", "category": "Energy", "price": "2500.00", "is_recurring": True})
    admin.post("/api/_t/qr-codes", json={"qr_code_id": "QRSHOP1", "qr_status": "active", "qr_expiration": "2030-01-01T00:00"})
    return admin


@pytest.fixture()
def cust(app, shop):
    c = Customer(app.test_client())
    assert c.register().status_code == 201
    return c


# ---------------------------------------------------------------- registration & auth

def test_register_creates_domain_user_not_a_second_model(cust, admin):
    me = cust.get("/api/portal/profile").get_json()
    assert me["user_type"] == "P" and me["usual_locations"] == ["Biskra"]
    uid = me["user_id"]
    # Same USER row is visible to staff, with its portal account
    u = admin.get(f"/api/users/{uid}").get_json()
    assert u["person"]["first_name"] == "Amina" and u["portal"]["login_email"] == "amina@example.dz"


def test_registration_cannot_choose_ids_or_reuse_identity(app, cust):
    other = Customer(app.test_client())
    r = other.register(email="x@example.dz", user_id="ADMIN", account="0777777777777", idn="300000000001")
    assert r.status_code == 201 and other.get("/api/portal/profile").get_json()["user_id"] != "ADMIN"
    # Existing bank account / ID / email: generic refusal (no enumeration of which one)
    msgs = {Customer(app.test_client()).register(email="y@example.dz", account="0123456789012", idn="200000000001").get_json()["error"]["code"],
            Customer(app.test_client()).register(email="amina@example.dz", account="999999999999", idn="200000000002").get_json()["error"]["code"]}
    assert msgs == {"registration_refused"}


def test_registration_validation_and_password_policy(app, shop):
    c = Customer(app.test_client())
    assert c.register(password="short").status_code == 422
    assert c.register(usual_locations="Biskra").status_code == 422
    assert c.register(person="X").status_code == 422  # neither person nor organization details


def test_customer_login_logout_and_generic_errors(app, cust):
    c = Customer(app.test_client())
    r = c.login(password="wrong-password-1")
    assert r.status_code == 401 and "Incorrect credentials" in r.get_json()["error"]["message"]
    assert c.login(email="nobody@example.dz").get_json()["error"]["message"] == r.get_json()["error"]["message"]
    assert c.login().status_code == 200
    assert "HttpOnly" in c.login().headers["Set-Cookie"]
    assert c.post("/api/portal/auth/logout").status_code == 200
    assert c.get("/api/portal/profile").status_code == 401


# ---------------------------------------------------------------- separation of customers and staff

def test_customer_cannot_reach_staff_api(cust):
    for url in ("/api/users", "/api/transactions", "/api/dashboard", "/api/admin/staff", "/api/alerts", "/api/auth/me"):
        assert cust.get(url).status_code == 401, url
    assert cust.post("/api/transactions/X/status", json={"transaction_status": "APPROVED", "reason": "self approve"}).status_code == 401


def test_staff_session_is_not_a_customer_session(admin):
    assert admin.get("/api/portal/profile").status_code == 401
    assert admin.get("/api/portal/transactions").status_code == 401


def test_customer_csrf_required(cust):
    r = cust.c.put("/api/portal/profile", json={"phone_number": "+213555000001"})
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "csrf_failed"


def test_customer_cannot_see_other_customers_payments(app, cust):
    r = cust.pay(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", product_id="PR1", amount="2500", location="Biskra")
    ref = r.get_json()["reference"]
    other = Customer(app.test_client())
    other.register(email="karim@example.dz", account="0555555555555", idn="109900009999")
    assert other.get(f"/api/portal/transactions/{ref}").status_code == 404
    assert other.get("/api/portal/transactions").get_json()["total"] == 0


def test_profile_update_limited_to_contact_fields(cust):
    r = cust.put("/api/portal/profile", json={"phone_number": "+213555000001", "usual_locations": ["Oran"], "residence": "Oran",
                                             "bank_account_number": "1", "person": {"first_name": "Hacker"}})
    assert r.status_code == 200
    p = r.get_json()
    assert p["usual_locations"] == ["Oran"] and p["person"]["first_name"] == "Amina" and p["bank_account_number"] == "0123456789012"


def test_customer_password_change_revokes_other_sessions(app, cust):
    second = Customer(app.test_client())
    second.login()
    r = cust.post("/api/portal/profile/password", json={"current_password": CPW, "new_password": "Brand-new-pass-77"})
    assert r.status_code == 200
    assert second.get("/api/portal/profile").status_code == 401
    assert cust.get("/api/portal/profile").status_code == 200


# ---------------------------------------------------------------- payment initiation & AML

def test_preview_does_not_create_a_transaction(cust, admin):
    r = cust.post("/api/portal/payments/preview", json={"purpose": "purchase", "payment_method": "account_transfer",
                                                        "merchant_id": "SHOP1", "product_id": "PR1", "amount": "2500", "location": "Biskra"})
    assert r.status_code == 200
    p = r.get_json()
    assert p["recipient"]["name"] == "Shop SHOP1" and p["transaction_type"] == "P2B" and "no money" in p["notice"]
    assert admin.get("/api/transactions").get_json()["total"] == 0


def test_purchase_goes_through_aml_and_appears_for_staff(cust, admin):
    r = cust.pay(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", product_id="PR1", amount="2500", location="Biskra")
    assert r.status_code == 201, r.get_json()
    res = r.get_json()
    assert res["status"] == "APPROVED" and res["simulated_result"] == "authorized"
    assert "no money has been moved" in res["message"]["text"]
    assert "risk" not in res and "score" not in str(res).lower() and "rule" not in str(res).lower()
    t = admin.get(f"/api/transactions/{res['reference']}").get_json()
    assert t["channel"] == "portal" and t["portal"]["payment_method"] == "account_transfer"
    assert t["transaction_type"] == "P2B" and t["product"]["product_id"] == "PR1"
    assert t["transaction_location"] == "Biskra" and t["device_ref"] == "web-device-12345678" and t["ip"] == "127.0.0.1"
    assert t["device"]["device_IP"] == "127.0.0.1" and t["device"]["device_location"] == "Biskra"
    assert t["risk"]["detector"] == "rules" and t["status"]["value"] == "APPROVED"
    assert admin.get("/api/transactions?channel=portal").get_json()["total"] == 1
    audit = [a["action"] for a in admin.get("/api/admin/audit").get_json()["items"]]
    assert "portal.payment_initiated" in audit


def test_sender_is_always_the_signed_in_customer(cust, admin):
    r = cust.pay(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", amount="100", location="Biskra",
                 sender_id="PX", transaction_status="APPROVED", transaction_date="2020-01-01")
    ref = r.get_json()["reference"]
    t = admin.get(f"/api/transactions/{ref}").get_json()
    me = cust.get("/api/portal/profile").get_json()["user_id"]
    assert t["sender"]["user_id"] == me and t["status"]["source"] == "auto" and t["transaction_date"] != "2020-01-01"


def test_idempotency_prevents_double_payment(cust, admin):
    body = dict(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", amount="300", location="Biskra")
    a = cust.pay(key="same-key-123456", **body).get_json()
    b = cust.pay(key="same-key-123456", **body).get_json()
    assert a["reference"] == b["reference"]
    assert admin.get("/api/transactions").get_json()["total"] == 1


def test_transfer_to_account_and_recipient_lookup_masks_name(cust, admin):
    r = cust.post("/api/portal/recipients/lookup", json={"account_number": "0001112299"})
    assert r.get_json() == {"name": "Amina T.", "user_type": "P"}
    assert cust.post("/api/portal/recipients/lookup", json={"account_number": "0123456789012"}).status_code == 404  # self
    res = cust.pay(purpose="transfer", payment_method="account_transfer", recipient_account="0001112299", amount="1500", location="Alger").get_json()
    t = admin.get(f"/api/transactions/{res['reference']}").get_json()
    assert t["transaction_type"] == "P2P" and t["receiver"]["user_id"] == "PX"


def test_qr_payment_with_scanned_payload(cust, admin):
    r = cust.post("/api/portal/qr/resolve", json={"qr": "AMLG-QR:QRSHOP1:SHOP1"})
    assert r.get_json()["merchant"]["merchant_id"] == "SHOP1"
    assert cust.post("/api/portal/qr/resolve", json={"qr": "javascript:alert(1)"}).status_code == 422
    res = cust.pay(purpose="purchase", payment_method="qr_code", qr="AMLG-QR:QRSHOP1:SHOP1", amount="800", location="Biskra").get_json()
    t = admin.get(f"/api/_t/transactions/{res['reference']}").get_json()
    assert t["qr_code_id"] == "QRSHOP1" and t["portal"]["payment_method"] == "qr_code" and t["receiver"]["user_id"] == "SHOP1"


def test_qr_reuse_detected_across_customers(app, cust, admin):
    cust.pay(purpose="purchase", payment_method="qr_code", qr="AMLG-QR:QRSHOP1:SHOP1", amount="800", location="Biskra")
    other = Customer(app.test_client())
    other.register(email="karim@example.dz", account="0555555555555", idn="109900009999")
    ref = other.pay(purpose="purchase", payment_method="qr_code", qr="AMLG-QR:QRSHOP1:SHOP1", amount="800", location="Biskra").get_json()["reference"]
    rules = {x["rule"] for x in admin.get(f"/api/transactions/{ref}").get_json()["risk"]["triggered_rules"]}
    assert "qr_reuse" in rules


def test_unusual_location_is_detected(cust, admin):
    ref = cust.pay(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", amount="500", location="Tamanrasset").get_json()["reference"]
    rules = admin.get(f"/api/transactions/{ref}").get_json()["risk"]["triggered_rules"]
    loc = next(x for x in rules if x["rule"] == "unusual_location")
    assert "Tamanrasset" in loc["reason"] and "Biskra" in loc["reason"]


def test_payment_validation(cust):
    base = dict(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", location="Biskra")
    assert cust.pay(**base, amount="-5").status_code == 422
    assert cust.pay(**base, amount="10.555").status_code == 422
    assert cust.pay(**base, amount="99999999").status_code == 422  # above portal limit
    assert cust.pay(**{**base, "location": "Paris"}, amount="10").status_code == 422
    assert cust.pay(**{**base, "merchant_id": "PX"}, amount="10").status_code == 422  # a person is not a merchant
    assert cust.post("/api/portal/payments", json={**base, "amount": "10"}).status_code == 422  # no idempotency key


def test_blocked_payment_message_hides_internal_rules(cust, admin):
    # Build a normal history for the customer, then a huge payment to a new recipient at night-time-free hour
    for i in range(6):
        cust.pay(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", amount=str(1000 + i), location="Biskra")
    res = cust.pay(purpose="transfer", payment_method="account_transfer", recipient_account="0001112299",
                   amount="4000000", location="Tamanrasset").get_json()
    assert res["status"] in ("REVIEW", "BLOCKED")
    text = (res["message"]["title"] + res["message"]["text"]).lower()
    for word in ("score", "rule", "deviation", "z-score", "threshold", "location", "average"):
        assert word not in text
    assert res["simulated_result"] in ("held", "refused")
    staff_view = admin.get(f"/api/transactions/{res['reference']}").get_json()
    assert staff_view["risk"]["triggered_rules"]  # staff see the reasons
    assert staff_view["alert"] is not None


def test_full_customer_to_aml_to_admin_workflow(app, cust, admin, analyst):
    """Customer pays -> detection holds it -> analyst investigates and approves -> customer sees APPROVED."""
    for i in range(6):
        cust.pay(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", amount=str(1000 + i), location="Biskra")
    res = cust.pay(purpose="transfer", payment_method="account_transfer", recipient_account="0001112299",
                   amount="60000", location="Biskra").get_json()
    ref = res["reference"]
    assert res["status"] in ("REVIEW", "BLOCKED")
    # The payee does not see a held/declined payment
    payee_sees = [i for i in cust.get("/api/portal/transactions?direction=received").get_json()["items"]]
    assert payee_sees == []
    # Admin side: in the list, with reasons, an alert and the audit trail
    lst = analyst.get("/api/transactions?channel=portal&status=" + res["status"]).get_json()
    assert ref in [t["transaction_id"] for t in lst["items"]]
    alerts = analyst.get(f"/api/alerts?q={ref}").get_json()["items"]
    assert alerts and alerts[0]["transaction_id"] == ref
    # Processing gate refuses it while held
    assert analyst.post(f"/api/transactions/{ref}/authorize").status_code == 409
    # Analyst investigates, then approves with a reason
    r = analyst.post(f"/api/transactions/{ref}/status", json={"transaction_status": "APPROVED", "reason": "Customer confirmed by phone"})
    assert r.status_code == 200
    hist = r.get_json()["status"]["history"]
    assert hist[-1]["source"] == "manual" and hist[-1]["username"] == "analyst1"
    assert analyst.post(f"/api/transactions/{ref}/authorize").status_code == 200
    # Customer now sees the final decision, still without internal details
    mine = cust.get(f"/api/portal/transactions/{ref}").get_json()
    assert mine["status"] == "APPROVED" and "Customer confirmed" not in str(mine)


def test_admin_can_suspend_portal_access(cust, admin):
    uid = cust.get("/api/portal/profile").get_json()["user_id"]
    assert admin.put(f"/api/admin/customers/{uid}", json={"is_active": False}).status_code == 200
    assert cust.get("/api/portal/profile").status_code == 401
    assert Customer(cust.c).login().status_code == 401


def test_activation_code_for_existing_bank_customer(app, shop, admin, analyst):
    # PX exists in the bank's data (created by staff) and has no portal access
    assert analyst.post("/api/admin/customers/PX/activation").status_code == 403
    r = admin.post("/api/admin/customers/PX/activation")
    code = r.get_json()["activation_code"]
    c = Customer(app.test_client())
    bad = c.c.post("/api/portal/auth/activate", json={"bank_account_number": "0001112299", "activation_code": "WRONG-CODE-1",
                                                      "email": "px@example.dz", "password": CPW})
    assert bad.status_code == 400
    ok = c.c.post("/api/portal/auth/activate", json={"bank_account_number": "0001112299", "activation_code": code,
                                                     "email": "px@example.dz", "password": CPW})
    assert ok.status_code == 200 and ok.get_json()["user_id"] == "PX"
    again = Customer(app.test_client()).c.post("/api/portal/auth/activate", json={"bank_account_number": "0001112299",
                                                                                   "activation_code": code, "email": "p2@example.dz", "password": CPW})
    assert again.status_code == 400  # single use
    assert admin.get("/api/users").get_json()["total"] == 2  # no duplicate USER created


def test_portal_page_is_served(app):
    r = app.test_client().get("/portal")
    assert r.status_code == 200 and b"portal" in r.data.lower()


def test_new_customer_large_payment_is_stopped(cust, admin):
    """A brand-new account has no history to compare with: absolute amount rules still apply."""
    res = cust.pay(purpose="transfer", payment_method="account_transfer", recipient_account="0001112299",
                   amount="3900000", location="Tamanrasset").get_json()
    # Hybrid policy: high risk is held for review (escalated, dual approval), critical is blocked.
    assert res["status"] in ("REVIEW", "BLOCKED") and res["simulated_result"] in ("held", "refused")
    assert admin.get(f"/api/transactions/{res['reference']}").get_json()["alert"]["status"] == "new"
    rules = {r["rule"] for r in admin.get(f"/api/transactions/{res['reference']}").get_json()["risk"]["triggered_rules"]}
    assert {"large_amount", "new_sender_high_amount", "unusual_location"} <= rules
