"""Bank role, seller workspace, verified marketplace, dynamic checkout QR, receipts and notifications.

Runs with the production defaults of this round (AMLG_PORTAL_VERIFIED_MARKETPLACE=1). Per-payment
authentication has its own suite (test_payment_auth.py) and is off here so each test targets one
rule. Everything goes through the real HTTP API; the only shortcut is `approve()`, which seeds a
VERIFIED verification case directly, for tests that are not about the review itself (the review
by a bank is tested end to end through the API below)."""
import io
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from conftest import PASSWORD, Api, make_app, person
from app import db
from app.security import hash_password, limiter
from app.services import bank_console, notify
from test_compliance import PDF, PNG, company_decl, person_decl, upload
from test_portal import Customer

PRICE = "1200.00"


@pytest.fixture()
def mk(tmp_path):
    limiter.reset()
    cfg, app = make_app(tmp_path, portal_verified_marketplace=True, portal_auth_every_payment=False)
    conn = db.connect(cfg.database_path)
    conn.execute("INSERT INTO legal_form(code, label) VALUES ('SARL', 'SARL')")
    conn.execute("INSERT INTO bank(bank_id, name) VALUES ('BANK-A', 'Banque A'), ('BANK-B', 'Banque B')")
    for name, role, bank in (("root", "admin", None), ("a_admin", "admin", "BANK-A"), ("a_analyst", "analyst", "BANK-A"),
                             ("b_analyst", "analyst", "BANK-B"), ("a_viewer", "viewer", "BANK-A")):
        conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash, bank_id) VALUES (?,?,?,?,?)",
                     (name, name, role, hash_password(PASSWORD), bank))
    conn.close()
    yield cfg, app
    limiter.reset()


def staff(app, user):
    a = Api(app.test_client())
    assert a.login(user).status_code == 200
    return a


def raw(cfg):
    c = sqlite3.connect(cfg.database_path, isolation_level=None)
    c.row_factory = sqlite3.Row
    return c


def seller(app, bank="BANK-A", email="shop@example.dz", account="0555000011112", nif="NIF7777001", name="Boutique Amel"):
    m = Customer(app.test_client())
    r = m.register(email=email, account=account, person=None,
                   organization={"tax_id_number": nif, "commercial_name": name, "legal_form": "SARL", "location": "Biskra"})
    assert r.status_code == 201, r.get_json()
    m.uid = r.get_json()["user_id"]
    assert m.put("/api/portal/account/bank", json={"bank_id": bank}).status_code == 200
    return m


def buyer(app, bank="BANK-B", email="payer@example.dz", account="0123400000001", idn="109955550001"):
    c = Customer(app.test_client())
    r = c.register(email=email, account=account, idn=idn)
    assert r.status_code == 201, r.get_json()
    c.uid = r.get_json()["user_id"]
    assert c.put("/api/portal/account/bank", json={"bank_id": bank}).status_code == 200
    return c


def approve(cfg, uid, ctype):
    """Seed a VERIFIED case (fixture shortcut for tests that are not about the review itself)."""
    c = raw(cfg)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    c.execute("INSERT INTO kyc_case(user_id, case_type, status, identity_check, document_check, created_at, updated_at, decided_at) "
              "VALUES (?,?,?,?,?,?,?,?)", (uid, ctype, "VERIFIED", "match", "accepted", now, now, now))
    c.close()


def product(m, name="Deglet Nour 1kg", price=PRICE, stock=20, **extra):
    r = m.post("/api/portal/seller/products", json={"name": name, "type": "product", "price": price, "stock_quantity": stock, **extra})
    assert r.status_code == 201, r.get_json()
    return r.get_json()


def checkout(c, pid):
    r = c.post("/api/portal/checkout/sessions", json={"product_id": pid})
    assert r.status_code == 201, r.get_json()
    return r.get_json()


def pay(c, payload, quantity=1, amount=None, key=None):
    body = {"purpose": "purchase", "payment_method": "qr_code", "qr": payload, "location": "Biskra", "quantity": quantity}
    if amount is not None:
        body["amount"] = amount
    return c.pay(key=key, **body)


@pytest.fixture()
def market(mk):
    cfg, app = mk
    m, b = seller(app), buyer(app)
    approve(cfg, m.uid, "KYB")
    approve(cfg, b.uid, "KYC")
    return cfg, app, m, b


# ================================================================== Bank role (Task 1)

def test_bank_dashboard_and_customers_are_limited_to_the_bank(market):
    cfg, app, m, b = market
    a, bb, root = staff(app, "a_analyst"), staff(app, "b_analyst"), staff(app, "root")
    root.post("/api/users", json=person("PA9", "1000000099", "IDA99", bank_id="BANK-A"))
    ova = a.get("/api/bank-console/overview").get_json()
    assert ova["scope"] == "BANK-A" and ova["customers"] == {"individuals": 1, "businesses": 1, "total": 2}
    assert ova["kyb"]["approved"] == 1 and ova["kyc"]["approved"] == 0  # the buyer (bank B) is not counted
    ovb = bb.get("/api/bank-console/overview").get_json()
    assert ovb["customers"] == {"individuals": 1, "businesses": 0, "total": 1} and ovb["kyc"]["approved"] == 1
    # a bank staff member cannot widen the scope with a parameter
    assert a.get("/api/bank-console/overview?bank_id=BANK-B").get_json()["scope"] == "BANK-A"
    lst = a.get("/api/bank-console/customers").get_json()
    assert {x["user_id"] for x in lst["items"]} == {m.uid, "PA9"}
    assert {x["user_id"] for x in a.get("/api/bank-console/customers?type=business").get_json()["items"]} == {m.uid}
    assert {x["user_id"] for x in a.get("/api/bank-console/customers?status=APPROVED").get_json()["items"]} == {m.uid}
    assert a.get("/api/bank-console/customers?q=Amel").get_json()["total"] == 1
    assert a.get("/api/bank-console/customers?bank_id=BANK-B").get_json()["total"] == 2  # ignored for bank staff
    assert root.get("/api/bank-console/customers").get_json()["total"] == 3              # platform staff: everything
    assert staff(app, "a_viewer").get("/api/bank-console/customers").status_code == 200
    assert Api(app.test_client()).get("/api/bank-console/overview").status_code == 401
    assert b.get("/api/bank-console/overview").status_code == 401                         # customer session: not staff


def test_bank_cannot_reach_other_banks_or_sellers_end_customers(market):
    cfg, app, m, b = market
    p = product(m)
    s = checkout(b, p["product_id"])
    assert pay(b, s["payload"], 2).status_code == 201
    a = staff(app, "a_analyst")  # the SELLER's bank
    # IDOR: the buyer belongs to bank B - every door answers "not found"
    for url in (f"/api/users/{b.uid}", f"/api/compliance/cases/{b.uid}", f"/api/compliance/users/{b.uid}/summary"):
        assert a.get(url).status_code == 404, url
    assert a.post(f"/api/compliance/cases/{b.uid}/decision", json={"decision": "REJECTED", "note": "x"}).status_code == 404
    # the seller's sale is visible to the seller's bank, the end customer is anonymous
    items = a.get("/api/transactions").get_json()["items"]
    assert len(items) == 1 and items[0]["sender"] == {"user_id": None, "name": "Customer of another bank",
                                                        "user_type": "P", "external": True}
    t = a.get(f"/api/transactions/{items[0]['transaction_id']}").get_json()
    assert t["sender"]["profile"] is None and t["device_id"] is None and t["ip"] is None
    # no list of the seller's customers anywhere in the bank console
    assert b.uid not in json.dumps(a.get("/api/bank-console/overview").get_json())
    assert b.uid not in json.dumps(a.get("/api/bank-console/customers?q=").get_json())
    # database-query level: the service itself filters on the bank
    conn = raw(cfg)
    assert {r["user_id"] for r in bank_console.customers(conn, {}, "BANK-A")["items"]} == {m.uid}
    # the seller sees "First-name L." only
    sale = m.get("/api/portal/seller/sales").get_json()["items"][0]
    assert sale["buyer"] == "Amina B." and b.uid not in json.dumps(sale)


def test_bank_reviews_kyc_approve_and_reject_with_reason(mk):
    cfg, app = mk
    c = buyer(app)
    assert c.get("/api/portal/account/status").get_json()["status"] == "PENDING_KYC"
    assert c.c.put("/api/portal/verification/declaration", json=person_decl(), headers={"X-CSRF-Token": c.csrf}).status_code == 200
    assert upload(c, "/api/portal/verification/documents", PNG, "national_id", expiry=person_decl()["document_expiry"]).status_code == 201
    assert c.post("/api/portal/verification/submit").status_code == 200
    assert c.get("/api/portal/account/status").get_json()["status"] == "UNDER_REVIEW"
    a, bb = staff(app, "a_analyst"), staff(app, "b_analyst")
    assert a.get(f"/api/compliance/cases/{c.uid}").status_code == 404  # not bank A's applicant
    assert {x["user_id"] for x in bb.get("/api/compliance/cases?status=open&type=KYC").get_json()["items"]} == {c.uid}
    case = bb.get(f"/api/compliance/cases/{c.uid}").get_json()
    assert case["case"]["case_type"] == "KYC" and case["documents"] and case["history"]
    # approval is refused while a mandatory check has not passed
    r = bb.post(f"/api/compliance/cases/{c.uid}/decision", json={"decision": "VERIFIED", "reviewer_risk_level": "LOW", "screening_ack": "x"})
    assert r.status_code == 409 and "document_check" in r.get_json()["error"]["fields"]
    # rejection needs a reason
    r = bb.post(f"/api/compliance/cases/{c.uid}/decision", json={"decision": "REJECTED"})
    assert r.status_code == 422
    assert bb.post(f"/api/compliance/cases/{c.uid}/decision", json={"decision": "REJECTED", "note": "Document unreadable"}).status_code == 200
    st = c.get("/api/portal/account/status").get_json()
    assert st["status"] == "REJECTED" and st["rejection_reason"] == "Document unreadable"
    n = c.get("/api/portal/notifications").get_json()
    assert n["unread"] == 1 and "not approved" in n["items"][0]["title"]
    conn = raw(cfg)
    row = conn.execute("SELECT status, decided_by, decided_bank_id FROM kyc_case WHERE user_id = ?", (c.uid,)).fetchone()
    assert row["status"] == "REJECTED" and row["decided_bank_id"] == "BANK-B" and row["decided_by"]
    events = [e["to_value"] for e in conn.execute("SELECT to_value FROM kyc_event WHERE event = 'status' ORDER BY event_id")]
    assert events[-2:] == ["IN_REVIEW", "REJECTED"]  # history preserved
    # reopened, resubmitted, approved after the checks pass
    assert bb.post(f"/api/compliance/cases/{c.uid}/decision", json={"decision": "REOPEN", "note": "New document"}).status_code == 200
    assert c.post("/api/portal/verification/submit").status_code == 200
    for d in bb.get(f"/api/compliance/cases/{c.uid}").get_json()["documents"]:
        bb.post(f"/api/compliance/documents/{d['document_id']}/review", json={"verification": "accepted"})
    r = bb.post(f"/api/compliance/cases/{c.uid}/decision", json={"decision": "VERIFIED", "reviewer_risk_level": "LOW", "screening_ack": "Manual"})
    assert r.status_code == 200 and r.get_json()["status"] == "VERIFIED"
    assert c.get("/api/portal/account/status").get_json()["status"] == "APPROVED"
    # e-mail queued but never reported as sent: no SMTP server is configured
    assert {r["status"] for r in conn.execute("SELECT status FROM email_outbox WHERE user_id = ?", (c.uid,))} == {"disabled"}


def test_bank_reviews_kyb_and_seller_is_activated(mk):
    cfg, app = mk
    m = seller(app)
    assert m.get("/api/portal/account/status").get_json()["status"] == "PENDING_VERIFICATION"
    r = m.post("/api/portal/seller/products", json={"name": "X", "type": "product", "price": "10"})
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "kyb_required"
    h = {"X-CSRF-Token": m.csrf}
    assert m.c.put("/api/portal/verification/declaration", json=company_decl(), headers=h).status_code == 200
    m.post("/api/portal/verification/parties", json={"full_name": "Amel Saidi", "roles": ["director", "representative"], "ownership_pct": 60})
    upload(m, "/api/portal/verification/documents", PDF, "commercial_register", "rc.pdf")
    upload(m, "/api/portal/verification/documents", PNG, "representative_id")
    assert m.post("/api/portal/verification/submit").status_code == 200
    a = staff(app, "a_analyst")
    for d in a.get(f"/api/compliance/cases/{m.uid}").get_json()["documents"]:
        a.post(f"/api/compliance/documents/{d['document_id']}/review", json={"verification": "accepted"})
    a.post(f"/api/compliance/cases/{m.uid}/address-check", json={"value": "accepted", "note": "RC"})
    r = a.post(f"/api/compliance/cases/{m.uid}/decision", json={"decision": "VERIFIED", "reviewer_risk_level": "MEDIUM", "screening_ack": "x"})
    assert r.status_code == 200
    assert m.get("/api/portal/account/status").get_json()["can_sell"] is True
    assert product(m)["seller_id"] == m.uid
    ov = a.get("/api/bank-console/overview").get_json()
    assert ov["kyb"]["approved"] == 1 and any(e["to_value"] == "VERIFIED" for e in ov["recent_activity"])


def test_bank_choice_is_fixed_once_decided(mk):
    cfg, app = mk
    c = buyer(app)
    assert c.put("/api/portal/account/bank", json={"bank_id": "BANK-A"}).get_json()["error"]["code"] == "bank_locked"
    c2 = Customer(app.test_client())
    c2.register(email="xcustomer@example.dz", account="0123400000009", idn="109955550009")
    assert c2.put("/api/portal/account/bank", json={"bank_id": "NOPE"}).status_code == 422


# ================================================================== seller workspace (Task 2)

def test_unverified_sellers_and_buyers_are_refused_on_every_endpoint(mk):
    cfg, app = mk
    m, b = seller(app), buyer(app)
    csv = b"name,type,price\nHoney,product,1500.00\n"
    for r in (m.post("/api/portal/seller/products", json={"name": "Honey", "type": "product", "price": "10"}),
              m.c.post("/api/portal/seller/import", data={"dry_run": "true", "file": (io.BytesIO(csv), "p.csv")},
                       headers={"X-CSRF-Token": m.csrf}, content_type="multipart/form-data"),
              m.post("/api/portal/merchant/requests", json={"amount": "100.00"})):
        assert r.status_code == 403 and r.get_json()["error"]["code"] == "kyb_required"
    approve(cfg, m.uid, "KYB")
    p = product(m)
    for r in (b.post("/api/portal/checkout/sessions", json={"product_id": p["product_id"]}),
              b.post("/api/portal/payments/preview", json={"purpose": "purchase", "payment_method": "account_transfer",
                                                           "merchant_id": m.uid, "amount": "10", "location": "Biskra"}),
              b.pay(purpose="purchase", payment_method="account_transfer", merchant_id=m.uid, amount="10", location="Biskra")):
        assert r.status_code == 403 and r.get_json()["error"]["code"] == "verification_required"
    # a suspended seller disappears from the marketplace
    approve(cfg, b.uid, "KYC")
    assert b.get("/api/portal/catalog").get_json()["total"] == 1
    raw(cfg).execute("UPDATE customer_credential SET is_active = 0 WHERE user_id = ?", (m.uid,))
    assert b.get("/api/portal/catalog").get_json()["total"] == 0
    assert b.post("/api/portal/checkout/sessions", json={"product_id": p["product_id"]}).status_code == 404


def test_seller_products_are_owned_and_isolated(market):
    cfg, app, m, b = market
    m2 = seller(app, email="other@example.dz", account="0555000099999", nif="NIF7777099", name="Autre Boutique")
    approve(cfg, m2.uid, "KYB")
    p = product(m, description="Fresh dates", category="Food")
    assert p["seller_id"] == m.uid and p["product_id"].startswith("SP") and p["availability"] == "available"
    svc = m.post("/api/portal/seller/products", json={"name": "Delivery", "type": "service", "price": "300"}).get_json()
    assert svc["type"] == "service" and svc["stock_quantity"] is None
    # identifiers / owner cannot be chosen, duplicates and bad values are refused
    for bad in ({"name": "A", "type": "product", "price": "10", "seller_id": m2.uid},
                {"name": "A", "type": "product", "price": "10", "product_id": "MINE"},
                {"name": "A", "type": "gadget", "price": "10"}, {"name": "A", "type": "product", "price": "0"},
                {"name": "A", "type": "product", "price": "-5"}, {"name": "A", "type": "product", "price": "10", "stock_quantity": -1}):
        assert m.post("/api/portal/seller/products", json=bad).status_code == 422, bad
    assert m.post("/api/portal/seller/products", json={"name": "deglet nour 1KG", "type": "product", "price": "1"}).status_code == 409
    # another seller: same answer as a product that does not exist
    pid = p["product_id"]
    assert m2.get(f"/api/portal/seller/products/{pid}").status_code == 404
    assert m2.put(f"/api/portal/seller/products/{pid}", json={"price": "1"}).status_code == 404
    assert {x["product_id"] for x in m2.get("/api/portal/seller/products").get_json()["items"]} == set()
    assert b.get("/api/portal/seller/products").status_code == 403  # a person has no seller workspace
    # edit: price, quantity, availability, expiry
    r = m.put(f"/api/portal/seller/products/{pid}", json={"price": "1300.50", "stock_quantity": 7, "is_available": False,
                                                           "expires_at": "2030-01-01T00:00"})
    assert r.status_code == 200 and r.get_json()["price"] == 1300.5 and r.get_json()["stock_quantity"] == 7
    assert pid not in {x["product_id"] for x in b.get("/api/portal/catalog").get_json()["items"]}  # unavailable
    m.put(f"/api/portal/seller/products/{pid}", json={"is_available": True})
    assert b.get(f"/api/portal/catalog/{pid}").get_json()["seller"]["name"] == "Boutique Amel"
    # database level: an owner can never be changed, not even by a direct UPDATE
    with pytest.raises(sqlite3.IntegrityError, match="PRODUCT_OWNER_LOCKED"):
        raw(cfg).execute("UPDATE product_service SET seller_id = ? WHERE product_id = ?", (m2.uid, pid))
    with pytest.raises(sqlite3.IntegrityError, match="PRODUCT_SELLER_NOT_BUSINESS"):
        raw(cfg).execute("INSERT INTO product_service(product_id, name, seller_id) VALUES ('Z1', 'z', ?)", (b.uid,))


def test_seller_csv_import_preview_errors_commit_and_history(market):
    cfg, app, m, b = market
    product(m, name="Existing honey")
    t = m.get("/api/portal/seller/import/template.csv")
    assert t.status_code == 200 and t.data.decode().strip() == "name,type,price,stock_quantity,expires_at,category,description"
    assert b.get("/api/portal/seller/import/template.csv").status_code == 403

    def send(content, dry=True, who=m):
        return who.c.post("/api/portal/seller/import", data={"dry_run": "true" if dry else "false", "file": (io.BytesIO(content), "p.csv")},
                          headers={"X-CSRF-Token": who.csrf}, content_type="multipart/form-data")
    bad = ("name,type,price,stock_quantity,expires_at,category,description\n"
           "Dates box,product,900.00,10,,Food,\n"
           "Dates box,product,900.00,10,,Food,\n"              # duplicate in the file
           "Existing honey,product,10,1,,,\n"                   # duplicate of an existing product
           "Gift wrap,gadget,50,,,,\n"                          # bad type
           "Olive oil,product,abc,5,,,\n"                       # bad price
           "Tea,product,100,-3,,,\n"                            # bad quantity
           "Cake,product,300,2,2026-13-45,,\n").encode()        # bad date
    r = send(bad).get_json()
    assert r["dry_run"] and not r["committed"] and len(r["preview"]) == 7
    lines = {e["line"] for e in r["errors"]}
    assert lines == {3, 4, 5, 6, 7, 8}
    assert send(bad, dry=False).get_json()["committed"] is False  # all-or-nothing
    assert m.get("/api/portal/seller/products").get_json()["total"] == 1
    good = b"name,type,price,stock_quantity,expires_at,category,description\nDates box,product,900.00,10,,Food,Premium\nDelivery,service,300,,,,\n"
    r = send(good, dry=False).get_json()
    assert r["committed"] and r["rows_valid"] == 2
    items = {x["name"]: x for x in m.get("/api/portal/seller/products").get_json()["items"]}
    assert items["Dates box"]["seller_id"] == m.uid and items["Dates box"]["price"] == 900.0 and items["Dates box"]["description"] == "Premium"
    assert send(good, dry=False).status_code == 409  # the same file is not imported twice
    hist = m.get("/api/portal/seller/import/history").get_json()["items"]
    assert [h["committed"] for h in hist][:2] == [1, 0]  # newest first
    # staff cannot use the seller entity, sellers cannot use staff entities
    root = staff(app, "root")
    r = root.c.post("/api/_t/import/seller_products", data={"dry_run": "true", "file": (io.BytesIO(good), "p.csv")},
                    headers={"X-CSRF-Token": root.csrf}, content_type="multipart/form-data")
    assert r.status_code == 422


def test_legacy_products_hidden_until_assigned_by_a_platform_admin(market):
    cfg, app, m, b = market
    root = staff(app, "root")
    assert root.post("/api/_t/products", json={"product_id": "LEG1", "name": "Legacy item", "price": "500.00", "stock_quantity": 3}).status_code == 201
    before = raw(cfg).execute("SELECT * FROM product_service WHERE product_id = 'LEG1'").fetchone()
    qr_before = raw(cfg).execute("SELECT qr_code_id, token FROM qr_code WHERE product_id = 'LEG1'").fetchone()
    assert b.get("/api/portal/catalog").get_json()["total"] == 0
    assert b.get("/api/portal/catalog/LEG1").status_code == 404
    assert b.post("/api/portal/checkout/sessions", json={"product_id": "LEG1"}).status_code == 404
    assert {p["product_id"] for p in root.get("/api/products?owner=legacy").get_json()["items"]} == {"LEG1"}
    # bank admins and analysts cannot assign; a note and an approved seller are required
    assert staff(app, "a_admin").post("/api/_t/products/LEG1/assign-seller", json={"seller_id": m.uid, "note": "Invoice checked"}).status_code == 403
    assert staff(app, "a_analyst").post("/api/_t/products/LEG1/assign-seller", json={"seller_id": m.uid, "note": "Invoice checked"}).status_code == 403
    assert root.post("/api/_t/products/LEG1/assign-seller", json={"seller_id": m.uid}).status_code == 422
    assert root.post("/api/_t/products/LEG1/assign-seller", json={"seller_id": b.uid, "note": "Invoice checked"}).status_code == 422
    r = root.post("/api/_t/products/LEG1/assign-seller", json={"seller_id": m.uid, "note": "Invoice and registry checked"})
    assert r.status_code == 200 and r.get_json()["seller_id"] == m.uid
    assert r.get_json()["ownership_history"][0]["event"] == "assigned_by_staff"
    after = raw(cfg).execute("SELECT * FROM product_service WHERE product_id = 'LEG1'").fetchone()
    assert {k: after[k] for k in before.keys() if k != "seller_id"} == {k: before[k] for k in before.keys() if k != "seller_id"}
    assert raw(cfg).execute("SELECT qr_code_id, token FROM qr_code WHERE product_id = 'LEG1'").fetchone() == qr_before
    assert b.get("/api/portal/catalog/LEG1").get_json()["seller"]["merchant_id"] == m.uid
    assert root.post("/api/_t/products/LEG1/assign-seller", json={"seller_id": m.uid, "note": "again please"}).status_code == 409
    # bank staff see the legacy catalogue and their own sellers' products only
    m3 = seller(app, bank="BANK-B", email="bankbshop@example.dz", account="0555000077777", nif="NIF7777077", name="Shop B")
    approve(cfg, m3.uid, "KYB")
    pb = product(m3, name="Bank B product")
    ids_a = {p["product_id"] for p in staff(app, "a_analyst").get("/api/products").get_json()["items"]}
    assert "LEG1" in ids_a and pb["product_id"] not in ids_a
    assert staff(app, "a_analyst").get(f"/api/products/{pb['product_id']}").status_code == 404


def test_product_images_checked_by_content_and_isolated(market):
    cfg, app, m, b = market
    p = product(m)
    url = f"/api/portal/seller/products/{p['product_id']}/images"

    def up(who, data):
        return who.c.post(url, data={"file": (io.BytesIO(data), "x.png")}, headers={"X-CSRF-Token": who.csrf},
                          content_type="multipart/form-data")
    assert up(m, b"<html>not an image</html>").status_code == 422
    img = up(m, PNG).get_json()
    assert img["mime_type"] == "image/png"
    r = b.get(f"/api/portal/catalog/images/{img['image_id']}")
    assert r.status_code == 200 and r.mimetype == "image/png" and r.headers["X-Content-Type-Options"] == "nosniff"
    m2 = seller(app, email="otherbuyer@example.dz", account="0555000066666", nif="NIF7777066", name="Other")
    approve(cfg, m2.uid, "KYB")
    assert up(m2, PNG).status_code == 404
    assert m2.c.delete(f"{url}/{img['image_id']}", headers={"X-CSRF-Token": m2.csrf}).status_code == 404
    assert b.get("/api/portal/catalog").get_json()["items"][0]["image_id"] == img["image_id"]


def test_seller_dashboard_shows_only_own_figures(market):
    cfg, app, m, b = market
    p = product(m, stock=4, expires_at=(datetime.now() + timedelta(days=10)).strftime("%Y-%m-%dT%H:%M"))
    m2 = seller(app, email="otherbuyer@example.dz", account="0555000066666", nif="NIF7777066", name="Other")
    approve(cfg, m2.uid, "KYB")
    product(m2, name="Other thing")
    assert pay(b, checkout(b, p["product_id"])["payload"], 2).get_json()["status"] == "APPROVED"
    d = m.get("/api/portal/seller/dashboard").get_json()
    assert d["account"]["status"] == "APPROVED" and d["products"]["total"] == 1
    assert d["low_stock"][0]["stock_quantity"] == 2 and d["expiring"][0]["product_id"] == p["product_id"]
    assert d["transactions"]["completed"] == 1 and d["transactions"]["revenue"] == 2400.0
    assert d["recent_sales"][0]["quantity"] == 2 and d["recent_sales"][0]["receipt_id"]
    d2 = m2.get("/api/portal/seller/dashboard").get_json()
    assert d2["transactions"]["completed"] == 0 and d2["recent_sales"] == [] and d2["products"]["total"] == 1


# ================================================================== dynamic QR checkout (Tasks 2, 3)

def test_checkout_quantity_totals_stock_receipt_and_notifications(market):
    cfg, app, m, b = market
    p = product(m, stock=10)
    s = checkout(b, p["product_id"])
    assert s["pricing"] == "per_unit" and s["unit_price"] == 1200.0 and s["for_buyer"] is True
    assert s["payload"] == f"MTG:1:MP:{s['reference']}"
    # nothing sensitive or decisive in the QR payload itself
    for secret in (PRICE, "1200", m.uid, "0555000011112", b.uid, p["product_id"]):
        assert secret not in s["payload"]
    prev = b.post("/api/portal/payments/preview", json={"purpose": "purchase", "payment_method": "qr_code", "qr": s["payload"],
                                                        "location": "Biskra", "quantity": 3}).get_json()
    assert (prev["unit_price"], prev["quantity"], prev["subtotal"], prev["fees"], prev["amount"]) == (1200.0, 3, 3600.0, 0.0, 3600.0)
    # a browser-sent total, a fractional or absurd quantity never pass
    assert pay(b, s["payload"], 3, amount="100.00").status_code == 422
    for q in (0, -1, "2.5", 10001, True):
        assert pay(b, s["payload"], q).status_code == 422, q
    assert pay(b, s["payload"], 11).get_json()["error"]["fields"]["quantity"] == "Only 10 available."
    r = pay(b, s["payload"], 3)
    assert r.status_code == 201, r.get_json()
    res = r.get_json()
    assert res["status"] == "APPROVED" and res["amount"] == 3600.0 and res["quantity"] == 3 and res["receipt_id"]
    conn = raw(cfg)
    pq = conn.execute("SELECT * FROM payment_request WHERE request_id = ?", (s["reference"],)).fetchone()
    assert (pq["status"], pq["quantity"], pq["total_amount"], pq["paid_by"]) == ("used", 3, 360000, b.uid)
    t = conn.execute('SELECT transaction_amount, receiver_id, product_id FROM "transaction" WHERE transaction_id = ?', (res["reference"],)).fetchone()
    assert tuple(t) == (360000, m.uid, p["product_id"])
    assert m.get(f"/api/portal/seller/products/{p['product_id']}").get_json()["stock_quantity"] == 7
    rc = b.get(f"/api/portal/receipts/{res['receipt_id']}").get_json()
    assert (rc["quantity"], rc["unit_price"], rc["subtotal"], rc["total"], rc["currency"], rc["payment_status"]) == (3, 1200.0, 3600.0, 3600.0, "DZD", "PAID")
    assert rc["payee"]["name"] == "Boutique Amel" and rc["simulated"] is True and rc["payment_reference"]
    blob = json.dumps(rc)
    for secret in ("0123400000001", "0555000011112", "109955550001", "NIF7777001"):
        assert secret not in blob  # no account / identity numbers in a receipt
    assert b.get(f"/api/portal/transactions/{res['reference']}/receipt").get_json()["receipt_id"] == res["receipt_id"]
    assert m.get(f"/api/portal/receipts/{res['receipt_id']}").get_json()["role"] == "payee"
    kinds = {n["kind"] for n in b.get("/api/portal/notifications").get_json()["items"]}
    assert "receipt" in kinds and "payment_received" in {n["kind"] for n in m.get("/api/portal/notifications").get_json()["items"]}
    with pytest.raises(sqlite3.IntegrityError, match="RECEIPT_IMMUTABLE"):
        conn.execute("UPDATE receipt SET total_amount = 1")
    # database level: a total that is not unit x quantity is refused
    s2 = checkout(b, p["product_id"])
    with pytest.raises(sqlite3.IntegrityError, match="PAYMENT_REQUEST_TOTAL"):
        conn.execute("UPDATE payment_request SET status='used', transaction_id=?, quantity=2, total_amount=1 WHERE request_id=?",
                     (res["reference"] + "x", s2["reference"]))


def test_dynamic_qr_unique_bound_single_use_and_expiring(market):
    cfg, app, m, b = market
    p = product(m)
    s1, s2 = checkout(b, p["product_id"]), checkout(b, p["product_id"])
    assert s1["reference"] != s2["reference"] and s1["payload"] != s2["payload"]
    other = buyer(app, email="otherbuyer@example.dz", account="0123400000077", idn="109955550077")
    approve(cfg, other.uid, "KYC")
    # bound to the buyer who opened it: same answer as an unknown code for anybody else
    assert other.post("/api/portal/qr/resolve", json={"qr": s1["payload"]}).status_code == 404
    assert pay(other, s1["payload"]).status_code == 404
    assert pay(b, s1["payload"]).status_code == 201
    # replay: a used session never pays again, even with a new idempotency key
    r = pay(b, s1["payload"])
    assert r.status_code == 410 and r.get_json()["error"]["code"] == "request_used"
    # same idempotency key -> the first result, no second payment
    key = uuid.uuid4().hex
    first = pay(b, s2["payload"], key=key).get_json()
    assert pay(b, s2["payload"], key=key).get_json()["reference"] == first["reference"]
    assert raw(cfg).execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0] == 2
    # expiry
    s3 = checkout(b, p["product_id"])
    raw(cfg).execute("UPDATE payment_request SET expires_at = '2020-01-01T00:00:00' WHERE request_id = ?", (s3["reference"],))
    assert pay(b, s3["payload"]).status_code == 410
    # forged / modified references
    for bad in ("MTG:1:MP:PR-00000000000000000000", s1["payload"][:-1] + "Z", "MTG:1:MP:" + s1["reference"].lower() + "<"):
        assert pay(b, bad).status_code in (404, 410, 422), bad


def test_product_qr_is_an_entry_point_to_a_fresh_session(market):
    cfg, app, m, b = market
    p = product(m)
    token = raw(cfg).execute("SELECT token FROM qr_code WHERE product_id = ? AND qr_status = 'active'", (p["product_id"],)).fetchone()[0]
    from app.services import qr_lifecycle as qrl
    with app.app_context():
        printed = qrl.payload(token)
    hit = b.post("/api/portal/qr/resolve", json={"qr": printed}).get_json()
    assert hit["type"] == "PRODUCT" and hit["checkout_required"] and hit["merchant"]["merchant_id"] == m.uid
    r = pay(b, printed)
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "checkout_session_required"
    s = b.post("/api/portal/checkout/sessions", json={"qr": printed}).get_json()
    assert s["pricing"] == "per_unit" and pay(b, s["payload"], 2).status_code == 201
    # a purchase naming a product outside a checkout is refused (price could not be bound)
    r = b.pay(purpose="purchase", payment_method="account_transfer", merchant_id=m.uid, product_id=p["product_id"], amount="1", location="Biskra")
    assert r.status_code == 422 and "product_id" in r.get_json()["error"]["fields"]


def test_held_payment_has_no_receipt_and_reserves_stock(market):
    cfg, app, m, b = market
    p = product(m, price="200000.00", stock=3)   # new sender + large amount -> held for review by detection
    s = checkout(b, p["product_id"])
    res = pay(b, s["payload"], 2).get_json()
    assert res["status"] == "REVIEW" and res["receipt_id"] is None
    assert b.get(f"/api/portal/transactions/{res['reference']}/receipt").status_code == 404
    assert raw(cfg).execute("SELECT COUNT(*) FROM receipt").fetchone()[0] == 0
    # 2 of 3 units are promised to the held payment: only 1 can still be bought
    r = pay(b, checkout(b, p["product_id"])["payload"], 2)
    assert r.status_code == 422 and r.get_json()["error"]["fields"]["quantity"] == "Only 1 available."
    st = m.get("/api/portal/merchant/requests").get_json()["items"]
    assert {x["status"] for x in st if x["reference"] == s["reference"]} == {"under_review"}


def test_receipts_and_notifications_are_private(market):
    cfg, app, m, b = market
    res = pay(b, checkout(b, product(m)["product_id"])["payload"]).get_json()
    other = buyer(app, email="otherbuyer@example.dz", account="0123400000077", idn="109955550077")
    assert other.get(f"/api/portal/receipts/{res['receipt_id']}").status_code == 404
    assert other.get(f"/api/portal/transactions/{res['reference']}/receipt").status_code == 404
    assert other.get("/api/portal/receipts").get_json()["items"] == []
    nid = b.get("/api/portal/notifications").get_json()["items"][0]["notification_id"]
    assert other.post("/api/portal/notifications/read", json={"notification_id": nid}).get_json()["updated"] == 0
    assert b.post("/api/portal/notifications/read", json={"notification_id": nid}).get_json()["updated"] == 1


def test_email_outbox_is_sent_only_with_smtp_and_retried(market):
    cfg, app, m, b = market
    pay(b, checkout(b, product(m)["product_id"])["payload"])
    conn = raw(cfg)
    assert {r[0] for r in conn.execute("SELECT status FROM email_outbox")} == {"disabled"}
    assert notify.deliver_pending(conn, cfg)["disabled"] is True
    on = cfg.__class__(**{**cfg.__dict__, "smtp_host": "smtp.example.dz", "smtp_from": "no-reply@example.dz"})
    conn.execute("UPDATE email_outbox SET status = 'pending'")
    sent = []
    assert notify.deliver_pending(conn, on, sender=lambda c, row: sent.append(row["to_address"]))["sent"] == len(sent) > 0
    assert {r[0] for r in conn.execute("SELECT status FROM email_outbox")} == {"sent"}
    conn.execute("INSERT INTO email_outbox(user_id, to_address, kind, subject, body, status, created_at) VALUES (?,?,?,?,?,?,?)",
                 (b.uid, "x@example.dz", "t", "s", "b", "pending", "2026-01-01T00:00:00Z"))

    def boom(c, row):
        raise OSError("connection refused")
    for _ in range(notify.MAX_ATTEMPTS):
        notify.deliver_pending(conn, on, sender=boom)
    row = conn.execute("SELECT status, attempts, last_error FROM email_outbox WHERE to_address = 'x@example.dz'").fetchone()
    assert row["status"] == "failed" and row["attempts"] == notify.MAX_ATTEMPTS and "refused" in row["last_error"]
    body = conn.execute("SELECT body FROM email_outbox WHERE kind = 'receipt'").fetchone()[0]
    assert "Receipt RCP-" in body and "0123400000001" not in body and "No money was moved" in body


def test_migration_014_defaults_keep_previous_behaviour(market):
    cfg, app, m, b = market
    conn = raw(cfg)
    cols = {r[1]: r for r in conn.execute("PRAGMA table_info(product_service)")}
    assert cols["seller_id"][4] is None and cols["is_available"][4] == "1"
    cols = {r[1]: r for r in conn.execute("PRAGMA table_info(payment_request)")}
    assert cols["pricing"][4] == "'fixed'"
    # a fixed request (typed amount) still works and records quantity 1
    r = m.post("/api/portal/merchant/requests", json={"amount": "250.00"}).get_json()
    assert r["pricing"] == "fixed" and pay(b, r["payload"]).status_code == 201
    assert pay(b, m.post("/api/portal/merchant/requests", json={"amount": "250.00"}).get_json()["payload"], 2).status_code == 422
    q = conn.execute("SELECT quantity, total_amount FROM payment_request WHERE request_id = ?", (r["reference"],)).fetchone()
    assert tuple(q) == (1, 25000)
