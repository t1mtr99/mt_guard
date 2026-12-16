"""The bank administers accounts and security without seeing individual buyers or their purchases.

The central test plants recognisable personal data on a buyer, makes real purchases (approved, held, flagged), then
calls EVERY staff endpoint with every role and searches the raw answers for any of it."""
import io
import json

import pytest

from portal_helpers import (ORAN, approve, buyer, code, details, market, pay, product, production_app, raw, scan, staff)
from app import privacy
from test_compliance import PNG, person_decl

NAMES = {"first_name": "Zoubida", "last_name": "Canarini", "residence": "Impasse Canari 7"}
CANARY = ["Zoubida", "Canarini", "Impasse Canari", "buyer7@example.dz", "0123400000007", "109955550007", "Chocolat Canari", "203.0.113.77"]


def world(tmp_path, monkeypatch):
    cfg, app = production_app(tmp_path, monkeypatch)
    s, _ = market(cfg, app)
    b = buyer(app, 7, usual=("Guelma",), **NAMES)
    approve(cfg, b.uid, "KYC")
    c = raw(cfg)
    c.execute("UPDATE \"user\" SET bank_id = 'BANK-A'")
    p = product(s, name="Chocolat Canari", price="900.00", stock=900)
    b.c.environ_base["REMOTE_ADDR"] = "203.0.113.77"
    ok = pay(b, details(scan(b, cfg, p["product_id"])))                                 # ordinary purchase
    held = pay(b, details(scan(b, cfg, p["product_id"]), 60))                           # high value, held
    flagged = pay(b, details(scan(b, cfg, p["product_id"]), geo=ORAN))                  # impossible travel, alert
    assert ok.get_json()["status"] == "APPROVED" and held.get_json()["status"] == "REVIEW" and flagged.status_code == 201
    from app.services import aml_monitor, customer_risk
    with app.test_request_context("/"):
        from app.db import get_db
        now = "2026-12-01T00:00:00Z"
        get_db().execute("""INSERT INTO aml_finding(user_id, pattern, severity, summary, evidence, fingerprint, engine_version, detected_at, updated_at)
                            VALUES (?,?,?,?,?,?,?,?,?), (?,?,?,?,?,?,?,?,?)""",
                         (b.uid, "fan_out", "high", f"Funds through {b.uid}", json.dumps({"transactions": [ok.get_json()["reference"]], "counterparties": [s.uid], "metrics": {"total_dzd": 5}}),
                          f"fan_out|{b.uid}|x", aml_monitor.ENGINE, now, now,
                          s.uid, "fan_in", "medium", f"Payments from {b.uid}", json.dumps({"transactions": [ok.get_json()["reference"]], "counterparties": [b.uid], "metrics": {"total_dzd": 5}}),
                          f"fan_in|{s.uid}|x", aml_monitor.ENGINE, now, now))
        customer_risk.assess_all(get_db(), cfg)
    c.execute("UPDATE staff_account SET bank_id = 'BANK-A' WHERE username IN ('admin2', 'analyst2')")
    return cfg, app, s, b, p, ok.get_json()["reference"], held.get_json()["reference"], flagged.get_json()["reference"]


@pytest.fixture()
def w(tmp_path, monkeypatch):
    return world(tmp_path, monkeypatch)


def test_every_staff_endpoint_is_classified(w):
    _, app, *_ = w
    eps = {r.endpoint for r in app.url_map.iter_rules() if r.endpoint.split(".")[0] in privacy.STAFF_BLUEPRINTS and "." in r.endpoint}
    assert eps == set(privacy.POLICY), eps ^ set(privacy.POLICY)
    # a forgotten endpoint is refused, not served
    saved = privacy.POLICY.pop("fraud.assignees")
    try:
        assert code(staff(app).get("/api/assignees")) == "buyer_private"
    finally:
        privacy.POLICY["fraud.assignees"] = saved


@pytest.mark.parametrize("who", ["admin1", "analyst1", "viewer1", "admin2", "analyst2"])
def test_no_staff_answer_contains_a_buyer(w, who):
    """admin1 / analyst1 / viewer1: platform staff. admin2 / analyst2: staff of the buyer's own bank."""
    cfg, app, s, b, p, ok, held, flagged = w
    a = staff(app, who)
    c = raw(cfg)
    ref = c.execute("SELECT ref FROM account_ref WHERE user_id = ?", (b.uid,)).fetchone()[0]
    alert = c.execute("SELECT alert_id FROM alert LIMIT 1").fetchone()[0]
    qrs = [r[0] for r in c.execute("SELECT qr_code_id FROM qr_code")]
    devices = [str(r[0]) for r in c.execute("SELECT device_id FROM device")] or ["1"]
    ids = {"user_id": [b.uid, ref, s.uid], "uid": [b.uid, ref, s.uid], "tid": [ok, held, flagged], "alert_id": [str(alert)], "pid": [p["product_id"]],
           "qid": qrs, "fid": ["1", "2"], "device_id": devices, "doc_id": ["1"], "entity": ["users", "transactions"], "code": ["SARL"]}
    planted = CANARY + [b.uid] + [q for q in qrs if q.startswith("PR-")]
    n = 0
    for rule in app.url_map.iter_rules():
        if rule.endpoint.split(".")[0] not in privacy.STAFF_BLUEPRINTS or "." not in rule.endpoint or "GET" not in rule.methods:
            continue
        urls = [rule.rule]
        for arg in rule.arguments:
            urls = [u.replace(f"<int:{arg}>", v).replace(f"<{arg}>", v) for u in urls for v in ids[arg]]
        for u in urls:
            for qs in ("", "?q=Canarini", f"?q={b.uid}", f"?user_id={b.uid}&sender_id={b.uid}", "?page_size=200", "?ip=203.0.113.77&id=1"):
                r = a.get(u + qs)
                assert r.status_code < 500, (u + qs, r.status_code)
                text = r.get_data().decode("utf-8", "replace")  # images and PDF labels too
                for x in planted:
                    if x == b.uid and b.uid in u + qs and r.status_code >= 400:
                        continue
                    if x in text and x != "Chocolat Canari":  # the product itself is the seller's public offer ...
                        raise AssertionError(f"{who}: {u + qs} reveals {x!r}")
                    if x == "Chocolat Canari" and x in text:    # ... but never next to a transaction or an alert
                        assert rule.rule.startswith("/api/products"), f"{who}: {u + qs} links a purchase to a product"
                n += 1
    assert n > 250


def test_probing_filters_do_not_answer_questions_about_a_buyer(w):
    cfg, app, s, b, p, ok, held, flagged = w
    a = staff(app)
    base = a.get("/api/transactions").get_json()["total"]
    for f in (f"sender_id={b.uid}", "sender_id=NOBODY", f"user_id={b.uid}", f"product_id={p['product_id']}", "ip=203.0.113.77", "location=Biskra"):
        assert a.get(f"/api/transactions?{f}").get_json()["total"] == base, f
    assert a.get("/api/alerts?q=" + b.uid).get_json()["total"] == 0
    assert a.get("/api/bank-console/customers?q=Canarini").get_json()["total"] == 0
    assert a.get("/api/compliance/cases?q=Canarini").get_json()["total"] == 0
    assert a.get("/api/compliance/findings?user_id=" + b.uid).get_json()["total"] == 0


def test_ordinary_purchases_are_closed_and_flagged_ones_are_anonymous(w):
    cfg, app, s, b, p, ok, held, flagged = w
    a = staff(app, "analyst1")
    assert code(a.get(f"/api/transactions/{ok}")) == "buyer_private"
    listed = {t["transaction_id"] for t in a.get("/api/transactions").get_json()["items"]}
    assert ok not in listed and {held, flagged} <= listed
    t = a.get(f"/api/transactions/{held}").get_json()
    assert t["sender"]["name"] == "Private buyer" and t["sender"]["user_id"] is None and t["product"] is None and t["ip"] is None
    assert t["receiver"]["name"] == "Boutique 1" and t["transaction_amount"] == 54000.0  # what a decision needs
    # the decision itself still works, and the payment then completes
    r = a.post(f"/api/transactions/{held}/status", json={"transaction_status": "APPROVED", "reason": "Checked with the customer by phone"})
    assert r.status_code == 200, r.get_json()
    assert "Canarini" not in r.get_data(as_text=True)
    assert code(a.post(f"/api/transactions/{ok}/status", json={"transaction_status": "BLOCKED", "reason": "curious"})) == "buyer_private"
    assert code(a.c.put(f"/api/_t/transactions/{held}", json={}, headers={"X-CSRF-Token": a.csrf})) == "buyer_private"


def test_exports_contain_no_buyer(w):
    cfg, app, s, b, *_ = w
    a = staff(app)
    for u in ("/api/transactions/export.csv", "/api/alerts/export.csv", "/api/analytics/export.csv", "/api/compliance/risk.csv"):
        r = a.get(u)
        text = r.get_data(as_text=True)
        assert r.status_code == 200 and not any(x in text for x in CANARY + [b.uid]), u


def test_assistant_is_bound_by_the_same_rules(w):
    cfg, app, s, b, p, ok, held, flagged = w
    a = staff(app)
    for q in (f"user {b.uid}", f"transaction {ok}", f"transaction {held}", f"compliance of {b.uid}", "open alerts", "aml findings",
              "who is Zoubida Canarini", f"transactions of {b.uid}"):
        text = a.post("/api/assistant", json={"message": q}).get_data(as_text=True)
        assert not any(x in text for x in CANARY), (q, text)


def test_bank_sees_totals_and_administers_accounts(w):
    cfg, app, s, b, *_ = w
    a = staff(app)
    o = a.get("/api/bank-console/overview").get_json()
    assert o["customers"] == {"individuals": 2, "businesses": 1, "total": 3} and o["active_sellers"] == 1
    assert o["payments_30d"]["total"] == 3
    items = a.get("/api/bank-console/customers").get_json()["items"]
    person = next(x for x in items if x["type"] == "individual" and x["user_id"] == raw(cfg).execute(
        "SELECT ref FROM account_ref WHERE user_id = ?", (b.uid,)).fetchone()[0])
    assert person["name"] is None and person["user_id"].startswith("AC-")
    assert any(x["name"] == "Boutique 1" for x in items)
    # suspend by reference, with a reason: every session ends and the account cannot sign in
    url = f"/api/bank-console/accounts/{person['user_id']}/status"
    assert a.post(url, json={"action": "suspend"}).status_code == 422
    assert a.post(url, json={"action": "suspend", "reason": "Reported lost phone"}).get_json()["account_status"] == "SUSPENDED"
    assert b.get("/profile").status_code == 401 and b.login("buyer7@example.dz").status_code == 401
    assert a.get("/api/bank-console/overview").get_json()["suspended_accounts"] == 1
    assert code(a.post(url, json={"action": "suspend", "reason": "again"})) == "unchanged"
    assert a.post(url, json={"action": "reactivate", "reason": "Identity checked"}).get_json()["account_status"] == "APPROVED"
    assert b.login("buyer7@example.dz").status_code == 200
    log = [(r["action"], r["entity_id"]) for r in a.get("/api/admin/audit").get_json()["items"]]
    assert ("customer.suspended", person["user_id"]) in log and ("customer.reactivated", person["user_id"]) in log
    # only administrators, with a fresh code, inside their own bank
    assert staff(app, "analyst1").post(url, json={"action": "suspend", "reason": "xxx"}).status_code == 403
    raw(cfg).execute("UPDATE \"user\" SET bank_id = 'BANK-B' WHERE user_id = ?", (b.uid,))
    assert staff(app, "admin2").post(url, json={"action": "suspend", "reason": "xxx"}).status_code == 404


def test_a_suspended_seller_stops_selling_at_once(w):
    cfg, app, s, b, p, *_ = w
    sess = scan(b, cfg, p["product_id"])
    staff(app).post(f"/api/bank-console/accounts/{s.uid}/status", json={"action": "suspend", "reason": "Investigation"})
    r = pay(b, details(sess))
    assert r.status_code in (404, 409) and s.get("/products").status_code == 401
    assert b.post("/checkout/sessions", {"product_id": p["product_id"]}).status_code == 404


def test_staff_create_a_personal_account_without_reading_it_back(w):
    cfg, app, *_ = w
    a = staff(app)
    r = a.post("/api/users", json={"bank_account_number": "0888000011", "person": {"first_name": "Nour", "last_name": "Secret", "id_number": "IDX0001"}})
    assert r.status_code == 201 and r.get_json()["user_id"].startswith("AC-") and "Secret" not in r.get_data(as_text=True)
    ref = r.get_json()["user_id"]
    assert code(a.get(f"/api/users/{ref}")) == "buyer_private"
    assert a.post(f"/api/admin/customers/{ref}/activation").status_code == 201
    assert a.post("/api/users/lookup", json={"identifier": "0888000011"}).get_json() == {"user_ids": [ref]}


# ------------------------------------------------------------------ KYC

def _submitted(app, b):
    assert b.put("/verification/declaration", person_decl()).status_code == 200
    r = b.c.post("/api/portal/verification/documents", headers={"X-CSRF-Token": b.csrf}, content_type="multipart/form-data",
                 data={"file": (io.BytesIO(PNG), "id.png"), "doc_type": "national_id", "document_expiry": person_decl()["document_expiry"]})
    assert r.status_code == 201, r.get_json()
    assert b.post("/verification/submit").status_code == 200


def test_identity_file_opens_for_a_reviewer_only_while_a_decision_is_due(tmp_path, monkeypatch):
    cfg, app = production_app(tmp_path, monkeypatch)
    b = buyer(app, 1)
    b.put("/account/bank", {"bank_id": "BANK-A"})
    raw(cfg).execute("UPDATE staff_account SET bank_id = 'BANK-B' WHERE username = 'analyst2'")
    ref = raw(cfg).execute("SELECT ref FROM account_ref WHERE user_id = ?", (b.uid,)).fetchone()[0]
    r1, viewer, other = staff(app, "analyst1"), staff(app, "viewer1"), staff(app, "analyst2")
    url = f"/api/compliance/cases/{ref}"
    assert code(r1.get(url)) == "buyer_private"  # nothing submitted yet
    _submitted(app, b)
    v = r1.get(url).get_json()
    assert v["case"]["declaration"]["last_name"] and v["customer_risk"] is None  # what verification needs, not the payments
    doc = v["documents"][0]["document_id"]
    assert r1.get(f"/api/compliance/documents/{doc}").status_code == 200
    assert raw(cfg).execute("SELECT COUNT(*) FROM audit_log WHERE action IN ('kyc.case_viewed', 'kyc.document_downloaded')").fetchone()[0] == 2
    # not for a viewer, another bank, a seller or another buyer
    assert viewer.get(url).status_code == 403 and viewer.get(f"/api/compliance/documents/{doc}").status_code == 403
    assert other.get(url).status_code == 404 and other.get(f"/api/compliance/documents/{doc}").status_code == 404
    assert buyer(app, 2).get(f"/verification/documents/{doc}").status_code == 404
    listed = r1.get("/api/compliance/cases?status=open").get_json()["items"][0]
    assert listed["name"] and listed["user_id"] == ref
    # once decided the file closes again
    r1.post(url + "/decision", json={"decision": "REJECTED", "note": "Unreadable document"})
    assert code(r1.get(url)) == "buyer_private" and code(r1.get(f"/api/compliance/documents/{doc}")) == "buyer_private"
    assert r1.get("/api/compliance/cases?status=REJECTED").get_json()["items"][0]["name"] is None
