"""Automatic product QR codes: generation, scanning, exhaustion, expiration, replacement, downloads,
payments, permissions, concurrency. Fictional data only."""
import io
import sqlite3
import threading
from datetime import datetime, timedelta

import pytest

from conftest import Api, org, person
from app import db, qrgen
from app.services import qr_lifecycle as qrl
from test_portal import Customer


def local(days=0, minutes=0):
    return (datetime.now() + timedelta(days=days, minutes=minutes)).strftime("%Y-%m-%dT%H:%M")


@pytest.fixture()
def shop(admin):
    admin.post("/api/users", json=org("SHOP1", "0009998887", "NIF0001"))
    admin.post("/api/users", json=person("PX", "0001112299", "ID0099"))
    return admin


def dbc(app):
    return db.connect(app.config["AMLG"].database_path)


def active_qr(api, pid):
    return api.get(f"/api/_t/products/{pid}").get_json()["active_qr"]


def payload_of(app, qid):
    c = dbc(app)
    try:
        return qrl.payload(c.execute("SELECT token FROM qr_code WHERE qr_code_id = ?", (qid,)).fetchone()[0])
    finally:
        c.close()


def decode(png: bytes) -> str:
    cv2 = pytest.importorskip("cv2")
    import numpy as np
    img = cv2.imdecode(np.frombuffer(png, np.uint8), cv2.IMREAD_GRAYSCALE)
    out = cv2.QRCodeDetector().detectAndDecode(img)[0]
    if not out and hasattr(cv2, "QRCodeDetectorAruco"):
        out = cv2.QRCodeDetectorAruco().detectAndDecode(img)[0]
    return out


# ---------------------------------------------------------------- generation

def test_product_creation_generates_its_qr_code(app, shop):
    r = shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "price": "100.00", "stock_quantity": 3})
    assert r.status_code == 201
    q = r.get_json()["active_qr"]
    assert q and q["qr_status"] == "active"
    d = shop.get(f"/api/_t/qr-codes/{q['qr_code_id']}").get_json()
    assert d["product_id"] == "PR1" and d["product_name"] == "Bill" and "token" not in d
    h = shop.get(f"/api/_t/qr-codes/{q['qr_code_id']}/history").get_json()
    assert h["events"][0]["event"] == "generated" and h["events"][0]["actor"] == "admin1"
    assert any(a["action"] == "product.create" for a in shop.get("/api/admin/audit").get_json()["items"])


def test_untracked_existing_style_product_still_gets_a_code(shop):
    r = shop.post("/api/_t/products", json={"product_id": "PR2", "name": "Service"}).get_json()
    assert r["active_qr"] and r["stock_quantity"] is None and r["availability"] == "available"


def test_unavailable_product_gets_no_misleading_code(shop):
    r = shop.post("/api/_t/products", json={"product_id": "PR3", "name": "Empty", "stock_quantity": 0}).get_json()
    assert r["active_qr"] is None and r["availability"] == "exhausted"
    r = shop.post("/api/_t/products", json={"product_id": "PR4", "name": "Old", "expires_at": local(days=-1)}).get_json()
    assert r["active_qr"] is None and r["availability"] == "expired"


def test_failed_generation_leaves_no_product(app, shop, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("generation failed")
    monkeypatch.setattr(qrl, "generate", boom)
    r = shop.post("/api/_t/products", json={"product_id": "PRX", "name": "X"})
    assert r.status_code == 500
    c = dbc(app)
    assert c.execute("SELECT COUNT(*) FROM product_service WHERE product_id = 'PRX'").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM qr_code WHERE product_id = 'PRX'").fetchone()[0] == 0
    c.close()


def test_payload_is_unpredictable_signed_and_exposes_nothing(app, shop):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "price": "100.00"})
    qid = active_qr(shop, "PR1")["qr_code_id"]
    p = payload_of(app, qid)
    assert p.startswith("AMLG-P:") and "PR1" not in p and qid not in p and "100" not in p
    token = p[len("AMLG-P:"):].rsplit(".", 1)[0]
    assert len(token) >= 22
    assert qrl.parse_payload(p) == token
    forged = p[:-1] + ("A" if p[-1] != "A" else "B")
    assert qrl.parse_payload(forged) is None
    assert qrl.parse_payload("AMLG-P:" + "x" * 24 + ".AAAAAAAAAAAAAAAA") is None


def test_identifiers_are_unique_and_one_active_code_per_product(app, shop):
    for i in range(20):
        shop.post("/api/_t/products", json={"product_id": f"PU{i}", "name": f"P{i}"})
    c = dbc(app)
    ids = [r[0] for r in c.execute("SELECT qr_code_id FROM qr_code")]
    toks = [r[0] for r in c.execute("SELECT token FROM qr_code")]
    assert len(set(ids)) == len(ids) == 20 and len(set(toks)) == 20
    with pytest.raises(sqlite3.IntegrityError):  # the database refuses a second active code
        c.execute("INSERT INTO qr_code(qr_code_id, qr_status, product_id) VALUES ('DUP', 'active', 'PU0')")
    c.close()


# ---------------------------------------------------------------- downloads / printing

def test_png_decodes_to_the_signed_payload_and_pdf_label(app, shop):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill"})
    qid = active_qr(shop, "PR1")["qr_code_id"]
    r = shop.get(f"/api/_t/qr-codes/{qid}/image.png")
    assert r.status_code == 200 and r.mimetype == "image/png" and r.data[:8] == b"\x89PNG\r\n\x1a\n"
    assert decode(r.data) == payload_of(app, qid)
    r = shop.get(f"/api/_t/qr-codes/{qid}/label.pdf")
    assert r.status_code == 200 and r.data[:5] == b"%PDF-"


def test_encoder_round_trip_various_lengths():
    for text in ("A", "AMLG-P:" + "k" * 24 + "." + "s" * 16, "x" * 120, "مرحبا"):
        assert decode(qrgen.png(text)) == text
    with pytest.raises(qrgen.QRError):
        qrgen.encode("x" * 400)


def test_inactive_code_cannot_be_downloaded(shop):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "stock_quantity": 1})
    qid = active_qr(shop, "PR1")["qr_code_id"]
    shop.put("/api/_t/products/PR1", json={"name": "Bill", "stock_quantity": 0})
    assert shop.get(f"/api/_t/qr-codes/{qid}/image.png").status_code == 409


# ---------------------------------------------------------------- lifecycle

def test_stock_exhaustion_invalidates_and_restock_generates_a_linked_replacement(app, shop):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "stock_quantity": 2})
    old = active_qr(shop, "PR1")["qr_code_id"]
    shop.put("/api/_t/products/PR1", json={"name": "Bill", "stock_quantity": 0})
    assert shop.get(f"/api/_t/qr-codes/{old}").get_json()["qr_status"] == "exhausted"
    assert active_qr(shop, "PR1") is None  # nothing active while unavailable
    shop.put("/api/_t/products/PR1", json={"name": "Bill", "stock_quantity": 5})
    new = active_qr(shop, "PR1")["qr_code_id"]
    assert new != old
    d = shop.get(f"/api/_t/qr-codes/{new}").get_json()
    assert d["replaces_qr_id"] == old and shop.get(f"/api/_t/qr-codes/{old}").get_json()["replaced_by"] == new
    assert shop.get(f"/api/_t/qr-codes/{old}").get_json()["qr_status"] == "exhausted"  # the old one stays invalid
    hist = shop.get(f"/api/_t/qr-codes/{new}/history").get_json()
    assert [x["qr_code_id"] for x in hist["product_codes"]] == [old, new]
    c = dbc(app)
    moves = [tuple(r) for r in c.execute("SELECT reason, delta, quantity_after FROM stock_movement WHERE product_id='PR1' ORDER BY movement_id")]
    c.close()
    assert moves == [("set", 2, 2), ("set", -2, 0), ("set", 5, 5)]


def test_expiration_is_applied_by_the_scheduled_job_without_any_user(app, shop):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "expires_at": local(days=2)})
    qid = active_qr(shop, "PR1")["qr_code_id"]
    c = dbc(app)
    c.execute("UPDATE product_service SET expires_at = ? WHERE product_id = 'PR1'", (local(minutes=-1),))
    c.execute("UPDATE qr_code SET qr_expiration = ? WHERE qr_code_id = ?", (local(minutes=-1), qid))
    from app.services import jobs
    r = jobs.qr_maintain(c, app.config["AMLG"])
    assert r["ok"] and r["result"]["expired"] == 1 and r["result"]["generated"] == 0
    assert c.execute("SELECT qr_status FROM qr_code WHERE qr_code_id = ?", (qid,)).fetchone()[0] == "expired"
    assert c.execute("SELECT ok FROM job_run WHERE job = 'qr_lifecycle' ORDER BY run_id DESC").fetchone()[0] == 1
    c.close()
    # the product is valid again (next batch): a new code, the expired one stays expired
    shop.put("/api/_t/products/PR1", json={"name": "Bill", "expires_at": local(days=30)})
    new = active_qr(shop, "PR1")
    assert new and new["qr_code_id"] != qid and shop.get(f"/api/_t/qr-codes/{qid}").get_json()["qr_status"] == "expired"


def test_reconcile_is_idempotent(app, shop):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill"})
    c = dbc(app)
    tz = app.config["AMLG"].timezone
    assert qrl.reconcile(c, tz) == {"expired": 0, "exhausted": 0, "generated": 0}
    assert qrl.reconcile(c, tz) == {"expired": 0, "exhausted": 0, "generated": 0}
    c.close()


def test_failed_scheduled_job_is_recorded_retried_and_audited(app, monkeypatch):
    from app.services import jobs
    c = dbc(app)
    calls = []

    def boom():
        calls.append(1)
        raise sqlite3.OperationalError("database is locked")
    r = jobs.run(c, "qr_lifecycle", boom, retries=3, sleep=lambda s: None)
    assert not r["ok"] and len(calls) == 3
    row = c.execute("SELECT ok, attempts, details FROM job_run ORDER BY run_id DESC").fetchone()
    assert row["ok"] == 0 and row["attempts"] == 3 and "locked" in row["details"]
    assert c.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'job.failed'").fetchone()[0] == 1
    # a transient failure is retried and succeeds
    n = []
    r = jobs.run(c, "qr_lifecycle", lambda: (n.append(1), 1 / (len(n) - 1))[1] and {"ok": 1}, retries=3, sleep=lambda s: None)
    assert r["ok"] and r["attempts"] == 2
    c.close()


def test_revoke_and_replace(shop):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill"})
    q1 = active_qr(shop, "PR1")["qr_code_id"]
    assert shop.post(f"/api/_t/qr-codes/{q1}/revoke", json={"reason": "x"}).status_code == 422
    r = shop.post(f"/api/_t/qr-codes/{q1}/revoke", json={"reason": "Label copied by a third party", "replace": True}).get_json()
    assert r["status"] == "replaced" and r["replacement"]
    q2 = r["replacement"]
    r = shop.post(f"/api/_t/qr-codes/{q2}/revoke", json={"reason": "Withdrawn by the bank"}).get_json()
    assert r["status"] == "revoked" and r["replacement"]
    assert shop.post(f"/api/_t/qr-codes/{q1}/revoke", json={"reason": "again please"}).status_code == 409
    # managed codes cannot be edited back to active or deleted
    assert shop.put(f"/api/_t/qr-codes/{q1}", json={"qr_status": "active"}).status_code == 409
    assert shop.delete(f"/api/_t/qr-codes/{q1}").status_code == 409
    acts = [a["action"] for a in shop.get("/api/admin/audit").get_json()["items"]]
    assert "qr.replace" in acts and "qr.revoke" in acts


def test_lifecycle_permissions(app, shop, viewer, analyst):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill"})
    qid = active_qr(shop, "PR1")["qr_code_id"]
    assert viewer.get(f"/api/_t/qr-codes/{qid}/history").status_code == 200
    assert viewer.get(f"/api/_t/qr-codes/{qid}/image.png").status_code == 200
    assert viewer.post(f"/api/_t/qr-codes/{qid}/revoke", json={"reason": "no right"}).status_code == 403
    assert viewer.post("/api/_t/qr-codes/maintain").status_code == 403
    assert viewer.post("/api/_t/products", json={"name": "x"}).status_code == 403
    assert Api(app.test_client()).get(f"/api/_t/qr-codes/{qid}/image.png").status_code == 401
    assert analyst.post("/api/_t/qr-codes/maintain").status_code == 200


def test_delete_never_used_product_removes_its_codes(app, shop):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "stock_quantity": 2})
    assert shop.delete("/api/_t/products/PR1").status_code == 200
    c = dbc(app)
    assert c.execute("SELECT COUNT(*) FROM qr_code WHERE product_id = 'PR1'").fetchone()[0] == 0
    c.close()


def test_migration_keeps_existing_qr_codes_untouched(app, admin):
    admin.post("/api/_t/qr-codes", json={"qr_code_id": "QOLD", "qr_status": "active", "qr_expiration": "2030-01-01T00:00"})
    d = admin.get("/api/_t/qr-codes/QOLD").get_json()
    assert d["qr_status"] == "active" and d["product_id"] is None
    assert admin.put("/api/_t/qr-codes/QOLD", json={"qr_status": "inactive", "qr_expiration": "2030-01-01T00:00"}).status_code == 200


# ---------------------------------------------------------------- scanning and payment

@pytest.fixture()
def cust(app, shop):
    c = Customer(app.test_client())
    assert c.register().status_code == 201
    return c


def test_scan_resolves_the_product_and_pays(app, shop, cust):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "price": "800.00", "stock_quantity": 2})
    qid = active_qr(shop, "PR1")["qr_code_id"]
    p = payload_of(app, qid)
    r = cust.post("/api/portal/qr/resolve", json={"qr": p})
    assert r.status_code == 200
    j = r.get_json()
    assert j["product"]["product_id"] == "PR1" and j["product"]["available"] is True and "stock_quantity" not in j["product"]
    res = cust.pay(purpose="purchase", payment_method="qr_code", qr=p, merchant_id="SHOP1", amount="800", location="Biskra")
    assert res.status_code == 201, res.get_json()
    t = shop.get(f"/api/_t/transactions/{res.get_json()['reference']}").get_json()
    assert t["qr_code_id"] == qid and t["product"]["product_id"] == "PR1"
    # executed (simulator) sale -> one unit out of stock
    assert shop.get("/api/_t/products/PR1").get_json()["stock_quantity"] == 1


def test_last_unit_sold_exhausts_the_code_and_the_old_code_is_refused(app, shop, cust):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "price": "800.00", "stock_quantity": 1})
    qid = active_qr(shop, "PR1")["qr_code_id"]
    p = payload_of(app, qid)
    assert cust.pay(purpose="purchase", payment_method="qr_code", qr=p, merchant_id="SHOP1", amount="800", location="Biskra").status_code == 201
    assert shop.get(f"/api/_t/qr-codes/{qid}").get_json()["qr_status"] == "exhausted"
    r = cust.post("/api/portal/qr/resolve", json={"qr": p})
    assert r.status_code == 410 and r.get_json()["error"]["code"] == "qr_exhausted"
    r = cust.pay(purpose="purchase", payment_method="qr_code", qr=p, merchant_id="SHOP1", amount="800", location="Biskra")
    assert r.status_code == 410
    # buying the product another way is refused too: out of stock
    r = cust.pay(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", product_id="PR1", amount="800", location="Biskra")
    assert r.status_code == 422 and "out of stock" in str(r.get_json())
    # restock: a NEW code works, the old one still does not resolve (never to its replacement)
    shop.put("/api/_t/products/PR1", json={"name": "Bill", "price": "800.00", "stock_quantity": 3})
    new = active_qr(shop, "PR1")["qr_code_id"]
    assert cust.post("/api/portal/qr/resolve", json={"qr": p}).status_code == 410
    assert cust.post("/api/portal/qr/resolve", json={"qr": payload_of(app, new)}).get_json()["qr_code_id"] == new


def test_expired_product_is_refused_at_scan_even_before_the_scheduler(app, shop, cust):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "expires_at": local(days=1)})
    qid = active_qr(shop, "PR1")["qr_code_id"]
    c = dbc(app)
    c.execute("UPDATE product_service SET expires_at = ? WHERE product_id = 'PR1'", (local(minutes=-5),))
    c.close()
    r = cust.post("/api/portal/qr/resolve", json={"qr": payload_of(app, qid)})
    assert r.status_code == 410 and r.get_json()["error"]["code"] == "qr_expired"
    assert shop.get(f"/api/_t/qr-codes/{qid}").get_json()["qr_status"] == "expired"


def test_typed_reference_follows_the_same_rules(app, shop, cust):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "stock_quantity": 1})
    qid = active_qr(shop, "PR1")["qr_code_id"]
    assert cust.post("/api/portal/qr/resolve", json={"qr": qid}).get_json()["product"]["product_id"] == "PR1"
    shop.put("/api/_t/products/PR1", json={"name": "Bill", "stock_quantity": 0})
    assert cust.post("/api/portal/qr/resolve", json={"qr": qid}).status_code == 410


@pytest.mark.parametrize("bad", ["AMLG-P:", "AMLG-P:abc.def", "AMLG-P:" + "A" * 24 + ".forgedsignature", "AMLG-P:'; DROP TABLE qr_code;--.x",
                                 "AMLG-P:" + "A" * 400, "<script>alert(1)</script>"])
def test_manipulated_codes_are_refused(cust, bad):
    r = cust.post("/api/portal/qr/resolve", json={"qr": bad})
    assert r.status_code in (404, 422)


def test_legacy_payment_code_still_works_and_expired_one_is_refused(app, shop, cust):
    shop.post("/api/_t/qr-codes", json={"qr_code_id": "QRSHOP1", "qr_status": "active", "qr_expiration": "2030-01-01T00:00"})
    assert cust.post("/api/portal/qr/resolve", json={"qr": "AMLG-QR:QRSHOP1:SHOP1"}).get_json()["merchant"]["merchant_id"] == "SHOP1"
    shop.post("/api/_t/qr-codes", json={"qr_code_id": "QRPAST", "qr_status": "active", "qr_expiration": "2020-01-01T00:00"})
    r = cust.post("/api/portal/qr/resolve", json={"qr": "AMLG-QR:QRPAST:SHOP1"})
    assert r.status_code == 410 and shop.get("/api/_t/qr-codes/QRPAST").get_json()["qr_status"] == "expired"


def test_reversal_returns_the_unit_and_regenerates_a_code(app, shop, cust):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "price": "800.00", "stock_quantity": 1})
    old = active_qr(shop, "PR1")["qr_code_id"]
    ref = cust.pay(purpose="purchase", payment_method="qr_code", qr=payload_of(app, old), merchant_id="SHOP1",
                   amount="800", location="Biskra").get_json()["reference"]
    assert shop.get("/api/_t/products/PR1").get_json()["stock_quantity"] == 0
    c = dbc(app)
    from app.services import transaction_status as st
    st.complete_reversal(c, ref, "REV-1")
    qrl.on_execution(c, "Africa/Algiers", ref, "reversed")  # replayed event: stock moves once
    q = c.execute("SELECT stock_quantity FROM product_service WHERE product_id='PR1'").fetchone()[0]
    moves = c.execute("SELECT COUNT(*) FROM stock_movement WHERE transaction_id = ? AND reason = 'reversal'", (ref,)).fetchone()[0]
    c.close()
    assert q == 1 and moves == 1
    new = active_qr(shop, "PR1")
    assert new and new["qr_code_id"] != old


def test_execution_reported_twice_moves_stock_once(app, shop):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "stock_quantity": 5})
    shop.post("/api/_t/transactions", json={"transaction_id": "T1", "sender_id": "PX", "receiver_id": "SHOP1", "transaction_amount": 100,
                                         "transaction_date": "2026-10-01", "transaction_time": "10:00:00", "product_id": "PR1"})
    c = dbc(app)
    qrl.on_execution(c, "Africa/Algiers", "T1", "executed")
    qrl.on_execution(c, "Africa/Algiers", "T1", "executed")
    assert c.execute("SELECT stock_quantity FROM product_service WHERE product_id='PR1'").fetchone()[0] == 4
    c.close()


# ---------------------------------------------------------------- concurrency

def test_concurrent_lifecycle_runs_never_create_two_active_codes(app, shop):
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "stock_quantity": 1})
    path = app.config["AMLG"].database_path
    c = dbc(app)
    c.execute("UPDATE product_service SET stock_quantity = 0 WHERE product_id = 'PR1'")
    qrl.reconcile(c, "Africa/Algiers", product_id="PR1")
    c.execute("UPDATE product_service SET stock_quantity = 4 WHERE product_id = 'PR1'")  # restock, no reconcile yet
    c.close()
    errors = []

    def worker():
        cc = db.connect(path)
        try:
            for _ in range(5):
                qrl.reconcile(cc, "Africa/Algiers")
        except Exception as e:  # noqa: BLE001
            errors.append(e)
        finally:
            cc.close()
    ts = [threading.Thread(target=worker) for _ in range(6)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    c = dbc(app)
    n = c.execute("SELECT COUNT(*) FROM qr_code WHERE product_id='PR1' AND qr_status='active'").fetchone()[0]
    total = c.execute("SELECT COUNT(*) FROM qr_code WHERE product_id='PR1'").fetchone()[0]
    c.close()
    assert not errors and n == 1 and total == 2


def test_two_users_creating_products_at_the_same_time(app, admin, analyst):
    results = []

    def make(api, pid):
        results.append(api.post("/api/_t/products", json={"product_id": pid, "name": pid, "stock_quantity": 2}).status_code)
    ts = [threading.Thread(target=make, args=(admin if i % 2 else analyst, f"C{i}")) for i in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert results.count(201) == 8
    c = dbc(app)
    assert c.execute("SELECT COUNT(*) FROM qr_code WHERE qr_status = 'active' AND product_id LIKE 'C%'").fetchone()[0] == 8
    c.close()


def test_last_unit_two_buyers_at_once(app, shop):
    """Two customers pay the last unit at the same time: payments are serialised by the database;
    one empties the stock and exhausts the code, the other is refused (no negative stock)."""
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "price": "800.00", "stock_quantity": 1})
    p = payload_of(app, active_qr(shop, "PR1")["qr_code_id"])
    buyers = []
    for i in range(2):
        c = Customer(app.test_client())
        assert c.register(email=f"b{i}@example.dz", account=f"012345678900{i}", idn=f"10990000000{i}").status_code == 201
        buyers.append(c)
    codes = []

    def pay(c):
        codes.append(c.pay(purpose="purchase", payment_method="qr_code", qr=p, merchant_id="SHOP1", amount="800", location="Biskra").status_code)
    ts = [threading.Thread(target=pay, args=(b,)) for b in buyers]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert sorted(codes) == [201, 410]
    c = dbc(app)
    assert c.execute("SELECT stock_quantity FROM product_service WHERE product_id='PR1'").fetchone()[0] == 0
    c.close()


def test_import_products_with_stock_and_expiry_generate_codes(admin):
    csv = ("product_id,name,price,stock_quantity,expires_at\n"
           f"I1,Bread,50.00,10,{local(days=10)}\nI2,Gone,50.00,0,\nI3,Free,,,\n")
    r = admin.c.post("/api/_t/import/products", data={"file": (io.BytesIO(csv.encode()), "p.csv"), "dry_run": "false"},
                     headers={"X-CSRF-Token": admin.csrf}, content_type="multipart/form-data").get_json()
    assert r["committed"], r
    assert active_qr(admin, "I1") and active_qr(admin, "I3") and active_qr(admin, "I2") is None


def test_last_unit_race_is_closed_even_when_both_pass_the_first_check(app, shop, monkeypatch):
    """Deterministic version of the race above: both payments are held until each has passed
    the check made before the write lock. The second check, inside the lock, refuses one."""
    from app.services import portal as portal_svc
    shop.post("/api/_t/products", json={"product_id": "PR1", "name": "Bill", "price": "800.00", "stock_quantity": 1})
    p = payload_of(app, active_qr(shop, "PR1")["qr_code_id"])
    buyers = []
    for i in range(2):
        c = Customer(app.test_client())
        assert c.register(email=f"r{i}@example.dz", account=f"012345678911{i}", idn=f"10990000011{i}").status_code == 201
        buyers.append(c)
    barrier = threading.Barrier(2, timeout=10)
    real = portal_svc._validate
    seen = threading.local()

    def held(conn, me, data):
        out = real(conn, me, data)
        if not getattr(seen, "once", False):
            seen.once = True
            barrier.wait()  # both threads have passed the pre-lock validation
        return out
    monkeypatch.setattr(portal_svc, "_validate", held)
    codes = []
    ts = [threading.Thread(target=lambda b=b: codes.append(b.pay(purpose="purchase", payment_method="qr_code", qr=p, merchant_id="SHOP1",
                                                                   amount="800", location="Biskra").status_code)) for b in buyers]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert sorted(codes) == [201, 410], codes
    c = dbc(app)
    assert c.execute("SELECT stock_quantity FROM product_service WHERE product_id='PR1'").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM \"transaction\" WHERE product_id='PR1'").fetchone()[0] == 1
    c.close()
