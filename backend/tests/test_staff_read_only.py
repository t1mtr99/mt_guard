"""Staff watch operations: products read only, no QR code, no data import, no manual transactions.
Buyer: checkout filled in from the seller's QR code. Everyone: one usual location. Production defaults."""
import sqlite3
from pathlib import Path

import pytest

import manage
from conftest import make_app
from app import db
from portal_helpers import code, details, market, pay, product, production_app, qr_of, raw, scan, staff

ROLES = ("admin1", "analyst1", "viewer1")


@pytest.fixture()
def env(tmp_path, monkeypatch):
    cfg, app = production_app(tmp_path, monkeypatch, staff_shortcuts=False)
    s, b = market(cfg, app)
    return cfg, app, s, b


# ------------------------------------------------------------------ administration

def test_staff_see_only_what_is_sold_and_by_whom(env):
    cfg, app, s, b = env
    p = product(s)
    qr, token = raw(cfg).execute("SELECT qr_code_id, token FROM qr_code WHERE product_id = ?", (p["product_id"],)).fetchone()
    for who in ROLES:
        a = staff(app, who)
        for path in ("/api/products", f"/api/products/{p['product_id']}"):
            r = a.get(path)
            assert r.status_code == 200
            text = r.get_data(as_text=True)
            assert qr not in text and token not in text and "qr" not in text.lower()
        d = a.get(f"/api/products/{p['product_id']}").get_json()
        assert d["seller_id"] == s.uid and d["seller_name"] == "Boutique 1" and d["max_price"] == 1200.0
        assert not {"stock_quantity", "active_qr", "tx_count", "tx_volume"} & set(d)


def test_staff_cannot_change_products_or_reach_qr_codes_imports_and_manual_transactions(env):
    cfg, app, s, b = env
    p = product(s)
    pid = p["product_id"]
    qr = raw(cfg).execute("SELECT qr_code_id FROM qr_code WHERE product_id = ?", (pid,)).fetchone()[0]
    a = staff(app)
    before = raw(cfg).execute("SELECT * FROM product_service").fetchall()
    calls = [("post", "/api/products"), ("put", f"/api/products/{pid}"), ("delete", f"/api/products/{pid}"), ("post", f"/api/products/{pid}/assign-seller"),
             ("get", "/api/qr-codes"), ("post", "/api/qr-codes"), ("get", f"/api/qr-codes/{qr}"), ("get", f"/api/qr-codes/{qr}/image.png"),
             ("get", f"/api/qr-codes/{qr}/label.pdf"), ("get", f"/api/qr-codes/{qr}/history"), ("post", f"/api/qr-codes/{qr}/revoke"),
             ("post", "/api/qr-codes/maintain"), ("get", "/api/admin/import/spec"), ("post", "/api/admin/import/users"), ("get", "/api/admin/import/log"),
             ("get", "/api/admin/import/template/users.csv"), ("post", "/api/transactions"), ("put", "/api/transactions/T1")]
    for method, path in calls:
        r = getattr(a.c, method)(path, headers={"X-CSRF-Token": a.csrf}, **({} if method == "get" else {"json": {"name": "Hijacked", "price": "1"}}))
        assert r.status_code in (404, 405), (method, path, r.status_code)
    assert [tuple(x) for x in raw(cfg).execute("SELECT * FROM product_service")] == [tuple(x) for x in before]


def test_staff_transactions_and_alerts_never_carry_the_code(tmp_path, monkeypatch):
    """Even without the buyer privacy boundary, a transaction does not lead to the QR code."""
    cfg, app = production_app(tmp_path, monkeypatch, staff_shortcuts=False, bank_privacy=False)
    s, b = market(cfg, app)
    p = product(s)
    ref = pay(b, details(scan(b, cfg, p["product_id"]))).get_json()["reference"]
    pr = raw(cfg).execute('SELECT qr_code_id FROM "transaction"').fetchone()[0]
    a = staff(app)
    t = a.get(f"/api/transactions/{ref}").get_json()
    assert t["paid_by_qr"] is True and "qr_code_id" not in t and "qr_code" not in t
    for path in ("/api/transactions", f"/api/transactions/{ref}", "/api/transactions/export.csv", "/api/alerts"):
        assert pr not in a.get(path).get_data(as_text=True), path
    assert a.get("/api/transactions?qr_code_id=nothing").get_json()["total"] == 1  # no such filter any more


def test_the_fraud_work_itself_is_untouched(env):
    cfg, app, s, b = env
    p = product(s, price="200000.00")
    r = pay(b, details(scan(b, cfg, p["product_id"])))
    assert r.status_code == 201
    ref = r.get_json()["reference"]
    a = staff(app, "analyst1")
    t = a.get(f"/api/transactions/{ref}").get_json()
    assert t["transaction_status"] in ("REVIEW", "BLOCKED") and t["risk"]["triggered_rules"]
    assert a.post(f"/api/transactions/{ref}/status", json={"transaction_status": "REJECTED", "reason": "Confirmed with the bank"}).status_code == 200


def test_data_import_is_left_to_the_server_operator(tmp_path, monkeypatch):
    cfg, _ = make_app(tmp_path, staff_shortcuts=False)
    monkeypatch.setenv("AMLG_DATABASE", cfg.database_path)
    f = tmp_path / "u.csv"
    f.write_text("bank_acount_nuber,usual_locations\n00799999000011,Oran|Alger\n", encoding="utf-8")
    count = lambda: raw(cfg).execute('SELECT COUNT(*) FROM "user"').fetchone()[0]  # noqa: E731
    with pytest.raises(SystemExit) as e:
        manage.main(["import", "users", str(f)])
    assert e.value.code == 0 and count() == 0  # checked only
    with pytest.raises(SystemExit) as e:
        manage.main(["import", "users", str(f), "--commit"])
    assert e.value.code == 0 and count() == 1
    assert [r[0] for r in raw(cfg).execute("SELECT location FROM user_usual_location")] == ["Oran"]


# ------------------------------------------------------------------ checkout filled in from the QR code

def test_scanned_code_fills_seller_product_and_price_quantity_one_by_default(env):
    cfg, app, s, b = env
    p = product(s, price="1250.50")
    r = b.post("/qr/resolve", {"qr": qr_of(cfg, p["product_id"])}).get_json()
    assert r["type"] == "PRODUCT" and r["checkout_required"] and r["product"]["price"] == 1250.5 and r["merchant"]["name"] == "Boutique 1"
    session = scan(b, cfg, p["product_id"])
    assert session["unit_price"] == 1250.5 and session["product"]["name"] == "Deglet Nour 1kg" and session["merchant"]["merchant_id"] == s.uid
    d = details(session)
    d.pop("quantity")
    one = b.post("/payments/preview", d).get_json()
    assert (one["quantity"], one["unit_price"], one["amount"]) == (1, 1250.5, 1250.5)
    three = b.post("/payments/preview", d | {"quantity": 3}).get_json()
    assert (three["quantity"], three["amount"]) == (3, 3751.5)
    # a total changed in the browser is refused; the paid amount is price x quantity
    assert b.post("/payments/preview", d | {"quantity": 3, "amount": "10.00"}).status_code == 422
    ref = pay(b, details(session, 3)).get_json()["reference"]
    assert raw(cfg).execute('SELECT transaction_amount FROM "transaction" WHERE transaction_id = ?', (ref,)).fetchone()[0] == 375150


def test_the_price_follows_the_seller(env):
    cfg, app, s, b = env
    p = product(s, price="1000.00")
    old = scan(b, cfg, p["product_id"])
    assert s.put(f"/products/{p['product_id']}", {"name": p["name"], "type": "product", "price": "1500.00"}).status_code == 200
    assert code(b.post("/payments/preview", details(old))) == "price_changed"
    assert scan(b, cfg, p["product_id"])["unit_price"] == 1500.0  # the printed code is the same, the price is the new one


# ------------------------------------------------------------------ one usual location

def test_a_buyer_has_one_usual_location_chosen_from_the_list(env):
    cfg, app, s, b = env
    put = lambda v: b.put("/profile", {"phone_number": "+213555000001", "usual_locations": v})  # noqa: E731
    assert put(["Oran"]).status_code == 200 and b.get("/profile").get_json()["usual_locations"] == ["Oran"]
    assert put(["Oran", "Alger"]).status_code == 422
    r = put(["Paris"])
    assert r.status_code == 422 and r.get_json()["error"]["fields"]["usual_locations"] == "Choose a wilaya from the list."
    assert b.get("/profile").get_json()["usual_locations"] == ["Oran"]
    with pytest.raises(sqlite3.IntegrityError):  # and the database refuses a second one
        raw(cfg).execute("INSERT INTO user_usual_location(user_id, position, location) VALUES (?, 1, 'Alger')", (b.uid,))


def test_a_business_only_has_its_registered_location(env):
    cfg, app, s, b = env
    assert s.put("/profile", {"phone_number": "+213555000002", "usual_locations": ["Oran", "Alger"]}).status_code == 200
    assert s.get("/profile").get_json()["usual_locations"] == []


def test_migration_017_keeps_the_first_location(tmp_path, monkeypatch):
    import shutil
    old = tmp_path / "migs"
    shutil.copytree(db.MIGRATIONS_DIR, old, ignore=shutil.ignore_patterns("017*", "__pycache__"))
    real = db.MIGRATIONS_DIR
    monkeypatch.setattr(db, "MIGRATIONS_DIR", old)
    cfg, _ = make_app(tmp_path)
    c = raw(cfg)
    for i, places in enumerate((["biskra", "Alger", "Oran"], ["Rue X", "Oran"], [])):
        c.execute('INSERT INTO "user"(user_id, bank_account_number) VALUES (?,?)', (f"U{i}", f"1000{i}"))
        c.executemany("INSERT INTO user_usual_location VALUES (?,?,?)", [(f"U{i}", n + 1, x) for n, x in enumerate(places)])
    c.close()
    monkeypatch.setattr(db, "MIGRATIONS_DIR", real)
    conn, applied = db.open_database(cfg)
    assert applied == ["017_single_usual_location.py"]
    assert [tuple(r) for r in conn.execute("SELECT * FROM user_usual_location ORDER BY user_id")] == [("U0", 0, "Biskra"), ("U1", 0, "Rue X")]
    assert list((Path(cfg.database_path).parent / "backups").glob("pre-migration-017*.sqlite3"))
