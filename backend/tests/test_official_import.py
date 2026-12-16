"""Official schema (USER, ORG_USER, P_USER, PRODUCT, QR_CODE, DEVICE, TRANSACTION): CSV templates,
import validation (headers, required, types, keys, references, duplicates), preview, unknown
columns, products (max_price, type filter, hidden fields kept), monetary units, and the Products &
Services loading error. Temporary databases and fictional data only."""
import io
import zoneinfo

import pytest

from conftest import Api, make_app
from app import db
from secure_helpers import Staff, install_clock, secure_app

TEMPLATES = {
    "users": "bank_acount_nuber,phone_number,email,avg_transaction_amount,transaction_rate_per_day,usual_locations",
    "org_users": "NIF,commercial_name,legal_form,location,user_id",
    "p_users": "NIN,first_name,last_name,residence,user_id",
    "products": "product_id,type,name,max_price,stock_quantity,expires_at",
    "qr_codes": "qr_code_id,qr_status,qr_exipiration,qr_reuse_count",
    "devices": "device_id,device_IP,device_location",
    "transactions": "transaction_ID,transaction_type,transaction_date,transaction_time,transaction_amount,device_id,pr_code_id,sender_id,receiver_id,product_id",
}

FILES = {
    "users": "bank_acount_nuber,phone_number,email,avg_transaction_amount,transaction_rate_per_day,usual_locations\n"
             "00799999000011,+213661000001,amina@example.dz,2500.50,1.5,Biskra|Batna\n"
             "00799999000022,+213661000002,,,,Oran\n"
             "00799999000033,+213661000003,shop@example.dz,,,Alger\n",
    "org_users": "NIF,commercial_name,legal_form,location,user_id\n000016099999901,Boutique Test,SARL,Alger,00799999000033\n",
    "p_users": "NIN,first_name,last_name,residence,user_id\n"
               "109999000000000001,Amina,Test,Biskra,00799999000011\n109999000000000002,Karim,Test,,00799999000022\n",
    "products": "product_id,type,name,max_price,stock_quantity,expires_at\nPRD1,Service,Abonnement,1500.50,,\nPRD2,,Recharge,,,\n",
    "qr_codes": "qr_code_id,qr_status,qr_exipiration,qr_reuse_count\nQRX1,active,2030-01-01T00:00,0\nQRX2,inactive,,3\n",
    "devices": "device_id,device_IP,device_location\n501,192.0.2.51,Biskra\n502,2001:db8::52,Oran\n",
    "transactions": "transaction_ID,transaction_type,transaction_date,transaction_time,transaction_amount,device_id,pr_code_id,sender_id,receiver_id,product_id\n"
                    "TX1,P2P,2026-10-01,10:15:00,1200.75,501,,00799999000011,00799999000022,\n"
                    "TX2,P2B,2026-10-01,11:00,1500.50,502,QRX1,00799999000022,00799999000033,PRD1\n"
                    "TX3,,2026-10-02,09:30:00,300,,,00799999000011,00799999000033,\n",
}


def up(api, entity, text, dry_run=False):
    return api.c.post(f"/api/_t/import/{entity}", data={"file": (io.BytesIO(text.encode()), "f.csv"), "dry_run": "true" if dry_run else "false"},
                      headers={"X-CSRF-Token": api.csrf}, content_type="multipart/form-data")


def import_all(admin):
    for e in ("users", "org_users", "p_users", "products", "qr_codes", "devices", "transactions"):
        r = up(admin, e, FILES[e]).get_json()
        assert r["committed"], (e, r)
    return admin


# ---------------------------------------------------------------- templates

@pytest.mark.parametrize("entity", list(TEMPLATES))
def test_templates_use_the_official_columns(admin, entity):
    r = admin.get(f"/api/_t/import/template/{entity}.csv")
    assert r.status_code == 200 and r.get_data(as_text=True).lstrip("﻿").splitlines()[0] == TEMPLATES[entity]


def test_spec_lists_seven_entities_in_dependency_order(admin):
    s = admin.get("/api/_t/import/spec").get_json()
    assert s["order"] == ["users", "org_users", "p_users", "products", "qr_codes", "devices", "transactions"]
    assert [s["entities"][k]["label"] for k in s["order"]] == ["USER", "ORG_USER", "P_USER", "PRODUCT", "QR_CODE", "DEVICE", "TRANSACTION"]
    assert "price" not in s["entities"]["products"]["columns"] and "payment_purpose" not in s["entities"]["products"]["columns"]


# ---------------------------------------------------------------- full import

def test_import_all_seven_entities(app, admin):
    import_all(admin)
    u = admin.get("/api/users/00799999000011").get_json()
    assert u["user_type"] == "P" and u["person"]["first_name"] == "Amina" and u["usual_locations"] == ["Biskra"]  # the first of the list
    assert u["reference_profile"] == {"avg_transaction_amount": 2500.5, "transaction_rate_per_day": 1.5}
    org = admin.get("/api/users/00799999000033").get_json()
    assert org["organization"]["commercial_name"] == "Boutique Test" and org["organization"]["legal_form"]["code"] == "SARL"
    p = admin.get("/api/_t/products/PRD1").get_json()
    assert p["max_price"] == 1500.5 and p["type"] == "Service"
    assert admin.get("/api/_t/products/PRD2").get_json()["max_price"] is None          # optional NULL
    tx = admin.get("/api/_t/transactions/TX2").get_json()
    assert tx["qr_code_id"] == "QRX1" and tx["product"]["product_id"] == "PRD1" and tx["device_id"] == 502
    assert tx["sender"]["user_id"] == "00799999000022" and tx["receiver"]["user_id"] == "00799999000033"
    t1 = admin.get("/api/_t/transactions/TX1").get_json()
    assert t1["product"] is None and t1["qr_code_id"] is None                         # a transaction without product
    t3 = admin.get("/api/transactions/TX3").get_json()
    assert t3["transaction_type"] == "P2B"                                             # derived when empty
    c = db.connect(app.config["AMLG"].database_path)
    assert c.execute("SELECT qr_reuse_count_ref FROM qr_code WHERE qr_code_id='QRX2'").fetchone()[0] == 3
    c.close()
    # existing modules still work on imported data
    for path in ("/api/dashboard", "/api/analytics", "/api/alerts", "/api/devices", "/api/_t/qr-codes", "/api/users", "/api/products"):
        assert admin.get(path).status_code == 200, path
    assert admin.post("/api/detection/scan", json={}).status_code == 200  # Fraud & Risk runs on imported rows
    assert admin.get("/api/detection/overview").status_code == 200


def test_monetary_units_are_consistent(app, admin):
    """DZD in files and API, centimes in the database, converted once each way."""
    import_all(admin)
    c = db.connect(app.config["AMLG"].database_path)
    assert c.execute("SELECT price FROM product_service WHERE product_id='PRD1'").fetchone()[0] == 150050
    assert c.execute('SELECT transaction_amount FROM "transaction" WHERE transaction_id=\'TX1\'').fetchone()[0] == 120075
    assert c.execute("SELECT avg_transaction_amount_ref FROM \"user\" WHERE user_id='00799999000011'").fetchone()[0] == 250050
    c.close()
    assert admin.get("/api/transactions/TX1").get_json()["transaction_amount"] == 1200.75
    assert admin.get("/api/_t/products/PRD1").get_json()["max_price"] == 1500.5
    a = admin.get("/api/analytics?date_from=2026-10-01&date_to=2026-10-02").get_json()
    assert abs(a["summary"]["volume"] - (1200.75 + 1500.50 + 300)) < 0.001 and a["summary"]["count"] == 3
    assert abs(admin.get("/api/dashboard").get_json()["transactions"]["volume"] - 3001.25) < 0.001


# ---------------------------------------------------------------- validation

def test_missing_required_column(admin):
    r = up(admin, "p_users", "NIN,first_name,user_id\n1,a,b\n", dry_run=True)
    assert r.status_code == 422 and "last_name" in r.get_json()["error"]["message"]


def test_unknown_columns_are_reported_with_a_suggestion(admin):
    r = up(admin, "devices", "device_id,device_ip_adress,device_location,colour\n1,192.0.2.1,Biskra,red\n", dry_run=True)
    assert r.status_code == 422  # device_IP missing: the misspelt column is not silently used
    r = up(admin, "devices", "device_id,device_IP,device_location,device_locaton2,colour\n1,192.0.2.1,Biskra,x,red\n", dry_run=True).get_json()
    cols = {u["column"]: u for u in r["unknown_columns"]}
    assert set(cols) == {"device_locaton2", "colour"}
    assert cols["device_locaton2"]["suggestion"] == "device_location" and "NOT imported" in cols["colour"]["action"]


def test_preview_and_alias_mapping(admin):
    r = up(admin, "qr_codes", "qr_code_id,qr_status,qr_expiration\nQ1,active,2030-01-01T00:00\n", dry_run=True).get_json()
    assert r["mapping"]["qr_expiration"] == "qr_exipiration" and r["preview"][0]["qr_exipiration"] == "2030-01-01T00:00"
    assert not r["committed"] and admin.get("/api/_t/qr-codes").get_json()["total"] == 0  # validation writes nothing


def test_primary_keys_and_duplicates(admin):
    import_all(admin)
    r = up(admin, "users", "bank_acount_nuber,email\n00799999000011,\n12,\n0079999900ZZ99,not-an-email\n00799999000044,\n00799999000044,\n").get_json()
    lines = {e["line"]: e for e in r["errors"]}
    assert set(lines) == {2, 3, 4, 6} and not r["committed"]
    assert "already exists" in lines[2]["message"] and "email" in lines[4]["fields"] and "Duplicate" in lines[6]["message"]
    r = up(admin, "p_users", "NIN,first_name,last_name,user_id\n109999000000000001,X,Y,00799999000011\n").get_json()
    assert r["errors"][0]["fields"].get("user_id") or r["errors"][0]["fields"].get("NIN")  # details exist / NIN exists
    r = up(admin, "devices", "device_id,device_IP,device_location\n501,192.0.2.9,Oran\n").get_json()
    assert r["errors"][0]["line"] == 2 and not r["committed"]


def test_foreign_keys_are_validated_before_commit(admin):
    import_all(admin)
    r = up(admin, "p_users", "NIN,first_name,last_name,user_id\n109999000000000009,A,B,00000000000000\n109999000000000008,A,B,00799999000033\n").get_json()
    assert [e["line"] for e in r["errors"]] == [2, 3] and "other type" in r["errors"][1]["message"]
    r = up(admin, "org_users", "NIF,commercial_name,legal_form,user_id\n000016099999902,X,NOPE,00799999000033\n").get_json()
    assert not r["committed"]
    bad = ("transaction_ID,transaction_date,transaction_time,transaction_amount,device_id,pr_code_id,sender_id,receiver_id,product_id\n"
           "TB1,2026-10-03,10:00:00,100,999,,00799999000011,00799999000022,\n"
           "TB2,2026-10-03,10:00:00,100,,QNONE,00799999000011,00799999000022,\n"
           "TB3,2026-10-03,10:00:00,100,,,00000000000099,00799999000022,\n"
           "TB4,2026-10-03,10:00:00,100,,,00799999000011,00799999000022,PNONE\n"
           "TB5,2026-10-03,25:00:00,100,,,00799999000011,00799999000022,\n"
           "TB6,2026-13-03,10:00:00,100,,,00799999000011,00799999000022,\n"
           "TB7,2026-10-03,10:00:00,12.345,,,00799999000011,00799999000022,\n"
           "TB8,2026-10-03,10:00:00,100,,,00799999000011,00799999000022,\n")
    r = up(admin, "transactions", bad).get_json()
    assert [e["line"] for e in r["errors"]] == [2, 3, 4, 5, 6, 7, 8] and not r["committed"]
    assert admin.get("/api/transactions/TB8").status_code == 404  # all-or-nothing: the valid row was not kept
    fields = [set(e["fields"]) for e in r["errors"]]
    assert "device_id" in fields[0] and ("pr_code_id" in fields[1] or "qr_code_id" in fields[1]) and "product_id" in fields[3]


def test_extra_aml_columns_are_accepted_not_dropped(admin):
    import_all(admin)
    t = ("transaction_ID,transaction_date,transaction_time,transaction_amount,sender_id,receiver_id,ip,transaction_location\n"
         "TE1,2026-10-04,10:00:00,50,00799999000011,00799999000022,192.0.2.80,Biskra\n")
    r = up(admin, "transactions", t).get_json()
    assert r["committed"] and r["unknown_columns"] == []
    tx = admin.get("/api/transactions/TE1").get_json()
    assert tx["ip"] == "192.0.2.80" and tx["transaction_location"] == "Biskra"


def test_older_templates_still_import(admin):
    """Files made with the previous templates (database names, combined users) keep working."""
    r = up(admin, "users", "user_id,bank_account_number,first_name,last_name,id_number\nOLD1,00888888000011,Old,File,108888000000000001\n").get_json()
    assert r["committed"] and admin.get("/api/users/OLD1").get_json()["person"]["first_name"] == "Old"
    r = up(admin, "products", "product_id,name,price,category,is_recurring\nOLDP,Old product,10.00,Legacy,true\n").get_json()
    assert r["committed"]
    p = admin.get("/api/_t/products/OLDP").get_json()
    assert p["max_price"] == 10.0 and p["category"] == "Legacy" and p["is_recurring"] is True


def test_user_without_details_yet_is_listed_safely(admin):
    up(admin, "users", "bank_acount_nuber\n00777777000011\n")
    lst = admin.get("/api/users").get_json()["items"]
    u = [x for x in lst if x["user_id"] == "00777777000011"][0]
    assert u["display_name"] == "00777777000011" and u["details_complete"] is False


def test_committed_import_still_needs_a_fresh_two_factor_code(tmp_path, monkeypatch):
    install_clock(monkeypatch)
    cfg, app = secure_app(tmp_path)
    s = Staff(app.test_client(), "admin1").enrol()
    csv = "device_id,device_IP,device_location\n7,192.0.2.7,Biskra\n"
    assert up(s, "devices", csv, dry_run=True).status_code == 200      # validation: no code needed
    r = up(s, "devices", csv)
    assert r.status_code in (401, 403) and r.get_json()["error"]["code"] == "step_up_required"
    s.step_up()
    assert up(s, "devices", csv).get_json()["committed"]


# ---------------------------------------------------------------- products

def test_products_create_edit_filter_and_hidden_fields_kept(app, admin):
    r = admin.post("/api/_t/products", json={"product_id": "P1", "name": "Internet", "type": "Telecom", "max_price": "2999.99"})
    assert r.status_code == 201 and r.get_json()["max_price"] == 2999.99
    admin.post("/api/_t/products", json={"product_id": "P2", "name": "Eau", "type": "Utility"})
    assert [p["product_id"] for p in admin.get("/api/products?type=Telecom").get_json()["items"]] == ["P1"]
    assert [p["product_id"] for p in admin.get("/api/products?q=eau").get_json()["items"]] == ["P2"]
    c = db.connect(app.config["AMLG"].database_path)
    c.execute("UPDATE product_service SET category='Legacy', payment_purpose='Monthly', is_recurring=1 WHERE product_id='P1'")
    c.close()
    assert admin.put("/api/_t/products/P1", json={"name": "Internet+", "type": "Telecom", "max_price": "3500"}).status_code == 200
    p = admin.get("/api/_t/products/P1").get_json()
    assert p["name"] == "Internet+" and p["max_price"] == 3500 and p["category"] == "Legacy" and p["payment_purpose"] == "Monthly" and p["is_recurring"]


@pytest.mark.parametrize("bad", ["-1", "12.345", "abc", "1e309", "99999999999999999"])
def test_max_price_validation(admin, bad):
    r = admin.post("/api/_t/products", json={"name": "X", "max_price": bad})
    assert r.status_code == 422 and "max_price" in r.get_json()["error"]["fields"]


def test_product_deletion_is_protected_by_transactions(admin):
    import_all(admin)
    assert admin.delete("/api/_t/products/PRD1").status_code == 409
    assert admin.delete("/api/_t/products/PRD2").status_code == 200


# ---------------------------------------------------------------- the loading error

def test_products_page_loads_without_a_timezone_database(app, admin, monkeypatch):
    """Root cause: on Windows without the tzdata package, ZoneInfo('Africa/Algiers') raised and
    /api/products answered 500 as soon as one product existed."""
    from app import timeutil

    class NoTZ:
        def __init__(self, key):
            raise zoneinfo.ZoneInfoNotFoundError(key)
    monkeypatch.setattr(timeutil, "ZoneInfo", NoTZ)
    timeutil.zone.cache_clear()
    try:
        assert admin.get("/api/products").status_code == 200                       # empty
        assert admin.post("/api/_t/products", json={"name": "A"}).status_code == 201
        c = db.connect(app.config["AMLG"].database_path)
        c.execute("INSERT INTO product_service(product_id, name) VALUES ('RAW', 'Only a name')")  # all optional fields NULL
        c.close()
        r = admin.get("/api/products")
        assert r.status_code == 200 and r.get_json()["total"] == 2
        assert admin.get("/api/_t/products/RAW").status_code == 200
        from datetime import timedelta
        assert timeutil.zone("Africa/Algiers").utcoffset(None) == timedelta(hours=1)
    finally:
        timeutil.zone.cache_clear()


def test_unexpected_errors_carry_a_reference(app, admin, monkeypatch):
    from app.services import catalog

    def boom(*a, **k):
        raise RuntimeError("internal detail that must not leak")
    monkeypatch.setattr(catalog, "list_products", boom)
    r = admin.get("/api/products")
    j = r.get_json()["error"]
    assert r.status_code == 500 and j["reference"] and j["reference"] in j["message"] and "internal detail" not in j["message"]


def test_products_page_with_viewer_permission(admin, viewer):
    admin.post("/api/_t/products", json={"name": "A"})
    assert viewer.get("/api/products").status_code == 200
    assert viewer.post("/api/_t/products", json={"name": "B"}).status_code == 403


def test_empty_database_pages(tmp_path):
    cfg, app = make_app(tmp_path)
    from app.security import hash_password
    from conftest import PASSWORD
    c = db.connect(cfg.database_path)
    c.execute("INSERT INTO staff_account(username, full_name, role, password_hash) VALUES ('adm','A','admin',?)", (hash_password(PASSWORD),))
    c.close()
    a = Api(app.test_client())
    a.login("adm")
    for path in ("/api/products", "/api/_t/qr-codes", "/api/devices", "/api/users", "/api/transactions", "/api/dashboard", "/api/analytics", "/api/alerts"):
        assert a.get(path).status_code == 200, path
