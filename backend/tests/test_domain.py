import sqlite3

import pytest

from conftest import org, person


def test_create_person_and_org_specialization(admin):
    r = admin.post("/api/users", json=person("P1", "0001112223", "ID0001"))
    assert r.status_code == 201, r.get_json()
    u = r.get_json()
    assert u["user_type"] == "P" and "person" in u and "organization" not in u
    assert u["usual_locations"] == ["Biskra"]
    r = admin.post("/api/users", json=org("O1", "0009998887", "NIF0001"))
    assert r.status_code == 201, r.get_json()
    o = r.get_json()
    assert o["organization"]["legal_form"] == {"code": "SARL", "label": "Société à responsabilité limitée"}


def test_user_must_be_exactly_one_type(admin):
    both = person("PX", "1111111111", "IDX")
    both["organization"] = {"tax_id_number": "NIFX", "commercial_name": "X", "legal_form": "SARL"}
    assert admin.post("/api/users", json=both).status_code == 422
    neither = {"user_id": "PN", "bank_account_number": "2222222222"}
    assert admin.post("/api/users", json=neither).status_code == 422


def test_usual_location_is_a_list_of_one_place(admin):
    r = admin.post("/api/users", json=person("PL", "4444444444", "IDL01", usual_locations="Biskra"))
    assert r.status_code == 422 and "usual_locations" in r.get_json()["error"]["fields"]
    r = admin.post("/api/users", json=person("PL", "4444444444", "IDL01", usual_locations=["Oran", "Setif"]))
    assert r.status_code == 422 and r.get_json()["error"]["fields"]["usual_locations"] == "Only one usual location."
    r = admin.post("/api/users", json=person("PL", "4444444444", "IDL01", usual_locations=["Oran", " oran ", ""]))
    assert r.get_json()["usual_locations"] == ["Oran"]


def test_legal_form_must_exist(admin):
    bad = org("OB", "5555555555", "NIFB")
    bad["organization"]["legal_form"] = "LLC"
    r = admin.post("/api/users", json=bad)
    assert r.status_code == 422 and "organization.legal_form" in r.get_json()["error"]["fields"]


def test_person_cannot_become_organization(admin):
    admin.post("/api/users", json=person("P1", "0001112223", "ID0001"))
    upd = org("P1", "0001112223", "NIF9")
    r = admin.put("/api/users/P1", json=upd)
    assert r.status_code == 422


def test_unique_bank_account(admin):
    admin.post("/api/users", json=person("P1", "0001112223", "ID0001"))
    r = admin.post("/api/users", json=person("P2", "0001112223", "ID0002"))
    assert r.status_code == 409


def test_viewer_sees_masked_sensitive_data(admin, viewer):
    admin.post("/api/users", json=person("P1", "0001112223", "ID0001"))
    u = viewer.get("/api/users/P1").get_json()
    assert u["bank_account_number"].endswith("2223") and u["bank_account_number"].startswith("•")
    assert u["person"]["id_number"].startswith("•")
    assert admin.get("/api/users/P1").get_json()["bank_account_number"] == "0001112223"


@pytest.fixture()
def parties(admin):
    admin.post("/api/users", json=person("P1", "0001112223", "ID0001"))
    admin.post("/api/users", json=person("P2", "0001112224", "ID0002"))
    admin.post("/api/users", json=org("O1", "0009998887", "NIF0001"))
    admin.post("/api/users", json=org("O2", "0009998888", "NIF0002"))
    return admin


def tx(tid, s, r, amount=1000, d="2026-11-01", t="10:00:00", **kw):
    return {"transaction_id": tid, "sender_id": s, "receiver_id": r, "transaction_amount": amount,
            "transaction_date": d, "transaction_time": t, **kw}


@pytest.mark.parametrize("s,r,expected", [("P1", "P2", "P2P"), ("P1", "O1", "P2B"), ("O1", "O2", "B2B")])
def test_transaction_type_derived(parties, s, r, expected):
    res = parties.post("/api/_t/transactions", json=tx("T-" + expected, s, r))
    assert res.status_code == 201, res.get_json()
    assert res.get_json()["transaction_type"] == expected


def test_transaction_type_mismatch_rejected(parties):
    r = parties.post("/api/_t/transactions", json=tx("T1", "P1", "O1", transaction_type="P2P"))
    assert r.status_code == 422 and "transaction_type" in r.get_json()["error"]["fields"]


def test_org_to_person_undefined(parties):
    r = parties.post("/api/_t/transactions", json=tx("T1", "O1", "P1"))
    assert r.status_code == 422


def test_db_trigger_enforces_type_without_api(app, parties):
    conn = sqlite3.connect(app.config["AMLG"].database_path)
    conn.execute("PRAGMA foreign_keys=ON")
    with pytest.raises(sqlite3.IntegrityError, match="TX_TYPE_INCONSISTENT"):
        conn.execute("""INSERT INTO "transaction"(transaction_id, transaction_type, transaction_date, transaction_time,
                        transaction_amount, sender_id, receiver_id) VALUES ('X','B2B','2026-01-01','10:00:00',100,'P1','P2')""")


def test_transaction_validation(parties):
    r = parties.post("/api/_t/transactions", json=tx("T1", "P1", "P1"))
    assert r.status_code == 422
    r = parties.post("/api/_t/transactions", json=tx("T2", "P1", "P2", amount=-5))
    assert r.status_code == 422
    r = parties.post("/api/_t/transactions", json=tx("T3", "P1", "P2", amount="10.555"))
    assert r.status_code == 422
    r = parties.post("/api/_t/transactions", json=tx("T4", "P1", "P2", ip="999.1.1.1"))
    assert r.status_code == 422
    r = parties.post("/api/_t/transactions", json=tx("T5", "P1", "ZZ"))
    assert r.status_code == 422
    r = parties.post("/api/_t/transactions", json=tx("T6", "P1", "P2", d="2026-13-01"))
    assert r.status_code == 422


def test_transaction_relations_and_detail(parties):
    parties.post("/api/_t/products", json={"product_id": "PR1", "name": "Electricity bill", "price": "2500.50", "is_recurring": True})
    parties.post("/api/_t/qr-codes", json={"qr_code_id": "Q1", "qr_status": "active", "qr_expiration": "2027-01-01T00:00"})
    parties.post("/api/devices", json={"device_id": 5, "device_IP": "10.0.0.1", "device_location": "Biskra"})
    r = parties.post("/api/_t/transactions", json=tx("T1", "P1", "O1", amount="2500.50", product_id="PR1", qr_code_id="Q1", device_id=5, ip="10.0.0.1"))
    assert r.status_code == 201
    d = parties.get("/api/_t/transactions/T1").get_json()
    assert d["transaction_amount"] == 2500.5
    assert d["product"]["name"] == "Electricity bill" and d["product"]["price"] == 2500.5
    assert d["qr_code"]["qr_reuse_count"] == 1
    assert d["sender"]["profile"]["person"]["first_name"] == "Amina"
    assert d["risk"]["detector"] == "rules"


def test_delete_restricted_when_referenced(parties):
    parties.post("/api/_t/transactions", json=tx("T1", "P1", "P2"))
    assert parties.delete("/api/users/P1").status_code == 409
    # Transactions are never deleted (evidence trail), so the user stays referenced.
    r = parties.delete("/api/transactions/T1")
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "delete_forbidden"
    assert parties.delete("/api/users/P1").status_code == 409
    assert parties.delete("/api/users/P3").status_code in (200, 404)


def test_filters_and_pagination(parties):
    for i in range(30):
        parties.post("/api/_t/transactions", json=tx(f"T{i:02d}", "P1", "P2" if i % 2 else "O1", amount=100 + i, d=f"2026-11-{1 + i % 28:02d}"))
    r = parties.get("/api/transactions?type=P2B&page_size=5").get_json()
    assert r["total"] == 15 and len(r["items"]) == 5
    r = parties.get("/api/transactions?amount_min=120&amount_max=125").get_json()
    assert r["total"] == 6
    r = parties.get("/api/transactions?date_from=2026-11-05&date_to=2026-11-06").get_json()
    assert all("2026-11-05" <= i["transaction_date"] <= "2026-11-06" for i in r["items"])
    r = parties.get("/api/transactions?sort=-amount&page_size=1").get_json()
    assert r["items"][0]["transaction_amount"] == 129
    r = parties.get("/api/transactions?sort=amount;DROP TABLE x").get_json()
    assert r["total"] == 30
    r = parties.get("/api/users?user_type=ORG").get_json()
    assert r["total"] == 2


def test_sql_injection_in_search_is_inert(parties):
    r = parties.get("/api/users?q=' OR 1=1 --")
    assert r.status_code == 200 and r.get_json()["total"] == 0


def test_csv_export_neutralises_formulas(parties):
    parties.post("/api/devices", json={"device_id": 9, "device_IP": "10.0.0.9", "device_location": "=HYPERLINK(\"x\")"})
    parties.post("/api/_t/transactions", json=tx("T1", "P1", "P2", device_id=9))
    body = parties.get("/api/transactions/export.csv").get_data(as_text=True)
    assert "'=HYPERLINK" in body


def test_qr_and_product_crud(parties):
    assert parties.post("/api/_t/qr-codes", json={"qr_code_id": "Q9", "qr_status": "active"}).status_code == 201
    assert parties.put("/api/_t/qr-codes/Q9", json={"qr_status": "revoked", "qr_expiration": "2026-01-01T10:00"}).status_code == 200
    assert parties.get("/api/_t/qr-codes/Q9").get_json()["qr_status"] == "revoked"
    assert parties.delete("/api/_t/qr-codes/Q9").status_code == 200
    assert parties.post("/api/_t/products", json={"name": ""}).status_code == 422
