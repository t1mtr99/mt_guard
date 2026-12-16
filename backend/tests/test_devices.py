"""DEVICE entity (data_types.docx), TRANSACTION.device_id -> DEVICE.device_id, device import and management.

All data is fictional (documentation IP ranges 192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32)."""
import io
import shutil
import sqlite3

import pytest

from conftest import PASSWORD, Api, make_app, org, person
from app import db
from app.security import hash_password, limiter
from test_domain import tx
from test_portal import Customer


@pytest.fixture()
def parties(admin):
    for i in (1, 2, 3):
        admin.post("/api/users", json=person(f"P{i}", f"00011122{i:02d}", f"ID00{i:02d}"))
    admin.post("/api/users", json=org("O1", "0009998887", "NIF0001"))
    return admin


def dev(api, did, ip="192.0.2.10", loc="Biskra"):
    return api.post("/api/devices", json={"device_id": did, "device_IP": ip, "device_location": loc})


def upload(api, entity, text, dry_run, name="f.csv"):
    data = text.encode("utf-8") if isinstance(text, str) else text
    return api.c.post(f"/api/_t/import/{entity}", data={"file": (io.BytesIO(data), name), "dry_run": "true" if dry_run else "false"},
                      headers={"X-CSRF-Token": api.csrf}, content_type="multipart/form-data")


def actions(api):
    return [a["action"] for a in api.get("/api/admin/audit?page_size=200").get_json()["items"]]


# ---------------------------------------------------------------- schema

def test_device_table_matches_the_reference_model(app):
    from app.config import Config  # noqa: F401
    conn = db.connect(app.config["AMLG"].database_path)
    cols = {r["name"]: (r["type"], r["notnull"], r["pk"]) for r in conn.execute("PRAGMA table_info(device)")}
    assert cols == {"device_id": ("INTEGER", 0, 1), "device_IP": ("TEXT", 1, 0), "device_location": ("TEXT", 1, 0)}
    fks = [dict(r) for r in conn.execute('PRAGMA foreign_key_list("transaction")') if r["table"] == "device"]
    assert fks and fks[0]["from"] == "device_id" and fks[0]["to"] == "device_id" and fks[0]["on_delete"] == "RESTRICT"
    # the database itself refuses a transaction pointing at a device that does not exist
    conn.execute("INSERT INTO \"user\"(user_id, bank_account_number) VALUES ('A','10001'),('B','10002')")
    conn.execute("INSERT INTO p_user(user_id, first_name, last_name, id_number) VALUES ('A','A','A','ID0001'), ('B','B','B','ID0002')")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("""INSERT INTO "transaction"(transaction_id, transaction_type, transaction_date, transaction_time,
                        transaction_amount, sender_id, receiver_id, device_id) VALUES ('X','P2P','2026-01-01','10:00:00',100,'A','B',424242)""")


def test_migration_keeps_existing_identifiers_and_registers_known_devices(tmp_path, monkeypatch):
    """A database from before DEVICE existed: text device ids, some with IP + location, some without."""
    old = tmp_path / "migs"
    old.mkdir()
    for f in db.MIGRATIONS_DIR.iterdir():
        if f.is_file() and not f.name.startswith(("007", "008", "009", "010", "011", "012", "013", "014", "015", "016")):
            shutil.copy(f, old / f.name)
    from app import crypto
    crypto.init_key(None, tmp_path / "secret.key", allow_generate=True)
    conn = db.connect(str(tmp_path / "old.db"))
    monkeypatch.setattr(db, "MIGRATIONS_DIR", old)
    db.migrate(conn)
    conn.execute("INSERT INTO \"user\"(user_id, kind, bank_account_number) VALUES ('A','P','10001'),('B','P','10002')")
    conn.execute("INSERT INTO p_user(user_id, first_name, last_name, id_number) VALUES ('A','A','A','ID0001'), ('B','B','B','ID0002')")
    rows = [("T1", "phone-x", "192.0.2.5", "Oran"), ("T2", "phone-x", "192.0.2.6", "Alger"),  # latest wins
            ("T3", "42", "198.51.100.1", "Biskra"),                                            # numeric id kept
            ("T4", "web-abc", None, "Batna"),                                                  # no IP: not registered
            ("T5", None, "192.0.2.9", "Setif")]
    for i, (tid, ref, ip, loc) in enumerate(rows):
        conn.execute("""INSERT INTO "transaction"(transaction_id, transaction_type, transaction_date, transaction_time, transaction_amount,
                        sender_id, receiver_id, device_id, ip, transaction_location) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                     (tid, "P2P", "2026-10-01", f"10:0{i}:00", 100 + i, "A", "B", ref, ip, loc))
    before = conn.execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0]
    monkeypatch.setattr(db, "MIGRATIONS_DIR", db.MIGRATIONS_DIR.__class__(db.__file__).parent / "migrations")
    assert db.migrate(conn) == ["007_device.py", "008_qr_lifecycle.py", "009_reference_profile.py", "010_remove_user_kind.py", "011_payment_request.py", "012_operations.py", "013_compliance.py", "014_seller_checkout.py", "015_portal_separation.py", "016_payment_idempotency.py"]
    assert conn.execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0] == before
    got = {r[0]: (r[1], r[2]) for r in conn.execute('SELECT transaction_id, device_id, device_ref FROM "transaction"')}
    assert got["T3"] == (42, "42")
    assert got["T1"][1] == got["T2"][1] == "phone-x" and got["T1"][0] == got["T2"][0] and got["T1"][0] is not None
    assert got["T4"] == (None, "web-abc") and got["T5"] == (None, None)
    devs = {r[0]: (r[1], r[2]) for r in conn.execute("SELECT * FROM device")}
    assert devs[42] == ("198.51.100.1", "Biskra") and devs[got["T1"][0]] == ("192.0.2.6", "Alger") and len(devs) == 2
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    # the frozen-after-execution and approval triggers survived the rebuild
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='transaction'")}
    assert {"trg_tx_frozen_after_execution", "trg_tx_invalidate_approvals"} <= names
    conn.close()


# ---------------------------------------------------------------- management (CRUD)

def test_create_read_update_delete(parties):
    r = dev(parties, 101, ip=" 2001:DB8::1 ", loc="Biskra")
    assert r.status_code == 201 and r.get_json()["device_ip"] == "2001:db8::1"  # normalised
    assert dev(parties, 101).status_code == 409                                  # duplicate id
    r = parties.put("/api/devices/101", json={"device_IP": "192.0.2.77", "device_location": "Oran"})
    assert r.status_code == 200 and r.get_json()["device_location"] == "Oran"
    assert parties.put("/api/devices/101", json={"device_id": 5, "device_IP": "192.0.2.1", "device_location": "x"}).status_code == 422
    assert parties.get("/api/devices/101").get_json()["device_ip"] == "192.0.2.77"
    assert parties.delete("/api/devices/101").status_code == 200
    assert parties.get("/api/devices/101").status_code == 404
    acts = actions(parties)
    assert {"device.create", "device.update", "device.delete"} <= set(acts)


@pytest.mark.parametrize("body,field", [
    ({"device_id": 0, "device_IP": "192.0.2.1", "device_location": "A"}, "device_id"),
    ({"device_id": -3, "device_IP": "192.0.2.1", "device_location": "A"}, "device_id"),
    ({"device_id": "1.5", "device_IP": "192.0.2.1", "device_location": "A"}, "device_id"),
    ({"device_id": True, "device_IP": "192.0.2.1", "device_location": "A"}, "device_id"),
    ({"device_id": "1; DROP TABLE device", "device_IP": "192.0.2.1", "device_location": "A"}, "device_id"),
    ({"device_id": 7, "device_IP": "999.1.1.1", "device_location": "A"}, "device_IP"),
    ({"device_id": 7, "device_IP": "not-an-ip", "device_location": "A"}, "device_IP"),
    ({"device_id": 7, "device_IP": "", "device_location": "A"}, "device_IP"),
    ({"device_id": 7, "device_IP": "192.0.2.1", "device_location": "   "}, "device_location"),
    ({"device_id": 7, "device_IP": "192.0.2.1", "device_location": "x" * 121}, "device_location"),
])
def test_invalid_devices_are_refused(parties, body, field):
    r = parties.post("/api/devices", json=body)
    assert r.status_code == 422 and field in r.get_json()["error"]["fields"]


def test_search_by_id_ip_and_location_with_usage(parties):
    dev(parties, 11, ip="192.0.2.11", loc="Biskra")
    dev(parties, 12, ip="198.51.100.12", loc="Oran")
    for i in (1, 2):
        assert parties.post("/api/_t/transactions", json=tx(f"T{i}", f"P{i}", "O1", device_id=11)).status_code == 201
    r = parties.get("/api/devices?q=11").get_json()
    assert r["items"][0]["device_id"] == 11 and r["items"][0]["tx_count"] == 2 and r["items"][0]["distinct_senders"] == 2
    assert [d["device_id"] for d in parties.get("/api/devices?ip=198.51").get_json()["items"]] == [12]
    assert [d["device_id"] for d in parties.get("/api/devices?q=Oran").get_json()["items"]] == [12]
    assert parties.get("/api/devices?q=' OR 1=1 --").get_json()["total"] == 0
    linked = parties.get("/api/transactions?device_id=11").get_json()
    assert linked["total"] == 2 and linked["items"][0]["device"]["device_location"] == "Biskra"
    assert parties.get("/api/transactions?device_id=abc").status_code == 422


def test_device_with_transactions_cannot_be_deleted(parties):
    dev(parties, 21)
    parties.post("/api/_t/transactions", json=tx("T1", "P1", "P2", device_id=21))
    r = parties.delete("/api/devices/21")
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "device_in_use"
    assert parties.get("/api/devices/21").status_code == 200
    assert "device.delete_refused" in actions(parties)


def test_permissions_are_checked_on_the_server(app, parties, analyst, viewer):
    dev(parties, 31)
    assert viewer.get("/api/devices").status_code == 200
    assert dev(viewer, 32).status_code == 403
    assert viewer.put("/api/devices/31", json={"device_IP": "192.0.2.1", "device_location": "A"}).status_code == 403
    assert analyst.delete("/api/devices/31").status_code == 403       # delete is admin-only
    assert Api(app.test_client()).get("/api/devices").status_code == 401


def test_bank_scoped_staff_cannot_manage_devices(tmp_path):
    limiter.reset()
    cfg, app = make_app(tmp_path)
    conn = db.connect(cfg.database_path)
    conn.execute("INSERT INTO bank(bank_id, name) VALUES ('BANK-A', 'Banque Test A')")
    conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash, bank_id) VALUES ('a_adm','A','admin',?,'BANK-A')",
                 (hash_password(PASSWORD),))
    conn.close()
    a = Api(app.test_client())
    assert a.login("a_adm").status_code == 200
    assert a.get("/api/devices").status_code == 403
    assert dev(a, 1).status_code == 403


# ---------------------------------------------------------------- transactions -> devices

def test_transaction_must_reference_a_registered_device(parties):
    r = parties.post("/api/_t/transactions", json=tx("T1", "P1", "P2", device_id=999))
    assert r.status_code == 422 and "device_id" in r.get_json()["error"]["fields"]
    assert parties.post("/api/_t/transactions", json=tx("T2", "P1", "P2", device_id="dev-1")).status_code == 422
    dev(parties, 999)
    assert parties.post("/api/_t/transactions", json=tx("T3", "P1", "P2", device_id=999)).status_code == 201
    assert parties.post("/api/_t/transactions", json=tx("T4", "P1", "P2")).status_code == 201  # device stays optional


# ---------------------------------------------------------------- import

def test_template_has_the_reference_columns(admin):
    r = admin.get("/api/_t/import/template/devices.csv")
    assert r.status_code == 200 and r.get_data(as_text=True).lstrip("\ufeff").splitlines()[0] == "device_id,device_IP,device_location"


def test_device_import_validate_then_commit(parties):
    csv_ok = "device_id,device_IP,device_location\n1,192.0.2.1,Biskra\n2,2001:db8::2,Oran\n3,198.51.100.3,Sétif\n"
    r = upload(parties, "devices", csv_ok, dry_run=True).get_json()
    assert r["rows_total"] == 3 and r["rows_valid"] == 3 and r["errors"] == [] and not r["committed"]
    assert parties.get("/api/devices").get_json()["total"] == 0          # validation writes nothing
    r = upload(parties, "devices", csv_ok, dry_run=False).get_json()
    assert r["committed"] and r["rows_valid"] == 3
    assert parties.get("/api/devices/3").get_json()["device_location"] == "Sétif"  # UTF-8 kept
    assert "data.import" in actions(parties)


def test_device_import_reports_every_bad_line_and_imports_nothing(parties):
    dev(parties, 5)
    bad = ("device_id,device_IP,device_location\n"
           "1,192.0.2.1,Biskra\n"      # line 2 ok
           "2,300.1.1.1,Oran\n"        # line 3 bad IP
           "3,,Alger\n"                # line 4 empty IP
           "4,192.0.2.4,\n"            # line 5 empty location
           "5,192.0.2.5,Batna\n"       # line 6 already in DEVICE
           "1,192.0.2.9,Tlemcen\n"     # line 7 duplicate inside the file
           "abc,192.0.2.7,Annaba\n")   # line 8 id not an integer
    r = upload(parties, "devices", bad, dry_run=False).get_json()
    lines = {e["line"] for e in r["errors"]}
    assert lines == {3, 4, 5, 6, 7, 8} and r["rows_valid"] == 1 and not r["committed"]
    assert parties.get("/api/devices").get_json()["total"] == 1          # all-or-nothing: only the pre-existing device
    assert parties.get("/api/devices/5").get_json()["device_location"] == "Biskra"  # never overwritten


def test_missing_columns_and_header_case(parties):
    r = upload(parties, "devices", "device_id,device_location\n1,Biskra\n", dry_run=True)
    assert r.status_code == 422
    r = upload(parties, "devices", "DEVICE_ID;Device_IP;device_location\n1;192.0.2.1;Biskra\n", dry_run=False).get_json()
    assert r["committed"]


def test_the_same_file_cannot_be_imported_twice(parties):
    csv_ok = "device_id,device_IP,device_location\n1,192.0.2.1,Biskra\n"
    assert upload(parties, "devices", csv_ok, dry_run=False).get_json()["committed"]
    r = upload(parties, "devices", csv_ok, dry_run=False)
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "already_imported"
    assert upload(parties, "devices", csv_ok, dry_run=True).get_json()["already_imported_at"]
    assert "data.import_refused" in actions(parties)
    # also for transactions, whose rows may have no id and would otherwise be duplicated
    t = "transaction_date,transaction_time,transaction_amount,sender_id,receiver_id,device_id\n2026-10-01,10:00:00,100,P1,P2,1\n"
    assert upload(parties, "transactions", t, dry_run=False).get_json()["committed"]
    assert upload(parties, "transactions", t, dry_run=False).status_code == 409
    assert parties.get("/api/transactions").get_json()["total"] == 1


def test_transactions_with_unknown_devices_are_not_imported(parties):
    dev(parties, 1)
    t = ("transaction_date,transaction_time,transaction_amount,sender_id,receiver_id,device_id\n"
         "2026-10-01,10:00:00,100,P1,P2,1\n"
         "2026-10-01,11:00:00,100,P1,P2,77\n")
    r = upload(parties, "transactions", t, dry_run=False).get_json()
    assert not r["committed"] and [e["line"] for e in r["errors"]] == [3] and "device_id" in r["errors"][0]["fields"]
    assert parties.get("/api/transactions").get_json()["total"] == 0


def test_import_order_reference_data_then_transactions(admin):
    steps = [
        ("users", "user_id,bank_account_number,first_name,last_name,id_number\nU1,1111111111,A,B,IDU1\nU2,2222222222,C,D,IDU2\n"),
        ("products", "product_id,name,price\nPR1,Bill,100.00\n"),
        ("qr_codes", "qr_code_id,qr_status,qr_expiration\nQ1,active,2030-01-01T00:00\n"),
        ("devices", "device_id,device_IP,device_location\n10,192.0.2.10,Biskra\n"),
        ("transactions", "transaction_date,transaction_time,transaction_amount,sender_id,receiver_id,product_id,qr_code_id,device_id\n"
                         "2026-10-01,10:00:00,100,U1,U2,PR1,Q1,10\n"),
    ]
    for entity, text in steps:
        r = upload(admin, entity, text, dry_run=False).get_json()
        assert r["committed"], (entity, r)
    t = admin.get("/api/transactions?device_id=10").get_json()
    assert t["total"] == 1 and t["items"][0]["device"]["device_IP"] == "192.0.2.10"


def test_import_permissions(parties, analyst, viewer):
    csv_ok = "device_id,device_IP,device_location\n1,192.0.2.1,Biskra\n"
    assert upload(viewer, "devices", csv_ok, dry_run=True).status_code == 403
    assert upload(analyst, "devices", csv_ok, dry_run=False).status_code == 403


# ---------------------------------------------------------------- identifiers without a device / portal

def test_unregistered_identifier_can_be_registered_and_linked(app, parties):
    conn = db.connect(app.config["AMLG"].database_path)
    for i in (1, 2):
        conn.execute("""INSERT INTO "transaction"(transaction_id, transaction_type, transaction_date, transaction_time, transaction_amount,
                        sender_id, receiver_id, device_ref, ip) VALUES (?,?,?,?,?,?,?,?,?)""",
                     (f"L{i}", "P2P", "2026-10-01", f"10:0{i}:00", 100, "P1", "P2", "old-phone", "192.0.2.50"))
    conn.close()
    u = parties.get("/api/devices/unregistered").get_json()
    assert u["items"][0]["ref"] == "old-phone" and u["items"][0]["tx_count"] == 2 and u["items"][0]["last_ip"] == "192.0.2.50"
    r = parties.post("/api/devices/unregistered/register", json={"device_ref": "old-phone", "device_IP": "192.0.2.50"})
    assert r.status_code == 422                                           # the location is never invented
    r = parties.post("/api/devices/unregistered/register", json={"device_ref": "old-phone", "device_id": 500,
                                                                  "device_IP": "192.0.2.50", "device_location": "Biskra"})
    assert r.status_code == 201 and r.get_json() == {"device_id": 500, "linked_transactions": 2}
    assert parties.get("/api/devices/500").get_json()["tx_count"] == 2
    assert parties.get("/api/devices/unregistered").get_json()["total"] == 0
    assert "device.register_identifier" in actions(parties)


@pytest.fixture()
def shop(admin):
    admin.post("/api/users", json=org("SHOP1", "0009998887", "NIF0001"))
    return admin


def test_portal_browser_becomes_a_device_and_is_reused(app, shop):
    cust = Customer(app.test_client())
    assert cust.register().status_code == 201
    for loc in ("Biskra", "Oran"):
        r = cust.pay(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", amount="1200", location=loc)
        assert r.status_code == 201, r.get_json()
    items = shop.get("/api/transactions?channel=portal").get_json()["items"]
    ids = {t["device_id"] for t in items}
    assert len(ids) == 1 and None not in ids
    d = shop.get(f"/api/devices/{ids.pop()}").get_json()
    assert d["device_ip"] == "127.0.0.1" and d["device_location"] == "Biskra" and d["tx_count"] == 2
