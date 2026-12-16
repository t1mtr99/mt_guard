"""USER.kind removed (P1): the type of a user comes only from P_USER / ORG_USER."""
import shutil
import sqlite3

import pytest

from app import db
from conftest import make_app, org, person
from test_official_import import FILES, import_all, up
from test_portal import shop  # noqa: F401 - fixture


def test_schema_has_no_user_kind(app):
    c = db.connect(app.config["AMLG"].database_path)
    for t in ("user", "p_user", "org_user"):
        assert "kind" not in [r[1] for r in c.execute(f'PRAGMA table_info("{t}")')], t
    for t in ("p_user", "org_user"):
        fks = [dict(r) for r in c.execute(f"PRAGMA foreign_key_list({t})")]
        assert [(f["table"], f["from"], f["to"]) for f in fks if f["table"] == "user"] == [("user", "user_id", "user_id")]
    triggers = " ".join(r[0] for r in c.execute("SELECT sql FROM sqlite_master WHERE type = 'trigger'"))
    assert "u.kind" not in triggers and "SELECT kind FROM" not in triggers and "OF kind" not in triggers
    c.close()


def test_create_person_and_organization_without_kind(admin):
    r = admin.post("/api/users", json=person("P1", "0001112223", "ID0001"))
    assert r.status_code == 201 and r.get_json()["user_type"] == "P"
    r = admin.post("/api/users", json=org("O1", "0009998887", "NIF0001"))
    assert r.status_code == 201 and r.get_json()["user_type"] == "ORG"
    assert admin.post("/api/users", json={"user_id": "N1", "bank_account_number": "0007776665"}).status_code == 422
    lst = admin.get("/api/users?user_type=ORG").get_json()
    assert [u["user_id"] for u in lst["items"]] == ["O1"]


def test_database_refuses_a_user_in_both_tables(admin, app):
    r = admin.post("/api/users", json=person("P1", "0001112223", "ID0001"))
    assert r.status_code == 201, r.get_json()
    c = db.connect(app.config["AMLG"].database_path)
    with pytest.raises(sqlite3.IntegrityError, match="USER_SUBTYPE_CONFLICT"):
        c.execute("INSERT INTO org_user(user_id, tax_id_number, commercial_name, legal_form) VALUES ('P1','NIFZZ1','X','SARL')")
    c.close()


def test_csv_import_without_kind_types_come_from_subtables(admin):
    import_all(admin)
    by_id = {u["user_id"]: u for u in admin.get("/api/users?page_size=50").get_json()["items"]}
    assert by_id["00799999000011"]["user_type"] == "P" and by_id["00799999000033"]["user_type"] == "ORG"
    # a P_USER row for an organization is refused (one specialisation only), nothing written
    r = up(admin, "p_users", "NIN,first_name,last_name,user_id\n109999000000000077,A,B,00799999000033\n").get_json()
    assert not r["committed"] and "other type" in r["errors"][0]["message"]


def test_old_file_with_kind_column_is_reported_not_required(admin):
    r = up(admin, "users", "bank_acount_nuber,kind\n00766666000011,P\n").get_json()
    assert r["committed"] and [u["column"] for u in r["unknown_columns"]] == ["kind"]
    u = admin.get("/api/users/00766666000011").get_json()
    assert u["user_type"] is None and u["details_complete"] is False  # becomes a person with its P_USER row
    assert up(admin, "p_users", "NIN,first_name,last_name,user_id\n109966000000000001,A,B,00766666000011\n").get_json()["committed"]
    assert admin.get("/api/users/00766666000011").get_json()["user_type"] == "P"


def test_transactions_between_persons_and_organizations(admin):
    import_all(admin)
    t = {r["transaction_id"]: r["transaction_type"] for r in admin.get("/api/transactions?page_size=50").get_json()["items"]}
    assert t["TX1"] == "P2P" and t["TX2"] == "P2B" and t["TX3"] == "P2B"
    bad = ("transaction_ID,transaction_date,transaction_time,transaction_amount,sender_id,receiver_id\n"
           "TOP1,2026-10-03,10:00:00,100,00799999000033,00799999000011\n")  # ORG -> P has no type
    assert not up(admin, "transactions", bad).get_json()["committed"]
    up(admin, "users", "bank_acount_nuber\n00755555000011\n")  # no details yet: type unknown
    r = admin.post("/api/_t/transactions", json={"transaction_date": "2026-10-03", "transaction_time": "10:00:00",
                                              "transaction_amount": "10", "sender_id": "00755555000011",
                                              "receiver_id": "00799999000011"})
    assert r.status_code == 422 and "P_USER or ORG_USER" in r.get_json()["error"]["fields"]["sender_id"]


def test_dashboard_counts_persons_and_organizations(admin):
    import_all(admin)
    d = admin.get("/api/dashboard").get_json()
    assert d["users"] == {"total": 3, "persons": 2, "organizations": 1}


def _old_database(tmp_path, monkeypatch):
    """A database at migration 009 (with USER.kind), holding users, one without details."""
    old = tmp_path / "migs"
    old.mkdir()
    for f in db.MIGRATIONS_DIR.iterdir():
        if f.is_file() and not f.name.startswith(("010", "011", "012", "013", "014", "015")):
            shutil.copy(f, old / f.name)
    monkeypatch.setattr(db, "MIGRATIONS_DIR", old)
    cfg, app = make_app(tmp_path)
    c = db.connect(cfg.database_path)
    c.execute("INSERT INTO \"user\"(user_id, kind, bank_account_number) VALUES ('A','P','10001'),('B','ORG','10002'),('C','ORG','10003')")
    c.execute("INSERT INTO p_user(user_id, first_name, last_name, id_number) VALUES ('A','Ali','B','ID0001')")
    c.execute("INSERT OR IGNORE INTO legal_form(code, label) VALUES ('SARL', 'SARL')")
    c.execute("INSERT INTO org_user(user_id, tax_id_number, commercial_name, legal_form) VALUES ('B','NIF0002','Shop','SARL')")
    c.execute("""INSERT INTO "transaction"(transaction_id, transaction_type, transaction_date, transaction_time, transaction_amount,
                 sender_id, receiver_id) VALUES ('T1','P2B','2026-10-01','10:00:00',100,'A','B')""")
    c.close()
    monkeypatch.setattr(db, "MIGRATIONS_DIR", db.Path(db.__file__).parent / "migrations")
    return cfg


def test_migration_keeps_every_user_and_backs_up_first(tmp_path, monkeypatch):
    cfg = _old_database(tmp_path, monkeypatch)
    conn, applied = db.open_database(cfg)
    assert applied == ["010_remove_user_kind.py", "011_payment_request.py", "012_operations.py", "013_compliance.py", "014_seller_checkout.py", "015_portal_separation.py"]
    backups = list((db.Path(cfg.database_path).parent / "backups").glob("pre-migration-010*.sqlite3"))
    assert len(backups) == 1  # made and verified before the change
    from app.services import ops
    assert ops.restore_test(str(backups[0]))["ok"]
    old = sqlite3.connect(str(backups[0]))
    assert old.execute("SELECT COUNT(*) FROM user WHERE kind IS NOT NULL").fetchone()[0] == 3  # the backup still has the column
    old.close()
    assert conn.execute('SELECT COUNT(*) FROM "user"').fetchone()[0] == 3
    assert conn.execute("SELECT transaction_type FROM \"transaction\" WHERE transaction_id='T1'").fetchone()[0] == "P2B"
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == [] and conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    import json
    d = json.loads(conn.execute("SELECT details FROM audit_log WHERE action='migration.user_kind_removed'").fetchone()[0])
    assert d["without_details_former_kind"] == [{"user_id": "C", "kind": "ORG"}]  # not lost: kept in the audit log
    from app.security import verify_audit_chain
    assert verify_audit_chain(conn)["ok"]
    conn.close()


def test_migration_is_not_run_when_the_backup_cannot_be_verified(tmp_path, monkeypatch):
    cfg = _old_database(tmp_path, monkeypatch)
    from app.services import ops
    monkeypatch.setattr(ops, "restore_test", lambda p: {"ok": False, "checksum": "MISMATCH"})
    with pytest.raises(RuntimeError, match="failed verification"):
        db.open_database(cfg)
    c = sqlite3.connect(cfg.database_path)
    assert "kind" in [r[1] for r in c.execute("PRAGMA table_info(user)")]  # untouched
    c.close()


def test_portal_registration_without_kind(app, shop):  # noqa: F811 - pytest fixture
    from test_portal import Customer
    c = Customer(app.test_client())
    assert c.register().status_code == 201
    assert c.get("/api/portal/profile").get_json()["user_type"] == "P"
    _ = FILES
