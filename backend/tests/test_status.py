"""Transaction status management: APPROVED / REVIEW / BLOCKED."""
import sqlite3

import pytest

from app import db
from conftest import org, person
from test_detection import history
from test_domain import tx


@pytest.fixture()
def world(admin):
    for i in range(1, 5):
        admin.post("/api/users", json=person(f"P{i}", f"00011122{i:02d}", f"ID00{i:02d}"))
    admin.post("/api/users", json=org("O1", "0009998887", "NIF0001"))
    return admin


def status_of(api, tid):
    return api.get(f"/api/transactions/{tid}").get_json()["status"]


# ---------------------------------------------------------------- creation & validation

def test_cannot_create_already_approved(world):
    r = world.post("/api/_t/transactions", json=tx("T1", "P1", "P2", transaction_status="APPROVED", status_reason="Imported decision"))
    assert r.status_code == 422 and "transaction_status" in r.get_json()["error"]["fields"]


@pytest.mark.parametrize("st", ["REVIEW", "REJECTED", "BLOCKED"])
def test_create_with_each_valid_status(world, st):
    r = world.post("/api/_t/transactions", json=tx("T1", "P1", "P2", transaction_status=st, status_reason="Imported decision"))
    assert r.status_code == 201, r.get_json()
    s = r.get_json()["status"]
    assert s["value"] == st and s["source"] == "manual" and s["reason"] == "Imported decision"
    assert s["changed_by"] == "Admin1"


@pytest.mark.parametrize("bad", ["approved", "PENDING", "", 1, "BLOCK"])
def test_invalid_status_rejected(world, bad):
    r = world.post("/api/_t/transactions", json=tx("T1", "P1", "P2", transaction_status=bad))
    if bad == "":
        assert r.status_code == 201  # empty means "not provided"
        assert r.get_json()["status"]["source"] == "auto"
    else:
        assert r.status_code == 422 and "transaction_status" in r.get_json()["error"]["fields"]


def test_database_rejects_invalid_status(app, world):
    world.post("/api/_t/transactions", json=tx("T1", "P1", "P2"))
    conn = sqlite3.connect(app.config["AMLG"].database_path)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("""UPDATE "transaction" SET transaction_status = 'DONE' WHERE transaction_id = 'T1'""")


def test_edit_cannot_change_status(world):
    world.post("/api/_t/transactions", json=tx("T1", "P1", "P2"))
    r = world.put("/api/_t/transactions/T1", json=tx("T1", "P1", "P2", transaction_status="APPROVED"))
    assert r.status_code == 422


# ---------------------------------------------------------------- automatic status

def test_new_transaction_starts_in_review_then_detection_decides(world):
    history(world)  # 8 normal transactions -> low risk
    s = status_of(world, "HP17")
    assert s["value"] == "APPROVED" and s["source"] == "auto"
    h = s["history"]
    assert [x["to_status"] for x in h] == ["REVIEW", "APPROVED"]
    assert h[0]["reason"] == "Awaiting detection." and h[1]["reason"].startswith("Detection: low risk")


def test_detection_maps_levels_to_statuses(world):
    history(world)
    world.post("/api/_t/transactions", json=tx("BIG", "P1", "P3", amount=90000, d="2026-10-20", t="10:30:00"))
    d = world.get("/api/transactions/BIG").get_json()
    # Hybrid policy: high -> REVIEW (escalated), critical -> BLOCKED.
    assert d["risk"]["level"] in ("high", "critical")
    assert d["status"]["value"] == ("BLOCKED" if d["risk"]["level"] == "critical" else "REVIEW")
    assert d["alert"]["alert_id"]
    # medium -> REVIEW: a single +25 rule
    for i in range(3):
        world.post("/api/_t/transactions", json=tx(f"R{i}", "P4", "P2", d="2026-10-21", t=f"09:0{i}:00"))
    d = world.get("/api/transactions/R2").get_json()
    assert d["risk"]["level"] == "medium" and d["status"]["value"] == "REVIEW"


def test_import_is_analysed_right_after_commit(world):
    import io
    csv = "transaction_id,transaction_date,transaction_time,transaction_amount,sender_id,receiver_id\nI1,2026-10-01,10:00:00,100,P1,P2\n"
    world.c.post("/api/_t/import/transactions", data={"file": (io.BytesIO(csv.encode()), "t.csv"), "dry_run": "false"},
                 headers={"X-CSRF-Token": world.csrf}, content_type="multipart/form-data")
    s = status_of(world, "I1")
    assert s["value"] == "APPROVED" and [h["to_status"] for h in s["history"]] == ["REVIEW", "APPROVED"]
    log = world.get("/api/_t/import/log").get_json()
    assert log[0]["committed"] and log[0]["rows_valid"] == 1 and log[0]["analysis"]["scanned"] >= 1


def test_block_threshold_is_configurable(world):
    assert world.put("/api/admin/detection-settings", json={"status_block_level": "critical"}).status_code == 200
    history(world)
    world.post("/api/_t/transactions", json=tx("BIG", "P1", "P3", amount=50000, d="2026-10-20", t="10:30:00"))
    d = world.get("/api/transactions/BIG").get_json()
    expected = "BLOCKED" if d["risk"]["level"] == "critical" else "REVIEW"
    assert d["status"]["value"] == expected
    bad = world.put("/api/admin/detection-settings", json={"status_review_level": "critical", "status_block_level": "critical"})
    assert bad.status_code == 422


# ---------------------------------------------------------------- manual changes

def test_manual_change_by_analyst_is_recorded(world, analyst):
    world.post("/api/_t/transactions", json=tx("T1", "P1", "P2"))
    r = analyst.post("/api/transactions/T1/status", json={"transaction_status": "BLOCKED", "reason": "Customer reported theft"})
    assert r.status_code == 200, r.get_json()
    s = r.get_json()["status"]
    assert s["value"] == "BLOCKED" and s["source"] == "manual" and s["changed_by"] == "Analyst1"
    last = s["history"][-1]
    assert (last["from_status"], last["to_status"], last["source"], last["username"], last["reason"]) == \
        ("APPROVED", "BLOCKED", "manual", "analyst1", "Customer reported theft")
    assert last["created_at"]
    audit = [a["action"] for a in world.get("/api/admin/audit").get_json()["items"]]
    assert "transaction.status_changed" in audit


def test_manual_change_requires_reason_and_valid_status(world):
    world.post("/api/_t/transactions", json=tx("T1", "P1", "P2"))
    assert world.post("/api/transactions/T1/status", json={"transaction_status": "BLOCKED"}).status_code == 422
    assert world.post("/api/transactions/T1/status", json={"transaction_status": "FROZEN", "reason": "x x x"}).status_code == 422
    assert world.post("/api/transactions/NOPE/status", json={"transaction_status": "BLOCKED", "reason": "test"}).status_code == 404


def test_detection_never_overrides_manual_decision(world, analyst):
    history(world)
    world.post("/api/_t/transactions", json=tx("BIG", "P1", "P3", amount=90000, d="2026-10-20", t="10:30:00"))
    # the creator (admin1) may not approve; another person does
    assert world.post("/api/transactions/BIG/status", json={"transaction_status": "APPROVED", "reason": "x x x"}).status_code == 403
    r = analyst.post("/api/transactions/BIG/status", json={"transaction_status": "APPROVED", "reason": "Verified by phone with the customer"})
    assert r.status_code == 200, r.get_json()
    world.post("/api/detection/scan", json={})
    world.post("/api/transactions/BIG/rescore")
    s = status_of(world, "BIG")
    assert s["value"] == "APPROVED" and s["source"] == "manual"
    assert s["recommended_by_detection"] in ("REVIEW", "BLOCKED") and s["differs_from_detection"]


def test_unauthorized_status_changes_rejected(app, world, viewer):
    world.post("/api/_t/transactions", json=tx("T1", "P1", "P2"))
    assert viewer.post("/api/transactions/T1/status", json={"transaction_status": "BLOCKED", "reason": "nope"}).status_code == 403
    assert viewer.post("/api/_t/transactions", json=tx("T2", "P1", "P2", transaction_status="APPROVED")).status_code == 403
    anon = app.test_client()
    assert anon.post("/api/transactions/T1/status", json={"transaction_status": "BLOCKED", "reason": "nope"}).status_code == 401
    # CSRF: an authenticated request without the token is refused
    r = world.c.post("/api/transactions/T1/status", json={"transaction_status": "BLOCKED", "reason": "csrf test"})
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "csrf_failed"
    assert status_of(world, "T1")["value"] == "APPROVED"


def test_viewer_does_not_see_investigation_details(world, viewer):
    world.post("/api/_t/transactions", json=tx("T1", "P1", "P2"))
    world.post("/api/transactions/T1/status", json={"transaction_status": "BLOCKED", "reason": "Linked to case 42"})
    s = viewer.get("/api/transactions/T1").get_json()["status"]
    assert s["value"] == "BLOCKED"
    assert s["reason"] is None and s["changed_by"] is None
    assert all(h["reason"] is None and h["username"] is None for h in s["history"])


# ---------------------------------------------------------------- processing gate & immutability

def test_blocked_transaction_cannot_be_processed(world, analyst):
    world.post("/api/_t/transactions", json=tx("T1", "P1", "P2"))
    analyst.post("/api/transactions/T1/status", json={"transaction_status": "BLOCKED", "reason": "Fraud confirmed"})
    r = analyst.post("/api/transactions/T1/authorize")
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "transaction_blocked"
    analyst.post("/api/transactions/T1/status", json={"transaction_status": "REVIEW", "reason": "Second opinion"})
    r = analyst.post("/api/transactions/T1/authorize")
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "transaction_under_review"
    analyst.post("/api/transactions/T1/status", json={"transaction_status": "REJECTED", "reason": "Declined"})
    r = analyst.post("/api/transactions/T1/authorize")
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "transaction_rejected"
    actions = [a["action"] for a in world.get("/api/admin/audit").get_json()["items"]]
    assert "transaction.processing_refused" in actions
    # approved by someone other than the creator -> handed to execution exactly once
    assert analyst.post("/api/transactions/T1/status", json={"transaction_status": "APPROVED", "reason": "Cleared"}).status_code == 200
    r = analyst.post("/api/transactions/T1/authorize")
    assert r.status_code == 200 and r.get_json()["execution_status"] == "processing"
    r = analyst.post("/api/transactions/T1/authorize")
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "already_in_execution"
    r = analyst.post("/api/transactions/T1/status", json={"transaction_status": "BLOCKED", "reason": "too late"})
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "execution_started"


def test_viewer_cannot_call_processing_gate(world, viewer):
    world.post("/api/_t/transactions", json=tx("T1", "P1", "P2"))
    assert viewer.post("/api/transactions/T1/authorize").status_code == 403


def test_history_is_immutable_and_survives_deletion(app, world):
    world.post("/api/_t/transactions", json=tx("T1", "P1", "P2"))
    world.post("/api/transactions/T1/status", json={"transaction_status": "BLOCKED", "reason": "Fraud confirmed"})
    conn = sqlite3.connect(app.config["AMLG"].database_path)
    with pytest.raises(sqlite3.IntegrityError, match="STATUS_HISTORY_IMMUTABLE"):
        conn.execute("UPDATE transaction_status_history SET reason = 'edited'")
    with pytest.raises(sqlite3.IntegrityError, match="STATUS_HISTORY_IMMUTABLE"):
        conn.execute("DELETE FROM transaction_status_history")
    world.delete("/api/transactions/T1")
    n = conn.execute("SELECT COUNT(*) FROM transaction_status_history WHERE transaction_id = 'T1'").fetchone()[0]
    assert n == 3  # created (REVIEW), detection (APPROVED), manual (BLOCKED)


def test_direct_database_change_is_still_recorded(app, world):
    world.post("/api/_t/transactions", json=tx("T1", "P1", "P2"))
    conn = sqlite3.connect(app.config["AMLG"].database_path)
    conn.execute("""UPDATE "transaction" SET transaction_status = 'BLOCKED' WHERE transaction_id = 'T1'""")
    conn.commit()
    last = status_of(world, "T1")["history"][-1]
    assert last["source"] == "direct" and last["to_status"] == "BLOCKED"


# ---------------------------------------------------------------- filters & statistics

def test_status_filter_and_dashboard_statistics(world):
    world.post("/api/_t/transactions", json=tx("A1", "P1", "P2"))
    world.post("/api/_t/transactions", json=tx("A2", "P2", "P3", t="11:00:00"))
    world.post("/api/_t/transactions", json=tx("B1", "P3", "P4", t="12:00:00", transaction_status="BLOCKED", status_reason="known mule"))
    world.post("/api/_t/transactions", json=tx("R1", "P4", "O1", t="13:00:00", transaction_status="REVIEW", status_reason="check docs"))
    r = world.get("/api/transactions?status=BLOCKED").get_json()
    assert [t["transaction_id"] for t in r["items"]] == ["B1"]
    assert world.get("/api/transactions?status=APPROVED").get_json()["total"] == 2
    assert world.get("/api/transactions?status=OPEN").status_code == 422
    st = world.get("/api/dashboard").get_json()["statuses"]
    assert {k: v["count"] for k, v in st.items()} == {"APPROVED": 2, "REVIEW": 1, "BLOCKED": 1}
    assert {k: v["percent"] for k, v in st.items()} == {"APPROVED": 50.0, "REVIEW": 25.0, "BLOCKED": 25.0}
    a = world.get("/api/analytics?status=BLOCKED").get_json()
    assert a["summary"]["count"] == 1 and a["statuses"]["APPROVED"]["count"] == 2
    assert sum(p["blocked"] for p in a["volume_trend"]) == 1
    csv = world.get("/api/transactions/export.csv").get_data(as_text=True)
    assert "transaction_status" in csv.splitlines()[0] and ",BLOCKED," in csv


# ---------------------------------------------------------------- migration

def test_migration_preserves_records_and_assigns_status(tmp_path):
    path = str(tmp_path / "old.sqlite3")
    conn = db.connect(path)
    conn.execute("CREATE TABLE schema_migration (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')))")
    for name in ("001_domain.sql", "002_platform.sql"):  # the schema before this feature
        conn.execute("BEGIN")
        for stmt in db._split_sql((db.MIGRATIONS_DIR / name).read_text(encoding="utf-8")):
            conn.execute(stmt)
        conn.execute("INSERT INTO schema_migration(name) VALUES (?)", (name,))
        conn.execute("COMMIT")
    conn.execute("""INSERT INTO "user"(user_id, kind, bank_account_number) VALUES ('P1','P','1111111111'), ('P2','P','2222222222')""")
    conn.execute("INSERT INTO p_user(user_id, first_name, last_name, id_number) VALUES ('P1','A','B','ID0001'), ('P2','C','D','ID0002')")
    rows = [("T-low", 100, "low"), ("T-med", 200, "medium"), ("T-high", 300, "high"), ("T-crit", 400, "critical"), ("T-none", 500, None)]
    for tid, amount, level in rows:
        conn.execute("""INSERT INTO "transaction"(transaction_id, transaction_type, transaction_date, transaction_time,
                        transaction_amount, sender_id, receiver_id) VALUES (?, 'P2P', '2026-10-01', '10:00:00', ?, 'P1', 'P2')""", (tid, amount))
        if level:
            conn.execute("""INSERT INTO risk_assessment(transaction_id, risk_score, risk_level, triggered_rules, indicators, detector,
                            detector_version, assessed_at) VALUES (?, 10, ?, '[]', '{}', 'rules', 'rules-1.0.0', '2026-10-01T10:00:00Z')""",
                         (tid, level))
    from app import crypto
    crypto.init_key(None, tmp_path / "secret.key", allow_generate=True)
    assert db.migrate(conn) == ["003_transaction_status.sql", "004_portal_security.sql", "005_lifecycle_banking.sql",
                                "006_secure_secrets.py", "007_device.py", "008_qr_lifecycle.py", "009_reference_profile.py",
                                "010_remove_user_kind.py", "011_payment_request.py", "012_operations.py", "013_compliance.py", "014_seller_checkout.py", "015_portal_separation.py",
                                "016_payment_idempotency.py", "017_single_usual_location.py"]
    got = {r["transaction_id"]: (r["transaction_status"], r["transaction_amount"], r["status_source"])
           for r in conn.execute('SELECT * FROM "transaction"')}
    assert got == {"T-low": ("APPROVED", 100, "auto"), "T-med": ("REVIEW", 200, "auto"), "T-high": ("BLOCKED", 300, "auto"),
                   "T-crit": ("BLOCKED", 400, "auto"), "T-none": ("REVIEW", 500, "auto")}
    hist = conn.execute("SELECT transaction_id, source FROM transaction_status_history").fetchall()
    assert len(hist) == 5 and {h["source"] for h in hist} == {"migration"}
    # 005/006: every transaction gets an integrity fingerprint, approved ones a migration signature
    assert conn.execute('SELECT COUNT(*) FROM "transaction" WHERE integrity_fingerprint IS NULL').fetchone()[0] == 0
    sig = conn.execute('SELECT approval_signature FROM "transaction" WHERE transaction_id = \'T-low\'').fetchone()[0]
    assert sig.startswith("migration:")
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    assert conn.execute("SELECT COUNT(*) FROM risk_assessment").fetchone()[0] == 4  # nothing else touched
    assert db.migrate(conn) == []  # idempotent
