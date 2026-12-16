"""Transaction integrity, separation of duties, dual approval, lifecycle (Approved != Executed),
no deletion, reversal under dual control, four-eyes admin actions and the audit chain.
Runs with production defaults: mandatory 2FA and dual control."""
import sqlite3

import pytest

from conftest import person
from secure_helpers import Staff, install_clock, raw, secure_app
from app.config import Config
from app.security import limiter
from test_detection import history
from test_domain import tx


@pytest.fixture()
def env(tmp_path, monkeypatch):
    install_clock(monkeypatch)
    limiter.reset()
    cfg, app = secure_app(tmp_path)
    s = {n: Staff(app.test_client(), n).enrol() for n in ("admin1", "admin2", "analyst1", "analyst2")}
    for i in range(1, 6):
        s["admin1"].post("/api/users", json=person(f"P{i}", f"00011122{i:02d}", f"ID00{i:02d}"))
    yield cfg, app, s
    limiter.reset()


def approve(staff, tid, reason="Verified with the customer"):
    staff.step_up()
    return staff.post(f"/api/transactions/{tid}/status", json={"transaction_status": "APPROVED", "reason": reason})


def test_creator_cannot_create_approved_or_approve_own(env):
    cfg, app, s = env
    a = s["analyst1"]
    assert a.post("/api/_t/transactions", json=tx("T1", "P1", "P2", transaction_status="APPROVED")).status_code == 422
    a.post("/api/_t/transactions", json=tx("T1", "P1", "P2", transaction_status="REVIEW", status_reason="hold"))
    r = approve(a, "T1")
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "separation_of_duties"
    r = approve(s["analyst2"], "T1")
    assert r.status_code == 200 and r.get_json()["status"]["value"] == "APPROVED"


def test_approval_needs_step_up(env):
    cfg, app, s = env
    s["admin1"].post("/api/_t/transactions", json=tx("T1", "P1", "P2", transaction_status="REVIEW", status_reason="hold"))
    r = s["analyst1"].post("/api/transactions/T1/status", json={"transaction_status": "APPROVED", "reason": "ok ok"})
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "step_up_required"


def test_high_risk_needs_two_distinct_approvers(env):
    cfg, app, s = env
    adm = s["admin1"]
    history(adm)
    adm.post("/api/_t/transactions", json=tx("BIG", "P1", "P3", amount=90000, d="2026-10-20", t="10:30:00"))
    d = adm.get("/api/transactions/BIG").get_json()
    assert d["risk"]["level"] in ("high", "critical") and d["status"]["dual_approval_required"]
    r = approve(s["analyst1"], "BIG")
    assert r.status_code == 200 and r.get_json()["decision"]["effective"] is False
    assert r.get_json()["status"]["value"] != "APPROVED"
    # the same person cannot provide the second approval
    r = approve(s["analyst1"], "BIG")
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "already_approved_by_you"
    r = approve(s["analyst2"], "BIG")
    assert r.get_json()["decision"]["effective"] is True and r.get_json()["status"]["value"] == "APPROVED"
    approvals = r.get_json()["status"]["approvals"]
    assert {a["username"] for a in approvals} == {"analyst1", "analyst2"}


def test_large_amount_is_never_auto_approved(env):
    cfg, app, s = env
    s["admin1"].post("/api/_t/transactions", json=tx("BIG", "P1", "P2", amount=1_500_000))
    st = s["admin1"].get("/api/transactions/BIG").get_json()["status"]
    assert st["value"] in ("REVIEW", "BLOCKED") and st["dual_approval_required"]


def test_edit_after_approval_forces_new_review_C1(env):
    cfg, app, s = env
    s["admin1"].post("/api/_t/transactions", json=tx("T1", "P1", "P2", transaction_status="REVIEW", status_reason="hold"))
    approve(s["analyst1"], "T1")
    r = s["admin1"].put("/api/_t/transactions/T1", json=tx("T1", "P1", "P2", amount=9000))
    assert r.status_code == 200 and r.get_json()["edit"]["requires_new_review"]
    d = r.get_json()
    assert d["status"]["value"] == "REVIEW" and "Edited after approval" in d["status"]["reason"]
    assert all(a["invalidated_at"] or a["consumed_at"] for a in d["status"]["approvals"])
    s["analyst2"].step_up()
    r = s["analyst2"].post("/api/transactions/T1/authorize")
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "transaction_under_review"


def test_database_tampering_is_detected_by_the_gate(env):
    cfg, app, s = env
    s["admin1"].post("/api/_t/transactions", json=tx("T1", "P1", "P2", transaction_status="REVIEW", status_reason="hold"))
    approve(s["analyst1"], "T1")
    c = raw(cfg)
    # somebody with the database file but not the key: raises the amount and re-marks it approved
    c.execute('UPDATE "transaction" SET transaction_amount = 99999900 WHERE transaction_id = \'T1\'')
    c.execute('UPDATE "transaction" SET transaction_status = \'APPROVED\', approved_fingerprint = integrity_fingerprint, '
              "approval_signature = 'manual:1:forged' WHERE transaction_id = 'T1'")
    s["analyst2"].step_up()
    r = s["analyst2"].post("/api/transactions/T1/authorize")
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "integrity_check_failed"
    # and a status set directly in the database (no signature) is refused too
    c.execute('UPDATE "transaction" SET approval_signature = NULL WHERE transaction_id = \'T1\'')
    assert s["analyst2"].post("/api/transactions/T1/authorize").status_code == 409


def test_transactions_are_never_deleted_H3(env):
    cfg, app, s = env
    s["admin1"].post("/api/_t/transactions", json=tx("T1", "P1", "P2"))
    s["admin1"].step_up()
    r = s["admin1"].delete("/api/transactions/T1")
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "delete_forbidden"
    with pytest.raises(sqlite3.DatabaseError, match="TX_DELETE_FORBIDDEN"):
        raw(cfg).execute('DELETE FROM "transaction" WHERE transaction_id = \'T1\'')
    assert s["admin1"].get("/api/transactions/T1").status_code == 200


def test_lifecycle_approved_is_not_executed_and_reversal_needs_two_admins(env):
    cfg, app, s = env
    s["admin1"].post("/api/_t/transactions", json=tx("T1", "P1", "P2", transaction_status="REVIEW", status_reason="hold"))
    approve(s["analyst1"], "T1")
    d = s["admin1"].get("/api/transactions/T1").get_json()
    assert d["execution"]["lifecycle"] == "approved" and d["execution"]["status"] is None
    s["analyst2"].step_up()
    assert s["analyst2"].post("/api/transactions/T1/authorize").get_json()["execution_status"] == "processing"
    assert s["analyst2"].post("/api/transactions/T1/authorize").status_code == 409  # never twice
    r = s["analyst2"].post("/api/transactions/T1/simulate-execution", json={"outcome": "executed"})
    assert r.get_json()["execution_status"] == "executed"
    # frozen: no edit after execution (API and database)
    assert s["admin1"].put("/api/_t/transactions/T1", json=tx("T1", "P1", "P2", amount=5)).status_code == 409
    with pytest.raises(sqlite3.DatabaseError, match="TX_FROZEN_AFTER_EXECUTION"):
        raw(cfg).execute('UPDATE "transaction" SET transaction_amount = 5 WHERE transaction_id = \'T1\'')
    # reversal: requested by one admin, approved by another
    s["admin1"].step_up()
    r = s["admin1"].post("/api/transactions/T1/reverse", json={"reason": "Customer dispute upheld"})
    assert r.status_code == 202
    aid = r.get_json()["action_id"]
    assert s["admin1"].get("/api/transactions/T1").get_json()["execution"]["status"] == "reversal_requested"
    s["admin1"].step_up()
    assert s["admin1"].post(f"/api/admin/pending-actions/{aid}/approve").get_json()["error"]["code"] == "separation_of_duties"
    s["admin2"].step_up()
    assert s["admin2"].post(f"/api/admin/pending-actions/{aid}/approve").get_json()["status"] == "executed"
    d = s["admin1"].get("/api/transactions/T1").get_json()
    assert d["execution"]["status"] == "reversed" and d["transaction_amount"] == 1000  # original record kept


def test_threshold_change_and_2fa_reset_need_a_second_admin(env):
    cfg, app, s = env
    a1, a2 = s["admin1"], s["admin2"]
    a1.step_up()
    r = a1.put("/api/admin/detection-settings", json={"large_amount_dzd": 2000000, "_reason": "Calibration"})
    assert r.status_code == 202 and r.get_json()["status"] == "pending"
    assert a1.get("/api/admin/detection-settings").get_json()["values"]["large_amount_dzd"] == 1000000  # unchanged yet
    a2.step_up()
    r = a2.post(f"/api/admin/pending-actions/{r.get_json()['action_id']}/approve")
    assert r.get_json()["status"] == "executed"
    assert a1.get("/api/admin/detection-settings").get_json()["values"]["large_amount_dzd"] == 2000000
    versions = a1.get("/api/admin/detection-settings/versions").get_json()
    assert versions[0]["created_by"] == "admin1" and versions[0]["approved_by"] == "admin2"
    # new assessments record the configuration version they used
    a1.post("/api/_t/transactions", json=tx("T9", "P1", "P2"))
    assert "+cfg1" in a1.get("/api/transactions/T9").get_json()["risk"]["detector_version"]
    # 2FA reset of a colleague
    aid = a1.get("/api/auth/me").get_json()["account_id"]
    a2.step_up()
    r = a2.post(f"/api/admin/staff/{aid}/reset-2fa", json={"reason": "Lost phone, identity checked"})
    assert r.status_code == 202
    a1.step_up()
    r = a1.post(f"/api/admin/pending-actions/{r.get_json()['action_id']}/reject", json={"note": "not me"})
    assert r.get_json()["status"] == "rejected"


def test_audit_chain_detects_tampering(env):
    cfg, app, s = env
    a1 = s["admin1"]
    r = a1.get("/api/admin/audit/verify").get_json()
    assert r["ok"] and r["checked"] > 5
    c = raw(cfg)
    # the table refuses ordinary edits...
    with pytest.raises(sqlite3.DatabaseError):
        c.execute("UPDATE audit_log SET username = 'someone' WHERE audit_id = 3")
    # ...and if the triggers are dropped by somebody with file access, the chain still exposes it
    for t in [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='audit_log'")]:
        c.execute(f'DROP TRIGGER "{t}"')
    c.execute("UPDATE audit_log SET username = 'someone' WHERE audit_id = 3")
    r = a1.get("/api/admin/audit/verify").get_json()
    assert r["ok"] is False and r["broken_at"] == 3


def test_real_banking_mode_refuses_unsafe_configuration(tmp_path):
    with pytest.raises(RuntimeError, match="real banking mode"):
        Config.from_env(database_path=str(tmp_path / "x.db"), mode="real")
    with pytest.raises(RuntimeError, match="7 days"):
        Config.from_env(database_path=str(tmp_path / "x.db"), trusted_device_days=30)


def test_viewer_and_bank_isolation_basics(env):
    cfg, app, s = env
    v = Staff(app.test_client(), "viewer1").enrol()
    assert v.post("/api/transactions/X/status", json={"transaction_status": "APPROVED", "reason": "x x x"}).status_code == 403
    assert v.get("/api/admin/pending-actions").status_code == 403
