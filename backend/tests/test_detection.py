import io

import pytest

from conftest import add_device, org, person
from test_domain import tx


@pytest.fixture()
def world(admin):
    for i in range(1, 7):
        admin.post("/api/users", json=person(f"P{i}", f"00011122{i:02d}", f"ID00{i:02d}"))
    admin.post("/api/users", json=org("O1", "0009998887", "NIF0001"))
    add_device(admin, 1)   # "dev-1" before the DEVICE table
    add_device(admin, 77, ip="10.9.9.9", location="Oran")  # shared device
    return admin


def history(api, sender="P1", n=8, amount=1000, receiver="P2", hour=10, device=1):
    if device is not None:
        add_device(api, device)
    for i in range(n):
        api.post("/api/_t/transactions", json=tx(f"H{sender}{i}", sender, receiver, amount=amount + i,
                                              d=f"2026-10-{i + 1:02d}", t=f"{hour:02d}:00:00", device_id=device, ip="10.0.0.1"))


def rules_of(api, tid):
    return {r["rule"] for r in api.get(f"/api/transactions/{tid}").get_json()["risk"]["triggered_rules"]}


def test_normal_transaction_is_low(world):
    history(world)
    world.post("/api/_t/transactions", json=tx("N1", "P1", "P2", amount=1004, d="2026-10-20", t="10:30:00", device_id=1))
    d = world.get("/api/transactions/N1").get_json()
    assert d["risk"]["level"] == "low" and d["alert"] is None


def test_amount_deviation_and_new_recipient(world):
    history(world)
    world.post("/api/_t/transactions", json=tx("BIG", "P1", "P3", amount=50000, d="2026-10-20", t="10:30:00", device_id=1))
    fired = rules_of(world, "BIG")
    assert {"amount_deviation", "above_historical_max", "new_recipient_high_amount"} <= fired
    d = world.get("/api/transactions/BIG").get_json()
    assert d["risk"]["level"] in ("high", "critical") and d["alert"] is not None
    reason = next(r for r in d["risk"]["triggered_rules"] if r["rule"] == "amount_deviation")["reason"]
    assert "DZD" in reason


def test_rapid_succession(world):
    for i in range(3):
        world.post("/api/_t/transactions", json=tx(f"R{i}", "P1", "P2", d="2026-10-20", t=f"10:0{i}:00"))
    assert "rapid_succession" in rules_of(world, "R2")
    assert "rapid_succession" not in rules_of(world, "R0")


def test_shared_device_and_ip(world):
    for i in range(1, 4):
        world.post("/api/_t/transactions", json=tx(f"D{i}", f"P{i}", "O1", d="2026-10-20", t=f"1{i}:00:00", device_id=77))
    assert "shared_device" in rules_of(world, "D3")
    assert "shared_device" not in rules_of(world, "D2")


def test_qr_reuse_and_expiry(world):
    world.post("/api/_t/qr-codes", json={"qr_code_id": "Q1", "qr_status": "active", "qr_expiration": "2026-10-20T12:00"})
    world.post("/api/_t/transactions", json=tx("Q-A", "P1", "O1", d="2026-10-20", t="10:00:00", qr_code_id="Q1"))
    world.post("/api/_t/transactions", json=tx("Q-B", "P2", "O1", d="2026-10-20", t="11:00:00", qr_code_id="Q1"))
    world.post("/api/_t/transactions", json=tx("Q-C", "P3", "O1", d="2026-10-20", t="13:00:00", qr_code_id="Q1"))
    assert rules_of(world, "Q-A") == set()
    assert "qr_reuse" in rules_of(world, "Q-B")
    assert {"qr_reuse", "qr_expired"} <= rules_of(world, "Q-C")
    q = world.get("/api/_t/qr-codes/Q1").get_json()
    assert q["qr_reuse_count"] == 3 and q["uses_after_expiry"] == 1 and q["suspicious"]


def test_unusual_time(world):
    history(world, n=12)
    world.post("/api/_t/transactions", json=tx("NIGHT", "P1", "P2", amount=1005, d="2026-10-25", t="03:10:00", device_id=1))
    assert "unusual_time" in rules_of(world, "NIGHT")


def test_point_in_time_scan_is_deterministic(world):
    history(world)
    world.post("/api/_t/transactions", json=tx("BIG", "P1", "P3", amount=50000, d="2026-10-20", t="10:30:00"))
    before = world.get("/api/transactions/BIG").get_json()["risk"]["score"]
    # A later transaction must not change an earlier one's score on re-scan.
    world.post("/api/_t/transactions", json=tx("LATER", "P1", "P3", amount=50000, d="2026-10-21", t="10:30:00"))
    res = world.post("/api/detection/scan", json={}).get_json()
    assert res["scanned"] == 10 and res["detector"] == "rules"
    assert world.get("/api/transactions/BIG").get_json()["risk"]["score"] == before


def test_thresholds_are_configurable(world):
    r = world.put("/api/admin/detection-settings", json={"burst_5min_count": 2})
    assert r.status_code == 200
    world.post("/api/_t/transactions", json=tx("A", "P1", "P2", d="2026-10-20", t="10:00:00"))
    world.post("/api/_t/transactions", json=tx("B", "P1", "P2", d="2026-10-20", t="10:01:00"))
    assert "rapid_succession" in rules_of(world, "B")
    assert world.put("/api/admin/detection-settings", json={"level_high": 10}).status_code == 422
    assert world.put("/api/admin/detection-settings", json={"weights": {"nope": 5}}).status_code == 422


def test_alert_workflow(world, analyst):
    history(world)
    world.post("/api/_t/transactions", json=tx("BIG", "P1", "P3", amount=90000, d="2026-10-20", t="10:30:00"))
    alerts = analyst.get("/api/alerts?status=open").get_json()
    assert alerts["total"] == 1
    a = alerts["items"][0]
    assert a["status"] == "new" and a["detection_reason"] and a["detector_version"].startswith("rules-")
    aid = a["alert_id"]
    assert analyst.patch(f"/api/alerts/{aid}", json={"status": "confirmed_fraud"}).status_code == 422  # not allowed from new
    assert analyst.patch(f"/api/alerts/{aid}", json={"status": "investigating"}).status_code == 200
    assert analyst.patch(f"/api/alerts/{aid}", json={"status": "confirmed_fraud"}).status_code == 422  # note required
    r = analyst.patch(f"/api/alerts/{aid}", json={"status": "confirmed_fraud", "note": "Customer confirmed theft."})
    assert r.status_code == 200
    d = r.get_json()
    assert d["resolution_notes"] == "Customer confirmed theft."
    assert [e["event_type"] for e in d["events"]] == ["created", "status_changed", "status_changed"]
    # The alert workflow does not modify the transaction record.
    t = world.get("/api/transactions/BIG").get_json()
    assert t["transaction_amount"] == 90000


def test_dashboard_and_analytics_from_real_data(world):
    assert world.get("/api/dashboard").get_json()["transactions"]["total"] == 0
    history(world)
    d = world.get("/api/dashboard").get_json()
    assert d["users"] == {"total": 7, "persons": 6, "organizations": 1}
    assert d["transactions"]["total"] == 8
    assert d["by_type"][0]["type"] == "P2P"
    a = world.get("/api/analytics?date_from=2026-10-01&date_to=2026-10-04").get_json()
    assert a["summary"]["count"] == 4
    assert sum(b["count"] for b in a["amount_buckets"]) == 4
    assert world.get("/api/analytics?date_from=2026-10-05&date_to=2026-10-01").status_code == 422
    assert world.get("/api/analytics/export.csv").status_code == 200


def test_user_indicators_are_computed(world):
    history(world, n=4, amount=1000)
    u = world.get("/api/users/P1").get_json()
    ind = u["indicators"]
    assert ind["sent_count"] == 4 and ind["avg_transaction_amount"] == 1001.5
    assert ind["transaction_rate_per_day"] == 1.0 and ind["distinct_recipients"] == 1
    assert u["devices"][0]["device_id"] == 1 and u["devices"][0]["device_location"] == "Alger"


def test_devices_endpoints(world):
    for i in range(1, 4):
        world.post("/api/_t/transactions", json=tx(f"D{i}", f"P{i}", "O1", t=f"1{i}:00:00", device_id=77, ip="10.9.9.9"))
    r = world.get("/api/devices?shared=true").get_json()
    assert r["items"][0]["key"] == 77 and r["items"][0]["distinct_senders"] == 3
    assert r["items"][0]["device_ip"] == "10.9.9.9" and r["items"][0]["device_location"] == "Oran"
    d = world.get("/api/devices/detail?id=77").get_json()
    assert len(d["users"]) == 3 and d["related"][0]["key"] == "10.9.9.9"
    assert world.get("/api/ips/detail?ip=1.1.1.1").status_code == 404


def test_csv_import_all_or_nothing(world):
    csv_ok = "user_id,bank_account_number,usual_locations,first_name,last_name,id_number\nIMP1,7777777771,Oran|Alger,Ali,B,IDIMP1\n"
    r = world.c.post("/api/_t/import/users", data={"file": (io.BytesIO(csv_ok.encode()), "u.csv"), "dry_run": "true"},
                     headers={"X-CSRF-Token": world.csrf}, content_type="multipart/form-data")
    assert r.get_json()["rows_valid"] == 1 and not r.get_json()["committed"]
    assert world.get("/api/users/IMP1").status_code == 404
    r = world.c.post("/api/_t/import/users", data={"file": (io.BytesIO(csv_ok.encode()), "u.csv"), "dry_run": "false"},
                     headers={"X-CSRF-Token": world.csrf}, content_type="multipart/form-data")
    assert r.get_json()["committed"]
    assert world.get("/api/users/IMP1").get_json()["usual_locations"] == ["Oran"]  # one usual location: the first of the list
    bad = ("transaction_id,transaction_date,transaction_time,transaction_amount,sender_id,receiver_id\n"
           "I1,2026-10-01,10:00:00,100.50,P1,P2\nI2,2026-10-01,10:00:00,100,O1,P1\n")
    r = world.c.post("/api/_t/import/transactions", data={"file": (io.BytesIO(bad.encode()), "t.csv"), "dry_run": "false"},
                     headers={"X-CSRF-Token": world.csrf}, content_type="multipart/form-data")
    body = r.get_json()
    assert not body["committed"] and body["errors"][0]["line"] == 3
    assert world.get("/api/transactions/I1").status_code == 404
