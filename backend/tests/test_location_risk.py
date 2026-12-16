"""Seller's registered location, buyer's reported position, and the risk signals derived from them."""
import pytest

from portal_helpers import (BISKRA, DENIED, ORAN, approve, buyer, challenge, code, details, market, pay, product, production_app, raw,
                            scan, seller, staff)

SHOP = {"address": "12 rue des Dattes", "wilaya": "Biskra", "latitude": 34.85, "longitude": 5.73}


@pytest.fixture()
def env(tmp_path, monkeypatch):
    cfg, app = production_app(tmp_path, monkeypatch)
    s, b = market(cfg, app, place=SHOP)
    return cfg, app, s, b


def accept(app, location_id, decision="accept", note=None, who="analyst1"):
    return staff(app, who).post(f"/api/bank-console/locations/{location_id}/decision", json={"decision": decision, "note": note})


def signal(cfg):
    return raw(cfg).execute("SELECT * FROM transaction_risk_signal ORDER BY rowid DESC LIMIT 1").fetchone()


def test_location_is_verified_by_the_bank_then_used_as_reference(env):
    cfg, app, s, b = env
    v = s.get("/location").get_json()
    assert v["verified"] is None and v["pending"]["wilaya"] == "Biskra"
    assert accept(app, v["pending"]["location_id"]).status_code == 200
    v = s.get("/location").get_json()
    assert v["verified"]["latitude"] == 34.85 and v["reference"] == {"wilaya": "Biskra", "source": "verified"}
    p = product(s)
    assert pay(b, details(scan(b, cfg, p["product_id"]))).get_json()["status"] == "APPROVED"
    sig = signal(cfg)
    assert sig["location_status"] == "ok" and sig["distance_km"] == 0.0 and sig["seller_location_id"] == v["verified"]["location_id"]
    # the buyer's own position is stored (rounded), not the seller's
    assert (sig["latitude"], sig["longitude"]) == (34.851, 5.728)


def test_kyb_approval_accepts_the_location_declared_at_registration(tmp_path, monkeypatch):
    cfg, app = production_app(tmp_path, monkeypatch)
    s = seller(app, place=SHOP)
    from app.services import geo
    with app.test_request_context("/"):
        from app.db import get_db
        geo.accept_pending_for(get_db(), s.uid, "staff:1")
        assert geo.reference(get_db(), s.uid)["source"] == "verified"


def test_change_of_location_needs_the_bank_and_is_audited(env):
    cfg, app, s, b = env
    accept(app, s.get("/location").get_json()["pending"]["location_id"])
    new = {"address": "Centre commercial", "wilaya": "Oran"}
    assert code(s.post("/location", new)) == "step_up_required"
    s.step_up()
    assert s.post("/location", new).status_code == 422  # a change needs a reason
    r = s.post("/location", new | {"reason": "We moved"})
    assert r.status_code == 201
    assert s.get("/location").get_json()["verified"]["wilaya"] == "Biskra"  # still the trusted one
    lid = r.get_json()["location_id"]
    assert accept(app, lid, who="viewer1").status_code == 403
    assert accept(app, lid, "refuse").status_code == 422  # a refusal needs a reason
    assert accept(app, lid).status_code == 200
    assert s.get("/location").get_json()["verified"]["wilaya"] == "Oran"
    assert accept(app, lid, who="admin1").status_code == 409
    acts = [r[0] for r in raw(cfg).execute("SELECT action FROM audit_log WHERE entity = 'seller_location' ORDER BY audit_id")]
    assert acts == ["seller.location_accepted", "portal.seller.location_requested", "seller.location_accepted"]
    with pytest.raises(Exception, match="LOCATION_VERSION_FIXED"):
        raw(cfg).execute("UPDATE seller_location SET latitude = 0, longitude = 0")
    with pytest.raises(Exception, match="LOCATION_HISTORY_KEPT"):
        raw(cfg).execute("DELETE FROM seller_location")


def test_no_side_door_to_the_registered_location(env):
    cfg, app, s, b = env
    p = product(s)
    r = s.put("/profile", {"phone_number": "+213555000001", "usual_locations": [], "location": "Alger"})
    assert r.status_code == 422 and "location" in r.get_json()["error"]["fields"]
    # nor from a buyer's checkout: extra fields change nothing
    sess = scan(b, cfg, p["product_id"])
    d = details(sess, seller_location={"latitude": 0, "longitude": 0}, merchant_location="Alger", merchant_id="somebody", product_id="X", distance_km=0)
    assert pay(b, d).status_code == 201
    assert raw(cfg).execute("SELECT location FROM org_user WHERE user_id = ?", (s.uid,)).fetchone()[0] == "Biskra"
    assert raw(cfg).execute("SELECT COUNT(*) FROM seller_location").fetchone()[0] == 1


def test_refused_location_is_recorded_never_invented(env):
    cfg, app, s, b = env
    p = product(s)
    for n, st in enumerate(("denied", "unavailable", "timeout"), start=10):
        b = buyer(app, n)
        approve(cfg, b.uid, "KYC")
        r = pay(b, details(scan(b, cfg, p["product_id"]), geo={"status": st}), device=f"phone-{n}-000000")
        assert r.status_code == 201 and r.get_json()["status"] == "APPROVED"
        sig = signal(cfg)
        assert sig["location_status"] == st and sig["latitude"] is None and sig["distance_km"] is None and "location_unavailable" in sig["flags"]
        t = raw(cfg).execute('SELECT * FROM "transaction" ORDER BY rowid DESC LIMIT 1').fetchone()
        assert t["transaction_location"] is None
    ra = raw(cfg).execute("SELECT risk_score, triggered_rules FROM risk_assessment ORDER BY rowid LIMIT 1").fetchone()
    assert ra["risk_score"] == 10 and "location_unavailable" in ra["triggered_rules"]
    # a client that sends no report at all cannot avoid the signal by naming a wilaya
    d = details(scan(b, cfg, p["product_id"]), location="Biskra")
    d.pop("geo")
    pay(b, d)
    assert signal(cfg)["location_status"] == "declared" and "location_unavailable" in signal(cfg)["flags"]


def test_distance_travel_and_fabricated_positions_raise_the_risk(env):
    cfg, app, s, b = env
    accept(app, s.get("/location").get_json()["pending"]["location_id"])
    p = product(s, stock=100)
    # Biskra then Oran a moment later: impossible travel, stronger confirmation, held
    assert pay(b, details(scan(b, cfg, p["product_id"]), geo=BISKRA)).get_json()["status"] == "APPROVED"
    sess = scan(b, cfg, p["product_id"])
    ch = challenge(b, details(sess, geo=ORAN)).get_json()
    assert ch["step_up"]["required"] and "unusual_activity" in ch["step_up"]["reasons"]
    assert "km" not in str(ch["step_up"]) and "impossible" not in str(ch)  # the customer is not taught the rules
    r = pay(b, details(sess, geo=ORAN))
    assert r.status_code == 201 and r.get_json()["status"] in ("REVIEW", "BLOCKED")
    sig = signal(cfg)
    assert 550 < sig["distance_km"] < 620 and sig["speed_kmh"] > 900
    rules = raw(cfg).execute("SELECT triggered_rules FROM risk_assessment ORDER BY rowid DESC LIMIT 1").fetchone()[0]
    assert "seller_distance" in rules and "impossible_travel" in rules
    # an honest far buyer, alone, is not blocked (online orders exist)
    far = buyer(app, 2, usual=("Oran",))
    approve(cfg, far.uid, "KYC")
    assert pay(far, details(scan(far, cfg, p["product_id"]), geo=ORAN), device="oran-phone-0001").get_json()["status"] == "APPROVED"
    for fake in ({"status": "ok", "latitude": 0.0, "longitude": 0.0, "accuracy": 10}, {"status": "ok", "latitude": 35, "longitude": 5, "accuracy": 30},
                 {"status": "ok", "latitude": 34.85123, "longitude": 5.72812, "accuracy": 0}):
        assert challenge(far, details(scan(far, cfg, p["product_id"]), geo=fake), device="oran-phone-0001").get_json()["step_up"]["required"]


def test_poor_accuracy_gives_the_benefit_of_the_doubt(env):
    cfg, app, s, b = env
    accept(app, s.get("/location").get_json()["pending"]["location_id"])
    p = product(s)
    assert pay(b, details(scan(b, cfg, p["product_id"]), geo=ORAN | {"accuracy": 700000})).status_code == 201
    assert signal(cfg)["distance_km"] == 0.0 and "low_accuracy" in signal(cfg)["flags"]


@pytest.mark.parametrize("geo", ["Biskra", 5, [1, 2], {"status": "ok"}, {"status": "ok", "latitude": 91, "longitude": 0, "accuracy": 1},
                                 {"status": "ok", "latitude": "34.8", "longitude": 5.7, "accuracy": 1}, {"status": "trusted"},
                                 {"status": "ok", "latitude": True, "longitude": 5.7, "accuracy": 1},
                                 {"status": "ok", "latitude": 34.8, "longitude": 5.7, "accuracy": -4}])
def test_malformed_reports_are_refused(env, geo):
    cfg, app, s, b = env
    p = product(s)
    r = challenge(b, details(scan(b, cfg, p["product_id"]), geo=geo))
    assert r.status_code == 422 and "geo" in r.get_json()["error"]["fields"]


def test_signals_are_immutable_and_old_transactions_keep_their_score(env):
    cfg, app, s, b = env
    p = product(s)
    pay(b, details(scan(b, cfg, p["product_id"]), geo=DENIED))
    for q in ("UPDATE transaction_risk_signal SET flags = '[]'", "DELETE FROM transaction_risk_signal"):
        with pytest.raises(Exception, match="RISK_SIGNAL_IMMUTABLE"):
            raw(cfg).execute(q)
    # re-scoring uses the stored signal: same result
    tid, before = raw(cfg).execute("SELECT transaction_id, risk_score FROM risk_assessment").fetchone()
    assert staff(app, "analyst1").post(f"/api/transactions/{tid}/rescore").get_json()["score"] == before
