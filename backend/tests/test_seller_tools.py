"""Seller workspace, QR lifecycle, trusted checkout data, concurrency, rollback and injection checks."""
import io
import sqlite3
import threading

import pytest

from portal_helpers import (approve, buyer, code, details, market, pay, product, production_app, qr_of, raw, scan, seller, staff)


@pytest.fixture()
def env(tmp_path, monkeypatch):
    cfg, app = production_app(tmp_path, monkeypatch)
    s, b = market(cfg, app)
    return cfg, app, s, b


def csv(s, text, dry=False):
    return s.c.post("/api/seller/import", data={"file": (io.BytesIO(text.encode()), "p.csv"), "dry_run": "true" if dry else "false"},
                    headers={"X-CSRF-Token": s.csrf}, content_type="multipart/form-data")


def notices(p):
    return [n["kind"] for n in p.get("/notifications").get_json()["items"]]


# ------------------------------------------------------------------ ownership

def test_sellers_cannot_reach_each_other(env):
    cfg, app, s, b = env
    other = seller(app, 2)
    approve(cfg, other.uid, "KYB")
    p = product(s)
    pid = p["product_id"]
    assert pay(b, details(scan(b, cfg, pid))).status_code == 201
    rid = s.get("/receipts").get_json()["items"][0]["receipt_id"]
    ref = s.get("/sales").get_json()["items"][0]["reference"]
    for m, path in (("GET", f"/products/{pid}"), ("PUT", f"/products/{pid}"), ("DELETE", f"/products/{pid}"), ("GET", f"/products/{pid}/qr"),
                    ("GET", f"/products/{pid}/qr.png"), ("GET", f"/products/{pid}/label.pdf"), ("POST", f"/products/{pid}/qr/replace"),
                    ("GET", f"/receipts/{rid}"), ("GET", f"/transactions/{ref}")):
        r = other.call(m, path, json={"price": "1", "reason": "mine now"} if m != "GET" else None)
        assert r.status_code == 404, (m, path, r.status_code)
    assert other.get("/sales").get_json()["items"] == [] and other.get("/dashboard").get_json()["products"]["total"] == 0
    # ownership cannot be assigned through the request
    r = other.post("/products", {"name": "X", "type": "product", "price": "5", "seller_id": s.uid})
    assert r.status_code == 422
    r = csv(other, "name,type,price,seller_id\nStolen,product,5," + s.uid + "\n").get_json()
    assert raw(cfg).execute("SELECT COUNT(*) FROM product_service WHERE seller_id = ?", (s.uid,)).fetchone()[0] == 1


def test_csv_import_is_all_or_nothing(env):
    cfg, app, s, b = env
    bad = "name,type,price,stock_quantity,expires_at\nA,product,10,5,\nB,product,-3,5,\nC,product,9,x,\nA,product,4,1,\nD,product,4,1,2019-99-99\n"
    r = csv(s, bad).get_json()
    assert not r["committed"] and len(r["errors"]) >= 4 and {e["line"] for e in r["errors"]} >= {3, 4, 5, 6}
    assert s.get("/products").get_json()["total"] == 0
    good = "name,type,price,stock_quantity,expires_at\nA,product,10,5,2030-01-01T00:00\n=cmd()|x,product,7.50,2,\n"
    assert csv(s, good).get_json()["committed"]
    items = s.get("/products").get_json()["items"]
    assert len(items) == 2 and all(qr_of(cfg, p["product_id"]) for p in items)  # each got its QR code
    assert not csv(s, good).get_json()["committed"] if csv(s, good).status_code == 200 else True
    # exported again, a formula stays text in a spreadsheet
    pid = next(p["product_id"] for p in items if p["name"].startswith("="))
    pay(b, details(scan(b, cfg, pid)))
    out = s.get("/sales.csv").get_data(as_text=True)
    assert "'=cmd()|x" in out and ",=cmd()" not in out and "Benali" not in out


def test_delete_keeps_history_and_frees_the_name(env):
    cfg, app, s, b = env
    p = product(s)
    pid, printed = p["product_id"], qr_of(cfg, p["product_id"])
    assert pay(b, details(scan(b, cfg, pid))).status_code == 201
    open_session = scan(b, cfg, pid)
    assert s.delete(f"/products/{pid}").status_code == 200
    assert s.get("/products").get_json()["total"] == 0 and s.get(f"/products/{pid}").status_code == 404
    assert s.get("/receipts").get_json()["items"] and b.get("/receipts").get_json()["items"]
    r = b.post("/checkout/sessions", {"qr": printed})
    assert r.status_code == 410 and code(r) == "qr_revoked"
    assert pay(b, details(open_session)).status_code in (404, 422)
    from app.services import qr_lifecycle as qrl
    c = raw(cfg)
    qrl.reconcile(c, cfg.timezone)
    assert qr_of(cfg, pid) is None  # never given a new code
    product(s)  # the same name can be used again


# ------------------------------------------------------------------ QR codes

def test_qr_lifecycle_stock_expiry_replacement_and_notices(env):
    cfg, app, s, b = env
    p = product(s, stock=7)
    pid, first = p["product_id"], qr_of(cfg, p["product_id"])
    assert pid not in first and s.uid not in first  # nothing internal in the printed text
    assert pay(b, details(scan(b, cfg, pid), 3)).status_code == 201
    assert "low_stock" in notices(s) and "payment_received" in notices(s)
    assert pay(b, details(scan(b, cfg, pid), 4)).get_json()["status"] == "APPROVED"
    assert "out_of_stock" in notices(s)
    r = b.post("/checkout/sessions", {"qr": first})
    assert r.status_code == 410 and code(r) == "qr_exhausted"
    assert s.get(f"/products/{pid}/qr").get_json()["active"] is None and s.get(f"/products/{pid}/qr.png").status_code == 409
    # new stock: a new code, the old one stays dead
    assert s.put(f"/products/{pid}", {"stock_quantity": 5}).status_code == 200
    second = qr_of(cfg, pid)
    assert second and second != first and b.post("/checkout/sessions", {"qr": first}).status_code == 410
    # replaced by the seller (copied label)
    assert s.post(f"/products/{pid}/qr/replace", {"reason": ""}).status_code == 422
    v = s.post(f"/products/{pid}/qr/replace", {"reason": "Label copied"}).get_json()
    assert v["active"]["qr_code_id"] != v["replaced"] and sum(c["qr_status"] == "active" for c in v["codes"]) == 1
    assert code(b.post("/checkout/sessions", {"qr": second})) == "qr_replaced"
    # expiry
    raw(cfg).execute("UPDATE product_service SET expires_at = '2024-01-01T00:00'")
    raw(cfg).execute("UPDATE qr_code SET qr_expiration = '2024-01-01T00:00' WHERE qr_status = 'active' AND product_id IS NOT NULL")
    third = qr_of(cfg, pid)
    assert code(b.post("/checkout/sessions", {"qr": third})) == "qr_expired"
    assert notices(s).count("product_expired") == 1
    events = [r[0] for r in raw(cfg).execute("SELECT event FROM qr_event e JOIN qr_code q ON q.qr_code_id = e.qr_code_id WHERE q.product_id = ? ORDER BY event_id", (pid,))]
    assert events == ["generated", "exhausted", "generated", "replaced", "generated", "expired"]


def test_forged_and_foreign_qr_codes(env):
    cfg, app, s, b = env
    p = product(s)
    good = qr_of(cfg, p["product_id"])
    for bad in (good[:-2] + "xx", "AMLG-P:AAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAA", "<script>alert(1)</script>", "' OR 1=1 --", ""):
        assert b.post("/checkout/sessions", {"qr": bad}).status_code in (400, 404, 422), bad
    # a buyer's own checkout cannot be paid by somebody else
    sess = scan(b, cfg, p["product_id"])
    b2 = buyer(app, 2)
    approve(cfg, b2.uid, "KYC")
    assert pay(b2, details(sess), device="second-phone-001").status_code == 404
    # the public image of a product on sale is visible to customers, not of a hidden one
    assert b.get(f"/catalog/{p['product_id']}/qr/live").get_json()["image"].startswith("data:image/png")
    s.put(f"/products/{p['product_id']}", {"is_available": False})
    assert b.get(f"/catalog/{p['product_id']}/qr/live").status_code == 404


# ------------------------------------------------------------------ trusted checkout data

def test_everything_but_the_quantity_comes_from_the_server(env):
    cfg, app, s, b = env
    p = product(s, price="1200.00")
    sess = scan(b, cfg, p["product_id"])
    assert sess["product"]["name"] == "Deglet Nour 1kg" and sess["merchant"]["name"] == "Boutique 1" and sess["unit_price"] == 1200.0
    assert pay(b, details(sess, 2, amount="1.00")).status_code == 422  # a price sent by the browser is refused
    r = pay(b, details(sess, 2, product_name="Fake", merchant_id="X", unit_price="0.01", total="2", discount="99"))
    assert r.status_code == 201 and r.get_json()["amount"] == 2400.0
    rc = b.get("/receipts").get_json()["items"][0]
    assert (rc["unit_price"], rc["quantity"], rc["total"], rc["payee"]["name"], rc["simulated"]) == (1200.0, 2, 2400.0, "Boutique 1", True)
    for q in (0, -1, 1.5, "two", True, 10001, None, 999):
        assert pay(b, details(scan(b, cfg, p["product_id"]), q)).status_code in (400, 422), q


def test_price_change_or_withdrawal_during_checkout(env):
    cfg, app, s, b = env
    p = product(s)
    sess = scan(b, cfg, p["product_id"])
    s.put(f"/products/{p['product_id']}", {"price": "1500"})
    r = pay(b, details(sess))
    assert r.status_code == 409 and code(r) == "price_changed"
    sess = scan(b, cfg, p["product_id"])
    assert sess["unit_price"] == 1500.0
    s.put(f"/products/{p['product_id']}", {"is_available": False})
    assert pay(b, details(sess)).status_code in (404, 422)
    log = raw(cfg).execute("SELECT details FROM audit_log WHERE action = 'portal.seller.product_updated' ORDER BY audit_id LIMIT 1").fetchone()[0]
    assert '"price": {"from": 1200.0, "to": 1500.0}' in log


def test_last_unit_is_sold_once(env):
    cfg, app, s, b = env
    p = product(s, stock=1)
    people = [b] + [buyer(app, n) for n in range(2, 7)]
    for x in people[1:]:
        approve(cfg, x.uid, "KYC")
    jobs = []
    for i, x in enumerate(people):
        d = details(scan(x, cfg, p["product_id"]))
        ch = x.post("/payments/challenge", d, headers={"X-Device-Id": f"device-{i}-00000"}).get_json()
        jobs.append((x, d, {"challenge_id": ch["challenge_id"], "method": ch["methods"][0]}, f"device-{i}-00000"))
    out, gate = [], threading.Barrier(len(jobs))

    def run(x, d, auth, dev):
        gate.wait()
        out.append(pay(x, d, device=dev, auth=auth).status_code)
    ts = [threading.Thread(target=run, args=j) for j in jobs]
    [t.start() for t in ts]
    [t.join() for t in ts]
    c = raw(cfg)
    assert out.count(201) == 1 and len(out) == 6, out
    assert c.execute("SELECT stock_quantity FROM product_service").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM receipt").fetchone()[0] == 1 and c.execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0] == 1


def test_a_failure_while_paying_rolls_everything_back(env, monkeypatch):
    cfg, app, s, b = env
    p = product(s, stock=9)
    d = details(scan(b, cfg, p["product_id"]), 2)
    from app.services import receipts

    def boom(*a, **k):
        raise RuntimeError("disk full")
    real = receipts.create_for
    monkeypatch.setattr(receipts, "create_for", boom)
    app.config["PROPAGATE_EXCEPTIONS"] = False
    r = pay(b, d)
    assert r.status_code == 500 and "disk full" not in r.get_data(as_text=True)
    c = raw(cfg)
    for t in ('"transaction"', "receipt", "transaction_risk_signal", "alert", "portal_payment"):
        assert c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] == 0, t
    assert c.execute("SELECT stock_quantity FROM product_service").fetchone()[0] == 9
    assert c.execute("SELECT status FROM payment_request").fetchone()[0] == "pending"
    monkeypatch.setattr(receipts, "create_for", real)
    assert pay(b, d).status_code == 201  # the same checkout can then be paid once


def test_fraud_engine_runs_before_approval_and_a_blocked_payment_changes_nothing(env, monkeypatch):
    cfg, app, s, b = env
    p = product(s, stock=9)
    from app.detection import engine
    seen = []
    real = engine.persist

    def spy(conn, a, det):
        t = conn.execute('SELECT transaction_status, execution_status FROM "transaction" WHERE transaction_id = ?', (a.transaction_id,)).fetchone()
        seen.append(tuple(t))
        a.score, a.level = 99, "critical"
        return real(conn, a, det)
    monkeypatch.setattr(engine, "persist", spy)
    r = pay(b, details(scan(b, cfg, p["product_id"])))
    assert r.status_code == 201 and r.get_json()["status"] == "BLOCKED" and r.get_json()["receipt_id"] is None
    assert seen == [("REVIEW", None)]  # not approved, not executed when the engine looked at it
    c = raw(cfg)
    assert c.execute("SELECT stock_quantity FROM product_service").fetchone()[0] == 9 and c.execute("SELECT COUNT(*) FROM receipt").fetchone()[0] == 0


def test_retries_do_not_pay_twice(env):
    cfg, app, s, b = env
    d = details(scan(b, cfg, product(s)["product_id"]))
    a, again = pay(b, d, key="same-key-0000001"), None
    again = b.post("/payments", {**d, "auth": {}}, headers={"Idempotency-Key": "same-key-0000001"})
    assert a.get_json()["reference"] == again.get_json()["reference"]
    assert raw(cfg).execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0] == 1


# ------------------------------------------------------------------ injection, CSRF, audit

def test_injection_xss_and_csrf(env):
    cfg, app, s, b = env
    evil = "<img src=x onerror=alert(1)>'); DROP TABLE product_service;--"
    p = product(s, name=evil)
    r = b.get("/catalog?q=" + "%27%20OR%201%3D1%20--")
    assert r.status_code == 200 and r.get_json()["total"] == 0 and r.mimetype == "application/json"
    assert b.get(f"/catalog/{p['product_id']}").get_json()["name"] == evil  # stored as text, shown as text (textContent)
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    for x, m, path in ((s, "POST", "/products"), (s, "DELETE", f"/products/{p['product_id']}"), (b, "POST", "/payments"), (s, "POST", "/location"),
                       (b, "POST", "/auth/2fa/disable")):
        r = x.c.open(x.base + path, method=m, json={})  # no token
        assert r.status_code == 403 and code(r) == "csrf_failed"
    # unknown attributes are never written
    assert s.put(f"/products/{p['product_id']}", {"is_available": True, "removed_at": "2020", "payment_purpose": "x"}).status_code in (200, 422)
    assert raw(cfg).execute("SELECT removed_at FROM product_service").fetchone()[0] is None


def test_audit_trail_covers_the_sale_and_cannot_be_changed(env):
    cfg, app, s, b = env
    p = product(s)
    pay(b, details(scan(b, cfg, p["product_id"])))
    s.delete(f"/products/{p['product_id']}")
    acts = {r[0] for r in raw(cfg).execute("SELECT action FROM audit_log")}
    assert {"portal.registered", "portal.seller.product_created", "portal.checkout_opened", "portal.payment_initiated", "portal.seller.product_removed"} <= acts
    with pytest.raises(sqlite3.DatabaseError):
        raw(cfg).execute("UPDATE audit_log SET action = 'x'")
    with pytest.raises(sqlite3.DatabaseError):
        raw(cfg).execute("DELETE FROM audit_log")
    assert staff(app).get("/api/admin/audit/verify").get_json()["ok"]


def test_unverified_accounts_can_neither_sell_nor_buy(tmp_path, monkeypatch):
    cfg, app = production_app(tmp_path, monkeypatch)
    s, b = seller(app), buyer(app)
    assert code(s.post("/products", {"name": "x", "type": "product", "price": "5"})) == "kyb_required"
    ok = seller(app, 2)
    approve(cfg, ok.uid, "KYB")
    assert code(b.post("/checkout/sessions", {"product_id": product(ok)["product_id"]})) == "verification_required"
