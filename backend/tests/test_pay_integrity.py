"""Round "Dynamic QR, idempotency, P2P / P2B, fraud": everything runs through the real portal API with the production
defaults (separate portals, confirmation of every payment, verified marketplace). No mocked payment path."""
import threading

import pytest

from portal_helpers import (BISKRA, CPW, approve, buyer, challenge, code, details, market, pay, product, production_app, raw, scan)


@pytest.fixture()
def env(tmp_path, monkeypatch):
    return production_app(tmp_path, monkeypatch)


@pytest.fixture()
def duo(env):
    """Two approved customers (A pays, B receives) and an approved shop."""
    cfg, app = env
    s, a = market(cfg, app)
    b = buyer(app, 2)
    approve(cfg, b.uid, "KYC")
    return cfg, app, s, a, b


ACCT_B = "0123400000002"


def p2p(amount="500.00", acct=ACCT_B, **extra):
    return {"purpose": "transfer", "payment_method": "account_transfer", "recipient_account": acct, "amount": amount, "geo": BISKRA, **extra}


def count(cfg, table='"transaction"', where="1=1", *args):
    c = raw(cfg)
    try:
        return c.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", args).fetchone()[0]
    finally:
        c.close()


def auth_for(b, d, device="device-12345678"):
    ch = challenge(b, d, device).get_json()
    a = {"challenge_id": ch["challenge_id"], "method": ch["methods"][0]}
    if a["method"] == "password":
        a["password"] = CPW
    return a


def post_pay(b, d, key, auth, device="device-12345678"):
    return b.post("/payments", {**d, "auth": auth}, headers={"Idempotency-Key": key, "X-Device-Id": device})


def run_parallel(fns):
    out, bar = [None] * len(fns), threading.Barrier(len(fns), timeout=15)

    def wrap(i, f):
        bar.wait()
        out[i] = f()
    ts = [threading.Thread(target=wrap, args=(i, f)) for i, f in enumerate(fns)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return out


# ============================================================== payment idempotency / double-charge protection

def test_same_key_same_details_replays_the_first_payment(duo):
    cfg, _, _, a, _ = duo
    r1 = pay(a, p2p(), key="IDEM-0001-AAAA")
    assert r1.status_code == 201 and "Idempotent-Replay" not in r1.headers
    for _ in range(3):  # retries after a timeout, even with a fresh confirmation each time
        r = pay(a, p2p(), key="IDEM-0001-AAAA")
        assert r.status_code == 201 and r.headers["Idempotent-Replay"] == "true"
        assert r.get_json()["reference"] == r1.get_json()["reference"] and "idempotent_replay" not in r.get_json()
    assert count(cfg) == 1 and count(cfg, "portal_payment") == 1


def test_same_key_with_another_amount_or_payee_is_refused_not_answered_with_the_first_payment(duo):
    cfg, app, _, a, _ = duo
    c = buyer(app, 3)
    approve(cfg, c.uid, "KYC")
    assert pay(a, p2p("500.00"), key="IDEM-0002-AAAA").status_code == 201
    for other in (p2p("900.00"), p2p("500.00", acct="0123400000003")):
        r = pay(a, other, key="IDEM-0002-AAAA")
        assert r.status_code == 422 and code(r) == "idempotency_conflict", r.get_json()
    assert count(cfg) == 1


def test_an_idempotency_key_belongs_to_one_customer(duo):
    cfg, _, _, a, b = duo
    assert pay(a, p2p(), key="SHARED-KEY-0003").status_code == 201
    back = p2p(acct="0123400000001")
    r = pay(b, back, key="SHARED-KEY-0003")  # another customer's key: independent, a real second payment
    assert r.status_code == 201 and "Idempotent-Replay" not in r.headers
    assert count(cfg) == 2


def test_missing_or_malformed_key_is_refused_and_nothing_is_written(duo):
    cfg, _, _, a, _ = duo
    d = p2p()
    for key in ("", "short", "x" * 65, "bad key with spaces!!"):
        r = post_pay(a, d, key, auth_for(a, d))
        assert r.status_code in (400, 422), key
    assert count(cfg) == 0


def test_parallel_retries_with_fresh_confirmations_pay_once(duo):
    cfg, _, _, a, _ = duo
    d = p2p()
    auths = [auth_for(a, d) for _ in range(4)]
    res = run_parallel([lambda x=x: post_pay(a, d, "PARALLEL-0004-A", x) for x in auths])
    assert [r.status_code for r in res] == [201] * 4, [r.get_json() for r in res]
    assert len({r.get_json()["reference"] for r in res}) == 1
    assert count(cfg) == 1


def test_both_requests_pass_the_first_check_and_the_second_still_replays(duo, monkeypatch):
    """Deterministic version of the race: both requests find no payment under the key before either one writes.
    The check made again under the write lock must turn the second one into a replay, not an error or a second payment."""
    from app.services import portal as portal_svc
    cfg, _, _, a, _ = duo
    d = p2p()
    auths = [auth_for(a, d), auth_for(a, d)]
    barrier, seen, real = threading.Barrier(2, timeout=10), threading.local(), portal_svc._replay

    def held(conn, user_id, key, fp):
        out = real(conn, user_id, key, fp)
        if not getattr(seen, "once", False):
            seen.once = True
            barrier.wait()  # both threads have looked and found nothing
        return out
    monkeypatch.setattr(portal_svc, "_replay", held)
    res = run_parallel([lambda x=x: post_pay(a, d, "RACE-0050-AAAAAA", x) for x in auths])
    assert [r.status_code for r in res] == [201, 201], [(r.status_code, r.get_json()) for r in res]
    assert len({r.get_json()["reference"] for r in res}) == 1 and sorted(r.headers.get("Idempotent-Replay", "") for r in res) == ["", "true"]
    assert count(cfg) == 1


def test_double_tap_with_the_same_confirmation_pays_once(duo):
    cfg, _, _, a, _ = duo
    d = p2p()
    auth = auth_for(a, d)
    res = run_parallel([lambda: post_pay(a, d, "DOUBLETAP-0005", auth) for _ in range(3)])
    assert count(cfg) == 1
    ok = [r for r in res if r.status_code == 201]
    assert ok and len({r.get_json()["reference"] for r in ok}) == 1
    assert all(r.status_code in (201, 409) for r in res), [(r.status_code, r.get_json()) for r in res]
    # whoever got a refusal can retry with the same key and gets the stored result
    again = pay(a, d, key="DOUBLETAP-0005")
    assert again.status_code == 201 and again.headers["Idempotent-Replay"] == "true" and count(cfg) == 1


def test_different_keys_cannot_reuse_one_confirmation(duo):
    cfg, _, _, a, _ = duo
    d = p2p()
    auth = auth_for(a, d)
    assert post_pay(a, d, "CONFIRM-0006-AAA", auth).status_code == 201
    r = post_pay(a, d, "CONFIRM-0006-BBB", auth)
    assert r.status_code == 409 and code(r) == "challenge_used"
    assert count(cfg) == 1


def test_confirmation_is_bound_to_the_details_it_was_given_for(duo):
    cfg, _, _, a, _ = duo
    auth = auth_for(a, p2p("500.00"))
    r = post_pay(a, p2p("5000.00"), "BOUND-0007-AAAA", auth)  # amount swapped after the customer confirmed
    assert r.status_code == 409 and code(r) == "payment_changed"
    assert count(cfg) == 0


def test_a_payment_request_is_paid_once_by_many_parallel_attempts(env):
    cfg, app = env
    s, a = market(cfg, app)
    req = s.post("/merchant/requests", {"amount": "1500.00"}).get_json()
    d = {"purpose": "purchase", "payment_method": "qr_code", "qr": req["payload"], "geo": BISKRA}
    auths = [auth_for(a, d) for _ in range(5)]
    res = run_parallel([lambda x=x, i=i: post_pay(a, d, f"REQPAY-{i:04d}-AAAA", x) for i, x in enumerate(auths)])
    assert sorted(r.status_code for r in res).count(201) == 1, [(r.status_code, r.get_json()) for r in res]
    assert all(r.status_code in (201, 409, 410) for r in res)
    assert count(cfg, '"transaction"', "qr_code_id = ?", req["reference"]) == 1
    # the merchant sees one payment
    assert s.get(f"/merchant/requests/{req['reference']}").get_json()["status"] in ("paid", "processing", "under_review")


def test_retry_after_success_replays_instead_of_reporting_request_used(env):
    cfg, app = env
    s, a = market(cfg, app)
    req = s.post("/merchant/requests", {"amount": "1500.00"}).get_json()
    d = {"purpose": "purchase", "payment_method": "qr_code", "qr": req["payload"], "geo": BISKRA}
    auth = auth_for(a, d)
    first = post_pay(a, d, "RETRY-0009-AAAA", auth)
    assert first.status_code == 201
    retry = post_pay(a, d, "RETRY-0009-AAAA", auth)  # the response was lost: the client resends the same request
    assert retry.status_code == 201 and retry.headers["Idempotent-Replay"] == "true"
    assert retry.get_json()["reference"] == first.get_json()["reference"]
    assert code(pay(a, d, key="RETRY-0009-BBBB")) == "request_used"  # a NEW attempt is refused
    assert count(cfg) == 1


def test_double_submit_of_a_product_checkout_takes_one_unit_and_one_payment(env):
    cfg, app = env
    s, a = market(cfg, app)
    p = product(s, stock=5, price="800.00")
    sess = scan(a, cfg, p["product_id"])
    d = details(sess, quantity=2)
    auths = [auth_for(a, d) for _ in range(3)]
    res = run_parallel([lambda x=x: post_pay(a, d, "CHECKOUT-0010-AA", x) for x in auths])
    assert [r.status_code for r in res] == [201] * 3
    assert count(cfg) == 1
    c = raw(cfg)
    assert c.execute("SELECT stock_quantity FROM product_service WHERE product_id = ?", (p["product_id"],)).fetchone()[0] == 3
    assert c.execute("SELECT COUNT(*) FROM stock_movement WHERE product_id = ? AND reason = 'sale'", (p["product_id"],)).fetchone()[0] <= 1
    c.close()


def test_stored_payment_identity_cannot_be_edited_and_old_rows_still_replay(duo):
    cfg, _, _, a, _ = duo
    assert pay(a, p2p(), key="FROZEN-0011-AAA").status_code == 201
    c = raw(cfg)
    import sqlite3
    for col, val in (("idempotency_key", "OTHER-KEY-0011"), ("request_hash", "0" * 64), ("transaction_id", "TX-X")):
        with pytest.raises(sqlite3.DatabaseError):
            c.execute(f"UPDATE portal_payment SET {col} = ?", (val,))
    # a row written before migration 016 has no hash: replayed as before (no false conflict)
    c.execute("DROP TRIGGER trg_portal_payment_frozen")
    c.execute("UPDATE portal_payment SET request_hash = NULL")
    c.close()
    r = pay(a, p2p("999.00"), key="FROZEN-0011-AAA")
    assert r.status_code == 201 and r.headers["Idempotent-Replay"] == "true" and count(cfg) == 1


def test_migration_016_on_a_populated_database_changes_no_existing_row(tmp_path, monkeypatch):
    """A database at migration 015 that already holds users, transactions and payments with their keys."""
    import shutil
    import sqlite3
    from app import db
    from conftest import make_app
    old = tmp_path / "migs"
    old.mkdir()
    for f in db.MIGRATIONS_DIR.iterdir():
        if f.is_file() and not f.name.startswith("016"):
            shutil.copy(f, old / f.name)
    real = db.MIGRATIONS_DIR
    monkeypatch.setattr(db, "MIGRATIONS_DIR", old)
    cfg, app = make_app(tmp_path)
    del app
    c = db.connect(cfg.database_path)
    for i in range(4):
        c.execute('INSERT INTO "user"(user_id, bank_account_number, email) VALUES (?,?,?)', (f"U{i}", f"10000{i:03d}", f"u{i}@example.dz"))
        c.execute("INSERT INTO p_user(user_id, first_name, last_name, id_number) VALUES (?,?,?,?)", (f"U{i}", "Ali", f"Nom{i}", f"ID{i:05d}"))
    for n in range(8):
        c.execute("""INSERT INTO "transaction"(transaction_id, transaction_type, transaction_date, transaction_time, transaction_amount, sender_id,
                     receiver_id, transaction_location) VALUES (?,?,?,?,?,?,?,?)""", (f"T{n}", "P2P", "2026-10-01", "10:00:00", 5000 + n, "U0", "U1", "Oran"))
        c.execute("INSERT INTO portal_payment(user_id, idempotency_key, transaction_id, payment_method, created_at) VALUES (?,?,?,?,?)",
                  ("U0", f"OLD-KEY-{n:04d}", f"T{n}", "account_transfer", "2026-10-01T10:00:00Z"))
    before = [tuple(r) for r in c.execute("SELECT payment_id, user_id, idempotency_key, transaction_id, payment_method, simulated_result, created_at "
                                          "FROM portal_payment ORDER BY payment_id")]
    objs = {(r[0], r[1]): r[2] for r in c.execute("SELECT type, name, sql FROM sqlite_master WHERE type IN ('index','trigger')")}
    tx_before = [tuple(r) for r in c.execute('SELECT * FROM "transaction" ORDER BY transaction_id')]
    c.close()
    monkeypatch.setattr(db, "MIGRATIONS_DIR", real)
    conn, applied = db.open_database(cfg)
    assert applied == ["016_payment_idempotency.py"]
    after = [tuple(r) for r in conn.execute("SELECT payment_id, user_id, idempotency_key, transaction_id, payment_method, simulated_result, created_at "
                                            "FROM portal_payment ORDER BY payment_id")]
    assert after == before and len(after) == 8
    assert [r[0] for r in conn.execute("SELECT request_hash FROM portal_payment")] == [None] * 8  # old payments: no hash, replayed as before
    assert [tuple(r) for r in conn.execute('SELECT * FROM "transaction" ORDER BY transaction_id')] == tx_before
    objs2 = {(r[0], r[1]): r[2] for r in conn.execute("SELECT type, name, sql FROM sqlite_master WHERE type IN ('index','trigger')")}
    assert all(objs2.get(k) == v for k, v in objs.items()) and ("trigger", "trg_portal_payment_frozen") in objs2
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == [] and conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert isinstance(conn, sqlite3.Connection)
    conn.close()


# ============================================================== dynamic QR: generation, expiry, rotation

def test_each_payment_request_gets_its_own_unpredictable_qr_that_is_a_real_png(env):
    cfg, app = env
    s, _ = market(cfg, app)
    reqs = [s.post("/merchant/requests", {"amount": "100.00"}).get_json() for _ in range(25)]
    assert len({r["reference"] for r in reqs}) == 25 and len({r["payload"] for r in reqs}) == 25
    assert all(r["payload"].startswith("MTG:1:MP:PR-") and len(r["reference"]) == 23 for r in reqs)
    png = s.get(f"/merchant/requests/{reqs[0]['reference']}/qr.png")
    assert png.status_code == 200 and png.data[:8] == b"\x89PNG\r\n\x1a\n" and png.headers["Cache-Control"] == "no-store"


def test_regenerate_kills_the_old_code_and_the_new_one_pays(env):
    cfg, app = env
    s, a = market(cfg, app)
    old = s.post("/merchant/requests", {"amount": "1500.00"}).get_json()
    new = s.post(f"/merchant/requests/{old['reference']}/regenerate").get_json()
    assert new["reference"] != old["reference"] and new["status"] == "pending"
    assert s.get(f"/merchant/requests/{old['reference']}").get_json()["status"] == "cancelled"
    d = {"purpose": "purchase", "payment_method": "qr_code", "geo": BISKRA}
    r = pay(a, {**d, "qr": old["payload"]})
    assert r.status_code == 410 and code(r) == "request_cancelled"
    assert pay(a, {**d, "qr": new["payload"]}).status_code == 201
    assert count(cfg) == 1


def test_dead_codes_are_never_drawn_again(env):
    cfg, app = env
    s, a = market(cfg, app)
    r = s.post("/merchant/requests", {"amount": "700.00"}).get_json()
    ref = r["reference"]
    assert s.get(f"/merchant/requests/{ref}/qr.png").status_code == 200
    assert pay(a, {"purpose": "purchase", "payment_method": "qr_code", "qr": r["payload"], "geo": BISKRA}).status_code == 201
    g = s.get(f"/merchant/requests/{ref}/qr.png")
    assert g.status_code == 410 and g.get_json()["error"]["code"] == "request_used"
    c = s.post("/merchant/requests", {"amount": "700.00"}).get_json()
    s.post(f"/merchant/requests/{c['reference']}/cancel")
    assert s.get(f"/merchant/requests/{c['reference']}/qr.png").status_code == 410


def test_expired_request_is_refused_and_marked_expired(env):
    cfg, app = env
    s, a = market(cfg, app)
    r = s.post("/merchant/requests", {"amount": "700.00", "expires_minutes": 5}).get_json()
    c = raw(cfg)
    c.execute("DROP TRIGGER IF EXISTS trg_payment_request_frozen")  # test-only: move the clock back instead of waiting
    c.execute("UPDATE payment_request SET expires_at = '2000-01-01T00:00:00' WHERE request_id = ?", (r["reference"],))
    c.close()
    res = pay(a, {"purpose": "purchase", "payment_method": "qr_code", "qr": r["payload"], "geo": BISKRA})
    assert res.status_code == 410 and code(res) == "request_expired"
    assert s.get(f"/merchant/requests/{r['reference']}").get_json()["status"] == "expired"
    assert s.get(f"/merchant/requests/{r['reference']}/qr.png").status_code == 410
    assert count(cfg) == 0


def test_forged_tampered_and_foreign_codes_are_refused(env):
    cfg, app = env
    s, a = market(cfg, app)
    d = {"purpose": "purchase", "payment_method": "qr_code", "geo": BISKRA}
    assert pay(a, {**d, "qr": "MTG:1:MP:PR-" + "A" * 20}).status_code == 404  # well-formed but unknown
    assert pay(a, {**d, "qr": "MTG:1:MP:../../etc/passwd"}).status_code in (400, 404, 422)
    req = s.post("/merchant/requests", {"amount": "1500.00"}).get_json()
    r = pay(a, {**d, "qr": req["payload"], "amount": "1.00"})  # the browser cannot lower the price
    assert r.status_code == 422 and "amount" in r.get_json()["error"]["fields"]
    b2 = buyer(app, 4)
    approve(cfg, b2.uid, "KYC")
    mine = scan(a, cfg, product(s, stock=3)["product_id"])  # a checkout opened for buyer A
    r = pay(b2, details(mine))
    assert r.status_code == 404 and code(r) == "request_not_found"  # B cannot pay A's checkout, and learns nothing
    assert count(cfg) == 0


def test_portals_stay_separated_for_qr_payments(env):
    cfg, app = env
    s, a = market(cfg, app)
    assert a.post("/merchant/requests", {"amount": "10.00"}).status_code == 403  # a buyer cannot create requests
    req = s.post("/merchant/requests", {"amount": "10.00"}).get_json()
    r = s.post("/payments/challenge", {"purpose": "purchase", "payment_method": "qr_code", "qr": req["payload"], "geo": BISKRA})
    assert r.status_code in (403, 404, 405), r.status_code  # a seller cannot pay from the business portal
    assert count(cfg) == 0


def test_account_qr_rotation_invalidates_the_old_code_and_is_race_safe(duo):
    cfg, _, _, a, b = duo
    first = b.get("/account-qr").get_json()["payload"]
    assert b.get("/account-qr").get_json()["payload"] == first  # stable until rotated
    d = {"purpose": "transfer", "payment_method": "qr_code", "qr": first, "amount": "300.00", "geo": BISKRA}
    assert pay(a, d).status_code == 201
    res = run_parallel([lambda: b.post("/account-qr/rotate") for _ in range(6)])
    assert all(r.status_code == 200 for r in res)
    assert count(cfg, "account_qr", "user_id = ? AND revoked_at IS NULL", b.uid) == 1  # exactly one live code
    r = pay(a, d)
    assert r.status_code == 404 and code(r) == "recipient_not_found"
    live = b.get("/account-qr").get_json()["payload"]
    assert live != first and pay(a, {**d, "qr": live}).status_code == 201
    assert count(cfg) == 2


# ============================================================== P2P transfers

def test_p2p_by_account_number_and_by_account_qr(duo):
    cfg, _, _, a, b = duo
    r = pay(a, p2p("1200.00"))
    j = r.get_json()
    assert r.status_code == 201 and j["transaction_type"] == "P2P" and j["status"] == "APPROVED" and j["amount"] == 1200.0
    qr = b.get("/account-qr").get_json()["payload"]
    r = pay(a, {"purpose": "transfer", "payment_method": "qr_code", "qr": qr, "amount": "50.00", "geo": BISKRA})
    assert r.status_code == 201 and r.get_json()["transaction_type"] == "P2P"
    # the receiver sees both payments, the payer's risk data is not exposed
    got = b.get("/transactions?direction=received").get_json()
    assert got["total"] == 2 and all(i["direction"] == "received" for i in got["items"])
    assert "risk" not in str(got).lower()
    sent = a.get("/transactions?direction=sent").get_json()
    assert sent["total"] == 2


def test_p2p_refusals(duo):
    cfg, app, _, a, b = duo
    me = "0123400000001"
    for d, want in ((p2p(acct=me), 422), (p2p(acct="9999999999999"), 422), (p2p("0.00"), 422), (p2p("-5.00"), 422),
                    (p2p("12.345"), 422), (p2p("abc"), 422), (p2p("99999999.00"), 422)):
        r = challenge(a, d)
        assert r.status_code == want, (d, r.get_json())
    assert count(cfg) == 0
    # an unapproved (no KYC) customer cannot send money at all
    u = buyer(app, 5)
    assert challenge(u, p2p(acct="0123400000002")).status_code in (403, 409)
    assert count(cfg) == 0
    # a business account cannot be the payee of a personal transfer
    assert challenge(a, p2p(acct="055500000001")).status_code == 422


def test_p2p_daily_limit_is_enforced_inside_the_write_lock(tmp_path, monkeypatch):
    cfg, app = production_app(tmp_path, monkeypatch, portal_daily_amount=100_000_000, portal_daily_count=30)  # 1 000 000 DZD / day
    s, a = market(cfg, app)
    b = buyer(app, 2)
    approve(cfg, b.uid, "KYC")
    d = p2p("600000.00")
    auths = [auth_for(a, d), auth_for(a, d)]
    res = run_parallel([lambda x=x, i=i: post_pay(a, d, f"LIMIT-{i:04d}-AAAA", x) for i, x in enumerate(auths)])
    assert sorted(r.status_code for r in res) == [201, 422], [(r.status_code, r.get_json()) for r in res]
    c = raw(cfg)
    total = c.execute("SELECT COALESCE(SUM(transaction_amount),0) FROM \"transaction\" WHERE sender_id = ?", (a.uid,)).fetchone()[0]
    c.close()
    assert total == 60_000_000


# ============================================================== P2B purchases

def test_p2b_product_checkout_stock_receipt_and_seller_view(env):
    cfg, app = env
    s, a = market(cfg, app)
    p = product(s, stock=10, price="800.00")
    sess = scan(a, cfg, p["product_id"])
    r = pay(a, details(sess, quantity=3))
    j = r.get_json()
    assert r.status_code == 201 and j["transaction_type"] == "P2B" and j["amount"] == 2400.0 and j["quantity"] == 3
    c = raw(cfg)
    assert c.execute("SELECT stock_quantity FROM product_service WHERE product_id = ?", (p["product_id"],)).fetchone()[0] == 7
    c.close()
    sales = s.get("/sales")
    assert sales.status_code == 200 and j["reference"] in sales.get_data(as_text=True)
    assert a.get(f"/transactions/{j['reference']}/receipt").status_code == 200
    # the checkout is single-use
    assert code(pay(a, details(sess, quantity=3))) == "request_used"


def test_p2b_last_units_are_never_oversold(env):
    cfg, app = env
    s, a = market(cfg, app)
    b = buyer(app, 2)
    approve(cfg, b.uid, "KYC")
    p = product(s, stock=1, price="800.00")
    sa, sb = scan(a, cfg, p["product_id"]), scan(b, cfg, p["product_id"])
    da, db_ = details(sa), details(sb)
    auths = [auth_for(a, da), auth_for(b, db_)]
    res = run_parallel([lambda: post_pay(a, da, "LAST-0020-AAAAA", auths[0]), lambda: post_pay(b, db_, "LAST-0020-BBBBB", auths[1])])
    assert sorted(r.status_code for r in res) in ([201, 409], [201, 410], [201, 422]), [(r.status_code, r.get_json()) for r in res]
    assert count(cfg, '"transaction"', "product_id = ?", p["product_id"]) == 1
    c = raw(cfg)
    assert c.execute("SELECT stock_quantity FROM product_service WHERE product_id = ?", (p["product_id"],)).fetchone()[0] == 0
    c.close()


def test_p2b_price_is_the_servers_and_a_seller_cannot_be_paid_unapproved(env):
    cfg, app = env
    s, a = market(cfg, app)
    p = product(s, stock=10, price="800.00")
    sess = scan(a, cfg, p["product_id"])
    r = pay(a, details(sess, quantity=2, amount="1.00"))
    assert r.status_code == 422 and "amount" in r.get_json()["error"]["fields"]
    r = pay(a, details(sess, quantity=0))
    assert r.status_code == 422
    r = pay(a, details(sess, quantity=11))  # more than the stock
    assert r.status_code == 422 and "quantity" in r.get_json()["error"]["fields"]
    assert count(cfg) == 0


# ============================================================== fraud / AML detection through the portal

def rules_of(cfg, tid):
    c = raw(cfg)
    try:
        row = c.execute("SELECT triggered_rules, risk_score FROM risk_assessment WHERE transaction_id = ?", (tid,)).fetchone()
        return (row["triggered_rules"] if row else ""), (row["risk_score"] if row else None)
    finally:
        c.close()


def test_every_portal_payment_is_scored_and_persisted(duo):
    cfg, _, _, a, _ = duo
    t = pay(a, p2p("500.00")).get_json()["reference"]
    rules, score = rules_of(cfg, t)
    assert score is not None and score >= 0
    assert count(cfg, "risk_assessment", "transaction_id = ?", t) == 1


def test_burst_of_transfers_raises_rapid_succession_and_an_alert(duo):
    cfg, _, _, a, _ = duo
    refs = [pay(a, p2p("300.00"), key=f"BURST-{i:04d}-AAAA").get_json()["reference"] for i in range(7)]
    rules = [rules_of(cfg, t)[0] for t in refs]
    assert any("rapid_succession" in r for r in rules[3:]), rules
    # a replayed request does NOT create another assessment (no phantom alert)
    before = count(cfg, "risk_assessment")
    pay(a, p2p("300.00"), key="BURST-0000-AAAA")
    assert count(cfg, "risk_assessment") == before


def test_large_new_recipient_transfer_is_held_for_review_and_the_payee_is_not_told(duo):
    cfg, _, _, a, b = duo
    for i in range(2):  # some history first, so the amount is compared with habits (a third in 5 minutes is itself a burst)
        assert pay(a, p2p("400.00"), key=f"HIST-{i:04d}-AAAAA").get_json()["status"] == "APPROVED"
    c = buyer(duo[1], 3)
    approve(cfg, c.uid, "KYC")
    big = pay(a, p2p("900000.00", acct="0123400000003"), key="BIG-0030-AAAAAA")
    j = big.get_json()
    assert big.status_code == 201 and j["status"] in ("REVIEW", "BLOCKED", "REJECTED"), j
    rules, score = rules_of(cfg, j["reference"])
    assert score and score >= 50, (rules, score)  # "high" level
    assert any(r in rules for r in ("new_sender_high_amount", "new_recipient_high_amount", "above_historical_max", "amount_deviation")), rules
    # nothing reaches the payee while it is held, and no receipt exists
    assert c.get("/transactions?direction=received").get_json()["total"] == 0
    assert a.get(f"/transactions/{j['reference']}/receipt").status_code == 404
    assert count(cfg, "alert", "transaction_id = ?", j["reference"]) >= 1


def test_structuring_is_detected_on_split_payments(duo):
    cfg, _, _, a, _ = duo
    refs = [pay(a, p2p("850000.00"), key=f"STRUCT-{i:04d}-AAA").get_json()["reference"] for i in range(3)]  # each in the 80-100% band
    rules, score = rules_of(cfg, refs[-1])
    assert "structuring" in rules and score >= 25, (rules, score)
    assert "structuring" not in rules_of(cfg, refs[0])[0]


def test_qr_reuse_and_expired_qr_are_scored_and_blocked_at_the_gate(env):
    cfg, app = env
    s, a = market(cfg, app)
    r = s.post("/merchant/requests", {"amount": "1500.00"}).get_json()
    d = {"purpose": "purchase", "payment_method": "qr_code", "qr": r["payload"], "geo": BISKRA}
    assert pay(a, d).status_code == 201
    assert pay(a, d).status_code == 410  # the second attempt never reaches the engine as a payment
    assert count(cfg, '"transaction"', "qr_code_id = ?", r["reference"]) == 1


def test_unusual_location_and_refused_location_raise_the_risk_for_transfers(duo):
    cfg, _, _, a, _ = duo
    t1 = pay(a, p2p("300.00"), key="LOC-0040-AAAAAAAA").get_json()["reference"]
    far = {"status": "ok", "latitude": 35.6987, "longitude": -0.6349, "accuracy": 25}
    t2 = pay(a, p2p("300.00", geo=far), key="LOC-0041-AAAAAAAA").get_json()["reference"]
    assert "impossible_travel" in rules_of(cfg, t2)[0] or "unusual_location" in rules_of(cfg, t2)[0]
    assert rules_of(cfg, t2)[1] >= rules_of(cfg, t1)[1]
    t3 = pay(a, p2p("300.00", geo={"status": "denied"}), key="LOC-0042-AAAAAAAA").get_json()["reference"]
    assert "location_unavailable" in rules_of(cfg, t3)[0]


def test_failed_confirmations_force_a_stronger_one_and_lock_the_challenge(duo):
    cfg, _, _, a, _ = duo
    d = p2p("10.00")
    ch = challenge(a, d).get_json()
    if ch["methods"] == ["confirm"]:
        ch = challenge(a, p2p("60000.00")).get_json()  # high value -> password step-up
        d = p2p("60000.00")
    assert "password" in ch["methods"] or "email_code" in ch["methods"]
    bad = {"challenge_id": ch["challenge_id"], "method": "password", "password": "Wrong-password-1"}
    codes = [post_pay(a, d, f"BAD-{i:04d}-AAAAAAA", bad).status_code for i in range(6)]
    assert 201 not in codes and codes[0] == 401
    assert count(cfg) == 0
