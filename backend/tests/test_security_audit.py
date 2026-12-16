"""Security audit, December 2026 — attack scenarios from the audit brief (section 7).

Everything runs against a throw-away database with fictional data. Each test plays an attacker:
wrong permission, someone else's data, no session, tampered values, replays, malicious input,
deletion without the right."""
import threading
import uuid

import pytest

from conftest import PASSWORD, Api, make_app, org, person
from app import db
from app.security import hash_password, limiter
from test_portal import Customer


@pytest.fixture()
def world(tmp_path):
    limiter.reset()
    cfg, app = make_app(tmp_path)
    conn = db.connect(cfg.database_path)
    conn.execute("INSERT INTO legal_form(code, label) VALUES ('SARL', 'SARL')")
    conn.execute("INSERT INTO bank(bank_id, name) VALUES ('BANK-A', 'Banque Test A'), ('BANK-B', 'Banque Test B')")
    for name, role, bank in (("root", "admin", None), ("ana", "analyst", None), ("vwr", "viewer", None),
                             ("a_an", "analyst", "BANK-A"), ("b_an", "analyst", "BANK-B")):
        conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash, bank_id) VALUES (?,?,?,?,?)",
                     (name, name, role, hash_password(PASSWORD), bank))
    conn.close()
    root = Api(app.test_client())
    root.login("root")
    root.post("/api/users", json=org("SHOP1", "0009998887", "NIF0001"))
    root.post("/api/users", json=person("PA", "1000000001", "IDA1", bank_id="BANK-A"))
    root.post("/api/users", json=person("PB", "2000000001", "IDB1", bank_id="BANK-B"))
    yield cfg, app, root
    limiter.reset()


def login(app, user):
    a = Api(app.test_client())
    assert a.login(user).status_code == 200
    return a


def tx(tid, s, r, amount=1000):
    return {"transaction_id": tid, "sender_id": s, "receiver_id": r, "transaction_amount": amount,
            "transaction_date": "2026-11-02", "transaction_time": "09:00:00"}


# ---------------------------------------------------------------- 1. action without the permission

def test_roles_are_enforced_on_the_server(world):
    cfg, app, root = world
    vw, an = login(app, "vwr"), login(app, "ana")
    assert vw.post("/api/_t/transactions", json=tx("V1", "PA", "SHOP1")).status_code == 403
    assert vw.post("/api/users", json=person("PV", "3000000001", "IDV1")).status_code == 403
    assert an.post("/api/admin/staff", json={"username": "x" * 5, "full_name": "x", "role": "admin", "password": "Long-pass-2026x"}).status_code == 403
    assert an.put("/api/admin/detection-settings", json={}).status_code == 403
    assert an.get("/api/admin/audit").status_code == 403
    assert an.post("/api/detection/scan", json={}).status_code == 403


def test_customer_session_never_opens_staff_api_and_vice_versa(world):
    cfg, app, root = world
    c = Customer(app.test_client())
    c.register()
    for url in ("/api/transactions", "/api/users", "/api/admin/staff", "/api/dashboard"):
        assert c.get(url).status_code == 401
    assert root.get("/api/portal/profile").status_code == 401


# ---------------------------------------------------------------- 2. someone else's data (IDOR)

def test_customer_cannot_read_another_customers_payment(world):
    cfg, app, root = world
    a, b = Customer(app.test_client()), Customer(app.test_client())
    a.register()
    assert b.register(email="other@example.dz", account="0055443322", idn="998877665544").status_code == 201
    r = a.pay(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", amount="1000", location="Biskra")
    ref = r.get_json()["reference"]
    assert b.get(f"/api/portal/transactions/{ref}").status_code == 404
    assert all(t["reference"] != ref for t in b.get("/api/portal/transactions").get_json()["items"])


def test_bank_staff_cannot_reach_another_bank_by_changing_ids(world):
    cfg, app, root = world
    root.post("/api/_t/transactions", json=tx("TB", "PB", "SHOP1"))
    a = login(app, "a_an")
    assert a.get("/api/transactions/TB").status_code == 404
    assert a.get("/api/users/PB").status_code == 404
    assert a.put("/api/users/PB", json={"phone_number": "+213550000000"}).status_code == 404
    assert a.post("/api/transactions/TB/status", json={"transaction_status": "BLOCKED", "reason": "x x x"}).status_code == 404


def test_alert_cannot_be_assigned_across_banks(world):
    """Found in this audit: any active analyst id was accepted, from any bank."""
    cfg, app, root = world
    root.post("/api/_t/transactions", json=tx("TA", "PA", "SHOP1", amount=4_500_000))
    alert_id = root.get("/api/transactions/TA").get_json()["alert"]["alert_id"]
    a = login(app, "a_an")
    staff = {s["username"]: s["account_id"] for s in root.get("/api/admin/staff").get_json()}
    r = a.patch(f"/api/alerts/{alert_id}", json={"assigned_to": staff["b_an"]})
    assert r.status_code == 422
    # same answer for an id that does not exist: no way to probe another bank's staff
    r2 = a.patch(f"/api/alerts/{alert_id}", json={"assigned_to": 999999})
    assert r2.status_code == 422 and r.get_json()["error"] == r2.get_json()["error"]
    assert a.patch(f"/api/alerts/{alert_id}", json={"assigned_to": staff["a_an"]}).status_code == 200
    # platform staff cannot hand bank A's alert to bank B either (B could not even open it)
    assert root.patch(f"/api/alerts/{alert_id}", json={"assigned_to": staff["b_an"]}).status_code == 422


# ---------------------------------------------------------------- 3. no session

def test_no_session_no_action(world):
    cfg, app, root = world
    anon = app.test_client()
    for method, url in (("get", "/api/transactions"), ("post", "/api/_t/transactions"), ("get", "/api/portal/transactions"),
                        ("post", "/api/portal/payments"), ("get", "/api/admin/system"), ("post", "/api/admin/backup")):
        assert getattr(anon, method)(url, json={}).status_code in (401, 403)


def test_logout_really_ends_the_session(world):
    cfg, app, root = world
    a = login(app, "ana")
    cookie = a.c.get_cookie("amlg_session").value
    a.post("/api/auth/logout")
    replay = app.test_client()
    replay.set_cookie("amlg_session", cookie)
    assert replay.get("/api/auth/me").status_code == 401


# ---------------------------------------------------------------- 4. tampered values

@pytest.mark.parametrize("amount", ["-1000", "0", "1e309", "NaN", "12.345", "99999999999999", "abc", True, None])
def test_invalid_amounts_are_refused(world, amount):
    cfg, app, root = world
    r = root.post("/api/_t/transactions", json=tx("T-BAD", "PA", "SHOP1", amount=amount))
    assert r.status_code == 422


def test_customer_cannot_choose_the_sender_or_privileged_fields(world):
    cfg, app, root = world
    c = Customer(app.test_client())
    c.register()
    r = c.pay(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", amount="1000", location="Biskra",
              sender_id="PA", transaction_status="APPROVED", status_source="manual", risk_score=0)
    assert r.status_code in (201, 422)
    if r.status_code == 201:
        d = root.get(f"/api/transactions/{r.get_json()['reference']}").get_json()
        assert d["sender"]["user_id"] != "PA"
    # profile update cannot change person/organization type, bank, account number or access
    c.put("/api/portal/profile", json={"user_type": "ORG", "organization": {"commercial_name": "X"}, "bank_id": "BANK-B", "bank_account_number": "1", "is_active": False, "role": "admin"})
    p = c.get("/api/portal/profile").get_json()
    assert p["user_type"] == "P" and p.get("bank_id") in (None,) and "9012" in str(p)


def test_bank_staff_cannot_move_a_customer_to_another_bank(world):
    cfg, app, root = world
    a = login(app, "a_an")
    a.put("/api/users/PA", json={"bank_id": "BANK-B", "phone_number": "+213550000001"})
    assert root.get("/api/users/PA").get_json()["bank_id"] == "BANK-A"


# ---------------------------------------------------------------- 5. same operation sent twice / concurrently

def test_payment_replayed_with_same_key_is_executed_once(world):
    cfg, app, root = world
    c = Customer(app.test_client())
    c.register()
    key = uuid.uuid4().hex
    body = dict(purpose="purchase", payment_method="account_transfer", merchant_id="SHOP1", amount="1500", location="Biskra")
    r1, r2 = c.pay(key=key, **body), c.pay(key=key, **body)
    assert r1.get_json()["reference"] == r2.get_json()["reference"]
    assert len(c.get("/api/portal/transactions").get_json()["items"]) == 1


def test_concurrent_processing_requests_hand_over_once(world):
    cfg, app, root = world
    r = root.post("/api/admin/api-clients", json={"name": "Switch", "auth_type": "legacy_token"})
    token = r.get_json()["result"]["token"]
    root.post("/api/_t/transactions", json=tx("TC", "PA", "SHOP1"))
    assert root.get("/api/transactions/TC").get_json()["status"]["value"] == "APPROVED"
    codes, barrier = [], threading.Barrier(6)

    def hit():
        client = app.test_client()
        barrier.wait()
        codes.append(client.post("/api/transactions/TC/authorize", headers={"Authorization": f"Bearer {token}"}).status_code)
    threads = [threading.Thread(target=hit) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert codes.count(200) == 1 and all(c in (200, 409, 500) for c in codes) and 500 not in codes


# ---------------------------------------------------------------- 6. malicious input

@pytest.mark.parametrize("q", ["' OR 1=1 --", "\"; DROP TABLE \"transaction\"; --", "%' UNION SELECT password_hash FROM staff_account --"])
def test_sql_injection_attempts_are_inert(world, q):
    cfg, app, root = world
    root.post("/api/_t/transactions", json=tx("T1", "PA", "SHOP1"))
    for url in (f"/api/transactions?q={q}", f"/api/users?q={q}", f"/api/transactions?sort={q}", f"/api/alerts?q={q}"):
        r = root.get(url)
        assert r.status_code in (200, 422), url
        assert "scrypt" not in r.get_data(as_text=True)
    assert root.get("/api/transactions/T1").status_code == 200


def test_script_payload_is_stored_as_text_and_served_as_json(world):
    cfg, app, root = world
    payload = "<img src=x onerror=alert(1)><script>alert(2)</script>"
    r = root.post("/api/users", json=person("PX", "4000000001", "IDX1", person={"first_name": payload, "last_name": "Demo", "id_number": "IDX1"}))
    if r.status_code == 201:
        g = root.get("/api/users/PX")
        assert g.content_type.startswith("application/json")
        assert "script-src 'self'" in g.headers["Content-Security-Policy"]
    else:
        assert r.status_code == 422


@pytest.mark.parametrize("path", ["/js/../../backend/app/config.py", "/assets/%2e%2e/%2e%2e/backend/data/secret.key",
                                  "/css/..%2f..%2fbackend%2frequirements.txt", "/assets/../../.env.example", "/backend/manage.py"])
def test_path_traversal_on_static_files(world, path):
    cfg, app, root = world
    assert app.test_client().get(path).status_code == 404


def test_upload_rejects_non_csv_and_oversized_files(world):
    cfg, app, root = world
    import io
    r = root.c.post("/api/_t/import/users", data={"file": (io.BytesIO(b"\x7fELF\x00\x00binary"), "x.csv"), "dry_run": "true"},
                    headers={"X-CSRF-Token": root.csrf}, content_type="multipart/form-data")
    assert r.status_code == 422
    big = b"user_id\n" + b"A" * (cfg.max_import_bytes + 10)
    r = root.c.post("/api/_t/import/users", data={"file": (io.BytesIO(big), "big.csv"), "dry_run": "true"},
                    headers={"X-CSRF-Token": root.csrf}, content_type="multipart/form-data")
    assert r.status_code in (413, 422)


def test_cross_site_request_without_csrf_token_is_refused(world):
    cfg, app, root = world
    r = root.c.post("/api/_t/transactions", json=tx("T-CSRF", "PA", "SHOP1"))  # cookie sent, no X-CSRF-Token
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "csrf_failed"


# ---------------------------------------------------------------- 7. deleting important data without the right

def test_important_records_cannot_be_deleted(world):
    cfg, app, root = world
    root.post("/api/_t/transactions", json=tx("TD", "PA", "SHOP1"))
    an, vw = login(app, "ana"), login(app, "vwr")
    assert an.delete("/api/users/PB").status_code == 403
    assert vw.delete("/api/users/PB").status_code == 403
    assert root.delete("/api/transactions/TD").status_code == 409          # even an administrator
    assert root.delete("/api/users/PA").status_code == 409                 # referenced by a transaction
    assert app.test_client().delete("/api/admin/audit").status_code in (401, 404, 405)


# ---------------------------------------------------------------- headers, errors, secrets in logs

def test_security_headers_and_generic_errors(world):
    cfg, app, root = world
    r = app.test_client().get("/")
    for h in ("Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"):
        assert h in r.headers
    assert "Server" not in r.headers or "Werkzeug" not in r.headers.get("Server", "")
    bad = root.c.post("/api/_t/transactions", data="{not json", headers={"X-CSRF-Token": root.csrf, "Content-Type": "application/json"})
    assert bad.status_code in (400, 422) and "Traceback" not in bad.get_data(as_text=True)


def test_passwords_and_secrets_never_reach_the_audit_log(world):
    cfg, app, root = world
    Api(app.test_client()).c.post("/api/auth/login", json={"username": "ana", "password": "Wrong-secret-123"})
    root.post("/api/auth/password", json={"current_password": PASSWORD, "new_password": "Another-pass-2027x"})
    tok = root.post("/api/admin/api-clients", json={"name": "Switch two", "auth_type": "legacy_token"}).get_json()["result"]["token"]
    conn = db.connect(cfg.database_path)
    dump = " ".join(str(v) for r in conn.execute("SELECT * FROM audit_log") for v in tuple(r))
    for secret in ("Wrong-secret-123", PASSWORD, "Another-pass-2027x", tok):
        assert secret not in dump


def test_webhook_client_does_not_follow_redirects():
    """Found in this audit: urllib followed 3xx, so a public endpoint could bounce the server
    to an internal address after the SSRF check."""
    import urllib.error
    import urllib.request
    from app.services.banks import _NoRedirect
    req = urllib.request.Request("https://hooks.bank.example/amlg", method="POST")
    with pytest.raises(urllib.error.HTTPError):
        _NoRedirect().redirect_request(req, None, 302, "Found", {}, "http://127.0.0.1:8000/api/admin/backup")
