"""Banks: tenant isolation, OAuth2 client credentials, signed requests, replay protection,
idempotency, least-privilege scopes, secret rotation, webhooks (SSRF-safe, signed)."""
import hashlib
import hmac
import json
import secrets
import time

import pytest

from conftest import PASSWORD, Api, make_app, org, person
from app import db
from app.errors import ApiError
from app.security import hash_password, limiter
from app.services import banks


@pytest.fixture()
def env(tmp_path):
    limiter.reset()
    cfg, app = make_app(tmp_path)  # 2FA/dual control off here: this suite targets the machine API and isolation
    conn = db.connect(cfg.database_path)
    conn.execute("INSERT INTO legal_form(code, label) VALUES ('SARL', 'SARL')")
    conn.execute("INSERT INTO bank(bank_id, name) VALUES ('BANK-A', 'Banque Test A'), ('BANK-B', 'Banque Test B')")
    for name, role, bank in (("root", "admin", None), ("a_admin", "admin", "BANK-A"), ("a_analyst", "analyst", "BANK-A"),
                             ("b_admin", "admin", "BANK-B")):
        conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash, bank_id) VALUES (?,?,?,?,?)",
                     (name, name, role, hash_password(PASSWORD), bank))
    conn.close()
    root = Api(app.test_client())
    root.login("root")
    root.post("/api/users", json=person("PA1", "1000000001", "IDA1", bank_id="BANK-A"))
    root.post("/api/users", json=person("PA2", "1000000002", "IDA2", bank_id="BANK-A"))
    root.post("/api/users", json=person("PB1", "2000000001", "IDB1", bank_id="BANK-B"))
    root.post("/api/users", json=org("OB1", "2000000009", "NIFB1", bank_id="BANK-B"))
    root.post("/api/_t/transactions", json={"transaction_id": "TA", "sender_id": "PA1", "receiver_id": "PA2", "transaction_amount": 100,
                                         "transaction_date": "2026-11-01", "transaction_time": "10:00:00"})
    root.post("/api/_t/transactions", json={"transaction_id": "TB", "sender_id": "PB1", "receiver_id": "OB1", "transaction_amount": 100,
                                         "transaction_date": "2026-11-01", "transaction_time": "10:00:00"})
    root.post("/api/_t/transactions", json={"transaction_id": "TX", "sender_id": "PA1", "receiver_id": "PB1", "transaction_amount": 100,
                                         "transaction_date": "2026-11-01", "transaction_time": "11:00:00"})
    yield cfg, app, root
    limiter.reset()


def login(app, user):
    a = Api(app.test_client())
    assert a.login(user).status_code == 200
    return a


# ---------------------------------------------------------------- tenant isolation

def test_bank_staff_only_see_their_bank(env):
    cfg, app, root = env
    a = login(app, "a_analyst")
    ids = {t["transaction_id"] for t in a.get("/api/transactions").get_json()["items"]}
    assert ids == {"TA", "TX"}
    assert a.get("/api/transactions/TB").status_code == 404           # other bank's transaction does not exist for them
    assert a.get("/api/users/PB1").status_code == 404
    assert {u["user_id"] for u in a.get("/api/users").get_json()["items"]} == {"PA1", "PA2"}
    tx = a.get("/api/transactions/TX").get_json()                    # cross-bank: counterparty masked
    assert tx["receiver"]["external"] and tx["receiver"]["profile"] is None and tx["receiver"]["user_id"] is None
    assert a.get("/api/dashboard").get_json()["error"]["code"] == "platform_only"
    assert a.get("/api/admin/detection-settings").status_code == 200   # reading thresholds is fine
    b = login(app, "b_admin")
    assert b.put("/api/admin/detection-settings", json={}).status_code == 403  # settings:manage is platform-only
    assert {s["username"] for s in b.get("/api/admin/staff").get_json()} == {"b_admin"}
    assert b.post("/api/admin/staff/2/reset-2fa", json={"reason": "x x x"}).status_code == 404
    audit = b.get("/api/admin/audit").get_json()["items"]
    assert all(e["bank_id"] == "BANK-B" for e in audit)


def test_bank_admin_creates_customers_in_own_bank_only(env):
    cfg, app, root = env
    a = login(app, "a_admin")
    r = a.post("/api/users", json=person("PA9", "1000000099", "IDA9", bank_id="BANK-B"))
    assert r.status_code == 201 and r.get_json()["bank_id"] == "BANK-A"
    assert a.post("/api/_t/products", json={"product_id": "X", "name": "x", "price": "1.00"}).status_code == 403


# ---------------------------------------------------------------- OAuth2 + signatures

class BankClient:
    def __init__(self, app, creds):
        self.c = app.test_client()
        self.creds = creds
        self.token = None

    def get_token(self, scope=None):
        body = {"grant_type": "client_credentials", "client_id": self.creds["client_uid"], "client_secret": self.creds["client_secret"]}
        if scope:
            body["scope"] = scope
        r = self.c.post("/api/bank/oauth/token", data=body)
        if r.status_code == 200:
            self.token = r.get_json()["access_token"]
        return r

    def call(self, method, path, body=None, *, nonce=None, ts=None, key=None, secret=None, tamper=False):
        raw = json.dumps(body).encode() if body is not None else b""
        ts = str(int(time.time()) if ts is None else ts)
        nonce = nonce or secrets.token_hex(12)
        msg = f"{ts}.{nonce}.{method}.{path}.{hashlib.sha256(raw).hexdigest()}".encode()
        sig = hmac.new((secret or self.creds["signing_secret"]).encode(), msg, hashlib.sha256).hexdigest()
        h = {"Authorization": f"Bearer {self.token}", "X-AMLG-Timestamp": ts, "X-AMLG-Nonce": nonce,
             "X-AMLG-Signature": "v1=" + sig, "Content-Type": "application/json"}
        if method == "POST":
            h["Idempotency-Key"] = key or secrets.token_hex(8)
        if tamper:
            raw = raw.replace(b"100", b"900")
        return self.c.open(path, method=method, data=raw, headers=h), nonce


@pytest.fixture()
def bank_a(env):
    cfg, app, root = env
    a = login(app, "a_admin")
    r = a.post("/api/admin/api-clients", json={"name": "Core banking A", "scopes": ["transactions:submit", "transactions:read",
                                                                                       "transactions:authorize", "execution:report"]})
    assert r.status_code == 201, r.get_json()
    creds = r.get_json()["result"]
    assert creds["client_secret"] not in json.dumps(a.get("/api/admin/api-clients").get_json())
    bc = BankClient(app, creds)
    assert bc.get_token().status_code == 200
    return cfg, app, a, bc


def submit_body(tid="BK1", amount=100):
    return {"transaction_id": tid, "sender_id": "PA1", "receiver_id": "PA2", "transaction_amount": amount,
            "transaction_date": "2026-11-02", "transaction_time": "09:00:00"}


def test_full_bank_flow_submit_authorize_execute(bank_a):
    cfg, app, a, bc = bank_a
    r, _ = bc.call("POST", "/api/bank/v1/transactions", submit_body())
    assert r.status_code == 201, r.get_json()
    d = r.get_json()
    assert d["decision"] == "APPROVED" and d["lifecycle"] == "approved" and d["can_be_authorized"]
    r, _ = bc.call("POST", "/api/bank/v1/transactions/BK1/authorize", {})
    assert r.get_json()["execution_status"] == "processing"
    r, _ = bc.call("POST", "/api/bank/v1/transactions/BK1/execution", {"outcome": "executed", "reference": "CBS-42"})
    assert r.get_json()["execution_status"] == "executed"
    r, _ = bc.call("GET", "/api/bank/v1/transactions/BK1")
    assert r.get_json()["lifecycle"] == "executed"
    assert a.get("/api/transactions/BK1").get_json()["origin"] == "bank_api"


def test_bank_cannot_touch_other_bank_or_set_status(bank_a):
    cfg, app, a, bc = bank_a
    r, _ = bc.call("GET", "/api/bank/v1/transactions/TB")
    assert r.status_code == 404
    body = submit_body("BK2") | {"sender_id": "PB1", "receiver_id": "OB1"}
    r, _ = bc.call("POST", "/api/bank/v1/transactions", body)
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "forbidden_sender"
    r, _ = bc.call("POST", "/api/bank/v1/transactions", submit_body("BK3") | {"transaction_status": "APPROVED"})
    assert r.status_code == 201 and r.get_json()["decision"] in ("APPROVED", "REVIEW")  # field ignored; detection decides
    # the bank API token is useless on staff endpoints
    assert bc.c.get("/api/transactions", headers={"Authorization": f"Bearer {bc.token}"}).status_code == 401


def test_signature_replay_and_idempotency(bank_a):
    cfg, app, a, bc = bank_a
    r, _ = bc.call("POST", "/api/bank/v1/transactions", submit_body("S1"), secret="wrong-secret")
    assert r.status_code == 401 and r.get_json()["error"]["code"] == "signature_invalid"
    r, _ = bc.call("POST", "/api/bank/v1/transactions", submit_body("S1"), tamper=True)
    assert r.status_code == 401
    r, _ = bc.call("GET", "/api/bank/v1/transactions/TA", ts=int(time.time()) - 3600)
    assert r.json["error"]["code"] == "signature_expired"
    r, nonce = bc.call("GET", "/api/bank/v1/transactions/TA")
    r2, _ = bc.call("GET", "/api/bank/v1/transactions/TA", nonce=nonce)
    assert r2.status_code == 409 and r2.get_json()["error"]["code"] == "replay_detected"
    r1, _ = bc.call("POST", "/api/bank/v1/transactions", submit_body("S2"), key="order-0001")
    r2, _ = bc.call("POST", "/api/bank/v1/transactions", submit_body("S2"), key="order-0001")
    assert r1.status_code == 201 and r2.status_code == 201 and r2.headers.get("Idempotent-Replay") == "true"
    assert r1.get_json() == r2.get_json()
    r3, _ = bc.call("POST", "/api/bank/v1/transactions", submit_body("S3"), key="order-0001")
    assert r3.status_code == 422 and r3.get_json()["error"]["code"] == "idempotency_conflict"


def test_scopes_are_enforced(env):
    cfg, app, root = env
    a = login(app, "a_admin")
    creds = a.post("/api/admin/api-clients", json={"name": "Read only A", "scopes": ["transactions:read"]}).get_json()["result"]
    bc = BankClient(app, creds)
    assert bc.get_token(scope="transactions:submit").get_json()["error"]["code"] == "invalid_scope"
    bc.get_token()
    r, _ = bc.call("POST", "/api/bank/v1/transactions", submit_body("Z1"))
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "insufficient_scope"
    r, _ = bc.call("GET", "/api/bank/v1/transactions/TA")
    assert r.status_code == 200


def test_client_auth_failures_and_rotation(bank_a):
    cfg, app, a, bc = bank_a
    bad = BankClient(app, bc.creds | {"client_secret": "nope"})
    assert bad.get_token().status_code == 401
    cid = a.get("/api/admin/api-clients").get_json()["clients"][0]["client_id"]
    new = a.post(f"/api/admin/api-clients/{cid}/rotate", json={"reason": "quarterly"}).get_json()["result"]
    # old secret still accepted during the 24 h grace period, new one works too
    assert BankClient(app, bc.creds).get_token().status_code == 200
    nb = BankClient(app, bc.creds | new)
    assert nb.get_token().status_code == 200
    r, _ = nb.call("GET", "/api/bank/v1/transactions/TA")
    assert r.status_code == 200
    a.post(f"/api/admin/api-clients/{cid}/revoke")
    r, _ = nb.call("GET", "/api/bank/v1/transactions/TA")
    assert r.status_code == 401


def test_mtls_bound_client_needs_the_certificate(env):
    cfg, app, root = env
    a = login(app, "a_admin")
    creds = a.post("/api/admin/api-clients", json={"name": "mTLS A", "scopes": ["transactions:read"],
                                                   "mtls_fingerprint": "ab" * 32}).get_json()["result"]
    r = BankClient(app, creds).get_token()
    assert r.status_code == 401 and r.get_json()["error"]["code"] == "mtls_required"


def test_webhook_url_is_ssrf_safe_and_signed(env):
    cfg, app, root = env
    for url in ("http://bank.example/h", "https://127.0.0.1/h", "https://10.0.0.5/h", "https://user:pw@bank.example/h",
                "https://localhost/h", "https://169.254.169.254/latest"):
        with pytest.raises(ApiError):
            banks.check_url(url)
    a = login(app, "a_admin")
    r = a.put("/api/admin/banks/BANK-A/webhook", json={"url": "https://hooks.bank-a.example/amlg"})
    assert r.status_code == 200 and r.get_json()["signing_secret"]
    assert a.put("/api/admin/banks/BANK-B/webhook", json={"url": "https://x.example/h"}).status_code == 404
    sig = banks.sign_webhook("s3cret", 1700000000, b'{"a":1}')
    assert sig == "t=1700000000,v1=" + hmac.new(b"s3cret", b'1700000000.{"a":1}', hashlib.sha256).hexdigest()


def test_bank_device_identifier_is_namespaced_and_registered(bank_a):
    cfg, app, a, bc = bank_a
    body = submit_body("DV1") | {"device_id": "atm-7", "ip": "192.0.2.70", "transaction_location": "Biskra"}
    r, _ = bc.call("POST", "/api/bank/v1/transactions", body)
    assert r.status_code == 201, r.get_json()
    r, _ = bc.call("POST", "/api/bank/v1/transactions", submit_body("DV2") | {"device_id": "atm-7", "transaction_time": "09:05:00"})
    assert r.status_code == 201, r.get_json()
    conn = db.connect(cfg.database_path)
    rows = conn.execute('SELECT device_id, device_ref FROM "transaction" WHERE transaction_id IN (\'DV1\',\'DV2\')').fetchall()
    assert {r[1] for r in rows} == {"BANK-A:atm-7"} and len({r[0] for r in rows}) == 1 and rows[0][0] is not None
    assert tuple(conn.execute("SELECT device_IP, device_location FROM device WHERE device_id = ?", (rows[0][0],)).fetchone()) == ("192.0.2.70", "Biskra")
    conn.close()
