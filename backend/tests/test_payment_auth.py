"""Payment confirmation with passkeys (WebAuthn / FIDO2) and 2FA codes bound to one payment.

Production defaults: mandatory 2FA, verified marketplace, authentication of EVERY payment.
The passkey tests use a software authenticator (a P-256 key in memory) that produces exactly what a
browser sends after the device verified its user. This tests the server's verification; it does
not simulate Face ID or a fingerprint in the application (the application never sees those)."""
import base64
import hashlib
import json
import os
import sqlite3
import struct
import uuid

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from secure_helpers import install_clock, next_code, secure_app
from app.security import limiter
from test_marketplace import approve, checkout, product, raw
from test_portal import Customer


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class SoftAuthenticator:
    """A platform authenticator in software: what Touch ID / Face ID / Windows Hello hand to the browser."""

    def __init__(self, rp_id="localhost", origin="http://localhost"):
        self.rp_id, self.origin = rp_id, origin
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(32)
        self.count = 0

    def _cose(self) -> bytes:
        n = self.key.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})

    def _rp_hash(self, rp_id=None) -> bytes:
        return hashlib.sha256((rp_id or self.rp_id).encode()).digest()

    def create(self, options: dict, uv=True) -> dict:
        cd = json.dumps({"type": "webauthn.create", "challenge": options["publicKey"]["challenge"], "origin": self.origin}).encode()
        flags = 0x01 | (0x04 if uv else 0) | 0x40
        auth = self._rp_hash() + bytes([flags]) + struct.pack(">I", 0) + b"\x00" * 16 + struct.pack(">H", len(self.cred_id)) + \
            self.cred_id + self._cose()
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth})
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64u(cd), "attestationObject": b64u(att), "transports": ["internal"]},
                "clientExtensionResults": {}}

    def get(self, challenge: str, uv=True, origin=None, rp_id=None, bump=1) -> dict:
        self.count += bump
        cd = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin or self.origin}).encode()
        auth = self._rp_hash(rp_id) + bytes([0x01 | (0x04 if uv else 0)]) + struct.pack(">I", self.count)
        sig = self.key.sign(auth + hashlib.sha256(cd).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64u(cd), "authenticatorData": b64u(auth), "signature": b64u(sig), "userHandle": None},
                "clientExtensionResults": {}}


def enrolled(app, cfg, **reg):
    c = Customer(app.test_client())
    r = c.register(**reg)
    assert r.status_code == 201, r.get_json()
    c.uid = r.get_json()["user_id"]
    c.secret = c.post("/api/portal/auth/2fa/setup").get_json()["secret"]
    r = c.post("/api/portal/auth/2fa/enable", json={"code": next_code(c.secret)})
    assert r.status_code == 200
    c.csrf = r.get_json()["csrf_token"]
    return c


@pytest.fixture()
def env(tmp_path, monkeypatch):
    install_clock(monkeypatch)
    limiter.reset()
    cfg, app = secure_app(tmp_path, portal_verified_marketplace=True, portal_auth_every_payment=True)
    m = enrolled(app, cfg, email="shop@example.dz", account="0555000011112", person=None,
                 organization={"tax_id_number": "NIF7777001", "commercial_name": "Boutique Amel", "legal_form": "SARL", "location": "Biskra"})
    b = enrolled(app, cfg)
    approve(cfg, m.uid, "KYB")
    approve(cfg, b.uid, "KYC")
    p = product(m, stock=50)
    yield cfg, app, m, b, p
    limiter.reset()


def details(session, quantity=1):
    return {"purpose": "purchase", "payment_method": "qr_code", "qr": session["payload"], "location": "Biskra", "quantity": quantity}


def challenge(c, d):
    r = c.post("/api/portal/payments/challenge", json=d)
    assert r.status_code == 200, r.get_json()
    return r.get_json()


def pay(c, d, auth, key=None):
    return c.post("/api/portal/payments", json={**d, "auth": auth}, headers={"Idempotency-Key": key or uuid.uuid4().hex})


def test_every_payment_needs_a_bound_confirmation(env):
    cfg, app, m, b, p = env
    s = checkout(b, p["product_id"])
    r = b.post("/api/portal/payments", json=details(s), headers={"Idempotency-Key": uuid.uuid4().hex})
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "payment_auth_required"
    ch = challenge(b, details(s, 2))
    assert ch["methods"] == ["totp"] and ch["publicKey"] is None  # no passkey yet
    assert ch["summary"]["amount"] == 2400.0 and ch["summary"]["quantity"] == 2
    r = pay(b, details(s, 2), {"challenge_id": ch["challenge_id"], "method": "totp", "code": next_code(b.secret)})
    assert r.status_code == 201 and r.get_json()["confirmed_with"] == "totp" and r.get_json()["amount"] == 2400.0
    row = raw(cfg).execute("SELECT used_at, method FROM auth_challenge WHERE challenge_id = ?", (ch["challenge_id"],)).fetchone()
    assert row["used_at"] and row["method"] == "totp"


def test_substitution_replay_expiry_and_foreign_challenges_are_refused(env):
    cfg, app, m, b, p = env
    s = checkout(b, p["product_id"])
    ch = challenge(b, details(s, 1))
    # confirmed 1 unit, tries to pay 5: transaction substitution
    r = pay(b, details(s, 5), {"challenge_id": ch["challenge_id"], "method": "totp", "code": next_code(b.secret)})
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "payment_changed"
    # confirmed for one session, used for another one
    s2 = checkout(b, p["product_id"])
    r = pay(b, details(s2, 1), {"challenge_id": ch["challenge_id"], "method": "totp", "code": next_code(b.secret)})
    assert r.get_json()["error"]["code"] == "payment_changed"
    # another customer cannot use it
    other = enrolled(app, cfg, email="otherbuyer@example.dz", account="0123400000077", idn="109955550077")
    approve(cfg, other.uid, "KYC")
    r = pay(other, details(s, 1), {"challenge_id": ch["challenge_id"], "method": "totp", "code": next_code(other.secret)})
    assert r.status_code in (403, 404)
    # used once, never again (even for a new payment with a new idempotency key)
    assert pay(b, details(s, 1), {"challenge_id": ch["challenge_id"], "method": "totp", "code": next_code(b.secret)}).status_code == 201
    r = pay(b, details(s2, 1), {"challenge_id": ch["challenge_id"], "method": "totp", "code": next_code(b.secret)})
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "challenge_used"
    # expired
    ch2 = challenge(b, details(s2, 1))
    raw(cfg).execute("UPDATE auth_challenge SET expires_at = '2020-01-01T00:00:00Z' WHERE challenge_id = ?", (ch2["challenge_id"],))
    r = pay(b, details(s2, 1), {"challenge_id": ch2["challenge_id"], "method": "totp", "code": next_code(b.secret)})
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "challenge_expired"
    # a wrong code does not pay; the database refuses to re-arm a used challenge
    ch3 = challenge(b, details(s2, 1))
    r = pay(b, details(s2, 1), {"challenge_id": ch3["challenge_id"], "method": "totp", "code": "000000"})
    assert r.status_code == 401
    with pytest.raises(sqlite3.IntegrityError, match="CHALLENGE_USED"):
        raw(cfg).execute("UPDATE auth_challenge SET used_at = NULL WHERE challenge_id = ?", (ch["challenge_id"],))
    assert raw(cfg).execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0] == 1


def test_passkey_registration_needs_step_up_and_user_verification(env):
    cfg, app, m, b, p = env
    r = b.post("/api/portal/passkeys/options")
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "step_up_required"
    assert b.post("/api/portal/auth/step-up", json={"code": next_code(b.secret)}).status_code == 200
    opts = b.post("/api/portal/passkeys/options").get_json()
    pk = opts["publicKey"]
    assert pk["rp"]["id"] == "localhost" and pk["authenticatorSelection"]["userVerification"] == "required"
    dev = SoftAuthenticator()
    # a device that did not verify its user (no Face ID / fingerprint / PIN) is refused
    r = b.post("/api/portal/passkeys", json={"challenge_id": opts["challenge_id"], "credential": dev.create(opts, uv=False)})
    assert r.status_code == 400 and r.get_json()["error"]["code"] == "passkey_invalid"
    opts = b.post("/api/portal/passkeys/options").get_json()
    evil = SoftAuthenticator(origin="https://evil.example")
    assert b.post("/api/portal/passkeys", json={"challenge_id": opts["challenge_id"], "credential": evil.create(opts)}).status_code == 400
    opts = b.post("/api/portal/passkeys/options").get_json()
    r = b.post("/api/portal/passkeys", json={"challenge_id": opts["challenge_id"], "credential": dev.create(opts), "label": "My phone"})
    assert r.status_code == 201, r.get_json()
    assert [x["label"] for x in b.get("/api/portal/passkeys").get_json()["items"]] == ["My phone"]
    # nothing biometric is stored: a credential id, a public key and a counter
    cols = {r[1] for r in raw(cfg).execute("PRAGMA table_info(webauthn_credential)")}
    assert cols == {"credential_id", "principal_type", "principal_id", "public_key", "sign_count", "aaguid", "transports", "label",
                    "backed_up", "created_at", "last_used_at", "revoked_at"}


def _with_passkey(b):
    assert b.post("/api/portal/auth/step-up", json={"code": next_code(b.secret)}).status_code == 200
    dev = SoftAuthenticator()
    opts = b.post("/api/portal/passkeys/options").get_json()
    assert b.post("/api/portal/passkeys", json={"challenge_id": opts["challenge_id"], "credential": dev.create(opts)}).status_code == 201
    return dev


def test_passkey_confirms_a_payment_and_detects_forgery(env):
    cfg, app, m, b, p = env
    dev = _with_passkey(b)
    s = checkout(b, p["product_id"])
    ch = challenge(b, details(s, 3))
    assert set(ch["methods"]) == {"passkey", "totp"} and ch["publicKey"]["userVerification"] == "required"
    c = ch["publicKey"]["challenge"]
    bad = [dev.get(c, uv=False), dev.get(c, origin="https://evil.example"), dev.get(c, rp_id="evil.example"),
           dev.get(b64u(os.urandom(32)))]
    for cred in bad:
        r = pay(b, details(s, 3), {"challenge_id": ch["challenge_id"], "method": "passkey", "credential": cred})
        assert r.status_code == 403 and r.get_json()["error"]["code"] == "passkey_invalid", r.get_json()
    tampered = dev.get(c)
    tampered["response"]["signature"] = b64u(os.urandom(70))
    assert pay(b, details(s, 3), {"challenge_id": ch["challenge_id"], "method": "passkey", "credential": tampered}).status_code == 403
    stranger = SoftAuthenticator()
    r = pay(b, details(s, 3), {"challenge_id": ch["challenge_id"], "method": "passkey", "credential": stranger.get(c)})
    assert r.get_json()["error"]["code"] == "passkey_unknown"
    r = pay(b, details(s, 3), {"challenge_id": ch["challenge_id"], "method": "passkey", "credential": dev.get(c)})
    assert r.status_code == 201 and r.get_json()["confirmed_with"] == "passkey" and r.get_json()["amount"] == 3600.0
    # a cloned authenticator (signature counter going back) is refused
    s2 = checkout(b, p["product_id"])
    ch2 = challenge(b, details(s2, 1))
    r = pay(b, details(s2, 1), {"challenge_id": ch2["challenge_id"], "method": "passkey", "credential": dev.get(ch2["publicKey"]["challenge"], bump=-1)})
    assert r.status_code == 403
    # revoked passkeys no longer work
    assert b.post("/api/portal/auth/step-up", json={"code": next_code(b.secret)}).status_code == 200
    cid = b.get("/api/portal/passkeys").get_json()["items"][0]["id"]
    assert b.post(f"/api/portal/passkeys/{cid}/revoke").status_code == 200
    ch3 = challenge(b, details(s2, 1))
    assert ch3["methods"] == ["totp"]
    r = pay(b, details(s2, 1), {"challenge_id": ch3["challenge_id"], "method": "passkey", "credential": dev.get(ch2["publicKey"]["challenge"])})
    assert r.status_code == 403


def test_no_confirmation_method_means_no_payment_and_brute_force_locks(env):
    cfg, app, m, b, p = env
    s = checkout(b, p["product_id"])
    ch = challenge(b, details(s))
    for _ in range(5):
        pay(b, details(s), {"challenge_id": ch["challenge_id"], "method": "totp", "code": "123456"})
    r = pay(b, details(s), {"challenge_id": ch["challenge_id"], "method": "totp", "code": next_code(b.secret)})
    assert r.status_code == 429  # locked after repeated wrong codes, even with the right one
    assert raw(cfg).execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0] == 0


def test_real_mode_refuses_to_start_without_passkey_domain_or_with_gates_off(tmp_path):
    from app.config import REAL_BANKING_ACK, Config
    base = dict(database_path=str(tmp_path / "x.sqlite3"), mode="real", real_banking_ack=REAL_BANKING_ACK, secret_key="k" * 44,
                cookie_secure=True, require_2fa=True, dual_control=True, force_https=True)
    with pytest.raises(RuntimeError, match="WEBAUTHN"):
        Config.from_env(**base)
    with pytest.raises(RuntimeError, match="VERIFIED_MARKETPLACE"):
        Config.from_env(**base, webauthn_rp_id="pay.example.dz", webauthn_origins=("https://pay.example.dz",),
                        portal_verified_marketplace=False)
    Config.from_env(**base, webauthn_rp_id="pay.example.dz", webauthn_origins=("https://pay.example.dz",))
