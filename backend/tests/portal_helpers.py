"""Helpers for the suites of the round "three portals": everything runs with the production defaults
(separate portals, bank privacy, optional customer 2FA, staff 2FA, confirmation of every payment)."""
import uuid

from secure_helpers import Clock, Staff, install_clock, raw, secure_app
from test_marketplace import approve

CPW = "Customer-pass-2026"
BISKRA = {"status": "ok", "latitude": 34.8512, "longitude": 5.7283, "accuracy": 25}
ORAN = {"status": "ok", "latitude": 35.6987, "longitude": -0.6349, "accuracy": 25}
DENIED = {"status": "denied"}


def production_app(tmp_path, monkeypatch, **over):
    install_clock(monkeypatch)
    from app.security import limiter
    limiter.reset()
    cfg, app = secure_app(tmp_path, **({"portal_verified_marketplace": True, "portal_auth_every_payment": True, "portal_separation": True,
                                        "bank_privacy": True, "require_customer_2fa": False} | over))
    c = raw(cfg)
    c.execute("INSERT INTO bank(bank_id, name) VALUES ('BANK-A', 'Banque A'), ('BANK-B', 'Banque B')")
    c.close()
    return cfg, app


class Portal:
    """A browser on one of the two customer portals."""

    def __init__(self, client, kind):
        self.c, self.base, self.csrf, self.uid = client, {"buyer": "/api/portal", "seller": "/api/seller"}[kind], None, None
        self.kind = kind

    def _h(self, extra=None):
        return ({"X-CSRF-Token": self.csrf} if self.csrf else {}) | (extra or {})

    def call(self, method, path, json=None, headers=None, **kw):
        url = path if path.startswith("/api/") else self.base + path
        return self.c.open(url, method=method, json=json, headers=self._h(headers), **kw)

    def get(self, path, **kw):
        return self.call("GET", path, **kw)

    def post(self, path, json=None, headers=None):
        return self.call("POST", path, json=json if json is not None else {}, headers=headers)

    def put(self, path, json=None):
        return self.call("PUT", path, json=json)

    def delete(self, path):
        return self.call("DELETE", path)

    def _signed(self, r):
        if r.status_code in (200, 201):
            self.csrf, self.uid = r.get_json()["csrf_token"], r.get_json()["user_id"]
        return r

    def register(self, email, account, **body):
        return self._signed(self.post("/auth/register", {"email": email, "password": CPW, "bank_account_number": account,
                                                         "phone_number": "+213555123456", **body}))

    def login(self, email, password=CPW, **body):
        return self._signed(self.post("/auth/login", {"email": email, "password": password, **body}))

    def step_up(self, password=CPW):
        r = self.post("/auth/step-up", {"password": password})
        assert r.status_code == 200, r.get_json()


def buyer(app, n=1, usual=("Biskra",), **person):
    b = Portal(app.test_client(), "buyer")
    r = b.register(f"buyer{n}@example.dz", f"01234000000{n:02d}", usual_locations=list(usual),
                   person={"first_name": "Amina", "last_name": "Benali", "id_number": f"1099555500{n:02d}", "residence": "Biskra"} | person)
    assert r.status_code == 201, r.get_json()
    return b


def seller(app, n=1, place=None, name=None):
    s = Portal(app.test_client(), "seller")
    r = s.register(f"shop{n}@example.dz", f"05550000000{n:02d}",
                   organization={"tax_id_number": f"NIF77770{n:02d}", "commercial_name": name or f"Boutique {n}", "legal_form": "SARL",
                                 "location": "Biskra"}, **({"shop_location": place} if place else {}))
    assert r.status_code == 201, r.get_json()
    return s


def market(cfg, app, place=None):
    s, b = seller(app, place=place), buyer(app)
    approve(cfg, s.uid, "KYB")
    approve(cfg, b.uid, "KYC")
    return s, b


def product(s, name="Deglet Nour 1kg", price="1200.00", stock=20, **extra):
    r = s.post("/products", {"name": name, "type": "product", "price": price, "stock_quantity": stock, **extra})
    assert r.status_code == 201, r.get_json()
    return r.get_json()


def qr_of(cfg, pid):
    """The text printed in the product's QR code (what a camera reads)."""
    from app.services import qr_lifecycle as qrl
    r = raw(cfg).execute("SELECT token FROM qr_code WHERE product_id = ? AND qr_status = 'active'", (pid,)).fetchone()
    return qrl.payload(r[0]) if r else None


def scan(b, cfg, pid):
    r = b.post("/checkout/sessions", {"qr": qr_of(cfg, pid)})
    assert r.status_code == 201, r.get_json()
    return r.get_json()


def details(session, quantity=1, geo=BISKRA, **extra):
    """Exactly what the New payment page sends: the checkout reference, the quantity and the location report."""
    return {"purpose": "purchase", "payment_method": "qr_code", "qr": session["payload"], "quantity": quantity, "geo": geo, **extra}


def challenge(b, d, device="device-12345678"):
    return b.post("/payments/challenge", d, headers={"X-Device-Id": device})


def pay(b, d, device="device-12345678", key=None, auth=None, password=CPW):
    """Confirm the way the server asks (an account without passkey or 2FA: 'confirm' or 'password')."""
    if auth is None:
        ch = challenge(b, d, device)
        if ch.status_code != 200:
            return ch
        ch = ch.get_json()
        auth = {"challenge_id": ch["challenge_id"], "method": ch["methods"][0]}
        if auth["method"] == "password":
            auth["password"] = password
    return b.post("/payments", {**d, "auth": auth}, headers={"Idempotency-Key": key or uuid.uuid4().hex, "X-Device-Id": device})


def code(r):
    return r.get_json()["error"]["code"]


def staff(app, name="admin1"):
    """One enrolled session per account and application, reused by the test."""
    cache = app.extensions.setdefault("test_staff", {})
    if name not in cache:
        cache[name] = Staff(app.test_client(), name).enrol()
        cache[name].step_up()
    return cache[name]


__all__ = ["raw", "approve"]
