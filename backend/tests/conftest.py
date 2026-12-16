import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import create_app, db  # noqa: E402
from app.config import Config  # noqa: E402
from app.security import hash_password, limiter  # noqa: E402

PASSWORD = "Correct-horse-42"
GENERIC = "Incorrect credentials, or too many attempts. Wait a moment and try again."


def make_app(tmp_path, *, staff_shortcuts=True, **overrides):
    # Legacy suites run with mandatory 2FA and dual control off; the dedicated security
    # suites (test_mfa.py, test_lifecycle.py, test_bank_api.py) use the production defaults.
    # Same pattern for the verified marketplace and per-payment authentication (round
    # "Bank / Seller / Buyer"): the suites written before it keep the previous portal rules;
    # test_marketplace.py and test_payment_auth.py run with the production defaults (both on).
    opts = {"require_2fa": False, "dual_control": False, "portal_daily_amount": 10**12, "portal_daily_count": 10**6,
            "cookie_secure": False, "portal_verified_marketplace": False, "portal_auth_every_payment": False,
            # Round "three portals": the earlier suites use one customer portal for persons and businesses, staff who can
            # open individual records, and (where they test it) mandatory customer 2FA. The new defaults are on in
            # test_portal_separation.py, test_bank_privacy.py, test_step_up.py, test_location_risk.py and test_seller_tools.py.
            "portal_separation": False, "bank_privacy": False,
            # earlier suites scan the fixed (printed) code; test_live_qr.py runs with the default (only the changing code)
            "printed_product_qr": True} | overrides
    opts.setdefault("require_customer_2fa", opts["require_2fa"])
    cfg = Config.from_env(database_path=str(tmp_path / "test.sqlite3"), testing=True, **opts)
    application = create_app(cfg)
    if staff_shortcuts:  # test-only routes under /api/_t/ (see staff_fixtures.py)
        import staff_fixtures
        application.register_blueprint(staff_fixtures.bp)
    return cfg, application


@pytest.fixture()
def app(tmp_path):
    cfg, application = make_app(tmp_path)
    conn = db.connect(cfg.database_path)
    for name, role in (("admin1", "admin"), ("analyst1", "analyst"), ("viewer1", "viewer")):
        conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash) VALUES (?,?,?,?)",
                     (name, name.title(), role, hash_password(PASSWORD)))
    conn.execute("INSERT INTO legal_form(code, label) VALUES ('SARL', 'Société à responsabilité limitée')")
    conn.close()
    limiter.reset()
    yield application
    limiter.reset()


class Api:
    def __init__(self, client):
        self.c = client
        self.csrf = None

    def login(self, username, password=PASSWORD):
        r = self.c.post("/api/auth/login", json={"username": username, "password": password})
        if r.status_code == 200:
            self.csrf = r.get_json()["csrf_token"]
        return r

    def _h(self):
        return {"X-CSRF-Token": self.csrf} if self.csrf else {}

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def post(self, url, json=None, **kw):
        return self.c.post(url, json=json, headers=self._h(), **kw)

    def put(self, url, json=None):
        return self.c.put(url, json=json, headers=self._h())

    def patch(self, url, json=None):
        return self.c.patch(url, json=json, headers=self._h())

    def delete(self, url):
        return self.c.delete(url, headers=self._h())


@pytest.fixture()
def api(app):
    return Api(app.test_client())


@pytest.fixture()
def admin(app):
    a = Api(app.test_client())
    assert a.login("admin1").status_code == 200
    return a


@pytest.fixture()
def analyst(app):
    a = Api(app.test_client())
    assert a.login("analyst1").status_code == 200
    return a


@pytest.fixture()
def viewer(app):
    a = Api(app.test_client())
    assert a.login("viewer1").status_code == 200
    return a


def person(uid, acct, idn, **extra):
    return {"user_id": uid, "bank_account_number": acct, "phone_number": "+213555000000",
            "email": f"{uid.lower()}@example.dz", "usual_locations": ["Biskra"],
            "person": {"first_name": "Amina", "last_name": "Test", "id_number": idn, "residence": "Biskra"}, **extra}


def org(uid, acct, nif, **extra):
    return {"user_id": uid, "bank_account_number": acct,
            "organization": {"tax_id_number": nif, "commercial_name": f"Shop {uid}", "legal_form": "SARL", "location": "Oran"}, **extra}


def add_device(api, device_id, ip="10.0.0.1", location="Alger"):
    """Register a DEVICE (transactions may only reference registered devices)."""
    r = api.post("/api/devices", json={"device_id": device_id, "device_IP": ip, "device_location": location})
    assert r.status_code in (201, 409), r.get_json()
    return device_id
