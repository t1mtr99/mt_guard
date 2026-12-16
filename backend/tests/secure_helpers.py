"""Helpers for suites that run with production security defaults (mandatory 2FA, dual control)."""
import sqlite3

from conftest import PASSWORD, Api, make_app
from app import db, totp
from app.security import hash_password

STAFF = (("admin1", "admin"), ("admin2", "admin"), ("analyst1", "analyst"), ("analyst2", "analyst"), ("viewer1", "viewer"))


class Staff(Api):
    """Staff client that enrols in TOTP and can answer step-up challenges."""

    def __init__(self, client, username):
        super().__init__(client)
        self.username = username
        self.secret = None
        self._step = None

    def code(self):
        return next_code(self.secret)

    def enrol(self):
        r = self.login(self.username)
        assert r.status_code == 200, r.get_json()
        self.secret = self.post("/api/auth/2fa/setup").get_json()["secret"]
        r = self.post("/api/auth/2fa/enable", json={"code": self.code()})
        assert r.status_code == 200, r.get_json()
        self.csrf = r.get_json()["csrf_token"]
        self.recovery = r.get_json()["recovery_codes"]
        return self

    def step_up(self):
        r = self.post("/api/auth/step-up", json={"code": self.code()})
        assert r.status_code == 200, r.get_json()


class Clock:
    """Each code is accepted once (replay protection), so tests move a shared fake clock
    forward by one 30-second TOTP window before generating the next code."""
    offset = 0


def next_code(secret):
    Clock.offset += 30
    return totp.code_at(secret, totp.current_step())


def install_clock(monkeypatch):
    import time as _time
    real = _time.time
    Clock.offset = 0
    monkeypatch.setattr(totp.time, "time", lambda: real() + Clock.offset)


def secure_app(tmp_path, **overrides):
    cfg, application = make_app(tmp_path, **({"require_2fa": True, "dual_control": True} | overrides))
    conn = db.connect(cfg.database_path)
    for name, role in STAFF:
        conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash) VALUES (?,?,?,?)",
                     (name, name.title(), role, hash_password(PASSWORD)))
    conn.execute("INSERT INTO legal_form(code, label) VALUES ('SARL', 'Société à responsabilité limitée')")
    conn.close()
    return cfg, application


def raw(cfg):
    c = sqlite3.connect(cfg.database_path, isolation_level=None)
    c.row_factory = sqlite3.Row
    return c
