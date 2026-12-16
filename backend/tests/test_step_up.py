"""Risk-based confirmation of payments for accounts without 2FA or passkey."""
import re

import pytest

from portal_helpers import (BISKRA, CPW, challenge, code, details, market, pay, product, production_app, raw, scan)
from app.services import notify


@pytest.fixture()
def env(tmp_path, monkeypatch):
    cfg, app = production_app(tmp_path, monkeypatch)
    s, b = market(cfg, app)
    return cfg, app, s, b, product(s, stock=500)


def test_ordinary_payment_needs_only_an_explicit_confirmation(env):
    cfg, app, s, b, p = env
    sess = scan(b, cfg, p["product_id"])
    ch = challenge(b, details(sess, 2)).get_json()
    assert ch["methods"] == ["confirm"] and ch["step_up"] == {"required": False, "reasons": []} and not ch["will_be_held"]
    r = pay(b, details(sess, 2))
    assert r.status_code == 201 and r.get_json()["status"] == "APPROVED" and r.get_json()["confirmed_with"] == "confirm"
    # but never without the server's challenge
    s2 = scan(b, cfg, p["product_id"])
    assert code(b.post("/payments", details(s2), headers={"Idempotency-Key": "k" * 20})) == "payment_auth_required"


def test_high_value_needs_more_and_a_password_alone_is_held_for_review(env):
    cfg, app, s, b, p = env
    sess = scan(b, cfg, p["product_id"])
    d = details(sess, 45)  # 54 000 DZD
    ch = challenge(b, d).get_json()
    assert ch["methods"] == ["password"] and "high_value" in ch["step_up"]["reasons"] and ch["will_be_held"]
    assert pay(b, d, auth={"challenge_id": ch["challenge_id"], "method": "confirm"}).status_code == 403  # no downgrade
    r = pay(b, d, auth={"challenge_id": ch["challenge_id"], "method": "password", "password": "Wrong-password-1"})
    assert r.status_code == 401
    r = pay(b, d, auth={"challenge_id": ch["challenge_id"], "method": "password", "password": CPW})
    assert r.status_code == 201 and r.get_json()["status"] == "REVIEW" and r.get_json()["receipt_id"] is None
    c = raw(cfg)
    assert c.execute("SELECT stock_quantity FROM product_service").fetchone()[0] == 500  # nothing left the stock
    assert c.execute("SELECT COUNT(*) FROM receipt").fetchone()[0] == 0
    sig = c.execute("SELECT * FROM transaction_risk_signal").fetchone()
    assert sig["step_up_required"] == 1 and sig["step_up_method"] == "password"
    assert "password only" in c.execute('SELECT status_reason FROM "transaction"').fetchone()[0]
    assert c.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'portal.payment_step_up'").fetchone()[0] >= 1


def test_wrong_answers_lock_the_challenge(env):
    cfg, app, s, b, p = env
    sess = scan(b, cfg, p["product_id"])
    d = details(sess, 45)
    ch = challenge(b, d).get_json()
    from app.security import limiter
    for _ in range(5):
        limiter.reset()  # the per-account limiter is not what is tested here
        assert pay(b, d, auth={"challenge_id": ch["challenge_id"], "method": "password", "password": "nope"}).status_code == 401
    limiter.reset()
    r = pay(b, d, auth={"challenge_id": ch["challenge_id"], "method": "password", "password": CPW})
    assert r.status_code == 403 and code(r) == "challenge_locked"
    # even a small payment now needs a stronger confirmation
    s2 = scan(b, cfg, p["product_id"])
    assert challenge(b, details(s2)).get_json()["step_up"]["reasons"] == ["failed_attempts"]


def test_challenge_is_single_use_bound_and_expires(env):
    cfg, app, s, b, p = env
    s1, s2 = scan(b, cfg, p["product_id"]), scan(b, cfg, p["product_id"])
    ch = challenge(b, details(s1, 1)).get_json()
    auth = {"challenge_id": ch["challenge_id"], "method": "confirm"}
    assert code(pay(b, details(s1, 9), auth=auth)) == "payment_changed"
    assert pay(b, details(s1, 1), auth=auth).status_code == 201
    assert code(pay(b, details(s2, 1), auth=auth)) == "challenge_used"
    ch = challenge(b, details(s2, 1)).get_json()
    raw(cfg).execute("UPDATE auth_challenge SET expires_at = '2020-01-01T00:00:00Z' WHERE used_at IS NULL")
    assert code(pay(b, details(s2, 1), auth={"challenge_id": ch["challenge_id"], "method": "confirm"})) == "challenge_expired"


def test_a_payment_that_becomes_risky_after_the_challenge_is_confirmed_again(env):
    """A clean report at the challenge cannot be swapped for a suspicious one at payment."""
    cfg, app, s, b, p = env
    sess = scan(b, cfg, p["product_id"])
    ch = challenge(b, details(sess)).get_json()
    assert ch["methods"] == ["confirm"]
    fake = {"status": "ok", "latitude": 35.0, "longitude": 5.0, "accuracy": 0}
    r = pay(b, details(sess, geo=fake), auth={"challenge_id": ch["challenge_id"], "method": "confirm"})
    assert r.status_code == 409 and code(r) == "confirmation_changed"
    assert raw(cfg).execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0] == 0


def test_new_device_needs_a_stronger_confirmation(env):
    cfg, app, s, b, p = env
    assert pay(b, details(scan(b, cfg, p["product_id"]))).status_code == 201
    sess = scan(b, cfg, p["product_id"])
    ch = challenge(b, details(sess), device="other-device-99").get_json()
    assert ch["step_up"]["reasons"] == ["new_device"] and ch["methods"] == ["password"] and not ch["will_be_held"]
    assert challenge(b, details(sess)).get_json()["methods"] == ["confirm"]
    # the password settles it: a small payment from a new browser is not held
    assert pay(b, details(sess), device="other-device-99").get_json()["status"] == "APPROVED"


def test_email_code_when_mail_is_configured(tmp_path, monkeypatch):
    cfg, app = production_app(tmp_path, monkeypatch, smtp_host="mail.invalid", smtp_from="bank@example.dz")
    s, b = market(cfg, app)
    p = product(s, stock=500)
    sent = []
    monkeypatch.setattr(notify, "_send", lambda c, row: sent.append(row))
    sess = scan(b, cfg, p["product_id"])
    d = details(sess, 45)
    ch = challenge(b, d).get_json()
    assert ch["methods"] == ["email_code"] and ch["sent_to"] == "b•••@example.dz" and not ch["will_be_held"]
    assert sent[0]["to_address"] == "buyer1@example.dz"
    otp = re.search(r"Code: (\d{6})", sent[0]["body"]).group(1)
    # the code exists only in the message: not in the answer, the outbox, the audit log or the challenge
    dump = "".join(str(tuple(r)) for t in ("email_outbox", "audit_log", "payment_step_up", "auth_challenge", "notification")
                   for r in raw(cfg).execute(f"SELECT * FROM {t}"))
    assert otp not in dump and otp not in str(ch)
    wrong = "000000" if otp != "000000" else "111111"
    assert pay(b, d, auth={"challenge_id": ch["challenge_id"], "method": "email_code", "code": wrong}).status_code == 401
    r = pay(b, d, auth={"challenge_id": ch["challenge_id"], "method": "email_code", "code": otp})
    assert r.status_code == 201 and r.get_json()["status"] == "APPROVED"
    # mail server down: falls back to the password, and the payment is held
    monkeypatch.setattr(notify, "_send", lambda c, row: (_ for _ in ()).throw(OSError("down")))
    assert challenge(b, details(scan(b, cfg, p["product_id"]), 45)).get_json()["methods"] == ["password"]


def test_secrets_never_reach_logs_or_errors(env):
    cfg, app, s, b, p = env
    sess = scan(b, cfg, p["product_id"])
    r = pay(b, details(sess, 45))
    assert r.status_code == 201
    c = raw(cfg)
    log = "".join(str(tuple(r)) for r in c.execute("SELECT * FROM audit_log"))
    assert CPW not in log and b.csrf not in log and str(BISKRA["latitude"]) not in log
