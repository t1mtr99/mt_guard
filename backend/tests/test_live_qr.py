"""The product QR code on screen: new every 120 seconds and after every purchase; the previous one is refused.
Production defaults: only the changing code is accepted."""
import pytest

from app.services import qr_lifecycle as qrl
from portal_helpers import Clock, approve, buyer, code, details, market, pay, product, production_app, qr_of, raw


@pytest.fixture()
def env(tmp_path, monkeypatch):
    cfg, app = production_app(tmp_path, monkeypatch, staff_shortcuts=False, printed_product_qr=False)
    s, b = market(cfg, app)
    return cfg, app, s, b, product(s)["product_id"]


def live(cfg, pid):
    c = raw(cfg)
    try:
        return qrl.live_payload(c, pid, cfg.live_qr_seconds)["payload"]
    finally:
        c.close()


def opened(b, qr):
    return b.post("/checkout/sessions", {"qr": qr})


def test_default_is_120_seconds(env):
    cfg, *_ = env
    assert cfg.live_qr_seconds == 120


def test_code_dies_after_120_seconds(env):
    cfg, app, s, b, pid = env
    old = live(cfg, pid)
    assert b.post("/qr/resolve", {"qr": old}).get_json()["product"]["product_id"] == pid
    Clock.offset += 119
    session = opened(b, old)
    assert session.status_code == 201
    Clock.offset += 12  # 120 s + the 10 s grace
    r = opened(b, old)
    assert r.status_code == 410 and code(r) == "qr_changed"
    assert opened(b, live(cfg, pid)).status_code == 201
    assert pay(b, details(session.get_json())).status_code == 201  # scanned in time: the purchase goes on


def test_code_changes_after_every_purchase(env):
    cfg, app, s, b, pid = env
    b2 = buyer(app, 2)
    approve(cfg, b2.uid, "KYC")
    shown = live(cfg, pid)
    first, second = opened(b, shown).get_json(), opened(b2, shown).get_json()
    assert pay(b, details(first)).status_code == 201
    assert code(opened(b2, shown)) == "qr_changed"          # the photographed code is dead at once
    assert pay(b2, details(second)).status_code == 201      # a customer already at the checkout is not disturbed
    assert opened(b, live(cfg, pid)).status_code == 201


def test_screen_is_told_when_the_code_changes(env):
    cfg, app, s, b, pid = env
    url = f"/products/{pid}/qr/live"
    r = s.get(url)
    j = r.get_json()
    assert j["changed"] and j["seconds"] == 120 and j["sale"] == 0 and j["image"].startswith("data:image/png;base64,")
    assert r.headers["Cache-Control"] == "no-store"
    assert s.get(url + "?sale=0").get_json() == {"changed": False}
    assert pay(b, details(opened(b, live(cfg, pid)).get_json())).status_code == 201
    j2 = s.get(url + "?sale=0").get_json()
    assert j2["changed"] and j2["sale"] == 1 and j2["image"] != j["image"]
    assert b.get(f"/catalog/{pid}/qr/live").get_json()["sale"] == 1


def test_altered_and_fixed_codes_are_refused(env):
    cfg, app, s, b, pid = env
    good = live(cfg, pid)
    prefix, until, sale, sig = good.rsplit(".", 3)
    for bad in (f"{prefix}.{int(until) + 9999}.{sale}.{sig}", f"{prefix}.{until}.{int(sale) + 1}.{sig}", good[:-1], "AMLG-L:x.1.1.y"):
        assert opened(b, bad).status_code == 422, bad
    assert code(opened(b, qr_of(cfg, pid))) == "qr_changed"  # the fixed code of a printed label
    ref = raw(cfg).execute("SELECT qr_code_id FROM qr_code WHERE product_id = ?", (pid,)).fetchone()[0]
    assert code(b.post("/qr/resolve", {"qr": ref})) == "qr_changed"
    assert code(s.get(f"/products/{pid}/qr.png")) == "qr_live_only" == code(s.get(f"/products/{pid}/label.pdf"))


def test_other_sellers_and_sold_out_products_have_no_live_code(env):
    from portal_helpers import seller
    cfg, app, s, b, _ = env
    pid = product(s, name="Last one", stock=1)["product_id"]
    other = seller(app, 2)
    assert other.get(f"/products/{pid}/qr/live").status_code in (403, 404)
    shown = live(cfg, pid)
    c = raw(cfg)
    c.execute("UPDATE product_service SET stock_quantity = 0 WHERE product_id = ?", (pid,))
    qrl.reconcile(c, cfg.timezone, product_id=pid)
    assert opened(b, shown).status_code == 410
    assert code(s.get(f"/products/{pid}/qr/live?sale=0")) == "qr_not_active"


def test_printed_labels_can_be_allowed(tmp_path, monkeypatch):
    cfg, app = production_app(tmp_path, monkeypatch, printed_product_qr=True)
    s, b = market(cfg, app)
    pid = product(s)["product_id"]
    assert opened(b, qr_of(cfg, pid)).status_code == 201 and opened(b, live(cfg, pid)).status_code == 201
    assert s.get(f"/products/{pid}/label.pdf").status_code == 200
