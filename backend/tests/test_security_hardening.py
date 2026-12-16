"""December 2026 follow-up: S4 DNS rebinding, HTTPS enforcement, database-backed 2FA lockout,
backups (checksum, retention, real restore). Isolated temporary databases, fictional data."""
import socket
import ssl

import pytest

from conftest import Api, make_app
from app import db
from app.errors import ApiError
from app.services import banks, ops
from secure_helpers import Staff, install_clock, secure_app


# ---------------------------------------------------------------- S4: DNS rebinding

def _fake_dns(monkeypatch, answers):
    calls = []

    def getaddrinfo(host, port, *a, **k):
        calls.append(host)
        ips = answers[min(len(calls), len(answers)) - 1]
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    return calls


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
                                "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "192.0.2.10", "240.0.0.1"])
def test_non_public_answers_are_refused(monkeypatch, ip):
    _fake_dns(monkeypatch, [[ip]])
    with pytest.raises(ApiError):
        banks.check_url("https://hooks.bank.example/amlg")


def test_one_internal_answer_among_public_ones_is_refused(monkeypatch):
    _fake_dns(monkeypatch, [["93.184.216.34", "127.0.0.1"]])
    with pytest.raises(ApiError):
        banks.check_url("https://hooks.bank.example/amlg")


def test_connection_goes_to_the_validated_address_not_a_second_lookup(monkeypatch):
    """Rebinding: the first DNS answer is public, a second lookup would return 127.0.0.1.
    The client must connect to the address it validated and never resolve again."""
    calls = _fake_dns(monkeypatch, [["93.184.216.34"], ["127.0.0.1"]])
    connected = {}

    class Stop(Exception):
        pass

    def create_connection(addr, timeout=None, *a, **k):
        connected["addr"] = addr
        raise Stop()
    monkeypatch.setattr(socket, "create_connection", create_connection)
    with pytest.raises(Stop):
        banks.post_pinned("https://hooks.bank.example/amlg", b"{}", {"Content-Type": "application/json"})
    assert connected["addr"] == ("93.184.216.34", 443) and calls == ["hooks.bank.example"]


def test_tls_still_verifies_the_hostname(monkeypatch):
    _fake_dns(monkeypatch, [["93.184.216.34"]])
    seen = {}

    class Ctx(ssl.SSLContext):
        pass
    ctx = ssl.create_default_context()

    def wrap(sock, server_hostname=None, **k):
        seen["sni"] = server_hostname
        raise ssl.SSLCertVerificationError("test")
    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=None, *a, **k: socket.socket())
    monkeypatch.setattr(ctx, "wrap_socket", wrap)
    with pytest.raises(ssl.SSLError):
        banks.post_pinned("https://hooks.bank.example/amlg", b"{}", {}, context=ctx)
    assert seen["sni"] == "hooks.bank.example" and ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED


def test_redirect_answer_is_a_failed_delivery(monkeypatch):
    _fake_dns(monkeypatch, [["93.184.216.34"]])

    class Resp:
        status = 302

    class FakeConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            pass

        def getresponse(self):
            return Resp()

        def close(self):
            pass
    monkeypatch.setattr(banks, "_PinnedHTTPSConnection", FakeConn)
    with pytest.raises(RuntimeError, match="redirects are not followed"):
        banks.post_pinned("https://hooks.bank.example/amlg", b"{}", {})


@pytest.mark.parametrize("url", ["http://hooks.bank.example/x", "https://user:pw@hooks.bank.example/", "https://localhost/x",
                                 "https://svc.internal/x", "https://printer.local/x", "https://router.home.arpa/x",
                                 "https://hooks.bank.example:99999/x"])
def test_bad_webhook_urls(url):
    with pytest.raises(ApiError):
        banks.check_url(url, resolve=False)


# ---------------------------------------------------------------- HTTPS

def test_force_https_redirects_and_sets_hsts(tmp_path):
    cfg, app = make_app(tmp_path, force_https=True, cookie_secure=True)
    c = app.test_client()
    r = c.get("/api/auth/me")
    assert r.status_code == 308 and r.headers["Location"].startswith("https://")
    assert c.post("/api/auth/login", json={}).status_code == 400
    assert c.get("/api/health").status_code == 200  # load balancer health checks stay on http
    r = c.get("/api/auth/me", base_url="https://localhost")
    assert r.status_code == 401 and "max-age=31536000" in r.headers["Strict-Transport-Security"]


def test_forwarded_proto_is_ignored_without_trusted_proxies(tmp_path):
    cfg, app = make_app(tmp_path, force_https=True, trusted_proxies=0)
    r = app.test_client().get("/api/auth/me", headers={"X-Forwarded-Proto": "https"})
    assert r.status_code == 308  # a client cannot claim HTTPS


def test_forwarded_proto_is_honoured_behind_one_trusted_proxy(tmp_path):
    cfg, app = make_app(tmp_path, force_https=True, trusted_proxies=1)
    r = app.test_client().get("/api/auth/me", headers={"X-Forwarded-Proto": "https", "X-Forwarded-For": "203.0.113.9"})
    assert r.status_code == 401


def test_real_mode_requires_https(tmp_path):
    from app.config import REAL_BANKING_ACK, Config
    with pytest.raises(RuntimeError, match="AMLG_FORCE_HTTPS"):
        Config.from_env(database_path=str(tmp_path / "x.db"), mode="real", real_banking_ack=REAL_BANKING_ACK,
                        secret_key="k" * 43, cookie_secure=True)


def test_session_cookie_flags(tmp_path):
    cfg, app = make_app(tmp_path, cookie_secure=True)
    from app.security import hash_password
    from conftest import PASSWORD
    c = db.connect(cfg.database_path)
    c.execute("INSERT INTO staff_account(username, full_name, role, password_hash) VALUES ('adm','A','admin',?)", (hash_password(PASSWORD),))
    c.close()
    r = app.test_client().post("/api/auth/login", json={"username": "adm", "password": PASSWORD}, base_url="https://localhost")
    cookie = r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=Strict" in cookie and cookie.startswith("__Host-")


# ---------------------------------------------------------------- 2FA lockout (database-backed)

def test_two_factor_lockout_survives_a_restart(tmp_path, monkeypatch):
    install_clock(monkeypatch)
    cfg, app = secure_app(tmp_path)
    s = Staff(app.test_client(), "admin1").enrol()
    conn = db.connect(cfg.database_path)
    s.account_id = conn.execute("SELECT account_id FROM staff_account WHERE username = 'admin1'").fetchone()[0]
    from app.services import mfa
    for _ in range(mfa.MFA_LOCK_FAILURES):
        assert mfa.verify(conn, "staff", s.account_id, "000000") is False
    with pytest.raises(ApiError) as e:
        mfa.verify(conn, "staff", s.account_id, s.code())
    assert e.value.code == "mfa_locked"
    # "restart": a new app on the same database still refuses (the in-memory limiter is gone)
    from app import create_app
    from app.security import limiter
    limiter.reset()
    app2 = create_app(cfg)
    with app2.app_context():
        with pytest.raises(ApiError):
            mfa.verify(conn, "staff", s.account_id, s.code())


# ---------------------------------------------------------------- backups

def test_backup_checksum_retention_and_real_restore(tmp_path):
    cfg, app = make_app(tmp_path, backup_keep=2)
    c = db.connect(cfg.database_path)
    paths = [ops.backup(c, cfg, str(tmp_path / "bk")) for _ in range(3)]
    left = sorted(p.name for p in (tmp_path / "bk").glob("amlg-*.sqlite3"))
    assert left == sorted(p.name for p in paths[1:])  # retention kept the 2 newest
    assert all((tmp_path / "bk" / (n + ".sha256")).exists() for n in left)
    from app import fileperm
    for target in (tmp_path / "bk", paths[-1], paths[-1].with_name(paths[-1].name + ".sha256")):
        ok, detail = fileperm.is_private(target)  # mode bits on POSIX, real ACL on Windows
        assert ok, f"{target}: {detail}"
    if not fileperm.IS_WINDOWS:
        assert oct((tmp_path / "bk").stat().st_mode)[-3:] == "700" and oct(paths[-1].stat().st_mode)[-3:] == "600"
    r = ops.restore_test(str(paths[-1]))
    assert r["ok"] and r["checksum"] == "ok" and r["restored_copy"] == "ok" and r["restored_private"]
    with open(paths[-1], "r+b") as f:  # corrupt one byte in the middle
        f.seek(2000)
        b = f.read(1)
        f.seek(2000)
        f.write(bytes([b[0] ^ 0xFF]))
    r = ops.restore_test(str(paths[-1]))
    assert not r["ok"] and r["checksum"] == "MISMATCH"
    c.close()


def test_backup_job_records_its_run(tmp_path):
    cfg, app = make_app(tmp_path, backup_dir=str(tmp_path / "bk"))
    from app.services import jobs
    c = db.connect(cfg.database_path)
    r = jobs.backup(c, cfg)
    assert r["ok"] and r["result"]["checksum"] == "ok"
    st = {j["job"]: j for j in jobs.status(c)}
    assert st["backup"]["ok"] == 1 and st["backup"]["last_success"]
    c.close()


def test_system_page_shows_jobs_and_qr_counts(tmp_path):
    cfg, app = make_app(tmp_path)
    from app.security import hash_password
    from conftest import PASSWORD
    c = db.connect(cfg.database_path)
    c.execute("INSERT INTO staff_account(username, full_name, role, password_hash) VALUES ('adm','A','admin',?)", (hash_password(PASSWORD),))
    c.close()
    a = Api(app.test_client())
    a.login("adm")
    s = a.get("/api/admin/system").get_json()
    assert "jobs" in s and "qr_active" in s["counts"] and s["security"]["force_https"] is False
