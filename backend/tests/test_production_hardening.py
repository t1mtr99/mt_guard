"""P2: key management, external audit copies (file + syslog over TLS), trusted proxies, HTTPS/HSTS,
scheduled-job locks, monitoring and alerts. Everything runs locally (temporary TLS servers)."""
import datetime as dt
import http.server
import json
import socket
import ssl
import threading
from pathlib import Path

import pytest

from app import crypto, db, fileperm
from app.config import REAL_BANKING_ACK, Config
from app.services import audit_export, jobs, keys
from conftest import Api, make_app


# ---------------------------------------------------------------- helpers
def _certs(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import ipaddress
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                       key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(2)
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    (tmp_path / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "srv.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(tmp_path / "ca.pem"), str(tmp_path / "srv.pem")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Syslog:
    """Minimal RFC 5425 receiver (TLS, octet-counted frames)."""

    def __init__(self, certfile):
        self.frames, self.port = [], _free_port()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile)
        self.sock = ctx.wrap_socket(socket.create_server(("127.0.0.1", self.port)), server_side=True)
        self.t = threading.Thread(target=self._serve, daemon=True)
        self.t.start()

    def _serve(self):
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        buf = b""
        with conn:
            while True:
                try:
                    chunk = conn.recv(65536)
                except (ssl.SSLError, OSError):
                    break  # peer closed without a TLS close_notify
                if not chunk:
                    break
                buf += chunk
        while buf:
            n, _, rest = buf.partition(b" ")
            self.frames.append(rest[:int(n)].decode())
            buf = rest[int(n):]

    def close(self):
        self.t.join(timeout=10)
        self.sock.close()


def _staff_with_totp(app):
    conn = db.connect(app.config["AMLG"].database_path)
    from app.security import hash_password
    conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash) VALUES ('keyadmin','K','admin',?)", (hash_password("Pass-word-2026-x"),))
    pid = str(conn.execute("SELECT account_id FROM staff_account WHERE username='keyadmin'").fetchone()[0])
    conn.execute("INSERT INTO mfa_factor(principal_type, principal_id, secret_enc, enabled, created_at) VALUES ('staff',?,?,1,'2026-01-01T00:00:00Z')",
                 (pid, crypto.encrypt("JBSWY3DPEHPK3PXP", "totp", f"staff:{pid}")))
    return conn


# ---------------------------------------------------------------- 1. keys
def test_key_moved_out_of_the_database_folder_and_verified(tmp_path):
    cfg, app = make_app(tmp_path)
    conn = _staff_with_totp(app)
    st = keys.status(cfg)
    assert st["source"] == "file-next-to-db" and st["outside_database_folder"] is False and st["private"] is True
    before = keys.verify_all(conn)
    assert before["ok"] and before["encrypted_values_checked"] == 1
    target = tmp_path / "secrets" / "amlg.key"
    r = keys.move(conn, cfg, str(target), env_file=str(tmp_path / "secrets" / "amlg.env"))
    assert r["ok"] and r["private"] and r["fingerprint_matches"] and r["verification"]["decrypt_failures"] == []
    assert r["env_file"]["private"] and "AMLG_SECRET_KEY=" in (tmp_path / "secrets" / "amlg.env").read_text()
    assert (Path(cfg.database_path).parent / "secret.key").exists()  # the old copy is never deleted automatically
    conn.close()
    # restart with the new location: the existing encrypted data still decrypts
    cfg2, app2 = make_app(tmp_path, secret_key_file=str(target))
    c2 = db.connect(cfg2.database_path)
    assert keys.status(cfg2)["source"] == "file" and keys.status(cfg2)["outside_database_folder"] is True
    assert keys.verify_all(c2)["ok"]
    c2.close()


def test_no_new_key_is_generated_when_data_depends_on_the_old_one(tmp_path):
    cfg, app = make_app(tmp_path)
    _staff_with_totp(app).close()
    (Path(cfg.database_path).parent / "secret.key").rename(tmp_path / "elsewhere.key")
    with pytest.raises(RuntimeError, match="NOT generated"):
        db.open_database(cfg)


def test_real_mode_refuses_a_key_file_inside_the_database_folder(tmp_path):
    with pytest.raises(RuntimeError, match="outside|not be in the database folder"):
        Config.from_env(database_path=str(tmp_path / "d" / "x.sqlite3"), mode="real", real_banking_ack=REAL_BANKING_ACK,
                        secret_key_file=str(tmp_path / "d" / "k.key"), force_https=True, cookie_secure=True)


# ---------------------------------------------------------------- 2. external audit log
def test_audit_file_export_is_encrypted_complete_and_verifiable(tmp_path):
    cfg, app = make_app(tmp_path, audit_file=str(tmp_path / "ext" / "audit.jsonl"))
    a = Api(app.test_client())
    conn = _staff_with_totp(app)
    from app.security import write_audit, iso, now_utc
    write_audit(conn, {"account_id": None, "username": "amina.secret@example.dz", "action": "test.event", "entity": None,
                       "entity_id": None, "details": json.dumps({"nin": "109900001234"}), "ip": "203.0.113.7",
                       "created_at": iso(now_utc()), "actor_type": "staff", "bank_id": None})
    r = jobs.audit_export(conn, cfg)
    assert r["ok"], r
    raw = (tmp_path / "ext" / "audit.jsonl").read_text()
    assert "amina.secret" not in raw and "109900001234" not in raw and "203.0.113.7" not in raw  # no personal data in clear
    assert fileperm.is_private(tmp_path / "ext" / "audit.jsonl")[0]
    v = audit_export.verify_file(conn, str(tmp_path / "ext" / "audit.jsonl"))
    total = conn.execute("SELECT COUNT(*) FROM audit_log WHERE entry_hash IS NOT NULL").fetchone()[0]
    assert v["ok"] and v["lines"] == total
    st = audit_export.status(conn, cfg)["sinks"]["file"]
    assert st["pending_entries"] == 0 and st["last_error"] is None
    # a second run sends nothing twice; a modified line is detected
    assert jobs.audit_export(conn, cfg)["result"]["file"]["sent"] == 0
    lines = raw.splitlines()
    o = json.loads(lines[-1])
    o["entry_hash"] = "0" * 64
    (tmp_path / "tampered.jsonl").write_text("\n".join(lines[:-1] + [json.dumps(o)]) + "\n")
    assert not audit_export.verify_file(conn, str(tmp_path / "tampered.jsonl"))["ok"]
    conn.close()
    _ = a


def test_audit_syslog_over_tls_delivery_retry_and_alert(tmp_path, monkeypatch):
    ca, srv = _certs(tmp_path)
    dead = _free_port()
    cfg, app = make_app(tmp_path, audit_syslog=f"localhost:{dead}", audit_syslog_ca=ca, alert_webhook="https://alerts.example/hook")
    conn = _staff_with_totp(app)
    sent_alerts = []
    from app.services import banks
    monkeypatch.setattr(banks, "post_pinned", lambda url, body, headers, timeout=10: sent_alerts.append(json.loads(body)) or 200)
    monkeypatch.setattr(jobs.time, "sleep", lambda s: None)
    r = jobs.audit_export(conn, cfg)   # server down: recorded, alerted, nothing lost
    assert not r["ok"] and sent_alerts and sent_alerts[0]["job"] == "audit_export"
    assert audit_export.status(conn, cfg)["sinks"]["syslog"]["last_error"]
    server = _Syslog(srv)
    cfg_up = Config(**{**cfg.__dict__, "audit_syslog": f"localhost:{server.port}"})
    r = jobs.audit_export(conn, cfg_up)
    server.close()
    assert r["ok"], r
    total = conn.execute("SELECT COUNT(*) FROM audit_log WHERE entry_hash IS NOT NULL").fetchone()[0]
    assert len(server.frames) == r["result"]["syslog"]["sent"] >= total - 1
    first = server.frames[0]
    assert first.startswith("<110>1 ") and " amlg - audit - " in first
    entry = audit_export.decode_line(first.split(" audit - ", 1)[1])
    assert entry["audit_id"] >= 1
    conn.close()


def test_audit_syslog_refuses_an_untrusted_certificate(tmp_path):
    _, srv = _certs(tmp_path)
    server = _Syslog(srv)
    cfg, app = make_app(tmp_path, audit_syslog=f"localhost:{server.port}")  # system CAs only: the test CA is not trusted
    conn = _staff_with_totp(app)
    with pytest.raises(RuntimeError, match="audit export failed"):
        audit_export.ship(conn, cfg)
    server.sock.close()
    conn.close()


# ---------------------------------------------------------------- 3. trusted proxies
def test_forwarded_headers_only_from_listed_proxies(tmp_path):
    from app.security import limiter
    limiter.reset()
    cfg, app = make_app(tmp_path, trusted_proxy_ips=("10.0.0.0/24",))
    c = app.test_client()
    seen = []

    @app.get("/api/_whoami")
    def _whoami():
        from flask import request
        seen.append((request.remote_addr, request.scheme))
        return {"ok": True}
    app.view_functions["_whoami"] = _whoami
    c.get("/api/_whoami", headers={"X-Forwarded-For": "6.6.6.6", "X-Forwarded-Proto": "https"})            # direct: ignored
    c.get("/api/_whoami", headers={"X-Forwarded-For": "6.6.6.6, 1.2.3.4", "X-Forwarded-Proto": "https"},
          environ_base={"REMOTE_ADDR": "10.0.0.5"})                                                        # via proxy
    c.get("/api/_whoami", headers={"X-Forwarded-For": "1.2.3.4, 10.0.0.7"}, environ_base={"REMOTE_ADDR": "10.0.0.5"})
    assert seen[0] == ("127.0.0.1", "http")
    assert seen[1] == ("1.2.3.4", "https")   # right-most untrusted address; the spoofed left entry is ignored
    assert seen[2][0] == "1.2.3.4"           # a second trusted hop is skipped
    limiter.reset()


def test_trusting_every_address_is_refused(tmp_path):
    with pytest.raises(RuntimeError, match="trusting every address"):
        make_app(tmp_path, trusted_proxy_ips=("0.0.0.0/0",))


def test_proxy_check_endpoint(tmp_path):
    cfg, app = make_app(tmp_path, trusted_proxy_ips=("10.0.0.5",))
    conn = db.connect(cfg.database_path)
    from app.security import hash_password
    from conftest import PASSWORD
    conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash) VALUES ('adm','A','admin',?)", (hash_password(PASSWORD),))
    conn.close()
    a = Api(app.test_client())
    a.login("adm")
    r = a.get("/api/admin/proxy-check", headers={"X-Forwarded-For": "6.6.6.6"}).get_json()
    assert r["peer_is_trusted_proxy"] is False and r["client_ip_used"] == "127.0.0.1" and "ignored" in r["advice"]


# ---------------------------------------------------------------- 4. HTTPS
def test_hsts_only_over_https_and_only_when_enabled(tmp_path):
    cfg, app = make_app(tmp_path, cookie_secure=True)  # HTTPS not enforced: no HSTS at all
    c = app.test_client()
    assert "Strict-Transport-Security" not in c.get("/api/health", base_url="https://localhost").headers
    cfg, app = make_app(tmp_path / "b", force_https=True, cookie_secure=True)
    c = app.test_client()
    assert "Strict-Transport-Security" not in c.get("/api/health").headers  # plain http
    h = c.get("/api/health", base_url="https://localhost").headers["Strict-Transport-Security"]
    assert h == "max-age=31536000" and "preload" not in h  # no preload unless asked
    with pytest.raises(RuntimeError, match="PRELOAD"):
        make_app(tmp_path / "c", force_https=True, hsts_preload=True)


def test_secure_session_cookie_over_https(tmp_path):
    cfg, app = make_app(tmp_path, cookie_secure=True, force_https=True)
    conn = db.connect(cfg.database_path)
    from app.security import hash_password
    from conftest import PASSWORD
    conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash) VALUES ('adm','A','admin',?)", (hash_password(PASSWORD),))
    conn.close()
    r = app.test_client().post("/api/auth/login", json={"username": "adm", "password": PASSWORD}, base_url="https://localhost")
    cookies = r.headers.getlist("Set-Cookie")
    assert cookies and all("Secure" in x and "HttpOnly" in x for x in cookies)


def test_https_check_tool(tmp_path):
    ca, srv = _certs(tmp_path)
    https_port, http_port = _free_port(), _free_port()

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.end_headers()

    class R(H):
        def do_GET(self):
            self.send_response(308)
            self.send_header("Location", f"https://localhost:{https_port}{self.path}")
            self.end_headers()
    s1 = http.server.HTTPServer(("127.0.0.1", https_port), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(srv)
    s1.socket = ctx.wrap_socket(s1.socket, server_side=True)
    s2 = http.server.HTTPServer(("127.0.0.1", http_port), R)
    for s in (s1, s2):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    from app.services import https_check
    try:
        ok = https_check.check(f"https://localhost:{https_port}", cafile=ca, http_port=http_port)
        assert ok["ok"], ok
        assert ok["certificate"]["valid"] and ok["tls_version"] in ("TLSv1.2", "TLSv1.3") and ok["hsts"]
        bad = https_check.check(f"https://localhost:{https_port}", http_port=http_port)  # CA not trusted
        assert not bad["ok"] and bad["certificate"]["valid"] is False
    finally:
        s1.shutdown()
        s2.shutdown()


# ---------------------------------------------------------------- 5. jobs
def test_job_lock_prevents_duplicate_runs(tmp_path):
    cfg, app = make_app(tmp_path)
    conn = db.connect(cfg.database_path)
    calls = []
    assert jobs._acquire(conn, "demo")           # someone else is running it
    jobs._HOLDER_SAVED = jobs._HOLDER
    r = jobs.run(conn, "demo", lambda: calls.append(1) or {})
    assert r["skipped"] == "already running" and calls == []
    conn.execute("UPDATE job_lock SET expires_at = '2000-01-01T00:00:00Z' WHERE job = 'demo'")  # crashed holder
    assert jobs.run(conn, "demo", lambda: calls.append(1) or {})["ok"] and calls == [1]
    assert conn.execute("SELECT COUNT(*) FROM job_lock").fetchone()[0] == 0  # released
    conn.close()


def test_jobs_run_without_a_user_session_and_are_monitored(tmp_path):
    cfg, app = make_app(tmp_path, backup_dir=str(tmp_path / "bk"))
    conn = db.connect(cfg.database_path)   # no Flask request, no session: like cron / systemd
    assert jobs.qr_maintain(conn, cfg)["ok"]
    assert jobs.backup(conn, cfg)["ok"]
    assert jobs.verify_audit(conn, cfg)["ok"]
    assert jobs.deliver_webhooks(conn, cfg)["ok"]
    assert jobs.check(conn, cfg) == []
    conn.execute("UPDATE job_run SET finished_at = '2000-01-01T00:00:00Z' WHERE job = 'backup'")
    assert any(p.startswith("backup") for p in jobs.check(conn, cfg))  # overdue is reported
    conn.close()


def test_system_page_reports_the_real_configuration(tmp_path):
    cfg, app = make_app(tmp_path)
    conn = db.connect(cfg.database_path)
    from app.security import hash_password
    from conftest import PASSWORD
    conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash) VALUES ('adm','A','admin',?)", (hash_password(PASSWORD),))
    conn.close()
    a = Api(app.test_client())
    a.login("adm")
    s = a.get("/api/admin/system").get_json()["security"]
    assert s["key"]["source"] == "file-next-to-db" and s["key"]["outside_database_folder"] is False
    assert s["database_file_private"] is True and s["proxy"]["trusted"] == [] and s["https"]["hsts_max_age"] == 0
    assert s["audit_export"]["configured"] is False
    # production defaults: 2FA mandatory and dual approval on (the test helper turns them off for older suites)
    prod = Config.from_env(database_path=str(tmp_path / "p.sqlite3"))
    assert prod.require_2fa is True and prod.dual_control is True and prod.cookie_secure is True


def test_mtls_headers_are_ignored_unless_sent_by_a_listed_proxy(tmp_path):
    """Found during this audit: with AMLG_TRUSTED_PROXIES set, a client reaching the application
    directly could send X-SSL-Client-Verify / -Fingerprint itself. Now only a listed proxy can."""
    from app.security import limiter
    limiter.reset()
    cfg, app = make_app(tmp_path, trusted_proxy_ips=("10.0.0.5",))
    conn = db.connect(cfg.database_path)
    from app.security import hash_password
    from conftest import PASSWORD
    conn.execute("INSERT INTO bank(bank_id, name) VALUES ('BANK-A', 'Banque Test A')")
    conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash, bank_id) VALUES ('adm','A','admin',?,'BANK-A')",
                 (hash_password(PASSWORD),))
    conn.close()
    a = Api(app.test_client())
    a.login("adm")
    fp = "ab" * 32
    r = a.post("/api/admin/api-clients", json={"name": "mTLS", "scopes": ["transactions:read"], "mtls_fingerprint": fp})
    creds = r.get_json()["result"]
    body = {"grant_type": "client_credentials", "client_id": creds["client_uid"], "client_secret": creds["client_secret"]}
    forged = {"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-Fingerprint": fp}
    c = app.test_client()
    assert c.post("/api/bank/oauth/token", data=body, headers=forged).status_code == 401           # direct: refused
    r = c.post("/api/bank/oauth/token", data=body, headers={**forged, "X-Forwarded-For": "198.51.100.4"},
               environ_base={"REMOTE_ADDR": "10.0.0.5"})                                          # through the proxy
    assert r.status_code == 200, r.get_json()
    limiter.reset()
