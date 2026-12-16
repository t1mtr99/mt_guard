"""Banks (tenants) and signed webhooks to them."""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .. import crypto
from ..db import atomic
from ..errors import bad_request, conflict, not_found
from ..security import iso, now_utc
from ..validation import Validator

_BANK_ID = re.compile(r"^[A-Z0-9_\-]{2,32}$")


def list_banks(conn) -> list[dict]:
    rows = conn.execute(
        """SELECT b.*, (SELECT COUNT(*) FROM "user" u WHERE u.bank_id = b.bank_id) AS customers,
                  (SELECT COUNT(*) FROM staff_account s WHERE s.bank_id = b.bank_id) AS staff,
                  (SELECT url FROM webhook_endpoint w WHERE w.bank_id = b.bank_id AND w.is_active = 1) AS webhook_url
           FROM bank b ORDER BY b.name""").fetchall()
    return [dict(r) | {"is_active": bool(r["is_active"])} for r in rows]


def create_bank(conn, data: dict) -> str:
    o = (Validator(data).text("bank_id", required=True, min_len=2, max_len=32, pattern=_BANK_ID, label="bank id (A-Z, 0-9, _ -)")
         .text("name", required=True, min_len=2, max_len=120).text("bank_code", max_len=20).check())
    if conn.execute("SELECT 1 FROM bank WHERE bank_id = ? OR name = ?", (o["bank_id"], o["name"])).fetchone():
        raise conflict("A bank with this id or name already exists.")
    with atomic(conn):
        conn.execute("INSERT INTO bank(bank_id, name, bank_code) VALUES (?,?,?)", (o["bank_id"], o["name"], o.get("bank_code")))
    return o["bank_id"]


def update_bank(conn, bank_id: str, data: dict) -> None:
    r = conn.execute("SELECT * FROM bank WHERE bank_id = ?", (bank_id,)).fetchone()
    if r is None:
        raise not_found("Bank")
    o = Validator(data).text("name", min_len=2, max_len=120).boolean("is_active", default=bool(r["is_active"])).check()
    with atomic(conn):
        conn.execute("UPDATE bank SET name = ?, is_active = ? WHERE bank_id = ?", (o.get("name") or r["name"], int(o["is_active"]), bank_id))
        if not o["is_active"]:  # a disabled bank loses API access and sessions immediately
            conn.execute("UPDATE api_client SET is_active = 0 WHERE bank_id = ?", (bank_id,))
            conn.execute("DELETE FROM staff_session WHERE account_id IN (SELECT account_id FROM staff_account WHERE bank_id = ?)", (bank_id,))


# ------------------------------------------------------------------ webhooks

def set_webhook(conn, bank_id: str, url: str) -> dict:
    check_url(url, resolve=False)
    secret = secrets.token_urlsafe(32)
    with atomic(conn):
        conn.execute("INSERT INTO webhook_endpoint(bank_id, url, secret_enc, created_at) VALUES (?,?,?,?) "
                     "ON CONFLICT(bank_id) DO UPDATE SET url = excluded.url, secret_enc = excluded.secret_enc, is_active = 1, "
                     "created_at = excluded.created_at",
                     (bank_id, url, crypto.encrypt(secret, "webhook", bank_id), iso(now_utc())))
    return {"bank_id": bank_id, "url": url, "signing_secret": secret,
            "note": "Copy the webhook signing secret now; it cannot be shown again."}


def _non_public(a) -> bool:
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    # is_global excludes private, loopback, link-local, shared (CGNAT), documentation, benchmarking,
    # reserved and unspecified ranges; multicast is checked explicitly.
    return not a.is_global or a.is_multicast


def resolve_public(host: str, port: int) -> list[str]:
    """Resolve once and return the addresses to connect to. Refused if ANY answer is non-public
    (a rebinding answer mixed with a public one is still refused)."""
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        except OSError as e:
            raise bad_request("The webhook host cannot be resolved.", {"url": "DNS resolution failed."}) from e
        addrs = list(dict.fromkeys(ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos))
    if not addrs:
        raise bad_request("The webhook host cannot be resolved.", {"url": "DNS resolution failed."})
    for a in addrs:
        if _non_public(a):
            raise bad_request("Internal addresses are not allowed.", {"url": "Resolves to a non-public address."})
    return [str(a) for a in addrs]


def check_url(url: str, resolve: bool = True) -> list[str]:
    """SSRF protection: HTTPS only, no credentials, no internal or reserved addresses."""
    parts = urlsplit(url or "")
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or len(url) > 500:
        raise bad_request("Webhook URL must be a public https:// URL without credentials.", {"url": "Invalid."})
    host = parts.hostname
    if host in ("localhost",) or host.endswith((".local", ".internal", ".localhost", ".home.arpa")):
        raise bad_request("Internal hosts are not allowed.", {"url": "Internal host."})
    try:
        parts.port  # noqa: B018 - raises on an invalid port
    except ValueError as e:
        raise bad_request("Invalid webhook port.", {"url": "Invalid port."}) from e
    if not resolve:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return []
        if _non_public(ip):
            raise bad_request("Internal addresses are not allowed.", {"url": "Resolves to a non-public address."})
        return [str(ip)]
    return resolve_public(host, parts.port or 443)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to an address validated beforehand (no second DNS lookup, so DNS rebinding cannot
    swap in an internal address), while TLS still verifies the certificate for the hostname."""

    def __init__(self, host: str, ip: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip = ip
        self._ctx = context

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._ctx.wrap_socket(sock, server_hostname=self.host)


def post_pinned(url: str, body: bytes, headers: dict, *, timeout: float = 10.0, context: ssl.SSLContext | None = None) -> int:
    """POST to a public HTTPS URL. Resolve -> validate -> connect to the validated IP. Redirects are
    never followed (http.client does not follow them) and count as a failure."""
    parts = urlsplit(url)
    ips = check_url(url, resolve=True)
    ctx = context or ssl.create_default_context()
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    conn = _PinnedHTTPSConnection(parts.hostname, ips[0], parts.port or 443, timeout, ctx)
    try:
        conn.request("POST", path, body=body, headers=headers)
        status = conn.getresponse().status
    finally:
        conn.close()
    if status >= 300:
        raise RuntimeError(f"HTTP {status}" + (" (redirects are not followed)" if 300 <= status < 400 else ""))
    return status


def enqueue(conn, bank_id: str | None, event_type: str, payload: dict) -> None:
    if not bank_id:
        return
    if not conn.execute("SELECT 1 FROM webhook_endpoint WHERE bank_id = ? AND is_active = 1", (bank_id,)).fetchone():
        return
    conn.execute("INSERT INTO webhook_outbox(bank_id, event_type, payload, created_at) VALUES (?,?,?,?)",
                 (bank_id, event_type, json.dumps(payload, ensure_ascii=False), iso(now_utc())))


def sign_webhook(secret: str, timestamp: int, body: bytes) -> str:
    mac = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={mac}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could point the server at an internal address after the URL was checked
    (SSRF). Webhook receivers must answer directly; any 3xx counts as a failed delivery."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirects are not followed", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirect)


def deliver_pending(conn, limit: int = 50, sender=None) -> dict:
    """Deliver queued events (run by `manage.py deliver-webhooks`, e.g. every minute).
    Each request carries X-AMLG-Signature: t=<unix>,v1=HMAC_SHA256(secret, "<t>." + body)."""
    sent = failed = 0
    rows = conn.execute("SELECT o.*, w.url, w.secret_enc FROM webhook_outbox o JOIN webhook_endpoint w ON w.bank_id = o.bank_id "
                        "WHERE o.delivered_at IS NULL AND o.attempts < 10 AND w.is_active = 1 ORDER BY o.event_id LIMIT ?",
                        (limit,)).fetchall()
    for r in rows:
        body = json.dumps({"event_id": r["event_id"], "type": r["event_type"], "created_at": r["created_at"],
                           "data": json.loads(r["payload"])}, ensure_ascii=False).encode()
        ts = int(time.time())
        sig = sign_webhook(crypto.decrypt(r["secret_enc"], "webhook", r["bank_id"]), ts, body)
        try:
            if sender:
                check_url(r["url"], resolve=True)
                sender(r["url"], body, sig)
            else:
                post_pinned(r["url"], body, {"Content-Type": "application/json", "X-AMLG-Signature": sig,
                                             "X-AMLG-Event-Id": str(r["event_id"])})
            conn.execute("UPDATE webhook_outbox SET delivered_at = ?, attempts = attempts + 1, last_error = NULL WHERE event_id = ?",
                         (iso(now_utc()), r["event_id"]))
            sent += 1
        except Exception as e:  # noqa: BLE001 — recorded and retried later
            conn.execute("UPDATE webhook_outbox SET attempts = attempts + 1, last_error = ? WHERE event_id = ?",
                         (str(e)[:300], r["event_id"]))
            failed += 1
    return {"sent": sent, "failed": failed}
