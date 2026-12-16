"""Check a deployment's HTTPS before relying on it (before enabling HSTS for a long time / preload):
valid certificate for the host name, TLS 1.2+, http:// redirected to https://, HSTS header."""
from __future__ import annotations

import http.client
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit


def check(url: str, *, cafile: str | None = None, timeout: float = 10.0, http_port: int = 80) -> dict:
    parts = urlsplit(url if "://" in url else f"https://{url}")
    host, port = parts.hostname, parts.port or 443
    out = {"host": host, "port": port, "certificate": None, "tls_version": None, "redirect_http": None, "hsts": None,
           "problems": []}
    ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw, ctx.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert()
            out["tls_version"] = tls.version()
            exp = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            out["certificate"] = {"valid": True, "expires": exp.isoformat(), "days_left": days,
                                  "issuer": dict(x[0] for x in cert.get("issuer", ()))}
            if days < 14:
                out["problems"].append(f"certificate expires in {days} days")
    except ssl.SSLCertVerificationError as e:
        out["certificate"] = {"valid": False, "error": e.verify_message}
        out["problems"].append(f"certificate not valid: {e.verify_message}")
    except OSError as e:
        out["problems"].append(f"cannot connect over TLS: {e}")
    if out["certificate"] and out["certificate"].get("valid"):
        try:
            c = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
            c.request("GET", "/api/health")
            r = c.getresponse()
            out["hsts"] = r.getheader("Strict-Transport-Security")
            c.close()
            if not out["hsts"]:
                out["problems"].append("no Strict-Transport-Security header on HTTPS responses")
        except OSError as e:
            out["problems"].append(f"HTTPS request failed: {e}")
    try:
        c = http.client.HTTPConnection(host, http_port, timeout=timeout)
        c.request("GET", "/login")
        r = c.getresponse()
        loc = r.getheader("Location") or ""
        out["redirect_http"] = {"status": r.status, "location": loc}
        if not (r.status in (301, 302, 307, 308) and loc.startswith("https://")):
            out["problems"].append("http:// is not redirected to https://")
        c.close()
    except OSError as e:
        out["redirect_http"] = {"error": str(e)}
        out["problems"].append(f"http:// check failed: {e}")
    out["ok"] = not out["problems"]
    return out
