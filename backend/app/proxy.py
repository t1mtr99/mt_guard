"""Reverse-proxy handling with explicit trusted addresses (replaces ProxyFix's "trust N hops").

X-Forwarded-For / X-Forwarded-Proto are believed only when the TCP peer is one of the configured
proxies (AMLG_TRUSTED_PROXY_IPS). The client address is the right-most address in
X-Forwarded-For that is not itself a trusted proxy, so a client cannot spoof its IP by sending the
header, and a request reaching the application directly (bypassing the proxy) is never trusted.
"""
from __future__ import annotations

import ipaddress


def _ip(v: str):
    try:
        return ipaddress.ip_address(v.strip().strip("[]"))
    except ValueError:
        return None


class TrustedProxyMiddleware:
    def __init__(self, app, networks):
        self.app = app
        self.networks = tuple(networks)

    def trusted(self, addr) -> bool:
        ip = _ip(addr) if isinstance(addr, str) else addr
        if ip is None:
            return False
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        return any(ip in n for n in self.networks)

    def __call__(self, environ, start_response):
        peer = environ.get("REMOTE_ADDR", "")
        info = {"peer": peer, "peer_trusted": False, "forwarded_for": environ.get("HTTP_X_FORWARDED_FOR"),
                "forwarded_proto": environ.get("HTTP_X_FORWARDED_PROTO")}
        if self.networks and self.trusted(peer):
            info["peer_trusted"] = True
            client = peer
            for part in reversed([p for p in (environ.get("HTTP_X_FORWARDED_FOR") or "").split(",") if p.strip()]):
                ip = _ip(part)
                if ip is None:
                    break  # malformed entry: stop at the last address we could verify
                client = str(ip)
                if not self.trusted(ip):
                    break
            environ["REMOTE_ADDR"] = client
            proto = (environ.get("HTTP_X_FORWARDED_PROTO") or "").split(",")[-1].strip().lower()
            if proto in ("http", "https"):
                environ["wsgi.url_scheme"] = proto
        environ["amlg.proxy"] = info
        return self.app(environ, start_response)
