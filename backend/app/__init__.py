"""MTGUARD (formerly AML Guardian AI) — financial fraud and AML detection platform (Flask application factory)."""
from __future__ import annotations

import logging
from pathlib import Path

from flask import Flask, abort, send_from_directory

from . import db, errors, security
from .api import admin, auth, bank, bank_console, compliance, domain, fraud, portal, seller
from .config import Config
from .proxy import TrustedProxyMiddleware


def create_app(config: Config | None = None) -> Flask:
    cfg = config or Config.from_env()
    frontend = Path(cfg.frontend_dir).resolve()
    app = Flask(__name__, static_folder=None)
    app.config["AMLG"] = cfg
    # Forwarded headers are believed only from the configured proxy addresses (finding F1 / P2-3).
    app.wsgi_app = TrustedProxyMiddleware(app.wsgi_app, cfg.proxy_networks)
    if cfg.trusted_proxies > 0 and not cfg.trusted_proxy_ips:
        logging.getLogger("amlg").warning("AMLG_TRUSTED_PROXIES is set without AMLG_TRUSTED_PROXY_IPS: only a proxy on "
                                          "this machine (127.0.0.1 / ::1) is trusted. List the proxy addresses explicitly.")
    app.config["MAX_CONTENT_LENGTH"] = cfg.max_import_bytes + 64 * 1024
    app.config["JSON_SORT_KEYS"] = False
    app.json.sort_keys = False

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    conn, applied = db.open_database(cfg)
    conn.close()
    if applied:
        logging.getLogger("amlg").info("Applied migrations: %s", ", ".join(applied))

    app.teardown_appcontext(db.close_db)
    security.install(app)
    errors.register_error_handlers(app)
    for bp in (auth.bp, domain.bp, fraud.bp, admin.bp, portal.bp, seller.bp, bank.bp, compliance.bp, bank_console.bp):
        app.register_blueprint(bp)

    @app.get("/api/health")
    def health():
        """Liveness/readiness for load balancers. Reveals nothing but ok / unavailable."""
        from .services import ops
        try:
            return ops.health(db.get_db())
        except Exception:  # noqa: BLE001
            return {"status": "unavailable"}, 503

    @app.get("/")
    def home():
        """Public homepage: businesses and customers. The bank portal has its own address and is not linked from here."""
        return send_from_directory(frontend, "home.html")

    @app.get("/bank")
    @app.get("/bank/")
    def bank_index():
        return send_from_directory(frontend, "index.html")

    @app.get("/seller")
    @app.get("/seller/")
    def seller_index():
        return send_from_directory(frontend, "seller.html")

    @app.get("/portal")
    @app.get("/portal/")
    def portal_index():
        return send_from_directory(frontend, "portal.html")

    @app.get("/favicon.ico")
    def favicon():
        return send_from_directory(frontend, "assets/favicon.ico", max_age=86400)

    @app.get("/<path:path>")
    def static_files(path):
        if path.startswith("api/"):
            abort(404)
        if not path.startswith(("css/", "js/", "assets/")):
            abort(404)
        return send_from_directory(frontend, path)

    return app
