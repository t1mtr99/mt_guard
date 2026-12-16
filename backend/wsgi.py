"""Production entry point (finding F13).

    waitress-serve --listen=127.0.0.1:8000 wsgi:app      (behind nginx with HTTPS)
    gunicorn -w 1 -b 127.0.0.1:8000 wsgi:app             (Linux alternative)

Keep ONE worker process unless you move rate limits to a shared store (Redis):
the in-process limiter and login lockout are per process. Set AMLG_TRUSTED_PROXIES=1
behind a single reverse proxy.
"""
from app import create_app

app = create_app()
