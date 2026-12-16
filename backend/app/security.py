"""Authentication, sessions, MFA enforcement, CSRF, access control, tenant scope, rate
limiting, headers and the tamper-evident audit log.

Callers, never interchangeable:
- staff      : session cookie (amlg_session)  -> staff_session    -> g.account    @require(...)
- buyers     : session cookie (amlg_customer) -> customer_session -> g.customer   @require_customer   /api/portal/*
- businesses : session cookie (amlg_seller)   -> customer_session -> g.customer   @require_customer   /api/seller/*
- machines   : Authorization: Bearer          -> oauth_token / legacy api_client -> g.api_client

Every human session carries an MFA state. A bank staff account that has not enrolled TOTP is
restricted to the enrolment endpoints (AMLG_REQUIRE_2FA, on by default and mandatory in real
banking mode). Two-factor authentication is optional for buyers and businesses
(AMLG_REQUIRE_CUSTOMER_2FA=1 makes it mandatory for them too). Sensitive operations need a fresh
step-up: a 2FA code when the account has 2FA, the password again when it does not.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import redirect, Flask, current_app, g, request
from werkzeug.security import check_password_hash, generate_password_hash

from . import crypto
from .db import get_db
from .errors import ApiError

SESSION_COOKIE = "amlg_session"
CUSTOMER_COOKIE = "amlg_customer"
SELLER_COOKIE = "amlg_seller"
TRUSTED_COOKIE = {"staff": "amlg_td", "customer": "amlg_ctd", "seller": "amlg_std"}

PERMISSIONS: dict[str, set[str]] = {
    "data:read": {"admin", "analyst", "viewer"},
    "data:write": {"admin", "analyst"},
    "data:delete": {"admin"},
    "sensitive:read": {"admin", "analyst"},
    "alerts:work": {"admin", "analyst"},
    "status:change": {"admin", "analyst"},
    "investigation:read": {"admin", "analyst"},
    "transactions:authorize": {"admin", "analyst"},
    "transactions:reverse": {"admin"},
    "export": {"admin", "analyst"},
    "detection:run": {"admin"},
    "data:import": {"admin"},
    "settings:manage": {"admin"},
    "staff:manage": {"admin"},
    "audit:read": {"admin"},
    "customers:manage": {"admin"},
    "api_clients:manage": {"admin"},
    "banks:manage": {"admin"},
    "actions:approve": {"admin"},
}

# Bank staff (staff_account.bank_id set) never hold platform-wide powers.
PLATFORM_ONLY = {"settings:manage", "detection:run", "data:import", "banks:manage"}

# Endpoints that change state without a session yet (JSON only, so not forgeable cross-site).
CSRF_EXEMPT = {"/api/auth/login"} | {f"/api/{p}/auth/{a}" for p in ("portal", "seller") for a in ("login", "register", "activate")}

GENERIC_LOGIN_ERROR = "Incorrect credentials, or too many attempts. Wait a moment and try again."


def audience(path: str | None = None) -> str | None:
    """Which customer portal a request belongs to: 'buyer' (/api/portal/), 'seller' (/api/seller/) or None (bank, public)."""
    path = request.path if path is None else path
    return "buyer" if path.startswith("/api/portal/") else "seller" if path.startswith("/api/seller/") else None


def customer_cookie_base() -> str:
    """Separate cookies, so one browser can hold both sessions and neither is ever accepted by the other portal."""
    separate = current_app.config["AMLG"].portal_separation and audience() == "seller"
    return SELLER_COOKIE if separate else CUSTOMER_COOKIE


def trusted_kind() -> str:
    return "seller" if customer_cookie_base() == SELLER_COOKIE else "customer"


def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds") + "Z"


def parse_iso(s: str) -> datetime:
    return datetime.fromisoformat(s.rstrip("Z"))


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


_token_hash = token_hash


def _ua_hash() -> str:
    return hashlib.sha256((request.user_agent.string or "").encode()).hexdigest()[:32]


def cookie_name(base: str) -> str:
    """__Host- prefix when cookies are Secure: no Domain, Path=/, HTTPS only (finding L7)."""
    return f"__Host-{base}" if current_app.config["AMLG"].cookie_secure else base


# ---------------------------------------------------------------- passwords

def hash_password(password: str) -> str:
    return generate_password_hash(password, method="scrypt")


def verify_password(stored: str, password: str) -> bool:
    return check_password_hash(stored, password)


_DUMMY_HASH: list[str] = []


def burn_password_check(password: str) -> None:
    """Spend the same time as a real check when the account does not exist (no enumeration)."""
    if not _DUMMY_HASH:
        _DUMMY_HASH.append(hash_password("timing-equaliser-not-a-real-password-1"))
    verify_password(_DUMMY_HASH[0], password)


def password_problems(password: str, username: str = "") -> list[str]:
    problems = []
    if len(password) < 12:
        problems.append("at least 12 characters")
    if not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        problems.append("letters and digits")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    return problems


# ---------------------------------------------------------------- sessions

_SESSION_TABLES = {
    "staff": ("staff_session", "account_id", SESSION_COOKIE),
    "customer": ("customer_session", "user_id", CUSTOMER_COOKIE),
}


def _create(kind: str, principal_id, hours: int, auth_method: str, mfa: bool) -> tuple[str, str]:
    table, col, _ = _SESSION_TABLES[kind]
    token, csrf, now = secrets.token_urlsafe(32), secrets.token_urlsafe(32), now_utc()
    get_db().execute(
        f"INSERT INTO {table}(token_hash, {col}, csrf_token, created_at, last_seen_at, expires_at, ip, user_agent,"
        " ua_hash, mfa_at, auth_method) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (token_hash(token), principal_id, csrf, iso(now), iso(now), iso(now + timedelta(hours=hours)),
         client_ip(), (request.user_agent.string or "")[:200], _ua_hash(), iso(now) if mfa else None, auth_method),
    )
    return token, csrf


def create_session(account_id: int, auth_method: str = "password+totp", mfa: bool = True) -> tuple[str, str]:
    return _create("staff", account_id, current_app.config["AMLG"].session_hours, auth_method, mfa)


def create_customer_session(user_id: str, auth_method: str = "password+totp", mfa: bool = True) -> tuple[str, str]:
    return _create("customer", user_id, current_app.config["AMLG"].customer_session_hours, auth_method, mfa)


def destroy_session(token: str | None, kind: str = "staff") -> None:
    if token:
        table = _SESSION_TABLES[kind][0]
        get_db().execute(f"DELETE FROM {table} WHERE token_hash = ?", (token_hash(token),))


def revoke_other_sessions(kind: str, principal_id, keep_token: str | None) -> int:
    table, col, _ = _SESSION_TABLES[kind]
    cur = get_db().execute(f"DELETE FROM {table} WHERE {col} = ? AND token_hash <> ?",
                           (principal_id, token_hash(keep_token) if keep_token else ""))
    return cur.rowcount


def revoke_all_sessions(kind: str, principal_id) -> int:
    table, col, _ = _SESSION_TABLES[kind]
    return get_db().execute(f"DELETE FROM {table} WHERE {col} = ?", (principal_id,)).rowcount


def _valid(row, idle_minutes: int) -> bool:
    now = now_utc()
    return (parse_iso(row["expires_at"]) >= now
            and parse_iso(row["last_seen_at"]) + timedelta(minutes=idle_minutes) >= now)


def _mfa_enabled(ptype: str, pid) -> bool:
    r = get_db().execute("SELECT enabled FROM mfa_factor WHERE principal_type = ? AND principal_id = ?",
                         (ptype, str(pid))).fetchone()
    return bool(r and r["enabled"])


def _stepup_fresh(stepup_at: str | None) -> bool:
    if not stepup_at:
        return False
    return parse_iso(stepup_at) + timedelta(minutes=current_app.config["AMLG"].stepup_minutes) >= now_utc()


def load_session() -> None:
    """Populate g.account (staff), g.customer and g.api_client from the request."""
    g.account = g.session = g.customer = g.customer_session = g.api_client = None
    cfg = current_app.config["AMLG"]
    db = get_db()

    token = request.cookies.get(cookie_name(SESSION_COOKIE))
    if token and audience() is None:
        row = db.execute(
            "SELECT s.token_hash, s.csrf_token, s.expires_at, s.last_seen_at, s.ua_hash, s.mfa_at, s.stepup_at, s.auth_method,"
            " a.account_id, a.username, a.full_name, a.role, a.is_active, a.bank_id, a.preferred_language, a.preferred_theme"
            " FROM staff_session s JOIN staff_account a ON a.account_id = s.account_id WHERE s.token_hash = ?",
            (token_hash(token),)).fetchone()
        if row is not None:
            # A session used from another browser than the one that opened it is dropped.
            if row["is_active"] and _valid(row, cfg.session_idle_minutes) and row["ua_hash"] in (None, _ua_hash()):
                db.execute("UPDATE staff_session SET last_seen_at = ? WHERE token_hash = ?", (iso(now_utc()), row["token_hash"]))
                enrolled = _mfa_enabled("staff", row["account_id"])
                g.session = {"token_hash": row["token_hash"], "csrf": row["csrf_token"], "token": token,
                             "stepup_at": row["stepup_at"], "auth_method": row["auth_method"]}
                g.account = {"account_id": row["account_id"], "username": row["username"], "full_name": row["full_name"],
                             "role": row["role"], "bank_id": row["bank_id"], "totp_enabled": enrolled,
                             "mfa_ok": enrolled or not cfg.require_2fa,
                             "preferred_language": row["preferred_language"], "preferred_theme": row["preferred_theme"]}
            else:
                db.execute("DELETE FROM staff_session WHERE token_hash = ?", (row["token_hash"],))

    ctoken = request.cookies.get(cookie_name(customer_cookie_base())) if audience() else None
    if ctoken:
        row = db.execute(
            "SELECT s.token_hash, s.csrf_token, s.expires_at, s.last_seen_at, s.ua_hash, s.stepup_at, s.auth_method,"
            " c.user_id, c.is_active, c.preferred_language, c.preferred_theme, u.bank_id,"
            " CASE WHEN EXISTS (SELECT 1 FROM org_user o WHERE o.user_id = c.user_id) THEN 'ORG'"
            "      WHEN EXISTS (SELECT 1 FROM p_user p WHERE p.user_id = c.user_id) THEN 'P' END AS user_type"
            " FROM customer_session s JOIN customer_credential c ON c.user_id = s.user_id JOIN \"user\" u ON u.user_id = c.user_id"
            " WHERE s.token_hash = ?", (token_hash(ctoken),)).fetchone()
        if row is not None:
            if row["is_active"] and _valid(row, cfg.customer_idle_minutes) and row["ua_hash"] in (None, _ua_hash()):
                db.execute("UPDATE customer_session SET last_seen_at = ? WHERE token_hash = ?", (iso(now_utc()), row["token_hash"]))
                enrolled = _mfa_enabled("customer", row["user_id"])
                g.customer_session = {"token_hash": row["token_hash"], "csrf": row["csrf_token"], "token": ctoken,
                                      "stepup_at": row["stepup_at"], "auth_method": row["auth_method"]}
                g.customer = {"user_id": row["user_id"], "bank_id": row["bank_id"],
                              "user_type": row["user_type"],
                              "totp_enabled": enrolled, "mfa_ok": enrolled or not cfg.require_customer_2fa,
                              "preferred_language": row["preferred_language"], "preferred_theme": row["preferred_theme"]}
            else:
                db.execute("DELETE FROM customer_session WHERE token_hash = ?", (row["token_hash"],))

    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer ") and not request.path.startswith("/api/bank/oauth/"):
        g.api_client = _load_machine(auth[7:].strip())


def _load_machine(raw: str) -> dict:
    db = get_db()
    now = iso(now_utc())
    row = None
    if raw:
        row = db.execute(
            """SELECT c.client_id, c.name, c.bank_id, c.is_active, t.scopes, t.expires_at, t.revoked_at, c.mtls_fingerprint
               FROM oauth_token t JOIN api_client c ON c.client_id = t.client_id WHERE t.token_hash = ?""",
            (crypto.keyed_hash("oauth", raw),)).fetchone()
        if row is not None and (row["revoked_at"] or row["expires_at"] < now):
            row = None
        if row is None:  # legacy static token (kept for existing integrations, deprecated)
            row = db.execute("SELECT client_id, name, bank_id, is_active, scopes, NULL AS mtls_fingerprint FROM api_client "
                             "WHERE auth_type = 'legacy_token' AND token_hash = ?", (token_hash(raw),)).fetchone()
    if row is None or not row["is_active"]:
        raise ApiError(401, "invalid_token", "Invalid, expired or revoked API token.")
    _check_mtls(row["mtls_fingerprint"])
    db.execute("UPDATE api_client SET last_used_at = ? WHERE client_id = ?", (now, row["client_id"]))
    return {"client_id": row["client_id"], "name": row["name"], "bank_id": row["bank_id"], "scopes": set(row["scopes"].split())}


def _check_mtls(expected_fingerprint: str | None) -> None:
    """mTLS is terminated by the reverse proxy, which forwards the verified client certificate
    fingerprint. Only trusted when the app runs behind configured proxies."""
    if not expected_fingerprint:
        return
    # Only when THIS request arrived from a listed proxy address: a client that reaches the
    # application directly cannot send these headers itself.
    from_proxy = bool(request.environ.get("amlg.proxy", {}).get("peer_trusted"))
    got = request.headers.get("X-SSL-Client-Fingerprint", "") if from_proxy else ""
    verified = request.headers.get("X-SSL-Client-Verify", "") == "SUCCESS" if from_proxy else False
    if not (verified and hmac.compare_digest(got.lower().replace(":", ""), expected_fingerprint.lower().replace(":", ""))):
        raise ApiError(401, "mtls_required", "A valid client certificate is required for this client.")


def _cookie(response, name: str, token: str, max_age: int) -> None:
    cfg = current_app.config["AMLG"]
    response.set_cookie(cookie_name(name), token, httponly=True, secure=cfg.cookie_secure, samesite="Strict",
                        max_age=max_age, path="/")


def set_session_cookie(response, token: str) -> None:
    _cookie(response, SESSION_COOKIE, token, current_app.config["AMLG"].session_hours * 3600)


def set_customer_cookie(response, token: str) -> None:
    _cookie(response, customer_cookie_base(), token, current_app.config["AMLG"].customer_session_hours * 3600)


def set_trusted_cookie(response, kind: str, token: str, max_age: int) -> None:
    _cookie(response, TRUSTED_COOKIE[kind], token, max_age)


def trusted_cookie_value(kind: str) -> str | None:
    return request.cookies.get(cookie_name(TRUSTED_COOKIE[kind]))


def clear_session_cookie(response, name: str = SESSION_COOKIE) -> None:
    cfg = current_app.config["AMLG"]
    response.delete_cookie(cookie_name(name), path="/", secure=cfg.cookie_secure, samesite="Strict")


def mark_stepup(kind: str) -> None:
    sess = g.session if kind == "staff" else g.customer_session
    table = _SESSION_TABLES[kind][0]
    now = iso(now_utc())
    get_db().execute(f"UPDATE {table} SET stepup_at = ?, mfa_at = ? WHERE token_hash = ?", (now, now, sess["token_hash"]))
    sess["stepup_at"] = now


# ---------------------------------------------------------------- access control

def can(permission: str) -> bool:
    acc = getattr(g, "account", None)
    if not acc or acc["role"] not in PERMISSIONS.get(permission, set()):
        return False
    if permission in PLATFORM_ONLY and acc.get("bank_id"):
        return False
    return True


def bank_scope() -> str | None:
    """None for platform staff (all banks); the bank_id for bank staff."""
    acc = getattr(g, "account", None)
    return acc.get("bank_id") if acc else None


def require(*permissions: str, allow_unenrolled: bool = False, stepup: bool = False):
    """Staff only: authenticated session, completed MFA enrolment, every listed permission,
    and (stepup=True) a fresh 2FA code for sensitive operations."""
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not getattr(g, "account", None):
                raise ApiError(401, "unauthenticated", "Sign in to continue.")
            if not allow_unenrolled and not g.account["mfa_ok"]:
                raise ApiError(403, "mfa_enrollment_required", "Set up two-factor authentication to continue.")
            for p in permissions:
                if not can(p):
                    raise ApiError(403, "forbidden", "Your role does not allow this action.")
            if stepup and current_app.config["AMLG"].require_2fa and not _stepup_fresh(g.session.get("stepup_at")):
                raise ApiError(403, "step_up_required", "Confirm this action with a code from your authenticator app.")
            return fn(*args, **kwargs)
        return wrapper
    return deco


def require_customer(fn=None, *, allow_unenrolled: bool = False, stepup: bool = False):
    """Customers only. Staff sessions are never accepted here, nor an account of the other portal."""
    def deco(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not getattr(g, "customer", None):
                raise ApiError(401, "unauthenticated", "Sign in to continue.")
            check_portal(g.customer["user_type"])
            if not allow_unenrolled and not g.customer["mfa_ok"]:
                raise ApiError(403, "mfa_enrollment_required", "Set up two-factor authentication to continue.")
            if stepup and not customer_stepup_fresh():
                raise step_up_error()
            return f(*args, **kwargs)
        return wrapper
    return deco(fn) if fn else deco


def check_portal(user_type: str | None) -> None:
    """A business account never acts in the buyer portal and a buyer never in the seller portal."""
    if not current_app.config["AMLG"].portal_separation or user_type is None:
        return
    if audience() == "buyer" and user_type == "ORG":
        raise ApiError(403, "wrong_portal", "This is a business account. Use the business portal.", {"portal": "seller"})
    if audience() == "seller" and user_type == "P":
        raise ApiError(403, "wrong_portal", "This is a customer account. Use the customer portal.", {"portal": "buyer"})


def step_up_error() -> ApiError:
    method = "totp" if g.customer["totp_enabled"] else "password"
    return ApiError(403, "step_up_required", "Confirm this action with a code from your authenticator app." if method == "totp"
                    else "Confirm this action with your password.", {"method": method})


def customer_stepup_fresh() -> bool:
    return not current_app.config["AMLG"].require_2fa or _stepup_fresh(g.customer_session.get("stepup_at"))


def require_staff_or_scope(permission: str, scope: str, stepup: bool = False):
    """Either a staff member with `permission` or a machine client holding `scope`."""
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            client = getattr(g, "api_client", None)
            if client is not None:
                if scope not in client["scopes"]:
                    raise ApiError(403, "forbidden", "This API token does not allow this action.")
                return fn(*args, **kwargs)
            return require(permission, stepup=stepup)(fn)(*args, **kwargs)
        return wrapper
    return deco


def require_scope(scope: str):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            client = getattr(g, "api_client", None)
            if client is None:
                raise ApiError(401, "unauthenticated", "A bearer access token is required.")
            if scope not in client["scopes"]:
                raise ApiError(403, "insufficient_scope", f"This token lacks the '{scope}' scope.")
            return fn(*args, **kwargs)
        return wrapper
    return deco


def check_csrf() -> None:
    """Session-bound token required in X-CSRF-Token for every state-changing cookie request."""
    if request.method in ("GET", "HEAD", "OPTIONS") or request.path in CSRF_EXEMPT:
        return
    if request.path.startswith("/api/bank/"):
        return  # machine API: bearer tokens + request signatures, never cookies
    if getattr(g, "api_client", None) is not None:
        return  # bearer tokens are not sent automatically by browsers
    sess = g.customer_session if audience() else g.session
    if not sess:
        return
    sent = request.headers.get("X-CSRF-Token", "")
    if not sent or not hmac.compare_digest(sent, sess["csrf"]):
        raise ApiError(403, "csrf_failed", "Security token missing or invalid. Reload the page.")


def client_ip() -> str:
    # Behind a proxy listed in AMLG_TRUSTED_PROXY_IPS, app.proxy has already set the client address.
    return request.remote_addr or "unknown"


# ---------------------------------------------------------------- rate limiting & lockout

class RateLimiter:
    """Sliding-window limiter (in-process). Use a shared store when running several workers."""

    def __init__(self):
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()
        self._calls = 0

    def hit(self, key: str, limit: int, window_s: int) -> bool:
        now = time.monotonic()
        with self._lock:
            self._calls += 1
            if self._calls % 2000 == 0:
                self._prune(now)
            q = self._hits[key]
            while q and q[0] <= now - window_s:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def count(self, key: str, window_s: int) -> int:
        now = time.monotonic()
        with self._lock:
            q = self._hits.get(key)
            if not q:
                return 0
            while q and q[0] <= now - window_s:
                q.popleft()
            return len(q)

    def clear(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)

    def _prune(self, now: float, horizon: int = 3600) -> None:
        for k in [k for k, q in self._hits.items() if not q or q[-1] <= now - horizon]:
            del self._hits[k]

    def reset(self):
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()


def login_guard(kind: str, identifier: str) -> str:
    """Refuse when this (identifier, IP) pair failed too often recently (finding F2)."""
    cfg = current_app.config["AMLG"]
    ident = identifier.strip().lower()[:254]
    key = f"fail:{kind}:{ident}:{client_ip()}"
    window = cfg.login_lock_minutes * 60
    if (limiter.count(key, window) >= cfg.login_max_attempts
            or limiter.count(f"failid:{kind}:{ident}", window) >= cfg.login_max_attempts * 10):
        burn_password_check("x")
        raise ApiError(401, "invalid_credentials", GENERIC_LOGIN_ERROR)
    return key


def login_failed(kind: str, key: str, identifier: str) -> None:
    window = current_app.config["AMLG"].login_lock_minutes * 60
    limiter.hit(key, 10**6, window)
    limiter.hit(f"failid:{kind}:{identifier.strip().lower()[:254]}", 10**6, window)


def login_succeeded(key: str) -> None:
    limiter.clear(key)


def otp_guard(kind: str, principal_id) -> None:
    """Brute-force protection for 6-digit codes (step-up, enrolment): 5 tries / 5 min."""
    if not limiter.hit(f"otp:{kind}:{principal_id}", 5, 300):
        raise ApiError(429, "rate_limited", "Too many verification attempts. Wait a few minutes.")


def apply_rate_limit() -> None:
    if not request.path.startswith("/api/"):
        return
    cfg = current_app.config["AMLG"]
    ip = client_ip()
    if request.method == "POST" and request.path in ("/api/auth/login", "/api/portal/auth/login", "/api/portal/auth/activate",
                                                     "/api/seller/auth/login", "/api/seller/auth/activate", "/api/bank/oauth/token"):
        if not limiter.hit(f"login:{ip}", 20, 60):
            raise ApiError(429, "rate_limited", "Too many sign-in attempts. Wait a minute and try again.")
    if request.method == "POST" and request.path in ("/api/portal/auth/register", "/api/seller/auth/register"):
        if not limiter.hit(f"register:{ip}", cfg.register_per_hour, 3600):
            raise ApiError(429, "rate_limited", "Too many registrations from this network. Try again later.")
    if not limiter.hit(f"api:{ip}", cfg.rate_limit_per_minute, 60):
        raise ApiError(429, "rate_limited", "Too many requests. Slow down and retry shortly.")


def rate_limit(key: str, limit: int, window_s: int, message: str) -> None:
    if not limiter.hit(key, limit, window_s):
        raise ApiError(429, "rate_limited", message)


# ---------------------------------------------------------------- housekeeping

_last_cleanup = [0.0]


def cleanup_sessions(force: bool = False) -> None:
    """Delete expired sessions, tokens, nonces every 10 minutes (finding F10)."""
    now = time.monotonic()
    if not force and now - _last_cleanup[0] < 600:
        return
    _last_cleanup[0] = now
    stamp = iso(now_utc())
    db = get_db()
    db.execute("DELETE FROM staff_session WHERE expires_at < ?", (stamp,))
    db.execute("DELETE FROM customer_session WHERE expires_at < ?", (stamp,))
    db.execute("DELETE FROM oauth_token WHERE expires_at < ?", (iso(now_utc() - timedelta(days=1)),))
    db.execute("DELETE FROM api_nonce WHERE seen_at < ?", (iso(now_utc() - timedelta(hours=1)),))


# ---------------------------------------------------------------- headers

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; "
       "connect-src 'self'; font-src 'self'; media-src 'self' blob:; object-src 'none'; base-uri 'none'; "
       "frame-ancestors 'none'; form-action 'self'")


def security_headers(response):
    if "sandbox" not in response.headers.get("Content-Security-Policy", ""):  # downloads keep their stricter sandbox policy
        response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    # Location: asked by the buyer and business portals only, and only after the person agrees in the browser.
    geo = "(self)" if request.path.rstrip("/") in ("/portal", "/seller") else "()"
    response.headers["Permissions-Policy"] = f"camera=(self), microphone=(), geolocation={geo}, payment=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers.pop("Server", None)
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    cfg = current_app.config["AMLG"]
    if request.is_secure and cfg.hsts_max_age > 0:
        # Only on HTTPS responses (browsers ignore it on http) and only once HTTPS is configured.
        value = f"max-age={cfg.hsts_max_age}"
        if cfg.hsts_include_subdomains:
            value += "; includeSubDomains"
        if cfg.hsts_preload:
            value += "; preload"
        response.headers["Strict-Transport-Security"] = value
    return response


def install(app: Flask) -> None:
    @app.before_request
    def _before():
        cfg = current_app.config["AMLG"]
        if cfg.force_https and not request.is_secure and request.path != "/api/health":
            # request.is_secure honours X-Forwarded-Proto only from a trusted proxy address
            # (app.proxy); an arbitrary client header is never trusted.
            if request.method in ("GET", "HEAD"):
                return redirect(request.url.replace("http://", "https://", 1), code=308)
            raise ApiError(400, "https_required", "HTTPS is required.")
        apply_rate_limit()
        cleanup_sessions()
        load_session()
        check_csrf()
        from . import privacy
        privacy.guard()

    app.after_request(security_headers)


# ---------------------------------------------------------------- tamper-evident audit log

_audit_lock = threading.Lock()


def _audit_payload(r: dict) -> str:
    keys = ("account_id", "username", "action", "entity", "entity_id", "details", "ip", "created_at", "actor_type", "bank_id")
    return json.dumps([r.get(k) for k in keys], ensure_ascii=False, separators=(",", ":"))


def audit(action: str, entity: str | None = None, entity_id=None, details: dict | None = None) -> None:
    acc = getattr(g, "account", None)
    cust = getattr(g, "customer", None)
    client = getattr(g, "api_client", None)
    bank_id = None
    if client:
        actor_type, account_id, username, bank_id = "api_client", None, f"api:{client['name']}", client.get("bank_id")
    elif audience() and cust:
        actor_type, account_id, username, bank_id = "customer", None, f"customer:{cust['user_id']}", cust.get("bank_id")
    elif audience():
        actor_type, account_id, username = "customer", None, None
    elif acc:
        actor_type, account_id, username, bank_id = "staff", acc["account_id"], acc["username"], acc.get("bank_id")
    else:
        actor_type, account_id, username = "staff", None, None
    write_audit(get_db(), {
        "account_id": account_id, "username": username, "action": action, "entity": entity,
        "entity_id": None if entity_id is None else str(entity_id),
        "details": json.dumps(details, ensure_ascii=False) if details else None,
        "ip": client_ip(), "created_at": iso(now_utc()), "actor_type": actor_type, "bank_id": bank_id,
    })


def write_audit(conn, r: dict) -> None:
    """Append one entry, chained to the previous one: entry_hash = HMAC(key, prev_hash | entry).

    The database triggers stop casual edits; the keyed chain makes any edit, deletion or
    insertion by somebody holding the database file (but not the key) detectable. External copies
    (AMLG_AUDIT_FILE / AMLG_AUDIT_SYSLOG) are shipped by the scheduler from committed entries only."""
    with _audit_lock:
        prev = conn.execute("SELECT entry_hash FROM audit_log WHERE entry_hash IS NOT NULL ORDER BY audit_id DESC LIMIT 1").fetchone()
        prev_hash = prev["entry_hash"] if prev else "genesis"
        entry_hash = crypto.mac("audit-chain", prev_hash + "|" + _audit_payload(r))
        cur = conn.execute(
            "INSERT INTO audit_log(account_id, username, action, entity, entity_id, details, ip, created_at, actor_type, bank_id,"
            " prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (r["account_id"], r["username"], r["action"], r["entity"], r["entity_id"], r["details"], r["ip"],
             r["created_at"], r["actor_type"], r["bank_id"], prev_hash, entry_hash))
        _ = cur  # external copies (file / syslog over TLS) are delivered by services/audit_export.py


def verify_audit_chain(conn) -> dict:
    rows = conn.execute("SELECT * FROM audit_log WHERE entry_hash IS NOT NULL ORDER BY audit_id").fetchall()
    prev = "genesis"
    for r in rows:
        d = dict(r)
        if d["prev_hash"] != prev:
            return {"ok": False, "checked": rows.index(r), "broken_at": d["audit_id"], "problem": "chain link mismatch"}
        if not hmac.compare_digest(crypto.mac("audit-chain", prev + "|" + _audit_payload(d)), d["entry_hash"]):
            return {"ok": False, "checked": rows.index(r), "broken_at": d["audit_id"], "problem": "entry altered"}
        prev = d["entry_hash"]
    unchained = conn.execute("SELECT COUNT(*) FROM audit_log WHERE entry_hash IS NULL").fetchone()[0]
    return {"ok": True, "checked": len(rows), "legacy_unchained": unchained, "last_hash": prev}


# ---------------------------------------------------------------- masking

def mask(value: str | None, keep: int = 4) -> str | None:
    if value is None:
        return None
    if len(value) <= keep:
        return "•" * len(value)
    return "•" * (len(value) - keep) + value[-keep:]
