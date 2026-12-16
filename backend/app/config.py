"""Configuration loaded from environment variables. No secrets are hardcoded."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
PROJECT_DIR = BASE_DIR.parent


def _secret(name: str) -> str | None:
    """A secret from NAME, or from the file named by NAME_FILE (first line). Never printed."""
    v = os.environ.get(name, "").strip()
    if v:
        return v
    path = os.environ.get(name + "_FILE", "").strip()
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip().splitlines()[0].strip() or None
        except (OSError, IndexError):
            raise RuntimeError(f"{name}_FILE cannot be read.") from None
    return None


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Config:
    database_path: str
    frontend_dir: str
    session_hours: int
    session_idle_minutes: int
    cookie_secure: bool
    login_max_attempts: int
    login_lock_minutes: int
    rate_limit_per_minute: int
    max_import_bytes: int
    trusted_proxies: int = 0
    customer_session_hours: int = 2
    customer_idle_minutes: int = 15
    register_per_hour: int = 10
    portal_payments_per_10min: int = 20
    portal_max_amount: int = 500_000_000  # centimes = 5 000 000 DZD per payment
    timezone: str = "Africa/Algiers"
    # --- hardening (phase 1-4)
    mode: str = "simulation"                 # 'simulation' or 'real'
    real_banking_ack: str = ""               # must equal REAL_BANKING_ACK to start in real mode
    secret_key: str | None = None            # AMLG_SECRET_KEY (base64, 32+ bytes)
    require_2fa: bool = True                 # every bank staff account must use TOTP (customers: require_customer_2fa)
    dual_control: bool = True                # sensitive admin actions need a second admin
    stepup_minutes: int = 5                  # validity of a step-up verification
    trusted_device_days: int = 7             # fixed by policy: exactly 7 days
    portal_daily_amount: int = 100_000_000   # centimes = 1 000 000 DZD per customer per day
    portal_daily_count: int = 30
    portal_stepup_amount: int = 5_000_000    # centimes = 50 000 DZD: a fresh 2FA code is required
    dual_approval_amount: int = 100_000_000  # centimes = 1 000 000 DZD: two approvers
    oauth_token_minutes: int = 15
    signature_max_skew_seconds: int = 300
    audit_file: str | None = None            # optional append-only JSON-lines copy of the audit log
    backup_dir: str | None = None
    backup_keep: int = 14                    # backups kept by the retention policy (oldest removed first)
    force_https: bool = False                # redirect plain-HTTP requests (honours X-Forwarded-Proto only behind trusted proxies)
    qr_maintain_minutes: int = 5             # scheduler: QR lifecycle period
    backup_hour: int = 2                     # scheduler: daily backup hour (local time)
    # --- production hardening (P2)
    secret_key_file: str | None = None       # AMLG_SECRET_KEY_FILE: key file kept OUTSIDE the database folder
    trusted_proxy_ips: tuple = ()            # AMLG_TRUSTED_PROXY_IPS: addresses / networks of the reverse proxies
    hsts_seconds: int | None = None          # AMLG_HSTS_SECONDS (default: 1 year when AMLG_FORCE_HTTPS=1, else off)
    hsts_include_subdomains: bool = False    # AMLG_HSTS_INCLUDE_SUBDOMAINS
    hsts_preload: bool = False               # AMLG_HSTS_PRELOAD (only after checking hstspreload.org requirements)
    audit_syslog: str | None = None          # AMLG_AUDIT_SYSLOG=host:port  (syslog over TLS, RFC 5425)
    audit_syslog_ca: str | None = None       # AMLG_AUDIT_SYSLOG_CA: CA file to verify the log server (system CAs otherwise)
    alert_webhook: str | None = None         # AMLG_ALERT_WEBHOOK: HTTPS URL notified when a scheduled job fails
    # --- MEGU assistant: optional language model through OpenRouter (off when no key is configured)
    megu_llm: str = "auto"                   # AMLG_MEGU_LLM: auto (on when a key is set) | 1 | 0
    megu_model: str = "nvidia/nemotron-3-ultra-550b-a55b:free"  # AMLG_MEGU_MODEL or OPENROUTER_MODEL (OpenRouter model id)
    megu_timeout: int = 20                   # AMLG_MEGU_TIMEOUT seconds per model call
    openrouter_base_url: str = "https://openrouter.ai/api/v1"  # AMLG_OPENROUTER_BASE_URL
    openrouter_api_key: str | None = field(default=None, repr=False)  # AMLG_OPENROUTER_API_KEY or ..._FILE; never logged
    megu_provider_data_collection: str = "deny"  # AMLG_MEGU_PROVIDER_DATA_COLLECTION: deny | allow (needed by ':free' endpoints)
    # --- KYC / KYB, screening, identity gate
    identity_gate: str = "sanctions"         # AMLG_IDENTITY_GATE: off | sanctions | verified
    kyc_doc_max_bytes: int = 5 * 1024 * 1024 # AMLG_KYC_DOC_MAX_MB
    kyc_retention_years: int = 5             # AMLG_KYC_RETENTION_YEARS (record keeping after the decision)
    ubo_threshold_pct: float = 20.0          # AMLG_UBO_THRESHOLD_PCT (Algeria, executive decree 23-429: 20%)
    screening_threshold: int = 85            # AMLG_SCREENING_THRESHOLD: name similarity (0-100) for a potential match
    # --- verified marketplace, payment authentication, receipts (round "Bank / Seller / Buyer")
    portal_verified_marketplace: bool = True # AMLG_PORTAL_VERIFIED_MARKETPLACE: buying needs approved KYC, selling approved KYB;
                                             # only products of approved, active sellers are offered
    portal_auth_every_payment: bool = True   # AMLG_PORTAL_AUTH_EVERY_PAYMENT: every payment confirmed by a passkey or 2FA
                                             # code bound to that payment (0 = previous rule: code from portal_stepup_amount)
    checkout_minutes: int = 15               # AMLG_CHECKOUT_MINUTES: validity of a buyer's checkout session / product QR session
    live_qr_seconds: int = 120               # AMLG_LIVE_QR_SECONDS: a product's QR code on screen changes after this time, and after every sale
    printed_product_qr: bool = False         # AMLG_PRINTED_PRODUCT_QR=1: also accept the fixed code of printed labels (it never changes)
    auth_challenge_minutes: int = 5          # AMLG_AUTH_CHALLENGE_MINUTES: validity of a payment confirmation challenge
    webauthn_rp_id: str | None = None        # AMLG_WEBAUTHN_RP_ID: passkey domain (default: the request host; required in real mode)
    webauthn_origins: tuple = ()             # AMLG_WEBAUTHN_ORIGINS: allowed https origins (default: the request origin)
    webauthn_rp_name: str = "MTGUARD Pay"    # AMLG_WEBAUTHN_RP_NAME
    smtp_host: str | None = None             # AMLG_SMTP_HOST: e-mail is OFF (outbox rows 'disabled') until set
    smtp_port: int = 587                     # AMLG_SMTP_PORT
    smtp_tls: str = "starttls"               # AMLG_SMTP_TLS: starttls | ssl (plain SMTP is refused)
    smtp_username: str | None = None         # AMLG_SMTP_USERNAME
    smtp_password: str | None = field(default=None, repr=False)  # AMLG_SMTP_PASSWORD or ..._FILE; never logged
    smtp_from: str | None = None             # AMLG_SMTP_FROM
    product_image_max_bytes: int = 2 * 1024 * 1024  # AMLG_PRODUCT_IMAGE_MAX_MB
    # --- three separate portals, bank privacy, optional customer 2FA
    portal_separation: bool = True           # AMLG_PORTAL_SEPARATION: buyers use /portal + /api/portal, businesses /seller +
                                             # /api/seller, with separate cookies; a business cannot use buyer checkout and vice versa
    bank_privacy: bool = True                # AMLG_BANK_PRIVACY: bank staff get aggregates; individual buyers stay private
    require_customer_2fa: bool = False       # AMLG_REQUIRE_CUSTOMER_2FA: 2FA is optional for buyers and sellers (staff: require_2fa)
    stepup_max_attempts: int = 5             # AMLG_STEPUP_MAX_ATTEMPTS: wrong codes / passwords per payment confirmation
    testing: bool = False

    @property
    def email_enabled(self) -> bool:
        return bool(self.smtp_host and self.smtp_from)

    @property
    def megu_llm_enabled(self) -> bool:
        return bool(self.openrouter_api_key) and self.megu_llm != "0"

    @property
    def real_mode(self) -> bool:
        return self.mode == "real"

    @classmethod
    def from_env(cls, **overrides) -> "Config":
        values = dict(
            database_path=os.environ.get("AMLG_DATABASE", str(BASE_DIR / "data" / "amlg.sqlite3")),
            frontend_dir=os.environ.get("AMLG_FRONTEND_DIR", str(PROJECT_DIR / "frontend")),
            session_hours=int(os.environ.get("AMLG_SESSION_HOURS", "8")),
            session_idle_minutes=int(os.environ.get("AMLG_SESSION_IDLE_MINUTES", "30")),
            # Secure cookies by default; set AMLG_COOKIE_SECURE=0 only for local http.
            cookie_secure=_bool("AMLG_COOKIE_SECURE", True),
            login_max_attempts=int(os.environ.get("AMLG_LOGIN_MAX_ATTEMPTS", "5")),
            login_lock_minutes=int(os.environ.get("AMLG_LOGIN_LOCK_MINUTES", "15")),
            rate_limit_per_minute=int(os.environ.get("AMLG_RATE_LIMIT_PER_MINUTE", "300")),
            max_import_bytes=int(os.environ.get("AMLG_MAX_IMPORT_BYTES", str(20 * 1024 * 1024))),
            # Number of reverse proxies in front of the app (nginx = 1). 0 = trust no X-Forwarded-* header.
            trusted_proxies=int(os.environ.get("AMLG_TRUSTED_PROXIES", "0")),
            customer_session_hours=int(os.environ.get("AMLG_CUSTOMER_SESSION_HOURS", "2")),
            customer_idle_minutes=int(os.environ.get("AMLG_CUSTOMER_IDLE_MINUTES", "15")),
            register_per_hour=int(os.environ.get("AMLG_REGISTER_PER_HOUR", "10")),
            portal_payments_per_10min=int(os.environ.get("AMLG_PORTAL_PAYMENTS_PER_10MIN", "20")),
            portal_max_amount=int(float(os.environ.get("AMLG_PORTAL_MAX_AMOUNT_DZD", "5000000")) * 100),
            timezone=os.environ.get("AMLG_TIMEZONE", "Africa/Algiers"),
            mode=os.environ.get("AMLG_MODE", "simulation").strip().lower(),
            real_banking_ack=os.environ.get("AMLG_REAL_BANKING_ACK", ""),
            secret_key=os.environ.get("AMLG_SECRET_KEY") or None,
            require_2fa=_bool("AMLG_REQUIRE_2FA", True),
            dual_control=_bool("AMLG_DUAL_CONTROL", True),
            stepup_minutes=int(os.environ.get("AMLG_STEPUP_MINUTES", "5")),
            portal_daily_amount=int(float(os.environ.get("AMLG_PORTAL_DAILY_AMOUNT_DZD", "1000000")) * 100),
            portal_daily_count=int(os.environ.get("AMLG_PORTAL_DAILY_COUNT", "30")),
            portal_stepup_amount=int(float(os.environ.get("AMLG_PORTAL_STEPUP_AMOUNT_DZD", "50000")) * 100),
            dual_approval_amount=int(float(os.environ.get("AMLG_DUAL_APPROVAL_AMOUNT_DZD", "1000000")) * 100),
            oauth_token_minutes=int(os.environ.get("AMLG_OAUTH_TOKEN_MINUTES", "15")),
            audit_file=os.environ.get("AMLG_AUDIT_FILE") or None,
            backup_dir=os.environ.get("AMLG_BACKUP_DIR") or None,
            backup_keep=max(1, int(os.environ.get("AMLG_BACKUP_KEEP", "14"))),
            force_https=_bool("AMLG_FORCE_HTTPS", False),
            qr_maintain_minutes=max(1, int(os.environ.get("AMLG_QR_MAINTAIN_MINUTES", "5"))),
            backup_hour=min(23, max(0, int(os.environ.get("AMLG_BACKUP_HOUR", "2")))),
            secret_key_file=os.environ.get("AMLG_SECRET_KEY_FILE") or None,
            trusted_proxy_ips=tuple(x.strip() for x in os.environ.get("AMLG_TRUSTED_PROXY_IPS", "").split(",") if x.strip()),
            hsts_seconds=int(os.environ["AMLG_HSTS_SECONDS"]) if os.environ.get("AMLG_HSTS_SECONDS") else None,
            hsts_include_subdomains=_bool("AMLG_HSTS_INCLUDE_SUBDOMAINS", False),
            hsts_preload=_bool("AMLG_HSTS_PRELOAD", False),
            audit_syslog=os.environ.get("AMLG_AUDIT_SYSLOG") or None,
            audit_syslog_ca=os.environ.get("AMLG_AUDIT_SYSLOG_CA") or None,
            alert_webhook=os.environ.get("AMLG_ALERT_WEBHOOK") or None,
            megu_llm=os.environ.get("AMLG_MEGU_LLM", "auto").strip().lower(),
            megu_model=(os.environ.get("AMLG_MEGU_MODEL") or os.environ.get("OPENROUTER_MODEL")
                        or "nvidia/nemotron-3-ultra-550b-a55b:free").strip(),
            megu_provider_data_collection=os.environ.get("AMLG_MEGU_PROVIDER_DATA_COLLECTION", "deny").strip().lower(),
            identity_gate=os.environ.get("AMLG_IDENTITY_GATE", "sanctions").strip().lower(),
            kyc_doc_max_bytes=int(float(os.environ.get("AMLG_KYC_DOC_MAX_MB", "5")) * 1024 * 1024),
            kyc_retention_years=max(1, int(os.environ.get("AMLG_KYC_RETENTION_YEARS", "5"))),
            ubo_threshold_pct=float(os.environ.get("AMLG_UBO_THRESHOLD_PCT", "20")),
            screening_threshold=min(100, max(50, int(os.environ.get("AMLG_SCREENING_THRESHOLD", "85")))),
            portal_verified_marketplace=_bool("AMLG_PORTAL_VERIFIED_MARKETPLACE", True),
            portal_auth_every_payment=_bool("AMLG_PORTAL_AUTH_EVERY_PAYMENT", True),
            checkout_minutes=min(60, max(2, int(os.environ.get("AMLG_CHECKOUT_MINUTES", "15")))),
            live_qr_seconds=min(3600, max(30, int(os.environ.get("AMLG_LIVE_QR_SECONDS", "120")))),
            printed_product_qr=_bool("AMLG_PRINTED_PRODUCT_QR", False),
            auth_challenge_minutes=min(10, max(1, int(os.environ.get("AMLG_AUTH_CHALLENGE_MINUTES", "5")))),
            webauthn_rp_id=(os.environ.get("AMLG_WEBAUTHN_RP_ID") or "").strip().lower() or None,
            webauthn_origins=tuple(x.strip().rstrip("/") for x in os.environ.get("AMLG_WEBAUTHN_ORIGINS", "").split(",") if x.strip()),
            webauthn_rp_name=os.environ.get("AMLG_WEBAUTHN_RP_NAME", "MTGUARD Pay").strip()[:64] or "MTGUARD Pay",
            smtp_host=(os.environ.get("AMLG_SMTP_HOST") or "").strip() or None,
            smtp_port=int(os.environ.get("AMLG_SMTP_PORT", "587")),
            smtp_tls=os.environ.get("AMLG_SMTP_TLS", "starttls").strip().lower(),
            smtp_username=(os.environ.get("AMLG_SMTP_USERNAME") or "").strip() or None,
            smtp_password=_secret("AMLG_SMTP_PASSWORD"),
            smtp_from=(os.environ.get("AMLG_SMTP_FROM") or "").strip() or None,
            product_image_max_bytes=int(float(os.environ.get("AMLG_PRODUCT_IMAGE_MAX_MB", "2")) * 1024 * 1024),
            portal_separation=_bool("AMLG_PORTAL_SEPARATION", True),
            bank_privacy=_bool("AMLG_BANK_PRIVACY", True),
            require_customer_2fa=_bool("AMLG_REQUIRE_CUSTOMER_2FA", False),
            stepup_max_attempts=min(10, max(1, int(os.environ.get("AMLG_STEPUP_MAX_ATTEMPTS", "5")))),
            megu_timeout=max(3, min(120, int(os.environ.get("AMLG_MEGU_TIMEOUT", "20")))),
            openrouter_base_url=os.environ.get("AMLG_OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1").strip(),
            openrouter_api_key=_secret("AMLG_OPENROUTER_API_KEY") or _secret("OPENROUTER_API_KEY"),
        )
        values.update(overrides)
        cfg = cls(**values)
        cfg.validate()
        return cfg

    @property
    def proxy_networks(self) -> tuple:
        """Reverse proxies whose X-Forwarded-For / X-Forwarded-Proto are believed. Explicit addresses
        only; the older AMLG_TRUSTED_PROXIES=N alone means a proxy on this machine (loopback)."""
        import ipaddress
        if self.trusted_proxy_ips:
            return tuple(ipaddress.ip_network(x, strict=False) for x in self.trusted_proxy_ips)
        if self.trusted_proxies > 0:
            return (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))
        return ()

    @property
    def hsts_max_age(self) -> int:
        if self.hsts_seconds is not None:
            return max(0, self.hsts_seconds)
        return 31536000 if self.force_https else 0

    def validate(self) -> None:
        import ipaddress
        if self.mode not in ("simulation", "real"):
            raise RuntimeError("AMLG_MODE must be 'simulation' or 'real'.")
        for x in self.trusted_proxy_ips:
            try:
                net = ipaddress.ip_network(x, strict=False)
            except ValueError:
                raise RuntimeError(f"AMLG_TRUSTED_PROXY_IPS: '{x}' is not an IP address or network.") from None
            if net.prefixlen == 0:
                raise RuntimeError("AMLG_TRUSTED_PROXY_IPS must list the proxies; trusting every address is refused.")
        if self.hsts_preload and (self.hsts_max_age < 31536000 or not self.hsts_include_subdomains):
            raise RuntimeError("AMLG_HSTS_PRELOAD needs AMLG_HSTS_SECONDS >= 31536000 and AMLG_HSTS_INCLUDE_SUBDOMAINS=1.")
        if self.alert_webhook and not self.alert_webhook.startswith("https://"):
            raise RuntimeError("AMLG_ALERT_WEBHOOK must be an https:// URL.")
        if self.identity_gate not in ("off", "sanctions", "verified"):
            raise RuntimeError("AMLG_IDENTITY_GATE must be off, sanctions or verified.")
        if not 0 < self.ubo_threshold_pct <= 100:
            raise RuntimeError("AMLG_UBO_THRESHOLD_PCT must be between 0 and 100.")
        if self.megu_provider_data_collection not in ("deny", "allow"):
            raise RuntimeError("AMLG_MEGU_PROVIDER_DATA_COLLECTION must be deny or allow.")
        if self.megu_llm not in ("auto", "1", "0"):
            raise RuntimeError("AMLG_MEGU_LLM must be auto, 1 or 0.")
        if self.megu_llm == "1" and not self.openrouter_api_key:
            raise RuntimeError("AMLG_MEGU_LLM=1 needs AMLG_OPENROUTER_API_KEY or AMLG_OPENROUTER_API_KEY_FILE.")
        if self.openrouter_api_key:
            from urllib.parse import urlparse
            u = urlparse(self.openrouter_base_url)
            if not (u.scheme == "https" or (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1"))):
                raise RuntimeError("AMLG_OPENROUTER_BASE_URL must be https:// (plain http is accepted only for localhost tests).")
            if not self.megu_model or not re.fullmatch(r"[A-Za-z0-9._\-]+/[A-Za-z0-9._:\-]+", self.megu_model):
                raise RuntimeError("AMLG_MEGU_MODEL must be an OpenRouter model id such as nvidia/nemotron-3-ultra-550b-a55b:free.")
        if self.smtp_tls not in ("starttls", "ssl"):
            raise RuntimeError("AMLG_SMTP_TLS must be starttls or ssl (plain SMTP is not allowed).")
        if self.smtp_host and not self.smtp_from:
            raise RuntimeError("AMLG_SMTP_FROM is required when AMLG_SMTP_HOST is set.")
        for o in self.webauthn_origins:
            if not (o.startswith("https://") or o.startswith("http://localhost") or o.startswith("http://127.0.0.1")):
                raise RuntimeError("AMLG_WEBAUTHN_ORIGINS must be https:// origins (http only for localhost).")
        if self.trusted_device_days != 7:
            raise RuntimeError("Trusted devices are valid exactly 7 days by policy.")
        if self.real_mode:
            problems = []
            if self.real_banking_ack != REAL_BANKING_ACK:
                problems.append(f"AMLG_REAL_BANKING_ACK must be '{REAL_BANKING_ACK}'")
            if not self.secret_key and not self.secret_key_file:
                problems.append("AMLG_SECRET_KEY or AMLG_SECRET_KEY_FILE must be set")
            if self.secret_key_file and Path(self.secret_key_file).resolve().parent == Path(self.database_path).resolve().parent:
                problems.append("AMLG_SECRET_KEY_FILE must not be in the database folder")
            if not self.cookie_secure:
                problems.append("AMLG_COOKIE_SECURE must be 1")
            if not self.require_2fa:
                problems.append("AMLG_REQUIRE_2FA cannot be disabled")
            if not self.dual_control:
                problems.append("AMLG_DUAL_CONTROL cannot be disabled")
            if not self.force_https:
                problems.append("AMLG_FORCE_HTTPS must be 1")
            if not self.webauthn_rp_id or not self.webauthn_origins:
                problems.append("AMLG_WEBAUTHN_RP_ID and AMLG_WEBAUTHN_ORIGINS must be set (passkeys are bound to your domain)")
            if not self.portal_verified_marketplace:
                problems.append("AMLG_PORTAL_VERIFIED_MARKETPLACE cannot be disabled")
            if not self.portal_auth_every_payment:
                problems.append("AMLG_PORTAL_AUTH_EVERY_PAYMENT cannot be disabled")
            if not self.portal_separation:
                problems.append("AMLG_PORTAL_SEPARATION cannot be disabled")
            if not self.bank_privacy:
                problems.append("AMLG_BANK_PRIVACY cannot be disabled")
            if problems:
                raise RuntimeError("Refusing to start in real banking mode: " + "; ".join(problems))


# Real banking mode is only for an authorised integration that passed sandbox tests and a
# legal and security review. The operator must type this sentence to enable it.
REAL_BANKING_ACK = "authorised-bank-integration-reviewed"
