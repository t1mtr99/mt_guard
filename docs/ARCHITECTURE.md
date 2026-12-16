# Architecture

## Layout

```
backend/
  app/
    __init__.py          application factory, static serving
    config.py            environment configuration
    db.py                SQLite connection, atomic()/savepoints, forward-only migrations
    security.py          sessions, CSRF, RBAC, rate limiting, headers, audit, masking
    validation.py        server-side validators (money in centimes, dates, IPs, List<String>)
    errors.py            ApiError and safe error responses
    domain/types.py      UserKind, TransactionType (class), LegalForm (class), RiskLevel
    migrations/          001_domain.sql (MCD), 002_platform.sql (staff, alerts, audit)
    services/            business logic per module (no HTTP code)
    detection/           features.py → rules.py → engine.py
    api/                 thin Flask blueprints (auth, domain, fraud, admin, portal)
    totp.py              RFC 6238 two-factor codes (standard library only)
  manage.py              init-db, create-admin, scan, run
  tests/                 pytest suite
frontend/
  index.html
  css/app.css            design system
  js/lib/                dom (XSS-safe builder), api, router, state, format
  js/components/         shell, table, form, filters, charts, dialogs/drawers/toasts
  js/pages/              one module per application module (staff app)
  portal.html, css/portal.css, js/portal/   customer portal (Guardian Pay)
docs/
```

## Data model mapping (MCD → SQLite)

| MCD | Physical | Notes |
|---|---|---|
| USER | `"user"` | `kind` ∈ {P, ORG} carries the specialization; `UNIQUE(user_id, kind)` |
| P_USER / ORG_USER | `p_user`, `org_user` | FK `(user_id, kind)` with a fixed kind ⇒ **exclusive**; created in the same DB transaction as USER and required by triggers ⇒ **total** |
| usual_locations : List<String> | `user_usual_location(user_id, position, location)` | One row per element, ordered, unique per user. API/forms always use a JSON array |
| legal_form : Class | `legal_form(code, label, description)` + FK from `org_user` | Administered in Settings |
| transaction_type : Class | `transaction_type(code, sender_kind, receiver_kind)` seeded with P2P, P2B, B2B | Validated in the service **and** by a trigger |
| SENDS / RECEIVES | `transaction.sender_id / receiver_id` NOT NULL FKs | (1,1) on TRANSACTION |
| CONCERNS | `transaction.product_id` nullable FK | (0,1) |
| USES_QR | `transaction.qr_code_id` nullable FK | (0,1) |
| DEVICE | `device(device_id INTEGER PK, device_IP NOT NULL, device_location NOT NULL)` (migration 007) | IP validated and normalised (IPv4/IPv6) |
| USES_DEVICE | `transaction.device_id` nullable FK → `device` (RESTRICT) + `device_ref` (channel identifier) | (0,1); IP stays a transaction attribute |
| Amounts | INTEGER centimes | API exchanges DZD decimals (max 2 places) |
| transaction_status | `transaction.transaction_status` CHECK ∈ {APPROVED, REVIEW, BLOCKED}, default REVIEW | Decision metadata in `status_*` columns; immutable `transaction_status_history` (migration 003) |

Calculated indicators (average amount, rate per day, deviation, QR reuse count, short-interval
counts, distinct recipients, min/max/daily totals, unusual hours, shared devices/IPs, device
changes) are **never stored**: they are computed by SQL aggregates in
`services/users.py`, `services/analytics.py`, `services/catalog.py` and `detection/features.py`.

Platform tables (`staff_account`, `staff_session`, `app_setting`, `risk_assessment`, `alert`,
`alert_event`, `audit_log`) live in a separate migration and do not alter the financial model.

## Customer portal

```
Customer browser ──/api/portal/*──► portal blueprint ──► services/portal.py
                                                         │ validate (sender = signed-in customer)
                                                         │ transactions.create_transaction()   ← same TRANSACTION table
                                                         │ detection.engine (features → rules → score → status → alert)
                                                         │ demo simulator → processing gate (authorize_processing)
                                                         └ portal_payment (idempotency key, method, simulated result)
Staff app ──/api/transactions, /api/alerts…──► sees the same rows at once (channel = portal)
```

- **No second user model.** A customer is a USER (P_USER or ORG_USER). `customer_credential` only
  holds the sign-in secret; `customer_session` the sessions; `customer_activation` one-time codes.
- **Separation.** Customer cookie `amlg_customer` is read only under `/api/portal/`; the staff cookie
  is ignored there. Every staff route uses `@require(...)`, every portal route `@require_customer`.
- **What customers see.** Their own payments (as payer, and as payee once APPROVED), a status label and
  a fixed message. Never risk scores, rules, indicators, analysts' notes or other customers' identifiers
  (a recipient is shown as "First-name L.").
- **Signals collected.** Amount; time (server clock, `AMLG_TIMEZONE`); frequency (from history);
  declared location (one of the 58 wilayas) compared with `usual_locations`; device (`X-Device-Id`, a
  random per-browser identifier, prefixed `web-`); IP (server side); QR code; product.

## Detection pipeline

1. **Feature extraction** (`detection/features.py`) — point-in-time: only transactions
   strictly before the assessed one (date, time, id) are used, so re-scoring history
   reproduces what a live system would have produced.
2. **Detector** — `RuleBasedDetector` (default, `rules-1.0.0`): 14 explainable rules; each
   fired rule adds its configurable weight; score capped at 100.
3. **Risk level** — Low / Medium / High / Critical from configurable cut-offs (25 / 50 / 75).
4. **Transaction status** — while the status is automatic, the level is mapped to
   APPROVED / REVIEW / BLOCKED (`services/transaction_status.py`, thresholds configurable).
   Manual decisions are never changed by detection.
5. **Persistence** — `risk_assessment` keeps the latest result with fired rules and all
   indicators. When the level reaches the alert threshold an `alert` is opened; untouched
   alerts are closed automatically if a re-score drops below the threshold; alerts under
   investigation keep their status.

Every result records `detector` and `detector_version`. The UI labels rule-based results as
"rule-based baseline (not a trained model)".

### Plugging a trained model

`ModelDetector` loads a scikit-learn-style estimator (needs `predict_proba`) when
`AMLG_MODEL_PATH` is set. It receives the feature vector in `features.FEATURE_NAMES` order,
returns `round(p(fraud) × 100)` as the score and still attaches rule explanations.
Only load model files you trust (joblib/pickle can execute code). Train on labelled
outcomes — the alert workflow's `confirmed_fraud` / `false_positive` statuses are the
natural source of labels.

## Security

Three caller types, never interchangeable: staff (cookie + CSRF + mandatory TOTP), customers (separate
cookie + CSRF + mandatory TOTP), machine clients (OAuth2 client credentials + HMAC-signed requests,
least-privilege scopes; legacy static tokens limited to `transactions:authorize`). Humans never use
machine credentials and machines never use human OTP codes.

- Passwords: scrypt (werkzeug); policy ≥ 12 chars with letters and digits; constant-time
  path for unknown users. After 5 failures an (account, IP) pair waits 15 minutes; other IPs are not
  affected, and the message is the same whether the account exists, is wrong or is waiting.
- Two-factor (everyone, `AMLG_REQUIRE_2FA=1`): until enrolled, a session can only reach the enrolment
  and preference endpoints (`mfa_enrollment_required`). TOTP secrets are encrypted with AES-256-GCM
  (key outside the database, bound to the owner by associated data); recovery codes are keyed hashes;
  codes cannot be replayed; 5 attempts per 5 minutes.
- Trusted devices: random 256-bit token in an `HttpOnly; SameSite=Strict` cookie (`__Host-` when
  Secure), stored as a keyed hash, valid exactly 7 days from creation, revocable, revoked on password
  change / 2FA reset / "sign out everywhere". It skips the code at sign-in only.
- Step-up: approvals, reversals, exports, staff and API client management, thresholds, customer access,
  import commits, password change and customer payments ≥ 50 000 DZD need a code entered in the last
  5 minutes (`step_up_required` → the UI asks for it and retries once).
- Sessions are bound to the User-Agent that opened them; the Security Center lists sessions, trusted
  devices and sign-in history and can end them one by one or everywhere.
- Client IP: taken from `X-Forwarded-For` only through `ProxyFix` with `AMLG_TRUSTED_PROXIES`.
- Sessions: random 256-bit token in an `HttpOnly; SameSite=Strict; Secure` cookie; only its
  SHA-256 is stored; absolute and idle expiry; rotated at login; revoked on password reset
  or deactivation.
- CSRF: per-session token required in `X-CSRF-Token` for every state-changing request.
- Authorization: `@require(permission)` on every endpoint; roles admin / analyst / viewer.
- SQL injection: parameters everywhere; sort keys mapped through whitelists.
- XSS: the frontend never uses `innerHTML` with data (`h()` builder uses `textContent`);
  strict CSP `default-src 'self'`, no inline scripts or styles.
- CSV export: formula-injection neutralised (`=`, `+`, `-`, `@` prefixed).
- Sensitive data: bank accounts, ID numbers, NIF, phone and email masked for viewers;
  analyst/admin views of a user's full profile are audited.
- Errors: generic JSON messages; no stack traces or SQL in responses.
- Rate limiting: per-IP API limit, sign-in limit, registration limit, per-customer payment, lookup
  and QR limits (in-process; use a shared store such as Redis if you run several workers).
- Database file created with mode 600; expired sessions purged every 10 minutes.
- Audit log and status history are append-only (database triggers) **and** the audit log is a keyed
  hash chain (`entry_hash = HMAC(key, prev_hash | entry)`), verifiable with `manage.py verify-audit` or
  Settings → Audit log → Verify integrity; optional external copy (`AMLG_AUDIT_FILE`). SQLite triggers
  alone are not treated as immutability: anybody with the file can drop them, the chain exposes it.

## Transaction integrity and lifecycle

- Decision (`APPROVED / REVIEW / REJECTED / BLOCKED`) and execution (`processing / executed / failed /
  reversal_requested / reversed`) are separate columns. A CHECK makes execution impossible unless the
  decision is APPROVED. **Approved ≠ Executed.**
- Every transaction carries an HMAC fingerprint of its financial fields. An approval (detection or
  human) is signed over that fingerprint and the status version. The processing gate verifies the
  signature, then sets `processing` with a compare-and-set, so a transaction is handed over once.
  Editing the fields in the database without the key breaks the signature (`integrity_check_failed`).
- Separation of duties: nobody approves a transaction they recorded; creation and import cannot set
  APPROVED. Dual approval (two different people) when risk is high/critical, the status is BLOCKED or
  the amount ≥ `AMLG_DUAL_APPROVAL_AMOUNT_DZD`; detection never auto-approves such amounts.
- An edit invalidates approvals (trigger) and sends an approved transaction back to REVIEW. Once in
  execution, details are frozen (trigger). Transactions are never deleted (trigger); executed ones are
  reversed through a four-eyes pending action, the original record staying unchanged.
- Hybrid policy (default): low → APPROVED, medium → REVIEW, high → REVIEW + escalated alert + dual
  approval, critical → BLOCKED. The rule engine is never presented as an AI model, and its decision
  alone never moves money: in real mode the bank's own system calls the gate and executes.

## Banks (tenants) and the Bank API

`bank` rows are tenants. Staff with a `bank_id` see only their bank's customers, the transactions where
one side is their customer (the other side masked), their alerts, staff, API clients and audit entries;
platform-wide views and settings are refused (`platform_only`). The Bank API (`/api/bank/...`, see
`docs/BANK-API.md`) uses OAuth2 client credentials, 15-minute tokens, HMAC request signatures with
timestamp and single-use nonce, Idempotency-Key on POST, scopes, optional mTLS through the proxy,
secret rotation with a 24 h grace period and signed webhooks with SSRF protection.

## Four-eyes administration

API client creation and rotation, threshold changes, staff 2FA resets and reversals become pending
actions (payload hashed, 24 h expiry) executed only when a different administrator approves.
Threshold sets are versioned and every assessment records the configuration version it used.
- Audit log: logins, failed logins, every create/update/delete, exports, imports,
  threshold changes, detection runs, alert updates, staff changes.
