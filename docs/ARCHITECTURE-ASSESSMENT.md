# Architecture assessment — before the KYC/KYB & risk-intelligence round (2026-12-15)

Inspected: every backend module (`app/`, 12 migrations, 37 tables), detection engine, payment
lifecycle, portal, bank API, MEGU, frontend (staff app 11 pages, portal 9 routes), tests (370).

## 1. Architecture

* **Backend**: Flask 3, raw `sqlite3` (WAL), forward-only migrations `001`→`012`, services layer
  (`app/services/*`), blueprints `auth`, `domain`, `fraud`, `admin`, `portal`, `bank`.
* **Data model**: the official entities `user`, `p_user`, `org_user`, `transaction`, `device`,
  `qr_code`, `product_service` + platform tables (risk, alerts, status history, sessions, MFA,
  audit chain, banks/API clients, payment requests, jobs).
* **Frontend**: vanilla ES modules, `h()` DOM builder, i18n EN/FR/AR with generated RTL CSS,
  strict CSP. Staff app (`index.html`) and customer portal (`portal.html`).
* **Auth**: staff sessions (roles `admin` / `analyst` / `viewer`, optional `bank_id` tenancy,
  `PERMISSIONS` table in `security.py`), customer sessions (persons `P`, companies `ORG`),
  machine clients (OAuth2 client credentials, signed requests, scopes, mTLS option). TOTP 2FA,
  step-up, trusted devices (7 days), dual control for sensitive admin actions.

## 2. Existing features (implemented and tested)

| Area | State |
|---|---|
| Fraud detection | 15 explainable weighted rules (amount, frequency, behaviour, device, QR, location, same-day structuring); score 0–100; levels; per-transaction `risk_assessment` with indicators, detector + version, config version |
| ML | `ModelDetector` adapter: loads a trained classifier **only** when `AMLG_MODEL_PATH` + pinned `AMLG_MODEL_SHA256` are set. **No trained model is shipped or configured**: all current scores are rule-based |
| Pre-payment gate | Every channel (portal QR / account transfer, staff, import, bank API) creates the transaction in `REVIEW` "awaiting detection", scores it, sets `APPROVED / REVIEW / BLOCKED` (`apply_auto_status`); execution only through `authorize_processing` (signed approval, once, compare-and-set); idempotency (portal + bank API); dual approval for large / high-risk; simulator never claims real transfers |
| Alerts / investigation | alert per transaction, workflow states, assignment, events, notes |
| Analytics | dashboard, time series, status breakdowns, device/IP intelligence |
| MEGU | floating assistant on every signed-in page (staff + portal), read-only role-scoped tools, optional Nemotron via OpenRouter with figure verification, rule-engine fallback |
| Security | CSRF, rate limits, HMAC-chained audit + external export, AES-GCM secrets, key-dependency guard, HTTPS/HSTS/proxy handling, file permissions, backups with restore test, jobs with locks |

## 3. Partially implemented

* **AML monitoring**: only transaction-level signals (same-day structuring, frequency, shared
  device/IP). No account-level / multi-transaction patterns (fan-in/out, pass-through, layering
  chains, multi-day structuring, profile inconsistency, high-risk counterparties) and no evidence
  links between related transactions.
* **Customer risk**: per-transaction scores and the user page indicators exist; there is no
  customer-level assessment combining identity, screening, transactions and findings.
* **Reference profile**: `user.avg_transaction_amount_ref` / `transaction_rate_per_day_ref` are
  stored (official import) but not used to compare actual activity with the declared profile.

## 4. Missing

* KYC workflow (identity data, documents, identity matching, address, status tracking, review,
  history, expiry). KYB workflow (registration, activity, address, documents, directors,
  representatives, shareholders, UBO, control). PEP / sanctions screening (no list, no matching,
  no hit review). Unified explainable customer risk. Compliance analytics (KYC/KYB statistics,
  screening, findings, detection performance). Document storage and retention.

## 5. Duplicated functionality

* None significant. `services/assistant.py` (rule engine) and `services/megu_tools.py` overlap by
  design: tools reuse the rule engine's answer builders. `frontend/js/main-ref.js` is not a
  duplicate (reference-data loader shared by `main.js` and settings).

## 6. Security weaknesses / limits (honest list)

* SQLite: single node; adequate for the pilot, not for multi-instance deployment.
* No antivirus / content disarm for uploaded files (needed once documents are accepted:
  this round restricts types by signature and size and never serves them inline).
* No external identity-document authenticity provider: authenticity can only be decided by a
  person (this round records manual decisions, never automatic "authentic" results).
* No external sanctions / PEP data feed (network off, no licence): lists must be loaded by an
  administrator; when none is loaded, screening is reported as **not screened**, never "clear".
* Dependency audits (pip-audit, Bandit, Semgrep) not run here (no network).
* LLM mode sends data to OpenRouter (outside Algeria): requires a data-protection review.

## 7. Integration opportunities (used in this round)

* Reuse `apply_auto_status` as the single escalation point for identity/sanctions decisions, so
  every payment channel inherits it.
* Reuse `user` / `p_user` / `org_user` as the subjects of KYC/KYB cases (no duplicate customer
  tables); reuse `tenancy` for bank isolation, `crypto` for encrypting identity data and
  documents, `audit` for decisions, `jobs` for periodic monitoring, MEGU tools for answers.
