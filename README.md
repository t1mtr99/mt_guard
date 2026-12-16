# MTGUARD — financial security intelligence (AML & fraud detection)

*Formerly “AML Guardian”. Internal identifiers (`amlg` cookies, `AMLG_*` variables, database names) are unchanged on purpose.*

Transaction monitoring, explainable risk scoring and alert investigation, built on the
simplified MCD in `Database_architecture.docx` (USER with P / ORG specialization,
TRANSACTION, PRODUCT_SERVICE, QR_CODE), with a separate **customer portal (MTGUARD Pay)**
where customers initiate payments that go through the AML engine before completion.

| Interface | URL | Who |
|---|---|---|
| Public homepage | `/` | Everybody: entry points for businesses and for customers |
| Customer portal (MTGUARD Pay) | `/portal` | Buyers (individuals) |
| Business portal (MTGUARD Business) | `/seller` | Verified businesses and merchants |
| Bank administration | `/bank` | Bank staff: admin, analyst, viewer. Not linked from the homepage |

The three have separate addresses, sessions, APIs and permissions: see `docs/PORTALS.md`.

The database ships **empty**. Data comes from the two customer portals; extracted files can be loaded
by the server operator from the command line (see *Loading your data*).

## Stack

| Layer | Choice | Why |
|---|---|---|
| Backend | Python 3.11+, Flask 3, SQLite (stdlib `sqlite3`) | One dependency, no ORM; SQL is explicit and parameterised |
| Frontend | Vanilla ES modules, hand-written CSS and SVG charts | No build step, no CDN, strict CSP (`script-src 'self'`) |
| Detection | Rule-based explainable baseline + model adapter | A trained model can be plugged in later without UI/API changes |

## Run locally

```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

export AMLG_COOKIE_SECURE=0          # only for http://localhost; keep 1 behind HTTPS
python manage.py init-db
python manage.py create-admin admin  # prompts for a password (12+ chars, letters and digits)
python manage.py run --port 8000     # home http://localhost:8000 · /portal · /seller · bank: /bank  (use localhost: location needs it or HTTPS)
```

## Production

```bash
pip install --require-hashes -r requirements.txt   # after pip-compile --generate-hashes (see the file)
pip-audit -r requirements.txt                       # not run in this delivery (no network) — run it before going live
# New installation: a key from a secrets manager (AMLG_SECRET_KEY) or a file OUTSIDE the database folder.
# Existing installation: never generate a new key - move the current one (verified, nothing deleted):
python manage.py key-move --to /etc/amlg/keys/amlg.key      # then AMLG_SECRET_KEY_FILE=/etc/amlg/keys/amlg.key
export AMLG_COOKIE_SECURE=1 AMLG_FORCE_HTTPS=1 AMLG_TRUSTED_PROXY_IPS=127.0.0.1,::1 AMLG_REQUIRE_2FA=1 AMLG_DUAL_CONTROL=1
export AMLG_AUDIT_FILE=/var/log/amlg-audit/audit.jsonl     # and/or AMLG_AUDIT_SYSLOG=logs.example.dz:6514
python manage.py https-check https://amlg.example.dz      # certificate, http->https redirect, HSTS
python manage.py init-db && python manage.py create-admin admin   # 2FA enrolment is forced at first sign-in
waitress-serve --listen=127.0.0.1:8000 wsgi:app    # behind nginx with HTTPS (and mTLS for bank clients if used)
```

Run **one** worker process (request rate limits are kept in memory; move them to Redis before
scaling out — the two-factor lockout is already stored in the database). Put the database on an
encrypted disk and back it up encrypted.

**Scheduled jobs (required):** run `python manage.py scheduler` as a service
(`deploy/systemd/amlg-scheduler.service`) **or** the timers in `deploy/systemd/` / `deploy/cron.example`:

| Job | Period | Command |
|---|---|---|
| QR lifecycle (expiry, exhaustion, replacement codes) | 5 min | `manage.py qr-maintain` |
| Webhook delivery | 1 min | `manage.py deliver-webhooks` |
| Backup (checksum + restore test + retention) | daily | `manage.py backup` |
| Customer e-mails (only when `AMLG_SMTP_HOST` is set) | 1 min | `manage.py deliver-emails` |
| Audit-chain check | daily | `manage.py verify-audit` |
| External audit copy (file / syslog over TLS) | 1 min | `manage.py audit-ship` |
| Health check for monitoring (exit code 1 when a job failed / is overdue) | 15 min | `manage.py jobs --check` |

Every run is recorded (`manage.py jobs`, Settings → System) and holds a lock, so the same job never
runs twice at once; failures are retried, logged at ERROR level, written to the audit log and posted to
`AMLG_ALERT_WEBHOOK` when set (systemd units also have `OnFailure=`). Restore: stop the app, `manage.py restore-test FILE`, then
`manage.py restore FILE --yes` (the current database is saved first). TLS: `deploy/nginx.conf.example`.

### Simulation mode vs. real banking mode

`AMLG_MODE=simulation` (default): no bank is connected; approved portal payments go through the real
processing gate and are marked *executed by the simulator*; nothing moves. `seed-demo` loads fictional data.
`AMLG_MODE=real` refuses to start unless `AMLG_SECRET_KEY` or `AMLG_SECRET_KEY_FILE` (outside the database folder, owner-only), secure cookies, mandatory 2FA and dual
control are on **and** `AMLG_REAL_BANKING_ACK` is set — which must only be done after an authorised bank
integration, sandbox tests and a legal (Law 18-07) and security review. In real mode the simulator is off:
the bank calls the processing gate and reports the execution through the Bank API.

### Environment variables

See `.env.example` for the complete, commented list. Main ones:

| Variable | Default | Purpose |
|---|---|---|
| `AMLG_MODE` | `simulation` | `simulation` or `real` (guarded, see above) |
| `AMLG_SECRET_KEY` | unset | Master key (from a secrets manager): encrypted 2FA/signing secrets, approval signatures, audit chain |
| `AMLG_SECRET_KEY_FILE` | unset | Key file outside the database folder (owner-only, checked at start) |
| `AMLG_DATABASE` | `backend/data/amlg.sqlite3` | SQLite file (created with mode 600) |
| `AMLG_COOKIE_SECURE` | `1` | Secure flag + `__Host-` prefix on cookies |
| `AMLG_TRUSTED_PROXY_IPS` | unset | Addresses / networks of the reverse proxies whose forwarded headers are believed (client IP, scheme, mTLS). `AMLG_TRUSTED_PROXIES=N` alone now means loopback only |
| `AMLG_REQUIRE_2FA` | `1` | Mandatory TOTP for every bank staff member |
| `AMLG_REQUIRE_CUSTOMER_2FA` | `0` | 2FA of buyers and businesses: optional (`0`) or mandatory (`1`) |
| `AMLG_PORTAL_SEPARATION` | `1` | Separate buyer / business portals; cannot be disabled in real mode |
| `AMLG_BANK_PRIVACY` | `1` | Bank staff never see individual buyers; cannot be disabled in real mode |
| `AMLG_DUAL_CONTROL` | `1` | Four-eyes approval of sensitive operations |
| `AMLG_STEPUP_MINUTES` | `5` | Validity of a fresh code for sensitive operations |
| `AMLG_PORTAL_DAILY_AMOUNT_DZD` / `_COUNT` | `1000000` / `30` | Customer daily limits |
| `AMLG_PORTAL_STEPUP_AMOUNT_DZD` | `50000` | Customer payments from this amount ask for a code |
| `AMLG_DUAL_APPROVAL_AMOUNT_DZD` | `1000000` | Never auto-approved, two approvers required |
| `AMLG_AUDIT_FILE` | unset | Append-only, encrypted JSON-lines copy of the audit log |
| `AMLG_AUDIT_SYSLOG` / `_CA` | unset | Syslog server over TLS (RFC 5425) for the audit copy, and its CA |
| `AMLG_ALERT_WEBHOOK` | unset | HTTPS URL notified when a scheduled job fails |
| `AMLG_HSTS_SECONDS` / `_INCLUDE_SUBDOMAINS` / `_PRELOAD` | 1 year with `FORCE_HTTPS` / `0` / `0` | HSTS, sent only on HTTPS responses |
| `AMLG_FORCE_HTTPS` | `0` | Redirect HTTP→HTTPS (308); required in real mode |
| `AMLG_BACKUP_DIR` / `_KEEP` / `_HOUR` | `data/backups` / `14` / `2` | Backup location, retention, daily hour |
| `AMLG_QR_MAINTAIN_MINUTES` | `5` | QR lifecycle period of `manage.py scheduler` |
| `AMLG_MODEL_PATH` / `_VERSION` / `_SHA256` | unset | Optional model, loaded only if its hash matches |

No secret is stored in the code. Copy `.env.example` if you use an env loader.

## Loading your data

The bank's staff have no import screen and no import API. The operator of the server loads UTF-8 CSV files
of the official schema, in this order so that references resolve: `users`, `org_users`, `p_users`,
`products`, `qr_codes`, `devices`, `transactions`:

```
cd backend
python manage.py import users users.csv            # checks every row, writes nothing
python manage.py import users users.csv --commit   # all-or-nothing
```

The official column names are used (`bank_acount_nuber`, `NIF`, `NIN`, `max_price`, `qr_exipiration`,
`pr_code_id`, `transaction_ID`…). The same file cannot be imported twice. Amounts are DZD in files and in
the API, centimes in the database. When `usual_locations` lists several places, the first one is kept.

## Customer portal (MTGUARD Pay)

- **Accounts.** New customers register themselves (this creates a normal USER with its P_USER or
  ORG_USER profile). Customers already in the bank's data get a one-time **activation code** from an
  administrator (user page → Customer portal → Issue activation code), so no duplicate USER is created.
- **Paying.** Shop catalog, product page, then a three-step payment: details (pay a merchant or send
  money, account transfer or QR code, amount, current location) → review → confirm.
- **AML first.** The payment is written as a TRANSACTION and scored by the detection engine in the same
  database transaction. The customer then sees *Approved*, *On hold* or *Declined* with a plain message;
  scores, rules and analysts' notes are never shown to customers.
- **Demonstration only.** No payment gateway is connected. A clearly labelled simulator asks the
  processing gate whether the payment could proceed. **No money is moved.**
- **Merchant QR payments.** A business account opens **Receive**, enters the amount (and optionally a
  product and a note) and shows the QR code (`MTG:1:MP:<PR-reference>`, single use, 5 min–24 h). The
  customer taps **Scan QR Code** (camera inside the page; BarcodeDetector or the bundled decoder, rear
  camera, torch and camera switch when available) or types the reference, checks the confirmation
  screen and confirms. Amount, merchant and product always come from the server; the request is
  marked used in the same database transaction as the payment, so it can never be paid twice. Both
  sides then see the same status (paid / processing / under review / declined / expired / cancelled).
- **Send money by QR.** Profile → *Receive money* shows a personal code `MTG:1:ACC:<token>` (no account
  number inside, renewable) that fills the recipient of *Send money*.
- Older codes still work: product codes `AMLG-P:…` and `AMLG-QR:<qr_code_id>:<merchant_user_id>`.
- **Staff side.** Portal payments appear at once in Transactions (filter *Channel: Customer portal*),
  Alerts, Dashboard and Analytics, with device, IP, location and the detection reasons.

## MEGU, the assistant on every signed-in page

A small mascot at the bottom-right of every signed-in page — staff app (admin, analyst, viewer; platform
or bank staff) **and** customer portal (persons and companies) — opens a compact chat panel. There is no
MEGU page or route: only the floating widget. It is hidden on sign-in, registration and enrolment screens
and removed, with its conversation, at sign-out.

**Data access.** MEGU reads the database only through read-only backend tools
(`backend/app/services/megu_tools.py`) that call the existing services. The caller's identity, role,
permissions and bank come from the server session — never from the question, the browser or the model:

| Who | Tools (what MEGU can read) |
|---|---|
| admin / analyst | a transaction, a user, open alerts, alerts **assigned to them**, transaction search, detection rules, amount thresholds |
| viewer | the same except assigned alerts (viewers do not work alerts); masked fields stay masked |
| bank staff (any role with a bank) | the same, limited to their bank (other banks' records answer as "not found") |
| admin / analyst (compliance) | a customer's verification, screening, automated risk and its drivers, open AML findings; compliance overview |
| customer — person | their own summary, payments, one payment by reference, daily limits, own verification status |
| customer — company | the same, plus their own merchant payment requests |

No tool accepts SQL, a column, a sort expression or an identity: arguments are validated identifiers,
enumerations and bounded numbers. Each record opened is audited (`assistant.lookup` /
`portal.assistant.lookup`); the question and answer text are never stored.

**Two answer modes.** Without configuration MEGU uses its **rule engine** (keyword routing in English,
French and Arabic to the same tools). With an OpenRouter key (`AMLG_OPENROUTER_API_KEY` or
`AMLG_OPENROUTER_API_KEY_FILE`, or the aliases `OPENROUTER_API_KEY` / `OPENROUTER_MODEL`) it uses **NVIDIA
Nemotron through OpenRouter** (`AMLG_MEGU_MODEL`, default `nvidia/nemotron-3-ultra-550b-a55b:free`) with function calling: the model only sees the tools allowed for the
caller, the server re-checks every call, and every number of 2+ digits in its wording must appear in the
tool results, otherwise the answer is discarded and the rule engine answers. The figures shown in the
cards always come from the records. If the model is unreachable, the rule engine answers. Requests ask
OpenRouter for providers that do not keep the data (`provider.data_collection = deny`, the default). OpenRouter's
`:free` endpoints are served under terms that allow the provider to collect the prompts, so with the default
`deny` they may be refused and MEGU falls back to its rule engine; `AMLG_MEGU_PROVIDER_DATA_COLLECTION=allow`
lifts that restriction — only after your data-protection review, because customer data would then be
collected by the model provider. A paid endpoint (for example `nvidia/nemotron-3-super-120b-a12b`) works with `deny`.

> **Law 18-07.** In LLM mode, question text and the records MEGU opened (masked as in the interface) are
> sent to OpenRouter, outside Algeria. Enable it only after your data-protection review / ANPDP
> authorisation for this transfer; otherwise leave the key unset (rule engine only) or set
> `AMLG_MEGU_LLM=0`.

Code: `frontend/js/components/megu.js`, `backend/app/services/megu.py`, `megu_tools.py`, `assistant.py`.

## KYC, KYB, screening, AML monitoring and customer risk

* **KYC (persons) / KYB (companies)** — one verification case per customer (`kyc_case`), started by the
  customer in the portal (*Verification*) or by staff. Separate dimensions: workflow status
  (`PENDING → IN_REVIEW / NEEDS_REVIEW → VERIFIED / REJECTED`, `EXPIRED`), automated identity matching against
  the customer record, documents (accepted or rejected **by a reviewer** — no authenticity provider is
  connected, nothing is marked authentic automatically), address, screening, and the reviewer's own risk
  classification. Identity data and documents are encrypted (AES-256-GCM); documents are checked by content
  (PDF / JPEG / PNG, 5 MB, PDFs with scripts refused), never served inline, downloads audited.
* **KYB parties** — directors, legal representatives, shareholders, other controllers. Beneficial owners are
  computed: ownership ≥ `AMLG_UBO_THRESHOLD_PCT` (default 20 %, executive decree 23-429) or control by voting
  rights / other means; when nobody qualifies the senior managing officials are reported (and flagged).
* **Screening** — sanctions / PEP lists loaded by an administrator (CSV, or the UN consolidated XML); name
  similarity with the score and matched fields stored; a match stays *potential* until a reviewer confirms it
  or marks it a false positive. Without a sanctions list the result is **not screened**, never "clear".
* **Pre-payment gate** (`AMLG_IDENTITY_GATE`, default `sanctions`): applied where every channel's automatic
  decision is made and again at the execution gate. Confirmed sanctions match on the sender or receiver →
  `BLOCKED` and execution refused (`sanctions_hold`) even after a manual approval; potential match → `REVIEW`.
  `verified` also holds payments of senders whose KYC/KYB is not `VERIFIED`. The gate only makes decisions stricter.
* **AML monitoring** (`aml-1.0.0`, hourly job + on demand): fan-in, fan-out, pass-through, layering chains,
  structuring over several days, high-risk counterparties, activity above the reference profile. Findings keep
  their evidence (transactions, counterparties, window, figures) and are leads, not proof. Thresholds:
  Compliance → AML findings → Monitoring thresholds (administrators).
* **Customer risk** (`crp-1.0.0`): identity, screening, transactions, AML findings, profile; inside a group
  only the strongest indicator counts, groups are capped, a confirmed sanctions match is CRITICAL. Stored with
  contributions, evidence, policy / engine / model versions. The reviewer's classification is kept separately.
* **Reports** — Compliance → Overview (all counts from the database, bank-scoped) and CSV export of customer risk.
* **Retention** — documents get a retention date (`AMLG_KYC_RETENTION_YEARS`, default 5) at the decision;
  `python manage.py purge-kyc-documents` lists those no longer needed (dry run) and deletes them only with `--confirm`.
* Permissions are the existing ones (no new role): reading needs `investigation:read`, identity data and
  documents `sensitive:read`, compliance work `alerts:work`, list loading `data:import`. Viewers see the
  verification status only.

## Bank console, seller workspace, verified marketplace (round of December 2026)

* **Bank console** (staff app → Bank console, `/api/bank-console/*`): the bank's own individual and business
  customers, KYC / KYB applications to review, approved / rejected accounts, recent verification activity and
  payment / fraud figures. Every query is filtered on the staff member's bank on the server. Applications are
  reviewed in the existing Compliance screens; approval is refused while a mandatory check has not passed, a
  rejection needs a reason, the deciding bank is recorded and the customer is notified.
* **Account status** (derived, no new column): PENDING_KYC / PENDING_VERIFICATION → UNDER_REVIEW → APPROVED /
  REJECTED, SUSPENDED when portal access is disabled. With `AMLG_PORTAL_VERIFIED_MARKETPLACE=1` (default) a person
  pays only when APPROVED and a business sells (products, CSV import, payment QR codes) only when APPROVED.
* **Seller workspace** (portal → Sell): own products and services, unit price, stock, availability, expiry,
  photos (checked by content), CSV import with template, preview, row errors and duplicate checks, sales with the
  buyer shown as "First-name L.", dashboard. Ownership (`product_service.seller_id`) is set by the server and can
  never change (database trigger).
* **Legacy products** (created before this round, no seller) stay intact and staff-managed, are not listed in the
  marketplace, and can be assigned one at a time by a platform administrator (note required, audited).
* **Checkout**: opening a product (or scanning its printed QR code) creates a fresh, single-use, short-lived payment
  session bound to the buyer (`MTG:1:MP:PR-…`). The buyer chooses the quantity; the server computes unit price ×
  quantity (also checked by a trigger) and reserves the units of held payments.
* **Payment confirmation**: every payment is confirmed with a **passkey** (WebAuthn: Face ID, fingerprint or device
  PIN, checked by the device; the server only stores a public key) or a **2FA code**, on a single-use challenge bound
  to payee, product, quantity and amount. Set `AMLG_WEBAUTHN_RP_ID` / `AMLG_WEBAUTHN_ORIGINS` in production.
* **Receipts and notifications**: an immutable receipt is written only after a confirmed execution; buyer and seller
  get an in-app notice; e-mails wait in `email_outbox` as *disabled* until an SMTP server is configured.
* Details, tests and remaining dependencies: `BANK-SELLER-BUYER-REPORT.md`.

## Transaction status

Every transaction is `APPROVED`, `REVIEW` or `BLOCKED`. New transactions start in `REVIEW`;
detection then approves, keeps in review or blocks them. Analysts and administrators can change
a status from the transaction page (a reason is required, blocking asks for confirmation); every
decision is kept in an immutable history. A payment system must call
`POST /api/transactions/<id>/authorize` before executing a payment: only `APPROVED` is authorized.
Machines call it with an API client token (Settings → API clients). Details: `docs/DECISIONS.md`.

## Roles

| Role | Can do |
|---|---|
| admin | Everything: deletions, staff, thresholds, imports, re-scans, audit log, API clients, customer portal access |
| analyst | Read all data unmasked, create/edit records, change transaction statuses, work alerts, export CSV |
| viewer | Read-only; identifiers and contact details masked; no investigation notes, reviewer names or thresholds |
| customer | Portal only: own profile, own payments and history |

Authorization is enforced on the server for every endpoint; the UI only hides controls.
Staff and customer sessions are separate cookies and separate tables: one never works for the other.

## Tests

```bash
cd backend && python -m pytest -q      # 413 tests (3 of them need Node.js, skipped without it)
```

They cover the customer portal (registration, separation from staff, payments through AML,
customer-safe messages, idempotency, IDOR, the full customer → AML → analyst → customer workflow),
the security fixes (proxy IPs, per-IP lockout, 2FA with replay protection and recovery codes,
API clients, immutable audit log, session revocation and cleanup), transaction statuses and their
migration, authentication, CSRF, RBAC, masking, the MCD constraints, every detection rule,
point-in-time scoring, analytics and the importer. Since the hardening phase they also cover, with
production defaults (mandatory 2FA, dual control): enrolment-only sessions, encrypted TOTP secrets,
trusted devices (exactly 7 days, never for step-up), OTP replay/brute force, session binding,
separation of duties, dual approval, edit-after-approval (C1), creation pre-approved (H1), no deletion
(H3), tampering detected by the processing gate, Approved ≠ Executed, reversal under four eyes, the
audit hash chain, tenant isolation between banks and the Bank API (OAuth2, HMAC signatures, replay,
idempotency, scopes, rotation, mTLS, SSRF-safe webhooks).

## Languages, themes, accessibility

Both apps are available in Arabic (right-to-left), French and English, in light, dark or system
theme; the choice is saved per account and per browser. Charts, amounts and identifiers keep a
left-to-right order inside Arabic text. Translations live in `frontend/js/lib/i18n-*.js`
(generated from `tools/i18n/`); RTL mirror rules are generated by `tools/rtl.py`.

## Brand assets (MTGUARD)

The official files are kept unchanged in `frontend/assets/brand/mtguard-*.png`; the numbered files
are the same images scaled proportionally for the web (1× / 2×), chosen in `js/components/brand.js`:
`logo-horizontal-white` on dark backgrounds (staff sidebar), `logo-primary-white` (vertical) on the
staff sign-in panel, `logo-horizontal` on light backgrounds (portal header, sign-in cards; white
variant in dark theme), `symbol` for compact spaces on phones (app icon on dark backgrounds),
`app-icon` for home-screen icons and manifests, `favicon-512` for the favicons (and `favicon.ico`).
Colours: midnight navy `#111C36`, electric blue `#2787F5`, white; red / orange / green only for states.

## Documentation

- `docs/ARCHITECTURE.md` — structure, data model, detection engine, portal, security
- `docs/DECISIONS.md` — open schema decisions and what this build does for each
- `docs/API.md` — every route
- `docs/QR-LIFECYCLE.md` — automatic product QR codes: generation, expiry, exhaustion, replacement, scanning
- `QR-SECURITY-REPORT.md` — QR lifecycle + security follow-up: checklist and test results (Arabic)
- `docs/PHASE0-AUDIT.md` — audit before the hardening phase
- `docs/BANK-API.md` — integration guide for banks (OAuth2, signatures, lifecycle, webhooks)
- `docs/POSTGRES-MIGRATION.md` — plan for moving to PostgreSQL / Supabase (not executed)
- `SECURITY-REPORT.md` — audit findings and their fixes
- `FINAL-REPORT.md` — final report of the hardening phase (Arabic)
- `MEGU-REPORT.md` — the MEGU assistant: what changed from the React component, design review (Arabic)
- `KYC-AML-REPORT.md` — KYC/KYB, screening, AML monitoring, customer risk, payment gate (Arabic)
- `docs/ARCHITECTURE-ASSESSMENT.md` — assessment of the platform before that round
- `MEGU-GLOBAL-REPORT.md` — MEGU on every role, data access per role, Nemotron / OpenRouter integration, tests (Arabic)
- `MTGUARD-ROUND-REPORT.md` — this round: user type without `kind`, merchant QR payments and scanner, key / audit / proxy / HTTPS / jobs hardening, Windows file permissions, MTGUARD identity (Arabic)
- `BANK-SELLER-BUYER-REPORT.md` — Bank console, seller workspace, verified marketplace, dynamic checkout QR, passkeys, receipts (this round)
- `deploy/amlg.env.example` — production environment template (no secrets)
- `SECURITY-AUDIT-2026-12.md` — operations / data / permissions audit and its fixes (Arabic)
