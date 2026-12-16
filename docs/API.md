# API routes

All responses are JSON unless noted. Errors: `{"error": {"code", "message", "fields?"}}`.
State-changing cookie requests need `X-CSRF-Token` (returned at sign-in and by `/me`).
A test (`test_every_api_route_requires_authentication`) checks that every route below except the
sign-in ones refuses anonymous callers.

## Customer portal — `/api/portal/*` (customer session cookie `amlg_customer`)

| Method | Route | Purpose |
|---|---|---|
| POST | `/api/portal/auth/register` | Self-registration of a new customer (creates USER + P_USER/ORG_USER + credential). Public, 10/h per IP |
| POST | `/api/portal/auth/activate` | Portal access for an existing bank customer with an activation code. Public |
| POST | `/api/portal/auth/login` · `/logout` | Sign in / out |
| GET | `/api/portal/auth/me` | Current customer + CSRF token |
| GET / PUT | `/api/portal/profile` | Own profile and summary / update phone, residence, usual_locations (a list of 0 or 1 wilaya; buyers only) |
| POST | `/api/portal/profile/password` | Change password (other sessions are signed out) |
| GET | `/api/portal/catalog` · `/catalog/<product_id>` | Products and services |
| GET | `/api/portal/merchants` | Organizations that can be paid (public business data only) |
| GET | `/api/portal/locations` | The 58 wilayas accepted as payment location |
| POST | `/api/portal/recipients/lookup` | `{account_number}` → masked holder name. 30 / 10 min |
| POST | `/api/portal/qr/resolve` | `{qr}` → QR code and merchant. 30 / 10 min |
| POST | `/api/portal/payments/preview` | Validate and summarise a payment, nothing is written |
| POST | `/api/portal/payments` | Initiate a payment. Headers: `Idempotency-Key` (required), `X-Device-Id` (optional). Runs AML detection, returns `APPROVED` / `REVIEW` / `BLOCKED` with a customer message |
| GET | `/api/portal/transactions` · `/transactions/<ref>` | Own history and one payment (404 for anything not theirs) |

## Staff authentication — `/api/auth/*`

| Method | Route | Purpose |
|---|---|---|
| POST | `/api/auth/login` | `{username, password, otp?}` → `otp_required` when 2FA is on |
| POST | `/api/auth/logout` | |
| GET | `/api/auth/me` | |
| POST | `/api/auth/password` | Change password, revokes other sessions |
| POST | `/api/auth/2fa/setup` · `/2fa/enable` · `/2fa/disable` | TOTP enrolment (returns 10 recovery codes once) |

## Records (staff)

| Method | Route | Permission |
|---|---|---|
| GET / POST | `/api/users` | data:read / data:write |
| POST | `/api/users/lookup` | `{identifier}` exact account / ID / NIF / email / phone — sensitive:read |
| GET / PUT / DELETE | `/api/users/<id>` | data:read / data:write + sensitive:read / data:delete |
| GET | `/api/transactions` | data:read — filters: `q, status, channel (portal|staff), location, type, risk, date_from, date_to, amount_min, amount_max, sender_id, receiver_id, user_id, device_id, ip, product_id` |
| GET | `/api/transactions/export.csv` | export |
| GET | `/api/transactions/<id>` | data:read — `paid_by_qr` says how it was paid; the code itself is not given |
| POST | `/api/transactions/<id>/rescore` | data:write |
| POST | `/api/transactions/<id>/status` | `{transaction_status, reason}` — status:change |
| POST | `/api/transactions/<id>/authorize` | Processing gate — transactions:authorize **or** API client bearer token |
| GET | `/api/products`, `/api/products/<id>` | data:read — read only: name, type, description, price, seller. No QR code, stock or sales |
| — | Seller products (`/api/seller/products`) accept `stock_quantity` (empty = not tracked) and `expires_at`; responses include `availability` and `active_qr`. Creating a product generates its code in the same transaction. | |
| POST | `/api/portal/qr/resolve` `{qr}` — accepts `AMLG-P:<token>.<sig>`, `AMLG-QR:<qr>:<merchant>` or a typed reference; 410 `qr_expired` / `qr_exhausted` / `qr_revoked` / `qr_replaced` | customer |
| GET | `/api/reference` | data:read |

## Monitoring & analysis (staff)

| Method | Route | Permission |
|---|---|---|
| GET | `/api/dashboard`, `/api/analytics` (+ `/export.csv`) | data:read (export: export) |
| GET | `/api/alerts`, `/api/alerts/<id>` (+ `/export.csv`) | data:read (notes hidden without investigation:read) |
| PATCH | `/api/alerts/<id>` | alerts:work |
| GET | `/api/assignees` | alerts:work |
| GET | `/api/detection/overview`, `/api/detection/user/<id>` | investigation:read |
| POST | `/api/detection/scan` | detection:run |
| GET | `/api/devices` (registry: `q` id/IP/location, `device_id`, `ip`, `location`, `shared`, `sort`), `/api/devices/<id>`, `/api/devices/detail?id=`, `/api/devices/changes`, `/api/devices/unregistered`, `/api/ips`, `/api/ips/detail` | data:read · platform staff only |
| POST | `/api/devices` `{device_id, device_IP, device_location}` | data:write · platform staff only · audited `device.create` |
| PUT | `/api/devices/<id>` `{device_IP, device_location}` (id cannot change) | data:write · audited `device.update` |
| DELETE | `/api/devices/<id>` — 409 `device_in_use` when transactions reference it | data:delete (admin) · audited `device.delete` / `device.delete_refused` |
| POST | `/api/devices/unregistered/register` `{device_ref, device_IP, device_location, device_id?}` — creates the device and links that identifier's transactions (only empty links) | data:write · audited `device.register_identifier` |

## Administration (staff)

| Method | Route | Permission |
|---|---|---|
| GET / PUT | `/api/admin/detection-settings` | investigation:read / settings:manage |
| GET / POST / PUT | `/api/admin/staff…` | staff:manage |
| POST | `/api/admin/staff/<id>/reset-2fa` | staff:manage |
| GET / POST | `/api/admin/api-clients`, POST `/api/admin/api-clients/<id>/revoke` | api_clients:manage |
| PUT | `/api/admin/customers/<user_id>` | `{is_active}` suspend / restore portal access — customers:manage |
| POST | `/api/admin/customers/<user_id>/activation` | One-time activation code — customers:manage |
| GET / POST / PUT / DELETE | `/api/admin/legal-forms…` | data:read / settings:manage |
| GET | `/api/admin/audit` | audit:read |

Pages: `/` (staff app), `/portal` (customer app), static `/css/*`, `/js/*`, `/assets/*`.

## Added in the hardening phase

Errors that the UIs handle specially: `mfa_enrollment_required` (403, only enrolment is allowed),
`step_up_required` (403, ask for a fresh code then retry), `otp_required` / `otp_invalid` (401 at sign-in),
`separation_of_duties`, `already_approved_by_you`, `execution_started`, `delete_forbidden`,
`integrity_check_failed`, `already_in_execution`, `platform_only` (409/403).

### Staff authentication and Security Center — `/api/auth/*`
| Method | Route | Purpose |
|---|---|---|
| POST | `/api/auth/login` | `{username, password, otp?, trust_device?}`; a valid trusted-device cookie replaces `otp` at sign-in only |
| PUT | `/api/auth/preferences` | `{language: ar\|fr\|en, theme: light\|dark\|system}` |
| POST | `/api/auth/step-up` | `{code}` → sensitive operations allowed for 5 minutes |
| GET | `/api/auth/2fa` · POST `/2fa/setup` · `/2fa/enable` · `/2fa/recovery-codes` | Enrolment (setup again = replace authenticator, needs step-up) |
| GET | `/api/auth/security` | 2FA state, sessions, trusted devices, sign-in history |
| POST | `/api/auth/sessions/<id>/revoke` · `/sessions/revoke-others` · `/logout-all` | Session control |
| POST | `/api/auth/devices/<id>/revoke` · `/devices/revoke-all` | Trusted devices |

Customers have the same set under `/api/portal/auth/*` and `/api/portal/security/*`.

### Transactions
| Method | Route | Purpose |
|---|---|---|
| POST | `/api/transactions/<id>/status` | APPROVED = one approval (effective when 1 or 2 distinct approvers reached; step-up); REVIEW / REJECTED / BLOCKED immediate |
| POST | `/api/transactions/<id>/authorize` | Processing gate (staff with step-up, or a client with `transactions:authorize`) |
| POST | `/api/transactions/<id>/simulate-execution` | Simulation mode only: `{outcome: executed\|failed}` |
| POST | `/api/transactions/<id>/reverse` | Reversal request (four-eyes) |
| DELETE | `/api/transactions/<id>` | Always 409 `delete_forbidden` |
| GET | `/api/transactions?lifecycle=…&channel=portal\|bank_api\|staff\|import` | New filters |

### Administration — `/api/admin/*`
| Method | Route | Purpose |
|---|---|---|
| GET | `/pending-actions` · POST `/pending-actions/<id>/approve\|reject` | Four-eyes queue (step-up) |
| PUT | `/detection-settings` | Creates a pending change (`_reason`); GET `/detection-settings/versions` |
| POST | `/staff/<id>/reset-2fa` | Pending action |
| GET/POST | `/api-clients` · `/api-clients/<id>/rotate` · `/revoke` | OAuth2 or legacy clients, scopes, mTLS fingerprint |
| GET/POST/PUT | `/banks` · `/banks/<id>` · `/banks/<id>/webhook` | Tenants and their signed webhook |
| GET | `/audit/verify` | Verify the audit hash chain |
| GET | `/system` · POST `/backup` | Mode, security posture, DB check; online backup + restore test |
| GET | `/import/log` | Import history (file hash, rows, analysis) |
| POST | `/customers/<id>/reset-2fa` | Customer lost phone (step-up) |
| GET | `/api/detection/quality` | Rule precision from verdicts, score drift (PSI), versions |
| GET | `/api/health` | Public liveness: `{status: ok}` only |

### Bank API — `/api/bank/*`
See `docs/BANK-API.md`.

### Data import (official schema)
No HTTP route: `python manage.py import ENTITY FILE [--commit]` on the server (see README).

| | | |
|---|---|---|
| — | Products | `max_price` (DZD) is the official name of the stored `price`; both accepted, both returned. `category`, `payment_purpose`, `is_recurring` are kept in the database (unchanged on edit when not sent) but no longer shown. |
| — | Users | `reference_profile` (avg_transaction_amount, transaction_rate_per_day supplied at import), `details_complete` (P_USER / ORG_USER imported). |
| — | Errors | HTTP 500 answers carry a `reference` that is written with the traceback to the server log. |


## Added in the MTGUARD round

### Users without `kind`
`USER` has no `kind` column any more. Every user payload carries **`user_type`**: `"P"` when the user
has a P_USER row, `"ORG"` when it has an ORG_USER row, `null` when the details are not imported yet.
Filter: `GET /api/users?user_type=P|ORG|none`. Create: send either `person` or `organization`
details (never both). Transactions: `sender.user_type`, `receiver.user_type`.

### Merchant payment requests — `/api/portal/merchant/*` (business accounts only, else 403 `merchant_only`)
| Method | Route | |
|---|---|---|
| POST | `/merchant/requests` | `{amount, product_id?, description?, expires_minutes 1-1440}` → request with `reference` (PR-…), `payload` (`MTG:1:MP:<ref>`), `status` |
| GET | `/merchant/requests` | the merchant's 30 latest requests |
| GET | `/merchant/requests/<ref>` | one request (another merchant's → 404) |
| GET | `/merchant/requests/<ref>/qr.png` | QR image generated on the server (no-store). Pending requests only: expired / cancelled / paid → 410 `request_expired` / `request_cancelled` / `request_used` |
| POST | `/merchant/requests/<ref>/cancel` | pending only |
| POST | `/merchant/requests/<ref>/regenerate` | new reference, same amount / product / note |
| GET | `/payment-requests/<ref>/status` | the payer's view of a request they paid (same status as the merchant's) |

`POST /api/portal/qr/resolve` accepts `MTG:1:MP:<ref>` / `PR-…` (→ `type: MERCHANT_PAYMENT`, merchant,
amount, product, expiry; 404 unknown, 410 `request_expired` / `request_cancelled` / `request_used`) and
`MTG:1:ACC:<token>` (→ `type: ACCOUNT`, masked recipient). `POST /api/portal/payments` with
`payment_method: qr_code` and a request payload: `purpose` must be `purchase`; `amount` may be omitted
and, if sent, must equal the request's amount; the request is consumed atomically with the transaction.

### Payment idempotency — `POST /api/portal/payments`
`Idempotency-Key` (8-64 characters `A-Z a-z 0-9 -`) is required and scoped to the customer.
* Same key, same details (purpose, method, amount, payee / account, product, quantity, QR): the **first result is returned again**,
  status 201 with the header `Idempotent-Replay: true`. Nothing is executed a second time, no new risk assessment or alert is written.
  A fresh position report or a fresh confirmation on the retry does not matter; a retry of an already-paid request still replays.
* Same key, **different** details: 422 `idempotency_conflict` ("This Idempotency-Key was used with a different request."). The earlier
  payment is untouched. Payments written before migration 016 have no stored hash and are replayed as before.
* Two requests with the same key at the same moment: the check is repeated under the database write lock, so one pays and the other
  receives the same result. The same confirmation sent twice at once: one succeeds, the other gets the stored result or 409 `challenge_used`.
* Independent of the key, a merchant request / checkout is single-use (database compare-and-set), a confirmation (challenge) is single-use and
  bound to the exact payment, and daily limits / stock are checked again inside the write lock.

### Account QR — `/api/portal/account-qr`
`GET /account-qr` → `{payload: "MTG:1:ACC:<token>"}`, `GET /account-qr.png`, `POST /account-qr/rotate`
(the old code stops working). With `purpose: transfer`, `payment_method: qr_code`, `qr: <payload>`.

### Administration
- `GET /api/admin/proxy-check` — how this request arrived: TCP peer, whether it is a trusted proxy,
  forwarded headers, client IP and scheme actually used.
- `POST /api/admin/audit-export` (step-up) — ship pending audit entries to the external destinations now.
- `GET /api/admin/system` → `security` now reports the real key location / permissions / fingerprint,
  database file permissions, trusted proxies, HTTPS / HSTS values, external audit delivery state, alerting.


### MEGU assistant — `POST /api/assistant` (staff, `data:read`) and `POST /api/portal/assistant` (customers)
Body `{message, history?}`: `message` 1–500 characters; `history` optional, the caller's own previous turns
`[{role: "user"|"assistant", text}]` (at most 8 used, plain text, nothing else accepted; not stored).
30 questions / minute per account. CSRF token required. A customer session is refused on the staff
endpoint and a staff session on the portal endpoint.

Answer `{intent, ref?, status: "alert"|"success"|null, mode: "rules"|"llm", notice?, model?, tools?, blocks}`.
Blocks: `answer` (model wording, plain text), `text` (`text` template + `vars`), `facts` (`rows` of `label`,
`value`, `kind`, optional `note`), `list`, `rules`, `alerts`, `actions` (links inside the app).
`notice`: `llm_unavailable` (model unreachable) or `llm_unverified` (model wording contained figures not
found in the records) — the rule engine answered instead. Staff intents: `transaction`, `user`, `alerts`,
`assigned`, `search`, `rules`, `rule`, `amount`, `help`, `unknown`, `not_found`; customer intents:
`my_summary`, `my_payments`, `my_payment`, `my_limits`, `my_requests`, `help`, `unknown`, `not_found`.
Records outside the caller's scope answer exactly like missing ones. Audit: `assistant.lookup`,
`assistant.llm` (model and tool names only), `portal.assistant.lookup`, `portal.assistant.llm`.


## Compliance — KYC / KYB, screening, AML, customer risk

Staff (`/api/compliance/*`, existing permissions, bank-scoped):

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/cases?status=&type=&screening=&q=` | investigation:read | `status`: a state or `open` (IN_REVIEW + NEEDS_REVIEW) |
| GET | `/cases/<user_id>` | investigation:read | case, documents, parties (KYB), screening hits, identity matching, history, latest customer risk; identity data masked without `sensitive:read` |
| POST | `/cases/<user_id>/open` | alerts:work | opens a PENDING case |
| PUT | `/cases/<user_id>/declaration` | alerts:work + sensitive:read | declaration on behalf of the customer |
| POST | `/cases/<user_id>/documents` | alerts:work | multipart `doc_type`, `file`, `document_expiry?` |
| GET | `/documents/<id>` | investigation:read + sensitive:read | attachment, `Content-Security-Policy: sandbox`, audited |
| POST | `/documents/<id>/review` | alerts:work | `{verification: accepted|rejected, note}` |
| POST / DELETE | `/cases/<user_id>/parties[/<id>]` | alerts:work (+ sensitive:read to add) | KYB parties |
| POST | `/cases/<user_id>/submit` | alerts:work | identity matching + screening; IN_REVIEW or NEEDS_REVIEW |
| POST | `/cases/<user_id>/screen` | alerts:work | screen again |
| POST | `/cases/<user_id>/address-check` | alerts:work | `{value, note}` |
| POST | `/cases/<user_id>/decision` | alerts:work | `{decision: VERIFIED|REJECTED|REQUEST_INFO|REOPEN, reviewer_risk_level, note, message, screening_ack}`; 409 `cannot_verify` lists what blocks |
| POST | `/hits/<id>/review` | alerts:work | `{decision: confirmed|false_positive, note}` |
| GET / POST | `/screening/lists` | investigation:read / data:import (platform, step-up) | multipart `name, list_type, source, version_label, file` (CSV or UN XML) |
| POST | `/screening/lists/<id>/deactivate` | data:import | |
| GET | `/findings?status=&pattern=&severity=&user_id=` | investigation:read | |
| GET | `/findings/<id>` | investigation:read | |
| POST | `/findings/<id>/status` | alerts:work | `{status, note}`; note required to dismiss / close |
| POST | `/aml/scan` | detection:run (platform) | |
| GET / PUT | `/aml/policy` | investigation:read / settings:manage (platform, step-up) | monitoring thresholds |
| GET | `/risk/policy` | investigation:read | documented weights and caps |
| GET | `/risk/<user_id>` | investigation:read | latest, history, live preview |
| POST | `/risk/<user_id>/assess` | alerts:work | stores a new assessment |
| GET | `/users/<user_id>/summary` | data:read | verification status; risk and findings only with investigation:read |
| GET | `/overview` | investigation:read | all compliance counts |
| GET | `/risk.csv` | export | latest customer risk per customer |

Customer portal (own account only): `GET /api/portal/verification`, `PUT /api/portal/verification/declaration`,
`POST /api/portal/verification/documents` (multipart), `GET /api/portal/verification/documents/<id>`,
`POST|DELETE /api/portal/verification/parties[/<id>]`, `POST /api/portal/verification/submit`
(the customer sees `IN_REVIEW`, never the internal flags).

Execution gate: `authorize_processing` (bank API `.../authorize` and the simulator) answers 409 `sanctions_hold`
when a party has a confirmed sanctions match.
