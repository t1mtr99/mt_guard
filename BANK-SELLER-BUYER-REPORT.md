# Round "Bank / Seller / Buyer" — report (December 2026)

Tasks 1–5: Bank role, Seller / Business module, Customer / Buyer module, UI refinement, controlled phased
implementation. Everything below was run in this round; nothing is claimed that was not executed.

## 1. Phases and results

| Phase | Result |
|---|---|
| 1 Audit | Baseline: **389 tests passed**. Existing banks/tenancy, KYC/KYB, payment requests, portal, importer reused. Gaps listed in §8 of the audit message; 4 owner decisions taken before any code |
| 2 Database | Migration **014_seller_checkout.py** (additive only), approved by the owner before implementation |
| 3 Security / logic | Gates, ownership, checkout, passkeys / bound 2FA, receipts, notifications, bank console |
| 4 Frontend | Bank console, seller workspace, checkout, confirmation dialog, receipts, notifications, passkeys; UI refinement |
| 5–7 Validation | **413 tests passed, 0 failed** (389 existing + 24 new). Migration re-checked on a populated copy. Static check (ruff F/E9) clean. All JS modules syntax-checked. Visual run in Chrome (light / dark / mobile, EN / FR / AR): 0 console errors |

## 2. Database (migration 014 — additive, backward compatible)

* `product_service`: `seller_id` (nullable; existing rows stay NULL = legacy), `description`, `is_available` (default 1).
  Triggers: owner must be a business; **owner can never change** once set.
* `product_ownership_event` (append-only), `product_image`.
* `payment_request`: `pricing` (`fixed` default for every existing row / `per_unit`), `quantity`, `total_amount`, `buyer_id`;
  trigger: `total_amount = amount × quantity` (per_unit) or `= amount, quantity 1` (fixed); pricing and buyer frozen.
* `webauthn_credential` (public key, counter — no biometric data), `auth_challenge` (single use, bound, trigger refuses re-arming).
* `receipt` (immutable, SHA-256 of content), `notification`, `email_outbox`.
* `import_log.seller_id`, `kyc_case.decided_bank_id`.

**Data preservation**: a populated copy (32 users, 387 transactions, products with stock and expiry, QR codes, a paid
payment request, KYC case, import log) was backed up (verified restore test), migrated, and every original column of
every table compared: **identical**; `PRAGMA foreign_key_check` empty, `integrity_check` ok. Rollback: `manage.py restore
<backup> --yes` (the new columns/tables are unused by the previous code).

## 3. Permissions and isolation

* Bank staff (existing roles with a `bank_id`): `/api/bank-console/overview|customers` (`data:read`), application review
  through the existing compliance endpoints (`alerts:work`). SQL filters on `user.bank_id` from the session.
* A seller's buyers at another bank appear only as "Customer of another bank" (no ID, profile, device or IP); the bank
  console never lists them. Bank staff see the legacy catalogue and their own sellers' products only.
* Legacy assignment: `POST /api/products/<id>/assign-seller` — `customers:manage` (admin), platform staff only, fresh 2FA, note.
* Sellers: every `/api/portal/seller/*` query filtered on the session's `user_id`; other sellers' products answer 404.
* Customers: receipts and notifications filtered on buyer/payee; another customer's id answers 404 / changes nothing.

## 4. Seller registration and KYB

Registration fields unchanged. Status is **derived** (no duplicated state): PENDING_VERIFICATION → UNDER_REVIEW →
APPROVED / REJECTED, SUSPENDED = portal access disabled. The customer chooses the reviewing bank once (`PUT
/api/portal/account/bank`). Products, CSV import and payment QR codes are refused server-side (`kyb_required`) until
APPROVED. Decisions notify the customer (in-app + e-mail outbox) with the rejection reason.

## 5. CSV import

Reuses `services/importer.py` (same parser, validation, all-or-nothing, dry run, row errors, "same file twice" check)
with a seller entity: template from the schema (`name,type,price,stock_quantity,expires_at,category,description`),
type / price / quantity / date checks, duplicates in the file and against the seller's products, preview, history.
Owner and identifier are set by the server.

## 6. Dynamic QR and checkout

* Payload `MTG:1:MP:PR-<20 random base32>`: no price, seller, account or product inside; resolved by the server.
* Product page or printed product QR → **new single-use session per buyer**, 15 min, bound to that buyer (others get 404).
* Quantity chosen by the buyer; total computed by the server and checked by the database; held payments reserve units.
* Used / expired / cancelled sessions → 410; idempotency key → no double payment; concurrent payments re-validated
  inside the write lock (existing mechanism).
* Older static merchant codes (`AMLG-QR:…`) still resolve; they identify the shop only and pass the same gates.

## 7. Passkeys and 2FA

* WebAuthn with `webauthn` 3.0.1 (pinned): user verification **required**, origin and RP ID checked, signature counter
  (cloned authenticators refused). Adding a passkey needs a fresh 2FA code. The device performs Face ID / fingerprint;
  the server never receives biometric data.
* Every payment (`AMLG_PORTAL_AUTH_EVERY_PAYMENT=1`): `POST /payments/challenge` returns the server's summary and a
  single-use challenge bound to SHA-256(payer, payee, product, quantity, amount, QR/session, purpose, method); the
  payment is refused if any detail differs (`payment_changed`), if reused, expired or foreign. 2FA codes: same
  brute-force limits as step-up, then database lockout.

## 8. Payment and Fraud Detection order

KYC gate (buyer) → session / QR validation → seller active (KYB) → product availability and stock (minus reserved) →
server total → explicit confirmation (passkey / 2FA) → existing Fraud Detection (same DB transaction) → processing gate →
execution result (simulator in simulation mode, the bank in real mode) → stock → **receipt only after `executed`**.

## 9. Receipts and notifications

Receipt: reference, date/time, seller, item, unit price, quantity, subtotal, fees/taxes (none configured), total,
currency, status, payment reference, "simulated" flag; no account / identity numbers. Secure page `/receipts/<id>`
(print / save as PDF). In-app notices for buyer and seller. E-mail via `email_outbox` + `manage.py deliver-emails`
(STARTTLS / TLS only); without `AMLG_SMTP_HOST` messages stay **disabled**, never "sent".

## 10. UI refinement (Task 4)

Done: one radius scale (4 px controls/badges, 6 px surfaces) in both apps, pill badges → 3 px, decorative hover
shadow and gradients removed (product cards, sticky actions, scanner line), result colours theme-aware in dark mode,
header that never overflows with many entries (checked at 1280 / 1440 / 1700 px in EN / FR / AR), new screens in
light / dark / mobile, 230 new FR and AR strings. **Not done**: a page-by-page visual audit of every existing staff
screen (alerts, analytics, devices, settings, compliance…) — only shared styles were changed there.

## 11. Tests

New: `tests/test_marketplace.py` (18) and `tests/test_payment_auth.py` (6): bank isolation (dashboard, customers,
IDOR, seller's end customers, SQL level), KYC and KYB review end to end, approval restrictions, rejection reason,
seller gates, ownership and owner lock, CSV validation, legacy assignment, images, dashboard isolation, quantity and
totals, stock and reservation, QR uniqueness / binding / replay / expiry, product QR entry point, held payment without
receipt, receipt and notification privacy, e-mail outbox, passkey registration / verification / forgery / clone /
revocation, bound 2FA, substitution, replay, expiry, lockout, real-mode guards.

Changed existing tests (documented): the 3 migration tests now also expect `014_seller_checkout.py`; `conftest.make_app`
runs the older suites with the two new portal rules off (same pattern as `require_2fa`), the new suites with the
production defaults.

## 12. Fixed pre-existing defect

`payment_requests.create` compared the product state (`"available"`) with a QR status (`"active"`), so a merchant
request naming a product was always refused. Now compared with `qr_lifecycle.AVAILABLE`.

## 13. Remaining issues and external dependencies

* **No trusted KYC provider** is connected: automated checks only *recommend*; approval stays human (Task 3 automated
  approval needs a provider contract and API).
* **No payment gateway**: simulation mode; real mode needs the bank integration (already guarded).
* **SMTP** not configured: delivery tested with a fake sender only.
* **Passkeys** verified with a software authenticator in tests; a real device test needs the production HTTPS domain
  (`AMLG_WEBAUTHN_RP_ID`, `AMLG_WEBAUTHN_ORIGINS`).
* Fees and taxes: no rule exists in the platform; shown as "None". A tax rule needs a business decision.
* Payments made by banks through the Bank API are not subject to the portal marketplace gates (the bank's own channel);
  the configurable identity gate still applies.
* `pip-audit` not run (no vulnerability database access here); run it before deployment.
