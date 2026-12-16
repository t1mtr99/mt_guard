# Round "Three portals" — report (15 December 2026)

Everything here was run in this round. How it works: `docs/PORTALS.md`. Why: `docs/DECISIONS.md`.

## Phases

| Phase | Result |
|---|---|
| 1 Audit | Pristine copy kept, baseline **413 passed** |
| 2 Roles and authentication | One account type per account, separate cookies and CSRF tokens, 2FA optional for customers and businesses, passkeys independent of 2FA |
| 3 Portals | `/` homepage, `/portal`, `/seller`, `/bank`; `/api/seller/*` is an explicit list without any purchase function |
| 4 Bank privacy | One policy file, every staff endpoint classified, unlisted ones refused; suspend / reactivate with a reason |
| 5 Sellers | Delete (archive), product QR (PNG, label, replace), sales page and CSV, notices for low stock, sold out, expired |
| 6 QR lifecycle | Existing lifecycle kept; removed products never get a new code; every change stays in the QR history |
| 7 Checkout | Scan → New payment, quantity only; price change or withdrawal during checkout is refused |
| 8 Location and fraud | Bank-verified business location with history; buyer position with consent; 4 new rules in the existing engine |
| 9 Transactions | Engine before approval; risk computed again at payment; daily limit re-checked inside the write lock |
| 10 Tests | **479 passed, 0 failed** (413 existing + 66 new), migration and browser checks below |

## Evidence

* **Privacy:** recognisable data planted on a buyer who made an ordinary, a held and a flagged purchase; every staff GET endpoint called as 5 accounts
  with probing filters, and the raw answers searched. It found one real leak during development (the assistant's rule engine), now closed and tested.
* **Migration:** a database created by the previous version (30 users, 386 transactions) upgraded: every existing column of every table identical,
  verified backup made automatically first.
* **Concurrency:** six buyers confirm the last unit at the same moment: one payment, one receipt, stock 0.
* **Failure while paying:** transaction, receipt, alert and signal all rolled back, stock unchanged, the same checkout can then be paid.
* **Browser (Chromium):** homepage, registration, seller screens, purchase, held purchase, all bank screens; EN / FR / AR, light / dark, desktop / phone;
  no script error.

## Changes to existing tests

No assertion was removed or weakened. `conftest.py` runs the older suites with portal separation and bank privacy **off**, the project's existing pattern;
the 6 new suites use the production defaults. With both forced **on**, 155 older tests fail because they do what is now forbidden (open an
individual's record or devices as staff, register a shop in the buyer portal) or expect a `user_id` where an `AC-…` reference now appears. Three migration lists include
015 and the public-route list includes the seller sign-in routes.

## Migration

`015_portal_separation.py`, additive: `account_ref`, `seller_location`, `transaction_risk_signal`, `payment_step_up`, column `product_service.removed_at`,
guard triggers. Rollback: stop the app, `manage.py restore <backup> --yes` **with the previous code**. A restore also removes what was recorded after the upgrade.

## Limits and what still needs attention

* **Passkeys were tested with a stand-in.** `webauthn` and `cbor2` could not be installed here. The stand-in (not delivered) checks signature, origin,
  domain, flags and counter. Run the suite once with the pinned packages, and try a real phone on the HTTPS domain.
* **E-mail codes** were tested with a fake mail server. Without SMTP, risky payments of accounts without passkey or 2FA are held for review.
* **A browser position can be falsified.** It only raises the risk. IP geolocation and VPN detection are not available.
* **Payments are simulated.** No provider is connected and nothing claims otherwise.
* **Fraud thresholds** (300 km, 900 km/h, weights) are starting values to tune on your data.
* Reversing a buyer's executed, unflagged purchase works through the API by reference; its page is private, so there is no button.
* `seed-demo` creates bank data, not portal logins.
* `pip-audit` not run (no network). Rate limits are in memory: one worker process, as before.

## Modified files (69)

* `.env.example`
* `README.md`
* `backend/app/__init__.py`
* `backend/app/api/admin.py`
* `backend/app/api/auth.py`
* `backend/app/api/bank.py`
* `backend/app/api/bank_console.py`
* `backend/app/api/compliance.py`
* `backend/app/api/domain.py`
* `backend/app/api/fraud.py`
* `backend/app/api/portal.py`
* `backend/app/config.py`
* `backend/app/db.py`
* `backend/app/detection/features.py`
* `backend/app/detection/rules.py`
* `backend/app/security.py`
* `backend/app/services/accounts.py`
* `backend/app/services/alerts.py`
* `backend/app/services/aml_monitor.py`
* `backend/app/services/analytics.py`
* `backend/app/services/assistant.py`
* `backend/app/services/bank_console.py`
* `backend/app/services/catalog.py`
* `backend/app/services/compliance_analytics.py`
* `backend/app/services/customers.py`
* `backend/app/services/importer.py`
* `backend/app/services/kyc.py`
* `backend/app/services/megu_tools.py`
* `backend/app/services/notify.py`
* `backend/app/services/payment_auth.py`
* `backend/app/services/portal.py`
* `backend/app/services/qr_lifecycle.py`
* `backend/app/services/sellers.py`
* `backend/app/services/settings.py`
* `backend/app/services/staff.py`
* `backend/app/services/transaction_status.py`
* `backend/app/services/transactions.py`
* `backend/app/services/users.py`
* `backend/tests/conftest.py`
* `backend/tests/test_devices.py`
* `backend/tests/test_security_fixes.py`
* `backend/tests/test_status.py`
* `backend/tests/test_user_type.py`
* `deploy/amlg.env.example`
* `docs/DECISIONS.md`
* `frontend/assets/manifest.json`
* `frontend/css/app.css`
* `frontend/css/portal.css`
* `frontend/index.html`
* `frontend/js/components/security-center.js`
* `frontend/js/components/shell.js`
* `frontend/js/components/ui.js`
* `frontend/js/lib/api.js`
* `frontend/js/lib/i18n-ar.js`
* `frontend/js/lib/i18n-fr.js`
* `frontend/js/lib/state.js`
* `frontend/js/main.js`
* `frontend/js/pages/alerts.js`
* `frontend/js/pages/bank.js`
* `frontend/js/pages/compliance.js`
* `frontend/js/pages/settings.js`
* `frontend/js/pages/transactions.js`
* `frontend/js/pages/users.js`
* `frontend/js/portal/commerce.js`
* `frontend/js/portal/main.js`
* `frontend/js/portal/pages.js`
* `frontend/js/portal/seller.js`
* `frontend/portal.html`
* `tools/i18n/extra.txt`

## New files (19)

* `backend/app/api/seller.py`
* `backend/app/migrations/015_portal_separation.py`
* `backend/app/privacy.py`
* `backend/app/services/geo.py`
* `backend/app/services/payment_risk.py`
* `backend/tests/portal_helpers.py`
* `backend/tests/test_bank_privacy.py`
* `backend/tests/test_location_risk.py`
* `backend/tests/test_migration_015.py`
* `backend/tests/test_portal_separation.py`
* `backend/tests/test_seller_tools.py`
* `backend/tests/test_step_up.py`
* `docs/PORTALS.md`
* `frontend/home.html`
* `frontend/js/home.js`
* `frontend/js/lib/geo.js`
* `frontend/js/lib/wilayas.js`
* `frontend/seller.html`
* `THREE-PORTALS-REPORT.md`

## Preserved modules

Banks and tenancy, Bank API, KYC / KYB, screening, AML monitoring, customer risk, fraud engine and model adapter, alerts, dual approval, audit chain and export,
CSV importer, QR generator and decoder, payment requests, receipts, webhooks, backups and jobs, MEGU. No module, table or record was removed.
