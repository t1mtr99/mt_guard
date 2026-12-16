# Schema decisions

Reference: `Database_architecture.docx` (Simplified MCD, 12 approval points, all unchecked)
and the master brief. `الجداول.docx` was **not provided**, so nothing here is taken from it.
Where a point is open, this build takes the option that keeps both answers possible and
avoids destructive migrations later.

| # | Open point | What this build does | Consequence / how to change |
|---|---|---|---|
| 1 | QR_CODE as an entity | Implemented as the MCD proposes (`qr_code` table) | If rejected: add `qr_status`, `qr_expiration` columns to `transaction` and copy values in a new migration |
| 2 | P / ORG specialization | Kept as drawn (XT, enforced in DB) | — |
| 3 | PRODUCT_SERVICE attributes | All six from the typed brief; only `name` required | Unused columns can stay NULL; dropping them later is non-breaking for the UI |
| 4 | Payments without a product | Allowed (CONCERNS 0,1) | To require one: make `product_id` NOT NULL in a migration after back-filling |
| 5 | QR code recorded before payment | QR codes can be created on their own (physically 0,N) | A strict (1,N) rule would be a report "QR codes with no payment", not a constraint |
| 6 | transaction_status | **Added (migration 003)** as a decision status: `APPROVED`, `REVIEW`, `BLOCKED` (see below) | It records the fraud decision, not a technical payment failure, so the "failed transaction count" indicator is still unavailable |
| 7 | Transaction location / postal_code | **Restored as `transaction_location`** (nullable place name, migration 004) because the portal brief asks to analyse usual locations | The `unusual_location` rule compares it with `usual_locations`. No coordinates are stored, so distances are still not computed. Postal code not added |
| 8 | One account per user | `bank_account_number` on USER, UNIQUE | Several accounts would need an ACCOUNT entity |
| 9 | transaction_type stored or derived | **Stored** (as on the sketch) and **checked**: API derives it, rejects mismatches, trigger re-checks | If you choose "derived", the column can become a view without UI changes |
| 10 | Handwriting check | `id_number` and `tax_id_number` (NIF) used as read in the doc | — |
| 11 | VPN / proxy | Not added; shown as unavailable | Add one attribute on TRANSACTION + a rule |
| 12 | Missing brief sections 1–5 | Nothing invented | Review when the sections are found |

## Other decisions made during implementation

- **ORG → P payments.** The consistency rule defines P→P, P→ORG and ORG→ORG only. ORG→P
  (refunds, salaries) is **rejected** with an explicit message. Needs a decision: add a type
  (e.g. B2P) or confirm it is out of scope.
- **DEVICE entity (adopted, December 2026, `data_types.docx`).** DEVICE(device_id INTEGER PK,
  device_IP, device_location) exists, and `transaction.device_id` is a real foreign key to it
  (`ON DELETE RESTRICT`). Migration 007 kept every existing identifier in the new column
  `transaction.device_ref`; identifiers with a known IP **and** location became devices
  (a numeric identifier keeps its number). Identifiers without a location were **not**
  registered — the location is never guessed — and are listed under Devices → Unregistered
  identifiers, where an administrator registers them and their transactions are linked.
  Detection keys devices on the registered device, else on `device_ref`, so no signal is lost.
  Channels: the portal registers the browser at its first payment (request IP + payment
  location); the bank API keeps the bank's own identifier namespaced per bank
  (`BANK:id`) and registers a device from the IP and location sent. A device linked to
  transactions cannot be deleted (transactions are never deleted). Other entities keep their
  text identifiers (unchanged decision).
- **legal_form values.** Not listed in the documents, so the table starts empty and is
  administered in Settings. Organizations cannot be created until at least one exists.
- **qr_status values.** Not listed either, so it is free text (1–40 chars). Turning it into
  a class like `legal_form` is a small migration once values are agreed.
- **Monetary precision.** Stored as integer centimes to avoid floating-point errors.
- **QR reuse rule.** Defaults to "more than 1 payment per code" with weight 15, so reuse
  alone stays Low and only raises risk combined with other signals. Static merchant QR
  codes are reused by design; set `qr_reuse_limit` accordingly once the QR model is decided.
- **Detector thresholds** are starting values, not calibrated on real data. Re-tune them
  (Settings → Detection thresholds) after loading your dataset and reviewing alerts.

## transaction_status (migration 003)

| Value | Meaning | Set automatically when |
|---|---|---|
| `APPROVED` | Legitimate, allowed to proceed | risk level below `status_review_level` (default: low) |
| `REVIEW` | Suspicious, needs manual investigation. **Default for new transactions** until detection runs | level ≥ `status_review_level` (default: medium) |
| `BLOCKED` | Fraudulent or high risk, must not proceed | level ≥ `status_block_level` (default: high, so high and critical) |

- **Storage:** `transaction.transaction_status TEXT NOT NULL DEFAULT 'REVIEW' CHECK (IN the three values)`, plus
  `status_source` (`auto` / `manual`), `status_reason`, `status_changed_by`, `status_changed_at`, `status_version`.
- **Manual decisions win.** Staff with `status:change` (admin, analyst) set a status with a mandatory reason.
  Detection never overwrites a manual status; the detail page shows when detection now recommends something else.
- **Immutable history.** `transaction_status_history` is written by database triggers on every insert and decision
  (who, from, to, reason, when, source). UPDATE and DELETE on it are refused by triggers, and it has no foreign key so it
  survives deletion of the transaction. A change made directly in the database is still recorded, with source `direct`.
- **Processing gate.** `POST /api/transactions/<id>/authorize` is the call a payment system makes before executing:
  `200 authorized` only for `APPROVED`; `409 transaction_blocked` for `BLOCKED`; `409 transaction_under_review` for `REVIEW`.
  Every refusal is audited. The platform does not execute payments itself.
- **Migration of existing rows:** low → `APPROVED`, medium → `REVIEW`, high/critical → `BLOCKED`, not scored → `REVIEW`;
  each row gets a `migration` entry in the history. No row or column is removed.
- **Colours.** Green / amber / red were requested for these statuses; they are the one deliberate exception to the
  2 + 1 colour rule because staff must read them at a glance.

## Customer portal decisions (migration 004)

- **Location source.** The portal asks the customer to pick the wilaya they are in. This is a
  *declared* location, chosen because no geolocation data or GeoIP database is available; in production
  it should come from the payment channel (terminal, GeoIP) and the field stays the same.
- **QR codes and merchants.** The MCD does not link QR_CODE to a merchant. The portal therefore reads the
  merchant from the scanned payload `AMLG-QR:<qr_code_id>:<merchant_user_id>`, or asks the customer.
  If the bank decides that a QR code belongs to one merchant, add `merchant_id` to `qr_code` later.
- **Existing customers** get portal access by activation code (issued by an admin, single use, 48 h),
  never by "claiming" an account with an account number and an ID, which would allow identity theft.
- **Business → person payments** stay refused in the portal (no transaction type defined).
- **Absolute amount rules.** Behaviour rules need history; a brand-new account could otherwise send any
  amount unnoticed. Two rules were added: `large_amount` (≥ 1 000 000 DZD, +20) and
  `new_sender_high_amount` (≥ 100 000 DZD with fewer than `min_history` earlier payments, +30).
  Both thresholds are configurable.
- **Same-second ordering.** Point-in-time features now order same-second transactions by insertion
  (`rowid`) instead of the identifier, which can be random. This fixed a bug where a burst of portal
  payments did not see each other as history.
- **No real payment.** The demo simulator only calls the processing gate and records `authorized`,
  `held` or `refused` in `portal_payment.simulated_result`. Nothing is sent to a bank or switch.

- **Inventory for QR lifecycle (December 2026).** PART 1–12 were not provided and PRODUCT_SERVICE had
  no stock or expiry. Added two optional attributes (`stock_quantity`, `expires_at`; NULL keeps the
  previous behaviour). No batch entity was invented: "next batch" means the product becoming available
  again. A TRANSACTION has no quantity, so one executed payment = one unit; stock moves on execution,
  never on approval, and comes back on a completed reversal. Details: `docs/QR-LIFECYCLE.md`.

- **Official seven-entity schema (December 2026).** Templates and screens use the official names; the
  database keeps its names (no rename): bank_acount_nuber→`user.bank_account_number`, NIF→`org_user.tax_id_number`,
  NIN→`p_user.id_number`, max_price→`product_service.price`, qr_exipiration→`qr_code.qr_expiration`,
  pr_code_id→`transaction.qr_code_id`, transaction_ID→`transaction.transaction_id`. `user_id` stays the key;
  an imported USER takes its bank account number as user_id, and references may use either. NIN, NIF and
  the account number are UNIQUE (primary-key guarantee). USER.kind (P / ORG) is kept and required: the
  database needs it for the exclusive P_USER / ORG_USER specialisation. avg_transaction_amount,
  transaction_rate_per_day and qr_reuse_count stay computed; values supplied in files are kept as
  reference columns (migration 009) and are not used by detection. On the owner's decision, PRODUCT keeps
  stock_quantity and expires_at (QR lifecycle) and hides category / payment_purpose / is_recurring.


## Round MTGUARD (December 2026)

**USER.kind removed (request P1).** The type of a user is its specialisation table: P_USER = person,
ORG_USER = organization, enforced exclusive by triggers (`USER_SUBTYPE_CONFLICT`). No replacement column
or view. Migration `010_remove_user_kind.py` rebuilds USER / P_USER / ORG_USER without the column,
re-creates the transaction-type triggers on the specialisation tables, keeps every row (row counts are
compared inside the migration) and writes the former kind of users that had no P_USER / ORG_USER row
into the audit log, so that information is not lost. It is marked `DESTRUCTIVE`: on an existing
database a backup is made and restore-tested first (`backups/pre-migration-010_*.sqlite3`, never
rotated away); if that fails, nothing changes. A user imported without its P_USER / ORG_USER row has no
type yet and cannot send or receive until that row is imported. `transaction_type.sender_kind /
receiver_kind` (the P2P / P2B / B2B table) is a different concept and is kept.

**Merchant payment requests (QR request).** Reuse of QR_CODE for the code itself (`qr_code_id` = the
request reference, product_id NULL so the one-active-code-per-product rule is untouched) and a new
`payment_request` table for what QR_CODE cannot hold (merchant, amount, single use, payer, transaction).
`account_qr` holds the opaque tokens of personal account codes. Statuses shown to merchant and payer are
derived from the linked transaction, so they never disagree.

**Proxies.** `AMLG_TRUSTED_PROXY_IPS` (explicit addresses) replaces "trust N hops"; mTLS headers are
believed only from those addresses.

## Round "Three portals" (December 2026)

**Bank privacy against fraud investigation.** "The bank must not see individual buyers" and "held payments need a person's
decision" conflict. Chosen: staff decide on an anonymous payment. `AMLG_BANK_PRIVACY=0` (simulation only) restores named investigation.
**Staff 2FA stays mandatory.** The request makes 2FA optional for users; staff accounts hold everybody's accounts, so they keep it.
**Businesses can no longer buy (B2B) from the portal.** Existing B2B transactions are kept; the Bank API still accepts new ones.
**Deleting a product archives it** (`removed_at`): receipts, sales and the ownership history must stay valid.

## Read-only administration, checkout from the QR code, one usual location (Dec 2026)

**Staff watch, sellers manage.** Removed for staff, screens and routes: QR codes, product create / edit / delete / assignment, data import, recording or editing a transaction. Kept: transactions, alerts, risk, decisions, KYC/KYB, screening lists. A product shows what it is and who sells it.
**No second QR or payment system.** The scanned product code still opens the existing single-use checkout (`payment_request`, `per_unit`); the order fields only display the server's unit price and total. The code carries a signed reference, never a price, so a printed code always gives the seller's current price.
**One usual location per user.** A wilaya from the list, enforced by the API and by a unique index (migration 017, verified backup first; the first place is kept). A business has no usual location to fill in: its one place is the registered location verified by its bank.
