# Product QR codes — generation, lifecycle, scanning

## Data model (migration `008_qr_lifecycle.py`, additive only)
| Column / table | Meaning |
|---|---|
| `product_service.stock_quantity` | Units available. **NULL = stock not tracked** (every product that existed before). |
| `product_service.expires_at` | End of validity of the product / its current stock. NULL = no expiry. |
| `qr_code.product_id` | Product the code identifies (NULL for staff-recorded payment codes). |
| `qr_code.token` | Unpredictable public reference (`secrets.token_urlsafe(18)`), unique. |
| `qr_code.replaces_qr_id` | Replacement chain (new code → code it replaces), unique. |
| `qr_code.status_changed_at`, `status_reason` | Last lifecycle change. |
| `qr_event` | History of every code (generated / expired / exhausted / revoked / replaced / status_set); rows cannot be edited. |
| `stock_movement` | Stock ledger (set / sale / reversal), one sale and one reversal per transaction at most (unique index). |
| `job_run` | Outcome of scheduled jobs. |
| `mfa_failure` | Wrong 2FA codes (database-backed lockout). |

Database guards: `ux_qr_one_active_per_product` (a product never has two active codes), `ux_qr_token`,
`ux_qr_replaced_once`, `ux_stock_once_per_tx`. Existing QR codes and products are not modified;
existing products receive their first code at the first lifecycle run.

**Reversal:** the new columns are nullable and unused by older code; the new tables can be dropped
after a backup. No existing column or row is changed.

## States
`active` → `expired` (own expiration or product expiry) · `exhausted` (stock at 0) · `revoked` (staff) ·
`replaced` (staff rotation). Final states never become active again (also enforced in the edit API).

## When things happen
| Event | Effect |
|---|---|
| Product created | Same DB transaction: product row, stock ledger, **active code** (if available). Generation failure rolls the product back. |
| Product edited (stock, expiry) | Reconcile that product: invalidate if unavailable; generate a linked replacement when available again. |
| Payment executed (`record_execution` = executed) | One unit leaves tracked stock (TRANSACTION has no quantity attribute). At 0 → code `exhausted`. Approval alone never moves stock. |
| Reversal completed | The unit returns; a new code is generated if the product became available. |
| Scan (portal) | Signature check → lookup → lifecycle reconciled **at scan time** → refused (HTTP 410) unless active. |
| Schedule (`manage.py scheduler` or timers, every 5 min) | Reconcile all codes: expiry, exhaustion, missing codes. Runs without any user. |
| Staff Revoke / Replace | Code withdrawn for good; new code if the product is still available. |

Concurrency: every reconciliation runs in `BEGIN IMMEDIATE` with compare-and-set updates and the
unique partial index, so concurrent jobs, scans and sales cannot create two active codes or move a
sale twice (tests: `test_concurrent_lifecycle_runs_never_create_two_active_codes`,
`test_last_unit_two_buyers_at_once`, `test_execution_reported_twice_moves_stock_once`).

## Payload
`AMLG-P:<token>.<signature>` where signature = first 12 bytes of HMAC-SHA256(sub-key "qr-payload",
payload prefix + token), base64url. Contains no product ID, price, stock or database identifier.
A forged or altered payload is refused before any database lookup. An old code never resolves to
its replacement. Legacy payment codes `AMLG-QR:<qr>:<merchant>` keep working and are refused once
inactive or past their expiration.

## Live code (default)
What the seller shows on screen is `AMLG-L:<token>.<valid until>.<sales so far>.<signature>`, derived from the same active
`qr_code` row; nothing more is stored. It is refused (410 `qr_changed`) `AMLG_LIVE_QR_SECONDS` (120) seconds after it was made
(+10 s for a scan in progress) and as soon as the product is bought once more. A buyer who scanned in time holds a checkout of
their own and finishes it normally. `GET /api/seller/products/<id>/qr/live[?sale=N]` and `GET /api/portal/catalog/<id>/qr/live[?sale=N]`
give the image; with `sale=N`, `{changed: false}` while no new purchase was made.
The fixed code of printed labels and the typed product reference never change, so they are refused unless
`AMLG_PRINTED_PRODUCT_QR=1`; the downloads below answer 409 `qr_live_only` without it.

## Downloads and printing
* `GET /api/seller/products/<id>/qr.png` — PNG (standard-library encoder, verified with an
  independent decoder in tests). Only active codes.
* `GET /api/seller/products/<id>/label.pdf` — A6 label (QR + references, Latin text).
* The codes belong to the seller: the bank's staff have neither the screen nor the routes.
* Downloads are written to the audit log (`qr.download`).

## Ambiguities (PART 1–12 not received) — safest compatible behaviour chosen
* No batch entity exists: "next batch" = the same product becoming available again (stock set above
  zero or expiry moved forward). No batch table was invented.
* No quantity on TRANSACTION: one executed payment = one unit.
* Stock moves on **execution** (bank or simulator confirmation), never on approval, and comes back
  on a completed reversal.
* Customers see availability, never the stock count.
