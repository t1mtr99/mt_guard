# Moving from SQLite to PostgreSQL / Supabase — plan (not executed)

SQLite is kept on purpose for now: one file, simple encrypted backups, enough for one worker.
Move when you need several workers, high write concurrency, row-level security or managed backups.
**A Supabase URL alone is not a migration**: the steps below must all be done and tested.

## 1. Prerequisites
- PostgreSQL 15+ (Supabase or self-hosted in Algeria — Law 18-07 data-location question to settle first).
- TLS to the database (`sslmode=verify-full`), a dedicated role with least privilege (no superuser,
  no `service_role` key in the application), network restricted to the app servers.
- Redis (or equivalent) for rate limits, lockout and step-up state shared between workers.

## 2. Schema translation
| SQLite | PostgreSQL |
|---|---|
| `INTEGER PRIMARY KEY` | `bigint generated always as identity` |
| TEXT ISO dates | `date`, `time`, `timestamptz` |
| amounts in cents INTEGER | `bigint` (keep cents) |
| `CHECK` constraints | identical |
| triggers `RAISE(ABORT, …)` | `plpgsql` functions `RAISE EXCEPTION '…'` with the same messages (TX_DELETE_FORBIDDEN, TX_FROZEN_AFTER_EXECUTION, APPROVAL_IMMUTABLE, AUDIT_IMMUTABLE, …) — the app maps them by text |
| `PRAGMA foreign_keys` | always on |
| partial unique indexes | identical |
| `json` text columns | `jsonb` |

Add in PostgreSQL: `REVOKE UPDATE, DELETE ON audit_log, transaction_status_history, transaction_approval FROM app_role`,
and optionally row-level security per `bank_id` as a second barrier behind the application's tenancy checks.

## 3. Code changes
- `db.py`: a connection layer for `psycopg` (parameter style `%s`), `atomic()` with SAVEPOINTs (same API),
  migrations as `.sql` files for PostgreSQL in their own folder.
- Replace SQLite-specific SQL: `rowid` ordering → `created_seq` identity column; `INSERT … ON CONFLICT`
  works; `strftime` in analytics → `to_char` / `date_trunc`; `GROUP_CONCAT` → `string_agg`.
- Audit chain: take a `pg_advisory_xact_lock` instead of the in-process lock (several workers).
- Rate limiter / step-up: Redis.

## 4. Data migration
1. Freeze writes (maintenance page), `manage.py backup`, `manage.py verify-audit` → must be ok.
2. Export each table to CSV in dependency order; import with `COPY`; reset identity sequences.
3. Compare row counts and sums (transactions, amounts per status), re-run `verify-audit` against PostgreSQL
   (the chain must still verify: same key, same payload serialisation), check approval signatures with a
   script calling `integrity.approval_valid` on every APPROVED row.
4. Run the full test suite against PostgreSQL; run the Playwright walk-through.
5. Switch, keep the SQLite file read-only for 90 days.

## 5. Rollback
Keep the last SQLite backup and the export; if any check in step 4 fails, stay on SQLite.
