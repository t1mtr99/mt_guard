"""Reference values from the official schema that the platform otherwise computes.

The official schema lists USER.avg_transaction_amount, USER.transaction_rate_per_day and
QR_CODE.qr_reuse_count as attributes. The platform computes them from transactions (they stay
computed and the detection rules keep using the computed values). When an imported file or a
form supplies them, they are kept as REFERENCE values next to the computed ones, so no supplied
information is discarded.

Additive only: three nullable columns; no existing row or column changes.
* user.avg_transaction_amount_ref   - INTEGER, centimes (the unit of every amount in the database)
* user.transaction_rate_per_day_ref - REAL, transactions per day
* qr_code.qr_reuse_count_ref        - INTEGER, payments made with the code
Reverse: the columns are unused by older code (a backup is taken before any upgrade).
"""


def upgrade(conn):
    conn.execute('ALTER TABLE "user" ADD COLUMN avg_transaction_amount_ref INTEGER '
                 "CHECK (avg_transaction_amount_ref IS NULL OR avg_transaction_amount_ref >= 0)")
    conn.execute('ALTER TABLE "user" ADD COLUMN transaction_rate_per_day_ref REAL '
                 "CHECK (transaction_rate_per_day_ref IS NULL OR transaction_rate_per_day_ref >= 0)")
    conn.execute("ALTER TABLE qr_code ADD COLUMN qr_reuse_count_ref INTEGER "
                 "CHECK (qr_reuse_count_ref IS NULL OR qr_reuse_count_ref >= 0)")
