"""Remove USER.kind. A user's type now comes only from its specialisation table:
a row in P_USER  -> person (P), a row in ORG_USER -> organization (ORG).

Steps (one transaction, foreign keys checked before COMMIT; a verified backup of an existing
database is made by db.open_database before this runs, because DESTRUCTIVE = True):
  1. Record, in the tamper-evident audit log, the former kind of any user that has no P_USER /
     ORG_USER row yet (otherwise that information would be lost with the column).
  2. Drop the triggers that read "user".kind.
  3. Rebuild "user" without kind (and without UNIQUE(user_id, kind)); every other column, value,
     index and reference is kept.
  4. Rebuild p_user / org_user without their constant kind column; they now reference
     "user"(user_id) directly.
  5. Exclusivity triggers: a user can be in P_USER or ORG_USER, never both.
  6. Transaction-type triggers rewritten to derive the sender / receiver type from the
     specialisation tables (same rules as before).
No row is deleted and no other column changes.
"""
from __future__ import annotations

import json
import logging

FOREIGN_KEYS_OFF = True
DESTRUCTIVE = True
log = logging.getLogger("amlg")


def _cols(conn, table):
    return [r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')]


def _user_type_sql(ref: str) -> str:
    return (f"(CASE WHEN EXISTS (SELECT 1 FROM p_user WHERE user_id = {ref}) THEN 'P' "
            f"WHEN EXISTS (SELECT 1 FROM org_user WHERE user_id = {ref}) THEN 'ORG' END)")


def upgrade(conn):
    if "kind" not in _cols(conn, "user"):
        return
    counts_before = {t: conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in ("user", "p_user", "org_user")}

    # 1. keep the information that is about to disappear
    orphans = [dict(r) for r in conn.execute(
        'SELECT u.user_id, u.kind FROM "user" u WHERE NOT EXISTS (SELECT 1 FROM p_user p WHERE p.user_id = u.user_id) '
        'AND NOT EXISTS (SELECT 1 FROM org_user o WHERE o.user_id = u.user_id) ORDER BY u.user_id')]
    from app.security import iso, now_utc, write_audit
    write_audit(conn, {"account_id": None, "username": "migration:010", "action": "migration.user_kind_removed",
                       "entity": "user", "entity_id": None, "ip": "local", "created_at": iso(now_utc()),
                       "actor_type": "staff", "bank_id": None,
                       "details": json.dumps({"users": counts_before["user"], "persons": counts_before["p_user"],
                                              "organizations": counts_before["org_user"],
                                              "without_details_former_kind": orphans[:5000]})})
    if orphans:
        log.warning("Migration 010: %d user(s) have no P_USER/ORG_USER row; their former kind is kept in the audit log.",
                    len(orphans))

    # 2. triggers that read the column
    for t in ("trg_user_kind_immutable", "trg_tx_type_consistency_ins", "trg_tx_type_consistency_upd"):
        conn.execute(f"DROP TRIGGER IF EXISTS {t}")

    # 3. USER without kind
    keep = [c for c in _cols(conn, "user") if c != "kind"]
    indexes = [r[0] for r in conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'user' AND sql IS NOT NULL")]
    conn.execute("""
        CREATE TABLE user_new (
            user_id             TEXT PRIMARY KEY CHECK (length(user_id) BETWEEN 1 AND 64),
            bank_account_number TEXT NOT NULL UNIQUE CHECK (length(bank_account_number) BETWEEN 4 AND 34),
            phone_number        TEXT CHECK (phone_number IS NULL OR length(phone_number) BETWEEN 6 AND 20),
            email               TEXT CHECK (email IS NULL OR (length(email) <= 254 AND email LIKE '%_@_%')),
            created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            bank_id             TEXT REFERENCES bank(bank_id),
            avg_transaction_amount_ref   INTEGER CHECK (avg_transaction_amount_ref IS NULL OR avg_transaction_amount_ref >= 0),
            transaction_rate_per_day_ref REAL CHECK (transaction_rate_per_day_ref IS NULL OR transaction_rate_per_day_ref >= 0)
        )""")
    new_cols = _cols(conn, "user_new")
    missing = [c for c in keep if c not in new_cols]
    if missing:  # never silently drop a column this migration does not know about
        raise RuntimeError(f"010: unexpected USER columns {missing}; migration stopped, nothing changed.")
    cl = ", ".join(keep)
    conn.execute(f'INSERT INTO user_new ({cl}) SELECT {cl} FROM "user"')
    conn.execute('DROP TABLE "user"')
    conn.execute('ALTER TABLE user_new RENAME TO "user"')
    for sql in indexes:
        conn.execute(sql)

    # 4. specialisations without their constant kind column
    conn.execute("""
        CREATE TABLE p_user_new (
            user_id    TEXT PRIMARY KEY REFERENCES "user"(user_id) ON DELETE CASCADE,
            first_name TEXT NOT NULL CHECK (length(first_name) BETWEEN 1 AND 80),
            last_name  TEXT NOT NULL CHECK (length(last_name) BETWEEN 1 AND 80),
            id_number  TEXT NOT NULL UNIQUE CHECK (length(id_number) BETWEEN 4 AND 32),
            residence  TEXT CHECK (residence IS NULL OR length(residence) <= 160)
        )""")
    conn.execute("INSERT INTO p_user_new (user_id, first_name, last_name, id_number, residence) "
                 "SELECT user_id, first_name, last_name, id_number, residence FROM p_user")
    conn.execute("""
        CREATE TABLE org_user_new (
            user_id         TEXT PRIMARY KEY REFERENCES "user"(user_id) ON DELETE CASCADE,
            tax_id_number   TEXT NOT NULL UNIQUE CHECK (length(tax_id_number) BETWEEN 4 AND 32),
            commercial_name TEXT NOT NULL CHECK (length(commercial_name) BETWEEN 1 AND 160),
            legal_form      TEXT NOT NULL REFERENCES legal_form(code) ON UPDATE CASCADE,
            location        TEXT CHECK (location IS NULL OR length(location) <= 160)
        )""")
    conn.execute("INSERT INTO org_user_new (user_id, tax_id_number, commercial_name, legal_form, location) "
                 "SELECT user_id, tax_id_number, commercial_name, legal_form, location FROM org_user")
    for t in ("p_user", "org_user"):
        extra = [c for c in _cols(conn, t) if c not in _cols(conn, f"{t}_new") and c != "kind"]
        if extra:
            raise RuntimeError(f"010: unexpected {t} columns {extra}; migration stopped, nothing changed.")
        conn.execute(f"DROP TABLE {t}")
        conn.execute(f"ALTER TABLE {t}_new RENAME TO {t}")

    # 5. exclusive specialisation
    for table, other in (("p_user", "org_user"), ("org_user", "p_user")):
        for event in ("INSERT", "UPDATE OF user_id"):
            name = f"trg_{table}_exclusive_{'ins' if event == 'INSERT' else 'upd'}"
            conn.execute(f"""
                CREATE TRIGGER {name} BEFORE {event} ON {table}
                WHEN EXISTS (SELECT 1 FROM {other} WHERE user_id = NEW.user_id)
                BEGIN SELECT RAISE(ABORT, 'USER_SUBTYPE_CONFLICT'); END""")

    # 6. transaction type derived from the specialisation tables
    s, r = _user_type_sql("NEW.sender_id"), _user_type_sql("NEW.receiver_id")
    conn.execute(f"""
        CREATE TRIGGER trg_tx_type_consistency_ins BEFORE INSERT ON "transaction"
        BEGIN
            SELECT RAISE(ABORT, 'TX_SENDER_SUBTYPE_MISSING') WHERE {s} IS NULL;
            SELECT RAISE(ABORT, 'TX_RECEIVER_SUBTYPE_MISSING') WHERE {r} IS NULL;
            SELECT RAISE(ABORT, 'TX_TYPE_INCONSISTENT') WHERE NOT EXISTS (
                SELECT 1 FROM transaction_type tt WHERE tt.code = NEW.transaction_type
                  AND tt.sender_kind = {s} AND tt.receiver_kind = {r});
        END""")
    conn.execute(f"""
        CREATE TRIGGER trg_tx_type_consistency_upd BEFORE UPDATE OF transaction_type, sender_id, receiver_id ON "transaction"
        BEGIN
            SELECT RAISE(ABORT, 'TX_TYPE_INCONSISTENT') WHERE NOT EXISTS (
                SELECT 1 FROM transaction_type tt WHERE tt.code = NEW.transaction_type
                  AND tt.sender_kind = {s} AND tt.receiver_kind = {r});
        END""")

    counts_after = {t: conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in ("user", "p_user", "org_user")}
    if counts_after != counts_before:
        raise RuntimeError(f"010: row counts changed {counts_before} -> {counts_after}; rolled back.")
    both = conn.execute("SELECT COUNT(*) FROM p_user p JOIN org_user o ON o.user_id = p.user_id").fetchone()[0]
    if both:
        raise RuntimeError("010: a user is both a person and an organization; rolled back.")
