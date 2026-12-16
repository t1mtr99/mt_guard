"""DEVICE entity (data_types.docx) and TRANSACTION.device_id -> DEVICE.device_id.

DEVICE(device_id INT PK, device_IP IP address NOT NULL, device_location STRING NOT NULL).

TRANSACTION.device_id was free text (the channel's identifier, e.g. "web-…"). SQLite cannot add
a foreign key to an existing column, so the table is rebuilt:
  * device_id   INTEGER REFERENCES device(device_id) ON DELETE RESTRICT   (the relation)
  * device_ref  TEXT   — the identifier exactly as the channel recorded it (nothing is lost)
Every distinct old identifier becomes a DEVICE row, with the most recent IP and location recorded
on its transactions. An identifier whose transactions carry no IP cannot become a valid DEVICE
(the IP is required): it stays in device_ref only, and the count is logged.
Indexes and triggers of the table are recreated from their stored definitions.
"""
from __future__ import annotations

import ipaddress
import logging
import re

FOREIGN_KEYS_OFF = True
log = logging.getLogger("amlg")

_OLD_COL = re.compile(r"device_id\s+TEXT\s+CHECK\s*\(device_id IS NULL OR length\(device_id\) <= 128\)", re.I)
_NEW_COLS = ("device_id INTEGER REFERENCES device(device_id) ON DELETE RESTRICT ON UPDATE RESTRICT "
             "CHECK (device_id IS NULL OR device_id > 0),\n"
             "    device_ref         TEXT CHECK (device_ref IS NULL OR length(device_ref) <= 128)")


def _valid_ip(v):
    try:
        return str(ipaddress.ip_address((v or "").strip()))
    except ValueError:
        return None


def upgrade(conn):
    conn.execute("""
        CREATE TABLE device (
            device_id       INTEGER PRIMARY KEY CHECK (device_id > 0),
            device_IP       TEXT NOT NULL CHECK (length(device_IP) BETWEEN 2 AND 45),
            device_location TEXT NOT NULL CHECK (length(trim(device_location)) BETWEEN 1 AND 120)
        )""")
    conn.execute("CREATE INDEX ix_device_ip ON device(device_IP)")

    # ---- devices from the identifiers already recorded on transactions
    refs = [r[0] for r in conn.execute('SELECT DISTINCT device_id FROM "transaction" WHERE device_id IS NOT NULL ORDER BY device_id')]
    used, mapping, skipped = set(), {}, 0
    # identifiers that are already positive integers keep their number
    for ref in refs:
        if re.fullmatch(r"[1-9][0-9]{0,17}", ref):
            used.add(int(ref))
    next_id = max(used, default=0) + 1
    for ref in refs:
        last = conn.execute(
            """SELECT ip, transaction_location FROM "transaction" WHERE device_id = ? AND ip IS NOT NULL
               ORDER BY transaction_date DESC, transaction_time DESC, rowid DESC LIMIT 1""", (ref,)).fetchone()
        ip = _valid_ip(last[0]) if last else None
        loc = last[1] if last else None
        if ip and not loc:
            row = conn.execute(
                """SELECT transaction_location FROM "transaction" WHERE device_id = ? AND transaction_location IS NOT NULL
                   ORDER BY transaction_date DESC, transaction_time DESC LIMIT 1""", (ref,)).fetchone()
            loc = row[0] if row else None
        if not ip or not loc:
            skipped += 1
            continue
        if re.fullmatch(r"[1-9][0-9]{0,17}", ref):
            did = int(ref)
        else:
            did = next_id
            next_id += 1
        conn.execute("INSERT INTO device(device_id, device_IP, device_location) VALUES (?,?,?)", (did, ip, loc.strip()[:120]))
        mapping[ref] = did

    # ---- rebuild "transaction" with the foreign key
    saved = [r[0] for r in conn.execute(
        """SELECT sql FROM sqlite_master WHERE tbl_name = 'transaction' AND type IN ('index', 'trigger') AND sql IS NOT NULL
           ORDER BY type DESC, name""")]  # triggers after indexes is irrelevant; both recreated below
    create = conn.execute("""SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'transaction'""").fetchone()[0]
    if not _OLD_COL.search(create):
        raise RuntimeError("007_device: unexpected definition of transaction.device_id")
    new_create = _OLD_COL.sub(_NEW_COLS, create, count=1)
    new_create = re.sub(r'^CREATE TABLE\s+"?transaction"?', "CREATE TABLE transaction_new", new_create, count=1)
    conn.execute(new_create)

    old_cols = [r[1] for r in conn.execute('PRAGMA table_info("transaction")')]
    conn.execute("CREATE TEMP TABLE device_map (ref TEXT PRIMARY KEY, device_id INTEGER NOT NULL)")
    conn.executemany("INSERT INTO device_map VALUES (?, ?)", list(mapping.items()))
    select = ["(SELECT m.device_id FROM device_map m WHERE m.ref = t.device_id)" if c == "device_id" else f't."{c}"' for c in old_cols]
    cols = ", ".join(f'"{c}"' for c in old_cols)
    conn.execute(f'INSERT INTO transaction_new ({cols}, device_ref) SELECT {", ".join(select)}, t.device_id FROM "transaction" t')  # noqa: S608
    n_old = conn.execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0]
    n_new = conn.execute("SELECT COUNT(*) FROM transaction_new").fetchone()[0]
    if n_old != n_new:
        raise RuntimeError(f"007_device: row count mismatch {n_old} != {n_new}")
    conn.execute('DROP TABLE "transaction"')
    conn.execute('ALTER TABLE transaction_new RENAME TO "transaction"')
    for sql in saved:
        conn.execute(sql)
    conn.execute('CREATE INDEX IF NOT EXISTS ix_tx_device_ref ON "transaction"(device_ref)')
    # detection keys devices on the registered device, else the channel identifier
    conn.execute("""CREATE INDEX ix_tx_device_key ON "transaction"(COALESCE('d' || device_id, 'r' || device_ref))""")
    conn.execute("DROP TABLE temp.device_map")
    if refs:
        log.info("007_device: %d device(s) registered from transactions, %d identifier(s) kept as device_ref only "
                 "(no IP recorded)", len(mapping), skipped)
