"""Migration 015 on a populated database: backup first, every existing row identical, guards kept, rollback possible."""
import shutil
import sqlite3

from conftest import make_app
from app import db
from app.services import ops


def snapshot(path):
    c = sqlite3.connect(path)
    c.row_factory = sqlite3.Row
    out = {}
    for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").fetchall():
        cols = [r[1] for r in c.execute(f'PRAGMA table_info("{t}")')]
        out[t] = (cols, sorted(repr(tuple(r)) for r in c.execute(f'SELECT {", ".join(chr(34) + x + chr(34) for x in cols)} FROM "{t}"')))
    objs = {(r[0], r[1]): r[2] for r in c.execute("SELECT type, name, sql FROM sqlite_master WHERE type IN ('index', 'trigger')")}
    c.close()
    return out, objs


def populated(tmp_path, monkeypatch):
    old = tmp_path / "migs"
    old.mkdir()
    for f in db.MIGRATIONS_DIR.iterdir():
        if f.is_file() and not f.name.startswith("015"):
            shutil.copy(f, old / f.name)
    real = db.MIGRATIONS_DIR
    monkeypatch.setattr(db, "MIGRATIONS_DIR", old)
    cfg, app = make_app(tmp_path)
    del app
    c = db.connect(cfg.database_path)
    c.execute("INSERT INTO legal_form(code, label) VALUES ('SARL', 'SARL')")
    for i in range(12):
        c.execute('INSERT INTO "user"(user_id, bank_account_number, email) VALUES (?,?,?)', (f"U{i}", f"10000{i:03d}", f"u{i}@example.dz"))
        if i < 9:
            c.execute("INSERT INTO p_user(user_id, first_name, last_name, id_number) VALUES (?,?,?,?)", (f"U{i}", "Été", f"Nom{i}", f"ID{i:05d}"))
        else:
            c.execute("INSERT INTO org_user(user_id, tax_id_number, commercial_name, legal_form, location) VALUES (?,?,?,?,?)",
                      (f"U{i}", f"NIF{i:05d}", f"محل {i}", "SARL", "Biskra"))
            c.execute("INSERT INTO product_service(product_id, name, type, price, stock_quantity, seller_id) VALUES (?,?,?,?,?,?)",
                      (f"PR{i}", f"Produit {i}", "product", 120000 + i, 7, f"U{i}"))
            c.execute("INSERT INTO qr_code(qr_code_id, qr_status, product_id, token) VALUES (?,?,?,?)", (f"Q{i}", "active", f"PR{i}", f"token-{i:016d}"))
        c.execute("INSERT INTO customer_credential(user_id, login_email, password_hash) VALUES (?,?,?)", (f"U{i}", f"u{i}@example.dz", "scrypt:x"))
    for n in range(60):
        c.execute("""INSERT INTO "transaction"(transaction_id, transaction_type, transaction_date, transaction_time, transaction_amount, sender_id,
                     receiver_id, product_id, transaction_location) VALUES (?,?,?,?,?,?,?,?,?)""",
                  (f"T{n}", "P2B", f"2026-10-{n % 28 + 1:02d}", f"1{n % 10}:00:00", 5000 + n, f"U{n % 9}", f"U{9 + n % 3}", f"PR{9 + n % 3}", "Oran"))
    c.close()
    monkeypatch.setattr(db, "MIGRATIONS_DIR", real)
    return cfg


def test_upgrade_of_a_populated_database(tmp_path, monkeypatch):
    cfg = populated(tmp_path, monkeypatch)
    before, objs = snapshot(cfg.database_path)
    assert len(before["transaction"][1]) > 50 and "transaction_risk_signal" not in before
    conn, applied = db.open_database(cfg)
    assert applied == ["015_portal_separation.py"]
    # verified backup made before the change, identical to the state before
    backups = list((db.Path(cfg.database_path).parent / "backups").glob("pre-migration-015*.sqlite3"))
    assert len(backups) == 1 and ops.restore_test(str(backups[0]))["ok"]
    assert snapshot(str(backups[0]))[0] == before
    after, objs2 = snapshot(cfg.database_path)
    for t, (cols, rows) in before.items():
        if t in ("schema_migration", "sqlite_sequence"):
            continue
        c2 = sqlite3.connect(cfg.database_path)
        now = sorted(repr(tuple(r)) for r in c2.execute(f'SELECT {", ".join(chr(34) + x + chr(34) for x in cols)} FROM "{t}"'))
        c2.close()
        assert now == rows, t
    assert all(objs2.get(k) == v for k, v in objs.items())  # no index or trigger lost or changed
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == [] and conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    users = conn.execute('SELECT COUNT(*) FROM "user"').fetchone()[0]
    refs = [r[0] for r in conn.execute("SELECT ref FROM account_ref")]
    assert len(refs) == len(set(refs)) == users
    # a second start changes nothing, and new users get a reference
    conn.close()
    conn, applied = db.open_database(cfg)
    assert applied == []
    conn.execute("INSERT INTO \"user\"(user_id, bank_account_number) VALUES ('NEW1', '55555')")
    assert conn.execute("SELECT ref FROM account_ref WHERE user_id = 'NEW1'").fetchone()[0].startswith("AC-")
    conn.close()
