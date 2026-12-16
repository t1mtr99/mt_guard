"""SQLite access and forward-only, non-destructive migrations."""
from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from flask import current_app, g

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
_depth: dict[int, int] = {}


def connect(path: str) -> sqlite3.Connection:
    if path != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    conn = sqlite3.connect(path, detect_types=0, isolation_level=None, check_same_thread=False)
    if path != ":memory:":
        _restrict(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 5000")
    if path != ":memory:":
        _restrict(path)  # again: the -wal/-shm files exist only now
    return conn


def _restrict(path: str) -> None:
    """Database files readable by the service account only (finding F5).

    POSIX: 0600/0700. Windows: an owner-only ACL on the folder (inherited by the -wal/-shm files
    SQLite creates later) and on each file. See app/fileperm.py."""
    from . import fileperm
    fileperm.restrict_dir(str(Path(path).resolve().parent))
    for p in (path, path + "-wal", path + "-shm"):
        fileperm.restrict_file(p)


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["AMLG"].database_path)
    return g.db


def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


@contextmanager
def atomic(conn: sqlite3.Connection):
    """Run a block inside one SQLite transaction (connections use autocommit mode).

    Nested calls use SAVEPOINTs so services can be composed (e.g. bulk import)."""
    if conn.in_transaction:
        name = f"sp_{id(conn)}_{_depth.get(id(conn), 0)}"
        _depth[id(conn)] = _depth.get(id(conn), 0) + 1
        conn.execute(f"SAVEPOINT {name}")
        try:
            yield conn
        except BaseException:
            conn.execute(f"ROLLBACK TO {name}")
            conn.execute(f"RELEASE {name}")
            raise
        else:
            conn.execute(f"RELEASE {name}")
        finally:
            _depth[id(conn)] -= 1
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


def migrate(conn: sqlite3.Connection, before_destructive=None) -> list[str]:
    """Apply pending migrations in name order. Never drops or rewrites applied ones.

    A migration that declares DESTRUCTIVE = True (it removes a column) or REQUIRE_BACKUP = True runs only after
    `before_destructive(name)` made and verified a backup of an existing database; if that
    callback raises, nothing is changed."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migration (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')))"
    )
    applied = {r["name"] for r in conn.execute("SELECT name FROM schema_migration")}
    done = []
    files = sorted(list(MIGRATIONS_DIR.glob("*.sql")) + list(MIGRATIONS_DIR.glob("[0-9]*.py")), key=lambda p: p.name)
    for file in files:
        if file.name in applied:
            continue
        if file.suffix == ".py":
            text = file.read_text(encoding="utf-8")
            if applied and before_destructive and ("DESTRUCTIVE = True" in text or "REQUIRE_BACKUP = True" in text):
                before_destructive(file.name)
            _run_python_migration(conn, file)
            done.append(file.name)
            continue
        sql = file.read_text(encoding="utf-8")
        # Table rebuilds (SQLite cannot ALTER a CHECK constraint) must run with foreign keys
        # off, otherwise DROP TABLE would cascade. Integrity is checked before COMMIT.
        fk_off = "amlg:foreign-keys-off" in sql
        if fk_off:
            conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute("BEGIN")
        try:
            # executescript would COMMIT implicitly; split on statement boundaries instead.
            for stmt in _split_sql(sql):
                conn.execute(stmt)
            if fk_off:
                broken = conn.execute("PRAGMA foreign_key_check").fetchall()
                if broken:
                    raise RuntimeError(f"{file.name}: foreign key check failed: {[tuple(b) for b in broken[:5]]}")
            conn.execute("INSERT INTO schema_migration(name) VALUES (?)", (file.name,))
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            if fk_off:
                conn.execute("PRAGMA foreign_keys = ON")
        done.append(file.name)
    return done


def _run_python_migration(conn: sqlite3.Connection, file: Path) -> None:
    """A .py migration defines upgrade(conn); it runs inside one transaction."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(f"amlg_migration_{file.stem}", file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # Table rebuilds set FOREIGN_KEYS_OFF = True (DROP TABLE would otherwise cascade);
    # every reference is then checked before COMMIT.
    fk_off = getattr(module, "FOREIGN_KEYS_OFF", False)
    if fk_off:
        conn.execute("PRAGMA foreign_keys = OFF")
    conn.execute("BEGIN")
    try:
        module.upgrade(conn)
        if fk_off:
            broken = conn.execute("PRAGMA foreign_key_check").fetchall()
            if broken:
                raise RuntimeError(f"{file.name}: foreign key check failed: {[tuple(b) for b in broken[:5]]}")
        conn.execute("INSERT INTO schema_migration(name) VALUES (?)", (file.name,))
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        if fk_off:
            conn.execute("PRAGMA foreign_keys = ON")


def _split_sql(sql: str) -> list[str]:
    """Split a script into statements, keeping CREATE TRIGGER ... END; blocks intact."""
    statements, buf = [], []
    lines = [ln for ln in sql.splitlines() if not ln.strip().startswith("--")]
    for line in lines:
        buf.append(line)
        candidate = "\n".join(buf).strip()
        if candidate.endswith(";") and sqlite3.complete_statement(candidate):
            if candidate.upper().startswith("PRAGMA"):
                buf = []
                continue
            statements.append(candidate)
            buf = []
    rest = "\n".join(buf).strip()
    if rest:
        statements.append(rest)
    return statements


def key_dependent_data(path: str) -> bool:
    """True when the database already holds data that only the current key can read or verify."""
    if path == ":memory:" or not os.path.exists(path) or os.path.getsize(path) == 0:
        return False
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        checks = [("audit_log", "entry_hash"), ("mfa_factor", "secret_enc"), ("api_client", "signing_secret_enc"),
                  ("webhook_endpoint", "secret_enc")]
        for table, col in checks:
            if table in tables and c.execute(f"SELECT 1 FROM {table} WHERE {col} IS NOT NULL LIMIT 1").fetchone():  # noqa: S608
                return True
        return False
    finally:
        c.close()


def open_database(cfg) -> sqlite3.Connection:
    """Load the secret key (needed by migrations that encrypt) then connect and migrate."""
    from pathlib import Path
    from . import crypto
    if cfg.secret_key_file:
        key_file, label = Path(cfg.secret_key_file), "file"
    else:
        key_file, label = Path(cfg.database_path).resolve().parent / "secret.key", "file-next-to-db"
    crypto.init_key(cfg.secret_key, key_file, allow_generate=not cfg.real_mode and not cfg.secret_key_file
                    and not key_dependent_data(cfg.database_path), label=label, require_private=cfg.real_mode)
    conn = connect(cfg.database_path)

    def safety_backup(name: str) -> None:
        from .services import ops
        stem = name.split(".")[0]
        path = ops.backup(conn, cfg, prefix=f"pre-migration-{stem}")
        check = ops.restore_test(str(path))
        if not check["ok"]:
            raise RuntimeError(f"Backup before migration {name} failed verification ({check}); the database was not changed.")
        import logging
        logging.getLogger("amlg").warning("Verified backup before migration %s: %s", name, path)

    applied = migrate(conn, before_destructive=safety_backup)
    return conn, applied
