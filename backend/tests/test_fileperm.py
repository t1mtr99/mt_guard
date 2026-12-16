"""Cross-platform file protection (P3). Runs on every OS; nothing is skipped."""
import os
import sqlite3
import sys

from app import db, fileperm
from conftest import make_app


def test_loose_file_is_tightened(tmp_path):
    f = tmp_path / "x.sqlite3"
    f.write_bytes(b"")
    if not fileperm.IS_WINDOWS:
        os.chmod(f, 0o666)
        assert fileperm.is_private(f)[0] is False
    assert fileperm.restrict_file(f)
    ok, detail = fileperm.is_private(f)
    assert ok, detail


def test_wal_and_shm_are_protected(tmp_path):
    path = str(tmp_path / "d" / "a.sqlite3")
    c = db.connect(path)
    c.execute("CREATE TABLE t(x)")
    c.execute("INSERT INTO t VALUES (1)")
    assert os.path.exists(path + "-wal")
    for p in (path, path + "-wal", path + "-shm", os.path.dirname(path)):
        ok, detail = fileperm.is_private(p)
        assert ok, f"{p}: {detail}"
    c.close()


def test_restored_database_is_private(tmp_path, monkeypatch):
    cfg, app = make_app(tmp_path)
    from app.services import ops
    c = db.connect(cfg.database_path)
    b = ops.backup(c, cfg, str(tmp_path / "bk"))
    c.close()
    r = ops.restore_test(str(b))
    assert r["ok"] and r["restored_private"] is True


def test_windows_acl_commands_are_owner_only():
    cmds = fileperm.windows_commands(r"C:\\data\\amlg.sqlite3", False, "S-1-5-21-1-2-3-1001")
    grant = cmds[0]
    assert "/inheritance:r" in grant and "/grant:r" in grant
    sids = sorted(a.split(":")[0] for a in grant if a.startswith("*"))
    assert sids == ["*S-1-5-18", "*S-1-5-21-1-2-3-1001", "*S-1-5-32-544"]  # owner, SYSTEM, Administrators
    assert all(a.endswith(":(F)") for a in grant if a.startswith("*"))
    removed = cmds[1]
    assert {"*S-1-1-0", "*S-1-5-11", "*S-1-5-32-545"} <= set(removed)  # Everyone, Authenticated Users, Users
    d = fileperm.windows_commands(r"C:\\data", True, "S-1-5-21-9")[0]
    assert all(a.endswith(":(OI)(CI)(F)") for a in d if a.startswith("*"))  # inherited by -wal/-shm and backups


def test_missing_file_is_not_reported_private(tmp_path):
    assert fileperm.is_private(tmp_path / "nope")[0] is False


def test_real_mode_refuses_to_start_without_secret_key(tmp_path):
    import pytest
    from app.config import Config, REAL_BANKING_ACK
    with pytest.raises(RuntimeError, match="AMLG_SECRET_KEY"):
        Config.from_env(database_path=str(tmp_path / "x.sqlite3"), mode="real", real_banking_ack=REAL_BANKING_ACK,
                        secret_key=None, force_https=True, cookie_secure=True)


def test_dev_key_file_is_private(tmp_path):
    cfg, app = make_app(tmp_path)
    from pathlib import Path
    from app import crypto
    if crypto.key_source() == "file":
        kf = Path(cfg.database_path).resolve().parent / "secret.key"
        if kf.exists():
            ok, detail = fileperm.is_private(kf)
            assert ok, detail
    _ = sqlite3, sys
