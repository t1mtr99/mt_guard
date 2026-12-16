"""Master-key checks and the safe key migration (move the key away from the database folder).

The key itself is never printed. `fingerprint` compares two copies without revealing them.
"""
from __future__ import annotations

import base64
import os
from pathlib import Path

from .. import crypto, fileperm

# (table, column, purpose, aad expression) of every value encrypted with the master key
ENCRYPTED = [
    ("mfa_factor", "secret_enc", "totp", "principal_type || ':' || principal_id"),
    ("mfa_factor", "pending_secret_enc", "totp-pending", "principal_type || ':' || principal_id"),
    ("api_client", "signing_secret_enc", "signing-secret", "client_uid"),
    ("api_client", "prev_signing_secret_enc", "signing-secret", "client_uid"),
    ("webhook_endpoint", "secret_enc", "webhook", "bank_id"),
]


def verify_all(conn) -> dict:
    """Decrypt every encrypted value and verify the audit chain with the loaded key."""
    from ..security import verify_audit_chain
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    checked, failed = 0, []
    for table, col, purpose, aad in ENCRYPTED:
        if table not in tables:
            continue
        for r in conn.execute(f"SELECT rowid, {col} v, {aad} a FROM {table} WHERE {col} IS NOT NULL"):  # noqa: S608 - fixed names
            try:
                crypto.decrypt(r["v"], purpose, r["a"])
                checked += 1
            except Exception:  # noqa: BLE001
                failed.append(f"{table}.{col} row {r['rowid']}")
    chain = verify_audit_chain(conn)
    return {"encrypted_values_checked": checked, "decrypt_failures": failed, "audit_chain_ok": chain["ok"],
            "audit_entries_checked": chain.get("checked"), "fingerprint": crypto.fingerprint(),
            "ok": not failed and chain["ok"]}


def status(cfg) -> dict:
    loc = crypto.key_location()
    out = {"source": crypto.key_source(), "location": loc, "fingerprint": crypto.fingerprint(), "private": None,
           "outside_database_folder": None}
    if loc:
        out["private"] = fileperm.is_private(loc)[0]
        out["outside_database_folder"] = Path(loc).resolve().parent != Path(cfg.database_path).resolve().parent
    else:
        out["outside_database_folder"] = True  # environment / secrets manager
    return out


def move(conn, cfg, target: str, env_file: str | None = None) -> dict:
    """Copy the loaded key to `target` (owner-only), re-load it from there and verify every
    encrypted value and the audit chain with it. Nothing is deleted: the old file stays until the
    administrator has switched the configuration and confirmed the new location works."""
    t = Path(target).resolve()
    if t.exists():
        raise SystemExit(f"{t} already exists; choose a new path (nothing was changed).")
    if t.parent == Path(cfg.database_path).resolve().parent:
        raise SystemExit("The key must be kept outside the database folder.")
    t.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fileperm.restrict_dir(t.parent)
    raw = crypto._master
    if raw is None:
        raise SystemExit("No key is loaded.")
    before = crypto.fingerprint()
    fd = os.open(str(t), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(base64.urlsafe_b64encode(raw).decode())
    fileperm.restrict_file(t)
    private, detail = fileperm.is_private(t)
    crypto.init_key(None, t, allow_generate=False, label="file", require_private=False)  # load the copy
    check = verify_all(conn)
    out = {"new_location": str(t), "private": private, "permissions": detail, "fingerprint_matches": crypto.fingerprint() == before,
           "verification": check}
    if env_file:
        e = Path(env_file).resolve()
        if e.exists():
            raise SystemExit(f"{e} already exists (nothing else was changed).")
        fd = os.open(str(e), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write("AMLG_SECRET_KEY=" + base64.urlsafe_b64encode(raw).decode().rstrip("=") + "\n")
        fileperm.restrict_file(e)
        out["env_file"] = {"path": str(e), "private": fileperm.is_private(e)[0]}
    out["ok"] = bool(private and out["fingerprint_matches"] and check["ok"])
    return out
