"""Operations: health, system information, backups, and detection quality / drift monitoring."""
from __future__ import annotations

import json
import hashlib
import math
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import crypto, fileperm
from ..detection import engine
from ..detection.rules import RULES
from ..security import iso, now_utc
from . import settings


def health(conn) -> dict:
    conn.execute("SELECT 1").fetchone()
    return {"status": "ok"}


def _jobs(conn) -> list[dict]:
    from . import jobs
    return jobs.status(conn)


def security_status(conn, cfg) -> dict:
    """What is really configured and verified (never a hard-coded "enabled")."""
    from . import audit_export, keys
    db_private, db_detail = fileperm.is_private(cfg.database_path)
    from flask import has_request_context, request
    https_now = has_request_context() and request.is_secure
    return {
        "two_factor_mandatory": cfg.require_2fa, "dual_control": cfg.dual_control, "secure_cookies": cfg.cookie_secure,
        "trusted_device_days": cfg.trusted_device_days, "stepup_minutes": cfg.stepup_minutes,
        "secret_key_source": crypto.key_source(),
        "key": keys.status(cfg),
        "database_file_private": db_private, "database_file_permissions": db_detail,
        "proxy": {"trusted": [str(n) for n in cfg.proxy_networks], "explicit": bool(cfg.trusted_proxy_ips),
                  "legacy_count": cfg.trusted_proxies},
        "trusted_proxies": cfg.trusted_proxies,
        "https": {"force_https": cfg.force_https, "this_request_https": bool(https_now), "hsts_max_age": cfg.hsts_max_age,
                  "hsts_include_subdomains": cfg.hsts_include_subdomains, "hsts_preload": cfg.hsts_preload},
        "force_https": cfg.force_https,
        "audit_export": audit_export.status(conn, cfg),
        "audit_file_copy": bool(cfg.audit_file),
        "alert_webhook": bool(cfg.alert_webhook),
    }


def system_info(conn, cfg) -> dict:
    migs = [r[0] for r in conn.execute("SELECT name FROM schema_migration ORDER BY name")]
    integrity = conn.execute("PRAGMA quick_check").fetchone()[0]
    return {
        "mode": cfg.mode, "real_mode": cfg.real_mode,
        "security": security_status(conn, cfg),
        "jobs": _jobs(conn),
        "backups": {"keep": cfg.backup_keep, "daily_hour": cfg.backup_hour},
        "database": {"engine": "SQLite (WAL)", "migrations": migs, "quick_check": integrity,
                     "size_bytes": os.path.getsize(cfg.database_path) if os.path.exists(cfg.database_path) else None},
        "detection": {"config_version": settings.current_version(conn), "model": engine.model_status(),
                      "active_detector": "model" if engine.model_status()["configured"] else "rules"},
        "counts": {k: conn.execute(q).fetchone()[0] for k, q in {
            "transactions": 'SELECT COUNT(*) FROM "transaction"', "banks": "SELECT COUNT(*) FROM bank",
            "open_alerts": "SELECT COUNT(*) FROM alert WHERE status IN ('new','investigating','escalated')",
            "pending_actions": "SELECT COUNT(*) FROM pending_action WHERE status = 'pending'",
            "webhooks_pending": "SELECT COUNT(*) FROM webhook_outbox WHERE delivered_at IS NULL",
            "qr_active": "SELECT COUNT(*) FROM qr_code WHERE qr_status = 'active'",
            "products_without_active_qr": "SELECT COUNT(*) FROM product_service p WHERE NOT EXISTS (SELECT 1 FROM qr_code q "
                                          "WHERE q.product_id = p.product_id AND q.qr_status = 'active')"}.items()},
        "limits": {"portal_daily_amount_dzd": cfg.portal_daily_amount / 100, "portal_daily_count": cfg.portal_daily_count,
                   "portal_stepup_amount_dzd": cfg.portal_stepup_amount / 100, "dual_approval_amount_dzd": cfg.dual_approval_amount / 100},
    }


# ------------------------------------------------------------------ backups

def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def backup(conn, cfg, dest_dir: str | None = None, prefix: str = "amlg") -> Path:
    """Consistent online copy (SQLite backup API), owner-only permissions, SHA-256 sidecar for
    integrity checks, then retention (keeps cfg.backup_keep newest). The key file is NOT copied."""
    d = Path(dest_dir or cfg.backup_dir or Path(cfg.database_path).parent / "backups")
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    fileperm.restrict_dir(d)
    target = d / f"{prefix}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f')}.sqlite3"
    dst = sqlite3.connect(str(target))
    with dst:
        conn.backup(dst)
    dst.execute("PRAGMA journal_mode=DELETE")  # one self-contained file (no -wal/-shm companions)
    dst.close()
    fileperm.restrict_file(target)
    side = target.with_name(target.name + ".sha256")
    side.write_text(f"{_sha256(target)}  {target.name}\n")
    fileperm.restrict_file(side)
    if prefix == "amlg":  # pre-migration safety copies are never rotated away automatically
        apply_retention(d, cfg.backup_keep)
    return target


def apply_retention(directory: Path, keep: int) -> list[str]:
    files = sorted(directory.glob("amlg-*.sqlite3"))
    removed = []
    for old in files[:-keep] if keep > 0 else []:
        for extra in ("", ".sha256", "-wal", "-shm"):
            old.with_name(old.name + extra).unlink(missing_ok=True)
        removed.append(old.name)
    return removed


def restore_test(path: str) -> dict:
    """Check a backup without touching the live database: checksum, integrity, foreign keys,
    migrations, row counts, and a full copy-and-open restore into a temporary file."""
    import tempfile
    p = Path(path)
    side = p.with_name(p.name + ".sha256")
    out = {"file": p.name, "checksum": None}
    if side.exists():
        expected = side.read_text().split()[0]
        out["checksum"] = "ok" if expected == _sha256(p) else "MISMATCH"
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        out.update({"integrity": c.execute("PRAGMA integrity_check").fetchone()[0],
                    "foreign_key_errors": len(c.execute("PRAGMA foreign_key_check").fetchall()),
                    "migrations": [r[0] for r in c.execute("SELECT name FROM schema_migration ORDER BY name")],
                    "transactions": c.execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0],
                    "audit_entries": c.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]})
    finally:
        c.close()
    with tempfile.TemporaryDirectory() as tmp:  # an actual restore, into a throw-away location
        fileperm.restrict_dir(tmp)
        copy = Path(tmp) / "restored.sqlite3"
        src = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        dst = sqlite3.connect(str(copy))
        with dst:
            src.backup(dst)
        src.close()
        fileperm.restrict_file(copy)
        out["restored_private"] = fileperm.is_private(copy)[0]
        n = dst.execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0]
        out["restored_copy"] = "ok" if (n == out["transactions"] and dst.execute("PRAGMA integrity_check").fetchone()[0] == "ok") else "FAILED"
        dst.close()
    out["ok"] = (out["integrity"] == "ok" and out["foreign_key_errors"] == 0 and out["checksum"] != "MISMATCH"
                 and out["restored_copy"] == "ok")
    return out


# ------------------------------------------------------------------ quality & drift

def _psi(expected: list[int], actual: list[int]) -> float | None:
    te, ta = sum(expected), sum(actual)
    if te < 30 or ta < 30:
        return None
    total = 0.0
    for e, a in zip(expected, actual, strict=True):
        pe, pa = max(e / te, 1e-4), max(a / ta, 1e-4)
        total += (pa - pe) * math.log(pa / pe)
    return round(total, 4)


def quality(conn, days: int = 30) -> dict:
    """Rule precision from analysts' alert outcomes, and score-distribution drift (PSI)
    between the last `days` days and the `days * 3` days before."""
    rules = {r.code: {"code": r.code, "title": r.title, "confirmed_fraud": 0, "false_positive": 0} for r in RULES}
    for a in conn.execute("SELECT status, triggered_rules FROM alert WHERE status IN ('confirmed_fraud','false_positive')"):
        for t in json.loads(a["triggered_rules"]):
            if t["rule"] in rules:
                rules[t["rule"]][a["status"]] += 1
    for r in rules.values():
        n = r["confirmed_fraud"] + r["false_positive"]
        r["labelled"] = n
        r["precision"] = round(r["confirmed_fraud"] / n, 3) if n else None
    last = conn.execute('SELECT MAX(transaction_date) FROM "transaction"').fetchone()[0]
    drift = {"psi": None, "interpretation": "Not enough scored transactions to measure drift."}
    if last:
        end = datetime.fromisoformat(last)
        cut = (end - timedelta(days=days)).date().isoformat()
        start = (end - timedelta(days=days * 4)).date().isoformat()

        def hist(lo, hi):
            b = [0] * 10
            for r in conn.execute('SELECT ra.risk_score s FROM risk_assessment ra JOIN "transaction" t ON t.transaction_id = ra.transaction_id '
                                  "WHERE t.transaction_date > ? AND t.transaction_date <= ?", (lo, hi)):
                b[min(9, r["s"] // 10)] += 1
            return b
        base, recent = hist(start, cut), hist(cut, last)
        psi = _psi(base, recent)
        drift = {"psi": psi, "baseline": base, "recent": recent, "window_days": days,
                 "interpretation": ("Not enough scored transactions to measure drift." if psi is None else
                                    "Stable (< 0.1)" if psi < 0.1 else "Moderate shift (0.1-0.25): review thresholds"
                                    if psi < 0.25 else "Significant shift (> 0.25): recalibrate before relying on scores")}
    by_version = [dict(r) for r in conn.execute(
        "SELECT detector, detector_version, config_version, COUNT(*) n, MAX(assessed_at) last FROM risk_assessment "
        "GROUP BY detector, detector_version, config_version ORDER BY last DESC LIMIT 20")]
    outcomes = {r["status"]: r["c"] for r in conn.execute("SELECT status, COUNT(*) c FROM alert GROUP BY status")}
    return {"rules": sorted(rules.values(), key=lambda r: -r["labelled"]), "drift": drift, "versions": by_version,
            "alert_outcomes": outcomes, "generated_at": iso(now_utc()),
            "note": "Precision needs analysts to close alerts as confirmed fraud or false positive. "
                    "These are monitoring signals, not a validated model evaluation."}
