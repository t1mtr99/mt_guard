"""Scheduled jobs: QR lifecycle, backups, audit-chain check, webhook delivery.

Each run is recorded in job_run (start, end, outcome, attempts, details) and retried with a short
backoff. A run that still fails is logged at ERROR level, written to the audit log and shown in
Settings -> System, so a failure is never silent. Run them with `manage.py scheduler` (long-running,
one process) or one by one from cron / systemd timers (`manage.py qr-maintain`, `backup`, ...).
"""
from __future__ import annotations

import json
import logging
import os
import socket
import time
from datetime import datetime, timedelta, timezone

from ..security import iso, now_utc

log = logging.getLogger("amlg")


# How long a job may run before its lock is considered abandoned (crashed process), and how often
# each job must succeed before it is reported as overdue.
LOCK_SECONDS = {"backup": 3600, "verify_audit": 1800}
EXPECTED_EVERY = {"webhooks": 5 * 60, "audit_export": 10 * 60, "qr_lifecycle": None, "backup": 26 * 3600, "verify_audit": 26 * 3600}
_HOLDER = f"{socket.gethostname()}:{os.getpid()}"


def _acquire(conn, job: str) -> bool:
    now = now_utc()
    until = iso(now + timedelta(seconds=LOCK_SECONDS.get(job, 600)))
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute("SELECT holder, expires_at FROM job_lock WHERE job = ?", (job,)).fetchone()
        if cur and cur["expires_at"] > iso(now):
            conn.execute("COMMIT")
            return False
        conn.execute("INSERT INTO job_lock(job, holder, acquired_at, expires_at) VALUES (?,?,?,?) ON CONFLICT(job) DO UPDATE "
                     "SET holder = excluded.holder, acquired_at = excluded.acquired_at, expires_at = excluded.expires_at",
                     (job, _HOLDER, iso(now), until))
        conn.execute("COMMIT")
        return True
    except Exception:
        conn.execute("ROLLBACK")
        raise


def _release(conn, job: str) -> None:
    if conn.in_transaction:
        conn.execute("ROLLBACK")
    conn.execute("DELETE FROM job_lock WHERE job = ? AND holder = ?", (job, _HOLDER))


def _alert(cfg, payload: dict) -> None:
    """Failure notification to the operator's monitoring (AMLG_ALERT_WEBHOOK, HTTPS only)."""
    if not cfg or not getattr(cfg, "alert_webhook", None):
        return
    try:
        from . import banks
        banks.post_pinned(cfg.alert_webhook, json.dumps(payload).encode(), {"Content-Type": "application/json"}, timeout=10)
    except Exception:  # noqa: BLE001 - the failure itself is already logged, recorded and audited
        log.exception("Could not send the job-failure alert")


def run(conn, job: str, fn, *, retries: int = 3, backoff: float = 2.0, sleep=time.sleep, cfg=None) -> dict:
    """Run once with a lock: if the same job is already running (another process, a timer and the
    scheduler at the same time), this call does nothing and says so."""
    if not _acquire(conn, job):
        log.info("Job %s is already running elsewhere; skipped.", job)
        return {"job": job, "ok": True, "skipped": "already running"}
    try:
        return _run(conn, job, fn, retries=retries, backoff=backoff, sleep=sleep, cfg=cfg)
    finally:
        _release(conn, job)


def _run(conn, job, fn, *, retries, backoff, sleep, cfg) -> dict:
    run_id = conn.execute("INSERT INTO job_run(job, started_at) VALUES (?, ?)", (job, iso(now_utc()))).lastrowid
    last_error = None
    for attempt in range(1, retries + 1):
        try:
            result = fn()
            conn.execute("UPDATE job_run SET finished_at = ?, ok = 1, attempts = ?, details = ? WHERE run_id = ?",
                         (iso(now_utc()), attempt, json.dumps(result, default=str)[:4000], run_id))
            return {"job": job, "ok": True, "attempts": attempt, "result": result}
        except Exception as e:  # noqa: BLE001 - every failure is recorded and retried
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            last_error = f"{type(e).__name__}: {e}"[:500]
            log.warning("Job %s attempt %s failed: %s", job, attempt, last_error)
            if attempt < retries:
                sleep(backoff * attempt)
    conn.execute("UPDATE job_run SET finished_at = ?, ok = 0, attempts = ?, details = ? WHERE run_id = ?",
                 (iso(now_utc()), retries, json.dumps({"error": last_error}), run_id))
    log.error("Job %s FAILED after %s attempts: %s", job, retries, last_error)
    try:
        from ..security import write_audit
        write_audit(conn, {"account_id": None, "username": "scheduler", "action": "job.failed", "entity": "job_run",
                           "entity_id": str(run_id), "details": json.dumps({"job": job, "error": last_error}), "ip": "local",
                           "created_at": iso(now_utc()), "actor_type": "staff", "bank_id": None})
    except Exception:  # noqa: BLE001 - the failure is already logged and recorded
        log.exception("Could not write the job failure to the audit log")
    _alert(cfg, {"event": "job.failed", "job": job, "run_id": run_id, "error": last_error, "at": iso(now_utc())})
    return {"job": job, "ok": False, "attempts": retries, "error": last_error}


def status(conn) -> list[dict]:
    """Latest run of each job, for Settings -> System."""
    rows = conn.execute("""SELECT j.* FROM job_run j JOIN (SELECT job, MAX(run_id) m FROM job_run GROUP BY job) l
                           ON l.m = j.run_id ORDER BY j.job""").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["details"] = json.loads(d["details"]) if d["details"] else None
        except ValueError:
            pass
        last_ok = conn.execute("SELECT MAX(finished_at) FROM job_run WHERE job = ? AND ok = 1", (r["job"],)).fetchone()[0]
        d["last_success"] = last_ok
        every = EXPECTED_EVERY.get(r["job"])
        d["overdue"] = bool(every and (not last_ok or
                                       datetime.fromisoformat(last_ok.replace("Z", "+00:00")) < datetime.now(timezone.utc) - timedelta(seconds=every)))
        d["healthy"] = bool(d["ok"]) and not d["overdue"]
        out.append(d)
    return out


def check(conn, cfg) -> list[str]:
    """Problems for external monitoring (`manage.py jobs --check` exits non-zero when not empty)."""
    st = {j["job"]: j for j in status(conn)}
    wanted = ["qr_lifecycle", "webhooks", "backup", "verify_audit"] + (["audit_export"] if (cfg.audit_file or cfg.audit_syslog) else [])
    problems = []
    for job in wanted:
        j = st.get(job)
        if j is None:
            problems.append(f"{job}: never ran")
        elif not j["ok"] and j["finished_at"]:
            problems.append(f"{job}: last run failed")
        elif j["overdue"]:
            problems.append(f"{job}: no success for too long (last {j['last_success'] or 'never'})")
    if "qr_lifecycle" in st and st["qr_lifecycle"]["last_success"]:
        last = datetime.fromisoformat(st["qr_lifecycle"]["last_success"].replace("Z", "+00:00"))
        if last < datetime.now(timezone.utc) - timedelta(minutes=cfg.qr_maintain_minutes * 3):
            problems.append(f"qr_lifecycle: no success for {cfg.qr_maintain_minutes * 3} minutes")
    return problems


def qr_maintain(conn, cfg) -> dict:
    from . import qr_lifecycle
    from . import payment_requests

    def work():
        out = qr_lifecycle.reconcile(conn, cfg.timezone, source="scheduler")
        expired = payment_requests.expire_due(conn, cfg.timezone)
        return {**out, "payment_requests_expired": expired} if isinstance(out, dict) else {"qr": out, "payment_requests_expired": expired}
    return run(conn, "qr_lifecycle", work, cfg=cfg)


def compliance(conn, cfg) -> dict:
    """Expire verifications that are due, run AML monitoring, refresh customer risk."""
    from . import aml_monitor, customer_risk, kyc

    def work():
        from ..db import atomic
        with atomic(conn):
            expired = kyc.expire_due(conn)
            aml = aml_monitor.scan(conn)
            risk = customer_risk.assess_all(conn, cfg)
        return {"kyc": expired, "aml": aml, "risk": risk}
    return run(conn, "compliance", work, cfg=cfg)


def backup(conn, cfg) -> dict:
    from . import ops

    def go():
        path = ops.backup(conn, cfg)
        check = ops.restore_test(str(path))
        if not check["ok"]:
            raise RuntimeError(f"backup {path.name} failed its restore test: {check}")
        return {"file": path.name, "checksum": check["checksum"], "transactions": check["transactions"]}
    return run(conn, "backup", go, retries=2, cfg=cfg)


def audit_export(conn, cfg) -> dict:
    from . import audit_export as ae
    if not ae.sinks(cfg):
        return {"job": "audit_export", "ok": True, "skipped": "not configured"}
    return run(conn, "audit_export", lambda: ae.ship(conn, cfg), retries=2, cfg=cfg)


def verify_audit(conn, cfg=None) -> dict:
    from ..security import verify_audit_chain

    def go():
        r = verify_audit_chain(conn)
        if not r["ok"]:
            raise RuntimeError(f"audit chain broken: {r}")
        return r
    return run(conn, "verify_audit", go, retries=1, cfg=cfg)


def deliver_webhooks(conn, cfg=None) -> dict:
    from . import banks
    return run(conn, "webhooks", lambda: banks.deliver_pending(conn), retries=1, cfg=cfg)


def deliver_emails(conn, cfg) -> dict:
    """Customer e-mails (receipts, verification decisions). Does nothing without AMLG_SMTP_HOST."""
    from . import notify
    return run(conn, "emails", lambda: notify.deliver_pending(conn, cfg), retries=1, cfg=cfg)


def scheduler(conn, cfg, *, stop=lambda: False, clock=time.time, sleep=time.sleep) -> None:
    """Single long-running loop (systemd service). Every minute: webhooks. Every
    cfg.qr_maintain_minutes: QR lifecycle. Every hour: compliance (KYC expiry, AML monitoring,
    customer risk). Once a day at cfg.backup_hour: backup + audit check."""
    last_qr = 0.0
    last_compliance = 0.0
    last_backup_day = None
    while not stop():
        t = clock()
        deliver_webhooks(conn, cfg)
        if cfg.email_enabled:
            deliver_emails(conn, cfg)
        audit_export(conn, cfg)
        if t - last_qr >= cfg.qr_maintain_minutes * 60:
            qr_maintain(conn, cfg)
            last_qr = t
        if t - last_compliance >= 3600:
            compliance(conn, cfg)
            last_compliance = t
        local = datetime.now()
        if local.hour == cfg.backup_hour and last_backup_day != local.date():
            backup(conn, cfg)
            verify_audit(conn, cfg)
            last_backup_day = local.date()
        sleep(max(1.0, 60 - (clock() - t)))
