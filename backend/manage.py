"""Command-line management.

  python manage.py init-db                         apply migrations (creates the key file in simulation mode)
  python manage.py create-admin USERNAME [--bank ID] create an administrator (password prompted)
  python manage.py create-bank ID "Name"           add a bank (tenant)
  python manage.py scan [--unscored]               run fraud detection on stored transactions
  python manage.py backup [--dir DIR]              consistent online backup + automatic restore test
  python manage.py qr-maintain                      QR lifecycle now (expire / exhaust / regenerate); for cron or timers
  python manage.py scheduler                        long-running job loop (QR lifecycle, webhooks, daily backup)
  python manage.py restore-test FILE               check a backup without touching the live database
  python manage.py restore FILE --yes              replace the database by a backup (stop the app first;
                                                   the current database is backed up before)
  python manage.py verify-audit                    verify the tamper-evident audit chain
  python manage.py deliver-webhooks                send queued signed webhooks to banks
  python manage.py deliver-emails                  send queued customer e-mails (needs AMLG_SMTP_HOST / AMLG_SMTP_FROM)
  python manage.py gen-key                         print a new random AMLG_SECRET_KEY (new installations only)
  python manage.py key-status                      where the key is, its permissions, and a full decrypt check
  python manage.py key-move --to PATH [--env-file F] copy the key outside the database folder and verify it
  python manage.py audit-ship                      send pending audit entries to AMLG_AUDIT_FILE / AMLG_AUDIT_SYSLOG
  python manage.py audit-export-verify FILE        decrypt an exported audit file and compare it with the database
  python manage.py https-check URL [--ca FILE]     certificate, http->https redirect and HSTS of a deployment
  python manage.py jobs [--check]                  last run of every job (--check: exit 1 if one failed / is overdue)
  python manage.py import ENTITY FILE [--commit]   load a CSV of the official schema (checks only without --commit)
  python manage.py seed-demo                       SIMULATION ONLY: fictional demo data
  python manage.py run [--port 8000]               development server (use a WSGI server in production)
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import secrets
import shutil
import sys

from app import create_app, db
from app.config import Config
from app.detection import engine
from app.security import hash_password, password_problems, write_audit, iso, now_utc


def _cli_audit(conn, action, entity=None, entity_id=None, details=None):
    write_audit(conn, {"account_id": None, "username": f"cli:{getpass.getuser()}", "action": action, "entity": entity,
                       "entity_id": entity_id, "details": json.dumps(details) if details else None, "ip": "local",
                       "created_at": iso(now_utc()), "actor_type": "staff", "bank_id": None})


def main(argv=None):
    p = argparse.ArgumentParser(prog="manage.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db")
    ca = sub.add_parser("create-admin")
    ca.add_argument("username")
    ca.add_argument("--full-name", default="Administrator")
    ca.add_argument("--bank", default=None)
    cb = sub.add_parser("create-bank")
    cb.add_argument("bank_id")
    cb.add_argument("name")
    sc = sub.add_parser("scan")
    sc.add_argument("--unscored", action="store_true")
    bk = sub.add_parser("backup")
    bk.add_argument("--dir", default=None)
    rt = sub.add_parser("restore-test")
    rt.add_argument("file")
    rs = sub.add_parser("restore")
    rs.add_argument("file")
    rs.add_argument("--yes", action="store_true")
    sub.add_parser("verify-audit")
    sub.add_parser("deliver-webhooks")
    sub.add_parser("deliver-emails")
    sub.add_parser("gen-key")
    sub.add_parser("seed-demo")
    im = sub.add_parser("import")
    im.add_argument("entity", choices=["users", "org_users", "p_users", "products", "qr_codes", "devices", "transactions"])
    im.add_argument("file")
    im.add_argument("--commit", action="store_true")
    sub.add_parser("qr-maintain")
    sub.add_parser("compliance")
    pk = sub.add_parser("purge-kyc-documents", help="delete identity documents past retention (dry run unless --confirm)")
    pk.add_argument("--confirm", action="store_true")
    sub.add_parser("scheduler")
    jb = sub.add_parser("jobs")
    jb.add_argument("--check", action="store_true")
    sub.add_parser("key-status")
    km = sub.add_parser("key-move")
    km.add_argument("--to", required=True)
    km.add_argument("--env-file", default=None)
    sub.add_parser("audit-ship")
    av = sub.add_parser("audit-export-verify")
    av.add_argument("file")
    hc = sub.add_parser("https-check")
    hc.add_argument("url")
    hc.add_argument("--ca", default=None)
    rn = sub.add_parser("run")
    rn.add_argument("--host", default="127.0.0.1")
    rn.add_argument("--port", type=int, default=8000)
    args = p.parse_args(argv)

    if args.cmd == "gen-key":
        print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="))
        return

    if args.cmd == "https-check":
        from app.services import https_check
        r = https_check.check(args.url, cafile=args.ca)
        print(json.dumps(r, indent=2))
        sys.exit(0 if r["ok"] else 1)

    cfg = Config.from_env()
    from app.services import ops

    if args.cmd == "restore-test":
        r = ops.restore_test(args.file)
        print(json.dumps(r, indent=2))
        sys.exit(0 if r["ok"] else 1)
    if args.cmd == "restore":
        check = ops.restore_test(args.file)
        if not check["ok"]:
            sys.exit("Backup failed its restore test; nothing was changed.")
        if not args.yes:
            sys.exit("Restoring replaces the live database. Stop the application, then re-run with --yes.")
        conn, _ = db.open_database(cfg)
        safety = ops.backup(conn, cfg)
        conn.close()
        for suffix in ("-wal", "-shm"):
            if os.path.exists(cfg.database_path + suffix):
                os.remove(cfg.database_path + suffix)
        shutil.copyfile(args.file, cfg.database_path)
        from app import fileperm
        fileperm.restrict_file(cfg.database_path)
        conn, applied = db.open_database(cfg)
        _cli_audit(conn, "system.restore", None, None, {"from": os.path.basename(args.file), "safety_backup": safety.name})
        print(f"Restored from {args.file}. Previous database saved as {safety}. Migrations applied: {applied or 'none'}")
        return

    conn, _ = db.open_database(cfg)

    if args.cmd == "init-db":
        print(f"Database ready: {cfg.database_path} (mode: {cfg.mode})")
    elif args.cmd == "create-admin":
        pw = getpass.getpass("Password: ")
        if pw != getpass.getpass("Repeat: "):
            sys.exit("Passwords do not match.")
        probs = password_problems(pw, args.username)
        if probs:
            sys.exit("Password needs: " + ", ".join(probs))
        conn.execute("INSERT INTO staff_account(username, full_name, role, password_hash, bank_id) VALUES (?,?,?,?,?)",
                     (args.username, args.full_name, "admin", hash_password(pw), args.bank))
        _cli_audit(conn, "staff.create", "staff_account", args.username, {"role": "admin", "bank_id": args.bank})
        print(f"Administrator '{args.username}' created. Two-factor setup is required at first sign-in.")
    elif args.cmd == "create-bank":
        from app.services import banks
        banks.create_bank(conn, {"bank_id": args.bank_id, "name": args.name})
        _cli_audit(conn, "bank.create", "bank", args.bank_id)
        print(f"Bank {args.bank_id} created.")
    elif args.cmd == "scan":
        print(engine.scan_all(conn, only_unscored=args.unscored))
    elif args.cmd == "backup":
        from app.services import jobs
        if args.dir:
            path = ops.backup(conn, cfg, args.dir)
            check = ops.restore_test(str(path))
            ok = check["ok"]
            print(json.dumps({"backup": str(path), "restore_test": check}, indent=2))
        else:
            r = jobs.backup(conn, cfg)
            ok = r["ok"]
            print(json.dumps(r, indent=2))
        _cli_audit(conn, "system.backup", None, None, {"ok": ok})
        if not ok:
            sys.exit("Backup FAILED (see the log and Settings -> System).")
        print("Reminder: the secret key (AMLG_SECRET_KEY / AMLG_SECRET_KEY_FILE) is NOT in the backup. Store it separately.")
    elif args.cmd == "verify-audit":
        from app.services import jobs
        r = jobs.verify_audit(conn, cfg)  # recorded in job_run, alerts on failure
        print(json.dumps(r, indent=2, default=str))
        sys.exit(0 if r["ok"] else 2)
    elif args.cmd == "deliver-webhooks":
        from app.services import jobs
        r = jobs.deliver_webhooks(conn, cfg)
        print(json.dumps(r, indent=2, default=str))
        sys.exit(0 if r["ok"] else 1)
    elif args.cmd == "deliver-emails":
        from app.services import jobs
        r = jobs.deliver_emails(conn, cfg)
        print(json.dumps(r, indent=2, default=str))
        sys.exit(0 if r["ok"] else 1)
    elif args.cmd == "key-status":
        from app.services import keys
        r = {"key": keys.status(cfg), "check": keys.verify_all(conn)}
        print(json.dumps(r, indent=2))
        sys.exit(0 if r["check"]["ok"] else 2)
    elif args.cmd == "key-move":
        from app.services import keys
        r = keys.move(conn, cfg, args.to, args.env_file)
        print(json.dumps(r, indent=2))
        _cli_audit(conn, "system.key_copied", None, None, {"to": r["new_location"], "ok": r["ok"], "fingerprint": r["verification"]["fingerprint"]})
        if not r["ok"]:
            sys.exit("The copy could NOT be verified. Keep using the current key; nothing was removed.")
        print("Verified. Next: set AMLG_SECRET_KEY_FILE=" + r["new_location"] + (" (or use the environment file)" if args.env_file else "")
              + ", restart, run `manage.py key-status`, and only then delete the old key file.")
    elif args.cmd == "audit-ship":
        from app.services import jobs
        r = jobs.audit_export(conn, cfg)
        print(json.dumps(r, indent=2, default=str))
        sys.exit(0 if r["ok"] else 1)
    elif args.cmd == "audit-export-verify":
        from app.services import audit_export
        r = audit_export.verify_file(conn, args.file)
        print(json.dumps(r, indent=2))
        sys.exit(0 if r["ok"] else 2)
    elif args.cmd == "compliance":
        from app.services import jobs
        r = jobs.compliance(conn, cfg)
        print(json.dumps(r, indent=2, default=str))
        sys.exit(0 if r["ok"] else 1)
    elif args.cmd == "purge-kyc-documents":
        from app.services import kyc
        rows = kyc.purge_candidates(conn)
        for d in rows:
            print(f"{d['document_id']}\tcase {d['case_id']}\t{d['doc_type']}\tretention until {d['retention_until']}")
        if not args.confirm:
            print(f"{len(rows)} document(s) past retention. Dry run: nothing deleted (add --confirm).")
            return
        with db.atomic(conn):
            n = kyc.purge(conn, cfg, rows)
            _cli_audit(conn, "kyc.documents_purged", None, None, {"documents": n})
        print(f"{n} document(s) purged (file deleted, metadata and hash kept).")
        return
    elif args.cmd == "qr-maintain":
        from app.services import jobs
        r = jobs.qr_maintain(conn, cfg)
        print(json.dumps(r, indent=2))
        sys.exit(0 if r["ok"] else 1)
    elif args.cmd == "jobs":
        from app.services import jobs
        if args.check:
            problems = jobs.check(conn, cfg)
            print("\n".join(problems) if problems else "All scheduled jobs are healthy.")
            sys.exit(1 if problems else 0)
        print(json.dumps(jobs.status(conn), indent=2))
    elif args.cmd == "scheduler":
        from app.services import jobs
        print(f"Scheduler running: webhooks every minute, QR lifecycle every {cfg.qr_maintain_minutes} min, "
              f"backup + audit check daily at {cfg.backup_hour:02d}:00. Ctrl+C to stop.")
        try:
            jobs.scheduler(conn, cfg)
        except KeyboardInterrupt:
            pass
    elif args.cmd == "import":
        from app.errors import ApiError
        from app.services import importer
        with open(args.file, "rb") as fh:
            raw = fh.read()
        try:
            r = importer.run(conn, args.entity, raw, dry_run=not args.commit, filename=os.path.basename(args.file))
        except ApiError as e:
            sys.exit(f"{e.message} {json.dumps(e.fields, ensure_ascii=False) if e.fields else ''}".strip())
        _cli_audit(conn, "data.import" if r["committed"] else "data.import_checked", args.entity, None,
                   {"rows": r["rows_valid"], "rejected": len(r["errors"])})
        print(json.dumps({k: r[k] for k in ("rows_total", "rows_valid", "committed", "errors")}, indent=2, ensure_ascii=False))
        sys.exit(1 if r["errors"] else 0)
    elif args.cmd == "seed-demo":
        if cfg.real_mode:
            sys.exit("seed-demo is refused in real banking mode.")
        from app.services import demo
        print(json.dumps(demo.seed(conn), indent=2))
    elif args.cmd == "run":
        print("Development server only. In production use: waitress-serve --listen=127.0.0.1:8000 wsgi:app")
        create_app(cfg).run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
