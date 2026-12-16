"""External copies of the audit log (append-only destinations outside the database).

Destinations (either or both):
  * file    AMLG_AUDIT_FILE      - opened in append mode only, owner-only permissions. Put it on a
                                   different disk / mount; on Linux make it append-only (chattr +a).
  * syslog  AMLG_AUDIT_SYSLOG    - host:port of a syslog server over TLS (RFC 5425, certificate and
                                   host name verified; AMLG_AUDIT_SYSLOG_CA for a private CA).
Each exported line carries only non-personal fields in clear (id, time, action, chain hashes); the
full entry (user, IP, details) is AES-256-GCM encrypted. The chain hashes let anyone check that no
entry is missing or reordered; `manage.py audit-export-verify FILE` decrypts and compares every line
with the database chain. Delivery is done by the scheduler (every minute) from the database, so an
unreachable server only delays the copy: the position of each destination is kept and retried.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
from datetime import datetime, timezone

from .. import crypto, fileperm
from ..security import iso, now_utc

BATCH = 2000


def sinks(cfg) -> list[str]:
    return [s for s, on in (("file", cfg.audit_file), ("syslog", cfg.audit_syslog)) if on]


def _line(r) -> str:
    entry = {k: r[k] for k in ("audit_id", "account_id", "username", "action", "entity", "entity_id", "details", "ip",
                               "created_at", "actor_type", "bank_id", "prev_hash", "entry_hash")}
    return json.dumps({"v": 1, "audit_id": r["audit_id"], "created_at": r["created_at"], "action": r["action"],
                       "prev_hash": r["prev_hash"], "entry_hash": r["entry_hash"],
                       "enc": crypto.encrypt(json.dumps(entry, ensure_ascii=False), "audit-export", str(r["audit_id"]))},
                      ensure_ascii=False)


def decode_line(text: str) -> dict:
    o = json.loads(text)
    entry = json.loads(crypto.decrypt(o["enc"], "audit-export", str(o["audit_id"])))
    if entry["audit_id"] != o["audit_id"] or entry["entry_hash"] != o["entry_hash"]:
        raise ValueError("clear and encrypted parts disagree")
    return entry


def _send_file(cfg, lines: list[str]) -> None:
    path = cfg.audit_file
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, ("\n".join(lines) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    fileperm.restrict_file(path)


def _send_syslog(cfg, lines: list[str]) -> None:
    host, _, port = cfg.audit_syslog.rpartition(":")
    ctx = ssl.create_default_context(cafile=cfg.audit_syslog_ca) if cfg.audit_syslog_ca else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    hostname = socket.gethostname()[:255] or "-"
    with socket.create_connection((host.strip("[]"), int(port)), timeout=10) as raw, \
            ctx.wrap_socket(raw, server_hostname=host.strip("[]")) as tls:
        for ln in lines:
            ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            msg = f"<110>1 {ts} {hostname} amlg - audit - {ln}".encode("utf-8")  # facility 13 (log audit), info
            tls.sendall(str(len(msg)).encode() + b" " + msg)                    # RFC 5425 octet counting


SENDERS = {"file": _send_file, "syslog": _send_syslog}


def ship(conn, cfg) -> dict:
    """Send every audit entry not yet delivered to each destination. Raises if one failed."""
    out, failed = {}, []
    for sink in sinks(cfg):
        conn.execute("INSERT OR IGNORE INTO audit_export_state(sink) VALUES (?)", (sink,))
        last = conn.execute("SELECT last_audit_id FROM audit_export_state WHERE sink = ?", (sink,)).fetchone()[0]
        sent = 0
        try:
            while True:
                rows = conn.execute("SELECT * FROM audit_log WHERE audit_id > ? AND entry_hash IS NOT NULL ORDER BY audit_id LIMIT ?",
                                    (last, BATCH)).fetchall()
                if not rows:
                    break
                SENDERS[sink](cfg, [_line(r) for r in rows])
                last = rows[-1]["audit_id"]
                sent += len(rows)
                conn.execute("UPDATE audit_export_state SET last_audit_id = ?, last_success_at = ?, last_error = NULL WHERE sink = ?",
                             (last, iso(now_utc()), sink))
            if not sent:
                conn.execute("UPDATE audit_export_state SET last_success_at = ?, last_error = NULL WHERE sink = ?", (iso(now_utc()), sink))
            out[sink] = {"sent": sent, "position": last}
        except Exception as e:  # noqa: BLE001 - recorded, retried at the next run
            err = f"{type(e).__name__}: {e}"[:500]
            conn.execute("UPDATE audit_export_state SET last_error = ?, last_error_at = ? WHERE sink = ?", (err, iso(now_utc()), sink))
            out[sink] = {"sent": sent, "position": last, "error": err}
            failed.append(sink)
    if failed:
        raise RuntimeError(f"audit export failed for {', '.join(failed)}: {out}")
    return out


def status(conn, cfg) -> dict:
    newest = conn.execute("SELECT COALESCE(MAX(audit_id), 0) FROM audit_log WHERE entry_hash IS NOT NULL").fetchone()[0]
    states = {r["sink"]: dict(r) for r in conn.execute("SELECT * FROM audit_export_state")}
    out = {}
    for sink in sinks(cfg):
        st = states.get(sink, {"last_audit_id": 0, "last_success_at": None, "last_error": None, "last_error_at": None})
        backlog = conn.execute("SELECT COUNT(*) FROM audit_log WHERE audit_id > ? AND entry_hash IS NOT NULL",
                               (st["last_audit_id"],)).fetchone()[0]
        out[sink] = {**st, "pending_entries": backlog, "newest_audit_id": newest,
                     "target": cfg.audit_file if sink == "file" else cfg.audit_syslog}
    return {"configured": bool(out), "sinks": out}


def verify_file(conn, path: str) -> dict:
    """Decrypt every line of an exported file and compare it with the database chain."""
    from ..security import _audit_payload
    seen, problems, prev_id = 0, [], None
    with open(path, encoding="utf-8") as fh:
        for n, text in enumerate(fh, 1):
            if not text.strip():
                continue
            try:
                e = decode_line(text)
            except Exception as ex:  # noqa: BLE001
                problems.append(f"line {n}: cannot be read ({type(ex).__name__})")
                continue
            if prev_id is not None and e["audit_id"] <= prev_id:
                problems.append(f"line {n}: entry {e['audit_id']} out of order")
            prev_id = e["audit_id"]
            if crypto.mac("audit-chain", e["prev_hash"] + "|" + _audit_payload(e)) != e["entry_hash"]:
                problems.append(f"line {n}: entry {e['audit_id']} does not match its chain hash")
            db = conn.execute("SELECT entry_hash FROM audit_log WHERE audit_id = ?", (e["audit_id"],)).fetchone()
            if db is None or db[0] != e["entry_hash"]:
                problems.append(f"line {n}: entry {e['audit_id']} differs from the database")
            seen += 1
    return {"lines": seen, "problems": problems, "ok": not problems}
