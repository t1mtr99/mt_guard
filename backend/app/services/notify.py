"""Customer notifications: in-app notices and e-mail.

In-app notices are rows in `notification`, read by the customer from the portal (their own only).
E-mails go through `email_outbox`. Without an SMTP server (AMLG_SMTP_HOST / AMLG_SMTP_FROM) a
message is stored with status 'disabled' and is NEVER reported as sent. With a server, the
`deliver-emails` job sends pending messages over TLS (STARTTLS or implicit TLS; plain SMTP refused).

Notices never contain passwords, codes, account numbers, card data or authentication material.
"""
from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from ..security import iso, now_utc

MAX_ATTEMPTS = 5


def notify(conn, user_id: str, kind: str, title: str, body: str | None = None, *, ref_type: str | None = None,
           ref_id: str | None = None, email: bool = True, cfg=None) -> None:
    conn.execute("INSERT INTO notification(user_id, kind, title, body, ref_type, ref_id, created_at) VALUES (?,?,?,?,?,?,?)",
                 (user_id, kind[:40], title[:160], (body or "")[:1000] or None, ref_type, ref_id, iso(now_utc())))
    if email:
        queue_email(conn, user_id, kind, title, body or title, cfg=cfg)


def queue_email(conn, user_id: str, kind: str, subject: str, text: str, cfg=None) -> None:
    row = conn.execute("""SELECT COALESCE(c.login_email, u.email) AS addr FROM "user" u
                          LEFT JOIN customer_credential c ON c.user_id = u.user_id WHERE u.user_id = ?""", (user_id,)).fetchone()
    if not row or not row["addr"]:
        return
    if cfg is None:
        from flask import current_app
        cfg = current_app.config["AMLG"]
    status = "pending" if cfg.email_enabled else "disabled"
    conn.execute("""INSERT INTO email_outbox(user_id, to_address, kind, subject, body, status, created_at)
                    VALUES (?,?,?,?,?,?,?)""", (user_id, row["addr"], kind[:40], subject[:200], text[:20000], status, iso(now_utc())))


def list_for(conn, user_id: str, limit: int = 50) -> dict:
    rows = conn.execute("""SELECT notification_id, kind, title, body, ref_type, ref_id, created_at, read_at FROM notification
                           WHERE user_id = ? ORDER BY notification_id DESC LIMIT ?""", (user_id, max(1, min(limit, 200)))).fetchall()
    unread = conn.execute("SELECT COUNT(*) FROM notification WHERE user_id = ? AND read_at IS NULL", (user_id,)).fetchone()[0]
    return {"items": [dict(r) for r in rows], "unread": unread}


def mark_read(conn, user_id: str, notification_id: int | None = None) -> int:
    """Only the owner's notices: an id of somebody else's notice changes nothing."""
    if notification_id is None:
        return conn.execute("UPDATE notification SET read_at = ? WHERE user_id = ? AND read_at IS NULL",
                            (iso(now_utc()), user_id)).rowcount
    return conn.execute("UPDATE notification SET read_at = ? WHERE notification_id = ? AND user_id = ? AND read_at IS NULL",
                        (iso(now_utc()), notification_id, user_id)).rowcount


def _send(cfg, row) -> None:
    msg = EmailMessage()
    msg["From"] = formataddr((cfg.webauthn_rp_name, cfg.smtp_from))
    msg["To"] = row["to_address"]
    msg["Subject"] = row["subject"]
    msg["Message-ID"] = make_msgid()
    msg.set_content(row["body"])
    ctx = ssl.create_default_context()
    if cfg.smtp_tls == "ssl":
        server = smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, timeout=20, context=ctx)
    else:
        server = smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=20)
        server.starttls(context=ctx)  # raises when the server does not offer TLS: never sent in clear
    try:
        if cfg.smtp_username:
            server.login(cfg.smtp_username, cfg.smtp_password or "")
        server.send_message(msg)
    finally:
        try:
            server.quit()
        except Exception:  # noqa: BLE001
            pass


def send_now(conn, cfg, user_id: str, subject: str, text: str, sender=None) -> str | None:
    """One message sent at once and never stored (a one-time code must not stay in the outbox).
    Returns the masked address, or None when it could not be handed to the mail server."""
    row = conn.execute("SELECT login_email FROM customer_credential WHERE user_id = ?", (user_id,)).fetchone()
    if not row or not cfg.email_enabled:
        return None
    try:
        (sender or _send)(cfg, {"to_address": row["login_email"], "subject": subject, "body": text})
    except Exception as e:  # noqa: BLE001 - the caller falls back to another confirmation
        logging.getLogger("amlg").warning("Payment code e-mail failed: %s", type(e).__name__)
        return None
    name, _, domain = row["login_email"].partition("@")
    return f"{name[0]}•••@{domain}"


def deliver_pending(conn, cfg, limit: int = 50, sender=None) -> dict:
    if not cfg.email_enabled:
        return {"sent": 0, "failed": 0, "disabled": True}
    sender = sender or _send
    sent = failed = 0
    rows = conn.execute("SELECT * FROM email_outbox WHERE status = 'pending' ORDER BY email_id LIMIT ?", (limit,)).fetchall()
    for row in rows:
        try:
            sender(cfg, row)
        except Exception as e:  # noqa: BLE001 - recorded per message, retried later
            attempts = row["attempts"] + 1
            conn.execute("UPDATE email_outbox SET attempts = ?, status = ?, last_error = ? WHERE email_id = ?",
                         (attempts, "failed" if attempts >= MAX_ATTEMPTS else "pending", type(e).__name__ + ": " + str(e)[:400],
                          row["email_id"]))
            failed += 1
            continue
        conn.execute("UPDATE email_outbox SET status = 'sent', sent_at = ?, attempts = attempts + 1 WHERE email_id = ?",
                     (iso(now_utc()), row["email_id"]))
        sent += 1
    return {"sent": sent, "failed": failed, "disabled": False}
