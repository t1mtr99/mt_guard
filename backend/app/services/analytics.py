"""Dashboard, analytics and device/IP intelligence. All values are computed from stored data."""
from __future__ import annotations

from datetime import date, timedelta

from .. import privacy
from ..errors import bad_request, not_found
from . import users as users_svc
from ..validation import Validator, cents_to_amount, page_params, sort_param

LEVELS = ("low", "medium", "high", "critical")
AMOUNT_BUCKETS = [  # DZD upper bounds (in centimes)
    ("< 1 000", 1_000_00), ("1 000 – 5 000", 5_000_00), ("5 000 – 20 000", 20_000_00),
    ("20 000 – 100 000", 100_000_00), ("100 000 – 500 000", 500_000_00), ("500 000 – 1 M", 1_000_000_00), ("≥ 1 M", None),
]


def _range(args) -> tuple[str | None, str | None]:
    v = Validator(dict(args)).date("date_from").date("date_to").check()
    if v.get("date_from") and v.get("date_to") and v["date_from"] > v["date_to"]:
        raise bad_request("date_from must be before date_to.", {"date_from": "After date_to."})
    return v.get("date_from"), v.get("date_to")


STATUSES = ("APPROVED", "REVIEW", "BLOCKED")


def _status(args) -> str | None:
    st = args.get("status") or None
    if st and st not in STATUSES:
        raise bad_request("Unknown transaction status.", {"status": "Must be APPROVED, REVIEW or BLOCKED."})
    return st


def _where(date_from, date_to, alias="t", status=None) -> tuple[str, list]:
    w, p = [], []
    if status:
        w.append(f"{alias}.transaction_status = ?")
        p.append(status)
    if date_from:
        w.append(f"{alias}.transaction_date >= ?")
        p.append(date_from)
    if date_to:
        w.append(f"{alias}.transaction_date <= ?")
        p.append(date_to)
    return (" AND ".join(w) or "1=1"), p


def data_bounds(conn) -> dict:
    r = conn.execute('SELECT MIN(transaction_date) lo, MAX(transaction_date) hi FROM "transaction"').fetchone()
    return {"first_date": r["lo"], "last_date": r["hi"]}


def daily_series(conn, date_from, date_to, granularity="day", status=None) -> list[dict]:
    w, p = _where(date_from, date_to, status=status)
    key = {"day": "t.transaction_date", "week": "strftime('%Y-W%W', t.transaction_date)",
           "month": "substr(t.transaction_date,1,7)"}[granularity]
    rows = conn.execute(
        f"""SELECT {key} k, COUNT(*) c, SUM(t.transaction_amount) v,
                   SUM(CASE WHEN ra.risk_level IN ('medium','high','critical') THEN 1 ELSE 0 END) s,
                   SUM(t.transaction_status = 'APPROVED') ap, SUM(t.transaction_status = 'REVIEW') rv, SUM(t.transaction_status = 'BLOCKED') bl
            FROM "transaction" t LEFT JOIN risk_assessment ra ON ra.transaction_id = t.transaction_id
            WHERE {w} GROUP BY k ORDER BY k""", p).fetchall()
    series = [{"period": r["k"], "count": r["c"], "volume": cents_to_amount(r["v"]), "suspicious": r["s"],
               "approved": r["ap"], "review": r["rv"], "blocked": r["bl"]} for r in rows]
    if granularity == "day" and series:
        # Fill missing days with zeros so the time axis is honest.
        start, end = date.fromisoformat(series[0]["period"]), date.fromisoformat(series[-1]["period"])
        have = {s["period"]: s for s in series}
        series, d = [], start
        while d <= end:
            k = d.isoformat()
            series.append(have.get(k, {"period": k, "count": 0, "volume": 0.0, "suspicious": 0,
                                       "approved": 0, "review": 0, "blocked": 0}))
            d += timedelta(days=1)
    return series


def status_breakdown(conn, w: str = "1=1", p: list | None = None) -> dict:
    """Counts, volume and share of each transaction status, from the database."""
    rows = {r["transaction_status"]: r for r in conn.execute(
        f'SELECT transaction_status, COUNT(*) c, COALESCE(SUM(transaction_amount),0) v FROM "transaction" t WHERE {w} GROUP BY transaction_status',
        p or [])}
    total = sum(r["c"] for r in rows.values())
    return {st: {"count": rows[st]["c"] if st in rows else 0,
                 "volume": cents_to_amount(rows[st]["v"]) if st in rows else 0.0,
                 "percent": round(100 * rows[st]["c"] / total, 2) if total and st in rows else 0.0} for st in STATUSES}


def dashboard(conn, days: int = 30) -> dict:
    users = conn.execute('SELECT (SELECT COUNT(*) FROM "user") n, (SELECT COUNT(*) FROM p_user) p, '
                         "(SELECT COUNT(*) FROM org_user) o").fetchone()
    tx = conn.execute('SELECT COUNT(*) n, COALESCE(SUM(transaction_amount),0) v, AVG(transaction_amount) a FROM "transaction"').fetchone()
    scored = conn.execute("SELECT COUNT(*) FROM risk_assessment").fetchone()[0]
    suspicious = conn.execute("SELECT COUNT(*) FROM risk_assessment WHERE risk_level IN ('medium','high','critical')").fetchone()[0]
    open_by_level = {r["risk_level"]: r["c"] for r in conn.execute(
        "SELECT risk_level, COUNT(*) c FROM alert WHERE status IN ('new','investigating','escalated') GROUP BY risk_level")}
    by_status = {r["status"]: r["c"] for r in conn.execute("SELECT status, COUNT(*) c FROM alert GROUP BY status")}
    bounds = data_bounds(conn)
    series = []
    if bounds["last_date"]:
        end = date.fromisoformat(bounds["last_date"])
        series = daily_series(conn, (end - timedelta(days=days - 1)).isoformat(), end.isoformat())
    types = [{"type": r["transaction_type"], "count": r["c"], "volume": cents_to_amount(r["v"])} for r in conn.execute(
        'SELECT transaction_type, COUNT(*) c, SUM(transaction_amount) v FROM "transaction" GROUP BY transaction_type ORDER BY c DESC')]
    recent = [dict(r) | {"transaction_amount": cents_to_amount(r["transaction_amount"])} for r in conn.execute(
        """SELECT a.alert_id, a.transaction_id, a.risk_level, a.risk_score, a.detection_reason, a.status, a.detected_at,
                  t.transaction_amount, t.transaction_type, t.sender_id, t.receiver_id
           FROM alert a JOIN "transaction" t ON t.transaction_id = a.transaction_id
           ORDER BY a.detected_at DESC, a.alert_id DESC LIMIT 8""")]
    if privacy.on():
        recent = [privacy.redact_alert(conn, d) for d in recent]
    activity = [dict(r) for r in conn.execute(
        "SELECT audit_id, username, action, entity, entity_id, created_at FROM audit_log "
        + ("WHERE actor_type <> 'customer' " if privacy.on() else "") + "ORDER BY audit_id DESC LIMIT 8")]
    if privacy.on():
        activity = [privacy.redact_audit(conn, d) for d in activity]
    return {
        "users": {"total": users["n"], "persons": users["p"] or 0, "organizations": users["o"] or 0},
        "transactions": {"total": tx["n"], "volume": cents_to_amount(tx["v"]),
                         "average": cents_to_amount(round(tx["a"])) if tx["a"] is not None else None,
                         "scored": scored, "unscored": tx["n"] - scored},
        "suspicious": suspicious,
        "statuses": status_breakdown(conn),
        "open_alerts_by_level": {lvl: open_by_level.get(lvl, 0) for lvl in ("medium", "high", "critical")},
        "alerts_by_status": by_status,
        "bounds": bounds, "series": series, "series_days": days,
        "by_type": types, "recent_alerts": recent, "recent_activity": activity,
    }


def analytics(conn, args) -> dict:
    date_from, date_to = _range(args)
    status = _status(args)
    gran = args.get("granularity", "day")
    if gran not in ("day", "week", "month"):
        gran = "day"
    w, p = _where(date_from, date_to, status=status)
    summary = conn.execute(
        f"""SELECT COUNT(*) n, COALESCE(SUM(transaction_amount),0) v, AVG(transaction_amount) a, MIN(transaction_amount) mn,
                   MAX(transaction_amount) mx, COUNT(DISTINCT sender_id) senders, COUNT(DISTINCT receiver_id) receivers,
                   COUNT(DISTINCT COALESCE('d' || t.device_id, 'r' || t.device_ref)) devices, COUNT(DISTINCT ip) ips, COUNT(DISTINCT transaction_date) days
            FROM "transaction" t WHERE {w}""", p).fetchone()
    n = summary["n"]

    def pct(q):
        if not n:
            return None
        off = min(n - 1, int(q * (n - 1)))
        return cents_to_amount(conn.execute(
            f'SELECT transaction_amount FROM "transaction" t WHERE {w} ORDER BY transaction_amount LIMIT 1 OFFSET ?', p + [off]).fetchone()[0])

    buckets, lo = [], 0
    for label, hi in AMOUNT_BUCKETS:
        cond = "t.transaction_amount >= ?" + (" AND t.transaction_amount < ?" if hi else "")
        bp = [lo] + ([hi] if hi else [])
        c = conn.execute(f'SELECT COUNT(*) FROM "transaction" t WHERE {w} AND {cond}', p + bp).fetchone()[0]
        buckets.append({"bucket": label, "count": c})
        lo = hi or lo

    risk = {r["lvl"]: r["c"] for r in conn.execute(
        f"""SELECT COALESCE(ra.risk_level, 'unscored') lvl, COUNT(*) c FROM "transaction" t
            LEFT JOIN risk_assessment ra ON ra.transaction_id = t.transaction_id WHERE {w} GROUP BY lvl""", p)}
    rules = [{"rule": r["rule"], "title": r["title"], "count": r["c"]} for r in conn.execute(
        f"""SELECT json_extract(j.value, '$.rule') rule, json_extract(j.value, '$.title') title, COUNT(*) c
            FROM "transaction" t JOIN risk_assessment ra ON ra.transaction_id = t.transaction_id, json_each(ra.triggered_rules) j
            WHERE {w} GROUP BY rule ORDER BY c DESC""", p)]
    alert_trend = [dict(r) for r in conn.execute(
        f"""SELECT t.transaction_date period, SUM(a.risk_level='medium') medium, SUM(a.risk_level='high') high,
                   SUM(a.risk_level='critical') critical
            FROM alert a JOIN "transaction" t ON t.transaction_id = a.transaction_id WHERE {w}
            GROUP BY period ORDER BY period""", p)]
    types = [{"type": r["transaction_type"], "count": r["c"], "volume": cents_to_amount(r["v"]),
              "average": cents_to_amount(round(r["a"]))} for r in conn.execute(
        f'SELECT transaction_type, COUNT(*) c, SUM(transaction_amount) v, AVG(transaction_amount) a FROM "transaction" t WHERE {w} GROUP BY transaction_type ORDER BY transaction_type', p)]
    hours = {r["h"]: r["c"] for r in conn.execute(
        f'SELECT CAST(substr(transaction_time,1,2) AS INTEGER) h, COUNT(*) c FROM "transaction" t WHERE {w} GROUP BY h', p)}
    weekdays = {r["d"]: r["c"] for r in conn.execute(
        f"SELECT CAST(strftime('%w', transaction_date) AS INTEGER) d, COUNT(*) c FROM \"transaction\" t WHERE {w} GROUP BY d", p)}
    top_senders = [dict(r) | {"volume": cents_to_amount(r["volume"]), "average": cents_to_amount(round(r["average"]))} for r in conn.execute(
        f"""SELECT t.sender_id user_id, {users_svc.type_sql("t.sender_id")} AS user_type, COUNT(*) count, SUM(t.transaction_amount) volume, AVG(t.transaction_amount) average,
                   COUNT(DISTINCT t.receiver_id) recipients, COUNT(DISTINCT COALESCE('d' || t.device_id, 'r' || t.device_ref)) devices
            FROM "transaction" t JOIN "user" u ON u.user_id = t.sender_id WHERE {w}
            {"AND NOT " + privacy.IS_PERSON.format(col="t.sender_id") if privacy.on() else ""}
            GROUP BY t.sender_id ORDER BY volume DESC LIMIT 10""", p)]
    shared_dev = conn.execute(
        f"""SELECT COUNT(*) FROM (SELECT COALESCE('d' || t.device_id, 'r' || t.device_ref) k FROM "transaction" t WHERE {w}
            AND COALESCE('d' || t.device_id, 'r' || t.device_ref) IS NOT NULL GROUP BY k HAVING COUNT(DISTINCT sender_id) > 1)""", p).fetchone()[0]
    shared_ip = conn.execute(
        f'SELECT COUNT(*) FROM (SELECT ip FROM "transaction" t WHERE {w} AND ip IS NOT NULL GROUP BY ip HAVING COUNT(DISTINCT sender_id) > 1)', p).fetchone()[0]
    qr = conn.execute(
        f"""SELECT COUNT(*) used_tx, COUNT(DISTINCT qr_code_id) codes_used FROM "transaction" t WHERE {w} AND qr_code_id IS NOT NULL""", p).fetchone()
    qr_reused = conn.execute(
        f'SELECT COUNT(*) FROM (SELECT qr_code_id FROM "transaction" t WHERE {w} AND qr_code_id IS NOT NULL GROUP BY qr_code_id HAVING COUNT(*) > 1)', p).fetchone()[0]
    return {
        "range": {"date_from": date_from, "date_to": date_to, "granularity": gran, "status": status, "bounds": data_bounds(conn)},
        "statuses": status_breakdown(conn, *_where(date_from, date_to)),
        "summary": {"count": n, "volume": cents_to_amount(summary["v"]),
                    "average": cents_to_amount(round(summary["a"])) if summary["a"] is not None else None,
                    "min": cents_to_amount(summary["mn"]), "max": cents_to_amount(summary["mx"]),
                    "median": pct(0.5), "p90": pct(0.9), "p99": pct(0.99),
                    "senders": summary["senders"], "receivers": summary["receivers"], "active_days": summary["days"],
                    "per_day": round(n / summary["days"], 2) if summary["days"] else None},
        "volume_trend": daily_series(conn, date_from, date_to, gran, status),
        "alert_trend": alert_trend,
        "risk_distribution": {k: risk.get(k, 0) for k in (*LEVELS, "unscored")},
        "rule_frequency": rules,
        "by_type": types,
        "amount_buckets": buckets,
        "by_hour": [{"hour": h, "count": hours.get(h, 0)} for h in range(24)],
        "by_weekday": [{"weekday": d, "count": weekdays.get(d, 0)} for d in range(7)],
        "top_senders": top_senders,
        "devices": {"distinct_devices": summary["devices"], "distinct_ips": summary["ips"],
                    "shared_devices": shared_dev, "shared_ips": shared_ip},
        "qr": {"transactions_with_qr": qr["used_tx"], "codes_used": qr["codes_used"], "codes_reused": qr_reused},
    }


# ------------------------------------------------------------ devices & IPs

DEV_SORTS = {"senders": "distinct_senders", "tx": "tx_count", "last_seen": "last_seen", "flagged": "flagged"}


def _infra_list(conn, column: str, args) -> dict:
    page, size = page_params(args)
    where, params, having = [f"t.{column} IS NOT NULL"], [], []
    if args.get("q"):
        where.append(f"t.{column} LIKE ?")
        params.append(f"%{args['q'].strip()}%")
    if args.get("shared") == "true":
        having.append("COUNT(DISTINCT t.sender_id) > 1")
    base = f"""SELECT t.{column} AS key, COUNT(*) tx_count, COUNT(DISTINCT t.sender_id) distinct_senders,
                      COUNT(DISTINCT t.receiver_id) distinct_receivers,
                      MIN(t.transaction_date || ' ' || t.transaction_time) first_seen, MAX(t.transaction_date || ' ' || t.transaction_time) last_seen,
                      SUM(CASE WHEN ra.risk_level IN ('medium','high','critical') THEN 1 ELSE 0 END) flagged
               FROM "transaction" t LEFT JOIN risk_assessment ra ON ra.transaction_id = t.transaction_id
               WHERE {' AND '.join(where)} GROUP BY t.{column} {('HAVING ' + ' AND '.join(having)) if having else ''}"""
    total = conn.execute(f"SELECT COUNT(*) FROM ({base})", params).fetchone()[0]
    rows = conn.execute(f"{base} ORDER BY {sort_param(args, DEV_SORTS, '-senders')}, key LIMIT ? OFFSET ?",
                        params + [size, (page - 1) * size]).fetchall()
    return {"items": [dict(r) for r in rows], "total": total, "page": page, "page_size": size}


def devices(conn, args):
    return _infra_list(conn, "device_id", args)


def ips(conn, args):
    return _infra_list(conn, "ip", args)


def infra_detail(conn, column: str, key: str) -> dict:
    rows = conn.execute(
        f"""SELECT t.sender_id user_id, CASE WHEN p.user_id IS NOT NULL THEN 'P' WHEN o.user_id IS NOT NULL THEN 'ORG' END AS user_type,
                   COALESCE(CASE WHEN p.user_id IS NOT NULL THEN p.first_name || ' ' || p.last_name ELSE o.commercial_name END, u.user_id) name,
                   COUNT(*) tx_count, MIN(t.transaction_date || ' ' || t.transaction_time) first_seen,
                   MAX(t.transaction_date || ' ' || t.transaction_time) last_seen
            FROM "transaction" t JOIN "user" u ON u.user_id = t.sender_id
            LEFT JOIN p_user p ON p.user_id = u.user_id LEFT JOIN org_user o ON o.user_id = u.user_id
            WHERE t.{column} = ? GROUP BY t.sender_id ORDER BY last_seen DESC""", (key,)).fetchall()
    if not rows:
        raise not_found("Device" if column == "device_id" else "IP address")
    other_col = "ip" if column == "device_id" else "device_id"
    others = [dict(r) for r in conn.execute(
        f"""SELECT {other_col} AS key, COUNT(*) tx_count FROM "transaction" WHERE {column} = ? AND {other_col} IS NOT NULL
            GROUP BY {other_col} ORDER BY tx_count DESC LIMIT 50""", (key,))]
    return {"key": key, "kind": "device" if column == "device_id" else "ip", "users": [dict(r) for r in rows],
            "related": others}


def device_changes(conn, args, window_days: int) -> dict:
    """Senders ranked by distinct devices used within the window ending at their last transaction."""
    page, size = page_params(args, default_size=20)
    rows = conn.execute(
        """WITH last AS (SELECT sender_id, MAX(transaction_date) d FROM "transaction" GROUP BY sender_id)
           SELECT t.sender_id user_id, COUNT(DISTINCT COALESCE('d' || t.device_id, 'r' || t.device_ref)) devices, COUNT(*) tx_count, l.d last_date
           FROM "transaction" t JOIN last l ON l.sender_id = t.sender_id
           WHERE COALESCE('d' || t.device_id, 'r' || t.device_ref) IS NOT NULL AND t.transaction_date >= date(l.d, ?)
           GROUP BY t.sender_id HAVING devices > 1 ORDER BY devices DESC, tx_count DESC LIMIT ? OFFSET ?""",
        (f"-{int(window_days)} days", size, (page - 1) * size)).fetchall()
    return {"items": [dict(r) for r in rows], "window_days": window_days, "page": page, "page_size": size}
