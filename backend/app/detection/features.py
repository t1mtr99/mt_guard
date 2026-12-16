"""Feature extraction: the calculated behavioural indicators of the MCD.

All features are point-in-time: they use only transactions that happened before the
transaction being assessed (ordered by date, time, then id), so re-scoring history
gives the same result a live system would have produced.
"""
from __future__ import annotations

import math
from datetime import datetime, timedelta

# "Before T" predicate on alias t, with params (ts, ts, rowid). Ties within the same second are
# ordered by insertion (rowid), not by the identifier, which may be random.
_BEFORE = "((t.transaction_date || ' ' || t.transaction_time) < ? OR ((t.transaction_date || ' ' || t.transaction_time) = ? AND t.rowid < ?))"

DKEY = "COALESCE('d' || t.device_id, 'r' || t.device_ref)"  # registered device, else channel identifier

FEATURE_NAMES = [
    "amount", "sender_tx_count", "sender_avg_amount", "sender_std_amount", "sender_max_amount",
    "sender_min_amount", "amount_deviation", "amount_zscore", "amount_ratio", "sender_active_days",
    "sender_rate_per_day", "same_day_count", "same_day_total", "tx_last_5min", "tx_last_10min",
    "tx_last_hour", "hour", "hour_share", "receiver_seen_before", "distinct_recipients",
    "device_seen_before", "distinct_devices_window", "device_distinct_senders", "ip_distinct_senders",
    "qr_prior_uses", "qr_expired", "location_is_usual", "location_seen_before", "same_day_near_threshold",
]


def extract(conn, tx: dict, cfg: dict) -> dict:
    """Compute indicators for one transaction row (dict with MCD column names)."""
    tid = tx["transaction_id"]
    date_s, time_s = tx["transaction_date"], tx["transaction_time"]
    ts = f"{date_s} {time_s}"
    sender = tx["sender_id"]
    amount = tx["transaction_amount"]
    rid = conn.execute('SELECT rowid FROM "transaction" WHERE transaction_id = ?', (tid,)).fetchone()
    p_before = (ts, ts, rid[0] if rid else 2**62)

    f: dict = {"amount": amount}

    # Sender history aggregates (amount statistics, activity rate).
    row = conn.execute(
        f"""SELECT COUNT(*) n, AVG(t.transaction_amount) avg_a, AVG(t.transaction_amount * 1.0 * t.transaction_amount) avg_sq,
                   MAX(t.transaction_amount) max_a, MIN(t.transaction_amount) min_a,
                   COUNT(DISTINCT t.transaction_date) days, COUNT(DISTINCT t.receiver_id) recips
            FROM "transaction" t WHERE t.sender_id = ? AND {_BEFORE}""",
        (sender, *p_before),
    ).fetchone()
    n = row["n"]
    f["sender_tx_count"] = n
    f["sender_avg_amount"] = row["avg_a"]
    std = None
    if n >= 2 and row["avg_a"] is not None:
        var = max(0.0, row["avg_sq"] - row["avg_a"] ** 2) * n / (n - 1)
        std = math.sqrt(var)
    f["sender_std_amount"] = std
    f["sender_max_amount"] = row["max_a"]
    f["sender_min_amount"] = row["min_a"]
    f["sender_active_days"] = row["days"]
    f["distinct_recipients"] = row["recips"]
    f["sender_rate_per_day"] = (n / row["days"]) if row["days"] else None
    if row["avg_a"]:
        f["amount_deviation"] = amount - row["avg_a"]
        f["amount_ratio"] = amount / row["avg_a"]
        f["amount_zscore"] = (amount - row["avg_a"]) / std if std and std > 0 else None
    else:
        f["amount_deviation"] = f["amount_ratio"] = f["amount_zscore"] = None

    # Same-day activity (current transaction included).
    row = conn.execute(
        f"""SELECT COUNT(*) c, COALESCE(SUM(t.transaction_amount), 0) s FROM "transaction" t
            WHERE t.sender_id = ? AND t.transaction_date = ? AND {_BEFORE}""",
        (sender, date_s, *p_before),
    ).fetchone()
    f["same_day_count"] = row["c"] + 1
    f["same_day_total"] = row["s"] + amount

    # Structuring: same-day payments each just under the large-amount threshold.
    limit = cfg["large_amount_dzd"] * 100
    low = int(limit * cfg["structuring_band"])
    near = conn.execute(
        f"""SELECT COUNT(*) FROM "transaction" t WHERE t.sender_id = ? AND t.transaction_date = ?
            AND t.transaction_amount >= ? AND t.transaction_amount < ? AND {_BEFORE}""",
        (sender, date_s, low, limit, *p_before)).fetchone()[0]
    f["same_day_near_threshold"] = near + (1 if low <= amount < limit else 0)

    # Short-interval activity (current transaction included).
    t0 = datetime.fromisoformat(f"{date_s}T{time_s}")
    for label, minutes in (("tx_last_5min", 5), ("tx_last_10min", 10), ("tx_last_hour", 60)):
        lo = (t0 - timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")
        c = conn.execute(
            f"""SELECT COUNT(*) FROM "transaction" t WHERE t.sender_id = ?
                AND (t.transaction_date || ' ' || t.transaction_time) >= ? AND {_BEFORE}""",
            (sender, lo, *p_before),
        ).fetchone()[0]
        f[label] = c + 1

    # Usual hours of the sender.
    hour = int(time_s[:2])
    f["hour"] = hour
    if n:
        same_hour = conn.execute(
            f"""SELECT COUNT(*) FROM "transaction" t WHERE t.sender_id = ?
                AND substr(t.transaction_time, 1, 2) = ? AND {_BEFORE}""",
            (sender, time_s[:2], *p_before),
        ).fetchone()[0]
        f["hour_share"] = same_hour / n
    else:
        f["hour_share"] = None

    # Recipient novelty.
    f["receiver_seen_before"] = bool(conn.execute(
        f"""SELECT 1 FROM "transaction" t WHERE t.sender_id = ? AND t.receiver_id = ? AND {_BEFORE} LIMIT 1""",
        (sender, tx["receiver_id"], *p_before),
    ).fetchone())

    # Devices. The key is the registered DEVICE (device_id); a channel identifier that is not
    # registered yet (device_ref) still counts as a device, so no signal is lost.
    device = f"d{tx['device_id']}" if tx.get("device_id") else (f"r{tx['device_ref']}" if tx.get("device_ref") else None)
    if device:
        f["device_seen_before"] = bool(conn.execute(
            f"""SELECT 1 FROM "transaction" t WHERE t.sender_id = ? AND {DKEY} = ? AND {_BEFORE} LIMIT 1""",
            (sender, device, *p_before),
        ).fetchone())
        f["device_distinct_senders"] = conn.execute(
            f"""SELECT COUNT(DISTINCT sid) FROM (
                    SELECT t.sender_id sid FROM "transaction" t WHERE {DKEY} = ? AND {_BEFORE}
                    UNION SELECT ?)""",
            (device, *p_before, sender),
        ).fetchone()[0]
    else:
        f["device_seen_before"] = None
        f["device_distinct_senders"] = None
    window_lo = (t0 - timedelta(days=cfg["device_change_window_days"])).strftime("%Y-%m-%d %H:%M:%S")
    f["distinct_devices_window"] = conn.execute(
        f"""SELECT COUNT(DISTINCT d) FROM (
                SELECT {DKEY} d FROM "transaction" t WHERE t.sender_id = ? AND {DKEY} IS NOT NULL
                AND (t.transaction_date || ' ' || t.transaction_time) >= ? AND {_BEFORE}
                UNION SELECT ? WHERE ? IS NOT NULL)""",
        (sender, window_lo, *p_before, device, device),
    ).fetchone()[0]

    # IP addresses.
    ip = tx.get("ip")
    if ip:
        f["ip_distinct_senders"] = conn.execute(
            f"""SELECT COUNT(DISTINCT sid) FROM (
                    SELECT t.sender_id sid FROM "transaction" t WHERE t.ip = ? AND {_BEFORE}
                    UNION SELECT ?)""",
            (ip, *p_before, sender),
        ).fetchone()[0]
    else:
        f["ip_distinct_senders"] = None

    # QR code reuse and expiry.
    qr = tx.get("qr_code_id")
    if qr:
        f["qr_prior_uses"] = conn.execute(
            f"""SELECT COUNT(*) FROM "transaction" t WHERE t.qr_code_id = ? AND {_BEFORE}""",
            (qr, *p_before),
        ).fetchone()[0]
        qrow = conn.execute("SELECT qr_expiration FROM qr_code WHERE qr_code_id = ?", (qr,)).fetchone()
        exp = qrow["qr_expiration"] if qrow else None
        f["qr_expired"] = bool(exp) and datetime.fromisoformat(exp) < t0
    else:
        f["qr_prior_uses"] = None
        f["qr_expired"] = None

    # Location: compared with the sender's declared usual_locations (List<String>) and
    # with the places the sender already paid from.
    loc = (tx.get("transaction_location") or "").strip()
    usual = [r[0] for r in conn.execute(
        "SELECT location FROM user_usual_location WHERE user_id = ? ORDER BY position", (sender,))]
    f["location"] = loc or None
    f["usual_locations"] = usual
    if loc:
        key = loc.casefold()
        f["location_is_usual"] = any(u.casefold() == key for u in usual) if usual else None
        f["location_seen_before"] = bool(conn.execute(
            f"""SELECT 1 FROM "transaction" t WHERE t.sender_id = ? AND t.transaction_location = ? COLLATE NOCASE AND {_BEFORE} LIMIT 1""",
            (sender, loc, *p_before)).fetchone())
    else:
        f["location_is_usual"] = None
        f["location_seen_before"] = None

    # Signals of the payer's reported position (customer portal). None for every channel that reports nothing,
    # and for all transactions recorded before this existed: their scores do not change.
    from ..services import geo
    sig = tx["_signal"] if "_signal" in tx else geo.load(conn, tid)
    f["geo_status"] = sig["location_status"] if sig else None
    f["geo_distance_km"] = sig["distance_km"] if sig else None
    f["geo_speed_kmh"] = sig["speed_kmh"] if sig else None
    f["geo_flags"] = list(sig["flags"]) if sig else []
    return f


def vector(features: dict) -> list[float]:
    """Numeric feature vector in FEATURE_NAMES order (missing -> 0), for model inference."""
    out = []
    for name in FEATURE_NAMES:
        v = features.get(name)
        if v is None:
            out.append(0.0)
        elif isinstance(v, bool):
            out.append(1.0 if v else 0.0)
        else:
            out.append(float(v))
    return out
