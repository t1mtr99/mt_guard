"""Application settings, including configurable detection thresholds."""
from __future__ import annotations

import copy
import json

from ..errors import bad_request
from ..security import iso, now_utc

DEFAULT_DETECTION = {
    # Minimum prior transactions of the sender before behaviour-based rules apply.
    "min_history": 5,
    # Amount deviation: z-score against the sender's history, or ratio to their average.
    "amount_zscore": 3.0,
    "amount_ratio": 3.0,
    # Absolute amounts (DZD), independent of history: large payments, and large payments from
    # senders with too little history for behaviour rules (new accounts).
    "large_amount_dzd": 1000000,
    "new_sender_amount_dzd": 100000,
    # Structuring: N same-day payments each within [band x large_amount, large_amount).
    "structuring_band": 0.8,
    "structuring_count": 3,
    # Amount above the sender's historical maximum by this multiplier.
    "max_multiplier": 1.5,
    # Frequency on the same calendar day.
    "daily_count_limit": 10,
    "daily_rate_multiplier": 3.0,
    # Rapid succession (sender's transactions inside the window, current one included).
    "burst_5min_count": 3,
    "burst_10min_count": 5,
    # Unusual hour: share of the sender's history in the same hour below this value.
    "unusual_hour_share": 0.02,
    "unusual_hour_min_history": 10,
    # New recipient paid an amount above ratio x sender average.
    "new_recipient_amount_ratio": 2.0,
    # Shared infrastructure: distinct senders on the same device / IP.
    "shared_device_users": 3,
    "shared_ip_users": 5,
    # Device changes: distinct devices used by the sender within the window.
    "device_change_window_days": 30,
    "device_change_count": 3,
    # Payer's reported position: distance from the seller's registered location; speed between two payments.
    "seller_distance_km": 300,
    "travel_speed_kmh": 900,
    # QR reuse: payments on the same QR above this count are flagged.
    "qr_reuse_limit": 1,
    # Risk levels (score 0-100).
    "level_medium": 25,
    "level_high": 50,
    "level_critical": 75,
    # Lowest risk level that opens an alert.
    "alert_min_level": "medium",
    # Automatic transaction status: from this level REVIEW, from this level BLOCKED; below: APPROVED.
    "status_review_level": "medium",
    # Hybrid policy: high risk goes to REVIEW (escalated + dual approval); only critical is BLOCKED.
    "status_block_level": "critical",
    # Rule weights (points added to the score when the rule fires).
    "weights": {
        "amount_deviation": 30,
        "large_amount": 20,
        "new_sender_high_amount": 30,
        "above_historical_max": 15,
        "high_daily_frequency": 20,
        "rapid_succession": 25,
        "unusual_time": 10,
        "new_recipient_high_amount": 15,
        "shared_device": 20,
        "shared_ip": 10,
        "device_change": 15,
        "qr_expired": 40,
        "qr_reuse": 15,
        "unusual_location": 15,
        "structuring": 25,
        "seller_distance": 15,
        "impossible_travel": 40,
        "suspicious_coordinates": 25,
        "location_unavailable": 10,
    },
}

_NUMERIC_BOUNDS = {
    "min_history": (1, 1000), "amount_zscore": (0.5, 20), "large_amount_dzd": (1000, 10**10), "new_sender_amount_dzd": (100, 10**10), "amount_ratio": (1.1, 100),
    "max_multiplier": (1.0, 100), "daily_count_limit": (1, 10000), "daily_rate_multiplier": (1.1, 100),
    "burst_5min_count": (2, 1000), "burst_10min_count": (2, 1000), "unusual_hour_share": (0.0, 0.5),
    "unusual_hour_min_history": (1, 10000), "new_recipient_amount_ratio": (1.0, 100),
    "shared_device_users": (2, 1000), "shared_ip_users": (2, 1000), "device_change_window_days": (1, 365),
    "device_change_count": (2, 1000), "qr_reuse_limit": (1, 100000),
    "seller_distance_km": (5, 5000), "travel_speed_kmh": (150, 5000),
    "structuring_band": (0.5, 0.99), "structuring_count": (2, 100),
    "level_medium": (1, 99), "level_high": (1, 99), "level_critical": (1, 100),
}


def get_detection(conn) -> dict:
    row = conn.execute("SELECT value FROM app_setting WHERE key = 'detection'").fetchone()
    merged = copy.deepcopy(DEFAULT_DETECTION)
    if row:
        stored = json.loads(row["value"])
        weights = stored.pop("weights", {})
        merged.update({k: v for k, v in stored.items() if k in DEFAULT_DETECTION})
        merged["weights"].update({k: v for k, v in weights.items() if k in DEFAULT_DETECTION["weights"]})
    return merged


def validate_detection(data: dict) -> dict:
    if not isinstance(data, dict):
        raise bad_request("Body must be an object.")
    current = copy.deepcopy(DEFAULT_DETECTION)
    errors = {}
    for key, (lo, hi) in _NUMERIC_BOUNDS.items():
        if key in data:
            v = data[key]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not (lo <= v <= hi):
                errors[key] = f"Must be a number between {lo} and {hi}."
            else:
                current[key] = int(v) if isinstance(DEFAULT_DETECTION[key], int) else float(v)
    if "alert_min_level" in data:
        if data["alert_min_level"] not in ("medium", "high", "critical"):
            errors["alert_min_level"] = "Must be medium, high or critical."
        else:
            current["alert_min_level"] = data["alert_min_level"]
    for key, allowed in (("status_review_level", ("medium", "high", "critical")), ("status_block_level", ("high", "critical"))):
        if key in data:
            if data[key] not in allowed:
                errors[key] = f"Must be one of: {', '.join(allowed)}."
            else:
                current[key] = data[key]
    if "weights" in data:
        w = data["weights"]
        if not isinstance(w, dict):
            errors["weights"] = "Must be an object."
        else:
            for k, v in w.items():
                if k not in DEFAULT_DETECTION["weights"]:
                    errors[f"weights.{k}"] = "Unknown rule."
                elif isinstance(v, bool) or not isinstance(v, int) or not (0 <= v <= 100):
                    errors[f"weights.{k}"] = "Must be an integer between 0 and 100."
                else:
                    current["weights"][k] = v
    if not errors and not (current["level_medium"] < current["level_high"] < current["level_critical"]):
        errors["level_high"] = "Levels must increase: medium < high < critical."
    order = {"medium": 1, "high": 2, "critical": 3}
    if not errors and order[current["status_review_level"]] >= order[current["status_block_level"]]:
        errors["status_block_level"] = "BLOCKED must start at a higher level than REVIEW."
    if errors:
        raise bad_request("Some thresholds are invalid.", errors)
    return current


def current_version(conn) -> int:
    r = conn.execute("SELECT MAX(version) FROM app_setting_version WHERE key = 'detection'").fetchone()
    return r[0] or 0


def versions(conn, limit: int = 30) -> list[dict]:
    return [dict(r) | {"value": json.loads(r["value"])} for r in conn.execute(
        """SELECT v.version, v.value, v.created_at, a.username AS created_by, b.username AS approved_by
           FROM app_setting_version v LEFT JOIN staff_account a ON a.account_id = v.created_by
           LEFT JOIN staff_account b ON b.account_id = v.approved_by
           WHERE v.key = 'detection' ORDER BY v.version DESC LIMIT ?""", (limit,))]


def save_detection(conn, values: dict, account_id: int | None, approved_by: int | None = None) -> int:
    """Save and version the thresholds. Every assessment records the version it used."""
    conn.execute("INSERT INTO app_setting_version(key, value, created_at, created_by, approved_by) VALUES ('detection', ?, ?, ?, ?)",
                 (json.dumps(values), iso(now_utc()), account_id, approved_by))
    conn.execute(
        "INSERT INTO app_setting(key, value, updated_at, updated_by) VALUES ('detection', ?, ?, ?)"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
        (json.dumps(values), iso(now_utc()), account_id),
    )
    return current_version(conn)
