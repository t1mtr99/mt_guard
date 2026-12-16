"""Explainable rule-based baseline. Each rule returns a reason a human can verify.

This is NOT a trained model. Results are labelled detector='rules'.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


def dzd(cents) -> str:
    return f"{cents / 100:,.2f} DZD".replace(",", " ")


@dataclass
class RuleResult:
    rule: str
    title: str
    weight: int
    reason: str
    indicators: dict

    def to_dict(self) -> dict:
        return {"rule": self.rule, "title": self.title, "weight": self.weight,
                "reason": self.reason, "indicators": self.indicators}


@dataclass(frozen=True)
class Rule:
    code: str
    title: str
    category: str
    description: str
    evaluate: Callable[[dict, dict], tuple[str, dict] | None]


def _amount_deviation(f, c):
    if f["sender_tx_count"] < c["min_history"] or not f["sender_avg_amount"]:
        return None
    z, ratio = f["amount_zscore"], f["amount_ratio"]
    if (z is not None and z >= c["amount_zscore"]) or ratio >= c["amount_ratio"]:
        z_txt = f", z-score {z:.1f}" if z is not None else ""
        return (f"Amount {dzd(f['amount'])} is {ratio:.1f}× the sender's average of {dzd(f['sender_avg_amount'])}{z_txt}.",
                {"amount_ratio": round(ratio, 2), "amount_zscore": None if z is None else round(z, 2),
                 "sender_avg_amount": round(f["sender_avg_amount"] / 100, 2)})
    return None


def _structuring(f, c):
    n = f.get("same_day_near_threshold") or 0
    limit = c["large_amount_dzd"] * 100
    if n >= c["structuring_count"] and f["same_day_total"] >= limit:
        return (f"{n} payments today between {int(c['structuring_band'] * 100)}% and 100% of the {dzd(limit)} threshold, "
                f"together {dzd(f['same_day_total'])}: the amount may have been split to stay under the threshold.",
                {"near_threshold_today": n, "same_day_total_dzd": round(f["same_day_total"] / 100, 2)})
    return None


def _large_amount(f, c):
    if f["amount"] >= c["large_amount_dzd"] * 100:
        return (f"Amount {dzd(f['amount'])} is at or above the large-payment threshold of {dzd(c['large_amount_dzd'] * 100)}.",
                {"large_amount_dzd": c["large_amount_dzd"]})
    return None


def _new_sender_high_amount(f, c):
    if f["sender_tx_count"] < c["min_history"] and f["amount"] >= c["new_sender_amount_dzd"] * 100:
        return (f"{dzd(f['amount'])} sent by a sender with only {f['sender_tx_count']} earlier transaction(s); "
                f"behaviour cannot be compared yet.", {"sender_tx_count": f["sender_tx_count"]})
    return None


def _above_max(f, c):
    if f["sender_tx_count"] < c["min_history"] or not f["sender_max_amount"]:
        return None
    if f["amount"] > f["sender_max_amount"] * c["max_multiplier"]:
        return (f"Amount exceeds the sender's previous maximum of {dzd(f['sender_max_amount'])} by more than {c['max_multiplier']}×.",
                {"sender_max_amount": f["sender_max_amount"] / 100})
    return None


def _daily_frequency(f, c):
    count = f["same_day_count"]
    rate = f["sender_rate_per_day"]
    by_limit = count >= c["daily_count_limit"]
    by_rate = (f["sender_tx_count"] >= c["min_history"] and rate and count >= max(3, rate * c["daily_rate_multiplier"]))
    if by_limit or by_rate:
        rate_txt = f" against a usual {rate:.1f} per active day" if rate else ""
        return (f"{count} transactions sent by this user on the same day{rate_txt}.",
                {"same_day_count": count, "sender_rate_per_day": None if rate is None else round(rate, 2)})
    return None


def _rapid(f, c):
    if f["tx_last_5min"] >= c["burst_5min_count"]:
        return (f"{f['tx_last_5min']} transactions from this sender within 5 minutes.",
                {"tx_last_5min": f["tx_last_5min"], "tx_last_10min": f["tx_last_10min"]})
    if f["tx_last_10min"] >= c["burst_10min_count"]:
        return (f"{f['tx_last_10min']} transactions from this sender within 10 minutes.",
                {"tx_last_5min": f["tx_last_5min"], "tx_last_10min": f["tx_last_10min"]})
    return None


def _unusual_time(f, c):
    if f["sender_tx_count"] < c["unusual_hour_min_history"] or f["hour_share"] is None:
        return None
    if f["hour_share"] <= c["unusual_hour_share"]:
        return (f"Sent at {f['hour']:02d}h, an hour this sender used in {f['hour_share'] * 100:.1f}% of past transactions.",
                {"hour": f["hour"], "hour_share": round(f["hour_share"], 4)})
    return None


def _new_recipient(f, c):
    if f["receiver_seen_before"] or f["sender_tx_count"] < c["min_history"] or not f["sender_avg_amount"]:
        return None
    if f["amount_ratio"] and f["amount_ratio"] >= c["new_recipient_amount_ratio"]:
        return (f"First payment to this recipient, at {f['amount_ratio']:.1f}× the sender's average amount.",
                {"receiver_seen_before": False, "amount_ratio": round(f["amount_ratio"], 2)})
    return None


def _shared_device(f, c):
    n = f["device_distinct_senders"]
    if n is not None and n >= c["shared_device_users"]:
        return (f"Device used by {n} different senders.", {"device_distinct_senders": n})
    return None


def _shared_ip(f, c):
    n = f["ip_distinct_senders"]
    if n is not None and n >= c["shared_ip_users"]:
        return (f"IP address used by {n} different senders.", {"ip_distinct_senders": n})
    return None


def _device_change(f, c):
    if f["device_seen_before"] is False and f["sender_tx_count"] >= 1 and f["distinct_devices_window"] >= c["device_change_count"]:
        return (f"New device; {f['distinct_devices_window']} different devices used by this sender in {c['device_change_window_days']} days.",
                {"distinct_devices_window": f["distinct_devices_window"]})
    return None


def _qr_expired(f, c):
    if f["qr_expired"]:
        return ("Payment made with an expired QR code.", {"qr_expired": True})
    return None


def _qr_reuse(f, c):
    if f["qr_prior_uses"] is not None and f["qr_prior_uses"] + 1 > c["qr_reuse_limit"]:
        uses = f["qr_prior_uses"] + 1
        return (f"QR code used {uses} times (limit {c['qr_reuse_limit']}).", {"qr_reuse_count": uses})
    return None


def _unusual_location(f, c):
    if f.get("location") and f.get("location_is_usual") is False and not f.get("location_seen_before"):
        return (f"Paid from {f['location']}, outside the sender's usual locations ({', '.join(f['usual_locations'])}).",
                {"location": f["location"], "usual_locations": f["usual_locations"]})
    return None


def _seller_distance(f, c):
    d = f.get("geo_distance_km")
    if d is not None and d >= c["seller_distance_km"]:
        return (f"The payer's reported position is about {d:,.0f} km from the seller's registered location.".replace(",", " "),
                {"distance_km": d, "seller_distance_km": c["seller_distance_km"]})
    return None


def _impossible_travel(f, c):
    v = f.get("geo_speed_kmh")
    if v is not None and v >= c["travel_speed_kmh"]:
        return (f"Two payments from places that would need a speed of {v:,.0f} km/h.".replace(",", " "), {"speed_kmh": v})
    return None


def _suspicious_coordinates(f, c):
    if "suspicious_coordinates" in (f.get("geo_flags") or []):
        return ("The reported coordinates look fabricated (whole degrees, zero point or impossible accuracy).", {})
    return None


def _location_unavailable(f, c):
    if "location_unavailable" in (f.get("geo_flags") or []):
        why = {"denied": "refused by the payer", "timeout": "not obtained in time", "declared": "only declared, not measured"}
        return (f"Device location {why.get(f['geo_status'], 'not available')}.", {"location_status": f["geo_status"]})
    return None


RULES: list[Rule] = [
    Rule("amount_deviation", "Amount deviation", "amount", "Amount far from the sender's usual amounts (z-score or ratio to average).", _amount_deviation),
    Rule("large_amount", "Large amount", "amount", "Amount at or above an absolute threshold, whatever the history.", _large_amount),
    Rule("new_sender_high_amount", "High amount, little history", "amount", "Large amount from a sender with too little history to compare.", _new_sender_high_amount),
    Rule("above_historical_max", "Above historical maximum", "amount", "Amount above the sender's previous maximum by a multiplier.", _above_max),
    Rule("high_daily_frequency", "High daily frequency", "frequency", "Many transactions on the same day compared to a limit or the sender's usual rate.", _daily_frequency),
    Rule("rapid_succession", "Rapid succession", "frequency", "Several transactions within 5 or 10 minutes.", _rapid),
    Rule("unusual_time", "Unusual time", "behaviour", "Hour of day rarely used by the sender.", _unusual_time),
    Rule("new_recipient_high_amount", "New recipient, high amount", "behaviour", "First payment to a recipient with an unusually high amount.", _new_recipient),
    Rule("shared_device", "Shared device", "device", "Same device_id used by several senders.", _shared_device),
    Rule("shared_ip", "Shared IP address", "device", "Same IP used by several senders.", _shared_ip),
    Rule("device_change", "Frequent device changes", "device", "New device and many distinct devices within a window.", _device_change),
    Rule("qr_expired", "Expired QR code", "qr", "QR code used after its expiration.", _qr_expired),
    Rule("qr_reuse", "QR code reuse", "qr", "QR code used more often than allowed.", _qr_reuse),
    Rule("structuring", "Possible structuring", "amount", "Several same-day payments each just under the large-amount threshold, together above it.", _structuring),
    Rule("unusual_location", "Unusual location", "behaviour", "Location not among the sender's usual locations and never used before.", _unusual_location),
    Rule("seller_distance", "Far from the seller", "location", "Reported position far from the seller's registered business location.", _seller_distance),
    Rule("impossible_travel", "Impossible travel", "location", "Two payments whose reported positions are too far apart for the time between them.", _impossible_travel),
    Rule("suspicious_coordinates", "Suspicious coordinates", "location", "Reported coordinates with a pattern typical of fabricated positions.", _suspicious_coordinates),
    Rule("location_unavailable", "Location not available", "location", "The payer's device location was refused or could not be read.", _location_unavailable),
]


def evaluate_all(features: dict, cfg: dict) -> list[RuleResult]:
    results = []
    for rule in RULES:
        weight = int(cfg["weights"].get(rule.code, 0))
        if weight <= 0:
            continue
        hit = rule.evaluate(features, cfg)
        if hit:
            reason, ind = hit
            results.append(RuleResult(rule.code, rule.title, weight, reason, ind))
    return results


def level_for(score: int, cfg: dict) -> str:
    if score >= cfg["level_critical"]:
        return "critical"
    if score >= cfg["level_high"]:
        return "high"
    if score >= cfg["level_medium"]:
        return "medium"
    return "low"


# Indicators the data model cannot support yet (documented, never faked).
UNAVAILABLE = [
    {"indicator": "Failed transaction count",
     "reason": "Execution failures are now recorded (execution_status = failed) but there is not yet enough labelled history "
               "to weight them; they are shown in the lifecycle, not scored."},
    {"indicator": "Distance / travel speed outside the customer portal",
     "reason": "Only portal payments report a position, with the customer's consent. Staff, imported and Bank API transactions carry a "
               "place name at most, so no distance is computed for them."},
    {"indicator": "VPN / proxy use", "reason": "No VPN/proxy attribute (decision point 11)."},
]
