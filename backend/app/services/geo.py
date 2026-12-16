"""Locations: the business's trusted registered location, the payer's reported position, and the
risk signals derived from comparing them.

Rules:
* The seller's reference comes only from `seller_location` (status 'verified', decided by the bank) or, for a
  business verified before that table existed, from the wilaya named in its KYB-verified record. A buyer can
  never supply or change it, and it is never copied into the buyer's position.
* The payer's position is what the browser reports with the customer's consent. When it is refused or not
  available that fact is recorded as such; no coordinates are invented.
* A position reported by a browser can be falsified. It is a risk signal, never proof of identity or presence:
  it can raise a score or ask for a stronger confirmation, it can never lower one.
* Stored coordinates are rounded to 3 decimals (about 100 m): enough for the checks, less intrusive.
"""
from __future__ import annotations

import json
import math

from ..db import atomic
from ..errors import ApiError, bad_request, not_found
from ..security import iso, now_utc, parse_iso
from ..validation import Validator

STATUSES = ("ok", "denied", "unavailable", "timeout")

# Approximate position of each wilaya's chief town (degrees). Used to name a position and as a coarse
# reference (WILAYA_RADIUS_KM) for a business whose exact position was never recorded.
WILAYAS: dict[str, tuple[float, float]] = {
    "Adrar": (27.87, -0.29), "Chlef": (36.17, 1.33), "Laghouat": (33.80, 2.87), "Oum El Bouaghi": (35.88, 7.11),
    "Batna": (35.56, 6.17), "Béjaïa": (36.75, 5.08), "Biskra": (34.85, 5.73), "Béchar": (31.62, -2.22), "Blida": (36.47, 2.83),
    "Bouira": (36.38, 3.90), "Tamanrasset": (22.79, 5.52), "Tébessa": (35.40, 8.12), "Tlemcen": (34.88, -1.32),
    "Tiaret": (35.37, 1.32), "Tizi Ouzou": (36.71, 4.05), "Alger": (36.75, 3.06), "Djelfa": (34.67, 3.26), "Jijel": (36.82, 5.77),
    "Sétif": (36.19, 5.41), "Saïda": (34.83, 0.15), "Skikda": (36.88, 6.91), "Sidi Bel Abbès": (35.19, -0.63),
    "Annaba": (36.90, 7.77), "Guelma": (36.46, 7.43), "Constantine": (36.37, 6.61), "Médéa": (36.26, 2.75),
    "Mostaganem": (35.93, 0.09), "M'Sila": (35.71, 4.54), "Mascara": (35.40, 0.14), "Ouargla": (31.95, 5.33),
    "Oran": (35.70, -0.64), "El Bayadh": (33.68, 1.02), "Illizi": (26.48, 8.47), "Bordj Bou Arréridj": (36.07, 4.76),
    "Boumerdès": (36.76, 3.48), "El Tarf": (36.77, 8.31), "Tindouf": (27.67, -8.15), "Tissemsilt": (35.61, 1.81),
    "El Oued": (33.37, 6.86), "Khenchela": (35.44, 7.14), "Souk Ahras": (36.29, 7.95), "Tipaza": (36.59, 2.45),
    "Mila": (36.45, 6.26), "Aïn Defla": (36.26, 1.97), "Naâma": (33.27, -0.31), "Aïn Témouchent": (35.30, -1.14),
    "Ghardaïa": (32.49, 3.67), "Relizane": (35.74, 0.56), "Timimoun": (29.26, 0.23), "Bordj Badji Mokhtar": (21.33, 0.95),
    "Ouled Djellal": (34.42, 5.07), "Béni Abbès": (30.13, -2.17), "In Salah": (27.20, 2.48), "In Guezzam": (19.57, 5.77),
    "Touggourt": (33.10, 6.06), "Djanet": (24.55, 9.48), "El M'Ghair": (33.95, 5.92), "El Meniaa": (30.58, 2.88),
}
WILAYA_RADIUS_KM = 80      # uncertainty of a reference known only by its wilaya
NEAREST_MAX_KM = 300       # farther than this from every chief town: the place is not named
LOW_ACCURACY_M = 5000
MIN_TRAVEL_KM = 100        # shorter moves are never 'impossible travel' (GPS noise, two phones)


def km(a_lat: float, a_lon: float, b_lat: float, b_lon: float) -> float:
    p1, p2 = math.radians(a_lat), math.radians(b_lat)
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(b_lon - a_lon) / 2) ** 2
    return 2 * 6371.0 * math.asin(min(1.0, math.sqrt(h)))


def wilaya_of(text: str | None) -> str | None:
    """A wilaya named in a free-text address ('12 rue X, Biskra'), or None. Never guessed."""
    t = (text or "").casefold()
    hits = [w for w in WILAYAS if w.casefold() == t.strip() or w.casefold() in [x.strip() for x in t.replace("-", ",").split(",")]]
    return hits[0] if len(hits) == 1 else None


def nearest_wilaya(lat: float, lon: float) -> str | None:
    d, w = min((km(lat, lon, la, lo), w) for w, (la, lo) in WILAYAS.items())
    return w if d <= NEAREST_MAX_KM else None


def _number(v, lo: float, hi: float) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not lo <= v <= hi:
        return None
    return float(v)


def parse(raw) -> dict | None:
    """The 'geo' object sent by the browser. None when the client sent nothing."""
    if raw is None:
        return None
    if not isinstance(raw, dict) or raw.get("status") not in STATUSES:
        raise bad_request("The location report is not valid.", {"geo": "Unrecognised location report."})
    if raw["status"] != "ok":
        return {"status": raw["status"], "latitude": None, "longitude": None, "accuracy_m": None}
    lat, lon, acc = _number(raw.get("latitude"), -90, 90), _number(raw.get("longitude"), -180, 180), _number(raw.get("accuracy"), 0, 2e7)
    if lat is None or lon is None or acc is None:
        raise bad_request("The location report is not valid.", {"geo": "Coordinates and accuracy are required."})
    return {"status": "ok", "latitude": lat, "longitude": lon, "accuracy_m": int(round(acc))}


# ------------------------------------------------------------------ the business's registered location

def reference(conn, seller_id: str) -> dict | None:
    """The trusted location of a business, or None when nothing verified names a place."""
    r = conn.execute("SELECT * FROM seller_location WHERE user_id = ? AND status = 'verified'", (seller_id,)).fetchone()
    if r:
        if r["latitude"] is not None:
            return {"location_id": r["location_id"], "latitude": r["latitude"], "longitude": r["longitude"], "uncertainty_km": 1,
                    "wilaya": r["wilaya"], "source": "verified"}
        la, lo = WILAYAS[r["wilaya"]]
        return {"location_id": r["location_id"], "latitude": la, "longitude": lo, "uncertainty_km": WILAYA_RADIUS_KM,
                "wilaya": r["wilaya"], "source": "verified_wilaya"}
    r = conn.execute("""SELECT o.location FROM org_user o JOIN kyc_case k ON k.user_id = o.user_id
                        WHERE o.user_id = ? AND k.status = 'VERIFIED'""", (seller_id,)).fetchone()
    w = wilaya_of(r["location"]) if r else None
    if w is None:
        return None
    la, lo = WILAYAS[w]
    return {"location_id": None, "latitude": la, "longitude": lo, "uncertainty_km": WILAYA_RADIUS_KM, "wilaya": w,
            "source": "registered_wilaya"}


def _public(r) -> dict:
    return {k: r[k] for k in ("location_id", "address", "wilaya", "latitude", "longitude", "status", "requested_at", "reason",
                              "decided_at", "decision_note")}


def seller_view(conn, seller_id: str) -> dict:
    rows = conn.execute("SELECT * FROM seller_location WHERE user_id = ? ORDER BY location_id DESC", (seller_id,)).fetchall()
    ref = reference(conn, seller_id)
    return {"verified": next((_public(r) for r in rows if r["status"] == "verified"), None),
            "pending": next((_public(r) for r in rows if r["status"] == "pending"), None),
            "history": [_public(r) for r in rows[:20]],
            "reference": {"wilaya": ref["wilaya"], "source": ref["source"]} if ref else None, "wilayas": list(WILAYAS)}


def validate_place(data: dict) -> dict:
    o = (Validator(data).text("address", required=True, min_len=2, max_len=160).choice("wilaya", list(WILAYAS), required=True)
         .text("reason", max_len=500).check())
    lat, lon = data.get("latitude"), data.get("longitude")
    if lat in (None, "") and lon in (None, ""):
        o["latitude"] = o["longitude"] = None
        return o
    la, lo = _number(lat, -90, 90), _number(lon, -180, 180)
    if la is None or lo is None:
        raise bad_request("The shop position is not valid.", {"latitude": "Latitude and longitude, or leave both empty."})
    if km(la, lo, *WILAYAS[o["wilaya"]]) > NEAREST_MAX_KM:
        raise bad_request("This position is not in the chosen wilaya.", {"wilaya": "Position and wilaya do not match."})
    o["latitude"], o["longitude"] = round(la, 5), round(lo, 5)
    return o


def request_location(conn, seller_id: str, data: dict, by: str) -> dict:
    """The business proposes its location (registration or a later move). Nothing changes for the fraud
    checks until the bank accepts it."""
    o = validate_place(data)
    if conn.execute("SELECT 1 FROM seller_location WHERE user_id = ? AND status = 'verified'", (seller_id,)).fetchone() and not o["reason"]:
        raise bad_request("Say why the location changes.", {"reason": "Required for a change."})
    with atomic(conn):
        conn.execute("""UPDATE seller_location SET status = 'superseded', decided_at = ?, decided_by = 'system',
                        decision_note = 'Replaced by a newer request' WHERE user_id = ? AND status = 'pending'""", (iso(now_utc()), seller_id))
        cur = conn.execute("""INSERT INTO seller_location(user_id, address, wilaya, latitude, longitude, requested_by, requested_at, reason)
                              VALUES (?,?,?,?,?,?,?,?)""",
                           (seller_id, o["address"], o["wilaya"], o["latitude"], o["longitude"], by[:80], iso(now_utc()), o["reason"]))
    return _public(conn.execute("SELECT * FROM seller_location WHERE location_id = ?", (cur.lastrowid,)).fetchone())


def decide_location(conn, location_id: int, accept: bool, note: str | None, by: str) -> dict:
    r = conn.execute("SELECT * FROM seller_location WHERE location_id = ?", (location_id,)).fetchone()
    if r is None:
        raise not_found("Location request")
    if r["status"] != "pending":
        raise ApiError(409, "already_decided", "This location request was already decided.")
    note = (note or "").strip()[:500] or None
    if not accept and not note:
        raise bad_request("Give the reason for the refusal.", {"note": "Required."})
    now = iso(now_utc())
    with atomic(conn):
        if accept:
            conn.execute("UPDATE seller_location SET status = 'superseded' WHERE user_id = ? AND status = 'verified'", (r["user_id"],))
        conn.execute("UPDATE seller_location SET status = ?, decided_by = ?, decided_at = ?, decision_note = ? WHERE location_id = ?",
                     ("verified" if accept else "rejected", by[:80], now, note, location_id))
        if accept:  # what buyers read on the product page follows the verified location
            place = r["address"] if r["wilaya"].casefold() in r["address"].casefold() else f"{r['address']}, {r['wilaya']}"
            conn.execute("UPDATE org_user SET location = ? WHERE user_id = ?", (place[:160], r["user_id"]))
        from . import notify
        notify.notify(conn, r["user_id"], "location", "Business location accepted" if accept else "Business location not accepted",
                      note or "Your registered location is now used by the security checks.", ref_type="location", ref_id=str(location_id))
    return _public(conn.execute("SELECT * FROM seller_location WHERE location_id = ?", (location_id,)).fetchone())


def accept_pending_for(conn, seller_id: str, by: str) -> None:
    """KYB approval covers the location declared at registration."""
    r = conn.execute("SELECT location_id FROM seller_location WHERE user_id = ? AND status = 'pending'", (seller_id,)).fetchone()
    if r and not conn.execute("SELECT 1 FROM seller_location WHERE user_id = ? AND status = 'verified'", (seller_id,)).fetchone():
        decide_location(conn, r["location_id"], True, "Accepted with the business verification", by)


# ------------------------------------------------------------------ signals of one payment

def evaluate(conn, buyer_id: str, seller_id: str | None, geo: dict | None, *, declared: bool = False) -> dict | None:
    """Signals for the fraud engine. `geo` None and no declared place: the channel reports nothing (None)."""
    if geo is None:
        if not declared:
            return None
        geo = {"status": "declared", "latitude": None, "longitude": None, "accuracy_m": None}
    out = {"location_status": geo["status"], "latitude": None, "longitude": None, "accuracy_m": geo["accuracy_m"],
           "seller_location_id": None, "distance_km": None, "speed_kmh": None, "flags": []}
    if geo["status"] != "ok":
        out["flags"].append("location_unavailable")
        return out
    lat, lon, acc = geo["latitude"], geo["longitude"], geo["accuracy_m"]
    out["latitude"], out["longitude"] = round(lat, 3), round(lon, 3)
    if acc > LOW_ACCURACY_M:
        out["flags"].append("low_accuracy")
    # Patterns of fabricated positions: the null island, whole degrees, a perfect accuracy.
    if (abs(lat) < 0.01 and abs(lon) < 0.01) or (lat == int(lat) and lon == int(lon)) or acc == 0:
        out["flags"].append("suspicious_coordinates")
    ref = reference(conn, seller_id) if seller_id else None
    if ref:
        out["seller_location_id"] = ref["location_id"]
        if ref["source"] == "verified" and lat == ref["latitude"] and lon == ref["longitude"] and lat != round(lat, 2):
            out["flags"].append("suspicious_coordinates")  # exactly the published position of the shop, to the metre
        # The benefit of the doubt: subtract what neither side knows precisely.
        out["distance_km"] = round(max(0.0, km(lat, lon, ref["latitude"], ref["longitude"]) - ref["uncertainty_km"] - acc / 1000), 1)
    prev = conn.execute("""SELECT s.latitude, s.longitude, s.accuracy_m, s.created_at FROM transaction_risk_signal s
                           JOIN "transaction" t ON t.transaction_id = s.transaction_id
                           WHERE t.sender_id = ? AND s.location_status = 'ok' ORDER BY s.created_at DESC LIMIT 1""", (buyer_id,)).fetchone()
    if prev:
        moved = km(lat, lon, prev["latitude"], prev["longitude"]) - (acc + (prev["accuracy_m"] or 0)) / 1000
        if moved >= MIN_TRAVEL_KM:
            hours = max((now_utc() - parse_iso(prev["created_at"])).total_seconds(), 60) / 3600
            out["speed_kmh"] = round(moved / hours, 0)
    out["flags"] = sorted(set(out["flags"]))
    return out


def store(conn, transaction_id: str, s: dict) -> None:
    conn.execute("""INSERT INTO transaction_risk_signal(transaction_id, location_status, latitude, longitude, accuracy_m, seller_location_id,
                    distance_km, speed_kmh, flags, step_up_required, step_up_method, step_up_reasons, created_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                 (transaction_id, s["location_status"], s["latitude"], s["longitude"], s["accuracy_m"], s["seller_location_id"],
                  s["distance_km"], s["speed_kmh"], json.dumps(s["flags"]), int(bool(s.get("step_up_required"))), s.get("step_up_method"),
                  json.dumps(s.get("step_up_reasons") or []), iso(now_utc())))


def load(conn, transaction_id: str | None) -> dict | None:
    r = conn.execute("SELECT * FROM transaction_risk_signal WHERE transaction_id = ?", (transaction_id,)).fetchone() if transaction_id else None
    if r is None:
        return None
    return dict(r) | {"flags": json.loads(r["flags"]), "step_up_reasons": json.loads(r["step_up_reasons"])}


def weak_confirmation(conn, transaction_id: str) -> bool:
    """A risky payment that could only be confirmed by typing the password again."""
    s = load(conn, transaction_id)
    return bool(s and s["step_up_required"] and s["step_up_method"] in ("password", "confirm", None) and password_is_weak(s["step_up_reasons"]))


def password_is_weak(reasons) -> bool:
    """On a new browser the password answers the question (is it you?). For a high amount, unusual activity or
    repeated wrong attempts it does not: whoever has the password would pass, so the bank looks at the payment."""
    return bool(set(reasons) - {"new_device"})
