"""Detection service: feature extraction -> detector -> risk score -> persisted assessment/alert.

Detectors share one interface so a trained model can replace or complement the
rule-based baseline without touching the API or the UI.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Protocol

from ..security import iso, now_utc
from ..services.settings import current_version, get_detection
from ..services.transaction_status import apply_auto_status
from . import features as feat
from .rules import evaluate_all, level_for

LEVEL_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Assessment:
    transaction_id: str
    score: int
    level: str
    triggered: list = field(default_factory=list)
    indicators: dict = field(default_factory=dict)
    detector: str = "rules"
    detector_version: str = ""


class Detector(Protocol):
    name: str
    version: str

    def assess(self, features: dict, cfg: dict) -> tuple[int, list]: ...


class RuleBasedDetector:
    """Explainable baseline. Score = sum of the weights of fired rules, capped at 100."""
    name = "rules"
    version = "rules-1.0.0"

    def assess(self, features: dict, cfg: dict) -> tuple[int, list]:
        fired = evaluate_all(features, cfg)
        return min(100, sum(r.weight for r in fired)), [r.to_dict() for r in fired]


class ModelDetector:
    """Adapter for a trained classifier exposing predict_proba (e.g. scikit-learn).

    Loaded only when AMLG_MODEL_PATH points to an artifact the operator trusts
    (joblib files can execute code when loaded). The rule explanations are still
    attached so analysts see why a transaction scored high.
    """
    name = "model"

    def __init__(self, path: str, version: str):
        import joblib  # imported lazily; only needed when a model is configured
        self.model = joblib.load(path)
        self.version = version

    def assess(self, features: dict, cfg: dict) -> tuple[int, list]:
        proba = float(self.model.predict_proba([feat.vector(features)])[0][1])
        explanations = [r.to_dict() for r in evaluate_all(features, cfg)]
        return int(round(proba * 100)), explanations


_model_cache: dict = {}
_hash_cache: dict = {}


def _file_sha256(path: str) -> str:
    import hashlib
    st = os.stat(path)
    key = (path, st.st_mtime_ns, st.st_size)
    if key not in _hash_cache:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        _hash_cache.clear()
        _hash_cache[key] = h.hexdigest()
    return _hash_cache[key]


def model_status() -> dict:
    path = os.environ.get("AMLG_MODEL_PATH")
    if not path:
        return {"configured": False, "message": "No trained model configured. Scores come from the rule-based baseline."}
    if not os.path.exists(path):
        return {"configured": False, "message": "AMLG_MODEL_PATH is set but the file does not exist."}
    pinned = (os.environ.get("AMLG_MODEL_SHA256") or "").strip().lower()
    actual = _file_sha256(path)
    if not pinned:
        return {"configured": False, "path_name": os.path.basename(path), "sha256": actual,
                "message": "Model not loaded: set AMLG_MODEL_SHA256 to the approved file hash (integrity pin). Rules are used."}
    if actual != pinned:
        return {"configured": False, "path_name": os.path.basename(path), "sha256": actual, "integrity": "mismatch",
                "message": "Model file does not match AMLG_MODEL_SHA256 and was NOT loaded. Rules are used."}
    return {"configured": True, "path_name": os.path.basename(path), "sha256": actual, "integrity": "verified",
            "version": os.environ.get("AMLG_MODEL_VERSION", "unversioned"),
            "feature_names": feat.FEATURE_NAMES}


def active_detector() -> Detector:
    status = model_status()
    if status["configured"]:
        key = (os.environ["AMLG_MODEL_PATH"], status["version"], status["sha256"])
        if key not in _model_cache:
            _model_cache.clear()
            _model_cache[key] = ModelDetector(key[0], key[1])
        return _model_cache[key]
    return RuleBasedDetector()


def assess_transaction(conn, tx: dict, cfg: dict | None = None, detector: Detector | None = None) -> Assessment:
    cfg = cfg or get_detection(conn)
    detector = detector or active_detector()
    f = feat.extract(conn, tx, cfg)
    score, triggered = detector.assess(f, cfg)
    indicators = {k: (round(v, 4) if isinstance(v, float) else v) for k, v in f.items()}
    return Assessment(tx["transaction_id"], score, level_for(score, cfg), triggered, indicators,
                      detector.name, detector.version)


def persist(conn, a: Assessment, cfg: dict) -> int | None:
    """Upsert the assessment, update the automatic transaction status, and open/refresh an
    alert when the level reaches the threshold.

    An alert already under investigation keeps its status; only its score is refreshed.
    Returns the alert id when an alert exists for the transaction.
    """
    now = iso(now_utc())
    cfg_version = current_version(conn)
    if "+cfg" not in a.detector_version:
        a.detector_version = f"{a.detector_version}+cfg{cfg_version}"
    conn.execute(
        """INSERT INTO risk_assessment(transaction_id, risk_score, risk_level, triggered_rules, indicators, detector, detector_version,
                                       assessed_at, config_version)
           VALUES (?,?,?,?,?,?,?,?,?)
           ON CONFLICT(transaction_id) DO UPDATE SET risk_score=excluded.risk_score, risk_level=excluded.risk_level,
             triggered_rules=excluded.triggered_rules, indicators=excluded.indicators, detector=excluded.detector,
             detector_version=excluded.detector_version, assessed_at=excluded.assessed_at, config_version=excluded.config_version""",
        (a.transaction_id, a.score, a.level, json.dumps(a.triggered, ensure_ascii=False),
         json.dumps(a.indicators), a.detector, a.detector_version, now, cfg_version),
    )
    apply_auto_status(conn, a.transaction_id, a.level, a.score, cfg, a.detector_version)
    existing = conn.execute("SELECT alert_id, risk_level FROM alert WHERE transaction_id = ?", (a.transaction_id,)).fetchone()
    reaches = LEVEL_ORDER[a.level] >= LEVEL_ORDER[cfg["alert_min_level"]]
    reason = "; ".join(r["title"] for r in a.triggered) or "Score above alert threshold"
    # High and critical risk are escalated (hybrid policy: high = REVIEW + escalation + dual approval).
    recommended = "escalated" if a.level in ("high", "critical") else "investigating"
    if existing and not reaches:
        # Score fell below the threshold. Untouched alerts are closed automatically;
        # alerts an analyst already works on are left to the analyst.
        st = conn.execute("SELECT status FROM alert WHERE alert_id = ?", (existing["alert_id"],)).fetchone()["status"]
        if st == "new":
            conn.execute("UPDATE alert SET status='closed', resolution_notes=?, risk_score=?, updated_at=? WHERE alert_id=?",
                         ("Closed automatically: re-scoring put the transaction below the alert threshold.", a.score, now, existing["alert_id"]))
            conn.execute("INSERT INTO alert_event(alert_id, event_type, from_value, to_value, note, created_at) VALUES (?,?,?,?,?,?)",
                         (existing["alert_id"], "status_changed", "new", "closed", f"Re-scored to {a.level} ({a.score}).", now))
        return None
    if existing:
        # Keep the alert in step with the latest assessment of its transaction.
        conn.execute(
            "UPDATE alert SET risk_score=?, risk_level=?, detection_reason=?, triggered_rules=?, detector=?, detector_version=?, recommended_status=? WHERE alert_id=?",
            (a.score, a.level, reason, json.dumps(a.triggered, ensure_ascii=False), a.detector, a.detector_version,
             recommended, existing["alert_id"]),
        )
        if existing["risk_level"] != a.level:
            conn.execute(
                "UPDATE alert SET risk_score=?, risk_level=?, detection_reason=?, triggered_rules=?, detector=?, detector_version=?, recommended_status=?, updated_at=? WHERE alert_id=?",
                (a.score, a.level, reason, json.dumps(a.triggered, ensure_ascii=False), a.detector, a.detector_version,
                 recommended, now, existing["alert_id"]),
            )
            conn.execute("INSERT INTO alert_event(alert_id, event_type, from_value, to_value, created_at) VALUES (?,?,?,?,?)",
                         (existing["alert_id"], "rescored", existing["risk_level"], a.level, now))
        return existing["alert_id"]
    if not reaches:
        return None
    cur = conn.execute(
        """INSERT INTO alert(transaction_id, risk_score, risk_level, detection_reason, triggered_rules, detector, detector_version,
                             detected_at, status, recommended_status, updated_at) VALUES (?,?,?,?,?,?,?,?, 'new', ?, ?)""",
        (a.transaction_id, a.score, a.level, reason, json.dumps(a.triggered, ensure_ascii=False), a.detector,
         a.detector_version, now, recommended, now),
    )
    conn.execute("INSERT INTO alert_event(alert_id, event_type, to_value, created_at) VALUES (?, 'created', ?, ?)",
                 (cur.lastrowid, a.level, now))
    return cur.lastrowid


def scan_all(conn, only_unscored: bool = False) -> dict:
    """Score transactions in chronological order. Returns counts by level."""
    cfg = get_detection(conn)
    detector = active_detector()
    where = "WHERE t.transaction_id NOT IN (SELECT transaction_id FROM risk_assessment)" if only_unscored else ""
    rows = conn.execute(
        f"""SELECT t.* FROM "transaction" t {where}
            ORDER BY t.transaction_date, t.transaction_time, t.rowid"""
    ).fetchall()
    counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    alerts = 0
    conn.execute("BEGIN IMMEDIATE")
    try:
        for r in rows:
            a = assess_transaction(conn, dict(r), cfg, detector)
            counts[a.level] += 1
            if persist(conn, a, cfg) is not None:
                alerts += 1
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return {"scanned": len(rows), "by_level": counts, "with_alert": alerts,
            "detector": detector.name, "detector_version": detector.version}
