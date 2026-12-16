"""Unified, explainable customer risk (policy crp-1.0.0).

Combines identity verification (KYC/KYB), PEP / sanctions screening, the fraud engine's
transaction assessments, AML monitoring findings and simple profile facts into one score 0-100
and a level LOW / MEDIUM / HIGH / CRITICAL.

No blind averaging and no double counting:
* indicators are grouped by what they measure; inside a group only the STRONGEST indicator
  counts (e.g. a rejected document and an identity mismatch are the same concern: identity);
* every group has a cap; the score is the sum of the group values, capped at 100;
* open alerts are NOT added to transaction risk: alerts are derived from the same assessments;
* hard rule: a confirmed sanctions match makes the customer CRITICAL whatever the score.

The automated assessment never overwrites the reviewer's decision: the compliance reviewer's own
classification lives on the verification case (kyc_case.reviewer_risk_level) and both are shown
side by side. Every assessment is stored with its contributions, evidence references, policy,
engine and model versions (history kept, append-only).
"""
from __future__ import annotations

import json
from datetime import timedelta

from ..errors import not_found
from ..security import iso, now_utc
from . import kyc as kyc_svc

POLICY_VERSION = "crp-1.0.0"
ENGINE_VERSION = "customer-risk-1.0.0"
CAPS = {"identity": 25, "screening": 40, "transactions": 30, "aml": 30, "profile": 10}
LEVELS = ((75, "CRITICAL"), (50, "HIGH"), (25, "MEDIUM"), (0, "LOW"))
TX_POINTS = {"critical": 30, "high": 20, "medium": 10}
FINDING_POINTS = {"high": 30, "medium": 18, "low": 8}
CASE_POINTS = {None: 15, "PENDING": 12, "IN_REVIEW": 8, "NEEDS_REVIEW": 15, "REJECTED": 25, "EXPIRED": 15, "VERIFIED": 0}

POLICY_DOC = {
    "version": POLICY_VERSION,
    "groups": {
        "identity": {"cap": CAPS["identity"], "indicators": {
            "no verification on file": 15, "verification pending": 12, "verification in review": 8,
            "verification needs review": 15, "verification rejected": 25, "verification expired": 15,
            "identity mismatch": 20, "document rejected": 20, "document also used by another customer": 15}},
        "screening": {"cap": CAPS["screening"], "indicators": {
            "confirmed sanctions match (hard rule: CRITICAL)": 40, "potential sanctions match": 30,
            "PEP confirmed by screening": 25, "PEP declared": 20, "potential PEP match": 15, "not screened (no sanctions list)": 5}},
        "transactions": {"cap": CAPS["transactions"], "indicators": {
            "critical-risk transaction (90 days)": 30, "high-risk transaction (90 days)": 20, "medium-risk transaction (90 days)": 10}},
        "aml": {"cap": CAPS["aml"], "indicators": {"open high-severity finding": 30, "open medium finding": 18, "open low finding": 8}},
        "profile": {"cap": CAPS["profile"], "indicators": {"account younger than 30 days": 5,
                                                           "no owner above the threshold (senior manager reported)": 8}},
    },
    "rule": "Within a group only the strongest indicator counts; score = sum of group values (each capped), capped at 100.",
    "levels": {"LOW": "0-24", "MEDIUM": "25-49", "HIGH": "50-74", "CRITICAL": "75-100 or confirmed sanctions match"},
}


def _level(score: int) -> str:
    return next(name for floor, name in LEVELS if score >= floor)


def compute(conn, user_id: str, cfg) -> dict:
    if not conn.execute('SELECT 1 FROM "user" WHERE user_id = ?', (user_id,)).fetchone():
        raise not_found("User")
    groups: dict[str, list] = {g: [] for g in CAPS}
    evidence: dict = {"transactions": [], "findings": [], "screening_hits": [], "case_id": None}
    hard = None

    # identity
    case = kyc_svc.get_case(conn, user_id)
    status = case["status"] if case else None
    label = {None: "no verification on file", "PENDING": "verification pending", "IN_REVIEW": "verification in review",
             "NEEDS_REVIEW": "verification needs review", "REJECTED": "verification rejected", "EXPIRED": "verification expired"}
    if CASE_POINTS[status]:
        groups["identity"].append((label[status], CASE_POINTS[status]))
    if case:
        evidence["case_id"] = case["case_id"]
        if case["identity_check"] == "mismatch":
            groups["identity"].append(("identity mismatch", 20))
        if case["document_check"] == "rejected":
            groups["identity"].append(("document rejected", 20))
        if conn.execute("""SELECT 1 FROM kyc_document d WHERE d.case_id = ? AND EXISTS (SELECT 1 FROM kyc_document o
                           WHERE o.sha256 = d.sha256 AND o.case_id != d.case_id) LIMIT 1""", (case["case_id"],)).fetchone():
            groups["identity"].append(("document also used by another customer", 15))

        # screening
        hits = conn.execute("SELECT hit_id, list_type, status FROM screening_hit WHERE case_id = ?", (case["case_id"],)).fetchall()
        evidence["screening_hits"] = [h["hit_id"] for h in hits if h["status"] != "false_positive"]
        kinds = {(h["list_type"], h["status"]) for h in hits}
        if ("sanctions", "confirmed") in kinds:
            groups["screening"].append(("confirmed sanctions match", 40))
            hard = "confirmed sanctions match"
        if ("sanctions", "potential") in kinds:
            groups["screening"].append(("potential sanctions match", 30))
        if ("pep", "confirmed") in kinds:
            groups["screening"].append(("PEP confirmed by screening", 25))
        if case["pep_declared"]:
            groups["screening"].append(("PEP declared", 20))
        if ("pep", "potential") in kinds:
            groups["screening"].append(("potential PEP match", 15))
        if case["screening_status"] == "not_screened" and case["submitted_at"]:
            groups["screening"].append(("not screened (no sanctions list)", 5))
        if case["case_type"] == "KYB":
            p = kyc_svc.parties(conn, case, cfg.ubo_threshold_pct, reveal=False)
            if p["ubo_fallback_senior_manager"]:
                groups["profile"].append(("no owner above the threshold (senior manager reported)", 8))

    # transactions (fraud engine), 90 days, as sender or receiver
    since = (now_utc() - timedelta(days=90)).date().isoformat()
    rows = conn.execute(
        """SELECT ra.transaction_id, ra.risk_level, ra.detector_version FROM risk_assessment ra
           JOIN "transaction" t ON t.transaction_id = ra.transaction_id
           WHERE (t.sender_id = ? OR t.receiver_id = ?) AND t.transaction_date >= ? AND ra.risk_level IN ('medium', 'high', 'critical')
           ORDER BY CASE ra.risk_level WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END, ra.risk_score DESC LIMIT 20""",
        (user_id, user_id, since)).fetchall()
    if rows:
        top = rows[0]["risk_level"]
        n = sum(1 for r in rows if r["risk_level"] == top)
        groups["transactions"].append((f"{top}-risk transaction (90 days)", TX_POINTS[top], n))
        evidence["transactions"] = [r["transaction_id"] for r in rows]
    detector_versions = sorted({r["detector_version"] for r in rows if r["detector_version"]})

    # AML monitoring
    f = conn.execute("""SELECT finding_id, severity FROM aml_finding WHERE user_id = ? AND status IN ('open', 'investigating', 'escalated')
                        ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END""", (user_id,)).fetchall()
    if f:
        label = {"high": "open high-severity finding", "medium": "open medium finding", "low": "open low finding"}
        groups["aml"].append((label[f[0]["severity"]], FINDING_POINTS[f[0]["severity"]], len(f)))
        evidence["findings"] = [r["finding_id"] for r in f]

    # profile
    created = conn.execute('SELECT created_at FROM "user" WHERE user_id = ?', (user_id,)).fetchone()["created_at"]
    if created and created[:10] >= (now_utc() - timedelta(days=30)).date().isoformat():
        groups["profile"].append(("account younger than 30 days", 5))

    contributions, score = [], 0
    for g, items in groups.items():
        if not items:
            continue
        items = sorted(items, key=lambda x: -x[1])
        value = min(CAPS[g], items[0][1])
        score += value
        contributions.append({"group": g, "points": value, "cap": CAPS[g], "indicator": items[0][0],
                              "count": items[0][2] if len(items[0]) > 2 else None,
                              "also_present": [i[0] for i in items[1:]]})  # shown, not added: no double counting
    score = min(100, score)
    level = _level(score)
    if hard:
        level, score = "CRITICAL", max(score, 90)
    from ..detection import engine
    ms = engine.model_status()
    return {"user_id": user_id, "score": score, "level": level, "hard_rule": hard, "contributions": contributions,
            "evidence": evidence | {"detector_versions": detector_versions},
            "policy_version": POLICY_VERSION, "engine_version": ENGINE_VERSION,
            "model_version": ms.get("version") if ms.get("configured") else None,
            "reviewer_risk_level": case["reviewer_risk_level"] if case else None,
            "verification_status": status}


def assess(conn, user_id: str, cfg, trigger: str, *, only_if_changed: bool = False) -> dict:
    r = compute(conn, user_id, cfg)
    last = latest(conn, user_id)
    if only_if_changed and last and last["score"] == r["score"] and last["level"] == r["level"] \
            and [c["indicator"] for c in last["contributions"]] == [c["indicator"] for c in r["contributions"]]:
        return last
    now = iso(now_utc())
    cur = conn.execute("""INSERT INTO customer_risk_assessment(user_id, score, level, contributions, evidence, policy_version, engine_version,
                          model_version, trigger, assessed_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                       (user_id, r["score"], r["level"], json.dumps({"items": r["contributions"], "hard_rule": r["hard_rule"]}),
                        json.dumps(r["evidence"]), r["policy_version"], r["engine_version"], r["model_version"], trigger[:60], now))
    return latest(conn, user_id) | {"assessment_id": cur.lastrowid}


def _ser(row) -> dict:
    d = dict(row)
    c = json.loads(d.pop("contributions"))
    d["contributions"], d["hard_rule"] = c["items"], c.get("hard_rule")
    d["evidence"] = json.loads(d["evidence"])
    return d


def latest(conn, user_id: str) -> dict | None:
    r = conn.execute("SELECT * FROM customer_risk_assessment WHERE user_id = ? ORDER BY assessment_id DESC LIMIT 1", (user_id,)).fetchone()
    return _ser(r) if r else None


def history(conn, user_id: str, limit: int = 20) -> list[dict]:
    return [{k: r[k] for k in ("assessment_id", "score", "level", "trigger", "assessed_at", "policy_version")} for r in conn.execute(
        "SELECT * FROM customer_risk_assessment WHERE user_id = ? ORDER BY assessment_id DESC LIMIT ?", (user_id, limit))]


def assess_all(conn, cfg, trigger: str = "scheduled") -> dict:
    """Customers with a verification case, a finding or a scored transaction in 90 days."""
    since = (now_utc() - timedelta(days=90)).date().isoformat()
    ids = {r[0] for r in conn.execute("SELECT user_id FROM kyc_case UNION SELECT user_id FROM aml_finding")}
    ids |= {r[0] for r in conn.execute("""SELECT sender_id FROM "transaction" WHERE transaction_date >= ?
                                          UNION SELECT receiver_id FROM "transaction" WHERE transaction_date >= ?""", (since, since))}
    changed = 0
    for uid in sorted(ids):
        before = latest(conn, uid)
        after = assess(conn, uid, cfg, trigger, only_if_changed=True)
        changed += int(before is None or before["assessment_id"] != after["assessment_id"])
    return {"customers": len(ids), "new_assessments": changed}


def distribution(conn, bank: str | None) -> dict:
    q = """SELECT a.level, COUNT(*) n FROM customer_risk_assessment a
           JOIN (SELECT user_id, MAX(assessment_id) m FROM customer_risk_assessment GROUP BY user_id) l ON l.m = a.assessment_id
           JOIN "user" u ON u.user_id = a.user_id"""
    rows = conn.execute(q + (" WHERE u.bank_id = ?" if bank else "") + " GROUP BY a.level", [bank] if bank else []).fetchall()
    return {lvl: 0 for _, lvl in LEVELS} | {r["level"]: r["n"] for r in rows}
